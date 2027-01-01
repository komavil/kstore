/* kstore — haute disponibilité actif / passif ou actif / actif avec témoin : état du cluster, maintenance, bascule,
   création, témoin. */
'use strict';
(function () {
  const { h } = K;
  const ROLE = { active: ['Actif', 'ok', 'circle-check'], passive: ['Passif', 'info', 'circle-dot'] };
  const DISK = { UpToDate: 'ok', Inconsistent: 'warn', Outdated: 'warn', DUnknown: 'off', Diskless: 'danger' };
  const quand = (t) => (t ? new Date(t * 1000).toLocaleString(K.locale()) : '—');

  const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
  const ipNum = (ip) => ip.split('.').reduce((n, o) => n * 256 + (+o), 0);
  /* L'adresse ip appartient-elle au réseau de cidr (« 10.0.0.31/24 ») ? */
  const dansReseau = (ip, cidr) => {
    const [net, len] = cidr.split('/'); const n = +len;
    if (!IPV4.test(ip) || !IPV4.test(net) || !(n >= 0 && n <= 32)) return false;
    const bloc = 2 ** (32 - n);
    return Math.floor(ipNum(ip) / bloc) === Math.floor(ipNum(net) / bloc);
  };
  /* Jeton d'appairage : JSON en base64url (réglages vus depuis ce nœud + clé partagée). */
  const lireJeton = (t) => {
    try {
      const s = t.trim().replace(/-/g, '+').replace(/_/g, '/');
      const d = JSON.parse(atob(s + '='.repeat((4 - (s.length % 4)) % 4)));
      return d && typeof d === 'object' && d.key && d.cluster && d.vip ? d : null;
    } catch (_) { return null; }
  };
  const mono = (t) => h('span', { class: 'mono' }, t);
  const LIB = { cluster: 'Nom du cluster', node: 'Nom de ce nœud', peer: 'Nom du nœud partenaire', peer_mgmt: 'Adresse de management du partenaire',
    vip: 'Adresse IP du cluster', local_ip: 'Adresse de réplication de ce nœud', peer_ip: 'Adresse de réplication du partenaire' };

  /* edit : statut du nœud (cluster déjà configuré) → assistant réduit « Modifier le réseau » (management, stockage). */
  function setupWizard(disks, ifaces, edit, role, host, agg, reprises, desired) {
    // agrégat de capacité (usage ha, page Agrégation) : les LUN iSCSI des membres complètent le disque local choisi ;
    // elles ne sont pas proposées comme disque de données (2026-12-24, lot L)
    const membres = (agg && agg.head && agg.head.usage === 'ha' ? agg.head.members : []) || [];
    const lunsMembres = new Set(membres.map((m) => m.byid));
    const libres = K.freeDisks(disks, desired).filter((d) => !lunsMembres.has(d.byid));
    // 1.9.1 : disques de réplication d'un ancien nœud (groupe « kha-<cluster> ») : « Garder le disque » les reprend,
    // « Effacer le disque » peut aussi les effacer
    const anciens = (reprises || []).filter((d) => d.membres === 1);
    const effacables = libres.concat(anciens.filter((d) => !libres.some((x) => x.byid === d.byid)));
    // garder le disque : rejoindre un cluster actif / passif (jeton sans mode aa / n3), un seul disque, sans agrégat
    const gardable = (c) => ro(c) && !aa(c) && !n3(c) && !membres.length;
    const garde = (c) => gardable(c) && c.disque === 'garder';
    const noteAgregat = () => membres.length ? K.note(h('div', {}, h('b', {}, K.t('Agrégat : {n} ajoutée(s) au disque choisi', { n: K.plural(membres.length, 'LUN de membre', 'LUN de membres') })), ' — ',
      membres.map((m) => m.name + ' (' + K.bytes(m.size) + (m.state === 'ok' ? '' : ', ' + K.t('PERDU')) + ')').join(', '),
      '. ', K.t('Actif / passif seulement ; l\'autre tête apporte sa propre capacité.'))) : null;
    const adr = (n) => (ifaces.find((i) => i.name === n) || { addresses: [] }).addresses;
    const lib = (i) => [i.name, i.name + (i.addresses.length ? ' — ' + i.addresses.join(', ') : ' — ' + K.t('sans adresse'))];
    // ports d'un agrégat et interface de réplication : jamais proposés pour le management ni le stockage
    const horsRep = (i) => !i.master && i.name !== 'bondrep' && !(edit && i.name === edit.rep_iface);
    const mgmts = ifaces.filter((i) => i.addresses.length && horsRep(i)).map(lib);
    const porteuses = ifaces.filter((i) => ['ethernet', 'bond', 'bridge'].includes(i.kind) && horsRep(i)).map(lib);
    const locales = ifaces.flatMap((i) => i.addresses.map((x) => x.split('/')[0]));
    const sansPfx = (x) => String(x).split('/')[0];
    const reseauCidr = (x) => reseau(x);
    const ro = (c) => c.mode === 'rejoindre';
    const tem = (c) => c.mode === 'temoin';
    const aa = (c) => c.cluster_mode === 'aa';
    // 3 nœuds sans témoin (2026-12-20) : nœuds 1 (crée le cluster), 2 et 3 ; anneau A → 2, B → 3, C → 1
    const n3 = (c) => c.cluster_mode === 'n3';
    const L3 = 'ABC';
    const rang = (c) => Math.max(0, (c.nodes || []).findIndex((n) => n.name === c.node));
    const n3Noms = (c) => (c.nodes || []).map((n) => n.name);
    const duJeton = (txt) => K.note(K.t(txt) + ' ' + K.t('Valeur fixée par le premier nœud (jeton d\'appairage).'));
    /* Raccordement d'un réseau du nœud (p = 'm' management, 's' stockage) : interface existante ou VLAN créé par kstore. */
    const raccordement = (c, p, o) => {
      c['_' + p + 'vlink'] = K.select(porteuses, c[p + '_vlink'] || (porteuses[0] || [''])[0]);
      c['_' + p + 'vid'] = K.input({ value: c[p + '_vid'] || '', placeholder: p === 'm' ? '10' : '30', inputmode: 'numeric' });
      c['_' + p + 'vaddr'] = K.input({ value: c[p + '_vaddr'] || '', placeholder: o.addrEx, spellcheck: 'false' });
      c['_' + p + 'if'] = K.select(o.ifs, c[p + '_if'] || (o.ifs[0] || [''])[0]);
      const blocVlan = h('div', {}, K.row(K.field('Interface porteuse', c['_' + p + 'vlink']), K.field('ID de VLAN (1-4094)', c['_' + p + 'vid']),
        K.field(o.addrLabel, c['_' + p + 'vaddr'], o.addrHint)), o.note || null);
      const blocIf = K.field('Interface', c['_' + p + 'if'], o.ifHint);
      const voir = (v) => { blocVlan.style.display = v === 'vlan' ? '' : 'none'; blocIf.style.display = v === 'if' ? '' : 'none'; };
      c['_' + p + 'mode'] = K.choices([
        { value: 'if', icon: 'ethernet-port', tone: 'network', title: 'Interface existante', text: 'Port physique, agrégat (bond) ou pont déjà configuré.' },
        { value: 'vlan', icon: 'network', tone: 'network', title: 'VLAN', text: o.vlanText }], c[p + '_mode'] || 'if', voir);
      voir(c[p + '_mode'] || 'if');
      return h('div', { class: 'form' }, h('div', { class: 'field' }, h('span', { class: 'field-label' }, 'Raccordement'), c['_' + p + 'mode']), blocVlan, blocIf);
    };
    const lireRacc = (c, p) => {
      c[p + '_mode'] = c['_' + p + 'mode'].val(); c[p + '_if'] = c['_' + p + 'if'].value;
      c[p + '_vlink'] = c['_' + p + 'vlink'].value; c[p + '_vid'] = c['_' + p + 'vid'].value.trim(); c[p + '_vaddr'] = c['_' + p + 'vaddr'].value.trim();
    };
    const verifRacc = (c, p, nom, addrObl) => {
      if (c[p + '_mode'] === 'vlan') {
        if (!c[p + '_vlink']) return K.t('VLAN de {nom} : interface porteuse requise.', { nom: K.t(nom) });
        if (!/^\d+$/.test(c[p + '_vid']) || +c[p + '_vid'] < 1 || +c[p + '_vid'] > 4094) return K.t('VLAN de {nom} : ID de 1 à 4094.', { nom: K.t(nom) });
        if (addrObl && !c[p + '_vaddr']) return K.t('VLAN de {nom} : adresse de ce nœud obligatoire (forme 10.0.10.31/24).', { nom: K.t(nom) });
        if (c[p + '_vaddr'] && !/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(c[p + '_vaddr'])) return K.t('VLAN de {nom} : adresse de la forme 10.0.10.31/24.', { nom: K.t(nom) });
        c[p + '_iface'] = c[p + '_vlink'] + '.' + c[p + '_vid'];
      } else {
        if (!c[p + '_if']) return K.t('Interface de {nom} requise.', { nom: K.t(nom) });
        c[p + '_iface'] = c[p + '_if'];
      }
    };
    /* Réseaux (adresse/préfixe) portés par l'interface de management ou de stockage choisie. */
    const reseauxDe = (c, p) => (c[p + '_mode'] === 'vlan' ? (c[p + '_vaddr'] ? [c[p + '_vaddr']] : []) : adr(c[p + '_if']));
    const ifTxt = (c, p) => (c[p + '_mode'] === 'vlan'
      ? K.t('VLAN {id} sur {lien}', { id: c[p + '_vid'], lien: c[p + '_vlink'] }) + ' → ' + c[p + '_iface'] + (c[p + '_vaddr'] ? ', ' + c[p + '_vaddr'] : ', ' + K.t('sans adresse propre'))
      : c[p + '_iface'] + (adr(c[p + '_iface']).length ? ' — ' + adr(c[p + '_iface']).join(', ') : ''));
    const etapes = [
        { title: 'Rôle', lead: 'Le premier nœud crée le cluster ; les autres le rejoignent avec le jeton d\'appairage du premier. En actif / actif, une 3e machine kstore sert de témoin ; à 3 nœuds, pas de témoin.', render: (c) => {
          c._ch = K.choices([
            { value: 'creer', icon: 'server', tone: 'system', title: 'Créer le cluster', text: 'Premier nœud : il devient actif, son disque de données fait foi.' },
            { value: 'rejoindre', icon: 'split', tone: 'system', title: 'Rejoindre un cluster', text: 'Second nœud (ou 2e et 3e à 3 nœuds) : il reçoit une copie complète des données, ou seulement les blocs modifiés s\'il garde son ancien disque de réplication (actif / passif).' },
            { value: 'temoin', icon: 'eye', tone: 'system', title: 'Témoin', text: 'Troisième machine d\'un cluster actif / actif : elle départage les deux nœuds, ne stocke rien.' }], c.mode);
          return c._ch;
        }, collect: (c) => {
          c.mode = c._ch.val();
          // bug 12 (1.7.1) : stockage local dans la configuration → création et ajout refusés (aussi par le moteur)
          if (['creer', 'rejoindre'].includes(c.mode) && (K._haLocal || []).length) return K.t('Stockage local hors du disque répliqué : {l}. Un cluster ne sert que le disque répliqué ; l\'autre nœud ne pourrait pas reprendre ces données. Supprimer ces objets (page Stockage) avant de créer ou de rejoindre un cluster.', { l: K._haLocal.join(', ') });
        } },

        { title: 'Témoin', skip: (c) => !tem(c), lead: 'Ce kstore devient le témoin d\'un cluster actif / actif. Il répond aux deux nœuds sur son adresse de management (UDP 7796) ; il ne stocke aucune donnée du cluster.', render: (c) => {
          c._tjeton = h('textarea', { class: 'input mono', rows: 5, spellcheck: 'false' }, c.tjeton || '');
          return K.form(K.field('Jeton d\'appairage du cluster', c._tjeton, 'Sur un nœud du cluster : page Haute disponibilité, bouton « Jeton d\'appairage ».'));
        }, collect: (c, back) => {
          c.tjeton = c._tjeton.value.trim();
          if (back) return;
          const j = lireJeton(c.tjeton);
          if (!j) return 'Jeton d\'appairage illisible : recopiez-le en entier.';
          if (j.mode !== 'aa') return 'Ce cluster est en actif / passif : le témoin ne sert qu\'en actif / actif.';
          if (!locales.includes(j.temoin)) return K.t('Le cluster attend son témoin à l\'adresse {ip}, absente de ce kstore.', { ip: j.temoin });
        } },

        { title: 'Cluster', skip: tem, lead: 'Identité du cluster et de ses nœuds.', render: (c) => {
          if (ro(c)) {
            c._jeton = h('textarea', { class: 'input mono', rows: 5, spellcheck: 'false' }, c.jeton || '');
            return K.form(
              K.field('Jeton d\'appairage', c._jeton, 'Sur le premier nœud : page Haute disponibilité, bouton « Jeton d\'appairage ». Il apporte le nom du cluster, les noms des nœuds, les adresses de réplication et l\'adresse IP du cluster.'));
          }
          const f = (k, ex) => (c['_' + k] = K.input({ value: c[k] || '', title: K.t('ex. {v}', { v: ex }), placeholder: ex, spellcheck: 'false' }));
          c._cm = K.choices([
            { value: 'ap', icon: 'circle-dot', tone: 'system', title: 'Actif / passif', text: 'Un nœud sert tout, l\'autre garde une copie et prend le relais.' },
            { value: 'aa', icon: 'split', tone: 'system', title: 'Actif / actif avec témoin', text: 'Chaque nœud sert ses propres données (deux disques, deux adresses) ; un témoin départage en cas de coupure.' },
            { value: 'n3', icon: 'server', tone: 'system', title: '3 nœuds', text: 'Trois nœuds, chacun sert ses données et garde la copie de celles du précédent ; la majorité (2 sur 3) décide, sans témoin.' }],
          c.cluster_mode || 'ap', (v) => { b2.style.display = v === 'n3' ? 'none' : ''; b3.style.display = v === 'n3' ? '' : 'none'; });
          if (!c.node && host) c.node = host;
          const b2 = h('div', { class: 'form' }, K.row(K.field(LIB.node, f('node', 'kstore-01a')), K.field(LIB.peer, f('peer', 'kstore-01b'))),
            K.field('Nom système du partenaire (uname -n)', f('peer_host', 'kstore-01b'), 'Nom d\'hôte renvoyé par « uname -n » sur le partenaire : DRBD s\'en sert pour l\'identifier.'));
          c._node3 = K.input({ value: c.node || '', placeholder: 'kstore-01a', spellcheck: 'false' });
          const b3 = h('div', { class: 'form' }, K.row(K.field('Nœud 1 — ce nœud', c._node3, K.t('Son nom système (uname -n) : {h}.', { h: host || '?' })),
            K.field('Nœud 2', f('node2', 'kstore-01b')), K.field('Nœud 3', f('node3', 'kstore-01c'))),
            K.note('Chaque nœud doit porter, avant de rejoindre, son nom système exact (page Système). Le nœud 2 gardera la copie des données A, le nœud 3 celle de B, ce nœud celle de C.'));
          b2.style.display = (c.cluster_mode || 'ap') === 'n3' ? 'none' : ''; b3.style.display = (c.cluster_mode || 'ap') === 'n3' ? '' : 'none';
          return K.form(
            h('div', { class: 'field' }, h('span', { class: 'field-label' }, 'Mode'), c._cm),
            K.field(LIB.cluster, f('cluster', 'cl-stockage')), b2, b3);
        }, collect: (c, back) => {
          if (ro(c)) {
            c.jeton = c._jeton.value.trim();
            if (back) return;
            if (!c.jeton) return 'Jeton d\'appairage requis.';
            c.j = lireJeton(c.jeton);
            if (!c.j) return 'Jeton d\'appairage illisible : recopiez-le en entier depuis le premier nœud.';
            if (membres.length && c.j.mode && c.j.mode !== 'ap') return 'Agrégat : haute disponibilité actif / passif seulement (2 têtes, chacune avec ses membres).';
            if (c.j.mode === 'n3') {
              c.cluster_mode = 'n3'; c.cluster = c.j.cluster; c.nodes = c.j.nodes || []; c.prefix = String(c.j.prefix);
              c.vips = c.j.vips || {}; c.vip = c.vips.kha;
              const i = c.nodes.findIndex((n) => n.name === host);
              if (i < 0) return K.t('Ce kstore s\'appelle {h} : renommez-le d\'abord (page Système) en {noms}.', { h: host || '?', noms: c.nodes.slice(1).map((n) => n.name).join(' ' + K.t('ou') + ' ') });
              if (i === 0) return K.t('{h} est le nœud 1 : c\'est lui qui crée le cluster.', { h: host });
              c.node = host; c.local_ip = c.nodes[i].rep_ip;
              return;
            }
            for (const k of ['cluster', 'node', 'peer', 'peer_host', 'local_ip', 'peer_ip', 'peer_mgmt', 'vip', 'prefix', 'vip_b', 'temoin']) c[k] = String(c.j[k] === undefined ? '' : c.j[k]);
            c.cluster_mode = c.j.mode === 'aa' ? 'aa' : 'ap';
            return;
          }
          c.cluster_mode = c._cm.val();
          if (!back && membres.length && c.cluster_mode !== 'ap') return 'Agrégat : haute disponibilité actif / passif seulement (2 têtes, chacune avec ses membres).';
          for (const k of ['cluster', 'node', 'peer', 'peer_host', 'node2', 'node3']) c[k] = c['_' + k].value.trim();
          if (n3(c)) {
            c.node = c._node3.value.trim();
            if (back) return;
            for (const [k, lib] of [['cluster', LIB.cluster], ['node', 'Nœud 1'], ['node2', 'Nœud 2'], ['node3', 'Nœud 3']])
              if (!/^[a-z][a-z0-9-]{0,30}$/.test(c[k])) return K.t('{c} : minuscules, chiffres et tirets, commence par une lettre (31 caractères au plus).', { c: K.t(lib) });
            if (new Set([c.node, c.node2, c.node3]).size !== 3) return 'Les trois nœuds doivent porter des noms différents.';
            if (host && c.node !== host) return K.t('Nœud 1 : ce nœud s\'appelle {h} (nom système) ; renommez-le d\'abord (page Système) ou utilisez ce nom.', { h: host });
            c.nodes = [c.node, c.node2, c.node3].map((name) => ({ name }));
            return;
          }
          if (back) return;
          for (const k of ['cluster', 'node', 'peer']) if (!/^[a-z][a-z0-9-]{0,30}$/.test(c[k])) return K.t('{c} : minuscules, chiffres et tirets, commence par une lettre (31 caractères au plus).', { c: K.t(LIB[k]) });
          if (c.node === c.peer) return 'Les deux nœuds doivent porter des noms différents.';
          if (!/^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$/.test(c.peer_host)) return 'Nom système du partenaire : nom d\'hôte invalide.';
        } },

        { title: 'Management', skip: tem, lead: 'Réseau d\'administration : interface web, SSH, supervision. Il sert aussi de second chemin de surveillance entre les deux nœuds.', render: (c) => {
          const r = raccordement(c, 'm', {
            ifs: mgmts, ifHint: 'Garde son adresse actuelle.',
            addrLabel: 'Adresse de management de ce nœud', addrHint: 'Obligatoire, préfixe compris.', addrEx: '10.0.10.31/24',
            vlanText: 'Créé par kstore sur une interface existante, avec l\'adresse de management du nœud.',
            note: K.note('Le management passe sur un nouveau VLAN : une fois la configuration appliquée, l\'interface web de ce nœud sera joignable à sa nouvelle adresse de management.', 'warn') });
          const aide = 'Sans arbitre, le partenaire n\'est déclaré perdu que s\'il ne répond plus ni sur la réplication ni sur le management.';
          if (n3(c)) {
            if (ro(c) || c.mode === 'reseau') return K.form(r, h('div', { class: 'sep' }), K.kv(c.nodes.filter((n) => n.name !== c.node).map((n) => [K.t('Management de {n}', { n: n.name }), mono(n.mgmt_ip)])),
              duJeton('Les trois nœuds se surveillent par la réplication et par le management.'));
            c._m2 = K.input({ value: c.m2 || '', placeholder: '10.0.0.32', spellcheck: 'false' });
            c._m3 = K.input({ value: c.m3 || '', placeholder: '10.0.0.33', spellcheck: 'false' });
            return K.form(r, h('div', { class: 'sep' }), K.row(K.field(K.t('Management de {n}', { n: c.node2 }), c._m2), K.field(K.t('Management de {n}', { n: c.node3 }), c._m3)),
              K.note('Un nœud qui ne voit plus aucun des deux autres, par aucun chemin de surveillance, gèle ses écritures puis lâche son adresse.'));
          }
          if (ro(c)) return K.form(r, h('div', { class: 'sep' }), K.kv([['Management du partenaire', mono(c.peer_mgmt + ' (' + c.peer + ')')]]
            .concat(aa(c) ? [['Témoin', mono(c.temoin)]] : [])), duJeton(aa(c) ? 'Le témoin est joint par le management (UDP 7796).' : aide));
          c._peer_mgmt = K.input({ value: c.peer_mgmt || '', placeholder: '10.0.0.32', spellcheck: 'false' });
          c._temoin = K.input({ value: c.temoin || '', placeholder: '10.0.0.33', spellcheck: 'false' });
          return K.form(r, h('div', { class: 'sep' }), K.field(LIB.peer_mgmt, c._peer_mgmt, K.t('Adresse de management du partenaire.') + (aa(c) ? '' : ' ' + K.t(aide))),
            aa(c) ? K.field('Adresse du témoin', c._temoin, 'Adresse de management d\'un 3e kstore (rôle « Témoin »), joint en UDP 7796. Sans réponse du partenaire, un nœud ne reprend ses données que si le témoin confirme qu\'il ne le voit plus.') : null);
        }, collect: (c, back) => {
          lireRacc(c, 'm');
          if (n3(c)) {
            if (!ro(c) && c.mode !== 'reseau') { c.m2 = c._m2.value.trim(); c.m3 = c._m3.value.trim(); }
            if (back) return;
            const err = verifRacc(c, 'm', 'management', true);
            if (err) return err;
            c.mgmt_iface = c.m_iface;
            if (ro(c) || c.mode === 'reseau') return;
            const m1 = sansPfx(reseauxDe(c, 'm')[0] || '');
            if (!IPV4.test(m1)) return 'Interface de management sans adresse IPv4.';
            for (const [k, n] of [['m2', c.node2], ['m3', c.node3]]) if (!IPV4.test(c[k])) return K.t('{c} : adresse IPv4 attendue.', { c: K.t('Management de {n}', { n }) });
            if (new Set([m1, c.m2, c.m3]).size !== 3) return 'Les trois adresses de management doivent être différentes.';
            c.mgmt_ips = [m1, c.m2, c.m3];
            return;
          }
          if (!ro(c)) { c.peer_mgmt = c._peer_mgmt.value.trim(); c.temoin = c._temoin.value.trim(); }
          if (back) return;
          const err = verifRacc(c, 'm', 'management', true);
          if (err) return err;
          c.mgmt_iface = c.m_iface;
          if (!IPV4.test(c.peer_mgmt)) return K.t('{c} : adresse IPv4 attendue.', { c: K.t(LIB.peer_mgmt) });
          if (aa(c) && !IPV4.test(c.temoin)) return 'Adresse du témoin : adresse IPv4 attendue.';
          if (aa(c) && [c.peer_mgmt, ...reseauxDe(c, 'm').map(sansPfx)].includes(c.temoin)) return 'Le témoin doit être une 3e machine, pas un des deux nœuds.';
        } },

        { title: 'Stockage', skip: tem, lead: 'Réseau qui transporte NFS, SMB, iSCSI et NVMe/TCP, sur une autre interface que le management (le VLAN eth0.30 et eth0 sont deux interfaces différentes). L\'adresse IP du cluster (VIP) y est portée par le nœud actif et le suit à chaque bascule.', render: (c) => {
          const ports = ifaces.filter((i) => i.name !== c.mgmt_iface && horsRep(i) && (i.kind !== 'virtuel' || i.addresses.length)).map(lib);
          const r = raccordement(c, 's', {
            ifs: ports, ifHint: ports.length ? null : 'Aucune autre interface que le management : choisissez un VLAN.',
            addrLabel: 'Adresse de ce nœud sur le VLAN', addrHint: 'Facultative, préfixe compris.', addrEx: '10.0.30.31/24',
            vlanText: 'Créé par kstore sur une interface existante (rôle stockage).' });
          let vip;
          if (n3(c) && ro(c)) vip = K.kv(['kha', 'khb', 'khc'].map((r, i) => [K.t('Adresse {l} (données de {n})', { l: L3[i], n: c.nodes[i].name }), mono(c.vips[r] + '/' + c.prefix)]));
          else if (n3(c)) {
            c._prefix = K.input({ value: c.prefix || '24', inputmode: 'numeric' });
            c._v3 = ['vip', 'vip_b', 'vip_c'].map((k, i) => (c['_' + k] = K.input({ value: c[k] || '', placeholder: '10.0.30.4' + (i + 1), spellcheck: 'false' })));
            vip = h('div', {}, K.row(K.field(K.t('Adresse {l} (données de {n})', { l: 'A', n: c.node }), c._vip), K.field(K.t('Adresse {l} (données de {n})', { l: 'B', n: c.node2 }), c._vip_b),
              K.field(K.t('Adresse {l} (données de {n})', { l: 'C', n: c.node3 }), c._vip_c), K.field('Préfixe', c._prefix)),
              K.note('Dans le réseau de stockage, hors du réseau de management. Chaque adresse suit le nœud qui sert ses données.'));
          }
          else if (ro(c)) vip = K.kv([[aa(c) ? K.t('Adresse {l} (données de {n})', { l: 'A', n: c.peer }) : 'Adresse IP du cluster (VIP)', mono(c.vip + '/' + c.prefix)]]
            .concat(aa(c) ? [[K.t('Adresse {l} (données de {n})', { l: 'B', n: c.node }), mono(c.vip_b + '/' + c.prefix)]] : []));
          else {
            c._vip = K.input({ value: c.vip || '', placeholder: '10.0.30.30', spellcheck: 'false' });
            c._prefix = K.input({ value: c.prefix || '24', inputmode: 'numeric' });
            c._vip_b = K.input({ value: c.vip_b || '', placeholder: '10.0.30.31', spellcheck: 'false' });
            vip = h('div', {}, K.row(K.field(aa(c) ? 'Adresse A (données de ce nœud)' : 'Adresse IP du cluster (VIP)', c._vip, 'Dans le réseau de stockage, hors du réseau de management.'), K.field('Préfixe', c._prefix)),
              aa(c) ? K.field('Adresse B (données du partenaire)', c._vip_b, 'Même réseau de stockage. Chaque adresse suit le nœud qui sert ses données.') : null);
          }
          return K.form(r, h('div', { class: 'sep' }), vip, ro(c) ? duJeton('Portée par le nœud actif sur l\'interface de stockage choisie ici.') : null);
        }, collect: (c, back) => {
          lireRacc(c, 's');
          if (!ro(c)) { c.vip = c._vip.value.trim(); c.prefix = c._prefix.value.trim(); c.vip_b = c._vip_b.value.trim(); }
          if (n3(c) && !ro(c)) c.vip_c = c._vip_c.value.trim();
          if (back) return;
          const err = verifRacc(c, 's', 'stockage', false);
          if (err) return err;
          if (c.s_iface === c.mgmt_iface) return K.t('Le stockage doit être sur une autre interface que le management ({i}).', { i: c.mgmt_iface });
          c.iface = c.s_iface;
          if (n3(c) && !ro(c)) {
            for (const [k, l] of [['vip_b', 'B'], ['vip_c', 'C']]) {
              if (!IPV4.test(c[k])) return K.t('{c} : adresse IPv4 attendue.', { c: K.t('Adresse {l}', { l }) });
              if (!dansReseau(c[k], c.vip + '/' + c.prefix)) return K.t('Adresse {l} hors du réseau de l\'adresse A ({r}).', { l, r: reseauCidr(c.vip + '/' + c.prefix) });
            }
            if (new Set([c.vip, c.vip_b, c.vip_c]).size !== 3) return 'Les adresses A, B et C doivent être différentes.';
            c.vips = { kha: c.vip, khb: c.vip_b, khc: c.vip_c };
          }
          if (n3(c) && ro(c)) return;
          if (!IPV4.test(c.vip)) return 'Adresse IP du cluster : adresse IPv4 attendue.';
          if (aa(c) && !IPV4.test(c.vip_b)) return 'Adresse B : adresse IPv4 attendue.';
          if (aa(c) && c.vip_b === c.vip) return 'Les adresses A et B doivent être différentes.';
          if (aa(c) && !dansReseau(c.vip_b, c.vip + '/' + c.prefix)) return K.t('Adresse {l} hors du réseau de l\'adresse A ({r}).', { l: 'B', r: reseauCidr(c.vip + '/' + c.prefix) });
          if (!/^\d+$/.test(c.prefix) || +c.prefix < 8 || +c.prefix > 32) return 'Préfixe de l\'adresse IP du cluster : 8 à 32.';
          const m = reseauxDe(c, 'm').find((x) => dansReseau(c.vip, x));
          if (m) return K.t('Adresse IP du cluster {ip} dans le réseau de management ({r}) : elle doit appartenir au réseau de stockage.', { ip: c.vip, r: m });
          const st = reseauxDe(c, 's');
          if (st.length && !st.some((x) => dansReseau(c.vip, x)))
            return K.t('Adresse IP du cluster {ip} hors du réseau de l\'interface de stockage ({r}).', { ip: c.vip, r: st.join(', ') });
        } },

        { title: 'Réplication', skip: tem, lead: 'Lien de réplication synchrone (DRBD) et de surveillance entre les deux nœuds : son propre réseau, distinct du management et du stockage, idéalement en câbles directs. Plusieurs ports : kstore les agrège (bond active-backup), un câble coupé ne coupe pas la copie.', render: (c) => {
          const ports = ifaces.filter((i) => i.kind === 'ethernet' && (!i.master || i.master === 'bondrep') && ![c.mgmt_iface, c.iface, (c.mgmt_iface || '').split('.')[0], (c.iface || '').split('.')[0]].includes(i.name));
          c._r_box = h('div', { class: 'checks' });
          const coches = c.r_ifaces || (c.r_mode === 'ports' ? [] : []);
          for (const i of ports) c._r_box.append(h('label', { class: 'check' }, h('input', { type: 'checkbox', value: i.name, checked: coches.includes(i.name) }),
            K.icon('ethernet-port', 'ico-sm'), h('span', {}, i.name + (i.addresses.length ? ' — ' + i.addresses.join(', ') + ' ' + K.t('(sera remplacée)') : ' — ' + K.t('sans adresse')))));
          if (!ports.length) c._r_box.append(K.note('Aucun port libre en dehors du management et du stockage.', 'warn'));
          c._r_addr = K.input({ value: c.r_addr || (c.local_ip ? c.local_ip + '/' + (c.r_pfx || 24) : ''), placeholder: '10.0.20.31/24', spellcheck: 'false' });
          const blocPorts = h('div', {}, h('div', { class: 'field' }, h('span', { class: 'field-label' }, 'Ports de réplication'), c._r_box),
            K.field('Adresse de réplication de ce nœud', c._r_addr, ro(c) ? K.t('Imposée par le jeton : {ip} (préfixe au choix).', { ip: c.local_ip }) : 'Préfixe compris. Même dernier octet que les autres adresses du nœud, de préférence.'));
          c._local_ip = K.input({ value: c.local_ip || '', placeholder: '10.0.20.31', spellcheck: 'false' });
          const blocExist = ro(c) ? K.note(K.t('L\'adresse {ip} doit déjà être configurée sur l\'interface de réplication (page Réseau).', { ip: c.local_ip }))
            : K.field(LIB.local_ip, c._local_ip, 'Déjà configurée sur l\'interface de réplication (page Réseau).');
          const voir = (v) => { blocPorts.style.display = v === 'ports' ? '' : 'none'; blocExist.style.display = v === 'exist' ? '' : 'none'; };
          c._r_mode = K.choices([
            { value: 'ports', icon: 'ethernet-port', tone: 'network', title: 'Ports dédiés', text: 'kstore configure le ou les ports choisis (plusieurs : agrégat active-backup).' },
            { value: 'exist', icon: 'network', tone: 'network', title: 'Adresse déjà configurée', text: 'Interface de réplication préparée dans la page Réseau.' }], c.r_mode || 'ports', voir);
          voir(c.r_mode || 'ports');
          c._peer_ip = K.input({ value: c.peer_ip || '', placeholder: '10.0.20.32', spellcheck: 'false' });
          return K.form(h('div', { class: 'field' }, h('span', { class: 'field-label' }, 'Raccordement'), c._r_mode), blocPorts, blocExist, h('div', { class: 'sep' }),
            n3(c) && ro(c) ? K.kv(c.nodes.filter((n) => n.name !== c.node).map((n) => [n.name, mono(n.rep_ip)]))
              : n3(c) ? K.row(K.field(K.t('Réplication de {n}', { n: c.node2 }), c._r2 = K.input({ value: c.r2 || '', placeholder: '10.0.20.32', spellcheck: 'false' })),
                K.field(K.t('Réplication de {n}', { n: c.node3 }), c._r3 = K.input({ value: c.r3 || '', placeholder: '10.0.20.33', spellcheck: 'false' })))
              : ro(c) ? K.kv([['Partenaire', mono(c.peer_ip + ' (' + c.peer + ')')]]) : K.field(LIB.peer_ip, c._peer_ip));
        }, collect: (c, back) => {
          c.r_mode = c._r_mode.val(); c.r_ifaces = [...c._r_box.querySelectorAll('input:checked')].map((i) => i.value); c.r_addr = c._r_addr.value.trim();
          if (!ro(c)) { c.peer_ip = c._peer_ip.value.trim(); if (c.r_mode === 'exist') c.local_ip = c._local_ip.value.trim(); }
          if (n3(c) && !ro(c)) { c.r2 = c._r2.value.trim(); c.r3 = c._r3.value.trim(); }
          if (back) return;
          if (n3(c)) {
            if (c.r_mode === 'ports') {
              if (!c.r_ifaces.length) return 'Choisissez au moins un port de réplication.';
              if (!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(c.r_addr)) return 'Adresse de réplication : forme 10.0.20.31/24.';
              if (ro(c) && sansPfx(c.r_addr) !== c.local_ip) return K.t('Le cluster attend ce nœud à l\'adresse de réplication {ip}.', { ip: c.local_ip });
              c.local_ip = sansPfx(c.r_addr);
            }
            if (!IPV4.test(c.local_ip)) return K.t('{c} : adresse IPv4 attendue.', { c: K.t(LIB.local_ip) });
            const autresR = ro(c) ? c.nodes.filter((n) => n.name !== c.node).map((n) => n.rep_ip) : [c.r2, c.r3];
            if (!ro(c)) for (const [k, n] of [['r2', c.node2], ['r3', c.node3]]) if (!IPV4.test(c[k])) return K.t('{c} : adresse IPv4 attendue.', { c: K.t('Réplication de {n}', { n }) });
            if (new Set([c.local_ip, ...autresR]).size !== 3) return 'Les trois adresses de réplication doivent être différentes.';
            for (const [p, nom] of [['m', 'management'], ['s', 'stockage']])
              for (const ip of [c.local_ip, ...autresR]) {
                const n = reseauxDe(c, p).find((x) => dansReseau(ip, x));
                if (n) return K.t('Adresse de réplication {ip} dans le réseau de {nom} ({r}) : la réplication doit avoir son propre réseau.', { ip, nom: K.t(nom), r: reseauCidr(n) });
              }
            if (c.r_mode === 'ports') for (const ip of autresR) if (!dansReseau(ip, c.r_addr)) return K.t('Adresse {ip} hors du réseau de réplication ({r}).', { ip, r: reseauCidr(c.r_addr) });
            if (c.r_mode === 'exist' && !locales.includes(c.local_ip)) return K.t('{c} {ip} : configurée sur aucune interface.', { c: K.t(LIB.local_ip), ip: c.local_ip });
            if (!ro(c)) c.nodes = [c.node, c.node2, c.node3].map((name, i) => ({ name, rep_ip: [c.local_ip, c.r2, c.r3][i], mgmt_ip: c.mgmt_ips[i] }));
            return;
          }
          if (c.r_mode === 'ports') {
            if (!c.r_ifaces.length) return 'Choisissez au moins un port de réplication.';
            if (!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(c.r_addr)) return 'Adresse de réplication : forme 10.0.20.31/24.';
            if (ro(c) && sansPfx(c.r_addr) !== c.local_ip) return K.t('Le premier nœud attend ce nœud à l\'adresse {ip}.', { ip: c.local_ip });
            c.local_ip = sansPfx(c.r_addr);
          }
          for (const k of ['local_ip', 'peer_ip']) if (!IPV4.test(c[k])) return K.t('{c} : adresse IPv4 attendue.', { c: K.t(LIB[k]) });
          if (new Set([c.local_ip, c.peer_ip, c.vip].concat(aa(c) ? [c.vip_b, c.temoin] : [])).size !== (aa(c) ? 5 : 3)) return 'Les adresses de réplication des deux nœuds et l\'adresse IP du cluster doivent être différentes.';
          for (const [p, nom] of [['m', 'management'], ['s', 'stockage']])
            for (const ip of [c.local_ip, c.peer_ip]) {
              const n = reseauxDe(c, p).find((x) => dansReseau(ip, x));
              if (n) return K.t('Adresse de réplication {ip} dans le réseau de {nom} ({r}) : la réplication doit avoir son propre réseau.', { ip, nom: K.t(nom), r: reseauCidr(n) });
            }
          if (c.r_mode === 'ports' && !dansReseau(c.peer_ip, c.r_addr)) return K.t('Adresse du partenaire {ip} hors du réseau de réplication ({r}).', { ip: c.peer_ip, r: reseauCidr(c.r_addr) });
          if (c.r_mode === 'exist' && !locales.includes(c.local_ip))
            return K.t('{c} {ip} : configurée sur aucune interface. Ajoutez-la d\'abord sur l\'interface de réplication (page Réseau), ou choisissez « Ports dédiés ».', { c: K.t(LIB.local_ip), ip: c.local_ip });
        } },

        { title: 'Disque', skip: tem, lead: (c) => gardable(c) ? 'Disque de données répliqué en synchrone sur le partenaire (même taille ou plus grand que le sien) : effacé, ou gardé s\'il vient de l\'ancien nœud.' : 'Disque de données répliqué en synchrone sur le partenaire (même taille sur les deux nœuds). Son contenu sera effacé.', render: (c) => {
          if (gardable(c)) {
            // 1.9.1 : effacer (copie complète) ou garder l'ancien disque de réplication (blocs modifiés seulement)
            const opt = (d, ancien) => ({ value: d.byid, icon: 'hard-drive', tone: 'disks', title: d.name + ' — ' + K.bytes(d.size),
              text: ancien ? K.t('{b} — ancien disque du cluster {c}', { b: d.byid, c: d.cluster }) : d.byid });
            const bEff = h('div', { class: 'form' }, effacables.length ? (c._disk_e = K.choices(effacables.map((d) => opt(d, anciens.includes(d))), c.disque !== 'garder' && c.disk ? c.disk : effacables[0].byid))
              : K.note('Aucun disque libre : il faut un disque de données vierge dédié à la réplication.', 'warn'),
              K.note('Le contenu du disque choisi est effacé ; le partenaire envoie ensuite une copie complète de ses données (toute la taille du disque).', 'warn'));
            const bGar = h('div', { class: 'form' }, anciens.length ? (c._disk_g = K.choices(anciens.map((d) => opt(d, true)), c.disque === 'garder' && c.disk ? c.disk : anciens[0].byid))
              : K.note('Aucun ancien disque de réplication kstore sur cette machine (groupe LVM « kha-<cluster> »). Rattachez à cette machine le disque de réplication de l\'ancien nœud, puis rouvrez l\'assistant.', 'warn'),
              K.note('kstore relit les métadonnées DRBD du disque et les compare à celles du partenaire avant toute écriture : si la reprise est possible, le partenaire ne renvoie que les blocs modifiés depuis l\'arrêt de l\'ancien nœud ; ce nœud reste toujours la cible de la synchronisation. Sinon, rien n\'est écrit et l\'effacement vous est proposé.', 'info'));
            const voir = (v) => { bEff.style.display = v === 'effacer' ? '' : 'none'; bGar.style.display = v === 'garder' ? '' : 'none'; };
            c._dq = K.choices([
              { value: 'effacer', icon: 'rotate-ccw', tone: 'disks', title: 'Effacer le disque', text: 'Disque vierge ou à réutiliser : il reçoit une copie complète des données du partenaire.' },
              { value: 'garder', icon: 'history', tone: 'disks', title: 'Garder le disque', text: 'Ancien disque de réplication de ce nœud, rattaché à cette machine : seuls les blocs modifiés depuis son arrêt sont recopiés.' }],
            // ancien disque présent : aucun choix par défaut, l'administrateur choisit explicitement (revue 1.9.1)
            c.disque || (anciens.length ? null : 'effacer'), voir);
            voir(c.disque || (anciens.length ? null : 'effacer'));
            return h('div', { class: 'form' }, h('div', { class: 'field' }, h('span', { class: 'field-label' }, 'Disque de réplication'), c._dq), bEff, bGar);
          }
          if (!libres.length) return K.note('Aucun disque libre : il faut un disque de données vierge dédié à la réplication (deux en actif / actif).', 'warn');
          const ch = (v) => K.choices(libres.map((d) => ({ value: d.byid, icon: 'hard-drive', tone: 'disks', title: d.name + ' — ' + K.bytes(d.size), text: d.byid })), v);
          c._disk = ch(c.disk || libres[0].byid);
          if (n3(c)) {
            const i = rang(c), prev = c.nodes[(i + 2) % 3].name;
            c._disk_b = ch(c.disk_b || (libres[1] || libres[0]).byid);
            return h('div', { class: 'form' }, h('div', { class: 'field' }, h('span', { class: 'field-label' }, K.t('Disque {l} — données servies par ce nœud', { l: L3[i] })), c._disk),
              h('div', { class: 'field' }, h('span', { class: 'field-label' }, K.t('Disque copie de {l} — données de {n}', { l: L3[(i + 2) % 3], n: prev })), c._disk_b));
          }
          if (!aa(c)) return membres.length ? h('div', { class: 'form' }, c._disk, noteAgregat()) : c._disk;
          c._disk_b = ch(c.disk_b || (libres[1] || libres[0]).byid);
          return h('div', { class: 'form' }, h('div', { class: 'field' }, h('span', { class: 'field-label' }, K.t('Disque {l} — données servies par {n}', { l: 'A', n: ro(c) ? c.peer : c.node })), c._disk),
            h('div', { class: 'field' }, h('span', { class: 'field-label' }, K.t('Disque {l} — données servies par {n}', { l: 'B', n: ro(c) ? c.node : c.peer })), c._disk_b));
        }, collect: (c, back) => {
          if (gardable(c)) {
            c.disque = c._dq.val();
            const ch = c.disque === 'garder' ? c._disk_g : c.disque === 'effacer' ? c._disk_e : null;
            c.disk = ch ? ch.val() : null; c.disk_b = null;
            if (back) return;
            if (!c.disque) return 'Choisissez « Effacer le disque » ou « Garder le disque ».';
            if (!c.disk) return c.disque === 'garder' ? 'Aucun ancien disque de réplication sur cette machine : choisissez « Effacer le disque ».' : 'Aucun disque libre.';
            return;
          }
          c.disque = 'effacer';
          if (!libres.length) return back ? undefined : 'Aucun disque libre.';
          c.disk = c._disk.val(); c.disk_b = aa(c) || n3(c) ? c._disk_b.val() : null;
          if (back) return;
          if (n3(c) && c.disk === c.disk_b) return 'Choisissez deux disques différents : un pour ses données, un pour la copie.';
          if (n3(c) && libres.length < 2) return '3 nœuds : deux disques libres nécessaires.';
          if (aa(c) && c.disk === c.disk_b) return 'Choisissez deux disques différents : un par ensemble de données (A et B).';
          if (aa(c) && libres.length < 2) return 'Actif / actif : deux disques libres nécessaires.';
        } },

        { title: 'Récapitulatif', skip: tem, lead: (c) => garde(c) ? 'Vérifiez avant de configurer : le disque choisi est gardé, après contrôle.' : 'Vérifiez avant de configurer : le disque choisi sera effacé.', render: (c) => n3(c) ? h('div', {},
          K.dsection('Cluster', 'split', K.summary([
            ['Cluster', c.cluster], ['Mode', '3 nœuds, sans témoin (majorité 2 sur 3)'],
            ['Ce nœud', c.node + ' — ' + K.t(ro(c) ? 'rejoint le cluster, sert les données {l}' : 'crée le cluster, sert les données {l}', { l: L3[rang(c)] })]].concat(
            c.nodes.map((n, i) => [K.t('Nœud {n}', { n: i + 1 }), mono(K.t('{n} — réplication {r}, management {m}', { n: n.name, r: n.rep_ip, m: n.mgmt_ip }))])))),
          K.dsection('Réseaux de ce nœud', 'network', K.summary([['Management', mono(ifTxt(c, 'm'))], ['Stockage', mono(ifTxt(c, 's'))],
            ['Réplication', mono(c.local_ip + (c.r_mode === 'ports' ? ' ' + K.t('sur') + ' ' + (c.r_ifaces.length > 1 ? 'bondrep = ' + c.r_ifaces.join(' + ') : c.r_ifaces[0]) : ''))]])),
          K.dsection('Adresses du stockage', 'network', K.summary(['kha', 'khb', 'khc'].map((r, i) => [K.t('Adresse {l}', { l: L3[i] }), mono(c.vips[r] + '/' + c.prefix + ' — ' + c.nodes[i].name)]))),
          K.dsection('Disques (effacés puis répliqués)', 'hard-drive', K.summary([[K.t('Données {l}', { l: L3[rang(c)] }), mono(c.disk)], [K.t('Copie de {l}', { l: L3[(rang(c) + 2) % 3] }), mono(c.disk_b)]])))
          : h('div', {},
          K.dsection('Cluster', 'split', K.summary([
            ['Cluster', c.cluster],
            ['Mode', aa(c) ? K.t('actif / actif avec témoin {ip}', { ip: c.temoin }) : 'actif / passif'],
            ['Ce nœud', c.node + ' ' + K.t(aa(c) ? (ro(c) ? '— rejoint le cluster, servira les données B' : '— crée le cluster, sert les données A')
              : ro(c) ? '— rejoint le cluster, devient passif' : '— crée le cluster, devient actif')],
            ['Partenaire', c.peer + (c.peer_host && c.peer_host !== c.peer ? ' ' + K.t('(nom système {h})', { h: c.peer_host }) : '')]])),
          K.dsection('Management', 'monitor', K.summary([
            ['Ce nœud', mono(ifTxt(c, 'm'))],
            ['Partenaire', mono(c.peer_mgmt)]])),
          K.dsection('Stockage', 'network', K.summary([
            ['Ce nœud', mono(ifTxt(c, 's'))],
            ['IP du cluster (VIP)', h('span', {}, mono(c.vip + '/' + c.prefix), aa(c) ? ' — adresse A' : ' — portée par le nœud actif sur ', aa(c) ? null : mono(c.iface))]]
            .concat(aa(c) ? [['Adresse B', mono(c.vip_b + '/' + c.prefix)]] : []))),
          K.dsection('Réplication', 'git-compare-arrows', K.summary([
            ['Adresses', mono(c.local_ip + ' (' + c.node + ') ↔ ' + c.peer_ip + ' (' + c.peer + ')')]]
            .concat(c.r_mode === 'ports' ? [['Ports', mono(c.r_ifaces.length > 1 ? 'bondrep = ' + c.r_ifaces.join(' + ') + ' (active-backup)' : c.r_ifaces[0])]] : []))),
          garde(c) ? K.dsection('Disque de données', 'hard-drive', K.summary([['Gardé, blocs modifiés resynchronisés', mono(c.disk)]]),
            K.note('À l\'étape suivante, kstore contrôle le disque et le partenaire puis affiche la quantité à resynchroniser avant de vous demander confirmation. Rien n\'est écrit avant.', 'info'))
          : K.dsection('Disque de données', 'hard-drive', K.summary([[aa(c) ? 'Disque A, effacé puis répliqué' : 'Effacé puis répliqué', mono(c.disk)]]
            .concat(aa(c) ? [['Disque B, effacé puis répliqué', mono(c.disk_b)]] : [])
            .concat(membres.map((m) => [K.t('LUN du membre {n}, effacée', { n: m.name }), mono(m.byid + ' — ' + K.bytes(m.size))]))
            .concat(membres.length ? [['Capacité de cette copie', K.bytes(membres.reduce((a, m) => a + m.size, (libres.find((d) => d.byid === c.disk) || {}).size || 0))]] : [])))) },
    ];
    if (edit && edit.mode === 'n3') {
      const V = edit.vips || {}, pf = String(edit.prefix || sansPfx(V.kha || '').split('/')[1] || '24');
      const vipsTxt = (v) => RES3.map(([r, L]) => L + ' ' + sansPfx(v[r] || '')).join(' · ');
      K.wizard({
        title: 'Modifier le réseau du cluster', icon: 'network', tone: 'system',
        ctx: { mode: 'reseau', cluster_mode: 'n3', node: edit.node, nodes: edit.nodes, prefix: pf,
          vip: sansPfx(V.kha || ''), vip_b: sansPfx(V.khb || ''), vip_c: sansPfx(V.khc || ''),
          m_mode: 'if', m_if: edit.mgmt_iface, s_mode: edit.iface === edit.mgmt_iface ? 'vlan' : 'if', s_if: edit.iface },
        steps: etapes.filter((e) => ['Management', 'Stockage'].includes(e.title)).concat([{ title: 'Récapitulatif',
          lead: K.t('Ce nœud uniquement : {n}. Les données et la réplication ne changent pas ; faites la même modification sur les deux autres nœuds.', { n: edit.node }),
          render: (c) => h('div', {},
            K.dsection('Management', 'monitor', K.summary([['Avant', mono(edit.mgmt_iface + ' — ' + edit.mgmt_ip)], ['Après', mono(ifTxt(c, 'm'))]])),
            K.dsection('Stockage', 'network', K.summary([
              ['Avant', h('span', {}, mono(edit.iface), ' — ', mono(vipsTxt(V) + ' /' + pf))],
              ['Après', h('span', {}, mono(c.s_mode === 'vlan' ? ifTxt(c, 's') : c.iface), ' — ', mono(vipsTxt(c.vips) + ' /' + c.prefix))]])),
            RES3.some(([r]) => sansPfx(V[r] || '') !== c.vips[r]) || String(c.prefix) !== pf
              ? K.note('Les adresses du stockage changent : faites la même modification sur les deux autres nœuds, avec les mêmes adresses, sinon une reprise ramènerait les anciennes.', 'warn') : null,
            K.note('Les données servies par ce nœud passent tout de suite sur la nouvelle interface ou adresse (coupure de quelques secondes pour les hyperviseurs et serveurs).', 'info')) }]),
        finish: [{ label: 'Appliquer', kind: 'btn-primary', icon: 'check', action: async (c) => {
          const params = { mgmt_iface: c.mgmt_iface, iface: c.iface, prefix: +c.prefix, vips: c.vips };
          if (c.s_mode === 'vlan') params.vlan = { link: c.s_vlink, id: +c.s_vid, address: c.s_vaddr || null };
          if (c.m_mode === 'vlan') params.vlan_mgmt = { link: c.m_vlink, id: +c.m_vid, address: c.m_vaddr };
          await K.post('/api/ha/reseau', { params });
          K.toast(K.t('Réseau du cluster modifié sur {n}.', { n: edit.node }), 'ok'); K.refresh();
        } }],
      });
      return;
    }
    if (edit) {
      const vlanTxt = (c) => (c.vip !== edit.vip.split('/')[0] || String(c.prefix) !== edit.vip.split('/')[1]
        ? K.note(K.t('L\'adresse IP du cluster change : faites la même modification sur {p}, avec la même adresse IP du cluster, sinon une bascule ramènerait l\'ancienne.', { p: edit.peer }), 'warn') : null);
      K.wizard({
        title: 'Modifier le réseau du cluster', icon: 'network', tone: 'system',
        ctx: { mode: 'reseau', node: edit.node, peer: edit.peer, peer_mgmt: edit.peer_mgmt, vip: edit.vip.split('/')[0], prefix: edit.vip.split('/')[1],
          cluster_mode: edit.mode === 'aa' ? 'aa' : 'ap', vip_b: sansPfx(edit.vip_b || ''), temoin: edit.temoin || '',
          m_mode: 'if', m_if: edit.mgmt_iface, s_mode: edit.iface === edit.mgmt_iface ? 'vlan' : 'if', s_if: edit.iface,
          local_ip: edit.local_ip, peer_ip: edit.peer_ip, r_mode: 'exist', r_ifaces: (edit.rep_membres || []).length ? edit.rep_membres : (edit.rep_iface ? [edit.rep_iface] : []) },
        steps: etapes.filter((e) => ['Management', 'Stockage', 'Réplication'].includes(e.title)).concat([{ title: 'Récapitulatif', lead: K.t('Ce nœud uniquement : {n}. Les données ne changent pas ; une réplication déplacée se reconnecte quand {p} a fait la même modification.', { n: edit.node, p: edit.peer }), render: (c) => h('div', {},
          K.dsection('Management', 'monitor', K.summary([
            ['Avant', mono(edit.mgmt_iface + ' — ' + edit.mgmt_ip)], ['Après', mono(ifTxt(c, 'm'))], ['Partenaire', mono(c.peer_mgmt)]])),
          K.dsection('Stockage', 'network', K.summary([
            ['Avant', h('span', {}, mono(edit.iface), ' — IP du cluster ', mono(edit.vip))],
            ['Après', h('span', {}, mono(ifTxt(c, 's')), ' — IP du cluster ', mono(c.vip + '/' + c.prefix))]]
            .concat(aa(c) ? [['Adresse B', mono(c.vip_b + '/' + c.prefix)], ['Témoin', mono(c.temoin)]] : []))),
          K.dsection('Réplication', 'git-compare-arrows', K.summary([
            ['Avant', mono(edit.local_ip + ' ↔ ' + edit.peer_ip + (edit.rep_iface ? ' (' + edit.rep_iface + ')' : ''))],
            ['Après', mono(c.local_ip + ' ↔ ' + c.peer_ip + (c.r_mode === 'ports' ? ' (' + (c.r_ifaces.length > 1 ? 'bondrep = ' + c.r_ifaces.join(' + ') : c.r_ifaces[0]) + ')' : ''))]])),
          c.local_ip !== edit.local_ip || c.peer_ip !== edit.peer_ip ? K.note(K.t('La réplication change d\'adresse : faites la même modification sur {p} (adresses inversées). Entre les deux, chaque nœud continue de servir ses données.', { p: edit.peer }), 'warn') : null,
          vlanTxt(c),
          edit.vip_here ? K.note('Ce nœud est actif : l\'adresse IP du cluster passe sur la nouvelle interface de stockage (coupure de quelques secondes pour les hyperviseurs et serveurs).', 'info') : null) }]),
        finish: [{ label: 'Appliquer', kind: 'btn-primary', icon: 'check', action: async (c) => {
          const params = { mgmt_iface: c.mgmt_iface, iface: c.iface, vip: c.vip, prefix: +c.prefix, peer_mgmt: c.peer_mgmt, peer_ip: c.peer_ip, local_ip: c.local_ip };
          if (aa(c)) Object.assign(params, { vip_b: c.vip_b, temoin: c.temoin });
          if (c.s_mode === 'vlan') params.vlan = { link: c.s_vlink, id: +c.s_vid, address: c.s_vaddr || null };
          if (c.m_mode === 'vlan') params.vlan_mgmt = { link: c.m_vlink, id: +c.m_vid, address: c.m_vaddr };
          if (c.r_mode === 'ports') params.replication = { ifaces: c.r_ifaces, address: c.r_addr };
          await K.post('/api/ha/reseau', { params });
          K.toast(K.t('Réseau du cluster modifié sur {n}.', { n: edit.node }), 'ok');
          K.refresh();
        } }],
      });
      return;
    }
    K.wizard({
      title: 'Configurer la haute disponibilité', icon: 'split', tone: 'system',
      ctx: { mode: role || 'creer', prefix: 24, m_mode: 'if', s_mode: ifaces.filter((i) => i.addresses.length && horsRep(i)).length > 1 ? 'if' : 'vlan' },
      steps: etapes,
      finish: [{ label: 'Configurer', kind: 'btn-danger-fill', icon: 'split', action: async (c) => {
        if (tem(c)) {
          return await K.reauth('Témoin du cluster', 'Cette machine reçoit la clé du cluster : confirmer votre identité.', async (totp) => {
            const r = await K.post('/api/ha/temoin', { jeton: c.tjeton, totp });
            K.toast(K.t('Ce kstore est le témoin du cluster {c}.', { c: Object.keys((r.temoin || {}).clusters || {}).join(', ') }), 'ok');
            K.refresh();
          }) === K.ANNULE;
        }
        const params = n3(c) ? (c.mode === 'rejoindre' ? { mode: 'rejoindre', jeton: c.jeton, node: c.node, iface: c.iface, mgmt_iface: c.mgmt_iface, disk: c.disk, disk_b: c.disk_b }
          : { mode: 'creer', cluster_mode: 'n3', cluster: c.cluster, node: c.node, nodes: c.nodes, vips: c.vips, prefix: +c.prefix, iface: c.iface, mgmt_iface: c.mgmt_iface, disk: c.disk, disk_b: c.disk_b })
          : c.mode === 'rejoindre' ? { mode: 'rejoindre', jeton: c.jeton, iface: c.iface, mgmt_iface: c.mgmt_iface, disk: c.disk, disque: garde(c) ? 'garder' : 'effacer' }
          : { mode: 'creer', cluster: c.cluster, node: c.node, peer: c.peer, peer_host: c.peer_host, local_ip: c.local_ip, peer_ip: c.peer_ip,
            peer_mgmt: c.peer_mgmt, vip: c.vip, prefix: +c.prefix, iface: c.iface, mgmt_iface: c.mgmt_iface, disk: c.disk };
        if (aa(c) && !n3(c)) {
          params.disk_b = c.disk_b;
          if (c.mode === 'creer') Object.assign(params, { cluster_mode: 'aa', vip_b: c.vip_b, temoin: c.temoin });
        }
        const deux = aa(c) || n3(c);
        const disques = [c.disk].concat(deux ? [c.disk_b] : []).map((x) => x.split('/').pop());
        if (c.s_mode === 'vlan') params.vlan = { link: c.s_vlink, id: +c.s_vid, address: c.s_vaddr || null };
        if (c.m_mode === 'vlan') params.vlan_mgmt = { link: c.m_vlink, id: +c.m_vid, address: c.m_vaddr };
        if (c.r_mode === 'ports') params.replication = { ifaces: c.r_ifaces, address: c.r_addr };
        const lancer = (p, conf) => async (_n, totp) => {
          const r = await K.post('/api/ha/setup', { params: p, confirm: conf, totp: totp || undefined });
          await K.watchJob(r.job, 'Haute disponibilité', { icon: 'split', onDone: (j, extra) => {
            const o = j.result && j.result.octets;
            if (j.result && j.result.disque === 'garde') extra.append(K.note(K.t('Disque gardé : {o} à recevoir de {p} (blocs modifiés depuis l\'arrêt de l\'ancien nœud).', { o: K.bytes(o || 0), p: c.peer }), 'ok'));
            if (c.mode === 'rejoindre') proposerReprise(j, extra);
          } });
          K.refresh();
        };
        const effacer = () => K.confirmDanger(K.t('Effacer {d}', { d: disques[0] }), 'Toutes les données de ce disque seront perdues.', disques[0],
          lancer(Object.assign({}, params, { disque: 'effacer' }), [c.disk]));
        if (garde(c)) {
          // contrôle d'abord (rien n'est écrit) : estimation affichée, puis confirmation par le nom du disque
          let r;
          try { r = await K.post('/api/ha/reprise/controle', { params }); } catch (e) { K.err(e); return false; }
          if (!r.possible) {
            K.modal('Reprise du disque impossible', h('div', {}, K.note(h('div', {}, h('b', {}, K.t('Le disque {d} ne peut pas être gardé.', { d: disques[0] })), ' ', K.t(String(r.raison || ''))), 'danger'),
              K.note('Rien n\'a été écrit sur le disque. Vous pouvez l\'effacer : le partenaire enverra alors une copie complète de ses données.', 'info')),
            [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Effacer le disque', kind: 'btn-danger-fill', icon: 'triangle-alert', action: () => { effacer(); } }], { icon: 'circle-x', tone: 'block' });
            return false;
          }
          const est = r.octets ? K.t('{o} à recevoir de {p} : seuls les blocs modifiés depuis l\'arrêt de l\'ancien nœud (au moins ; les écritures faites d\'ici la confirmation s\'y ajoutent).', { o: K.bytes(r.octets), p: c.peer })
            : K.t('Rien à recevoir de {p} : ce disque est déjà à jour.', { p: c.peer });
          K.confirmDanger(K.t('Garder {d}', { d: disques[0] }), h('div', {}, h('b', {}, K.t('Reprise possible ({v}).', { v: K.t(r.verdict === 'bitmap' ? 'resynchronisation par le bitmap' : 'aucune resynchronisation') })), ' ', est, ' ',
            K.t('Ce nœud devient passif et reste la cible de la synchronisation ; ses blocs modifiés sont remplacés par ceux de {p}.', { p: c.peer })),
          disques[0], lancer(params, [disques[0]]));
          return false;
        }
        K.confirmDanger(K.t('Effacer {d}', { d: disques.join(' ' + K.t('et') + ' ') }), disques.length > 1 ? 'Toutes les données de ces disques seront perdues.' : 'Toutes les données de ce disque seront perdues.', disques[0], async (_n, totp) => {
          const r = await K.post('/api/ha/setup', { params, confirm: [c.disk].concat(deux ? [c.disk_b] : []), totp: totp || undefined });
          await K.watchJob(r.job, 'Haute disponibilité', { icon: 'split', onDone: (j, extra) => {
            const jt = j.result && j.result.jeton;
            if (jt) extra.append(K.note(n3(c) ? K.t('Jeton à coller sur {a} puis sur {b} (« Rejoindre un cluster ») :', { a: c.node2, b: c.node3 }) : 'Jeton à coller sur le second nœud (« Rejoindre un cluster ») :'), h('pre', { class: 'joblog mono' }, jt));
            if (c.mode === 'rejoindre') proposerReprise(j, extra);
          } });
          K.refresh();
        });
        return false;
      } }],
    });
  }

  // Schéma rempli avec l'état réel du cluster : il remplace les cartes « Ce nœud / Partenaire / Réplication DRBD » (nœud
  // actif réel, pas celui de l'exemple)
  const sansPrefixe = (ip) => String(ip || '').split('/')[0];
  const reseau = (cidr) => {
    const [ip, pl] = String(cidr || '').split('/'); const n = parseInt(pl, 10);
    const o = ip.split('.').map(Number); if (o.length !== 4 || isNaN(n)) return '';
    const v = ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0, m = n ? (0xffffffff << (32 - n)) >>> 0 : 0, r = (v & m) >>> 0;
    return [r >>> 24, (r >>> 16) & 255, (r >>> 8) & 255, r & 255].join('.') + '/' + n;
  };
  // la carte porteuse est déjà dans le nom affiché juste avant (« ens192.1030 »)
  const vlan = (ifc) => /\./.test(ifc || '') ? 'VLAN ' + ifc.split('.').pop() : K.t('sans VLAN');
  // DUnknown (lien de réplication coupé : maintenance, pair injoignable) : état DRBD brut remplacé par « inconnue »
  const copie = (dk) => dk === 'UpToDate' ? K.t('à jour') : (!dk || dk === 'DUnknown' ? K.t('inconnue') : dk);
  const heure = (t) => {
    if (!t) return '';
    const d = new Date(t * 1000), z = (x) => String(x).padStart(2, '0'), auj = new Date().toDateString() === d.toDateString();
    return K.t('depuis {h}', { h: (auj ? '' : z(d.getDate()) + '/' + z(d.getMonth() + 1) + ' ') + z(d.getHours()) + ':' + z(d.getMinutes()) });
  };

  // Débit actuel d'un lien (1.9.7 : « pour chaque lien la vitesse en Go/s ») : octets reçus + envoyés par
  // seconde entre deux relevés du démon HA (kstore/debits.py) ; Go/s à partir de 1 Go/s, sinon Mo/s
  const debit = (o) => o >= 1e9 ? K.num(o / 1e9, 2) + ' ' + K.t('Go/s') : K.num(o / 1e6, o < 1e7 ? 1 : 0) + ' ' + K.t('Mo/s');
  // débit d'un rôle (mgmt, storage, replication) sur UN nœud, calculé par l'API sur les compteurs de ce nœud et la carte
  // qui porte ce rôle chez lui (kstore/debits.py par_noeud) : jamais un nom de carte repris de l'autre nœud
  const debitDe = (st, nom, role) => { const x = ((st.debits_liens || {})[nom] || {})[role]; return x ? x.o : null; };
  const avecDebit = (txt, o) => (o === undefined || o === null ? txt : txt + ' · ' + debit(o));

  // chemins de surveillance vers un autre nœud, d'après son démon : { repl, mgmt, st } → « ok », « coupe », « attente », « sans:<raison> »
  const CHEMINS = { repl: 'réplication', mgmt: 'management', st: 'stockage' };
  const chemins = (d, n, seen) => {
    const c = (d.chemins || {})[n] || {}, vu = (x) => x !== null && x !== undefined && x < 5;
    const l = ['repl', 'mgmt', 'st'].filter((k) => k !== 'st' || (c.st && !c.st.startsWith('sans:'))).map((k) => ({ k, ok: vu((seen || {})[k]) }));
    return { l, n: l.filter((x) => x.ok).length, coupes: l.filter((x) => !x.ok).map((x) => K.t(CHEMINS[x.k])).join(', '),
      vus: l.filter((x) => x.ok).map((x) => K.t(CHEMINS[x.k])).join(', '), sans: c.st && c.st.startsWith('sans:') ? c.st.slice(5) : '' };
  };
  const sansStockage = (raison, autre) => ({
    ici: K.t('ce nœud n\'a pas d\'adresse à lui sur le réseau de stockage'), pair: K.t('{n} n\'a pas d\'adresse à lui sur le réseau de stockage', { n: autre }),
    reseau: K.t('les nœuds n\'ont pas leurs adresses de stockage dans le même réseau'), version: K.t('{n} n\'a pas encore cette version de kstore', { n: autre }),
  }[raison] || K.t('adresse de stockage non reconnue'));

  // jugement du réseau de stockage (kstore/juge.py) : qui en est coupé, et pourquoi le service a basculé ou non
  const jugement = (d, a) => {
    if (Object.keys(a.sb || {}).length) return ['ko', 'Choix de la copie en attente', 'La réplication ne reprend pas avant ce choix.'];
    const v = Object.values((d.stockage || {}).noeuds || {}).find((x) => x.jugement);
    if (!v) return null;
    const n = { n: v.noeud };
    return ({
      passif: ['warn', K.t('{n} coupé du réseau de stockage', n), K.t('Le service continue sur l\'autre nœud. {n} ne peut plus prendre la suite tant que son réseau de stockage est coupé.', n)],
      deux: ['ko', 'Réseau de stockage coupé sur les deux nœuds', 'Aucune bascule : elle ne rétablirait rien. Vérifier le switch de stockage.'],
      indecis: ['ko', 'Réseau de stockage : cause indécise', 'Les nœuds ne se voient plus par ce réseau, mais rien ne prouve lequel est coupé : aucune bascule. Vérifier les câbles et le switch de stockage.'],
      copie: ['ko', K.t('{n} coupé du réseau de stockage', n), K.t('{n} sert les données mais n\'est plus joignable. La copie de l\'autre nœud n\'est pas à jour : aucune bascule.', n)],
      limite: ['ko', K.t('{n} coupé du réseau de stockage', n), 'Trop de bascules dans l\'heure pour cette raison : aucune nouvelle bascule automatique. Rétablir le réseau de stockage, ou basculer à la main.'],
    })[v.jugement] || null;
  };

  function schemaReel(st) {
    const a = st.agent, d = st.daemon || {}, p = d.peer || {}, dr = a.drbd || {}, vip = sansPrefixe(a.vip);
    const moi = { nom: a.node, role: a.role, maint: a.maintenance, vivant: true, mgmt: a.mgmt_ip, mgmtIf: a.mgmt_iface,
      st: sansPrefixe(a.st_ip), stIf: a.iface, rep: a.local_ip, repIf: a.rep_iface, disk: dr.disk, since: a.since, maintSince: a.maint_since, liens: a.liens, roles: a.roles || {} };
    const lui = { nom: a.peer, role: p.role, maint: p.maint, vivant: !!d.peer_alive, mgmt: a.peer_mgmt, mgmtIf: p.mgmt_iface,
      st: sansPrefixe(p.st_ip), stIf: p.iface, rep: a.peer_ip, repIf: p.rep_iface, disk: dr.peer_disk, since: p.since, maintSince: p.msince, liens: d.peer_alive ? p.liens : null, roles: p.roles || {} };
    // maintenance coupée (2026-12-24) : réplication et lien HA coupés volontairement — le nœud n'est pas « injoignable »
    const coupe = a.coupe_lien ? moi : (a.pairs_coupes || []).includes(a.peer) ? lui : null;
    if (coupe) { coupe.maint = true; coupe.coupe = true; if (coupe === lui) { lui.vivant = true; lui.role = 'passive'; } else lui.vivant = true; }
    const actif = moi.role === 'active' ? moi : lui.role === 'active' ? lui : moi, autre = actif === moi ? lui : moi;
    // nœuds fixes sur les deux schémas : le premier par nom à gauche (« a »), l'autre à droite — une bascule ne les
    // déplace pas, seuls l'actif, les liens et les états changent (2026-12-20)
    const [A, B] = moi.nom <= lui.nom ? [moi, lui] : [lui, moi];
    // cartes supplémentaires d'un rôle (page Réseau) : affichées à côté de la carte principale (2026-12-20)
    const autres = (n, r, prim) => (n.roles[r] || []).filter((e) => e.iface && e.iface !== prim);
    // bond de réplication (créé par kstore) : ses ports sont les deux câbles du schéma ; sinon 2e interface de réplication
    const membresRep = (n) => ((n.roles.replication || []).find((e) => e.iface === n.repIf) || {}).membres || [];
    const rep2 = (n) => { const m = membresRep(n); return m.length > 1 ? { iface: m[1].iface, ip: n.rep, up: m[1].up, bond: true } : autres(n, 'replication', n.repIf)[0]; };
    const deuxRep = !!(rep2(A) && rep2(B));
    const cote = (n) => (n === A ? 'a' : 'b');
    let etat = 'ok', souci = null;
    if (!lui.vivant) { etat = 'panne'; souci = lui; }
    else if (moi.maint) { etat = 'maint'; souci = moi; }
    else if (lui.maint) { etat = 'maint'; souci = lui; }
    const secours = souci || autre;
    const seen = d.seen || {}, vu = (x) => x === null || x === undefined ? K.t('jamais') : x + ' s';
    // chemins de surveillance : battement reçu depuis moins de 5 s ; liens coupés (câble, interface) en rouge
    const ch = chemins(d, a.peer, seen), avecSt = ch.l.length > 2;
    const hbEtat = ch.n === ch.l.length ? 'ok' : ch.n ? 'partiel' : 'ko', cpEtat = dr.cs === 'Connected' || /Sync|WFBitMap/.test(dr.cs || '') ? 'ok' : 'ko';   // resynchro : lien rétabli
    // « Ses données » d'après la connexion DRBD, pas seulement l'état du disque : lien de réplication coupé, le passif
    // se croit encore « UpToDate » alors qu'il ne reçoit plus rien (2026-12-20)
    const cible = /SyncTarget|WFBitMapT|PausedSyncT/.test(dr.cs || '') ? moi : /SyncSource|WFBitMapS|PausedSyncS/.test(dr.cs || '') ? lui : null;
    const donnees = (n) => {
      if (coupe) return n === coupe ? ['Copie figée pendant la maintenance', 'warn-t'] : ['Seule copie à jour', 'warn-t'];
      if (!n.vivant) return ['Injoignable', 'ko-t'];
      if (cible) return n === cible ? [K.t('Resynchronisation {p}', { p: dr.sync !== undefined ? dr.sync + ' %' : K.t('en cours') }), 'warn-t'] : ['Envoie les changements', ''];
      if (dr.cs === 'Connected') return n.disk === 'UpToDate' ? ['Copie à jour', ''] : [K.t('Copie {d}', { d: n.disk || K.t('inconnue') }), 'warn-t'];
      return n === actif ? ['Seule copie à jour', 'warn-t'] : ['Copie en retard', 'ko-t'];
    };
    const t = {
      vip, 'vers-a': K.t('pointe vers {n}', { n: actif.nom }), 'vers-b': K.t('pointe vers {n}', { n: actif.nom }), 'c-nom-a': A.nom, 'c-nom-b': B.nom,
      'c-don-a': donnees(A)[0], 'c-don-b': donnees(B)[0],
      'c-depuis-a': heure(A.since), 'c-depuis-b': heure(B.since),
      hb: coupe ? 'Lien HA coupé volontairement (maintenance)' : !lui.vivant ? K.t('Plus de nouvelles de {n}', { n: lui.nom }) : etat === 'maint' ? 'Surveillance en pause : maintenance'
        : hbEtat === 'partiel' ? K.t('Chemin coupé : {x}', { x: ch.coupes })
          : avecSt ? K.t('Vus il y a {r} (réplication) · {m} (management) · {s} (stockage)', { r: vu(seen.repl), m: vu(seen.mgmt), s: vu(seen.st) })
          : K.t('Vus il y a {r} (réplication) · {m} (management)', { r: vu(seen.repl), m: vu(seen.mgmt) }),
      cp1: coupe ? 'Réplication coupée (maintenance)' : dr.sync !== undefined ? K.t('Resynchronisation {p}', { p: dr.sync + ' %' })
        : dr.cs === 'Connected' ? K.t('Copie en temps réel ({cs})', { cs: dr.cs }) : K.t('Copie arrêtée ({cs})', { cs: dr.cs || K.t('DRBD arrêté') }),
      // deux lignes courtes : la place entre les deux nœuds est de 212 px (tools/docs/schema-ha.py)
      cp2: dr.oos_kib ? K.t('{n} à recopier', { n: K.bytes(dr.oos_kib * 1024) }) + (dr.sync !== undefined && dr.finish ? ' · ' + dr.finish : '')
        : p.hash ? (p.hash === a.state_hash ? 'configuration identique' : 'configuration en cours de copie') : '',
      'c-st': reseau(a.vip), 'c-mg': a.mgmt_net || [A.mgmt, B.mgmt].join(' · '), acces: K.t('accès via {ip}', { ip: vip }),
      'l-rep': deuxRep && rep2(A).bond ? A.repIf + ' ↔ ' + B.repIf + ' (active-backup)'
        : deuxRep ? (A.repIf || '?') + ' ↔ ' + (B.repIf || '?') + ' · ' + rep2(A).iface + ' ↔ ' + rep2(B).iface
        : K.t('réplication {a} ↔ {b}', { a: A.repIf || '?', b: B.repIf || '?' }),
      surv: avecSt ? K.t('Surveillance : le stockage ({s}) juge le service, la réplication ({r}) juge la copie, le management ({m}) alerte.', { r: moi.repIf || '?', m: moi.mgmtIf || '?', s: moi.stIf || '?' })
        : K.t('Surveillance par deux chemins : la réplication ({r}) et le management ({m}).', { r: moi.repIf || '?', m: moi.mgmtIf || '?' })
          + (ch.sans ? ' ' + K.t('Chemin du stockage absent : {x}.', { x: sansStockage(ch.sans, a.peer) }) : ''),
      't-setup': 'Raccordement', 't-setup2': 'cluster ' + a.cluster,
    };
    const c = { 'c-don-a': 'donnee ' + donnees(A)[1], 'c-don-b': 'donnee ' + donnees(B)[1] }, down = [];
    // même information sur le schéma du raccordement, en deux lignes (2026-12-20)
    if (lui.vivant && etat !== 'maint' && hbEtat === 'ok' && avecSt) { t['hb-r'] = 'Vus par trois chemins, il y a'; t['hb-m'] = [seen.repl, seen.mgmt, seen.st].map(vu).join(' · '); }
    else if (lui.vivant && etat !== 'maint' && hbEtat !== 'partiel') { t['hb-r'] = K.t('Vus il y a {r} (réplication)', { r: vu(seen.repl) }); t['hb-m'] = vu(seen.mgmt) + ' (management)'; }
    else if (lui.vivant && etat !== 'maint') { t['hb-r'] = 'Chemin coupé'; t['hb-m'] = ch.coupes; }
    else { t['hb-r'] = t.hb; t['hb-m'] = ''; }
    // raccordement (schéma unique, 1.9.7) : état des données d'un nœud seulement s'il sort de l'ordinaire ; « copie à
    // jour » est déjà dit par la ligne du disque de données HA
    // demande : « Copie figée depuis … et seule copie à jour : en dessous de Stockage » ; le « depuis » va avec la copie figée
    [['a', A], ['b', B]].forEach(([x, n]) => {
      const [dt, dc] = donnees(n);
      // resynchronisation (déjà au milieu, avec le pourcentage) et nœud injoignable (déjà son état) : pas répétés
      // heure d'entrée en maintenance (maint_since, 1.9.8) ; « since » est l'heure du dernier changement de rôle (bascule),
      // pas celle de la maintenance : sans maint_since (pair plus ancien), pas d'heure plutôt qu'une heure fausse
      t['s-don-' + x] = !dc || cible || !n.vivant ? '' : coupe && n === coupe && heure(coupe.maintSince) ? dt + ' ' + heure(coupe.maintSince) : dt;
      c['s-don-' + x] = 'sous ' + dc;
    });
    if (hbEtat !== 'ok' && !coupe) { c.hb = 'et ko'; c['hb-r'] = 'et ko'; c['hb-m'] = 'et ko'; }
    if (coupe) { c.hb = 'et'; c['hb-r'] = 'et'; c['hb-m'] = 'et'; t['hb-r'] = 'Lien HA coupé'; t['hb-m'] = 'volontairement'; }
    if (cpEtat === 'ko') { c.cp1 = coupe ? 'et' : 'et ko'; t['l-rep'] = coupe ? 'réplication coupée volontairement' : 'réplication coupée'; c['l-rep'] = coupe ? 'et' : 'et ko'; }
    [['a', A], ['b', B]].forEach(([x, n]) => {
      const [rl, rc] = !n.vivant ? ['Injoignable', 'ko'] : n.maint ? ['Maintenance', 'warn'] : n.role === 'active' ? ['Actif', 'ok'] : ['Secours', 'on'];
      const porte = n === actif;
      t['c-etat-' + x] = rl; c['c-etat-' + x] = 'etat ' + rc; c['c-pt-' + x] = 'pt ' + rc;
      t['s-pillt-' + x] = porte ? 'adresse flottante' : 'reprise si bascule';
      c['s-pill-' + x] = porte ? 'pill st' : 'pill attente'; c['s-pillip-' + x] = porte ? 'pill-ip' : 'pill-ip off';
      c['s-pillt-' + x] = porte ? 'pill-t' : 'pill-t off';
      Object.assign(t, {
        ['s-nom-' + x]: n.nom, ['s-role-' + x]: rl, ['s-mi-' + x]: n.mgmtIf || '?', ['s-mv-' + x]: vlan(n.mgmtIf), ['s-mip-' + x]: n.mgmt || '?',
        ['s-si-' + x]: n.stIf || '?', ['s-sv-' + x]: vlan(n.stIf), ['s-sip-' + x]: n.st || '?',
        ['s-ri-' + x]: n.repIf || '?', ['s-rs-' + x]: '', ['s-rip-' + x]: n.rep || '?',
        ['s-rn-' + x]: K.t('vers {ip}, port {p}', { ip: (n === moi ? lui : moi).rep || '?', p: a.port_drbd }),
        ['s-dk-' + x]: K.t('Disque de données HA : copie {c}', { c: copie(n.disk) }),
        ['l-mi-' + x]: n.mgmtIf || '?', ['l-si-' + x]: n.stIf || '?', ['l-mv-' + x]: n.mgmtIf || '?', ['l-sv-' + x]: n.stIf || '?',
        ['l-r0-' + x]: n.repIf || '?', ['l-r1-' + x]: '',
      });
      c['s-pt-' + x] = 'pt ' + rc; c['s-role-' + x] = 'etat ' + rc;
      const L = n.liens || {};
      if (L.mgmt === false) { down.push('mg-' + x); t['s-mv-' + x] = 'lien coupé'; c['s-mv-' + x] = 'sous ko-t'; c['l-mi-' + x] = 'et ko'; c['l-mv-' + x] = 'et ko'; }
      if (L.st === false) { down.push('st-' + x); t['s-sv-' + x] = 'lien coupé'; c['s-sv-' + x] = 'sous ko-t'; c['l-si-' + x] = 'et ko'; c['l-sv-' + x] = 'et ko'; }
      if (L.rep === false) { down.push('rp', 'rp-' + x); t['s-rn-' + x] = 'lien coupé'; c['s-rn-' + x] = 'sous ko-t'; c['l-r0-' + x] = 'et ko'; }
      // cartes supplémentaires : management, stockage, réplication
      const joint = (prim, ip, ex) => [[prim || '?', ip || '?'], ...ex.map((e) => [e.iface, e.ip || '?'])];
      [['mgmt', n.mgmtIf, n.mgmt, 'mi', 'mip', 'mv', ['l-mi-', 'l-mv-']], ['storage', n.stIf, n.st, 'si', 'sip', 'sv', ['l-si-', 'l-sv-']]]
        .forEach(([r, prim, ip, ki, kip, kv, kl]) => {
          const ex = autres(n, r, prim);
          if (!ex.length) return;
          const j = joint(prim, ip, ex);
          t['s-' + ki + '-' + x] = j.map((e) => e[0]).join(' + '); t['s-' + kip + '-' + x] = j.map((e) => e[1]).join(' · ');
          kl.forEach((k) => { t[k + x] = j.map((e) => e[0]).join(' · '); });
          const hs = ex.filter((e) => e.up === false);
          if (hs.length) { t['s-' + kv + '-' + x] = K.t('{i} coupé', { i: hs.map((e) => e.iface).join(', ') }); c['s-' + kv + '-' + x] = 'sous ko-t'; }
        });
      const r2 = rep2(n);
      if (r2 && r2.bond) {
        // DRBD 8.4 n'a qu'un chemin : les ports sont agrégés sous lui (bond active-backup)
        const m = membresRep(n);
        t['s-ri-' + x] = n.repIf + ' = ' + m.map((e) => e.iface).join(' + '); t['s-rip-' + x] = n.rep || '?';
        if (t['s-rn-' + x] !== 'lien coupé') t['s-rn-' + x] = K.t('port {p} · agrégat active-backup', { p: a.port_drbd });
        t['l-r0-' + x] = m[0].iface;
        if (deuxRep) t['l-r1-' + x] = m[1].iface;
        const hs = m.filter((e) => e.up === false);
        if (m[0].up === false) { c['l-r0-' + x] = 'et ko'; }
        if (m[1].up === false) { down.push('rp2', 'rp2-' + x); c['l-r1-' + x] = 'et ko'; }
        if (hs.length && L.rep !== false) { t['s-rn-' + x] = K.t('{i} coupé, réplication par {j}', { i: hs.map((e) => e.iface).join(', '), j: m.filter((e) => e.up !== false).map((e) => e.iface).join(', ') }); c['s-rn-' + x] = 'sous warn-t'; }
      } else if (r2) {
        t['s-ri-' + x] = (n.repIf || '?') + ' + ' + r2.iface; t['s-rip-' + x] = (n.rep || '?') + ' · ' + (r2.ip || '?');
        if (deuxRep) t['l-r1-' + x] = r2.iface;
        if (r2.up === false) { down.push('rp2', 'rp2-' + x); c['l-r1-' + x] = 'et ko'; t['s-rn-' + x] = K.t('{i} : lien coupé', { i: r2.iface }); c['s-rn-' + x] = 'sous ko-t'; }
      }
    });
    if (cpEtat === 'ko' && !down.includes('rp')) down.push('rp');
    const v = (moi.stIf || '').includes('.') && moi.stIf.split('.')[0] === moi.mgmtIf ? 'vst'
      : (moi.mgmtIf || '').includes('.') && moi.mgmtIf.split('.')[0] === moi.stIf ? 'vmg' : 'port';
    const expl = coupe
      ? ['warn', K.t('Maintenance de {n}', { n: coupe.nom }), K.t('{n} en maintenance — réplication et lien HA coupés volontairement. {a} sert l\'adresse {ip} seul et retient ce qui change ; à la sortie : lien HA d\'abord, resynchronisation ensuite, puis seulement remise en service de {n}.',
        { n: coupe.nom, a: (coupe === moi ? lui : moi).nom, ip: vip }) + ' ' + K.t('Aucune bascule ni alerte à son sujet jusqu\'à sa sortie de maintenance.')]
      : etat === 'panne'
      ? ['ko', K.t('{n} injoignable', { n: lui.nom }), K.t('Plus de nouvelles de {n} par aucun chemin ({l}).', { n: lui.nom, l: chemins(d, lui.nom, d.seen).coupes }) + ' '
        + K.t(moi.role === 'active' ? '{m} sert l\'adresse {ip}.' : '{m} prend le relais après une dizaine de secondes sans nouvelles.', { m: moi.nom, ip: vip })]
      : etat === 'maint'
        ? ['warn', K.t('Maintenance de {n}', { n: souci.nom }), K.t('{a} sert l\'adresse {ip} et retient ce qui change ; au retour de {s}, seules les données modifiées lui sont recopiées.',
          { a: actif.nom, ip: vip, s: souci.nom })]
        : jugement(d, a) ? jugement(d, a)
        : cpEtat === 'ko' ? ['warn', 'Réplication coupée', K.t('{a} sert l\'adresse {ip} et retient ce qui change ; {s} n\'est plus à jour et ne peut pas prendre le relais tant que la réplication n\'est pas revenue (resynchronisation automatique au retour).',
          { a: actif.nom, ip: vip, s: secours.nom })]
        : hbEtat === 'partiel' ? ['warn', 'Chemin de surveillance coupé', K.t('Coupé : {y}. Les deux serveurs se voient encore ({x}) : aucune bascule. Rétablir le réseau coupé.', { x: ch.vus, y: ch.coupes })]
        : ['ok', 'Tout va bien', K.t('{a} est actif et sert l\'adresse {ip}. Chaque écriture est copiée sur {s} avant d\'être confirmée ; {s2} est prêt à prendre le relais.',
          { a: actif.nom, ip: vip, s: secours.nom, s2: secours.nom })];
    // débit actuel de chaque lien (1.9.7) : carte de chaque nœud (ce nœud : daemon.debits, l'autre : son battement)
    // (ce nœud : ses compteurs ; l'autre : ceux de son battement), management et stockage sur l'étiquette de leur câble
    [['a', A], ['b', B]].forEach(([x, n]) => {
      [['l-mi-', 'mgmt'], ['l-mv-', 'mgmt'], ['l-si-', 'storage'], ['l-sv-', 'storage']]
        .forEach(([k, r]) => { if (t[k + x] && c[k + x] !== 'et ko') t[k + x] = avecDebit(t[k + x], debitDe(st, n.nom, r)); });
    });
    // lien HA et réplication, au milieu : les battements passent par la carte de réplication (et le management), donc
    // un seul débit, celui de la carte de réplication de ce nœud ; rien quand le lien est coupé
    // maquette : « ens256 · 405 Mo/s » au-dessus ; coupé : « ens256 · 0 Mo/s » et « — coupé (maintenance) » en rouge
    t['l-rep-d'] = '';
    if (coupe) {
      t['l-rep-d'] = (moi.repIf || '?') + ' · ' + debit(0); c['l-rep-d'] = 'et ko';
      t['l-rep'] = '— ' + K.t('coupé (maintenance)'); c['l-rep'] = 'et ko';
    } else if (cpEtat === 'ok') {
      const o = debitDe(st, moi.nom, 'replication');
      if (o !== null && o !== undefined) { t['l-rep-d'] = (moi.repIf || '?') + ' · ' + debit(o); c['l-rep-d'] = 'et rp'; }
    }
    const live = { etat, var: v, rep1: !/^bond/.test(moi.repIf || '') && !deuxRep, expl, t, c, actif: cote(actif), souci: souci ? cote(souci) : '', hb: hbEtat, cp: cpEtat, down };
    // icône « ouvrir l'interface » à côté du nom de chaque nœud (2026-12-20)
    live.h = {};
    [A, B].forEach((n) => { if (n.mgmt) live.h['c-nom-' + cote(n)] = live.h['s-nom-' + cote(n)] = 'https://' + n.mgmt + '/'; });
    if (a.mode === 'aa') actifActif(st, live, { moi, lui, A, B, cote, etat, souci, coupe });
    const sch = K.haSchema(live);
    barresNoeuds(sch, st, { [A.nom]: 'a', [B.nom]: 'b' });
    return avecEtapes(sch, st);
  }

  /* Actif / actif avec témoin : deux adresses (A = ressource kha, B = khb), chacune vers le nœud qui sert ses données,
     état de la copie de chaque ensemble, témoin (2026-12-20). Nœuds toujours fixes : 01a à gauche, 01b à droite. */
  const NOM_RES = { kha: 'A', khb: 'B' };
  function actifActif(st, live, o) {
    const a = st.agent, d = st.daemon || {}, p = d.peer || {}, R = a.ressources || {}, { moi, lui, A, B, cote } = o, t = live.t, c = live.c;
    const tient = (n, r) => (n === moi ? (R[r] || {}).role === 'active' : n.vivant && !n.coupe && ((p.res || {})[r] || {}).role === 'active');
    const porteur = (r) => [A, B].find((n) => tient(n, r)) || null;
    const vipA = sansPrefixe(a.vip), vipB = sansPrefixe(a.vip_b);
    // adresse de gauche = ressource dont le nœud préféré est 01a (gauche) : pas de liens croisés (2026-12-20)
    const rg = (R.kha || {}).pref === B.nom ? 'khb' : 'kha', rd = rg === 'kha' ? 'khb' : 'kha';
    const vipDe = (r) => (r === 'kha' ? vipA : vipB);
    const pa = porteur(rg), pb = porteur(rd);
    live.mode = 'aa'; live.pa = pa ? cote(pa) : ''; live.pb = pb ? cote(pb) : '';
    live.actif = live.pa || live.pb || 'a';
    const cs = (r) => ((R[r] || {}).drbd || {}).cs, dk = (r, n) => ((R[r] || {}).drbd || {})[n === moi ? 'disk' : 'peer_disk'];
    const toutCopie = ['kha', 'khb'].every((r) => cs(r) === 'Connected');
    const sync = ['kha', 'khb'].map((r) => [r, (R[r] || {}).drbd || {}]).filter(([, x]) => x.sync !== undefined);
    t.vip = vipDe(rg); t['vip-b'] = vipDe(rd);
    t['nom-pa'] = K.t('Adresse du stockage {l}', { l: NOM_RES[rg] }); t['nom-pb'] = K.t('Adresse du stockage {l}', { l: NOM_RES[rd] });
    t['vers-pa'] = pa ? K.t('pointe vers {n}', { n: pa.nom }) : 'personne ne la sert';
    t['vers-pb'] = pb ? K.t('pointe vers {n}', { n: pb.nom }) : 'personne ne la sert';
    c['vers-pa'] = pa ? 'cible' : 'cible ko-t'; c['vers-pb'] = pb ? 'cible' : 'cible ko-t';
    t.cp1 = sync.length ? K.t('Resynchronisation {p}', { p: sync.map(([r, x]) => NOM_RES[r] + ' ' + x.sync + ' %').join(', ') })
      : toutCopie ? 'A et B copiées en temps réel' : K.t('Copie arrêtée : {l}', { l: ['kha', 'khb'].filter((r) => cs(r) !== 'Connected').map((r) => NOM_RES[r]).join(' ' + K.t('et') + ' ') });
    t.cp2 = toutCopie && !sync.length ? 'sur les deux serveurs' : ['kha', 'khb'].map((r) => NOM_RES[r] + ' ' + (cs(r) || K.t('arrêtée'))).join(' · ');
    c.cp1 = toutCopie || sync.length ? 'et' : 'et ko';
    if (!toutCopie) live.cp = 'ko';
    const sert = (n) => ['kha', 'khb'].filter((r) => tient(n, r)).map((r) => NOM_RES[r]);
    [['a', A], ['b', B]].forEach(([x, n]) => {
      const s_ = sert(n);
      const [rl, rc] = !n.vivant ? ['Injoignable', 'ko'] : n.maint ? ['Maintenance', 'warn'] : s_.length ? [s_.length > 1 ? 'Actif pour A et B' : 'Actif', 'ok'] : ['En attente', 'on'];
      t['c-sert-' + x] = rl; c['c-sert-' + x] = 'etat ' + rc; c['c-pt-' + x] = 'pt ' + rc;
      t['s-role-' + x] = rl; c['s-role-' + x] = 'etat ' + rc; c['s-pt-' + x] = 'pt ' + rc;
      const aj = ['kha', 'khb'].map((r) => [r, dk(r, n)]);
      const don = !n.vivant ? ['Injoignable', 'ko-t']
        : aj.every(([r, v]) => v === 'UpToDate' && cs(r) === 'Connected') ? ['A et B à jour', '']
          : [aj.map(([r, v]) => NOM_RES[r] + ' ' + (v === 'UpToDate' ? K.t(cs(r) === 'Connected' || tient(n, r) ? 'à jour' : 'en retard') : (v || '?'))).join(' · '), 'warn-t'];
      t['c-don-' + x] = don[0]; c['c-don-' + x] = 'donnee ' + don[1];
      const vips = [tient(n, 'kha') ? vipA : null, tient(n, 'khb') ? vipB : null].filter(Boolean);
      t['s-pillv-' + x] = vips.length ? vips.join(' · ') : 'aucune adresse';
      t['s-pillab-' + x] = s_.length ? (s_.length > 1 ? '' : K.t('adresse {l}', { l: s_[0] })) : 'reprise si besoin';
      c['s-pill-' + x] = vips.length ? 'pill st' : 'pill attente';
      c['s-pillip-' + x] = vips.length ? 'pill-ip' : 'pill-ip off'; c['s-pillt-' + x] = vips.length ? 'pill-t' : 'pill-t off';
      t['s-dk-' + x] = K.t('Disques HA : {d}', { d: K.t(don[0]) });
    });
    t.acces = 'accès via A ou B';
    // témoin : vu par ce nœud, et ce qu'il dit du partenaire
    const tm = d.temoin || {}, tmMoi = !!tm.ok, tmLui = tm.pair !== null && tm.pair !== undefined && tm.pair < 5;
    live.tm = [tmMoi ? null : cote(moi), tmLui ? null : cote(lui)].filter(Boolean);
    if (!tmMoi && !tmLui) live.tm.push('ko');
    t['tm-ip'] = (a.temoin || '?') + (tmMoi ? '' : ' — ' + K.t('injoignable'));
    c['tm-ip'] = tmMoi ? 'sous' : 'sous ko-t';
    t.tm = !tmMoi ? K.t('injoignable depuis {n}', { n: moi.nom }) : !tmLui ? K.t('ne voit plus {n}', { n: lui.nom }) : 'voit les deux serveurs';
    c.tm = tmMoi && tmLui ? 'sous' : 'sous ko-t';
    t.tm2 = K.t('il départage {a} et {b} si l\'un ne répond plus', { a: A.nom, b: B.nom });
    const qui = (r) => { const n = porteur(r); return n ? n.nom : K.t('personne'); };
    live.expl = o.coupe
      ? ['warn', K.t('Maintenance de {n}', { n: o.coupe.nom }), K.t('{n} en maintenance — réplication et lien HA coupés volontairement. {o} sert {r} seul et retient ce qui change ; à la sortie : lien HA d\'abord, resynchronisation ensuite, puis retour des données de {n}.',
        { n: o.coupe.nom, o: (o.coupe === moi ? lui : moi).nom, r: sert(o.coupe === moi ? lui : moi).join(' ' + K.t('et') + ' ') || '—' }) + ' ' + K.t('Aucune bascule ni alerte à son sujet jusqu\'à sa sortie de maintenance.')]
      : !lui.vivant
      ? ['ko', K.t('{n} injoignable', { n: lui.nom }), K.t('Plus de nouvelles de {n} par aucun chemin ({l}).', { n: lui.nom, l: chemins(d, lui.nom, d.seen).coupes }) + ' '
        + (tmMoi ? (tmLui ? K.t('Le témoin voit encore {l} : {m} ne prend rien (simple coupure de liens).', { l: lui.nom, m: moi.nom })
          : K.t('Le témoin ne le voit plus non plus : {m} reprend ses données après 20 s.', { m: moi.nom })) : K.t('Le témoin ne répond pas non plus : {m} se met en retrait pour ne rien servir en double.', { m: moi.nom }))
        + ' ' + K.t('A → {a}, B → {b}.', { a: qui('kha'), b: qui('khb') })]
      : o.etat === 'maint'
        ? ['warn', K.t('Maintenance de {n}', { n: o.souci.nom }), K.t('{o} sert {r}. Au retour de {n}, seules les données modifiées lui sont recopiées, puis ses données lui reviennent toutes seules.',
          { o: (o.souci === moi ? lui : moi).nom, r: sert(o.souci === moi ? lui : moi).join(' ' + K.t('et') + ' '), n: o.souci.nom })]
        : jugement(d, a) ? jugement(d, a)
        : !toutCopie ? ['warn', 'Réplication coupée', K.t('Chaque nœud garde ce qu\'il sert (A → {a}, B → {b}) et retient ce qui change ; le témoin empêche tout vol de données tant que les deux nœuds sont vivants. Resynchronisation automatique au retour du lien.',
          { a: qui('kha'), b: qui('khb') })]
        : !tmMoi || !tmLui ? ['warn', 'Témoin injoignable', K.t('Rien ne bouge : A → {a}, B → {b}. Sans témoin, une panne d\'un nœud ne serait pas reprise automatiquement.', { a: qui('kha'), b: qui('khb') })]
        : ['ok', 'Tout va bien', K.t('{x} et {y} servent chacun leurs données : A ({va}) → {a}, B ({vb}) → {b}. Chaque écriture est copiée sur l\'autre nœud avant d\'être confirmée ; le témoin {t} voit les deux.',
          { x: A.nom, y: B.nom, va: vipA, a: qui('kha'), vb: vipB, b: qui('khb'), t: a.temoin || '' })];
  }

  /* 3 nœuds sans témoin (2026-12-20) : nœuds fixes dans l'ordre de l'anneau (nœud 1 à gauche), adresse A/B/C vers le
     nœud qui la sert réellement, état de chaque copie, liens coupés, cadres des nœuds en maintenance / injoignables. */
  const RES3 = [['kha', 'A'], ['khb', 'B'], ['khc', 'C']];
  function schemaN3(st) {
    const a = st.agent, d = st.daemon || {}, P = d.peers || {}, vivants = d.peers_alive || {}, seen = d.seen || {};
    const X = ['a', 'b', 'c'];
    const N = (a.nodes || []).map((n, i) => {
      const moi = n.name === a.node, p = P[n.name] || {};
      const res = moi ? Object.fromEntries(Object.entries(a.ressources || {}).map(([r, x]) => [r, { role: x.role, disk: (x.drbd || {}).disk, cs: (x.drbd || {}).cs,
        pdsk: (x.drbd || {}).peer_disk, sync: (x.drbd || {}).sync }])) : (p.res || {});
      const cp = moi ? !!a.coupe_lien : (a.pairs_coupes || []).includes(n.name);
      return { x: X[i], i, nom: n.name, moi, coupe: cp, vivant: moi || cp || !!vivants[n.name], maint: cp || (moi ? a.maintenance : !!p.maint), res: cp && !moi ? {} : res,
        mgmt: n.mgmt_ip, rep: n.rep_ip, roles: (moi ? a.roles : p.roles) || {}, mgmtIf: moi ? a.mgmt_iface : p.mgmt_iface,
        stIf: moi ? a.iface : p.iface, st: sansPrefixe(moi ? a.st_ip : p.st_ip), repIf: moi ? a.rep_iface : p.rep_iface };
    });
    const tient = (n, r) => n.vivant && (n.res[r] || {}).role === 'active';
    const porteur = (r) => N.find((n) => tient(n, r)) || null;
    // état de la copie d'une ressource : vu par un nœud vivant qui la porte (le serveur d'abord)
    const vue = (r) => { const n = porteur(r) || N.find((m) => m.vivant && m.res[r]); return n ? n.res[r] : {}; };
    const t = {}, c = {}, p3 = [], cp3 = [], sync3 = [], s3 = [], down3 = [];
    RES3.forEach(([r, L]) => {
      const n = porteur(r), v = vue(r);
      t['n3-vip-' + L] = sansPrefixe((a.vips || {})[r]);
      t['n3-vers-' + L] = n ? K.t('pointe vers {n}', { n: n.nom }) : 'personne ne la sert';
      c['n3-vers-' + L] = n ? 'cible' : 'cible ko-t';
      if (n) p3.push(L + '-' + n.x);
      if (/Sync/.test(v.cs || '')) { sync3.push(L); t['n3-cp-' + L] = K.t('resynchro {l}', { l: L + (v.sync !== undefined ? ' ' + v.sync + ' %' : '') }); }
      else if (v.cs === 'Connected') t['n3-cp-' + L] = K.t('copie {l}', { l: L });
      else { cp3.push(L); t['n3-cp-' + L] = K.t('copie {l} coupée', { l: L }); }
    });
    const etatCopie = (n, r) => {
      const x = n.res[r] || {};
      if (!x.disk) return '?';
      // copie intacte sans pair joignable : ni prouvée à jour ni en retard (un nœud seul ne peut pas le savoir)
      if (x.disk === 'UpToDate') return x.cs === 'Connected' || tient(n, r) ? 'à jour' : 'non confirmée';
      if (/Inconsistent/.test(x.disk) && /Sync/.test(x.cs || '')) return 'en resynchro' + (x.sync !== undefined ? ' ' + x.sync + ' %' : '');
      return x.disk === 'Outdated' ? 'en retard' : x.disk;
    };
    N.forEach((n) => {
      const own = RES3[n.i], cp = RES3[(n.i + 2) % 3];
      const sert = RES3.filter(([r]) => tient(n, r)).map(([, L]) => L);
      const [rl, rc] = !n.vivant ? ['Injoignable', 'ko'] : n.maint ? ['Maintenance', 'warn'] : sert.length ? [sert.length > 1 ? K.t('Actif pour {l}', { l: sert.join(' ' + K.t('et') + ' ') }) : 'Actif', 'ok'] : ['En attente', 'on'];
      if (!n.vivant) s3.push(n.x + '-panne'); else if (n.maint) s3.push(n.x + '-maint');
      t['c3-nom-' + n.x] = n.nom; t['c3-etat-' + n.x] = rl; c['c3-etat-' + n.x] = 'etat ' + rc; c['c3-pt-' + n.x] = 'pt ' + rc;
      t['s3-nom-' + n.x] = n.nom; t['s3-role-' + n.x] = rl; c['s3-role-' + n.x] = 'etat ' + rc; c['s3-pt-' + n.x] = 'pt ' + rc;
      const e1 = etatCopie(n, own[0]), e2 = etatCopie(n, cp[0]);
      // texte court (cadre du nœud) : le pourcentage de resynchro est déjà sur le lien ; même état → une seule fois
      const court = (e) => e.replace(/ [0-9.]+ %$/, ''), k1 = court(e1), k2 = court(e2);
      const don = !n.vivant ? K.t('Injoignable') : k1 === 'non confirmée' && k2 === 'non confirmée' ? K.t('{o}, copie de {c} à confirmer', { o: own[1], c: cp[1] })
        : k1 === k2 ? K.t('{o} et copie {c} {e}', { o: own[1], c: cp[1], e: K.t(k1) })
        : K.t('{o} {e1} · copie {c} {e2}', { o: own[1], e1: K.t(k1), c: cp[1], e2: K.t(k2) });
      const ok = n.vivant && /à jour/.test(etatCopie(n, own[0])) && /à jour/.test(etatCopie(n, cp[0]));
      t['c3-don-' + n.x] = don; c['c3-don-' + n.x] = 'donnee ' + (n.vivant ? (ok ? '' : 'warn-t') : 'ko-t');
      t['s3-dk-' + n.x] = n.vivant ? K.t('Disques HA : {d}', { d: don }) : 'Disques HA : injoignable'; c['s3-dk-' + n.x] = 'sous ' + (ok ? '' : n.vivant ? 'warn-t' : 'ko-t');
      t['s3-mi-' + n.x] = n.mgmtIf || '?'; t['s3-mip-' + n.x] = n.mgmt || '?'; t['l3-mi-' + n.x] = avecDebit(n.mgmtIf || '?', debitDe(st, n.nom, 'mgmt'));
      t['s3-ri-' + n.x] = n.repIf || '?'; t['s3-rip-' + n.x] = n.rep || '?'; t['l3-ri-' + n.x] = avecDebit(n.repIf || '?', debitDe(st, n.nom, 'replication'));
      const vl = (i) => (String(i || '').includes('.') ? 'VLAN ' + i.split('.')[1] : '');
      t['s3-sv-' + n.x] = vl(n.stIf) || (n.stIf && n.stIf === n.mgmtIf ? 'même port' : n.mgmtIf && n.mgmtIf.includes('.') ? 'sans VLAN' : 'port séparé');
      t['s3-mv-' + n.x] = vl(n.mgmtIf);
      t['s3-si-' + n.x] = n.stIf || '?'; t['s3-sip-' + n.x] = n.st || '?'; t['l3-si-' + n.x] = avecDebit(n.stIf || '?', debitDe(st, n.nom, 'storage'));
      const vips = RES3.filter(([r]) => tient(n, r)).map(([r]) => sansPrefixe(a.vips[r]));
      t['s3-pillv-' + n.x] = vips.length ? vips.join(' · ') : 'aucune adresse';
      t['s3-pillt-' + n.x] = sert.length === 1 ? K.t('adresse {l}', { l: sert[0] }) : sert.length ? '' : 'reprise si besoin';
      c['s3-pill-' + n.x] = vips.length ? 'pill st' : 'pill attente';
      c['s3-pillip-' + n.x] = vips.length ? 'pill-ip' : 'pill-ip off'; c['s3-pillt-' + n.x] = vips.length ? 'pill-t' : 'pill-t off';
      // liens coupés : interface d'un rôle arrêtée (câble débranché) ; nœud injoignable : tous ses liens
      const bas = (role) => !n.vivant || (n.roles[role] || []).some((e) => e.up === false);
      [['mg', 'mgmt'], ['rp', 'replication'], ['st', 'storage']].forEach(([k, role]) => { if (bas(role)) down3.push(k + '-' + n.x); });
    });
    const moi = N.find((n) => n.moi) || N[0];
    const vu = (x) => (x === null || x === undefined ? K.t('jamais') : x + ' s');
    t['n3-surv'] = K.t('{m} voit {l}', { m: moi.nom, l: N.filter((n) => !n.moi).map((n) => {
      const s = seen[n.nom] || {}, x = { n: n.nom, r: vu(s.repl), g: vu(s.mgmt), s: vu(s.st) };
      return 'st' in s ? K.t('{n} il y a {r} (réplication) · {g} (management) · {s} (stockage)', x) : K.t('{n} il y a {r} (réplication) · {g} (management)', x);
    }).join(' ; ') });
    t['n3-quorum'] = K.t('Majorité : {n} nœud(s) sur 3 se voient ; un nœud seul gèle ses écritures et lâche ses adresses.', { n: 1 + N.filter((n) => !n.moi && n.vivant).length });
    // schémas réunis (1.9.7) : progression des resynchronisations sous le raccordement (vide sinon)
    t['n3-sync'] = sync3.map((L) => t['n3-cp-' + L]).join(' · ');
    t['c3-mg'] = a.mgmt_net || '';
    t['c3-rp-net'] = a.rep_net || '';
    t['c3-rp'] = 'non routé';
    t['c3-st'] = reseau(a.vip);
    const sansSt = N.filter((n) => !n.moi).map((n) => [n.nom, chemins(d, n.nom, seen[n.nom]).sans]).filter((x) => x[1]);
    t['surv3'] = Object.values(d.chemins || {}).length && !sansSt.length
      ? K.t('Surveillance : le stockage ({s}) juge le service, la réplication ({r}) juge la copie, le management ({m}) alerte.', { r: moi.repIf || '?', m: moi.mgmtIf || '?', s: moi.stIf || '?' })
      : K.t('Surveillance par deux chemins entre les trois nœuds : la réplication ({r}) et le management ({m}).', { r: moi.repIf || '?', m: moi.mgmtIf || '?' })
        + (sansSt.length ? ' ' + K.t('Chemin du stockage absent : {x}.', { x: sansStockage(sansSt[0][1], sansSt[0][0]) }) : '');
    t['t-setup'] = 'Raccordement'; t['t-setup2'] = 'cluster ' + a.cluster;
    const morts = N.filter((n) => !n.vivant), maints = N.filter((n) => n.vivant && n.maint);
    const qui = RES3.map(([r, L]) => L + ' → ' + ((porteur(r) || {}).nom || K.t('personne'))).join(', ');
    const expl = morts.length > 1 ? ['ko', 'Deux nœuds injoignables', K.t('{m} est seul : sans majorité il ne sert rien (écritures gelées, adresses lâchées) plutôt que de risquer des données divergentes. Il reprend dès qu\'un autre nœud revient.', { m: moi.nom }) + ' ' + qui + '.']
      : morts.length ? ['ko', K.t('{n} injoignable', { n: morts[0].nom }), K.t('Plus de nouvelles de {n} par aucun chemin ({l}).', { n: morts[0].nom, l: chemins(d, morts[0].nom, seen[morts[0].nom]).coupes }) + ' '
        + K.t('Les deux autres nœuds ont la majorité : son voisin reprend ses données s\'il en a la copie à jour.') + ' ' + qui + '.']
      : maints.length ? ['warn', K.t('Maintenance de {n}', { n: maints.map((n) => n.nom).join(' ' + K.t('et') + ' ') }), K.t('Ses données sont servies par son voisin. Au retour, seules les données modifiées lui sont recopiées, puis ses données lui reviennent toutes seules.') + ' ' + qui + '.']
      : jugement(d, a) ? jugement(d, a)
      : cp3.length ? ['warn', K.t('Copie coupée : {l}', { l: cp3.join(', ') }), K.t('Chaque nœud garde ce qu\'il sert ({q}) et retient ce qui change ; resynchronisation automatique au retour du lien.', { q: qui })]
      : sync3.length ? ['warn', K.t('Resynchronisation {p}', { p: sync3.join(', ') }), K.t('Les copies se remettent à jour ; tant qu\'une copie n\'est pas à jour, son nœud ne peut pas reprendre ces données.') + ' ' + qui + '.']
      : ['ok', 'Tout va bien', K.t('Chaque nœud sert ses données ({l}). Chaque écriture est copiée sur le nœud voisin avant d\'être confirmée ; les trois se surveillent.',
        { l: RES3.map(([r, L]) => L + ' ' + sansPrefixe(a.vips[r]) + ' → ' + ((porteur(r) || {}).nom || '?')).join(', ') })];
    // raccordement : stockage en VLAN sur le port du management (vst), management en VLAN sur le port du stockage
    // (vmg), sinon ports séparés ; d'après les interfaces de ce nœud (« lien.numéro » = VLAN créé par kstore)
    const lien = (i) => String(i || '').split('.')[0];
    const varN3 = a.iface === a.mgmt_iface ? 'vst'
      : a.iface && a.iface.includes('.') && lien(a.iface) === lien(a.mgmt_iface) ? 'vst'
      : a.mgmt_iface && a.mgmt_iface.includes('.') && lien(a.mgmt_iface) === lien(a.iface) ? 'vmg' : 'port';
    const hl = {};
    N.forEach((n) => { if (n.mgmt) hl['c3-nom-' + n.x] = hl['s3-nom-' + n.x] = 'https://' + n.mgmt + '/'; });
    const nc = N.filter((n) => n.coupe);
    const expl2 = nc.length ? ['warn', K.t('Maintenance de {n}', { n: nc.map((n) => n.nom).join(' ' + K.t('et') + ' ') }),
      K.t('{n} en maintenance — réplication et lien HA coupés volontairement. Ses données sont servies par son voisin ; à la sortie : lien HA d\'abord, resynchronisation ensuite, puis retour de ses données.', { n: nc.map((n) => n.nom).join(' ' + K.t('et') + ' ') }) + ' ' + qui + '. ' + K.t('Aucune bascule ni alerte à son sujet jusqu\'à sa sortie de maintenance.')] : expl;
    const sch = K.haSchema({ etat: 'ok', mode: 'n3', var: varN3, expl: expl2, t, c, p3, cp3, sync3, s3, down3, actif: 'a', hb: 'ok', cp: 'ok', h: hl });
    barresNoeuds(sch, st, Object.fromEntries(N.map((n) => [n.nom, n.x])));
    return avecEtapes(sch, st);
  }

  /* Étapes de la dernière entrée / sortie de maintenance (demande du 2026-12-24) : affichées sous les deux
     schémas tant que la procédure tourne, a échoué ou que le nœud est en maintenance. */
  const ETAPE = {
    entree: { bascule: 'Bascule des données vers l\'autre nœud', replication: 'Réplication coupée proprement', lien: 'Lien HA coupé proprement' },
    sortie: { lien: 'Lien HA rétabli et cohérence vérifiée', synchro: 'Resynchronisation jusqu\'à UpToDate/UpToDate', activation: 'Nœud remis en service' },
    arret: { services: 'Services du cluster arrêtés' },
    reprise: { reprise: 'Cluster remis en service par ce nœud' },
  };
  const SENS = { entree: 'Entrée en maintenance', sortie: 'Sortie de maintenance', arret: 'Arrêt du cluster', reprise: 'Remise en service du cluster' };
  const ETAT_ETAPE = { attente: ['à faire', 'off'], encours: ['en cours', 'warn'], fait: ['fait', 'ok'], echec: ['échec', 'ko'] };
  function avecEtapes(el, st) {
    const a = st.agent, pr = (st.daemon || {}).proc || {};
    if (!pr.sens || !(pr.etapes || []).length) return el;
    const recent = !pr.fin || pr.erreur || a.maintenance || Date.now() / 1000 - pr.fin < 120;
    if (!recent) return el;
    const hm = (t) => (t ? new Date(t * 1000).toLocaleTimeString(K.locale()) : '');
    const bloc = () => h('div', { class: 'ha-etapes' + (pr.erreur ? ' ko' : pr.fin ? ' ok' : ' warn') },
      h('b', {}, K.t(SENS[pr.sens] || pr.sens) + ' — ' + a.node + (pr.fin ? (pr.erreur ? ' — ' + K.t('échec') : ' — ' + K.t('terminée')) : ' — ' + K.t('en cours'))),
      h('ol', {}, ...(pr.etapes || []).map((e) => {
        const [lib, cl] = ETAT_ETAPE[e.etat] || [e.etat, 'off'];
        return h('li', { class: 'et-' + cl }, h('span', { class: 'pt-' + cl }),
          h('span', { class: 'et-lib' }, K.t(((ETAPE[pr.sens] || {})[e.id]) || e.id)),
          h('span', { class: 'et-etat' }, K.t(lib) + (e.t ? ' · ' + hm(e.t) : '')),
          e.detail ? h('span', { class: 'et-detail mono' }, e.detail) : null);
      })));
    el.querySelectorAll('.explication').forEach((b) => b.parentNode.insertBefore(bloc(), b));
    return el;
  }

  /* Ce kstore est le témoin d'un ou plusieurs clusters actif / actif : nœuds vus, dernier contact, retrait. */
  function carteTemoin(w) {
    const lignes = [];
    Object.entries(w.clusters || {}).forEach(([cl, x]) => Object.keys(x.nodes).forEach((n) => lignes.push({ cl, n, vu: x.nodes[n], ip: x.adresses[n] })));
    const retirer = (cl) => K.confirmDanger(K.t('Retirer le témoin du cluster {c}', { c: cl }), 'Le cluster perd son 3e vote : une panne d\'un nœud ne serait plus reprise automatiquement.', cl,
      async () => { await K.del('/api/ha/temoin/' + encodeURIComponent(cl)); K.refresh(); });
    const carte = K.card(K.t('Témoin — service {s}, UDP {p}', { s: w.service || '?', p: w.port }), K.table([
      { label: 'Cluster', key: 'cl' }, { label: 'Nœud', key: 'n' }, { label: 'Adresse', render: (e) => mono(e.ip || '—') },
      { label: 'Dernier contact', render: (e) => (e.vu === null ? K.badge('jamais', 'warn') : e.vu < 5 ? K.badge(K.t('il y a {n} s', { n: e.vu }), 'ok') : K.badge(K.t('il y a {n} s', { n: e.vu }), 'danger')) },
      { label: '', render: (e, i) => (K.can('admin') && lignes.findIndex((x) => x.cl === e.cl) === lignes.indexOf(e) ? K.btn('Retirer', () => retirer(e.cl), 'btn-ghost btn-sm', {}, 'trash-2') : h('span')) }],
    lignes, { compact: true, empty: 'Aucun cluster.' }), null, 'eye');
    carte.style.marginBottom = '16px';   // écart avec le schéma qui suit (propriété CSSOM, admise par la CSP)
    return carte;
  }

  /* Cluster actif / passif existant → actif / actif : 2e disque (effacé), adresse B, témoin. Sur les deux nœuds. */
  function versActifActif(a, disks, desired) {
    const libres = K.freeDisks(disks, desired);
    if (!libres.length) { K.toast('Aucun disque libre : il faut un 2e disque vierge, de même taille sur les deux nœuds.', 'warn', 8000); return; }
    K.wizard({
      title: 'Passer en actif / actif', icon: 'split', tone: 'system', ctx: { vip_b: '', temoin: '' },
      steps: [
        { title: 'Adresses', lead: K.t('Les données actuelles (A, adresse {ip}) restent sur le nœud qui les sert. Un 2e ensemble (B) est créé, servi par l\'autre nœud sur sa propre adresse. Même saisie sur les deux nœuds.', { ip: a.vip }), render: (c) => {
          c._vb = K.input({ value: c.vip_b, placeholder: '10.0.30.31', spellcheck: 'false' });
          c._tm = K.input({ value: c.temoin, placeholder: '10.0.0.33', spellcheck: 'false' });
          return K.form(K.field('Adresse B', c._vb, K.t('Dans le réseau de stockage de {ip}.', { ip: a.vip })),
            K.field('Adresse du témoin', c._tm, 'Adresse de management d\'un 3e kstore, configuré ensuite en « Témoin » avec le jeton d\'appairage.'));
        }, collect: (c, back) => {
          c.vip_b = c._vb.value.trim(); c.temoin = c._tm.value.trim();
          if (back) return;
          if (!IPV4.test(c.vip_b) || !dansReseau(c.vip_b, a.vip)) return K.t('Adresse B : IPv4 du réseau de {r} attendue.', { r: reseau(a.vip) });
          if (!IPV4.test(c.temoin)) return 'Adresse du témoin : IPv4 attendue.';
        } },
        { title: 'Disque B', lead: 'Disque vierge dédié aux données B, de même taille que celui du partenaire. Son contenu sera effacé.', render: (c) => {
          c._d = K.choices(libres.map((x) => ({ value: x.byid, icon: 'hard-drive', tone: 'disks', title: x.name + ' — ' + K.bytes(x.size), text: x.byid })), c.disk_b || libres[0].byid);
          return c._d;
        }, collect: (c) => { c.disk_b = c._d.val(); } },
        { title: 'Récapitulatif', lead: 'Les données A ne sont pas touchées ; le disque B est effacé.', render: (c) => K.summary([
          ['Données A', h('span', {}, mono(a.vip), ' — restent sur ', a.role === 'active' ? a.node : a.peer)],
          ['Données B', h('span', {}, mono(c.vip_b + '/' + a.vip.split('/')[1]), ' — servies par ', a.role === 'active' ? a.peer : a.node)],
          ['Témoin', mono(c.temoin + ':7796')], ['Disque B (effacé)', mono(c.disk_b)]]) }],
      finish: [{ label: 'Passer en actif / actif', kind: 'btn-danger-fill', icon: 'split', action: (c) => {
        const dk = c.disk_b.split('/').pop();
        K.confirmDanger(K.t('Effacer {d}', { d: dk }), 'Toutes les données de ce disque seront perdues.', dk, async (_n, totp) => {
          const r = await K.post('/api/ha/actif-actif', { params: { disk_b: c.disk_b, vip_b: c.vip_b, temoin: c.temoin }, confirm: [c.disk_b], totp: totp || undefined });
          await K.watchJob(r.job, 'Actif / actif', { icon: 'split' });
          K.refresh();
        });
        return false;
      } }],
    });
  }

  /* Maintenance par étapes (2026-12-24) : entrée / sortie (la procédure tourne dans le démon, ses étapes s'affichent
     sous les schémas), « Arrêter le cluster » sur le dernier nœud en service quand tous les autres sont en
     maintenance (bug 6). 1.9.7 : un bouton par
     nœud, libellé avec son nom, confirmation par la saisie du nom (bouton Copier) ; un autre nœud est commandé par le
     démon kstore-ha (canal signé). Entrée : synchro coupée proprement puis lien HA ; sortie : lien HA, synchro, puis
     réactivation. */
  const nomNoeud = (n) => h('span', { class: 'nocase' }, n);
  // en-tête de la page HA : rangée de boutons de même taille, alignés, qui passent à la ligne proprement (1.9.7)
  const enTete = (...x) => { const e = K.pageHead(...x); e.classList.add('ph-ha'); return e; };
  // cluster arrêté : « Remettre le cluster en service » en tête de la rangée ; procédure en cours : rien d'autre
  function boutonsArret(a, d) {
    if (d.en_cours) return [K.btn('Procédure en cours…', () => {}, '', { disabled: true }, 'hourglass')];
    if (!(a.maintenance && a.arret)) return [];
    return [K.btn('Remettre le cluster en service', async () => {
      await K.post('/api/ha/maintenance', { on: false });
      K.toast('Remise en service du cluster lancée.', 'ok', 8000);
      K.refresh();
    }, 'btn-primary', {}, 'circle-check')];
  }
  // « Arrêter le cluster », toujours à droite de la rangée, en rouge ; possible seulement sur le dernier nœud en service
  // (les autres en maintenance coupée) : sinon grisé avec la raison (le démon revérifie)
  function btnArreter(a) {
    const autres = a.mode === 'n3' ? (a.nodes || []).map((n) => n.name).filter((n) => n !== a.node) : [a.peer];
    const tousCoupes = autres.length && autres.every((n) => (a.pairs_coupes || []).includes(n));
    const possible = tousCoupes && !a.maintenance && !a.arret;
    const b = K.btn('Arrêter le cluster', () => K.confirmDanger(K.t('Arrêter le cluster {c}', { c: a.cluster }),
      K.t('{n} est le dernier nœud en service : il cesse de servir les données (adresses, partages, cibles), puis peut être éteint. Au redémarrage, « Remettre le cluster en service » sur {n} d\'abord, puis sortir les autres nœuds de maintenance.', { n: a.node }), a.cluster,
      async (c, totp) => { await K.post('/api/ha/arret', { confirm: c, totp }); K.toast('Arrêt du cluster lancé.', 'warn', 8000); K.refresh(); }),
      'btn-danger btn-fin', possible ? {} : { disabled: true, title: K.t(a.arret ? 'Cluster déjà arrêté' : 'Possible sur le dernier nœud en service : mettez d\'abord les autres nœuds en maintenance') }, 'power');
    return b;
  }
  function notesMaint(el, a, d) {
    // 1.9.7 (schémas réunis : pas d'info en double) : la maintenance d'un nœud est dite une seule fois, dans
    // l'encadré sous le schéma ; les boutons disent quel nœud ils visent
    if (a.arret) el.append(K.note('Cluster arrêté : ce nœud ne sert plus rien et peut être éteint. Ses copies sont les plus récentes : au redémarrage, « Remettre le cluster en service » ici d\'abord.', 'warn'));
    // bug 7 : réplication arrêtée sur un nœud en maintenance sans coupure voulue (procédure interrompue)
    const cs = Object.values(a.ressources || { kha: { drbd: a.drbd } }).map((x) => (x.drbd || {}).cs);
    if (a.maintenance && !a.coupe_repl && !a.arret && !d.en_cours && cs.some((x) => x && x !== 'Connected' && !/Sync/.test(x)))
      el.append(K.note(K.t('Réplication arrêtée ({cs}) sur ce nœud en maintenance, sans coupure voulue : « Sortir de maintenance » la reprend (resynchronisation) avant de remettre le nœud en service.', { cs: cs.join(', ') }), 'warn'));
    const pr = d.proc || {};
    if (pr.erreur && !d.en_cours) el.append(K.note(K.t('{s} : échec — {e}', { s: K.t(SENS[pr.sens] || pr.sens), e: pr.erreur }), 'danger'));
  }

  /* Barre d'icônes de chaque nœud (1.9.7, maquette validée,
     docs/maquettes/ha-actions-par-noeud.html) : en bas de la carte du nœud, sur le schéma « Raccordement ». L'état de
     chaque icône vient de l'API (GET /api/ha → actions, kstore/majcluster.actions_noeuds), calculé avec les règles que
     l'API et le démon revérifient ensuite. ok : disponible ; off : grisée, raison dans l'infobulle ; bloque : rouge,
     pastille « interdit » (l'action couperait le service) ; maintenance : bouton bascule enfoncé en orange. */
  const ICONES_NOEUD = { maint: 'circle-pause', bascule: 'log-in', maj: 'download', reboot: 'rotate-ccw', off: 'power',
    remplacer: 'git-compare-arrows', acces: 'key-round', immuable: 'shield-check' };
  const TITRE_ACTION = { bascule: 'Basculer vers {n}', maj: 'Mettre à jour {n}', reboot: 'Redémarrer {n}', off: 'Éteindre {n}',
    remplacer: 'Remplacer {n}', acces: 'Reprendre les accès de {n}', immuable: 'Système immuable de {n}' };
  const TEXTE_ACTION = {
    maint_on: 'Lien HA rétabli d\'abord, puis resynchronisation de sa copie, puis seulement remise en service.',
    maint: 'Ce qu\'il sert bascule d\'abord sur l\'autre nœud, puis réplication et lien HA coupés proprement.',
    bascule: '{n} reprend l\'adresse du cluster et les services ; {actif} passe en secours. Coupure de quelques secondes.',
    maj: 'Version signée écrite dans l\'emplacement A/B libre, active au prochain redémarrage. Les données restent servies par l\'autre nœud.',
    reboot: 'Il revient en maintenance après le redémarrage ; les données restent servies par l\'autre nœud.',
    off: 'Il faudra le rallumer à la main (console, iDRAC, hyperviseur).',
    remplacer: 'Un nouveau serveur reprend son nom et son rôle ; sa copie est reconstruite depuis l\'autre nœud.',
    acces: 'Comptes, jetons et connexion Keycloak repris d\'une sauvegarde .kbak.',
    immuable: 'Image active, version de repli et contrôle d\'intégrité.',
    image_seule: 'Écrit la nouvelle image sans redémarrer ; {n} sert toujours les données. Le redémarrage sur la nouvelle image se fera quand l\'autre nœud sera revenu.',
    bloque: '{n} a la seule copie à jour : l\'action couperait le service (partages, cibles iSCSI / NVMe).',
  };
  const RAISON_ACTION = {
    sortir: ['warn', 'En maintenance'], entrer: ['ok', 'Disponible'],
    procedure: ['ko', 'Indisponible : procédure de maintenance en cours'],
    un_seul: ['ko', 'Indisponible : un seul nœud à la fois en maintenance ({autre})'],
    copie_pas_a_jour: ['ko', 'Indisponible : les copies ne sont pas à jour'],
    injoignable: ['ko', 'Indisponible : un nœud est injoignable'],
    bascule_mode: ['ko', 'Indisponible : actif / passif seulement (sinon par la maintenance)'],
    deja_actif: ['ko', 'Indisponible : nœud déjà actif'],
    en_maintenance: ['ko', 'Indisponible : {n} est en maintenance'],
    depuis_actif: ['info', 'Se lance depuis l\'interface de {actif}'],
    bascule: ['ok', 'Disponible : copies à jour'],
    en_maintenance_ok: ['ok', 'Disponible : nœud en maintenance'],
    image_seule: ['ok', 'Disponible : sans redémarrage, le service continue'],
    seule_copie: ['ko', 'Bloqué : seule copie à jour'],
    sert: ['ko', 'Bloqué : nœud qui sert les données'],
    maintenance_seulement: ['ko', 'Disponible en maintenance seulement'],
    depuis_autre: ['info', 'Se lance depuis l\'interface de {autre}'],
    remplacer_sert: ['ko', 'Indisponible : nœud qui sert les données'],
    remplacer: ['ok', 'Disponible'],
    remplacer_maint: ['ko', 'Indisponible : mettez d\'abord {n} en maintenance'],
    acces_ici: ['ok', 'Disponible : confirmation par le nom du nœud'],
    ouvre_interface: ['info', 'S\'ouvre dans l\'interface de {n}'],
    immuable_ici: ['ok', 'Disponible'],
    pas_immuable: ['ko', 'Indisponible : Debian classique, sans système immuable'],
    droits: ['ko', 'Réservé aux administrateurs'],
  };
  const ICONE_ETAT = { ok: 'circle-check', warn: 'triangle-alert', ko: 'circle-slash', info: 'info' };
  function texteAction(x) {
    const p = x.p || {};
    const titre = x.id === 'maint' ? K.t(x.pressed ? 'Sortir {n} de maintenance' : 'Mettre {n} en maintenance', p) : K.t(TITRE_ACTION[x.id], p);
    const cq = x.etat === 'bloque' ? K.t(TEXTE_ACTION.bloque, p) : x.raison === 'image_seule' ? K.t(TEXTE_ACTION.image_seule, p)
      : K.t(TEXTE_ACTION[x.id === 'maint' && x.pressed ? 'maint_on' : x.id], p);
    const [cl, st] = RAISON_ACTION[x.raison] || ['info', x.raison || ''];
    return { titre, cq, cl: x.id === 'off' && x.etat === 'ok' ? 'warn' : cl, st: x.id === 'off' && x.etat === 'ok' ? K.t('Confirmation par le nom du nœud') : K.t(st, p) };
  }
  // confirmation et envoi d'une action de nœud : le nœud visé est nommé, l'API et le démon revérifient tout
  function lancerAction(x, n, st) {
    const a = st.agent, d = st.daemon || {}, p = x.p || {};
    const par = (((st.vise || {}).node === n.node ? st.vise.servi_par : null) || []).join(' ' + K.t('et') + ' ') || K.t('l\'autre nœud');
    const msg = (quoi) => h('div', {}, h('p', {}, h('b', {}, K.t('Nœud visé : {n}, en maintenance.', { n: n.node })), ' ', K.t('Les données restent servies par {p}.', { p: par })),
      h('p', {}, K.t(quoi, { n: n.node, p: par })), n.local ? null : h('p', {}, K.t('Commande transmise à {n} par le canal HA signé depuis ce nœud ({m}).', { n: n.node, m: a.node })));
    const envoyer = async (action, c, totp) => {
      const r = await K.post('/api/ha/noeud', { action, node: n.node, confirm: c, totp });
      if (r && r.job) K.watchJob(r.job, K.t('Mise à jour de {n}', { n: n.node }), { icon: 'download' });
      return r;
    };
    const ouvrir = (route) => window.open(n.url + '#/' + route, '_blank', 'noopener');
    switch (x.id) {
      case 'maint':
        if (x.pressed) return K.confirmDanger(K.t('Sortir {n} de maintenance', { n: n.node }),
          K.t('Sortie de maintenance de {n}, dans l\'ordre : lien HA rétabli d\'abord, puis resynchronisation de sa copie, puis seulement remise en service de {n} quand tout est fini.', { n: n.node }), n.node,
          async (c) => {
            await K.post('/api/ha/maintenance', { on: false, node: n.node, confirm: c });
            K.toast(K.t('Sortie de maintenance de {n} lancée : lien HA, resynchronisation, puis remise en service (étapes sous le schéma).', { n: n.node }), 'ok', 8000);
            K.refresh();
          });
        return K.confirmDanger(K.t('Mettre {n} en maintenance', { n: n.node }),
          K.t('{n} passe en maintenance, dans l\'ordre : ce qu\'il sert bascule sur l\'autre nœud, la réplication est coupée proprement, puis le lien HA. Les données restent servies par l\'autre nœud.', { n: n.node }), n.node,
          async (c) => {
            await K.post('/api/ha/maintenance', { on: true, node: n.node, confirm: c });
            K.toast(K.t('Mise en maintenance de {n} lancée : bascule, réplication coupée, lien HA coupé (étapes sous le schéma).', { n: n.node }), 'ok', 8000);
            K.refresh();
          });
      case 'bascule':
        return K.modal(K.t('Basculer vers {n}', { n: n.node }), h('p', {}, K.t(TEXTE_ACTION.bascule, p)),
          [{ label: 'Annuler' }, { label: 'Basculer', kind: 'btn-primary', icon: 'log-in', action: async () => {
            await K.post('/api/ha/switchover'); K.toast(K.t('{p} est actif.', { p: n.node }), 'ok'); K.refresh();
          } }], { icon: 'log-in' });
      case 'maj':
        if (x.raison === 'image_seule') return K.confirmDanger(K.t('Mettre à jour {n} (sans redémarrer)', { n: n.node }),
          h('div', {}, h('p', {}, h('b', {}, K.t('{n} sert seul les données.', { n: n.node })), ' ', K.t(TEXTE_ACTION.image_seule, p)),
            n.local ? null : h('p', {}, K.t('Commande transmise à {n} par le canal HA signé depuis ce nœud ({m}).', { n: n.node, m: a.node }))), n.node,
          async (c, totp) => { await envoyer('update', c, totp); K.toast(K.t('Image écrite sur {n}, sans redémarrage.', { n: n.node }), 'ok', 10000); });
        return st.immuable || !n.local
          ? K.confirmDanger(K.t('Mettre à jour {n} (en maintenance)', { n: n.node }), msg('La nouvelle version signée est écrite dans l\'emplacement A/B libre de {n} (système immuable) ; elle démarre au prochain redémarrage de {n}, retour automatique si elle échoue.'), n.node,
            async (c, totp) => { await envoyer('update', c, totp); K.toast(K.t('Mise à jour de {n} lancée.', { n: n.node }), 'ok', 10000); })
          : K.modal(K.t('Mettre à jour {n} (en maintenance)', { n: n.node }), msg('Tous les paquets disponibles (apt) sont installés sur {n}. Redémarrez-le ensuite si le noyau a changé.'),
            [{ label: 'Annuler' }, { label: 'Mettre à jour', kind: 'btn-primary', icon: 'download', action: async () => { await envoyer('update'); } }], { icon: 'download' });
      case 'reboot':
        return K.confirmDanger(K.t('Redémarrer {n} (en maintenance)', { n: n.node }), msg('{n} redémarre et revient en maintenance ; « Sortir de maintenance » le remet ensuite en service.'), n.node,
          async (c, totp) => { await envoyer('reboot', c, totp); K.toast(K.t('Redémarrage de {n} demandé.', { n: n.node }), 'warn', 15000); });
      case 'off':
        return K.confirmDanger(K.t('Éteindre {n} (en maintenance)', { n: n.node }), msg('Il faudra rallumer {n} à la main (console, iDRAC, hyperviseur).'), n.node,
          async (c, totp) => { await envoyer('poweroff', c, totp); K.toast(K.t('Arrêt de {n} demandé.', { n: n.node }), 'warn', 15000); });
      case 'remplacer': return remplacer(a, d);
      case 'acces': return n.local ? repriseAcces() : ouvrir('ha');
      case 'immuable': return n.local ? (location.hash = '#/immuable') : ouvrir('immuable');
    }
    return null;
  }
  // infobulle au survol et au focus (aria-describedby), dans la carte du schéma ; Échap la ferme
  let nTip = 0;
  function barreNoeud(n, st, hote) {
    const admin = K.can('admin');
    const tb = h('div', { class: 'ntb' + (n.coupe ? ' maint' : ''), role: 'toolbar', 'aria-label': K.t('Actions de {n}', { n: n.node }) });
    const tipDe = (b) => {
      const t = h('div', { class: 'ntip', role: 'tooltip', id: 'ha-tip-' + (++nTip) });
      hote.append(t);
      b.setAttribute('aria-describedby', t.id);
      return t;
    };
    const boutons = [];
    for (const id of ['maint', '|', 'bascule', 'maj', 'reboot', 'off', '|', 'remplacer', 'acces', '>', 'immuable']) {
      if (id === '|') { tb.append(h('span', { class: 'vsep', 'aria-hidden': 'true' })); continue; }
      if (id === '>') { tb.append(h('span', { class: 'grow' })); continue; }
      const x0 = (n.actions || []).find((y) => y.id === id);
      if (!x0) continue;
      // lecteur : tout est grisé, raison « réservé aux administrateurs » (l'API refuse de toute façon)
      const x = admin || ['acces', 'immuable'].includes(id) && !n.local ? x0 : Object.assign({}, x0, { etat: 'off', raison: 'droits' });
      const tx = texteAction(x);
      const b = h('button', { type: 'button', class: 'nb' + (x.danger ? ' danger' : '') + (x.etat === 'bloque' ? ' bloque' : ''), 'aria-label': tx.titre, 'data-id': id },
        K.icon(ICONES_NOEUD[id]), x.etat === 'bloque' ? h('span', { class: 'badge', 'aria-hidden': 'true' }, K.icon('minus')) : null);
      if (x.etat !== 'ok') b.setAttribute('aria-disabled', 'true');
      if (id === 'maint') b.setAttribute('aria-pressed', String(!!x.pressed));
      const t = tipDe(b);
      t.append(h('b', {}, tx.titre), h('span', { class: 'cq' }, tx.cq), tx.st ? h('span', { class: 'st ' + tx.cl }, K.icon(ICONE_ETAT[tx.cl] || 'info'), h('span', {}, tx.st)) : null);
      const montrer = () => {
        hote.querySelectorAll('.ntip.on').forEach((y) => y.classList.remove('on'));
        const hr = hote.getBoundingClientRect(), br = b.getBoundingClientRect();
        t.style.left = '0px'; t.style.top = '0px';
        const w = t.offsetWidth, left = Math.max(8, Math.min(br.left - hr.left + br.width / 2 - 24, hote.clientWidth - w - 8));
        t.style.left = left + 'px'; t.style.top = (br.bottom - hr.top + 10) + 'px';
        t.style.setProperty('--fl', Math.max(10, Math.min(w - 20, br.left - hr.left + br.width / 2 - left - 5)) + 'px');
        t.classList.add('on');
      };
      const cacher = () => t.classList.remove('on');
      b.addEventListener('mouseenter', montrer);
      b.addEventListener('mouseleave', () => { if (document.activeElement !== b) cacher(); });
      b.addEventListener('focus', montrer);
      b.addEventListener('blur', cacher);
      b.addEventListener('keydown', (e) => { if (e.key === 'Escape') cacher(); });
      b.addEventListener('click', () => {
        if (x.etat !== 'ok') { K.toast(tx.st || tx.titre, 'warn', 5000); return; }
        Promise.resolve(lancerAction(x, n, st)).catch(K.err);
      });
      boutons.push(b);
      tb.append(b);
    }
    // une seule tabulation par barre ; flèches gauche / droite, Début / Fin (motif « toolbar » ARIA)
    boutons.forEach((b, i) => { b.tabIndex = i === 0 ? 0 : -1; });
    tb.addEventListener('keydown', (e) => {
      const i = boutons.indexOf(document.activeElement);
      if (i < 0) return;
      const j = { ArrowRight: (i + 1) % boutons.length, ArrowLeft: (i - 1 + boutons.length) % boutons.length, Home: 0, End: boutons.length - 1 }[e.key];
      if (j === undefined) return;
      e.preventDefault(); boutons[i].tabIndex = -1; boutons[j].tabIndex = 0; boutons[j].focus();
    });
    return tb;
  }
  // pose les barres dans les emplacements réservés par le schéma (foreignObject data-ntb="a|b|c" de chaque carte)
  function barresNoeuds(racine, st, cotes) {
    const hote = racine;
    hote.classList.add('avec-ntb');
    for (const n of st.actions || []) {
      const x = cotes[n.node];
      if (!x) continue;
      racine.querySelectorAll('foreignObject[data-ntb="' + x + '"]').forEach((fo) => {
        if (fo.closest('svg') && getComputedStyle(fo.closest('svg')).display === 'none') return;
        K.clear(fo).append(barreNoeud(n, st, hote));
      });
    }
    return racine;
  }

  /* « Mettre à jour le cluster » (1.9.7) : contrôles préalables, plan, essai à blanc, lancement immédiat ou planifié
     dans une fenêtre de maintenance, progression par nœud et journal horodaté (démon kstore-ha, docs/maj-cluster.md). */
  const ETAT_PLAN = { planifie: ['Planifiée', 'info'], en_cours: ['En cours', 'pending'], fini: ['Terminée', 'ok'], arrete: ['Arrêtée', 'danger'], annule: ['Annulée', 'off'] };
  const ETAT_ETAPE_MAJC = { attente: ['En attente', 'off'], encours: ['En cours', 'pending'], fait: ['Fait', 'ok'], echec: ['Échec', 'danger'], sans_objet: ['Sans objet', 'off'] };
  const NOM_CONTROLE = { mode: 'Type de cluster', noeuds: 'Nœuds en service, sans erreur', temoin: 'Témoin', replication: 'Réplication à jour',
    immuable: 'Système immuable', versions: 'Même version partout', mise_a_jour: 'Mise à jour disponible', espace: 'Espace disque', sauvegarde: 'Sauvegarde .kbak', fenetre: 'Fenêtre de maintenance' };
  /* une image (socle ou kstore) par passage sur les deux nœuds : nom de l'image du plan devant ses versions */
  const imageDuPlan = (p) => (p.couche === 'socle' ? K.t('Socle') + ' ' : p.couche === 'appli' ? 'kstore ' : '');
  function tableControles(cs) {
    return K.table([{ label: 'Contrôle', render: (c) => K.t(NOM_CONTROLE[c.id] || c.id) }, { label: 'Résultat', render: (c) => K.pill(c.ok ? 'Passe' : 'Bloque', c.ok ? 'ok' : 'danger') },
      { label: 'Détail', render: (c) => K.t(c.detail) }], cs || [], { compact: true });
  }
  function tablePlan(p, lib) {
    return K.table([{ label: 'Ordre', render: (n) => String(p.ordre.indexOf(n) + 1) }, { label: 'Nœud', render: (n) => nomNoeud(n) },
      { label: 'Rôle', render: (n) => K.t(p.noeuds[n].actif_avant ? 'actif : bascule de l\'adresse du cluster d\'abord' : 'passif d\'abord') },
      { label: 'Version', render: (n) => imageDuPlan(p) + (p.noeuds[n].version_avant || '?') + ' → ' + (p.cible || '?') },
      { label: 'Étapes', render: () => Object.values(lib).map((x) => K.t(x)).join(' › ') }], p.ordre, { compact: true });
  }
  async function dialogueMaj(a) {
    const src = K.select([['github', K.t('GitHub (releases signées)')], ['fichiers', K.t('Fichiers envoyés sur chaque nœud (page Système immuable)')]], 'github');
    const quandR = K.radios('majc-quand', [['maintenant', K.t('Maintenant')], ['fenetre', K.t('Dans une fenêtre de maintenance')]], 'maintenant');
    const deb = K.input({ type: 'datetime-local' }), fin = K.input({ type: 'datetime-local' });
    const zF = h('div', { class: 'form', hidden: true }, K.field('Début de la fenêtre', deb), K.field('Fin de la fenêtre (aucun nœud ne commence après)', fin));
    quandR.addEventListener('change', () => { zF.hidden = quandR.val() !== 'fenetre'; });
    const sortie = h('div');
    const essai = async () => {
      K.clear(sortie).append(K.loading('Contrôles en cours sur les deux nœuds…'));
      const r = await K.post('/api/ha/maj-cluster/essai', { source: src.value });
      K.clear(sortie).append(K.note(r.ok ? 'Essai à blanc : tous les contrôles passent. Rien n\'a été changé.' : 'Essai à blanc : au moins un contrôle bloque, la mise à jour ne commencerait pas. Rien n\'a été changé.', r.ok ? 'ok' : 'danger'),
        tableControles(r.controles), r.plan ? [h('h4', {}, K.t('Plan')), tablePlan(r.plan, r.libelles || LIB_MAJC)] : null);
    };
    const corps = h('div', { class: 'form' },
      K.note('Un nœud à la fois, le passif d\'abord : sauvegarde .kbak, mode maintenance (synchro coupée proprement puis lien HA), nouvelle image signée dans l\'emplacement A/B libre, redémarrage, contrôle de la version et des services, sortie de maintenance (lien HA, synchro, puis réactivation), resynchronisation terminée (UpToDate, 0 octet), clients reconnectés. Pour le nœud actif : bascule contrôlée de l\'adresse du cluster vers le nœud déjà à jour. Arrêt net et alerte au moindre échec.', 'info'),
      K.note('Une image par passage : le socle ou kstore, sur les deux nœuds. S\'il reste une étape, relancer « Mettre à jour le cluster » une fois ce passage terminé.', 'info'),
      K.field('Source de la nouvelle version', src), quandR, zF,
      h('div', { class: 'btn-row' }, K.btn('Essai à blanc', () => essai().catch((e) => { K.clear(sortie); K.err(e); }), '', {}, 'list-checks')), sortie);
    K.modal(K.t('Mettre à jour le cluster {c}', { c: a.cluster }), corps, [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Continuer', kind: 'btn-primary', icon: 'arrow-right', action: () => {
      let fenetre = null;
      if (quandR.val() === 'fenetre') {
        if (!deb.value) { K.toast('Début de la fenêtre attendu.', 'error'); return true; }
        fenetre = { debut: deb.value, fin: fin.value || null };
      }
      K.confirmDanger(K.t('Mettre à jour le cluster {c}', { c: a.cluster }), fenetre ? 'Les contrôles sont refaits à l\'ouverture de la fenêtre ; chaque nœud est mis en maintenance, mis à jour et redémarré à son tour.' : 'Chaque nœud est mis en maintenance, mis à jour et redémarré à son tour ; les données restent servies par l\'autre nœud.', a.cluster,
        async (c, totp) => {
          await K.post('/api/ha/maj-cluster', { confirm: c, totp, source: src.value, fenetre });
          K.toast(fenetre ? 'Mise à jour du cluster planifiée.' : 'Mise à jour du cluster lancée.', 'ok', 8000); K.refresh();
        });
    } }], { icon: 'refresh-ccw', wide: true });
  }
  let LIB_MAJC = {};
  function carteMaj(a, mc) {
    const p = mc && mc.plan;
    if (!p) return null;
    LIB_MAJC = mc.libelles || LIB_MAJC;
    const [et, kind] = ETAT_PLAN[p.etat] || [p.etat, 'off'];
    const admin = K.can('admin');
    const actions = [];
    if (admin && (p.etat === 'planifie' || p.etat === 'en_cours') && !p.arret_demande)
      actions.push(K.btn(p.etat === 'planifie' ? 'Annuler' : 'Arrêter après le nœud en cours', async () => { await K.post('/api/ha/maj-cluster/arreter'); K.refresh(); }, 'btn-danger btn-sm', {}, 'circle-pause'));
    if (admin && ['fini', 'arrete', 'annule'].includes(p.etat))
      actions.push(K.btn('Acquitter', async () => { await K.post('/api/ha/maj-cluster/acquitter'); K.refresh(); }, 'btn-ghost btn-sm', {}, 'check'));
    const etapes = mc.etapes || Object.keys(LIB_MAJC);
    const prog = K.table([{ label: 'Étape', render: (e) => K.t(LIB_MAJC[e] || e) },
      ...p.ordre.map((n) => ({ label: n, render: (e) => { const x = ((p.noeuds[n] || {}).etapes || {})[e] || {}; const [l, k] = ETAT_ETAPE_MAJC[x.etat] || [x.etat, 'off'];
        return h('span', { title: x.detail ? K.t(x.detail) : null }, K.pill(l, k)); } }))], etapes, { compact: true });
    const retour = p.retour && p.retour.possible ? K.note(h('span', {}, h('b', {}, K.t('Retour proposé sur {n} : version {v} (emplacement A/B précédent).', { n: p.retour.noeud, v: imageDuPlan(p) + p.retour.version })), ' ', K.t(p.retour.detail), ' ',
      p.retour.noeud === a.node && admin ? K.btn(K.t('Revenir à {v}', { v: p.retour.version }), () => K.confirmDanger(K.t('Revenir à {v} sur {n}', { v: p.retour.version, n: a.node }),
        K.t('{n} redémarre sur la version {v} (une fois) et reste en maintenance ; « Sortir de maintenance » ensuite.', { n: a.node, v: p.retour.version }), a.node,
        async (c, preuve) => { await K.post('/api/socle/basculer', { couche: p.retour.couche || p.couche, version: p.retour.version, confirm: c, ...preuve }); K.toast('Redémarrage sur la version précédente demandé.', 'warn', 15000); }, { root: true }), 'btn-danger btn-sm', {}, 'rotate-ccw') : null), 'warn') : null;
    const fen = p.fenetre ? K.t('fenêtre du {d}', { d: quand(p.fenetre.debut) }) + (p.fenetre.fin ? ' ' + K.t('au {f}', { f: quand(p.fenetre.fin) }) : '') : K.t('immédiate');
    const journalT = K.table([{ label: 'Heure', render: (e) => quand(e.t) }, { label: 'Nœud', render: (e) => nomNoeud(e.n) },
      { label: 'Événement', render: (e) => (e.niveau === 'erreur' ? h('b', { class: 'danger-txt' }, K.t(e.msg)) : K.t(e.msg)) }],
      (p.journal || []).slice().reverse(), { compact: true, empty: 'Journal vide.' });
    return K.card(K.t('Mise à jour du cluster : {d} → {c}', { d: imageDuPlan(p) + (p.depart || '?'), c: p.cible || '?' }), h('div', {},
      K.summary([['État', K.pill(et, kind)], ['Ordre', p.ordre.join(' → ')], ['Planification', fen], ['Lancée par', p.par], ['Source', p.source ? K.t('fichiers envoyés') : 'GitHub']]),
      p.erreur ? K.note(h('b', {}, K.t(p.erreur)), p.etat === 'arrete' ? 'danger' : 'info') : null,
      p.arret_demande && p.etat === 'en_cours' ? K.note('Arrêt demandé : le nœud en cours finit son cycle, le suivant ne commencera pas.', 'warn') : null,
      retour, h('h4', {}, K.t('Progression par nœud')), prog, h('h4', {}, K.t('Journal')), journalT), actions, 'refresh-ccw');
  }

  // retirer un nœud (perdu ou en maintenance) et préparer son remplaçant : jeton à coller sur la machine neuve
  function remplacer(a, d) {
    const n3 = a.mode === 'n3';
    const cands = n3 ? (a.nodes || []).filter((x) => x.name !== a.node && (!(d.peers_alive || {})[x.name] || ((d.peers || {})[x.name] || {}).maint)).map((x) => x.name)
      : (!d.peer_alive || (d.peer || {}).maint ? [a.peer] : []);
    if (!cands.length) { K.toast('Aucun nœud à retirer : un nœud se retire quand il est perdu (injoignable) ou en maintenance.', 'warn', 8000); return; }
    K.wizard({
      title: 'Remplacer un nœud', icon: 'git-compare-arrows', tone: 'system', ctx: { old: cands[0], name: '', host: '', rep_ip: '', mgmt_ip: '' },
      steps: [
        { title: 'Remplaçant', lead: K.t('Le nœud retiré sort du cluster ; une machine kstore neuve prend sa place et reçoit une copie complète de ses données. À faire sur {q}, avec les mêmes valeurs.', { q: K.t(n3 ? 'chacun des deux nœuds restants' : 'ce nœud') }), render: (c) => {
          c._o = K.choices(cands.map((x) => ({ value: x, icon: 'server', tone: 'system', title: x, text: n3 ? 'nœud retiré' : 'partenaire retiré' })), c.old);
          c._n = K.input({ value: c.name, placeholder: 'kstore-01d', spellcheck: 'false' });
          c._r = K.input({ value: c.rep_ip, placeholder: n3 ? '10.0.21.184' : '10.0.20.33', spellcheck: 'false' });
          c._m = K.input({ value: c.mgmt_ip, placeholder: '10.0.0.184', spellcheck: 'false' });
          return h('div', {}, c._o, K.form(K.field('Nom du remplaçant', c._n, 'Son nom système (page Système) : il doit être le même.'),
            K.field('Adresse de réplication', c._r, 'Dans le réseau de réplication, configurée sur le remplaçant.'),
            K.field('Adresse de management', c._m, 'Adresse de son interface d\'administration.')));
        }, collect: (c, back) => {
          c.old = c._o.val(); c.name = c._n.value.trim(); c.rep_ip = c._r.value.trim(); c.mgmt_ip = c._m.value.trim();
          if (back) return;
          if (!/^[a-z0-9][a-z0-9-]{0,30}$/.test(c.name)) return 'Nom : minuscules, chiffres, tirets.';
          if (!IPV4.test(c.rep_ip) || !IPV4.test(c.mgmt_ip)) return 'Adresses : IPv4 attendues.';
        } },
        { title: 'Récapitulatif', lead: K.t('Les données restent servies par {q} pendant toute l\'opération.', { q: n3 ? K.t('les nœuds restants') : a.node }), render: (c) => h('div', {}, K.summary([
          ['Retiré', mono(c.old)], ['Remplaçant', mono(c.name)], ['Réplication', mono(c.rep_ip)], ['Management', mono(c.mgmt_ip)]]),
          K.note(K.t('Ensuite, sur la machine neuve : Haute disponibilité → Configurer → Rejoindre, avec le jeton affiché ici. Elle reçoit une copie complète ; en actif / passif, si on lui rattache le disque de réplication de l\'ancien nœud et qu\'elle le garde (« Garder le disque »), seulement les blocs modifiés depuis son arrêt.') + (a.mode === 'aa' ? ' ' + K.t('Recollez aussi ce jeton sur le témoin (rôle Témoin) : il doit connaître le nouveau nœud.') : ''), 'info')) }],
      finish: [{ label: 'Retirer et remplacer', kind: 'btn-danger-fill', icon: 'git-compare-arrows', action: (c) => {
        K.confirmDanger(K.t('Retirer {n} du cluster', { n: c.old }), K.t('{n} ne pourra plus revenir tel quel : seule une machine qui rejoint avec le nouveau jeton reprend sa place.', { n: c.old }), c.old, async (_n, totp) => {
          const params = { old: c.old, name: c.name, host: c.name, rep_ip: c.rep_ip, mgmt_ip: c.mgmt_ip };
          const r = await K.post('/api/ha/remplacer', { params, totp: totp || undefined });
          K.modal('Jeton du remplaçant', h('div', {}, K.note(K.t('À coller sur {n} (« Rejoindre un cluster »). Il contient la clé partagée du cluster.', { n: c.name }), 'warn'), h('pre', { class: 'joblog mono' }, r.jeton)), [{ label: 'Fermer' }], { icon: 'key-round' });
          K.refresh();
        });
        return false;
      } }],
    });
  }

  /* Réglages de performance de la réplication DRBD (persistants, recopiés sur le pair, appliqués à chaud). */
  const DRBD_LIB = [
    ['resync_rate_mib', 'resync-rate', 'Débit de départ de la resynchronisation (Mo/s).'],
    ['c_plan_ahead', 'c-plan-ahead', 'Régulateur dynamique, en dixièmes de seconde ; 0 = débit fixe (resync-rate).'],
    ['c_fill_target_mib', 'c-fill-target', 'Données en vol visées par le régulateur (Mo).'],
    ['c_min_rate_mib', 'c-min-rate', 'Débit minimal garanti à la resynchronisation pendant les écritures des clients (Mo/s).'],
    ['c_max_rate_mib', 'c-max-rate', 'Plafond de la resynchronisation (Mo/s).'],
    ['max_buffers', 'max-buffers', 'Tampons de réception (pages de 4 Kio).'],
    ['max_epoch_size', 'max-epoch-size', 'Écritures entre deux barrières.'],
    ['sndbuf_kib', 'sndbuf-size', 'Tampon d\'envoi TCP (Kio) ; 0 = automatique.'],
    ['rcvbuf_kib', 'rcvbuf-size', 'Tampon de réception TCP (Kio) ; 0 = automatique.'],
  ];
  async function reglagesDrbd() {
    const r = await K.get('/api/ha/drbd');
    const inp = {};
    const champs = DRBD_LIB.map(([k, nom, aide]) => {
      inp[k] = K.input({ type: 'number', min: r.bornes[k][0], max: r.bornes[k][1], step: 1, value: r.reglages[k], 'aria-label': nom });
      return K.field(h('code', {}, nom), inp[k], K.t(aide) + ' ' + K.t('Défaut {d}, de {a} à {b}.', { d: r.defauts[k], a: r.bornes[k][0], b: r.bornes[k][1] }));
    });
    const enService = Object.entries(r.actuels || {}).map(([res, v]) => h('div', {}, h('b', {}, res), ' : ',
      h('code', {}, DRBD_LIB.map(([k, nom]) => nom + ' ' + (v[k] || '—')).join(' ; '))));
    const body = h('div', {}, K.note('Valeurs communes au cluster : enregistrées sur ce nœud, recopiées sur le pair avec la configuration et appliquées à chaud (drbdadm adjust), sans coupure. Elles restent après un redémarrage.'),
      h('div', { class: 'form' }, ...champs),
      enService.length ? K.dsection('En service (drbdsetup show)', 'activity', h('div', { class: 'mono' }, ...enService)) : null);
    K.modal('Réglages de la réplication', body, [
      { label: 'Valeurs par défaut', kind: 'btn-ghost', left: true, action: () => { for (const [k] of DRBD_LIB) inp[k].value = r.defauts[k]; return true; } },
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Enregistrer et appliquer', kind: 'btn-primary', icon: 'check', action: async () => {
        const reglages = {};
        for (const [k] of DRBD_LIB) reglages[k] = parseInt(inp[k].value, 10);
        await K.put('/api/ha/drbd', { reglages });
        K.toast('Réglages de la réplication appliqués.', 'ok');
      } }], { icon: 'gauge', wide: true });
  }
  const btnDrbd = () => K.btn('Réglages de la réplication', () => reglagesDrbd().catch(K.err), '', {}, 'gauge');

  /* ------------------------------------------------------------------ contrôle de la réplication (verify-alg)
     Carte de la page : réglage commun au cluster (activé / non activé), valeur en service par ressource, autres nœuds
     (prêt, muet, version précédente), vérification en cours avec son avancement, dernière vérification lancée de ce
     nœud, blocs différents. Le refus du moteur est affiché tel quel (GET /api/ha/drbd/verif, champ « refus »), les
     boutons qu'il interdit sont désactivés. Activer et vérifier : fenêtre de confirmation qui dit ce qui va se
     passer. Désactiver (retrait d'un contrôle de sécurité) : nom du cluster à saisir et ré-authentification, exigée
     par l'API. Vérification relancée trop tôt (moins de 10 min) : refus 429 de l'API affiché tel quel. */
  const NOM_RES_V = { kha: 'A', khb: 'B', khc: 'C' };
  function carteVerif(a, v, admin) {
    const res = Object.keys(v.etats || v.ecarts_kib || {}).sort();
    const plusieurs = res.length > 1;
    const nomR = (r) => (plusieurs ? K.t('Données {l}', { l: NOM_RES_V[r] || r }) : null);
    const lignes = (f) => res.map((r) => h('div', { class: 'hv-ligne' }, nomR(r) ? h('b', {}, nomR(r), ' : ') : null, f(r)));
    const enCours = v.en_cours || [];
    const aJour = (r) => { const e = (v.etats || {})[r] || {}; return e.cs === 'Connected' && e.disk === 'UpToDate' && e.peer_disk === 'UpToDate'; };
    const pretes = res.length > 0 && res.every(aJour);
    const ecarts = res.filter((r) => (v.ecarts_kib || {})[r] > 0);
    const differents = ecarts.filter((r) => aJour(r));
    const autres = Object.entries(v.autres || {}).sort();
    const pairs = autres.map(([n]) => n).join(' ' + K.t('et') + ' ');

    const notes = [];
    if (differents.length) notes.push(K.note(h('div', {},
      h('b', {}, K.t('Des blocs diffèrent entre les deux copies ({o}).', { o: K.bytes(differents.reduce((t, r) => t + v.ecarts_kib[r] * 1024, 0)) })), ' ',
      'Ils sont resynchronisés à la prochaine reconnexion de la réplication : mettre un nœud en maintenance puis l\'en sortir coupe puis rétablit la réplication, et la copie de ce nœud est remise à niveau depuis l\'autre. Choisir le nœud dont la copie est en cause (disque modifié hors ligne, erreur du matériel) ; relancer ensuite une vérification.'), 'danger'));
    if (enCours.length) notes.push(K.note('Vérification en cours : le réglage ne se modifie pas et une autre vérification ne se lance pas avant sa fin.', 'info'));
    else if (v.refus) notes.push(K.note(h('div', {}, h('b', {}, v.alg ? 'Le réglage ne peut pas être modifié pour l\'instant : ' : 'Le contrôle ne peut pas être activé pour l\'instant : '), v.refus), 'warn'));
    else if (!v.porteur) notes.push(K.note('Le contrôle s\'active et se désactive sur le nœud qui porte la configuration (nœud actif, ou celui qui sert les données A) ; le réglage est recopié ici.', 'info'));

    const kv = K.kv([
      ['État', v.alg ? h('span', {}, K.pill('activé', 'ok', 'shield-check'), ' ', h('code', { class: 'mono' }, 'verify-alg ' + v.alg)) : K.pill('non activé', 'off', false)],
      v.alg ? ['En service', lignes((r) => ((v.actuels || {})[r] === v.alg ? h('code', { class: 'mono' }, v.alg) : K.pill('pas encore appliqué', 'warn', false)))] : null,
      autres.length ? ['Autres nœuds', autres.map(([n, ok]) => h('div', { class: 'hv-ligne' }, h('b', {}, n), ' ',
        ok === true ? K.pill('connaît le réglage', 'ok', false) : ok === false ? K.pill('version de kstore précédente', 'warn', false) : K.pill('ne répond pas', 'danger', false)))] : null,
      ['Vérification', enCours.length ? enCours.map((r) => {
        const av = (v.avancement || {})[r] || {};
        const pct = typeof av.pct === 'number' ? av.pct : null;
        return h('div', { class: 'hv-ligne' }, nomR(r) ? h('b', {}, nomR(r), ' : ') : null, pct === null ? K.pill('en cours', 'info', 'hourglass')
          : [K.bar(pct, 'acc'), h('span', {}, K.num(pct, 1) + ' %' + (av.fin ? ' · ' + K.t('fin estimée dans {t}', { t: av.fin }) : ''))]);
      }) : 'aucune en cours'],
      ['Dernière vérification lancée de ce nœud', v.derniere ? quand(v.derniere.t) + (v.derniere.par ? ' · ' + v.derniere.par : '') : 'jamais'],
      ['Blocs différents', res.length ? lignes((r) => {
        const k = (v.ecarts_kib || {})[r];
        if (k === null || k === undefined) return '—';
        if (!k) return K.pill('aucun', 'ok', false);
        return aJour(r) || enCours.includes(r) ? K.pill(K.bytes(k * 1024), 'danger', 'triangle-alert') : K.pill(K.t('{o} à resynchroniser', { o: K.bytes(k * 1024) }), 'info', false);
      }) : '—'],
    ]);

    const activer = () => K.modal('Activer le contrôle de la réplication', h('div', { class: 'form ha-verif' },
      K.note(K.t('Le réglage (verify-alg sha256) est écrit sur ce nœud, recopié sur {p} et appliqué à chaud : la réplication n\'est pas coupée.', { p: pairs || '?' }), 'info'),
      K.note(h('b', {}, 'Avant de faire revenir un nœud à une version de kstore qui ne connaît pas ce réglage, désactiver le contrôle : sinon la réplication est refusée à la reconnexion suivante.'), 'warn')),
      [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Activer le contrôle', kind: 'btn-primary', icon: 'shield-check', action: async () => {
        await K.put('/api/ha/drbd/verif', { alg: 'sha256' });
        K.toast('Contrôle de la réplication activé.', 'ok'); K.refresh();
      } }], { icon: 'shield-check' });
    // retirer un contrôle de sécurité : nom du cluster à saisir + ré-authentification, comme « Forcer l'activation »
    // (PUT /api/ha/drbd/verif avec alg vide exige la ré-authentification ; l'activation, non)
    const desactiver = () => K.confirmDanger('Désactiver le contrôle de la réplication',
      h('div', {}, h('b', {}, K.t('Le contrôle de la réplication du cluster {c} est retiré sur tous les nœuds.', { c: a.cluster })), ' ',
        'Les deux copies ne pourront plus être comparées tant qu\'il n\'est pas réactivé. La réplication n\'est pas coupée.'), a.cluster,
      async (_c, totp) => {
        await K.put('/api/ha/drbd/verif', { alg: '', totp: totp || undefined });
        K.toast('Contrôle de la réplication désactivé.', 'warn'); K.refresh();
      });
    const verifier = () => K.modal('Vérifier la réplication maintenant', h('div', { class: 'form ha-verif' },
      K.note(K.t('Les deux copies des données du cluster {c} sont relues en entier et comparées. Les données restent servies ; la lecture charge les disques et le lien de réplication pendant toute la vérification.', { c: a.cluster }), 'info'),
      K.note('L\'avancement et le résultat (blocs différents) s\'affichent dans cette carte.', 'info')),
      [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Vérifier maintenant', kind: 'btn-primary', icon: 'play', action: async () => {
        await K.post('/api/ha/drbd/verifier', {});
        K.toast('Vérification de la réplication lancée.', 'ok'); K.refresh();
      } }], { icon: 'shield-check' });

    const bloqueReglage = !!v.refus || !v.porteur;
    const pourquoiVerif = !v.alg ? 'Activer d\'abord le contrôle.' : enCours.length ? 'Une vérification est déjà en cours.' : !pretes ? 'Possible seulement quand les copies sont connectées et à jour.' : null;
    const boutons = admin ? h('div', { class: 'btn-row' },
      v.alg ? K.btn('Vérifier maintenant', verifier, 'btn-primary', pourquoiVerif ? { disabled: true, title: pourquoiVerif } : {}, 'play') : null,
      !v.alg ? K.btn('Activer le contrôle', activer, 'btn-primary', bloqueReglage ? { disabled: true } : {}, 'shield-check') : null,
      v.alg ? K.btn('Désactiver le contrôle', desactiver, 'btn-danger', bloqueReglage ? { disabled: true } : {}, 'shield-alert') : null,
      v.alg && pourquoiVerif && !enCours.length ? h('span', { class: 'hv-pourquoi' }, pourquoiVerif) : null) : null;

    return K.card('Contrôle de la réplication', h('div', { class: 'form ha-verif' },
      K.note('Les deux copies des données sont relues bloc par bloc et leurs empreintes SHA-256 comparées. La réplication ne recopie que les blocs qu\'elle sait modifiés : ce contrôle trouve aussi un bloc changé en dehors d\'elle (disque modifié hors ligne, erreur du matériel).'),
      notes, kv, boutons), null, 'shield-check');
  }

  /* ------------------------------------------------------------------ clé du cluster (GET /api/ha/cle, kstore/clecluster.py)
     Le nœud qui lance le renouvellement (« pilote ») donne un code, collé à la main sur chaque autre machine : la clé ne
     passe jamais par le réseau du cluster. Il montre l'avancement ; les autres nœuds montrent leur propre état et
     renvoient vers lui. GET ne rend jamais de secret. La réponse peut attendre une machine lente : la carte se
     remplit seule, avec le dernier relevé en attendant, sans retarder la page. */
  const nomCle = (x) => (x === '@temoin' ? K.t('Témoin') : x);
  const listeCle = (l) => l.map(nomCle).join(', ');
  const ETAPE_CLE = { controle: 'Contrôle des machines', codes: 'Code collé partout', activation: 'Mise en service',
    replication: 'Réplication', confirmation: 'Effacement de l\'ancienne clé' };
  const SITU_CLE = { attente: ['code à coller', 'warn'], posee: ['code reçu', 'info'], active: ['nouvelle clé en service', 'info'],
    confirmee: ['terminé', 'ok'], muet: ['ne répond pas', 'danger'], autre: ['autre renouvellement ouvert', 'danger'] };
  const pillSitu = (s) => { const [l, k] = SITU_CLE[s] || ['pas encore interrogée', 'off']; return K.pill(l, k); };
  const cleOuverte = () => { const v = (K._haCle || {}).v; return !!v && ((v.pilote || {}).etat === 'en_cours' || !!(v.local || {}).phase); };

  /* Code de renouvellement : secret (il contient la future clé), affiché à la demande et jamais gardé dans la page. */
  function montrerCode(code, machines) {
    const pre = h('pre', { class: 'joblog mono cle-code', tabindex: 0, 'aria-label': 'Code de renouvellement' }, code);
    const copier = async () => {
      let ok = false;
      try { await navigator.clipboard.writeText(code); ok = true; } catch (_) {
        const sel = getSelection(); sel.selectAllChildren(pre);
        try { ok = document.execCommand('copy'); } catch (_e) { ok = false; }
      }
      K.toast(ok ? 'Code copié.' : 'Copie impossible : sélectionner le code puis Ctrl+C.', ok ? 'ok' : 'error');
    };
    K.modal('Code de renouvellement', h('div', { class: 'form' },
      h('div', {}, h('b', {}, K.t('À coller sur : {m}.', { m: listeCle(machines) })), ' ',
        'Dans la page Haute disponibilité de la machine : carte « Clé du cluster », « Saisir un code ». La suite est automatique.'),
      pre, h('div', { class: 'btn-row' }, K.btn('Copier le code', copier, 'btn-primary', {}, 'copy')),
      K.note(h('div', {}, h('b', {}, 'Ce code vaut la clé du cluster.'), ' ', 'Ne l\'envoyer ni par mail ni par messagerie : le copier d\'une page à l\'autre.'), 'warn')),
    [{ label: 'Fermer' }], { icon: 'key-round', wide: true });
  }

  /* Lancer et accepter changent la signature des sessions : le rafraîchissement automatique attend la réponse, sinon une
     lecture partie avec l'ancien cookie ramènerait à la page de connexion. */
  async function gesteSession(url, corps) {
    clearTimeout(K._haT);
    await K._haCleP;
    try { return await K.post(url, corps); } finally { K.refresh(); }
  }

  /* La clé privée du certificat est dans les sauvegardes : qui en a une copie et se place sur le réseau peut imiter une
     page de kstore, donc lire le code. Coché par l'administrateur, exigé par le serveur. */
  const certifie = () => K.check('Certificat remplacé et empreinte vérifiée à la console, ou aucune sauvegarde n\'a pu sortir de l\'administration.', false);
  const texteCertificat = () => h('div', { class: 'cle-certificat' }, h('b', {}, 'Vérifier d\'abord le certificat de l\'interface.'), ' ',
    'Une sauvegarde de l\'application contient aussi sa clé privée. Si une copie a pu sortir : remplacer le certificat (Système, puis le témoin à part) et comparer l\'empreinte vue dans le navigateur à celle affichée sur la console de chaque machine.');

  /* Sur une autre machine du cluster, témoin compris : coller le code donné par le nœud qui a lancé le renouvellement. */
  function saisirCode(cluster) {
    const code = h('textarea', { class: 'input mono', rows: 5, spellcheck: 'false', autocomplete: 'off' });
    const nom = K.input({ autocomplete: 'off', spellcheck: 'false' }), totp = K.reauthInput(), cert = certifie();
    K.modal('Saisir un code de renouvellement', h('div', { class: 'form' },
      K.field('Code de renouvellement', code, 'affiché sur le nœud qui a lancé le renouvellement'),
      K.note(texteCertificat(), 'warn'), cert.el,
      K.note('Les autres sessions ouvertes sur cette machine sont fermées.'),
      K.field(K.nomAConfirmer(cluster), nom),
      K.reauthChamp() ? K.field(K.reauthLabel(), totp) : null),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Accepter la nouvelle clé', kind: 'btn-primary', icon: 'key-round', action: async () => {
      if (!code.value.trim()) { K.toast('Coller le code de renouvellement.', 'error'); return true; }
      if (nom.value !== cluster) { K.toast('Le nom saisi ne correspond pas.', 'error'); return true; }
      if (!cert.input.checked) { K.toast('Vérifier d\'abord le certificat, puis cocher la case.', 'error'); return true; }
      await gesteSession('/api/ha/cle/accepter', { certificat: true, code: code.value.trim(), confirm: cluster, totp: K.reauthVal(totp) });
      code.value = ''; K._haCle = null;
      K.toast('Code accepté : la suite est automatique.', 'ok'); K.refresh();
    } }], { icon: 'key-round' });
  }
  const btnSaisir = (cluster, kind = '') => K.btn('Saisir un code', () => saisirCode(cluster), kind, {}, 'key-round');

  /* Jeton d'appairage : il contient la clé du cluster, donc ré-authentification à chaque affichage. */
  const jetonAppairage = (ou) => K.reauth('Afficher le jeton d\'appairage', 'Il contient la clé partagée du cluster.', async (totp) => {
    const r = await K.post('/api/ha/jeton', { totp: totp || undefined });
    K.modal('Jeton d\'appairage', h('div', {}, K.note(ou, 'warn'), h('pre', { class: 'joblog mono' }, r.jeton)), [{ label: 'Fermer' }], { icon: 'key-round' });
  });

  function zoneCle(a, admin) {
    const zone = h('div', { class: 'section' });
    let vu;
    const dessiner = () => {
      const x = K._haCle, s = JSON.stringify(x);
      if (s === vu) return;
      vu = s;
      K.clear(zone).append(carteCle(a, x, admin));
    };
    if (K._haCle) dessiner(); else zone.append(K.card('Clé du cluster', K.loading('Lecture de l\'état de la clé…'), null, 'key-round'));
    K._haCleP = K._haCleP || K.get('/api/ha/cle').then((v) => { K._haCle = { v }; }, (e) => { K._haCle = { erreur: e.detail || e.message }; })
      .finally(() => { K._haCleP = null; });
    K._haCleP.then(dessiner);
    return zone;
  }

  function carteCle(a, x, admin) {
    const titre = (corps) => K.card('Clé du cluster', h('div', { class: 'form ha-verif' }, corps), null, 'key-round');
    if (x.erreur) return titre(K.note(h('div', {}, h('b', {}, 'État de la clé indisponible : '), x.erreur), 'warn'));
    const s = x.v, p = s.pilote, loc = s.local || {}, der = loc.derniere;
    const suite = (r) => { K._haCle = r && r.local ? { v: r } : null; K.refresh(); };
    const nomme = (url, extra) => async (c, totp) => suite(await K.post(url, Object.assign({ confirm: c, totp: totp || undefined }, extra ? extra() : {})));
    const autres = (a.nodes ? a.nodes.map((n) => n.name) : [a.node, a.peer]).filter((n) => n !== s.node).concat(s.temoin ? ['@temoin'] : []);

    const lancer = () => { const cert = certifie(); K.confirmDanger('Renouveler la clé du cluster', h('div', {},
      h('b', {}, K.t('Une nouvelle clé remplace l\'ancienne sur {m}. Le service n\'est pas coupé.',
        { m: listeCle([s.node].concat(autres)) })),
      h('ul', { class: 'cle-liste' },
        h('li', {}, K.t('Un code s\'affiche ensuite. Le coller à la main sur {m} : la clé ne passe pas par le réseau du cluster.', { m: listeCle(autres) })),
        h('li', {}, 'Tant que le code n\'est pas collé partout, le renouvellement peut être annulé ; ensuite il va jusqu\'au bout.'),
        h('li', {}, 'La réplication prend la nouvelle clé sans se déconnecter.'),
        h('li', {}, 'Les jetons d\'appairage déjà copiés ne sont plus acceptés.'),
        h('li', {}, 'Les autres sessions ouvertes sur chaque machine sont fermées.')), texteCertificat(), cert.el), a.cluster,
    async (c, totp) => {
      if (!cert.input.checked) throw new Error(K.t('Vérifier d\'abord le certificat, puis cocher la case.'));
      const r = await gesteSession('/api/ha/cle', { certificat: true, confirm: c, totp: totp || undefined }); suite(r.statut); montrerCode(r.code, autres);
    }); };

    const revoir = () => K.confirmDanger('Afficher le code de renouvellement', 'Ce code vaut la clé du cluster : ne l\'afficher que pour le coller sur une machine du cluster.', a.cluster,
      async (c, totp) => { const r = await K.post('/api/ha/cle/code', { confirm: c, totp: totp || undefined }); montrerCode(r.code, autres.filter((n) => !(p.exclus || []).includes(n))); });

    const annuler = () => K.confirmDanger('Annuler le renouvellement de la clé',
      'La nouvelle clé est retirée des machines où le code a été collé. La clé en service ne change pas.', a.cluster, nomme('/api/ha/cle/annuler'));

    /* oblige : machine à laisser de côté dans tous les cas (le pilote muet, quand on reprend sur un autre nœud) */
    const reprendre = (muets, oblige) => {
      const choix = muets.map((m) => ({ m, c: K.check(nomCle(m), muets.length === 1 || m === oblige, { disabled: muets.length === 1 || m === oblige }) }));
      K.confirmDanger('Terminer sans une machine perdue', h('div', {},
        h('b', {}, 'À n\'utiliser que pour une machine définitivement perdue.'), ' ',
        'Une machine arrêtée pour un moment termine d\'elle-même à son retour.',
        h('div', { class: 'cle-choix', role: 'group', 'aria-label': 'Machines laissées de côté' }, choix.map((x) => x.c.el)),
        h('div', {}, 'La machine laissée de côté devra rejoindre le cluster avec un nouveau jeton d\'appairage (témoin : à déclarer de nouveau).')),
      a.cluster, nomme('/api/ha/cle/reprendre', () => {
        const exclure = choix.filter((x) => x.c.input.checked).map((x) => x.m);
        if (!exclure.length) throw new Error(K.t('Cocher au moins une machine.'));
        return { exclure };
      }));
    };

    const tableau = () => h('div', { class: 'cle-machines' }, K.table([
      { label: 'Machine', render: (l) => h('b', {}, nomCle(l.n)) },
      { label: 'État', render: (l) => h('div', {}, l.exclu ? K.pill('laissée de côté', 'warn') : l.n === s.node && l.situation === 'posee' ? K.pill('code créé ici', 'info') : pillSitu(l.situation), l.erreur ? h('div', { class: 'cle-erreur' }, l.erreur) : null) }],
    [{ n: s.node, situation: loc.phase || (der && der.id === p.id ? 'confirmee' : null) }]
      .concat(Object.entries(p.noeuds || {}).map(([n, d]) => ({ n, situation: d.situation, erreur: d.erreur })),
        (p.exclus || []).map((n) => ({ n, exclu: true }))), { compact: true }));

    // ---- en cours, mené par ce nœud
    if (p && p.etat === 'en_cours') {
      const muets = (s.muets || []).filter((m) => !(p.exclus || []).includes(m));
      const aColler = Object.entries(p.noeuds || {}).filter(([, d]) => d.situation === 'attente').map(([n]) => n);
      const etapes = h('ol', { class: 'cle-etapes' }, (p.etapes || []).map((e) => {
        const bloque = e.etat === 'encours' && (p.attente || (e.id === 'codes' && aColler.length));
        const [lib, cls, ico] = e.etat === 'fait' ? ['fait', 'fait', 'circle-check'] : bloque ? ['en attente', 'bloque', 'triangle-alert']
          : e.etat === 'encours' ? ['en cours', 'encours', 'hourglass'] : ['à venir', '', 'circle-dot'];
        return h('li', { class: cls, 'aria-current': e.etat === 'encours' ? 'step' : null }, K.icon(ico),
          h('div', {}, h('b', {}, ETAPE_CLE[e.id] || e.id), h('span', {}, lib)));
      }));
      return titre([
        K.kv([['État', K.pill('renouvellement en cours', 'info', 'hourglass')], ['Lancé', quand(p.debut) + (p.par ? ' · ' + K.t(p.par) : '')]]),
        etapes,
        aColler.length ? K.note(h('div', {}, h('b', {}, K.t('Code à coller sur : {m}.', { m: listeCle(aColler) })), ' ',
          'Dans la page Haute disponibilité de la machine : carte « Clé du cluster », « Saisir un code ». Le renouvellement continue tout seul quand le code est collé partout.'), 'warn')
          : p.attente ? K.note(h('div', {}, h('b', {}, K.t('En attente depuis {t}.', { t: quand(p.attente_t) })), ' ', p.attente, h('br'),
          'Le service continue. Le renouvellement reprend tout seul dès que la machine répond.'), 'warn') : null,
        tableau(),
        admin ? h('div', { class: 'btn-row' },
          K.btn('Afficher le code', revoir, aColler.length ? 'btn-primary' : '', {}, 'eye'),
          !p.engage ? K.btn('Annuler le renouvellement', annuler, '', {}, 'undo-2') : null,
          p.engage && muets.length ? K.btn('Terminer sans une machine perdue', () => reprendre(muets), 'btn-danger', {}, 'unplug') : null) : null,
        p.engage ? h('p', { class: 'cle-aide' }, 'La nouvelle clé est en service sur au moins une machine : le renouvellement ne s\'annule plus.')
          : muets.length ? h('p', { class: 'cle-aide' }, 'Si une machine qui ne répond pas est perdue : annuler le renouvellement, puis remplacer cette machine.') : null,
      ]);
    }

    // ---- ouvert ici, mené par un autre nœud (ou reprise automatique de ce nœud après un arrêt)
    if (loc.phase) {
      const autre = loc.pilote && loc.pilote !== s.node ? loc.pilote : null;
      const muet = autre && (s.muets || []).includes(autre);
      return titre([
        !autre ? K.note('Reprise automatique du renouvellement sur ce nœud…')
          : muet ? K.note(h('div', {}, h('b', {}, K.t('{n} mène le renouvellement et ne répond pas.', { n: autre })), ' ',
            'S\'il redémarre, il reprend tout seul. S\'il est perdu, terminer sans lui depuis ce nœud.'), 'warn')
            : K.note(h('div', {}, h('b', {}, K.t('Renouvellement mené par {n}.', { n: autre })), ' ', K.t('Suivre l\'avancement sur la page Haute disponibilité de {n}.', { n: autre }))),
        K.kv([['État de ce nœud', pillSitu(loc.phase)], ['Code accepté le', quand(loc.t)]]),
        muet && admin ? h('div', { class: 'btn-row' }, K.btn('Terminer sans une machine perdue', () => reprendre(s.muets, autre), 'btn-danger', {}, 'unplug')) : null]);
    }

    // ---- au repos : dernier résultat, puis de quoi lancer
    const fini = p && p.etat === 'fini' && der && der.id === p.id;
    const recent = p && p.fin && Date.now() / 1000 - p.fin < 86400;
    const rate = p && (p.etat === 'annule' || p.etat === 'echec') && !(der && der.t > p.debut);
    return titre([
      h('p', { class: 'cle-aide' }, 'Cette clé authentifie les machines du cluster entre elles et protège la réplication. La renouveler :'),
      h('ul', { class: 'cle-liste' },
        h('li', {}, 'après une mise à jour depuis une version antérieure à 1.9.13 : les sauvegardes de l\'application faites avant contiennent la clé ;'),
        h('li', {}, 'au départ d\'une personne qui a eu accès au cluster ou à ses sauvegardes ;'),
        h('li', {}, 'au moindre doute sur sa confidentialité.')),
      fini && recent ? K.note(h('div', {}, h('b', {}, 'Clé renouvelée : l\'ancienne n\'est plus acceptée.'), ' ',
        'Il reste à refaire une sauvegarde de l\'application, puis à supprimer les anciennes : ',
        h('a', { href: '#/appbackup' }, 'Sauvegarde de l\'application'), '.'), 'ok') : null,
      fini && (p.exclus || []).length ? K.note(K.t('Terminé sans {m}. Pour revenir : rejoindre le cluster avec un nouveau jeton d\'appairage (témoin : à déclarer de nouveau).', { m: listeCle(p.exclus) }), 'warn') : null,
      rate ? K.note(h('div', {}, h('b', {}, K.t(p.etat === 'annule' ? 'Dernier essai annulé ({d}).' : 'Dernier essai en échec ({d}).', { d: quand(p.fin) })), ' ',
        p.erreur ? [p.erreur, '. '] : null, 'La clé en service n\'a pas changé.'), p.etat === 'annule' ? 'info' : 'danger') : null,
      K.kv([['Dernier renouvellement', der ? quand(der.t) + (der.pilote ? ' · ' + K.t('lancé depuis {n}', { n: der.pilote }) : '') : 'jamais']]),
      fini ? tableau() : null,
      s.refus ? K.note(h('div', {}, h('b', {}, 'Renouvellement impossible pour l\'instant : '), s.refus), 'warn') : null,
      admin ? h('div', { class: 'btn-row' }, K.btn('Renouveler la clé du cluster', lancer, 'btn-primary', s.refus ? { disabled: true, title: s.refus } : {}, 'refresh-ccw'), btnSaisir(a.cluster)) : null,
      admin ? h('p', { class: 'cle-aide' }, 'Renouvellement déjà lancé sur un autre nœud : « Saisir un code » et coller ici celui qu\'il affiche.') : null]);
  }

  /* Page du témoin : une ligne par cluster qu'il départage (clusters[…].cle). Le code se colle aussi ici. */
  function carteCleTemoin(w) {
    const l = Object.entries(w.clusters || {}).filter(([, x]) => x.cle).map(([c, x]) => ({ c, k: x.cle, d: x.cle.phase ? x.cle : x.cle.derniere }));
    if (!l.length) return null;
    return h('div', { class: 'section cle-temoin' }, K.card('Clé du cluster', h('div', { class: 'form ha-verif' },
      h('p', { class: 'cle-aide' }, 'Quand la clé d\'un cluster est renouvelée, coller ici le code affiché sur le nœud qui a lancé le renouvellement.'),
      K.table([{ label: 'Cluster', render: (x) => h('b', {}, x.c) },
        { label: 'État', render: (x) => (x.k.phase ? pillSitu(x.k.phase) : x.d ? pillSitu('confirmee') : K.pill('jamais renouvelée', 'off')) },
        { label: 'Date', render: (x) => (x.d ? quand(x.d.t) : '—') },
        { label: 'Lancé depuis', render: (x) => (x.d || {}).pilote || '—' },
        { label: '', render: (x) => (K.can('admin') && !x.k.phase ? btnSaisir(x.c, 'btn-sm') : null) }], l, { compact: true })), null, 'key-round'));
  }

  /* Bascule automatique impossible : démon de haute disponibilité muet ici ou sur un autre nœud (hors arrêt voulu, jugé par le moteur). */
  /* Les deux nœuds ont pu recevoir des écritures pendant une coupure : rien n'est écarté d'office, l'administrateur choisit la copie. */
  function noteCopies(el, a) {
    const servi = { oui: 'servis', non: 'aucun', doute: 'peut-être servis' };
    for (const [r, x] of Object.entries(a.sb || {})) {
      const noms = Object.keys(x.copies || {});
      const quoi = K.t('Données {l}', { l: ({ kha: 'A', khb: 'B', khc: 'C' })[r] || r });
      const ecrit = (c) => (c.kib == null ? '—' : K.bytes(c.kib * 1024));
      const bloc = (n) => {
        const c = x.copies[n], m = noms.find((y) => y !== n), perdue = x.copies[m] || {};
        return h('div', { class: 'copie' }, h('b', {}, n),
          K.kv([['A servi seul', quand(c.de) + ' → ' + (c.de && !c.a ? K.t('maintenant') : quand(c.a))], ['Clients', K.t(servi[c.clients] || '—')], ['Volume écrit', ecrit(c)]]),
          K.can('admin') ? K.btn(K.t('Garder {n}, perdre {a}', { n, a: m }), () => K.confirmDanger(K.t('Garder la copie de {n}', { n }),
            h('div', { class: 'choix-msg' }, h('p', {}, h('b', {}, K.t('Copie perdue : {a}', { a: m }))),
              h('p', {}, K.t('Ses écritures pendant la coupure sont effacées ({v}). Copier d\'abord les fichiers utiles.', { v: ecrit(perdue) })),
              h('p', {}, K.t('Copie gardée : {n}', { n }))), n,
            async (saisi, totp) => { await K.post('/api/ha/copie', { res: r, garder: n, confirmer: saisi, totp: totp || undefined }); K.refresh(); }), 'btn-danger btn-sm') : null);
      };
      el.append(K.card(K.t('Choisir la copie à garder') + (a.mode === 'ap' ? '' : ' — ' + quoi), h('div', {},
        h('p', {}, K.t('Les deux nœuds ont pu écrire pendant la coupure. Rien n\'est effacé avant votre choix ; la réplication attend.')),
        h('div', { class: 'copies' }, noms.map(bloc))), null, 'triangle-alert'));
    }
  }

  /* Prise de service forcée : la configuration employée et ce qu'elle ne connaît pas, avant la confirmation. */
  async function forcer(titre, arretes, noeud) {
    const p = await K.get('/api/ha/force');
    const noms = (l) => l.map((x) => K.t(x.nom) + ' (' + x.noeud + ')').join(', ');
    const sans = (p.absents || []).map((x) => x.nom);
    K.confirmDanger(titre, h('div', { class: 'choix-msg' },
      h('p', {}, h('b', {}, K.t('Seulement si {p} ne sert plus.', { p: arretes }))),
      h('p', {}, K.t('Ses dernières écritures peuvent manquer ici.')),
      K.kv([['Configuration', p.gen ? K.t('n° {n} du {d}', { n: p.gen.n, d: quand(p.gen.t) }) : K.t('sans numéro')],
        ['Volumes servis', p.volumes.join(', ') || K.t('aucun')],
        sans.length ? [h('b', {}, 'Non servis'), h('b', {}, noms(p.absents))] : null,
        (p.repris || []).length ? ['Repris d\'abord', noms(p.repris)] : null,
        (p.plus_recents || []).length ? ['Plus récent ailleurs', p.plus_recents.map((x) => K.t('{p} : n° {n}', { p: x.noeud, n: x.n })).join(', ')] : null,
        (p.muets || []).length ? ['Sans réponse', p.muets.join(', ')] : null]),
      sans.length ? h('p', {}, K.t('Les volumes non servis ne sont pas effacés.')) : null,
      (p.muets || []).length ? h('p', {}, K.t('Un volume créé récemment peut manquer à cette liste.')) : null), noeud,
    async (_n, totp) => { await K.post('/api/ha/force', { totp: totp || undefined, sans }); K.refresh(); });
  }

  /* Un nœud refuse la configuration en service (plus ancienne, ou un volume y manque sans suppression confirmée) : l'administrateur choisit. */
  const RAISONS_CONFIG = { ancien: 'La configuration en service est plus ancienne que la sienne.', perte: 'La configuration en service ne contient plus tout son stockage.',
    sans_numero: 'La configuration en service vient d\'une ancienne version et ne contient plus tout son stockage.', incomplet: 'Il manque des fichiers à la configuration en service.' };
  function noteConfig(el, a, d) {
    for (const [n, r] of Object.entries(d.config || {})) {
      const l = (r.pertes || []).map((x) => K.t(x)).join(', ');
      const choix = (choixFait, titre, lignes, kind) => K.btn(titre, () => K.confirmDanger(titre, h('div', { class: 'choix-msg' }, lignes.map((x) => h('p', {}, x))), n, async (saisi, totp) => {
        await K.post('/api/ha/config', { noeud: n, choix: choixFait, cles: r.cles || [], confirmer: saisi, totp: totp || undefined }); K.refresh(); }), kind + ' btn-sm');
      el.append(K.card(K.t('Configuration refusée par {n}', { n }), h('div', { class: 'form' },
        K.note(K.t(RAISONS_CONFIG[r.motif] || '') + ' ' + K.t('Rien n\'est effacé avant votre choix.'), 'danger'),
        K.kv([l ? ['Stockage en jeu', l + (r.tronque ? '…' : '')] : null, (r.manque || []).length ? ['Fichiers manquants', r.manque.map((x) => K.t(x)).join(', ')] : null,
          r.ici ? [K.t('Configuration de {n}', { n }), K.t('n° {n} du {d}', { n: r.ici.n, d: quand(r.ici.t) })] : null,
          ['Configuration en service', r.n ? K.t('n° {n} du {d}', { n: r.n, d: quand(r.date) }) : K.t('sans numéro')]]),
        r.tronque ? K.note(K.t('Liste trop longue : choisir depuis la page de {n}.', { n })) : K.can('admin') ? h('div', { class: 'btn-row' },
          choix('garder', K.t('Garder celle de {n}', { n }), [K.t('Le cluster reprend la configuration de {n}.', { n }), K.t('Aucun volume n\'est effacé.')], 'btn-primary'),
          choix('accepter', K.t('Prendre celle en service'), !l ? [h('b', {}, K.t('Perdu : les derniers réglages faits sur {n}.', { n })), K.t('Aucun volume n\'est effacé.')]
            : a.mode === 'ap' ? [h('b', {}, K.t('Plus servi : {l}', { l })), K.t('Les données restent sur le disque.')]
              : [h('b', {}, K.t('Données effacées : {l}', { l })), K.t('Copier d\'abord les fichiers utiles.')], 'btn-danger')) : null), null, 'triangle-alert'));
    }
  }

  function noteBascule(el, a, d) {
    noteCopies(el, a);
    noteConfig(el, a, d);
    if ((a.etat_inconnus || []).length) el.append(K.note(K.t('Sur les disques, mais hors de la configuration : {l}. Rien n\'est effacé. Ne pas confirmer sa suppression sans vérifier l\'autre nœud ou une sauvegarde.', { l: a.etat_inconnus.join(', ') }), 'danger'));
    const b = a.bascule || {};
    const ou = d.error || b.local === false ? K.t('ce nœud') : (b.muets || []).join(', ');
    if (!ou) return;
    el.append(K.note(h('div', {}, h('b', {}, K.t('Bascule automatique arrêtée')), ' ',
      K.t('Le démon de haute disponibilité ne répond plus sur {n} : si un nœud tombe, l\'autre ne prendra pas la suite tout seul.', { n: ou }),
      d.error ? ' ' + K.t('Démon kstore-ha : {e}', { e: K.t(d.error) }) : ''), 'danger'));
  }

  /* ------------------------------------------------------------------ reprise des accès d'un .kbak (1.9.3)
     La haute disponibilité réplique le disque des données, pas la base de l'interface : un nœud qui rejoint le
     cluster n'a ni les comptes (avec leur double authentification), ni les jetons d'API, ni la connexion Keycloak
     de l'ancien nœud. Cette fenêtre les reprend d'un .kbak d'un nœud du même cluster (/api/v1/ha/acces/*), et rien
     d'autre. Proposée à la fin de « Rejoindre un cluster » et sur la page d'un nœud membre. */
  const ROLES_ACCES = { reader: 'Lecture', operator: 'Opérateur', admin: 'Administrateur', vsphere: 'vSphere (stockage)' };
  async function repriseAcces() {
    const st = await K.get('/api/ha');
    const a = st.agent || {};
    const ab = await K.get('/api/v1/appbackup').catch(() => ({}));
    const dests = ((ab.config || {}).destinations || []);
    let fichier = null, applique = false, m = null;
    const choisi = h('div'), sortie = h('div'), liste = h('div');
    const phrase = K.input({ type: 'password', autocomplete: 'off', 'aria-label': K.t('phrase de passe du fichier') });
    const fin = h('input', { type: 'file', accept: '.kbak,application/octet-stream', class: 'input', 'aria-label': K.t('fichier de sauvegarde') });
    const abandonner = () => { if (fichier && !applique) K.post('/api/v1/ha/acces/abandon', { file: fichier }).catch(() => {}); };
    const marque = (f, txt) => { abandonner(); fichier = f; K.clear(choisi).append(K.note(txt, 'ok')); K.clear(sortie); };
    const source = K.choices([{ value: 'file', icon: 'upload', title: 'Fichier', text: 'envoyer le fichier .kbak de l\'ancien nœud depuis ce poste' },
      { value: 'dest', icon: 'hard-drive-download', title: 'Destination', text: dests.length ? 'lire le fichier sur une destination déjà réglée (Administration › Sauvegarde de l\'application)' : 'aucune destination réglée sur ce nœud', disabled: !dests.length }], 'file', () => montre());
    const dsel = dests.length ? K.select(dests.map((d) => [d.id, (d.label || d.id) + ' — ' + d.host]), dests[0].id, { 'aria-label': K.t('Destination') }) : null;
    async function lister() {
      K.clear(liste).append(K.loading('Lecture de la destination…'));
      const fl = await K.post('/api/v1/appbackup/destinations/list', { id: dsel.value });
      K.clear(liste).append(K.table([{ label: 'Fichier', render: (x) => h('code', { class: 'mono' }, x.name) }, { label: 'Machine', render: (x) => x.host },
        { label: 'Version', render: (x) => x.app_version }, { label: 'Taille', render: (x) => (x.size !== undefined ? K.bytes(x.size) : '—') },
        { label: '', render: (x) => K.btn('Choisir', async () => {
          const r = await K.post('/api/v1/appbackup/destinations/fetch', { id: dsel.value, name: x.name });
          marque(r.file, K.t('Fichier lu sur la destination : {n} ({t}).', { n: x.name, t: K.bytes(r.size) }));
        }, 'btn-sm', {}, 'download') }], fl, { compact: true, empty: K.t('Aucun fichier .kbak dans ce dossier.') }));
    }
    const zF = h('div', { class: 'form' }, K.field('Fichier de sauvegarde (.kbak) de l\'ancien nœud', fin));
    const zD = h('div', { class: 'form' }, dsel ? K.field('Destination', dsel) : null, dsel ? h('div', { class: 'btn-row' }, K.btn('Lister les fichiers', lister, '', {}, 'list')) : null, liste);
    function montre() { zF.style.display = source.val() === 'file' ? '' : 'none'; zD.style.display = source.val() === 'dest' ? '' : 'none'; }
    montre();
    fin.addEventListener('change', () => { abandonner(); fichier = null; K.clear(choisi); K.clear(sortie); });
    async function envoyer() {
      if (!fin.files.length) throw new Error(K.t('Choisir un fichier .kbak.'));
      const f = fin.files[0];
      const fd = new FormData();
      fd.append('file', f, f.name);
      const d = await K.envoi('/api/v1/appbackup/upload', fd);
      marque(d.file, K.t('Fichier reçu : {n} ({t}), sauvegarde de {h} du {d}.', { n: f.name, t: K.bytes(d.size), h: d.header.host || '?', d: d.header.created || '?' }));
    }
    async function verifier() {
      if (!fichier) {
        if (source.val() === 'file') await envoyer();
        else throw new Error(K.t('Choisir un fichier dans la liste de la destination.'));
      }
      K.clear(sortie).append(K.loading('Déchiffrement et contrôle du fichier…'));
      let r;
      try { r = await K.post('/api/v1/ha/acces/apercu', { file: fichier, passphrase: phrase.value }); } catch (e) {
        K.clear(sortie).append(K.note(h('div', {}, h('b', {}, K.t('Fichier refusé.')), ' ', K.t(String(e.detail || e.message))), 'danger'));
        return;
      }
      K.clear(sortie).append(apercuAcces(r));
    }
    function apercuAcces(r) {
      const e = r.effets || {}, ac = r.acces || {}, src = r.source_ha || {}, hd = r.header || {};
      const oui = (v) => (v ? K.pill('oui', 'ok') : K.pill('non', 'off'));
      const o = ac.oidc;
      const roles = (x) => Object.entries(x || {}).filter(([, g]) => (g || []).length).map(([rl, g]) => K.t(ROLES_ACCES[rl] || rl) + ' : ' + g.join(', ')).join(' ; ') || '—';
      /* choix élément par élément (revue de sécurité 1.9.3) : seul un jeton homonyme dont la sauvegarde est plus
         récente est coché d'avance (jamais un compte : un mot de passe changé ne laisse pas de date) ; ce qui est absent de ce nœud (peut-être révoqué ou supprimé depuis) est à cocher un par
         un ; un jeton expiré n'est jamais repris. */
      const cases = {};
      const ETATS = { absent: ['absent de ce nœud', 'warn'], plus_recent: ['sauvegarde plus récente', 'ok'], plus_ancien: ['plus récent sur ce nœud', 'off'],
        expire: ['expiré', 'danger'], remplace: ['remplace celle de ce nœud', 'warn'] };
      const effet = (x) => { const [t, k] = ETATS[x.effet.etat] || [x.effet.etat, 'off']; return K.pill(K.t(t), k); };
      const coche = (x, nom) => {
        const i = h('input', { type: 'checkbox', checked: !!x.effet.coche, disabled: !x.effet.selectionnable, 'aria-label': K.t('Reprendre {n}', { n: nom }) });
        cases[x.cle] = i;
        return i;
      };
      const ancien = r.ancien ? K.check(h('b', {}, K.t('Je confirme reprendre des accès vieux de {n} jours : des jetons révoqués ou des comptes supprimés depuis peuvent revenir.', { n: r.age_jours === null || r.age_jours === undefined ? '?' : r.age_jours })), false) : null;
      const age = r.age_jours === null || r.age_jours === undefined ? K.t('inconnu') : K.plural(r.age_jours, 'jour');
      return h('div', { class: 'form' },
        K.dsection('Sauvegarde lue', 'hard-drive-download', K.summary([
          ['Machine d\'origine', h('b', {}, hd.host || '?')],
          ['Nœud d\'origine', K.t('{n} du cluster {c}', { n: src.node || '?', c: src.cluster || '?' })],
          ['Date', h('b', {}, (hd.created ? K.date(hd.created) : '—'))], ['Âge', r.ancien ? K.pill(age, 'warn') : h('b', {}, age)],
          ['Version de kstore', hd.version || '—'],
          ['Empreinte du fichier (SHA-256)', h('code', { class: 'mono' }, String(r.sha256 || '').slice(0, 16) + '…')],
          ['Ce nœud', K.t('{n} du cluster {c}', { n: (r.local_ha || {}).node || '?', c: (r.local_ha || {}).cluster || '?' })]])),
        r.ancien ? K.note(h('div', {}, h('b', {}, K.t('Sauvegarde de plus de {n} jours.', { n: r.age_max || 30 })), ' ',
          K.t('Les accès révoqués depuis (jeton retiré, compte supprimé, mot de passe changé) y sont encore : ne cochez que ce qui doit revenir.')), 'warn') : null,
        K.dsection('Comptes de l\'interface', 'users', K.table([
          { label: 'Reprendre', render: (x) => coche(x, x.username) },
          { label: 'Identifiant', render: (x) => h('code', { class: 'mono' }, x.username) },
          { label: 'Rôle', render: (x) => K.t(ROLES_ACCES[x.role] || x.role) },
          { label: 'Double authentification', render: (x) => oui(x.totp) },
          { label: 'Sur ce nœud', render: effet }], ac.comptes || [], { compact: true, empty: K.t('Aucun compte local dans la sauvegarde.') }),
        (e.comptes_gardes || []).length ? K.note(K.t('Gardés tels quels sur ce nœud (absents de la sauvegarde) : {l}.', { l: e.comptes_gardes.join(', ') })) : null),
        K.dsection('Jetons d\'API', 'key-round', K.table([
          { label: 'Reprendre', render: (x) => coche(x, x.name) },
          { label: 'Nom', render: (x) => h('code', { class: 'mono' }, x.name) },
          { label: 'Rôle', render: (x) => K.t(ROLES_ACCES[x.role] || x.role) },
          { label: 'Créé', render: (x) => K.date(x.created) },
          { label: 'Expire', render: (x) => K.date(x.expires) },
          { label: 'Sur ce nœud', render: effet }],
        ac.jetons || [], { compact: true, empty: K.t('Aucun jeton d\'API dans la sauvegarde.') }),
        K.note(K.t('Un jeton absent de ce nœud a peut-être été révoqué depuis la sauvegarde : ne le cocher que s\'il doit encore servir. Chaque jeton repris garde sa valeur (vCenter, scripts).'))),
        K.dsection('Connexion Keycloak (OIDC)', 'shield-check', o ? h('div', {}, K.summary([
          ['Reprendre', coche(o, 'Keycloak')],
          ['État', o.enabled ? K.pill('activée', 'ok') : K.pill('désactivée', 'off')],
          ['Émetteur', h('code', { class: 'mono' }, o.issuer || '—')], ['Client', h('code', { class: 'mono' }, o.client_id || '—')],
          ['Mappage des rôles', roles(o.roles)],
          ['Secret du client', o.secret_set ? K.t('présent (jamais affiché)') : K.t('absent')],
          ['URL publique', K.t('celle de ce nœud, gardée : {u}', { u: e.public_url_gardee || '—' })]]),
        K.note(h('div', {}, h('b', {}, K.t('Émetteur repris : {i}.', { i: o.issuer || '—' })), ' ',
          K.t('Toute personne qu\'il authentifie avec un groupe du mappage aura le rôle correspondant sur ce nœud : vérifier que c\'est bien votre Keycloak.')), 'warn'),
        e.oidc === 'remplace' ? K.note(K.t('Remplace la connexion Keycloak actuelle de ce nœud ({i}).', { i: (e.oidc_ici || {}).issuer || '—' }), 'warn') : null)
          : K.note('Aucune connexion Keycloak dans la sauvegarde : celle de ce nœud reste telle quelle.')),
        K.dsection('Non repris', 'circle-minus', K.note(K.t('Seuls les accès sont repris. Restent ceux de ce nœud : {l}.', { l: (r.non_repris || []).map((x) => K.t(x)).join(', ') }))),
        K.note(h('div', {}, h('b', {}, K.t('Important : les comptes remplacés prennent le mot de passe et la double authentification de {h} ; leurs sessions ouvertes sur ce nœud sont fermées.', { h: hd.host || '?' })),
          ' ', K.t('Les comptes et jetons propres à ce nœud sont gardés.')), 'warn'),
        ancien ? ancien.el : null,
        h('div', { class: 'btn-row' }, K.btn('Reprendre les éléments cochés', () => {
          const choix = Object.keys(cases).filter((k) => cases[k].checked && !cases[k].disabled);
          if (!choix.length) throw new Error(K.t('Cocher au moins un compte, un jeton ou la connexion Keycloak.'));
          if (ancien && !ancien.input.checked) throw new Error(K.t('Sauvegarde ancienne : cocher la confirmation avant de reprendre.'));
          appliquer(r, choix, !!(ancien && ancien.input.checked));
        }, 'btn-danger-fill', {}, 'key-round')));
    }
    function appliquer(r, choix, ancienOk) {
      const hd = r.header || {};
      const ac = r.acces || {};
      const nc = (ac.comptes || []).filter((x) => choix.includes(x.cle)).length, nj = (ac.jetons || []).filter((x) => choix.includes(x.cle)).length;
      const oidc = choix.includes('oidc');
      K.confirmDanger(K.t('Reprendre les accès de {h}', { h: hd.host || '?' }),
        h('div', {}, h('b', {}, K.t('Les accès de ce nœud ({n}) sont réécrits.', { n: r.current_host || '?' })), ' ',
          K.t('{c} et {j} de {h} ; connexion Keycloak : {o}.', { c: K.plural(nc, 'compte'), j: K.plural(nj, 'jeton'), h: hd.host || '?', o: K.t(oidc ? 'reprise' : 'inchangée') })),
        r.current_host, async (confirm, preuve) => {
          const res = await K.post('/api/v1/ha/acces/appliquer', { file: fichier, passphrase: phrase.value, confirm, ...preuve, sha256: r.sha256, choix, ancien_confirme: ancienOk });
          applique = true;
          if (m) m.close();
          const bilan = K.t('{c} et {j} repris de {h} ; connexion Keycloak : {o}.', { c: K.plural(res.comptes, 'compte'), j: K.plural(res.jetons, 'jeton'), h: res.source || '?', o: K.t(res.oidc ? 'reprise' : 'inchangée') });
          if (res.reconnexion) {
            K.modal('Accès repris', h('div', { class: 'form' }, K.note(bilan, 'ok'),
              K.note(h('div', {}, h('b', {}, K.t('Votre session est fermée : votre compte a été remplacé.')), ' ', K.t('Se reconnecter avec le mot de passe et la double authentification de {h}.', { h: res.source || '?' })), 'warn')),
            [{ label: 'Se reconnecter', kind: 'btn-primary', icon: 'log-in', action: () => { location.hash = '#/dashboard'; location.reload(); } }], { sticky: true, icon: 'circle-check' });
          } else { K.toast(bilan, 'ok', 9000); K.refresh(); }
        }, { root: true });
    }
    const corps = h('div', { class: 'form' },
      K.note(K.t('La haute disponibilité réplique le disque des données, pas la base de l\'interface : ce nœud n\'a pas les comptes, la double authentification, les jetons d\'API ni la connexion Keycloak de l\'ancien nœud. Fournissez le fichier .kbak d\'un nœud du cluster {c} : seuls ces accès sont repris, rien d\'autre.', { c: a.cluster || '?' })),
      source, zF, zD, choisi,
      K.field('Phrase de passe du fichier', phrase, 'celle choisie sur le nœud sauvegardé'),
      h('div', { class: 'btn-row' }, K.btn('Vérifier le fichier', verifier, 'btn-primary', {}, 'search')), sortie);
    m = K.modal(K.t('Reprendre les accès — cluster {c}', { c: a.cluster || '?' }), corps, [{ label: 'Fermer', kind: 'btn-ghost' }],
      { wide: true, icon: 'key-round', tone: 'system', onClose: abandonner });
  }
  /* fin de « Rejoindre un cluster » : étape facultative proposée dans la fenêtre de suivi */
  const proposerReprise = (j, extra) => {
    if (j.state !== 'done') return;
    extra.append(K.note(h('div', {}, h('b', {}, K.t('Étape facultative : reprendre les accès de l\'ancien nœud.')), ' ',
      K.t('Ce nœud a ses propres comptes : les jetons d\'API, les comptes, la double authentification et la connexion Keycloak de l\'ancien nœud ne sont pas recopiés par la réplication.')), 'info'),
    h('div', { class: 'btn-row' }, K.btn('Reprendre les accès d\'un .kbak', () => repriseAcces(), 'btn-primary', {}, 'key-round')));
  };

  K.pages.ha = {
    title: 'Haute disponibilité',
    async render(el) {
      const st = await K.get('/api/ha');
      if (!st.agent.enabled) {
        const [disks, net, hote, agg, rep, obs, desired] = await Promise.all([K.get('/api/disks'), K.get('/api/network'), K.get('/api/host').catch(() => ({})),
          K.get('/api/agregat').catch(() => null), K.can('admin') ? K.get('/api/ha/reprise/disques').catch(() => ({ disques: [] })) : { disques: [] },
          K.get('/api/observe'), K.state()]);
        K.disksObs(disks, obs);
        const w = st.agent.temoin;
        if (w) {
          // ce kstore est le témoin d'un cluster actif / actif : il ne stocke rien, il départage les deux nœuds
          const cls = Object.keys(w.clusters || {});
          el.append(K.pageHead(K.t(cls.length > 1 ? 'Témoin des clusters {c}' : 'Témoin du cluster {c}', { c: cls.join(', ') }),
            'Ce kstore départage les deux nœuds d\'un cluster actif / actif : il leur dit depuis combien de temps il a vu l\'autre. Il ne stocke aucune donnée du cluster.',
            K.can('admin') ? [K.btn('Ajouter un cluster', () => setupWizard(disks, net.interfaces, null, 'temoin', hote.hostname), 'btn-primary', {}, 'plus')] : [],
            { icon: 'eye' }), carteTemoin(w));
          K.add(el, carteCleTemoin(w));
          clearTimeout(K._haT);
          K._haT = setTimeout(() => { if (K.cur === 'ha') K.refresh(); }, 5000);
          return;
        }
        K._haLocal = st.agent.stockage_local || [];
        el.append(K.pageHead('Haute disponibilité', 'Deux nœuds kstore (actif / passif, ou actif / actif avec témoin) ou trois nœuds sans témoin, disques de données répliqués en synchrone.'),
          K.empty('split', 'Haute disponibilité non configurée',
            'Actif / passif : le nœud actif sert NFS, SMB, iSCSI et NVMe/TCP sur l\'adresse IP du cluster (VIP), dans le réseau de stockage ; le passif garde une copie synchrone par le lien de réplication. Bascule automatique si l\'actif ne répond plus sur aucun réseau pendant une dizaine de secondes ; mode maintenance pour les interventions.',
            K.can('admin') ? K.btn('Configurer', () => setupWizard(disks, net.interfaces, null, null, hote.hostname, agg, rep.disques, desired), 'btn-primary', {}, 'settings') : null));
        if (K._haLocal.length) el.append(K.note(K.t('Stockage local hors du disque répliqué : {l}. Un cluster ne sert que le disque répliqué ; l\'autre nœud ne pourrait pas reprendre ces données. Supprimer ces objets (page Stockage) avant de créer ou de rejoindre un cluster.', { l: K._haLocal.join(', ') }), 'warn'));
        return;
      }
      const a = st.agent, d = st.daemon || {};
      const admin = K.can('admin');
      const actions = [];
      if (a.mode === 'n3') {
        // 3 nœuds : maintenance = confier ses données au voisin ; pas de « Basculer » (chaque nœud sert les siennes)
        if (admin) actions.push(...boutonsArret(a, d));
        const morts = Object.entries(d.peers_alive || {}).filter(([, v]) => !v).map(([n]) => n).filter((n) => !(a.pairs_coupes || []).includes(n));
        // « Forcer » seulement pour une ressource de ce nœud que personne ne sert (dernier nœud gelé, démarrage seul)
        const servie = (r) => (a.ressources[r] || {}).role === 'active' || Object.entries(d.peers || {}).some(([n, p]) => (d.peers_alive || {})[n] && ((p.res || {})[r] || {}).role === 'active');
        const libres = Object.keys(a.ressources || {}).filter((r) => !servie(r));
        if (admin && morts.length && libres.length && !a.coupe_lien && !a.coupe_repl) actions.push(K.btn('Forcer l\'activation', () => forcer(K.t('Forcer {n} à servir {r}', { n: a.node, r: libres.map((r) => ({ kha: 'A', khb: 'B', khc: 'C' })[r]).join(' ' + K.t('et') + ' ') }),
          morts.join(' ' + K.t('et') + ' '), a.node), 'btn-danger', {}, 'power'));
        if (admin) actions.push(K.btn('Modifier le réseau', async () => {
          const net = await K.get('/api/network');
          setupWizard([], net.interfaces, a);
        }, '', {}, 'network'));
        if (admin) actions.push(btnDrbd());
        if (admin) actions.push(K.btn('Jeton d\'appairage', () => jetonAppairage('À coller sur les nœuds 2 et 3 (« Rejoindre un cluster »). Il contient la clé partagée du cluster.'), 'btn-ghost', {}, 'key-round'));
        if (admin) actions.push(btnArreter(a));
        el.append(enTete('Cluster ' + a.cluster, K.t('3 nœuds sans témoin — {n} — adresses {a}', { n: (a.nodes || []).map((n) => n.name).join(', '),
          a: RES3.map(([r, L]) => L + ' ' + sansPrefixe((a.vips || {})[r])).join(', ') }), actions, { icon: 'split' }));
        noteBascule(el, a, d);
        if (d.alert) el.append(K.note(d.alert, 'warn'));
        if (d.ecart) el.append(K.note(d.ecart, 'warn'));
        notesMaint(el, a, d);
        for (const [r, x] of Object.entries(a.ressources || {}))
          if (x.incomplete) el.append(K.note(K.t('Données {l} : reprises par ce nœud mais leur configuration n\'a pas pu être appliquée en entier ; l\'adresse {ip} n\'est pas posée tant qu\'une application n\'a pas réussi.', { l: ({ kha: 'A', khb: 'B', khc: 'C' })[r], ip: x.vip }), 'danger'));
        const porteurA = ((a.ressources || {}).kha || {}).role === 'active' ? a.node
          : (Object.entries(d.peers || {}).find(([, p]) => ((p.res || {}).kha || {}).role === 'active') || [])[0];
        if (porteurA !== a.node) el.append(K.note(K.t('3 nœuds : la configuration (volumes, partages, cibles) se modifie sur le nœud qui sert les données A ({n}) ; ce nœud applique ensuite sa part en quelques secondes.',
          { n: porteurA || K.t('aucun pour l\'instant') })));
        const vf3 = await K.get('/api/ha/drbd/verif').catch(() => null);
        K.add(el, schemaN3(st), vf3 ? carteVerif(a, vf3, admin) : null, zoneCle(a, admin), K.card('Événements', K.table([{ label: 'Heure', render: (e) => quand(e.t) }, { label: 'Événement', key: 'msg' }],
          (d.events || []).slice().reverse(), { compact: true, empty: 'Aucun événement depuis le démarrage du démon.' }), null, 'scroll-text'));
        clearTimeout(K._haT);
        K._haT = setTimeout(() => { if (K.cur === 'ha') K.refresh(); }, d.en_cours || (vf3 && (vf3.en_cours || []).length) || cleOuverte() ? 2000 : 5000);
        return;
      }
      const aa = a.mode === 'aa';
      const coupeIci = a.coupe_lien || a.coupe_repl, pairCoupe = (a.pairs_coupes || []).includes(a.peer);
      if (admin) actions.push(...boutonsArret(a, d));
      if (admin && aa) {
        // actif / actif : chacun sert ses données ; maintenance = rendre ce qu'il sert à l'autre, pas de « Basculer »
        const libres = Object.keys(a.ressources || {}).filter((r) => a.ressources[r].role !== 'active');
        if (!d.peer_alive && !pairCoupe && !coupeIci && libres.length) actions.push(K.btn('Forcer l\'activation', () => forcer(K.t('Forcer {n} à servir {r}', { n: a.node, r: libres.map((r) => NOM_RES[r]).join(' ' + K.t('et') + ' ') }),
          a.peer, a.node), 'btn-danger', {}, 'power'));
      }
      if (admin && !aa && a.role === 'passive') {
        if (!d.peer_alive && !pairCoupe && !coupeIci) actions.push(K.btn('Forcer l\'activation', () => forcer(K.t('Forcer l\'activation de {n}', { n: a.node }),
          a.peer, a.node), 'btn-danger', {}, 'power'));
      }
      if (admin) actions.push(K.btn('Modifier le réseau', async () => {
        const net = await K.get('/api/network');
        setupWizard([], net.interfaces, Object.assign({ peer_mgmt: a.peer_mgmt }, a));
      }, '', {}, 'network'));
      // rangée du cluster (maquette validée, 1.9.7) : boutons écrits, même taille, Arrêter le cluster en rouge à droite ;
      // les actions d'un nœud sont dans la barre d'icônes de sa carte, sur le schéma
      const mcl = await K.get('/api/ha/maj-cluster').catch(() => null);
      const pl = mcl && mcl.plan;
      if (admin && !(pl && ['planifie', 'en_cours', 'arrete'].includes(pl.etat))) actions.unshift(K.btn('Mettre à jour le cluster', () => dialogueMaj(a), 'btn-primary', {}, 'refresh-ccw'));
      if (admin) actions.push(btnDrbd());
      if (admin && !aa) actions.push(K.btn('Passer en actif / actif', async () => {
        const [disks, obs, desired] = await Promise.all([K.get('/api/disks'), K.get('/api/observe'), K.state()]);
        versActifActif(a, K.disksObs(disks, obs), desired);
      }, '', {}, 'split'));
      if (admin) actions.push(K.btn('Jeton d\'appairage', () => jetonAppairage('À coller sur le second nœud (« Rejoindre un cluster »). Il contient la clé partagée du cluster.'), 'btn-ghost', {}, 'key-round'));
      if (admin) actions.push(btnArreter(a));
      el.append(enTete('Cluster ' + a.cluster, a.node + ' ↔ ' + a.peer + ' ' + (aa ? K.t('— actif / actif, adresses {a} et {b}, témoin {t}', { a: a.vip, b: a.vip_b, t: a.temoin })
        : K.t('— IP du cluster {ip}', { ip: a.vip })), actions, { icon: 'split' }));
      noteBascule(el, a, d);
      notesMaint(el, a, d);
      const cm = carteMaj(a, mcl);
      if (cm) el.append(cm);
      if (a.iface === a.mgmt_iface) el.append(K.note(h('span', {}, 'Le stockage (IP du cluster) partage l\'interface de management. Séparez-les avec « Modifier le réseau », sur les deux nœuds.'), 'warn'));
      if (d.ecart) el.append(K.note(d.ecart, 'warn'));
      for (const [r, x] of Object.entries(a.ressources || {}))
        if (x.incomplete) el.append(K.note(K.t('Données {l} : reprises par ce nœud mais leur configuration n\'a pas pu être appliquée en entier ; l\'adresse {ip} n\'est pas posée tant qu\'une application (« Appliquer ») n\'a pas réussi. Voir le journal d\'audit.', { l: r === 'kha' ? 'A' : 'B', ip: x.vip }), 'danger'));
      if (d.alert) el.append(K.note(d.alert, aa ? 'warn' : 'danger'));
      if (aa && a.role !== 'active') el.append(K.note(K.t('Actif / actif : la configuration (volumes, partages, cibles) se modifie sur le nœud qui sert les données A ({n}) ; ce nœud applique ensuite sa part (données B) en quelques secondes.',
        { n: (((d.peer || {}).res || {}).kha || {}).role === 'active' ? a.peer : K.t('aucun pour l\'instant') })));
      else if (!aa && a.role === 'passive') el.append(K.note('Nœud passif : la configuration (volumes, partages, cibles) se modifie sur le nœud actif et est recopiée ici.'));
      const vf = await K.get('/api/ha/drbd/verif').catch(() => null);
      K.add(el, schemaReel(st), vf ? carteVerif(a, vf, admin) : null, zoneCle(a, admin), K.card('Événements', K.table([{ label: 'Heure', render: (e) => quand(e.t) }, { label: 'Événement', key: 'msg' }],
          (d.events || []).slice().reverse(), { compact: true, empty: 'Aucun événement depuis le démarrage du démon.' }), null, 'scroll-text'));
      clearTimeout(K._haT);
      K._haT = setTimeout(() => { if (K.cur === 'ha') K.refresh(); }, d.en_cours || (pl && pl.etat === 'en_cours') || (vf && (vf.en_cours || []).length) || cleOuverte() ? 2000 : 5000);
    },
  };
})();
