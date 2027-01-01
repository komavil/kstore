/* kstore — Administration › Sauvegarde de l'application (1.7.8) : fichier .kbak (tout l'état de la machine, distinct
   du fichier de configuration), sauvegarde planifiée vers un NAS (SMB 2/3, NFS, SFTP), téléchargement, restauration.
   Le panneau de restauration (K.appbackupRestore) sert aussi à l'assistant de premier démarrage (pages/administration.js). */
'use strict';
(function () {
  const { h } = K;
  const JOURS = [['Mon', 'lun.'], ['Tue', 'mar.'], ['Wed', 'mer.'], ['Thu', 'jeu.'], ['Fri', 'ven.'], ['Sat', 'sam.'], ['Sun', 'dim.']];
  const TYPES = { smb: 'SMB 2/3 (NAS, serveur Windows)', nfs: 'NFS', sftp: 'SFTP (SSH)' };
  const CATEGORIES = { base: 'Base (comptes, jetons, journal d\'audit)', secrets: 'Secrets', certificats: 'Certificats', ha: 'Haute disponibilité',
    replication: 'Réplication', alertes: 'Alertes', s3: 'Stockage objet S3', sauvegarde: 'Sauvegarde de l\'application', ad: 'Active Directory',
    partages: 'Partages', planifications: 'Planifications', etat: 'État du stockage', reseau: 'Réseau', identite: 'Identité de la machine', reglages: 'Réglages' };
  const ts = (t) => (t ? K.date(t) : '—');

  /* ------------------------------------------------------------------ formulaire d'une destination */
  function destForm(d, opts = {}) {
    d = Object.assign({ type: 'smb', enabled: true, smb_version: '3', nfs_version: '4.2', port: 22 }, d || {});
    const type = K.select(Object.entries(TYPES), d.type, { 'aria-label': 'Type de destination' });
    const id = K.input({ value: d.id || '', disabled: !!(d.id && opts.existing) });
    const label = K.input({ value: d.label || '' });
    const host = K.input({ value: d.host || '' });
    const share = K.input({ value: d.share || '' });
    const path = K.input({ value: d.path || '' });
    const user = K.input({ value: d.type === 'smb' ? d.user || '' : '', autocomplete: 'off' });
    const userSftp = K.input({ value: d.type === 'sftp' ? d.user || '' : '', autocomplete: 'off' });
    const domain = K.input({ value: d.domain || '' });
    const pw = K.input({ type: 'password', autocomplete: 'new-password' });
    const smbv = K.select([['3', 'SMB 3'], ['2', 'SMB 2'], ['auto', 'automatique (SMB 2 au moins)']], d.smb_version);
    const exp = K.input({ value: d.export || '' });
    const nfsv = K.select([['4.2', 'NFS 4.2'], ['4.1', 'NFS 4.1'], ['4', 'NFS 4.0'], ['3', 'NFS 3']], d.nfs_version);
    const port = K.input({ type: 'number', min: 1, max: 65535, value: d.port || 22 });
    const actif = K.check('Destination active', d.enabled !== false);
    const cle = h('div');
    const zSmb = h('div', { class: 'form' }, K.row(K.field('Partage', share, 'ex. sauvegardes'), K.field('Version SMB', smbv)),
      K.row(K.field('Compte', user, 'vide = invité'), K.field('Domaine', domain, 'facultatif')),
      K.field('Mot de passe', pw, d.password_set ? 'laisser vide pour garder le mot de passe enregistré' : 'chiffré sur la machine, jamais réaffiché'));
    const zNfs = h('div', { class: 'form' }, K.row(K.field('Export', exp, 'chemin absolu exporté par le serveur, ex. /mnt/pool/sauvegardes'), K.field('Version NFS', nfsv)),
      K.note('L\'export doit autoriser l\'adresse de management de kstore en écriture (root non écrasé, ou dossier accessible en écriture).'));
    const zSftp = h('div', { class: 'form' }, K.row(K.field('Compte', userSftp), K.field('Port', port)), cle);
    const zones = { smb: zSmb, nfs: zNfs, sftp: zSftp };
    const majType = async () => {
      for (const [k, z] of Object.entries(zones)) z.style.display = k === type.value ? '' : 'none';
      if (type.value === 'sftp' && !cle.firstChild && opts.sftpKey) {
        cle.append(K.loading('Clé SSH de la machine…'));
        try {
          const k = await opts.sftpKey();
          K.clear(cle).append(K.note(h('span', {}, 'Authentification par la clé SSH de cette machine (pas de mot de passe). Ajouter cette clé publique au fichier ',
            h('code', {}, '~/.ssh/authorized_keys'), ' du compte sur le serveur :')), h('pre', { class: 'pre mono' }, k || '—'));
        } catch (e) { K.clear(cle).append(K.note(e.detail || e.message, 'danger')); }
      }
    };
    type.addEventListener('change', majType);
    const el = h('div', { class: 'form' },
      K.row(K.field('Type', type), K.field('Nom court', id, 'minuscules, chiffres et « - », ex. nas-01')),
      K.row(K.field('Serveur', host, 'nom DNS ou adresse IP'), K.field('Dossier', path, 'sous-dossier dans le partage ou l\'export ; créé au besoin')),
      zSmb, zNfs, zSftp,
      opts.compact ? null : K.row(K.field('Libellé', label, 'facultatif'), h('div', {}, actif.el)));
    majType();
    el.val = () => {
      const t = type.value;
      const o = { id: (id.value.trim() || (t + '-' + host.value.trim()).toLowerCase().replace(/[^a-z0-9-]+/g, '-')).slice(0, 31).replace(/-+$/, ''),
        type: t, host: host.value.trim(), path: path.value.trim(), label: label.value.trim(), enabled: actif.input.checked };
      if (t === 'smb') Object.assign(o, { share: share.value.trim(), user: user.value.trim(), domain: domain.value.trim(), smb_version: smbv.value });
      if (t === 'nfs') Object.assign(o, { export: exp.value.trim(), nfs_version: nfsv.value });
      if (t === 'sftp') Object.assign(o, { user: userSftp.value.trim(), port: Number(port.value) || 22 });
      return o;
    };
    el.password = () => (type.value === 'smb' && pw.value ? pw.value : null);
    return el;
  }
  K.appbackupDestForm = destForm;

  /* clé du cluster hors de la sauvegarde (S1-5) : ce que la restauration ne reprend pas, d'après le plan du moteur */
  function clusterNotes(ck) {
    if (!ck) return null;
    const out = [];
    if (ck.raison === 'hors_cluster') out.push(K.note('Cette sauvegarde a été faite avant que la machine rejoigne son cluster : la restaurer l\'en fait sortir (clé et configuration du cluster retirées). Pour l\'y garder, restaurer une sauvegarde plus récente.', 'warn'));
    else if (ck.noeud === 'non_repris') {
      out.push(K.note(ck.raison === 'autre_cle'
        ? K.t('Cluster {c} : la clé de cette machine n\'est pas celle de la sauvegarde (autre cluster, ou clé renouvelée depuis). La configuration du cluster n\'est pas reprise, celle de cette machine n\'est pas modifiée.', { c: ck.cluster || '?' })
        : K.t('Cluster {c} : la clé du cluster n\'est pas dans la sauvegarde et cette machine ne l\'a pas. La configuration du cluster n\'est pas reprise, celle de cette machine n\'est pas modifiée. Après la restauration : Haute disponibilité › « Rejoindre un cluster », avec le jeton d\'appairage du nœud resté en service ; si tout le cluster est perdu, le recréer en gardant le disque.', { c: ck.cluster || '?' }), 'warn'));
    }
    if ((ck.temoin_a_refaire || []).length) {
      out.push(K.note(K.t('Témoin : clé absente de la sauvegarde pour {l}. Déclarer de nouveau ce témoin avec le jeton d\'appairage de chaque cluster.', { l: ck.temoin_a_refaire.join(', ') }), 'warn'));
    }
    return out.length ? h('div', {}, out) : null;
  }

  /* ------------------------------------------------------------------ aperçu d'un fichier (avant restauration) */
  function apercu(a) {
    const base = a.base || {}, e = a.etat || {};
    const cats = Object.entries(a.categories || {}).sort((x, y) => y[1] - x[1]);
    return h('div', { class: 'form' },
      K.kv([['Machine sauvegardée', h('b', {}, a.host || '?')], ['Version de kstore', (a.app_version || '?') + (a.migrations ? ' → ' + a.installed_version + ' (migrations appliquées au démarrage)' : '')],
        ['Date', a.created || '—'], ['Empreinte (SHA-256)', h('code', { class: 'mono' }, String(a.sha256 || '').slice(0, 32) + '…')],
        ['Éléments', String(a.items || 0)],
        a.ha && a.ha.enabled ? ['Haute disponibilité', K.t('nœud {n} du cluster {c} ({r})', { n: a.ha.node || '?', c: a.ha.cluster || '?', r: a.ha.role || '?' })] : null,
        base.comptes_locaux ? ['Comptes de l\'interface', base.comptes_locaux.join(', ') || '—'] : null,
        base.jetons_api !== undefined && base.jetons_api !== null ? ['Jetons d\'API', String(base.jetons_api)] : null,
        base.evenements_audit !== undefined && base.evenements_audit !== null ? ['Journal d\'audit', K.plural(base.evenements_audit, 'événement')] : null,
        a.ad ? ['Active Directory', (a.ad.realm || a.ad.mode || '—')] : null,
        ['Stockage', K.t('{v} volumes, {n} exports NFS, {s} partages SMB, {i} cibles iSCSI, {p} politiques de snapshots, {r} réplications',
          { v: e.volumes || 0, n: e.nfs_exports || 0, s: e.smb_shares || 0, i: e.iscsi_targets || 0, p: e.snapshot_policies || 0, r: e.replications || 0 })],
        (a.comptes_systeme || []).length ? ['Comptes système', a.comptes_systeme.join(', ')] : null,
        ['Non inclus', a.not_included || '—']]),
      cats.length ? h('div', { class: 'btn-row' }, cats.map(([c, n]) => K.pill(K.t(CATEGORIES[c] || c) + ' · ' + n, 'acc', false))) : null,
      clusterNotes(a.cluster_key),
      (a.stockage_retire || []).length ? K.note(K.t('Restauration impossible sur ce cluster en service : la sauvegarde ne connaît pas {l}. Restaurer une sauvegarde plus récente, ou supprimer d\'abord ces objets (page Stockage).', { l: a.stockage_retire.map((x) => K.t(x)).join(', ') }), 'danger') : null,
      a.host && a.current_host && a.host !== a.current_host ? K.note(K.t('Sauvegarde d\'une autre machine ({a}) : cette machine prendra son nom, ses certificats, ses comptes et ses secrets.', { a: a.host }), 'warn') : null);
  }

  /* ------------------------------------------------------------------ suivi de la restauration (l'interface redémarre) */
  function suivreRestauration(r) {
    const st = h('div', { class: 'jobstatus' }, h('span', { class: 'spin' }), ' ', K.t('Restauration en cours : l\'interface et le moteur redémarrent…'));
    const res = h('div');
    const m = K.modal('Restauration de la sauvegarde', h('div', { class: 'form' },
      K.kv([['Sauvegarde de', r.source || '?'], ['Version', r.version || '?'], ['État courant sauvegardé avant', h('code', {}, r.before || '?')]]), st, res), [], { sticky: true, icon: 'hard-drive-download', wide: true });
    let vuArret = false;
    const t0 = Date.now();
    async function tick() {
      let up = false;
      try { const x = await fetch('/api/health', { cache: 'no-store' }); up = x.ok; } catch (_) { up = false; }
      if (!up) vuArret = true;
      if (up && (vuArret || Date.now() - t0 > 30000)) {
        let rep = {};
        try { rep = await (await fetch('/api/v1/setup/appbackup/report', { cache: 'no-store' })).json(); } catch (_) { rep = {}; }
        if (!rep.found || (rep.ts && rep.ts * 1000 < t0 - 60000)) { setTimeout(tick, 2000); return; }
        K.clear(st).append(rep.ok ? K.pill('Restauration terminée', 'ok') : K.pill('Restauration terminée avec des erreurs', 'warn'));
        res.append(K.note(rep.ok ? K.t('kstore a repris l\'état de {h}. Se connecter avec un compte de la sauvegarde.', { h: rep.host || '?' })
          : K.t('{n} erreur(s) : détail dans Administration › Sauvegarde de l\'application après connexion.', { n: rep.errors || 0 }), rep.ok ? 'ok' : 'warn'),
        h('div', { class: 'btn-row' }, K.btn('Se connecter', () => { m.close(); location.hash = '#/dashboard'; location.reload(); }, 'btn-primary', {}, 'log-in')));
        return;
      }
      setTimeout(tick, 2000);
    }
    setTimeout(tick, 4000);
  }

  /* ------------------------------------------------------------------ panneau de restauration (administration et assistant)
     o.setup : session de l'assistant (pas de ré-authentification, routes /api/v1/setup/appbackup/*) ;
     o.destinations : destinations enregistrées (administration). */
  K.appbackupRestore = function (o = {}) {
    const setup = !!o.setup;
    const base = setup ? '/api/v1/setup/appbackup' : '/api/v1/appbackup';
    const avecSession = (b) => (setup ? Object.assign({ session: o.setup }, b) : b);
    let fichier = null;
    const choisi = h('div');
    const sortie = h('div');
    const phrase = K.input({ type: 'password', autocomplete: 'off' });
    const source = K.choices([{ value: 'file', icon: 'upload', title: 'Fichier', text: 'envoyer un fichier .kbak depuis ce poste' },
      { value: 'dest', icon: 'hard-drive-download', title: 'Destination', text: 'lire le fichier sur un NAS (SMB, NFS, SFTP)' }], 'file', () => montre());
    const fin = h('input', { type: 'file', accept: '.kbak,application/octet-stream', class: 'input', 'aria-label': 'fichier de sauvegarde' });
    const zFichier = h('div', { class: 'form' }, K.field('Fichier de sauvegarde (.kbak)', fin));
    const dests = (o.destinations || []);
    const dsel = dests.length ? K.select(dests.map((d) => [d.id, (d.label || d.id) + ' — ' + K.t(TYPES[d.type]) + ' ' + d.host]).concat([['_autre', K.t('Autre destination…')]]), dests[0].id) : null;
    const dform = destForm({}, { compact: true });
    const liste = h('div');
    const zDest = h('div', { class: 'form' }, dsel ? K.field('Destination', dsel) : null, dform, liste);
    const descr = () => (dsel && dsel.value !== '_autre' ? { id: dsel.value } : { destination: dform.val(), password: dform.password() || undefined });
    if (dsel) { const f = () => { dform.style.display = dsel.value === '_autre' ? '' : 'none'; }; dsel.addEventListener('change', f); f(); }
    function montre() { zFichier.style.display = source.val() === 'file' ? '' : 'none'; zDest.style.display = source.val() === 'dest' ? '' : 'none'; }
    montre();
    const marque = (f, txt) => { fichier = f; K.clear(choisi).append(K.note(txt, 'ok')); K.clear(sortie); };
    async function envoyer() {
      if (!fin.files.length) throw new Error(K.t('Choisir un fichier .kbak.'));
      const f = fin.files[0];
      const fd = new FormData();
      if (setup) fd.append('session', o.setup);
      fd.append('file', f, f.name);
      const d = await K.envoi(base + '/upload', fd, { publique: setup });
      marque(d.file, K.t('Fichier reçu : {n} ({t}), sauvegarde de {h} du {d}.', { n: f.name, t: K.bytes(d.size), h: d.header.host || '?', d: d.header.created || '?' }));
    }
    async function lister() {
      K.clear(liste).append(K.loading('Lecture de la destination…'));
      const fl = await K.api('POST', base + (setup ? '/list' : '/destinations/list'), avecSession(descr()), { publique: setup });
      K.clear(liste).append(K.table([{ label: 'Fichier', render: (x) => h('code', { class: 'mono' }, x.name) }, { label: 'Machine', render: (x) => x.host },
        { label: 'Version', render: (x) => x.app_version }, { label: 'Taille', render: (x) => (x.size !== undefined ? K.bytes(x.size) : '—') },
        { label: '', render: (x) => K.btn('Choisir', async () => {
          const r = await K.api('POST', base + (setup ? '/fetch' : '/destinations/fetch'), avecSession(Object.assign(descr(), { name: x.name })), { publique: setup });
          marque(r.file, K.t('Fichier lu sur la destination : {n} ({t}).', { n: x.name, t: K.bytes(r.size) }));
        }, 'btn-sm', {}, 'download') }], fl, { compact: true, empty: K.t('Aucun fichier .kbak dans ce dossier.') }));
    }
    const reseau = K.check('Restaurer aussi le réseau (adresses, routes, DNS)', false, {}, 'Décoché : cette machine garde son adresse actuelle. À cocher pour remplacer une machine à l\'identique.');
    async function verifier() {
      if (!fichier) {
        if (source.val() === 'file') await envoyer();
        else throw new Error(K.t('Choisir un fichier dans la liste de la destination.'));
      }
      K.clear(sortie).append(K.loading('Déchiffrement et contrôle du fichier…'));
      let a;
      try { a = await K.api('POST', base + '/inspect', avecSession({ file: fichier, passphrase: phrase.value }), { publique: setup }); } catch (e) { K.clear(sortie).append(K.note(K.t('Fichier refusé : {e}', { e: K.t(e.detail || e.message) }), 'danger')); return; }
      K.clear(sortie).append(K.card('Contenu de la sauvegarde', h('div', { class: 'form' }, apercu(a), reseau.el,
        K.note('L\'état actuel de cette machine est d\'abord sauvegardé (même phrase de passe), puis remplacé par celui du fichier : l\'interface redémarre et les sessions ouvertes sont fermées.', 'warn'),
        h('div', { class: 'btn-row' }, K.btn('Restaurer', () => restaurer(a), 'btn-danger-fill', {}, 'hard-drive-download'))), null, 'search'));
    }
    async function restaurer(a) {
      const go = async (confirm, preuve) => {
        const r = await K.api('POST', base + '/restore', avecSession({ file: fichier, passphrase: phrase.value, network: reseau.input.checked, confirm, ...preuve }), { publique: setup });
        suivreRestauration(r);
      };
      if (setup) {
        K.modal('Restaurer la sauvegarde', K.note(K.t('Cette machine prend l\'état de {h} (kstore {v}).', { h: a.host || '?', v: a.app_version || '?' }), 'warn'),
          [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Restaurer', kind: 'btn-danger-fill', icon: 'hard-drive-download', action: () => go() }], { icon: 'triangle-alert', tone: 'block' });
        return;
      }
      K.confirmDanger('Restaurer la sauvegarde', K.t('Cette machine prend l\'état de {h} (kstore {v}, {d}) : base, comptes, secrets, certificats, réglages, partages et planifications.', { h: a.host || '?', v: a.app_version || '?', d: a.created || '?' }),
        K.setup.hostname || a.current_host, async (c, preuve) => go(c, preuve), { root: true });
    }
    const btnListe = K.btn('Lister les fichiers', lister, '', {}, 'list');
    const el = h('div', { class: 'form' }, source, zFichier, zDest, choisi,
      K.field('Phrase de passe du fichier', phrase, 'celle choisie sur la machine sauvegardée'),
      h('div', { class: 'btn-row' }, btnListe, K.btn('Vérifier le fichier', verifier, 'btn-primary', {}, 'search')), sortie);
    const majBtn = () => { btnListe.style.display = source.val() === 'dest' ? '' : 'none'; };
    source.addEventListener('click', majBtn); majBtn();
    fin.addEventListener('change', () => { fichier = null; K.clear(choisi); K.clear(sortie); });
    return el;
  };

  /* ------------------------------------------------------------------ anciennes sauvegardes (clé du cluster)
     Avant la 1.9.13, un .kbak contenait la clé du cluster. Recherche (POST …/anciennes, tâche suivie), puis parcours en
     trois temps. Rien n'est coché d'office ; la suppression est définitive et toujours demandée ici, fichier par fichier. */
  function carteAnciennes(s, sauver) {
    const r = s.anciennes, dests = s.config.destinations || [];
    const lieu = (l) => (l === '@local' ? K.t('Copies de cette machine') : l === '@avant-restauration' ? K.t('Sauvegardes d\'avant restauration')
      : (dests.find((d) => d.id === l) || {}).label || l);
    const quand = (d) => { const m = /^(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)(\d\d)$/.exec(d || ''); return m ? K.date(new Date(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]).getTime() / 1000) : d; };
    const contenu = (f) => { const [l, k] = f.verdict === 'saine' ? ['sans clé', 'ok'] : f.verdict === 'non_verifiee' ? ['non vérifiée', 'off'] : f.verdict !== 'contient' ? ['illisible : clé probable', 'warn']
      : { en_service: ['clé en service', 'danger'], retiree: ['clé retirée', 'warn'] }[f.cle] || ['clé d\'un autre cluster', 'warn']; return K.pill(l, k); };
    const colonnes = [{ label: 'Emplacement', render: (f) => lieu(f.lieu) }, { label: 'Fichier', render: (f) => h('code', { class: 'mono' }, f.name) },
      { label: 'Machine', render: (f) => f.host }, { label: 'Date', render: (f) => quand(f.date) }, { label: 'Version', render: (f) => f.app_version },
      { label: 'Contenu', render: contenu }];

    const phrase = K.input({ type: 'password', autocomplete: 'off' });
    const chercher = async () => {
      const j = await K.post('/api/v1/appbackup/anciennes', phrase.value ? { passphrase: phrase.value } : {});
      await K.watchJob(j.job, 'Recherche des anciennes sauvegardes', { icon: 'search' });
      K.refresh();
    };
    const recherche = [
      K.row(K.field('Autre phrase de passe (facultatif)', phrase, 'si les anciennes sauvegardes n\'ont pas été chiffrées avec la phrase enregistrée')),
      h('div', { class: 'btn-row' }, K.btn(r ? 'Rechercher à nouveau' : 'Rechercher', chercher, r ? '' : 'btn-primary', {}, 'search'))];
    const intro = h('p', { class: 'cle-aide' }, 'Les sauvegardes faites par une version antérieure à 1.9.13 contiennent la clé du cluster. La recherche ouvre celles de cette machine et de chaque destination enregistrée, sans rien modifier. ',
      h('b', {}, 'kstore ne supprime jamais ces fichiers de lui-même.'));
    const carte = (...x) => K.card('Anciennes sauvegardes qui contiennent la clé du cluster', h('div', { class: 'form' }, intro, x), null, 'key-round');
    if (!r) return carte(K.kv([['Dernière recherche', 'jamais']]), recherche);

    const par = (...v) => r.fichiers.filter((f) => v.includes(f.verdict));
    const vieilles = par('contient', 'probable'), saines = par('saine'), douteuses = par('non_verifiee');   // douteuse : version récente, pas ouverte
    const entete = [
      K.kv([['Dernière recherche', K.date(r.t)], ['Résultat', vieilles.length ? K.pill(K.t('{n} à traiter sur {t}', { n: vieilles.length, t: r.fichiers.length }), 'warn')
        : r.erreurs.length ? K.pill('incomplète', 'warn') : douteuses.length ? K.pill('aucune clé trouvée', 'info') : K.pill('aucune ne contient la clé', 'ok')]]),
      r.erreurs.length ? K.note(h('div', {}, h('b', {}, 'Emplacements ou fichiers non lus :'), h('ul', { class: 'cle-liste' }, r.erreurs.map((e) => h('li', {}, lieu(e.lieu) + ' : ' + K.t(e.erreur))))), 'warn') : null,
      douteuses.length ? K.note('Des sauvegardes récentes n\'ont pas pu être ouvertes : elles ne comptent pas comme remplaçantes. Relancer la recherche avec leur phrase de passe.') : null];
    const sansCle = [douteuses.length ? K.advanced(K.t('Sauvegardes non vérifiées ({n})', { n: douteuses.length }), K.table(colonnes, douteuses, { compact: true })) : null,
      saines.length ? K.advanced(K.t('Sauvegardes sans clé ({n})', { n: saines.length }), K.table(colonnes, saines, { compact: true })) : null];
    if (!vieilles.length) return carte(entete, recherche, sansCle);

    // ---- suppression : cases, accord à part pour les fichiers non refaits
    const coches = new Map();
    const compte = h('span', { class: 'cle-aide', 'aria-live': 'polite' });
    const btnSuppr = K.btn('Supprimer les fichiers cochés', () => supprimer(), 'btn-danger', { disabled: true }, 'trash-2');
    const choisis = () => vieilles.filter((f) => coches.get(f).checked);
    const maj = () => { const n = choisis().length; btnSuppr.disabled = !n; compte.textContent = n ? K.t(n > 1 ? '{n} fichiers cochés' : '1 fichier coché', { n }) : K.t('Aucun fichier coché'); };
    const accord = K.check('Permettre la suppression sans remplacement', false, {}, 'Pour les fichiers dont aucune sauvegarde plus récente sans clé n\'existe au même endroit : la machine concernée n\'y aura plus de sauvegarde de cette date.');
    for (const f of vieilles) coches.set(f, h('input', { type: 'checkbox', 'aria-label': K.t('Cocher {f}', { f: f.name + ' (' + lieu(f.lieu) + ')' }), disabled: !f.remplacee, title: f.remplacee ? null : 'Pas encore refaite', onchange: maj }));
    accord.input.addEventListener('change', () => {
      for (const f of vieilles) if (!f.remplacee) { const c = coches.get(f); c.disabled = !accord.input.checked; if (c.disabled) c.checked = false; }
      maj();
    });
    async function supprimer() {
      const l = choisis(), sans = l.filter((f) => !f.remplacee);
      K.confirmDanger(K.t(l.length > 1 ? 'Supprimer {n} anciennes sauvegardes' : 'Supprimer une ancienne sauvegarde', { n: l.length }), h('div', {},
        h('b', {}, 'Suppression définitive : ces fichiers ne pourront plus être restaurés.'),
        h('ul', { class: 'cle-liste cle-fichiers' }, l.map((f) => h('li', {}, lieu(f.lieu) + ' : ' + f.name))),
        sans.length ? h('b', {}, K.t(sans.length > 1 ? 'Dont {n} sans remplacement.' : 'Dont 1 sans remplacement.', { n: sans.length })) : null),
      K.setup.hostname, async (confirm, totp) => {
        const x = await K.post('/api/v1/appbackup/anciennes/supprimer', { fichiers: l.map((f) => ({ lieu: f.lieu, name: f.name })), sans_remplacement: sans.length > 0, confirm, totp: totp || undefined });
        const ko = x.erreurs || [], ok = x.supprimes || [];
        K.modal('Compte rendu de la suppression', h('div', { class: 'form' },
          ok.length ? K.note(h('div', {}, h('b', {}, K.t(ok.length > 1 ? '{n} fichiers supprimés' : '1 fichier supprimé', { n: ok.length })), h('ul', { class: 'cle-liste cle-fichiers' }, ok.map((f) => h('li', {}, lieu(f.lieu) + ' : ' + f.name)))), 'ok') : null,
          ko.length ? K.note(h('div', {}, h('b', {}, K.t(ko.length > 1 ? '{n} fichiers non supprimés' : '1 fichier non supprimé', { n: ko.length })), h('ul', { class: 'cle-liste cle-fichiers' }, ko.map((f) => h('li', {}, lieu(f.lieu) + ' : ' + f.name + ' : ' + K.t(f.erreur))))), 'danger') : null),
        [{ label: 'Fermer', kind: 'btn-primary' }], { icon: 'trash-2', wide: true });
        K.refresh();
      });
    }
    maj();

    const enService = vieilles.some((f) => f.cle === 'en_service'), inconnue = vieilles.some((f) => f.verdict === 'probable' || f.cle === 'autre');
    const aRefaire = vieilles.filter((f) => !f.remplacee), hotes = [...new Set(aRefaire.map((f) => f.host))];
    const refaites = vieilles.filter((f) => f.remplacee);
    const etape = (n, fait, ...x) => h('li', {}, h('span', { class: 'n' + (fait ? ' fait' : ''), 'aria-label': fait ? 'fait' : null, role: fait ? 'img' : null }, fait ? K.icon('check') : n), h('div', { class: 'corps' }, x));
    const parcours = h('ol', { class: 'cle-parcours' },
      etape('1', !enService && !inconnue, h('b', {}, 'Renouveler la clé du cluster'),
        h('p', { class: 'cle-aide' }, enService ? 'Au moins une sauvegarde contient la clé en service : tant qu\'elle n\'est pas renouvelée, une copie de ce fichier donne accès au cluster.'
          : inconnue ? 'Certaines sauvegardes sont illisibles ici ou viennent d\'un autre cluster : vérifier que la clé de ce cluster a été renouvelée depuis.' : 'Fait : les clés trouvées ne sont plus acceptées par ce cluster.'),
        enService || inconnue ? h('a', { class: 'btn', href: '#/ha' }, K.icon('key-round'), 'Ouvrir Haute disponibilité') : null),
      etape('2', !aRefaire.length, h('b', {}, 'Refaire une sauvegarde'),
        h('p', { class: 'cle-aide' }, aRefaire.length ? K.t('Sauvegardes pas encore refaites : {m}. En faire une sur chaque machine, puis relancer la recherche.', { m: hotes.join(', ') }) : 'Fait : chaque ancienne sauvegarde a une remplaçante plus récente, sans clé, au même endroit.'),
        hotes.includes(K.setup.hostname) ? K.btn('Sauvegarder cette machine', sauver, '', { disabled: !s.passphrase_set }, 'hard-drive-download') : null),
      etape('3', false, h('b', {}, 'Supprimer les anciennes'),
        K.table([{ label: '', render: (f) => coches.get(f) }, ...colonnes, { label: 'Refaite', render: (f) => (f.remplacee ? K.pill('oui', 'ok') : K.pill('non', 'off')) }], vieilles, { compact: true }),
        aRefaire.length ? accord.el : null,
        h('div', { class: 'btn-row' }, refaites.length ? K.btn('Cocher celles qui sont refaites', () => { for (const f of refaites) coches.get(f).checked = true; maj(); }, '', {}, 'list-checks') : null, btnSuppr, compte)));
    return carte(entete, Date.now() / 1000 - r.t > 3600 ? K.note('Cette recherche a plus d\'une heure : la relancer avant de supprimer.', 'warn') : null, recherche, parcours, sansCle);
  }

  /* ------------------------------------------------------------------ page */
  K.pages.appbackup = {
    title: 'Sauvegarde de l\'application',
    async render(el) {
      const s = await K.get('/api/v1/appbackup');
      const cfg = s.config;
      const ls = s.last_success, last = s.last;
      el.append(K.pageHead('Sauvegarde de l\'application', 'Fichier .kbak chiffré : tout l\'état de cette machine, pour la remettre exactement en place', null,
        { stats: [['circle-check', ls ? K.ago(ls.ts) : K.t('jamais'), 'dernière réussite'], ['calendar-clock', cfg.enabled ? (s.next_run ? K.date(s.next_run) : '—') : K.t('non planifiée'), 'prochaine'],
          ['hard-drive', String((s.local || []).length), 'copies locales']] }));
      el.append(K.note(h('span', {}, h('b', {}, K.t('Sauvegarde ≠ configuration. ')),
        K.t('Le fichier de configuration (page Configuration) décrit une installation à reproduire. La sauvegarde de l\'application contient tout l\'état : base complète (comptes, jetons d\'API, journal d\'audit), secrets, certificats, clés SSH, réglages, état du stockage, partages, planifications et leur historique. Les données des volumes n\'y sont pas : elles sont protégées par les snapshots et la réplication.'))));
      if (s.secrets_error) el.append(K.note(s.secrets_error, 'danger'));
      if (last && !last.ok) el.append(K.note(K.t('Dernière sauvegarde en échec ({d}) : {e}', { d: ts(last.ts), e: last.error || '?' }), 'danger'));
      const rr = s.restore_report;
      if (rr) {
        el.append(K.card('Dernière restauration', K.form(
          K.kv([['Date', ts(rr.ts)], ['Résultat', rr.ok ? K.pill('réussie', 'ok') : K.pill('avec erreurs', 'warn')], ['Sauvegarde de', (rr.header || {}).host],
            ['Version', (rr.header || {}).version], ['Lancée par', (rr.opts || {}).actor], ['Réseau restauré', (rr.opts || {}).network ? 'oui' : 'non'],
            ['État d\'avant', h('code', {}, (rr.opts || {}).before || '—')], ['Éléments écrits', String(rr.written || 0)]]),
          (rr.errors || []).map((x) => K.note(x, 'warn')), clusterNotes(rr.cluster)), null, 'history'));
      }

      const grid = h('div', { class: 'grid' });
      // ---- sauvegarder maintenant + copies
      const fichiers = (liste, dossier) => K.table([{ label: 'Fichier', render: (x) => h('code', { class: 'mono' }, x.name) }, { label: 'Taille', render: (x) => K.bytes(x.size) },
        { label: 'Date', render: (x) => ts(x.mtime) },
        { label: '', render: (x) => h('a', { class: 'btn btn-sm', href: '/api/v1/appbackup/files/' + dossier + '/' + encodeURIComponent(x.name), download: x.name }, K.icon('download'), K.t('Télécharger')) }],
      liste, { compact: true, empty: K.t('Aucun fichier.') });
      const sauver = async () => {
        const r = await K.post('/api/v1/appbackup/run');
        await K.watchJob(r.job, 'Sauvegarde de l\'application', { icon: 'hard-drive-download', onDone: (j, extra) => {
          const x = j.result || {};
          if (x.file) extra.append(K.note(K.t('Fichier {f} ({t}).', { f: x.file, t: K.bytes(x.size || 0) }), x.ok ? 'ok' : 'warn'));
          (x.destinations || []).forEach((d) => extra.append(K.note(d.ok ? K.t('{i} : copie faite.', { i: d.id }) : K.t('{i} : {e}', { i: d.id, e: d.error }), d.ok ? 'ok' : 'danger')));
          if (x.error && !x.ok) extra.append(K.note(x.error, 'danger'));
        } });
        K.refresh();
      };
      el.append(K.card('Sauvegarder maintenant', K.form(
        s.passphrase_set ? null : K.note('Choisir d\'abord la phrase de passe de chiffrement (ci-dessous).', 'warn'),
        h('div', { class: 'btn-row' }, K.btn('Sauvegarder maintenant', sauver, 'btn-primary', { disabled: !s.passphrase_set }, 'hard-drive-download')),
        h('div', { class: 'label-upper' }, 'Copies locales'), fichiers(s.local || [], 'local'),
        (s.pre_restore || []).length ? K.advanced('Sauvegardes faites avant une restauration', fichiers(s.pre_restore, 'avant-restauration')) : null), null, 'hard-drive-download'));
      el.append(carteAnciennes(s, sauver));
      el.append(grid);

      // ---- phrase de passe
      const p1 = K.input({ type: 'password', autocomplete: 'new-password' }), p2 = K.input({ type: 'password', autocomplete: 'new-password' });
      grid.append(K.card('Phrase de passe de chiffrement', K.form(
        h('div', { class: 'inline' }, s.passphrase_set ? K.pill('choisie', 'ok', 'lock') : K.pill('non choisie', 'warn', 'lock-keyhole')),
        K.note('Chiffre chaque fichier (AES-256-GCM, clé scrypt). Gardée chiffrée sur cette machine pour les sauvegardes planifiées, jamais réaffichée. Sans elle, un fichier ne peut pas être restauré : la noter dans un coffre de mots de passe.'),
        K.row(K.field(s.passphrase_set ? 'Nouvelle phrase de passe' : 'Phrase de passe', p1, '12 caractères minimum'), K.field('Confirmation', p2)),
        h('div', { class: 'btn-row' }, K.btn('Enregistrer la phrase de passe', async () => {
          if (p1.value !== p2.value) { K.toast('Les deux phrases de passe diffèrent.', 'error'); return; }
          return K.reauth('Phrase de passe de chiffrement', 'Elle ouvre la sauvegarde complète : confirmer votre identité.', async (totp) => {
            await K.put('/api/v1/appbackup/settings', { config: cfg, passphrase: p1.value, totp });
            K.toast('Phrase de passe enregistrée.', 'ok'); K.refresh();
          });
        }, 'btn-primary', {}, 'save'))), null, 'lock'));

      // ---- planification
      const on = K.check('Sauvegarde planifiée', cfg.enabled, {}, 'Fichier créé à l\'heure choisie puis copié sur chaque destination active.');
      const heure = K.input({ type: 'time', value: cfg.time || '02:00' });
      const jours = h('div', { class: 'inline' }, JOURS.map(([v, l]) => { const c = K.check(l, (cfg.days || []).includes(v)); c.input.dataset.v = v; return c.el; }));
      const ret = K.input({ type: 'number', min: 1, max: 365, value: cfg.retention });
      const loc = K.input({ type: 'number', min: 1, max: 30, value: cfg.local_keep });
      const lireCfg = () => Object.assign({}, cfg, { enabled: on.input.checked, time: heure.value || '02:00',
        days: [...jours.querySelectorAll('input:checked')].map((i) => i.dataset.v), retention: Number(ret.value) || 14, local_keep: Number(loc.value) || 3 });
      grid.append(K.card('Planification', K.form(on.el,
        K.row(K.field('Heure', heure, 'heure de la machine'), K.field('Jours', jours, 'aucun coché = tous les jours')),
        K.row(K.field('Rétention sur chaque destination', ret, 'nombre de fichiers de cette machine gardés (14 par défaut)'), K.field('Copies locales', loc, 'sur cette machine (3 par défaut)')),
        h('div', { class: 'btn-row' }, K.btn('Enregistrer', () => {
          const v = lireCfg(), poser = async (totp) => {
            await K.put('/api/v1/appbackup/settings', { config: v, totp });
            K.toast('Planification enregistrée.', 'ok'); K.refresh();
          };
          return (cfg.enabled && !v.enabled) || v.retention < cfg.retention || v.local_keep < cfg.local_keep
            ? K.reauth('Moins de sauvegardes', 'Des sauvegardes ne seront plus faites, ou seront effacées : confirmer votre identité.', poser) : poser();
        }, 'btn-primary', {}, 'save'))), null, 'calendar-clock'));

      // ---- destinations
      const sftpKey = async () => (await K.post('/api/v1/appbackup/sftp-key')).public_key;
      function editer(d) {
        const f = destForm(d, { existing: !!d, sftpKey });
        const res = h('div');
        K.modal(d ? 'Modifier la destination' : 'Ajouter une destination', h('div', { class: 'form' }, f, res), [
          { label: 'Tester la destination', icon: 'search', left: true, action: async () => {
            K.clear(res).append(K.loading('Écriture, relecture et suppression d\'un fichier d\'essai…'));
            try {
              const v = f.val();
              // destination décrite par le formulaire ; mot de passe vide = celui enregistré pour le même nom court
              const t = await K.post('/api/v1/appbackup/destinations/test', { destination: v, password: f.password() || undefined });
              K.clear(res).append(K.note(K.t('Destination joignable : écriture, relecture et suppression réussies en {ms} ms ; {n} sauvegarde(s) présente(s).', { ms: t.ms, n: t.files }), 'ok'));
            } catch (e) { K.clear(res).append(K.note(K.t(e.detail || e.message), 'danger')); }
            return true;
          } },
          { label: 'Annuler', kind: 'btn-ghost' },
          { label: 'Enregistrer', kind: 'btn-primary', icon: 'save', action: async () => {
            const v = f.val();
            const autres = cfg.destinations.filter((x) => x.id !== (d ? d.id : v.id));
            const passwords = {}; if (f.password()) passwords[v.id] = f.password();
            const r = await K.reauth('Destination de sauvegarde', 'Elle reçoit la sauvegarde complète : confirmer votre identité.', async (totp) => {
              await K.put('/api/v1/appbackup/settings', { config: Object.assign({}, cfg, { destinations: autres.concat([v]) }), passwords, totp });
              K.toast('Destination enregistrée.', 'ok'); K.refresh();
            });
            return r === K.ANNULE;                       // annulé : le formulaire reste ouvert
          } }], { wide: true, icon: 'hard-drive-download' });
      }
      el.append(K.card('Destinations', K.form(
        K.table([{ label: 'Nom', render: (d) => h('b', {}, d.label || d.id) }, { label: 'Type', render: (d) => K.t(TYPES[d.type]) },
          { label: 'Emplacement', render: (d) => h('code', { class: 'mono' }, d.type === 'smb' ? '//' + d.host + '/' + d.share + (d.path ? '/' + d.path : '') : d.type === 'nfs' ? d.host + ':' + d.export + (d.path ? '/' + d.path : '') : d.user + '@' + d.host + ':' + (d.port !== 22 ? d.port + ':' : '') + (d.path || '~')) },
          { label: 'État', render: (d) => (d.enabled ? K.pill('active', 'ok') : K.pill('inactive', 'off')) },
          { label: '', render: (d) => h('div', { class: 'btn-row' },
            K.btn('Tester', async () => {
              const t = await K.post('/api/v1/appbackup/destinations/test', { id: d.id });
              K.toast(K.t('{i} : écriture, relecture et suppression réussies en {ms} ms.', { i: d.id, ms: t.ms }), 'ok');
            }, 'btn-sm', {}, 'search'),
            K.btn('Modifier', () => editer(d), 'btn-sm', {}, 'pencil'),
            K.btn('Retirer', () => K.reauth('Retirer la destination', 'Les fichiers déjà copiés restent sur le serveur : confirmer votre identité.', async (totp) => {
              await K.put('/api/v1/appbackup/settings', { config: Object.assign({}, cfg, { destinations: cfg.destinations.filter((x) => x.id !== d.id) }), totp });
              K.toast('Destination retirée (les fichiers déjà copiés restent sur le serveur).', 'ok'); K.refresh();
            }), 'btn-sm', {}, 'trash-2')) }],
        cfg.destinations, { compact: true, empty: K.t('Aucune destination : les fichiers restent seulement sur cette machine.') }),
        K.note('Flux sortants vers la destination : 445/TCP (SMB), 2049/TCP (NFS 4 ; NFS 3 : 111 et les ports du serveur), 22/TCP (SFTP). Voir la page Ports.'),
        h('div', { class: 'btn-row' }, K.btn('Ajouter une destination', () => editer(null), 'btn-primary', {}, 'plus'))), null, 'hard-drive-download'));

      // ---- historique
      el.append(K.card('Historique', K.table([{ label: 'Date', render: (x) => ts(x.ts) }, { label: 'Origine', render: (x) => (x.manual ? K.t('manuelle') + ' · ' + x.actor : K.t('planifiée')) },
        { label: 'Fichier', render: (x) => (x.file ? h('code', { class: 'mono' }, x.file) : '—') }, { label: 'Taille', render: (x) => (x.size ? K.bytes(x.size) : '—') },
        { label: 'Destinations', render: (x) => h('div', { class: 'inline' }, (x.destinations || []).map((d) => K.pill(d.id, d.ok ? 'ok' : 'danger', false))) },
        { label: 'Résultat', render: (x) => (x.ok ? K.pill('réussie', 'ok') : h('span', { title: x.error || '' }, K.pill('échec', 'danger'))) }],
      s.history || [], { compact: true, empty: K.t('Aucune sauvegarde pour l\'instant.') }), null, 'history'));

      // ---- restaurer
      el.append(K.card('Restaurer une sauvegarde', K.appbackupRestore({ destinations: cfg.destinations }), null, 'hard-drive-download'));
    }
  };
})();
