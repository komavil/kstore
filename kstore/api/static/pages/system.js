// SPDX-License-Identifier: AGPL-3.0-or-later
/* kstore — administration propre à kstore : Système (machine, services, certificat), Mises à jour (kstore + apt),
   Configuration (export/import, révisions). Accès & sécurité, Journaux et Audit : pages de ksocle. */
'use strict';
(function () {
  const { h } = K;
  const RES_LBL = { ok: 'réussi', done: 'terminé', applied: 'appliquée', rolled_back: 'défaite (retour arrière)', running: 'en cours', failed: 'échec', error: 'erreur', denied: 'refusé' };
  const resPill = (r) => K.pill(RES_LBL[r] || r || '—', resKind(r), false);
  const resKind = (r) => ['ok', 'done', 'applied'].includes(r) ? 'ok' : r === 'rolled_back' ? 'warn' : r === 'running' ? 'info' : 'danger';

  function rebootDialog() {
    const host = K.setup.hostname;
    K.confirmDanger('Redémarrer ' + host, 'Tous les partages (SMB, NFS, iSCSI, NVMe/TCP) seront interrompus pendant le redémarrage.', host, async (c, totp) => {
      await K.post('/api/reboot', { confirm: c, totp });
      K.toast('Redémarrage demandé. L\'interface sera de retour dans une à deux minutes.', 'warn', 15000);
    });
  }

  /* ================================================================== Système : machine, services, certificat */
  K.pages.system = {
    title: 'Système',
    async render(el) {
      const admin = K.can('admin');
      const [hi, svc, st, t] = await Promise.all([K.get('/api/host'), K.get('/api/services'), K.state(), K.get('/api/tls')]);
      K.host = hi;
      const actifs = svc.filter((s) => s.active === 'active').length, echecs = svc.filter((s) => s.active === 'failed').length;
      el.append(K.pageHead('Système', (hi.os && hi.os.name || '') + ' · noyau ' + (hi.os && hi.os.kernel || '?'),
        admin ? K.btn('Redémarrer…', () => rebootDialog(), 'btn-danger', {}, 'power') : null,
        { stats: [['clock', K.duree(hi.uptime), 'en service'], ['memory-stick', K.bytes(hi.mem && hi.mem.available), 'RAM libre'],
          ['server-cog', actifs + '/' + svc.length, 'services actifs'], echecs ? ['triangle-alert', String(echecs), 'en échec'] : null] }));

      // ------------------------------------------------------------------ machine
      const grid = h('div', { class: 'grid' });
      el.append(grid);
      grid.append(K.card('Machine', K.kv([['Nom d\'hôte', h('b', {}, hi.hostname)], ['Système', hi.os && hi.os.name], ['Noyau', hi.os && hi.os.kernel],
        ['Virtualisation', hi.virt === 'none' ? 'machine physique' : hi.virt],
        ...(hi.model ? [['Modèle', hi.model]] : []), ['Architecture', hi.arch || '—'],
        ...((hi.temps || []).length ? [['Température', hi.temps.map((t) => t.sensor + ' ' + K.num(+t.celsius, 1) + ' °C').join(' · ')]] : []),
        ['En service depuis', K.duree(hi.uptime)],
        ['Charge', (hi.load || []).map((x) => K.num(+x, 2)).join(' · ')],
        ['Mémoire', h('span', {}, K.bar(K.pct((hi.mem.total - hi.mem.available), hi.mem.total)), K.bytes(hi.mem && hi.mem.available) + ' disponibles / ' + K.bytes(hi.mem && hi.mem.total))],
        ['Heure', K.pill(hi.ntp_synchronized ? 'synchronisée' : 'NON synchronisée', hi.ntp_synchronized ? 'ok' : 'warn', 'clock')], ['Fuseau', hi.timezone],
        ['Serveurs NTP', (hi.ntp_servers || []).join(', ') || 'valeurs par défaut']]), null, 'server'));
      if (admin) {
        const hn = K.input({ value: hi.hostname }), tz = K.input({ value: hi.timezone }), ntp = K.input({ value: (hi.ntp_servers || []).join(', ') });
        grid.append(K.card('Réglages de la machine', K.form(
          K.field('Nom d\'hôte', hn, 'minuscules, 15 caractères maximum ; à changer avant la jonction AD'),
          K.row(K.field('Fuseau horaire', tz, 'ex. Europe/Paris'), K.field('Serveurs NTP', ntp, 'séparés par des virgules')),
          h('div', { class: 'btn-row' }, K.btn('Enregistrer', async () => {
            const b = { timezone: tz.value.trim(), ntp: K.lines(ntp.value) };
            if (hn.value.trim() !== hi.hostname) b.hostname = hn.value.trim();
            await K.put('/api/host', b); K.toast('Réglages enregistrés.', 'ok'); K.renomme(b.hostname); K.refresh();
          }, 'btn-primary', {}, 'save'))), null, 'sliders-horizontal'));
      }

      // ------------------------------------------------------------------ services
      const want = {};
      for (const s of st.services || []) want[s.name] = s.enabled;
      const svcPill = (s) => s.active === 'active' ? K.pill('actif (' + s.sub + ')', 'ok') : s.active === 'failed' ? K.pill('en échec', 'danger') : K.pill(s.active + ' (' + s.sub + ')', 'off');
      const SVC_ICON = { nfs: 'folder-tree', smb: 'folder-tree', iscsi: 'target', nvmet: 'zap', ssh: 'terminal', smartd: 'activity' };
      const SVC_SEC = { nfs: 'shares', smb: 'shares', iscsi: 'block', nvmet: 'block', smartd: 'disks' };
      el.append(h('div', { class: 'sep' }));
      K.master(el, {
        groups: [
          { key: 'partage', title: 'Services de partage', icon: 'server-cog', items: svc.filter((s) => s.service), id: (s) => s.unit, cols: 3,
            row: (s) => ({ icon: SVC_ICON[s.service] || 'server-cog', tone: SVC_SEC[s.service] || 'system', name: s.service.toUpperCase(), sub: s.unit,
              cols: [['Au démarrage', s.enabled], ['Voulu', s.service in want ? (want[s.service] ? 'activé' : 'désactivé') : 'selon les partages'], ['Chargé', s.loaded]],
              end: [svcPill(s)] }) },
          { key: 'systeme', title: 'Services système', icon: 'settings', items: svc.filter((s) => !s.service), id: (s) => s.unit, cols: 2,
            row: (s) => ({ icon: /kstore/.test(s.unit) ? 'package' : 'settings', tone: 'system', name: s.unit.replace(/\.service$/, ''), sub: s.unit,
              cols: [['Au démarrage', s.enabled], ['Sous-état', s.sub]], end: [svcPill(s)] }) },
        ],
        detail: (s) => ({
          icon: s.service ? (SVC_ICON[s.service] || 'server-cog') : 'settings', tone: s.service ? (SVC_SEC[s.service] || 'system') : 'system',
          title: s.service ? s.service.toUpperCase() : s.unit, sub: s.unit, status: [svcPill(s)],
          body: [K.dsection('État systemd', 'activity', K.kv([['Unité', h('span', { class: 'mono' }, s.unit)], ['Actif', s.active], ['Sous-état', s.sub],
            ['Au démarrage', s.enabled], ['Chargé', s.loaded], s.service ? ['État voulu', s.service in want ? (want[s.service] ? 'activé' : 'désactivé') : 'selon les partages configurés'] : null])),
          s.unit === 'kstore-agent.service' ? K.note('Le moteur kstore ne se redémarre pas depuis l\'interface (il porte les opérations en cours).') : null,
          s.unit === 'kstore-api.service' ? K.note('Redémarrer l\'API recharge l\'interface après quelques secondes.') : null],
          actions: admin ? [
            s.service ? K.btn(want[s.service] === false ? 'Activer' : 'Désactiver', () => K.change((d) => {
              const on = want[s.service] === false;
              const i = d.services.findIndex((x) => x.name === s.service);
              if (i >= 0) d.services[i].enabled = on; else d.services.push({ name: s.service, enabled: on });
            }, { label: 'service ' + s.service + (want[s.service] === false ? ' activé' : ' désactivé'), icon: 'server-cog' }), want[s.service] === false ? 'btn-primary' : '', {}, want[s.service] === false ? 'play' : 'circle-pause') : null,
            s.unit !== 'kstore-agent.service' ? K.btn('Redémarrer', async () => {
              await K.post('/api/services/action', { unit: s.unit, action: 'restart' }); K.toast(s.unit + ' redémarré.', 'ok');
              if (s.unit === 'kstore-api.service') setTimeout(() => location.reload(), 4000); else K.refresh();
            }, '', {}, 'refresh-cw') : null] : null,
        }),
        filters: [{ key: 'actifs', label: 'Actifs', icon: 'circle-check', test: (s) => s.active === 'active' }, { key: 'arretes', label: 'Arrêtés ou en échec', icon: 'circle-pause', test: (s) => s.active !== 'active' }],
      });

      // ------------------------------------------------------------------ certificat
      const tlsBody = h('div', { class: 'form' }, t.present ? K.kv([['Sujet', t.subject], ['Émetteur', t.issuer], ['Noms (SAN)', (t.san || []).join(', ')],
        ['Valide du', K.date(t.not_before)], ['Valide jusqu\'au', K.date(t.not_after)], ['Autosigné', t.self_signed ? K.pill('autosigné', 'warn', false) : K.pill('signé par une autorité', 'ok', false)],
        ['Empreinte SHA-256', h('span', { class: 'mono' }, t.sha256)]]) : K.note('Aucun certificat.', 'warn'));
      if (admin) {
        // 1.7.1 : le certificat est rechargé à chaud (pas de redémarrage) ; repli : redémarrage différé de l'API
        const tlsFait = (r, ok) => {
          K.toast(r && r.reloaded ? ok : 'Certificat en place ; l\'API redémarre, la page se recharge.', 'ok', 6000);
          setTimeout(() => location.reload(), r && r.reloaded ? 2000 : 6000);
        };
        const cert = h('textarea', { class: 'input', rows: 7, spellcheck: 'false', 'aria-label': 'certificat PEM' });
        const key = h('textarea', { class: 'input', rows: 7, spellcheck: 'false', 'aria-label': 'clé privée PEM' });
        tlsBody.append(K.advanced('Remplacer le certificat',
          K.field('Certificat (PEM, chaîne complète)', cert), K.field('Clé privée (PEM, non chiffrée)', key, 'Contrôles : correspondance clé/certificat, validité ; le certificat est pris en compte sans redémarrer l\'API.'),
          h('div', { class: 'btn-row' }, K.btn('Installer', () => K.reauth('Remplacer le certificat', 'Toutes les connexions à l\'interface passent par ce certificat : confirmer votre identité.', async (totp) => {
            const r = await K.post('/api/tls', { cert: cert.value, key: key.value, totp }); key.value = '';
            tlsFait(r, 'Certificat installé et en service ; la page se recharge.');
          }), 'btn-primary', {}, 'upload'), K.btn('Régénérer un autosigné', () => K.reauth('Remplacer le certificat', 'Toutes les connexions à l\'interface passent par ce certificat : confirmer votre identité.', async (totp) => {
            tlsFait(await K.post('/api/tls/selfsigned', { totp }), 'Certificat autosigné régénéré et en service ; la page se recharge.');
          }), '', {}, 'refresh-cw'))));
      }
      el.append(h('div', { class: 'sep' }), K.card('Certificat HTTPS', tlsBody, null, 'lock-keyhole'));
    }
  };

  /* ================================================================== Mises à jour */
  function followSelfUpdate(prevVersion) {
    const log = h('pre', { class: 'joblog' });
    const status = h('div', { class: 'jobstatus' }, h('span', { class: 'spin' }), ' Mise à jour de kstore en cours (l\'interface redémarre)…');
    let stop = false;
    K.modal('Mise à jour de kstore', h('div', {}, status, log), [{ label: 'Fermer' }], { wide: true, sticky: true, icon: 'circle-arrow-up', tone: 'system', onClose: () => { stop = true; } });
    async function tick() {
      if (stop) return;
      let s;
      try { s = await K.api('GET', '/api/updates/kstore', undefined, { publique: true }); } catch (_) { setTimeout(tick, 2000); return; }
      if (s.log) { log.textContent = s.log; log.scrollTop = log.scrollHeight; }
      // clé USB : « essai » = nouvelle image écrite, la machine redémarre dessus (retour automatique en cas d'échec)
      if (s.state === 'running' || s.state === 'essai') { setTimeout(tick, 3000); return; }
      K.clear(status);
      if (s.state === 'done') {
        status.append(K.pill((s.result || 'kstore ' + s.installed + ' installé') + '. Rechargement de l\'interface dans 3 s.', 'ok'));
        setTimeout(() => location.reload(), 3000);
      } else if (s.state === 'rolled_back') {
        status.append(K.pill((s.result || 'échec : version précédente rétablie') +
          (s.healthy_after_rollback === false ? ' — ATTENTION : contrôle de santé en échec après retour arrière.' : ''), 'warn', 'rotate-ccw'));
      } else status.append(K.pill('État : ' + (s.state || 'inconnu') + ' · version installée ' + (s.installed || prevVersion), 'danger'));
    }
    setTimeout(tick, 2000);
  }

  /* clé USB : images système A/B en lecture seule, configuration enregistrée sur la clé seulement quand elle change */
  function usbCard(us, admin) {
    const emp = us.emplacements || {}, grub = us.grub || {}, conf = us.conf || {}, ram = us.ram || {}, pe = us.persist || {};
    const der = pe.dernier || {}, ess = us.dernier_essai || {};
    const ligne = (s) => {
      const v = emp[s] || {};
      const pills = [];
      if (us.slot === s) pills.push(K.pill('démarrée', 'ok', false));
      if (grub.kstore_slot === s) pills.push(K.pill('validée', 'info', false));
      if (grub.kstore_try === s) pills.push(K.pill('essai au prochain démarrage', 'warn', false));
      if (v.echec) pills.push(K.pill('n\'a pas démarré', 'danger', false));
      return { s: s.toUpperCase(), v: v.version || '—', k: v.noyau || '—', d: v.construite ? K.date(v.construite) : '—', p: pills, ok: !!v.version, slot: s };
    };
    const autre = us.slot === 'a' ? 'b' : 'a';
    const tbl = K.table([
      { label: 'Emplacement', render: (r) => h('b', {}, r.s) }, { label: 'Version', key: 'v', cls: 'mono' }, { label: 'Noyau', key: 'k', cls: 'mono' },
      { label: 'Écrite le', key: 'd' }, { label: 'État', render: (r) => r.p }], ['a', 'b'].map(ligne), { compact: true });
    const essaiTxt = ess.etat === 'retour_arriere' ? K.note(ess.resultat || 'retour arrière', 'warn')
      : ess.etat === 'reussi' ? K.note(ess.resultat || 'image validée', 'ok') : ess.etat === 'en_essai' ? K.note(K.t('Essai de l\'emplacement {s} en attente.', { s: (ess.slot || '?').toUpperCase() }), 'info') : null;
    const body = h('div', { class: 'form' },
      K.note(us.essai && !us.confirme ? 'Démarrage d\'essai en cours de validation : la configuration n\'est pas encore enregistrée sur la clé.'
        : 'Système en lecture seule sur la clé, fonctionnement en RAM. La configuration est écrite sur la clé seulement quand elle change ; une mise à jour écrit l\'emplacement libre et y démarre, avec retour automatique si le démarrage échoue.', 'info'),
      tbl, essaiTxt,
      K.kv([['Dernier enregistrement', der.ts ? h('span', {}, K.date(der.ts) + ' (' + K.ago(der.ts) + ') · ', K.bytes(der.octets || 0)) : 'aucun depuis le démarrage'],
        ['Enregistrements depuis le démarrage', String(pe.enregistrements_session || 0)],
        ['Écrit sur la clé depuis le démarrage', us.ecrit_cle === null || us.ecrit_cle === undefined ? '—' : K.bytes(us.ecrit_cle)],
        ['Partition de configuration', conf.taille ? K.bytes(conf.taille - conf.libre) + ' / ' + K.bytes(conf.taille) : '—'],
        ['RAM utilisée par le système', ram.taille ? K.bytes(ram.utilise) + ' / ' + K.bytes(ram.taille) : '—'],
        pe.erreur ? ['Erreur d\'enregistrement', K.pill(pe.erreur.message, 'danger', false)] : null]),
      admin ? h('div', { class: 'btn-row' },
        K.btn('Enregistrer la configuration maintenant', async () => {
          const r = await K.post('/api/usb/save');
          K.toast(r.enregistrement ? 'Configuration enregistrée sur la clé.' : 'Configuration inchangée : rien écrit sur la clé.', 'ok'); K.refresh();
        }, '', {}, 'save'),
        (emp[autre] || {}).version && !(emp[autre] || {}).echec ? K.btn(K.t('Démarrer sur l\'image de l\'emplacement {s}…', { s: autre.toUpperCase() }), () => {
          const host = K.setup.hostname;
          K.confirmDanger(K.t('Démarrer sur l\'emplacement {s}', { s: autre.toUpperCase() }),
            K.t('Redémarrage immédiat sur kstore {v} ; retour automatique à l\'image actuelle si elle ne démarre pas.', { v: emp[autre].version }), host, async (c, preuve) => {
              await K.post('/api/usb/basculer', { slot: autre, confirm: c, ...preuve });
              K.toast('Redémarrage demandé. L\'interface sera de retour dans une à deux minutes.', 'warn', 15000);
            }, { root: true });
        }, 'btn-danger', {}, 'rotate-ccw') : null) : null);
    return K.card('Clé USB · images système A/B', body, null, 'layers');
  }

  K.pages.updates = {
    title: 'Mises à jour',
    async render(el) {
      const admin = K.can('admin');
      const u = await K.get('/api/updates');
      const apt = u.apt || {}, lc = u.last_check || {}, ks = u.kstore || {}, src = u.source || {};
      const kc = lc.kstore || {};
      const pk = apt.packages || [];
      const sec = pk.filter((p) => p.security).length;
      const avail = kc.ok && kc.available && kc.latest;
      const cur = ks.installed || kc.current || '—';
      const immuable = !!(K.me && K.me.socle);
      const enClair = String((src.source === 'http' ? src.http_url : src.source === 'gitlab' ? src.gitlab_url : '') || '').startsWith('http://');
      el.append(K.pageHead('Mises à jour', 'Dernière vérification : ' + (lc.ts ? K.date(lc.ts) + ' (' + K.ago(lc.ts) + ')' : 'jamais') +
        (src.auto_check ? ' · automatique toutes les ' + src.interval_h + ' h' : ' · vérification automatique désactivée'),
      admin ? K.btn('Vérifier maintenant', async () => {
        const r = await K.post('/api/updates/check');
        await K.watchJob(r.job, 'Vérification des mises à jour', { icon: 'refresh-cw', onDone: () => K.loadUpdates() }); K.refresh();
      }, 'btn-primary', {}, 'refresh-cw') : null,
      { stats: [['package', cur, 'kstore installé'], ['cloud-download', kc.latest ? kc.latest.version : '—', 'dernière publiée'],
        ['package-check', String(pk.length), 'paquets Debian'], ['shield-alert', String(sec), 'de sécurité'], apt.reboot_required ? ['power', 'requis', 'redémarrage'] : null] }));

      // ------------------------------------------------------------------ kstore
      const kBody = h('div', { class: 'form' },
        h('div', { class: 'upd-hero' }, K.tile('package', 'system', 'otile-lg'),
          h('div', { class: 'o-main' }, h('div', { class: 'upd-ver' }, 'kstore ', h('b', {}, cur), avail ? [K.icon('arrow-right'), h('b', {}, kc.latest.version)] : null),
            h('div', { class: 'muted' }, kc.ok === false ? 'Vérification en échec : ' + kc.error : kc.latest ? 'Dernière publiée : ' + kc.latest.version + (kc.latest.released_at ? ' (' + K.date(kc.latest.released_at) + ')' : '') : 'Aucune version publiée connue')),
          avail ? K.pill('nouvelle version disponible', 'info', 'rocket') : kc.ok ? K.pill('à jour', 'ok') : kc.ok === false ? K.pill('vérification en échec', 'warn') : null),
        avail ? h('div', {}, h('div', { class: 'label-upper' }, 'Notes de version ' + kc.latest.version), h('pre', { class: 'pre' }, kc.latest.notes || '(aucune note)')) : null,
        // système immuable = mise à jour par image (même recherche, mêmes étapes et même confirmation que la page
        // Système immuable : GitHub, signature vérifiée, emplacement libre, « un nœud à la fois » en HA)
        avail && admin && immuable ? h('div', { class: 'inline' }, K.btn(['Mettre à jour ', h('span', { class: 'nocase' }, 'kstore ' + cur + ' → ' + kc.latest.version)],
          () => K.socleMajImage(), 'btn-primary btn-big', {}, 'circle-arrow-up'),
          h('span', { class: 'muted' }, 'Système immuable : le socle et kstore se mettent à jour par étapes, une image et un redémarrage à la fois ; les étapes sont affichées avant la confirmation. Retour automatique si l\'image ne démarre pas saine.')) : null,
        !immuable && enClair ? K.note('Source en http : le paquet peut être remplacé en route avant d\'être installé par root. Passer à une adresse https (carte « Source des mises à jour kstore »).', 'warn') : null,
        avail && admin && !immuable ? h('div', { class: 'inline' }, K.btn(['Mettre à jour ', h('span', { class: 'nocase' }, 'kstore ' + cur + ' → ' + kc.latest.version)], () => K.reauth('Mettre à jour kstore', enClair ? 'Source en http : le paquet peut être remplacé en route avant d\'être installé par root.' : 'Le paquet est installé par root : confirmer votre identité.', async (preuve) => {
          const r = await K.post('/api/updates/kstore', preuve);
          const j = await K.watchJob(r.job, 'Téléchargement et lancement de la mise à jour', { tolerateDown: true, icon: 'cloud-download' });
          if (j && j.state === 'done') followSelfUpdate(ks.installed);
        }, { root: true }), 'btn-primary btn-big', {}, 'circle-arrow-up'), h('span', { class: 'muted' }, 'Empreinte SHA-256 vérifiée ; retour automatique à la version précédente si le contrôle de santé échoue.')) : null,
        ks.state === 'running' ? K.btn('Suivre la mise à jour en cours', () => followSelfUpdate(ks.installed), '', {}, 'activity') : null,
        K.kv([['Source', h('span', { class: 'mono' }, src.source === 'github' ? 'GitHub · ' + (src.github_repo || 'komavil/kstore') : src.source === 'http' ? 'HTTP · ' + src.http_url : 'GitLab · ' + src.gitlab_url + ' · ' + src.project)],
          ['Paquets conservés (retour arrière)', (ks.kept || []).join(', ')],
          ks.state ? ['Dernière mise à jour', h('span', {}, K.pill(({ done: 'réussie', rolled_back: 'échec, retour arrière', running: 'en cours' }[ks.state] || ks.state),
            ks.state === 'done' ? 'ok' : ks.state === 'running' ? 'info' : 'warn', false), ' ', (ks.from || '?') + ' → ' + (ks.to || '?') + (ks.ended ? ' · ' + K.date(ks.ended) : ''))] : null]));
      if (admin && immuable) {
        kBody.append(K.advanced('Machine sans accès à GitHub',
          h('div', { class: 'form' }, K.note('Système immuable : la mise à jour se fait par les fichiers publiés du socle et de kstore, envoyés depuis la page Système immuable (liste des fichiers sur cette page) ; signature et empreintes vérifiées avant l\'écriture.'),
            h('div', { class: 'btn-row' }, K.btn('Ouvrir la page Système immuable', () => K.go('immuable'), '', {}, 'lock')))));
      }
      if (admin && !immuable) {
        const fichier = h('input', { type: 'file', accept: '.deb', class: 'input', 'aria-label': 'paquet kstore .deb' });
        kBody.append(K.advanced('Installer un paquet envoyé depuis ce poste',
          h('div', { class: 'inline' }, fichier, K.btn('Envoyer et mettre à jour', () => {
            const f = fichier.files[0];
            if (!f) { K.toast('Choisir un fichier kstore_X.Y.Z_all.deb.', 'error'); return; }
            return K.reauth('Installer le paquet', 'Le paquet est installé par root : confirmer votre identité.', (preuve) => envoyerDeb(f, preuve), { root: true });
          }, 'btn-primary', {}, 'upload')),
          h('div', { class: 'muted' }, 'Nom, paquet et version contrôlés ; version supérieure à l\'installée exigée ; même retour arrière automatique.')));
        async function envoyerDeb(f, preuve) {
            const fd = new FormData(); fd.append('file', f, f.name); for (const [k, v] of Object.entries(preuve)) if (v) fd.append(k, v);
            const d = await K.envoi('/api/updates/kstore/upload', fd);
            const j = await K.watchJob(d.job, 'Mise à jour vers kstore ' + d.version, { tolerateDown: true, icon: 'upload' });
            if (j && j.state === 'done') followSelfUpdate(ks.installed);
        }
      }
      el.append(K.card('kstore', kBody, null, 'package'));
      if (ks.usb && ks.usb.actif) el.append(usbCard(ks.usb, admin));

      // ------------------------------------------------------------------ apt
      const sel = new Set();
      const rows = pk.map((p) => {
        let c = null;
        if (admin && !immuable && !p.held) { c = h('input', { type: 'checkbox', class: 'pkg-check', checked: true, value: p.name, 'aria-label': 'mettre à jour ' + p.name }); sel.add(p.name);
          c.addEventListener('change', () => { c.checked ? sel.add(p.name) : sel.delete(p.name); }); }
        return Object.assign({ _c: c }, p);
      });
      const tbl = K.table([
        { label: '', render: (p) => p._c },
        { label: 'Paquet', render: (p) => h('span', { class: 'inline' }, K.icon(p.security ? 'shield-alert' : 'package', 'ico-sm'), h('b', {}, p.name)) },
        { label: 'Installé', key: 'installed', cls: 'mono' }, { label: 'Disponible', key: 'candidate', cls: 'mono' },
        { label: 'Type', render: (p) => [p.security ? K.pill('sécurité', 'warn', 'shield-alert') : K.pill('normal', 'off', false), p.held ? K.pill('bloqué', 'info', 'lock') : null] },
        { label: '', cls: 'actions', render: (p) => h('span', { class: 'btn-row' },
          K.btn('Changelog', async () => { const r = await K.get('/api/updates/changelog?package=' + encodeURIComponent(p.name));
            K.modal('Changelog · ' + p.name, h('pre', { class: 'pre' }, r.text), [{ label: 'Fermer' }], { wide: true, icon: 'file-text', tone: 'system' }); }, 'btn-sm', {}, 'file-text'),
          admin ? K.btn(p.held ? 'Débloquer' : 'Bloquer', async () => { await K.post('/api/updates/hold', { package: p.name, hold: !p.held }); K.refresh(); }, 'btn-sm btn-ghost', {}, p.held ? 'lock-keyhole' : 'lock') : null) }],
      rows, { compact: true });
      const aptBody = h('div', { class: 'form' },
        K.kv([['Système', (apt.os && apt.os.name) + ' · noyau ' + (apt.os && apt.os.kernel)], ['Index apt', apt.last_refresh ? K.date(apt.last_refresh) : '—'],
          ['Bloqués', (apt.holds || []).join(', ') || 'aucun']]),
        apt.reboot_required ? K.note('Redémarrage requis' + ((apt.reboot_pkgs || []).length ? ' (' + apt.reboot_pkgs.join(', ') + ')' : '') + '.', 'warn') : null,
        pk.length ? tbl : immuable ? K.note('Système immuable : les paquets Debian sont mis à jour avec les images du socle et de kstore (page Système immuable), jamais un par un.', 'info') : K.empty('package-check', 'Paquets Debian à jour', 'Aucune mise à jour de paquet disponible à la dernière vérification.', null, true),
        immuable && pk.length ? K.note('Système immuable : les paquets Debian sont mis à jour avec les images du socle et de kstore (page Système immuable), jamais un par un.', 'info') : null,
        admin && pk.length && !immuable ? h('div', { class: 'inline' }, K.btn('Mettre à jour les paquets cochés', async () => {
          const all = pk.filter((p) => !p.held).map((p) => p.name);
          const packages = sel.size === all.length ? [] : [...sel];
          if (!sel.size) { K.toast('Aucun paquet sélectionné.', 'error'); return; }
          const r = await K.post('/api/updates/apply', { packages });
          const j = await K.watchJob(r.job, 'Mise à jour des paquets', { icon: 'package', onDone: (job, extra) => {
            const res = job.result || {};
            // 1.8.1 : un paquet choisi encore en attente après la mise à jour n'est jamais présenté comme normal
            const reste = (res.packages || []).filter((x) => !x.held && (!packages.length || packages.includes(x.name))).map((x) => x.name);
            if (reste.length) extra.append(K.note(K.t('Paquets non mis à jour : {l}.', { l: reste.join(', ') }), 'danger'));
            if (res.reboot_required) extra.append(K.note('Redémarrage requis pour terminer la mise à jour.', 'warn'), K.btn('Redémarrer maintenant…', () => rebootDialog(), 'btn-danger', {}, 'power'));
          } });
          K.loadUpdates(); if (j) K.refresh();
        }, 'btn-primary btn-big', {}, 'download'), h('span', { class: 'muted' }, 'Tous cochés par défaut ; journal apt en direct.')) : null,
        apt.reboot_required && admin ? h('div', {}, K.btn('Redémarrer…', () => rebootDialog(), 'btn-danger', {}, 'power')) : null);
      el.append(K.card('Paquets Debian', aptBody, null, 'package-check'));

      // ------------------------------------------------------------------ source
      if (admin) {
        const url = K.input({ value: src.gitlab_url || '' }), proj = K.input({ value: src.project || '' });
        const repo = K.input({ value: src.github_repo || 'komavil/kstore', spellcheck: 'false' });
        const hurl = K.input({ value: src.http_url || '' });
        const iv = K.input({ type: 'number', min: 1, max: 168, value: src.interval_h });
        const auto = K.check('Vérification automatique', src.auto_check, {}, 'indicateur seulement : rien n\'est installé sans clic');
        const tok = K.input({ type: 'password', autocomplete: 'off' });
        const clr = K.check('Supprimer le jeton enregistré', false);
        const ghBox = K.field('Dépôt GitHub', repo, 'propriétaire/dépôt ; releases publiques, aucun jeton');
        const gitBox = h('div', { class: 'form' }, K.row(K.field('URL GitLab', url), K.field('Projet', proj, 'ex. groupe/kstore')),
          K.row(K.field('Jeton d\'accès en lecture (facultatif)', tok, 'vide = inchangé ; stocké hors base, jamais réaffiché'), h('div', { class: 'field' }, clr.el)));
        const httpBox = K.field('URL HTTP', hurl, 'dossier servant kstore-latest.json et le .deb (sortie de build-deb.sh) ; https exigé ; ex. https://depot.exemple.lan');
        const typ = K.choices([{ value: 'github', icon: 'globe', tone: 'system', title: 'Releases GitHub', text: 'Versions publiques du projet, sans jeton.' },
          { value: 'gitlab', icon: 'git-branch', tone: 'system', title: 'Releases GitLab', text: 'Paquets publiés par la CI du projet.' },
          { value: 'http', icon: 'globe', tone: 'system', title: 'Serveur HTTP', text: 'N\'importe quel serveur web qui sert kstore-latest.json.' }], src.source || 'github', () => sync());
        const sync = () => { ghBox.hidden = typ.val() !== 'github'; gitBox.hidden = typ.val() !== 'gitlab'; httpBox.hidden = typ.val() !== 'http'; };
        sync();
        el.append(K.card('Source des mises à jour kstore', h('div', { class: 'form' },
          K.advanced('Modifier la source', K.field('Type de source', typ), ghBox, httpBox, gitBox, K.row(K.field('Intervalle de vérification (h)', iv), h('div', { class: 'field' }, auto.el)),
            h('div', { class: 'btn-row' }, K.btn('Enregistrer', () => K.reauth('Source des mises à jour kstore', 'Le paquet de cette source est installé par root : confirmer votre identité.', async (totp) => {
              const r = await K.put('/api/updates/source', { totp, source: typ.val(), github_repo: repo.value.trim(), http_url: hurl.value.trim(), gitlab_url: url.value.trim(), project: proj.value.trim(), interval_h: +iv.value, auto_check: auto.input.checked,
                token: tok.value || undefined, token_clear: clr.input.checked });
              K.toast(r.avertissement || 'Source enregistrée.', r.avertissement ? 'warn' : 'ok'); K.refresh();
            }), 'btn-primary', {}, 'save')))), null, 'cloud-download'));
      }
    }
  };

  /* ================================================================== Configuration */
  K.pages.config = {
    title: 'Configuration',
    async render(el) {
      const revs = await K.get('/api/revisions');
      const ok = revs.filter((r) => r.status === 'applied').length;
      el.append(K.pageHead('Configuration', 'Fichier de configuration, sauvegarde chiffrée et historique des révisions', null,
        { stats: [['git-branch', String(revs.length), 'révisions'], ['circle-check', String(ok), 'appliquées'], revs[0] ? ['clock', K.ago(revs[0].ts), 'dernière'] : null] }));

      // ---- fichier de configuration (1.7.0) : export YAML, import avec aperçu des différences, nom + TOTP, audit
      const fpass = K.input({ type: 'password', autocomplete: 'new-password' });
      const ffile = h('input', { type: 'file', accept: '.yaml,.yml,.json,application/yaml,application/json', class: 'input', 'aria-label': 'fichier de configuration' });
      const fipass = K.input({ type: 'password', autocomplete: 'off' });
      const apercu = h('div');
      const fb = await K.get('/api/config/firstboot').catch(() => ({}));
      el.append(h('div', { class: 'grid' },
        K.card('Exporter le fichier de configuration', K.form(
          K.note('Fichier YAML (format kstore-config, version 1) : système, réseau, compte admin (hash), annuaire, haute disponibilité et stockage. Sans phrase de passe, aucun secret n\'est inclus ; avec, les secrets (TOTP, CHAP, Keycloak, jeton de mise à jour) sont chiffrés.'),
          K.field('Phrase de passe des secrets (facultative)', fpass, '12 caractères minimum ; vide = secrets exclus'),
          h('div', { class: 'btn-row' }, K.btn('Exporter', () => (fpass.value ? (fn) => K.reauth('Exporter avec les secrets', 'Les secrets sont inclus : confirmer votre identité.', fn) : (fn) => fn(undefined))(async (totp) => {
            const blob = await (await K.api('POST', '/api/config/file/export', { passphrase: fpass.value || undefined, totp }, { brut: true })).blob();
            const a = h('a', { href: URL.createObjectURL(blob), download: 'kstore-config-' + (K.setup.hostname || 'kstore') + '-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '') + '.yaml' });
            document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
            fpass.value = ''; K.toast('Fichier de configuration exporté.', 'ok');
          }), 'btn-primary', {}, 'file-down'),
          h('a', { class: 'btn btn-ghost', href: '/api/config/file/schema', target: '_blank', rel: 'noopener' }, K.icon('file-json'), 'Schéma JSON'))), null, 'file-down'),
        K.card('Importer un fichier de configuration', K.form(
          K.note('Le fichier est validé puis comparé à cette machine : rien n\'est modifié avant votre confirmation (nom de la machine + code TOTP). Le stockage passe ensuite par le plan habituel.'),
          K.field('Fichier (YAML ou JSON)', ffile), K.field('Phrase de passe des secrets', fipass, 'seulement si le fichier contient des secrets chiffrés'),
          h('div', { class: 'btn-row' }, K.btn('Vérifier et comparer', async () => {
            if (!ffile.files.length) { K.toast('Choisir un fichier.', 'error'); return; }
            const text = await ffile.files[0].text();
            const pp = fipass.value;
            K.clear(apercu).append(K.loading());
            try {
              const r = await K.post('/api/config/file/preview', { text, passphrase: pp || undefined });
              montrerApercu(r, text, pp);
            } catch (e) { K.clear(apercu).append(K.note(K.t('Fichier refusé : {e}', { e: K.t(e.detail || e.message) }), 'danger')); }
          }, 'btn-primary', {}, 'search'))), null, 'file-up')));
      if (fb && fb.found) {
        el.append(K.card('Premier démarrage : fichier de configuration', K.form(
          K.kv([['Source', fb.source], ['Date', K.date(fb.ts)], ['Résultat', fb.error ? 'refusé' : fb.ok ? 'appliqué' : 'partiel']]),
          fb.error ? K.note(fb.error, 'danger') : null,
          (fb.sections || []).length ? K.table([{ label: 'Section', render: (x) => x.section }, { label: 'Résultat', render: (x) => K.pill(x.ok ? 'ok' : 'échec', x.ok ? 'ok' : 'danger') }, { label: 'Détail', render: (x) => x.detail }], fb.sections, { compact: true }) : null), null, 'rocket'));
      }
      if (K.socleVersions) await K.socleVersions(el, montrerApercu);   // système immuable : versions signées (1.8.0)
      el.append(apercu);

      function valeur(v) {
        if (v === null || v === undefined) return h('span', { class: 'muted' }, '—');
        return h('code', { class: 'mono' }, typeof v === 'string' ? v : JSON.stringify(v));
      }
      function montrerApercu(r, text, pp) {
        const choix = {};
        const blocs = r.sections.map((s) => {
          const vide = !s.changes.length;
          const c = K.check(s.title, !vide && s.applicable, { disabled: vide || !s.applicable });
          choix[s.key] = c.input;
          return h('div', { class: 'form' }, h('div', { class: 'inline' }, c.el,
            vide ? K.pill('identique', 'off', 'check') : K.pill(K.plural(s.changes.length, 'différence'), 'warn', 'git-compare'),
            s.applicable ? null : K.pill('non applicable', 'danger', 'ban')),
          s.note ? K.note(s.note, s.applicable ? 'info' : 'warn') : null,
          (s.destructive || []).length ? K.note(K.t('Disque effacé : {d}', { d: s.destructive.join(', ') }), 'danger') : null,
          vide ? null : K.advanced(K.t('Différences ({n})', { n: s.changes.length }), K.table([{ label: 'Champ', render: (x) => h('code', { class: 'mono' }, x.path) }, { label: 'Actuel', render: (x) => valeur(x.before) }, { label: 'Fichier', render: (x) => valeur(x.after) }], s.changes.slice(0, 300), { compact: true })));
        });
        const host = K.setup.hostname || '';
        K.clear(apercu).append(K.card('Aperçu de l\'import', K.form(
          r.meta && r.meta.source_host ? K.note(K.t('Fichier exporté de {h} le {d} (kstore {v}).', { h: r.meta.source_host, d: r.meta.created || '?', v: r.meta.kstore_version || '?' })) : null,
          (r.install_only || []).length ? K.note(K.t('Sections lues seulement à l\'installation (ISO), ignorées ici : {s}.', { s: r.install_only.join(', ') })) : null,
          blocs,
          h('div', { class: 'btn-row' }, K.btn('Appliquer les sections cochées', () => {
            const sections = Object.keys(choix).filter((k) => choix[k].checked);
            if (!sections.length) { K.toast('Aucune section cochée.', 'error'); return; }
            const autres = sections.filter((k) => k !== 'storage');
            K.confirmDanger('Importer la configuration', K.t('Sections appliquées : {s}. Le réseau éventuel est appliqué en essai, à confirmer dans la page Réseau.', { s: sections.map((k) => K.t(r.sections.find((s) => s.key === k).title)).join(', ') }), host, async (c, preuve) => {
              if (autres.length) {
                const a = await K.post('/api/config/file/apply', { text, passphrase: pp || undefined, sections: autres, confirm: c, ...preuve });
                await K.watchJob(a.job, 'Import de la configuration', { icon: 'file-up' });
              }
              if (sections.includes('storage') && r.storage_desired) await K.planApply(r.storage_desired, {}, { reason: 'import du fichier de configuration' });
              K.refresh();
            }, { root: true });
          }, 'btn-primary', {}, 'play'))), null, 'git-compare'));
      }

      // ---- sauvegarde chiffrée au format 1.6 (toujours lisible)
      const pass = K.input({ type: 'password', autocomplete: 'new-password' });
      const file = h('input', { type: 'file', accept: 'application/json,.json', class: 'input', 'aria-label': 'fichier de configuration' });
      const ipass = K.input({ type: 'password', autocomplete: 'off' });
      el.append(K.advanced('Sauvegarde complète (format 1.6)', h('div', { class: 'grid' },
        K.card('Exporter la configuration', K.form(
          K.note('Fichier JSON : état désiré, réglages (Keycloak, mises à jour) et secrets (CHAP, secret OIDC) chiffrés avec la phrase de passe.'),
          K.field('Phrase de passe', pass, '12 caractères minimum ; indispensable pour réimporter'),
          h('div', { class: 'btn-row' }, K.btn('Exporter', () => K.reauth('Exporter la configuration', 'Le fichier porte les secrets : confirmer votre identité.', async (totp) => {
            const doc = await K.post('/api/config/export', { passphrase: pass.value, totp });
            const blob = new Blob([JSON.stringify(doc, null, 1)], { type: 'application/json' });
            const a = h('a', { href: URL.createObjectURL(blob), download: 'kstore-config-' + (K.setup.hostname || 'kstore') + '-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '') + '.json' });
            document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
            pass.value = ''; K.toast('Configuration exportée.', 'ok');
          }), 'btn-primary', {}, 'file-down'))), null, 'file-down'),
        K.card('Importer une configuration', K.form(
          K.note('Les réglages et secrets sont restaurés ; l\'état désiré importé est présenté sous forme de plan avant toute application.', 'warn'),
          K.field('Fichier', file), K.field('Phrase de passe', ipass),
          h('div', { class: 'btn-row' }, K.btn('Importer et voir le plan', async () => {
            if (!file.files.length) { K.toast('Choisir un fichier.', 'error'); return; }
            let doc;
            try { doc = JSON.parse(await file.files[0].text()); } catch (e) { K.toast('Fichier JSON illisible : ' + e.message, 'error'); return; }
            return K.reauth('Importer la configuration', 'Comptes, secrets et accès sont réécrits : confirmer votre identité.', async (preuve) => {
              const r = await K.post('/api/config/import', { document: doc, passphrase: ipass.value, ...preuve });
              ipass.value = '';
              await K.showPlan(r.desired, {}, r.plan, { reason: 'import de configuration' });
            }, { root: true });
          }, 'btn-primary', {}, 'file-up'))), null, 'file-up'))));

      el.append(h('div', { class: 'sep' }));
      const detailCache = {};
      K.master(el, {
        groups: [{ key: 'rev', title: 'Révisions de la configuration', icon: 'git-branch', items: revs, id: (r) => r.id, cols: 2,
          row: (r) => ({ icon: r.status === 'applied' ? 'git-branch' : 'rotate-ccw', tone: r.status === 'applied' ? 'volumes' : 'block', name: 'Révision ' + r.id, sub: r.reason || '—',
            cols: [['Date', K.ago(r.ts)], ['Acteur', r.actor]], end: [resPill(r.status)] }),
          empty: K.empty('git-branch', 'Aucune révision', 'Chaque application d\'un plan crée une révision.', null, true) }],
        detail: (r) => {
          const res = h('div', {}, K.loading());
          const load = detailCache[r.id] || (detailCache[r.id] = K.get('/api/revisions/' + r.id));
          load.then((d) => K.clear(res).append(
            K.dsection('Résultat', 'list-checks', h('pre', { class: 'pre' }, JSON.stringify(d.result, null, 1))),
            K.dsection('État désiré', 'file-json', K.advanced('Afficher le JSON', h('pre', { class: 'pre' }, JSON.stringify(d.desired, null, 1)))))).catch((e) => K.clear(res).append(K.note(e.detail || e.message, 'danger')));
          return {
            icon: 'git-branch', tone: 'system', title: 'Révision ' + r.id, sub: K.date(r.ts) + ' · ' + r.actor, status: [resPill(r.status)],
            body: [K.dsection('Révision', 'info', K.kv([['Date', K.date(r.ts)], ['Acteur', r.actor], ['Motif', r.reason], ['Résultat', r.status]])), res],
            actions: K.can('admin') && r.status === 'applied' ? [K.btn('Revenir à cette révision', async () => {
              const d = await load;
              await K.planApply(d.desired, {}, { reason: 'retour à la révision ' + r.id });
            }, 'btn-primary', {}, 'rotate-ccw')] : null,
          };
        },
        filters: [{ key: 'ok', label: 'Appliquées', icon: 'circle-check', test: (r) => r.status === 'applied' }, { key: 'ko', label: 'Défaites ou en échec', icon: 'rotate-ccw', test: (r) => r.status !== 'applied' }],
      });
    }
  };
})();
