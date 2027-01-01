// SPDX-License-Identifier: AGPL-3.0-or-later
/* kstore — ce qui n'existe que dans kstore, autour des pages d'administration de ksocle : page « vCenter » (cadre du vSphere Client, jetons du plugin vCenter), compléments des pages Alertes (relevé, seuils,
   Prometheus, derniers envois) et Journaux (sévérité, paquet du pair), étapes « Machine » et « Sauvegarde » de
   l'assistant de premier démarrage, restauration depuis cet assistant. */
'use strict';
(function () {
  const { h } = K;
  const JOURS = [['Mon', 'lundi'], ['Tue', 'mardi'], ['Wed', 'mercredi'], ['Thu', 'jeudi'], ['Fri', 'vendredi'], ['Sat', 'samedi'], ['Sun', 'dimanche']];
  const TYPE_ENVOI = { alert: 'alerte', reminder: 'rappel', resolved: 'résolu', event: 'événement', test: 'test', report: 'rapport' };
  const SEVERITES = [['emerg', 'Urgence'], ['alert', 'Alerte'], ['crit', 'Critique'], ['err', 'Erreur'], ['warning', 'Avertissement'],
    ['notice', 'Notice'], ['info', 'Information'], ['debug', 'Débogage']];

  const lignes = (txt) => txt.split('\n').map((x) => x.trim()).filter(Boolean);

  /* ================================================================== vCenter */
  /* Désactivée par défaut : origines HTTPS des vCenter autorisées à afficher l'interface dans un cadre (frame-ancestors des
     pages de l'interface seulement, jamais de l'API) ; recopiées au pair en haute disponibilité. */
  function carteVcenter(integ) {
    const orig = h('textarea', { class: 'input mono', rows: 3, spellcheck: 'false', 'aria-label': 'origines vCenter', placeholder: 'https://vc.exemple.lan' });
    orig.value = (integ.origines || []).join('\n');
    return K.card('Intégration vCenter', K.form(
      h('div', { class: 'inline' }, integ.actif ? K.pill('activée', 'warn', 'puzzle') : K.pill('désactivée', 'off', 'puzzle')),
      K.field('Origines autorisées (une par ligne)', orig, 'https://hôte[:port] des vCenter enregistrés, sans chemin ; vide = désactivée'),
      K.note('Ces vCenter peuvent afficher les pages de l\'interface kstore dans un cadre du vSphere Client. L\'API n\'est jamais concernée ; les autres sites restent refusés. En haute disponibilité, le réglage est recopié sur le pair.'),
      h('div', { class: 'btn-row' }, K.btn('Enregistrer', async () => {
        await K.put('/api/v1/vsphere/integration', { origines: lignes(orig.value) });
        K.toast('Intégration vCenter enregistrée.', 'ok'); K.refresh();
      }, 'btn-primary', {}, 'save'))), null, 'puzzle');
  }

  function nouveauJeton() {
    const name = K.input({}), days = K.input({ type: 'number', min: 1, max: 730, value: 730 });
    K.modal('Nouveau jeton vSphere', K.form(K.row(K.field('Nom', name, 'minuscules, ex. vcenter'), K.field('Validité (jours)', days, '1 à 730')),
      K.note('Pour le plugin kstore de vCenter. Le jeton ne sert qu\'aux routes /api/v1/vsphere : créer, agrandir, supprimer les datastores NFS et iSCSI « vs-… », leurs accès et leurs snapshots. Tout le reste de l\'API lui est refusé.')),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Créer', kind: 'btn-primary', icon: 'plus', action: () => K.reauth('Nouveau jeton vSphere', 'Ce jeton agit sur les datastores jusqu\'à son expiration : confirmer votre identité.', async (totp) => {
      const r = await K.post('/api/access/tokens', { name: name.value.trim(), role: 'vsphere', days: +days.value, totp });
      K.modal('Jeton créé', h('div', {}, K.note('Copier ce jeton maintenant : il ne sera plus affiché. En-tête : Authorization: Bearer <jeton>.', 'warn'),
        h('pre', { class: 'pre' }, r.token)), [{ label: 'Fermer', action: () => K.refresh() }], { icon: 'fingerprint', tone: 'system', sticky: true });
    }).then((r) => r === K.ANNULE) }], { icon: 'fingerprint', tone: 'system' });
  }
  function carteJetons(jetons) {
    const nouveau = (k) => K.btn('Nouveau jeton', nouveauJeton, k, {}, 'plus');
    return K.card('Jetons du plugin vCenter', jetons.length ? K.table([
      { label: 'Nom', render: (x) => h('span', { class: 'inline' }, K.icon('fingerprint', 'ico-sm'), h('b', {}, x.name)) },
      { label: 'Expire', render: (x) => K.date(x.expires) }, { label: 'Dernier usage', render: (x) => x.last_used ? K.ago(x.last_used) : 'jamais' }, { label: 'Par', key: 'actor' },
      { label: '', cls: 'actions', render: (x) => K.btn('Révoquer', async () => { await K.del('/api/access/tokens/' + encodeURIComponent(x.id)); K.refresh(); }, 'btn-sm btn-danger', {}, 'trash-2') }],
    jetons, { compact: true }) : K.empty('fingerprint', 'Aucun jeton vSphere', 'Jeton réservé au plugin kstore de vCenter, limité aux datastores.', nouveau('btn-primary'), true),
    jetons.length ? nouveau('btn-sm') : null, 'fingerprint');
  }

  K.pages.machine = {
    async render(el) {
      const [integ, jetons] = await Promise.all([K.get('/api/v1/vsphere/integration'), K.get('/api/v1/access/vsphere')]);
      el.append(K.pageHead('vCenter', 'Intégration au vSphere Client', null, { stats: [
        ['puzzle', integ.actif ? 'activée' : 'désactivée', 'intégration vCenter'], ['fingerprint', String(jetons.length), 'jetons vSphere']] }),
      carteVcenter(integ), carteJetons(jetons));
    },
  };

  /* ================================================================== Accès & sécurité (page de ksocle) */
  K.ajouts.access = (zone) => {
    zone.append(K.note(h('span', {}, 'Affichage dans le vSphere Client et jetons du plugin vCenter : page ', h('a', { href: '#/machine' }, 'vCenter'), '.')));
  };

  /* ================================================================== Alertes (page de ksocle) : relevé, seuils, métriques, envois */
  K.ajouts.alerts = async (zone, ctx) => {
    let st, desired;
    try { [st, desired] = await Promise.all([K.get('/api/alerts'), K.desired()]); } catch (e) { if (ctx.actif()) zone.append(K.note(e.detail || e.message, 'danger')); return; }
    if (!ctx.actif()) return;
    const s = st.seuils, grid = h('div', { class: 'grid' });
    grid.append(K.card('Relevé du stockage', K.form(
      st.cycle_error ? K.note('Dernier envoi en échec : ' + st.cycle_error, 'danger') : null,
      (st.collect_errors || []).length ? K.note('Relevé incomplet : ' + st.collect_errors.join(' ; '), 'warn') : null,
      K.kv([['Dernier relevé', st.last_cycle ? K.ago(st.last_cycle) : '—'], ['Dernier rapport', st.last_report ? K.date(st.last_report.ts) + ' · ' + st.last_report.subject : '—']]),
      K.note(K.t('Relevé toutes les {n} s. Un problème doit être vu sur deux relevés de suite avant l\'envoi ; il est déclaré résolu après deux relevés sans lui.', { n: st.interval || 60 })),
      K.note('Alertes immédiates : disque en panne ou SMART dégradé, disque absent, RAID ou pool dégradé ou en reconstruction, erreurs ZFS, jobs en échec, réplication DRBD déconnectée, bascule HA, volume presque plein, certificat qui expire, échec de mise à jour, service de partage en échec. Le rapport donne l\'état des disques, des pools, des volumes, des partages et du cluster.'),
      h('div', { class: 'btn-row' }, K.btn('Relever maintenant', async () => {
        const r = await K.post('/api/alerts/check');
        K.toast(r.skipped ? 'Relevé reporté : ' + r.skipped : K.t('{p} problème(s), {e} e-mail(s) envoyé(s).', { p: r.problems, e: r.sent }) + (r.errors && r.errors.length ? ' ' + r.errors[0] : ''), r.errors && r.errors.length ? 'warn' : 'ok', 8000);
        K.refresh();
      }, '', {}, 'refresh-cw'), s ? K.btn('Envoyer le rapport maintenant', async () => {
        const r = await K.post('/api/alerts/report');
        K.toast(K.t('Rapport envoyé à {to}.', { to: (r.to || []).join(', ') }), 'ok', 8000);
      }, '', {}, 'calendar-clock') : null)), null, 'triangle-alert'));

    if (s) {
      const pct = K.input({ type: 'number', min: 50, max: 99, value: s.volume_pct }), cert = K.input({ type: 'number', min: 1, max: 365, value: s.cert_days });
      const rappel = K.input({ type: 'number', min: 0, max: 720, value: s.reminder_hours }), nom = K.input({ value: s.sender_name });
      const resolu = K.check('E-mail « résolu » au retour à la normale', s.resolved), jour = K.select(JOURS, s.report_weekday);
      const usages = (s.recipients || []).map((x) => [x.address, K.select([['both', 'Alertes et rapport'], ['alerts', 'Alertes seulement'], ['report', 'Rapport seulement']], x.kind, { 'aria-label': x.address })]);
      grid.append(K.card('Seuils et rappels', K.form(
        K.row(K.field('Volume presque plein à partir de (%)', pct), K.field('Certificat : alerter quand il expire dans moins de (jours)', cert)),
        K.row(K.field('Rappel tant que le problème dure (heures, 0 = jamais)', rappel), K.field('Jour du rapport hebdomadaire', jour)),
        K.field('Nom affiché de l\'expéditeur', nom), resolu.el,
        usages.map(([a, sel]) => K.field(K.t('{a} reçoit', { a }), sel)),
        h('div', { class: 'btn-row' }, K.btn('Enregistrer', async () => {
          await K.put('/api/alerts/seuils', { volume_pct: +pct.value, cert_days: +cert.value, reminder_hours: +rappel.value, resolved: resolu.input.checked,
            report_weekday: jour.value, sender_name: nom.value.trim(), kinds: Object.fromEntries(usages.map(([a, sel]) => [a, sel.value])) });
          K.toast('Réglages enregistrés.', 'ok'); K.refresh();
        }, 'btn-primary', {}, 'save'))), null, 'gauge'));
    }

    const ouvert = !!(desired.metrics && desired.metrics.public);
    const pub = K.check('Ouvert sans authentification', ouvert, {}, 'Déconseillé hors d\'un réseau d\'administration : noms des volumes et état de la machine visibles par tous.');
    grid.append(K.card('Métriques Prometheus', K.form(
      K.kv([['Adresse', h('span', { class: 'mono' }, 'https://' + location.host + '/metrics')], ['Accès', ouvert ? 'ouvert' : 'jeton d\'API (rôle Lecteur ou plus)']]),
      K.note('Débit, IOPS et latence par disque (compteurs /proc/diskstats), capacité des volumes et des pools, ratios de compression ZFS / VDO, état des RAID et du cluster HA, alertes actives, expiration du certificat. Créer un jeton d\'API en lecture dans Accès & sécurité.'),
      h('pre', { class: 'pre' }, 'scrape_configs:\n  - job_name: kstore\n    scheme: https\n    tls_config: { insecure_skip_verify: true }   # ' + K.t('certificat autosigné') + '\n    authorization: { credentials_file: /etc/prometheus/kstore.jeton }\n    static_configs: [ { targets: [\'' + location.host + '\'] } ]'),
      h('div', { class: 'btn-row' }, pub.el, K.btn('Enregistrer', () => K.change((d) => { d.metrics = pub.input.checked ? { public: true } : null; },
        { label: 'accès aux métriques Prometheus', icon: 'activity' }), '', {}, 'check'), h('a', { class: 'btn', href: '#/access?onglet=jetons' }, K.icon('key'), 'Jetons d\'API'))), null, 'activity'));

    zone.append(grid, K.card('Derniers envois', K.table([
      { label: 'Heure', render: (x) => (x.ts ? K.date(x.ts) : '—') }, { label: 'Type', render: (x) => TYPE_ENVOI[x.kind] || x.kind },
      { label: 'Objet', render: (x) => x.subject }, { label: 'Destinataires', render: (x) => (x.to || []).join(', ') },
      { label: 'Résultat', render: (x) => (x.ok ? K.pill(x.tls || 'envoyé', 'ok') : h('span', { title: x.error || '' }, K.pill('échec', 'danger'))) },
    ], (st.sent || []).slice(0, 20), { empty: 'Aucun envoi pour l\'instant.', compact: true }), null, 'inbox'));
  };

  /* ================================================================== Journaux (page de ksocle) : sévérité, paquet du pair */
  K.ajouts.logs = async (zone, ctx) => {
    let desired, obs, ha;
    try { [desired, obs, ha] = await Promise.all([K.desired(), K.get('/api/syslog'), K.get('/api/ha').catch(() => null)]); } catch (e) { if (ctx.actif()) zone.append(K.note(e.detail || e.message, 'danger')); return; }
    if (!ctx.actif()) return;
    const cl = ha && ha.agent && ha.agent.enabled ? ha.agent : null, sl = desired.syslog, grid = h('div', { class: 'grid' });
    const sev = K.select(SEVERITES, sl ? sl.severity : 'info', { disabled: !sl });
    grid.append(K.card('Envoi par rsyslog', K.form(
      K.note('Les journaux de cette machine sont envoyés au serveur à partir de la sévérité choisie. Si le serveur est injoignable, ils sont gardés sur disque (512 Mio au plus) et envoyés à son retour.' + (cl ? ' En haute disponibilité, le réglage s\'applique aux deux nœuds.' : '')),
      K.kv([['État', obs.active ? h('span', {}, K.dot('ok'), ' rsyslog actif') : h('span', {}, K.dot('ko'), ' rsyslog arrêté')]]),
      K.field('Sévérité minimale', sev, sl ? null : 'après l\'enregistrement du serveur syslog'),
      sl ? h('div', { class: 'btn-row' }, K.btn('Enregistrer', () => K.change((d) => { d.syslog.severity = sev.value; }, { label: 'sévérité des journaux envoyés', icon: 'arrow-up-right' }), 'btn-primary', {}, 'check')) : null), null, 'arrow-up-right'));
    if (cl) {
      grid.append(K.card('Paquet de logs des deux nœuds', K.form(
        K.note('Une seule archive avec le paquet de cette machine et celui de l\'autre nœud. Mots de passe, jetons, clés et secrets sont masqués.'),
        h('div', { class: 'btn-row' }, K.btn('Télécharger le paquet des deux nœuds', async () => {
          K.toast('Préparation du paquet (jusqu\'à une minute)…', 'info', 60000);
          await K.telecharger('/api/support/bundle', { method: 'POST', body: { pair: true } }, 'kstore-support.tar.gz');
          K.toast('Paquet de logs téléchargé.', 'ok');
        }, '', {}, 'download'))), null, 'file-down'));
    }
    zone.append(grid);
  };

  /* ================================================================== assistant de premier démarrage : étapes de kstore */
  /* zone : contenu de l'étape ; session : ouverte par le code de premier accès ; suite() : étape suivante ; erreur(ex, zone d'erreur) */
  async function etapeMachine(zone, { session, suite, erreur }) {
    const err = h('div', { class: 'form-erreur', role: 'alert' });
    zone.className = 'kst'; zone.append(K.loading());
    let host = {};
    try { host = await K.api('GET', '/api/v1/setup/machine', undefined, { publique: true, entetes: { 'X-Setup-Session': session } }); } catch (e) { erreur(e, err); }
    const hn = K.input({ value: host.hostname || '' }), tz = K.input({ value: host.timezone || 'Europe/Paris' }), ntp = K.input({ value: (host.ntp_servers || []).join(', ') });
    K.clear(zone).append(h('div', { class: 'form' },
      h('p', { class: 'wiz-lead' }, 'Le nom d\'hôte devient le nom NetBIOS en cas de jonction à un domaine : à fixer maintenant.'),
      K.row(K.field('Nom d\'hôte', hn, 'minuscules, 15 caractères maximum (limite NetBIOS)'), K.field('Fuseau horaire', tz)),
      K.field('Serveurs NTP', ntp, 'séparés par des virgules ; vide = valeurs par défaut'), err,
      h('div', { class: 'btn-row' }, K.btn('Garder ces valeurs', suite, 'btn-ghost'), K.btn('Enregistrer', async () => {
        const b = { session, timezone: tz.value.trim(), ntp: K.lines(ntp.value) };
        if (hn.value.trim() && hn.value.trim() !== host.hostname) b.hostname = hn.value.trim();
        try { await K.api('PUT', '/api/v1/setup/machine', b, { publique: true }); suite(); } catch (e) { erreur(e, err); }
      }, 'btn-primary', {}, 'save'))));
  }

  /* Sauvegarde de l'application : phrase de passe, destination (NAS), chaque jour à 02:00, 14 fichiers gardés. */
  function etapeSauvegarde(zone, { session, suite, erreur }) {
    const appel = (m, u, b) => K.api(m, '/api/v1/setup/' + u, Object.assign({ session }, b), { publique: true });
    const p1 = K.input({ type: 'password', autocomplete: 'new-password' }), p2 = K.input({ type: 'password', autocomplete: 'new-password' });
    const heure = K.input({ type: 'time', value: '02:00' }), ret = K.input({ type: 'number', min: 1, max: 365, value: 14 });
    const avecDest = K.check('Copier chaque sauvegarde sur un NAS ou un serveur', true);
    const df = K.appbackupDestForm({}, { compact: true, sftpKey: async () => (await appel('POST', 'appbackup/sftp-key', {})).public_key });
    const res = h('div'), err = h('div', { class: 'form-erreur', role: 'alert' });
    avecDest.input.addEventListener('change', () => { df.style.display = avecDest.input.checked ? '' : 'none'; });
    zone.className = 'kst';
    zone.append(h('div', { class: 'form' },
      h('p', { class: 'wiz-lead' }, 'Fichier .kbak chiffré qui contient tout l\'état de cette machine (comptes, secrets, certificats, réglages, partages, planifications), distinct du fichier de configuration. Proposé chaque jour vers un NAS ; modifiable dans Administration › Sauvegarde de l\'application.'),
      K.row(K.field('Phrase de passe de chiffrement', p1, '12 caractères minimum ; indispensable pour restaurer'), K.field('Confirmation', p2)),
      K.row(K.field('Heure de la sauvegarde quotidienne', heure), K.field('Rétention', ret, 'fichiers gardés sur la destination')),
      avecDest.el, df, res, err,
      h('div', { class: 'btn-row' }, K.btn('Plus tard', suite, 'btn-ghost'), K.btn('Tester la destination', async () => {
        K.clear(err); K.clear(res).append(K.loading('Écriture, relecture et suppression d\'un fichier d\'essai…'));
        try {
          const x = await appel('POST', 'appbackup/test', { destination: df.val(), password: df.password() || undefined });
          K.clear(res).append(K.note(K.t('Destination joignable : écriture, relecture et suppression réussies en {ms} ms ; {n} sauvegarde(s) présente(s).', { ms: x.ms, n: x.files }), 'ok'));
        } catch (e) { K.clear(res); erreur(e, err); }
      }, '', {}, 'search'), K.btn('Planifier', async () => {
        if (p1.value !== p2.value) { err.textContent = K.t('Les deux phrases de passe diffèrent.'); return; }
        const v = df.val(), avec = avecDest.input.checked;
        try {
          await appel('PUT', 'backup', { passphrase: p1.value, passwords: avec && df.password() ? { [v.id]: df.password() } : {},
            config: { enabled: true, time: heure.value || '02:00', days: [], retention: Number(ret.value) || 14, local_keep: 3, destinations: avec ? [v] : [] } });
          suite();
        } catch (e) { erreur(e, err); }
      }, 'btn-primary', {}, 'calendar-clock'))));
  }
  K.etapesInstallation = [{ id: 'machine', titre: 'kst.e_machine', rendre: etapeMachine }, { id: 'sauvegarde', titre: 'kst.e_sauvegarde', rendre: etapeSauvegarde }];

  /* « Restaurer une sauvegarde » au lieu de créer le compte. */
  K.restaurerInstallation = (zone, { session, retour }) => {
    zone.className = 'kst';
    zone.append(h('p', { class: 'wiz-lead' }, 'Cette machine reprend exactement l\'état d\'une autre (ou d\'elle-même avant réinstallation) : comptes de l\'interface, double authentification, secrets, certificats, réglages, partages, planifications. Les données des volumes ne sont pas dans le fichier.'),
      K.appbackupRestore({ setup: session }),
      h('div', { class: 'btn-row' }, K.btn('Revenir au premier démarrage', retour, 'btn-ghost', {}, 'chevron-left')));
  };
})();
