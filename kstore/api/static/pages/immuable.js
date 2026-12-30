/* kstore — Administration › Système immuable (1.8.0) : les deux images signées superposées au démarrage, socle et kstore
   (version, autre emplacement, essai, refus, paire en service, fenêtre de support), contrôle d'intégrité et
   attestation, mise à jour par étapes (une image et un redémarrage à la fois), bascule d'une image, redémarrage « nettoyage », accès système (root, shell, SSH) et réinitialisation, disque de données, réinstallation depuis l\'ISO de dépannage.
   API : /api/socle (kstore/api/socle.py). Historique de la configuration signée : page Configuration. */
'use strict';
(function () {
  const { h } = K;

  /* Accès système et réinitialisation : cartes, gestes et bandeau de ksocle (web/appliance/immuable.js, chargé avant) ; propres à
     kstore : cette page remplace la sienne, l'administrateur confirme avec son compte (vérifié par le moteur root), et le stockage
     n'est jamais effacé. */
  SOCLE_MENU.splice(SOCLE_MENU.findIndex((m) => m.route === 'immuable'), 1);
  Object.assign(I18N.fr, {
    'im.reinit_aide': 'Les disques de stockage ne sont jamais touchés : pools et volumes reviennent en restaurant une sauvegarde de l\'application (.kbak), à garder hors de la machine. La configuration est d\'abord sauvegardée, puis la machine redémarre comme à la première mise en service. Refusé sur le nœud actif d\'un cluster et pendant une synchronisation. Pour retirer aussi les images, réinstaller depuis l\'ISO.',
    'im.reinit_reglages_aide': 'Comptes, réglages, partages, cluster, certificat et clés d\'accès effacés ; les sauvegardes locales de l\'application et les journaux d\'audit sont gardés.',
    'im.reinit_donnees_aide': 'Tout le disque de données de {a} est effacé, sauvegardes locales et journaux compris ; pas les disques de stockage.',
  });
  Object.assign(I18N.en, {
    'im.reinit_aide': 'Storage disks are never touched: pools and volumes come back by restoring an application backup (.kbak), to be kept outside the machine. The configuration is backed up first, then the machine restarts as for its first start. Refused on the active node of a cluster and during a synchronisation. To remove the images as well, reinstall from the ISO.',
    'im.reinit_reglages_aide': 'Accounts, settings, shares, cluster, certificate and access keys are erased; the local application backups and the audit logs are kept.',
    'im.reinit_donnees_aide': 'The whole data disk of {a} is erased, local backups and logs included; not the storage disks.',
  });
  window.confirmationImmuable = (action, champs = '') => new Promise((fini) => {
    const plus = h('div', { class: 'form' }), nom = K.input({ autocomplete: 'off', spellcheck: 'false' }), preuve = K.preuveRoot();
    plus.innerHTML = champs;
    const form = h('div', { class: 'form' }, champs ? plus : null, K.field(K.nomAConfirmer(hote()), nom), preuve.el);
    let r = null;
    K.modal(action, form, [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Confirmer', kind: 'btn-danger-fill', icon: 'triangle-alert', action: () => {
      if (nom.value !== hote()) { K.toast('Le nom saisi ne correspond pas.', 'error'); return true; }
      const v = preuve.val();
      r = { machine: nom.value, secret: v.compte_local === undefined ? v.totp || '' : v, form };
      return undefined;
    } }], { icon: 'terminal', tone: 'block', onClose: () => fini(r) });
  });
  const JOURS = [['Mon', 'lundi'], ['Tue', 'mardi'], ['Wed', 'mercredi'], ['Thu', 'jeudi'], ['Fri', 'vendredi'], ['Sat', 'samedi'], ['Sun', 'dimanche'], ['*', 'tous les jours']];
  const court = (x) => (x ? String(x).slice(0, 16) + '…' : '—');
  const hote = () => K.setup.hostname;
  /* Réglages du socle : couper le contrôle d'intégrité, son redémarrage automatique ou le nettoyage planifié demande
     la même confirmation que les actions du système (nom de la machine + ré-authentification). */
  const reglagesEnregistrer = async (reglages, coupe) => {
    const fini = () => { K.toast('Réglages enregistrés.', 'ok'); K.refresh(); };
    if (!coupe) { await K.put('/api/socle/reglages', { reglages }); fini(); return; }
    K.confirmDanger('Couper une protection du système', 'Le contrôle d\'intégrité ou le redémarrage « nettoyage » planifié est désactivé : une compromission resterait en place plus longtemps.', hote(), async (c, totp) => {
      await K.put('/api/socle/reglages', { reglages, confirm: c, totp }); fini();
    });
  };

  function controles(liste) {
    return K.table([
      { label: 'Contrôle', render: (c) => h('b', {}, K.t(c.controle)) },
      { label: 'Résultat', render: (c) => K.pill(c.ok ? 'conforme' : 'écart', c.ok ? 'ok' : 'danger', c.ok ? 'circle-check' : 'triangle-alert') },
      { label: 'Détail', render: (c) => K.t(c.detail) }], liste || [], { compact: true });
  }

  function attestation(r) {
    const a = r.appli || null;
    const empreinte = (x) => h('code', { class: 'mono' }, x || '—');
    const body = h('div', { class: 'form' },
      r.erreur ? K.note(r.erreur, 'danger') : K.note(r.ok ? (a ? 'Les images en service sont identiques aux versions publiées : empreintes racine dm-verity et image noyau unifiée conformes, empreintes publiées signées par l\'éditeur.'
        : 'L\'image en service est identique à la version publiée : empreinte racine dm-verity et image noyau unifiée conformes, empreintes publiées signées par l\'éditeur.')
        : a ? 'Au moins une image en service NE correspond PAS à la version publiée.' : 'L\'image en service NE correspond PAS à la version publiée.', r.ok ? 'ok' : 'danger'),
      a ? h('div', { class: 'label-upper' }, 'Socle') : null,
      K.kv([['Version', r.version], ['Source', h('span', { class: 'mono' }, r.source)],
        ['Empreinte racine en service', empreinte(r.roothash)], ['Empreinte racine publiée', empreinte(r.roothash_publiee)],
        ['UKI en service (SHA-256)', empreinte(r.uki_sha256)], ['UKI publiée (SHA-256)', empreinte(r.uki_sha256_publiee)]]),
      a ? h('div', { class: 'label-upper' }, a.nom || 'kstore') : null,
      a ? K.kv([['Version', a.version], ['Source', h('span', { class: 'mono' }, a.source || '—')],
        ['Empreinte racine en service', empreinte(a.roothash)], ['Empreinte racine publiée', empreinte(a.roothash_publiee)]]) : null,
      (r.controles || []).length ? controles(r.controles) : null);
    K.modal('Prouver l\'intégrité', body, [{ label: 'Fermer' }], { wide: true, icon: 'fingerprint', tone: 'system' });
  }

  function suivreMaj() {
    const log = h('pre', { class: 'pre' }, '');
    const st = h('div');
    K.modal('Mise à jour du système', h('div', { class: 'form' }, st, log), [{ label: 'Fermer' }], { wide: true, icon: 'cloud-download', tone: 'system', onClose: () => K.refresh() });
    async function tick() {
      let s;
      try { s = await K.get('/api/socle'); } catch (_) { setTimeout(tick, 4000); return; }
      const m = s.maj || {};
      log.textContent = m.journal || '';
      log.scrollTop = log.scrollHeight;
      K.clear(st);
      if (m.etat === 'active' || m.etat === 'activating') { st.append(K.pill('écriture de la nouvelle image dans l\'emplacement libre…', 'info', 'hourglass')); setTimeout(tick, 3000); return; }
      if (m.resultat === 'success') st.append(K.note('Image écrite, en attente de redémarrage. Rien ne redémarre tout seul : utiliser le bouton « Redémarrer maintenant (nettoyage)… » de la page Système immuable. La nouvelle version a deux essais pour démarrer saine ; sinon la machine revient seule à la version précédente.', 'ok'));
      else st.append(K.note(K.t('Mise à jour en échec ({r}) : voir le journal.', { r: m.resultat || '?' }), 'danger'));
    }
    tick();
  }

  /* ------------------------------------------------------------------ les deux images (deux_images de GET /api/socle)
     Les raisons de refus viennent du système : posées en nœuds texte par K.h, jamais en HTML. */
  const FICHIERS_MAX = 16;                                   // fichiers acceptés par envoi (API)
  const SOURCE_ENVOI = '/var/lib/kstore/socle-maj';          // dossier des fichiers envoyés (réponse de maj/envoi)
  const SUPPORT = { courante: ['courante', 'ok', 'Paire validée la plus récente ; prise en charge.'],
    precedente: ['précédente', 'ok', 'Une paire validée plus récente existe ; celle-ci reste prise en charge.'],
    ancienne: ['ancienne, à mettre à jour', 'warn', 'Cette paire n\'est plus prise en charge : installer la mise à jour.'],
    inconnue: ['inconnue', 'warn', 'Cette paire ne figure pas dans la liste signée des paires validées, ou la liste est absente.'] };
  const nomImage = (i) => (i.couche === 'socle' ? K.t('Socle') : i.nom || 'kstore');
  const sansPoint = (x) => K.t(String(x || 'erreur inconnue')).replace(/[.\s]+$/, '');
  const listeEtapes = (l) => h('ol', {}, l.map((x) => h('li', {}, K.t('{nom} {de} → {vers}, redémarrage', { nom: nomImage(x), de: x.de, vers: x.vers }))));

  /* image en attente : { version, valider } ; valider = elle tourne déjà (contrôle de santé en cours) ou son essai se
     ferme ; sinon elle attend le redémarrage */
  function attente(d, i) {
    const prefixe = (i.couche === 'socle' ? 'socle' : i.nom || 'appli') + ' ';
    const x = (d.en_attente || []).map(String).find((a) => a.startsWith(prefixe));
    if (!x) return null;
    const es = i.essai;
    return { version: x.slice(prefixe.length), valider: i.couche === 'socle' ? !!es : !!es && (es.version === i.version || es.restants === 0) };
  }

  /* messages en tête de page : socle seul, image de kstore refusée, image en attente */
  function signaleImages(d) {
    if (!d) return [];
    const images = d.images || [];
    const appli = images.find((i) => i.couche === 'appli') || {};
    const dire = (fort, suite, ton) => K.note(h('div', {}, h('b', {}, fort), ' ', suite), ton);
    return [
      d.socle_seul ? dire('Démarrage sur le socle seul : aucune image de kstore n\'a été chargée.', 'kstore ne fonctionne pas et aucune mise à jour n\'est possible depuis cette page. Démarrer depuis l\'ISO de dépannage pour réparer ou réinstaller.', 'danger') : null,
      appli.refus_demarrage ? dire(K.t('Image de kstore refusée au démarrage : {e}.', { e: sansPoint(appli.refus_demarrage) }),
        appli.version ? K.t('La version {v} de kstore est en service.', { v: appli.version }) : 'Aucune image de kstore n\'est en service.', 'danger') : null,
      ...images.map((i) => {
        const a = attente(d, i);
        if (!a) return null;
        const qui = { i: nomImage(i) + ' ' + a.version };
        return a.valider
          ? dire(K.t('{i} : image à l\'essai, en attente de validation.', qui), 'Le contrôle de santé la confirme automatiquement ; sans démarrage sain, la machine revient à la version précédente. Aucune autre mise à jour ni bascule n\'est possible d\'ici là.', 'warn')
          : dire(K.t('{i} : image en attente de redémarrage.', qui), 'Rien ne redémarre tout seul : le bouton « Redémarrer maintenant (nettoyage)… » redémarre la machine pour l\'essayer. Aucune autre mise à jour ni bascule n\'est possible d\'ici là.', 'warn');
      })].filter(Boolean);
  }

  function basculer(i) {
    const p = { nom: nomImage(i), v: i.autre_version };
    K.confirmDanger(K.t('{nom} : redémarrer sur la version {v}', p), i.couche === 'socle'
      ? K.t('Redémarrage immédiat sur le socle {v}, pour un seul démarrage : le suivant reprend la version habituelle.', p)
      : K.t('Redémarrage immédiat sur {nom} {v}, à l\'essai : cette version reste en service après un démarrage sain, sinon la machine revient seule à la version actuelle.', p), hote(), async (c, preuve) => {
      await K.post('/api/socle/basculer', { couche: i.couche, version: i.autre_version, confirm: c, ...preuve });
      K.toast('Redémarrage demandé. L\'interface sera de retour dans une à deux minutes.', 'warn', 15000);
    }, { root: true });
  }

  function tableImages(s, d, admin) {
    const images = d.images || [];
    const libre = (i) => ((i.couche === 'socle' ? s.emplacements : i.emplacements) || []).find((p) => !p.en_service) || {};
    const autre = (i) => i.autre_version || (libre(i).vide ? '' : libre(i).version) || '';
    const bloque = (i) => (d.en_attente || []).length > 0 || enCours(s) || (i.couche === 'socle' && !!d.socle_seul);
    const lignes = (...l) => { const x = l.filter(Boolean); return x.length ? x.map((e) => h('div', {}, e)) : '—'; };
    return K.table([
      { label: 'Image', render: (i) => h('b', {}, nomImage(i)) },
      { label: 'Version en service', render: (i) => h('span', { class: 'mono' }, i.version || '—') },
      { label: 'Autre emplacement', render: (i) => { const a = attente(d, i);
        return lignes(autre(i) ? h('span', { class: 'mono' }, autre(i)) : h('span', { class: 'muted' }, 'libre'), a && !a.valider ? K.pill('à essayer au redémarrage', 'warn') : null); } },
      { label: 'Détail', render: (i) => (i.couche === 'socle' ? lignes(i.noyau ? K.t('Noyau {v}', { v: i.noyau }) : null)
        : lignes(i.ksocle ? 'ksocle ' + i.ksocle : null, i.socle_min && i.socle_max ? K.t('Socle accepté : de {a} à {b}', { a: i.socle_min, b: i.socle_max }) : null,
          (i.noyaux || []).length ? K.t('Noyaux acceptés : {l}', { l: i.noyaux.join(', ') }) : null)) },
      { label: 'État', render: (i) => { const a = attente(d, i), refus = i.refus_demarrage || i.refus;
        return lignes(i.version ? K.pill('vérifiée au démarrage', 'ok', 'shield-check') : K.pill('non chargée', 'danger'),
          a && a.valider ? K.pill('essai à confirmer', 'warn') : null,
          refus ? K.pill('version refusée', 'danger') : null, refus ? h('span', { class: 'muted' }, refus) : null,
          // socle écrit mais plus démarrable : essais épuisés (raison dite en tête de page)
          i.couche === 'socle' && autre(i) && !i.autre_version ? K.pill('démarrage en échec', 'danger') : null); } },
      admin ? { label: 'Action', render: (i) => (i.autre_version ? K.btn(K.t('Redémarrer sur la version {v}…', { v: i.autre_version }), () => basculer(i), 'btn-sm',
        { disabled: bloque(i), dataset: { bascule: i.couche }, 'aria-label': K.t('{nom} : redémarrer sur la version {v}', { nom: nomImage(i), v: i.autre_version }) }, 'rotate-ccw') : '—') } : null,
    ].filter(Boolean), images, { compact: true });
  }

  function cartePaire(d) {
    const [lib, ton, aide] = SUPPORT[d.support] || SUPPORT.inconnue;
    const c = d.compatibilite;
    return K.kv([['Paire en service', (d.images || []).map((i, n) => [n ? ' + ' : '', nomImage(i) + ' ', h('span', { class: 'mono' }, i.version || '—')])],
      ['Fenêtre de support', h('div', { class: 'imm-lie' }, K.pill(lib, ton), h('span', { class: 'imm-lie-aide' }, aide))],
      c ? ['Compatibilité', h('div', { class: 'imm-lie' }, K.pill(c.ok ? 'conforme' : 'non conforme', c.ok ? 'ok' : 'danger'), c.ok || !c.detail ? null : h('span', { class: 'imm-lie-aide' }, c.detail))] : null]);
  }

  /* ------------------------------------------------------------------ mise à jour par étapes
     Le chemin (ordre des images) vient de l'API, jamais recalculé ici ; seule la première étape s'installe. Dernière
     recherche gardée d'un rafraîchissement à l'autre, oubliée quand la paire en service a changé (redémarrage). */
  let suivi = { source: null, r: null };
  const enCours = (s) => ['active', 'activating'].includes((s.maj || {}).etat);

  async function rechercher(source) {
    const r = await K.post('/api/socle/maj/verifier', source ? { source } : {});
    suivi = { source: source || null, r };
    return r;
  }

  // liste signée ancienne ou sans âge connu (miroir figé) : « à jour » ne serait pas prouvé
  function publication(p) {
    if (!p || p.etat === 'recente') return null;
    return p.etat === 'ancienne' ? K.t('La liste des versions de cette source date de {n} jours : la source est peut-être figée (miroir arrêté) et des mises à jour de sécurité peuvent manquer.', { n: p.jours })
      : K.t('L\'âge de la liste des versions de cette source est inconnu (liste sans date, ou horloge de la machine en retard) : des mises à jour de sécurité peuvent manquer.');
  }

  function resultatMaj(r, source, bloque) {
    if (r.erreur) return K.note(K.t('Recherche impossible : {e}.', { e: sansPoint(r.erreur) }), 'danger');
    const l = r.etapes || [];
    const pub = publication(r.publication);
    if (!l.length) return pub ? K.note(h('div', {}, h('b', {}, 'Aucune image plus récente dans cette source.'), ' ', pub), 'warn') : K.note('À jour : aucune image à installer.', 'ok');
    const arret = bloque || (r.en_attente || []).length > 0;
    return h('div', { class: 'form' }, pub ? K.note(pub, 'warn') : null, h('p', {}, K.t('Mise à jour en {n} étape(s), un redémarrage par étape :', { n: l.length })), listeEtapes(l),
      K.note(l.length > 1 ? 'Seule la première étape est installée. Rien ne redémarre tout seul : après l\'écriture, utiliser « Redémarrer maintenant (nettoyage)… », puis revenir sur cette page et rechercher de nouveau pour l\'étape suivante.'
        : 'Rien ne redémarre tout seul : après l\'écriture, utiliser « Redémarrer maintenant (nettoyage)… » ; l\'image est essayée à ce redémarrage.'),
      h('div', { class: 'btn-row' }, K.btn(K.t('Installer l\'étape 1 : {i}…', { i: nomImage(l[0]) + ' ' + l[0].vers }), () => installer(r, source), 'btn-primary', { disabled: arret, dataset: { etape: l[0].couche } }, 'cloud-download')));
  }

  /* Installer la première étape. Haute disponibilité : un nœud à la fois, le passif d'abord, en maintenance,
     synchronisation terminée avant le second ; ce nœud actif ou réplication pas à jour = avertissement en tête de la
     confirmation (nom de la machine + ré-authentification). */
  async function installer(r, source) {
    const e = r.etapes[0];
    let ha = null;
    try { ha = ((await K.get('/api/ha')) || {}).agent || null; } catch (_) { ha = null; }
    const avert = [];
    if (ha && ha.enabled) {
      const dr = ha.drbd || {};
      const ajour = dr.disk === 'UpToDate' && dr.peer_disk === 'UpToDate';
      avert.push(K.note(h('div', {}, h('b', {}, 'Haute disponibilité : mettre à jour un seul nœud à la fois.'),
        ' Le nœud passif d\'abord, en maintenance (page Haute disponibilité › Maintenance), puis redémarrage ; attendre la réplication « à jour » des deux côtés avant de mettre à jour le second nœud.'), 'warn'));
      if (ha.role === 'active' && !ha.maintenance) avert.push(K.note(h('b', {}, 'Ce nœud est ACTIF : il sert les données. Mettre d\'abord le nœud passif à jour, puis passer celui-ci en maintenance avant de le mettre à jour.'), 'danger'));
      if (!ajour) avert.push(K.note(h('b', {}, 'Réplication pas à jour des deux côtés : attendre la fin de la synchronisation avant toute mise à jour.'), 'danger'));
    }
    const msg = h('div', { class: 'form' }, avert,
      r.etapes.length > 1 ? h('div', {}, K.t('Mise à jour en {n} étape(s), un redémarrage par étape :', { n: r.etapes.length }), listeEtapes(r.etapes)) : null,
      h('div', {}, K.t('Étape 1 : {i}. L\'image est prise à la source choisie, sa signature et ses empreintes sont vérifiées, puis elle est écrite dans son emplacement libre. Rien ne change avant le redémarrage.', { i: nomImage(e) + ' ' + e.vers })));
    K.confirmDanger(K.t('Installer {i}', { i: nomImage(e) + ' ' + e.vers }), msg, hote(), async (c, totp) => {
      await K.post('/api/socle/maj', Object.assign({ couche: e.couche, confirm: c, totp }, source ? { source } : {}));
      suivi = { source: null, r: null };
      suivreMaj();
    });
  }

  /* Bouton « Mettre à jour kstore » de la page Mises à jour : même recherche sur GitHub, même première étape. */
  K.socleMajImage = async function () {
    const r = await rechercher(null);
    if (r.erreur) { K.toast(K.t('Recherche impossible : {e}.', { e: sansPoint(r.erreur) }), 'error', 10000); return; }
    if ((r.en_attente || []).length) { K.toast(K.t('{l} : en attente de redémarrage ou de validation. Une seule image à la fois.', { l: r.en_attente.join(', ') }), 'warn', 10000); return; }
    if (!(r.etapes || []).length) {
      const pub = publication(r.publication);
      if (pub) K.toast(K.t('Aucune image plus récente dans cette source.') + ' ' + pub, 'warn', 15000); else K.toast('À jour : aucune image à installer.', 'ok');
      return;
    }
    await installer(r, null);
  };
  K.socleSuivreMaj = suivreMaj;

  K.pages.immuable = {
    title: 'Système immuable',
    async render(el) {
      const admin = K.can('admin');
      const op = K.can('operator');
      const s = await K.get('/api/socle');
      if (!s.actif) {
        el.append(K.pageHead('Système immuable', 'Cette machine est une installation Debian classique (paquet kstore)'),
          K.card('Système immuable', K.note('Le système immuable (image en lecture seule vérifiée, emplacements A/B, configuration signée, disque de données séparé) concerne les nouvelles installations depuis l\'OVA, l\'ISO ou la clé USB de kstore 1.8.0 et suivantes. Il n\'y a pas de migration en place.', 'info'), null, 'lock'));
        return;
      }
      const integ = s.integrite || {};
      const acc = s.acces || {};
      const r = s.reglages || {};
      const d2 = s.deux_images || null;
      const image = (c) => ((d2 && d2.images) || []).find((x) => x.couche === c) || {};
      const bloque = enCours(s) || !!(d2 && (d2.socle_seul || (d2.en_attente || []).length));
      // après un redémarrage, les étapes calculées pour l'ancienne paire ne valent plus
      if (suivi.r && d2 && suivi.r.courante !== d2.paire) suivi.r = null;
      el.append(K.pageHead('Système immuable', 'Images signées en lecture seule, vérifiées à chaque démarrage ; écritures du système en RAM, effacées au redémarrage', null,
        { stats: [...(d2 ? [['package', image('appli').version || '—', 'kstore en service'], ['layers', image('socle').version || '—', 'socle en service']] : [['package', s.version || '—', 'version en service']]),
          ['shield-check', integ.ts ? (integ.ok ? 'conforme' : 'ÉCART') : '—', 'intégrité'], ['terminal', acc.ouvert ? 'ouvert' : 'fermé', 'accès système']] }));
      if (s.secours) el.append(K.note('Démarrage sur l\'ISO de dépannage : configuration et données de la machine. Le système de la machine se réinstalle plus bas.', 'warn'));
      if (s.dernier_echec_verification) el.append(K.note(K.t('Une image a été refusée au démarrage (vérification dm-verity) : {d}. La machine a redémarré sur l\'autre emplacement.', { d: s.dernier_echec_verification }), 'danger'));
      el.append(...signaleImages(d2));
      if (s.config && s.config.retour_arriere) el.append(K.note(K.t('Configuration : la dernière version écrite par la machine ({d}) a disparu de la partition de configuration ; la version {n} a été appliquée (retour arrière fait hors de l\'interface).', { d: s.config.derniere_ecrite || '?', n: s.config.n || '—' }), 'danger'));
      // clé de signature absente : les versions sont invérifiables, pas « modifiées » (dit plus bas, alerte socle-config-cle)
      if (s.config && !s.config.cle_absente && !s.config.indisponible && (s.config.refusees || []).length) el.append(K.note(K.t('Configuration : version(s) {v} modifiée(s) hors de l\'interface, refusée(s) au démarrage.', { v: s.config.refusees.join(', ') }), 'danger'));
      const dem = s.demarrage || {};
      // alertes du socle sur la configuration signée et le disque de données (clé de signature absente, enregistrement
      // en échec, disque de données refusé faute de jeton de liaison) : dites ici en clair, en plus de la page Alertes
      const cfg = s.config || {};
      const don = s.donnees || {};
      const ech = cfg.echec_enregistrement || null;
      const echDem = !ech && dem.echec_enregistrement ? dem.echec_enregistrement : null;
      if (don.refuse) el.append(K.note(h('div', {}, h('b', {}, K.t('Disque de données refusé au démarrage : {d} porte l\'étiquette et l\'UUID du disque lié à cette machine, mais pas son jeton de liaison.', { d: don.refuse })), ' ',
        'Il n\'a pas été monté : l\'état de kstore est en RAM et sera perdu au redémarrage. Si le disque a été remplacé volontairement : ouvrir l\'accès système, lancer « socle lier-donnees --forcer » à la console, puis redémarrer ; le disque présent est alors lié à la machine.'), 'danger'));
      if (cfg.indisponible || (dem.indisponible && !don.partition)) el.append(K.note(h('div', {}, h('b', {}, 'Disque de données absent ou refusé : la configuration signée ne peut pas être vérifiée.'), ' ',
        K.t('{n} version(s) présente(s), aucune appliquée : sans le disque de données, la clé de signature est hors d\'atteinte ; ce ne sont pas des versions modifiées. Voir « Disque de données lié à la machine » dans la carte Configuration et données.', { n: (cfg.refusees || dem.refusees || []).length })), 'danger'));
      if (cfg.cle_absente) el.append(K.note(h('div', {}, h('b', {}, 'Clé de signature de la configuration absente du disque de données (disque neuf ou remplacé).'), ' ',
        K.t('{n} version(s) enregistrée(s) ne peuvent plus être vérifiées ; aucune n\'a été réappliquée au démarrage. Restaurer la sauvegarde de l\'application (.kbak) ou reconfigurer la machine. Le prochain enregistrement crée une nouvelle clé : les versions d\'avant resteront refusées.', { n: (cfg.refusees || []).length })), 'danger'));
      else if (dem.cle_absente) el.append(K.note('Au dernier démarrage, la clé de signature de la configuration était absente du disque de données (disque neuf ou remplacé) : les versions présentes n\'étaient pas vérifiables et aucune n\'a été appliquée.', 'warn'));
      if (ech) el.append(K.note(h('div', {}, h('b', {}, K.t('Le dernier enregistrement de la configuration a échoué : {e}.', { e: K.t(ech.erreur || 'erreur inconnue') })), ' ',
        K.t('En échec depuis le {d} ({n} essai(s)). Les changements faits depuis ne sont dans aucune version signée : après un redémarrage, c\'est la version {v} qui serait réappliquée.', { d: K.date(ech.depuis || ech.ts), n: ech.echecs || 1, v: ech.derniere_version || cfg.n || '—' })), 'danger'));
      if (echDem) el.append(K.note(K.t('Au dernier démarrage, l\'enregistrement de la configuration échouait depuis le {d} ({e}) : la version {v} a été réappliquée, les changements faits après elle n\'y sont pas.',
        { d: K.date(echDem.depuis || echDem.ts), e: K.t(echDem.erreur || 'erreur inconnue'), v: dem.version || '—' }), 'warn'));
      if (dem.sections && dem.sections.some((x) => !x.ok)) el.append(K.note('Configuration réappliquée au démarrage avec des erreurs : ' + dem.sections.filter((x) => !x.ok).map((x) => x.section + ' : ' + x.detail).join(' ; '), 'warn'));

      // ------------------------------------------------------------------ image et emplacements
      const ents = s.entrees || [];
      const slots = (l) => K.table([{ label: 'Emplacement', render: (x) => h('b', { class: 'mono' }, (x.partition || '').replace('/dev/', '')) },
        { label: 'Version', render: (x) => x.vide ? h('span', { class: 'muted' }, 'libre') : h('span', { class: 'mono' }, x.version || x.nom) },
        { label: 'Taille', render: (x) => (x.taille ? K.bytes(x.taille) : '—') },
        { label: 'État', render: (x) => x.en_service ? K.pill('actif', 'ok') : x.vide ? K.pill('libre', 'off', false) : K.pill('version de repli', 'info', false) }], l || [], { compact: true });
      const secondes = (n) => (n === null || n === undefined ? '—' : K.t('{n} s', { n }));
      const technique = [
        K.kv([[d2 ? 'Empreinte racine du socle (dm-verity)' : 'Empreinte racine (dm-verity)', h('code', { class: 'mono', title: s.roothash }, court(s.roothash))],
          d2 ? ['Empreinte racine de kstore (dm-verity)', h('code', { class: 'mono', title: image('appli').roothash }, court(image('appli').roothash))] : null,
          [d2 ? 'Vérification du socle au démarrage' : 'Vérification complète au démarrage', secondes(s.verification_demarrage_s)],
          d2 ? ['Vérification de kstore au démarrage', secondes(image('appli').verification_s)] : null,
          ['Disque système', s.disque ? '/dev/' + s.disque : '—'], ['Couche d\'écriture en RAM', s.ram ? K.bytes(s.ram.utilise) + ' / ' + K.bytes(s.ram.taille) : '—']]),
        d2 ? h('div', { class: 'label-upper' }, 'Emplacements du socle') : null, slots(s.emplacements),
        d2 ? [h('div', { class: 'label-upper' }, 'Emplacements de kstore'), slots(image('appli').emplacements)] : null,
        h('div', { class: 'label-upper' }, 'Entrées de démarrage (systemd-boot)'),
        K.table([{ label: 'Fichier', render: (e) => h('code', { class: 'mono' }, e.fichier) }, { label: 'Version', key: 'version', cls: 'mono' },
          { label: 'État', render: (e) => [K.pill(e.etat === 'saine' ? 'validée' : e.etat === 'en échec' ? 'en échec' : K.t('à l\'essai ({n} essai(s) restant(s))', { n: e.essais_restants }), e.etat === 'saine' ? 'ok' : e.etat === 'en échec' ? 'danger' : 'warn', false),
            e.demarree ? K.pill('démarrée', 'info', false) : null, e.secours ? K.pill('secours', 'warn', false) : null] }], ents, { compact: true })];
      el.append(d2 ? K.card('Images en service : socle et kstore', h('div', { class: 'form' },
        K.note('Deux images signées sont superposées au démarrage : le socle (Debian, noyau, systemd), commun aux appliances, et kstore (avec la bibliothèque ksocle et les modules ZFS). Chacune se met à jour et revient en arrière séparément.'),
        tableImages(s, d2, admin), cartePaire(d2),
        admin ? K.note('Revenir à l\'autre version : pour le socle, la bascule vaut pour un seul démarrage, le suivant reprend la version habituelle ; pour kstore, la version reprise reste en service après un démarrage sain.') : null,
        K.advanced('Emplacements, empreintes et entrées de démarrage', technique)), null, 'layers')
        : K.card('Image système et emplacements A/B', h('div', { class: 'form' }, K.note('État des deux images (socle et kstore) indisponible.', 'warn'), technique), null, 'layers'));

      // ------------------------------------------------------------------ intégrité et attestation
      const ri = r.integrite || {};
      const iActif = K.check('Contrôle périodique', ri.actif !== false);
      const iInt = K.input({ type: 'number', min: 15, max: 1440, value: ri.intervalle_min || 60 });
      const iAuto = K.check('Redémarrage propre automatique en cas d\'écart', !!ri.redemarrage_auto, {}, 'un nœud HA après l\'autre, comme le redémarrage « nettoyage »');
      el.append(K.card('Intégrité', h('div', { class: 'form' },
        K.note('Contrôle complet : image en service relue bloc par bloc contre son arbre dm-verity, chargeur de démarrage comparé à celui de l\'image, image noyau unifiée comparée aux empreintes signées par l\'éditeur, disque de données monté sans exécution et sans aucun fichier exécutable.'),
        integ.ts ? K.kv([['Dernier contrôle', K.date(integ.ts) + ' (' + K.ago(integ.ts) + ')' + (integ.planifie ? ' · planifié' : '')], ['Durée', K.t('{n} s', { n: integ.duree_s })],
          ['Résultat', K.pill(integ.ok ? 'conforme' : 'écart détecté', integ.ok ? 'ok' : 'danger', integ.ok ? 'shield-check' : 'shield-alert')]]) : K.note('Aucun contrôle depuis le démarrage (le premier a lieu 15 min après).'),
        integ.controles ? controles(integ.controles) : null,
        h('div', { class: 'btn-row' },
          op ? K.btn('Contrôler maintenant', async () => {
            K.toast('Contrôle en cours (image relue en entier)…', 'info', 8000);
            await K.post('/api/socle/integrite'); K.refresh();
          }, 'btn-primary', {}, 'shield-check') : null,
          op ? K.btn('Prouver l\'intégrité', async () => attestation(await K.post('/api/socle/attester')), '', {}, 'fingerprint') : null),
        admin ? K.advanced('Réglages du contrôle', K.form(iActif.el, K.field('Intervalle (minutes)', iInt, '15 à 1440'), iAuto.el,
          h('div', { class: 'btn-row' }, K.btn('Enregistrer', () => reglagesEnregistrer(
            { integrite: { actif: iActif.input.checked, intervalle_min: parseInt(iInt.value, 10), redemarrage_auto: iAuto.input.checked } },
            (ri.actif !== false && !iActif.input.checked) || (!!ri.redemarrage_auto && !iAuto.input.checked)), 'btn-primary', {}, 'save')))) : null), null, 'shield-check'));

      // ------------------------------------------------------------------ mise à jour
      const fichiers = h('input', { type: 'file', multiple: true, class: 'input', 'aria-label': 'fichiers de la version' });
      const zoneMaj = h('div', { 'aria-live': 'polite' }, suivi.r ? resultatMaj(suivi.r, suivi.source, bloque) : null);
      const chercher = async (source) => {
        K.clear(zoneMaj).append(K.loading('Recherche en cours…'));
        try { const v = await rechercher(source); K.clear(zoneMaj).append(resultatMaj(v, source, bloque)); } catch (e) { K.clear(zoneMaj); throw e; }
      };
      const mono = (t) => h('span', { class: 'mono' }, t);
      el.append(K.card('Mise à jour par image', h('div', { class: 'form' },
        K.note('Le socle et kstore se mettent à jour séparément, une image et un redémarrage à la fois. L\'image est écrite dans son emplacement libre après vérification de la signature de l\'éditeur et des empreintes, puis essayée au redémarrage : deux essais pour démarrer saine, sinon retour automatique à la version précédente. La configuration et les données ne sont pas touchées.'),
        K.note('Les modules ZFS de kstore sont liés au noyau exact du socle : quand le noyau change, l\'image de kstore passe avant celle du socle. L\'ordre des étapes en tient compte.'),
        enCours(s) ? K.note('Mise à jour en cours : écriture d\'une image dans son emplacement libre.', 'warn') : null,
        admin ? h('div', { class: 'btn-row' }, K.btn('Rechercher sur GitHub', () => chercher(null), '', {}, 'refresh-cw')) : null,
        admin ? K.advanced('Machine sans accès à GitHub : envoyer les fichiers de la version', K.form(
          h('p', {}, 'Fichiers à envoyer ensemble, tels que publiés (16 au plus) :'),
          K.kv([['Liste des paires validées (toujours nécessaire)', mono('kstore.paires, kstore.paires.sig')],
            ['Image de kstore', mono('kstore_*.appli.raw, kstore_*.appli-verity.raw, kstore_*.manifeste, kstore_*.manifeste.sig')],
            ['Image du socle', mono('SHA256SUMS, SHA256SUMS.gpg, socle_*.root.raw, socle_*.verity.raw, socle_*.efi')]]),
          K.note('Les fichiers du socle ne servent que si une étape du socle est prévue. Un nouvel envoi remplace le précédent.'),
          fichiers, h('div', { class: 'btn-row' }, K.btn('Envoyer et rechercher', async () => {
            if (!fichiers.files.length) { K.toast('Choisir les fichiers.', 'error'); return; }
            if (fichiers.files.length > FICHIERS_MAX) { K.toast(K.t('{n} fichiers au plus par envoi.', { n: FICHIERS_MAX }), 'error'); return; }
            const fd = new FormData();
            for (const f of fichiers.files) fd.append('files', f, f.name);
            const d = await K.envoi('/api/socle/maj/envoi', fd);
            await chercher(d.source || SOURCE_ENVOI);
          }, 'btn-primary', {}, 'upload'), K.btn('Rechercher dans les fichiers déjà envoyés', () => chercher(SOURCE_ENVOI), '', {}, 'refresh-cw')))) : null,
        zoneMaj,
        s.maj && s.maj.debut ? h('div', { class: 'btn-row' }, K.btn('Journal de la dernière mise à jour', suivreMaj, 'btn-ghost', {}, 'file-text')) : null), null, 'cloud-download'));

      // ------------------------------------------------------------------ mise en service (écran commun : ksocle voies.js)
      if (admin) {
        const V = K.ecranCommun((ctx) => {
          const v = panneauVoies(ctx, { surFin: () => K.refresh() });
          // pas de relecture pendant une mise en service (l'interface est peut-être arrêtée), une fenêtre ouverte ou une saisie
          ctx.intervalle(() => { if (!v.enCours() && !document.querySelector('.modal, .dlg, .kst details[open]') && !(document.activeElement && document.activeElement.matches('input, select, textarea'))) K.refresh(); }, 30000);
          return v;
        });
        const carte = K.card('Mise en service de la mise à jour', h('div', { class: 'form' },
          s.deux_images ? K.note('En haute disponibilité : seulement sur le nœud passif mis en maintenance, quand les deux copies étaient à jour et que l\'autre nœud sert les données.') : null, V.el), null, 'zap');
        carte.classList.add('socle-page');
        el.append(carte);
        V.alertes(s.alertes || {});
      }

      // ------------------------------------------------------------------ nettoyage
      const rn = r.nettoyage || {};
      const nActif = K.check('Redémarrage « nettoyage » planifié', !!rn.actif);
      const nJour = K.select(JOURS.map(([v, l]) => [v, l]), rn.jour || 'Sun');
      const nHeure = K.input({ type: 'time', value: rn.heure || '03:30' });
      el.append(K.card('Redémarrage « nettoyage »', h('div', { class: 'form' },
        K.note('Un redémarrage efface tout ce qui a été écrit dans le système depuis le démarrage (programme ajouté, fichier modifié, service installé) : la machine repart de l\'image vérifiée, avec sa configuration signée et ses données. En haute disponibilité, les nœuds redémarrent l\'un après l\'autre : chacun attend que la réplication soit à jour des deux côtés.'),
        admin ? K.form(nActif.el, K.row(K.field('Jour', nJour), K.field('Heure', nHeure)),
          h('div', { class: 'btn-row' },
            K.btn('Enregistrer', () => reglagesEnregistrer({ nettoyage: { actif: nActif.input.checked, jour: nJour.value, heure: nHeure.value } },
              !!rn.actif && !nActif.input.checked), 'btn-primary', {}, 'save'),
            K.btn('Redémarrer maintenant (nettoyage)…', () => K.confirmDanger('Redémarrage « nettoyage »', 'La configuration est enregistrée puis la machine redémarre (en HA : seulement si la réplication est à jour).', hote(), async (c, totp) => {
              const x = await K.post('/api/socle/nettoyage', { confirm: c, totp });
              K.toast(x.resultat === 'redémarrage' ? 'Redémarrage en cours.' : K.t('Redémarrage différé ou refusé : {d}', { d: x.detail || x.resultat }), x.resultat === 'redémarrage' ? 'warn' : 'error', 15000);
            }), 'btn-danger', {}, 'power'))) : null), null, 'refresh-ccw'));

      // ------------------------------------------------------------------ accès système et réinitialisation (cartes de ksocle)
      if (admin) {
        IMMUABLE.hote = hote();
        const carte = (titre, ico, html) => { const z = h('div'); z.innerHTML = html; return K.card(t(titre), z, null, ico); };
        const cartes = [carte('im.acces', 'terminal', imAcces(acc)),
          carte('im.reinit', 'triangle-alert', imNote(t('im.reinit_aide')) + '<ul class="specs">' + ['reglages', 'donnees'].map((c) =>
            '<li><span class="k">' + esc(t('im.reinit_' + c + '_aide', { a: 'kstore' })) + '</span><span class="v"><button type="button" class="btn btn-danger-plein" data-reinit="' + c + '">' + esc(t('im.reinit_' + c)) + '</button></span></li>').join('') + '</ul>')];
        const geste = async (ev) => {
          const b = ev.target.closest('[data-acces], [data-reinit]');
          if (!b) return;
          if (b.dataset.acces) { if (await imGesteAcces(b.dataset.acces, b)) { K.refresh(); suivreAcces(); } } else if (await actionConfirmee(t('im.reinit_' + b.dataset.reinit), '/api/v1/immuable/reinitialiser', { choix: b.dataset.reinit })) toast(t('im.reinit_lance'));
        };
        cartes.forEach((c) => { c.addEventListener('click', geste); el.append(c); });
      }

      // ------------------------------------------------------------------ configuration et données
      const d = s.donnees || {};
      const c = s.conf || {};
      el.append(K.card('Configuration et données', h('div', { class: 'form' },
        K.note('Configuration : fichier déclaratif (format kstore-config, validé par son schéma) enregistré automatiquement après chaque changement, signé, gardé en versions sur la partition de configuration et réappliqué à chaque démarrage ; une version modifiée hors de l\'interface est refusée. Historique, différences et retour : page Configuration.'),
        K.kv([['Version de configuration en service', s.config && s.config.n ? String(s.config.n) : 'aucune'],
          ['Partition de configuration', c.partition ? h('span', { class: 'mono' }, c.partition + (c.taille ? ' · ' + K.bytes(c.taille - c.libre) + ' / ' + K.bytes(c.taille) : '')) : K.pill('absente', 'danger', false)],
          ['Disque de données', d.partition ? h('span', { class: 'mono' }, d.partition + (d.taille ? ' · ' + K.bytes(d.taille - d.libre) + ' / ' + K.bytes(d.taille) : '')) : K.pill('absent : état en RAM', 'danger', false)],
          ['Disque de données lié à la machine', h('div', { class: 'imm-lie' },
            d.refuse ? K.pill('refusé au démarrage', 'danger', 'shield-alert')
              : d.lie && d.jeton ? K.pill('lié par l\'UUID et le jeton de liaison', 'ok', 'shield-check')
                : d.lie ? K.pill('lié par l\'UUID seul', 'warn', 'triangle-alert') : K.pill('pas encore lié', 'warn', false),
            d.lie ? h('span', { class: 'mono' }, 'UUID ' + d.lie) : null,
            h('span', { class: 'imm-lie-aide' }, d.refuse ? K.t('{d} : jeton de liaison absent ou différent, disque non monté.', { d: d.refuse })
              : d.lie && d.jeton ? 'Seul le disque qui porte l\'étiquette, l\'UUID et le jeton est monté au démarrage ; le jeton n\'est jamais affiché.'
                : d.lie ? 'Le jeton de liaison est posé au prochain démarrage ; d\'ici là, un disque qui recopierait l\'UUID serait accepté.'
                  : 'La liaison se fait au premier démarrage avec un disque de données.'))],
          ['Vérification du disque de données', d.fsck === null || d.fsck === undefined ? '—' : d.fsck <= 1 ? K.pill('sain', 'ok', false) : K.pill(K.t('e2fsck : code {c}', { c: d.fsck }), 'warn', false)],
          cfg.cle_absente ? ['Clé de signature de la configuration', K.pill('absente du disque de données', 'danger', 'key-round')] : null,
          ['Dernier enregistrement', h('div', { class: 'imm-lie' },
            ech ? K.pill(K.t('en échec depuis le {d}', { d: K.date(ech.depuis || ech.ts) }), 'danger', 'circle-x') : null,
            s.enregistrement && s.enregistrement.ts ? h('span', {}, K.date(s.enregistrement.ts)) : ech ? null : '—')],
          ech ? ['Erreur d\'enregistrement', h('span', {}, K.t(ech.erreur || 'erreur inconnue'), ' · ', K.t('{n} essai(s), dernier le {d}', { n: ech.echecs || 1, d: K.date(ech.ts) }))]
            : s.enregistrement && s.enregistrement.erreur ? ['Erreur d\'enregistrement', K.pill(s.enregistrement.erreur, 'danger', false)] : null]),
        h('div', { class: 'btn-row' }, K.btn('Historique de la configuration', () => K.go('config'), '', {}, 'history'),
          admin ? K.btn('Enregistrer maintenant', async () => { const x = await K.post('/api/socle/config/enregistrer'); K.toast(x.inchange ? 'Configuration inchangée.' : K.t('Version {n} enregistrée.', { n: x.n }), 'ok'); K.refresh(); }, '', {}, 'save') : null)), null, 'archive'));

      // ------------------------------------------------------------------ secours
      if (s.secours && admin) {
        const dsk = await K.get('/api/socle/disques').catch(() => []);
        const sel = K.select(dsk.map((x) => [x.path, x.path + ' · ' + K.bytes(x.size || 0) + ' · ' + (x.model || '')]), (dsk[0] || {}).path);
        el.append(K.card('ISO de dépannage : réinstaller le système de la machine', h('div', { class: 'form' },
          K.note('Réécrit le chargeur et l\'emplacement A du disque système de la machine avec l\'image d\'usine de cette clé (vérifiée), vide l\'emplacement B. La partition de configuration et le disque de données ne sont pas touchés.', 'warn'),
          dsk.length ? K.field('Disque système de la machine', sel) : K.note('Aucun autre disque détecté.', 'danger'),
          dsk.length ? h('div', { class: 'btn-row' }, K.btn('Réinstaller…', () => K.confirmDanger('Réinstaller le système', K.t('Système de {d} réécrit depuis la clé ; configuration et données conservées.', { d: sel.value }), hote(), async (cc, preuve) => {
            const x = await K.post('/api/socle/reinstaller', { disk: sel.value, confirm: cc, ...preuve });
            K.toast(x.detail || 'Système réinstallé. Retirer la clé et redémarrer.', 'ok', 20000);
          }, { root: true }), 'btn-danger', {}, 'hard-drive-download')) : null), null, 'hard-drive-download'));
      }
    },
  };

  /* Page Configuration : versions signées (historique, différences, retour en un clic). Appelé par pages/system.js. */
  K.socleVersions = async function (el, montrerApercu) {
    if (!(K.me && K.me.socle)) return;
    const liste = await K.get('/api/socle/config').catch(() => null);
    if (!liste) return;
    el.append(K.card('Versions signées de la configuration (système immuable)', h('div', { class: 'form' },
      K.note('Chaque changement fait dans l\'interface produit une nouvelle version, signée par la machine et gardée sur la partition de configuration (100 dernières). Au démarrage, la dernière version à signature valide est réappliquée ; une version modifiée hors de l\'interface est refusée. « Différences et retour » compare une version à la machine puis l\'applique après confirmation.'),
      liste.length ? K.table([
        { label: 'Version', render: (v) => h('b', {}, String(v.n)) }, { label: 'Date', render: (v) => v.ts ? K.date(v.ts) : '—' },
        { label: 'Auteur', render: (v) => v.auteur || '—' }, { label: 'Motif', render: (v) => (v.motif ? K.t(v.motif) : '—') },
        { label: 'Signature', render: (v) => [K.pill(v.valide ? 'valide' : 'REFUSÉE', v.valide ? 'ok' : 'danger', v.valide ? 'badge-check' : 'shield-alert'), v.courante ? K.pill('dernière', 'info', false) : null] },
        { label: '', cls: 'actions', render: (v) => v.valide && K.can('admin') ? K.btn('Différences et retour', async () => {
          const t = await K.get('/api/socle/config/' + v.n);
          const r = await K.post('/api/config/file/preview', { text: t.texte });
          montrerApercu(r, t.texte, '');
          window.scrollTo(0, document.body.scrollHeight);
        }, 'btn-sm', {}, 'diff') : null }], liste, { compact: true }) : K.empty('history', 'Aucune version enregistrée', 'La première version est écrite après le premier changement.', null, true)), null, 'history'));
  };
}());
