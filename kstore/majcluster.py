# SPDX-License-Identifier: AGPL-3.0-or-later
"""« Mettre à jour le cluster » : mise à jour roulante d'un cluster HA à deux nœuds (1.9.7), et choix du nœud visé
par les actions de nœud de la page Haute disponibilité (1.9.7).

Fonctions pures (aucun appel système, aucun réseau) : contrôles préalables, plan, journal, fusion des vues des deux
nœuds, validation d'un plan reçu du pair, proposition de retour arrière, choix du nœud visé. Exécution : démon
kstore-ha (kstore/had.py, classe MajCluster), qui appelle le moteur root par son socket ; API :
kstore/api/majcluster.py ; doc : docs/maj-cluster.md.

Demande d'origine (2026-12-26) : « Une nouvelle fonctionnalité pour kstore "mettre a jour les cluster"
qui vérifie que tout les nodes sont en service sans erreur, la réplication et ok, si tout ok, place un node en mode
maintenance le mais a jour, reboot, sort de maintenance, attend que la resynchronisation soit fini place un autre en
maintenance met a jour et ainsi de suite ».

Pratiques reprises (sources dans docs/maj-cluster.md) :
- Pacemaker (ClusterLabs, « Rolling (node by node) ») : un nœud à la fois, mis en attente (standby) avant
  l'intervention, ressources déplacées proprement ;
- DRBD (LINBIT) : Connected / UpToDate des deux côtés avant de commencer, le secondaire d'abord, puis bascule du
  service vers le nœud déjà mis à jour, puis l'ancien primaire ;
- vSphere Lifecycle Manager : contrôle préalable (« pre-check ») de tout le cluster, remédiation séquentielle, arrêt
  du processus quand un hôte ne peut pas entrer en maintenance.

Mise à jour d'un nœud : uniquement le mécanisme du système immuable (image signée écrite dans l'emplacement A/B libre,
essai au démarrage suivant avec retour automatique) ; aucun autre chemin.

Appliance à deux images (socle, kstore) : un plan met à jour UNE image (« couche ») sur les deux nœuds, un redémarrage
chacun. L'image et la version sont celles de l'étape suivante du chemin vers la paire validée, calculé par le socle.
S'il reste une étape, un nouveau plan se lance une fois celui-ci fini : entre deux plans, les deux nœuds ont toujours
les mêmes images.
"""
from __future__ import annotations

import copy
import re
import time

from ksocle.version import cle as _cle

ETAT = '/var/lib/kstore-ha/maj-cluster.json'        # plan courant (StateDirectory du démon kstore-ha)
ARCHIVES = '/var/lib/kstore-ha/maj-cluster-archives.json'   # derniers plans terminés, arrêtés ou annulés
SOURCE_FICHIERS = '/var/lib/kstore/socle-maj'        # fichiers d'une version envoyés depuis le poste (page Système immuable)
VER = re.compile(r'^\d{1,4}\.\d{1,4}\.\d{1,4}(?:-(?:alpha|beta|rc))?$')
NOM = re.compile(r'^[a-z][a-z0-9-]{0,30}$')
ID = re.compile(r'^majc-\d{8}-\d{6}-[0-9a-f]{6}$')

# étapes du cycle d'un nœud, dans l'ordre (libellés traduits par la page)
ETAPES = ['sauvegarde', 'maintenance', 'mise_a_jour', 'redemarrage', 'controle', 'sortie', 'resynchro', 'clients',
          'chemins_esxi']
LIBELLES = {
    'sauvegarde': 'Sauvegarde .kbak',
    'maintenance': 'Mode maintenance (bascule, synchro coupée, lien HA coupé)',
    'mise_a_jour': 'Écriture de la nouvelle version (emplacement A/B libre)',
    'redemarrage': 'Redémarrage',
    'controle': 'Contrôle de la version et des services',
    'sortie': 'Sortie de maintenance (lien HA, synchro, réactivation)',
    'resynchro': 'Resynchronisation terminée (UpToDate, 0 octet)',
    'clients': 'Clients de stockage reconnectés',
    'chemins_esxi': 'Chemins ESXi et datastores contrôlés par le plugin vCenter',
}
COUCHES = ('socle', 'appli')
NOM_IMAGE = {'socle': 'socle', 'appli': 'kstore'}
ETATS_PLAN = ('planifie', 'en_cours', 'fini', 'arrete', 'annule')

# délais (secondes) : au-delà, arrêt net et alerte
DELAIS = {
    'mise_a_jour': 2 * 3600,        # téléchargement + écriture de l'image (systemd-sysupdate)
    'retour': 30 * 60,              # nœud redémarré qui ne répond plus (vu par l'autre nœud)
    'controle': 20 * 60,            # démarrage confirmé (fin de l'essai) et services en marche
    'resynchro': 12 * 3600,         # resynchronisation DRBD après la sortie de maintenance
    'clients': 5 * 60,              # clients iSCSI / NVMe-TCP / NFS / SMB de nouveau connectés
    'chemins_esxi': 30 * 60,        # verdict du plugin vCenter (chemins ESXi, datastores accessibles)
    'plan_perdu': 15 * 60,          # pair qui répond mais n'a plus le plan alors qu'il est en cours chez lui (1.9.9)
}
LIBRE_MIN = 2 << 30                 # place gardée sur le disque de données de chaque nœud (comme l'envoi de fichiers)


# ============================================================================================== versions
def cle_version(v: str | None) -> tuple:
    return _cle(v) if v and VER.match(v) else (0,)


def plus_recente(a: str | None, b: str | None) -> bool:
    return cle_version(a) > cle_version(b)


# ============================================================================================== deux images
def images_de(etat_socle: dict | None) -> dict:
    """{couche: ligne} de l'état du socle (deux_images.images) ; vide pour un état illisible."""
    d = (etat_socle or {}).get('deux_images') or {}
    return {x['couche']: x for x in d.get('images') or [] if isinstance(x, dict) and x.get('couche') in COUCHES}


def versions_de(etat_socle: dict | None) -> dict:
    """Version en service de chaque image : {'socle': '0.0.1', 'appli': '1.9.13'}."""
    return {c: x.get('version') for c, x in images_de(etat_socle).items()}


def en_essai(etat_socle: dict | None) -> bool:
    """Démarrage pas encore déclaré sain : entrée du socle ou image de kstore à l'essai."""
    return bool((etat_socle or {}).get('essai')) or any(x.get('essai') for x in images_de(etat_socle).values())


def version_ecrite(etat_socle: dict | None, couche: str | None, version: str) -> bool:
    """La version est-elle écrite et prête à démarrer ? Socle : entrée de démarrage ; kstore : emplacement de l'image."""
    if couche == 'appli':
        a = images_de(etat_socle).get('appli') or {}
        return version in {e.get('version') for e in a.get('emplacements') or []}
    return version in {e.get('version') for e in (etat_socle or {}).get('entrees') or [] if not e.get('secours')}


def etapes_de(maj: dict | None) -> list[dict]:
    """Étapes rendues par le socle, réduites à ce qui sert ici et contrôlées."""
    return [{'couche': e['couche'], 'vers': e['vers']} for e in (maj or {}).get('etapes') or []
            if isinstance(e, dict) and e.get('couche') in COUCHES and VER.match(str(e.get('vers') or ''))]


def viser_image(loc: dict, pair: dict | None) -> str | None:
    """Image du plan : première étape du nœud le plus en retard (celui à qui il reste le plus d'étapes), pour finir
    d'abord l'image qu'une mise à jour interrompue n'a écrite que sur un nœud. Règle « version » et « maj.nouvelle » des
    deux rapports sur cette image. None : rapports sans détail des images (rien n'est changé)."""
    rs = [r for r in (loc, pair) if r]
    if not all(r.get('images') for r in rs):
        return None
    restes = {r['node']: etapes_de(r.get('maj')) for r in rs}
    retard = max(rs, key=lambda r: len(restes[r['node']]))
    couche = restes[retard['node']][0]['couche'] if restes[retard['node']] else 'appli'
    for r in rs:
        premiere = next(iter(restes[r['node']]), None)
        r['couche'], r['version'] = couche, r['images'].get(couche)
        r['maj'] = dict(r.get('maj') or {}, nouvelle=premiere['vers'] if premiere and premiere['couche'] == couche else None)
    return couche


# ============================================================================================== réplication
def resynchro_finie(ds: dict) -> bool:
    """Chaque ressource : Connected, UpToDate des deux côtés, 0 octet à resynchroniser (oos de /proc/drbd)."""
    if not ds:
        return False
    return all(d.get('cs') == 'Connected' and d.get('disk') == 'UpToDate' and d.get('peer_disk') == 'UpToDate'
               and int(d.get('oos_kib') or 0) == 0 for d in ds.values())


def drbd_de(st: dict) -> dict:
    """Ressources DRBD d'un état ha.status (actif / passif : kha seule ; actif / actif : chaque ressource)."""
    rs = st.get('ressources') or {}
    if rs:
        return {r: (x.get('drbd') or {}) for r, x in rs.items()}
    return {'kha': st.get('drbd') or {}}


def texte_drbd(ds: dict) -> str:
    return ', '.join(f'{r} {d.get("cs")} {d.get("disk")}/{d.get("peer_disk")}'
                     + (f' ({d.get("oos_kib")} Kio à copier)' if d.get('oos_kib') else '') for r, d in ds.items())


# ============================================================================================== clients de stockage
def clients(conns) -> set[tuple[str, int]]:
    """Connexions [[ip, port client, port serveur], …] → {(ip client, port serveur)} : le port client change à
    chaque reconnexion, l'adresse et le service (3260 iSCSI, 4420 NVMe/TCP, 2049 NFS, 445 SMB) restent."""
    out = set()
    for c in conns or []:
        try:
            out.add((str(c[0]), int(c[2])))
        except (IndexError, TypeError, ValueError):
            continue
    return out


def clients_manquants(avant, apres) -> list[str]:
    return sorted(f'{ip}:{port}' for ip, port in clients(avant) - clients(apres))


# ============================================================================================== contrôles préalables
def _c(cid: str, ok: bool, detail: str) -> dict:
    return {'id': cid, 'ok': bool(ok), 'detail': detail}


def ordre_noeuds(mode: str, loc: dict, pair: dict) -> list[str]:
    """Passif d'abord. Actif / passif : le nœud passif, puis l'actif (bascule de l'adresse du cluster vers le nœud
    déjà à jour). Actif / actif : d'abord le nœud qui ne porte pas les données A (kha, où se modifie l'état désiré),
    pour ne déplacer l'état désiré qu'une fois."""
    if mode == 'aa':
        tient_a = lambda r: (((r.get('ressources') or {}).get('kha') or {}).get('role') == 'active')  # noqa: E731
        if tient_a(loc):
            return [pair['node'], loc['node']]
        return [loc['node'], pair['node']]
    if loc.get('role') == 'active':
        return [pair['node'], loc['node']]
    return [loc['node'], pair['node']]


def controles(loc: dict, pair: dict | None, vue: dict, fenetre: dict | None = None,
              maintenant: float | None = None) -> list[dict]:
    """Contrôles avant de commencer (arrêt si un seul échoue). loc / pair : rapports des deux nœuds (rapport_local
    du démon) ; vue : ce que voit le démon local (pair vivant sur les deux chemins, témoin, alerte, procédure).
    Tous les contrôles sont lus et rendus (essai à blanc : l'administrateur voit tout ce qui bloque)."""
    maintenant = maintenant or time.time()
    out = []
    couche = viser_image(loc, pair)
    image = NOM_IMAGE[couche] + ' ' if couche else ''
    mode = loc.get('mode') or 'ap'
    out.append(_c('mode', mode in ('ap', 'aa'),
                  'cluster à deux nœuds (' + ('actif / actif' if mode == 'aa' else 'actif / passif') + ')' if mode in ('ap', 'aa')
                  else 'cluster à 3 nœuds : mise à jour roulante non prise en charge, un nœud à la fois en maintenance'))
    if not pair:
        out.append(_c('noeuds', False, f'{vue.get("peer") or "le pair"} ne répond pas au canal HA signé : '
                                       f'{vue.get("erreur_pair") or "aucune réponse"}'))
        return out
    noms = [loc['node'], pair['node']]
    # 1. nœuds en service, sans erreur
    pb = []
    if not vue.get('deux_chemins'):
        pb.append(f'{pair["node"]} pas vu sur tous les chemins de surveillance ({", ".join(vue.get("muets") or ["réplication, management"])})')
    for r in (loc, pair):
        if r.get('maintenance') or r.get('coupe_repl') or r.get('coupe_lien') or r.get('arret'):
            pb.append(f'{r["node"]} en maintenance')
        if r.get('pairs_coupes'):
            pb.append(f'{r["node"]} voit {", ".join(r["pairs_coupes"])} en maintenance')
        if r.get('en_cours'):
            pb.append(f'{r["node"]} : procédure de maintenance en cours')
        if r.get('redemarrage'):                        # absent du rapport d'une version précédente
            pb.append(f'{r["node"]} : {r["redemarrage"]}')
        if r.get('alerte'):
            pb.append(f'{r["node"]} : alerte HA « {r["alerte"]} »')
        if r.get('services_echec'):
            pb.append(f'{r["node"]} : service(s) en échec {", ".join(r["services_echec"])}')
        if r.get('essai'):
            pb.append(f'{r["node"]} : démarrage d\'essai pas encore confirmé')
        if r.get('incompletes'):
            pb.append(f'{r["node"]} : reprise incomplète de {", ".join(r["incompletes"])}')
    out.append(_c('noeuds', not pb, '; '.join(pb) or f'{noms[0]} et {noms[1]} en service, sans erreur'))
    # 2. témoin (actif / actif)
    if mode == 'aa':
        t = [r['node'] for r in (loc, pair) if not r.get('temoin_ok')]
        out.append(_c('temoin', not t, ('témoin injoignable depuis ' + ', '.join(t)) if t else 'témoin joignable des deux nœuds'))
    else:
        out.append(_c('temoin', True, 'sans témoin (actif / passif)'))
    # 3. réplication à jour
    ds = loc.get('drbd') or {}
    out.append(_c('replication', resynchro_finie(ds),
                  (texte_drbd(ds) or 'réplication illisible') + ('' if resynchro_finie(ds) else ' : attendre Connected, '
                                                                 'UpToDate des deux côtés et 0 octet à resynchroniser')))
    # 4. système immuable, même version, mise à jour disponible
    sans = [r['node'] for r in (loc, pair) if not r.get('immuable')]
    out.append(_c('immuable', not sans, ('système immuable absent sur ' + ', '.join(sans) + ' (installation Debian '
                                         'classique : mise à jour roulante impossible)') if sans
                  else 'système immuable sur les deux nœuds (images signées, emplacements A/B)'))
    vs = {r['node']: r.get('version') for r in (loc, pair)}
    nouv = {r['node']: (r.get('maj') or {}).get('nouvelle') for r in (loc, pair)}
    errs = {r['node']: (r.get('maj') or {}).get('erreur') for r in (loc, pair) if (r.get('maj') or {}).get('erreur')}
    cibles = {v for v in nouv.values() if v}
    cible = max(cibles, key=cle_version) if cibles else None
    a_faire = [n for n in noms if cible and plus_recente(cible, vs[n])]
    deja = [n for n in noms if cible and vs[n] == cible]
    versions_ok = len(set(vs.values())) == 1 or (cible and len({vs[n] for n in a_faire}) == 1 and deja)
    anciens = [r['node'] for r in (loc, pair) if not r.get('images')]
    melange = len(anciens) == 1             # un nœud encore en 1.9.x (une seule image) : il ne prend pas les images de cette version
    versions_ok = versions_ok and not melange
    out.append(_c('versions', bool(versions_ok) and all(VER.match(v or '') for v in vs.values()),
                  image + ', '.join(f'{n} {v or "?"}' for n, v in vs.items())
                  + (f' : {anciens[0]} est encore sur l\'ancien système à une image ; le réinstaller avec cette version en gardant son disque '
                     '(Rejoindre un cluster), pas de mise à jour roulante entre les deux' if melange else '' if len(set(vs.values())) == 1 else
                     (f' : reprise d\'une mise à jour interrompue, {", ".join(deja)} déjà en {cible}' if versions_ok
                      else ' : versions différentes'))))
    if errs:
        dispo_ok, det = False, '; '.join(f'{n} : {e}' for n, e in errs.items())
    elif not cible:
        dispo_ok, det = False, 'aucune version plus récente publiée (source : ' + (loc.get('source') or 'GitHub') + ')'
    else:
        vu = [n for n in a_faire if nouv.get(n) == cible]
        manque = [n for n in a_faire if nouv.get(n) != cible]
        dispo_ok = not manque and bool(a_faire)
        det = (f'{image}{cible} disponible et signée pour ' + ', '.join(vu)) if dispo_ok else \
            (f'{cible} non vue par ' + ', '.join(manque) + ' (source de mise à jour différente ou fichiers non envoyés)'
             if manque else f'les deux nœuds sont déjà en {cible}')
    out.append(_c('mise_a_jour', dispo_ok, det))
    # 5. espace disque, sauvegarde .kbak possible
    peu = [f'{r["node"]} ({(r.get("libre") or 0) >> 20} Mio libres)' for r in (loc, pair)
           if (r.get('libre') or 0) < LIBRE_MIN]
    out.append(_c('espace', not peu, ('place insuffisante sur le disque de données : ' + ', '.join(peu)
                                      + f' ; {LIBRE_MIN >> 30} Gio requis') if peu
                  else 'au moins 2 Gio libres sur le disque de données des deux nœuds'))
    sk = [r['node'] for r in (loc, pair) if not r.get('kbak')]
    out.append(_c('sauvegarde', not sk, ('phrase de passe des sauvegardes .kbak non choisie sur ' + ', '.join(sk)
                                         + ' (Administration › Sauvegarde de l\'application)') if sk
                  else 'sauvegarde .kbak possible sur les deux nœuds (faite avant chaque nœud)'))
    # 6. fenêtre de maintenance
    if fenetre:
        d, f = fenetre.get('debut'), fenetre.get('fin')
        ok = isinstance(d, (int, float)) and (f is None or (isinstance(f, (int, float)) and f > d and f > maintenant))
        out.append(_c('fenetre', ok, 'fenêtre de maintenance valide' if ok else
                      'fenêtre de maintenance invalide (fin avant le début ou déjà passée)'))
    return out


def tout_ok(cs: list[dict]) -> bool:
    return bool(cs) and all(c['ok'] for c in cs)


def nouveau_plan(loc: dict, pair: dict, cs: list[dict], par: str, source: str | None, fenetre: dict | None,
                 maintenant: float | None = None, alea: str = '000000', attente_vsphere: bool = False) -> dict:
    """Plan (aussi rendu par l'essai à blanc) : ordre des nœuds, version de départ et cible, étapes de chaque nœud.
    attente_vsphere (plan lancé par le plugin vCenter kstore-vcenter 1.3.1) : après « Clients de stockage
    reconnectés », le nœud attend le verdict du plugin sur les chemins ESXi (étape chemins_esxi) avant de passer la
    main ; sans lui, l'étape est « sans objet »."""
    maintenant = maintenant or time.time()
    couche = viser_image(loc, pair)
    vs = {r['node']: r.get('version') for r in (loc, pair)}
    cibles = [(r.get('maj') or {}).get('nouvelle') for r in (loc, pair) if (r.get('maj') or {}).get('nouvelle')]
    cible = max(cibles, key=cle_version) if cibles else None
    ordre = ordre_noeuds(loc.get('mode') or 'ap', loc, pair)
    actif = next((r['node'] for r in (loc, pair) if r.get('role') == 'active'), None)
    noeuds = {}
    for n in ordre:
        fait = bool(cible) and vs.get(n) == cible
        noeuds[n] = {'etat': 'fait' if fait else 'attente', 'etape': None, 'debut': None, 'fin': None,
                     'version_avant': vs.get(n), 'version_apres': vs.get(n) if fait else None,
                     'actif_avant': n == actif, 'etapes': {e: {'etat': 'fait' if fait else 'attente', 't': None, 'detail': ''}
                                                           for e in ETAPES}}
        if not attente_vsphere:
            noeuds[n]['etapes']['chemins_esxi']['etat'] = 'sans_objet'
    depart = next((vs[n] for n in ordre if vs.get(n) != cible), vs.get(ordre[0]))
    return {'id': time.strftime('majc-%Y%m%d-%H%M%S-', time.localtime(maintenant)) + alea,
            'cree': maintenant, 'par': par, 'source': source, 'couche': couche, 'cible': cible, 'depart': depart,
            'ordre': ordre, 'fenetre': fenetre, 'etat': 'planifie' if fenetre else 'en_cours',
            'noeuds': noeuds, 'controles': cs, 'journal': [], 'erreur': '', 'retour': None,
            'arret_demande': False, 'fini': None, 'attente_vsphere': bool(attente_vsphere)}


def journaliser(plan: dict, noeud: str, msg: str, niveau: str = 'info', etape: str | None = None,
                t: float | None = None) -> dict:
    e = {'t': round(t or time.time(), 3), 'n': noeud, 'niveau': niveau, 'msg': str(msg)[:2000]}
    if etape:
        e['etape'] = etape
    plan.setdefault('journal', []).append(e)
    del plan['journal'][:-1000]
    return e


def etape(plan: dict, noeud: str, eid: str, etat: str, detail: str = '', t: float | None = None):
    """État d'une étape d'un nœud (attente / encours / fait / echec / sans_objet) + ligne de journal à chaque
    changement d'état ou de détail."""
    t = t or time.time()
    n = plan['noeuds'][noeud]
    e = n['etapes'][eid]
    if e['etat'] != etat or (detail and detail != e.get('detail')):
        journaliser(plan, noeud, f'{LIBELLES[eid]} : {etat}' + (f' — {detail}' if detail else ''),
                    'erreur' if etat == 'echec' else 'info', eid, t)
    e.update(etat=etat, t=t, detail=detail)
    n['etape'] = eid
    if etat == 'encours' and n['etat'] == 'attente':
        n.update(etat='en_cours', debut=t)
    if etat == 'echec':
        n.update(etat='echec', fin=t)


# ============================================================================================== fusion des deux vues
def fusionner(ici: dict | None, la: dict | None, moi: str, pair: str) -> dict | None:
    """Vue commune du plan : chaque nœud fait foi pour sa propre progression ; journal = union des deux, trié par
    heure, sans doublon ; état global : arrêté si l'un l'est, fini quand tous les nœuds sont faits."""
    if not ici and not la:
        return None
    if not ici or not la or ici.get('id') != la.get('id'):
        p = ici or la
        if ici and la and (la.get('cree') or 0) > (ici.get('cree') or 0):
            p = la
        return dict(p)
    p = dict(ici)
    p['noeuds'] = dict(ici['noeuds'])
    if pair in la.get('noeuds', {}):
        p['noeuds'][pair] = la['noeuds'][pair]
    vus, j = set(), []
    for e in sorted((ici.get('journal') or []) + (la.get('journal') or []), key=lambda x: (x.get('t') or 0)):
        k = (e.get('t'), e.get('n'), e.get('msg'))
        if k not in vus:
            vus.add(k)
            j.append(e)
    p['journal'] = j[-1000:]
    etats = {ici.get('etat'), la.get('etat')}
    for e in ('arrete', 'annule'):
        if e in etats:
            p['etat'] = e
            src = ici if ici.get('etat') == e else la
            p['erreur'] = src.get('erreur') or p.get('erreur')
            p['retour'] = src.get('retour') or p.get('retour')
            break
    else:
        if all(n.get('etat') == 'fait' for n in p['noeuds'].values()):
            p['etat'] = 'fini'
        elif 'en_cours' in etats:
            p['etat'] = 'en_cours'
    p['arret_demande'] = bool(ici.get('arret_demande') or la.get('arret_demande'))
    return p


def valider_plan_recu(p, noeuds: list[str]) -> dict:
    """Plan reçu du pair par le canal HA signé : forme, noms des nœuds du cluster, version, source autorisée."""
    if not isinstance(p, dict):
        raise ValueError('plan illisible')
    if not ID.match(str(p.get('id') or '')):
        raise ValueError('identifiant de plan invalide')
    if not VER.match(str(p.get('cible') or '')):
        raise ValueError('version cible invalide')
    if p.get('couche') not in (None, *COUCHES):
        raise ValueError('image du plan invalide (socle ou appli)')
    ordre = p.get('ordre')
    if not isinstance(ordre, list) or sorted(ordre) != sorted(noeuds) or len(set(ordre)) != len(ordre):
        raise ValueError('nœuds du plan différents de ceux du cluster')
    src = p.get('source')
    if src not in (None, '') and src != SOURCE_FICHIERS:
        raise ValueError('source de mise à jour refusée (GitHub ou fichiers envoyés seulement)')
    if p.get('etat') not in ETATS_PLAN:
        raise ValueError('état de plan invalide')
    if not isinstance(p.get('noeuds'), dict) or sorted(p['noeuds']) != sorted(noeuds):
        raise ValueError('progression des nœuds illisible')
    f = p.get('fenetre')
    if f is not None and (not isinstance(f, dict) or not isinstance(f.get('debut'), (int, float))
                          or (f.get('fin') is not None and not isinstance(f.get('fin'), (int, float)))):
        raise ValueError('fenêtre de maintenance illisible')
    return p


def plan_a_reprendre(lp, moi: str, version: str | None) -> dict | None:
    """Démarrage du démon sans plan local (1.9.9, essais banc de la 1.9.7) : un nœud mis à jour par « Mettre à jour le
    cluster » redémarre sur la nouvelle image ; si son état n'a pas survécu au redémarrage (version qui gardait
    /var/lib/kstore-ha en RAM sur le système immuable), le plan du pair est repris quand il montre ce nœud en cours de
    mise à jour (écriture de l'image ou redémarrage) et que la version démarrée est la cible. Rend le plan à adopter
    (journal vide, étape « Redémarrage » en cours, la suite du cycle reprend comme après un redémarrage normal) ou None.
    lp a déjà passé valider_plan_recu."""
    if not isinstance(lp, dict) or lp.get('etat') != 'en_cours' or moi not in (lp.get('noeuds') or {}):
        return None
    n = lp['noeuds'][moi]
    if n.get('etat') != 'en_cours' or n.get('etape') not in ('mise_a_jour', 'redemarrage'):
        return None
    if not version or version != lp.get('cible') or version == n.get('version_avant'):
        return None
    p = copy.deepcopy(dict(lp, journal=[], controles=[]))
    n = p['noeuds'][moi]
    t = time.time()
    if n['etapes']['mise_a_jour']['etat'] != 'fait':
        n['etapes']['mise_a_jour'].update(etat='fait', t=t, detail=f'{version} écrite avant le redémarrage (constatée au '
                                                                  'démarrage)')
    n['etapes']['redemarrage'].update(etat='encours', t=t, detail=f'démarrage sur {version}')
    n['etape'] = 'redemarrage'
    n['boot_id'] = 'inconnu'          # ≠ démarrage courant : majc_cycle(reprise=True) note le redémarrage fait
    journaliser(p, moi, 'plan repris du pair après le redémarrage (état local perdu au redémarrage)')
    return p


# ============================================================================================== verdict du plugin vCenter
def verdict_chemins(plan: dict | None, req: dict, t: float | None = None) -> dict:
    """Verdict du plugin vCenter (kstore-vcenter 1.3.1, POST /api/v1/vsphere/ha/maj-cluster/chemins) sur les chemins
    ESXi d'un nœud qui vient d'être mis à jour : accepté seulement pour le plan en cours, lancé avec attente_vsphere,
    et un nœud dont l'étape chemins_esxi est en cours. Rend {'ok', 'detail', 't', 'par'} ou lève ValueError."""
    if not isinstance(req, dict):
        raise ValueError('verdict illisible')
    if not plan or plan.get('etat') != 'en_cours':
        raise ValueError('aucune mise à jour du cluster en cours')
    if str(req.get('plan') or '') != plan.get('id'):
        raise ValueError('verdict pour un autre plan que celui en cours')
    if not plan.get('attente_vsphere'):
        raise ValueError('cette mise à jour du cluster n\'attend pas le plugin vCenter')
    n = str(req.get('noeud') or '')
    if n not in (plan.get('noeuds') or {}):
        raise ValueError(f'nœud inconnu : {n}')
    e = plan['noeuds'][n]['etapes'].get('chemins_esxi') or {}
    if e.get('etat') != 'encours':
        raise ValueError(f'{n} n\'attend pas de verdict sur ses chemins ESXi')
    if not isinstance(req.get('ok'), bool):
        raise ValueError('ok : vrai ou faux attendu')
    return {'ok': req['ok'], 'detail': str(req.get('detail') or '')[:2000], 't': round(t or time.time(), 3),
            'par': str(req.get('par') or '')[:200]}


def fenetre_ouverte(plan: dict, t: float | None = None) -> bool:
    f = plan.get('fenetre')
    if not f:
        return True
    t = t or time.time()
    return t >= f['debut'] and (f.get('fin') is None or t < f['fin'])


def fenetre_passee(plan: dict, t: float | None = None) -> bool:
    f = plan.get('fenetre')
    return bool(f and f.get('fin') is not None and (t or time.time()) >= f['fin'])


def prochain(plan: dict) -> str | None:
    """Premier nœud de l'ordre qui n'est pas fait."""
    return next((n for n in plan['ordre'] if plan['noeuds'][n]['etat'] != 'fait'), None)


def proposition_retour(etat_socle: dict, depart: str | None, cible: str | None, couche: str | None = None) -> dict | None:
    """Nœud arrêté en cours de mise à jour : retour à la version précédente proposé si elle est encore sur l'ESP
    (emplacement A/B précédent) et que le nœud démarre ou démarrera la nouvelle. Le retour lui-même passe par le
    bouton « Basculer » du système immuable (nom de la machine + ré-authentification, revérifiés par root)."""
    if not depart or not etat_socle:
        return None
    if couche == 'appli':
        a = images_de(etat_socle).get('appli') or {}
        vers, courante = {e.get('version') for e in a.get('emplacements') or []}, a.get('version')
    else:
        vers = {e.get('version') for e in etat_socle.get('entrees') or [] if not e.get('secours')}
        courante = etat_socle.get('version')
    if courante == depart and cible not in vers:
        return None                     # rien n'a été écrit : le nœud est resté sur sa version
    possible = depart in vers and courante != depart
    return {'version': depart, 'couche': couche, 'possible': possible, 'courante': courante,
            'detail': (f'revenir à {depart} (emplacement A/B précédent) : bouton « Basculer » de la page Système '
                       'immuable de ce nœud, qui reste en maintenance ; puis « Sortir de maintenance »') if possible
            else (f'le nœud démarre {courante} ; la nouvelle version {cible} est écrite mais pas démarrée : '
                  'rien à défaire' if courante == depart else f'{depart} n\'est plus sur ce nœud')}


# ============================================================================================== actions de nœud
ACTIONS_NOEUD = ('update', 'reboot', 'poweroff')


def noeuds_cluster(a: dict) -> list[str]:
    if a.get('mode') == 'n3':
        return [n.get('name') for n in a.get('nodes') or [] if n.get('name')]
    return [x for x in (a.get('node'), a.get('peer')) if x]


def en_maintenance(a: dict, d: dict, n: str) -> bool:
    """n est-il en maintenance, vu de ce nœud ? Ce nœud : son état ; un autre : noté en maintenance coupée ici, ou
    « maint » dans son dernier battement."""
    if n == a.get('node'):
        return bool(a.get('maintenance'))
    if n in (a.get('pairs_coupes') or []):
        return True
    if a.get('mode') == 'n3':
        return bool(((d.get('peers') or {}).get(n) or {}).get('maint'))
    return bool((d.get('peer') or {}).get('maint'))


def sert(a: dict, d: dict, n: str) -> bool:
    """n sert-il des données (actif d'une ressource), vu de ce nœud ?"""
    if n == a.get('node'):
        if a.get('ressources'):
            return any(x.get('role') == 'active' for x in a['ressources'].values())
        return a.get('role') == 'active'
    p = ((d.get('peers') or {}).get(n) or {}) if a.get('mode') == 'n3' else (d.get('peer') or {})
    if p.get('res'):
        return any((x or {}).get('role') == 'active' for x in p['res'].values())
    return p.get('role') == 'active'


def noeud_vise(a: dict, d: dict, demande: str | None = None, action: str | None = None, immuable: bool = False) -> dict:
    """Nœud visé par les actions de nœud (Mettre à jour, Redémarrer, Éteindre) de la page HA.
    Règle (2026-12-27 : « quand un node est en maintenance, les autres boutons comme mise a jour redémarré
    s'applique sur le node en maintenance, ils faut que lui soit claire la dessus ») : l'action vise le nœud en
    maintenance ; jamais un nœud qui sert les données. Sans demande explicite : le nœud en maintenance (ce nœud
    d'abord). Rend {'node', 'local', 'maintenance', 'sert', 'servi_par', 'autorise', 'raison', 'image_seule'}.
    Exception (2026-12-27 : « Ok pour l'image qui sert seule il faut pouvoir update ») : sur le système immuable,
    « update » sur le nœud qui sert seul (l'autre en maintenance ou en resynchronisation) est autorisé : il écrit
    seulement la nouvelle image dans l'emplacement A/B libre, sans redémarrer ; le redémarrage et l'extinction restent
    refusés, et apt (Debian classique, redémarre des services) aussi."""
    noeuds = noeuds_cluster(a)
    maint = [n for n in noeuds if en_maintenance(a, d, n)]
    if demande is None:
        demande = a.get('node') if a.get('node') in maint else (maint[0] if maint else a.get('node'))
    out = {'node': demande, 'local': demande == a.get('node'), 'maintenance': False, 'sert': False,
           'servi_par': [], 'autorise': False, 'raison': '', 'image_seule': False}
    if demande not in noeuds:
        out['raison'] = f'nœud inconnu : {demande}'
        return out
    out['maintenance'] = demande in maint
    out['sert'] = sert(a, d, demande)
    out['servi_par'] = [n for n in noeuds if n != demande and sert(a, d, n)]
    autres_m = [n for n in maint if n != demande]
    if out['sert'] and action == 'update' and immuable and (autres_m or resynchro_en_cours(a)):
        out['autorise'] = out['image_seule'] = True
        out['raison'] = (f'{demande} sert seul les données : la nouvelle image est écrite dans l\'emplacement libre, '
                         'sans redémarrer ; le redémarrage se fera quand l\'autre nœud sera revenu')
    elif out['sert']:
        out['raison'] = (f'{demande} sert les données' + (' alors que ' + ', '.join(n for n in maint if n != demande)
                                                            + ' est en maintenance' if [n for n in maint if n != demande] else '')
                         + ' : le service serait coupé ; action refusée')
    elif not out['maintenance']:
        out['raison'] = f'{demande} n\'est pas en maintenance : le mettre en maintenance d\'abord'
    else:
        out['autorise'] = True
        out['raison'] = (f'{demande} est en maintenance ; les données restent servies par '
                         + (', '.join(out['servi_par']) or 'aucun autre nœud'))
    return out


def etat_noeuds(a: dict, d: dict) -> list[dict]:
    """Boutons « un par nœud » de la page HA (1.9.7) : chaque nœud, en maintenance ou non, sert ou non, et ce que
    son bouton de maintenance permet (entrée refusée si un autre nœud est déjà en maintenance : un seul à la fois)."""
    noeuds = noeuds_cluster(a)
    maint = [n for n in noeuds if en_maintenance(a, d, n)]
    out = []
    for n in noeuds:
        m = n in maint
        autres = [x for x in maint if x != n]
        out.append({'node': n, 'local': n == a.get('node'), 'maintenance': m, 'sert': sert(a, d, n),
                    'entree_possible': not m and not autres,
                    'raison': (f'{", ".join(autres)} déjà en maintenance : un nœud à la fois' if autres and not m else '')})
    return out


# ------------------------------------------------------------------------------------- barre d'icônes de chaque nœud
# Page HA 1.9.7 (maquette validée le 2026-12-27) : sur la carte de chaque
# nœud du schéma « Raccordement », une barre d'icônes. L'état de chaque icône est calculé ici, avec les mêmes règles
# que celles que l'API et le démon appliquent ensuite (noeud_vise, etat_noeuds, ceder) : la page ne fait qu'afficher.
# etat : ok | off (grisée, raison dans l'infobulle) | bloque (rouge, pastille « interdit » : l'action couperait le
# service). raison : code traduit par la page (pages/ha.js, RAISONS), params dans p.
BARRE = ('maint', 'bascule', 'maj', 'reboot', 'off', 'remplacer', 'acces', 'immuable')


def _drbd_ici(a: dict) -> list[dict]:
    if a.get('ressources'):
        return [(x or {}).get('drbd') or {} for x in a['ressources'].values()]
    return [a.get('drbd') or {}]


def resynchro_en_cours(a: dict) -> bool:
    return any(re.match(r'(Sync|PausedSync|WFBitMap)', str(x.get('cs') or '')) for x in _drbd_ici(a))


def copies_a_jour(a: dict) -> bool:
    ds = _drbd_ici(a)
    return bool(ds) and all(x.get('cs') == 'Connected' and x.get('disk') == 'UpToDate' and x.get('peer_disk') == 'UpToDate'
                            for x in ds)


def _vivant(a: dict, d: dict, n: str) -> bool:
    if n == a.get('node') or n in (a.get('pairs_coupes') or []):
        return True
    if a.get('mode') == 'n3':
        return bool((d.get('peers_alive') or {}).get(n))
    return bool(d.get('peer_alive'))


def _coupe(a: dict, n: str) -> bool:
    return bool(a.get('coupe_lien')) if n == a.get('node') else n in (a.get('pairs_coupes') or [])


def _mgmt(a: dict, n: str) -> str:
    if a.get('mode') == 'n3':
        ip = next((x.get('mgmt_ip') for x in a.get('nodes') or [] if x.get('name') == n), None)
    else:
        ip = a.get('mgmt_ip') if n == a.get('node') else a.get('peer_mgmt')
    return f'https://{ip}/' if ip else ''


def actions_noeuds(a: dict, d: dict, immuable: bool = False) -> list[dict]:
    """[{node, local, url, maint, coupe, actions: [{id, etat, raison, p, pressed?, danger?}]}] dans l'ordre BARRE."""
    a, d = a or {}, d or {}
    noeuds = noeuds_cluster(a)
    maint = [n for n in noeuds if en_maintenance(a, d, n)]
    resync = resynchro_en_cours(a)
    a_jour = copies_a_jour(a)
    en_cours = bool(d.get('en_cours'))
    actif = next((n for n in noeuds if sert(a, d, n)), '')
    out = []
    for n in noeuds:
        loc, m, cp, srt = n == a.get('node'), n in maint, _coupe(a, n), sert(a, d, n)
        autres_m = [x for x in maint if x != n]
        autre = next((x for x in noeuds if x != n), '')
        sortie = m and not cp and (resync or en_cours)       # procédure d'entrée / de sortie en cours
        acts = []

        def act(i, etat, raison='', **kw):
            acts.append(dict({'id': i, 'etat': etat, 'raison': raison, 'p': {'n': n, 'autre': ', '.join(autres_m) or autre,
                                                                              'actif': actif}}, **kw))
        # maintenance (bouton bascule)
        if m:
            if sortie or (loc and en_cours):
                act('maint', 'off', 'procedure', pressed=False)
            else:
                act('maint', 'ok', 'sortir', pressed=True)
        elif autres_m:
            act('maint', 'off', 'un_seul', pressed=False)
        elif en_cours:
            act('maint', 'off', 'procedure', pressed=False)
        elif resync or not a_jour:
            act('maint', 'off', 'copie_pas_a_jour', pressed=False)
        elif not all(_vivant(a, d, x) for x in noeuds):
            act('maint', 'off', 'injoignable', pressed=False)
        else:
            act('maint', 'ok', 'entrer', pressed=False)
        # basculer vers ce nœud (/api/ha/switchover : le nœud actif cède à l'autre ; actif / passif seulement)
        if a.get('mode') != 'ap':
            act('bascule', 'off', 'bascule_mode')
        elif srt:
            act('bascule', 'off', 'deja_actif')
        elif m:
            act('bascule', 'off', 'en_maintenance')
        elif maint:
            act('bascule', 'off', 'un_seul')
        elif resync or not a_jour or en_cours:
            act('bascule', 'off', 'copie_pas_a_jour')
        elif loc:
            act('bascule', 'off', 'depuis_actif')
        elif not _vivant(a, d, n):
            act('bascule', 'off', 'injoignable')
        else:
            act('bascule', 'ok', 'bascule')
        # mettre à jour, redémarrer, éteindre : seulement le nœud en maintenance, jamais un nœud qui sert (noeud_vise)
        v = noeud_vise(a, d, n)
        vm = noeud_vise(a, d, n, 'update', immuable)
        for i in ('maj', 'reboot', 'off'):
            danger = i == 'off'
            if i == 'maj' and vm['image_seule']:
                act(i, 'ok', 'image_seule')               # écrit l'image sans redémarrer : le service continue
            elif v['autorise'] and not sortie:
                act(i, 'ok', 'en_maintenance_ok', danger=danger)
            elif v['autorise']:
                act(i, 'off', 'procedure', danger=danger)
            elif srt and (autres_m or resync) and i != 'maj':
                act(i, 'bloque', 'seule_copie' if resync and not [x for x in autres_m if _coupe(a, x)] else 'sert', danger=danger)
            else:
                act(i, 'off', 'maintenance_seulement', danger=danger)
        # remplacer : depuis un autre nœud (assistant « Remplacer » de la page), jamais un nœud vivant qui sert
        if loc:
            act('remplacer', 'off', 'depuis_autre')
        elif srt and _vivant(a, d, n):
            act('remplacer', 'off', 'remplacer_sert')
        elif cp or not _vivant(a, d, n):
            act('remplacer', 'ok', 'remplacer')
        else:
            act('remplacer', 'off', 'remplacer_maint')
        # reprendre les accès, système immuable : sur ce nœud dans la page ; un autre nœud s'ouvre dans son interface
        act('acces', 'ok', 'acces_ici' if loc else 'ouvre_interface')
        if loc:
            act('immuable', 'ok' if immuable else 'off', 'immuable_ici' if immuable else 'pas_immuable')
        else:
            act('immuable', 'ok', 'ouvre_interface')
        out.append({'node': n, 'local': loc, 'url': _mgmt(a, n), 'maint': m, 'coupe': cp, 'sert': srt,
                    'actions': acts})
    return out
