"""Reprise des accès d'un .kbak (page Haute disponibilité, 1.9.3) : /api/v1/ha/acces/*.

Pourquoi : la haute disponibilité réplique le disque des DONNÉES (DRBD). La base de l'API (/var/lib/kstore/kstore.db :
comptes, jetons, réglages, journal d'audit) et les secrets de /var/lib/kstore/secrets/ restent propres à chaque nœud :
un nœud neuf qui rejoint un cluster n'a ni les jetons d'API, ni les comptes et leur double authentification, ni la
connexion Keycloak de l'ancien nœud. Le .kbak de l'ancien nœud les contient (base complète) ; la restauration
complète remplacerait aussi la configuration du cluster, l'état et le réseau, ce qui est faux pour un nœud qui vient
de rejoindre. Ces routes ne reprennent QUE les accès :

- comptes locaux (identifiant, empreinte scrypt du mot de passe, rôle, dates) et leur double authentification
  (l'anti-rejeu des codes est en mémoire, propre au processus : rien à reprendre) ;
- jetons d'API (empreinte SHA-256 d'origine : le même jeton marche sur ce nœud) ;
- connexion OIDC (Keycloak…) et son secret, si la sauvegarde en a une.

Le .kbak peut venir d'une version jusqu'à 1.9.12 ou de l'administration commune (kstore/appbackup.py, acces_extraire).

Choix élément par élément (revue de sécurité 1.9.3, S1-4/S3-1 : un .kbak ancien ne doit pas ressusciter un jeton
révoqué ni un compte supprimé depuis) : l'aperçu rend un identifiant stable par élément (« compte:<identifiant> »,
« jeton:<id> », « oidc ») et son effet ; seul un homonyme dont la sauvegarde est plus récente que l'élément de ce nœud
est proposé coché ; ce qui est absent de ce nœud (peut-être révoqué) et la connexion Keycloak ne sont repris que
cochés un par un ; un jeton expiré ne l'est jamais. L'application reçoit la liste explicite des éléments choisis,
l'empreinte SHA-256 du fichier rendue par l'aperçu (fichier remplacé entre les deux = refus) et, au-delà de 30 jours
d'âge, une confirmation explicite de plus.

Jamais : configuration du cluster, état désiré, ressources, réseau, révisions, journal d'audit de l'ancien nœud,
Active Directory, sauvegarde, réplication, certificats, clé de session (les sessions de l'ancien nœud ne valent pas
ici). Fusion : un compte ou un jeton homonyme est remplacé, un compte ou un jeton propre à ce nœud est gardé.

Partage des rôles : le moteur root déchiffre le fichier et contrôle le garde-fou du cluster (opération typée
``appbackup.acces``, kstore/agent/appbackup.py) ; l'API (utilisateur kstore) écrit dans sa base, en une transaction,
avec des requêtes paramétrées. Garde-fou : la sauvegarde doit venir d'un nœud du cluster que ce nœud a rejoint (même
nom ET même clé partagée du cluster). Application : rôle admin, nom de la machine saisi, ré-authentification
interactive (jamais par jeton d'API) ; sessions des comptes remplacés fermées ; fichier reçu effacé ; audit
``acces.reprise`` sans secret ni phrase de passe.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import threading
import time

from fastapi import APIRouter, Body, Depends, HTTPException, Request

from .. import administration, scelles
from . import agent, appbackup, auth, db
from .auth import User, need

router = APIRouter()

FICHIER_RE = re.compile(r'^incoming/([A-Za-z0-9._-]{1,120}\.kbak)$')
AGE_MAX = 30                       # jours : au-delà, confirmation explicite de plus
_APERCU = threading.Lock()         # un seul aperçu à la fois (déchiffrement scrypt + lecture par le moteur)
_APPLICATION = threading.Lock()    # une seule application à la fois (route)
_ECRITURE = threading.Lock()       # base ET secrets écrits ensemble (revue 1.9.3, S1-11)


def _ip(request: Request) -> str:
    return request.client.host if request.client else '?'


def _actor(u: User) -> str:
    return f'{u.name} ({u.role})'


def _interactif(u: User):
    """Aperçu et application : session interactive seulement (revue 1.9.3, S1-9) ; un jeton d'API ne porte ni mot
    de passe ni TOTP."""
    if u.source == 'token':
        db.audit(u.name, '-', 'auth.reauth.refus', u.name, {'motif': 'jeton d\'API', 'op': 'acces.reprise'},
                 result='refusé')
        raise auth.Refus(403, 'auth.jeton_refuse')


def _echec(cle: str):
    """Phrase de passe fausse : compté par compte, comme les connexions (5 en 5 min)."""
    a = administration.courant.acces
    with a._verrou:
        a._echecs.setdefault(cle, []).append(time.time())


def session_id(u: User) -> str:
    return hashlib.sha256(('acces:' + (u.csrf or u.sub)).encode()).hexdigest()


def _fichier(body: dict) -> str:
    f = str(body.get('file') or '')
    if not FICHIER_RE.fullmatch(f) or '..' in f:
        raise HTTPException(400, 'fichier de sauvegarde inconnu (envoyer ou lire le fichier d\'abord)')
    return f


def _lire(fichier: str, phrase: str, qui: str, complet: bool, sha256: str | None = None) -> dict:
    args = {'file': fichier, 'passphrase': phrase, 'complet': complet}
    if complet:
        args['sha256'] = sha256 or ''
    try:
        return agent.call('appbackup.acces', args, qui, timeout=300)
    except agent.AgentError as e:
        raise HTTPException({'plan': 400, 'cmd': 502, 'unavailable': 503}.get(e.kind, 500), str(e))


def effacer(fichier: str):
    """Fichier reçu effacé après usage (il contient l'état chiffré d'une autre machine)."""
    m = FICHIER_RE.fullmatch(fichier or '')
    if not m:
        return
    appbackup.ENVOYES.pop(fichier, None)
    try:
        os.unlink(os.path.join(appbackup.racine(), 'incoming', m.group(1)))
    except OSError:
        pass


def _date_sauvegarde(r: dict) -> float:
    """Date de la sauvegarde ; illisible = très ancienne (rien n'est alors proposé coché)."""
    d = r.get('date')
    return float(d) if isinstance(d, (int, float)) else 0.0


def _effets(r: dict) -> dict:
    """Effet de chaque élément sur ce nœud, sans rien écrire : {cle: {etat, coche, selectionnable}} et résumé.
    etat : « absent » (rien de tel ici : peut-être supprimé ou révoqué depuis), « plus_recent » (homonyme ici, la
    sauvegarde est postérieure à sa création et à sa dernière utilisation), « plus_ancien » (homonyme créé ou utilisé
    ici après la sauvegarde), « expire » (jeton expiré, jamais repris). Coché par défaut : un jeton « plus_recent »
    seulement (même jeton, même valeur) ; jamais un compte ni Keycloak."""
    acc = r['acces']
    t_sauv = _date_sauvegarde(r)
    a = administration.courant.acces
    ici_c = {x['utilisateur']: x for x in a.lister_locaux()}
    ici_j = {x['id']: x for x in db.q('SELECT id, name, created, last_used FROM jeton_vsphere') +
             [{'id': x['id'], 'name': x['nom'], 'created': x['cree'], 'last_used': x['dernier']} for x in a.lister_jetons()]}
    par_cle = {}

    def etat(local, dates):
        if local is None:
            return 'absent'
        return 'plus_recent' if t_sauv > max([d or 0 for d in dates]) else 'plus_ancien'
    for c in acc['comptes']:
        loc = ici_c.get(c['username'])
        e = etat(loc, [loc and loc['cree'], loc and loc['derniere_connexion']])
        # jamais coché d'avance : un changement de mot de passe ou de double authentification ne laisse aucune date,
        # l'ancien secret de la sauvegarde paraîtrait « plus récent » (contre-revue 1.9.3)
        par_cle[c['cle']] = {'etat': e, 'coche': False, 'selectionnable': True}
    for j in acc['jetons']:
        loc = ici_j.get(j['id'])
        e = 'expire' if j['expire'] else etat(loc, [loc and loc['created'], loc and max(loc['last_used'] or 0, a._vus.get(j['id'], 0))])
        par_cle[j['cle']] = {'etat': e, 'coche': e == 'plus_recent', 'selectionnable': e != 'expire'}
    o = a.oidc_cfg()
    oidc_ici = bool(o['emetteur']) or bool(a.lire_secret('oidc-client-secret'))
    if acc.get('oidc') is not None:
        par_cle['oidc'] = {'etat': 'remplace' if oidc_ici else 'absent', 'coche': False, 'selectionnable': True}
    src_c = {c['username'] for c in acc['comptes']}
    src_j = {j['id'] for j in acc['jetons']}
    return {'par_cle': par_cle,
            'comptes_remplaces': sorted(src_c & set(ici_c)), 'comptes_ajoutes': sorted(src_c - set(ici_c)),
            'comptes_gardes': sorted(set(ici_c) - src_c),
            'jetons_remplaces': sorted(ici_j[i]['name'] for i in src_j & set(ici_j)),
            'jetons_ajoutes': len(src_j - set(ici_j)),
            'jetons_gardes': sorted(ici_j[i]['name'] for i in set(ici_j) - src_j),
            'oidc': ('remplace' if oidc_ici else 'ajoute') if acc.get('oidc') is not None else 'inchange',
            'oidc_ici': {'enabled': bool(o['actif']), 'issuer': o['emetteur']} if oidc_ici else None,
            'public_url_gardee': o['url_publique']}


@router.post('/api/v1/ha/acces/apercu')
def apercu(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Contenu des accès du fichier (sans empreinte ni secret), âge, empreinte du fichier et effet de chaque élément
    sur ce nœud ; rien n'est écrit. Échecs limités : 5 en 5 min par compte (429)."""
    _interactif(u)
    f = _fichier(body)
    cle = f'acces-apercu:{u.sub}'
    a = administration.courant.acces
    a.freiner(cle)
    if not _APERCU.acquire(blocking=False):
        raise HTTPException(409, 'un aperçu de reprise des accès est déjà en cours : réessayer dans un instant')
    try:
        try:
            r = _lire(f, str(body.get('passphrase') or ''), _actor(u), False)
        except HTTPException as e:
            _echec(cle)
            db.audit(_actor(u), _ip(request), 'acces.reprise.apercu', f, {'raison': str(e.detail)[:300]},
                     result='refused')
            raise
    finally:
        _APERCU.release()
    with a._verrou:
        a._echecs.pop(cle, None)
    if f not in appbackup.ENVOYES:              # fichier déposé avant un redémarrage de l'API
        appbackup.noter_envoi(f, u)
    e = _effets(r)
    for x in r['acces']['comptes'] + r['acces']['jetons'] + ([r['acces']['oidc']] if r['acces'].get('oidc') else []):
        x['effet'] = e['par_cle'][x['cle']]
    r['effets'] = {k: v for k, v in e.items() if k != 'par_cle'}
    r['choix_defaut'] = sorted(k for k, v in e['par_cle'].items() if v['coche'])
    r['age_max'] = AGE_MAX
    r['ancien'] = r.get('age_jours') is None or r['age_jours'] > AGE_MAX
    r['non_repris'] = list(appbackup.kb.ACCES_NON_REPRIS)
    return r


def choisir(acc: dict, choix) -> dict:
    """Accès limités aux éléments choisis (identifiants de l'aperçu) ; refus si un identifiant est inconnu ou vise
    un jeton expiré, ou si rien n'est choisi."""
    if not isinstance(choix, list) or not choix or len(choix) > 2000 or not all(isinstance(c, str) for c in choix):
        raise HTTPException(400, 'aucun élément choisi : cocher les comptes, jetons ou la connexion Keycloak à reprendre')
    voulu = set(choix)
    comptes = {'compte:' + c['username']: c for c in acc['comptes']}
    jetons = {'jeton:' + j['id']: j for j in acc['jetons']}
    connus = set(comptes) | set(jetons) | ({'oidc'} if acc.get('oidc') is not None else set())
    if voulu - connus:
        raise HTTPException(400, 'élément choisi absent de la sauvegarde')
    maintenant = time.time()
    for k in voulu & set(jetons):
        if jetons[k]['expires'] is not None and jetons[k]['expires'] < maintenant:
            raise HTTPException(400, f'jeton expiré, jamais repris : {jetons[k]["name"]}')
    pris = 'oidc' in voulu
    return {'comptes': [c for k, c in comptes.items() if k in voulu], 'jetons': [j for k, j in jetons.items() if k in voulu],
            'oidc': acc['oidc'] if pris else None, 'oidc_plus': acc.get('oidc_plus') if pris else None, 'oidc_secret': acc.get('oidc_secret') if pris else None}


def appliquer_acces(acc: dict, preuve: dict | None = None) -> dict:
    """Écrit les accès choisis (vue complète de ``acces_extraire``) dans la base de ce nœud, en une transaction ; un compte
    remplacé : ses sessions ouvertes avec l'ancien mot de passe sont fermées (marque du mot de passe). Rend {comptes, jetons,
    oidc, comptes_remplaces, noms_comptes, noms_jetons}."""
    a = administration.courant.acces
    # `preuve` : mot de passe de l'administrateur qui reprend ces accès, pour que root les approuve ; reste jointe à ce seul changement
    with _ECRITURE, administration.prouver(preuve, [c['username'] for c in acc['comptes'] if c['role'] == 'admin'],
                                           ['oidc'] if acc.get('oidc') is not None else []):
        ici = {x['utilisateur'] for x in a.lister_locaux()}
        remplaces = [c['username'] for c in acc['comptes'] if c['username'] in ici]
        ordres = [('INSERT INTO socle_comptes (utilisateur, hash, role, totp_secret, totp_etat, cree, derniere, origine) '
                   "VALUES (?,?,?,?,?,?,?,'reprise') ON CONFLICT(utilisateur) DO UPDATE SET hash=excluded.hash, "
                   'role=excluded.role, totp_secret=excluded.totp_secret, totp_etat=excluded.totp_etat, cree=excluded.cree, '
                   'derniere=excluded.derniere',
                   (c['username'], c['pw_hash'], c['role'], None if c['totp_off'] else c['totp_secret'],
                    'off' if c['totp_off'] else 'on' if c['totp_secret'] else 'pending', c['created'], c['last_login']))
                  for c in acc['comptes']]
        for j in acc['jetons']:
            v = (j['id'], j['name'], j['role'], j['hash'], j['created'], j['expires'], j['last_used'], j['actor'])
            autre, table = ('socle_jetons', 'jeton_vsphere') if j['role'] == auth.ROLE_VSPHERE else ('jeton_vsphere', 'socle_jetons')
            ordres.append((f'DELETE FROM {autre} WHERE id=?', (j['id'],)))
            if table == 'socle_jetons':
                ordres.append(('INSERT OR REPLACE INTO socle_jetons (id, nom, role, empreinte, cree, expire, dernier, cree_par) '
                               'VALUES (?,?,?,?,?,?,?,?)', v))
            else:
                ordres.append(('INSERT OR REPLACE INTO jeton_vsphere (id, name, hash, created, expires, last_used, actor) '
                               'VALUES (?,?,?,?,?,?,?)', v[:2] + v[3:]))
        if acc.get('oidc') is not None:
            # URL publique de CE nœud gardée (jamais reprise : revue 1.9.3, S1-7)
            o = {**a.oidc_cfg(), **administration.oidc_depuis(acc['oidc']), **(acc.get('oidc_plus') or {}),
                 'url_publique': a.oidc_cfg()['url_publique']}
            ordres.append(('INSERT INTO socle_reglages (cle, valeur) VALUES (?, ?) ON CONFLICT(cle) DO UPDATE SET '
                           'valeur=excluded.valeur', ('oidc', json.dumps(o))))
            if acc.get('oidc_secret'):
                a.ecrire_secret('oidc-client-secret', acc['oidc_secret'])
            else:
                a.effacer_secret('oidc-client-secret')
        with db._lock:
            a.stock.transaction(ordres)
        a._meta.clear()
        scelles.marquer()          # jetons vSphere écrits avec le reste : scellés avant la réponse
    return {'comptes': len(acc['comptes']), 'jetons': len(acc['jetons']), 'oidc': acc.get('oidc') is not None,
            'comptes_remplaces': remplaces, 'noms_comptes': [c['username'] for c in acc['comptes']],
            'noms_jetons': [j['name'] for j in acc['jetons']]}


@router.post('/api/v1/ha/acces/appliquer')
def appliquer(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Reprend les éléments choisis : {file, passphrase, sha256 (de l'aperçu), choix: [identifiants], confirm (nom
    de la machine), totp, ancien_confirme (sauvegarde de plus de 30 jours)} ; session interactive ré-authentifiée."""
    _interactif(u)
    f = _fichier(body)
    if str(body.get('confirm') or '') != socket.gethostname():
        raise HTTPException(400, 'confirmation : saisir le nom de la machine')
    if not _APPLICATION.acquire(blocking=False):
        raise HTTPException(409, 'une reprise des accès est déjà en cours')
    try:
        # réécrit les comptes administrateurs et la connexion Keycloak : mot de passe d'un administrateur, transmis à root
        preuve = auth.preuve_admin(u, body)
        a = _actor(u)
        cle = f'acces-apercu:{u.sub}'           # même compteur d'échecs de phrase que l'aperçu (contre-revue 1.9.3)
        administration.courant.acces.freiner(cle)
        try:
            try:
                r = _lire(f, str(body.get('passphrase') or ''), a, True, str(body.get('sha256') or ''))
            except HTTPException:
                _echec(cle)
                raise
            if r.get('age_jours') is None or r['age_jours'] > AGE_MAX:
                if body.get('ancien_confirme') is not True:
                    raise HTTPException(400, f'sauvegarde de plus de {AGE_MAX} jours : confirmer explicitement la '
                                             'reprise d\'accès anciens')
            acc = choisir(r['acces'], body.get('choix'))
        except HTTPException as e:
            db.audit(a, _ip(request), 'acces.reprise', f, {'raison': str(e.detail)[:300]}, result='refused')
            raise
        res = appliquer_acces(acc, preuve)
    finally:
        _APPLICATION.release()
    effacer(f)
    src = r.get('source_ha') or {}
    hd = r.get('header') or {}
    db.audit(a, _ip(request), 'acces.reprise', str(hd.get('host') or ''),
             {'noeud_source': src.get('node'), 'cluster': src.get('cluster'), 'sauvegarde_du': hd.get('created'),
              'age_jours': r.get('age_jours'), 'comptes': res['noms_comptes'], 'jetons': res['noms_jetons'],
              'oidc': res['oidc'], 'emetteur': (acc.get('oidc') or {}).get('issuer') if res['oidc'] else None,
              'comptes_remplaces': res['comptes_remplaces']})
    return dict(res, source=hd.get('host'), node=src.get('node'),
                reconnexion=u.source == 'local' and u.name in res['comptes_remplaces'])


@router.post('/api/v1/ha/acces/abandon')
def abandon(body: dict = Body(...), u: User = Depends(need('admin'))):
    """Fenêtre fermée sans appliquer : fichier reçu effacé, seulement s'il a été envoyé (ou lu) par cette session."""
    _interactif(u)
    f = _fichier(body)
    if appbackup.ENVOYES.get(f) != session_id(u):
        raise HTTPException(403, 'fichier envoyé par une autre session : non effacé')
    effacer(f)
    return {'ok': True}
