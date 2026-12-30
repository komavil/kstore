"""API du système immuable (1.8.0) : /api/v1/socle (kstore/socle_kstore.py, /usr/lib/socle-immuable/socle.py).

Lecture (reader) : état, historique de la configuration. Actions (admin, nom de la machine + TOTP pour celles qui
redémarrent ou ouvrent un accès root) : contrôle d'intégrité, attestation, mise à jour par image, bascule d'emplacement,
redémarrage « nettoyage », réglages, accès système, réinitialisation, réinstallation depuis l'ISO de dépannage.
Revue de sécurité kastel 0.6.0 (socle commun, docs/securite/1.9.1-socle.md) : ces actions refusent les jetons d'API
(session interactive ré-authentifiée seulement) ; réglages qui coupent un contrôle (intégrité,
nettoyage) : même confirmation ; un seul contrôle d'intégrité à la fois ; envoi de fichiers borné.

Configuration signée : le moteur root signe une version dès qu'un réglage change (kstore/agent/reglages.py) ; rien ici.
"""
from __future__ import annotations

import contextvars
import os
import re
import shutil
import socket
import threading

from fastapi import APIRouter, Body, Depends, File, HTTPException, Request, UploadFile

from ksocle.admin.routes import langue

from ..administration import noter_recherche
from . import agent, auth, db, pont
from .auth import User, need

router = APIRouter()
_etat_cache: dict = {'ts': 0, 'actif': None}


def actif() -> bool:
    from .. import socle_kstore
    return socle_kstore.actif()


def _ip(request: Request) -> str:
    return request.client.host if request.client else '?'


def _actor(u: User) -> str:
    return f'{u.name} ({u.role})'


def _nom(body: dict):
    if body.get('confirm') != socket.gethostname():
        raise HTTPException(400, 'confirmation : saisir le nom de la machine')


def _confirmer(u: User, body: dict):
    _nom(body)
    auth.require_reauth(u, body.get('totp'), jetons=False)


def _pour_root(u: User, body: dict) -> dict:
    """Confirmation d'une action que le moteur root revérifie (1.9.6, socle.confirmer) : nom de la machine et mot de passe d'un
    administrateur approuvé. Jamais stockée."""
    _nom(body)
    return auth.confirmation_root(u, body, socket.gethostname())[1]


# ============================================================================================== configuration signée
def enregistrer(motif: str, auteur: str) -> dict | None:
    """Réglages en service signés maintenant par le moteur root (kstore/agent/reglages.py). Les changements le sont déjà d'eux-mêmes."""
    if not actif():
        return None
    return agent.call('socle.config_relever', {'motif': motif}, auteur, timeout=60)


# ============================================================================================== mise en service (kstore/voie.py)
SESSION = contextvars.ContextVar('kstore_session', default='')     # façon dont la personne s'est connectée (main.auteur)
ACTIONS = {'voie_etat': ('socle.voie_etat', 30), 'voie_decision': ('socle.voie_decision', 900), 'maj_activer': ('socle.maj_activer', 900),
           'redemarrage_complet': ('socle.redemarrage_complet', 120), 'reglages_ecrire': ('socle.reglages', 120)}
OIDC = {'fr': 'Session ouverte par le fournisseur d\'identité : elle ne prouve rien au système. Se connecter avec un compte local '
              'administrateur approuvé, ou utiliser le redémarrage « nettoyage ».',
        'en': 'Session opened through the identity provider: it proves nothing to the system. Sign in with an approved local administrator '
              'account, or use the clean-up reboot.'}


def relais_voies(action: str, **kw):
    """Routes communes de mise en service (ksocle.admin.voies) vers le moteur root, dans la langue de l'écran. La confirmation est vérifiée
    par le moteur ; un compte pas encore approuvé est refusé clairement avant."""
    op, delai = ACTIONS[action]
    en = langue() == 'en'
    conf = kw.get('confirmation')
    if conf:
        source = SESSION.get()
        if source not in ('local', 'ad'):
            raise HTTPException(403, OIDC['en' if en else 'fr'])
        if source == 'local':
            auth._acces().exiger_approuve(conf['utilisateur'])
        kw['confirmation'] = {**conf, 'source': source}
    if action == 'maj_activer' or (action == 'redemarrage_complet' and not kw.get('forcer')):     # forcé : rien à attendre
        try:
            enregistrer('avant la mise en service', pont.ACTEUR.get())
        except agent.AgentError as e:                 # échec gardé et signalé par le socle : la mise en service en décide
            print(f'réglages non enregistrés avant la mise en service : {e}', flush=True)
    try:
        r = agent.call(op, kw, pont.ACTEUR.get(), timeout=delai)
    except agent.AgentError as e:
        t = str(e)
        raise HTTPException(503 if e.kind in ('unavailable', 'pause') else 409, _anglais(t) if en else t) from None
    if action == 'reglages_ecrire':
        r = {'reglages': r}
    return _anglais(r) if en else r


def _anglais(x):
    from .. import socle_kstore, voie
    m = socle_kstore.messages_socle()
    return voie.en_anglais((m.traduire(x) if not isinstance(x, str) else m.en(x)) if m else x)


# ============================================================================================== lecture
@router.get('/api/socle')
def socle_etat(u: User = Depends(need('reader'))):
    e = agent.http('socle.etat', timeout=60)
    if u.role != 'admin' and isinstance(e.get('acces'), dict):          # clés et réseaux : administrateurs seulement
        e['acces'] = {k: e['acces'].get(k) for k in ('ouvert', 'ssh', 'fin')}
    if e.get('actif'):
        e['alertes'] = {a['key']: _alerte(a) for a in e.get('alertes') or []}      # dites dans la carte de mise en service
    return e


@router.get('/api/socle/config')
def socle_config_liste(u: User = Depends(need('reader'))):
    return agent.http('socle.config_liste', timeout=60)


@router.get('/api/socle/config/{n}')
def socle_config_lire(n: int, u: User = Depends(need('admin'))):
    """Texte d'une version, prêt pour « Différences et retour » : sans compte admin, compte console, secrets ni
    mappage des rôles Keycloak (versions écrites avant la 1.9.1) ; un utilisateur désactivé aujourd'hui le reste."""
    from .. import socle_kstore
    from .main import _current_desired
    r = agent.http('socle.config_lire', {'n': n}, timeout=60)
    try:
        actuel = _current_desired()
    except Exception:
        actuel = None
    r['texte'] = socle_kstore.filtrer_version(r.get('texte') or '', actuel)
    return r


def _alerte(a: dict) -> dict:
    fr, _, en = str(a.get('detail') or '').partition('\n')
    return {'titre': a.get('title') or '', 'message': fr, 'titre_en': a.get('title_en') or '', 'message_en': en or fr}


# ============================================================================================== actions
@router.post('/api/socle/config/enregistrer')
def socle_config_enregistrer(request: Request, u: User = Depends(need('admin'))):
    try:
        r = enregistrer('enregistrement demandé dans l\'interface', _actor(u))
    except agent.AgentError as e:
        raise HTTPException(503, str(e)) from None
    if r is None:
        raise HTTPException(503, 'système immuable non actif')
    if not r.get('inchange'):
        db.audit(_actor(u), _ip(request), 'socle.config.version', str(r.get('n')))
    return r


_integrite_verrou = threading.Lock()


@router.post('/api/socle/integrite')
def socle_integrite(request: Request, u: User = Depends(need('operator'))):
    # image relue en entier : un seul contrôle à la fois (sinon N appels saturent les E/S et les fils de l'API)
    if not _integrite_verrou.acquire(blocking=False):
        raise HTTPException(409, 'un contrôle d\'intégrité est déjà en cours')
    try:
        r = agent.http('socle.integrite', actor=_actor(u), timeout=3600)
    finally:
        _integrite_verrou.release()
    db.audit(_actor(u), _ip(request), 'socle.integrite', '', {'ok': r.get('ok')}, result='ok' if r.get('ok') else 'échec')
    return r


@router.post('/api/socle/attester')
def socle_attester(request: Request, u: User = Depends(need('operator'))):
    r = agent.http('socle.attester', actor=_actor(u), timeout=180)
    db.audit(_actor(u), _ip(request), 'socle.attester', r.get('source', ''), {'ok': r.get('ok')},
             result='ok' if r.get('ok') else 'échec')
    return r


@router.post('/api/socle/maj/verifier')
def socle_maj_verifier(body: dict = Body(default={}), u: User = Depends(need('admin'))):
    r = agent.http('socle.maj_verifier', {'source': body.get('source') or None}, _actor(u), timeout=300)
    noter_recherche(r)
    return r


def _couche(body: dict, requise: bool = False) -> str | None:
    """Image visée : « socle » ou « appli » (kstore)."""
    c = body.get('couche') or None
    if c not in ('socle', 'appli') and (requise or c is not None):
        raise HTTPException(400, 'image attendue : socle ou appli')
    return c


@router.post('/api/socle/maj')
def socle_maj(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    _confirmer(u, body)
    couche = _couche(body)
    r = agent.http('socle.maj_lancer', {'source': body.get('source') or None, 'couche': couche}, _actor(u), timeout=60)
    db.audit(_actor(u), _ip(request), 'socle.maj', ' '.join(x for x in (couche, body.get('source') or 'GitHub') if x), r)
    return r


MAJ_DIR = '/var/lib/kstore/socle-maj'
# image du socle (SHA256SUMS signé), image de kstore (manifeste signé), liste signée des paires validées
NOMS_MAJ = re.compile(r'^(SHA256SUMS(\.gpg)?|socle_\d+\.\d+\.\d+(_[0-9a-f-]{36}\.(root|verity)\.raw|\.efi)|'
                      r'kstore(_\d+\.\d+\.\d+(?:-(?:alpha|beta|rc))?(_[0-9a-f-]{36}\.appli(-verity)?\.raw|\.manifeste(\.sig)?)|\.paires(\.sig)?))$')
MAJ_FICHIERS_MAX = 16                # socle (5), kstore (4), paires (2), et de la marge pour une version de plus
MAJ_TAILLE_MAX = 3 << 30             # par fichier (image système 2 Gio au plus)
MAJ_LIBRE_MIN = 2 << 30              # place gardée sur le disque de données (base, journaux, état de kstore)
_envoi_verrou = threading.Lock()


def _place_libre(d: str) -> int:
    st = os.statvfs(d)
    return st.f_bavail * st.f_frsize


@router.post('/api/socle/maj/envoi')
async def socle_maj_envoi(request: Request, files: list[UploadFile] = File(...), u: User = Depends(need('admin'))):
    """Fichiers de mise à jour envoyés depuis le poste (machine sans accès à GitHub) : image du socle (SHA256SUMS et .gpg,
    socle_<v>…), image de kstore (kstore_<v>.manifeste et .sig, .appli.raw, .appli-verity.raw), liste des paires validées
    (kstore.paires et .sig). À l'application, le socle vérifie les signatures puis compare chaque image à son empreinte
    signée : un fichier altéré est refusé avant toute écriture. Les fichiers restent là pour l'étape suivante, après le
    redémarrage ; un nouvel envoi les remplace. Bornes (revue kastel 0.6.0, N2-5) : 16 fichiers, 3 Gio par fichier,
    2 Gio toujours libres sur le disque de données, un envoi à la fois."""
    if len(files) > MAJ_FICHIERS_MAX:
        raise HTTPException(400, f'{MAJ_FICHIERS_MAX} fichiers au plus')
    noms = [os.path.basename(f.filename or '') for f in files]
    for n in noms:
        if not NOMS_MAJ.match(n):
            raise HTTPException(400, f'fichier inattendu : {n}')
    if len(set(noms)) != len(noms):
        raise HTTPException(400, 'fichier en double')
    if not _envoi_verrou.acquire(blocking=False):
        raise HTTPException(409, 'un envoi de fichiers est déjà en cours')
    try:
        try:
            st = agent.http('socle.maj_statut', timeout=30) or {}
        except HTTPException:
            st = {}
        if st.get('etat') in ('active', 'activating'):
            raise HTTPException(409, 'une mise à jour est en cours')
        shutil.rmtree(MAJ_DIR, ignore_errors=True)
        os.makedirs(MAJ_DIR, mode=0o750)
        try:
            for f, n in zip(files, noms):
                taille = 0
                with open(f'{MAJ_DIR}/{n}', 'xb') as out:
                    while True:
                        b = await f.read(4 << 20)
                        if not b:
                            break
                        taille += len(b)
                        if taille > MAJ_TAILLE_MAX:
                            raise HTTPException(400, f'{n} : plus de {MAJ_TAILLE_MAX >> 30} Gio')
                        if _place_libre(MAJ_DIR) - len(b) < MAJ_LIBRE_MIN:
                            raise HTTPException(507, 'place insuffisante sur le disque de données')
                        out.write(b)
        except BaseException:
            shutil.rmtree(MAJ_DIR, ignore_errors=True)
            raise
    finally:
        _envoi_verrou.release()
    db.audit(_actor(u), _ip(request), 'socle.maj.envoi', ', '.join(sorted(noms)), {})
    return {'source': MAJ_DIR, 'fichiers': sorted(noms)}


@router.post('/api/socle/basculer')
def socle_basculer(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    conf = _pour_root(u, body)
    couche = _couche(body, requise=True)
    r = agent.http('socle.basculer', {'version': str(body.get('version') or ''), 'couche': couche, 'confirmation': conf},
                   _actor(u), timeout=60)
    db.audit(_actor(u), _ip(request), 'socle.basculer', f'{couche} {body.get("version")}', r)
    return r


@router.post('/api/socle/nettoyage')
def socle_nettoyage(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    _confirmer(u, body)
    enregistrer('avant redémarrage « nettoyage »', _actor(u))
    r = agent.http('socle.nettoyage', actor=_actor(u), timeout=1900)
    db.audit(_actor(u), _ip(request), 'socle.nettoyage', '', r)
    return r


def affaiblit(actuels: dict, demande: dict) -> list[str]:
    """Réglages demandés qui coupent une protection (revue kastel 0.6.0, N2-6) : contrôle d'intégrité ou son
    redémarrage automatique désactivé, redémarrage « nettoyage » planifié désactivé. Ces changements demandent la même confirmation que les actions du système (nom + ré-authentification)."""
    out = []
    a, d = actuels or {}, demande if isinstance(demande, dict) else {}

    def coupe(sec, cle):
        av = (a.get(sec) or {}).get(cle)
        nv = (d.get(sec) or {}).get(cle) if isinstance(d.get(sec), dict) else None
        return av is True and nv is False
    for sec, cle in (('integrite', 'actif'), ('integrite', 'redemarrage_auto'), ('nettoyage', 'actif')):
        if coupe(sec, cle):
            out.append(f'{sec}.{cle}')
    return out


@router.put('/api/socle/reglages')
def socle_reglages(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    demande = body.get('reglages') or {}
    if not isinstance(demande, dict):
        raise HTTPException(400, 'réglages : objet attendu')
    try:
        actuels = agent.http('socle.reglages_lire', timeout=60) or {}
    except HTTPException:
        # réglages actuels illisibles : on suppose les protections actives (confirmation demandée au moindre doute)
        actuels = {'integrite': {'actif': True, 'redemarrage_auto': True}, 'nettoyage': {'actif': True}}
    coupes = affaiblit(actuels, demande)
    if coupes:
        _confirmer(u, body)
    r = agent.http('socle.reglages', {'reglages': demande}, _actor(u), timeout=60)
    db.audit(_actor(u), _ip(request), 'socle.reglages', ', '.join(coupes), r)
    return r


# ============================================================================================== accès système, réinitialisation
# Adresses et corps de la page commune (ksocle/web/appliance/immuable.js) : {machine, secret, …} ; session OIDC : secret =
# {compte_local, secret_local} d'un administrateur local.
def _preuve(u: User, c: dict) -> dict:
    s = c.get('secret')
    return _pour_root(u, {'confirm': c.get('machine'), **(s if isinstance(s, dict) else {'totp': s})})


def _geste(request: Request, u: User, op: str, objet: str, delai: int = 60, **args) -> dict:
    if not actif():
        raise HTTPException(404, 'appliance immuable seulement')
    r = agent.http(op, args, _actor(u), timeout=delai)
    db.audit(_actor(u), _ip(request), op, objet, {k: r[k] for k in ('ouvert', 'ssh', 'fin', 'choix') if k in r} if isinstance(r, dict) else '')
    return r


@router.get('/api/v1/immuable')
def immuable(u: User = Depends(need('reader'))):
    return {'actif': actif(), 'hostname': socket.gethostname()}


@router.get('/api/v1/immuable/acces')
def acces_lire(u: User = Depends(need('admin'))):
    """État de l'accès système, relu par le bandeau de toutes les pages."""
    return {'actif': True, **agent.http('socle.acces_lire', timeout=30)} if actif() else {'actif': False}


@router.post('/api/v1/immuable/acces')
def acces_ouvrir(request: Request, c: dict = Body(...), u: User = Depends(need('admin'))):
    duree, ssh = str(c.get('duree') or '')[:20], c.get('ssh') is True
    return _geste(request, u, 'socle.acces_ouvrir', duree + (' ssh' if ssh else ''), duree=duree, ssh=ssh, reseaux=c.get('reseaux') or [],
                  confirmation=_preuve(u, c))


@router.delete('/api/v1/immuable/acces')
def acces_fermer(request: Request, u: User = Depends(need('admin'))):
    return _geste(request, u, 'socle.acces_fermer', '')


@router.post('/api/v1/immuable/acces/root')
def acces_root(request: Request, c: dict = Body(...), u: User = Depends(need('admin'))):
    return _geste(request, u, 'socle.root_mot_de_passe', '', nouveau=str(c.get('nouveau') or '')[:300], confirmation=_preuve(u, c))


@router.post('/api/v1/immuable/acces/cles')
def acces_cles(request: Request, c: dict = Body(...), u: User = Depends(need('admin'))):
    return _geste(request, u, 'socle.cles_ssh', '', cles=c.get('cles') or [], confirmation=_preuve(u, c))


@router.post('/api/v1/immuable/reinitialiser')
def reinitialiser(request: Request, c: dict = Body(...), u: User = Depends(need('admin'))):
    choix = str(c.get('choix') or '')[:20]
    return _geste(request, u, 'socle.reinitialiser', choix, 900, choix=choix, confirmation=_preuve(u, c))


@router.get('/api/socle/disques')
def socle_disques(u: User = Depends(need('admin'))):
    return agent.http('socle.disques', timeout=60)


@router.post('/api/socle/reinstaller')
def socle_reinstaller(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    conf = _pour_root(u, body)
    disk = str(body.get('disk') or '')
    r = agent.http('socle.reinstaller', {'disk': disk, 'confirmation': conf}, _actor(u), timeout=3600)
    db.audit(_actor(u), _ip(request), 'socle.reinstaller', disk, r)
    return r
