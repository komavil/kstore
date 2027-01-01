"""Sauvegarde de l'application (.kbak, 1.7.8) : API /api/v1/appbackup (Administration › Sauvegarde de l'application)
et restauration depuis l'assistant de premier démarrage (/api/v1/setup/appbackup/*).

Le fichier de sauvegarde n'est pas le fichier de configuration : la configuration (kstore-config, page
Configuration) décrit une installation ; la sauvegarde remet l'appliance exactement dans son état (base complète avec
comptes, jetons et journal d'audit, secrets, certificats, clés, réglages, état du moteur, planifications). Format et
périmètre : kstore/appbackup.py ; création, destinations et restauration : kstore/agent/appbackup.py (moteur root).

Fichiers servis à l'interface : /var/lib/kstore/appbackup/{local,avant-restauration}/*.kbak (kstore:kstore 0640).
Fichiers envoyés par le navigateur : /var/lib/kstore/appbackup/incoming/upload-<16 hex>.kbak, contrôlés ensuite par le
moteur. La restauration demande la phrase de passe du fichier et, depuis l'administration, une ré-authentification
(code TOTP frais ou mot de passe) et le nom de la machine.
"""
from __future__ import annotations

import json
import os
import secrets
import socket
import time

from fastapi import APIRouter, Body, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse
from starlette.concurrency import run_in_threadpool

from ksocle.admin.messages import Refus

from .. import administration
from .. import appbackup as kb
from . import agent, auth, db
from .auth import User, need

router = APIRouter()

DOSSIERS = ('local', 'avant-restauration')
MAX_ENVOI = kb.MAX_TAILLE


def racine() -> str:
    return os.path.join(db.VAR, 'appbackup')


def _ip(request: Request) -> str:
    return request.client.host if request.client else '?'


def _actor(u: User) -> str:
    return f'{u.name} ({u.role})'


def _appel(op: str, args: dict | None, qui: str, timeout: int = 300):
    try:
        return agent.call(op, args or {}, qui, timeout=timeout)
    except agent.AgentError as e:
        code = {'plan': 400, 'cmd': 502, 'unavailable': 503}.get(e.kind, 500)
        raise HTTPException(code, str(e))


def _sans_secret(body: dict) -> dict:
    """Détail d'audit : jamais de phrase de passe ni de mot de passe."""
    out = {}
    for k, v in (body or {}).items():
        if k in ('passphrase', 'password', 'passwords', 'totp'):
            out[k] = '***' if v else v
        elif isinstance(v, dict):
            out[k] = _sans_secret(v)
        else:
            out[k] = v
    return out


def _dest_args(body: dict) -> dict:
    a = {}
    if isinstance(body.get('destination'), dict):
        a['destination'] = body['destination']
    elif body.get('id'):
        a['id'] = str(body['id'])[:31]
    else:
        raise HTTPException(400, 'destination : « id » (destination enregistrée) ou « destination » (objet) attendu')
    if body.get('password') is not None:
        a['password'] = str(body['password'])
    return a


# Fichiers reçus (envoi ou lecture sur une destination) → session qui les a déposés : la reprise des accès
# (kstore/api/acces.py) n'efface que les fichiers de la même session (revue 1.9.3, S3-6). En mémoire.
# Reste de la revue 1.9.3 (S1-9) : la trace était bornée à 200 entrées en retirant la plus ancienne, si bien que 200
# envois de plus effaçaient la trace du dépôt d'un autre administrateur (son fichier pouvait alors être réclamé puis
# effacé par une autre session). Maintenant : seule la trace d'un fichier DISPARU est retirée ; un fichier reçu
# depuis plus de DEPOT_DUREE est effacé (avec sa trace) ; au-delà de DEPOTS_MAX fichiers en attente, tout nouveau
# dépôt est refusé (HTTP 429) au lieu d'effacer une trace.
ENVOYES: dict[str, str] = {}
DEPOTS_MAX = 200
DEPOT_DUREE = 24 * 3600


def _chemin_recu(fichier: str) -> str | None:
    """Chemin d'un fichier reçu « incoming/<nom> » (None si le nom sort de incoming/)."""
    nom = fichier[len('incoming/'):] if fichier.startswith('incoming/') else ''
    if not nom or '/' in nom or nom in ('.', '..'):
        return None
    return os.path.join(racine(), 'incoming', nom)


def purger_depots(maintenant: float | None = None) -> int:
    """Efface les fichiers reçus depuis plus de DEPOT_DUREE (jamais repris : fenêtre fermée, session perdue) et
    retire la trace des fichiers disparus. Rend le nombre de fichiers en attente."""
    maintenant = time.time() if maintenant is None else maintenant
    dossier = os.path.join(racine(), 'incoming')
    restants = 0
    try:
        noms = os.listdir(dossier)
    except OSError:
        noms = []
    for nom in noms:
        chemin = os.path.join(dossier, nom)
        try:
            st = os.lstat(chemin)
            # date de réception = ctime (posé au dépôt) ; mtime peut être celle de la sauvegarde d'origine
            if maintenant - st.st_ctime > DEPOT_DUREE:
                os.unlink(chemin)
            else:
                restants += 1
        except OSError:
            pass
    for f in list(ENVOYES):
        chemin = _chemin_recu(f)
        if not chemin or not os.path.lexists(chemin):
            ENVOYES.pop(f, None)
    return restants


def place_pour_un_depot():
    """Avant tout dépôt (envoi ou lecture sur une destination) : purge, puis refus si trop de fichiers attendent."""
    if purger_depots() >= DEPOTS_MAX:
        raise HTTPException(429, f'trop de fichiers de sauvegarde en attente ({DEPOTS_MAX}) : ils sont effacés '
                                 'd\'eux-mêmes 24 h après leur dépôt')


def noter_envoi(fichier: str, u: User):
    from .acces import session_id
    if fichier:
        ENVOYES[fichier] = session_id(u)


def recevoir(fichier: UploadFile) -> dict:
    """Écrit le fichier envoyé dans incoming/ (taille bornée, en-tête .kbak lisible) ; rend son nom et son en-tête."""
    dossier = os.path.join(racine(), 'incoming')
    os.makedirs(dossier, mode=0o750, exist_ok=True)
    nom = f'upload-{secrets.token_hex(8)}.kbak'
    chemin = os.path.join(dossier, nom)
    total = 0
    try:
        with open(chemin + '.part', 'wb') as f:
            os.fchmod(f.fileno(), 0o640)
            while True:
                b = fichier.file.read(1 << 20)
                if not b:
                    break
                total += len(b)
                if total > MAX_ENVOI:
                    raise HTTPException(413, 'fichier de sauvegarde trop gros (1 Gio au plus)')
                f.write(b)
        try:
            h = kb.entete_fichier(chemin + '.part')
        except (kb.Erreur, OSError) as e:
            raise HTTPException(400, str(e))
        if h.get('app') != kb.APP:
            raise HTTPException(400, f'sauvegarde d\'une autre application ({h.get("app")}) : kstore attendu')
        os.replace(chemin + '.part', chemin)
    finally:
        if os.path.exists(chemin + '.part'):
            os.unlink(chemin + '.part')
    _menage_recus(dossier)
    return {'file': 'incoming/' + nom, 'size': total, 'header': h}


def _menage_recus(dossier: str, garder: int = 5, age: int = 86400):
    """Fichiers reçus : 5 au plus, et aucun de plus d'un jour (ils contiennent l'état chiffré d'une machine)."""
    try:
        noms = sorted((os.path.join(dossier, n) for n in os.listdir(dossier) if n.endswith('.kbak')),
                      key=os.path.getmtime, reverse=True)
    except OSError:
        return
    for i, p in enumerate(noms):
        if i >= garder or time.time() - os.path.getmtime(p) > age:
            try:
                os.unlink(p)
            except OSError:
                pass


# ============================================================================================== administration
@router.get('/api/v1/appbackup')
def etat(u: User = Depends(need('admin'))):
    """Réglages (sans secret), phrase de passe choisie ou non, destinations, prochaine exécution, historique, copies
    locales, sauvegardes faites avant restauration, compte rendu de la dernière restauration."""
    return _appel('appbackup.status', {}, _actor(u), 60)


@router.get('/api/v1/appbackup/summary')
def resume(u: User = Depends(need('reader'))):
    return _appel('appbackup.summary', {}, _actor(u), 30)


@router.put('/api/v1/appbackup/settings')
def reglages(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """{config: {enabled, time, days, retention, local_keep, destinations[]}, passphrase?, passwords?: {id: mdp}}.
    Phrase de passe et mots de passe : écrits chiffrés par le moteur, jamais renvoyés. Champ absent : inchangé.
    Changer la phrase, un mot de passe ou une destination donne la sauvegarde complète à qui le fait ; couper la planification ou
    garder moins de fichiers la fait perdre : ré-authentification ({totp}), jamais un jeton d'API."""
    c = body.get('config') or {}
    if not isinstance(c, dict):
        raise HTTPException(400, 'réglages : objet attendu')
    avant = _appel('appbackup.status', {}, _actor(u), 60).get('config') or {}
    c = {**avant, **c}
    if body.get('passphrase') or body.get('passwords') or _sauvegarde_en_moins(avant, c):
        auth.require_reauth(u, body.get('totp'), jetons=False)
    return poser_reglages({**body, 'config': c}, _actor(u), _ip(request))


def _sauvegarde_en_moins(avant: dict, apres: dict) -> bool:
    """Destination changée, planification coupée ou moins de fichiers gardés, d'après les réglages que le moteur écrira."""
    from ..agent.appbackup import valider
    from ..agent.plan import PlanError
    try:
        a, b = valider(avant), valider(apres)
    except (PlanError, ValueError, TypeError, AttributeError):
        return True                          # le moteur refusera, ou décidera d'un cas que cette règle n'a pas lu
    return a['destinations'] != b['destinations'] or (a['enabled'] and not b['enabled']) or \
        any(b[k] < a[k] for k in ('retention', 'local_keep'))


def poser_reglages(body: dict, qui: str, adresse: str) -> dict:
    args = {'config': body.get('config') or {}}
    if body.get('passphrase'):
        args['passphrase'] = str(body['passphrase'])
    if isinstance(body.get('passwords'), dict):
        args['passwords'] = {str(k): (None if v is None else str(v)) for k, v in body['passwords'].items()}
    r = _appel('appbackup.config', args, qui, 120)
    db.audit(qui, adresse, 'appbackup.settings', '', _sans_secret({k: v for k, v in body.items() if k not in ('session', 'totp')}))
    return r


@router.post('/api/v1/appbackup/sftp-key')
def cle_sftp(request: Request, u: User = Depends(need('admin'))):
    r = _appel('appbackup.sftp_key', {}, _actor(u), 60)
    db.audit(_actor(u), _ip(request), 'appbackup.sftp_key', '')
    return r


@router.post('/api/v1/appbackup/run')
def lancer(request: Request, u: User = Depends(need('admin'))):
    """Sauvegarde immédiate : fichier local puis copie vers chaque destination active (tâche suivie)."""
    a = _actor(u)

    def fn(log):
        return agent.call('appbackup.run', {'manual': True}, a, on_log=log, timeout=7200)
    jid = agent.job('appbackup.run', a, fn, lambda j: db.audit(
        a, _ip(request), 'appbackup.run', (j['result'] or {}).get('file') or '', j['result'],
        result='ok' if j['state'] == 'done' and (j['result'] or {}).get('ok') else 'failed'))
    return {'job': jid}


@router.post('/api/v1/appbackup/anciennes')
def anciennes(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    """Recherche, sur les destinations enregistrées et ici, des sauvegardes d'avant qui contiennent la clé du cluster
    (tâche suivie). Rien n'est modifié. Phrase de passe facultative : celle enregistrée est essayée d'office."""
    a = _actor(u)
    args = {'passphrase': str(body['passphrase'])[:256]} if body.get('passphrase') else {}
    return {'job': agent.job('appbackup.anciennes', a, lambda log: agent.call('appbackup.anciennes', args, a, on_log=log,
                                                                              timeout=7200),
                             lambda j: db.audit(a, _ip(request), 'appbackup.anciennes', '',
                                                {'fichiers': len((j['result'] or {}).get('fichiers') or [])},
                                                result='ok' if j['state'] == 'done' else 'failed'))}


@router.post('/api/v1/appbackup/anciennes/supprimer')
def anciennes_supprimer(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Supprime les fichiers désignés de la dernière recherche : nom de la machine + ré-authentification."""
    if str(body.get('confirm') or '') != socket.gethostname():
        db.audit(_actor(u), _ip(request), 'appbackup.anciennes.supprimer', '', {'refus': 'confirmation'}, result='refused')
        raise HTTPException(400, 'confirmation : saisir le nom de la machine')
    auth.require_reauth(u, body.get('totp'), jetons=False)
    args = {'fichiers': body.get('fichiers'), 'sans_remplacement': body.get('sans_remplacement') is True}
    try:
        r = _appel('appbackup.anciennes_supprimer', args, _actor(u), 1800)
    except HTTPException as e:
        db.audit(_actor(u), _ip(request), 'appbackup.anciennes.supprimer', '', {'refus': str(e.detail)[:300]},
                 result='refused')
        raise
    db.audit(_actor(u), _ip(request), 'appbackup.anciennes.supprimer', '',
             dict(r, sans_remplacement=args['sans_remplacement']), result='failed' if r['erreurs'] else 'ok')
    return r


@router.get('/api/v1/appbackup/files/{dossier}/{nom}')
def telecharger(dossier: str, nom: str, request: Request, u: User = Depends(need('admin'))):
    if dossier not in DOSSIERS or not kb.nom_valide(nom):
        raise HTTPException(404, 'fichier de sauvegarde inconnu')
    p = os.path.join(racine(), dossier, nom)
    if not os.path.isfile(p):
        raise HTTPException(404, 'fichier de sauvegarde introuvable')
    db.audit(_actor(u), _ip(request), 'appbackup.download', nom, {'dossier': dossier})
    return FileResponse(p, media_type='application/octet-stream', filename=nom)


@router.post('/api/v1/appbackup/destinations/test')
def dest_tester(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Écrit, relit et supprime un fichier d'essai sur la destination (enregistrée ou décrite), puis la liste."""
    a = _actor(u)
    try:
        r = agent.call('appbackup.test', _dest_args(body), a, timeout=300)
    except agent.AgentError as e:
        db.audit(a, _ip(request), 'appbackup.test', str(body.get('id') or (body.get('destination') or {}).get('host')),
                 {'erreur': str(e)}, result='failed')
        raise HTTPException(502 if e.kind == 'cmd' else 400, str(e))
    db.audit(a, _ip(request), 'appbackup.test', str(body.get('id') or (body.get('destination') or {}).get('host')), r)
    return r


@router.post('/api/v1/appbackup/destinations/list')
def dest_lister(body: dict = Body(...), u: User = Depends(need('admin'))):
    return _appel('appbackup.list', _dest_args(body), _actor(u), 300)


@router.post('/api/v1/appbackup/destinations/fetch')
def dest_rapatrier(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    a = dict(_dest_args(body), name=str(body.get('name') or ''))
    place_pour_un_depot()
    r = _appel('appbackup.fetch', a, _actor(u), 1800)
    noter_envoi(str(r.get('file') or ''), u)
    db.audit(_actor(u), _ip(request), 'appbackup.fetch', a['name'])
    return r


@router.post('/api/v1/appbackup/upload')
async def envoyer(request: Request, file: UploadFile = File(...), u: User = Depends(need('admin'))):
    place_pour_un_depot()
    r = await run_in_threadpool(recevoir, file)
    noter_envoi(r['file'], u)
    db.audit(_actor(u), _ip(request), 'appbackup.upload', file.filename or '', {'taille': r['size']})
    return r


@router.post('/api/v1/appbackup/inspect')
def inspecter(body: dict = Body(...), u: User = Depends(need('admin'))):
    """Contrôle complet (phrase de passe, appli, version, empreintes) et aperçu du contenu, sans rien modifier."""
    return _appel('appbackup.inspect', {'file': str(body.get('file') or ''),
                                        'passphrase': str(body.get('passphrase') or '')}, _actor(u), 300)


@router.post('/api/v1/appbackup/restore')
def restaurer(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Restauration : nom de la machine + mot de passe d'un administrateur, sauvegarde automatique de l'état courant, puis écriture
    par une unité hors de l'interface (l'interface redémarre ; compte rendu dans GET /api/v1/appbackup)."""
    if str(body.get('confirm') or '') != socket.gethostname():
        raise HTTPException(400, 'confirmation : saisir le nom de la machine')
    # réécrit comptes et clés (revue 1.9.1, X3-B1) : revérifié par le moteur root avant qu'il lise le fichier
    conf = auth.confirmation_root(u, body, socket.gethostname())[1]
    a = _actor(u)
    args = {'file': str(body.get('file') or ''), 'passphrase': str(body.get('passphrase') or ''),
            'network': bool(body.get('network')), 'confirmation': conf}
    try:
        r = agent.call('appbackup.restore', args, a, timeout=1800)
    except agent.AgentError as e:
        db.audit(a, _ip(request), 'appbackup.restore', args['file'], {'erreur': str(e)}, result='failed')
        raise HTTPException(400 if e.kind == 'plan' else 500, str(e))
    # écrit dans la base actuelle (journal syslog compris) ; la base restaurée reçoit sa propre entrée au redémarrage
    db.audit(a, _ip(request), 'appbackup.restore.start', args['file'], dict(r, network=args['network']))
    return r


# ============================================================================================== premier démarrage
def _setup_ok(session: str, avant: bool = True):
    """Restauration depuis l'assistant : seulement tant qu'aucun compte administrateur n'existe, avec la session ouverte par
    le code de premier accès (gardée ouverte pendant le transfert d'un gros fichier). `avant` faux : étape « sauvegarde », le
    compte vient d'être créé dans cette session."""
    a = administration.courant.acces
    if avant and not a.besoin_enrolement():
        raise Refus(409, 'enrol.deja_fait')
    s = a._session_setup(str(session or ''))
    s['exp'] = max(s['exp'], time.time() + 900)


QUI_SETUP = 'assistant de premier démarrage'


@router.post('/api/v1/setup/appbackup/upload')
async def setup_envoyer(request: Request, session: str = Form(...), file: UploadFile = File(...)):
    _setup_ok(session)
    place_pour_un_depot()
    r = await run_in_threadpool(recevoir, file)
    db.audit(QUI_SETUP, _ip(request), 'appbackup.upload', file.filename or '', {'taille': r['size']})
    return r


@router.post('/api/v1/setup/appbackup/test')
def setup_tester(body: dict = Body(...)):
    _setup_ok(body.get('session'), avant=False)
    return _appel('appbackup.test', _dest_args(body), QUI_SETUP, 300)


@router.post('/api/v1/setup/appbackup/sftp-key')
def setup_cle_sftp(request: Request, body: dict = Body(...)):
    _setup_ok(body.get('session'), avant=False)
    r = _appel('appbackup.sftp_key', {}, QUI_SETUP, 60)
    db.audit(QUI_SETUP, _ip(request), 'appbackup.sftp_key', '')
    return r


@router.post('/api/v1/setup/appbackup/list')
def setup_lister(body: dict = Body(...)):
    _setup_ok(body.get('session'))
    return _appel('appbackup.list', _dest_args(body), QUI_SETUP, 300)


@router.post('/api/v1/setup/appbackup/fetch')
def setup_rapatrier(request: Request, body: dict = Body(...)):
    _setup_ok(body.get('session'))
    a = dict(_dest_args(body), name=str(body.get('name') or ''))
    place_pour_un_depot()
    r = _appel('appbackup.fetch', a, QUI_SETUP, 1800)
    db.audit(QUI_SETUP, _ip(request), 'appbackup.fetch', a['name'])
    return r


@router.post('/api/v1/setup/appbackup/inspect')
def setup_inspecter(body: dict = Body(...)):
    _setup_ok(body.get('session'))
    return _appel('appbackup.inspect', {'file': str(body.get('file') or ''),
                                        'passphrase': str(body.get('passphrase') or '')}, QUI_SETUP, 300)


@router.post('/api/v1/setup/appbackup/restore')
def setup_restaurer(request: Request, body: dict = Body(...)):
    _setup_ok(body.get('session'))
    args = {'file': str(body.get('file') or ''), 'passphrase': str(body.get('passphrase') or ''),
            'network': bool(body.get('network'))}
    r = _appel('appbackup.restore', args, QUI_SETUP, 1800)
    db.audit(QUI_SETUP, _ip(request), 'appbackup.restore.start', args['file'], dict(r, network=args['network']))
    return r


@router.get('/api/v1/setup/appbackup/report')
def setup_rapport():
    """Fin de la dernière restauration, lue sans session par l'interface qui redémarre (les sessions d'avant ne valent
    plus) : résultat, date, machine d'origine et nombre d'erreurs ; le détail est dans GET /api/v1/appbackup (admin)."""
    r = lire_rapport()
    if not r:
        return {'found': False}
    return {'found': True, 'ok': bool(r.get('ok')), 'ts': r.get('ts'), 'errors': len(r.get('errors') or []),
            'host': (r.get('header') or {}).get('host'), 'version': (r.get('header') or {}).get('version')}


# ============================================================================================== audit après restauration
def _rapport_chemin() -> str:
    return os.path.join(racine(), 'restauration.json')


def lire_rapport() -> dict | None:
    try:
        with open(_rapport_chemin()) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def audit_apres_restauration():
    """Au démarrage de l'API : la base vient peut-être d'être restaurée (son journal d'audit est celui de la machine
    sauvegardée) ; l'entrée « appbackup.restore » y est ajoutée une fois, à la suite de la chaîne restaurée."""
    r = lire_rapport()
    if not r or not r.get('audit_pending'):
        return
    o = r.get('opts') or {}
    h = r.get('header') or {}
    db.audit(str(o.get('actor') or '?'), '-', 'appbackup.restore', str(o.get('source') or ''),
             {'sauvegarde': {k: h.get(k) for k in ('app', 'version', 'created', 'host')},
              'avant_restauration': o.get('before'), 'reseau': o.get('network'), 'ecrits': r.get('written'),
              'retires': r.get('removed'), 'erreurs': r.get('errors') or [],
              # ce que la restauration a fait de la configuration du cluster (format, repris ou non, raison)
              'cluster': r.get('cluster'),
              # journal d'audit d'avant (remplacé avec la base) : copie gardée par root, référence ici (N3-7)
              'journal_avant': r.get('audit_before')},
             result='ok' if r.get('ok') else 'failed')
    r['audit_pending'] = False
    tmp = _rapport_chemin() + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(r, f, ensure_ascii=False, indent=1)
    os.replace(tmp, _rapport_chemin())

