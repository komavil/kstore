"""kstore-api : API REST + SPA (FastAPI), utilisateur « kstore » sans privilège système. HTTPS (uvicorn).

Tout changement passe par le moteur root (socket Unix). Les changements de configuration suivent le cycle
état désiré → plan → apply (journalisé, révisionné, retour arrière automatique en cas d'échec).

Comptes, sessions, OIDC, Active Directory, jetons, audit, alertes, journaux, page Sécurité et premier démarrage : socle
commun (kstore/administration.py). Les chemins et formats d'avant, lus par les clients à jeton et par le plugin vCenter,
sont servis ici (« compatibilité »).
"""
from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import os
import re
import secrets
import socket
import threading
import time


from fastapi import APIRouter, Body, Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from starlette.background import BackgroundTask
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from pydantic import ValidationError

from ksocle import apropos as _apropos      # bibliothèque commune figée (kstore/_vendor)
from ksocle.admin import voies
from ksocle.admin.acces import DUREE_MAX
from ksocle.admin.messages import Refus as RefusSocle
from ksocle.cache import installer_cache

from .. import __version__, administration
from .. import majcluster as mc
from .. import debits, travaux, voie
from ..schema import DesiredState
from . import acces, agent, alertes, appbackup, auth, backup, dashboard, db, ksocle_web, majcluster, pont, socle, updates, vsphere
from .auth import User, need

STATIC = os.path.join(os.path.dirname(__file__), 'static')
router = APIRouter()

OPERATOR_SECTIONS = {'nfs_exports', 'smb_shares', 'quotas', 'user_quotas', 'snapshot_policies'}


# Alias /api/v1/… des routes d'administration (convention commune des applis locales, socle-administration-applis
# § 3.4, 1.7.5) : réécriture du chemin avant le routage ; les routes historiques restent servies. Préfixes, du plus
# long au plus court.
ALIAS_V1 = (
    ('/api/v1/system/tls', '/api/tls'), ('/api/v1/system/host', '/api/host'), ('/api/v1/system/power', '/api/reboot'),
    ('/api/v1/system', '/api/host'),
    ('/api/v1/updates/upload', '/api/updates/kstore/upload'), ('/api/v1/updates', '/api/updates'),
    ('/api/v1/config/schema', '/api/config/file/schema'), ('/api/v1/config/preview', '/api/config/file/preview'),
    ('/api/v1/config/apply', '/api/config/file/apply'), ('/api/v1/config/revisions', '/api/revisions'),
    ('/api/v1/config/export', '/api/config/export'),
    ('/api/v1/ha/maj-cluster', '/api/ha/maj-cluster'),
)
# chemins repris par le socle commun, avec un autre format : les scripts (jeton d'API) gardent celui d'avant
ALIAS_JETON = (
    ('/api/v1/logs/syslog', '/api/syslog'), ('/api/v1/logs/bundle', '/api/support/bundle'),
    ('/api/v1/access', '/api/access'), ('/api/v1/alerts', '/api/alerts'), ('/api/v1/audit', '/api/audit'),
)
# écritures sans l'en-tête du socle : ouverture d'une session par le plugin vCenter, appairage demandé par une autre machine
# (aucune des deux ne s'appuie sur un cookie) ; les autres écritures du plugin portent son jeton anti-CSRF
SANS_ENTETE = ('/api/login/local', '/api/repl/appairer')


def chemin_v1(path: str, jeton: bool = False) -> str:
    if path in ('/api/v1/access/oidc', '/api/v1/access/ad'):     # réglages réservés à une personne : le socle refuse le jeton
        return path
    for v1, ancien in (ALIAS_JETON + ALIAS_V1) if jeton else ALIAS_V1:
        if path == v1 or path.startswith(v1 + '/'):
            return ancien + path[len(v1):]
    return path


class Compatibilite:
    """Clients d'avant l'administration commune, avant le contrôle des droits : chemins /api/v1/… d'origine, jeton
    anti-CSRF `X-CSRF-Token` du plugin vCenter (lié à la session, jeton_csrf) accepté comme l'en-tête du socle."""

    def __init__(self, app_):
        self.app = app_

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        r = Request(scope)
        jeton = r.headers.get('authorization', '')[:7].lower() == 'bearer '
        chemin = scope['path']
        neuf = chemin_v1(chemin, jeton) if chemin.startswith('/api/v1/') else chemin
        if neuf != chemin:
            scope = dict(scope, path=neuf, raw_path=neuf.encode())
        if scope['method'] not in ('GET', 'HEAD', 'OPTIONS') and 'x-requested-with' not in r.headers and (
                neuf in SANS_ENTETE or self._csrf(r)):
            scope = dict(scope, headers=[*scope['headers'], (b'x-requested-with', b'kstore')])
        await self.app(scope, receive, send)

    @staticmethod
    def _csrf(r: Request) -> bool:
        recu = r.headers.get('x-csrf-token')
        cle = administration.courant.acces.session_cle(r.cookies) if recu else None
        return bool(cle) and hmac.compare_digest(auth.jeton_csrf(cle).encode(), recu.encode('latin-1', 'replace'))


async def _refus(request: Request, exc: auth.Refus):
    # messages communs des appliances : texte français + clé de traduction (socle-appliances-acces-admin § 4)
    return JSONResponse({'detail': exc.detail, 'key': exc.key}, status_code=exc.status_code)


async def _agent_err(request: Request, exc: agent.AgentError):
    return JSONResponse({'detail': str(exc)}, status_code=503 if exc.kind in ('unavailable', 'pause') else 500)


def ip(request: Request) -> str:
    return request.client.host if request.client else '?'


def actor(u: User) -> str:
    return f'{u.name} ({u.role})'


CSP = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; {fa}; base-uri 'none'"


async def auteur(request: Request, call_next):
    """Auteur des changements faits par les pages du socle (révision, journal du moteur)."""
    i = getattr(request.state, 'identite', None)
    socle.SESSION.set(i.methode if i is not None else '')
    pont.ACTEUR.set(actor(auth.utilisateur(i, request)) if i is not None else 'administration')
    return await call_next(request)


# gestes qui ne sont pas un travail : session, mise en service elle-même, arrêt et redémarrage (contrôlés par le moteur)
SANS_ANNONCE = re.compile(r'/api/(v1/(auth|immuable)|login|logout|acces/deconnexion|socle/(nettoyage|basculer)|reboot)(/.*)?')

# travaux qui changent les données : refusés aussi tant que la version démarrée n'est pas confirmée. Ni réplication, ni haute disponibilité
DONNEES = re.compile(r'/api/(apply|config/import|config/file/apply|disks/wipe|snapshots(/.+)?|storage/(expand|replace|jobs/.+)|agregat/redimensionner|'
                     r'updates/(apply|kstore.*)|v1/appbackup/(run|restore|anciennes.*)|v1/vsphere/datastores(/.+)?)')


class Annonces:
    """Requête qui modifie la machine : annoncée avant le premier octet lu, retirée une fois la réponse rendue ; refusée (503) pendant la
    mise en service d'une mise à jour (kstore/travaux.py). Appliance seulement."""

    def __init__(self, suite):
        self.suite = suite

    async def __call__(self, scope, receive, send):
        qui = (scope.get('state') or {}).get('identite') if scope['type'] == 'http' else None
        if qui is None or scope['method'] in ('GET', 'HEAD', 'OPTIONS') or not socle.actif() or SANS_ANNONCE.fullmatch(scope['path']) or \
                not (qui.au_moins('operator') or isinstance(qui, administration.IdentiteVsphere)):     # la route refusera elle-même
            return await self.suite(scope, receive, send)
        if DONNEES.fullmatch(scope['path']) and travaux.en_essai():
            return await JSONResponse({'detail': voie.ESSAI}, status_code=503, headers={'Retry-After': '60'})(scope, receive, send)
        annonce = travaux.en_cours('envoi' if 'multipart/' in dict(scope['headers']).get(b'content-type', b'').decode('latin-1') else 'requete')
        try:
            annonce.__enter__()
        except travaux.EnPause:
            return await JSONResponse({'detail': voie.REFUS}, status_code=503, headers={'Retry-After': '60'})(scope, receive, send)
        try:
            await self.suite(scope, receive, send)
        finally:
            annonce.__exit__(None, None, None)


async def headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['Referrer-Policy'] = 'same-origin'
    resp.headers['Strict-Transport-Security'] = 'max-age=31536000'
    # intégration vCenter (réglage admin, désactivé par défaut) : seules les pages de l'interface (« / » et
    # /static/) peuvent s'afficher dans un cadre des vCenter enregistrés ; l'API et le reste gardent DENY / 'none'
    origines = vsphere.origines_integration() if vsphere.page_integrable(request.url.path) else []
    if origines:
        resp.headers['Content-Security-Policy'] = CSP.format(fa=vsphere.frame_ancestors(origines))
        if 'X-Frame-Options' in resp.headers:       # posé par le socle ; il empêcherait l'affichage dans vCenter
            del resp.headers['X-Frame-Options']
    else:
        resp.headers['X-Frame-Options'] = 'DENY'
        csp = CSP.format(fa="frame-ancestors 'none'")
        if request.url.path == '/auth/callback':     # page de fin du socle : sa mise en forme est dans la page, sans script
            csp = csp.replace("style-src 'self'", "style-src 'unsafe-inline'")
        resp.headers['Content-Security-Policy'] = csp
    if request.url.path.startswith('/api/'):
        resp.headers['Cache-Control'] = 'no-store'
    return resp


@contextlib.asynccontextmanager
async def _vie(api: FastAPI):
    a = administration.courant
    await run_in_threadpool(_demarrage)
    taches = [asyncio.create_task(x()) for x in (a.alertes.boucle, a.securite.boucle, a.coupure.boucle)]
    try:
        yield
    finally:
        for t in taches:
            t.cancel()
        await asyncio.gather(*taches, return_exceptions=True)


def _demarrage():
    a = administration.courant
    if socle.actif():
        travaux.demarrer(db.VAR)
    a.acces.initialiser()
    a.journaux.demarrer()
    try:
        n = agent.purger_secrets_des_taches()
        if n:
            print(f'jeton d\'appairage retiré de {n} tâche(s) enregistrée(s)', flush=True)
    except Exception as e:
        print(f'tâches enregistrées non purgées : {e}', flush=True)
    try:
        appbackup.audit_apres_restauration()
    except Exception as e:                      # le démarrage de l'interface ne dépend pas du compte rendu
        print(f'audit de la restauration non écrit : {e}', flush=True)
    try:
        _cle_reprendre_suivi()
        appbackup.purger_depots()               # sauvegardes déposées puis oubliées : elles peuvent contenir une clé
    except Exception as e:
        print(f'suivi du renouvellement de la clé non repris : {e}', flush=True)
    updates.scheduler()


# ============================================================================================== pages
def _empreinte_static() -> str:
    m = 0
    for racine, _d, fichiers in os.walk(STATIC):
        for f in fichiers:
            try:
                m = max(m, os.stat(os.path.join(racine, f)).st_mtime_ns)
            except OSError:
                pass
    return format(m // 1_000_000_000, 'x')


@router.api_route('/', methods=['GET', 'HEAD'], include_in_schema=False)   # HEAD : curl -I
def index():
    # « {{v}} » → version : les fichiers statiques changent d'URL à chaque version (pas de vieux JS en cache après MAJ)
    # + empreinte des dates des fichiers statiques : un fichier modifié sans changer de version (correctif copié en direct)
    # change aussi d'URL, le navigateur ne garde pas l'ancien en cache (2026-12-20 : schéma HA resté sur l'ancien
    # ha.js du cache, « 01a actif » alors que 01b l'était)
    with open(os.path.join(STATIC, 'index.html'), encoding='utf-8') as f:
        html = f.read().replace('{{v}}', __version__ + '-' + _empreinte_static())
    return Response(html, media_type='text/html; charset=utf-8', headers={'Cache-Control': 'no-store'})


@router.get('/api/health')
def health():
    try:
        agent.call('ping', timeout=5)
        a = 'ok'
    except agent.AgentError:
        a = 'injoignable'
    return {'version': __version__, 'agent': a}


# ============================================================================================== premier démarrage
# Assistant du socle commun ; étapes propres à kstore : machine, sauvegarde de l'application (kstore/api/appbackup.py).
def _qui_installe(body: dict) -> str:
    """Administrateur qui vient d'être créé par l'assistant (session d'enrôlement, 15 min)."""
    return administration.courant.acces.setup_identite(str(body.get('session') or '')).utilisateur + ' (admin)'


@router.get('/api/v1/setup/machine')
def setup_machine_lire(request: Request):
    _qui_installe({'session': request.headers.get('x-setup-session')})
    return {k: v for k, v in agent.http('host.info').items() if k in ('hostname', 'timezone', 'ntp', 'ntp_servers', 'timezones')}


@router.put('/api/v1/setup/machine')
def setup_machine(request: Request, body: dict = Body(...)):
    return _poser_machine(body, _qui_installe(body), ip(request))


@router.put('/api/v1/setup/backup')
def setup_sauvegarde(request: Request, body: dict = Body(...)):
    return appbackup.poser_reglages(body, _qui_installe(body), ip(request))


# ============================================================================================== connexion (compatibilité)
@router.post('/api/login/local')
def login_local(request: Request, body: dict = Body(...)):
    """Identifiant, mot de passe et code dans la même requête (plugin vCenter, scripts) ; l'interface passe par
    /api/v1/auth/login."""
    a = administration.courant.acces
    i = a.connexion(str(body.get('username', '')), str(body.get('password', '')), str(body.get('totp', '')), ip(request))
    if isinstance(i, dict):                  # code attendu, ou double authentification à enregistrer dans l'interface
        raise auth.Refus(401, 'auth.totp_requis')
    rep = JSONResponse({'ok': True})
    rep.set_cookie(a.appli.cookie, a.cookie_session(i), httponly=True, secure=request.url.scheme == 'https', samesite='strict',
                   max_age=DUREE_MAX, path='/')
    return rep


@router.post('/api/logout')
def logout(request: Request, u: User = Depends(auth.current)):
    administration.courant.acces.fermer_session(request.cookies)
    db.audit(actor(u), ip(request), 'auth.logout', u.name)
    rep = JSONResponse({'redirect': '/'})
    rep.delete_cookie(administration.courant.appli.cookie, path='/')
    return rep


@router.get('/api/me')
def me(u: User = Depends(auth.current)):
    from .. import qnap
    # menu « Matériel » : seulement sur un QNAP reconnu (DMI, lisible sans privilège)
    # totp : ce que demande une ré-authentification (faux : le mot de passe du compte, au lieu d'un code)
    d = administration.courant.acces.moi(u.ident)
    return {**u.as_dict(), 'materiel': qnap.dmi_qnap(), 'socle': socle.actif(), 'lang': None,
            'totp': bool(d.get('totp')) if u.source == 'local' else u.source != 'ad',
            'method': u.source, 'method_label': auth.METHODES.get(u.source, u.source)}


@router.get('/api/v1/me')
def me_v1(u: User = Depends(auth.current)):
    """Champs du socle (interface) et champs d'avant (kastel, scripts)."""
    a = administration.courant.acces
    d = a.moi(u.ident)
    r = {**me(u), **d, 'role_libelle': auth.LIBELLES.get(u.role)}
    if u.source == 'local':
        c = a.stock.lire('SELECT cree, derniere FROM socle_comptes WHERE utilisateur=?', (u.name,))
        r.update(created=int(c[0]['cree']) if c else None, last_login=int(c[0]['derniere']) if c and c[0]['derniere'] else None)
    return r


@router.get('/api/v1/about')
def about_v1(u: User | None = Depends(auth.optional)):
    """Champs du socle (page À propos) et champs d'avant."""
    a, d = administration.courant, about(u)
    depot = d['repository']
    return {**a.maj.a_propos(), 'maj': a.maj.resume(), 'aide': a.aide, **d, 'nom': 'kstore', 'url_depot': depot,
            'depot': depot.removeprefix('https://github.com/'), 'url_releases': depot + ('/releases' if 'github.com' in depot else
                                                                                        '/-/releases'),
            'url_licence': d['license_url']}


@router.get('/api/about')
def about(u: User | None = Depends(auth.optional)):
    """À propos (page #/about, accessible sans session, 1.7.5) : version, auteurs, licence, dépôt et archive source
    (AGPL § 13). Avec une session : aussi la source des mises à jour configurée et la dernière vérification (sans
    session, le dépôt public seulement : l'adresse d'une source interne n'est pas divulguée)."""
    c = updates.cfg()
    github = 'https://github.com/' + (c.get('github_repo') or updates.GITHUB_REPO)
    gitlab = (c.get('gitlab_url') or '').rstrip('/') + '/' + (c.get('project') or '')
    # données communes de ksocle (auteurs, licence, slogan FR / EN, version de ksocle) + champs historiques de kstore
    commun = _apropos.donnees('kstore', __version__, depot='https://github.com/' + updates.GITHUB_REPO,
                              archive_source='https://github.com/komavil/kstore/archive/refs/tags/'
                                             f'v{__version__}.tar.gz')
    base = {**commun, 'name': 'kstore', 'authors': ' et '.join(_apropos.AUTEURS),
            'base': 'Debian 13 « trixie »', 'license': _apropos.LICENCE, 'session': bool(u),
            'source_archive': commun['source']}
    if not u:
        return {**base, 'repository': 'https://github.com/' + updates.GITHUB_REPO,
                'license_url': 'https://github.com/' + updates.GITHUB_REPO + '/blob/main/LICENSE'}
    url = {'github': github, 'gitlab': gitlab, 'http': c.get('http_url') or ''}.get(c['source'], '')
    return {**base, 'repository': gitlab if c['source'] == 'gitlab' else github,
            'update_source': {'source': c['source'], 'url': url}, 'last_check': updates.last_check(),
            'license_url': licence_url(c)}


LICENCE_GNU = 'https://www.gnu.org/licenses/agpl-3.0.html'


def licence_url(c: dict) -> str:
    """Lien « Licence » de l'À propos (1.7.3) : le fichier LICENSE du dépôt d'où viennent les mises à jour (GitHub ou
    GitLab, branche main) ; texte de la licence sur gnu.org pour une source HTTP ou un fichier déposé."""
    if c.get('source') == 'github':
        return 'https://github.com/' + (c.get('github_repo') or updates.GITHUB_REPO) + '/blob/main/LICENSE'
    if c.get('source') == 'gitlab' and c.get('gitlab_url') and c.get('project'):
        return c['gitlab_url'].rstrip('/') + '/' + c['project'].strip('/') + '/-/blob/main/LICENSE'
    return LICENCE_GNU


# ============================================================================================== état / plan / apply
def _current_desired() -> dict:
    if os.path.exists('/etc/kstore/ha.json'):
        # haute disponibilité : l'état appliqué du moteur fait foi (recopié du nœud actif, il peut être plus récent
        # que les révisions enregistrées sur ce nœud)
        return agent.http('applied')
    r = db.latest_revision('applied')
    if r:
        return json.loads(r['desired'])
    return agent.http('applied')


def _validate(d) -> DesiredState:
    try:
        return DesiredState.model_validate(d)
    except ValidationError as e:
        raise HTTPException(400, '; '.join(f"{'.'.join(str(x) for x in er['loc'])} : {er['msg']}"
                                           for er in e.errors()[:6]))


def _check_operator(u: User, new: DesiredState):
    if u.can('admin'):
        return
    cur = DesiredState.model_validate(_current_desired()).model_dump()
    nd = new.model_dump()
    for k in nd:
        if k not in OPERATOR_SECTIONS and nd[k] != cur.get(k):
            raise HTTPException(403, f'le rôle Opérateur ne peut pas modifier « {k} »')


def _revisions_maintenance(ops: list | None = None):
    """Assistants de disques (remplacement, agrandissement) : chaque changement de l'état appliqué fait par le moteur
    (nouveau disque dans la liste d'un RAID / pool, volume étendu) devient une révision, une seule fois."""
    try:
        ops = ops if ops is not None else agent.call('storage.maintenance', timeout=10)['ops']
    except agent.AgentError:
        return
    faites = db.get_setting('maintenance-revisions', []) or []
    for op in sorted(ops, key=lambda o: o['created']):
        cle = f"{op['id']}:{op.get('desired_changes', 0)}"
        if not op.get('desired_changes') or cle in faites:
            continue
        d = agent.call('applied', timeout=10)
        quoi = {'replace': 'remplacement de disque', 'expand': 'agrandissement'}.get(op['type'], op['type'])
        rid = db.add_revision(f"assistant ({op['actor']})", f"{quoi} sur {op['target']}", d, {},
                              {'result': 'applied', 'maintenance': op['id']}, 'applied')
        db.audit(op['actor'], '-', 'storage.revision', f'révision {rid}', {'assistant': op['id'], 'cible': op['target']})
        faites = (faites + [cle])[-200:]
        db.set_setting('maintenance-revisions', faites)


@router.get('/api/state')
def get_state(u: User = Depends(need('reader'))):
    _revisions_maintenance()
    return {'desired': _current_desired(), 'revision': (db.latest_revision('applied') or {}).get('id')}


@router.post('/api/plan')
def post_plan(body: dict = Body(...), u: User = Depends(need('operator'))):
    d = _validate(body.get('desired'))
    _check_operator(u, d)
    return agent.http('plan', {'desired': d.model_dump(), 'secrets': body.get('secrets') or {}}, actor(u),
                      timeout=300)


@router.post('/api/apply')
def post_apply(request: Request, body: dict = Body(...), u: User = Depends(need('operator'))):
    d = _validate(body.get('desired'))
    _check_operator(u, d)
    confirm = [str(x) for x in body.get('confirm') or []][:100]
    if confirm:
        auth.require_reauth(u, body.get('totp'))
    reason = str(body.get('reason', ''))[:200]
    sec = body.get('secrets') or {}
    plan_preview = body.get('plan') or {}
    a = actor(u)

    def fn(log):
        return agent.call('apply', {'desired': d.model_dump(), 'hash': str(body.get('hash', '')), 'confirm': confirm,
                                    'secrets': sec}, a, on_log=log, timeout=7200)

    def done(j):
        res = j['result'] or {}
        status = 'applied' if j['state'] == 'done' else j['state']
        rid = db.add_revision(a, reason, d.model_dump(), plan_preview, res, status)
        db.audit(a, ip(request), 'apply', f'révision {rid}', {'reason': reason, 'units': [x.get('title') for x in
                                                                                     plan_preview.get('units', [])],
                                                               'result': res.get('result') or res.get('error')},
                 result=status)
    return {'job': agent.job('apply', a, fn, done)}


@router.get('/api/jobs/{jid}')
def get_job(jid: str, u: User = Depends(need('reader'))):
    j = agent.get_job(jid)
    if not j:
        raise HTTPException(404, 'tâche inconnue')
    if u.role != 'admin':
        # jeton d'appairage (clé du cluster) rendu par ha.setup : rendu à un administrateur, à aucun autre rôle
        # (revue A1-1)
        j = dict(j, result=agent.sans_secrets(j.get('result')))
    return j


@router.get('/api/revisions')
def revisions(u: User = Depends(need('reader')), limit: int = Query(50, le=500)):
    return db.q('SELECT id, ts, actor, reason, status, result FROM revision ORDER BY id DESC LIMIT ?', (limit,))


@router.get('/api/revisions/{rid}')
def revision(rid: int, u: User = Depends(need('reader'))):
    r = db.q('SELECT * FROM revision WHERE id=?', (rid,))
    if not r:
        raise HTTPException(404, 'révision inconnue')
    return {**r[0], 'desired': json.loads(r[0]['desired']), 'plan': json.loads(r[0]['plan']),
            'result': json.loads(r[0]['result'])}


@router.get('/api/drift')
def drift(u: User = Depends(need('reader'))):
    return agent.http('drift', timeout=300)


@router.get('/api/observe')
def observe(u: User = Depends(need('reader'))):
    return agent.http('observe', timeout=120)


@router.get('/api/summary')
def summary(u: User = Depends(need('reader'))):
    obs = agent.http('observe', timeout=120)
    host = agent.http('host.info')
    try:
        smb = agent.call('smb.status')
    except agent.AgentError:
        smb = {}
    return {'observe': obs, 'host': host, 'smb_sessions': len((smb or {}).get('sessions', {}) or {}),
            'nfs_clients': agent.call('nfs.clients'), 'directory': agent.call('ad.status'),
            'updates': updates.last_check(),
            'revision': {k: v for k, v in (db.latest_revision('applied') or {}).items() if k != 'desired' and k != 'plan'},
            'activity': [{k: r[k] for k in ('ts', 'actor', 'op', 'object', 'result')} for r in db.audit_lignes(12)],
            'version': __version__}


_smart_cache: dict[str, tuple[float, dict]] = {}
SMART_TTL = 300   # s : smartctl n'est pas relancé à chaque affichage du tableau de bord


def _smart_physiques(disks: list) -> dict:
    out = {}
    for d in disks:
        if d.get('virtual') or d.get('media') == 'sd' or not d.get('path'):
            continue
        t, v = _smart_cache.get(d['path'], (0.0, {}))
        if time.time() - t > SMART_TTL:
            try:
                v = agent.call('smart', {'path': d['path']}, timeout=60)
            except agent.AgentError as e:
                v = {'error': str(e)}
            _smart_cache[d['path']] = (time.time(), v)
        out[d['path']] = v
    return out


@router.get('/api/dashboard')
def dashboard_get(u: User = Depends(need('reader'))):
    """Synthèse du tableau de bord (lecture seule) : voir kstore/api/dashboard.py."""
    obs = agent.http('observe', timeout=120)
    disks = agent.http('disks')
    try:
        smb = agent.call('smb.status')
    except agent.AgentError:
        smb = {}
    try:
        iscsi = agent.call('iscsi.observe')
    except agent.AgentError:
        iscsi = {}
    try:
        ha_st = agent.http('ha.status')
    except agent.AgentError:
        ha_st = {}
    try:
        agg = agent.call('agg.status', timeout=60)
    except agent.AgentError:
        agg = {}
    try:
        ab = agent.call('appbackup.summary', timeout=30)
    except agent.AgentError:
        ab = None
    rev = db.latest_revision('applied') or {}
    return dashboard.digest(
        obs=obs, disks=disks, smart=_smart_physiques(disks), desired=_current_desired(), host=agent.http('host.info'),
        network=agent.http('net.observe'), updates=updates.last_check(), directory=agent.call('ad.status'),
        sessions={'smb': smb or {}, 'nfs': agent.call('nfs.clients'), 'iscsi': iscsi},
        activity=[{k: x[k] for k in ('ts', 'actor', 'op', 'object', 'result')} for x in db.audit_lignes(8)],
        revision={k: rev.get(k) for k in ('id', 'ts', 'actor', 'reason', 'status')} if rev else None,
        version=__version__, ha=ha_st, agregat=agg, appbackup=ab)


# ============================================================================================== disques / snapshots
@router.get('/api/disks')
def disks(u: User = Depends(need('reader'))):
    return agent.http('disks')


@router.get('/api/disks/smart')
def smart(path: str, u: User = Depends(need('reader'))):
    return agent.http('smart', {'path': path})


@router.post('/api/disks/rescan')
def rescan(request: Request, u: User = Depends(need('admin'))):
    r = agent.http('rescan', actor=actor(u))
    db.audit(actor(u), ip(request), 'disks.rescan', ','.join(r))
    return r


@router.post('/api/disks/wipe')
def wipe(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    byid = str(body.get('byid', ''))
    if body.get('confirm') != byid.rsplit('/', 1)[-1]:
        raise HTTPException(400, 'confirmation : saisir le nom by-id du disque')
    auth.require_reauth(u, body.get('totp'))
    agent.http('wipe', {'byid': byid}, actor(u), timeout=300)
    db.audit(actor(u), ip(request), 'disks.wipe', byid)
    return {'ok': True}


# ---------------------------------------------------------------------------------------------- haute disponibilité
HA_CTL = '/run/kstore-ha/ctl.sock'


def _ha_ctl(op: str, args: dict | None = None, timeout: int = 300):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(HA_CTL)
        s.sendall((json.dumps({'op': op, 'args': args or {}}) + '\n').encode())
        m = json.loads(s.makefile('rb').readline())
    except OSError as e:
        raise HTTPException(503, f'démon kstore-ha injoignable : {e}')
    except ValueError:                          # démon arrêté avant d'avoir répondu
        raise HTTPException(503, 'démon kstore-ha arrêté avant d\'avoir répondu')
    finally:
        s.close()
    if not m.get('ok'):
        raise HTTPException(400, m.get('error') or 'refusé')
    return m['result']


@router.get('/api/ha')
def ha_get(u: User = Depends(need('reader'))):
    st = agent.http('ha.status')
    if not st.get('enabled'):
        return {'agent': st, 'daemon': None}
    try:
        d = _ha_ctl('status', timeout=10)
    except HTTPException as e:
        d = {'error': e.detail}
    # nœud visé par les actions de nœud (Mettre à jour, Redémarrer, Éteindre) : le nœud en maintenance (1.9.7)
    dd = d if isinstance(d, dict) else {}
    imm = _immuable_ici()
    # débit de chaque lien du schéma, par nœud et par rôle, pris sur les cartes du nœud concerné (1.9.7)
    return {'agent': st, 'daemon': d, 'vise': mc.noeud_vise(st, dd), 'noeuds': mc.etat_noeuds(st, dd),
            'debits_liens': debits.par_noeud(st, dd),
            # barre d'icônes de chaque nœud du schéma : état de chaque action selon les règles appliquées ensuite (1.9.7)
            'actions': mc.actions_noeuds(st, dd, imm),
            'immuable': imm}


@router.post('/api/ha/jeton')
def ha_jeton(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    """Jeton d'appairage : il contient la clé du cluster, donc ré-authentification, et jamais par un jeton d'API."""
    auth.require_reauth(u, body.get('totp'), jetons=False)
    db.audit(actor(u), ip(request), 'ha.jeton', '')
    return {'jeton': agent.http('ha.jeton')}


@router.post('/api/ha/setup')
def ha_setup(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    auth.require_reauth(u, body.get('totp'), jetons=False)      # l'autre nœud reçoit l'état et les secrets
    params = body.get('params') or {}
    if not isinstance(params, dict):
        raise HTTPException(400, 'paramètres attendus')
    confirm = [str(x) for x in body.get('confirm') or []][:5]
    a = actor(u)

    def fn(log):
        return agent.call('ha.setup', {'params': params, 'confirm': confirm}, a, on_log=log, timeout=3600)

    def done(j):
        db.audit(a, ip(request), 'ha.setup', str(params.get('mode')), {k: v for k, v in params.items() if k != 'jeton'},
                 result=j['state'])
    return {'job': agent.job('ha.setup', a, fn, done)}


@router.get('/api/ha/reprise/disques')
def ha_reprise_disques(u: User = Depends(need('admin'))):
    """Disques de réplication d'un ancien nœud vus sur cette machine (« Rejoindre › Garder le disque », 1.9.1)."""
    return {'disques': agent.http('ha.reprise_disques', timeout=60)}


@router.post('/api/ha/reprise/controle')
def ha_reprise_controle(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Contrôle avant « Garder le disque » : métadonnées DRBD, cluster, taille, poignée de main d'essai avec le pair
    (rien n'est écrit sur le disque) ; rend l'estimation des octets à resynchroniser ou la raison du refus."""
    params = body.get('params') or {}
    if not isinstance(params, dict):
        raise HTTPException(400, 'paramètres attendus')
    a = actor(u)
    try:
        r = agent.http('ha.reprise_controle', {'params': params}, a, timeout=300)
    except HTTPException as e:
        # refus levé avant le contrôle du disque (jeton, réseau, stockage local) : audité aussi (revue 1.9.1, E1-A2)
        db.audit(a, ip(request), 'ha.reprise_controle', '', {'raison': str(e.detail)[:300]}, result='refused')
        raise
    db.audit(a, ip(request), 'ha.reprise_controle', str(r.get('disk') or ''),
             {'possible': r.get('possible'), 'octets': r.get('octets'), 'raison': r.get('raison')},
             result='ok' if r.get('possible') else 'refused')
    return r


@router.post('/api/ha/actif-actif')
def ha_actif_actif(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Cluster actif / passif → actif / actif (2e disque effacé, adresse IP B, témoin) ; à faire sur les deux nœuds."""
    auth.require_reauth(u, body.get('totp'), jetons=False)
    params = body.get('params') or {}
    if not isinstance(params, dict):
        raise HTTPException(400, 'paramètres attendus')
    confirm = [str(x) for x in body.get('confirm') or []][:5]
    a = actor(u)

    def fn(log):
        return agent.call('ha.actif_actif', {'params': params, 'confirm': confirm}, a, on_log=log, timeout=3600)

    def done(j):
        db.audit(a, ip(request), 'ha.actif_actif', '', params, result=j['state'])
    return {'job': agent.job('ha.actif_actif', a, fn, done)}


@router.post('/api/ha/temoin')
def ha_temoin(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Ce nœud devient le témoin d'un cluster actif / actif (jeton d'appairage du cluster)."""
    auth.require_reauth(u, body.get('totp'), jetons=False)
    a = actor(u)
    try:
        r = agent.call('ha.temoin_setup', {'params': {'jeton': str(body.get('jeton') or '')[:8000]}}, a, timeout=120)
    except agent.AgentError as e:
        db.audit(a, ip(request), 'ha.temoin', '', result='error')
        raise HTTPException(400, str(e))
    db.audit(a, ip(request), 'ha.temoin', '')
    return r


@router.delete('/api/ha/temoin/{cluster}')
def ha_temoin_retirer(cluster: str, request: Request, u: User = Depends(need('admin'))):
    a = actor(u)
    try:
        r = agent.call('ha.temoin_retirer', {'cluster': cluster[:31]}, a, timeout=120)
    except agent.AgentError as e:
        raise HTTPException(400, str(e))
    db.audit(a, ip(request), 'ha.temoin.retirer', cluster)
    return r


@router.post('/api/ha/reseau')
def ha_reseau(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    params = body.get('params') or {}
    if not isinstance(params, dict):
        raise HTTPException(400, 'paramètres attendus')
    a = actor(u)
    try:
        r = agent.call('ha.reseau', {'params': params}, a, timeout=600)
    except agent.AgentError as e:
        db.audit(a, ip(request), 'ha.reseau', '', params, result='error')
        raise HTTPException(400, str(e))
    db.audit(a, ip(request), 'ha.reseau', '', params)
    return r


@router.post('/api/ha/remplacer')
def ha_remplacer(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Retire un nœud du cluster et prépare son remplaçant (jeton rendu). Refusé si le nœud retiré répond encore et
    n'est pas en maintenance : on ne sort pas un nœud qui sert ou garde des données à jour."""
    auth.require_reauth(u, body.get('totp'), jetons=False)      # le jeton rendu contient la clé
    params = body.get('params') or {}
    if not isinstance(params, dict):
        raise HTTPException(400, 'paramètres attendus')
    d = _ha_ctl('status', timeout=10)
    if d.get('mode') == 'n3':
        old = str(params.get('old', ''))
        vivant, maint = (d.get('peers_alive') or {}).get(old), ((d.get('peers') or {}).get(old) or {}).get('maint')
    else:
        vivant, maint = d.get('peer_alive'), (d.get('peer') or {}).get('maint')
    if vivant and not maint:
        raise HTTPException(400, 'ce nœud répond et n\'est pas en maintenance : le mettre en maintenance (ou l\'éteindre '
                                 's\'il est perdu) avant de le retirer du cluster')
    a = actor(u)
    try:
        r = agent.call('ha.remplacer', {'params': params}, a, timeout=600)
    except agent.AgentError as e:
        db.audit(a, ip(request), 'ha.remplacer', str(params.get('old') or ''), params, result='error')
        raise HTTPException(400, str(e))
    db.audit(a, ip(request), 'ha.remplacer', str(r.get('remplace')), {'par': r.get('par')})
    return r


def _vise(body: dict, action: str | None = None) -> tuple[dict, dict, dict]:
    """Nœud visé par une action de nœud (1.9.7, kstore/majcluster.noeud_vise) : toujours un nœud en maintenance qui
    ne sert rien ; « node » absent : le nœud en maintenance (ce nœud d'abord)."""
    st = agent.http('ha.status')
    if not st.get('enabled'):
        raise HTTPException(400, 'réservé à un nœud du cluster en maintenance')
    try:
        d = _ha_ctl('status', timeout=10)
    except HTTPException:
        d = {}
    n = body.get('node')
    v = mc.noeud_vise(st, d, str(n) if n else None, action, action == 'update' and _immuable_ici())
    if not v['autorise']:
        raise HTTPException(400, v['raison'])
    return st, d, v


@router.post('/api/ha/noeud')
def ha_noeud(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Nœud en maintenance : mettre à jour, redémarrer ou éteindre. « node » : nœud visé (ce nœud par défaut s'il est
    en maintenance, sinon le nœud en maintenance du cluster) ; refusé si le nœud visé n'est pas en maintenance ou sert
    des données (1.9.7 : jamais le nœud actif pendant que l'autre est en maintenance). Système immuable : « update »
    écrit la nouvelle image (même chemin que POST /api/socle/maj, nom de la machine + ré-authentification) ; Debian
    classique : apt. Autre nœud : relayé par le démon kstore-ha (canal signé), le nœud visé revérifie."""
    action = str(body.get('action', ''))
    if action not in mc.ACTIONS_NOEUD:
        raise HTTPException(400, 'action : update, reboot ou poweroff')
    st, d, v = _vise(body, action)
    a = actor(u)
    detail = {'noeud': v['node'], 'en_maintenance': v['maintenance'], 'servi_par': v['servi_par'],
              'image_seule': v['image_seule']}
    # nœud qui sert seul : image écrite sans redémarrer (le démon du nœud visé revérifie) ; jamais apt
    if not v['local'] or (action == 'update' and _immuable_ici()):
        if body.get('confirm') != v['node']:
            raise HTTPException(400, f'confirmation : saisir le nom du nœud visé ({v["node"]})')
        auth.require_reauth(u, body.get('totp'), jetons=action != 'update')
    if not v['local']:
        db.audit(a, ip(request), 'ha.noeud.' + action, v['node'], detail)
        return {'ok': True, 'node': v['node'], 'result': _ha_ctl('noeud', {'node': v['node'], 'action': action,
                                                                           'actor': a, 'image_seule': v['image_seule']}, timeout=120)}
    if action == 'update' and _immuable_ici():
        r = agent.http('socle.maj_lancer', {'source': None}, a, timeout=60)
        db.audit(a, ip(request), 'ha.noeud.update', v['node'], {**detail, 'image': r})
        return {'ok': True, 'node': v['node'], 'socle': r}
    if action == 'update':
        jid = agent.job('updates.apply', a,
                        lambda log: (agent.call('updates.upgrade', {'packages': None}, a, on_log=log, timeout=7200),
                                     agent.call('updates.list', timeout=300))[1],
                        lambda j: db.audit(a, ip(request), 'ha.noeud.update', v['node'], detail, result=j['state']))
        return {'job': jid, 'node': v['node']}
    if body.get('confirm') not in (socket.gethostname(), v['node']):
        raise HTTPException(400, 'confirmation : saisir le nom de la machine')
    auth.require_reauth(u, body.get('totp'))
    db.audit(a, ip(request), 'ha.noeud.' + action, v['node'], detail)
    agent.http(action, actor=f'{a} — {v["node"]} en maintenance, données servies par {", ".join(v["servi_par"]) or "?"}')
    return {'ok': True, 'node': v['node']}


def _immuable_ici() -> bool:
    from .. import socle_kstore
    return socle_kstore.actif()


@router.get('/api/ha/drbd')
def ha_drbd(u: User = Depends(need('reader'))):
    return agent.http('ha.drbd')


@router.put('/api/ha/drbd')
def ha_drbd_set(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Réglages de performance de la réplication DRBD (persistants, recopiés sur le pair, appliqués à chaud)."""
    reg = body.get('reglages')
    if not isinstance(reg, dict):
        raise HTTPException(400, 'réglages attendus')
    r = agent.http('ha.drbd_set', {'reglages': reg}, actor(u), timeout=120)
    db.audit(actor(u), ip(request), 'ha.drbd', '', r.get('reglages'))
    return r


# ------------------------------------------------ clé du cluster (renouvellement sans coupure, kstore/clecluster.py)
@router.get('/api/ha/cle')
def ha_cle(u: User = Depends(need('reader'))):
    """Avancement du renouvellement de la clé du cluster et raison d'un refus ; jamais une clé."""
    if not agent.http('ha.status').get('enabled'):
        raise HTTPException(400, 'haute disponibilité non configurée')
    return _ha_ctl('cle_statut', timeout=180)


def _cle_geste(request: Request, body: dict, u: User, op: str, args: dict | None = None, secret: dict | None = None,
               response: Response | None = None):
    """Nom du cluster retapé et ré-authentification (jeton d'API refusé) ; refus, réussites et issues inconnues audités.
    « secret » : arguments jamais écrits dans l'audit (code de renouvellement). « response » : lancer et accepter
    changent d'abord la clé des sessions, quelle que soit l'issue : une session fabriquée avec une ancienne sauvegarde
    ne doit exister à aucun moment où la nouvelle clé est ici."""
    st = agent.http('ha.status')
    nom, voulu = 'ha.' + op.replace('_', '.', 1), str(body.get('confirm') or '')
    # le code se colle aussi sur la machine témoin, sans démon HA pour ce cluster : le moteur s'en charge
    temoin = False
    if op == 'cle_accepter' and voulu and voulu != st.get('cluster'):
        try:
            temoin = bool(agent.http('ha.temoin_cle_etat', {'cluster': voulu}))
        except HTTPException:
            pass                                # pas le témoin de ce cluster : confirmation fausse
    if not st.get('enabled') and not temoin and op != 'cle_accepter':
        raise HTTPException(400, 'haute disponibilité non configurée')
    if not temoin and voulu != st.get('cluster'):
        db.audit(actor(u), ip(request), nom, voulu[:63], {'refus': 'confirmation'}, result='refused')
        raise HTTPException(400, 'confirmation : saisir le nom du cluster')
    auth.require_reauth(u, body.get('totp'), jetons=False)
    if response is not None:
        if body.get('certificat') is not True:
            raise HTTPException(400, 'certificat de l\'interface à vérifier avant d\'afficher ou de coller le code')
        administration.courant.renouveler_sessions(request, response)
    try:
        if temoin:
            r = agent.http('ha.temoin_accepter', dict(secret or {}, cluster=voulu), actor(u), timeout=120)
            if r.pop('support', None):
                agent.http('ha.cle_support', {}, actor(u), timeout=60)
        else:
            r = _ha_ctl(op, {**(args or {}), **(secret or {}), 'actor': actor(u)}, timeout=600)
    except HTTPException as e:
        # 5xx : le démon n'a pas répondu, il a pu faire le geste quand même
        db.audit(actor(u), ip(request), nom, voulu, dict(args or {}, **{
            'issue inconnue' if e.status_code >= 500 else 'refus': str(e.detail)[:300]}),
                 result='failed' if e.status_code >= 500 else 'refused')
        if response is not None and 'set-cookie' in response.headers:       # l'administrateur reste connecté
            e.headers = {**(e.headers or {}), 'set-cookie': response.headers['set-cookie']}
        raise
    db.audit(actor(u), ip(request), nom, voulu, dict(args or {}, renouvellement=r.get('id') or (
        (r.get('pilote') or {}).get('id') if op != 'cle_accepter' else (r.get('local') or {}).get('id'))))
    return r


@router.post('/api/ha/cle')
def ha_cle_lancer(request: Request, response: Response, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Lance le renouvellement sur ce nœud et rend le code à coller sur les autres machines ; suivi par GET."""
    try:
        r = _cle_geste(request, body, u, 'cle_lancer', response=response)
    except HTTPException as e:
        if e.status_code >= 500:                # parti quand même ? son issue sera auditée
            with contextlib.suppress(HTTPException):
                p = _ha_ctl('cle_statut', timeout=30).get('pilote') or {}
                _cle_suivre_fin(actor(u), ip(request), p.get('id') if p.get('etat') == 'en_cours' else None)
        raise
    _cle_suivre_fin(actor(u), ip(request), r['id'])
    return r


@router.post('/api/ha/cle/code')
def ha_cle_code(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Réaffiche le code de renouvellement, sur le nœud qui mène l'opération."""
    return _cle_geste(request, body, u, 'cle_code')


@router.post('/api/ha/cle/accepter')
def ha_cle_accepter(request: Request, response: Response, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Code collé sur cette machine (nœud ou témoin) par son administrateur."""
    code = body.get('code')
    if not isinstance(code, str) or not 0 < len(code) <= 2000:
        raise HTTPException(400, 'code de renouvellement attendu')
    r = _cle_geste(request, body, u, 'cle_accepter', secret={'code': code}, response=response)
    return r


CLE_SUIVI = 'ha.cle.suivi'


def _cle_suivre_fin(qui: str, adresse: str, ident: str | None):
    """Issue du renouvellement auditée ; le suivi, écrit en base, reprend si l'interface redémarre."""
    if ident and (db.get_setting(CLE_SUIVI) or {}).get('id') != ident:      # déjà suivi : une seule issue auditée
        db.set_setting(CLE_SUIVI, {'qui': qui, 'ip': adresse, 'id': ident})
        threading.Thread(target=_cle_auditer_fin, args=(qui, adresse, ident), daemon=True, name='cle-audit').start()


def _cle_reprendre_suivi():
    x = db.get_setting(CLE_SUIVI)
    if x:
        threading.Thread(target=_cle_auditer_fin, args=(x['qui'], x['ip'], x['id']), daemon=True, name='cle-audit').start()


def _cle_auditer_fin(qui: str, adresse: str, ident: str):
    fin = time.monotonic() + 7 * 86400          # au-delà (cluster défait), l'alerte du démon reste levée
    while time.monotonic() < fin:
        try:
            r = _ha_ctl('cle_statut', timeout=180)
            p = r.get('pilote') or {}
        except HTTPException:
            time.sleep(30)
            continue
        if p.get('id') != ident:
            db.audit(qui, adresse, 'ha.cle.fin', str(r.get('cluster')),
                     {'renouvellement': ident, 'issue inconnue': 'un autre renouvellement a suivi'}, result='failed')
            if (db.get_setting(CLE_SUIVI) or {}).get('id') == ident:
                db.set_setting(CLE_SUIVI, None)
            return
        if p.get('etat') != 'en_cours':
            db.audit(qui, adresse, 'ha.cle.fin', str(r.get('cluster')),
                     {'renouvellement': ident, 'etat': p.get('etat'), 'detail': p.get('erreur') or None,
                      'exclus': p.get('exclus') or []}, result='ok' if p.get('etat') == 'fini' else 'failed')
            db.set_setting(CLE_SUIVI, None)
            return
        time.sleep(5)


@router.post('/api/ha/cle/annuler')
def ha_cle_annuler(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Annule tant que la nouvelle clé n'est en service nulle part."""
    return _cle_geste(request, body, u, 'cle_annuler')


@router.post('/api/ha/cle/reprendre')
def ha_cle_reprendre(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Termine sans une machine définitivement perdue (« exclure » : noms) ; elle devra rejoindre le cluster."""
    ex = body.get('exclure')
    if not isinstance(ex, list) or not 0 < len(ex) <= 3 or not all(isinstance(x, str) and len(x) <= 31 for x in ex):
        raise HTTPException(400, 'machine à exclure attendue')
    r = _cle_geste(request, body, u, 'cle_reprendre', {'exclure': ex})
    _cle_suivre_fin(actor(u), ip(request), (r.get('pilote') or {}).get('id'))
    return r


VERIF_INTERVALLE = 600                       # secondes entre deux lancements de la vérification en ligne
_verif_lancee: dict[str, float] = {}
_verif_verrou = threading.Lock()


@router.get('/api/ha/drbd/verif')
def ha_drbd_verif(u: User = Depends(need('reader'))):
    """Vérification en ligne de la réplication (verify-alg) : réglage, valeur en service, écarts trouvés, raison d'un
    refus (nœud muet ou d'une version précédente, réplication pas à jour)."""
    return agent.http('ha.drbd_verif')


@router.put('/api/ha/drbd/verif')
def ha_drbd_verif_set(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Règle (« sha256 ») ou retire (vide) verify-alg pour tout le cluster : posé sur ce nœud, recopié sur le pair
    avec l'état ; refusé si un nœud ne sait pas l'appliquer (DRBD couperait la réplication)."""
    alg = body.get('alg')
    if alg not in (None, '', 'sha256'):
        raise HTTPException(400, 'algorithme : sha256, ou vide pour retirer')
    if not alg:
        # retirer un contrôle de sécurité : ré-authentification, comme les autres gestes sensibles de la haute
        # disponibilité (revue A1-5)
        auth.require_reauth(u, body.get('totp'))
    try:
        r = agent.http('ha.drbd_verif_set', {'alg': alg or ''}, actor(u), timeout=120)
    except HTTPException as e:
        db.audit(actor(u), ip(request), 'ha.drbd.verif', '', {'alg': alg or None, 'refus': str(e.detail)[:300]},
                 result='refused')
        raise
    db.audit(actor(u), ip(request), 'ha.drbd.verif', '', {'alg': r.get('alg')})
    return r


@router.post('/api/ha/drbd/verifier')
def ha_drbd_verifier(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    """Lance la vérification en ligne (les deux copies relues et comparées) ; suivi par GET /api/ha/drbd/verif."""
    res = body.get('ressource')
    if res is not None and not (isinstance(res, str) and re.fullmatch(r'[a-z]{2,8}', res)):
        raise HTTPException(400, 'ressource invalide')
    # une vérification relit les deux copies en entier (charge de lecture sur les deux nœuds) : pas de relance en
    # boucle (revue T3-5)
    t = time.monotonic()
    with _verif_verrou:
        avant = _verif_lancee.get('t')
        if avant is not None and t - avant < VERIF_INTERVALLE:
            raise HTTPException(429, f'vérification déjà lancée il y a moins de {VERIF_INTERVALLE // 60} minutes : '
                                     'attendre avant d\'en lancer une autre')
        _verif_lancee['t'] = t
    try:
        r = agent.http('ha.drbd_verifier', {'ressource': res or ''}, actor(u), timeout=120)
    except HTTPException as e:
        with _verif_verrou:
            _verif_lancee.pop('t', None)             # rien n'a été lancé : pas d'attente
        db.audit(actor(u), ip(request), 'ha.drbd.verifier', res or '', {'refus': str(e.detail)[:300]}, result='refused')
        raise
    db.audit(actor(u), ip(request), 'ha.drbd.verifier', res or '', {'en_cours': r.get('en_cours')})
    return r


@router.post('/api/ha/maintenance')
def ha_maintenance(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Entrée / sortie de maintenance : refus immédiat si impossible, sinon la procédure démarre dans le démon et ses
    étapes (bascule, réplication, lien HA / lien HA, synchro, activation) se suivent dans GET /api/ha (daemon.proc)."""
    on = bool(body.get('on'))
    node = body.get('node')
    if node:
        # bouton par nœud (1.9.7) : confirmation par le nom du nœud ; un autre nœud est commandé par le démon
        # kstore-ha (canal signé), qui y lance la même procédure (règle d'exploitation : entrée = synchro coupée puis lien
        # HA ; sortie = lien HA, synchro, puis réactivation)
        node = str(node)[:31]
        if body.get('confirm') != node:
            raise HTTPException(400, f'confirmation : saisir le nom du nœud ({node})')
        st = agent.http('ha.status')
        if node not in mc.noeuds_cluster(st):
            raise HTTPException(400, f'nœud inconnu : {node}')
        if node != st.get('node'):
            r = _ha_ctl('noeud', {'node': node, 'action': 'maintenance', 'on': on, 'actor': actor(u)}, timeout=120)
            db.audit(actor(u), ip(request), 'ha.maintenance', f'{node} {"on" if on else "off"}', {'noeud': node})
            return r
    r = _ha_ctl('maintenance', {'on': on}, timeout=60)
    db.audit(actor(u), ip(request), 'ha.maintenance', f'{node} {"on" if on else "off"}' if node else ('on' if on else 'off'))
    return r


@router.post('/api/ha/arret')
def ha_arret(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Arrêt propre du cluster (dernier nœud en service, les autres en maintenance) : nom du cluster + TOTP."""
    st = agent.http('ha.status')
    if not st.get('enabled'):
        raise HTTPException(400, 'haute disponibilité non configurée')
    if body.get('confirm') != st.get('cluster'):
        raise HTTPException(400, 'confirmation : saisir le nom du cluster')
    auth.require_reauth(u, body.get('totp'))
    r = _ha_ctl('arret', timeout=60)
    db.audit(actor(u), ip(request), 'ha.arret', str(st.get('cluster')))
    return r


@router.post('/api/ha/switchover')
def ha_switchover(request: Request, u: User = Depends(need('admin'))):
    r = _ha_ctl('switchover', timeout=600)
    db.audit(actor(u), ip(request), 'ha.switchover', '')
    return r


@router.post('/api/ha/ack')
def ha_ack(request: Request, u: User = Depends(need('admin'))):
    r = _ha_ctl('ack', timeout=10)
    db.audit(actor(u), ip(request), 'ha.ack', '')
    return r


@router.post('/api/ha/force')
def ha_force(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    sans = body.get('sans') or []
    if not isinstance(sans, list) or len(sans) > 1000:
        raise HTTPException(400, 'liste du stockage absent attendue')
    auth.require_reauth(u, body.get('totp'))
    r = _ha_ctl('force', {'sans': [str(x)[:80] for x in sans]}, timeout=900)
    db.audit(actor(u), ip(request), 'ha.force', ('sans : ' + ', '.join(str(x)[:80] for x in sans[:20])) if sans else '')
    return r


@router.get('/api/ha/force')
def ha_force_apercu(u: User = Depends(need('admin'))):
    """Avant une prise de service forcée : numéro et date de la configuration employée, volumes servis, et stockage que d'autres nœuds
    connaissent et pas elle (à renvoyer dans « sans »)."""
    return _ha_ctl('force_apercu', timeout=60)


@router.post('/api/ha/config')
def ha_config(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Configuration refusée par un nœud. « garder » : celle de ce nœud est reprise par le cluster ; « accepter » : il prend celle en service,
    suppressions comprises. confirmer : nom du nœud ; cles : la liste affichée."""
    auth.require_reauth(u, body.get('totp'))
    noeud, choix, cles = str(body.get('noeud') or ''), str(body.get('choix') or ''), body.get('cles') or []
    if choix not in ('garder', 'accepter') or not isinstance(cles, list):
        raise HTTPException(400, 'choix inconnu : garder ou accepter')
    if not noeud or body.get('confirmer') != noeud:
        raise HTTPException(400, 'confirmation : retaper le nom du nœud')
    r = _ha_ctl('config', {'noeud': noeud, 'choix': choix, 'cles': [str(x)[:80] for x in cles]}, timeout=900)
    db.audit(actor(u), ip(request), 'ha.config', f'{noeud} : ' + ('sa configuration est gardée' if choix == 'garder' else 'configuration en service acceptée'),
             {'stockage': [str(x)[:80] for x in cles][:200]})
    return r


@router.post('/api/ha/copie')
def ha_copie(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Deux copies différentes après une coupure : celle du nœud « garder » est gardée, l'autre est effacée et refaite depuis elle."""
    auth.require_reauth(u, body.get('totp'))
    res, garder = str(body.get('res') or 'kha'), str(body.get('garder') or '')
    if body.get('confirmer') != garder or not garder:
        raise HTTPException(400, 'confirmation : retaper le nom du nœud dont la copie est gardée')
    r = _ha_ctl('copie', {'res': res, 'garder': garder, 'actor': actor(u)}, timeout=900)
    db.audit(actor(u), ip(request), 'ha.copie', f'{res} : copie de {garder} gardée')
    return r


# ---------------------------------------------------------------------------------------------- agrégation de capacité
@router.get('/api/agregat')
def agregat_get(u: User = Depends(need('reader'))):
    """Tête : membres (sessions iSCSI, état, perte depuis) ; membre : cibles d'export vers une tête."""
    return agent.http('agg.status', timeout=60)


@router.post('/api/agregat/preparer')
def agregat_preparer(request: Request, u: User = Depends(need('admin'))):
    """Tête : nom d'initiateur iSCSI propre à ce nœud (à donner aux membres pour leur ACL)."""
    r = agent.http('agg.prepare', {}, actor(u), timeout=120)
    db.audit(actor(u), ip(request), 'agregat.preparer', r.get('initiator', ''))
    return r


@router.post('/api/agregat/membres')
def agregat_membres(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Tête : connexion aux LUN des membres (jetons collés), usage « simple » ou « ha ». TOTP : une seule fois pour
    tous les jetons (un code TOTP ne sert qu'une fois)."""
    auth.require_reauth(u, body.get('totp'), jetons=False)      # les données partent sur ces disques
    jetons = body.get('jetons')
    use = str(body.get('usage', ''))
    if not isinstance(jetons, list) or not 1 <= len(jetons) <= 16 or not all(isinstance(j, str) and len(j) <= 4000
                                                                             for j in jetons):
        raise HTTPException(400, 'jetons : liste de 1 à 16 jetons membre')
    if use not in ('simple', 'ha'):
        raise HTTPException(400, 'usage : simple ou ha')
    a = actor(u)

    def fn(log):
        out, agr = [], None
        for j in jetons:
            r = agent.call('agg.member_add', {'jeton': j.strip(), 'usage': use}, a, on_log=log, timeout=600)
            out.append(r['member'])
            agr = r.get('agrandi') or agr        # agrégat déjà en HA : agrandissement à chaud du disque répliqué
        return {'members': out, 'agrandi': agr}

    def done(j):
        db.audit(a, ip(request), 'agregat.membres', use, {'members': [m.get('name') for m in
                                                                     ((j.get('result') or {}).get('members') or [])]},
                 result=j['state'])
    return {'job': agent.job('agg.member_add', a, fn, done)}


@router.post('/api/agregat/redimensionner')
def agregat_redimensionner(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    """Agrégat en HA : « drbdadm resize » une fois les deux copies agrandies (réplication reconnectée), pvresize sur
    l'actif. TOTP (ré-authentification) : opération sur le disque répliqué."""
    auth.require_reauth(u, body.get('totp'))
    r = agent.http('agg.resize', {}, actor(u))
    db.audit(actor(u), ip(request), 'agregat.redimensionner', str(r.get('drbd_apres')))
    return r


@router.post('/api/agregat/membres/retirer')
def agregat_retirer(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    nom = str(body.get('name', ''))
    if body.get('confirm') != nom:
        raise HTTPException(400, 'confirmation : saisir le nom du membre')
    auth.require_reauth(u, body.get('totp'))
    r = agent.http('agg.member_remove', {'name': nom}, actor(u), timeout=300)
    db.audit(actor(u), ip(request), 'agregat.retirer', nom)
    return r


@router.post('/api/agregat/jeton-membre')
def agregat_jeton_membre(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Membre : jeton à coller sur la tête. Il contient le secret CHAP de la cible : TOTP exigé, audit."""
    auth.require_reauth(u, body.get('totp'), jetons=False)
    iqn = str(body.get('iqn', ''))
    adr = body.get('address') or None
    r = agent.http('agg.member_token', {'iqn': iqn, 'address': str(adr) if adr else None}, actor(u))
    db.audit(actor(u), ip(request), 'agregat.jeton', iqn)
    return r


@router.get('/api/snapshots')
def snapshots(u: User = Depends(need('reader'))):
    return agent.http('snapshots')


@router.post('/api/snapshots')
def snapshot_create(request: Request, body: dict = Body(...), u: User = Depends(need('operator'))):
    r = agent.http('snapshot.create', {'volume': str(body.get('volume', ''))}, actor(u), timeout=300)
    db.audit(actor(u), ip(request), 'snapshot.create', r)
    return {'id': r}


@router.post('/api/snapshots/delete')
def snapshot_delete(request: Request, body: dict = Body(...), u: User = Depends(need('operator'))):
    sid = str(body.get('id', ''))
    agent.http('snapshot.delete', {'id': sid}, actor(u), timeout=300)
    db.audit(actor(u), ip(request), 'snapshot.delete', sid)
    return {'ok': True}


@router.post('/api/snapshots/rollback')
def snapshot_rollback(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    sid = str(body.get('id', ''))
    if body.get('confirm') != sid:
        raise HTTPException(400, 'confirmation : saisir l\'identifiant du snapshot')
    auth.require_reauth(u, body.get('totp'))
    agent.http('snapshot.rollback', {'id': sid}, actor(u), timeout=900)
    db.audit(actor(u), ip(request), 'snapshot.rollback', sid)
    return {'ok': True}


# ---------------------------------------------------------------------------------------------- stockage : assistants,
# tâches planifiées, santé (1.7.0)
@router.get('/api/storage/health')
def storage_health(u: User = Depends(need('reader'))):
    """État de santé du stockage (RAID, pools, tâches planifiées, assistants) : {ok, problems[], maintenance[]}."""
    return agent.http('storage.health', timeout=60)


@router.get('/api/storage/maintenance')
def storage_maintenance(u: User = Depends(need('reader'))):
    r = agent.http('storage.maintenance', timeout=30)
    _revisions_maintenance(r['ops'])
    return r


def _cible_confirmee(body: dict, u: User) -> tuple[str, str]:
    kind, name = str(body.get('kind', '')), str(body.get('name', ''))
    if kind not in ('md', 'zfs') or not re.fullmatch(r'[a-z][a-z0-9-]{0,30}', name):
        raise HTTPException(400, 'type (md ou zfs) et nom du RAID / pool requis')
    if body.get('confirm') != name:
        raise HTTPException(400, 'confirmation : saisir le nom du RAID ou du pool')
    auth.require_reauth(u, body.get('totp'))
    return kind, name


@router.post('/api/storage/replace')
def storage_replace(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    kind, name = _cible_confirmee(body, u)
    old, new = str(body.get('old', '')), str(body.get('new', ''))
    r = agent.http('storage.replace', {'kind': kind, 'name': name, 'old': old, 'new': new}, actor(u), timeout=300)
    db.audit(actor(u), ip(request), 'storage.replace', name, {'ancien': old, 'nouveau': new, 'assistant': r['id']})
    return r


@router.post('/api/storage/expand')
def storage_expand(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    kind, name = _cible_confirmee(body, u)
    pairs = body.get('pairs') or []
    if not isinstance(pairs, list) or len(pairs) > 32:
        raise HTTPException(400, 'paires [ancien, nouveau] attendues')
    pairs = [[str(x) for x in p][:2] for p in pairs if isinstance(p, list)]
    ext = body.get('extend_volume') or None
    r = agent.http('storage.expand', {'kind': kind, 'name': name, 'pairs': pairs,
                                      'extend_volume': str(ext) if ext else None}, actor(u), timeout=300)
    db.audit(actor(u), ip(request), 'storage.expand', name, {'disques': pairs, 'volume': ext, 'assistant': r['id']})
    return r


@router.post('/api/storage/maintenance/{oid}/cancel')
def storage_cancel(oid: str, request: Request, u: User = Depends(need('admin'))):
    r = agent.http('storage.cancel', {'id': oid}, actor(u))
    db.audit(actor(u), ip(request), 'storage.cancel', r['target'], {'assistant': oid})
    return r


@router.post('/api/storage/maintenance/{oid}/ack')
def storage_ack(oid: str, request: Request, u: User = Depends(need('admin'))):
    r = agent.http('storage.ack', {'id': oid}, actor(u))
    db.audit(actor(u), ip(request), 'storage.ack', r['target'], {'assistant': oid})
    return r


@router.get('/api/storage/jobs')
def storage_jobs(u: User = Depends(need('reader'))):
    return agent.http('storage.jobs', timeout=30)


@router.post('/api/storage/jobs/{name}/run')
def storage_job_run(name: str, request: Request, u: User = Depends(need('admin'))):
    r = agent.http('job.run', {'name': name}, actor(u), timeout=120)
    db.audit(actor(u), ip(request), 'storage.job.run', name, {'résultat': r['state'], 'détail': r['detail']},
             result=r['state'])
    return r


@router.get('/api/storage/user-quotas')
def storage_user_quotas(u: User = Depends(need('reader'))):
    return agent.http('storage.user_quotas', timeout=60)
# ---------------------------------------------------------------------------------------------- stockage objet S3
@router.get('/api/s3')
def s3_get(u: User = Depends(need('reader'))):
    return {'service': agent.http('s3.status'), 'tls': agent.http('tls.info')}


@router.post('/api/s3/keys')
def s3_key_new(request: Request, u: User = Depends(need('admin'))):
    """Nouvelle clé d'accès : le secret n'est renvoyé qu'une fois (stocké chiffré sur la machine)."""
    r = agent.http('s3.key_new', {}, actor(u))
    db.audit(actor(u), ip(request), 's3.key', r['access_key'])
    return r


# ---------------------------------------------------------------------------------------------- réplication
@router.get('/api/repl')
def repl_get(u: User = Depends(need('reader'))):
    return agent.http('repl.status', timeout=60)


@router.post('/api/repl/jeton')
def repl_jeton(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    """Cible : jeton d'appairage à usage unique (1 h) à coller sur le kstore source."""
    auth.require_reauth(u, body.get('totp'), jetons=False)
    r = agent.http('repl.jeton', {}, actor(u))
    db.audit(actor(u), ip(request), 'repl.jeton', '')
    return r


_APPAIRAGES: dict[str, list[float]] = {}


@router.post('/api/repl/appairer')
def repl_appairer(request: Request, body: dict = Body(...)):
    """Cible, sans session : une source présente le secret d'un jeton et sa clé publique (10 essais / min / adresse)."""
    a = ip(request)
    now = time.time()
    t = [x for x in _APPAIRAGES.get(a, []) if now - x < 60]
    if len(t) >= 10:
        raise HTTPException(429, 'trop de tentatives')
    _APPAIRAGES[a] = t + [now]
    autres = body.get('autres') or []
    if not isinstance(autres, list):
        raise HTTPException(400, 'adresses de la source : liste attendue')
    r = agent.http('repl.accepter', {'secret': str(body.get('secret', ''))[:64], 'source': str(body.get('source', ''))[:63],
                                     'key': str(body.get('key', ''))[:200], 'ip': a,
                                     'autres': [str(x)[:64] for x in autres[:8]]})
    db.audit(f'source {str(body.get("source", ""))[:63]}', a, 'repl.appairage', 'accepté')
    return r


def _https_epingle(adresse: str, empreinte: str, chemin: str, corps: dict, timeout: int = 20) -> dict:
    """POST JSON vers l'API d'un autre kstore ; le certificat présenté doit avoir l'empreinte SHA-256 du jeton
    (certificat autosigné : pas d'autorité, l'empreinte épinglée fait foi). Rien n'est envoyé avant ce contrôle."""
    import hashlib
    import http.client
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    c = http.client.HTTPSConnection(adresse, 443, timeout=timeout, context=ctx)
    try:
        c.connect()
        der = c.sock.getpeercert(binary_form=True)
        if not der or not secrets.compare_digest(hashlib.sha256(der).hexdigest(), empreinte):
            raise HTTPException(502, f'{adresse} : certificat différent de celui du jeton (empreinte)')
        c.request('POST', chemin, json.dumps(corps), {'Content-Type': 'application/json'})
        r = c.getresponse()
        data = r.read(65536)
        try:
            d = json.loads(data or b'null')
        except ValueError:
            d = None
        if r.status != 200:
            raise HTTPException(502, f'{adresse} : {(d or {}).get("detail") if isinstance(d, dict) else r.status}')
        return d
    except OSError as e:
        raise HTTPException(502, f'{adresse} injoignable : {e}')
    finally:
        c.close()


@router.post('/api/repl/cibles')
def repl_cible_ajout(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Source : appairage avec une cible à partir de son jeton (adresse du jeton ou adresse saisie)."""
    auth.require_reauth(u, body.get('totp'), jetons=False)      # copie des volumes vers une autre machine
    nom = str(body.get('nom', ''))
    if not re.fullmatch(r'[a-z][a-z0-9-]{0,30}', nom):
        raise HTTPException(400, 'nom de la cible : minuscules, chiffres, tirets')
    from ..agent.repl import lire_jeton
    from ..agent.plan import PlanError
    try:
        j = lire_jeton(str(body.get('jeton', '')))
    except PlanError as e:
        raise HTTPException(400, str(e))
    adresses = [str(body['adresse']).strip()] if body.get('adresse') else j['a']
    if not adresses:
        raise HTTPException(400, 'adresse de la cible : à saisir (le jeton n\'en contient pas)')
    cle = agent.http('repl.pubkey', {}, actor(u))
    # haute disponibilité (V1, 1.7.1) : la cible autorise aussi les autres nœuds du cluster (celui qui sert le volume
    # réplique, il change à une bascule)
    autres = agent.http('repl.adresses_source')
    erreurs = []
    for adr in adresses[:8]:
        try:
            r = _https_epingle(adr, j['f'], '/api/repl/appairer',
                               {'secret': j['s'], 'source': socket.gethostname(), 'key': cle, 'autres': autres})
        except HTTPException as e:
            erreurs.append(str(e.detail))
            continue
        c = agent.http('repl.cible_ajout', {'nom': nom, 'host': adr, 'port': j['p'], 'host_key': r['host_key'],
                                            'remote': r['name']}, actor(u))
        db.audit(actor(u), ip(request), 'repl.cible', nom, {'host': adr, 'remote': r['name']})
        return c
    raise HTTPException(502, 'appairage impossible : ' + ' ; '.join(erreurs))


@router.delete('/api/repl/cibles/{nom}')
def repl_cible_retirer(nom: str, request: Request, u: User = Depends(need('admin'))):
    r = agent.http('repl.cible_retirer', {'nom': nom}, actor(u))
    db.audit(actor(u), ip(request), 'repl.cible.retrait', nom)
    return r


@router.post('/api/repl/cibles/{nom}/test')
def repl_cible_test(nom: str, u: User = Depends(need('admin'))):
    return agent.http('repl.cible_test', {'nom': nom}, actor(u), timeout=60)


@router.post('/api/repl/sources/{nom}/retirer')
def repl_source_retirer(nom: str, request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    auth.require_reauth(u, body.get('totp'))
    r = agent.http('repl.source_retirer', {'nom': nom}, actor(u))
    db.audit(actor(u), ip(request), 'repl.source.retrait', nom)
    return r


@router.post('/api/repl/jobs/{job}/lancer')
def repl_lancer(job: str, request: Request, u: User = Depends(need('operator'))):
    r = agent.http('repl.lancer', {'job': job}, actor(u))
    db.audit(actor(u), ip(request), 'repl.lancer', job)
    return r


@router.get('/api/repl/jobs/{job}/versions')
def repl_versions(job: str, u: User = Depends(need('reader'))):
    return agent.http('repl.versions', {'job': job}, timeout=60)


@router.post('/api/repl/jobs/{job}/restaurer')
def repl_restaurer(job: str, request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Restauration depuis la cible : dans un nouveau dossier du volume, ou à la place de son contenu (« ecraser » :
    destructif, saisir le nom du volume)."""
    mode = str(body.get('mode', 'dossier'))
    version = str(body.get('version', ''))
    if mode == 'ecraser':
        vol = next((r['volume'] for r in DesiredState.model_validate(_current_desired()).model_dump()['replications']
                    if r['name'] == job), None)
        if not vol or body.get('confirm') != vol:
            raise HTTPException(400, 'confirmation : saisir le nom du volume')
    auth.require_reauth(u, body.get('totp'))
    r = agent.http('repl.restaurer', {'job': job, 'version': version, 'mode': mode}, actor(u))
    db.audit(actor(u), ip(request), 'repl.restaurer', job, {'version': version, 'mode': mode})
    return r


@router.post('/api/secrets/chap')
def chap(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    ref, val = str(body.get('ref', '')), str(body.get('value', ''))
    if not 12 <= len(val) <= 16 or not re.fullmatch(r'[\x21-\x7e]+', val):
        raise HTTPException(400, 'secret CHAP : 12 à 16 caractères imprimables (exigence iSCSI)')
    agent.http('secret.set', {'ref': ref, 'value': val}, actor(u))
    db.audit(actor(u), ip(request), 'secret.chap', ref)
    return {'ok': True}


@router.post('/api/users/{name}/password')
def user_password(name: str, request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    pw = str(body.get('password', ''))
    if len(pw) < 8:
        raise HTTPException(400, 'mot de passe : 8 caractères minimum')
    agent.http('user.password', {'name': name, 'password': pw}, actor(u))
    db.audit(actor(u), ip(request), 'user.password', name)
    return {'ok': True}


# ============================================================================================== annuaire
@router.get('/api/directory')
def directory(u: User = Depends(need('reader'))):
    return agent.http('ad.status')


@router.post('/api/directory/checks')
def directory_checks(body: dict = Body(...), u: User = Depends(need('admin'))):
    return agent.http('ad.checks', {'realm': str(body.get('realm', ''))}, actor(u), timeout=120)


@router.post('/api/directory/join')
def directory_join(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    args = {'realm': str(body.get('realm', '')), 'user': str(body.get('user', '')),
            'password': str(body.get('password', '')), 'ou': body.get('ou') or None}
    a = actor(u)
    jid = agent.job('ad.join', a, lambda log: agent.call('ad.join', args, a, on_log=log, timeout=600),
                    lambda j: db.audit(a, ip(request), 'ad.join', args['realm'], {'user': args['user']},
                                       result=j['state']))
    return {'job': jid}


@router.post('/api/directory/leave')
def directory_leave(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    auth.require_reauth(u, body.get('totp'))
    args = {'user': body.get('user') or None, 'password': body.get('password') or None}
    a = actor(u)
    jid = agent.job('ad.leave', a, lambda log: agent.call('ad.leave', args, a, on_log=log, timeout=600),
                    lambda j: db.audit(a, ip(request), 'ad.leave', '', result=j['state']))
    return {'job': jid}


@router.get('/api/principals')
def principals(q: str = '', u: User = Depends(need('reader'))):
    return agent.http('principals', {'prefix': q[:64]})


@router.get('/api/sessions')
def sessions(u: User = Depends(need('reader'))):
    return {'smb': agent.call('smb.status'), 'nfs': agent.call('nfs.clients'),
            'iscsi': agent.http('iscsi.observe')}


# ============================================================================================== réseau
@router.get('/api/network')
def network(u: User = Depends(need('reader'))):
    return agent.http('net.observe')


@router.post('/api/network/try')
def network_try(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    r = agent.http('net.try', {'config': body.get('config'), 'timeout': int(body.get('timeout', 120))}, actor(u),
                   timeout=180)
    db.audit(actor(u), ip(request), 'network.try', '', body.get('config'))
    return r


@router.post('/api/network/confirm')
def network_confirm(request: Request, u: User = Depends(need('admin'))):
    r = agent.http('net.confirm', actor=actor(u))
    db.audit(actor(u), ip(request), 'network.confirm', '', r)
    return r


@router.post('/api/network/rollback')
def network_rollback(request: Request, u: User = Depends(need('admin'))):
    agent.http('net.rollback', actor=actor(u), timeout=180)
    db.audit(actor(u), ip(request), 'network.rollback', '')
    return {'ok': True}


# ============================================================================================== services / système
@router.get('/api/services')
def services(u: User = Depends(need('reader'))):
    return agent.http('services')


@router.post('/api/services/action')
def service_action(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    unit, act = str(body.get('unit', '')), str(body.get('action', ''))
    agent.http('service.action', {'unit': unit, 'action': act}, actor(u), timeout=180)
    db.audit(actor(u), ip(request), 'service.' + act, unit)
    return {'ok': True}


@router.get('/api/host')
def host(u: User = Depends(need('reader'))):
    return agent.http('host.info')


@router.put('/api/host')
def host_set(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    return _poser_machine(body, actor(u), ip(request))


def _poser_machine(body: dict, qui: str, adresse: str) -> dict:
    args = {k: body.get(k) for k in ('hostname', 'timezone', 'ntp') if k in body}
    agent.http('host.set', args, qui)
    db.audit(qui, adresse, 'host.set', '', args)
    return {'ok': True}


@router.post('/api/reboot')
def reboot(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    if body.get('confirm') != socket.gethostname():
        raise HTTPException(400, 'confirmation : saisir le nom de la machine')
    auth.require_reauth(u, body.get('totp'))
    db.audit(actor(u), ip(request), 'reboot', socket.gethostname())
    agent.http('reboot', actor=actor(u))
    return {'ok': True}


@router.get('/api/tls')
def tls(u: User = Depends(need('reader'))):
    return agent.http('tls.info')


@router.post('/api/tls')
async def tls_install(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Pose le certificat (moteur root) puis le recharge à chaud dans le contexte TLS d'uvicorn : pas de redémarrage,
    les connexions ouvertes (onglets) gardent l'ancien certificat, les nouvelles reçoivent le nouveau (bug 2, 1.7.1).
    Ré-authentification : qui tient le certificat lit les mots de passe saisis dans l'interface."""
    await run_in_threadpool(auth.require_reauth, u, body.get('totp'), False)
    await run_in_threadpool(agent.http, 'tls.install', {'cert': str(body.get('cert', '')), 'key': str(body.get('key', ''))},
                            actor(u))
    await run_in_threadpool(db.audit, actor(u), ip(request), 'tls.install', '')
    return _tls_appliquer()


@router.post('/api/tls/selfsigned')
async def tls_self(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    """Régénère l'autosigné et le recharge à chaud ; la réponse part toujours (bug 3, 1.7.1 : l'ancien code
    redémarrait kstore-api depuis la requête elle-même, connexion coupée sans réponse)."""
    await run_in_threadpool(auth.require_reauth, u, body.get('totp'), False)
    await run_in_threadpool(agent.http, 'tls.selfsigned', {'force': True}, actor(u))
    await run_in_threadpool(db.audit, actor(u), ip(request), 'tls.selfsigned', '')
    return _tls_appliquer()


TLS_CERT, TLS_KEY = '/etc/kstore/tls/cert.pem', '/etc/kstore/tls/key.pem'
_tls_ctx: dict = {}            # contexte TLS du serveur uvicorn (rempli par run())


def tls_recharger(certfile: str = TLS_CERT, keyfile: str = TLS_KEY) -> bool:
    """Recharge le certificat dans le contexte TLS vivant (SSLContext.load_cert_chain, doc Python ssl) : chaque
    nouvelle poignée de main l'utilise, sans redémarrer. La paire est d'abord chargée dans un contexte neuf : un
    fichier illisible ou incohérent ne touche pas le contexte en service. Appelé dans la boucle d'événements
    (fonctions async) : aucune poignée de main en cours de création pendant le changement. Faux si uvicorn n'a pas
    été lancé par run() (tests)."""
    import ssl
    ctx = _tls_ctx.get('ssl')
    if ctx is None:
        return False
    essai = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    essai.load_cert_chain(certfile, keyfile)
    ctx.load_cert_chain(certfile, keyfile)
    return True


def _tls_appliquer() -> JSONResponse:
    try:
        if tls_recharger():
            return JSONResponse({'ok': True, 'reloaded': True,
                                 'message': 'certificat en service ; les nouvelles connexions le reçoivent'})
    except (OSError, ValueError) as e:            # ssl.SSLError est un OSError
        print(f'kstore-api : rechargement TLS impossible ({e}) : redémarrage après la réponse', flush=True)
    # repli : redémarrage différé par le moteur (systemd-run, hors de ce processus), après l'envoi de la réponse
    return JSONResponse({'ok': True, 'reloaded': False, 'message': 'l\'API redémarre dans 2 s avec le nouveau certificat'},
                        background=BackgroundTask(agent.http, 'service.action',
                                                  {'unit': 'kstore-api.service', 'action': 'restart'}, 'tls'))


# ============================================================================================== mises à jour
@router.get('/api/updates')
def updates_get(u: User = Depends(need('reader'))):
    lst = agent.http('updates.list', timeout=300)
    return {'apt': lst, 'last_check': updates.last_check(),
            'kstore': agent.http('selfupdate.status'), 'source': updates.cfg()}


@router.get('/api/updates/last')
def updates_last(u: User = Depends(need('reader'))):
    """Dernière vérification seulement (léger : indicateur de la barre du haut, sans relire apt)."""
    return updates.last_check()


@router.post('/api/updates/check')
def updates_check(request: Request, u: User = Depends(need('admin'))):
    a = actor(u)
    return {'job': agent.job('updates.check', a, lambda log: updates.check_all(log))}


@router.post('/api/updates/apply')
def updates_apply(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    pk = [str(p) for p in body.get('packages') or []][:500]
    a = actor(u)
    jid = agent.job('updates.apply', a,
                    lambda log: (agent.call('updates.upgrade', {'packages': pk or None}, a, on_log=log, timeout=7200),
                                 agent.call('updates.list', timeout=300))[1],
                    lambda j: db.audit(a, ip(request), 'updates.apply', ','.join(pk) or 'tout', result=j['state']))
    return {'job': jid}


@router.post('/api/updates/hold')
def updates_hold(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    agent.http('updates.hold', {'package': str(body.get('package', '')), 'hold': bool(body.get('hold'))}, actor(u))
    db.audit(actor(u), ip(request), 'updates.hold', str(body.get('package')), {'hold': bool(body.get('hold'))})
    return {'ok': True}


@router.get('/api/updates/changelog')
def updates_changelog(package: str, u: User = Depends(need('reader'))):
    return {'text': agent.http('updates.changelog', {'package': package}, timeout=150)}


@router.post('/api/updates/kstore')
def kstore_update(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    """Installation Debian classique : paquet de la source réglée, installé par root. {totp} : mot de passe d'un administrateur,
    revérifié par le moteur ; jeton d'API refusé."""
    from .. import socle_kstore
    if socle_kstore.actif():
        # 1.9.5 : l'interface lance la mise à jour par image (POST /api/socle/maj, nom de la machine + TOTP) ; un client
        # qui appelle encore cette route reçoit le chemin à suivre au lieu d'une tâche vouée à l'échec
        raise HTTPException(409, 'système immuable : la mise à jour de kstore se fait par image (POST /api/socle/maj, '
                                 'bouton « Mettre à jour kstore » ou page Système immuable)')
    conf = auth.confirmation_root(u, body, socket.gethostname())[1]
    a = actor(u)

    def fn(log):
        cur = agent.call('selfupdate.status').get('installed')
        chk = updates.kstore_check(cur)
        if not chk.get('ok'):
            raise RuntimeError(chk.get('error'))
        if not chk.get('available'):
            raise RuntimeError(f'aucune version plus récente que {cur}')
        if not chk['latest'].get('deb_url'):
            raise RuntimeError(f"kstore {chk['latest']['version']} est publié sans paquet .deb (ISO, OVA et image "
                               'seulement) : installer le système immuable')
        path, sha = updates.kstore_download(chk['latest'], log)
        r = agent.call('selfupdate.start', {'path': path, 'sha256': sha, 'confirmation': conf}, a, on_log=log)
        log(f"mise à jour lancée ({r['unit']}) : {r['from']} → {r['to']} ; l'interface va redémarrer")
        return r
    jid = agent.job('kstore.update', a, fn, lambda j: db.audit(a, ip(request), 'kstore.update', '',
                                                                j['result'], result=j['state']))
    return {'job': jid}


@router.post('/api/updates/kstore/upload')
async def kstore_upload(request: Request, file: UploadFile = File(...), totp: str = Form(default=''),
                        compte_local: str = Form(default=''), secret_local: str = Form(default=''),
                        u: User = Depends(need('admin'))):
    """Envoi d'un .deb kstore depuis la page (sans source réseau) : contrôle puis installation avec retour arrière.
    Paquet installé par root : mot de passe d'un administrateur, revérifié par le moteur, jamais un jeton d'API (revue de sécurité
    1.9.1, E1-B4)."""
    conf = await run_in_threadpool(lambda: auth.confirmation_root(
        u, {'totp': totp or None, 'compte_local': compte_local, 'secret_local': secret_local}, socket.gethostname())[1])
    a = actor(u)

    def morceaux():
        while True:
            b = file.file.read(1 << 20)
            if not b:
                return
            yield b
    try:
        info = await run_in_threadpool(updates.store_upload, file.filename, morceaux())
    except ValueError as e:
        raise HTTPException(400, str(e))

    def fn(log):
        log(f"paquet reçu : kstore {info['version']} ({info['size']} octets, SHA-256 {info['sha256'][:16]}…)")
        r = agent.call('selfupdate.start', {'path': info['path'], 'sha256': info['sha256'], 'confirmation': conf}, a, on_log=log)
        log(f"mise à jour lancée ({r['unit']}) : {r['from']} → {r['to']} ; l'interface va redémarrer")
        return r
    jid = agent.job('kstore.update', a, fn, lambda j: db.audit(a, ip(request), 'kstore.update.upload', info['version'],
                                                                j['result'], result=j['state']))
    return {'job': jid, 'version': info['version']}


@router.get('/api/updates/kstore')
def kstore_update_status(u: User = Depends(need('reader'))):
    return agent.http('selfupdate.status')


# ============================================================================================== clé USB (images A/B)
@router.get('/api/usb')
def usb_status(u: User = Depends(need('reader'))):
    return agent.http('usb.status')


@router.post('/api/usb/save')
def usb_save(request: Request, u: User = Depends(need('admin'))):
    r = agent.http('usb.save', actor=actor(u), timeout=120)
    db.audit(actor(u), ip(request), 'usb.save', '', r)
    return r


@router.post('/api/usb/basculer')
def usb_basculer(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Retour manuel à l'image de l'autre emplacement : essai au redémarrage (immédiat), retour automatique si elle
    ne démarre pas. Confirmation par le nom de la machine et le mot de passe d'un administrateur, revérifiée par le moteur root."""
    if body.get('confirm') != socket.gethostname():
        raise HTTPException(400, 'confirmation : saisir le nom de la machine')
    conf = auth.confirmation_root(u, body, socket.gethostname())[1]       # change le système démarré (revue 1.9.1, X3-B1)
    vers = str(body.get('slot', ''))
    if vers not in ('a', 'b'):
        raise HTTPException(400, 'emplacement a ou b')
    r = agent.http('usb.basculer', {'slot': vers, 'confirmation': conf}, actor(u), timeout=120)
    db.audit(actor(u), ip(request), 'usb.basculer', vers, r)
    agent.http('reboot', actor=actor(u))
    return r


@router.put('/api/updates/source')
def updates_source(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """D'où vient le paquet que root installera : {source, github_repo, http_url, gitlab_url, project, interval_h, auto_check, token?, totp}.
    Ré-authentification, jamais un jeton d'API ; https exigé. Une adresse http déjà enregistrée reste acceptée, avec un
    avertissement ; aucune nouvelle."""
    auth.require_reauth(u, body.get('totp'), jetons=False)
    c = updates.cfg()
    url = str(body.get('gitlab_url', c['gitlab_url']))
    proj = str(body.get('project', c['project']))
    src = str(body.get('source', c['source']))
    hurl = str(body.get('http_url', c['http_url'])).rstrip('/')
    repo = str(body.get('github_repo', c.get('github_repo') or updates.GITHUB_REPO)).strip() or updates.GITHUB_REPO
    URL = r'https?://[A-Za-z0-9.:\[\]-]+(/[A-Za-z0-9._~/-]*)?'
    if src not in updates.SOURCES or (url and not re.fullmatch(URL, url)) \
            or (proj and not re.fullmatch(r'[A-Za-z0-9._/-]{1,200}', proj)) \
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}', repo) \
            or (hurl and not re.fullmatch(URL, hurl)) or (src == 'http' and not hurl) \
            or (src == 'gitlab' and not (url and proj)):
        raise HTTPException(400, 'source, URL ou projet invalide')
    adresse, d_avant = {'http': (hurl, c['http_url']), 'gitlab': (url, c['gitlab_url'])}.get(src, ('', ''))
    en_clair = adresse.startswith('http://')
    if en_clair and (src, adresse) != (c['source'], d_avant):
        raise HTTPException(400, 'adresse https exigée : le contenu d\'une source http peut être remplacé en route')
    # jeton enregistré pour cette adresse : jamais envoyé à une autre (à ressaisir quand la source change)
    cible = {'gitlab': (url, proj), 'http': (hurl,), 'github': (repo,)}
    avant = {'gitlab': (c['gitlab_url'], c['project']), 'http': (c['http_url'],), 'github': (c.get('github_repo') or updates.GITHUB_REPO,)}
    ailleurs = src != c['source'] or cible.get(src) != avant.get(src)
    c.update(source=src, http_url=hurl, gitlab_url=url, project=proj, github_repo=repo, interval_h=max(1, min(168, int(body.get('interval_h', c['interval_h'])))),
             auto_check=bool(body.get('auto_check', c['auto_check'])))
    db.set_setting('updates', c)
    if body.get('token'):
        db.write_secret('update-token', str(body['token'])[:200])
    elif body.get('token_clear') or ailleurs:
        db.delete_secret('update-token')
    db.audit(actor(u), ip(request), 'updates.source', src, {k: v for k, v in c.items()})
    return {**c, **({'avertissement': 'Source en http : le paquet peut être remplacé en route. Passer à une adresse https.'} if en_clair else {})}


# ============================================================================================== accès (OIDC, jetons)
@router.get('/api/access')
def access_get(request: Request, u: User = Depends(need('admin'))):
    """Accès au format d'avant (kastel, scripts) ; la page de l'interface lit /api/v1/access/*."""
    a = administration.courant.acces
    o, d = a.oidc_cfg(), a.ad_cfg()

    def roles(c):
        return {'admin': c['groupes_admin'], 'operator': c['groupes_operateur'], 'reader': c['groupes_lecture']}

    def entier(v):
        return int(v) if v else None
    jetons = [{'id': t['id'], 'name': t['nom'], 'role': t['role'], 'created': entier(t['cree']), 'expires': entier(t['expire']),
               'last_used': entier(t['dernier']), 'actor': t['cree_par']} for t in a.lister_jetons()]
    jetons += [dict(t, role=auth.ROLE_VSPHERE, last_used=entier(max(t['last_used'] or 0, a._vus.get(t['id'], 0)))) for t in
               db.q('SELECT id, name, created, expires, last_used, actor FROM jeton_vsphere')]
    return {'oidc': {'enabled': o['actif'], 'issuer': o['emetteur'], 'client_id': o['client_id'], 'groups_claim': o['claim_groupes'],
                     'username_claim': o['claim_utilisateur'], 'scopes': o['portees'], 'roles': roles(o),
                     'public_url': o['url_publique']},
            'secret_set': bool(a.lire_secret('oidc-client-secret')),
            'redirect_uri': a.base_publique(o, request.headers, str(request.url)) + '/auth/callback',
            'ad': {'enabled': d['actif'], 'servers': d['serveurs'], 'starttls': d['starttls'], 'verify_tls': d['verifier_tls'],
                   'ca_pem': d['ca_pem'], 'base_dn': d['base_dn'], 'bind_dn': d['compte_liaison'],
                   'user_attr': d['attribut_utilisateur'], 'roles': roles(d)},
            'ad_secret_set': bool(a.lire_secret('ad-liaison')),
            'local_admins': [{'username': c['utilisateur'], 'created': entier(c['cree']), 'last_login': entier(c['derniere_connexion']),
                              'totp': c['totp']} for c in a.lister_locaux() if c['role'] == 'admin'],
            'tokens': sorted(jetons, key=lambda t: t['created'] or 0, reverse=True)}


@router.post('/api/access/oidc/test')
def access_oidc_test(u: User = Depends(need('admin'))):
    return {'ok': True, **administration.courant.acces.oidc_tester()}


@router.post('/api/access/ad/test')
def access_ad_test(body: dict = Body(default={}), u: User = Depends(need('admin'))):
    return administration.courant.acces.ad_tester(str(body.get('username') or '') or None, str(body.get('password') or ''))


@router.get('/api/v1/access/vsphere')
def jetons_vsphere(u: User = Depends(need('admin'))):
    """Jetons du plugin vCenter, limités à /api/v1/vsphere/* : liste à part de celle des jetons du socle."""
    a = administration.courant.acces
    return [dict(t, last_used=int(max(t['last_used'] or 0, a._vus.get(t['id'], 0))) or None) for t in
            db.q('SELECT id, name, created, expires, last_used, actor FROM jeton_vsphere ORDER BY created DESC')]


@router.post('/api/access/tokens')
def token_new(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    name = str(body.get('name', ''))
    role = str(body.get('role', 'reader'))
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{1,40}', name) or role not in auth.ROLES_JETON:
        raise HTTPException(400, 'nom (minuscules) ou rôle invalide')
    jours = body.get('days', 90)
    if isinstance(jours, bool) or not isinstance(jours, int):
        raise HTTPException(400, 'durée du jeton : nombre de jours')
    jours = max(1, min(730, jours))
    a = administration.courant.acces
    if role != 'reader' and (role == 'admin' or u.source == 'token' or body.get('totp') or not auth.session_recente(u)):
        # jeton qui agit : une personne qui vient de prouver son identité, jamais un autre jeton ni un cookie seul
        auth.require_reauth(u, body.get('totp'), jetons=False)
    if role == auth.ROLE_VSPHERE:
        tok = a.creer_jeton_vsphere(actor(u), name, jours)
    else:
        tok = a.creer_jeton(u.ident, name, role, jours)['valeur']
    db.audit(actor(u), ip(request), 'token.create', name, {'role': role})
    return {'token': tok}


@router.delete('/api/access/tokens/{tid}')
def token_del(tid: str, request: Request, u: User = Depends(need('admin'))):
    administration.courant.acces.retirer_jeton(tid)
    db.audit(actor(u), ip(request), 'token.delete', tid)
    return {'ok': True}


# ============================================================================================== configuration
@router.post('/api/config/export')
def config_export(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    # le fichier porte les secrets (TOTP, empreintes, CHAP) : ré-authentification (revue de sécurité 1.9.1, E1-B1)
    auth.require_reauth(u, body.get('totp'), jetons=False)
    try:
        doc = backup.export(str(body.get('passphrase', '')), _current_desired())
    except ValueError as e:
        raise HTTPException(400, str(e))
    db.audit(actor(u), ip(request), 'config.export', '')
    name = f"kstore-config-{socket.gethostname()}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    return JSONResponse(doc, headers={'Content-Disposition': f'attachment; filename="{name}"'})


@router.post('/api/config/import')
def config_import(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    # réécrit comptes, TOTP, Keycloak et AD : mot de passe d'un administrateur (revue de sécurité 1.9.1, E1-B5), transmis à root
    preuve = auth.preuve_admin(u, body)
    try:
        loaded = backup.load(body.get('document') or {}, str(body.get('passphrase', '')))
    except (ValueError, KeyError, ValidationError) as e:
        raise HTTPException(400, f'import refusé : {e}')
    backup.restore(loaded, preuve)
    db.audit(actor(u), ip(request), 'config.import', '', {'volumes': len(loaded['desired'].volumes)})
    return {'desired': loaded['desired'].model_dump(),
            'plan': agent.http('plan', {'desired': loaded['desired'].model_dump()}, actor(u), timeout=300)}


# ============================================================================================== fichier de configuration (1.7.0)
def _cfg_lire(body: dict):
    """Texte YAML/JSON + phrase de passe facultative → (config, secrets déchiffrés) ; 400 avec le détail sinon."""
    from .. import configfile as cf
    text = body.get('text')
    if not isinstance(text, str) or not text.strip():
        raise HTTPException(400, 'fichier de configuration vide')
    try:
        cfg = cf.load(text)
        sec = cf.decrypt_secrets(cfg.secrets, str(body.get('passphrase') or '') or None)
    except cf.ConfigError as e:
        raise HTTPException(400, str(e))
    return cfg, sec


def _cfg_call(u: User):
    a = actor(u)
    return lambda op, args=None, timeout=120: agent.call(op, args, a, timeout=timeout)


@router.get('/api/config/file/schema')
def config_file_schema(u: User = Depends(need('reader'))):
    from .. import configfile as cf
    return cf.json_schema()


@router.post('/api/config/file/export')
def config_file_export(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    """Export de la configuration courante (YAML). Phrase de passe : secrets chiffrés inclus ; sans : secrets exclus."""
    from .. import configfile as cf
    from . import cfgfile
    pp = str(body.get('passphrase') or '')
    if pp:
        # secrets chiffrés inclus : ré-authentification (revue de sécurité 1.9.1, E1-B1)
        auth.require_reauth(u, body.get('totp'), jetons=False)
    try:
        text = cfgfile.export(_cfg_call(u), _current_desired(), pp or None)
    except cf.ConfigError as e:
        raise HTTPException(400, str(e))
    db.audit(actor(u), ip(request), 'config.file.export', '', {'secrets': 'chiffrés' if pp else 'exclus'})
    name = f"kstore-config-{socket.gethostname()}-{time.strftime('%Y%m%d-%H%M%S')}.yaml"
    return Response(text, media_type='application/yaml; charset=utf-8',
                    headers={'Content-Disposition': f'attachment; filename="{name}"'})


@router.post('/api/config/file/preview')
def config_file_preview(body: dict = Body(...), u: User = Depends(need('admin'))):
    """Validation + différences par section avec la machine (rien n'est modifié)."""
    from . import cfgfile
    cfg, sec = _cfg_lire(body)
    r = cfgfile.preview(cfg, sec, _cfg_call(u), _current_desired())
    if cfg.storage:
        r['storage_desired'] = cfg.storage.model_dump()
    return r


@router.post('/api/config/file/apply')
def config_file_apply(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Applique les sections choisies (confirmation : nom de la machine + TOTP). Le stockage n'est pas appliqué ici :
    l'interface enchaîne sur le plan habituel (POST /api/plan puis /api/apply) avec l'état désiré du fichier."""
    from . import cfgfile
    if body.get('confirm') != socket.gethostname():
        raise HTTPException(400, 'confirmation : saisir le nom de la machine')
    preuve = auth.preuve_admin(u, body)
    cfg, sec = _cfg_lire(body)
    sections = [s for s in body.get('sections') or [] if s in cfgfile.TITRES and s != 'storage']
    if not sections:
        raise HTTPException(400, 'aucune section choisie')
    a = actor(u)
    call = _cfg_call(u)

    def fn(log):
        return {'sections': cfgfile.apply(cfg, sec, sections, call, a, log=log, preuve=preuve)}

    def done(j):
        res = (j['result'] or {}).get('sections') or []
        ok = j['state'] == 'done' and all(x['ok'] for x in res)
        db.audit(a, ip(request), 'config.file.apply', ', '.join(sections),
                 {'source': (cfg.meta.source_host if cfg.meta else None), 'resultats': res},
                 result='ok' if ok else 'partiel')
    return {'job': agent.job('config.file', a, fn, done)}


@router.get('/api/config/firstboot')
def config_firstboot(u: User = Depends(need('reader'))):
    """Compte rendu de la lecture du fichier de configuration au premier démarrage (kstore-ctl firstboot)."""
    from .. import firstconfig
    try:
        with open(firstconfig.REPORT, encoding='utf-8') as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {'found': False}


# ============================================================================================== journaux
@router.post('/api/support/bundle')
def support_bundle(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    """Paquet de logs de support (.tar.gz, secrets masqués), construit par le moteur root, effacé après envoi."""
    pair = body.get('pair') is True
    chemin = pont.support(pair, actor(u))
    nom = os.path.basename(chemin)
    db.audit(actor(u), ip(request), 'support.bundle', nom, {'pair': pair, 'taille': os.path.getsize(chemin)})
    return FileResponse(chemin, media_type='application/gzip', filename=nom,
                        background=BackgroundTask(lambda: os.path.exists(chemin) and os.unlink(chemin)))


@router.get('/api/syslog')
def syslog_status(u: User = Depends(need('reader'))):
    return agent.http('syslog.status')


@router.post('/api/syslog/test')
def syslog_test(request: Request, u: User = Depends(need('admin'))):
    r = agent.http('syslog.test', actor=actor(u))
    db.audit(actor(u), ip(request), 'syslog.test', r.get('cible', ''))
    return r


# ============================================================================================== matériel (QNAP)
@router.get('/api/materiel')
def materiel_status(u: User = Depends(need('reader'))):
    """Façade QNAP TS-x59 Pro : écran, voyants, ventilateur, températures, réglages (service kstore-hw)."""
    return agent.http('hw.status')


@router.put('/api/materiel')
def materiel_set(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    r = agent.http('hw.set', {'reglages': body.get('reglages') or {}}, actor(u))
    db.audit(actor(u), ip(request), 'materiel.set', 'reglages', r)
    return r


# ============================================================================================== audit
@router.get('/api/audit')
def audit(u: User = Depends(need('reader')), limit: int = Query(200, le=2000), before: int | None = None):
    return db.audit_lignes(limit, before)


@router.get('/api/audit/verify')
def audit_verify(u: User = Depends(need('reader'))):
    return db.audit_verify()


# ============================================================================================== application
def creer() -> FastAPI:
    """Application de l'API pour la base en place (db.DB) : routes de kstore d'abord, puis celles du socle commun."""
    api = FastAPI(title='kstore', version=__version__, docs_url='/api/docs', openapi_url='/api/openapi.json', redoc_url=None,
                  lifespan=_vie)
    routeurs = (alertes.router, vsphere.router, appbackup.router, acces.router, socle.router, majcluster.router, router)
    for r in routeurs:
        api.include_router(r)
    # lues dans les routeurs : selon sa version, FastAPI ne les recopie pas toutes dans api.routes
    a = administration.Administration([x for r in routeurs for x in r.routes])
    # fichiers et textes de plus de 1 Mio (ksocle.corps) : plafond de la requête entière, chaque route garde le sien par fichier
    a.envois.update({'/api/v1/appbackup/upload': appbackup.MAX_ENVOI + (1 << 20), '/api/v1/setup/appbackup/upload': appbackup.MAX_ENVOI + (1 << 20),
                     '/api/updates/kstore/upload': 201 << 20, '/api/socle/maj/envoi': socle.MAJ_FICHIERS_MAX * socle.MAJ_TAILLE_MAX,
                     **dict.fromkeys(('/api/config/import', '/api/config/file/preview', '/api/config/file/apply', '/api/plan', '/api/apply'),
                                     8 << 20)})
    a.publiques |= {'/api/docs', '/api/openapi.json', '/api/docs/oauth2-redirect'}
    api.mount('/ksocle', StaticFiles(directory=ksocle_web.dossier()), name='ksocle')
    api.mount('/static', StaticFiles(directory=STATIC), name='static')
    api.exception_handler(auth.Refus)(_refus)
    api.exception_handler(agent.AgentError)(_agent_err)
    api.add_middleware(Annonces)                    # sous la garde des droits
    api.middleware('http')(auteur)                  # à l'intérieur du contrôle des droits : l'identité est connue
    a.installer(api)
    voies.installer(api, a, socle.relais_voies, actif=socle.actif)
    # à l'extérieur du contrôle des droits, sous la barrière des accès scellés et la coupure automatique
    api.middleware('http')(headers)
    # Cache-Control: no-cache sur /static/* (revalidation ETag → 304) : jamais d'ancien script après une mise à jour
    installer_cache(api, prefixes=('/static/', '/ksocle/'), pages=('/', '/index.html'))
    api.add_middleware(Compatibilite)
    api.state.administration = a
    return api


_app: tuple | None = None


def __getattr__(nom: str):
    """`main.app` : application de la base en place, créée au premier usage (outils, tests)."""
    global _app
    if nom != 'app':
        raise AttributeError(nom)
    if _app is None or _app[0] != db.DB or _app[1].state.administration is not administration.courant:
        _app = (db.DB, creer())
    return _app[1]


def run():
    """uvicorn avec un contexte TLS gardé (rechargement à chaud du certificat, tls_recharger) et un arrêt borné :
    au redémarrage (mise à jour, adresse d'écoute), les connexions gardées ouvertes par les navigateurs ne retiennent
    plus l'arrêt jusqu'au SIGKILL de systemd (90 s, bug 2) : 5 s au plus (timeout_graceful_shutdown, uvicorn ≥ 0.20)."""
    import uvicorn
    from ksocle.serveur import Serveur              # une page web ouverte ne retient plus l'arrêt
    config = uvicorn.Config(creer(), host=os.environ.get('KSTORE_BIND', '0.0.0.0'), port=int(os.environ.get('KSTORE_PORT', '443')),
                            ssl_keyfile=TLS_KEY, ssl_certfile=TLS_CERT, proxy_headers=False, server_header=False,
                            log_level='info', timeout_graceful_shutdown=5)
    config.load()
    _tls_ctx['ssl'] = config.ssl
    Serveur(config).run()
