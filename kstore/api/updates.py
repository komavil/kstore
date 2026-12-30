"""Mises à jour : paquets Debian (via le moteur, apt ; aucune mise à jour automatique, unattended-upgrades est en
conflit avec le paquet kstore) et kstore lui-même. Quatre sources pour kstore :
  - « github » : releases publiques vX.Y.Z de komavil/kstore (API GitHub sans jeton, assets
                 kstore_X.Y.Z_all.deb et .deb.sha256) ; source par défaut d'une installation neuve (1.6.1) ;
  - « gitlab » : releases vX.Y.Z du projet (liens kstore_X.Y.Z_all.deb et .deb.sha256, publiés par la CI) ;
  - « http »   : n'importe quel serveur web servant <url>/kstore-latest.json
                 {"version": "X.Y.Z", "deb": "kstore_X.Y.Z_all.deb", "sha256": "<64 hex>", "notes": "..."}
                 (le .deb est relatif à <url> ; fichier produit par packaging/build-deb.sh) ;
  - envoi manuel d'un .deb depuis la page Système > Mises à jour (aucune source réseau nécessaire).
Système immuable (1.9.5) : version publiée lue dans les releases GitHub par les fichiers de l'image de kstore
(kstore_X.Y.Z.manifeste et .sig, kstore.paires et .sig), quelle que soit la source ; la mise à jour se fait par image (socle, /api/socle/maj). Les
releases n'ont plus de .deb depuis la 1.9.5 (applis serveur : ISO, OVA et fichiers de l'image seulement).

Vérification automatique planifiée (aucune installation sans clic) ; résultat affiché comme indicateur dans
l'interface. La mise à jour de kstore est lancée par le moteur dans une unité systemd détachée qui revient à la
version précédente si le contrôle de santé échoue.
"""
from __future__ import annotations

import contextlib
import hashlib
import os
import re
import threading
import time
import urllib.parse

import httpx
from ksocle import maj as _maj          # comparaison des versions commune (ksocle figé)
from ksocle.admin import lecture as _lecture
from ksocle.version import depot_a_jour

from . import agent, db

GITHUB_API = 'https://api.github.com'
GITHUB_REPO = 'komavil/kstore'
DEFAULT = {'source': 'github', 'github_repo': GITHUB_REPO, 'gitlab_url': '', 'project': '', 'http_url': '',
           'interval_h': 24, 'auto_check': True}
SOURCES = ('github', 'gitlab', 'http')
DL_DIR = f'{db.VAR}/updates'
VER = re.compile(r'^v?(\d+\.\d+\.\d+(?:-(?:alpha|beta|rc))?)$')
REPONSE_MAX = 16 << 20            # octets d'une liste de releases ou d'un manifeste
REDIRECTIONS_MAX = 5


def cfg() -> dict:
    c = dict(DEFAULT)
    c.update(db.get_setting('updates', {}) or {})
    c['github_repo'] = depot_a_jour(c['github_repo'], GITHUB_REPO)
    return c


def _vt(v: str):
    """Clé de comparaison des versions, commune (ksocle.maj.cle_version : 0.0.1-alpha avant 0.0.1)."""
    return _maj.cle_version(v)


def _headers(c: dict | None = None):
    """Jeton GitLab seulement pour la source « gitlab » : jamais envoyé à GitHub ni à un serveur HTTP."""
    if (c or cfg())['source'] != 'gitlab':
        return {}
    tok = db.read_secret('update-token')
    return {'PRIVATE-TOKEN': tok} if tok else {}


@contextlib.contextmanager
def _ouvrir(cl: httpx.Client, url: str, headers: dict | None = None, params: dict | None = None):
    """GET en flux, redirections suivies ici sans lire leur corps : httpx le lirait et le décompresserait sans borne
    (CVE-2026-142228). Le jeton GitLab n'est pas transmis à un autre serveur que celui de la première adresse."""
    entetes = {**(headers or {}), **_lecture.ENTETES}
    for _ in range(REDIRECTIONS_MAX + 1):
        with cl.stream('GET', url, headers=entetes, params=params, follow_redirects=False) as r:
            if not r.has_redirect_location:
                r.raise_for_status()
                yield r
                return
            suite = r.url.join(r.headers['location'])
            if (suite.scheme, suite.host, suite.port) != (r.url.scheme, r.url.host, r.url.port):
                entetes.pop('PRIVATE-TOKEN', None)
            url, params = str(suite), None
    raise ValueError('trop de redirections')


def _lire(cl: httpx.Client, url: str, headers: dict | None = None, params: dict | None = None) -> bytes:
    with _ouvrir(cl, url, headers, params) as r:
        return _lecture.lire(r, REPONSE_MAX)


def _local(url: str, base: str) -> str:
    """Les liens de release portent l'URL externe de GitLab (external_url) ; un lien vers l'API du même GitLab est
    réécrit sur l'URL configurée dans kstore (joignable depuis le réseau du NAS)."""
    u = urllib.parse.urlsplit(url)
    if u.path.startswith('/api/v4/projects/'):
        b = urllib.parse.urlsplit(base.rstrip('/'))
        return urllib.parse.urlunsplit((b.scheme, b.netloc, b.path + u.path, u.query, ''))
    return url


def _immuable() -> bool:
    try:
        from .. import socle_kstore
        return socle_kstore.actif()
    except Exception:          # noqa: BLE001 — hors du système immuable (tests, installation classique)
        return False


def kstore_check(current: str | None) -> dict:
    c = cfg()
    if _immuable():
        # 1.9.5 : système immuable = mise à jour par image depuis les releases GitHub (socle : SOCLE_GITHUB), quelle
        # que soit la source réglée pour le paquet ; les releases n'ont plus de .deb (applis serveur, 2026-12-27)
        return _github_check(current, c, image=True)
    if c['source'] == 'http':
        return _http_check(current, c)
    if c['source'] == 'github':
        return _github_check(current, c)
    if not c.get('gitlab_url') or not c.get('project'):
        return {'ok': False, 'error': 'source GitLab non configurée', 'current': current}
    url = c['gitlab_url'].rstrip('/') + f"/api/v4/projects/{urllib.parse.quote(c['project'], safe='')}/releases"
    try:
        with httpx.Client(timeout=20) as cl:
            rels = _lecture.json_de(_lire(cl, url, _headers(c), {'per_page': 20, 'order_by': 'released_at'}))
    except (httpx.HTTPError, ValueError) as e:
        return {'ok': False, 'error': f'source des mises à jour injoignable : {e}', 'current': current}
    best = None
    for rel in rels:
        m = VER.match(rel.get('tag_name', ''))
        if not m:
            continue
        v = m.group(1)
        links = {l['name']: _local(l['url'], c['gitlab_url']) for l in rel.get('assets', {}).get('links', [])}
        deb = links.get(f'kstore_{v}_all.deb')
        sha = links.get(f'kstore_{v}_all.deb.sha256')
        if not deb or not sha:
            continue
        if best is None or _vt(v) > _vt(best['version']):
            best = {'version': v, 'deb_url': deb, 'sha_url': sha, 'notes': rel.get('description') or '',
                    'released_at': rel.get('released_at'), 'name': rel.get('name')}
    out = {'ok': True, 'current': current, 'latest': best, 'checked': int(time.time()),
           'available': bool(best and current and _vt(best['version']) > _vt(current))}
    return out


def _github_check(current: str | None, c: dict, image: bool = False) -> dict:
    """Releases publiques GitHub (sans jeton : 60 requêtes/h par adresse, largement assez pour une vérification
    toutes les heures au plus). Brouillons et préversions ignorés ; assets kstore_X.Y.Z_all.deb + .deb.sha256, ou
    (``image``, système immuable, 1.9.5) fichiers de l'image : kstore_X.Y.Z.manifeste et .sig, kstore.paires et .sig."""
    repo = c.get('github_repo') or GITHUB_REPO
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}', repo):
        return {'ok': False, 'error': 'dépôt GitHub invalide', 'current': current}
    try:
        with httpx.Client(timeout=20) as cl:
            rels = _lecture.json_de(_lire(cl, f'{GITHUB_API}/repos/{repo}/releases',
                                          {'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'},
                                          {'per_page': 20}))
    except (httpx.HTTPError, ValueError) as e:
        return {'ok': False, 'error': f'source des mises à jour injoignable : {e}', 'current': current}
    best = None
    for rel in rels if isinstance(rels, list) else []:
        m = VER.match(str(rel.get('tag_name', '')))
        if not m or rel.get('draft') or rel.get('prerelease'):
            continue
        v = m.group(1)
        links = {a.get('name'): a.get('browser_download_url') for a in rel.get('assets') or []}
        if image:
            noms = (f'kstore_{v}.manifeste', f'kstore_{v}.manifeste.sig', 'kstore.paires', 'kstore.paires.sig')
            if not all(str(links.get(n) or '').startswith('https://') for n in noms):
                continue
            deb = sha = None
        else:
            deb, sha = links.get(f'kstore_{v}_all.deb'), links.get(f'kstore_{v}_all.deb.sha256')
            if not deb or not sha or not str(deb).startswith('https://') or not str(sha).startswith('https://'):
                continue
        if best is None or _vt(v) > _vt(best['version']):
            best = {'version': v, 'deb_url': deb, 'sha_url': sha, 'notes': str(rel.get('body') or '')[:20000],
                    'released_at': rel.get('published_at'), 'name': rel.get('name'), 'image': image}
    return {'ok': True, 'current': current, 'latest': best, 'checked': int(time.time()),
            'available': bool(best and current and _vt(best['version']) > _vt(current))}


def _http_check(current: str | None, c: dict) -> dict:
    base = c['http_url'].rstrip('/')
    if not base:
        return {'ok': False, 'error': 'source HTTP non configurée', 'current': current}
    try:
        with httpx.Client(timeout=20) as cl:
            m = _lecture.json_de(_lire(cl, base + '/kstore-latest.json'))
    except (httpx.HTTPError, ValueError) as e:
        return {'ok': False, 'error': f'source des mises à jour injoignable : {e}', 'current': current}
    v = str(m.get('version', ''))
    if 'deb' not in m and VER.match(v) and m.get('image') == f'kstore_{v}.manifeste':
        # 1.9.5 : manifeste d'une release sans .deb (image seulement) : version connue, mise à jour par image
        best = {'version': v, 'deb_url': None, 'image': True, 'notes': str(m.get('notes', ''))[:20000],
                'released_at': m.get('released_at'), 'name': f'kstore {v}'}
        return {'ok': True, 'current': current, 'latest': best, 'checked': int(time.time()),
                'available': bool(current and _vt(v) > _vt(current))}
    deb = str(m.get('deb', ''))
    sha = str(m.get('sha256', '')).lower()
    if not VER.match(v) or deb != f'kstore_{v}_all.deb' or not re.fullmatch(r'[0-9a-f]{64}', sha):
        return {'ok': False, 'error': 'manifeste kstore-latest.json invalide', 'current': current}
    best = {'version': v, 'deb_url': f'{base}/{deb}', 'sha256': sha, 'notes': str(m.get('notes', ''))[:20000],
            'released_at': m.get('released_at'), 'name': f'kstore {v}'}
    return {'ok': True, 'current': current, 'latest': best, 'checked': int(time.time()),
            'available': bool(current and _vt(v) > _vt(current))}


def kstore_download(latest: dict, log) -> tuple[str, str]:
    os.makedirs(DL_DIR, mode=0o750, exist_ok=True)
    name = f"kstore_{latest['version']}_all.deb"
    if not re.fullmatch(r'kstore_\d+\.\d+\.\d+(?:-(?:alpha|beta|rc))?_all\.deb', name):
        raise ValueError('nom de paquet inattendu')
    path = f'{DL_DIR}/{name}'
    with httpx.Client(timeout=120) as cl:
        log(f'téléchargement de {latest["deb_url"]}')
        if latest.get('sha256'):
            want = latest['sha256']
        else:
            want = (_lire(cl, latest['sha_url'], _headers()).decode('utf-8', 'replace').split() or [''])[0].lower()
        if not re.fullmatch(r'[0-9a-f]{64}', want):
            raise ValueError('fichier d\'empreinte invalide')
        h = hashlib.sha256()
        with _ouvrir(cl, latest['deb_url'], _headers()) as r, open(path + '.part', 'wb') as f:
            if (r.headers.get('content-encoding') or 'identity').strip().lower() != 'identity':
                raise ValueError('paquet servi compressé (Content-Encoding) : refusé')
            for chunk in r.iter_bytes(1 << 20):      # sans Content-Encoding : octets reçus tels quels
                f.write(chunk)
                h.update(chunk)
    if h.hexdigest() != want:
        os.unlink(path + '.part')
        raise ValueError('empreinte SHA-256 différente : paquet rejeté')
    os.replace(path + '.part', path)
    os.chmod(path, 0o644)
    log(f'empreinte vérifiée {want[:16]}…')
    return path, want


def store_upload(name: str, data_iter) -> dict:
    """Paquet envoyé depuis la page : contrôle du nom et des métadonnées Debian (dpkg-deb, sans privilège)."""
    import subprocess
    if not re.fullmatch(r'kstore_\d+\.\d+\.\d+(?:-(?:alpha|beta|rc))?_all\.deb', name or ''):
        raise ValueError('nom attendu : kstore_X.Y.Z_all.deb')
    os.makedirs(DL_DIR, mode=0o750, exist_ok=True)
    path = f'{DL_DIR}/{name}'
    h = hashlib.sha256()
    n = 0
    with open(path + '.part', 'wb') as f:
        for chunk in data_iter:
            n += len(chunk)
            if n > 200 << 20:
                raise ValueError('paquet trop gros (200 Mio max)')
            f.write(chunk)
            h.update(chunk)
    p = subprocess.run(['dpkg-deb', '-f', path + '.part', 'Package', 'Version', 'Architecture'],
                       capture_output=True, text=True, timeout=60)
    f = dict(l.split(': ', 1) for l in p.stdout.splitlines() if ': ' in l)
    ver = name.split('_')[1]
    if p.returncode != 0 or f.get('Package') != 'kstore' or f.get('Version') != ver.replace('-', '~') or f.get('Architecture') != 'all':
        os.unlink(path + '.part')
        raise ValueError('ce fichier n\'est pas un paquet kstore valide (nom et métadonnées doivent concorder)')
    os.replace(path + '.part', path)
    os.chmod(path, 0o644)
    return {'path': path, 'version': ver, 'sha256': h.hexdigest(), 'size': n}


def check_all(log=lambda m: None) -> dict:
    """apt update + liste des paquets, et dernière version de kstore. Résultat mémorisé pour l'indicateur."""
    res = {'ts': int(time.time())}
    try:
        agent.call('updates.refresh', {}, 'vérification planifiée', on_log=log, timeout=1200)
        lst = agent.call('updates.list', {}, timeout=300)
        res['apt'] = {'count': len(lst['packages']), 'security': sum(1 for p in lst['packages'] if p['security']),
                      'reboot_required': lst['reboot_required']}
    except agent.AgentError as e:
        res['apt'] = {'error': str(e)}
    try:
        cur = agent.call('selfupdate.status', {}, timeout=60).get('installed')
    except agent.AgentError:
        cur = None
    res['kstore'] = kstore_check(cur)
    db.set_setting('updates_last_check', res)
    return res


def last_check() -> dict:
    """Dernière vérification, « disponible » recalculé sur la version réellement installée (après une mise à jour,
    l'indicateur ne doit plus annoncer la version qu'on vient d'installer)."""
    from .. import __version__
    r = db.get_setting('updates_last_check', {}) or {}
    k = r.get('kstore') or {}
    if k.get('latest'):
        k = dict(k, current=__version__, available=_vt(k['latest']['version']) > _vt(__version__))
        r = dict(r, kstore=k)
    return r


def scheduler():
    def boucle():
        time.sleep(120)
        while True:
            c = cfg()
            last = (db.get_setting('updates_last_check', {}) or {}).get('ts', 0)
            if c['auto_check'] and time.time() - last > c['interval_h'] * 3600:
                try:
                    check_all()
                except Exception as e:
                    db.set_setting('updates_last_check', {'ts': int(time.time()), 'error': str(e)})
            time.sleep(300)
    threading.Thread(target=boucle, daemon=True, name='updates-check').start()
