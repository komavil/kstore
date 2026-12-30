"""Exécution de commandes système par liste d'arguments (jamais de shell) et écritures atomiques."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import threading
from typing import Callable

_log = threading.local()
FAULT_FILE = '/etc/kstore/fault-inject'   # tests d'intégration uniquement (fichier root 0600)


class CmdError(RuntimeError):
    def __init__(self, argv, code, out, err):
        self.argv, self.code, self.out, self.err = argv, code, out, err
        super().__init__(f'{argv[0]} {" ".join(argv[1:4])}… : code {code} : {(err or out).strip()[:600]}')


def set_logger(fn: Callable[[str], None] | None):
    _log.fn = fn


def log(msg: str):
    fn = getattr(_log, 'fn', None)
    if fn:
        fn(msg)


def _masque(argv, secrets):
    return ['***' if any(s and s in a for s in secrets) else a for a in argv]


# Démarrage du moteur (server.main) : une unité ordonnée après lui, directement ou non (nfs-server attend kstore-drbd-arret, qui attend le
# moteur), ne peut pas démarrer avant qu'il soit prêt. L'attendre le bloquerait jusqu'à son délai, et kstore-ha ne partait plus : l'ordre
# est mis en file sans attendre et s'exécute dès que le moteur est prêt. Pour tout le reste, l'attente est bornée.
MOTEUR = 'kstore-agent.service'
DEMARRAGE = False
ATTENTE_DEMARRAGE = 45


def _attend_un_service(argv: list[str]) -> bool:
    return argv[:1] == ['systemctl'] and '--no-block' not in argv and any(a.endswith('.service') for a in argv) and \
        ('--now' in argv or any(a in ('start', 'restart', 'try-restart', 'reload', 'reload-or-restart') for a in argv[1:3]))


def _systemctl_lu(*args: str) -> str:
    try:
        return subprocess.run(['systemctl', *args], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ''


def attend_le_moteur(unite: str) -> bool:
    """Vrai si le démarrage de l'unité attendrait la fin du démarrage du moteur, à travers les tâches de systemd encore en file."""
    en_file = {x[1] for x in (l.split() for l in _systemctl_lu('list-jobs', '--no-legend', '--plain').splitlines())
               if len(x) >= 4 and x[2] in ('start', 'restart') and x[3] == 'waiting'}
    vus, a_voir = set(), [unite]
    while a_voir:
        u = a_voir.pop()
        vus.add(u)
        avant = set(_systemctl_lu('show', '--property=After', '--value', u).split())
        if MOTEUR in avant:
            return True
        a_voir += [x for x in avant & en_file if x not in vus]
    return False


def run(argv: list[str], *, input: str | None = None, check: bool = True, timeout: int = 600,
        env: dict | None = None, secrets: tuple = (), quiet: bool = False,
        stream: bool = False) -> subprocess.CompletedProcess:
    """stream=True : chaque ligne de sortie est envoyée au journal en direct (apt, mises à jour longues)."""
    if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
        raise TypeError('argv doit être une liste de chaînes')
    if not quiet:
        log('$ ' + ' '.join(_masque(argv, secrets)))
    e = dict(os.environ, LC_ALL='C.UTF-8', LANG='C.UTF-8')
    if env:
        e.update(env)
    if DEMARRAGE and _attend_un_service(argv):
        if any(attend_le_moteur(a) for a in argv if a.endswith('.service')):
            argv = [argv[0], '--no-block', *argv[1:]]
            log('ordre mis en file : s\'exécute dès que le moteur est prêt')
        try:
            p = subprocess.run(argv, input=input, capture_output=True, text=True, errors='backslashreplace',
                               timeout=min(timeout, ATTENTE_DEMARRAGE), env=e,
                               shell=False)
        except subprocess.TimeoutExpired:
            log(f'{" ".join(argv)} : pas fini en {ATTENTE_DEMARRAGE} s, le démarrage du moteur continue sans attendre')
            p = subprocess.CompletedProcess(argv, 124, '', 'toujours en attente au démarrage du moteur')
    elif stream:
        p = _run_stream(argv, timeout, e)
    else:
        p = subprocess.run(argv, input=input, capture_output=True, text=True, errors='backslashreplace', timeout=timeout, env=e, shell=False)
    if check and p.returncode != 0:
        raise CmdError(_masque(argv, secrets), p.returncode, p.stdout, p.stderr)
    return p


def _run_stream(argv, timeout, env) -> subprocess.CompletedProcess:
    import time as _t
    t0 = _t.time()
    out = []
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, errors='backslashreplace',
                          env=env, shell=False, bufsize=1) as pr:
        for line in pr.stdout:
            out.append(line)
            log('  ' + line.rstrip())
            if _t.time() - t0 > timeout:
                pr.kill()
                raise subprocess.TimeoutExpired(argv, timeout)
        rc = pr.wait()
    return subprocess.CompletedProcess(argv, rc, ''.join(out), '')


def run_json(argv: list[str], **kw):
    return json.loads(run(argv, quiet=True, **kw).stdout or 'null')


def write_atomic(path: str, data: str | bytes, mode: int = 0o644, owner: tuple[int, int] | None = None):
    d = os.path.dirname(path) or '.'
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.kstore-', dir=d)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data.encode() if isinstance(data, str) else data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        if owner:
            os.chown(tmp, *owner)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def read(path: str, default: str | None = None) -> str | None:
    try:
        # octet qui n'est pas de l'UTF-8 : rendu en échappement, comme pour la sortie des commandes ; ne fait jamais échouer une bascule
        with open(path, encoding='utf-8', errors='backslashreplace') as f:
            return f.read()
    except FileNotFoundError:
        return default


def fault(domain: str):
    """Panne simulée pour prouver le retour arrière (fichier /etc/kstore/fault-inject = nom de domaine)."""
    v = read(FAULT_FILE)
    if v and v.strip() == domain:
        raise RuntimeError(f'panne simulée sur « {domain} » ({FAULT_FILE})')


def systemctl(*args: str, check: bool = True):
    return run(['systemctl', *args], check=check)


def unit_props(unit: str, props=('ActiveState', 'SubState', 'UnitFileState', 'LoadState')) -> dict:
    p = run(['systemctl', 'show', unit, '--property=' + ','.join(props)], check=False, quiet=True)
    out = {}
    for line in p.stdout.splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            out[k] = v
    return out


def escape_path(path: str) -> str:
    return run(['systemd-escape', '--path', path], quiet=True).stdout.strip()


def dossier_du_service(chemin: str, uid: int, gid: int, mode: int = 0o750) -> int:
    """Dossier de /var/lib/kstore (au service, non root) ouvert ou créé par root, puis rendu au service, sans suivre de lien :
    un lien ou un fichier posé à sa place est retiré. Rend le descripteur du dossier (à fermer)."""
    parent, nom = os.path.split(chemin.rstrip('/'))
    drapeaux = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    os.makedirs(os.path.dirname(parent), exist_ok=True)
    if not os.path.lexists(parent):
        os.mkdir(parent, 0o750)
    p = os.open(parent, drapeaux)
    try:
        for _ in range(2):
            try:
                os.mkdir(nom, mode, dir_fd=p)
            except FileExistsError:
                pass
            try:
                d = os.open(nom, drapeaux, dir_fd=p)
                break
            except NotADirectoryError:       # lien (O_DIRECTORY passe avant ELOOP), fichier, tube
                os.unlink(nom, dir_fd=p)
        else:
            raise CmdError([chemin], 1, '', 'ce n\'est pas un dossier')
    finally:
        os.close(p)
    try:
        if os.geteuid() == 0:
            os.fchown(d, uid, gid)
        os.fchmod(d, mode)
    except BaseException:
        os.close(d)
        raise
    return d
