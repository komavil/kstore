"""Unités de plan : ce qui sera fait (affichage) et comment le faire / le défaire / le vérifier."""
from __future__ import annotations

import contextlib
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Callable

# rang d'exécution : créations d'abord (identités, stockage, partages), destructions et irréversibles en fin
ORDRE = {'identity': 10, 'raid': 20, 'zpool': 21, 'vg': 30, 'volume': 40, 'quota': 50, 'snapshot': 55, 'job': 56,
         'nfs': 60, 'smb': 61, 'iscsi': 62, 'nvme': 63, 's3': 64, 'repl': 66, 'service': 70, 'syslog': 72,
         'alertes': 74,
         'grow': 80, 'delete-share': 85, 'delete-volume': 90, 'delete-vg': 91, 'delete-pool': 92,
         'oubli': 93, 'distant': 94, 'delete-identity': 95}


@dataclass
class Step:
    action: str
    obj: str
    before: str = '—'
    after: str = '—'

    def as_dict(self):
        return {'action': self.action, 'object': self.obj, 'before': self.before, 'after': self.after}


@dataclass
class Unit:
    domain: str                     # clé d'ORDRE
    title: str
    steps: list[Step]
    do: Callable[[], None]
    undo: Callable[[], None] | None = None   # None = irréversible
    verify: Callable[[], None] | None = None
    impact: str = ''
    confirm: list[str] = field(default_factory=list)   # noms à saisir (opérations destructives)

    @property
    def reversible(self) -> bool:
        return self.undo is not None

    def as_dict(self):
        return {'domain': self.domain, 'title': self.title, 'steps': [s.as_dict() for s in self.steps],
                'reversible': self.reversible, 'impact': self.impact, 'confirm': self.confirm}


def sort_units(units: list[Unit]) -> list[Unit]:
    # stable : l'ordre de génération est conservé dans un même domaine
    return sorted(units, key=lambda u: (ORDRE[u.domain], 0))


def plan_hash(units: list[Unit]) -> str:
    raw = json.dumps([u.as_dict() for u in units], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


class PlanError(ValueError):
    """Le plan ne peut pas être construit (ex. disque non vide, objet encore utilisé)."""


_CONTROLE = re.compile(r'[\x00-\x1f\x7f\x85\u2028\u2029]')


def sans_controle(v, ou: str):
    """Dernier contrôle avant d'écrire v dans un fichier de configuration ligne à ligne : ni retour à la ligne ni autre caractère
    de contrôle, à n'importe quelle profondeur (sinon une valeur ajoute ses propres directives). Rend v."""
    if isinstance(v, str):
        if _CONTROLE.search(v):
            raise PlanError(f'{ou} : caractère de contrôle refusé dans {v[:40]!r}')
    elif isinstance(v, dict):
        for k, x in v.items():
            sans_controle(k, ou)
            sans_controle(x, ou)
    elif isinstance(v, (list, tuple, set)):
        for x in v:
            sans_controle(x, ou)
    return v


def _ouvrir_sans_lien(base: str, sous: str = '', creer: bool = True, mode: int = 0o755) -> tuple[int, str]:
    """Ouvre <base>/<sous> élément par élément avec O_NOFOLLOW ; rend (descripteur, chemin). L'appelant ferme."""
    import errno
    import os
    if os.path.islink(base):
        raise PlanError(f'{base} : lien symbolique refusé')
    if creer and not os.path.exists(base):
        os.makedirs(base, exist_ok=True)
    chemin = base.rstrip('/') or '/'
    drapeaux = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for c in [x for x in (sous or '').split('/') if x and x != '.']:
            chemin = f'{chemin.rstrip("/")}/{c}'
            if c == '..':
                raise PlanError(f'{chemin} : « .. » refusé')
            try:
                try:
                    nfd = os.open(c, drapeaux, dir_fd=fd)
                except FileNotFoundError:
                    if not creer:
                        raise PlanError(f'{chemin} : dossier absent') from None
                    try:
                        os.mkdir(c, mode, dir_fd=fd)
                    except FileExistsError:
                        pass
                    nfd = os.open(c, drapeaux, dir_fd=fd)
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise PlanError(f'{chemin} : lien symbolique ou fichier refusé (le moteur ne suit aucun lien '
                                    'posé dans un volume)') from None
                raise
            os.close(fd)
            fd = nfd
    except BaseException:
        os.close(fd)
        raise
    return fd, chemin


def dossier_sans_lien(base: str, sous: str = '', creer: bool = True, mode: int = 0o755) -> str:
    """Dossier <base>/<sous> d'un volume (partage NFS / SMB, quota, bucket S3) atteint sans suivre aucun lien.

    Revue de sécurité kastel 0.6.0 (N1-4, reportée en 1.9.1) : un utilisateur qui écrit dans un volume peut y poser
    un lien (« projets -> /etc/kstore ») ; un partage, un quota ou une ACL créés ensuite sur ce sous-chemin feraient
    agir le moteur (root) sur la cible : export NFS ou partage SMB de /etc/kstore, chmod / setfacl / zfs project
    dessus. Chaque élément est ouvert par rapport au précédent avec O_NOFOLLOW ; un élément absent est créé (creer) ;
    lien, fichier ou élément « .. » refusés (PlanError). Le point de montage lui-même (base, réglé par
    l'administrateur) ne doit pas être un lien non plus.

    Ne rend qu'un nom : pour AGIR sur le dossier (chmod, chown, setfacl, chattr, zfs project), passer par
    dossier_ouvert, qui garde le descripteur (sinon le dossier peut être remplacé par un lien entre ce contrôle et
    l'action)."""
    import os
    fd, chemin = _ouvrir_sans_lien(base, sous, creer, mode)
    os.close(fd)
    return chemin


class DossierOuvert:
    """Dossier d'un volume tenu par son descripteur (dossier_ouvert). ``fd`` pour os.fchmod / os.fchown / os.fstat ;
    ``par_fd`` pour une commande lancée par le moteur : /proc/<pid du moteur>/fd/<fd>/. désigne le dossier ouvert
    lui-même, quel que soit ce que son nom est devenu depuis (renommé, remplacé par un lien) ; ``chemin`` = le nom,
    pour les messages seulement."""

    def __init__(self, fd: int, chemin: str):
        import os
        self.fd, self.chemin = fd, chemin
        self.par_fd = f'/proc/{os.getpid()}/fd/{fd}/.'


@contextlib.contextmanager
def dossier_ouvert(base: str, sous: str = '', creer: bool = True, mode: int = 0o755):
    """Comme dossier_sans_lien, mais le dossier reste ouvert le temps du bloc : tout ce qui y est fait par ``fd`` ou
    ``par_fd`` touche le dossier contrôlé, jamais la cible d'un lien posé après coup (revue de sécurité 1.9.1,
    X3-B2 : course entre le contrôle « pas de lien » et chmod / setfacl / chattr / zfs project par le nom)."""
    import os
    fd, chemin = _ouvrir_sans_lien(base, sous, creer, mode)
    try:
        yield DossierOuvert(fd, chemin)
    finally:
        os.close(fd)
