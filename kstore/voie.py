# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mise en service d'une mise à jour sans vrai redémarrage : contrôle de kstore avant et après la bascule (crochet
SOCLE_VOIE_PRETE du socle, kstore-ctl socle-voie-prete ; règles du socle : socle-immuable/bin/socle_voies.py).

  verifier VOIE        0 = oui ; 75 = plus tard (rien n'est fait, pas même un redémarrage complet), contrôle en panne compris ;
                       autre = pas cette voie, le socle essaie la suivante. N'arrête rien ; note depuis quand la réponse est « plus tard » (alerte
                       au bout d'un jour).
  avant VOIE           pose la pause (aucun nouveau travail), attend la fin des travaux deux minutes au plus, ferme le moteur aux
                       écritures et regarde une dernière fois ; sinon lève la pause et répond 75.
  apres VOIE RÉSULTAT  lève la pause dans tous les cas et relance les minuteries tombées pendant ce temps.

Voies de kstore : services et kexec. JAMAIS soft-reboot : le noyau y garde DRBD « Primary », ses cibles et ses pools avec un
espace utilisateur neuf, et son identifiant de démarrage ne change pas (ha.startup() ne repasserait pas passif) : deux nœuds
pourraient servir les mêmes données. app.conf ne la déclare pas, ce crochet la refuse aussi.

Partages d'un nœud seul, voie services : NFS (nfsd), SMB (smbd), iSCSI (LIO) et NVMe/TCP (nvmet) ne sont pas des services de
kstore et ne sont pas arrêtés ; rien à geler. Leur liste est relevée avant l'arrêt et comparée par le contrôle de santé : une version
qui en perd est malade, l'ancienne revient. S3 est un service de kstore : ses requêtes en cours sont attendues, les
nouvelles refusées (503). Voie kexec : tout
s'arrête et repart comme pour un redémarrage complet.

Cluster : seulement sur un nœud passif en maintenance menée au bout, voir agent/ha_voie.py.

Quoi qu'il arrive, l'administrateur garde le redémarrage complet confirmé, qui n'appelle pas ce crochet.

Version à l'essai (pas encore confirmée) : un second fichier, essai.json, suspend les tâches planifiées et les travaux de l'interface qui
changent les données, jusqu'à la confirmation. Le moteur reste ouvert à l'administrateur ; la réplication et la haute disponibilité ne le lisent jamais.

La pause est un fichier de /run, que seul root écrit, et expire seule au bout d'une heure. Un « apres » jamais appelé n'arrête donc
pas kstore : reprendre(), appelé par le moteur à son démarrage puis chaque minute, lève la pause dès que la mise en service n'est
plus en cours."""
from __future__ import annotations

import contextlib
import fcntl
import glob
import itertools
import json
import os
import re
import stat
import subprocess
import threading
import time

from .agent.plan import PlanError
from .travaux import DUREES

RUN = '/run/kstore'
VAR = '/var/lib/kstore-agent'
TRAVAUX_API = ('/run/kstore-api/travaux', '/var/lib/kstore/travaux')
S3_REQUETES = '/run/kstore-s3/requetes'
S3_FERME = '/run/kstore-s3-ferme.json'       # lue par la passerelle (s3gw.py), qui n'entre pas dans RUN
MINUTERIES = f'{VAR}/minuteries-reportees.json'
VOIES = ('services', 'soft-reboot', 'kexec', 'complet')
PERMISES = ('services', 'kexec', 'complet')

REFUS = 'mise en service d\'une mise à jour en cours : réessayer dans quelques minutes'
ESSAI = 'version à l\'essai, travaux suspendus jusqu\'à sa confirmation : réessayer dans quelques minutes'
BASCULE = 'mise en service d\'une mise à jour'
MAJ = 'écriture d\'une image de mise à jour'
MAJ_CLUSTER = 'mise à jour du cluster en cours'
RESTAURATION = 'restauration en cours'
RESEAU = 'réglage du réseau à l\'essai'
S3 = 'requêtes S3 en cours'
EMISE, RECUE = 'réplication en cours vers une autre machine', 'réplication en cours de réception'
ASSISTANT = 'remplacement ou ajout de disque en cours'
A_CONFIRMER = ' : un redémarrage l\'interromprait (à confirmer)'
IMPOSSIBLE = 'contrôle impossible : '
ATTENDRE = ' : attendre la fin, ni extinction ni redémarrage avant (travail figé : redémarrer depuis la console)'
API = {'envoi': 'envoi d\'un fichier en cours', 'tache': 'tâche de l\'interface en cours', 'requete': 'réglage en cours d\'application'}

# opérations du moteur nommées pour l'administrateur ; les autres : OPERATION
OPERATION = 'opération du moteur en cours'
NOMS = {'snapshot.create': 'snapshot en cours', 'snapshot.run': 'snapshot en cours', 'snapshot.delete': 'snapshot en cours',
        'snapshot.rollback': 'retour à un snapshot en cours', 'repl.snap': EMISE, 'repl.snap_del': EMISE, 'repl.lancer': EMISE,
        'recycle.purge': 'purge des corbeilles en cours', 'appbackup.run': 'sauvegarde de l\'application en cours',
        'appbackup.restore': RESTAURATION, 'updates.upgrade': 'mise à jour des paquets en cours',
        'updates.refresh': 'recherche de mises à jour en cours', 'apply': 'changement du stockage en cours'}
ANGLAIS = {REFUS: 'an update is being put into service: try again in a few minutes', BASCULE: 'update being put into service',
           ESSAI: 'version on trial, jobs suspended until it is confirmed: try again in a few minutes',
           MAJ: 'an update image is being written', MAJ_CLUSTER: 'cluster update in progress', RESTAURATION: 'restore in progress',
           RESEAU: 'network settings on trial', S3: 'S3 requests in progress', EMISE: 'replication to another machine in progress',
           RECUE: 'incoming replication in progress', ASSISTANT: 'disk replacement or addition in progress',
           API['envoi']: 'file upload in progress', API['tache']: 'interface task in progress',
           API['requete']: 'setting being applied', OPERATION: 'engine operation in progress',
           NOMS['snapshot.run']: 'snapshot in progress', NOMS['snapshot.rollback']: 'snapshot rollback in progress',
           NOMS['recycle.purge']: 'recycle bin purge in progress', NOMS['appbackup.run']: 'application backup in progress',
           NOMS['updates.upgrade']: 'package update in progress', NOMS['updates.refresh']: 'update check in progress',
           NOMS['apply']: 'storage change in progress', A_CONFIRMER: ': a restart would interrupt it (to be confirmed)',
           ATTENDRE: ': wait for it to finish, no shutdown or restart before (stuck task: restart from the console)',
           IMPOSSIBLE: 'check impossible: ', 'délai dépassé': 'timed out', ' : pas fini après ': ': not finished after ',
           ' s, réessayer plus tard': ' s, try again later'}

# --- opérations du moteur (agent/server.py, OPS)
# ni comptées ni refusées : elles ne travaillent pas, ou la bascule elle-même en a besoin (dernière version signée de la configuration)
LIBRES = frozenset({'alerts.signal', 'alerts.secret', 'socle.config_relever', 'socle.acces_fermer',
                    'socle.maj_activer', 'socle.redemarrage_complet', 'net.confirm', 'net.rollback', 'usb.save'})
# lectures longues ou qui écrivent ailleurs : un travail comme un autre
LONGUES = frozenset({'appbackup.run', 'appbackup.fetch', 'appbackup.anciennes', 'appbackup.anciennes_supprimer', 'support.bundle'})
# refusées pendant la pause, mais pas un travail qui retiendrait la mise en service (le « nettoyage » attend son propre crochet)
REDEMARRAGES = frozenset({'socle.nettoyage', 'socle.reinitialiser', 'socle.basculer', 'reboot', 'poweroff'})
# suite d'un travail déjà commencé : permise tant que la pause n'est pas fermée
SUITES = frozenset({'repl.snap', 'repl.snap_del'})

ESSAI_MAX = 3900                      # secondes ; le socle abandonne avant ce délai une version non confirmée
PAUSE_MAX = 3600                      # secondes ; plus long que la bascule et son retour arrière réunis
ATTENTE = 120                         # fin des travaux attendue par « avant » (le socle laisse 600 s au crochet)
PAS = 1.0
OPERATION_MAX = 24 * 3600             # opération du moteur plus longue : tenue pour bloquée
S3_COURTE, S3_MAX = 10, 24 * 3600      # plus courte : ne retient rien avant la pause fermée, qui attend la fin de toutes
S3_FIN = 60                           # attente de ces dernières requêtes, nouvelles refusées
VALIDATION = 60                       # réplication de fichiers reçue, validée par une seconde connexion
PLUS_TARD = 75
ALERTE = 'kstore-maj-retenue'
RETENUE_MAX, RETENUE_OUBLI = 24 * 3600, 7 * 86400
PARTAGES_MAX = 120                    # secondes laissées aux partages pour revenir, une fois l'interface saine
UNITE_RE = re.compile(r'kstore-(snap|job|replication)-[a-z][a-z0-9-]{0,30}\.service|kstore-(recycle|appbackup)\.service')
SERVICES_PARTAGES = ('nfs-server.service', 'smbd.service', 'nmbd.service', 'winbind.service')


class EnPause(PlanError):
    """Refus clair (HTTP 503) pendant une mise en service."""

    def __init__(self):
        super().__init__(REFUS)


def _dans_run(nom: str) -> str:
    return os.path.join(RUN, nom)


def _horloge() -> float:
    return time.clock_gettime(time.CLOCK_BOOTTIME)      # ne saute pas avec l'heure


def _lire(p: str):
    """Fichier ordinaire seulement : certains sont dans un dossier du service, où un tube bloquerait root."""
    try:
        with open(os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), encoding='utf-8') as f:
            return json.loads(f.read(1 << 20)) if stat.S_ISREG(os.fstat(f.fileno()).st_mode) else {}
    except (OSError, ValueError):
        return {}


def _ecrire(p: str, d, mode: int) -> None:
    os.makedirs(os.path.dirname(p), mode=0o750, exist_ok=True)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(p + '.tmp')
    with os.fdopen(os.open(p + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode), 'w', encoding='utf-8') as f:
        os.fchmod(f.fileno(), mode)
        json.dump(d, f)
    os.replace(p + '.tmp', p)


def journal(message: str, niveau: str = 'info') -> None:
    from . import socle_kstore
    with contextlib.suppress(Exception):                 # le journal ne décide de rien
        socle_kstore.socle().journal(f'kstore : {message}', niveau)


def en_anglais(o):
    """Textes de ce crochet dans une réponse du moteur ; ceux du socle : socle_messages.py."""
    if isinstance(o, str):
        from .agent.ha_voie import ANGLAIS as cluster
        for fr, en in sorted([*ANGLAIS.items(), *cluster.items()], key=lambda x: -len(x[0])):
            o = o.replace(fr, en)
        return o
    if isinstance(o, dict):
        return {k: en_anglais(v) for k, v in o.items()}
    return [en_anglais(x) for x in o] if isinstance(o, list) else o


# ================================================================================================ pause
def en_pause() -> dict | None:
    """Pause posée par « avant » et pas encore levée ni expirée."""
    d = _lire(_dans_run('pause.json'))
    try:
        return d if _horloge() < float(d['fin']) else None
    except (KeyError, TypeError, ValueError):
        return None


@contextlib.contextmanager
def _verrou():
    """Pose et reprise ne se croisent pas : reprendre() ne lève jamais ce qu'une bascule vient de poser."""
    os.makedirs(RUN, mode=0o750, exist_ok=True)
    fd = os.open(_dans_run('voie.verrou'), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _poser(voie: str, ferme: bool) -> None:
    with _verrou():
        t = _horloge()
        if ferme:
            _ecrire(S3_FERME, {'fin': t + PAUSE_MAX}, 0o644)
        else:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(S3_FERME)
        _ecrire(_dans_run('pause.json'), {'voie': voie, 'ferme': ferme, 'debut': t, 'fin': t + PAUSE_MAX}, 0o644)


def _lever() -> None:
    for f in (S3_FERME, _dans_run('partages.json'), _dans_run('pause.json')):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(f)


def lever() -> None:
    with _verrou():
        _lever()
    relancer()


# ================================================================================================ version à l'essai
def a_l_essai() -> bool:
    """La version démarrée (système ou appli) n'est pas encore confirmée. État illisible : tenue pour à l'essai, ESSAI_MAX au plus."""
    from . import socle_kstore
    if not socle_kstore.actif():
        return False
    try:
        s = socle_kstore.socle()
        return bool((s.en_essai() and not s.essais_epuises()) or (s.deux_images() and s._couches().essai_en_cours()))
    except Exception as e:  # noqa: BLE001
        journal(f'essai de la version illisible : {type(e).__name__} : {e}', 'warning')
        return True


def en_essai() -> bool:
    """Travaux suspendus par suspendre_essai(), pas encore repris."""
    try:
        return _horloge() < float(_lire(_dans_run('essai.json'))['fin'])
    except (KeyError, TypeError, ValueError):
        return False


def suspendre_essai() -> None:
    """Avant les minuteries (socle-appliquer), puis au démarrage du moteur, avant l'interface. Déjà posé : sa fin ne recule pas."""
    if not a_l_essai():
        lever_essai()
    elif not os.path.lexists(_dans_run('essai.json')):
        _ecrire(_dans_run('essai.json'), {'fin': _horloge() + ESSAI_MAX}, 0o644)
        journal('version à l\'essai : travaux suspendus jusqu\'à sa confirmation')


def lever_essai() -> None:
    """Version confirmée : travaux repris, minuteries reportées relancées (relancer)."""
    if os.path.lexists(_dans_run('essai.json')) and not a_l_essai():
        os.unlink(_dans_run('essai.json'))
        journal('version confirmée : travaux repris')


def _reportee(unite: str) -> bool:
    """Cette minuterie attend : toutes pendant la pause, toutes sauf la réplication pendant un essai."""
    return bool(en_pause()) or (en_essai() and not unite.startswith('kstore-replication-'))


def _etat_service(u: str) -> str:
    """État systemd ; « inconnu » si systemd ne répond pas (jamais confondu avec « arrêté »)."""
    try:
        return subprocess.run(['systemctl', 'is-active', u], capture_output=True, text=True, timeout=10).stdout.strip() or 'inconnu'
    except (OSError, subprocess.TimeoutExpired):
        return 'inconnu'


def arret_en_cours() -> bool:
    """Arrêt ou redémarrage déjà lancé ; systemd muet : oui (la pause expire de toute façon)."""
    try:
        e = subprocess.run(['systemctl', 'is-system-running'], capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        e = ''
    return e in ('', 'stopping')


def reprendre() -> bool:
    """Reste d'une bascule interrompue : la pause est levée. Pendant une bascule, rien n'est touché (le moteur redémarre au milieu
    de la voie « services », avant le contrôle de santé), ni une fois l'arrêt lancé. Minuteries reportées : relancées, après un
    redémarrage aussi."""
    with _verrou():
        if os.path.lexists(_dans_run('pause.json')):
            if en_pause() and (_etat_service('socle-voie.service') not in ('inactive', 'failed') or arret_en_cours()):
                return False
            _lever()
            leve = True
        else:
            leve = False
    if leve:
        journal('mise en service interrompue ou terminée sans compte rendu : travaux repris', 'warning')
    relancer()
    return leve


# ================================================================================================ minuteries
def reporter(unite: str) -> bool:
    """Minuterie tombée pendant la pause ou l'essai d'une version : notée et relancée ensuite, même après un redémarrage. Faux : rien ne la retient, faire
    le travail. Disque plein : gardée dans /run (perdue seulement par un redémarrage). Les deux pleins : exception, l'unité est en
    échec et le dit, rien n'est perdu en silence."""
    if not UNITE_RE.fullmatch(unite) or not _reportee(unite):
        return False
    with _verrou():
        if not _reportee(unite):
            return False
        for p in (MINUTERIES, _dans_run('minuteries.json')):
            l = _lire(p)
            l = [x for x in l if isinstance(x, str)] if isinstance(l, list) else []
            try:
                _ecrire(p, sorted({*l, unite}), 0o600)
                break
            except OSError as e:
                print(f'{unite} : report non écrit dans {p} : {e}', flush=True)
        else:
            raise PlanError(f'{unite} : {REFUS} ; report impossible (disque plein)')
    print(f'{unite} : {REFUS if en_pause() else ESSAI} ; relancée ensuite', flush=True)
    return True


_lancees: set[tuple[str, str]] = set()            # lancées, liste pas encore réécrite (disque plein) : jamais deux fois


def relancer() -> None:
    """Minuteries reportées, une fois chacune : oubliées dès que systemd a répondu, même par un refus (unité retirée entre-temps),
    gardées pour la minute suivante s'il est muet."""
    with _verrou():
        if en_pause():
            return
        for p in (MINUTERIES, _dans_run('minuteries.json')):
            d = _lire(p)
            l = sorted({x for x in d if isinstance(x, str) and UNITE_RE.fullmatch(x)}) if isinstance(d, list) else []
            gardees = [x for x in l if _reportee(x)]         # version à l'essai : la réplication seule repart
            l = [x for x in l if x not in gardees]
            while l:
                if (p, l[0]) in _lancees:
                    l.pop(0)
                    continue
                try:
                    rc = subprocess.run(['systemctl', 'start', '--no-block', l[0]], capture_output=True, timeout=10).returncode
                except (OSError, subprocess.TimeoutExpired):
                    return
                if rc and _etat_service(l[0]) == 'inconnu':
                    return
                print(f'{l[0]} : ' + ('relancée' if rc == 0 else 'relance refusée') + ' après la mise en service', flush=True)
                fait = (p, l.pop(0))
                _lancees.add(fait)
                with contextlib.suppress(OSError):
                    _ecrire(p, sorted(l + gardees), 0o600)
                    _lancees.discard(fait)                   # sortie de la liste : reportée de nouveau, elle repart
            if gardees:
                continue
            with contextlib.suppress(OSError):
                os.unlink(p)
            if not os.path.lexists(p):                       # disque en lecture seule : la liste reste, elles ne repartent pas
                _lancees.difference_update({x for x in _lancees if x[0] == p})


# ================================================================================================ opérations du moteur
MOTEUR = False                        # vrai dans le moteur (agent/server.py), qui tient ce registre
_actives: dict[int, tuple[str, float]] = {}
_numeros = itertools.count(1)
REPORTEES = tuple                     # opérations gardées en mémoire par le moteur et relancées à la fin d'une autre (server.py)


@contextlib.contextmanager
def operation(op: str, ecrit: bool, suite: bool = False):
    """Autour de chaque opération du moteur. Annoncée AVANT de lire la pause ; le crochet pose la pause avant de lire les
    annonces : l'un des deux voit toujours l'autre. Pause pas encore fermée : la haute disponibilité et la suite d'un travail
    commencé (`suite`, SUITES) passent."""
    if op in LIBRES or not (ecrit or op in LONGUES):
        yield
        return
    n = next(_numeros)
    try:
        if op not in REDEMARRAGES:
            _actives[n] = (op, time.monotonic())
        d = en_pause()
        if d and (d.get('ferme') or not (suite or op in SUITES or op.startswith('ha.'))):
            raise EnPause()
        yield
    finally:
        _actives.pop(n, None)


def operations() -> list[dict]:
    """Opération « voie.travaux » du moteur : ce qu'il est en train de faire."""
    # une opération passe de « active » à « reportée », puis de « reportée » à « active » : actives lues avant et après
    actives, reportees, ensuite = dict(_actives), REPORTEES(), dict(_actives)
    t = time.monotonic()
    return [{'op': op, 'depuis': round(t - d, 1)} for op, d in {**actives, **ensuite}.values()] + [{'op': op, 'depuis': 0} for op in reportees]


# ================================================================================================ ce qui fait attendre
def _moteur() -> tuple[set[str], set[str]]:
    if MOTEUR:
        l = operations()
    else:
        from .api import agent
        l = agent.call('voie.travaux', {}, 'kstore-ctl', timeout=20)
    ici, bloques = set(), set()
    for x in l:
        (bloques if x['depuis'] > OPERATION_MAX else ici).add(NOMS.get(x['op'], OPERATION))
    return ici, bloques


def _api() -> tuple[set[str], set[str]]:
    """Travaux annoncés par l'interface (travaux.py). Interface arrêtée ou en échec : des restes, une version qui la répare ne
    doit pas les attendre."""
    if _etat_service('kstore-api.service') in ('inactive', 'failed'):
        return set(), set()
    ici, bloques = set(), set()
    for d in TRAVAUX_API:
        try:
            fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)      # dossier du service : jamais un lien
        except OSError:
            continue
        try:
            with os.scandir(fd) as entrees:
                for e in itertools.islice(entrees, 1000):
                    nom = e.name.split('-')[0]
                    if nom not in API:
                        continue
                    try:
                        age = _horloge() - e.stat(follow_symlinks=False).st_mtime   # daté par la même horloge (travaux.py)
                    except OSError:                                                 # travail fini entre-temps
                        continue
                    (bloques if age > DUREES[nom] else ici).add(API[nom])
        finally:
            os.close(fd)
    return ici, bloques


def _reconstructions() -> set[str]:
    """RAID et pools en reconstruction, en vérification ou en changement de forme."""
    out = set()
    for f in glob.glob('/sys/block/md*/md/sync_action'):
        try:
            with open(f, encoding='ascii', errors='replace') as h:
                a = h.read(32).strip()
        except FileNotFoundError:
            continue
        if a not in ('idle', 'frozen', ''):
            out.add(f'RAID {f.split("/")[3]} : {a} en cours')
    return out | _pools()


def _zpool(*a: str) -> str:
    p = subprocess.run(['zpool', *a], capture_output=True, text=True, timeout=60)
    if p.returncode:
        raise RuntimeError(f'zpool {a[0]} : code {p.returncode}')
    return p.stdout


def _pools() -> set[str]:
    """Pools ZFS : tout ce que « zpool status » donne pour en cours (scrub, resilver, extension raidz, retrait de disque). Lecture en échec
    ou incomplète : exception, jamais « rien en cours »."""
    from .agent import storage
    out: set[str] = set()
    if not storage._zfs_ok():
        return out
    for nom in _zpool('list', '-H', '-o', 'name').split('\n'):
        if not nom:
            continue
        z = json.loads(_zpool('status', '-j', '--json-int', nom))['pools'][nom]
        if not isinstance(z.get('state'), str):
            raise RuntimeError(f'pool {nom} : état illisible')
        for cle, s in z.items():
            if isinstance(s, dict) and cle.endswith('_stats') and cle != 'checkpoint_stats' and s.get('state') in ('SCANNING', 'ACTIVE', 1):
                out.add(f'pool {nom} : {str(s.get("function") or cle.removesuffix("_stats")).lower()} en cours')
    return out


def _verrous_tenus(motif: str) -> bool:
    """Un des fichiers est tenu par flock(2) : lu dans /proc/locks, sans jamais prendre le verrou (un vrai travail serait refusé)."""
    voulus = set()
    for f in glob.glob(motif):
        with contextlib.suppress(OSError):
            voulus.add(os.stat(f).st_ino)
    if not voulus:
        return False
    with open('/proc/locks', encoding='ascii') as f:
        for l in f:
            m = re.search(r'FLOCK\s+\S+\s+\S+\s+-?\d+\s+\S+:\S+:(\d+)\s', l)
            if m and '->' not in l and int(m[1]) in voulus:
                return True
    return False


def _reception() -> bool:
    """Une autre machine envoie une réplication (kstore.replserve, lancé par SSH)."""
    for p in glob.glob('/proc/[0-9]*/cmdline'):
        try:
            with open(p, 'rb') as f:
                a = f.read(4096).split(b'\0')
        except OSError:
            continue
        # rrsync : peut survivre un instant à son parent tué
        if b'kstore.replserve' in a or any(x.endswith(b'/rrsync') for x in a[:3]):
            return True
    for f in glob.glob(_dans_run('recue-*')):            # reçue, la source se reconnecte pour la valider
        with contextlib.suppress(OSError):
            if _horloge() - os.lstat(f).st_mtime < VALIDATION:
                return True
    return False


def reception_a_valider(source: str, vol: str) -> None:
    """Fichiers reçus, pas encore validés : rien n'est perdu si ce repère manque, la source recommence."""
    with contextlib.suppress(OSError):
        f = _dans_run(f'recue-{source}-{vol}')
        os.close(os.open(f, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600))
        os.utime(f, (_horloge(),) * 2)


def reception_validee(source: str, vol: str) -> None:
    with contextlib.suppress(OSError):
        os.unlink(_dans_run(f'recue-{source}-{vol}'))


def _s3() -> tuple[bool, bool]:
    """(requête à attendre, tenue pour bloquée) : fichier de la passerelle S3, daté de sa plus ancienne requête en cours, 0 : aucune.
    Pause fermée : toute requête compte, les nouvelles sont refusées."""
    try:
        st = os.lstat(S3_REQUETES)
    except OSError:
        return False, False
    if not stat.S_ISREG(st.st_mode) or _etat_service('kstore-s3.service') in ('inactive', 'failed'):
        return False, False
    if not st.st_mtime:
        return False, False
    age = _horloge() - st.st_mtime
    return (False, True) if age > S3_MAX else (age >= S3_COURTE or bool((en_pause() or {}).get('ferme')), False)


def occupe() -> tuple[list[str], list[str]]:
    """(travaux en cours, travaux tenus pour bloqués) sur cette machine, hors cluster. Exception : contrôle impossible."""
    from . import majcluster
    from .agent import appbackup, maintenance, network
    ici, bloques = _moteur()
    a, b = _api()
    ici |= a
    bloques |= b
    ici |= _reconstructions()
    if maintenance.ops_actives():
        ici.add(ASSISTANT)
    if _verrous_tenus('/run/kstore/repl-*.lock'):
        ici.add(EMISE)
    if _reception():
        ici.add(RECUE)
    en_cours, bloque = _s3()
    if en_cours:
        ici.add(S3)
    if bloque:
        bloques.add(S3)
    if os.path.exists(appbackup.STAGE) or any(_etat_service(u) not in ('inactive', 'failed') for u in
                                              ('kstore-appbackup-restore.service', 'kstore-appbackup-restore.timer')):
        ici.add(RESTAURATION)
    if os.path.exists(network.NET_PENDING):
        ici.add(RESEAU)
    if (_lire(majcluster.ETAT) or {}).get('etat') == 'en_cours':
        ici.add(MAJ_CLUSTER)
    if _etat_service('kstore-socle-maj.service') not in ('inactive', 'failed'):
        ici.add(MAJ)
    return sorted(ici), sorted(bloques - ici)


def cluster(pair: bool = True) -> str | None:
    """Raison d'attendre propre au cluster (agent/ha_voie.py) ; None : nœud seul, ou nœud passif prêt."""
    from .agent import ha_voie
    return ha_voie.raison(pair)


def interrompus(delai: float = 20) -> list[str]:
    """Ce qu'un redémarrage immédiat interromprait. Réponse toujours rendue : contrôle en panne ou trop long = à confirmer, jamais
    un refus sans issue ni une page qui attend."""
    vu: list = []

    def essai():
        try:
            c = cluster(pair=False)
            vu.append(occupe()[0] + ([c] if c else []))
        except Exception as e:  # noqa: BLE001
            vu.append([IMPOSSIBLE + type(e).__name__])
    t = threading.Thread(target=essai, daemon=True)
    t.start()
    t.join(delai)
    return (list(vu[0]) if vu else [IMPOSSIBLE + 'délai dépassé']) + ([BASCULE] if en_pause() else [])


RESTAURATION_LANCEE = 60                # secondes entre le dépôt du fichier à restaurer et le départ de son unité


def _restaure() -> bool:
    """Restauration lancée ou sur le point de l'être. Fichier laissé par une restauration interrompue : ne compte plus."""
    from .agent import appbackup
    if any(_etat_service(f'kstore-appbackup-restore.{u}') not in ('inactive', 'failed') for u in ('service', 'timer')):
        return True
    with contextlib.suppress(OSError):
        return -RESTAURATION_LANCEE < time.time() - os.lstat(appbackup.STAGE).st_mtime < RESTAURATION_LANCEE
    return False


def _image_libre() -> bool:
    """Verrou des images du socle, rendu à la mort du processus : écriture ou mise en service lancée d'ailleurs, le shell de root."""
    from . import socle_kstore
    if not socle_kstore.actif():
        return True
    try:
        with socle_kstore.socle()._verrou_maj(attendre=False) as libre:
            return bool(libre)
    except Exception as e:  # noqa: BLE001 - illisible : l'arrêt reste possible
        journal(f'verrou des images illisible : {type(e).__name__} : {e}', 'warning')
        return True


def intouchables(verrou: bool = False) -> list[str]:
    """Ce que ni extinction ni redémarrage n'interrompt, même forcés (même règle que ksocle.appliance.voie.intouchables).
    `verrou` : essaie aussi celui des images, au moment d'agir seulement."""
    ici = ([RESTAURATION] if _restaure() else []) + ([BASCULE] if (en_pause() or {}).get('voie') in VOIES else []) \
        + ([MAJ] if _etat_service('kstore-socle-maj.service') not in ('inactive', 'failed') else [])
    return ici or ([MAJ] if verrou and not _image_libre() else [])


def exiger_interruptible() -> None:
    if ici := intouchables(verrou=True):
        raise PlanError(", ".join(ici) + ATTENDRE)


def a_confirmer(ici: list[str]) -> str:
    return f'{", ".join(ici)}{A_CONFIRMER}'


# ================================================================================================ partages
def partages() -> list[str]:
    """Ce que le noyau et Samba servent en ce moment : exports NFS, cibles iSCSI et leurs LUN, espaces NVMe/TCP, services. Un nom par
    élément ; lecture seule."""
    out = set()
    with contextlib.suppress(FileNotFoundError):
        with open('/var/lib/nfs/etab', encoding='utf-8', errors='replace') as f:
            out |= {'nfs ' + re.split(r'\(', l.strip(), maxsplit=1)[0] for l in f if l.strip() and not l.startswith('#')}
    base = '/sys/kernel/config/target/iscsi'
    out |= {'iscsi ' + os.path.relpath(p, base) for p in glob.glob(f'{base}/iqn.*/tpgt_*/lun/lun_*')}
    for p in glob.glob(f'{base}/iqn.*/tpgt_*/enable'):
        with contextlib.suppress(FileNotFoundError), open(p, encoding='ascii') as f:
            if f.read(8).strip() == '1':
                out.add('iscsi ' + os.path.relpath(os.path.dirname(p), base))
    base = '/sys/kernel/config/nvmet'
    out |= {'nvme ' + os.path.relpath(p, base) for p in glob.glob(f'{base}/ports/*/subsystems/*')}
    for p in glob.glob(f'{base}/subsystems/*/namespaces/*/enable'):
        with contextlib.suppress(FileNotFoundError), open(p, encoding='ascii') as f:
            if f.read(8).strip() == '1':
                out.add('nvme ' + os.path.relpath(os.path.dirname(p), base))
    out |= {f'service {u}' for u in SERVICES_PARTAGES if _etat_service(u) == 'active'}
    return sorted(out)


def partages_perdus() -> list[str]:
    """Pendant une mise en service par les seuls services : partages servis avant et plus maintenant."""
    d = en_pause()
    if not d or d.get('voie') != 'services':
        return []
    avant = _lire(_dans_run('partages.json'))
    return sorted(set(avant) - set(partages())) if isinstance(avant, list) else []


# ================================================================================================ mise à jour retenue
def _noter(ici: list[str]) -> None:
    """Depuis quand la mise en service est refusée, sans un moment libre vu entre-temps. L'alerte, une fois posée, n'est levée que
    par une bascule accordée ou par le démarrage suivant."""
    from . import socle_kstore
    d, t = _lire(_dans_run('retenue.json')), _horloge()
    try:
        debut, dernier = float(d['debut']), float(d['dernier'])
    except (KeyError, TypeError, ValueError):
        debut = dernier = t
    if t - dernier > RETENUE_OUBLI:                          # autre demande, sans rapport
        debut = t
    _ecrire(_dans_run('retenue.json'), {'debut': debut, 'dernier': t}, 0o600)
    if t - debut > RETENUE_MAX:
        raison = ', '.join(ici)
        socle_kstore.alerte(ALERTE, 'warn', f'mise à jour installée mais retenue depuis plus d\'un jour ({raison}). Terminer ou arrêter '
                            'ce travail, ou demander un redémarrage complet, qui la met en service.\n'
                            f'an installed update has been held back for more than a day ({en_anglais(raison)}). Finish or stop this '
                            'work, or ask for a full restart, which puts it into service.')


def plus_retenue() -> None:
    from . import socle_kstore
    with contextlib.suppress(OSError):
        os.unlink(_dans_run('retenue.json'))
    socle_kstore.alerte(ALERTE, 'ok', '')


def alertes() -> list[dict]:
    """Alerte « mise à jour retenue » en cours, pour la page « Système immuable »."""
    from .agent import alertes as a
    d = _lire(f'{a.SOURCES_DIR}/{ALERTE}.json')
    return [d] if isinstance(d, dict) and d.get('key') == ALERTE else []


# ================================================================================================ crochet du socle
def _dire_bloques(bloques: list[str]) -> None:
    if bloques:
        journal(f'mise en service : {", ".join(bloques)} depuis plus longtemps que prévu : tenu pour bloqué, plus attendu', 'warning')


def _tout() -> tuple[list[str], list[str]]:
    c = cluster()                                        # d'abord : sur un nœud qui sert, rien d'autre ne compte
    if c:
        return [c], []
    return occupe()


def verifier(voie: str) -> int:
    ici, bloques = _tout()
    if ici:
        print(', '.join(ici))
        _noter(ici)
        return PLUS_TARD
    with contextlib.suppress(OSError):                   # libre : le compte d'un jour repart de zéro, une alerte posée reste
        os.unlink(_dans_run('retenue.json'))
    _dire_bloques(bloques)
    return 0


def _configuration_signee(voie: str) -> str | None:
    """La machine repartira de la dernière version signée : l'enregistrement ne doit pas être en échec. Voie « services » : /etc
    reste en place."""
    if voie == 'services':
        return None
    from . import socle_kstore
    e = (socle_kstore.socle().config_courante() or {}).get('echec_enregistrement')
    return 'configuration pas enregistrée : les derniers changements seraient perdus' if e else None


def avant(voie: str) -> int:
    c = cluster()                                        # avant la pause : elle ne doit pas gêner un nœud qui sert
    if c:
        print(c)
        _noter([c])
        return PLUS_TARD
    try:
        _poser(voie, False)
        fin = _horloge() + ATTENTE
        while True:
            ici, bloques = occupe()
            if not ici:
                _poser(voie, True)
                ici, bloques = _tout()                   # dernier regard : plus aucune écriture ne commence
                limite = _horloge() + S3_FIN
                while ici == [S3] and _horloge() < limite:      # dernières requêtes S3, même courtes
                    time.sleep(PAS)
                    ici, bloques = _tout()
                if not ici:
                    break
                _poser(voie, False)
            if _horloge() >= fin:
                lever()
                print(f'{", ".join(ici)} : pas fini après {ATTENTE} s, réessayer plus tard')
                _noter(ici)
                return PLUS_TARD
            time.sleep(PAS)
        if r := _configuration_signee(voie):
            lever()
            print(r)
            _noter([r])
            return PLUS_TARD
        if voie == 'services':
            _ecrire(_dans_run('partages.json'), partages(), 0o600)
    except BaseException:
        lever()
        raise
    _dire_bloques(bloques)
    with contextlib.suppress(Exception):                 # accord donné : une alerte non levée ne le retire pas
        plus_retenue()
    journal(f'mise en service ({voie}) : aucun travail en cours, nouveaux travaux suspendus')
    return 0


def apres(voie: str, resultat: str) -> int:
    lever()
    journal(f'mise en service ({voie}) : {resultat}, travaux repris')
    return 0


def crochet(a: list[str]) -> int:
    """kstore-ctl socle-voie-prete …"""
    if len(a) == 3 and a[0] == 'apres' and a[1] in VOIES:
        return apres(a[1], a[2][:40])
    if len(a) == 3 and a[:2] == ['apres', 'nettoyage']:      # redémarrage accordé (socle-nettoyage-pret) puis abandonné
        from .cli import call
        try:
            call('ha.redemarrage_abandonner', {}, timeout=60)
        except (Exception, SystemExit) as e:  # noqa: BLE001 - le moteur le rend de lui-même au bout de quelques minutes
            print(f'accord de redémarrage pas encore rendu : {e}')
        return 0
    if len(a) != 2 or a[0] not in ('verifier', 'avant') or a[1] not in VOIES:
        print('socle-voie-prete verifier|avant VOIE, apres VOIE RESULTAT')
        return 2
    if a[1] not in PERMISES:
        print('redémarrage du système seul interdit : le noyau garderait DRBD et les partages en service')
        return 1
    try:
        return verifier(a[1]) if a[0] == 'verifier' else avant(a[1])
    except Exception as e:  # noqa: BLE001
        # contrôle en panne : impossible de dire si un travail est en cours, rien n'est coupé ; le redémarrage complet confirmé, qui
        # n'appelle pas ce crochet, reste l'issue (disque ou /run plein : la note peut échouer aussi)
        with contextlib.suppress(Exception):
            journal(f'socle-voie-prete {" ".join(a)} : {type(e).__name__} : {e}', 'err')
        ici = IMPOSSIBLE + type(e).__name__
        print(ici)
        with contextlib.suppress(Exception):
            _noter([ici])
        # plus tard, jamais « voie suivante » : un kexec couperait des partages que « services » laissait servis
        return PLUS_TARD
