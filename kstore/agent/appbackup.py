"""Sauvegarde de l'application (.kbak, kstore/appbackup.py) côté moteur root : création, destinations (SMB 2/3, NFS,
SFTP), sauvegarde planifiée avec rétention, contrôle d'un fichier et lancement de la restauration.

- Réglages : /etc/kstore/appbackup/config.json (sans secret). Phrase de passe de chiffrement et mots de passe des
  destinations : /etc/kstore/appbackup/secrets.enc, chiffré en AES-256-GCM par la clé de la machine
  /etc/kstore/appbackup/cle (0600 root) ; jamais renvoyés à l'interface.
- Clé SSH de la destination SFTP : /etc/kstore/appbackup/id_ed25519 (clé publique à déposer sur le serveur), clé
  d'hôte épinglée au premier contact dans /etc/kstore/appbackup/known_hosts.
- Copies locales et fichiers reçus : /var/lib/kstore/appbackup/ (kstore:kstore 0750, hors sauvegarde) ; état des
  exécutions : /var/lib/kstore-agent/appbackup.json (propre à la machine, hors sauvegarde).
- Planification : /etc/systemd/system/kstore-appbackup.timer (écrit ici) → kstore-appbackup.service →
  ``kstore-ctl appbackup-run`` → opération ``appbackup.run``.
- Restauration : contrôles ici, sauvegarde automatique de l'état courant, puis ``kstore-ctl appbackup-apply`` dans
  une unité transitoire (systemd-run) : elle arrête l'API et le moteur, écrit les fichiers et redémarre les services.
"""
from __future__ import annotations

import contextlib
import datetime
import glob
import grp
import hashlib
import hmac
import json
import os
import pwd
import re
import secrets as _secrets
import shutil
import socket
import stat
import subprocess
import tempfile
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ksocle.appbackup import MESSAGES, mot_de_passe_ailleurs

from .. import __version__, heure
from .. import appbackup as kb
from .plan import PlanError
from .sysrun import CmdError, dossier_du_service, log, read, run, write_atomic

CONF_DIR = '/etc/kstore/appbackup'
CONF = f'{CONF_DIR}/config.json'
CLE = f'{CONF_DIR}/cle'
SECRETS = f'{CONF_DIR}/secrets.enc'
SSH_KEY = f'{CONF_DIR}/id_ed25519'
KNOWN = f'{CONF_DIR}/known_hosts'
ETAT = '/var/lib/kstore-agent/appbackup.json'
LOCAL = '/var/lib/kstore/appbackup'
COPIES = f'{LOCAL}/local'
RECUS = f'{LOCAL}/incoming'
AVANT = f'{LOCAL}/avant-restauration'
RAPPORT = f'{LOCAL}/restauration.json'
# journal d'audit de la machine copié avant chaque restauration (root seul, hors sauvegarde : motif appbackup* des
# exclus de kstore/appbackup.py)
AUDIT_AVANT = '/var/lib/kstore-agent/appbackup-audit'
BASE = '/var/lib/kstore/kstore.db'
STAGE = '/var/lib/kstore-agent/appbackup-restore.kbak'
STAGE_PASS = '/run/kstore/appbackup-restore.pass'
STAGE_OPTS = '/var/lib/kstore-agent/appbackup-restore.json'
TIMER = '/etc/systemd/system/kstore-appbackup.timer'
MNT = '/run/kstore/appbackup-mnt'
ALERTE = 'appbackup'
DESTINATION_MDP = MESSAGES['destination_mdp'][0]

TYPES = ('smb', 'nfs', 'sftp')
JOURS = ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')
ID_RE = re.compile(r'^[a-z0-9][a-z0-9-]{0,30}$')
HOTE_RE = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$|^\[?[0-9a-fA-F:]+\]?$')
CHEMIN_RE = re.compile(r'^[A-Za-z0-9._/ -]{0,200}$')
PARTAGE_RE = re.compile(r'^[A-Za-z0-9._$ -]{1,80}$')
COMPTE_RE = re.compile(r'^[A-Za-z0-9._@\\-]{1,104}$')
DOMAINE_RE = re.compile(r'^[A-Za-z0-9._-]{0,64}$')
EXPORT_RE = re.compile(r'^/[A-Za-z0-9._/-]{0,250}$')

DEFAUT = {'enabled': False, 'time': '02:00', 'days': [], 'retention': 14, 'local_keep': 3, 'destinations': []}

# Services repris tels qu'ils étaient (activé au démarrage, en marche) sur la machine sauvegardée
SERVICES = ('smbd.service', 'nmbd.service', 'winbind.service', 'nfs-server.service', 'rtslib-fb-targetctl.service',
            'kstore-nvmet.service', 'kstore-firewall.service', 'kstore-ha.service', 'kstore-drbd-arret.service',
            'kstore-witness.service', 'kstore-repl-sshd.service', 'kstore-s3.service', 'kstore-recycle.timer',
            'rsyslog.service', 'chrony.service', 'systemd-timesyncd.service')
UNITES_GENEREES = ('srv-kstore*.mount', 'kstore-snap-*.timer', 'kstore-job-*.timer', 'kstore-replication-*.timer',
                   'kstore-appbackup.timer', 'kstore-rapport.timer')


# --------------------------------------------------------------------------------------------- réglages
def _valider_dest(d: dict) -> dict:
    if not isinstance(d, dict):
        raise PlanError('destination : objet attendu')
    t = d.get('type')
    if t not in TYPES:
        raise PlanError('destination : type smb, nfs ou sftp')
    i = str(d.get('id') or '')
    if not ID_RE.fullmatch(i):
        raise PlanError('destination : identifiant en minuscules, chiffres et « - » (31 caractères)')
    host = str(d.get('host') or '').strip()
    if not HOTE_RE.fullmatch(host):
        raise PlanError('destination : adresse ou nom du serveur invalide')
    path = str(d.get('path') or '').strip().strip('/')
    if not CHEMIN_RE.fullmatch(path) or '..' in path.split('/'):
        raise PlanError('destination : dossier invalide (lettres, chiffres, « . _ - / » et espaces)')
    out = {'id': i, 'type': t, 'enabled': d.get('enabled', True) is not False, 'host': host, 'path': path,
           'label': str(d.get('label') or '')[:80]}
    if t == 'smb':
        share = str(d.get('share') or '').strip()
        if not PARTAGE_RE.fullmatch(share):
            raise PlanError('SMB : nom du partage invalide')
        user = str(d.get('user') or '').strip()
        if user and not COMPTE_RE.fullmatch(user):
            raise PlanError('SMB : compte invalide')
        dom = str(d.get('domain') or '').strip()
        if not DOMAINE_RE.fullmatch(dom):
            raise PlanError('SMB : domaine invalide')
        ver = str(d.get('smb_version') or '3')
        if ver not in ('3', '2', 'auto'):
            raise PlanError('SMB : version 3, 2 ou auto')
        out.update(share=share, user=user, domain=dom, smb_version=ver)
    elif t == 'nfs':
        exp = str(d.get('export') or '').strip()
        if not EXPORT_RE.fullmatch(exp) or '..' in exp.split('/'):
            raise PlanError('NFS : export invalide (chemin absolu)')
        ver = str(d.get('nfs_version') or '4.2')
        if ver not in ('4.2', '4.1', '4', '3'):
            raise PlanError('NFS : version 4.2, 4.1, 4 ou 3')
        out.update(export=exp, nfs_version=ver)
    else:
        user = str(d.get('user') or '').strip()
        if not re.fullmatch(r'[a-z_][a-z0-9_.-]{0,31}', user):
            raise PlanError('SFTP : compte invalide')
        port = int(d.get('port') or 22)
        if not 1 <= port <= 65535:
            raise PlanError('SFTP : port invalide')
        out.update(user=user, port=port)
    return out


def valider(cfg: dict) -> dict:
    if not isinstance(cfg, dict):
        raise PlanError('réglages : objet attendu')
    t = str(cfg.get('time') or '02:00')
    if not re.fullmatch(r'([01]\d|2[0-3]):[0-5]\d', t):
        raise PlanError('heure : HH:MM')
    days = [x for x in (cfg.get('days') or []) if x in JOURS]
    ret = int(cfg.get('retention') if cfg.get('retention') is not None else 14)
    if not 1 <= ret <= 365:
        raise PlanError('rétention : 1 à 365 fichiers')
    loc = int(cfg.get('local_keep') if cfg.get('local_keep') is not None else 3)
    if not 1 <= loc <= 30:
        raise PlanError('copies locales : 1 à 30')
    dests = [_valider_dest(d) for d in (cfg.get('destinations') or [])]
    if len(dests) > 4:
        raise PlanError('4 destinations au plus')
    if len({d['id'] for d in dests}) != len(dests):
        raise PlanError('destinations : identifiants en double')
    return {'enabled': bool(cfg.get('enabled')), 'time': t, 'days': sorted(set(days), key=JOURS.index),
            'retention': ret, 'local_keep': loc, 'destinations': dests}


def config(strict: bool = False) -> dict:
    """Réglages ; illisibles : ceux par défaut, ou l'erreur avec `strict`."""
    try:
        return valider(json.loads(read(CONF, '') or 'null') or DEFAUT)
    except (ValueError, PlanError):
        if strict:
            raise
        return dict(DEFAUT)


def _cle_machine() -> bytes:
    if not os.path.exists(CLE):
        os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
        write_atomic(CLE, _secrets.token_bytes(32), 0o600)
    with open(CLE, 'rb') as f:
        k = f.read()
    if len(k) != 32:
        raise PlanError(f'clé de la machine illisible ({CLE})')
    return k


def _secrets_lire() -> dict:
    if not os.path.exists(SECRETS):
        return {}
    with open(SECRETS, 'rb') as f:
        raw = f.read()
    try:
        return json.loads(AESGCM(_cle_machine()).decrypt(raw[:12], raw[12:], b'kstore-appbackup-secrets'))
    except Exception:
        raise PlanError('secrets de la sauvegarde illisibles (clé de la machine changée) : ressaisir la phrase de '
                        'passe et les mots de passe des destinations')


def _secrets_ecrire(s: dict):
    nonce = os.urandom(12)
    ct = AESGCM(_cle_machine()).encrypt(nonce, json.dumps(s).encode(), b'kstore-appbackup-secrets')
    write_atomic(SECRETS, nonce + ct, 0o600)


def _etat() -> dict:
    try:
        return json.loads(read(ETAT, '') or 'null') or {}
    except ValueError:
        return {}


def _etat_ecrire(e: dict):
    write_atomic(ETAT, json.dumps(e, ensure_ascii=False, indent=1), 0o600)


def _kstore_ids() -> tuple[int, int]:
    try:
        p = pwd.getpwnam('kstore')
        return p.pw_uid, p.pw_gid
    except KeyError:
        return 0, 0


def _dossier(d: str):
    uid, gid = _kstore_ids()
    for x in (LOCAL, d):
        os.close(dossier_du_service(x, uid, gid))


def ecrire_timer(cfg: dict):
    if not cfg['enabled']:
        if os.path.exists(TIMER):
            run(['systemctl', 'disable', '--now', 'kstore-appbackup.timer'], check=False, quiet=True)
            os.unlink(TIMER)
            run(['systemctl', 'daemon-reload'], check=False, quiet=True)
        return
    jours = (','.join(cfg['days']) + ' ') if cfg['days'] and len(cfg['days']) < 7 else ''
    texte = ('[Unit]\nDescription=kstore : sauvegarde planifiée de l\'application (.kbak)\n\n'
             f'[Timer]\nOnCalendar={jours}*-*-* {cfg["time"]}:00\nPersistent=true\n'
             'Unit=kstore-appbackup.service\n\n[Install]\nWantedBy=timers.target\n')
    if read(TIMER) != texte:
        write_atomic(TIMER, texte, 0o644)
        run(['systemctl', 'daemon-reload'], check=False, quiet=True)
    run(['systemctl', 'enable', '--now', 'kstore-appbackup.timer'], check=False, quiet=True)
    run(['systemctl', 'restart', 'kstore-appbackup.timer'], check=False, quiet=True)


def _sftp_pub() -> str | None:
    t = read(SSH_KEY + '.pub')
    return t.strip() if t else None


def sftp_cle() -> str:
    if not os.path.exists(SSH_KEY):
        os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
        run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', f'kstore-appbackup@{socket.gethostname()}',
             '-f', SSH_KEY], quiet=True)
    return _sftp_pub()


def _prochaine() -> int | None:
    if not os.path.exists(TIMER):
        return None
    p = run(['systemctl', 'list-timers', '--all', '-o', 'json', 'kstore-appbackup.timer'], check=False, quiet=True)
    try:
        t = json.loads(p.stdout or '[]')
        return int(t[0]['next'] // 1_000_000) if t and t[0].get('next') else None
    except (ValueError, KeyError, TypeError):
        return None


def _fichiers(d: str) -> list[dict]:
    out = []
    for p in sorted(glob.glob(f'{d}/*.kbak'), reverse=True):
        try:
            h = kb.entete_fichier(p)
        except (kb.Erreur, OSError):
            h = {}
        out.append({'name': os.path.basename(p), 'size': os.path.getsize(p), 'mtime': int(os.path.getmtime(p)),
                    'host': h.get('host'), 'app_version': h.get('version'), 'created': h.get('created')})
    return out


def status() -> dict:
    cfg = config()
    try:
        s = _secrets_lire()
    except PlanError as e:
        s, err = {}, str(e)
    else:
        err = None
    e = _etat()
    for d in cfg['destinations']:
        d['password_set'] = bool(s.get('dest:' + d['id'])) if d['type'] == 'smb' else None
    return {'config': cfg, 'passphrase_set': bool(s.get('passphrase')), 'secrets_error': err,
            'sftp_public_key': _sftp_pub(), 'next_run': _prochaine(), 'last': e.get('last'),
            'last_success': e.get('last_success'), 'history': (e.get('history') or [])[:20],
            'anciennes': anciennes(),
            'local': _fichiers(COPIES), 'pre_restore': _fichiers(AVANT), 'restore_report': _rapport()}


def resume() -> dict:
    """Tableau de bord : dernière réussite, dernier échec, planification."""
    cfg, e = config(), _etat()
    return {'enabled': cfg['enabled'], 'destinations': len([d for d in cfg['destinations'] if d['enabled']]),
            'last': e.get('last'), 'last_success': e.get('last_success'), 'next_run': _prochaine()}


def _rapport() -> dict | None:
    try:
        return json.loads(read(RAPPORT, '') or 'null')
    except ValueError:
        return None


def _mdp_ailleurs(avant: dict | None, d: dict) -> bool:
    """Le mot de passe enregistré pour `avant` (None : destination inconnue) partirait vers une autre machine, ou pour un
    autre compte, s'il servait à `d` : à ressaisir. SMB seulement : NFS et SFTP (clé) n'envoient pas de mot de passe."""
    def commune(x: dict) -> dict:
        return {'type': x.get('type'), 'hote': x.get('host'), 'port': x.get('port')}
    avant = avant or {}
    return d['type'] == 'smb' and (mot_de_passe_ailleurs(commune(avant), commune(d))
                                   or any(avant.get(k) != d.get(k) for k in ('user', 'domain')))


def config_set(a: dict) -> dict:
    cfg = valider(a.get('config') or {})
    s = _secrets_lire() if os.path.exists(SECRETS) else {}
    avant = {d['id']: d for d in config()['destinations']}
    for d in cfg['destinations']:
        if s.get('dest:' + d['id']) and (a.get('passwords') or {}).get(d['id']) is None and _mdp_ailleurs(avant.get(d['id']), d):
            raise PlanError(DESTINATION_MDP)
    if a.get('passphrase') is not None:
        ph = str(a['passphrase'])
        if len(ph) < kb.PHRASE_MIN or len(ph) > 256:
            raise PlanError(f'phrase de passe : {kb.PHRASE_MIN} à 256 caractères')
        s['passphrase'] = ph
    ids = {d['id'] for d in cfg['destinations']}
    for i, pw in (a.get('passwords') or {}).items():
        if i not in ids:
            continue
        if pw is None:
            continue
        if not isinstance(pw, str) or len(pw) > 256 or '\n' in pw:
            raise PlanError('mot de passe de destination invalide')
        if pw == '':
            s.pop('dest:' + i, None)
        else:
            s['dest:' + i] = pw
    for k in list(s):
        if k.startswith('dest:') and k[5:] not in ids:
            del s[k]
    if cfg['enabled'] and not s.get('passphrase'):
        raise PlanError('sauvegarde planifiée : choisir d\'abord la phrase de passe de chiffrement')
    os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
    write_atomic(CONF, json.dumps(cfg, ensure_ascii=False, indent=1), 0o600)
    _secrets_ecrire(s)
    if any(d['type'] == 'sftp' for d in cfg['destinations']):
        sftp_cle()
    ecrire_timer(cfg)
    return status()


# --------------------------------------------------------------------------------------------- destinations
class DestError(CmdError):
    """Échec sur une destination, dit en une phrase (CmdError veut une commande, un code et ses sorties : appelée avec une
    phrase, elle levait TypeError, et l'échec d'une sauvegarde planifiée ne donnait ni compte rendu ni alerte)."""

    def __init__(self, message: str):
        self.argv, self.code, self.out, self.err = [], 1, '', message
        RuntimeError.__init__(self, message)


def _plafonner(argv: list[str], octets: int) -> list[str]:
    """Taille des fichiers écrits par la commande bornée par le noyau (RLIMIT_FSIZE) : un serveur qui envoie sans fin
    ne remplit pas la partition du moteur."""
    return ['prlimit', f'--fsize={octets + 1}', *argv] if octets else argv


class _Dest:
    """Accès à une destination : écrire un fichier, lister ceux d'une extension (.kbak ; .kconf : kstore/appliance.py), lire, supprimer."""

    def __init__(self, d: dict, pw: str | None, ext: str = '.kbak', valide=None):
        self.d, self.pw, self.ext, self.valide = d, pw, ext, valide or kb.nom_valide

    # ------------------------------------------------------------------ SMB (smbclient, fichier d'authentification)
    def _smb(self, cmd: str, timeout: int = 300, plafond: int = 0) -> subprocess.CompletedProcess:
        d = self.d
        fd, auth = tempfile.mkstemp(prefix='kbak-smb-', dir='/run/kstore')
        try:
            with os.fdopen(fd, 'w') as f:
                f.write(f'username = {d.get("user") or "guest"}\npassword = {self.pw or ""}\n')
                if d.get('domain'):
                    f.write(f'domain = {d["domain"]}\n')
            argv = ['smbclient', f'//{d["host"]}/{d["share"]}', '-A', auth, '--option=client min protocol=SMB2_02']
            if d.get('smb_version') == '3':
                argv += ['-m', 'SMB3']
            elif d.get('smb_version') == '2':
                argv += ['-m', 'SMB2']
            if not d.get('user'):
                argv.append('-N')
            argv += ['-c', cmd]
            return run(_plafonner(argv, plafond), check=False, timeout=timeout, quiet=True)
        finally:
            os.unlink(auth)

    def _smb_ok(self, p: subprocess.CompletedProcess, quoi: str):
        sortie = (p.stdout or '') + (p.stderr or '')
        if p.returncode != 0 or re.search(r'NT_STATUS_[A-Z_]+', sortie) and 'NT_STATUS_OK' not in sortie:
            m = re.search(r'NT_STATUS_[A-Z_]+', sortie)
            raise DestError(f'SMB {quoi} : {m.group(0) if m else sortie.strip()[-300:] or "code " + str(p.returncode)}')

    def _smb_cd(self) -> str:
        return f'cd "{self.d["path"]}"; ' if self.d['path'] else ''

    def _smb_mkdirs(self):
        parts, cur = [x for x in self.d['path'].split('/') if x], ''
        for x in parts:
            cur = f'{cur}/{x}' if cur else x
            self._smb(f'mkdir "{cur}"', 60)          # erreur ignorée : dossier déjà là

    # ------------------------------------------------------------------ NFS (montage temporaire, montage « soft »)
    def _nfs_monter(self) -> str:
        d = self.d
        os.makedirs(MNT, mode=0o700, exist_ok=True)
        m = tempfile.mkdtemp(prefix=d['id'] + '-', dir=MNT)
        opts = f'vers={d["nfs_version"]},soft,timeo=100,retrans=2,nodev,nosuid,noexec' + (',nolock' if d['nfs_version'] == '3' else '')
        p = run(['mount', '-t', 'nfs', '-o', opts, f'{d["host"]}:{d["export"]}', m], check=False, timeout=90,
                quiet=True)
        if p.returncode != 0:
            os.rmdir(m)
            raise DestError(f'NFS : montage de {d["host"]}:{d["export"]} impossible : '
                           f'{(p.stderr or p.stdout).strip()[-300:]}')
        return m

    @contextlib.contextmanager
    def _nfs_dossier(self, creer: bool = False):
        """Descripteur du dossier de la destination, ouvert composant par composant SANS suivre de lien : le serveur
        NFS ne peut pas faire lire, écrire ou supprimer ailleurs que chez lui par le moteur root."""
        m = self._nfs_monter()
        fd = None
        try:
            fd = os.open(m, os.O_RDONLY | os.O_DIRECTORY)
            for x in [x for x in self.d['path'].split('/') if x]:
                if creer:
                    with contextlib.suppress(FileExistsError):
                        os.mkdir(x, 0o755, dir_fd=fd)
                try:
                    g = os.open(x, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                except NotADirectoryError:
                    raise DestError(f'NFS : {x} est un lien ou n\'est pas un dossier (chemin réel attendu)') from None
                os.close(fd)
                fd = g
            yield fd
        finally:
            if fd is not None:
                os.close(fd)
            self._nfs_demonter(m)

    def _nfs_demonter(self, m: str):
        if run(['umount', m], check=False, timeout=60, quiet=True).returncode != 0:
            run(['umount', '-l', m], check=False, timeout=30, quiet=True)
        try:
            os.rmdir(m)
        except OSError:
            pass

    # ------------------------------------------------------------------ SFTP (clé de la machine, hôte épinglé)
    def _sftp(self, lignes: list[str], timeout: int = 300, plafond: int = 0) -> subprocess.CompletedProcess:
        d = self.d
        sftp_cle()
        argv = ['sftp', '-q', '-b', '-', '-i', SSH_KEY, '-P', str(d['port']), '-o', 'BatchMode=yes',
                '-o', 'StrictHostKeyChecking=accept-new', '-o', f'UserKnownHostsFile={KNOWN}', '-o',
                'ConnectTimeout=15', '-o', 'IdentitiesOnly=yes', f'{d["user"]}@{d["host"]}']
        return run(_plafonner(argv, plafond), input='\n'.join(lignes) + '\n', check=False, timeout=timeout, quiet=True)

    def _sftp_ok(self, p, quoi):
        if p.returncode != 0:
            raise DestError(f'SFTP {quoi} : {(p.stderr or p.stdout).strip()[-300:] or "code " + str(p.returncode)}')

    def _sftp_mkdirs(self) -> list[str]:
        parts, cur, out = [x for x in self.d['path'].split('/') if x], '', []
        for x in parts:
            cur = f'{cur}/{x}' if cur else x
            out.append(f'-mkdir "{cur}"')
        return out

    # ------------------------------------------------------------------ opérations communes
    def ecrire(self, local: str, nom: str):
        d, part = self.d, nom + '.part'
        if d['type'] == 'smb':
            self._smb_mkdirs()
            p = self._smb(f'{self._smb_cd()}put "{local}" "{part}"; rename "{part}" "{nom}"', 1800)
            self._smb_ok(p, 'écriture')
        elif d['type'] == 'nfs':
            with self._nfs_dossier(creer=True) as fd:
                f = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_NONBLOCK, 0o644, dir_fd=fd)
                with open(local, 'rb') as src, os.fdopen(f, 'wb') as dst:
                    shutil.copyfileobj(src, dst, 1 << 20)
                    dst.flush()
                    os.fsync(dst.fileno())
                os.replace(part, nom, src_dir_fd=fd, dst_dir_fd=fd)
        else:
            cd = [f'cd "{d["path"]}"'] if d['path'] else []
            p = self._sftp(self._sftp_mkdirs() + cd + [f'put "{local}" "{part}"', f'-rm "{nom}"',
                                                       f'rename "{part}" "{nom}"'], 1800)
            self._sftp_ok(p, 'écriture')
        taille = os.path.getsize(local)
        vu = next((f for f in self.lister() if f['name'] == nom), None)
        if not vu:
            raise DestError(f'{nom} absent de la destination après écriture')
        if vu.get('size') is not None and vu['size'] != taille:
            raise DestError(f'{nom} : {vu["size"]} octets sur la destination, {taille} attendus')

    def lister(self) -> list[dict]:
        d = self.d
        if d['type'] == 'smb':
            p = self._smb(f'{self._smb_cd()}ls *{self.ext}', 120)
            sortie = (p.stdout or '') + (p.stderr or '')
            if 'NT_STATUS_NO_SUCH_FILE' in sortie or 'NT_STATUS_OBJECT_NAME_NOT_FOUND' in sortie:
                return []
            self._smb_ok(p, 'liste')
            out = []
            for ligne in (p.stdout or '').splitlines():
                m = re.match(rf'^\s+(\S+{re.escape(self.ext)})\s+[A-Z]*\s+(\d+)\s+', ligne)
                if m and self.valide(m.group(1)):
                    out.append({'name': m.group(1), 'size': int(m.group(2))})
        elif d['type'] == 'nfs':
            out = []
            try:
                with self._nfs_dossier() as fd:
                    for f in os.listdir(fd):
                        if self.valide(f):
                            try:
                                st = os.stat(f, dir_fd=fd, follow_symlinks=False)
                            except FileNotFoundError:
                                continue                # supprimé pendant la lecture du dossier
                            if stat.S_ISREG(st.st_mode):
                                out.append({'name': f, 'size': st.st_size})
            except FileNotFoundError:
                return []
        else:
            cd = [f'cd "{d["path"]}"'] if d['path'] else []
            p = self._sftp(cd + ['ls -l'], 120)
            if p.returncode != 0 and d['path'] and 'No such file' in (p.stderr or ''):
                return []
            self._sftp_ok(p, 'liste')
            out = []
            for ligne in (p.stdout or '').splitlines():
                c = ligne.split()
                if len(c) >= 9 and self.valide(c[-1]) and c[4].isdigit():
                    out.append({'name': c[-1], 'size': int(c[4])})
        if self.ext != '.kbak':
            return sorted(out, key=lambda f: f['name'])
        for f in out:
            mm = kb.NOM_RE.fullmatch(f['name'])
            f.update(host=mm.group('host'), date=mm.group('date'), app_version=mm.group('v'))
        return sorted(out, key=lambda f: f['date'], reverse=True)

    def lire(self, nom: str, local: str, plafond: int = kb.MAX_TAILLE):
        """Copie locale, jamais plus de « plafond » octets : la taille annoncée par le serveur ne prouve rien."""
        d = self.d
        if not self.valide(nom):
            raise PlanError('nom de fichier de sauvegarde invalide')
        if d['type'] == 'smb':
            self._smb_ok(self._smb(f'{self._smb_cd()}get "{nom}" "{local}"', 1800, plafond), 'lecture')
        elif d['type'] == 'nfs':
            with self._nfs_dossier() as fd:
                try:
                    f = os.open(nom, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                except OSError as e:
                    raise DestError(f'NFS lecture : {nom} : {e.strerror}') from None
                with os.fdopen(f, 'rb') as src, open(local, 'wb') as dst:
                    if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
                        raise DestError(f'NFS lecture : {nom} n\'est pas un fichier ordinaire')
                    reste = plafond + 1
                    while reste and (b := src.read(min(reste, 1 << 20))):
                        dst.write(b)
                        reste -= len(b)
        else:
            cd = [f'cd "{d["path"]}"'] if d['path'] else []
            self._sftp_ok(self._sftp(cd + [f'get "{nom}" "{local}"'], 1800, plafond), 'lecture')
        if os.path.getsize(local) > plafond:
            os.unlink(local)
            raise DestError(f'{nom} : fichier trop gros')

    def supprimer(self, nom: str):
        d = self.d
        if not self.valide(nom):
            raise PlanError('nom de fichier invalide')
        if d['type'] == 'smb':
            self._smb_ok(self._smb(f'{self._smb_cd()}del "{nom}"', 120), 'suppression')
        elif d['type'] == 'nfs':
            with self._nfs_dossier() as fd:
                os.unlink(nom, dir_fd=fd)
        else:
            cd = [f'cd "{d["path"]}"'] if d['path'] else []
            self._sftp_ok(self._sftp(cd + [f'rm "{nom}"']), 'suppression')


def _dest(a: dict) -> _Dest:
    """Destination enregistrée (id) ou décrite dans la requête (essai avant d'enregistrer, assistant de restauration).
    Le mot de passe donné dans la requête prime ; à défaut, celui enregistré pour le même identifiant."""
    if isinstance(a.get('destination'), dict):
        d = _valider_dest(dict(a['destination'], id=a['destination'].get('id') or 'essai'))
    else:
        d = next((x for x in config()['destinations'] if x['id'] == a.get('id')), None)
        if not d:
            raise PlanError('destination inconnue')
    pw = a.get('password')
    if pw is None or pw == '':
        try:
            pw = _secrets_lire().get('dest:' + d['id'])
        except PlanError:
            pw = None
        if pw and isinstance(a.get('destination'), dict) and \
                _mdp_ailleurs(next((x for x in config()['destinations'] if x['id'] == d['id']), None), d):
            raise PlanError(DESTINATION_MDP)
    if pw is not None and (not isinstance(pw, str) or len(pw) > 256 or '\n' in pw):
        raise PlanError('mot de passe invalide')
    return _Dest(d, pw)


def dest_test(a: dict) -> dict:
    """Écrit, relit (taille) et supprime un petit fichier, puis liste les sauvegardes présentes."""
    t0 = time.time()
    dst = _dest(a)
    os.makedirs('/run/kstore', exist_ok=True)
    nom = kb.nom_fichier(socket.gethostname() + '-test', __version__)
    with tempfile.NamedTemporaryFile(dir='/run/kstore', prefix='kbak-test-', delete=False) as f:
        f.write(b'KBAK1\n{"test":"kstore"}\n')
        local = f.name
    try:
        dst.ecrire(local, nom)
        dst.supprimer(nom)
    finally:
        os.unlink(local)
    fichiers = dst.lister()
    return {'ok': True, 'ms': int((time.time() - t0) * 1000), 'files': len(fichiers), 'latest': fichiers[:1]}


def dest_list(a: dict) -> list[dict]:
    return _dest(a).lister()


def dest_fetch(a: dict) -> dict:
    nom = str(a.get('name') or '')
    if not kb.nom_valide(nom):
        raise PlanError('nom de fichier de sauvegarde invalide')
    _dossier(RECUS)
    local = os.path.join(RECUS, nom)
    try:
        _dest(a).lire(nom, local + '.part')
        os.replace(local + '.part', local)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(local + '.part')
    uid, gid = _kstore_ids()
    os.chown(local, uid, gid)
    os.chmod(local, 0o640)
    return {'file': 'incoming/' + nom, 'size': os.path.getsize(local), 'header': kb.entete_fichier(local)}


# --------------------------------------------------------------------------------------------- création
def _comptes() -> list[dict]:
    """Comptes et groupes système déclarés dans l'état (partages locaux) et compte console kstore-ops, avec leur
    empreinte de mot de passe (/etc/shadow) : recréés à l'identique à la restauration."""
    try:
        applied = json.loads(read('/var/lib/kstore-agent/applied.json', '') or '{}')
    except ValueError:
        applied = {}
    ombre = {}
    for ligne in (read('/etc/shadow', '') or '').splitlines():
        c = ligne.split(':')
        if len(c) > 1:
            ombre[c[0]] = c[1]
    out = []
    for g in applied.get('groups') or []:
        try:
            e = grp.getgrnam(g['name'])
            out.append({'kind': 'group', 'name': e.gr_name, 'gid': e.gr_gid})
        except KeyError:
            pass
    for u in [x['name'] for x in applied.get('users') or []] + ['kstore-ops']:
        try:
            e = pwd.getpwnam(u)
        except KeyError:
            continue
        sup = [g.gr_name for g in grp.getgrall() if u in g.gr_mem]
        out.append({'kind': 'user', 'name': e.pw_name, 'uid': e.pw_uid, 'gid': e.pw_gid,
                    'group': grp.getgrgid(e.pw_gid).gr_name, 'gecos': e.pw_gecos, 'home': e.pw_dir,
                    'shell': e.pw_shell, 'groups': sup, 'hash': ombre.get(u, '!')})
    return out


def _services() -> dict:
    unites = list(SERVICES)
    for motif in UNITES_GENEREES:
        unites += [os.path.basename(p) for p in glob.glob(f'/etc/systemd/system/{motif}')]
    out = {}
    for u in unites:
        en = run(['systemctl', 'is-enabled', u], check=False, quiet=True).stdout.strip()
        ac = run(['systemctl', 'is-active', u], check=False, quiet=True).stdout.strip()
        if en in ('enabled', 'disabled', 'static', 'masked', 'generated', 'indirect') or ac == 'active':
            out[u] = {'enabled': en, 'active': ac}
    return out


def _ha() -> dict:
    try:
        from . import ha
        s = ha.status()
    except Exception as e:                       # le rôle est une information, la sauvegarde ne s'arrête pas
        return {'enabled': False, 'error': str(e)[:200]}
    if not s.get('enabled'):
        return {'enabled': False, 'witness': bool((s.get('temoin') or {}).get('clusters'))}
    return {k: s.get(k) for k in ('enabled', 'cluster', 'node', 'peer', 'role', 'mode')}


def creer(phrase: str, dossier: str = COPIES) -> str:
    """Crée un .kbak de l'état courant dans ``dossier`` (kstore:kstore 0640) et rend son chemin."""
    host = socket.gethostname()
    ha = _ha()
    entete = {'version': __version__, 'created': kb.maintenant_iso(), 'host': host}
    log(f'sauvegarde de l\'application : collecte de l\'état ({host}' +
        (f', nœud {ha.get("node")} du cluster {ha.get("cluster")}, rôle {ha.get("role")}' if ha.get('enabled') else '')
        + ')')
    data, manifest = kb.creer(phrase, '/', entete, {'accounts': _comptes(), 'services': _services(), 'ha': ha})
    _dossier(dossier)
    nom = kb.nom_fichier(host, __version__)
    chemin = os.path.join(dossier, nom)
    uid, gid = _kstore_ids()
    write_atomic(chemin, data, 0o640, (uid, gid))
    log(f'{nom} : {len(manifest["files"])} fichiers, {len(data)} octets')
    return chemin


def _retenir_local(dossier: str, garder: int):
    for p in sorted(glob.glob(f'{dossier}/*.kbak'), reverse=True)[garder:]:
        os.unlink(p)


def _retenir(dst: _Dest, garder: int, vus: list | None = None) -> list[str]:
    host = socket.gethostname()
    tous = dst.lister()
    if vus is not None:
        vus += tous
    miens = [f for f in tous if f['host'] == host]
    retires = []
    for f in miens[garder:]:
        dst.supprimer(f['name'])
        retires.append(f['name'])
    return retires


def lancer(actor: str, manuel: bool = True) -> dict:
    """Sauvegarde complète : fichier local, copie sur chaque destination active, rétention. Échec = alerte (e-mail et
    syslog si réglés), réussite = alerte levée."""
    from . import alertes
    cfg = config()
    t0 = time.time()
    res = {'ts': int(t0), 'actor': actor, 'manual': manuel, 'destinations': [], 'ok': False}
    try:
        ph = _secrets_lire().get('passphrase')
        if not ph:
            raise PlanError('phrase de passe de chiffrement non choisie (Administration › Sauvegarde de l\'application)')
        chemin = creer(ph)
        res.update(file=os.path.basename(chemin), size=os.path.getsize(chemin))
        _retenir_local(COPIES, cfg['local_keep'])
        s = _secrets_lire()
        suspects, complet = _suspectes(ICI, _locales()), all(x['enabled'] for x in cfg['destinations'])
        for d in [x for x in cfg['destinations'] if x['enabled']]:
            r = {'id': d['id'], 'type': d['type'], 'ok': False}
            try:
                dst = _Dest(d, s.get('dest:' + d['id']))
                log(f'destination {d["id"]} ({d["type"]}) : copie de {res["file"]}')
                dst.ecrire(chemin, res['file'])
                vus: list = []
                r['removed'] = _retenir(dst, cfg['retention'], vus)
                suspects += _suspectes(d['id'], [f for f in vus if f['name'] not in r['removed']])
                r['ok'] = True
            except (CmdError, PlanError, OSError, subprocess.TimeoutExpired) as e:
                r['error'], complet = str(e)[:500], False
                log(f'destination {d["id"]} : échec : {r["error"]}')
            res['destinations'].append(r)
        _alerter_anciennes(suspects, complet)
        res['ok'] = all(r['ok'] for r in res['destinations'])
        if not res['ok']:
            res['error'] = '; '.join(f'{r["id"]} : {r["error"]}' for r in res['destinations'] if not r['ok'])
    except (CmdError, PlanError, OSError, kb.Erreur) as e:
        res['error'] = str(e)[:500]
    res['ms'] = int((time.time() - t0) * 1000)
    e = _etat()
    e['last'] = res
    if res['ok']:
        e['last_success'] = res
    e['history'] = ([res] + (e.get('history') or []))[:50]
    _etat_ecrire(e)
    import syslog
    syslog.syslog(syslog.LOG_NOTICE if res['ok'] else syslog.LOG_ERR,
                  f'appbackup {"ok" if res["ok"] else "échec"} fichier={res.get("file")} '
                  f'erreur={res.get("error") or "-"}')
    try:
        if res['ok']:
            alertes.lever(ALERTE)
        else:
            alertes.signaler(ALERTE, 'Échec de la sauvegarde de l\'application', res.get('error') or '', 'danger', True)
    except Exception as er:                      # alertes non réglées : la sauvegarde garde son résultat
        log(f'alerte non envoyée : {er}')
    return res


_VERROU = __import__('threading').Lock()


def lancer_seul(actor: str, manuel: bool = True) -> dict:
    if not _VERROU.acquire(blocking=False):
        raise PlanError('une sauvegarde de l\'application est déjà en cours')
    try:
        return lancer(actor, manuel)
    finally:
        _VERROU.release()


# --------------------------------------------------------------------------------------------- anciennes sauvegardes
# Les .kbak faits avant la version SANS_CLE contiennent la clé du cluster (revue du 2026-12-28, A1-3). Ils sont
# signalés, relus pour savoir s'ils la contiennent vraiment, puis supprimés sur validation explicite d'un
# administrateur seulement (jamais par une tâche planifiée), et de préférence une fois refaits.
CHERCHER_TAILLE = 64 << 20               # au-delà, une sauvegarde d'état n'est pas ouverte (quelques Mio en pratique)
CHERCHER_FICHIERS, CHERCHER_DUREE = 1000, 3600           # bornes d'une recherche
# première version dont les sauvegardes ne portent plus la clé. Les numéros sont repartis de 0.0.1-alpha le 2026-12-29 et le
# nom d'un fichier ne dit pas la génération : la sauvegarde .kbak date de 1.7.8, un numéro 0.x est donc d'après
SANS_CLE = (1, 9, 13)
ANCIENNES = '/var/lib/kstore-agent/appbackup-anciennes.json'
ICI, ICI_AVANT = '@local', '@avant-restauration'         # « @ » : jamais l'identifiant d'une destination
ALERTE_ANCIENNES = 'appbackup-anciennes'
_VERROU_ANCIENNES = __import__('threading').Lock()


def _avant_sans_cle(version: str) -> bool:
    return (1,) <= kb.version_tuple(version) < SANS_CLE


def _a_kstore(nom: str) -> bool:
    """Une destination peut porter les sauvegardes d'autres applis (même norme de nom)."""
    m = kb.NOM_RE.fullmatch(nom)
    return bool(m) and m.group('app') == kb.APP


def _locales() -> list[dict]:
    out = []
    for lieu, dossier in ((ICI, COPIES), (ICI_AVANT, AVANT)):
        for p in glob.glob(f'{dossier}/*.kbak'):
            m = kb.NOM_RE.fullmatch(os.path.basename(p))
            if m and _a_kstore(m.group(0)) and not os.path.islink(p):
                out.append({'name': os.path.basename(p), 'size': os.path.getsize(p), 'host': m.group('host'),
                            'date': m.group('date'), 'app_version': m.group('v'), 'lieu': lieu})
    return out


def anciennes() -> dict | None:
    """Dernière recherche : {t, fichiers [{lieu, name, size, host, date, app_version, verdict, cle, remplacee}], erreurs}."""
    try:
        d = json.loads(read(ANCIENNES, '') or 'null')
    except ValueError:
        return None
    return d if isinstance(d, dict) and isinstance(d.get('fichiers'), list) else None


def _suspectes(lieu: str, fichiers: list[dict]) -> list[tuple]:
    """D'après le nom seul (version), hors celles dont une recherche a montré qu'elles ne contiennent aucune clé, et avec
    celles dont elle a montré le contraire (fichier renommé)."""
    vus = {(f['lieu'], f['name'], f['size']): f['verdict'] for f in (anciennes() or {}).get('fichiers') or []}
    out = []
    for f in fichiers:
        x = (f.get('lieu') or lieu, f['name'], f['size'])
        if _a_kstore(f['name']) and vus.get(x) != 'saine' and (
                _avant_sans_cle(f['app_version']) or vus.get(x) == 'contient'):
            out.append(x[:2])
    return out


def _alerter_anciennes(suspects: list[tuple], complet: bool = True):
    """Machine d'un cluster (nœud ou témoin) dont des sauvegardes d'avant traînent encore : alerte, jamais d'effacement."""
    from . import alertes
    try:
        cle, temoin = _cles_locales()
        if suspects and (cle or temoin):
            alertes.signaler(ALERTE_ANCIENNES, {'fr': 'D\'anciennes sauvegardes peuvent contenir la clé du cluster',
                                                'en': 'Old backups may contain the cluster key'},
                             f'{len(suspects)} : ' + ', '.join(sorted({n for _, n in suspects}))[:3000], 'warn')
        elif complet or not (cle or temoin):        # une destination non lue ne prouve pas qu'elle est vide
            alertes.lever(ALERTE_ANCIENNES)
    except (kb.Erreur, PlanError, OSError) as e:
        log(f'alerte non envoyée : {e}')


def _verdict(chemin: str, phrases: list[str], connues: dict[str, str], nom: str) -> dict:
    """verdict : « contient » (cle : en_service, retiree ou autre), « saine » (ouverte, sans clé), « probable » (version
    d'avant, illisible ici), « non_verifiee » (version récente d'après son nom, illisible ici). conforme : l'en-tête
    authentifié dit bien la machine, la date et la version du nom."""
    m = kb.NOM_RE.fullmatch(nom)
    inconnu = {'verdict': 'probable' if _avant_sans_cle(m['v']) else 'non_verifiee', 'cle': None,
               'conforme': False}
    try:
        if os.path.getsize(chemin) > CHERCHER_TAILLE:
            return inconnu
        data = _lire_recu(chemin)
    except (PlanError, OSError):
        return inconnu
    for ph in phrases:
        try:
            o = kb.ouvrir(data, ph)
            cles = kb.cles_contenues(o)
        except kb.Erreur:
            continue
        e = o['entete']
        try:
            # le nom est tiré après l'en-tête (le temps de collecter l'état), à l'heure locale de la même machine
            ecart = (datetime.datetime.strptime(m['date'], '%Y%m%d-%H%M%S')
                     - datetime.datetime.strptime(str(e.get('created'))[:19], '%Y-%m-%dT%H:%M:%S')).total_seconds()
        except ValueError:
            ecart = -1
        ok = (kb.nom_fichier(str(e.get('host')), '0.0.0', 0).startswith(f'{kb.APP}-{m["host"]}-19')
              and str(e.get('version')) == m['v'] and 0 <= ecart <= 900)
        if not cles:
            return {'verdict': 'saine', 'cle': None, 'conforme': ok}
        sortes = {connues.get(k) or connues.get(_revoquee(k)) or 'autre' for k in cles}
        return {'verdict': 'contient', 'conforme': False,
                'cle': next(s for s in ('en_service', 'retiree', 'autre') if s in sortes)}
    return inconnu


def _revoquee(k: str) -> str:
    from ..clecluster import revoquee
    return revoquee(k)


def anciennes_chercher(a: dict) -> dict:
    """Relit les destinations enregistrées et les copies de cette machine ; chaque sauvegarde d'une version antérieure à
    SANS_CLE est ouverte avec la phrase de passe enregistrée (ou celle donnée) pour savoir si elle contient une clé."""
    if not _VERROU_ANCIENNES.acquire(blocking=False):
        raise PlanError('une recherche des anciennes sauvegardes est déjà en cours')
    try:
        return _chercher(a)
    finally:
        _VERROU_ANCIENNES.release()


A_SUPPRIMER = ('contient', 'probable')
LIEUX = {ICI: 'cette machine', ICI_AVANT: 'cette machine (avant restauration)'}
VERDICTS = {'contient': 'contient une clé de cluster', 'saine': 'sans clé', 'probable': 'illisible ici, clé probable',
            'non_verifiee': 'illisible ici, non vérifiée'}


def _remplacantes(f: dict, tous: list[dict]) -> list[dict]:
    """Refaite : la même machine a, au même endroit (copies locales confondues), une sauvegarde plus récente OUVERTE,
    sans clé, et dont l'en-tête dit la même chose que le nom."""
    ici = f['lieu'].startswith('@')
    return [g for g in tous if g['verdict'] == 'saine' and g.get('conforme') and g['host'] == f['host']
            and g['date'] > f['date'] and (g['lieu'].startswith('@') if ici else g['lieu'] == f['lieu'])]


def _encore_la(fs: list[dict], dest) -> bool:
    """Un des fichiers est encore à sa place, avec la même taille."""
    for lieu in {f['lieu'] for f in fs}:
        la = {(x['name'], x['size']) for x in (dest(lieu).lister() if not lieu.startswith('@') else
                                               [x for x in _locales() if x['lieu'] == lieu])}
        if any((f['name'], f['size']) in la for f in fs if f['lieu'] == lieu):
            return True
    return False


def _chercher(a: dict) -> dict:
    s = _secrets_lire() if os.path.exists(SECRETS) else {}
    phrases = [p for p in (str(a.get('passphrase') or ''), s.get('passphrase')) if p]
    cle, temoin = _cles_locales()
    connues = {k.decode(): 'en_service' for k in [cle, *temoin.values()] if k}
    from . import hacle
    connues.update({r: 'retiree' for r in hacle.revoquees()})
    trouves, erreurs, muets = [], [], set()
    for f in _locales():
        dossier = COPIES if f['lieu'] == ICI else AVANT
        trouves.append(dict(f, _chemin=os.path.join(dossier, f['name'])))
    for d in config()['destinations']:
        dst = _Dest(d, s.get('dest:' + d['id']))
        try:
            la = [dict(f, lieu=d['id'], _dst=dst) for f in dst.lister() if _a_kstore(f['name'])]
            if not la and any(f['lieu'] == d['id'] for f in (anciennes() or {}).get('fichiers') or []):
                # dossier renommé, démonté ou vidé sur le serveur : rien ne dit que ces fichiers n'existent plus
                raise DestError('dossier vide ou absent alors que des sauvegardes y étaient connues : vérifier le '
                                'chemin de la destination')
            trouves += la
        except (CmdError, PlanError, OSError, subprocess.TimeoutExpired) as e:
            erreurs.append({'lieu': d['id'], 'erreur': str(e)[:300]})
            muets.add(d['id'])
            log(f'destination {d["id"]} : {str(e)[:300]}')
    os.makedirs('/run/kstore', exist_ok=True)
    # destination muette : ce qui y était connu le reste (ni oublié, ni annoncé sain)
    out = [f for f in (anciennes() or {}).get('fichiers') or [] if f['lieu'] in muets]
    debut, ouverts = time.monotonic(), {}
    # versions d'avant d'abord, puis les plus récentes : ce sont elles qui prouvent qu'une ancienne est refaite
    trouves.sort(key=lambda f: f['date'], reverse=True)
    trouves.sort(key=lambda f: not _avant_sans_cle(f['app_version']))
    for n, f in enumerate(trouves):
        chemin, dst = f.pop('_chemin', None), f.pop('_dst', None)
        vieux = _avant_sans_cle(f['app_version'])
        f.update(verdict='probable' if vieux else 'non_verifiee', cle=None, conforme=False)
        if n == CHERCHER_FICHIERS or time.monotonic() - debut > CHERCHER_DUREE:
            erreurs.append({'lieu': f['lieu'], 'erreur': f'recherche arrêtée après {n} fichiers : les suivants ne sont '
                                                         'pas ouverts'})
            debut = float('inf')                # dit une fois ; les suivants ne sont plus ouverts
        if n < CHERCHER_FICHIERS and debut != float('inf') and f['size'] <= CHERCHER_TAILLE:
            with tempfile.TemporaryDirectory(prefix='kbak-anciennes-', dir='/var/lib/kstore-agent') as tmp:
                local = chemin or os.path.join(tmp, 'x.kbak')
                try:
                    if dst is not None:
                        dst.lire(f['name'], local, CHERCHER_TAILLE)
                    # copies d'un même fichier à plusieurs endroits : ouvertes une seule fois (3 s chacune)
                    k = (hashlib.sha256(_lire_recu(local)).hexdigest(), f['name'])
                    if k not in ouverts:
                        ouverts[k] = _verdict(local, phrases, connues, f['name'])
                    f.update(ouverts[k])
                except (CmdError, PlanError, OSError, subprocess.TimeoutExpired) as e:
                    erreurs.append({'lieu': f['lieu'], 'erreur': f'{f["name"]} : {str(e)[:250]}'})
        log(f'{LIEUX.get(f["lieu"], f["lieu"])} : {f["name"]} : {VERDICTS[f["verdict"]]}')
        out.append(f)
    for f in out:
        f['remplacee'] = f['verdict'] in A_SUPPRIMER and bool(_remplacantes(f, out))
    r = {'t': int(time.time()), 'fichiers': sorted(out, key=lambda f: (f['lieu'], f['date']), reverse=True),
         'erreurs': erreurs}
    write_atomic(ANCIENNES, json.dumps(r, ensure_ascii=False), 0o600)
    _alerter_anciennes([(f['lieu'], f['name']) for f in out if f['verdict'] in A_SUPPRIMER], not muets)
    return r


def anciennes_supprimer(a: dict) -> dict:
    if not _VERROU_ANCIENNES.acquire(blocking=False):
        raise PlanError('une recherche des anciennes sauvegardes est en cours')
    try:
        return _supprimer(a)
    finally:
        _VERROU_ANCIENNES.release()


def _supprimer(a: dict) -> dict:
    """Supprime les fichiers désignés un par un ([{lieu, name}]), seulement s'ils figurent dans la dernière recherche
    comme contenant (ou pouvant contenir) une clé. Pas encore refaits : refusé, sauf accord donné à part."""
    demande = a.get('fichiers')
    if not isinstance(demande, list) or not 0 < len(demande) <= 1000:
        raise PlanError('anciennes sauvegardes : liste de fichiers attendue')
    vu = anciennes()
    if not vu or time.time() - vu['t'] > 3600:
        raise PlanError('anciennes sauvegardes : refaire d\'abord la recherche (elle date de plus d\'une heure)')
    connus = {(f['lieu'], f['name']): f for f in vu['fichiers'] if f['verdict'] in A_SUPPRIMER}
    choisis = []
    for x in demande:
        f = connus.get((str(x.get('lieu')), str(x.get('name')))) if isinstance(x, dict) else None
        if not f or not kb.nom_valide(f['name']):
            raise PlanError('anciennes sauvegardes : fichier absent de la dernière recherche')
        if not f.get('remplacee') and a.get('sans_remplacement') is not True:
            raise PlanError(f'{f["name"]} : aucune sauvegarde plus récente sans clé au même endroit pour {f["host"]} ; '
                            'la refaire d\'abord, ou confirmer la suppression sans remplacement')
        if f not in choisis:
            choisis.append(f)
    s = _secrets_lire() if os.path.exists(SECRETS) else {}
    dests = {d['id']: d for d in config()['destinations']}
    supprimes, erreurs = [], []

    def dest(lieu: str) -> _Dest:
        if lieu not in dests:
            raise PlanError('destination retirée des réglages')
        return _Dest(dests[lieu], s.get('dest:' + lieu))
    for f in choisis:
        try:
            if a.get('sans_remplacement') is not True and not _encore_la(_remplacantes(f, vu['fichiers']), dest):
                raise PlanError('la sauvegarde qui la remplace n\'est plus là : refaire la recherche')
            if f['lieu'] in (ICI, ICI_AVANT):
                p = os.path.join(COPIES if f['lieu'] == ICI else AVANT, f['name'])
                if os.path.getsize(p) != f['size']:
                    raise PlanError('fichier modifié depuis la recherche')
                os.unlink(p)
            else:
                dst = dest(f['lieu'])
                la = next((g for g in dst.lister() if g['name'] == f['name']), None)
                if not la or la['size'] != f['size']:
                    raise PlanError('fichier modifié ou absent depuis la recherche')
                dst.supprimer(f['name'])
            supprimes.append({'lieu': f['lieu'], 'name': f['name']})
            log(f'{f["lieu"]} : {f["name"]} supprimée')
        except (CmdError, PlanError, OSError, subprocess.TimeoutExpired) as e:
            erreurs.append({'lieu': f['lieu'], 'name': f['name'], 'erreur': str(e)[:300]})
            log(f'{f["lieu"]} : {f["name"]} : {str(e)[:300]}')
    fait = {(x['lieu'], x['name']) for x in supprimes}
    vu['fichiers'] = [f for f in vu['fichiers'] if (f['lieu'], f['name']) not in fait]
    write_atomic(ANCIENNES, json.dumps(vu, ensure_ascii=False), 0o600)
    _alerter_anciennes([(f['lieu'], f['name']) for f in vu['fichiers'] if f['verdict'] in A_SUPPRIMER],
                       not vu.get('erreurs'))
    return {'supprimes': supprimes, 'erreurs': erreurs}


# --------------------------------------------------------------------------------------------- contrôle, restauration
def _chemin_recu(nom: str) -> str:
    """Fichier déposé par l'API (incoming/…) ou copie locale (local/…, avant-restauration/…)."""
    m = re.fullmatch(r'(incoming|local|avant-restauration)/([^/]+)', nom or '')
    if not m or not (kb.nom_valide(m.group(2)) or re.fullmatch(r'upload-[0-9a-f]{16}\.kbak', m.group(2))):
        raise PlanError('fichier de sauvegarde inconnu')
    p = os.path.join(LOCAL, m.group(1), m.group(2))
    if not os.path.isfile(p):
        raise PlanError('fichier de sauvegarde introuvable')
    return p


def _lire_recu(p: str) -> bytes:
    """Lecture d'un fichier déposé dans le dossier de l'API (écrit par l'utilisateur kstore) : jamais au travers d'un
    lien, jamais un tube ou un périphérique (O_NONBLOCK), fichier ordinaire de 1 Gio au plus contrôlé AVANT la
    lecture (revue de sécurité 1.9.3, S2-3)."""
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0))
    except OSError:
        raise PlanError('fichier de sauvegarde illisible (lien ou fichier spécial refusé)') from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PlanError('fichier de sauvegarde refusé (pas un fichier ordinaire)')
        if st.st_size > kb.MAX_TAILLE:
            raise PlanError('fichier de sauvegarde trop gros')
        with os.fdopen(fd, 'rb', closefd=False) as f:
            data = f.read(kb.MAX_TAILLE + 1)
    finally:
        os.close(fd)
    if len(data) > kb.MAX_TAILLE:
        raise PlanError('fichier de sauvegarde trop gros')
    return data


def _cles_locales() -> tuple[bytes | None, dict]:
    """Clés de cluster de CETTE machine (nœud, témoin) : la restauration les garde, une sauvegarde ne les porte plus
    (revue 1.9.3, S1-5). Jamais journalisées ni rendues à l'interface."""
    return kb.cles_machine('/')


def _plan(o: dict) -> dict:
    from . import hacle
    return kb.plan_cluster(o, *_cles_locales(), revoquees=hacle.revoquees())


def stockage_retire(o: dict) -> list[str]:
    """Nœud d'un cluster : volumes, groupes, pools et RAID en service que la sauvegarde ne connaît pas, ou plus petits dedans. Repris tel quel,
    son état ferait disparaître leur configuration, sur les autres nœuds aussi."""
    from ..schema import DesiredState
    from . import engine, ha, hagen
    if not ha.enabled():
        return []
    chemin = engine.APPLIED.lstrip('/')
    if not any(k.startswith('data/' + os.path.dirname(chemin) + '/') for k in o['membres']):
        return []                                   # dossier absent de la sauvegarde : laissé tel quel par la restauration
    brut = o['membres'].get('data/' + chemin)
    try:
        la = DesiredState.model_validate_json(brut) if brut else DesiredState()
    except ValueError as e:
        raise PlanError('état de stockage de la sauvegarde illisible : restauration refusée sur un nœud de cluster') from e
    return hagen.nommer(hagen.pertes(hagen.objets(engine.applied()), hagen.objets(la)))


def _refuser_retrait(o: dict):
    p = stockage_retire(o)
    if p:
        raise PlanError(f'cluster en service : cette sauvegarde ne connaît pas {", ".join(p)} ; la restaurer les ferait disparaître de la '
                        'configuration. Restaurer une sauvegarde plus récente, ou supprimer d\'abord ces objets (page Stockage)')


def inspecter(a: dict) -> dict:
    p = _chemin_recu(str(a.get('file') or ''))
    data = _lire_recu(p)
    try:
        o = kb.ouvrir(data, str(a.get('passphrase') or ''), __version__)
        ap = kb.apercu(o)
        plan = _plan(o)
    except kb.Erreur as e:
        raise PlanError(str(e))
    # ce que la restauration fera du cluster, dit avant de confirmer (avertissement de l'aperçu, traduit par la page
    # d'après « noeud », « raison » et « temoin_a_refaire » ; « note » : la même chose en clair pour l'API)
    ap['cluster_key'] = dict(kb.plan_public(plan), note=kb.plan_note(plan))
    ap['stockage_retire'] = stockage_retire(o)
    ap.update(installed_version=__version__, current_host=socket.gethostname(), file=a.get('file'),
              migrations=kb.plus_ancienne(o['entete'], __version__))
    return ap


def restaurer(a: dict) -> dict:
    """Contrôle le fichier, sauvegarde l'état courant (même phrase de passe), puis lance la restauration hors du
    moteur (unité transitoire kstore-appbackup-restore) : l'API et le moteur sont arrêtés pendant l'écriture."""
    p = _chemin_recu(str(a.get('file') or ''))
    phrase = str(a.get('passphrase') or '')
    data = _lire_recu(p)
    try:
        o = kb.ouvrir(data, phrase, __version__)
    except kb.Erreur as e:
        raise PlanError(str(e))
    from . import hacle
    hacle.refuser_ouvert('restauration')
    _refuser_retrait(o)
    if any(x in ('active', 'activating') for x in run(
            ['systemctl', 'is-active', 'kstore-appbackup-restore.service', 'kstore-appbackup-restore.timer'],
            check=False, quiet=True).stdout.split()):
        raise PlanError('une restauration est déjà en cours')
    avant = creer(phrase, AVANT)
    _retenir_local(AVANT, 5)
    log(f'état courant sauvegardé avant restauration : {os.path.basename(avant)}')
    write_atomic(STAGE, data, 0o600)             # ce qui vient d'être contrôlé, pas le fichier du service relu après coup
    os.makedirs('/run/kstore', exist_ok=True)
    write_atomic(STAGE_PASS, phrase, 0o600)
    opts = {'network': bool(a.get('network')), 'actor': a.get('_actor', '?'), 'source': os.path.basename(p),
            'before': os.path.basename(avant), 'requested': int(time.time()), 'header': o['entete']}
    write_atomic(STAGE_OPTS, json.dumps(opts, ensure_ascii=False), 0o600)
    run(['systemctl', 'reset-failed', 'kstore-appbackup-restore.service', 'kstore-appbackup-restore.timer'],
        check=False, quiet=True)
    # unité transitoire déclenchée 3 s plus tard : la réponse de cette opération parvient à l'interface avant que la
    # restauration n'arrête l'API et le moteur
    run(['systemd-run', '--on-active=3', '--timer-property=AccuracySec=100ms', '--unit=kstore-appbackup-restore',
         '--collect', '--quiet',
         '--description=kstore : restauration d\'une sauvegarde de l\'application', '/usr/sbin/kstore-ctl',
         'appbackup-apply'], quiet=True)
    return {'started': True, 'before': os.path.basename(avant), 'source': o['entete'].get('host'),
            'version': o['entete'].get('version')}


HA_CLE = '/etc/kstore/ha.key'


def acces(a: dict) -> dict:
    """Reprise des accès (page Haute disponibilité, kstore/api/acces.py) : déchiffre un fichier REÇU (incoming/…),
    contrôle le garde-fou du cluster (même nom ET même clé partagée que le cluster de ce nœud : preuve du manifeste
    refaite avec la clé de ce nœud, la clé n'étant plus dans la sauvegarde ; sauvegarde d'avant : clé comparée), puis rend seulement
    les accès (kstore/appbackup.py, acces_extraire). ``complet`` faux (aperçu) : sans empreinte ni secret ; vrai
    (application, écrite par l'API dans sa base) : avec. Rien n'est écrit ici."""
    nom = str(a.get('file') or '')
    if not re.fullmatch(r'incoming/[^/]{1,120}', nom):
        raise PlanError('fichier de sauvegarde inconnu (envoyer ou lire le fichier d\'abord)')
    p = _chemin_recu(nom)
    data = _lire_recu(p)
    empreinte = hashlib.sha256(data).hexdigest()
    if a.get('complet') is True:
        # application : le fichier doit être celui de l'aperçu (empreinte rendue par l'aperçu, revue 1.9.3 S3-7)
        attendu = str(a.get('sha256') or '')
        if not re.fullmatch(r'[0-9a-f]{64}', attendu) or not hmac.compare_digest(attendu, empreinte):
            raise PlanError('fichier de sauvegarde modifié depuis l\'aperçu : refaire l\'aperçu')
    ici = _ha()
    try:
        o = kb.ouvrir(data, str(a.get('passphrase') or ''), __version__)
        cle = read(HA_CLE, '') or ''
        src = kb.acces_garde_cluster(o, ici, cle.encode() if cle else None)
        d = kb.acces_extraire(o)
    except kb.Erreur as e:
        raise PlanError(str(e))
    h = o['entete']
    return {'file': nom, 'sha256': empreinte, 'age_jours': kb.age_jours(h), 'date': kb.date_sauvegarde(h),
            'header': {k: h.get(k) for k in ('app', 'version', 'created', 'host')},
            'source_ha': src, 'local_ha': {k: ici.get(k) for k in ('cluster', 'node')},
            'current_host': socket.gethostname(), 'acces': d if a.get('complet') is True else kb.acces_public(d)}


DELAI_MOTEUR = 660          # plus que TimeoutStartSec de kstore-agent.service (10 min)


def _systemctl(*a, timeout=120):
    return run(['systemctl', *a], check=False, timeout=timeout, quiet=True)


NOM_COMPTE = re.compile(r'^[a-z_][a-z0-9_-]{0,31}$')


def _local(ident) -> bool:
    """Identifiant dans la plage des comptes locaux de kstore (identity.UID_MIN..UID_MAX)."""
    from .identity import UID_MAX, UID_MIN
    return isinstance(ident, int) and UID_MIN <= ident <= UID_MAX


def _comptes_restaurer(comptes: list[dict], erreurs: list[str]):
    """Recrée les comptes et groupes locaux des partages (plage UID_MIN..UID_MAX) avec leur empreinte. Revue de
    sécurité 1.9.0 : un fichier forgé ne peut ni toucher root, un compte système ou un groupe système (sudo…), ni
    ajouter de groupe à kstore-ops (seule son empreinte de mot de passe est reprise)."""
    for c in [x for x in comptes if x.get('kind') == 'group']:
        if not NOM_COMPTE.match(str(c.get('name', ''))) or not _local(c.get('gid')):
            erreurs.append(f'groupe {c.get("name")} ignoré : hors de la plage des groupes locaux de kstore')
            continue
        try:
            e = grp.getgrnam(c['name'])
            if e.gr_gid != c['gid']:
                erreurs.append(f'groupe {c["name"]} : GID {e.gr_gid} ici, {c["gid"]} dans la sauvegarde')
        except KeyError:
            if run(['groupadd', '-g', str(c['gid']), c['name']], check=False, quiet=True).returncode:
                erreurs.append(f'groupe {c["name"]} non créé')
    for c in [x for x in comptes if x.get('kind') == 'user']:
        nom = str(c.get('name', ''))
        ops = nom == 'kstore-ops'
        if not NOM_COMPTE.match(nom) or not (ops or _local(c.get('uid'))):
            erreurs.append(f'compte {nom} ignoré : hors de la plage des comptes locaux de kstore')
            continue
        try:
            e = pwd.getpwnam(nom)
            if not ops and not _local(e.pw_uid):
                erreurs.append(f'compte {nom} ignoré : compte système sur cette machine')
                continue
        except KeyError:
            if ops:
                continue
            argv = ['useradd', '-u', str(c['uid']), '-M', '-d', '/nonexistent', '-s', '/usr/sbin/nologin',
                    '-c', str(c.get('gecos') or nom)]
            try:
                if _local(grp.getgrnam(c.get('group') or '').gr_gid):
                    argv += ['-g', c['group']]
                else:
                    argv += ['-U']
            except KeyError:
                argv += ['-U']
            if run(argv + [nom], check=False, quiet=True).returncode:
                erreurs.append(f'compte {nom} non créé')
                continue
        if not ops:
            groupes = [g for g in c.get('groups') or [] if NOM_COMPTE.match(str(g)) and _groupe_local(g)]
            if groupes:
                run(['usermod', '-a', '-G', ','.join(groupes), nom], check=False, quiet=True)
        if c.get('hash') and c['hash'] not in ('', '*') and ':' not in c['hash'] and '\n' not in c['hash']:
            run(['usermod', '-p', c['hash'], nom], check=False, quiet=True, secrets=(c['hash'],))


def socle_actif() -> bool:
    from .. import socle_kstore
    return socle_kstore.actif()


def _groupe_local(g: str) -> bool:
    try:
        return _local(grp.getgrnam(g).gr_gid)
    except KeyError:
        return False


def _groupe_existe(g: str) -> bool:
    try:
        grp.getgrnam(g)
        return True
    except KeyError:
        return False


def _sceller_restauration(erreurs: list[str]):
    """Sauvegarde d'une version d'avant l'administration commune : comptes, jetons et connexions repris. Toutes les sessions
    sont fermées. Appliance : ces accès, restaurés sur ordre de l'administrateur, deviennent ceux que la machine garde ; en
    échec, ceux d'avant la restauration sont remis au démarrage de l'interface (l'accès n'est jamais perdu)."""
    from .. import administration, firstconfig, scelles
    from . import hascelle
    if scelles.actif():
        try:
            hascelle.adopter()
        except Exception as e:
            erreurs.append(f'clé et membres du cluster de la sauvegarde non repris, ceux d\'avant la restauration sont gardés : {e}')
    try:
        c = administration.Console(root=True)
        # génération des sessions : une date, donc plus grande que celle de la sauvegarde et que celle d'avant
        c.stock.poser('session_gen', int(time.time()))
        # confirmée auprès de root avant d'être préparée (server._restaurer) : ses administrateurs sont approuvés avec elle
        e = scelles.sceller_restauration()
        if e:
            erreurs.append(f'comptes de la sauvegarde non repris, ceux d\'avant la restauration sont gardés : {e}')
    except Exception as e:
        erreurs.append(f'comptes de la sauvegarde non repris : {type(e).__name__}: {e}')
    finally:
        administration.fermer()
        firstconfig.rendre_au_service()


def appliquer_restauration() -> dict:
    """Exécuté par ``kstore-ctl appbackup-apply`` (root, hors du moteur). Toujours un compte rendu, même en échec."""
    rapport: dict = {'ts': int(time.time()), 'ok': False, 'errors': [], 'audit_pending': True}
    try:
        with open(STAGE_OPTS) as f:
            opts = json.load(f)
        rapport.update(opts={k: opts.get(k) for k in ('network', 'actor', 'source', 'before', 'requested')},
                       header=opts.get('header'))
        with open(STAGE_PASS) as f:
            phrase = f.read()
        with open(STAGE, 'rb') as f:
            o = kb.ouvrir(f.read(), phrase, __version__)
        from . import hacle
        hacle.refuser_ouvert('restauration')        # lancé entre la demande et maintenant
        _refuser_retrait(o)                         # volume créé entre la demande et maintenant
        extra = (o['manifest'].get('kstore') or {}).get('extra') or {}
        hostname_avant = socket.gethostname()
        log('arrêt de l\'interface, du moteur et des services de partage')
        _systemctl('stop', 'kstore-api.service', 'kstore-agent.service', timeout=60)
        _systemctl('stop', 'smbd.service', 'nmbd.service', 'winbind.service', timeout=60)
        # le journal d'audit de CETTE machine est copié avant que la base soit remplacée (revue N3-7) ; un échec de
        # copie (base abîmée) est noté sans empêcher la restauration, qui sert aussi à réparer
        try:
            rapport['audit_before'] = kb.audit_conserver(BASE, AUDIT_AVANT)
        except Exception as e:
            rapport['audit_before'] = {'erreur': f'{type(e).__name__}: {e}'}
            log(f'journal d\'audit d\'avant restauration non conservé : {e}')
        plan = _plan(o)
        from . import engine
        stockage_avant = engine.applied()
        r = kb.restaurer_fichiers(o, '/', reseau=bool(opts.get('network')), cluster=plan)
        rapport.update(written=r['ecrits'], removed=len(r['retires']), network_skipped=r['reseau_ignore'],
                       cluster=r.get('cluster') or kb.plan_public(plan))
        engine.noter_restauration(stockage_avant)
        note = kb.plan_note(plan)
        if note:
            rapport['notes'] = [note]
            log('restauration : ' + note)
        # configuration du cluster non reprise : les services HA restent dans l'état de cette machine
        heure.convertir('/', write_atomic)      # sauvegarde d'une machine à chrony, ici systemd-timesyncd (ou l'inverse)
        sans_ha = kb.HA_SERVICES if plan.get('noeud') == 'non_repris' else ()
        _comptes_restaurer(extra.get('accounts') or [], rapport['errors'])
        _sceller_restauration(rapport['errors'])
        nom = (read('/etc/hostname', '') or '').strip()
        if nom and nom != hostname_avant:
            _systemctl('restart', 'systemd-hostnamed.service')
            if run(['hostnamectl', 'set-hostname', nom], check=False, quiet=True).returncode:
                rapport['errors'].append(f'nom d\'hôte {nom} non appliqué')
        tz = os.path.realpath('/etc/localtime')
        if tz.startswith('/usr/share/zoneinfo/'):
            run(['timedatectl', 'set-timezone', tz[len('/usr/share/zoneinfo/'):]], check=False, quiet=True)
        _systemctl('daemon-reload')
        # services et unités générées : activés et lancés comme sur la machine sauvegardée
        for u, s in (extra.get('services') or {}).items():
            if u in sans_ha or _systemctl('cat', u).returncode != 0:
                continue
            if s.get('enabled') == 'enabled':
                _systemctl('enable', u)
            elif s.get('enabled') == 'disabled':
                _systemctl('disable', u)
        if opts.get('network'):
            if run(['netplan', 'apply'], check=False, timeout=120, quiet=True).returncode:
                rapport['errors'].append('netplan apply en échec')
        _systemctl('start', 'kstore-agent.service', timeout=DELAI_MOTEUR)
        for u, s in (extra.get('services') or {}).items():
            if u in sans_ha or _systemctl('cat', u).returncode != 0:
                continue
            if s.get('active') == 'active':
                p = _systemctl('restart', u, timeout=180)
                if p.returncode:
                    rapport['errors'].append(f'{u} : démarrage en échec')
            elif u not in ('kstore-agent.service',):
                # la prise de rsyslog avec lui : laissée ouverte, elle le relance puis tombe en échec
                _systemctl('stop', *(('syslog.socket', u) if u == 'rsyslog.service' else (u,)))
        run(['exportfs', '-ra'], check=False, quiet=True)
        try:                                     # bannière de la console : comptes restaurés, plus de code de premier accès
            from .. import cli
            cli.banniere()
        except Exception as e:
            rapport['errors'].append(f'bannière de la console : {e}')
        rapport['ok'] = not rapport['errors']
    except Exception as e:                       # compte rendu écrit dans tous les cas, interface relancée
        rapport['errors'].append(f'{type(e).__name__}: {e}')
    finally:
        for f in (STAGE, STAGE_PASS, STAGE_OPTS):
            if os.path.exists(f):
                os.unlink(f)
        try:
            _dossier(LOCAL)
            uid, gid = _kstore_ids()
            write_atomic(RAPPORT, json.dumps(rapport, ensure_ascii=False, indent=1), 0o640, (uid, gid))
        except OSError:
            pass
        _systemctl('start', 'kstore-agent.service', timeout=DELAI_MOTEUR)
        _systemctl('restart', 'kstore-api.service', timeout=120)
    return rapport
