"""Base SQLite de l'API (utilisateur « kstore ») : révisions de l'état désiré, réglages, tâches, jetons « vSphere ».
Comptes, sessions, autres jetons d'API et journal d'audit chaîné sont dans les tables du socle commun (`socle_*`, même
fichier, kstore/administration.py). Les tables d'avant (`local_admin`, `api_token`, `audit_event`) ne sont plus créées ni
écrites ; celles d'une machine mise à jour restent en place pour un retour à la version précédente.
Aucun secret en clair : mots de passe en scrypt, jetons en SHA-256, secrets dans /var/lib/kstore/secrets/ (0600).
"""
from __future__ import annotations

import json
import os
import sqlite3
import syslog
import threading
import time

from .. import scelles

VAR = os.environ.get('KSTORE_VAR', '/var/lib/kstore')
DB = f'{VAR}/kstore.db'
SECRETS = f'{VAR}/secrets'
_lock = threading.RLock()
_conn: sqlite3.Connection | None = None

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS revision (id INTEGER PRIMARY KEY, ts INTEGER, actor TEXT, reason TEXT,
       desired TEXT, plan TEXT, result TEXT, status TEXT)""",
    """CREATE TABLE IF NOT EXISTS setting (key TEXT PRIMARY KEY, value TEXT)""",
    """CREATE TABLE IF NOT EXISTS jeton_vsphere (id TEXT PRIMARY KEY, name TEXT, hash TEXT, created INTEGER,
       expires INTEGER, last_used INTEGER, actor TEXT)""",
    """CREATE TABLE IF NOT EXISTS job (id TEXT PRIMARY KEY, kind TEXT, actor TEXT, state TEXT, started INTEGER,
       ended INTEGER, log TEXT, result TEXT)""",
]


def conn() -> sqlite3.Connection:
    global _conn
    with _lock:
        if _conn is None:
            os.makedirs(VAR, exist_ok=True)
            _conn = sqlite3.connect(DB, check_same_thread=False, isolation_level=None)
            _conn.row_factory = sqlite3.Row
            if scelles.actif():          # le disque de données a pu être écrit machine éteinte
                scelles.assainir(_conn)
            _conn.execute('PRAGMA journal_mode=WAL')
            _conn.execute('PRAGMA foreign_keys=ON')
            for s in SCHEMA:
                _conn.execute(s)
            os.chmod(DB, 0o600)
        return _conn


def q(sql: str, args=()) -> list[dict]:
    with _lock:
        return [dict(r) for r in conn().execute(sql, args).fetchall()]


def x(sql: str, args=()) -> int:
    with _lock:
        return conn().execute(sql, args).lastrowid


# ---------------------------------------------------------------------------------------------- réglages
def get_setting(key: str, default=None):
    r = q('SELECT value FROM setting WHERE key=?', (key,))
    return json.loads(r[0]['value']) if r else default


def set_setting(key: str, value):
    x('INSERT INTO setting(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
      (key, json.dumps(value)))


def all_settings() -> dict:
    return {r['key']: json.loads(r['value']) for r in q('SELECT key, value FROM setting')}


# ---------------------------------------------------------------------------------------------- secrets fichiers
def secret_path(name: str) -> str:
    import re
    if not re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}', name) or '..' in name:
        raise ValueError('nom de secret invalide')
    return f'{SECRETS}/{name}'


def read_secret(name: str) -> str | None:
    try:
        with open(secret_path(name)) as f:
            return f.read().strip()
    except FileNotFoundError:
        return None


def write_secret(name: str, value: str):
    os.makedirs(SECRETS, mode=0o700, exist_ok=True)
    p = secret_path(name)
    fd = os.open(p + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, value.encode())
    os.close(fd)
    os.replace(p + '.tmp', p)


def delete_secret(name: str):
    try:
        os.unlink(secret_path(name))
    except FileNotFoundError:
        pass


# ---------------------------------------------------------------------------------------------- audit chaîné (socle)
ISSUE_OK = ('ok', 'done', 'applied')
journal_audit = None             # ksocle.admin.audit.Audit en service (kstore/administration.py)


def _journal():
    if journal_audit is None:
        from .. import administration
        return administration.audit_seul()
    return journal_audit


def audit(actor: str, source_ip: str, op: str, obj: str = '', detail=None, result: str = 'ok'):
    detail = json.loads(json.dumps(detail, ensure_ascii=False, default=str)) if detail is not None else None
    _journal().ecrire(actor, '', op, obj, detail, 'ok' if result in ISSUE_OK else str(result), source_ip)


def syslog_local(r: dict):
    """Entrée d'audit recopiée dans le journal du système (rsyslog l'envoie au serveur distant s'il y en a un)."""
    try:
        syslog.openlog('kstore-audit', 0, syslog.LOG_AUTH)
        syslog.syslog(syslog.LOG_NOTICE, f'actor={r["acteur"]} ip={r["adresse"]} op={r["action"]} object={r["objet"]} '
                                         f'result={r["resultat"]}')
    except (OSError, ValueError):
        pass


CHAMPS_AUDIT = 'id, ts, acteur, action, objet, detail, resultat, adresse, prec, empreinte'


def audit_lignes(limit: int = 200, avant: int | None = None) -> list[dict]:
    """Journal d'audit au format historique de l'API (/api/audit, tableau de bord), du plus récent au plus ancien."""
    from ksocle.admin.stockage import SCHEMA as SOCLE
    with _lock:
        if not q("SELECT 1 FROM sqlite_master WHERE type='table' AND name='socle_audit'"):
            conn().executescript(SOCLE)
    return [{'id': r['id'], 'ts': int(r['ts']), 'actor': r['acteur'], 'source_ip': r['adresse'], 'op': r['action'],
             'object': r['objet'], 'detail': r['detail'], 'result': r['resultat'], 'prev_hash': r['prec'],
             'hash': r['empreinte']} for r in
            q(f'SELECT {CHAMPS_AUDIT} FROM socle_audit WHERE id<? ORDER BY id DESC LIMIT ?', (avant or 1 << 62, limit))]


def audit_verify() -> dict:
    r = _journal().verifier()
    return {'ok': True, 'checked': r['entrees']} if r['ok'] else \
        {'ok': False, 'broken_at': r['rupture'], 'checked': r['entrees']}


# ---------------------------------------------------------------------------------------------- révisions
def latest_revision(status: str | None = 'applied') -> dict | None:
    if status:
        r = q('SELECT * FROM revision WHERE status=? ORDER BY id DESC LIMIT 1', (status,))
    else:
        r = q('SELECT * FROM revision ORDER BY id DESC LIMIT 1')
    return r[0] if r else None


def add_revision(actor, reason, desired: dict, plan: dict, result: dict, status: str) -> int:
    return x('INSERT INTO revision(ts, actor, reason, desired, plan, result, status) VALUES(?,?,?,?,?,?,?)',
             (int(time.time()), actor, reason, json.dumps(desired), json.dumps(plan), json.dumps(result), status))
