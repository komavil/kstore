"""Sauvegarde / restauration de la configuration (bouton de la page Système).

Fichier JSON : état désiré + réglages (en clair, sans secret) ; secrets (client OIDC, TOTP et mot de passe du compte
de secours, CHAP iSCSI, jeton de mise à jour) chiffrés en AES-256-GCM par une phrase de passe (clé scrypt).
L'import restaure réglages et secrets, puis propose le plan de réconciliation de l'état désiré importé.
"""
from __future__ import annotations

import base64
import json
import os
import socket
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import __version__, administration
from ..schema import DesiredState
from . import agent, db

REGLAGES = ('updates',)
ACCES = ('oidc', 'ad')                   # réglages du socle commun (socle_reglages)
SECRETS = ('oidc-client-secret', 'ad-liaison', 'update-token')
CHAMPS = 'utilisateur, hash, role, totp_secret, totp_etat, cree'


def _key(passphrase: str, salt: bytes) -> bytes:
    import hashlib
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 << 20, dklen=32)


def export(passphrase: str, desired: dict) -> dict:
    if len(passphrase) < 12:
        raise ValueError('phrase de passe : 12 caractères minimum')
    a = administration.courant
    payload = {'api_secrets': {n: v for n in SECRETS if (v := db.read_secret(n))}, 'agent_secrets': agent.call('secrets.export'),
               'comptes': [dict(r) for r in a.stock.lire(f'SELECT {CHAMPS} FROM socle_comptes ORDER BY cree')],
               'acces': {k: v for k in ACCES if (v := a.stock.reglage(k))}}
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(_key(passphrase, salt)).encrypt(nonce, json.dumps(payload).encode(), b'kstore-config-1')
    return {'kstore_config': 1, 'created': int(time.time()), 'host': socket.gethostname(), 'version': __version__,
            'desired': desired, 'settings': {k: v for k in REGLAGES if (v := db.get_setting(k)) is not None},
            'files': agent.call('config.files'),
            'secrets': {'kdf': 'scrypt-n15-r8-p1', 'cipher': 'AES-256-GCM', 'salt': base64.b64encode(salt).decode(),
                        'nonce': base64.b64encode(nonce).decode(), 'ct': base64.b64encode(ct).decode()}}


def load(doc: dict, passphrase: str) -> dict:
    if doc.get('kstore_config') != 1:
        raise ValueError('fichier de configuration kstore non reconnu')
    desired = DesiredState.model_validate(doc['desired'])
    s = doc['secrets']
    try:
        raw = AESGCM(_key(passphrase, base64.b64decode(s['salt']))).decrypt(
            base64.b64decode(s['nonce']), base64.b64decode(s['ct']), b'kstore-config-1')
    except Exception:
        raise ValueError('phrase de passe incorrecte ou fichier altéré')
    payload = json.loads(raw)
    return {'desired': desired, 'payload': payload, 'settings': doc.get('settings') or {}}


def _anciens(p: dict, reglages: dict) -> tuple[list[dict], dict, dict]:
    """Fichier écrit par une version jusqu'à 1.9.12 → comptes, réglages d'accès et secrets du socle."""
    sec = p['api_secrets']
    d = administration._neutre({x['username']: x for x in p['local_admin']}, {},
                               {k: v for k, v in reglages.items() if k in ACCES or k.startswith('totp-off:')},
                               {x['username']: sec.get(f'totp-{x["username"]}') for x in p['local_admin']})
    return ([{'utilisateur': c['utilisateur'], 'hash': c['hash'], 'role': c['role'], 'totp_secret': c['totp_secret'],
              'totp_etat': c['totp_etat'], 'cree': c['cree']} for c in d['comptes']], d['reglages'],
            {'oidc-client-secret': sec.get('oidc-client-secret'), 'ad-liaison': sec.get('ad-bind-password'),
             'update-token': sec.get('update-token')})


def restore(loaded: dict, preuve: dict | None = None):
    """Réglages, secrets et comptes du fichier ; un compte absent du fichier est gardé, un compte remplacé voit ses sessions
    fermées. `preuve` : mot de passe de l'administrateur qui importe (auth.preuve_admin), transmis à root."""
    a, p = administration.courant, loaded['payload']
    if 'comptes' in p:
        comptes, reglages, secrets = p['comptes'], p['acces'], p['api_secrets']
    else:
        comptes, reglages, secrets = _anciens(p, loaded['settings'])
    if 'updates' in loaded['settings'] and loaded['settings']['updates'] != db.get_setting('updates'):
        db.delete_secret('update-token')         # jeton d'ici : jamais envoyé à la source d'un fichier
    for k in REGLAGES:
        if k in loaded['settings']:
            db.set_setting(k, loaded['settings'][k])
    for n in SECRETS:
        if secrets.get(n):
            a.acces.ecrire_secret(n, str(secrets[n]))
    poses = [k for k in ACCES if isinstance(reglages.get(k), dict)]
    with administration.prouver(preuve, [c['utilisateur'] for c in comptes if c['role'] == 'admin'], poses):
        for k in poses:
            a.stock.poser(k, reglages[k])
        a.acces._meta.clear()
        for c in comptes:
            administration.poser_compte(a, str(c['utilisateur']), c['hash'], c.get('totp_secret'), c['totp_etat'], c.get('cree'),
                                        role=c['role'] if c['role'] in ('admin', 'operator', 'reader') else 'reader')
    if p['agent_secrets']:
        agent.call('secrets.import', {'secrets': p['agent_secrets']})
