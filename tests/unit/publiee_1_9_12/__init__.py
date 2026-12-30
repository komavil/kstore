# SPDX-License-Identifier: AGPL-3.0-or-later
"""Base et comptes de kstore 1.9.12, dernière version publiée avant l'administration commune : `db.py` et `auth.py` sont ceux
de l'étiquette v1.9.12, au caractère près (tests/unit/test_reprise_1_9_12.py le vérifie quand l'étiquette est là). Ils
fabriquent, dans un dossier d'essai, la base qu'une machine en service présente à la mise à jour."""
import os
import time

from . import auth, db

MDP, MDP_SECOURS = 'motdepasse-exemple-12', 'motdepasse-secours-12'
OIDC = {'enabled': True, 'issuer': 'https://sso.exemple.lan/realms/lab', 'client_id': 'kstore', 'groups_claim': 'groups',
        'username_claim': 'preferred_username', 'scopes': 'openid profile email',
        'roles': {'admin': ['dl-stockage-fc'], 'operator': [], 'reader': ['dl-stockage-ro']}, 'public_url': ''}
SECRET_OIDC = 'secret-client-oidc-exemple'


def ouvrir(var: str):
    fermer()
    os.makedirs(var, exist_ok=True)
    db.VAR, db.DB, db.SECRETS = var, f'{var}/kstore.db', f'{var}/secrets'
    auth._derniere_utilisation.clear()
    db.conn()
    return db


def fermer():
    if db._conn is not None:
        db._conn.close()
    db._conn = None


def admin(nom: str = 'kstore-admin', mdp: str = MDP, totp: bool = True, cree: int | None = None) -> str | None:
    """Compte administrateur, comme l'écrivait l'assistant de cette version ; rend le secret de double authentification."""
    db.x('INSERT INTO local_admin(username, pw_hash, created) VALUES(?,?,?)', (nom, auth.hash_password(mdp), cree or int(time.time())))
    if not totp:
        auth.marquer_sans_totp(nom, True)
        return None
    sec = auth.totp_new()
    db.write_secret(f'totp-{nom}', sec)
    return sec
