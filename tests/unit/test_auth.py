"""Briques d'authentification du socle commun, telles que kstore les utilise : mêmes empreintes et mêmes codes que les
versions jusqu'à 1.9.12 (reprises telles quelles)."""
import base64

from ksocle.admin.acces import hacher, role_des_groupes, totp_a, verifier_mdp

from kstore import administration
from kstore.appbackup import ACCES_PW_RE


def test_totp_vecteur_rfc6238():
    # RFC 6238 annexe B, SHA-1, secret « 12345678901234567890 », T = 59 → 94287082 (6 derniers chiffres : 287082)
    secret = base64.b32encode(b'12345678901234567890').decode().rstrip('=')
    assert totp_a(secret, 59) == '287082'
    assert totp_a(secret, 1111111109) == '081804'


def test_scrypt():
    h = hacher('une phrase longue')
    assert verifier_mdp('une phrase longue', h) and not verifier_mdp('autre', h)
    assert ACCES_PW_RE.match(h)                      # format accepté par la reprise d'un .kbak


def test_role_depuis_groupes():
    """Réglage OIDC d'une version d'avant, traduit : mêmes rôles (chemin de groupe Keycloak, casse ignorée)."""
    cfg = administration.oidc_depuis({'enabled': True, 'issuer': 'https://sso.exemple.lan/realms/r', 'roles': {
        'admin': ['dl-stockage-fc'], 'operator': ['dl-stockage-rw'], 'reader': ['dl-stockage-ro']}})
    assert cfg['fournisseur'] == 'keycloak'
    assert role_des_groupes(['/dl-stockage-rw', 'dl-stockage-ro'], cfg) == 'operator'
    assert role_des_groupes(['DL-Stockage-FC'], cfg) == 'admin'
    assert role_des_groupes(['autre'], cfg) is None
