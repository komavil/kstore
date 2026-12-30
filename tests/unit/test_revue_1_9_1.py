"""Revue de sécurité de kstore 1.9.1 (docs/securite/1.9.1.md) : routes qui donnent un accès administrateur ou root
(export / import de la configuration, Keycloak, annuaire, paquet envoyé, restauration .kbak, basculement de clé USB)
refusées à un jeton d'API et sans ré-authentification ; compteur d'échecs remis à zéro après un succès."""
import io
import socket

import pytest
from ksocle.admin.messages import Refus
from outils_admin import MDP, client, compte, connecte, jeton, utilisateur

from kstore.api import auth

pytestmark = pytest.mark.usefixtures('base_vide')


ROUTES = [
    ('post', '/api/config/export', {'passphrase': 'phrase-de-passe-12'}),
    ('post', '/api/config/import', {'document': {}, 'passphrase': 'phrase-de-passe-12'}),
    ('post', '/api/config/file/export', {'passphrase': 'phrase-de-passe-12'}),
    ('put', '/api/v1/access/oidc', {'actif': False}),
    ('put', '/api/v1/access/ad', {'actif': False}),
    ('post', '/api/v1/appbackup/restore', {'confirm': socket.gethostname(), 'file': 'x'}),
    ('post', '/api/usb/basculer', {'confirm': socket.gethostname()}),
]


@pytest.mark.parametrize('meth,route,corps', ROUTES)
def test_jeton_refuse(meth, route, corps):
    r = getattr(client(), meth)(route, json=dict(corps, totp='000000'), headers={'Authorization': f'Bearer {jeton()}'})
    assert r.status_code == 403, (route, r.status_code, r.text)


@pytest.mark.parametrize('meth,route,corps', ROUTES)
@pytest.mark.parametrize('preuve', [None, 'faux'])
def test_session_sans_reauthentification_refusee(meth, route, corps, preuve):
    compte()
    k = 'reauth_password' if route.startswith('/api/v1/access') else 'totp'
    r = getattr(connecte(), meth)(route, json={**corps, **({k: preuve} if preuve else {})})
    assert r.status_code == 401 and r.json()['key'] in ('auth.reauth', 'auth.reauth_mdp'), (route, r.status_code, r.text)


def test_paquet_envoye_exige_la_reauthentification():
    r = client().post('/api/updates/kstore/upload', files={'file': ('kstore_9.9.9_all.deb', io.BytesIO(b'x'))},
                      data={'totp': '000000'}, headers={'Authorization': f'Bearer {jeton()}'})
    assert r.status_code == 403, r.text


def test_compteur_remis_a_zero_apres_succes():
    compte()
    u = utilisateur(connecte())
    for _ in range(4):
        with pytest.raises(Refus):
            auth.require_reauth(u, 'faux')
    auth.require_reauth(u, MDP)
    for _ in range(4):                    # sans remise à zéro, le 2e échec serait déjà le 6e : 429
        with pytest.raises(Refus) as e:
            auth.require_reauth(u, 'faux')
        assert e.value.code == 401
