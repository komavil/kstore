"""Connexion OIDC par le socle commun dans kstore : déconnexion avec l'id_token de la session (id_token_hint, OpenID Connect
RP-Initiated Logout 1.0 § 2 ; sans lui Keycloak demande une confirmation), gardé en mémoire du serveur seulement (ni cookie,
ni réponse, ni audit) ; ré-authentification d'un geste destructif par une nouvelle connexion, valable une fois. Fournisseur
simulé (outils_admin.FournisseurOIDC, aucun réseau)."""
import base64
import json
import urllib.parse

import pytest
from ksocle.admin.messages import Refus
from outils_admin import FournisseurOIDC, adm, client, utilisateur

from kstore.api import auth, db

pytestmark = pytest.mark.usefixtures('base_vide')


def _logout(c) -> str:
    r = c.post('/api/v1/auth/logout')
    assert r.status_code == 200, r.text
    return r.json()['redirection']


def _q(url) -> dict:
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))


def test_connexion_role_et_id_token_garde_cote_serveur():
    f = FournisseurOIDC()
    c = f.connecter()
    idt, cookie = f.emis[-1], c.cookies[adm().appli.cookie]
    charge = base64.urlsafe_b64decode(cookie.rsplit('.', 1)[0] + '==').decode()
    assert idt not in cookie and idt not in charge
    me = c.get('/api/me')
    assert (me.json()['name'], me.json()['role'], me.json()['source']) == ('alice', 'admin', 'oidc') and idt not in me.text
    assert f.formulaires[-1]['code_verifier'] and f.formulaires[-1]['client_secret'] == f.secret
    url = _logout(c)
    assert url.startswith(f.ISS + '/logout?')
    assert _q(url) == {'id_token_hint': idt, 'client_id': 'kstore', 'post_logout_redirect_uri': 'https://testserver/'}
    assert idt not in json.dumps(db.audit_lignes(1000), default=str)
    # le même cookie rejoué n'ouvre plus rien, et l'id_token est oublié
    c.cookies.set(adm().appli.cookie, cookie)
    assert c.get('/api/me').status_code == 401 and 'id_token_hint' not in _q(_logout(c))


def test_redemarrage_ou_fournisseur_sans_fin_de_session():
    f = FournisseurOIDC()
    c = f.connecter()
    adm().acces._fins.clear()                                      # redémarrage du service : mémoire perdue
    url = _logout(c)
    assert url.startswith(f.ISS + '/logout?') and 'id_token_hint' not in _q(url)
    f = FournisseurOIDC(fin_de_session=False)
    adm().acces._meta.clear()
    assert _logout(f.connecter()) == 'https://testserver/' and adm().acces._fins == {}


def test_groupe_absent_refuse_et_role_suivi():
    f = FournisseurOIDC(groupes=['autre'])
    c = client()
    r = f.retour(c, c.get('/auth/oidc', follow_redirects=False).headers['location'])
    assert r.status_code == 302 and 'erreur=' in r.headers['location'] and c.get('/api/me').status_code == 401
    f.groupes = ['dl-stockage-rw']
    assert f.connecter(c).get('/api/me').json()['role'] == 'operator'


def test_reauthentification_oidc_une_fois_par_geste():
    f = FournisseurOIDC()
    c = f.connecter()
    u = utilisateur(c)
    with pytest.raises(Refus) as e:
        auth.require_reauth(u, None)
    assert e.value.code == 401 and e.value.cle == 'auth.reauth_oidc'
    r = f.reauthentifier(c)
    assert r.status_code == 200 and '<script' not in r.text
    assert "style-src 'unsafe-inline'" in r.headers['content-security-policy']
    auth.require_reauth(u, None)
    with pytest.raises(Refus):                                     # preuve à usage unique
        auth.require_reauth(u, None)
    f.auth_time = 1                                                # le fournisseur n'a pas redemandé la connexion
    f.reauthentifier(c)
    with pytest.raises(Refus):
        auth.require_reauth(u, None)
    f.auth_time, f.nom = None, 'mallory'                           # confirmation faite par quelqu'un d'autre
    f.reauthentifier(c)
    with pytest.raises(Refus):
        auth.require_reauth(u, None)
