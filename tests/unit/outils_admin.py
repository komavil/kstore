# SPDX-License-Identifier: AGPL-3.0-or-later
"""Administration de kstore dans les tests : comptes, sessions et jetons créés par les vraies fonctions du socle commun.
À utiliser avec la fixture `base_vide` (conftest.py)."""
import re
import time
from types import SimpleNamespace

from fastapi.testclient import TestClient
from ksocle.admin.acces import Identite, hacher, totp_a, totp_nouveau

from kstore import administration
from kstore.api import auth, main

MDP = 'motdepasse-exemple-12'
NOM = 'kstore-admin'


def adm():
    """Administration en service (créée avec l'application au premier appel)."""
    return main.app.state.administration


def client(entete: bool = True, **k) -> TestClient:
    """Navigateur (en-tête du socle à chaque requête) ; entete=False : script ou plugin, requêtes brutes."""
    return TestClient(main.app, base_url='https://testserver', headers={'X-Requested-With': 'kstore'} if entete else {}, **k)


def compte(totp: bool = False, nom: str = NOM, role: str = 'admin', mdp: str = MDP, etat: str | None = None) -> str | None:
    sec = totp_nouveau() if totp else None
    administration.poser_compte(adm(), nom, hacher(mdp), sec, etat or ('on' if totp else 'off'), role=role, origine='web')
    return sec


def ligne(nom: str = NOM) -> dict | None:
    """Compte local tel qu'enregistré."""
    r = adm().stock.lire('SELECT * FROM socle_comptes WHERE utilisateur=?', (nom,))
    return dict(r[0]) if r else None


def code(sec: str, pas: int = 0) -> str:
    return totp_a(sec, int(time.time()) + 30 * pas)


def oublier_codes():
    """Codes déjà servis et échecs oubliés (le temps n'avance pas dans un test)."""
    a = adm().acces
    a._frein._essais.clear()
    a._codes_utilises.clear()


def connecte(sec: str | None = None, nom: str = NOM, mdp: str = MDP) -> TestClient:
    c = client()
    r = c.post('/api/login/local', json={'username': nom, 'password': mdp, 'totp': code(sec) if sec else ''})
    assert r.status_code == 200, r.text
    if sec:
        oublier_codes()
    return c


def utilisateur(c: TestClient) -> auth.User:
    """Utilisateur de la session de ce client, comme le voit une route."""
    q = SimpleNamespace(cookies=dict(c.cookies), client=SimpleNamespace(host='testclient'))
    i, _ = adm().acces.identifier({}, q.cookies)
    return auth.utilisateur(i, q)


def jeton(role: str = 'admin', nom: str = 'essai') -> str:
    a = adm().acces
    if role == 'vsphere':
        return a.creer_jeton_vsphere('test', nom, 1)
    return a.creer_jeton(Identite('test', 'admin', 'local'), nom, role, 1)['valeur']


def audit(op: str) -> list[dict]:
    from kstore.api import db
    return [x for x in db.audit_lignes(1000) if x['op'] == op]


def cookie(rep) -> str:
    return re.split(';', rep.headers['set-cookie'])[0]


class FournisseurOIDC:
    """Fournisseur OIDC simulé derrière `transport_oidc` du socle (aucun réseau) ; clé RSA tirée à chaque exécution."""
    ISS = 'https://sso.exemple.lan/realms/essai'

    def __init__(self, groupes=('/dl-stockage-fc',), fin_de_session: bool = True, nom: str = 'alice', **reglage):
        self.simuler(groupes, fin_de_session, nom)
        adm().acces.poser_oidc({
            'actif': True, 'fournisseur': 'keycloak', 'emetteur': self.ISS, 'client_id': 'kstore', 'secret': self.secret,
            'url_publique': 'https://testserver', 'groupes_admin': ['dl-stockage-fc'],
            'groupes_operateur': ['dl-stockage-rw'], 'groupes_lecture': ['dl-stockage-ro'], **reglage})

    def simuler(self, groupes=('/dl-stockage-fc',), fin_de_session: bool = True, nom: str = 'alice'):
        """Répond à la place du fournisseur déjà réglé dans kstore."""
        import secrets as alea

        import httpx
        from cryptography.hazmat.primitives.asymmetric import rsa
        self.cle = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.groupes, self.fin_de_session, self.nom = list(groupes), fin_de_session, nom
        self.secret, self.emis, self.formulaires, self.nonce, self.auth_time = alea.token_urlsafe(24), [], [], '', None
        adm().acces.transport_oidc = httpx.MockTransport(self._repondre)

    def _repondre(self, q):
        import json
        import urllib.parse

        import httpx
        import jwt
        chemin = q.url.path
        if chemin.endswith('/.well-known/openid-configuration'):
            return httpx.Response(200, json={
                'issuer': self.ISS, 'authorization_endpoint': self.ISS + '/auth', 'token_endpoint': self.ISS + '/token',
                'jwks_uri': self.ISS + '/certs', 'token_endpoint_auth_methods_supported': ['client_secret_post'],
                'id_token_signing_alg_values_supported': ['RS256'],
                **({'end_session_endpoint': self.ISS + '/logout'} if self.fin_de_session else {})})
        if chemin.endswith('/certs'):
            k = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.cle.public_key()))
            return httpx.Response(200, json={'keys': [{**k, 'kid': 'k1', 'alg': 'RS256', 'use': 'sig'}]})
        self.formulaires.append(dict(urllib.parse.parse_qsl(q.content.decode())))
        t = int(time.time())
        self.emis.append(jwt.encode({'iss': self.ISS, 'aud': 'kstore', 'sub': 'u-123', 'iat': t, 'exp': t + 300,
                                     'auth_time': self.auth_time or t, 'nonce': self.nonce, 'preferred_username': self.nom,
                                     'groups': self.groupes}, self.cle, algorithm='RS256', headers={'kid': 'k1'}))
        return httpx.Response(200, json={'id_token': self.emis[-1], 'access_token': 'acces-opaque', 'token_type': 'Bearer'})

    def retour(self, c: TestClient, url: str):
        """L'utilisateur se connecte chez le fournisseur : retour du navigateur `c`."""
        import urllib.parse
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        self.nonce = q['nonce']
        return c.get('/auth/callback', params={'code': 'code-1', 'state': q['state']}, follow_redirects=False)

    def connecter(self, c: TestClient | None = None) -> TestClient:
        c = c or client()
        r = self.retour(c, c.get('/auth/oidc', follow_redirects=False).headers['location'])
        assert r.status_code == 302 and r.headers['location'] == '/', r.headers.get('location')
        return c

    def reauthentifier(self, c: TestClient):
        return self.retour(c, c.post('/api/v1/auth/reauth/oidc').json()['url'])


class Script:
    """Client à jeton d'API, sans cookie ni en-tête du socle (plugin vCenter, kastel, script) : application de la base du test."""

    def __getattr__(self, nom):
        return getattr(client(entete=False), nom)


def entete(role: str, nom: str = 'essai') -> dict:
    return {'Authorization': 'Bearer ' + jeton(role, nom)}
