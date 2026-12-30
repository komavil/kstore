# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réponses compressées refusées avant toute décompression (CVE-2026-142228 : httpx décode gzip, brotli et zstd sans
borne ; moins d'un Kio reçu peut devenir des Gio en mémoire). Serveur local jetable, aucun accès au réseau."""
import gzip
import hashlib
import http.server
import json
import threading

import httpx
import pytest

from kstore.api import updates


class Serveur:
    """Serveur HTTP local jetable (127.0.0.1) : `reponses[chemin] = (code, en-têtes, corps)` ; corps envoyé tel quel."""

    def __init__(self):
        self.reponses, self.recues = {}, []
        moi = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def _rep(self):
                n = int(self.headers.get('Content-Length') or 0)
                self.rfile.read(n)
                moi.recues.append((self.command, self.path, dict(self.headers)))
                code, entetes, corps = moi.reponses.get(self.path.split('?')[0], (404, {}, b''))
                self.send_response(code)
                for k, v in {'Content-Length': str(len(corps)), **entetes}.items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != 'HEAD':
                    try:
                        self.wfile.write(corps)
                    except OSError:         # le client a fermé sans lire : c'est ce qu'on attend d'un refus
                        pass
            do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _rep

            def log_message(self, *a):
                pass
        self.http = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
        self.http.handle_error = lambda *a: None        # connexion coupée par le client : attendu
        self.url = f'http://127.0.0.1:{self.http.server_port}'
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def bombe(self, chemin, code=200, **entetes):
        """32 Mio d'espaces compressés deux fois : moins d'un Kio sur le réseau."""
        corps = gzip.compress(gzip.compress(b' ' * (32 << 20)))
        self.reponses[chemin] = (code, {'Content-Encoding': 'gzip, gzip', **entetes}, corps)


@pytest.fixture
def serveur():
    s = Serveur()
    yield s
    s.http.shutdown()
    s.http.server_close()


@pytest.fixture(autouse=True)
def aucun_decodage(monkeypatch):
    """Aucun décodeur de httpx ne doit être appelé : la réponse est refusée avant."""
    appels = []
    for nom, cls in list(httpx._decoders.SUPPORTED_DECODERS.items()):
        if nom == 'identity':
            continue

        class Espion(cls):
            def decode(self, data):
                appels.append(len(data))
                return super().decode(data)
        monkeypatch.setitem(httpx._decoders.SUPPORTED_DECODERS, nom, Espion)
    yield
    assert appels == [], 'httpx a décompressé la réponse'


def _cfg(monkeypatch, **c):
    monkeypatch.setattr(updates.db, 'get_setting', lambda k, d=None: c if k == 'updates' else d)
    monkeypatch.setattr(updates.db, 'read_secret', lambda n: 'jeton-gitlab' if n == 'update-token' else None)


def _sources(monkeypatch, s):
    monkeypatch.setattr(updates, 'GITHUB_API', s.url)
    return {'/repos/o/r/releases': {'source': 'github', 'github_repo': 'o/r'},
            '/api/v4/projects/g%2Fk/releases': {'source': 'gitlab', 'gitlab_url': s.url, 'project': 'g/k'},
            '/kstore-latest.json': {'source': 'http', 'http_url': s.url}}


@pytest.mark.parametrize('n', [0, 1, 2], ids=['github', 'gitlab', 'http'])
def test_source_des_mises_a_jour_compressee_refusee(monkeypatch, serveur, n):
    chemin, c = list(_sources(monkeypatch, serveur).items())[n]
    _cfg(monkeypatch, **c)
    serveur.bombe(chemin)
    r = updates.kstore_check('1.9.0')
    assert r['ok'] is False and 'réponse compressée refusée' in r['error']
    assert serveur.recues[0][2]['Accept-Encoding'] == 'identity'


def test_redirection_compressee_jamais_decodee_et_jeton_garde(monkeypatch, serveur):
    """Le corps d'une redirection n'est pas lu ; le jeton GitLab ne suit pas une redirection vers un autre serveur."""
    autre = Serveur()
    try:
        _cfg(monkeypatch, source='gitlab', gitlab_url=serveur.url, project='g/k')
        serveur.bombe('/a', 302, Location=autre.url + '/b')
        autre.reponses['/b'] = (200, {}, b'ok')
        with httpx.Client() as cl:
            assert updates._lire(cl, serveur.url + '/a', updates._headers()) == b'ok'
        assert serveur.recues[0][2]['PRIVATE-TOKEN'] == 'jeton-gitlab'
        assert 'PRIVATE-TOKEN' not in autre.recues[0][2]
    finally:
        autre.http.shutdown()
        autre.http.server_close()


def test_redirections_sans_fin(serveur):
    serveur.reponses['/a'] = (302, {'Location': '/a'}, b'')
    with httpx.Client() as cl, pytest.raises(ValueError, match='trop de redirections'):
        updates._lire(cl, serveur.url + '/a')


def test_reponse_trop_grosse(monkeypatch, serveur):
    monkeypatch.setattr(updates, 'REPONSE_MAX', 1000)
    serveur.reponses['/a'] = (200, {}, b'x' * 1001)
    with httpx.Client() as cl, pytest.raises(ValueError, match='trop grande'):
        updates._lire(cl, serveur.url + '/a')


def test_telechargement(monkeypatch, serveur, tmp_path):
    _cfg(monkeypatch)
    monkeypatch.setattr(updates, 'DL_DIR', str(tmp_path))
    latest = {'version': '1.9.9', 'deb_url': serveur.url + '/d.deb', 'sha_url': serveur.url + '/d.sha'}
    serveur.bombe('/d.sha')
    with pytest.raises(ValueError, match='compressée refusée'):
        updates.kstore_download(latest, lambda m: None)
    serveur.reponses['/d.sha'] = (200, {}, hashlib.sha256(b'paquet').hexdigest().encode() + b'  d.deb')
    serveur.bombe('/d.deb')
    with pytest.raises(ValueError, match='servi compressé'):
        updates.kstore_download(latest, lambda m: None)
    serveur.reponses['/d.deb'] = (302, {'Location': '/objet'}, b'')
    serveur.reponses['/objet'] = (200, {}, b'paquet')
    chemin, _ = updates.kstore_download(latest, lambda m: None)
    assert open(chemin, 'rb').read() == b'paquet'


def test_reponse_normale(monkeypatch, serveur):
    _cfg(monkeypatch, source='http', http_url=serveur.url)
    serveur.reponses['/kstore-latest.json'] = (200, {}, json.dumps(
        {'version': '1.9.9', 'deb': 'kstore_1.9.9_all.deb', 'sha256': 'a' * 64}).encode())
    assert updates.kstore_check('1.9.0')['available'] is True
