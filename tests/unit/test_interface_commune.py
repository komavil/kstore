# SPDX-License-Identifier: AGPL-3.0-or-later
"""Interface de kstore sur la coquille commune de ksocle : fichiers servis depuis la copie figée, ordre de chargement, aucun
écran d'administration maison, aucune fonction d'accès perdue. Le comportement réel (pages, thèmes, langues, téléphone,
assistant, bouton du fournisseur sous le formulaire) est mesuré dans un navigateur par tools/captures-administration.py."""
import json
import os
import re

import kstore  # noqa: F401  (place la copie figée _vendor en tête du chemin)
import ksocle
from fastapi.testclient import TestClient

STATIC = os.path.join(os.path.dirname(__file__), '..', '..', 'kstore', 'api', 'static')


def _lire(*p):
    with open(os.path.join(STATIC, *p), encoding='utf-8') as f:
        return f.read()


def test_fichiers_ksocle_servis_depuis_la_copie_figee():
    from kstore.api.main import app
    c = TestClient(app)
    for f in re.findall(r'/ksocle/([\w./-]+)\?v=', _lire('index.html')):
        r = c.get('/ksocle/' + f)
        assert r.status_code == 200, f
        with open(os.path.join(ksocle.chemin_web(), f), 'rb') as g:
            assert r.content == g.read(), f
    for copie in ('socle', 'vendor/ksocle-aide', 'pages/ports-view.js'):
        assert not os.path.exists(os.path.join(STATIC, copie)), copie


def test_ordre_de_chargement():
    html = _lire('index.html')
    assert 'data-appli="kstore"' in html
    ordre = ['/static/theme.js', '/ksocle/socle/prefs.js', '/ksocle/socle/langue.js', '/ksocle/socle/noyau.js', '/ksocle/socle/i18n.js',
             '/ksocle/socle/socle.js', '/ksocle/socle/coquille.js', '/static/app.js', '/static/pages/administration.js', '/static/pages/demarrage.js']
    pos = [html.index(f'src="{x}?v=') for x in ordre]
    assert pos == sorted(pos)
    assert html.index('/ksocle/socle/coquille.css') < html.index('/static/styles.css')        # styles de kstore après ceux du socle
    # chaque script nommé par la page existe, et chaque page de static/pages est chargée
    pages = set(re.findall(r'/static/(pages/[\w-]+\.js)', html))
    assert pages == {'pages/' + f for f in os.listdir(os.path.join(STATIC, 'pages')) if f.endswith('.js')}


def test_aucun_ecran_d_administration_maison():
    for f in ('auth', 'compte', 'ports', 'ports-view', 'alertes', 'securite'):
        assert not os.path.exists(os.path.join(STATIC, 'pages', f + '.js')), f
    tout = _lire('app.js') + ''.join(_lire('pages', f) for f in os.listdir(os.path.join(STATIC, 'pages')) if f.endswith('.js'))
    for reste in ('X-CSRF-Token', '/api/access/oidc', '/api/access/ad', '/api/access/local', '/api/totp', '/api/setup/', 'K.pages.access', 'K.pages.audit'):
        assert reste not in tout, reste


def test_acces_propres_a_kstore_gardes():
    """Page « vCenter » : ce que l'onglet Accès de ksocle ne connaît pas."""
    p = _lire('pages', 'administration.js')
    for appel in ("K.put('/api/v1/vsphere/integration'", "K.post('/api/access/tokens'", "K.del('/api/access/tokens/'",
                  "K.get('/api/v1/access/vsphere')", "K.put('/api/alerts/seuils'", "K.post('/api/alerts/check')", "K.post('/api/alerts/report')",
                  "'/api/support/bundle'"):
        assert appel in p, appel
    # double authentification : mot de passe exigé par ksocle avant la clé, plus de route ni d'écran propres à kstore
    assert 'totp/' not in _lire('app.js')


def test_anciennes_adresses_renvoyees():
    js = _lire('app.js')
    assert "['updates', 'access', 'config', 'audit'].includes(ctx.params.get('tab'))" in js
    assert "['ssh', 'vcenter'].includes(ctx.params.get('onglet'))" in js and 'ecrans.account' in js


def test_textes_propres_traduits():
    d = json.loads(_lire('i18n', 'en.json'))['exact']
    for fr in ('Recevoir…',):
        assert fr in d, fr
