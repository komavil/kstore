# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ce qui ouvre un accès durable, donne les secrets du cluster ou fait perdre les sauvegardes demande une personne qui prouve son
identité : ni un jeton d'API, ni une session volée. Ce que font les scripts et les clients publiés reste ouvert."""
import re
from pathlib import Path

import pytest
from outils_admin import MDP, Script, adm, code, compte, connecte, entete, oublier_codes

from kstore.api import agent, auth

pytestmark = pytest.mark.usefixtures('base_vide')
STATIQUE = Path(agent.__file__).parent / 'static'
NAS = {'id': 'nas-01', 'type': 'smb', 'host': '192.0.2.5', 'share': 'sauvegardes', 'enabled': True}
EN_PLACE = {'enabled': True, 'time': '02:00', 'days': [], 'retention': 14, 'local_keep': 3, 'destinations': [NAS]}


@pytest.fixture
def moteur(monkeypatch):
    appels = []

    def call(op, args=None, *a, **k):
        appels.append((op, dict(args or {})))
        return {'config': EN_PLACE} if op == 'appbackup.status' else {'jeton': 'x', 'temoin': {}}
    monkeypatch.setattr(agent, 'call', call)
    monkeypatch.setattr(agent, 'http', call)
    return appels


@pytest.fixture
def ancienne(monkeypatch):
    """Session d'un administrateur à double authentification, ouverte il y a plus de 5 minutes ; rend (client, secret)."""
    sec = compte(True)
    c = connecte(sec)
    monkeypatch.setattr(auth, 'SESSION_RECENTE', 0)
    return c, sec


GESTES = [('POST', '/api/ha/setup', {'params': {'mode': 'rejoindre'}}), ('POST', '/api/ha/actif-actif', {'params': {}}),
          ('POST', '/api/ha/temoin', {'jeton': 'x'}), ('POST', '/api/ha/jeton', {}), ('POST', '/api/repl/jeton', {}),
          ('POST', '/api/repl/cibles', {'nom': 'cible', 'jeton': 'x'}), ('POST', '/api/agregat/membres', {'jetons': ['x'], 'usage': 'simple'}),
          ('POST', '/api/agregat/jeton-membre', {'iqn': 'x'}), ('POST', '/api/tls', {'cert': 'x', 'key': 'x'}),
          ('POST', '/api/tls/selfsigned', {}), ('POST', '/api/access/tokens', {'name': 'neuf', 'role': 'vsphere'}),
          ('POST', '/api/access/tokens', {'name': 'neuf', 'role': 'operator'}), ('POST', '/api/access/tokens', {'name': 'neuf', 'role': 'admin'}),
          ('POST', '/api/v1/access/tokens', {'name': 'neuf', 'role': 'operator', 'days': 5})]


@pytest.mark.parametrize('methode, chemin, corps', GESTES, ids=[f'{c} {b.get("role", "")}' for _m, c, b in GESTES])
def test_ni_jeton_ni_session_volee(moteur, ancienne, methode, chemin, corps):
    c, _sec = ancienne
    jetons = len(adm().acces.lister_jetons())
    h = entete('admin')
    r = Script().request(methode, chemin, json={**corps, 'totp': MDP, 'reauth_password': MDP}, headers=h)
    assert r.status_code == 403 and r.json()['key'] in ('auth.jeton_refuse', 'auth.jeton'), r.text
    r = c.request(methode, chemin, json=corps)
    assert r.status_code == 401 and r.json()['key'].startswith('auth.reauth'), r.text
    assert moteur == [] and len(adm().acces.lister_jetons()) == jetons + 1          # celui de l'essai


@pytest.mark.parametrize('chemin, corps, op', [('/api/ha/temoin', {'jeton': 'x'}, 'ha.temoin_setup'), ('/api/repl/jeton', {}, 'repl.jeton'),
                                              ('/api/tls', {'cert': 'x', 'key': 'x'}, 'tls.install'), ('/api/tls/selfsigned', {}, 'tls.selfsigned')])
def test_administrateur_qui_prouve_son_identite(moteur, ancienne, monkeypatch, chemin, corps, op):
    from kstore.api import main
    monkeypatch.setattr(main, '_tls_appliquer', lambda: {'ok': True})
    c, sec = ancienne
    r = c.post(chemin, json={**corps, 'totp': code(sec)})
    assert r.status_code == 200 and [x for x in moteur if x[0] == op], r.text


def test_jeton_cree_par_une_session_qui_vient_de_s_ouvrir(moteur):
    """Requêtes exactes du plugin vCenter publié : tests/unit/test_reprise_1_9_12.py. Après 5 minutes : preuve."""
    sec = compte(True)
    c = connecte(sec)
    for role in ('vsphere', 'operator'):
        assert c.post('/api/access/tokens', json={'name': 'neuf-' + role, 'role': role}).status_code == 200
    assert c.post('/api/access/tokens', json={'name': 'neuf-admin', 'role': 'admin'}).status_code == 401
    a = adm().acces
    p = a._lire_jeton(c.cookies.get(a.appli.cookie))
    c.cookies.clear()
    c.cookies.set(a.appli.cookie, a._signer({**p, 'iat': p['iat'] - auth.SESSION_RECENTE - 1}))
    assert c.post('/api/access/tokens', json={'name': 'tardif', 'role': 'vsphere'}).status_code == 401
    assert c.post('/api/access/tokens', json={'name': 'lecture', 'role': 'reader'}).status_code == 200
    oublier_codes()
    assert c.post('/api/access/tokens', json={'name': 'tardif', 'role': 'vsphere', 'totp': code(sec)}).status_code == 200


def _ecrits(moteur):
    return [a['config'] for op, a in moteur if op == 'appbackup.config']


@pytest.mark.parametrize('config', [{'enabled': False}, {'retention': 1}, {'local_keep': 1}, {'destinations': None}, {'destinations': []},
                                    {'enabled': 0}, {'enabled': None}, {'retention': '1'}, {'retention': 1.9}, {'destinations': [dict(NAS, enabled=False)]},
                                    {'destinations': 'x'}, {'retention': 'x'}], ids=str)
def test_moins_de_sauvegardes_demande_une_preuve(moteur, ancienne, config):
    c, _sec = ancienne
    r = Script().put('/api/v1/appbackup/settings', json={'config': config, 'totp': MDP}, headers=entete('admin'))
    assert r.status_code == 403, r.text
    assert c.put('/api/v1/appbackup/settings', json={'config': config}).status_code == 401
    assert _ecrits(moteur) == []


def test_champ_absent_inchange(moteur, ancienne):
    """Avant : un corps sans `destinations` les effaçait toutes, avec leurs mots de passe."""
    c, sec = ancienne
    h = entete('admin')
    for corps in ({'config': {'time': '03:00'}}, {'config': {}}, {}):
        assert Script().put('/api/v1/appbackup/settings', json=corps, headers=h).status_code == 200
    assert [x['destinations'] for x in _ecrits(moteur)] == [[NAS]] * 3 and _ecrits(moteur)[0]['time'] == '03:00'
    assert Script().put('/api/v1/appbackup/settings', json={'config': {'retention': 30, 'local_keep': 5}}, headers=h).status_code == 200
    r = c.put('/api/v1/appbackup/settings', json={'config': {'enabled': False, 'retention': 2}, 'totp': code(sec)})
    assert r.status_code == 200 and _ecrits(moteur)[-1]['enabled'] is False and _ecrits(moteur)[-1]['destinations'] == [NAS]


def test_l_interface_demande_la_preuve_attendue():
    """Fenêtres qui appellent ces routes : le champ de preuve est envoyé ; « Revenir à la version » envoie le mot de passe."""
    pages = {n: (STATIQUE / 'pages' / f'{n}.js').read_text() for n in ('ha', 'system', 'administration', 'appbackup')}
    assert re.search(r"K\.post\('/api/socle/basculer', \{[^}]*\.\.\.preuve \}\).*\{ root: true \}", pages['ha'])
    assert "K.post('/api/ha/temoin', { jeton: c.tjeton, totp })" in pages['ha']
    assert "K.post('/api/tls', { cert: cert.value, key: key.value, totp })" in pages['system']
    assert "K.post('/api/tls/selfsigned', { totp })" in pages['system']
    assert "role: 'vsphere', days: +days.value, totp }" in pages['administration']
    assert "{ config: v, totp }" in pages['appbackup']
