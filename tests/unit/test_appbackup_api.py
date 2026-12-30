"""API de la sauvegarde de l'application (/api/v1/appbackup, /api/v1/setup/appbackup, 1.7.8) : droits, secrets
jamais journalisés, confirmation et ré-authentification de la restauration, assistant limité au premier démarrage,
fichier envoyé contrôlé, audit écrit dans la base restaurée au redémarrage."""
import json
import os
import socket

import pytest
from outils_admin import MDP, Script, adm, audit, client, code, compte, connecte, entete

from kstore import appbackup as kb
from kstore.api import agent, appbackup

PHRASE = 'phrase-de-passe-exemple'
pytestmark = pytest.mark.usefixtures('base_vide')


@pytest.fixture
def moteur(monkeypatch):
    appels = []

    def call(op, args=None, actor='api', timeout=120, **_k):
        appels.append((op, dict(args or {}), actor))
        if op == 'appbackup.status':
            return {'config': {'enabled': False, 'destinations': []}, 'passphrase_set': False}
        if op == 'appbackup.restore':
            return {'started': True, 'before': 'kstore-x-20261226-020000-v1.7.7.kbak', 'source': 'x', 'version': '1.7.7'}
        if op == 'appbackup.test':
            return {'ok': True, 'ms': 12, 'files': 0, 'latest': []}
        return {'ok': True}
    monkeypatch.setattr(agent, 'call', call)
    return appels


def admin():
    """Navigateur d'un administrateur avec double authentification ; rend (client, secret TOTP)."""
    sec = compte(True, 'adm-exemple')
    return connecte(sec, 'adm-exemple'), sec


def assistant():
    """Navigateur au premier écran d'une machine neuve, code de la console saisi ; rend (client, session de l'assistant)."""
    c = client()
    return c, c.post('/api/v1/setup/start', json={'code': adm().acces.code_enrolement()}).json()['session']


def test_routes_reservees_a_l_admin(moteur):
    c = client()
    assert c.get('/api/v1/appbackup').status_code == 401
    assert c.post('/api/v1/appbackup/run').status_code == 401
    c, _sec = admin()
    assert c.get('/api/v1/appbackup').status_code == 200


def test_reglages_sans_secret_au_journal(moteur):
    c, sec = admin()
    preuve = code(sec)
    r = c.put('/api/v1/appbackup/settings', json={'config': {'enabled': True}, 'passphrase': PHRASE, 'totp': preuve,
                                                              'passwords': {'nas-01': 'mdp-du-nas-exemple'}})
    assert r.status_code == 200
    op, args, _a = [x for x in moteur if x[0] == 'appbackup.config'][0]
    assert args['passphrase'] == PHRASE and args['passwords'] == {'nas-01': 'mdp-du-nas-exemple'}
    detail = audit('appbackup.settings')[0]['detail']
    assert preuve not in detail and PHRASE not in detail and 'mdp-du-nas-exemple' not in detail and '***' in detail


NAS = {'id': 'nas-01', 'type': 'smb', 'host': '192.0.2.5', 'share': 'sauvegardes', 'enabled': True}


@pytest.mark.parametrize('corps', [{'passphrase': PHRASE}, {'passwords': {'nas-01': 'x'}}, {'config': {'destinations': [NAS]}},
                                   {'config': {'destinations': []}}], ids=['phrase', 'mot de passe', 'destination', 'destination retirée'])
def test_un_jeton_n_emporte_pas_la_sauvegarde(moteur, monkeypatch, corps):
    """Un jeton administrateur posait sa phrase ou sa destination, lançait la sauvegarde et la lisait : comptes, clés, secrets."""
    c, sec = admin()
    en_place = [{**NAS, 'host': '192.0.2.9'}]
    vrai = agent.call
    monkeypatch.setattr(agent, 'call', lambda op, *a, **k: {'config': {'destinations': en_place}} if op == 'appbackup.status' else vrai(op, *a, **k))
    r = Script().put('/api/v1/appbackup/settings', json={**corps, 'totp': MDP}, headers=entete('admin'))
    assert r.status_code == 403 and r.json()['key'] == 'auth.jeton_refuse'
    assert c.put('/api/v1/appbackup/settings', json=corps).status_code == 401
    assert not [x for x in moteur if x[0] == 'appbackup.config']
    assert c.put('/api/v1/appbackup/settings', json={**corps, 'totp': code(sec)}).status_code == 200


def test_un_jeton_planifie_lance_et_telecharge(moteur, monkeypatch):
    """Ce qui ne change ni la phrase ni la destination reste ouvert aux scripts."""
    admin()
    vrai = agent.call
    monkeypatch.setattr(agent, 'call', lambda op, *a, **k: {'config': {'destinations': [NAS]}} if op == 'appbackup.status' else vrai(op, *a, **k))
    h = entete('admin')
    assert Script().put('/api/v1/appbackup/settings', json={'config': {'enabled': True, 'time': '03:00', 'destinations': [NAS]}}, headers=h).status_code == 200
    assert Script().post('/api/v1/appbackup/run', headers=h).status_code == 200
    assert Script().get('/api/v1/appbackup/files/local/absent.kbak', headers=h).status_code == 404


def test_restauration_confirmee_par_le_nom_et_le_mot_de_passe(moteur):
    c, sec = admin()
    b = {'file': 'incoming/upload-0123456789abcdef.kbak', 'passphrase': PHRASE}
    assert c.post('/api/v1/appbackup/restore', json=b).status_code == 400            # nom absent
    r = c.post('/api/v1/appbackup/restore', json=dict(b, confirm=socket.gethostname(), totp='000000'))
    assert r.status_code == 401 and r.json()['key'] == 'auth.reauth_mdp'
    r = c.post('/api/v1/appbackup/restore', json=dict(b, confirm=socket.gethostname(), totp=code(sec)))     # un code ne suffit pas
    assert r.status_code == 401 and r.json()['key'] == 'auth.reauth_mdp'
    assert not [x for x in moteur if x[0] == 'appbackup.restore']
    r = c.post('/api/v1/appbackup/restore', json=dict(b, confirm=socket.gethostname(), totp=MDP))
    assert r.status_code == 200 and r.json()['started']
    assert audit('appbackup.restore.start')


def test_assistant_exige_la_session_et_aucun_compte(moteur):
    c = client()
    assert c.post('/api/v1/setup/appbackup/inspect', json={'session': 'x', 'file': 'f'}).status_code == 400
    c, s = assistant()
    r = c.post('/api/v1/setup/appbackup/test', json={'session': s, 'destination': {'type': 'smb', 'host': 'nas'}})
    assert r.status_code == 200
    compte(nom='adm-exemple')
    r = c.post('/api/v1/setup/appbackup/restore', json={'session': s, 'file': 'f', 'passphrase': PHRASE})
    assert r.status_code == 409


def test_envoi_controle(moteur, tmp_path):
    c, s = assistant()
    r = c.post('/api/v1/setup/appbackup/upload', data={'session': s}, files={'file': ('x.kbak', b'pas un kbak')})
    assert r.status_code == 400
    (tmp_path / 'r' / 'etc').mkdir(parents=True)
    (tmp_path / 'r' / 'etc' / 'hostname').write_text('h\n')
    data = kb.creer(PHRASE, str(tmp_path / 'r'), {'version': '1.7.7', 'host': 'kstore-exemple'})[0]
    r = c.post('/api/v1/setup/appbackup/upload', data={'session': s}, files={'file': ('k.kbak', data)})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j['file'].startswith('incoming/upload-') and j['header']['host'] == 'kstore-exemple'
    assert os.path.isfile(os.path.join(appbackup.racine(), j['file']))


def test_audit_ecrit_apres_restauration(moteur):
    os.makedirs(appbackup.racine(), exist_ok=True)
    with open(os.path.join(appbackup.racine(), 'restauration.json'), 'w') as f:
        json.dump({'ts': 1, 'ok': True, 'errors': [], 'audit_pending': True, 'written': 42,
                   'opts': {'actor': 'adm-exemple (admin)', 'source': 'upload-0123456789abcdef.kbak'},
                   'header': {'app': 'kstore', 'version': '1.7.7', 'host': 'kstore-exemple', 'created': 'x'}}, f)
    appbackup.audit_apres_restauration()
    appbackup.audit_apres_restauration()                       # une seule entrée
    rows = audit('appbackup.restore')
    assert len(rows) == 1 and rows[0]['actor'] == 'adm-exemple (admin)' and rows[0]['result'] == 'ok'
    rep = client().get('/api/v1/setup/appbackup/report').json()
    assert rep == {'found': True, 'ok': True, 'ts': 1, 'errors': 0, 'host': 'kstore-exemple', 'version': '1.7.7'}
