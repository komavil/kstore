# SPDX-License-Identifier: AGPL-3.0-or-later
"""Un secret enregistré n'est jamais envoyé à une autre machine que la sienne : essayer, lister, rapatrier ou enregistrer une
destination de sauvegarde changée demande de ressaisir son mot de passe ; une source de mise à jour changée oublie le jeton."""
import pytest
from outils_admin import MDP, Script, adm, client, compte, connecte, entete

from kstore.agent import appbackup as ab
from kstore.agent.plan import PlanError
from kstore.api import agent, db

SMB = {'id': 'nas-01', 'type': 'smb', 'host': '192.0.2.20', 'share': 'sauvegardes', 'path': 'kstore', 'user': 'svc-exemple',
       'domain': 'EXEMPLE'}


@pytest.fixture
def nas(tmp_path, monkeypatch):
    """Destination SMB enregistrée avec son mot de passe ; rend la liste des (serveur, mot de passe) contactés."""
    d, contacts = tmp_path / 'appbackup', []
    for k, v in {'CONF_DIR': d, 'CONF': d / 'config.json', 'CLE': d / 'cle', 'SECRETS': d / 'secrets.enc',
                 'TIMER': tmp_path / 'timer', 'ETAT': tmp_path / 'etat.json', 'LOCAL': tmp_path / 'local',
                 'COPIES': tmp_path / 'local/local', 'RECUS': tmp_path / 'local/incoming',
                 'AVANT': tmp_path / 'local/avant-restauration'}.items():
        monkeypatch.setattr(ab, k, str(v))
    for f in ('ecrire_timer', 'sftp_cle'):
        monkeypatch.setattr(ab, f, lambda *a: None)
    monkeypatch.setattr(ab, 'status', lambda: ab.config())
    for f, r in (('ecrire', None), ('lister', []), ('lire', None), ('supprimer', None)):
        monkeypatch.setattr(ab._Dest, f, lambda self, *a, _r=r: (contacts.append((self.d['host'], self.pw)), _r)[1])
    ab.config_set({'config': {'destinations': [SMB]}, 'passwords': {'nas-01': 'mdp-exemple'}})
    return contacts


AILLEURS = [{'host': '192.0.2.66'}, {'user': 'autre'}, {'domain': 'AUTRE'}, {'id': 'jamais-vu', 'host': '192.0.2.66'}]


@pytest.mark.parametrize('change', AILLEURS, ids=str)
def test_destination_changee_mot_de_passe_a_ressaisir(nas, change):
    d = {**SMB, **change}
    for f, a in ((ab.dest_test, {}), (ab.dest_list, {})):
        if d['id'] == SMB['id']:
            with pytest.raises(PlanError, match='saisir le mot de passe'):
                f({'destination': d, **a})
            with pytest.raises(PlanError, match='saisir le mot de passe'):
                f({'destination': d, 'password': '', **a})
        else:
            ab.dest_list({'destination': d})                   # identifiant sans mot de passe enregistré : rien à envoyer
    if d['id'] == SMB['id']:
        for mdp in ({}, {'nas-01': None}):
            with pytest.raises(PlanError, match='saisir le mot de passe'):
                ab.config_set({'config': {'destinations': [d]}, 'passwords': mdp})
        assert ab.config()['destinations'][0]['host'] == SMB['host'] and nas == []
    assert 'mdp-exemple' not in [m for _h, m in nas]
    ab.config_set({'config': {'destinations': [d]}, 'passwords': {d['id']: 'neuf-exemple'}})
    ab.dest_list({'id': d['id']})
    assert nas[-1] == (d['host'], 'neuf-exemple')


def test_mot_de_passe_garde_par_un_detour(nas):
    """Destination passée en NFS puis revenue en SMB vers une autre machine : le mot de passe d'avant ne ressert pas."""
    ab.config_set({'config': {'destinations': [{'id': 'nas-01', 'type': 'nfs', 'host': '192.0.2.66', 'export': '/x'}]}})
    with pytest.raises(PlanError, match='saisir le mot de passe'):
        ab.config_set({'config': {'destinations': [{**SMB, 'host': '192.0.2.66'}]}})


def test_meme_destination_mot_de_passe_garde(nas):
    ab.dest_list({'destination': {**SMB, 'path': 'autre-dossier'}})
    ab.config_set({'config': {'destinations': [{**SMB, 'share': 'autre-partage'}]}})
    ab.dest_list({'id': 'nas-01'})
    assert nas == [(SMB['host'], 'mdp-exemple')] * 2


@pytest.mark.usefixtures('base_vide')
def test_jeton_des_mises_a_jour(monkeypatch):
    monkeypatch.setattr(agent, 'call', lambda *a, **k: {})
    compte()
    c = connecte()
    gitlab = {'totp': MDP, 'source': 'gitlab', 'gitlab_url': 'https://gitlab.exemple.lab', 'project': 'groupe/kstore'}
    assert c.put('/api/updates/source', json={**gitlab, 'token': 'jeton-exemple'}).status_code == 200
    assert c.put('/api/updates/source', json={**gitlab, 'interval_h': 12}).status_code == 200
    assert db.read_secret('update-token') == 'jeton-exemple'
    assert c.put('/api/updates/source', json={**gitlab, 'gitlab_url': 'https://intrus.exemple'}).status_code == 200
    assert db.read_secret('update-token') is None


@pytest.mark.usefixtures('base_vide')
def test_jeton_des_mises_a_jour_fichier_restaure():
    from kstore.api import backup
    client()
    adm()
    db.set_setting('updates', {'source': 'gitlab', 'gitlab_url': 'https://gitlab.exemple.lab', 'project': 'x'})
    db.write_secret('update-token', 'jeton-exemple')
    backup.restore({'desired': None, 'payload': {'comptes': [], 'acces': {}, 'api_secrets': {}, 'agent_secrets': {}},
                    'settings': {'updates': {'source': 'gitlab', 'gitlab_url': 'https://intrus.exemple', 'project': 'x'}}})
    assert db.read_secret('update-token') is None


@pytest.mark.usefixtures('base_vide')
def test_source_des_mises_a_jour_reservee_a_une_personne(monkeypatch):
    """Un jeton administrateur choisissait le paquet que root installe (installation Debian classique)."""
    monkeypatch.setattr(agent, 'call', lambda op, *a, **k: pytest.fail(f'moteur appelé : {op}'))
    compte()
    c = connecte()
    http = {'source': 'http', 'http_url': 'http://intrus.exemple'}
    for route, corps, methode in (('/api/updates/source', http, 'put'), ('/api/updates/kstore', {}, 'post')):
        r = getattr(Script(), methode)(route, json={**corps, 'totp': MDP}, headers=entete('admin'))
        assert r.status_code == 403 and r.json()['key'] == 'auth.jeton_refuse'
        assert getattr(c, methode)(route, json=corps).status_code == 401
    assert db.get_setting('updates') is None


@pytest.mark.usefixtures('base_vide')
def test_source_http_jamais_nouvelle(monkeypatch):
    monkeypatch.setattr(agent, 'call', lambda *a, **k: {})
    compte()
    c = connecte()

    def poser(**k):
        return c.put('/api/updates/source', json={'totp': MDP, **k})
    assert poser(source='http', http_url='http://depot.exemple.lan').status_code == 400
    assert poser(source='gitlab', gitlab_url='http://gitlab.exemple.lan', project='x').status_code == 400
    r = poser(source='http', http_url='https://depot.exemple.lan')
    assert r.status_code == 200 and 'avertissement' not in r.json()
    # déjà enregistrée par une version d'avant : gardée, avec un avertissement
    db.set_setting('updates', {'source': 'http', 'http_url': 'http://depot.exemple.lan'})
    r = poser(interval_h=12)
    assert r.status_code == 200 and 'https' in r.json()['avertissement'] and db.get_setting('updates')['interval_h'] == 12
    assert poser(http_url='http://autre.exemple.lan').status_code == 400
