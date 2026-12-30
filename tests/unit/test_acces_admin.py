"""Accès admin (1.7.4) : propriétés OVF communes des appliances, double authentification facultative, QR code
toujours fourni, bannière de console FR/EN avec la procédure de secours."""
import json
import types

import pytest
from ksocle.admin.acces import hacher, qr_svg, verifier_mdp
from ksocle.admin.messages import Refus
from outils_admin import MDP, adm, client, code, connecte, utilisateur

from kstore import cli, configfile as cf, firstconfig
from kstore.api import auth, db


pytestmark = pytest.mark.usefixtures('base_vide')


def env_ovf(**p):
    props = ''.join(f'<Property oe:key="kstore.{k}" oe:value="{v}"/>' for k, v in p.items())
    return f'<?xml version="1.0"?><Environment xmlns:oe="http://schemas.dmtf.org/ovf/environment/1"><PropertySection>{props}</PropertySection></Environment>'


# ---------------------------------------------------------------------------------------------- propriétés OVF
def test_proprietes_ovf_decodees():
    o = firstconfig.ovf_props(env_ovf(admin_password='a&amp;b&lt;c&quot;d', hostname='k1', ip=''))
    assert o['kstore.admin_password'] == 'a&b<c"d'
    assert firstconfig.ovf_simples(o) == {'hostname': 'k1', 'admin_password': 'a&b<c"d'}


def test_document_ip_fixe_valide():
    d = firstconfig.doc_ovf({'hostname': 'kstore-01a', 'ip': '198.51.100.20/24', 'gateway': '198.51.100.254',
                             'dns': '198.51.100.1, 198.51.100.2', 'domain': 'exemple.lan', 'ntp': 'ntp1.exemple.lan'})
    cfg = cf.load(json.dumps(d))
    assert cfg.system.hostname == 'kstore-01a' and cfg.system.ntp == ['ntp1.exemple.lan']
    m = cfg.network.management
    assert (m.mode, m.address, m.gateway, m.dns, m.search) == ('static', '198.51.100.20/24', '198.51.100.254',
                                                               ['198.51.100.1', '198.51.100.2'], ['exemple.lan'])
    assert cfg.admin is None                      # sans mot de passe : code d'enrôlement en console


def test_document_dhcp_et_admin_avec_totp():
    d = firstconfig.doc_ovf({'dns': '198.51.100.1', 'admin_user': 'adm-stockage', 'admin_password': MDP,
                             'admin_totp': 'True'})
    cfg = cf.load(json.dumps(d))
    assert cfg.network.management.mode == 'dhcp'
    assert cfg.admin.username == 'adm-stockage' and verifier_mdp(MDP, cfg.admin.password_hash)


def test_document_sans_totp_sans_section_admin():
    assert firstconfig.doc_ovf({'admin_password': MDP, 'admin_totp': 'False'}) is None


# ---------------------------------------------------------------------------------------------- compte sans TOTP
def comptes() -> dict:
    """{identifiant: état de la double authentification} lus dans la base."""
    return {r['utilisateur']: r['totp_etat'] for r in adm().stock.lire('SELECT utilisateur, totp_etat FROM socle_comptes')}


def test_compte_sans_totp_connexion_par_mot_de_passe():
    r = firstconfig.admin_ovf({'admin_password': MDP}, console=False)
    assert r['ok'], r
    assert comptes() == {'kstore-admin': 'off'}
    c = client()
    assert c.post('/api/login/local', json={'username': 'kstore-admin', 'password': 'faux', 'totp': ''}).status_code == 401
    assert c.post('/api/login/local', json={'username': 'kstore-admin', 'password': MDP, 'totp': ''}).status_code == 200
    me = c.get('/api/me').json()
    assert me['totp'] is False and me['source'] == 'local'


def test_reauthentification_par_mot_de_passe_sans_totp():
    firstconfig.admin_ovf({'admin_password': MDP}, console=False)
    u = utilisateur(connecte())
    auth.require_reauth(u, MDP)
    with pytest.raises(Refus) as e:
        auth.require_reauth(u, '123456')
    assert e.value.code == 401 and e.value.cle == 'auth.reauth'


def test_compte_sans_secret_ni_reglage_jamais_ouvert_au_mot_de_passe_seul(tmp_path):
    """Non-régression : un compte d'avant sans secret TOTP et sans « totp-off » explicite n'ouvre aucune session avec son seul
    mot de passe ; l'interface fait enregistrer la double authentification d'abord."""
    db.x('CREATE TABLE local_admin(username TEXT PRIMARY KEY, pw_hash TEXT, created INTEGER, last_login INTEGER)')
    db.x('INSERT INTO local_admin(username, pw_hash, created) VALUES(?,?,1)', ('kstore-admin', hacher(MDP)))
    assert comptes() == {'kstore-admin': 'pending'}
    c = client()
    assert c.post('/api/login/local', json={'username': 'kstore-admin', 'password': MDP, 'totp': ''}).status_code == 401
    r = c.post('/api/v1/auth/login', json={'username': 'kstore-admin', 'password': MDP})
    assert r.json().get('etape') == 'totp_enrolement' and c.get('/api/me').status_code == 401


def test_admin_ovf_refus_mot_de_passe_court_et_identifiant():
    assert not firstconfig.admin_ovf({'admin_password': 'court'}, console=False)['ok']
    assert not firstconfig.admin_ovf({'admin_password': MDP, 'admin_user': 'Admin'}, console=False)['ok']
    assert comptes() == {}
    assert firstconfig.admin_ovf({}, console=False) is None


def test_admin_ovf_compte_console(monkeypatch):
    appels = []

    class P:
        returncode = 0
    monkeypatch.setattr(firstconfig.subprocess, 'run', lambda a, **k: appels.append((a, k.get('input'))) or P())
    r = firstconfig.admin_ovf({'admin_password': MDP, 'admin_totp': 'true'})
    assert r['ok'] and 'kstore-ops' in r['detail']
    assert (['chpasswd'], f'kstore-ops:{MDP}\n') in appels
    assert comptes() == {}                                 # avec TOTP : compte créé par le document, à la section « admin »


def prepare(tmp_path, monkeypatch, **ovf):
    monkeypatch.setattr(firstconfig, '_rpc', lambda cle: env_ovf(**ovf) if cle == 'guestinfo.ovfEnv' else None)
    monkeypatch.setattr(firstconfig, 'INSTALL', str(tmp_path / 'absent.yaml'))
    monkeypatch.setattr(firstconfig, 'REPORT', str(tmp_path / 'rapport.json'))
    monkeypatch.setattr(firstconfig, 'VAR', str(tmp_path))
    monkeypatch.setattr(firstconfig, 'fichier_setup', lambda: (None, None))
    monkeypatch.setattr(firstconfig, 'REPONSES', str(tmp_path / 'installation.json'))
    monkeypatch.setattr(firstconfig.subprocess, 'run', lambda *a, **k: types.SimpleNamespace(returncode=1))


OVF = {'hostname': 'kstore-01a', 'ip': '198.51.100.20/24', 'gateway': '198.51.100.254', 'admin_password': MDP}


class Moteur:
    def __init__(self, casse: str | None = None, erreur=RuntimeError):
        self.appels, self.casse, self.erreur = [], casse, erreur

    def __call__(self, op, args=None, timeout=120):
        self.appels.append(op)
        if op == self.casse:
            raise self.erreur('panne')
        return {'interfaces': [{'name': 'ens192', 'kind': 'ethernet'}], 'routes': []} if op == 'net.observe' else {}


def test_premier_demarrage_proprietes_ovf(tmp_path, monkeypatch):
    prepare(tmp_path, monkeypatch, admin_totp='False', **OVF)
    m = Moteur()
    r = firstconfig.run(m)
    assert r['source'] == firstconfig.SOURCE_OVF_SIMPLE
    assert {'host.set', 'net.direct'} <= set(m.appels)
    adm_ = [s for s in r['sections'] if s['section'] == 'admin']
    assert len(adm_) == 1 and adm_[0]['ok'] and 'sans double authentification' in adm_[0]['detail']
    assert comptes() == {'kstore-admin': 'off'}


@pytest.mark.parametrize('casse', ['host.set', 'net.observe', 'net.direct'])
@pytest.mark.parametrize('totp', ['True', 'False'])
def test_premier_demarrage_reseau_en_echec_garde_le_compte_et_la_double_authentification(tmp_path, monkeypatch, casse, totp):
    prepare(tmp_path, monkeypatch, admin_totp=totp, **OVF)
    r = firstconfig.run(Moteur(casse))
    assert not r['ok'] and comptes() == {'kstore-admin': 'pending' if totp == 'True' else 'off'}


class Coupure(BaseException):
    """Coupure de courant : rien ne la rattrape."""


@pytest.mark.parametrize('casse', ['host.set', 'net.observe', 'net.direct'])
def test_premier_demarrage_coupe_rejoue_en_entier(tmp_path, monkeypatch, casse):
    prepare(tmp_path, monkeypatch, admin_totp='True', **OVF)
    with pytest.raises(Coupure):
        firstconfig.run(Moteur(casse, Coupure))
    assert not (tmp_path / 'rapport.json').exists()
    m = Moteur()
    assert firstconfig.run(m)['ok'] and {'host.set', 'net.direct'} <= set(m.appels)
    assert comptes() == {'kstore-admin': 'pending'}
    assert firstconfig.run(m) is None                      # une seule fois


def test_source_illisible_reessayee_au_demarrage_suivant(tmp_path, monkeypatch):
    prepare(tmp_path, monkeypatch, admin_totp='True', **OVF)
    with monkeypatch.context() as p:
        p.setattr(firstconfig, 'find', lambda deposees=False: (_ for _ in ()).throw(OSError('support illisible')))
        assert 'support illisible' in firstconfig.run(Moteur())['error']
    assert firstconfig.run(Moteur())['ok'] and comptes() == {'kstore-admin': 'pending'}


# ---------------------------------------------------------------------------------------------- assistant
def test_assistant_sans_double_authentification():
    c = client()
    sess = c.post('/api/v1/setup/start', json={'code': adm().acces.code_enrolement()}).json()['session']
    r = c.post('/api/v1/setup/account', json={'session': sess, 'username': 'kstore-admin', 'password': MDP,
                                              'confirmation': MDP, 'totp': False})
    assert r.status_code == 200, r.text
    assert comptes() == {'kstore-admin': 'off'}


def test_assistant_avec_totp_par_defaut():
    c = client()
    sess = c.post('/api/v1/setup/start', json={'code': adm().acces.code_enrolement()}).json()['session']
    r = c.post('/api/v1/setup/account', json={'session': sess, 'username': 'kstore-admin', 'password': MDP,
                                              'confirmation': MDP})
    j = r.json()
    assert r.status_code == 200 and j['qr_svg'].startswith('<svg') and j['totp_secret'] in j['otpauth'], j
    # sans le code : pas de session, et le mot de passe seul n'en ouvre pas (assistant abandonné)
    assert comptes() == {'kstore-admin': 'pending'} and c.get('/api/me').status_code == 401
    assert c.post('/api/login/local', json={'username': 'kstore-admin', 'password': MDP}).status_code == 401
    r = c.post('/api/v1/setup/totp', json={'session': sess, 'code': code(j['totp_secret'])})
    assert r.status_code == 200, r.text
    assert comptes() == {'kstore-admin': 'on'}


def test_qr_svg_toujours_fourni():
    t = qr_svg(adm().acces.otpauth('JBSWY3DPEHPK3PXP', 'kstore-admin'))
    assert t.startswith('<svg') and '<path' in t and '<script' not in t


# ---------------------------------------------------------------------------------------------- console
def test_banniere_console_fr_en():
    t = cli.issue_texte(['198.51.100.20', 'fe80::1'], None, None, ['kstore-admin'])
    assert 'https://198.51.100.20/' in t and 'fe80' not in t
    assert 'Compte administrateur / Administrator account : kstore-admin' in t
    assert 'sudo kstore-ctl reset-admin' in t and 'kstore-ops' in t
    t = cli.issue_texte([], 'AAAA-BBBB-CCCC-DDDD')
    assert 'Code d\'enrôlement / Enrolment code : AAAA-BBBB-CCCC-DDDD' in t and 'no IPv4 address' in t
