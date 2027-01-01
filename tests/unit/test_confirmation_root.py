# SPDX-License-Identifier: AGPL-3.0-or-later
"""1.9.6 : la confirmation (nom de la machine + mot de passe ou code TOTP) de basculer, ouvrir la maintenance et
réinstaller est revérifiée par le moteur root (socle commun : socle.confirmer / socle.VERIFICATEUR ; kstore :
kstore/agent/confirmation.py). Le mot de passe seulement : ni code, ni attestation d'une session OIDC. Avant : seule l'API web (processus kstore) la vérifiait ; un appel direct du moteur
root (socket local) ouvrait la maintenance (root en console) sans aucun secret."""
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import socket
import time

import pytest
from outils_admin import MDP, FournisseurOIDC, Script, adm, code, compte, connecte, entete

from kstore import administration, cli, voie
from kstore.agent import confirmation, server
from kstore.api import agent as agent_api

RACINE = os.path.join(os.path.dirname(__file__), '..', '..')
SOCLE_PY = os.path.join(RACINE, 'packaging', 'socle-immuable', 'bin', 'socle.py')
HOTE = socket.gethostname()


@pytest.fixture(autouse=True)
def moteur_sur_la_base(base_vide, monkeypatch):
    monkeypatch.setattr(confirmation, 'VAR', str(base_vide))
    monkeypatch.setattr(confirmation, 'DB', str(base_vide / 'kstore.db'))
    monkeypatch.setattr(confirmation, 'SECRETS', str(base_vide / 'secrets'))
    confirmation._echecs.clear()


@pytest.fixture
def socle_mod(monkeypatch, tmp_path):
    spec = importlib.util.spec_from_file_location('socle_essai', SOCLE_PY)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    monkeypatch.setattr(m, 'RUN', str(tmp_path / 'run-socle'))      # verrou des mises à jour
    monkeypatch.setattr(m, 'journal', lambda *a, **k: None)
    appels = []
    monkeypatch.setattr(m, 'run', lambda argv, **k: appels.append(argv) or type('P', (), {'returncode': 0, 'stdout': '', 'stderr': ''})())
    monkeypatch.setattr(m, 'entrees', lambda: [{'version': '1.9.5', 'secours': False, 'fichier': 'kstore_1.9.5.conf'}])
    monkeypatch.setattr(m.subprocess, 'Popen', lambda *a, **k: appels.append(a[0]))
    monkeypatch.setattr(m, 'redemarrer_complet', lambda: appels.append(['reboot']) or 0)
    m.appels = appels
    return m


# ============================================================================== socle commun
def test_socle_refuse_les_gestes_de_root_sans_confirmation(socle_mod):
    m = socle_mod
    ac = m._acces()
    for f in (lambda: m.basculer('1.9.5'), lambda: ac.ouvrir('1h', False, [], 'x'), lambda: ac.root_mot_de_passe('un-mot-de-passe-long', 'x'),
              lambda: ac.reinitialiser('reglages', 'x'),
              lambda: m.basculer('1.9.5', {'machine': HOTE, 'utilisateur': 'a', 'secret': 'b'})):  # aucun vérificateur
        with pytest.raises(m.SocleErreur):
            f()
    assert m.appels == []                       # rien lancé : ni bootctl, ni reboot, ni chpasswd


def test_socle_verifie_nom_et_secret(socle_mod):
    m = socle_mod
    m.VERIFICATEUR = lambda qui, secret, ctx: secret == 'bon'
    with pytest.raises(m.SocleErreur, match='nom de la machine'):
        m.basculer('1.9.5', {'machine': 'autre-machine', 'utilisateur': 'a', 'secret': 'bon'})
    with pytest.raises(m.SocleErreur, match='refusée'):
        m.basculer('1.9.5', {'machine': HOTE, 'utilisateur': 'a', 'secret': 'faux'})
    assert m.appels == []
    m.basculer('1.9.5', {'machine': HOTE, 'utilisateur': 'a', 'secret': 'bon'})
    assert any('set-oneshot' in a for a in m.appels)


def test_socle_cinq_echecs_bloquent(socle_mod):
    m = socle_mod
    m.VERIFICATEUR = lambda qui, secret, ctx: secret == 'bon'
    for _ in range(5):
        with pytest.raises(m.SocleErreur):
            m.basculer('1.9.5', {'machine': HOTE, 'utilisateur': 'a', 'secret': 'faux'})
    with pytest.raises(m.SocleErreur, match='trop'):
        m.basculer('1.9.5', {'machine': HOTE, 'utilisateur': 'a', 'secret': 'bon'})


def test_socle_ligne_de_commande_root_et_secours(socle_mod):
    m = socle_mod
    assert m.confirmer(m.CONSOLE, 'basculer') == 'console'
    src = open(SOCLE_PY, encoding='utf-8').read()
    assert "reinstaller(a[0], CONSOLE)" in src


# ============================================================================== moteur root de kstore
def test_moteur_transmet_la_confirmation(monkeypatch, socle_mod):
    monkeypatch.setattr(voie, '_etat_service', lambda u: 'inactive')        # Popen est doublé partout par socle_mod
    monkeypatch.setattr(server, '_sk', lambda: socle_mod)
    for op, args in (('socle.basculer', {'version': '1.9.5', 'couche': 'socle'}), ('socle.acces_ouvrir', {'duree': '1h'}), ('socle.root_mot_de_passe', {'nouveau': 'un-mot-de-passe-long'}),
                     ('socle.reinstaller', {'disk': 'sdb'})):
        with pytest.raises(Exception) as e:
            server.OPS[op][1](dict(args, _actor='attaquant (admin)'))
        assert 'confirmation' in str(e.value) or 'support d' in str(e.value), (op, e.value)
    assert socle_mod.appels == []


def test_verificateur_declare_par_le_moteur(monkeypatch, socle_mod):
    monkeypatch.setattr(server, '_sk', lambda: socle_mod)
    socle_mod.VERIFICATEUR = None
    server._sk_confirmation()
    assert socle_mod.VERIFICATEUR is confirmation.verifier


def test_verificateur_compte_local_sans_totp():
    compte()
    assert confirmation.verifier('kstore-admin', MDP, {'source': 'local'}) is True
    assert confirmation.verifier('kstore-admin', 'faux', {'source': 'local'}) is False
    assert confirmation.verifier('inconnu', MDP, {'source': 'local'}) is False
    assert confirmation.verifier('kstore-admin', MDP, {'source': 'token'}) is False


def test_verificateur_administrateur_seulement():
    """Rôles des comptes locaux (socle commun) : opérateur, lecteur et compte jamais enrôlé refusés."""
    compte(nom='adm-op', role='operator')
    compte(nom='adm-lect', role='reader')
    compte(nom='adm-neuf', etat='pending')
    for u in ('adm-op', 'adm-lect', 'adm-neuf'):
        assert confirmation.verifier(u, MDP, {'source': 'local'}) is False


def test_verificateur_code_totp_jamais_suffisant():
    """Le service web lit la clé qui calcule le code : seul le mot de passe confirme une action du système."""
    c = code(compte(True))
    assert confirmation.verifier('kstore-admin', c, {'source': 'local'}) is False
    assert confirmation.verifier('kstore-admin', MDP, {'source': 'local'}) is True


def test_verificateur_ne_suit_pas_les_liens(tmp_path):
    compte()
    adm()
    vrai = tmp_path / 'ailleurs'
    vrai.write_text('secret')
    os.symlink(vrai, tmp_path / 'secrets' / 'ad-liaison')
    assert confirmation.lire_secret('ad-liaison') is None
    administration.fermer()
    os.rename(tmp_path / 'kstore.db', tmp_path / 'vraie.db')
    os.symlink(tmp_path / 'vraie.db', tmp_path / 'kstore.db')
    with pytest.raises(ValueError):
        confirmation.verifier('kstore-admin', MDP, {'source': 'local'})


def _attestation(cle: str, p: dict) -> str:
    raw = base64.urlsafe_b64encode(json.dumps(p).encode()).decode()
    return raw + '.' + hmac.new(hashlib.sha256(cle.encode()).digest(), f'confirmation|{raw}'.encode(), hashlib.sha256).hexdigest()


def test_attestation_oidc_refusee():
    """Jusqu'à la 1.9.12, une attestation signée avec la clé de session du service suffisait : un service compromis la fabriquait,
    même sans aucun OIDC réglé."""
    cle = adm().acces.lire_secret('session.key')
    p = {'u': 'alice', 'm': 'oidc', 'r': 'admin', 't': int(time.time()), 'n': 'n1'}
    for champ in ('session', 'secret'):
        assert not confirmation.verifier('alice', '', {'source': 'oidc', champ: _attestation(cle, p)})
    assert not confirmation.verifier('alice', _attestation(cle, p), {'source': 'oidc'})


def test_un_cookie_de_session_n_est_pas_une_attestation():
    """La même clé signe les sessions : un cookie volé ne confirme rien auprès du moteur root."""
    compte()
    v = next(iter(connecte().cookies.jar)).value
    for q in ('kstore-admin', 'alice'):
        assert not confirmation.verifier(q, '', {'source': 'oidc', 'session': v})


def test_api_transmet_nom_du_compte_local_pour_une_session_oidc(monkeypatch):
    f = FournisseurOIDC()
    c = f.connecter()
    compte()
    compte(nom='lecteur', role='reader')
    envoye = []
    monkeypatch.setattr(agent_api, 'http', lambda op, args=None, actor='api', timeout=120: envoye.append((op, args)) or {})
    corps = {'confirm': HOTE, 'version': '1.9.5', 'couche': 'appli'}
    for faux in ({}, {'totp': MDP}, {'compte_local': 'kstore-admin'}, {'compte_local': 'kstore-admin', 'secret_local': 'faux'},
                 {'compte_local': 'lecteur', 'secret_local': MDP}, {'compte_local': 'inconnu', 'secret_local': MDP}):
        assert c.post('/api/socle/basculer', json={**corps, **faux}).status_code in (400, 401), faux
    assert not envoye
    r = c.post('/api/socle/basculer', json={**corps, 'compte_local': 'kstore-admin', 'secret_local': MDP})
    assert r.status_code == 200, r.text
    assert envoye[-1][1]['confirmation'] == {'machine': HOTE, 'utilisateur': 'kstore-admin', 'secret': MDP, 'source': 'local'}


def test_api_refuse_le_code_et_le_jeton(monkeypatch):
    sec = compte(True)
    c = connecte(sec)
    monkeypatch.setattr(agent_api, 'http', lambda *a, **k: pytest.fail('moteur appelé'))
    corps = {'confirm': HOTE, 'version': '1.9.5', 'couche': 'appli'}
    r = c.post('/api/socle/basculer', json={**corps, 'totp': code(sec)})
    assert r.status_code == 401 and r.json()['key'] == 'auth.reauth_mdp'
    for route, corps in (('/api/socle/basculer', corps), ('/api/updates/kstore', {}), ('/api/usb/basculer', {'confirm': HOTE, 'slot': 'b'}),
                         ('/api/v1/appbackup/restore', {'confirm': HOTE, 'file': 'x.kbak'}), ('/api/config/import', {})):
        r = Script().post(route, json={**corps, 'totp': MDP}, headers=entete('admin'))
        assert r.status_code == 403, (route, r.text)


# ============================================================================== API : la confirmation va au moteur
def test_api_transmet_nom_compte_et_secret(monkeypatch):
    compte()
    c = connecte()
    envoye = []
    monkeypatch.setattr(agent_api, 'http', lambda op, args=None, actor='api', timeout=120: envoye.append((op, args)) or {})
    corps = {'confirm': HOTE, 'version': '1.9.5', 'couche': 'appli'}
    assert c.post('/api/socle/basculer', json={**corps, 'totp': 'faux'}).status_code == 401 and not envoye
    r = c.post('/api/socle/basculer', json={**corps, 'totp': MDP})
    assert r.status_code == 200, r.text
    op, args = envoye[-1]
    assert op == 'socle.basculer'
    assert args['confirmation'] == {'machine': HOTE, 'utilisateur': 'kstore-admin', 'secret': MDP, 'source': 'local'}


# ============================================================================== opérations du moteur qui donnent root
OPS_ROOT = {'selfupdate.start': {'path': '/var/lib/kstore/updates/x', 'sha256': '0' * 64},
            'usb.basculer': {'slot': 'b'}, 'appbackup.restore': {'file': 'x.kbak', 'passphrase': 'p'}}


@pytest.fixture
def lances(monkeypatch):
    faits = []
    from kstore.agent import system
    monkeypatch.setattr(system, 'selfupdate_start', lambda *a: faits.append('selfupdate.start'))
    monkeypatch.setattr(server.usbsys, 'basculer', lambda *a: faits.append('usb.basculer'))
    monkeypatch.setattr(server.appbackup, 'restaurer', lambda a: faits.append('appbackup.restore'))
    monkeypatch.setattr(server.hacle, 'operation_refusee', lambda *a, **k: None, raising=False)
    return faits


@pytest.mark.parametrize('op', OPS_ROOT)
def test_operation_root_refusee_sans_mot_de_passe(op, lances):
    """Service web compromis : il parle au moteur sans passer par l'API."""
    compte()
    bon = {'machine': HOTE, 'utilisateur': 'kstore-admin', 'secret': MDP, 'source': 'local'}
    faire = server.OPS[op][1]
    for conf in ({}, {'confirmation': None}, {'confirmation': {**bon, 'secret': 'faux'}}, {'confirmation': {**bon, 'machine': 'autre'}},
                 {'confirmation': {**bon, 'source': 'oidc'}}, {'confirmation': {**bon, 'source': 'token'}}):
        with pytest.raises(server.PlanError, match='confirm'):
            faire({**OPS_ROOT[op], '_actor': 'service', '_uid': 990, **conf})
    assert lances == []
    faire({**OPS_ROOT[op], '_actor': 'admin', '_uid': 990, 'confirmation': bon})
    faire({**OPS_ROOT[op], '_actor': 'console', '_uid': 0})                 # root (kstore-ctl)
    assert lances == [op, op]


def test_echecs_freines_par_compte(lances):
    compte()
    c = {'machine': HOTE, 'utilisateur': 'kstore-admin', 'secret': 'faux', 'source': 'local'}
    faire = server.OPS['usb.basculer'][1]
    for _ in range(5):
        with pytest.raises(server.PlanError, match='refusée'):
            faire({'slot': 'b', '_uid': 990, 'confirmation': c})
    with pytest.raises(server.PlanError, match='trop'):
        faire({'slot': 'b', '_uid': 990, 'confirmation': {**c, 'secret': MDP}})


def test_restauration_de_l_assistant_sans_confirmation(lances):
    """Aucun administrateur encore : personne ne pourrait confirmer."""
    adm()
    server.OPS['appbackup.restore'][1]({'file': 'x.kbak', '_uid': 990})
    assert lances == ['appbackup.restore']


def test_uid_du_demandeur_non_falsifiable():
    src = open(os.path.join(RACINE, 'kstore', 'agent', 'server.py'), encoding='utf-8').read()
    lu, pose = src.index("args['_actor'] = "), src.index("args['_uid'] = uid")
    assert lu < pose and 'SO_PEERCRED' in src


def test_paquet_echange_ou_lien_refuse(tmp_path, monkeypatch):
    """Ce que root installe est la copie qu'il a contrôlée ; jamais un lien posé par le service."""
    from kstore.agent import system
    monkeypatch.setattr(system, 'PAQUET_RECU', str(tmp_path / 'recu'))
    vrai = tmp_path / 'kstore_9.9.9_all.deb'
    vrai.write_bytes(b'paquet')
    h = hashlib.sha256(b'paquet').hexdigest()
    copie = system._paquet_a_root(str(vrai), h)
    vrai.write_bytes(b'autre')
    assert open(copie, 'rb').read() == b'paquet' and os.stat(os.path.dirname(copie)).st_mode & 0o777 == 0o700
    with pytest.raises(server.PlanError, match='empreinte'):
        system._paquet_a_root(str(vrai), h)
    lien = tmp_path / 'lien.deb'
    lien.symlink_to(vrai)
    with pytest.raises(server.PlanError, match='illisible'):
        system._paquet_a_root(str(lien), h)


def test_mot_de_passe_garde_d_un_compte_console_a_tout_sudo(monkeypatch):
    """Image construite avec une clé SSH, kstore-ops a tout sudo : son mot de passe ne se change pas par une opération non confirmée."""
    from kstore.agent import system
    monkeypatch.setattr(system, '_sudo_complet', lambda: True)
    monkeypatch.setattr(system, 'run', lambda argv, **k: pytest.fail(f'lancé : {argv}') if 'chpasswd' in argv else
                        type('P', (), {'returncode': 0, 'stdout': '', 'stderr': ''})())
    monkeypatch.setattr(cli, 'ecrire_issue', lambda *a, **k: None, raising=False)
    monkeypatch.setattr(cli, '_issue', lambda *a: None)
    assert 'inchangé' in str(system.console_account('mot-de-passe-exemple'))
