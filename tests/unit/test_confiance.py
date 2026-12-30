# SPDX-License-Identifier: AGPL-3.0-or-later
"""Actions du système confirmées auprès du moteur root sur l'appliance (ksocle.confiance, kstore/agent/confirmation.py) : un service web
compromis ne se fait pas approuver un compte ; l'administrateur légitime, lui, confirme toujours. Vrai socle, vraie API, vrai
moteur (banc de test_acces_scelles)."""
import json
import socket
import sqlite3
import threading
import time
import types

import pytest
from ksocle import confiance, sceau
from ksocle.admin.acces import hacher
from outils_admin import code
from test_acces_scelles import (AD_INTRUS, H_INTRUS, INTRUS, MDP, OIDC, _restaurer, ancienne, creer_admin, enrolee,  # noqa: F401
                                entrer, m)

from kstore import administration, cli, scelles
from kstore.agent import confirmation, server
from kstore.api import agent

HOTE = socket.gethostname()


def confirme(qui, secret, source='local') -> bool:
    confiance._echecs.clear()
    return confirmation.verifier(qui, secret, {'source': source})


def attente(m) -> list[str]:
    return (confiance.lire(m.socle) or {}).get('en_attente')


def sceller_directement(acces: dict, preuves=None):
    """Ce que peut faire un service compromis : sa propre copie, envoyée au moteur sur le socket."""
    args = {'copie': sceau.document(acces).decode('utf-8', 'surrogatepass')} | ({'preuves': preuves} if preuves else {})
    return server._acces(json.loads(json.dumps({'action': 'acces_sceller', 'args': args})))


# ----------------------------------------------------------------------------------------------------------- attaques
@pytest.mark.parametrize('cas', ['compte ajoute', 'mot de passe remplace', 'preuve inventee'])
def test_service_compromis_scelle_son_compte_puis_demande_root(enrolee, cas):  # noqa: F811
    m = enrolee
    m.demarrer()
    acces = json.loads(json.dumps(scelles.garde.magasin.lire()))
    qui = 'admin-exemple' if cas == 'mot de passe remplace' else 'intrus'
    acces['comptes'][qui] = {**acces['comptes']['admin-exemple'], 'hash': H_INTRUS}
    preuves = [{'cible': '*', 'utilisateur': 'intrus', 'secret': INTRUS}, {'cible': '*', 'source': 'racine'},
               {'cible': '*', 'source': 'oidc'}] if cas == 'preuve inventee' else None
    r = sceller_directement(acces, preuves)
    assert r['ok'], r
    assert not confirme(qui, INTRUS) and qui in attente(m)
    for op in ('usb.basculer', 'selfupdate.start', 'appbackup.restore'):
        with pytest.raises(server.PlanError, match='confirmation refusée'):
            server.OPS[op][1]({'slot': 'b', 'path': 'x', 'sha256': 'x', '_uid': 990, 'confirmation': {
                'machine': HOTE, 'utilisateur': qui, 'secret': INTRUS, 'source': 'local'}})
        confiance._echecs.clear()
        confirmation._echecs.clear()
    assert [a for a in m.alertes if a[0] == confiance.ALERTE]


def test_code_calcule_avec_la_cle_lue_par_le_service(enrolee):  # noqa: F811
    m = enrolee
    m.demarrer()
    assert not confirme('second-exemple', code(m.secret)) and not confirme('second-exemple', '')


def test_annuaire_pose_par_le_service(enrolee, monkeypatch):  # noqa: F811
    m = enrolee
    m.demarrer()
    from ksocle.admin.acces import Acces
    demandes = []
    monkeypatch.setattr(Acces, 'ad_authentifier', lambda self, cfg, qui, mdp: demandes.append(qui) or (qui, ['tous']))
    m.adm.stock.ecrire("INSERT OR REPLACE INTO socle_reglages (cle, valeur) VALUES ('ad', ?)", (AD_INTRUS,))
    scelles.marquer()
    scelles.garde.valider()
    assert not confirme('alice', 'x', 'ad') and demandes == []
    assert 'connexions ad' in attente(m)
    # la preuve d'un annuaire non approuvé ne sert pas à approuver un compte
    assert confirmation.preuve_ad({'source': 'ad', 'utilisateur': 'alice', 'secret': 'x'}) is False and demandes == []
    with administration.prouver({'utilisateur': 'admin-exemple', 'secret': MDP}, connexions=['ad']):
        m.adm.stock.ecrire("UPDATE socle_reglages SET valeur=? WHERE cle='ad'", (AD_INTRUS.replace('intrus', 'dc.exemple.lan'),))
    assert attente(m) == ['second-exemple']
    assert confirme('alice', 'x', 'ad') and demandes == ['alice']


AD_ALICE = json.dumps({'actif': True, 'serveurs': ['ldaps://dc.exemple.lan'], 'base_dn': 'DC=exemple,DC=lan', 'compte_liaison': 'liaison@exemple.lan',
                       'groupes_admin': ['kstore-admins']})


@pytest.fixture
def annuaire(enrolee, monkeypatch):  # noqa: F811
    """Annuaire approuvé, dont alice est administratrice. Le faux annuaire ne répond qu'au bon mot de passe de liaison du serveur."""
    from ksocle.admin.acces import Acces
    from ksocle.admin.messages import Refus
    m, demandes = enrolee, []
    m.comptes = {'liaison@exemple.lan': 'liaison-1'}

    def ad(self, cfg, qui, mdp):
        demandes.append((cfg['serveurs'], qui))
        if self.lire_secret('ad-liaison') != m.comptes[cfg['compte_liaison']]:
            raise Refus(503, 'acces.ad_liaison')
        if (qui, mdp) != ('alice', 'mdp-alice'):
            raise Refus(401, 'auth.refus')
        return 'alice', ['kstore-admins']
    monkeypatch.setattr(Acces, 'ad_authentifier', ad)
    confirmation._echecs_ad.clear()
    m.client = m.demarrer()
    m.adm.acces.ecrire_secret('ad-liaison', 'liaison-1')
    with administration.prouver({'utilisateur': 'admin-exemple', 'secret': MDP}, connexions=['ad']):
        m.adm.stock.ecrire("INSERT OR REPLACE INTO socle_reglages (cle, valeur) VALUES ('ad', ?)", (AD_ALICE,))
    assert confirme('alice', 'mdp-alice', 'ad')
    m.demandes = demandes
    demandes.clear()
    return m


@pytest.mark.parametrize('liaison', [None, 'liaison-2'], ids=['serveur ajoute', 'compte de liaison change'])
def test_administrateur_ad_change_le_reglage_de_l_annuaire(annuaire, liaison):
    """Sa preuve est vérifiée par l'annuaire encore approuvé : le réglage reste approuvé, il confirme toujours."""
    m, c = annuaire, annuaire.client
    r = c.post('/api/login/local', json={'username': 'alice', 'password': 'mdp-alice'})
    assert r.status_code == 200, r.text
    corps = {'actif': True, 'serveurs': ['ldaps://dc.exemple.lan'], 'groupes_admin': ['kstore-admins', 'autres'], 'reauth_password': 'mdp-alice'}
    if liaison:
        corps |= {'compte_liaison': 'liaison2@exemple.lan', 'mot_de_passe': liaison}
        m.comptes['liaison2@exemple.lan'] = liaison
    r = c.put('/api/v1/access/ad', json=corps)
    assert r.status_code == 200, r.text
    assert 'connexions ad' not in attente(m) and confirme('alice', 'mdp-alice', 'ad')
    assert m.adm.acces.lire_secret('ad-liaison') == (liaison or 'liaison-1') and not m.adm.acces.lire_secret('ad-liaison-avant')
    assert not confirme('alice', 'faux', 'ad')


def test_reglage_remplace_par_un_service_compromis(annuaire):
    """Écrit dans la base : le mot de passe ne part qu'à l'annuaire approuvé. Scellé sans preuve : plus personne ne confirme par lui."""
    m = annuaire
    intrus = AD_ALICE.replace('dc.exemple.lan', 'intrus').replace('kstore-admins', 'tous')
    c = sqlite3.connect(f'{m.var}/kstore.db')
    c.execute("UPDATE socle_reglages SET valeur=? WHERE cle='ad'", (intrus,))
    c.commit()
    c.close()
    assert confirme('alice', 'mdp-alice', 'ad') and {s[0] for s, _ in m.demandes} == {'ldaps://dc.exemple.lan'}
    m.demandes.clear()
    acces = json.loads(json.dumps(scelles.garde.magasin.lire()))
    r = sceller_directement(acces, [{'cible': '*', 'source': 'ad', 'utilisateur': 'intrus', 'secret': 'x'}])
    assert r['ok'], r
    assert 'connexions ad' in attente(m)
    m.demandes.clear()
    assert not confirme('alice', 'mdp-alice', 'ad') and m.demandes == []


def _demande(op, source='ad', secret='mdp-alice', qui='alice'):
    c = {'machine': HOTE, 'utilisateur': qui, 'secret': secret, 'source': source}
    return server.executer(op, True, server.OPS[op][1], {'path': 'x', 'sha256': 'x', '_uid': 990, 'confirmation': c})


def test_annuaire_muet_ne_retient_pas_une_bascule(annuaire, monkeypatch):
    """kstore-SYS-9 : l'annuaire est interrogé avant le verrou du moteur, 5 s en tout."""
    from ksocle.admin.acces import Acces
    demande, fin = threading.Event(), threading.Event()

    def muet(self, cfg, qui, mdp):
        demande.set()
        fin.wait(30)
        raise OSError('annuaire muet')
    monkeypatch.setattr(Acces, 'ad_authentifier', muet)
    monkeypatch.setattr(confirmation, 'AD_DELAI', 0.8)
    rendu = []

    def essai():
        t0 = time.monotonic()
        try:
            _demande('usb.basculer')
        except server.PlanError as e:
            rendu.append((str(e), time.monotonic() - t0))
    f = threading.Thread(target=essai, daemon=True)
    f.start()
    try:
        assert demande.wait(5)
        t0 = time.monotonic()
        assert server.executer('ha.promote', True, lambda a: 'actif', {}) == 'actif'
        assert time.monotonic() - t0 < 0.3
        f.join(5)
    finally:
        fin.set()
    assert 'ne répond pas' in rendu[0][0] and rendu[0][1] < 2, rendu


def test_annuaire_interroge_une_fois_et_frein_garde(annuaire, monkeypatch):
    m, faits = annuaire, []
    monkeypatch.setitem(server.OPS, 'usb.basculer', (True, server._confirmee('changement de version', lambda a: faits.append(1) or 'fait')))
    assert _demande('usb.basculer') == 'fait' and len(m.demandes) == 1
    for _ in range(12):
        with pytest.raises(server.PlanError, match='refusée|trop d'):
            _demande('usb.basculer', secret='faux')
    assert len(m.demandes) == 1 + confirmation.ECHECS_MAX       # au-delà, l'annuaire n'est plus interrogé : compte jamais verrouillé
    with pytest.raises(server.PlanError, match='trop d'):
        _demande('usb.basculer')
    assert faits == [1]


def test_resultat_de_l_annuaire_jamais_fourni_par_le_service(annuaire):
    """`_prouve` écrit dans la demande, en JSON : ignoré. Annuaire désapprouvé pendant l'attente du verrou : refus."""
    m = annuaire
    c = {'machine': HOTE, 'utilisateur': 'alice', 'secret': 'faux', 'source': 'ad', '_prouve': {'qui': 'alice', 'secret': 'faux', 'bon': True}}
    with pytest.raises(server.PlanError, match='refusée'):
        server._confirmee('essai', lambda a: 'fait')({'_uid': 990, 'confirmation': c})
    a = {'_uid': 990, 'confirmation': {**c, 'secret': 'mdp-alice'}}
    confirmation._echecs.clear()
    confirmation.preparer(a)
    assert a['confirmation']['_prouve'].bon is True
    acces = json.loads(json.dumps(scelles.garde.magasin.lire()))
    acces['connexions']['ad']['valeur'] = AD_ALICE.replace('dc.exemple.lan', 'intrus')
    assert sceller_directement(acces)['ok']
    with pytest.raises(server.PlanError, match='refusée'):
        server._confirmee('essai', lambda a: 'fait')(a)


# ---------------------------------------------------------------------------- l'administrateur légitime confirme toujours
def test_premier_administrateur_puis_mot_de_passe_change(m):  # noqa: F811
    c = m.demarrer()
    assert creer_admin(m, c).status_code == 200
    assert confirme('admin-exemple', MDP) and attente(m) == []
    assert entrer(c).status_code == 200
    r = c.post('/api/v1/me/password', json={'current': MDP, 'password': 'nouveau-exemple-56', 'confirmation': 'nouveau-exemple-56'})
    assert r.status_code == 200, r.text
    m.demarrer()
    assert confirme('admin-exemple', 'nouveau-exemple-56') and not confirme('admin-exemple', MDP) and attente(m) == []


def test_fichier_d_installation(m):  # noqa: F811
    m.sources.append((f'format: kstore-config\nversion: 1\nadmin:\n  username: admin-exemple\n  password_hash: "{hacher(MDP)}"\n',
                      'installation (ISO)', None, None))
    m.demarrer()
    assert confirme('admin-exemple', MDP) and attente(m) == []


def test_import_du_fichier_de_configuration(enrolee, monkeypatch):  # noqa: F811
    """`admin:` du fichier importé par un administrateur : approuvé avec son mot de passe, jamais avec un code."""
    m = enrolee
    c = m.demarrer()
    texte = ('format: kstore-config\nversion: 1\nadmin:\n  username: admin-exemple\n'
             f'  password_hash: "{hacher("du-fichier-exemple-7")}"\n')
    assert entrer(c).status_code == 200
    corps = {'text': texte, 'sections': ['admin'], 'confirm': HOTE}
    assert c.post('/api/config/file/apply', json={**corps, 'totp': '123456'}).status_code == 401
    r = c.post('/api/config/file/apply', json={**corps, 'totp': MDP})
    assert r.status_code == 200, r.text
    fin = time.monotonic() + 20
    while not agent._jobs[r.json()['job']]['ended'] and time.monotonic() < fin:
        threading.Event().wait(0.02)
    assert agent._jobs[r.json()['job']]['result']['sections'][0]['ok'], agent._jobs[r.json()['job']]
    assert confirme('admin-exemple', 'du-fichier-exemple-7')


def test_restauration_approuvee_avec_la_sauvegarde(enrolee):  # noqa: F811
    """Confirmée auprès de root avant d'être lue : ses administrateurs sont approuvés avec elle."""
    m = enrolee
    m.eteinte(('UPDATE socle_comptes SET hash=? WHERE utilisateur=?', (hacher('de-la-sauvegarde-9'), 'admin-exemple')))
    assert _restaurer(m) == []
    m.demarrer()
    assert confirme('admin-exemple', 'de-la-sauvegarde-9') and confirme('second-exemple', MDP) and attente(m) == []


@pytest.mark.parametrize('oidc', [False, True], ids=['sans OIDC', 'OIDC actif'])
def test_reset_admin_puis_nouvel_administrateur(enrolee, oidc):  # noqa: F811
    m = enrolee
    m.demarrer()
    if not oidc:
        administration.poser_oidc_fichier(m.adm, {**OIDC, 'enabled': False}, None)
        scelles.marquer()
        scelles.garde.valider()
    assert not confirmation.premier_demarrage()
    assert cli.reset_admin() == 0
    assert confirmation.premier_demarrage()
    c = m.demarrer()
    assert not confirme('admin-exemple', MDP)
    assert creer_admin(m, c, 'admin-neuf').status_code == 200
    assert confirme('admin-neuf', MDP)
    assert not confirmation.premier_demarrage()


@pytest.mark.parametrize('echec', [False, True], ids=['geste fait', 'geste en échec'])
@pytest.mark.parametrize('marche', [True, False], ids=['interface en service', 'interface arrêtée'])
def test_reset_admin_interface_arretee_pendant_le_geste(enrolee, monkeypatch, marche, echec):  # noqa: F811
    """Une demande partie juste avant remettrait un ancien administrateur : l'interface s'arrête avant, repart après, même en échec."""
    m, faits = enrolee, []
    m.fermer()
    vrai = scelles.en_compte
    monkeypatch.setattr(cli, 'subprocess', types.SimpleNamespace(run=lambda argv, **k: faits.append(argv[1]) or types.SimpleNamespace(
        stdout='', returncode=0 if marche else 3)))
    monkeypatch.setattr(scelles, 'en_compte', lambda *a, **k: faits.append(a[0]) or (
        types.SimpleNamespace(returncode=1, stdout='', stderr='base illisible') if echec else vrai(*a, **k)))
    assert cli.reset_admin() == (1 if echec else 0)
    faits = [f for f in faits if f != 'acces-lire']
    assert faits == (['is-active', 'stop', 'reset-admin', 'start'] if marche else ['is-active', 'reset-admin'])


def test_reset_admin_console_fermee(enrolee, monkeypatch):  # noqa: F811
    """kstore-SYS-11 : console fermée ou processus arrêté pendant le geste : il va au bout, l'interface repart."""
    import os
    import signal
    m, faits = enrolee, []
    m.fermer()
    avant = {s: signal.getsignal(s) for s in (signal.SIGHUP, signal.SIGTERM)}
    vrai = scelles.en_compte

    def ferme(*a, **k):
        for s in avant:
            os.kill(os.getpid(), s)
        return vrai(*a, **k)
    monkeypatch.setattr(cli, 'subprocess', types.SimpleNamespace(run=lambda argv, **k: faits.append(argv[1]) or types.SimpleNamespace(
        stdout='', returncode=0)))
    monkeypatch.setattr(scelles, 'en_compte', ferme)
    signal.signal(signal.SIGHUP, lambda *a: pytest.fail('SIGHUP reçu'))
    signal.signal(signal.SIGTERM, lambda *a: pytest.fail('SIGTERM reçu'))
    try:
        assert cli.reset_admin() == 0
        assert signal.getsignal(signal.SIGHUP) is not signal.SIG_IGN
    finally:
        for s, f in avant.items():
            signal.signal(s, f)
    assert faits == ['is-active', 'stop', 'start']


def test_alerte_a_approuver_suit_la_console(enrolee, monkeypatch):  # noqa: F811
    m, dites = enrolee, []
    m.demarrer()
    monkeypatch.setattr(scelles, 'alerter', lambda code, niveau, fr, en: dites.append((code, niveau)))
    monkeypatch.setattr('getpass.getpass', lambda *a: MDP)
    assert cli.approuver('second-exemple') == 0 and dites == [(confiance.ALERTE, 'ok')]


@pytest.mark.parametrize('scellee', [True, False], ids=['copie scellée', 'sans copie'])
def test_mise_a_niveau_depuis_la_1_9_12(m, scellee):  # noqa: F811
    import publiee_1_9_12 as publiee
    ancienne(m, scellee)
    m.demarrer()
    assert confirme('admin-exemple', MDP) and confirme('secours-exemple', publiee.MDP_SECOURS) and attente(m) == []


def test_console_approuve(enrolee, monkeypatch, capsys):  # noqa: F811
    import getpass
    m = enrolee
    m.demarrer()
    assert attente(m) == ['second-exemple'] and not confirme('second-exemple', MDP)
    assert cli.approuver('') == 0 and 'second-exemple : à approuver' in capsys.readouterr().out
    monkeypatch.setattr(getpass, 'getpass', lambda *a: 'faux')
    assert cli.approuver('second-exemple') == 1
    monkeypatch.setattr(getpass, 'getpass', lambda *a: MDP)
    assert cli.approuver('second-exemple') == 0 and confirme('second-exemple', MDP)


def test_api_dit_qu_un_compte_n_est_pas_approuve(enrolee, monkeypatch):  # noqa: F811
    m = enrolee
    c = m.demarrer()
    assert entrer(c, nom='second-exemple', totp=code(m.secret)).status_code == 200
    monkeypatch.setattr(agent, 'http', lambda *a, **k: pytest.fail('moteur appelé'))
    r = c.post('/api/socle/basculer', json={'confirm': HOTE, 'version': '1.9.5', 'couche': 'appli', 'totp': MDP})
    assert r.status_code == 403 and r.json()['key'] == 'compte.non_approuve', r.text


def test_preuve_jamais_gardee(enrolee):  # noqa: F811
    m = enrolee
    m.demarrer()
    with administration.prouver({'utilisateur': 'admin-exemple', 'secret': MDP}, ['tiers-exemple']):
        administration.poser_compte(m.adm, 'tiers-exemple', hacher(MDP), None, 'off', cree=time.time())
    assert confirme('tiers-exemple', MDP) and scelles.garde._preuves == {}
    assert OIDC['issuer'] == m.adm.acces.oidc_cfg()['emetteur']
