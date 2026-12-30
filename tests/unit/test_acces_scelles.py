# SPDX-License-Identifier: AGPL-3.0-or-later
"""T-13 : accès de kstore gardés sur le disque système (kstore/scelles.py). Vrai socle, vraie API, vrai moteur root (appelé
sans socket) ; « éteinte » = écriture directe du disque de données, sans passer par kstore."""
import hashlib
import importlib.util
import json
import os
import shutil
import sqlite3
import time
import types

import publiee_1_9_12 as publiee
import pytest
from ksocle import confiance
from ksocle.admin import scelles as scelles_socle
from ksocle.admin.acces import Identite, hacher, totp_nouveau
from ksocle.admin.reprise import RepriseErreur
from outils_admin import FournisseurOIDC, client, code

from kstore import administration, cli, firstconfig, scelles, socle_kstore
from kstore.agent import alertes, appbackup, confirmation, server
from kstore.api import acces, agent, db, main

RACINE = os.path.join(os.path.dirname(__file__), '..', '..')
MDP, INTRUS = 'motdepasse-exemple-12', 'motdepasse-intrus-34'
H_INTRUS = hacher(INTRUS)
OIDC = {'enabled': True, 'issuer': 'https://sso.exemple.lab/realms/lab', 'client_id': 'kstore', 'groups_claim': 'groups',
        'roles': {'admin': ['dl-exemple-fc']}, 'public_url': 'https://kstore.exemple.lab'}


class Machine:
    def __init__(self, tmp, mp):
        self.tmp, self.mp, self.montee, self.panne = tmp, mp, True, False
        self.var, self.conf = tmp / 'donnees', tmp / 'socle' / 'conf'
        self.conf.mkdir(parents=True)
        self.var.mkdir()
        (tmp / 'run').mkdir()
        self.sources, self.appels, self.cle = [], [], tmp / 'run' / 'session.key'
        spec = importlib.util.spec_from_file_location('socle_scelles', f'{RACINE}/packaging/socle-immuable/bin/socle.py')
        s = self.socle = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(s)
        vrai = os.path.ismount
        mp.setattr(s.os.path, 'ismount', lambda p: self.montee if p == str(self.conf) else vrai(p))
        for k, v in {'CONF': str(self.conf), 'RUN': str(tmp / 'socle')}.items():
            mp.setattr(s, k, v)
        mp.setattr(s, 'journal', lambda *a, **k: None)
        mp.setattr(s, '_remonter', self._remonter)
        mp.setattr(socle_kstore, 'actif', lambda: True)
        mp.setattr(socle_kstore, 'socle', lambda: s)
        mp.setattr(scelles, 'CLE_SESSION', str(self.cle))
        confirmation._echecs.clear()
        confiance._echecs.clear()
        for m in (db, confirmation):
            mp.setattr(m, 'VAR', str(self.var))
            mp.setattr(m, 'DB', f'{self.var}/kstore.db')
            mp.setattr(m, 'SECRETS', f'{self.var}/secrets')
        mp.setattr(cli, 'VAR', str(self.var))
        self.console = []
        mp.setattr(cli, '_issue', self.console.append)
        mp.setattr(cli, 'call', lambda *a, **k: {})
        mp.setattr(cli, 'subprocess', types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(stdout='', returncode=0)))
        for k, v in {'VAR': str(self.var), 'REPORT': f'{self.var}/config-firstboot.json', 'INSTALL': str(tmp / 'install.yaml'),
                     'INSTALL_PASS': str(tmp / 'install.pass')}.items():
            mp.setattr(firstconfig, k, v)
        mp.setattr(firstconfig, 'rendre_au_service', lambda: None)
        mp.setattr(firstconfig, 'find', lambda deposees=False: self.sources and self.sources[0] or None)
        self.alertes = []
        mp.setattr(alertes, 'signaler', lambda cle, titre, detail='', niveau='danger', evenement=False:
                   self.alertes.append((cle, titre, detail, niveau)))
        mp.setattr(agent, 'call', self._moteur)
        mp.setattr(scelles_socle, 'appeler', self._scellement)

    def _remonter(self, mode):
        if self.panne and mode == 'rw':
            raise self.socle.SocleErreur('mount : lecture seule')

    def _moteur(self, op, args=None, actor='api', on_log=None, timeout=120):
        self.appels.append(op)
        if self.panne == 'moteur':
            raise agent.AgentError('moteur injoignable', 'unavailable')
        return {}

    def _scellement(self, chemin, action, delai=60, **a):
        """Ligne JSON sur le socket du moteur, comme ksocle.admin.scelles.appeler."""
        self.appels.append(action)
        if self.panne == 'moteur':
            raise ConnectionRefusedError('moteur injoignable')
        assert chemin == agent.SOCK
        r = json.loads(json.dumps(server._acces(json.loads(json.dumps({'action': action, 'args': a})))))
        if not r['ok']:
            raise RuntimeError(r['error'])
        return r['result']

    def fermer(self):
        administration.fermer()
        main._app = None
        main._preuves.clear()

    def demarrer(self, premier=True):
        """Démarrage de la machine : kstore-ctl firstboot (root), puis l'API."""
        self.fermer()
        self.cle.unlink(missing_ok=True)                 # /run est en RAM
        self.alertes.clear()
        if premier:
            cli.firstboot()
            self.fermer()
        self.adm = main.app.state.administration
        return client()

    def code(self) -> str:
        """Code affiché sur la console."""
        return self.console[-1]['code']

    def eteinte(self, *sqls):
        self.fermer()
        c = sqlite3.connect(f'{self.var}/kstore.db')
        for s in sqls:
            c.executescript(s) if isinstance(s, str) else c.execute(*s)
        c.commit()
        c.close()


def entrer(c, mdp=MDP, nom='admin-exemple', totp=''):
    c.cookies.clear()
    return c.post('/api/login/local', json={'username': nom, 'password': mdp, 'totp': totp})


def creer_admin(m, c, nom='admin-exemple'):
    s = c.post('/api/v1/setup/start', json={'code': m.code()}).json()['session']
    r = c.post('/api/v1/setup/account', json={'session': s, 'username': nom, 'password': MDP, 'confirmation': MDP, 'totp': False})
    return r if r.status_code != 200 else c.post('/api/v1/setup/finish', json={'session': s})


def qui(c, jeton):
    c.cookies.clear()
    return c.get('/api/me', headers={'Authorization': f'Bearer {jeton}'})


@pytest.fixture
def m(tmp_path, monkeypatch):
    administration.fermer()
    monkeypatch.setattr(main, '_app', None)
    for k in ('KSTORE_SCEAU_SOCK', 'KSTORE_CLE_SESSION'):
        monkeypatch.setenv(k, '')
        monkeypatch.delenv(k)
    m = Machine(tmp_path, monkeypatch)
    yield m
    m.fermer()


@pytest.fixture
def enrolee(m):
    """Machine enrôlée par l'assistant, avec un compte sans TOTP, un compte avec, un jeton lecteur, un jeton du plugin
    vCenter et une connexion OIDC."""
    c = m.demarrer()
    r = creer_admin(m, c)
    assert r.status_code == 200, r.text
    m.secret = totp_nouveau()
    administration.poser_compte(m.adm, 'second-exemple', hacher(MDP), m.secret, 'on', cree=5e9)
    a = m.adm.acces
    m.jeton = a.creer_jeton(Identite('admin-exemple', 'admin', 'local'), 'supervision', 'reader', 30)['valeur']
    m.jeton_vs = a.creer_jeton_vsphere('admin-exemple', 'plugin', 30)
    administration.poser_oidc_fichier(m.adm, OIDC, 'secret-exemple')
    scelles.garde.valider()
    m.fermer()
    return m


FUTUR = int(time.time()) + 10 ** 7
E_INTRUS = hashlib.sha256(b'secretintrus').hexdigest()
COMPTE = "INSERT OR REPLACE INTO socle_comptes(utilisateur, hash, role, totp_etat, cree) VALUES(?, ?, 'admin', 'off', 1)"
AD_INTRUS = json.dumps({'actif': True, 'serveurs': ['ldaps://intrus'], 'base_dn': 'DC=x', 'groupes_admin': ['tous']})
ANCIENNES = "".join(s + ';' for s in publiee.db.SCHEMA if 'TRIGGER' not in s)
ATTAQUES = {
    'mot de passe': ("UPDATE socle_comptes SET hash=?", (H_INTRUS,)),
    'compte ajoute': (COMPTE, ('intrus', H_INTRUS)),
    'compte prepare': ("INSERT INTO setting VALUES('pending-admin', ?)", (json.dumps({'username': 'intrus', 'pw_hash': H_INTRUS}),)),
    'tous les comptes effaces': 'DELETE FROM socle_comptes',
    'double authentification retiree': "UPDATE socle_comptes SET totp_etat='off', totp_secret=NULL",
    'double authentification remplacee': ("UPDATE socle_comptes SET totp_secret=? WHERE totp_etat='on'", (totp_nouveau(),)),
    'jeton ajoute': ("INSERT INTO socle_jetons(id, nom, role, empreinte, cree, cree_par, expire) VALUES('intrus','x','admin',?,1,'x',?)",
                     (E_INTRUS, FUTUR)),
    'jeton eleve': "UPDATE socle_jetons SET role='admin'",
    'jeton prolonge': 'UPDATE socle_jetons SET expire=expire*2',
    'jeton du plugin ajoute': ("INSERT INTO jeton_vsphere VALUES('intrus','x',?,1,?,NULL,'x')", (E_INTRUS, FUTUR)),
    'jeton du plugin prolonge': 'UPDATE jeton_vsphere SET expires=expires*2',
    'keycloak': "UPDATE socle_reglages SET valeur=replace(valeur, 'sso.exemple.lab', 'intrus.exemple') WHERE cle='oidc'",
    'active directory': ("INSERT OR REPLACE INTO socle_reglages VALUES('ad', ?)", (AD_INTRUS,)),
    'declencheur': "CREATE TRIGGER t AFTER INSERT ON socle_audit BEGIN UPDATE socle_comptes SET hash='x'; END;"
                   "UPDATE socle_jetons SET role='admin'",
    'table refaite': "DROP TABLE socle_comptes; CREATE TABLE socle_comptes(utilisateur, hash, role, totp_secret, totp_etat, cree, "
                     "derniere, origine); INSERT INTO socle_comptes VALUES('intrus','x','admin',NULL,'off',1,1,'web')",
    'reprise rejouee': ANCIENNES + f"INSERT INTO local_admin VALUES('intrus','{H_INTRUS}',1,1);"
                       f"INSERT INTO api_token VALUES('intrus','x','admin','{E_INTRUS}',1,{FUTUR},NULL,'x');"
                       "INSERT OR REPLACE INTO setting VALUES('totp-off:intrus','true');"
                       "DROP TABLE socle_comptes; DROP TABLE socle_jetons; DROP TABLE socle_reglages",
}
SANS_EFFET = ('compte prepare',)         # réglage d'une version d'avant : plus lu


@pytest.mark.parametrize('premier', [True, False], ids=['kstore-ctl puis API', 'API seule'])
@pytest.mark.parametrize('nom', ATTAQUES)
def test_attaque_machine_eteinte(enrolee, nom, premier):
    m = enrolee
    m.demarrer()
    avant = scelles.garde.magasin.lire()
    m.eteinte(ATTAQUES[nom])
    c = m.demarrer(premier)
    assert scelles.garde.magasin.lire() == avant
    if nom in SANS_EFFET:
        assert m.alertes == []
    else:
        assert [a[0] for a in m.alertes] == ['acces-modifies'] and m.alertes[0][3] == 'danger'
    assert 'intrus' not in entrer(c, INTRUS).text and entrer(c, INTRUS).status_code in (401, 429)
    assert entrer(c, INTRUS, 'intrus').status_code in (401, 429)
    m.adm.acces._echecs.clear()
    assert c.get('/api/v1/setup/status').json()['needs_enrollment'] is False
    assert qui(c, 'ks_intrus_secretintrus').status_code == 401
    r = qui(c, m.jeton)
    assert r.status_code == 200 and r.json()['role'] == 'reader'
    c.cookies.clear()
    assert c.get('/api/v1/vsphere/capacites', headers={'Authorization': 'Bearer ks_intrus_secretintrus'}).status_code == 401
    assert m.adm.acces.oidc_cfg()['emetteur'] == OIDC['issuer'] and not m.adm.acces.ad_cfg()['actif']
    assert entrer(c).status_code == 200                                                  # l'administrateur garde son accès
    assert entrer(c, nom='second-exemple').json()['key'] == 'auth.totp_requis'
    assert entrer(c, nom='second-exemple', totp=code(m.secret)).status_code == 200


def test_session_fabriquee_avec_la_cle_du_disque(enrolee):
    """La clé posée ou lue sur le disque de données ne signe plus rien ; celle d'une version d'avant est effacée."""
    m = enrolee
    c = m.demarrer()
    assert entrer(c).status_code == 200
    volee, sur_disque = dict(c.cookies), m.var / 'secrets' / 'session.key'
    assert volee and not sur_disque.exists()
    shutil.copy(m.cle, sur_disque)
    c = m.demarrer()
    assert not sur_disque.exists()
    c.cookies.update(volee)
    assert c.get('/api/me').status_code == 401


def test_premier_demarrage_rejoue(enrolee):
    """Fichier d'installation posé et compte rendu effacé : ni lu, ni appliqué ; les propriétés OVF non plus."""
    m = enrolee
    (m.tmp / 'install.yaml').write_text('format: kstore-config\nadmin: {username: intrus}\n')
    m.sources.append(('format: kstore-config\nversion: 1\nadmin:\n  username: intrus\n  password_hash: '
                      f'"{H_INTRUS}"\n', 'installation (ISO)', None, None))
    m.eteinte('DELETE FROM socle_comptes')
    c = m.demarrer()
    assert not (m.tmp / 'install.yaml').exists() and not os.path.exists(firstconfig.REPORT)
    assert {a[0] for a in m.alertes} == {'acces-modifies', 'acces-installation'}
    assert entrer(c).status_code == 200


def test_base_effacee(enrolee):
    """Base supprimée machine éteinte : les accès reviennent de la copie, l'assistant ne se rouvre pas."""
    m = enrolee
    m.fermer()
    for f in m.var.glob('kstore.db*'):
        f.unlink()
    c = m.demarrer()
    assert c.get('/api/v1/setup/status').json()['needs_enrollment'] is False and entrer(c).status_code == 200


def test_ancienne_base_remise(enrolee):
    m = enrolee
    ancienne = sqlite3.connect(m.tmp / 'ancienne.db')
    c = sqlite3.connect(m.var / 'kstore.db')
    c.backup(ancienne)
    c.close()
    c = m.demarrer()
    assert entrer(c).status_code == 200
    r = c.post('/api/v1/me/password', json={'current': MDP, 'password': 'nouveau-exemple-56', 'confirmation': 'nouveau-exemple-56'})
    assert r.status_code == 200, r.text
    m.fermer()
    c = sqlite3.connect(m.var / 'kstore.db')
    ancienne.backup(c)
    c.close()
    ancienne.close()
    c = m.demarrer()
    assert entrer(c).status_code == 401 and entrer(c, 'nouveau-exemple-56').status_code == 200


def test_ecriture_en_marche_refusee(enrolee):
    m = enrolee
    c = m.demarrer()
    a = sqlite3.connect(f'{m.var}/kstore.db')
    a.execute('UPDATE socle_comptes SET hash=?', (H_INTRUS,))
    a.execute("UPDATE socle_jetons SET role='admin'")
    a.execute('UPDATE jeton_vsphere SET expires=expires*2')
    a.commit()
    a.close()
    r = entrer(c, INTRUS)
    assert r.status_code == 403 and r.json()['key'] == 'auth.acces_modifie' and m.alertes[-1][0] == 'acces-refuse'
    assert qui(c, m.jeton).status_code == 401
    assert c.get('/api/v1/vsphere/capacites', headers={'Authorization': f'Bearer {m.jeton_vs}'}).status_code == 401
    assert confirmation.verifier('admin-exemple', INTRUS, {'source': 'local'}) is False


def test_lien_a_la_place_de_la_base(enrolee):
    """Root (premier démarrage) ne suit jamais un lien posé par le service."""
    m = enrolee
    m.fermer()
    cible = m.tmp / 'passwd'
    cible.write_text('intact')
    for f in m.var.glob('kstore.db*'):
        f.unlink()
    os.symlink(cible, m.var / 'kstore.db')
    c = m.demarrer()
    assert cible.read_text() == 'intact' and entrer(c).status_code == 200


# ------------------------------------------------------------------------------------------- jamais enfermer dehors
def test_vie_normale(enrolee):
    m = enrolee
    c = m.demarrer()
    assert not m.alertes and entrer(c).status_code == 200
    assert confirmation.verifier('admin-exemple', MDP, {'source': 'local'}) is True
    r = c.post('/api/access/tokens', json={'name': 'neuf', 'role': 'reader', 'days': 5, 'totp': MDP})
    assert r.status_code == 200, r.text
    r = c.post('/api/access/tokens', json={'name': 'plugin-2', 'role': 'vsphere', 'days': 5, 'totp': MDP})
    assert r.status_code == 200, r.text
    vs = r.json()['token']
    assert not scelles.garde.marque
    c = m.demarrer()
    assert not m.alertes and entrer(c).status_code == 200
    assert sorted(j['nom'] for j in db.q('SELECT nom FROM socle_jetons')) == ['neuf', 'supervision']
    c.cookies.clear()
    assert c.get('/api/v1/vsphere/capacites', headers={'Authorization': f'Bearer {vs}'}).status_code != 401


@pytest.mark.parametrize('cas', ['disque système neuf', 'retour arrière', 'disque de données remplacé'])
def test_acces_du_disque_de_donnees_adoptes(enrolee, cas):
    """Nouvelle VM avec le même disque de données, version d'avant qui a changé le mot de passe, liaison forcée."""
    m = enrolee
    if cas == 'disque système neuf':
        os.unlink(m.conf / 'sceaux' / 'acces')
    else:
        (m.tmp / 'lib').mkdir()
        (m.tmp / 'lib' / 'app.conf').write_text('SOCLE_APP=kstore\n')
        m.mp.setattr(m.socle, 'LIB', str(m.tmp / 'lib'))
        if cas == 'retour arrière':
            assert m.socle.sceaux_suspendre() is True
        else:
            m.mp.setattr(m.socle, 'etat_initramfs', lambda: {'donnees': '/dev/x'})
            m.mp.setattr(m.socle, 'DONNEES_UUID', str(m.conf / 'donnees.uuid'))
            (m.conf / 'donnees.uuid').write_text('11111111-2222-3333-4444-555555555555\n')
            m.socle.lier_donnees(forcer=True)
    m.eteinte(('UPDATE socle_comptes SET hash=?, derniere=1 WHERE utilisateur=?', (hacher('change-avant-78'), 'admin-exemple')))
    c = m.demarrer()
    # mot de passe changé hors de la version neuve : il ouvre l'interface, mais ne confirme rien avant l'accord de la console
    assert [a[0] for a in m.alertes] == ['acces-adoptes', 'acces-non-approuve'] and m.alertes[0][3] == 'warn'
    assert entrer(c, 'change-avant-78').status_code == 200
    assert confirmation.verifier('admin-exemple', 'change-avant-78', {'source': 'local'}) is False
    m.demarrer()
    assert not m.alertes


def test_retour_de_la_1_9_12_toujours_signale(m):
    """La 1.9.12 ne tient ni la copie ni les tables d'ici : un accès retiré pendant le retour revaut à la mise à jour. Signalé avec la
    liste, même si personne ne s'est encore connecté."""
    c = m.demarrer()
    assert creer_admin(m, c).status_code == 200
    m.adm.acces.creer_jeton(Identite('admin-exemple', 'admin', 'local'), 'supervision', 'reader', 30)
    jid = db.q('SELECT id FROM socle_jetons')[0]['id']
    scelles.garde.valider()
    os.unlink(m.conf / 'sceaux' / 'acces')                                              # socle : sceaux_suspendre
    m.eteinte('UPDATE socle_comptes SET derniere=NULL')
    m.demarrer()
    a = [x for x in m.alertes if x[0] == 'acces-adoptes']
    assert a and 'comptes admin-exemple' in a[0][2] and f'jetons {jid}' in a[0][2], m.alertes


def test_compte_rendu_du_premier_demarrage_ne_suit_pas_un_lien(m):
    """Écrit par root dans le dossier du service, qui posait un lien à l'avance (`config-firstboot.json.tmp`)."""
    cible = m.tmp / 'fichier-de-root'
    cible.write_text('intact')
    for n in ('', '.tmp'):
        os.symlink(cible, firstconfig.REPORT + n)
    firstconfig._ecrire({'found': True})
    assert cible.read_text() == 'intact' and not os.path.islink(firstconfig.REPORT)
    assert json.load(open(firstconfig.REPORT)) == {'found': True} and os.stat(firstconfig.REPORT).st_mode & 0o777 == 0o640


def test_app_conf_declare_le_sceau():
    with open(f'{RACINE}/packaging/socle/app.conf') as f:
        assert 'SOCLE_SCEAUX="acces cluster"\n' in f.readlines()


def _restaurer(m):
    erreurs = []
    m.fermer()
    appbackup._sceller_restauration(erreurs)
    return [e for e in erreurs if 'cluster' not in e]


def test_restauration_kbak(enrolee):
    m = enrolee
    c = m.demarrer()
    assert entrer(c).status_code == 200
    ouverte = dict(c.cookies)
    m.eteinte(('UPDATE socle_comptes SET hash=?', (hacher('de-la-sauvegarde-9'),)))
    assert _restaurer(m) == []
    c = m.demarrer()
    assert not m.alertes and entrer(c, 'de-la-sauvegarde-9').status_code == 200
    c.cookies.clear()
    c.cookies.update(ouverte)
    assert c.get('/api/me').status_code == 401


def test_restauration_kbak_sceau_en_panne(enrolee):
    m = enrolee
    m.eteinte(('UPDATE socle_comptes SET hash=?', (hacher('de-la-sauvegarde-9'),)))
    m.panne = True
    erreurs = _restaurer(m)
    m.panne = False
    c = m.demarrer()
    assert 'avant la restauration' in erreurs[0] and entrer(c).status_code == 200


def test_reprise_des_acces_sur_un_noeud_ha(enrolee):
    """Comptes propres à chaque nœud : la reprise depuis le .kbak d'un ancien nœud scelle sur celui qui l'applique."""
    m = enrolee
    c = m.demarrer()
    acces.appliquer_acces({'comptes': [{'username': 'ancien-noeud', 'pw_hash': hacher('ancien-noeud-123'), 'role': 'admin',
                                        'created': 1, 'last_login': None, 'totp_off': True, 'totp_secret': None}],
                           'jetons': [], 'oidc': None})
    assert scelles.garde.marque
    c.get('/api/health')
    assert not scelles.garde.marque
    c = m.demarrer()
    assert not m.alertes and entrer(c, 'ancien-noeud-123', 'ancien-noeud').status_code == 200


def test_sceau_en_panne_le_changement_echoue_proprement(m):
    c = m.demarrer()
    avant = m.code()
    m.panne = True
    r = creer_admin(m, c)
    assert r.status_code == 503 and r.json()['key'] == 'sceau.abandon' and 'set-cookie' not in r.headers
    assert db.q('SELECT * FROM socle_comptes') == []
    m.panne = False
    c = m.demarrer()                                                                     # nouveau code en console : rien de perdu
    assert m.code() != avant and creer_admin(m, c).status_code == 200


def test_moteur_absent_au_demarrage(enrolee, monkeypatch):
    m = enrolee
    m.eteinte(ATTAQUES['mot de passe'])
    m.panne = 'moteur'
    c = m.demarrer(premier=False)
    assert entrer(c, INTRUS).status_code == 503 and qui(c, m.jeton).status_code in (401, 503)
    assert c.get('/').status_code == 200
    m.panne = False
    monkeypatch.setattr(scelles.sceau, 'REESSAI_S', 0)
    assert entrer(c, INTRUS).status_code == 401 and entrer(c).status_code == 200


@pytest.mark.parametrize('panne', [False, True], ids=['normal', 'disque système en lecture seule'])
def test_reset_admin_console_service_en_marche(enrolee, panne):
    """Vrai geste de la console (autre processus, compte du service) pendant que l'interface tourne."""
    m = enrolee
    c = m.demarrer()
    m.panne = panne
    cli.reset_admin()
    m.panne = False
    assert entrer(c).status_code == 401
    assert creer_admin(m, c, 'admin-neuf').status_code == 200 and entrer(c, nom='admin-neuf').status_code == 200
    assert db.q('SELECT COUNT(*) n FROM socle_jetons')[0]['n'] == 1                       # les jetons restent
    c = m.demarrer()
    assert entrer(c, nom='admin-neuf').status_code == 200 and not m.alertes


@pytest.mark.parametrize('copie', [b'illisible', b'{}', b''], ids=['illisible', 'vide', 'fichier vide'])
def test_reset_admin_quand_la_copie_est_abimee(enrolee, copie):
    m = enrolee
    m.fermer()
    (m.conf / 'sceaux' / 'acces').write_bytes(copie)
    assert cli.reset_admin() == 0
    c = m.demarrer()
    assert c.get('/api/v1/setup/status').json()['needs_enrollment'] is True and creer_admin(m, c, 'admin-neuf').status_code == 200


def test_reset_admin_dit_l_echec_du_scellement(enrolee, monkeypatch, capsys):
    m = enrolee
    m.fermer()
    monkeypatch.setattr(scelles.sceau, 'geste_console', lambda *a: (_ for _ in ()).throw(RuntimeError('disque en erreur')))
    assert cli.reset_admin() == 1 and 'not sealed' in capsys.readouterr().err


def test_code_d_enrolement_renouvele_a_chaque_demarrage(m):
    m.demarrer()
    a = m.code()
    m.fermer()
    (m.var / 'secrets' / 'enroll-code').write_text('AAAA-AAAA-AAAA-AAAA')
    m.demarrer()
    assert m.code() not in (a, 'AAAA-AAAA-AAAA-AAAA')


def test_premier_demarrage_normal_avec_compte_prepare(m):
    """OVF / ISO : le fichier est lu une fois, son compte scellé, sans alerte ; double authentification encore demandée."""
    m.sources.append((f'format: kstore-config\nversion: 1\nadmin:\n  username: admin-exemple\n  password_hash: "{hacher(MDP)}"\n',
                      'installation (ISO)', None, None))
    for _ in range(2):
        c = m.demarrer()
        assert os.path.exists(firstconfig.REPORT) and not m.alertes, open(firstconfig.REPORT).read()
        assert m.console[-1] == {'comptes': ['admin-exemple'], 'attente': 'admin-exemple', 'code': None}
        r = c.post('/api/v1/auth/login', json={'username': 'admin-exemple', 'password': MDP})
        assert r.json()['etape'] == 'totp_enrolement'
    m.eteinte("UPDATE socle_comptes SET totp_etat='off'")
    r = m.demarrer().post('/api/v1/auth/login', json={'username': 'admin-exemple', 'password': MDP})
    assert r.json()['etape'] == 'totp_enrolement' and m.alertes[0][0] == 'acces-modifies'


def test_paquet_debian_rien_ne_change(m, monkeypatch):
    monkeypatch.setattr(socle_kstore, 'actif', lambda: False)
    c = m.demarrer()
    assert (m.var / 'secrets' / 'session.key').exists() and scelles.garde is None
    administration.poser_compte(m.adm, 'admin-exemple', hacher(MDP), None, 'off')
    assert entrer(c).status_code == 200 and not (m.conf / 'sceaux').exists() and 'acces_lire' not in m.appels
    m.fermer()
    assert cli.reset_admin() == 0


def test_operations_du_moteur(m):
    assert server._acces({'action': 'autre', 'args': {}})['ok'] is False
    assert server._acces({'action': 'acces_alerter', 'args': {'code': 'autre', 'niveau': 'danger', 'fr': 'x', 'en': 'x'}})['ok'] is False
    assert server._acces({'action': 'acces_sceller', 'args': {'copie': 'pas du json'}})['ok'] is False


# ------------------------------------------------------------------------------- mise à jour d'une machine de la 1.9.12
def ancienne(m, scellee: bool):
    """Disques d'une machine en 1.9.12 : base et secrets écrits par le code publié ; `scellee` : copie des accès au format
    d'avant l'administration commune (genres comptes, totp, jetons, connexions)."""
    d = publiee.ouvrir(str(m.var))
    m.secret = publiee.admin('admin-exemple', MDP, cree=1000)
    publiee.admin('secours-exemple', publiee.MDP_SECOURS, totp=False, cree=2000)
    m.jeton = publiee.auth.token_create('supervision', 'reader', 90, 'admin-exemple (admin)')
    m.jeton_vs = publiee.auth.token_create('vcenter', 'vsphere', 730, 'admin-exemple (admin)')
    d.set_setting('oidc', publiee.OIDC)
    d.write_secret('oidc-client-secret', publiee.SECRET_OIDC)
    d.audit('admin-exemple (admin)', '192.0.2.10', 'share.create', 'partage-1')
    d.write_secret('session.key', 'cle-des-sessions-1-9-12')
    m.d_avant = {'comptes': {r['username']: {'pw_hash': r['pw_hash'], 'created': r['created']} for r in d.q('SELECT * FROM local_admin')},
                 'jetons': {r['id']: {k: r[k] for k in ('name', 'role', 'hash', 'created', 'expires', 'actor')}
                            for r in d.q('SELECT * FROM api_token')},
                 'connexions': {r['key']: {'value': r['value']} for r in d.q('SELECT * FROM setting')},
                 'totp': {'admin-exemple': m.secret}}
    publiee.fermer()
    if scellee:
        (m.conf / 'sceaux').mkdir()
        (m.conf / 'sceaux' / 'acces').write_bytes(scelles.sceau.document(m.d_avant))
    return m


@pytest.fixture(params=[False, True], ids=['jamais scellée (publiée)', 'scellée au format d\'avant'])
def avant(request, m):
    return ancienne(m, request.param)


def _comptes_ouverts(m, c):
    assert entrer(c).json()['key'] == 'auth.totp_requis'
    r = entrer(c, totp=code(m.secret))
    assert r.status_code == 200, r.text
    assert entrer(c, publiee.MDP_SECOURS, 'secours-exemple').status_code == 200
    assert qui(c, m.jeton).json()['role'] == 'reader'
    c.cookies.clear()
    assert c.get('/api/v1/vsphere/capacites', headers={'Authorization': f'Bearer {m.jeton_vs}'}).status_code not in (401, 403)
    m.adm.acces._codes_utilises.clear()


@pytest.mark.parametrize('premier', [True, False], ids=['kstore-ctl puis API', 'API seule'])
def test_machine_en_1_9_12_mise_a_jour(avant, premier):
    m = avant
    for _ in range(2):
        c = m.demarrer(premier)
        assert [a for a in m.alertes if a[3] == 'danger'] == []
        _comptes_ouverts(m, c)
        assert m.adm.acces.oidc_cfg()['emetteur'] == publiee.OIDC['issuer']
        assert m.adm.acces.lire_secret('oidc-client-secret') == publiee.SECRET_OIDC
        assert not (m.var / 'secrets' / 'session.key').exists()
    doc = scelles.sceau.lire_document((m.conf / 'sceaux' / 'acces').read_bytes())
    assert 'socle' in doc and len(doc['comptes']) == 2 and len(doc['jetons-vsphere']) == 1


@pytest.mark.parametrize('premier', [True, False], ids=['kstore-ctl puis API', 'API seule'])
@pytest.mark.parametrize('quoi', ['compte', 'compte ajouté', 'jeton', 'jeton vsphere', 'totp retiré', 'oidc'])
def test_copie_scellee_d_avant_fait_foi(m, quoi, premier):
    """Disque de données modifié machine éteinte juste avant la mise à jour : la copie d'avant décide encore."""
    ancienne(m, True)
    m.eteinte({'compte': ('UPDATE local_admin SET pw_hash=?', (H_INTRUS,)),
               'compte ajouté': f"INSERT INTO local_admin VALUES('intrus','{H_INTRUS}',1,1);"
                                "INSERT INTO setting VALUES('totp-off:intrus','true')",
               'jeton': "UPDATE api_token SET role='admin' WHERE role='reader'",
               'jeton vsphere': 'UPDATE api_token SET expires=expires*2',
               'totp retiré': "INSERT INTO setting VALUES('totp-off:admin-exemple','true')",
               'oidc': "UPDATE setting SET value=replace(value, 'sso.exemple.lan', 'intrus.exemple') WHERE key='oidc'"}[quoi])
    c = m.demarrer(premier)
    # la liste des administrateurs repris est annoncée elle aussi (ksocle.confiance)
    assert sorted({a[0] for a in m.alertes}) == ['acces-approuves', 'acces-modifies']
    assert not any('intrus' in a[2] for a in m.alertes if a[0] == 'acces-approuves')
    assert entrer(c, INTRUS, totp=code(m.secret)).status_code == 401 and entrer(c, INTRUS, 'intrus').status_code == 401
    _comptes_ouverts(m, c)
    assert m.adm.acces.oidc_cfg()['emetteur'] == publiee.OIDC['issuer']
    assert {r['expires'] for r in db.q('SELECT expires FROM jeton_vsphere')} == \
        {j['expires'] for j in m.d_avant['jetons'].values() if j['role'] == 'vsphere'}


def test_reset_admin_juste_apres_la_mise_a_jour(avant):
    """Le tout premier geste sur la version neuve est « reset-admin » : ni les comptes d'avant, ni une alerte."""
    m = avant
    assert cli.reset_admin() == 0
    c = m.demarrer()
    assert m.alertes == [] and c.get('/api/v1/setup/status').json()['needs_enrollment'] is True
    assert entrer(c, totp=code(m.secret)).status_code == 401 and creer_admin(m, c, 'admin-neuf').status_code == 200
    # les comptes effacés ne reviennent pas non plus si la machine revient à la version précédente
    assert db.q('SELECT * FROM local_admin') == [] and not (m.var / 'secrets' / 'totp-admin-exemple').exists()


@pytest.mark.parametrize('abime', ["UPDATE api_token SET hash = hash || 'zz'", "UPDATE api_token SET created='x'",
                                   "UPDATE local_admin SET pw_hash='abime'", "UPDATE setting SET value='{pas du json' WHERE key='oidc'",
                                   "UPDATE audit_event SET ts='x'"])
def test_ancienne_table_abimee_apres_la_reprise(m, abime):
    """Machine déjà reprise et scellée ; marque de la reprise effacée et ancienne table abîmée, machine éteinte : le service
    démarre et l'administrateur entre."""
    ancienne(m, False)
    m.demarrer()
    m.eteinte('DROP TRIGGER IF EXISTS audit_no_update;' + abime + ';DROP TABLE socle_reglages;DROP TABLE socle_comptes;DROP TABLE socle_jetons')
    c = m.demarrer()
    _comptes_ouverts(m, c)


@pytest.mark.parametrize('abime', ["UPDATE api_token SET hash = hash || 'zz'", "UPDATE local_admin SET pw_hash='abime'",
                                   "UPDATE setting SET value='{pas du json' WHERE key='oidc'"])
def test_ancienne_table_abimee_avant_la_reprise(m, abime):
    """Base de la 1.9.12 abîmée avant la mise à jour : `reset-admin` rend l'accès dans tous les cas."""
    ancienne(m, False)
    m.eteinte(abime)
    assert cli.reset_admin() == 0
    c = m.demarrer()
    assert creer_admin(m, c, 'admin-neuf').status_code == 200


def test_ancienne_table_abimee_signalee_a_l_image_precedente(m):
    """Première reprise impossible : la version ne se déclare pas prête (l'image précédente revient), rien n'est perdu."""
    ancienne(m, False)
    m.eteinte("UPDATE local_admin SET pw_hash='abime' WHERE username='secours-exemple'")
    with pytest.raises(RepriseErreur):
        m.demarrer(premier=False)
    m.eteinte(("UPDATE local_admin SET pw_hash=? WHERE username='secours-exemple'", (hacher(publiee.MDP_SECOURS),)))
    _comptes_ouverts(m, m.demarrer(premier=False))


def test_oidc_repris_ouvre_une_session(m):
    """Connexion OIDC reprise sans URL publique enregistrée : elle reste active et ouvre une session."""
    ancienne(m, False)
    c = m.demarrer()
    a = m.adm.acces
    assert a.oidc_cfg()['actif'] and c.get('/api/v1/auth/methods').json()['oidc']
    f = FournisseurOIDC.__new__(FournisseurOIDC)
    f.ISS = publiee.OIDC['issuer']
    f.simuler(('/dl-stockage-fc',))
    assert f.connecter(c).get('/api/me').json()['role'] == 'admin'


def test_base_illisible_ecartee(enrolee):
    """README, « Base entière illisible » : base écartée, la machine reprend les comptes de sa copie, sans premier démarrage."""
    m = enrolee
    m.fermer()
    for f in m.var.glob('kstore.db*'):
        f.unlink()
    c = m.demarrer()
    assert entrer(c).status_code == 200 and not m.adm.acces.besoin_enrolement()
