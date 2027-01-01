"""Administration commune (ksocle.admin) dans kstore : assistant de premier démarrage et ses étapes propres (machine,
sauvegarde), Mon compte, connexion Active Directory, compte console, formats d'avant (/api/login/local, /api/me,
/api/access) à côté de ceux du socle, alias /api/v1/*, page À propos sans session, ordre des menus."""
import json
import os
import re

import pytest
from ksocle.admin.acces import verifier_mdp
from ksocle.admin.messages import Refus, texte
from outils_admin import MDP, adm, audit, client, code, compte, connecte, jeton, oublier_codes, utilisateur

from kstore.api import acces, agent, alertes, appbackup, auth, main, majcluster, socle, vsphere

RACINE = os.path.join(os.path.dirname(__file__), '..', '..')
pytestmark = pytest.mark.usefixtures('base_vide')


@pytest.fixture
def moteur(monkeypatch):
    """Moteur root simulé : opérations reçues (console.account, host.set…)."""
    appels = []

    def call(op, args=None, actor='api', timeout=120, **_k):
        appels.append((op, dict(args or {})))
        if op == 'console.account':
            return {'ok': True, 'console': True, 'detail': 'compte console kstore-ops : même mot de passe'}
        return {'ok': True}
    monkeypatch.setattr(agent, 'call', call)
    return appels


def etat(u='kstore-admin'):
    r = adm().stock.lire('SELECT totp_etat, totp_secret FROM socle_comptes WHERE utilisateur=?', (u,))
    return tuple(r[0]) if r else None


def nouveau(c, **k):
    s = c.post('/api/v1/setup/start', json={'code': adm().acces.code_enrolement()}).json()['session']
    return s, c.post('/api/v1/setup/account', json={'session': s, 'username': 'kstore-admin', 'password': MDP,
                                                    'confirmation': MDP, **k})


# ============================================================================================== assistant commun
def test_etapes_selon_le_cas():
    st = client().get('/api/v1/setup/status').json()
    assert st['steps'] == ['code', 'account', 'totp', 'machine', 'sauvegarde', 'access', 'done']
    assert st['admin_user'] == 'kstore-admin' and st['totp_default'] is True and st['local'] is True
    compte()
    st = client().get('/api/v1/setup/status').json()
    assert 'code' not in st['steps'] and st['needs_enrollment'] is False


def test_assistant_sans_totp_compte_et_console(moteur):
    c = client()
    bon = adm().acces.code_enrolement()
    r = c.post('/api/v1/setup/start', json={'code': 'faux'})
    assert r.status_code == 401 and r.json()['key'] == 'enrol.code_faux'
    assert r.json()['detail'] == texte('enrol.code_faux', 'fr', ou=adm().appli.ou_code)
    s = c.post('/api/v1/setup/start', json={'code': bon.lower()}).json()['session']

    def essai(**k):
        return c.post('/api/v1/setup/account', json={'session': s, 'username': 'kstore-admin', 'password': MDP,
                                                     'confirmation': MDP, 'totp': False, **k})
    assert essai(username='Admin').json()['key'] == 'compte.identifiant'
    assert essai(password='court', confirmation='court').json()['key'] == 'compte.mdp_court'
    assert essai(confirmation=MDP + 'x').json()['key'] == 'compte.mdp_differents'
    assert not etat() and essai().status_code == 200
    assert ('console.account', {'password': MDP}) in moteur          # compte console kstore-ops : même mot de passe
    assert adm().acces.lire_secret('enroll-code') == '' and etat() == ('off', None)
    # session ouverte à la fin de l'assistant, une seule fois ; le code de premier accès ne resservira pas
    assert c.post('/api/v1/setup/finish', json={'session': s}).status_code == 200
    me = c.get('/api/v1/me').json()
    assert me['name'] == me['utilisateur'] == 'kstore-admin' and me['totp'] is False and me['method'] == 'local'
    assert client().post('/api/v1/setup/finish', json={'session': s}).status_code == 400
    assert c.post('/api/v1/setup/start', json={'code': bon}).json()['key'] == 'enrol.deja_fait'


def test_assistant_avec_totp_qr_au_bon_identifiant(moteur):
    c = client()
    s, r = nouveau(c, username='adm-stockage')
    r = r.json()
    assert r['qr_svg'].startswith('<svg') and 'adm-stockage' in r['otpauth'] and r['otpauth'].startswith('otpauth://totp/')
    assert etat('adm-stockage') == ('choix', None)                   # rien ne s'ouvre avant le code
    assert c.post('/api/v1/setup/finish', json={'session': s}).json()['key'] == 'auth.totp_requis'
    r2 = c.post('/api/v1/setup/totp', json={'session': s, 'code': '000000'})
    assert r2.status_code == 401 and r2.json()['key'] == 'auth.totp_faux'
    assert c.post('/api/v1/setup/totp', json={'session': s, 'code': code(r['totp_secret'])}).status_code == 200
    assert etat('adm-stockage') == ('on', r['totp_secret'])
    assert c.post('/api/v1/setup/finish', json={'session': s}).status_code == 200
    assert c.get('/api/me').json()['totp'] is True
    assert ('console.account', {'password': MDP}) in moteur


def test_compte_prepare_par_le_fichier():
    """Compte du fichier de configuration ou de l'OVF : double authentification enregistrée à la première connexion."""
    compte(nom='adm-stockage', etat='pending')
    c = client()
    assert c.post('/api/v1/auth/login', json={'username': 'adm-stockage', 'password': 'faux'}).json()['key'] == 'auth.refus'
    r = c.post('/api/v1/auth/login', json={'username': 'adm-stockage', 'password': MDP}).json()
    assert r['etape'] == 'totp_enrolement' and r['qr_svg'] and c.get('/api/me').status_code == 401
    assert c.post('/api/v1/auth/totp', json={'ticket': r['ticket'], 'code': code(r['totp_secret'])}).status_code == 200
    assert etat('adm-stockage')[0] == 'on' and c.get('/api/me').json()['name'] == 'adm-stockage'


def test_etapes_propres_reservees_a_la_session_d_installation(moteur):
    c = client()
    for corps in ({}, {'session': 'faux'}):
        assert c.put('/api/v1/setup/machine', json={**corps, 'hostname': 'k1'}).status_code == 400
        assert c.put('/api/v1/setup/backup', json=corps).status_code == 400
    assert c.get('/api/v1/setup/machine').status_code == 400
    s, r = nouveau(c)                                                # double authentification demandée, pas encore faite
    assert c.put('/api/v1/setup/machine', json={'session': s, 'hostname': 'k1'}).status_code == 401
    assert not [a for a in moteur if a[0] == 'host.set']
    c.post('/api/v1/setup/totp', json={'session': s, 'code': code(r.json()['totp_secret'])})
    assert c.put('/api/v1/setup/machine', json={'session': s, 'hostname': 'k1'}).status_code == 200
    assert [a for a in moteur if a[0] == 'host.set'][0][1]['hostname'] == 'k1'


def test_moteur_absent_compte_cree_quand_meme(monkeypatch):
    def call(*_a, **_k):
        raise agent.AgentError('moteur kstore-agent injoignable')
    monkeypatch.setattr(agent, 'call', call)
    assert nouveau(client(), totp=False)[1].status_code == 200 and etat() == ('off', None)
    a = audit('account.console')
    assert a and 'compte console inchangé' in str(a[0]['detail'])


# ============================================================================================== connexion
def test_connexion_messages_communs():
    sec = compte(True)
    c = client()
    r = c.post('/api/login/local', json={'username': 'kstore-admin', 'password': 'faux', 'totp': ''})
    assert r.status_code == 401 and r.json() == {'detail': texte('auth.refus', 'fr'), 'key': 'auth.refus'}
    r = c.post('/api/login/local', json={'username': 'kstore-admin', 'password': MDP, 'totp': ''})
    assert r.status_code == 401 and r.json()['key'] == 'auth.totp_requis'
    r = c.post('/api/v1/auth/login', json={'username': 'kstore-admin', 'password': MDP, 'totp': ''}).json()
    assert r['etape'] == 'totp' and c.get('/api/me').status_code == 401
    r = c.post('/api/login/local', json={'username': 'kstore-admin', 'password': MDP, 'totp': '000000'})
    assert r.status_code == 401 and r.json()['key'] == 'auth.totp_faux'
    un = code(sec)
    assert c.post('/api/login/local', json={'username': 'kstore-admin', 'password': MDP, 'totp': un}).status_code == 200
    r = client().post('/api/login/local', json={'username': 'kstore-admin', 'password': MDP, 'totp': un})
    assert r.status_code == 401                                      # un code ne sert qu'une fois
    m = c.get('/api/v1/auth/methods').json()
    assert m['local'] and not m['oidc'] and not m['ad']


def test_trop_d_echecs():
    compte()
    c = client()
    for _ in range(5):
        c.post('/api/login/local', json={'username': 'kstore-admin', 'password': 'faux'})
    r = c.post('/api/login/local', json={'username': 'kstore-admin', 'password': MDP})
    assert r.status_code == 429 and r.json()['key'] == 'auth.trop_essais'


# ============================================================================================== Mon compte
def test_mon_compte_changer_le_mot_de_passe(moteur):
    compte()
    c, autre = connecte(), connecte()
    neuf = MDP + '-neuf'
    r = c.post('/api/v1/me/password', json={'current': 'faux', 'password': neuf, 'confirmation': neuf})
    assert r.status_code == 401 and r.json()['key'] == 'compte.mdp_actuel'
    assert c.get('/api/me').status_code == 200                       # la session reste ouverte
    r = c.post('/api/v1/me/password', json={'current': MDP, 'password': neuf, 'confirmation': neuf})
    assert r.status_code == 200 and r.json()['key'] == 'compte.mdp_change'
    assert ('console.account', {'password': neuf}) in moteur
    assert verifier_mdp(neuf, adm().stock.lire('SELECT hash FROM socle_comptes')[0][0])
    assert c.get('/api/me').status_code == 200 and autre.get('/api/me').status_code == 401


def test_mon_compte_activer_puis_desactiver_le_totp():
    compte()
    c = connecte()
    # revue de sécurité 1.9.1 (E1-B2) : activer la double authentification exige la ré-authentification du compte
    assert c.post('/api/v1/me/totp/start').status_code in (400, 401)
    assert c.post('/api/v1/me/totp/enable', json={'code': '000000'}).status_code in (400, 401)
    assert c.post('/api/v1/me/totp/start', json={'password': 'faux'}).status_code == 401
    oublier_codes()
    s = c.post('/api/v1/me/totp/start', json={'password': MDP}).json()
    assert s['qr_svg'].startswith('<svg') and 'kstore-admin' in s['otpauth']
    # le mot de passe est redemandé à chaque étape, même dans une autre session
    assert connecte().post('/api/v1/me/totp/enable', json={'code': code(s['totp_secret'])}).status_code == 401
    assert c.post('/api/v1/me/totp/enable', json={'code': '000000', 'password': MDP}).json()['key'] == 'auth.totp_faux'
    r = c.post('/api/v1/me/totp/enable', json={'code': code(s['totp_secret']), 'password': MDP}).json()
    assert r['key'] == 'totp.active' and etat() == ('on', s['totp_secret'])
    assert c.get('/api/me').json()['totp'] is True
    # désactivation : code valide exigé
    assert c.post('/api/v1/me/totp/disable', json={'code': '', 'password': MDP}).json()['key'] == 'auth.totp_faux'
    oublier_codes()
    r = c.post('/api/v1/me/totp/disable', json={'code': code(s['totp_secret']), 'password': MDP})
    assert r.status_code == 200 and etat() == ('off', None)
    assert len(audit('account.totp_enable')) == 1 and len(audit('account.totp_disable')) == 1


def test_mon_compte_refuse_hors_compte_local(monkeypatch):
    activer_ad(monkeypatch)
    c = connecte(nom='alice', mdp='mdp-alice')
    r = c.post('/api/v1/me/password', json={'current': 'a', 'password': MDP, 'confirmation': MDP})
    assert r.status_code == 400 and r.json()['key'] == 'compte.local_seul'
    h = {'Authorization': f'Bearer {jeton()}'}
    assert client().post('/api/v1/me/password', json={'current': 'a', 'password': MDP}, headers=h).status_code == 403
    assert client().post('/api/v1/me/totp/start', json={'password': MDP}, headers=h).status_code == 403


# ============================================================================================== Active Directory
AD = {'actif': True, 'serveurs': ['ldaps://dc01.exemple.lan:636', 'ldaps://dc02.exemple.lan'], 'base_dn': 'DC=exemple,DC=lan',
      'compte_liaison': 'svc-kstore@exemple.lan', 'mot_de_passe': 'liaison-secrete', 'groupes_admin': ['dl-stockage-fc'],
      'groupes_operateur': ['dl-stockage-rw'], 'groupes_lecture': ['dl-stockage-ro']}


def activer_ad(monkeypatch, groupes=('Domain Users', 'dl-stockage-rw')):
    adm().acces.poser_ad(dict(AD))

    def faux(cfg, user, pw):
        if pw != 'mdp-alice':
            raise Refus(401, 'auth.refus')
        return user.split('\\')[-1].lower(), list(groupes)
    monkeypatch.setattr(adm().acces, 'ad_authentifier', faux)


def test_ad_configuration_validee():
    a = adm().acces
    a.poser_ad(dict(AD))
    c = a.ad_cfg()
    assert c['serveurs'] == ['ldaps://dc01.exemple.lan:636', 'ldaps://dc02.exemple.lan'] and c['verifier_tls'] is True
    assert a.lire_secret('ad-liaison') == 'liaison-secrete' and 'liaison-secrete' not in json.dumps(a.stock.reglage('ad'))
    for mauvais in ({'serveurs': ['http://dc01']}, {'serveurs': ['ldaps://dc01; rm -rf /']}, {'attribut_utilisateur': 'cn'},
                    {'ca_pem': 'pas un certificat'}, {'actif': 'oui'}, {'mot_de_passe': ''}):
        with pytest.raises(Refus):
            a.poser_ad(mauvais)


def test_connexion_ad_role_par_les_groupes(monkeypatch):
    activer_ad(monkeypatch)
    r = client().post('/api/login/local', json={'username': 'EXEMPLE\\alice', 'password': 'faux'})
    assert r.status_code == 401 and r.json()['key'] == 'auth.refus'
    c = connecte(nom='EXEMPLE\\alice', mdp='mdp-alice')
    me = c.get('/api/me').json()
    assert (me['name'], me['role'], me['source'], me['totp'], me['method_label']) == \
        ('alice', 'operator', 'ad', False, 'Active Directory')
    # rôle recalculé à chaque requête depuis le mappage actuel
    adm().acces.poser_ad({'groupes_admin': ['dl-stockage-rw'], 'groupes_operateur': [], 'groupes_lecture': []})
    assert c.get('/api/me').json()['role'] == 'admin'
    # ré-authentification d'une opération destructive : mot de passe de l'annuaire
    u = utilisateur(c)
    auth.require_reauth(u, 'mdp-alice')
    with pytest.raises(Refus) as e:
        auth.require_reauth(u, '123456')
    assert e.value.cle == 'auth.reauth'
    # AD désactivé : sessions AD fermées
    adm().acces.poser_ad({'actif': False})
    assert c.get('/api/me').status_code == 401


def test_connexion_ad_sans_groupe_refusee(monkeypatch):
    activer_ad(monkeypatch, ['Domain Users'])
    r = client().post('/api/login/local', json={'username': 'bob', 'password': 'mdp-alice'})
    assert r.status_code == 403 and r.json()['key'] == 'auth.ad_groupe'


def test_compte_local_prioritaire_sur_ad(monkeypatch):
    compte()
    adm().acces.poser_ad(dict(AD))
    monkeypatch.setattr(adm().acces, 'ad_authentifier', lambda *a: pytest.fail('l\'annuaire ne doit pas être interrogé'))
    connecte()


def test_routes_ad_reservees_admin_et_secret_jamais_relu():
    compte()
    c = connecte()
    assert c.put('/api/v1/access/ad', json=AD).status_code == 401    # ré-authentification exigée (revue 1.9.1)
    r = c.put('/api/v1/access/ad', json={**AD, 'reauth_password': MDP})
    assert r.status_code == 200 and 'liaison-secrete' not in r.text
    a = c.get('/api/access').json()                                  # format d'avant (scripts, kastel)
    assert a['ad']['enabled'] is True and a['ad_secret_set'] is True and 'liaison-secrete' not in str(a)
    assert a['local_admins'][0]['totp'] is False
    r = c.get('/api/v1/access')
    assert r.json()['ad']['actif'] is True and 'liaison-secrete' not in r.text
    assert client().get('/api/v1/auth/methods').json()['ad']
    lecteur = {'Authorization': f'Bearer {jeton("reader")}'}
    assert client().put('/api/v1/access/ad', json=AD, headers=lecteur).status_code == 403


def test_ldap3_construit_le_pool_ldaps():
    pytest.importorskip('ldap3')
    pool = adm().acces._ad_serveurs({'serveurs': ['ldaps://dc01.exemple.lan:636', 'ldap://dc02.exemple.lan'],
                                     'verifier_tls': True, 'ca_pem': ''})
    assert [s.ssl for s in pool.servers] == [True, False] and pool.servers[0].port == 636


# ============================================================================================== /api/v1, À propos
def test_alias_v1():
    assert main.chemin_v1('/api/v1/system') == '/api/host'
    assert main.chemin_v1('/api/v1/system/tls/selfsigned') == '/api/tls/selfsigned'
    # chemins que le socle sert avec un autre format : les scripts (jeton d'API) gardent celui d'avant
    for v1, avant in (('/api/v1/access/tokens/abc', '/api/access/tokens/abc'), ('/api/v1/logs/syslog/test', '/api/syslog/test'),
                      ('/api/v1/audit', '/api/audit')):
        assert main.chemin_v1(v1, jeton=True) == avant and main.chemin_v1(v1) == v1
    assert main.chemin_v1('/api/v1/vsphere/datastores') == '/api/v1/vsphere/datastores'
    assert main.chemin_v1('/api/v1/setup/status') == '/api/v1/setup/status'
    assert main.chemin_v1('/api/v1/systemx') == '/api/v1/systemx'
    assert client().get('/api/v1/audit').status_code == 401            # même protection que la route d'origine


def routes():
    for r in (alertes, vsphere, appbackup, acces, socle, majcluster, main):
        for x in r.router.routes:
            for m in sorted(x.methods - {'HEAD'}):
                yield m, re.sub(r'\{\w+(:path)?\}', '1', x.path)


# sans session, et ce qui les garde
SANS_SESSION = {
    ('GET', '/'): 'page', ('GET', '/api/health'): 'version et moteur', ('GET', '/api/about'): 'à propos',
    ('GET', '/api/v1/about'): 'à propos', ('POST', '/api/login/local'): 'mot de passe',
    ('POST', '/api/repl/appairer'): 'jeton d\'appairage',
    **{(m, f'/api/v1/setup/{x}'): 'session d\'installation' for m, x in (
        ('GET', 'machine'), ('PUT', 'machine'), ('PUT', 'backup'), ('POST', 'appbackup/upload'), ('POST', 'appbackup/test'),
        ('POST', 'appbackup/sftp-key'), ('POST', 'appbackup/list'), ('POST', 'appbackup/fetch'), ('POST', 'appbackup/inspect'), ('POST', 'appbackup/restore'),
        ('GET', 'appbackup/report'))},              # report : date et résultat seulement, l'interface redémarre
}


@pytest.fixture
def sans_moteur(monkeypatch):
    def refuse(op, *a, **k):
        raise agent.AgentError('moteur appelé')
    monkeypatch.setattr(agent, 'call', refuse)


def test_toute_route_de_kstore_exige_une_session(sans_moteur):
    """Les routes de kstore contrôlent elles-mêmes le rôle (Administration.propre) : aucune ne peut l'oublier."""
    compte()
    c, vues = client(raise_server_exceptions=False), set()
    for m, chemin in routes():
        code_ = c.request(m, chemin, **({} if m == 'GET' else {'json': {}})).status_code
        if (m, chemin) in SANS_SESSION:
            vues.add((m, chemin))
            assert '/setup/' not in chemin or chemin.endswith('/report') or code_ in (400, 401, 404, 409, 422), (m, chemin, code_)
        else:
            assert code_ == 401, (m, chemin, code_)
    assert vues == set(SANS_SESSION)


def test_un_lecteur_ne_change_rien(sans_moteur):
    """Écritures ouvertes à un jeton de lecture : contrôles sans effet seulement."""
    h = {'Authorization': f'Bearer {jeton("reader")}'}
    c, ouvertes = client(raise_server_exceptions=False), set()
    for m, chemin in routes():
        if m != 'GET' and (m, chemin) not in SANS_SESSION and c.request(m, chemin, json={}, headers=h).status_code != 403:
            ouvertes.add((m, chemin))
    assert ouvertes == LECTEUR


LECTEUR = {('POST', '/api/logout')}


def test_a_propos_par_v1_sans_session():
    r = client().get('/api/v1/about')
    assert r.status_code == 200 and r.json()['session'] is False


def test_sauvegarde_garde_le_compte_sans_totp(monkeypatch):
    """Configuration de la machine (page Système) : comptes, rôles et état de la double authentification compris."""
    from kstore.api import backup
    from kstore.schema import DesiredState
    monkeypatch.setattr(agent, 'call', lambda op, *a, **k: {})
    compte()
    sec = compte(True, 'adm-secours', 'operator')
    d = backup.export('phrase-de-passe-12', DesiredState().model_dump())
    assert 'scrypt$' not in json.dumps(d) and sec not in json.dumps(d)
    adm().stock.ecrire('DELETE FROM socle_comptes')
    backup.restore(backup.load(d, 'phrase-de-passe-12'))
    assert etat() == ('off', None) and etat('adm-secours') == ('on', sec)
    assert dict(adm().stock.lire('SELECT utilisateur, role FROM socle_comptes')) == {'kstore-admin': 'admin',
                                                                                     'adm-secours': 'operator'}


# ============================================================================================== interface
def lire(*p):
    with open(os.path.join(RACINE, *p), encoding='utf-8') as f:
        return f.read()


def test_ordre_des_menus_administration():
    """Entrées de kstore dans le groupe Administration de la coquille commune, chacune placée devant une entrée commune."""
    js = lire('kstore', 'api', 'static', 'app.js')
    r = re.findall(r"\{ key: '(\w+)', label: '[^']*(?:\\'[^']*)*', icon: '[\w-]+', group: 'Administration'([^}]*)\}", js)
    assert [(k, re.search(r"avant: '(\w+)'", x)[1] if 'avant' in x else None) for k, x in r] == [
        ('machine', 'setup'), ('system', 'security'), ('updates', 'security'), ('immuable', 'security'), ('config', 'alerts'),
        ('appbackup', 'alerts'), ('hardware', None)]
    # le menu de l'utilisateur, l'assistant et les écrans communs viennent de ksocle : aucun reste maison
    for reste in ('function userMenu', 'K.about = ', 'function topbar', 'K.onglets = ', "'#/login'"):
        assert reste not in js, reste
    assert 'coquille({' in js


def test_assistant_etapes_de_kstore():
    """Code, compte, double authentification et accès centralisé sont ceux de ksocle ; kstore ajoute Machine et Sauvegarde
    (jamais nommée « backup », nom pris par ksocle) et la restauration d'un .kbak."""
    js = lire('kstore', 'api', 'static', 'pages', 'administration.js')
    assert 'K.etapesInstallation' in js and 'K.restaurerInstallation' in js
    assert "id: 'machine'" in js and "id: 'sauvegarde'" in js and "id: 'backup'" not in js
    assert 'Garder ces valeurs' in js


def test_banniere_compte_qui_n_a_pas_fini_l_assistant():
    """Assistant quitté avant le choix de la double authentification : annoncé comme un compte à finir, comme celui du fichier."""
    from kstore import administration
    for e in ('choix', 'pending'):
        compte(nom='adm-stockage', etat=e)
        assert administration.en_attente(adm().stock) == 'adm-stockage'
    compte(nom='adm-stockage', etat='off')
    assert administration.en_attente(adm().stock) is None


def test_fichiers_de_plus_de_1_mio(moteur):
    """ksocle refuse un corps de plus de 1 Mio, sauf sur les routes déclarées."""
    import os
    compte()
    c = connecte()
    gros = b'KBAK1' + os.urandom(3 << 20)
    for route, champ in (('/api/v1/appbackup/upload', 'file'), ('/api/v1/setup/appbackup/upload', 'file'), ('/api/updates/kstore/upload', 'file'),
                         ('/api/socle/maj/envoi', 'files')):
        r = c.post(route, files={champ: ('x.bin', gros)}, data={'session': 'x'})
        assert r.status_code in (400, 401, 403, 404, 409), (route, r.status_code, r.text[:200])
    for route in ('/api/config/import', '/api/config/file/preview', '/api/config/file/apply'):
        r = c.post(route, json={'text': '# commentaire\n' * 100_000})
        assert r.status_code in (400, 401, 422), (route, r.status_code, r.text[:200])
    assert c.post('/api/login/local', json={'username': 'x' * (2 << 20)}).status_code == 413
