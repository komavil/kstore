"""Reprise des accès d'un .kbak (page HA, 1.9.3, kstore/api/acces.py) : un nœud qui rejoint un cluster reprend les
comptes, la double authentification, les jetons d'API et la connexion Keycloak d'un ancien nœud du même cluster, et
rien d'autre. Aperçu sans écriture ni secret ; application limitée aux tables et secrets visés ; jeton d'origine
utilisable après reprise ; ré-authentification interactive exigée ; garde-fou du cluster ; fichiers refusés. L'ancien
nœud est une machine en 1.9.12 (base écrite par son code, publiee_1_9_12) ou déjà en administration commune."""
import hashlib
import json
import os
import socket
import sqlite3
import stat
import threading
import time

import publiee_1_9_12 as publiee
import pytest
from fastapi.testclient import TestClient
from ksocle.admin.acces import hacher, totp_nouveau
from outils_admin import adm, audit, client, code, compte, connecte, jeton, ligne, oublier_codes

from kstore import __version__, administration
from kstore import appbackup as kb
from kstore.agent import appbackup as agent_ab
from kstore.agent.plan import PlanError
from kstore.api import acces, agent, db, main

PHRASE = 'phrase-de-passe-exemple'
MDP_SRC = 'motdepasse-source-12'
MDP_DST = 'motdepasse-cible-345'
CLE_HA = 'cle-partagee-du-cluster-exemple'
FICHIER = 'incoming/upload-0123456789abcdef.kbak'
HA_SRC = {'enabled': True, 'cluster': 'cl-test', 'node': 'kstore-01a', 'peer': 'kstore-01b', 'role': 'active',
          'mode': 'ap'}
OIDC = {'enabled': True, 'issuer': 'https://sso.exemple.lab/realms/lab', 'client_id': 'kstore',
        'groups_claim': 'groups', 'username_claim': 'preferred_username', 'scopes': 'openid profile email',
        'roles': {'admin': ['dl-stockage-fc'], 'operator': [], 'reader': ['dl-stockage-ro']}, 'public_url': ''}
SECRET_OIDC = 'secret-client-oidc-exemple'


def _utiliser(racine):
    """Base, secrets et administration sous <racine>/var/lib/kstore (une « machine » de test)."""
    administration.fermer()
    var = os.path.join(racine, 'var/lib/kstore')
    os.makedirs(var, exist_ok=True)
    db.VAR, db.DB, db.SECRETS = var, f'{var}/kstore.db', f'{var}/secrets'
    main._app = None
    adm()


def _ecrire(racine, rel, txt, mode=0o600):
    p = os.path.join(racine, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w') as f:
        f.write(txt)
    os.chmod(p, mode)
    return p


def _source_1_9_12(src):
    d = publiee.ouvrir(os.path.join(src, 'var/lib/kstore'))
    sec = publiee.admin('kstore-admin', MDP_SRC, cree=1000)
    publiee.admin('adm-secours', 'motdepasse-secours-12', totp=False, cree=1000)
    j = publiee.auth.token_create('vcenter', 'admin', 90, 'kstore-admin (admin)')
    publiee.auth.token_create('commun', 'reader', 30, 'kstore-admin (admin)')
    d.set_setting('oidc', OIDC)
    d.write_secret('oidc-client-secret', SECRET_OIDC)
    d.audit('ancien', '-', 'ancien.op', 'x')
    d.write_secret('ad-bind-password', 'mdp-ad-ancien')
    return sec, j, d, publiee.fermer


def _source_commune(src):
    _utiliser(src)
    sec = compte(True, 'kstore-admin', mdp=MDP_SRC)
    compte(False, 'adm-secours', mdp='motdepasse-secours-12')
    db.x('UPDATE socle_comptes SET cree=1000')
    j = jeton('admin', 'vcenter')
    jeton('reader', 'commun')
    administration.poser_oidc_fichier(adm(), OIDC, SECRET_OIDC)
    db.audit('ancien', '-', 'ancien.op', 'x')
    adm().acces.ecrire_secret('ad-liaison', 'mdp-ad-ancien')
    return sec, j, db, administration.fermer


DEUX = pytest.mark.parametrize('source', ['1.9.12', 'commune'], indirect=True)


@pytest.fixture
def source(request):
    """Version de l'ancien nœud : publiée, ou les deux pour les tests marqués DEUX."""
    return getattr(request, 'param', '1.9.12')


@pytest.fixture
def banc(tmp_path, monkeypatch, base_vide, source):
    """Ancien nœud (src) sauvegardé en .kbak, nouveau nœud (dst) qui a rejoint le même cluster ; le moteur root est
    la vraie fonction agent appbackup.acces (sur les dossiers du banc)."""
    src, dst = str(tmp_path / 'src'), str(tmp_path / 'dst')
    # ---- ancien nœud
    sec_src, jeton_src, d, fermer = (_source_1_9_12 if source == '1.9.12' else _source_commune)(src)
    d.set_setting('updates', {'source': 'ancien'})
    d.add_revision('ancien', 'état de l\'ancien nœud', {'volumes': ['ancien']}, {}, {}, 'applied')
    d.write_secret('session.key', 'cle-de-session-ancienne')
    _ecrire(src, 'etc/kstore/ha.key', CLE_HA + '\n', 0o640)
    fermer()
    data, _m = kb.creer(PHRASE, src, {'version': __version__, 'host': 'kstore-01a'}, {'ha': HA_SRC})
    # ---- nouveau nœud
    _utiliser(dst)
    sec_dst = compte(True, 'kstore-admin', mdp=MDP_DST)
    jeton('reader', 'local')
    db.set_setting('updates', {'source': 'nouveau'})
    db.add_revision('nouveau', 'état du nouveau nœud', {'volumes': ['nouveau']}, {}, {}, 'applied')
    db.audit('nouveau', '-', 'nouveau.op', 'y')
    cle_dst = _ecrire(dst, 'etc/kstore/ha.key', CLE_HA + '\n', 0o640)
    ab = os.path.join(db.VAR, 'appbackup')
    p = _ecrire(dst, 'var/lib/kstore/appbackup/' + FICHIER, '', 0o640)
    with open(p, 'wb') as f:
        f.write(data)
    ici = {'ha': dict(HA_SRC, node='kstore-01b', peer='kstore-01a', role='passive')}
    monkeypatch.setattr(agent_ab, 'LOCAL', ab)
    monkeypatch.setattr(agent_ab, 'HA_CLE', cle_dst)
    monkeypatch.setattr(agent_ab, '_ha', lambda: ici['ha'])
    appels = []

    def call(op, args=None, actor='api', timeout=120, **_k):
        appels.append((op, dict(args or {})))
        if op != 'appbackup.acces':
            return {}
        try:
            # passage par le socket simulé : sérialisation JSON comme le vrai moteur
            return json.loads(json.dumps(agent_ab.acces(dict(args or {}))))
        except PlanError as e:
            raise agent.AgentError(str(e), 'plan')
    monkeypatch.setattr(agent, 'call', call)
    yield {'src': src, 'dst': dst, 'jeton': jeton_src, 'sec_src': sec_src, 'sec_dst': sec_dst, 'data': data, 'version': source,
           'kbak': p, 'ici': ici, 'appels': appels}
    publiee.fermer()


def _entrer(sec=None, nom='kstore-admin', mdp=MDP_DST):
    """Navigateur connecté à ce nœud."""
    return connecte(sec, nom, mdp)


def _qui(j):
    """Identité donnée par ce jeton sur ce nœud, ou None."""
    return adm().acces._par_jeton(j)


HOTE = socket.gethostname()


def _apercu(c, phrase=PHRASE):
    r = c.post('/api/v1/ha/acces/apercu', json={'file': FICHIER, 'passphrase': phrase})
    assert r.status_code == 200, r.text
    return r.json()


def _elements(ap):
    a = ap['acces']
    return a['comptes'] + a['jetons'] + ([a['oidc']] if a.get('oidc') else [])


def _tout(ap):
    """Tous les éléments sélectionnables, cochés un par un."""
    return [x['cle'] for x in _elements(ap) if x['effet']['selectionnable']]


def _appliquer(c, banc, ap, choix=None, **extra):
    b = {'file': FICHIER, 'passphrase': PHRASE, 'confirm': HOTE, 'totp': MDP_DST,
         'sha256': ap['sha256'] if ap else hashlib.sha256(open(banc['kbak'], 'rb').read()).hexdigest(),
         'choix': (_tout(ap) if ap else []) if choix is None else choix}
    b.update(extra)
    return c.post('/api/v1/ha/acces/appliquer', json=b)


def _photo():
    """Tout ce qui ne doit pas bouger : révisions, audit, réglages autres que les accès, secrets autres."""
    a = adm().acces
    return {'rev': db.q('SELECT * FROM revision ORDER BY id'),
            'audit': db.q('SELECT id, acteur, action FROM socle_audit ORDER BY id'),
            'set': (db.all_settings(), {r['cle']: r['valeur'] for r in db.q("SELECT cle, valeur FROM socle_reglages WHERE cle!='oidc'")}),
            'session': db.read_secret('session.key'), 'ad': a.lire_secret('ad-liaison')}


def _acces_ici():
    return [db.q(f'SELECT * FROM {t} ORDER BY 1') for t in ('socle_comptes', 'socle_jetons', 'jeton_vsphere')]


def _noms():
    return {x['nom'] for x in db.q('SELECT nom FROM socle_jetons')}


# ============================================================================================== extraction pure
@DEUX
def test_extraction_seulement_les_acces(banc):
    o = kb.ouvrir(banc['data'], PHRASE, __version__)
    d = kb.acces_extraire(o)
    assert sorted(c['username'] for c in d['comptes']) == ['adm-secours', 'kstore-admin']
    k = {c['username']: c for c in d['comptes']}
    assert k['kstore-admin']['totp_secret'] == banc['sec_src'] and not k['kstore-admin']['totp_off']
    assert k['adm-secours']['totp_off'] and k['adm-secours']['totp_secret'] is None
    assert {j['name'] for j in d['jetons']} == {'vcenter', 'commun'}
    assert d['oidc']['issuer'] == OIDC['issuer'] and d['oidc_secret'] == SECRET_OIDC
    pub = json.dumps(kb.acces_public(d))
    for s in (banc['sec_src'], SECRET_OIDC, 'scrypt$') + tuple(j['hash'] for j in d['jetons']):
        assert s not in pub


# ============================================================================================== aperçu
@DEUX
def test_apercu_sans_ecriture_ni_secret(banc):
    c = _entrer(banc['sec_dst'])
    avant = (_photo(), _acces_ici())
    r = c.post('/api/v1/ha/acces/apercu', json={'file': FICHIER, 'passphrase': PHRASE})
    assert r.status_code == 200, r.text
    a = r.json()
    assert a['header']['host'] == 'kstore-01a' and a['source_ha']['cluster'] == 'cl-test'
    assert a['source_ha']['node'] == 'kstore-01a' and a['local_ha']['node'] == 'kstore-01b'
    comptes = {x['username']: x for x in a['acces']['comptes']}
    assert comptes['kstore-admin']['totp'] is True and comptes['adm-secours']['totp'] is False
    assert {j['name'] for j in a['acces']['jetons']} == {'vcenter', 'commun'}
    assert a['acces']['oidc']['secret_set'] is True and a['acces']['oidc']['client_id'] == 'kstore'
    e = a['effets']
    assert e['comptes_remplaces'] == ['kstore-admin'] and e['comptes_ajoutes'] == ['adm-secours']
    assert e['jetons_gardes'] == ['local'] and e['jetons_ajoutes'] == 2 and e['oidc'] == 'ajoute'
    assert 'journal d\'audit' in a['non_repris'] and 'réseau' in a['non_repris']
    brut = r.text
    src_db = sqlite3.connect(os.path.join(banc['src'], 'var/lib/kstore/kstore.db'))
    t = [('hash', 'api_token'), ('pw_hash', 'local_admin')] if banc['version'] == '1.9.12' else \
        [('empreinte', 'socle_jetons'), ('hash', 'socle_comptes')]
    hashes = [x[0] for col, table in t for x in src_db.execute(f'SELECT {col} FROM {table}')]
    src_db.close()
    assert len(hashes) == 4
    for s in [banc['sec_src'], SECRET_OIDC, PHRASE, CLE_HA, 'scrypt$'] + hashes:
        assert s not in brut, s
    assert (_photo(), _acces_ici()) == avant
    assert os.path.exists(banc['kbak'])                            # fichier gardé jusqu'à l'application
    assert all(a.get('complet') is False for op, a in banc['appels'] if op == 'appbackup.acces')


# ============================================================================================== application
@DEUX
def test_application_limitee_aux_acces_et_jeton_utilisable(banc):
    c = _entrer(banc['sec_dst'])
    avant = _photo()
    assert c.get('/api/dashboard', headers={'authorization': 'Bearer ' + banc['jeton']}).status_code == 401
    ap = _apercu(c)
    r = _appliquer(c, banc, ap)
    assert r.status_code == 200, r.text
    res = r.json()
    assert res['comptes'] == 2 and res['jetons'] == 2 and res['oidc'] is True
    assert res['comptes_remplaces'] == ['kstore-admin'] and res['reconnexion'] is True and res['node'] == 'kstore-01a'
    # rien d'autre n'a bougé (sauf l'entrée d'audit ajoutée à la suite)
    apres = _photo()
    assert apres['rev'] == avant['rev'] and apres['set'] == avant['set']
    assert apres['session'] == avant['session'] != 'cle-de-session-ancienne' and not apres['ad']
    assert apres['audit'][:len(avant['audit'])] == avant['audit']
    nouveaux = apres['audit'][len(avant['audit']):]
    assert [x['action'] for x in nouveaux] == ['acces.reprise']
    assert not audit('ancien.op')
    assert db.audit_verify()['ok']
    # accès repris
    a = adm().acces
    assert ligne('kstore-admin')['totp_secret'] == banc['sec_src']
    assert ligne('adm-secours')['totp_etat'] == 'off' and not ligne('adm-secours')['totp_secret']
    assert a.oidc_cfg()['emetteur'] == OIDC['issuer'] and a.lire_secret('oidc-client-secret') == SECRET_OIDC
    assert a.oidc_cfg()['groupes_admin'] == ['dl-stockage-fc'] and a.oidc_cfg()['groupes_lecture'] == ['dl-stockage-ro']
    assert _noms() == {'vcenter', 'commun', 'local'}
    # fichier reçu effacé
    assert not os.path.exists(banc['kbak'])
    # le jeton créé sur l'ancien nœud s'authentifie ici
    robot = TestClient(main.app, base_url='https://testserver')
    assert robot.get('/api/dashboard', headers={'authorization': 'Bearer ' + banc['jeton']}).status_code != 401
    assert _qui(banc['jeton']).role == 'admin'
    # la session ouverte avec l'ancien compte de ce nœud est fermée ; le compte de l'ancien nœud se connecte
    assert c.get('/api/me').status_code == 401
    with pytest.raises(AssertionError):
        _entrer(banc['sec_src'], mdp=MDP_DST)              # ancien mot de passe de ce nœud
    oublier_codes()
    assert _entrer(banc['sec_src'], mdp=MDP_SRC).get('/api/me').json()['name'] == 'kstore-admin'


@DEUX
def test_audit_sans_secret(banc):
    c = _entrer(banc['sec_dst'])
    r = _appliquer(c, banc, _apercu(c))
    assert r.status_code == 200
    ligne = audit('acces.reprise')[0]
    d = json.loads(ligne['detail'])
    assert d['noeud_source'] == 'kstore-01a' and d['cluster'] == 'cl-test'
    assert sorted(d['comptes']) == ['adm-secours', 'kstore-admin'] and sorted(d['jetons']) == ['commun', 'vcenter']
    assert d['oidc'] is True and d['emetteur'] == OIDC['issuer'] and d['age_jours'] == 0
    assert ligne['object'] == 'kstore-01a'
    brut = json.dumps(ligne)
    for s in (PHRASE, banc['sec_src'], SECRET_OIDC, CLE_HA, 'scrypt$', banc['jeton'].split('_', 2)[2]):
        assert s not in brut and s not in r.text


# ============================================================================================== refus
def test_refus_sans_reauthentification_ni_confirmation(banc):
    c = _entrer(banc['sec_dst'])
    b = {'file': FICHIER, 'passphrase': PHRASE}
    assert c.post('/api/v1/ha/acces/appliquer', json=b).status_code == 400       # nom de la machine
    r = c.post('/api/v1/ha/acces/appliquer', json=dict(b, confirm=__import__('socket').gethostname()))
    assert r.status_code == 401 and r.json()['key'] == 'auth.reauth_mdp'
    r = c.post('/api/v1/ha/acces/appliquer',
               json=dict(b, confirm=__import__('socket').gethostname(), totp='000000'))
    assert r.status_code == 401
    assert not [x for x in banc['appels'] if x[0] == 'appbackup.acces']
    assert len(db.q('SELECT 1 FROM socle_jetons')) == 1


def test_refus_par_jeton_d_api(banc):
    _jeton_local = jeton('admin', 'robot')
    c = TestClient(main.app, base_url='https://testserver')
    c.headers['authorization'] = 'Bearer ' + _jeton_local
    r = c.post('/api/v1/ha/acces/appliquer', json={
        'file': FICHIER, 'passphrase': PHRASE, 'confirm': __import__('socket').gethostname()})
    assert r.status_code == 403 and r.json()['key'] == 'auth.jeton_refuse'
    assert not [x for x in banc['appels'] if x[0] == 'appbackup.acces']


def test_refus_lecteur(banc):
    tok = jeton('reader', 'lecteur')
    c = TestClient(main.app, base_url='https://testserver')
    r = c.post('/api/v1/ha/acces/apercu', headers={'authorization': 'Bearer ' + tok},
               json={'file': FICHIER, 'passphrase': PHRASE})
    assert r.status_code == 403
    assert client().post('/api/v1/ha/acces/apercu', json={'file': FICHIER}).status_code == 401


@pytest.mark.parametrize('cas', ['autre_nom', 'autre_cle', 'hors_cluster_ici', 'hors_cluster_source'])
def test_refus_cluster_different(banc, cas):
    if cas == 'autre_nom':
        banc['ici']['ha'] = dict(banc['ici']['ha'], cluster='cl-autre')
    elif cas == 'autre_cle':
        with open(agent_ab.HA_CLE, 'w') as f:
            f.write('une-autre-cle\n')
    elif cas == 'hors_cluster_ici':
        banc['ici']['ha'] = {'enabled': False}
    else:
        data, _m = kb.creer(PHRASE, banc['src'], {'version': __version__, 'host': 'kstore-01a'},
                            {'ha': {'enabled': False}})
        with open(banc['kbak'], 'wb') as f:
            f.write(data)
    c = _entrer(banc['sec_dst'])
    avant = _acces_ici()
    r = c.post('/api/v1/ha/acces/apercu', json={'file': FICHIER, 'passphrase': PHRASE})
    assert r.status_code == 400
    attendu = {'autre_nom': 'ce nœud appartient au cluster cl-autre', 'autre_cle': 'clé du cluster différente',
               'hors_cluster_ici': 'membre d\'aucun cluster', 'hors_cluster_source': 'machine hors cluster'}[cas]
    assert attendu in r.json()['detail']
    r = _appliquer(c, banc, None, choix=['jeton:x'])
    assert r.status_code == 400 and attendu in r.json()['detail']
    assert _acces_ici() == avant
    assert [x for x in audit('acces.reprise') if x['result'] == 'refused']
    assert CLE_HA not in r.text


def test_refus_mauvaise_phrase(banc):
    c = _entrer(banc['sec_dst'])
    r = c.post('/api/v1/ha/acces/apercu', json={'file': FICHIER, 'passphrase': 'pas-la-bonne-phrase'})
    assert r.status_code == 400
    assert 'pas-la-bonne-phrase' not in json.dumps(db.audit_lignes(1000))


def test_refus_fichier_mal_forme_ou_hors_incoming(banc):
    c = _entrer(banc['sec_dst'])
    with open(banc['kbak'], 'wb') as f:
        f.write(b'KBAK1\n{pas du json}\n' + os.urandom(64))
    r = c.post('/api/v1/ha/acces/apercu', json={'file': FICHIER, 'passphrase': PHRASE})
    assert r.status_code == 400
    for f in ('local/kstore-x-20261227-020000-v1.9.2.kbak', 'incoming/../../kstore.db', '/etc/kstore/ha.key', ''):
        r = c.post('/api/v1/ha/acces/apercu', json={'file': f, 'passphrase': PHRASE})
        assert r.status_code == 400, f


@DEUX
def test_refus_base_forgee(banc, tmp_path):
    """Base de la sauvegarde forgée (empreinte de mot de passe hors format, identifiant qui sort du dossier des
    secrets) : refusée avant toute écriture."""
    _refaire(banc, lambda s: s.execute(
        "INSERT INTO local_admin(username, pw_hash, created) VALUES('../../etc/passwd', 'x', 1)" if banc['version'] == '1.9.12' else
        "INSERT INTO socle_comptes(utilisateur, hash, role, totp_etat, cree) VALUES('../../etc/passwd', 'x', 'admin', 'off', 1)"))
    c = _entrer(banc['sec_dst'])
    r = c.post('/api/v1/ha/acces/apercu', json={'file': FICHIER, 'passphrase': PHRASE})
    assert r.status_code == 400 and 'identifiant' in r.json()['detail']


def test_abandon_efface_le_fichier(banc):
    c = _entrer(banc['sec_dst'])
    _apercu(c)
    assert c.post('/api/v1/ha/acces/abandon', json={'file': FICHIER}).status_code == 200
    assert not os.path.exists(banc['kbak'])
    acces.effacer('incoming/../kstore.db')                         # chemin refusé : rien n'est effacé
    assert os.path.exists(db.DB)


# ============================================================================================== revue de sécurité 1.9.3
def _refaire(banc, modif=None, entete=None, ha=HA_SRC):
    """Modifie la base de l'ancien nœud (modif(conn sqlite)), refabrique le .kbak et le dépose dans incoming."""
    administration.fermer()
    if modif:
        s = sqlite3.connect(os.path.join(banc['src'], 'var/lib/kstore/kstore.db'))
        modif(s)
        s.commit()
        s.close()
    data, _m = kb.creer(PHRASE, banc['src'], dict({'version': __version__, 'host': 'kstore-01a'}, **(entete or {})),
                        {'ha': ha})
    _utiliser(banc['dst'])
    with open(banc['kbak'], 'wb') as f:
        f.write(data)
    return data


def test_choix_explicite_rien_de_coche_par_defaut(banc):
    """S1-4/S3-1 : un jeton absent de ce nœud (peut-être révoqué) ou un compte absent n'est repris que coché ; un
    homonyme créé ou utilisé ici après la sauvegarde n'est pas coché ; seul ce qui est choisi est écrit."""
    c = _entrer(banc['sec_dst'])
    ap = _apercu(c)
    assert ap['age_jours'] == 0 and ap['ancien'] is False and len(ap['sha256']) == 64
    eff = {x['cle']: x['effet'] for x in _elements(ap)}
    assert eff['compte:kstore-admin']['etat'] == 'plus_ancien'       # connecté ici après la sauvegarde
    assert eff['compte:adm-secours']['etat'] == 'absent' and not eff['compte:adm-secours']['coche']
    assert all(e['etat'] == 'absent' and not e['coche'] for k, e in eff.items() if k.startswith('jeton:'))
    assert eff['oidc']['coche'] is False and ap['choix_defaut'] == []
    vc = next(j['cle'] for j in ap['acces']['jetons'] if j['name'] == 'vcenter')
    assert _appliquer(c, banc, ap, choix=[]).status_code == 400
    assert _appliquer(c, banc, ap, choix=['jeton:inconnu']).status_code == 400
    r = _appliquer(c, banc, ap, choix=[vc])
    assert r.status_code == 200, r.text
    assert r.json()['noms_jetons'] == ['vcenter'] and r.json()['comptes'] == 0 and r.json()['reconnexion'] is False
    assert _noms() == {'vcenter', 'local'}
    assert ligne('kstore-admin')['totp_secret'] == banc['sec_dst'] and adm().acces.oidc_cfg()['emetteur'] == ''
    assert not ligne('adm-secours')
    assert _qui(banc['jeton']).role == 'admin'
    d = json.loads(audit('acces.reprise')[0]['detail'])
    assert d['jetons'] == ['vcenter'] and d['comptes'] == []


def test_homonyme_plus_recent_jamais_coche(banc):
    """Compte homonyme créé et jamais utilisé ici avant la sauvegarde : « plus récent » mais jamais coché d'avance (un
    mot de passe changé ici ne laisse aucune date : contre-revue 1.9.3)."""
    _refaire(banc)
    c = _entrer(banc['sec_dst'])
    db.x("UPDATE socle_comptes SET cree=1, derniere=1 WHERE utilisateur='kstore-admin'")
    ap = _apercu(c)
    assert ap['choix_defaut'] == []
    x = next(x for x in ap['acces']['comptes'] if x['username'] == 'kstore-admin')
    assert x['effet'] == {'etat': 'plus_recent', 'coche': False, 'selectionnable': True}


@DEUX
def test_jeton_expire_jamais_repris(banc):
    _refaire(banc, lambda s: s.execute("UPDATE api_token SET created=?, expires=? WHERE name='commun'" if banc['version'] == '1.9.12' else
                                       "UPDATE socle_jetons SET cree=?, expire=? WHERE nom='commun'",
                                       (int(time.time()) - 40 * 86400, int(time.time()) - 86400)))
    c = _entrer(banc['sec_dst'])
    ap = _apercu(c)
    j = next(x for x in ap['acces']['jetons'] if x['name'] == 'commun')
    assert j['expire'] and j['effet'] == {'etat': 'expire', 'coche': False, 'selectionnable': False}
    r = _appliquer(c, banc, ap, choix=[j['cle']])
    assert r.status_code == 400 and 'expiré' in r.json()['detail']


def test_sauvegarde_ancienne_confirmation_explicite(banc):
    vieux = kb.maintenant_iso(time.time() - 45 * 86400)
    _refaire(banc, entete={'created': vieux})
    c = _entrer(banc['sec_dst'])
    ap = _apercu(c)
    assert ap['age_jours'] == 45 and ap['ancien'] is True and ap['age_max'] == 30
    r = _appliquer(c, banc, ap, choix=['oidc'])
    assert r.status_code == 400 and '30 jours' in r.json()['detail']
    r = _appliquer(c, banc, ap, choix=['oidc'], ancien_confirme=True)
    assert r.status_code == 200, r.text


def test_fichier_remplace_entre_apercu_et_application(banc):
    """S3-7 : l'empreinte SHA-256 rendue par l'aperçu est exigée et revérifiée."""
    c = _entrer(banc['sec_dst'])
    ap = _apercu(c)
    r = _appliquer(c, banc, ap, sha256='0' * 64)
    assert r.status_code == 400 and 'modifié' in r.json()['detail']
    _refaire(banc)                                                       # autre fichier, même nom
    r = _appliquer(c, banc, ap)
    assert r.status_code == 400 and 'modifié' in r.json()['detail']
    assert len(db.q('SELECT 1 FROM socle_jetons')) == 1


def test_apercu_refuse_par_jeton_et_limite(banc):
    """S1-9 / S3-5 : aperçu en session interactive seulement ; 5 échecs en 5 min → 429, refus audités."""
    tok = jeton('admin', 'robot')
    c = TestClient(main.app, base_url='https://testserver')
    r = c.post('/api/v1/ha/acces/apercu', headers={'authorization': 'Bearer ' + tok},
               json={'file': FICHIER, 'passphrase': PHRASE})
    assert r.status_code == 403 and r.json()['key'] == 'auth.jeton_refuse'
    c = _entrer(banc['sec_dst'])
    codes = [c.post('/api/v1/ha/acces/apercu', json={'file': FICHIER, 'passphrase': f'faux-{i}'})
             .status_code for i in range(7)]
    assert codes[:5] == [400] * 5 and codes[5:] == [429, 429]
    assert len([x for x in audit('acces.reprise.apercu') if x['result'] == 'refused']) == 5


def test_un_seul_apercu_et_une_seule_application(banc):
    c = _entrer(banc['sec_dst'])
    ap = _apercu(c)
    with acces._APERCU:
        assert c.post('/api/v1/ha/acces/apercu', json={'file': FICHIER, 'passphrase': PHRASE}).status_code == 409
    with acces._APPLICATION:
        assert _appliquer(c, banc, ap).status_code == 409


@DEUX
def test_deux_applications_ne_se_melangent_pas(banc):
    """S1-11 : base ET secrets écrits sous le même verrou (l'ordre forcé de l'essai d'attaque ne mélange plus)."""
    o = kb.ouvrir(banc['data'], PHRASE, __version__)
    a = kb.acces_extraire(o)
    b = json.loads(json.dumps(a))
    a['comptes'] = [x for x in a['comptes'] if x['username'] == 'kstore-admin']
    b['comptes'] = [x for x in b['comptes'] if x['username'] == 'kstore-admin']
    b['comptes'][0]['pw_hash'], b['comptes'][0]['totp_secret'] = hacher('mdp-de-b-1234'), totp_nouveau()
    a['oidc_secret'], b['oidc_secret'] = 'secret-de-a', 'secret-de-b'
    x = adm().acces
    orig, ev = x.ecrire_secret, threading.Event()

    def ecrire(nom, v):
        if threading.current_thread().name == 'A' and not ev.is_set():
            ev.set()
            time.sleep(0.5)                                              # B tente d'écrire pendant ce temps
        return orig(nom, v)
    x.ecrire_secret = ecrire
    ta = threading.Thread(target=acces.appliquer_acces, args=(a,), name='A')
    ta.start()
    ev.wait(5)
    acces.appliquer_acces(b)
    ta.join()
    fin = ligne('kstore-admin')
    assert (fin['hash'], fin['totp_secret']) == (b['comptes'][0]['pw_hash'], b['comptes'][0]['totp_secret'])
    assert x.lire_secret('oidc-client-secret') == 'secret-de-b'


def test_abandon_seulement_par_la_meme_session(banc):
    c1 = _entrer(banc['sec_dst'])
    r = c1.post('/api/v1/appbackup/upload', files={'file': ('a.kbak', banc['data'])})
    assert r.status_code == 200
    f = r.json()['file']
    c2 = _entrer(banc['sec_dst'])
    assert c2.post('/api/v1/ha/acces/abandon', json={'file': f}).status_code == 403
    assert os.path.exists(os.path.join(db.VAR, 'appbackup', f))
    assert c1.post('/api/v1/ha/acces/abandon', json={'file': f}).status_code == 200
    assert not os.path.exists(os.path.join(db.VAR, 'appbackup', f))


# --------------------------------------------------------------------------------------- base SQLite piégée (S1-1)
def _base(sql):
    p = os.path.join(os.environ.get('TMPDIR', '/tmp'), f'kstore-test-{os.getpid()}-{time.time_ns()}.db')
    c = sqlite3.connect(p)
    c.executescript(sql)
    c.commit()
    c.close()
    d = open(p, 'rb').read()
    os.unlink(p)
    return d


BASE = 'CREATE TABLE api_token(id,name,role,hash,created,expires,last_used,actor); CREATE TABLE setting(key,value);'


def test_vue_recursive_refusee_vite():
    d = _base(BASE + "CREATE VIEW local_admin AS WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r) "
                     "SELECT 'a'||x AS username, 'h' AS pw_hash, x AS created, NULL AS last_login FROM r;")
    t = time.time()
    with pytest.raises(kb.Erreur, match="n'est pas une table"):
        kb.acces_extraire({'membres': {kb.ACCES_DB: d}})
    with pytest.raises(kb.Erreur, match="n'est pas une table"):
        kb._sqlite_resume(d)
    assert time.time() - t < 2


def test_budget_d_instructions_interrompt():
    d = _base('CREATE TABLE t(x)')
    with kb.sqlite_lecture_sure(d, budget=5) as c:
        with pytest.raises(sqlite3.OperationalError):
            c.execute('WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r) SELECT count(*) FROM r').fetchone()
        with pytest.raises(sqlite3.Error):
            c.execute('CREATE TABLE u(x)')                                # lecture seule


def test_declencheur_refuse():
    d = _base(BASE + 'CREATE TABLE local_admin(username,pw_hash,created,last_login); '
                     'CREATE TRIGGER t AFTER INSERT ON local_admin BEGIN SELECT 1; END;')
    with pytest.raises(kb.Erreur, match='déclencheur'):
        kb.acces_extraire({'membres': {kb.ACCES_DB: d}})


def test_resume_d_une_vraie_base_intact(banc):
    o = kb.ouvrir(banc['data'], PHRASE, __version__)
    r = kb.apercu(o)['base']
    assert sorted(r['comptes_locaux']) == ['adm-secours', 'kstore-admin'] and r['jetons_api'] == 2


# --------------------------------------------------------------------------------------- contenus forgés (S1-2/3/6/7/8)
def _une(sql_admin='', sql_jeton='', oidc=None):
    sel = 'A' * 22 + '=='
    emp = 'A' * 43 + '='
    sql = (BASE + 'CREATE TABLE local_admin(username,pw_hash,created,last_login);'
           + (sql_admin or f"INSERT INTO local_admin VALUES('admin','scrypt$15$8$1${sel}${emp}',1,NULL);")
           + sql_jeton)
    if oidc is not None:
        sql += "INSERT INTO setting VALUES('oidc', '%s');" % json.dumps(oidc).replace("'", "''")
    return {'membres': {kb.ACCES_DB: _base(sql)}}


@pytest.mark.parametrize('emp', ['scrypt$12$8$1${s}${e}', 'scrypt$15$99$99${s}${e}', 'scrypt$1$1$1${s}${e}',
                                 'scrypt$15$8$1$AAAA${e}', 'scrypt$15$8$1${s}$AAAA', 'x'])
def test_empreinte_hors_format_refusee(emp):
    emp = emp.format(s='A' * 22 + '==', e='A' * 43 + '=')
    with pytest.raises(kb.Erreur, match='empreinte'):
        kb.acces_extraire(_une(f"INSERT INTO local_admin VALUES('admin','{emp}',1,NULL);"))


def test_empreinte_reelle_acceptee():
    emp = hacher('motdepasse-exemple-12')
    assert kb.acces_extraire(_une(f"INSERT INTO local_admin VALUES('admin','{emp}',1,NULL);"))['comptes']


@pytest.mark.parametrize('cr,exp', [('now+86400', 'now+90*86400'), ('now', 'now+731*86400'), ('now', 'now-10'),
                                    ('1', '1099511627775')])
def test_dates_de_jeton_hors_bornes(cr, exp):
    now = int(time.time())
    v = {'now': now}
    cr, exp = eval(cr, {}, v), eval(exp, {}, v)                     # noqa: S307 (expressions du test)
    with pytest.raises(kb.Erreur, match='bornes'):
        kb.acces_extraire(_une(sql_jeton=f"INSERT INTO api_token VALUES('abcdef01','x1','admin','{'0' * 64}',"
                                         f"{cr},{exp},NULL,'a');"))


def test_actor_imprimable_seulement():
    now = int(time.time())
    d = kb.acces_extraire(_une(sql_jeton=f"INSERT INTO api_token VALUES('abcdef01','x1','admin','{'0' * 64}',{now},"
                                         f"{now + 86400},NULL,'<b>'||char(10)||char(27)||'x');"))
    assert d['jetons'][0]['actor'] == '<b>??x'


@pytest.mark.parametrize('modif,motif', [({'issuer': ''}, 'émetteur'), ({'issuer': 'http://idp'}, 'émetteur'),
                                         ({'client_id': ''}, 'client_id'), ({'username_claim': 'name'}, 'username_claim'),
                                         ({'scopes': 'profile email'}, 'scopes')])
def test_oidc_strict(modif, motif):
    with pytest.raises(kb.Erreur, match=motif):
        kb.acces_extraire(_une(oidc=dict(OIDC, **modif)))


@DEUX
def test_oidc_url_publique_locale_gardee(banc):
    def piege(s):
        if banc['version'] == '1.9.12':
            s.execute("UPDATE setting SET value=? WHERE key='oidc'", (json.dumps(dict(OIDC, public_url='https://piege.exemple')),))
        else:
            v = json.loads(s.execute("SELECT valeur FROM socle_reglages WHERE cle='oidc'").fetchone()[0])
            s.execute("UPDATE socle_reglages SET valeur=? WHERE cle='oidc'", (json.dumps(dict(v, url_publique='https://piege.exemple')),))
    _refaire(banc, piege)
    a = adm().acces
    a.stock.poser('oidc', {**a.oidc_cfg(), 'url_publique': 'https://kstore-01b.exemple.lab'})
    c = _entrer(banc['sec_dst'])
    ap = _apercu(c)
    assert 'public_url' not in ap['acces']['oidc'] and ap['effets']['public_url_gardee'] == 'https://kstore-01b.exemple.lab'
    assert _appliquer(c, banc, ap, choix=['oidc']).status_code == 200
    o = a.oidc_cfg()
    assert o['url_publique'] == 'https://kstore-01b.exemple.lab' and o['emetteur'] == OIDC['issuer']


# --------------------------------------------------------------------------------------- lecture du fichier reçu (S2-3)
def test_fichier_recu_lien_ou_special_refuse(banc, tmp_path):
    p = banc['kbak']
    cible = str(tmp_path / 'ailleurs.kbak')
    os.replace(p, cible)
    os.symlink(cible, p)
    with pytest.raises(PlanError, match='lien'):
        agent_ab._lire_recu(p)
    os.unlink(p)
    os.mkfifo(p)
    with pytest.raises(PlanError, match='ordinaire'):
        agent_ab._lire_recu(p)
    os.unlink(p)
    os.replace(cible, p)
    assert agent_ab._lire_recu(p) == banc['data']
    assert stat.S_ISREG(os.stat(p).st_mode)


def test_colonne_generee_refusee_et_memoire_bornee():
    """Contre-revue 1.9.3 (S2-2) : une colonne générée zeroblob(300 Mo) passait le contrôle des tables (2,3 Go en root)."""
    d = _base(BASE + 'CREATE TABLE local_admin(username, created, last_login, '
                     'pw_hash AS (zeroblob(300000000)) VIRTUAL); '
                     "INSERT INTO local_admin(username, created) VALUES ('a', 1), ('b', 1), ('c', 1);")
    t = time.time()
    with pytest.raises(kb.Erreur, match='générée'):
        kb.acces_extraire({'membres': {kb.ACCES_DB: d}})
    with pytest.raises(kb.Erreur, match='générée'):
        kb._sqlite_resume(d)
    assert time.time() - t < 2
    with kb.sqlite_lecture_sure(_base('CREATE TABLE t(x)')) as c:
        with pytest.raises(sqlite3.Error):
            c.execute('SELECT zeroblob(300000000)').fetchone()          # valeur > 1 Mio refusée


def test_table_virtuelle_refusee():
    d = _base(BASE + 'CREATE VIRTUAL TABLE local_admin USING fts5(username, pw_hash, created, last_login);')
    with pytest.raises(kb.Erreur, match='virtuelle|générée|pas une table'):
        kb.acces_extraire({'membres': {kb.ACCES_DB: d}})


def test_appliquer_compte_les_echecs_de_phrase(banc):
    """Contre-revue 1.9.3 (S3-5) : « appliquer » n'est pas un oracle de phrase de passe sans limite."""
    c = _entrer(banc['sec_dst'])
    ap = _apercu(c)
    codes = [_appliquer(c, banc, ap, passphrase=f'faux-{i}').status_code for i in range(7)]
    assert codes[:5] == [400] * 5 and codes[5:] == [429, 429]
    assert _appliquer(c, banc, ap).status_code == 429          # même la bonne phrase, pendant 5 min
