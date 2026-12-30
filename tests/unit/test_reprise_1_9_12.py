# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mise à jour d'une machine en 1.9.12 : ce que le code publié a écrit est repris, ses clients et son pair continuent.
- administration : comptes, jetons, OIDC et AD (voir aussi test_acces_scelles.py : copie scellée, reset-admin), audit et sa chaîne,
  alertes ;
- clients publiés : requêtes de l'extension vCenter 1.1.1 à 1.3.0 et de kastel rejouées telles quelles ;
- cluster à deux versions : état, empreinte et messages signés échangés avec le vrai code de la 1.9.12, dans les deux sens ;
- fichiers : .kbak écrit par la 1.9.12, .kbak écrit ici refusé par elle."""
import base64
import json
import os
import re
import subprocess
import sys

import publiee_1_9_12 as publiee
import pytest
from outils_admin import adm, audit, client, code, oublier_codes
from publiee_1_9_12 import MDP, MDP_SECOURS

from kstore import __version__, scelles
from kstore import appbackup as kb
from kstore.api import agent, db

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.join(ICI, '..', '..')
TAG = 'v1.9.12'
AD = {'enabled': True, 'servers': ['dc01.exemple.lan'], 'base_dn': 'DC=exemple,DC=lan', 'bind_dn': 'CN=svc,DC=exemple,DC=lan',
      'roles': {'admin': ['CN=dl-stockage-fc,DC=exemple,DC=lan'], 'operator': [], 'reader': []}, 'verify_tls': True, 'ca_pem': ''}


def _git(*a) -> bytes:
    return subprocess.run(['git', '-C', RACINE, *a], capture_output=True, check=True).stdout


def _tag_present() -> bool:
    return subprocess.run(['git', '-C', RACINE, 'rev-parse', '-q', '--verify', TAG + '^{tag}'], capture_output=True).returncode == 0


avec_tag = pytest.mark.skipif(not _tag_present(), reason=f'étiquette {TAG} absente (copie sans historique)')


@avec_tag
@pytest.mark.parametrize('f', ['auth.py', 'db.py'])
def test_code_publie_au_caractere_pres(f):
    with open(os.path.join(ICI, 'publiee_1_9_12', f), 'rb') as h:
        assert h.read() == _git('show', f'{TAG}:kstore/api/{f}')


# ------------------------------------------------------------------------------------------------ administration
class M:
    pass


@pytest.fixture
def machine(base_vide, monkeypatch):
    """Base et secrets d'une machine en service, écrits par le code publié, avant le premier démarrage de cette version."""
    d, m = publiee.ouvrir(str(base_vide)), M()
    m.secret = publiee.admin(cree=1000)
    publiee.admin('secours-exemple', MDP_SECOURS, totp=False, cree=2000)
    m.jetons = {r: publiee.auth.token_create(f'jeton-{r}', r, 90, 'kstore-admin (admin)') for r in ('admin', 'operator', 'reader', 'vsphere')}
    d.set_setting('oidc', publiee.OIDC)
    d.write_secret('oidc-client-secret', publiee.SECRET_OIDC)
    d.set_setting('ad', AD)
    d.write_secret('ad-bind-password', 'liaison-exemple')
    for i in range(3):
        d.audit('kstore-admin (admin)', '192.0.2.10', 'share.create', f'partage-{i}', {'n': i, 'nom': 'é'})
    d.audit('kstore-admin (admin)', '192.0.2.10', 'share.delete', 'partage-0', result='error')
    m.appels = []

    def moteur(op, args=None, *a, **k):
        m.appels.append(op)
        return {'desired': {}} if op == 'applied' else {}
    monkeypatch.setattr(agent, 'call', moteur)
    monkeypatch.setattr(agent, 'http', lambda op, *a, **k: moteur(op))
    yield m
    publiee.fermer()


def _demarrer():
    publiee.fermer()
    return client()


def test_accreditations_reprises(machine):
    c = _demarrer()
    for _ in range(2):                                             # puis un redémarrage
        assert c.post('/api/login/local', json={'username': 'kstore-admin', 'password': MDP}).json()['key'] == 'auth.totp_requis'
        r = c.post('/api/login/local', json={'username': 'kstore-admin', 'password': MDP, 'totp': code(machine.secret)})
        assert r.status_code == 200
        assert client().post('/api/login/local', json={'username': 'secours-exemple', 'password': MDP_SECOURS}).status_code == 200
        for role in ('admin', 'operator', 'reader'):
            r = client(entete=False).get('/api/v1/me', headers={'Authorization': 'Bearer ' + machine.jetons[role]})
            assert r.status_code == 200 and r.json()['role'] == role
        a = adm().acces
        assert a.oidc_cfg()['actif'] and a.lire_secret('oidc-client-secret') == publiee.SECRET_OIDC
        v = c.get('/api/access').json()
        assert v['ad']['enabled'] and v['ad']['servers'] == AD['servers'] and a.lire_secret('ad-liaison') == 'liaison-exemple'
        assert v['oidc']['issuer'] == publiee.OIDC['issuer'] and v['oidc']['roles']['admin'] == ['dl-stockage-fc']
        assert {t['id'] for t in v['tokens']} == {j.split('_')[1] for j in machine.jetons.values()}
        oublier_codes()


def test_audit_repris_et_chaine_verifiee(machine):
    _demarrer()
    assert [x['object'] for x in audit('share.create')] == ['partage-2', 'partage-1', 'partage-0']
    assert audit('share.create')[0]['detail'] and audit('share.delete')[0]['result'] == 'error'
    assert adm().audit.verifier()['ok'] is True
    r = [x for x in db.audit_lignes(1000) if x['op'] == 'admin.reprise']
    assert len(r) == 1 and 'rupture' not in str(r[0]['detail'])


def test_audit_modifie_avant_la_mise_a_jour_signale(machine):
    publiee.db.x('DROP TRIGGER IF EXISTS audit_no_update')
    publiee.db.x("UPDATE audit_event SET object='autre' WHERE object='partage-1'")
    _demarrer()
    r = [x for x in db.audit_lignes(1000) if x['op'] == 'admin.reprise']
    assert 'rupture' in str(r[0]['detail']) or r[0]['result'] == 'error'


# ------------------------------------------------------------------------------------------------ clients publiés
def test_extension_vcenter_publiee(machine):
    """server/kvcp/deploy.py, SessionAdmin et creer_jeton (identiques de la 1.1.1 à la 1.3.0) : ni en-tête du socle, ni redirection."""
    _demarrer()
    k = client(entete=False)
    h = {'Accept': 'application/json', 'User-Agent': 'kstore-vcenter'}

    def requete(methode, chemin, corps=None, entetes=None):
        k.cookies.clear()                                          # le client publié ne garde que ce qu'il recopie lui-même
        r = k.request(methode, chemin, content=None if corps is None else json.dumps(corps).encode(),
                      headers={**h, **({'Content-Type': 'application/json'} if corps is not None else {}), **(entetes or {})})
        return r.status_code, r.json(), dict(r.headers)
    assert requete('GET', '/api/health')[:2][1]['version'] == __version__
    st, j, _ = requete('POST', '/api/login/local', {'username': 'kstore-admin', 'password': MDP, 'totp': '000000'})
    assert st == 401 and j['detail']
    st, _j, e = requete('POST', '/api/login/local', {'username': 'kstore-admin', 'password': MDP, 'totp': code(machine.secret)})
    assert st == 200
    cookie = e.get('set-cookie', e.get('Set-Cookie', '')).split(';')[0]
    st, me, _ = requete('GET', '/api/me', entetes={'Cookie': cookie})
    assert st == 200 and me['csrf'] and me['role'] == 'admin' and me['totp'] is True
    corps = {'name': 'vcenter', 'role': 'vsphere', 'days': 730}
    assert requete('POST', '/api/access/tokens', corps, {'Cookie': cookie})[0] == 403                     # sans jeton anti-CSRF
    assert requete('POST', '/api/access/tokens', corps, {'Cookie': cookie, 'X-CSRF-Token': 'faux'})[0] == 403
    st, j, _ = requete('POST', '/api/access/tokens', corps, {'Cookie': cookie, 'X-CSRF-Token': me['csrf']})
    assert st == 200 and re.fullmatch(r'ks_[0-9a-f]{6,32}_[A-Za-z0-9_-]{20,100}', j['token'])
    for jeton in (j['token'], machine.jetons['vsphere']):         # neuf, et celui que l'extension a déjà enregistré
        st, j2, _ = requete('GET', '/api/v1/vsphere/capacites', entetes={'Authorization': 'Bearer ' + jeton, 'X-Kstore-Acteur': 'x'})
        assert st not in (401, 403), j2
        assert requete('GET', '/api/state', entetes={'Authorization': 'Bearer ' + jeton})[0] == 403
    assert requete('POST', '/api/logout', {}, {'Cookie': cookie, 'X-CSRF-Token': me['csrf']})[0] == 200
    assert requete('GET', '/api/me', entetes={'Cookie': cookie})[0] == 401


def test_kastel(machine):
    """server/kastel/kstorenodes.py : jeton administrateur enregistré, jeton de lecture créé, ancien retiré."""
    _demarrer()
    k = client(entete=False, raise_server_exceptions=False)      # moteur simulé : seul l'accès aux routes compte

    def requete(methode, chemin, jeton=machine.jetons['admin'], **c):
        k.cookies.clear()
        return k.request(methode, chemin, headers={'Authorization': 'Bearer ' + jeton, 'Accept': 'application/json'}, **c)
    assert requete('GET', '/api/health').json()['version'] == __version__
    me = requete('GET', '/api/v1/me').json()
    assert me['role'] == 'admin' and 'socle' in me
    acces = requete('GET', '/api/access').json()['tokens']
    assert {t['id'] for t in acces} >= {machine.jetons['admin'].split('_')[1]} and all(t['expires'] for t in acces)
    r = requete('POST', '/api/access/tokens', json={'name': 'kastel-lecture', 'role': 'reader', 'days': 90})
    assert r.status_code == 200, r.text
    neuf = r.json()['token']
    assert r.status_code == 200 and re.fullmatch(r'ks_([0-9a-f]{6,32})_[A-Za-z0-9_-]{20,100}', neuf)
    assert requete('GET', '/api/v1/me', neuf).json()['role'] == 'reader'
    for chemin in ('/api/host', '/api/ha', '/api/observe', '/api/updates/last', '/api/directory', '/api/state', '/api/socle'):
        assert requete('GET', chemin).status_code not in (401, 403), chemin
    ancien = machine.jetons['reader']
    assert requete('DELETE', '/api/access/tokens/' + ancien.split('_')[1]).status_code == 200
    assert requete('GET', '/api/v1/me', ancien).status_code == 401
    assert requete('POST', '/api/access/tokens', neuf, json={'name': 'x', 'role': 'admin', 'days': 1}).status_code == 403


# ------------------------------------------------------------------------------------------------ cluster à deux versions
@pytest.fixture(scope='module')
def publie(tmp_path_factory):
    """Paquet kstore de la 1.9.12, tel qu'étiqueté."""
    d = tmp_path_factory.mktemp('v1912')
    subprocess.run(['tar', 'x', '-C', str(d)], input=_git('archive', TAG, 'kstore'), check=True)
    return str(d)


def _noeud(code_, dossier, role, *faire):
    r = subprocess.run([sys.executable, os.path.join(ICI, 'echange_ha.py'), str(dossier), role], input=json.dumps(faire), text=True,
                       capture_output=True, env={'PATH': os.environ['PATH'], 'PYTHONPATH': code_}, timeout=120)
    assert r.returncode == 0, r.stderr[-3000:]
    return json.loads(r.stdout)


def _alertes(hote='smtp.exemple.lan'):
    return {'alerts': {'smtp': {'host': hote, 'port': 587, 'username': 'kstore@exemple.lan', 'sender': 'kstore@exemple.lan'},
                       'recipients': [{'address': 'admin@exemple.lan', 'kind': 'both'}]}}


def _applique(dossier, desire):
    from kstore.agent import engine
    p = dossier / engine.APPLIED.lstrip('/')
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(desire))


@avec_tag
@pytest.mark.parametrize('actif', ['1.9.12', 'cette version'])
def test_etat_echange_entre_les_deux_versions(publie, tmp_path, actif):
    """Un nœud à jour, l'autre pas : état, secrets et empreinte passent. Une empreinte différente serait recopiée sans fin et
    bloquerait la maintenance du second nœud."""
    codes = {'1.9.12': publie, 'cette version': RACINE}
    ici, autre = codes[actif], codes[next(x for x in codes if x != actif)]
    a, b = tmp_path / 'a', tmp_path / 'b'
    _applique(a, _alertes())
    (a / 'etc/kstore').mkdir(parents=True)
    _, _, paquet, empreinte = _noeud(ici, a, 'active', ['secret', 'smtp-password', 'mdp-exemple'], ['lier'], ['exporter'], ['empreinte'])
    recu, apres, lu, desire = _noeud(autre, b, 'passive', ['recevoir', paquet], ['empreinte'], ['lire', 'smtp-password'], ['desire'])
    assert recu['hash'] == apres == empreinte
    assert lu == 'mdp-exemple' and desire['alerts']['smtp']['host'] == 'smtp.exemple.lan'
    # relevé des alertes sur le nœud qui reçoit : rien de ce qui entre dans l'empreinte ne change
    assert _noeud(autre, b, 'passive', ['lier'], ['empreinte'])[1] == empreinte
    # bascule : l'autre version devient active, exporte, et la première relit
    paquet, h = _noeud(autre, b, 'active', ['exporter'], ['empreinte'])
    assert _noeud(ici, a, 'passive', ['recevoir', paquet], ['empreinte'], ['lire', 'smtp-password'])[1:] == [h, 'mdp-exemple']


@avec_tag
@pytest.mark.parametrize('actif', ['1.9.12', 'cette version'])
def test_jonction_et_replications_echangees(publie, tmp_path, actif):
    """Cluster joint à un domaine, avec cibles et sources de réplication : le contrôle de ce qui arrive du pair accepte ce que
    chaque version écrit, et l'empreinte reste la même."""
    codes = {'1.9.12': publie, 'cette version': RACINE}
    ici, autre = codes[actif], codes[next(x for x in codes if x != actif)]
    a, b = tmp_path / 'a', tmp_path / 'b'
    _applique(a, {})
    k = a / 'etc/kstore'
    (k / 'repl').mkdir(parents=True)
    d = {'mode': 'ad', 'realm': 'ad.exemple.lan', 'workgroup': 'EXEMPLE', 'ou': 'OU=stockage,DC=ad,DC=exemple,DC=lan', 'joined_at': 1760000000,
         'netbios': 'ESSAI', 'ha': 'essai', 'dc': 'dc1.ad.exemple.lan'}
    (k / 'directory.json').write_text(json.dumps(d, indent=1))
    (k / 'ad-odj.b64').write_text(base64.b64encode(b'jonction').decode())
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'kstore-repl@kstore-01a', '-f', str(k / 'repl/id_ed25519')], check=True)
    pub = ' '.join((k / 'repl/id_ed25519.pub').read_text().split()[:2])
    (k / 'repl/cibles.json').write_text(json.dumps({'distant': {'host': 'sauvegarde.exemple.lan', 'port': 2222, 'host_key': pub,
                                                                'remote': 'kstore-02a', 'since': 1}}, indent=1, sort_keys=True))
    (k / 'repl/sources.json').write_text(json.dumps({'kstore-03a': {'key': pub, 'ip': '192.0.2.5', 'ips': ['192.0.2.5', '192.0.2.6'],
                                                                    'since': 1}}, indent=1, sort_keys=True))
    paquet, h = _noeud(ici, a, 'active', ['exporter'], ['empreinte'])
    assert paquet['ad'] and paquet['repl']
    assert _noeud(autre, b, 'passive', ['recevoir', paquet], ['empreinte'])[1] == h
    assert 'realm = AD.EXEMPLE.LAN' in (b / 'etc/samba/smb.conf').read_text()
    assert 'from="192.0.2.5,192.0.2.6"' in (b / 'etc/kstore/repl/authorized_keys').read_text()
    assert json.loads((b / 'etc/kstore/directory.json').read_text()) == d


@avec_tag
def test_secret_d_avant_lie_sur_le_noeud_qui_recoit(publie, tmp_path):
    """Lien gardé hors de l'état : l'envoi marche, et le mot de passe ne part toujours pas ailleurs."""
    a, b = tmp_path / 'a', tmp_path / 'b'
    _applique(a, _alertes())
    paquet = _noeud(publie, a, 'active', ['secret', 'smtp-password', 'mdp-exemple'], ['exporter'])[1]
    cible = 'smtp.exemple.lan|587|kstore@exemple.lan'
    r = _noeud(RACINE, b, 'passive', ['recevoir', paquet], ['lier'], ['pour', cible], ['pour', cible.replace('smtp', 'intrus')])
    assert r[2:] == [{'smtp-password': 'mdp-exemple'}, {}]
    _applique(b, _alertes('intrus.exemple.lan'))
    assert _noeud(RACINE, b, 'passive', ['lier'], ['pour', cible.replace('smtp', 'intrus')])[1] == {}


@avec_tag
@pytest.mark.parametrize('de', ['1.9.12', 'cette version'])
def test_messages_signes_entre_les_deux_versions(publie, tmp_path, de):
    codes = {'1.9.12': publie, 'cette version': RACINE}
    envoi, recu = codes[de], codes[next(x for x in codes if x != de)]
    t = _noeud(envoi, tmp_path, 'active', ['signe', 'k' * 43, 'emballer'])[0]
    m = _noeud(recu, tmp_path, 'passive', ['signe', 'k' * 43, 'deballer', t])[0]
    assert m['k'] == 'hb' and m['role'] == 'active'
    assert _noeud(recu, tmp_path, 'passive', ['signe', 'z' * 43, 'deballer', t])[0] is None


# ------------------------------------------------------------------------------------------------ fichiers
@avec_tag
def test_kbak_de_la_1_9_12(publie, machine, tmp_path):
    """Sauvegarde écrite par la 1.9.12 lue ici, avec ses accès ; l'inverse est refusé par elle."""
    racine, ici = tmp_path / 'racine', tmp_path / 'ici'
    var = racine / 'var/lib/kstore'
    var.mkdir(parents=True)
    publiee.db.conn().commit()
    kb.sqlite_copie(publiee.db.DB, str(var / 'kstore.db'))
    (var / 'secrets').mkdir()
    (var / 'secrets' / 'totp-kstore-admin').write_text(machine.secret)
    ecrire = ("import sys; from kstore import __version__ as v, appbackup as k; "
              "sys.stdout.buffer.write(k.creer('phrase d essai longue', sys.argv[1], {'version': v, 'host': 'nas-01'}, {'ha': {}})[0])")
    lire = ("import sys; from kstore import __version__ as v, appbackup as k\n"
            "try: k.ouvrir(sys.stdin.buffer.read(), 'phrase d essai longue', v)\nexcept Exception as e: print(e)")

    def lancer(code_, prog, *a, **k):
        r = subprocess.run([sys.executable, '-c', prog, *a], capture_output=True, env={'PATH': os.environ['PATH'], 'PYTHONPATH': code_},
                           cwd=str(tmp_path), timeout=120, **k)
        assert r.returncode == 0, r.stderr[-2000:]
        return r.stdout
    o = kb.ouvrir(lancer(publie, ecrire, str(racine)), 'phrase d essai longue', __version__)
    d = kb.acces_extraire(o)
    assert 'kstore-admin' in str(d) and machine.jetons['admin'].split('_')[1] in str(d)
    ici.mkdir()
    refus = lancer(publie, lire, input=lancer(RACINE, ecrire, str(racine))).decode()
    assert 'illisible' in refus or 'plus récente' in refus, refus      # scrypt plus fort depuis la 1.9.13 : en-tête inconnu d'elle


def test_sceaux_absents_hors_appliance():
    assert not scelles.actif()                                    # ces essais valent pour une installation Debian classique
