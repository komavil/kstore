"""Constats de la revue de sécurité kastel 0.6.0 reportés dans kstore 1.9.1 (docs/securite/1.9.1-socle.md) : socle
commun recopié (dernier essai qui redémarre, fichiers envoyés comparés aux empreintes signées, numéro signé de la
configuration), jetons d'API refusés à la ré-authentification, anti-force brute, configuration signée sans comptes,
liens posés dans les volumes jamais suivis, compte console jamais déverrouillé par le web sur le système immuable,
métadonnées .kbak contrôlées avant toute écriture, réglages qui coupent une protection, envoi de fichiers borné."""
import hashlib
import importlib.util
import json
import os
import socket
import sqlite3
import time

import pytest
from ksocle.admin.acces import hacher
from ksocle.admin.messages import Refus
from outils_admin import MDP, adm, audit, client, compte, connecte, jeton, utilisateur

from kstore import configfile as cf
from kstore import corbeille, firstconfig, socle_kstore
from kstore import appbackup as kb
from kstore.agent import shares, system
from kstore.agent.plan import PlanError, dossier_sans_lien
from kstore.api import auth
from kstore.api import socle as socle_api
from kstore.schema import DesiredState

RACINE = os.path.join(os.path.dirname(__file__), '..', '..')
SOCLE_PY = os.path.join(RACINE, 'packaging', 'socle-immuable', 'bin', 'socle.py')
pytestmark = pytest.mark.usefixtures('base_vide')


@pytest.fixture
def socle_mod(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location('socle_essai', SOCLE_PY)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    monkeypatch.setattr(m, 'journal', lambda *a, **k: None)
    return m


# ============================================================================== N2-1 : jetons d'API et ré-authentification
def test_require_reauth_refuse_les_jetons_sur_demande():
    adm()
    u = auth.User(sub='token:x', name='jeton essai', role='admin', source='token')
    auth.require_reauth(u, None)                       # usage courant des jetons (scripts) : inchangé
    with pytest.raises(auth.Refus) as e:
        auth.require_reauth(u, None, jetons=False)
    assert e.value.status_code == 403 and e.value.key == 'auth.jeton_refuse'


def test_jeton_refuse_sur_les_actions_du_socle_et_l_acces_systeme(monkeypatch):
    monkeypatch.setattr(socle_api, 'actif', lambda: True)
    monkeypatch.setattr(socle_api.agent, 'http', lambda *a, **k: pytest.fail('moteur appelé'))
    t = jeton()
    c = client()
    h = {'Authorization': f'Bearer {t}'}
    corps = {'machine': socket.gethostname(), 'secret': MDP, 'confirm': socket.gethostname(), 'totp': '000000'}
    for route in ('/api/v1/immuable/acces', '/api/v1/immuable/acces/root', '/api/v1/immuable/acces/cles', '/api/v1/immuable/reinitialiser', '/api/socle/nettoyage', '/api/socle/basculer', '/api/socle/maj',
                  '/api/socle/reinstaller'):
        r = c.post(route, json=dict(corps, duree='1h', choix='reglages', nouveau=MDP, cles=[], version='1.9.1', disk='/dev/sdb'), headers=h)
        assert r.status_code == 403, (route, r.status_code, r.text)
    assert c.post('/api/socle/maintenance', json=corps, headers=h).status_code == c.put('/api/access/ssh', json=corps, headers=h).status_code == 404


def test_jeton_admin_cree_seulement_par_une_session_reauthentifiee():
    t = jeton()
    c = client()
    h = {'Authorization': f'Bearer {t}'}
    assert c.post('/api/access/tokens', json={'name': 'autre', 'role': 'admin'}, headers=h).status_code == 403
    assert c.post('/api/access/tokens', json={'name': 'lecture', 'role': 'reader'}, headers=h).status_code == 200
    # session locale sans le code : refus ; avec le mot de passe du compte (compte sans TOTP) : accepté
    compte()
    u = utilisateur(connecte())
    with pytest.raises(Refus):
        auth.require_reauth(u, 'faux', jetons=False)
    auth.require_reauth(u, MDP, jetons=False)


# ============================================================================== N2-2 : anti-force brute de la ré-authentification
def test_reauthentification_anti_force_brute_et_journal():
    compte()
    u = utilisateur(connecte())
    for _ in range(5):
        with pytest.raises(Refus) as e:
            auth.require_reauth(u, 'mauvais-mot-de-passe')
        assert e.value.code == 401
    with pytest.raises(Refus) as e:
        auth.require_reauth(u, MDP)                     # même le bon : bloqué 5 min après 5 échecs
    assert e.value.code == 429
    refus = audit('auth.reauth.refus')
    assert len(refus) == 5 and refus[0]['actor'] == 'kstore-admin'


# ============================================================================== N2-3 : configuration signée sans comptes
DOC = {'format': 'kstore-config', 'version': 1, 'system': {'hostname': 'k1'},
       'admin': {'username': 'kstore-admin', 'password_hash': None},
       'directory': {'oidc': {'enabled': True, 'issuer': 'https://idp.exemple.lan/realms/r', 'roles': {'admin': ['g-adm']}}},
       'storage': {'users': [{'name': 'bob', 'uid': 10001}, {'name': 'alice', 'uid': 10002}]}}


def _doc():
    d = json.loads(json.dumps(DOC))
    d['admin']['password_hash'] = hacher(MDP)
    return d


@pytest.mark.parametrize('mode', ['ap', 'aa'])
def test_configuration_signee_ne_suit_pas_le_role_du_moment(mode):
    """Un nœud de cluster qui redémarre ou bascule n'a rien réglé : même texte, donc aucune version de plus."""
    for noeud, pair in (('kha-a', 'kha-b'), ('kha-b', 'kha-a')):
        hs = {'enabled': True, 'mode': mode, 'cluster': 'kha', 'node': noeud, 'peer': pair, 'local_ip': '10.9.0.1', 'peer_ip': '10.9.0.2', 'peer_mgmt': '10.8.0.2',
              'iface': 'ens1', 'mgmt_iface': 'ens2', 'disk': '/dev/disk/by-id/a', 'vip': '10.0.30.100/24',
              **({'vip_b': '10.0.30.101/24', 'disk_b': '/dev/disk/by-id/b'} if mode == 'aa' else {})}
        textes = {socle_kstore.texte_config(cf.load(json.dumps({**_doc(), 'ha': cf.ha_depuis_status({**hs, 'role': r})}))) for r in ('active', 'passive')}
        assert len(textes) == 1 and cf.load(textes.pop()).ha.node == noeud


def test_configuration_signee_sans_compte_ni_keycloak():
    t = socle_kstore.texte_config(cf.load(json.dumps(_doc())))
    d = cf.parse_text(t)
    assert 'admin' not in d and 'directory' not in d and 'secrets' not in d and 'console' not in d
    assert 'scrypt' not in t and 'g-adm' not in t
    assert d['system']['hostname'] == 'k1' and len(d['storage']['users']) == 2


def test_retour_ancienne_version_sans_mot_de_passe_ni_reactivation():
    ancienne = cf.dump_yaml(cf.load(json.dumps(_doc())))        # version écrite par une 1.9.0
    actuel = {'users': [{'name': 'bob', 'uid': 10001, 'disabled': True}]}
    d = cf.parse_text(socle_kstore.filtrer_version(ancienne, actuel))
    assert 'admin' not in d and 'directory' not in d
    u = {x['name']: x for x in d['storage']['users']}
    assert u['bob']['disabled'] is True and 'alice' not in u          # supprimée depuis : elle le reste


def test_demarrage_garde_les_utilisateurs_desactives():
    s = socle_kstore.garder_retires({'users': [{'name': 'bob', 'disabled': False}]},
                                    {'users': [{'name': 'bob', 'disabled': True}]})
    assert s['users'][0]['disabled'] is True


# ============================================================================== N3-11 : retour arrière de la configuration
def test_retour_arriere_signale_au_demarrage(tmp_path, monkeypatch):
    alertes = []

    class Faux:
        def config_courante(self):
            return {'n': None, 'refusees': [], 'retour_arriere': True, 'derniere_ecrite': 7}

        def alerte(self, code, niveau, msg):
            alertes.append((code, niveau, msg))
    monkeypatch.setattr(socle_kstore, 'socle', lambda: Faux())
    monkeypatch.setattr(socle_kstore, 'RAPPORT', str(tmp_path / 'rapport.json'))
    r = socle_kstore.appliquer_demarrage()
    assert r['retour_arriere'] is True
    assert alertes and alertes[0][0] == 'socle-config-retour-arriere' and '7' in alertes[0][2]


def test_socle_numero_signe_et_derniere_version(tmp_path, socle_mod, monkeypatch):
    s = socle_mod
    conf, don = tmp_path / 'conf', tmp_path / 'donnees'
    (conf / 'gen').mkdir(parents=True)
    don.mkdir()
    monkeypatch.setattr(s, 'CONF', str(conf))
    monkeypatch.setattr(s, 'CONFIG_DERNIERE', str(don / 'config.derniere'))
    monkeypatch.setattr(s, '_cle', lambda: b'k' * 32)
    for n in (1, 2):
        texte = f'version {n}\n'.encode()
        meta = {'n': n, 'ts': 0}
        (conf / 'gen' / f'{n}.yaml').write_bytes(texte)
        (conf / 'gen' / f'{n}.sig').write_text(json.dumps({'meta': meta, 'hmac': s._signature(texte, meta)}))
    (don / 'config.derniere').write_text('2\n')
    assert s.config_courante()['n'] == 2 and not s.config_courante()['retour_arriere']
    # version 1 recopiée sous le numéro 3 : signature valide mais numéro signé différent → refusée
    (conf / 'gen' / '3.yaml').write_bytes((conf / 'gen' / '1.yaml').read_bytes())
    (conf / 'gen' / '3.sig').write_text((conf / 'gen' / '1.sig').read_text())
    cc = s.config_courante()
    assert cc['n'] == 2 and cc['refusees'] == [3]
    # versions récentes supprimées hors interface : retour arrière signalé
    for f in ('2.yaml', '2.sig', '3.yaml', '3.sig'):
        (conf / 'gen' / f).unlink()
    cc = s.config_courante()
    assert cc['n'] == 1 and cc['retour_arriere'] and cc['derniere_ecrite'] == 2


# ============================================================================== socle : dernier essai d'une image cassée
def test_dernier_essai_redemarre_vers_l_image_saine(socle_mod, monkeypatch):
    s = socle_mod
    monkeypatch.setattr(s, 'efivar', lambda n: '\\EFI\\Linux\\kstore_1.9.2+0-2.efi' if n == 'LoaderBootCountPath' else None)
    saine = {'fichier': 'kstore_1.9.1.efi', 'secours': False, 'essais_restants': None}
    cassee = {'fichier': 'kstore_1.9.2+0-2.efi', 'secours': False, 'essais_restants': 0}
    monkeypatch.setattr(s, 'entrees', lambda: [saine, cassee])
    assert s.essais_epuises() is False            # 1.9.0 : True → l'image cassée restait en service
    monkeypatch.setattr(s, 'entrees', lambda: [cassee, {'fichier': 'secours-kstore_1.9.0.efi', 'secours': True,
                                                        'essais_restants': None}])
    assert s.essais_epuises() is True             # aucune autre entrée : dernier recours, pas de boucle


# ============================================================================== N1-1 : fichiers envoyés comparés aux empreintes signées
@pytest.mark.parametrize('prefixe', ['', 'arm64_'])                  # noms publiés en amd64 et en arm64
def test_socle_copie_verifiee_des_fichiers_envoyes(tmp_path, socle_mod, monkeypatch, prefixe):
    s = socle_mod
    monkeypatch.setattr(s, '_nom_publie', lambda n: prefixe + n)
    run = tmp_path / 'run'
    run.mkdir()
    monkeypatch.setattr(s, 'RUN', str(run))
    src = tmp_path / 'envoi'
    src.mkdir()
    u = '0' * 8 + '-0000-0000-0000-' + '0' * 12
    fichiers = {f'kstore_1.9.2_{u}.root.raw': b'racine', f'kstore_1.9.2_{u}.verity.raw': b'verity',
                'kstore_1.9.2.efi': b'uki'}
    for n, b in fichiers.items():
        (src / f'{prefixe}{n}').write_bytes(b)
    noms = {n: hashlib.sha256(b).hexdigest() for n, b in fichiers.items()}
    (src / f'{prefixe}SHA256SUMS').write_text(''.join(f'{h}  {n}\n' for n, h in noms.items()))
    (src / f'{prefixe}SHA256SUMS.gpg').write_bytes(b'sig')
    d = s._copie_verifiee(str(src), 'kstore', '1.9.2', noms, str(src / f'{prefixe}SHA256SUMS'), str(src / f'{prefixe}SHA256SUMS.gpg'))
    assert sorted(os.listdir(d)) == sorted([*fichiers, 'SHA256SUMS', 'SHA256SUMS.gpg'])
    # image altérée (SHA256SUMS signé authentique, root.raw forgé) : refusée, rien ne reste dans /run
    (src / f'{prefixe}kstore_1.9.2_{u}.root.raw').write_bytes(b'forge')
    with pytest.raises(s.SocleErreur, match='empreinte'):
        s._copie_verifiee(str(src), 'kstore', '1.9.2', noms, str(src / f'{prefixe}SHA256SUMS'), str(src / f'{prefixe}SHA256SUMS.gpg'))
    # lien vers un fichier conforme hors du dossier : refusé
    (src / f'{prefixe}kstore_1.9.2_{u}.root.raw').unlink()
    (tmp_path / 'ailleurs').write_bytes(b'racine')
    os.symlink(tmp_path / 'ailleurs', src / f'{prefixe}kstore_1.9.2_{u}.root.raw')
    with pytest.raises(s.SocleErreur):
        s._copie_verifiee(str(src), 'kstore', '1.9.2', noms, str(src / f'{prefixe}SHA256SUMS'), str(src / f'{prefixe}SHA256SUMS.gpg'))
    assert [x for x in os.listdir(run) if x.startswith('maj-')] == [d.rsplit('/', 1)[-1]]


# ============================================================================== N2-5 / N2-6 / N2-7 : API du socle
def test_envoi_borne():
    t = jeton()
    c = client()
    h = {'Authorization': f'Bearer {t}'}
    trop = [('files', (f'kstore_1.9.{i}.manifeste', b'x')) for i in range(17)]
    r = c.post('/api/socle/maj/envoi', files=trop, headers=h)
    assert r.status_code == 400 and '16 fichiers' in r.text
    double = [('files', ('SHA256SUMS', b'x')), ('files', ('SHA256SUMS', b'y')), ('files', ('SHA256SUMS.gpg', b'x'))]
    assert c.post('/api/socle/maj/envoi', files=double, headers=h).status_code == 400
    for nom in ('kstore_1.9.2.efi', 'kassette_0.5.2.manifeste', '../kstore.paires', 'socle_0.0.1.efi.sh'):
        assert not socle_api.NOMS_MAJ.match(nom), nom
    u = '12345678-1234-1234-1234-123456789abc'
    for nom in ('SHA256SUMS', 'SHA256SUMS.gpg', 'socle_0.0.1.efi', f'socle_0.0.1_{u}.root.raw', f'socle_0.0.1_{u}.verity.raw',
                f'kstore_1.9.13_{u}.appli.raw', f'kstore_1.9.13_{u}.appli-verity.raw', 'kstore_1.9.13.manifeste',
                'kstore_1.9.13.manifeste.sig', 'kstore.paires', 'kstore.paires.sig'):
        assert socle_api.NOMS_MAJ.match(nom), nom


def test_reglages_qui_coupent_une_protection():
    actuels = {'integrite': {'actif': True, 'redemarrage_auto': False}, 'nettoyage': {'actif': True}}
    assert socle_api.affaiblit(actuels, {'integrite': {'actif': False}}) == ['integrite.actif']
    assert socle_api.affaiblit(actuels, {'nettoyage': {'actif': False, 'heure': '04:00'}}) == ['nettoyage.actif']
    assert socle_api.affaiblit(actuels, {'integrite': {'actif': True, 'intervalle_min': 30}}) == []
    assert socle_api.affaiblit({'nettoyage': {'actif': False}}, {'nettoyage': {'actif': False}}) == []


def test_reglages_coupes_sans_confirmation_refuses(monkeypatch):
    t = jeton()
    appels = []

    def http(op, args=None, actor='api', timeout=120):
        appels.append(op)
        return {'integrite': {'actif': True}} if op == 'socle.reglages_lire' else {}
    monkeypatch.setattr(socle_api.agent, 'http', http)
    c = client()
    h = {'Authorization': f'Bearer {t}'}
    r = c.put('/api/socle/reglages', json={'reglages': {'integrite': {'actif': False}}}, headers=h)
    assert r.status_code == 400 and 'socle.reglages' not in appels
    r = c.put('/api/socle/reglages', json={'reglages': {'integrite': {'actif': False}}, 'confirm': socket.gethostname()},
              headers=h)
    assert r.status_code == 403 and 'socle.reglages' not in appels         # jeton : jamais
    assert c.put('/api/socle/reglages', json={'reglages': {'integrite': {'intervalle_min': 30}}},
                 headers=h).status_code == 200


def test_un_seul_controle_d_integrite_a_la_fois():
    t = jeton('operator')
    c = client()
    assert socle_api._integrite_verrou.acquire(blocking=False)
    try:
        assert c.post('/api/socle/integrite', headers={'Authorization': f'Bearer {t}'}).status_code == 409
    finally:
        socle_api._integrite_verrou.release()


# ============================================================================== N3-1 : compte console sur le système immuable
def test_console_jamais_deverrouillee_par_le_web_sur_le_socle(monkeypatch):
    cmds = []
    monkeypatch.setattr(system, 'run', lambda argv, **k: cmds.append(argv))
    monkeypatch.setattr(socle_kstore, 'actif', lambda: True)
    from kstore import cli
    monkeypatch.setattr(cli, 'banniere', lambda: None)
    r = system.console_account(MDP)
    assert r['console'] is False and not any(a[0] in ('chpasswd', 'usermod') for a in cmds)
    assert 'root inchangé' in r['detail']


def test_ovf_ne_touche_a_aucun_compte_console_sur_le_socle(monkeypatch):
    import subprocess
    appels = []
    monkeypatch.setattr(subprocess, 'run', lambda *a, **k: appels.append(a))
    monkeypatch.setattr(socle_kstore, 'actif', lambda: True)
    r = firstconfig.admin_ovf({'admin_password': MDP})
    assert r['ok'] and not appels


# ============================================================================== N1-4 : liens posés dans un volume
def test_dossier_sans_lien(tmp_path):
    vol = tmp_path / 'vol'
    vol.mkdir()
    secret = tmp_path / 'etc-kstore'
    secret.mkdir()
    assert dossier_sans_lien(str(vol), 'a/b') == f'{vol}/a/b' and (vol / 'a' / 'b').is_dir()
    os.symlink(secret, vol / 'projets')
    with pytest.raises(PlanError, match='lien'):
        dossier_sans_lien(str(vol), 'projets')
    with pytest.raises(PlanError, match='lien'):
        dossier_sans_lien(str(vol), 'projets/sous')
    assert not (secret / 'sous').exists()
    (vol / 'fichier').write_text('x')
    with pytest.raises(PlanError):
        dossier_sans_lien(str(vol), 'fichier')


DISK = '/dev/disk/by-id/wwn-0x6000c29c9bd0f6429900589b2fb37db8'


def etat(**kw):
    d = {'volume_groups': [{'name': 'vg-data', 'pvs': [DISK], 'thin_pool': {'size_gib': 50}}],
         'volumes': [{'name': 'lv', 'vg': 'vg-data', 'thin': True, 'size_gib': 5, 'fs': 'xfs'}]}
    d.update(kw)
    return DesiredState.model_validate(d)


def test_partage_smb_et_acl_sur_un_lien_refuses(tmp_path, monkeypatch):
    import kstore.schema
    monkeypatch.setattr(kstore.schema, 'SRV', str(tmp_path))
    vol = tmp_path / 'lv'
    vol.mkdir()
    cible = tmp_path / 'etc-kstore'
    cible.mkdir()
    os.symlink(cible, vol / 'docs')                    # posé par un utilisateur d'un autre partage du volume
    st = etat(smb_shares=[{'name': 'docs', 'volume': 'lv', 'subpath': 'docs',
                           'acl': [{'principal': 'g1', 'perm': 'full'}]}])
    monkeypatch.setattr(shares, 'directory', lambda: {'mode': 'local'})
    for nom, f in (('read', lambda *a, **k: ''), ('registry_dump', lambda: ''), ('_resolve_principal', lambda *a: None),
                   ('current_acl', lambda p: ''), ('run', lambda *a, **k: None), ('write_atomic', lambda *a, **k: None),
                   ('_import_registry', lambda *a: None), ('_reload_smb', lambda: None), ('fault', lambda *a: None)):
        monkeypatch.setattr(shares, nom, f)
    modes = []
    monkeypatch.setattr(shares.os, 'chmod', lambda p, m, **k: modes.append(p))
    units = shares.plan_smb(st)
    assert any(u.title.startswith('ACL') for u in units)
    for u in units:
        with pytest.raises(PlanError, match='lien'):
            u.do()
    assert not modes                                   # jamais de chmod 0770 ni de setfacl sur la cible du lien


def test_purge_corbeille_sans_suivre_un_lien_pose_pendant_la_purge(tmp_path, monkeypatch):
    racine = tmp_path / 'lv'
    sous = racine / '.corbeille' / 'alice' / 'sous'
    sous.mkdir(parents=True)
    now = time.time()
    vieux = sous / 'cle.pem'
    vieux.write_text('corbeille')
    os.utime(vieux, (now - 40 * 86400, now - 40 * 86400))
    dehors = tmp_path / 'etc-kstore'
    dehors.mkdir()
    secret = dehors / 'cle.pem'
    secret.write_text('secret de la machine')
    os.utime(secret, (now - 40 * 86400, now - 40 * 86400))
    vrai = os.fwalk

    def course(top, *a, **k):
        # l'utilisateur remplace son dossier par un lien vers les clés de la machine pendant la purge
        for d, dirs, files, dfd in vrai(top, *a, **k):
            if d.endswith('/sous') and not os.path.islink(d):
                os.rename(d, d + '-deplace')
                os.symlink(dehors, d)
            yield d, dirs, files, dfd
    monkeypatch.setattr(shares.os, 'fwalk', course)
    s = etat(smb_shares=[{'name': 'docs', 'volume': 'lv', 'recycle': True, 'recycle_days': 30}])
    monkeypatch.setattr(shares, 'share_path', lambda st, sh: str(racine))
    shares.recycle_purge(s, now=now)
    assert secret.exists()                             # jamais supprimé au travers du lien
    assert not (racine / '.corbeille' / 'alice' / 'sous-deplace' / 'cle.pem').exists()


def test_corbeille_chmod_jamais_au_travers_d_un_lien(tmp_path):
    cible = tmp_path / 'cle'
    cible.write_text('x')
    os.chmod(cible, 0o644)
    d = tmp_path / 'c'
    d.mkdir()
    os.symlink(cible, d / 'alice')
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        corbeille._chmod_sans_lien(fd, 'alice', os.getuid())
    finally:
        os.close(fd)
    assert (os.stat(cible).st_mode & 0o777) == 0o644


# ============================================================================== N3-3 : .kbak contrôlé avant toute écriture
def test_metadonnees_kbak_controlees_avant_ecriture():
    kb.controler_extra(None)
    kb.controler_extra({'accounts': [{'kind': 'user', 'name': 'bob', 'uid': 10001, 'groups': []}],
                        'services': {'smbd.service': {'enabled': 'enabled'}}, 'ha': {'enabled': False}})
    for mauvais in ([], {'accounts': 'bob'}, {'accounts': [1]}, {'accounts': [{'kind': 'user', 'name': 'b', 'uid': '0'}]},
                    {'services': []}, {'services': {'x': 'enabled'}}, {'ha': 'oui'}):
        with pytest.raises(kb.Erreur):
            kb.controler_extra(mauvais)


def test_base_sqlite_controlee(tmp_path):
    p = tmp_path / 'b.db'
    c = sqlite3.connect(p)
    c.execute('CREATE TABLE t(x)')
    c.commit()
    c.close()
    assert kb.sqlite_valide(p.read_bytes())
    assert not kb.sqlite_valide(b'pas une base')
    assert not kb.sqlite_valide(b'SQLite format 3\x00' + b'\xff' * 4000)


@pytest.mark.parametrize('prefixe', ['', 'arm64_'])                  # noms publiés en amd64 et en arm64
def test_sums_source_locale_refuse_les_liens(socle_mod, tmp_path, monkeypatch, prefixe):
    monkeypatch.setattr(socle_mod, '_nom_publie', lambda n: prefixe + n)
    """1.9.5 (revue du socle du plugin vCenter, 2026-12-27) : root copiait SHA256SUMS(.gpg) du dossier d'envoi (écrit
    par le service) avec shutil.copyfile, qui suit les liens : un lien vers un fichier de root (ou /dev/zero) était lu
    par root. Ouverture sans suivre de lien, fichier ordinaire et taille bornée exigés."""
    run = tmp_path / 'run'
    run.mkdir()
    monkeypatch.setattr(socle_mod, 'RUN', str(run))
    secret = tmp_path / 'secret-root'
    secret.write_text('clé de root')
    src = tmp_path / 'envoi'
    src.mkdir()
    (src / f'{prefixe}SHA256SUMS').symlink_to(secret)
    (src / f'{prefixe}SHA256SUMS.gpg').write_bytes(b'x')
    with pytest.raises(socle_mod.SocleErreur, match='lien'):
        socle_mod._sums_source(str(src))
    (src / f'{prefixe}SHA256SUMS').unlink()
    os.mkfifo(src / f'{prefixe}SHA256SUMS')
    with pytest.raises(socle_mod.SocleErreur, match='ordinaire'):
        socle_mod._sums_source(str(src))
    (src / f'{prefixe}SHA256SUMS').unlink()
    (src / f'{prefixe}SHA256SUMS').write_bytes(b'0' * ((4 << 20) + 2))
    with pytest.raises(socle_mod.SocleErreur, match='trop grand'):
        socle_mod._sums_source(str(src))
