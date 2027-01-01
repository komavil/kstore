# SPDX-License-Identifier: AGPL-3.0-or-later
"""kstore sur ksocle.appliance : identité de la console, copie à l'arrêt, réinitialisation, accès système, aucun code en double."""
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import types

import pytest
from ksocle.appliance import controle
from outils_admin import MDP, client, compte, connecte

from kstore import appbackup as kb
from kstore import appliance, firstconfig, reinit, socle_kstore, voie
from kstore.agent import appbackup as ab
from kstore.agent import confirmation, ha, network, server, system
from kstore.agent.plan import PlanError
from kstore.api import socle as socle_api
from kstore.schema import DesiredState

RACINE = pathlib.Path(__file__).resolve().parents[2]
F = appliance.moteur.FORMAT
HOTE = socket.gethostname()

RESEAU = {'ethernets': [{'name': 'ens1', 'role': 'mgmt', 'addresses': ['192.0.2.10/24', '2001:db8::10/64', '192.0.2.11/24'], 'gateway4': '192.0.2.254',
                         'dns': ['192.0.2.53'], 'search': ['exemple.lan']},
                        {'name': 'ens2'}, {'name': 'ens3'}],
          'bonds': [{'name': 'bond0', 'interfaces': ['ens2', 'ens3'], 'role': 'storage', 'addresses': ['198.51.100.10/24'], 'mtu': 9000}],
          'vlans': [{'name': 'bond0.20', 'id': 20, 'link': 'bond0', 'addresses': ['203.0.113.10/24']}],
          'firewall': {'enabled': True, 'rules': [{'service': 'web'}, {'service': 'ssh'}]}, 'web_listen': '192.0.2.10'}


def doc(**plus) -> dict:
    return F.valider({'format': 'kstore-config', 'version': 1, 'system': {'hostname': 'k1', 'timezone': 'Europe/Paris', 'ntp': ['192.0.2.123']},
                      'network': {'full': RESEAU}, 'storage': {'users': [{'name': 'bob', 'uid': 10001}]}, **plus})


# ================================================================================================ identité (console, page de setup)
def test_identite_inchangee_ne_change_rien():
    d = doc()
    assert F.texte(F.avec_identite(d, F.identite(d))) == F.texte(d)
    assert F.texte(F.lire(F.texte(d).encode())) == F.texte(d)


def test_identite_montre_l_agregat_pas_ses_cartes():
    i = F.identite(doc())
    assert [(x['carte'], x['vlan'], x['adresse']) for x in i['interfaces']] == [
        ('ens1', 0, '192.0.2.10/24'), ('bond0', 0, '198.51.100.10/24'), ('bond0', 20, '203.0.113.10/24')]
    assert (i['passerelle'], i['dns'], i['domaine']) == ('192.0.2.254', ['192.0.2.53'], 'exemple.lan')


def test_changer_l_adresse_garde_le_reste():
    d = doc()
    i = F.identite(d)
    i['interfaces'][0]['adresse'], i['passerelle'], i['dns'] = '192.0.2.20/24', '192.0.2.1', ['192.0.2.54', '192.0.2.55']
    n, avant = F.avec_identite(d, i)['network']['full'], d['network']['full']
    e = n['ethernets'][0]
    assert e['addresses'] == ['192.0.2.20/24', '2001:db8::10/64', '192.0.2.11/24'] and e['gateway4'] == '192.0.2.1'
    assert e['dns'] == ['192.0.2.54', '192.0.2.55'] and e['role'] == 'mgmt' and n['web_listen'] == '192.0.2.20'
    for k in ('bonds', 'vlans', 'firewall'):
        assert n[k] == avant[k]


def test_passage_en_dhcp_et_vlan_retire():
    d = doc()
    i = F.identite(d)
    i['interfaces'] = [{'carte': 'ens1', 'vlan': 0, 'mode': 'dhcp', 'adresse': ''}, i['interfaces'][1]]
    i.update(passerelle='', dns=[], domaine='')
    n = F.avec_identite(d, i)['network']['full']
    assert n['ethernets'][0]['dhcp4'] and n['ethernets'][0]['addresses'] == ['2001:db8::10/64'] and not n.get('vlans')
    assert not n.get('web_listen')                    # liée à une adresse qui n'existe plus


@pytest.mark.parametrize('faire,raison', [
    (lambda i: i['interfaces'].append({'carte': 'ens2', 'vlan': 0, 'mode': 'statique', 'adresse': '192.0.2.99/24'}), 'agrégat'),
    (lambda i: i.update(passerelle='10.1.1.1'), 'aucune carte')])
def test_identite_refusee(faire, raison):
    d = doc()
    i = F.identite(d)
    faire(i)
    with pytest.raises(ValueError, match=raison):
        F.avec_identite(d, i)


def test_noeud_de_cluster_nom_et_reseau_refuses():
    d = {**doc(), 'ha': {'cluster': 'kha'}}
    for cle, v in (('hostname', 'autre'), ('dns', ['192.0.2.99'])):
        with pytest.raises(ValueError, match='cluster'):
            F.avec_identite(d, {**F.identite(d), cle: v})


# ================================================================================================ crochets de la console
def test_console_lire_et_ecrire(tmp_path, capsys):
    c, i, s = tmp_path / 'c', tmp_path / 'i', tmp_path / 's'
    c.write_text(F.texte(doc()))
    assert appliance.console(['lire', str(c)]) == 0
    ident = json.loads(capsys.readouterr().out)
    assert ident['hostname'] == 'k1' and ident['langue'] in ('fr', 'en')
    i.write_text(json.dumps({**ident, 'hostname': 'k2'}))
    assert appliance.console(['ecrire', str(c), str(i), '/dev/null', str(s)]) == 0
    assert F.lire(s.read_bytes())['system']['hostname'] == 'k2' and s.stat().st_mode & 0o777 == 0o600
    i.write_text(json.dumps({**ident, 'passerelle': '10.1.1.1'}))
    assert appliance.console(['ecrire', str(c), str(i), '/dev/null', str(tmp_path / 's2')]) == 1
    assert 'aucune carte' in capsys.readouterr().err and not (tmp_path / 's2').exists()
    assert appliance.console(['autre']) == 2


def test_verifier_refuse_root_et_le_mauvais_mot_de_passe(base_vide, monkeypatch):
    for k, v in (('VAR', base_vide), ('DB', base_vide / 'kstore.db'), ('SECRETS', base_vide / 'secrets')):
        monkeypatch.setattr(confirmation, k, str(v))
    confirmation._echecs.clear()
    compte()
    assert appliance.verifier('kstore-admin', MDP) and not appliance.verifier('kstore-admin', 'faux')
    monkeypatch.setattr(confirmation, 'verifier', lambda *a: True)
    assert not appliance.verifier('root', MDP)


# ================================================================================================ copie à l'arrêt
def test_destination(tmp_path, monkeypatch, capsys):
    a, b = tmp_path / 'a', tmp_path / 'b'
    a.mkdir()
    b.mkdir()
    fichiers = {'a': a, 'b': b}

    class Dest:
        def __init__(self, d, pw, ext, valide):
            assert ext == '.kconf' and valide('x.kconf') and not valide('x.kbak')
            self.d = fichiers[d['id']]

        def ecrire(self, src, nom):
            if not self.d.is_dir():
                raise OSError('destination injoignable')
            (self.d / nom).write_bytes(pathlib.Path(src).read_bytes())

        def lister(self):
            return [{'name': f.name} for f in self.d.iterdir()]

        def lire(self, nom, vers, taille):
            pathlib.Path(vers).write_bytes((self.d / nom).read_bytes()[:taille])

        def supprimer(self, nom):
            (self.d / nom).unlink()
    dests = []
    monkeypatch.setattr(ab, 'config', lambda strict=False: {'destinations': dests})
    monkeypatch.setattr(ab, '_secrets_lire', dict)
    monkeypatch.setattr(ab, '_Dest', Dest)
    monkeypatch.setattr(appliance.os, 'makedirs', lambda *a, **k: None)
    src, recu = tmp_path / 'src', tmp_path / 'recu'
    src.write_text('config')
    assert appliance.destination(['envoyer', str(src), 'k1.kconf']) == appliance.SANS_DESTINATION
    dests += [{'id': 'a', 'enabled': True}, {'id': 'b', 'enabled': True}, {'id': 'c', 'enabled': False}]
    assert appliance.destination(['envoyer', str(src), 'k1.kconf']) == 0
    assert (a / 'k1.kconf').read_text() == (b / 'k1.kconf').read_text() == 'config'
    capsys.readouterr()
    assert appliance.destination(['lister']) == 0 and capsys.readouterr().out == 'k1.kconf\n'
    assert appliance.destination(['recuperer', 'k1.kconf', str(recu), '1000']) == 0 and recu.read_text() == 'config'
    assert appliance.destination(['supprimer', 'k1.kconf']) == 0 and not list(a.iterdir()) and not list(b.iterdir())
    for nom in ('../x.kconf', '.x.kconf', 'x.kbak', 'x.kconf/..'):
        assert appliance.destination(['supprimer', nom]) == 2
    b.rmdir()                                         # une destination en panne : l'autre a sa copie, l'échec est dit
    assert appliance.destination(['envoyer', str(src), 'k2.kconf']) == 1 and (a / 'k2.kconf').exists()
    assert 'injoignable' in capsys.readouterr().err


def test_reglages_de_sauvegarde_illisibles(tmp_path, monkeypatch, capsys):
    """65 pour des réglages illisibles, jamais « aucune destination » ; la page, elle, montre les réglages par défaut."""
    from kstore.agent import appbackup as ab
    monkeypatch.setattr(ab, 'CONF', str(tmp_path / 'appbackup.json'))
    assert appliance.destination(['lister']) == appliance.SANS_DESTINATION
    for abime in ('{"destinations": [', '{"destinations": [{"type": "inconnu"}]}'):
        (tmp_path / 'appbackup.json').write_text(abime)
        capsys.readouterr()
        assert appliance.destination(['lister']) == 65 and 'illisibles' in capsys.readouterr().err
        assert ab.config() == ab.DEFAUT
    (tmp_path / 'appbackup.json').unlink()
    (tmp_path / 'appbackup.json').mkdir()                      # ne se lit pas (OSError), même pour root
    assert appliance.destination(['lister']) == 65


# ================================================================================================ réinitialisation
@pytest.fixture
def machine(monkeypatch):
    m = {'conf': {'mode': 'ap'}, 'role': 'passive', 'drbd': {'cs': 'Connected', 'disk': 'UpToDate', 'peer_disk': 'UpToDate', 'role': 'Secondary'}, 'occupe': []}
    monkeypatch.setattr(ha, 'conf', lambda: m['conf'])
    monkeypatch.setattr(ha, 'role', lambda: m['role'])
    monkeypatch.setattr(ha, 'ressources', lambda c: ['kha'])
    monkeypatch.setattr(ha, 'drbd', lambda r: m['drbd'])
    monkeypatch.setattr(voie, 'occupe', lambda: (m['occupe'], []))
    monkeypatch.setattr(voie, 'en_pause', lambda: None)
    return m


def test_reinitialisation_refusee(machine, monkeypatch, capsys):
    assert reinit.refus() is None and reinit.crochet(['pret', 'reglages']) == 0
    machine['role'] = 'active'
    assert 'nœud actif' in reinit.refus()
    machine['role'] = 'passive'
    for k, v in (('role', 'Primary'), ('cs', 'SyncTarget'), ('disk', 'Inconsistent'), ('cs', 'StandAlone')):
        bon = dict(machine['drbd'])
        machine['drbd'][k] = v
        assert reinit.refus(), k
        assert reinit.crochet(['pret', 'donnees']) == 1
        machine['drbd'] = bon
    machine['occupe'] = ['formatage']
    assert 'formatage' in reinit.refus()
    machine['conf'], machine['occupe'] = None, []
    assert reinit.refus() is None                      # machine seule
    monkeypatch.setattr(ha, 'conf', lambda: 1 / 0)     # état illisible : rien n'est effacé
    assert reinit.crochet(['pret', 'donnees']) == 1 and 'contrôle impossible' in capsys.readouterr().err
    assert reinit.crochet(['pret', 'tout']) == 2


def test_operation_refusee_avant_la_confirmation(machine, monkeypatch):
    machine['role'] = 'active'
    monkeypatch.setattr(server, '_sk', lambda: pytest.fail('socle appelé'))
    with pytest.raises(PlanError, match='nœud actif'):
        server.OPS['socle.reinitialiser'][1]({'choix': 'donnees', '_actor': 'x', 'confirmation': None})
    # le crochet « pret » tourne pendant cette opération : elle ne se compte pas comme un travail en cours
    assert 'socle.reinitialiser' in voie.REDEMARRAGES and 'socle.reinitialiser' in server.SANS_VERROU


def test_reinitialisation_ne_lance_aucune_commande_de_stockage(tmp_path, monkeypatch):
    racine = {k: tmp_path / k for k in ('etc', 'var', 'agent')}
    for d in racine.values():
        d.mkdir()
    (racine['etc'] / 'ha.key').write_text('x')
    (racine['etc'] / 'tls').mkdir()
    (racine['etc'] / 'tls/cert.pem').write_text('x')
    (racine['var'] / 'kstore.db').write_text('x')
    (racine['var'] / 'appbackup').mkdir()
    (racine['var'] / 'appbackup/a.kbak').write_text('sauvegarde')
    ailleurs = tmp_path / 'volume'
    ailleurs.mkdir()
    (ailleurs / 'donnee').write_text('précieux')
    (racine['var'] / 'lien').symlink_to(ailleurs)
    monkeypatch.setattr(reinit, 'dossiers', lambda: [str(d) for d in racine.values()])
    monkeypatch.setattr(reinit, 'GARDES', (str(racine['var'] / 'appbackup'),))
    monkeypatch.setattr(reinit, 'MARQUE', str(racine['agent'] / 'reinitialisee'))
    monkeypatch.setattr(kb, 'audit_conserver', lambda *a: None)
    cmds = []
    monkeypatch.setattr(subprocess, 'run', lambda a, **k: cmds.append(a[0]) or subprocess.CompletedProcess(a, 0, '', ''))
    monkeypatch.setattr(reinit.tempfile, 'mkdtemp', lambda **k: str(tmp_path / 'racine'))
    for choix in ('reglages', 'donnees', 'reglages'):               # rejouable
        (tmp_path / 'racine').mkdir()
        assert reinit.crochet(['appliquer', choix]) == 0
        assert (racine['agent'] / 'reinitialisee').read_text() == choix + '\n'
    assert not list(racine['etc'].iterdir()) and [x.name for x in racine['var'].iterdir()] == ['appbackup']
    assert (racine['var'] / 'appbackup/a.kbak').read_text() == 'sauvegarde' and (ailleurs / 'donnee').read_text() == 'précieux'
    assert set(cmds) <= {'mount', 'umount', 'cp'}
    src = (RACINE / 'kstore/reinit.py').read_text()
    assert not re.search(r'wipefs|mkfs|zpool|lvremove|vgremove|mdadm|drbdadm|sgdisk|blkdiscard|/dev/', src)


def test_reinitialisation_n_entre_jamais_dans_un_volume_monte(tmp_path):
    """Vrais montages dans un espace de noms (unshare) : volume ordinaire, volume lié du même disque, deux dossiers gardés par le
    socle imbriqués. Tout le reste est effacé, les sauvegardes locales restent."""
    espace = ['unshare', '--map-root-user', '--mount', '--propagation', 'private']
    if subprocess.run([*espace, 'true'], capture_output=True, timeout=20).returncode:
        pytest.skip('espace de noms refusé ici')
    code = """
import subprocess, sys
from pathlib import Path
from kstore import reinit
t = Path(sys.argv[1]); var, disque, volume = t / 'var', t / 'disque', t / 'volume'
def monter(*a): subprocess.run(['mount', *map(str, a)], check=True)
for d in (var, disque / 'sous/ordinaire', disque / 'sous/lie', disque / 'appbackup', volume): d.mkdir(parents=True)
for f in (disque / 'base', disque / 'sous/reglage', disque / 'appbackup/a.kbak', disque / '.socle-init', volume / 'donnee'): f.write_text('x')
monter('--bind', disque, var)
monter('-t', 'tmpfs', 't', var / 'sous/ordinaire'); (var / 'sous/ordinaire/donnee').write_text('x')
monter('--bind', volume, var / 'sous/lie')
reinit.dossiers, reinit.GARDES, reinit.MARQUE, reinit._contenu_initial = lambda: [str(var)], (str(var / 'appbackup'),), str(t / 'm/marque'), lambda c: None
assert reinit.crochet(['appliquer', 'reglages']) == 0
print(sorted(str(p.relative_to(var)) for p in var.rglob('*')))
"""
    p = subprocess.run([*espace, sys.executable, '-c', code, str(tmp_path)], capture_output=True, text=True, timeout=60,
                       env={**os.environ, 'PYTHONPATH': os.pathsep.join(sys.path)})
    assert p.returncode == 0, p.stderr
    assert p.stdout.splitlines()[-1] == str(['.socle-init', 'appbackup', 'appbackup/a.kbak', 'sous', 'sous/lie', 'sous/lie/donnee',
                                             'sous/ordinaire', 'sous/ordinaire/donnee'])
    assert (tmp_path / 'volume/donnee').exists()


def test_reinitialisation_incomplete_rien_ne_demarre(tmp_path, monkeypatch):
    """Marque du socle encore là : ni moteur, ni interface ; l'accueil le dit et n'affiche ni compte ni code."""
    from kstore import cli
    for u in ('agent', 'api', 'ha', 's3', 'repl-sshd', 'witness'):
        u_ = (RACINE / f'packaging/systemd/kstore-{u}.service').read_text()
        assert '\nConditionPathExists=!/run/socle/conf/reinit.json\n' in u_[:u_.index('[Service]')], u
    monkeypatch.setattr(socle_kstore, 'actif', lambda: True)
    monkeypatch.setattr(socle_kstore, 'socle', lambda: types.SimpleNamespace(CONF=str(tmp_path)))
    monkeypatch.setattr(cli, 'ACCUEIL', str(tmp_path / 'i/accueil.json'))
    monkeypatch.setattr(cli, 'ISSUE', str(tmp_path / 'i/kstore.issue'))
    assert not reinit.en_attente()
    (tmp_path / 'reinit.json').write_text('{"choix": "reglages"}')
    for geste in (cli.firstboot, cli.banniere):
        geste()
        a = json.loads((tmp_path / 'i/accueil.json').read_text())
        assert a == cli.REINIT_INACHEVEE and 'INCOMPLÈTE' in (tmp_path / 'i/kstore.issue').read_text()
        (tmp_path / 'i/accueil.json').unlink()


def test_apres_reinitialisation_aucun_disque_du_premier_demarrage():
    s = {'format': 1, 'pools': [{'name': 'tank'}], 'volumes': [{'name': 'v'}], 'wipe_disks': ['sdb'], 'syslog': {'host': '192.0.2.5'}}
    assert firstconfig._sans_disques(s) == {'format': 1, 'syslog': {'host': '192.0.2.5'}}
    assert firstconfig._sans_disques({k: v for k, v in s.items() if k != 'syslog'}) is None
    src = (RACINE / 'kstore/firstconfig.py').read_text()
    assert src.index('os.path.lexists(reinit.MARQUE)') < src.index('sections = [k for k in cfgfile.TITRES if')


# ================================================================================================ mot de passe root du déploiement
def test_mot_de_passe_root_du_deploiement(monkeypatch):
    poses, alertes = [], []

    class Acces:
        def root_mot_de_passe(self, secret, auteur, confirmation):
            if len(secret) < 12:
                raise ValueError('12 caractères minimum')
            poses.append((secret, confirmation))

    class Sk:
        CONSOLE = object()

        def _acces(self):
            return Acces()
    sk = Sk()
    monkeypatch.setattr(socle_kstore, 'socle', lambda: sk)
    monkeypatch.setattr(socle_kstore, 'alerte', lambda cle, niveau, msg, titre=None: alertes.append((cle, msg)))
    monkeypatch.setattr(socle_kstore, 'actif', lambda: False)
    assert firstconfig.root_ovf({'root_password': MDP}) is None and not poses
    monkeypatch.setattr(socle_kstore, 'actif', lambda: True)
    assert firstconfig.root_ovf({}) is None
    r = firstconfig.root_ovf({'root_password': MDP})
    assert r['ok'] and poses == [(MDP, Sk.CONSOLE)] and MDP not in json.dumps(r)
    r = firstconfig.root_ovf({'root_password': 'court'})
    assert not r['ok'] and 'court' not in r['detail'] and alertes[0][0] == 'kstore-root'
    ovf = (RACINE / 'packaging/socle/ovf-produit.xml').read_text()
    prop = re.search(r'<Property ovf:key="kstore\.root_password"[^>]*>', ovf).group(0)
    assert 'ovf:password="true"' in prop and 'ovf:value=""' in prop and ovf.count('kstore.root_password.label') == 2


# ================================================================================================ accès système : API
@pytest.fixture
def api(base_vide, monkeypatch):
    envoyes = []
    monkeypatch.setattr(socle_api, 'actif', lambda: True)
    monkeypatch.setattr(socle_api.agent, 'http', lambda op, args=None, actor='api', timeout=120: envoyes.append((op, args)) or {'ouvert': True, 'ssh': False})
    compte()
    return envoyes


def test_acces_systeme_par_l_api(api):
    c = connecte()
    p = {'machine': HOTE, 'secret': MDP}
    assert c.get('/api/v1/immuable/acces').json()['actif'] is True
    api.clear()
    for route, corps in (('acces', {'duree': '1h'}), ('acces/root', {'nouveau': MDP}), ('acces/cles', {'cles': []}), ('reinitialiser', {'choix': 'reglages'})):
        for faux in ({}, {**p, 'secret': 'faux'}, {**p, 'machine': 'autre'}):
            assert c.post(f'/api/v1/immuable/{route}', json={**corps, **faux}).status_code in (400, 401), (route, faux)
        assert not api
        r = c.post(f'/api/v1/immuable/{route}', json={**corps, **p})
        assert r.status_code == 200, r.text
        op, args = api.pop()
        assert args['confirmation'] == {'machine': HOTE, 'utilisateur': 'kstore-admin', 'secret': MDP, 'source': 'local'} and op in server.OPS
    assert c.delete('/api/v1/immuable/acces').status_code == 200 and api.pop()[0] == 'socle.acces_fermer'      # fermer : sans confirmation


def test_acces_systeme_reserve_aux_administrateurs(api):
    compte(nom='lecteur', role='reader')
    c = connecte(nom='lecteur')
    for f in (c.get, c.delete):
        assert f('/api/v1/immuable/acces').status_code == 403
    for route in ('acces', 'acces/root', 'acces/cles', 'reinitialiser'):
        assert c.post(f'/api/v1/immuable/{route}', json={}).status_code == 403
        assert client().post(f'/api/v1/immuable/{route}', json={}).status_code == 401
    assert not api


def test_hors_appliance(base_vide, monkeypatch):
    monkeypatch.setattr(socle_api, 'actif', lambda: False)
    compte()
    c = connecte()
    assert c.get('/api/v1/immuable/acces').json() == {'actif': False}
    assert c.post('/api/v1/immuable/acces', json={'machine': HOTE, 'secret': MDP, 'duree': '1h'}).status_code == 404


# ================================================================================================ SSH : seulement par l'accès système
def test_ssh_jamais_service_permanent_sur_l_appliance(monkeypatch):
    etat = DesiredState.model_validate({'services': [{'name': 'ssh', 'enabled': True}]})       # état repris d'une 1.9.x
    monkeypatch.setattr(system, 'unit_props', lambda u: {'LoadState': 'masked'})
    monkeypatch.setattr(ha, 'conf', lambda: None)
    monkeypatch.setattr(ha, 'temoin_conf', lambda: None)
    regles = {'enabled': True, 'rules': [
        {'service': s, 'interfaces': [], 'sources': []} for s in ('web', 'ssh')]}
    monkeypatch.setattr(socle_kstore, 'actif', lambda: True)
    assert system.plan_services(etat) == [] and 'ssh' not in {s['service'] for s in system.services_observe()}
    assert '443' in network.nft_conf(regles) and '{ 22 }' not in network.nft_conf(regles)
    monkeypatch.setattr(socle_kstore, 'actif', lambda: False)
    assert '{ 22 }' in network.nft_conf(regles)
    with pytest.raises(PlanError):
        system.plan_services(etat)


def test_regle_ssh_remise_apres_chaque_rechargement(monkeypatch):
    cmds = []
    monkeypatch.setattr(network, 'run', lambda a, **k: cmds.append(a))
    monkeypatch.setattr(socle_kstore, 'actif', lambda: True)
    network._ssh_rouvrir()
    assert cmds == [['/usr/sbin/socle', 'ssh-parefeu']]
    src = (RACINE / 'kstore/agent/network.py').read_text()
    assert src.count("run(['nft', '-f', NFT_FILE])") == src.count("run(['nft', '-f', NFT_FILE])\n        _ssh_rouvrir()")
    assert 'ExecStartPost=-/usr/sbin/socle ssh-parefeu' in (RACINE / 'packaging/systemd/kstore-firewall.service').read_text()


def test_cles_d_une_image_classique_non_reprises(tmp_path, monkeypatch):
    src = tmp_path / 'src'
    for f in ('etc/ssh/ssh_host_ed25519_key', 'home/kstore-ops/.ssh/authorized_keys', 'etc/hostname'):
        (src / f).parent.mkdir(parents=True, exist_ok=True)
        (src / f).write_text('x\n')
    data, _ = kb.creer('phrase-de-passe-longue', str(src), {'host': 'k1', 'version': '1.9.12'}, {})
    for actif in (False, True):
        monkeypatch.setattr(socle_kstore, 'actif', lambda actif=actif: actif)
        dst = tmp_path / str(actif)
        dst.mkdir()
        kb.restaurer_fichiers(kb.ouvrir(data, 'phrase-de-passe-longue'), str(dst), chown=False)
        assert (dst / 'etc/hostname').exists()
        assert (dst / 'etc/ssh/ssh_host_ed25519_key').exists() is (dst / 'home/kstore-ops/.ssh/authorized_keys').exists() is (not actif)


# ================================================================================================ aucun code en double
def test_aucune_fonction_de_ksocle_recopiee():
    """ksocle.appliance.controle attend l'arborescence « appliance/<appli>_socle » des applis web ; kstore, dont le moteur est plus
    large, a la sienne. Même mesure ici : aucune fonction, au nom près, commune avec ksocle.appliance."""
    def corps(dossier, sauf=()):
        return {(n, c): p.name for p in dossier.rglob('*.py') if not any(x in p.parts for x in sauf) for n, c in controle._fonctions(p).items()}
    ici, la = corps(RACINE / 'kstore', ('_vendor',)), corps(RACINE / 'kstore/_vendor/ksocle/appliance')
    assert len(ici) > 1000 and len(la) > 80
    assert not {f'{ici[k]}:{k[0]} = {la[k]}' for k in ici.keys() & la.keys()}


def test_rien_ne_reste_de_l_ancien_mode_maintenance():
    app = (RACINE / 'packaging/socle/app.conf').read_text()
    for x in ('SOCLE_CONSOLE=', 'SOCLE_CONFIG_APPLIQUER=', 'SOCLE_CONFIG_DESTINATION=', 'SOCLE_REINITIALISER=', 'SOCLE_COULEUR='):
        assert x in app
    assert 'SOCLE_COMPTE_MAINTENANCE' not in app and 'ssh_host' not in app and not (RACINE / 'packaging/page-setup').exists()
    textes = [p for p in (RACINE / 'kstore').rglob('*') if p.suffix in ('.py', '.js', '.json', '.html') and '_vendor' not in p.parts]
    for p in textes:
        t = p.read_text(encoding='utf-8')
        if p.name.startswith(('ha', 'majcluster')):
            continue                                    # cluster : maintenance d'un nœud, seul sens gardé
        # dictionnaire anglais : « mode maintenance » y est celui des pages du cluster
        for reste in (*(() if p.name == 'en.json' else ('mode maintenance',)), 'SSH de maintenance', '/api/access/ssh', 'ssh_access', 'maintenance_ouvrir', 'compte de maintenance'):
            assert reste.lower() not in t.lower(), (p.name, reste)


# ================================================================================================ retour à une ancienne version
def _revenir(tmp_path, actuelle: dict, ancienne: dict) -> dict:
    a, b, s = (tmp_path / x for x in ('actuelle', 'ancienne', 'sortie'))
    a.write_text(F.texte(actuelle))
    b.write_text(F.texte(ancienne))
    assert appliance.revenir([str(a), str(b), str(s)]) == 0
    assert s.stat().st_mode & 0o777 == 0o600
    return F.lire(s.read_bytes())


def test_compte_supprime_puis_retour_a_la_version_d_avant(tmp_path):
    ancienne = doc(system={'hostname': 'k0', 'timezone': 'Europe/Paris', 'ntp': []})
    d = _revenir(tmp_path, doc(storage={'users': []}), ancienne)
    assert not d['storage'].get('users') and d['system']['hostname'] == 'k0'
    # interface web, « Différences et retour » : même règle
    from kstore import configfile as cf
    s = cf.parse_text(socle_kstore.filtrer_version(F.texte(ancienne), DesiredState().model_dump()))
    assert not (s.get('storage') or {}).get('users')


def test_retour_garde_stockage_annuaire_et_cluster(tmp_path, capsys):
    ad = {'directory': {'ad': {'realm': 'ad.exemple.lan'}}}
    d = _revenir(tmp_path, doc(), doc(**ad, storage={'users': [{'name': 'eve', 'uid': 10009}]}))
    assert 'directory' not in d and [u['name'] for u in d['storage']['users']] == ['bob']
    a, b = tmp_path / 'x', tmp_path / 'y'
    a.write_text(F.texte(doc()))
    b.write_text('format: autre\n')
    assert appliance.revenir([str(a), str(b), str(tmp_path / 'z')]) == 1 and not (tmp_path / 'z').exists()
    assert capsys.readouterr().err.strip() and appliance.revenir([]) == 2


def test_retour_refuse_sur_un_noeud_de_cluster():
    c = {**doc(), 'ha': {'cluster': 'kha'}}
    with pytest.raises(ValueError, match='cluster'):
        F.revenir(c, doc(system={'hostname': 'k0'}))


def test_acces_retires_depuis_restent_retires():
    iqn, a, b = 'iqn.2026-01.lan.exemple:c1', 'iqn.2026-01.lan.exemple:a', 'iqn.2026-01.lan.exemple:b'
    nqn = 'nqn.2026-01.lan.exemple:s1'
    avant = {'groups': [{'name': 'g1', 'gid': 10100}, {'name': 'g2', 'gid': 10101}],
             'users': [{'name': 'bob', 'uid': 10001, 'groups': ['g1', 'g2']}, {'name': 'eve', 'uid': 10002}],
             'smb_shares': [{'name': 'p', 'volume': 'v', 'guest_ok': True, 'acl': [{'principal': 'g1', 'perm': 'full'}, {'principal': 'g2', 'perm': 'full'}]},
                            {'name': 'ouvert', 'volume': 'v', 'acl': []},
                            {'name': 'perdu', 'volume': 'v', 'acl': [{'principal': 'eve', 'kind': 'user', 'perm': 'full'}]}],
             'nfs_exports': [{'volume': 'v', 'clients': [{'host': '192.0.2.1/32', 'squash': 'no_root_squash'}, {'host': '192.0.2.2/32'}]}],
             'iscsi_targets': [{'iqn': iqn, 'auth': 'none', 'luns': [{'lun': 0, 'volume': 'b0'}], 'acls': [{'initiator': a}, {'initiator': b}]}],
             'nvme_subsystems': [{'nqn': nqn, 'hosts': []}],
             's3': {'buckets': [{'name': 'bbb', 'volume': 'v'}], 'keys': [{'access_key': 'K1', 'buckets': ['*']}, {'access_key': 'K2', 'buckets': ['*']}]},
             'repl_recv': {'volume': 'v'}, 'metrics': {'public': True}}
    ici = {'groups': avant['groups'], 'users': [{'name': 'bob', 'uid': 10001, 'groups': ['g1'], 'disabled': True}],
           'smb_shares': [{'name': 'p', 'volume': 'v', 'acl': [{'principal': 'g1', 'perm': 'read'}]},
                          {'name': 'ouvert', 'volume': 'v', 'acl': [{'principal': 'g1', 'perm': 'full'}]}],
           'nfs_exports': [{'volume': 'v', 'subpath': '', 'clients': [{'host': '192.0.2.1/32', 'access': 'ro', 'squash': 'root_squash'}]}],
           'iscsi_targets': [{'iqn': iqn, 'auth': 'chap', 'chap_user': 'u', 'chap_secret': 'ref', 'acls': [{'initiator': a, 'luns': [0]}]}],
           'nvme_subsystems': [{'nqn': nqn, 'hosts': ['nqn.2026-01.lan.exemple:h']}],
           's3': {'buckets': [], 'keys': [{'access_key': 'K1', 'buckets': ['bbb'], 'access': 'ro'}]}}
    r = socle_kstore.garder_retires(json.loads(json.dumps(avant)), ici)
    assert [(u['name'], u['groups'], u['disabled']) for u in r['users']] == [('bob', ['g1'], True)]
    p, ouvert, perdu = r['smb_shares']
    assert p['acl'] == [{'principal': 'g1', 'perm': 'read'}] and p['guest_ok'] is False
    assert ouvert['acl'] == ici['smb_shares'][1]['acl']                    # liste vide = tout le monde : jamais rendue
    assert perdu['acl'] == [] and perdu['read_only'] is True and perdu['guest_ok'] is False
    assert r['nfs_exports'][0]['clients'] == [{'host': '192.0.2.1/32', 'access': 'ro', 'squash': 'root_squash'}]
    assert r['iscsi_targets'][0]['acls'] == [{'initiator': a, 'luns': [0]}] and r['iscsi_targets'][0]['auth'] == 'chap'
    assert r['nvme_subsystems'][0]['hosts'] == ['nqn.2026-01.lan.exemple:h']
    assert r['s3']['keys'] == [{'access_key': 'K1', 'buckets': ['bbb'], 'access': 'ro'}]
    assert r['repl_recv'] is None and not r['metrics']
    meme = json.loads(json.dumps(r))
    assert socle_kstore.garder_retires(meme, json.loads(json.dumps(r))) == r        # démarrage ordinaire : rien ne change
    # rien en service : la version est reprise entière
    assert socle_kstore.garder_retires(json.loads(json.dumps(avant)), None) == avant
