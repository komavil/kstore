# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réglages en service (kstore/agent/reglages.py) : lus sans aucun service, identiques à l'octet après application et redémarrage, et signés
aussitôt par chaque chemin qui les change ; jamais par un démarrage ni par une minuterie."""
import json
import os
import subprocess
import types

import pytest

from kstore import cli, heure, socle_kstore, voie
from kstore import configfile as cf
from kstore.agent import engine, ha, maintenance, network, reglages, server, shares, sysrun
from kstore.schema import DesiredState

RESEAU = {'ethernets': [{'name': 'ens192', 'role': 'mgmt', 'dhcp4': False, 'addresses': ['192.0.2.10/24'], 'gateway4': '192.0.2.254',
                         'dns': ['192.0.2.53'], 'mtu': 1500}], 'bonds': [], 'bridges': [], 'vlans': [], 'firewall': None, 'web_listen': None}
AA = {'mode': 'aa', 'cluster': 'kha', 'node': 'n1', 'peer': 'n2', 'local_ip': '10.9.0.1', 'peer_ip': '10.9.0.2', 'peer_mgmt': '192.0.2.11',
      'mgmt_ip': '192.0.2.10', 'iface': 'ens224', 'mgmt_iface': 'ens192', 'disk': '/dev/disk/by-id/a', 'disk_b': '/dev/disk/by-id/b',
      'vip': '192.0.2.100', 'vip_b': '192.0.2.101', 'prefix': 24, 'port_drbd': 7789, 'port_ha': 7790}
AP = {k: v for k, v in AA.items() if k not in ('disk_b', 'vip_b')} | {'mode': 'ap'}


@pytest.fixture
def m(tmp_path, monkeypatch):
    """Machine réglée, système immuable actif ; socle qui signe une version seulement si le texte change."""
    x = types.SimpleNamespace(versions=[], alertes=[], tmp=tmp_path)
    etc = tmp_path / 'etc'
    etc.mkdir()
    (etc / 'hostname').write_text('stockage-01\n')
    (etc / 'localtime').symlink_to('/usr/share/zoneinfo/Europe/Paris')
    ntp, net, ad, appl = etc / 'ntp.conf', tmp_path / 'network.json', tmp_path / 'directory.json', tmp_path / 'applied.json'
    ntp.write_text('[Time]\nNTP=192.0.2.123\n')
    net.write_text(json.dumps(RESEAU))
    x.ntp, x.net, x.ad, x.appl, x.ha, x.etc = ntp, net, ad, appl, tmp_path / 'ha.json', etc
    monkeypatch.setattr(heure, 'fichier', lambda racine='/': str(ntp))
    monkeypatch.setattr(heure, 'moteur', lambda racine='/': 'timesyncd')
    for mod, nom, v in ((network, 'NET_CONFIG', net), (shares, 'DIRECTORY', ad), (engine, 'APPLIED', appl), (ha, 'CONF', x.ha),
                        (reglages, 'HOSTNAME', etc / 'hostname'), (reglages, 'LOCALTIME', etc / 'localtime'), (socle_kstore, 'ETC', etc),
                        (socle_kstore, 'RAPPORT', tmp_path / 'rapport.json'), (network, 'NETPLAN_DIR', tmp_path / 'netplan'),
                        (network, 'NETPLAN_FILE', tmp_path / 'netplan/99.yaml'), (network, 'NFT_FILE', tmp_path / 'nft'),
                        (network, 'API_ENV', tmp_path / 'api.env'), (voie, 'RUN', tmp_path / 'run')):
        monkeypatch.setattr(mod, nom, str(v))
    (tmp_path / 'netplan').mkdir()

    class Sk:
        def config_enregistrer(self, chemin, auteur, motif):
            t = open(chemin).read()
            if x.versions and x.versions[-1][0] == t:
                return {'inchange': True}
            x.versions.append((t, auteur, motif))
            return {'n': len(x.versions)}

        def config_echec(self, erreur, auteur):
            x.alertes.append((erreur, auteur))

        def config_courante(self):
            return {'n': len(x.versions) or None, 'refusees': []}

        def config_liste(self):
            return [{'n': i + 1, 'valide': True} for i in reversed(range(len(x.versions)))]

        def config_lire(self, n):
            return x.versions[n - 1][0].encode()

        def alerte(self, *a):
            x.alertes.append(a)
    sk = Sk()
    monkeypatch.setattr(socle_kstore, 'actif', lambda: True)
    monkeypatch.setattr(socle_kstore, 'socle', lambda: sk)
    ecrire = sysrun.write_atomic
    monkeypatch.setattr(sysrun, 'write_atomic', lambda p, t, *a, **k: ecrire(str(tmp_path / 'signer') if p.startswith('/run/') else p, t, *a, **k))
    enr = sk.config_enregistrer
    sk.config_enregistrer = lambda p, a, mo: enr(str(tmp_path / 'signer'), a, mo)
    monkeypatch.setattr(sysrun, 'DEMARRAGE', False)
    monkeypatch.setattr(reglages, '_attente', {})
    x.sk = sk
    reglages.enregistrer('départ', 'essai')
    x.versions[-1] = (x.versions[-1][0], 'départ', '')
    return x


def ecrit(chemin, contenu):
    def f(a):
        chemin.write_text(contenu if isinstance(contenu, str) else json.dumps(contenu))
        return {'ok': True}
    return f


# ================================================================================================ lecture
def test_lecture_complete_sans_aucun_service(m, monkeypatch):
    """Pendant l'arrêt, timedated, winbind et le moteur sont déjà arrêtés : rien n'est demandé à un service."""
    def interdit(*a, **k):
        raise AssertionError(f'commande lancée : {a}')
    monkeypatch.setattr(subprocess, 'run', interdit)
    m.ad.write_text(json.dumps({'mode': 'ad', 'realm': 'exemple.lan', 'ou': None}))
    m.ha.write_text(json.dumps(AP))
    d = cf.parse_text(reglages.texte())
    assert d['system'] == {'hostname': 'stockage-01', 'timezone': 'Europe/Paris', 'ntp': ['192.0.2.123']}
    assert d['network']['full']['ethernets'][0]['addresses'] == ['192.0.2.10/24']
    assert d['directory'] == {'ad': {'realm': 'exemple.lan'}} and d['ha']['vip'] == '192.0.2.100'


def test_element_illisible_jamais_pris_pour_un_reglage_absent(m, monkeypatch, capsys):
    for casser in (lambda: (m.etc / 'hostname').write_text(''), lambda: m.net.write_text('{abîmé'), lambda: m.ad.write_text('{abîmé'),
                   lambda: ((m.etc / 'localtime').unlink(), (m.etc / 'localtime').symlink_to('/etc/ailleurs'))):
        avant = {p: p.read_bytes() for p in (m.etc / 'hostname', m.net) if p.exists()}
        casser()
        assert cli._socle(['socle-config-reelle']) == 1
        s = capsys.readouterr()
        assert s.out == '' and s.err.startswith('réglages en service : ')
        with pytest.raises(Exception):
            reglages.enregistrer('essai', 'moi')
        assert len(m.versions) == 1 and 'réglages non enregistrés' in m.alertes[-1][0]
        for p, t in avant.items():
            p.write_bytes(t)
        m.ad.unlink(missing_ok=True)


def test_fuseau_nom_du_lien(m):
    lien = m.etc / 'localtime'
    lien.unlink()
    assert reglages.fuseau() == 'UTC'                                       # localtime(5)
    lien.symlink_to('../usr/share/zoneinfo/US/Eastern')
    assert reglages.fuseau() == 'US/Eastern'


@pytest.mark.parametrize('conf', [None, AP, AA], ids=['seul', 'actif-passif', 'actif-actif'])
def test_export_application_redemarrage_export_identiques(m, conf, monkeypatch):
    """Version signée, appliquée au démarrage sur un système neuf, relue : mêmes octets, sur les deux nœuds et quel que soit leur rôle."""
    from kstore.agent import hascelle, identity, persistants
    monkeypatch.setattr(hascelle, 'controler', lambda: None)
    monkeypatch.setattr(persistants, 'ecarter', lambda: None)
    monkeypatch.setattr(identity, '_nss', lambda *a: None)
    monkeypatch.setattr(subprocess, 'run', lambda a, **k: subprocess.CompletedProcess(a, 0, '', ''))
    monkeypatch.setattr(network, 'observe', lambda: {'interfaces': [{'name': 'ens192', 'kind': 'ethernet'}]})
    if conf:
        m.ha.write_text(json.dumps(conf))
    m.appl.write_text(DesiredState.model_validate({'users': [{'name': 'bob', 'uid': 10001}]}).model_dump_json())
    reglages.enregistrer('réglé', 'moi')
    signe = m.versions[-1][0]
    n = len(m.versions)
    for f in ('hostname', 'localtime', 'ntp.conf'):                          # racine neuve à chaque démarrage
        (m.etc / f).unlink()
    (m.etc / 'localtime').symlink_to('/usr/share/zoneinfo/Etc/UTC')
    r = socle_kstore.appliquer_demarrage()
    assert r['ok'], r
    for role in ('active', 'passive', 'active'):
        monkeypatch.setattr(ha, 'role', lambda role=role: role)
        assert reglages.texte() == signe
    assert len(m.versions) == n and not reglages.vider()


# ================================================================================================ enregistrement
CHEMINS = {
    'host.set': ('etc/hostname', 'nouveau-01\n', 'admin1 (admin)'),
    'net.confirm': ('network.json', {**RESEAU, 'web_listen': '192.0.2.10'}, 'admin1 (admin)'),
    'net.direct': ('network.json', {**RESEAU, 'web_listen': '192.0.2.10'}, 'console'),
    'apply': ('applied.json', DesiredState.model_validate({'users': [{'name': 'bob', 'uid': 10001}]}).model_dump_json(), 'jeton api'),
    'ad.join': ('directory.json', {'mode': 'ad', 'realm': 'exemple.lan', 'ou': None}, 'admin1 (admin)'),
    'ha.setup': ('ha.json', AP, 'admin1 (admin)'),
    'ha.store': ('applied.json', DesiredState.model_validate({'users': [{'name': 'recu', 'uid': 10002}]}).model_dump_json(), 'nœud actif'),
    'appbackup.restore': ('network.json', {**RESEAU, 'web_listen': '192.0.2.10'}, 'admin1 (admin)'),
}


@pytest.mark.parametrize('op', CHEMINS)
def test_chaque_chemin_signe_une_version(m, op, monkeypatch):
    fichier, contenu, acteur = CHEMINS[op]
    f = m.tmp / fichier
    server.executer(op, True, ecrit(f, contenu), {'_actor': acteur})
    assert reglages.vider() and not reglages.vider()
    assert len(m.versions) == 2 and m.versions[-1][1:] == (acteur, f'changement : {op}')
    server.executer(op, True, ecrit(f, contenu), {'_actor': acteur})        # même contenu : aucune version de plus
    assert not reglages.vider() and len(m.versions) == 2


def test_les_operations_essayees_existent():
    assert set(CHEMINS) <= set(server.OPS) and all(server.OPS[o][0] for o in CHEMINS)


def test_operation_en_echec_qui_a_deja_change_un_reglage(m):
    def rate(a):
        (m.etc / 'hostname').write_text('autre-01\n')
        raise RuntimeError('fuseau inconnu')
    with pytest.raises(RuntimeError):
        server.executer('host.set', True, rate, {'_actor': 'admin1'})
    assert reglages.vider() and 'autre-01' in m.versions[-1][0]


def test_lecture_et_operation_sans_reglage_ne_signent_rien(m):
    server.executer('observe', False, lambda a: {}, {})
    server.executer('snapshot.create', True, lambda a: {}, {'_actor': 'admin1'})
    assert not reglages.vider() and len(m.versions) == 1


def test_demarrage_du_moteur_ne_signe_rien(m, monkeypatch):
    monkeypatch.setattr(sysrun, 'DEMARRAGE', True)
    server.executer('apply', True, ecrit(m.appl, '{}'), {'_actor': 'démarrage'})
    reglages.signaler('raid r1', 'suivi')
    assert not reglages.vider() and len(m.versions) == 1


def test_disque_remplace_par_le_fil_de_suivi(m, monkeypatch):
    m.appl.write_text(DesiredState().model_dump_json())
    monkeypatch.setattr(maintenance, '_storage', lambda: types.SimpleNamespace(_mdadm_conf=lambda: None))
    monkeypatch.setattr(engine, 'applied', lambda: DesiredState.model_validate({'raids': [{'name': 'r1', 'level': '1', 'disks': [
        f'/dev/disk/by-id/{x}' for x in 'ac']}]}))
    maintenance._maj_desire({'kind': 'md', 'target': 'r1', 'actor': 'admin1 (admin)', 'id': 'x'}, {'old': '/dev/disk/by-id/a', 'new': '/dev/disk/by-id/b'})
    assert reglages.vider() and m.versions[-1][1] == 'admin1 (admin)'


def test_plusieurs_operations_une_version(m):
    server.executer('host.set', True, ecrit(m.etc / 'hostname', 'b-01\n'), {'_actor': 'admin1'})
    server.executer('net.confirm', True, ecrit(m.net, {**RESEAU, 'web_listen': '192.0.2.10'}), {'_actor': 'admin1'})
    assert reglages.vider() and len(m.versions) == 2 and m.versions[-1][2] == 'changement : host.set, net.confirm'


def test_fil_d_enregistrement(m, monkeypatch):
    class Fin(BaseException):
        pass
    monkeypatch.setattr(reglages, 'REGROUPER', 0)
    server.executer('host.set', True, ecrit(m.etc / 'hostname', 'c-01\n'), {'_actor': 'admin1'})
    tours = []
    attendre = reglages._reveil.wait
    monkeypatch.setattr(reglages, '_reveil', types.SimpleNamespace(
        wait=lambda: attendre(5) if not tours.append(1) and len(tours) == 1 else (_ for _ in ()).throw(Fin()), clear=lambda: None, set=lambda: None))
    with pytest.raises(Fin):
        reglages._fil()
    assert 'c-01' in m.versions[-1][0]


# ================================================================================================ fil de surveillance du moteur
def test_fil_de_veille_du_moteur_tourne_vraiment(m, monkeypatch, capsys):
    """Le fil lui-même, pas ses gestes isolés : « name 'socle_kstore' is not defined » n'apparaissait qu'à son exécution."""
    class Fin(BaseException):
        pass
    faits = []
    monkeypatch.setattr(voie, 'reprendre', lambda: faits.append('reprendre'))
    monkeypatch.setattr(server, '_planifier_relance', lambda: faits.append('relance'))
    monkeypatch.setattr(server.redemarrage, 'veiller', lambda: faits.append('veiller'))
    monkeypatch.setattr(server.time, 'sleep', lambda s: (_ for _ in ()).throw(Fin()))
    with pytest.raises(Fin):
        server._veille()
    assert faits == ['reprendre', 'relance', 'veiller'] and capsys.readouterr().out == ''


def test_aucun_nom_utilise_sans_etre_defini():
    racine = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    p = subprocess.run(['python3', os.path.join(racine, 'packaging/socle-immuable/outils/noms_definis.py'), os.path.join(racine, 'kstore'),
                        os.path.join(racine, 'tests'), os.path.join(racine, 'tools'), os.path.join(racine, 'packaging')], capture_output=True, text=True)
    assert p.returncode == 0, p.stdout
