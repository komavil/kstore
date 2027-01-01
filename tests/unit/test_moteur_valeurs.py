# SPDX-License-Identifier: AGPL-3.0-or-later
"""Valeurs recopiées par root dans un fichier de configuration : aucune ne peut y ajouter une ligne, d'où qu'elle vienne (copie de
l'état du pair, état désiré, réseau, réplication). Les valeurs normales passent, sinon le cluster se bloquerait."""
import base64
import json
import subprocess
from types import SimpleNamespace

import pytest

from kstore import adresse, configfile, vsphere
from kstore.agent import alertes, appbackup, block, engine, ha, hagen, identity, network, repl, shares, system
from kstore.agent.plan import PlanError, sans_controle
from kstore.schema import DesiredState, NfsClient, NfsExport, NfsGlobals, SmbGlobals, Syslog, Volume

AD = {'mode': 'ad', 'realm': 'ad.exemple.lan', 'workgroup': 'EXEMPLE', 'ou': None, 'joined_at': 1, 'netbios': 'ESSAI', 'ha': 'essai', 'dc': None}
ODJ = base64.b64encode(b'jonction').decode()
CLE = 'ssh-ed25519 ' + 'A' * 68
ZONE = 'fe80::1%a\n   root preexec = /bin/sh'


@pytest.fixture()
def passif(tmp_path, monkeypatch):
    """Nœud passif d'un cluster, tous les fichiers du moteur dans un dossier."""
    lances = []

    def run(argv, **k):
        lances.append(argv)
        return SimpleNamespace(returncode=0, stdout='', stderr='')
    for m in (ha, hagen, identity, shares, repl, engine, block, system, alertes, network):
        for k, v in list(vars(m).items()):
            if isinstance(v, str) and v.startswith(('/etc/', '/var/', '/run/')):
                monkeypatch.setattr(m, k, str(tmp_path) + v)
        if hasattr(m, 'run'):
            monkeypatch.setattr(m, 'run', run)
        if hasattr(m, 'systemctl'):
            monkeypatch.setattr(m, 'systemctl', lambda *a, **k: None)
    monkeypatch.setattr(repl, 'FICHIERS_HA', {n: (str(tmp_path) + p, m) for n, (p, m) in repl.FICHIERS_HA.items()})
    monkeypatch.setattr(ha, 'state', lambda: {'role': 'passive'})
    monkeypatch.setattr(ha, 'conf', lambda: {'cluster': 'essai', 'node': 'n', 'peer': 'p'})
    monkeypatch.setattr(system, 'syslog_sync', lambda d: None)
    return SimpleNamespace(d=tmp_path, lances=lances)


def _fichiers(d):
    return sorted(str(p.relative_to(d)) for p in d.rglob('*') if p.is_file())


def _paquet(**ad):
    return {'applied': DesiredState().model_dump_json(), 'secrets': {}, 'ad': {'directory': dict(AD, **ad), 'odj': ODJ}}


@pytest.mark.parametrize('ad', [
    {'workgroup': 'EXEMPLE\n   username map script = /bin/sh -c id'}, {'realm': 'ad.exemple.lan\n   root preexec = id'},
    {'netbios': 'ESSAI\n   include = /tmp/x'}, {'workgroup': 'EXEMPLE\n'}, {'realm': 'ad.exemple.lan\n'}, {'dc': 'dc\nx'}, {'ou': 'OU=a\nb'},
    {'realm': None}, {'workgroup': ['A']}, {'mode': 'local'}, {'ha': 'autre'}, {'netbios': 'AUTRE'}, {'inconnu': 1}, {'joined_at': 'x'}])
def test_jonction_piegee_refusee_avant_toute_ecriture(passif, ad):
    with pytest.raises(PlanError):
        ha.store_state(_paquet(**ad))
    assert _fichiers(passif.d) == [] and passif.lances == []


@pytest.mark.parametrize('b', [
    {'secrets': {'..': 'x'}}, {'secrets': {'a/b': 'x'}}, {'secrets': ['x']}, {'passdb': '!!'}, {'ad': {'directory': AD, 'odj': '!!'}},
    {'alertes': {'cle': 'AA==', 'secrets': '{}'}}, {'drbd': {'max_buffers': '1; }'}}, {'applied': '{"inconnu": 1}'},
    {'repl': {'sources.json': '{"a": {"key": "x", "ip": "192.0.2.1"}}'}}])
def test_reste_de_l_etat_controle_avant_toute_ecriture(passif, b):
    with pytest.raises(ValueError):
        ha.store_state(dict(_paquet(), **b))
    assert _fichiers(passif.d) == []


def test_etat_refuse_sans_haute_disponibilite(passif, monkeypatch):
    monkeypatch.setattr(ha, 'conf', lambda: None)
    with pytest.raises(PlanError, match='non configurée'):
        ha.store_state(_paquet())
    assert _fichiers(passif.d) == []


def test_etat_normal_accepte(passif, monkeypatch):
    monkeypatch.setattr(identity, 'ODJ_TMP', str(passif.d / 'run/odj'))
    ha.store_state(_paquet())
    conf = (passif.d / 'etc/samba/smb.conf').read_text()
    assert 'realm = AD.EXEMPLE.LAN' in conf and 'netbios name = ESSAI' in conf
    # smb.conf contrôlé par testparm avant la jonction
    noms = [a[0] for a in passif.lances]
    assert noms.index('testparm') < noms.index('net')
    ha.store_state(dict(_paquet(), ad=None))
    assert 'security = user' in (passif.d / 'etc/samba/smb.conf').read_text()


@pytest.mark.parametrize('rate', ['testparm', 'net'])
def test_jonction_ratee_smb_conf_inchange(passif, monkeypatch, rate):
    monkeypatch.setattr(identity, 'ODJ_TMP', str(passif.d / 'run/odj'))
    p = passif.d / 'etc/samba/smb.conf'
    p.parent.mkdir(parents=True)
    p.write_text('avant')

    def run(argv, **k):
        if argv[0] == rate:
            raise RuntimeError('refusé')
        return SimpleNamespace(returncode=0, stdout='', stderr='')
    monkeypatch.setattr(identity, 'run', run)
    with pytest.raises(RuntimeError):
        ha.store_state(_paquet())
    assert p.read_text() == 'avant' and not (passif.d / 'etc/krb5.conf').exists() and not (passif.d / 'etc/kstore/directory.json').exists()
    assert _fichiers(passif.d / 'etc/samba') == ['smb.conf'] and not (passif.d / 'run/odj').exists()


# ------------------------------------------------------------------------------------------------ au moment d'écrire
def test_controle_au_moment_d_ecrire(passif):
    s = DesiredState()
    with pytest.raises(PlanError):
        shares.render_smb_conf(s, dict(AD, workgroup='A\nB'))
    with pytest.raises(PlanError):
        shares.render_smb_conf(s.model_copy(update={'smb_globals': SmbGlobals.model_construct(**dict(SmbGlobals().model_dump(), server_string='a\nb'))}), {})
    with pytest.raises(PlanError):
        identity._krb5('ad.lan\n[x]')
    with pytest.raises(PlanError):
        repl._ecrire_auth({'src': {'key': CLE, 'ip': '192.0.2.1" ,command="/bin/sh'}})
    with pytest.raises(PlanError):
        repl._ecrire_known({'c': {'host': 'a\nb', 'port': 22, 'host_key': CLE, 'remote': 'x'}})
    with pytest.raises(PlanError):
        network.nft_conf({'enabled': True, 'rules': [{'service': 'web', 'interfaces': [], 'sources': ['::1%a\n x']}]})
    with pytest.raises(PlanError):
        ha._res_text({'local_ip': '192.0.2.1', 'peer_ip': '192.0.2.2\n', 'peer_host': 'b', 'cluster': 'c', 'port_drbd': 7789, 'vip': '192.0.2.3', 'disk': '/dev/disk/by-id/x'}, 'cle')
    for v in ('a\nb', 'a\rb', 'a\x00', {'x': ['a\n']}, {'a\n': 1}, 'a\u2028'):
        with pytest.raises(PlanError):
            sans_controle(v, 'essai')
    assert sans_controle({'a': ['é b', 1, None]}, 'essai')


@pytest.mark.parametrize('sources', [
    {'src\n': {'key': CLE, 'ip': '192.0.2.1'}}, {'src': {'key': CLE + ' x\nssh-ed25519 AAAA', 'ip': '192.0.2.1'}},
    {'src': {'key': CLE, 'ip': '192.0.2.1', 'ips': ['*"']}}, {'src': {'key': CLE, 'ip': '192.0.2.1', 'ips': [ZONE]}}, {'src': 'x'}, ['x'],
    {'src': {'key': 'restrict ' + CLE, 'ip': '192.0.2.1'}}, {'src; id': {'key': CLE, 'ip': '192.0.2.1'}}])
def test_sources_de_replication_piegees(passif, sources):
    with pytest.raises(PlanError):
        repl.recevoir({'sources.json': json.dumps(sources)})
    assert _fichiers(passif.d) == []


def test_cles_de_replication_recues(passif, tmp_path):
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'kstore-repl@n', '-f', str(tmp_path / 'k')], check=True)
    prive, pub = (tmp_path / 'k').read_text(), (tmp_path / 'k.pub').read_text()
    (tmp_path / 'k').unlink(), (tmp_path / 'k.pub').unlink()
    for v in ({'id_ed25519': 'x'}, {'id_ed25519.pub': pub + 'autre\n'}, {'ssh_host_ed25519_key': prive + '\n#x'}):
        with pytest.raises(PlanError):
            repl.recevoir(v)
    assert _fichiers(passif.d) == []
    repl.recevoir({'id_ed25519': prive, 'id_ed25519.pub': pub, 'sources.json': json.dumps({'src': {'key': CLE, 'ip': '192.0.2.1'}})})
    assert repl.sources()['src']['ip'] == '192.0.2.1'


# ------------------------------------------------------------------------------------------------ adresses
@pytest.mark.parametrize('v', [ZONE, 'fe80::1%', 'fe80::1%a b', 'fe80::1%"', '192.0.2.1\n', ' 192.0.2.1', 'fe80::1%' + 'a' * 16])
def test_adresse_piegee(v):
    for f in (adresse.ip_address, adresse.ip_interface, adresse.ip_network, adresse.ipv6_address):
        with pytest.raises(ValueError):
            f(v)


def test_adresses_normales():
    assert str(adresse.ip_address('fe80::1%ens192')) == 'fe80::1%ens192'
    assert str(adresse.ip_interface('192.0.2.1/24')) == '192.0.2.1/24' and str(adresse.ip_interface('192.0.2.1/255.255.255.0')) == '192.0.2.1/24'
    assert str(adresse.ip_network('2001:db8::/32')) == '2001:db8::/32' and str(adresse.ip_address('::ffff:192.0.2.1')).startswith('::ffff:')


def test_zone_piegee_refusee_partout():
    for f in (lambda: SmbGlobals(interfaces=[ZONE]), lambda: NfsGlobals(listen=ZONE), lambda: Syslog(host=ZONE), lambda: NfsClient(host=ZONE),
              lambda: vsphere.valider_clients([ZONE]), lambda: configfile._ip(ZONE)):
        with pytest.raises(Exception) as e:
            f()
        assert not isinstance(e.value, (TypeError, AttributeError))
    assert SmbGlobals(interfaces=['fe80::1%ens192', 'ens192', '192.0.2.0/24']).interfaces


def test_reseau_valeurs_piegees(monkeypatch):
    monkeypatch.setattr(network, 'observe', lambda: {'interfaces': [{'name': 'ens192', 'kind': 'ethernet'}]})
    monkeypatch.setattr(network, '_vip_ha', lambda: set())
    e = {'name': 'ens192', 'addresses': ['192.0.2.1/24', 'fe80::5/64'], 'gateway4': '192.0.2.254', 'dns': ['192.0.2.53'], 'search': ['exemple.lan']}
    bon = {'ethernets': [e]}
    assert 'exemple.lan' in network.netplan_yaml(network.validate(bon))
    for x in ({'search': ['exemple.lan\n']}, {'dns': [ZONE]}, {'gateway6': ZONE}, {'routes': [{'to': ZONE, 'via': '192.0.2.1'}]},
              {'addresses': ['192.0.2.1/24', ZONE]}, {'name': 'ens192\n'}):
        with pytest.raises(PlanError):
            network.validate({'ethernets': [dict(e, **x)]})
    with pytest.raises(PlanError):
        network.validate(dict(bon, vlans=[{'id': 5, 'link': 'ens192', 'name': 'v5\n'}]))
    with pytest.raises(PlanError):
        network.validate(dict(bon, web_listen=ZONE))


def test_machine_valeurs_piegees(monkeypatch):
    monkeypatch.setattr(system, 'run', lambda *a, **k: pytest.fail('commande lancée'))
    monkeypatch.setattr(system, 'write_atomic', lambda *a, **k: pytest.fail('fichier écrit'))
    for a in (('nas\n', None, None), (None, 'Europe/Paris\n', None), (None, None, ['ntp.exemple.lan\n'])):
        with pytest.raises(PlanError):
            system.host_set(*a)
    d = {'id': 'nas', 'type': 'smb', 'host': 'nas', 'share': 'a', 'user': 'b', 'domain': 'c'}
    assert appbackup._valider_dest(d)
    for k in ('id',):                      # les autres champs sont débarrassés de leurs blancs de bord
        with pytest.raises(PlanError):
            appbackup._valider_dest(dict(d, **{k: d[k] + '\n'}))
    for k in ('host', 'share', 'user', 'domain'):
        with pytest.raises(PlanError):
            appbackup._valider_dest(dict(d, **{k: d[k] + '\nx = y'}))


# ------------------------------------------------------------------------------------------------ exports
def test_export_avec_espace_dans_le_chemin():
    """Espace échappé : sinon « a 0.0.0.0/0 » exporte le dossier « a » à tout le monde."""
    s = DesiredState.model_construct(volumes=[Volume(name='v', zpool='p', fs='zfs')],
                                     nfs_exports=[NfsExport(volume='v', subpath='a b', clients=[NfsClient(host='192.0.2.1')])])
    ligne = shares.render_exports(s).splitlines()[1]
    assert ligne.split(' ', 1)[0] == '/srv/kstore/v/a\\040b' and ligne.count(' ') == 1
    assert shares._parse_exportfs('/srv/kstore/v/a b\t192.0.2.1/32(rw)\n') == {'/srv/kstore/v/a b': {'192.0.2.1/32'}}
