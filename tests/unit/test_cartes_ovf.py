"""1.9.3 : IP de management des propriétés OVF posée sur la carte désignée (ordre ou MAC), jamais sur celle de la route par
défaut ; au premier démarrage d'une VM OVA, DHCP sur la seule carte de management (bug relevé en production)."""
import subprocess
import json

import pytest

from kstore import cartes, firstconfig

ENV = """<?xml version="1.0" encoding="UTF-8"?>
<Environment xmlns="http://schemas.dmtf.org/ovf/environment/1" xmlns:oe="http://schemas.dmtf.org/ovf/environment/1"
  xmlns:ve="http://www.vmware.com/schema/ovfenv" oe:id="" ve:vCenterId="vm-1">
  <PlatformSection><Kind>VMware ESXi</Kind></PlatformSection>
  <PropertySection>
    <Property oe:key="kstore.hostname" oe:value="kstore-t"/>
    <Property oe:key="kstore.ip" oe:value="10.98.0.150/24"/>
    {extra}
  </PropertySection>
  <ve:EthernetAdapterSection>
    <ve:Adapter ve:mac="00:50:56:aa:00:03" ve:network="stockage" ve:unitNumber="9"/>
    <ve:Adapter ve:mac="00:50:56:AA:00:01" ve:network="mgmt" ve:unitNumber="7"/>
    <ve:Adapter ve:mac="00:50:56:aa:00:02" ve:network="dhcp" ve:unitNumber="8"/>
  </ve:EthernetAdapterSection>
</Environment>"""

# noms et emplacements PCI d'une VM vSphere : la carte 2 (DHCP) a un nom « plus petit » que la carte 1
CARTES = [('ens33', '00:50:56:aa:00:01', '/sys/devices/pci0000:00/0000:00:11.0/0000:02:01.0'),
          ('ens34', '00:50:56:aa:00:03', '/sys/devices/pci0000:00/0000:00:11.0/0000:02:02.0'),
          ('ens192', '00:50:56:aa:00:02', '/sys/devices/pci0000:00/0000:00:15.0/0000:03:00.0')]


def test_adaptateurs_dans_l_ordre_des_cartes():
    assert cartes.adaptateurs_ovf(ENV.format(extra='')) == ['00:50:56:aa:00:01', '00:50:56:aa:00:02',
                                                            '00:50:56:aa:00:03']
    assert cartes.adaptateurs_ovf(None) == [] and cartes.adaptateurs_ovf('<x/>') == []


@pytest.mark.parametrize('choix,attendu', [(None, 'ens33'), ('1', 'ens33'), ('2', 'ens192'), ('3', 'ens34'),
                                           ('00:50:56:aa:00:03', 'ens34'), ('00-50-56-AA-00-02', 'ens192')])
def test_choix_par_ordre_ou_mac(choix, attendu):
    macs = cartes.adaptateurs_ovf(ENV.format(extra=''))
    assert cartes.choisir(choix, macs, CARTES)[0] == attendu


def test_choix_invalide_ou_absent():
    macs = cartes.adaptateurs_ovf(ENV.format(extra=''))
    with pytest.raises(ValueError):
        cartes.choisir('ens33', macs, CARTES)
    with pytest.raises(ValueError):
        cartes.choisir('0', macs, CARTES)
    assert cartes.choisir('4', macs, CARTES) == (None, None)


def test_sans_ovf_ordre_pci():
    assert cartes.choisir('2', [], CARTES)[0] == 'ens34'


def test_ethernets_sysfs(tmp_path):
    for n, mac, typ, dev in (('ens33', '00:50:56:aa:00:01', '1', True), ('lo', '00:00:00:00:00:00', '772', False),
                             ('bond0', '00:50:56:aa:00:09', '1', False), ('ens192', '00:50:56:AA:00:02', '1', True)):
        d = tmp_path / n
        d.mkdir()
        (d / 'type').write_text(typ + '\n')
        (d / 'address').write_text(mac + '\n')
        if dev:
            cible = tmp_path / 'pci' / {'ens33': '0000:02:01.0', 'ens192': '0000:03:00.0'}[n]
            cible.mkdir(parents=True)
            (d / 'device').symlink_to(cible)
    assert [(n, m) for n, m, _ in cartes.ethernets(str(tmp_path))] == [('ens33', '00:50:56:aa:00:01'),
                                                                       ('ens192', '00:50:56:aa:00:02')]


def test_netplan_initial_une_seule_carte_par_mac():
    t = cartes.netplan_initial('00:50:56:aa:00:01', 'ens33')
    assert 'macaddress: "00:50:56:aa:00:01"' in t and t.count('dhcp4: true') == 1 and 'en*' not in t


def test_reseau_initial(tmp_path, monkeypatch):
    np = tmp_path / '01-installation.yaml'
    np.write_text('network:\n  ethernets:\n    tous:\n      match: {name: "en*"}\n      dhcp4: true\n')
    monkeypatch.setattr(cartes, 'NETPLAN_INITIAL', str(np))
    monkeypatch.setattr(cartes, 'NETPLAN_KSTORE', str(tmp_path / '90-kstore.yaml'))
    monkeypatch.setattr(cartes, 'ethernets', lambda: CARTES)
    monkeypatch.setattr(cartes, 'ovf_env', lambda: ENV.format(extra=''))
    r = cartes.reseau_initial(ecrire=False)
    assert r == {'fait': True, 'carte': 'ens33', 'mac': '00:50:56:aa:00:01'}
    # sans environnement OVF (physique, clé USB) : DHCP gardé partout
    monkeypatch.setattr(cartes, 'ovf_env', lambda: None)
    assert not cartes.reseau_initial(ecrire=False)['fait']
    # outil VMware muet (machine très lente) : même chose, jamais un service en échec
    def muet():
        raise subprocess.TimeoutExpired('vmware-rpctool', 10)
    monkeypatch.setattr(cartes, 'ovf_env', muet)
    assert not cartes.reseau_initial(ecrire=False)['fait']
    # réseau d'installation déjà limité (ISO, carte choisie) ou configuration enregistrée : rien
    monkeypatch.setattr(cartes, 'ovf_env', lambda: ENV.format(extra=''))
    np.write_text('network:\n  ethernets:\n    ens33:\n      dhcp4: true\n')
    assert not cartes.reseau_initial(ecrire=False)['fait']
    (tmp_path / '90-kstore.yaml').write_text('x')
    assert not cartes.reseau_initial(ecrire=False)['fait']


def test_doc_ovf_vise_la_carte_1_et_pas_la_route_par_defaut(monkeypatch):
    """Cas relevé en production : DHCP sur la carte 2 (route par défaut sur ens192) ; l'IP fixe va sur la carte 1."""
    env = ENV.format(extra='')
    monkeypatch.setattr(cartes, 'ovf_env', lambda: env)
    monkeypatch.setattr(cartes, 'ethernets', lambda: CARTES)
    d = firstconfig.doc_ovf(firstconfig.ovf_simples(firstconfig.ovf_props(env)))
    assert d['network']['management'] == {'mode': 'static', 'address': '10.98.0.150/24', 'interface': 'ens33'}
    env2 = ENV.format(extra='<Property oe:key="kstore.mgmt_nic" oe:value="3"/>')
    monkeypatch.setattr(cartes, 'ovf_env', lambda: env2)
    d = firstconfig.doc_ovf(firstconfig.ovf_simples(firstconfig.ovf_props(env2)))
    assert d['network']['management']['interface'] == 'ens34'


def test_cfgfile_reseau_cible_avec_la_carte(monkeypatch):
    """Le document produit garde la carte nommée : management_to_full n'utilise plus la route par défaut."""
    from kstore import configfile as cf
    from kstore.api import cfgfile
    env = ENV.format(extra='')
    monkeypatch.setattr(cartes, 'ovf_env', lambda: env)
    monkeypatch.setattr(cartes, 'ethernets', lambda: CARTES)
    cfg = cf.load(json.dumps(firstconfig.doc_ovf(firstconfig.ovf_simples(firstconfig.ovf_props(env)))))

    def call(op, *a, **k):          # la route par défaut passe par la carte 2 (DHCP)
        assert op == 'net.observe'
        return {'interfaces': [{'name': n, 'kind': 'ethernet', 'addresses': []} for n, _, _ in CARTES],
                'routes': [{'to': 'default', 'dev': 'ens192'}]}
    full = cfgfile.reseau_cible(cfg, call)
    assert [e['name'] for e in full['ethernets']] == ['ens33']


def test_mgmt_nic_seule_ne_declenche_rien(monkeypatch):
    env = """<Environment xmlns:oe="x"><PropertySection><Property oe:key="kstore.mgmt_nic" oe:value="1"/>
    </PropertySection></Environment>"""
    monkeypatch.setattr(firstconfig, '_rpc', lambda k: env if k == 'guestinfo.ovfEnv' else None)
    monkeypatch.setattr(firstconfig, 'fichier_setup', lambda: (None, None))
    monkeypatch.setattr(firstconfig.os.path, 'isfile', lambda p: False)
    assert firstconfig.find() is None


@pytest.mark.parametrize('choix', ['9', '00:50:56:de:ad:00', 'ens33', '1"\n  evil: x'])
def test_carte_introuvable_ou_hostile_repli_carte_1(choix):
    """Revue 1.9.3 (S2-5) : une valeur fausse ou hostile ne laisse jamais la machine sans réseau."""
    macs = cartes.adaptateurs_ovf(ENV.format(extra=''))
    assert cartes.choisir_ou_1(choix, macs, CARTES) == ('ens33', '00:50:56:aa:00:01')
    t = cartes.netplan_initial(*reversed(cartes.choisir_ou_1(choix, macs, CARTES)))
    assert 'evil' not in t and 'macaddress: "00:50:56:aa:00:01"' in t
