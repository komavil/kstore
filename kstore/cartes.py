"""Carte réseau de management au premier démarrage (1.9.3).

Bug relevé lors d'une mise à jour de cluster en 1.9.2 : l'image démarrait en DHCP sur toutes les cartes en* ; quand un DHCP
répondait sur une autre carte (réseau de stockage), la route par défaut passait par elle et l'IP de management des
propriétés OVF y était posée. Désormais :
- la carte de management est désignée par son ORDRE (carte 1 = « Adaptateur réseau 1 » de vSphere) ou son adresse
  MAC (propriété OVF kstore.mgmt_nic, défaut 1), jamais par la route par défaut ;
- l'ordre vient de l'environnement OVF de VMware (guestinfo.ovfEnv, section EthernetAdapterSection : une entrée
  ve:Adapter par carte, avec ve:mac et ve:unitNumber, triées par unitNumber) ; hors VMware (pas d'environnement OVF),
  ordre des emplacements PCI, puis ordre naturel des noms (ens33 avant ens192) ;
- VM déployée depuis l'OVA (environnement OVF présent) : avant toute configuration enregistrée, seule cette carte prend
  un bail DHCP (kstore-ctl reseau-initial, service kstore-reseau-initial avant systemd-networkd) ; les autres cartes
  restent sans adresse. Sans environnement OVF (machine physique, clé USB, autre hyperviseur), DHCP gardé sur toutes
  les cartes : rien ne dit sur quelle prise le câble est branché.
"""
from __future__ import annotations

import html
import os
import re
import subprocess

MAC = re.compile(r'^[0-9a-f]{2}(:[0-9a-f]{2}){5}$')
CLASSE_NET = '/sys/class/net'
NETPLAN_INITIAL = '/etc/netplan/01-installation.yaml'
NETPLAN_KSTORE = '/etc/netplan/90-kstore.yaml'
# fichier générique de l'image (configurer-systeme.sh, build-usb.sh) et de l'ISO en DHCP non imposé (kstore-postinstall.sh)
GENERIQUE = 'match: {name: "en*"}'


def adaptateurs_ovf(xml: str | None) -> list[str]:
    """Adresses MAC des cartes de l'environnement OVF, dans l'ordre des cartes de la VM (unitNumber croissant ; ordre
    du document à défaut)."""
    out = []
    for i, m in enumerate(re.finditer(r'<(?:\w+:)?Adapter\b([^>]*)/?>', xml or '')):
        attrs = dict(re.findall(r'(?:\w+:)?(\w+)="([^"]*)"', m.group(1)))
        mac = html.unescape(attrs.get('mac', '')).strip().lower()
        if not MAC.match(mac):
            continue
        try:
            unite = int(attrs.get('unitNumber', ''))
        except ValueError:
            unite = 10_000 + i
        out.append((unite, i, mac))
    return [m for _, _, m in sorted(out)]


def _ordre_naturel(nom: str) -> list:
    return [int(x) if x.isdigit() else x for x in re.split(r'(\d+)', nom)]


def ethernets(racine: str = CLASSE_NET) -> list[tuple[str, str, str]]:
    """Cartes Ethernet physiques (ou virtuelles d'hyperviseur) : (nom, MAC, chemin du périphérique), dans l'ordre des
    emplacements PCI puis des noms. Ni lo, ni bond, ni pont, ni VLAN (aucun lien « device »)."""
    out = []
    try:
        noms = os.listdir(racine)
    except OSError:
        return []
    for n in noms:
        d = os.path.join(racine, n)
        if not os.path.exists(os.path.join(d, 'device')):
            continue
        try:
            if open(os.path.join(d, 'type')).read().strip() != '1':      # ARPHRD_ETHER
                continue
            mac = open(os.path.join(d, 'address')).read().strip().lower()
        except OSError:
            continue
        out.append((n, mac, os.path.realpath(os.path.join(d, 'device'))))
    return sorted(out, key=lambda x: (_ordre_naturel(os.path.basename(x[2])), _ordre_naturel(x[0])))


def choisir(choix: str | None, macs_ovf: list[str], cartes: list[tuple[str, str, str]]) -> tuple[str | None, str | None]:
    """(nom, MAC) de la carte de management. choix : numéro (1 = première carte) ou adresse MAC ; vide = 1.
    Nom None si la carte n'est pas (encore) visible ; (None, None) si le choix ne désigne aucune carte."""
    c = (choix or '1').strip().lower().replace('-', ':')
    par_mac = {m: n for n, m, _ in cartes}
    if MAC.match(c):
        return par_mac.get(c), c
    if not c.isdigit() or int(c) < 1:
        raise ValueError(f'carte de management « {choix} » : numéro (1, 2…) ou adresse MAC attendus')
    k = int(c) - 1
    if macs_ovf:
        if k >= len(macs_ovf):
            return None, None
        return par_mac.get(macs_ovf[k]), macs_ovf[k]
    if k >= len(cartes):
        return None, None
    return cartes[k][0], cartes[k][1]


def choisir_ou_1(choix: str | None, macs_ovf: list[str], cartes: list[tuple[str, str, str]]):
    """choisir(), avec repli sur la carte 1 si le choix est mal formé ou ne désigne aucune carte de la VM (numéro trop
    grand, MAC inconnue) : une valeur fausse ne doit jamais laisser la machine sans réseau (revue 1.9.3, S2-5)."""
    try:
        nom, mac = choisir(choix, macs_ovf, cartes)
    except ValueError as e:
        print(f'kstore : {e} ; carte 1 retenue', flush=True)
        return choisir('1', macs_ovf, cartes)
    connues = set(macs_ovf) | {m for _, m, _ in cartes}
    if mac is None or mac not in connues:
        print(f'kstore : carte de management « {choix} » absente de la machine ; carte 1 retenue', flush=True)
        return choisir('1', macs_ovf, cartes)
    return nom, mac


def ovf_env() -> str | None:
    from .firstconfig import _rpc
    return _rpc('guestinfo.ovfEnv')


def choix_ovf(xml: str | None) -> str | None:
    from .firstconfig import ovf_props
    return (ovf_props(xml or '').get('kstore.mgmt_nic') or '').strip() or None


def carte_management(choix: str | None = None) -> tuple[str | None, str | None]:
    """Carte de management de cette machine (environnement OVF lu ici)."""
    xml = ovf_env()
    return choisir_ou_1(choix if choix is not None else choix_ovf(xml), adaptateurs_ovf(xml), ethernets())


def netplan_initial(mac: str | None, nom: str | None) -> str:
    """Réseau du premier démarrage : DHCP sur la seule carte de management (par sa MAC, sinon par son nom)."""
    if mac:
        carte = f'    mgmt:\n      match: {{macaddress: "{mac}"}}\n'
    elif nom:
        carte = f'    {nom}:\n'
    else:                                       # aucune carte vue : rien à configurer
        carte = ''
    return ('# Réseau du premier démarrage de kstore (1.9.3) : DHCP sur la seule carte de management (propriété OVF\n'
            '# kstore.mgmt_nic, défaut : carte 1) ; les autres cartes restent sans adresse. Remplacé par 90-kstore.yaml\n'
            '# dès que la configuration est enregistrée.\n'
            'network:\n  version: 2\n  renderer: networkd\n' +
            (f'  ethernets:\n{carte}      dhcp4: true\n      optional: true\n' if carte else ''))


def reseau_initial(ecrire=True) -> dict:
    """kstore-ctl reseau-initial (service kstore-reseau-initial, avant systemd-networkd). Ne fait rien si la
    configuration réseau est déjà enregistrée (90-kstore.yaml) ou si le réseau d'installation vise déjà une carte
    précise (ISO avec carte choisie, adresse fixe ou VLAN)."""
    if os.path.exists(NETPLAN_KSTORE):
        return {'fait': False, 'raison': 'configuration réseau enregistrée'}
    try:
        actuel = open(NETPLAN_INITIAL).read()
    except OSError:
        actuel = ''
    if actuel and GENERIQUE not in actuel:
        return {'fait': False, 'raison': 'réseau d\'installation déjà limité à une carte'}
    try:
        xml = ovf_env()
    except subprocess.TimeoutExpired:        # machine très lente : réseau d'installation gardé, jamais un service en échec
        return {'fait': False, 'raison': 'environnement OVF non lu en 10 s (DHCP gardé sur toutes les cartes)'}
    macs = adaptateurs_ovf(xml)
    if not macs:
        # machine physique, clé USB, autre hyperviseur : on ne sait pas sur quelle prise le câble est branché ;
        # DHCP gardé sur toutes les cartes (seul moyen d'atteindre l'interface la première fois)
        return {'fait': False, 'raison': 'pas d\'environnement OVF (DHCP gardé sur toutes les cartes)'}
    nom, mac = choisir_ou_1(choix_ovf(xml), macs, ethernets())
    texte = netplan_initial(mac, nom)
    if ecrire:
        d = os.path.dirname(NETPLAN_INITIAL)
        os.makedirs(d, exist_ok=True)
        fd = os.open(NETPLAN_INITIAL + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(texte)
        os.replace(NETPLAN_INITIAL + '.tmp', NETPLAN_INITIAL)
        subprocess.run(['netplan', 'generate'], check=False)
    return {'fait': True, 'carte': nom, 'mac': mac}
