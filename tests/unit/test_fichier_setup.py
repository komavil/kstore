# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fichier de setup (page kstore-setup.html) : premier démarrage, installateur, refus sans blocage, page fabriquée avec les livrables ;
emplacement de l'ISO rempli par le plugin vCenter. Format et page testés à fond dans ksocle."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from ksocle import setup
from ksocle.admin.acces import hacher

from kstore import cartes, cli, configfile as cf, firstconfig, socle_kstore

RACINE = Path(__file__).resolve().parents[2]
MDP = 'motdepasse-exemple'
pytestmark = pytest.mark.usefixtures('base_vide')
CARTES = [('ens33', '00:50:56:aa:00:01', 160), ('ens34', '00:50:56:aa:00:02', 192)]


@pytest.fixture
def poste(tmp_path, monkeypatch):
    vol, alertes = {}, []
    monkeypatch.setattr(setup, 'support', lambda label, base: vol.get((label, base)))
    monkeypatch.setattr(socle_kstore, 'alerte', lambda *a: alertes.append(a))
    monkeypatch.setattr(firstconfig, '_rpc', lambda c: None)
    monkeypatch.setattr(cartes, 'ethernets', lambda: CARTES)
    monkeypatch.setattr(cartes, 'ovf_env', lambda: '')
    for n in ('INSTALL', 'INSTALL_PASS', 'REPONSES'):
        monkeypatch.setattr(firstconfig, n, str(tmp_path / n.lower()))

    def poser(doc, texte=None):
        vol[('KSTORE', 'kstore-setup')] = (texte or json.dumps({'format': 'kstore-setup', 'version': 1, **doc}), 'USB', None)
    return poser, alertes, tmp_path


DOC = {'system': {'hostname': 'kstore-01a.exemple.fr', 'timezone': 'UTC', 'ntp': ['ntp.exemple.fr'], 'language': 'en', 'syslog': '192.0.2.50:1514'},
       'network': {'mode': 'static', 'address': '192.0.2.20/24', 'gateway': '192.0.2.254', 'dns': ['192.0.2.53']},
       'admin': {'username': 'chef', 'password_hash': hacher(MDP), 'totp': False}, 'options': {'mgmt_nic': '2'}}


def test_devient_la_configuration_du_premier_demarrage(poste):
    poser, alertes, _ = poste
    poser(DOC)
    texte, source, pas, v = firstconfig.find()
    c = cf.load(texte)
    m = c.network.management
    assert (source, pas) == ('fichier de setup', None) and not alertes
    assert (c.system.hostname, c.system.timezone, c.system.ntp) == ('kstore-01a', 'UTC', ['ntp.exemple.fr'])
    assert (m.interface, m.address, m.gateway, m.dns, m.search) == ('ens34', '192.0.2.20/24', '192.0.2.254', ['192.0.2.53'], ['exemple.fr'])
    assert (c.storage.syslog.host, c.storage.syslog.port) == ('192.0.2.50', 1514)
    assert v['language'] == 'en' and c.admin is None and MDP not in texte
    r = firstconfig.admin_ovf(v, console=False)
    assert r['ok'] and 'chef' in r['detail']


def test_double_authentification_dans_le_document(poste):
    poste[0]({**DOC, 'admin': {**DOC['admin'], 'totp': True}})
    c = cf.load(firstconfig.find()[0])
    assert c.admin.username == 'chef' and c.admin.password_hash == DOC['admin']['password_hash']


@pytest.mark.parametrize('texte', ['pas: [un', '{"format": "autre-setup", "version": 1}', '{"format": "kstore-config", "version": 1}',
                                   '{"format": "kstore-setup", "version": 1, "network": {"mode": "static"}}'])
def test_refuse_dit_et_jamais_bloquant(poste, capsys, texte):
    poser, alertes, t = poste
    poser(None, texte)
    assert firstconfig.find() is None                                      # suite comme sans fichier
    assert alertes[0][0] == 'fichier-setup' and alertes[0][3] == ('Fichier de setup refusé', 'Setup file rejected')
    capsys.readouterr()
    assert socle_kstore.installation_auto(str(t)) == 0 and capsys.readouterr().out == ''
    assert socle_kstore.installation_questions('en', str(t), 'auto') == 0 and 'Setup file rejected' in capsys.readouterr().out


def test_installateur_sans_question(poste, capsys, monkeypatch):
    poser, _, t = poste
    poser({**DOC, 'install': {'unattended': True, 'system_disk': 'SERIE1', 'erase': True}})
    assert socle_kstore.installation_auto(str(t)) == 0
    assert json.loads(capsys.readouterr().out) == {'donnees': 'partition', 'langue': 'en', 'systeme': 'SERIE1', 'effacer': True}
    assert socle_kstore.installation_questions('fr', str(t / 'm'), 'auto') == 0
    f = t / 'm/persiste/etc/kstore/installation.json'
    assert f.stat().st_mode & 0o777 == 0o600 and MDP not in f.read_text()
    os.replace(f, firstconfig.REPONSES)                                    # premier démarrage, support retiré
    monkeypatch.setattr(setup, 'support', lambda *a: None)
    texte, source, _, v = firstconfig.find()
    assert source == 'installation (ISO)' and cf.load(texte).system.hostname == 'kstore-01a' and v['admin_hash'] == DOC['admin']['password_hash']


def test_donnees_gardees_nom_et_reseau_seulement(poste, monkeypatch):
    """Système réinstallé sur un disque de données gardé : jamais un compte ni du stockage tirés du fichier."""
    from kstore.api import cfgfile, db
    poser, _, t = poste
    poser(DOC)
    monkeypatch.setenv('SOCLE_DONNEES_GARDEES', '1')
    assert socle_kstore.installation_questions('fr', str(t / 'm'), 'auto') == 0
    os.replace(t / 'm/persiste/etc/kstore/installation.json', firstconfig.REPONSES)
    recu = []
    monkeypatch.setattr(cfgfile, 'apply', lambda cfg, sec, sections, *a, **k: recu.append(sections) or [{'section': s, 'ok': True, 'detail': ''} for s in sections])
    monkeypatch.setattr(db, 'audit', lambda *a, **k: None)
    monkeypatch.setattr(firstconfig, 'admin_ovf', lambda *a, **k: pytest.fail('compte du fichier créé'))
    monkeypatch.setattr(firstconfig, 'REPORT', str(t / 'rapport.json'))
    (t / 'rapport.json').write_text('{}')                                  # compte rendu de la première installation
    assert firstconfig.run(None) is None
    assert firstconfig.run(None, reprise=True)['ok'] and recu == [['system', 'network']]
    assert not os.path.exists(firstconfig.REPONSES) and firstconfig.run(None, reprise=True) is None


def test_reponses_jamais_au_travers_d_un_lien(poste):
    t = poste[2]
    (t / 'vrai').write_text('{"hostname": "k1", "inconnu": "x"}')
    os.symlink(t / 'vrai', firstconfig.REPONSES)
    assert firstconfig.reponses() is None
    os.unlink(firstconfig.REPONSES)
    os.replace(t / 'vrai', firstconfig.REPONSES)
    assert firstconfig.reponses() == {'hostname': 'k1'}


# ------------------------------------------------------------------ outil de déploiement (plugin vCenter)
SLOT = ('format: kstore-config\nversion: 1\nsystem: {hostname: k1}\nnetwork:\n  management:\n    interface: 00:50:56:AA:00:02\n'
        '    mode: dhcp\ninstall: {unattended: true, disks: [/dev/disk/by-id/wwn-0x5000c500a1b2c3d4], erase: true}\n')


def test_emplacement_de_l_iso_carte_par_adresse_mac(poste, monkeypatch, capsys):
    t = poste[2]
    monkeypatch.setattr(socle_kstore, 'lire_slot', lambda *a: (SLOT, 'phrase'))
    assert cf.load(firstconfig.par_mac(SLOT)).network.management.interface == 'ens34'
    assert socle_kstore.installation_auto(str(t)) == 0
    assert json.loads(capsys.readouterr().out) == {'langue': 'fr', 'systeme': '/dev/disk/by-id/wwn-0x5000c500a1b2c3d4', 'donnees': 'partition',
                                                   'effacer': True}
    assert socle_kstore.installation_questions('fr', str(t / 'm'), 'auto') == 0
    assert (t / 'm/persiste/etc/kstore/install-config.yaml').read_text() == SLOT
    os.replace(t / 'm/persiste/etc/kstore/install-config.yaml', firstconfig.INSTALL)
    os.replace(t / 'm/persiste/etc/kstore/install-config.pass', firstconfig.INSTALL_PASS)
    texte, source, pas, simples = firstconfig.find()
    assert (texte, pas, simples) == (SLOT, 'phrase', None) and source == 'installation (outil de déploiement)'


def test_adresse_mac_inconnue_nommee():
    with pytest.raises(cf.ConfigError, match='00:50:56:aa:00:09'):
        firstconfig.par_mac(SLOT.replace('00:50:56:AA:00:02', '"00:50:56:aa:00:09"'))


def test_ancien_fichier_et_url_plus_lus():
    t = (RACINE / 'kstore/firstconfig.py').read_text()
    assert not re.search(r'urlopen|/proc/cmdline|KSTORE-CONFIG|config_url', t)
    assert not (RACINE / 'iso').exists() and not (RACINE / 'tools/kstore-config').exists()


def test_aide_en_ligne_de_commande_a_jour():
    assert 'fichier de setup' in cli.__doc__


def test_page_fabriquee_avec_les_livrables(tmp_path):
    p, f = RACINE / 'packaging', tmp_path / 'p.html'
    subprocess.run([sys.executable, '-I', str(RACINE / 'kstore/_vendor/ksocle/page_setup/generer.py'), str(p / 'setup/setup.json'), '--version', '0.0.1-alpha', '--sortie', str(f)],
                   check=True, capture_output=True)
    t = f.read_text()
    assert '"appli":"kstore"' in t and '"label":"KSTORE"' in t and "default-src 'none'" in t
    assert json.loads((p / 'setup/setup.json').read_text())['plus'][0]['motif'] == firstconfig.SETUP_PLUS[0]['motif']
    b = (p / 'build-appli.sh').read_text()
    assert b.index('generer.py') < b.index('sha256sum kstore-setup.html >> SHA256SUMS') < b.index('signer "$OUT/SHA256SUMS"')
