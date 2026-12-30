# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mises à jour Debian (1.8.1) : « apt-get upgrade --with-new-pkgs », sinon un nouveau noyau (paquet au nouveau nom
linux-image-6.12.N-amd64) n'est jamais installé et linux-image-amd64 / linux-headers-amd64 restent « kept back ».
Jamais full-upgrade / dist-upgrade (qui peuvent supprimer des paquets)."""
import subprocess

import pytest

from kstore import socle_kstore, usbsys
from kstore.agent import system
from kstore.agent.plan import PlanError

OPTS = ['-y', '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold']


def test_commande_tout_mettre_a_jour():
    argv = system.commande_apt(None)
    assert argv == ['apt-get', 'upgrade', '--with-new-pkgs', *OPTS]
    assert system.commande_apt([]) == argv
    assert not {'full-upgrade', 'dist-upgrade', '--auto-remove', 'autoremove'} & set(argv)


def test_commande_paquets_choisis():
    assert system.commande_apt(['linux-image-amd64', 'openssl']) == [
        'apt-get', 'install', '--only-upgrade', *OPTS, 'linux-image-amd64', 'openssl']


@pytest.fixture
def appels(monkeypatch):
    a = []
    monkeypatch.setattr(socle_kstore, 'actif', lambda: False)
    monkeypatch.setattr(usbsys, 'actif', lambda: False)
    monkeypatch.setattr(system, 'run', lambda argv, **k: a.append(argv) or subprocess.CompletedProcess(argv, 0, '', ''))
    return a


def test_updates_upgrade_lance_with_new_pkgs(appels):
    system.updates_upgrade(None)
    assert appels == [['apt-get', 'upgrade', '--with-new-pkgs', *OPTS]]


def test_updates_upgrade_refuse_nom_invalide(appels):
    with pytest.raises(PlanError):
        system.updates_upgrade(['linux-image-amd64; rm -rf /'])
    assert appels == []


def test_cle_usb_meme_commande():
    """Clé USB : la nouvelle image passe par la même commande (aucun « apt-get upgrade » seul ailleurs)."""
    import inspect
    src = inspect.getsource(usbsys.construire_image)
    assert 'commande_apt(apt_paquets)' in src and "'upgrade'" not in src
    assert "'upgrade'," not in inspect.getsource(system.updates_upgrade)
