"""Pseudo-racine NFS 4 de l'appliance à deux images (revue du socle 0.0.1, S-3) : kstore/nfsracine.py."""
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from kstore import nfsinst, nfsracine

RACINE = Path(__file__).resolve().parents[2]
UNITES = RACINE / 'packaging/systemd'


@pytest.fixture
def poste(tmp_path, monkeypatch):
    """Chemins de la machine ramenés sous tmp_path ; montages simulés et notés."""
    etat = tmp_path / 'etat'
    srv = tmp_path / 'srv/kstore'
    srv.mkdir(parents=True)
    monkeypatch.setattr(nfsracine, 'ETAT_SOCLE', str(etat))
    monkeypatch.setattr(nfsracine, 'RACINE', str(tmp_path / 'run/kstore-nfs'))
    monkeypatch.setattr(nfsracine, 'SRV', str(srv))
    monkeypatch.setattr(nfsracine, 'CONF', str(tmp_path / 'kstore-racine.conf'))
    montes, cmds = {str(srv)}, []

    def mount(*a):
        cmds.append(a)
        if a[0] == '--rbind':
            montes.add(a[2])

    monkeypatch.setattr(nfsracine, '_mount', mount)
    monkeypatch.setattr(nfsracine.os.path, 'ismount', lambda p: p in montes)
    return type('P', (), {'etat': etat, 'srv': str(srv), 'montes': montes, 'cmds': cmds,
                          'conf': tmp_path / 'kstore-racine.conf', 'racine': str(tmp_path / 'run/kstore-nfs')})


@pytest.mark.parametrize('texte,attendu', [
    ('slot=a\noverlay_nfs_export=0\n', True), ('overlay_nfs_export=1\n', False), ('slot=a\n', False), (None, False)])
def test_requise_suit_l_etat_note_par_le_socle(poste, texte, attendu):
    if texte is not None:
        poste.etat.write_text(texte)
    assert nfsracine.requise() is attendu


def test_racine_non_exportable_reglage_ecrit_apres_les_montages(poste):
    poste.etat.write_text('overlay_nfs_export=0\n')
    assert nfsracine.preparer() is True
    cible = poste.racine + poste.srv
    assert poste.cmds == [('--rbind', poste.srv, cible), ('--make-rslave', cible)]
    assert f'[exports]\nrootdir={poste.racine}\n' in poste.conf.read_text()
    assert nfsracine.preparer() is True and len(poste.cmds) == 2      # rejoué : aucun second montage


def test_racine_exportable_reglage_retire(poste):
    poste.etat.write_text('overlay_nfs_export=1\n')
    poste.conf.write_text('[exports]\nrootdir=/ancien\n')
    assert nfsracine.preparer() is False
    assert not poste.conf.exists() and not poste.cmds


def test_srv_non_monte_refuse_sans_reglage(poste):
    poste.etat.write_text('overlay_nfs_export=0\n')
    poste.montes.clear()
    with pytest.raises(RuntimeError, match='srv-kstore.mount'):
        nfsracine.preparer()
    assert not poste.conf.exists()


def test_instance_ha_decide_avant_de_remplacer_run(poste):
    """L'instance remplace /run : l'état du socle n'y est plus lisible, la réponse lue avant est passée telle quelle."""
    assert not poste.etat.exists()
    assert nfsracine.preparer(True) is True and poste.conf.exists()
    src = Path(nfsinst.__file__).read_text()
    lu = src.index('racine_nfs = nfsracine.requise()')
    run = src.index("'tmpfs', '/run')")
    confd = src.index("'tmpfs', '/etc/nfs.conf.d')")
    prep = src.index('nfsracine.preparer(racine_nfs)')
    assert lu < run < confd < prep < src.index("_run(['exportfs', '-ra'])")


def test_unites_avant_nfs_et_sans_effet_hors_appliance():
    mnt = (UNITES / 'srv-kstore.mount').read_text()
    svc = (UNITES / 'kstore-nfs-racine.service').read_text()
    for t in (mnt, svc):
        assert 'ConditionKernelCommandLine=boot=socle' in t
    assert f'Where={nfsracine.SRV}\n' in mnt and 'Type=tmpfs' in mnt
    assert re.search(r'^Before=nfs-mountd.service nfs-server.service$', svc, re.M)
    assert 'RequiresMountsFor=/srv/kstore' in svc and 'RequiredBy=nfs-server.service' in svc
    for f in ('packaging/build-deb.sh', 'packaging/debian/postinst', 'packaging/build-appli.sh', 'packaging/debian/prerm'):
        t = (RACINE / f).read_text()
        assert 'srv-kstore.mount' in t and 'kstore-nfs-racine' in t, f


def test_volume_monte_ensuite_visible_sous_la_racine(tmp_path):
    """Vrais montages dans un espace de noms sans droits : volume monté puis démonté après la préparation."""
    if not shutil.which('unshare') or subprocess.run(['unshare', '-Urm', 'true'], capture_output=True, timeout=20).returncode:
        pytest.skip('espaces de noms utilisateur indisponibles')
    srv, rac = tmp_path / 'srv', tmp_path / 'run'
    prog = f'''
import os, subprocess, sys
sys.path.insert(0, {str(RACINE)!r})
from kstore import nfsracine as n
m = lambda *a: subprocess.run(['mount', *a], check=True)
n.SRV, n.RACINE, n.CONF = {str(srv)!r}, {str(rac)!r}, {str(tmp_path / "c.conf")!r}
os.makedirs(n.SRV)
m('-t', 'tmpfs', 'x', n.SRV); m('--make-shared', n.SRV)
n.preparer(True)
v = n.SRV + '/vol'
os.mkdir(v); m('-t', 'tmpfs', 'v', v); open(v + '/f', 'w').close()
assert os.listdir(n.RACINE + v) == ['f']
subprocess.run(['umount', v], check=True)
assert os.listdir(n.RACINE + v) == [] and not os.path.ismount(n.RACINE + v)
'''
    p = subprocess.run(['unshare', '-Urm', 'python3', '-c', prog], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    assert os.path.exists(tmp_path / 'c.conf')
