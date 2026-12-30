# SPDX-License-Identifier: AGPL-3.0-or-later
"""Revue de sécurité 1.9.1, X3-B2 : course entre le contrôle « pas de lien symbolique » d'un dossier de volume et
l'action du moteur (chmod, chown, setfacl, chattr, zfs project).

Avant : dossier_sans_lien contrôlait le chemin, puis l'action se faisait par le NOM ; un utilisateur du volume qui
remplaçait le dossier par un lien entre les deux faisait agir root sur la cible du lien. Après : le dossier reste
ouvert (dossier_ouvert) et tout se fait par son descripteur.

Chaque test rejoue la course : le dossier est remplacé par un lien juste après le contrôle."""
import json
import os
import stat
import subprocess
import sys

import pytest

from kstore.agent import plan as plan_mod
from kstore.agent import s3, shares, storage
from kstore.agent.plan import PlanError, dossier_ouvert
from kstore.schema import DesiredState

DISK = '/dev/disk/by-id/wwn-0x6000c29c9bd0f6429900589b2fb37db8'


def etat(**kw):
    d = {'volume_groups': [{'name': 'vg-data', 'pvs': [DISK], 'thin_pool': {'size_gib': 50}}],
         'volumes': [{'name': 'lv', 'vg': 'vg-data', 'thin': True, 'size_gib': 5, 'fs': 'xfs'}]}
    d.update(kw)
    return DesiredState.model_validate(d)


def mode(p) -> int:
    return stat.S_IMODE(os.stat(p).st_mode)


@pytest.fixture
def course(tmp_path, monkeypatch):
    """Volume <tmp>/lv et cible hors volume <tmp>/etc-kstore (0700). Juste après le contrôle sans lien d'un dossier
    du volume, ce dossier est déplacé et un lien vers la cible prend son nom (une seule fois)."""
    import kstore.schema
    monkeypatch.setattr(kstore.schema, 'SRV', str(tmp_path))
    vol = tmp_path / 'lv'
    vol.mkdir()
    cible = tmp_path / 'etc-kstore'
    cible.mkdir(mode=0o700)
    os.chmod(cible, 0o700)
    vrai = plan_mod._ouvrir_sans_lien
    faites = []

    def ouvrir(base, sous='', creer=True, mode=0o755):
        fd, chemin = vrai(base, sous, creer, mode)
        if not faites and chemin != str(vol):
            os.rename(chemin, chemin + '.deplace')
            os.symlink(cible, chemin)
            faites.append(chemin)
        return fd, chemin
    monkeypatch.setattr(plan_mod, '_ouvrir_sans_lien', ouvrir)
    return vol, cible, faites


def test_dossier_ouvert_designe_le_dossier_controle(tmp_path):
    vol = tmp_path / 'lv'
    (vol / 'docs').mkdir(parents=True)
    cible = tmp_path / 'etc-kstore'
    cible.mkdir()
    os.chmod(cible, 0o700)
    with dossier_ouvert(str(vol), 'docs') as d:
        assert d.chemin == f'{vol}/docs' and d.par_fd == f'/proc/{os.getpid()}/fd/{d.fd}/.'
        os.rename(vol / 'docs', vol / 'docs.deplace')
        os.symlink(cible, vol / 'docs')
        os.fchmod(d.fd, 0o770)
        # une commande lancée par le moteur (setfacl, chattr, zfs) atteint le même dossier par par_fd
        subprocess.run([sys.executable, '-c', 'import os,sys; open(os.path.join(sys.argv[1], "marque"), "w").close()',
                        d.par_fd], check=True)
    assert mode(vol / 'docs.deplace') == 0o770 and (vol / 'docs.deplace' / 'marque').exists()
    assert mode(cible) == 0o700 and not os.listdir(cible)
    with pytest.raises(OSError):
        os.fstat(d.fd)                                 # descripteur fermé en sortie


def test_dossier_ouvert_refuse_lien_et_absent(tmp_path):
    vol = tmp_path / 'lv'
    vol.mkdir()
    os.symlink(tmp_path, vol / 'lien')
    with pytest.raises(PlanError, match='lien'):
        with dossier_ouvert(str(vol), 'lien'):
            pass
    with pytest.raises(PlanError, match='absent'):
        with dossier_ouvert(str(vol), 'rien', creer=False):
            pass
    assert not (vol / 'rien').exists()


def _muet(monkeypatch, module, cmds):
    monkeypatch.setattr(module, 'run', lambda argv, **k: cmds.append(list(argv)))
    monkeypatch.setattr(module, 'fault', lambda *a: None)


def test_acl_du_partage_par_le_descripteur(course, monkeypatch):
    vol, cible, faites = course
    (vol / 'docs').mkdir()
    st = etat(smb_shares=[{'name': 'docs', 'volume': 'lv', 'subpath': 'docs',
                           'acl': [{'principal': 'g1', 'perm': 'full'}]}])
    cmds = []
    _muet(monkeypatch, shares, cmds)
    monkeypatch.setattr(shares, 'directory', lambda: {'mode': 'local'})
    for nom, f in (('read', lambda *a, **k: ''), ('registry_dump', lambda: ''), ('_resolve_principal', lambda *a: None),
                   ('current_acl', lambda p: ''), ('write_atomic', lambda *a, **k: None),
                   ('_import_registry', lambda *a: None), ('_reload_smb', lambda: None)):
        monkeypatch.setattr(shares, nom, f)
    acl = [u for u in shares.plan_smb(st) if u.title.startswith('ACL')]
    assert len(acl) == 1
    acl[0].do()
    assert faites == [f'{vol}/docs']                   # la course a bien eu lieu
    assert mode(cible) == 0o700                        # jamais de chmod 0770 sur la cible du lien
    assert mode(vol / 'docs.deplace') == 0o770
    setfacl = [c for c in cmds if c[0] == 'setfacl']
    assert len(setfacl) == 3
    for c in setfacl:
        assert c[-1].startswith(f'/proc/{os.getpid()}/fd/') and f'{vol}/docs' not in c


def test_corbeille_par_le_descripteur(course, monkeypatch):
    vol, cible, faites = course
    cmds = []
    _muet(monkeypatch, shares, cmds)
    monkeypatch.setattr(shares, 'current_acl', lambda p: '')
    chown = []
    monkeypatch.setattr(shares.os, 'fchown', lambda fd, u, g: chown.append((os.fstat(fd).st_ino, u, g)))
    shares._corbeille_racine(str(vol), '')
    assert faites == [f'{vol}/.corbeille']
    assert mode(cible) == 0o700                        # ni 1777 ni chown sur la cible du lien
    deplace = vol / '.corbeille.deplace'
    assert mode(deplace) == 0o1777 and chown == [(os.stat(deplace).st_ino, 0, 0)]
    assert all(c[-1].startswith('/proc/') for c in cmds if c[0] == 'setfacl')


def test_corbeille_sur_un_lien_refusee(tmp_path):
    vol = tmp_path / 'lv'
    vol.mkdir()
    cible = tmp_path / 'etc-kstore'
    cible.mkdir()
    os.chmod(cible, 0o700)
    os.symlink(cible, vol / '.corbeille')
    with pytest.raises(PlanError, match='lien'):
        shares._corbeille_racine(str(vol), '')
    assert mode(cible) == 0o700


def test_quota_de_projet_par_le_descripteur(course, monkeypatch):
    vol, cible, faites = course
    (vol / 'projets').mkdir()
    st = etat(quotas=[{'volume': 'lv', 'subpath': 'projets', 'project_id': 1000, 'soft_gib': 1, 'hard_gib': 2}])
    cmds = []
    _muet(monkeypatch, storage, cmds)
    monkeypatch.setattr(storage, 'quota_report', lambda m: {})
    monkeypatch.setattr(storage, '_project_of', lambda p: None)
    units = storage.plan_quotas(st, None)
    assert len(units) == 1
    units[0].do()
    assert faites == [f'{vol}/projets']
    chattr = [c for c in cmds if c[0] == 'chattr']
    assert len(chattr) == 1 and chattr[0][-1].startswith(f'/proc/{os.getpid()}/fd/')
    assert f'{vol}/projets' not in chattr[0]           # chattr -R jamais par le nom (devenu un lien)


def test_quota_zfs_par_le_descripteur(course, monkeypatch):
    vol, cible, faites = course
    (vol / 'projets').mkdir()
    st = etat(quotas=[{'volume': 'lv', 'subpath': 'projets', 'project_id': 1000, 'soft_gib': 0, 'hard_gib': 2}])
    cmds = []
    _muet(monkeypatch, storage, cmds)
    monkeypatch.setattr(storage, '_zds', lambda v: 'pool/lv')
    monkeypatch.setattr(storage, 'zfs_get', lambda ds, prop: None)
    monkeypatch.setattr(storage, '_zfs_project_of', lambda p: None)
    u = storage._plan_quota_zfs(st.quotas[0], st.volumes[0])
    u.do()
    assert faites == [f'{vol}/projets']
    projet = [c for c in cmds if c[:2] == ['zfs', 'project']]
    assert len(projet) == 1 and projet[0][-1].startswith(f'/proc/{os.getpid()}/fd/')
    assert f'{vol}/projets' not in projet[0]


def test_bucket_s3_par_le_descripteur(course, monkeypatch, tmp_path):
    vol, cible, faites = course
    st = etat(s3={'buckets': [{'name': 'sauvegardes', 'volume': 'lv'}], 'keys': []})
    cmds = []
    _muet(monkeypatch, s3, cmds)
    conf = tmp_path / 'conf'
    monkeypatch.setattr(s3, 'CONF_DIR', str(conf))
    monkeypatch.setattr(s3, 'CONF', str(conf / 's3.json'))
    monkeypatch.setattr(s3, 'unit_props', lambda u: {'LoadState': 'loaded', 'ActiveState': 'active',
                                                     'UnitFileState': 'enabled'})
    monkeypatch.setattr(s3, 'read', lambda p, d=None: None)
    monkeypatch.setattr(s3, '_ids', lambda: (os.getuid(), os.getgid()))
    monkeypatch.setattr(s3, '_master', lambda: None)
    monkeypatch.setattr(s3, 'write_atomic', lambda *a, **k: None)
    monkeypatch.setattr(s3, 'systemctl', lambda *a, **k: None, raising=False)
    monkeypatch.setattr(s3.os, 'chown', lambda *a, **k: None)
    units = s3.plan(st)
    assert units
    json.dumps([str(x) for x in units[0].steps])
    units[0].do()
    assert faites and faites[0].startswith(f'{vol}/')
    assert mode(cible) == 0o700                        # jamais de chmod 0750 sur la cible du lien
