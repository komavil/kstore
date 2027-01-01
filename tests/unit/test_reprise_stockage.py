# SPDX-License-Identifier: AGPL-3.0-or-later
"""Démarrage du système immuable et réinstallation disques gardés : le stockage existant est remis en service, jamais refait. Avant
0.0.1-alpha, un volume posé sur un RAID sans LVM perdait son unité de montage au redémarrage et le plan de rétablissement le reformatait."""
import types

import pytest

from kstore.agent import engine, storage
from kstore.agent.plan import Step, Unit
from kstore.schema import DesiredState

D = [f'/dev/disk/by-id/wwn-0x6000c2900000000000000000000000a{i}' for i in range(6)]
MARQUE = {'raids': [{'name': 'r1', 'level': '1', 'disks': D[:2]}], 'zpools': [{'name': 'tank', 'layout': 'mirror', 'disks': D[2:4]}],
          'volumes': [{'name': 'surmd', 'md': 'r1', 'fs': 'ext4'}, {'name': 'surdisque', 'disk': D[4], 'fs': 'xfs'}],
          'nfs_exports': [], 'smb_shares': [{'name': 'part', 'volume': 'surmd'}]}
VIDE = {'vgs': {}, 'raids': {}, 'zpools': {}, 'volumes': {}, 'snapshots': []}


@pytest.fixture
def machine(monkeypatch):
    m = types.SimpleNamespace(appels=[], fs={'/dev/md/r1': 'ext4', D[4]: 'xfs'}, montes=[], pools='', existe=set())

    def run(argv, **k):
        m.appels.append(list(argv))
        s = m.pools if argv[:2] == ['zpool', 'list'] else m.fs.get(argv[-1], '') if argv[0] == 'blkid' else \
            'MD_NAME=ancien:r1\n' if argv[:2] == ['mdadm', '--examine'] else ''
        return types.SimpleNamespace(returncode=0, stdout=s, stderr='')
    monkeypatch.setattr(storage, 'run', run)
    monkeypatch.setattr(storage.os.path, 'exists', lambda p: p.startswith('/dev/disk/') or p in m.existe)
    monkeypatch.setattr(storage.glob, 'glob', lambda p: [])
    monkeypatch.setattr(storage, 'observe_mount_units', lambda: {})
    monkeypatch.setattr(storage, '_enable_mount', lambda v: m.montes.append(v.name))
    return m


def test_reprend_raid_pool_et_volumes_sans_rien_formater(machine):
    faits = storage.reprendre(DesiredState.model_validate(MARQUE))
    assert faits == ['RAID r1', 'pool ZFS tank', 'volume surmd', 'volume surdisque'] and machine.montes == ['surmd', 'surdisque']
    assert ['mdadm', '--assemble', '--run', '/dev/md/r1', *D[:2]] in machine.appels
    assert ['zpool', 'import', '-f', '-o', 'cachefile=none', '-d', f'{D[2]}-part1', '-d', f'{D[3]}-part1', 'tank'] in machine.appels
    assert not [a for a in machine.appels if a[0].startswith('mkfs') or 'create' in a or '--create' in a or a[0] == 'wipefs']


def test_ne_monte_pas_un_autre_systeme_de_fichiers(machine):
    machine.fs = {'/dev/md/r1': '', D[4]: 'ext4'}
    machine.pools = 'tank\n'
    assert storage.reprendre(DesiredState.model_validate(MARQUE)) == ['RAID r1'] and machine.montes == []
    assert not [a for a in machine.appels if a[:2] == ['zpool', 'import']]


def test_echec_n_arrete_pas_la_suite(machine, monkeypatch):
    avant = storage.run

    def run(argv, **k):
        if argv[:2] == ['zpool', 'import']:
            raise storage.CmdError(argv, 1, 'no such pool available')
        return avant(argv, **k)
    monkeypatch.setattr(storage, 'run', run)
    assert 'volume surdisque' in storage.reprendre(DesiredState.model_validate(MARQUE))


def test_absent_laisse_de_cote():
    d = DesiredState.model_validate(MARQUE)
    r, manque = storage.presents(d, {**VIDE, 'raids': {'r1': {}}, 'volumes': {'surmd': {}}})
    assert manque == ['pool tank', 'volume surdisque']
    assert [v.name for v in r.volumes] == ['surmd'] and [s.name for s in r.smb_shares] == ['part'] and r.zpools == []
    assert storage.presents(d, VIDE)[0].smb_shares == []
    complet = {**VIDE, 'raids': {'r1': {}}, 'zpools': {'tank': {}}, 'volumes': {'surmd': {}, 'surdisque': {}}}
    assert storage.presents(d, complet) == (d, [])


@pytest.mark.parametrize('domaine,actions,oui', [
    ('volume', ['fs.mkfs', 'mount.enable'], False), ('volume', ['lv.create'], False), ('volume', ['zfs.create'], False), ('volume', [], False),
    ('volume', ['mount.enable'], True), ('volume', ['zfs.set.compression'], True), ('volume', ['lvmcache.attach'], False),
    ('raid', ['md.create'], False), ('zpool', ['zpool.create'], False), ('vg', ['vg.create'], False), ('grow', ['lv.extend'], False),
    ('nfs', ['nfs.export'], True), ('smb', ['smb.share'], True)])
def test_rien_de_cree_au_demarrage(domaine, actions, oui):
    assert engine.rejouable(Unit(domaine, 't', [Step(a, 'x') for a in actions], lambda: None, None)) is oui
    assert engine.rejouable(Unit(domaine, 't', [Step(a, 'x') for a in actions], lambda: None, None, confirm=['x'])) is False


def test_retablir_ne_formate_jamais_un_volume_non_retrouve(monkeypatch):
    joue = []
    units = [Unit('volume', 'Volume surmd', [Step('fs.mkfs', 'surmd')], lambda: joue.append('mkfs'), None),
             Unit('nfs', 'Exports NFS', [Step('nfs.export', 'x')], lambda: joue.append('nfs'), None)]
    monkeypatch.setattr(engine, '_presents', lambda quand: DesiredState())
    monkeypatch.setattr(engine, 'build_plan', lambda d, s=None, **k: units)
    assert engine.retablir_tout('essai') == ['Exports NFS'] and joue == ['nfs']


def test_absent_signale_puis_leve(monkeypatch):
    recu = []
    monkeypatch.setattr(engine.alertes, 'signaler', lambda *a: recu.append(a))
    monkeypatch.setattr(engine.alertes, 'lever', recu.append)
    monkeypatch.setattr(engine, 'applied', lambda: DesiredState.model_validate(MARQUE))
    monkeypatch.setattr(storage, 'observe', lambda: VIDE)
    engine._presents('essai')
    assert recu[0][0] == 'stockage-absent' and 'volume surmd' in recu[0][2]
    monkeypatch.setattr(engine, 'applied', DesiredState)
    engine._presents('essai')
    assert recu[1] == 'stockage-absent'


def unites(monkeypatch, marque=MARQUE, applique=None):
    monkeypatch.setattr(storage, '_maint', lambda: types.SimpleNamespace(busy_devices=lambda: set()))
    monkeypatch.setattr(engine, 'applied', lambda: DesiredState.model_validate(applique or {}))
    vides = [{'byid': d, 'os': False, 'empty': True} for d in D]
    return storage.plan(DesiredState.model_validate(marque), VIDE, vides)


def test_creation_refusee_sur_un_support_occupe_et_rien_n_est_efface(machine, monkeypatch):
    """Observation fausse (support pas encore relevé) : chaque création s'arrête avant d'écrire, et son retour arrière, qui efface ce
    qu'elle aurait créé (wipefs, --zero-superblock, zpool destroy, lvremove), n'est pas joué."""
    machine.fs = dict.fromkeys(['/dev/md/r1', *D], 'TYPE=ext4')
    us = [u for u in unites(monkeypatch) if u.domain in ('raid', 'zpool', 'volume')]
    assert len(us) == 4
    for u in us:
        defait = []
        u.undo = lambda: defait.append('efface')
        monkeypatch.setattr(engine, 'build_plan', lambda d, s=None, u=u, **k: [u])
        monkeypatch.setattr(engine, 'plan_hash', lambda x: 'h')
        monkeypatch.setattr(engine.ha, 'role', lambda: None)
        monkeypatch.setattr(engine.ha, 'multi', lambda: False)
        monkeypatch.setattr(engine.ha, 'enabled', lambda: False)
        r = engine.apply(DesiredState(), 'h', [])
        assert r['result'] == 'rolled_back' and 'rien n\'a été créé ni effacé' in r['error'] and defait == [], u.title
    assert not [a for a in machine.appels if a[0].startswith(('mkfs', 'wipefs', 'pvcreate')) or a[:2] in (['mdadm', '--create'], ['zpool', 'create'])]


def test_volume_lvm_ou_zfs_deja_la(machine, monkeypatch):
    for v in ({'name': 'a', 'vg': 'g', 'size_gib': 1, 'fs': 'ext4'}, {'name': 'a', 'zpool': 'tank', 'fs': 'zfs'}):
        d = DesiredState.model_validate({**MARQUE, 'volumes': [v], 'smb_shares': [], 'volume_groups': [{'name': 'g', 'pvs': [D[5]]}]})
        with pytest.raises(storage.SupportOccupe, match='existe déjà'):
            storage._unit_volume_create(d.volumes[0], lambda x: None).do()


def test_disque_d_un_stockage_configure_jamais_propose_a_l_effacement(monkeypatch):
    monkeypatch.setattr(engine, 'applied', lambda: DesiredState.model_validate(MARQUE))
    for d, quoi in ((D[1], 'r1'), (D[2], 'tank'), (D[4], 'surdisque')):
        with pytest.raises(storage.PlanError, match=f'{quoi} ».*Ne pas l\'effacer'):
            storage.refuser_occupe(d)
    with pytest.raises(storage.PlanError, match='que si son contenu ne sert plus'):
        storage.refuser_occupe(D[5])
    monkeypatch.setattr(storage, 'disks', lambda: [{'byid': D[1], 'os': False, 'empty': False, 'children': [], 'fstype': 'linux_raid_member'}])
    monkeypatch.setattr(storage, 'observe', lambda: VIDE)
    with pytest.raises(storage.PlanError, match='« r1 »'):
        storage.wipe(D[1])


def test_raid_nomme_par_udev_avec_l_ancien_nom_de_machine(monkeypatch):
    monkeypatch.setattr(storage.glob, 'glob', lambda p: ['/dev/md/kstore:re', '/dev/md/re', '/dev/md/kstore:rx'] if p == '/dev/md/*' else [])
    monkeypatch.setattr(storage, 'resolve', {'/dev/md/kstore:re': '/dev/md127', '/dev/md/re': '/dev/md127', '/dev/md/kstore:rx': '/dev/md126'}.get)
    assert storage.liens_md() == {'re': '/dev/md/re', 'rx': '/dev/md/kstore:rx'}


def test_raid_incomplet_au_demarrage_lance_sur_ses_disques(machine, monkeypatch):
    etats, liens = ['inactive', 'active'], []
    monkeypatch.setattr(storage.glob, 'glob', lambda p: ['/sys/class/block/x/holders/md127'] if 'holders' in p else [])
    monkeypatch.setattr(storage, '_md_arrete', lambda d: etats.pop(0) == 'inactive')
    monkeypatch.setattr(storage.os, 'makedirs', lambda *a, **k: None)
    monkeypatch.setattr(storage.os, 'symlink', lambda a, b: liens.append((a, b)))
    monkeypatch.setattr(storage.os.path, 'lexists', lambda p: False)
    assert storage._reprendre_raid(DesiredState.model_validate(MARQUE).raids[0]) and liens == [('/dev/md127', '/dev/md/r1')]
    assert ['mdadm', '--run', '/dev/md127'] in machine.appels and not [a for a in machine.appels if '--create' in a]


def test_raid_degrade_ni_ajout_de_disque_ni_plan_refuse(monkeypatch):
    monkeypatch.setattr(storage, '_maint', lambda: types.SimpleNamespace(busy_devices=lambda: set()))
    d = DesiredState.model_validate({'raids': [{'name': 'r1', 'level': '1', 'disks': D[:2], 'spares': [D[5]]}]})
    o = {'level': '1', 'disks': [D[0]], 'spares': [], 'faulty': [], 'devices_count': 2}
    occupe = [{'byid': x, 'os': False, 'empty': False} for x in D]
    demarrage, manque = storage.presents(d, {**VIDE, 'raids': {'r1': o}})
    assert manque == [] and storage.plan(demarrage, {**VIDE, 'raids': {'r1': o}}, occupe) == []
    trois = DesiredState.model_validate({'raids': [{'name': 'r1', 'level': '5', 'disks': D[:4]}]})
    with pytest.raises(storage.PlanError, match='ajout de disque'):
        storage.plan(trois, {**VIDE, 'raids': {'r1': {**o, 'level': '5', 'disks': D[:3], 'devices_count': 3}}}, occupe)


def test_signatures_multiples_comptees_comme_occupees(monkeypatch):
    monkeypatch.setattr(storage, 'run', lambda a, **k: types.SimpleNamespace(returncode=8, stdout='', stderr=''))
    with pytest.raises(storage.SupportOccupe):
        storage.exiger_vierge(D[0])
