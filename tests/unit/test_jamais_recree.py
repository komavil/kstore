# SPDX-License-Identifier: AGPL-3.0-or-later
"""Un objet de stockage déjà créé sur cette machine et introuvable (disque absent, vierge ou réutilisé, volume disparu) n'est jamais recréé :
ni au démarrage, ni à la relance du moteur, ni à une prise de service, ni par une application, ni par l'action elle-même. Le reste est
servi. Le recréer demande de l'avoir retiré de la configuration, nom retapé, puis appliqué."""
import copy
import json
import types

import pytest

from kstore.agent import alertes, engine, ha, storage
from kstore.agent.plan import PlanError, Step, Unit
from kstore.schema import DesiredState

D = [f'/dev/disk/by-id/wwn-0x6000c29000000000000000000000{i:03x}' for i in range(9)]
GIB = 1 << 30
SAIN = {'name': 'sain', 'disk': D[8], 'fs': 'ext4'}
O_SAIN = {'name': 'sain', 'backing': {'disk': D[8]}, 'fs': 'ext4', 'mounted': True, 'mountpoint': '/srv/kstore/sain'}
PARTAGES = [{'name': 'sain', 'volume': 'sain'}]
VG = {'name': 'g', 'pvs': [D[0]]}
O_VG = {'name': 'g', 'tags': [storage.TAG], 'pvs': [{'id': D[0], 'dev': '/dev/sda', 'size': 0, 'dev_size': 0}], 'thin_pool': None}
O_TP = {'name': 'tp0', 'size': 10 * GIB}
Z = {'name': 'tank', 'layout': 'mirror', 'disks': D[:2]}
O_Z = {'name': 'tank', 'disks': D[:2], 'spares': [], 'cache': [], 'log': []}
R = {'name': 'r1', 'level': '1', 'disks': D[:2]}
O_R = {'level': '1', 'disks': D[:2], 'spares': [], 'devices_count': 2}
J = {'name': 'v', 'jbod': D[:2], 'fs': 'ext4', 'quota': False}


def lv(**k):
    return {'name': 'v', 'vg': 'g', 'size_gib': 5, 'fs': 'ext4', **k}


def o_lv(**k):
    return {'name': 'v', 'backing': {'vg': 'g'}, 'size': 5 * GIB, 'fs': 'ext4', 'mounted': True, 'mountpoint': '/srv/kstore/v', **k}


# type → (stockage appliqué, ce que la machine montre encore, retrait demandé, nom à retaper, porteur d'un partage)
CAS = {
    'RAID': ({'raids': [R], 'volumes': [{'name': 'v', 'md': 'r1', 'fs': 'ext4'}]}, {}, {'raids': [], 'volumes': []}, {'r1', 'v'}),
    'pool ZFS': ({'zpools': [Z], 'volumes': [{'name': 'v', 'zpool': 'tank', 'fs': 'zfs'}]}, {}, {'zpools': [], 'volumes': []}, {'tank', 'v'}),
    'groupe LVM': ({'volume_groups': [VG], 'volumes': [lv()]}, {}, {'volume_groups': [], 'volumes': []}, {'g', 'v'}),
    'groupe LVM sur RAID': ({'raids': [R], 'volume_groups': [{'name': 'g', 'pvs': ['/dev/md/r1']}]}, {}, {'raids': [], 'volume_groups': []}, {'r1', 'g'}),
    'pool fin': ({'volume_groups': [{**VG, 'thin_pool': {'name': 'tp0', 'size_gib': 10}}]}, {'vgs': {'g': O_VG}}, {'volume_groups': [VG]}, {'g'}),
    'volume LVM': ({'volume_groups': [VG], 'volumes': [lv()]}, {'vgs': {'g': O_VG}}, {'volumes': []}, {'v'}),
    'volume LVM, unité de montage restée': ({'volume_groups': [VG], 'volumes': [lv()]},
                                            {'vgs': {'g': O_VG}, 'volumes': {'v': {**o_lv(), 'mounted': False, 'introuvable': True, 'unit': 'v.mount'}}},
                                            {'volumes': []}, {'v'}),
    'volume fin': ({'volume_groups': [{**VG, 'thin_pool': {'name': 'tp0', 'size_gib': 10}}], 'volumes': [lv(thin=True)]},
                   {'vgs': {'g': {**O_VG, 'thin_pool': O_TP}}}, {'volumes': []}, {'v'}),
    'VDO': ({'volume_groups': [VG], 'volumes': [lv(vdo=True, vdo_pool_gib=6)]}, {'vgs': {'g': O_VG}}, {'volumes': []}, {'v'}),
    'dataset': ({'zpools': [Z], 'volumes': [{'name': 'v', 'zpool': 'tank', 'fs': 'zfs'}]}, {'zpools': {'tank': O_Z}}, {'volumes': []}, {'v'}),
    'zvol': ({'zpools': [Z], 'volumes': [{'name': 'v', 'zpool': 'tank', 'fs': 'none', 'size_gib': 5}]}, {'zpools': {'tank': O_Z}}, {'volumes': []}, {'v'}),
    'disque seul': ({'volumes': [{'name': 'v', 'disk': D[0], 'fs': 'xfs'}]}, {}, {'volumes': []}, {'v'}),
    'disque seul, unité de montage restée': ({'volumes': [{'name': 'v', 'disk': D[0], 'fs': 'xfs'}]},
                                             {'volumes': {'v': {'name': 'v', 'backing': {'disk': D[0]}, 'fs': 'xfs', 'mounted': False,
                                                                'introuvable': True, 'unit': 'v.mount'}}}, {'volumes': []}, {'v'}),
    'volume sur RAID': ({'raids': [R], 'volumes': [{'name': 'v', 'md': 'r1', 'fs': 'ext4'}]}, {'raids': {'r1': O_R}}, {'volumes': []}, {'v'}),
    'JBOD': ({'volumes': [J]}, {}, {'volumes': []}, {'v'}),
    'cache SSD d\'un volume': ({'volume_groups': [VG], 'volumes': [lv(cache=D[3])]}, {'vgs': {'g': O_VG}, 'volumes': {'v': o_lv()}},
                               {'volumes': [lv()]}, {'v'}),
    'secours de RAID': ({'raids': [{**R, 'spares': [D[3]]}]}, {'raids': {'r1': O_R}}, {'raids': [R]}, {'r1'}),
    'secours de pool': ({'zpools': [{**Z, 'spares': [D[3]]}]}, {'zpools': {'tank': O_Z}}, {'zpools': [Z]}, {'tank'}),
    'cache de pool': ({'zpools': [{**Z, 'cache': [D[3]]}]}, {'zpools': {'tank': O_Z}}, {'zpools': [Z]}, {'tank'}),
    'journal de pool': ({'zpools': [{**Z, 'log': D[3:5]}]}, {'zpools': {'tank': O_Z}}, {'zpools': [Z]}, {'tank'}),
    'disque de groupe LVM': ({'volume_groups': [{'name': 'g', 'pvs': [D[0], D[3]]}]}, {'vgs': {'g': O_VG}}, {'volume_groups': [VG]}, {'g'}),
    'disque de groupe LVM, montré sans nom': ({'volume_groups': [{'name': 'g', 'pvs': [D[0], D[3]]}]},
                                              {'vgs': {'g': {**O_VG, 'pvs': [*O_VG['pvs'], {'id': '[unknown]', 'dev': '[unknown]', 'size': 0, 'dev_size': 0}]}}},
                                              {'volume_groups': [VG]}, {'g'}),
}
ETATS = ('absent', 'vierge', 'plein')
CREE = ('mkfs', 'pvcreate', 'vgcreate', 'vgextend', 'lvcreate', 'lvconvert', 'wipefs')


def creations(appels):
    return [a for a in appels if a[0].startswith(CREE) or a[0] in ('zpool', 'zfs') and a[1] in ('create', 'add') or
            a[0] == 'mdadm' and {'--create', '--add-spare', '--zero-superblock'} & set(a)]


def etat(stock, **k):
    d = {'raids': [], 'zpools': [], 'volume_groups': [], **copy.deepcopy(stock)}
    return DesiredState.model_validate({**d, 'volumes': [*d.get('volumes', []), SAIN], 'smb_shares': PARTAGES, **k})


@pytest.fixture
def machine(monkeypatch, tmp_path):
    m = types.SimpleNamespace(appels=[], disque='vierge', obs={}, partages=[], signale=[], sain=True)

    def run(argv, **k):
        m.appels.append(list(argv))
        plein = m.disque == 'plein' and argv[0] == 'blkid'
        existe = argv[0] == 'mdadm' and '--detail' in argv or argv[0] in ('vgs', 'lvs') or argv[:2] in (['zpool', 'list'], ['zfs', 'list'])
        return types.SimpleNamespace(returncode=1 if existe else 0, stdout='TYPE=ext4\n' if plein else '', stderr='')

    def smb(d):
        m.partages.append([s.name for s in d.smb_shares])
        return [Unit('smb', 'Partages SMB', [Step('smb.share', 'x')], lambda: m.appels.append(['partage']), lambda: None)] \
            if ['partage'] not in m.appels else []
    monkeypatch.setattr(engine, 'APPLIED', str(tmp_path / 'applied.json'))
    monkeypatch.setattr(engine, 'A_CREER', str(tmp_path / 'a-creer.json'))
    monkeypatch.setattr(storage, 'run', run)
    monkeypatch.setattr(storage, 'systemctl', lambda *a, **k: m.appels.append(['systemctl', *a]))
    monkeypatch.setattr(storage, 'observe', lambda: {'vgs': {}, 'raids': {}, 'zpools': {}, 'snapshots': [], **copy.deepcopy(m.obs),
                                                     'volumes': {**({'sain': dict(O_SAIN)} if m.sain else {}), **copy.deepcopy(m.obs.get('volumes', {}))}})
    monkeypatch.setattr(storage, 'disks', lambda: [{'byid': d, 'os': False, 'empty': m.disque == 'vierge'} for d in D
                                                   if m.disque != 'absent' or d == D[8]])
    monkeypatch.setattr(storage, '_enable_mount', lambda v: None)
    monkeypatch.setattr(storage, '_mdadm_conf', lambda: None)
    monkeypatch.setattr(storage, '_thin_profile', lambda: None)
    monkeypatch.setattr(storage, '_thin_pool_name', lambda vg: 'tp0')
    monkeypatch.setattr(storage, '_jbod_add_branch', lambda v, d: run(['mkfs.ext4', d]))
    monkeypatch.setattr(storage, '_jbod_enable', lambda v, ds: None)
    monkeypatch.setattr(storage, '_unit_zfs_props', lambda v, o: None)
    monkeypatch.setattr(engine.maintenance, 'busy_devices', lambda: set())
    monkeypatch.setattr(engine.maintenance, 'ajuster_desire', lambda d: d)
    for mod, f in ((engine.identity, 'plan'), (storage, 'plan_quotas'), (storage, 'plan_user_quotas'), (storage, 'plan_snapshot_timers'),
                   (storage, 'plan_storage_jobs'), (engine.shares, 'plan_nfs'), (engine.block, 'plan_iscsi'), (engine.block, 'plan_nvme'),
                   (engine.s3, 'plan'), (engine.repl, 'plan'), (engine.system, 'plan_services'), (engine.system, 'plan_syslog')):
        monkeypatch.setattr(mod, f, lambda *a, **k: [])
    monkeypatch.setattr(engine.shares, 'plan_smb', smb)
    for f, v in (('multi', False), ('enabled', False), ('role', None)):
        monkeypatch.setattr(ha, f, lambda *a, v=v, **k: v)
    monkeypatch.setattr(alertes, 'signaler', lambda *a, **k: m.signale.append(a[2]))
    monkeypatch.setattr(alertes, 'lever', lambda *a: m.signale.append(None))

    def pose(d):
        (tmp_path / 'applied.json').write_text(d.model_dump_json())
    m.pose = pose

    def appliquer(d, **k):
        p = engine.plan(d)
        return p, engine.apply(d, p['hash'], p['confirm'], **k)
    m.appliquer = appliquer
    return m


def prepare(m, cas, disque):
    stock, vu, retrait, noms = CAS[cas]
    m.obs, m.disque = vu, disque
    m.pose(etat(stock))
    return stock, retrait, noms


@pytest.mark.parametrize('disque', ETATS)
@pytest.mark.parametrize('cas', CAS)
def test_application(machine, cas, disque):
    """Changer un simple partage : le partage est appliqué, l'objet introuvable est signalé et reste dans la configuration."""
    stock, _, _ = prepare(machine, cas, disque)
    p, r = machine.appliquer(etat(stock, smb_shares=[{'name': 'sain', 'volume': 'sain', 'comment': 'nouveau'}]))
    assert r['result'] == 'applied' and ['partage'] in machine.appels and creations(machine.appels) == []
    assert p['absents'] and p['confirm'] == [] and machine.signale[-1]
    assert engine.applied().smb_shares[0].comment == 'nouveau' and engine.pose() == engine.applied() == etat(
        stock, smb_shares=[{'name': 'sain', 'volume': 'sain', 'comment': 'nouveau'}])
    assert engine.drift()['drift'] is True and engine.drift()['absents'] == p['absents']


@pytest.mark.parametrize('disque', ETATS)
@pytest.mark.parametrize('voie', ['démarrage', 'relance', 'prise de service', 'retour d\'une révision'])
@pytest.mark.parametrize('cas', CAS)
def test_sans_personne_devant(machine, cas, voie, disque):
    stock, _, _ = prepare(machine, cas, disque)
    if voie in ('démarrage', 'relance'):
        assert engine.retablir_tout(voie) == ['Partages SMB']
        engine.retablir_blocs(voie)
    elif voie == 'prise de service':
        engine.rien_a_creer()
        us = engine.build_plan(engine.applied(), {})
        assert not [u for u in us if u.confirm] and us.absents
        ha.refuser_creation(us)
        assert engine.apply(engine.applied(), engine.plan_hash(us), [], {}, 'ha', interne=True)['result'] == 'applied'
    else:
        machine.pose(etat(stock, smb_shares=[]))
        assert machine.appliquer(etat(stock))[1]['result'] == 'applied'
    assert creations(machine.appels) == [] and ['partage'] in machine.appels


@pytest.mark.parametrize('disque', ETATS)
@pytest.mark.parametrize('cas', CAS)
def test_retrait_explicite_puis_creation(machine, cas, disque):
    stock, retrait, noms = prepare(machine, cas, disque)
    sans = etat({**stock, **retrait})
    p = engine.plan(sans)
    assert set(p['confirm']) == noms and p['absents'] == []
    assert all('considérées comme perdues' in u['impact'] for u in p['units'] if u['domain'] == 'oubli')
    with pytest.raises(PlanError, match='confirmation requise'):
        engine.apply(sans, p['hash'], [])
    assert engine.apply(sans, p['hash'], p['confirm'])['result'] == 'applied' and creations(machine.appels) == []
    machine.obs = {**machine.obs, 'volumes': {n: o for n, o in machine.obs.get('volumes', {}).items() if not o.get('introuvable')}}
    if disque == 'vierge':                       # retiré, puis demandé de nouveau : c'est une création
        us = [u for u in engine.build_plan(etat(stock)) if u.domain != 'smb']
        assert us and not us[0].confirm
        us[0].do()
        assert creations(machine.appels)


@pytest.mark.parametrize('cas', [c for c in CAS if 'unité' not in c])
def test_action_elle_meme(machine, cas):
    """Plan calculé avant que l'objet soit noté dans l'état appliqué (autre session, relevé faux) : l'action relit et s'arrête avant d'écrire."""
    stock, vu, _, _ = CAS[cas]
    machine.obs = vu
    machine.pose(etat({}))
    vides = {**{k: [] for k in stock}, **({'volume_groups': [VG]} if 'vgs' in vu else {}), **({'zpools': [Z]} if 'zpools' in vu else {}),
             **({'raids': [R]} if 'raids' in vu else {})}
    machine.pose(etat({**vides, **({'volumes': [lv()]} if 'v' in vu.get('volumes', {}) else {})}))
    us = [u for u in engine.build_plan(etat(stock)) if u.domain not in ('smb', 'oubli')]
    assert us
    machine.pose(etat(stock))
    for u in us:
        with pytest.raises(storage.SupportOccupe, match='rien n\'a été créé'):
            u.do()
    assert creations(machine.appels) == []


def test_etat_applique_illisible_rien_de_cree(machine):
    d = etat({'volumes': [{'name': 'v', 'disk': D[0], 'fs': 'xfs'}]})
    machine.pose(etat({}))
    u = next(u for u in engine.build_plan(d) if u.domain == 'volume')
    with open(engine.APPLIED, 'w') as f:
        f.write('{abîmé')
    with pytest.raises(ValueError):
        u.do()
    assert creations(machine.appels) == []


@pytest.mark.parametrize('change', [{'volumes': [{'name': 'v', 'disk': D[1], 'fs': 'xfs'}]}, {'volumes': [{'name': 'w', 'disk': D[0], 'fs': 'xfs'}]},
                                    {'volumes': [], 'zpools': [{'name': 'neuf', 'layout': 'stripe', 'disks': [D[0]]}]}])
def test_ni_autre_support_ni_autre_nom_sur_le_meme_disque(machine, change):
    machine.pose(etat({'volumes': [{'name': 'v', 'disk': D[0], 'fs': 'xfs'}]}))
    with pytest.raises(PlanError, match='[Rr]etirer d\'abord'):
        engine.plan(etat(change))


@pytest.mark.parametrize('stock,neuf', [
    ({'volume_groups': [VG]}, {'volume_groups': [VG], 'volumes': [lv()]}), ({'zpools': [Z]}, {'zpools': [Z], 'volumes': [{'name': 'v', 'zpool': 'tank', 'fs': 'zfs'}]}),
    ({'raids': [R]}, {'raids': [R], 'volume_groups': [{'name': 'g', 'pvs': ['/dev/md/r1']}]})])
def test_nouvel_objet_sur_un_support_introuvable_refuse(machine, stock, neuf):
    """Accepté en silence, il serait noté comme créé et ne pourrait plus l'être au retour du support."""
    machine.pose(etat(stock))
    with pytest.raises(PlanError, match='introuvable, rien ne peut y être créé'):
        engine.plan(etat(neuf))


def test_objet_present_et_ajout_toujours_acceptes(machine):
    machine.obs = {'vgs': {'g': O_VG}, 'volumes': {'v': o_lv()}}
    machine.pose(etat({'volume_groups': [VG], 'volumes': [lv()]}))
    us = engine.build_plan(etat({'volume_groups': [VG], 'volumes': [lv(), {'name': 'n', 'vg': 'g', 'size_gib': 1, 'fs': 'ext4'}]}))
    assert us.absents == [] and [u.title for u in us if u.domain == 'volume'] == ['Volume n']
    next(u for u in us if u.domain == 'volume').do()
    assert [a[0] for a in creations(machine.appels)] == ['lvcreate', 'mkfs.ext4']


# ----------------------------------------------------------------------------------------------- sauvegarde restaurée
STOCK = {'volume_groups': [VG], 'volumes': [lv()]}


def restaure(m, avant, apres):
    m.pose(avant)
    a = engine.applied()
    m.pose(apres)
    engine.noter_restauration(a)


def test_restauration_sur_machine_neuve(machine):
    d = DesiredState.model_validate({'volume_groups': [VG], 'volumes': [lv()]})
    machine.sain = False
    restaure(machine, DesiredState(), d)
    monde = engine.retablir_tout('démarrage')
    assert creations(machine.appels) == [] and 'Partages SMB' in monde            # jamais seul au démarrage
    us = engine.build_plan(d)
    assert [u.title for u in us if u.domain in ('vg', 'volume')] == ['Groupe g', 'Volume v'] and us.absents == []
    for u in us:
        u.do()
    assert [a[0] for a in creations(machine.appels)] == ['pvcreate', 'vgcreate', 'lvcreate', 'mkfs.ext4']


def test_restauration_appliquee_puis_perdue(machine):
    """Créé après la restauration : la règle commune reprend."""
    d = DesiredState.model_validate({'volume_groups': [VG]})
    machine.sain = False
    restaure(machine, DesiredState(), d)
    machine.obs = {'vgs': {'g': O_VG}}
    assert machine.appliquer(d)[1]['result'] == 'applied' and engine.a_creer() == set()
    machine.obs = {}
    assert engine.plan(d)['absents'] == ['groupe g'] and creations(machine.appels) == []


@pytest.mark.parametrize('avant,obs', [(etat({}), {}), (DesiredState(), {'vgs': {'g': O_VG}})],
                         ids=['stockage déjà appliqué', 'disques gardés, un volume manque'])
def test_restauration_sur_machine_qui_a_du_stockage(machine, avant, obs):
    machine.obs = obs
    restaure(machine, avant, etat(STOCK))
    assert 'volume v' in engine.plan(etat(STOCK))['absents']
    machine.appliquer(etat(STOCK))
    assert creations(machine.appels) == []


# ----------------------------------------------------------------------------------------------- haute disponibilité
def test_objet_recu_du_noeud_porteur(machine):
    """Actif / actif : le volume ajouté sur l'autre nœud est créé par le nœud qui sert sa ressource, une fois ; ce qui y était déjà, jamais."""
    machine.obs = {'vgs': {'g': O_VG}}
    avant, recu = etat({'volume_groups': [VG], 'volumes': [lv()]}), etat({'volume_groups': [VG], 'volumes': [lv(), lv(name='n')]})
    machine.pose(recu)
    engine.noter_recu(avant, recu)
    us = engine.build_plan(recu)
    assert [u.title for u in us if u.domain == 'volume'] == ['Volume n'] and us.absents == ['volume v']
    engine.noter_recu(recu, recu)                                                 # état reçu de nouveau avant la création : toujours à créer
    assert engine.a_creer() == {'volumes:n'}
    engine.noter_recu(avant, None)                                                # nœud passif : il ne crée jamais rien
    assert engine.a_creer() == set() and 'volume n' in engine.build_plan(recu).absents


def test_prise_de_service_refuse_toute_creation():
    for a in ha.CREATIONS:
        with pytest.raises(PlanError, match='rien n\'est recréé'):
            ha.refuser_creation([Unit('volume', 't', [Step(a, 'x')], lambda: None)])


def test_noeud_passif_sans_fausse_alerte(machine, monkeypatch):
    machine.pose(etat(STOCK))
    monkeypatch.setattr(ha, 'enabled', lambda: True)
    monkeypatch.setattr(ha, 'detenues', lambda: set())
    engine.surveiller_absents(storage.observe())
    assert machine.signale == [None]
    monkeypatch.setattr(ha, 'detenues', lambda: {'kha'})
    engine.surveiller_absents(storage.observe())
    engine.surveiller_absents(storage.observe())
    assert len(machine.signale) == 2 and 'groupe g, volume v' in machine.signale[1]


# ----------------------------------------------------------------------------------------------- copies reçues
def test_copies_recues_disparues(machine, monkeypatch):
    d = etat({'zpools': [Z]}, repl_recv={'zpool': 'tank'})
    machine.obs = {'zpools': {'tank': O_Z}}
    machine.pose(d)
    monkeypatch.setattr(engine.repl, '_zfs_existe', lambda n: n == 'tank')
    us = engine.build_plan(d)
    assert us.absents == [f'copies reçues tank/{engine.repl.RECU_ZFS}']
    p = engine.plan(etat({'zpools': [Z]}))
    assert p['confirm'] == [f'tank/{engine.repl.RECU_ZFS}']
    machine.pose(etat({'zpools': [Z]}))
    assert engine.repl.base_perdue(d) is None                                      # première mise en service : à créer


def test_unite_de_montage_sans_son_support(monkeypatch):
    monkeypatch.setattr(storage, '_type_fs', {D[0]: 'ext4', D[1]: '', '/dev/md/r1': 'xfs'}.get)
    for b, fs, v, perdu in (({'vg': 'g'}, 'ext4', {}, True), ({'vg': 'g'}, 'ext4', {'size': 1}, False), ({'disk': D[0]}, 'ext4', {}, False),
                            ({'disk': D[1]}, 'ext4', {}, True), ({'disk': D[0]}, 'xfs', {}, True), ({'md': 'r1'}, 'xfs', {}, False),
                            ({'jbod': D[:2]}, 'ext4', {}, True)):
        assert storage._support_perdu(v, {'backing': b, 'fs': fs}) is perdu, b


def test_liste_a_creer_illisible(machine):
    machine.pose(etat(STOCK))
    for t in ('{', '[]', json.dumps({'objets': 'volumes:v'})):
        with open(engine.A_CREER, 'w') as f:
            f.write(t)
        assert engine.a_creer() == set() and engine.pose() == etat(STOCK)
