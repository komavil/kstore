# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pool ZFS sur un disque répliqué (/dev/drbd/by-res/kha/0) : le démarrage ne l'importe, ne le crée et ne le force jamais. Seule la promotion
l'importe, une fois DRBD Primary sur ce nœud. L'étiquette ZFS se lit aussi sur le disque placé sous DRBD : tout import qui passerait par là
ouvrirait le pool des deux côtés."""
import types

import pytest

from kstore import socle_kstore
from kstore.agent import agregat, alertes, engine, ha, maintenance, network, storage, system
from kstore.agent.plan import PlanError, Step, Unit
from kstore.schema import DesiredState

DRBD = '/dev/drbd/by-res/kha/0'
TANK = {'zpools': [{'name': 'tank', 'layout': 'stripe', 'disks': [DRBD]}],
        'volumes': [{'name': 'zv', 'zpool': 'tank', 'size_gib': 1, 'fs': 'zfs'}], 'smb_shares': [{'name': 'part', 'volume': 'zv'}]}
VIDE = {'vgs': {}, 'raids': {}, 'zpools': {}, 'volumes': {}, 'snapshots': []}
ABSENT = {'up': False}
SECOND = {'up': True, 'role': 'Secondary', 'peer_role': 'Primary', 'disk': 'UpToDate'}
SEUL = {'up': True, 'role': 'Secondary', 'peer_role': 'Unknown', 'disk': 'UpToDate'}
PRIMAIRE = {'up': True, 'role': 'Primary', 'peer_role': 'Secondary', 'disk': 'UpToDate'}


@pytest.fixture
def noeud(monkeypatch):
    n = types.SimpleNamespace(cmds=[], drbd=dict(SEUL), pools='', obs=VIDE, joues=[],
                              etat={'role': 'active', 'boot': 'avant', 'maintenance': False, 'gen': 3, 'auto': True})

    def run(argv, **k):
        n.cmds.append(list(argv))
        if argv[:2] == ['drbdadm', 'primary']:
            n.drbd['role'] = 'Primary'
        return types.SimpleNamespace(returncode=0, stdout=n.pools if argv[:2] == ['zpool', 'list'] else '', stderr='')
    for m in (storage, ha, engine):
        monkeypatch.setattr(m, 'run', run)
    monkeypatch.setattr(engine, 'applied', lambda: DesiredState.model_validate(TANK))
    monkeypatch.setattr(storage, 'observe', lambda *a, **k: n.obs)
    monkeypatch.setattr(storage, 'observe_mount_units', lambda: {})
    monkeypatch.setattr(ha, 'enabled', lambda: True)
    monkeypatch.setattr(ha, 'multi', lambda c=None: False)
    monkeypatch.setattr(ha, 'conf', lambda: {'cluster': 'cl-essai'})
    monkeypatch.setattr(ha, 'state', lambda: n.etat)
    monkeypatch.setattr(ha, '_boot_id', lambda: 'maintenant')
    monkeypatch.setattr(ha, 'drbd', lambda r='kha': n.drbd)
    monkeypatch.setattr(engine, 'build_plan', lambda d, o, **k: n.joues.append(d) or [])
    monkeypatch.setattr(socle_kstore, 'actif', lambda: True)
    monkeypatch.setattr(engine, '_heal_block', lambda: None)
    monkeypatch.setattr(system, 'syslog_sync', lambda st: None)
    monkeypatch.setattr(alertes, 'signaler', lambda *a, **k: n.joues.append(a[0]))
    monkeypatch.setattr(alertes, 'lever', lambda *a: None)
    monkeypatch.setattr(storage, 'delais_ha', lambda: False)
    for mod, nom in ((socle_kstore, 'minuteries_demarrage'), (storage, 'snapshots_remount'), (network, 'resume'), (agregat, 'startup'),
                     (agregat, 'surveiller'), (ha, 'startup'), (maintenance, 'startup'), (alertes, 'demarrer')):
        monkeypatch.setattr(mod, nom, lambda *a, **k: None)
    return n


def gestes(n):
    return [c for c in n.cmds if c[0] in ('zpool', 'zfs', 'drbdadm', 'vgchange') and c[1] != 'list']


@pytest.mark.parametrize('role,boot', [('active', 'avant'), ('passive', 'avant'), ('passive', 'maintenant')])
@pytest.mark.parametrize('drbd', [ABSENT, SECOND, SEUL], ids=['drbd-pas-releve', 'passif', 'pair-absent'])
def test_demarrage_ne_touche_pas_au_pool_replique(noeud, role, boot, drbd):
    noeud.etat.update(role=role, boot=boot)
    noeud.drbd = dict(drbd)
    engine.startup()
    assert gestes(noeud) == [] and noeud.joues == []            # ni commande, ni plan de rétablissement, ni fausse alerte


def test_moteur_relance_sur_le_noeud_actif(noeud):
    """Mise à jour du moteur sans redémarrage : le pool est déjà importé, l'état entier est rétabli."""
    noeud.etat['boot'] = 'maintenant'
    noeud.drbd, noeud.pools = dict(PRIMAIRE), 'tank\n'
    noeud.obs = {**VIDE, 'zpools': {'tank': {}}, 'volumes': {'zv': {}}}
    engine.startup()
    assert gestes(noeud) == [] and [z.name for z in noeud.joues[0].zpools] == ['tank']


def test_actif_dont_le_pool_a_disparu_signale_sans_creer(noeud):
    noeud.etat['boot'] = 'maintenant'
    noeud.drbd = dict(PRIMAIRE)
    engine.startup()
    assert gestes(noeud) == [] and noeud.joues[0] == 'stockage-absent' and noeud.joues[1].zpools == []


def test_reprise_locale_ignore_le_pool_replique(noeud):
    assert storage.reprendre(DesiredState.model_validate(TANK)) == [] and gestes(noeud) == []


@pytest.mark.parametrize('drbd', [ABSENT, SECOND, SEUL])
def test_import_refuse_si_drbd_n_est_pas_primary(noeud, drbd):
    noeud.drbd = dict(drbd)
    with pytest.raises(PlanError, match='pas Primary'):
        ha.importer_pools('kha')
    assert gestes(noeud) == []


def test_import_par_le_seul_disque_drbd(noeud):
    noeud.drbd = dict(PRIMAIRE)
    ha.importer_pools('kha')
    assert gestes(noeud) == [['zpool', 'import', '-f', '-o', 'cachefile=none', '-d', DRBD, 'tank']]
    noeud.cmds.clear()
    noeud.pools = 'tank\n'
    ha.importer_pools('kha')
    assert gestes(noeud) == []


@pytest.fixture
def promotion(noeud, monkeypatch):
    noeud.etat.update(role='passive')
    monkeypatch.setattr(ha, '_save_state', lambda **k: noeud.etat.update(k))
    for nom, v in (('lien_drbd', True), ('ha_vgs', set()), ('_liaison_ip_absente', None), ('_vip', None), ('_chatouiller', None),
                   ('_a_vip', False), ('status', {}), ('reprise', None)):
        monkeypatch.setattr(ha, nom, lambda *a, v=v, **k: v)
    monkeypatch.setattr(engine, 'apply', lambda *a, **k: noeud.cmds.append(['apply']) or {'result': 'applied'})
    return noeud


def test_promotion_pair_absent_primary_puis_import(promotion):
    ha.promote(actor='essai')
    g = [c for c in promotion.cmds if c[0] in ('zpool', 'drbdadm', 'apply') and c[1:2] != ['list']]
    assert [c[:2] for c in g] == [['drbdadm', 'primary'], ['zpool', 'import'], ['apply']]


def test_promotion_refusee_si_le_pair_sert(promotion):
    promotion.drbd = dict(SECOND)
    with pytest.raises(PlanError, match='pair est actif'):
        ha.promote(actor='essai')
    assert gestes(promotion) == []


@pytest.mark.parametrize('action', ['zpool.create', 'vg.create', 'md.create'])
def test_promotion_ne_recree_jamais_le_stockage(promotion, monkeypatch, action):
    monkeypatch.setattr(engine, 'build_plan', lambda d, o, **k: [Unit('zpool', 'Pool ZFS tank', [Step(action, 'tank')], lambda: None, None)])
    with pytest.raises(PlanError, match='rien n\'est recréé'):
        ha.promote(actor='essai')
    assert ['apply'] not in promotion.cmds


def test_groupe_lvm_replique_jamais_active_au_demarrage(noeud, monkeypatch):
    """RAID local assemblé au démarrage : « vgchange -aay » activait aussi un groupe répliqué vu sur le disque placé sous DRBD."""
    D = [f'/dev/disk/by-id/wwn-0x6000c2900000000000000000000000a{i}' for i in range(2)]
    monkeypatch.setattr(storage, '_reprendre_raid', lambda r: True)
    storage.reprendre(DesiredState.model_validate({
        'raids': [{'name': 'r1', 'level': '1', 'disks': D}],
        'volume_groups': [{'name': 'vg-local', 'pvs': ['/dev/md/r1']}, {'name': 'vg-cluster', 'pvs': [DRBD]}]}))
    assert gestes(noeud) == [['vgchange', '-ay', 'vg-local']]


def test_image_sans_import_automatique():
    import pathlib
    t = (pathlib.Path(__file__).parents[2] / 'packaging/configurer-systeme.sh').read_text()
    assert 'systemctl mask zfs-import-cache.service zfs-import-scan.service' in t
