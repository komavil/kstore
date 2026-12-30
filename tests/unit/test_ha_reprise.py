# SPDX-License-Identifier: AGPL-3.0-or-later
"""1.9.1 : « Rejoindre un cluster › Garder le disque » — reprise d'un disque de réplication DRBD 8.4 (générations,
connexion d'essai --dry-run, refus sans rien écrire, nœud qui rejoint toujours cible)."""
import os
import types

import pytest

from kstore.agent import ha
from kstore.agent.plan import PlanError

U = {'c': '6A1B2C3D4E5F6071', 'b': '0000000000000000', 'h1': '1122334455667788', 'h2': '99AABBCCDDEEFF00'}
C = {'cluster': 'cl-test', 'node': 'n-b', 'peer': 'n-a', 'local_ip': '10.0.20.32', 'peer_ip': '10.0.20.31',
     'mgmt_ip': '10.0.0.32', 'peer_mgmt': '10.0.0.31', 'vip': '10.0.30.30', 'prefix': 24, 'port_drbd': 7789,
     'port_ha': 7795, 'peer_host': 'n-a', 'iface': 'ens35', 'mgmt_iface': 'ens33', 'disk': '/dev/disk/by-id/wwn-0x2',
     'mode': 'ap'}


def gi(c=U['c'], b=U['b'], flags='1:1:0:0:0:0:0'):
    return f'{c}:{b}:{U["h1"]}:{U["h2"]}:{flags}\n'


def test_lire_gi():
    g = ha.lire_gi(gi())
    assert g['uuids'] == [U['c'], U['b'], U['h1'], U['h2']]
    assert (g['consistent'], g['was_up_to_date'], g['primary'], g['crashed_primary']) == (1, 1, 0, 0)
    assert ha.lire_gi('') == {} and ha.lire_gi('No valid meta data found') == {}


@pytest.mark.parametrize('texte,attendu', [
    (gi(), None),
    (gi(c='6A1B2C3D4E5F6071'.replace('1', '0', 1)[:-1] + '1'), None),     # bit « primaire » ignoré dans l'identité
    ('', 'pas de métadonnées'),
    (gi(c='0000000000000004'), 'jamais synchronisées'),
    (gi(flags='0:0:0:0:0:0:0'), 'copie incomplète'),
    (gi(flags='1:1:0:0:1:0:0'), 'copie incomplète'),
    (gi(flags='1:1:1:0:0:0:0'), 'primaire'),
    (gi(flags='1:1:0:0:0:0:1'), 'primaire'),
    (gi(b='5555666677778888'), 'split-brain'),
])
def test_verdict_gi(texte, attendu):
    v = ha.verdict_gi(ha.lire_gi(texte))
    assert (v is None) if attendu is None else (attendu in v)


K_BITMAP = """[  812.1] block drbd10: self 6A1B2C3D4E5F6070:0000000000000000:1122334455667788:99AABBCCDDEEFF00 bits:0 flags:0
[  812.1] block drbd10: peer 77AA77AA77AA77AB:6A1B2C3D4E5F6070:1122334455667788:99AABBCCDDEEFF00 bits:26214 flags:0
[  812.1] block drbd10: uuid_compare()=-1 by rule 50
[  812.1] block drbd10: dry-run connect: Would become SyncTarget, doing a bit-map based resync"""


def test_lire_essai_bitmap():
    e = ha.lire_essai(K_BITMAP)
    assert e['verdict'] == 'bitmap' and e['hg'] == -1 and e['regle'] == 50
    assert e['peer']['bits'] == 26214 and e['self']['bits'] == 0


@pytest.mark.parametrize('ligne,verdict', [
    ('block drbd10: dry-run connect: No resync, would become Connected immediately.', 'aucune'),
    ('block drbd10: dry-run connect: Would become SyncTarget, doing a full resync', 'complete'),
    ('block drbd10: dry-run connect: Would become SyncSource, doing a bit-map based resync', 'source'),
    ('block drbd10: Split-Brain detected but unresolved, dropping connection!', 'split-brain'),
    ('block drbd10: Unrelated data, aborting!', 'sans-rapport'),
    ("block drbd10: The peer's disk size is too small!", 'trop-petit'),
])
def test_lire_essai_verdicts(ligne, verdict):
    assert ha.lire_essai(ligne)['verdict'] == verdict


class Banc:
    """Machine simulée : un disque portant le groupe kha-<cluster>, DRBD piloté par les réponses données."""
    def __init__(self, monkeypatch, vg='kha-cl-test', tags='kstore-ha', gi_txt=None, essai=K_BITMAP, lv=20 * 2**30,
                 vrai=None, lvs=('drbd',)):
        self.cmds, self.ecrits, self.up, self.lvs = [], {}, False, list(lvs)
        self.essai, self.vrai = essai, vrai if vrai is not None else essai.replace('dry-run connect: Would become '
                                                                                   'SyncTarget, doing a bit-map based '
                                                                                   'resync', '')
        self.connecte = False
        mp = monkeypatch
        mp.setattr(ha.os.path, 'realpath', lambda p: '/dev/sdb' if 'wwn-0x2' in p else p)
        mp.setattr(ha, '_pvs', lambda: [{'pv_name': '/dev/sdb', 'vg_name': vg, 'vg_tags': tags, 'pv_size': '1'}])
        mp.setattr(ha, '_lv_drbd', lambda v: {'lv_name': 'drbd', 'vg_name': v, 'lv_size': str(lv)})
        mp.setattr(ha, 'module_drbd', lambda check=True: None)
        mp.setattr(ha, 'write_atomic', lambda p, t, m=0o644: self.ecrits.__setitem__(p, t))
        mp.setattr(ha, '_chgrp_kstore', lambda p: None)
        mp.setattr(ha.os, 'unlink', lambda p: self.ecrits.pop(p, None))
        mp.setattr(ha, '_attacher_sans_connecter', lambda r: setattr(self, 'up', True))
        mp.setattr(ha, 'drbd', lambda r=ha.RES: {'up': True, 'cs': 'StandAlone', 'disk': 'Consistent'} if self.up
                   else {'up': False})
        mp.setattr(ha, '_kmsg_ouvrir', lambda: os.open(os.devnull, os.O_RDONLY))
        mp.setattr(ha, '_kmsg_lire', lambda fd, lignes: self.vrai if self.connecte else self.essai)
        mp.setattr(ha, '_lv_noms', lambda v: self.lvs)
        mp.setattr(ha, 'lien_drbd', lambda exiger=False, r=ha.RES: True)
        mp.setattr(ha, '_save_state', lambda **kw: self.ecrits.__setitem__('etat', kw))
        mp.setattr(ha, 'state', lambda: {'role': 'passive'})
        mp.setattr(ha.time, 'sleep', lambda s: None)
        mp.setattr(ha, 'ATTENTE_ESSAI', 0.05)
        mp.setattr(ha.os, 'makedirs', lambda p, exist_ok=False: None)
        gi_txt = gi() if gi_txt is None else gi_txt

        def run(argv, check=True, quiet=False, input=None):
            self.cmds.append(argv)
            if argv[:2] == ['drbdadm', 'get-gi']:
                return types.SimpleNamespace(returncode=0, stdout=gi_txt)
            if argv[:2] == ['drbdadm', 'connect']:
                self.connecte = True
            if argv[:2] == ['drbdadm', 'down']:
                self.up = False
            if argv[0] == 'findmnt':
                return types.SimpleNamespace(returncode=1, stdout='')
            return types.SimpleNamespace(returncode=0, stdout='')
        mp.setattr(ha, 'run', run)
        import kstore.agent.network as net
        mp.setattr(net, 'fw_refresh', lambda: None)

    def a_efface(self):
        return any(c[0] in ('wipefs', 'pvcreate', 'vgcreate', 'lvcreate') or c[:2] == ['drbdadm', 'create-md']
                   for c in self.cmds)


def test_reprise_possible_estimation(monkeypatch):
    b = Banc(monkeypatch)
    r = ha._reprendre(dict(C), 'k' * 43, {'copie': 20 * 2**30}, garder_attache=False)
    assert r['possible'] and r['verdict'] == 'bitmap' and r['octets'] == 26214 * 4096
    assert ['drbdadm', '--', '--dry-run', 'connect', 'kha'] in b.cmds
    assert ['drbdadm', 'down', 'kha'] in b.cmds and ha.res_file('kha') not in b.ecrits   # contrôle : rien ne reste
    assert not b.a_efface()


@pytest.mark.parametrize('kw,msg', [
    ({'vg': 'kha-autre'}, 'autre cluster'),
    ({'tags': ''}, 'autre cluster'),
    ({'gi_txt': ''}, 'pas de métadonnées'),
    ({'gi_txt': gi(b='5555666677778888')}, 'split-brain'),
    ({'essai': 'block drbd10: Unrelated data, aborting!'}, 'autre cluster'),
    ({'essai': 'block drbd10: Split-Brain detected but unresolved, dropping connection!'}, 'split-brain'),
    ({'essai': 'block drbd10: dry-run connect: Would become SyncTarget, doing a full resync'}, 'historique'),
    ({'essai': 'block drbd10: dry-run connect: Would become SyncSource, doing a bit-map based resync'}, 'source'),
    ({'essai': ''}, 'pas de réponse'),
    ({'lv': 10 * 2**30}, 'trop petite'),
    ({'lvs': ('drbd', 'cache')}, 'seul attendu'),
])
def test_reprise_refusee_sans_rien_ecrire(monkeypatch, kw, msg):
    b = Banc(monkeypatch, **kw)
    with pytest.raises(PlanError, match=msg):
        ha._reprendre(dict(C), 'k' * 43, {'copie': 20 * 2**30}, garder_attache=True)
    assert not b.a_efface() and ha.res_file('kha') not in b.ecrits and not b.up
    assert ['drbdadm', 'connect', 'kha'] not in b.cmds
    if not ({'vg', 'tags', 'lvs'} & set(kw)):
        assert ['vgchange', '-an', 'kha-cl-test'] in b.cmds          # groupe relâché sur refus


def test_reprise_actif_actif_refusee(monkeypatch):
    Banc(monkeypatch)
    with pytest.raises(PlanError, match='actif / passif'):
        ha._reprendre(dict(C, mode='aa'), 'k' * 43, {}, garder_attache=False)


def test_rejoindre_en_gardant(monkeypatch):
    b = Banc(monkeypatch)
    r = ha._rejoindre_en_gardant(dict(C), 'k' * 43, {'copie': 20 * 2**30}, ['wwn-0x2'], 'admin')
    assert r['disque'] == 'garde' and r['octets'] == 26214 * 4096 and r['role'] == 'passive'
    assert ['drbdadm', 'connect', 'kha'] in b.cmds and b.ecrits['etat']['role'] == 'passive'
    assert ha.CONF in b.ecrits and ha.KEY in b.ecrits and not b.a_efface()


def test_rejoindre_en_gardant_exige_le_nom(monkeypatch):
    Banc(monkeypatch)
    with pytest.raises(PlanError, match='confirmation requise'):
        ha._rejoindre_en_gardant(dict(C), 'k' * 43, {}, ['autre'], 'admin')


def test_rejoindre_en_gardant_coupe_si_source(monkeypatch):
    # le pair a changé entre l'essai et la vraie connexion : DRBD choisit ce nœud comme source → coupé aussitôt
    b = Banc(monkeypatch, vrai='drbd kha/0 drbd10: uuid_compare()=1 by rule 70')
    with pytest.raises(PlanError, match='autre synchronisation'):
        ha._rejoindre_en_gardant(dict(C), 'k' * 43, {}, ['wwn-0x2'], 'admin')
    i = b.cmds.index(['drbdadm', 'connect', 'kha'])
    assert b.cmds.index(['drbdadm', 'pause-sync', 'kha']) < i     # synchro suspendue avant la connexion
    assert ['drbdadm', 'disconnect', 'kha'] in b.cmds[i:] and ['drbdadm', 'resume-sync', 'kha'] not in b.cmds
    assert ha.CONF not in b.ecrits and ha.KEY not in b.ecrits      # pas de demi-configuration laissée


@pytest.mark.parametrize('vrai', ['', 'drbd kha/0 drbd10: uuid_compare()=-2 by rule 60',
                                  'drbd kha/0 drbd10: uuid_compare()=-1 by rule 50\n'
                                  'drbd kha/0 drbd10: Split-Brain detected but unresolved, dropping connection!'])
def test_rejoindre_en_gardant_refuse_sans_poignee_favorable(monkeypatch, vrai):
    # poignée de main absente, synchronisation complète ou split-brain à la vraie connexion : tout est défait
    b = Banc(monkeypatch, vrai=vrai)
    with pytest.raises(PlanError, match='refaire le contrôle'):
        ha._rejoindre_en_gardant(dict(C), 'k' * 43, {}, ['wwn-0x2'], 'admin')
    assert ['drbdadm', 'resume-sync', 'kha'] not in b.cmds and ha.CONF not in b.ecrits
    assert ['vgchange', '-an', 'kha-cl-test'] in b.cmds


def test_rejoindre_en_gardant_reprend_la_synchro(monkeypatch):
    b = Banc(monkeypatch)
    ha._rejoindre_en_gardant(dict(C), 'k' * 43, {'copie': 20 * 2**30}, ['wwn-0x2'], 'admin')
    i = b.cmds.index(['drbdadm', 'connect', 'kha'])
    assert b.cmds.index(['drbdadm', 'pause-sync', 'kha']) < i < b.cmds.index(['drbdadm', 'resume-sync', 'kha'])


@pytest.mark.parametrize('rec,attendu', [
    ('6,812,1,-;drbd kha/0 drbd10: uuid_compare()=-1 by rule 50', 'drbd kha/0 drbd10: uuid_compare()=-1 by rule 50'),
    ('6,813,1,-;drbd kha: conn( Unconnected -> WFConnection )', 'drbd kha: conn( Unconnected -> WFConnection )'),
    # chaîne recopiée par le noyau (NQN nvmet, initiateur iSCSI) : pas un message de DRBD
    ('6,814,1,-;nvmet: creating controller for NQN dry-run connect: No resync', None),
    ('6,815,1,-;iSCSI Initiator Node: drbd kha: uuid_compare()=-1 by rule 50', None),
    # écriture dans /dev/kmsg depuis l'espace utilisateur : facility LOG_USER au moins
    ('14,816,1,-;drbd kha/0 drbd10: dry-run connect: No resync', None),
    ('6,817,1,-;drbd autre/0 drbd11: uuid_compare()=-1 by rule 50', None),
])
def test_kmsg_ligne_filtre(rec, attendu):
    assert ha.kmsg_ligne(rec) == attendu


def test_lire_essai_verdict_defavorable_garde():
    t = ('drbd kha/0 drbd10: Split-Brain detected, 1 primaries, automatically solved. Sync from peer node\n'
         'drbd kha/0 drbd10: dry-run connect: Would become SyncTarget, doing a bit-map based resync')
    assert ha.lire_essai(t)['verdict'] == 'split-brain'


def test_setup_garder_refuse_jeton_trois_noeuds(monkeypatch):
    monkeypatch.setattr(ha, 'enabled', lambda: False)
    monkeypatch.setattr(ha, 'lire_jeton', lambda t: {'mode': 'n3'})
    with pytest.raises(PlanError, match='actif / passif seulement'):
        ha.setup({'mode': 'rejoindre', 'jeton': 'x', 'disque': 'garder'}, ['/dev/sdb'], 'admin')
