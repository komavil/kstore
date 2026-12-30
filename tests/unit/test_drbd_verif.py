# SPDX-License-Identifier: AGPL-3.0-or-later
"""Vérification en ligne DRBD (verify-alg), revue de sécurité 1.9.1 X3-A2 : réglage commun au cluster, posé de façon
coordonnée. DRBD 8.4 coupe la connexion à la poignée de main si un seul nœud a l'option : le réglage est refusé tant
que chaque autre nœud n'annonce pas savoir l'appliquer (capacité « verif » des battements), puis écrit sur le nœud qui
porte la configuration, recopié avec l'état et écrit par le pair dans ses propres fichiers de ressource."""
import json
import time

import pytest

from kstore import had
from kstore.agent import ha
from kstore.agent.plan import PlanError

CONF = {'cluster': 'cl-test', 'node': 'kstore-01a', 'peer': 'kstore-01b', 'local_ip': '10.0.0.1', 'peer_ip': '10.0.0.2',
        'mgmt_ip': '192.0.2.1', 'peer_mgmt': '192.0.2.2', 'peer_host': 'kstore-01b', 'vip': '192.0.2.10', 'prefix': 24,
        'port_drbd': 7789, 'port_ha': 7790, 'vg': 'vg-ha', 'disk': '/dev/disk/by-id/x'}
A_JOUR = {'up': True, 'cs': 'Connected', 'role': 'Primary', 'peer_role': 'Secondary', 'disk': 'UpToDate',
          'peer_disk': 'UpToDate'}


@pytest.fixture
def banc(tmp_path, monkeypatch):
    b = {'conf': dict(CONF), 'porteur': True, 'drbd': {ha.RES: dict(A_JOUR)}, 'ecrits': [], 'cmd': [], 'journal': []}
    monkeypatch.setattr(ha, 'DRBD_VERIF', str(tmp_path / 'drbd-verif.json'))
    monkeypatch.setattr(ha, 'DRBD_REGLAGES', str(tmp_path / 'drbd-reglages.json'))
    monkeypatch.setattr(ha, 'PAIR_VU', str(tmp_path / 'pair.json'))
    monkeypatch.setattr(ha, 'NOEUDS_VU', str(tmp_path / 'noeuds.json'))
    monkeypatch.setattr(ha, 'KEY', str(tmp_path / 'ha.key'))
    (tmp_path / 'ha.key').write_text('cle-du-cluster-exemple-0123456789abcdefghijkl\n')
    monkeypatch.setattr(ha, 'conf', lambda: b['conf'])
    monkeypatch.setattr(ha, 'porteur', lambda: b['porteur'])
    monkeypatch.setattr(ha, 'drbd', lambda r=ha.RES: b['drbd'].get(r, {'up': False}))
    monkeypatch.setattr(ha, 'res_file', lambda r: str(tmp_path / f'{r}.res'))
    monkeypatch.setattr(ha, '_backing', lambda c, r=ha.RES: '/dev/vg-ha/drbd')
    monkeypatch.setattr(ha, 'log', lambda m: b['journal'].append(m))

    class P:
        returncode, stdout, stderr = 0, '', ''
    monkeypatch.setattr(ha, 'run', lambda argv, **k: (b['cmd'].append(argv), P())[1])
    b['t'] = tmp_path

    def pair(caps, age=0):
        (tmp_path / 'pair.json').write_text(json.dumps({'t': time.time() - age, 'caps': caps}))
    b['pair'] = pair
    return b


def res(b):
    return (b['t'] / f'{ha.RES}.res').read_text()


# ------------------------------------------------------------------------------------------- démon
def test_le_demon_annonce_la_capacite():
    assert ha.VERIF_CAP in had.CAPACITES
    src = open(had.__file__, encoding='utf-8').read()
    assert src.count("'caps': CAPACITES") == 2                      # battements à 2 nœuds et à 3 nœuds
    assert src.count("'caps': [str(") == 2                          # gardées pour le moteur (pair.json, noeuds.json)


# ------------------------------------------------------------------------------------------- règle pure
def test_refus_noeud_muet_ou_ancien_ou_replication_pas_a_jour():
    ok = {ha.RES: dict(A_JOUR)}
    assert ha.verif_refus(CONF, ok, {'kstore-01b': ['verif']}) is None
    assert 'ne répond pas' in ha.verif_refus(CONF, ok, {'kstore-01b': None})
    assert 'version de kstore' in ha.verif_refus(CONF, ok, {'kstore-01b': []})
    assert 'version de kstore' in ha.verif_refus(CONF, ok, {'b': ['verif'], 'c': ['autre']})     # 3 nœuds : tous
    for etat, mot in (({'up': False}, 'non connectée'), (dict(A_JOUR, cs='WFConnection'), 'non connectée'),
                      (dict(A_JOUR, cs='SyncSource'), 'non connectée'), (dict(A_JOUR, cs='VerifyS'), 'non connectée'),
                      (dict(A_JOUR, peer_disk='Inconsistent'), 'pas à jour')):
        assert mot in ha.verif_refus(CONF, {ha.RES: etat}, {'kstore-01b': ['verif']})


def test_capacites_lues_dans_le_battement(banc):
    assert ha.capacites_des_autres(CONF) == {'kstore-01b': None}                 # aucun battement
    banc['pair'](['verif'])
    assert ha.capacites_des_autres(CONF) == {'kstore-01b': ['verif']}
    banc['pair'](['verif'], age=60)
    assert ha.capacites_des_autres(CONF) == {'kstore-01b': None}                 # battement ancien : nœud muet
    (banc['t'] / 'pair.json').write_text(json.dumps({'t': time.time()}))        # version précédente : pas de « caps »
    assert ha.capacites_des_autres(CONF) == {'kstore-01b': []}
    (banc['t'] / 'pair.json').write_text('illisible')
    assert ha.capacites_des_autres(CONF) == {'kstore-01b': None}


def test_capacites_a_trois_noeuds(banc):
    c = {'mode': 'n3', 'node': 'a', 'nodes': [{'name': 'a'}, {'name': 'b'}, {'name': 'c'}]}
    (banc['t'] / 'noeuds.json').write_text(json.dumps({'b': {'t': time.time(), 'caps': ['verif']},
                                                       'c': {'t': time.time() - 99, 'caps': ['verif']}}))
    assert ha.capacites_des_autres(c) == {'b': ['verif'], 'c': None}


# ------------------------------------------------------------------------------------------- réglage
def test_refuse_si_le_pair_ne_l_annonce_pas(banc):
    banc['pair']([])                                                             # pair d'une version précédente
    with pytest.raises(PlanError, match='version de kstore'):
        ha.drbd_verif_set('sha256', 'admin1')
    assert ha.drbd_verif() is None and not (banc['t'] / 'drbd-verif.json').exists()
    assert not (banc['t'] / f'{ha.RES}.res').exists() and banc['cmd'] == []       # rien d'écrit, rien de lancé


def test_refuse_hors_du_noeud_porteur_et_algorithme_inconnu(banc):
    banc['pair'](['verif'])
    banc['porteur'] = False
    with pytest.raises(PlanError, match='nœud qui porte la configuration'):
        ha.drbd_verif_set('sha256', 'admin1')
    banc['porteur'] = True
    for alg in ('crc32c', 'md5', 'sha256; shared-secret "x"'):
        with pytest.raises(PlanError, match='algorithme'):
            ha.drbd_verif_set(alg, 'admin1')
    assert not (banc['t'] / 'drbd-verif.json').exists()


def test_refuse_pendant_une_resynchronisation(banc):
    banc['pair'](['verif'])
    banc['drbd'][ha.RES] = dict(A_JOUR, cs='SyncSource', peer_disk='Inconsistent')
    with pytest.raises(PlanError, match='non connectée'):
        ha.drbd_verif_set('sha256', 'admin1')
    assert ha.drbd_verif() is None


def test_pose_ecrit_la_ressource_et_l_applique_a_chaud(banc):
    banc['pair'](['verif'])
    assert 'verify-alg' not in ha._res_text(CONF, 'k')                           # sans réglage : fichier d'avant
    r = ha.drbd_verif_set('sha256', 'admin1')
    assert r['alg'] == 'sha256' and ha.drbd_verif() == 'sha256'
    assert ' verify-alg sha256;' in res(banc) and 'cram-hmac-alg sha256' in res(banc)
    assert res(banc).count('verify-alg') == 1
    assert ['drbdadm', 'adjust', ha.RES] in banc['cmd']
    assert any('verify-alg' in j and 'admin1' in j for j in banc['journal'])
    # déjà réglé : rien de relancé
    banc['cmd'].clear()
    ha.drbd_verif_set('sha256', 'admin1')
    assert ['drbdadm', 'adjust', ha.RES] not in banc['cmd']


def test_retrait_recopie_aussi(banc):
    banc['pair'](['verif'])
    ha.drbd_verif_set('sha256', 'admin1')
    ha.drbd_verif_set('', 'admin1')
    assert ha.drbd_verif() is None and 'verify-alg' not in res(banc)
    assert json.loads((banc['t'] / 'drbd-verif.json').read_text()) == {'alg': None}     # fichier gardé : le retrait part au pair


def test_reglages_de_performance_gardent_verify_alg(banc):
    banc['pair'](['verif'])
    ha.drbd_verif_set('sha256', 'admin1')
    ha.drbd_set({'max_buffers': 4000}, 'admin1')
    assert ' verify-alg sha256;' in res(banc) and 'max-buffers 4000;' in res(banc)


# ------------------------------------------------------------------------------------------- copie de l'état
def test_cle_absente_de_la_copie_tant_que_jamais_regle(banc, monkeypatch):
    import inspect
    src = inspect.getsource(ha._bundle)
    assert "if os.path.exists(DRBD_VERIF):" in src and "b['drbd_verif'] = {'alg': drbd_verif()}" in src


def test_le_pair_ecrit_ses_fichiers_a_la_reception(banc):
    assert ha._recevoir_verif({}) is False                                       # pair d'une version précédente : rien
    assert ha._recevoir_verif({'drbd_verif': {'alg': 'sha256'}}) is True
    assert ha.drbd_verif() == 'sha256' and ' verify-alg sha256;' in res(banc)
    assert ['drbdadm', 'adjust', ha.RES] in banc['cmd']
    banc['cmd'].clear()
    assert ha._recevoir_verif({'drbd_verif': {'alg': 'sha256'}}) is False        # déjà là : pas de boucle
    assert banc['cmd'] == []
    assert ha._recevoir_verif({'drbd_verif': {'alg': None}}) is True             # retrait reçu
    assert 'verify-alg' not in res(banc)


def test_algorithme_recu_inconnu_refuse(banc, monkeypatch):
    from kstore import socle_kstore
    recu = []
    monkeypatch.setattr(socle_kstore, 'alerte', lambda *a: recu.append(a[0]))
    assert ha._recevoir_verif({'drbd_verif': {'alg': 'md5; disconnect'}}) is False and recu == ['ha-verif-refusee']
    assert ha.drbd_verif() is None and not (banc['t'] / f'{ha.RES}.res').exists()


def test_fichier_local_illisible_ou_forge_ignore(banc):
    (banc['t'] / 'drbd-verif.json').write_text('{"alg": "sha256; after-sb-0pri discard-older-primary"}')
    assert ha.drbd_verif() is None and 'verify-alg' not in ha._res_text(CONF, 'k')
    (banc['t'] / 'drbd-verif.json').write_text('pas du json')
    assert ha.drbd_verif() is None


# ------------------------------------------------------------------------------------------- nœud qui rejoint
def test_le_jeton_porte_le_reglage_et_le_noeud_qui_rejoint_l_adopte(banc, monkeypatch):
    import base64
    monkeypatch.setattr(ha, '_taille', lambda d: 0)
    lire = lambda: json.loads(base64.urlsafe_b64decode(ha.jeton(dict(CONF))))
    assert 'verif' not in lire()                                   # non réglé : jeton d'avant, octet pour octet
    banc['pair'](['verif'])
    ha.drbd_verif_set('sha256', 'admin1')
    j = lire()
    assert j['verif'] == 'sha256'
    # côté nœud qui rejoint : fichier posé avant l'écriture de ses ressources
    (banc['t'] / 'drbd-verif.json').unlink()
    ha._verif_adopter(j)
    assert ha.drbd_verif() == 'sha256' and ' verify-alg sha256;' in ha._res_text(CONF, 'k')


def test_rejoindre_un_cluster_sans_reglage_retire_un_reste(banc):
    (banc['t'] / 'drbd-verif.json').write_text('{"alg": "sha256"}')      # resté d'un ancien cluster
    ha._verif_adopter({'cluster': 'cl-test'})
    assert not (banc['t'] / 'drbd-verif.json').exists() and 'verify-alg' not in ha._res_text(CONF, 'k')
    with pytest.raises(PlanError, match='inconnu de cette version'):
        ha._verif_adopter({'verif': 'sha512'})


def test_les_deux_parcours_de_jonction_adoptent_le_reglage():
    import inspect
    assert '_verif_adopter(j)' in inspect.getsource(ha._preparer)         # 2 nœuds (effacer et garder le disque)
    assert '_verif_adopter(j)' in inspect.getsource(ha._setup_n3)         # 3 nœuds


# ------------------------------------------------------------------------------------------- vérification
def test_verifier_exige_le_reglage_et_des_copies_a_jour(banc):
    with pytest.raises(PlanError, match='non réglée'):
        ha.drbd_verifier('admin1')
    banc['pair'](['verif'])
    ha.drbd_verif_set('sha256', 'admin1')
    banc['drbd'][ha.RES] = dict(A_JOUR, cs='WFConnection')
    with pytest.raises(PlanError, match='connectées et à jour'):
        ha.drbd_verifier('admin1')
    banc['drbd'][ha.RES] = dict(A_JOUR)
    with pytest.raises(PlanError, match='ressource inconnue'):
        ha.drbd_verifier('admin1', 'zz')
    banc['cmd'].clear()
    ha.drbd_verifier('admin1')
    assert ['drbdadm', 'verify', ha.RES] in banc['cmd']


def test_info_rend_les_ecarts_et_la_raison_du_refus(banc):
    banc['pair']([])
    banc['drbd'][ha.RES] = dict(A_JOUR, oos_kib=128)
    i = ha.drbd_verif_info()
    assert i['alg'] is None and i['ecarts_kib'] == {ha.RES: 128} and i['autres'] == {'kstore-01b': False}
    assert 'version de kstore' in i['refus'] and i['algorithmes'] == ['sha256']


def test_operations_du_moteur_et_routes():
    from kstore.agent import server
    src = open(server.__file__, encoding='utf-8').read()
    for op in ("'ha.drbd_verif': (False", "'ha.drbd_verif_set': (True", "'ha.drbd_verifier': (True"):
        assert op in src
    from kstore.api import main, majcluster
    chemins = {r.path for m in (main, majcluster) for r in m.router.routes}
    assert {'/api/ha/drbd/verif', '/api/ha/drbd/verifier'} <= chemins
