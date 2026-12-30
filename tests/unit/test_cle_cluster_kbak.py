# SPDX-License-Identifier: AGPL-3.0-or-later
"""Clé du cluster HA hors de la sauvegarde .kbak (revue de sécurité 1.9.3, S1-5 / S2-7 / S3-2).

Avant : chaque .kbak d'un nœud portait /etc/kstore/ha.key et le « shared-secret » des ressources DRBD. Maintenant :
la clé n'est dans aucun membre de l'archive ; le manifeste porte une preuve qui reconnaît « même cluster » ; la
restauration garde la clé de la machine, ou ne reprend pas la configuration du cluster quand la machine ne l'a pas ;
une sauvegarde d'avant (clé dedans) se restaure et se contrôle comme avant."""
import io
import json
import os
import tarfile

import pytest

from kstore import __version__
from kstore import appbackup as kb

PHRASE = 'phrase-de-passe-exemple'
CLE = 'Q2x1c3Rlci1DbGUtRXhlbXBsZS0wMTIzNDU2Nzg5YWJjZGVm'
AUTRE = 'QXV0cmUtQ2xlLUV4ZW1wbGUtOTg3NjU0MzIxMGZlZGNiYWFh'
CLE_TEMOIN = 'VGVtb2luLUNsZS1FeGVtcGxlLTAxMjM0NTY3ODlhYmNkZWY'
HA = {'enabled': True, 'cluster': 'cl-test', 'node': 'kstore-01a', 'peer': 'kstore-01b', 'role': 'active', 'mode': 'ap'}
RES = ('resource kstore {{\n  net {{ protocol C; cram-hmac-alg sha256; shared-secret "{}"; ping-int 2; }}\n'
       '  on kstore-01a {{ device /dev/drbd0 minor 0; disk /dev/vg/drbd; address 10.0.0.1:7789; meta-disk internal; }}\n}}\n')


def ecrire(racine, rel, txt, mode=0o600):
    p = os.path.join(str(racine), rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w') as f:
        f.write(txt)
    os.chmod(p, mode)
    return p


def lire(racine, rel):
    with open(os.path.join(str(racine), rel)) as f:
        return f.read()


def noeud(racine, cle=CLE, temoin=None):
    """Arborescence d'un nœud de cluster (et, si demandé, témoin d'autres clusters)."""
    ecrire(racine, 'etc/kstore/ha.key', cle + '\n', 0o640)
    ecrire(racine, 'etc/kstore/ha.json', json.dumps({'cluster': 'cl-test', 'node': 'kstore-01a'}), 0o644)
    ecrire(racine, 'etc/kstore/drbd-reglages.json', '{"c-max-rate": 100}', 0o644)
    ecrire(racine, 'etc/drbd.d/kstore.res', RES.format(cle))
    ecrire(racine, 'var/lib/kstore-agent/ha-state.json', '{"etat": "actif"}')
    ecrire(racine, 'etc/kstore/autre.json', '{"reglage": 1}', 0o644)
    if temoin:
        ecrire(racine, 'etc/kstore/witness.json', json.dumps(
            {'port': 7790, 'clusters': {n: {'key': k, 'nodes': ['a', 'b']} for n, k in temoin.items()}}), 0o640)
    return str(racine)


def sauvegarde(racine, ha=HA):
    data, manifest = kb.creer(PHRASE, str(racine), {'version': __version__, 'host': 'kstore-01a'}, {'ha': ha})
    return data, manifest


def sauvegarde_ancienne(racine):
    """.kbak tel qu'une version d'avant le produisait : clé collectée, aucune marque, pas de preuve."""
    orig = kb.JAMAIS, kb.cles_machine, kb._sans_cles
    kb.JAMAIS, kb.cles_machine, kb._sans_cles = (), (lambda r: (None, {})), (lambda data, *a, **k: data)
    try:
        tar, manifest = kb.collecter(str(racine), {'version': __version__, 'host': 'kstore-01a'}, {'ha': HA})
    finally:
        kb.JAMAIS, kb.cles_machine, kb._sans_cles = orig
    # le manifeste d'avant n'avait pas le champ cluster_key : archive refaite sans lui
    m = json.loads(json.dumps(manifest))
    m['kstore'].pop('cluster_key')
    buf = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(tar)) as src, tarfile.open(fileobj=buf, mode='w', format=tarfile.PAX_FORMAT) as dst:
        for ti in src:
            d = src.extractfile(ti).read()
            if ti.name == 'manifest.json':
                d = json.dumps(m, ensure_ascii=False, indent=1, sort_keys=True).encode()
                ti.size = len(d)
            dst.addfile(ti, io.BytesIO(d))
    meta = {'app': kb.APP, 'version': __version__, 'created': manifest['created'], 'host': 'kstore-01a'}
    return kb.chiffrer(kb.zstd(buf.getvalue()), PHRASE, meta)


# ------------------------------------------------------------------------------------------- sauvegarde
def test_la_cle_n_est_dans_aucun_membre(tmp_path):
    src = noeud(tmp_path / 'src', temoin={'cl-autre': CLE_TEMOIN})
    data, manifest = sauvegarde(src)
    o = kb.ouvrir(data, PHRASE, __version__)
    assert 'data/etc/kstore/ha.key' not in o['membres']
    for nom, octets in o['membres'].items():
        assert CLE.encode() not in octets and CLE_TEMOIN.encode() not in octets, nom
    assert CLE not in json.dumps(o['manifest']) and CLE_TEMOIN not in json.dumps(o['manifest'])
    assert kb.CLE_MARQUE.encode() in o['membres']['data/etc/drbd.d/kstore.res']
    assert kb.CLE_MARQUE_TEMOIN.format('cl-autre').encode() in o['membres']['data/etc/kstore/witness.json']
    ck = o['manifest']['kstore']['cluster_key']
    assert ck['included'] is False and ck['witness'] == ['cl-autre']
    m = o['manifest']
    assert kb.cle_preuve_ok(ck['proof'], CLE.encode(), m) and kb.cle_preuve_ok(ck['proof'], (CLE + '\n').encode(), m)
    assert not kb.cle_preuve_ok(ck['proof'], AUTRE.encode(), m) and not kb.cle_preuve_ok(ck['proof'], None, m)
    assert not kb.cle_preuve_ok(ck['proof'], CLE.encode())            # sans le manifeste : jamais reconnue
    assert 'clé du cluster' in kb.apercu(o)['not_included']
    # le reste est intact
    assert o['membres']['data/etc/kstore/ha.json'] == lire(src, 'etc/kstore/ha.json').encode()


def test_preuve_differente_a_chaque_sauvegarde(tmp_path):
    src = noeud(tmp_path / 'src')
    a = sauvegarde(src)[1]['kstore']['cluster_key']['proof']
    b = sauvegarde(src)[1]['kstore']['cluster_key']['proof']
    assert a != b and len(bytes.fromhex(a['sel'])) == 16


def test_machine_hors_cluster_rien_ne_change(tmp_path):
    src = tmp_path / 'src'
    ecrire(src, 'etc/kstore/autre.json', '{"reglage": 1}', 0o644)
    data, manifest = sauvegarde(src, {'enabled': False})
    assert manifest['kstore']['cluster_key'] == {'included': False, 'proof': None, 'witness': []}
    o = kb.ouvrir(data, PHRASE, __version__)
    plan = kb.plan_cluster(o, None, {})
    assert plan['noeud'] is None and kb.plan_note(plan) is None
    dst = tmp_path / 'dst'
    kb.restaurer_fichiers(o, str(dst), chown=False, cluster=plan)
    assert lire(dst, 'etc/kstore/autre.json') == '{"reglage": 1}'


# ------------------------------------------------------------------------------------------- restauration
def test_restauration_en_place_garde_la_cle_de_la_machine(tmp_path):
    src = noeud(tmp_path / 'src', temoin={'cl-autre': CLE_TEMOIN})
    data, _ = sauvegarde(src)
    # la machine a changé depuis (réglage, ressource) mais a toujours la clé du cluster
    ecrire(src, 'etc/kstore/autre.json', '{"reglage": 2}', 0o644)
    ecrire(src, 'etc/drbd.d/kstore.res', 'abîmé\n')
    ecrire(src, 'etc/kstore/en-trop.json', '{}')
    o = kb.ouvrir(data, PHRASE, __version__)
    plan = kb.plan_cluster(o, *kb.cles_machine(src))
    assert plan['format'] == 'sans_cle' and plan['noeud'] == 'cle_locale' and kb.plan_note(plan) is None
    r = kb.restaurer_fichiers(o, src, chown=False, cluster=plan)
    assert lire(src, 'etc/kstore/ha.key') == CLE + '\n'                   # ni retirée (absente de la sauvegarde), ni changée
    assert lire(src, 'etc/drbd.d/kstore.res') == RES.format(CLE)          # marque remplacée par la clé de la machine
    assert json.loads(lire(src, 'etc/kstore/witness.json'))['clusters']['cl-autre']['key'] == CLE_TEMOIN
    assert lire(src, 'etc/kstore/autre.json') == '{"reglage": 1}'
    assert not os.path.exists(os.path.join(src, 'etc/kstore/en-trop.json'))
    assert r['cluster']['noeud'] == 'cle_locale' and r['cluster']['non_repris'] == []
    assert 'cle' not in r['cluster'] and CLE not in json.dumps(r)
    for d, _dirs, fichiers in os.walk(src):                               # aucune marque ne reste sur la machine
        for f in fichiers:
            with open(os.path.join(d, f), 'rb') as fh:
                assert b'hors-sauvegarde' not in fh.read(), f


def test_machine_neuve_configuration_du_cluster_non_reprise(tmp_path):
    data, _ = sauvegarde(noeud(tmp_path / 'src'))
    dst = tmp_path / 'dst'
    ecrire(dst, 'etc/kstore/local.json', '{}')
    o = kb.ouvrir(data, PHRASE, __version__)
    plan = kb.plan_cluster(o, *kb.cles_machine(str(dst)))
    assert plan['noeud'] == 'non_repris' and plan['raison'] == 'cle_absente'
    note = kb.plan_note(plan)
    assert 'Rejoindre un cluster' in note and 'cl-test' in note
    r = kb.restaurer_fichiers(o, str(dst), chown=False, cluster=plan)
    for rel in ('etc/kstore/ha.key', 'etc/kstore/ha.json', 'etc/kstore/drbd-reglages.json', 'etc/drbd.d/kstore.res',
                'var/lib/kstore-agent/ha-state.json'):
        assert not os.path.exists(os.path.join(str(dst), rel)), rel
    assert lire(dst, 'etc/kstore/autre.json') == '{"reglage": 1}'         # tout le reste est repris
    assert not os.path.exists(os.path.join(str(dst), 'etc/kstore/local.json'))
    assert '/etc/drbd.d/kstore.res' in r['cluster']['non_repris'] and '/etc/kstore/ha.json' in r['cluster']['non_repris']


def test_machine_d_un_autre_cluster_garde_le_sien(tmp_path):
    data, _ = sauvegarde(noeud(tmp_path / 'src'))
    dst = noeud(tmp_path / 'dst', cle=AUTRE)                              # autre cluster, ou clé changée depuis
    ecrire(dst, 'etc/kstore/ha.json', '{"cluster": "cl-test", "node": "kstore-01b"}', 0o644)
    ecrire(dst, 'etc/drbd.d/b.res', RES.format(AUTRE))
    o = kb.ouvrir(data, PHRASE, __version__)
    plan = kb.plan_cluster(o, *kb.cles_machine(dst))
    assert plan['noeud'] == 'non_repris' and plan['raison'] == 'autre_cle' and 'autre cluster' in kb.plan_note(plan)
    kb.restaurer_fichiers(o, dst, chown=False, cluster=plan)
    assert lire(dst, 'etc/kstore/ha.key') == AUTRE + '\n'
    assert lire(dst, 'etc/kstore/ha.json') == '{"cluster": "cl-test", "node": "kstore-01b"}'
    assert lire(dst, 'etc/drbd.d/kstore.res') == RES.format(AUTRE) and lire(dst, 'etc/drbd.d/b.res') == RES.format(AUTRE)
    assert lire(dst, 'var/lib/kstore-agent/ha-state.json') == '{"etat": "actif"}'


def test_sans_plan_aucune_cle_n_est_supposee(tmp_path):
    """Appel sans plan (outil, test) : jamais de marque écrite à la place d'une clé."""
    data, _ = sauvegarde(noeud(tmp_path / 'src'))
    dst = tmp_path / 'dst'
    r = kb.restaurer_fichiers(kb.ouvrir(data, PHRASE, __version__), str(dst), chown=False)
    assert r['cluster']['noeud'] == 'non_repris' and not os.path.exists(os.path.join(str(dst), 'etc/drbd.d/kstore.res'))


def test_temoin_cles_connues_reprises_les_autres_a_redeclarer(tmp_path):
    src = tmp_path / 'src'
    ecrire(src, 'etc/kstore/witness.json', json.dumps({'port': 7790, 'clusters': {
        'cl-a': {'key': CLE_TEMOIN, 'nodes': ['a', 'b']}, 'cl-b': {'key': AUTRE, 'nodes': ['c', 'd']}}}), 0o640)
    data, manifest = sauvegarde(src, {'enabled': False, 'witness': True})
    assert manifest['kstore']['cluster_key']['witness'] == ['cl-a', 'cl-b']
    o = kb.ouvrir(data, PHRASE, __version__)
    dst = tmp_path / 'dst'
    ecrire(dst, 'etc/kstore/witness.json', json.dumps({'port': 7790, 'clusters': {'cl-a': {'key': CLE_TEMOIN, 'nodes': ['a', 'neuf']}}}))
    plan = kb.plan_cluster(o, *kb.cles_machine(str(dst)))
    assert plan['temoin_a_refaire'] == ['cl-b'] and 'cl-b' in kb.plan_note(plan)
    kb.restaurer_fichiers(o, str(dst), chown=False, cluster=plan)
    w = json.loads(lire(dst, 'etc/kstore/witness.json'))
    assert list(w['clusters']) == ['cl-a'] and w['clusters']['cl-a'] == {'key': CLE_TEMOIN, 'nodes': ['a', 'neuf']}
    # aucune clé connue ici : le fichier du témoin n'est pas écrit (et celui de la machine disparaît avec l'état)
    vide = tmp_path / 'vide'
    plan = kb.plan_cluster(o, *kb.cles_machine(str(vide)))
    r = kb.restaurer_fichiers(o, str(vide), chown=False, cluster=plan)
    assert not os.path.exists(os.path.join(str(vide), 'etc/kstore/witness.json'))
    assert r['cluster']['non_repris'] == ['/etc/kstore/witness.json']


# ------------------------------------------------------------------------------------------- compatibilité
def test_ancienne_sauvegarde_avec_la_cle_restauree_comme_avant(tmp_path):
    data = sauvegarde_ancienne(noeud(tmp_path / 'src'))
    o = kb.ouvrir(data, PHRASE, __version__)
    assert o['membres']['data/etc/kstore/ha.key'] == (CLE + '\n').encode()
    plan = kb.plan_cluster(o, None, {})
    assert plan['format'] == 'ancien' and plan['noeud'] == 'tel_quel' and kb.plan_note(plan) is None
    dst = tmp_path / 'dst'
    r = kb.restaurer_fichiers(o, str(dst), chown=False, cluster=plan)
    assert lire(dst, 'etc/kstore/ha.key') == CLE + '\n' and lire(dst, 'etc/drbd.d/kstore.res') == RES.format(CLE)
    assert r['cluster']['format'] == 'ancien' and r['cluster']['non_repris'] == []
    # et sans plan (appel d'avant) : identique
    dst2 = tmp_path / 'dst2'
    kb.restaurer_fichiers(o, str(dst2), chown=False)
    assert lire(dst2, 'etc/kstore/ha.key') == CLE + '\n'


def test_ancienne_sauvegarde_hors_cluster_retire_la_cle_comme_avant(tmp_path):
    src = tmp_path / 'src'
    ecrire(src, 'etc/kstore/autre.json', '{}')
    data, _ = sauvegarde(src, {'enabled': False})
    dst = noeud(tmp_path / 'dst')
    kb.restaurer_fichiers(kb.ouvrir(data, PHRASE, __version__), dst, chown=False,
                          cluster=kb.plan_cluster(kb.ouvrir(data, PHRASE, __version__), *kb.cles_machine(dst)))
    assert not os.path.exists(os.path.join(dst, 'etc/kstore/ha.key'))     # l'état restauré est « hors cluster »
    assert not os.path.exists(os.path.join(dst, 'etc/kstore/ha.json'))


# ------------------------------------------------------------------------------------------- garde-fou de la reprise des accès
def test_garde_fou_meme_cluster_sans_la_cle_dans_le_fichier(tmp_path):
    o = kb.ouvrir(sauvegarde(noeud(tmp_path / 'src'))[0], PHRASE, __version__)
    ici = {'enabled': True, 'cluster': 'cl-test', 'node': 'kstore-01b'}
    assert kb.acces_garde_cluster(o, ici, (CLE + '\n').encode())['cluster'] == 'cl-test'
    for cle in (AUTRE.encode(), None, b''):
        with pytest.raises(kb.Erreur, match='clé du cluster différente'):
            kb.acces_garde_cluster(o, ici, cle)
    with pytest.raises(kb.Erreur, match='même cluster'):
        kb.acces_garde_cluster(o, dict(ici, cluster='cl-autre'), CLE.encode())


def test_garde_fou_preuve_forgee_refusee(tmp_path):
    o = kb.ouvrir(sauvegarde(noeud(tmp_path / 'src'))[0], PHRASE, __version__)
    ici = {'enabled': True, 'cluster': 'cl-test', 'node': 'kstore-01b'}
    for forge in (None, {}, {'sel': 'zz', 'hmac': 'x'}, {'sel': '00' * 16, 'hmac': '0' * 64},
                  kb.cle_preuve(AUTRE.encode(), o['manifest'])):
        o['manifest']['kstore']['cluster_key']['proof'] = forge
        with pytest.raises(kb.Erreur, match='clé du cluster différente'):
            kb.acces_garde_cluster(o, ici, CLE.encode())


def test_garde_fou_ancienne_sauvegarde(tmp_path):
    o = kb.ouvrir(sauvegarde_ancienne(noeud(tmp_path / 'src')), PHRASE, __version__)
    ici = {'enabled': True, 'cluster': 'cl-test', 'node': 'kstore-01b'}
    assert kb.acces_garde_cluster(o, ici, CLE.encode())['node'] == 'kstore-01a'
    with pytest.raises(kb.Erreur, match='clé du cluster différente'):
        kb.acces_garde_cluster(o, ici, AUTRE.encode())


def test_temoin_garde_ses_noeuds_et_son_port(tmp_path):
    """Un nœud remplacé depuis la sauvegarde restait inconnu du témoin restauré."""
    dst = noeud(tmp_path / 'dst', temoin={'w1': AUTRE})
    w = json.loads(lire(dst, 'etc/kstore/witness.json'))
    w['port'] = 7800
    w['clusters']['w1'].update(nodes=['a', 'neuf'], revoquees=['r'])
    ecrire(dst, 'etc/kstore/witness.json', json.dumps(w))
    o = kb.ouvrir(sauvegarde_ancienne(noeud(tmp_path / 'src', temoin={'w1': CLE_TEMOIN})), PHRASE, __version__)
    kb.restaurer_fichiers(o, dst, chown=False, cluster=kb.plan_cluster(o, *kb.cles_machine(dst)))
    x = json.loads(lire(dst, 'etc/kstore/witness.json'))
    assert x['port'] == 7800 and x['clusters']['w1'] == w['clusters']['w1']


def test_temoin_cle_retiree_pas_remise(tmp_path):
    from kstore import clecluster
    dst = noeud(tmp_path / 'dst')
    o = kb.ouvrir(sauvegarde_ancienne(noeud(tmp_path / 'src', temoin={'w1': CLE_TEMOIN})), PHRASE, __version__)
    plan = kb.plan_cluster(o, *kb.cles_machine(dst), revoquees=[clecluster.revoquee(CLE_TEMOIN)])
    kb.restaurer_fichiers(o, dst, chown=False, cluster=plan)
    assert CLE_TEMOIN not in str(lire(dst, 'etc/kstore/witness.json'))


# ------------------------------------------------------------------------------------------- moteur
def test_apercu_du_moteur_annonce_ce_qui_ne_sera_pas_repris(tmp_path, monkeypatch):
    from kstore.agent import appbackup as agent_ab
    data, _ = sauvegarde(noeud(tmp_path / 'src'))
    monkeypatch.setattr(agent_ab, '_chemin_recu', lambda nom: 'x')
    monkeypatch.setattr(agent_ab, '_lire_recu', lambda p: data)
    monkeypatch.setattr(agent_ab, '_cles_locales', lambda: (None, {}))
    ap = agent_ab.inspecter({'file': 'incoming/x.kbak', 'passphrase': PHRASE})
    assert ap['cluster_key']['noeud'] == 'non_repris' and 'Rejoindre un cluster' in ap['cluster_key']['note']
    assert ap['cluster_key']['raison'] == 'cle_absente' and 'clé du cluster' in ap['not_included']
    assert CLE not in json.dumps(ap)
    monkeypatch.setattr(agent_ab, '_cles_locales', lambda: (CLE.encode(), {}))
    ap = agent_ab.inspecter({'file': 'incoming/x.kbak', 'passphrase': PHRASE})
    assert ap['cluster_key']['noeud'] == 'cle_locale' and ap['cluster_key']['note'] is None
    assert CLE not in json.dumps(ap)
