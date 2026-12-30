# SPDX-License-Identifier: AGPL-3.0-or-later
"""Constats de la revue de sécurité des correctifs (2026-12-28, docs/securite/1.9.13-correctifs.md) :
- A1-1 : le jeton d'appairage (clé du cluster) rendu par ha.setup n'est plus écrit dans kstore.db, donc plus dans
  les .kbak ; lignes d'avant purgées ; copie de la base nettoyée avant l'archive ; rendu au seul rôle admin ;
- A1-2 : la preuve de la clé du cluster est liée au contenu de l'archive ; la clé de la machine n'est réinjectée
  que dans les ressources DRBD et le témoin ;
- A1-10 : le réglage commun verify-alg n'est ni sauvegardé ni restauré ;
- T3-2 : « shared-secret » masqué par son emplacement, témoin illisible = sauvegarde refusée."""
import base64
import json
import os
import sqlite3
import time

import pytest

from kstore import __version__
from kstore import appbackup as kb
from test_cle_cluster_kbak import AUTRE, CLE, HA, PHRASE, RES, ecrire, lire, noeud, sauvegarde

JETON = base64.b64encode(json.dumps({'cluster': 'cl-test', 'key': CLE, 'nodes': ['a', 'b']}).encode()).decode()


# ------------------------------------------------------------------------------------------- A1-1
def _base(racine, avec_jeton=True):
    p = os.path.join(str(racine), 'var/lib/kstore/kstore.db')
    os.makedirs(os.path.dirname(p), exist_ok=True)
    c = sqlite3.connect(p)
    c.execute('CREATE TABLE job (id TEXT PRIMARY KEY, kind TEXT, actor TEXT, state TEXT, started INTEGER, '
              'ended INTEGER, log TEXT, result TEXT)')
    res = {'cluster': 'cl-test', 'mode': 'creer'}
    if avec_jeton:
        res['jeton'] = JETON
    c.execute('INSERT INTO job VALUES(?,?,?,?,?,?,?,?)', ('a1', 'ha.setup', 'admin', 'done', 1, 2, '', json.dumps(res)))
    c.execute('INSERT INTO job VALUES(?,?,?,?,?,?,?,?)', ('a2', 'apply', 'admin', 'done', 1, 2, '', '"texte"'))
    c.execute('INSERT INTO job VALUES(?,?,?,?,?,?,?,?)', ('a3', 'apply', 'admin', 'failed', 1, 2, '', 'pas du json'))
    c.commit()
    c.close()
    return p


def _cle_visible(octets: bytes) -> bool:
    """La clé, en clair ou dans un base64 (le jeton d'appairage est le base64 d'un JSON qui la contient)."""
    if CLE.encode() in octets:
        return True
    import re
    for m in re.finditer(rb'[A-Za-z0-9+/=_-]{60,}', octets):
        try:
            if CLE.encode() in base64.b64decode(m.group(0) + b'=' * (-len(m.group(0)) % 4), altchars=b'-_'):
                return True
        except Exception:
            pass
    return False


def test_le_jeton_d_appairage_d_une_tache_n_est_pas_dans_la_sauvegarde(tmp_path):
    src = noeud(tmp_path / 'src')
    base = _base(src)
    assert _cle_visible(open(base, 'rb').read())                     # la base d'une version précédente la porte
    o = kb.ouvrir(sauvegarde(src)[0], PHRASE, __version__)
    for nom, octets in o['membres'].items():
        assert not _cle_visible(octets), nom
    # le reste de la tâche est gardé, les autres lignes aussi
    copie = tmp_path / 'copie.db'
    copie.write_bytes(o['membres']['data/var/lib/kstore/kstore.db'])
    c = sqlite3.connect(copie)
    lignes = dict(c.execute('SELECT id, result FROM job').fetchall())
    c.close()
    assert json.loads(lignes['a1']) == {'cluster': 'cl-test', 'mode': 'creer'}
    assert lignes['a2'] == '"texte"' and lignes['a3'] == 'pas du json'
    assert _cle_visible(open(base, 'rb').read())                     # la base d'origine n'est pas modifiée ici


def test_resultat_de_tache_enregistre_sans_le_jeton_et_purge_des_anciennes(tmp_path, monkeypatch):
    from kstore.api import agent, db
    monkeypatch.setattr(db, 'VAR', str(tmp_path))
    monkeypatch.setattr(db, 'DB', str(tmp_path / 'kstore.db'))
    monkeypatch.setattr(db, '_conn', None)
    try:
        jid = agent.job('ha.setup', 'admin', lambda log: {'cluster': 'cl-test', 'jeton': JETON})
        for _ in range(100):
            if agent._jobs[jid]['state'] != 'running' and db.q('SELECT 1 FROM job WHERE id=?', (jid,)):
                break
            time.sleep(0.05)
        assert agent._jobs[jid]['result']['jeton'] == JETON          # en mémoire : montré à l'administrateur
        ligne = db.q('SELECT result FROM job WHERE id=?', (jid,))[0]['result']
        assert json.loads(ligne) == {'cluster': 'cl-test'}
        assert agent.sans_secrets({'jeton': 'x', 'a': 1}) == {'a': 1} and agent.sans_secrets('texte') == 'texte'
        # ligne écrite par une version précédente : purgée au démarrage
        db.x('INSERT INTO job(id, kind, actor, state, started, ended, log, result) VALUES(?,?,?,?,?,?,?,?)',
             ('vieux', 'ha.setup', 'admin', 'done', 1, 2, '', json.dumps({'jeton': JETON, 'cluster': 'cl-test'})))
        assert agent.purger_secrets_des_taches() == 1
        assert json.loads(db.q("SELECT result FROM job WHERE id='vieux'")[0]['result']) == {'cluster': 'cl-test'}
        assert agent.purger_secrets_des_taches() == 0
        db.x('PRAGMA wal_checkpoint(TRUNCATE)')
        assert not _cle_visible(open(tmp_path / 'kstore.db', 'rb').read())       # ni dans les pages libérées
    finally:
        if db._conn is not None:
            db._conn.close()
        monkeypatch.setattr(db, '_conn', None)


def test_route_des_taches_jeton_rendu_au_seul_administrateur():
    import inspect
    from kstore.api import main
    src = inspect.getsource(main.get_job)
    assert "u.role != 'admin'" in src and 'agent.sans_secrets' in src


# ------------------------------------------------------------------------------------------- A1-2
def test_preuve_recopiee_dans_une_archive_forgee_refusee(tmp_path):
    vraie = kb.ouvrir(sauvegarde(noeud(tmp_path / 'src'))[0], PHRASE, __version__)
    preuve = vraie['manifest']['kstore']['cluster_key']['proof']
    assert preuve['v'] == 2
    # archive de l'attaquant : autres fichiers, même nom de cluster, preuve recopiée
    faux = tmp_path / 'faux'
    ecrire(faux, 'etc/kstore/ha.json', json.dumps({'cluster': 'cl-test', 'node': 'kstore-01a'}))
    ecrire(faux, 'etc/kstore/attaquant.json', '{"cle": "' + kb.CLE_MARQUE + '"}', 0o644)
    o = kb.ouvrir(sauvegarde(faux)[0], PHRASE, __version__)
    o['manifest']['kstore']['cluster_key']['proof'] = dict(preuve)
    ici = {'enabled': True, 'cluster': 'cl-test', 'node': 'kstore-01b'}
    with pytest.raises(kb.Erreur, match='clé du cluster différente'):
        kb.acces_garde_cluster(o, ici, CLE.encode())
    plan = kb.plan_cluster(o, CLE.encode(), {})
    assert plan['noeud'] == 'non_repris' and plan['cle'] is None
    # la vraie archive, elle, est reconnue ; un seul champ du manifeste changé et elle ne l'est plus
    assert kb.plan_cluster(vraie, CLE.encode(), {})['noeud'] == 'cle_locale'
    vraie['manifest']['kstore']['items'][0]['sha256'] = '0' * 64
    assert kb.plan_cluster(vraie, CLE.encode(), {})['noeud'] == 'non_repris'


def test_preuve_d_avant_la_liaison_au_contenu_refusee(tmp_path):
    import hashlib
    import hmac
    o = kb.ouvrir(sauvegarde(noeud(tmp_path / 'src'))[0], PHRASE, __version__)
    sel = b'\x01' * 16
    o['manifest']['kstore']['cluster_key']['proof'] = {
        'sel': sel.hex(), 'hmac': hmac.new(CLE.encode(), b'kstore-kbak-cle-cluster-v1\n' + sel, hashlib.sha256).hexdigest()}
    assert kb.plan_cluster(o, CLE.encode(), {})['noeud'] == 'non_repris'


def test_cle_reinjectee_seulement_dans_les_ressources_drbd(tmp_path):
    src = noeud(tmp_path / 'src')
    ecrire(src, 'etc/kstore/autre.json', '{"copie": "' + CLE + '"}', 0o644)       # la clé recopiée ailleurs
    o = kb.ouvrir(sauvegarde(src)[0], PHRASE, __version__)
    assert kb.CLE_MARQUE.encode() in o['membres']['data/etc/kstore/autre.json']
    dst = noeud(tmp_path / 'dst')
    kb.restaurer_fichiers(o, dst, chown=False, cluster=kb.plan_cluster(o, *kb.cles_machine(dst)))
    assert lire(dst, 'etc/drbd.d/kstore.res') == RES.format(CLE)                  # là où kstore l'écrit
    assert CLE not in lire(dst, 'etc/kstore/autre.json') and kb.CLE_MARQUE in lire(dst, 'etc/kstore/autre.json')


# ------------------------------------------------------------------------------------------- A1-10
def test_reglage_verify_alg_ni_sauvegarde_ni_restaure(tmp_path):
    # sauvegarde d'avant le réglage, restaurée sur le nœud porteur qui l'a depuis : le réglage reste
    avant = kb.ouvrir(sauvegarde(noeud(tmp_path / 'avant'))[0], PHRASE, __version__)
    dst = noeud(tmp_path / 'dst')
    ecrire(dst, kb.VERIF_DRBD, '{"alg": "sha256"}', 0o644)
    kb.restaurer_fichiers(avant, dst, chown=False, cluster=kb.plan_cluster(avant, *kb.cles_machine(dst)))
    assert json.loads(lire(dst, kb.VERIF_DRBD)) == {'alg': 'sha256'}
    # sauvegarde faite avec le réglage : il n'y est pas, et une archive qui le porterait ne l'écrit pas
    src = noeud(tmp_path / 'src')
    ecrire(src, kb.VERIF_DRBD, '{"alg": "sha256"}', 0o644)
    o = kb.ouvrir(sauvegarde(src)[0], PHRASE, __version__)
    assert 'data/' + kb.VERIF_DRBD not in o['membres']
    o['manifest']['kstore']['items'].append({'path': '/' + kb.VERIF_DRBD, 'kind': 'file', 'mode': '0o644',
                                             'owner': 'root', 'group': 'root', 'mtime': 1, 'category': 'reglages'})
    o['membres']['data/' + kb.VERIF_DRBD] = b'{"alg": "sha256"}'
    nu = noeud(tmp_path / 'nu')
    kb.restaurer_fichiers(o, nu, chown=False, cluster=kb.plan_cluster(o, *kb.cles_machine(nu)))
    assert not os.path.exists(os.path.join(nu, kb.VERIF_DRBD))


# ------------------------------------------------------------------------------------------- T3-2
def test_shared_secret_masque_par_son_emplacement(tmp_path):
    src = noeud(tmp_path / 'src')
    ecrire(src, 'etc/drbd.d/ancien.res', RES.format(AUTRE))          # ressource restée d'un autre cluster
    o = kb.ouvrir(sauvegarde(src)[0], PHRASE, __version__)
    for nom, octets in o['membres'].items():
        assert AUTRE.encode() not in octets and CLE.encode() not in octets, nom
    assert kb.CLE_MARQUE.encode() in o['membres']['data/etc/drbd.d/ancien.res']


@pytest.mark.parametrize('contenu', ['{pas du json', '[]', '{"clusters": {"cl-a": "chaine"}}', '{"clusters": 3}'])
def test_temoin_illisible_sauvegarde_refusee(tmp_path, contenu):
    src = noeud(tmp_path / 'src')
    ecrire(src, 'etc/kstore/witness.json', contenu)
    with pytest.raises(kb.Erreur, match='témoin illisible'):
        sauvegarde(src)


# ------------------------------------------------------------------------------------------- A1-4, A1-5, T3-5, A1-6, A1-7
class _Req:
    client = type('C', (), {'host': '192.0.2.9'})()
    headers = {}


@pytest.fixture
def routes(monkeypatch):
    from fastapi import HTTPException
    from kstore.api import auth, main
    vu = {'reauth': [], 'audit': [], 'appels': []}
    monkeypatch.setattr(main.auth, 'require_reauth', lambda u, totp, jetons=True: vu['reauth'].append(totp))
    monkeypatch.setattr(main.db, 'audit', lambda *a, **k: vu['audit'].append((a, k)))
    monkeypatch.setattr(main, 'ip', lambda r: '192.0.2.9')
    monkeypatch.setattr(main, '_verif_lancee', {})

    def http(op, args=None, actor='api', timeout=120):
        vu['appels'].append((op, args))
        if vu.get('refus'):
            raise HTTPException(400, vu['refus'])
        return {'alg': (args or {}).get('alg') or None, 'en_cours': ['kha']}
    monkeypatch.setattr(main.agent, 'http', http)
    u = auth.User(sub='admin', name='admin', role='admin', source='local')
    return main, u, vu


def test_retirer_le_controle_exige_la_reauthentification_pas_le_poser(routes):
    main, u, vu = routes
    main.ha_drbd_verif_set(_Req(), {'alg': 'sha256'}, u)
    assert vu['reauth'] == []
    main.ha_drbd_verif_set(_Req(), {'alg': '', 'totp': '123456'}, u)
    assert vu['reauth'] == ['123456']
    assert [a[0][2] for a in vu['audit']] == ['ha.drbd.verif', 'ha.drbd.verif']


def test_refus_du_moteur_audite(routes):
    from fastapi import HTTPException
    main, u, vu = routes
    vu['refus'] = 'nœud kstore-01b muet'
    with pytest.raises(HTTPException):
        main.ha_drbd_verif_set(_Req(), {'alg': 'sha256'}, u)
    with pytest.raises(HTTPException):
        main.ha_drbd_verifier(_Req(), {}, u)
    assert [(a[0][2], a[1].get('result')) for a in vu['audit']] == [('ha.drbd.verif', 'refused'),
                                                                    ('ha.drbd.verifier', 'refused')]
    assert 'muet' in vu['audit'][0][0][4]['refus']


def test_verification_pas_relancee_en_boucle(routes):
    from fastapi import HTTPException
    main, u, vu = routes
    main.ha_drbd_verifier(_Req(), {}, u)
    with pytest.raises(HTTPException) as e:
        main.ha_drbd_verifier(_Req(), {'ressource': 'kha'}, u)
    assert e.value.status_code == 429 and 'minutes' in e.value.detail
    assert len(vu['appels']) == 1
    # un lancement refusé par le moteur ne fait pas attendre
    main._verif_lancee.clear()
    vu['refus'] = 'réplication non connectée'
    with pytest.raises(HTTPException):
        main.ha_drbd_verifier(_Req(), {}, u)
    vu['refus'] = None
    main.ha_drbd_verifier(_Req(), {}, u)


def test_alerte_quand_le_controle_trouve_des_ecarts():
    from kstore.agent import alertes
    def st(cs, oos):
        return {'enabled': True, 'ressources': {'kha': {'role': 'active', 'drbd': {
            'up': True, 'cs': cs, 'disk': 'UpToDate', 'oos_kib': oos}}}}
    cles = lambda s: [x['key'] for x in alertes.problemes_ha(s, None, 'kstore-01a')[0]]      # noqa: E731
    assert 'drbd:kha:ecarts' in cles(st('Connected', 8)) and 'drbd:kha:ecarts' in cles(st('VerifyS', 8))
    assert 'drbd:kha:ecarts' not in cles(st('Connected', 0))
    assert 'drbd:kha:ecarts' not in cles(st('SyncSource', 4096))        # resynchronisation : déjà signalée autrement
    p = [x for x in alertes.problemes_ha(st('Connected', 8), None, 'kstore-01a')[0] if x['key'] == 'drbd:kha:ecarts'][0]
    assert p['level'] == 'danger' and p['params'] == {'res': 'kha', 'kib': 8}
    assert 'drbd_ecarts' in alertes.RESOLU


def test_audit_de_restauration_avec_le_plan_du_cluster(monkeypatch, tmp_path):
    from kstore.api import appbackup as api
    vu = []
    monkeypatch.setattr(api, 'lire_rapport', lambda: {
        'audit_pending': True, 'ok': True, 'opts': {'actor': 'admin'}, 'header': {},
        'cluster': {'format': 'sans_cle', 'noeud': 'non_repris', 'raison': 'cle_absente'}})
    monkeypatch.setattr(api.db, 'audit', lambda *a, **k: vu.append(a))
    monkeypatch.setattr(api, '_rapport_chemin', lambda: str(tmp_path / 'rapport.json'))
    api.audit_apres_restauration()
    assert vu[0][2] == 'appbackup.restore' and vu[0][4]['cluster']['noeud'] == 'non_repris'
