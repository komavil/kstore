# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mise en service sans vrai redémarrage sur un nœud de cluster (kstore/agent/ha_voie.py) : une condition, un test. Deux nœuds
simulés ; le canal signé entre eux est le vrai (had.serveur_tcp), sur l'adresse locale."""
from __future__ import annotations

import copy
import json
import socket
import threading
import time
import types

import pytest

from kstore import had, voie
from kstore.agent import ha, ha_voie, hacle
from test_ha import C
from test_ha_maintenance import agent_ha  # noqa: F401

COURANT, NEUF, AUTRE, NUL = '00000000000000A0', '00000000000000C1', '00000000000000E0', '0' * 16
MOI, PAIR = C['node'], C['peer']
CLE = 'k' * 43


def _gi(courant=COURANT, bitmap=NUL, **kw):
    return {'uuids': [courant, bitmap, NUL, NUL], 'consistent': 1, 'was_up_to_date': 1, 'primary': 0, 'connected': 0, 'full_sync': 0,
            'peer_outdated': 0, 'crashed_primary': 0, **kw}


@pytest.fixture
def deux(agent_ha, monkeypatch, tmp_path):  # noqa: F811
    """Nœud passif entré en maintenance par la procédure ; l'autre nœud sert et a continué d'écrire."""
    st, cmds, drbd = agent_ha
    n = types.SimpleNamespace(st=st, cmds=cmds, drbd=drbd, gi={'kha': _gi()}, demandes=[], muet=False, faux_nonce=False)
    n.pair = {'node': PAIR, 'cluster': C['cluster'], 'maintenance': False, 'arret': False, 'pairs_coupes': [MOI],
              'gi': {'kha': [NEUF, COURANT, NUL, NUL]},
              'res': {'kha': {'role': 'active', 'vip': True, 'incomplete': False, 'drbd': 'Primary', 'disk': 'UpToDate', 'cs': 'WFConnection'}}}
    monkeypatch.setattr(ha_voie, 'PREUVE', str(tmp_path / 'agent' / 'ha-maintenance.json'))
    (tmp_path / 'agent').mkdir()
    monkeypatch.setattr(ha_voie, 'log', lambda m: None)
    monkeypatch.setattr(ha, '_gi_local', lambda r: copy.deepcopy(n.gi[r]))
    monkeypatch.setattr(ha, 'KEY', str(tmp_path / 'ha.key'))
    (tmp_path / 'ha.key').write_text(CLE)
    monkeypatch.setattr(hacle, 'ETAT', str(tmp_path / 'cle.json'))
    monkeypatch.setattr(hacle, 'ouvert', lambda: False)

    def interroger(c, nom, adresses, signe, aussi, req, delai):
        n.demandes.append((nom, adresses, signe))
        return None if n.muet else {'ok': True, **n.pair, 'nonce': '0' * 32 if n.faux_nonce else req['nonce']}
    monkeypatch.setattr(had, 'interroger', interroger)
    n.entrer = lambda: (ha.coupure(repl=True), ha.coupure(lien=True))
    n.entrer()
    return n


def test_noeud_passif_pret(deux):
    assert ha_voie.raison() is None
    assert deux.demandes == [(PAIR, (C['peer_ip'], C['peer_mgmt']), CLE)]


def test_nœud_seul(monkeypatch):
    monkeypatch.setattr(ha, 'conf', lambda: None)
    assert ha_voie.raison() is None


# ------------------------------------------------------------------------------------------------ ce nœud
@pytest.mark.parametrize('champ, valeur, dit', [('maintenance', False, ha_voie.HORS), ('arret', True, ha_voie.ARRETE),
                                                ('coupe_repl', False, ha_voie.PAS_FINIE), ('coupe_lien', False, ha_voie.PAS_FINIE),
                                                ('role', 'active', ha_voie.SERT), ('gen', 4, ha_voie.SERT), ('gen_entree', {}, ha_voie.SERT)])
def test_etat_du_noeud(deux, champ, valeur, dit):
    deux.st[champ] = valeur
    assert ha_voie.raison() == dit and not deux.demandes


def test_renouvellement_de_la_cle(deux, monkeypatch):
    monkeypatch.setattr(hacle, 'ouvert', lambda: True)
    assert ha_voie.raison() == ha_voie.CLE


@pytest.mark.parametrize('avant', [{'cs': 'WFConnection', 'peer_role': 'Unknown', 'peer_disk': 'DUnknown'}, {'cs': 'SyncTarget', 'disk': 'Inconsistent'},
                                   {'cs': 'StandAlone'}, {'peer_disk': 'Inconsistent'}, {'peer_role': 'Secondary'}, {'disk': 'Outdated'}, {'up': False}])
def test_copies_pas_a_jour_a_l_entree(deux, avant):
    """Panne, synchronisation ou coupure déjà là avant la maintenance : la maintenance se fait, sans preuve."""
    deux.drbd['kha'].update({'cs': 'Connected', **avant})
    deux.entrer()
    assert deux.st['coupe_repl'] and deux.st['coupe_lien'] and ha_voie.raison() == ha_voie.PAS_FINIE


def test_coupure_non_constatee_sans_preuve(deux, monkeypatch):
    from kstore.agent.plan import PlanError
    deux.drbd['kha']['cs'] = 'Connected'
    monkeypatch.setattr(ha, 'run', lambda *a, **k: types.SimpleNamespace(returncode=1, stdout=''))
    with pytest.raises(PlanError):
        ha.coupure(repl=True)
    assert ha_voie._preuve() == {}


def test_maintenance_pas_menee_au_bout(deux):
    deux.drbd['kha']['cs'] = 'Connected'
    ha.coupure(repl=True)
    assert ha_voie._preuve()['finie'] is False and ha_voie.raison() == ha_voie.PAS_FINIE


@pytest.mark.parametrize('geste', [{'repl': False}, {'lien': False}])
def test_sortie_commencee_efface_la_preuve(deux, geste):
    ha.coupure(**geste)
    deux.st.update(coupe_repl=True, coupe_lien=True)
    deux.drbd['kha']['cs'] = 'StandAlone'
    assert ha_voie.raison() == ha_voie.PAS_FINIE


def test_standalone_hors_procedure(deux):
    """StandAlone posé par une panne, un split-brain ou à la main : pas de preuve, refus, même avec les drapeaux de maintenance."""
    ha_voie.oublier()
    assert ha_voie.raison() == ha_voie.PAS_FINIE


@pytest.mark.parametrize('texte', ['', '{', '[]', '{"res": []}', json.dumps({'finie': True, 'cluster': 'autre', 'res': {'kha': COURANT}}),
                                   json.dumps({'finie': 1, 'cluster': C['cluster'], 'res': {'kha': COURANT}}),
                                   json.dumps({'finie': True, 'cluster': C['cluster'], 'res': {}})])
def test_preuve_illisible_ou_d_un_autre_cluster(deux, texte):
    with open(ha_voie.PREUVE, 'w') as f:
        f.write(texte)
    assert ha_voie.raison() == ha_voie.PAS_FINIE


def test_preuve_dans_le_dossier_de_root():
    from kstore.agent import server
    import inspect
    assert ha_voie.PREUVE.startswith('/var/lib/kstore-agent/') and "'/var/lib/kstore-agent', mode=0o700" in inspect.getsource(server.main)
    assert not [o for o in server.OPS if 'preuve' in o]


def test_disque_plein_la_maintenance_continue(deux, monkeypatch):
    deux.drbd['kha']['cs'] = 'Connected'
    monkeypatch.setattr(ha_voie, 'write_atomic', lambda *a: (_ for _ in ()).throw(OSError(28, 'plein')))
    deux.entrer()
    assert deux.st['coupe_lien'] is True and ha_voie.raison() == ha_voie.PAS_FINIE


@pytest.mark.parametrize('d', [{'cs': 'Connected'}, {'cs': 'WFConnection'}, {'cs': 'SyncTarget'}, {'cs': 'WFBitMapT'}, {'cs': 'Unconnected'},
                               {'disk': 'Inconsistent'}, {'disk': 'Diskless'}, {'disk': 'Failed'}, {'role': 'Unknown'}])
def test_drbd_ici_inattendu(deux, d):
    deux.drbd['kha'].update(d)
    assert ha_voie.raison().startswith('copie de kha sur ce nœud : état inattendu') and not deux.demandes


def test_drbd_ici_absent_ou_primaire(deux):
    deux.drbd['kha']['role'] = 'Primary'
    assert ha_voie.raison() == ha_voie.SERT
    deux.drbd['kha'] = {'up': False}
    assert 'état inattendu' in ha_voie.raison()


@pytest.mark.parametrize('g', [_gi(consistent=0), _gi(primary=1), _gi(crashed_primary=1), _gi(full_sync=1), _gi(bitmap=AUTRE), _gi(NUL), {}])
def test_metadonnees_d_une_copie_divergente(deux, g):
    deux.gi['kha'] = g
    assert 'générations DRBD' in ha_voie.raison()


def test_generation_changee_depuis_l_entree(deux):
    deux.gi['kha'] = _gi(AUTRE)
    deux.pair['gi']['kha'] = [NEUF, AUTRE, NUL, NUL]
    assert ha_voie.raison() == ha_voie.DIVERGE.format('kha')


# ------------------------------------------------------------------------------------------------ autre nœud
def test_autre_noeud_muet(deux):
    deux.muet = True
    assert ha_voie.raison() == ha_voie.MUET.format(PAIR)
    assert ha_voie.raison(pair=False) is None                # relevé de la page : l'autre nœud n'est pas interrogé


@pytest.mark.parametrize('champ, valeur', [('ok', False), ('node', 'intrus'), ('cluster', 'autre')])
def test_reponse_d_un_autre_ou_refusee(deux, champ, valeur):
    deux.pair[champ] = valeur
    assert ha_voie.raison() == ha_voie.MUET.format(PAIR)


def test_reponse_rejouee(deux):
    deux.faux_nonce = True
    assert ha_voie.raison() == ha_voie.MUET.format(PAIR)


@pytest.mark.parametrize('champ, valeur', [('maintenance', True), ('arret', True), ('pairs_coupes', []), ('res', {})])
def test_autre_noeud_ne_sert_pas(deux, champ, valeur):
    deux.pair[champ] = valeur
    assert ha_voie.raison().startswith(f'{PAIR} ne sert pas kha')


@pytest.mark.parametrize('champ, valeur', [('role', 'passive'), ('vip', False), ('incomplete', True), ('drbd', 'Secondary'), ('disk', 'Inconsistent'),
                                           ('disk', 'Diskless'), ('cs', 'Connected'), ('cs', 'SyncSource'), ('cs', None)])
def test_ressource_mal_servie(deux, champ, valeur):
    deux.pair['res']['kha'][champ] = valeur
    assert ha_voie.raison().startswith(f'{PAIR} ne sert pas kha')


@pytest.mark.parametrize('gi', [{}, {'kha': []}, {'kha': [NEUF, AUTRE, NUL, NUL]}, {'kha': ['x', None, 3]}])
def test_generation_inconnue_de_l_autre_noeud(deux, gi):
    deux.pair['gi'] = gi
    assert 'divergé' in ha_voie.raison()


def test_bit_primaire_ignore_et_autre_sans_ecriture(deux):
    deux.pair['gi']['kha'] = ['00000000000000A1', NUL, NUL, NUL]
    assert ha_voie.raison() is None


# ------------------------------------------------------------------------------------------------ actif / actif et trois nœuds
def test_deux_ressources_toutes_controlees(deux, monkeypatch):
    monkeypatch.setattr(ha, 'conf', lambda: dict(C, mode='aa'))
    monkeypatch.setattr(ha, 'ressources', lambda c=None: ['kha', 'khb'])
    monkeypatch.setattr(ha, 'multi', lambda c=None: True)
    monkeypatch.setattr(ha, 'detenues', lambda: set())
    roles = {'kha': {'role': 'passive', 'gen': 3}, 'khb': {'role': 'passive', 'gen': 7}}
    monkeypatch.setattr(ha, 'res_state', lambda r: roles[r])
    deux.gi['khb'] = _gi()
    deux.drbd['kha']['cs'] = 'Connected'
    deux.drbd['khb'] = dict(deux.drbd['kha'])
    deux.pair['res']['khb'], deux.pair['gi']['khb'] = dict(deux.pair['res']['kha']), [NEUF, COURANT, NUL, NUL]
    deux.entrer()
    assert ha_voie.raison() is None and len(deux.demandes) == 1
    deux.pair['res']['khb']['role'] = 'passive'
    assert 'khb' in ha_voie.raison()
    deux.pair['res']['khb']['role'] = 'active'
    roles['khb']['role'] = 'active'
    assert ha_voie.raison() == ha_voie.SERT


def test_trois_noeuds_chacun_son_partenaire(monkeypatch):
    c3 = {'mode': 'n3', 'node': 'n2', 'cluster': 'c', 'port_ha': 1,
          'nodes': [{'name': f'n{i}', 'rep_ip': f'10.0.20.{i}', 'mgmt_ip': f'10.0.0.{i}'} for i in (1, 2, 3)]}
    vus = []
    monkeypatch.setattr(ha_voie, 'demander', lambda c, nom: vus.append((nom, ha_voie._adresses(c, nom))))
    assert ha_voie._la_bas(c3) == ha_voie.MUET.format('n1') and vus == [('n1', ('10.0.20.1', '10.0.0.1'))]
    assert ha.partenaire(c3, 'khb') == 'n3'


# ------------------------------------------------------------------------------------------------ vrai canal signé
@pytest.fixture
def canal(monkeypatch):
    """Démon de l'autre nœud : vrai serveur TCP signé."""
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    vues = []

    def agent(op, args=None, timeout=0):
        vues.append((op, args))
        assert op == 'ha.sert'
        return {'node': PAIR, 'nonce': args['nonce'], 'cluster': C['cluster']}
    monkeypatch.setattr(had, 'agent', agent)
    prets, vrai = threading.Event(), had.socketserver.TCPServer.server_activate
    monkeypatch.setattr(had.socketserver.TCPServer, 'server_activate', lambda self: (vrai(self), prets.set())[0])
    d = types.SimpleNamespace(sig=had.Signe(CLE.encode(), PAIR), c={'port_ha': port})
    threading.Thread(target=had.Demon.serveur_tcp, args=(d,), daemon=True).start()
    assert prets.wait(5)
    return types.SimpleNamespace(port=port, vues=vues, d=d)


def test_question_signee_sur_le_vrai_canal(canal):
    c, q = dict(C, port_ha=canal.port), {'k': 'sert', 'nonce': 'ab' * 16}
    m = had.interroger(c, PAIR, ('127.0.0.1',), CLE, [], q, 5)
    assert m['ok'] and m['nonce'] == 'ab' * 16 and m['_n'] == PAIR and canal.vues == [('ha.sert', {'nonce': 'ab' * 16})]
    assert had.interroger(c, 'autre-nom', ('127.0.0.1',), CLE, [], q, 5) is None
    assert had.interroger(c, PAIR, ('127.0.0.1',), 'x' * 43, [], q, 5) is None and len(canal.vues) == 2     # mauvaise clé : jamais servie
    canal.d.sig = had.Signe(b'y' * 43, PAIR, [CLE.encode()])
    assert had.interroger(c, PAIR, ('127.0.0.1',), CLE, [], q, 5) is None                                    # réponse mal signée


def test_questions_dans_la_meme_milliseconde(canal, monkeypatch):
    """Numéros distincts même si l'horloge n'a pas avancé entre deux questions (vu sur GitHub : la 2e passait pour un rejeu)."""
    c, q, fige = dict(C, port_ha=canal.port), {'k': 'sert', 'nonce': 'ab' * 16}, time.time()
    monkeypatch.setattr(had, 'time', types.SimpleNamespace(time=lambda: fige, monotonic=time.monotonic, sleep=time.sleep))
    for n in range(1, 6):
        assert had.interroger(c, PAIR, ('127.0.0.1',), CLE, [], q, 5)['ok'] and len(canal.vues) == n


def test_autre_noeud_injoignable():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))                             # réservé, personne n'écoute
        assert had.interroger(dict(C, port_ha=s.getsockname()[1]), PAIR, ('127.0.0.1',), CLE, [], {'k': 'sert'}, 2) is None


def test_reponse_au_compte_gouttes(monkeypatch):
    """Un intermédiaire qui envoie octet par octet ne retient pas le crochet au-delà du délai."""
    t = [0.0]

    class S:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass
        sendall = settimeout = lambda self, x: None

        def recv(self, n):
            t[0] += 1
            return b'x'
    monkeypatch.setattr(had, 'socket', types.SimpleNamespace(create_connection=lambda *a, **k: S()))
    monkeypatch.setattr(had, 'time', types.SimpleNamespace(time=lambda: 1e9, monotonic=lambda: t[0]))
    assert had.interroger(dict(C, port_ha=1), PAIR, ('x',), CLE, [], {'k': 'sert'}, 10) is None and t[0] <= 11


def test_reponse_sert(monkeypatch, tmp_path):
    monkeypatch.setattr(ha, 'multi', lambda c=None: False)
    d = {'up': True, 'cs': 'WFConnection', 'role': 'Primary', 'disk': 'UpToDate'}
    monkeypatch.setattr(ha, 'status', lambda: {'node': PAIR, 'cluster': 'c', 'role': 'active', 'vip_here': True, 'drbd': d, 'maintenance': False,
                                               'pairs_coupes': [MOI]})
    monkeypatch.setattr(ha, 'gi', lambda: {'kha': [NEUF, COURANT, NUL, NUL]})
    r = ha_voie.sert('ab' * 16)
    assert r['res'] == {'kha': {'role': 'active', 'vip': True, 'incomplete': False, 'drbd': 'Primary', 'disk': 'UpToDate', 'cs': 'WFConnection'}}
    assert r['nonce'] == 'ab' * 16 and r['pairs_coupes'] == [MOI] and r['gi']['kha'][1] == COURANT
    monkeypatch.setattr(ha, 'INCOMPLETES', {'kha'})
    assert ha_voie.sert('ab' * 16)['res']['kha']['incomplete'] is True
    monkeypatch.setattr(ha, 'INCOMPLETES', set())
    monkeypatch.setattr(ha, 'REPRISE_RATEE', str(tmp_path / 'ratee'))
    assert ha_voie.sert('ab' * 16)['res']['kha']['incomplete'] is False
    ha.reprise(False)                                        # actif / passif : actif, mais partages pas tous repris
    assert ha_voie.sert('ab' * 16)['res']['kha']['incomplete'] is True
    ha.reprise(True)
    assert ha_voie.sert('ab' * 16)['res']['kha']['incomplete'] is False
    for x in (None, '', 'ab', 'zz' * 16, 5):
        with pytest.raises(ValueError):
            ha_voie.sert(x)


# ------------------------------------------------------------------------------------------------ après la bascule
def test_apres_kexec_toujours_passif_en_maintenance_et_deconnecte(deux, monkeypatch, tmp_path):
    """L'identifiant de démarrage a changé : le nœud n'est ni reconnecté ni pris pour actif, la preuve vaut encore."""
    deux.drbd['kha'] = {'up': False}
    deux.cmds.clear()
    deux.st['boot'] = 'avant'
    monkeypatch.setattr(ha, '_boot_id', lambda: 'apres')
    monkeypatch.setattr(ha, 'module_drbd', lambda check=True: None)
    monkeypatch.setattr(ha.hascelle, 'controler', lambda: None)
    monkeypatch.setattr(hacle, 'menage', lambda: None)
    monkeypatch.setattr(hacle, 'reconcilier', lambda: None)
    monkeypatch.setattr(ha, 'res_file', lambda r: str(tmp_path / f'{r}.res'))
    monkeypatch.setattr(ha, '_res_text', lambda *a: '')
    avant = dict(deux.st)
    ha.startup()
    assert deux.st == avant and deux.st['maintenance'] and deux.st['role'] == 'passive'
    gestes = [c[1] for c in deux.cmds if c[0] == 'drbdadm']
    assert 'attach' in gestes and not {'connect', 'up', 'adjust', 'primary'} & set(gestes)
    # le démon ne décide rien tant que la maintenance dure : ni reconnexion ni promotion
    ha.reconnect(discard=True)
    from kstore.agent.plan import PlanError
    with pytest.raises(PlanError):
        ha.promote(force=True)
    deux.drbd['kha'] = {'up': True, 'cs': 'StandAlone', 'role': 'Secondary', 'peer_role': 'Unknown', 'disk': 'Outdated', 'peer_disk': 'DUnknown'}
    assert ha_voie.raison() is None


def test_noeud_reste_actif_au_redemarrage_repasse_passif(deux, monkeypatch):
    """La raison d'être du refus de soft-reboot : seul un identifiant de démarrage neuf rend un ancien actif passif."""
    deux.st.update(role='active', coupe_repl=False, boot='avant', maintenance=False)
    for m, f in ((ha, 'module_drbd'), (ha.hascelle, 'controler'), (hacle, 'menage'), (hacle, 'reconcilier'), (ha, '_arret_service')):
        monkeypatch.setattr(m, f, lambda *a, **k: None)
    monkeypatch.setattr(ha, 'KEY', '/nonexistent')
    from kstore.agent import engine
    monkeypatch.setattr(engine, 'applied', lambda: None)
    monkeypatch.setattr(ha, '_boot_id', lambda: 'avant')
    ha.startup()
    assert deux.st['role'] == 'active'                       # soft-reboot : même identifiant
    monkeypatch.setattr(ha, '_boot_id', lambda: 'apres')
    ha.startup()
    assert deux.st['role'] == 'passive'


def test_textes_traduits(deux):
    deux.st['maintenance'] = False
    assert voie.en_anglais(ha_voie.raison()) == 'cluster node not in maintenance: put this node into maintenance first (High availability)'
    for t in (ha_voie.COPIE.format('kha', 'StandAlone'), ha_voie.DIVERGE.format('kha'), ha_voie.MUET.format('n1'), ha_voie.PAIR.format('n1', 'kha', 'x'),
              ha_voie.INCONNUE.format('kha', 'n1'), ha_voie.PAS_FINIE, ha_voie.SERT, ha_voie.CLE, ha_voie.ARRETE):
        en = voie.en_anglais(t)
        assert not any(m in f' {en} ' for m in (' sur ', ' ce ', ' nœud ', ' pas ', ' les ', ' données ', ' copie ', ' à ')), en
