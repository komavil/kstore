# SPDX-License-Identifier: AGPL-3.0-or-later
"""Quelle copie est gardée après une coupure, et quand un nœud se met en passif tout seul : règles pures, puis deux démons simulés (Banc de
test_juge_stockage : les horloges, réseaux et DRBD sont simulés, les décisions sont celles du vrai code), puis gestes du moteur."""
import subprocess
import types

import pytest

from kstore import bilan, had
from kstore.agent import alertes, ha
from kstore.agent.plan import PlanError

from test_juge_stockage import RESEAUX, Banc, entree


def b(seul, clients='doute', de=None):
    return {'seul': seul, 'clients': clients, 'de': de}


# ------------------------------------------------------------------ règles pures
@pytest.mark.parametrize('moi,lui,v', [
    (b(False), b(False), ''), (b(True), b(False), 'ici'), (b(False), b(True), 'lui'),
    (b(True, 'non'), b(True, 'oui'), 'lui'), (b(True, 'oui'), b(True, 'non'), 'ici'), (b(True, 'non'), b(True, 'doute'), 'lui'),
    (b(True, 'oui'), b(True, 'oui'), 'choix'), (b(True, 'doute'), b(True, 'oui'), 'choix'), (b(True, 'doute'), b(True, 'doute'), 'choix'),
    (b(True, 'non', 5), b(True, 'non', 9), 'lui'), (b(True, 'non', 9), b(True, 'non', 5), 'ici'), (b(True, 'non'), b(True, 'non'), 'choix')])
def test_copie_a_garder_symetrique(moi, lui, v):
    assert bilan.trancher(moi, lui) == v
    assert bilan.trancher(lui, moi) == {'ici': 'lui', 'lui': 'ici'}.get(v, v)


def test_les_deux_noeuds_ne_s_ecartent_jamais_ensemble():
    """Toutes les combinaisons : jamais deux copies écartées, jamais une copie qui a servi des clients écartée devant une autre qui a pu servir."""
    etats = [{'actif': a, 'bilan': b(s, c)} for a in (True, False) for s in (True, False) for c in ('oui', 'non', 'doute')]
    for x in etats:
        for y in etats:
            for rx, ry in (((True, 5, 'n1'), (True, 9, 'n2')), ((False, 9, 'n1'), (True, 5, 'n2')), ((True, 9, 'n1'), (True, 9, 'n2'))):
                v, w = bilan.verdict({**x, 'rang': rx}, {**y, 'rang': ry}), bilan.verdict({**y, 'rang': ry}, {**x, 'rang': rx})
                assert not v == w == 'ecarter' and not v == w == 'attendre', (x, y)
                assert (v == 'suspendre') == (w == 'suspendre'), (x, y, v, w)
                if v == 'ecarter' and x['bilan']['seul']:
                    assert x['bilan']['clients'] == 'non', (x, y)


def test_bilan_de_la_periode_seul():
    s = bilan.suite(None, 100, 'mesure', 0, 0)
    assert s['clients'] == 'doute' and bilan.annonce({}, {'seul': True})['clients'] == 'doute'
    assert bilan.suite(None, 100, 'coupe', 0, 0, True)['clients'] == 'non'                # porteuse absente avant la perte de la réplication
    assert bilan.suite(s, 102, 'ok', 0, 101)['clients'] == 'oui' and bilan.suite(s, 102, 'mesure', 101.5, 0)['clients'] == 'oui'
    n = bilan.suite(None, 100, 'coupe', 0, 0, True)
    assert bilan.suite(n, 130, 'ok', 0, 129)['clients'] == 'oui'                         # le réseau est revenu : des clients ont pu écrire
    assert bilan.suite(n, 130, 'mesure', 0, 0)['clients'] == 'doute'                     # la preuve ne tient plus
    o = dict(bilan.suite(s, 102, 'ok', 0, 101), a=120)
    r = bilan.suite(o, 200, 'coupe', 0, 199)
    assert (r['de'], r['clients'], r['a']) == (100, 'oui', None)                         # période d'avant jamais oubliée


@pytest.mark.parametrize('ecart', [0, 0.4, 1, 2, 3, 5.9])
@pytest.mark.parametrize('st', ['coupe', 'muet', 'mesure', 'indecis'])
def test_replication_puis_stockage_jamais_non_sans_preuve(ecart, st):
    """Rapport K-1 : la réplication tombe à 100, le stockage un peu après ; entre les deux des écritures sont confirmées aux clients."""
    s = bilan.suite(None, 100, 'ok', 99.5, 0, False, 99.8)
    for t in (100 + ecart, 101 + ecart, 107 + ecart):
        s = bilan.suite(s, t, st, 100 + ecart if ecart else 99.5, 0, False, 99.8)
    assert s['clients'] in ('oui', 'doute')
    assert bilan.bloque(bilan.annonce(s, {'seul': True, 'oos_kib': 5000}))


@pytest.mark.parametrize('arret,s', [(None, 10), (0, 10), (1.2, 7), (4.5, 9.5), (60, 15), ('x', 10)])
def test_delai_de_prise_suit_l_arret_mesure(arret, s):
    assert bilan.prise(arret) == s


def test_saut_d_horloge():
    a = (10.0, 10.0, 1000.0)
    assert not bilan.saut(a, (10.6, 10.6, 1000.6))
    assert bilan.saut(a, (10.5, 40.0, 1030.0)) and bilan.saut(a, (10.5, 10.5, 1030.0)) and bilan.saut(a, (10.5, 10.5, 900.0))


# ------------------------------------------------------------------ deux démons
def test_isole_ne_perd_rien_de_ce_que_les_clients_ont_ecrit_sur_l_autre(monkeypatch):
    """A coupé de tout ; les clients écrivent sur B ; A revient : la copie de B est gardée (l'inverse avant cette règle)."""
    x = Banc(monkeypatch)
    x.couper('actif', RESEAUX)
    t0, arret, prise = x.t, None, None
    for _ in range(40):
        x.passer(1)
        arret = arret or (x.t - t0 if x.role['n1'] == 'passive' else None)
        prise = prise or (x.t - t0 if x.role['n2'] == 'active' else None)
    assert arret < prise <= 15 and x.deux_actifs == 0                                    # passif AVANT que l'autre prenne
    x.coupes = set()
    x.passer(60)
    assert x.role == {'n1': 'passive', 'n2': 'active'} and x.ecartees == ['n1'] and x.disque['n1'] == 'UpToDate'


@pytest.mark.parametrize('porteuse', [True, False])
@pytest.mark.parametrize('ecart', [1, 2, 3, 5])
@pytest.mark.parametrize('ensuite', [('repl', 'st'), RESEAUX])
def test_replication_perdue_puis_stockage_rien_n_est_jete(monkeypatch, porteuse, ecart, ensuite):
    """Rapport K-1 : panne en cascade. Ce que A a confirmé aux clients entre les deux pertes n'est jamais écarté d'office."""
    x = Banc(monkeypatch, porteuse=porteuse)
    x.couper('actif', ('repl',))
    x.passer(ecart)
    assert x.seul == {'n1'}                                                              # écritures confirmées, inconnues de B
    avant = x.changements['n1']
    x.coupes = {('n1', k) for k in ensuite}
    x.changer_porteuse()
    assert (x.changements['n1'] > avant) is porteuse
    x.passer(60)
    x.coupes = set()
    x.passer(120)
    assert not x.ecartees and x.deux_actifs == 0
    assert x.role['n1'] == 'active' or x.sb['n1'] and x.sb['n2']                         # sa copie sert de nouveau, ou l'administrateur choisit


def test_porteuse_revenue_un_instant_la_preuve_ne_tient_plus(monkeypatch):
    x = Banc(monkeypatch)
    x.couper('actif', ('repl', 'st'))
    x.qui, d = 'n1', x.d['n1']
    d.local = x.status('n1')
    d.suivre_bilans()
    assert d.bilans['kha']['clients'] == 'non'
    d.relies, d.preuves = {}, {}                                                         # démon relancé : la preuve est gardée sur disque
    d.suivre_bilans()
    assert d.bilans['kha']['clients'] == 'non'
    x.changements['n1'] += 2                                                             # revenue puis reperdue entre deux relevés
    d.suivre_bilans()
    assert d.bilans['kha']['clients'] == 'doute'


def test_porteuse_revenue_pendant_l_arret_du_service(monkeypatch):
    x = Banc(monkeypatch)
    x.couper('actif', ('repl', 'st'))
    d = x.d['n1']
    d.local = x.status('n1')
    d.suivre_bilans()
    x.changements['n1'] += 1
    d.local = {**d.local, 'role': 'passive'}
    d.suivre_bilans()
    assert d.bilans['kha']['a'] and d.bilans['kha']['clients'] == 'doute'


def test_heure_changee_apres_la_coupure(monkeypatch):
    """Actif / actif : une heure reculée cacherait la réponse qui a rendu les écritures ; elle ne prouve plus rien."""
    x = Banc(monkeypatch)
    d = x.d['n1']
    d.relever_liaisons()
    assert d.relie_a('kha') == x.t
    monkeypatch.setattr(had.time, 'monotonic', lambda: x.t + 3)
    assert d.relie_a('kha') == 0.0


def test_compteur_de_la_porteuse_lu_dans_le_noyau(monkeypatch):
    d = bilan.Bilans()
    d.c = {'iface': 'lo'}
    p = d.porteuse_st()
    assert p is not None and p[0] is True and p[1] >= 0
    d.c = {'iface': 'absente0'}
    assert d.porteuse_st() is None


def test_prise_attend_l_arret_annonce(monkeypatch):
    def delai(arret):
        x = Banc(monkeypatch)
        x.arret = arret
        x.passer(3)
        x.couper('actif', RESEAUX)
        t0 = x.t
        while x.role['n2'] != 'active':
            x.passer(1)
        return x.t - t0
    assert delai(9.0) - delai(1.0) >= 6


def test_ecrit_sans_replication_puis_coupe_l_autre_ne_prend_pas(monkeypatch):
    x = Banc(monkeypatch)
    x.couper('actif', ('repl',))
    x.passer(30)
    x.couper('actif', RESEAUX)
    x.passer(60)
    assert x.role == {'n1': 'passive', 'n2': 'passive'} and x.disque['n2'] == 'Outdated'
    x.coupes = {('n1', 'repl')}                                                          # stockage et management revenus, pas la réplication
    x.passer(20)
    assert x.role == {'n1': 'active', 'n2': 'passive'} and not x.ecartees


def test_ecrit_sans_replication_autre_noeud_sans_marque_de_retard(monkeypatch):
    """La marque n'a pas pu être posée : l'autre nœud sait par le dernier battement que des clients ont écrit sans lui."""
    x = Banc(monkeypatch)
    monkeypatch.setattr(x.d['n2'], 'perimer', lambda: None)
    x.couper('actif', ('repl',))
    x.passer(30)
    x.couper('actif', RESEAUX)
    x.passer(60)
    assert x.role['n2'] == 'passive' and x.disque['n2'] == 'UpToDate' and x.d['n2'].alerte == had.MSG_RETARD


def test_adresse_du_cluster_repond_encore_pas_de_prise(monkeypatch):
    """Démon de A mort et réplication coupée : A sert toujours, B ne prend pas."""
    x = Banc(monkeypatch)
    x.coupes = {('n1', 'repl')}
    monkeypatch.setattr(x.d['n2'], 'perimer', lambda: None)
    x.gel = 'n1'                                                                         # ne bat plus
    x.passer(40)
    assert x.role == {'n1': 'active', 'n2': 'passive'} and x.d['n2'].alerte == had.MSG_DEBOUT


def figer(x, duree, n='n1', deja_coupee=True):
    """Machine arrêtée net : ni battement, ni service, ni réponse ARP."""
    x.gel = n
    x.bloquee.add(n)
    x.coupes = {(n, 'repl')}
    x.passer(duree)
    x.gel, x.qui = '', n
    x.bloquee.discard(n)
    if deja_coupee:
        x.seul.add(n)               # DRBD a noté des écritures que l'autre copie n'a pas
    else:
        x.coupes = set()
    x.d[n].reveil()
    assert n in x.bloquee                                                                # rien n'est servi avant vérification
    x.coupes = set()


def test_machine_figee_puis_reveillee_verifie_l_autre(monkeypatch):
    """Suspendue avant que sa réplication tombe : elle n'a rien acquitté seule, elle se resynchronise depuis l'autre."""
    x = Banc(monkeypatch)
    figer(x, 40, deja_coupee=False)
    assert x.role == {'n1': 'active', 'n2': 'active'}
    x.passer(30)
    assert x.role == {'n1': 'passive', 'n2': 'active'} and x.deux_actifs == 0 and x.ecartees == ['n1'] and not x.tenir


def test_machine_reveillee_replication_deja_coupee_choix(monkeypatch):
    """Une écriture a pu être acquittée avant la suspension : aucune copie n'est écartée sans choix."""
    x = deux_copies(monkeypatch)
    assert x.role == {'n1': 'passive', 'n2': 'active'} and x.deux_actifs == 0
    assert not x.ecartees and x.sb['n1'] and x.sb['n2'] and x.tenir == {'n1', 'n2'}
    assert set(x.sb['n1']['kha']['copies']) == {'n1', 'n2'}


def test_courte_pause_le_service_reprend(monkeypatch):
    x = Banc(monkeypatch)
    x.qui = 'n1'
    x.d['n1'].reveil()
    assert 'n1' in x.bloquee and x.role['n1'] == 'active'
    x.passer(2)
    assert not x.bloquee and x.role == {'n1': 'active', 'n2': 'passive'} and not x.d['n1'].figee


def test_reveil_autre_noeud_muet(monkeypatch):
    x = Banc(monkeypatch)
    x.couper('passif', RESEAUX)                                                          # l'autre est mort, les clients répondent : on reprend
    x.passer(20)
    x.qui = 'n1'
    x.d['n1'].reveil()
    x.passer(12)
    assert x.role['n1'] == 'active' and not x.bloquee
    x.qui = 'n1'
    vrai = x.agent
    monkeypatch.setattr(had, 'agent', lambda op, a=None, timeout=0: {'servie': True} if op == 'ha.adresse_servie' and x.qui == 'n1' else vrai(op, a, timeout))
    x.d['n1'].reveil()
    x.passer(12)
    assert x.role['n1'] == 'passive' and x.isoles['n1']                                  # l'adresse répond ailleurs


def deux_copies(monkeypatch):
    x = Banc(monkeypatch)
    figer(x, 40)
    x.passer(30)
    return x


@pytest.mark.parametrize('garde,autre', [('n2', 'n1'), ('n1', 'n2')])
@pytest.mark.parametrize('depuis', ['n1', 'n2'])
def test_choix_de_l_administrateur(monkeypatch, garde, autre, depuis):
    x = deux_copies(monkeypatch)
    x.passer(60)
    assert x.role == {'n1': 'passive', 'n2': 'active'} and not x.ecartees                # rien ne bouge sans choix
    x.qui = depuis
    for n in x.d:
        x.d[n].local = x.status(n)
    x.d[depuis].commande('copie', {'res': 'kha', 'garder': garde})
    x.passer(30)
    assert x.ecartees == [autre] and x.role == {garde: 'active', autre: 'passive'}
    assert not x.sb['n1'] and not x.sb['n2'] and not x.tenir and x.deux_actifs == 0


def test_choix_refuse(monkeypatch):
    x = deux_copies(monkeypatch)
    d = x.d['n1']
    d.local = x.status('n1')
    for a, mot in (({'res': 'khb', 'garder': 'n1'}, 'inconnu'), ({'res': 'kha', 'garder': 'n9'}, 'inconnu')):
        with pytest.raises(ValueError, match=mot):
            d.commande('copie', a)
    d.vu = dict.fromkeys(d.vu, 0.0)
    with pytest.raises(ValueError, match='ne répond pas'):
        d.commande('copie', {'res': 'kha', 'garder': 'n1'})
    d.local = {**d.local, 'sb': {}}
    with pytest.raises(ValueError, match='aucun choix'):
        d.commande('copie', {'res': 'kha', 'garder': 'n1'})
    assert not x.ecartees


def test_autre_noeud_d_une_version_d_avant(monkeypatch):
    """Il n'annonce pas de bilan : ce nœud n'écarte pas sa copie s'il a écrit seul pour des clients, et l'écarte s'il n'a servi personne."""
    x = Banc(monkeypatch)
    x.connait = False
    d = x.d['n1']
    x.battre()
    d.local = {**x.status('n1'), 'since': 5}
    d.local['drbd'].update(cs='StandAlone', seul=True)
    d.pair = {**d.pair, 'role': 'active', 'auto': True}
    d.bilans = {'kha': {'de': 1, 'du': 1, 'a': None, 'clients': 'oui'}}
    assert d.verdict_de('kha') == ('suspendre', True)                                    # promu d'office : c'est lui qui rend, comme avant
    d.bilans['kha']['clients'] = 'non'
    assert d.verdict_de('kha')[0] == 'ecarter'
    d.pair['role'] = 'passive'
    assert d.verdict_de('kha')[0] == 'relier'


# ------------------------------------------------------------------ actif / actif et 3 nœuds
def ops(e):
    return [(o, r) for o, r, _ in had.regles_aa(e)['actions']]


def test_actif_actif_meme_regle_par_ressource():
    m = entree()['moi']
    seul = {'role': 'active', 'disk': 'UpToDate', 'cs': 'StandAlone', 'peer_role': 'Unknown', 'auto': True}
    deux = {'moi': {**m, 'khb': seul}}
    assert ops(entree(**deux, copies={'khb': 'ecarter'})) == [('resolve', 'khb')]
    d = had.regles_aa(entree(**deux, copies={'khb': 'suspendre'}))
    assert [a[:2] for a in d['actions']] == [('departager', 'khb')] and 'Choisir la copie' in d['alerte']
    assert ops(entree(**deux, copies={'khb': 'attendre'})) == []
    assert ops(entree(**deux)) == []                                                     # sans bilan : rien d'écarté d'office
    p = {**seul, 'role': 'passive'}
    assert ops(entree(moi={**m, 'khb': p}, copies={'khb': 'relier'})) == [('reconnect', 'khb')]
    assert ops(entree(moi={**m, 'khb': p}, choix=['khb'])) == []


def test_actif_actif_prise_retenue():
    libre = {'role': 'passive', 'disk': 'UpToDate', 'cs': 'WFConnection', 'peer_role': 'Unknown'}
    e = entree(moi={**entree()['moi'], 'kha': libre}, st_stable=True)
    assert ops(e) == [('promote', 'kha')]
    for sauf in ({'choix': ['kha']}, {'lui_bloque': {'kha': True}}, {'lui_prend': ['kha']}, {'st_ici': 'coupe'}, {'isoles': ['kha'], 'st_stable': False}):
        assert ops({**e, **sauf}) == [], sauf
    assert ops({**e, 'isoles': ['kha']}) == [('promote', 'kha')]                         # stockage revenu et stable


def test_trois_noeuds_l_autre_copie_reste_a_jour_si_aucun_client_servi(monkeypatch):
    monkeypatch.setattr(had, '_ecrire', lambda *a: None)
    d = had.DemonN3.__new__(had.DemonN3)
    d.c = {'node': 'n1', 'nodes': [{'name': n} for n in ('n1', 'n2', 'n3')]}
    d.hb, d.autres, d.bilans = {'n2': {}, 'n3': {}}, {'n2': {}, 'n3': {}}, {}
    d.sauver = lambda: None
    d.memoire = {}
    assert d.partenaire_de('kha') == 'n2'
    d._noter({'kha': {'role': 'Primary', 'pdsk': 'UpToDate'}})
    d._noter({'kha': {'role': 'Primary', 'pdsk': 'DUnknown'}})
    assert d.memoire['kha']['a_jour'] == ['n1', 'n2']
    d.bilans = {'kha': {'clients': 'oui'}}
    d._noter({'kha': {'role': 'Primary', 'pdsk': 'DUnknown'}})
    assert d.memoire['kha']['a_jour'] == ['n1']


def test_ecritures_gelees_ne_comptent_pas(monkeypatch):
    """Actif / actif : sans réponse du témoin ni de l'autre nœud depuis la coupure, aucune écriture n'est acquittée (kstore.fence)."""
    x = Banc(monkeypatch)
    d = x.d['n1']
    d.aa, d.t_vu = True, x.t - 1
    d.vu = dict.fromkeys(d.vu, x.t - 1)
    assert not d.voix('kha', x.t)
    d.t_vu = x.t + 1
    assert d.voix('kha', x.t)


def seul_a_servir(monkeypatch, classe):
    """a sert kha, réplication coupée, réseau de stockage en état ; ni le témoin ni aucun nœud ne répond."""
    h = types.SimpleNamespace(t=1000.0)
    monkeypatch.setattr(bilan, 'time', types.SimpleNamespace(time=lambda: h.t, monotonic=lambda: h.t))
    d = object.__new__(classe)
    d.c, d.aa, d.t_vu, d.vu, d.vus = {'node': 'a', 'peer': 'b', 'iface': 'st0'}, True, 0.0, {'mgmt': 0.0}, {'b': {'mgmt': 0.0}, 'c': {'mgmt': 0.0}}
    x = {'role': 'active', 'drbd': {'cs': 'Connected', 'seul': False}}
    d.local = {'ressources': {'kha': x}}
    d.etat_stockage, d.chemins_de, d.partenaire_de, d.st_mesure = lambda: 'ok', lambda n: {}, lambda r: 'b', h.t
    d.porteuse_st, d.connexions, d.garder_bilans = lambda: (True, 1), lambda: {'kha': x['drbd']['cs']}, lambda: None

    def tour(duree=1.0):
        h.t += duree
        d.st_mesure = h.t
        d.suivre_bilans()
        return d.bilans.get('kha', {}).get('clients')
    tour()
    x['drbd'] = {'cs': 'StandAlone', 'seul': True, 'oos_kib': 5000}
    return d, x, tour


@pytest.mark.parametrize('classe', [had.Demon, had.DemonN3])
def test_autre_noeud_en_maintenance_coupee_les_clients_sont_servis(monkeypatch, classe):
    """kstore.fence rend les écritures sans attendre personne : servies même si le témoin ou le troisième nœud est muet."""
    d, x, tour = seul_a_servir(monkeypatch, classe)
    d.local['pairs_coupes'] = ['b']
    assert tour() == 'oui'
    d.local['pairs_coupes'] = []                        # b sort de maintenance et sert ; a s'arrête, puis revient
    x['role'] = 'passive'
    assert tour() == 'oui'
    moi = {'actif': False, 'bilan': bilan.annonce(d.bilans['kha'], x['drbd']), 'rang': (True, 1, 'a')}
    lui = {'actif': True, 'bilan': {'seul': True, 'clients': 'oui', 'de': 2000}, 'rang': (True, 9, 'b')}
    assert bilan.verdict(moi, lui) == 'suspendre'


@pytest.mark.parametrize('classe', [had.Demon, had.DemonN3])
@pytest.mark.parametrize('reprise,attendu', [('reponse', 'doute'), ('maintenance', 'doute'), ('', 'non')])
def test_ecritures_reprises_juste_avant_l_arret(monkeypatch, classe, reprise, attendu):
    """Écritures gelées (« non »), rendues, puis service arrêté avant le tour suivant : plus aucune preuve."""
    d, x, tour = seul_a_servir(monkeypatch, classe)
    assert tour() == 'non'
    if reprise == 'reponse':
        d.t_vu = d.vus['c']['mgmt'] = 1002.3
    elif reprise == 'maintenance':
        d.local['pairs_coupes'] = ['b']
    x['role'] = 'passive'
    assert tour() == attendu


# ------------------------------------------------------------------ moteur
@pytest.fixture
def moteur(monkeypatch):
    m = types.SimpleNamespace(etat={'role': 'active', 'maintenance': False, 'gen': 3, 'auto': False, 'since': 1}, faits=[], cs='WFConnection', drbd='Primary',
                              bitmap='1122334455667789', rc=0)
    monkeypatch.setattr(ha, 'conf', lambda: {'mode': 'ap', 'node': 'n1', 'peer': 'n2', 'vip': '10.0.30.100', 'prefix': 24, 'iface': 'ens1', 'cluster': 'c',
                                               'disk': '/dev/x', 'port_drbd': 7789})
    monkeypatch.setattr(ha, 'read', lambda p, d=None: __import__('json').dumps(m.etat) if p == ha.STATE else 'boot' if 'boot_id' in p else d)
    monkeypatch.setattr(ha, 'write_atomic', lambda p, t, mode=0: m.etat.clear() or m.etat.update(__import__('json').loads(t)) if p == ha.STATE else None)
    monkeypatch.setattr(ha.os, 'makedirs', lambda *a, **k: None)
    monkeypatch.setattr(ha, 'log', lambda *a: None)
    monkeypatch.setattr(ha, 'status', lambda: {'role': m.etat['role']})
    monkeypatch.setattr(ha, 'drbd', lambda r='kha': {'up': True, 'cs': m.cs, 'role': m.drbd, 'disk': 'UpToDate'})
    monkeypatch.setattr(ha, '_a_vip', lambda c, r='kha': False)
    monkeypatch.setattr(ha, '_vip', lambda on, r='kha': m.faits.append(('vip', on)))
    monkeypatch.setattr(ha, '_arret_service', lambda *a, **k: m.faits.append(('arret',)))
    monkeypatch.setattr(ha, '_forcer_liberation', lambda r: m.faits.append(('force', r)))

    def run(argv, **k):
        m.faits.append(tuple(argv[:2] if argv[0] != 'drbdadm' else argv[1:]))
        if argv[1:2] == ['disconnect']:
            m.cs = 'StandAlone'
        if argv[1:2] == ['secondary']:
            m.drbd = 'Secondary'
        return subprocess.CompletedProcess(argv, m.rc, '', '')
    monkeypatch.setattr(ha, 'run', run)
    from kstore.agent import engine
    monkeypatch.setattr(engine, 'applied', lambda: None)
    return m


def test_isoler_etat_passif_complet_et_garde(moteur):
    ha.isoler('kha', 'kstore-ha')
    f = moteur.faits
    assert f.index(('nft', '-f')) < f.index(('vip', False)) < f.index(('disconnect', 'kha')) < f.index(('arret',)) < f.index(('secondary', 'kha'))
    e = moteur.etat
    assert (e['role'], e['was_active'], e['tenir']) == ('passive', True, ['kha']) and e['isoles']['kha'] and e['arret_s'] >= 0
    assert ha._maint_status(e)['isoles']                                                 # raison affichée et signalée


def test_isoler_arret_qui_traine_force(moteur, monkeypatch):
    essais = []

    def arret(*a, **k):
        essais.append(1)
        if len(essais) == 1:
            raise RuntimeError('target is busy')
    monkeypatch.setattr(ha, '_arret_service', arret)
    ha.isoler('kha')
    assert ('force', 'kha') in moteur.faits and len(essais) == 2 and moteur.etat['role'] == 'passive'
    # même si l'arrêt échoue deux fois : passif, adresse toujours rejetée
    moteur.etat.update(role='active', isoles={})
    moteur.faits.clear()
    monkeypatch.setattr(ha, '_arret_service', lambda *a, **k: (_ for _ in ()).throw(RuntimeError('occupé')))
    with pytest.raises(RuntimeError):
        ha.isoler('kha')
    assert moteur.etat['role'] == 'passive' and moteur.etat['isoles'] and ('nft', 'delete') not in moteur.faits


def test_departager_n_ecarte_rien_et_bloque_la_reprise(moteur):
    ha.departager('kha', {'n1': {'de': 1, 'a': 2, 'clients': 'oui', 'kib': 8, 'x': 'non repris'}, 'n2': {'kib': 4}}, 123, 'a', servir=False)
    assert moteur.etat['sb']['kha'] == {'t': 123, 'copies': {'n1': {'de': 1, 'a': 2, 'clients': 'oui', 'kib': 8}, 'n2': {'kib': 4}}}
    assert not any('--discard-my-data' in f for f in moteur.faits) and moteur.etat['role'] == 'passive'
    ha.reconnect('kha')
    assert ('connect', 'kha') not in moteur.faits
    with pytest.raises(PlanError, match='choisir'):
        ha.promote(force=True)


@pytest.mark.parametrize('garder', [True, False])
def test_garder_ou_ecarter(moteur, garder):
    ha.departager('kha', {}, 1, 'a', servir=False)
    moteur.faits.clear()
    ha.garder_copie('kha', garder, 'a')
    assert (('connect', '--discard-my-data', 'kha') in moteur.faits) is not garder and (('connect', 'kha') in moteur.faits) is garder
    assert not moteur.etat['sb'] and not moteur.etat['tenir']
    moteur.faits.clear()
    ha.garder_copie('kha', garder, 'a')                                                  # rejouable
    assert not moteur.faits


def test_adresse_servie_ailleurs(moteur):
    assert ha.adresse_servie()['servie'] is False
    moteur.rc = 1
    assert ha.adresse_servie()['servie'] is True
    moteur.rc = 2                                                                        # carte absente : aucune preuve
    assert ha.adresse_servie()['servie'] is False


@pytest.mark.parametrize('gi,seul', [('6A1B2C3D4E5F6071:0000000000000000:1:2:1:1:0:0:0:0:0', False), ('6A1B2C3D4E5F6071:6A1B2C3D4E5F6070:1:2:1:1:0:0:0:0:0', True), ('', True)])
def test_ecritures_inconnues_de_l_autre_copie(monkeypatch, gi, seul):
    monkeypatch.setattr(ha, 'run', lambda a, **k: subprocess.CompletedProcess(a, 0, gi.replace(':1:2:', ':1122334455667788:99AABBCCDDEEFF00:'), ''))
    assert ha._ecrit_seul('kha') is seul


def test_alertes_isole_et_choix():
    st = {'enabled': True, 'peer': 'n2', 'role': 'passive', 'drbd': {'up': True, 'cs': 'StandAlone', 'disk': 'UpToDate'}, 'isoles': {'kha': 1}, 'sb': {'kha': {}}}
    p = {x['key']: x for x in alertes.problemes_ha(st, None, 'n1')[0]}
    for k, mot in (('ha:isole:kha', 'mis en passif'), ('ha:copies:kha', 'choisir la copie')):
        assert p[k]['level'] == 'danger' and mot in alertes.titre(p[k]) and '{' not in alertes.titre(p[k], 'en')
