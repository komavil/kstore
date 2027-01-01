# SPDX-License-Identifier: AGPL-3.0-or-later
"""Chaque réseau juge son rôle : deux vrais démons sur un cluster simulé, les 8 combinaisons des trois réseaux × côté en panne × porteuse ×
état de la copie. Jamais deux nœuds actifs ; coupé de tout, ou de la réplication et du stockage, le nœud qui sert se met en passif tout seul."""
import itertools
import subprocess
import threading

import pytest

from kstore import bilan, had, juge
from kstore.agent import alertes, ha

RESEAUX = ('repl', 'mgmt', 'st')
CLIENTS = ['10.0.30.50', '10.0.30.51']


class Banc:
    """Horloge, réseaux, DRBD et moteur simulés ; décisions, mesures et jugement : le vrai code."""

    def __init__(self, mp, copie='UpToDate', porteuse=True, aa=False):
        self.t, self.coupes, self.porteuse, self.clients = 100_000.0, set(), porteuse, True
        self.role, self.disque, self.journal, self.d = {'n1': 'active', 'n2': 'passive'}, {'n1': 'UpToDate', 'n2': copie}, [], {}
        self.garde_adresses, self.maint, self.deux_actifs, self.refus = True, set(), 0, set()
        self.isoles, self.sb, self.tenir, self.seul, self.bloquee, self.ecartees = {'n1': {}, 'n2': {}}, {'n1': {}, 'n2': {}}, set(), set(), set(), []
        self.etait, self.connait, self.gel, self.arret = {'n1': False, 'n2': False}, True, '', 1.0
        mp.setattr(had.time, 'time', lambda: self.t)
        mp.setattr(had.time, 'monotonic', lambda: self.t)
        mp.setattr(had.time, 'sleep', self.dormir)
        mp.setattr(had, '_ecrire', lambda *a: None)
        mp.setattr(had, 'journal', lambda m, *a: self.journal.append((self.qui, m)))
        mp.setattr(had, 'agent', self.agent)
        mp.setattr(juge.Juge, '_garder', lambda s: None)
        mp.setattr(bilan.Bilans, '_poser_bilans', lambda s, t: None)
        mp.setattr(juge.Juge, 'sonder_vip', lambda s, x: self.vip(s.c['node'], x))
        mp.setattr(bilan.Bilans, 'porteuse_st', lambda s: (not (self.porteuse and self.coupe(s.c['node'], 'st')), self.changements[s.c['node']]))
        mp.setattr(bilan.Bilans, 'connexions', lambda s: {'kha': 'Connected' if self.pas_encore_vue else self.cs(s.c['node'])})
        self.qui, self.depuis, self.changements, self.pas_encore_vue = 'n1', {}, {'n1': 1, 'n2': 1}, False
        for n, x in (('n1', 'n2'), ('n2', 'n1')):
            d = had.Demon.__new__(had.Demon)
            d.c = {'node': n, 'peer': x, 'vip': '10.0.30.100', 'prefix': 24, 'port_ha': 7795, 'cluster': 'c'}
            d.vu, d.pair, d.aa = {'repl': 0.0, 'mgmt': 0.0}, {}, aa
            d.st_pair, d.st_sans, d.st_depuis, d.st_ici, d.st_sock = {}, {}, {}, '', None
            d.depart, d.pair_vu_actif, d.annonce, d.perte_depuis, d.alerte, d.cede = self.t - 100, True, 0.0, None, '', False
            d.essais, d.essai_agregat, d.dernier_rejoin, d.verrou, d.pret, d.echecs = {}, 0.0, None, threading.Lock(), {}, {}
            d.t_vu, d.t_info, d.en_cours, d.libre = 0.0, {}, False, 0.0
            d.requete = lambda x, req, timeout=0, cle=None, moi=n: self.requete(moi, x, req)
            d.pair_debout = lambda: False
            self.d[n] = d
        self.lire()
        self.passer(8)

    # réseaux
    def coupe(self, n, k):
        return (n, k) in self.coupes

    def lie(self, k):
        return not self.coupe('n1', k) and not self.coupe('n2', k)

    def vip(self, n, x):
        return self.lie('st')

    def cs(self, n='n1'):
        if n in self.tenir:
            return 'StandAlone'
        return 'Connected' if self.lie('repl') and not self.tenir else 'WFConnection'

    def requete(self, moi, x, req):
        avant, self.qui = self.qui, x
        try:
            return self.d[x].copie_recue({**req, '_n': moi})
        finally:
            self.qui = avant

    def relier(self):
        """Liaison DRBD possible : la copie qui a écrit seule est la source ; les deux : seulement si l'une a été écartée."""
        if self.cs() == 'Connected' and self.cs('n2') == 'Connected':
            if list(self.role.values()) == ['active', 'active']:
                self.tenir = {'n1', 'n2'}               # DRBD refuse deux primaires
                return
            assert len(self.seul) < 2, 'copies divergentes reliées sans choix'
            if self.seul:
                src = next(iter(self.seul))
                dst = 'n2' if src == 'n1' else 'n1'
                assert self.role[dst] != 'active', 'le nœud qui sert serait écrasé'
                self.disque[dst] = self.disque[src] = 'UpToDate'
            self.seul = set()

    # moteur
    def status(self, n):
        autre = 'n2' if n == 'n1' else 'n1'
        lien = not (self.porteuse and self.coupe(n, 'st'))
        return {'sb': self.sb[n], 'isoles': self.isoles[n], 'tenir': ['kha'] if n in self.tenir else [], 'arret_s': self.arret, 'was_active': self.etait[n],
                'since': self.depuis.get(n, 0),
                'role': self.role[n], 'maintenance': n in self.maint, 'state_hash': 'h', 'gen': 1, 'st_ip': f'10.0.30.{n[1]}/24' if self.garde_adresses else '',
                'st_pairs': self.d[n].local.get('st_pairs', {}) if n in self.d and hasattr(self.d[n], 'local') else {}, 'liens': {'st': lien},
                'drbd': {'cs': self.cs(n), 'seul': n in self.seul and self.cs(n) != 'Connected', 'oos_kib': 4 if n in self.seul else 0, 'disk': self.disque[n], 'role': 'Primary' if self.role[n] == 'active' else 'Secondary',
                         'peer_role': ('Primary' if self.role[autre] == 'active' else 'Secondary') if self.cs(n) == 'Connected' else 'Unknown'}}

    def lire(self):
        for n in self.d:
            self.d[n].local = self.status(n)

    def agent(self, op, a=None, timeout=0):
        a, n = a or {}, self.qui
        autre = 'n2' if n == 'n1' else 'n1'
        if op == 'ha.pair_stockage':
            self.d[n].local['st_pairs'] = {a['node']: a['ip']} if a['ip'] else {}
        elif op == 'ha.voisins':
            return {'voisins': CLIENTS, 'ports': [2049], 'essayes': a['ips'], 'repond': [] if self.coupe(n, 'st') or not self.clients else a['ips'][:1]}
        elif op == 'ha.demote':
            if 'demote' in self.refus or (a.get('connecte') and self.cs() != 'Connected'):
                raise RuntimeError('réplication plus connectée')
            self.role[n], self.etait[n] = 'passive', False
        elif op == 'ha.suspendre':
            self.bloquee.add(n)
            return {'hors': self.cs(n) != 'Connected'}
        elif op == 'ha.rendre_adresse':
            assert self.role[n] == 'active'
            self.bloquee.discard(n)
        elif op == 'ha.adresse_servie':
            return {'servie': self.lie('st') and self.role[autre] == 'active' and autre not in self.bloquee}
        elif op == 'ha.isoler':
            assert n in self.bloquee
            self.role[n], self.etait[n], self.isoles[n] = 'passive', True, {'kha': self.t}
            if self.cs(n) != 'Connected':
                self.tenir.add(n)
            self.bloquee.discard(n)
        elif op == 'ha.revenu':
            self.isoles[n], self.sb[n] = {}, {}
            self.tenir.discard(n)
        elif op == 'ha.departager':
            self.sb[n] = {'kha': {'t': a['t'], 'copies': a['copies']}}
            self.tenir.add(n)
            if not a['servir']:
                self.role[n] = 'passive'
        elif op in ('ha.resolve', 'ha.garder_copie'):
            if op == 'ha.resolve' or not a['garder']:
                self.role[n] = 'passive'
                self.ecartees.append(n)
                self.seul.discard(n)
            elif self.role[n] != 'active':
                self.etait[n] = True
            self.sb[n] = {}
            self.tenir.discard(n)
        elif op == 'ha.reconnect':
            assert not self.sb[n]
            self.tenir.discard(n)
        elif op == 'ha.seen_active':
            self.etait[n] = False
        elif op == 'ha.promote':
            if 'promote ' + n in self.refus:
                raise RuntimeError('reprise ratée')
            assert not (self.cs() == 'Connected' and self.role[autre] == 'active'), 'DRBD aurait refusé'
            assert a.get('force') or self.disque[n] == 'UpToDate'
            self.role[n], self.etait[n], self.isoles[n], self.depuis[n] = 'active', False, {}, int(self.t)
            self.bloquee.discard(n)
        elif op == 'ha.perimer':
            assert self.role[n] == 'passive' and self.cs() != 'Connected'
            self.disque[n] = 'Outdated'
        return self.status(n)

    # temps
    def battre(self):
        for n, x in (('n1', 'n2'), ('n2', 'n1')):
            s, l = self.d[n], self.status(n)
            m = {'role': l['role'], 'maint': l['maintenance'], 'cede': s.cede, 'disk': l['drbd']['disk'], 'cs': l['drbd']['cs'], 'hash': 'h', 'st_ip': l['st_ip'],
                 'liens': l['liens'], 'caps': had.CAPACITES, 'was_active': l['was_active'], 'since': l['since'], 'gen': 1, 'conns': [[c, 1, 2049] for c in CLIENTS] if l['role'] == 'active' else [],
                 **s.annonce_juge(), **s.annonce_bilans()}
            if not self.connait:                 # version d'avant
                m['caps'] = [k for k in had.CAPACITES if k != bilan.CAP]
            if n == self.gel:
                continue
            d = self.d[x]
            for k in list(d.vu):
                if self.lie(k) and x != self.gel:
                    d.pair, d.vu[k] = m, self.t
                    d.pair_vu_actif = d.pair_vu_actif or m['role'] == 'active'

    def tour(self, n):
        if n == self.gel:
            return
        avant, self.qui = self.qui, n
        s = self.d[n]
        s.local = {**self.status(n), 'st_pairs': s.local.get('st_pairs') or {}}
        s.suivre_stockage()
        s.mesurer_juge(self.agent)
        s.suivre_bilans()
        try:
            s.decider()
        except RuntimeError:            # comme la boucle du démon : au journal, tour suivant
            pass
        self.qui = avant

    def dormir(self, s):
        """Un nœud attend pendant une bascule : l'autre continue de vivre."""
        self.t += s
        self.battre()
        self.tour('n2' if self.qui == 'n1' else 'n1')

    def passer(self, s):
        for _ in range(s):
            self.t += 1
            self.seul |= {n for n, r in self.role.items() if r == 'active' and self.cs(n) != 'Connected' and n != self.gel}
            self.relier()
            self.battre()
            for n in ('n1', 'n2'):
                self.tour(n)
            self.deux_actifs += [r for n, r in self.role.items() if n not in self.bloquee and n != self.gel] == ['active', 'active']

    def couper(self, cote, reseaux):
        self.coupes = {(n, k) for n in {'actif': ['n1'], 'passif': ['n2'], 'deux': ['n1', 'n2']}[cote] for k in reseaux}
        self.changer_porteuse()
        if {'repl', 'st'} <= set(reseaux):      # DRBD met 1 à 3 s à voir la perte ; la porteuse, elle, tombe tout de suite
            self.pas_encore_vue = True
            for d in self.d.values():
                d.relever_liaisons()
            self.pas_encore_vue = False

    def changer_porteuse(self):
        if self.porteuse:
            for n in {n for n, k in self.coupes if k == 'st'}:
                self.changements[n] += 1


TOUT = [(c, r, d, p) for i in range(4) for r in itertools.combinations(RESEAUX, i) for c in ('actif', 'passif', 'deux')
        for d in ('UpToDate', 'Inconsistent') for p in (True, False)]


@pytest.mark.parametrize('cote,reseaux,copie,porteuse', TOUT, ids=lambda x: '+'.join(x) if isinstance(x, tuple) else str(x))
def test_table_complete(monkeypatch, cote, reseaux, copie, porteuse):
    b = Banc(monkeypatch, copie, porteuse)
    assert b.role == {'n1': 'active', 'n2': 'passive'} and not b.deux_actifs
    b.couper(cote, reseaux)
    b.passer(60)
    coupes = set(reseaux)
    assert b.deux_actifs == 0
    isole = {'repl', 'st'} <= coupes and cote in ('actif', 'deux')                   # réplication et stockage coupés : passif tout seul
    prend = 'st' in coupes and cote == 'actif' and copie == 'UpToDate'               # l'autre y est, et sa copie est à jour
    if isole and not porteuse and 'mgmt' not in coupes:
        prend = False               # A annonce qu'il a pu confirmer des écritures sans B : B ne sert pas une copie qui ne les a pas, A reprend ensuite
    assert b.role == {'n1': 'passive' if isole or prend else 'active', 'n2': 'active' if prend else 'passive'}
    assert bool(b.isoles['n1']) is isole and not b.isoles['n2']
    assert (b.disque['n2'] == 'Outdated') is ('repl' in coupes and copie == 'UpToDate' and not isole and coupes != set(RESEAUX))
    if coupes == set(RESEAUX):
        assert (b.d['n2'].alerte == had.MSG_ISOLE) is (cote != 'actif' and copie == 'UpToDate')
    elif not isole:
        dit = b.d['n2' if prend else 'n1'].etat_juge()['noeuds']['n1' if prend else 'n2']
        attendu = '' if 'st' not in coupes else 'deux' if cote == 'deux' else 'passif' if prend or cote == 'passif' else 'copie'
        assert (dit['jugement'], dit['noeud']) == (attendu, 'n1' if prend else 'n2' if attendu == 'passif' else 'n1')
    b.coupes = set()
    b.passer(400)
    if prend and isole and not porteuse:
        # coupure sans perte de porteuse (switch en panne) : des clients ont pu recevoir des confirmations entre les deux pertes, rien n'est jeté
        assert not b.ecartees and b.sb['n1'] and b.sb['n2'] and b.role == {'n1': 'passive', 'n2': 'active'} and b.deux_actifs == 0
        return
    # pas de retour d'office ; personne n'a pris : celui qui servait reprend seul ; aucune copie qui a servi des clients n'est écartée
    assert b.role == ({'n1': 'passive', 'n2': 'active'} if prend else {'n1': 'active', 'n2': 'passive'}) and b.deux_actifs == 0
    assert 'n1' not in b.ecartees or prend and isole
    assert 'n2' not in b.ecartees and not any(b.sb.values()) and not b.tenir and not any(b.isoles.values())
    assert all(x['jugement'] == '' for d in b.d.values() for x in d.etat_juge()['noeuds'].values())


def test_ordre_l_actif_rend_avant_que_l_autre_prenne_et_delai(monkeypatch):
    b = Banc(monkeypatch)
    faits, vrai = [], b.agent

    def agent(op, a=None, timeout=0):
        if op in ('ha.demote', 'ha.promote'):
            faits.append((b.t, b.qui, op, dict(b.role)))
        return vrai(op, a, timeout)
    monkeypatch.setattr(had, 'agent', agent)
    b.couper('actif', ('st',))
    t0 = b.t
    b.passer(30)
    assert [(n, op) for _, n, op, _ in faits] == [('n1', 'ha.demote'), ('n2', 'ha.promote')]
    assert faits[1][3] == {'n1': 'passive', 'n2': 'passive'} and faits[1][0] - t0 <= 15


def test_replication_coupee_puis_actif_mort(monkeypatch):
    """La copie en retard ne sert jamais d'office, même si l'actif tombe ensuite."""
    b = Banc(monkeypatch)
    b.couper('actif', ('repl',))
    b.passer(10)
    b.couper('actif', RESEAUX)
    b.passer(60)
    assert b.role['n2'] == 'passive' and b.disque['n2'] == 'Outdated'


def test_adresse_du_cluster_repond_encore(monkeypatch):
    b = Banc(monkeypatch)
    monkeypatch.setattr(b, 'vip', lambda n, x: True)
    b.couper('actif', ('st',))
    b.passer(60)
    assert b.role['n1'] == 'active'


@pytest.mark.parametrize('cas', ['aucun_voisin', 'chacun_voit_du_monde', 'sans_adresse_propre', 'maintenance'])
def test_cause_indecise_pas_de_bascule(monkeypatch, cas):
    b = Banc(monkeypatch, porteuse=False)
    b.couper('actif', ('st',))
    if cas == 'aucun_voisin':
        b.clients = False
        for d in b.d.values():
            monkeypatch.setattr(d, 'candidats', lambda: [])
    elif cas == 'chacun_voit_du_monde':
        monkeypatch.setattr(b, 'coupe', lambda n, k: False)
        monkeypatch.setattr(b, 'lie', lambda k: k != 'st')
    elif cas == 'sans_adresse_propre':
        b.garde_adresses, b.porteuse = False, True
        b.passer(3)
    else:
        b.maint.add('n2')
    b.passer(60)
    assert b.role == {'n1': 'active', 'n2': 'passive'}
    if cas != 'maintenance':
        assert b.d['n1'].etat_juge()['noeuds']['n2']['jugement'] == 'indecis'


def test_va_et_vient_borne(monkeypatch):
    b = Banc(monkeypatch)
    changements, avant = [], dict(b.role)
    for i in range(1500):
        n = next((k for k, r in b.role.items() if r == 'active'), None)
        b.coupes = {(n, 'st')} if n and i % 20 > 3 else set()          # le nœud qui sert perd sans cesse son réseau
        b.passer(1)
        if b.role != avant:
            changements.append(b.t)
            avant = dict(b.role)
    assert len(changements) <= juge.MAXI * 2 and b.deux_actifs == 0      # ceder() dort dans un tour : un changement vu par bascule au moins
    assert len(b.d['n1'].st_bascules['kha']) == len(b.d['n2'].st_bascules['kha']) == juge.MAXI
    b.coupes = {(next(k for k, r in b.role.items() if r == 'active'), 'st')}
    b.passer(30)
    assert 'limite' in {x['jugement'] for d in b.d.values() for x in d.etat_juge()['noeuds'].values()}


def test_l_autre_ne_reprend_pas_le_noeud_garde_le_service(monkeypatch):
    b = Banc(monkeypatch)
    b.refus = {'promote n2'}
    b.couper('actif', ('st',))
    b.passer(20)
    assert b.role['n1'] == 'active' and b.deux_actifs == 0
    b = Banc(monkeypatch)
    b.refus = {'demote'}
    b.couper('actif', ('st',))
    b.passer(20)
    assert b.role == {'n1': 'active', 'n2': 'passive'}


def test_releve_impossible_n_empeche_pas_la_prise(monkeypatch):
    b = Banc(monkeypatch)
    for d in b.d.values():
        monkeypatch.setattr(d, 'mesurer_juge', lambda agent: None)
    b.couper('actif', RESEAUX)
    b.passer(had.DEAD_AP + had.ATTENTE_MESURE + 8)
    assert b.role['n2'] == 'active'


@pytest.mark.parametrize('sert,autre,vu,vip,chemin,v', [
    ('ok', 'ok', True, None, True, ''), ('coupe', 'ok', True, None, True, ''), ('coupe', 'ok', False, None, True, 'bascule'), ('muet', 'ok', False, False, True, 'bascule'),
    ('muet', 'ok', False, True, True, ''), ('coupe', 'indecis', False, None, True, 'indecis'), ('indecis', 'ok', False, None, True, 'indecis'),
    ('ok', 'muet', False, None, True, 'passif'), ('muet', 'coupe', False, None, True, 'deux'), ('coupe', None, False, None, True, ''), ('mesure', 'ok', False, None, True, ''),
    ('indecis', 'indecis', False, None, False, ''), ('coupe', 'ok', False, None, False, 'indecis'), ('indecis', 'coupe', False, None, False, 'passif')])
def test_juger(sert, autre, vu, vip, chemin, v):
    assert juge.juger(sert, autre, vu, vip, chemin) == v


# ------------------------------------------------------------------ actif / actif et 3 nœuds : règles par ressource
def entree(**k):
    r = {'role': 'active', 'disk': 'UpToDate', 'cs': 'Connected', 'peer_role': 'Secondary'}
    e = {'node': 'n1', 'peer': 'n2', 'ressources': ['kha', 'khb'], 'pref': {'kha': 'n1', 'khb': 'n2'}, 'moi': {'kha': dict(r), 'khb': {**r, 'role': 'passive', 'peer_role': 'Primary'}},
         'maint': False, 'pair_vivant': True, 'hash': 'h', 'temoin_ok': True, 'temoin_pair': 0, 'temoin_depuis': 100, 'demarre': True, 'pret': {}, 'pair_coupe': False,
         'pair': {'hash': 'h', 'res': {'kha': {'role': 'passive', 'disk': 'UpToDate'}, 'khb': {'role': 'active', 'disk': 'UpToDate'}}},
         'st_ici': 'ok', 'st_pair': 'ok', 'st_v': '', 'st_permise': {'kha': True, 'khb': True}, 'st_retour': {}, 'st_recent': {}}
    e.update(k)
    return e


def ops(e):
    return [(op, r) for op, r, _ in had.regles_aa(e)['actions']]


def test_actif_actif_ressource_rendue_puis_prise_puis_gardee():
    assert ops(entree()) == []
    e = entree(st_ici='coupe', st_v='bascule')
    assert ops(e) == [('ceder', 'kha')]
    for sauf in ({'st_permise': {}}, {'maint': True}, {'moi': {**e['moi'], 'kha': {**e['moi']['kha'], 'cs': 'WFConnection'}}}):
        assert ('ceder', 'kha') not in ops({**e, **sauf})
    libre = {**e['moi'], 'kha': {'role': 'passive', 'disk': 'UpToDate', 'cs': 'Connected', 'peer_role': 'Secondary'}}
    assert ops({**e, 'moi': libre, 'st_v': '', 'st_recent': {'kha': True}}) == []                      # pas reprise par le nœud coupé, pourtant préféré
    n2 = entree(node='n2', peer='n1', st_pair='coupe', moi={'kha': libre['kha'], 'khb': e['moi']['kha']},
                pair={'hash': 'h', 'res': {'kha': {'role': 'passive', 'disk': 'UpToDate'}, 'khb': {'role': 'passive', 'disk': 'UpToDate'}}})
    assert ops(n2) == [('promote', 'kha')]
    n2['moi'] = {'kha': dict(e['moi']['kha']), 'khb': dict(e['moi']['kha'])}
    n2['pret'] = {'kha': 1000}
    assert ops(n2) == []                                                                               # stockage de n1 toujours coupé : pas de retour
    assert ops({**n2, 'st_pair': 'ok', 'st_retour': {'kha': False}}) == [] and ops({**n2, 'st_pair': 'ok'}) == [('demote', 'kha')]


def test_majorite_inchangee_mais_pas_par_un_noeud_coupe():
    mort = {'pair_vivant': False, 'temoin_pair': 60, 'moi': {'kha': entree()['moi']['kha'], 'khb': {'role': 'passive', 'disk': 'UpToDate', 'cs': 'WFConnection'}}}
    assert ops(entree(**mort)) == [('promote_auto', 'khb')] and ops(entree(**mort, st_ici='indecis')) == [('promote_auto', 'khb')]
    d = had.regles_aa(entree(**mort, st_ici='muet'))
    assert d['actions'] == [] and 'coupé du réseau de stockage' in d['alerte']
    assert ops(entree(**{**mort, 'temoin_ok': False})) == [('isoler', 'kha')]                          # minoritaire
    e = {**entree(st_ici='coupe', st_v='bascule'), 'ressources': ['kha'], 'temoin_nom': 'n3', 'temoin_res': {}}
    assert [(op, r) for op, r, _ in had.regles_n3(e)['actions']] == [('ceder', 'kha')]


def test_pair_sans_ce_jugement_rien_ne_change():
    e = entree(st_pair=None)
    for k in [k for k in e if k.startswith('st_')]:
        e.pop(k)
    assert ops(e) == []


# ------------------------------------------------------------------ moteur
@pytest.fixture
def moteur(monkeypatch):
    lances = []
    monkeypatch.setattr(ha, 'conf', lambda: {'mode': 'ap', 'node': 'n1', 'peer': 'n2', 'vip': '10.0.30.100', 'iface': 'ens1'})
    monkeypatch.setattr(ha, '_adresses', lambda i: ['10.0.30.1/24'])
    monkeypatch.setattr(ha, 'status', lambda: {})
    monkeypatch.setattr(ha, 'log', lambda *a: None)
    from kstore.agent import engine
    from kstore.schema import DesiredState
    monkeypatch.setattr(engine, 'applied', lambda: DesiredState.model_validate({}))
    voisins = '[{"dst":"10.0.30.50","lladdr":"aa","state":["STALE"]},{"dst":"10.0.30.9","state":["FAILED"]},{"dst":"10.0.30.8","lladdr":"b","state":["PERMANENT"]}]'
    monkeypatch.setattr(ha, 'run', lambda a, **k: lances.append(a) or subprocess.CompletedProcess(a, 0, voisins, ''))
    return lances


def test_voisins_interroges_par_arp(moteur, monkeypatch):
    faits = []

    class P:
        def __init__(self, a, **k):
            faits.append(a)
            self.rc = 0 if a[-1] == '10.0.30.50' else 1

        def wait(self, t):
            return self.rc
    monkeypatch.setattr(ha.subprocess, 'Popen', P)
    r = ha.voisins(['10.0.30.50', '10.0.30.1', '10.9.9.9', 'x; reboot', 'fd00::1', '10.0.30.51'])
    assert r == {'voisins': ['10.0.30.50'], 'ports': [], 'essayes': ['10.0.30.50', '10.0.30.51'], 'repond': ['10.0.30.50']}
    assert faits[0] == ['arping', '-q', '-f', '-c', '2', '-w', '1', '-I', 'ens1', '-s', '10.0.30.1', '10.0.30.50']
    assert ha.voisins([])['essayes'] == []


@pytest.mark.parametrize('d,fait', [({'role': 'Secondary', 'cs': 'WFConnection', 'disk': 'UpToDate'}, True), ({'role': 'Primary', 'cs': 'WFConnection', 'disk': 'UpToDate'}, False),
                                    ({'role': 'Secondary', 'cs': 'Connected', 'disk': 'UpToDate'}, False), ({'role': 'Secondary', 'cs': 'StandAlone', 'disk': 'Outdated'}, False)])
def test_copie_marquee_en_retard(moteur, monkeypatch, d, fait):
    monkeypatch.setattr(ha, 'drbd', lambda r=None: d)
    monkeypatch.setattr(ha, 'ressources', lambda: ['kha'])
    ha.perimer('kha')
    assert moteur == ([['drbdadm', 'outdate', 'kha']] if fait else [])


def test_alertes_nommees():
    st = {'enabled': True, 'peer': 'n2', 'ressources': {}, 'drbd': {'up': True, 'cs': 'WFConnection', 'disk': 'Outdated'}, 'role': 'passive'}
    for j, mot in (('passif', 'ne peut plus prendre'), ('deux', 'sur les deux nœuds'), ('indecis', 'cause indécise'), ('copie', 'pas à jour'), ('limite', 'trop de bascules')):
        b = ha.bascule_auto(st, {'peer_alive': True, 'stockage': {'noeuds': {'n2': {'jugement': j, 'noeud': 'n1'}}}})
        assert b['stockage'] == {'n2': [j, 'n1']}
        p = next(x for x in alertes.problemes_ha({**st, 'bascule': b}, None, 'n2')[0] if x['key'].startswith('ha:stockage'))
        assert p['key'] == f'ha:stockage:{j}' and p['level'] == ('warn' if j == 'passif' else 'danger')
        assert mot in alertes.titre(p) and alertes.titre(p, 'en') and '{' not in alertes.titre(p, 'en')
    p, _ = alertes.problemes_ha(st, None, 'n2')
    assert any("n'est plus à jour" in alertes.titre(x) for x in p)
