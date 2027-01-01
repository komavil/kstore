# SPDX-License-Identifier: AGPL-3.0-or-later
"""Nœud remis à un ancien snapshot : vu par les autres, arrêté, copie refaite en entier ou choix demandé (kstore/recul.py)."""
import json

import pytest

from kstore import had, recul
from kstore.agent import alertes, ha
from kstore.agent.plan import PlanError

from test_juge_stockage import RESEAUX, Banc


def c(i, n, *ids):
    return {'id': i, 'n': n, 'ids': list(ids)}


def test_regles_pures():
    assert not recul.recule(c('a', 5), None) and not recul.recule(None, c('a', 5))
    assert not recul.recule(c('a', 5), c('a', 5)) and not recul.recule(c('a', 6), c('a', 5))           # panne simple : jamais en arrière
    assert recul.recule(c('a', 4), c('a', 5)) and recul.recule(c('a', 99), c('b', 1, 'a'))
    assert not recul.recule(c('z', 1), c('b', 9, 'a'))                                                  # nœud réinstallé
    v = recul.retenir(None, c('a', 7))
    assert recul.retenir(v, c('a', 3)) == v                                                             # la mémoire ne recule pas
    assert recul.retenir(v, c('b', 1)) == c('b', 1, 'a')
    assert len(recul.retenir(c('x', 1, *'abcdefgh'), c('y', 1))['ids']) == recul.ANCIENS


@pytest.mark.parametrize('actif,seul,hors,disque,vivant,attendu', [
    (True, False, False, 'UpToDate', True, 'arreter'), (True, True, True, None, False, 'arreter'),
    (False, False, True, 'UpToDate', True, 'refaire'), (False, False, True, 'Consistent', True, 'refaire'),
    (False, True, True, 'UpToDate', True, 'choix'), (False, False, True, 'Outdated', True, 'choix'), (False, False, True, 'Inconsistent', True, 'choix'),
    (False, False, True, 'UpToDate', False, 'attendre'), (False, False, True, None, True, 'attendre')])
def test_geste(actif, seul, hors, disque, vivant, attendu):
    assert recul.geste(actif, seul, hors, disque, vivant) == attendu


class Neuf(Banc):
    """Le banc simulé, plus les compteurs : n1 et n2 comptent, se retiennent, et le moteur note le recul."""
    def __init__(self, mp):
        self.recul, self.entier, self.refaites, self.choix, self.copie = {'n1': {}, 'n2': {}}, {'n1': [], 'n2': []}, [], [], {}
        mp.setattr(recul, '_poser', lambda f, d: True)
        super().__init__(mp)
        for i, d in enumerate(self.d.values()):
            d.verrou_compteur, d.compteur, d.compteurs_vus = had.threading.Lock(), {'id': f'id{i}', 'n': 100}, {}
        self.passer(3)

    def status(self, n):
        return dict(super().status(n), recul=self.recul[n], entier=self.entier[n], refaites=['kha'] if n in self.copie else [])

    def agent(self, op, a=None, timeout=0):
        n = self.qui
        if op == 'ha.recul':
            self.recul[n] = {'kha': {'relie': 'kha' in a['relies']}}
            self.tenir.add(n)
            return self.status(n)
        if op == 'ha.recul_fini':
            self.copie.pop(n, None)
            self.recul[n], self.entier[n] = {}, ['kha'] if a.get('entier') else []
            return self.status(n)
        if op == 'ha.refaire':
            assert self.role[n] != 'active'
            self.refaites.append(n)
            self.recul[n], self.disque[n], self.copie[n] = {}, 'Inconsistent', self.t
            self.tenir.discard(n)
            return self.status(n)
        if op == 'ha.promote':
            assert not self.recul[n] or a.get('force'), 'copie ancienne servie'
        if op == 'ha.garder_copie':
            self.choix.append((n, a['garder'], a['entier']))
            self.entier[n] = []
        return super().agent(op, a, timeout)

    def battre(self):
        super().battre()
        for n, x in (('n1', 'n2'), ('n2', 'n1')):
            s, d = self.d[n], self.d[x]
            if getattr(s, 'compteur', None) and self.t in d.vu.values():
                m = {**d.pair, **s.annonce_recul(), **s.annonce_bilans(), 'disk': s.disque_annonce(d.pair.get('disk'))}
                d.noter_compteur(n, m)
                d.pair = m

    def tour(self, n):
        s = self.d[n]
        if self.copie.get(n, self.t) + 20 <= self.t:            # copie refaite en 20 s
            self.disque[n] = 'UpToDate'
        if getattr(s, 'compteur', None):
            s.compteur = dict(s.compteur, n=s.compteur['n'] + 1)
            avant, self.qui = self.qui, n
            s.local = {**self.status(n), 'st_pairs': s.local.get('st_pairs') or {}}
            try:
                if s.suivre_recul():
                    return
            finally:
                self.qui = avant
        super().tour(n)


def test_passif_remis_a_un_snapshot_est_refait_en_entier(monkeypatch):
    b = Neuf(monkeypatch)
    b.d['n2'].compteur = {'id': 'id1', 'n': 60}
    b.passer(40)
    assert b.refaites == ['n2'] and b.role == {'n1': 'active', 'n2': 'passive'} and not any(b.sb.values()) and not b.recul['n2']
    assert b.d['n2'].compteur['id'] != 'id1' and b.d['n1'].compteurs_vus['n2']['ids'] == ['id1']
    b.d['n2'].compteur = {'id': 'id1', 'n': 60}                 # même snapshot, une seconde fois
    b.passer(20)
    assert b.refaites == ['n2', 'n2']


def test_actif_coupe_puis_remis_a_un_snapshot(monkeypatch):
    """L'actif tombe, l'autre prend, puis il revient avec ses anciens disques : il ne reprend rien avant d'être refait."""
    b = Neuf(monkeypatch)
    b.couper('actif', RESEAUX)
    b.passer(60)
    assert b.role == {'n1': 'passive', 'n2': 'active'}
    b.coupes, b.seul, b.tenir, b.isoles['n1'] = set(), {'n2'}, set(), {}
    b.d['n1'].compteur = {'id': 'id0', 'n': 50}
    b.passer(60)
    assert b.refaites == ['n1'] and b.role == {'n1': 'passive', 'n2': 'active'} and 'n2' not in b.ecartees


def test_actif_repris_en_marche_a_un_snapshot_memoire(monkeypatch):
    """Snapshot avec la mémoire : le nœud se croit toujours actif, copies reliées. Il rend le service, l'autre le prend pendant la copie."""
    b = Neuf(monkeypatch)
    b.d['n1'].compteur = {'id': 'id0', 'n': 50}
    b.passer(6)
    assert b.role == {'n1': 'passive', 'n2': 'active'} and b.refaites == ['n1'] and b.disque['n1'] == 'Inconsistent'
    b.passer(60)
    assert b.role == {'n1': 'passive', 'n2': 'active'} and b.refaites == ['n1'] and not b.copie and not any(b.sb.values()) and b.deux_actifs == 0


def test_ancien_noeud_ne_sert_pas_si_l_autre_tombe(monkeypatch):
    b = Neuf(monkeypatch)
    monkeypatch.setattr(recul, 'geste', lambda *a: 'attendre')
    b.d['n2'].compteur = {'id': 'id1', 'n': 60}
    b.passer(3)
    assert b.recul['n2'] and b.d['n2'].alerte == recul.MSG and b.d['n1'].pair['disk'] == 'Outdated'
    b.gel = 'n1'
    b.passer(60)
    assert b.role['n2'] == 'passive'


def test_panne_simple_rien_n_est_refait(monkeypatch):
    b = Neuf(monkeypatch)
    b.couper('actif', RESEAUX)
    b.passer(60)
    b.coupes = set()
    b.passer(60)
    assert not b.refaites and not any(b.recul.values())


def test_servi_seul_avant_le_retour_de_l_autre(monkeypatch):
    """Revenu en arrière sans personne pour le dire, il sert seul ; l'autre revient : le service continue, et un administrateur choisit."""
    b = Neuf(monkeypatch)
    b.d['n1'].compteur, b.d['n1'].compteurs_vus = {'id': 'id0', 'n': 50}, {}
    b.d['n1'].vu = dict.fromkeys(b.d['n1'].vu, 0.0)
    b.tenir, b.seul = {'n1'}, {'n1'}
    b.d['n1'].local = b.status('n1')
    b.passer(30)
    assert b.role == {'n1': 'active', 'n2': 'passive'} and b.sb['n1'] and b.sb['n2'] and not b.refaites and not b.ecartees
    b.d['n1'].choisir_copie('kha', 'n2')
    assert sorted(b.choix) == [('n1', False, True), ('n2', True, True)]            # copie écartée refaite en entier
    b.passer(30)
    assert not any(b.sb.values()) and not any(b.entier.values())


# ------------------------------------------------------------------ compteur sur disque
def test_annonce_seulement_ce_qui_est_ecrit(monkeypatch, tmp_path):
    monkeypatch.setattr(recul, 'MOI', str(tmp_path / 'm'))
    monkeypatch.setattr(recul, 'AUTRES', str(tmp_path / 'a'))
    d = had.Demon.__new__(had.Demon)
    monkeypatch.setattr(d, 'sur_cle', lambda: False, raising=False)
    d.lire_compteurs()
    un = dict(d.compteur)
    assert json.loads((tmp_path / 'm').read_text()) == un

    class Fin(Exception):
        pass
    tours = iter([0, 0])

    def dormir(s):
        if next(tours, None) is None:
            raise Fin
    monkeypatch.setattr(recul.time, 'sleep', dormir)
    d.compteurs_vus = {'n2': c('x', 3)}
    with pytest.raises(Fin):
        d.compter()
    assert d.compteur == {'id': un['id'], 'n': un['n'] + 2} == json.loads((tmp_path / 'm').read_text())
    assert json.loads((tmp_path / 'a').read_text())['n2']['n'] == 3
    monkeypatch.setattr(recul, '_poser', lambda *a: False)                   # disque plein ou en lecture seule : numéro inchangé
    tours = iter([0])
    with pytest.raises(Fin):
        d.compter()
    assert d.compteur['n'] == un['n'] + 2
    e = had.Demon.__new__(had.Demon)
    monkeypatch.setattr(e, 'sur_cle', lambda: True, raising=False)
    e.lire_compteurs()
    assert e.compteur is None and e.compteurs_vus['n2']['n'] == 3


# ------------------------------------------------------------------ moteur
@pytest.fixture
def moteur(monkeypatch):
    m = type('M', (), {'st': {'role': 'passive', 'maintenance': False}, 'd': {'up': True, 'cs': 'WFConnection', 'role': 'Secondary', 'disk': 'UpToDate'}, 'cmds': [], 'al': []})()

    def run(a, **k):
        m.cmds.append(' '.join(a))
        if a[1] == 'disconnect':
            m.d['cs'] = 'StandAlone'
    monkeypatch.setattr(ha, 'run', run)
    monkeypatch.setattr(ha, 'log', lambda *a: None)
    monkeypatch.setattr(ha, 'state', lambda: m.st)
    monkeypatch.setattr(ha, '_save_state_brut', lambda **k: m.st.update(k))
    monkeypatch.setattr(ha, 'drbd', lambda r='kha': m.d)
    monkeypatch.setattr(ha, 'ressources', lambda *a: ['kha'])
    monkeypatch.setattr(ha, 'multi', lambda *a: False)
    monkeypatch.setattr(ha, 'conf', lambda: {'node': 'n1'})
    monkeypatch.setattr(ha, 'enabled', lambda: True)
    monkeypatch.setattr(ha, '_refus_coupe', lambda s: None)
    monkeypatch.setattr(ha, 'status', lambda: m.st)
    monkeypatch.setattr(alertes, 'signaler', lambda k, *a: m.al.append('+' + k))
    monkeypatch.setattr(alertes, 'lever', lambda k: m.al.append('-' + k))
    return m


def test_moteur_arrete_la_replication_puis_refait_tout(moteur):
    ha.recul_note([], 'a')
    assert moteur.st['recul'] and moteur.cmds == ['drbdadm disconnect kha'] and moteur.al == ['+ha-recul']
    ha.reconnect('kha')
    assert len(moteur.cmds) == 1                                             # aucune autre voie ne relie la copie ancienne
    ha.refaire('kha', 'a')
    assert moteur.cmds[1:] == ['drbdadm disconnect kha', 'drbdadm invalidate kha', 'drbdadm connect --discard-my-data kha'] and not moteur.st['recul'] and moteur.al == ['+ha-recul']
    ha.refaire('kha', 'a')
    assert len(moteur.cmds) == 4                                             # rejouable
    ha.recul_fini('kha')                                                     # copie finie
    assert not moteur.st['refaites'] and moteur.al[-1] == '-ha-recul'


def test_moteur_ne_sert_pas_une_copie_ancienne(moteur):
    ha.recul_note([], 'a')
    with pytest.raises(PlanError, match='copie ancienne'):
        ha._promote(True, False, 'a')
    moteur.d['role'] = 'Primary'
    with pytest.raises(PlanError, match='servie par ce nœud'):
        ha.refaire('kha', 'a')
    assert not [x for x in moteur.cmds if 'invalidate' in x or 'primary' in x]


def test_moteur_service_force_puis_choix(moteur):
    """Forcé par un administrateur : réplication tenue arrêtée, et la copie écartée au retour de l'autre nœud est refaite en entier."""
    ha.recul_note([], 'a')
    ha._refus_recul(moteur.st, 'kha', True)
    assert moteur.st['entier'] == ['kha'] and moteur.st['sb']['kha'] and not moteur.st['recul'] and moteur.d['cs'] == 'StandAlone'
    ha.garder_copie('kha', False, 'a')
    assert 'drbdadm invalidate kha' in moteur.cmds and moteur.st['entier'] == [] and not moteur.st['sb']


def test_moteur_copie_de_l_autre_ecartee_en_entier(moteur):
    moteur.st['sb'] = {'kha': {}}
    ha.garder_copie('kha', False, 'a', entier=True)
    assert 'drbdadm invalidate kha' in moteur.cmds
    moteur.cmds.clear()
    moteur.st['sb'] = {'kha': {}}
    ha.garder_copie('kha', False, 'a')                                       # deux copies divergentes ordinaires : DRBD sait ce qui diffère
    assert not [x for x in moteur.cmds if 'invalidate' in x]


def test_moteur_autre_noeud_jamais_entendu(moteur):
    ha._tenir_inconnu('kha', moteur.d, False)
    assert not moteur.cmds
    ha._tenir_inconnu('kha', moteur.d, True)
    assert moteur.cmds == ['drbdadm disconnect kha']


# ------------------------------------------------------------------ actif / actif et trois nœuds
@pytest.mark.parametrize('classe', [had.Demon, had.DemonN3])
def test_plusieurs_ressources(monkeypatch, classe):
    """Deux ressources sur ce nœud : celle qu'il sert est rendue, l'autre refaite. À trois nœuds, celui qui ne porte rien en commun le voit aussi."""
    d = classe.__new__(classe)
    noms = ['n1', 'n2', 'n3']
    d.c = {'node': 'n1', 'peer': 'n2', 'nodes': [{'name': n} for n in noms]}
    d.aa, d.alerte, d.autres = True, '', dict.fromkeys(noms[1:], {})
    x = {'role': 'active', 'drbd': {'cs': 'Connected', 'seul': False, 'disk': 'UpToDate'}}
    y = {'role': 'passive', 'drbd': {'cs': 'Connected', 'seul': False, 'disk': 'UpToDate'}}
    autres = ['khb'] if classe is had.Demon else ['khc']
    d.local = {'ressources': {'kha': x, autres[0]: y}}
    temoin = 'n2' if classe is had.Demon else ('n3')
    res = {r: {'role': 'passive', 'disk': 'UpToDate'} for r in ('kha', *autres)}
    d.hb = {n: {'res': res, 'cpt_vus': {'n1': c('a', 90)} if n == temoin else {}} for n in noms[1:]}
    d.pair = d.hb['n2']
    monkeypatch.setattr(d, 'vivant_de', lambda n: True, raising=False)
    monkeypatch.setattr(d, 'nouveau_compteur', lambda: faits.append('neuf'), raising=False)
    monkeypatch.setattr(had, 'journal', lambda *a: None)
    d.compteur, faits = {'id': 'a', 'n': 40}, []

    def agent(op, a=None, timeout=0):
        faits.append((op, (a or {}).get('res')))
        if op == 'ha.recul':
            d.local['recul'] = {r: {'relie': r in a['relies']} for r in d.vues_res()}
            for v in d.vues_res().values():
                v['drbd'] = {**v['drbd'], 'cs': 'StandAlone', 'seul': True}
        elif op == 'ha.isoler':
            x['role'] = 'passive'
        elif op == 'ha.refaire':
            d.local['recul'].pop(a['res'])
        return d.local
    monkeypatch.setattr(had, 'agent', agent)
    monkeypatch.setattr(d, 'action', lambda op, a, m='': agent(op, a), raising=False)
    assert d.suivre_recul() and d.alerte == recul.MSG
    assert faits[:2] == [('ha.suspendre', 'kha'), ('ha.recul', None)] and ('ha.isoler', 'kha') in faits and ('ha.refaire', autres[0]) in faits
    assert ('ha.refaire', 'kha') not in faits and d.disque_annonce('UpToDate') == 'Outdated'
    assert d.suivre_recul() and faits[-2:] == [('ha.refaire', 'kha'), 'neuf'] and d.disque_annonce('UpToDate') == 'UpToDate'
    d.compteur = {'id': 'b', 'n': 1}
    assert not d.suivre_recul()


@pytest.mark.parametrize('regles', [had.regles_aa, had.regles_n3])
@pytest.mark.parametrize('disque', ['Outdated', 'Inconsistent'])
def test_l_autre_noeud_prend_pendant_la_copie(regles, disque):
    from test_ha_copies import entree
    e = entree()
    for r in e['ressources']:
        e['moi'][r] = {**e['moi'][r], 'role': 'passive', 'disk': 'UpToDate', 'cs': 'StandAlone' if disque == 'Outdated' else 'Connected', 'peer_role': 'Secondary'}
        e['pair'].setdefault('res', {})[r] = {'role': 'passive', 'disk': disque}
        e['pref'][r] = e['peer']
    e['temoin_res'] = {r: {'a_jour': [e['node'], e['peer']]} for r in e['ressources']}
    assert {a[1] for a in regles({**e, 'pair_vivant': True})['actions'] if a[0] == 'promote'} == set(e['ressources'])
