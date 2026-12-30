# SPDX-License-Identifier: AGPL-3.0-or-later
"""Renouvellement de la clé du cluster (kstore/clecluster.py, kstore/agent/hacle.py, démon kstore-ha, témoin).

Un vrai cluster en miniature : chaque machine a ses fichiers, ses vrais objets Signe et le vrai code du démon et du
moteur ; seuls le réseau (appels directs, messages réellement signés) et DRBD (un petit modèle : secret en service,
connexion, authentification à la poignée de main seulement) sont simulés. Une « coupure » lève Coupure à l'endroit
voulu, puis la machine repart de ses seuls fichiers."""
import contextlib
import json
import os
import re

import pytest

from kstore import clecluster as cc
from kstore import had, witness
from kstore.agent import ha, hacle
from kstore.agent.plan import PlanError

VIEILLE = 'V' * 43
AUTRE = 'W' * 43


class Coupure(BaseException):
    pass


class Machine(cc.RenouvellementCle):
    """Un nœud : le mixin réel du démon, au-dessus de ses propres fichiers."""

    def __init__(self, banc, nom):
        self.b, self.nom, self.d = banc, nom, banc.t / nom
        self.d.mkdir()
        (self.d / 'ha.key').write_text(VIEILLE + '\n')
        self.kernel = {}            # ressource → secret en service dans DRBD
        self.vivant, self.local, self.en_cours, self.majc = True, {}, False, None
        self.aa, self.t_info = banc.mode == 'aa', {'caps': [cc.CAP]}
        self.c = {'cluster': 'cl-test', 'node': nom, 'temoin': '192.0.2.9'}
        self.caps = ['verif', 'cle']
        self.evts, self.alertes = [], []
        self.demarrer()

    def demarrer(self):
        with self.b.sur(self.nom):
            signe, aussi = cc.cles((self.d / 'ha.key').read_text().strip(), cc.lire(cc.ETAT))
            self.sig = had.Signe(signe.encode(), self.nom, [k.encode() for k in aussi])
            self.cle_init()

    # --- ce que le vrai démon fournit
    def autres_noms(self):
        return [x for x in self.b.noeuds if x != self.nom]

    def vivant_de(self, x):
        return self.b.m[x].vivant and self.vivant

    def hb_de(self, x):
        return {'caps': self.b.m[x].caps}

    def temoin_ok(self):
        return self.b.temoin_vivant

    def cle_journal(self, msg):
        self.evts.append(msg)

    def cle_agent(self, op, args=None):
        args = dict(args or {})
        if op == 'alerts.signal':
            self.alertes.append(args)
            return {}
        self.b.agir(self.nom, op)
        with self.b.sur(self.nom):
            f = {'ha.cle_support': lambda: hacle.support(), 'ha.cle_etat': lambda: hacle.etat(), 'ha.cle_adjust': lambda: hacle.adjust(args['id']),
                 'ha.cle_poser': lambda: hacle.poser(args['id'], args['cle'], args['pilote']),
                 'ha.cle_activer': lambda: hacle.activer(args['id']), 'ha.cle_annuler': lambda: hacle.annuler(args['id']),
                 'ha.cle_confirmer': lambda: hacle.confirmer(args['id'])}[op]
            r = json.loads(json.dumps(f()))
        self.b.agir(self.nom, op + ':fait')
        return r

    def requete(self, x, req, timeout=0, cle=None):
        return self.b.livrer(self, x, req, cle)

    def cle_demander_temoin(self, req):
        if not self.b.temoin_vivant:
            return None
        t = self.b.temoin
        data = self.sig.emballer({'k': 'wk', 'c': 'cl-test', 'q': 'q', 'd': req})
        try:
            with self.b.sur('temoin'):
                t.recharger()
                w = t.demande_cle(data)
                rep = t.repondre_cle(*w) if w else None
        except Coupure:
            self.b.redemarrer('temoin')
            return None
        m = self.sig.deballer(rep, 'tem') if rep else None
        return m and m['r']


class Banc:
    def __init__(self, tmp, mp, mode='ap'):
        self.t, self.mode, self.panne, self.trace = tmp, mode, None, []
        self.noeuds = ['a', 'b', 'c'] if mode == 'n3' else ['a', 'b']
        self.pile, self.lien, self.coupes = [], True, set()
        self.temoin_vivant, self.temoin = mode == 'aa', None
        paires = {'ap': {'kha': 'ab'}, 'aa': {'kha': 'ab', 'khb': 'ab'}, 'n3': {'kha': 'ab', 'khb': 'bc', 'khc': 'ca'}}
        self.res = paires[mode]
        self.conn = {r: 'Connected' for r in self.res}
        for nom, f in (('conf', lambda: {'cluster': 'cl-test', 'node': self.ici, 'mode': mode} if self.ici != 'temoin' else None),
                       ('ressources', lambda c=None: [r for r, p in self.res.items() if self.ici in p]),
                       ('res_file', lambda r: str(self.t / self.ici / f'{r}.res')),
                       ('_res_text', lambda c, k, r='kha': f'net {{ shared-secret "{k}"; }}\n'),
                       ('state', lambda: {'coupe_repl': self.ici in self.coupes}),
                       ('drbd', lambda r='kha': {'up': True, 'cs': self.conn[r], 'disk': 'UpToDate', 'peer_disk': 'UpToDate'}),
                       ('log', lambda m: self.trace.append(m))):
            mp.setattr(ha, nom, f)
        mp.setattr(hacle, 'log', lambda m: self.trace.append(m))
        mp.setattr(hacle, 'run', self.run)
        self.mp = mp
        self.m = {n: Machine(self, n) for n in self.noeuds}
        for n in self.noeuds:
            for r in self.res:
                if n in self.res[r]:
                    self.m[n].kernel[r] = VIEILLE
        if mode == 'aa':
            (tmp / 'temoin').mkdir()
            (tmp / 'temoin' / 'witness.json').write_text(json.dumps(
                {'port': 7796, 'clusters': {'cl-test': {'key': VIEILLE, 'nodes': ['a', 'b']},
                                            'cl-autre': {'key': AUTRE, 'nodes': ['x', 'y']}}}))
            mp.setattr(witness, 'agent', self.agent_temoin)
            self.demarrer_temoin()

    # --- contexte : les chemins du moteur et du démon désignent la machine « nom »
    @property
    def ici(self):
        return self.pile[-1]

    @contextlib.contextmanager
    def sur(self, nom):
        self.pile.append(nom)
        self._chemins(nom)
        try:
            yield
        finally:
            self.pile.pop()
            if self.pile:
                self._chemins(self.pile[-1])

    def _chemins(self, nom):
        d = self.t / nom
        for o, k, v in ((cc, 'ETAT', 'ha-cles.json'), (cc, 'PILOTE', 'cle.json'), (hacle, 'ETAT', 'ha-cles.json'),
                        (ha, 'KEY', 'ha.key'), (had, 'KEY', 'ha.key'), (ha, 'WITNESS_CONF', 'witness.json'),
                        (witness, 'CONF', 'witness.json'), (hacle, 'SUPPORT', 'support')):
            setattr(o, k, str(d / v))

    def demarrer_temoin(self):
        with self.sur('temoin'):
            self.temoin = witness.Temoin(json.loads((self.t / 'temoin' / 'witness.json').read_text()))

    def agent_temoin(self, op, args, timeout=0):
        self.agir('temoin', args.get('action') or op)
        with self.sur('temoin'):
            if op == 'ha.cle_support':
                return hacle.support()
            if op == 'ha.temoin_cle_etat':
                return hacle.temoin_etat(args['cluster'])
            r = hacle.temoin_cle(args['action'], args['cluster'], args['id'], args.get('cle'), args.get('pilote'))
        self.agir('temoin', args['action'] + ':fait')
        return r

    # --- réseau et pannes
    def agir(self, nom, op):
        self.trace.append((nom, op))
        if self.panne == (nom, op):
            self.panne = None
            raise Coupure(f'{nom} {op}')

    def livrer(self, de, x, req, cle=None):
        dest = self.m[x]
        if not dest.vivant or not de.vivant:
            return None
        m = dest.sig.deballer(de.sig.emballer(req, cle), 'tcp-' + de.nom)
        if not m:
            return None
        try:
            with self.sur(x):
                rep = dest.tcp_cle(m)
        except Coupure:
            self.redemarrer(x)
            return None
        except Exception as e:
            rep = {'ok': False, 'error': str(e)}
        return de.sig.deballer(dest.sig.emballer(rep), 'tcp-r-' + x)

    def redemarrer(self, x):
        """Coupure de x : il ne reste que ses fichiers (moteur : reconcilier + ressources ; démon : relit tout)."""
        if x == 'temoin':
            return self.demarrer_temoin()
        with self.sur(x):
            hacle.menage()
            hacle.reconcilier()
            hacle.ajuster()
        self.m[x].demarrer()

    # --- DRBD 8.4 : net-options change le secret sans toucher à la connexion ; il ne sert qu'à la poignée de main
    def run(self, argv, **k):
        r, m = argv[-1], self.m[self.ici]

        class P:
            returncode, stdout, stderr = 0, '', ''
        if argv[:2] == ['drbdadm', 'adjust']:
            m.kernel[r] = re.search(r'"(.+)"', (self.t / self.ici / f'{r}.res').read_text())[1]
            if self.conn[r] == 'StandAlone' and self.lien:
                x, y = (self.m[n].kernel[r] for n in self.res[r])
                self.conn[r] = 'Connected' if x == y else 'StandAlone'
        elif argv[:2] == ['drbdsetup', 'show']:
            P.stdout = '' if self.conn[r] == 'StandAlone' else f'    shared-secret   "{m.kernel[r]}";\n'
        return P()

    def couper_lien_drbd(self, r='kha'):
        """Le lien tombe puis revient : poignée de main avec les secrets du moment."""
        x, y = (self.m[n].kernel[r] for n in self.res[r])
        self.conn[r] = 'Connected' if x == y else 'StandAlone'

    # --- déroulement
    def tour(self, nom):
        m = self.m[nom]
        if not m.vivant:
            return
        with self.sur(nom):
            try:
                m.cle_recharger()
                if m.cle_ouvert():
                    try:
                        m.cle_tour()
                    except Exception as e:              # comme le fil du démon
                        m.cle_attendre(str(e))
                m.cle_se_rattraper()
                m.cle_finir_temoin()
                return
            except Coupure:
                pass
        self.redemarrer(nom)

    def derouler(self, n=8):
        for _ in range(n):
            for x in self.noeuds:
                self.tour(x)
                self.joignables()

    def joignables(self):
        """Invariant : à tout moment, chaque machine en service accepte ce que signe chaque autre."""
        vivants = [m for m in self.m.values() if m.vivant]
        cles = [(m.nom, m.sig) for m in vivants] + ([('temoin', self.temoin.sig['cl-test'])] if self.temoin_vivant else [])
        for n1, s1 in cles:
            for n2, s2 in cles:
                assert s1.key in (s2.key, *s2.aussi), f'{n2} refuse les messages de {n1}'

    def lancer(self, nom='a', coller=True):
        with self.sur(nom):
            r = self.m[nom].cle_lancer({'actor': 'admin1 (admin)'})
        self.code = r['code']
        if coller:
            self.coller()
        return r

    def coller(self, noms=None):
        """L'administrateur colle le code sur chaque autre machine en marche ; coupée au milieu, il recommence."""
        pilote = cc.lire_code(self.code, 'cl-test')['pilote']
        for n in noms or [x for x in self.noeuds if x != pilote and self.m[x].vivant] + ['temoin'] * self.temoin_vivant:
            for _ in range(2):
                try:
                    with self.sur(n):
                        if n == 'temoin':
                            if hacle.temoin_accepter('cl-test', self.code, 'admin1').get('support'):
                                hacle.support()
                            self.agir('temoin', 'poser:fait')
                            self.temoin.recharger()
                        else:
                            self.m[n].cle_accepter({'code': self.code, 'actor': 'admin1'})
                    break
                except Coupure:
                    self.redemarrer(n)

    def cle(self, nom):
        return (self.t / nom / 'ha.key').read_text().strip()

    def etat(self, nom):
        with self.sur(nom):
            return cc.lire(cc.ETAT)

    def verifier_fini(self, noms=None):
        noms = noms or self.noeuds
        neuves = {self.cle(n) for n in noms}
        assert len(neuves) == 1 and VIEILLE not in neuves
        neuve = neuves.pop()
        for n in noms:
            e = self.etat(n)
            assert e['phase'] is None and e['derniere']['id'] and e['revoquees'] == [cc.revoquee(VIEILLE)], n
            assert self.m[n].sig.key == neuve.encode() and self.m[n].sig.aussi == [], n
            for f in (self.t / n).iterdir():
                assert VIEILLE not in f.read_text(), f          # l'ancienne clé n'est plus nulle part
            for r, p in self.res.items():
                if n in p:
                    assert self.m[n].kernel[r] == neuve
        return neuve


@pytest.fixture
def banc(tmp_path, monkeypatch):
    for o, k in ((cc, 'ETAT'), (cc, 'PILOTE'), (hacle, 'ETAT'), (ha, 'KEY'), (had, 'KEY'), (ha, 'WITNESS_CONF'),
                 (witness, 'CONF'), (hacle, 'SUPPORT')):
        monkeypatch.setattr(o, k, getattr(o, k))        # remis en place à la fin
    monkeypatch.setattr(witness, 'MEMOIRE', str(tmp_path / 'memoire.json'))
    return lambda mode='ap': Banc(tmp_path, monkeypatch, mode)


# ------------------------------------------------------------------------------------------- déroulement normal
@pytest.mark.parametrize('mode', ['ap', 'aa', 'n3'])
def test_la_cle_change_partout_sans_couper_la_replication(banc, mode):
    b = banc(mode)
    b.lancer()
    b.derouler()
    neuve = b.verifier_fini()
    assert set(b.conn.values()) == {'Connected'}
    assert not any(isinstance(x, tuple) and 'disconnect' in x[1] for x in b.trace)
    p = b.m['a'].cle_p
    assert p['etat'] == 'fini' and all(e['etat'] == 'fait' for e in p['etapes'])
    if mode == 'aa':
        w = json.loads((b.t / 'temoin' / 'witness.json').read_text())['clusters']
        assert w['cl-test']['key'] == neuve and 'renouvellement' not in w['cl-test']
        assert w['cl-autre'] == {'key': AUTRE, 'nodes': ['x', 'y']}             # l'autre cluster n'est pas touché
    assert {x['situation'] for x in p['noeuds'].values()} == {'confirmee'}


def test_un_second_renouvellement_est_possible(banc):
    b = banc()
    b.lancer()
    b.derouler()
    premiere = b.cle('a')
    b.lancer('b')                                       # et depuis l'autre nœud
    b.derouler()
    assert b.cle('a') == b.cle('b') != premiere
    assert b.etat('a')['revoquees'] == [cc.revoquee(VIEILLE), cc.revoquee(premiere)]


def test_la_cle_ne_passe_jamais_par_le_reseau_ni_dans_les_journaux(banc, monkeypatch):
    b = banc('aa')
    vus = []
    orig = had.Signe.emballer
    monkeypatch.setattr(had.Signe, 'emballer', lambda s, o, cle=None: (vus.append(json.dumps(o)), orig(s, o, cle))[1])
    b.lancer()
    b.derouler()
    neuve = b.verifier_fini()
    tout = '\n'.join(vus) + json.dumps(b.trace) + json.dumps([m.evts for m in b.m.values()]) \
        + json.dumps([m.cle_p for m in b.m.values()])
    assert 'cle-ordre' in tout and neuve not in tout and VIEILLE not in tout


# ------------------------------------------------------------------------------------------- coupures
ETAPES_COUPURE = [('a', op) for op in ('ha.cle_poser', 'ha.cle_poser:fait', 'ha.cle_activer', 'ha.cle_activer:fait',
                                       'ha.cle_confirmer', 'ha.cle_confirmer:fait')] \
    + [('b', op) for op in ('ha.cle_poser', 'ha.cle_poser:fait', 'ha.cle_activer', 'ha.cle_activer:fait',
                            'ha.cle_confirmer', 'ha.cle_confirmer:fait')]


@pytest.mark.parametrize('mode', ['ap', 'aa', 'n3'])
@pytest.mark.parametrize('ou', ETAPES_COUPURE, ids=lambda x: '-'.join(x))
def test_coupure_a_chaque_etape_puis_reprise(banc, mode, ou):
    b = banc(mode)
    b.panne = ou
    try:
        b.lancer()
    except Coupure:
        b.redemarrer('a')
        if ou[1] == 'ha.cle_poser:fait':                # réponse perdue : le code est redemandé, puis collé
            with b.sur('a'):
                b.m['a'].cle_se_rattraper()
                b.code = b.m['a'].cle_code({})['code']
            b.coller()
    b.derouler(12)
    assert b.panne is None                              # la coupure a bien eu lieu
    if ou == ('a', 'ha.cle_poser'):                     # rien n'était parti : annulé, clé en service inchangée
        assert b.m['a'].cle_p['etat'] == 'annule'
        assert {b.cle(n) for n in b.noeuds} == {VIEILLE}
        return
    b.verifier_fini()
    assert b.m['a'].cle_p['etat'] == 'fini'


@pytest.mark.parametrize('quand', ['poser:fait', 'activer', 'activer:fait', 'confirmer', 'confirmer:fait'])
def test_coupure_du_temoin(banc, quand):
    b = banc('aa')
    b.panne = ('temoin', quand)
    b.lancer()
    b.derouler(12)
    b.verifier_fini()
    b.demarrer_temoin()
    assert b.temoin.sig['cl-test'].aussi == []


@pytest.mark.parametrize('fichier_seul', [True, False])
def test_coupure_entre_l_etat_et_la_cle(banc, monkeypatch, fichier_seul):
    """Coupure entre l'écriture de ha-cles.json (« active ») et celle de ha.key : le démarrage les remet d'accord."""
    b = banc()
    b.lancer()
    orig, fait = hacle._aligner, []

    def coupe():
        if b.ici == 'b' and not fait:
            fait.append(1)
            if not fichier_seul:
                hacle._durable(ha.KEY, cc.lire(cc.ETAT)['cle_nouvelle'] + '\n')
            raise Coupure
        orig()
    monkeypatch.setattr(hacle, '_aligner', coupe)
    b.derouler(10)
    assert fait
    b.verifier_fini()


def test_lien_drbd_coupe_entre_les_deux_adjust(banc, monkeypatch):
    """Le seul moment délicat : secrets différents et lien coupé → StandAlone ; reconnecté dès que les deux l'ont."""
    b = banc()
    b.lancer()
    orig = hacle.activer
    etats = []

    def activer(i):
        r = orig(i)
        if b.ici == 'a':
            b.couper_lien_drbd()
            etats.append(b.conn['kha'])
        return r
    monkeypatch.setattr(hacle, 'activer', activer)
    b.derouler()
    assert etats == ['StandAlone']                      # le modèle a bien refusé la poignée de main
    b.verifier_fini()
    b.couper_lien_drbd()
    assert b.conn['kha'] == 'Connected'


def test_replication_coupee_volontairement_reste_coupee(banc):
    b = banc()
    b.lancer()
    b.coupes.add('b')
    b.conn['kha'] = 'StandAlone'
    with b.sur('b'):
        hacle.ajuster()
    assert b.conn['kha'] == 'StandAlone'                # fichier réécrit, aucune reconnexion


# ------------------------------------------------------------------------------------------- machine muette, annulation
def test_code_pas_encore_colle_puis_annule(banc):
    b = banc('n3')
    b.lancer(coller=False)
    b.coller(['b'])
    b.derouler(3)
    p = b.m['a'].cle_p
    assert p['etat'] == 'en_cours' and p['attente'] == 'c : code de renouvellement à saisir' and not p['engage']
    assert (p['noeuds']['b']['situation'], p['noeuds']['c']['situation']) == ('posee', 'attente')
    b.m['c'].vivant = False
    b.derouler(1)
    assert p['noeuds']['c']['situation'] == 'muet' and 'pas de réponse' in p['attente']
    assert {b.cle(n) for n in b.noeuds} == {VIEILLE}
    with b.sur('a'):
        b.m['a'].cle_annuler({'actor': 'admin1'})
    assert b.m['a'].cle_p['etat'] == 'annule' and not b.etat('b').get('phase') and not b.etat('a').get('phase')
    b.m['c'].vivant = True
    vieux = b.code
    b.lancer()                                          # et on peut recommencer
    b.derouler()
    b.verifier_fini()
    b.code = vieux                                      # le code d'un essai annulé ne sert plus à rien
    with pytest.raises(cc.Refus, match='plus valable'):
        b.coller(['b'])
    assert not b.etat('b').get('phase')


def test_annulation_apprise_par_le_temoin_eteint(banc):
    b = banc('aa')
    b.lancer(coller=False)
    b.coller(['temoin'])
    b.temoin_vivant = False
    with b.sur('a'):
        b.m['a'].cle_annuler({'actor': 'admin1'})
    b.tour('a')
    b.temoin_vivant = True
    b.redemarrer('a')
    b.tour('a')
    c = json.loads((b.t / 'temoin' / 'witness.json').read_text())['clusters']['cl-test']
    assert 'renouvellement' not in c and c['key'] == VIEILLE
    b.coller(['temoin'])                                # code annulé collé après coup : retiré au passage suivant
    b.tour('a')
    assert 'renouvellement' not in json.loads((b.t / 'temoin' / 'witness.json').read_text())['clusters']['cl-test']


def test_annulation_apprise_par_une_machine_qui_etait_muette(banc):
    b = banc('n3')
    b.lancer(coller=False)
    b.coller(['b'])
    b.derouler(2)
    b.m['b'].vivant = False
    with b.sur('a'):
        b.m['a'].cle_annuler({'actor': 'admin1'})
    assert b.etat('b')['phase'] == 'posee'
    b.m['b'].vivant = True
    b.derouler(2)
    assert not b.etat('b').get('phase') and b.m['b'].sig.aussi == []


def test_plus_d_annulation_une_fois_engage(banc):
    b = banc()
    b.lancer()
    b.panne = ('b', 'ha.cle_activer:fait')
    b.tour('a')
    b.m['b'].vivant = False
    with b.sur('a'), pytest.raises(cc.Refus, match='ne s\'annule plus'):
        b.m['a'].cle_annuler({'actor': 'admin1'})
    with b.sur('b'), pytest.raises(PlanError, match='plus d\'annulation'):
        hacle.annuler(b.etat('b')['id'])
    b.m['b'].vivant = True
    b.derouler()
    b.verifier_fini()


def test_ancienne_cle_acceptee_tant_que_tous_n_ont_pas_confirme(banc):
    b = banc('n3')
    b.lancer()
    b.panne = ('c', 'ha.cle_confirmer')
    b.m['c'].vivant = True
    b.tour('a')
    b.m['c'].vivant = False
    b.derouler(3)
    assert b.m['a'].cle_p['etat'] == 'en_cours' and b.m['a'].sig.aussi == [VIEILLE.encode()]
    b.m['c'].vivant = True
    b.derouler()
    b.verifier_fini()


def test_attente_longue_leve_une_alerte_puis_la_retire(banc, monkeypatch):
    b = banc()
    b.lancer()
    b.m['b'].vivant = False
    b.derouler(2)
    a = b.m['a']
    assert a.alertes == []
    a.cle_p['attente_t'] -= cc.ALERTE_APRES
    b.derouler(1)
    assert a.alertes[-1]['key'] == 'cle-cluster' and a.alertes[-1]['level'] == 'warn'
    b.m['b'].vivant = True
    b.derouler()
    assert a.alertes[-1] == {'key': 'cle-cluster', 'active': False}


# ------------------------------------------------------------------------------------------- machine perdue
def test_terminer_sans_un_noeud_perdu(banc):
    b = banc('n3')
    b.lancer()
    b.m['c'].vivant = False
    b.derouler(2)
    with b.sur('a'):
        with pytest.raises(cc.Refus, match='annuler le renouvellement'):
            b.m['a'].cle_reprendre({'exclure': ['c'], 'actor': 'admin1'})     # rien en service : c pourrait revenir seul
    b.m['c'].vivant = True
    b.panne = ('a', 'ha.cle_activer:fait')
    b.tour('a')                                         # tous posés : engagé, a active, puis c disparaît
    b.m['c'].vivant = False
    b.derouler(2)
    with b.sur('a'):
        with pytest.raises(cc.Refus, match='répond'):
            b.m['a'].cle_reprendre({'exclure': ['b']})
        with pytest.raises(cc.Refus, match='machine à exclure'):
            b.m['a'].cle_reprendre({'exclure': ['a']})
        b.m['a'].cle_reprendre({'exclure': ['c'], 'actor': 'admin1'})
    for _ in range(4):
        b.tour('a'), b.tour('b')
    b.verifier_fini(['a', 'b'])
    # le nœud laissé de côté n'a que l'ancienne clé : il ne peut plus parler au cluster
    b.m['c'].vivant = True
    assert b.livrer(b.m['c'], 'a', {'k': 'cle-etat'}) is None


def test_reprise_par_un_autre_noeud_quand_le_pilote_est_perdu_puis_revient(banc):
    b = banc('n3')
    b.lancer()
    b.panne = ('b', 'ha.cle_activer')
    b.tour('a')                                         # posée partout, activation commencée
    b.panne = None
    b.m['a'].vivant = False
    with b.sur('b'):
        b.m['b'].cle_reprendre({'exclure': ['a'], 'actor': 'admin1'})
    for _ in range(5):
        b.tour('b'), b.tour('c')
    b.verifier_fini(['b', 'c'])
    # l'ancien pilote revient avec la clé posée : il apprend, sur preuve, que c'est fini, et termine seul
    b.m['a'].vivant = True
    for _ in range(4):
        b.tour('a')
    b.verifier_fini()


@pytest.mark.parametrize('mode', ['aa', 'n3'])
def test_pilote_perdu_avant_que_le_code_soit_colle_partout(banc, mode):
    """Contre-revue N-1 : b s'activait seul ; le témoin ne l'entendait plus, il rendait ses ressources."""
    b = banc(mode)
    b.lancer(coller=False)
    b.coller(['b'])
    b.derouler(1)
    b.m['a'].vivant = False
    dernier = 'temoin' if mode == 'aa' else 'c'
    with b.sur('b'):
        b.m['b'].cle_reprendre({'exclure': ['a'], 'actor': 'admin1'})
    for _ in range(3):
        b.tour('b')
        b.joignables()
    p = b.m['b'].cle_p
    assert b.etat('b')['phase'] == 'posee' and not p['engage'] and 'à saisir' in p['attente']
    with b.sur('b'):
        b.code = b.m['b'].cle_code({})['code']          # le code nomme maintenant b, qui répond
    b.coller([dernier])
    for _ in range(5):
        b.tour('b')
        b.joignables()
    assert p['etat'] == 'fini'
    b.m['a'].vivant = True
    b.derouler()
    b.verifier_fini()


def test_pilote_perdu_avant_tous_les_codes_annulable_par_le_repreneur(banc):
    b = banc('n3')
    b.lancer(coller=False)
    b.coller(['b'])
    b.m['a'].vivant = False
    with b.sur('b'):
        b.m['b'].cle_reprendre({'exclure': ['a'], 'actor': 'admin1'})
    b.tour('b')
    with b.sur('b'):
        b.m['b'].cle_annuler({'actor': 'admin1'})
    assert b.cle('b') == b.cle('c') == VIEILLE and not b.etat('b').get('phase')


def test_annulation_refusee_si_un_autre_a_repris_et_fini(banc):
    """Contre-revue N-4."""
    b = banc()
    b.lancer()                                          # posée partout, a s'arrête avant de s'activer
    b.m['a'].vivant = False
    with b.sur('b'):
        b.m['b'].cle_reprendre({'exclure': ['a'], 'actor': 'admin1'})
    for _ in range(4):
        b.tour('b')
    b.m['a'].vivant = True
    with b.sur('a'), pytest.raises(cc.Refus, match='déjà fini sur b'):
        b.m['a'].cle_annuler({'actor': 'admin1'})
    b.derouler()
    b.verifier_fini()


def test_reprise_refusee_si_le_pilote_repond(banc):
    b = banc('n3')
    b.lancer()
    b.m['c'].vivant = False
    b.derouler(1)
    with b.sur('b'), pytest.raises(cc.Refus, match='mené par a'):
        b.m['b'].cle_reprendre({'exclure': ['c']})


def test_fin_ou_annulation_sans_preuve_ignorees(banc, monkeypatch):
    b = banc('n3')
    b.lancer(coller=False)
    b.coller(['b'])
    for rep in ('fini', 'annule'):
        monkeypatch.setattr(b.m['a'], 'cle_repondre_suivi', lambda i, q: {'ok': True, 'suivi': rep, 'preuve': '0' * 64})
        b.tour('b')
        assert b.etat('b')['phase'] == 'posee'


# ------------------------------------------------------------------------------------------- attaquant qui a l'ancienne clé
def intrus_sur(b, monkeypatch, victime, reponse):
    """« victime » est remplacée sur le réseau par qui n'a que l'ancienne clé."""
    vrai = Banc.livrer

    def livrer(self, de, x, req, cle=None):
        if x != victime:
            return vrai(self, de, x, req, cle)
        r = reponse(req)
        return r and de.sig.deballer(had.Signe(VIEILLE.encode(), victime).emballer(r), 'tcp-r-' + x)
    monkeypatch.setattr(Banc, 'livrer', livrer)


@pytest.mark.parametrize('phase', ['posee', 'active', None])
def test_reponse_forgee_avec_l_ancienne_cle_ne_fait_pas_avancer(banc, monkeypatch, phase):
    """Revue : l'intrus répond à la place de b que tout est fait ; rien n'avance sans preuve de la nouvelle clé."""
    b = banc()
    b.lancer(coller=False)
    i = b.etat('a')['id']
    rel = releve(noeud='b', phase=phase, id=i, derniere={'id': i})
    intrus_sur(b, monkeypatch, 'b', lambda q: {'ok': True, 'releve': rel, 'p': '0' * 64})
    b.derouler(3)
    assert b.m['a'].cle_p['noeuds']['b']['situation'] == 'muet' and not b.m['a'].cle_p['engage']
    assert b.cle('a') == VIEILLE


def test_ordres_forges_refuses(banc):
    """L'ancienne clé ne permet ni de poser une clé à distance, ni d'activer, de confirmer ou d'annuler."""
    b = banc('aa')
    b.lancer()
    i = b.etat('a')['id']
    b.m['a'].vivant = False
    for op in ('activer', 'confirmer', 'annuler', 'adjust', 'etat'):
        faux = cc.ordre(VIEILLE, i, op, 'a', 'b')
        with b.sur('b'):
            assert not b.m['b'].tcp_cle(dict(faux, _n='a'))['ok']
        with b.sur('temoin'):
            r = b.temoin.appliquer_cle('cl-test', {'_n': 'a', 'd': cc.ordre(VIEILLE, i, op, 'a', cc.TEMOIN)})
            assert not r['ok'] and 'preuve' in r['error']
    with b.sur('b'):
        for k in ('cle-ouvrir', 'cle-poser', 'x'):
            assert not b.m['b'].tcp_cle({'k': k, 'id': i, '_n': 'a', 'cle': 'M' * 43})['ok']
    assert b.etat('b')['phase'] == 'posee'


def test_preuve_liee_a_l_ordre_au_destinataire_et_a_l_expediteur(banc):
    b = banc('n3')
    b.lancer()
    e = b.etat('a')
    bon = cc.ordre(e['cle_nouvelle'], e['id'], 'etat', 'a', 'b')
    with b.sur('b'):
        assert b.m['b'].tcp_cle(dict(bon, _n='a'))['ok']
        assert not b.m['b'].tcp_cle(dict(bon, _n='c'))['ok']            # renvoyé par un autre
        assert not b.m['b'].tcp_cle(dict(bon, _n='a', o='activer'))['ok']
    with b.sur('c'):
        assert not b.m['c'].tcp_cle(dict(bon, _n='a'))['ok']            # renvoyé à un autre
    # réponse d'un ordre précédent rejouée : l'aléa diffère
    with b.sur('b'):
        rep = b.m['b'].tcp_cle(dict(bon, _n='a'))
    assert cc.reponse_sure(rep, e['cle_nouvelle'], bon, 'b')
    neuf = cc.ordre(e['cle_nouvelle'], e['id'], 'etat', 'a', 'b')
    assert not cc.reponse_sure(rep, e['cle_nouvelle'], neuf, 'b') and not cc.reponse_sure(rep, e['cle_nouvelle'], bon, 'c')
    assert not cc.reponse_sure(dict(rep, releve=dict(rep['releve'], phase=None)), e['cle_nouvelle'], bon, 'b')


def test_le_pilote_ne_recoit_pas_d_ordre(banc):
    b = banc('n3')
    b.lancer()
    e = b.etat('a')
    with b.sur('a'), pytest.raises(cc.Refus, match='mène ce renouvellement'):
        b.m['a'].tcp_cle(dict(cc.ordre(e['cle_nouvelle'], e['id'], 'activer', 'b', 'a'), _n='b'))


def test_temoin_laisse_de_cote_termine_a_son_retour(banc):
    """Revue : le témoin exclu revenait avec les deux clés, l'ancienne acceptée sans fin."""
    for etape in ('ha.cle_activer:fait', 'ha.cle_confirmer:fait'):
        b = banc('aa')
        b.lancer()
        b.panne = ('b', etape)
        b.tour('a')
        b.temoin_vivant = False
        b.derouler(2)
        with b.sur('a'):
            b.m['a'].cle_reprendre({'exclure': [cc.TEMOIN], 'actor': 'admin1'})
        b.derouler()
        b.verifier_fini()
        b.temoin_vivant = True
        for m in b.m.values():
            with b.sur(m.nom):
                m.cle_finir_temoin()
        w = json.loads((b.t / 'temoin' / 'witness.json').read_text())['clusters']['cl-test']
        assert 'renouvellement' not in w and w['key'] == b.cle('a') and w['revoquees'] == [cc.revoquee(VIEILLE)]
        import shutil
        for d in ('a', 'b', 'temoin'):
            shutil.rmtree(b.t / d)


def test_le_pilote_n_attend_pas_une_machine_muette_pour_s_activer(banc):
    """Revue : c muet entre-temps laissait a et b avec deux secrets DRBD différents."""
    b = banc('n3')
    b.lancer()
    b.panne = ('c', 'ha.cle_activer')
    b.tour('a')
    b.m['c'].vivant = False
    b.derouler(2)
    assert b.cle('a') == b.cle('b') != VIEILLE and b.cle('c') == VIEILLE
    assert b.m['a'].kernel['kha'] == b.m['b'].kernel['kha'] == b.cle('a')
    b.m['c'].vivant = True
    b.derouler()
    b.verifier_fini()


def test_echec_annonce_mais_cle_posee_retiree(banc):
    b = banc()
    b.lancer(coller=False)
    with b.sur('a'):
        b.m['a'].cle_finir('echec', 'moteur trop lent')
    b.tour('a')
    assert not b.etat('a').get('phase') and b.m['a'].sig.aussi == [] and b.cle('a') == VIEILLE


# ------------------------------------------------------------------------------------------- code de renouvellement
def test_code_controle(banc):
    b = banc()
    b.lancer(coller=False)
    d = cc.lire_code(b.code, 'cl-test')
    assert (d['id'], d['cle'], d['pilote']) == (b.etat('a')['id'], b.etat('a')['cle_nouvelle'], 'a')
    assert cc.lire_code('  ' + b.code[:30] + '\n ' + b.code[30:] + ' ', 'cl-test') == d       # copié sur deux lignes
    with pytest.raises(cc.Refus, match='celui du cluster cl-test'):
        cc.lire_code(b.code, 'cl-autre')
    for faux in ('', None, 'abc', cc.CODE_PREFIXE, cc.CODE_PREFIXE + 'é', b.code[:-20], 'x' * 5000, b.code + 'A' * 3000,
                 cc.CODE_PREFIXE + 'W10', cc.faire_code('cl-test', 'x', 'a', 'N' * 43),
                 cc.faire_code('cl-test', '0' * 16, 'a', 'court')):
        with pytest.raises(cc.Refus):
            cc.lire_code(faux, 'cl-test')
    with b.sur('a'), pytest.raises(cc.Refus, match='vient de ce nœud'):
        b.m['a'].cle_accepter({'code': b.code})
    with b.sur('b'):
        with pytest.raises(cc.Refus, match='ne fait pas partie'):
            b.m['b'].cle_accepter({'code': cc.faire_code('cl-test', '0' * 16, 'z', 'N' * 43)})
        with pytest.raises(cc.Refus, match='aucun renouvellement'):
            b.m['b'].cle_code({})
        with pytest.raises(cc.Refus, match='plus valable'):      # code inventé
            b.m['b'].cle_accepter({'code': cc.faire_code('cl-test', '0' * 16, 'a', 'M' * 43)})


def test_code_jamais_dans_l_etat_ni_les_journaux(banc):
    b = banc('aa')
    b.lancer()
    b.derouler(1)
    e = json.dumps(b.trace) + json.dumps([m.evts for m in b.m.values()])
    for n in 'ab':
        with b.sur(n):
            e += json.dumps(b.m[n].cle_statut())
    with b.sur('temoin'):
        e += json.dumps(ha.temoin_conf()['clusters'] and hacle.temoin_etat('cl-test'))
    assert b.code not in e and b.cle('a') not in e and cc.CODE_PREFIXE not in e


# ------------------------------------------------------------------------------------------- anti-rejeu, témoin
def test_compteur_forge_avec_l_ancienne_cle_oublie_avec_elle():
    """Revue : un message signé de l'ancienne clé avec un numéro immense bloquait le vrai nœud, même après."""
    s = had.Signe(b'N' * 43, 'a', [VIEILLE.encode()])
    intrus = had.Signe(VIEILLE.encode(), 'b')
    intrus.seq = 2 ** 62
    assert s.deballer(intrus.emballer({'k': 'hb'}), 'udp')
    assert s.deballer(had.Signe(b'N' * 43, 'b').emballer({'k': 'hb'}), 'udp')
    s.poser(b'N' * 43, [])
    assert all(c[0] == b'N' * 43 for c in s.vus)


@pytest.mark.parametrize('corps', [
    b'[]', b'1', b'null', b'{}', b'{"c": [], "_n": "a"}', b'{"c": {}, "_n": {}}', b'{"c": "cl-test", "_n": []}',
    b'[' * 60000, b'\xff', b'{"c": "cl-test", "_n": "a", "_t": "x", "_s": null}'])
def test_temoin_survit_a_tout_datagramme(banc, corps):
    b = banc('aa')
    signe = __import__('hmac').new(VIEILLE.encode(), corps, 'sha256').hexdigest().encode()
    for mac in (b'0' * 64, signe, b''):
        with b.sur('temoin'):
            assert b.temoin.traiter(mac + b' ' + corps, '192.0.2.1') is None
            assert b.temoin.demande_cle(mac + b' ' + corps) is None


def test_temoin_redeclare_garde_les_cles_retirees(banc, monkeypatch):
    import base64
    b = banc('aa')
    b.lancer()

    def jeton(k):
        return base64.urlsafe_b64encode(json.dumps({'key': k, 'cluster': 'cl-test', 'mode': 'aa', 'node': 'a',
                                                    'peer': 'b'}).encode()).decode()
    with b.sur('temoin'), pytest.raises(PlanError, match='est en cours'):
        ha.temoin_setup({'jeton': jeton('N' * 43)}, 'admin1')
    b.derouler()
    with b.sur('temoin'), pytest.raises(PlanError, match='d\'avant le renouvellement'):
        ha.temoin_setup({'jeton': jeton(VIEILLE)}, 'admin1')


# ------------------------------------------------------------------------------------------- système
def test_operations_refusees_pendant(banc):
    from kstore.agent import server
    b = banc('aa')
    b.lancer()
    for ou in ('a', 'temoin'):
        with b.sur(ou):
            for op in ('updates.upgrade', 'selfupdate.start', 'socle.maj_lancer', 'socle.basculer', 'usb.basculer'):
                with pytest.raises(PlanError, match='est en cours'):
                    server.OPS[op][1]({'_actor': 'admin1'})
            with pytest.raises(PlanError, match='est en cours'):
                hacle.refuser_ouvert('restauration')


def sur_cle_usb(b, monkeypatch, tmp_path):
    """Chaque machine a son /etc en RAM ; ok[nom] : l'enregistrement sur sa clé réussit."""
    ok, demandes = {n: True for n in [*b.noeuds, 'temoin']}, []
    (tmp_path / 'confirme').write_text('')
    monkeypatch.setattr(hacle.usbsys, 'actif', lambda: True)
    monkeypatch.setattr(hacle.usbsys, 'CONFIRME', str(tmp_path / 'confirme'))
    monkeypatch.setattr(hacle.usbsys, 'DEMANDE', str(tmp_path / 'enregistrer'))
    monkeypatch.setattr(hacle.usbsys, 'ETAT', str(tmp_path / 'usb.json'))

    def demander():
        demandes.append(b.ici)
        (tmp_path / 'usb.json').write_text(json.dumps({'dernier': {'ts': 2}, 'erreur': {'ts': 1 if ok[b.ici] else 3}}))
    monkeypatch.setattr(hacle.usbsys, 'demander_enregistrement', demander)
    return ok, demandes


@pytest.mark.parametrize('qui', ['a', 'b', 'temoin'])
def test_cle_usb_en_panne_rien_n_avance_puis_reprend(banc, monkeypatch, tmp_path, qui):
    b = banc('aa')
    ok, demandes = sur_cle_usb(b, monkeypatch, tmp_path)
    b.lancer()
    assert set(demandes) == {'a', 'b', 'temoin'}
    b.panne = (qui, 'activer:fait' if qui == 'temoin' else 'ha.cle_activer:fait')
    ok[qui] = False
    b.derouler(4)
    assert b.m['a'].cle_p['etat'] == 'en_cours'
    if qui != 'a':
        assert b.m['a'].cle_p['noeuds'][cc.TEMOIN if qui == 'temoin' else qui]['situation'] == 'muet'
    ok[qui] = True
    b.derouler(12)
    b.verifier_fini()
    assert not any((b.t / n / 'support').exists() for n in ('a', 'b', 'temoin'))


def test_cle_usb_demarrage_d_essai_rien_n_est_annonce(banc, monkeypatch, tmp_path):
    b = banc()
    sur_cle_usb(b, monkeypatch, tmp_path)
    (tmp_path / 'confirme').unlink()
    with pytest.raises(PlanError, match='pas encore enregistré'):
        b.lancer()


def test_temporaires_d_une_ecriture_coupee_effaces(banc):
    b = banc()
    (b.t / 'a' / '.kstore-abc').write_text(VIEILLE)
    b.redemarrer('a')
    assert not (b.t / 'a' / '.kstore-abc').exists()


def test_avancement_du_pilote_perdu(banc):
    b = banc()
    b.lancer()
    b.panne = ('b', 'ha.cle_activer:fait')
    b.tour('a')
    os.unlink(b.t / 'a' / 'cle.json')
    b.redemarrer('a')
    b.derouler(10)
    b.verifier_fini()


# ------------------------------------------------------------------------------------------- refus de commencer
def releve(**k):
    return {'noeud': 'a', 'version': '1.9.13', 'phase': None,
            'drbd': {'kha': {'up': True, 'cs': 'Connected', 'disk': 'UpToDate', 'peer_disk': 'UpToDate'}}, **k}


def autre(r=None, **k):
    return {'vivant': True, 'caps': ['cle'], 'releve': dict(releve(noeud='b'), **(r or {})), **k}


def test_refus_de_commencer():
    ok = autre()
    assert cc.refus(releve(), {'b': ok}) is None and cc.refus(releve(), {'b': ok}, ok) is None
    d = releve()['drbd']['kha']
    for moi, b, t, mot in (
            (releve(phase='posee'), ok, None, 'déjà ouvert sur ce nœud'),
            (releve(), autre(vivant=False), None, 'ne répond pas'),
            (releve(), autre(caps=['verif']), None, 'mettre d\'abord tout'),
            (releve(), autre(releve=None), None, 'réessayer'),
            (releve(), autre({'version': '1.9.14'}), None, 'même version'),
            (releve(), autre({'phase': 'posee', 'pilote': 'c'}), None, 'déjà ouvert sur le nœud b'),
            (releve(), autre({'phase': 'active', 'pilote': 'a'}), None, 'déjà ouvert sur le nœud b'),
            (releve(), autre({'maint': True}), None, 'b est en maintenance'),
            (releve(maint=True), ok, None, 'a est en maintenance'),
            (releve(), autre({'majc': True}), None, 'mise à jour du cluster'),
            (releve(), autre({'occupe': True}), None, 'procédure'),
            (releve(drbd={'kha': dict(d, cs='WFConnection')}), ok, None, 'non connectée'),
            (releve(), autre({'drbd': {'khb': dict(d, peer_disk='Inconsistent')}}), None, 'pas à jour'),
            (releve(), ok, autre(vivant=False), 'témoin ne répond pas'),
            (releve(), ok, autre(caps=[]), 'le témoin est dans une version'),
            (releve(), ok, autre({'phase': 'active', 'pilote': 'a'}), 'ouvert sur le témoin')):
        assert mot in (cc.refus(moi, {'b': b}, t) or ''), mot
    # clé restée posée d'un essai annulé par CE nœud : on peut la remplacer
    assert cc.refus(releve(), {'b': autre({'phase': 'posee', 'pilote': 'a'})}) is None


def test_lancement_refuse_ne_change_rien(banc):
    b = banc()
    b.m['b'].caps = ['verif']
    with pytest.raises(cc.Refus, match='mettre d\'abord tout'):
        b.lancer()
    assert b.m['a'].cle_p is None and not (b.t / 'a' / 'ha-cles.json').exists()


def test_deux_lancements_refuses(banc):
    b = banc()
    b.lancer()
    with pytest.raises(cc.Refus, match='déjà en cours'):
        b.lancer()
    with pytest.raises(cc.Refus, match='déjà ouvert'):
        b.lancer('b')


# ------------------------------------------------------------------------------------------- une ancienne sauvegarde ne vaut plus rien
def test_ancienne_cle_rejetee_partout_apres(banc):
    b = banc('aa')
    b.lancer()
    b.derouler()
    b.verifier_fini()
    intrus = had.Signe(VIEILLE.encode(), 'b')           # la clé d'un vieux .kbak, au nom d'un vrai nœud
    assert b.m['a'].sig.deballer(intrus.emballer({'k': 'hb'}), 'udp-repl') is None
    assert b.temoin.traiter(intrus.emballer({'k': 'w', 'c': 'cl-test'}), '192.0.2.2') is None
    assert b.temoin.demande_cle(intrus.emballer({'k': 'wk', 'c': 'cl-test', 'd': {'k': 'cle-etat'}})) is None
    m = b.m['a'].kernel['kha']
    assert m != VIEILLE                                 # DRBD refuserait sa poignée de main


def test_vieux_jeton_refuse_et_jeton_impossible_pendant(banc, monkeypatch):
    import base64
    b = banc()

    def jeton(k):
        return base64.urlsafe_b64encode(json.dumps({'key': k, 'cluster': 'cl-test'}).encode()).decode()
    with b.sur('a'):
        assert ha.lire_jeton(jeton(VIEILLE))['key'] == VIEILLE
    b.lancer()
    with b.sur('a'):
        with pytest.raises(PlanError, match='renouvellement de la clé du cluster est en cours'):
            ha.jeton_actuel()
        for f in (ha.remplacer, ha.reseau):
            with pytest.raises(PlanError, match='est en cours'):
                f({}, 'admin1')
        with pytest.raises(PlanError, match='est en cours'):
            ha.actif_actif({}, [], 'admin1')
    b.derouler()
    with b.sur('a'):
        with pytest.raises(PlanError, match='d\'avant le renouvellement'):
            ha.lire_jeton(jeton(VIEILLE))
        assert ha.lire_jeton(jeton(b.cle('a')))


# ------------------------------------------------------------------------------------------- moteur
def test_moteur_refuse_les_demandes_incoherentes(banc):
    b = banc()
    i, j = '1' * 16, '2' * 16
    with b.sur('b'):
        for mauvais in (('x', 'N' * 43, 'a'), (i, 'N" ; }', 'a'), (i, 'N' * 43, '@temoin'), (i, 'N' * 64, 'a'),
                        (i, VIEILLE, 'a')):
            with pytest.raises(PlanError):
                hacle.poser(*mauvais)
        with pytest.raises(PlanError):
            hacle.activer(i)                            # rien de posé
        hacle.poser(i, 'N' * 43, 'a')
        hacle.poser(i, 'N' * 43, 'a')                   # rejoué : sans effet
        with pytest.raises(PlanError, match='une autre clé'):
            hacle.poser(i, 'M' * 43, 'a')
        with pytest.raises(PlanError, match='autre renouvellement'):
            hacle.poser(j, 'M' * 43, 'c')
        with pytest.raises(PlanError):
            hacle.confirmer(i)                          # jamais d'effacement avant l'activation
        with pytest.raises(PlanError):
            hacle.activer(j)
        hacle.activer(i)
        with pytest.raises(PlanError, match='autre renouvellement'):
            hacle.poser(j, 'M' * 43, 'a')
    assert b.etat('b')['cle_ancienne'] == VIEILLE and b.cle('b') == 'N' * 43
    assert oct(os.stat(b.t / 'b' / 'ha-cles.json').st_mode & 0o777) == '0o640'


def test_etat_rendu_sans_cle(banc):
    b = banc()
    b.lancer()
    with b.sur('a'):
        txt = json.dumps(b.m['a'].cle_statut())
        assert b.etat('a')['cle_nouvelle'] not in txt and VIEILLE not in txt


def test_page_du_temoin_montre_la_phase_jamais_une_cle(banc, monkeypatch):
    class P:
        returncode, stdout = 0, 'active'
    monkeypatch.setattr(ha, 'run', lambda *a, **k: P())
    b = banc('aa')

    def page():
        with b.sur('temoin'):
            return ha.temoin_status()['clusters']
    assert page()['cl-test']['cle'] == {'phase': None, 'id': None, 'pilote': None, 't': None,
                                        'derniere': None}
    b.lancer()
    phases, vues = set(), []
    for quand in ('activer', 'confirmer', None):        # posée, active (deux clés dans le fichier), finie
        if quand:
            b.panne = ('temoin', quand)
        b.derouler(1 if quand else 8)
        vues.append(page())
        phases.add(vues[-1]['cl-test']['cle']['phase'])
    neuve = b.verifier_fini()
    fin = vues[-1]['cl-test']['cle']
    assert 'posee' in phases and None in phases
    assert fin['derniere']['id'] == b.m['a'].cle_p['id']
    assert vues[-1]['cl-autre']['cle']['phase'] is None         # chaque cluster a son propre état
    txt = json.dumps(vues)
    assert not any(k in txt for k in (neuve, VIEILLE, AUTRE)) and 'cle_nouvelle' not in txt and 'cle_ancienne' not in txt


def test_resume_du_temoin_ne_laisse_passer_aucun_autre_champ():
    c = {'key': VIEILLE, 'nodes': ['a'], 'secret': AUTRE,
         'renouvellement': {'phase': 'active', 'id': 'i', 'code': 'c', 'cle_nouvelle': 'N' * 43, 'cle_ancienne': VIEILLE,
                            'ajout': AUTRE}, 'derniere': {'id': 'j', 'ajout': AUTRE}}
    r = hacle.temoin_resume(c)
    assert set(r) == {'phase', 'id', 'pilote', 't', 'derniere'} and set(r['derniere']) == {'id', 't', 'pilote'}
    assert not any(k in json.dumps(r) for k in ('N' * 43, VIEILLE, AUTRE))


def test_etat_illisible_jamais_pris_pour_rien_en_cours(tmp_path):
    f = tmp_path / 'x.json'
    assert cc.lire(str(f)) == {}
    for txt in ('{', '[]', '{"phase": "active"}', '{"phase": "autre"}'):
        f.write_text(txt)
        with pytest.raises(ValueError):
            cc.lire(str(f))


def test_les_deux_demons_servent_les_commandes():
    src = open(had.__file__, encoding='utf-8').read()
    assert src.count("if op in ('cle_statut', 'cle_lancer', 'cle_code', 'cle_accepter', 'cle_annuler', 'cle_reprendre'):") == 2
    assert src.count('d.cle_suivre') == 2 and cc.CAP in had.CAPACITES


def test_annulation_coupee_se_termine(banc):
    """Contre-revue N-6 : coupé après le premier ordre, le pilote reprenait un renouvellement en partie annulé."""
    b = banc()
    b.lancer()
    b.m['a'].cle_p['annule'] = {'b': 'preuve'}
    with b.sur('a'):
        b.m['a'].cle_sauver()
    b.redemarrer('a')
    b.derouler(2)
    assert b.m['a'].cle_p['etat'] == 'annule' and b.cle('a') == b.cle('b') == VIEILLE
    assert not b.etat('a').get('phase') and not b.etat('b').get('phase')


def test_numero_forge_ne_rend_pas_sourd_pour_longtemps(monkeypatch):
    """Contre-revue N-3 : un message signé avec une clé volée, au numéro énorme, rendait le récepteur sourd au vrai nœud."""
    t = [1_800_000_000.0]
    monkeypatch.setattr(had.time, 'time', lambda: t[0])
    recoit, vrai, voleur = had.Signe(b'K' * 43, 'x'), had.Signe(b'K' * 43, 'a'), had.Signe(b'K' * 43, 'a')
    assert recoit.deballer(_emballer_force(voleur, {}, 2 ** 60), 'c') is None                    # borné par l'horloge
    assert recoit.deballer(_emballer_force(voleur, {}, int((t[0] + 29) * 1000)), 'c')
    assert recoit.deballer(vrai.emballer({}), 'c') is None
    t[0] += 30
    d = vrai.emballer({})
    assert recoit.deballer(d, 'c') and recoit.deballer(d, 'c') is None          # de nouveau entendu, rejeu refusé
    t[0] -= 3600                                                                # horloges reculées
    assert recoit.deballer(vrai.emballer({}), 'c')


def _emballer_force(sig, obj, n):
    import hashlib
    import hmac
    corps = json.dumps(dict(obj, _n=sig.node, _t=int(had.time.time()), _s=n), separators=(',', ':')).encode()
    return hmac.new(sig.key, corps, hashlib.sha256).hexdigest().encode() + b' ' + corps


def test_temoin_retire_garde_les_empreintes(banc):
    b = banc('aa')
    with b.sur('temoin'):
        hacle.retenir(['e1'])
        hacle.retenir(['e2'])
        assert hacle.lire()['revoquees'] == ['e1', 'e2']


def test_configuration_du_temoin_illisible_refus_clair(banc):
    b = banc('aa')
    (b.t / 'temoin' / 'witness.json').write_text('{casse')
    with b.sur('temoin'), pytest.raises(PlanError, match='illisible'):
        hacle.refuser_ouvert('mise à jour')
