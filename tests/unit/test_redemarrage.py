# SPDX-License-Identifier: AGPL-3.0-or-later
"""Redémarrage « nettoyage » dans un cluster (kstore/agent/redemarrage.py) : jamais deux nœuds ensemble. Chaque nœud simulé a sa propre
copie du module, son fichier d'état et son démarrage ; les questions passent d'un nœud à l'autre, dans des fils qui se croisent."""
from __future__ import annotations

import contextlib
import importlib.util
import random
import threading
import types

import pytest

from kstore import had, majcluster, socle_kstore as sk, voie
from kstore.agent import ha, ha_voie, redemarrage as R, server
from kstore.agent.plan import PlanError
from test_ha import C
from test_voie_cluster import CLE

A, B = sorted([C['node'], C['peer']])
SAIN = {'cs': 'Connected', 'role': 'Secondary', 'disk': 'UpToDate', 'peer_disk': 'UpToDate'}


class Noeud:
    def __init__(self, banc, nom, noms, tmp):
        self.nom, self.banc = nom, banc
        self.boot, self.st, self.drbd, self.muet, self.arret, self.essai = 'b0', {}, dict(SAIN), False, False, False
        self.cle = self.pause = self.transition = False
        self.plan, self.caps = {}, {x: ['redemarrage'] for x in noms if x != nom}
        self.redemarrages = 0
        s = importlib.util.spec_from_file_location(f'kstore.agent.redemarrage_{nom}', R.__file__)
        self.m = m = importlib.util.module_from_spec(s)
        s.loader.exec_module(m)
        m.ETAT = str(tmp / f'{nom}.json')
        m.log = lambda t: None
        c = {'node': nom, 'cluster': 'c', 'mode': 'n3' if len(noms) == 3 else 'ap', 'nodes': [{'name': x} for x in noms]}
        c['peer'] = next(x for x in noms if x != nom)
        self.c = c
        m.ha = types.SimpleNamespace(conf=lambda: self.c, mode=lambda c: c['mode'], state=lambda: self.st, ressources=lambda c: ['kha'],
                                     drbd=lambda r: self.drbd, _boot_id=lambda: self.boot, capacites_des_autres=lambda c: self.caps)
        m.hacle = types.SimpleNamespace(ouvert=lambda: self.cle)
        m.priorite = types.SimpleNamespace(transition_ha=lambda: self.transition)
        m.voie = types.SimpleNamespace(_horloge=lambda: banc.t, en_pause=lambda: self.pause, arret_en_cours=lambda: self.arret, _lire=lambda p: self.plan,
                                       BASCULE=voie.BASCULE, MAJ_CLUSTER=voie.MAJ_CLUSTER)
        m.ha_voie = types.SimpleNamespace(question=self.question, CLE=ha_voie.CLE)
        m._essai = lambda: self.essai

    def question(self, c, nom, req, delai):
        n = self.banc.n[nom]
        self.banc.demandes.append((self.nom, nom, req['action']))
        self.banc.croiser()
        if n.muet or req['action'] in self.banc.perdus:
            return None
        r = n.m.repondre({**req, 'qui': self.nom, 'nonce': 'ab' * 16})
        self.banc.croiser()
        return None if req['action'] in self.banc.reponses_perdues else r

    def demande(self, motif='planifie'):
        return self.m.reserver(motif)

    def redemarre(self):
        """Machine éteinte puis revenue : même fichier d'état, moteur neuf, copie pas encore resynchronisée."""
        self.redemarrages += 1
        self.boot, self.arret = f'b{self.redemarrages}', False
        self.m._vus.clear()
        self.drbd = dict(SAIN, cs='SyncTarget', disk='Inconsistent')

    @property
    def etat(self):
        return self.m._lire()


@pytest.fixture
def banc(tmp_path):
    def creer(*noms):
        b = types.SimpleNamespace(t=1000.0, n={}, demandes=[], perdus=set(), reponses_perdues=set(), croiser=lambda: None)
        for x in noms:
            b.n[x] = Noeud(b, x, noms, tmp_path)
        return b
    return creer


@pytest.fixture
def deux(banc):
    b = banc('n1', 'n2')
    b.a, b.b = b.n['n1'], b.n['n2']
    return b


def ensemble(banc, motifs):
    """Tous les nœuds demandent au même instant, dans des fils qui se croisent à chaque message."""
    depart, out = threading.Barrier(len(motifs)), {}

    def un(n, motif):
        depart.wait()
        out[n.nom] = n.demande(motif)['accord']
    fils = [threading.Thread(target=un, args=(banc.n[x], mo)) for x, mo in motifs.items()]
    [f.start() for f in fils]
    [f.join(20) for f in fils]
    assert len(out) == len(motifs)
    return sorted(x for x, ok in out.items() if ok)


# ================================================================================================ courses
@pytest.mark.parametrize('noms', [('n1', 'n2'), ('n1', 'n2', 'n3')])
@pytest.mark.parametrize('motif', ['planifie', 'integrite', 'demande', 'mele'])
def test_demandes_simultanees_un_seul_accord(banc, noms, motif):
    """Même premier passage, puis chaque reprise dix minutes plus tard : jamais deux, et jamais zéro par blocage mutuel."""
    alea = random.Random(7)
    for tour in range(25):
        b = banc(*noms)
        b.croiser = lambda: threading.Event().wait(alea.random() / 2000)
        for n in b.n.values():
            n.m._ecrire({})
        motifs = {x: (['planifie', 'integrite', 'demande'][i] if motif == 'mele' else motif) for i, x in enumerate(noms)}
        restants = dict(motifs)
        while restants:                                      # reprise > 0 : les mêmes, encore ensemble
            gagnants = ensemble(b, restants)
            assert len(gagnants) == 1, (tour, gagnants)
            g = b.n[gagnants[0]]
            assert not any(n.demande('integrite')['accord'] for n in b.n.values())
            g.redemarre()
            b.t += 600
            assert not any(b.n[x].demande(mo)['accord'] for x, mo in restants.items())     # pas encore resynchronisé
            g.drbd = dict(SAIN)
            g.m.veiller()
            assert all(n.etat == {} for n in b.n.values())
            del restants[g.nom]


def test_les_deux_ont_dit_plus_tard_ensemble(deux):
    """Le défaut d'origine : réplication en retard au premier passage, puis les deux reviennent ensemble dix minutes après."""
    for n in (deux.a, deux.b):
        n.drbd = dict(SAIN, cs='SyncSource', peer_disk='Inconsistent')
    assert ensemble(deux, {'n1': 'planifie', 'n2': 'planifie'}) == [] and not deux.demandes
    for n in (deux.a, deux.b):
        n.drbd = dict(SAIN)
    deux.t += 600
    assert len(ensemble(deux, {'n1': 'planifie', 'n2': 'planifie'})) == 1


def test_entre_l_accord_et_l_arret_l_autre_ne_passe_pas(deux):
    """DRBD encore connecté et à jour : seul l'accord retient l'autre nœud."""
    assert deux.b.demande()['accord'] is True
    r = deux.a.demande('integrite')
    assert r['accord'] is False and r['raison'] == R.DEJA.format('n2')
    assert deux.b.demande('integrite')['accord'] is False    # le même nœud, second motif : un seul redémarrage à la fois


def test_deux_demandes_du_meme_noeud(deux):
    """La seconde, refusée chez elle, ne doit pas annuler chez l'autre nœud l'accord de la première."""
    vus = []

    def croiser():
        deux.croiser = lambda: None
        vus.append(deux.b.demande('integrite'))
    deux.croiser = croiser                                   # n2 : sa demande n'est pas encore notée quand il interroge n1
    assert deux.b.demande('planifie')['accord'] is True
    assert vus == [{'accord': False, 'raison': R.DEJA.format('n2')}]
    assert deux.a.etat['accorde']['id'] == deux.b.etat['mien']['id'] and not deux.b.m._demandes


# ================================================================================================ autre nœud
def test_pair_muet_pas_d_accord(deux):
    deux.b.muet = True
    r = deux.a.demande()
    assert r == {'accord': False, 'raison': R.MUET.format('n2')} and deux.a.etat == {}


def test_pair_plus_ancien(deux):
    for caps in ([], ['verif', 'cle']):
        deux.a.caps = {'n2': caps}
        r = deux.a.demande()
        assert r['accord'] is False and r['raison'] == R.ANCIEN.format('n2') and deux.a.etat == {}
    assert not [d for d in deux.demandes if d[2] == 'prendre']
    deux.a.caps = {'n2': None}                               # battements muets : on demande quand même
    assert deux.a.demande()['accord'] is True


def test_pair_plus_ancien_sur_le_vrai_canal():
    """Le démon d'une version précédente ferme la connexion sans répondre à une question inconnue : muet, donc refus."""
    import inspect
    s = inspect.getsource(had.Demon.serveur_tcp)
    assert "'redemarrage'" in s and 'else:' not in s.split("m.get('k') == 'support'")[1].split('class S')[0].replace('else {', '')
    assert R.CAP in had.CAPACITES


@pytest.mark.parametrize('ou', ['a', 'b'])
@pytest.mark.parametrize('champ, valeur, dit', [
    ('st', {'maintenance': True}, R.MAINTENANCE), ('st', {'arret': True}, R.MAINTENANCE), ('st', {'coupe_lien': True}, R.MAINTENANCE),
    ('cle', True, ha_voie.CLE), ('pause', True, voie.BASCULE), ('plan', {'etat': 'en_cours'}, voie.MAJ_CLUSTER),
    ('transition', True, R.TRANSITION), ('arret', True, R.ARRET), ('essai', True, R.ESSAI),
    ('drbd', dict(SAIN, cs='WFConnection'), 'réplication non à jour'), ('drbd', {'up': False}, 'réplication non à jour'),
    ('drbd', dict(SAIN, peer_disk='Outdated'), 'réplication non à jour')])
def test_refus_des_deux_cotes(deux, ou, champ, valeur, dit):
    setattr(getattr(deux, ou), champ, valeur)
    r = deux.a.demande()
    assert r['accord'] is False and dit in r['raison'] and deux.a.etat == deux.b.etat == {}
    setattr(getattr(deux, ou), champ, getattr(Noeud(deux, 'n1', ('n1', 'n2'), __import__('pathlib').Path('/nonexistent')), champ))
    assert deux.a.demande()['accord'] is True


def test_essai_demande_par_un_administrateur(deux):
    deux.a.essai = True
    assert deux.a.demande('demande')['accord'] is True


def test_plan_pas_en_cours_ne_retient_pas(deux):
    deux.b.plan = {'etat': 'arrete'}
    assert deux.a.demande()['accord'] is True


@pytest.mark.parametrize('champ, valeur', [('qui', 'intrus'), ('qui', 'n2'), ('cluster', 'autre'), ('id', 'x'), ('id', None), ('nonce', ''),
                                           ('action', 'autre')])
def test_question_invalide(deux, champ, valeur):
    q = {'qui': 'n1', 'cluster': 'c', 'id': '1' * 32, 'nonce': '2' * 32, 'action': 'prendre', champ: valeur}
    with pytest.raises(ValueError):
        deux.b.m.repondre(q)
    assert deux.b.etat == {}


# ================================================================================================ abandon, expiration, messages perdus
def test_abandon_dit_par_le_socle(deux):
    deux.a.demande()
    assert deux.a.m.abandonner() == {'rendu': True} and deux.a.etat == deux.b.etat == {}
    assert deux.b.demande()['accord'] is True and deux.a.m.abandonner() == {'rendu': False}


def test_abandon_ignore_si_l_arret_a_commence(deux):
    deux.a.demande()
    deux.a.arret = True
    assert deux.a.m.abandonner() == {'rendu': False} and deux.b.etat['accorde']['qui'] == 'n1'


def test_abandon_silencieux(deux):
    """Socle qui ne dit rien : accord rendu quelques minutes après, sauf si l'arrêt a commencé, même lent."""
    deux.a.demande()
    deux.t += R.ABANDON - 1
    deux.a.m.veiller()
    assert deux.b.etat['accorde']
    deux.t += 2
    deux.a.arret = True
    deux.a.m.veiller()
    deux.b.m.veiller()
    assert deux.b.etat['accorde'] and deux.a.etat['mien']
    deux.a.arret = False
    deux.a.m.veiller()
    assert deux.a.etat == deux.b.etat == {}


def test_noeud_mort_accord_expire(deux):
    deux.a.demande()
    deux.a.muet = True
    deux.t += R.DUREE - 1
    deux.b.m.veiller()
    assert deux.b.m.en_cours() == R.DEJA.format('n1')
    deux.t += 2
    assert deux.b.m.en_cours() is None                       # sans attendre la minute suivante
    deux.b.m.veiller()
    assert deux.b.etat == {}
    assert R.DUREE > R.ABANDON + R.ACQUISITION + 600


def test_expiration_apres_un_redemarrage_de_celui_qui_a_accorde(deux):
    """Horloge d'un autre démarrage : l'accord repart de zéro, jamais expiré trop tôt, jamais éternel."""
    deux.a.demande()
    deux.a.muet = True
    deux.b.redemarre()
    deux.t = 5.0                                             # horloge du démarrage, repartie de zéro
    assert deux.b.m.en_cours()
    deux.t += R.DUREE + 1
    assert deux.b.m.en_cours() is None


@pytest.mark.parametrize('perdus, reponses', [({'rendre'}, set()), (set(), {'prendre'})])
def test_message_perdu_verifie_par_celui_qui_a_accorde(deux, perdus, reponses):
    deux.perdus, deux.reponses_perdues = perdus, reponses
    r = deux.a.demande()
    if reponses:
        assert r['accord'] is False and deux.b.etat == {}    # réponse perdue : rendu quand même
        return
    deux.a.m.abandonner()
    assert deux.a.etat == {} and deux.b.etat['accorde']
    deux.b.m.veiller()
    assert deux.b.etat['accorde']
    deux.t += R.VERIFIER + 1
    deux.b.m.veiller()
    assert deux.b.etat == {}


def test_accord_tenu_pas_leve_par_la_verification(deux):
    deux.a.demande()
    deux.a.redemarre()
    deux.t += R.VERIFIER + 1
    deux.b.m.veiller()
    deux.a.muet = True
    deux.b.m.veiller()                                       # muet : rien n'est levé avant l'expiration
    assert deux.b.etat['accorde']['qui'] == 'n1'


def test_rendu_tardif_n_annule_pas_un_accord_plus_recent(deux):
    deux.perdus = {'rendre'}
    deux.a.demande()
    vieux = deux.a.etat['mien']['id']
    deux.a.m.abandonner()
    deux.perdus = set()
    assert deux.a.demande()['accord'] is True                # le même nœud redemande : son nouvel accord remplace l'ancien
    q = {'qui': 'n1', 'cluster': 'c', 'id': vieux, 'nonce': '2' * 32, 'action': 'rendre'}
    deux.b.m.repondre(q)
    assert deux.b.etat['accorde']['id'] == deux.a.etat['mien']['id']


def test_accords_trop_lents(deux):
    deux.croiser = lambda: setattr(deux, 't', deux.t + R.ACQUISITION)
    assert deux.a.demande() == {'accord': False, 'raison': R.LENT} and deux.a.etat == deux.b.etat == {}


def test_moteur_arrete_pendant_la_demande(deux):
    deux.a.m._poser(deux.a.c, 'planifie', '1' * 32)
    deux.t += R.ACQUISITION + 61
    deux.a.m.veiller()
    assert deux.a.etat == {}


def test_disque_plein_pas_d_accord(deux):
    deux.b.m.write_atomic = lambda *a: (_ for _ in ()).throw(OSError(28, 'plein'))
    with pytest.raises(OSError):
        deux.a.demande()
    assert deux.a.etat == {}


@pytest.mark.parametrize('octets', [b'{', b'\xff\xfe', b'[]', b'{"accorde": {"qui": "n1"}}', b'{"mien": {"id": "1", "boot": "b0", "etat": "x"}}'])
def test_etat_illisible_retient_puis_expire(deux, octets):
    with open(deux.b.m.ETAT, 'wb') as f:
        f.write(octets)
    assert deux.b.m.en_cours()                               # lu par ha.status : jamais d'exception
    assert deux.b.demande()['accord'] is False and deux.a.demande()['accord'] is False
    deux.t += R.DUREE + 1
    deux.b.m.veiller()
    assert deux.a.demande()['accord'] is True


def test_noeud_a_l_etat_illisible_garde_l_accord_de_l_autre(deux):
    """Il ne sait plus s'il redémarre : l'autre n'en profite pas pour entrer en maintenance."""
    deux.a.demande()
    with open(deux.a.m.ETAT, 'wb') as f:
        f.write(b'{')
    deux.t += R.VERIFIER + 1
    deux.b.m.veiller()
    assert deux.b.etat['accorde']['qui'] == 'n1' and deux.b.m.en_cours()


# ================================================================================================ retour du nœud
def test_rendu_seulement_une_fois_a_jour_et_valide(deux):
    deux.a.demande('demande')
    deux.a.redemarre()
    deux.a.essai = True
    deux.a.m.veiller()
    assert deux.b.etat['accorde']
    deux.a.drbd = dict(SAIN)
    deux.a.m.veiller()
    assert deux.b.etat['accorde']                            # version à l'essai : elle peut encore redémarrer seule
    deux.a.essai = False
    deux.a.m.veiller()
    assert deux.a.etat == deux.b.etat == {}


def test_noeud_seul_ou_sorti_du_cluster(deux):
    deux.a.demande()
    deux.b.c = dict(deux.b.c, peer='n9')                     # n1 remplacé : son accord ne compte plus
    assert deux.b.m.en_cours() is None
    deux.a.c = None
    assert deux.a.demande()['accord'] is True and deux.a.m.en_cours() is None
    deux.a.m.veiller()
    assert deux.a.m._lire() == {}


# ================================================================================================ maintenance, mise en service, cluster
def test_maintenance_et_redemarrage_s_excluent(deux):
    with deux.b.m.entree_maintenance():
        assert R.ENTREE in deux.a.demande()['raison']
        with deux.b.m.entree_maintenance():                  # bascule de chaque ressource pendant l'entrée
            pass
        assert R.ENTREE in deux.a.demande()['raison']
    assert deux.a.demande()['accord'] is True
    for n in (deux.a, deux.b):
        with pytest.raises(PlanError, match='redémarrage de n1'):
            with n.m.entree_maintenance():
                pass
        with n.m.entree_maintenance(False):                  # sortie, ou bascule sans maintenance : jamais retenue
            pass
    deux.a.redemarre()
    with deux.a.m.entree_maintenance():                      # revenu, copie en retard : sa maintenance reste possible
        pass


def test_les_deux_portes_de_la_maintenance_sont_gardees(monkeypatch):
    vus = []

    @R.contextlib.contextmanager
    def garde(on=True):
        vus.append(on)
        raise PlanError('retenu')
        yield
    monkeypatch.setattr(R, 'entree_maintenance', garde)
    monkeypatch.setattr(ha, 'enabled', lambda: True)
    for f in (lambda: ha.set_maintenance(True), lambda: ha.demote(True), lambda: ha.demote(False)):
        with pytest.raises(PlanError, match='retenu'):
            f()
    assert vus == [True, True, False]


def test_mise_en_service_attend(monkeypatch):
    monkeypatch.setattr(ha, 'conf', lambda: dict(C))
    monkeypatch.setattr(ha, 'state', lambda: {'maintenance': True})
    monkeypatch.setattr(ha_voie.hacle, 'ouvert', lambda: False)
    monkeypatch.setattr(R, 'en_cours', lambda: 'x')
    assert ha_voie.raison() == ha_voie.raison(pair=False) == ha_voie.REDEMARRE
    assert 'restarting' in voie.en_anglais(ha_voie.REDEMARRE)


def test_mise_a_jour_du_cluster_et_maintenance_refusees_par_le_demon():
    d = had.Demon.__new__(had.Demon)
    d.local = {'redemarrage': 'un redémarrage de x'}
    with pytest.raises(ValueError, match='redémarrage de x'):
        d.verifier_entree()
    r = {'node': 'x', 'redemarrage': 'un redémarrage de x'}
    vue = {'peer': 'y', 'deux_chemins': True}
    noeuds = [c for c in majcluster.controles(r, {'node': 'y'}, vue) if c['id'] == 'noeuds'][0]
    assert noeuds['ok'] is False and 'redémarrage de x' in noeuds['detail']
    assert [c for c in majcluster.controles({'node': 'x'}, {'node': 'y'}, vue) if c['id'] == 'noeuds'][0]['ok'] is True


# ================================================================================================ crochets, moteur, canal
def test_crochet_du_socle(monkeypatch, capsys):
    from kstore import cli
    rep = {'accord': True, 'raison': 'r'}
    vus = []
    monkeypatch.setattr(cli, 'call', lambda op, a, **k: (vus.append((op, a)), rep)[1])
    alertes = []
    monkeypatch.setattr(sk, 'alerte', lambda *a: alertes.append(a))
    for motif in ('planifie', 'integrite', 'demande'):
        for reprise in ('0', '7'):
            assert cli._socle(['socle-nettoyage-pret', motif, reprise]) == 0
    assert vus[2] == ('ha.redemarrage_reserver', {'motif': 'integrite'}) and len(vus) == 6
    assert set(alertes) == {('socle-nettoyage', 'ok', '')}
    rep['accord'] = False
    assert cli._socle(['socle-nettoyage-pret', 'planifie', '3']) == 75 and 'r : plus tard' in capsys.readouterr().out
    assert cli._socle(['socle-nettoyage-pret', 'demande', '0']) == 1 and 'r : refusé' in capsys.readouterr().out
    for e in (SystemExit('moteur injoignable'), OSError('x')):
        monkeypatch.setattr(cli, 'call', lambda *a, _e=e, **k: (_ for _ in ()).throw(_e))
        assert cli._socle(['socle-nettoyage-pret', 'planifie']) == 75
        assert voie.crochet(['apres', 'nettoyage', 'annulee']) == 0
    monkeypatch.setattr(cli, 'call', lambda op, a, **k: vus.append(op))
    assert voie.crochet(['apres', 'nettoyage', 'annulee']) == 0 and vus[-1] == 'ha.redemarrage_abandonner'


def test_operations_du_moteur(monkeypatch):
    """Jamais sous le verrou des mutations : le bouton le tient pendant que l'autre nœud, qui a pu cliquer aussi, doit répondre."""
    for op in ('ha.redemarrage', 'ha.redemarrage_reserver', 'ha.redemarrage_abandonner'):
        assert server.OPS[op][0] is False
    for op in ('ha.redemarrage_reserver', 'ha.redemarrage_abandonner'):
        with pytest.raises(PlanError, match='root'):
            server.OPS[op][1]({'_uid': 1000, 'motif': 'planifie'})
    vus = []
    monkeypatch.setattr(server, '_sk', lambda: types.SimpleNamespace(nettoyage=lambda *a: (vus.append((a, server.MUT.locked())), {'resultat': 'redémarrage'})[1]))
    server.executer('socle.nettoyage', *server.OPS['socle.nettoyage'], {})
    assert vus == [((True, 'demande'), False)]               # motif d'un administrateur ; une reprise HA n'attend pas derrière


@pytest.mark.parametrize('rc, resultat', [(0, 'refusé'), (1, 'différé')])
def test_bouton_remis_par_le_socle_refuse(monkeypatch, rc, resultat):
    """Image en cours d'écriture : le socle programme lui-même un nouvel essai. Il est retiré ; s'il ne peut pas l'être, la réponse le dit."""
    lances = []
    monkeypatch.setattr(server, '_sk', lambda: types.SimpleNamespace(nettoyage=lambda *a: {'resultat': 'différé', 'detail': 'écriture'}))
    monkeypatch.setattr(server, 'run', lambda a, **k: (lances.append(a), types.SimpleNamespace(returncode=rc))[1])
    assert server._socle_nettoyage({}) == {'resultat': resultat, 'detail': 'écriture'}
    assert lances == [['systemctl', 'stop', 'socle-nettoyage-demande-*.timer']]


@pytest.mark.parametrize('motif, essayee', [('demande', True), ('planifie', False), ('integrite', False)])
def test_bouton_essaie_l_image_en_attente(monkeypatch, motif, essayee):
    """Vrai code du socle livré : le motif envoyé par le bouton ne reporte pas l'essai de l'image en attente."""
    from test_restes_socle import RACINE
    monkeypatch.syspath_prepend(f'{RACINE}/packaging/socle-immuable/bin')
    s = importlib.util.spec_from_file_location('socle_nettoyage', f'{RACINE}/packaging/socle-immuable/bin/socle.py')
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    reports, redemarres = [], []
    monkeypatch.setattr(m, '_nettoyage_reporter', lambda x: (reports.append(1), (0, x))[1])
    for nom, f in (('app_conf', dict), ('journal', lambda *a: None), ('en_essai', lambda: False), ('deux_images', lambda: False),
                   ('redemarrer_complet', lambda: (redemarres.append(1), 0)[1])):
        monkeypatch.setattr(m, nom, f)
    # socle 0.0.3 et suivants
    monkeypatch.setattr(m, '_arret_en_cours', lambda: False, raising=False)
    monkeypatch.setattr(m, '_verrou_maj', lambda *a, **k: contextlib.nullcontext(True), raising=False)
    assert m.nettoyage(True, motif)['resultat'] == 'redémarrage' and redemarres == [1] and bool(reports) is not essayee


def test_question_sur_le_vrai_canal(monkeypatch, tmp_path):
    """Deux versions du démon, vrai serveur TCP signé : le nœud qui répond reçoit le nom du signataire, pas un nom écrit dans la question."""
    import socket
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    vus = []
    monkeypatch.setattr(had, 'agent', lambda op, a=None, timeout=0: (vus.append((op, a)), {
        'nonce': a['nonce'], 'node': C['peer'], 'cluster': C['cluster'], 'accord': True})[1])
    prets, vrai = threading.Event(), had.socketserver.TCPServer.server_activate
    monkeypatch.setattr(had.socketserver.TCPServer, 'server_activate', lambda self: (vrai(self), prets.set())[0])
    d = types.SimpleNamespace(sig=had.Signe(CLE.encode(), C['peer']), c={'port_ha': port})
    threading.Thread(target=had.Demon.serveur_tcp, args=(d,), daemon=True).start()
    assert prets.wait(5)
    monkeypatch.setattr(ha, 'KEY', str(tmp_path / 'ha.key'))
    (tmp_path / 'ha.key').write_text(CLE)
    monkeypatch.setattr(ha_voie.hacle, 'ETAT', str(tmp_path / 'cle.json'))
    monkeypatch.setattr(ha_voie, '_adresses', lambda c, nom: ('127.0.0.1',))
    c = dict(C, port_ha=port)
    m = ha_voie.question(c, C['peer'], {'k': 'redemarrage', 'action': 'prendre', 'id': '1' * 32, 'cluster': C['cluster'], 'qui': 'intrus'}, 5)
    assert m['accord'] is True and vus[0][0] == 'ha.redemarrage' and vus[0][1]['qui'] == C['node'] and vus[0][1]['id'] == '1' * 32
    assert ha_voie.question(c, C['peer'], {'k': 'question-d-une-version-suivante'}, 5) is None      # non comprise : muet


def test_etat_garde_dans_le_dossier_de_root():
    assert R.ETAT.startswith('/var/lib/kstore-agent/')


def test_alerte_d_une_demande_refusee_pas_gardee(monkeypatch):
    from kstore.agent import alertes
    vus = []
    monkeypatch.setattr(alertes, 'signaler', lambda *a: vus.append(a[0]))
    sk.alerte('socle-nettoyage', 'warn', 'redémarrage « nettoyage » non fait (demande) : x')
    assert not vus
    sk.alerte('socle-nettoyage', 'warn', 'redémarrage « nettoyage » non fait (planifie) : x')
    assert vus == ['socle-nettoyage']
