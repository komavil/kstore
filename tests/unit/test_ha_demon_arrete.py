"""Bascule automatique après le redémarrage d'un nœud : le moteur ne se bloque pas sur une unité qui l'attend, kstore-ha démarre et est relancé,
son arrêt se voit en rouge, et un démon revenu tard ne fait jamais deux actifs. Panne relevée au banc : nfs-server attendait
kstore-drbd-arret, qui attendait le moteur, qui attendait nfs-server ; kstore-ha n'était plus jamais lancé."""
import configparser
import socket
import subprocess
import time
from pathlib import Path

import pytest

from kstore import had, voie
from kstore.agent import alertes, ha, sysrun
from kstore.api import dashboard

UNITES = Path(__file__).resolve().parents[2] / 'packaging/systemd'


def unite(nom):
    c = configparser.ConfigParser(strict=False, interpolation=None)
    c.optionxform = str
    c.read(UNITES / nom)
    return c


def test_kstore_ha_demarre_meme_si_le_moteur_echoue_puis_se_relance_toujours():
    c = unite('kstore-ha.service')
    assert 'Requires' not in c['Unit'] and 'BindsTo' not in c['Unit']
    assert 'kstore-agent.service' in c['Unit']['Wants'].split() and c['Unit']['PartOf'] == 'kstore-agent.service'
    assert 'kstore-agent.service' in c['Unit']['After'].split()              # ne décide rien avant que le moteur ait fini sa reprise
    assert c['Unit']['StartLimitIntervalSec'] == '0' and c['Service']['Restart'] == 'always'


@pytest.mark.parametrize('nom', ['kstore-nfs@.service', 'kstore-s3.service'])
def test_unite_demarree_par_le_moteur_ne_l_attend_pas(nom):
    assert 'kstore-agent.service' not in unite(nom)['Unit']['After'].split()


JOBS = ('126 kstore-agent.service start running\n130 kstore-drbd-arret.service start waiting\n'
        '148 nfs-server.service start waiting\n')
APRES = {'nfs-server.service': 'network.target kstore-drbd-arret.service', 'kstore-drbd-arret.service': 'network.target kstore-agent.service',
         'rsyslog.service': 'network.target'}


@pytest.fixture
def systemd(monkeypatch):
    lances, etat = [], {'jobs': JOBS}

    def faux(argv, **kw):
        if argv[1] == 'list-jobs':
            return subprocess.CompletedProcess(argv, 0, etat['jobs'], '')
        if argv[1] == 'show':
            return subprocess.CompletedProcess(argv, 0, APRES.get(argv[-1], ''), '')
        lances.append((argv, kw.get('timeout')))
        return subprocess.CompletedProcess(argv, 0, '', '')
    monkeypatch.setattr(sysrun.subprocess, 'run', faux)
    return lances, etat


def test_demarrage_du_moteur_sans_attente_croisee(systemd, monkeypatch):
    lances, etat = systemd
    monkeypatch.setattr(sysrun, 'DEMARRAGE', True)
    sysrun.systemctl('start', 'nfs-server.service')                          # cas du banc : par kstore-drbd-arret
    sysrun.systemctl('restart', 'rsyslog.service')
    assert [a for a, _ in lances] == [['systemctl', '--no-block', 'start', 'nfs-server.service'], ['systemctl', 'restart', 'rsyslog.service']]
    assert lances[1][1] == sysrun.ATTENTE_DEMARRAGE
    lances.clear()
    etat['jobs'] = ''                                                         # moteur relancé hors démarrage de la machine
    sysrun.systemctl('start', 'nfs-server.service')
    assert lances[0][0] == ['systemctl', 'start', 'nfs-server.service']


def test_hors_demarrage_rien_ne_change(systemd):
    lances, _ = systemd
    sysrun.systemctl('start', 'nfs-server.service')
    assert lances == [(['systemctl', 'start', 'nfs-server.service'], 600)]


def test_attente_bornee_au_demarrage(monkeypatch):
    monkeypatch.setattr(sysrun, 'DEMARRAGE', True)
    monkeypatch.setattr(sysrun, 'attend_le_moteur', lambda u: False)

    def bloque(argv, **kw):
        raise subprocess.TimeoutExpired(argv, kw['timeout'])
    monkeypatch.setattr(sysrun.subprocess, 'run', bloque)
    assert sysrun.systemctl('start', 'x.service', check=False).returncode == 124
    with pytest.raises(sysrun.CmdError):
        sysrun.systemctl('start', 'x.service')


# ------------------------------------------------------------------ veille
ST = {'peer': 'n2', 'pairs_coupes': []}


@pytest.mark.parametrize('st, d, attendu', [
    (ST, None, {'ok': False, 'local': False, 'muets': [], 'chemins': {}, 'stockage': {}}),
    (ST, {'peer_alive': True, 'peers_alive': None}, {'ok': True, 'local': True, 'muets': [], 'chemins': {}, 'stockage': {}}),
    (ST, {'peer_alive': False}, {'ok': False, 'local': True, 'muets': ['n2'], 'chemins': {}, 'stockage': {}}),
    ({}, {'peer_alive': None, 'peers_alive': {'n2': True, 'n3': False}}, {'ok': False, 'local': True, 'muets': ['n3'], 'chemins': {}, 'stockage': {}}),
    ({**ST, 'pairs_coupes': ['n2']}, {'peer_alive': False}, {'ok': True, 'local': True, 'muets': [], 'chemins': {}, 'stockage': {}}),
    ({**ST, 'coupe_lien': True}, {'peer_alive': False}, {'ok': True, 'local': True, 'muets': [], 'chemins': {}, 'stockage': {}}),
    ({**ST, 'redemarrage': 'n2 redémarre'}, {'peer_alive': False}, {'ok': True, 'local': True, 'muets': [], 'chemins': {}, 'stockage': {}})])
def test_bascule_auto(st, d, attendu):
    assert ha.bascule_auto(st, d) == attendu


@pytest.fixture
def veille(monkeypatch):
    lances, e = [], {'etat': 'inactive', 'st': {}, 'pause': None}
    monkeypatch.setattr(ha, 'enabled', lambda: True)
    monkeypatch.setattr(ha, 'conf', lambda: {'peer': 'n2'})
    monkeypatch.setattr(ha, 'state', lambda: e['st'])
    monkeypatch.setattr(ha, '_maint_status', lambda st: {})
    monkeypatch.setattr(ha, '_demon_repond', lambda: None)
    monkeypatch.setattr(ha, '_bascule', {})
    monkeypatch.setattr(ha, 'unit_props', lambda u: {'ActiveState': e['etat']})
    monkeypatch.setattr(ha, 'run', lambda a, **k: lances.append(a))
    monkeypatch.setattr(voie, 'en_pause', lambda: e['pause'])
    monkeypatch.setattr(voie, 'arret_en_cours', lambda: False)
    return lances, e


def test_demon_arrete_relance_au_deuxieme_releve(veille):
    lances, _ = veille
    n = ha.veiller_demon(0)
    assert n == 1 and not lances and ha._bascule['ok'] is False
    ha.veiller_demon(n)
    assert ['systemctl', 'start', '--no-block', 'kstore-ha.service'] in lances


@pytest.mark.parametrize('cle, val', [('etat', 'active'), ('etat', 'activating'), ('st', {'maintenance': True}), ('pause', {'voie': 'services'})])
def test_demon_jamais_relance_a_tort(veille, cle, val):
    lances, e = veille
    e[cle] = val
    assert ha.veiller_demon(5) == 0 and not lances


def test_arret_vu_en_rouge_dans_les_alertes_et_le_tableau_de_bord():
    st = {'enabled': True, 'role': 'active', 'drbd': {'up': True, 'cs': 'Connected', 'disk': 'UpToDate'}}
    ko = {'ok': False, 'local': False, 'muets': []}
    p, _ = alertes.problemes_ha({**st, 'bascule': ko}, None, 'n1')
    assert [(x['level'], x['code']) for x in p] == [('danger', 'ha_demon')]
    assert 'Bascule automatique arrêtée' in alertes.titre(p[0]) and 'Automatic failover stopped' in alertes.titre(p[0], 'en')
    p, _ = alertes.problemes_ha({**st, 'bascule': {'ok': False, 'local': True, 'muets': ['n2']}}, None, 'n1')
    assert [x['code'] for x in p] == ['ha_pair_muet'] and 'n2' in alertes.titre(p[0])
    for b in ({}, {'ok': True, 'local': True, 'muets': []}):
        assert alertes.problemes_ha({**st, 'bascule': b}, None, 'n1')[0] == []
    assert dashboard.texte_bascule(ko).endswith('ce nœud')


# ------------------------------------------------------------------ jamais deux actifs
@pytest.fixture
def demon(monkeypatch):
    d = had.Demon.__new__(had.Demon)
    d.c = {'node': 'n1', 'peer': 'n2', 'peer_ip': '127.0.0.1', 'peer_mgmt': '127.0.0.1', 'port_ha': 0}
    d.local = {'role': 'passive', 'was_active': True, 'drbd': {'disk': 'UpToDate', 'cs': 'Connecting', 'peer_role': 'Unknown'}}
    d.pair, d.vu, d.aa, d.alerte = {}, {'repl': 0.0, 'mgmt': 0.0}, False, ''
    d.pair_vu_actif, d.depart, d.annonce = False, time.time() - 60, time.time()
    d.perte_depuis, d.essai_agregat = None, 0.0
    d.actes = []
    d.action = lambda op, args=None, quoi='': d.actes.append(op)
    d.conns_pair = lambda r: []
    monkeypatch.setattr(had, 'agent', lambda *a, **k: {})
    return d


def test_demon_revenu_tard_ne_prend_rien_si_la_machine_du_pair_repond(demon):
    with socket.socket() as s:                    # port libre, personne n'écoute : connexion refusée = machine allumée, démon arrêté
        s.bind(('127.0.0.1', 0))
        demon.c['port_ha'] = s.getsockname()[1]
        demon.decider()
    assert demon.actes == [] and demon.alerte == had.MSG_DEBOUT


def test_pair_vraiment_arrete_le_service_reprend(demon, monkeypatch):
    def muet(*a, **k):
        raise TimeoutError
    monkeypatch.setattr(had.socket, 'create_connection', muet)
    demon.decider()
    assert demon.actes == ['ha.promote']


def test_bascule_ordinaire_inchangee(demon, monkeypatch):
    """Pair entendu actif puis muet : bascule immédiate, sans contrôle supplémentaire."""
    monkeypatch.setattr(demon, 'pair_debout', lambda: pytest.fail('contrôle inutile'))
    demon.pair_vu_actif, demon.local['was_active'] = True, False
    demon.decider()
    assert demon.actes == ['ha.promote']


def test_sortie_de_commande_hors_utf8_n_arrete_rien():
    """Un octet qui n'est pas de l'UTF-8 dans la sortie d'une commande interrompait la promotion (UnicodeDecodeError)."""
    assert sysrun.run(['printf', r'a\314b'], quiet=True).stdout == 'a\\xccb'
    assert sysrun.run(['printf', r'a\314b\n'], stream=True, quiet=True).stdout == 'a\\xccb\n'


# --- lecture ratée pendant une bascule : refaite, puis la reprise incomplète est rejouée ---

def test_fichier_non_utf8_ne_fait_pas_echouer_un_releve(tmp_path):
    p = tmp_path / 'f'
    p.write_bytes(b'debut \xcc fin\n')
    assert sysrun.read(str(p)) == 'debut \\xcc fin\n'


def test_releve_rate_refait_une_fois(monkeypatch):
    class Moteur:
        def __init__(self, *suite):
            self.suite = list(suite)

        def build_plan(self, desired, confirme, sans_retrait=False):
            x = self.suite.pop(0)
            if isinstance(x, Exception):
                raise x
            return x
    monkeypatch.setattr(ha, 'run', lambda *a, **k: None)
    monkeypatch.setattr(ha, 'log', lambda *a: None)
    rate = UnicodeDecodeError('utf-8', b'\xcc', 0, 1, 'invalid continuation byte')
    assert ha._plan_reprise(Moteur(rate, ['u']), None) == ['u']
    with pytest.raises(UnicodeDecodeError):
        ha._plan_reprise(Moteur(rate, rate), None)
    m = Moteur(ha.PlanError('non'), ['u'])
    with pytest.raises(ha.PlanError):
        ha._plan_reprise(m, None)
    assert m.suite == [['u']]                                                 # refus motivé : pas rejoué


def test_reprise_incomplete_rejouee_sans_changer_de_noeud(monkeypatch):
    from tests.unit.test_chemin_stockage import demon
    d = demon('n1', monkeypatch)
    t, faits = [10_000.0], []
    monkeypatch.setattr(had.time, 'time', lambda: t[0])
    monkeypatch.setattr(had.time, 'monotonic', lambda: t[0])
    monkeypatch.setattr(had, 'journal', lambda *a: None)
    monkeypatch.setattr(had, 'agent', lambda *a, **k: None)
    d.essais, d.cede, d.annonce, d.perte_depuis, d.alerte, d.pair_vu_actif = {}, False, 0.0, None, '', False
    d.essai_agregat, d.dernier_rejoin, d.verrou = 0.0, None, had.threading.Lock()
    d.local = {'role': 'active', 'incomplete': True, 'maintenance': False, 'drbd': {'disk': 'UpToDate', 'role': 'Primary'}}

    def action(op, args, motif, *a, **k):
        faits.append((round(t[0]), op))
        raise RuntimeError('toujours rien')
    d.action = action
    for _ in range(1300):
        t[0] += 1
        try:
            d.decider()
        except AttributeError as e:
            pytest.fail(f'démon : {e}')
    promos = [x for x, op in faits if op == 'ha.promote']
    assert {op for _, op in faits} == {'ha.promote'}                          # jamais rendu ni redémarré
    assert len(promos) == had.ESSAIS + 2 and promos[1] - promos[0] == had.REESSAI and promos[-1] - promos[-2] == had.ECHEC_MEMOIRE
    d.action = lambda op, *a, **k: d.local.update(incomplete=False)
    t[0] += had.ECHEC_MEMOIRE
    d.decider()
    assert d.essais == {}
