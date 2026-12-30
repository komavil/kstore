# SPDX-License-Identifier: AGPL-3.0-or-later
"""3e chemin de surveillance entre les nœuds, par leurs adresses propres sur le réseau de stockage : vrais paquets entre deux
démons (127.0.0.x), un puis deux puis trois chemins coupés, sens unique, rejeu, pair d'une version sans ce chemin."""
import copy
import json
import threading
import time

import pytest

from kstore import had
from kstore.agent import alertes, ha, ha_voie, network

CLE = 'c' * 64
C = {'n1': {'node': 'n1', 'peer': 'n2', 'local_ip': '127.0.1.1', 'peer_ip': '127.0.1.2', 'mgmt_ip': '127.0.2.1', 'peer_mgmt': '127.0.2.2'},
     'n2': {'node': 'n2', 'peer': 'n1', 'local_ip': '127.0.1.2', 'peer_ip': '127.0.1.1', 'mgmt_ip': '127.0.2.2', 'peer_mgmt': '127.0.2.1'}}
ST = {'n1': '127.0.3.1/24', 'n2': '127.0.3.2/24'}


@pytest.mark.parametrize('ici,lui,sans', [
    ('10.0.30.1/24', '10.0.30.2/24', ''), ('', '10.0.30.2/24', 'ici'), ('10.0.30.1/24', '', 'pair'), ('10.0.30.1/24', '10.0.31.2/24', 'reseau'),
    ('10.0.30.1/24', '10.0.30.1/24', 'reseau'), ('10.0.30.1/24', '10.0.30.200/25', 'reseau'), ('10.0.30.1/24', 'fd00::1/64', 'adresse')])
def test_quand_le_chemin_existe(ici, lui, sans):
    assert had.chemin_stockage(ici, lui) == sans


class Fil:
    """Socket UDP de remplacement : un réseau par chemin, coupable, dans un sens ou dans les deux."""

    def __init__(self):
        self.coupes, self.boites, self.vus = set(), {}, []

    def socket(self, *a):
        fil = self

        class S:
            src = None

            def setsockopt(self, *a):
                pass

            def bind(self, ou):
                self.src = ou[0]

            def close(self):
                pass

            def sendto(self, data, ou):
                fil.vus.append((self.src, ou[0], data))
                if (self.src, ou[0]) not in fil.coupes and self.src.rsplit('.', 1)[0] not in fil.coupes:
                    fil.boites.setdefault(ou[0], []).append((data, self.src))
        return S()


def demon(nom, monkeypatch, aa=False):
    d = had.Demon.__new__(had.Demon)
    d.c = {**C[nom], 'port_ha': 7795, 'vip': '127.0.3.100', 'prefix': 24, 'cluster': 'c'}
    d.sig = had.Signe(CLE.encode(), nom)
    d.vu, d.pair, d.aa = {'repl': 0.0, 'mgmt': 0.0}, {}, aa
    d.st_pair, d.st_sans, d.st_depuis, d.st_ici, d.st_sock = {}, {}, {}, '', None
    d.depart, d.pair_vu_actif = time.time() - 100, False
    d.local = {'st_ip': ST[nom], 'role': 'active' if nom == 'n1' else 'passive'}
    return d


@pytest.fixture
def duo(monkeypatch):
    fil, etat = Fil(), {}
    monkeypatch.setattr(had.socket, 'socket', fil.socket)
    monkeypatch.setattr(had, '_ecrire', lambda *a: None)
    d = {n: demon(n, monkeypatch) for n in C}

    def agent(op, a=None, **k):
        n = etat['qui']
        if op == 'ha.pair_stockage':
            etat.setdefault('ops', []).append((n, a))
            d[n].local = {**d[n].local, 'st_pairs': {a['node']: a['ip']} if a['ip'] else {}}
        return d[n].local
    monkeypatch.setattr(had, 'agent', agent)

    def tour(caps=had.CAPACITES):
        """Un battement de chaque nœud sur ses chemins, reçu par l'autre, puis un tour de décision."""
        for n, x in d.items():
            m = {'k': 'hb', 'role': x.local['role'], 'st_ip': x.local.get('st_ip'), 'caps': caps, 'liens': x.local.get('liens'),
                 'entend': {x.c['peer']: round(time.time() - max(x.vu.values()), 1)}}
            for src, dst in ((x.c['local_ip'], x.c['peer_ip']), (x.c['mgmt_ip'], x.c['peer_mgmt'])):
                s = fil.socket()
                s.bind((src, 0))
                s.sendto(x.sig.emballer(m), (dst, 7795))
            x.envoyer_stockage(m, x.autres_noms())
        for n, x in d.items():
            recevoir(x, fil)
            etat['qui'] = n
            x.suivre_stockage()
    return d, fil, tour, etat


def recevoir(x, fil):
    """La vraie boucle de réception, sur les paquets arrivés."""
    lots = [p for ip in (x.c['local_ip'], x.c['mgmt_ip'], ST[x.c['node']].split('/')[0]) for p in fil.boites.pop(ip, [])]

    class Fini(Exception):
        pass

    class U:
        def setsockopt(self, *a): pass
        def bind(self, a): pass
        def recvfrom(self, n):
            if not lots:
                raise Fini
            data, src = lots.pop(0)
            return data, (src, 1)
    avant, had.socket.socket = had.socket.socket, lambda *a: U()
    try:
        with pytest.raises(Fini):
            x.ecouter_udp()
    finally:
        had.socket.socket = avant


def vieillir(d, s=11):
    for x in d.values():
        x.vu = {k: v and v - s for k, v in x.vu.items()}
        x.st_depuis = {k: v - s for k, v in x.st_depuis.items()}


def test_trois_chemins_puis_un_deux_trois_coupes(duo):
    d, fil, tour, etat = duo
    tour()
    tour()
    for x in d.values():
        assert set(x.vu) == {'repl', 'mgmt', 'st'} and set(x.etat_chemins()[x.c['peer']].values()) == {'ok'}
    assert [n for n, _ in etat['ops']] == ['n1', 'n2']                      # adresse notée une fois, pas à chaque battement
    st = [json.loads(p.split(b' ', 1)[1]) for s, t, p in fil.vus if s.startswith('127.0.3.')]
    assert st and all(m['ch'] == 'st' for m in st) and not any(t == '127.0.3.100' for _, t, _ in fil.vus)      # jamais l'adresse du cluster
    for i, (reseau, k) in enumerate((('127.0.1', 'repl'), ('127.0.2', 'mgmt'), ('127.0.3', 'st'))):
        fil.coupes.add(reseau)
        vieillir(d)
        tour()
        x = d['n2']
        assert x.etat_chemins()['n1'][k] == 'coupe'
        assert x.pair_vivant() is (i < 2)                                     # muet seulement une fois les trois coupés
    fil.coupes.clear()
    tour()
    assert d['n2'].pair_vivant() and set(d['n2'].etat_chemins()['n1'].values()) == {'ok'}


def test_requetes_aussi_par_le_stockage(duo):
    d, _, tour, _ = duo
    tour()
    assert d['n1'].adresses_de('n2') == ('127.0.1.2', '127.0.2.2', '127.0.3.2')


def test_redemarre_avec_le_stockage_seul(duo):
    """Adresse gardée sur disque : après un redémarrage, les deux autres réseaux coupés, le pair est entendu."""
    d, fil, tour, _ = duo
    tour()
    fil.coupes |= {'127.0.1', '127.0.2'}
    x = d['n2']
    x.vu, x.pair, x.st_pair, x.st_sans, x.st_depuis = {'repl': 0.0, 'mgmt': 0.0}, {}, {}, {}, {}
    tour()
    tour()
    assert x.pair_vivant() and x.pair['role'] == 'active'


def test_cable_debranche_coupe_mais_pas_oublie(duo):
    d, fil, tour, _ = duo
    tour()
    tour()
    d['n1'].local.update(st_ip='', liens={'st': False})
    fil.coupes.add('127.0.3')
    vieillir(d)
    tour()
    assert d['n1'].etat_chemins()['n2']['st'] == d['n2'].etat_chemins()['n1']['st'] == 'coupe'
    d['n1'].local.update(st_ip='', liens={'st': True})                           # adresse vraiment retirée : le chemin n'existe plus
    tour()
    tour()
    assert d['n2'].etat_chemins()['n1']['st'] == 'sans:pair' and d['n1'].etat_chemins()['n2']['st'] == 'sans:ici'
    assert 'st' not in d['n2'].vu and d['n2'].local['st_pairs'] == {}


def test_pair_d_une_version_sans_ce_chemin(duo):
    d, fil, tour, etat = duo
    tour(caps=['verif', 'cle', 'redemarrage'])
    tour(caps=['verif', 'cle', 'redemarrage'])
    assert all(set(x.vu) == {'repl', 'mgmt'} and x.etat_chemins()[x.c['peer']]['st'] == 'sans:version' for x in d.values())
    assert not [1 for s, _, _ in fil.vus if s.startswith('127.0.3.')] and 'ops' not in etat
    tour()
    tour()
    assert 'st' in d['n1'].vu


def test_ni_rejeu_ni_changement_de_chemin(duo):
    d, fil, tour, _ = duo
    tour()
    tour()
    x, vus = d['n2'], [p for p in fil.vus if p[1].startswith('127.0.3.2')]
    repl = [p for p in fil.vus if p[1] == '127.0.1.2'][-1][2]
    x.vu = dict.fromkeys(x.vu, 0.0)
    fil.boites['127.0.3.2'] = [(vus[-1][2], '127.0.3.1'), (repl, '127.0.3.1'), (d['n1'].sig.emballer({'k': 'hb', 'ch': 'st'}, b'autre'), '127.0.3.1'),
                               (d['n1'].sig.emballer({'k': 'hb', 'ch': 'st'}), '127.0.3.9')]
    fil.boites['127.0.1.2'] = [(d['n1'].sig.emballer({'k': 'hb', 'ch': 'st'}), '127.0.1.1')]
    recevoir(x, fil)
    assert set(x.vu.values()) == {0.0}
    fil.boites['127.0.3.2'] = [(d['n1'].sig.emballer({'k': 'hb', 'ch': 'st'}), '127.0.3.1')]
    recevoir(x, fil)
    assert x.vu['st']


def test_actif_actif_sens_unique_ne_garde_pas_la_ressource(duo):
    """n1 entend n2 par le stockage, n2 n'entend plus rien : pour n1 aussi, n2 est perdu, au même moment. Règles de majorité inchangées."""
    d, fil, tour, _ = duo
    for x in d.values():
        x.aa = True
    tour()
    tour()
    fil.coupes |= {'127.0.1', '127.0.2', ('127.0.3.1', '127.0.3.2')}
    vieillir(d, 9)
    tour()
    assert d['n1'].pair_vivant() and time.time() - d['n1'].vu['st'] > 8          # compté depuis la dernière fois où n2 l'a entendu
    vieillir(d, 2)
    tour()
    assert not d['n1'].pair_vivant() and not d['n2'].pair_vivant()


def test_trois_noeuds(monkeypatch):
    monkeypatch.setattr(had, '_ecrire', lambda *a: None)
    d = had.DemonN3.__new__(had.DemonN3)
    d.c = {'node': 'n1', 'port_ha': 7795, 'mgmt_ip': '127.0.2.1', 'local_ip': '127.0.1.1'}
    d.autres = {n: {'name': n, 'rep_ip': f'127.0.1.{i}', 'mgmt_ip': f'127.0.2.{i}'} for n, i in (('n2', 2), ('n3', 3))}
    d.sig, d.vus, d.hb = had.Signe(CLE.encode(), 'n1'), {n: {'repl': 0.0, 'mgmt': 0.0} for n in d.autres}, {n: {} for n in d.autres}
    d.ip_noeud = {}
    d.fusionner = lambda m: None
    d.st_pair, d.st_sans, d.st_depuis, d.st_ici, d.depart = {}, {}, {}, '', time.time() - 60
    d.local = {'st_ip': '127.0.3.1/24', 'st_pairs': {'n2': '127.0.3.2/24'}}
    monkeypatch.setattr(had, 'agent', lambda *a, **k: d.local)
    d.suivre_stockage()
    assert d.st_pair == {'n2': '127.0.3.2'} and set(d.vus['n2']) == {'repl', 'mgmt', 'st'} and set(d.vus['n3']) == {'repl', 'mgmt'}
    assert d.adresses_de('n2')[-1] == '127.0.3.2' and len(d.adresses_de('n3')) == 2
    n2 = had.Signe(CLE.encode(), 'n2')
    for vus, attendu in (({'n1': 50.0}, False), ({'n1': None}, False), ({'n1': 1.0}, True)):
        f = Fil()
        f.boites['127.0.1.1'] = [(n2.emballer({'k': 'hb', 'ch': 'st', 'vus': vus}), '127.0.3.2')]
        d.c['node'] = 'n1'
        recevoir(d, f)
        assert d.vivant('n2') is attendu


# ------------------------------------------------------------------ moteur
CONF = {'mode': 'ap', 'node': 'n1', 'peer': 'n2', 'peer_ip': '10.9.0.2', 'peer_mgmt': '10.8.0.2', 'vip': '10.0.30.100', 'iface': 'ens1',
        'port_drbd': 7789, 'port_ha': 7795}


@pytest.fixture
def moteur(monkeypatch):
    st, regles = {}, []
    monkeypatch.setattr(ha, 'conf', lambda: CONF)
    monkeypatch.setattr(ha, 'state', lambda: copy.deepcopy(st))
    monkeypatch.setattr(ha, '_save_state_brut', lambda **k: st.update(k))
    monkeypatch.setattr(ha, 'status', lambda: {})
    monkeypatch.setattr(network, 'fw_refresh', lambda: regles.append(1))
    return st, regles


def test_adresse_notee_et_ouverte_dans_le_pare_feu(moteur):
    st, regles = moteur
    fw = {'enabled': True, 'rules': []}
    assert 'th dport' not in network.nft_conf(fw)
    ha.pair_stockage('n2', '10.0.30.2/24')
    ha.pair_stockage('n2', '10.0.30.2/24')
    assert st == {'st_pairs': {'n2': '10.0.30.2/24'}} and regles == [1]
    out = network.nft_conf(fw)
    assert 'ip saddr { 10.0.30.2 } meta l4proto { tcp, udp } th dport 7795 accept' in out
    assert 'ip saddr { 10.8.0.2, 10.9.0.2 } tcp dport { 7789, 7795 }' in out                # DRBD jamais ouvert côté stockage
    assert ha_voie._adresses(CONF, 'n2') == ('10.9.0.2', '10.8.0.2', '10.0.30.2')
    ha.pair_stockage('n2', '')
    assert st == {'st_pairs': {}} and 'th dport' not in network.nft_conf(fw)


@pytest.mark.parametrize('ip', ['10.0.30.100/24', '0.0.0.0/0', '127.0.0.1/8', '224.0.0.1/4', 'x; drop', 'fd00::1/64'])
def test_adresse_refusee(moteur, ip):
    with pytest.raises(ha.PlanError):
        ha.pair_stockage('n2', ip)
    with pytest.raises(ha.PlanError):
        ha.pair_stockage('n9', '10.0.30.2/24')


def test_adresse_propre_jamais_celle_du_cluster(monkeypatch):
    monkeypatch.setattr(ha, '_adresses', lambda i: ['10.0.30.100/24', '10.0.30.1/24'])
    assert ha._st_propre(CONF) == '10.0.30.1/24'


def test_chemin_coupe_alerte_nommee_sans_dire_la_bascule_arretee():
    st = {'peer': 'n2', 'ressources': {}, 'drbd': {'up': True, 'cs': 'Connected', 'disk': 'UpToDate'}, 'role': 'passive'}
    b = ha.bascule_auto(st, {'peer_alive': True, 'chemins': {'n2': {'repl': 'ok', 'mgmt': 'attente', 'st': 'coupe'}}})
    assert b['ok'] and b['chemins'] == {'n2': ['st']}
    p, _ = alertes.problemes_ha({**st, 'bascule': b}, None, 'n1')
    assert [(x['key'], x['level']) for x in p] == [('ha:chemin:n2:st', 'warn')]
    assert 'chemin du stockage coupé, aucune bascule' in alertes.titre(p[0]) and 'storage path down' in alertes.titre(p[0], 'en')
    d = {'peer_alive': True, 'chemins': {'n2': {'repl': 'coupe', 'st': 'sans:version'}}}
    assert ha.bascule_auto({**st, 'pairs_coupes': ['n2']}, d)['chemins'] == {} == ha.bascule_auto({**st, 'coupe_lien': True}, d)['chemins']
    assert ha.bascule_auto(st, {**d, 'peer_alive': False})['chemins'] == {}                # nœud perdu : déjà dit


def test_vraie_reception_noyau(monkeypatch):
    """Vrais sockets : le démon reconnaît le chemin à l'adresse source."""
    monkeypatch.setattr(had, '_ecrire', lambda *a: None)
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    a, b = demon('n1', monkeypatch), demon('n2', monkeypatch)
    a.c['port_ha'] = b.c['port_ha'] = port
    a.st_ici, a.st_pair, b.st_pair = ST['n1'], {'n2': '127.0.3.2'}, {'n1': '127.0.3.1'}
    b.vu = {'repl': 0.0, 'mgmt': 0.0, 'st': 0.0}
    threading.Thread(target=b.ecouter_udp, daemon=True).start()
    fin = time.time() + 5
    while not b.vu['st'] and time.time() < fin:
        a.envoyer_stockage({'k': 'hb', 'role': 'active'}, ['n2'])
        time.sleep(0.05)
    assert b.vu['st'] and not b.vu['repl'] and b.pair_vu_actif
