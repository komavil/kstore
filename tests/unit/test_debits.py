"""Débit actuel des liens du schéma HA (1.9.7) : calcul entre deux relevés, sans historique."""
from kstore import debits as dbt

PROC = """version: 8.4.11 (api:1/proto:86-101)
10: cs:Connected ro:Primary/Secondary ds:UpToDate/UpToDate C r-----
    ns:1000 nr:24 dw:0 dr:0 al:0 bm:0 lo:0 pe:0 ua:0 ap:0 ep:1 wo:f oos:0
11: cs:WFConnection ro:Secondary/Unknown ds:UpToDate/DUnknown C r-----
    ns:0 nr:2 dw:0 dr:0 al:0 bm:0 lo:0 pe:0 ua:0 ap:0 ep:1 wo:f oos:0
"""


def test_lire_cartes(tmp_path):
    for n, rx, tx in (('eth0', 100, 50), ('lo', 9, 9), ('bond0', 7, 3)):
        d = tmp_path / n / 'statistics'
        d.mkdir(parents=True)
        (d / 'rx_bytes').write_text(f'{rx}\n')
        (d / 'tx_bytes').write_text(f'{tx}\n')
    (tmp_path / 'cassee').mkdir()
    assert dbt.lire_cartes(str(tmp_path)) == {'eth0': 150, 'bond0': 10}


def test_lire_drbd():
    assert dbt.lire_drbd(PROC) == {'kha': 1024 * 1024, 'khb': 2 * 1024}
    assert dbt.lire_drbd('') == {}


def test_debits_entre_deux_releves():
    assert dbt.debits({'eth0': 1000, 'eth1': 500}, {'eth0': 11000, 'eth1': 100, 'eth2': 5}, 10) == {'eth0': 1000}
    assert dbt.debits({'a': 1}, {'a': 2}, 0) == {}


def test_mesureur_sans_historique():
    t, net = [0.0], [{'eth0': 0}]
    proc = [PROC]
    m = dbt.Mesureur(lire_net=lambda: dict(net[0]), lire_proc=lambda: proc[0], horloge=lambda: t[0])
    assert m.mesurer() == {'if': {}, 'drbd': {}}             # premier relevé : rien à comparer
    t[0], net[0] = 2.0, {'eth0': 10**9}
    assert m.mesurer() == {'if': {}, 'drbd': {}}             # moins de ECART s : relevé précédent gardé
    t[0], net[0] = 10.0, {'eth0': 10 * 10**9}
    proc[0] = PROC.replace('ns:1000', 'ns:11000')
    r = m.mesurer()
    assert r['if'] == {'eth0': 10**9} and r['drbd'] == {'kha': 1000 * 1024, 'khb': 0}
    assert len(vars(m)['prec']) == 3                          # un seul relevé gardé


def test_texte():
    assert dbt.texte(2_500_000_000) == '2,50 Go/s'
    assert dbt.texte(120_000_000) == '120 Mo/s'
    assert dbt.texte(1_500_000) == '1,5 Mo/s'
    assert dbt.texte(None) == ''


def test_schema_ha_genere_garde_les_deux_cartes():
    """ha-schema.js (généré) : la carte du cluster reste dans le HTML (le script la cherche, sinon la page HA plante) ;
    elle est masquée en direct par .ha-schema.live .carte-cluster, le raccordement reste."""
    import os
    d = os.path.join(os.path.dirname(dbt.__file__), 'api', 'static', 'pages')
    js = open(os.path.join(d, 'ha-schema.js'), encoding='utf-8').read()
    css = open(os.path.join(d, 'ha-schema.css'), encoding='utf-8').read()
    assert 'carte carte-cluster' in js and 'id=\\"cluster\\"' in js and 'id=\\"setup\\"' in js
    assert '.ha-schema.live .carte-cluster { display: none; }' in css


def test_debits_par_noeud_cartes_inversees_entre_les_noeuds():
    """Cartes jamais mélangées entre nœuds — sur 01a ens192 = management, ens224 = stockage ; sur
    01b l'inverse. Chaque débit vient des compteurs du nœud concerné et de la carte qui porte le rôle chez lui."""
    a = {'node': 'kstore-01b', 'peer': 'kstore-01a', 'mgmt_iface': 'ens224', 'iface': 'ens192', 'rep_iface': 'ens256'}
    d = {'debits': {'if': {'ens224': 11, 'ens192': 12, 'ens256': 13}},
         'peer': {'mgmt_iface': 'ens192', 'iface': 'ens224', 'rep_iface': 'ens256',
                  'deb': {'if': {'ens192': 21, 'ens224': 22, 'ens256': 23}}}}
    r = dbt.par_noeud(a, d)
    assert r['kstore-01b'] == {'mgmt': {'iface': 'ens224', 'o': 11}, 'storage': {'iface': 'ens192', 'o': 12},
                               'replication': {'iface': 'ens256', 'o': 13}}
    assert r['kstore-01a'] == {'mgmt': {'iface': 'ens192', 'o': 21}, 'storage': {'iface': 'ens224', 'o': 22},
                               'replication': {'iface': 'ens256', 'o': 23}}


def test_debits_par_noeud_pair_sans_mesure_et_trois_noeuds():
    a = {'node': 'n1', 'mgmt_iface': 'eth0', 'iface': 'eth2', 'rep_iface': 'eth1'}
    d = {'debits': {'if': {'eth0': 1}}, 'peers': {'n2': {'mgmt_iface': 'eth0', 'iface': 'eth2', 'rep_iface': 'eth1',
                                                          'deb': {'if': {'eth1': 5}}}, 'n3': {'mgmt_iface': 'eth0'}}}
    r = dbt.par_noeud(a, d)
    assert r['n1']['mgmt']['o'] == 1 and r['n1']['storage']['o'] is None
    assert r['n2']['replication'] == {'iface': 'eth1', 'o': 5} and r['n2']['mgmt']['o'] is None
    assert r['n3']['mgmt'] == {'iface': 'eth0', 'o': None} and r['n3']['storage'] is None
    assert dbt.par_noeud({}, {}) == {}


def test_schema_ha_etiquette_de_carte_du_noeud_de_droite_avant_l_adresse():
    """Essai banc 1.9.7 : sur le nœud de droite, « ens224 » (nom de carte réel, plus long que « eth1 ») recouvrait
    l'adresse de réplication écrite sur la même ligne. L'étiquette est maintenant alignée à droite (text-anchor end)
    et finit avant la colonne du texte de la carte."""
    import os
    import re
    d = os.path.join(os.path.dirname(dbt.__file__), 'api', 'static', 'pages')
    js = open(os.path.join(d, 'ha-schema.js'), encoding='utf-8').read().replace('\\"', '"')
    et = re.search(r'<text [^>]*data-k="l-r0-b"[^>]*>', js)
    assert et and 'text-anchor="end"' in et.group(0), et and et.group(0)
    adr = re.search(r'<text [^>]*data-k="s-rip-b"[^>]*>', js)
    x = (lambda m: float(re.search(r' x="([\d.]+)"', m.group(0)).group(1)))
    assert adr and x(et) < x(adr)
