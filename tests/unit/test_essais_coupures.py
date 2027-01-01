# SPDX-License-Identifier: AGPL-3.0-or-later
"""Outils des essais HA réels (tools/ha-test/coupures) : switchs, écritures du client et verdicts, sans aucune machine."""
import json
import os
import socket
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'tools', 'ha-test', 'coupures'))
import client  # noqa: E402
import essais  # noqa: E402
import reseau  # noqa: E402

A, B, C = (bytes([2, 0, 0, 0, 0, i]) for i in (1, 2, 3))


@pytest.fixture
def switchs(tmp_path):
    ports = ['a.st', 'b.st', 'c.st', 'a.rp', 'b.rp']
    vm = {}
    for p in ports:
        vm[p] = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        vm[p].bind(str(tmp_path / f'vm-{p}'))
        vm[p].setblocking(False)
    r = reseau.Reseau(str(tmp_path), ports)

    def envoyer(p, dst, src):
        vm[p].sendto(dst + src + b'\x08\x00' + b'x' * 50, str(tmp_path / f'sw-{p}'))
        r.tour(1)
        out = []
        for q, s in vm.items():
            try:
                s.recv(2000)
                out.append(q)
            except BlockingIOError:
                pass
        return out
    yield r, envoyer
    for s in [*vm.values(), *r.socks.values(), r.ctl]:
        s.close()


def test_switch_separe_les_reseaux_et_suit_l_adresse(switchs):
    r, envoyer = switchs
    assert envoyer('a.st', b'\xff' * 6, A) == ['b.st', 'c.st']
    assert envoyer('c.st', A, C) == ['a.st']
    assert envoyer('b.st', b'\xff' * 6, A) == ['a.st', 'c.st']          # l'adresse du cluster passe sur B
    assert envoyer('c.st', A, C) == ['b.st']
    assert envoyer('a.rp', b'\xff' * 6, A) == ['b.rp']


def test_switch_coupe_un_port_dans_les_deux_sens(switchs):
    r, envoyer = switchs
    assert r.commande(b'{"jeter": ["a.st"]}')['jeter'] == ['a.st']
    assert envoyer('a.st', b'\xff' * 6, A) == []
    assert envoyer('c.st', b'\xff' * 6, C) == ['b.st']
    assert envoyer('a.rp', b'\xff' * 6, A) == ['b.rp']
    assert 'erreur' in r.commande(b'{"jeter": ["z.st"]}') and r.jeter == {'a.st'}
    r.commande(b'{"jeter": []}')
    assert envoyer('a.st', b'\xff' * 6, A) == ['b.st', 'c.st']


def test_client_voit_un_bloc_perdu_ou_ancien(tmp_path):
    d, j = tmp_path / 'd', str(tmp_path / 'j')
    d.mkdir()
    client.ecrire('nfs', str(d), j, 6, 0)
    r = client.relire('nfs', str(d), j)
    assert (r['confirmes'], r['perdus']) == (6, [])
    (d / 'b00000002').unlink()
    (d / 'b00000004').write_bytes(client.bloc('nfs', 3))
    (d / 'b00000005').write_bytes(b'')
    assert [n for n, _ in client.relire('nfs', str(d), j)['perdus']] == [2, 4, 5]


def test_client_ne_note_que_ce_qui_est_confirme(tmp_path, monkeypatch):
    j, vus = str(tmp_path / 'j'), []

    def coupe(genre, cible, n):
        vus.append(n)
        if len(vus) == 2:
            raise OSError('coupé')
        if len(vus) == 4:
            open(j + '.fin', 'w').close()
            raise OSError('coupé')
    monkeypatch.setattr(client, 'ecrire_un', coupe)
    monkeypatch.setattr(client.time, 'sleep', lambda s: None)
    client.ecrire('iscsi', '/rien', j, 10, 0)
    assert vus == [0, 1, 1, 2] and [json.loads(x)['n'] for x in open(j)] == [0, 1]


def test_liste_couvre_les_coupures_demandees():
    e = essais.ESSAIS
    for sorte in ('cable', 'switch'):
        assert {f'stockage-{sorte}', f'replication-{sorte}', f'tout-{sorte}'} <= set(e)
        assert {f'{o}-{s}s-{sorte}' for o in ('rp-st', 'st-rp') for s in (1, 2, 3)} <= set(e)
    assert {'arret-brutal', 'snapshot-actif', 'snapshot-passif', 'kbak-ancien'} <= set(e)
    assert all(x['retour'] in ('auto', 'choix', 'libre') and x['sert'] for x in e.values())


def test_deux_noeuds_qui_servent_ensemble(tmp_path):
    b = essais.Banc()
    for x in 'ab':
        b.v[x] = essais.Machine(x, [])
        b.v[x].d = str(tmp_path / x)
        os.mkdir(b.v[x].d)
    ecrit = lambda x, sert: open(tmp_path / x / 'sonde.log', 'w').write(''.join(  # noqa: E731
        f'{1000 + i / 2:.3f} kha,{int(s)},{int(s)},cs:Connected,ro:Primary/Secondary,ds:UpToDate/UpToDate\n' for i, s in enumerate(sert)))
    ecrit('a', [1] * 10 + [0] * 20)
    ecrit('b', [0] * 15 + [1] * 15)
    assert essais.double_actif(b) == 0
    ecrit('b', [0] * 4 + [1] * 26)
    assert essais.double_actif(b) == 2.5
    b.v['b'].decal = -5.0                                  # l'horloge de B retarde de 5 s : ses relevés sont 5 s plus tard
    assert essais.double_actif(b) == 0


def test_rien_ne_part_hors_du_banc_ni_sans_feu_vert(monkeypatch):
    monkeypatch.setattr(essais.subprocess, 'run', lambda *a, **k: pytest.fail('commande lancée'))
    for hote, arg in (('poste', ['--feu-vert']), (essais.BANC, [])):
        monkeypatch.setattr(essais.socket, 'gethostname', lambda h=hote: h)
        for quoi in ('installer', 'mesurer', 'lancer'):
            monkeypatch.setattr(sys, 'argv', ['essais.py', quoi, *arg])
            with pytest.raises(SystemExit) as x:
                essais.main()
            assert x.value.code not in (0, None)


@pytest.mark.parametrize('topo', ['aa', 'n3'])
def test_memes_coupures_en_actif_actif_et_a_trois_noeuds(topo):
    e, ap = essais.ESSAIS, set(essais.de('ap'))
    assert {f'{topo}-{n}' for n in ap - {'kbak-ancien', 'tout-switch-garder-a'}} <= set(e)
    assert {f'{topo}-{n}' for n in ('tiers-muet', 'tiers-muet-puis-arret', 'maintenance-puis-force', 'gel-puis-reponse')} <= set(e)
    for n in essais.de(topo):
        for r, v in essais.sert(e[n]).items():
            assert set(v) <= {*essais.RES[topo][r], '-'}, (n, r)                       # seulement un nœud qui porte la ressource
        for _, sorte, rs, qui in essais.gestes(e[n]):
            assert qui in essais.MACHINES[topo] and set(rs) <= set(essais.CARTES.get(qui, essais.RESEAUX)), n
        assert essais.phrase(n, e[n])[0]


def test_sonde_lit_chaque_ressource(tmp_path):
    """Le vrai script du nœud, sur un faux /proc/drbd et un faux « ip »."""
    import subprocess
    (tmp_path / 'drbd').write_text('version: 8.4.11\n\n10: cs:Connected ro:Primary/Secondary ds:UpToDate/UpToDate C r-----\n    ns:1\n'
                                   '12: cs:WFConnection ro:Secondary/Unknown ds:UpToDate/DUnknown C r-----\n')
    (tmp_path / 'ip').write_text('#!/bin/sh\necho "2: st0 inet 198.18.2.100/24 scope global st0"\n')
    (tmp_path / 'ip').chmod(0o755)
    code = essais.SONDE.replace('/proc/drbd', str(tmp_path / 'drbd')).replace('/dev/ttyS2', str(tmp_path / 'sonde.log')).replace('sleep 0.5', 'exit')
    subprocess.run(['bash', '-c', code], check=True, env={'PATH': f'{tmp_path}:/usr/bin:/bin'})
    n = essais.Machine('a', [])
    n.d = str(tmp_path)
    assert [x[1:] for x in essais.sonde(n, 'kha')] == [(True, 'cs:Connected ro:Primary/Secondary ds:UpToDate/UpToDate')]
    assert [x[1:] for x in essais.sonde(n, 'khc')] == [(False, 'cs:WFConnection ro:Secondary/Unknown ds:UpToDate/DUnknown')]


def test_nettoyer_ne_tue_que_ses_processus(tmp_path, monkeypatch):
    monkeypatch.setattr(essais, 'VIF', str(tmp_path))
    tues = []
    monkeypatch.setattr(essais.os, 'kill', lambda p, s: tues.append(p))
    (tmp_path / 'reseau.pid').write_text(str(os.getpid()))              # numéro repris par un autre programme
    essais.nettoyer()
    assert tues == []
