# SPDX-License-Identifier: AGPL-3.0-or-later
"""Configuration commune du cluster : une absence n'est jamais prise pour une suppression. Revue 0.0.1-alpha, défaut K-2, et les autres
voies du même genre (état d'une machine remise à un ancien snapshot, sauvegarde ancienne, fichier perdu, version d'avant)."""
import copy
import json
import os
import types

import pytest

from kstore import had, socle_kstore
from kstore.agent import alertes, appbackup, block, engine, ha, hagen, repl, shares, storage
from kstore.agent.plan import PlanError, Unit
from kstore.schema import DesiredState

D = [f'/dev/disk/by-id/wwn-0x6000c29000000000000000000000{i:03x}' for i in range(8)]
DISQUE = dict(zip(('base', 'compta', 'autre', 'vieux', 'plus', 'un', 'deux', 'trois'), D), neuf=D[3])
ASSEMBLAGES = ['aa', 'n3']


def etat(*volumes, **k):
    return DesiredState.model_validate({'volumes': [{'name': v, 'disk': DISQUE[v], 'fs': 'ext4'} for v in volumes], **k})


def texte(*volumes, **k):
    return etat(*volumes, **k).model_dump_json(indent=1)


class Noeud:
    """Un nœud : ses fichiers, son rôle, et ce que son moteur effacerait."""

    def __init__(self, tmp, nom, mode, role='passive', sert=True):
        self.d, self.nom, self.mode, self.role, self.sert = tmp / nom, nom, mode, role, sert
        self.d.mkdir()
        self.efface, self.disques = [], set()

    def __enter__(self):
        self.mp = pytest.MonkeyPatch()
        m, d = self.mp, str(self.d)
        for o, a, f in ((engine, 'APPLIED', 'applied.json'), (ha, 'PASSDB', 'passdb.tdb'), (hagen, 'FICHIER', 'gen.json'), (hagen, 'AVANT', 'avant.json'),
                        (block, 'SECRETS', 'secrets'), (shares, 'DIRECTORY', 'directory.json')):
            m.setattr(o, a, f'{d}/{f}')
        m.setattr(repl, 'FICHIERS_HA', {n: (f'{d}/{n}', x) for n, (_, x) in repl.FICHIERS_HA.items()})
        m.setattr(repl, 'recevoir', lambda b: None)
        m.setattr(ha, 'run', lambda *a, **k: types.SimpleNamespace(returncode=0, stdout='', stderr=''))
        m.setattr(ha, 'conf', lambda: {'cluster': 'essai', 'node': self.nom, 'peer': 'x', 'mode': self.mode})
        m.setattr(ha, 'enabled', lambda: True)
        m.setattr(ha, 'state', lambda: {'role': self.role, 'gen': 1})
        m.setattr(ha, 'multi', lambda c=None: self.mode != 'ap')
        m.setattr(ha, 'detenues', lambda: {'khb'} if self.sert else set())
        m.setattr(ha, '_recevoir_ad', lambda b: None)
        m.setattr(ha, 'status', lambda: {})
        m.setattr(ha, '_tls_lire', lambda: None, raising=False)
        for n in ('log',):
            m.setattr(ha, n, lambda *a, **k: None)
            m.setattr(hagen, n, lambda *a, **k: None)
        m.setattr(engine, 'rien_a_creer', lambda: None)
        m.setattr(engine, 'noter_recu', lambda *a, **k: None, raising=False)
        m.setattr(engine, 'build_plan', self.plan)
        m.setattr(engine, 'apply', self.appliquer)
        return self

    def __exit__(self, *a):
        self.mp.undo()

    def plan(self, desired, secrets=None, sans_retrait=False):
        voulus = {v.name for v in desired.volumes}
        trop = [] if sans_retrait else sorted(self.disques - voulus)
        p = engine.Plan(Unit('delete-volume', f'Suppression {n}', [], lambda: None, None, confirm=[n]) for n in trop)
        p.inconnus = [f'volume {n}' for n in sorted(self.disques - voulus)] if sans_retrait else []
        return p

    def appliquer(self, desired, h, confirm, secrets, actor='?', interne=False, sans_retrait=False):
        voulus = {v.name for v in desired.volumes}
        partis = set() if sans_retrait else self.disques - voulus
        assert partis <= set(confirm)
        self.efface += sorted(partis)
        self.disques -= partis
        with open(engine.APPLIED, 'w') as f:
            f.write(desired.model_dump_json(indent=1))
        return {'result': 'applied'}

    # gestes ------------------------------------------------------------
    def poser(self, t):
        (self.d / 'applied.json').write_text(t)

    def volumes(self):
        return [v['name'] for v in json.loads((self.d / 'applied.json').read_text())['volumes']]

    def exporter(self):
        with self:
            return copy.deepcopy(ha._paquet_etat())

    def recevoir(self, b):
        with self:
            return ha.store_state(copy.deepcopy(b))

    def creer(self, *volumes):
        """Administrateur sur le porteur : nouvelle configuration, suppressions confirmées comprises."""
        with self:
            t = texte(*volumes)
            hagen.noter_application(engine.applied(), t, lambda: self.poser(t))

    def gen(self):
        with self:
            return hagen.lire()

    def refus(self):
        with self:
            return hagen.refus()

    def photo(self):
        return {p.name: p.read_bytes() for p in self.d.iterdir() if p.is_file()}

    def remettre(self, photo):
        for p in list(self.d.iterdir()):
            if p.is_file():
                p.unlink()
        for n, v in photo.items():
            (self.d / n).write_bytes(v)


def paire(tmp_path, mode, *volumes):
    """a porte la configuration, b la reçoit et sert sa part."""
    a, b = Noeud(tmp_path, 'a', mode, 'active'), Noeud(tmp_path, 'b', mode)
    a.creer(*volumes)
    assert 'refus' not in b.recevoir(a.exporter())
    b.disques = set(volumes)
    return a, b


# ------------------------------------------------------------------ scénario du rapport
@pytest.mark.parametrize('mode', ASSEMBLAGES)
def test_noeud_en_retard_force_n_efface_pas_le_volume_recent(tmp_path, mode):
    """Un nœud en maintenance n'a pas vu la création de « compta » ; forcé à servir, il diffuse son ancienne configuration."""
    a, b = paire(tmp_path, mode, 'base')
    c = Noeud(tmp_path, 'c', mode)
    c.recevoir(a.exporter())                            # puis c part en maintenance
    a.creer('base', 'compta')
    b.recevoir(a.exporter())
    b.disques = {'base', 'compta'}
    c.role = 'active'                                   # a s'arrête, c est forcé
    r = b.recevoir(c.exporter())
    assert r['refus']['motif'] == 'ancien' and r['refus']['pertes'] == ['volume compta']
    assert b.efface == [] and b.volumes() == ['base', 'compta']
    with b:
        p = alertes.problemes_ha({'mode': mode, **hagen.etat()}, None, 'b')[0]
    assert [(x['key'], x['level'], x['params']['quoi']) for x in p if x['code'] == 'ha_config'] == [('ha:config:ancien', 'danger', 'volume compta')]
    # c change ensuite sa configuration, son numéro dépasse celui de b : toujours refusé
    for v in ('un', 'deux', 'trois'):
        c.creer('base', v)
    r = b.recevoir(c.exporter())
    assert r['refus']['motif'] == 'perte' and 'volume compta' in r['refus']['pertes'] and b.efface == []


@pytest.mark.parametrize('mode', ASSEMBLAGES)
def test_suppression_confirmee_propagee(tmp_path, mode):
    a, b = paire(tmp_path, mode, 'base', 'compta')
    a.creer('base')
    assert 'refus' not in b.recevoir(a.exporter())
    assert b.efface == ['compta'] and b.volumes() == ['base']
    with b:
        assert hagen.a_retirer() == set()


@pytest.mark.parametrize('mode', ASSEMBLAGES)
def test_suppression_confirmee_puis_recreation(tmp_path, mode):
    """Un volume supprimé puis recréé sous le même nom n'est pas effacé par l'ancienne suppression."""
    a, b = paire(tmp_path, mode, 'base', 'compta')
    a.creer('base')
    b.recevoir(a.exporter())
    a.creer('base', 'compta')
    b.recevoir(a.exporter())
    b.disques.add('compta')
    a.poser(texte('base'))                              # disparition sans suppression confirmée
    r = b.recevoir(a.exporter())
    assert r['refus']['pertes'] == ['volume compta'] and b.efface == ['compta']


@pytest.mark.parametrize('mode', ['ap', *ASSEMBLAGES])
def test_configuration_du_porteur_remise_a_un_ancien_etat(tmp_path, mode):
    """applied.json ancien ou vidé sur le porteur (sauvegarde, fichier perdu) : une absence, pas une suppression."""
    a, b = paire(tmp_path, mode, 'base', 'compta')
    for t in (texte('base'), ''):
        a.poser(t)
        r = b.recevoir(a.exporter())
        assert r['refus']['motif'] == 'perte' and 'volume compta' in r['refus']['pertes']
        assert b.efface == [] and b.volumes() == ['base', 'compta']


@pytest.mark.parametrize('mode', ['ap', *ASSEMBLAGES])
def test_vm_du_porteur_remise_a_un_ancien_snapshot(tmp_path, mode):
    a, b = paire(tmp_path, mode, 'base')
    photo = a.photo()
    a.creer('base', 'compta')
    b.recevoir(a.exporter())
    b.disques = {'base', 'compta'}
    a.remettre(photo)
    assert b.recevoir(a.exporter())['refus']['motif'] == 'ancien'
    a.creer('base', 'autre')                            # même numéro que b, autre changement
    assert a.gen()['n'] == b.gen()['n'] and b.recevoir(a.exporter())['refus']['motif'] == 'perte'
    assert b.efface == [] and b.volumes() == ['base', 'compta']


@pytest.mark.parametrize('mode', ASSEMBLAGES)
def test_vm_qui_recoit_remise_a_un_ancien_snapshot(tmp_path, mode):
    """Elle suit le porteur, suppressions confirmées comprises, et rien d'autre."""
    a, b = paire(tmp_path, mode, 'base', 'vieux')
    photo = b.photo()
    a.creer('base')
    a.creer('base', 'compta')
    b.remettre(photo)
    assert 'refus' not in b.recevoir(a.exporter())
    assert b.efface == ['vieux'] and b.volumes() == ['base', 'compta']


@pytest.mark.parametrize('mode', ASSEMBLAGES)
def test_volume_plus_petit_refuse(tmp_path, mode):
    def t(g):
        return DesiredState.model_validate({'volume_groups': [{'name': 'g', 'pvs': [D[0]]}],
                                            'volumes': [{'name': 'v', 'vg': 'g', 'size_gib': g, 'fs': 'ext4'}]}).model_dump_json()
    a, b = Noeud(tmp_path, 'a', mode, 'active'), Noeud(tmp_path, 'b', mode)
    a.poser(t(20))
    b.recevoir(a.exporter())
    a.poser(t(10))
    assert b.recevoir(a.exporter())['refus']['pertes'] == ['volume v']


def test_arret_entre_l_ecriture_et_la_liste_des_suppressions(tmp_path):
    """Configuration écrite, suppression pas encore notée : refusée par l'autre nœud, rien n'est effacé chez lui."""
    a, b = paire(tmp_path, 'n3', 'base', 'compta')
    with a, pytest.raises(KeyboardInterrupt):
        def coupure():
            a.poser(texte('base'))
            raise KeyboardInterrupt
        hagen.noter_application(engine.applied(), texte('base'), coupure)
    assert b.recevoir(a.exporter())['refus']['motif'] == 'perte' and b.efface == []


def test_suppression_interrompue_rejouee(tmp_path):
    """Suppression confirmée reçue, application interrompue : gardée et refaite à la prochaine application."""
    a, b = paire(tmp_path, 'n3', 'base', 'compta')
    a.creer('base')
    x = a.exporter()
    with b:
        b.mp.setattr(engine, 'apply', lambda *a, **k: {'result': 'error', 'error': 'occupé'})
        ha.store_state(x)
        assert hagen.a_retirer() == {'volumes:compta'} and b.efface == []
        b.mp.setattr(engine, 'apply', b.appliquer)
        ha.appliquer_part(engine.applied(), 'essai')
        assert b.efface == ['compta'] and hagen.a_retirer() == set()


# ------------------------------------------------------------------ version d'avant (état sans numéro)
def sans_numero(b):
    return {k: v for k, v in b.items() if k not in ('etat_gen', 'ad_incomplet')}


@pytest.mark.parametrize('mode', ['ap', *ASSEMBLAGES])
def test_cluster_mis_a_jour_depuis_la_1_9_12(tmp_path, mode):
    a, b = Noeud(tmp_path, 'a', mode, 'active'), Noeud(tmp_path, 'b', mode)
    a.poser(texte('base'))
    assert 'refus' not in b.recevoir(sans_numero(a.exporter())) and b.gen() is None       # a encore en 1.9.12
    b.disques = {'base'}
    a.poser(texte('base', 'compta'))
    assert 'refus' not in b.recevoir(sans_numero(a.exporter())) and b.volumes() == ['base', 'compta']
    b.disques.add('compta')
    assert 'refus' not in b.recevoir(a.exporter()) and b.gen()['n'] == a.gen()['n'] >= 1  # puis a mis à jour
    a.creer('base')
    assert 'refus' not in b.recevoir(a.exporter()) and b.volumes() == ['base']
    assert b.efface == ([] if mode == 'ap' else ['compta'])


@pytest.mark.parametrize('mode', ASSEMBLAGES)
def test_version_d_avant_ne_fait_rien_effacer(tmp_path, mode):
    a, b = paire(tmp_path, mode, 'base', 'compta')
    a.creer('base')
    r = b.recevoir(sans_numero(a.exporter()))
    assert r['refus']['motif'] == 'sans_numero' and b.efface == [] and b.volumes() == ['base', 'compta']


def test_numero_hors_de_l_empreinte(tmp_path):
    a, b = paire(tmp_path, 'ap', 'base')
    x, y = a.exporter(), b.exporter()
    assert x['hash'] == y['hash'] and x['etat_gen']['id'] == y['etat_gen']['id']
    with a:
        assert ha.state_hash() == x['hash']


@pytest.mark.parametrize('g', [{}, 'x', {'n': 0}, {'n': True}, {'id': 'zz'}, {'histoire': [[9, 'a' * 16]]}, {'retraits': {'volumes:../x': 1}},
                               {'retraits': {'volumes:v': 99}}, {'contenu': 'x'}, {'histoire': [[1]]}])
def test_numero_recu_controle(g):
    bon = {'n': 1, 'id': 'a' * 16, 't': 1, 'contenu': 'b' * 64, 'histoire': [[1, 'a' * 16]], 'retraits': {}}
    assert hagen.controler(bon)['n'] == 1
    with pytest.raises(PlanError):
        hagen.controler({**bon, **g} if isinstance(g, dict) and g else g)


def test_numero_illisible_sans_suppression(tmp_path):
    a, b = paire(tmp_path, 'n3', 'base', 'compta')
    (b.d / 'gen.json').write_text('{"gen": ')
    a.poser(texte('base'))
    assert b.recevoir(a.exporter())['refus']['motif'] == 'perte' and b.efface == []


# ------------------------------------------------------------------ autres absences
def test_fichiers_perdus_sur_le_porteur(tmp_path):
    a, b = paire(tmp_path, 'ap', 'base')
    utilisateur = {'users': [{'name': 'jean', 'uid': 10001}]}
    a.poser(texte('base', **utilisateur))
    b.poser(texte('base', **utilisateur))
    (b.d / 'passdb.tdb').write_bytes(b'x')
    r = b.recevoir(a.exporter())
    assert r['refus']['motif'] == 'incomplet' and r['refus']['manque'] == ['base des comptes SMB']
    assert (b.d / 'passdb.tdb').read_bytes() == b'x'


def test_jonction_perdue_sur_le_porteur_n_est_pas_une_sortie(tmp_path):
    a, b = paire(tmp_path, 'ap', 'base')
    (b.d / 'directory.json').write_text(json.dumps({'mode': 'ad', 'ha': True}))
    assert b.recevoir(a.exporter())['refus']['manque'] == ['jonction au domaine']
    (a.d / 'directory.json').write_text(json.dumps({'mode': 'local'}))         # sortie demandée par l'administrateur
    assert 'refus' not in b.recevoir(a.exporter())


def test_stockage_inconnu_laisse_tel_quel(tmp_path):
    """Présent sur les disques de ce nœud, absent de la configuration commune : ni effacé, ni bloquant, signalé."""
    a, b = paire(tmp_path, 'n3', 'base')
    b.disques = {'base', 'trouve'}
    a.creer('base', 'neuf')
    assert 'refus' not in b.recevoir(a.exporter()) and b.efface == []
    with b:
        assert hagen.etat()['etat_inconnus'] == ['volume trouve']


def test_releve_sans_le_stockage_inconnu():
    obs = {'volumes': {'base': {}, 'trouve': {}}, 'vgs': {'g': {'tags': [storage.TAG]}, 'systeme': {'tags': []}}, 'zpools': {}, 'raids': {'r': {}}}
    st, noms = engine._laisser(obs, etat('base'))
    assert list(st['volumes']) == ['base'] and list(st['vgs']) == ['systeme'] and st['raids'] == {}
    assert noms == ['RAID r', 'groupe g', 'volume trouve'] and 'trouve' in obs['volumes']


def test_retrait_servi_par_un_autre_noeud_a_confirmer(monkeypatch):
    """Le porteur ne sert pas ce volume : sa suppression demande quand même de retaper son nom."""
    monkeypatch.setattr(engine, 'applied', lambda: etat('base', 'compta'))
    monkeypatch.setattr(ha, 'part_locale', lambda d, h: d.model_copy(update={'volumes': [v for v in d.volumes if v.name == 'base']}))
    us = engine._retraits_distants(etat('base'), {'kha'})
    assert [(u.domain, u.confirm) for u in us] == [('distant', ['compta'])]
    assert engine._retraits_distants(etat('base', 'compta'), {'kha'}) == []


# ------------------------------------------------------------------ choix d'un administrateur
def refuse(tmp_path, mode='n3'):
    a, b = paire(tmp_path, mode, 'base')
    c = Noeud(tmp_path, 'c', mode)
    c.recevoir(a.exporter())
    a.creer('base', 'compta')
    b.recevoir(a.exporter())
    b.disques = {'base', 'compta'}
    c.role = 'active'
    b.recevoir(c.exporter())
    return b, c


def test_accepter_la_configuration_en_service(tmp_path):
    b, c = refuse(tmp_path)
    with b, pytest.raises(PlanError):
        hagen.accorder([])                              # l'administrateur doit avoir vu la liste
    with b:
        hagen.accorder(['volumes:compta'])
    assert 'refus' not in b.recevoir(c.exporter()) and b.efface == ['compta'] and b.refus() is None


def test_accord_valable_pour_cette_configuration_seulement(tmp_path):
    b, c = refuse(tmp_path)
    with b:
        hagen.accorder(['volumes:compta'])
    c.poser(texte())
    assert b.recevoir(c.exporter())['refus']['pertes'] == ['volume base', 'volume compta'] and b.efface == []


@pytest.mark.parametrize('change', [False, True])
def test_garder_la_configuration_refusee(tmp_path, change):
    """change : le porteur a aussi créé un volume de son côté ; les deux sont gardés."""
    b, c = refuse(tmp_path)
    if change:
        c.creer('base', 'autre')
        b.recevoir(c.exporter())
    x = b.exporter()
    with c:
        ha.etat_reprendre(x, 'essai')
    attendu = {'base', 'compta', 'autre'} if change else {'base', 'compta'}
    assert set(c.volumes()) == attendu
    assert 'refus' not in b.recevoir(c.exporter()) and set(b.volumes()) == attendu and b.efface == []


def test_garder_impossible_si_les_deux_se_contredisent():
    x = etat('compta').model_dump()
    x['volumes'][0]['name'] = 'autre'
    with pytest.raises(PlanError, match='ne vont pas ensemble'):
        hagen.unir(etat('compta'), DesiredState.model_validate(x))


def test_garder_remis_en_cas_d_echec(tmp_path):
    b, c = refuse(tmp_path)
    x = b.exporter()
    with c:
        c.mp.setattr(engine, 'apply', lambda *a, **k: {'result': 'error', 'error': 'x'})
        with pytest.raises(PlanError):
            ha.etat_reprendre(x, 'essai')
    assert c.volumes() == ['base']


# ------------------------------------------------------------------ démon : recopie et prise de service forcée
def demon(local, pairs):
    d = object.__new__(had.Demon)
    d.c, d.local, d.pairs = {'node': 'a'}, local, pairs
    d.autres_noms = lambda: list(pairs)
    d.vivant_de = lambda x: pairs[x]['vivant']
    d.hb_de = lambda x: pairs[x]['hb']
    d.role_de = lambda x, r: pairs[x]['hb'].get('role')
    d.requete = lambda x, m, **k: pairs[x].get('rep')
    return d


def test_refus_pas_redemande_tant_que_rien_ne_change():
    l = {'state_hash': 'h1', 'etat_gen': {'n': 2, 'id': 'moi'}, 'etat_refus': {'hash': 'h2', 'id': 'lui'}}
    assert not had.etat_a_recopier({'hash': 'h2', 'config': {'id': 'lui'}}, l)
    assert had.etat_a_recopier({'hash': 'h3', 'config': {'id': 'lui'}}, l)
    assert had.etat_a_recopier({'hash': 'h2', 'config': {'id': 'lui'}}, {**l, 'etat_refus': {**l['etat_refus'], 'accord': True}})
    assert not had.etat_a_recopier({'hash': 'h1'}, {'state_hash': 'h1', 'etat_gen': {'n': 2, 'id': 'moi'}})          # version d'avant
    assert had.etat_a_recopier({'hash': 'h1', 'config': {'id': 'lui'}}, {'state_hash': 'h1'})                       # numéro à prendre


def test_prise_forcee_montre_et_fait_confirmer(monkeypatch):
    monkeypatch.setattr(had, 'agent', lambda op, a=None, **k: {'gen': {'n': 2, 'id': 'i', 't': 5}, 'objets': {'volumes:base': 0}})
    vu = {'vivant': True, 'hb': {'config': {'n': 9}}, 'rep': {'ok': True, 'gen': {'n': 9}, 'suite': False, 'objets': {'volumes:base': 0, 'volumes:compta': 0}}}
    d = demon({}, {'b': vu, 'c': {'vivant': False, 'hb': {'config': {'n': 7, 't': 3}}}})
    a = d.force_apercu()
    assert a['volumes'] == ['base'] and a['absents'] == [{'nom': 'volume compta', 'noeud': 'b'}]
    assert a['muets'] == ['c'] and a['plus_recents'] == [{'noeud': 'c', 'n': 7, 't': 3}]
    for sans in ([], ['volume autre']):
        with pytest.raises(ValueError, match='compta'):
            d.force_controle({'sans': sans})
    d.force_controle({'sans': ['volume compta']})
    vu['rep']['suite'] = True                           # issue de celle d'ici : reprise avant la prise du service
    a = d.force_apercu()
    assert a['absents'] == [] and a['repris'] == [{'nom': 'volume compta', 'noeud': 'b'}]
    d.force_controle({})


def test_configuration_plus_recente_reprise_avant_de_servir(monkeypatch):
    appels = []
    monkeypatch.setattr(had, 'agent', lambda op, a=None, **k: appels.append(op) or {})
    monkeypatch.setattr(had, 'journal', lambda *a, **k: None)
    d = demon({'etat_gen': {'n': 2}, 'ressources': {}, 'role': 'passive'},
              {'b': {'vivant': True, 'hb': {'config': {'n': 9}}, 'rep': {'ok': True, 'bundle': {'x': 1}}}})
    d.reprendre_config('khb')
    assert appels == []
    d.reprendre_config('kha')
    assert appels == ['ha.store', 'ha.status']
    d.pairs['b']['rep'] = None                          # sans réponse : la prise du service n'attend pas
    d.reprendre_config('kha')
    assert len(appels) == 2


# ------------------------------------------------------------------ sauvegarde de l'application ancienne
def kbak(**membres):
    return {'membres': {'data' + os.path.dirname(engine.APPLIED) + '/x': b'', **{'data' + engine.APPLIED: v for v in membres.values()}}}


def test_sauvegarde_ancienne_refusee_sur_un_cluster(monkeypatch):
    monkeypatch.setattr(ha, 'enabled', lambda: True)
    monkeypatch.setattr(engine, 'applied', lambda: etat('base', 'compta'))
    for o in (kbak(a=texte('base').encode()), kbak()):                          # ancienne, ou sans configuration
        with pytest.raises(PlanError, match='compta'):
            appbackup._refuser_retrait(o)
    appbackup._refuser_retrait(kbak(a=texte('base', 'compta', 'plus').encode()))
    appbackup._refuser_retrait({'membres': {}})
    monkeypatch.setattr(ha, 'enabled', lambda: False)                           # machine seule : comme avant
    appbackup._refuser_retrait(kbak(a=texte('base').encode()))


def test_configuration_signee_en_retard_au_demarrage():
    signee, actuel = etat('base').model_dump(), etat('base', 'compta').model_dump()
    assert socle_kstore.stockage_au_demarrage(signee, actuel, True) == actuel
    assert [v['name'] for v in socle_kstore.stockage_au_demarrage(signee, None, True)['volumes']] == ['base']


# ------------------------------------------------------------------ choix, de la page au démon
def test_choix_transmis_au_bon_noeud(monkeypatch):
    appels, envois = [], []
    monkeypatch.setattr(had, 'agent', lambda op, a=None, **k: appels.append((op, a)) or {})
    monkeypatch.setattr(had, 'journal', lambda *a, **k: None)
    refus = {'motif': 'perte', 'cles': ['volumes:compta'], 'pertes': ['volume compta']}
    d = demon({'etat_refus': refus, 'role': 'passive'}, {'b': {'vivant': True, 'hb': {'role': 'active', 'caps': [had.CAP_CONFIG]}}})
    d.requete = lambda x, m, **k: envois.append((x, m['k'])) or {'ok': True, 'bundle': {'x': 1}}
    with pytest.raises(ValueError, match='relire'):
        d.config_choisir({'noeud': 'a', 'choix': 'accepter', 'cles': []})
    d.config_choisir({'noeud': 'a', 'choix': 'accepter', 'cles': refus['cles']})
    assert appels[0] == ('ha.etat_accepter', {'cles': refus['cles']}) and envois == []
    d.local = {'etat_refus': refus, 'role': 'passive'}
    d.config_choisir({'noeud': 'a', 'choix': 'garder', 'cles': refus['cles']})
    d.config_choisir({'noeud': 'b', 'choix': 'garder', 'cles': []})
    assert envois == [('b', 'config-garder'), ('b', 'config-choix')]
    with pytest.raises(ValueError):
        d.config_recue({'_n': 'inconnu', 'k': 'config-lire'})
    d.pairs['b']['hb']['caps'] = []
    d.local = {'etat_refus': refus, 'role': 'passive'}
    with pytest.raises(ValueError, match='mettre à jour'):
        d.config_choisir({'noeud': 'a', 'choix': 'garder', 'cles': refus['cles']})


def test_api_choix_et_prise_forcee(monkeypatch):
    from fastapi import HTTPException
    from kstore.api import main
    vus, audits = [], []
    monkeypatch.setattr(main, '_ha_ctl', lambda op, a=None, **k: vus.append((op, a)) or {})
    monkeypatch.setattr(main.auth, 'require_reauth', lambda u, t: vus.append(('reauth', t)))
    monkeypatch.setattr(main.db, 'audit', lambda *a, **k: audits.append(a))
    monkeypatch.setattr(main, 'actor', lambda u: 'x')
    monkeypatch.setattr(main, 'ip', lambda r: '192.0.2.1')
    bon = {'noeud': 'b', 'choix': 'garder', 'cles': ['volumes:v'], 'confirmer': 'b', 'totp': '1'}
    for m in ({'confirmer': 'a'}, {'choix': 'x'}, {'cles': 'x'}):
        with pytest.raises(HTTPException):
            main.ha_config(None, {**bon, **m}, None)
    assert all(v[0] == 'reauth' for v in vus) and not audits
    main.ha_config(None, bon, None)
    main.ha_force(None, {'sans': ['volume v'], 'totp': '1'}, None)
    assert vus[-3] == ('config', {'noeud': 'b', 'choix': 'garder', 'cles': ['volumes:v']}) and vus[-1] == ('force', {'sans': ['volume v']})
    assert [a[2] for a in audits] == ['ha.config', 'ha.force']
