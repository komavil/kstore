# SPDX-License-Identifier: AGPL-3.0-or-later
"""Contrôle des services après le démarrage : relance bornée de ce qui est arrêté, rien en maintenance ni pendant une mise à jour ou
un arrêt voulu, jamais de promotion ni de stockage, « un nœud est actif »."""
import configparser
import subprocess
from pathlib import Path

import pytest

from kstore import cli, gardien, voie
from kstore.agent import alertes, engine, ha
from kstore.schema import DesiredState

RACINE = Path(__file__).resolve().parents[2]
UNITES = RACINE / 'packaging/systemd'
TOUT = DesiredState.model_validate({
    'volumes': [{'name': 'v1', 'vg': 'g', 'size_gib': 10, 'fs': 'xfs'}, {'name': 'b1', 'vg': 'g', 'size_gib': 5, 'fs': 'none'}],
    'volume_groups': [{'name': 'g', 'pvs': ['/dev/disk/by-id/x1']}],
    'nfs_exports': [{'volume': 'v1', 'clients': [{'host': '192.0.2.0/24'}]}],
    'smb_shares': [{'name': 'commun', 'volume': 'v1'}],
    'iscsi_targets': [{'iqn': 'iqn.2025-01.eu.exemple:t1', 'luns': [{'lun': 0, 'volume': 'b1'}]}]})
U = {'moteur': 'kstore-agent.service', 'api': 'kstore-api.service', 'ha': 'kstore-ha.service', 'nfs': 'nfs-server.service', 'smb': 'smbd.service',
     'iscsi': 'rtslib-fb-targetctl.service'}


class Poste:
    def __init__(self, tmp, mp):
        self.unites = {u: {'ActiveState': 'active', 'UnitFileState': 'enabled', 'LoadState': 'loaded', 'Job': '0'} for u in U.values()}
        self.repart, self.lances, self.demandes, self.alertes = True, [], [], {}
        self.st, self.det, self.moteur, self.demon, self.ha = {'role': 'active'}, {'kha'}, {'relances': ['x'], 'occupe': False}, None, False
        self.t, self.applique = 1000.0, TOUT
        self.lio = tmp / 'lio'
        (self.lio / 'iqn.x').mkdir(parents=True)
        mp.setattr(gardien, 'ETAT', str(tmp / 'run/controle.json'))
        mp.setattr(gardien, 'LIO', str(self.lio))
        mp.setattr(gardien, 'unit_props', lambda u, p=(): dict(self.unites.get(u) or {'LoadState': 'not-found'}))
        mp.setattr(gardien.subprocess, 'run', self.systemctl)
        mp.setattr(gardien, '_parler', self.parler)
        mp.setattr(engine, 'applied', lambda: self.applique)
        mp.setattr(engine, 'retablir_blocs', lambda q: self.lances.append('blocs'))
        mp.setattr(ha, 'enabled', lambda: self.ha)
        mp.setattr(ha, 'multi', lambda *a: False)
        mp.setattr(ha, 'state', lambda: self.st)
        mp.setattr(ha, 'detenues', lambda: self.det)
        mp.setattr(voie, 'en_pause', lambda: None)
        mp.setattr(voie, 'arret_en_cours', lambda: False)
        mp.setattr(alertes, 'signaler', lambda c, t, d='', n='danger', e=False: self.alertes.__setitem__(c, (t, d, n)))
        mp.setattr(alertes, 'lever', lambda c: self.alertes.pop(c, None))

    def systemctl(self, argv, **k):
        assert argv[0] == 'systemctl' and argv[1] in ('reset-failed', '--no-block')
        if argv[1] == '--no-block':
            self.lances.append(argv[3])
            if self.repart:
                self.unites[argv[3]]['ActiveState'] = 'active'
        return subprocess.CompletedProcess(argv, 0, '', '')

    def parler(self, chemin, req, delai=10):
        if chemin == ha.HA_CTL:
            return self.demon
        self.demandes.append((req['op'], req['args']['nom']))
        if self.moteur and self.repart:
            self.unites[U[req['args']['nom']]]['ActiveState'] = 'active'
        return self.moteur

    def tuer(self, nom, etat='failed'):
        self.unites[U[nom]]['ActiveState'] = etat

    def tour(self, n=1):
        for _ in range(n):
            self.t += 60
            assert gardien.controler(self.t) == 0


@pytest.fixture
def poste(tmp_path, monkeypatch):
    return Poste(tmp_path, monkeypatch)


def test_tout_marche_rien_n_est_touche(poste):
    poste.tour(3)
    assert not poste.lances and not poste.demandes and not poste.alertes


@pytest.mark.parametrize('nom', ['moteur', 'api', 'ha', 'nfs', 'smb'])
@pytest.mark.parametrize('etat', ['failed', 'inactive'])
def test_chaque_service_tue_est_relance(poste, nom, etat):
    poste.ha, poste.demon = True, {'local': {'role': 'active'}}
    poste.tuer(nom, etat)
    poste.tour()
    assert (poste.lances, poste.demandes) == (([U[nom]], []) if nom in ('moteur', 'api', 'ha') else ([], [('services.relancer', nom)]))
    poste.tour()
    assert len(poste.lances) + len(poste.demandes) == 1 and not poste.alertes


def test_essais_bornes_puis_alerte_puis_retabli(poste):
    poste.repart = False
    poste.tuer('api')
    poste.tour(10)
    assert poste.lances == [U['api']] * gardien.ESSAIS
    t, d, n = poste.alertes['controle-api']
    assert t == {'fr': 'Service arrêté : interface web', 'en': 'Service stopped: web interface'} and n == 'danger' and U['api'] in d
    poste.unites[U['api']]['ActiveState'] = 'active'              # réparé à la main
    poste.tour()
    assert not poste.alertes
    poste.tuer('api')                                             # retombe aussitôt : l'alerte revient, pas trois nouvelles relances
    poste.tour()
    assert len(poste.lances) == gardien.ESSAIS and 'controle-api' in poste.alertes
    poste.unites[U['api']]['ActiveState'] = 'active'
    poste.tour(12)                                                # stable : compteur oublié
    poste.repart = True
    poste.tuer('api')
    poste.tour()
    assert len(poste.lances) == gardien.ESSAIS + 1


def test_kstore_ha_en_echec_au_demarrage(poste):
    """Démon en échec et personne ne sert : relancé, jamais de promotion."""
    poste.ha, poste.st, poste.det = True, {'role': 'passive'}, set()
    poste.tuer('ha')
    poste.tour()
    assert poste.lances == [U['ha']] and not poste.demandes
    poste.demon = {'local': {'role': 'passive'}, 'peer_alive': False}
    poste.tour()
    assert not poste.alertes                                      # une seule fois : une bascule est peut-être en cours
    poste.tour()
    assert 'Aucun nœud actif' in poste.alertes['controle-actif'][0]['fr']
    assert poste.lances == [U['ha']] and not poste.demandes
    poste.demon['local']['role'] = 'active'
    poste.tour()
    assert not poste.alertes


@pytest.mark.parametrize('cas', ['maintenance', 'arret', 'pause', 'extinction'])
def test_arret_voulu_rien_n_est_relance(poste, monkeypatch, cas):
    poste.ha = True
    for n in U:
        poste.tuer(n)
    if cas in ('maintenance', 'arret'):
        poste.st[cas] = True
    monkeypatch.setattr(voie, 'en_pause', lambda: {'fin': 1} if cas == 'pause' else None)
    monkeypatch.setattr(voie, 'arret_en_cours', lambda: cas == 'extinction')
    poste.tour(5)
    assert not poste.lances and not poste.demandes and not poste.alertes


@pytest.mark.parametrize('cle,valeur', [('UnitFileState', 'disabled'), ('LoadState', 'masked'), ('Job', '812'), ('ActiveState', 'activating'),
                                        ('ActiveState', 'deactivating')])
def test_unite_desactivee_ou_en_mouvement_laissee(poste, cle, valeur):
    poste.tuer('smb')
    poste.unites[U['smb']][cle] = valeur
    poste.tour()
    assert not poste.lances and not poste.demandes


def test_service_desactive_dans_la_configuration_ou_sans_partage(poste):
    poste.applique = TOUT.model_copy(update={'services': [type(TOUT).model_validate({'services': [{'name': 'smb', 'enabled': False}]}).services[0]],
                                             'nfs_exports': []})
    poste.tuer('smb')
    poste.tuer('nfs')
    poste.tour()
    assert not poste.demandes


def test_noeud_passif_services_de_donnees_laisses(poste):
    poste.ha, poste.st, poste.det = True, {'role': 'passive'}, set()
    poste.demon = {'local': {'role': 'passive'}, 'peer_alive': True, 'peer': {'role': 'active'}}
    for n in ('nfs', 'smb', 'iscsi'):
        poste.tuer(n)
    (poste.lio / 'iqn.x').rmdir()
    poste.tour(3)
    assert not poste.lances and not poste.demandes and not poste.alertes


def test_cluster_les_donnees_seulement_par_le_moteur(poste):
    poste.ha, poste.moteur, poste.repart, poste.demon = True, None, False, {'local': {'role': 'active'}}
    poste.tuer('nfs')
    poste.tour(5)
    assert not poste.lances and not poste.alertes                 # moteur muet : c'est lui qu'il faut d'abord relancer
    poste.moteur = {'occupe': True}                               # bascule ou application en cours : pas un essai
    poste.tour(5)
    assert not poste.alertes
    poste.ha, poste.moteur, poste.repart = False, None, True      # sans cluster : relancé directement
    poste.tour()
    assert poste.lances == [U['nfs']]


def test_iscsi_arrete_seulement_sans_cible_dans_le_noyau(poste):
    poste.tuer('iscsi')
    poste.tour()
    assert not poste.demandes
    (poste.lio / 'iqn.x').rmdir()
    (poste.lio / 'discovery_auth').mkdir()
    poste.unites[U['iscsi']]['ActiveState'] = 'active'            # l'unité est passée, mais plus rien n'est publié
    poste.tour()
    assert poste.demandes == [('services.relancer', 'iscsi')]


def test_par_le_moteur_sous_son_verrou(poste):
    poste.tuer('smb')
    with engine.LOCK:
        assert gardien.relancer_donnees('smb') == {'occupe': True} and not poste.lances
    assert gardien.relancer_donnees('smb') == {'occupe': False, 'relances': [U['smb']]} and poste.lances == [U['smb']]
    assert not engine.LOCK.locked() and gardien.relancer_donnees('smb')['relances'] == []
    poste.ha, poste.st, poste.det = True, {'role': 'passive'}, set()                       # a rendu la main entre-temps
    poste.tuer('smb')
    assert gardien.relancer_donnees('smb')['relances'] == []
    poste.ha = False
    (poste.lio / 'iqn.x').rmdir()
    assert gardien.relancer_donnees('iscsi')['relances'] and poste.lances[-1] == 'blocs'


@pytest.mark.parametrize('d,manque', [
    (None, []), ({'local': {}}, []), ({'local': {'role': 'active'}}, []), ({'local': {'role': 'passive', 'arret': True}}, []),
    ({'local': {'role': 'passive'}, 'peer_alive': True, 'peer': {'role': 'active'}}, []),
    ({'local': {'role': 'passive'}, 'peer_alive': False, 'peer': {'role': 'active'}}, ['kha']),
    ({'local': {'ressources': {'kha': {'role': 'active'}, 'khb': {'role': 'passive'}}}, 'peer_alive': True, 'peer': {'res': {'khb': {'role': 'passive'}}}}, ['khb']),
    ({'local': {'ressources': {'kha': {'role': 'passive'}, 'khc': {'role': 'passive'}}}, 'peers': {'n2': {'res': {'kha': {'role': 'active'}}}, 'n3':
      {'res': {'khc': {'role': 'active'}}}}, 'peers_alive': {'n2': True, 'n3': False}}, ['khc'])])
def test_un_noeud_est_actif(d, manque):
    assert gardien.sans_actif({}, d) == manque


def test_etat_abime_ou_config_illisible(poste, monkeypatch):
    Path(gardien.ETAT).parent.mkdir()
    Path(gardien.ETAT).write_text('[1')
    monkeypatch.setattr(engine, 'applied', lambda: 1 / 0)
    poste.tuer('api')
    poste.tour()
    assert poste.lances == [U['api']]


def test_jamais_de_promotion_ni_de_stockage():
    s = (RACINE / 'kstore/gardien.py').read_text()
    for mot in ('ha.promote', 'drbdadm', 'mkfs', 'zpool', 'vgchange', 'lvcreate', 'mount', 'reboot'):
        assert mot not in s, mot


def test_minuteur_independant():
    def lire(n):
        c = configparser.ConfigParser(strict=False, interpolation=None)
        c.optionxform = str
        c.read(UNITES / n)
        return c
    t, s = lire('kstore-controle.timer'), lire('kstore-controle.service')
    assert t['Timer']['OnBootSec'] == '2min' and t['Timer']['OnUnitInactiveSec'] == '1min' and t['Install']['WantedBy'] == 'timers.target'
    assert set(s['Unit']) | set(t['Unit']) == {'Description'}               # ni After, ni Wants, ni Requires : rien ne peut l'empêcher
    assert s['Service']['ExecStart'] == '/usr/sbin/kstore-ctl controle-services'
    for f in ('packaging/build-deb.sh', 'packaging/build-appli.sh', 'packaging/debian/postinst', 'packaging/debian/prerm', 'packaging/socle/app.conf'):
        assert 'kstore-controle' in (RACINE / f).read_text(), f


def test_commande(monkeypatch):
    monkeypatch.setattr(cli.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(gardien, 'controler', lambda: 0)
    assert cli.main(['controle-services']) == 0
