# SPDX-License-Identifier: AGPL-3.0-or-later
"""APP-3 de la revue T-13 : clé et membres du cluster gardés sur le disque système (kstore/agent/hascelle.py). Vrai socle ;
« éteinte » = fichiers du disque de données changés sans passer par kstore."""
import importlib.util
import json
import os

import pytest

from kstore import socle_kstore
from kstore.agent import ha, hacle, hascelle
from kstore.agent.plan import PlanError

RACINE = os.path.join(os.path.dirname(__file__), '..', '..')
CONF = {'cluster': 'cl-exemple', 'iface': 'ens1', 'node': 'n1', 'peer': 'n2', 'peer_ip': '192.0.2.2'}
CLE, INTRUS = 'V' * 43, 'I' * 43


class Noeud:
    def __init__(self, tmp, mp):
        self.d, self.conf, self.panne = tmp / 'etc', tmp / 'socle' / 'conf', False
        self.d.mkdir()
        self.conf.mkdir(parents=True)
        spec = importlib.util.spec_from_file_location('socle_ha', f'{RACINE}/packaging/socle-immuable/bin/socle.py')
        s = self.socle = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(s)
        vrai = os.path.ismount
        mp.setattr(s.os.path, 'ismount', lambda p: p == str(self.conf) or vrai(p))
        for k, v in {'CONF': str(self.conf), 'RUN': str(tmp / 'socle')}.items():
            mp.setattr(s, k, v)
        mp.setattr(s, 'journal', lambda *a, **k: None)
        mp.setattr(s, 'alerte', lambda *a, **k: None)
        mp.setattr(s, '_remonter', self._remonter)
        mp.setattr(socle_kstore, 'actif', lambda: True)
        mp.setattr(socle_kstore, 'socle', lambda: s)
        self.alertes, self.services = [], []
        mp.setattr(socle_kstore, 'alerte', lambda code, niveau, m, titre=None: self.alertes.append((code, niveau)))
        mp.setattr(hascelle, 'run', lambda c, **k: self.services.append(c[-1]))
        mp.setattr(hascelle, 'garde', None)
        for mod, k, n in ((ha, 'CONF', 'ha.json'), (ha, 'KEY', 'ha.key'), (hacle, 'ETAT', 'ha-cles.json'),
                          (ha, 'WITNESS_CONF', 'witness.json')):
            mp.setattr(mod, k, str(self.d / n))

    def _remonter(self, mode):
        if self.panne and mode == 'rw':
            raise self.socle.SocleErreur('mount : lecture seule')

    def demarrer(self):
        self.alertes.clear()
        self.services.clear()
        return hascelle.controler()

    def fichiers(self):
        return {p.name: p.read_text() for p in self.d.iterdir()}


@pytest.fixture
def n(tmp_path, monkeypatch):
    n = Noeud(tmp_path, monkeypatch)
    n.demarrer()
    ha._ecrire_cle(CLE)
    ha._ecrire_conf(CONF)
    ha._ecrire_temoin({'port': 7790, 'clusters': {'autre': {'key': CLE, 'nodes': ['a', 'b']}}})
    n.demarrer()
    assert n.alertes == [] and set(n.fichiers()) == {'ha.json', 'ha.key', 'witness.json'}
    return n


def lien(d):
    (d / 'ha.key').unlink()
    (d / 'ailleurs').write_text(INTRUS)
    (d / 'ha.key').symlink_to(d / 'ailleurs')


ATTAQUES = {
    'cle remplacee': lambda d: (d / 'ha.key').write_text(INTRUS),
    'cle devenue un lien': lien,
    'faux pair': lambda d: (d / 'ha.json').write_text(json.dumps(dict(CONF, peer_ip='198.51.100.6'))),
    'cluster efface': lambda d: ((d / 'ha.json').unlink(), (d / 'ha.key').unlink()),
    'renouvellement invente': lambda d: (d / 'ha-cles.json').write_text(
        json.dumps({'v': 1, 'phase': 'active', 'id': 'x', 'cle_nouvelle': INTRUS, 'cle_ancienne': CLE})),
    'cle du temoin': lambda d: (d / 'witness.json').write_text((d / 'witness.json').read_text().replace(CLE, INTRUS)),
}


@pytest.mark.parametrize('nom', ATTAQUES)
def test_attaque_machine_eteinte(n, nom):
    avant = n.fichiers()
    ATTAQUES[nom](n.d)
    n.demarrer()
    apres = n.fichiers()
    apres.pop('ailleurs', None)
    assert apres == avant and not (n.d / 'ha.key').is_symlink() and n.alertes == [('cluster-modifies', 'danger')]
    assert set(n.services) == {'kstore-ha.service', 'kstore-drbd-arret.service', 'kstore-witness.service'}
    n.demarrer()
    assert n.alertes == []


def test_faux_cluster_pose_sur_une_machine_seule(tmp_path, monkeypatch):
    n = Noeud(tmp_path, monkeypatch)
    n.demarrer()
    (n.d / 'ha.json').write_text(json.dumps(CONF))
    (n.d / 'ha.key').write_text(INTRUS)
    n.demarrer()
    assert n.fichiers() == {} and n.alertes == [('cluster-modifies', 'danger')] and n.services == []


def test_renouvellement_de_la_cle_sans_alerte(n):
    hacle._ecrire({'v': 1, 'phase': 'active', 'id': '0123456789abcdef', 'cle_nouvelle': 'N' * 43, 'cle_ancienne': CLE})
    hacle.reconcilier()
    n.demarrer()
    assert n.alertes == [] and (n.d / 'ha.key').read_text().strip() == 'N' * 43


def test_coupure_entre_le_sceau_et_le_fichier(n, monkeypatch):
    """Étape scellée, fichier pas encore écrit : le démarrage la termine, jamais de retour à l'ancienne clé."""
    def coupure(*a, **k):
        raise KeyboardInterrupt
    with monkeypatch.context() as m:
        m.setattr(ha, 'write_atomic', coupure)
        with pytest.raises(KeyboardInterrupt):
            ha._ecrire_conf(dict(CONF, peer_ip='192.0.2.3'))
    n.demarrer()
    assert json.loads((n.d / 'ha.json').read_text())['peer_ip'] == '192.0.2.3'


def test_temoin_retire(n, monkeypatch):
    monkeypatch.setattr(ha, 'run', lambda *a, **k: None)
    monkeypatch.setattr(ha, 'temoin_status', lambda: None)
    from kstore.agent import network
    monkeypatch.setattr(network, 'fw_refresh', lambda: None)
    ha.temoin_retirer('autre', 'essai')
    n.demarrer()
    assert n.alertes == [] and 'witness.json' not in n.fichiers()


def test_machine_deja_en_cluster_sans_copie(n):
    """Disque système neuf, ou première version qui scelle : cluster gardé, à vérifier."""
    avant = n.fichiers()
    n.socle.sceau_oublier('cluster', 'essai')
    n.demarrer()
    assert n.fichiers() == avant and n.alertes == [('cluster-adoptes', 'warning')]


def test_copie_impossible_a_ecrire_rien_ne_change(n):
    """HA-1 : une clé annoncée aux autres nœuds puis défaite au redémarrage sortirait ce nœud du cluster."""
    avant = n.fichiers()
    n.panne = True
    for f in (lambda: ha._ecrire_conf(dict(CONF, peer_ip='192.0.2.3')), lambda: ha._ecrire_cle('N' * 43),
              lambda: hacle.poser('0123456789abcdef', 'N' * 43, 'n1'), lambda: ha.temoin_retirer('autre', 'essai')):
        with pytest.raises(PlanError, match='copie gardée sur le disque système'):
            f()
        assert n.fichiers() == avant
    n.demarrer()                                                       # le cluster en service continue
    assert n.fichiers() == avant and n.alertes == []


@pytest.mark.parametrize('ecritures', (1, 2))
def test_copie_en_panne_pendant_le_renouvellement(n, monkeypatch, ecritures):
    """Panne à chaque étape : l'étape refusée se reprend, l'étape faite reste, même moteur relancé."""
    ident = '0123456789abcdef'
    monkeypatch.setattr(hacle, 'etat', lambda: None)
    monkeypatch.setattr(hacle, 'ajuster', lambda: None)
    hacle.poser(ident, 'N' * 43, 'n1')
    vrai, reste = n._remonter, [ecritures - 1]

    def remonter(mode):
        if mode == 'rw':
            reste[0] -= 1
            if reste[0] < 0:
                raise n.socle.SocleErreur('mount : lecture seule')
        return vrai(mode)
    monkeypatch.setattr(n.socle, '_remonter', remonter)
    with pytest.raises(PlanError):
        hacle.activer(ident)
    n.demarrer()
    assert hacle.lire()['phase'] == ('posee' if ecritures == 1 else 'active')
    monkeypatch.setattr(n.socle, '_remonter', vrai)
    hacle.activer(ident)
    hacle.confirmer(ident)
    n.demarrer()
    assert n.alertes == [] and (n.d / 'ha.key').read_text().strip() == 'N' * 43 and hacle.lire()['phase'] is None


def test_agrandissement_deja_fait_alerte_seulement(n):
    n.panne = True
    ha._ecrire_conf(dict(CONF, disk_extra=['x']), exige=False)
    assert json.loads(n.fichiers()['ha.json'])['disk_extra'] == ['x'] and n.alertes == [('cluster-copie', 'danger')]


def test_sauvegarde_restauree(n):
    (n.d / 'witness.json').write_text('{"port": 1, "clusters": {}}')
    hascelle.adopter()
    n.demarrer()
    assert n.alertes == [] and json.loads(n.fichiers()['witness.json'])['port'] == 1


def test_hors_appliance_rien_ne_change(tmp_path, monkeypatch):
    n = Noeud(tmp_path, monkeypatch)
    monkeypatch.setattr(socle_kstore, 'actif', lambda: False)
    assert n.demarrer() == {}
    ha._ecrire_conf(CONF)
    assert not (n.conf / 'sceaux').exists() and hascelle.garde is None
