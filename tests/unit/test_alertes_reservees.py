# SPDX-License-Identifier: AGPL-3.0-or-later
"""`alerts.signal` : le service pose et lève ses alertes, jamais celles que root écrit (accès, socle, sauvegarde) ; root, lui, tout."""
import json

import pytest

from kstore import clecluster, had, majcluster, scelles
from kstore.agent import alertes, server
from kstore.agent.plan import PlanError

SERVICE = 990


@pytest.fixture(autouse=True)
def sources(tmp_path, monkeypatch):
    monkeypatch.setattr(alertes, 'SOURCES_DIR', str(tmp_path))
    return tmp_path


def signal(uid=SERVICE, **a):
    return server.OPS['alerts.signal'][1]({'_uid': uid, **a})


@pytest.mark.parametrize('cle', [*scelles.TITRES, 'socle-integrite', 'socle-config-refusee', 'socle-publication-ancienne', 'appbackup',
                                 'appbackup-anciennes', 'coupure', 'job:scrub-tank', 'majc-', 'majc-arret-x', 'cle-cluster-x', 'cle-cluster\n',
                                 '../majc-arret'])
def test_alerte_de_root_ni_levee_ni_reecrite(sources, cle):
    if alertes.CLE_RE.fullmatch(cle):
        alertes.signaler(cle, 'Écrite par root', 'détail', 'danger')
    avant = {f.name: f.read_text() for f in sources.iterdir()}
    for a in ({'active': False}, {'title': 'Tout va bien', 'level': 'info'}, {'title': 'x', 'event': True}):
        with pytest.raises(PlanError, match='réservée'):
            signal(key=cle, **a)
    with pytest.raises(PlanError, match='réservée'):
        server.OPS['alerts.signal'][1]({'key': cle, 'active': False})            # demandeur inconnu : comme le service
    assert {f.name: f.read_text() for f in sources.iterdir()} == avant


def test_niveau_jamais_baisse_par_le_service(sources):
    signal(key='majc-arret', title='Arrêtée', level='danger')
    signal(key='majc-arret', title='Arrêtée', level='info')
    assert json.loads((sources / 'majc-arret.json').read_text())['level'] == 'danger'
    with pytest.raises(PlanError, match='niveau'):
        signal(key='majc-arret', title='x', level='rien')


def test_alertes_du_service_passent(sources, monkeypatch):
    """Appels faits par le vrai code du démon : mise à jour du cluster et renouvellement de la clé."""
    def agent(op, args, timeout=30):
        assert op == 'alerts.signal'
        return signal(**json.loads(json.dumps(args)))
    monkeypatch.setattr(had, 'agent', agent)
    journal = []
    monkeypatch.setattr(had, 'journal', lambda m, *a: journal.append(m))
    m = type('M', (), {'majc': {'id': 'majc-20261229-101112-0a1b2c'}, 'cle_alerte_posee': False, 'cle_agent': staticmethod(agent),
                       'cle_journal': staticmethod(journal.append)})()
    assert majcluster.ID.fullmatch(m.majc['id'])
    for quoi in ('debut', 'fin', 'noeud-kstore-01a', 'arret'):
        had.MajCluster.majc_courriel(m, quoi, 'Titre', 'Title')
    had.MajCluster.majc_alerte(m, True, 'détail')
    clecluster.RenouvellementCle.cle_alerter(m, True, 'détail')
    assert journal == [] and {'majc-arret.json', 'cle-cluster.json'} < {f.name for f in sources.iterdir()}
    assert len(list(sources.iterdir())) == 6
    had.MajCluster.majc_alerte(m, False)
    clecluster.RenouvellementCle.cle_alerter(m, False)
    assert journal == [] and len(list(sources.iterdir())) == 4


@pytest.mark.parametrize('liens', ['[]', 'null', '{"smtp-password": 5}', '{"smtp-password": ["x"]}', '"x"', '{'])
def test_liens_des_secrets_de_mauvais_type(sources, monkeypatch, liens):
    """kstore-SYS-13 : fichier abîmé machine éteinte : pas de lien, les alertes continuent."""
    (sources / 'liens').write_text(liens)
    monkeypatch.setattr(alertes, 'LIENS', str(sources / 'liens'))
    assert alertes._liens() == {} and alertes._liee('smtp-password', {'v': 1}, alertes._liens()) is None


def test_travail_planifie_lance_par_root(sources):
    signal(0, key='job:scrub-tank', title='Échec', level='danger')
    assert signal(0, key='job:scrub-tank', active=False) == {'removed': True}
