# SPDX-License-Identifier: AGPL-3.0-or-later
"""CR-1 et CR-2 de la revue T-13 : ce qu'un service root suit au démarrage ne vient jamais tel quel du disque de données."""
import json
import os
import re

import pytest

from kstore import socle_kstore
from kstore.agent import block, engine, network, persistants, storage

RACINE = os.path.join(os.path.dirname(__file__), '..', '..')
BON = {'plugin': 'block', 'name': 'ks-vm', 'dev': '/dev/pool/vm', 'wwn': 'x'}


def cible(iqn, *bs):
    return {'fabric': 'iscsi', 'wwn': iqn, 'tpgs': [{'luns': [{'index': i, 'storage_object': f'/backstores/block/{b}'}
                                                             for i, b in enumerate(bs)]}]}


@pytest.fixture
def d(tmp_path, monkeypatch):
    class V:
        name = 'vm'
    monkeypatch.setattr(engine, 'applied', lambda: type('E', (), {'volumes': [V]}))
    monkeypatch.setattr(storage, 'volume_device', lambda v: '/dev/pool/vm')
    monkeypatch.setattr(network, 'API_ENV', str(tmp_path / 'api.env'))
    monkeypatch.setattr(persistants, 'REGISTRE_SMB', str(tmp_path / 'registry.tdb'))
    monkeypatch.setattr(block, 'RTS_SAVE', str(tmp_path / 'saveconfig.json'))
    monkeypatch.setattr(block, 'NVMET_JSON', str(tmp_path / 'nvmet.json'))
    return tmp_path


def lio(d, so, cibles):
    (d / 'saveconfig.json').write_text(json.dumps({'fabric_modules': [], 'storage_objects': so, 'targets': cibles}))
    persistants.ecarter()
    r = json.loads((d / 'saveconfig.json').read_text())
    return [x['name'] for x in r['storage_objects']], [t['wwn'] for t in r['targets']]


def test_drbd_d_n_est_pas_sur_le_disque_de_donnees():
    t = open(f'{RACINE}/packaging/socle/app.conf').read()
    assert '/etc/drbd.d' not in re.search(r'^SOCLE_PERSISTE="(.*)"$', t, re.M)[1].split()


def test_registre_samba_refait(d):
    (d / 'registry.tdb').write_text('[x] root preexec = …')
    persistants.ecarter()
    assert not (d / 'registry.tdb').exists()


def test_environnement_du_service_web(d):
    (d / 'api.env').write_text('KSTORE_BIND=192.0.2.1\nKSTORE_PORT=8443\nKSTORE_AGENT_SOCK=/var/lib/kstore/x\nLD_PRELOAD=x\n'
                               'KSTORE_BIND=x y\n')
    persistants.ecarter()
    assert (d / 'api.env').read_text() == 'KSTORE_BIND=192.0.2.1\nKSTORE_PORT=8443\n'


def test_configuration_de_kstore_gardee(d):
    avant = json.dumps({'fabric_modules': [], 'storage_objects': [BON], 'targets': [cible('iqn.a', 'ks-vm')]})
    (d / 'saveconfig.json').write_text(avant)
    nv = json.dumps({'subsystems': [{'nqn': 'n', 'namespaces': [{'nsid': 1, 'device': '/dev/pool/vm'}]}]})
    (d / 'nvmet.json').write_text(nv)
    persistants.ecarter()
    assert (d / 'saveconfig.json').read_text() == avant and (d / 'nvmet.json').read_text() == nv


@pytest.mark.parametrize('so', [dict(BON, dev='/dev/sda'), dict(BON, dev='/dev/pool/../sda'), dict(BON, name='ks-autre'),
                                dict(BON, plugin='fileio'), dict(BON, plugin='pscsi'), {'plugin': 'block'}])
def test_cible_iscsi_vers_un_autre_disque(d, so):
    assert lio(d, [so], [cible('iqn.a', so.get('name', 'ks-vm'))]) == ([], [])


def test_cible_ajoutee_a_cote(d):
    assert lio(d, [BON, dict(BON, name='systeme', dev='/dev/sda')], [cible('iqn.a', 'ks-vm'), cible('iqn.b', 'systeme')]) == \
        (['ks-vm'], ['iqn.a'])


@pytest.mark.parametrize('texte', ['', '[]', '{"storage_objects": 3}', '{"storage_objects": ["x"], "targets": null}'])
def test_configuration_illisible(d, texte):
    for f in ('saveconfig.json', 'nvmet.json'):
        (d / f).write_text(texte)
    persistants.ecarter()
    assert json.loads((d / 'saveconfig.json').read_text())['targets'] == []
    assert json.loads((d / 'nvmet.json').read_text()) == {'subsystems': []}


def test_nvme_vers_le_disque_systeme(d):
    ns = lambda dev: {'nqn': dev, 'namespaces': [{'nsid': 1, 'device': dev}]}                                 # noqa: E731
    (d / 'nvmet.json').write_text(json.dumps({'subsystems': [ns('/dev/sda'), ns('/dev/pool/vm')]}))
    persistants.ecarter()
    assert [s['nqn'] for s in json.loads((d / 'nvmet.json').read_text())['subsystems']] == ['/dev/pool/vm']


def test_lien_a_la_place_du_fichier(d):
    (d / 'ailleurs').write_text('{}')
    (d / 'saveconfig.json').symlink_to(d / 'ailleurs')
    persistants.ecarter()
    assert not os.path.lexists(d / 'saveconfig.json') and (d / 'ailleurs').read_text() == '{}'


def test_appele_au_demarrage_sur_l_appliance_seulement(monkeypatch):
    vus = []
    monkeypatch.setattr(socle_kstore, '_appliquer_demarrage', lambda: {'ok': True})
    monkeypatch.setattr(persistants, 'ecarter', lambda: vus.append(1))
    for actif in (False, True):
        monkeypatch.setattr(socle_kstore, 'actif', lambda: actif)
        assert socle_kstore.appliquer_demarrage() == {'ok': True}
    assert vus == [1]
