# SPDX-License-Identifier: AGPL-3.0-or-later
"""1.9.6 — copie de l'état vers le nœud passif : un actif qui n'a encore rien appliqué (cluster neuf, applied vide)
efface l'applied.json resté sur le passif. Avant : le passif le gardait, les empreintes d'état différaient pour
toujours et la maintenance du passif était refusée (« l'état désiré n'est pas encore recopié », banc 1.9.5)."""
import pytest

from kstore.agent import block, engine, ha, hagen
from kstore.schema import DesiredState


@pytest.fixture()
def passif(tmp_path, monkeypatch):
    monkeypatch.setattr(ha, 'state', lambda: {'role': 'passive'})
    monkeypatch.setattr(ha, 'conf', lambda: {'cluster': 'essai', 'node': 'n', 'peer': 'p'})
    monkeypatch.setattr(engine, 'APPLIED', str(tmp_path / 'agent' / 'applied.json'))
    monkeypatch.setattr(block, 'SECRETS', str(tmp_path / 'secrets'))
    monkeypatch.setattr(ha, 'PASSDB', str(tmp_path / 'passdb.tdb'))
    monkeypatch.setattr(ha, 'state_hash', lambda: 'h')
    monkeypatch.setattr(hagen, 'FICHIER', str(tmp_path / 'gen.json'))
    monkeypatch.setattr(hagen, 'AVANT', str(tmp_path / 'avant.json'))
    monkeypatch.setattr(ha, 'multi', lambda: False)
    (tmp_path / 'agent').mkdir()
    return tmp_path


def test_applied_vide_sur_l_actif_efface_celui_du_passif(passif):
    p = passif / 'agent' / 'applied.json'
    p.write_text(DesiredState().model_dump_json())
    ha.store_state({'applied': '', 'secrets': {}})
    assert not p.exists()


def test_applied_recu_ecrit_sur_le_passif(passif, monkeypatch):
    from kstore.agent import system
    monkeypatch.setattr(system, 'syslog_sync', lambda d: None)
    texte = DesiredState().model_dump_json()
    ha.store_state({'applied': texte, 'secrets': {}})
    assert (passif / 'agent' / 'applied.json').read_text() == texte


def test_pair_sans_cle_applied_ne_touche_a_rien(passif):
    p = passif / 'agent' / 'applied.json'
    p.write_text(DesiredState().model_dump_json())
    ha.store_state({'secrets': {}})
    assert p.exists()
