# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reste de la revue 1.9.3 (S1-9 / S3-6) : la trace « qui a déposé ce fichier » était bornée à 200 entrées en
retirant la plus ancienne ; 200 dépôts de plus effaçaient la trace du fichier d'un autre administrateur, qu'une autre
session pouvait alors réclamer (aperçu) puis effacer (abandon). La trace d'un fichier présent n'est plus jamais
retirée ; les fichiers reçus depuis plus de 24 h sont effacés ; au-delà de 200 fichiers en attente, dépôt refusé."""
import os
import time

import pytest
from fastapi import HTTPException

from kstore.api import appbackup, db
from kstore.api.auth import User


@pytest.fixture
def recus(tmp_path, monkeypatch):
    monkeypatch.setattr(db, 'VAR', str(tmp_path))
    d = tmp_path / 'appbackup' / 'incoming'
    d.mkdir(parents=True)
    appbackup.ENVOYES.clear()
    yield d
    appbackup.ENVOYES.clear()


def admin(nom: str) -> User:
    return User(sub=f'local:{nom}', name=nom, role='admin', source='local', csrf=f'csrf-{nom}')


def test_trace_d_un_fichier_present_jamais_effacee(recus):
    from kstore.api.acces import session_id
    (recus / 'premier.kbak').write_bytes(b'x')
    appbackup.noter_envoi('incoming/premier.kbak', admin('alice'))
    for i in range(appbackup.DEPOTS_MAX + 50):         # un autre administrateur dépose à la chaîne
        (recus / f'f{i}.kbak').write_bytes(b'x')
        appbackup.noter_envoi(f'incoming/f{i}.kbak', admin('bob'))
        appbackup.purger_depots()
    assert appbackup.ENVOYES['incoming/premier.kbak'] == session_id(admin('alice'))


def test_trace_retiree_quand_le_fichier_a_disparu(recus):
    (recus / 'a.kbak').write_bytes(b'x')
    appbackup.noter_envoi('incoming/a.kbak', admin('alice'))
    appbackup.noter_envoi('incoming/parti.kbak', admin('alice'))
    appbackup.noter_envoi('', admin('alice'))          # lecture sans fichier rendu : rien de noté
    assert appbackup.purger_depots() == 1
    assert list(appbackup.ENVOYES) == ['incoming/a.kbak']


def test_fichier_recu_efface_apres_24_h(recus):
    (recus / 'vieux.kbak').write_bytes(b'x')
    appbackup.noter_envoi('incoming/vieux.kbak', admin('alice'))
    assert appbackup.purger_depots(time.time() + appbackup.DEPOT_DUREE - 60) == 1
    assert appbackup.purger_depots(time.time() + appbackup.DEPOT_DUREE + 60) == 0
    assert not (recus / 'vieux.kbak').exists() and not appbackup.ENVOYES


def test_depot_refuse_au_dela_du_plafond(recus, monkeypatch):
    monkeypatch.setattr(appbackup, 'DEPOTS_MAX', 3)
    for i in range(2):
        (recus / f'f{i}.kbak').write_bytes(b'x')
    appbackup.place_pour_un_depot()                    # 2 en attente : accepté
    (recus / 'f2.kbak').write_bytes(b'x')
    with pytest.raises(HTTPException) as e:
        appbackup.place_pour_un_depot()
    assert e.value.status_code == 429
    os.unlink(recus / 'f0.kbak')
    appbackup.place_pour_un_depot()


def test_nom_hors_de_incoming_jamais_suivi(recus, tmp_path):
    dehors = tmp_path / 'secret'
    dehors.write_text('x')
    for f in ('incoming/../secret', '../secret', 'local/x.kbak', 'incoming/a/b'):
        assert appbackup._chemin_recu(f) is None
