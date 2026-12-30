import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
sys.path.insert(0, os.path.dirname(__file__))
os.environ.setdefault('KSTORE_VAR', '/tmp/kstore-tests-var')

import pytest  # noqa: E402

import kstore  # noqa: E402,F401 - rend ksocle (kstore/_vendor) importable


@pytest.fixture
def base_vide(tmp_path, monkeypatch):
    """Base, secrets et administration neufs pour ce test (outils_admin.py : comptes, sessions, jetons)."""
    from kstore import administration
    from kstore.api import db, main
    administration.fermer()
    monkeypatch.setattr(db, 'VAR', str(tmp_path))
    monkeypatch.setattr(db, 'DB', str(tmp_path / 'kstore.db'))
    monkeypatch.setattr(db, 'SECRETS', str(tmp_path / 'secrets'))
    monkeypatch.setattr(main, '_app', None)
    main._preuves.clear()
    for k in ('KSTORE_SCEAU_SOCK', 'KSTORE_CLE_SESSION'):      # posés par administration.appli() sur une appliance
        monkeypatch.setenv(k, '')
        monkeypatch.delenv(k)
    yield tmp_path
    administration.fermer()


@pytest.fixture(autouse=True)
def _absents_neufs(monkeypatch):
    from kstore.agent import engine
    monkeypatch.setattr(engine, '_absents_dits', None)
