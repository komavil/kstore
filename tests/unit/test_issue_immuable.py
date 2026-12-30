"""Bannière de la console : menu ouvert par root et ISO de dépannage sur l'appliance immuable ; image classique : compte console."""
from kstore import cli


def test_banniere_classique(monkeypatch):
    monkeypatch.setattr(cli, '_cmdline', lambda: ['quiet'])
    monkeypatch.setattr(cli.os.path, 'exists', lambda p: False if p == '/run/socle' else True)
    t = cli.issue_texte(['192.0.2.10'], None)
    assert 'sudo kstore-ctl reset-admin' in t and 'ISO de dépannage' not in t


def test_banniere_immuable(monkeypatch):
    monkeypatch.setattr(cli, '_cmdline', lambda: ['boot=socle', 'socle.label=KSTORE'])
    t = cli.issue_texte(['192.0.2.10'], None)
    assert 'ISO de dépannage' in t and 'repair ISO' in t and 'root' in t and 'kstore-ops' not in t and 'maintenance' not in t
