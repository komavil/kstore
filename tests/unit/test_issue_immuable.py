"""Accueil de la console : deux langues séparées, mêmes lignes, root seul ; le même contenu pour agetty."""
import json
import os
import subprocess

from kstore import cli

ETAT = {'comptes': [], 'attente': None, 'code': 'AAAA-BBBB-CCCC-DDDD'}


def test_lignes_par_langue():
    a = cli.accueil({**ETAT, 'attente': 'kstore-admin'}, 'AA:BB')
    assert a['fr'] == [['Compte', 'kstore-admin'], ['Code de premier accès', ETAT['code']], ['Certificat (SHA-256)', 'AA:BB']]
    assert a['en'] == [['Account', 'kstore-admin'], ['First access code', ETAT['code']], ['Certificate (SHA-256)', 'AA:BB']]
    assert cli.accueil({**ETAT, 'code': None}) == {'fr': [], 'en': []}


def test_fichiers_root_seul_et_rien_au_journal(tmp_path, monkeypatch, capfd):
    monkeypatch.setattr(cli, 'ISSUE', str(tmp_path / 'issue.d' / 'kstore.issue'))
    monkeypatch.setattr(cli, 'ACCUEIL', str(tmp_path / 'issue.d' / 'accueil.json'))
    monkeypatch.setattr(cli, 'empreinte_cert', lambda: None)
    monkeypatch.setattr(cli.subprocess, 'run', lambda argv, **k: subprocess.CompletedProcess(argv, 0, '192.0.2.10', ''))
    for code in (ETAT['code'], '1111-2222-3333-4444'):                 # enroll-code --new : le nouveau remplace l'ancien
        cli._issue({**ETAT, 'code': code})
        b = (tmp_path / 'issue.d' / 'accueil.json').read_bytes()
        assert json.loads(b)['fr'] == [['Code de premier accès', code]] and 'accès'.encode() in b
        assert code in (tmp_path / 'issue.d' / 'kstore.issue').read_text(encoding='utf-8')
    assert sorted(os.listdir(tmp_path / 'issue.d')) == ['accueil.json', 'kstore.issue']
    assert all(os.stat(tmp_path / 'issue.d' / f).st_mode & 0o777 == 0o600 for f in os.listdir(tmp_path / 'issue.d'))
    assert '1111-2222' not in ''.join(capfd.readouterr())
