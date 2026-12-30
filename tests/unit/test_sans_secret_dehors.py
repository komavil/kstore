# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ce qui sort de la machine ou se relit sans mot de passe ne porte ni empreinte de mot de passe, ni secret : paquet de
support, fichier de configuration sans phrase de passe, versions enregistrées de la configuration, réponses de l'API. Et
root ne suit aucun lien du dossier du service en les préparant."""
import os
import tarfile

import pytest
from ksocle.admin.acces import Identite
from outils_admin import MDP, NOM, adm, client, compte, connecte
from test_cfgfile import Moteur

from kstore import administration, socle_kstore
from kstore import appbackup as kb
from kstore.agent import confirmation, support
from kstore.api import agent, cfgfile, db

pytestmark = pytest.mark.usefixtures('base_vide')


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """Machine avec tous ses secrets ; rend (client de l'administrateur, valeurs secrètes)."""
    monkeypatch.setattr(agent, 'call', lambda op, *a, **k: {'desired': {}} if op == 'state' else {})
    client()
    sec = compte(True)
    administration.poser_oidc_fichier(adm(), {'enabled': True, 'issuer': 'https://sso.exemple.lab', 'client_id': 'kstore',
                                              'public_url': 'https://kstore.exemple.lab'}, 'secret-client-exemple')
    adm().acces.ecrire_secret('ad-liaison', 'secret-liaison-exemple')
    db.write_secret('update-token', 'jeton-maj-exemple')
    jeton = adm().acces.creer_jeton(Identite(NOM, 'admin', 'local'), 'x', 'admin', 30)['valeur']
    secrets = [sec, 'secret-client-exemple', 'secret-liaison-exemple', 'jeton-maj-exemple', jeton.split('_', 2)[2], MDP]
    for m in ('VAR', 'DB', 'SECRETS'):
        monkeypatch.setattr(confirmation, m, getattr(db, m))
    monkeypatch.setattr(support, 'DIR', str(tmp_path / 'support'))
    monkeypatch.setattr(support, 'UNITES', [])
    return connecte(sec), secrets


def _propre(texte: str, secrets):
    assert 'scrypt$' not in texte
    for s in secrets:
        assert s not in texte


def test_paquet_de_support(machine, tmp_path, monkeypatch):
    c, secrets = machine
    h = db.q('SELECT hash FROM socle_comptes')[0]['hash']
    monkeypatch.setattr(support, 'COMMANDES', {'a.txt': ['echo', f'compte {h} {secrets[0]} scrypt$16384$8$1$c2VsZXhlbXBsZQ==$YWJj']})
    monkeypatch.setattr(support, 'FICHIERS', {})
    r = support.bundle()
    assert r['path'] == str(tmp_path / 'support' / r['name']) and os.stat(r['path']).st_mode & 0o777 == 0o600
    with tarfile.open(r['path']) as t:
        contenus = {m.name.split('/', 1)[1]: t.extractfile(m).read().decode() for m in t if m.isfile()}
    assert 'auth.login' in contenus['journaux/audit-kstore.json'] and support.MASQUE in contenus['a.txt']
    _propre(''.join(contenus.values()), secrets)


def test_paquet_de_support_liens_du_service(machine, tmp_path, monkeypatch):
    """Liens posés par le service à la place du dossier, d'un secret ou de la base : rien d'extérieur lu, écrit ni rendu."""
    monkeypatch.setattr(support, 'COMMANDES', {})
    monkeypatch.setattr(support, 'FICHIERS', {})
    dehors = tmp_path / 'dehors'
    dehors.mkdir(mode=0o700)
    (tmp_path / 'ombre').write_text('contenu-de-root')
    os.symlink(dehors, support.DIR)
    os.symlink(tmp_path / 'ombre', f'{db.SECRETS}/lien')
    os.mkfifo(f'{db.SECRETS}/tube')
    assert 'contenu-de-root' not in support._valeurs_secretes()
    support.bundle()
    assert list(dehors.iterdir()) == [] and dehors.stat().st_mode & 0o777 == 0o700 and not os.path.islink(support.DIR)
    administration.fermer()
    os.replace(db.DB, tmp_path / 'vraie.db')
    os.symlink(tmp_path / 'vraie.db', db.DB)
    assert 'impossible' in support._audit()
    with pytest.raises(kb.Erreur, match='fichier ordinaire'):
        kb.audit_conserver(db.DB, str(tmp_path / 'audit'))


def test_fichier_et_versions_de_la_configuration(machine):
    """Export sans phrase de passe, et texte des versions signées gardées sur le disque système."""
    m = Moteur()
    for t in (cfgfile.export(m, {'format': 1}, None), socle_kstore.texte_config(cfgfile.current(m, {'format': 1}))):
        assert 'source_host' in t
        _propre(t, machine[1])


def test_reponses_de_l_api(machine):
    c, secrets = machine
    for u in ('/api/me', '/api/v1/me', '/api/access', '/api/v1/access', '/api/v1/access/oidc', '/api/v1/access/ad', '/api/v1/audit',
              '/api/v1/access/tokens', '/api/v1/access/accounts', '/api/v1/alerts', '/api/v1/about', '/api/v1/security'):
        r = c.get(u)
        assert r.status_code in (200, 404, 405), (u, r.text)
        _propre(r.text, secrets)
