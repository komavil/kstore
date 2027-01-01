# SPDX-License-Identifier: AGPL-3.0-or-later
"""Restes des revues corrigés dans le socle commun (2026-12-28) et leur reprise par kstore :
- S2-B1 : disque de données lié par un jeton, plus par le seul UUID (copie du socle) ;
- S2-B2 : copie de vérification d'une mise à jour envoyée hors de la RAM (copie du socle) ;
- S2-B3 : anciennes versions signées (empreinte du mot de passe admin, Keycloak) réécrites : filtre de kstore
  (kstore-ctl socle-config-expurger) branché sur le crochet SOCLE_CONFIG_EXPURGER ;
- N3-8 : clé de signature absente dite telle quelle au démarrage, pas « configuration modifiée » ;
- N3-10 : configuration qui ne peut pas être produite ou que le schéma refuse = signalée au socle (alerte)."""
import importlib.util
import io
import json
import os
import sys

import pytest
import yaml

from kstore import configfile as cf
from kstore import socle_kstore

RACINE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SOCLE = os.path.join(RACINE, 'packaging', 'socle-immuable')


@pytest.fixture
def socle_mod(monkeypatch):
    spec = importlib.util.spec_from_file_location('socle_restes', os.path.join(SOCLE, 'bin', 'socle.py'))
    m = importlib.util.module_from_spec(spec)
    monkeypatch.setattr(sys, 'dont_write_bytecode', True)
    spec.loader.exec_module(m)
    monkeypatch.setattr(m, 'journal', lambda *a, **k: None)
    return m


def _config(**plus) -> str:
    d = {'format': cf.FORMAT, 'version': cf.VERSION, 'system': {'hostname': 'noeud-01a'}}
    d.update(plus)
    return cf.dump_yaml(d)


# ------------------------------------------------------------------------------------------- copie du socle
def test_copie_du_socle_porte_les_correctifs(socle_mod):
    s = socle_mod
    for f in ('_jeton_assurer', '_dossier_copie', '_purger_copies', 'config_expurger', 'config_echec', '_cle_assurer'):
        assert callable(getattr(s, f)), f
    assert issubclass(s.CleAbsente, s.SocleErreur)
    init = open(os.path.join(SOCLE, 'initramfs', 'socle'), encoding='utf-8').read()
    assert 'socle_jeton_ok "$_dev" "$jeton"' in init and 'ro,noload,noexec,nosuid,nodev' in init
    assert 'sha256sum' in open(os.path.join(SOCLE, 'initramfs', 'hook'), encoding='utf-8').read()


def test_crochet_d_expurgation_declare_dans_app_conf():
    conf = open(os.path.join(RACINE, 'packaging', 'socle', 'app.conf'), encoding='utf-8').read()
    assert 'SOCLE_CONFIG_EXPURGER="/usr/sbin/kstore-ctl socle-config-expurger"' in conf
    assert 'SOCLE_CONFIG_EXPURGER_REV=1' in conf


# ------------------------------------------------------------------------------------------- S2-B3
def test_version_d_avant_1_9_1_rendue_sans_compte_ni_keycloak():
    vieux = _config(admin={'username': 'admin', 'password_hash': 'scrypt$15$8$1$c2Vs$ZW1wcmVpbnRl'},
                    directory={'oidc': {'enabled': True, 'issuer': 'https://sso.example/realms/x', 'client_id': 'kstore'}})
    brut = yaml.safe_load(vieux)
    assert socle_kstore.a_expurger(brut)
    sortie = socle_kstore.expurger_version(vieux)
    d = yaml.safe_load(sortie)
    assert 'admin' not in d and 'oidc' not in (d.get('directory') or {})
    assert 'scrypt' not in sortie and 'sso.example' not in sortie
    assert d['system']['hostname'] == 'noeud-01a'
    cf.load(sortie)                                 # toujours un fichier de configuration valide
    assert socle_kstore.expurger_version(sortie) == sortie          # idempotent


def test_version_propre_rendue_octet_pour_octet():
    propre = '# commentaire gardé\n' + _config()
    assert socle_kstore.expurger_version(propre) == propre


def test_version_que_le_schema_refuse_expurgee_quand_meme():
    vieux = yaml.safe_dump({'format': cf.FORMAT, 'version': cf.VERSION, 'champ_disparu': {'x': 1},
                            'admin': {'password_hash': 'scrypt$vieux'}, 'console': {'password_hash': '$6$x'}})
    with pytest.raises(Exception):
        cf.load(vieux)
    sortie = socle_kstore.expurger_version(vieux)
    d = yaml.safe_load(sortie)
    assert 'admin' not in d and 'console' not in d and d['champ_disparu'] == {'x': 1}
    assert 'scrypt' not in sortie


def test_crochet_entree_standard_sortie_standard(monkeypatch, capsysbinary):
    vieux = _config(admin={'username': 'admin', 'password_hash': 'scrypt$15$8$1$c2Vs$ZW1wcmVpbnRl'})

    class Entree:
        buffer = io.BytesIO(vieux.encode())
    monkeypatch.setattr(sys, 'stdin', Entree())
    assert socle_kstore.expurger_crochet() == 0
    sortie, err = capsysbinary.readouterr()
    assert b'scrypt' not in sortie and b'noeud-01a' in sortie and err == b''


def test_crochet_illisible_code_1_sans_sortie(monkeypatch, capsysbinary):
    class Entree:
        buffer = io.BytesIO(b'a: [1\n')
    monkeypatch.setattr(sys, 'stdin', Entree())
    assert socle_kstore.expurger_crochet() == 1
    assert capsysbinary.readouterr()[0] == b''


def test_historique_reecrit_de_bout_en_bout(tmp_path, socle_mod, monkeypatch):
    """Socle + filtre de kstore : la version d'avant 1.9.1 est réécrite et reste à signature valide."""
    s = socle_mod
    conf, don, lib = tmp_path / 'conf', tmp_path / 'donnees', tmp_path / 'lib'
    for d in (conf, don / 'socle', lib):
        d.mkdir(parents=True)
    crochet = tmp_path / 'crochet.py'
    crochet.write_text(f'import sys\nsys.path.insert(0, {RACINE!r})\nfrom kstore import socle_kstore\n'
                       'sys.exit(socle_kstore.expurger_crochet())\n')
    (lib / 'app.conf').write_text(f'SOCLE_APP=kstore\nSOCLE_CONFIG_EXPURGER="{sys.executable} {crochet}"\n')
    for k, v in {'RUN': str(tmp_path / 'run'), 'LIB': str(lib), 'CONF': str(conf), 'DONNEES': str(don), 'ETAT_SOCLE': f'{don}/socle',
                 'CLE_CONFIG': f'{don}/socle/config.cle', 'CONFIG_DERNIERE': f'{don}/socle/config.derniere'}.items():
        monkeypatch.setattr(s, k, v)
    monkeypatch.setattr(s.os.path, 'ismount', lambda p: True)
    monkeypatch.setattr(s, '_remonter', lambda mode: None)
    monkeypatch.setattr(s, 'alerte', lambda *a, **k: None)
    f = tmp_path / 'c.yaml'
    f.write_text(_config(admin={'username': 'admin', 'password_hash': 'scrypt$15$8$1$c2Vs$ZW1wcmVpbnRl'}))
    s.config_enregistrer(str(f), 'kstore 1.9.0', 'ancienne')
    f.write_text(_config())
    s.config_enregistrer(str(f), 'kstore', 'actuelle')
    r = s.config_expurger()
    assert r['reecrites'] == [1] and r['inchangees'] == 1 and not r['erreurs']
    assert b'scrypt' not in (conf / 'gen' / '1.yaml').read_bytes()
    assert [x['valide'] for x in s.config_liste()] == [True, True]
    assert s._gen(1)['meta']['auteur'] == 'kstore 1.9.0'


# ------------------------------------------------------------------------------------------- N3-8, N3-10
class _Faux:
    def __init__(self, cc):
        self.cc, self.alertes = cc, []

    def config_courante(self):
        return self.cc

    def alerte(self, code, niveau, msg):
        self.alertes.append((code, niveau, msg))


def test_cle_absente_dite_telle_quelle_au_demarrage(tmp_path, monkeypatch):
    f = _Faux({'n': None, 'refusees': [3, 2, 1], 'retour_arriere': False, 'cle_absente': True})
    monkeypatch.setattr(socle_kstore, 'socle', lambda: f)
    monkeypatch.setattr(socle_kstore, 'RAPPORT', str(tmp_path / 'rapport.json'))
    r = socle_kstore.appliquer_demarrage()
    assert r['cle_absente'] is True and 'clé de signature' in r['detail']
    assert [a[0] for a in f.alertes] == ['socle-config-cle']
    assert 'modifiée' not in f.alertes[0][2] and 'signature fausse' not in f.alertes[0][2]
    assert json.loads((tmp_path / 'rapport.json').read_text())['cle_absente'] is True


def test_signature_fausse_toujours_signalee(tmp_path, monkeypatch):
    f = _Faux({'n': None, 'refusees': [2], 'retour_arriere': False, 'cle_absente': False})
    monkeypatch.setattr(socle_kstore, 'socle', lambda: f)
    monkeypatch.setattr(socle_kstore, 'RAPPORT', str(tmp_path / 'rapport.json'))
    socle_kstore.appliquer_demarrage()
    assert [a[0] for a in f.alertes] == ['socle-config-refusee']


def test_echec_d_enregistrement_rappele_au_demarrage(tmp_path, monkeypatch):
    f = _Faux({'n': None, 'refusees': [], 'retour_arriere': False, 'cle_absente': False,
               'echec_enregistrement': {'ts': 1766900000, 'depuis': 1766890000, 'echecs': 4, 'erreur': 'export impossible'}})
    monkeypatch.setattr(socle_kstore, 'socle', lambda: f)
    monkeypatch.setattr(socle_kstore, 'RAPPORT', str(tmp_path / 'rapport.json'))
    r = socle_kstore.appliquer_demarrage()
    assert r['echec_enregistrement']['echecs'] == 4
    assert f.alertes[0][0] == 'socle-config-enregistrement' and 'export impossible' in f.alertes[0][2]


def test_erreur_sans_valeur_saisie():
    from pydantic import BaseModel, ValidationError

    class M(BaseModel):
        n: int
    try:
        M(n='mot-de-passe-secret')
    except ValidationError as e:
        t = socle_kstore.erreur_sans_valeur(e)
    assert 'mot-de-passe-secret' not in t and t.startswith('n : ')


# ------------------------------------------------------------------------------------------- nom d'une machine neuve ou réinitialisée
@pytest.mark.parametrize('avant, apres', [(None, 'kstore'), ('', 'kstore'), ('ks-a', 'ks-a')])
def test_nom_par_defaut_sans_configuration(tmp_path, monkeypatch, avant, apres):
    """Réinitialisation : plus aucune configuration ni réponse de l'installateur ; la machine s'appelle « kstore », jamais « localhost »."""
    f = _Faux({'n': None, 'etat': 'aucune', 'refusees': [], 'retour_arriere': False, 'cle_absente': False, 'indisponible': False})
    etc, noyau = tmp_path / 'etc', []
    etc.mkdir()
    (etc / 'hosts').write_text('127.0.0.1\tlocalhost\n')
    if avant is not None:
        (etc / 'hostname').write_text(avant)
    monkeypatch.setattr(socle_kstore, 'socle', lambda: f)
    monkeypatch.setattr(socle_kstore, 'ETC', str(etc))
    monkeypatch.setattr(socle_kstore, 'RAPPORT', str(tmp_path / 'rapport.json'))
    monkeypatch.setattr(socle_kstore.subprocess, 'run', lambda a, **k: noyau.append(a))
    socle_kstore.appliquer_demarrage()
    assert (etc / 'hostname').read_text().strip() == apres
    assert noyau == ([['hostname', 'kstore']] if apres != avant else [])
    assert apres == avant or '127.0.1.1\tkstore' in (etc / 'hosts').read_text()
