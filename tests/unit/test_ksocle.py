"""kstore sur ksocle (1.9.0) : copie figée intègre, fichiers .kbak des versions précédentes relus, fichiers écrits
par kstore lisibles par ksocle et par un lecteur de la norme, TOTP / QR et À propos communs, Cache-Control."""
import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

import kstore
from kstore import appbackup as kb

RACINE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')

ICI = Path(__file__).resolve().parent
KBAK = ICI / 'data' / 'kbak'


def test_ksocle_fige():
    import ksocle
    assert ksocle.__file__.startswith(os.path.join(os.path.dirname(os.path.abspath(kstore.__file__)), '_vendor'))
    assert ksocle.__version__ == '0.6.0'
    assert ksocle.integrite()['ok'] is True
    assert 'ksocle-0.6.0-py3-none-any.whl' in (Path(kstore.__file__).parent / '_vendor' / 'KSOCLE').read_text()


def test_kbak_181_relu_et_restaure(tmp_path):
    """Fichier écrit par kstore 1.8.1 (code d'avant ksocle) : relu, contrôlé et restauré par 1.9.0."""
    ref = json.loads((KBAK / 'kstore-1.8.1.kbak.json').read_text())
    data = (KBAK / 'kstore-1.8.1.kbak').read_bytes()
    o = kb.ouvrir(data, ref['phrase'], kstore.__version__)
    assert o['entete']['version'] == '1.8.1' and o['entete']['app'] == 'kstore'
    assert {p: hashlib.sha256(d).hexdigest() for p, d in o['membres'].items()} == ref['elements']
    ap = kb.apercu(o)
    assert ap['base']['comptes_locaux'] == ['admin'] and ap['etat']['volumes'] == 1
    r = kb.restaurer_fichiers(o, str(tmp_path / 'dst'), reseau=True, chown=False)
    assert r
    assert (tmp_path / 'dst/etc/hostname').read_text() == 'kstore-exemple\n'
    with pytest.raises(kb.Erreur, match='phrase de passe incorrecte'):
        kb.ouvrir(data, 'pas la bonne phrase', kstore.__version__)


def test_kbak_178_reference_ksocle():
    """Fichier de référence kstore 1.7.8 de ksocle (tests/donnees) : relu par la 1.9.0."""
    data = (KBAK / 'kstore-1.7.8.kbak').read_bytes()
    o = kb.ouvrir(data, 'phrase de test ksocle', kstore.__version__)
    assert o['entete']['version'] == '1.7.8'
    assert hashlib.sha256(o['membres']['data/etc/kstore/a.json']).hexdigest() == \
        '75e5c187d371d79bf1e1d2fbe55935df2a0528d0f346ccc5078f8b33e87e9b0a'


def test_kbak_190_lu_par_ksocle(tmp_path):
    """Fichier écrit par kstore 1.9.0 : ksocle.kbak.ouvrir (lecteur commun sur disque) le relit sans erreur."""
    from ksocle import kbak
    src = tmp_path / 'src'
    (src / 'etc/kstore').mkdir(parents=True)
    (src / 'etc/kstore/x.json').write_text('{"a": 1}')
    data, _ = kb.creer('phrase-de-passe-exemple', str(src), {'version': kstore.__version__, 'host': 'h'})
    f = tmp_path / kb.nom_fichier('h', kstore.__version__)
    f.write_bytes(data)
    entete, manifest = kbak.ouvrir(str(f), 'phrase-de-passe-exemple', str(tmp_path / 'o'))
    assert entete['app'] == 'kstore' and manifest['kstore']['items']
    assert (tmp_path / 'o/etc/kstore/x.json').read_text() == '{"a": 1}'


def test_version_trop_recente_refusee(tmp_path):
    (tmp_path / 'etc/kstore').mkdir(parents=True)
    (tmp_path / 'etc/kstore/x.json').write_text('{}')
    data, _ = kb.creer('phrase-de-passe-exemple', str(tmp_path), {'version': '0.0.2-alpha', 'host': 'h'})
    with pytest.raises(kb.Erreur, match='plus récente que la version installée'):
        kb.ouvrir(data, 'phrase-de-passe-exemple', '0.0.1-alpha')
    # sauvegarde d'un kstore 1.9.x et d'avant (sans génération) : plus ancienne malgré son numéro
    kb.ouvrir((KBAK / 'kstore-1.8.1.kbak').read_bytes(), 'phrase de test kstore 1.8.1', '0.0.1-alpha')


def test_totp_meme_code_dans_l_api_et_le_moteur_root():
    """L'API (ksocle.admin) et la vérification root (ksocle.acces) calculent le même code."""
    from ksocle import acces
    from ksocle.admin.acces import totp_a, totp_nouveau
    s = totp_nouveau()
    assert len(s) == 32 and totp_a(s, 1_700_000_000) == acces.totp_code(s, 1_700_000_000)


def test_cache_control_static_et_index():
    from fastapi.testclient import TestClient
    from kstore.api import main
    c = TestClient(main.app)
    r = c.get('/static/app.js')
    assert r.status_code == 200 and r.headers['cache-control'] == 'no-cache'
    r2 = c.get('/static/app.js', headers={'If-None-Match': r.headers['etag']})
    assert r2.status_code == 304 and r2.headers['cache-control'] == 'no-cache'
    assert c.get('/static/pages/ports-data.js').headers['cache-control'] == 'no-cache'
    # page d'entrée : no-store déjà posé par kstore (plus strict), conservé
    assert c.get('/').headers['cache-control'] == 'no-store'
    h = c.head('/')                       # curl -I : la page d'entrée répond aussi à HEAD (405 avant 1.9.0)
    assert h.status_code == 200 and h.headers['cache-control'] == 'no-store'


def test_vue_des_ports_servie_depuis_la_copie_figee():
    """Le dessin des ports vient de la copie figée de ksocle : plus aucune copie dans les statiques de kstore."""
    import ksocle
    from fastapi.testclient import TestClient
    from kstore.api import main
    r = TestClient(main.app).get('/ksocle/ports-view.js')
    assert r.status_code == 200 and r.content == (Path(ksocle.chemin_web()) / 'ports-view.js').read_bytes()
    assert not (Path(kstore.__file__).parent / 'api/static/pages/ports-view.js').exists()


def test_apropos_commun():
    from fastapi.testclient import TestClient
    from kstore.api import main
    d = TestClient(main.app).get('/api/v1/about').json()
    assert d['version'] == kstore.__version__ and d['ksocle'] == '0.6.0'
    assert d['authors'] == 'Gregory Roche et Claude Code' and d['auteurs'] == ['Gregory Roche', 'Claude Code']
    assert d['license'] == 'AGPL-3.0-or-later'
    assert d['slogan']['fr'][0].startswith("L'intelligence artificielle est formidable")
    assert d['slogan']['en'][1].startswith('kstore was written')


def test_maj_comparaison_commune():
    from kstore.api import updates
    assert updates._vt('1.10.0') > updates._vt('1.9.3') and updates._vt('v1.9.0') == updates._vt('1.9.0')
    assert updates._vt('0.0.1-alpha') < updates._vt('0.0.1') and updates._vt('0.0.1-alpha') < updates._vt('0.0.2-alpha')


def test_vendor_ne_contient_que_ksocle():
    """Revue de sécurité 1.9.0 : rien d'autre que la copie figée dans _vendor (un module homonyme de la bibliothèque
    standard y serait ignoré, _vendor étant en fin de sys.path, mais n'a rien à y faire)."""
    import sys
    v = os.path.join(os.path.dirname(os.path.abspath(kstore.__file__)), '_vendor')
    assert sorted(x for x in os.listdir(v) if x != '__pycache__') == ['KSOCLE', 'ksocle', 'ksocle-0.6.0.dist-info']
    assert sys.path.index(v) > sys.path.index(os.path.dirname(os.__file__))


def test_socle_copie_identique():
    """packaging/socle-immuable = fichiers commités du socle commun ; à resynchroniser, jamais modifiés sur place."""
    commun = next((d for d in (os.path.join(RACINE, '..', n) for n in ('.wt-socle-separe', 'socle-immuable'))
                   if os.path.isfile(os.path.join(d, 'construction', 'construire-couche.sh'))), None)
    if not commun:
        pytest.skip('socle commun absent (dépôt cloné seul)')

    def git(ou, *a):
        return subprocess.run(['git', '-C', ou, *a], capture_output=True, check=True).stdout.decode()

    def liste(ou):
        return {x.split('\t')[1]: x.split()[2] for x in git(ou, 'ls-tree', '-r', 'HEAD').splitlines()}
    copie, vus = os.path.join(RACINE, 'packaging', 'socle-immuable'), 0
    for n, h in liste(commun).items():
        if n.split('/')[0] in ('bin', 'construction', 'initramfs', 'systemd', 'sysupdate.d', 'outils') and n != 'outils/veille-debian.py':
            assert git(copie, 'hash-object', n).strip() == h, n
            vus += 1
    assert vus > 30
    for n in ('socle', 'kstore'):        # clés publiques : celles du dépôt du socle
        with open(os.path.join(RACINE, 'packaging', 'socle', f'{n}-publication.gpg'), 'rb') as f:
            assert f.read() == subprocess.run(['git', '-C', commun, 'show', f'HEAD:cles/{n}.gpg'], capture_output=True, check=True).stdout
