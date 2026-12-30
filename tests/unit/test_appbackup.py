"""Sauvegarde de l'application (.kbak, 1.7.8) : format commun de la norme (docs/norme-sauvegarde-applis.md du
workspace), octet pour octet ; aller-retour complet sur une racine de test ; contrôles à la lecture ; refus."""
import base64
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import tarfile

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from kstore import appbackup as kb

PHRASE = 'phrase-de-passe-exemple'


def _etat(racine):
    """Racine d'appliance de test : base SQLite ouverte (WAL), secrets, unités générées, réseau, lien."""
    def ecrire(rel, data, mode=0o644):
        p = os.path.join(racine, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'wb' if isinstance(data, bytes) else 'w') as f:
            f.write(data)
        os.chmod(p, mode)
    os.makedirs(os.path.join(racine, 'var/lib/kstore'), exist_ok=True)
    c = sqlite3.connect(os.path.join(racine, 'var/lib/kstore/kstore.db'))
    c.execute('PRAGMA journal_mode=WAL')
    c.execute('CREATE TABLE local_admin(username TEXT, pw_hash TEXT, created INT)')
    c.execute('CREATE TABLE api_token(id TEXT)')
    c.execute('CREATE TABLE audit_event(id INTEGER PRIMARY KEY, what TEXT)')
    c.execute("INSERT INTO local_admin VALUES('admin', 'scrypt$x', 1)")
    c.executemany('INSERT INTO audit_event(what) VALUES(?)', [(f'e{i}',) for i in range(50)])
    c.commit()
    ecrire('var/lib/kstore/secrets/oidc-client', 'secret-oidc', 0o600)
    ecrire('var/lib/kstore-agent/applied.json', json.dumps({'volumes': [{'name': 'v1'}], 'smb_shares': []}))
    ecrire('var/lib/kstore-agent/selfupdate.json', '{"machine": true}')          # exclu (propre à la machine)
    ecrire('etc/kstore/tls/kstore.key', 'CLE', 0o600)
    ecrire('etc/kstore/appbackup/config.json', '{"enabled": true}', 0o600)
    ecrire('etc/kstore/directory.json', json.dumps({'mode': 'ad', 'realm': 'EXEMPLE.LAB', 'password': 'x'}))
    ecrire('etc/systemd/system/kstore-job-scrub.timer', '[Timer]\n')
    ecrire('etc/netplan/50-kstore.yaml', 'network: {}\n', 0o600)
    ecrire('etc/hostname', 'kstore-exemple\n')
    os.symlink('/usr/share/zoneinfo/Europe/Paris', os.path.join(racine, 'etc/localtime'))
    return c


def _lire_selon_la_norme(data: bytes, phrase: str) -> tuple[dict, list[str], dict]:
    """Lecteur indépendant écrit d'après la norme seule (pas le code de kstore)."""
    assert data[:6] == b'KBAK1\n'
    fin = data.index(b'\n', 6)
    ligne = data[6:fin]
    h = json.loads(ligne)
    assert list(h) == ['format', 'generation', 'app', 'version', 'created', 'host', 'sha256', 'kdf', 'cipher']
    assert h['format'] == 1
    assert h['kdf'] == {'name': 'scrypt', 'log_n': 18, 'r': 8, 'p': 1, 'salt': h['kdf']['salt']}   # ksocle 0.5.0
    assert len(base64.b64decode(h['kdf']['salt'])) == 16
    assert list(h['cipher']) == ['name', 'nonce'] and h['cipher']['name'] == 'AES-256-GCM'
    assert len(base64.b64decode(h['cipher']['nonce'])) == 12
    cle = hashlib.scrypt(phrase.encode(), salt=base64.b64decode(h['kdf']['salt']), n=2 ** 18, r=8, p=1,
                         maxmem=320 << 20, dklen=32)
    zst = AESGCM(cle).decrypt(base64.b64decode(h['cipher']['nonce']), data[fin + 1:], ligne)
    assert hashlib.sha256(zst).hexdigest() == h['sha256']
    tar = subprocess.run(['zstd', '-q', '-d', '-c'], input=zst, capture_output=True, check=True).stdout
    noms, membres = [], {}
    with tarfile.open(fileobj=io.BytesIO(tar)) as t:
        for ti in t:
            noms.append(ti.name)
            membres[ti.name] = t.extractfile(ti).read()
    m = json.loads(membres['manifest.json'])
    for k in ('app', 'version', 'created', 'host'):
        assert m[k] == h[k]
    for f in m['files']:
        assert f['path'].startswith('data/')
        assert len(membres[f['path']]) == f['size']
        assert hashlib.sha256(membres[f['path']]).hexdigest() == f['sha256']
    assert set(noms) == {'manifest.json'} | {f['path'] for f in m['files']}
    return h, noms, m


def test_format_de_la_norme_octet_pour_octet(tmp_path):
    src = tmp_path / 'src'
    c = _etat(str(src))
    data, manifest = kb.creer(PHRASE, str(src), {'version': '1.7.7', 'host': 'kstore-exemple'})
    c.close()
    h, noms, m = _lire_selon_la_norme(data, PHRASE)
    assert h['app'] == 'kstore' and h['version'] == '1.7.7' and h['host'] == 'kstore-exemple'
    assert noms[0] == 'manifest.json'
    assert 'data/var/lib/kstore/kstore.db' in noms
    assert 'data/var/lib/kstore/secrets/oidc-client' in noms
    assert 'data/var/lib/kstore-agent/selfupdate.json' not in noms               # exclu
    assert 'T' in h['created'] and h['created'][-6] in '+-'                       # ISO 8601 avec décalage


def test_aller_retour_sur_racine_vierge(tmp_path):
    src, dst = tmp_path / 'src', tmp_path / 'dst'
    c = _etat(str(src))
    c.execute("INSERT INTO audit_event(what) VALUES('apres-ouverture')")      # écriture encore dans le WAL
    c.commit()
    data, _ = kb.creer(PHRASE, str(src), {'version': '1.7.7', 'host': 'kstore-exemple'}, {'accounts': []})
    o = kb.ouvrir(data, PHRASE, '1.7.7')
    ap = kb.apercu(o)
    assert ap['base']['comptes_locaux'] == ['admin'] and ap['base']['evenements_audit'] == 51
    assert ap['etat']['volumes'] == 1 and ap['ad'] == {'mode': 'ad', 'realm': 'EXEMPLE.LAB'}
    assert ap['reseau'] is True
    os.makedirs(dst / 'etc/kstore', exist_ok=True)
    (dst / 'etc/kstore/en-trop.json').write_text('{}')                          # absent de la sauvegarde : retiré
    r = kb.restaurer_fichiers(o, str(dst), reseau=True, chown=False)
    assert '/etc/kstore/en-trop.json' in r['retires']
    assert kb.empreinte_etat(str(dst)) == kb.empreinte_etat(str(src))
    c.close()
    assert os.readlink(dst / 'etc/localtime') == '/usr/share/zoneinfo/Europe/Paris'
    assert oct(os.stat(dst / 'etc/kstore/tls/kstore.key').st_mode & 0o777) == '0o600'


def test_reseau_restaure_seulement_sur_demande(tmp_path):
    src, dst = tmp_path / 'src', tmp_path / 'dst'
    _etat(str(src)).close()
    o = kb.ouvrir(kb.creer(PHRASE, str(src), {'version': '1.7.7', 'host': 'h'})[0], PHRASE)
    r = kb.restaurer_fichiers(o, str(dst), reseau=False, chown=False)
    assert r['reseau_ignore'] == ['/etc/netplan/50-kstore.yaml']
    assert not (dst / 'etc/netplan/50-kstore.yaml').exists()


@pytest.fixture
def fichier(tmp_path):
    _etat(str(tmp_path / 'src')).close()
    return kb.creer(PHRASE, str(tmp_path / 'src'), {'version': '1.7.7', 'host': 'h'})[0]


def test_phrase_fausse(fichier):
    with pytest.raises(kb.Erreur, match='phrase de passe incorrecte'):
        kb.ouvrir(fichier, 'une-autre-phrase-longue')


def test_entete_falsifie(fichier):
    falsifie = fichier.replace(b'"host":"h"', b'"host":"x"', 1)
    with pytest.raises(kb.Erreur, match='incorrecte ou fichier altéré'):
        kb.ouvrir(falsifie, PHRASE)


def test_chiffre_altere(fichier):
    alt = bytearray(fichier)
    alt[-40] ^= 1
    with pytest.raises(kb.Erreur, match='altéré'):
        kb.ouvrir(bytes(alt), PHRASE)


def test_autre_appli_et_version_plus_recente(fichier):
    with pytest.raises(kb.Erreur, match='autre application'):
        kb.ouvrir(fichier, PHRASE, app='kastel')
    with pytest.raises(kb.Erreur, match='plus récente'):
        kb.ouvrir(fichier, PHRASE, '1.7.6')
    assert kb.ouvrir(fichier, PHRASE, '1.8.0')['entete']['version'] == '1.7.7'


def test_pas_un_kbak():
    with pytest.raises(kb.Erreur, match='non reconnu'):
        kb.ouvrir(b'{"kstore_config": 1}', PHRASE)


def _reemballer(fichier, modifier):
    """Rechiffre une archive modifiée avec un en-tête valide : seuls les contrôles du contenu peuvent la refuser."""
    h, clair = kb.dechiffrer(fichier, PHRASE)
    tar = kb.zstd(clair, decompresser=True)
    membres = []
    with tarfile.open(fileobj=io.BytesIO(tar)) as t:
        for ti in t:
            membres.append((ti.name, t.extractfile(ti).read()))
    membres = modifier(membres)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as t:
        for n, d in membres:
            ti = tarfile.TarInfo(n)
            ti.size = len(d)
            t.addfile(ti, io.BytesIO(d))
    return kb.chiffrer(kb.zstd(buf.getvalue()), PHRASE, h)


def test_element_modifie(fichier):
    def f(ms):
        return [(n, d + b'!' if n == 'data/etc/hostname' else d) for n, d in ms]
    with pytest.raises(kb.Erreur, match="intégrité en échec : data/etc/hostname"):
        kb.ouvrir(_reemballer(fichier, f), PHRASE)


def test_element_hors_manifeste(fichier):
    with pytest.raises(kb.Erreur, match='intégrité en échec : data/etc/en-plus'):
        kb.ouvrir(_reemballer(fichier, lambda ms: ms + [('data/etc/en-plus', b'x')]), PHRASE)


def test_manifeste_pas_en_premier(fichier):
    with pytest.raises(kb.Erreur, match="n'est pas le premier élément"):
        kb.ouvrir(_reemballer(fichier, lambda ms: ms[1:] + ms[:1]), PHRASE)


def test_chemin_hors_data(fichier):
    with pytest.raises(kb.Erreur, match='élément non autorisé'):
        kb.ouvrir(_reemballer(fichier, lambda ms: ms + [('../etc/passwd', b'x')]), PHRASE)


def test_nom_de_fichier():
    n = kb.nom_fichier('kstore-01a', '1.7.7', 0)
    assert n.startswith('kstore-kstore-01a-19700101-') and n.endswith('-v1.7.7.kbak')
    assert kb.nom_valide(n) and not kb.nom_valide('../' + n) and not kb.nom_valide('x.kbak')


def test_phrase_trop_courte(tmp_path):
    with pytest.raises(kb.Erreur, match='12 caractères'):
        kb.creer('court', str(tmp_path), {'version': '1.7.7', 'host': 'h'})


# --------------------------------------------------------------------------------------------- moteur : réglages
from kstore.agent import appbackup as ag  # noqa: E402
from kstore.agent.plan import PlanError  # noqa: E402


def test_reglages_par_defaut_et_refus():
    c = ag.valider({})
    assert c['time'] == '02:00' and c['retention'] == 14 and not c['enabled']
    for bad in ({'time': '25:00'}, {'retention': 0}, {'destinations': [{'type': 'ftp', 'id': 'x', 'host': 'h'}]},
                {'destinations': [{'type': 'smb', 'id': 'X Y', 'host': 'h', 'share': 's'}]},
                {'destinations': [{'type': 'nfs', 'id': 'n', 'host': 'h', 'export': 'relatif'}]},
                {'destinations': [{'type': 'smb', 'id': 'n', 'host': 'h;rm', 'share': 's'}]},
                {'destinations': [{'type': 'sftp', 'id': 'n', 'host': 'h', 'user': 'u', 'path': '../x'}]}):
        with pytest.raises(PlanError):
            ag.valider(bad)


def test_minuterie(tmp_path, monkeypatch):
    monkeypatch.setattr(ag, 'TIMER', str(tmp_path / 'kstore-appbackup.timer'))
    appels = []
    monkeypatch.setattr(ag, 'run', lambda argv, **k: appels.append(argv))
    ag.ecrire_timer(ag.valider({'enabled': True, 'time': '03:15', 'days': ['Sun', 'Mon']}))
    t = (tmp_path / 'kstore-appbackup.timer').read_text()
    assert 'OnCalendar=Mon,Sun *-*-* 03:15:00' in t and 'Persistent=true' in t and 'Unit=kstore-appbackup.service' in t
    ag.ecrire_timer(ag.valider({'enabled': False}))
    assert not (tmp_path / 'kstore-appbackup.timer').exists()
    assert ['systemctl', 'disable', '--now', 'kstore-appbackup.timer'] in appels
