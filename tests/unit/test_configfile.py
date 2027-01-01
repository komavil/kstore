"""Fichier de configuration kstore (1.7.0) : format, schéma publié, secrets chiffrés, corpus de validation."""
import base64
import json
from pathlib import Path

import pytest
import yaml

from kstore import configfile as cf

RACINE = Path(__file__).resolve().parents[2]
CORPUS = yaml.safe_load((RACINE / 'tests' / 'config-corpus' / 'corpus.yaml').read_text(encoding='utf-8'))


def _doc(c):
    return dict({'format': 'kstore-config', 'version': 1}, **c['doc'])


@pytest.mark.parametrize('cas', CORPUS, ids=[c['name'] for c in CORPUS])
def test_corpus(cas):
    try:
        cf.load(json.dumps(_doc(cas)))
        ok = True
    except cf.ConfigError:
        ok = False
    assert ok == cas['valid'], cas['name']


def test_exemple_complet():
    cfg = cf.load((RACINE / 'docs' / 'exemples' / 'kstore-config-exemple.yaml').read_text(encoding='utf-8'))
    assert cfg.complete() == []
    assert cfg.network.management.vlan == 10
    # aller-retour YAML sans perte
    assert cf.load(cf.dump_yaml(cfg)) == cfg


def test_incomplet():
    cfg = cf.load('format: kstore-config\nversion: 1\nsystem: {hostname: nas}\n')
    assert cfg.complete() == ['network', 'admin']


def test_yaml_etiquette_refusee():
    with pytest.raises(cf.ConfigError):
        cf.load('format: kstore-config\nversion: 1\nx: !!python/object/apply:os.system ["true"]\n')


def test_secrets_aller_retour():
    s = cf.Secrets(ad_password='Motdepasse1!', chap={'chap-esx': 'abcdefghijkl'}, admin_totp='JBSWY3DPEHPK3PXP')
    enc = cf.encrypt_secrets(s, 'phrase-de-passe-longue')
    assert 'Motdepasse1' not in enc.model_dump_json()
    assert cf.decrypt_secrets(enc, 'phrase-de-passe-longue') == s
    with pytest.raises(cf.ConfigError):
        cf.decrypt_secrets(enc, 'mauvaise-phrase-xx')
    with pytest.raises(cf.ConfigError):
        cf.decrypt_secrets(enc, None)
    with pytest.raises(cf.ConfigError):
        cf.encrypt_secrets(s, 'court')


def test_vecteur_chiffrement():
    """Vecteurs fixes : « secrets » (p=1, écrit par le plugin vCenter et les anciens kstore) se relit, « secrets_p3 » est ce que kstore écrit."""
    s = cf.Secrets(ad_password='Motdepasse1!')
    enc = cf.encrypt_secrets(s, 'phrase-de-passe-longue', salt=b'\x01' * 16, nonce=b'\x02' * 12)
    v = json.loads((RACINE / 'tests' / 'config-corpus' / 'vecteur-secrets.json').read_text())
    assert enc.model_dump() == v['secrets_p3']
    for k in ('secrets', 'secrets_p3'):
        assert cf.decrypt_secrets(cf.EncryptedSecrets(**v[k]), v['passphrase']) == s


def test_management_vers_full():
    m = cf.Management(mode='static', address='10.0.0.2/24', gateway='10.0.0.254', dns=['10.0.0.1'], vlan=12)
    d = cf.management_to_full(m, 'ens192')
    assert d['ethernets'] == [{'name': 'ens192', 'role': 'mgmt', 'dhcp4': False, 'addresses': []}]
    assert d['vlans'][0]['name'] == 'ens192.12' and d['vlans'][0]['addresses'] == ['10.0.0.2/24']
    cf.NetworkFull.model_validate(d)
    d = cf.management_to_full(cf.Management(), 'ens192')
    assert d['ethernets'][0]['dhcp4'] is True


def test_diff():
    assert cf.diff({'a': 1, 'b': {'c': 2}}, {'a': 1, 'b': {'c': 3}, 'd': 4}) == [
        {'path': 'b.c', 'before': 2, 'after': 3}, {'path': 'd', 'before': None, 'after': 4}]


def test_schema_publie_a_jour():
    """docs/kstore-config.schema.json = schéma généré (mêmes définitions et propriétés)."""
    gen = cf.json_schema()
    for p in (RACINE / 'docs' / 'kstore-config.schema.json',):
        pub = json.loads(p.read_text(encoding='utf-8'))
        assert set(pub['$defs']) == set(gen['$defs']), p
        for k, d in gen['$defs'].items():
            assert set(pub['$defs'][k].get('properties', {})) == set(d.get('properties', {})), (p, k)
        assert pub['properties'].keys() == gen['properties'].keys()


def test_formats_publies():
    s = cf.json_schema()
    assert s['$defs']['NfsClient']['properties']['host']['format'] == 'kstore-nfs-host'
    assert s['$defs']['RaidArray']['properties']['disks']['items']['pattern'].startswith('^/dev/disk/by-id/')


DOUBLES = {'yaml': 'format: kstore-config\nversion: 1\nsystem:\n  ntp: []\n  timezone: UTC\n  ntp: [pool.ntp.org]\n',
           'json': '{"format": "kstore-config", "version": 1, "system": {"timezone": "UTC", "timezone": "Europe/Paris"}}'}


@pytest.mark.parametrize('nature', sorted(DOUBLES))
def test_cle_en_double_refusee(nature):
    """Une clé en double est refusée (PyYAML / json gardaient la dernière sans rien dire)."""
    with pytest.raises(cf.ConfigError, match='double'):
        cf.load(DOUBLES[nature])


def test_hash_scrypt_compatible():
    from ksocle.admin.acces import hacher
    h = hacher('motdepasse-exemple')
    cf.Admin(password_hash=h)       # le format des hash de kstore passe la règle du fichier
    salt = base64.b64decode(h.split('$')[4])
    assert len(salt) == 16


def test_oidc_autorite_privee(tmp_path):
    """directory.oidc.ca_pem : autorité privée du serveur, lue, contrôlée, puis posée dans le réglage de l'administration."""
    import subprocess
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2',
                    '-subj', '/CN=autorite', '-keyout', str(tmp_path / 'k'), '-out', str(tmp_path / 'c')], check=True, capture_output=True)
    pem = (tmp_path / 'c').read_text()
    base = {'enabled': True, 'issuer': 'https://sso.exemple.lab'}
    o = cf.Oidc.model_validate({**base, 'ca_pem': pem.replace('\n', '\r\n')})
    assert o.ca_pem == pem.strip() and cf.Oidc.model_validate(base).ca_pem == ''
    for mauvais in ('texte', '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----'):
        with pytest.raises(ValueError):
            cf.Oidc.model_validate({**base, 'ca_pem': mauvais})
    from kstore import administration
    vu = {}

    class Acces:
        _meta: dict = {}

        def oidc_cfg(self):
            return {**administration.oidc_depuis(None), 'ca_pem': 'ancienne'}

        def effacer_secret(self, nom):
            vu['efface'] = nom

    class A:
        acces = Acces()

        class stock:
            poser = staticmethod(lambda cle, v: vu.update({cle: v}))
    administration.poser_oidc_fichier(A, o.model_dump(), None)
    assert vu['oidc']['ca_pem'] == pem.strip() and vu['efface'] == 'oidc-client-secret'


def test_scrypt_des_deux_formats():
    """Empreintes et secrets d'avant (p=1) encore lus ; un fichier neuf est chiffré avec p=3."""
    import base64
    import hashlib
    import json
    import re
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from ksocle.admin.acces import hacher
    from kstore import appbackup, configfile as cf
    b = lambda x: base64.b64encode(x).decode()  # noqa: E731
    for h in (hacher('motdepasse-essai-12'), 'scrypt$15$8$1$' + b(b's' * 16) + '$' + b(b'h' * 32)):
        assert re.fullmatch(cf.SCRYPT_HASH, h) and appbackup._empreinte_valide(h)
    s, sel, nonce, phrase = cf.Secrets(admin_totp='A' * 32), b's' * 16, b'n' * 12, 'phrase de passe longue'
    e = cf.encrypt_secrets(s, phrase)
    assert e.kdf == 'scrypt-n15-r8-p3' and cf.decrypt_secrets(e, phrase) == s
    cle = hashlib.scrypt(phrase.encode(), salt=sel, n=2 ** 15, r=8, p=1, maxmem=64 << 20, dklen=32)
    e = cf.EncryptedSecrets(kdf='scrypt-n15-r8-p1', salt=b(sel), nonce=b(nonce), ct=b(AESGCM(cle).encrypt(
        nonce, json.dumps(s.model_dump(mode='json', exclude_none=True)).encode(), cf.AAD)))
    assert cf.decrypt_secrets(e, phrase) == s


def test_service_lance_par_ksocle(monkeypatch):
    """Arrêt sans attendre une page web ouverte (ksocle.serveur)."""
    import types
    import ksocle.serveur
    import uvicorn
    from kstore.api import main
    vu = []
    monkeypatch.setattr(main, 'creer', lambda: 'appli')
    monkeypatch.setattr(uvicorn, 'Config', lambda app, **k: types.SimpleNamespace(app=app, load=lambda: None, ssl='ssl'))
    monkeypatch.setattr(ksocle.serveur, 'Serveur', lambda c: types.SimpleNamespace(run=lambda: vu.append(c.app)))
    main.run()
    assert vu == ['appli']
