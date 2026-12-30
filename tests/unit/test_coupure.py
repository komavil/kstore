# SPDX-License-Identifier: AGPL-3.0-or-later
"""Interface d'administration coupée sur une faille (ksocle.coupure) : la machine reste saine, la version qui corrige la
faille n'est pas annulée ; kstore-ctl coupure ne dépend ni du disque de données ni d'un réglage lisible."""
import io
import json
import os
import re
import urllib.error
import urllib.request

import pytest
from ksocle import coupure as kc

from kstore import administration, cli, socle_kstore, usbsys
from kstore.api import agent, db

RACINE = os.path.join(os.path.dirname(__file__), '..', '..')


@pytest.fixture
def machine(base_vide, tmp_path, monkeypatch):
    """API qui répond 503 ; moteur root qui répond (ou non) sur son socket."""
    m = {'moteur': {'pong': True, 'version': '9.9.9'}, 'code': 503}
    monkeypatch.setattr(administration, 'RACINE_COUPURE', str(tmp_path / 'racine'))

    def ouvrir(url, context=None, timeout=0):
        assert url == 'https://127.0.0.1/api/health'
        if m['code'] == 200:
            return io.BytesIO(json.dumps({'version': '9.9.9', 'agent': 'ok'}).encode())
        raise urllib.error.HTTPError(url, m['code'], 'x', {}, None)
    monkeypatch.setattr(urllib.request, 'urlopen', ouvrir)

    def appel(op, *a, **k):
        assert op == 'ping'
        if m['moteur'] is None:
            raise agent.AgentError('moteur injoignable', 'unavailable')
        return m['moteur']
    monkeypatch.setattr(agent, 'call', appel)
    monkeypatch.setattr(socle_kstore.time, 'sleep', lambda s: None)
    monkeypatch.setattr('kstore.__version__', '9.9.9')        # version de l'image essayée
    return m


def couper():
    d = os.path.join(db.VAR, 'securite')
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, 'coupure.json'), 'w') as f:
        json.dump({'etat': 'coupee', 'id': '0' * 32, 'declencheurs': []}, f)


def test_interface_coupee_l_image_reste_saine(machine):
    couper()
    assert socle_kstore.sain(1) == 0
    assert cli._healthy('9.9.9', 1) and usbsys._sain('9.9.9', 1) and usbsys._sain(None, 1)
    assert not cli._healthy('1.0.0', 1) and not usbsys._sain('1.0.0', 1)      # ancienne version restée en marche


def test_503_sans_coupure_ou_moteur_mort_reste_malade(machine):
    assert socle_kstore.sain(0.2) == 1                                        # 503 sans raison
    couper()
    machine['moteur'] = None
    assert socle_kstore.sain(0.2) == 1 and not cli._healthy('9.9.9', 0.2)     # le moteur ne répond pas
    machine.update(moteur={'version': '9.9.9'}, code=500)
    assert socle_kstore.sain(0.2) == 1


def test_interface_en_service(machine):
    machine['code'] = 200
    assert socle_kstore.sante() == {'version': '9.9.9', 'agent': 'ok', 'coupee': False} and socle_kstore.sain(1) == 0


def test_le_moteur_donne_sa_version():
    from kstore import __version__
    from kstore.agent import server
    assert server.OPS['ping'][1]({})['version'] == __version__


# ============================================================================== kstore-ctl coupure
@pytest.fixture
def console(machine, tmp_path, monkeypatch):
    regles = []
    monkeypatch.setattr(kc, '_executer', lambda argv, entree: regles.append((argv, entree)) or (0, ''))
    monkeypatch.setattr(kc, 'verifier_racine', lambda r, d: r.mkdir(parents=True, exist_ok=True))
    monkeypatch.setattr(cli, 'COUPURE_ENV', str(tmp_path / 'coupure.env'))
    monkeypatch.setattr(cli, 'API_ENV', str(tmp_path / 'api.env'))
    avant = dict(os.environ)
    yield regles, tmp_path
    for k in set(os.environ) - set(avant):
        del os.environ[k]
    os.environ.update(avant)


def _ports(regles):
    return set(re.findall(r'\d+', re.search(r'tcp dport \{ ([\d, ]+) \}', regles[-1][1]).group(1)))


@pytest.mark.parametrize('reglages', ['absent', 'dossier', 'normal'])
def test_coupure_appliquee_meme_reglages_illisibles(console, reglages):
    regles, tmp = console
    if reglages == 'dossier':
        (tmp / 'coupure.env').mkdir()
    elif reglages == 'normal':
        (tmp / 'coupure.env').write_text('# essai\nKSTORE_COUPURE_PORTS=443\nLD_PRELOAD=/x\n')
    couper()
    assert cli.coupure(['appliquer']) == 0
    assert _ports(regles) == {'443'} and 'daddr' not in regles[-1][1]         # toutes les adresses
    assert 'LD_PRELOAD' not in os.environ


def test_coupure_port_d_ecoute_change(console):
    regles, tmp = console
    (tmp / 'api.env').write_text('KSTORE_BIND=192.0.2.1\nKSTORE_PORT=8443\n')
    couper()
    assert cli.coupure(['appliquer']) == 0 and _ports(regles) == {'443', '8443'}


def test_coupure_base_en_lien_ou_abimee(console, tmp_path):
    """Root n'ouvre pas la base du service pour couper : un lien ou une base abîmée ne l'arrête pas."""
    regles, _ = console
    administration.fermer()
    cible = tmp_path / 'cible'
    cible.write_text('pas une base')
    if os.path.lexists(db.DB):
        os.unlink(db.DB)
    os.symlink(cible, db.DB)
    couper()
    assert cli.coupure(['appliquer']) == 0 and _ports(regles) == {'443'}
    assert cible.read_text() == 'pas une base'


def test_sans_coupure_regle_retiree(console):
    regles, _ = console
    assert cli.coupure(['appliquer']) == 0
    assert 'delete table inet ksocle_coupure' in regles[-1][1] and 'reject' not in regles[-1][1]


# ============================================================================== image et paquet
def _lire(*p):
    with open(os.path.join(RACINE, *p), encoding='utf-8') as f:
        return f.read()


def test_unites_egales_aux_gabarits_du_socle():
    for nom, texte in kc.unites_systemd('kstore', '/usr/sbin/kstore-ctl', '/var/lib/kstore/securite/coupure.json',
                                        administration.RACINE_COUPURE, cli.COUPURE_ENV, 'kstore-api.service').items():
        assert _lire('packaging', 'systemd', nom) == texte, nom


def test_unites_livrees_activees_et_persistantes():
    deb, post, image, conf = (_lire('packaging', *p) for p in (('build-deb.sh',), ('debian', 'postinst'), ('build-appli.sh',), ('socle', 'app.conf')))
    assert 'kstore-coupure kstore-coupure-maj ' in deb and 'kstore-coupure.path' in deb and 'usr/lib/kstore/coupure.env' in deb
    for u in ('kstore-coupure.service', 'kstore-coupure.path', 'kstore-coupure.timer'):
        assert re.search(rf'systemctl enable [^&]*{re.escape(u)}', post), u
        assert u in image.split('systemctl is-enabled', 1)[1].split('/dev/null')[0], u
    assert 'SOCLE_COUPURE="/usr/sbin/kstore-ctl coupure"' in conf
    persiste = re.search(r'^SOCLE_PERSISTE="(.*)"$', conf, re.M)[1].split()
    assert administration.RACINE_COUPURE in persiste and '-m 0700 -o root -g root ' + administration.RACINE_COUPURE in post
    env = dict(x.split('=', 1) for x in _lire('packaging', 'coupure.env').splitlines() if x and x[0] != '#')
    assert env == {'KSTORE_DONNEES': '/var/lib/kstore', 'KSTORE_COUPURE_RACINE': administration.RACINE_COUPURE, 'KSTORE_COUPURE_PORTS': '443'}
    assert 'kstore-coupure.service' in _lire('packaging', 'systemd', 'kstore-api.service')
