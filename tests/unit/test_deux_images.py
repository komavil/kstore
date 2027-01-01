# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance à deux images (socle et kstore) : construction de l'image de kstore, moteur et API par image. Rien n'est
construit : syntaxe, refus avant tout travail, contenu des scripts."""
import inspect
import os
import re
import subprocess

import pytest
from fastapi import HTTPException

from kstore import voie
from kstore.agent import server
from kstore.agent.plan import PlanError
from kstore.api import socle as socle_api

RACINE = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
PACK = os.path.join(RACINE, 'packaging')


def lire(*p):
    with open(os.path.join(PACK, *p), encoding='utf-8') as f:
        return f.read()


@pytest.mark.parametrize('s', ['build-appli.sh', 'modules-zfs.sh', 'configurer-systeme.sh'])
def test_syntaxe(s):
    r = subprocess.run(['bash', '-n', os.path.join(PACK, s)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_construction_refuse_avant_tout_travail():
    def lancer(*a):
        return subprocess.run(['bash', os.path.join(PACK, 'build-appli.sh'), *a], capture_output=True, text=True)
    assert lancer().returncode == 2 and lancer('image', '1.9').returncode == 2
    if os.getuid():
        assert 'root' in lancer('image', '1.9.13', '--socle', '/nonexistent', '--sans-signature').stderr


def test_construction():
    t = lire('build-appli.sh')
    # ZFS compilé hors de l'image, pour le noyau de chaque socle ; manifeste sans noyau refusé ; mêmes versions
    assert t.index('compiler-modules.sh"') < t.index('construire-couche.sh" monter')
    assert t.index('systemd-sysusers') < t.index("'apt-get install") < t.index('construire-couche.sh" modules')
    assert "grep -q '^NOYAU=' \"$OUT/kstore_$V.manifeste\"" in t and 'zfsutils-linux=$ZV zfs-zed=$ZV' in t
    assert "--passphrase ''" not in t and '--passphrase-fd 3' in t and 'COURANTE=$PAIRE' in t
    # dépôt contrib le temps de l'installation, sans rafraîchir les index du socle
    assert '-o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0' in t
    assert 'rm -rf "$R/tmp/paquets" "$R/etc/apt/sources.list.d/kstore-contrib.list"' in t
    assert 'KSTORE-CONFIG-SLOT-V1' in t and '--iso-extra "$X"' in t
    for f in ('iso', 'usb', 'ova', 'bruts'):
        assert f in re.search(r'FORMATS=(\S+)', t).group(1).split(',')


def test_paquet_installable_sur_le_socle():
    """Le socle porte systemd-timesyncd, que chrony retirerait ; rsyslog lui appartient : jamais désactivé là-bas."""
    dep = re.search(r'^Depends:(.*?)^Recommends:', lire('debian', 'control.in'), re.M | re.S).group(1)
    assert 'chrony | systemd-timesyncd' in dep and 'ifupdown' not in dep and 'dkms' not in dep
    assert re.search(r'! -e /usr/lib/socle-immuable/socle\.conf \]; then systemctl disable --now rsyslog', lire('debian', 'postinst'))
    assert 'ConditionPathExists=/etc/rsyslog.d/60-kstore-distant.conf' in lire('configurer-systeme.sh')


def test_comptes_a_identifiants_fixes():
    t = lire('sysusers.d', '00-kstore.conf')
    ids = {}
    for l in t.splitlines():
        if l[:2] in ('u ', 'g '):
            typ, nom, num = l.split()[:3]
            assert re.fullmatch(r'\d+(:\d+)?', num), l
            ids.setdefault(num.split(':')[0], set()).add(nom)
    assert all(len(n) == 1 for n in ids.values()), ids            # un numéro, un nom
    noms = set().union(*ids.values())
    crees = set(re.findall(r'getent passwd (\S+)', lire('debian', 'postinst')))
    assert crees and crees <= noms and 'kstore-ops' not in noms
    assert "usermod -p '*' kstore-repl" in lire('systemd', 'kstore-repl-sshd.service')     # sshd refuse un compte « ! »


def test_configuration_avant_reseau_heure_et_journaux():
    avant = re.search(r'^Before=(.*)$', lire('systemd', 'kstore-socle-appliquer.service'), re.M).group(1).split()
    assert {'systemd-networkd.service', 'systemd-timesyncd.service', 'rsyslog.service'} <= set(avant)


def test_prise_syslog_fermee_sans_serveur_distant():
    """Même condition sur la prise que sur le service, sinon syslog.socket tombe en échec sur une appliance neuve."""
    lignes = [l for l in lire('configurer-systeme.sh').splitlines() if l.startswith('printf') and 'syslog' in l]
    unites = {re.search(r'system/(\S+)\.d/kstore\.conf', l).group(1): l for l in lignes}
    assert set(unites) == {'rsyslog.service', 'syslog.socket'}
    assert all('ConditionPathExists=/etc/rsyslog.d/60-kstore-distant.conf' in l for l in lignes)
    assert 'After=' not in unites['syslog.socket']      # journald attend cette prise : la retarder ferait un cycle au démarrage
    for u in unites:
        assert f'+/etc/systemd/system/{u}.d/kstore.conf' in lire('socle', 'repris').splitlines()


def test_demarrage_sur_un_serveur_lent():
    """Délais de démarrage laissés à un serveur lent, et code Python compilé dans l'image (en lecture seule)."""
    from kstore import socle_kstore
    from kstore.agent import appbackup
    moteur = re.search(r'^TimeoutStartSec=(\d+)min$', lire('systemd', 'kstore-agent.service'), re.M)
    sante = inspect.signature(socle_kstore.sain).parameters['attente'].default
    assert 300 <= int(moteur.group(1)) * 60 < min(appbackup.DELAI_MOTEUR, sante)
    assert int(re.search(r'^TimeoutStartSec=(\d+)$', lire('systemd', 'kstore-reseau-initial.service'), re.M).group(1)) >= 300
    # compilé par le socle à la fin de la construction (usr et opt de l'image de kstore), avant l'image squashfs
    couche = lire('socle-immuable', 'construction', 'construire-couche.sh')
    fin = couche[couche.index('if [ "$ETAPE" = finir ]'):]
    assert fin.index('compiler_python.sh" --haut "$W/haut"') < fin.index('mksquashfs "$W/haut"')
    compil = lire('socle-immuable', 'construction', 'compiler_python.sh')
    assert "find usr opt -name '*.py'" in compil and '--invalidation-mode checked-hash' in compil
    assert 'construire-couche.sh" finir' in lire('build-appli.sh') and 'compileall' not in lire('configurer-systeme.sh')


def test_ova_compatible_avec_l_assembleur():
    r = subprocess.run(['python3', '-I', os.path.join(RACINE, 'tools', 'immuable-ova.py'), '--help'], capture_output=True, text=True)
    assert r.returncode == 0 and all(o in r.stdout for o in ('--version', '--systeme', '--donnees', '--sortie'))


# ================================================================================================ moteur et API
def test_moteur_exige_l_image(monkeypatch):
    appels = []

    class Sk:
        @staticmethod
        def basculer(v, conf, couche):
            appels.append((v, couche))
            return {}
    monkeypatch.setattr(server, '_sk', lambda: Sk)
    monkeypatch.setattr(voie, '_etat_service', lambda u: 'inactive')
    for c in (None, '', 'noyau', 3):
        with pytest.raises(PlanError):
            server.OPS['socle.basculer'][1]({'version': '1.9.13', 'couche': c})
    server.OPS['socle.basculer'][1]({'version': '1.9.13', 'couche': 'appli'})
    assert appels == [('1.9.13', 'appli')]


@pytest.mark.parametrize('couche, attendu', [(None, []), ('socle', ['--couche', 'socle']), ('appli', ['--couche', 'appli'])])
def test_moteur_lance_une_image(monkeypatch, couche, attendu):
    cmds = []
    monkeypatch.setattr(server, '_sk', lambda: None)
    monkeypatch.setattr(server, 'write_atomic', lambda *a, **k: None, raising=False)

    class R:
        returncode, stdout, stderr = 0, 'inactive\n', ''
    monkeypatch.setattr(server, 'run', lambda a, **k: cmds.append(a) or R)
    server._socle_maj_lancer({'source': None, 'couche': couche, '_actor': 'admin'})
    lance = next(c for c in cmds if 'maj-appliquer' in c)
    assert lance[lance.index('maj-appliquer') + 1:] == attendu
    with pytest.raises(PlanError):
        server._socle_maj_lancer({'source': None, 'couche': 'x', '_actor': 'admin'})


def test_api_image():
    assert socle_api._couche({}) is None and socle_api._couche({'couche': 'socle'}) == 'socle'
    for corps, requise in (({'couche': 'x'}, False), ({}, True)):
        with pytest.raises(HTTPException):
            socle_api._couche(corps, requise)


def test_signature_avec_phrase_de_passe(tmp_path):
    """--phrase-fd : la phrase passe par un tube ; bonne phrase = signature valable, mauvaise ou absente = échec. Clé
    jetable, créée ici : le bloc de signature exécuté est celui du script de construction."""
    import os
    import shutil
    import subprocess
    if not all(map(shutil.which, ('gpg', 'gpgv', 'bash'))):
        pytest.skip('gpg absent')
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), *'../../packaging/build-appli.sh'.split('/'))
    with open(script, encoding='utf-8') as f:
        t = f.read()
    assert '--phrase-fd) PHRASE_FD="$2"; shift 2 ;;' in t and "--passphrase ''" not in t and '--passphrase ""' not in t
    debut = t.index('PHRASE=""\n')
    fin = t.index('\n}\n', t.index('\nsigner() {')) + 3
    h = tmp_path / 'gpg'
    h.mkdir(mode=0o700)
    phrase = 'phrase jetable « essai » 12'
    cle, manifeste = tmp_path / 'cle.gpg', tmp_path / 'manifeste'
    manifeste.write_text('essai\n')
    env = {**os.environ, 'GNUPGHOME': str(h), 'SIGN': str(h), 'SUDO_USER': 'essai', 'CLE': str(cle)}
    subprocess.run(['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase-fd', '0', '--quick-gen-key',
                    'ESSAI (jetable) <essai@exemple.lab>', 'ed25519', 'sign', '1d'], input=phrase.encode(), env=env, check=True,
                   capture_output=True)
    cle.write_bytes(subprocess.run(['gpg', '--export'], env=env, check=True, capture_output=True).stdout)
    # runuser demande root : remplacé par une exécution directe de la même commande
    bash = 'set -euo pipefail\nrunuser() { shift 3; "$@"; }\nPHRASE_FD=0\n' + t[debut:fin] + '\nsigner "$1" "$1.sig"\n'

    def signer(entree):
        subprocess.run(['gpgconf', '--kill', 'gpg-agent'], env=env, capture_output=True)      # aucune phrase en mémoire
        (tmp_path / 'manifeste.sig').unlink(missing_ok=True)
        return subprocess.run(['bash', '-c', bash, 'x', str(manifeste)], input=entree.encode(), env=env, capture_output=True,
                              text=False, timeout=60)
    try:
        r = signer(phrase + '\n')
        assert r.returncode == 0 and (tmp_path / 'manifeste.sig').stat().st_size > 0, r.stderr.decode()
        assert phrase.encode() not in r.stdout + r.stderr
        assert signer('mauvaise phrase\n').returncode != 0 and not (tmp_path / 'manifeste.sig').exists()
        assert signer('').returncode == 2
    finally:
        subprocess.run(['gpgconf', '--kill', 'gpg-agent'], env=env, capture_output=True)


def test_dossier_des_journaux_de_samba():
    """/var/log est en mémoire : sans cette ligne, smbd signale à chaque démarrage qu'il ne peut pas ouvrir log.smbd."""
    assert "'d /var/log/samba 0750 root adm -\\n' > /usr/lib/tmpfiles.d/kstore.conf" in lire('configurer-systeme.sh')
