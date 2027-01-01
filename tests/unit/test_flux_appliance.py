# SPDX-License-Identifier: AGPL-3.0-or-later
"""Flux GitHub de l'appliance (.github/workflows/appliance.yml) : ce qui ne doit jamais changer sans être vu, et les étapes
propres à kstore jouées avec de faux « gh », « git » et « gpgv »."""
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

yaml = pytest.importorskip('yaml')
RACINE = Path(__file__).resolve().parents[2]
T = (RACINE / '.github' / 'workflows' / 'appliance.yml').read_text(encoding='utf-8')
Y = yaml.safe_load(T)
ENTREES = Y[True]['workflow_dispatch']['inputs']             # clé YAML « on » = True


def etape(travail, texte):
    return next(e['run'] for e in Y['jobs'][travail]['steps'] if texte in e.get('run', ''))


def test_lance_a_la_main_seulement():
    assert set(Y[True]) == {'workflow_dispatch'}
    assert Y['permissions'] == {'contents': 'read'}


def test_actions_epinglees():
    for u in re.findall(r'uses: (\S+)', T):
        assert re.fullmatch(r'[\w./-]+@[0-9a-f]{40}', u), u


def test_secrets_seulement_dans_l_environnement_protege():
    for nom, t in Y['jobs'].items():
        if 'secrets.' in str(t):
            assert t['environment'] == 'publication' and '--privileged' not in str(t), nom
            assert t['if'] == "github.ref == 'refs/heads/main'", nom
        else:
            assert 'environment' not in t, nom
    assert [n for n, t in Y['jobs'].items() if 'secrets.' in str(t)] == ['signer', 'brouillon']
    assert [n for n, t in Y['jobs'].items() if t.get('permissions')] == ['brouillon']


def test_publication_en_brouillon_et_rien_d_autre():
    lignes = [x for x in T.splitlines() if 'gh release create' in x]
    assert len(lignes) == 1 and '--draft' in lignes[0]
    assert 'release upload' not in T and 'git push' not in T and 'release edit' not in T
    assert ENTREES['preversion']['type'] == 'boolean' and ENTREES['preversion']['default'] is True


def test_scripts_du_flux_valides():
    for nom, t in Y['jobs'].items():
        for e in t['steps']:
            if 'run' in e:
                assert '${{' not in e['run'], f'{nom} : valeur du flux injectée dans un script (passer par env)'
                # le script donné au conteneur est entre apostrophes : bash -n ne le lit pas avec le reste
                for s in [e['run'], *re.findall(r"bash -euc '([^']*)'", e['run'])]:
                    r = subprocess.run(['bash', '-n'], input=s, text=True, capture_output=True)
                    assert r.returncode == 0, r.stderr


def test_construction_de_kstore():
    c, a = etape('construire', 'build-appli.sh'), etape('assembler', 'build-appli.sh')
    appli = (RACINE / 'packaging' / 'build-appli.sh').read_text(encoding='utf-8')
    outils = {'mksquashfs': 'squashfs-tools', 'gpg': 'gnupg', 'modinfo': 'kmod', 'dpkg-deb': None}   # dpkg : dans debian:trixie
    for o in re.search(r'^for c in (mmdebstrap .*); do$', appli, re.M).group(1).split():
        assert outils.get(o, o) is None or f' {outils.get(o, o)} ' in c, o
    assert '--sans-signature' in c and '--sans-signature' in a and '--formats iso,usb,ova' in a


def test_fichiers_du_flux_publies():
    """Le flux tourne dans la copie publique : ce qu'il lance ne doit pas être écarté par .publication-ignore."""
    noms = ['packaging/build-appli.sh', 'packaging/build-deb.sh', 'packaging/modules-zfs.sh', 'packaging/configurer-systeme.sh',
            'tools/immuable-ova.py', 'packaging/socle/kstore-publication.gpg', 'packaging/socle/socle-publication.gpg',
            'packaging/socle-immuable/outils/paires.py', 'tools/i18n-check.py', 'tools/i18n-socle.py', 'tools/smtp-test.py',
            '.github/workflows/appliance.yml']
    assert not [n for n in noms if not (RACINE / n).is_file()]
    if not (RACINE / '.publication-ignore').exists() or not (RACINE / '.git').exists():
        pytest.skip('copie publique')
    r = subprocess.run(['git', '-C', str(RACINE), 'ls-files', '-ci', '--exclude-from=.publication-ignore', '--', *noms],
                       capture_output=True, text=True, check=True)
    assert r.stdout == ''


@pytest.fixture
def jouer(tmp_path):
    """Lance une étape du flux comme GitHub (bash -e), avec de faux programmes placés avant les vrais."""
    def lancer(script, faux, **env):
        b = tmp_path / 'bin'
        b.mkdir(exist_ok=True)
        for n, corps in faux.items():
            (b / n).write_text('#!/bin/bash\n' + corps)
            (b / n).chmod(0o755)
        return subprocess.run(['bash', '-e', '-c', script], cwd=tmp_path, capture_output=True, text=True, env={
            'PATH': f'{b}:{os.environ["PATH"]}', 'GITHUB_REPOSITORY': 'exemple/kstore', 'GITHUB_OUTPUT': str(tmp_path / 'sortie'), **env})
    return lancer


@pytest.mark.parametrize('code, ok', [(2, True), (0, False), (128, False)])
def test_version_publiee_jamais_refaite(jouer, tmp_path, code, ok):
    (tmp_path / 'kstore').mkdir()
    (tmp_path / 'kstore' / '__init__.py').write_text('__version__ = "1.9.1"\n')
    (tmp_path / 'CHANGELOG.md').write_text('## 1.9.1 — essai\n')
    r = jouer(etape('construire', '__version__'), {'git': f'exit {code}\n'}, ARCH='amd64', SOCLE='0.0.2', PREC='')
    assert (r.returncode == 0) is ok, r.stderr
    assert ok == ((tmp_path / 'sortie').exists() and (tmp_path / 'sortie').read_text() == 'version=1.9.1\n')
    (tmp_path / 'CHANGELOG.md').write_text('## 1.9.13 — essai\n')                 # 1.9.1 n'est pas 1.9.13
    assert jouer(etape('construire', '__version__'), {'git': 'exit 2\n'}, ARCH='amd64', SOCLE='0.0.2', PREC='').returncode == 1


def test_publication_arm64_refusee(jouer, tmp_path):
    """arm64 (Raspberry Pi) : en essai seulement, tant que sa publication n'est pas écrite ; le reste de l'étape est valide."""
    (tmp_path / 'kstore').mkdir()
    (tmp_path / 'kstore' / '__init__.py').write_text('__version__ = "1.9.1"\n')
    (tmp_path / 'CHANGELOG.md').write_text('## 1.9.1 — essai\n')
    for arch, code in (('amd64', 0), ('arm64', 1)):
        r = jouer(etape('construire', '__version__'), {'git': 'exit 2\n'}, ARCH=arch, SOCLE='0.0.2', PREC='')
        assert r.returncode == code and (code == 0 or 'arm64' in r.stdout), r.stdout + r.stderr


@pytest.mark.parametrize('releases, attendu', [({'v1.9.14': 2, 'v1.9.13': 1}, 2), ({'v1.9.13': 1, 'v1.9.14': 10}, 10), ({}, 0)])
def test_liste_des_paires_continuee(jouer, tmp_path, releases, attendu):
    """La plus haute série publiée est reprise ; aucune release : première liste."""
    (tmp_path / 'appli').mkdir()
    for t, n in releases.items():
        (tmp_path / 'pub' / t).mkdir(parents=True)
        (tmp_path / 'pub' / t / 'kstore.paires').write_text(f'PAIRES=1\nSERIE={n}\n')
        (tmp_path / 'pub' / t / 'kstore.paires.sig').write_text('')
    gh = f'''if [ "$1" = api ]; then printf '%s\\n' {' '.join(releases)}; exit; fi
while [ $# -gt 0 ]; do case "$1" in download) t=$2 ;; -D) d=$2 ;; esac; shift; done
mkdir -p "$d"
if [ "$d" = socle ]; then : > socle/socle.env; (cd socle && sha256sum socle.env > SHA256SUMS); else cp pub/"$t"/* "$d"; fi
'''
    r = jouer(etape('signer', 'paires.py'), {'gh': gh, 'gpgv': 'exit 0\n', 'python3': 'exit 0\n'}, SOCLE='0.0.2', DEPOT_SOCLE='x/y')
    assert r.returncode == 0, r.stderr
    if attendu:
        assert f'SERIE={attendu}\n' in (tmp_path / 'appli' / 'kstore.paires').read_text()


def test_liste_des_paires_jamais_recommencee(jouer, tmp_path):
    """Des releases sans liste : arrêt (une liste recommencée serait refusée par les machines installées)."""
    (tmp_path / 'appli').mkdir()
    gh = """if [ "$1" = api ]; then case "$*" in *kstore.paires*) ;; *) echo v0.0.1-alpha ;; esac; exit; fi
mkdir -p socle; : > socle/socle.env; cd socle && sha256sum socle.env > SHA256SUMS
"""
    r = jouer(etape('signer', 'paires.py'), {'gh': gh, 'gpgv': 'exit 0\n', 'python3': 'exit 0\n'}, SOCLE='0.0.3', DEPOT_SOCLE='x/y')
    assert r.returncode == 1 and 'kstore.paires absent' in r.stdout


# construction d'essai (clés jetables) et publication : deux chemins qui ne se croisent pas
def test_construction_d_essai_separee_et_sans_secret():
    t = Y['jobs']['construction_essai']
    assert ENTREES['essai']['default'] is True
    assert t['if'] == '${{ inputs.essai }}' and Y['jobs']['construire']['if'] == '${{ !inputs.essai }}'
    assert 'secrets.' not in str(t) and 'github.token' not in str(t) and 'gh release' not in str(t)
    assert '--arch "$ARCH"' in str(t) and '--cles-essai' in str(t)
    assert ENTREES['arch']['options'] == ['amd64', 'arm64'] and ENTREES['arch']['default'] == 'amd64'
    envs = [e['env'] for e in t['steps'] if 'FORMATS' in (e.get('env') or {})]
    assert envs[0]['ARCH'] == '${{ inputs.arch }}' and envs[0]['FORMATS'] == "${{ inputs.arch == 'arm64' && 'usb' || 'iso,usb,ova' }}"
    for n in ('construire', 'signer', 'assembler', 'brouillon'):
        assert '--cles-essai' not in str(Y['jobs'][n]) and 'construction_essai' not in str(Y['jobs'][n].get('needs', '')), n
        if n != 'construire':
            assert 'construire' in Y['jobs'][n]['needs'], n
    # rien d'autre que les livrables ne sort du travail : ni clé, ni trousseau
    depots = [e['with'] for e in t['steps'] if 'upload-artifact' in e.get('uses', '')]
    assert len(depots) == 1 and depots[0]['name'].startswith('essai-') and depots[0]['path'].startswith('dist/livrables-')
    assert depots[0]['retention-days'] == 7 and 'K=/root/cles;' in str(t)


def test_outils_de_la_construction_d_essai():
    """Un seul conteneur fait tout : il a les outils des travaux « construire » et « assembler »."""
    def paquets(script):
        return set(re.search(r'--no-install-recommends (.*?) >/dev/null', script, re.S).group(1).replace('\\', ' ').split())
    manquent = (paquets(etape('construire', 'build-appli.sh')) | paquets(etape('assembler', 'build-appli.sh'))) \
        - paquets(etape('construction_essai', 'build-appli.sh'))
    assert manquent <= {'python3'}                           # apporté par python3-cryptography


def test_publication_refuse_des_fichiers_d_essai(jouer, tmp_path):
    (tmp_path / 'livrables').mkdir()
    (tmp_path / 'appli').mkdir()
    (tmp_path / 'livrables' / 'kstore-essai-1.0.0.ova').write_text('x')
    r = jouer(etape('brouillon', 'gh release create'), {'gh': 'exit 0\n'}, RUNNER_TEMP=str(tmp_path), CLE='', PHRASE='', V='1.0.0')
    assert r.returncode != 0 and 'publication refusée' in r.stdout


def test_livrables_d_essai_nommes_essai(tmp_path):
    s = (RACINE / 'packaging' / 'build-appli.sh').read_text(encoding='utf-8')
    # sans --cles-essai, les clés sont celles du dépôt
    assert 'CLE="$ICI/socle/kstore-publication.gpg"' in s and 'CLE_SOCLE="$ICI/socle/socle-publication.gpg"' in s
    assert '[ -z "$ESSAI" ] || {' in s
    bloc = re.search(r'^  if \[ -n "\$ESSAI" \]; then\n.*?^  fi\n(?=  while read)', s, re.S | re.M).group(0)
    noms = ['kstore-1.0.0.ova', 'kstore-1.0.0-amd64.iso', 'kstore-setup.html']
    for n in noms:
        (tmp_path / n).write_text(n)
    (tmp_path / 'SHA256SUMS').write_text(subprocess.run(['sha256sum', *noms], cwd=tmp_path, capture_output=True, text=True, check=True).stdout)
    r = subprocess.run(['bash', '-euc', bloc], env={'PATH': os.environ['PATH'], 'OUT': str(tmp_path), 'ESSAI': 'x'}, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert {f.name for f in tmp_path.iterdir()} == {'kstore-essai-1.0.0.ova', 'kstore-essai-1.0.0-amd64.iso', 'kstore-essai-setup.html',
                                                    'SHA256SUMS', 'ESSAI.txt'}


def _cle_jetable(d):
    d.mkdir(mode=0o700)
    g = ['gpg', '--homedir', str(d), '--batch', '--pinentry-mode', 'loopback', '--passphrase', 'essai']
    subprocess.run([*g, '--quick-gen-key', 'ESSAI', 'ed25519', 'sign', '1d'], check=True, capture_output=True)
    return g


@pytest.fixture
def jetable(tmp_path):
    """Dossier de travail avec les clés publiques du dépôt, et une clé jetable."""
    if not shutil.which('gpg') or not shutil.which('gpgv'):
        pytest.skip('gpg ou gpgv absent')
    court = Path('/tmp') / f'kx{os.getpid()}'                # le chemin du socket de gpg-agent est limité à 108 octets
    shutil.rmtree(court, ignore_errors=True)
    court.mkdir(mode=0o700)
    (tmp_path / 'packaging').symlink_to(RACINE / 'packaging')
    (tmp_path / 'appli').mkdir()
    yield court, _cle_jetable(court / 'k')
    for d in ('k', 'trousseau'):
        subprocess.run(['gpgconf', '--homedir', str(court / d), '--kill', 'all'], capture_output=True)
    shutil.rmtree(court, ignore_errors=True)


def test_publication_refuse_un_socle_signe_par_une_cle_jetable(jouer, jetable, tmp_path):
    court, g = jetable
    s = court / 'publie'
    s.mkdir()
    (s / 'socle.env').write_text('VERSION=0.0.3\n')
    (s / 'SHA256SUMS').write_text(subprocess.run(['sha256sum', 'socle.env'], cwd=s, capture_output=True, text=True, check=True).stdout)
    subprocess.run([*g, '--detach-sign', '--output', str(s / 'SHA256SUMS.gpg'), str(s / 'SHA256SUMS')], check=True, capture_output=True)
    r = jouer(etape('signer', 'paires.py'), {'gh': f'[ "$1" = api ] || {{ mkdir -p socle; cp {s}/* socle/; }}\n', 'python3': 'touch paire\n'},
              SOCLE='0.0.3', DEPOT_SOCLE='x/y')
    assert (tmp_path / 'socle/SHA256SUMS.gpg').is_file() and r.returncode != 0
    assert not (tmp_path / 'paire').exists()                 # arrêté avant la liste des paires


def test_publication_refuse_une_appli_signee_par_une_cle_jetable(jouer, jetable, tmp_path):
    court, g = jetable
    for n in ('kstore_1.0.0.manifeste', 'kstore.paires'):
        (tmp_path / 'appli' / n).write_text('x\n')
    armure = subprocess.run([*g, '--armor', '--export-secret-keys'], capture_output=True, text=True, check=True).stdout
    r = jouer(etape('signer', '--import'), {}, CLE=armure, PHRASE='essai', V='1.0.0', RUNNER_TEMP=str(court))
    assert r.returncode != 0 and (tmp_path / 'appli/kstore_1.0.0.manifeste.sig').is_file(), r.stdout + r.stderr
    assert not (tmp_path / 'appli/kstore.paires.sig').exists()
