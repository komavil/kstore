# SPDX-License-Identifier: AGPL-3.0-or-later
"""Publication par GitHub (.github/workflows/appliance.yml) jouée en entier pour amd64 et arm64, sans construction : faux fichiers, clés jetables.
Repris de l'essai commun de ksocle (essais/appliance/test_flux_appliance.py) ; ce qui est fixe dans le flux : test_flux_appliance.py."""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest

yaml = pytest.importorskip('yaml')
DOSSIER = Path(__file__).resolve().parents[2] / 'packaging'
F = DOSSIER.parent / '.github' / 'workflows' / 'appliance.yml'
T = F.read_text()
Y = yaml.safe_load(T)


APP = 'kstore'
PUBLICATION = ['construire', 'signer', 'assembler', 'brouillon']
AVANT = [n for n in Y['jobs'] if n not in (*PUBLICATION, 'construction_essai')]      # essais, et ce que l'appli compile d'abord


def _etape(travail, motif):
    return next(e['run'] for e in Y['jobs'][travail]['steps'] if motif in e.get('run', ''))


def _cle_jetable(d):
    g = ['gpg', '--homedir', str(d), '--batch', '--pinentry-mode', 'loopback', '--passphrase', 'essai']
    for reste in (2, 1, 0):
        d.mkdir(mode=0o700)
        r = subprocess.run([*g, '--quick-gen-key', 'ESSAI', 'ed25519', 'sign', '1d'], capture_output=True, text=True, env=os.environ | {'LC_ALL': 'C'})
        if r.returncode == 0:
            return g
        # GnuPG (nvc_set_private_key, common/name-value.c) ôte une espace du sel ou du nonce, une fois sur 20 000 : clé née illisible, à refaire
        assert reste and 'Corrupted protection' in r.stderr, r.stderr
        subprocess.run(['gpgconf', '--homedir', str(d), '--kill', 'all'], capture_output=True)
        shutil.rmtree(d)


@pytest.fixture(scope='module')
def cles():
    """Clés jetables du produit et du socle, une fois pour tout le fichier : les créer prend l'essentiel du temps."""
    if not shutil.which('gpg') or not shutil.which('gpgv'):
        pytest.skip('gpg ou gpgv absent')
    court = Path('/tmp') / f'fx{os.getpid()}'                # le chemin du socket de gpg-agent est limité à 108 octets
    shutil.rmtree(court, ignore_errors=True)
    court.mkdir(mode=0o700)
    g = {n: _cle_jetable(court / n) for n in ('appli', 'socle')}
    armure = subprocess.run([*g['appli'], '--armor', '--export-secret-keys'], capture_output=True, text=True, check=True).stdout
    yield court, g, armure
    for d in ('appli', 'socle', 'trousseau'):
        subprocess.run(['gpgconf', '--homedir', str(court / d), '--kill', 'all'], capture_output=True)
    shutil.rmtree(court, ignore_errors=True)


@pytest.fixture
def poste(cles, tmp_path):
    court, _, armure = cles
    shutil.rmtree(court / 'trousseau', ignore_errors=True)
    travail = tmp_path / 'w'
    travail.mkdir()
    (travail / 'packaging').symlink_to(DOSSIER)
    return travail, court, armure


def _jouer(travail, motif, w, **env):
    """Une étape du flux, avec le bash que GitHub lance (shell: bash)."""
    return subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', _etape(travail, motif)], cwd=w, text=True, capture_output=True,
                          env={'PATH': os.environ['PATH'], 'HOME': str(w), 'LC_ALL': 'C.UTF-8', **env})


def test_publication_refuse_une_appli_signee_par_une_cle_jetable(poste):
    w, court, armure = poste
    for a in ARCHS:
        (w / 'appli' / a).mkdir(parents=True)
        for n in (f'{APP}_1.0.0.manifeste', f'{APP}.paires'):
            (w / 'appli' / a / n).write_text('x\n')
    r = _jouer('signer', '--import', w, CLE=armure, PHRASE='essai', V='1.0.0', RUNNER_TEMP=str(court))
    assert r.returncode != 0 and (w / 'appli/amd64' / f'{APP}_1.0.0.manifeste.sig').is_file(), r.stdout + r.stderr
    assert not (w / 'appli/amd64' / f'{APP}.paires.sig').exists() and not list((w / 'appli/arm64').glob('*.sig'))


@pytest.mark.parametrize('dossier', ['livrables/amd64', 'livrables/arm64', 'appli/arm64'])
def test_publication_refuse_des_fichiers_d_essai(tmp_path, dossier):
    for d in ('livrables', 'appli'):
        for a in ARCHS:
            (tmp_path / d / a).mkdir(parents=True)
    (tmp_path / dossier / f'{APP}-essai-1.0.0.img.xz').write_text('x')
    r = _jouer('brouillon', 'mkdir publie', tmp_path, V='1.0.0', SOCLE='0.0.3')
    assert r.returncode != 0 and 'publication refusée' in r.stdout and not (tmp_path / 'publie').exists()


# ------------------------------------------------------------------------------ deux architectures, une seule release
ARCHS = {'amd64': ('x86-64', 'x86_64', '', 'a'), 'arm64': ('arm64', 'aarch64', 'arm64_', 'b')}   # systemd, machine, préfixe publié, empreinte
SOCLE = '0.0.3'


def test_deux_architectures_sur_machines_natives():
    for n in ('construire', 'assembler'):
        t = Y['jobs'][n]
        m = {x['arch']: x for x in t['strategy']['matrix']['include']}
        assert t['runs-on'] == '${{ matrix.machine }}' and {a: x['machine'] for a, x in m.items()} == {'amd64': 'ubuntu-24.04', 'arm64': 'ubuntu-24.04-arm'}, n
    assert {a: x['formats'] for a, x in m.items()} == {'amd64': 'iso,usb,ova', 'arm64': 'usb'}
    assert any('["amd64", "arm64"]' in str(t.get('strategy')) for n, t in Y['jobs'].items() if n in AVANT)     # essais joués sur les deux
    for n in ('signer', 'brouillon'):                        # une approbation chacun, pas une par architecture
        assert 'strategy' not in Y['jobs'][n] and Y['jobs'][n]['runs-on'] == 'ubuntu-24.04'
    assert set(re.findall(r'ubuntu-[\w.-]+', re.sub(r'(?m)#.*$', '', T))) == {'ubuntu-24.04', 'ubuntu-24.04-arm'}   # machines gratuites
    assert 'qemu-user' not in T and 'binfmt' not in T
    for n in PUBLICATION:                                    # « arch » ne sert qu'à la construction d'essai
        assert 'inputs.arch' not in str(Y['jobs'][n]), n


def test_echec_dans_un_tube_arrete_le_flux():
    assert Y['defaults']['run']['shell'] == 'bash'           # sans cette ligne, GitHub lance bash sans pipefail
    assert all('shell' not in e for t in Y['jobs'].values() for e in t['steps'])


def test_artefacts_rendus_et_repris_sous_le_meme_nom():
    def noms(action, *travaux):
        n = [(e['with']['name'], e['with']['path']) for x in travaux for e in Y['jobs'][x]['steps'] if action in e.get('uses', '')]
        return {(y.replace('${{ matrix.arch }}', a), p.replace('${{ matrix.arch }}', a)) for y, p in n for a in ARCHS}
    rendus = {n for n, _ in noms('upload-artifact', *AVANT, *PUBLICATION)}
    assert {n for n, _ in noms('download-artifact', *PUBLICATION)} - rendus == set()
    for t, quoi in (('signer', 'appli-non-signee'), ('brouillon', 'livrables'), ('brouillon', 'appli-signee')):
        for a in ARCHS:
            assert (f'{quoi}-{a}', f'{quoi.split("-")[0]}/{a}') in noms('download-artifact', t)


GH = """#!PYTHON -I
# faux gh : releases lues dans un dossier, motifs comme filepath.Match de Go, --jq par jq
import fnmatch, json, os, shutil, subprocess, sys
a, rel = sys.argv[1:], os.environ['RELEASES']
def opt(*n): return [a[i + 1] for i, x in enumerate(a) if x in n]
if a[0] == 'api':
    if os.environ.get('PANNE'): sys.exit('HTTP 502')
    d = f"{rel}/{a[2].removeprefix('repos/').removesuffix('/releases')}"
    l = [{'draft': t.startswith('brouillon'), 'tag_name': t, 'assets': [{'name': f} for f in os.listdir(f'{d}/{t}')]} for t in sorted(os.listdir(d))]
    sys.exit(subprocess.run(['jq', '-r', opt('--jq')[0]], input=json.dumps(l), text=True).returncode)
elif a[:2] == ['release', 'download']:
    if os.environ.get('PANNE') and opt('-R') == ['x/appli']: sys.exit('HTTP 502')
    d = f"{rel}/{opt('-R')[0]}/" + (a[2] if not a[2].startswith('-') else 'latest')
    l = [f for f in sorted(os.listdir(d) if os.path.isdir(d) else []) if any(fnmatch.fnmatchcase(f, m.replace('[^', '[!')) for m in opt('-p'))]
    if not l: sys.exit('no assets match the file pattern')
    o = opt('-D')[0]
    os.makedirs(o, exist_ok=True)
    for f in l:
        if os.path.exists(f'{o}/{f}'): sys.exit(f'{f} already exists')
        shutil.copy(f'{d}/{f}', o)
elif a[:2] == ['release', 'create']:
    f = a[a.index('--notes-file') + 2:]
    assert 'amd64 et arm64' in open(opt('--notes-file')[0]).read() and '- une nouveauté' in open(opt('--notes-file')[0]).read()
    assert ('--prerelease' in a) is (os.environ['PREVERSION'] == 'true')
    assert '--draft' in a and len({os.path.basename(x) for x in f}) == len(f)
    os.makedirs(f"{rel}/{opt('-R')[0]}/{a[2]}")
    for x in f: shutil.copy(x, f"{rel}/{opt('-R')[0]}/{a[2]}")
else:
    sys.exit(f'gh inattendu : {a}')
"""


def _sommes(d, *noms):
    return subprocess.run(['sha256sum', *(noms or sorted(p.name for p in d.iterdir()))], cwd=d, capture_output=True, text=True, check=True).stdout


def _uuids(arch, v):
    """Empreinte racine propre à l'architecture et à la version, et les deux UUID qui nomment les images."""
    rh = (ARCHS[arch][3] + v[-1]) * 32
    return rh, *(f'{x[:8]}-{x[8:12]}-{x[12:16]}-{x[16:20]}-{x[20:]}' for x in (rh[:32], rh[32:]))


class Chaine:
    """Le flux de publication joué en entier, sans construction : faux fichiers des deux architectures, clés jetables."""

    def __init__(self, base, trousseaux, cles, armure):
        self.base, self.trousseaux, self.cles, self.armure, self.court, self.rel, self.n = base, trousseaux, cles, armure, base / 'c', base / 'c/releases', 0
        self.court.mkdir()
        b = self.court / 'bin'
        b.mkdir()
        (b / 'gh').write_text(GH.replace('PYTHON', sys.executable))
        (b / 'gh').chmod(0o755)
        p = self.court / 'publiques'
        p.mkdir()
        for n, f in (('appli', APP), ('socle', 'socle')):
            subprocess.run([*self.cles[n], '--output', str(p / f'{f}-publication.gpg'), '--export'], check=True, capture_output=True)
        (self.rel / 'x/appli').mkdir(parents=True)
        (self.rel / 'x/socle' / f'v{SOCLE}').mkdir(parents=True)
        for a in ARCHS:
            d = self.court / f'socle-{a}'
            d.mkdir()
            (d / 'socle.env').write_text(f'VERSION={SOCLE}\nARCH={a}\nNIVEAU=1\nNOYAU=6.12.0-{a}\n')
            for f in (f'socle_{SOCLE}.efi', f'apt-listes-socle-{SOCLE}.tar.zst', f'paquets-socle-{SOCLE}.txt', 'systemd-boot.efi',
                      *(['raspberry-pi.tar'] if a == 'arm64' else [])):
                (d / f).write_text(f'{f} {a}')
            (d / 'SHA256SUMS').write_text(_sommes(d))
            self.signer('socle', d / 'SHA256SUMS', d / 'SHA256SUMS.gpg')
            subprocess.run(['bash', str(DOSSIER / 'socle-immuable/construction/noms-publies.sh'), a, str(d)], check=True)
            shutil.copytree(d, self.rel / 'x/socle' / f'v{SOCLE}', dirs_exist_ok=True)

    def signer(self, cle, f, sig):
        subprocess.run([*self.cles[cle], '--yes', '--detach-sign', '--output', str(sig), str(f)], check=True, capture_output=True)

    def machine(self):
        self.n += 1
        w = self.base / f'w{self.n}'
        (w / 'packaging').mkdir(parents=True)
        (w / 'packaging/socle-immuable').symlink_to(DOSSIER / 'socle-immuable')
        (w / 'packaging/socle').symlink_to(self.court / 'publiques')
        return w

    def jouer(self, travail, motif, w, v='1.0.0', **env):
        return _jouer(travail, motif, w, **{
            'PATH': f'{self.court}/bin:{os.environ["PATH"]}', 'RELEASES': str(self.rel), 'RUNNER_TEMP': str(self.trousseaux), 'DEPOT_SOCLE': 'x/socle',
            'GITHUB_REPOSITORY': 'x/appli', 'GITHUB_SHA': 'c' * 40, 'SOCLE': SOCLE, 'PREC': '', 'PREVERSION': 'true', 'V': v, 'PHRASE': 'essai', 'CLE': self.armure, **env})

    def images(self, w, v):
        for a, (systemd, _, _, _) in ARCHS.items():
            d = w / 'appli' / a
            d.mkdir(parents=True)
            rh, u1, u2 = _uuids(a, v)
            (d / 'couche.env').write_text(f'APP={APP}\nARCH={a}\nVERSION={v}\n')
            (d / f'{APP}_{v}.manifeste').write_text(f'MANIFESTE=1\nCOUCHE=appli\nAPP={APP}\nVERSION={v}\nROOTHASH={rh}\nARCHITECTURE={systemd}\n'
                                                    f'SYSEXT_LEVEL=1\nSOCLE_MIN={SOCLE}\nSOCLE_MAX=0.0.999\n')
            for f in (f'{APP}_{v}_{u1}.appli.raw', f'{APP}_{v}_{u2}.appli-verity.raw', f'paquets-{APP}-{v}.txt', f'garde-fou-{APP}-{v}.json'):
                (d / f).write_text(f'{f} {a}')
            (d / 'paquet').mkdir()
            (d / f'paquet/{APP}_{v}_all.deb').write_text('deb')
            (d / 'paquet/kstore-latest.json').write_text(json.dumps({'version': v, 'notes': '- une nouveauté'}))

    def signature(self, v='1.0.0', prepare=lambda w: None, **env):
        w = self.machine()
        self.images(w, v)
        prepare(w)
        return w, self.jouer('signer', 'paires.py', w, v, **env)

    def livrables(self, w, v):
        for a in ARCHS:
            d = w / 'livrables' / a
            d.mkdir(parents=True)
            images = (f'{APP}-{v}.ova', f'{APP}-{v}-amd64.iso', f'{APP}-{v}-usb-amd64.img.xz') if a == 'amd64' else (f'{APP}-{v}-usb-arm64.img.xz',)
            for f in images:
                (d / f).write_text(f'{f} {a}')
            (d / f'{APP}-setup.html').write_text(f'page {v}')
            (d / 'SHA256SUMS').write_text(_sommes(d))
            (d / 'PAIRE').write_text(f'{SOCLE}:{v}\n')
            for f in [x for x in d.iterdir() if x.name.startswith(APP)]:
                (d / f'{f.name}.sha256').write_text(_sommes(d, f.name))

    def reunion(self, w, v='1.0.0', prepare=lambda w: None):
        self.livrables(w, v)
        prepare(w)
        return self.jouer('brouillon', 'mkdir publie', w, v)

    def publier(self, v='1.0.0'):
        """Tout le chemin, jusqu'au brouillon, rendu public ensuite (geste humain)."""
        w, r = self.signature(v)
        assert r.returncode == 0, r.stdout + r.stderr
        for etape in (lambda: self.jouer('signer', '--import', w, v), lambda: self.reunion(w, v), lambda: self.jouer('brouillon', '--import', w, v),
                      lambda: self.jouer('brouillon', 'gh release create', w, v)):
            r = etape()
            assert r.returncode == 0, r.stdout + r.stderr
        return self.rel / 'x/appli' / f'v{v}'


@pytest.fixture
def chaine(poste, cles):
    (poste[0] / 'packaging').unlink()
    return Chaine(poste[0], *cles)


@pytest.mark.parametrize('travail', ['construire', 'assembler'])
@pytest.mark.parametrize('arch', ARCHS)
def test_socle_telecharge_pour_une_seule_architecture(chaine, travail, arch):
    w = chaine.machine()
    r = chaine.jouer(travail, "-p 'arm64_*'", w, ARCH=arch)
    assert r.returncode == 0, r.stdout + r.stderr
    d = w / f'dist/socle-{SOCLE}'
    attendus = {n.removeprefix(ARCHS[arch][2]) for n in os.listdir(chaine.rel / f'x/socle/v{SOCLE}') if n.startswith('arm64_') is (arch == 'arm64')}
    assert set(os.listdir(d)) == attendus and {'SHA256SUMS', 'SHA256SUMS.gpg', f'apt-listes-socle-{SOCLE}.tar.zst'} < attendus
    assert ('raspberry-pi.tar' in attendus) is (arch == 'arm64')
    assert subprocess.run(['sha256sum', '--quiet', '-c', 'SHA256SUMS'], cwd=d).returncode == 0
    for f in (chaine.rel / f'x/socle/v{SOCLE}').iterdir():   # socle sans cette architecture
        if f.name.startswith('arm64_') is (arch == 'arm64'):
            f.unlink()
    assert chaine.jouer(travail, "-p 'arm64_*'", chaine.machine(), ARCH=arch).returncode != 0


def test_une_release_pour_les_deux_architectures(chaine):
    d = chaine.publier()
    v = '1.0.0'
    images = {f'{APP}-{v}.ova', f'{APP}-{v}-amd64.iso', f'{APP}-{v}-usb-amd64.img.xz', f'{APP}-{v}-usb-arm64.img.xz', f'{APP}-setup.html'}
    attendus = images | {'SHA256SUMS', 'SHA256SUMS.gpg', 'kstore-latest.json'}
    for a, (_, _, p, _) in ARCHS.items():
        _, u1, u2 = _uuids(a, v)
        attendus |= {p + n for n in (f'{APP}_{v}_{u1}.appli.raw', f'{APP}_{v}_{u2}.appli-verity.raw', f'{APP}_{v}.manifeste', f'{APP}_{v}.manifeste.sig',
                                     f'{APP}.paires', f'{APP}.paires.sig', 'couche.env', f'paquets-{APP}-{v}.txt', f'garde-fou-{APP}-{v}.json')}
    assert set(os.listdir(d)) == attendus
    assert {l[66:] for l in (d / 'SHA256SUMS').read_text().splitlines()} == images          # une ligne par livrable, page de setup comprise
    assert len((d / 'SHA256SUMS').read_text().splitlines()) == len(images)
    assert subprocess.run(['sha256sum', '--quiet', '-c', 'SHA256SUMS'], cwd=d).returncode == 0
    assert subprocess.run(['gpgv', '--keyring', str(chaine.court / f'publiques/{APP}-publication.gpg'), 'SHA256SUMS.gpg', 'SHA256SUMS'], cwd=d,
                          capture_output=True).returncode == 0
    # version suivante : chaque liste complète la sienne
    d = chaine.publier('1.0.1')
    for a, (_, _, p, _) in ARCHS.items():
        t = (d / f'{p}{APP}.paires').read_text()
        assert 'SERIE=2\n' in t and f'PAIRE={SOCLE}:1.0.0\nPAIRE={SOCLE}:1.0.1\n' in t and ('ARCHITECTURE=arm64' in t) is (a == 'arm64')
        assert f'SOCLE={SOCLE}:6.12.0-{a}:1\n' in t


class SocleErreur(Exception):
    pass


@pytest.fixture
def appliance(chaine, monkeypatch, tmp_path):
    """Appliance en place, en version 0.9.0, d'une architecture donnée : le vrai code de mise à jour du socle."""
    def faire(arch):
        vrai = os.uname()
        monkeypatch.setattr(os, 'uname', lambda: types.SimpleNamespace(machine=ARCHS[arch][1], release=vrai.release))
        spec = importlib.util.spec_from_file_location(f'couches_{arch}', DOSSIER / 'socle-immuable/bin/socle_couches.py')
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        r = tmp_path / f'machine-{arch}'
        (r / 'lib/cles').mkdir(parents=True, exist_ok=True)
        (r / 'run').mkdir(exist_ok=True)
        shutil.copy(chaine.court / f'publiques/{APP}-publication.gpg', r / f'lib/cles/{APP}.gpg')
        m.S = types.SimpleNamespace(
            SocleErreur=SocleErreur, RUN=str(r / 'run'), LIB=str(r / 'lib'), ESP=str(r / 'esp'), app_conf=dict, _cmp=lambda a, b: (m.num(a) > m.num(b)) - (m.num(a) < m.num(b)),
            run=lambda c, check=True, **k: subprocess.run(c, check=check, capture_output=True, text=True), _recopier=lambda f, o, *a: shutil.copyfileobj(f, o),
            lire=lambda p, d=None: Path(p).read_text() if os.path.isfile(p) else d, os_release=lambda: {'IMAGE_VERSION': SOCLE},
            effacer_dossier=lambda d: shutil.rmtree(d, ignore_errors=True), etat_initramfs=lambda: {'produit': APP, 'appli_version': '0.9.0'})
        monkeypatch.setattr(m, 'socle_info', lambda: {'version': SOCLE, 'niveau': '1', 'noyau': f'6.12.0-{arch}', 'arch': ARCHS[arch][0]})
        return m, r
    return faire


@pytest.mark.parametrize('arch', ARCHS)
def test_une_appliance_prend_ses_fichiers_et_refuse_les_autres(chaine, appliance, arch):
    src = chaine.publier()
    m, r = appliance(arch)
    p = m._plan(str(src))
    assert p['cible'] == (SOCLE, '1.0.0') and [(e['couche'], e['vers']) for e in p['etapes']] == [('appli', '1.0.0')]
    _, u1, u2 = _uuids(arch, '1.0.0')
    for f in (f'{APP}_1.0.0_{u1}.appli.raw', f'{APP}_1.0.0_{u2}.appli-verity.raw'):
        assert Path(m._prendre(str(src), f, str(r), 1000)).read_text() == f'{f} {arch}'
    # ses fichiers remplacés par ceux de l'autre architecture, bien signés : refusés par leur contenu
    prefixe, autre = ARCHS[arch][2], next(x[2] for a, x in ARCHS.items() if a != arch)
    for n in (f'{APP}.paires', f'{APP}_1.0.0.manifeste'):
        for s in ('', '.sig'):
            shutil.copy(src / f'{prefixe}{n}{s}', r / f'garde{s}')
            shutil.copy(src / f'{autre}{n}{s}', src / f'{prefixe}{n}{s}')
        with pytest.raises(SocleErreur, match='architecture'):
            m._plan(str(src))
        for s in ('', '.sig'):
            shutil.copy(r / f'garde{s}', src / f'{prefixe}{n}{s}')
    # les siens absents : ceux de l'autre ne sont pas pris à leur place
    (src / f'{prefixe}{APP}.paires').unlink()
    with pytest.raises(SocleErreur, match='absente de la source'):
        m._plan(str(src))


@pytest.mark.parametrize('arch', ARCHS)
def test_signature_refuse_un_socle_d_une_autre_cle(chaine, arch):
    d, p = chaine.rel / f'x/socle/v{SOCLE}', ARCHS[arch][2]
    chaine.signer('appli', d / f'{p}SHA256SUMS', d / f'{p}SHA256SUMS.gpg')
    w, r = chaine.signature()
    assert r.returncode != 0 and not (w / 'appli' / arch / f'{APP}.paires').exists(), r.stdout + r.stderr


def test_publication_refuse_un_socle_signe_par_une_cle_jetable(chaine):
    """Mêmes fichiers, contrôlés par les vraies clés du dépôt."""
    def vraies(w):
        (w / 'packaging/socle').unlink()
        (w / 'packaging/socle').symlink_to(DOSSIER / 'socle')
    w, r = chaine.signature(prepare=vraies)
    assert (w / 'socle/amd64/SHA256SUMS.gpg').is_file() and r.returncode != 0, r.stdout + r.stderr
    assert not (w / 'appli/amd64' / f'{APP}.paires').exists()    # arrêté avant la liste des paires


def test_signature_refuse_des_architectures_echangees(chaine):
    def echanger(w):
        (w / 'appli/amd64').rename(w / 'appli/x')
        (w / 'appli/arm64').rename(w / 'appli/amd64')
        (w / 'appli/x').rename(w / 'appli/arm64')
    r = chaine.signature(prepare=echanger)[1]
    assert r.returncode != 0 and 'autre architecture' in r.stdout


def test_signatures_malgre_une_cle_reecrite_abimee(chaine, tmp_path):
    """gpg-agent réécrit la clé importée à sa première signature, parfois abîmée (« Corrupted protection ») : aucune étape n'en dépend."""
    faux = tmp_path / 'bin'
    faux.mkdir()
    (faux / 'gpg').write_text(f'''#!/bin/bash
{shutil.which('gpg')} "$@" || exit
case " $* " in *" --detach-sign "*) for k in "$GNUPGHOME"/private-keys-v1.d/*.key; do echo abimee > "$k"; echo >> {tmp_path}/abimees; done;; esac
''')
    (faux / 'gpg').chmod(0o755)
    chemin = f'{faux}:{chaine.court}/bin:{os.environ["PATH"]}'
    w, r = chaine.signature()
    assert r.returncode == 0, r.stdout + r.stderr
    r = chaine.jouer('signer', '--import', w, PATH=chemin)
    assert r.returncode == 0, r.stdout + r.stderr
    assert len((tmp_path / 'abimees').read_text().splitlines()) == 4          # deux architectures, manifeste et liste des paires
    assert chaine.reunion(w).returncode == 0
    r = chaine.jouer('brouillon', '--import', w, PATH=chemin)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize('arch', ARCHS)
def test_liste_des_paires_jamais_recommencee(chaine, arch):
    d = chaine.publier()
    r = chaine.signature('1.0.1', PANNE='1')[1]                     # GitHub en panne : arrêt, pas de liste neuve
    assert r.returncode != 0
    for s in ('', '.sig'):                                          # liste perdue d'une architecture, l'autre toujours là
        (d / f'{ARCHS[arch][2]}{APP}.paires{s}').unlink()
    r = chaine.signature('1.0.1')[1]
    assert r.returncode != 0 and 'absent des releases' in r.stdout


def test_plus_haute_serie_de_chaque_architecture(chaine):
    """Série reprise de la release qui a la plus haute, pas de la dernière ; un brouillon ne compte pas."""
    d1, d2 = chaine.publier('1.0.0'), chaine.publier('1.0.1')
    shutil.copytree(d1, d2.parent / 'v9.9.9')                       # rangée après, série 1
    shutil.copytree(d2, d2.parent / 'brouillon-2')
    w, r = chaine.signature('1.0.2')
    assert r.returncode == 0, r.stdout + r.stderr
    for a in ARCHS:
        assert 'SERIE=3\n' in (w / 'appli' / a / f'{APP}.paires').read_text()
    for f in d2.parent.glob('*/arm64_*'):                           # releases d'avant arm64 : sa liste commence, celle d'amd64 continue
        f.unlink()
    w, r = chaine.signature('1.0.2')
    assert r.returncode == 0, r.stdout + r.stderr
    assert ['SERIE=3\n' in (w / 'appli' / a / f'{APP}.paires').read_text() for a in ARCHS] == [True, False]


def _changer(chemin, texte):
    def f(w):
        p = w / chemin
        if texte is None:
            p.unlink()
        else:
            p.write_text(texte)
        if p.name not in ('PAIRE', 'couche.env') and p.parent.parent.name == 'livrables':
            paire = (p.parent / 'PAIRE').read_text()
            for n in ('SHA256SUMS', 'PAIRE'):
                (p.parent / n).unlink()
            (p.parent / 'SHA256SUMS').write_text(_sommes(p.parent, *sorted(x.name for x in p.parent.iterdir() if x.suffix != '.sha256')))
            (p.parent / 'PAIRE').write_text(paire)
    return f


@pytest.mark.parametrize('prepare,message', [
    (_changer(f'livrables/arm64/{APP}-setup.html', 'autre page'), 'deux fichiers différents du même nom'),
    (_changer(f'livrables/arm64/{APP}-1.0.0-usb-arm64.img.xz', None), 'release incomplète'),
    (_changer(f'livrables/amd64/{APP}-1.0.0.ova', None), 'release incomplète'),
    (_changer('livrables/arm64/PAIRE', f'{SOCLE}:0.9.0\n'), 'une autre paire'),
    (_changer('appli/arm64/couche.env', 'ARCH=amd64\n'), 'autre architecture'),
    (_changer(f'appli/arm64/{APP}.paires.sig', None), 'release incomplète'),
    (lambda w: (w / f'livrables/arm64/{APP}-1.0.0-usb-arm64.img.xz').write_text('modifié'), ''),
    (lambda w: (w / 'livrables/arm64/en-plus').write_text('x'), 'pas la liste exacte'),
])
def test_reunion_refusee(chaine, prepare, message):
    w, r = chaine.signature()
    assert r.returncode == 0 and chaine.jouer('signer', '--import', w).returncode == 0
    r = chaine.reunion(w, prepare=prepare)
    assert r.returncode != 0 and message in r.stdout, r.stdout + r.stderr
