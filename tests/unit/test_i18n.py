"""Interface en anglais (2026-12-20) : dictionnaire static/i18n/en.json complet pour les textes français des pages,
motifs valides, préférence de langue par utilisateur."""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient
from outils_admin import client, compte, connecte

from kstore.api import main

RACINE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EN = os.path.join(RACINE, 'kstore', 'api', 'static', 'i18n', 'en.json')


def test_dictionnaire_valide():
    d = json.load(open(EN, encoding='utf-8'))
    assert len(d['exact']) > 1000
    for src, out in d['patterns']:
        assert not src.startswith('^') and not src.endswith('$'), src
        assert '(?P<' not in src and '(?<' not in src, src   # syntaxe commune JS / Python
        n = re.compile(src).groups
        for g in re.findall(r'\{(\d+)\}', out):
            assert 1 <= int(g) <= n, (src, out)
    for k, v in d['exact'].items():
        assert k == k.strip() and v, k


def test_aucun_texte_francais_non_traduit():
    r = subprocess.run([sys.executable, os.path.join(RACINE, 'tools', 'i18n-check.py')], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[:3000]


def _outil():
    spec = importlib.util.spec_from_file_location('i18n_check', os.path.join(RACINE, 'tools', 'i18n-check.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# phrases vues en français dans l'interface anglaise de la 1.9.14 (instance de démonstration) : assemblées par une page,
# venues du moteur, ou libellés qui préremplissent le motif du journal d'audit
@pytest.mark.parametrize('fr, en', [
    ('RAID 5 · 4 disks + 1 de secours', 'RAID 5 · 4 disks + 1 spare'),
    ('RAID · r5-data (secours)', 'RAID · r5-data (spare)'),
    ('Vérification RAID', 'RAID check'),
    ('Vérification RAID · r5-data', 'RAID check · r5-data'),
    ('kstore-ha démarré : nœud kstore-01b, pair kstore-01a', 'kstore-ha started: node kstore-01b, peer kstore-01a'),
    ('kstore-ha démarré : nœud kstore-01b, pair kstore-01a (203.0.113.20 / 198.51.100.20)',
     'kstore-ha started: node kstore-01b, peer kstore-01a (203.0.113.20 / 198.51.100.20)'),
    ('politique quotidien', 'policy quotidien'),
    ('groupe · Contrôle total', 'group · Full control'),
])
def test_textes_assembles_et_du_moteur_en_anglais(fr, en):
    assert _outil().Traducteur().t(fr) == en


def test_controle_voit_les_phrases_assemblees():
    """Le contrôle d'avant (morceaux pris un à un) laissait passer ces textes : un motif vague les « couvrait »."""
    m = _outil()
    tr = m.Traducteur()

    def restes(js):
        a = m.arbre(m.jetons(js))[0]
        ctx = m.contexte(a)
        return {x for e in m.expressions(a) for x in m.valeurs(e, ctx, tr) if tr.reste(x)}
    assert restes("f('RAID ' + x.level + (n ? ' + ' + n + ' zorglub secours' : ''))") == {'RAID § + § zorglub secours'}
    assert restes("const L = { a: 'Vérification zorglub' }; f(L[x] + ' · ' + nom)") == {'Vérification zorglub', 'Vérification zorglub · §'}
    assert restes('f(`${x} : panne du témoin zorglub`)') == {'§ : panne du témoin zorglub'}
    assert restes("f({ icon: 'panne du témoin' }, K.t('Fermer'), 'Annuler')") == set()
    pre = lambda js: [x for e in m.preremplis(m.arbre(m.jetons(js))[0]) for x in m.valeurs(e, {'tables': {}, 'fonctions': {}}, tr)]    # noqa: E731
    assert pre("K.input({ value: 'nouvelle politique', max: 2 })") == ['nouvelle politique']
    assert pre("K.input({ value: K.t('nouvelle politique') })") == ['§']


def test_controle_voit_les_textes_du_moteur():
    m = _outil()
    tr = m.Traducteur()
    vus = {x for _, x in m.phrases_py(tr)}
    assert 'kstore-ha démarré : nœud §, pair § (§ / §)' in vus and 'vérification RAID' in vus
    assert tr.reste('Vérification zorglub du RAID §') and not tr.reste('Vérification RAID')


def test_motif_prerempli_dans_la_langue_de_l_interface():
    """K.h ne traduit pas la valeur d'un champ : le motif prérempli de l'aperçu du plan passe par K.motif (K.t)."""
    js = open(os.path.join(RACINE, 'kstore', 'api', 'static', 'app.js'), encoding='utf-8').read()
    assert 'K.input({ value: K.motif(opts.reason), maxlength: 200 })' in js
    corps = re.search(r'(?m)^K\.motif = (.+);$', js).group(1)
    assert 'K.t(x)' in corps and not re.search(r'reason: opts\.reason|reason: K\.draft\.changes\.map\(\(c\) => c\.label\)\.join', js)


@pytest.mark.skipif(not shutil.which('node'), reason='node absent')
def test_traduction_du_navigateur_identique_au_controle():
    """K.t et K.motif d'app.js, exécutés par node, donnent le même anglais que le contrôle."""
    js = open(os.path.join(RACINE, 'kstore', 'api', 'static', 'app.js'), encoding='utf-8').read()
    bloc = js[js.index('function traduit('):js.index('/* ================================================================== DOM */')]
    motif = re.search(r'(?m)^K\.motif = .+$', js).group(0)
    textes = ['RAID 5 · 4 disks + 1 de secours', 'Vérification RAID', 'groupe · Lecture', 'Passerelle S3 compatible',
              'kstore-ha démarré : nœud a, pair b (192.0.2.1 / 192.0.2.2)']
    prog = f"""const fs = require('fs'); const K = {{ lang: 'en' }}; const CACHE = new Map();
const lire = (n) => JSON.parse(fs.readFileSync({json.dumps(os.path.dirname(EN))} + '/' + n));
const d = lire('en.json'), s = lire('en-socle.json'); const DICO = Object.assign({{}}, s.exact, d.exact);
const fixe = ([src]) => src.replace(/\\((?:[^()\\\\]|\\\\.|\\[(?:\\\\.|[^\\]])*\\])*\\)[?*+]?/g, '').replace(/\\\\(.)/g, '$1').length;
const MOTIFS = [...d.patterns, ...s.patterns].map((p) => [fixe(p), p]).sort((a, b) => b[0] - a[0]).map(([, [src, out]]) => [new RegExp('^(?:' + src + ')$'), out]);
{bloc}
{motif}
console.log(JSON.stringify([{json.dumps(textes)}.map((x) => K.t(x)), K.motif(['suppression politique p1', 'cache SSD de v1']), K.motif()]));"""
    r = subprocess.run(['node', '-e', prog], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-2000:]
    vus, motif_en, vide = json.loads(r.stdout)
    tr = _outil().Traducteur()
    assert vus == [tr.t(x) or x for x in textes]
    assert motif_en == 'delete policy p1 ; SSD cache of v1' and vide == ''


def test_motifs_sur_phrases_construites():
    m = _outil()
    d = json.load(open(EN, encoding='utf-8'))
    motifs = [(re.compile(s), o) for s, o in d['patterns']]

    def t(s, prof=0):
        if s in d['exact']:
            return d['exact'][s]
        for rx, o in motifs:
            x = rx.fullmatch(s)
            if x and prof < 4:
                return re.sub(r'\{(\d+)\}', lambda g: t(x.group(int(g.group(1))).strip(), prof + 1) if x.group(int(g.group(1))) else '', o)
        return s
    assert t('Erreur : Le nom saisi ne correspond pas.') == 'Error: The name entered does not match.'
    assert t('Ajouté aux changements en attente : vol1.') == 'Added to pending changes: vol1.'


def test_langue_choisie_dans_le_navigateur(base_vide):
    """La langue ne se règle plus sur le serveur : ancienne route absente, réponses dans la langue demandée par le navigateur."""
    compte()
    c = connecte()
    assert c.put('/api/me/lang', json={'lang': 'en'}).status_code == 404
    t = {lang: client().get('/api/v1/me', headers={'Accept-Language': lang}).json()['detail'] for lang in ('fr', 'en')}
    assert t['fr'] != t['en'] and t['fr'] == 'Non authentifié.'


def test_a_propos_sans_session():
    # 1.7.5 : page À propos accessible sans session (socle-administration-applis § 3.3) ; sans session, ni la source
    # des mises à jour (adresse éventuellement interne) ni la dernière vérification
    c = TestClient(main.app)
    r = c.get('/api/about')
    assert r.status_code == 200
    a = r.json()
    assert a['session'] is False and a['license'] == 'AGPL-3.0-or-later'
    assert a['repository'] == 'https://github.com/komavil/kstore'
    assert 'update_source' not in a and 'last_check' not in a
    assert a['source_archive'].endswith('.tar.gz')


def test_messages_du_socle_en_anglais():
    """Dictionnaire du socle (static/i18n/en-socle.json) à jour, et chaque message du socle rendu en anglais comme le fait
    son propre catalogue, avec l'ordre des motifs de l'interface (app.js, K.chargerTextes)."""
    r = subprocess.run([sys.executable, os.path.join(RACINE, 'tools', 'i18n-socle.py'), '--check'])
    assert r.returncode == 0, 'relancer tools/i18n-socle.py'
    spec = importlib.util.spec_from_file_location('socle_messages_t', os.path.join(
        RACINE, 'packaging', 'socle-immuable', 'bin', 'socle_messages.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    d = json.load(open(EN, encoding='utf-8'))
    s = json.load(open(EN.replace('en.json', 'en-socle.json'), encoding='utf-8'))
    exact = {**s['exact'], **d['exact']}
    app = open(os.path.join(RACINE, 'kstore', 'api', 'static', 'app.js'), encoding='utf-8').read()
    assert '.sort((a, b) => b[0] - a[0])' in app[app.index('K.chargerTextes = async'):app.index('function traduit(')]

    def fixe(src):
        return len(re.sub(r'\\(.)', r'\1', re.sub(r'\((?:[^()\\]|\\.|\[(?:\\.|[^\]])*\])*\)[?*+]?', '', src)))
    motifs = [(re.compile(a), b) for a, b in sorted([*d['patterns'], *s['patterns']], key=lambda p: -fixe(p[0]))]

    def t(x, prof=0):
        if x in exact:
            return exact[x]
        if prof > 3 or not re.search('[A-Za-zÀ-ÿ]', x):
            return None
        for rx, out in motifs:
            g = rx.fullmatch(x)
            if g:
                def groupe(k):
                    v = g.group(int(k[1])) or ''
                    y = t(v.strip(), prof + 1)
                    return v if y is None else v.replace(v.strip(), y)
                return re.sub(r'\{(\d+)\}', groupe, out)
        return None
    # phrase déjà traduite par kstore, avec d'autres mots : gardée
    propres = [re.compile(a) for a, _ in d['patterns'] if fixe(a) > 6]
    ecarts = []
    for fr, _ in m.CATALOGUE:
        i = iter(range(100, 199))
        x = re.sub(r'\{\}', lambda _: str(next(i)), fr)
        if t(x) != m.en(x) and x not in d['exact'] and not any(r.fullmatch(x) for r in propres):
            ecarts.append((x, t(x), m.en(x)))
    assert not ecarts, ecarts
    # un motif vague ne masque pas une phrase propre à kstore
    assert t('Membre perdu : x') == 'Lost member: x'
    assert t('configuration réseau invalide : x') == 'invalid network configuration: x'


def test_mots_seuls_de_l_apercu_du_plan():
    """« existante → … » : un mot seul posé par une étape du plan est relevé, comme les phrases."""
    m = _outil()
    tr = m.Traducteur()
    vus = {x for _, x in m.phrases_py(tr)}
    assert 'existante' in vus and tr.t('existante') != 'existante'
    assert tr.t('projets · hourly  · garder 24') == 'projets · hourly  · keep 24'


@pytest.mark.skipif(not shutil.which('node'), reason='node absent')
def test_objet_du_journal_d_audit_en_anglais():
    """Objet écrit par kstore dans le journal d'audit (« révision 1 ») : en anglais dans l'interface anglaise ; l'objet d'une autre
    action est un nom saisi, affiché tel quel."""
    js = open(os.path.join(RACINE, 'kstore', 'api', 'static', 'app.js'), encoding='utf-8').read()
    table = re.search(r'(?s)    audit: (\{.+?\n?.+?\}),\n  \};', js).group(1)
    tr = _outil().Traducteur()
    textes = ['révision 1', 'accepté', 'désactivée']
    dico = {x: tr.t(x) or x for x in textes}
    prog = f"""const D = {json.dumps(dico)}; const K = {{ t: (x) => D[x] || x }}; const A = {table};
console.log(JSON.stringify([A['storage.revision']('révision 1'), A.apply('révision 1'), A['repl.appairage']('accepté'),
  A['vsphere.integration']('désactivée'), Object.keys(A).length]));"""
    r = subprocess.run(['node', '-e', prog], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-2000:]
    assert json.loads(r.stdout) == ['revision 1', 'revision 1', 'accepted', 'disabled', 4]
