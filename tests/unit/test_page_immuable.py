# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page « Système immuable » (static/pages/immuable.js) rendue hors navigateur par node, avec le vrai app.js, le vrai
dictionnaire anglais et un état simulé de GET /api/socle : les deux images signées, socle et kstore (versions, bascule
de la bonne image, refus, socle seul, attente, fenêtre de support), étapes d'une mise à jour, fichiers à envoyer, état
sans deux_images, installation classique. Page Haute disponibilité : retour proposé sur la bonne image. Les textes venus
du système (refus d'une image, erreur) doivent sortir échappés, jamais comme du HTML."""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import kstore  # noqa: F401  (place la copie figée _vendor en tête du chemin)
import ksocle
import pytest

STATIC = Path(__file__).resolve().parents[2] / 'kstore' / 'api' / 'static'
NOYAU = '6.12.74+deb13-amd64'
ETAT = {
    'actif': True, 'version': '0.0.2', 'secours': False, 'roothash': 'a' * 64, 'disque': 'sda', 'verification_demarrage_s': 4,
    'entrees': [{'fichier': 'socle_0.0.2.efi', 'version': '0.0.2', 'etat': 'saine', 'demarree': True, 'secours': False}],
    'emplacements': [{'partition': '/dev/sda2', 'version': '0.0.2', 'taille': 1 << 30, 'en_service': True},
                     {'partition': '/dev/sda4', 'version': '0.0.1', 'taille': 1 << 30, 'en_service': False}],
    'integrite': None, 'maintenance': {}, 'reglages': {}, 'demarrage': None, 'maj': {},
    'config': {'n': 3, 'refusees': []}, 'conf': {'partition': '/dev/sda10'},
    'donnees': {'partition': '/dev/sdb1', 'lie': 'uuid', 'jeton': True, 'refuse': None},
    'deux_images': {
        'images': [
            {'couche': 'socle', 'nom': 'socle', 'version': '0.0.2', 'roothash': 'a' * 64, 'partition': '/dev/sda2', 'niveau': '1',
             'noyau': NOYAU, 'verification_s': 4, 'essai': False, 'autre_version': '0.0.1'},
            {'couche': 'appli', 'nom': 'kstore', 'version': '2.0.0', 'ksocle': '0.6.0', 'roothash': 'b' * 64,
             'partition': '/dev/sda6', 'verification_s': 2, 'origine': 'actif', 'actif': '2.0.0', 'essai': None,
             'autre_version': '1.9.9', 'refus': None, 'refus_demarrage': None,
             'emplacements': [{'partition': '/dev/sda6', 'version': '2.0.0', 'vide': False, 'en_service': True},
                              {'partition': '/dev/sda8', 'version': '1.9.9', 'vide': False, 'en_service': False}],
             'socle_min': '0.0.1', 'socle_max': '0.0.9', 'noyaux': [NOYAU], 'repris': []}],
        'socle_seul': False, 'produit': 'kstore', 'paire': '0.0.2:2.0.0', 'paire_valide': True, 'support': 'courante',
        'paires': {'serie': 3, 'courante': '0.0.2:2.0.0', 'liste': ['0.0.1:1.9.9', '0.0.2:2.0.0']},
        'en_attente': [], 'compatibilite': {'ok': True, 'detail': 'conforme'}, 'regeneration_s': 1}}
# noyau changé : l'image de kstore passe avant celle du socle (ordre donné par l'API)
ETAPES = [{'couche': 'appli', 'nom': 'kstore', 'de': '2.0.0', 'vers': '2.1.0', 'paire': '0.0.2:2.1.0', 'valide_au_banc': True},
          {'couche': 'socle', 'nom': 'socle', 'de': '0.0.2', 'vers': '0.0.3', 'paire': '0.0.3:2.1.0', 'valide_au_banc': True}]
PLAN = {'courante': '0.0.2:2.0.0', 'cible': '0.0.3:2.1.0', 'nouvelle': '0.0.3:2.1.0', 'etapes': ETAPES, 'erreur': None,
        'chemin': '2 étapes, 2 redémarrages', 'support': 'precedente', 'en_attente': []}
ENVOI = '/var/lib/kstore/socle-maj'

HARNAIS = r"""
const fs = require('fs'), path = require('path');
const [dossier, sc] = [process.argv[1], JSON.parse(process.argv[2])];
// DOM réduit à ce que K.h et les pages emploient ; le rendu passe par outerHTML, qui échappe textes et attributs
const ech = (v) => String(v).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
class Node {
  constructor() { this.enfants = []; this.parent = null; }
  append(...l) { for (const x of l) { const n = x instanceof Node ? x : new Texte(String(x)); n.remove(); n.parent = this; this.enfants.push(n); } }
  remove() { if (this.parent) { this.parent.enfants = this.parent.enfants.filter((x) => x !== this); this.parent = null; } }
  removeChild(x) { x.remove(); return x; }
  get firstChild() { return this.enfants[0] || null; }
  get textContent() { return this.enfants.map((x) => x.textContent).join(''); }
  set textContent(v) { this.enfants = []; if (v !== '') this.append(String(v)); }
  tous() { return this.enfants.flatMap((x) => [x, ...x.tous()]); }
}
class Texte extends Node { constructor(t) { super(); this.t = t; } get textContent() { return this.t; } get outerHTML() { return ech(this.t); } }
class Element extends Node {
  constructor(tag) { super(); this.tag = tag; this.attrs = {}; this.dataset = {}; this.ecoute = {}; this.value = ''; this.files = []; this.className = '';
    this.style = { setProperty() {} }; this.classList = { add() {}, remove() {}, toggle() {}, contains: () => false }; }
  setAttribute(k, v) { this.attrs[k] = String(v); if (k === 'disabled') this.disabled = true; }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  addEventListener(k, fn) { this.ecoute[k] = fn; }
  removeEventListener() {} focus() {} scrollIntoView() {}
  querySelector() { return null; } querySelectorAll() { return []; }
  set innerHTML(v) { this.enfants = []; this.brut = String(v); }
  get type() { return this.attrs.type || ''; }
  get outerHTML() {
    const a = { ...(this.className ? { class: this.className } : {}), ...this.attrs };
    for (const [k, v] of Object.entries(this.dataset)) a['data-' + k] = v;
    return `<${this.tag}${Object.entries(a).map(([k, v]) => ` ${k}="${ech(v)}"`).join('')}>${this.brut || ''}${this.enfants.map((x) => x.outerHTML).join('')}</${this.tag}>`;
  }
}
global.window = global; global.Node = Node;
const memoire = { getItem: () => null, setItem() {}, removeItem() {} };
global.localStorage = memoire; global.sessionStorage = memoire;
Object.defineProperty(global, 'navigator', { value: { language: 'fr' }, configurable: true });
global.location = { hash: '#/immuable' };
global.addEventListener = () => {};
global.scrollTo = () => {}; global.requestAnimationFrame = () => {};
global.document = { body: new Element('body'), documentElement: Object.assign(new Element('html'), { lang: sc.langue || 'fr' }), createElement: (t) => new Element(t), createElementNS: (_, t) => new Element(t),
  createTextNode: (t) => new Texte(t), addEventListener() {}, removeEventListener() {}, getElementById: () => null, querySelector: () => null, querySelectorAll: () => [] };
const appels = [];
let majLancee = false;
const reponses = { 'GET /api/socle': () => (majLancee ? { ...sc.etat, maj: { etat: 'inactive', resultat: 'success' } } : sc.etat), 'GET /api/ha': () => ({ agent: sc.ha || null }),
  'POST /api/socle/maj/verifier': () => sc.verif, 'POST /api/socle/maj': () => { majLancee = true; return {}; }, 'POST /api/socle/basculer': () => ({}),
  'POST /api/socle/attester': () => sc.attestation, 'POST /api/socle/maj/envoi': () => ({ source: '/var/lib/kstore/socle-maj', fichiers: [] }) };
global.FormData = class { constructor() { this.noms = []; } append(_, f, n) { this.noms.push(n); } };
global.fetch = async (url, o = {}) => {
  const dico = /^\/static\/i18n\/(en|en-socle)\.json/.exec(url);
  if (dico) return { json: async () => JSON.parse(fs.readFileSync(path.join(dossier, 'i18n', dico[1] + '.json'), 'utf8')) };
  const cle = `${o.method || 'GET'} ${url}`;
  if ((o.method || 'GET') !== 'GET') appels.push([o.method, url, o.body instanceof FormData ? o.body.noms : JSON.parse(o.body)]);
  if (!(cle in reponses)) throw new Error('route inattendue : ' + cle);
  return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => JSON.parse(JSON.stringify(reponses[cle]() ?? null)) };
};
const script = (f) => (0, eval)(fs.readFileSync(path.join(dossier, f), 'utf8').replace(/^const K = /m, 'var K = ').replace(/^'use strict';$/m, ''));
// noyau commun (langue, appels à l'API) : les vrais fichiers de ksocle ; le rôle vient de la coquille
const commun = (f) => (0, eval)(fs.readFileSync(path.join(process.argv[3], f), 'utf8').replace(/^'use strict';$/m, '').replace(/^(?:const|let) /gm, 'var ').replace(/^class (\w+)/gm, 'var $1 = class $1'));
document.body.dataset.appli = 'kstore';
commun('langue.js'); commun('noyau.js');
global.SOCLE_MENU = [{ route: 'updates' }]; global.SOCLE_ECRANS = {}; global.ICA = {}; global.MutationObserver = class { observe() {} };
commun('../appliance/immuable.js');
global.aLeRole = (r) => ({ reader: 0, operator: 1, admin: 2 })[(sc.role || 'admin')] >= ({ reader: 0, operator: 1, admin: 2 })[r];
script('app.js');
script('pages/immuable.js');
// écran commun de mise en service (ksocle, voies.js) : éprouvé dans ksocle, remplacé ici ; seul son branchement compte
let alertesVoies = null, fabriques = 0, commun1 = null;
global.panneauVoies = () => { fabriques++; return { el: K.h('div', { dataset: { voies: 'ksocle' } }), enCours: () => false, alertes: (a) => { alertesVoies = a; } }; };
K.ecranCommun = (f) => (commun1 = commun1 || f({ intervalle() {} }));
K.me = { role: sc.role || 'admin', source: 'local', socle: true };
K.setup.hostname = 'kstore-01a';
K.refresh = () => {};
const pause = () => new Promise((r) => setTimeout(r, 20));
(async () => {
  if (LANGUE === 'en') await K.chargerTextes();
  const confirmations = [];
  K.confirmDanger = (titre, message, nom, onok, opts = {}) => { const n = K.h('div', {}, message); confirmations.push({ titre, message: n.outerHTML, nom }); return onok(nom, opts.root ? { totp: 'mot-de-passe' } : '123456'); };
  let page = K.h('div');
  const rendre = async () => { page = K.h('div'); await K.pages.immuable.render(page); };
  await rendre();
  for (const pas of sc.pas || []) {
    if (pas.etat) { Object.assign(sc.etat, pas.etat); await rendre(); continue; }
    if (pas.maj_kstore) { await K.socleMajImage(); await pause(); continue; }
    if (pas.fichiers) { page.tous().find((x) => x.tag === 'input' && x.attrs.type === 'file').files = pas.fichiers.map((name) => ({ name })); continue; }
    const b = page.tous().find((x) => x.tag === 'button' && x.outerHTML.includes(pas.clic));
    if (!b) throw new Error('bouton introuvable : ' + pas.clic);
    if (b.disabled) throw new Error('bouton inactif : ' + pas.clic);
    await b.ecoute.click({ currentTarget: b });
    await pause();
  }
  const reste = document.body.outerHTML;
  process.stdout.write(JSON.stringify({ page: page.outerHTML, reste, appels, confirmations, alertesVoies, fabriques }));
  process.exit(0);
})().catch((ex) => { console.error(ex); process.exit(1); });
"""


def jouer(*pas, langue='fr', etat=None, **sc) -> dict:
    if not shutil.which('node'):
        pytest.skip('node absent')
    sc = {'langue': langue, 'etat': etat or etat_avec(), 'verif': PLAN, 'pas': list(pas), **sc}
    r = subprocess.run(['node', '-e', HARNAIS, str(STATIC), json.dumps(sc), os.path.join(ksocle.chemin_web(), 'socle')], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout)


def etat_avec(deux=None, socle=None, appli=None, **modif) -> dict:
    """ETAT modifié : clés de premier niveau, puis deux_images et chacune de ses deux images."""
    etat = json.loads(json.dumps(ETAT))
    etat.update(modif)
    d = etat['deux_images']
    d.update(deux or {})
    d['images'][0].update(socle or {})
    d['images'][1].update(appli or {})
    return etat


def rendre(langue='fr', **modif) -> str:
    return jouer(langue=langue, etat=etat_avec(**modif))['page']


def rangees(h: str) -> list[str]:
    """Lignes Socle et kstore du premier tableau."""
    return re.findall(r'<tr>.*?</tr>', h[h.index('<tbody>'):h.index('</tbody>')], re.S)


def bouton(h: str, marque: str) -> str:
    return next(b for b in re.findall(r'<button[^>]*>.*?</button>', h, re.S) if marque in b)


RECHERCHE = {'clic': 'Rechercher sur GitHub'}


def test_deux_lignes_socle_et_kstore():
    h = rendre()
    socle, appli = rangees(h)
    assert '<b>Socle</b>' in socle and '0.0.2' in socle and f'Noyau {NOYAU}' in socle and 'ksocle' not in socle
    assert '<b>kstore</b>' in appli and '2.0.0' in appli and 'ksocle 0.6.0' in appli
    assert 'Socle accepté : de 0.0.1 à 0.0.9' in appli and f'Noyaux acceptés : {NOYAU}' in appli
    assert all('vérifiée au démarrage' in x and 'Redémarrer sur la version' in x for x in (socle, appli))
    assert 'note-danger' not in h and 'note-warn' not in h
    assert 'la bascule vaut pour un seul démarrage' in h and 'reste en service après un démarrage sain' in h
    assert 'Emplacements de kstore' in h and 'sda8' in h
    en = rendre('en')
    socle, appli = rangees(en)
    assert '<b>Base</b>' in socle and f'Kernel {NOYAU}' in socle and 'Accepted base: 0.0.1 to 0.0.9' in appli
    assert 'verified at boot' in socle and 'Reboot on version 1.9.9…' in appli and 'Running pair' in en


@pytest.mark.parametrize('couche,version,nom', [('socle', '0.0.1', 'Socle'), ('appli', '1.9.9', 'kstore')])
def test_bascule_envoie_la_bonne_couche(couche, version, nom):
    r = jouer({'clic': f'data-bascule="{couche}"'})
    assert r['appels'] == [['POST', '/api/socle/basculer', {'couche': couche, 'version': version, 'confirm': 'kstore-01a', 'totp': 'mot-de-passe'}]]
    assert r['confirmations'][0]['titre'] == f'{nom} : redémarrer sur la version {version}'
    assert ('pour un seul démarrage' in r['confirmations'][0]['message']) == (couche == 'socle')


def test_lecteur_sans_action():
    h = jouer(role='reader')['page']
    assert 'data-bascule' not in h and 'Rechercher' not in h and len(rangees(h)) == 2


def test_etapes_dans_l_ordre_de_l_api_et_premiere_seulement():
    r = jouer(RECHERCHE)
    h = r['page']
    assert 'Mise à jour en 2 étape(s)' in h
    assert [x for x in re.findall(r'<li>(.*?)</li>', h) if '→' in x] == ['kstore 2.0.0 → 2.1.0, redémarrage', 'Socle 0.0.2 → 0.0.3, redémarrage']
    assert h.count('data-etape=') == 1 and "Installer l'étape 1 : kstore 2.1.0…" in h
    assert 'Seule la première étape est installée. Rien ne redémarre tout seul' in h
    assert "l'image de kstore passe avant celle du socle" in h
    assert r['appels'] == [['POST', '/api/socle/maj/verifier', {}]]
    en = jouer({'clic': 'Check on GitHub'}, langue='en')['page']
    assert [x for x in re.findall(r'<li>(.*?)</li>', en) if '→' in x] == ['kstore 2.0.0 → 2.1.0, reboot', 'Base 0.0.2 → 0.0.3, reboot']
    assert 'Install step 1: kstore 2.1.0…' in en and 'Nothing reboots on its own' in en


def test_installer_la_premiere_etape():
    r = jouer(RECHERCHE, {'clic': 'data-etape'})
    assert r['appels'][1] == ['POST', '/api/socle/maj', {'couche': 'appli', 'confirm': 'kstore-01a', 'totp': '123456'}]
    assert r['confirmations'][0]['titre'] == 'Installer kstore 2.1.0' and 'Socle 0.0.2 → 0.0.3' in r['confirmations'][0]['message']
    assert 'Image écrite, en attente de redémarrage. Rien ne redémarre tout seul' in r['reste']
    r = jouer(RECHERCHE, {'clic': 'data-etape'}, verif={**PLAN, 'etapes': ETAPES[1:]})
    assert r['appels'][1][2]['couche'] == 'socle'
    # bouton « Mettre à jour kstore » de la page Mises à jour : même première étape
    r = jouer({'maj_kstore': 1})
    assert [a[1] for a in r['appels']] == ['/api/socle/maj/verifier', '/api/socle/maj'] and r['appels'][1][2]['couche'] == 'appli'
    r = jouer({'maj_kstore': 1}, verif={**PLAN, 'en_attente': ['kstore 2.1.0']})
    assert len(r['appels']) == 1 and 'Une seule image à la fois' in r['reste']


def test_haute_disponibilite_avertie_avant_l_installation():
    ha = {'enabled': True, 'role': 'active', 'maintenance': False, 'drbd': {'disk': 'UpToDate', 'peer_disk': 'Inconsistent'}}
    m = jouer(RECHERCHE, {'clic': 'data-etape'}, ha=ha)['confirmations'][0]['message']
    assert 'mettre à jour un seul nœud à la fois' in m and 'Ce nœud est ACTIF' in m and 'Réplication pas à jour' in m


def test_etapes_gardees_au_rafraichissement_oubliees_apres_redemarrage():
    assert 'data-etape' in jouer(RECHERCHE, {'etat': {'version': '0.0.2'}})['page']
    apres = etat_avec(deux={'paire': '0.0.2:2.1.0'})['deux_images']
    assert 'data-etape' not in jouer(RECHERCHE, {'etat': {'deux_images': apres}})['page']


def test_recherche_a_jour_ou_en_echec():
    vide = {**PLAN, 'etapes': [], 'nouvelle': None}
    h = jouer(RECHERCHE, verif=vide)['page']
    assert 'À jour : aucune image à installer.' in h and 'data-etape' not in h
    assert 'Up to date' in jouer({'clic': 'Check on GitHub'}, langue='en', verif=vide)['page']
    h = jouer(RECHERCHE, verif={**vide, 'erreur': 'liste absente <script>x</script>'})['page']
    assert 'Recherche impossible : liste absente &lt;script&gt;' in h and '<script' not in h and 'À jour :' not in h


def test_fichiers_a_envoyer():
    for h in (rendre(), rendre('en')):
        assert 'SHA256SUMS, SHA256SUMS.gpg, socle_*.root.raw, socle_*.verity.raw, socle_*.efi' in h
        assert 'kstore_*.appli.raw, kstore_*.appli-verity.raw, kstore_*.manifeste, kstore_*.manifeste.sig' in h
        assert 'kstore.paires, kstore.paires.sig' in h
    # kstore seule : aucun SHA256SUMS demandé ; la source de l'envoi suit jusqu'à l'installation
    noms = ['kstore.paires', 'kstore.paires.sig', 'kstore_2.1.0.appli.raw', 'kstore_2.1.0.appli-verity.raw',
            'kstore_2.1.0.manifeste', 'kstore_2.1.0.manifeste.sig']
    r = jouer({'fichiers': noms}, {'clic': 'Envoyer et rechercher'}, {'clic': 'data-etape'})
    assert r['appels'][:2] == [['POST', '/api/socle/maj/envoi', noms], ['POST', '/api/socle/maj/verifier', {'source': ENVOI}]]
    assert r['appels'][2][2]['source'] == ENVOI and r['appels'][2][2]['couche'] == 'appli'
    r = jouer({'fichiers': [f'f{n}' for n in range(17)]}, {'clic': 'Envoyer et rechercher'})
    assert r['appels'] == [] and '16 fichiers au plus par envoi.' in r['reste']
    # deuxième étape après le redémarrage : fichiers déjà sur la machine
    assert jouer({'clic': 'Rechercher dans les fichiers'})['appels'] == [['POST', '/api/socle/maj/verifier', {'source': ENVOI}]]


def test_image_de_kstore_refusee_texte_jamais_html():
    raison = 'kstore 2.1.0 : signature refusée <script>alert(1)</script>'
    h = rendre(appli={'refus': '2026-12-29T08:00:00Z ' + raison, 'refus_demarrage': raison})
    assert '<script' not in h and '&lt;script&gt;alert(1)&lt;/script&gt;' in h
    assert 'Image de kstore refusée au démarrage : kstore 2.1.0 : signature refusée' in h and 'note-danger' in h
    assert 'La version 2.0.0 de kstore est en service.' in h and 'version refusée' in rangees(h)[1]
    en = rendre('en', appli={'refus_demarrage': raison})
    assert 'kstore image rejected at boot: kstore 2.1.0' in en and '<script' not in en
    # refus d'un démarrage précédent : dans la ligne de kstore, sans alerte en haut de page
    ancien = {'refus': '2026-12-28T08:00:00Z kstore 2.1.0 : démarrage non sain à chaque essai'}
    h = rendre(appli=ancien)
    assert 'note-danger' not in h and 'démarrage non sain à chaque essai' in rangees(h)[1]
    assert 'kstore 2.1.0: unhealthy boot at every attempt' in rangees(rendre('en', appli=ancien))[1]


def test_socle_seul():
    modif = {'deux': {'socle_seul': True, 'support': 'inconnue', 'compatibilite': {'ok': False, 'detail': 'socle seul'}},
             'appli': {'version': None, 'ksocle': None, 'socle_min': None, 'socle_max': None, 'noyaux': [],
                       'refus_demarrage': 'kstore 2.0.0 : image absente'}}
    h = rendre(**modif)
    assert 'Démarrage sur le socle seul' in h and "Aucune image de kstore n'est en service." in h
    assert 'non chargée' in rangees(h)[1] and 'vérifiée au démarrage' not in rangees(h)[1]
    assert 'non conforme' in h and 'disabled' in bouton(h, 'data-bascule="socle"')
    assert 'Started on the base only' in rendre('en', **modif)
    assert 'disabled' in bouton(jouer(RECHERCHE, etat=etat_avec(**modif))['page'], 'data-etape')


def test_image_en_attente_de_redemarrage_ou_de_validation():
    redem = {'deux': {'en_attente': ['kstore 2.1.0']},
             'appli': {'essai': {'version': '2.1.0', 'restants': 2}, 'autre_version': '2.1.0'}}
    h = rendre(**redem)
    assert 'kstore 2.1.0 : image en attente de redémarrage.' in h and 'Aucune autre mise à jour ni bascule' in h
    assert 'à essayer au redémarrage' in rangees(h)[1] and 'essai à confirmer' not in h
    assert all('disabled' in bouton(h, f'data-bascule="{c}"') for c in ('socle', 'appli'))
    assert 'Redémarrer maintenant (nettoyage)…' in bouton(h, 'nettoyage')
    assert 'kstore 2.1.0: image waiting for a reboot.' in rendre('en', **redem)
    assert 'disabled' in bouton(jouer(RECHERCHE, verif={**PLAN, 'en_attente': ['kstore 2.1.0']})['page'], 'data-etape')
    h = rendre(deux={'en_attente': ['kstore 2.0.0']}, appli={'essai': {'version': '2.0.0', 'restants': 1}})
    assert "kstore 2.0.0 : image à l'essai, en attente de validation." in h and 'essai à confirmer' in rangees(h)[1]
    h = rendre(deux={'en_attente': ['socle 0.0.2']}, socle={'essai': True})
    assert "Socle 0.0.2 : image à l'essai" in h and 'essai à confirmer' in rangees(h)[0]


def test_autre_emplacement_vide_ou_en_echec():
    vide = [{'partition': '/dev/sda8', 'version': None, 'vide': True, 'en_service': False}]
    appli = rangees(rendre(appli={'autre_version': None, 'emplacements': vide}))[1]
    assert 'libre' in appli and '<button' not in appli
    etat = etat_avec(socle={'autre_version': None})
    etat['emplacements'][1]['version'] = '0.0.3'
    socle = rangees(jouer(etat=etat)['page'])[0]
    assert '0.0.3' in socle and 'démarrage en échec' in socle and '<button' not in socle


@pytest.mark.parametrize('support,ton,fr,en', [
    ('courante', 'ok', 'courante', 'current'), ('precedente', 'ok', 'précédente', 'previous'),
    ('ancienne', 'warn', 'ancienne, à mettre à jour', 'old, update required'), ('inconnue', 'warn', 'inconnue', 'unknown'),
    ('autre', 'warn', 'inconnue', 'unknown')])
def test_fenetre_de_support(support, ton, fr, en):
    for langue, texte in (('fr', fr), ('en', en)):
        assert re.search(rf'<span class="pill pill-{ton}"><svg.*?</svg>{texte}</span>', rendre(langue, deux={'support': support}))


def test_sans_deux_images_ou_hors_appliance():
    for valeur in ('absent', None):
        etat = etat_avec()
        etat['deux_images'] = None
        if valeur == 'absent':
            del etat['deux_images']
        h = jouer(etat=etat)['page']
        assert 'État des deux images (socle et kstore) indisponible.' in h and 'sda4' in h and 'data-bascule' not in h
        assert 'Status of the two images (base and kstore) unavailable.' in jouer(langue='en', etat=etat)['page']
    assert 'installation Debian classique' in jouer(etat={'actif': False})['page']


def test_attestation_des_deux_images():
    a = {'ok': True, 'version': '0.0.2', 'source': 'https://exemple.test/socle', 'roothash': 'a' * 64, 'controles': [],
         'appli': {'nom': 'kstore', 'version': '2.0.0', 'source': 'https://exemple.test/kstore', 'roothash': 'c' * 64, 'ok': True}}
    r = jouer({'clic': "Prouver l'intégrité"}, attestation=a)['reste']
    assert 'Les images en service sont identiques aux versions publiées' in r and 'c' * 64 in r
    del a['appli']
    assert "L'image en service est identique à la version publiée" in jouer({'clic': "Prouver l'intégrité"}, attestation=a)['reste']


def test_cluster_retour_avec_l_image_du_plan():
    src = (STATIC / 'pages' / 'ha.js').read_text(encoding='utf-8')
    appels = re.findall(r"/api/socle/basculer', \{(.*?)\}", src)
    assert appels and all('couche: p.retour.couche || p.couche' in a for a in appels)


def test_textes_de_la_page_traduits_un_par_un():
    """Chaque texte à variables a sa traduction exacte (un motif général « a : b » le laisserait à moitié en français)."""
    exact = json.loads((STATIC / 'i18n' / 'en.json').read_text(encoding='utf-8'))['exact']
    src = (STATIC / 'pages' / 'immuable.js').read_text(encoding='utf-8')
    textes = [t.replace("\\'", "'") for t in re.findall(r"K\.t\('((?:[^'\\]|\\.)*)'", src)]
    assert len(textes) > 25 and [t for t in textes if t not in exact] == []


def test_mise_en_service_ecran_commun():
    a = {'kstore-maj-retenue': {'titre': 'Mise à jour installée mais pas en service', 'message': 'x', 'titre_en': 'y', 'message_en': 'z'}}
    r = jouer({'etat': {'alertes': a}}, etat=etat_avec())
    assert 'data-voies="ksocle"' in r['page'] and 'Mise en service de la mise à jour' in r['page']
    assert r['alertesVoies'] == a and r['fabriques'] == 1            # même panneau d'un rendu à l'autre
    en = jouer(langue='en')
    assert 'Putting the update into service' in en['page'] and 'only on the passive node put into maintenance' in en['page']
    assert 'data-voies' not in jouer(role='operator')['page']


def test_acces_systeme_et_reinitialisation():
    """Cartes de ksocle dans la page de kstore ; les disques de stockage sont dits hors d'atteinte, rien pour un lecteur."""
    acces = {'mot_de_passe': True, 'ouvert': True, 'ssh': True, 'fin': 1800000000, 'par': 'admin', 'reseaux': ['192.0.2.0/24'], 'cles': []}
    for langue, phrase in (('fr', 'Les disques de stockage ne sont jamais touchés'), ('en', 'Storage disks are never touched')):
        p = rendre(langue, acces=acces)
        assert phrase in p and '192.0.2.0/24' in p and 'data-acces="fermer"' in p and p.count('data-reinit=') == 2
    p = jouer(role='reader', etat=etat_avec(acces=acces))['page']
    assert 'data-acces' not in p and 'data-reinit' not in p
