#!/usr/bin/env python3
"""Contrôle de la traduction anglaise de l'interface (2026-12-20).

Quatre relevés :
  1. textes français des fichiers JS de l'interface (littéraux de chaîne, textes du schéma HA généré) : chacun a une
     traduction dans kstore/api/static/i18n/en.json (entrée exacte, ou fragment d'un motif) ;
  2. phrases de l'interface telles qu'elles s'affichent : concaténations, gabarits, ternaires, tables de libellés et
     K.plural sont assemblés (valeur inconnue : « § »), puis traduits comme le fait app.js (K.t) ;
  3. textes du moteur et de l'API (Python : erreurs, étapes de plan, journaux de tâche, événements), de la même façon.
  4. valeurs préremplies d'un champ (« value: … », « x.value = … ») : K.h ne les traduit pas, le texte passe par K.t.
  2, 3 et 4 : du français qui reste dans le résultat est une erreur, même si un motif très large a reconnu la phrase.
Un texte qui n'est pas affiché (code, requête, ligne de commande) va dans tools/i18n-ignore.json, tel qu'il est listé ;
un mot seul y est limité à son fichier : « ha.js:garder ».

Usage : python3 tools/i18n-check.py            liste les textes non traduits (code retour 1 s'il en reste)
        python3 tools/i18n-check.py --json     idem, en JSON (pour compléter le dictionnaire)
        python3 tools/i18n-check.py --all      tous les textes français relevés, traduits ou non
        options : --fichiers a.js,b.js (limiter le relevé), --avec lot.json (dictionnaire en plus de en.json)
"""
from __future__ import annotations

import ast
import itertools
import json
import re
import sys
from collections import Counter
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
STATIC = RACINE / 'kstore' / 'api' / 'static'
DICO = STATIC / 'i18n' / 'en.json'

# mots qui trahissent une phrase française (en plus des lettres accentuées)
MOTS_FR = set('''le la les un une des du de et ou à au aux pour avec sans sur sous dans est sont pas ne plus
ce cet cette ces son sa ses leur leurs qui que quoi dont par en été être avoir aucun aucune tout toute tous toutes
nouveau nouvelle ajouter supprimer modifier annuler fermer enregistrer appliquer créer choisir nom adresse
disque disques réseau partage partages utilisateur groupe groupes compte comptes mot passe jour mise oui non
lecture écriture taille état actif passif témoin nœud nœuds secours panne rien encore déjà ici selon puis'''.split())
# littéraux sans espace ni accent pris pour du code, sauf mots capitalisés (libellés d'un mot : « Fermer »)
CODE = re.compile(r'^[\w.\-:/#?=&%+*@!$\[\]{}()<>,;|^~\\]*$')
IGNORE = set(json.loads((RACINE / 'tools' / 'i18n-ignore.json').read_text(encoding='utf-8'))) \
    if (RACINE / 'tools' / 'i18n-ignore.json').exists() else set()


def litteraux(src: str):
    """Littéraux de chaîne d'un source JS (commentaires et expressions régulières sautés). Gabarits `…${x}…` :
    parties fixes seulement."""
    i, n, out = 0, len(src), []
    dernier = ''   # dernier caractère significatif (pour distinguer division et expression régulière)
    while i < n:
        c = src[i]
        if c in ' \t\r\n':
            i += 1
            continue
        if src.startswith('//', i):
            i = src.find('\n', i)
            i = n if i < 0 else i
            continue
        if src.startswith('/*', i):
            j = src.find('*/', i + 2)
            i = n if j < 0 else j + 2
            continue
        if c in '\'"`':
            j, buf, parts = i + 1, [], []
            while j < n and src[j] != c:
                if src[j] == '\\' and j + 1 < n:
                    e = src[j + 1]
                    buf.append({'n': '\n', 't': '\t', 'u': None}.get(e, e))
                    if e == 'u':
                        hx = src[j + 2:j + 6]
                        buf[-1] = chr(int(hx, 16)) if re.fullmatch(r'[0-9a-fA-F]{4}', hx) else ''
                        j += 4
                    j += 2
                    continue
                if c == '`' and src.startswith('${', j):
                    parts.append(''.join(buf)); buf = []
                    prof, j = 1, j + 2
                    while j < n and prof:
                        prof += {'{': 1, '}': -1}.get(src[j], 0)
                        j += 1
                    continue
                buf.append(src[j])
                j += 1
            parts.append(''.join(buf))
            out.extend(p for p in parts if p)
            i = j + 1
            dernier = 'x'
            continue
        if c == '/' and (dernier in '' '(,=:[!&|?{};+-*%<>~^' or re.search(r'(return|typeof|case)\s*$', src[max(0, i - 8):i])):
            j, cls = i + 1, False
            while j < n and src[j] != '\n':
                if src[j] == '\\':
                    j += 2
                    continue
                if src[j] == '[':
                    cls = True
                elif src[j] == ']':
                    cls = False
                elif src[j] == '/' and not cls:
                    break
                j += 1
            i = j + 1
            while i < n and src[i].isalpha():
                i += 1
            dernier = 'x'
            continue
        dernier = c if not (c.isalnum() or c in '_$') else 'x'
        i += 1
    return out


def textes_schema(src: str):
    """Textes de ha-schema.js : contenu des balises et aria-label du HTML embarqué, textes des situations."""
    out = []
    for m in re.finditer(r'const HTML = ("(?:[^"\\]|\\.)*");', src):
        html = json.loads(m.group(1))
        out += [t for t in re.findall(r'>([^<>]+)<', html)]
        out += re.findall(r'aria-label="([^"]+)"', html)
        out += re.findall(r'title="([^"]+)"', html)
    for m in re.finditer(r'var (?:S|SIM) = (\{.*?\})[,;]', src):
        try:
            d = json.loads(m.group(1))
        except ValueError:
            continue

        def walk(x):
            if isinstance(x, str):
                out.append(x)
            elif isinstance(x, dict):
                for v in x.values():
                    walk(v)
            elif isinstance(x, list):
                for v in x:
                    walk(v)
        walk(d)
    import html as _h
    return [_h.unescape(t) for t in out]


def francais(s: str) -> bool:
    t = s.strip()
    if len(t) < 2 or not re.search(r'[A-Za-zÀ-ÿœŒ]', t):
        return False
    if t in IGNORE:
        return False
    if re.search(r'[àâçéèêëîïôûùüÿœÀÂÇÉÈÊËÎÏÔÛÙÜŒ«»]', t):
        return True
    if re.match(r'^(https?:|/api/|/static/|#/|\.|--|[a-z-]+:)', t):
        return False
    if CODE.match(t):
        # un seul mot : libellé seulement s'il commence par une majuscule suivie de minuscules
        return bool(re.fullmatch(r"[A-Z][a-z]{2,}", t)) and t not in IGNORE
    mots = set(re.findall(r"[a-zà-ÿœ]+", t.lower()))
    return bool(mots & MOTS_FR)


def arg(nom):
    return sys.argv[sys.argv.index(nom) + 1] if nom in sys.argv else None


def charger():
    exact, pats, fragments = {}, [], []
    for f in [DICO] + ([Path(arg('--avec'))] if arg('--avec') else []):
        if not f.exists():
            continue
        d = json.loads(f.read_text(encoding='utf-8'))
        exact.update(d.get('exact', {}))
        pats += d.get('patterns', [])
        fragments += d.get('fragments', [])
    motifs = [re.compile(p) for p, _ in pats]
    return exact, motifs, [p for p, _ in pats], fragments


def couvert(t: str, exact, motifs, sources, fragments) -> bool:
    s = t.strip()
    if s in exact:
        return True
    if any(m.fullmatch(s) for m in motifs):
        return True
    # fragment d'une phrase construite par concaténation : présent dans la source d'un motif
    nu = re.sub(r'\\(.)', r'\1', '\n'.join(sources))
    return s in nu or s in fragments


def releve():
    vus = {}
    fichiers = [STATIC / 'app.js'] + sorted((STATIC / 'pages').glob('*.js'))
    if arg('--fichiers'):
        garde = set(arg('--fichiers').split(','))
        fichiers = [f for f in fichiers if f.name in garde]
    for f in fichiers:
        src = f.read_text(encoding='utf-8')
        if f.name in ('ports-data.js', 'ports-view.js'):
            continue     # section Ports commune v2 : textes FR / EN déjà dans les données (tools/docs/ports_data.py)
        lits = textes_schema(src) if f.name == 'ha-schema.js' else litteraux(src)
        for s in lits:
            if francais(s):
                vus.setdefault(s.strip(), set()).add(f.name)
    return vus


# --------------------------------------------------------------------------- phrases assemblées (relevés 2 et 3)
X = '§'                 # valeur inconnue dans une phrase assemblée
PREREMPLI = 'valeur préremplie sans K.t : '
MAXI = 64               # variantes gardées par phrase
VALEURS = ('7', 'abc-7', '/dev/a7', '7 GiB', 'abc7 abc8')     # essais à la place d'une valeur inconnue
OPERATEURS = re.compile(r"=>|===|!==|\?\?|\?\.|\|\||&&|==|!=|<=|>=|\+\+|--|\+=|-=|\.\.\.|[^\w\s$]")
FERME = {'(': ')', '[': ']', '{': '}'}
MOTS_CLES = {'return', 'case', 'throw', 'await', 'typeof', 'const', 'let', 'var', 'else', 'new', 'if', 'of', 'in', 'for'}
# clés d'objet dont la valeur n'est jamais un texte affiché
CLES_CODE = {'class', 'className', 'tone', 'icon', 'cls', 'kind', 'type', 'href', 'key', 'dataset'}


class Traducteur:
    """K.t d'app.js : entrée exacte, sinon motifs du plus précis au plus vague, groupes retraduits."""

    def __init__(self):
        exact, _, _, _ = charger()
        socle = json.loads((STATIC / 'i18n' / 'en-socle.json').read_text(encoding='utf-8'))
        paires = [p for f in [DICO] + ([Path(arg('--avec'))] if arg('--avec') else [])
                  for p in json.loads(f.read_text(encoding='utf-8')).get('patterns', [])]
        self.exact = {**socle['exact'], **exact}
        self.motifs = [(re.compile(a), b) for a, b in sorted([*paires, *socle['patterns']], key=lambda p: -self.fixe(p[0]))]
        mots = lambda t: set(re.findall(r'[a-zà-ÿœ]{3,}', t.lower()))    # noqa: E731
        fr = Counter(m for a, b in exact.items() if a != b for m in mots(a))
        en = Counter(m for b in exact.values() for m in mots(b))
        # mots du dictionnaire vus en français et (presque) jamais en anglais
        self.mots_fr = ({m for m, n in fr.items() if en[m] * 6 < n and en[m] <= 4} | {m for m in MOTS_FR if not en[m]}) - MOTS_DEUX

    @staticmethod
    def fixe(src):
        return len(re.sub(r'\\(.)', r'\1', re.sub(r'\((?:[^()\\]|\\.|\[(?:\\.|[^\]])*\])*\)[?*+]?', '', src)))

    def t(self, x, prof=0):
        if x in self.exact:
            return self.exact[x]
        if prof > 3 or not re.search('[A-Za-zÀ-ÿ]', x):
            return None
        for rx, out in self.motifs:
            g = rx.fullmatch(x)
            if g:
                def groupe(k):
                    v = g.group(int(k[1])) or ''
                    y = self.t(v.strip(), prof + 1)
                    return v if y is None else v.replace(v.strip(), y)
                return re.sub(r'\{(\d+)\}', groupe, out)
        return None

    def reste(self, phrase):
        """Mots français encore là une fois la phrase traduite ([] : bien traduite avec au moins une des VALEURS)."""
        s = phrase.strip()
        if s in IGNORE or not re.search('[a-zà-ÿ]{3}', s):
            return []
        if not re.search(r'\s', s) and not re.fullmatch('[A-Za-zÀ-ÿœ]+', s):
            return []                                                  # chemin, clé, classe, adresse…
        mieux = None
        for v in VALEURS if X in s else ('',):
            x = s.replace(X, v)
            y = self.t(x)
            y = re.sub(r'\{\w+\}', '', x if y is None else y)            # {nom} : remplacé après la traduction
            r = [m for m in re.findall(r'(?<![\w-])[A-Za-zÀ-ÿœ]{2,}', y) if m in MOTS_COURTS or len(m) > 2 and (m.lower() in self.mots_fr or re.search('[à-ÿœ]', m))]
            if not r:
                return []
            mieux = r if mieux is None or len(r) < len(mieux) else mieux
        return mieux


# mots de deux lettres toujours français dans une phrase (« cache SSD de § »)
MOTS_COURTS = set('de du le la un et au ou ne ce sa se'.split())
# mots écrits pareil dans les deux langues
MOTS_DEUX = {'non', 'route', 'modification', 'instant', 'plus', 'refuse', 'principal'}


def jetons(src):
    """Source JS en jetons : ('s', texte), ('g', gabarit), ('i', mot ou nombre), ('r', expression régulière), ('p', signe)."""
    i, n, out = 0, len(src), []

    def echappe(j, buf):
        e = src[j + 1]
        if e == 'u':
            buf.append(chr(int(src[j + 2:j + 6], 16)))
            return j + 6
        buf.append({'n': '\n', 't': '\t'}.get(e, e))
        return j + 2
    while i < n:
        c = src[i]
        if c.isspace():
            i += 1
        elif src.startswith('//', i):
            i = src.find('\n', i)
            i = n if i < 0 else i
        elif src.startswith('/*', i):
            i = src.find('*/', i + 2) + 2
        elif c in '\'"':
            j, buf = i + 1, []
            while src[j] != c:
                if src[j] == '\\':
                    j = echappe(j, buf)
                else:
                    buf.append(src[j])
                    j += 1
            out.append(('s', ''.join(buf)))
            i = j + 1
        elif c == '`':
            j, buf, parts = i + 1, [], []
            while src[j] != '`':
                if src[j] == '\\':
                    j = echappe(j, buf)
                elif src.startswith('${', j):
                    prof, k = 1, j + 2
                    while prof:
                        prof += {'{': 1, '}': -1}.get(src[k], 0)
                        k += 1
                    parts += [('s', ''.join(buf)), ('e', arbre(jetons(src[j + 2:k - 1]))[0])]
                    buf, j = [], k
                else:
                    buf.append(src[j])
                    j += 1
            out.append(('g', parts + [('s', ''.join(buf))]))
            i = j + 1
        elif c == '/' and (not out or (out[-1][0] == 'p' and out[-1][1] not in ')]}') or out[-1] in (('i', 'return'), ('i', 'typeof'), ('i', 'case'))):
            j, classe = i + 1, False
            while src[j] != '/' or classe:
                if src[j] == '\\':
                    j += 1
                elif src[j] in '[]':
                    classe = src[j] == '['
                j += 1
            j += 1
            while j < n and src[j].isalpha():
                j += 1
            out.append(('r', ''))
            i = j
        else:
            m = re.compile(r'[\w$]+(?:\.\d+)?').match(src, i)
            out.append(('i', m.group()) if m else ('p', OPERATEURS.match(src, i).group()))
            i = m.end() if m else OPERATEURS.match(src, i).end()
    return out


def arbre(ts, i=0, fin=None):
    """Parenthèses, crochets et accolades emboîtés : ('(', [jetons])."""
    r = []
    while i < len(ts):
        t = ts[i]
        if t[0] == 'p' and t[1] in FERME:
            sous, i = arbre(ts, i + 1, FERME[t[1]])
            r.append((t[1], sous))
            continue
        i += 1
        if fin and t == ('p', fin):
            break
        r.append(t)
    return r, i


def coupe(ts, *signes):
    out = [[]]
    for t in ts:
        if t[0] == 'p' and t[1] in signes:
            out.append([])
        else:
            out[-1].append(t)
    return out


def ternaire(ts):
    for i, t in enumerate(ts):
        if t == ('p', '?'):
            prof = 0
            for j in range(i + 1, len(ts)):
                if ts[j] == ('p', '?'):
                    prof += 1
                elif ts[j] == ('p', ':'):
                    if not prof:
                        return ts[i + 1:j], ts[j + 1:]
                    prof -= 1
    return None


def table(ts):
    return {e[0][1]: e[2:] for e in coupe(ts, ',') if len(e) > 2 and e[1] == ('p', ':') and e[0][0] in 'is'}


def combine(listes):
    """Textes d'une concaténation ; trop de variantes : une seule partie varie à la fois."""
    listes = [list(dict.fromkeys(v)) or [X] for v in listes]
    n = 1
    for v in listes:
        n *= len(v)
    if n <= MAXI:
        return [''.join(p) for p in itertools.product(*listes)]
    base = [v[0] for v in listes]
    return list(dict.fromkeys(''.join(base[:i] + [y] + base[i + 1:]) for i, v in enumerate(listes) for y in v))


def valeurs(ts, ctx, tr, prof=0):
    """Textes qu'une expression JS peut donner (§ : partie inconnue)."""
    def v(x):
        return valeurs(x, ctx, tr, prof)
    if not ts:
        return [X]
    k = ternaire(ts)
    if k:
        return v(k[0]) + v(k[1])
    c = coupe(ts, '||', '??')
    if len(c) > 1:
        return [y for x in c for y in v(x)]
    c = coupe(ts, '&&')
    if len(c) > 1:
        return v(c[-1])
    if any(t[0] == 'p' and t[1] in ('===', '!==', '==', '!=', '<', '>', '<=', '>=', '=>', '=') for t in ts):
        return [X]
    c = coupe(ts, '+')
    if len(c) > 1:
        return combine([v(x) for x in c]) if any(t[0] in 'sg(' for x in c for t in x) else [X]
    t = ts[0]
    if len(ts) == 1:
        if t[0] == 's':
            return [t[1]]
        if t[0] == 'g':
            return combine([[b] if a == 's' else v(b) for a, b in t[1]])
        return v(t[1]) if t[0] == '(' else [X]
    # table de libellés : NOM[…], objet.NOM[…], NOM.cle, ({…})[…]
    if ts[-1][0] == '[' and ts[-2][0] == 'i' and ts[-2][1] in ctx['tables'] and (len(ts) == 2 or ts[-3] == ('p', '.')):
        return list(ctx['tables'][ts[-2][1]].values())
    if len(ts) == 3 and ts[1] == ('p', '.') and t[0] == 'i' and t[1] in ctx['tables']:
        return [ctx['tables'][t[1]].get(ts[2][1], X)]
    if len(ts) == 2 and ts[1][0] == '[' and t[0] in '({':
        o = t[1] if t[0] == '{' else t[1][0][1] if len(t[1]) == 1 and t[1][0][0] == '{' else []
        return [y for x in table(o).values() for y in v(x)] or [X]
    if len(ts) == 2 and t[0] == 'i' and ts[1][0] == '(' and t[1] in ctx['fonctions'] and prof < 4:
        return valeurs(ctx['fonctions'][t[1]], ctx, tr, prof + 1)
    if [x[1] for x in ts[:3]] == ['K', '.', 'plural'] and len(ts) == 4:         # rend un texte déjà traduit
        a = coupe(ts[3][1], ',')
        un = v(a[1])
        plusieurs = v(a[2]) if len(a) > 2 else [u + 's' for u in un]
        return ['7 ' + (tr.exact.get(p) or (tr.t(u) or u) + 's') for u, p in zip(un, plusieurs)]
    return [X]


def contexte(ts, ctx=None):
    """Tables de libellés (NOM = { cle: 'texte' }) et fonctions d'une expression (nom = (…) => …) d'un fichier."""
    ctx = ctx if ctx is not None else {'tables': {}, 'fonctions': {}}
    for i, t in enumerate(ts):
        if t[0] == 'i' and i + 2 < len(ts) and ts[i + 1] == ('p', '='):
            if ts[i + 2][0] == '{' and (i + 3 == len(ts) or ts[i + 3] in (('p', ';'), ('p', ','))):
                d = {k: x[0][1] for k, x in table(ts[i + 2][1]).items() if len(x) == 1 and x[0][0] == 's'}
                if d:
                    ctx['tables'][t[1]] = d
            elif i + 4 < len(ts) and ts[i + 3] == ('p', '=>') and ts[i + 4][0] != '{':
                ctx['fonctions'][t[1]] = coupe(ts[i + 4:], ';', ',')[0]
        if t[0] in FERME:
            contexte(t[1], ctx)
    return ctx


def expressions(ts):
    """Expressions entières d'une suite de jetons (arguments, valeurs d'objet, affectations, retours), à tous les niveaux.
    Une parenthèse qui n'est pas un appel fait partie de l'expression qui la contient."""
    cur, q = [], 0
    for t in ts + [('p', ';')]:
        if t == ('p', '?'):
            q += 1
        if t[0] == 'p' and (t[1] in (',', ';', '=>', '=', '+=') or (t[1] == ':' and not q)):
            code = t[1] == ':' and len(cur) == 1 and cur[0][0] in 'is' and cur[0][1] in CLES_CODE
            if cur:
                yield cur
            cur, q = [('i', 'code'), ('p', '=')] if code else [], 0
            continue
        if t == ('p', ':'):
            q -= 1
        if t[0] == 'i' and t[1] in MOTS_CLES:
            if cur:
                yield cur
            cur, q = [], 0
            continue
        if t[0] == '{' and cur and cur[-1][0] == '(':        # corps après « if (…) », « function (…) »
            yield cur
            cur = []
        cur.append(t)
    yield from dedans(ts)


def dedans(ts):
    for i, t in enumerate(ts):
        if t[0] == 'g':
            for a, b in t[1]:
                if a == 'e':
                    yield from dedans(b)
        elif t[0] == '(' and not (i and (ts[i - 1][0] in '([' or (ts[i - 1][0] == 'i' and ts[i - 1][1] not in MOTS_CLES))):
            suite = any(u[0] == 'p' and u[1] in (',', ';', '=>', '=') for u in t[1])
            yield from (expressions(t[1]) if suite else dedans(t[1]))
        elif t[0] in FERME:
            yield from expressions(t[1])


def preremplis(ts):
    """Expressions données comme valeur d'un champ : { value: … } et x.value = …"""
    for i, t in enumerate(ts):
        if t == ('i', 'value') and i + 1 < len(ts) and (ts[i + 1] == ('p', ':') or (ts[i + 1] == ('p', '=') and i and ts[i - 1] == ('p', '.'))):
            yield coupe(ts[i + 2:], ',', ';')[0]
        if t[0] in FERME:
            yield from preremplis(t[1])
        elif t[0] == 'g':
            yield from (x for a, b in t[1] if a == 'e' for x in preremplis(b))


def phrases_js(tr):
    fichiers = [STATIC / 'app.js'] + sorted((STATIC / 'pages').glob('*.js'))
    fichiers = [f for f in fichiers if f.name not in ('ports-data.js', 'ports-view.js', 'ha-schema.js')]
    arbres = {f.name: arbre(jetons(f.read_text(encoding='utf-8')))[0] for f in fichiers}
    communes = {}
    for a in arbres.values():
        communes.update(contexte(a)['tables'])
    for nom, a in arbres.items():
        ctx = contexte(a)
        ctx['tables'] = {**communes, **ctx['tables']}
        for e in expressions(a):
            for x in valeurs(e, ctx, tr):
                yield nom, x
        for e in preremplis(a):
            for x in valeurs(e, ctx, tr):
                if [m for m in re.findall('[a-zà-ÿœ]{3,}', x.lower()) if m in tr.mots_fr or re.search('[à-ÿœ]', m)]:
                    yield nom, PREREMPLI + x


# --- Python : ce qui n'arrive jamais dans l'interface (console, métriques, fichiers écrits, journal système)
PY_HORS = {'cli.py', 'firstconfig.py', 'cartes.py', 'support.py', 'metrics.py', 'partage.py', 's3gw.py', 'fence.py'}
PY_APPELS = {'print', 'SystemExit', 'die', 'm', '_syslog', 'syslog', 'warning', 'ecrire', 'write', 'write_atomic', 'execute',
             '_journal', '_journal_err', 'journaliser', 'q', 'lire', 'x', 'lignes',
             'VsErreur'}            # réponses au plugin vCenter, qui a ses propres textes anglais
PY_TECHNIQUE = re.compile(r'\s*(SELECT|INSERT|UPDATE|DELETE|CREATE)\b|\s*§*\s*(#|\[Unit\])|--description=')


def valeurs_py(n):
    if isinstance(n, ast.Constant):
        return [re.sub(r'(?<!\{)\{\w*\}(?!\})', X, n.value)] if isinstance(n.value, str) else [X]       # {} : str.format
    if isinstance(n, ast.JoinedStr):
        return combine([[v.value] if isinstance(v, ast.Constant) else valeurs_py(v.value) for v in n.values])
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        return combine([valeurs_py(n.left), valeurs_py(n.right)])
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mod) and isinstance(n.left, ast.Constant) and isinstance(n.left.value, str):
        return [re.sub(r'%[\d.]*[sdif]', X, n.left.value)]
    if isinstance(n, ast.IfExp):
        return valeurs_py(n.body) + valeurs_py(n.orelse)
    if isinstance(n, ast.BoolOp):
        return [y for v in n.values for y in valeurs_py(v)] if isinstance(n.op, ast.Or) else valeurs_py(n.values[-1])
    return [X]


def phrases_py(tr):
    textes = (ast.Constant, ast.JoinedStr, ast.BinOp, ast.IfExp, ast.BoolOp)
    for f in sorted((RACINE / 'kstore').rglob('*.py')):
        if '_vendor' in f.parts or f.name in PY_HORS:
            continue
        t = ast.parse(f.read_text(encoding='utf-8'))
        parent = {id(c): n for n in ast.walk(t) for c in ast.iter_child_nodes(n)}
        for n in ast.walk(t):
            p = parent.get(id(n))
            if not isinstance(n, textes) or isinstance(p, (*textes, ast.FormattedValue, ast.Expr)):
                continue
            etape = False
            if isinstance(p, ast.Call):
                nom = p.func.attr if isinstance(p.func, ast.Attribute) else getattr(p.func, 'id', '')
                # journal(…) : événements de la page Haute disponibilité dans had.py, journal du système ailleurs
                if nom in PY_APPELS or (nom == 'journal' and f.name != 'had.py'):
                    continue
                etape = nom in ('Step', 'Unit', 'PlanError')         # aperçu du plan : mots seuls compris (« existante »)
            # couple (français, anglais) : les deux langues sont déjà dans le code
            if isinstance(p, ast.Dict) and n in p.keys and bilingue(tr, n, p.values[p.keys.index(n)]):
                continue
            voisins = p.elts if isinstance(p, ast.Tuple) else p.args if isinstance(p, ast.Call) else []
            i = next((k for k, y in enumerate(voisins) if y is n), None)
            if i is not None and any(bilingue(tr, n, y) for y in voisins[max(0, i - 1):i + 2] if y is not n):
                continue
            for x in valeurs_py(n):
                if (re.search(r'\s', x.strip()) or etape) and not PY_TECHNIQUE.match(x):
                    yield f.name, x


def bilingue(tr, a, b):
    """L'un des deux textes est la version anglaise de l'autre : phrase d'au moins deux mots, sans mot français."""
    def anglaise(n):
        t = max(valeurs_py(n), key=len)
        mots = re.findall('[A-Za-z]{3,}', t)
        return len(mots) > 1 and ' ' in t and not [m for m in re.findall('[A-Za-zÀ-ÿœ]{3,}', t) if m.lower() in tr.mots_fr or re.search('[à-ÿœ]', m)]
    return anglaise(a) != anglaise(b) and anglaise(b)


def phrases():
    """Phrases assemblées qui restent en français dans l'interface anglaise : {phrase: {fichiers}}, et nombre examiné."""
    tr, manque, vues = Traducteur(), {}, set()
    for nom, x in itertools.chain(phrases_js(tr), phrases_py(tr)):
        x = re.sub(f'{X}(?:{X})+', X, x.strip())
        vues.add(x)
        # valeur d'un mot propre à un fichier (« ha.js:garder ») ; message déjà écrit dans les deux langues, une par ligne
        if f'{nom}:{x.removeprefix(PREREMPLI)}' in IGNORE or ('\n' in x and not tr.reste(x.split('\n')[1]) and nom.endswith('.py')):
            continue
        if x.startswith(PREREMPLI) or tr.reste(x):
            manque.setdefault(x, set()).add(nom)
    return manque, len(vues)


def main():
    vus = releve()
    exact, motifs, sources, fragments = charger()
    manque = {s: sorted(f) for s, f in vus.items() if '--all' in sys.argv or not couvert(s, exact, motifs, sources, fragments)}
    if '--all' not in sys.argv and not arg('--fichiers'):
        assemblees, n = phrases()
        manque.update({x: sorted(f) for x, f in assemblees.items() if x not in manque})
        print(f'{n} phrase(s) assemblée(s) examinée(s)', file=sys.stderr)
    if '--json' in sys.argv:
        print(json.dumps(manque, ensure_ascii=False, indent=1))
    else:
        for s, f in sorted(manque.items(), key=lambda x: (x[1], x[0])):
            print(f'{",".join(f)}\t{s}')
        print(f'{len(manque)} texte(s) non traduit(s) sur {len(vus)} relevé(s)', file=sys.stderr)
    return 1 if manque and '--all' not in sys.argv else 0


if __name__ == '__main__':
    sys.exit(main())
