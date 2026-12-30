# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pages de kstore et bibliothèque commune (static/app.js) : tout ce qu'une page appelle existe encore. Une fonction K.*
retirée ou renommée ne se voit sinon qu'à l'ouverture de la page, dans l'état précis qui l'emploie (ex. : page Haute
disponibilité d'un cluster en service, jamais affichée par une machine seule)."""
import re
from pathlib import Path

STATIC = Path(__file__).resolve().parents[2] / 'kstore' / 'api' / 'static'
FICHIERS = [STATIC / 'app.js', *sorted((STATIC / 'pages').glob('*.js'))]
_COMMENTAIRE = re.compile(r'/\*.*?\*/|(?<![:\'"])//[^\n]*', re.S)


def _sources():
    return {f.name: _COMMENTAIRE.sub('', f.read_text(encoding='utf-8')) for f in FICHIERS}


def test_toute_fonction_K_employee_est_definie():
    src = _sources()
    definis = {'pages', 'me', 'setup', 'server', 'draft', 'host', 'upd'}
    for t in src.values():
        definis |= set(re.findall(r'\bK\.(\w+)\s*=(?!=)', t))
        for bloc in re.findall(r'Object\.assign\(K, \{(.*?)\n\s*\}\)', t, re.S):
            definis |= set(re.findall(r'(?m)^\s*(\w+)[:(,]', bloc))
    manque = sorted({(nom, x) for nom, t in src.items() for x in re.findall(r'\bK\.(\w+)', t)
                     if x not in definis and not re.search(r'typeof K\.' + x + r"\b|K\." + x + r'\s*&&', t)})
    assert not manque, manque


def test_toute_icone_employee_est_dans_le_jeu():
    """Une icône absente du jeu s'affiche vide, sans erreur."""
    ids = set(re.findall(r'id="i-([\w-]+)"', (STATIC / 'icons.svg').read_text(encoding='utf-8')))
    manque = set()
    for nom, t in _sources().items():
        for x in re.findall(r"K\.icon\('([\w-]+)'|\bicon: '([\w-]+)'|\bK\.btn\([^\n]*\}, '([a-z][\w-]*)'\)", t):
            x = next(y for y in x if y)
            if x not in ids:
                manque.add((nom, x))
    assert not manque, sorted(manque)
