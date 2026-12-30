# SPDX-License-Identifier: AGPL-3.0-or-later
"""Schéma « Raccordement » de la page Haute disponibilité (tools/docs/schema-ha.py → pages/ha-schema.js) : il tient dans
le cadre de la page dès une fenêtre de 1280 px. En 1.9.14 il faisait 1160 px pour un cadre de 1098 px (fenêtre de 1440 px) :
« Réseau de stockage » était coupé à droite."""
import importlib.util
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[2]
CADRE_1280 = 938          # largeur intérieure du cadre, mesurée dans un navigateur pour une fenêtre de 1280 px
BARRE = 15                # barre de défilement verticale


def _generateur():
    spec = importlib.util.spec_from_file_location('schema_ha', RACINE / 'tools' / 'docs' / 'schema-ha.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _abscisses(e):
    """Abscisses extrêmes d'un élément (hors textes, dont la largeur dépend de la police)."""
    g = lambda n: float(e.get(n, 0))    # noqa: E731
    if e.tag in ('rect', 'foreignObject', 'svg'):
        return [g('x'), g('x') + g('width')]
    if e.tag == 'circle':
        return [g('cx') - g('r'), g('cx') + g('r')]
    if e.tag == 'line':
        return [g('x1'), g('x2')]
    if e.tag == 'text':
        return [g('x')]
    if e.tag == 'path':
        d = e.get('d')
        return [float(x) for x in re.findall(r'[MLQ ](-?[\d.]+),-?[\d.]+', ' ' + d)] + [float(x) for x in re.findall(r'H(-?[\d.]+)', d)]
    return []


@pytest.mark.parametrize('nom', ['schema_setup', 'schema_setup_n3'])
def test_raccordement_tient_dans_la_page(nom):
    svg = ET.fromstring(getattr(_generateur(), nom)())
    larg = float(svg.get('width'))
    assert larg <= CADRE_1280
    assert svg.get('viewBox').split()[2] == svg.get('width')

    def parcours(e):
        for x in e:
            for a in _abscisses(x):
                assert 0 <= a <= larg, (x.tag, x.attrib)
            if x.tag not in ('svg', 'a'):      # icônes et lien « ouvrir » : coordonnées propres
                parcours(x)
    parcours(svg)


def test_cadre_se_resserre_puis_defile():
    m = _generateur()
    css = (RACINE / 'kstore' / 'api' / 'static' / 'pages' / 'ha-schema.css').read_text(encoding='utf-8')
    r = re.search(r'#setup \.schema \{([^}]*)\}', css).group(1)
    mini = int(re.search(r'min-width: (\d+)px', r).group(1))
    assert 'max-width: 100%' in r and 'height: auto' in r
    assert mini <= CADRE_1280 - BARRE and mini / m.WS > .96       # texte de 12 px : jamais sous 11,6 px
    assert re.search(r'\.panneau \{[^}]*overflow-x: auto', css)


def test_fichiers_generes_a_jour(tmp_path):
    """pages/ha-schema.js et .css viennent du générateur, sans retouche à la main."""
    m = _generateur()
    js = (RACINE / 'kstore' / 'api' / 'static' / 'pages' / 'ha-schema.js').read_text(encoding='utf-8')
    import json
    html = json.loads(re.search(r'const HTML = (".*?");\n', js).group(1))
    assert m.schema_setup() in html and m.schema_setup_n3() in html
