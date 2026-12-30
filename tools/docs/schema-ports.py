#!/usr/bin/env python3
"""Génère la section Ports de kstore (format commun v2) à partir de tools/docs/ports_data.py :
docs/images/ports-*-{fr,en}.svg, docs/ports.md, docs/ports.en.md, docs/ports.html (page autonome), et pour la page
Administration → Ports de l'interface : kstore/api/static/pages/ports-data.js (window.PORTS_DATA, lu par
/ksocle/ports-view.js) et kstore/api/static/pages/ports.css (feuille séparée : la CSP de l'interface est
style-src 'self', donc ni CSS dans les données ni <style> dans les SVG).

Composant commun : ksocle.ports (bibliothèque commune figée dans kstore/_vendor, palette de ksocle 0.4.0),
dont la vue ports-view.js, servie depuis la copie figée sans être recopiée.

Usage : python3 tools/docs/schema-ports.py
"""
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
RACINE = ICI.parents[1]
PAGES = RACINE / 'kstore' / 'api' / 'static' / 'pages'
sys.path.insert(0, str(ICI))
sys.path.insert(0, str(RACINE))
import kstore  # noqa: E402  (place kstore/_vendor, donc ksocle, dans sys.path)
assert kstore.__version__
from ksocle.ports import schema as ports_schema  # noqa: E402
from ports_data import DONNEES  # noqa: E402

if __name__ == '__main__':
    for p in ports_schema.generer(DONNEES, RACINE, ui_js=PAGES / 'ports-data.js', ui_css=PAGES / 'ports.css'):
        print(p.relative_to(RACINE))
