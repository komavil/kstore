#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures 1.8.1 : bouton « Copier » à côté du nom dans la confirmation par saisie (dialogue Redémarrer), clair et
sombre, FR et EN, avant et après le clic (coche). Instance de démonstration tools/demo/demo.py (données inventées).

Usage : ~/.local/kstore-tools/venv/bin/python tools/demo/captures-copier.py <dossier de demo.py> [port=19100] [sortie]
"""
import json
import os
import sys

from playwright.sync_api import sync_playwright

DOSSIER = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 19100
RACINE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = sys.argv[3] if len(sys.argv) > 3 else os.path.join(RACINE, 'docs', 'captures', 'confirmation-copier-1.8.1')
URL = f'http://127.0.0.1:{PORT}'
PRET = "document.querySelector('#main .page h1') && !document.querySelector('#main .chargement, #main .kst > .loading')"
cookie = json.load(open(os.path.join(DOSSIER, 'cookie')))
os.makedirs(OUT, exist_ok=True)
with sync_playwright() as p:
    nav = p.chromium.launch()
    for lang in ('fr', 'en'):
        for theme in ('light', 'dark'):
            ctx = nav.new_context(viewport={'width': 1280, 'height': 720}, color_scheme=theme, bypass_csp=True,
                                  locale='en-US' if lang == 'en' else 'fr-FR')
            ctx.grant_permissions(['clipboard-read', 'clipboard-write'], origin=URL)
            ctx.add_cookies([{'name': cookie['name'], 'value': cookie['value'], 'url': URL}])
            ctx.add_init_script(f"try {{ localStorage.setItem('kstore.lang', '{lang}'); localStorage.removeItem('kstore.theme'); }} catch (e) {{}}")
            pg = ctx.new_page()
            errs = []
            pg.on('pageerror', lambda e: errs.append(str(e)))
            pg.goto(f'{URL}/#/system')
            pg.wait_for_function(PRET, timeout=15000)
            pg.wait_for_timeout(800)
            pg.evaluate("K.confirmDanger('Redémarrer ' + K.host.hostname, 'Tous les partages (SMB, NFS, iSCSI, NVMe/TCP) "
                        "seront interrompus pendant le redémarrage.', K.host.hostname, async () => {})")
            b = pg.wait_for_selector('.modal .btn-copy', timeout=5000)
            pg.wait_for_timeout(400)
            m = pg.query_selector('.modal')
            m.screenshot(path=f'{OUT}/confirmation-copier-{lang}-{theme}.png')
            b.click()
            pg.wait_for_timeout(300)
            copie = pg.evaluate('navigator.clipboard.readText()')
            m.screenshot(path=f'{OUT}/confirmation-copie-{lang}-{theme}.png')
            pg.wait_for_timeout(1700)
            revenu = pg.evaluate("document.querySelector('.modal .btn-copy use').getAttribute('href').endsWith('#i-copy')")
            print(lang, theme, 'titre :', b.get_attribute('title'), '| aria :', b.get_attribute('aria-label'),
                  '| copié :', copie, '| icône revenue :', revenu, '| erreurs :', errs)
            ctx.close()
    nav.close()
