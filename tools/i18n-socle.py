#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Construit kstore/api/static/i18n/en-socle.json : messages anglais du socle immuable (raisons de refus, contrôles,
journal : packaging/socle-immuable/bin/socle_messages.py), au format du dictionnaire de l'interface (textes exacts,
motifs). À relancer après chaque mise à niveau du socle.

    python3 tools/i18n-socle.py           écrit le fichier
    python3 tools/i18n-socle.py --check   code retour 1 s'il n'est pas à jour"""
from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

R = Path(__file__).resolve().parents[1]
SOCLE = R / 'packaging' / 'socle-immuable' / 'bin' / 'socle_messages.py'
OUT = R / 'kstore' / 'api' / 'static' / 'i18n' / 'en-socle.json'
SPECIAUX = set('\\^$.|?*+()[]{}/')


def messages_socle():
    """« {} » ou « {n} » numérotés à partir de 0 → à partir de 1 (interface)."""
    spec = importlib.util.spec_from_file_location('socle_messages', SOCLE)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    for fr, en in m.CATALOGUE:
        yield fr, re.sub(r'\{(\d+)\}', lambda x: '{%d}' % (int(x.group(1)) + 1), en)


def motif(fr: str) -> str:
    parts = [''.join('\\' + c if c in SPECIAUX else c for c in part) for part in fr.split('{}')]
    return '([\\s\\S]*?)'.join(parts)


def sortie(en: str) -> str:
    k = iter(range(1, 100))
    return re.sub(r'\{\}', lambda _: '{%d}' % next(k), en)


def construire() -> str:
    exact, motifs = {}, {}
    for fr, en in messages_socle():
        if '{}' not in fr:
            exact.setdefault(fr, en)
        elif len(fr.replace('{}', '').strip(' :—()')) > 2:
            motifs.setdefault(fr, [motif(fr), sortie(en)])
    # ordre d'essai : posé par l'interface, du plus précis au plus vague (app.js, K.chargerTextes)
    return json.dumps({'exact': exact, 'patterns': [motifs[k] for k in sorted(motifs)]},
                      ensure_ascii=False, indent=0, sort_keys=True) + '\n'


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    t = construire()
    if '--check' in sys.argv[1:]:
        sys.exit(0 if OUT.is_file() and OUT.read_text(encoding='utf-8') == t else 1)
    OUT.write_text(t, encoding='utf-8')
    d = json.loads(t)
    print(f'{OUT.relative_to(R)} : {len(d["exact"])} textes, {len(d["patterns"])} motifs')
