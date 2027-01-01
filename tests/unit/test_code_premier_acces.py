# SPDX-License-Identifier: AGPL-3.0-or-later
"""Interface, console et manuels disent « Code de premier accès » / « First access code »."""
import re
from pathlib import Path

RACINE = Path(__file__).parents[2]
ANCIEN = re.compile(r"codes?[\s'\"]+(?:de l|d)(?:\\?['’]|&#39;)enr[ôo]lement|enroll?ment[\s'\"]+codes?\b", re.I)


def test_un_seul_nom():
    fichiers = [f for d in ('kstore', 'packaging') for f in (RACINE / d).rglob('*')
                if f.suffix in ('.py', '.js', '.json', '.html', '.sh', '.xml', '.service') and not {'_vendor', 'socle-immuable'} & set(f.parts)]
    fichiers += [*RACINE.glob('README*.md'), *(RACINE / 'docs').glob('*.md'), *(RACINE / 'docs/public').glob('*.md')]
    assert len(fichiers) > 50
    assert [str(f.relative_to(RACINE)) for f in fichiers if f.is_file() and ANCIEN.search(f.read_text(encoding='utf-8', errors='replace'))] == []
    en = (RACINE / 'kstore/api/static/i18n/en.json').read_text(encoding='utf-8')
    assert '"Code de premier accès": "First access code"' in en and not re.search(r'enr[ôo]lement|enroll?ment', en, re.I)
