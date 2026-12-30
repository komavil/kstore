"""Page Haute disponibilité : un schéma n'est dessiné qu'à partir de l'état réel d'un cluster, jamais en exemple."""
import re
from pathlib import Path

STATIQUE = Path(__file__).resolve().parents[2] / 'kstore' / 'api' / 'static'


def test_aucun_schema_d_exemple_dans_l_interface():
    appels = [(f.name, m.group(1)) for f in STATIQUE.rglob('*.js') if f.name != 'ha-schema.js'
              for m in re.finditer(r'K\.haSchema\(\s*(.)', f.read_text(encoding='utf-8'))]
    assert appels, 'plus aucun appel à K.haSchema : test à revoir'
    assert [a for a in appels if a[1] == ')'] == []
