"""Source d'une mise à jour d'image (système immuable) : dossier d'envoi de l'interface ou URL seulement."""
import pytest

from kstore.agent import server
from kstore.agent.plan import PlanError


@pytest.mark.parametrize('src', ['/var/lib/kstore/socle-maj', '/var/lib/kstore/socle-maj/', '/var/lib/kstore/socle-maj/x',
                                 'https://github.com/o/r/releases/download/v1.8.0', 'http://192.0.2.1:8080'])
def test_source_acceptee(src):
    assert server._socle_src({'source': src}) == src


@pytest.mark.parametrize('src', ['/etc', '/var/lib/kstore/socle-maj/../../../etc', '/var/lib/kstore/socle-majx'])
def test_source_refusee(src):
    with pytest.raises(PlanError):
        server._socle_src({'source': src})


def test_source_absente():
    assert server._socle_src({}) is None
