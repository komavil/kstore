"""Contre-revue de sécurité 1.9.3, S2-4 (corrigé en 1.9.5 par ksocle 0.4.1) : un .kbak forgé (phrase connue) dont
l'archive se décompresse en un volume démesuré ne doit plus remplir le disque ni la mémoire du moteur root : la
décompression s'arrête à la limite (KBAK_MAX_DECOMPRESSE, plafonnée par la place libre), avant toute extraction."""
import pytest

from kstore import appbackup
from kstore._vendor.ksocle import kbak

PHRASE = 'phrase de passe de test'
MIO = 1 << 20


def _bombe(taille: int) -> bytes:
    return kbak.creer_octets([('data/zeros.bin', bytes(taille))], PHRASE, app='kstore', version='1.9.5', hote='h')


def test_bombe_zstd_refusee(monkeypatch):
    data = _bombe(64 * MIO)
    assert len(data) < 64 * 1024                    # quelques Kio sur le disque, 64 Mio une fois décompressés
    monkeypatch.setenv('KBAK_MAX_DECOMPRESSE', str(4 * MIO))
    with pytest.raises(appbackup.Erreur):
        appbackup.ouvrir(data, PHRASE, '1.9.5')


def test_ksocle_041_plafonne_la_decompression():
    assert kbak.limite_decompression('/', None) <= kbak.MAX_DECOMPRESSE
