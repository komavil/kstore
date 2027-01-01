# SPDX-License-Identifier: AGPL-3.0-or-later
"""Travaux en cours de l'interface, annoncés au moteur root de l'appliance : un fichier vide par travail,
nommé <nom>-<numéro> et daté de son début (horloge de la machine, insensible à un changement d'heure), en RAM dans
/run/kstore-api/travaux, sinon dans /var/lib/kstore/travaux. La mise en service d'une mise à jour attend leur fin
(kstore/voie.py, qui borne cette attente). Ces fichiers n'autorisent et n'interdisent rien d'autre ; dossier vidé au démarrage.

Dans l'autre sens, le moteur pose une pause (/run/kstore/pause.json) juste avant la bascule : aucun nouveau travail ne démarre,
l'interface répond 503. La pause expire seule. Version démarrée pas encore confirmée (essai.json, à côté) : seuls les travaux qui
changent les données (kstore/api/main.py, DONNEES) sont refusés. Hors appliance, elle n'existe jamais."""
from __future__ import annotations

import contextlib
import itertools
import json
import os
import shutil
import time

# durée au-delà de laquelle un travail est tenu pour bloqué et ne retient plus rien, en secondes
DUREES = {'envoi': 24 * 3600, 'tache': 24 * 3600, 'requete': 900}
PAUSE, ESSAI = '/run/kstore/pause.json', '/run/kstore/essai.json'
RAM = '/run/kstore-api'
_dossiers: tuple[str, ...] = ()
_numeros = itertools.count(1)


class EnPause(RuntimeError):
    """Refus clair (HTTP 503) pendant une mise en service."""


def demarrer(etat: str) -> None:
    """Une fois au démarrage de l'interface : restes d'un arrêt brutal effacés, un lien laissé là compris."""
    global _dossiers
    _dossiers = tuple(os.path.join(d, 'travaux') for d in (RAM, etat))
    for d in _dossiers:
        with contextlib.suppress(OSError):
            if os.path.islink(d) or os.path.isfile(d):
                os.unlink(d)
        shutil.rmtree(d, ignore_errors=True)


def _annoncer(nom: str) -> str | None:
    for d in _dossiers:
        f = os.path.join(d, f'{nom}-{next(_numeros)}')
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
            os.close(os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
            os.utime(f, (time.clock_gettime(time.CLOCK_BOOTTIME),) * 2)
            return f
        except OSError as e:
            print(f'travail {nom} non annoncé dans {d} : {e}', flush=True)
    return None


def en_pause() -> bool:
    return _posee(PAUSE)


def en_essai() -> bool:
    return _posee(ESSAI)


def _posee(chemin: str) -> bool:
    try:
        with open(chemin, encoding='utf-8') as f:
            return time.clock_gettime(time.CLOCK_BOOTTIME) < float(json.loads(f.read(4096))['fin'])
    except (OSError, ValueError, KeyError, TypeError):
        return False


@contextlib.contextmanager
def en_cours(nom: str, refuser: bool = True):
    """Annoncé AVANT de lire la pause ; le moteur pose la pause avant de lire les annonces : l'un des deux voit toujours l'autre.
    Pause déjà là : refusé sans rien annoncer. `refuser` faux : suite d'une requête déjà acceptée.
    Disque de données plein : sans effet, l'annonce est en RAM ; les deux pleins : travail fait, non annoncé. Annonce retirée quoi qu'il arrive."""
    if nom not in DUREES:
        raise ValueError(nom)
    if refuser and en_pause():
        raise EnPause
    f = _annoncer(nom)
    try:
        if refuser and en_pause():
            raise EnPause
        yield
    finally:
        if f is not None:
            with contextlib.suppress(OSError):
                os.unlink(f)
