"""Priorité de la haute disponibilité sur les tâches de fond (1.9.3).

Compteur des transitions HA (promotion, rétrogradation, rattachement, résolution, reconnexion) arrivées ou en cours.
Module à part : kstore-agent tourne en « python -m kstore.agent.server » (module __main__) ; un état gardé dans
server.py serait dédoublé pour qui l'importe sous son nom.
"""
from __future__ import annotations

import threading

_n = 0
_lock = threading.Lock()


def debut():
    global _n
    with _lock:
        _n += 1


def fin():
    global _n
    with _lock:
        _n = max(0, _n - 1)


def transition_ha() -> bool:
    """Vrai pendant une transition HA : les tâches de fond qui touchent le stockage cèdent la place."""
    return _n > 0
