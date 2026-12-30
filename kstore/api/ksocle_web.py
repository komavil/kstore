# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fichiers d'interface de ksocle servis par kstore sous ``/ksocle/…``, depuis la copie figée (kstore/_vendor/ksocle/web) :
rien n'est recopié dans les statiques de kstore, une mise à jour de ksocle (tools/integrer.py) les met à jour."""
from __future__ import annotations

import ksocle


def dossier() -> str:
    return ksocle.chemin_web()
