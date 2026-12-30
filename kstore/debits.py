# SPDX-License-Identifier: AGPL-3.0-or-later
"""Débit actuel des liens du schéma HA (1.9.7).

Demande (2026-12-27) : « Sur le schéma Ha donne pour chaque lien la vitesse en Go/s », puis : seulement le débit actuel,
sans historique. Le débit est calculé entre deux relevés des compteurs (au moins ECART s d'écart) :
- cartes réseau : /sys/class/net/<carte>/statistics/{rx,tx}_bytes (octets reçus + envoyés) ;
- réplication DRBD : /proc/drbd, champs ns (envoyé) et nr (reçu), en Kio (DRBD 8.4).
Rien n'est écrit sur disque : le démon kstore-ha garde le relevé précédent en mémoire et met les débits dans ses
battements (le pair affiche ceux de l'autre nœud) et dans son état (GET /api/ha, daemon.debits)."""
from __future__ import annotations

import os
import re
import time

NET = '/sys/class/net'
ECART = 5.0            # s : écart minimal entre deux relevés (un relevé par seconde serait trop bruité)
MAX_CARTES = 64


def lire_cartes(racine: str = NET) -> dict[str, int]:
    """Octets reçus + envoyés de chaque carte (sauf lo)."""
    out = {}
    try:
        noms = sorted(os.listdir(racine))
    except OSError:
        return out
    for n in noms[:MAX_CARTES + 1]:
        if n == 'lo':
            continue
        try:
            with open(f'{racine}/{n}/statistics/rx_bytes') as a, open(f'{racine}/{n}/statistics/tx_bytes') as b:
                out[n] = int(a.read()) + int(b.read())
        except (OSError, ValueError):
            continue
    return out


MINEURS = {'10': 'kha', '11': 'khb', '12': 'khc'}


def lire_drbd(texte: str) -> dict[str, int]:
    """Octets envoyés + reçus de chaque ressource kstore (/proc/drbd, ns et nr en Kio)."""
    out = {}
    for m in re.finditer(r'^\s*(\d+): cs:.*?\n\s*ns:(\d+) nr:(\d+)', texte or '', re.M):
        r = MINEURS.get(m[1])
        if r:
            out[r] = (int(m[2]) + int(m[3])) * 1024
    return out


def debits(avant: dict[str, int], apres: dict[str, int], dt: float) -> dict[str, int]:
    """Octets par seconde entre deux relevés ; compteur revenu en arrière (carte recréée, ressource relancée) : la
    valeur est ignorée."""
    if dt <= 0:
        return {}
    return {k: int((v - avant[k]) / dt) for k, v in apres.items() if k in avant and v >= avant[k]}


class Mesureur:
    def __init__(self, lire_net=lire_cartes, lire_proc=None, horloge=time.monotonic):
        self.lire_net, self.horloge = lire_net, horloge
        self.lire_proc = lire_proc or (lambda: open('/proc/drbd').read() if os.path.exists('/proc/drbd') else '')
        self.prec: tuple[float, dict, dict] | None = None
        self.dernier: dict = {'if': {}, 'drbd': {}}

    def mesurer(self) -> dict:
        """Débits (octets/s) du dernier intervalle d'au moins ECART s : {'if': {carte: o/s}, 'drbd': {res: o/s}}."""
        t = self.horloge()
        if self.prec and t - self.prec[0] < ECART:
            return self.dernier
        try:
            dr = lire_drbd(self.lire_proc())
        except OSError:
            dr = {}
        net = self.lire_net()
        if self.prec:
            dt = t - self.prec[0]
            self.dernier = {'if': debits(self.prec[1], net, dt), 'drbd': debits(self.prec[2], dr, dt)}
        self.prec = (t, net, dr)
        return self.dernier


def texte(o: int | float | None) -> str:
    """Même règle que la page (K.debit) : Go/s à partir de 1 Go/s, sinon Mo/s (unités décimales du réseau)."""
    if o is None:
        return ''
    if o >= 1e9:
        return f'{o / 1e9:.2f} Go/s'.replace('.', ',')
    m = o / 1e6
    return (f'{m:.1f} Mo/s' if m < 10 else f'{m:.0f} Mo/s').replace('.', ',')


ROLES = (('mgmt', 'mgmt_iface'), ('storage', 'iface'), ('replication', 'rep_iface'))


def _carte(ifs: dict, iface) -> dict | None:
    if not iface:
        return None
    v = (ifs or {}).get(iface)
    return {'iface': iface, 'o': v}


def par_noeud(a: dict, d: dict) -> dict:
    """Débit de chaque lien du schéma HA, par nœud et par rôle : {nœud: {'mgmt'|'storage'|'replication': {iface, o}}}.

    Chaque nœud a ses propres cartes pour chaque rôle (sur l'un ens192 = management et ens224 = stockage, sur l'autre
    l'inverse) : le débit vient toujours des compteurs DU nœud (ce nœud : daemon.debits ; un pair : son battement,
    champ « deb ») et de la carte qui porte CE rôle sur CE nœud, jamais d'un nom de carte repris d'un autre nœud.
    Le lien HA (battements) passe par la carte de réplication et par le management : pas de carte à part.
    o : octets/s, None si pas encore mesuré."""
    a, d = a or {}, d or {}
    out = {}
    if a.get('node'):
        ifs = ((d.get('debits') or {}).get('if')) or {}
        out[a['node']] = {r: _carte(ifs, a.get(k)) for r, k in ROLES}
    pairs = dict(d.get('peers') or {})
    if a.get('peer') and isinstance(d.get('peer'), dict):
        pairs[a['peer']] = d['peer']
    for nom, p in pairs.items():
        if not isinstance(p, dict) or nom == a.get('node'):
            continue
        ifs = ((p.get('deb') or {}).get('if')) or {}
        out[nom] = {r: _carte(ifs, p.get(k)) for r, k in ROLES}
    return out
