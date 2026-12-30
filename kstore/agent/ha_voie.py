# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mise en service d'une mise à jour sur un nœud de cluster (kstore/voie.py) : seulement un nœud passif, en maintenance menée au bout,
dont les données sont servies par l'autre nœud au moment même de la décision.

La maintenance de kstore coupe elle-même la réplication (had.py, _entree : bascule, « drbdadm disconnect », lien HA coupé après
accusé). Une réplication coupée n'est donc acceptée que si tout est vrai ; sinon « plus tard » :
  1. ce nœud est passif (DRBD Secondary partout), sa maintenance est finie et c'est elle qui a coupé : preuve écrite par ce moteur
     (PREUVE, dossier de root), jamais par l'interface ni par le démon kstore-ha ;
  2. juste avant la coupure, chaque ressource était connectée et à jour des deux côtés, servie par l'autre nœud ; depuis, les
     générations DRBD de la copie d'ici n'ont pas bougé et rien ne montre une divergence ni une synchronisation commencée ;
  3. l'autre nœud, interrogé maintenant, sert la ressource avec une copie à jour et connaît la génération de la copie d'ici.
Le point 3 passe par le canal TCP signé de kstore-ha, qui répond aussi quand le lien HA (battements) est coupé. C'est root qui
demande, à l'adresse de l'autre nœud, avec un numéro à usage unique : la réponse ne vient pas d'un fichier ni du démon d'ici.

Rien n'est reconnecté ni promu ici : après la bascule, le nœud est toujours en maintenance et passif (ha.startup : disque attaché
sans connexion tant que coupe_repl est noté) et la sortie de maintenance resynchronise comme d'habitude."""
from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import time

from .. import clecluster
from . import ha, hacle
from .sysrun import log, read, write_atomic

PREUVE = '/var/lib/kstore-agent/ha-maintenance.json'
DELAI = 10                              # secondes, par adresse de l'autre nœud
UUID_RE = re.compile(r'[0-9A-F]{16}')

HORS = 'nœud du cluster hors maintenance : mettre ce nœud en maintenance d\'abord (Haute disponibilité)'
ARRETE = 'cluster arrêté : aucun nœud ne sert les données'
CLE = 'renouvellement de la clé du cluster en cours'
REDEMARRE = 'redémarrage d\'un nœud du cluster en cours : attendre son retour'
PAS_FINIE = 'maintenance pas menée au bout, ou copies pas à jour des deux côtés quand elle a commencé'
SERT = 'ce nœud sert encore des données ou en a servi pendant sa maintenance'
COPIE = 'copie de {} sur ce nœud : état inattendu ({})'
DIVERGE = 'copie de {} sur ce nœud : elle a changé pendant la maintenance'
MUET = '{} ne répond pas : impossible de vérifier qu\'il sert les données'
PAIR = '{} ne sert pas {} avec une copie à jour ({})'
INCONNUE = 'copie de {} sur ce nœud inconnue de {} : les deux copies ont divergé'
ANGLAIS = {HORS: 'cluster node not in maintenance: put this node into maintenance first (High availability)',
           ARRETE: 'cluster stopped: no node serves the data', CLE: 'cluster key renewal in progress',
           REDEMARRE: 'a cluster node is restarting: wait for its return',
           PAS_FINIE: 'maintenance not completed, or copies not up to date on both sides when it started',
           SERT: 'this node still serves data, or did so during its maintenance',
           ' sur ce nœud : état inattendu (': ' on this node: unexpected state (',
           ' sur ce nœud : elle a changé pendant la maintenance': ' on this node: it changed during the maintenance',
           ' ne répond pas : impossible de vérifier qu\'il sert les données': ' does not answer: cannot check that it serves the data',
           ' avec une copie à jour (': ' with an up-to-date copy (', ' ne sert pas ': ' does not serve ',
           ' sur ce nœud inconnue de ': ' on this node unknown to ', ' : les deux copies ont divergé': ': the two copies have diverged',
           'copie de ': 'copy of '}


# ================================================================================================ preuve
def relever() -> dict[str, dict]:
    """Juste avant la coupure (ha.coupure) : état de chaque ressource. Ne lève jamais : la maintenance passe avant."""
    try:
        return {r: ha.drbd(r) for r in ha.ressources()}
    except Exception as e:  # noqa: BLE001
        log(f'haute disponibilité : état avant coupure non relevé : {e}')
        return {}


def _a_jour(d: dict) -> bool:
    return d.get('up') is True and (d.get('cs'), d.get('role'), d.get('peer_role'), d.get('disk'), d.get('peer_disk')) == \
        ('Connected', 'Secondary', 'Primary', 'UpToDate', 'UpToDate')


def noter(avant: dict[str, dict]) -> None:
    """Réplication coupée par la maintenance : preuve écrite si tout était à jour, effacée sinon. Disque plein : pas de preuve, la
    maintenance continue et la mise en service demandera un redémarrage complet."""
    oublier()
    try:
        if not avant or set(avant) != set(ha.ressources()) or not all(_a_jour(d) for d in avant.values()):
            return
        gi = {r: ha._gi_local(r) for r in avant}
        if not all(_copie_saine(g) for g in gi.values()):
            return
        write_atomic(PREUVE, json.dumps({'v': 1, 't': int(time.time()), 'cluster': ha.conf()['cluster'], 'finie': False,
                                         'res': {r: _nu(g['uuids'][0]) for r, g in gi.items()}}), 0o600)
    except Exception as e:  # noqa: BLE001
        log(f'haute disponibilité : preuve de maintenance non écrite : {e}')


def finir() -> None:
    """Lien HA coupé après accusé de l'autre nœud : dernière étape de l'entrée en maintenance."""
    try:
        d = _preuve()
        if d:
            write_atomic(PREUVE, json.dumps(dict(d, finie=True)), 0o600)
    except Exception as e:  # noqa: BLE001
        log(f'haute disponibilité : preuve de maintenance non finie : {e}')


def oublier() -> None:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(PREUVE)


def _preuve() -> dict:
    try:
        d = json.loads(read(PREUVE, '') or '{}')
        return d if isinstance(d, dict) and isinstance(d.get('res'), dict) else {}
    except ValueError:
        return {}


# ================================================================================================ copie d'ici
def _nu(u: str) -> str:
    return f'{int(u, 16) & ~1:016X}'            # bit 0 : drapeau « primaire », hors identité


def _copie_saine(g: dict) -> bool:
    """Métadonnées d'une copie passive arrêtée proprement : cohérente, jamais primaire, aucune écriture seule (bitmap nul), aucune
    synchronisation complète demandée."""
    return bool(g) and g['consistent'] == 1 and not (g['primary'] or g['crashed_primary'] or g['full_sync']) \
        and int(g['uuids'][1], 16) & ~1 == 0 and int(g['uuids'][0], 16) & ~1 not in (0, ha.UUID_CREE)


def _ici(c: dict, st: dict) -> str | None:
    p = _preuve()
    if not (st.get('coupe_repl') and st.get('coupe_lien') and p.get('finie') is True and p.get('cluster') == c['cluster']
            and set(p['res']) == set(ha.ressources(c))):
        return PAS_FINIE
    entree = st.get('gen_entree') or {}
    gen = {r: ha.res_state(r) for r in ha.ressources(c)} if ha.multi(c) else {ha.RES: st}
    if st.get('role') == 'active' or any(x.get('role') == 'active' for x in gen.values()) or \
            any(int(x.get('gen') or 0) != int(entree.get(r, -1)) for r, x in gen.items()):
        return SERT
    for r in ha.ressources(c):
        d = ha.drbd(r)
        if d.get('role') == 'Primary':
            return SERT
        # une resynchronisation, une panne de lien ou un split-brain ne laissent pas la ressource StandAlone et entière
        if d.get('cs') != 'StandAlone' or d.get('role') != 'Secondary' or d.get('disk') not in ('UpToDate', 'Outdated', 'Consistent'):
            return COPIE.format(r, f'{d.get("cs", "absente")} {d.get("role", "")} {d.get("disk", "")}'.strip())
        g = ha._gi_local(r)
        if not _copie_saine(g):
            return COPIE.format(r, 'générations DRBD')
        if _nu(g['uuids'][0]) != p['res'][r]:
            return DIVERGE.format(r)
    return None


# ================================================================================================ autre nœud
def sert(nonce) -> dict:
    """Réponse de kstore-ha à « sert » (had.py), état relu à l'instant par le moteur de ce nœud."""
    if not isinstance(nonce, str) or not re.fullmatch(r'[0-9a-f]{32}', nonce):
        raise ValueError('numéro attendu')
    st = ha.status()
    rs = st.get('ressources') or {ha.RES: {**{k: st.get(k) for k in ('role', 'vip_here')}, 'drbd': st.get('drbd') or {}}}
    return {'nonce': nonce, 'node': st.get('node'), 'cluster': st.get('cluster'), 'maintenance': bool(st.get('maintenance')),
            'arret': bool(st.get('arret')), 'pairs_coupes': list(st.get('pairs_coupes') or []), 'gi': ha.gi(),
            'res': {r: {'role': x.get('role'), 'vip': bool(x.get('vip_here')), 'incomplete': r in ha.INCOMPLETES or (not ha.multi() and os.path.lexists(ha.REPRISE_RATEE)),
                        'drbd': d.get('role'), 'disk': d.get('disk'), 'cs': d.get('cs')}
                    for r, x in rs.items() for d in [x.get('drbd') or {}]}}


def _adresses(c: dict, nom: str) -> tuple:
    st = [a.split('/')[0] for n, a in ha.st_pairs(c).items() if n == nom]
    if ha.mode(c) == 'n3':
        n = ha.noeud(c, nom)
        return n['rep_ip'], n['mgmt_ip'], *st
    return c['peer_ip'], c['peer_mgmt'], *st


def question(c: dict, nom: str, req: dict, delai: int = DELAI) -> dict | None:
    """Question posée par root à un autre nœud sur le canal signé, numéro à usage unique ajouté ; None : pas de réponse sûre."""
    from ..had import interroger
    signe, aussi = clecluster.cles((read(ha.KEY, '') or '').strip(), clecluster.lire(hacle.ETAT))
    nonce = secrets.token_hex(16)
    m = interroger(c, nom, _adresses(c, nom), signe, aussi, dict(req, nonce=nonce), delai)
    if not m or not m.get('ok') or m.get('nonce') != nonce or m.get('node') != nom or m.get('cluster') != c['cluster']:
        return None
    return m


def demander(c: dict, nom: str) -> dict | None:
    """État de l'autre nœud."""
    return question(c, nom, {'k': 'sert'})


def _la_bas(c: dict) -> str | None:
    vus: dict[str, dict | None] = {}
    for r in ha.ressources(c):
        nom = ha.partenaire(c, r) if ha.mode(c) == 'n3' else c['peer']
        if nom not in vus:
            vus[nom] = demander(c, nom)
        m = vus[nom]
        if m is None:
            return MUET.format(nom)
        x = (m.get('res') or {}).get(r) or {}
        etat = ' '.join(str(x.get(k)) for k in ('role', 'drbd', 'disk', 'cs'))
        if m.get('maintenance') or m.get('arret') or c['node'] not in (m.get('pairs_coupes') or []) or x.get('incomplete') or \
                not x.get('vip') or (x.get('role'), x.get('drbd'), x.get('disk')) != ('active', 'Primary', 'UpToDate') or \
                x.get('cs') not in ('WFConnection', 'StandAlone'):
            return PAIR.format(nom, r, etat)
        la = [u for u in (m.get('gi') or {}).get(r) or [] if isinstance(u, str) and UUID_RE.fullmatch(u)]
        if _nu(ha._gi_local(r)['uuids'][0]) not in {_nu(u) for u in la if int(u, 16)}:
            return INCONNUE.format(r, nom)
    return None


def raison(pair: bool = True) -> str | None:
    """Raison d'attendre propre au cluster ; None : pas de cluster, ou nœud passif prêt. `pair` faux : sans interroger l'autre
    nœud (page ouverte dans un navigateur)."""
    c = ha.conf()
    if not c:
        return None
    st = ha.state()
    if not st['maintenance']:
        return HORS
    if st.get('arret'):
        return ARRETE
    if hacle.ouvert():
        return CLE
    from . import redemarrage
    if redemarrage.en_cours():
        return REDEMARRE
    return _ici(c, st) or (_la_bas(c) if pair else None)
