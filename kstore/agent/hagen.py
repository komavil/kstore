# SPDX-License-Identifier: AGPL-3.0-or-later
"""Haute disponibilité : numéro de la configuration commune du cluster. Une absence n'est jamais prise pour une suppression.

Le nœud qui porte la configuration l'augmente à chaque changement. Chaque génération a un numéro croissant, un identifiant au hasard et la
suite des générations d'où elle vient, comme les générations de données de DRBD et le couple admin_epoch / epoch de Pacemaker : deux nœuds
savent ainsi lequel des deux est en retard, et s'ils ont changé chacun de leur côté (sources : docs/ha-copie-gardee.md).

Un état reçu est refusé, sans rien écrire, s'il est plus ancien que celui d'ici, ou s'il ne contient plus un volume, un groupe, un pool ou
un RAID d'ici sans que sa suppression, confirmée par un administrateur, soit dans la liste qui l'accompagne (« retraits »). Un
administrateur choisit alors. Hors de l'empreinte de l'état : une version d'avant, sans numéro, continue d'échanger avec celle-ci."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
import time

from ..schema import DesiredState
from .plan import PlanError
from .sysrun import log, read, write_atomic

FICHIER = '/var/lib/kstore-ha/etat-gen.json'
AVANT = '/var/lib/kstore-ha/etat-avant.json'        # configuration d'ici remplacée par celle d'une autre lignée, ou sans numéro
VERROU = threading.RLock()
HISTOIRE = 2000         # générations gardées ; un nœud absent depuis plus longtemps est traité comme une autre lignée (jamais de suppression)
GENRES = (('raids', 'RAID'), ('zpools', 'pool'), ('volume_groups', 'groupe'), ('volumes', 'volume'))
_ID = re.compile(r'[0-9a-f]{16}')
_CLE = re.compile(r'(raids|zpools|volume_groups|volumes):[^\s:/]{1,64}')


# ------------------------------------------------------------------ règles pures
def contenu(texte: str) -> str:
    return hashlib.sha256((texte or '').encode()).hexdigest()


def objets(d: DesiredState) -> dict[str, int]:
    """Stockage d'un état : « genre:nom » → taille en Gio (volumes)."""
    return {f'{c}:{x.name}': int(getattr(x, 'size_gib', 0) or 0) for c, _ in GENRES for x in getattr(d, c)}


def nommer(cles) -> list[str]:
    t = dict(GENRES)
    return [f'{t[k.split(":", 1)[0]]} {k.split(":", 1)[1]}' for k in sorted(cles)]


def pertes(ici: dict[str, int], recus: dict[str, int], retraits=()) -> list[str]:
    """Stockage d'ici absent de l'état reçu, ou plus petit dedans, sans suppression confirmée."""
    return sorted(k for k, t in ici.items() if (k not in recus and k not in retraits) or (k in recus and recus[k] < t))


def descend(moi: dict, lui: dict) -> bool:
    """La configuration de lui vient de celle d'ici."""
    return moi['id'] == lui['id'] or [moi['n'], moi['id']] in lui['histoire']


def juger(moi: dict | None, lui: dict | None, ici: dict[str, int], recus: dict[str, int], sert: bool) -> tuple[str, list[str], list[str]]:
    """État reçu, comparé à celui d'ici (pur). sert : ce nœud applique aussitôt sa part (actif / actif, 3 nœuds).
    Rend (motif du refus ou « », stockage que l'état reçu n'a plus sans suppression confirmée, suppressions confirmées à appliquer)."""
    if lui is None:                                     # version d'avant : ni numéro ni liste de suppressions
        p = pertes(ici, recus)
        return ('sans_numero' if p and (sert or moi) else ''), p, []
    if moi is None:                                     # ce nœud vient d'être mis à jour
        ok = set(lui['retraits'])
        p = pertes(ici, recus, ok)
        return ('perte' if p and sert else ''), p, sorted(ok & ici.keys() - recus.keys())
    if lui['n'] < moi['n']:
        return 'ancien', pertes(ici, recus), []
    ok = {k for k, n in lui['retraits'].items() if n > moi['n']} if descend(moi, lui) else set()
    p = pertes(ici, recus, ok)
    return ('perte' if p else ''), p, sorted(ok & ici.keys() - recus.keys())


def controler(g) -> dict | None:
    """Numéro reçu d'un autre nœud, contrôlé avant tout usage ; None : version d'avant."""
    if g is None:
        return None
    try:
        n, h, r = g['n'], g['histoire'], g['retraits']
        bon = (type(n) is int and 0 < n < 10**12 and _ID.fullmatch(g['id']) and isinstance(h, list) and len(h) <= HISTOIRE + 1
               and all(type(a) is int and 0 < a <= n and _ID.fullmatch(b) for a, b in h)
               and isinstance(r, dict) and len(r) <= 20000 and all(_CLE.fullmatch(k) and type(v) is int and 0 < v <= n for k, v in r.items())
               and re.fullmatch(r'[0-9a-f]{64}', g['contenu']))
        t = int(g.get('t') or 0)
    except (TypeError, KeyError, ValueError):
        bon = False
    if not bon:
        raise PlanError('copie de l\'état : numéro de configuration invalide')
    return {'n': n, 'id': g['id'], 't': t, 'contenu': g['contenu'], 'histoire': [list(x) for x in h], 'retraits': dict(r)}


# ------------------------------------------------------------------ fichier de ce nœud
def _lire() -> dict:
    try:
        d = json.loads(read(FICHIER) or '{}')
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _ecrire(d: dict):
    os.makedirs(os.path.dirname(FICHIER), exist_ok=True)
    write_atomic(FICHIER, json.dumps(d), 0o600)


def lire() -> dict | None:
    """Génération de la configuration d'ici ; None : jamais numérotée, ou fichier illisible (traité comme tel, donc sans suppression)."""
    try:
        return controler(_lire().get('gen'))
    except PlanError:
        return None


def oublier():
    """Entrée dans un cluster, ou sortie."""
    for p in (FICHIER, AVANT):
        if os.path.lexists(p):
            os.unlink(p)


def _suivante(g: dict | None, texte: str, t: int) -> dict:
    n = (g['n'] if g else 0) + 1
    ident = secrets.token_hex(8)
    h = [*(g['histoire'] if g else []), [n, ident]][-HISTOIRE:]
    return {'n': n, 'id': ident, 't': t, 'contenu': contenu(texte), 'histoire': h,
            'retraits': {k: v for k, v in (g['retraits'] if g else {}).items() if v >= h[0][0]}}


def courante(texte: str, retires=()) -> dict:
    """Nœud qui porte la configuration : génération suivante si elle a changé. retires : suppressions confirmées dans ce changement.
    Un changement venu d'ailleurs que de l'application confirmée n'en note aucune : les autres nœuds refuseront une disparition."""
    with VERROU:
        d, g = _lire(), lire()
        if g and g['contenu'] == contenu(texte) and not retires and not d.get('refus'):
            return g
        if not g or g['contenu'] != contenu(texte) or retires:
            g = _suivante(g, texte, int(time.time()))
            g['retraits'].update(dict.fromkeys(retires, g['n']))
            try:
                la = objets(DesiredState.model_validate_json(texte)) if texte else {}
            except ValueError:
                la = {}
            g['retraits'] = {k: v for k, v in g['retraits'].items() if k not in la}         # recréé depuis
        _ecrire({**{k: v for k, v in d.items() if k != 'refus'}, 'gen': g})
        return g


def noter_application(avant: DesiredState, apres: str, ecrire):
    """Application confirmée par un administrateur : la configuration est écrite (ecrire) et ses suppressions notées sous le même verrou. Un
    arrêt brutal entre les deux laisse une disparition sans suppression notée : les autres nœuds la refusent, rien n'est effacé."""
    with VERROU:
        ecrire()
        la = objets(DesiredState.model_validate_json(apres))
        courante(apres, [k for k in objets(avant) if k not in la])


def etat() -> dict:
    """Pour l'état du nœud, les battements et les alertes."""
    d, g = _lire(), lire()
    return {'etat_gen': {k: g[k] for k in ('n', 'id', 't')} if g else None, 'etat_refus': d.get('refus'), 'etat_inconnus': d.get('inconnus') or []}


def noter_inconnus(noms: list[str]):
    """Stockage présent sur les disques mais absent de la configuration appliquée par la haute disponibilité : laissé tel quel, signalé."""
    with VERROU:
        d = _lire()
        if sorted(d.get('inconnus') or []) != sorted(noms):
            _ecrire({**d, 'inconnus': sorted(noms)})


# ------------------------------------------------------------------ réception
def recevoir(b: dict, avant: DesiredState, sert: bool, manque: list[str]) -> tuple[dict | None, set[str]]:
    """Juge l'état reçu. Rend (refus ou None, « genre:nom » dont la suppression est confirmée). manque : ce que le nœud qui envoie aurait dû
    joindre et que ce nœud a encore (secrets, base SMB, jonction AD)."""
    with VERROU:
        d, moi = _lire(), lire()
        lui, texte = controler(b.get('etat_gen')), b.get('applied') or ''
        recus = objets(DesiredState.model_validate_json(texte)) if texte else {}
        ici = objets(avant)
        motif, p, ok = juger(moi, lui, ici, recus, sert)
        if moi and lui and moi['contenu'] == lui['contenu'] == contenu(texte) and not p:
            motif = ''                                  # même configuration : le numéro du porteur est repris
        if not motif and manque:
            motif = 'incomplet'
        r = {'motif': motif, 'n': lui['n'] if lui else None, 'id': lui['id'] if lui else None, 'hash': str(b.get('hash') or '')[:64],
             'contenu': contenu(texte), 't': int(time.time()), 'date': lui['t'] if lui else None,
             'ici': {k: moi[k] for k in ('n', 't')} if moi else None, 'pertes': nommer(p), 'cles': p, 'manque': manque}
        vu = d.get('refus') or {}
        if motif and vu.get('accord') and vu.get('contenu') == r['contenu'] and vu.get('cles') == p:
            log('haute disponibilité : configuration refusée puis acceptée par un administrateur' + (f' : {", ".join(nommer(p))} retirés' if p else ''))
            return None, set(ok) | {k for k in p if k not in recus}
        if motif:
            _ecrire({**d, 'refus': r})
            return r, set()
        return None, set(ok)


def mettre_de_cote(texte: str):
    if texte:
        os.makedirs(os.path.dirname(AVANT), exist_ok=True)
        write_atomic(AVANT, texte, 0o600)


def adopter(b: dict, permis: set[str], texte_avant: str):
    """État reçu, accepté et écrit : son numéro devient celui d'ici. Suppressions à faire gardées jusqu'à leur application."""
    with VERROU:
        d, moi, lui = _lire(), lire(), controler(b.get('etat_gen'))
        texte = b.get('applied') or ''
        if contenu(texte_avant) != contenu(texte) and (not lui or not moi or not descend(moi, lui)):
            mettre_de_cote(texte_avant)
        if lui is None and moi and moi['contenu'] == contenu(texte):
            lui = moi                                   # version d'avant, même configuration : le numéro d'ici reste vrai
        reste = {k: v for k, v in d.items() if k not in ('refus', 'gen')}
        _ecrire({**reste, 'gen': lui, 'a_retirer': sorted({*(d.get('a_retirer') or []), *permis} - objets_de(texte))})


def objets_de(texte: str) -> set[str]:
    return set(objets(DesiredState.model_validate_json(texte))) if texte else set()


def a_retirer() -> set[str]:
    return {k for k in _lire().get('a_retirer') or [] if isinstance(k, str) and _CLE.fullmatch(k)}


def retires():
    with VERROU:
        d = _lire()
        if d.get('a_retirer'):
            _ecrire({**d, 'a_retirer': []})


# ------------------------------------------------------------------ choix d'un administrateur
def refus() -> dict | None:
    r = _lire().get('refus')
    return r if isinstance(r, dict) else None


def accorder(cles: list[str]):
    """La configuration refusée est acceptée, suppressions comprises ; valable pour elle seule."""
    with VERROU:
        d, r = _lire(), refus()
        if not r:
            raise PlanError('aucune configuration refusée en attente d\'un choix')
        if sorted(cles) != sorted(r.get('cles') or []):
            raise PlanError('la configuration refusée a changé : relire la liste')
        _ecrire({**d, 'refus': {**r, 'accord': True}})


def fusionner_lignees(lui: dict | None):
    """Porteur qui reprend la configuration d'un autre nœud : sa prochaine génération descend des deux et passe devant elles."""
    if not lui:
        return
    with VERROU:
        d, moi = _lire(), lire()
        h = sorted({(a, x) for a, x in [*(moi['histoire'] if moi else []), *lui['histoire']]})[-HISTOIRE:]
        n = max(moi['n'] if moi else 0, lui['n'])
        base = dict(moi or lui, n=n, histoire=[list(x) for x in h], contenu='0' * 64,
                    retraits={k: max((moi or lui)['retraits'].get(k, 0), lui['retraits'].get(k, 0)) for k in {*(moi or lui)['retraits'], *lui['retraits']}})
        _ecrire({**d, 'gen': base})


def unir(ici: DesiredState, lui: DesiredState) -> DesiredState:
    """Configuration d'ici complétée par le stockage que l'autre nœud a en plus, et par ce qui est partagé dessus (pur)."""
    d, r = ici.model_dump(), lui.model_dump()
    for c, _ in GENRES:
        noms = {x['name'] for x in d[c]}
        d[c] += [x for x in r[c] if x['name'] not in noms]
    avant = {x['name']: x for x in ici.model_dump()['volumes']}
    grands = {x['name']: x for x in r['volumes'] if x['name'] in avant and (x.get('size_gib') or 0) > (avant[x['name']].get('size_gib') or 0)}
    for x in d['volumes']:
        if x['name'] in grands:
            x['size_gib'] = grands[x['name']]['size_gib']
    ajoutes = {x['name'] for x in d['volumes']} - avant.keys()
    uids, gids = {x['uid'] for x in d['users']}, {x['gid'] for x in d['groups']}
    gr, us = {x['name'] for x in d['groups']}, {x['name'] for x in d['users']}
    d['groups'] += [x for x in r['groups'] if x['name'] not in gr and x['gid'] not in gids]
    gr = {x['name'] for x in d['groups']}
    d['users'] += [x for x in r['users'] if x['name'] not in us and x['uid'] not in uids
                   and {*x['groups'], *([x['primary_group']] if x['primary_group'] else [])} <= gr]
    for c in ('nfs_exports', 'quotas', 'user_quotas'):
        d[c] += [x for x in r[c] if x['volume'] in ajoutes]
    for c in ('smb_shares', 'snapshot_policies'):
        noms = {x['name'].lower() for x in d[c]}
        d[c] += [x for x in r[c] if x['volume'] in ajoutes and x['name'].lower() not in noms]
    for c, cle, sous in (('iscsi_targets', 'iqn', 'luns'), ('nvme_subsystems', 'nqn', 'namespaces')):
        noms = {x[cle] for x in d[c]}
        d[c] += [x for x in r[c] if x[cle] not in noms and x[sous] and {y['volume'] for y in x[sous]} <= ajoutes]
    if d.get('s3') and r.get('s3'):
        noms = {x['name'] for x in d['s3']['buckets']}
        d['s3']['buckets'] += [x for x in r['s3']['buckets'] if x['volume'] in ajoutes and x['name'] not in noms]
    try:
        return DesiredState.model_validate(d)
    except ValueError as e:
        raise PlanError('les deux configurations ne vont pas ensemble (même disque, même numéro ou même nom pour deux objets) : rien n\'est changé ; '
                        'retirer ou renommer l\'objet en double sur l\'un des nœuds') from e
