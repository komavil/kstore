# SPDX-License-Identifier: AGPL-3.0-or-later
"""Redémarrage « nettoyage » dans un cluster : un seul nœud à la fois, quel que soit le motif et à chaque reprise.

Avant d'accepter de redémarrer, un nœud obtient l'accord de chaque autre nœud, par le canal TCP signé de kstore-ha. Un nœud qui a
donné son accord n'en donne pas d'autre, ne redémarre pas pour un « nettoyage » et n'entre pas en maintenance tant que l'accord
n'est pas rendu ou expiré. Les accords sont pris dans l'ordre des noms, le sien compris à sa place : deux demandes simultanées se
croisent sur le premier nœud, une seule passe, jamais zéro par blocage mutuel. Nœud muet, ou d'une version qui ne connaît pas cette
question : pas d'accord.

Rendu : au retour du nœud, copies à jour des deux côtés et version validée ; ou quand le redémarrage n'a pas eu lieu (socle, ou
ABANDON). Un accord non rendu (message perdu) est vérifié auprès de son demandeur, et expire seul au bout de DUREE : un nœud mort
ne bloque pas l'autre pour toujours.

État dans un fichier de root, gardé d'un démarrage à l'autre : {'mien': …, 'accorde': …}. Durées sur l'horloge du démarrage, qui ne
saute pas avec l'heure ; une entrée d'un démarrage précédent repart de zéro (jamais expirée trop tôt). Tout passe par le moteur, un
seul processus : _verrou suffit, et aucune question n'est posée à un autre nœud en le tenant."""
from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import threading

from .. import majcluster, voie
from . import ha, ha_voie, hacle, priorite
from .plan import PlanError
from .sysrun import log, read, write_atomic

ETAT = '/var/lib/kstore-agent/redemarrage.json'
CAP = 'redemarrage'                     # annoncée dans les battements (had.CAPACITES)
DUREE = 3600                            # un accord ne vaut plus rien ensuite
ABANDON = 300                           # accord obtenu, arrêt toujours pas commencé : redémarrage abandonné
ACQUISITION = 120                       # tous les accords doivent être obtenus dans ce délai
VERIFIER = 300                          # accord donné depuis plus longtemps : son demandeur le tient-il encore ?
DELAI = 15                              # secondes, par adresse d'un autre nœud
ID_RE = re.compile(r'[0-9a-f]{32}')

MAINTENANCE = 'nœud en maintenance HA'
ENTREE = 'entrée en maintenance en cours'
TRANSITION = 'bascule de la haute disponibilité en cours'
ARRET = 'arrêt ou redémarrage déjà en cours'
ESSAI = 'version à l\'essai, démarrage pas encore déclaré sain'
DEJA = 'un redémarrage de {} est déjà demandé ou pas encore terminé'
MUET = '{} ne répond pas : pas d\'accord'
ANCIEN = '{} a une version de kstore qui ne sait pas donner son accord : redémarrage automatique suspendu tant que tous les nœuds ' \
         'n\'ont pas une version qui le sait'
LENT = 'accords obtenus trop lentement'
PERDUE = 'demande annulée entre-temps'

_verrou = threading.RLock()
_vus: dict[str, float] = {}             # entrée d'un démarrage précédent → première fois vue dans celui-ci
_entrees: list[int] = []                # entrées en maintenance en cours
_demandes: list[int] = []               # demande de ce nœud en cours : une seule, la seconde annulerait chez les autres l'accord de la première


# ================================================================================================ état
def _lisible(cle: str, e) -> bool:
    return isinstance(e, dict) and isinstance(e.get('t'), (int, float)) and \
        all(isinstance(e.get(x), str) for x in ('id', 'boot', 'qui' if cle == 'accorde' else 'etat'))


def _lire() -> dict:
    try:
        d = json.loads(read(ETAT, '') or '{}')
        if isinstance(d, dict) and all(_lisible(c, e) for c, e in d.items()):
            return d
    except (OSError, ValueError):
        pass
    return {'accorde': {'qui': '?', 'id': '', 'boot': '', 't': 0}}         # illisible : tenu pour un accord donné, il expire


def _ecrire(d: dict) -> None:
    if d:
        write_atomic(ETAT, json.dumps(d), 0o600)
    else:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(ETAT)
        _vus.clear()


def _ici(e: dict) -> bool:
    return e.get('boot') == ha._boot_id()


def _age(e: dict) -> float:
    t = voie._horloge()
    return t - (float(e['t']) if _ici(e) else _vus.setdefault(str(e.get('id')), t))


def _autres(c: dict) -> list[str]:
    return [n['name'] for n in c['nodes'] if n['name'] != c['node']] if ha.mode(c) == 'n3' else [c['peer']]


def _vivant(d: dict, cle: str, c: dict) -> dict | None:
    """Entrée encore valable."""
    e = d.get(cle)
    if not e or _age(e) > DUREE or (cle == 'accorde' and e.get('qui') not in (*_autres(c), '?')):
        return None
    return e


def _tenue(d: dict, c: dict, sauf: str | None = None) -> str | None:
    """Redémarrage de ce nœud, ou accordé à un autre que `sauf`."""
    if _vivant(d, 'mien', c):
        return DEJA.format(c['node'])
    g = _vivant(d, 'accorde', c)
    return DEJA.format(g['qui']) if g and g['qui'] != sauf else None


# ================================================================================================ ce nœud peut-il ?
def _essai() -> bool:
    from .. import socle_kstore
    if not socle_kstore.actif():
        return False
    s = socle_kstore.socle()
    return bool(s.en_essai() or (s.deux_images() and s._couches().essai_en_cours()))


def _replication(c: dict) -> str | None:
    for r in ha.ressources(c):
        d = ha.drbd(r)
        if (d.get('cs'), d.get('disk'), d.get('peer_disk')) != ('Connected', 'UpToDate', 'UpToDate'):
            return f'réplication non à jour ({r} {d.get("cs")} {d.get("disk")}/{d.get("peer_disk")})'
    return None


def _empeche(c: dict, demande: bool = False) -> str | None:
    """Raison pour laquelle ce nœud ne peut ni redémarrer ni rester seul pendant qu'un autre redémarre. demande : un administrateur
    redémarre ce nœud, il n'attend pas la fin d'un essai."""
    st = ha.state()
    if st.get('maintenance') or st.get('arret') or st.get('coupe_repl') or st.get('coupe_lien'):
        return MAINTENANCE
    if _entrees:
        return ENTREE
    if hacle.ouvert():
        return ha_voie.CLE
    if voie.en_pause():
        return voie.BASCULE
    if (voie._lire(majcluster.ETAT) or {}).get('etat') == 'en_cours':
        return voie.MAJ_CLUSTER
    if priorite.transition_ha():
        return TRANSITION
    if voie.arret_en_cours():
        return ARRET
    if not demande and _essai():
        return ESSAI
    return _replication(c)


# ================================================================================================ demander
def _poser(c: dict, motif: str, id_: str) -> str | None:
    with _verrou:
        d = _lire()
        if r := _tenue(d, c) or _empeche(c, motif == 'demande'):
            return r
        d.pop('accorde', None)                               # expiré
        _ecrire(dict(d, mien={'id': id_, 'etat': 'demande', 'motif': motif, 'boot': ha._boot_id(), 't': voie._horloge()}))
    return None


def _conclure(c: dict, motif: str, id_: str, debut: float) -> str | None:
    with _verrou:
        d = _lire()
        if (d.get('mien') or {}).get('id') != id_:
            return PERDUE
        if r := _empeche(c, motif == 'demande'):
            return r
        if voie._horloge() - debut > ACQUISITION:
            return LENT
        _ecrire(dict(d, mien=dict(d['mien'], etat='accordee', t=voie._horloge())))
    return None


def _question(c: dict, nom: str, action: str, id_: str) -> dict | None:
    return ha_voie.question(c, nom, {'k': 'redemarrage', 'action': action, 'id': id_, 'cluster': c['cluster']}, DELAI)


def _demander(c: dict, nom: str, id_: str) -> str | None:
    caps = ha.capacites_des_autres(c).get(nom)
    if caps is not None and CAP not in caps:
        return ANCIEN.format(nom)
    m = _question(c, nom, 'prendre', id_)
    if m is None:
        return MUET.format(nom)
    return None if m.get('accord') is True else f'{nom} refuse : {str(m.get("raison") or "?")[:300]}'


def reserver(motif: str) -> dict:
    """Accord pour redémarrer ce nœud (crochet SOCLE_NETTOYAGE_PRET) : {'accord': bool, 'raison': texte}."""
    c = ha.conf()
    if not c:
        return {'accord': True, 'raison': 'sans haute disponibilité'}
    id_, debut, demandes = secrets.token_hex(16), voie._horloge(), []
    with _verrou:                                            # refus d'ici connu : personne n'est dérangé
        raison = DEJA.format(c['node']) if _demandes else _tenue(_lire(), c) or _empeche(c, motif == 'demande')
        if raison:
            return {'accord': False, 'raison': raison}
        _demandes.append(1)
    try:
        return _reserver(c, motif, id_, debut, demandes)
    finally:
        with _verrou:
            _demandes.pop()


def _reserver(c: dict, motif: str, id_: str, debut: float, demandes: list[str]) -> dict:
    raison = None
    try:
        for nom in sorted([*_autres(c), c['node']]):
            if nom == c['node']:
                raison = _poser(c, motif, id_)
            else:
                demandes.append(nom)                         # avant la question : un accord dont la réponse se perd est rendu aussi
                raison = _demander(c, nom, id_)
            if raison:
                break
        raison = raison or _conclure(c, motif, id_, debut)
    except BaseException:
        _rendre(c, id_, demandes)
        raise
    if raison:
        _rendre(c, id_, demandes)
        return {'accord': False, 'raison': raison}
    log(f'haute disponibilité : redémarrage de {c["node"]} ({motif}) accordé par {", ".join(demandes)}')
    return {'accord': True, 'raison': f'réplication à jour des deux côtés, accord de {", ".join(demandes)}'}


# ================================================================================================ rendre
def _rendre(c: dict, id_: str, noms: list[str]) -> None:
    """Un nœud qui n'entend pas ce message le vérifie de lui-même (veiller)."""
    with _verrou:
        d = _lire()
        if (d.get('mien') or {}).get('id') == id_:
            d.pop('mien')
            _ecrire(d)
    for nom in noms:
        try:
            _question(c, nom, 'rendre', id_)
        except Exception as e:  # noqa: BLE001
            log(f'haute disponibilité : accord de redémarrage pas rendu à {nom} : {e}')


def abandonner() -> dict:
    """Redémarrage accordé puis abandonné, dit par le socle (« apres nettoyage »)."""
    c = ha.conf()
    with _verrou:
        m = _lire().get('mien') or {}
    if not c or not m or not _ici(m) or m.get('etat') != 'accordee' or voie.arret_en_cours():
        return {'rendu': False}
    _rendre(c, m['id'], _autres(c))
    log(f'haute disponibilité : redémarrage de {c["node"]} abandonné, accord rendu')
    return {'rendu': True}


# ================================================================================================ répondre
def repondre(a: dict) -> dict:
    """Question d'un autre nœud, authentifiée par kstore-ha (qui = signataire du message)."""
    qui, id_, nonce, action = a.get('qui'), a.get('id'), a.get('nonce'), a.get('action')
    if not all(isinstance(x, str) and ID_RE.fullmatch(x) for x in (id_, nonce)):
        raise ValueError('numéros attendus')
    c = ha.conf()
    if not c or a.get('cluster') != c['cluster'] or qui not in _autres(c):
        raise ValueError('nœud ou cluster inconnu')
    with _verrou:
        d = _lire()
        g = d.get('accorde') or {}
        if action == 'prendre':
            r = _tenue(d, c, sauf=qui) or _empeche(c)
            if not r and g.get('id') != id_:
                d.pop('mien', None)                          # expiré
                _ecrire(dict(d, accorde={'qui': qui, 'id': id_, 'boot': ha._boot_id(), 't': voie._horloge()}))
                log(f'haute disponibilité : accord donné au redémarrage de {qui}')
            out = {'accord': not r, 'raison': r or ''}
        elif action == 'rendre':
            if (g.get('qui'), g.get('id')) == (qui, id_):
                d.pop('accorde')
                _ecrire(d)
            out = {'accord': True}
        elif action == 'tient':
            # état illisible : ce nœud ne sait plus s'il redémarre ; l'accord reste chez l'autre et expire
            out = {'tient': (d.get('mien') or {}).get('id') == id_ or g.get('qui') == '?'}
        else:
            raise ValueError('action : prendre, rendre ou tient')
    return {'nonce': nonce, 'node': c['node'], 'cluster': c['cluster'], **out}


# ================================================================================================ maintenance, état
@contextlib.contextmanager
def entree_maintenance(on: bool = True):
    """Autour de l'entrée de ce nœud en maintenance : refusée pendant le redémarrage d'un nœud ; aucun accord donné entre-temps."""
    c = ha.conf() if on else None
    if not c:
        yield
        return
    with _verrou:
        if r := en_cours():
            raise PlanError(f'{r} : réessayer quand il est de retour')
        _entrees.append(1)
    try:
        yield
    finally:
        with _verrou:
            _entrees.pop()


def en_cours() -> str | None:
    """Redémarrage accordé à un autre nœud, ou de celui-ci pas encore commencé (une fois revenu, il peut entrer en maintenance)."""
    c = ha.conf()
    if not c:
        return None
    d = _lire()
    if d.get('mien') and not _ici(d['mien']):
        d.pop('mien')
    return _tenue(d, c)


# ================================================================================================ chaque minute
def _fini(c: dict, m: dict) -> bool:
    """Ma demande n'a plus d'objet."""
    if _age(m) > DUREE:
        return True
    if not _ici(m):                                          # revenu : attendre d'être de nouveau utile à l'autre nœud
        return m.get('etat') != 'accordee' or bool(ha.state().get('maintenance')) or not (_replication(c) or _essai())
    if m.get('etat') != 'accordee':
        return _age(m) > ACQUISITION + 60                    # moteur arrêté pendant la demande
    return _age(m) > ABANDON and not voie.arret_en_cours()


def veiller() -> None:
    c = ha.conf()
    with _verrou:
        d = _lire()
        if not c:
            if d:
                _ecrire({})
            return
        if d.get('accorde') and not _vivant(d, 'accorde', c):
            log(f'haute disponibilité : accord de redémarrage de {d["accorde"].get("qui")} expiré')
            d.pop('accorde')
            _ecrire(d)
        m, g = d.get('mien'), d.get('accorde')
    if m and _fini(c, m):
        _rendre(c, m['id'], _autres(c))
    if g and g['qui'] != '?' and _age(g) > VERIFIER:
        r = _question(c, g['qui'], 'tient', g['id'])
        if r and r.get('tient') is False:
            with _verrou:
                d = _lire()
                if (d.get('accorde') or {}).get('id') == g['id']:
                    d.pop('accorde')
                    _ecrire(d)
                    log(f'haute disponibilité : accord de redémarrage de {g["qui"]} levé, il ne le tient plus')
