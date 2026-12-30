# SPDX-License-Identifier: AGPL-3.0-or-later
"""Renouvellement de la clé du cluster, côté moteur root : écriture de la clé sur CETTE machine (nœud ou témoin).
Protocole, sources DRBD et raisons : kstore/clecluster.py. Les décisions sont dans le démon kstore-ha du nœud pilote.

Tout l'état d'un nœud tient dans un fichier remplacé d'un coup (/etc/kstore/ha-cles.json) ; ha.key et les ressources
DRBD en découlent et sont remis d'accord au démarrage du moteur (reconcilier) si une coupure les a séparés. Chaque
opération peut être rejouée. Aucune ne rend une clé, et aucune n'est écrite dans un journal."""
from __future__ import annotations

import contextlib
import glob
import grp
import hmac
import json
import os
import re
import time

from .. import clecluster as cc
from .. import usbsys
from . import ha, hascelle
from .plan import PlanError
from .sysrun import log, read, run, write_atomic

ETAT = cc.ETAT
_adjust_ok: dict[str, bool] = {}        # dernier « drbdadm adjust » réussi (drbdsetup show muet sur le secret)
_SECRET = re.compile(r'^\s*shared-secret\s+"?([^";\s]+)', re.M)


def lire() -> dict:
    try:
        return cc.lire(ETAT)
    except (OSError, ValueError) as e:
        raise PlanError(f'état du renouvellement de la clé illisible : {e}') from None


def _durable(chemin: str, texte: str):
    """write_atomic, puis le dossier : le renommage survit à une coupure d'alimentation."""
    try:
        proprio = (0, grp.getgrnam('kstore').gr_gid) if os.geteuid() == 0 else None
    except KeyError:
        proprio = None
    hascelle.annoncer(chemin, texte)                    # une étape annoncée aux autres nœuds ne revient jamais en arrière
    write_atomic(chemin, texte, 0o640, proprio)         # lisible par le démon dès qu'il existe
    fd = os.open(os.path.dirname(chemin), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


SUPPORT = '/run/kstore/cle-non-enregistree'       # écrit en RAM, pas encore sur la clé USB (disparaît avec la RAM)


def _changer(chemin: str, texte: str):
    """kstore sur clé USB : /etc est en RAM, enregistré sur la clé par un démon quelques secondes plus tard. Marqué
    AVANT d'écrire : aucune étape n'est annoncée faite tant que support() n'a pas réussi, sinon une coupure rendrait
    une clé que les autres ont effacée."""
    if usbsys.actif():
        with open(SUPPORT, 'w'):
            pass
    _durable(chemin, texte)


def en_attente_support() -> bool:
    return os.path.exists(SUPPORT)


def support() -> dict:
    """Enregistre sur la clé USB (hors du verrou du moteur : jusqu'à 30 s). Lève tant que ce n'est pas fait."""
    if not en_attente_support():
        return {}
    marque = os.stat(SUPPORT).st_mtime_ns
    ok = os.path.exists(usbsys.CONFIRME)            # démarrage d'essai : le démon n'enregistre rien
    if ok:
        usbsys.demander_enregistrement()
        e = json.loads(read(usbsys.ETAT, '{}') or '{}')
        ok = not os.path.exists(usbsys.DEMANDE) and \
            ((e.get('erreur') or {}).get('ts') or 0) < max((e.get('dernier') or {}).get('ts') or 0, 1)
    if not ok:
        raise PlanError('renouvellement de la clé : pas encore enregistré sur la clé USB de cette machine')
    with contextlib.suppress(FileNotFoundError):
        if os.stat(SUPPORT).st_mtime_ns == marque:  # rien d'écrit entre-temps
            os.unlink(SUPPORT)
    return {}


def _ecrire(d: dict):
    _changer(ETAT, json.dumps(d, indent=1))


def _cle() -> str:
    k = (read(ha.KEY, '') or '').strip()
    if not k:
        raise PlanError('haute disponibilité : clé du cluster absente')
    return k


def ouvert() -> bool:
    """Renouvellement ouvert ici, comme nœud ou comme témoin."""
    try:
        w = ha.temoin_conf() or {}
    except ValueError:
        raise PlanError('configuration du témoin illisible (/etc/kstore/witness.json)') from None
    return bool(lire().get('phase') or any(c.get('renouvellement') for c in (w.get('clusters') or {}).values()))


def revoquees() -> list[str]:
    """Empreintes des clés retirées connues de cette machine, comme nœud et comme témoin."""
    w = ha.temoin_conf() or {}
    out = list(lire().get('revoquees') or [])
    for c in (w.get('clusters') or {}).values():
        out += c.get('revoquees') or []
    return out


def refuser_ouvert(quoi: str):
    if ouvert():
        raise PlanError(f'{quoi} : un renouvellement de la clé du cluster est en cours, attendre sa fin (Haute '
                        'disponibilité › Clé du cluster)')


def retenir(empreintes: list[str]):
    """Témoin retiré : les empreintes des clés retirées de son cluster restent connues de la machine."""
    if empreintes:
        d = lire()
        rev = [x for x in d.get('revoquees') or [] if x not in empreintes] + empreintes
        _ecrire(dict(d or {'v': 1, 'phase': None}, revoquees=rev[-cc.REVOQUEES_MAX:]))


def est_revoquee(cle: str) -> bool:
    return cc.revoquee(cle) in revoquees()


def oublier():
    """Nœud qui crée ou rejoint un cluster : aucun renouvellement en cours ; les empreintes des clés retirées restent."""
    d = lire()
    if d.get('phase') or d.get('derniere'):
        _ecrire({'v': 1, 'phase': None, 'revoquees': d.get('revoquees') or []})


# --------------------------------------------------------------------------------------------- relevé
def _secret_en_service(r: str, nouvelle: str) -> str:
    """Secret de la connexion DRBD de r : « nouveau », « ancien », « aucun » (pas de connexion configurée : la suivante
    lira le fichier) ou « inconnu »."""
    p = run(['drbdsetup', 'show', r], check=False, quiet=True)
    txt = p.stdout or ''
    m = _SECRET.search(txt)
    if m:
        return 'nouveau' if hmac.compare_digest(m.group(1), nouvelle) else 'ancien'
    x = ha.drbd(r)
    if not x.get('up') or x.get('cs') in (None, 'StandAlone'):
        return 'aucun'
    return 'nouveau' if _adjust_ok.get(r) else 'inconnu'


def etat() -> dict:
    """Pour la page et le nœud pilote : aucune clé."""
    d, c = lire(), ha.conf()
    out = {k: d.get(k) for k in ('phase', 'id', 'pilote', 't', 'derniere')}
    out['drbd'] = {}
    if en_attente_support():
        out['support'] = True
    ref = d.get('cle_nouvelle') or (_cle() if c and d.get('derniere') else None)
    for r in ha.ressources(c) if c else []:
        x = ha.drbd(r)
        out['drbd'][r] = {k: x.get(k) for k in ('up', 'cs', 'disk', 'peer_disk')}
        if ref:
            out['drbd'][r]['secret'] = _secret_en_service(r, ref)
    return out


# --------------------------------------------------------------------------------------------- opérations d'un nœud
def _valider(ident: str, cle: str | None = None):
    if not cc.ID_RE.fullmatch(ident or ''):
        raise PlanError('renouvellement de la clé : identifiant invalide')
    if cle is not None and not cc.CLE_RE.fullmatch(cle):
        raise PlanError('renouvellement de la clé : clé invalide')


def _pour(ident: str, *phases) -> dict:
    d = lire()
    if d.get('id') != ident or d.get('phase') not in phases:
        raise PlanError('renouvellement de la clé : aucun renouvellement de ce numéro à cette étape sur ce nœud')
    return d


def _controler_pose(avant: dict, ident: str, cle: str, pilote: str, courante: str) -> bool:
    """Vrai s'il faut écrire ; faux si c'est déjà fait. Règle commune au nœud et au témoin."""
    if avant.get('phase') and avant.get('id') == ident:
        if hmac.compare_digest(str(avant.get('cle_nouvelle') or ''), cle):
            return False
        raise PlanError('renouvellement de la clé : une autre clé est déjà posée sous ce numéro')
    if avant.get('phase') == 'active' or (avant.get('phase') and avant.get('pilote') != pilote):
        raise PlanError(f'un autre renouvellement de la clé est ouvert ici (lancé depuis {avant.get("pilote")})')
    if hmac.compare_digest(courante, cle):
        raise PlanError('renouvellement de la clé : nouvelle clé identique à la clé en service')
    return True


def poser(ident: str, cle: str, pilote: str) -> dict:
    """Étape 1 : la nouvelle clé est acceptée ici ; rien d'autre ne change."""
    _valider(ident, cle)
    if not re.fullmatch(ha.NOM, pilote or ''):
        raise PlanError('renouvellement de la clé : demande invalide')
    c = ha.conf()
    if not c:
        raise PlanError('haute disponibilité non configurée')
    d = lire()
    if cc.revoquee(cle) in (d.get('revoquees') or []):
        raise PlanError('renouvellement de la clé : clé déjà retirée du cluster')
    if _controler_pose(d, ident, cle, pilote, _cle()):
        _ecrire({'v': 1, 'phase': 'posee', 'id': ident, 'pilote': pilote, 't': int(time.time()),
                 'cle_nouvelle': cle, 'revoquees': d.get('revoquees') or [], 'derniere': d.get('derniere')})
        log(f'haute disponibilité : nouvelle clé du cluster acceptée (renouvellement {ident}, lancé depuis {pilote})')
    return etat()


def activer(ident: str) -> dict:
    """Étape 2 : ce nœud signe avec la nouvelle clé ; ha.key et les ressources DRBD suivent, sans couper la connexion."""
    _valider(ident)
    d = lire()
    if (d.get('derniere') or {}).get('id') == ident and not d.get('phase'):
        return etat()
    d = _pour(ident, 'posee', 'active')
    if d['phase'] == 'posee':
        _ecrire(dict(d, phase='active', cle_ancienne=_cle()))      # fait foi : une coupure ici est rattrapée ensuite
        log(f'haute disponibilité : nouvelle clé du cluster en service sur ce nœud (renouvellement {ident})')
    _aligner()
    return etat()


def _aligner():
    """ha.key et ressources DRBD d'accord avec l'état « active »."""
    d = lire()
    if d.get('phase') != 'active':
        return
    if not hmac.compare_digest((read(ha.KEY, '') or '').strip(), d['cle_nouvelle']):
        _changer(ha.KEY, d['cle_nouvelle'] + '\n')
    ajuster()


def ajuster() -> None:
    """Ressources DRBD réécrites avec la clé en service puis « drbdadm adjust » : la connexion établie reste ; une
    ressource passée en StandAlone parce que le lien est tombé entre les deux nœuds se reconnecte. Réplication coupée
    volontairement (maintenance) : fichier seulement, la reconnexion viendra de la sortie de maintenance."""
    c, k = ha.conf(), _cle()
    if not c:
        return
    coupe = bool(ha.state().get('coupe_repl'))
    for r in ha.ressources(c):
        write_atomic(ha.res_file(r), ha._res_text(c, k, r), 0o600)
        if coupe or not ha.drbd(r).get('up'):
            continue
        p = run(['drbdadm', 'adjust', r], check=False, quiet=True)
        _adjust_ok[r] = p.returncode == 0
        if p.returncode != 0:
            # la sortie peut contenir la commande, donc le secret : jamais recopiée telle quelle
            log(f'drbdadm adjust {r} : ' + (p.stderr or p.stdout or '').replace(k, '…').strip()[:300])


def adjust(ident: str) -> dict:
    _valider(ident)
    _pour(ident, 'active')
    _aligner()
    return etat()


def confirmer(ident: str) -> dict:
    """Étape 4 : l'ancienne clé est effacée ; il n'en reste que l'empreinte."""
    _valider(ident)
    d = lire()
    if (d.get('derniere') or {}).get('id') == ident and not d.get('phase'):
        return etat()
    d = _pour(ident, 'active')
    _aligner()
    if not hmac.compare_digest(_cle(), d['cle_nouvelle']):
        raise PlanError('renouvellement de la clé : ha.key ne contient pas la nouvelle clé')
    rev = [x for x in d.get('revoquees') or []] + [cc.revoquee(d['cle_ancienne'])]
    _ecrire({'v': 1, 'phase': None, 'revoquees': rev[-cc.REVOQUEES_MAX:],
             'derniere': {'id': ident, 't': int(time.time()), 'pilote': d.get('pilote')}})
    log(f'haute disponibilité : ancienne clé du cluster effacée de ce nœud (renouvellement {ident})')
    return etat()


def annuler(ident: str) -> dict:
    _valider(ident)
    d = lire()
    if d.get('phase') == 'posee' and d.get('id') == ident:
        _ecrire({'v': 1, 'phase': None, 'revoquees': d.get('revoquees') or [], 'derniere': d.get('derniere')})
        log(f'haute disponibilité : renouvellement de la clé {ident} annulé, clé en service inchangée')
    elif d.get('phase') == 'active' and d.get('id') == ident:
        raise PlanError('renouvellement de la clé : nouvelle clé déjà en service sur ce nœud, plus d\'annulation')
    return etat()


def reconcilier():
    """Démarrage du moteur, avant d'écrire les ressources DRBD : ha.key suit l'état « active » laissé par une coupure."""
    d = lire()
    if d.get('phase') == 'active' and (read(ha.KEY, '') or '').strip() != d['cle_nouvelle']:
        _changer(ha.KEY, d['cle_nouvelle'] + '\n')
        log('haute disponibilité : clé du cluster remise d\'accord avec le renouvellement en cours')


def menage():
    """Démarrage du moteur, nœud ou témoin : fichiers temporaires d'une écriture coupée effacés (ils peuvent contenir
    une clé)."""
    for d in {os.path.dirname(ETAT), os.path.dirname(ha.WITNESS_CONF), os.path.dirname(ha.res_file(ha.RES))}:
        for p in glob.glob(f'{d}/.kstore-*'):
            with contextlib.suppress(OSError):
                os.unlink(p)


# --------------------------------------------------------------------------------------------- témoin
def _temoin(cluster: str) -> tuple[dict, dict]:
    w = ha.temoin_conf()
    if not w or cluster not in (w.get('clusters') or {}):
        raise PlanError(f'cette machine n\'est pas le témoin du cluster {cluster}')
    return w, w['clusters'][cluster]


def temoin_resume(c: dict) -> dict:
    """Avancement d'un cluster de witness.json : champs choisis un par un, jamais une clé (rendu aux lecteurs)."""
    r, d = c.get('renouvellement') or {}, c.get('derniere')
    return {**{k: r.get(k) for k in ('phase', 'id', 'pilote', 't')},
            'derniere': {k: d.get(k) for k in ('id', 't', 'pilote')} if d else None}


def temoin_etat(cluster: str) -> dict:
    return dict(temoin_resume(_temoin(cluster)[1]), drbd={}, **({'support': True} if en_attente_support() else {}))


def temoin_cle(action: str, cluster: str, ident: str, cle: str | None = None, pilote: str | None = None) -> dict:
    """Mêmes étapes sur la machine témoin : tout tient dans witness.json, remplacé d'un coup."""
    _valider(ident, cle if action == 'poser' else None)
    w, c = _temoin(cluster)
    r = c.get('renouvellement') or {}
    fini = not r.get('phase') and (c.get('derniere') or {}).get('id') == ident
    if action == 'poser':
        if pilote not in c['nodes']:
            raise PlanError(f'{str(pilote)[:31]} ne fait pas partie du cluster {cluster}')
        if est_revoquee(cle):
            raise PlanError('renouvellement de la clé : clé déjà retirée du cluster')
        if not _controler_pose(r, ident, cle, pilote, c['key']):
            return temoin_etat(cluster)
        c['renouvellement'] = {'phase': 'posee', 'id': ident, 'pilote': pilote, 't': int(time.time()),
                               'cle_nouvelle': cle}
    elif fini:
        return temoin_etat(cluster)
    elif action == 'annuler':
        if r.get('id') != ident or r.get('phase') != 'posee':
            if r.get('phase') == 'active' and r.get('id') == ident:
                raise PlanError('renouvellement de la clé : nouvelle clé déjà en service, plus d\'annulation')
            return temoin_etat(cluster)
        c.pop('renouvellement')
    elif r.get('id') != ident:
        raise PlanError('renouvellement de la clé : aucun renouvellement de ce numéro sur le témoin')
    elif action == 'activer':
        if r['phase'] == 'active':
            return temoin_etat(cluster)
        c['renouvellement'] = dict(r, phase='active', cle_ancienne=c['key'])
        c['key'] = r['cle_nouvelle']
    elif action == 'confirmer':
        if r['phase'] != 'active':
            raise PlanError('renouvellement de la clé : nouvelle clé pas encore en service sur le témoin')
        c.pop('renouvellement')
        c['derniere'] = {'id': ident, 't': int(time.time()), 'pilote': r.get('pilote')}
        c['revoquees'] = ((c.get('revoquees') or []) + [cc.revoquee(r['cle_ancienne'])])[-cc.REVOQUEES_MAX:]
    else:
        raise PlanError('renouvellement de la clé : action inconnue')
    _changer(ha.WITNESS_CONF, json.dumps(w, indent=1))
    log(f'témoin du cluster {cluster} : renouvellement de la clé {ident} : {action}')
    return temoin_etat(cluster)


def temoin_accepter(cluster: str, code: str, actor: str) -> dict:
    """Code de renouvellement collé sur la machine témoin par son administrateur (pas de démon kstore-ha ici)."""
    try:
        d = cc.lire_code(code, cluster)
    except cc.Refus as e:
        raise PlanError(str(e)) from None
    r = temoin_cle('poser', cluster, d['id'], d['cle'], d['pilote'])
    log(f'témoin du cluster {cluster} : code de renouvellement {d["id"]} saisi par {actor}')
    return r
