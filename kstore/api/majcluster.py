# SPDX-License-Identifier: AGPL-3.0-or-later
"""API « Mettre à jour le cluster » (1.9.7) : /api/ha/maj-cluster (alias /api/v1/ha/maj-cluster).

Le travail est fait par le démon kstore-ha (kstore/had.py, MajCluster) ; les règles sont dans kstore/majcluster.py ;
la doc dans docs/maj-cluster.md.

  GET  /api/ha/maj-cluster                 (lecteur)  plan, progression de chaque nœud, journal horodaté
  POST /api/ha/maj-cluster/essai           (admin)    essai à blanc : contrôles préalables et plan, rien n'est changé
  POST /api/ha/maj-cluster                 (admin)    lancer maintenant ou planifier dans une fenêtre de maintenance ;
                                                      nom du cluster + ré-authentification, jamais par jeton d'API ;
                                                      attente_vsphere : verdict du plugin vCenter attendu à chaque nœud
  POST /api/ha/maj-cluster/arreter         (admin)    planifiée : annulée ; en cours : le nœud en cours finit, le
                                                      suivant ne commence pas
  POST /api/ha/maj-cluster/acquitter       (admin)    plan terminé, arrêté ou annulé rangé dans l'historique ;
                                                      alerte levée
"""
from __future__ import annotations

import datetime

from fastapi import APIRouter, Body, Depends, HTTPException, Request

from . import agent, auth, db
from .auth import User, need

router = APIRouter()


def _ctl(op: str, args: dict | None = None, timeout: int = 60):
    from .main import _ha_ctl
    return _ha_ctl(op, args, timeout=timeout)


def _actor(u: User) -> str:
    return f'{u.name} ({u.role})'


def _ip(request: Request) -> str:
    return request.client.host if request.client else '?'


def _instant(v, quoi: str) -> float | None:
    """Heure de la fenêtre : nombre (epoch) ou texte ISO 8601 (« 2026-12-28T02:00 », heure locale de la machine si
    sans fuseau)."""
    if v in (None, ''):
        return None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v)
    if isinstance(v, str) and len(v) <= 40:
        try:
            d = datetime.datetime.fromisoformat(v)
        except ValueError:
            pass
        else:
            return d.timestamp() if d.tzinfo else d.astimezone().timestamp()
    raise HTTPException(400, f'{quoi} : date et heure ISO 8601 attendues')


def fenetre_de(body: dict) -> dict | None:
    f = body.get('fenetre')
    if not f:
        return None
    if not isinstance(f, dict):
        raise HTTPException(400, 'fenetre : objet {debut, fin} attendu')
    debut, fin = _instant(f.get('debut'), 'début de la fenêtre'), _instant(f.get('fin'), 'fin de la fenêtre')
    if debut is None:
        raise HTTPException(400, 'début de la fenêtre attendu')
    if fin is not None and fin <= debut:
        raise HTTPException(400, 'la fin de la fenêtre doit suivre son début')
    return {'debut': debut, 'fin': fin}


def source_de(body: dict) -> str:
    s = body.get('source') or 'github'
    if s not in ('github', 'fichiers'):
        raise HTTPException(400, 'source : github ou fichiers')
    return s


def _cluster() -> str:
    st = agent.http('ha.status')
    if not st.get('enabled'):
        raise HTTPException(400, 'haute disponibilité non configurée')
    return str(st.get('cluster') or '')


@router.get('/api/ha/maj-cluster')
def maj_etat(u: User = Depends(need('reader'))):
    return _ctl('majc_etat', timeout=30)


@router.post('/api/ha/maj-cluster/essai')
def maj_essai(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    _cluster()
    r = _ctl('majc_essai', {'source': source_de(body), 'actor': _actor(u)}, timeout=900)
    db.audit(_actor(u), _ip(request), 'ha.maj_cluster.essai', '', {'ok': r.get('ok'),
             'refus': [c['id'] for c in r.get('controles') or [] if not c.get('ok')]}, result='ok' if r.get('ok') else 'refused')
    return r


@router.post('/api/ha/maj-cluster')
def maj_lancer(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    cl = _cluster()
    if body.get('confirm') != cl:
        raise HTTPException(400, 'confirmation : saisir le nom du cluster')
    # met à jour et redémarre chaque nœud : session interactive ré-authentifiée seulement (comme /api/socle/maj)
    auth.require_reauth(u, body.get('totp'), jetons=False)
    fen = fenetre_de(body)
    # attente_vsphere (plugin vCenter kstore-vcenter 1.3.1) : chaque nœud attend le verdict du plugin sur les chemins
    # ESXi avant de passer la main (étape chemins_esxi, POST /api/v1/vsphere/ha/maj-cluster/chemins)
    args = {'source': source_de(body), 'fenetre': fen, 'actor': _actor(u), 'attente_vsphere': body.get('attente_vsphere') is True}
    try:
        r = _ctl('majc_lancer', args, timeout=900)
    except HTTPException as e:
        db.audit(_actor(u), _ip(request), 'ha.maj_cluster', cl, {'raison': str(e.detail)[:500]}, result='refused')
        raise
    p = r.get('plan') or {}
    db.audit(_actor(u), _ip(request), 'ha.maj_cluster', cl, {'id': p.get('id'), 'cible': p.get('cible'),
             'ordre': p.get('ordre'), 'fenetre': fen, 'source': args['source'], 'attente_vsphere': args['attente_vsphere']})
    return r


@router.post('/api/ha/maj-cluster/arreter')
def maj_arreter(request: Request, u: User = Depends(need('admin'))):
    r = _ctl('majc_arreter', {'actor': _actor(u)})
    db.audit(_actor(u), _ip(request), 'ha.maj_cluster.arreter', str(((r or {}).get('plan') or {}).get('id') or ''))
    return r


@router.post('/api/ha/maj-cluster/acquitter')
def maj_acquitter(request: Request, u: User = Depends(need('admin'))):
    r = _ctl('majc_acquitter', {'actor': _actor(u)})
    db.audit(_actor(u), _ip(request), 'ha.maj_cluster.acquitter', '')
    return r
