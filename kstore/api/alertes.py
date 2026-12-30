# SPDX-License-Identifier: AGPL-3.0-or-later
"""Alertes propres à kstore, en plus de la page du socle (kstore/api/pont.py) : état du relevé du moteur, relevé immédiat,
rapport envoyé maintenant, seuils et rappels ; point d'accès Prometheus /metrics."""
from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse
from ksocle.admin.messages import Refus

from .. import administration
from . import agent, auth, db, pont
from .auth import User, need

router = APIRouter()


def _ip(request: Request) -> str:
    return request.client.host if request.client else '?'


def _acteur(u: User) -> str:
    return f'{u.name} ({u.role})'


def _du_socle() -> list[dict]:
    """Problèmes suivis par l'API (failles connues, coupure), dans la forme de ceux du moteur."""
    return [{'key': p['cle'], 'level': {'crit': 'danger', 'error': 'danger'}.get(p['niveau'], p['niveau']), 'title': p['titre_fr'],
             'title_en': p['titre_en'], 'first': int(p['depuis']), 'last': int(p['vu']), 'notified_at': p['envoye'],
             'reminders': 0, 'resolving': False, 'confirmed': True}
            for p in administration.courant.alertes.problemes() if p['code'] != 'kstore']


@router.get('/api/alerts')
def alerts_status(u: User = Depends(need('reader'))):
    r = agent.http('alerts.status', timeout=30)
    r['problems'] = _du_socle() + (r.get('problems') or [])
    a = administration.courant.alertes.schema()
    r['seuils'] = {k: a[k] for k in (*pont.PROPRES, 'recipients')} | {'sender_name': a['smtp']['sender_name']} if a else None
    return r


@router.post('/api/alerts/check')
def alerts_check(request: Request, u: User = Depends(need('admin'))):
    """Relevé immédiat (sans attendre la minute) : problèmes, décisions anti-spam, envois."""
    r = agent.http('alerts.cycle', actor=_acteur(u), timeout=300)
    administration.courant.alertes.tour()
    return r


@router.post('/api/alerts/report')
def alerts_report(request: Request, u: User = Depends(need('admin'))):
    """Rapport envoyé maintenant, à ses destinataires."""
    try:
        r = administration.courant.alertes.rapport()
    except (Refus, HTTPException) as e:
        db.audit(_acteur(u), _ip(request), 'alerts.report', '', {'error': str(getattr(e, 'message', None) or getattr(e, 'detail', e))},
                 result='failed')
        raise
    db.audit(_acteur(u), _ip(request), 'alerts.report', ', '.join(r['to']), {'subject': r['subject']})
    return r


@router.put('/api/alerts/seuils')
def alerts_seuils(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Réglages absents de la page du socle : seuils, rappels, e-mail « résolu », jour du rapport, nom de l'expéditeur et
    usage de chaque destinataire (alertes, rapport, les deux)."""
    a = administration.courant.alertes.schema()
    if not a:
        raise HTTPException(409, 'enregistrer d\'abord le serveur d\'envoi')
    genres = body.get('kinds') if isinstance(body.get('kinds'), dict) else {}
    neuf = {**a, **{k: body[k] for k in pont.PROPRES if k in body},
            'recipients': [{**r, 'kind': genres.get(r['address'], r['kind'])} for r in a['recipients']],
            'smtp': {**a['smtp'], **({'sender_name': body['sender_name']} if 'sender_name' in body else {})}}
    pont.appliquer('alerts', neuf, _acteur(u), 'alertes : seuils et rappels')
    db.audit(_acteur(u), _ip(request), 'alerts.seuils', '', {k: body[k] for k in (*pont.PROPRES, 'sender_name', 'kinds') if k in body})
    return alerts_status(u)


@router.get('/metrics', include_in_schema=False)
def metrics(request: Request):
    """Prometheus : jeton d'API en « Authorization: Bearer » (ou session), sauf option « sans authentification »."""
    try:
        pub = bool(((agent.call('applied', timeout=30) or {}).get('metrics') or {}).get('public'))
    except agent.AgentError:
        pub = False
    if not pub and not auth.current(request).can('reader'):
        raise HTTPException(403, 'droit insuffisant')
    autres = [p['level'] for p in _du_socle()]
    texte = agent.http('metrics', timeout=120).rstrip('\n') + (
        '\n# HELP kstore_security_problems Problèmes de la page Sécurité (failles connues, coupure), par gravité.\n'
        '# TYPE kstore_security_problems gauge\n'
        + ''.join(f'kstore_security_problems{{level="{n}"}} {autres.count(n)}\n' for n in ('danger', 'warn')))
    return PlainTextResponse(texte, media_type='text/plain; version=0.0.4; charset=utf-8')
