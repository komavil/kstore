# SPDX-License-Identifier: AGPL-3.0-or-later
"""Identité et droits des routes de kstore. Comptes, sessions, jetons, OIDC et Active Directory viennent du socle commun
(ksocle.admin.acces, kstore/administration.py) ; ici, la traduction pour les routes (`need`, `require_reauth`).

- admin    : tout ;
- operator : partages NFS/SMB, ACL, quotas, snapshots (pas de disques, volumes, AD, réseau, système) ;
- reader   : lecture seule ;
- vsphere  : jetons d'API seulement (intégration vCenter) : routes /api/v1/vsphere/* et rien d'autre.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import time
from dataclasses import dataclass, field

from fastapi import HTTPException, Request
from ksocle.admin.acces import Identite
from ksocle.admin.frein import adresse
from ksocle.admin.messages import Refus as RefusSocle

from ..administration import ROLE_VSPHERE, portee_vsphere
from . import db

ROLES = {'reader': 1, 'operator': 2, 'admin': 3}
ROLES_JETON = (*ROLES, ROLE_VSPHERE)
LIBELLES = {'reader': 'Lecture', 'operator': 'Opérateur', 'admin': 'Administrateur', 'vsphere': 'vSphere (stockage)'}
METHODES = {'local': 'Compte local', 'oidc': 'SSO (OIDC)', 'ad': 'Active Directory', 'token': 'Jeton d\'API'}
MESSAGES = {
    'auth.totp_requis': 'Saisir le code à 6 chiffres de l\'application d\'authentification.',
    'confirmation.compte_local': 'Compte local administrateur et son mot de passe requis : une session du fournisseur OIDC ne '
                                 'suffit pas pour une action du système.',
    'auth.jeton_refuse': 'Opération réservée à une session interactive (jeton d\'API refusé).',
}


class Refus(HTTPException):
    """Refus propre à kstore : HTTP <code>, {"detail": "<texte français>", "key": "<clé>"} (main.py)."""

    def __init__(self, status: int, key: str, detail: str | None = None):
        super().__init__(status, detail or MESSAGES[key])
        self.key = key


@dataclass
class User:
    sub: str
    name: str
    role: str
    source: str            # local | oidc | ad | token
    groups: list[str] = field(default_factory=list)
    csrf: str = ''
    ident: Identite | None = None
    requete: Request | None = None

    def can(self, role: str) -> bool:
        return ROLES.get(self.role, 0) >= ROLES[role]

    def as_dict(self):
        return {'sub': self.sub, 'name': self.name, 'role': self.role, 'role_label': LIBELLES.get(self.role),
                'source': self.source, 'groups': self.groups, 'csrf': self.csrf}


def _acces():
    from .. import administration
    return administration.courant.acces


def jeton_csrf(session: str) -> str:
    """Jeton anti-CSRF des clients qui ouvrent une session par /api/login/local (plugin vCenter) : lié à leur session."""
    return hmac.new(_acces().cle_session, f'csrf|{session}'.encode(), hashlib.sha256).hexdigest()


def utilisateur(i: Identite, request: Request) -> User:
    if i.methode == 'jeton':
        return User(sub=f'token:{i.jeton}', name='jeton ' + i.utilisateur.removeprefix('jeton:'), role=i.role, source='token',
                    ident=i, requete=request)
    cle = _acces().session_cle(request.cookies)
    return User(sub=f'{i.methode}:{i.utilisateur}', name=i.utilisateur, role=i.role, source=i.methode, groups=list(i.groupes),
                csrf=jeton_csrf(cle) if cle else '', ident=i, requete=request)


def current(request: Request) -> User:
    i = getattr(request.state, 'identite', None)
    if i is None:                        # route publique ou hors de /api/ : le socle n'a rien identifié
        i, _ = _acces().identifier(request.headers, request.cookies)
    if i is None:
        raise RefusSocle(401, 'auth.requis')
    u = utilisateur(i, request)
    if u.role == ROLE_VSPHERE and not portee_vsphere(request.url.path):
        raise HTTPException(403, 'jeton vSphere : limité aux routes /api/v1/vsphere/')
    return u


def optional(request: Request) -> User | None:
    """Session facultative (page À propos, accessible sans session)."""
    try:
        return current(request)
    except (HTTPException, RefusSocle):
        return None


def need(role: str):
    def dep(request: Request) -> User:
        u = current(request)
        if not u.can(role):
            raise HTTPException(403, f'droit insuffisant (requis : {LIBELLES[role]})')
        return u
    return dep


def oublier_echecs(a, ip: str, compte: str) -> None:
    """Échecs des gestes de cette personne depuis cette adresse (essais `session=True`), jamais ceux des connexions."""
    cle = f's:{compte.casefold()[:256]}:{adresse(ip)}'
    for e in list(a._frein._essais.get(cle, ())):
        a._frein.rendre(e)


def require_reauth(u: User, preuve: str | None, jetons: bool = True, mdp: bool = False) -> dict | None:
    """Opérations destructives : code TOTP (compte local à double authentification), mot de passe du compte (compte local
    sans, Active Directory) ou nouvelle connexion chez le fournisseur OIDC (preuve à usage unique, 5 min). Refus : HTTP 401
    {"key": "auth.reauth"} ou {"key": "auth.reauth_oidc"}, session gardée.
    jetons=False (revue de sécurité kastel 0.6.0, N2-1) : jeton d'API refusé (HTTP 403) ; opérations qui ouvrent un accès
    root, redémarrent ou réécrivent le système, création d'un jeton administrateur.
    mdp=True : le mot de passe du compte local, jamais son code (geste que le moteur root vérifie, administrateur ajouté ou
    changé). -> preuve à joindre au changement (ksocle.confiance), None s'il n'y en a pas (code, session OIDC, jeton).
    Anti-force brute : 5 échecs en 5 min par adresse (socle) et par compte → 429 ; chaque refus est audité."""
    if u.source == 'token':
        if not jetons:
            db.audit(u.name, '-', 'auth.reauth.refus', u.name, {'motif': 'jeton d\'API'}, result='refusé')
            raise Refus(403, 'auth.jeton_refuse')
        return
    a, ip = _acces(), u.requete.client.host if u.requete.client else '?'
    try:
        r = a.stock.lire('SELECT totp_etat FROM socle_comptes WHERE utilisateur=?', (u.name,)) if u.source == 'local' else []
        if not mdp and r and r[0]['totp_etat'] == 'on' and preuve and not re.fullmatch(r'\s*[0-9]{3} ?[0-9]{3}\s*', preuve):
            with a.essai(ip, u.name, session=True) as e:
                a.echec(ip, u.name, 'local', 'reauth', essai=e)           # double authentification active : le mot de passe ne suffit pas
            raise RefusSocle(401, 'auth.reauth')
        p = a.reauth(u.ident, preuve, u.requete.cookies, ip, mdp)
    except RefusSocle as e:
        if e.cle in ('auth.reauth', 'auth.reauth_mdp') and preuve:      # preuve absente : l'interface la demande, ce n'est pas un échec
            db.audit(u.name, ip, 'auth.reauth.refus', u.name, {'methode': u.source}, result='refusé')
        raise
    oublier_echecs(a, ip, u.name)        # preuve donnée : les erreurs de frappe d'avant ne comptent plus
    return p


SESSION_RECENTE = 300


def session_recente(u: User) -> bool:
    """Session ouverte depuis moins de 5 minutes : le mot de passe vient d'être donné. Le plugin vCenter publié se connecte puis crée
    son jeton, sans champ de preuve."""
    a = _acces()
    p = a._lire_jeton(u.requete.cookies.get(a.appli.cookie)) if u.source != 'token' else None
    return bool(p) and 0 <= time.time() - (p.get('iat') or 0) < SESSION_RECENTE


def preuve_admin(u: User, body: dict) -> dict:
    """Mot de passe d'un administrateur que le moteur root sait vérifier. Session locale ou Active Directory : le sien (`totp`,
    nom de champ gardé). Session OIDC : le fournisseur ne prouve rien à root ; un compte local administrateur et son mot de passe
    (`compte_local`, `secret_local`)."""
    if u.source == 'token':
        require_reauth(u, None, jetons=False)
    a = _acces()
    if u.source != 'oidc':
        p = require_reauth(u, body.get('totp'), jetons=False, mdp=True)
        if u.source == 'ad' and a.preuve_root_exigee() and 'connexions ad' in a.garde.relire_attente():
            raise RefusSocle(403, 'compte.non_approuve', u='Active Directory')
        qui = u.name
    else:
        qui, secret = str(body.get('compte_local') or '').strip(), body.get('secret_local')
        if not qui or not isinstance(secret, str) or not secret:
            raise Refus(400, 'confirmation.compte_local')
        autre = User(sub=f'local:{qui}', name=qui, role='admin', source='local', requete=u.requete,
                     ident=Identite(qui, 'admin', 'local'))
        p = require_reauth(autre, secret, jetons=False, mdp=True)
        if qui not in a.admins_locaux():
            raise Refus(400, 'confirmation.compte_local')
        db.audit(u.name, u.requete.client.host if u.requete.client else '?', 'auth.confirmation', qui)
    if (p or {}).get('source', 'local') == 'local':
        a.exiger_approuve(qui)
    return p or {}


def confirmation_root(u: User, body: dict, machine: str) -> tuple[dict, dict]:
    """(preuve, ce que l'API transmet au moteur root, qui revérifie tout : kstore/agent/confirmation.py). Jamais stocké."""
    p = preuve_admin(u, body)
    return p, {'source': 'local', **p, 'machine': machine}
