# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pages Alertes, Journaux, Ports et assistant du socle commun, branchés sur kstore.

Réglages des alertes et du syslog : sections « alerts » et « syslog » de l'état désiré (plan → apply, révisions, recopie
entre les nœuds d'un cluster, /api/apply des jetons), seule source ; la page du socle les lit et les écrit là. Relevé des
problèmes, anti-spam et texte des messages : moteur root (kstore/agent/alertes.py) ; envoi : ici, par le socle. Mots de
passe d'envoi : gardés chiffrés par le moteur, liés au serveur, au port et au compte pour lesquels ils ont été saisis."""
from __future__ import annotations

import contextvars
import json
import logging
import os
import re
import socket
import time
from datetime import datetime
from email.utils import formataddr
from pathlib import Path

from fastapi import HTTPException
from ksocle.admin.alertes import DEFAUT, Alertes
from ksocle.admin.journaux import DEFAUT as SYSLOG_DEFAUT, Journaux
from ksocle.admin.messages import Refus
from ksocle.admin.routes import lire_ports_js
from ksocle.assistant import Assistant
from pydantic import ValidationError

from .. import scelles
from ..agent.alertes import SANS_VERIF
from ..schema import Alertes as SchemaAlertes, DesiredState, Syslog as SchemaSyslog
from . import agent, db

log = logging.getLogger('kstore.pont')
ACTEUR = contextvars.ContextVar('kstore_acteur', default='administration')     # auteur du changement (révision, moteur)
TITRES = {'kstore': ('{titre}', '{titre_en}'), **scelles.TITRES}
BROUILLON = 'alertes_brouillon'          # réglages saisis mais incomplets, donc inactifs : pas encore dans l'état désiré
FOURNISSEUR = {'relais': 'generic', 'gmail': 'gmail', 'microsoft365': 'microsoft', 'outlook': 'microsoft'}
SECURITE = {'aucune': 'none'}
AUTH = {'aucune': 'none', 'login': 'password', 'xoauth2': 'xoauth2'}
JOURS = ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')
# réglages propres à kstore, absents de la page du socle (carte « Seuils et rappels »)
PROPRES = ('volume_pct', 'cert_days', 'reminder_hours', 'resolved', 'report_weekday')


def _inverse(d: dict, v: str) -> str:
    return next((k for k, x in d.items() if x == v), v)


def _desire() -> dict:
    from .main import _current_desired
    return DesiredState.model_validate(_current_desired()).model_dump()


def _erreurs(e: ValidationError) -> str:
    return '; '.join(str(x['msg']).removeprefix('Value error, ') if x['type'] == 'value_error' else
                     f"{'.'.join(str(y) for y in x['loc'])} : {x['msg']}" for x in e.errors()[:4])


def appliquer(section: str, valeur: dict | None, qui: str, motif: str) -> None:
    """Une section de l'état désiré : plan → apply du moteur, révision enregistrée. Refus du moteur (nœud passif d'un
    cluster compris) : son message."""
    d = _desire()
    if d.get(section) == valeur:
        return
    try:
        nouveau = DesiredState.model_validate({**d, section: valeur}).model_dump()
    except ValidationError as e:
        raise HTTPException(422, _erreurs(e)) from None
    plan = agent.http('plan', {'desired': nouveau, 'secrets': {}}, qui, timeout=300)
    res = agent.http('apply', {'desired': nouveau, 'hash': plan.get('hash', ''), 'confirm': [], 'secrets': {}}, qui, timeout=600)
    statut = res.get('result') or 'failed'
    db.add_revision(qui, motif, nouveau, plan, res, statut)
    if statut != 'applied':
        raise HTTPException(500, f"échec, retour arrière : {res.get('error')}")


# ---------------------------------------------------------------------------------------------- alertes
def alertes_du_schema(a: dict | None) -> dict:
    """Section « alerts » de l'état désiré → réglages du socle."""
    c = json.loads(json.dumps(DEFAUT))
    if not a:
        return c
    s = a['smtp']
    f = 'relais' if s['provider'] == 'generic' else s['provider']
    if f == 'microsoft':
        f = 'outlook' if s.get('oauth_tenant') == 'consumers' else 'microsoft365'
    c.update(actif=a['enabled'], fournisseur=f, serveur=s['host'], port=s['port'], securite=_inverse(SECURITE, s['security']),
             auth=_inverse(AUTH, s['auth']), utilisateur=s.get('username') or '', expediteur=s['sender'],
             destinataires=[r['address'] for r in a['recipients']], langue=a['lang'], verifier_tls=s['verify_tls'],
             oauth_tenant=s.get('oauth_tenant') or '', oauth_client_id=s.get('oauth_client_id') or '',
             rapport={'actif': a['report'] != 'off', 'frequence': 'semaine' if a['report'] == 'weekly' else 'jour',
                      'heure': a['report_at']})
    return c


def alertes_vers_schema(c: dict, avant: dict | None) -> dict:
    """Réglages du socle → section « alerts » ; ce que la page du socle ne connaît pas (seuils, rappels, usage de chaque
    destinataire, nom d'expéditeur, jour du rapport) garde sa valeur."""
    a, s = avant or {}, (avant or {}).get('smtp') or {}
    genres = {r['address'].lower(): r['kind'] for r in a.get('recipients') or []}
    vus: dict[str, str] = {}
    for x in c['destinataires']:
        vus.setdefault(x.lower(), x)
    r = c['rapport']
    return SchemaAlertes.model_validate({
        **{k: a[k] for k in PROPRES if k in a},
        'enabled': c['actif'], 'lang': c['langue'], 'report_at': r['heure'],
        'report': ('weekly' if r['frequence'] == 'semaine' else 'daily') if r['actif'] else 'off',
        'recipients': [{'address': x, 'kind': genres.get(k, 'both')} for k, x in vus.items()],
        'smtp': {'provider': FOURNISSEUR[c['fournisseur']], 'host': c['serveur'], 'port': c['port'],
                 'security': SECURITE.get(c['securite'], c['securite']), 'verify_tls': c['verifier_tls'], 'auth': AUTH[c['auth']],
                 'username': c['utilisateur'] or None, 'sender': c['expediteur'] or c['utilisateur'],
                 'sender_name': s.get('sender_name', 'kstore'),
                 'oauth_tenant': c['oauth_tenant'] or None, 'oauth_client_id': c['oauth_client_id'] or None}}).model_dump()


def cible(c: dict) -> str:
    """Serveur, port et compte pour lesquels un mot de passe d'envoi est saisi (même texte que kstore/agent/alertes.py)."""
    return f'{c["serveur"].lower()}|{c["port"]}|{c["utilisateur"]}' + ('' if c['verifier_tls'] else SANS_VERIF)


class SecretsEnvoi:
    """Secrets d'envoi du socle, gardés par le moteur root (chiffrés, recopiés sur l'autre nœud d'un cluster)."""

    def __init__(self, alertes):
        self.alertes = alertes

    def lire_secret(self, nom: str) -> str:
        try:
            return (agent.call('alerts.secrets_lire', {'cible': cible(self.alertes.cfg())}, timeout=20) or {}).get(nom) or ''
        except agent.AgentError:
            return ''

    def ecrire_secret(self, nom: str, valeur: str) -> None:
        c = self.alertes.cfg()
        if not c['serveur']:
            raise Refus(422, 'alertes.serveur')
        agent.http('alerts.secret', {'name': nom, 'value': valeur, 'cible': cible(c)}, ACTEUR.get())

    def effacer_secret(self, nom: str) -> None:
        agent.http('alerts.secret', {'name': nom, 'clear': True}, ACTEUR.get())
        if nom == 'oauth-refresh-token':
            agent.http('alerts.secret', {'name': 'oauth-client-secret', 'clear': True}, ACTEUR.get())


class AlertesKstore(Alertes):
    _vue: dict | None = None                 # dernier état lu : le moteur peut redémarrer

    def schema(self) -> dict | None:
        try:
            self._vue = {'a': _desire().get('alerts')}
        except (HTTPException, agent.AgentError, ValidationError):
            if self._vue is None:
                return None
        return self._vue['a']

    def cfg(self) -> dict:
        b = self.stock.reglage(BROUILLON)
        if b:
            return {**json.loads(json.dumps(DEFAUT)), **b, 'actif': False}
        return alertes_du_schema(self.schema())

    def poser(self, corps: dict, ecrire: bool = True) -> dict:
        c = super().poser(corps, ecrire=False)
        if not ecrire:
            return c
        avant = _desire().get('alerts')
        try:
            neuf = alertes_vers_schema(c, avant)
        except ValidationError as e:
            if c['actif']:
                raise HTTPException(422, _erreurs(e)) from None
            # réglages incomplets : gardés pour la page, l'envoi est arrêté
            if avant and avant['enabled']:
                appliquer('alerts', {**avant, 'enabled': False}, ACTEUR.get(), 'alertes : envoi arrêté')
            self.stock.poser(BROUILLON, c)
            return c
        appliquer('alerts', neuf, ACTEUR.get(), 'alertes')
        self.stock.ecrire('DELETE FROM socle_reglages WHERE cle=?', (BROUILLON,))
        self._jeton = None
        return c

    def _post(self, quoi: str, c: dict, data: dict) -> tuple[int, dict]:
        if quoi == 'token':              # application déclarée « confidentielle » dans une version d'avant
            s = self.acces.lire_secret('oauth-client-secret')
            data = {**data, 'client_secret': s} if s else data
        return super()._post(quoi, c, data)

    def envoyer(self, sujet: str, texte: str, c: dict | None = None) -> None:
        c = c or self.cfg()
        nom = ((self.schema() or {}).get('smtp') or {}).get('sender_name')
        exp = c['expediteur'] or c['utilisateur']
        if nom and exp:
            c = {**c, 'expediteur': formataddr((nom, exp))}
        if c['auth'] == 'login' and not self.acces.lire_secret('smtp-password'):
            raise Refus(502, 'alertes.envoi', e='mot de passe du serveur d\'envoi absent : le saisir (il est demandé de nouveau '
                                                'quand le serveur, le port ou le compte change)')
        super().envoyer(sujet, texte, c)

    # ------------------------------------------------------------------ problèmes du moteur
    def du_moteur(self) -> list[dict]:
        try:
            l = (agent.call('alerts.status', timeout=30) or {}).get('problems') or []
        except agent.AgentError:                  # moteur en redémarrage : les problèmes connus restent affichés
            return [{'cle': r['cle'], 'niveau': r['niveau'], 'code': 'kstore', 'params': json.loads(r['params'] or '{}')}
                    for r in self.stock.lire("SELECT * FROM socle_problemes WHERE code='kstore'")]
        return [{'cle': 'kstore:' + p['key'], 'niveau': p['level'], 'code': 'kstore', 'depuis': p.get('first'),
                 'envoye': p.get('notified_at'), 'params': {'titre': p['title'], 'titre_en': p['title_en']}}
                for p in l if p.get('confirmed')]

    def tour(self) -> None:
        """Problèmes du moteur recopiés sans e-mail (il décide lui-même de ce qui part : confirmation sur deux relevés,
        rappels, « résolu »), puis le tour du socle pour ses propres problèmes (CVE, coupure), puis les messages du moteur."""
        l = self.du_moteur()
        now = time.time()
        for p in l:
            self.stock.ecrire('INSERT OR IGNORE INTO socle_problemes (cle, niveau, code, params, depuis, vu) VALUES (?,?,?,?,?,?)',
                              (p['cle'], p['niveau'], p['code'], json.dumps(p['params']), p.get('depuis') or now, now))
        self.verifier = lambda: l
        try:
            super().tour()
        finally:
            self.verifier = self.du_moteur
        for p in l:
            if p.get('envoye'):
                self.stock.ecrire('UPDATE socle_problemes SET envoye=?, niveau=? WHERE cle=?', (p['envoye'], p['niveau'], p['cle']))
        self.messages()

    def messages(self) -> int:
        """Messages décidés par le moteur : envoyés puis confirmés ; un envoi raté reste à faire."""
        a = agent.call('alerts.actions', timeout=60) or {}
        if not a.get('to') or not a.get('actions'):
            return 0
        c = {**self.cfg(), 'destinataires': a['to']}
        partis = []
        try:
            for x in a['actions']:
                self.envoyer(x['subject'], x['text'], c)
                partis.append({'key': x['key'], 'kind': x['kind']})
        except Refus as e:
            log.warning('alerte non envoyée : %s', e.message)
        finally:
            if partis:
                agent.call('alerts.confirmer', {'partis': partis}, timeout=60)
        return len(partis)

    # ------------------------------------------------------------------ rapport
    def rapport(self, quoi: str = 'manual', langue: str | None = None) -> dict:
        c = self.cfg()
        r = agent.http('alerts.rapport', {'langue': langue or c['langue'], 'quoi': quoi}, 'alertes', timeout=300)
        if not r.get('to'):
            raise Refus(422, 'alertes.dest')
        self.envoyer(r['subject'], r['text'], {**c, 'destinataires': r['to']})
        return {'ok': True, 'to': r['to'], 'subject': r['subject']}

    def _rapport(self, c: dict) -> None:
        a = self.schema()
        maint = datetime.now()
        jour = maint.strftime('%F')
        if not a or not c['actif'] or a['report'] == 'off' or maint.strftime('%H:%M') < a['report_at']:
            return
        if a['report'] == 'weekly' and JOURS[maint.weekday()] != a['report_weekday']:
            return
        if self.stock.reglage('alertes_dernier_rapport') == jour:
            return
        self.stock.poser('alertes_dernier_rapport', jour)
        try:
            self.rapport(a['report'])
        except (Refus, HTTPException) as e:
            log.warning('rapport non envoyé : %s', getattr(e, 'message', None) or getattr(e, 'detail', e))


# ---------------------------------------------------------------------------------------------- journaux
class JournauxKstore(Journaux):
    """Serveur syslog : réglage de l'état désiré, envoi par rsyslog (moteur root), y compris l'audit (db.syslog_local)."""
    _vue: dict | None = None

    def schema(self) -> dict | None:
        try:
            self._vue = {'s': _desire().get('syslog')}
        except (HTTPException, agent.AgentError, ValidationError):
            if self._vue is None:
                return None
        return self._vue['s']

    def cfg(self) -> dict:
        s = self.schema()
        if not s:
            return dict(SYSLOG_DEFAUT)
        return {'enabled': True, 'host': s['host'], 'port': s['port'], 'protocol': s['protocol'], 'ca_pem': s.get('ca') or ''}

    def poser(self, corps: dict) -> dict:
        c = self.normaliser(corps)
        s = _desire().get('syslog') or {}
        neuf = None
        if c['enabled']:
            try:
                neuf = SchemaSyslog.model_validate({'severity': s.get('severity', 'info'), 'host': c['host'], 'port': c['port'],
                                                    'protocol': c['protocol'], 'ca': c['ca_pem'] or None}).model_dump()
            except ValidationError as e:
                raise HTTPException(422, _erreurs(e)) from None
        appliquer('syslog', neuf, ACTEUR.get(), 'serveur syslog')
        return c

    def demarrer(self, racine: logging.Logger | None = None) -> None:
        super().demarrer(racine)                          # dernières lignes du service, pour le paquet de support
        self.audit.ecouteurs.remove(self._audit)

    def publique(self) -> dict:
        try:
            e = agent.call('syslog.status', timeout=20) or {}
        except agent.AgentError:
            e = {}
        c = self.cfg()
        arrete = c['enabled'] and e.get('active') is False
        return {'config': c, 'derniere_erreur': 'rsyslog.service ou syslog.socket arrêté' if arrete else None, 'perdus': 0}

    def paquet(self, nom_dossier: str) -> bytes:
        """Paquet du moteur root (journaux du système, état du stockage, secrets masqués)."""
        chemin = support()
        try:
            with open(chemin, 'rb') as f:
                return f.read()
        finally:
            os.unlink(chemin)


class SyslogKstore:
    """Message d'essai par rsyslog, comme les vrais envois ; aucun envoi depuis Python."""
    def __init__(self, journaux):
        self.journaux, self.derniere_erreur, self.perdus, self.cfg = journaux, None, 0, dict(SYSLOG_DEFAUT)

    def configurer(self, c: dict) -> None:
        self.cfg = c

    def envoyer(self, *_a) -> None:
        pass

    def essai(self) -> None:
        if not self.cfg.get('host'):
            raise Refus(422, 'logs.serveur')
        try:
            agent.call('syslog.test', timeout=60)
        except agent.AgentError as e:
            raise Refus(502, 'logs.injoignable', e=str(e)[:200]) from None


SUPPORT_DIR = '/var/lib/kstore/support'


def support(pair: bool = False, qui: str | None = None) -> str:
    """Paquet de support écrit par le moteur root ; rend son chemin (à effacer après envoi)."""
    r = agent.http('support.bundle', {'pair': pair}, qui or ACTEUR.get(), timeout=1200)
    nom = os.path.basename(str(r.get('name', '')))
    chemin = os.path.join(SUPPORT_DIR, nom)
    if not re.fullmatch(r'kstore-support-[a-z0-9-]{1,63}-\d{8}-\d{6}\.tar\.gz', nom) or not os.path.isfile(chemin):
        raise HTTPException(500, 'paquet de support introuvable')
    return chemin


# ---------------------------------------------------------------------------------------------- branchements
def brancher(s) -> None:
    """Pages du socle de `s` (administration.Administration) sur les réglages de kstore. Les objets sont déjà partagés
    (page Sécurité, coupure) : leur classe change, pas leur identité."""
    s.alertes.__class__ = AlertesKstore
    s.alertes.acces = SecretsEnvoi(s.alertes)
    s.alertes.verifier = s.alertes.du_moteur
    s.journaux.__class__ = JournauxKstore
    s.journaux.syslog = SyslogKstore(s.journaux)


def ports() -> dict:
    return lire_ports_js(Path(__file__).parent / 'static' / 'pages' / 'ports-data.js')


def methodes() -> dict:
    """Écran de connexion : ce que kstore ajoute aux méthodes du socle (publiques, lues sans session)."""
    return {'hostname': socket.gethostname(), 'langue': None}


def etapes(s) -> list:
    def reglage(op: str, cle: str):
        def f() -> bool:
            return bool((agent.call(op, timeout=10) or {}).get(cle))
        return f
    return Assistant.communes(
        'reseau', 'heure', 'acces', 'oidc', 'sauvegarde', 'alertes', 'syslog', 'maj',
        routes={'reseau': '#/network', 'heure': '#/system', 'acces': '#/access', 'oidc': '#/access?onglet=oidc',
                'sauvegarde': '#/appbackup', 'alertes': '#/alerts', 'syslog': '#/logs', 'maj': '#/updates'},
        verifier={'oidc': lambda: bool(s.acces.methodes()['oidc']), 'sauvegarde': reglage('appbackup.summary', 'enabled'),
                  'alertes': lambda: bool(s.alertes.cfg().get('actif')), 'syslog': lambda: bool(s.journaux.cfg().get('enabled')),
                  'maj': lambda: bool(db.get_setting('updates_last_check'))})

