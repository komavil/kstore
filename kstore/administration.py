# SPDX-License-Identifier: AGPL-3.0-or-later
"""Administration de kstore sur le socle commun (ksocle.admin) : comptes locaux et double authentification, jetons d'API,
OIDC et Active Directory, sessions, journal d'audit, page Sécurité et coupure automatique, assistants, pages Alertes et
Journaux. Les tables du socle (`socle_*`) sont dans la base de l'API, ses secrets dans <données>/secrets.

- `ancienne()` lit l'administration des versions jusqu'à 1.9.12 : reprise une fois, sans rien effacer (retour possible à
  l'image précédente) ; `convertir()` traduit une copie scellée d'avant.
- `Console` : les mêmes tables pour les outils root (premier démarrage) ; `Administration` : le socle de l'API.
- Alertes et serveur syslog restent dans l'état désiré du moteur root (recopié entre les nœuds d'un cluster) : la page du
  socle les lit et les écrit là (kstore/api/pont.py), sans seconde copie.
- Propre à kstore : les jetons « vSphere », limités aux routes du plugin vCenter (table `jeton_vsphere`).
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import secrets as _alea
import socket
import sqlite3
import time
from pathlib import Path

from ksocle.admin import Appli, Socle, acces as _acces, reprise
from ksocle.admin.acces import Acces, Identite
from ksocle.admin.audit import ZERO, Audit
from ksocle.admin.scelles import DepotConverti, GardeAdmin, assainir_au_demarrage, magasin
from ksocle.admin.stockage import Stockage

from . import __version__, scelles
from .api import db

log = logging.getLogger('kstore.administration')
PAGES = ('access', 'setup', 'security', 'alerts', 'logs', 'audit', 'about', 'ports')
PREFIXE_VSPHERE = '/api/v1/vsphere/'
ROLE_VSPHERE = 'vsphere'
ISSUES = {'ok': 'ok', 'done': 'ok', 'applied': 'ok'}
RACINE_COUPURE = '/var/lib/kstore-coupure'
# réglages des versions d'avant : champs absents de ce que l'administrateur avait enregistré
DEFAUT_ROLES = {'admin': ['dl-stockage-fc'], 'operator': ['dl-stockage-rw'], 'reader': ['dl-stockage-ro']}
DEFAUT_OIDC = {'enabled': False, 'issuer': '', 'client_id': 'kstore', 'groups_claim': 'groups',
               'username_claim': 'preferred_username', 'scopes': 'openid profile email', 'roles': DEFAUT_ROLES, 'public_url': ''}
DEFAUT_AD = {'enabled': False, 'servers': [], 'starttls': False, 'verify_tls': True, 'ca_pem': '', 'base_dn': '', 'bind_dn': '',
             'user_attr': 'sAMAccountName', 'roles': DEFAUT_ROLES}
courant = None                   # Administration (API) ou Console (outil root) en service


# ---------------------------------------------------------------------------------------------- ancienne administration
def oidc_depuis(c: dict | None) -> dict:
    return reprise.oidc({**DEFAUT_OIDC, **(c or {})})


def ad_depuis(c: dict | None) -> dict:
    return reprise.ad({**DEFAUT_AD, **(c or {})})


def _neutre(comptes: dict, jetons: dict, reglages: dict, totp: dict) -> dict:
    """Comptes, jetons et connexions d'avant (base ou copie scellée) au format de `Appli.reprise`. `reglages` : valeurs JSON
    décodées de la table `setting`."""
    out = []
    for u, c in comptes.items():
        # ni secret, ni « sans double authentification » : compte refusé jusque-là ; QR code à la prochaine connexion
        etat = 'off' if reglages.get(f'totp-off:{u}') else 'on' if totp.get(u) else 'pending'
        out.append({'utilisateur': u, 'hash': c['pw_hash'], 'role': 'admin', 'totp_etat': etat,
                    'totp_secret': totp[u] if etat == 'on' else None, 'cree': c.get('created'), 'derniere': c.get('last_login')})
    p = reglages.get('pending-admin')
    if p and not out:            # compte préparé (OVF, fichier de configuration) : double authentification à enregistrer
        out.append({'utilisateur': p['username'], 'hash': p['pw_hash'], 'role': 'admin', 'totp_etat': 'pending',
                    'origine': 'fichier'})
    return {'comptes': out,
            'jetons': [{'id': i, 'nom': j['name'], 'role': j['role'], 'empreinte': j['hash'], 'cree': j.get('created'),
                        'cree_par': j.get('actor') or '', 'dernier': j.get('last_used'),
                        # réel, comme la colonne du socle : une copie scellée convertie est comparée à ce que rend la base
                        'expire': float(j['expires']) if isinstance(j.get('expires'), int) else j.get('expires')}
                       for i, j in jetons.items() if j['role'] != ROLE_VSPHERE],
            'reglages': {**({'oidc': oidc_depuis(reglages['oidc'])} if reglages.get('oidc') else {}),
                         **({'ad': ad_depuis(reglages['ad'])} if reglages.get('ad') else {})}}


def _chaine(lignes: list[dict]) -> dict:
    prec = ZERO
    for r in lignes:
        h = hashlib.sha256(json.dumps([prec] + [r[k] for k in ('ts', 'actor', 'source_ip', 'op', 'object', 'detail', 'result')],
                                      ensure_ascii=False).encode()).hexdigest()
        if r['prev_hash'] != prec or h != r['hash']:
            return {'ok': False, 'rupture': r['id']}
        prec = h
    return {'ok': True, 'derniere': prec}


def lire_base(base: str) -> dict | None:
    """Tables de l'administration d'une version jusqu'à 1.9.12, en lecture seule ; None si cette base n'en a pas."""
    if not os.path.isfile(base):
        return None
    c = sqlite3.connect(f'{Path(base).resolve().as_uri()}?mode=ro', uri=True, timeout=30)
    c.row_factory = sqlite3.Row
    try:
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if 'local_admin' not in tables:
            return None
        return {'reglages': {r['key']: json.loads(r['value']) for r in c.execute(
                    "SELECT key, value FROM setting WHERE key IN ('oidc', 'ad', 'pending-admin') OR key LIKE 'totp-off:%'")}
                if 'setting' in tables else {},
                **{t: [dict(r) for r in c.execute(f'SELECT * FROM {t}')] if t in tables else []      # noqa: S608 - noms constants
                   for t in ('local_admin', 'api_token', 'audit_event')}}
    finally:
        c.close()


def ancienne(dossier: str) -> dict | None:
    """`Appli.reprise` : administration d'une version jusqu'à 1.9.12 ; None pour une base neuve. Les jetons « vSphere » vont
    dans leur table, avec la même valeur."""
    b = lire_base(os.path.join(dossier, 'kstore.db'))
    if b is None:
        return None

    def secret(nom: str) -> str | None:
        p = os.path.join(dossier, 'secrets', nom)
        try:
            with open(os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), encoding='utf-8') as f:
                return f.read(1 << 16).strip()
        except FileNotFoundError:
            return None
    d = _neutre({r['username']: r for r in b['local_admin']}, {r['id']: r for r in b['api_token']}, b['reglages'],
                {r['username']: secret(f'totp-{r["username"]}') for r in b['local_admin']})
    vs = [r for r in b['api_token'] if r['role'] == ROLE_VSPHERE]
    with db._lock:
        for r in vs:
            db.x('INSERT OR IGNORE INTO jeton_vsphere(id, name, hash, created, expires, last_used, actor) VALUES(?,?,?,?,?,?,?)',
                 tuple(r[k] for k in ('id', 'name', 'hash', 'created', 'expires', 'last_used', 'actor')))
    return {**d, 'version': '1.9.12 ou avant',
            'secrets': {'oidc-client-secret': secret('oidc-client-secret'), 'ad-liaison': secret('ad-bind-password')},
            'audit': [{'ts': r['ts'], 'acteur': r['actor'], 'action': r['op'], 'objet': r['object'], 'detail': r['detail'],
                       'resultat': ISSUES.get(r['result'], r['result']), 'adresse': r['source_ip']} for r in b['audit_event']],
            'audit_chaine': _chaine(b['audit_event'])}


def convertir(acces: dict) -> dict:
    """`Appli.reprise_copie` : copie scellée au format d'avant (genres comptes, jetons, connexions, totp)."""
    jetons = acces.get('jetons') or {}
    d = _neutre(acces.get('comptes') or {}, jetons,
                {k: json.loads(v['value']) for k, v in (acces.get('connexions') or {}).items()}, acces.get('totp') or {})
    champs = ('name', 'hash', 'created', 'expires', 'actor')
    return {**d, 'enrolement': acces.get('enrolement') or {},
            'genres': {'jetons-vsphere': {i: {k: j.get(k) for k in champs} for i, j in jetons.items() if j['role'] == ROLE_VSPHERE}}}


# ---------------------------------------------------------------------------------------------- appli
def _ports() -> tuple[int, ...]:
    p = os.environ.get('KSTORE_PORT', '443')
    return (int(p) if p.isdigit() else 443,)


def langue_defaut(d: Path) -> str:
    """Langue des réponses quand le client n'en demande aucune : celle du fichier de setup, sinon le français."""
    try:
        return 'en' if (d / 'langue').read_bytes()[:8].strip() == b'en' else 'fr'
    except OSError:
        return 'fr'


def appli() -> Appli:
    if scelles.actif() and os.geteuid() != 0:
        # posé ici et non dans l'unité : api.env, sur le disque de données, ne peut pas l'enlever
        from .api import agent
        os.environ.update(KSTORE_SCEAU_SOCK=agent.SOCK, KSTORE_CLE_SESSION=scelles.CLE_SESSION)
    d = Path(db.VAR)
    ap = Appli.depuis_env('kstore', __version__, base=Path(db.DB))
    ap.donnees, ap.pages, ap.depot_maj, ap.langue_defaut = d, PAGES, '', langue_defaut(d)
    ap.hote = ap.hote or socket.gethostname()
    ap.appliance = True                      # le code de premier accès est sur la console, même sur un paquet Debian
    ap.etapes_installation = ('machine', 'sauvegarde')
    ap.jetons_anciens, ap.jeton_vu_pas = {'ks': 'id_secret'}, 3600
    ap.confirmer_acces = True
    ap.confiance = ap.confiance_ad = True    # actions root : administrateurs approuvés, tenus par root (ksocle.confiance)
    ap.genres = {'jetons-vsphere': scelles.genre_vsphere()}
    ap.reprise, ap.reprise_copie = lambda: ancienne(db.VAR), convertir
    ap.alias_1x = False
    ap.coupure_ports = ap.coupure_ports or _ports()
    if not ap.coupure_racine and os.path.isdir(RACINE_COUPURE):
        ap.coupure_racine = RACINE_COUPURE
    return ap


def principal(stock) -> str | None:
    """Administrateur principal : le plus ancien compte. Le compte console prend son mot de passe."""
    r = stock.lire("SELECT utilisateur FROM socle_comptes WHERE role='admin' ORDER BY cree, utilisateur LIMIT 1")
    return r[0][0] if r else None


def poser_oidc_fichier(a, d: dict, secret: str | None) -> None:
    """Connexion OIDC d'un fichier de configuration (champs d'avant : enabled, issuer, client_id, groups_claim, roles,
    public_url). Le secret du client enregistré n'est gardé que pour le même émetteur et le même client."""
    avant = a.acces.oidc_cfg()
    n = oidc_depuis(d)
    c = {**avant, **{k: n[k] for k in ('actif', 'emetteur', 'client_id', 'claim_groupes', 'groupes_admin', 'groupes_operateur',
                                       'groupes_lecture', 'url_publique', 'ca_pem')}}
    autre = (avant['emetteur'], avant['client_id']) != (c['emetteur'], c['client_id'])
    if avant['emetteur'] != c['emetteur']:
        c['fournisseur'] = n['fournisseur']
    if secret:
        a.acces.ecrire_secret('oidc-client-secret', secret)
    elif autre:
        a.acces.effacer_secret('oidc-client-secret')
    a.stock.poser('oidc', c)
    a.acces._meta.clear()


def en_attente(stock) -> str | None:
    """Compte préparé, dont la double authentification reste à enregistrer, quand c'est le seul administrateur."""
    r = stock.lire("SELECT utilisateur, totp_etat FROM socle_comptes WHERE role='admin'")
    return r[0]['utilisateur'] if len(r) == 1 and r[0]['totp_etat'] in _acces.TOTP_A_FAIRE else None


@contextlib.contextmanager
def prouver(preuve: dict | None, comptes=(), connexions=()):
    """`with` autour de l'écriture d'administrateurs ou de connexions hors des routes du socle : `preuve` (auth.preuve_admin) est
    transmise à root avec ce changement ; sans elle, le compte ouvre l'interface mais ne confirme aucune action du système."""
    g = scelles.garde
    with contextlib.ExitStack() as p:
        if g is not None and preuve:
            for cible in [f'comptes {c}' for c in comptes] + [f'connexions {c}' for c in connexions]:
                p.enter_context(g.prouver(cible, preuve))
        yield
    if g is not None:
        g.marquer()                          # un réglage OIDC ou AD écrit seul est un accès lui aussi
        if preuve:
            g.valider()                      # scellé maintenant : la preuve ne vaut qu'une minute


def poser_compte(a, u: str, empreinte: str, totp_secret: str | None = None, etat: str | None = None, cree=None,
                 derniere=None, origine: str = 'fichier', role: str = 'admin') -> None:
    """Compte écrit avec une empreinte déjà calculée (fichier de configuration, sauvegarde, OVF). `etat` None : garde celui du
    compte en place. Un mot de passe remplacé ferme les sessions du compte (marque du mot de passe dans la session)."""
    if not reprise._HASH.match(empreinte or ''):
        raise ValueError(f'empreinte du mot de passe de {u} refusée')
    if etat == 'on' and not totp_secret:
        raise ValueError(f'compte {u} : secret de double authentification absent')
    if etat is None:
        n = a.stock.ecrire('UPDATE socle_comptes SET hash=? WHERE utilisateur=?', (empreinte, u))
        if not n:
            raise ValueError(f'compte {u} absent')
        return
    a.stock.ecrire('INSERT INTO socle_comptes (utilisateur, hash, role, totp_secret, totp_etat, cree, derniere, origine) '
                   'VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(utilisateur) DO UPDATE SET hash=excluded.hash, role=excluded.role, '
                   'totp_secret=excluded.totp_secret, totp_etat=excluded.totp_etat, cree=excluded.cree, '
                   'derniere=excluded.derniere, origine=excluded.origine',
                   (u, empreinte, role, totp_secret if etat == 'on' else None, etat, cree or time.time(), derniere, origine))
    if role == 'admin':
        a.acces.effacer_secret('enroll-code')


def oublier_anciens(noms: list[str] | None = None) -> None:
    """Administrateurs d'avant effacés aussi des tables et secrets de la version 1.9.12 : elle ne les rouvre pas si la
    machine revient à elle."""
    with db._lock:
        if db.q("SELECT 1 FROM sqlite_master WHERE type='table' AND name='local_admin'"):
            tous = [r['username'] for r in db.q('SELECT username FROM local_admin')]
            for u in tous if noms is None else noms:
                db.x('DELETE FROM local_admin WHERE username=?', (u,))
                db.x('DELETE FROM setting WHERE key=?', (f'totp-off:{u}',))
                if re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9._-]{0,63}', u):
                    db.delete_secret(f'totp-{u}')
        db.x("DELETE FROM setting WHERE key='pending-admin'")


def fermer() -> None:
    """Fin d'un outil console, ou base remplacée : connexions fermées."""
    global courant
    if courant is not None:
        courant.stock.fermer()
    courant = scelles.garde = db.journal_audit = None
    with db._lock:
        if db._conn is not None:
            db._conn.close()
            db._conn = None


_audit_seul: tuple | None = None


def audit_seul() -> Audit:
    """Journal d'audit sans l'administration (outil root, test) : même base, même chaîne."""
    global _audit_seul
    if _audit_seul is None or _audit_seul[0] != db.DB or _audit_seul[1] is not db.conn():
        _audit_seul = (db.DB, db.conn(), Audit(Stockage(Path(db.DB))))
    return _audit_seul[2]


# ---------------------------------------------------------------------------------------------- console (root)
class Console:
    """Accès de l'appli pour un outil de la console. Au premier démarrage (root, avant l'API) : `garde` sur la copie du
    disque système. Sous le compte du service (scelles.en_compte) : pas de garde, root scelle ensuite. `neuve` (reset-admin,
    dernier recours) : une administration d'avant illisible est abandonnée."""

    def __init__(self, root: bool = False, neuve: bool = False):
        global courant
        garde = None
        self.appli = appli()
        if root and scelles.actif():
            scelles.fichiers_ordinaires()
        db.conn()
        self.stock = Stockage(Path(db.DB))
        self.audit = Audit(self.stock)
        try:
            reprise.executer(self.stock, Path(db.SECRETS), self.appli.reprise, __version__)
        except reprise.RepriseErreur as e:
            # machine déjà passée au socle (sa copie scellée le dit) : anciennes tables abîmées après coup, la copie suffit
            if not neuve and not (root and scelles.deja_repris()):
                raise
            reprise.abandonner(self.stock, e)
            self.audit.ecrire('systeme', 'systeme', 'admin.reprise', __version__, {'message': str(e)[:300]}, 'echec')
        self.audit.ecouteurs.append(db.syslog_local)
        if root and scelles.actif():
            from ksocle import sceau

            from . import socle_kstore

            def alerter(code, niveau, fr, en):
                self.audit.ecrire('systeme', 'systeme', 'access.sealed', code, {'message': fr[:1000]},
                                  'echec' if niveau == 'danger' else 'ok')
                socle_kstore.alerte(code, niveau, f'{fr}\n{en}', scelles.TITRES.get(code))
            m = magasin(self.stock, Path(db.SECRETS), self.appli.genres, True)
            garde = GardeAdmin(m, DepotConverti(sceau.DepotSocle(socle_kstore.socle()), convertir, m.lire), alerter)
            garde.appli = self.appli
            self.stock.marquer = garde.marquer
        self.garde = garde
        self.acces = Acces(self.appli, self.stock, self.audit, garde)
        if scelles.actif():                  # la clé des sessions de l'appliance n'est jamais sur le disque de données
            self.acces.effacer_secret('session.key')
        courant, scelles.garde, db.journal_audit = self, garde, self.audit


def console(argv: list[str]) -> int:
    """Gestes de kstore-ctl sur les comptes, sous le compte du service (scelles.en_compte)."""
    from ksocle.admin.scelles import imprimer
    cmd = argv[0] if argv else ''
    c = Console(neuve=cmd == 'reset-admin')
    a = c.acces
    try:
        if cmd == 'etat':
            besoin = a.besoin_enrolement()
            print(json.dumps({'comptes': sorted(a.admins_locaux()), 'attente': en_attente(c.stock),
                              'code': a.code_enrolement() if besoin else None}))
        elif cmd == 'enroll-code':
            if not a.besoin_enrolement():
                return 3
            print(a.code_enrolement(nouveau=True))
        elif cmd == 'reset-admin':
            code = a.reset_admin()
            oublier_anciens()
            print(code)
        elif cmd == 'acces-lire':
            imprimer(a)
        else:
            return 2
        return 0
    finally:
        fermer()


def en_place():
    """Administration en service (API), sinon celle d'un outil console."""
    return courant if courant is not None else Console()


# ---------------------------------------------------------------------------------------------- API
class PorteeVsphere(str):
    """Rôle demandé par une route du plugin vCenter : « reader », ouvert en plus aux jetons vSphere."""


class IdentiteVsphere(Identite):
    def au_moins(self, role: str) -> bool:
        return isinstance(role, PorteeVsphere)


class AccesKstore(Acces):
    def moi(self, ident) -> dict:
        """Compte connecté, avec ce que l'interface affiche dès l'ouverture : nom de la machine, pages du QNAP et du système
        immuable (menu)."""
        from . import qnap
        from .api import socle
        return {**super().moi(ident), 'machine': socket.gethostname(), 'materiel': qnap.dmi_qnap(), 'socle': socle.actif()}

    def _totp_ok(self, secret, code, cle) -> bool:
        """Chiffres d'un autre alphabet : code faux, jamais une erreur du serveur."""
        return str(code or '').isascii() and super()._totp_ok(secret, code, cle)

    def setup_account(self, s, u, mdp, totp, confirmation, ip) -> dict:
        """Assistant quitté avant le code : le compte n'est pas ouvert au mot de passe seul, la double authentification demandée
        s'enregistre à la première connexion."""
        r = super().setup_account(s, u, mdp, totp, confirmation, ip)
        if r.get('totp_secret'):
            self.stock.ecrire("UPDATE socle_comptes SET totp_etat='pending' WHERE utilisateur=? AND totp_etat='off'", (u,))
        return r

    def poser_ad(self, corps, preuve=None) -> None:
        """Le moteur root vérifie la preuve auprès de l'annuaire encore approuvé, celui d'avant : son mot de passe de liaison est gardé
        jusqu'au scellement (kstore/agent/confirmation.py)."""
        avant = self.lire_secret('ad-liaison') if preuve else None
        if avant:
            self.ecrire_secret('ad-liaison-avant', avant)
        try:
            super().poser_ad(corps, preuve)
        finally:
            self.effacer_secret('ad-liaison-avant')

    def creer_jeton(self, par, nom, role, jours) -> dict:
        """Même contrôle que le socle ; valeur `ks_<id>_<secret>`, le format des jetons de kstore depuis toujours."""
        r = super().creer_jeton(par, nom, role, jours)
        jid, sec = _alea.token_hex(6), _alea.token_urlsafe(32)
        self.stock.ecrire('UPDATE socle_jetons SET id=?, empreinte=? WHERE id=?',
                          (jid, hashlib.sha256(sec.encode()).hexdigest(), r['id']))
        return {**r, 'id': jid, 'valeur': f'ks_{jid}_{sec}'}

    def creer_jeton_vsphere(self, par: str, nom: str, jours: int) -> str:
        jid, sec, t = _alea.token_hex(6), _alea.token_urlsafe(32), int(time.time())
        db.x('INSERT INTO jeton_vsphere(id, name, hash, created, expires, actor) VALUES(?,?,?,?,?,?)',
             (jid, nom, hashlib.sha256(sec.encode()).hexdigest(), t, t + jours * 86400, par))
        scelles.marquer()
        return f'ks_{jid}_{sec}'

    def retirer_jeton(self, jid: str) -> None:
        """Jeton d'API retiré, quelle que soit sa table ; absent : rien."""
        self.stock.ecrire('DELETE FROM socle_jetons WHERE id=?', (jid,))
        db.x('DELETE FROM jeton_vsphere WHERE id=?', (jid,))
        scelles.marquer()

    def _par_jeton(self, valeur: str) -> Identite | None:
        i = super()._par_jeton(valeur)
        p = valeur.split('_', 2)
        if i is not None or len(p) != 3 or p[0] != 'ks' or len(valeur) > 200:
            return i
        r = db.q('SELECT * FROM jeton_vsphere WHERE id=?', (p[1],))
        emp = hashlib.sha256(p[2].encode()).hexdigest()
        if not r or r[0]['expires'] < time.time() or not _acces.hmac.compare_digest(r[0]['hash'], emp):
            return None
        j = r[0]
        if not scelles.conforme('jetons-vsphere', j['id'], {k: j[k] for k in ('name', 'hash', 'created', 'expires', 'actor')}):
            return None
        maintenant = time.time()
        if maintenant - self._vus.get(j['id'], 0) > self.appli.jeton_vu_pas:
            self._vus[j['id']] = maintenant
            db.x('UPDATE jeton_vsphere SET last_used=? WHERE id=?', (int(maintenant), j['id']))
        return IdentiteVsphere(f'jeton:{j["name"]}', ROLE_VSPHERE, 'jeton', jeton=j['id'])


def portee_vsphere(chemin: str) -> bool:
    """Routes ouvertes à un jeton vSphere : /api/v1/vsphere/*, sauf le réglage d'intégration (admin)."""
    return chemin.startswith(PREFIXE_VSPHERE) and not chemin.startswith(PREFIXE_VSPHERE + 'integration')


class Administration(Socle):
    """Socle commun de l'API. `routes` : routes propres à kstore, qui contrôlent elles-mêmes le rôle (`need`)."""

    def __init__(self, routes: list):
        global courant
        from .api import pont
        ap = appli()
        assainir_au_demarrage('kstore', Path(db.DB))
        db.conn()
        self._version_socle: list = []
        super().__init__(ap, pont.TITRES)
        courant, scelles.garde, db.journal_audit = self, self.garde, self.audit
        self._motifs = [r.path_regex for r in routes if getattr(r, 'path_regex', None) is not None]
        self.audit.ecouteurs.append(db.syslog_local)
        self.acces.__class__ = AccesKstore
        self.acces.ecouteurs_mdp.append(self._mdp_change)
        pont.brancher(self)
        self.securite.socle = self.ligne_socle
        self.ports = pont.ports
        self.methodes_supplement = pont.methodes
        self.publiques |= {'/api/v1/setup/machine', '/api/v1/setup/backup', '/api/health', '/api/about', '/api/v1/about', '/api/login/local', '/api/repl/appairer',
                           *(f'/api/v1/setup/appbackup/{x}' for x in ('upload', 'test', 'sftp-key', 'list', 'fetch', 'inspect', 'restore',
                                                                     'report'))}
        self.etapes_assistant(pont.etapes(self))

    # ------------------------------------------------------------------ rôles : routes de kstore d'abord
    def propre(self, chemin: str) -> bool:
        return any(m.match(chemin) for m in self._motifs)

    def role_requis(self, methode: str, chemin: str) -> str:
        if portee_vsphere(chemin):           # route inconnue comprise : 404, que le plugin lit comme « version trop ancienne »
            return PorteeVsphere('reader')
        if self.propre(chemin):
            return 'reader'
        return super().role_requis(methode, chemin)

    def humain_requis(self, methode: str, chemin: str) -> bool:
        return not self.propre(chemin) and super().humain_requis(methode, chemin)

    def _mdp_change(self, u: str, mdp: str, role: str) -> None:
        """Compte console : même mot de passe que l'administrateur principal ; bannière réécrite dans tous les cas."""
        from .api import agent
        if role != 'admin':
            return
        pw = mdp if u == principal(self.stock) and len(mdp) <= 128 and not any(c in mdp for c in ':\n\r') else None
        try:
            r = agent.call('console.account', {'password': pw}, actor=u, timeout=30)
            detail, issue = str((r or {}).get('detail') or ''), 'ok'
        except agent.AgentError as e:
            detail, issue = f'compte console inchangé ({e})', 'echec'
        self.audit.ecrire(u, 'systeme', 'account.console', u, {'console': detail}, issue)

    def renouveler_sessions(self, request, reponse) -> None:
        """Nouvelle clé de signature des sessions, gardée pour celle de la requête seulement : toutes les autres tombent.
        Une sauvegarde faite avant contient peut-être l'ancienne, qui suffisait à fabriquer une session d'administrateur."""
        a = self.acces
        p = a._lire_jeton(request.cookies.get(self.appli.cookie))
        if scelles.actif():
            try:
                os.unlink(scelles.CLE_SESSION)
            except FileNotFoundError:
                pass
        else:
            a.effacer_secret('session.key')
        a.cle_session = hashlib.sha256(a._cle_des_sessions()).digest()
        if isinstance(p, dict):
            if p['m'] == 'local':
                p['h'] = a._marque_mdp(p['u'])
            reponse.set_cookie(self.appli.cookie, a._signer(p), httponly=True, secure=request.url.scheme == 'https',
                               samesite='strict', max_age=_acces.DUREE_MAX, path='/')

    def ligne_socle(self) -> dict | None:
        """Page Sécurité : version du socle en service (la même jusqu'au redémarrage) et dernière publiée vue."""
        from .api import agent
        if not scelles.actif():
            return None
        if not self._version_socle:
            images = ((agent.call('socle.etat', timeout=30) or {}).get('deux_images') or {}).get('images') or []
            self._version_socle.append(next((i.get('version') for i in images if i.get('couche') == 'socle'), None))
        vu = db.get_setting('socle_publie') or {}
        return {'version': self._version_socle[0], 'publiee': vu.get('version'), 'verifie': vu.get('ts'), 'datee': vu.get('date')}


def noter_recherche(r: dict) -> None:
    """Résultat d'une recherche de mise à jour réussie : version du socle de la paire visée (page Sécurité)."""
    cible = str(r.get('cible') or r.get('courante') or '').split(':')[0]
    if not r.get('erreur') and re.fullmatch(r'\d+\.\d+\.\d+(?:-(?:alpha|beta|rc))?', cible):
        db.set_setting('socle_publie', {'version': cible, 'ts': int(time.time()), 'date': (r.get('publication') or {}).get('date')})
