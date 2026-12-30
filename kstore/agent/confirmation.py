# SPDX-License-Identifier: AGPL-3.0-or-later
"""Confirmation des actions qui donnent la main sur le système, revérifiée par le moteur root (1.9.6).

Changer d'image, ouvrir la maintenance, réinstaller (socle.confirmer, dont ce module est le `VERIFICATEUR`) ; ouvrir l'accès
SSH, installer un paquet, changer d'emplacement sur clé USB, restaurer une sauvegarde (`exiger`) : nom de la machine et MOT DE
PASSE d'un administrateur. Un code à usage unique ne suffit pas : le service web lit la clé qui le calcule.

Appliance : la liste des administrateurs approuvés est tenue par root (ksocle.confiance), hors de portée du service ; un compte
qu'il ajouterait ouvre l'interface mais ne confirme rien ici. Session Active Directory : mot de passe vérifié auprès de
l'annuaire dont le réglage est approuvé. Session OIDC : elle n'est attestée que par le service, elle ne prouve rien ; un compte
local approuvé et son mot de passe sont demandés. Installation Debian classique : pas de copie hors de portée du service, le compte
est lu dans sa base (protège d'un appel direct du moteur, pas d'un service compromis : docs/securite).

Lectures faites par root dans le dossier du service (`/var/lib/kstore`) : jamais en suivant un lien, fichiers ordinaires
seulement, base SQLite ouverte en lecture seule (sans créer de fichier : `immutable=1` si les fichiers WAL du service
sont absents), secrets de 64 Kio au plus.
"""
from __future__ import annotations

import json
import os
import re
import socket
import sqlite3
import stat
import threading
import time

from .. import scelles
from .plan import PlanError

VAR = '/var/lib/kstore'
DB = f'{VAR}/kstore.db'
SECRETS = f'{VAR}/secrets'
LIAISON_AVANT = 'ad-liaison-avant'      # gardé par kstore/administration.py le temps d'un changement de l'annuaire
NOM_RE = re.compile(r'[A-Za-z0-9_.@\\-]{1,128}')

ECHECS_MAX, ECHECS_S = 5, 300         # par compte ; au-delà, refus sans vérifier
_echecs: dict[str, list[float]] = {}
AD_DELAI, AD_SERVEUR_S = 5, 2         # annuaire : temps total d'une vérification, et par serveur (le premier peut être arrêté)
_echecs_ad: dict[str, list[float]] = {}
_ad_verrou = threading.Lock()         # une vérification à la fois : des demandes en rafale ne passent pas devant le frein


def _ordinaire(p: str) -> bool:
    try:
        return stat.S_ISREG(os.lstat(p).st_mode)
    except OSError:
        return False


def lire_secret(nom: str, chemin: str | None = None) -> str | None:
    """Secret du service (/var/lib/kstore/secrets/<nom>) lu sans suivre de lien, fichier ordinaire ≤ 64 Kio."""
    if not re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}', nom) or '..' in nom:
        return None
    try:
        fd = os.open(chemin or f'{SECRETS}/{nom}', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 65536:
            return None
        return os.read(fd, 65537).decode('utf-8', 'replace').strip()
    finally:
        os.close(fd)


def _base() -> sqlite3.Connection:
    if not _ordinaire(DB) or not os.path.isdir(VAR) or os.path.islink(VAR):
        raise ValueError('base de kstore absente ou n\'est pas un fichier ordinaire')
    wal = [DB + '-wal', DB + '-shm']
    if all(_ordinaire(p) for p in wal):
        uri = f'file:{DB}?mode=ro'
    elif any(os.path.lexists(p) for p in wal):
        raise ValueError('fichiers WAL de la base : type inattendu')
    else:
        uri = f'file:{DB}?mode=ro&immutable=1'      # service arrêté : aucun fichier créé par root
    c = sqlite3.connect(uri, uri=True, timeout=5)
    c.execute('PRAGMA trusted_schema=OFF')
    c.execute('PRAGMA query_only=ON')
    return c


def lignes(sql: str, p: tuple = ()) -> list[dict]:
    c = _base()
    try:
        c.row_factory = sqlite3.Row
        return [dict(r) for r in c.execute(sql, p).fetchall()]
    finally:
        c.close()


def _socle():
    from .. import socle_kstore
    return socle_kstore.socle()


def convertie(b: bytes) -> bytes:
    """Copie scellée au format d'une version d'avant, pas encore remplacée par le service."""
    from ksocle.admin.scelles import convertir_copie

    from .. import administration
    return convertir_copie(b, administration.convertir)


def _local(qui: str, secret: str) -> bool:
    if scelles.actif():
        from ksocle import confiance
        return confiance.verifier(_socle(), qui, secret, convertie) is not None
    from ksocle.confiance import verifier_mdp
    r = lignes('SELECT hash, role, totp_etat FROM socle_comptes WHERE utilisateur=?', (qui,))
    return bool(r) and r[0]['role'] == 'admin' and r[0]['totp_etat'] in ('on', 'off') and verifier_mdp(secret, str(r[0]['hash']))


class Muet(Exception):
    """Annuaire sans réponse dans le délai."""


class Prouve:
    """Réponse de l'annuaire obtenue avant de prendre le verrou du moteur. Un objet : le service, qui parle en JSON, n'en fait pas."""
    def __init__(self, qui, secret, reglage, bon):
        self.qui, self.secret, self.reglage, self.bon = qui, secret, reglage, bon


def _reglage_ad() -> tuple[str, bool] | None:
    """(réglage de l'annuaire que root accepte, le même que dans la base). Appliance : celui de la copie scellée, s'il est approuvé ;
    jamais celui de la base, que le service vient peut-être de changer."""
    try:
        r = lignes("SELECT valeur FROM socle_reglages WHERE cle='ad'", ())
    except (ValueError, sqlite3.Error):
        r = []
    base = r[0]['valeur'] if r else None
    if not scelles.actif():
        return (base, True) if base else None
    from ksocle import confiance, sceau
    b = sceau.DepotSocle(_socle()).lire()[1]
    v = ((sceau.lire_document(b) if b else {}).get('connexions') or {}).get('ad')
    if not isinstance(v, dict) or not confiance.connexion_approuvee(_socle(), 'ad', v):
        return None
    return v['valeur'], _canon(v['valeur']) == _canon(base)


def _canon(valeur):
    try:
        return json.loads(valeur)
    except (ValueError, TypeError):
        return None


def _ad(qui: str, secret: str) -> bool:
    from ksocle.admin.acces import AD_DEFAUT, Acces, role_des_groupes
    from ksocle.admin.messages import Refus

    reglage = _reglage_ad()
    if not secret or reglage is None:
        return False
    # réglage en cours de changement : l'annuaire approuvé est encore celui d'avant, avec le mot de passe de liaison d'avant
    liaison = (None if reglage[1] else lire_secret(LIAISON_AVANT)) or lire_secret('ad-liaison') or ''

    class Annuaire(Acces):
        def __init__(self):                  # connexion LDAP seulement : ni base, ni session
            pass

        def lire_secret(self, nom):
            return liaison if nom == 'ad-liaison' else ''

        def _ad_serveurs(self, cfg):
            pool = super()._ad_serveurs(cfg)
            for s in pool.servers:
                s.connect_timeout = AD_SERVEUR_S
            return pool
    cfg = {**AD_DEFAUT, **json.loads(reglage[0])}
    if not cfg['actif'] or not cfg['serveurs']:
        return False
    rendu: list = []

    def demander():
        try:
            nom, groupes = Annuaire().ad_authentifier(cfg, qui, secret)
            rendu.append(nom == qui.lower() and role_des_groupes(groupes, cfg) == 'admin')
        except Refus as e:
            rendu.append(Muet() if e.code == 503 else False)
        except Exception as e:  # noqa: BLE001 - rendue à l'appelant
            rendu.append(e)
    if not _ad_verrou.acquire(timeout=AD_DELAI):
        raise Muet
    try:
        t = time.time()
        e = _echecs_ad[qui] = [x for x in _echecs_ad.get(qui, []) if 0 <= t - x < ECHECS_S]
        if len(e) >= ECHECS_MAX:
            return False
        f = threading.Thread(target=demander, daemon=True, name='annuaire')
        f.start()
        f.join(AD_DELAI)
        r = rendu[0] if rendu else Muet()
        if r is True:
            _echecs_ad.pop(qui, None)
        else:
            e.append(t)
        if isinstance(r, Exception):
            raise r
        return r
    finally:
        _ad_verrou.release()


def preparer(a: dict) -> None:
    """Avant de prendre le verrou du moteur (server.executer) : l'annuaire est interrogé ici, pour qu'un annuaire lent ou muet ne
    retienne ni une bascule du cluster ni une autre opération. Rien n'est accordé : `exiger` et le socle décident ensuite."""
    c = a.get('confirmation')
    if a.get('_uid') == 0 or not isinstance(c, dict) or c.get('source') != 'ad' or c.get('machine') != socket.gethostname():
        return
    qui, secret = c.get('utilisateur'), c.get('secret')
    if not isinstance(qui, str) or not NOM_RE.fullmatch(qui) or not isinstance(secret, str) or not 0 < len(secret) <= 1024:
        return
    try:
        reglage = _reglage_ad()
        bon = _ad(qui, secret)
    except Exception as e:  # noqa: BLE001 - gardée : refus, sans interroger l'annuaire une seconde fois
        reglage, bon = None, e
    c['_prouve'] = Prouve(qui, secret, reglage and _canon(reglage[0]), bon)


def verifier(qui: str, secret: str, contexte: dict) -> bool:
    """socle.VERIFICATEUR de kstore (moteur root) : True seulement pour un administrateur dont le mot de passe est bon."""
    if not isinstance(qui, str) or not NOM_RE.fullmatch(qui) or not isinstance(secret, str) or not 0 < len(secret) <= 1024:
        return False
    source = contexte.get('source')
    if source == 'local':
        return _local(qui, secret)
    if source == 'ad':
        p = contexte.get('_prouve')
        if not isinstance(p, Prouve) or (p.qui, p.secret) != (qui, secret):
            return _ad(qui, secret)
        if isinstance(p.bon, Exception):
            raise p.bon
        reglage = _reglage_ad()              # l'attente du verrou a pu être longue : l'annuaire doit être encore approuvé
        return p.bon and reglage is not None and _canon(reglage[0]) == p.reglage
    return False                     # session OIDC, jeton d'API ou source inconnue : jamais


def preuve_ad(p: dict) -> bool:
    """Preuve jointe à un changement d'administrateur (ksocle.confiance) par une session Active Directory."""
    try:
        return p.get('source') == 'ad' and verifier(p.get('utilisateur'), p.get('secret'), p)
    except Muet:                     # changement gardé, à approuver ensuite : personne n'est enfermé dehors
        return False


def premier_demarrage() -> bool:
    """Aucun premier administrateur reçu : l'assistant peut restaurer une sauvegarde sans confirmation (personne ne pourrait la
    donner). Appliance : dit par root."""
    if scelles.actif():
        from ksocle import confiance, sceau
        s = _socle()
        partition, b = sceau.DepotSocle(s).lire()
        return bool(partition and (confiance.lire(s) or confiance.initiale(convertie(b) if b else None, {}))['ouvert'])
    try:
        return not lignes("SELECT 1 FROM socle_comptes WHERE role='admin'")
    except (ValueError, sqlite3.Error):
        return not os.path.lexists(DB)


def exiger(action: str, a: dict) -> None:
    """Opération du moteur qui donne la main sur le système, demandée par le service web : refusée sans confirmation vérifiée ici.
    Demandée par root (kstore-ctl, démon) : libre, il a déjà la main."""
    if a.get('_uid') == 0:
        return
    c = a.get('confirmation')
    if not isinstance(c, dict):
        raise PlanError(f'{action} : confirmation exigée par le moteur root (nom de la machine et mot de passe)')
    if c.get('machine') != socket.gethostname():
        raise PlanError(f'{action} : confirmation refusée par le moteur root (nom de la machine)')
    qui, t = str(c.get('utilisateur') or '')[:128], time.time()
    e = _echecs[qui] = [x for x in _echecs.get(qui, []) if 0 <= t - x < ECHECS_S]
    if len(e) >= ECHECS_MAX:
        raise PlanError(f'{action} : trop d\'échecs de confirmation, réessayer dans quelques minutes')
    try:
        bon = verifier(qui, c.get('secret'), c) is True
    except Muet:
        e.append(t)
        raise PlanError(f"{action} : l'annuaire ne répond pas ; réessayer, ou confirmer avec un compte local approuvé") from None
    except Exception as x:  # noqa: BLE001 - vérificateur en erreur : refus
        print(f'{action} : vérificateur en erreur : {type(x).__name__}: {x}', flush=True)
        bon = False
    if not bon:
        e.append(t)
        raise PlanError(f'{action} : confirmation refusée par le moteur root (mot de passe, ou compte non approuvé ; plus aucun '
                        'administrateur approuvé : ISO de dépannage)')
    _echecs.pop(qui, None)
