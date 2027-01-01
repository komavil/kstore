# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès scellés de kstore (ksocle.sceau, ksocle.admin.scelles, constat T-13). Sur l'appliance immuable, la copie des accès
qui fait foi est sur le disque système ; un accès changé sur le disque de données machine éteinte est remis au démarrage et
signalé. Ailleurs (paquet Debian) : rien. Comptes, double authentification, jetons, OIDC / AD et enrôlement : genres du
socle. Propres à kstore :

- les jetons « vSphere » (genre `jetons-vsphere`) : rôle limité aux routes du plugin vCenter, inconnu du socle ;
- la copie écrite avant l'administration commune, convertie à la lecture (administration.convertir).

L'API demande la copie au moteur root sur son socket ; kstore-ctl, en root (premier démarrage, restauration, reset-admin),
la lit par le module du socle (administration.Console). Haute disponibilité : comptes et jetons sont propres à chaque nœud,
la copie aussi.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

from ksocle import sceau

from . import socle_kstore

CLE_SESSION = '/run/kstore-api/session.key'          # RuntimeDirectory= de kstore-api.service
TITRES = {**sceau.TITRES,
          'acces-installation': ('Fichier d\'installation refusé', 'Installation file rejected'),
          'acces-restauration': ('Comptes de la sauvegarde non repris', 'Accounts of the backup not taken over')}
garde = None                             # GardeAdmin en service (API ou console)


def actif() -> bool:
    return socle_kstore.actif()


def table_vsphere() -> sceau.Table:
    from .api import db
    return sceau.Table('jeton_vsphere', 'id', ('name', 'hash', 'created', 'expires', 'actor'),
                       next(s for s in db.SCHEMA if ' jeton_vsphere (' in s))


def assainir(c):
    """Avant tout usage de la base : elle a pu être écrite machine éteinte (déclencheurs, vues, fausses tables)."""
    from ksocle.admin.scelles import tables
    sceau.assainir(c, [table_vsphere(), *tables().values()])


def genre_vsphere() -> tuple:
    from .api import db

    def lire() -> dict:
        with db._lock:
            return table_vsphere().lire(db.conn())

    def remettre(valeurs: dict):
        with db._lock:
            c, t = db.conn(), table_vsphere()
            c.execute('BEGIN IMMEDIATE')
            try:
                try:
                    t.remettre(c, valeurs)
                except Exception:  # noqa: BLE001 - table refaite à partir de la copie
                    t.refaire(c, valeurs)
                c.execute('COMMIT')
            except BaseException:
                c.execute('ROLLBACK')
                raise
    return lire, remettre


def alerter(code: str, niveau: str, fr: str, en: str):
    socle_kstore.alerte(code, niveau, f'{fr}\n{en}', TITRES[code])


def marquer():
    if garde is not None:
        garde.marquer()


def conforme(genre: str, cle: str, valeur=...) -> bool:
    return garde is None or garde.conforme(genre, cle, valeur)


class DepotRestauration(sceau.DepotSocle):
    """Copie écrite par root à la fin d'une restauration qu'un administrateur approuvé a confirmée (kstore/agent/confirmation.py) :
    les administrateurs de la sauvegarde deviennent ceux que root reconnaît (ksocle.confiance)."""
    PREUVE = {'source': 'racine'}

    def sceller(self, b: bytes, preuves: list | None = None):
        from ksocle import confiance

        from .agent.confirmation import convertie
        return {'en_attente': confiance.sceller(self.s, b, preuves, autre=lambda p: p == self.PREUVE, convertir=convertie)}


def sceller_restauration() -> str | None:
    """Accès remis par un administrateur (sauvegarde) : ce sont maintenant ceux que la machine garde. En échec, ceux d'avant
    sont remis au prochain contrôle : l'accès n'est jamais perdu."""
    if garde is None:
        return None
    try:
        garde.depot.depot = DepotRestauration(socle_kstore.socle())
        garde.adopter(DepotRestauration.PREUVE)
        return None
    except Exception as e:  # noqa: BLE001 - rapporté à l'administrateur
        return f'{type(e).__name__}: {e}'


def raison(p) -> str:
    """Dernière ligne dite par la commande, le reste au journal."""
    from .appliance import moteur
    return moteur.raison(p)


def en_compte(*argv: str, delai: int = 120) -> subprocess.CompletedProcess:
    """`administration.console(…)` sous le compte du service, sans privilège, environnement vidé : root n'écrit ni ne lit
    lui-même un secret du dossier d'état, où le service peut avoir posé un lien. Appelé par un autre compte que root
    (développement) : sous ce compte."""
    from .api import db
    racine = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = {'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C.UTF-8', 'HOME': '/nonexistent', 'PYTHONPATH': racine, 'KSTORE_VAR': db.VAR}
    prefixe, python = [], sys.executable
    if os.geteuid() == 0:
        import pwd
        u = pwd.getpwnam('kstore')
        prefixe = ['setpriv', f'--reuid={u.pw_uid}', f'--regid={u.pw_gid}', '--clear-groups', '--no-new-privs', '--']
        python = '/usr/bin/python3'
    return subprocess.run([*prefixe, 'env', '-i', *(f'{k}={v}' for k, v in env.items()), python, '-P', '-s', '-c',
                           'import sys; from kstore.administration import console; sys.exit(console(sys.argv[1:]))', *argv],
                          capture_output=True, text=True, errors='surrogateescape', timeout=delai, cwd='/')


def etat_console() -> dict:
    """{comptes, attente, code} pour la bannière de la console ; code : seulement tant qu'aucun administrateur n'existe."""
    p = en_compte('etat')
    if p.returncode != 0:
        raise RuntimeError(f'état des comptes illisible : {raison(p)}')
    return json.loads(p.stdout.strip().split('\n')[-1])


def sceller_console(reinitialise: bool) -> bool:
    """Après reset-admin ou un nouveau code de premier accès : ce que le geste change entre dans la copie, sinon il serait annulé
    au démarrage suivant."""
    if not actif():
        return True
    from ksocle.admin.scelles import convertir_copie

    from . import administration
    try:
        p = en_compte('acces-lire')
        if p.returncode != 0:
            raise RuntimeError(f'acces-lire : {raison(p)}')
        copie = p.stdout.strip().split('\n')[-1].encode('utf-8', 'surrogateescape')
        sceau.geste_console(socle_kstore.socle(), copie, reinitialise,
                            lambda b: convertir_copie(b, administration.convertir, sceau.lire_document(copie)), alerter)
        return True
    except Exception as e:  # noqa: BLE001 - dit à la console, le geste lui-même est fait
        print(f'accès non scellés : ils seront remis à leur ancien état au prochain démarrage ({type(e).__name__}: {e})\n'
              'access settings not sealed: they will return to their former state at the next start', file=sys.stderr)
        return False


def deja_repris() -> bool:
    """Root : la copie scellée est au format du socle commun, l'administration d'avant a déjà été reprise ici."""
    from ksocle.admin.scelles import FORMAT
    if not actif():
        return False
    try:
        partition, b = sceau.DepotSocle(socle_kstore.socle()).lire()
        return bool(partition and b is not None and FORMAT in sceau.lire_document(b))
    except Exception as e:  # noqa: BLE001 - copie illisible : rien ne le prouve
        print(f'kstore : copie scellée illisible : {e}', file=sys.stderr)
        return False


def fichiers_ordinaires():
    """Avant que root n'ouvre la base : le dossier appartient au service, un lien posé à la place d'un fichier est retiré."""
    from .api import db
    sceau.fichiers_ordinaires(db.DB)
    if os.path.islink(db.SECRETS) or (os.path.lexists(db.SECRETS) and not os.path.isdir(db.SECRETS)):
        os.unlink(db.SECRETS)
