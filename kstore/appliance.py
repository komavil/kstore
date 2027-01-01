# SPDX-License-Identifier: AGPL-3.0-or-later
"""kstore déclaré au moteur commun des appliances (ksocle.appliance) : format de sa configuration signée, et crochets du socle qui
en dépendent (console de la machine, copie à l'arrêt). La vie des versions signées (choix, alertes, écriture au démarrage) est
celle de ksocle.appliance.cycle, la même dans toutes les appliances ; le format « kstore-config » ne change pas."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

from ksocle.appliance import declarer

from . import socle_kstore as sk

SANS_DESTINATION = 69                      # code du socle : aucune destination réglée
REGLAGES_ILLISIBLES = 65                   # code du socle : réglages de la sauvegarde illisibles
KCONF_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,199}\.kconf')


def _format():
    from .format_config import FormatKstore      # hérite de ksocle.appliance.formats, qui lit la déclaration
    return FormatKstore()


D = declarer(nom='kstore', uid=950, depot='komavil/kstore', format=_format)

from ksocle.appliance import cycle, moteur  # noqa: E402 - lisent la déclaration à leur import

SOCLE = moteur.socle                       # charge le module du socle, une fois par processus
moteur.socle = lambda: sk.socle()


# ================================================================================================ crochets
def console(a: list[str]) -> int:
    """SOCLE_CONSOLE : « verifier » (identifiant puis mot de passe sur l'entrée), « lire CONFIG », « ecrire CONFIG IDENTITE NETPLAN
    SORTIE », « reset-admin »."""
    try:
        if a == ['verifier']:
            qui, secret = (sys.stdin.readline(2048).rstrip('\n') for _ in range(2))
            return 0 if verifier(qui, secret) else 1
        if a[:1] == ['lire'] and len(a) == 2:
            print(json.dumps(cycle.console_lire(a[1]), ensure_ascii=False))
            return 0
        if a[:1] == ['ecrire'] and len(a) == 5:
            cycle.console_ecrire(a[1], a[2], a[4])
            return 0
        if a == ['reset-admin']:
            from .cli import reset_admin
            return reset_admin()
    except Exception as e:  # noqa: BLE001 - la raison est montrée à la console
        print(_raison(e), file=sys.stderr)
        return 1
    print('socle-console verifier | lire CONFIG | ecrire CONFIG IDENTITE NETPLAN SORTIE | reset-admin', file=sys.stderr)
    return 2


def _raison(e: Exception) -> str:
    """Une ligne lisible à la console, sans recopier de valeur secrète (pydantic les cite)."""
    err = getattr(e, 'errors', None)
    if callable(err):
        return '; '.join(str(x.get('msg', '')).removeprefix('Value error, ') for x in err()[:3])[:300]
    return (str(e).splitlines() or [type(e).__name__])[0][:300]


def verifier(qui: str, secret: str) -> bool:
    """Administrateur de l'interface (compte local approuvé, sinon annuaire approuvé). Jamais root : son mot de passe n'ouvre que la
    machine."""
    from .agent import confirmation as c
    if qui == 'root':
        return False
    try:
        return any(c.verifier(qui, secret, {'source': s}) for s in ('local', 'ad'))
    except Exception as e:  # noqa: BLE001 - annuaire muet ou base illisible : refus
        print(type(e).__name__, file=sys.stderr)
        return False


def appliquer(chemin: str) -> int:
    """SOCLE_CONFIG_APPLIQUER : version signée appliquée à chaud ; échec : le socle redémarre la machine."""
    try:
        cycle.appliquer_fichier(chemin)
    except Exception as e:  # noqa: BLE001
        print(_raison(e), file=sys.stderr)
        return 1
    return 0


def revenir(a: list[str]) -> int:
    """SOCLE_CONFIG_REVENIR ACTUELLE ANCIENNE SORTIE : ce que le socle signera quand une personne revient à une ancienne version."""
    if len(a) != 3:
        print('socle-config-revenir ACTUELLE ANCIENNE SORTIE', file=sys.stderr)
        return 2
    try:
        actuelle, ancienne = (moteur.FORMAT.lire(moteur.lire_sans_lien(p, cycle.TAILLE_MAX) or b'') for p in a[:2])
        t = moteur.FORMAT.texte(moteur.FORMAT.revenir(actuelle, ancienne))
        with os.fdopen(os.open(a[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'w', encoding='utf-8') as f:
            f.write(t)
    except Exception as e:  # noqa: BLE001 - la raison est montrée au menu et dans l'alerte
        print(_raison(e), file=sys.stderr)
        return 1
    return 0


def destination(a: list[str]) -> int:
    """SOCLE_CONFIG_DESTINATION : copie de la configuration sur les destinations de la sauvegarde de l'application, hors du
    calendrier de celle-ci. Plusieurs destinations : toutes doivent réussir."""
    from .agent import appbackup as ab
    if not a or (a[0], len(a)) not in (('envoyer', 3), ('lister', 1), ('recuperer', 4), ('supprimer', 2)):
        print('socle-config-destination envoyer FICHIER NOM | lister | recuperer NOM FICHIER TAILLE | supprimer NOM', file=sys.stderr)
        return 2
    action = a[0]
    nom = {'envoyer': a[-1], 'recuperer': a[1:2] and a[1], 'supprimer': a[-1]}.get(action)
    if nom is not None and not KCONF_RE.fullmatch(nom):
        print('nom de fichier refusé', file=sys.stderr)
        return 2
    try:
        voulues = [d for d in ab.config(strict=True)['destinations'] if d['enabled']]
    except (OSError, ValueError, ab.PlanError) as e:
        print(f'réglages de la sauvegarde illisibles : {_raison(e)}', file=sys.stderr)
        return REGLAGES_ILLISIBLES
    if not voulues:
        print('aucune destination de sauvegarde réglée', file=sys.stderr)
        return SANS_DESTINATION
    os.makedirs('/run/kstore', mode=0o755, exist_ok=True)     # moteur arrêté avant cette copie : son dossier est parti avec lui
    erreurs, noms, recu = [], set(), False
    try:
        mdp = ab._secrets_lire()
    except Exception as e:  # noqa: BLE001
        print(_raison(e), file=sys.stderr)
        return 1
    for d in voulues:
        dst = ab._Dest(d, mdp.get('dest:' + d['id']), '.kconf', KCONF_RE.fullmatch)
        try:
            if action == 'envoyer':
                dst.ecrire(a[1], nom)
            else:
                ici = {f['name'] for f in dst.lister()}
                noms |= ici
                if action == 'supprimer' and nom in ici:
                    dst.supprimer(nom)
                if action == 'recuperer' and nom in ici and not recu:
                    dst.lire(nom, a[2], int(a[3]))
                    recu = True
        except (Exception, subprocess.SubprocessError) as e:  # noqa: BLE001 - la destination suivante est essayée
            erreurs.append(f'{d["id"]} : {_raison(e)}')
    if action == 'lister':
        print('\n'.join(sorted(noms)))
        return 1 if erreurs and not noms else 0
    if erreurs and not recu:
        print(' ; '.join(erreurs)[:500], file=sys.stderr)
        return 1
    if action == 'recuperer' and not recu:
        print(f'{nom} : absent des destinations', file=sys.stderr)
        return 1
    return 0
