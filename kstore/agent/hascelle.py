# SPDX-License-Identifier: AGPL-3.0-or-later
"""Clé et membres du cluster gardés sur le disque système (ksocle.sceau, sceau « cluster », revue T-13, APP-3).

Un nœud croit ce que signe la clé du cluster : configuration du stockage, certificat, ordres de bascule. Écrits machine éteinte
sur le disque de données, ha.key et ha.json suffisaient à administrer le stockage sans aucun compte. Sur l'appliance immuable,
quatre fichiers sont comparés à leur copie avant le réseau et avant le moteur ; un écart est remis et signalé. Chaque
changement est scellé juste avant d'être écrit : une coupure entre les deux se termine au démarrage suivant, et le renouvellement
de la clé (hacle.py) ne revient jamais en arrière d'une étape annoncée aux autres nœuds. Le sceau est propre à chaque nœud.
Une copie impossible à écrire refuse le changement avant tout effet (HA-1) : annoncé aux autres nœuds puis défait au démarrage
suivant, il sortirait ce nœud du cluster. Le cluster en service continue.
"""
from __future__ import annotations

import os
import shutil
import stat

from ksocle import sceau

from .. import socle_kstore
from .plan import PlanError
from .sysrun import log, run, write_atomic

TITRES = {'cluster-modifies': ('Cluster modifié hors de l\'interface : remis', 'Cluster changed outside the interface: restored'),
          'cluster-adoptes': ('Cluster repris du disque de données : à vérifier', 'Cluster taken from the data disk: please check'),
          'cluster-sans-copie': ('Cluster non protégé : partition de configuration absente',
                                 'Cluster not protected: configuration partition missing')}
MESSAGES = {
    'retabli': ('Clé ou membres du cluster modifiés sur le disque de données hors de kstore : ceux gardés par la machine ont été '
                'remis. {detail}. Si la machine a été coupée pendant un réglage du cluster, il vient d\'être terminé ; sinon, '
                'renouveler la clé du cluster.',
                'Cluster key or members changed on the data disk outside kstore: the ones kept by the machine were restored. '
                '{detail}. If the machine lost power during a cluster change, that change has just been completed; otherwise, '
                'renew the cluster key.'),
    'adopte': ('Clé et membres du cluster repris du disque de données : {detail}. À vérifier : la machine n\'en avait pas encore '
               'de copie.',
               'Cluster key and members taken from the data disk: {detail}. Please check them: the machine had no copy yet.'),
    'sans_partition': ('Partition de configuration absente : la clé et les membres du cluster ne sont pas protégés contre une '
                       'modification du disque de données. Redémarrer la machine ; si le message reste, vérifier le disque système.',
                       'Configuration partition missing: the cluster key and members are not protected against a change of the '
                       'data disk. Restart the machine; if this message stays, check the system disk.')}
SERVICES = {'ha.json': ('kstore-drbd-arret.service', 'kstore-ha.service'), 'witness.json': ('kstore-witness.service',)}
garde: sceau.Garde | None = None


def _chemins() -> dict[str, str]:
    from . import ha, hacle
    return {'ha.json': ha.CONF, 'ha.key': ha.KEY, 'ha-cles.json': hacle.ETAT, 'witness.json': ha.WITNESS_CONF}


def _lire() -> dict[str, str]:
    out = {}
    for nom, p in _chemins().items():
        if not os.path.lexists(p):
            continue
        out[nom] = ''                                        # lien, dossier : jamais un fichier de kstore
        try:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(fd, 'rb') as f:
                if stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    out[nom] = f.read(sceau.TAILLE_MAX).decode('utf-8', 'replace')
        except OSError:
            pass
    return out


def _remettre(valeurs: dict[str, str]):
    from . import ha
    la = _lire()
    for nom, p in _chemins().items():
        if nom in la and la[nom] == valeurs.get(nom) and not os.path.islink(p):
            continue
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p)
        elif os.path.lexists(p):
            os.unlink(p)
        if nom in valeurs:
            write_atomic(p, valeurs[nom], 0o644 if nom == 'ha.json' else 0o640)
            if nom != 'ha.json':
                ha._chgrp_kstore(p)


def _creer() -> sceau.Garde:
    global garde

    def alerter(code, niveau, fr, en):
        code = code.replace('acces-', 'cluster-', 1)
        log(f'haute disponibilité : {fr}')
        socle_kstore.alerte(code, niveau, f'{fr}\n{en}', TITRES[code])
    garde = sceau.Garde(sceau.MagasinSQLite(None, {}, {'cluster': (_lire, _remettre)}),
                        sceau.DepotSocle(socle_kstore.socle(), nom='cluster'), alerter, MESSAGES)
    return garde


def controler() -> dict:
    """Avant tout usage : avant le réseau (kstore-socle-appliquer), puis au démarrage du moteur (déjà conforme alors)."""
    global garde
    garde = None
    if not socle_kstore.actif():
        return {}
    try:
        r = _creer().demarrer()
    except (sceau.SceauErreur, OSError, RuntimeError) as e:
        log(f'haute disponibilité : clé et membres du cluster non vérifiés : {e}')
        return {'erreur': str(e)}
    if r.get('etat') == 'retabli':
        # les services à démarrer ont été choisis avant (générateur systemd) d'après les fichiers du disque de données
        for nom in _lire():
            for u in SERVICES.get(nom, ()):
                run(['systemctl', '--no-block', 'start', u], check=False, quiet=True)
    return r


def annoncer(chemin: str, texte: str | None, exige: bool = True):
    """Juste avant d'écrire (ou d'effacer : None) un des quatre fichiers. PlanError si la copie n'est pas écrite : ne rien
    changer. `exige` faux : le changement est déjà fait sur la machine et ne regarde qu'elle, une alerte suffit."""
    if garde is None:
        return
    nom = next((n for n, p in _chemins().items() if p == chemin), None)
    if nom is None:
        return
    try:
        garde.annoncer('cluster', nom, texte)
    except sceau.SceauErreur as e:
        if exige:
            raise PlanError(f'cluster non modifié : la copie gardée sur le disque système ne s\'écrit pas ({e}). '
                            'Vérifier le disque système, puis recommencer') from None
        log(f'haute disponibilité : copie de {nom} non enregistrée sur le disque système : {e}')
        socle_kstore.alerte('cluster-copie', 'danger',
                            f'{nom} : changement fait, mais pas gardé par la machine ({e}) : l\'ancien reviendrait au prochain '
                            f'démarrage. Vérifier le disque système.\n{nom}: change made, but not kept by the machine: the old one '
                            'would come back at the next start. Check the system disk.',
                            ('Cluster : changement non protégé', 'Cluster: change not protected'))


def adopter():
    """Sauvegarde restaurée sur ordre de l'administrateur : le cluster restauré est maintenant celui que la machine garde."""
    if socle_kstore.actif():
        _creer().adopter()
