# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réinitialisation de l'appliance (crochet SOCLE_REINITIALISER du socle, menu de la console et page Système immuable).

« reglages » : comptes, réglages, certificats, clés, partages et cluster oubliés ; restent les sauvegardes locales de l'application et
les journaux d'audit. « donnees » : le socle a déjà tout effacé du disque de données.

JAMAIS les disques de stockage, dans aucun des deux choix : rien ici n'ouvre un disque, un pool ou un volume. Ils
reviennent en restaurant une sauvegarde de l'application (storage.reprendre) et ne sont jamais recréés : la marque laissée ici retire tout disque du fichier de premier démarrage
(firstconfig.run), qui serait sinon rejoué et pourrait demander un effacement."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

CHOIX = ('reglages', 'donnees')
MARQUE = '/var/lib/kstore-agent/reinitialisee'
GARDES = ('/var/lib/kstore/appbackup', '/var/lib/kstore-agent/appbackup-audit')     # sauvegardes locales, journaux d'audit


def refus() -> str | None:
    """Raison de ne pas réinitialiser maintenant ; exception : contrôle impossible, donc refus."""
    from . import voie
    from .agent import ha, redemarrage
    c = ha.conf()
    if c:
        if ha.role() == 'active' or any(ha.drbd(r).get('role') == 'Primary' for r in ha.ressources(c)):
            return 'nœud actif du cluster : basculer d\'abord sur l\'autre nœud'
        r = redemarrage._replication(c)
        if r:
            return f'{r} : attendre la fin de la synchronisation, ou retirer ce nœud du cluster'
    ici, _ = voie.occupe()
    if voie.en_pause():
        ici = [*ici, 'mise en service d\'une mise à jour']
    return 'travaux en cours : ' + ', '.join(ici) if ici else None


def dossiers() -> list[str]:
    from .socle_kstore import socle
    return [d for d in socle().app_conf().get('SOCLE_PERSISTE', '').split() if d.startswith('/') and '..' not in d]


def _vider(d: str) -> None:
    """Contenu d'un dossier du disque de données ; ni lien suivi, ni montage traversé, ni élément de GARDES touché."""
    if os.path.islink(d) or not os.path.isdir(d):
        return
    ici = os.lstat(d).st_dev
    for e in os.scandir(d):
        if e.path in GARDES or e.name == '.socle-init':
            continue
        if not e.is_dir(follow_symlinks=False):
            os.unlink(e.path)
        elif e.stat(follow_symlinks=False).st_dev == ici and not os.path.ismount(e.path):
            shutil.rmtree(e.path)


def _contenu_initial(cibles: list[str]) -> None:
    """Dossiers et fichiers que l'image pose dans ces dossiers (private de samba, sm de nfs…) : l'initramfs ne les recopie qu'au
    premier démarrage. Montage de la seule racine : ce que les montages du disque de données cachent y est visible."""
    m = tempfile.mkdtemp(prefix='racine-', dir='/run')
    try:
        subprocess.run(['mount', '--bind', '/', m], check=True, capture_output=True, timeout=30)
        try:
            for d in cibles:
                if os.path.isdir(m + d) and os.path.isdir(d):
                    subprocess.run(['cp', '-a', '--update=none', f'{m}{d}/.', f'{d}/'], check=True, capture_output=True, timeout=120)
        finally:
            subprocess.run(['umount', m], check=True, capture_output=True, timeout=30)
    finally:
        os.rmdir(m)


def appliquer(choix: str) -> None:
    """Au démarrage, avant le réseau et le moteur. Rejouable : une coupure au milieu est reprise au démarrage suivant."""
    from . import appbackup as kb
    from .agent import appbackup
    if choix == 'reglages':
        try:
            kb.audit_conserver(appbackup.BASE, appbackup.AUDIT_AVANT)
        except Exception as e:  # noqa: BLE001 - base abîmée : la réinitialisation sert justement à repartir
            print(f'journal d\'audit non conservé : {type(e).__name__}', file=sys.stderr)
        for d in dossiers():
            _vider(d)
    _contenu_initial(dossiers())
    os.makedirs(os.path.dirname(MARQUE), mode=0o700, exist_ok=True)
    with open(MARQUE, 'w', encoding='ascii') as f:
        f.write(choix + '\n')
        f.flush()
        os.fsync(f.fileno())


def crochet(a: list[str]) -> int:
    if len(a) != 2 or a[0] not in ('pret', 'appliquer') or a[1] not in CHOIX:
        print('socle-reinitialiser pret|appliquer reglages|donnees', file=sys.stderr)
        return 2
    try:
        if a[0] == 'appliquer':
            appliquer(a[1])
            return 0
        raison = refus()
    except Exception as e:  # noqa: BLE001 - dans le doute, rien n'est effacé
        raison = f'contrôle impossible ({type(e).__name__})'
    if raison:
        print(raison, file=sys.stderr)
    return 1 if raison else 0
