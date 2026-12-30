# SPDX-License-Identifier: AGPL-3.0-or-later
"""Partage SMB sur un sous-dossier : contrôle du chemin à chaque connexion (« root preexec » + « root preexec close »).

    /usr/libexec/kstore/partage-controle '<point de montage du volume>' '<sous-chemin>' ['%D' '%U' '%u']

Revue de sécurité 1.9.1, X3-B2 (reste). Le moteur contrôle le dossier d'un partage quand il applique le plan ; smbd,
lui, relit le chemin à chaque connexion et le résout (realpath) : quelqu'un qui peut écrire dans le volume par un autre
accès (export NFS, autre partage) peut, après coup, renommer le dossier partagé et poser à sa place un lien symbolique
vers un dossier hors du volume ; smbd servirait alors la cible. « wide links = no » ne couvre que les liens rencontrés
À L'INTÉRIEUR du partage, pas le chemin du partage lui-même (smb.conf(5)).

Parade : avant chaque connexion, smbd lance cette commande en root. Elle descend du point de montage du volume au
dossier partagé, composant par composant, sans suivre aucun lien (openat O_NOFOLLOW | O_DIRECTORY) ; au moindre lien,
au moindre composant qui n'est pas un dossier, ou si le dossier atteint n'est pas sur le système de fichiers du volume,
elle sort en erreur et smbd refuse la connexion (« root preexec close = yes »). Le point de montage lui-même n'est pas
remplaçable par un utilisateur (/srv/kstore appartient à root).

Limite, dite telle quelle : smbd résout encore le chemin une fois après cette commande ; un échange posé dans
l'intervalle (quelques millisecondes) n'est pas vu. La parade complète reste de ne pas partager un sous-dossier d'un
volume dont le dossier parent est inscriptible par d'autres accès.

Avec les trois arguments de plus (partage avec corbeille), le dossier de corbeille de l'utilisateur est préparé
ensuite (kstore.corbeille) ; son échec ne refuse pas la connexion, comme avant.

Module autonome (bibliothèque standard seulement) : lancé par smbd à chaque connexion.
"""
import os
import sys
import syslog

DRAPEAUX = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Refus(Exception):
    pass


def controler(montage: str, sous: str) -> None:
    """Lève Refus si <montage>/<sous> n'est pas un vrai dossier du volume atteint sans aucun lien symbolique."""
    if not os.path.isabs(montage) or os.path.normpath(montage) != montage:
        raise Refus(f'point de montage invalide : {montage!r}')
    parts = sous.split('/') if sous else []
    if any(p in ('', '.', '..') for p in parts):
        raise Refus(f'sous-chemin invalide : {sous!r}')
    try:
        fd = os.open(montage, DRAPEAUX)
    except OSError as e:
        raise Refus(f'{montage} : {e.strerror}') from None
    try:
        dev = os.fstat(fd).st_dev
        fait = montage
        for p in parts:
            fait = f'{fait}/{p}'
            try:
                suivant = os.open(p, DRAPEAUX, dir_fd=fd)
            except OSError as e:
                # ELOOP / ENOTDIR : un lien symbolique (ou autre chose qu'un dossier) a pris la place du dossier
                raise Refus(f'{fait} : lien symbolique ou pas un dossier ({e.strerror})') from None
            os.close(fd)
            fd = suivant
            if os.fstat(fd).st_dev != dev:
                raise Refus(f'{fait} : hors du système de fichiers du volume')
    finally:
        os.close(fd)


def main(argv: list[str]) -> int:
    syslog.openlog('kstore-partage')
    if len(argv) not in (2, 5):
        syslog.syslog(syslog.LOG_ERR, f'usage : partage-controle <montage> <sous-chemin> [<%D> <%U> <%u>] '
                                      f'({len(argv)} arguments)')
        return 2
    montage, sous = argv[:2]
    try:
        controler(montage, sous)
    except Refus as e:
        syslog.syslog(syslog.LOG_ERR, f'connexion refusée, chemin du partage modifié : {e}')
        return 1
    if len(argv) == 5:
        from . import corbeille
        corbeille.main([f'{montage}/{sous}' if sous else montage] + argv[2:])     # échec journalisé, sans refus
        syslog.openlog('kstore-partage')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
