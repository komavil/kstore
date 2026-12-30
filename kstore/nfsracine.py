"""Pseudo-racine NFS 4 quand la racine du système ne s'exporte pas (appliance à deux images : socle et kstore).

NFS 4 part toujours de « / » : rpc.mountd ajoute aux exports une pseudo-racine et les dossiers parents (/srv,
/srv/kstore), en lecture seule. La racine de l'appliance est un overlay ; avec deux images squashfs (sans UUID) en dessous,
le noyau retire en silence « index » et « nfs_export » et refuse d'exporter ces dossiers : NFS 4 ne monte plus rien, NFS 3
continue (revue du socle 0.0.1, S-3). L'initramfs du socle note l'option appliquée : overlay_nfs_export=0|1.

Remède, sans toucher à la racine : [exports] rootdir de nfs.conf(5). exportfs et rpc.mountd cherchent alors chaque export sous
RACINE, sans que les chemins vus par les clients changent (« /srv/kstore/<volume> » en NFS 3 comme en NFS 4) :
  - RACINE est dans /run (tmpfs, exportable) ; elle ne contient que srv/kstore ;
  - /srv/kstore est lui-même un tmpfs sur l'appliance (srv-kstore.mount, avant tout volume) ; il est rattaché sous RACINE
    avec ses sous-montages, en propagation esclave : un volume monté ou démonté ensuite l'est aussi sous RACINE.
Une pseudo-exportation ne donne que le dossier exact, jamais le reste de /run (noyau, check_pseudo_root).

Sans effet ailleurs (paquet .deb, clé USB, image unique : l'option est appliquée). Sert au moteur et aux instances NFS
des ressources haute disponibilité (nfsinst.py) : aucune dépendance au moteur ici."""
from __future__ import annotations

import os
import stat
import subprocess
import sys

RACINE = '/run/kstore-nfs'
ETAT_SOCLE = '/run/socle/etat'
SRV = '/srv/kstore'
CONF = '/etc/nfs.conf.d/kstore-racine.conf'     # lu par exportfs, rpc.mountd et rpc.nfsd (nfs.conf(5))


def requise(etat: str | None = None) -> bool:
    """Vrai si le socle a noté que la racine ne s'exporte pas."""
    try:
        with open(etat or ETAT_SOCLE, encoding='utf-8') as f:
            return 'overlay_nfs_export=0' in f.read().splitlines()
    except OSError:
        return False


def _mount(*a: str):
    p = subprocess.run(['mount', *a], capture_output=True, text=True, timeout=60)
    if p.returncode:
        raise RuntimeError(f'pseudo-racine NFS : mount {" ".join(a)} : {(p.stderr or p.stdout).strip()}')


def preparer(besoin: bool | None = None) -> bool:
    """RACINE et le réglage rootdir, avant exportfs et rpc.mountd (idempotent). False, et réglage retiré, si la racine
    s'exporte. « besoin » : réponse de requise() lue plus tôt (une instance remplace /run avant d'appeler).
    RuntimeError si /srv/kstore n'est pas un point de montage : ses dossiers seraient sur l'overlay, refusés à l'export."""
    if not (requise() if besoin is None else besoin):
        try:
            os.unlink(CONF)
        except FileNotFoundError:
            pass
        return False
    if not os.path.ismount(SRV):
        raise RuntimeError(f'pseudo-racine NFS : {SRV} n\'est pas monté (unité srv-kstore.mount)')
    cible = RACINE + SRV
    os.makedirs(cible, mode=0o755, exist_ok=True)
    d = cible
    while d != os.path.dirname(RACINE):
        if not stat.S_ISDIR(os.lstat(d).st_mode):
            raise RuntimeError(f'pseudo-racine NFS : {d} n\'est pas un dossier')
        d = os.path.dirname(d)
    if not os.path.ismount(cible):
        _mount('--rbind', SRV, cible)
        _mount('--make-rslave', cible)
    tmp = f'{CONF}.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(f'# Généré par kstore au démarrage (kstore/nfsracine.py) : ne pas modifier.\n[exports]\nrootdir={RACINE}\n')
    os.chmod(tmp, 0o644)
    os.replace(tmp, CONF)
    return True


if __name__ == '__main__':
    try:
        print(f'pseudo-racine NFS : {RACINE}' if preparer() else 'pseudo-racine NFS : inutile, la racine s\'exporte')
    except (OSError, RuntimeError, subprocess.SubprocessError) as e:
        sys.exit(str(e))
