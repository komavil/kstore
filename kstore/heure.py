"""Serveurs de temps, selon le service présent : chrony (paquet Debian) ou systemd-timesyncd (appliance à deux images :
le socle le porte déjà, et le paquet chrony le retirerait). Un seul des deux existe sur une machine."""
import os
import re

CHRONY = 'etc/chrony/sources.d/kstore.sources'
TIMESYNCD = 'etc/systemd/timesyncd.conf.d/kstore.conf'
UNITES = {'chrony': 'chrony.service', 'timesyncd': 'systemd-timesyncd.service'}


def moteur(racine: str = '/') -> str:
    """chrony s'il est installé, sinon systemd-timesyncd."""
    return 'chrony' if os.path.exists(os.path.join(racine, 'usr/sbin/chronyd')) else 'timesyncd'


def fichier(racine: str = '/') -> str:
    return os.path.join(racine, CHRONY if moteur(racine) == 'chrony' else TIMESYNCD)


def texte(serveurs: list[str], quel: str) -> str:
    if quel == 'chrony':
        return ''.join(f'server {s} iburst\n' for s in serveurs)
    # liste vide : « NTP= » absent, serveurs par défaut du système
    return f'[Time]\nNTP={" ".join(serveurs)}\n' if serveurs else ''


def lire(contenu: str | None) -> list[str]:
    """Serveurs d'un des deux fichiers écrits par kstore."""
    out = []
    for l in (contenu or '').splitlines():
        if l.startswith('server ') and len(l.split()) > 1:
            out.append(l.split()[1])
        elif l.startswith('NTP='):
            out += l[4:].split()
    return out


def _contenu(p: str) -> str | None:
    try:
        with open(p) as f:
            return f.read(65536)
    except OSError:
        return None


def serveurs(racine: str = '/') -> list[str]:
    return lire(_contenu(fichier(racine)))


def convertir(racine: str = '/', ecrire=None) -> list[str]:
    """Après la restauration d'une sauvegarde faite sur une machine à l'autre service : serveurs repris dans le fichier
    du service présent, s'il n'en a pas. Rend les serveurs repris."""
    ici = fichier(racine)
    autre = os.path.join(racine, TIMESYNCD if ici.endswith('.sources') else CHRONY)
    repris = [s for s in lire(_contenu(autre)) if re.fullmatch(r'[A-Za-z0-9]([A-Za-z0-9.:-]{0,250})', s)]
    if not repris or serveurs(racine):
        return []
    os.makedirs(os.path.dirname(ici), exist_ok=True)
    ecrire(ici, texte(repris, moteur(racine)))
    return repris
