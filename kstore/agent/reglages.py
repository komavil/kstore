# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réglages en service de ce nœud, lus par root dans ce que kstore applique, au format exact des versions signées du système immuable.

Lecture sans aucun service (ni l'interface, ni ce moteur, ni timedated, ni winbind) : elle sert aussi pendant l'arrêt de la machine, où
ils sont déjà arrêtés (crochet SOCLE_CONFIG_REELLE du socle, « kstore-ctl socle-config-reelle »). Un élément qui ne se lit pas est une
erreur, jamais un réglage absent : une version sans son réseau ou son fuseau serait prise pour un changement.

Enregistrement : une opération du moteur qui change un des fichiers de réglages (interface, API, ligne de commande, console, copie reçue du
nœud actif) fait signer une nouvelle version aussitôt. Rien au démarrage ni périodiquement : le socle compare et alerte."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import threading
import time

from .. import __version__, heure
from . import ha, network, shares, sysrun
from .sysrun import read

LOCALTIME = '/etc/localtime'
HOSTNAME = '/etc/hostname'
REGROUPER = 1.0                 # s : opérations d'une même action réunies dans une seule version

_attente: dict = {}
_verrou = threading.Lock()
_ecriture = threading.Lock()
_reveil = threading.Event()
dernier = {'ts': 0, 'erreur': None}


# ================================================================================================ lecture
def fuseau(p: str | None = None) -> str:
    """Fuseau de localtime(5) : lien vers …/zoneinfo/<nom>, « UTC » si le lien n'existe pas. Le nom du lien, pas le fichier au bout :
    « US/Eastern » reste « US/Eastern » là où tzdata en fait un lien."""
    try:
        cible = os.readlink(p or LOCALTIME)
    except FileNotFoundError:
        return 'UTC'
    _, sep, nom = cible.partition('/zoneinfo/')
    if not sep or not nom:
        raise ValueError(f'{p or LOCALTIME} : fuseau illisible')
    return nom


def cluster() -> dict:
    """Réglages de haute disponibilité au format de ha.status, sans l'état du moment."""
    c = ha.conf()
    if not c:
        return {'enabled': False}
    return {**c, 'enabled': True, 'mode': ha.mode(c), 'role': 'active', 'vip': f'{c["vip"]}/{c["prefix"]}',
            **({'vip_b': f'{c["vip_b"]}/{c["prefix"]}'} if c.get('vip_b') else {})}


def document() -> dict:
    """Document du format kstore-config : système, réseau, annuaire, haute disponibilité, stockage. Sans compte ni secret."""
    from .. import configfile as cf
    from . import engine
    nom = (read(HOSTNAME, '') or '').strip()
    if not nom:
        raise ValueError(f'{HOSTNAME} : nom illisible')
    d = {'format': cf.FORMAT, 'version': cf.VERSION, 'meta': {'source_host': nom, 'kstore_version': __version__, 'generator': 'kstore (export)'},
         'system': {'hostname': nom, 'timezone': fuseau(), 'ntp': heure.serveurs()},
         'network': {'full': cf.reseau_propre(network.config_courante())}, 'storage': engine.applied().model_dump()}
    ad = json.loads(read(shares.DIRECTORY, '') or '{}')
    if ad.get('mode') == 'ad' and ad.get('realm'):
        d['directory'] = {'ad': {'realm': ad['realm'], 'ou': ad.get('ou') or None}}
    c = cluster()
    if c['enabled'] and c['mode'] in ('ap', 'aa'):
        d['ha'] = cf.ha_depuis_status(c)
    return cf.sans_none(d)


def texte() -> str:
    from .. import configfile as cf
    from .. import socle_kstore
    return socle_kstore.texte_config(cf.KstoreConfig.model_validate(document()))


# ================================================================================================ enregistrement
def _fichiers() -> list[str]:
    from . import engine
    return [HOSTNAME, heure.fichier(), network.NET_CONFIG, shares.DIRECTORY, ha.CONF, engine.APPLIED]


def empreinte() -> str:
    h = hashlib.sha256()
    for p in _fichiers():
        try:
            with open(p, 'rb') as f:
                t = f.read()
        except FileNotFoundError:
            t = b'\0absent'
        h.update(p.encode() + b'\0' + hashlib.sha256(t).digest())
    with contextlib.suppress(OSError):
        h.update(os.readlink(LOCALTIME).encode())
    return h.hexdigest()


@contextlib.contextmanager
def suivre(op: str, auteur: str):
    """Autour d'une opération du moteur : fichiers de réglages changés, même par une opération en échec → version signée."""
    if not _actif() or sysrun.DEMARRAGE:
        yield
        return
    avant = empreinte()
    try:
        yield
    finally:
        if empreinte() != avant:
            signaler(op, auteur)


def signaler(motif: str, auteur: str):
    """Changement à enregistrer ; rien pendant le démarrage du moteur, qui ne fait que réappliquer."""
    if not _actif() or sysrun.DEMARRAGE:
        return
    with _verrou:
        _attente.setdefault('motifs', [])
        if motif not in _attente['motifs']:
            _attente['motifs'].append(motif)
        _attente['auteur'] = auteur
    _reveil.set()


def _actif() -> bool:
    from .. import socle_kstore
    return socle_kstore.actif()


def enregistrer(motif: str, auteur: str) -> dict:
    """Version signée des réglages en service (aucune si rien n'a changé). Échec gardé par le socle, qui lève l'alerte."""
    from .. import configfile as cf
    from .. import socle_kstore
    sk = socle_kstore.socle()
    with _ecriture:
        tmp = '/run/kstore/socle-config.yaml'
        try:
            t = texte()
            cf.load(t)                                   # relu par le schéma avant toute signature
            sysrun.write_atomic(tmp, t, 0o600)
            r = sk.config_enregistrer(tmp, auteur, motif)
        except Exception as e:
            err = socle_kstore.erreur_sans_valeur(e)     # jamais les valeurs saisies : la page est lue par le rôle lecteur
            dernier['erreur'] = err[:500]
            with contextlib.suppress(Exception):
                sk.config_echec('réglages non enregistrés : ' + err, auteur)
            raise
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
        dernier.update(ts=int(time.time()), erreur=None)
        return r


def vider() -> bool:
    """Changements signalés, enregistrés maintenant ; vrai s'il y en avait."""
    with _verrou:
        a = dict(_attente)
        _attente.clear()
        _reveil.clear()
    if not a:
        return False
    enregistrer('changement : ' + ', '.join(a['motifs']), a['auteur'])
    return True


def _fil():
    while True:
        _reveil.wait()
        time.sleep(REGROUPER)
        try:
            vider()
        except Exception as e:  # noqa: BLE001 - échec gardé et signalé par enregistrer()
            print(f'kstore-agent: réglages non enregistrés : {type(e).__name__}', flush=True)


def lancer():
    if _actif():
        threading.Thread(target=_fil, daemon=True, name='kstore-reglages').start()


__all__ = ['cluster', 'document', 'dernier', 'empreinte', 'enregistrer', 'fuseau', 'lancer', 'signaler', 'suivre', 'texte', 'vider']
