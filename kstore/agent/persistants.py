# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fichiers du disque de données que des services root suivent au démarrage, avant que le moteur ait vérifié quoi que ce soit
(revue T-13, CR-1 et CR-2). Écrits machine éteinte, ils donnaient root : partage Samba avec « root preexec », cible iSCSI ou
NVMe publiant le disque système ; variables d'environnement du service web détournées. Appelé par kstore-socle-appliquer, avant smbd, LIO et nvmet ; ce qui est écarté et que l'état
appliqué demande est recréé par le moteur (engine.retablir_tout, retablir_blocs) ou à la bascule HA.
"""
from __future__ import annotations

import json
import os

from .. import adresse
from . import block, engine, network, storage
from .sysrun import log, write_atomic

REGISTRE_SMB = '/var/lib/samba/registry.tdb'


def ecarter():
    for quoi, f in (('réglages du service web', _env), ('partages SMB', _registre), ('cibles iSCSI', _iscsi), ('sous-systèmes NVMe', _nvme)):
        try:
            f()
        except Exception as e:                       # jamais bloquant : le moteur compare ensuite l'état réel
            log(f'démarrage : {quoi} non contrôlés : {e}')


def _env():
    """api.env est lu par systemd pour kstore-api : seules l'adresse et le port d'écoute y sont admis."""
    p = network.API_ENV
    if os.path.islink(p):
        os.unlink(p)
    if not os.path.exists(p):
        return
    with open(p, encoding='utf-8', errors='replace') as f:
        avant = f.read()
    bonnes = {}
    for ligne in avant.splitlines():
        cle, _, v = ligne.partition('=')
        try:
            if cle == 'KSTORE_BIND':
                bonnes[cle] = str(adresse.ip_address(v))
            elif cle == 'KSTORE_PORT' and 0 < int(v) < 65536:
                bonnes[cle] = str(int(v))
        except ValueError:
            pass
    neuf = ''.join(f'{c}={v}\n' for c, v in bonnes.items())
    if neuf != avant:
        write_atomic(p, neuf)


def _registre():
    """Le registre ne contient que ce que kstore y importe : refait entièrement depuis l'état appliqué."""
    if os.path.lexists(REGISTRE_SMB):
        os.unlink(REGISTRE_SMB)


def _volumes() -> dict[str, str]:
    try:
        return {v.name: d for v in engine.applied().volumes if (d := storage.volume_device(v))}
    except Exception as e:                           # état appliqué illisible : rien n'est rejoué
        log(f'démarrage : état appliqué illisible : {e}')
        return {}


def _json(chemin: str) -> dict | None:
    if os.path.islink(chemin) or not os.path.isfile(chemin):
        if os.path.lexists(chemin):
            os.unlink(chemin)
        return None
    try:
        with open(chemin, encoding='utf-8') as f:
            d = json.load(f)
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def _iscsi():
    cfg = _json(block.RTS_SAVE)
    if cfg is None:
        return
    vols = _volumes()
    bons = {block.BS_PREFIX + n: d for n, d in vols.items()}
    try:
        so = [x for x in cfg.get('storage_objects', []) if x.get('plugin') == 'block' and bons.get(x.get('name'), '') == x.get('dev')]
        noms = {f'/backstores/block/{x["name"]}' for x in so}
        cibles = [t for t in cfg.get('targets', [])
                  if all(lu.get('storage_object') in noms for g in t.get('tpgs', []) for lu in g.get('luns', []))]
    except (AttributeError, TypeError, KeyError):
        so, cibles = [], []
    neuf = {'fabric_modules': [], 'storage_objects': so, 'targets': cibles}
    if so != cfg.get('storage_objects') or cibles != cfg.get('targets'):
        log('démarrage : cibles iSCSI enregistrées qui ne visent pas un volume de kstore : écartées, puis refaites')
        write_atomic(block.RTS_SAVE, json.dumps(neuf, indent=2), 0o600)


def _nvme():
    cfg = _json(block.NVMET_JSON)
    if cfg is None:
        return
    bons = set(_volumes().values())
    try:
        s = [x for x in cfg.get('subsystems', []) if all(n.get('device') in bons for n in x['namespaces'])]
    except (AttributeError, TypeError, KeyError):
        s = []
    if s != cfg.get('subsystems'):
        log('démarrage : sous-systèmes NVMe enregistrés qui ne visent pas un volume de kstore : écartés, puis refaits')
        write_atomic(block.NVMET_JSON, json.dumps({'subsystems': s}, indent=1))
