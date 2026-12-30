# SPDX-License-Identifier: AGPL-3.0-or-later
"""Contrôle des services après le démarrage : « kstore-ctl controle-services », lancé par kstore-controle.timer 2 minutes après le
démarrage puis chaque minute, sans dépendre du moteur ni de kstore-ha.

Regardés : le moteur, l'API, kstore-ha si la haute disponibilité est configurée, NFS, SMB, iSCSI et NVMe/TCP si ce nœud en sert
d'après l'état appliqué, et « un nœud du cluster est actif ». Un service arrêté est relancé, ESSAIS fois au plus ; au-delà, une
alerte le nomme et il n'est plus relancé tant que personne ne l'a remis en marche. Laissés tels quels : nœud en maintenance, mise en
service d'une mise à jour, arrêt de la machine, unité désactivée ou masquée, service désactivé dans la configuration.

Jamais de promotion ni d'action sur le stockage. Les services des données d'un cluster ne sont relancés que par le moteur, sous
son verrou et en revérifiant qu'il sert encore : pendant une bascule, rien ne repart sur le nœud qui rend la main."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import time

from .agent.sysrun import read, unit_props, write_atomic

ETAT = '/run/kstore/controle.json'
ESSAIS = 3
STABLE = 600            # s en marche avant d'oublier les relances passées
SOCK = '/run/kstore/agent.sock'
LIO = '/sys/kernel/config/target/iscsi'
NVMET = '/sys/kernel/config/nvmet/subsystems'
MOTEUR, HA, API = 'kstore-agent.service', 'kstore-ha.service', 'kstore-api.service'
NOMS = {'moteur': 'moteur kstore', 'api': 'interface web', 'ha': 'haute disponibilité', 'nfs': 'NFS', 'smb': 'SMB', 'iscsi': 'iSCSI',
        'nvmet': 'NVMe/TCP'}
NOMS_EN = {'moteur': 'kstore engine', 'api': 'web interface', 'ha': 'high availability'}


# ---------------------------------------------------------------------------------------------- ce qui doit tourner
def _role() -> tuple[bool, set[str]]:
    """(ce nœud sert-il des données, ressources du cluster qu'il détient)."""
    from .agent import ha
    if not ha.enabled():
        return True, set()
    det = ha.detenues()
    return (bool(det) if ha.multi() else bool(det) and ha.state()['role'] == 'active'), det


def _vide(chemin: str) -> bool:
    try:
        return not any(os.path.isdir(f'{chemin}/{x}') and x != 'discovery_auth' for x in os.listdir(chemin))
    except OSError:
        return True


def donnees() -> dict[str, list[str]]:
    """Services de données attendus sur ce nœud → unités à relancer si elles sont arrêtées."""
    from . import nfsinst
    from .agent import engine, ha
    sert, det = _role()
    if not sert:
        return {}
    d = engine.applied()
    non = {s.name for s in d.services if not s.enabled}
    out = {}
    if d.nfs_exports:
        multi = ha.enabled() and ha.multi()
        out['nfs'] = [nfsinst.UNITE.format(r) for r in sorted(det) if os.path.exists(f'{nfsinst.ETC}/{r}/instance.json')] if multi \
            else ['nfs-server.service']
    if d.smb_shares:
        out['smb'] = ['smbd.service']
    if d.iscsi_targets:
        out['iscsi'] = ['rtslib-fb-targetctl.service']
    if d.nvme_subsystems:
        out['nvmet'] = ['kstore-nvmet.service']
    return {k: v for k, v in out.items() if k not in non and v}


def arretes(nom: str, unites: list[str]) -> list[str]:
    """Unités arrêtées. En train de démarrer, de s'arrêter, ou avec un travail en attente chez systemd : pas arrêtées.
    iSCSI et NVMe/TCP vivent dans le noyau : arrêtés seulement si plus aucune cible n'y est."""
    if nom in ('iscsi', 'nvmet') and not _vide(LIO if nom == 'iscsi' else NVMET):
        return []
    out = []
    for u in unites:
        p = unit_props(u, ('ActiveState', 'UnitFileState', 'LoadState', 'Job'))
        fini = p.get('ActiveState') == 'active' and nom in ('iscsi', 'nvmet')       # unité passée, mais plus rien dans le noyau
        if p.get('LoadState') == 'loaded' and (p.get('ActiveState') in ('inactive', 'failed') or fini) and \
                p.get('Job') in (None, '', '0') and p.get('UnitFileState') != 'disabled':
            out.append(u)
    return out


def _lancer(unites: list[str]) -> bool:
    ok = True
    for u in unites:
        subprocess.run(['systemctl', 'reset-failed', u], capture_output=True, timeout=20, check=False)
        verbe = 'restart' if u in ('rtslib-fb-targetctl.service', 'kstore-nvmet.service') else 'start'
        ok = subprocess.run(['systemctl', '--no-block', verbe, u], capture_output=True, timeout=20, check=False).returncode == 0 and ok
    return ok


def relancer_donnees(nom: str) -> dict:
    """Par le moteur seulement : sous son verrou, donc jamais pendant une application ni une bascule."""
    from .agent import engine
    if not engine.LOCK.acquire(blocking=False):
        return {'occupe': True}
    try:
        u = arretes(nom, donnees().get(nom) or [])
        if u and nom not in ('iscsi', 'nvmet'):
            _lancer(u)
    finally:
        engine.LOCK.release()
    if u and nom in ('iscsi', 'nvmet'):
        engine.retablir_blocs('contrôle des services')       # cibles de l'état appliqué, sur les volumes présents
    return {'occupe': False, 'relances': u}


# ---------------------------------------------------------------------------------------------- relevé
def _parler(chemin: str, req: dict, delai: int = 10):
    """Réponse d'un service de kstore sur son socket ; None s'il ne répond pas."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(delai)
            s.connect(chemin)
            s.sendall((json.dumps(req) + '\n').encode())
            for ligne in s.makefile('rb'):
                m = json.loads(ligne)
                if 'log' not in m:
                    return m.get('result') if m.get('ok') else None
    except (OSError, ValueError, AttributeError):
        pass
    return None


def sans_actif(st: dict | None, d: dict | None) -> list[str]:
    """Ressources du cluster que personne ne sert, vues par le démon de ce nœud (pur). Démon muet : rien à en dire ici."""
    if not isinstance(d, dict):
        return []
    loc = d.get('local') or {}
    pairs = {n: p for n, p in (d.get('peers') or {}).items() if (d.get('peers_alive') or {}).get(n)} if d.get('peers') is not None \
        else ({'pair': d.get('peer') or {}} if d.get('peer_alive') else {})
    if not loc or loc.get('arret') or (st or {}).get('arret'):
        return []
    res = loc.get('ressources')
    if not res:
        return [] if 'active' in (loc.get('role'), *(p.get('role') for p in pairs.values())) else ['kha']
    return [r for r, x in sorted(res.items()) if x.get('role') != 'active' and
            not any(((p.get('res') or {}).get(r) or {}).get('role') == 'active' for p in pairs.values())]


def suite(s: dict, arrete: bool, maintenant: float) -> tuple[dict, str]:
    """Décision pour un service (pur) : (nouvel état, « relancer », « abandon », « retabli » ou « »)."""
    s = {'essais': int(s.get('essais') or 0), 'ok_depuis': s.get('ok_depuis'), 'abandon': bool(s.get('abandon'))}
    if arrete:
        s['ok_depuis'] = None
        if s['essais'] >= ESSAIS:
            deja, s['abandon'] = s['abandon'], True
            return s, '' if deja else 'abandon'
        s['essais'] += 1
        return s, 'relancer'
    # horloge remise à l'heure en arrière : la durée repart de maintenant
    s['ok_depuis'] = min(s['ok_depuis'] or maintenant, maintenant)
    if maintenant - s['ok_depuis'] >= STABLE:
        s['essais'] = 0
    if s['abandon']:
        s['abandon'] = False
        return s, 'retabli'
    return s, ''


def _alerte(cle: str, titre: dict | None, detail: str = '') -> None:
    from .agent import alertes
    try:
        alertes.signaler(cle, titre, detail, 'danger') if titre else alertes.lever(cle)
    except Exception as e:  # noqa: BLE001 - l'alerte ne doit pas empêcher de relancer les autres
        print(f'alerte {cle} non enregistrée : {e}', flush=True)


def _motif() -> str | None:
    """Pourquoi ne rien faire maintenant."""
    from . import voie
    from .agent import ha
    if voie.en_pause():
        return 'mise en service d\'une mise à jour'
    if voie.arret_en_cours():
        return 'arrêt de la machine'
    if ha.enabled() and (ha.state().get('maintenance') or ha.state().get('arret')):
        return 'nœud en maintenance'
    return None


def controler(maintenant: float | None = None) -> int:
    from .agent import ha
    motif = _motif()
    if motif:
        print(f'contrôle des services : rien à faire ({motif})', flush=True)
        return 0
    maintenant = maintenant or time.time()
    try:
        etat = json.loads(read(ETAT, '') or '{}')
        assert isinstance(etat, dict)
    except (ValueError, AssertionError):
        etat = {}
    en_ha = ha.enabled()
    voulus = {'moteur': [MOTEUR], **({'ha': [HA]} if en_ha else {}), 'api': [API]}
    try:
        voulus.update(donnees())
    except Exception as e:  # noqa: BLE001 - état appliqué illisible : les services de kstore sont contrôlés quand même
        print(f'contrôle des services : état appliqué illisible : {e}', flush=True)
    neuf = {}
    for nom, unites in voulus.items():
        bas = arretes(nom, unites)
        avant = etat.get(nom) if isinstance(etat.get(nom), dict) else {}
        s, quoi = suite(avant, bool(bas), maintenant)
        if quoi == 'relancer':
            fait = True
            if nom in ('moteur', 'ha', 'api'):
                _lancer(bas)
            else:
                r = _parler(SOCK, {'op': 'services.relancer', 'args': {'nom': nom}, 'actor': 'contrôle des services'}, 90)
                if r is None and not en_ha:
                    _lancer(bas)
                elif r is None or r.get('occupe') or not r.get('relances'):
                    fait = False                    # moteur occupé, ou nœud qui ne sert plus : ni relance, ni essai compté
            if fait:
                print(f'{NOMS[nom]} arrêté ({", ".join(bas)}) : relancé, essai {s["essais"]} sur {ESSAIS}', flush=True)
            else:
                s = {**s, 'essais': s['essais'] - 1}
        elif quoi == 'abandon':
            print(f'{NOMS[nom]} : toujours arrêté après {ESSAIS} relances, laissé arrêté', flush=True)
            _alerte(f'controle-{nom}', {'fr': f'Service arrêté : {NOMS[nom]}', 'en': f'Service stopped: {NOMS_EN.get(nom, NOMS[nom])}'},
                    f'{", ".join(bas)} : {ESSAIS} relances sans effet. Lire son journal, corriger, puis le démarrer.\n'
                    f'{ESSAIS} restarts had no effect. Read its log, fix the cause, then start it.')
        elif quoi == 'retabli':
            print(f'{NOMS[nom]} de nouveau en marche', flush=True)
            _alerte(f'controle-{nom}', None)
        neuf[nom] = s
    for nom in set(etat) - set(neuf) - {'actif'}:                  # plus attendu sur ce nœud : son alerte n'a plus de sens
        if isinstance(etat[nom], dict) and etat[nom].get('abandon'):
            _alerte(f'controle-{nom}', None)
    if en_ha:
        # deux relevés de suite : une bascule dure moins longtemps
        manque = sans_actif(ha.state(), _parler(ha.HA_CTL, {'op': 'status', 'args': {}}))
        avant = etat.get('actif') if isinstance(etat.get('actif'), dict) else {}
        n = int(avant.get('n') or 0) + 1 if manque else 0
        if n == 2:
            print(f'aucun nœud actif pour {", ".join(manque)}', flush=True)
            _alerte('controle-actif', {'fr': 'Aucun nœud actif dans le cluster', 'en': 'No active node in the cluster'},
                    f'Ressource sans serveur : {", ".join(manque)}. Aucune bascule n\'a été forcée : voir la page Haute disponibilité.\n'
                    'Resource not served by any node. No failover was forced: see the High availability page.')
        elif not manque and int(avant.get('n') or 0) >= 2:
            _alerte('controle-actif', None)
        neuf['actif'] = {'n': n}
    os.makedirs(os.path.dirname(ETAT), mode=0o750, exist_ok=True)
    write_atomic(ETAT, json.dumps(neuf), 0o600)
    return 0
