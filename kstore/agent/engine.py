"""Moteur plan / apply : relevé de l'état réel, calcul du plan, application transactionnelle avec retour arrière.

Déroulé d'un apply :
  1. le plan est recalculé et comparé à l'empreinte que l'utilisateur a validée (sinon refus : l'état a changé) ;
  2. les opérations destructives exigent la saisie de leurs noms ;
  3. les unités s'exécutent dans l'ordre ; chacune est vérifiée ;
  4. au premier échec, les unités réversibles déjà faites sont défaites en ordre inverse ;
  5. un plan recalculé à la fin doit être vide pour les domaines touchés, sinon retour arrière aussi.
"""
from __future__ import annotations

import json
import os
import threading
import time
import traceback

from ..schema import DesiredState
from . import alertes, block, ha, hagen, identity, maintenance, network, repl, s3, shares, storage, system
from .plan import PlanError, Step, Unit, plan_hash, sort_units
from .sysrun import log, read, run, write_atomic

APPLIED = '/var/lib/kstore-agent/applied.json'
LOCK = threading.Lock()


def applied() -> DesiredState:
    raw = read(APPLIED)
    return DesiredState.model_validate_json(raw) if raw else DesiredState()


# stockage de l'état appliqué jamais créé sur cette machine : sauvegarde restaurée sur une machine neuve, objet reçu du nœud qui porte la
# configuration. Sans ce fichier, tout l'état appliqué est tenu pour créé ici : un objet introuvable n'est alors jamais recréé.
A_CREER = '/var/lib/kstore-agent/a-creer.json'


def _objets(d: DesiredState) -> set[str]:
    return {f'{c}:{x.name}' for c, _ in storage.GENRES for x in getattr(d, c)} | \
        ({f'recu:{d.repl_recv.zpool}'} if d.repl_recv and d.repl_recv.zpool else set())


def _a_creer_lire() -> dict:
    try:
        d = json.loads(read(A_CREER) or '{}')
        return d if isinstance(d, dict) and isinstance(d.get('objets'), list) else {}
    except (OSError, ValueError):
        return {}


def _a_creer_ecrire(objets: set[str], origine: str) -> None:
    if objets:
        os.makedirs(os.path.dirname(A_CREER), exist_ok=True)
        write_atomic(A_CREER, json.dumps({'origine': origine, 'objets': sorted(objets)}), 0o600)
    elif os.path.lexists(A_CREER):
        os.unlink(A_CREER)


def a_creer(obs: dict | None = None, noter: bool = False) -> set[str]:
    """Objets de l'état appliqué encore à créer ici. Une sauvegarde restaurée dont un seul objet est déjà sur les disques n'est pas sur une
    machine neuve : plus rien n'est à créer."""
    f = _a_creer_lire()
    reste = set(f.get('objets') or [])
    if not reste or obs is None:
        return reste
    d = applied()
    absents = storage.introuvables(d, obs)
    vus = {f'{c}:{x.name}' for c, _ in storage.GENRES for x in getattr(d, c) if x.name not in absents[c]}
    apres = set() if vus and f.get('origine') == 'restauration' else reste - vus
    if noter and apres != reste:
        _a_creer_ecrire(apres, f.get('origine') or '')
    return apres


def noter_restauration(avant: DesiredState) -> None:
    """Sauvegarde restaurée : son stockage n'est à créer que si cette machine n'en avait aucun."""
    _a_creer_ecrire(set() if _objets(avant) else _objets(applied()), 'restauration')


def noter_recu(avant: DesiredState, part: DesiredState | None) -> None:
    """État reçu du nœud qui porte la configuration : ce qui y est nouveau dans la part servie ici reste à créer par ce nœud. `part` None :
    nœud passif, il ne crée jamais rien."""
    if part is None:
        return _a_creer_ecrire(set(), '')
    neufs = _objets(part) - _objets(avant)
    _a_creer_ecrire((a_creer() & _objets(part)) | neufs, 'pair')


def rien_a_creer() -> None:
    """Prise de service : le stockage répliqué existe déjà, ou il est perdu. Dans les deux cas rien n'est créé."""
    _a_creer_ecrire(set(), '')


def pose() -> DesiredState:
    """Stockage déjà créé sur cette machine."""
    d, n = applied(), a_creer()
    return d.model_copy(update={c: [x for x in getattr(d, c) if f'{c}:{x.name}' not in n] for c, _ in storage.GENRES})


def observe_all() -> dict:
    st = storage.observe()
    return {'a_creer': sorted(a_creer(st)), 'storage': st, 'disks': storage.disks(), 'identity': identity.observe(),
            'iscsi': block.iscsi_observe(), 'nvme': block.nvme_observe(), 'services': system.services_observe(),
            'directory': shares.directory(), 'exports': {k: sorted(v) for k, v in shares.exportfs_state().items()}}


class Plan(list):
    """Unités à jouer, et stockage déjà créé mais introuvable, laissé de côté."""
    absents: list[str] = []
    inconnus: list[str] = []        # présent sur les disques, absent de la configuration : laissé tel quel (sans_retrait)


def _laisser(obs: dict, desired: DesiredState) -> tuple[dict, list[str]]:
    """Relevé sans le stockage que la configuration ne connaît pas : il n'est ni proposé à la suppression, ni touché."""
    st, noms = dict(obs), []
    for o, c, t in (('volumes', 'volumes', 'volume'), ('vgs', 'volume_groups', 'groupe'), ('zpools', 'zpools', 'pool'), ('raids', 'raids', 'RAID')):
        voulus = {x.name for x in getattr(desired, c)}
        plus = [n for n, v in (obs.get(o) or {}).items() if n not in voulus and (o != 'vgs' or storage.TAG in v['tags'])]
        st[o] = {n: v for n, v in (obs.get(o) or {}).items() if n not in plus}
        noms += [f'{t} {n}' for n in plus]
    return st, sorted(noms)


def _retraits_distants(desired: DesiredState, held: set[str] | None) -> list[Unit]:
    """Actif / actif et 3 nœuds : stockage servi par un autre nœud et retiré de la configuration. Rien à faire ici, mais l'autre nœud
    l'effacera : même confirmation que pour un volume d'ici."""
    avant = applied()
    la = hagen.objets(avant).keys() - hagen.objets(ha.part_locale(avant, held)).keys() - hagen.objets(desired).keys()
    return [Unit('distant', f'Suppression sur un autre nœud : {n}', [Step('remote.remove', k.split(':', 1)[1], 'présent', '—')], lambda: None, None,
                 impact='données détruites', confirm=[k.split(':', 1)[1]]) for k, n in ((k, hagen.nommer([k])[0]) for k in sorted(la))]


def build_plan(desired: DesiredState, secrets: dict | None = None, sans_retrait: bool = False) -> list[Unit]:
    """sans_retrait : reprise par la haute disponibilité, dont la configuration peut dater ; ce qu'elle ne connaît pas est laissé tel quel."""
    secrets = secrets or {}
    # haute disponibilité actif / actif : seulement la part servie ici (ressources DRBD détenues) ; actif / passif et
    # sans HA : tout l'état
    held = ha.detenues() if ha.multi() else None
    obs = ha.masquer_non_detenues(storage.observe(), held, desired)
    distants = _retraits_distants(desired, held) if held is not None else []
    desired = maintenance.ajuster_desire(ha.part_locale(desired, held))
    inconnus: list[str] = []
    if sans_retrait:
        obs, inconnus = _laisser(obs, desired)
    dks = storage.disks()
    units: list[Unit] = distants
    desired, manque, oublis = storage.ecarter(desired, ha.part_locale(applied(), held), a_creer(obs), obs, maintenance.busy_devices())
    obs = dict(obs, volumes={n: v for n, v in obs['volumes'].items() if not v.get('introuvable')})
    units += oublis
    perdue = repl.base_perdue(desired)
    if perdue and desired.repl_recv and desired.repl_recv.zpool:
        manque.append(f'copies reçues {perdue}')
    elif perdue:
        units.append(storage._unit_oubli(f'copies reçues {perdue}', perdue, perdue))
    units += identity.plan(desired, secrets)
    units += storage.plan(desired, obs, dks)
    units += storage.plan_quotas(desired, ha.part_locale(applied(), held))
    units += storage.plan_user_quotas(desired, ha.part_locale(applied(), held))
    units += storage.plan_snapshot_timers(desired)
    units += storage.plan_storage_jobs(desired)
    units += shares.plan_nfs(desired)
    units += shares.plan_smb(desired)
    units += block.plan_iscsi(desired)
    units += block.plan_nvme(desired)
    units += s3.plan(desired)
    units += repl.plan(desired)
    units += system.plan_services(desired)
    units += system.plan_syslog(desired)
    p = Plan(sort_units(units))
    p.absents, p.inconnus = manque, inconnus
    return p


def _prerequis(desired: DesiredState):
    """Contrôles qui dépendent de l'ordre : un partage sur un volume supprimé, etc. (le schéma couvre le reste)."""
    vols = {v.name for v in desired.volumes}
    for s in desired.smb_shares:
        if s.volume not in vols:
            raise PlanError(f'partage {s.name} : volume absent')


def plan(desired: DesiredState, secrets: dict | None = None) -> dict:
    _prerequis(desired)
    if ha.multi():
        ha.verifier_aa(desired)
    if ha.enabled():
        ha.verifier_ajout_local(desired, applied())
    units = build_plan(desired, secrets)
    return {'hash': plan_hash(units), 'units': [u.as_dict() for u in units], 'absents': getattr(units, 'absents', []),
            'irreversible': [u.title for u in units if not u.reversible],
            'confirm': sorted({c for u in units for c in u.confirm})}


def apply(desired: DesiredState, expected_hash: str, confirm: list[str], secrets: dict | None = None,
          actor: str = '?', interne: bool = False, sans_retrait: bool = False) -> dict:
    """interne : application décidée par la haute disponibilité (promotion, part locale d'un nœud actif / actif). sans_retrait : voir
    build_plan."""
    if ha.role() == 'passive' and not interne:
        if ha.mode() == 'aa':
            raise PlanError(f'actif / actif : la configuration se modifie sur {ha.conf()["peer"]}, qui détient la '
                            'ressource A ; elle est recopiée ici et ce nœud applique la part de la ressource B')
        if ha.mode() == 'n3':
            raise PlanError('cluster à 3 nœuds : la configuration se modifie sur le nœud qui sert la ressource A ; '
                            'elle est recopiée ici et ce nœud applique la part de ses ressources')
        raise PlanError('nœud passif du cluster haute disponibilité : modifier la configuration sur le nœud actif '
                        '(elle est recopiée ici automatiquement)')
    if ha.multi() and not interne:
        ha.verifier_aa(desired)
    if ha.enabled() and not interne:
        ha.verifier_ajout_local(desired, applied())
    with LOCK:
        units = build_plan(desired, secrets, sans_retrait=sans_retrait)
        absents = getattr(units, 'absents', [])
        h = plan_hash(units)
        if h != expected_hash:
            raise PlanError('le plan a changé depuis sa prévisualisation : le relire')
        manque = sorted({c for u in units for c in u.confirm} - set(confirm or []))
        if manque:
            raise PlanError(f'confirmation requise (saisir les noms) : {", ".join(manque)}')
        faites: list[Unit] = []
        en_cours: Unit | None = None
        journal = []
        t0 = time.time()
        try:
            for u in units:
                en_cours = u
                log(f'▶ {u.title}')
                u.do()
                faites.append(u)
                if u.verify:
                    u.verify()
                journal.append({'unit': u.title, 'result': 'ok'})
                log(f'✔ {u.title}')
            reste = [x for x in build_plan(desired, {}, sans_retrait=sans_retrait) if x.domain in {u.domain for u in units}
                     and x.domain not in ('identity', 'oubli', 'distant')]
            if reste:
                raise RuntimeError('contrôle final : écarts restants après application : ' +
                                   ', '.join(x.title for x in reste))
        except Exception as e:
            log(f'✖ échec : {e}')
            tb = traceback.format_exc(limit=3)
            defaites, echecs = [], []
            # l'unité en échec peut avoir changé une partie de l'état : son undo (restauration de l'avant) est rejoué
            a_defaire = list(reversed(faites))
            if en_cours is not None and en_cours not in faites and not isinstance(e, storage.SupportOccupe):
                a_defaire.insert(0, en_cours)
            for u in a_defaire:
                if u.undo is None:
                    log(f'  ⚠ {u.title} : irréversible, laissé en l\'état')
                    continue
                try:
                    log(f'↩ retour arrière : {u.title}')
                    u.undo()
                    defaites.append(u.title)
                except Exception as e2:
                    echecs.append(f'{u.title} : {e2}')
                    log(f'  ✖ retour arrière impossible : {e2}')
            return {'result': 'rolled_back', 'error': str(e), 'trace': tb, 'done': journal,
                    'undone': defaites, 'undo_failed': echecs, 'duration': round(time.time() - t0, 1)}
        os.makedirs(os.path.dirname(APPLIED), exist_ok=True)
        texte = maintenance.ajuster_desire(desired).model_dump_json(indent=1)
        if ha.role() == 'active' and not interne:
            hagen.noter_application(applied(), texte, lambda: write_atomic(APPLIED, texte, 0o600))
            hagen.noter_inconnus([])
        else:
            write_atomic(APPLIED, texte, 0o600)
        # ce qui vient d'être créé, ou demandé alors que son support manque, l'est une fois pour toutes
        origine = _a_creer_lire().get('origine')
        _a_creer_ecrire(a_creer() & {f'{c}:{x.name}' for c, t in storage.GENRES for x in getattr(desired, c) if f'{t} {x.name}' in absents}
                        if origine == 'pair' else set(), origine or '')
        signaler_absents(absents)
        log(f'appliqué par {actor} : {len(units)} unité(s)')
        ha.INCOMPLETES.clear()      # actif / actif : reprise menée à bout, l'annonce peut reposer les adresses
        return {'result': 'applied', 'done': journal, 'duration': round(time.time() - t0, 1), 'hash': h, 'absents': absents}


def drift() -> dict:
    """Écart entre l'état réel et le dernier état appliqué (ce qu'un « rétablir » referait)."""
    if ha.role() == 'passive':
        return {'drift': False, 'units': [], 'passive': True}
    try:
        units = build_plan(applied(), {})
        absents = getattr(units, 'absents', [])
    except PlanError as e:
        return {'drift': True, 'error': str(e), 'units': []}
    units = [u for u in units if u.domain not in ('identity',) or u.confirm == []]
    return {'drift': bool(units or absents), 'units': [u.as_dict() for u in units], 'absents': absents}


def snapshot_run(policy: str) -> dict:
    st = applied()
    p = next((x for x in st.snapshot_policies if x.name == policy), None)
    if not p:
        raise PlanError(f'politique {policy} absente de l\'état appliqué')
    sid = storage.snapshot_create(st, p.volume, p.name)
    storage.snapshot_prune(p.name, p.keep)
    return {'snapshot': sid}


def recycle_purge() -> dict:
    """Purge des corbeilles SMB (minuterie quotidienne kstore-recycle.timer) ; nœud passif HA : rien (volumes non
    montés ici)."""
    if ha.role() == 'passive' and not ha.multi():
        return {'passif': True}
    from . import priorite
    return shares.recycle_purge(ha.part_locale(applied(), ha.detenues() if ha.multi() else None),
                                arret=priorite.transition_ha)


def startup():
    st = applied()
    from .. import socle_kstore
    neuf = ha.redemarre()
    if socle_kstore.actif() and neuf and ha.role() != 'passive':
        # nœud qui était actif avant le redémarrage : DRBD n'est pas encore relevé et l'autre nœud a pu prendre la suite. Seul le stockage
        # propre à la machine est remis en service ; ce qui est répliqué attend la promotion (ha.promote), qui importe et monte elle-même.
        try:
            storage.reprendre(st)
        except Exception as e:
            log(f'reprise du stockage : {e}')
    if socle_kstore.actif() and ha.role() != 'passive' and not neuf:
        # système immuable : /etc repart de l'image à chaque démarrage ; l'état désiré (réappliqué depuis la
        # configuration signée par kstore-socle-appliquer) est rétabli ici — exports NFS, partages SMB, comptes,
        # minuteries, syslog… (cibles iSCSI/NVMe : _heal_block, après leur restauration)
        try:
            storage.reprendre(st)
        except Exception as e:
            log(f'reprise du stockage : {e}')
        retablir_tout('démarrage (système immuable)')
    elif socle_kstore.actif():
        # nœud passif : rien de l'état partagé n'est servi ici, mais l'envoi syslog est un réglage de chaque machine (ha.store_state) ;
        # l'actif ne le renvoie que si l'état change, un redémarrage le perdrait
        try:
            from . import system
            system.syslog_sync(st)
        except Exception as e:
            log(f'syslog distant : {e}')
    if socle_kstore.actif():
        socle_kstore.minuteries_demarrage()
    try:
        storage.snapshots_remount(st)
    except Exception as e:
        log(f'remontage des snapshots : {e}')
    try:
        network.resume()
    except Exception as e:
        log(f'reprise réseau : {e}')
    try:        # délai court d'attente des volumes HA et d'agrégat au prochain démarrage (installations d'avant le 2026-12-24)
        if storage.delais_ha():
            run(['systemctl', 'daemon-reload'], check=False)
    except Exception as e:
        log(f'délai des volumes HA / agrégat : {e}')
    try:
        # agrégation : sessions iSCSI des membres et groupes activés avant la ressource DRBD (usage ha) ou les montages
        from . import agregat
        agregat.startup()
    except Exception as e:
        log(f'agrégation : {e}')
    try:
        ha.startup()
    except Exception as e:
        log(f'haute disponibilité : {e}')
    try:
        maintenance.startup()       # suivi des assistants de disques et des tâches planifiées (reprise au démarrage)
    except Exception as e:
        log(f'suivi du stockage : {e}')
    try:
        alertes.demarrer()       # relevé des problèmes toutes les 60 s (kstore/agent/alertes.py)
    except Exception as e:
        log(f'alertes : {e}')
    threading.Thread(target=ha.surveiller_demon, daemon=True, name='demon-ha').start()
    if ha.role() != 'passive':
        threading.Thread(target=_heal_block, daemon=True, name='heal-block').start()
    from . import agregat
    threading.Thread(target=agregat.surveiller, daemon=True, name='agregat').start()


def _heal_block():
    """Au démarrage, la restauration LIO/nvmet peut sauter un LUN dont le volume est encore en cours d'activation
    (« device already in use »), et les cibles d'un agrégat ne sont pas dans la configuration enregistrée (voir
    block.sauvegarde_lio) : une fois la restauration terminée, les unités iSCSI/NVMe de l'état appliqué sont rejouées
    si elles ne correspondent pas à la réalité."""
    from .sysrun import run as _run
    for _ in range(120):
        etat = _run(['systemctl', 'is-active', 'rtslib-fb-targetctl.service', 'kstore-nvmet.service'], check=False,
                    quiet=True).stdout.split()
        if 'activating' not in etat:
            break
        time.sleep(1)
    _run(['udevadm', 'settle', '--timeout=60'], check=False, quiet=True)
    retablir_blocs('démarrage')
    try:        # configuration LIO enregistrée avant le 2026-12-24 : chemins stables, cibles d'agrégat différées
        from .block import RTS_SAVE, differes, sauvegarde_lio
        brut = read(RTS_SAVE)
        if brut:
            d = applied()
            neuf = json.dumps(sauvegarde_lio(json.loads(brut), d, differes(d)), indent=2)
            if json.loads(neuf) != json.loads(brut):
                write_atomic(RTS_SAVE, neuf, 0o600)
                print('démarrage : configuration LIO enregistrée corrigée (chemins stables, cibles d\'agrégat '
                      'différées)', flush=True)
    except Exception as e:
        print(f'démarrage : configuration LIO enregistrée : {e}', flush=True)


STOCKAGE_BRUT = ('raid', 'zpool', 'vg', 'grow')
SUR_VOLUME = ('mount.', 'zfs.set.', 'vdo.set')


def rejouable(u: Unit) -> bool:
    """Unité rejouée au démarrage sans personne devant : ni suppression, ni rien qui crée, formate ou agrandit du stockage."""
    return not u.confirm and u.domain not in STOCKAGE_BRUT and \
        (u.domain != 'volume' or bool(u.steps) and all(s.action.startswith(SUR_VOLUME) for s in u.steps))


_absents_dits: list[str] | None = None


def surveiller_absents(obs: dict) -> None:
    """Relevé périodique : stockage de l'état appliqué disparu en service, ou revenu."""
    if ha.enabled() and not ha.detenues():
        return signaler_absents([])          # nœud passif : le stockage répliqué n'est visible que là où il est servi
    signaler_absents(storage.presents(ha.part_locale(applied(), ha.detenues() if ha.multi() else None), obs)[1])


def signaler_absents(manque: list[str]) -> None:
    global _absents_dits
    if manque == _absents_dits:
        return
    _absents_dits = list(manque)
    try:
        if manque:
            alertes.signaler('stockage-absent', {'fr': 'Stockage introuvable', 'en': 'Storage not found'},
                             f'Laissé de côté, le reste est servi : {", ".join(manque)}. Vérifier les disques puis redémarrer ; rien n\'a été recréé.\n'
                             'Left aside, everything else is served. Check the disks, then restart; nothing was created again.', 'danger')
        else:
            alertes.lever('stockage-absent')
    except Exception as e:
        log(f'alerte non enregistrée : {e}')


def _presents(quand: str) -> DesiredState:
    obs = storage.observe()
    a_creer(obs, noter=True)
    d, manque = storage.presents(ha.part_locale(applied(), ha.detenues() if ha.multi() else None), obs)
    if manque:
        print(f'{quand} : stockage absent, laissé de côté : {", ".join(manque)}', flush=True)
    signaler_absents(manque)
    return d


def retablir_tout(quand: str) -> list[str]:
    """Unités sans confirmation de l'état appliqué rejouées (jamais une opération destructive ni une création de stockage : un volume que le
    démarrage ne retrouve pas ne doit pas être refait vide) : idempotent, un état déjà conforme ne donne aucune unité."""
    faites = []
    with LOCK:
        try:
            units = build_plan(_presents(quand), {})
        except Exception as e:
            print(f'{quand} : plan de rétablissement impossible : {e}', flush=True)
            return faites
        for u in units:
            if not rejouable(u) or u.domain in ('iscsi', 'nvme'):
                continue
            try:
                u.do()
                if u.verify:
                    u.verify()
                faites.append(u.title)
                print(f'{quand} : rétabli — {u.title}', flush=True)
            except Exception as e:
                print(f'{quand} : {u.title} : {e}', flush=True)
    return faites


def retablir_blocs(quand: str):
    """Unités iSCSI/NVMe de l'état appliqué rejouées si elles ne correspondent pas à la réalité (démarrage, retour
    d'un membre d'agrégat)."""
    if ha.role() == 'passive':
        return
    with LOCK:
        try:
            try:
                units = build_plan(applied(), {})
            except PlanError:                     # disque ou pool absent : les cibles des autres volumes sont servies quand même
                units = build_plan(_presents(quand), {})
            for u in units:
                if u.domain in ('iscsi', 'nvme'):
                    print(f'{quand} : écart {u.domain} rétabli ({u.title})', flush=True)
                    u.do()
        except Exception as e:
            print(f'{quand} : rétablissement iSCSI/NVMe impossible : {e}', flush=True)


def dump_json(o) -> str:
    return json.dumps(o, ensure_ascii=False, default=str)
