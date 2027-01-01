"""kstore-agent : démon root sans réseau. Socket Unix /run/kstore/agent.sock (0660 root:kstore).

Protocole : une requête JSON par connexion {"op", "args", "actor"} ; réponses en lignes JSON :
{"log": "..."}* puis {"ok": true, "result": ...} ou {"ok": false, "error": "...", "kind": "plan|cmd|internal"}.
Seuls root et l'utilisateur « kstore » (SO_PEERCRED) sont acceptés. Liste fermée d'opérations typées.
"""
from __future__ import annotations

import contextlib
import grp
import json
import os
import pwd
import re
import socket
import socketserver
import struct
import sys
import syslog
import threading
import traceback

from pydantic import ValidationError

from .. import __version__
from ..schema import DesiredState
from . import (agregat, alertes, appbackup, block, engine, ha, ha_voie, hacle, identity, maintenance, metrics, network, priorite, redemarrage, reglages, repl, s3,
               shares, storage, support, system)
from .plan import PlanError
import time

from . import sysrun
from .sysrun import CmdError, read, run, set_logger, unit_props, write_atomic
from .. import gardien, socle_kstore, usbsys, voie

SOCK = '/run/kstore/agent.sock'
MAX_REQ = 8 << 20
MUT = threading.Lock()


def _desired(a):
    return DesiredState.model_validate(a['desired'])


def _secrets(a) -> dict[str, str]:
    s = a.get('secrets') or {}
    if not isinstance(s, dict) or not all(isinstance(k, str) and isinstance(v, str) and len(v) <= 256 for k, v in s.items()):
        raise PlanError('secrets : dictionnaire de chaînes')
    return s


def _str(a, k, maxlen=256, required=True):
    v = a.get(k)
    if v is None and not required:
        return None
    if not isinstance(v, str) or not v or len(v) > maxlen:
        raise PlanError(f'paramètre {k} invalide')
    return v


def _root(a) -> bool:
    if a.get('_uid') != 0:
        raise PlanError('réservé à root')
    return True


def _secret_ref(a):
    import re
    r = _str(a, 'ref', 63)
    if not re.fullmatch(r'[a-z][a-z0-9-]{0,62}', r):
        raise PlanError('référence de secret invalide')
    return r


def _secrets_export(_):
    out = {}
    if os.path.isdir(block.SECRETS):
        for f in sorted(os.listdir(block.SECRETS)):
            out[f] = open(os.path.join(block.SECRETS, f)).read()
    return out


def _secrets_import(a):
    s = a.get('secrets') or {}
    for k, v in s.items():
        block.secret_set(_secret_ref({'ref': k}), str(v))
    return len(s)


def _config_files(_):
    from .sysrun import read
    files = {}
    for p in (shares.SMB_CONF, shares.EXPORTS, shares.NFS_CONF, block.RTS_SAVE, block.NVMET_JSON, network.NETPLAN_FILE,
              shares.DIRECTORY, engine.APPLIED, '/etc/krb5.conf'):
        t = read(p)
        if t is not None:
            files[p] = t
    files['net conf list'] = shares.registry_dump()
    for f in sorted(os.listdir(storage.UNIT_DIR)):
        if f.endswith(('.mount', '.timer')) and ('srv-kstore' in f or f.startswith((storage.TIMER_PREFIX,
                                                                                     storage.JOB_PREFIX))):
            files[f'{storage.UNIT_DIR}/{f}'] = read(f'{storage.UNIT_DIR}/{f}') or ''
    return files


def _alertes_secrets(a: dict) -> dict:
    cfg = engine.applied().alerts
    alertes.lier_secrets(cfg)
    r = alertes.secrets_pour(_str(a, 'cible', 600, False) or alertes.cible(cfg))
    if 'oauth-refresh-token' in r:
        r['oauth-refresh-token'] = alertes.jeton_sorti(cfg)
    return r


def _alertes_secret(a: dict) -> dict:
    nom = _str(a, 'name', 40)
    if a.get('clear'):
        return alertes.secret_clear(nom)
    v = _str(a, 'value', 16384)
    if nom == 'oauth-refresh-token':
        v = alertes.jeton_range(v, engine.applied().alerts)
    return alertes.secret_set(nom, v, _str(a, 'cible', 600, False) or '')


# seules alertes que le service (démon kstore-ha compris) pose et lève ; les autres (accès, socle, sauvegarde, travaux) sont à root
ALERTES_DU_SERVICE = re.compile(r'cle-cluster|majc-arret|majc-\d{8}-\d{6}-[0-9a-f]{6}-[a-z0-9._-]{1,60}')


def _alerte_signal(a: dict):
    cle, niveau = _str(a, 'key', 101), str(a.get('level') or 'danger')
    if a.get('_uid') != 0:
        if not ALERTES_DU_SERVICE.fullmatch(cle):
            raise PlanError(f'alerte réservée au moteur : {cle}')
        niveau = alertes.niveau_garde(cle, niveau)
    if a.get('active', True):
        return alertes.signaler(cle, a.get('title') or cle, str(a.get('detail') or ''), niveau, bool(a.get('event')))
    return {'removed': alertes.lever(cle)}


ARGS_ACCES = ('copie', 'preuves', 'code', 'niveau', 'fr', 'en')


def _acces(req: dict) -> dict:
    """Copie des accès sur la partition de configuration, demandée par l'API (ksocle.admin.scelles.appeler) ; contenu
    contrôlé par le module du socle avant d'être écrit."""
    from ksocle import sceau

    from .. import scelles
    from . import confirmation
    action, a = req.get('action'), req.get('args') or {}
    if action not in ('acces_lire', 'acces_sceller', 'acces_alerter') or not isinstance(a, dict):
        return {'ok': False, 'error': f'action inconnue : {action}'}

    try:
        return {'ok': True, 'result': sceau.operation_moteur(_sk(), scelles.alerter, action, titres=scelles.TITRES, confiance=True,
                                                            autre=confirmation.preuve_ad, convertir=confirmation.convertie,
                                                            **{k: v for k, v in a.items() if k in ARGS_ACCES})}
    except (PlanError, ValueError, TypeError) as e:
        return {'ok': False, 'error': f'accès scellés : {e}'}
    except Exception as e:
        traceback.print_exc()
        return {'ok': False, 'error': f'{type(e).__name__}: {e}'}


# ------------------------------------------------------------------------------------------ système immuable (1.8.0)
def _sk():
    from .. import socle_kstore
    if not socle_kstore.actif():
        raise PlanError('système immuable non actif sur cette machine (installation Debian classique)')
    return _sk_confirmation(socle_kstore.socle())


def _socle_nettoyage(a: dict):
    """Attend la fin de l'opération en cours, puis lâche le verrou : l'accord d'un autre nœud qui se fige se fait attendre jusqu'à
    une minute, et une reprise automatique ne doit pas attendre derrière."""
    with MUT:
        pass
    r = _sk().nettoyage(True, 'demande')
    if r.get('resultat') == 'différé':
        # remis par le socle lui-même (image en cours d'écriture) : il redémarrerait la machine un quart d'heure après, sans clic
        if run(['systemctl', 'stop', 'socle-nettoyage-demande-*.timer'], check=False, timeout=30).returncode == 0:
            r = {'resultat': 'refusé', 'detail': r.get('detail')}
    return r


def _sk_confirmation(sk=None):
    """Vérificateur de la confirmation déclaré au socle (1.9.6) : basculer, accès système, réinitialiser et réinstaller revérifient en
    root le nom de la machine et le secret saisi (kstore/agent/confirmation.py)."""
    from . import confirmation
    sk = sk if sk is not None else _sk()
    sk.VERIFICATEUR = confirmation.verifier
    return sk


def _confirmee(action: str, fn):
    """Opération qui donne la main sur le système : le moteur revérifie lui-même qui la demande (confirmation.exiger)."""
    def f(a):
        from . import confirmation
        confirmation.exiger(action, a)
        return fn(a)
    return f


def _restaurer(a: dict):
    from . import confirmation
    if not confirmation.premier_demarrage():
        confirmation.exiger('restauration', a)       # avant de lire le fichier
    return appbackup.restaurer(a)


def _confirmation(a: dict):
    c = a.get('confirmation')
    return dict(c) if isinstance(c, dict) else None


def _socle_donnees_refuse(sk) -> str | None:
    try:
        dev = str(sk.etat_initramfs().get('donnees_refuse') or '').strip()
    except Exception:
        return None
    return dev[:64] if re.fullmatch(r'/dev/[A-Za-z0-9/_.:-]{1,59}', dev) else None


def _socle_etat(_a):
    from .. import socle_kstore
    if not socle_kstore.actif():
        return {'actif': False}
    sk = socle_kstore.socle()
    e = sk.etat()
    e['demarrage'] = json.loads(read(socle_kstore.RAPPORT, 'null') or 'null')
    # disque de données lié à la machine (UUID et empreinte du jeton de liaison relevés au premier démarrage, gardés
    # sur la partition de configuration ; « jeton » : vrai quand la liaison ne repose plus sur le seul UUID)
    if isinstance(e.get('donnees'), dict):
        e['donnees']['lie'] = (read(sk.DONNEES_UUID, '') or '').strip() or None
        # disque écarté au démarrage par l'initramfs : il porte l'étiquette et l'UUID du disque lié, mais pas son
        # jeton de liaison (ligne « donnees_refuse=<périphérique> » de l'état de démarrage) ; None : aucun
        e['donnees']['refuse'] = _socle_donnees_refuse(sk)
    e['maj'] = _socle_maj_statut(_a)
    e['alertes'] = voie.alertes()
    e['enregistrement'] = dict(reglages.dernier)
    return e


def _socle_src(a: dict) -> str | None:
    s = a.get('source')
    if s in (None, ''):
        return None
    s = str(s)[:300]
    if s.startswith('/') and os.path.normpath(s) != '/var/lib/kstore/socle-maj' \
            and not os.path.normpath(s).startswith('/var/lib/kstore/socle-maj/'):
        raise PlanError('dossier source : /var/lib/kstore/socle-maj/ (envoi par l\'interface)')
    return s


MAJ_UNIT = 'kstore-socle-maj'
MAJ_ETAT = '/var/lib/kstore-agent/socle-maj.json'


def _socle_couche(a: dict, requise: bool = False) -> str | None:
    """Image visée (« socle » ou « appli ») ; vide pour une mise à jour : prochaine étape choisie par le socle."""
    c = a.get('couche')
    if c in (None, '') and not requise:
        return None
    if c not in ('socle', 'appli'):
        raise PlanError('image attendue : socle ou appli')
    return c


def _socle_maj_lancer(a: dict):
    _sk()
    src, couche = _socle_src(a), _socle_couche(a)
    p = run(['systemctl', 'is-active', f'{MAJ_UNIT}.service'], check=False, quiet=True)
    if p.stdout.strip() in ('active', 'activating'):
        raise PlanError('une mise à jour est déjà en cours')
    write_atomic(MAJ_ETAT, json.dumps({'debut': int(time.time()), 'par': a['_actor'], 'source': src, 'couche': couche}), 0o600)
    run(['systemctl', 'reset-failed', f'{MAJ_UNIT}.service'], check=False, quiet=True)
    run(['systemd-run', f'--unit={MAJ_UNIT}', '--property=RuntimeMaxSec=7200', '/usr/sbin/socle', 'maj-appliquer',
         *(['--source', src] if src else []), *(['--couche', couche] if couche else [])])
    return {'unit': MAJ_UNIT}


def _socle_maj_statut(_a):
    st = json.loads(read(MAJ_ETAT, '{}') or '{}')
    if not st:
        return {}
    p = unit_props(f'{MAJ_UNIT}.service', ('ActiveState', 'Result', 'ExecMainStatus'))
    st['etat'] = p.get('ActiveState')
    st['resultat'] = p.get('Result')
    j = run(['journalctl', '-u', f'{MAJ_UNIT}.service', '-o', 'cat', '--no-pager', '-n', '200'], check=False, quiet=True)
    st['journal'] = j.stdout[-8000:]
    return st


def _socle_config_relever(a: dict):
    """Réglages en service signés maintenant, à la demande d'une personne ; les changements en attente y sont compris."""
    reglages.vider()
    return reglages.enregistrer(_str(a, 'motif', 300), a['_actor'])


def _socle_disques(_a):
    sk = _sk()
    e = sk.etat_initramfs()
    out = []
    for d in storage.disks():
        nom = (d.get('path') or '').rsplit('/', 1)[-1]
        if nom and nom != e.get('disque'):
            out.append({'path': d.get('path'), 'size': d.get('size'), 'model': d.get('model')})
    return out


def _socle_voie(a: dict) -> str | None:
    v = a.get('voie')
    if v in (None, ''):
        return None
    if v not in voie.VOIES:
        raise PlanError('voie : services, soft-reboot, kexec ou complet')
    return v


def _socle_voie_etat(_a):
    """État lu toutes les deux secondes par la page : ce qui attend est relevé au plus toutes les 15 s, dans un fil à part."""
    e = _sk().voie_etat()
    r = _releve_voie()
    return {**e, 'occupe': r['occupe'], 'bloques': r['bloques'], 'pause': bool(voie.en_pause()), 'intouchables': voie.intouchables()}


_releve = {'t': 0.0, 'occupe': [], 'bloques': [], 'fil': None}
_releve_verrou = threading.Lock()


def _relever_voie():
    try:
        c = voie.cluster(pair=False)
        ici, bloques = voie.occupe()
        r = {'occupe': ([c] if c else []) + ici, 'bloques': bloques}
        if r['occupe'] and _sk().voie_etat().get('attente'):         # retenue vue aussi depuis la page : alerte au bout d'un jour
            with contextlib.suppress(OSError):
                voie._noter(r['occupe'])
    except Exception as e:  # noqa: BLE001 - contrôle en panne : montré, la page propose alors de forcer
        r = {'occupe': [voie.IMPOSSIBLE + type(e).__name__], 'bloques': []}
    _releve.update(r, t=time.monotonic())


def _releve_voie() -> dict:
    with _releve_verrou:
        f = _releve['fil']
        if (f is None or not f.is_alive()) and (not _releve['t'] or time.monotonic() - _releve['t'] > 15):
            f = _releve['fil'] = threading.Thread(target=_relever_voie, daemon=True, name='voie-releve')
            f.start()
    if f is not None:
        f.join(3)
    return dict(_releve)


def _socle_redemarrage_complet(a: dict):
    """Possible même travail bloqué ou interface compromise : ni verrou ni crochet, mais jamais par surprise, et jamais au milieu d'une
    restauration, de l'écriture d'une image ou d'une mise en service."""
    sk = _sk()
    voie.exiger_interruptible()
    if a.get('forcer') is not True and (ici := voie.interrompus()):
        raise PlanError(voie.a_confirmer(ici))
    return sk.redemarrage_complet(_confirmation(a))


def _sans_couper(f):
    """Redémarrage ou extinction : jamais au milieu de ce que voie.intouchables protège."""
    def g(a: dict):
        voie.exiger_interruptible()
        return f(a)
    return g


def _hors_cle(quoi: str, f):
    """Refusé pendant un renouvellement de la clé : la version précédente ne connaît pas les deux clés à la fois."""
    def g(a: dict):
        hacle.refuser_ouvert(quoi)
        return f(a)
    return g


OPS = {
    # lecture
    'ping': (False, lambda a: {'pong': True, 'pid': os.getpid(), 'version': __version__}),
    'observe': (False, lambda a: engine.observe_all()),
    'disks': (False, lambda a: storage.disks()),
    'smart': (False, lambda a: storage.smart(_str(a, 'path'))),
    'applied': (False, lambda a: engine.applied().model_dump()),
    'drift': (False, lambda a: engine.drift()),
    'plan': (False, lambda a: engine.plan(_desired(a), _secrets(a))),
    'snapshots': (False, lambda a: storage.observe()['snapshots']),
    'smb.status': (False, lambda a: shares.smb_status()),
    'nfs.clients': (False, lambda a: shares.nfs_clients()),
    'principals': (False, lambda a: shares.directory_principals(a.get('prefix', '')[:64])),
    'ad.status': (False, lambda a: identity.ad_status()),
    'ad.checks': (False, lambda a: identity.ad_checks(_str(a, 'realm', 200).lower())),
    'net.observe': (False, lambda a: network.observe()),
    'net.current': (False, lambda a: network.config_courante()),
    'services': (False, lambda a: system.services_observe()),
    'updates.list': (False, lambda a: system.updates_list()),
    'updates.changelog': (False, lambda a: system.updates_changelog(_str(a, 'package', 100))),
    'tls.info': (False, lambda a: system.tls_info()),
    'host.info': (False, lambda a: system.host_info()),
    'config.files': (False, _config_files),
    'secrets.export': (False, _secrets_export),
    'iscsi.observe': (False, lambda a: block.iscsi_observe()),
    'selfupdate.status': (False, lambda a: system.selfupdate_status()),
    'ha.status': (False, lambda a: ha.status()),
    'ha.export': (False, lambda a: ha.export_state()),
    'ha.etat_lire': (False, lambda a: ha._paquet_etat()),
    'ha.etat_objets': (False, lambda a: ha.etat_objets(_str(a, 'connait', 16, False) or '')),
    'ha.jeton': (False, lambda a: ha.jeton_actuel()),
    'ha.drbd': (False, lambda a: ha.drbd_info()),
    'ha.drbd_verif': (False, lambda a: ha.drbd_verif_info()),
    's3.status': (False, lambda a: s3.observe()),
    'repl.status': (False, lambda a: repl.status(engine.applied())),
    'repl.versions': (False, lambda a: repl.versions(engine.applied(), _str(a, 'job', 31))),
    'repl.cible_test': (False, lambda a: repl.cible_test(_str(a, 'nom', 31))),
    'ha.gi': (False, lambda a: ha.gi()),
    'ha.sert': (False, lambda a: ha_voie.sert(a.get('nonce'))),
    # redémarrage d'un nœud avec l'accord des autres (kstore/agent/redemarrage.py) ; sans le verrou des mutations : une
    # opération longue ne retient pas la réponse
    'ha.redemarrage': (False, lambda a: redemarrage.repondre(a)),
    'ha.redemarrage_reserver': (False, lambda a: redemarrage.reserver(_root(a) and _str(a, 'motif', 20))),
    'ha.redemarrage_abandonner': (False, lambda a: _root(a) and redemarrage.abandonner()),
    'voie.travaux': (False, lambda a: voie.operations()),
    # renouvellement de la clé du cluster (kstore/clecluster.py) : aucune de ces opérations ne rend une clé
    'ha.cle_etat': (False, lambda a: hacle.etat()),
    'ha.temoin_cle_etat': (False, lambda a: hacle.temoin_etat(_str(a, 'cluster', 31))),
    'ha.reprise_disques': (False, lambda a: ha.disques_reprise()),
    'hw.status': (False, lambda a: system.materiel_status()),
    'storage.health': (False, lambda a: maintenance.health()),
    'storage.maintenance': (False, lambda a: maintenance.maintenance_status()),
    'storage.jobs': (False, lambda a: maintenance.jobs_status()),
    'storage.user_quotas': (False, lambda a: storage.user_quota_usage(engine.applied())),
    'usb.status': (False, lambda a: usbsys.etat()),
    # écriture
    'apply': (True, lambda a: _appliquer(a)),
    'rescan': (True, lambda a: storage.rescan()),
    'wipe': (True, lambda a: storage.wipe(_str(a, 'byid', 220))),
    'snapshot.create': (True, lambda a: storage.snapshot_create(engine.applied(), _str(a, 'volume', 31), None)),
    'snapshot.delete': (True, lambda a: storage.snapshot_delete(_str(a, 'id', 200))),
    'snapshot.rollback': (True, lambda a: storage.snapshot_rollback(engine.applied(), _str(a, 'id', 200))),
    'snapshot.run': (True, lambda a: engine.snapshot_run(_str(a, 'policy', 31))),
    'storage.replace': (True, lambda a: maintenance.replace(_kind(a), _str(a, 'name', 31), _str(a, 'old', 220),
                                                           _str(a, 'new', 220), a['_actor'])),
    'storage.expand': (True, lambda a: maintenance.expand(_kind(a), _str(a, 'name', 31), a.get('pairs') or [],
                                                         a['_actor'], _str(a, 'extend_volume', 31, False))),
    'storage.cancel': (True, lambda a: maintenance.cancel(_str(a, 'id', 32), a['_actor'])),
    'storage.ack': (True, lambda a: maintenance.acquitter(_str(a, 'id', 32), a['_actor'])),
    'job.run': (True, lambda a: maintenance.job_run(_str(a, 'name', 31), a['_actor'])),
    'recycle.purge': (True, lambda a: engine.recycle_purge()),
    'secret.set': (True, lambda a: block.secret_set(_secret_ref(a), _str(a, 'value', 256))),
    'secrets.import': (True, _secrets_import),
    'user.password': (True, lambda a: identity.set_smb_password(_str(a, 'name', 32), _str(a, 'password', 256))),
    'ad.join': (True, lambda a: identity.ad_join(engine.applied(), _str(a, 'realm', 200), _str(a, 'user', 200),
                                                 _str(a, 'password', 256), _str(a, 'ou', 250, False))),
    'ad.leave': (True, lambda a: identity.ad_leave(engine.applied(), _str(a, 'user', 200, False),
                                                   _str(a, 'password', 256, False))),
    'net.try': (True, lambda a: network.try_(a.get('config'), int(a.get('timeout', 120)), a.get('_actor', '?'))),
    'net.confirm': (True, lambda a: network.confirm()),
    'net.rollback': (True, lambda a: network.rollback('annulé par l\'utilisateur')),
    'net.direct': (True, lambda a: network.direct(a.get('config'), a.get('_actor', '?'))),
    'service.action': (True, lambda a: system.service_action(_str(a, 'unit', 80), _str(a, 'action', 10))),
    'updates.refresh': (True, lambda a: system.updates_refresh()),
    'updates.upgrade': (True, _hors_cle('mise à jour du système', lambda a: system.updates_upgrade(a.get('packages') or None))),
    'updates.hold': (True, lambda a: system.updates_hold(_str(a, 'package', 100), bool(a.get('hold')))),
    'hw.set': (True, lambda a: system.materiel_set(a.get('reglages') or {})),
    'reboot': (True, _sans_couper(lambda a: system.reboot())),
    'usb.save': (True, lambda a: {'enregistrement': usbsys.demander_enregistrement()} if usbsys.actif() else {}),
    'usb.basculer': (True, _hors_cle('changement de version', _confirmee('changement de version', lambda a: usbsys.basculer(_str(a, 'slot', 1))))),
    'poweroff': (True, _sans_couper(lambda a: system.poweroff())),
    # compte console kstore-ops des images classiques : même mot de passe que le compte admin créé ou changé dans l'interface (1.7.5)
    'console.account': (True, lambda a: system.console_account(_str(a, 'password', 128, False))),
    'selfupdate.start': (True, _hors_cle('mise à jour de kstore', _confirmee('installation d\'un paquet', lambda a: system.selfupdate_start(
        _str(a, 'path', 300), _str(a, 'sha256', 64))))),
    'tls.install': (True, lambda a: system.tls_install(_str(a, 'cert', 200_000), _str(a, 'key', 50_000))),
    'tls.selfsigned': (True, lambda a: system.tls_selfsigned(force=bool(a.get('force')))),
    # intégration vCenter : origines autorisées à afficher l'interface dans un cadre (kstore/vsphere.py)
    'vsphere.integration': (True, lambda a: system.integration_ecrire(a.get('origines'))),
    'host.set': (True, lambda a: system.host_set(a.get('hostname'), a.get('timezone'), a.get('ntp'))),
    'ha.reseau': (True, lambda a: ha.reseau(a.get('params') or {}, a['_actor'])),
    'ha.remplacer': (True, lambda a: ha.remplacer(a.get('params') or {}, a['_actor'])),
    'ha.reprise_controle': (True, lambda a: ha.reprise_controle(a.get('params') or {}, a['_actor'])),
    'ha.setup': (True, lambda a: ha.setup(a.get('params') or {}, [str(x) for x in a.get('confirm') or []], a['_actor'])),
    'ha.promote': (True, lambda a: ha.promote(bool(a.get('auto')), bool(a.get('force')), a['_actor'], _res(a),
                                              a.get('tickle') if isinstance(a.get('tickle'), list) else None, bool(a.get('inconnu')))),
    'ha.demote': (True, lambda a: ha.demote(bool(a.get('maintenance')), a['_actor'], _res(a), bool(a.get('connecte')))),
    'ha.actif_actif': (True, lambda a: ha.actif_actif(a.get('params') or {}, [str(x) for x in a.get('confirm') or []],
                                                      a['_actor'])),
    'ha.temoin_setup': (True, lambda a: ha.temoin_setup(a.get('params') or {}, a['_actor'])),
    'ha.temoin_retirer': (True, lambda a: ha.temoin_retirer(_str(a, 'cluster', 31), a['_actor'])),
    'ha.maintenance': (True, lambda a: ha.set_maintenance(bool(a.get('on')), a['_actor'])),
    'ha.store': (True, lambda a: ha.store_state(a.get('bundle') or {})),
    'ha.etat_accepter': (True, lambda a: ha.etat_accepter([str(x)[:80] for x in a.get('cles') or []], a['_actor'])),
    'ha.etat_reprendre': (True, lambda a: ha.etat_reprendre(a.get('bundle') or {}, a['_actor'])),
    'ha.resolve': (True, lambda a: ha.resolve_split(a['_actor'], _res(a))),
    'ha.reconnect': (True, lambda a: ha.reconnect(_res(a), bool(a.get('discard')), a['_actor'])),
    'ha.seen_active': (True, lambda a: ha.seen_active()),
    'ha.drbd_set': (True, lambda a: ha.drbd_set(a.get('reglages') or {}, a['_actor'])),
    'ha.drbd_verif_set': (True, lambda a: ha.drbd_verif_set(_str(a, 'alg', 16, False) or None, a['_actor'])),
    'ha.drbd_verifier': (True, lambda a: ha.drbd_verifier(a['_actor'], _str(a, 'ressource', 8, False) or None)),
    's3.key_new': (True, lambda a: s3.key_new()),
    'repl.pubkey': (True, lambda a: repl.pubkey()),
    'repl.jeton': (True, lambda a: repl.jeton(engine.applied())),
    'repl.accepter': (True, lambda a: repl.accepter(_str(a, 'secret', 64), _str(a, 'source', 63), _str(a, 'key', 200),
                                                    _str(a, 'ip', 64), a.get('autres') or [])),
    'repl.adresses_source': (False, lambda a: repl.adresses_source()),
    'repl.source_retirer': (True, lambda a: repl.source_retirer(_str(a, 'nom', 63))),
    'repl.cible_ajout': (True, lambda a: repl.cible_ajout(_str(a, 'nom', 31), _str(a, 'host', 253), a.get('port'),
                                                          _str(a, 'host_key', 200), _str(a, 'remote', 63))),
    'repl.cible_retirer': (True, lambda a: repl.cible_retirer(_str(a, 'nom', 31), engine.applied())),
    'repl.lancer': (True, lambda a: repl.lancer(engine.applied(), _str(a, 'job', 31))),
    'repl.restaurer': (True, lambda a: repl.restaurer_demarrer(engine.applied(), _str(a, 'job', 31),
                                                               _str(a, 'version', 80), _str(a, 'mode', 10))),
    'repl.snap': (True, lambda a: storage.snapshot_create(engine.applied(), _str(a, 'volume', 31),
                                                          'krepl-' + _str(a, 'job', 31))),
    'repl.snap_del': (True, lambda a: _repl_snap_del(_str(a, 'id', 200))),
    # maintenance coupée (2026-12-24) : réplication et lien HA coupés proprement, arrêt du cluster
    'ha.cle_poser': (True, lambda a: hacle.poser(_str(a, 'id', 16), _str(a, 'cle', 63), _str(a, 'pilote', 31))),
    'ha.cle_activer': (True, lambda a: hacle.activer(_str(a, 'id', 16))),
    'ha.cle_adjust': (True, lambda a: hacle.adjust(_str(a, 'id', 16))),
    'ha.cle_confirmer': (True, lambda a: hacle.confirmer(_str(a, 'id', 16))),
    'ha.cle_annuler': (True, lambda a: hacle.annuler(_str(a, 'id', 16))),
    'ha.temoin_cle': (True, lambda a: hacle.temoin_cle(_str(a, 'action', 16), _str(a, 'cluster', 31), _str(a, 'id', 16),
                                                       _str(a, 'cle', 63, False), _str(a, 'pilote', 31, False))),
    'ha.cle_support': (False, lambda a: hacle.support()),         # hors verrou : une bascule n'attend pas la clé USB
    'ha.temoin_accepter': (True, lambda a: hacle.temoin_accepter(_str(a, 'cluster', 31), _str(a, 'code', 2000), a['_actor'])),
    'ha.coupure': (True, lambda a: ha.coupure(None if a.get('repl') is None else bool(a['repl']),
                                              None if a.get('lien') is None else bool(a['lien']), a['_actor'])),
    'services.relancer': (False, lambda a: gardien.relancer_donnees(_str(a, 'nom', 10))),
    'ha.pair_stockage': (True, lambda a: ha.pair_stockage(_str(a, 'node', 31), str(a.get('ip') or '')[:18], a['_actor'])),
    'ha.pair_coupe': (True, lambda a: ha.pair_coupe(_str(a, 'node', 31), bool(a.get('on')), a['_actor'])),
    'ha.arret_cluster': (True, lambda a: ha.arret_cluster(a['_actor'])),
    'ha.reprise_arret': (True, lambda a: ha.reprise_arret(a['_actor'])),
    'ha.voisins': (False, lambda a: ha.voisins(a.get('ips') if isinstance(a.get('ips'), list) else [])),
    'ha.adresse_servie': (False, lambda a: ha.adresse_servie(_res(a))),
    'ha.suspendre': (True, lambda a: ha.suspendre(_res(a), a['_actor'])),
    'ha.rendre_adresse': (True, lambda a: ha.rendre_adresse(_res(a), a['_actor'])),
    'ha.isoler': (True, lambda a: ha.isoler(_res(a), a['_actor'])),
    'ha.revenu': (True, lambda a: ha.revenu(_res(a))),
    'ha.departager': (True, lambda a: ha.departager(_res(a), a.get('copies') if isinstance(a.get('copies'), dict) else {}, int(a.get('t') or 0),
                                                    a['_actor'], bool(a.get('servir')))),
    'ha.garder_copie': (True, lambda a: ha.garder_copie(_res(a), bool(a.get('garder')), a['_actor'], bool(a.get('entier')))),
    'ha.recul': (True, lambda a: ha.recul_note([str(x) for x in a.get('relies') or []], a['_actor'])),
    'ha.recul_fini': (True, lambda a: ha.recul_fini(_res(a), bool(a.get('entier')))),
    'ha.refaire': (True, lambda a: ha.refaire(_res(a), a['_actor'])),
    'ha.perimer': (True, lambda a: ha.perimer(_res(a), a['_actor'])),
    'ha.announce': (False, lambda a: ha.announce()),
    'ha.attach': (True, lambda a: ha.attacher(a['_actor'])),
    # agrégation de capacité (kstore/agent/agregat.py)
    'agg.status': (False, lambda a: agregat.status()),
    'agg.prepare': (True, lambda a: agregat.preparer(a['_actor'])),
    'agg.member_add': (True, lambda a: agregat.membre_ajouter(_str(a, 'jeton', 4000), _str(a, 'usage', 10),
                                                              a['_actor'])),
    'agg.resize': (True, lambda a: ha.redimensionner(a['_actor'])),
    'agg.member_remove': (True, lambda a: agregat.membre_retirer(_str(a, 'name', 31), a['_actor'])),
    'agg.member_token': (False, lambda a: agregat.jeton_membre(_str(a, 'iqn', 223), _str(a, 'address', 45, False))),
    'support.bundle': (False, lambda a: support.bundle(bool(a.get('pair')), bool(a.get('inline')))),
    'syslog.status': (False, lambda a: system.syslog_observe()),
    'syslog.test': (False, lambda a: system.syslog_test(a['_actor'])),
    # alertes par e-mail (kstore/agent/alertes.py) et métriques Prometheus (kstore/agent/metrics.py)
    'alerts.status': (False, lambda a: alertes.statut()),
    'alerts.cycle': (False, lambda a: alertes.cycle()),
    'alerts.actions': (False, lambda a: alertes.a_envoyer(engine.applied())),
    'alerts.confirmer': (False, lambda a: alertes.confirmer(a.get('partis') if isinstance(a.get('partis'), list) else [])),
    'alerts.rapport': (False, lambda a: alertes.rapport(engine.applied(), _str(a, 'langue', 2, False) or 'fr',
                                                        _str(a, 'quoi', 20, False) or 'manual')),
    # serveur d'envoi du socle commun (API) : reprise et suivi des secrets recopiés du nœud actif
    'alerts.secrets_lire': (False, _alertes_secrets),
    'alerts.secret': (True, _alertes_secret),
    'alerts.signal': (True, _alerte_signal),
    'metrics': (False, lambda a: metrics.texte()),
    # sauvegarde de l'application (.kbak, kstore/agent/appbackup.py) ; la création et les destinations ont leur
    # propre verrou (une sauvegarde lente vers un NAS ne bloque pas les autres opérations)
    'appbackup.status': (False, lambda a: appbackup.status()),
    'appbackup.summary': (False, lambda a: appbackup.resume()),
    'appbackup.config': (True, lambda a: appbackup.config_set(a)),
    'appbackup.sftp_key': (True, lambda a: {'public_key': appbackup.sftp_cle()}),
    'appbackup.test': (False, lambda a: appbackup.dest_test(a)),
    'appbackup.list': (False, lambda a: appbackup.dest_list(a)),
    'appbackup.fetch': (False, lambda a: appbackup.dest_fetch(a)),
    'appbackup.run': (False, lambda a: appbackup.lancer_seul(a['_actor'], bool(a.get('manual', True)))),
    'appbackup.anciennes': (False, lambda a: appbackup.anciennes_chercher(a)),
    'appbackup.anciennes_supprimer': (False, lambda a: appbackup.anciennes_supprimer(a)),
    'appbackup.inspect': (False, lambda a: appbackup.inspecter(a)),
    'appbackup.restore': (True, _restaurer),
    # reprise des accès d'un nœud du même cluster (lecture seule ici : l'API écrit dans sa propre base)
    'appbackup.acces': (False, lambda a: appbackup.acces(a)),
    # système immuable (kstore/socle_kstore.py, /usr/lib/socle-immuable/socle.py)
    'socle.etat': (False, _socle_etat),
    # sans le verrou des mutations : une création de volume ne doit pas retarder un changement de mot de passe
    'socle.integrite': (False, lambda a: _sk().integrite(False)),
    'socle.attester': (False, lambda a: _sk().attester()),
    'socle.maj_verifier': (False, lambda a: _sk().maj_verifier(_socle_src(a))),
    'socle.maj_lancer': (True, _hors_cle('mise à jour', _socle_maj_lancer)),
    'socle.maj_statut': (False, _socle_maj_statut),
    'socle.basculer': (True, _hors_cle('changement de version', _sans_couper(lambda a: _sk().basculer(
        _str(a, 'version', 20), _confirmation(a), _socle_couche(a, requise=True))))),
    # mise en service sans vrai redémarrage (kstore/voie.py)
    'socle.voie_etat': (False, _socle_voie_etat),
    'socle.voie_decision': (False, lambda a: _sk().voie_decision(_socle_voie(a))),
    'socle.maj_activer': (True, _hors_cle('mise en service d\'une mise à jour', lambda a: _sk().maj_activer(_socle_voie(a), _confirmation(a)))),
    'socle.redemarrage_complet': (True, _socle_redemarrage_complet),
    'socle.nettoyage': (True, _socle_nettoyage),
    'socle.reglages': (True, lambda a: _socle_reglages(a)),
    'socle.reglages_lire': (False, lambda a: _sk().reglages()),
    'socle.acces_lire': (False, lambda a: _sk()._acces().etat()),
    'socle.acces_ouvrir': (True, lambda a: _sk()._acces().ouvrir(_str(a, 'duree', 20), a.get('ssh') is True, _textes(a, 'reseaux', 16, 64),
                                                                 a['_actor'], _confirmation(a))),
    'socle.acces_fermer': (True, lambda a: _sk()._acces().fermer(a['_actor'])),
    'socle.root_mot_de_passe': (True, lambda a: _sk()._acces().root_mot_de_passe(_str(a, 'nouveau', 256), a['_actor'], _confirmation(a))),
    'socle.cles_ssh': (True, lambda a: _sk()._acces().cles_definir(_textes(a, 'cles', 32, 5000), a['_actor'], _confirmation(a))),
    'socle.reinitialiser': (True, lambda a: _socle_reinitialiser(a)),
    'socle.config_relever': (True, _socle_config_relever),
    'socle.config_liste': (False, lambda a: _sk().config_liste()),
    'socle.config_lire': (False, lambda a: {'texte': _sk().config_lire(int(a['n']) if a.get('n') is not None else None).decode()}),
    'socle.disques': (False, _socle_disques),
    'socle.reinstaller': (True, lambda a: _sk().reinstaller(_str(a, 'disk', 40), _confirmation(a))),
}


def _textes(a: dict, cle: str, nb: int, taille: int) -> list[str]:
    v = a.get(cle) or []
    if not isinstance(v, list) or len(v) > nb or not all(isinstance(x, str) and len(x) <= taille for x in v):
        raise PlanError(f'{cle} : {nb} valeurs au plus')
    return [x.strip() for x in v if x.strip()]


def _socle_reinitialiser(a: dict):
    """Refusée d'abord ici, avant toute confirmation ; le crochet du socle (kstore/reinit.py) le revérifie. Les opérations en cours finissent."""
    from .. import reinit
    with MUT:
        raison = reinit.refus()
    if raison:
        raise PlanError(raison)
    return _sk()._acces().reinitialiser(_str(a, 'choix', 20), a['_actor'], _confirmation(a))


def _socle_reglages(a: dict):
    sk = _sk()
    if 'voies' in (a.get('reglages') or {}):         # voies d'une mise en service : toujours confirmé, même sans changement
        sk.confirmer(_confirmation(a), 'réglages de la mise en service')
    try:
        r = sk.valider_reglages(a.get('reglages') or {})
    except sk.SocleErreur as e:
        raise PlanError(str(e))
    sk.ecrire_atomique(sk.REGLAGES, json.dumps(r, indent=1), 0o600)
    sk.reglages_appliquer()
    return r

def _kind(a: dict) -> str:
    k = a.get('kind')
    if k not in ('md', 'zfs'):
        raise PlanError('type : md ou zfs')
    return k
def _repl_snap_del(sid: str):
    """Suppression d'un snapshot de réplication seulement (étiquette kstore-policy:krepl-…)."""
    s = next((x for x in storage.observe()['snapshots'] if x['id'] == sid), None)
    if not s or not (s.get('policy') or '').startswith('krepl-'):
        raise PlanError('snapshot de réplication inconnu')
    storage.snapshot_delete(sid)
    return {'ok': True}


def _res(a: dict) -> str | None:
    r = a.get('res')
    if r is None:
        return None
    if r not in ('kha', 'khb', 'khc'):
        raise ValueError('ressource : kha, khb ou khc')
    return r


# opérations non bloquées par le verrou de mutation (lecture rapide ou confirmation réseau)
# mise en service : son contrôle interroge ce moteur, et le redémarrage complet confirmé ne doit rien attendre ; « nettoyage » :
# _socle_nettoyage
SANS_VERROU = {'ha.suspendre', 'net.confirm', 'net.rollback', 'socle.maj_activer', 'socle.redemarrage_complet', 'socle.nettoyage',
                'socle.reinitialiser'}

# 1.9.3 — tâches de fond (minuteries, vérification planifiée des mises à jour, mises à jour apt) : jamais sous MUT.
# Avant, « updates.refresh » (apt-get update de la vérification planifiée) tenait MUT ; une promotion HA arrivée
# pendant ce temps attendait derrière lui (27,6 s mesurées, IP du cluster absente ~35 s lors d'une mise à jour de cluster en 1.9.2).
# Chaque tâche de fond a son propre verrou (pas deux fois la même en même temps) ; celles qui touchent le stockage
# sont refusées (reportées au passage suivant) pendant une transition HA, et la purge des corbeilles s'interrompt.
FOND = frozenset({'updates.refresh', 'updates.upgrade', 'updates.hold', 'snapshot.run', 'repl.snap', 'repl.snap_del',
                  'recycle.purge', 'job.run', 'repl.lancer', 'usb.save'})
FOND_STOCKAGE = frozenset({'snapshot.run', 'repl.snap', 'repl.snap_del', 'recycle.purge', 'job.run'})
# opérations de transition HA : signalées dès leur arrivée (avant d'attendre MUT), pour que les tâches de fond qui
# touchent le stockage cèdent la place
TRANSITION_HA = frozenset({'ha.promote', 'ha.demote', 'ha.attach', 'ha.resolve', 'ha.reconnect', 'ha.isoler', 'ha.departager', 'ha.garder_copie', 'ha.recul', 'ha.refaire'})
_VERROU_APT = threading.Lock()      # apt-get update / upgrade / apt-mark : un seul à la fois (verrou de dpkg)
_VERROUS_FOND = {op: (_VERROU_APT if op.startswith('updates.') else threading.Lock()) for op in FOND}


# 1.9.5 (contre-revue 1.9.3, S2-6) : une tâche de stockage reportée (bascule HA ou MUT pris) n'attendait que le
# passage suivant de sa minuterie (snapshot planifié manqué jusqu'au lendemain, tâche hebdomadaire jusqu'à la semaine
# suivante). Elle est maintenant gardée (une fois par opération + arguments, 64 au plus) et relancée dès la fin de la
# transition HA (ou de l'opération qui tenait MUT), dans un fil à part, après RELANCE_DELAI secondes ; reportée de
# nouveau, elle reste en attente ; sur un nœud devenu passif, elle est ignorée comme au passage normal.
RELANCE_DELAI = 5.0
REPORTEES_MAX = 64
_reportees: dict[str, tuple] = {}
_reportees_verrou = threading.Lock()
_relance_en_cours = threading.Event()
_relancee: list[str] = []                # sortie de l'attente, pas encore vue par voie.operation


def _reporter(op: str, motif: str, fn=None, args=None):
    syslog.syslog(syslog.LOG_NOTICE, f'op={op} reportée : {motif}')
    if fn is not None:
        cle = op + ' ' + json.dumps(args or {}, sort_keys=True, default=str)
        with _reportees_verrou:
            if cle in _reportees or len(_reportees) < REPORTEES_MAX:
                _reportees[cle] = (op, fn, dict(args or {}))
    raise PlanError(f'{op} reportée : {motif} (relancée à la fin de la bascule ou de l\'opération en cours)')


def _relancer_reportees(delai: float | None = None):
    """Relance les tâches de stockage reportées, une par une, hors transition HA ; une seule relance à la fois."""
    if _relance_en_cours.is_set():
        return
    _relance_en_cours.set()
    try:
        time.sleep(RELANCE_DELAI if delai is None else delai)
        while not priorite.transition_ha():
            with _reportees_verrou:
                if not _reportees:
                    return
                cle, (op, fn, args) = next(iter(_reportees.items()))
                del _reportees[cle]
                _relancee[:] = [op]
            try:
                with voie.operation(op, True, suite=True):
                    r = _fond(op, fn, args)
                syslog.syslog(syslog.LOG_NOTICE, f'op={op} relancée après report : {str(r)[:200]}')
            except voie.EnPause:                 # mise en service d'une mise à jour : gardée, relancée ensuite (_veille)
                with _reportees_verrou:
                    _reportees.setdefault(cle, (op, fn, args))
                return
            except PlanError as e:
                if 'reportée' in str(e):
                    return                   # de nouveau reportée (gardée) : relancée à la prochaine fin
                syslog.syslog(syslog.LOG_WARNING, f'op={op} relancée après report : échec {e}')
            except Exception as e:           # noqa: BLE001 — une relance ratée ne doit pas tuer le fil
                syslog.syslog(syslog.LOG_WARNING, f'op={op} relancée après report : échec {type(e).__name__} {e}')
            finally:
                _relancee.clear()
    finally:
        _relance_en_cours.clear()


def _ops_reportees() -> list[str]:
    with _reportees_verrou:
        return [op for op, _f, _a in _reportees.values()] + list(_relancee)


def _planifier_relance():
    if _reportees and not priorite.transition_ha() and not _relance_en_cours.is_set():
        threading.Thread(target=_relancer_reportees, name='relance-reportees', daemon=True).start()


def _fond(op: str, fn, args):
    """Tâche de fond : son verrou propre, jamais d'attente derrière MUT.

    - apt (updates.*) : hors MUT, un seul à la fois ;
    - stockage (FOND_STOCKAGE) : rien sur un nœud passif actif / passif (volumes absents : c'est le nœud qui sera promu,
      il ne doit rien tenir) ; ailleurs, MUT pris SANS attendre (sinon reportée) pour ne jamais se mêler à une
      rétrogradation ou à une application d'état (revue 1.9.3, S2-1 : lvcreate -s pendant vgchange -an) ; reportée
      pendant une transition HA ; la purge des corbeilles s'interrompt dès qu'une transition arrive.
    Une promotion n'attend donc jamais une tâche de fond ; une rétrogradation au plus un snapshot en cours."""
    v = _VERROUS_FOND[op]
    if op.startswith('updates.'):
        with v:                        # apt : chacun son tour (jamais derrière MUT ni devant une bascule)
            return fn(args)
    if not v.acquire(blocking=False):
        raise PlanError(f'{op} déjà en cours')
    try:
        if op not in FOND_STOCKAGE:
            return fn(args)
        if ha.enabled() and not ha.multi() and ha.role() == 'passive':
            return {'passif': True, 'ignore': op}
        if priorite.transition_ha():
            _reporter(op, 'bascule de la haute disponibilité en cours', fn, args)
        if not MUT.acquire(blocking=False):
            _reporter(op, 'une autre opération du moteur est en cours', fn, args)
        try:
            if priorite.transition_ha():
                _reporter(op, 'bascule de la haute disponibilité en cours', fn, args)
            return fn(args)
        finally:
            MUT.release()
    finally:
        v.release()


def _appliquer(a):
    r = engine.apply(_desired(a), _str(a, 'hash', 64), a.get('confirm') or [], _secrets(a), a.get('_actor', '?'))
    if r.get('result') == 'applied':
        ha.reprise(True)                     # tout est servi : une reprise incomplète est réparée
    return r


def executer(op: str, mut: bool, fn, args: dict):
    """Exécution d'une opération avec son verrou : tâche de fond (verrou propre), écriture (MUT), lecture (aucun).
    Une transition HA est signalée dès son arrivée, avant d'attendre MUT. Refusée pendant la mise en service d'une mise à
    jour, et vue par elle (kstore/voie.py)."""
    with voie.operation(op, mut):
        if not mut:
            return _executer(op, mut, fn, args)
        with reglages.suivre(op, args.get('_actor') or 'kstore'):       # réglage changé, d'où qu'il vienne : version signée
            return _executer(op, mut, fn, args)


def _executer(op: str, mut: bool, fn, args: dict):
    ha_tr = op in TRANSITION_HA
    if ha_tr:
        priorite.debut()
    try:
        if op in FOND:
            return _fond(op, fn, args)
        if mut and op not in SANS_VERROU:
            if args.get('confirmation'):
                from . import confirmation
                confirmation.preparer(args)      # annuaire interrogé avant le verrou
            try:
                with MUT:
                    return fn(args)
            finally:
                if not ha_tr:
                    _planifier_relance()
        return fn(args)
    finally:
        if ha_tr:
            priorite.fin()
            _planifier_relance()


def allowed_uids() -> set[int]:
    uids = {0}
    try:
        uids.add(pwd.getpwnam('kstore').pw_uid)
    except KeyError:
        pass
    return uids


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        cred = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
        pid, uid, gid = struct.unpack('3i', cred)
        if uid not in allowed_uids():
            self._send({'ok': False, 'error': 'accès refusé', 'kind': 'auth'})
            return
        line = self.rfile.readline(MAX_REQ)
        try:
            req = json.loads(line)
            if isinstance(req, dict) and 'action' in req:        # copie des accès (ksocle.admin.scelles)
                self._send(_acces(req))
                return
            op, args = req['op'], req.get('args') or {}
            if op not in OPS or not isinstance(args, dict):
                raise PlanError(f'opération inconnue : {op}')
            args['_actor'] = str(req.get('actor', f'uid {uid}'))[:200]
            args['_uid'] = uid                       # jamais celui que le demandeur aurait écrit
        except (ValueError, KeyError, PlanError) as e:
            self._send({'ok': False, 'error': str(e), 'kind': 'plan'})
            return
        mut, fn = OPS[op]
        set_logger(lambda m: self._send({'log': m}))
        if mut:
            syslog.syslog(syslog.LOG_NOTICE, f'op={op} actor={args["_actor"]}')
        try:
            res = executer(op, mut, fn, args)
            self._send({'ok': True, 'result': res})
        except ValidationError as e:
            self._send({'ok': False, 'error': _verr(e), 'kind': 'plan'})
        except PlanError as e:
            self._send({'ok': False, 'error': str(e), 'kind': 'pause' if isinstance(e, voie.EnPause) else 'plan'})
        except CmdError as e:
            self._send({'ok': False, 'error': str(e), 'kind': 'cmd'})
        except Exception as e:
            traceback.print_exc()
            self._send({'ok': False, 'error': f'{type(e).__name__}: {e}', 'kind': 'internal'})
        finally:
            set_logger(None)

    def _send(self, obj):
        try:
            self.wfile.write((engine.dump_json(obj) + '\n').encode())
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass


def _verr(e: ValidationError) -> str:
    return '; '.join(f"{'.'.join(str(x) for x in err['loc'])} : {err['msg']}" for err in e.errors()[:8])


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def _notify_ready():
    addr = os.environ.get('NOTIFY_SOCKET')
    if not addr:
        return
    if addr.startswith('@'):
        addr = '\0' + addr[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as n:
        n.connect(addr)
        n.sendall(b'READY=1')


def _veille():
    """Reste d'une mise en service interrompue rétabli, minuteries reportées relancées, accords de redémarrage rendus : dès le
    démarrage, puis chaque minute."""
    while True:
        for quoi, gestes in (('mise en service', (voie.lever_essai, voie.reprendre, _planifier_relance) if socle_kstore.actif() else ()),
                             ('accord de redémarrage', (redemarrage.veiller,))):
            try:
                for f in gestes:
                    f()
            except Exception as e:  # noqa: BLE001 - nouvel essai au tour suivant
                print(f'kstore-agent: {quoi} : {type(e).__name__} : {e}', flush=True)
        time.sleep(60)


def main():
    syslog.openlog('kstore-agent', syslog.LOG_PID, syslog.LOG_DAEMON)
    os.makedirs('/run/kstore', exist_ok=True)
    os.makedirs('/var/lib/kstore-agent', mode=0o700, exist_ok=True)
    try:
        gid = grp.getgrnam('kstore').gr_gid
        os.chown('/run/kstore', 0, gid)
        os.chmod('/run/kstore', 0o750)
    except KeyError:
        gid = None
    if os.path.exists(SOCK):
        os.unlink(SOCK)
    old = os.umask(0o117)
    srv = Server(SOCK, Handler)
    os.umask(old)
    if gid is not None:
        os.chown(SOCK, 0, gid)
    os.chmod(SOCK, 0o660)
    sysrun.DEMARRAGE = True
    try:
        engine.startup()
    finally:
        sysrun.DEMARRAGE = False
    reglages.lancer()
    voie.MOTEUR = True
    voie.REPORTEES = _ops_reportees
    try:
        voie.suspendre_essai()
    except OSError as e:
        print(f'travaux non suspendus pendant l\'essai : {e}', flush=True)
    threading.Thread(target=_veille, daemon=True, name='kstore-voie').start()
    _notify_ready()
    print('kstore-agent prêt sur', SOCK, flush=True)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()


if __name__ == '__main__':
    sys.exit(main())
