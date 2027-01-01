"""Détection des problèmes du stockage, anti-spam et contenu des e-mails (moteur root).

Partage avec le socle commun (ksocle.admin.alertes, côté API : kstore/api/alertes.py) :
- ici, ce que seul le moteur root sait faire : relever les problèmes (volumes, RAID, ZFS, SMART, haute disponibilité,
  agrégation, certificat, services, mises à jour), décider de ce qui doit partir et rédiger le message et le rapport ;
- là-bas : serveur d'envoi, OAuth 2.0, e-mail d'essai, page Alertes, heure du rapport. L'API vient chercher les messages
  (`alerts.actions`), les envoie, puis rend compte (`alerts.confirmer`) ; un envoi raté reste à faire au relevé suivant.

- Secrets (mot de passe SMTP, jeton de rafraîchissement) : la copie d'ici, chiffrée AES-256-GCM avec une clé machine
  `/etc/kstore/alertes/cle` (0600 root), est celle que la haute disponibilité recopie sur le pair avec l'état
  (kstore/agent/ha.py) ; le format est celui des versions précédentes, un nœud pas encore mis à jour la lit.
- Anti-spam : un e-mail par problème (clé stable), confirmé sur deux relevés consécutifs (pas d'alerte sur un état
  transitoire), rappel tant qu'il dure (intervalle réglable), e-mail « résolu » quand il a disparu de deux relevés.
  Un problème qui s'aggrave (avertissement → critique) est renvoyé. Les événements (bascule HA, échec de mise à
  jour) partent une seule fois.

Source d'alerte générique (pour les jobs planifiés et tout autre composant) :
    from kstore.agent import alertes
    alertes.signaler('job:scrub-tank', 'Scrub du pool tank en erreur', detail, niveau='danger')   # problème actif
    alertes.lever('job:scrub-tank')                                                             # résolu
    alertes.signaler('job:x:1766500000', 'Échec ponctuel', evenement=True)                     # envoyé une fois
ou, depuis un script : `kstore-ctl call alerts.signal '{"key": "job:x", "title": "…", "active": true}'`.
Le titre peut être une chaîne ou {"fr": "…", "en": "…"}. Une fonction peut aussi être enregistrée :
    @alertes.source('mon-module')
    def _probs(): return [{'key': 'mon:1', 'level': 'warn', 'code': 'source', 'params': {'title': '…'}}]
"""
from __future__ import annotations

import base64
import datetime as dt
import glob
import json
import os
import re
import socket
import threading
import time
from typing import Callable

from .. import __version__
from ..schema import Alertes, DesiredState
from .plan import PlanError
from .sysrun import log, read, run, systemctl, write_atomic

DIR = '/etc/kstore/alertes'
CLE = f'{DIR}/cle'
SECRETS = f'{DIR}/secrets.json'
VAR = '/var/lib/kstore-agent/alertes'
ETAT = f'{VAR}/etat.json'
LIENS = f'{VAR}/liens.json'
SOURCES_DIR = f'{VAR}/sources'
UNIT_DIR = '/etc/systemd/system'
RAPPORT = 'kstore-rapport'
INTERVALLE = 60            # s entre deux relevés
MARGE_VOULUE = 5           # s : opération demandée notée juste avant le relevé précédent (horloges du même nœud)
CONFIRMER = 2              # relevés consécutifs avant d'alerter / de déclarer résolu
SMART_TTL = 1800           # s : smartctl relancé au plus toutes les 30 min par disque
NOMS_SECRETS = ('smtp-password', 'oauth-refresh-token', 'oauth-client-secret')
SANS_VERIF = '|certificat non vérifié'
CLE_RE = re.compile(r'^[a-z0-9][a-z0-9:._-]{0,100}$')
RANG = {'info': 0, 'warn': 1, 'danger': 2}

_lock = threading.Lock()
_statut: dict = {'last_cycle': None, 'cycle_error': None, 'running': False}
_smart: dict[str, tuple[float, dict]] = {}
_sources: dict[str, Callable[[], list[dict]]] = {}


# =============================================================================================== textes (FR / EN)
TEXTES = {
    'raid_degrade': ('RAID {name} dégradé ({degraded} disque(s) manquant(s))',
                     'RAID {name} degraded ({degraded} missing disk(s))'),
    'raid_reconstruction': ('RAID {name} en reconstruction ({action}{pct})', 'RAID {name} rebuilding ({action}{pct})'),
    'zpool_etat': ('Pool ZFS {name} : état {health}', 'ZFS pool {name}: state {health}'),
    'zpool_resilver': ('Pool ZFS {name} en reconstruction (resilver)', 'ZFS pool {name} resilvering'),
    'zpool_erreurs': ('Pool ZFS {name} : erreurs de données détectées', 'ZFS pool {name}: data errors detected'),
    'volume_plein': ('Volume {name} occupé à {pct} % (seuil {seuil} %)', 'Volume {name} {pct}% full (threshold {seuil}%)'),
    'pool_fin_plein': ('Pool fin {name} : données {data} %, métadonnées {meta} %',
                       'Thin pool {name}: data {data}%, metadata {meta}%'),
    'zpool_plein': ('Pool ZFS {name} occupé à {pct} % (seuil {seuil} %)', 'ZFS pool {name} {pct}% full (threshold {seuil}%)'),
    'smart_echec': ('Disque {disk} : contrôle SMART en échec', 'Disk {disk}: SMART health check failed'),
    'smart_degrade': ('Disque {disk} : SMART dégradé ({detail})', 'Disk {disk}: SMART degraded ({detail})'),
    'disque_absent': ('Disque {disk} absent (utilisé par {obj})', 'Disk {disk} missing (used by {obj})'),
    'ha_demon': ('Bascule automatique arrêtée : le démon de haute disponibilité de ce nœud ne répond plus',
                 'Automatic failover stopped: the high availability daemon of this node no longer answers'),
    'ha_pair_muet': ('Bascule automatique arrêtée : le démon de haute disponibilité de {peer} ne répond plus',
                     'Automatic failover stopped: the high availability daemon of {peer} no longer answers'),
    'ha_chemin': ('Surveillance de {peer} : chemin {quoi} coupé, aucune bascule', 'Monitoring of {peer}: {quoi_en} path down, no failover'),
    'ha_stockage_passif': ('{peer} est coupé du réseau de stockage : il ne peut plus prendre le service',
                           '{peer} is cut off from the storage network: it can no longer take over the service'),
    'ha_stockage_deux': ('Réseau de stockage coupé sur les deux nœuds : aucune bascule, vérifier le switch de stockage',
                         'Storage network down on both nodes: no failover, check the storage switch'),
    'ha_stockage_indecis': ('Les nœuds ne se voient plus par le réseau de stockage, cause indécise : aucune bascule',
                            'The nodes no longer see each other over the storage network, cause undetermined: no failover'),
    'ha_stockage_copie': ('{peer} sert les données mais il est coupé du réseau de stockage ; la copie de l\'autre nœud n\'est pas à jour : aucune bascule',
                          '{peer} serves the data but is cut off from the storage network; the copy on the other node is not up to date: no failover'),
    'ha_stockage_limite': ('{peer} est coupé du réseau de stockage, trop de bascules récentes : aucune nouvelle bascule automatique',
                           '{peer} is cut off from the storage network, too many recent failovers: no further automatic failover'),
    'ha_isole': ('Ce nœud a perdu la réplication et le réseau de stockage : il s\'est mis en passif ({res})',
                 'This node lost both the replication and the storage networks: it switched itself to passive ({res})'),
    'ha_copies': ('{res} : les deux nœuds ont pu recevoir des écritures pendant la coupure ; réplication arrêtée, choisir la copie à garder (page Haute disponibilité)',
                  '{res}: both nodes may have received writes during the outage; replication stopped, choose which copy to keep (High availability page)'),
    'ha_config': ('Configuration du cluster refusée par ce nœud ({raison}) : rien n\'est effacé, choisir la configuration à garder (page Haute disponibilité). {quoi}',
                  'Cluster configuration refused by this node ({raison_en}): nothing is erased, choose which configuration to keep (High availability page). {quoi}'),
    'ha_inconnus': ('Stockage présent sur les disques mais absent de la configuration, laissé tel quel : {quoi}',
                    'Storage found on the disks but missing from the configuration, left untouched: {quoi}'),
    'drbd_retard': ('Réplication {res} coupée : la copie de ce nœud n\'est plus à jour, il ne prendra pas le service avant sa resynchronisation',
                    'Replication {res} down: the copy on this node is no longer up to date, it will not take over before resynchronising'),
    'drbd_arrete': ('Réplication {res} arrêtée', 'Replication {res} stopped'),
    'drbd_deconnecte': ('Réplication {res} déconnectée (état {cs})', 'Replication {res} disconnected (state {cs})'),
    'drbd_disque': ('Réplication {res} : disque local {ds}', 'Replication {res}: local disk {ds}'),
    'drbd_synchro': ('Réplication {res} en resynchronisation ({pct} %)', 'Replication {res} resynchronising ({pct}%)'),
    'drbd_ecarts': ('Réplication {res} : le contrôle a trouvé {kib} Kio différents entre les deux copies',
                    'Replication {res}: the check found {kib} KiB that differ between the two copies'),
    'ha_bascule': ('Bascule HA : ressource {res} {old} → {new} sur {node}',
                   'HA failover: resource {res} {old} → {new} on {node}'),
    'cert_expire': ('Certificat de l\'interface : expire le {date} (dans {days} jour(s))',
                    'Web interface certificate expires on {date} (in {days} day(s))'),
    'cert_expire_passe': ('Certificat de l\'interface expiré depuis le {date}', 'Web interface certificate expired on {date}'),
    'maj_kstore_echec': ('Échec de la mise à jour de kstore {from} → {to} : {result}',
                         'kstore update {from} → {to} failed: {result}'),
    'maj_apt_echec': ('Échec de la mise à jour des paquets Debian : {error}', 'Debian package update failed: {error}'),
    'service_echec': ('Service {name} en échec', 'Service {name} failed'),
    # santé du stockage (lot A, maintenance.health()) et agrégation (lot E) — branchés à la fusion 1.7.0
    'raid_disque_panne': ('RAID {name} : disque en panne {disk}', 'RAID {name}: faulty disk {disk}'),
    'zpool_disque': ('Pool ZFS {name} : disque {disk} {state}', 'ZFS pool {name}: disk {disk} {state}'),
    'zpool_compteurs': ('Pool ZFS {name} : erreurs de lecture / écriture / somme de contrôle ({errors})',
                        'ZFS pool {name}: read / write / checksum errors ({errors})'),
    'vdo_plein': ('Volume {name} : pool VDO plein à {pct} %', 'Volume {name}: VDO pool {pct}% full'),
    'tache_echec': ('Tâche planifiée {name} ({job_kind} {target}) en échec : {detail}',
                    'Scheduled task {name} ({job_kind} {target}) failed: {detail}'),
    'tache_avert': ('Tâche planifiée {name} ({job_kind} {target}) : {detail}',
                    'Scheduled task {name} ({job_kind} {target}): {detail}'),
    'assistant_echec': ('Assistant de disques {type} sur {name} en échec : {error}',
                        'Disk wizard {type} on {name} failed: {error}'),
    'agregat_membre': ('Agrégat : membre {member} ({host}) perdu', 'Aggregate: member {member} ({host}) lost'),
    'agregat_pair': ('Agrégat : l\'autre tête du cluster {cluster} a perdu un membre',
                     'Aggregate: the other head of cluster {cluster} lost a member'),
    'source': ('{title}', '{title_en}'),
}
# Titre de l'e-mail « résolu » (bug 4, 1.7.1) : jamais les valeurs du problème (« occupé à 90 % », « recover
# 56.3 % »). RESOLU_MESURE : avec la valeur relevée au retour à la normale (mesures de collecte()) ; RESOLU : sans valeur
# (objet disparu, ou état qui n'a pas de valeur utile une fois rétabli). Code absent des deux : titre du problème.
RESOLU_MESURE = {
    'volume_plein': ('Volume {name} occupé à {pct} % (sous le seuil de {seuil} %)',
                     'Volume {name} {pct}% full (below the {seuil}% threshold)'),
    'zpool_plein': ('Pool ZFS {name} occupé à {pct} % (sous le seuil de {seuil} %)',
                    'ZFS pool {name} {pct}% full (below the {seuil}% threshold)'),
    'pool_fin_plein': ('Pool fin {name} : données {data} %, métadonnées {meta} % (sous le seuil de {seuil} %)',
                       'Thin pool {name}: data {data}%, metadata {meta}% (below the {seuil}% threshold)'),
    'zpool_etat': ('Pool ZFS {name} : état {health}', 'ZFS pool {name}: state {health}'),
    'drbd_deconnecte': ('Réplication {res} reconnectée (état {cs})', 'Replication {res} reconnected (state {cs})'),
    'drbd_disque': ('Réplication {res} : disque local {ds}', 'Replication {res}: local disk {ds}'),
}
RESOLU = {
    'drbd_ecarts': ('Réplication {res} : plus aucun écart entre les deux copies',
                    'Replication {res}: no difference left between the two copies'),
    'volume_plein': ('Volume {name} sous le seuil de {seuil} %', 'Volume {name} below the {seuil}% threshold'),
    'zpool_plein': ('Pool ZFS {name} sous le seuil de {seuil} %', 'ZFS pool {name} below the {seuil}% threshold'),
    'pool_fin_plein': ('Pool fin {name} sous le seuil de {seuil} %', 'Thin pool {name} below the {seuil}% threshold'),
    'zpool_etat': ('Pool ZFS {name} : état rétabli', 'ZFS pool {name}: state restored'),
    'drbd_deconnecte': ('Réplication {res} reconnectée', 'Replication {res} reconnected'),
    'drbd_disque': ('Réplication {res} : disque local à jour', 'Replication {res}: local disk up to date'),
    'raid_degrade': ('RAID {name} : plus aucun disque manquant', 'RAID {name}: no missing disk any more'),
    'raid_reconstruction': ('RAID {name} : reconstruction terminée', 'RAID {name}: rebuild finished'),
    'zpool_resilver': ('Pool ZFS {name} : reconstruction (resilver) terminée', 'ZFS pool {name}: resilver finished'),
    'zpool_erreurs': ('Pool ZFS {name} : plus d\'erreur de données signalée', 'ZFS pool {name}: no data error reported any more'),
    'smart_echec': ('Disque {disk} : contrôle SMART de nouveau réussi', 'Disk {disk}: SMART health check passes again'),
    'smart_degrade': ('Disque {disk} : SMART revenu à la normale', 'Disk {disk}: SMART back to normal'),
    'disque_absent': ('Disque {disk} de nouveau présent (utilisé par {obj})', 'Disk {disk} present again (used by {obj})'),
    'ha_demon': ('Bascule automatique de nouveau possible sur ce nœud', 'Automatic failover possible again on this node'),
    'ha_pair_muet': ('Bascule automatique de nouveau possible avec {peer}', 'Automatic failover possible again with {peer}'),
    'ha_chemin': ('Surveillance de {peer} : chemin {quoi} rétabli', 'Monitoring of {peer}: {quoi_en} path restored'),
    **{f'ha_stockage_{j}': ('Réseau de stockage du cluster rétabli', 'Cluster storage network restored') for j in ('passif', 'deux', 'indecis', 'copie', 'limite')},
    'ha_isole': ('Ce nœud a retrouvé le cluster ({res})', 'This node is back in the cluster ({res})'),
    'ha_copies': ('{res} : copie à garder choisie, réplication reprise', '{res}: copy to keep chosen, replication resumed'),
    'ha_config': ('Configuration du cluster de nouveau commune à ce nœud', 'Cluster configuration shared with this node again'),
    'ha_inconnus': ('Plus de stockage inconnu de la configuration', 'No storage unknown to the configuration any more'),
    'drbd_retard': ('Réplication {res} : copie de ce nœud de nouveau à jour', 'Replication {res}: copy on this node up to date again'),
    'drbd_arrete': ('Réplication {res} de nouveau active', 'Replication {res} running again'),
    'drbd_synchro': ('Réplication {res} : resynchronisation terminée', 'Replication {res}: resynchronisation finished'),
    'cert_expire': ('Certificat de l\'interface : plus d\'expiration proche', 'Web interface certificate: no longer expiring soon'),
    'cert_expire_passe': ('Certificat de l\'interface : plus expiré', 'Web interface certificate: no longer expired'),
    'service_echec': ('Service {name} de nouveau en service', 'Service {name} running again'),
    'raid_disque_panne': ('RAID {name} : plus de disque en panne ({disk})', 'RAID {name}: no faulty disk any more ({disk})'),
    'zpool_disque': ('Pool ZFS {name} : disque {disk} rétabli', 'ZFS pool {name}: disk {disk} restored'),
    'zpool_compteurs': ('Pool ZFS {name} : plus d\'erreur de lecture / écriture / somme de contrôle',
                        'ZFS pool {name}: no read / write / checksum error any more'),
    'vdo_plein': ('Volume {name} : pool VDO sous le seuil', 'Volume {name}: VDO pool below the threshold'),
    'tache_echec': ('Tâche planifiée {name} ({job_kind} {target}) : plus en échec',
                    'Scheduled task {name} ({job_kind} {target}): no longer failing'),
    'tache_avert': ('Tâche planifiée {name} ({job_kind} {target}) : plus d\'avertissement',
                    'Scheduled task {name} ({job_kind} {target}): no more warning'),
    'assistant_echec': ('Assistant de disques {type} sur {name} : plus en échec',
                        'Disk wizard {type} on {name}: no longer failing'),
    'agregat_membre': ('Agrégat : membre {member} ({host}) retrouvé', 'Aggregate: member {member} ({host}) back'),
    'agregat_pair': ('Agrégat : l\'autre tête du cluster {cluster} a retrouvé ses membres',
                     'Aggregate: the other head of cluster {cluster} has its members back'),
}
MOTS = {
    'fr': {'alert': 'PROBLÈME', 'reminder': 'RAPPEL', 'resolved': 'RÉSOLU', 'event': 'ÉVÉNEMENT',
           'danger': 'critique', 'warn': 'avertissement', 'info': 'information', 'machine': 'Machine',
           'probleme': 'Problème', 'signale': 'Problème signalé', 'etat': 'État', 'gravite': 'Gravité', 'depuis': 'Depuis', 'detail': 'Détail', 'fin': 'Fin',
           'interface': 'Interface', 'rapport_ok': 'tout est OK', 'rapport_ko': '{n} problème(s)',
           'quotidien': 'Rapport quotidien', 'hebdo': 'Rapport hebdomadaire', 'manuel': 'Rapport',
           'pied_alerte': 'Un e-mail par problème. Rappel toutes les {h} h tant qu\'il dure{res}.',
           'pied_sans_rappel': 'Un e-mail par problème, sans rappel{res}.', 'pied_res': ' ; un e-mail « résolu » suivra',
           'aucun': 'Aucun problème.', 'disques': 'Disques', 'pools': 'Agrégats (RAID, ZFS, LVM)',
           'volumes': 'Volumes et capacité', 'partages': 'Partages', 'ha': 'Haute disponibilité',
           'problemes': 'Problèmes', 'sans_ha': 'pas de cluster', 'genere': 'Généré le'},
    'en': {'alert': 'PROBLEM', 'reminder': 'REMINDER', 'resolved': 'RESOLVED', 'event': 'EVENT',
           'danger': 'critical', 'warn': 'warning', 'info': 'information', 'machine': 'Host',
           'probleme': 'Problem', 'signale': 'Reported problem', 'etat': 'State', 'gravite': 'Severity', 'depuis': 'Since', 'detail': 'Detail', 'fin': 'Ended',
           'interface': 'Web interface', 'rapport_ok': 'all OK', 'rapport_ko': '{n} problem(s)',
           'quotidien': 'Daily report', 'hebdo': 'Weekly report', 'manuel': 'Report',
           'pied_alerte': 'One e-mail per problem. Reminder every {h} h while it lasts{res}.',
           'pied_sans_rappel': 'One e-mail per problem, no reminder{res}.', 'pied_res': '; a "resolved" e-mail will follow',
           'aucun': 'No problem.', 'disques': 'Disks', 'pools': 'Pools (RAID, ZFS, LVM)',
           'volumes': 'Volumes and capacity', 'partages': 'Shares', 'ha': 'High availability',
           'problemes': 'Problems', 'sans_ha': 'no cluster', 'genere': 'Generated on'},
}


def titre(p: dict, lang: str = 'fr', gabarits: dict | None = None) -> str:
    gab = (gabarits or TEXTES).get(p.get('code'), ('{title}', '{title_en}'))[0 if lang == 'fr' else 1]
    params = dict(p.get('params') or {})
    params.setdefault('title', p.get('key', '?'))
    params.setdefault('title_en', params['title'])

    class _D(dict):
        def __missing__(self, k):
            return '?'
    return gab.format_map(_D(params))


def titre_resolu(p: dict, lang: str = 'fr') -> str:
    """Titre du « résolu » : valeur relevée au retour à la normale (p['current'], mesures de collecte()) si elle
    existe, sinon une phrase sans valeur ; jamais les valeurs du problème (bug 4)."""
    code, cur = p.get('code'), p.get('current')
    if cur and code in RESOLU_MESURE:
        return titre(dict(p, params={**(p.get('params') or {}), **cur}), lang, RESOLU_MESURE)
    if code in RESOLU:
        return titre(p, lang, RESOLU)
    return titre(p, lang)


# =============================================================================================== secrets chiffrés
def _cle() -> bytes:
    k = None
    if os.path.exists(CLE):
        with open(CLE, 'rb') as f:
            k = f.read()
    if not k or len(k) != 32:
        os.makedirs(DIR, mode=0o700, exist_ok=True)
        k = os.urandom(32)
        write_atomic(CLE, k, 0o600)
    return k


def chiffrer(nom: str, valeur: str, cle: bytes | None = None) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    n = os.urandom(12)
    return base64.b64encode(n + AESGCM(cle or _cle()).encrypt(n, valeur.encode(), nom.encode())).decode()


def dechiffrer(nom: str, blob: str, cle: bytes | None = None) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    raw = base64.b64decode(blob)
    return AESGCM(cle or _cle()).decrypt(raw[:12], raw[12:], nom.encode()).decode()


def _secrets_lire() -> dict:
    try:
        return json.loads(read(SECRETS, '{}') or '{}')
    except ValueError:
        return {}


def cible(cfg: Alertes | None) -> str:
    """Serveur, port et compte de l'envoi, certificat vérifié ou non : un secret n'est rendu que pour ceux pour lesquels il a
    été saisi."""
    if not cfg:
        return ''
    s = cfg.smtp
    return f'{s.host.lower()}|{s.port}|{s.username or ""}' + ('' if s.verify_tls else SANS_VERIF)


def secret_set(nom: str, valeur: str, cible_: str = '') -> dict:
    if nom not in NOMS_SECRETS:
        raise PlanError(f'secret {nom} inconnu')
    if not isinstance(valeur, str) or not valeur or len(valeur) > 16384 or '\x00' in valeur:
        raise PlanError('valeur de secret invalide')
    with _lock:
        s = _secrets_lire()
        s[nom] = {'v': chiffrer(nom, valeur), 'ts': int(time.time()), 'c': cible_}
        os.makedirs(DIR, mode=0o700, exist_ok=True)
        write_atomic(SECRETS, json.dumps(s), 0o600)
    return secrets_info()


def secret_clear(nom: str) -> dict:
    if nom not in NOMS_SECRETS:
        raise PlanError(f'secret {nom} inconnu')
    with _lock:
        s = _secrets_lire()
        s.pop(nom, None)
        os.makedirs(DIR, mode=0o700, exist_ok=True)
        write_atomic(SECRETS, json.dumps(s), 0o600)
    return secrets_info()


def secret_get(nom: str) -> str | None:
    e = _secrets_lire().get(nom)
    if not e:
        return None
    try:
        return dechiffrer(nom, e['v'])
    except Exception:
        return None          # clé changée (copie d'une autre machine) : secret illisible, à ressaisir


def _meme_cible(enregistree: str, voulue: str) -> bool:
    # vérification du certificat remise : le mot de passe reste ; mot de passe saisi avant le nom du compte : même serveur, même port
    return enregistree in (voulue, voulue + SANS_VERIF) or (enregistree.endswith('|') and enregistree != '|' and voulue.startswith(enregistree))


def jeton_range(valeur: str, cfg: Alertes | None) -> str:
    """Jeton de rafraîchissement Microsoft avec l'application et le locataire qui l'ont donné : format des versions précédentes,
    qu'un nœud pas encore mis à jour relit."""
    s = cfg.smtp if cfg else None
    return json.dumps({'rt': valeur, 'flow': 'code' if secret_get('oauth-client-secret') else 'device', 'ts': int(time.time()),
                       'tenant': s.oauth_tenant if s else None, 'client_id': s.oauth_client_id if s else None})


def jeton_sorti(cfg: Alertes | None) -> str | None:
    """Jeton de rafraîchissement ; None s'il a été donné à une autre application ou par un autre locataire."""
    try:
        j = json.loads(secret_get('oauth-refresh-token') or 'null')
        if j and cfg and (j['tenant'], j['client_id']) == (cfg.smtp.oauth_tenant, cfg.smtp.oauth_client_id):
            return j['rt']
    except (ValueError, KeyError, TypeError):
        pass
    return None


def secrets_pour(voulue: str) -> dict:
    """Secrets saisis pour cette cible ; ceux d'un autre serveur ou d'un autre compte ne sortent jamais. Le secret client OAuth
    ne va qu'à Microsoft : sans cible."""
    s, liens = _secrets_lire(), _liens()
    return {n: secret_get(n) for n in NOMS_SECRETS if n in s and
            (n == 'oauth-client-secret' or _meme_cible(_liee(n, s[n], liens) or '', voulue))}


def _liens() -> dict:
    try:
        d = json.loads(read(LIENS, '{}') or '{}')
    except ValueError:
        return {}
    return {k: v for k, v in d.items() if isinstance(v, list) and len(v) == 2} if isinstance(d, dict) else {}


def _liee(nom: str, x: dict, liens: dict) -> str | None:
    if 'c' in x:
        return str(x['c'] or '')
    v, c = liens.get(nom) or (None, None)
    return c if v == x['v'] else None


def _recopie_du_pair() -> bool:
    from . import ha
    return bool(ha.conf()) and ha.state()['role'] != 'active'


def lier_secrets(cfg: Alertes | None):
    """Secrets des versions jusqu'à 1.9.12 (sans cible), et compte ajouté après le mot de passe : liés au serveur appliqué. Nœud qui
    reçoit l'état de son pair : lien gardé à part. Les secrets entrent dans l'empreinte de l'état ; changés ici, l'actif encore en
    1.9.12 les recopierait sans fin et refuserait la maintenance."""
    c = cible(cfg)
    if not c:
        return
    with _lock:
        s, liens = _secrets_lire(), _liens()
        a_lier = [n for n, x in s.items() if (d := _liee(n, x, liens)) is None or (d != c and _meme_cible(d, c))]
        if a_lier and _recopie_du_pair():
            os.makedirs(VAR, mode=0o700, exist_ok=True)
            write_atomic(LIENS, json.dumps({**liens, **{n: [s[n]['v'], c] for n in a_lier if 'c' not in s[n]}}), 0o600)
        elif a_lier:
            for n in a_lier:
                s[n]['c'] = c
            write_atomic(SECRETS, json.dumps(s), 0o600)


def secrets_info() -> dict:
    s = _secrets_lire()
    return {n: (s[n].get('ts') if n in s else None) for n in NOMS_SECRETS}


def bundle() -> dict | None:
    """Haute disponibilité : clé et secrets (chiffrés) recopiés sur le pair avec l'état."""
    if not os.path.exists(SECRETS) or not os.path.exists(CLE):
        return None
    with open(CLE, 'rb') as f:
        k = f.read()
    return {'cle': base64.b64encode(k).decode(), 'secrets': read(SECRETS) or '{}'}


def controler(b: dict | None):
    if not b:
        return
    try:
        bon = len(base64.b64decode(b['cle'])) == 32 and isinstance(json.loads(b['secrets']), dict)
    except (KeyError, ValueError, TypeError):
        bon = False
    if not bon:
        raise PlanError('alertes : clé ou secrets reçus invalides')


def recevoir(b: dict | None):
    controler(b)
    if not b:
        for f in (SECRETS, CLE):
            if os.path.exists(f):
                os.unlink(f)
        return
    k = base64.b64decode(b['cle'])
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    write_atomic(CLE, k, 0o600)
    write_atomic(SECRETS, b['secrets'], 0o600)


# =============================================================================================== machine et destinataires
def _nom_machine() -> str:
    return socket.gethostname()


def _ip_principale() -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(('192.0.2.1', 9))          # aucune donnée envoyée : choix de l'adresse source seulement
            return s.getsockname()[0]
    except OSError:
        return None


def destinataires(cfg: Alertes | None, quoi: str) -> list[str]:
    if not cfg:
        return []
    return [d.address for d in cfg.recipients if d.kind in (quoi, 'both')]


# =============================================================================================== relevé des problèmes
def _p(key: str, level: str, code: str, **params) -> dict:
    return {'key': key, 'level': level, 'code': code, 'params': params}


def problemes_stockage(obs: dict, seuil: int, zstatus: dict | None = None, sync: dict | None = None,
                       mesures: dict | None = None) -> list[dict]:
    """RAID, ZFS, volumes et pools fins (pur : testé). zstatus : sortie de `zpool status <pool>` ; sync : % de
    reconstruction md par nom. mesures (facultatif, rempli) : valeur actuelle par clé de problème, problème ou pas
    (titre du « résolu », bug 4)."""
    out = []
    m_ = mesures if mesures is not None else {}
    for r in (obs.get('raids') or {}).values():
        if str(r.get('degraded', '0')) not in ('0', ''):
            out.append(_p(f'raid:{r["name"]}:degrade', 'danger', 'raid_degrade', name=r['name'], degraded=r['degraded']))
        if r.get('sync_action') in ('recover', 'resync', 'reshape'):
            pct = (sync or {}).get(r['name'])
            out.append(_p(f'raid:{r["name"]}:reconstruction', 'warn', 'raid_reconstruction', name=r['name'],
                          action=r['sync_action'], pct=f' {pct} %' if pct is not None else ''))
    for z in (obs.get('zpools') or {}).values():
        if z.get('health'):
            m_[f'zpool:{z["name"]}:etat'] = {'name': z['name'], 'health': z['health']}
        if z.get('health') and z['health'] != 'ONLINE':
            out.append(_p(f'zpool:{z["name"]}:etat', 'danger', 'zpool_etat', name=z['name'], health=z['health']))
        st = (zstatus or {}).get(z['name']) or ''
        if re.search(r'resilver in progress', st):
            out.append(_p(f'zpool:{z["name"]}:resilver', 'warn', 'zpool_resilver', name=z['name']))
        m = re.search(r'^errors: (.+)$', st, re.M)
        if m and not m[1].startswith('No known data errors'):
            out.append(_p(f'zpool:{z["name"]}:erreurs', 'danger', 'zpool_erreurs', name=z['name'], detail=m[1].strip()))
        if z.get('size') and z.get('alloc') is not None:
            pct = round(z['alloc'] * 100 / z['size'])
            m_[f'zpool:{z["name"]}:plein'] = {'name': z['name'], 'pct': pct, 'seuil': seuil}
            if pct >= seuil:
                out.append(_p(f'zpool:{z["name"]}:plein', 'danger' if pct >= 95 else 'warn', 'zpool_plein',
                              name=z['name'], pct=pct, seuil=seuil))
    for v in (obs.get('volumes') or {}).values():
        if v.get('fs') in (None, 'none'):
            continue
        u = v.get('used')
        size = v.get('fs_size') or ((u or 0) + (v.get('avail') or 0) if v.get('avail') is not None else None)
        if u is None or not size:
            continue
        pct = round(u * 100 / size)
        m_[f'volume:{v["name"]}:plein'] = {'name': v['name'], 'pct': pct, 'seuil': seuil}
        if pct >= seuil:
            out.append(_p(f'volume:{v["name"]}:plein', 'danger' if pct >= 95 else 'warn', 'volume_plein',
                          name=v['name'], pct=pct, seuil=seuil))
    for vg in (obs.get('vgs') or {}).values():
        tp = vg.get('thin_pool')
        if not tp:
            continue
        d, m = round(tp.get('data_percent') or 0), round(tp.get('metadata_percent') or 0)
        m_[f'thin:{vg["name"]}:plein'] = {'name': f'{vg["name"]}/{tp["name"]}', 'data': d, 'meta': m, 'seuil': seuil}
        if max(d, m) >= seuil:
            out.append(_p(f'thin:{vg["name"]}:plein', 'danger' if max(d, m) >= 95 else 'warn', 'pool_fin_plein',
                          name=f'{vg["name"]}/{tp["name"]}', data=d, meta=m, seuil=seuil))
    return out


def problemes_smart(disks: list[dict], smart: dict) -> list[dict]:
    """SMART en échec (critique) ou dégradé : secteurs réalloués / en attente / non corrigibles, NVMe en alerte."""
    out = []
    for d in disks:
        if d.get('virtual') or d.get('media') == 'sd':
            continue
        s = smart.get(d.get('path')) or {}
        if not s or s.get('error'):
            continue
        nom = d['name'] + (f" ({d['model']})" if d.get('model') else '')
        cle = d.get('byid') or d.get('path')
        st = s.get('smart_status') or {}
        if st.get('passed') is False:
            out.append(_p(f'smart:{cle}:echec', 'danger', 'smart_echec', disk=nom))
            continue
        det = []
        for a in ((s.get('ata_smart_attributes') or {}).get('table') or []):
            raw = (a.get('raw') or {}).get('value') or 0
            if a.get('id') in (5, 197, 198) and raw:
                det.append(f"{a.get('name') or a.get('id')}={raw}")
        nv = s.get('nvme_smart_health_information_log') or {}
        if nv.get('critical_warning'):
            out.append(_p(f'smart:{cle}:echec', 'danger', 'smart_echec', disk=nom))
            continue
        if (nv.get('percentage_used') or 0) >= 90:
            det.append(f"usure {nv['percentage_used']} %")
        if nv.get('media_errors'):
            det.append(f"media_errors={nv['media_errors']}")
        if det:
            out.append(_p(f'smart:{cle}:degrade', 'warn', 'smart_degrade', disk=nom, detail=', '.join(det)))
    return out


def disques_absents(applied: DesiredState, disks: list[dict]) -> list[dict]:
    presents = {d.get('byid') for d in disks}
    out = []
    usages = [(d, f'RAID {r.name}') for r in applied.raids for d in r.disks]
    usages += [(d, f'pool {z.name}') for z in applied.zpools for d in z.disks if d.startswith('/dev/disk/')]
    usages += [(p, f'groupe {vg.name}') for vg in applied.volume_groups for p in vg.pvs if p.startswith('/dev/disk/')]
    usages += [(v.disk, f'volume {v.name}') for v in applied.volumes if v.disk]
    for d, obj in usages:
        if d not in presents:
            out.append(_p(f'disque:{d}:absent', 'danger', 'disque_absent', disk=d.replace('/dev/disk/by-id/', ''), obj=obj))
    return out


def _ressources_ha(st: dict) -> dict:
    if not st.get('enabled'):
        return {}
    if st.get('ressources'):
        return {r: x for r, x in st['ressources'].items()}
    return {'kha': {'role': st.get('role'), 'drbd': st.get('drbd') or {}}}


CHEMINS_HA = {'repl': ('de la réplication', 'replication'), 'mgmt': ('du management', 'management'), 'st': ('du stockage', 'storage')}


RAISONS_CONFIG = {'ancien': ('plus ancienne que la sienne', 'older than its own'),
                  'perte': ('du stockage de ce nœud y manque, sans suppression confirmée', 'storage of this node is missing from it, with no confirmed deletion'),
                  'sans_numero': ('envoyée par une version d\'avant, du stockage de ce nœud y manque', 'sent by an earlier version, storage of this node is missing from it'),
                  'incomplet': ('il y manque des fichiers que ce nœud a encore', 'it lacks files this node still has')}


def problemes_ha(st: dict, avant: dict | None, node: str, depuis: float | None = None,
                mesures: dict | None = None) -> tuple[list[dict], dict]:
    """DRBD arrêté / déconnecté / disque non à jour / resynchronisation ; bascule (rôle d'une ressource changé).
    Maintenance coupée (lot G) : réplication coupée volontairement ici (coupe_repl) ou pair noté en maintenance coupée
    (pairs_coupes) → ni « déconnectée » ni « disque non à jour » (aucun e-mail pendant une maintenance voulue).
    Bascule voulue (V13, 1.7.1) : pas d'événement « Bascule HA » quand le démon kstore-ha a noté une opération
    demandée (maintenance, « Basculer vers », arrêt / reprise du cluster, ici ou sur un autre nœud) depuis le relevé
    précédent (depuis) : st['volontaire_t'] ; une panne réelle (aucune opération demandée) est toujours signalée."""
    out = []
    roles = {}
    coupe = bool(st.get('coupe_repl') or st.get('pairs_coupes'))
    for r, x in _ressources_ha(st).items():
        d = x.get('drbd') or {}
        roles[r] = x.get('role')
        if not d.get('up'):
            out.append(_p(f'drbd:{r}:arrete', 'danger', 'drbd_arrete', res=r))
            continue
        cs, ds = d.get('cs') or '?', d.get('disk') or '?'
        if mesures is not None:                   # valeurs actuelles pour le titre du « résolu » (bug 4)
            mesures[f'drbd:{r}:deconnecte'] = {'res': r, 'cs': cs}
            mesures[f'drbd:{r}:disque'] = {'res': r, 'ds': ds}
        if cs in ('SyncSource', 'SyncTarget', 'PausedSyncS', 'PausedSyncT'):
            out.append(_p(f'drbd:{r}:synchro', 'warn', 'drbd_synchro', res=r, pct=d.get('sync', '?')))
        elif cs != 'Connected' and not coupe:
            out.append(_p(f'drbd:{r}:deconnecte', 'danger', 'drbd_deconnecte', res=r, cs=cs))
        if ds not in ('UpToDate', '?') and cs not in ('SyncTarget', 'PausedSyncT') and not coupe:
            out.append(_p(f'drbd:{r}:disque', 'danger', 'drbd_retard' if ds == 'Outdated' else 'drbd_disque', res=r, ds=ds))
        # contrôle de la réplication (verify-alg) : des blocs diffèrent alors que les deux copies se disent à jour —
        # un écart que DRBD ne recopiera pas de lui-même. Sans alerte, il n'était visible que si un administrateur
        # relisait la page après avoir lancé la vérification (revue A1-4).
        try:
            kib = int(d.get('oos_kib') or 0)
        except (TypeError, ValueError):
            kib = 0
        if kib > 0 and cs in ('Connected', 'VerifyS', 'VerifyT'):
            out.append(_p(f'drbd:{r}:ecarts', 'danger', 'drbd_ecarts', res=r, kib=kib))
    out += [_p(f'ha:isole:{r}', 'danger', 'ha_isole', res=r) for r in st.get('isoles') or {}]
    out += [_p(f'ha:copies:{r}', 'danger', 'ha_copies', res=r) for r in st.get('sb') or {}]
    f = st.get('etat_refus') or {}
    if f:
        fr, en = RAISONS_CONFIG[f['motif']]
        out.append(_p(f'ha:config:{f["motif"]}', 'danger', 'ha_config', raison=fr, raison_en=en, quoi=', '.join([*(f.get('pertes') or []), *(f.get('manque') or [])])[:400]))
    if st.get('etat_inconnus'):
        out.append(_p('ha:inconnus', 'danger', 'ha_inconnus', quoi=', '.join(st['etat_inconnus'])[:400]))
    b = st.get('bascule') or {}
    if b and not b.get('local'):
        out.append(_p('ha:demon', 'danger', 'ha_demon'))
    out += [_p(f'ha:pair:{n}', 'danger', 'ha_pair_muet', peer=n) for n in b.get('muets') or []]
    out += [_p(f'ha:stockage:{j}', 'warn' if j == 'passif' else 'danger', f'ha_stockage_{j}', peer=n) for j, n in (b.get('stockage') or {}).values()]
    out += [_p(f'ha:chemin:{n}:{k}', 'warn', 'ha_chemin', peer=n, quoi=CHEMINS_HA[k][0], quoi_en=CHEMINS_HA[k][1])
            for n, ks in (b.get('chemins') or {}).items() for k in ks]
    voulue = depuis is not None and float(st.get('volontaire_t') or 0) >= depuis - MARGE_VOULUE
    for r, role in roles.items():
        old = (avant or {}).get(r)
        if old and role and old != role and not voulue:
            ev = _p(f'ha:{r}:bascule:{int(time.time())}', 'warn', 'ha_bascule', res=r, old=old, new=role, node=node)
            ev['event'] = True
            out.append(ev)
    return out, roles


# santé du stockage du lot A : seulement ce que problemes_stockage ne relève pas déjà (RAID dégradé, état et
# reconstruction ZFS, resilver y sont)
SANTE = {'raid.faulty': 'raid_disque_panne', 'zpool.disk': 'zpool_disque', 'zpool.errors': 'zpool_compteurs',
         'vdo.full': 'vdo_plein', 'job.error': 'tache_echec', 'job.warning': 'tache_avert',
         'maintenance.failed': 'assistant_echec'}


def problemes_sante(h: dict | None) -> list[dict]:
    """Problèmes de maintenance.health() (GET /api/storage/health) : disque en panne d'un RAID ou d'un pool, compteurs
    d'erreurs ZFS, pool VDO plein, tâche planifiée en échec ou en avertissement, assistant de disques en échec (pur)."""
    out = []
    for p in (h or {}).get('problems') or []:
        code = SANTE.get(p.get('kind'))
        if not code or p.get('severity') not in ('critical', 'warning'):
            continue
        prm = {k: (str(v)[:200] if isinstance(v, str) else v) for k, v in (p.get('params') or {}).items()}
        prm['name'] = p.get('object') or '?'
        suffixe = f':{prm["disk"]}' if prm.get('disk') else ''
        out.append(_p(f'sante:{p["kind"]}:{prm["name"]}{suffixe}', 'danger' if p['severity'] == 'critical' else 'warn',
                      code, **prm))
    return out


def problemes_agregat(s: dict | None) -> list[dict]:
    """Agrégation (lot E, agregat.status()) : membre perdu vu par cette tête ; en HA, l'autre tête a perdu un membre
    (son dernier battement) (pur)."""
    head = (s or {}).get('head')
    if not head:
        return []
    out = [_p(f'agregat:{m["name"]}:perdu', 'danger', 'agregat_membre', member=m['name'],
              host=m.get('host') or m.get('address') or '?')
           for m in head.get('members') or [] if m.get('state') == 'perdu']
    hh = head.get('ha') or {}
    if hh.get('peer_agregat_ok') is False:
        out.append(_p('agregat:pair:perdu', 'warn', 'agregat_pair', cluster=hh.get('cluster') or '?'))
    return out


def probleme_cert(info: dict, jours: int, now: float | None = None) -> list[dict]:
    if not info.get('present') or not info.get('not_after'):
        return []
    fin = dt.datetime.fromisoformat(info['not_after'])
    reste = (fin.timestamp() - (now or time.time())) / 86400
    date = fin.astimezone().strftime('%Y-%m-%d')
    if reste < 0:
        return [_p('cert:interface', 'danger', 'cert_expire_passe', date=date)]
    if reste < jours:
        return [_p('cert:interface', 'danger' if reste < 3 else 'warn', 'cert_expire', date=date, days=int(reste))]
    return []


def probleme_maj(st: dict) -> list[dict]:
    if st.get('state') == 'rolled_back' and st.get('ended'):
        e = _p(f'maj:kstore:{st["ended"]}', 'danger', 'maj_kstore_echec', **{'from': st.get('from') or '?',
               'to': st.get('to') or '?', 'result': st.get('result') or ''})
        e['event'] = True
        return [e]
    return []


def problemes_services(services: list[dict], applied: DesiredState) -> list[dict]:
    objets = {'nfs': applied.nfs_exports, 'smb': applied.smb_shares, 'iscsi': applied.iscsi_targets,
              'nvmet': applied.nvme_subsystems}
    out = []
    for s in services:
        k = s.get('service')
        if k in objets and objets[k] and s.get('active') == 'failed':
            out.append(_p(f'service:{k}', 'danger', 'service_echec', name=s.get('unit') or k))
    return out


# ----------------------------------------------------------------------------------------- sources génériques
def source(nom: str):
    """Décorateur : enregistre une fonction qui renvoie une liste de problèmes {key, level, code, params[, event]}."""
    def deco(fn):
        _sources[nom] = fn
        return fn
    return deco


def _titre_src(t) -> tuple[str, str]:
    if isinstance(t, dict):
        fr = str(t.get('fr') or t.get('en') or '')
        return fr, str(t.get('en') or fr)
    return str(t or ''), str(t or '')


def signaler(cle: str, titre_: str | dict, detail: str = '', niveau: str = 'danger', evenement: bool = False) -> dict:
    """Problème remonté par un autre composant (job planifié…). Reste actif jusqu'à lever(cle) ; un événement part une
    seule fois."""
    if not CLE_RE.fullmatch(cle or ''):
        raise PlanError('clé de source d\'alerte invalide ([a-z0-9:._-], 100 caractères)')
    if niveau not in RANG:
        raise PlanError('niveau : info, warn ou danger')
    fr, en = _titre_src(titre_)
    if not fr or len(fr) > 300 or len(en) > 300 or len(detail or '') > 4000:
        raise PlanError('titre (300 caractères) ou détail (4000) invalide')
    os.makedirs(SOURCES_DIR, mode=0o700, exist_ok=True)
    e = {'key': cle, 'title': fr, 'title_en': en, 'detail': detail or '', 'level': niveau, 'event': bool(evenement),
         'ts': int(time.time())}
    write_atomic(f'{SOURCES_DIR}/{cle}.json', json.dumps(e, ensure_ascii=False), 0o600)
    return e


def niveau_garde(cle: str, niveau: str) -> str:
    """Niveau d'une alerte réécrite par le service : jamais plus bas que celui en place."""
    if niveau not in RANG:
        raise PlanError('niveau : info, warn ou danger')
    try:
        avant = json.loads(read(f'{SOURCES_DIR}/{cle}.json', '') or '{}').get('level')
    except (ValueError, AttributeError):
        avant = None
    return avant if avant in RANG and RANG[avant] > RANG[niveau] else niveau


def lever(cle: str) -> bool:
    if not CLE_RE.fullmatch(cle or ''):
        raise PlanError('clé de source d\'alerte invalide')
    f = f'{SOURCES_DIR}/{cle}.json'
    if os.path.exists(f):
        os.unlink(f)
        return True
    return False


def problemes_sources() -> list[dict]:
    out = []
    for f in sorted(glob.glob(f'{SOURCES_DIR}/*.json')):
        try:
            e = json.loads(read(f) or '{}')
        except ValueError:
            continue
        cle = e.get('key') or os.path.basename(f)[:-5]
        p = _p(f'src:{cle}' + (f':{e.get("ts")}' if e.get('event') else ''), e.get('level') or 'danger', 'source',
               title=e.get('title') or cle, title_en=e.get('title_en') or e.get('title') or cle, detail=e.get('detail', ''))
        if e.get('event'):
            p['event'] = True
            p['fichier'] = f
        out.append(p)
    for nom, fn in list(_sources.items()):
        try:
            for p in fn() or []:
                out.append({'key': f'src:{nom}:{p["key"]}', 'level': p.get('level', 'danger'),
                            'code': p.get('code', 'source'), 'params': p.get('params') or {}, 'event': p.get('event', False)})
        except Exception as e:
            log(f'source d\'alerte {nom} : {e}')
    return out


def _zstatus(obs: dict) -> dict:
    out = {}
    for n in (obs.get('zpools') or {}):
        out[n] = run(['zpool', 'status', n], check=False, quiet=True, timeout=30).stdout
    return out


def _sync_md(obs: dict) -> dict:
    out = {}
    for r in (obs.get('raids') or {}).values():
        if r.get('sync_action') in ('recover', 'resync', 'reshape') and r.get('dev'):
            t = (read(f'/sys/block/{os.path.basename(r["dev"])}/md/sync_completed', '') or '').strip()
            m = re.fullmatch(r'(\d+) / (\d+)', t)
            if m and int(m[2]):
                out[r['name']] = round(int(m[1]) * 100 / int(m[2]), 1)
    return out


def smart_cache(disks: list[dict]) -> dict:
    from . import storage
    out = {}
    for d in disks:
        if d.get('virtual') or d.get('media') == 'sd' or not d.get('path'):
            continue
        t, v = _smart.get(d['path'], (0.0, {}))
        if time.time() - t > SMART_TTL:
            try:
                v = storage.smart(d['path'])
            except Exception as e:
                v = {'error': str(e)}
            _smart[d['path']] = (time.time(), v)
        out[d['path']] = v
    return out


def collecte(applied: DesiredState, etat: dict | None = None, mesures: dict | None = None) -> tuple[list[dict], dict]:
    """Tous les problèmes actuels ; renvoie aussi les rôles HA relevés (détection de bascule). mesures (facultatif,
    rempli) : valeurs actuelles par clé, pour le titre du « résolu »."""
    from . import agregat, engine, ha, maintenance, storage, system
    cfg = applied.alerts
    seuil = cfg.volume_pct if cfg else 85
    jours = cfg.cert_days if cfg else 21
    probs: list[dict] = []
    roles = (etat or {}).get('ha_roles') or {}
    erreurs = []

    def essai(nom, fn):
        try:
            fn()
        except Exception as e:
            erreurs.append(f'{nom} : {e}')

    def stock():
        obs = storage.observe()
        probs.extend(problemes_stockage(obs, seuil, _zstatus(obs), _sync_md(obs), mesures))
        engine.surveiller_absents(obs)

    def dsk():
        dks = storage.disks()
        probs.extend(problemes_smart(dks, smart_cache(dks)))
        if not ha.conf():
            probs.extend(disques_absents(applied, dks))

    def hav():
        nonlocal roles
        p, roles = problemes_ha(ha.status(), (etat or {}).get('ha_roles'), _nom_machine(), (etat or {}).get('ha_roles_t'),
                                  mesures)
        probs.extend(p)
    essai('stockage', stock)
    essai('disques', dsk)
    essai('haute disponibilité', hav)
    essai('certificat', lambda: probs.extend(probleme_cert(system.tls_info(), jours)))
    essai('mise à jour', lambda: probs.extend(probleme_maj(json.loads(read(system.SELFUPDATE_STATE, '{}') or '{}'))))
    essai('services', lambda: probs.extend(problemes_services(system.services_observe(), applied)))
    essai('sources', lambda: probs.extend(problemes_sources()))
    # branchements de la fusion 1.7.0 : santé du stockage (lot A) et agrégation (lot E)
    essai('santé du stockage', lambda: probs.extend(problemes_sante(maintenance.health())))
    essai('agrégation', lambda: probs.extend(problemes_agregat(agregat.status()) if agregat.conf() else []))
    _statut['collect_errors'] = erreurs
    return probs, roles


# =============================================================================================== anti-spam
def decider(etat: dict, probs: list[dict], now: float, cfg: Alertes | None, mesures: dict | None = None) -> list[dict]:
    """Met à jour le suivi des problèmes et renvoie les envois à faire : alert | reminder | resolved | event (pur).
    mesures : valeurs actuelles par clé (collecte()) ; un « résolu » porte la valeur du retour à la normale
    (problem['current']) et le problème tel qu'il a été signalé (problem['reported'])."""
    suivi = etat.setdefault('problems', {})
    evts = etat.setdefault('events', [])
    actions = []
    vus = set()
    rappel = (cfg.reminder_hours if cfg else 24) * 3600
    for p in probs:
        if p.get('event'):
            if p['key'] not in evts:
                actions.append({'kind': 'event', 'key': p['key'], 'problem': p})
            continue
        vus.add(p['key'])
        e = suivi.get(p['key'])
        if e is None:
            e = suivi[p['key']] = {'first': now, 'seen': 0, 'missing': 0, 'notified_at': None, 'notified_level': None,
                                   'reminders': 0}
        e.update(seen=e['seen'] + 1, missing=0, level=p['level'], code=p['code'], params=p.get('params') or {},
                 last=now)
        if e['notified_at'] is None:
            if e['seen'] >= CONFIRMER:
                actions.append({'kind': 'alert', 'key': p['key'], 'problem': p})
        elif RANG.get(p['level'], 0) > RANG.get(e.get('notified_level') or 'info', 0):
            actions.append({'kind': 'alert', 'key': p['key'], 'problem': p})
        elif rappel and now - e['notified_at'] >= rappel:
            actions.append({'kind': 'reminder', 'key': p['key'], 'problem': p})
    for k in list(suivi):
        if k in vus:
            continue
        e = suivi[k]
        e['missing'] = e.get('missing', 0) + 1
        if e['missing'] >= CONFIRMER:
            if e.get('notified_at') is not None and (cfg.resolved if cfg else True):
                actions.append({'kind': 'resolved', 'key': k, 'problem': {
                    'key': k, 'level': e.get('notified_level') or e.get('level'), 'code': e.get('code'),
                    'params': e.get('params'), 'reported': e.get('notified_params') or e.get('params'),
                    'current': (mesures or {}).get(k)}})
            else:
                suivi.pop(k)
    return actions


def apres_envoi(etat: dict, action: dict, now: float, envoye: bool = True):
    """Envoi réussi (ou impossible faute de destinataire, envoye=False : on oublie l'événement / le résolu)."""
    suivi = etat.setdefault('problems', {})
    k = action['key']
    if action['kind'] == 'event':
        etat['events'] = (etat.setdefault('events', []) + [k])[-300:]
        f = action['problem'].get('fichier')
        if f and os.path.exists(f):
            os.unlink(f)
    elif action['kind'] == 'resolved':
        suivi.pop(k, None)
    elif envoye and k in suivi:
        e = suivi[k]
        if action['kind'] == 'reminder':
            e['reminders'] = e.get('reminders', 0) + 1
        e['notified_at'] = now
        e['notified_level'] = action['problem']['level']
        e['notified_params'] = action['problem'].get('params') or {}


# =============================================================================================== contenu des e-mails
def _date(ts: float | None) -> str:
    return time.strftime('%Y-%m-%d %H:%M %Z', time.localtime(ts)) if ts else '—'


def _lien() -> str:
    ip = _ip_principale()
    return f'https://{ip}/#/alerts' if ip else ''


def courriel_alerte(cfg: Alertes, action: dict, suivi: dict | None) -> tuple[str, str]:
    """Sujet (le socle commun ajoute « [kstore] » devant) et texte."""
    lg = cfg.lang
    w = MOTS[lg]
    p = action['problem']
    resolu = action['kind'] == 'resolved'
    t = titre_resolu(p, lg) if resolu else titre(p, lg)
    host = _nom_machine()
    sujet = f'{host} : {w[action["kind"]]} : {t}' if lg == 'fr' else f'{host}: {w[action["kind"]]}: {t}'
    lignes = [f'{w["machine"]} : {host} (kstore {__version__})']
    if resolu:       # état au retour à la normale, puis le problème tel qu'il avait été signalé
        lignes += [f'{w["etat"]} : {t}', f'{w["signale"]} : {titre(dict(p, params=p.get("reported") or p.get("params")), lg)}']
    else:
        lignes.append(f'{w["probleme"]} : {t}')
    lignes.append(f'{w["gravite"]} : {w.get(p.get("level") or "info", p.get("level"))}')
    if suivi and suivi.get('first'):
        lignes.append(f'{w["depuis"]} : {_date(suivi["first"])}')
    if action['kind'] == 'resolved':
        lignes.append(f'{w["fin"]} : {_date(time.time())}')
    det = (p.get('params') or {}).get('detail')
    if det and not resolu:
        lignes.append(f'{w["detail"]} : {det}')
    lien = _lien()
    if lien:
        lignes.append(f'{w["interface"]} : {lien}')
    if action['kind'] in ('alert', 'reminder'):
        res = w['pied_res'] if cfg.resolved else ''
        lignes += ['', (w['pied_alerte'].format(h=cfg.reminder_hours, res=res) if cfg.reminder_hours
                        else w['pied_sans_rappel'].format(res=res))]
    if lg == 'en':
        lignes = [x.replace(' : ', ': ', 1) for x in lignes]
    return sujet, '\n'.join(lignes) + '\n'


def donnees_rapport(applied: DesiredState) -> dict:
    from . import ha, storage
    obs = storage.observe()
    dks = storage.disks()
    sm = smart_cache(dks)
    try:
        hst = ha.status()
    except Exception as e:
        hst = {'enabled': False, 'error': str(e)}
    return {'obs': obs, 'disks': dks, 'smart': sm, 'ha': hst, 'applied': applied}


def _taille(n) -> str:
    if n is None:
        return '—'
    n = float(n)
    for u in ('o', 'Kio', 'Mio', 'Gio', 'Tio', 'Pio'):
        if abs(n) < 1024 or u == 'Pio':
            return f'{n:.0f} {u}' if u == 'o' else f'{n:.1f} {u}'
        n /= 1024
    return '?'


def rapport_contenu(lg: str, d: dict, probs: list[dict], quoi: str) -> tuple[str, str]:
    """Sujet et texte du rapport (pur à partir des données relevées : testé)."""
    from ..api.dashboard import smart_brief
    w = MOTS[lg]
    en = lg == 'en'
    host = _nom_machine()
    actifs = [p for p in probs if not p.get('event')]
    etat_txt = w['rapport_ok'] if not actifs else w['rapport_ko'].format(n=len(actifs))
    nom = {'daily': w['quotidien'], 'weekly': w['hebdo']}.get(quoi, w['manuel'])
    sujet = f'{host}{":" if en else " :"} {nom}, {etat_txt}'
    sections: list[tuple[str, list[str], list[list[str]]]] = []
    probs_tri = sorted(actifs, key=lambda p: -RANG.get(p['level'], 0))
    sections.append((w['problemes'], [w['gravite'], w['probleme']],
                     [[w.get(p['level'], p['level']), titre(p, lg)] for p in probs_tri]))
    rows = []
    for x in d['disks']:
        sb = smart_brief(d['smart'].get(x.get('path')), bool(x.get('virtual')), x.get('media'))
        etat_smart = {'ok': 'OK', 'fail': 'FAIL', 'na': 'n/a', 'unknown': '?'}[sb['state']]
        rows.append([x['name'], x.get('model') or '—', _taille(x.get('size')), etat_smart,
                     'système' if x.get('os') and not en else 'system' if x.get('os') else ''])
    sections.append((w['disques'], ['Disque' if not en else 'Disk', 'Modèle' if not en else 'Model',
                                    'Taille' if not en else 'Size', 'SMART', ''], rows))
    obs = d['obs']
    rows = []
    for r in (obs.get('raids') or {}).values():
        ok = str(r.get('degraded', '0')) == '0'
        rows.append([f'RAID {r.get("level")}', r['name'], _taille(r.get('size')),
                     ('OK' if ok else ('dégradé' if not en else 'degraded')) + (f' ({r["sync_action"]})'
                                                                                 if r.get('sync_action') not in ('', 'idle', None) else '')])
    for z in (obs.get('zpools') or {}).values():
        rows.append(['ZFS', z['name'], f'{_taille(z.get("alloc"))} / {_taille(z.get("size"))}', z.get('health') or '?'])
    for vg in (obs.get('vgs') or {}).values():
        if 'kstore' not in (vg.get('tags') or []) and not any(x.name == vg['name'] for x in d['applied'].volume_groups):
            continue
        rows.append(['LVM', vg['name'], f'{_taille(vg.get("size"))} ({_taille(vg.get("free"))} libre)' if not en else
                     f'{_taille(vg.get("size"))} ({_taille(vg.get("free"))} free)', 'OK'])
    sections.append((w['pools'], ['Type', 'Nom' if not en else 'Name', 'Taille' if not en else 'Size',
                                  'État' if not en else 'State'], rows))
    rows = []
    for v in (obs.get('volumes') or {}).values():
        if v.get('fs') in (None, 'none'):
            rows.append([v['name'], 'bloc' if not en else 'block', _taille(v.get('size')), '—'])
            continue
        u = v.get('used')
        size = v.get('fs_size') or ((u or 0) + (v.get('avail') or 0) if v.get('avail') is not None else None)
        pct = f'{round(u * 100 / size)} %' if u is not None and size else '—'
        rows.append([v['name'], v.get('fs') or '?', f'{_taille(u)} / {_taille(size)}', pct])
    sections.append((w['volumes'], ['Volume', 'FS', 'Occupé / taille' if not en else 'Used / size', '%'], rows))
    a = d['applied']
    rows = [['NFS', e.key] for e in a.nfs_exports] + [['SMB', s.name + f' ({s.volume})'] for s in a.smb_shares]
    rows += [['iSCSI', f'{t.iqn} ({len(t.luns)} LUN)'] for t in a.iscsi_targets]
    rows += [['NVMe/TCP', f'{n.nqn} ({len(n.namespaces)} ns)'] for n in a.nvme_subsystems]
    sections.append((w['partages'], ['Type', 'Partage' if not en else 'Share'], rows))
    hst = d['ha']
    rows = []
    if hst.get('enabled'):
        for r, x in _ressources_ha(hst).items():
            dd = x.get('drbd') or {}
            rows.append([f"{hst.get('cluster', '')} · {r}", x.get('role') or '?',
                         f"{dd.get('cs', 'arrêté' if not en else 'stopped')} · {dd.get('disk', '?')}/{dd.get('peer_disk', '?')}"])
    else:
        rows.append([w['sans_ha'], '', ''])
    sections.append((w['ha'], ['Cluster', 'Rôle' if not en else 'Role', 'DRBD'], rows))
    # texte
    tl = [f'{w["machine"]} : {host} (kstore {__version__})', f'{nom} : {etat_txt}', f'{w["genere"]} {_date(time.time())}']
    if en:
        tl = [x.replace(' : ', ': ', 1) for x in tl]
    for titre_s, cols, lignes in sections:
        tl += ['', titre_s, '-' * len(titre_s)]
        if not lignes:
            tl.append(w['aucun'] if titre_s == w['problemes'] else '—')
        for ligne in lignes:
            tl.append('  ' + ' | '.join(c for c in ligne if c != '' or True).rstrip(' |'))
    lien = _lien()
    if lien:
        tl += ['', f'{w["interface"]}{":" if en else " :"} {lien}']
    return sujet, '\n'.join(tl) + '\n'


# =============================================================================================== opérations
def _etat_lire() -> dict:
    try:
        return json.loads(read(ETAT, '{}') or '{}')
    except ValueError:
        return {}


def _etat_ecrire(e: dict):
    os.makedirs(VAR, mode=0o700, exist_ok=True)
    write_atomic(ETAT, json.dumps(e, ensure_ascii=False), 0o600)


def cycle(now: float | None = None) -> dict:
    """Un relevé : problèmes, décisions anti-spam, messages à envoyer. Sans verrou de mutation tenu (un apply en cours
    fait passer le relevé : pas d'alerte sur un état intermédiaire)."""
    from . import engine
    if engine.LOCK.locked():
        return {'skipped': 'apply en cours'}
    now = now or time.time()
    applied = engine.applied()
    cfg = applied.alerts
    lier_secrets(cfg)
    with _lock:
        etat = _etat_lire()
    mesures: dict = {}
    probs, roles = collecte(applied, etat, mesures)
    to = destinataires(cfg, 'alerts') if cfg and cfg.enabled else []
    with _lock:
        etat = _etat_lire()
        etat['ha_roles'] = roles
        etat['ha_roles_t'] = now
        actions = decider(etat, probs, now, cfg, mesures)
        if not to:                       # personne à prévenir : événements et « résolu » oubliés, comme s'ils étaient partis
            for a in actions:
                if a['kind'] in ('event', 'resolved'):
                    apres_envoi(etat, a, now, envoye=False)
            actions = []
        etat['actions'] = actions        # à envoyer : décidées de nouveau à chaque relevé tant qu'elles ne sont pas parties
        _etat_ecrire(etat)
    _statut.update(last_cycle=int(now), last_actions=len(actions), cycle_error=None,
                   active=len([p for p in probs if not p.get('event')]))
    return {'problems': len(probs), 'actions': len(actions)}


def a_envoyer(applied: DesiredState) -> dict:
    """Messages à envoyer par l'API (serveur d'envoi du socle commun)."""
    cfg = applied.alerts
    if not cfg or not cfg.enabled:
        return {'to': [], 'actions': []}
    etat = _etat_lire()
    out = []
    for a in etat.get('actions') or []:
        sujet, texte = courriel_alerte(cfg, a, (etat.get('problems') or {}).get(a['key']))
        out.append({'key': a['key'], 'kind': a['kind'], 'subject': sujet, 'text': texte})
    return {'to': destinataires(cfg, 'alerts'), 'actions': out}


def confirmer(partis: list[dict]) -> dict:
    """Messages partis : anti-spam mis à jour. Un message absent de la liste sera proposé de nouveau."""
    voulus = {(str(x.get('key')), str(x.get('kind'))) for x in partis if isinstance(x, dict)}
    now, n = time.time(), 0
    with _lock:
        etat = _etat_lire()
        reste = []
        for a in etat.get('actions') or []:
            if (a['key'], a['kind']) in voulus:
                apres_envoi(etat, a, now)
                n += 1
            else:
                reste.append(a)
        etat['actions'] = reste
        _etat_ecrire(etat)
    return {'ok': True, 'n': n}


def _boucle():
    time.sleep(30)
    while True:
        try:
            cycle()
        except Exception as e:
            _statut['cycle_error'] = f'{type(e).__name__} : {e}'
            print(f'alertes : {e}', flush=True)
        time.sleep(INTERVALLE)


def retirer_minuterie():
    """Minuterie du rapport des versions jusqu'à 1.9.12 : l'heure du rapport est maintenant tenue par l'API."""
    fichiers = [f for f in (f'{UNIT_DIR}/{RAPPORT}.service', f'{UNIT_DIR}/{RAPPORT}.timer') if os.path.exists(f)]
    if fichiers:
        systemctl('disable', '--now', f'{RAPPORT}.timer', check=False)
        for f in fichiers:
            os.unlink(f)
        systemctl('daemon-reload', check=False)


def demarrer():
    if _statut.get('running'):
        return
    _statut['running'] = True
    try:
        retirer_minuterie()
    except OSError as e:
        print(f'alertes : minuterie du rapport : {e}', flush=True)
    threading.Thread(target=_boucle, daemon=True, name='alertes').start()


def rapport(applied: DesiredState, langue: str = 'fr', quoi: str = 'manual') -> dict:
    """Contenu du rapport, relevé maintenant ; envoyé par l'API."""
    probs, _ = collecte(applied, _etat_lire())
    sujet, texte = rapport_contenu(langue if langue in MOTS else 'fr', donnees_rapport(applied), probs, quoi)
    return {'subject': sujet, 'text': texte, 'to': destinataires(applied.alerts, 'report')}


def statut() -> dict:
    e = _etat_lire()
    problemes = []
    for k, x in sorted((e.get('problems') or {}).items(), key=lambda kv: -RANG.get(kv[1].get('level'), 0)):
        p = {'key': k, 'code': x.get('code'), 'params': x.get('params'), 'level': x.get('level')}
        problemes.append({'key': k, 'level': x.get('level'), 'title': titre(p, 'fr'), 'title_en': titre(p, 'en'),
                          'first': x.get('first'), 'last': x.get('last'), 'notified_at': x.get('notified_at'),
                          'reminders': x.get('reminders', 0), 'resolving': x.get('missing', 0) > 0,
                          'confirmed': x.get('seen', 0) >= CONFIRMER})
    return {'problems': problemes, 'secrets': secrets_info(), 'interval': INTERVALLE,
            **{k: v for k, v in _statut.items() if k != 'running'}}
