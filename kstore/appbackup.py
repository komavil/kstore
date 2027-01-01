"""Fichier de sauvegarde de l'application (.kbak) : tout l'état de l'appliance, distinct du fichier de configuration.

Norme commune des applis (docs/norme-sauvegarde-applis.md du workspace) :

- nom : ``kstore-<nom d'hôte>-<AAAAMMJJ-HHMMSS>-v<version>.kbak`` ;
- contenu : archive tar compressée par zstd, chiffrée en AES-256-GCM (clé scrypt N=2^15 r=8 p=1 tirée d'une phrase de
  passe), précédée d'un en-tête lisible (appli, version, date, hôte, empreinte) qui sert de données authentifiées du
  chiffrement : un en-tête modifié rend le fichier illisible ;
- dans l'archive : ``manifest.json`` en premier (chaque élément avec sa taille et son sha256 ; droits, propriétaire,
  catégorie et rôle HA en plus pour kstore), puis les éléments sous ``data/`` ; les bases SQLite sont copiées par
  l'API de sauvegarde de SQLite (cohérentes à chaud).

Format binaire ``.kbak`` v1, commun à toutes les applis (octet pour octet) ::

    KBAK1\\n
    {"format":1,"app":"kstore","version":…,"created":…,"host":…,"sha256":"<hex du tar.zst clair>",
     "kdf":{"name":"scrypt","log_n":18,"r":8,"p":1,"salt":"<base64 16 o>"},
     "cipher":{"name":"AES-256-GCM","nonce":"<base64 12 o>"}}\\n
    <chiffré AES-256-GCM du tar.zst (étiquette de 16 octets à la fin), AAD = ligne d'en-tête sans le \\n>

Ce module ne dépend ni de l'API ni du moteur : la collecte et la restauration prennent une racine (``/`` sur une
machine, un dossier temporaire dans les tests unitaires).
"""
from __future__ import annotations

import base64
import contextlib
import datetime as _dt
import fnmatch
import grp
import hashlib
import hmac
import io
import json
import os
import pwd
import re
import shutil
import sqlite3
import stat
import subprocess
import tarfile
import tempfile
import time

from ksocle import kbak as _kbak                 # format .kbak v1 commun (ksocle figé dans kstore/_vendor)
from ksocle.erreurs import ErreurSauvegarde
from ksocle.version import GENERATION, cle as _cle_version

from . import clecluster

APP = 'kstore'
MAGIC = _kbak.MAGIC
FORMAT = _kbak.FORMAT
MAX_TAILLE = 1 << 30            # 1 Gio : l'état de l'appliance tient en quelques Mio (journal d'audit compris)
PHRASE_MIN = _kbak.PHRASE_MIN
LOG_N, SCRYPT_R, SCRYPT_P = _kbak.SCRYPT['log_n'], _kbak.SCRYPT['r'], _kbak.SCRYPT['p']
NOM_RE = re.compile(r'^(?P<app>[a-z0-9-]+?)-(?P<host>[A-Za-z0-9-]{1,63})-(?P<date>\d{8}-\d{6})-v(?P<v>\d+\.\d+\.\d+(?:-(?:alpha|beta|rc))?)\.kbak$')

# --------------------------------------------------------------------------------------------- périmètre
# Arborescences reprises en entier (chemins relatifs à la racine). La restauration remplace leur contenu : un fichier
# absent de la sauvegarde est retiré, sauf s'il est exclu (il appartient alors à la machine, pas à l'état).
ARBRES = ('etc/kstore', 'var/lib/kstore', 'var/lib/kstore-agent', 'etc/exports.d', 'etc/nfs.conf.d', 'etc/drbd.d',
          'etc/chrony/sources.d', 'etc/rtslib-fb-target')
# Fichiers isolés (absents = ignorés) ; motifs glob relatifs à la racine
FICHIERS = ('etc/samba/smb.conf', 'var/lib/samba/registry.tdb', 'var/lib/samba/private/secrets.tdb',
            'var/lib/samba/private/passdb.tdb', 'var/lib/samba/winbindd_idmap.tdb', 'etc/krb5.conf',
            'etc/krb5.keytab', 'etc/nsswitch.conf', 'etc/rsyslog.d/60-kstore-distant.conf', 'etc/hostname',
            'etc/hosts', 'etc/systemd/timesyncd.conf.d/kstore.conf', 'etc/timezone', 'etc/localtime', 'etc/ssh/ssh_host_*', 'home/kstore-ops/.ssh/authorized_keys',
            # unités générées par le moteur : montages des volumes, minuteries de snapshots, tâches, réplication,
            # sauvegarde planifiée de l'application
            'etc/systemd/system/srv-kstore*.mount', 'etc/systemd/system/kstore-snap-*', 'etc/systemd/system/kstore-job-*',
            'etc/systemd/system/kstore-replication-*', 'etc/systemd/system/kstore-appbackup.timer',
            'etc/systemd/system/kstore-rapport.timer', 'etc/systemd/system/kstore-rapport.service')
# Réseau de la machine : sauvegardé, restauré seulement sur demande (une appliance neuve garde son adresse sinon)
RESEAU = ('etc/netplan/*.yaml',)
# Bases SQLite : copiées par l'API de sauvegarde (pas par lecture du fichier)
# Réglage commun du cluster (verify-alg), posé de façon coordonnée sur tous les nœuds : état de la machine, jamais
# sauvegardé ni restauré. Restauré d'une sauvegarde d'avant le réglage, il disparaissait du nœud porteur seul : les
# nœuds n'avaient plus le même verify-alg, DRBD refusait la connexion et la bascule (revue A1-10).
VERIF_DRBD = 'etc/kstore/drbd-verif.json'
# Renouvellement de la clé du cluster (kstore/clecluster.py) : nouvelle et ancienne clé pendant l'opération, empreintes
# des clés retirées ensuite. État de la machine, jamais sauvegardé ni restauré.
CLES_HA = 'etc/kstore/ha-cles.json'
# Clé de signature des sessions de l'interface : chaque machine garde la sienne. Dans une sauvegarde, elle suffisait à
# fabriquer une session d'administrateur (revue du 2026-12-29, P-3).
CLE_SESSION = 'var/lib/kstore/secrets/session.key'
MACHINE = (VERIF_DRBD, CLES_HA, CLE_SESSION)
# Accès SSH et compte console d'une image classique : jamais remis sur une appliance immuable, dont l'accès système a ses propres clés.
ACCES_CLASSIQUE = ('etc/ssh/ssh_host_*', 'home/kstore-ops/.ssh/authorized_keys')
SQLITE = ('var/lib/kstore/kstore.db',)
# Jamais sauvegardé : fichiers d'exécution, téléchargements, paquets de support, sauvegardes elles-mêmes, état propre
# à cette machine (dernière sauvegarde, essai réseau en cours, mise à jour en cours), premier démarrage
EXCLUS = ('var/lib/kstore/kstore.db-wal', 'var/lib/kstore/kstore.db-shm', 'var/lib/kstore/kstore.db-journal',
          'var/lib/kstore/support', 'var/lib/kstore/updates', 'var/lib/kstore/appbackup',
          'var/lib/kstore-agent/debs', 'var/lib/kstore-agent/netplan-avant*', 'var/lib/kstore-agent/selfupdate.json',
          'var/lib/kstore-agent/net-last-rollback.json', 'var/lib/kstore-agent/net-pending*',
          'var/lib/kstore-agent/appbackup*', 'etc/kstore/install-config.yaml', 'etc/kstore/install-config.pass',
          'etc/kstore/fault-inject', *MACHINE, '*.tmp', '*/.kstore-*', '*.lock', '*.pid', '*.sock')

# Clé du cluster HA : jamais dans une sauvegarde (revue de sécurité 1.9.3, S1-5 / S2-7 / S3-2). Avant, chaque .kbak
# d'un nœud portait /etc/kstore/ha.key et le « shared-secret » des ressources DRBD : un seul .kbak (et sa phrase de
# passe) livrait la clé partagée de TOUT le cluster — de quoi signer les messages du démon HA vers l'autre nœud et
# s'authentifier auprès de DRBD. Désormais :
# - ha.key n'est pas collecté ; partout ailleurs (ressources DRBD, témoin) la valeur d'une clé de cluster est
#   remplacée par une marque ; le manifeste porte une preuve (HMAC de la clé sur un sel) qui permet de reconnaître
#   « même cluster » sans la clé ;
# - restauration : la clé reste celle de la machine. Machine qui a la clé du cluster de la sauvegarde (restauration
#   en place d'un nœud) : tout est repris, la marque est remplacée par la clé locale. Machine sans cette clé
#   (matériel neuf, autre cluster, clé changée) : la configuration du cluster n'est pas reprise et celle de la
#   machine n'est pas touchée ; le nœud rejoint ensuite le cluster (« Rejoindre un cluster » : le jeton d'appairage
#   du nœud resté en service apporte la clé) ;
# - une sauvegarde d'avant (clé dedans) se restaure comme avant.
CLE_HA = 'etc/kstore/ha.key'
TEMOIN = 'etc/kstore/witness.json'
JAMAIS = (CLE_HA,)
CLE_MARQUE = '@kstore-cle-du-cluster-hors-sauvegarde@'
CLE_MARQUE_TEMOIN = '@kstore-cle-du-cluster-hors-sauvegarde:{}@'
CLE_PREUVE = b'kstore-kbak-cle-cluster-v2\n'
CLE_MIN = 20                    # une clé de cluster fait 43 caractères ; jamais de remplacement d'une valeur courte
# éléments propres à l'appartenance d'un nœud à un cluster (catégorie « ha » sauf le rôle de témoin)
# seuls fichiers où la marque est remplacée par la clé de la machine à la restauration (avec le témoin, traité à part)
CLE_REINJECTEE = ('etc/drbd.d/*.res',)
HA_NOEUD = ('etc/kstore/ha*', 'etc/kstore/drbd*', 'etc/drbd.d', 'etc/drbd.d/*', 'var/lib/kstore-agent/ha*')
HA_SERVICES = ('kstore-ha.service', 'kstore-drbd-arret.service')

# Étiquette de chaque élément (aperçu avant restauration) : premier motif qui correspond
CATEGORIES = (
    ('var/lib/kstore/kstore.db', 'base'), ('var/lib/kstore/secrets*', 'secrets'), ('etc/kstore/secrets*', 'secrets'),
    ('etc/kstore/tls*', 'certificats'), ('etc/kstore/syslog-ca.pem', 'certificats'), ('etc/kstore/ha*', 'ha'),
    ('etc/kstore/witness*', 'ha'), ('etc/drbd.d*', 'ha'), ('var/lib/kstore-agent/ha*', 'ha'),
    ('etc/kstore/drbd*', 'ha'), ('etc/kstore/repl*', 'replication'), ('var/lib/kstore-agent/repl*', 'replication'),
    ('etc/kstore/alertes*', 'alertes'), ('var/lib/kstore-agent/alertes*', 'alertes'), ('etc/kstore/s3*', 's3'),
    ('etc/kstore/appbackup*', 'sauvegarde'), ('etc/kstore/ad-*', 'ad'), ('etc/kstore/directory.json', 'ad'),
    ('etc/krb5*', 'ad'), ('var/lib/samba/private/secrets.tdb', 'ad'), ('var/lib/samba/winbindd_idmap.tdb', 'ad'),
    ('etc/nsswitch.conf', 'ad'), ('var/lib/samba*', 'partages'), ('etc/samba*', 'partages'), ('etc/exports*', 'partages'),
    ('etc/nfs.conf.d*', 'partages'), ('etc/rtslib-fb-target*', 'partages'), ('etc/kstore/nvmet.json', 'partages'),
    ('etc/systemd/system*', 'planifications'), ('var/lib/kstore-agent/applied.json', 'etat'),
    ('etc/netplan*', 'reseau'), ('etc/kstore/nftables.conf', 'reseau'), ('etc/hostname', 'identite'),
    ('etc/hosts', 'identite'), ('etc/ssh*', 'identite'), ('home/*', 'identite'), ('etc/timezone', 'reglages'),
    ('etc/localtime', 'reglages'), ('etc/chrony*', 'reglages'), ('etc/systemd/timesyncd*', 'reglages'), ('etc/rsyslog.d*', 'reglages'), ('*', 'reglages'),
)


class Erreur(Exception):
    """Fichier refusé (phrase de passe, intégrité, appli, version) : message destiné à l'administrateur."""


# --------------------------------------------------------------------------------------------- outils
def _exclu(rel: str) -> bool:
    return any(fnmatch.fnmatch(rel, m) or rel == m or rel.startswith(m.rstrip('*') + '/') and '*' not in m
               for m in EXCLUS)


def ha_noeud(rel: str) -> bool:
    return any(fnmatch.fnmatch(rel, m) for m in HA_NOEUD)


def empreinte_manifeste(manifest: dict) -> bytes:
    """SHA-256 du manifeste sous forme canonique, preuve de la clé du cluster mise à part. Le manifeste porte le
    SHA-256 de chaque élément de l'archive : lier la preuve à cette empreinte la lie à tout le contenu."""
    m = json.loads(json.dumps(manifest, ensure_ascii=False))
    ck = (m.get('kstore') or {}).get('cluster_key')
    if isinstance(ck, dict):
        ck['proof'] = None
    return hashlib.sha256(json.dumps(m, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()).digest()


def cle_preuve(cle: bytes, manifest: dict, sel: bytes | None = None) -> dict:
    """Preuve de possession de la clé du cluster, sans la clé : HMAC-SHA256(clé, étiquette ‖ sel aléatoire ‖
    empreinte du manifeste). Liée au contenu : recopiée dans une autre archive (autres comptes, autres fichiers),
    elle ne vaut plus rien (revue A1-2 : la preuve seule, sur un sel, se rejouait dans une archive forgée)."""
    sel = os.urandom(16) if sel is None else sel
    return {'v': 2, 'sel': sel.hex(),
            'hmac': hmac.new(cle.strip(), CLE_PREUVE + sel + empreinte_manifeste(manifest), hashlib.sha256).hexdigest()}


def cle_preuve_ok(preuve, cle: bytes | None, manifest: dict | None = None) -> bool:
    if not cle or not isinstance(preuve, dict) or not isinstance(manifest, dict) or preuve.get('v') != 2:
        return False
    try:
        sel = bytes.fromhex(str(preuve.get('sel') or ''))
    except ValueError:
        return False
    if len(sel) != 16:
        return False
    return hmac.compare_digest(str(preuve.get('hmac') or ''), cle_preuve(cle, manifest, sel)['hmac'])


def cles_machine(racine: str) -> tuple[bytes | None, dict[str, bytes]]:
    """(clé du cluster de ce nœud, {cluster: clé} des clusters dont cette machine est le témoin)."""
    cle = None
    try:
        with open(os.path.join(racine, CLE_HA), 'rb') as f:
            cle = f.read(4096).strip() or None
    except OSError:
        pass
    temoin = {}
    chemin = os.path.join(racine, TEMOIN)
    try:
        with open(chemin, encoding='utf-8') as f:
            w = json.load(f)
        if not isinstance(w, dict) or not isinstance(w.get('clusters') or {}, dict):
            raise ValueError('forme inattendue')
        for nom, c in (w.get('clusters') or {}).items():
            if not isinstance(c, dict):
                raise ValueError('forme inattendue')
            k = str(c.get('key') or '')
            if len(k) >= CLE_MIN:
                temoin[str(nom)] = k.encode()
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as e:
        # fichier du témoin présent mais inexploitable : ses clés ne seraient pas reconnues, donc pas masquées —
        # la sauvegarde s'arrête au lieu de les emporter en clair (revue T3-2)
        raise Erreur(f'configuration du témoin illisible (/{TEMOIN} : {type(e).__name__}) : sauvegarde refusée, les '
                     'clés des clusters ne pourraient pas en être retirées') from None
    return (cle if cle and len(cle) >= CLE_MIN else None), temoin


_SECRET_DRBD = re.compile(rb'(shared-secret\s+")[^"\n]*(")')


def _sans_cles(data: bytes, cle: bytes | None, temoin: dict[str, bytes], rel: str = '') -> bytes:
    """Contenu d'un fichier sans aucune clé de cluster : chaque valeur est remplacée par sa marque. Par la valeur
    (clé de ce nœud, clés des clusters dont il est le témoin) partout, et par l'emplacement dans les ressources
    DRBD (« shared-secret "…" » : une clé plus ancienne ou d'un autre cluster n'y reste pas non plus, revue T3-2)."""
    if rel == TEMOIN and b'renouvellement' in data:
        # renouvellement en cours : les deux clés d'un cluster sont dans ce fichier ; seule « key » a une marque
        w = json.loads(data)
        for c in (w.get('clusters') or {}).values():
            c.pop('renouvellement', None)
        data = json.dumps(w, indent=1).encode()
    for nom, k in temoin.items():
        if k != cle and k in data:
            data = data.replace(k, CLE_MARQUE_TEMOIN.format(nom).encode())
    if cle and cle in data:
        data = data.replace(cle, CLE_MARQUE.encode())
    if any(fnmatch.fnmatch(rel, m) for m in CLE_REINJECTEE):
        data = _SECRET_DRBD.sub(lambda m: m.group(1) + CLE_MARQUE.encode() + m.group(2), data)
    return data


def plan_cluster(ouvert: dict, cle_locale: bytes | None = None, temoin_local: dict | None = None,
                 revoquees=()) -> dict:
    """Ce que la restauration fera de la configuration du cluster, selon la sauvegarde et les clés de CETTE machine.
    format « ancien » : clé dans la sauvegarde, tout est repris tel quel. format « sans_cle » : noeud vaut
    « cle_locale » (cette machine a la clé du cluster de la sauvegarde : tout est repris avec elle), « non_repris »
    (elle ne l'a pas : configuration du cluster ni reprise ni touchée, rejoindre ensuite) ou None (sauvegarde d'une
    machine hors cluster). Rend aussi les clés à réinjecter (jamais journalisées ni rendues à l'interface : voir
    plan_public)."""
    m, membres = ouvert['manifest'].get('kstore') or {}, ouvert['membres']
    src = (m.get('extra') or {}).get('ha') or {}
    ck = m.get('cluster_key') if isinstance(m.get('cluster_key'), dict) else None
    cle_locale = cle_locale.strip() if cle_locale else None
    # sauvegarde d'avant l'entrée de cette machine dans son cluster : la restaurer l'en fait sortir, dit dans l'aperçu
    hors = 'hors_cluster' if cle_locale and not src.get('enabled') else None
    if ck is None or ('data/' + CLE_HA) in membres:
        cle_src = (membres.get('data/' + CLE_HA) or b'').strip()
        # la clé de cette machine n'est jamais remplacée par celle d'une sauvegarde : après un renouvellement, elle
        # sortirait du cluster (et y remettrait une clé retirée). Sa configuration du cluster est gardée telle quelle.
        autre = bool(cle_locale and cle_src and not hmac.compare_digest(cle_src, cle_locale)
                     or cle_src and clecluster.revoquee(cle_src.decode('latin-1')) in revoquees)
        return {'format': 'ancien', 'noeud': 'non_repris' if autre else 'tel_quel' if src.get('enabled') else None,
                'cle': None, 'temoin': {str(n): k for n, k in (temoin_local or {}).items()},
                'temoin_a_refaire': [], 'raison': 'autre_cle' if autre else hors, 'cluster': src.get('cluster'),
                'revoquees': list(revoquees)}
    noeud = raison = None
    if src.get('enabled') or ck.get('proof'):
        if cle_preuve_ok(ck.get('proof'), cle_locale, ouvert['manifest']):
            noeud = 'cle_locale'
        else:
            noeud = 'non_repris'
            raison = 'cle_absente' if not cle_locale else 'autre_cle'
    else:
        raison = hors
    temoin, a_refaire = {}, []
    for nom in ck.get('witness') or []:
        k = (temoin_local or {}).get(str(nom))
        if k and len(k) >= CLE_MIN:
            temoin[str(nom)] = k
        else:
            a_refaire.append(str(nom))
    return {'format': 'sans_cle', 'noeud': noeud, 'cle': cle_locale if noeud == 'cle_locale' else None,
            'temoin': temoin, 'temoin_a_refaire': sorted(a_refaire), 'raison': raison, 'cluster': src.get('cluster')}


def plan_public(plan: dict) -> dict:
    """Le plan sans les clés (aperçu, compte rendu, journal)."""
    return {k: plan.get(k) for k in ('format', 'noeud', 'raison', 'cluster', 'temoin_a_refaire')}


def plan_note(plan: dict) -> str | None:
    """Phrase pour l'administrateur quand la restauration ne reprend pas tout le cluster."""
    notes = []
    if plan.get('raison') == 'hors_cluster':
        notes.append('Cette sauvegarde a été faite avant que la machine rejoigne son cluster : la restaurer l\'en fait '
                     'sortir (clé et configuration du cluster retirées). Pour l\'y garder, restaurer une sauvegarde plus '
                     'récente.')
    elif plan.get('noeud') == 'non_repris':
        raison = ('cette machine a la clé d\'un autre cluster (ou la clé du cluster a changé depuis la sauvegarde)'
                  if plan.get('raison') == 'autre_cle' else 'cette machine n\'a pas la clé du cluster')
        debut = ('la clé du cluster n\'est pas dans la sauvegarde et ' if plan.get('format') == 'sans_cle' else
                 'la sauvegarde porte une autre clé que celle de cette machine : ')
        notes.append(f'Cluster {plan.get("cluster") or "?"} : {debut}{raison}. La configuration du cluster n\'est pas reprise (celle de cette machine '
                     'n\'est pas modifiée) : après la restauration, rejoindre le cluster (Haute disponibilité › '
                     '« Rejoindre un cluster », avec le jeton d\'appairage du nœud resté en service) ; si tout le '
                     'cluster est perdu, le recréer en gardant le disque.')
    if plan.get('temoin_a_refaire'):
        notes.append('Témoin : clé absente de la sauvegarde pour ' + ', '.join(plan['temoin_a_refaire'])
                     + ' ; redéclarer ce témoin avec le jeton d\'appairage de chaque cluster.')
    return ' '.join(notes) or None


def _reinjecter(rel: str, data: bytes, plan: dict) -> bytes | None:
    """Contenu à écrire : marques remplacées par les clés de la machine. None : élément à ne pas écrire (témoin
    dont aucune clé n'est connue ici)."""
    if b'@kstore-cle-du-cluster-hors-sauvegarde' not in data:
        return data
    if rel == TEMOIN:
        try:
            w = json.loads(data)
            clusters = {}
            for nom, c in (w.get('clusters') or {}).items():
                if c.get('key') == CLE_MARQUE_TEMOIN.format(nom) or c.get('key') == CLE_MARQUE:
                    k = plan['temoin'].get(nom) or (plan.get('cle') if c.get('key') == CLE_MARQUE else None)
                    if not k:
                        continue
                    c = dict(c, key=k.decode())
                clusters[nom] = c
            if not clusters:
                return None
            return json.dumps(dict(w, clusters=clusters), indent=1).encode()
        except (ValueError, AttributeError, UnicodeError):
            return None
    if not any(fnmatch.fnmatch(rel, m) for m in CLE_REINJECTEE):
        # la clé de la machine n'est remise que là où kstore l'écrit lui-même ; ailleurs la marque reste (un fichier
        # d'une archive forgée ne reçoit jamais la clé, revue A1-2)
        return data
    for nom, k in plan['temoin'].items():
        data = data.replace(CLE_MARQUE_TEMOIN.format(nom).encode(), k)
    if plan.get('cle'):
        data = data.replace(CLE_MARQUE.encode(), plan['cle'])
    return data


def _temoin_cles_locales(data: bytes, locales: dict[str, bytes], ici: bytes | None = None,
                         revoquees=()) -> bytes:
    """Témoin d'une sauvegarde : un cluster dont cette machine est déjà le témoin est gardé tel qu'il est ici (la clé de
    la sauvegarde a pu être retirée du cluster depuis), même s'il est absent de la sauvegarde."""
    try:
        w = json.loads(data)
        w_ici = json.loads(ici or b'{}')
        clusters = {}
        for nom, c in (w.get('clusters') or {}).items():
            c.pop('renouvellement', None)
            if nom in locales:
                c['key'] = locales[nom].decode()
            elif clecluster.revoquee(str(c.get('key'))) in revoquees:
                continue                        # clé retirée du cluster : ce témoin est à déclarer de nouveau
            clusters[nom] = c
        # entrée d'ici entière (nœuds remplacés, clés retirées) et port sur lequel les nœuds l'appellent
        clusters.update(w_ici.get('clusters') or {})
        if w_ici.get('clusters') and w_ici.get('port'):
            w['port'] = w_ici['port']
        return json.dumps(dict(w, clusters=clusters), indent=1).encode()
    except (ValueError, AttributeError, TypeError, UnicodeError):
        return data


def cles_contenues(ouvert: dict) -> set[str]:
    """Clés de cluster lisibles dans une sauvegarde ouverte (sauvegardes d'avant la revue du 2026-12-28) : ha.key,
    « shared-secret » des ressources DRBD, témoin, jeton d'appairage gardé dans la base. Les valeurs ne servent qu'à
    une comparaison faite par le moteur ; elles ne sont ni journalisées ni rendues."""
    membres, out = ouvert['membres'], set()

    def noter(k):
        k = k.decode('ascii', 'ignore') if isinstance(k, bytes) else str(k or '')
        if len(k.strip()) >= CLE_MIN and '@kstore-cle-du-cluster' not in k:
            out.add(k.strip())
    noter(membres.get('data/' + CLE_HA))
    for nom, data in membres.items():
        if fnmatch.fnmatch(nom, 'data/etc/drbd.d/*'):
            for m in re.finditer(rb'shared-secret\s+"([^"\n]*)"', data):
                noter(m.group(1))
    try:
        for c in (json.loads(membres.get('data/' + TEMOIN) or b'{}').get('clusters') or {}).values():
            noter(c.get('key'))
    except (ValueError, AttributeError):
        pass
    db = membres.get('data/' + SQLITE[0])
    if db:
        try:
            with sqlite_lecture_sure(db) as c:
                if 'job' in tables_reelles(c, ('job',)):
                    for (r,) in c.execute("SELECT result FROM job WHERE kind='ha.setup'").fetchmany(1000):
                        try:
                            j = (json.loads(r or 'null') or {}).get('jeton')
                            noter(json.loads(base64.urlsafe_b64decode(str(j))).get('key') if j else None)
                        except (ValueError, AttributeError, TypeError):
                            continue
        except (sqlite3.Error, Erreur) as e:
            raise Erreur(f'base de la sauvegarde illisible ({type(e).__name__})') from None
    return out


def categorie(rel: str) -> str:
    for motif, cat in CATEGORIES:
        if fnmatch.fnmatch(rel, motif) or fnmatch.fnmatch(rel, motif + '/*'):
            return cat
    return 'reglages'


def version_tuple(v: str) -> tuple[int, ...]:
    if not re.match(r'\d+\.\d+\.\d+', str(v or '')):
        raise Erreur(f'version illisible : {v!r}')
    return _cle_version(v)


def plus_ancienne(h: dict, version: str) -> bool:
    """L'en-tête vient d'une version plus ancienne que ``version`` : numéro plus petit, ou écrit avant que les numéros
    ne repartent de 0.0.1-alpha (en-tête sans génération, ksocle.version)."""
    return h.get('generation', 0) < GENERATION or version_tuple(h.get('version')) < version_tuple(version)


def nom_fichier(host: str, version: str, quand: float | None = None, app: str = APP) -> str:
    host = re.sub(r'[^A-Za-z0-9-]', '-', host or 'machine')[:63].strip('-') or 'machine'
    return f'{app}-{host}-{time.strftime("%Y%m%d-%H%M%S", time.localtime(quand if quand is not None else time.time()))}-v{version}.kbak'


def nom_valide(nom: str) -> bool:
    return bool(NOM_RE.fullmatch(nom or '')) and '/' not in nom


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cle(phrase: str, sel: bytes, log_n: int = LOG_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    return _kbak.deriver_cle(phrase, sel, int(log_n), int(r), int(p))


def _proprio(st: os.stat_result) -> tuple[str, str]:
    try:
        u = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        u = str(st.st_uid)
    try:
        g = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        g = str(st.st_gid)
    return u, g


def _ids(owner: str, group: str) -> tuple[int, int]:
    try:
        uid = pwd.getpwnam(owner).pw_uid
    except KeyError:
        uid = int(owner) if str(owner).isdigit() else 0
    try:
        gid = grp.getgrnam(group).gr_gid
    except KeyError:
        gid = int(group) if str(group).isdigit() else 0
    return uid, gid


def zstd(data: bytes, decompresser: bool = False) -> bytes:
    """Compression par l'outil zstd (paquet zstd de Debian) : python3.13 n'a pas de module zstd."""
    argv = ['zstd', '-q', '-d', '-c'] if decompresser else ['zstd', '-q', '-c', '-10', '-T0']
    p = subprocess.run(argv, input=data, capture_output=True, timeout=600)
    if p.returncode != 0:
        raise Erreur('zstd : ' + (p.stderr.decode(errors='replace').strip() or f'code {p.returncode}'))
    return p.stdout


def sqlite_copie(source: str, dest: str):
    """Copie cohérente d'une base ouverte en écriture (API de sauvegarde de SQLite), sans laisser de -wal / -shm
    appartenant à root à côté de la base d'origine (la base reste utilisable par son propriétaire)."""
    st = os.stat(source)
    src = sqlite3.connect(f'file:{source}?mode=ro', uri=True, timeout=30)
    try:
        dst = sqlite3.connect(dest)
        try:
            src.backup(dst)
            dst.execute('PRAGMA journal_mode=DELETE')
        finally:
            dst.close()
    finally:
        src.close()
    for suffixe in ('-wal', '-shm'):
        p = source + suffixe
        if os.path.exists(p):
            try:
                os.chown(p, st.st_uid, st.st_gid)
            except PermissionError:
                pass


def sqlite_sans_secrets(copie: str) -> int:
    """Copie de kstore.db destinée à l'archive : le jeton d'appairage (il contient la clé du cluster) qu'une version
    précédente écrivait dans le résultat des tâches ha.setup en est retiré, pages libérées réécrites (secure_delete +
    VACUUM) — sinon la clé sortait encore dans le .kbak, en base64 dans la base (revue A1-1). La base d'origine n'est
    pas touchée ici (l'API la purge à son démarrage). Rend le nombre de lignes corrigées."""
    c = sqlite3.connect(copie)
    try:
        if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='job'").fetchone():
            return 0
        c.execute('PRAGMA secure_delete=ON')
        n = c.execute("UPDATE job SET result=json_remove(result, '$.jeton') WHERE json_valid(result) "
                      "AND json_type(result, '$.jeton') IS NOT NULL").rowcount
        c.commit()
        if n:
            c.execute('VACUUM')
        return n
    finally:
        c.close()


# --------------------------------------------------------------------------------------------- collecte
def _lister(racine: str, reseau: bool = True) -> list[str]:
    """Chemins relatifs à sauvegarder (dossiers compris), triés, sans les exclus."""
    vus: set[str] = set()
    for a in ARBRES:
        base = os.path.join(racine, a)
        if not os.path.isdir(base) or os.path.islink(base):
            continue
        vus.add(a)
        for d, dossiers, fichiers in os.walk(base):
            reld = os.path.relpath(d, racine)
            dossiers[:] = [x for x in dossiers if not _exclu(f'{reld}/{x}')]
            for x in dossiers:
                vus.add(f'{reld}/{x}')
            for f in fichiers:
                r = f'{reld}/{f}'
                if not _exclu(r) and r not in JAMAIS:
                    vus.add(r)
    import glob
    for motif in FICHIERS + (RESEAU if reseau else ()):
        for p in glob.glob(os.path.join(racine, motif)):
            r = os.path.relpath(p, racine)
            if not _exclu(r) and (os.path.isfile(p) or os.path.islink(p)):
                vus.add(r)
    return sorted(vus)


def maintenant_iso(quand: float | None = None) -> str:
    """Date ISO 8601 locale avec décalage (« 2026-12-26T10:00:00+01:00 »), champ ``created`` de la norme."""
    return _dt.datetime.fromtimestamp(quand if quand is not None else time.time()).astimezone().isoformat(
        timespec='seconds')


def collecter(racine: str = '/', meta: dict | None = None, extra: dict | None = None) -> tuple[bytes, dict]:
    """Archive tar (non compressée) de l'état et son manifeste. ``meta`` : app, version, created, host (identiques à
    l'en-tête). ``extra`` : données hors fichiers (comptes système, services, rôle HA) relevées par l'appelant."""
    meta = dict(meta or {})
    meta.setdefault('app', APP)
    meta.setdefault('created', maintenant_iso())
    elements: list[tuple[str, bytes, int]] = []     # (membre du tar, données, mtime)
    items, files = [], []
    cle, cles_temoin = cles_machine(racine)      # jamais dans la sauvegarde (S1-5) : remplacées par une marque
    with tempfile.TemporaryDirectory(prefix='kbak-') as tmp:
        def ajouter(rel: str, data: bytes, st: os.stat_result, kind: str):
            if kind == 'file':
                data = _sans_cles(data, cle, cles_temoin, rel)
            owner, group = _proprio(st)
            membre = 'data/' + rel
            sha = _sha(data)
            elements.append((membre, data, int(st.st_mtime)))
            files.append({'path': membre, 'size': len(data), 'sha256': sha})
            items.append({'path': '/' + rel, 'kind': kind, 'sha256': sha, 'size': len(data),
                          'mode': oct(stat.S_IMODE(st.st_mode)), 'owner': owner, 'group': group,
                          'mtime': int(st.st_mtime), 'category': categorie(rel)})
        for rel in _lister(racine):
            p = os.path.join(racine, rel)
            st = os.lstat(p)
            if rel in SQLITE and stat.S_ISREG(st.st_mode):
                copie = os.path.join(tmp, 'db-' + _sha(rel.encode())[:12])
                sqlite_copie(p, copie)
                sqlite_sans_secrets(copie)
                with open(copie, 'rb') as f:
                    ajouter(rel, f.read(), st, 'sqlite')
            elif stat.S_ISLNK(st.st_mode):
                owner, group = _proprio(st)
                items.append({'path': '/' + rel, 'kind': 'symlink', 'target': os.readlink(p), 'owner': owner,
                              'group': group, 'category': categorie(rel)})
            elif stat.S_ISDIR(st.st_mode):
                owner, group = _proprio(st)
                items.append({'path': '/' + rel, 'kind': 'dir', 'mode': oct(stat.S_IMODE(st.st_mode)), 'owner': owner,
                              'group': group, 'category': categorie(rel)})
            elif stat.S_ISREG(st.st_mode):
                with open(p, 'rb', opener=lambda c, m: os.open(c, m | os.O_NOFOLLOW | os.O_NONBLOCK)) as f:
                    ajouter(rel, f.read(), st, 'file')
    manifest = {'app': meta['app'], 'version': meta.get('version'), 'created': meta['created'],
                'host': meta.get('host'), 'files': files,
                # propre à kstore (champs en plus, ignorés par les autres lecteurs) : métadonnées de restauration
                'kstore': {'items': items, 'extra': extra or {}, 'trees': list(ARBRES), 'network_paths': list(RESEAU),
                           'excluded': list(EXCLUS) + list(JAMAIS),
                           # clé du cluster : absente, reconnue par sa preuve (plan_cluster)
                           'cluster_key': {'included': False, 'proof': None, 'witness': sorted(cles_temoin)},
                           'not_included': 'données des volumes (protégées par snapshots et réplication) ; clé du '
                                           'cluster de haute disponibilité (elle reste sur chaque nœud)'}}
    if cle:                                  # en dernier : la preuve couvre tout le manifeste, donc tout le contenu
        manifest['kstore']['cluster_key']['proof'] = cle_preuve(cle, manifest)
    m = json.dumps(manifest, ensure_ascii=False, indent=1, sort_keys=True).encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.PAX_FORMAT) as tar:
        def membre(nom: str, data: bytes, mtime: int, mode: int = 0o600):
            ti = tarfile.TarInfo(nom)
            ti.size, ti.mode, ti.mtime = len(data), mode, mtime
            tar.addfile(ti, io.BytesIO(data))
        membre('manifest.json', m, int(time.time()))      # en premier (norme)
        for nom, data, mtime in elements:
            membre(nom, data, mtime)
    return buf.getvalue(), manifest


# --------------------------------------------------------------------------------------------- chiffrement
# Enveloppe .kbak v1 (en-tête, scrypt, AES-256-GCM, empreinte, manifeste) : ksocle.kbak depuis 1.9.0. Les messages
# restent ceux de kstore (interface déjà traduite) ; un code de ksocle sans équivalent garde le message de ksocle.
def _erreur(e: ErreurSauvegarde) -> 'Erreur':
    p = e.params
    if e.code == 'magic':
        return Erreur('fichier de sauvegarde non reconnu (.kbak attendu)')
    if e.code == 'entete':
        return Erreur('en-tête de sauvegarde illisible')
    if e.code == 'phrase':
        return Erreur('phrase de passe incorrecte ou fichier altéré')
    if e.code == 'tronque':
        return Erreur('fichier de sauvegarde incomplet (tronqué)')
    if e.code == 'appli':
        return Erreur(f'sauvegarde d\'une autre application ({p.get("appli")}) : {p.get("attendu")} attendu')
    if e.code == 'version':
        return Erreur(f'sauvegarde de {APP} {p.get("version")}, plus récente que la version installée '
                      f'({p.get("installee")}) : mettre {APP} à jour avant de restaurer')
    if e.code == 'phrase_courte':
        return Erreur(f'phrase de passe : {PHRASE_MIN} caractères minimum')
    if e.code == 'integrite':
        return Erreur(f'contrôle d\'intégrité en échec : {p.get("detail")}')
    return Erreur(e.message('fr'))


def chiffrer(clair: bytes, phrase: str, meta: dict) -> bytes:
    """``clair`` = archive tar.zst ; ``meta`` : app, version, created, host (en-tête de la norme, rien d'autre)."""
    if len(phrase or '') < PHRASE_MIN:
        raise Erreur(f'phrase de passe : {PHRASE_MIN} caractères minimum')
    m = {'app': meta.get('app', APP), 'version': meta['version'], 'created': meta['created'], 'host': meta['host']}
    with tempfile.TemporaryDirectory(prefix='kbak-c-') as t:
        os.chmod(t, 0o700)
        a = os.path.join(t, 'a.tar.zst')
        with open(a, 'wb') as f:
            f.write(clair)
        buf = io.BytesIO()
        try:
            _kbak.chiffrer(a, buf, m, phrase)
        except ErreurSauvegarde as e:
            raise _erreur(e) from None
    return buf.getvalue()


def lire_entete(data: bytes) -> tuple[dict, bytes, bytes]:
    """(en-tête, ligne d'en-tête brute, chiffré). Lisible sans phrase de passe (contrôles de ksocle.kbak)."""
    f = io.BytesIO(data)
    try:
        h, ligne = _kbak.lire_entete_flux(f)
    except ErreurSauvegarde as e:
        raise _erreur(e) from None
    return h, ligne, data[f.tell():]


def entete_fichier(path: str) -> dict:
    with open(path, 'rb') as f:
        try:
            return _kbak.lire_entete_flux(f)[0]
        except ErreurSauvegarde as e:
            raise _erreur(e) from None


def _kdf_norme(data: bytes):
    """Paramètres scrypt de l'en-tête = un jeu admis par la norme (ksocle 0.5.0 : 18 / 8 / 1 à l'écriture, 15 / 8 / 1
    des fichiers déjà écrits encore lus), contrôlés AVANT la dérivation : l'en-tête n'est authentifié qu'après, et des
    paramètres plus lourds coûteraient jusqu'à des Gio de mémoire au moteur (root) par simple aperçu (revue de
    sécurité 1.9.0)."""
    h = lire_entete(data)[0]
    k = h.get('kdf') or {}
    admis = getattr(_kbak, 'SCRYPT_ADMIS', frozenset({(LOG_N, SCRYPT_R, SCRYPT_P)}))
    if not all(type(k.get(x)) is int for x in ('log_n', 'r', 'p')) or (k['log_n'], k['r'], k['p']) not in admis:
        raise Erreur('en-tête de sauvegarde illisible (paramètres de dérivation hors norme)')


def dechiffrer(data: bytes, phrase: str) -> tuple[dict, bytes]:
    _kdf_norme(data)
    with tempfile.TemporaryDirectory(prefix='kbak-d-') as t:
        os.chmod(t, 0o700)
        src, dst = os.path.join(t, 'f.kbak'), os.path.join(t, 'a.tar.zst')
        with open(src, 'wb') as f:
            f.write(data)
        try:
            h = _kbak.dechiffrer(src, phrase or '', dst)
        except ErreurSauvegarde as e:
            raise _erreur(e) from None
        with open(dst, 'rb') as f:
            return h, f.read()


# --------------------------------------------------------------------------------------------- création / lecture
def creer(phrase: str, racine: str = '/', entete: dict | None = None, extra: dict | None = None) -> tuple[bytes, dict]:
    """Fichier .kbak complet (octets) et son manifeste. ``entete`` : version, host (created et app ajoutés)."""
    meta = dict(entete or {})
    meta.setdefault('app', APP)
    meta.setdefault('created', maintenant_iso())
    tar, manifest = collecter(racine, meta, extra)
    return chiffrer(zstd(tar), phrase, meta), manifest


def perimetre(rel: str) -> bool:
    """Chemin relatif dans le périmètre sauvegardé (arbres, fichiers isolés, réseau, bases SQLite)."""
    return bool(_dans_arbre(rel)) or rel in SQLITE or any(fnmatch.fnmatch(rel, x) for x in FICHIERS + RESEAU)


# cibles de liens acceptées hors périmètre (fuseau horaire : /etc/localtime)
LIENS_HORS_PERIMETRE = ('usr/share/zoneinfo/',)


def lien_autorise(chemin: str, cible: str) -> bool:
    """Cible d'un lien restauré : dans le périmètre ou sous /usr/share/zoneinfo, jamais ailleurs."""
    if not cible or '\0' in cible:
        return False
    abs_ = os.path.normpath(cible if cible.startswith('/') else os.path.join(os.path.dirname(chemin), cible))
    rel = abs_.lstrip('/')
    return perimetre(rel) or any(rel.startswith(x) for x in LIENS_HORS_PERIMETRE)


def _sur(nom: str) -> bool:
    return bool(nom) and not nom.startswith('/') and '\\' not in nom and '\0' not in nom \
        and '..' not in nom.split('/') and not nom.endswith('/')


def ouvrir(data: bytes, phrase: str, version_installee: str | None = None, app: str = APP) -> dict:
    """Déchiffre et contrôle selon la norme (ksocle.kbak.ouvrir_octets : appli, version ≤ installée, sha256 de
    l'archive, manifeste en premier et identique à l'en-tête, taille et sha256 de chaque élément, aucun élément hors
    manifeste), puis les métadonnées propres à kstore. Renvoie {entete, manifest, membres} (membres : nom dans le tar
    → octets)."""
    if len(data) > MAX_TAILLE:
        raise Erreur('fichier de sauvegarde trop gros')
    _kdf_norme(data)
    try:
        o = _kbak.ouvrir_octets(data, phrase or '', app=app, version_installee=version_installee or '99999.0.0')
    except ErreurSauvegarde as e:
        raise _erreur(e) from None
    except (OSError, ValueError, tarfile.TarError, UnicodeError) as e:
        # archive mal formée (élément en double, nom trop long…) : message sans chemin interne (pas d'erreur 500)
        raise Erreur(f'archive de sauvegarde mal formée ({type(e).__name__})') from None
    manifest, membres = o['manifest'], o['elements']
    for p in membres:
        if not _sur(p):
            raise Erreur(f'chemin refusé : {p}')
    ks = manifest.get('kstore') or {}
    items = ks.get('items') or []
    liens = {it.get('path') for it in items if it.get('kind') == 'symlink'}
    for it in items:
        p = it.get('path') or ''
        if not p.startswith('/') or '..' in p.split('/') or '\0' in p:
            raise Erreur(f'chemin refusé : {p}')
        # périmètre fermé (1.9.0, revue de sécurité) : seuls les arbres, fichiers, réseau et bases de kstore sont
        # restaurés ; jamais de chemin écrit au travers d'un lien de la sauvegarde ; droits ordinaires seulement
        if not perimetre(p[1:]):
            raise Erreur(f'élément hors du périmètre de kstore : {p}')
        if any(p.startswith(lien + '/') for lien in liens):
            raise Erreur(f'chemin refusé (sous un lien) : {p}')
        if it.get('kind') not in ('file', 'sqlite', 'dir', 'symlink'):
            raise Erreur(f'type d\'élément refusé : {p}')
        if it.get('kind') != 'symlink':
            try:
                mode = int(str(it.get('mode') or ''), 8)
            except ValueError:
                raise Erreur(f'droits illisibles : {p}') from None
            if mode & ~0o777:
                raise Erreur(f'droits refusés (setuid, setgid ou sticky) : {p}')
        elif not lien_autorise(p, str(it.get('target') or '')):
            raise Erreur(f'lien refusé : {p} → {it.get("target")}')
        if it.get('kind') in ('file', 'sqlite') and 'data' + p not in membres:
            raise Erreur(f'élément manquant : {p}')
        if not isinstance(it.get('category', ''), str):
            raise Erreur(f'catégorie illisible : {p}')
        if it.get('kind') == 'sqlite' and not sqlite_valide(membres['data' + p]):
            raise Erreur(f'base SQLite illisible ou endommagée : {p}')
    controler_extra(ks.get('extra'))
    return {'entete': o['entete'], 'manifest': manifest, 'membres': membres}


def controler_extra(extra) -> None:
    """Métadonnées de restauration (comptes système, services, rôle HA) contrôlées AVANT toute écriture (revue
    kastel 0.6.0, N3-3) : un contenu mal formé arrêtait la restauration après l'écriture des fichiers (comptes et
    services non repris, erreur 500 à l'aperçu)."""
    if extra is None:
        return
    if not isinstance(extra, dict):
        raise Erreur('métadonnées de restauration illisibles')
    comptes = extra.get('accounts')
    if comptes is not None:
        if not isinstance(comptes, list) or not all(isinstance(c, dict) and isinstance(c.get('name'), str)
                                                    and c.get('kind') in ('user', 'group') for c in comptes):
            raise Erreur('liste des comptes système illisible')
        for c in comptes:
            for k in ('uid', 'gid'):
                if k in c and (not isinstance(c[k], int) or isinstance(c[k], bool)):
                    raise Erreur(f'compte {c["name"]} : {k} illisible')
            if not isinstance(c.get('groups', []), list) or not isinstance(c.get('hash', ''), str):
                raise Erreur(f'compte {c["name"]} illisible')
    services = extra.get('services')
    if services is not None and (not isinstance(services, dict) or not all(
            isinstance(k, str) and isinstance(v, dict) for k, v in services.items())):
        raise Erreur('liste des services illisible')
    if extra.get('ha') is not None and not isinstance(extra['ha'], dict):
        raise Erreur('état de haute disponibilité illisible')


def sqlite_valide(data: bytes) -> bool:
    """Base SQLite lisible et intègre (PRAGMA quick_check), contrôlée avant de remplacer la base de la machine."""
    if not data.startswith(b'SQLite format 3\x00'):
        return False
    with tempfile.NamedTemporaryFile(suffix='.db') as f:
        f.write(data)
        f.flush()
        try:
            c = sqlite3.connect(f'file:{f.name}?mode=ro', uri=True)
            try:
                return c.execute('PRAGMA quick_check').fetchone()[0] == 'ok'
            finally:
                c.close()
        except sqlite3.Error:
            return False


# Base SQLite d'une sauvegarde lue par le moteur root (revue de sécurité 1.9.3, S1-1/S2-2/S3-4) : une base forgée
# peut porter des vues (CTE récursive sans fin : 22 s de CPU et 2 Go de mémoire relevés), des index ou déclencheurs
# avec des fonctions. Lecture seule (URI mode=ro, query_only), schéma non fiable (trusted_schema=OFF), contrôle des
# cellules, budget d'instructions qui interrompt la requête, seules de vraies tables sont lues, lignes bornées.
SQLITE_PAS = 10_000             # instructions de la machine virtuelle SQLite entre deux appels du budget
SQLITE_BUDGET = 2_000           # appels autorisés (20 M d'instructions : une base kstore réelle en lit < 1 %)


SQLITE_LONGUEUR = 1 << 20      # longueur maximale d'une valeur produite (mémoire bornée)


@contextlib.contextmanager
def sqlite_lecture_sure(data: bytes, budget: int = SQLITE_BUDGET):
    with tempfile.NamedTemporaryFile(suffix='.db') as f:
        f.write(data)
        f.flush()
        c = sqlite3.connect(f'file:{f.name}?mode=ro', uri=True)
        try:
            c.execute('PRAGMA trusted_schema=OFF')
            c.execute('PRAGMA cell_size_check=ON')
            c.execute('PRAGMA query_only=ON')
            # une valeur produite (colonne générée zeroblob(…), etc.) ne dépasse jamais 1 Mio : la mémoire du moteur
            # root reste bornée (contre-revue 1.9.3, S2-2)
            c.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, SQLITE_LONGUEUR)
            n = [0]

            def compteur():
                n[0] += 1
                return 1 if n[0] > budget else 0       # non nul : requête interrompue (sqlite3.OperationalError)
            c.set_progress_handler(compteur, SQLITE_PAS)
            yield c
        finally:
            c.close()


def tables_reelles(c: sqlite3.Connection, noms: tuple[str, ...], sans_declencheur: tuple[str, ...] = ()) -> set[str]:
    """Parmi ``noms``, ceux qui sont de vraies tables. Erreur si l'un est une vue (ou un autre objet), ou si une table
    de ``sans_declencheur`` porte un déclencheur : une base de kstore n'en a jamais là."""
    marques = ','.join('?' * len(noms))
    lignes = c.execute(f'SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name IN ({marques}) '
                       f'OR tbl_name IN ({marques})', (*noms, *noms)).fetchmany(1001)
    if len(lignes) > 1000:
        raise Erreur('base de la sauvegarde refusée (schéma trop grand)')
    out = set()
    for typ, nom, table, sql in lignes:
        if nom in noms and typ != 'table':
            raise Erreur(f'base de la sauvegarde refusée : « {nom} » n\'est pas une table ({typ})')
        if nom in noms and (sql or '').lstrip().upper().startswith('CREATE VIRTUAL'):
            raise Erreur(f'base de la sauvegarde refusée : « {nom} » est une table virtuelle')
        if nom in noms and any(col[6] for col in c.execute(f'PRAGMA table_xinfo("{nom}")').fetchmany(1001)):
            raise Erreur(f'base de la sauvegarde refusée : colonne cachée ou générée dans « {nom} »')
        if typ == 'trigger' and table in sans_declencheur:
            raise Erreur(f'base de la sauvegarde refusée : déclencheur sur « {table} »')
        if typ == 'table' and nom in noms:
            out.add(nom)
    return out


def _sqlite_resume(data: bytes) -> dict:
    try:
        with sqlite_lecture_sure(data) as c:
            reelles = tables_reelles(c, ('local_admin', 'api_token', 'audit_event', 'revision', 'setting', 'socle_comptes',
                                         'socle_jetons', 'jeton_vsphere', 'socle_audit'))

            def n(table):
                return c.execute(f'SELECT count(*) FROM {table}').fetchone()[0] if table in reelles else None
            # administration commune : les anciennes tables, gardées pour un retour en arrière, ne comptent plus
            socle = 'socle_comptes' in reelles
            comptes = c.execute('SELECT utilisateur FROM socle_comptes ORDER BY cree' if socle else
                                'SELECT username FROM local_admin ORDER BY created').fetchmany(ACCES_MAX_COMPTES) \
                if socle or 'local_admin' in reelles else []
            return {'comptes_locaux': [str(x[0])[:64] for x in comptes],
                    'jetons_api': (n('socle_jetons') or 0) + (n('jeton_vsphere') or 0) if socle else n('api_token'),
                    'evenements_audit': n('socle_audit' if socle else 'audit_event'), 'revisions': n('revision'),
                    'reglages': n('setting')}
    except sqlite3.Error as e:
        raise Erreur(f'base de l\'interface de la sauvegarde illisible ({type(e).__name__})') from None


def apercu(ouvert: dict) -> dict:
    """Ce que contient la sauvegarde, pour l'écran de confirmation."""
    h, membres = ouvert['entete'], ouvert['membres']
    m = ouvert['manifest'].get('kstore') or {}
    cats: dict[str, int] = {}
    for it in m.get('items') or []:
        if it['kind'] != 'dir':
            cats[it['category']] = cats.get(it['category'], 0) + 1
    out = {'app': h.get('app'), 'app_version': h.get('version'), 'created': h.get('created'),
           'host': h.get('host'), 'generation': h.get('generation', 0), 'ha': (m.get('extra') or {}).get('ha') or {}, 'sha256': h.get('sha256'),
           'files': len(ouvert['manifest'].get('files') or []),
           'items': sum(cats.values()), 'categories': cats, 'not_included': m.get('not_included')}
    db = membres.get('data/var/lib/kstore/kstore.db')
    if db:
        out['base'] = _sqlite_resume(db)
    applied = membres.get('data/var/lib/kstore-agent/applied.json')
    if applied:
        try:
            d = json.loads(applied)
            out['etat'] = {k: len(d.get(k) or []) for k in (
                'volume_groups', 'zpools', 'raids', 'volumes', 'nfs_exports', 'smb_shares', 'iscsi_targets',
                'nvme_subsystems', 'users', 'groups', 'snapshot_policies', 'replications', 'storage_jobs')}
        except ValueError:
            pass
    directory = membres.get('data/etc/kstore/directory.json')
    if directory:
        try:
            out['ad'] = {k: v for k, v in json.loads(directory).items() if k in ('mode', 'realm', 'workgroup')}
        except ValueError:
            pass
    out['reseau'] = any(it['path'].startswith('/etc/netplan/') for it in m.get('items') or [])
    out['comptes_systeme'] = [a['name'] for a in (m.get('extra') or {}).get('accounts', [])]
    return out


# --------------------------------------------------------------------------------------------- reprise des accès (HA)
# « Reprendre les accès d'un .kbak » (page Haute disponibilité) : un nœud neuf qui rejoint un cluster ne reçoit par la
# réplication que le disque des données (DRBD) ; la base de l'API (comptes, jetons, réglages) et les secrets de
# /var/lib/kstore/secrets/ sont propres à chaque nœud. Ces fonctions lisent dans un .kbak ouvert UNIQUEMENT les accès :
# comptes locaux et leur double authentification, jetons d'API (empreinte SHA-256 d'origine), connexion OIDC et son
# secret : tables de l'administration commune (socle_comptes, socle_jetons, jeton_vsphere, socle_reglages) ou, sauvegarde
# d'une version jusqu'à 1.9.12, tables local_admin, api_token et setting. Rien d'autre (état désiré, révisions, journal
# d'audit, réseau, AD, réplication…).
ACCES_DB = 'data/var/lib/kstore/kstore.db'
ACCES_SECRETS = 'data/var/lib/kstore/secrets/'
ACCES_CLE_HA = 'data/etc/kstore/ha.key'
ACCES_COMPTE_RE = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$')     # identifiant sûr (nom de fichier du secret)
# format exact des mots de passe (ksocle.admin.acces.hacher) : scrypt N=2^15 r=8 p=3 (p=1 avant), sel 16 octets, empreinte 32 octets (S1-2)
ACCES_PW_RE = re.compile(r'^scrypt\$15\$8\$[13]\$([A-Za-z0-9+/]{22}==)\$([A-Za-z0-9+/]{43}=)$')
ACCES_TOTP_RE = re.compile(r'^[A-Z2-7]{16,128}$')
ACCES_JETON_ID_RE = re.compile(r'^[0-9a-f]{6,32}$')
ACCES_JETON_NOM_RE = re.compile(r'^[a-z0-9][a-z0-9-]{1,40}$')
ACCES_SHA_RE = re.compile(r'^[0-9a-f]{64}$')
ACCES_ROLES = ('reader', 'operator', 'admin', 'vsphere')
ACCES_JETON_NOM_SOCLE_RE = re.compile(r'^[^\x00-\x1f\x7f]{1,64}$')
ACCES_OIDC_PLUS = ('fournisseur', 'nom_affiche', 'type_client', 'auth_client', 'libelles')      # champs du socle seul
ACCES_ISSUER_RE = re.compile(r'^https://[A-Za-z0-9.:-]+(/[A-Za-z0-9._~%/-]*)?$')
ACCES_PUB_RE = re.compile(r'^https://[A-Za-z0-9.:\[\]-]+$')
ACCES_GROUPE_RE = re.compile(r'^[A-Za-z0-9 _./-]{1,128}$')
ACCES_CHAMP_RE = re.compile(r'^[A-Za-z0-9._-]{0,64}$')
ACCES_MAX_COMPTES, ACCES_MAX_JETONS = 100, 1000
ACCES_JETON_DUREE_MAX = 730 * 86400      # durée maximale d'un jeton à sa création, versions jusqu'à 1.9.12
ACCES_JETON_DUREE_SOCLE = 3650 * 86400   # administration commune : dix ans, ou sans expiration
ACCES_DECALAGE = 300                     # tolérance d'horloge (s) sur les dates des jetons repris
ACCES_CLAIMS = ('preferred_username', 'email', 'sub')
ACCES_NON_REPRIS = ('configuration du cluster', 'état désiré et ressources', 'réseau', 'Active Directory',
                    'sauvegarde de l\'application', 'réplication', 'alertes', 'certificats', 'révisions',
                    'journal d\'audit', 'compte console kstore-ops', 'sessions ouvertes')


def _entier(v, nul: bool = False) -> int | None:
    if v is None and nul:
        return None
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v < 1 << 40:
        raise Erreur('accès de la sauvegarde illisibles (date ou durée)')
    return v


def _oidc_valide(c) -> dict:
    """Mêmes règles que PUT /api/access/oidc (kstore/api/main.py), plus strictes (revue 1.9.3, S1-6/S1-7) : émetteur
    https exigé si la connexion est activée, client non vide, identifiant pris dans preferred_username, email ou sub,
    portée « openid ». L'URL publique n'est jamais reprise (elle appartient à ce nœud)."""
    if not isinstance(c, dict):
        raise Erreur('réglage Keycloak de la sauvegarde illisible')
    out = {'enabled': bool(c.get('enabled'))}
    iss = str(c.get('issuer') or '').rstrip('/')
    if (iss or out['enabled']) and not ACCES_ISSUER_RE.fullmatch(iss):
        raise Erreur('réglage Keycloak de la sauvegarde : émetteur refusé (URL https attendue)')
    out['issuer'] = iss
    for k, defaut in (('client_id', 'kstore'), ('groups_claim', 'groups'), ('username_claim', 'preferred_username')):
        v = str(c.get(k, defaut) or '')
        if not v or not ACCES_CHAMP_RE.fullmatch(v):
            raise Erreur(f'réglage Keycloak de la sauvegarde : {k} refusé')
        out[k] = v
    if out['username_claim'] not in ACCES_CLAIMS:
        raise Erreur('réglage Keycloak de la sauvegarde : username_claim refusé')
    sc = str(c.get('scopes', 'openid profile email') or '')
    if not re.fullmatch(r'[A-Za-z0-9 _:.-]{0,200}', sc) or 'openid' not in sc.split():
        raise Erreur('réglage Keycloak de la sauvegarde : scopes refusés')
    out['scopes'] = sc
    roles = c.get('roles', {})
    if not isinstance(roles, dict) or set(roles) - {'admin', 'operator', 'reader'}:
        raise Erreur('réglage Keycloak de la sauvegarde : mappage des rôles refusé')
    for k, v in roles.items():
        if not isinstance(v, list) or len(v) > 50 or not all(isinstance(g, str) and ACCES_GROUPE_RE.fullmatch(g) for g in v):
            raise Erreur(f'réglage Keycloak de la sauvegarde : groupes du rôle {k} refusés')
    out['roles'] = {k: list(v) for k, v in roles.items()}
    return out


def _empreinte_valide(pw) -> bool:
    m = ACCES_PW_RE.fullmatch(pw) if isinstance(pw, str) else None
    if not m:
        return False
    try:
        return len(base64.b64decode(m.group(1), validate=True)) == 16 and \
            len(base64.b64decode(m.group(2), validate=True)) == 32
    except ValueError:
        return False


def _imprimable(v, n: int = 200) -> str:
    return ''.join(ch if ch.isprintable() else '?' for ch in str(v or ''))[:n]


def _acces_anciens(c: sqlite3.Connection, reelles: set[str]) -> tuple[list, list, dict | None]:
    """Tables d'une version jusqu'à 1.9.12."""
    if 'local_admin' not in reelles:
        raise Erreur('la sauvegarde ne contient pas la table des comptes de l\'interface')
    admins = c.execute('SELECT username, pw_hash, created, last_login FROM local_admin ORDER BY created, username').fetchmany(
        ACCES_MAX_COMPTES + 1)
    jetons = c.execute('SELECT id, name, role, hash, created, expires, last_used, actor FROM api_token ORDER BY created, id'
                       ).fetchmany(ACCES_MAX_JETONS + 1) if 'api_token' in reelles else []
    reglages = dict(c.execute("SELECT key, value FROM setting WHERE key='oidc' OR key LIKE 'totp-off:%'").fetchmany(
        ACCES_MAX_COMPTES + 2)) if 'setting' in reelles else {}
    comptes = []
    for u, pw, cr, ll in admins:
        try:
            off = bool(json.loads(reglages.get(f'totp-off:{u}') or 'false'))
        except ValueError:
            raise Erreur(f'compte {_imprimable(u, 64)} : réglage de la double authentification illisible') from None
        comptes.append((u, pw, cr, ll, 'admin', off, ...))          # secret : fichier totp-<compte>
    return comptes, jetons, reglages.get('oidc')


def _acces_socle(c: sqlite3.Connection, reelles: set[str]) -> tuple[list, list, dict | None]:
    """Tables de l'administration commune. Un compte désactivé (sans mot de passe) n'est pas repris."""
    admins = c.execute("SELECT utilisateur, hash, CAST(cree AS INTEGER), CAST(derniere AS INTEGER), role, totp_etat='off', "
                       "CASE WHEN totp_etat='on' THEN totp_secret END FROM socle_comptes WHERE hash<>'desactive' "
                       'ORDER BY cree, utilisateur').fetchmany(ACCES_MAX_COMPTES + 1)
    jetons = c.execute('SELECT id, nom, role, empreinte, CAST(cree AS INTEGER), CAST(expire AS INTEGER), CAST(dernier AS INTEGER), '
                       'cree_par FROM socle_jetons ORDER BY cree, id').fetchmany(ACCES_MAX_JETONS + 1) \
        if 'socle_jetons' in reelles else []
    if 'jeton_vsphere' in reelles:
        jetons += c.execute("SELECT id, name, 'vsphere', hash, created, expires, last_used, actor FROM jeton_vsphere "
                            'ORDER BY created, id').fetchmany(ACCES_MAX_JETONS + 1)
    o = c.execute("SELECT valeur FROM socle_reglages WHERE cle='oidc'").fetchone() if 'socle_reglages' in reelles else None
    return admins, jetons, o[0] if o else None


def _oidc_socle(v: str) -> tuple[dict, dict]:
    """Réglage OIDC du socle → champs communs contrôlés par _oidc_valide, et champs propres au socle."""
    d = json.loads(v)
    if not isinstance(d, dict):
        raise Erreur('réglage OIDC de la sauvegarde illisible')
    plus = {k: d[k] for k in ACCES_OIDC_PLUS if k in d}
    if not all(isinstance(x, str) and len(x) <= 100 and x.isprintable() for k, x in plus.items() if k != 'libelles') or \
            not isinstance(plus.get('libelles', {}), dict) or len(json.dumps(plus)) > 20000:
        raise Erreur('réglage OIDC de la sauvegarde illisible')
    return _oidc_valide({'enabled': d.get('actif'), 'issuer': d.get('emetteur'), 'client_id': d.get('client_id') or 'kstore',
                         'groups_claim': d.get('claim_groupes') or 'groups',
                         'username_claim': d.get('claim_utilisateur') or 'preferred_username',
                         'scopes': d.get('portees') or 'openid profile email',
                         'roles': {'admin': d.get('groupes_admin') or [], 'operator': d.get('groupes_operateur') or [],
                                   'reader': d.get('groupes_lecture') or []}}), plus


def acces_extraire(ouvert: dict) -> dict:
    """Accès contenus dans un .kbak ouvert (``ouvrir``), contrôlés : {comptes, jetons, oidc, oidc_plus, oidc_secret}.
    Contient les empreintes et les secrets : réservé à l'application (jamais renvoyé tel quel à l'interface)."""
    membres = ouvert['membres']
    data = membres.get(ACCES_DB)
    if not data:
        raise Erreur('la sauvegarde ne contient pas la base de l\'interface (comptes, jetons)')

    def secret(nom: str) -> str | None:
        v = membres.get(ACCES_SECRETS + nom)
        if v is None:
            return None
        try:
            return v.decode().strip()
        except UnicodeError:
            raise Erreur(f'secret {nom} de la sauvegarde illisible') from None
    noms = ('local_admin', 'api_token', 'setting', 'socle_comptes', 'socle_jetons', 'socle_reglages', 'jeton_vsphere')
    try:
        with sqlite_lecture_sure(data) as c:
            reelles = tables_reelles(c, noms, sans_declencheur=noms)
            socle = 'socle_comptes' in reelles
            admins, jetons, reglage = (_acces_socle if socle else _acces_anciens)(c, reelles)
    except sqlite3.Error as e:
        raise Erreur(f'base de l\'interface de la sauvegarde illisible ({type(e).__name__})') from None
    if len(admins) > ACCES_MAX_COMPTES or len(jetons) > ACCES_MAX_JETONS:
        raise Erreur('sauvegarde refusée : trop de comptes ou de jetons')
    comptes = []
    for u, pw, cr, ll, role, off, sec in admins:
        if not isinstance(u, str) or not ACCES_COMPTE_RE.fullmatch(u) or '..' in u or role not in ACCES_ROLES[:3]:
            raise Erreur('compte de la sauvegarde refusé (identifiant ou rôle)')
        if not _empreinte_valide(pw):
            raise Erreur(f'compte {u} de la sauvegarde refusé (empreinte du mot de passe)')
        if off:
            sec = None
        elif sec is ...:
            sec = secret(f'totp-{u}')
        if sec is not None and (not isinstance(sec, str) or not ACCES_TOTP_RE.fullmatch(sec)):
            raise Erreur(f'compte {u} : secret de double authentification illisible')
        comptes.append({'username': u, 'pw_hash': pw, 'role': role, 'created': _entier(cr or 0), 'last_login': _entier(ll, True),
                        'totp_off': bool(off), 'totp_secret': sec})
    toks = []
    maintenant = int(time.time())
    for tid, nom, role, hsh, cr, exp, lu, actor in jetons:
        if not isinstance(tid, str) or not ACCES_JETON_ID_RE.fullmatch(tid) or not isinstance(nom, str) \
                or not (ACCES_JETON_NOM_SOCLE_RE if socle else ACCES_JETON_NOM_RE).match(nom) or role not in ACCES_ROLES \
                or not isinstance(hsh, str) or not ACCES_SHA_RE.fullmatch(hsh):
            raise Erreur('jeton d\'API de la sauvegarde refusé')
        cr, exp = _entier(cr or 0), _entier(exp, True) if socle and role != 'vsphere' else _entier(exp or 0)
        # bornes de création (revue 1.9.3, S1-3) : jamais dans le futur, durée ≤ celle qu'on peut demander
        if cr > maintenant + ACCES_DECALAGE or (exp is not None and (
                exp < cr or exp > cr + (ACCES_JETON_DUREE_SOCLE if socle else ACCES_JETON_DUREE_MAX) + 60)):
            raise Erreur(f'jeton d\'API {_imprimable(nom, 64)} de la sauvegarde refusé (dates hors des bornes de création)')
        toks.append({'id': tid, 'name': nom, 'role': role, 'hash': hsh, 'created': cr, 'expires': exp,
                     'last_used': _entier(lu, True), 'actor': _imprimable(actor)})
    oidc, plus = None, {}
    if reglage is not None:
        try:
            oidc, plus = _oidc_socle(reglage) if socle else (_oidc_valide(json.loads(reglage)), {})
        except (ValueError, TypeError):
            raise Erreur('réglage Keycloak de la sauvegarde illisible') from None
    # secret du client repris seulement avec son réglage (un secret seul ne sert à rien et ne remplace rien)
    osec = secret('oidc-client-secret') if oidc is not None else None
    if osec is not None and (not osec or len(osec) > 500 or not osec.isprintable()):
        raise Erreur('secret du client Keycloak de la sauvegarde illisible')
    return {'comptes': comptes, 'jetons': toks, 'oidc': oidc, 'oidc_plus': plus, 'oidc_secret': osec}


def acces_public(d: dict, maintenant: float | None = None) -> dict:
    """Vue des accès sans empreinte ni secret (aperçu de l'interface) : présence des secrets en oui / non ;
    identifiant stable de chaque élément (« compte:<identifiant> », « jeton:<id> », « oidc ») pour la liste des
    éléments choisis ; jeton expiré marqué (jamais repris)."""
    t = time.time() if maintenant is None else maintenant
    return {'comptes': [{'cle': 'compte:' + c['username'], 'username': c['username'], 'role': c['role'],
                         'totp': bool(c['totp_secret']) and not c['totp_off'], 'created': c['created'],
                         'last_login': c['last_login']} for c in d['comptes']],
            'jetons': [dict({k: j[k] for k in ('id', 'name', 'role', 'created', 'expires', 'last_used', 'actor')},
                            cle='jeton:' + j['id'], expire=j['expires'] is not None and j['expires'] < t) for j in d['jetons']],
            'oidc': dict(d['oidc'], cle='oidc', secret_set=bool(d['oidc_secret'])) if d['oidc'] is not None else None}


def date_sauvegarde(entete: dict) -> float | None:
    """Date de la sauvegarde (champ « created » de l'en-tête, ISO 8601) en secondes, None si illisible."""
    try:
        d = _dt.datetime.fromisoformat(str(entete.get('created') or '').replace('Z', '+00:00'))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=_dt.timezone.utc)
    return d.timestamp()


def age_jours(entete: dict, maintenant: float | None = None) -> int | None:
    """Âge de la sauvegarde en jours entiers, None si la date est illisible."""
    d = date_sauvegarde(entete)
    if d is None:
        return None
    return max(0, int(((time.time() if maintenant is None else maintenant) - d) // 86400))


def acces_garde_cluster(ouvert: dict, local_ha: dict, cle_locale: bytes | None) -> dict:
    """Garde-fou de la reprise : la sauvegarde vient d'un nœud du cluster que ce nœud a rejoint — même nom de cluster
    ET même clé partagée du cluster (/etc/kstore/ha.key, transmise par le jeton d'appairage à chaque nœud). Le nom
    seul ne suffit pas (deux sites peuvent nommer leur cluster pareil) ; la clé ne sort jamais d'ici (comparaison à
    temps constant de son empreinte). Rend le rôle HA de la sauvegarde ({cluster, node, role, mode})."""
    src = ((ouvert['manifest'].get('kstore') or {}).get('extra') or {}).get('ha') or {}
    if not local_ha.get('enabled'):
        raise Erreur('ce nœud n\'est membre d\'aucun cluster : rejoindre d\'abord le cluster (assistant « Rejoindre '
                     'un cluster »), puis reprendre les accès')
    if not src.get('enabled'):
        raise Erreur('sauvegarde d\'une machine hors cluster : seuls les accès d\'un nœud du même cluster peuvent être '
                     'repris (sinon : restauration complète, Administration › Sauvegarde de l\'application)')
    if str(src.get('cluster') or '') != str(local_ha.get('cluster') or ''):
        raise Erreur(f'sauvegarde du cluster {src.get("cluster")} : ce nœud appartient au cluster '
                     f'{local_ha.get("cluster")}. Seuls les accès d\'un nœud du même cluster peuvent être repris.')
    cle_src = (ouvert['membres'].get(ACCES_CLE_HA) or b'').strip()
    ck = (ouvert['manifest'].get('kstore') or {}).get('cluster_key')
    if cle_src:
        # sauvegarde d'avant (clé dedans) : empreintes comparées, comme avant
        meme = bool(cle_locale) and hmac.compare_digest(hashlib.sha256(cle_src).digest(),
                                                        hashlib.sha256(cle_locale.strip()).digest())
    else:
        # la clé n'est plus dans la sauvegarde (S1-5) : preuve faite avec la clé au moment de la sauvegarde, que seul
        # un nœud qui a rejoint ce cluster peut refaire avec la sienne
        meme = isinstance(ck, dict) and cle_preuve_ok(ck.get('proof'), cle_locale, ouvert['manifest'])
    if not meme:
        raise Erreur(f'sauvegarde d\'un autre cluster nommé {src.get("cluster")} (clé du cluster différente) : '
                     'seuls les accès d\'un nœud du même cluster peuvent être repris.')
    return {k: src.get(k) for k in ('cluster', 'node', 'role', 'mode')}


# --------------------------------------------------------------------------------------------- restauration
def _dans_arbre(rel: str) -> str | None:
    for a in ARBRES:
        if rel == a or rel.startswith(a + '/'):
            return a
    return None


def restaurer_fichiers(ouvert: dict, racine: str = '/', reseau: bool = False, chown: bool = True,
                       cluster: dict | None = None) -> dict:
    """Écrit les éléments sous ``racine``. Les arborescences reprises en entier sont vidées de ce qui n'est pas dans
    la sauvegarde (hors exclus). Les bases SQLite sont réécrites sans fichier -wal / -shm résiduel. ``cluster`` :
    plan_cluster (sans lui : aucune clé de cette machine n'est connue). Renvoie un compte rendu (écrits, retirés,
    ignorés, cluster)."""
    m, membres = ouvert['manifest'].get('kstore') or {}, ouvert['membres']
    plan = cluster if cluster is not None else plan_cluster(ouvert)
    items = [it for it in m.get('items') or [] if reseau or not any(fnmatch.fnmatch(it['path'][1:], x) for x in RESEAU)]
    from . import socle_kstore
    ecartes = MACHINE + (ACCES_CLASSIQUE if socle_kstore.actif() else ())       # état de la machine : le sien
    items = [it for it in items if not any(fnmatch.fnmatch(it['path'][1:], x) for x in ecartes)]
    non_repris = []
    contenus: dict[str, bytes] = {}
    proteger = lambda r: False      # noqa: E731
    try:
        with open(os.path.join(racine, TEMOIN), 'rb') as f:
            ici = f.read()
    except OSError:
        ici = None
    if (ici or plan['temoin'] or plan.get('revoquees')) and ('data/' + TEMOIN) in membres:
        contenus['/' + TEMOIN] = _temoin_cles_locales(membres['data/' + TEMOIN], plan['temoin'], ici,
                                                        plan.get('revoquees') or ())
    if plan['format'] == 'sans_cle' or plan['noeud'] == 'non_repris':
        if plan['noeud'] == 'non_repris':
            # ni reprise ni retirée : l'appartenance au cluster reste celle de la machine (clé comprise)
            non_repris = sorted(it['path'] for it in items if ha_noeud(it['path'][1:]))
            items = [it for it in items if not ha_noeud(it['path'][1:])]
            proteger = lambda r: ha_noeud(r) or r == CLE_HA      # noqa: E731
        elif plan['noeud'] == 'cle_locale':
            proteger = lambda r: r == CLE_HA                     # noqa: E731
        gardes = []
        for it in items:
            if it['kind'] == 'file':
                d = _reinjecter(it['path'][1:], contenus.get(it['path'], membres['data' + it['path']]), plan)
                if d is None:
                    non_repris.append(it['path'])
                    continue
                contenus[it['path']] = d
            gardes.append(it)
        items = gardes
    garder = {it['path'][1:] for it in items}
    retires = []
    # 1. arbres : ce qui n'est pas dans la sauvegarde disparaît (le contenu de l'arbre = celui de la sauvegarde), sauf
    #    le rôle de témoin pris depuis : les clusters qui comptent dessus le perdraient sans le savoir
    for a in ARBRES:
        if not any(r == a or r.startswith(a + '/') for r in garder):
            continue
        base = os.path.join(racine, a)
        if not os.path.isdir(base):
            continue
        for d, dossiers, fichiers in os.walk(base, topdown=False):
            reld = os.path.relpath(d, racine)
            for f in fichiers + [x for x in dossiers if os.path.islink(os.path.join(d, x))]:
                r = f'{reld}/{f}'
                if r not in garder and not _exclu(r) and not proteger(r) and r != TEMOIN:
                    os.unlink(os.path.join(d, f))
                    retires.append('/' + r)
            for x in dossiers:
                r = f'{reld}/{x}'
                p = os.path.join(d, x)
                if r not in garder and not _exclu(r) and not proteger(r) and os.path.isdir(p) and not os.path.islink(p) \
                        and not os.listdir(p):
                    os.rmdir(p)
                    retires.append('/' + r + '/')
    # 2. dossiers (droits), puis fichiers, liens et bases
    ecrits = 0
    for it in sorted(items, key=lambda x: (x['kind'] != 'dir', x['path'])):
        rel = it['path'][1:]
        p = os.path.join(racine, rel)
        uid, gid = _ids(it.get('owner', 'root'), it.get('group', 'root'))
        if it['kind'] == 'dir':
            if os.path.lexists(p) and not os.path.isdir(p):
                os.unlink(p)
            os.makedirs(p, exist_ok=True)
            os.chmod(p, int(it['mode'], 8) & 0o777)
        elif it['kind'] == 'symlink':
            os.makedirs(os.path.dirname(p), exist_ok=True)
            if os.path.lexists(p):
                if os.path.isdir(p) and not os.path.islink(p):
                    shutil.rmtree(p)
                else:
                    os.unlink(p)
            os.symlink(it['target'], p)
            if chown:
                os.lchown(p, uid, gid)
            ecrits += 1
            continue
        else:
            data = contenus.get(it['path'], membres['data' + it['path']])
            os.makedirs(os.path.dirname(p), exist_ok=True)
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p)
            fd, tmp = tempfile.mkstemp(prefix='.kstore-', dir=os.path.dirname(p))
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, int(it['mode'], 8) & 0o777)
            if chown:
                os.chown(tmp, uid, gid)
            if it['kind'] == 'sqlite':
                for suffixe in ('-wal', '-shm', '-journal'):
                    if os.path.lexists(p + suffixe):
                        os.unlink(p + suffixe)
            os.replace(tmp, p)
            os.utime(p, (it.get('mtime') or time.time(), it.get('mtime') or time.time()))
            ecrits += 1
            continue
        if chown:
            os.chown(p, uid, gid)
    return {'ecrits': ecrits, 'retires': retires,
            'reseau_ignore': [] if reseau else sorted(
                it['path'] for it in m.get('items') or [] if any(fnmatch.fnmatch(it['path'][1:], x) for x in RESEAU)),
            'cluster': dict(plan_public(plan), non_repris=non_repris)}


# --------------------------------------------------------------------------------------------- journal d'audit conservé
AUDIT_GARDES = 20               # journaux d'avant restauration gardés (les plus anciens au-delà sont retirés)


def audit_conserver(base: str, dossier: str, gardes: int = AUDIT_GARDES, maintenant: float | None = None) -> dict | None:
    """Copie le journal d'audit de la base ``base`` (celle de la machine, AVANT qu'une restauration la remplace) dans
    ``dossier``/audit-<date UTC>.jsonl : une ligne JSON par événement, dans l'ordre, empreintes de la chaîne comprises.

    Revue de sécurité (N3-7) : la restauration remplace la base, donc aussi son journal ; sans cette copie, tout
    ce qui a été journalisé depuis la sauvegarde disparaissait (y compris ce qu'un administrateur aurait voulu
    effacer en restaurant une vieille sauvegarde). Le dossier appartient à root (0700), hors du périmètre des
    sauvegardes et des restaurations ; le service de l'interface ne peut ni le lire ni le modifier.

    Rend {fichier, evenements, dernier_id, dernier_hash, sha256} ; None s'il n'y a pas de base ou pas de table.
    Base illisible : sqlite3.Error (l'appelant note l'échec ; la restauration sert justement à réparer)."""
    for f in (base, base + '-wal', base + '-shm'):      # au service : jamais au travers d'un lien, ni un tube
        if os.path.lexists(f) and not stat.S_ISREG(os.lstat(f).st_mode):
            raise Erreur(f'{f} : ce n\'est pas un fichier ordinaire')
    if not os.path.exists(base):
        return None
    c = sqlite3.connect(f'file:{base}?mode=ro', uri=True, timeout=30)
    try:
        c.execute('PRAGMA trusted_schema=OFF')
        c.row_factory = sqlite3.Row
        # journal du socle ; machine jamais passée à l'administration commune : celui d'avant
        table, empreinte = next(((t, e) for t, e in (('socle_audit', 'empreinte'), ('audit_event', 'hash')) if c.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()), (None, None))
        if table is None:
            return None
        maintenant = time.time() if maintenant is None else maintenant
        os.makedirs(dossier, mode=0o700, exist_ok=True)
        os.chmod(dossier, 0o700)
        nom = 'audit-' + time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(maintenant)) + '.jsonl'
        chemin = os.path.join(dossier, nom)
        n, dernier_id, dernier_hash, h = 0, None, None, hashlib.sha256()
        fd, tmp = tempfile.mkstemp(prefix='.kstore-', dir=dossier)
        try:
            with os.fdopen(fd, 'wb') as f:
                os.fchmod(f.fileno(), 0o600)
                for r in c.execute(f'SELECT * FROM {table} ORDER BY id'):
                    ligne = (json.dumps(dict(r), ensure_ascii=False, sort_keys=True, default=str) + '\n').encode()
                    f.write(ligne)
                    h.update(ligne)
                    n, dernier_id, dernier_hash = n + 1, r['id'], r[empreinte] if empreinte in r.keys() else None
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, chemin)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
    finally:
        c.close()
    anciens = sorted(x for x in os.listdir(dossier) if x.startswith('audit-') and x.endswith('.jsonl'))
    for x in anciens[:-gardes] if gardes > 0 else []:
        os.unlink(os.path.join(dossier, x))
    return {'fichier': chemin, 'evenements': n, 'dernier_id': dernier_id, 'dernier_hash': dernier_hash,
            'sha256': h.hexdigest()}


# --------------------------------------------------------------------------------------------- comparaison (tests, contrôle)
def empreinte_etat(racine: str = '/', reseau: bool = True) -> dict[str, str]:
    """Empreinte de chaque élément du périmètre (contenu logique des bases SQLite, cible des liens, droits) : deux
    machines dans le même état ont la même empreinte."""
    out = {}
    for rel in _lister(racine, reseau):
        p = os.path.join(racine, rel)
        st = os.lstat(p)
        owner, group = _proprio(st)
        if stat.S_ISLNK(st.st_mode):
            out[rel] = 'lien:' + os.readlink(p)
        elif stat.S_ISDIR(st.st_mode):
            out[rel] = f'dossier:{oct(stat.S_IMODE(st.st_mode))}:{owner}:{group}'
        elif rel in SQLITE:
            c = sqlite3.connect(f'file:{p}?mode=ro', uri=True)
            try:
                out[rel] = 'sqlite:' + _sha('\n'.join(c.iterdump()).encode()) + f':{oct(stat.S_IMODE(st.st_mode))}:{owner}'
            finally:
                c.close()
        else:
            with open(p, 'rb') as f:
                out[rel] = f'{_sha(f.read())}:{oct(stat.S_IMODE(st.st_mode))}:{owner}:{group}'
    return out
