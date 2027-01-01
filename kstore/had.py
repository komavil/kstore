"""kstore-ha : démon de haute disponibilité actif / passif (utilisateur kstore, réseau, sans privilège).

Surveille le pair par trois chemins indépendants (lien de réplication, réseau de management et réseau de stockage), décide des bascules
et recopie l'état désiré du nœud actif vers le passif. Les actions système passent par le moteur root
(socket /run/kstore/agent.sock : opérations ha.*). Pas d'arbitre : voir README, « Haute disponibilité ».

Réseau (port_ha, 7795 par défaut) :
  UDP : battement de cœur chaque seconde vers chaque adresse du pair (rôle, maintenance, génération, état DRBD,
        empreinte de l'état désiré). Chemin du stockage : entre les adresses propres des nœuds, jamais l'adresse du cluster ; en
        service dès que les deux nœuds ont la leur dans le même réseau (chemin_stockage). L'adresse du pair vient de ses
        battements et reste notée sur disque ;
  TCP : requêtes ponctuelles (état désiré complet pour le passif).
Chaque message est signé HMAC-SHA256 avec la clé partagée (/etc/kstore/ha.key) et horodaté (fenêtre ± 30 s,
anti-rejeu par numéro croissant). Le lien de réplication doit être un réseau dédié : comme DRBD, les données
circulent en clair, authentifiées.

Règles (boucle toutes les secondes) :
  - réplication et réseau de stockage coupés tous les deux (donc aussi coupé de tout) : ce nœud se met en passif tout seul (kstore/bilan.py) ;
  - pair muet sur TOUS les chemins, assez longtemps pour qu'il ait fini de s'arrêter (bilan.prise : 5 s + son temps d'arrêt mesuré), adresse du
    cluster qui ne répond plus sur le réseau de stockage, pair vu actif auparavant (ou ce nœud était actif avant son
    redémarrage), copie locale UpToDate, ce nœud pas en maintenance → bascule automatique (promotion) ;
  - pair passif en maintenance ou cédant la main, ce nœud passif et à jour → promotion (bascule volontaire) ;
  - les deux nœuds passifs, aucun en maintenance : celui qui était actif avant redémarrage reprend ;
  - réplication reprise après une coupure : la copie gardée est celle du nœud qui a servi les clients ; les deux ont pu servir, ou doute :
    aucune copie n'est écartée, choix d'un administrateur (kstore/bilan.py).
Contrôle local (API) : socket /run/kstore-ha/ctl.sock (utilisateur kstore).

Maintenance « coupée » (demande du 2026-12-24 : « pour le mode maintenance il faut que la syn soit coupé
proprement et aussi le lien ha, puis a la sortie en premier remettre le lien ha, faire la synchro, puis quand tout et
fini activer le node ») : classe Maintenance. Entrée : bascule propre de ce que sert le nœud, réplication DRBD coupée
(« drbdadm disconnect »), puis lien HA coupé après accusé de réception du pair (il note ce nœud en maintenance coupée,
sur disque, et ne décide plus rien à son sujet). Sortie, chaque étape vérifiée : lien HA (battements sur les deux
chemins, contrôle des générations DRBD), resynchronisation jusqu'à UpToDate/UpToDate, puis seulement fin de la
maintenance (passif éligible, ou retour des ressources préférées). Étapes gardées dans MAINT_PROC (page HA).

Actif / actif avec témoin (mode « aa », 2026-12-20) : deux ressources, chacune servie par un seul nœud ; décisions
par ressource dans regles_aa() (fonction pure, couverte par tests/unit/test_ha.py). Le témoin (kstore-witness, 3e
machine) donne la 3e voix, comme le qdevice de corosync (corosync-qnetd, algorithme ffsplit) ou le nœud
« tiebreaker » sans disque de DRBD 9 : un nœud ne prend la ressource de son pair que s'il a la majorité (lui + le
témoin) ET que le témoin confirme que le pair est muet depuis PRISE secondes ; un nœud qui ne voit ni son pair ni le
témoin rend ses ressources au bout de DEAD secondes (PRISE > DEAD : il a rendu la main avant que l'autre la prenne).
Le mode actif / passif n'utilise pas le témoin (comportement inchangé).

3 nœuds sans témoin (mode « n3 », 2026-12-20) : trois ressources en anneau (A : nœud 1 → copie sur 2, B : 2 → 3,
C : 3 → 1). Chaque ressource est l'affaire de ses deux nœuds, le troisième y tient le rôle du témoin (DemonN3 : les
battements portent, pour chaque autre nœud, depuis quand on l'a entendu, et la mémoire des ressources). Mêmes règles
que l'actif / actif (regles_aa, par ressource) plus une : une ressource n'est prise sans réplication en état que si la
mémoire commune la dit à jour sur ce nœud (regles_n3). Mémoire : dernier serveur de chaque ressource et copies à jour,
relevée dans /proc/drbd par le serveur au moment de l'envoi, horodatée, fusionnée entre les 3 nœuds (la plus récente
gagne), gardée sur disque (/var/lib/kstore-ha/memoire.json).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import socket
import socketserver
import ipaddress
import sys
import syslog
import threading
import time

from . import bilan, clecluster
from . import debits as mesure
from . import juge
from . import majcluster
from . import recul

CONF = '/etc/kstore/ha.json'
KEY = '/etc/kstore/ha.key'
AGENT = os.environ.get('KSTORE_AGENT_SOCK', '/run/kstore/agent.sock')
CTL = '/run/kstore-ha/ctl.sock'
TEMOIN_VU = '/run/kstore-ha/temoin-vu'    # heure d'envoi du dernier message auquel le témoin a répondu
PAIR_VU = '/run/kstore-ha/pair.json'      # dernier battement du pair (tout chemin) et ressources qu'il sert
# Capacités de cette version annoncées dans chaque battement (« caps »). Un réglage qui doit être le même sur tous les
# nœuds au moment où DRBD se reconnecte n'est accepté que si chaque autre nœud l'annonce (kstore.agent.ha) :
# « verif » = sait recevoir et appliquer verify-alg (revue 1.9.1, X3-A2). Un nœud d'une version précédente n'annonce rien.
# « cle » = sait changer la clé du cluster avec les autres (kstore/clecluster.py).
# « redemarrage » = sait donner son accord au redémarrage d'un autre nœud (kstore/agent/redemarrage.py).
# « stockage » = envoie et reçoit des battements par le réseau de stockage.
CAP_ST = 'stockage'
# « juge » = annonce l'état de son réseau de stockage et sait rendre la main quand il en est coupé (kstore/juge.py).
MAX_LISTE = 100
CAP_CONFIG = 'config'       # configuration numérotée, choix d'un administrateur quand un nœud la refuse (kstore/agent/hagen.py)
CAPACITES = ['verif', clecluster.CAP, 'redemarrage', CAP_ST, juge.CAP, bilan.CAP, CAP_CONFIG, recul.CAP]
CHEMINS = {'repl': 'réplication', 'mgmt': 'management', 'st': 'stockage'}
MINEURS = {'10': 'kha', '11': 'khb', '12': 'khc'}      # /proc/drbd → ressource (kstore.agent.ha.MINORS)
RES_N3 = ['kha', 'khb', 'khc']
MEMOIRE = '/var/lib/kstore-ha/memoire.json'     # 3 nœuds : mémoire des ressources (StateDirectory du service)
NOEUDS_VU = '/run/kstore-ha/noeuds.json'        # 3 nœuds : dernier battement de chaque autre nœud, lu par kstore.fence
MAINT_PROC = '/var/lib/kstore-ha/maintenance.json'   # étapes de la dernière entrée / sortie de maintenance (page HA)
VOLONTAIRE = '/run/kstore-ha/volontaire'    # dernière opération demandée vue (lu par les alertes : kstore.agent.ha)
FIN_VOLONTAIRE = 30     # s après la fin d'une procédure : retours de ressources encore attendus
# étapes affichées (libellés traduits par la page, d'après l'identifiant)
ETAPES = {'entree': ['bascule', 'replication', 'lien'], 'sortie': ['lien', 'synchro', 'activation'],
          'arret': ['services'], 'reprise': ['reprise']}
ATTENTE_ACCUSE = 20     # s : accusé du pair (lien HA coupé / rétabli), chemins revus


def etat_a_recopier(p: dict, l: dict) -> bool:
    """Le porteur annonce une autre configuration (empreinte, numéro ou certificat) que celle d'ici (pur). Celle que ce nœud a refusée n'est
    redemandée que si elle change, ou si un administrateur l'a acceptée."""
    h, g, r = p.get('hash'), (p.get('config') or {}).get('id'), l.get('etat_refus') or {}
    if r and not r.get('accord') and r.get('hash') == h and r.get('id') == g:
        return False
    return bool((h and h != l.get('state_hash')) or (g and g != (l.get('etat_gen') or {}).get('id')) or tls_a_recopier(p.get('tls'), l))


def drbd_brut() -> dict:
    """Rôle et disque du pair de chaque ressource, lus directement dans /proc/drbd (sans passer par l'agent : le
    message au témoin doit porter l'état DRBD du moment, pas celui du dernier tour de boucle)."""
    out = {}
    try:
        txt = open('/proc/drbd').read()
    except OSError:
        return out
    for m in re.finditer(r'^\s*(\d+): cs:(\S+) ro:(\w+)/\w+ ds:(\w+)/(\w+)', txt, re.M):
        r = MINEURS.get(m[1])
        if r:
            out[r] = {'cs': m[2], 'role': m[3], 'disk': m[4], 'pdsk': m[5]}
    return out


def _ecrire(chemin: str, texte: str):
    try:
        with open(chemin + '.tmp', 'w') as fh:
            fh.write(texte)
        os.replace(chemin + '.tmp', chemin)
    except OSError:
        pass
DEAD = 10           # secondes sans battement sur aucun chemin → pair considéré perdu (actif / actif, 3 nœuds)
# actif / passif : 5 s (lot L, 2026-12-24 ; 10 s avant). Pas de faux positif possible du seul fait du démon : la
# promotion attend aussi que DRBD ait perdu le pair (peer_role ≠ Primary, ping DRBD 2 s + 1 s) ; un démon muet (mise
# à jour, redémarrage de kstore-ha) sur un pair dont la réplication répond ne déclenche rien. Mesuré au banc
# d'agrégation (README, journal du 2026-12-24, lot L).
DEAD_AP = 5
PRISE = 20          # actif / actif : pair muet pour le témoin depuis PRISE s → ses ressources peuvent être prises
RETOUR = 30         # actif / actif : ressource rendue à son nœud préféré après RETOUR s de conditions réunies
ANNONCE = 10        # ARP gratuit de l'IP flottante par le nœud actif, toutes les 10 s
REESSAI = 30        # reprise incomplète (bug 11) : nouvel essai toutes les REESSAI s
ESSAIS = 3          # … et après ESSAIS échecs, ressource rendue au pair s'il peut la servir
ECHEC_MEMOIRE = 600  # ressource rendue après échec : le pair ne la renvoie pas ici pendant ECHEC_MEMOIRE s
FENETRE = 30
ATTENTE_MESURE = 8  # s de plus, au plus, pour savoir si ce nœud est lui-même coupé du réseau de stockage


def journal(msg: str, niveau=syslog.LOG_NOTICE):
    syslog.syslog(niveau, msg)
    EVENEMENTS.append({'t': int(time.time()), 'msg': msg})
    del EVENEMENTS[:-100]


EVENEMENTS: list[dict] = []


def agent(op: str, args: dict | None = None, timeout: int = 600):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(AGENT)
    try:
        s.sendall((json.dumps({'op': op, 'args': args or {}, 'actor': 'kstore-ha'}) + '\n').encode())
        for line in s.makefile('rb'):
            m = json.loads(line)
            if 'log' in m:
                continue
            if not m['ok']:
                raise RuntimeError(m['error'])
            return m['result']
        raise RuntimeError('réponse du moteur interrompue')
    finally:
        s.close()


class Signe:
    """Messages signés. « key » signe ; « aussi » : autres clés acceptées en réception, pendant le renouvellement de la
    clé du cluster seulement (kstore/clecluster.py)."""

    def __init__(self, key: bytes, node: str, aussi: list[bytes] | None = None):
        self.key, self.node, self.seq = key, node, int(time.time() * 1000)
        self.aussi: list[bytes] = list(aussi or [])
        self.vus: dict[tuple[bytes, str], int] = {}        # (clé, canal) → dernier numéro
        self.verrou = threading.Lock()

    def poser(self, key: bytes, aussi: list[bytes]):
        # « aussi » élargi d'abord : aucun instant où une clé encore valable serait refusée
        self.aussi = list({*aussi, self.key, *self.aussi})
        self.key = key
        self.aussi = list(aussi)
        # compteurs anti-rejeu d'une clé retirée oubliés avec elle : qui l'a volée ne peut plus en bloquer d'autres
        self.vus = {c: n for c, n in list(self.vus.items()) if c[0] in (key, *aussi)}

    def emballer(self, obj: dict, cle: bytes | None = None) -> bytes:
        with self.verrou:
            ici = int(time.time() * 1000)
            # suit l'horloge (toujours croissant) : un numéro forgé en avance avec une clé volée est vite dépassé
            n = self.seq = ici if self.seq > ici + FENETRE * 1000 else max(self.seq + 1, ici)
        corps = json.dumps(dict(obj, _n=self.node, _t=int(time.time()), _s=n), separators=(',', ':')).encode()
        mac = hmac.new(cle or self.key, corps, hashlib.sha256).hexdigest().encode()
        return mac + b' ' + corps

    def deballer(self, data: bytes, canal: str) -> dict | None:
        try:
            mac, corps = data.strip().split(b' ', 1)
            bonnes = [k for k in (self.key, *self.aussi)
                      if hmac.compare_digest(mac, hmac.new(k, corps, hashlib.sha256).hexdigest().encode())]
            if not bonnes:
                return None
            m = json.loads(corps)
            if abs(time.time() - m['_t']) > FENETRE or m['_n'] == self.node or type(m['_s']) is not int:
                return None
            c, haut = (bonnes[0], canal), int((time.time() + FENETRE) * 1000)
            vu = self.vus.get(c, 0)
            if m['_s'] > haut or m['_s'] <= (vu if vu <= haut else 0):      # vu > haut : horloge d'ici reculée
                return None
            self.vus[c] = m['_s']
            return m
        except (ValueError, KeyError, TypeError, RecursionError):
            return None


_QUESTION, _VERROU_QUESTION = [0], threading.Lock()      # dernier numéro employé par « interroger » dans ce processus


def interroger(c: dict, nom: str, adresses, signe: str, aussi: list[str], req: dict, delai: int) -> dict | None:
    """Question signée à un autre nœud, hors du démon (moteur root : agent/ha_voie.py) ; sa réponse, ou None."""
    sig = Signe(signe.encode(), c['node'], [k.encode() for k in aussi])
    for ip in adresses:
        try:
            fin, recu = time.monotonic() + delai, b''          # délai de tout l'échange, pas de chaque lecture
            with socket.create_connection((ip, c['port_ha']), timeout=delai) as s:
                with _VERROU_QUESTION:       # deux questions dans la même milliseconde : numéros distincts, sinon la 2e passe pour un rejeu
                    sig.seq = max(sig.seq, _QUESTION[0])
                    paquet = sig.emballer(req)
                    _QUESTION[0] = sig.seq
                s.sendall(paquet + b'\n')
                while not recu.endswith(b'\n') and len(recu) < 1 << 20 and (reste := fin - time.monotonic()) > 0:
                    s.settimeout(reste)
                    bloc = s.recv(65536)
                    if not bloc:
                        break
                    recu += bloc
                m = sig.deballer(recu, f'tcp-{ip}')
                if m is not None and m['_n'] == nom:
                    return m
        except OSError:
            continue
    return None


def chemin_stockage(ici: str, lui: str) -> str:
    """Pourquoi les battements ne peuvent pas passer par le réseau de stockage ; '' s'ils le peuvent (pur). Adresses propres des deux
    nœuds avec préfixe : distinctes, et dans le même réseau (sinon le paquet partirait par la passerelle, donc par le management)."""
    try:
        a = ipaddress.IPv4Interface(ici) if ici else None
        b = ipaddress.IPv4Interface(lui) if lui else None
    except ValueError:
        return 'adresse'
    if a is None:
        return 'ici'
    if b is None:
        return 'pair'
    return '' if a.ip != b.ip and b.ip in a.network and a.ip in b.network else 'reseau'


def _res_pair(p: dict) -> dict:
    """Ressources vues dans le battement du pair (un pair encore en actif / passif n'annonce que son rôle global)."""
    if p.get('res'):
        return p['res']
    return {'kha': {'role': p.get('role'), 'disk': p.get('disk'), 'auto': p.get('auto'), 'gen': p.get('gen')}} if p else {}


def retour_possible(e: dict, r: str) -> bool:
    """Ressource r tenue ici alors que son nœud préféré (le pair) est vivant, hors maintenance, à jour et connecté :
    elle peut lui revenir (la configuration aussi pour kha : empreintes identiques exigées)."""
    m, p = e['moi'][r], _res_pair(e['pair']).get(r, {})
    return (e['pair_vivant'] and m.get('role') == 'active' and p.get('role') != 'active' and e['pref'][r] == e['peer']
            and not e['pair'].get('maint') and p.get('disk') == 'UpToDate' and m.get('cs') == 'Connected'
            and (r != 'kha' or e['pair'].get('hash') == e.get('hash'))
            # jamais vers un nœud coupé du réseau de stockage, ni juste après l'avoir quitté pour cette raison
            and e.get('st_pair') not in juge.MAUVAIS and (e.get('st_retour') or {}).get(r, True)
            # bug 11 : pas de retour vers un nœud qui vient d'échouer à servir r (il l'a rendue)
            and r not in (e['pair'].get('echecs') or []))


def regles_aa(e: dict) -> dict:
    """regles_aa_base, puis le réseau de stockage (juge.py), puis les reprises incomplètes (bug 11, 1.7.1)."""
    return regles_incompletes(e, bilan.regles_copies(e, juge.regles_stockage(e, regles_aa_base(e))))


def regles_incompletes(e: dict, d: dict) -> dict:
    """Ressource tenue ici dont la reprise a échoué (configuration non appliquée, adresse non posée : jamais d'adresse
    sans service). Nouvel essai toutes les REESSAI s ; après ESSAIS échecs, rendue au pair s'il est vivant, hors
    maintenance, avec une copie à jour, la réplication connectée, et sans échec récent de sa part sur cette ressource
    (pas de va-et-vient). Sinon les essais continuent. Ajoutée après les autres décisions (isolement, double détenteur,
    retour au nœud préféré passent avant)."""
    moi, acts = e['moi'], list(d['actions'])
    deja = {r for _, r, _ in acts}
    essais, depuis = e.get('essais') or {}, e.get('essai_depuis') or {}
    for r in e['ressources']:
        m = moi[r]
        if m.get('role') != 'active' or not m.get('incomplete') or r in deja or e['maint']:
            continue
        p = _res_pair(e['pair']).get(r, {}) if e['pair_vivant'] else {}
        n = essais.get(r, 0)
        if (n >= ESSAIS and e['pair_vivant'] and not e['pair'].get('maint') and not e.get('pair_coupe')
                and p.get('role') != 'active' and p.get('disk') == 'UpToDate' and m.get('cs') == 'Connected'
                and not p.get('inc') and r not in (e['pair'].get('echecs') or [])):
            acts.append(('rendre', r, f'reprise de {r} incomplète ici après {n} essais : {r} rendue à {e["peer"]}, '
                                      'qui a une copie à jour'))
        elif depuis.get(r) is None or depuis[r] >= REESSAI:
            acts.append(('reessai', r, f'reprise de {r} incomplète (configuration non appliquée, adresse non posée) : '
                                       f'essai {n + 1}'))
    return dict(d, actions=acts)


def regles_aa_base(e: dict) -> dict:
    """Décisions actif / actif pour un tour de boucle. e : node, peer, ressources, pref {r: nœud}, moi {r: role, disk,
    cs, peer_role, auto}, maint, pair_vivant, pair (battement : maint, hash, res {r: role, disk, auto}), hash,
    temoin_ok, temoin_pair (secondes depuis le dernier message du pair reçu par le témoin, None si jamais),
    temoin_depuis, demarre (le démon tourne depuis plus de DEAD s), pret {r: secondes depuis que retour_possible}.
    Rend {'actions': [(op, r, motif)], 'alerte': texte} ; op : promote, promote_auto, demote, isoler, resolve, departager, reconnect."""
    acts, alerte = [], ''
    moi, R_ = e['moi'], e['ressources']
    held = [r for r in R_ if moi[r].get('role') == 'active']
    if e.get('pair_coupe'):
        # pair en maintenance, réplication et lien HA coupés volontairement : il ne prend rien (refus du moteur tant
        # qu'il n'est pas sorti de maintenance) ; ce nœud sert tout, sans règle d'isolement ni alerte. Copie
        # « Consistent » (ce nœud a redémarré seul) : prise forcée, la copie du pair est forcément plus ancienne.
        if e['maint']:
            return {'actions': acts, 'alerte': ''}
        for r in R_:
            m = moi[r]
            if m.get('role') == 'active':
                continue
            if m.get('disk') == 'UpToDate':
                acts.append(('promote', r, f'{e["peer"]} en maintenance (réplication et lien HA coupés) : ce nœud prend {r}'))
            elif m.get('disk') == 'Consistent':
                acts.append(('promote_force', r, f'{e["peer"]} en maintenance (réplication et lien HA coupés), copie de {r} '
                                                 'la plus récente : ce nœud prend ' + r))
        return {'actions': acts, 'alerte': ''}
    if not e['pair_vivant'] and not e['temoin_ok']:
        # minoritaire : ni pair ni témoin. Il rend ce qu'il sert (l'autre nœud, s'il voit le témoin, va le prendre)
        if e['demarre']:
            for r in held:
                acts.append(('isoler', r, f'isolé (ni {e["peer"]} ni le témoin depuis {DEAD} s) : {r} rendue'))
        return {'actions': acts, 'alerte': 'nœud isolé : ni le partenaire ni le témoin ne répondent' if e['demarre'] else ''}
    if not e['temoin_ok']:
        alerte = 'témoin injoignable : plus aucune bascule automatique possible (les ressources restent en place)'
    if e['pair_vivant']:
        if not e['pair'].get('res') and e['pair'].get('role') is None:
            return {'actions': acts, 'alerte': alerte}      # battement sans état (pair qui démarre) : ne rien décider
        pres = _res_pair(e['pair'])
        coupees = [r for r in R_ if moi[r].get('cs') not in (None, 'Connected', 'StandAlone', 'SyncSource', 'SyncTarget')]
        if coupees and not e['pair'].get('crepl'):
            # (pair en maintenance qui a coupé la réplication volontairement : pas d'alerte, 2026-12-24)
            # réplication coupée mais le pair répond (management) : personne ne bouge, la copie de l'autre prend du retard
            alerte = (alerte + ' ; ' if alerte else '') + (f'réplication coupée ({", ".join(coupees)}) : {e["peer"]} répond par le management, chaque nœud '
                      'continue de servir ses données ; la copie de l\'autre nœud est en retard')
        for r in R_:
            m, p = moi[r], pres.get(r, {})
            if m.get('role') == 'active' and p.get('role') == 'active':
                continue        # servie des deux côtés (coupure passée) : bilan.regles_copies départage
            if m.get('cs') == 'StandAlone' and m.get('role') != 'active' and p.get('role') == 'active':
                # le pair sert r, pas ce nœud : sa copie fait foi (split-brain après une reprise seule : 07:58 au banc)
                acts.append(('rejoin', r, f'réplication de {r} reprise depuis {e["peer"]}, qui la sert (copie locale '
                                          'écartée si elle a divergé)'))
            elif m.get('cs') == 'StandAlone' and not e['maint']:
                acts.append(('reconnect', r, f'réplication de {r} reprise'))
            if m.get('role') == 'active':
                if retour_possible(e, r) and e['pret'].get(r, 0) >= RETOUR:
                    acts.append(('demote', r, f'{r} rendue à son nœud préféré {e["peer"]} (à jour depuis {RETOUR} s)'))
                continue
            if p.get('role') == 'passive':
                # personne ne sert r (le pair l'annonce explicitement passive) : le nœud préféré la prend ; l'autre
                # seulement si le préféré est en maintenance ou pas à jour
                if e['maint'] or m.get('disk') != 'UpToDate':
                    continue
                if m.get('peer_role') == 'Primary':
                    continue        # DRBD voit le pair Primary : battement pas encore à jour (pair qui redémarre)
                if r in (e.get('echecs_ici') or []):
                    continue        # bug 11 : ce nœud vient de rendre r après des reprises en échec, il ne la reprend pas
                if r in (e['pair'].get('echecs') or []):
                    acts.append(('promote', r, f'{r} libre, rendue par {e["peer"]} après des reprises en échec : '
                                               'ce nœud la prend'))
                elif e['pref'][r] == e['node'] or e['pair'].get('maint') or p.get('disk') != 'UpToDate' or \
                        (e.get('st_pair') in juge.MAUVAIS and e.get('st_ici') == 'ok'):
                    acts.append(('promote', r, f'{r} libre : ce nœud la prend'))
        return {'actions': acts, 'alerte': alerte}
    # pair muet sur les deux chemins, témoin joignable
    if not e['demarre']:
        return {'actions': acts, 'alerte': alerte}
    tp, depuis = e.get('temoin_pair'), e.get('temoin_depuis') or 0
    if not ((tp is not None and tp >= PRISE) or (tp is None and depuis >= PRISE)):
        if tp is not None and tp >= DEAD:
            return {'actions': acts, 'alerte': f'{e["peer"]} muet ici et pour le témoin : prise de '
                                              f'ses ressources à {PRISE} s'}
        return {'actions': acts, 'alerte': f'{e["peer"]} injoignable d\'ici mais vu par le témoin : lien coupé entre les '
                                          'nœuds, aucune ressource ne change de nœud'}
    for r in R_:
        m = moi[r]
        if m.get('role') == 'active' or e['maint']:
            continue
        if m.get('peer_role') == 'Primary':
            continue        # DRBD n'a pas encore constaté la perte du pair
        if m.get('disk') != 'UpToDate':
            # copie « Consistent » (nœud qui démarre seul : DRBD ne sait pas si elle est la dernière). Le témoin a retenu
            # le dernier serveur de r et les copies à jour lors de son dernier compte rendu : prise forcée si ce nœud en
            # fait partie, sinon attente (sa copie peut être en retard : seul le pair a les dernières écritures).
            w = (e.get('temoin_res') or {}).get(r) or {}
            if m.get('disk') == 'Consistent' and (w.get('serveur') == e['node'] or e['node'] in (w.get('a_jour') or [])):
                acts.append(('promote_force', r, f'{e["peer"]} muet (pair et témoin), copie de {r} à jour selon le témoin '
                                                 f'(dernier serveur {w.get("serveur")}, changement n° {w.get("gen")}) : '
                                                 f'ce nœud prend {r}'))
                continue
            alerte = (f'{e["peer"]} muet mais copie locale de {r} {m.get("disk")}'
                      + (f', non confirmée à jour par le témoin (dernier serveur {w["serveur"]})' if w.get('serveur')
                         else ', témoin sans information sur cette ressource')
                      + f' : {r} attend le retour de {e["peer"]} (ou « Forcer » en connaissance de cause)')
            continue
        acts.append(('promote_auto', r, f'{e["peer"]} muet (pair et témoin) : ce nœud prend {r}'))
    return {'actions': acts, 'alerte': alerte}


def anneau(c: dict, r: str) -> tuple[str, str, str]:
    """3 nœuds : (nœud qui sert r, nœud qui en porte la copie, troisième nœud)."""
    noms = [n['name'] for n in c['nodes']]
    i = RES_N3.index(r)
    return noms[i], noms[(i + 1) % 3], noms[(i + 2) % 3]


def regles_n3(e: dict) -> dict:
    """3 nœuds : décisions pour UNE ressource (e comme regles_aa : pair = l'autre nœud de la ressource, « témoin » = le
    troisième nœud, temoin_res = mémoire commune). En plus de regles_aa : une prise sans réplication en état
    (promote_auto, ou promote d'une ressource libre alors que la copie n'est pas connectée) exige que la mémoire dise
    la copie de ce nœud à jour ; sinon la ressource attend le retour de son autre nœud (ou « Forcer »)."""
    d = regles_aa(e)
    w = e.get('temoin_res') or {}
    t = e.get('temoin_nom') or 'le troisième nœud'
    acts = []
    for op, r, motif in d['actions']:
        m = e['moi'][r]
        if op == 'promote_auto' or (op == 'promote' and m.get('cs') != 'Connected'):
            x = w.get(r) or {}
            if e['node'] not in (x.get('a_jour') or []):
                d['alerte'] = (f'{e["peer"]} muet, mais la copie de {r} ici n\'est pas confirmée à jour (dernier serveur '
                               f'{x.get("serveur") or "inconnu"}) : {r} attend le retour de {e["peer"]} '
                               '(ou « Forcer » en connaissance de cause)')
                continue
        acts.append((op, r, motif.replace('le témoin', t).replace('témoin', t)))
    d['actions'] = acts
    d['alerte'] = (d.get('alerte') or '').replace('le témoin', t).replace('témoin', t)
    # à 3 nœuds, le « témoin » d'une ressource est un nœud du cluster : sa perte laisse une majorité de deux nœuds,
    # le message des 2 nœuds + témoin (« plus aucune bascule automatique ») serait faux
    if 'plus aucune bascule automatique possible' in d['alerte']:
        d['alerte'] = (f'{t} injoignable : les deux autres nœuds gardent la majorité ; si l\'un d\'eux tombe aussi, '
                       'le dernier gèle ses écritures plutôt que de servir seul')
        if e.get('tiers_coupe'):
            d['alerte'] = ''        # troisième nœud en maintenance coupée : volontaire, pas d'alerte
    return d


MSG_DEBOUT = ('bascule automatique suspendue : le démon de haute disponibilité de l\'autre nœud ne répond pas, mais sa machine est allumée et peut '
              'servir les données ; vérifier l\'autre nœud, puis « Forcer l\'activation » seulement s\'il est arrêté')
MSG_ISOLE = ('l\'autre nœud ne répond plus, mais ce nœud est coupé du réseau de stockage : il ne prend pas le service ; vérifier sa carte, son câble '
             'et le switch de stockage')
MSG_RETARD = ('l\'autre nœud ne répond plus et a servi des clients sans réplication : la copie de ce nœud n\'a pas leurs dernières écritures, il ne prend pas '
              'le service ; rétablir l\'autre nœud, puis « Forcer l\'activation » seulement s\'il est perdu')
MSG_PERTE = ('copie locale perdue (membre de l\'agrégat injoignable ou disque en échec) : '
             'les données sont lues et écrites sur le pair ; rattachement automatique au retour du membre')
PERTE = 5           # agrégat : membre perdu depuis PERTE s sur le nœud actif → bascule vers l'autre tête
ESSAI = 30          # agrégat : délai entre deux tentatives (bascule pour disque perdu, rattachement)


def disque_local_perdu(l: dict, perte_depuis: float | None, maintenant: float) -> bool:
    """Actif / passif : la copie locale de « kha » ne sert plus (DRBD l'a détachée après des I/O en échec) ou un
    membre de l'agrégat de cette tête est perdu depuis PERTE s."""
    d = (l.get('drbd') or {}).get('disk')
    if d in ('Diskless', 'Failed'):
        return True
    return l.get('agregat_ok') is False and perte_depuis is not None and maintenant - perte_depuis >= PERTE


def volontaire(l: dict, proc: dict, en_cours: bool, cede: bool, coupe: bool, pairs: list[dict],
               maintenant: float) -> bool:
    """Opération HA demandée en cours (V13 : pas d'e-mail « Bascule HA » pour une bascule voulue) : procédure de
    maintenance / arrêt / reprise ici (et FIN_VOLONTAIRE s après), bascule « Basculer vers » (cede), lien en cours de
    coupure, ce nœud en maintenance ou noté coupé, ou un nœud vivant qui annonce la même chose dans ses battements
    (« vol », maintenance, cède, coupe). Une panne (pair muet, aucune annonce) n'est jamais volontaire (pur)."""
    en_proc = bool(proc.get('etapes')) and (not proc.get('fin') or maintenant - float(proc['fin']) < FIN_VOLONTAIRE)
    if en_cours or en_proc or cede or coupe or l.get('maintenance') or l.get('coupe_lien') or l.get('pairs_coupes'):
        return True
    return any(p.get('vol') or p.get('maint') or p.get('cede') or p.get('coupe') for p in pairs)


TLS_REESSAI = 60      # s entre deux copies demandées pour le seul certificat (copie refusée : pas de boucle serrée)
_tls_essai = [0.0]


def tls_a_recopier(tls_pair: str | None, l: dict, maintenant: float | None = None) -> bool:
    """Certificat de l'interface différent de celui du nœud qui porte la configuration (intégration vCenter : même
    empreinte sur l'IP flottante après une bascule). Un pair d'une version précédente n'annonce pas « tls » : rien."""
    if not tls_pair or not l.get('tls_sha256') or tls_pair == l.get('tls_sha256'):
        return False
    t = time.time() if maintenant is None else maintenant
    if t - _tls_essai[0] < TLS_REESSAI:
        return False
    _tls_essai[0] = t
    return True


def pair_pret(l: dict, p: dict, vivant: bool) -> bool:
    """Le pair peut reprendre le service (mêmes conditions que la bascule volontaire, plus son agrégat complet)."""
    return (vivant and p.get('role') == 'passive' and not p.get('maint') and p.get('disk') == 'UpToDate'
            and p.get('agregat_ok') is not False and p.get('hash') == l.get('state_hash'))


# --------------------------------------------------------------------------------------------- mise à jour roulante
class MajCluster:
    """« Mettre à jour le cluster » (1.9.7, kstore/majcluster.py pour les règles pures). Chaque nœud exécute son
    propre cycle (sauvegarde .kbak, maintenance, image signée, redémarrage, contrôle, sortie de maintenance,
    resynchronisation, clients) et passe la main au suivant ; le plan est gardé sur disque des deux côtés et le cycle
    reprend après le redémarrage du nœud. L'autre nœud surveille : nœud qui ne revient pas, resynchronisation qui ne
    finit pas → arrêt net, alerte, e-mail. Messages entre nœuds : canal TCP signé du démon (k = majc-*, noeud)."""

    # chemin du stockage (Demon.suivre_stockage) : autre nœud → son adresse de stockage, quand ce chemin est en service
    st_pair: dict[str, str] = {}

    def majc_init(self):
        self.majc_verrou = threading.RLock()
        self.majc_fil: threading.Thread | None = None
        self.majc_pair: dict | None = None      # dernière copie du plan lue chez le pair
        self.majc_pair_t = 0.0                  # dernière lecture réussie du plan du pair
        self.majc_tic_t = 0.0
        self.majc_repris = False
        self.majc_absent_t = 0.0               # depuis quand le pair répond sans le plan en cours (1.9.9)
        try:
            with open(majcluster.ETAT) as fh:
                self.majc = json.load(fh)
        except (OSError, ValueError):
            self.majc = None

    # ---------------------------------------------------------------- outils
    def adresses_de(self, x: str) -> tuple:
        return (self.c['peer_ip'], self.c['peer_mgmt'], *([self.st_pair[x]] if self.st_pair.get(x) else []))

    def requete(self, x: str, req: dict, timeout: int = 20, cle: bytes | None = None, taille: int = 4 << 20) -> dict | None:
        """Requête signée à x, réponse rendue même en refus ({'ok': False, 'error'}) ; None si injoignable. cle : signée
        avec cette clé au lieu de celle du démon (renouvellement de la clé du cluster)."""
        for ip in self.adresses_de(x):
            try:
                with socket.create_connection((ip, self.c['port_ha']), timeout=timeout) as s:
                    s.sendall(self.sig.emballer(req, cle) + b'\n')
                    m = self.sig.deballer(s.makefile('rb').readline(taille), f'tcp-{req.get("k")}-{ip}')
                    if m is not None and m['_n'] == x:      # la réponse d'un autre nœud n'est pas celle de x
                        return m
            except OSError:
                continue
        return None

    def majc_sauver(self):
        with self.majc_verrou:
            if self.majc is None:
                try:
                    os.unlink(majcluster.ETAT)
                except OSError:
                    pass
                return
            _ecrire(majcluster.ETAT, json.dumps(self.majc))

    def majc_leger(self) -> dict | None:
        """Plan sans journal (chaque nœud garde le sien ; message borné à 64 Kio par le serveur TCP)."""
        if not self.majc:
            return None
        return {k: v for k, v in self.majc.items() if k not in ('journal', 'controles')}

    def majc_j(self, msg: str, niveau: str = 'info', etape: str | None = None):
        with self.majc_verrou:
            if self.majc:
                majcluster.journaliser(self.majc, self.c['node'], msg, niveau, etape)
                self.majc_sauver()
        journal('mise à jour du cluster : ' + msg, syslog.LOG_ERR if niveau == 'erreur' else syslog.LOG_NOTICE)

    def majc_etape(self, eid: str, etat: str, detail: str = ''):
        with self.majc_verrou:
            majcluster.etape(self.majc, self.c['node'], eid, etat, detail)
            self.majc_sauver()
        journal(f'mise à jour du cluster : {majcluster.LIBELLES[eid]} : {etat}' + (f' — {detail}' if detail else ''),
                syslog.LOG_ERR if etat == 'echec' else syslog.LOG_NOTICE)

    def majc_courriel(self, quoi: str, fr: str, en: str, detail: str = '', niveau: str = 'info'):
        """E-mail par les alertes de kstore (événement unique, envoyé si les alertes par e-mail sont réglées)."""
        try:
            agent('alerts.signal', {'key': f'{self.majc["id"]}-{quoi}'[:100], 'title': {'fr': fr, 'en': en},
                                    'detail': detail[:4000], 'level': niveau, 'event': True}, timeout=30)
        except Exception as e:
            journal(f'mise à jour du cluster : e-mail « {fr} » non préparé : {e}', syslog.LOG_WARNING)

    def majc_alerte(self, active: bool, detail: str = ''):
        try:
            if active:
                agent('alerts.signal', {'key': 'majc-arret', 'title': {'fr': 'Mise à jour du cluster arrêtée',
                                                                       'en': 'Cluster update stopped'},
                                        'detail': detail[:4000], 'level': 'danger'}, timeout=30)
            else:
                agent('alerts.signal', {'key': 'majc-arret', 'active': False}, timeout=30)
        except Exception as e:
            journal(f'mise à jour du cluster : alerte non posée : {e}', syslog.LOG_WARNING)

    def majc_partager(self):
        """Plan (sans journal) envoyé au pair : il connaît le plan, son état et les demandes d'arrêt."""
        p = self.majc_leger()
        if not p:
            return
        m = self.requete(self.c['peer'], {'k': 'majc-maj', 'plan': p}, timeout=20)
        if not m or not m.get('ok'):
            journal(f'mise à jour du cluster : plan non recopié sur {self.c["peer"]} : '
                    f'{(m or {}).get("error") or "injoignable"}', syslog.LOG_WARNING)

    def majc_conns(self) -> list:
        """Clients de stockage connectés au cluster (les deux nœuds) : adresse du cluster ici, battement du pair."""
        out = list(self.local.get('conns') or [])
        for x in (self.local.get('ressources') or {}).values():
            out += x.get('conns') or []
        p = self.pair or {}
        out += p.get('conns') or []
        for x in (p.get('res') or {}).values():
            out += (x or {}).get('conns') or []
        return out

    @staticmethod
    def boot_id() -> str:
        try:
            with open('/proc/sys/kernel/random/boot_id') as fh:
                return fh.read().strip()
        except OSError:
            return ''

    @staticmethod
    def majc_version(etat_socle: dict | None, plan: dict) -> str | None:
        """Version en service de l'image que met à jour ce plan."""
        return majcluster.versions_de(etat_socle).get(plan.get('couche')) or (etat_socle or {}).get('version')

    # ---------------------------------------------------------------- rapport et contrôles
    def majc_rapport(self, source: str | None) -> dict:
        st = agent('ha.status', timeout=60)
        try:
            se = agent('socle.etat', timeout=90)
        except Exception as e:
            se = {'actif': False, 'erreur': str(e)}
        maj = {}
        if se.get('actif'):
            try:
                maj = agent('socle.maj_verifier', {'source': source}, timeout=330) or {}
            except Exception as e:
                maj = {'erreur': str(e)}
        try:
            services = agent('services', timeout=60) or []
        except Exception:
            services = []
        try:
            kb = agent('appbackup.status', timeout=60) or {}
        except Exception:
            kb = {}
        rs = st.get('ressources') or {}
        return {'node': self.c['node'], 'mode': self.c.get('mode') or 'ap', 'role': st.get('role'),
                'ressources': {r: {'role': x.get('role')} for r, x in rs.items()},
                'maintenance': bool(st.get('maintenance')), 'coupe_repl': bool(st.get('coupe_repl')),
                'coupe_lien': bool(st.get('coupe_lien')), 'pairs_coupes': list(st.get('pairs_coupes') or []),
                'arret': bool(st.get('arret')), 'en_cours': bool(self.en_cours), 'alerte': self.alerte,
                'redemarrage': st.get('redemarrage'),
                'incompletes': [r for r, x in rs.items() if x.get('incomplete')],
                'immuable': bool(se.get('actif')), 'version': se.get('version'), 'images': majcluster.versions_de(se),
                'essai': majcluster.en_essai(se),
                'libre': (se.get('donnees') or {}).get('libre'),
                'maj': {**{k: maj.get(k) for k in ('courante', 'nouvelle', 'erreur')}, 'etapes': majcluster.etapes_de(maj)},
                'services_echec': sorted({s.get('unit') for s in services if s.get('active') == 'failed'}),
                'kbak': bool(kb.get('passphrase_set')), 'drbd': majcluster.drbd_de(st),
                'temoin_ok': self.temoin_ok() if self.aa else None, 'source': source}

    def majc_controles(self, source: str | None, fenetre: dict | None) -> tuple[list, dict, dict | None]:
        """Contrôles préalables : rapport de ce nœud et du pair (en parallèle), puis règles pures."""
        rep: dict = {}

        def chez_pair():
            rep['m'] = self.requete(self.c['peer'], {'k': 'majc-rapport', 'source': source}, timeout=400)
        t = threading.Thread(target=chez_pair, daemon=True)
        t.start()
        loc = self.majc_rapport(source)
        t.join(420)
        m = rep.get('m')
        pair = m.get('rapport') if m and m.get('ok') else None
        vue = {'peer': self.c['peer'], 'deux_chemins': all(time.time() - v < 3 for v in self.vu.values()),
               'muets': [CHEMINS[k] for k, v in self.vu.items() if time.time() - v >= 3],
               'erreur_pair': (m or {}).get('error') or ('injoignable' if m is None else '')}
        return majcluster.controles(loc, pair, vue, fenetre), loc, pair

    # ---------------------------------------------------------------- commandes (API, socket de contrôle)
    def majc_commande(self, op: str, a: dict):
        if self.mode_n3() and op != 'noeud':
            if op == 'majc_etat':
                return {'plan': None, 'n3': True, 'node': self.c['node'], 'peer': None}
            raise ValueError('cluster à 3 nœuds : « Mettre à jour le cluster » non pris en charge (un nœud à la fois, '
                             'en maintenance, par la page Système immuable)')
        if op == 'majc_etat':
            return self.majc_vue()
        if op == 'majc_essai':
            src = self.majc_source(a.get('source'))
            cs, loc, pair = self.majc_controles(src, None)
            plan = majcluster.nouveau_plan(loc, pair, cs, str(a.get('actor') or '?'), src, None) if pair else None
            journal(f'mise à jour du cluster : essai à blanc par {a.get("actor") or "?"} : '
                    + ('tous les contrôles passent' if majcluster.tout_ok(cs) else
                       'refusé (' + ', '.join(c['id'] for c in cs if not c['ok']) + ')'))
            return {'ok': majcluster.tout_ok(cs), 'controles': cs, 'plan': plan, 'essai': True,
                    'etapes': majcluster.ETAPES, 'libelles': majcluster.LIBELLES}
        if op == 'majc_lancer':
            return self.majc_lancer(a)
        if op == 'majc_arreter':
            return self.majc_arreter(str(a.get('actor') or '?'))
        if op == 'majc_acquitter':
            return self.majc_acquitter(str(a.get('actor') or '?'))
        if op == 'majc_chemins':
            return self.majc_chemins(a)
        if op == 'noeud':
            return self.noeud_distant(a)
        raise ValueError(f'commande inconnue : {op}')

    @staticmethod
    def majc_source(s) -> str | None:
        if s in (None, '', 'github'):
            return None
        if s in ('fichiers', majcluster.SOURCE_FICHIERS):
            return majcluster.SOURCE_FICHIERS
        raise ValueError('source : github ou fichiers')

    def majc_vue(self) -> dict:
        """Plan vu des deux nœuds (chacun fait foi pour sa progression ; journaux réunis)."""
        with self.majc_verrou:
            p = majcluster.fusionner(self.majc, self.majc_pair, self.c['node'], self.c['peer'])
        return {'plan': p, 'node': self.c['node'], 'peer': self.c['peer'], 'cycle': bool(self.majc_fil and self.majc_fil.is_alive()),
                'pair_lu': round(time.time() - self.majc_pair_t, 1) if self.majc_pair_t else None,
                'etapes': majcluster.ETAPES, 'libelles': majcluster.LIBELLES}

    def majc_lancer(self, a: dict):
        with self.majc_verrou:
            if self.majc and self.majc.get('etat') in ('planifie', 'en_cours'):
                raise ValueError('une mise à jour du cluster est déjà ' + ('planifiée' if self.majc['etat'] == 'planifie'
                                                                          else 'en cours'))
            if self.majc and self.majc.get('etat') == 'arrete':
                raise ValueError('la dernière mise à jour du cluster est arrêtée : « Acquitter » d\'abord (après avoir '
                                 'vérifié les nœuds)')
        if clecluster.lire(clecluster.ETAT).get('phase'):
            raise ValueError('un renouvellement de la clé du cluster est en cours : attendre sa fin')
        src = self.majc_source(a.get('source'))
        fen = a.get('fenetre') or None
        if fen is not None:
            if not isinstance(fen, dict) or not isinstance(fen.get('debut'), (int, float)):
                raise ValueError('fenêtre de maintenance : début attendu')
            fen = {'debut': float(fen['debut']), 'fin': float(fen['fin']) if fen.get('fin') is not None else None}
        cs, loc, pair = self.majc_controles(src, fen)
        if not majcluster.tout_ok(cs):
            raise ValueError('contrôles préalables en échec : ' + '; '.join(c['detail'] for c in cs if not c['ok']))
        p = majcluster.nouveau_plan(loc, pair, cs, str(a.get('actor') or '?'), src, fen,
                                    alea=os.urandom(3).hex(), attente_vsphere=bool(a.get('attente_vsphere')))
        p['coordinateur'] = self.c['node']
        with self.majc_verrou:
            self.majc, self.majc_pair = p, None
            ordre = ' puis '.join(p['ordre'])
            if fen:
                self.majc_j(f'planifiée par {p["par"]} : {p["depart"]} → {p["cible"]}, {ordre}, fenêtre du '
                            + time.strftime('%Y-%m-%d %H:%M', time.localtime(fen['debut']))
                            + (' au ' + time.strftime('%Y-%m-%d %H:%M', time.localtime(fen['fin'])) if fen.get('fin') else ''))
            else:
                self.majc_j(f'lancée par {p["par"]} : {p["depart"]} → {p["cible"]}, {ordre}')
        self.majc_alerte(False)
        self.majc_partager()
        if not fen:
            self.majc_demarrer()
        return self.majc_vue()

    def majc_demarrer(self):
        p = self.majc
        self.majc_courriel('debut', f'Mise à jour du cluster {self.c["cluster"]} commencée',
                           f'Cluster {self.c["cluster"]} update started',
                           f'{p["depart"]} → {p["cible"]} ; ordre : {", ".join(p["ordre"])}')
        self.majc_suivant()

    def majc_suivant(self):
        p = self.majc
        x = majcluster.prochain(p)
        if x is None:
            with self.majc_verrou:
                p.update(etat='fini', fini=time.time())
            self.majc_j(f'terminée : tous les nœuds en {p["cible"]}')
            self.majc_courriel('fin', f'Mise à jour du cluster {self.c["cluster"]} terminée',
                               f'Cluster {self.c["cluster"]} update finished',
                               f'Tous les nœuds sont en {p["cible"]} : {", ".join(p["ordre"])}')
            self.majc_partager()
            return
        if p.get('arret_demande'):
            return self.majc_stop(f'arrêtée à la demande avant {x}', alerte=False)
        if majcluster.fenetre_passee(p):
            return self.majc_stop(f'fenêtre de maintenance terminée : {x} reste à mettre à jour', alerte=False)
        if x == self.c['node']:
            return self.majc_lancer_cycle()
        m = self.requete(x, {'k': 'majc-tour', 'plan': self.majc_leger()}, timeout=30)
        if m and m.get('ok'):
            self.majc_j(f'main passée à {x}')
        else:
            # le pair relit le plan toutes les 15 s et commence de lui-même (le message n'est qu'un raccourci)
            self.majc_j(f'{x} pas encore prévenu ({(m or {}).get("error") or "injoignable"}) : il relira le plan', 'info')

    def majc_stop(self, motif: str, noeud: str | None = None, etape: str | None = None, alerte: bool = True):
        """Arrêt net : plan arrêté, aucun nœud suivant ; alerte et e-mail ; retour arrière proposé si ce nœud a déjà
        la nouvelle version écrite ou démarrée."""
        p = self.majc
        if not p:
            return
        with self.majc_verrou:
            if noeud and etape and noeud in p['noeuds']:
                majcluster.etape(p, noeud, etape, 'echec', motif)
            p.update(etat='arrete', erreur=motif, fini=time.time())
            if noeud == self.c['node']:
                try:
                    p['retour'] = majcluster.proposition_retour(agent('socle.etat', timeout=90), p.get('depart'), p.get('cible'),
                                                               p.get('couche'))
                    if p['retour']:
                        p['retour']['noeud'] = noeud
                except Exception:
                    pass
            self.majc_sauver()
        self.majc_j('arrêtée : ' + motif, 'erreur' if alerte else 'info')
        if alerte:
            r = (p.get('retour') or {}).get('detail')
            self.majc_alerte(True, motif + (f' ; retour possible : {r}' if r else ''))
            self.majc_courriel('arret', f'Mise à jour du cluster {self.c["cluster"]} arrêtée',
                               f'Cluster {self.c["cluster"]} update stopped', motif + (f'\n{r}' if r else ''), 'danger')
        else:
            self.majc_courriel('arret', f'Mise à jour du cluster {self.c["cluster"]} interrompue',
                               f'Cluster {self.c["cluster"]} update interrupted', motif)
        self.majc_partager()

    def majc_arreter(self, actor: str):
        p = self.majc
        if not p or p.get('etat') not in ('planifie', 'en_cours'):
            raise ValueError('aucune mise à jour du cluster planifiée ou en cours')
        if p['etat'] == 'planifie':
            with self.majc_verrou:
                p.update(etat='annule', fini=time.time(), erreur=f'annulée par {actor}')
            self.majc_j(f'annulée par {actor} avant son début')
        else:
            with self.majc_verrou:
                p['arret_demande'] = True
            self.majc_j(f'arrêt demandé par {actor} : le nœud en cours finit son cycle, le suivant ne commence pas')
        self.majc_partager()
        return self.majc_vue()

    def majc_acquitter(self, actor: str):
        p = self.majc
        if p and p.get('etat') in ('planifie', 'en_cours'):
            raise ValueError('mise à jour du cluster planifiée ou en cours : « Arrêter » d\'abord')
        if p:
            try:
                with open(majcluster.ARCHIVES) as fh:
                    arch = json.load(fh)
            except (OSError, ValueError):
                arch = []
            arch = ([p] + arch)[:10]
            _ecrire(majcluster.ARCHIVES, json.dumps(arch))
            journal(f'mise à jour du cluster {p.get("id")} acquittée par {actor}')
        with self.majc_verrou:
            self.majc, self.majc_pair, self.majc_pair_t = None, None, 0.0
            self.majc_sauver()
        self.majc_alerte(False)
        m = self.requete(self.c['peer'], {'k': 'majc-acquitter', 'par': actor}, timeout=20)
        if not m or not m.get('ok'):
            journal(f'mise à jour du cluster : acquittement non recopié sur {self.c["peer"]}', syslog.LOG_WARNING)
        return self.majc_vue()

    # ---------------------------------------------------------------- messages du pair (canal TCP signé)
    def tcp_majc(self, m: dict) -> dict:
        k = m.get('k')
        if k == 'majc-rapport':
            return {'ok': True, 'rapport': self.majc_rapport(self.majc_source(m.get('source')))}
        if k == 'majc-plan':
            return {'ok': True, 'plan': self.majc}
        if k in ('majc-maj', 'majc-tour'):
            p = majcluster.valider_plan_recu(m.get('plan'), [self.c['node']] + self.autres_noms())
            self.majc_recevoir(p)
            if k == 'majc-tour':
                self.majc_peut_commencer()
            return {'ok': True}
        if k == 'majc-acquitter':
            if self.majc and self.majc.get('etat') in ('planifie', 'en_cours'):
                return {'ok': False, 'error': 'mise à jour en cours ici'}
            with self.majc_verrou:
                self.majc, self.majc_pair, self.majc_pair_t = None, None, 0.0
                self.majc_sauver()
            self.majc_alerte(False)
            return {'ok': True}
        if k == 'majc-chemins':
            v = m.get('verdict') if isinstance(m.get('verdict'), dict) else {}
            if str(v.get('noeud') or '') != self.c['node']:
                return {'ok': False, 'error': 'verdict pour un autre nœud'}
            return self.majc_chemins(v)
        if k == 'noeud':
            return {'ok': True, 'result': self.noeud_recu(m)}
        return {'ok': False, 'error': f'message inconnu : {k}'}

    def majc_recevoir(self, p: dict):
        """Plan du pair : adopté s'il est nouveau ; sinon sa progression (son nœud) et les états globaux (arrêt,
        annulation, demande d'arrêt) sont repris, ce nœud gardant sa propre progression et son journal."""
        moi, lui = self.c['node'], self.c['peer']
        with self.majc_verrou:
            ici = self.majc
            if not ici or ici.get('id') != p['id']:
                if ici and ici.get('etat') in ('planifie', 'en_cours'):
                    raise ValueError(f'une autre mise à jour ({ici.get("id")}) est en cours ici')
                n = dict(p, journal=[], controles=[])
                self.majc = n
                majcluster.journaliser(n, moi, f'plan {p["id"]} reçu de {lui} ({p["depart"]} → {p["cible"]})')
            else:
                ici['noeuds'][lui] = p['noeuds'][lui]
                if p['etat'] in ('arrete', 'annule') and ici['etat'] not in ('arrete', 'annule'):
                    ici.update(etat=p['etat'], erreur=p.get('erreur') or ici.get('erreur'), fini=p.get('fini'))
                    if p.get('retour'):
                        ici['retour'] = p['retour']
                elif p['etat'] == 'en_cours' and ici['etat'] == 'planifie':
                    ici['etat'] = 'en_cours'
                elif p['etat'] == 'fini' and all(x.get('etat') == 'fait' for x in ici['noeuds'].values()):
                    ici.update(etat='fini', fini=p.get('fini'))
                ici['arret_demande'] = bool(ici.get('arret_demande') or p.get('arret_demande'))
                # copie du pair (majc_pair, qui fait foi pour sa progression dans majc_vue) tenue à jour aussi par les
                # envois du pair : sinon, une fois le plan fini ici, la vue restait « en cours » sur la dernière lecture
                # (essais banc 1.9.9)
                lp = self.majc_pair
                if lp is not p and lp and lp.get('id') == p['id']:
                    self.majc_pair = dict(lp, noeuds=dict(lp.get('noeuds') or {}, **{lui: p['noeuds'][lui]}),
                                          etat=p['etat'], fini=p.get('fini'), erreur=p.get('erreur') or lp.get('erreur'),
                                          arret_demande=bool(p.get('arret_demande')))
            self.majc_sauver()

    def majc_lire_pair(self):
        m = self.requete(self.c['peer'], {'k': 'majc-plan'}, timeout=5)
        if not m or not m.get('ok'):
            return False
        self.majc_pair_t = time.time()
        lp = m.get('plan')
        with self.majc_verrou:
            self.majc_pair = lp
        if lp and self.majc and lp.get('id') == self.majc.get('id'):
            try:
                self.majc_recevoir(majcluster.valider_plan_recu(dict(lp), [self.c['node']] + self.autres_noms()))
            except ValueError as e:
                journal(f'mise à jour du cluster : plan du pair refusé : {e}', syslog.LOG_WARNING)
        return True

    # ---------------------------------------------------------------- boucle (toutes les secondes, travail toutes les 15 s)
    def majc_suivi(self):
        """Fil dédié (jamais dans la boucle des décisions HA : une requête au pair peut attendre 15 s)."""
        while not self.local:
            time.sleep(1)
        while True:
            try:
                self.majc_tic()
            except Exception as e:
                journal(f'mise à jour du cluster : suivi : {e}', syslog.LOG_WARNING)
            time.sleep(5)

    def majc_tic(self):
        if self.mode_n3():
            return
        if not self.majc_repris:
            # False : pair pas encore joignable pour relire le plan, nouvel essai au tour suivant
            self.majc_repris = self.majc_reprendre() is not False
        p = self.majc
        if not p:
            return
        self.majc_tic_t = time.time()
        if p.get('etat') == 'planifie':
            if p.get('coordinateur') == self.c['node'] and time.time() >= p['fenetre']['debut']:
                self.majc_debut_planifie()
            else:
                self.majc_lire_pair()
            return
        if p.get('etat') != 'en_cours':
            lp = self.majc_pair
            if lp and lp.get('id') == p.get('id') and lp.get('etat') != p.get('etat'):
                self.majc_lire_pair()       # dernière lecture : journal et état final du pair dans la vue (1.9.9)
            return
        lu = self.majc_lire_pair()
        self.majc_surveiller(lu)
        self.majc_peut_commencer()

    def majc_debut_planifie(self):
        p = self.majc
        if majcluster.fenetre_passee(p):
            return self.majc_stop('fenêtre de maintenance passée sans que la mise à jour ait pu commencer')
        try:
            cs, _, _ = self.majc_controles(p.get('source'), None)
        except Exception as e:
            cs = [{'id': 'noeuds', 'ok': False, 'detail': str(e)}]
        with self.majc_verrou:
            p['controles'] = cs
        if not majcluster.tout_ok(cs):
            return self.majc_stop('contrôles préalables en échec à l\'ouverture de la fenêtre : '
                                  + '; '.join(c['detail'] for c in cs if not c['ok']))
        with self.majc_verrou:
            p['etat'] = 'en_cours'
        self.majc_j('fenêtre de maintenance ouverte, contrôles préalables passés : début')
        self.majc_partager()
        self.majc_demarrer()

    def majc_peut_commencer(self):
        """Ce nœud est le suivant, les précédents sont faits (vus dans le plan du pair) : son cycle commence."""
        p = self.majc
        moi = self.c['node']
        if not p or p.get('etat') != 'en_cours' or (self.majc_fil and self.majc_fil.is_alive()):
            return
        if majcluster.prochain(p) != moi or p['noeuds'][moi]['etat'] != 'attente':
            return
        if p.get('arret_demande') or majcluster.fenetre_passee(p):
            return self.majc_suivant()      # arrêt propre (demande ou fin de fenêtre)
        self.majc_lancer_cycle()

    def majc_surveiller(self, lu: bool):
        """Le pair est en cours de mise à jour : il doit répondre (le canal TCP répond même en maintenance coupée)
        et ses étapes longues ont un délai. Au-delà : arrêt net, alerte, e-mail."""
        p = self.majc
        lui = self.c['peer']
        n = p['noeuds'].get(lui) or {}
        if n.get('etat') != 'en_cours':
            self.majc_absent_t = 0.0
            return
        e = n.get('etape')
        t = ((n.get('etapes') or {}).get(e) or {}).get('t') or n.get('debut') or time.time()
        # le pair répond mais n'a plus ce plan (état perdu au redémarrage, sans reprise) : sans arrêt, le plan resterait
        # « en cours » ici pour toujours (ni Acquitter ni relance possibles) — arrêt net après le délai (1.9.9)
        lp = self.majc_pair
        if lu and (not lp or lp.get('id') != p.get('id')):
            self.majc_absent_t = self.majc_absent_t or time.time()
            if time.time() - self.majc_absent_t > majcluster.DELAIS['plan_perdu']:
                self.majc_absent_t = 0.0
                return self.majc_stop(f'{lui} répond mais n\'a plus le plan de la mise à jour (état perdu, étape '
                                      f'« {majcluster.LIBELLES.get(e, e)} ») : vérifier {lui}, puis Acquitter', lui, e)
        else:
            self.majc_absent_t = 0.0
        if not lu and time.time() - max(self.majc_pair_t, t) > majcluster.DELAIS['retour']:
            return self.majc_stop(f'{lui} ne répond plus depuis {int((time.time() - max(self.majc_pair_t, t)) / 60)} min '
                                  f'(étape « {majcluster.LIBELLES.get(e, e)} ») : nœud qui ne revient pas', lui, e)
        if e in ('sortie', 'resynchro') and time.time() - t > majcluster.DELAIS['resynchro']:
            return self.majc_stop(f'resynchronisation de {lui} pas finie après '
                                  f'{majcluster.DELAIS["resynchro"] // 3600} h', lui, e)

    def majc_reprendre(self):
        """Démarrage du démon : un cycle de ce nœud en cours reprend après le redémarrage voulu, sinon il est arrêté
        (un démon redémarré au milieu d'une étape ne la rejoue jamais seul)."""
        p = self.majc
        moi = self.c['node']
        if not p or p.get('etat') not in ('planifie', 'en_cours'):
            return self.majc_reprendre_du_pair()
        if p.get('etat') != 'en_cours' or moi not in p['noeuds']:
            return
        n = p['noeuds'][moi]
        if n.get('etat') != 'en_cours':
            return
        r = n['etapes']['redemarrage']
        if n.get('etape') == 'redemarrage' and r['etat'] == 'encours' and n.get('boot_id') and n['boot_id'] != self.boot_id():
            self.majc_lancer_cycle(reprise=True)
        elif n.get('etape') == 'redemarrage' and r['etat'] == 'encours':
            self.majc_stop('redémarrage demandé mais pas constaté (démon kstore-ha relancé sur le même démarrage)', moi,
                           'redemarrage')
        else:
            self.majc_stop(f'étape « {majcluster.LIBELLES.get(n.get("etape"), n.get("etape"))} » interrompue (démon '
                           'kstore-ha redémarré) : vérifier ce nœud, puis relancer', moi, n.get('etape') or 'sauvegarde')

    def majc_reprendre_du_pair(self):
        """Aucun plan en cours ici au démarrage (1.9.9) : si le pair montre ce nœud en cours de mise à jour et que la
        version démarrée est la cible, son plan est repris et le cycle continue après le redémarrage (état local perdu
        au redémarrage : /var/lib/kstore-ha était en RAM sur le système immuable jusqu'en 1.9.8). False : pair
        injoignable, à relire au tour suivant."""
        m = self.requete(self.c['peer'], {'k': 'majc-plan'}, timeout=5)
        if not m or not m.get('ok'):
            return False
        lp = m.get('plan')
        if not lp:
            return None
        try:
            lp = majcluster.valider_plan_recu(dict(lp), [self.c['node']] + self.autres_noms())
            version = self.majc_version(agent('socle.etat', timeout=90), lp)
        except Exception as e:
            journal(f'mise à jour du cluster : plan du pair non repris : {e}', syslog.LOG_WARNING)
            return None
        p = majcluster.plan_a_reprendre(lp, self.c['node'], version)
        if not p:
            return None
        with self.majc_verrou:
            self.majc = p
            self.majc_sauver()
        journal(f'mise à jour du cluster : plan {p["id"]} repris de {self.c["peer"]} après le redémarrage ({version})',
                syslog.LOG_NOTICE)
        self.majc_lancer_cycle(reprise=True)
        return True

    # ---------------------------------------------------------------- cycle d'un nœud
    def majc_lancer_cycle(self, reprise: bool = False):
        if self.majc_fil and self.majc_fil.is_alive():
            return
        self.majc_fil = threading.Thread(target=self.majc_cycle, args=(reprise,), daemon=True, name='maj-cluster')
        self.majc_fil.start()

    def majc_cycle(self, reprise: bool = False):
        moi = self.c['node']
        p = self.majc
        en = None
        try:
            if not reprise:
                en = 'sauvegarde'
                self.majc_avant_redemarrage()
                return                          # le nœud redémarre ; le cycle reprend au démarrage du démon
            en = 'redemarrage'
            self.majc_etape('redemarrage', 'fait', f'redémarré (démarrage {self.boot_id()[:8]}…)')
            en = 'controle'
            self.majc_controle_apres()
            en = 'sortie'
            self.majc_etape('sortie', 'encours')
            self.local = agent('ha.status')
            self._proc_sync('sortie', self._sortie)
            self.majc_etape('sortie', 'fait', 'lien HA rétabli, synchro faite, nœud réactivé')
            en = 'resynchro'
            self.majc_attendre_resynchro()
            en = 'clients'
            self.majc_attendre_clients()
            if p.get('attente_vsphere'):
                en = 'chemins_esxi'
                self.majc_attendre_vsphere()
        except Exception as e:
            en = (p['noeuds'][moi].get('etape') or en) if p and moi in p['noeuds'] else en
            return self.majc_stop(f'{moi} : {e}', moi, en or 'sauvegarde')
        with self.majc_verrou:
            n = p['noeuds'][moi]
            n.update(etat='fait', fin=time.time(), version_apres=p['cible'])
            self.majc_sauver()
        self.majc_j(f'{moi} mis à jour en {p["cible"]} ({int((time.time() - (n.get("debut") or time.time())) / 60)} min)')
        self.majc_courriel(f'noeud-{moi}', f'Mise à jour du cluster {self.c["cluster"]} : {moi} en {p["cible"]}',
                           f'Cluster {self.c["cluster"]} update: {moi} on {p["cible"]}',
                           f'{moi} : {n.get("version_avant")} → {p["cible"]}, de retour en service, réplication à jour.')
        self.majc_partager()
        self.majc_suivant()

    def majc_avant_redemarrage(self):
        p = self.majc
        moi = self.c['node']
        with self.majc_verrou:
            p['noeuds'][moi]['clients_avant'] = sorted(map(list, majcluster.clients(self.majc_conns())))
        # 1. sauvegarde .kbak
        self.majc_etape('sauvegarde', 'encours')
        r = agent('appbackup.run', {'manual': True}, timeout=3600) or {}
        if not r.get('file'):
            raise RuntimeError('sauvegarde .kbak en échec : ' + str(r.get('error') or '?'))
        with self.majc_verrou:
            p['noeuds'][moi]['kbak'] = r['file']
        self.majc_etape('sauvegarde', 'fait', r['file'] + ('' if r.get('ok') else
                                                         f' (copie locale faite ; destination : {r.get("error")})'))
        # 2. maintenance (règle d'exploitation : bascule, synchro coupée proprement, puis lien HA)
        self.majc_etape('maintenance', 'encours')
        if p.get('arret_demande'):
            raise RuntimeError('arrêt demandé avant la mise en maintenance')
        self.local = agent('ha.status')
        self.verifier_entree()
        self._proc_sync('entree', self._entree)
        bascule = next((e.get('detail') for e in self.proc.get('etapes') or [] if e['id'] == 'bascule'), '')
        self.majc_etape('maintenance', 'fait', ('bascule contrôlée : ' + bascule + ' ; ' if p['noeuds'][moi].get('actif_avant')
                                               or self.aa else '') + 'réplication et lien HA coupés')
        # 3. écriture de la nouvelle version (système immuable : image signée du plan, emplacement libre)
        self.majc_etape('mise_a_jour', 'encours', f'{p["cible"]} depuis ' + (p.get('source') or 'GitHub'))
        agent('socle.maj_lancer', {'source': p.get('source'), 'couche': p.get('couche')}, timeout=60)
        t0 = time.time()
        while True:
            time.sleep(5)
            s = agent('socle.maj_statut', timeout=60) or {}
            if s.get('etat') not in ('active', 'activating'):
                break
            if time.time() - t0 > majcluster.DELAIS['mise_a_jour']:
                raise RuntimeError(f'écriture de l\'image toujours en cours après {majcluster.DELAIS["mise_a_jour"] // 60} min')
        if s.get('resultat') != 'success':
            raise RuntimeError('mise à jour de l\'image en échec : ' + (s.get('journal') or '')[-600:].strip())
        se = agent('socle.etat', timeout=90) or {}
        if not majcluster.version_ecrite(se, p.get('couche'), p['cible']):
            raise RuntimeError(f'version {p["cible"]} absente des emplacements après l\'écriture')
        self.majc_etape('mise_a_jour', 'fait', f'{p["cible"]} écrite, vérifiée (signature, empreintes)')
        # 4. redémarrage (le cycle reprend au démarrage du démon : majc_reprendre)
        with self.majc_verrou:
            p['noeuds'][moi]['boot_id'] = self.boot_id()
        self.majc_etape('redemarrage', 'encours', f'démarrage sur {p["cible"]} (retour automatique si elle échoue)')
        agent('reboot', timeout=60)

    def majc_controle_apres(self):
        p = self.majc
        self.majc_etape('controle', 'encours')
        t0, dernier = time.time(), ''
        while True:
            se = agent('socle.etat', timeout=90) or {}
            v, essai = self.majc_version(se, p), majcluster.en_essai(se)
            if v == p.get('depart') and v != p['cible']:
                raise RuntimeError(f'le nœud a démarré {v} au lieu de {p["cible"]} (retour automatique : la nouvelle '
                                   'version n\'a pas démarré correctement)')
            if v != p['cible']:
                raise RuntimeError(f'mauvaise version : {v} au lieu de {p["cible"]}')
            services = agent('services', timeout=60) or []
            ko = sorted({s.get('unit') for s in services if s.get('active') == 'failed'})
            if not essai and not ko:
                break
            dernier = ('démarrage d\'essai pas encore confirmé' if essai else '') + \
                (('; ' if essai else '') + 'services en échec : ' + ', '.join(ko) if ko else '')
            if time.time() - t0 > majcluster.DELAIS['controle']:
                raise RuntimeError(f'contrôle après {majcluster.DELAIS["controle"] // 60} min : {dernier}')
            time.sleep(10)
        self.majc_etape('controle', 'fait', f'version {v}, démarrage confirmé, services en marche')

    def majc_attendre_resynchro(self):
        self.majc_etape('resynchro', 'encours')
        t0 = time.time()
        while True:
            ds = majcluster.drbd_de(agent('ha.status'))
            if majcluster.resynchro_finie(ds):
                break
            if time.time() - t0 > majcluster.DELAIS['resynchro']:
                raise RuntimeError('resynchronisation pas finie : ' + majcluster.texte_drbd(ds))
            time.sleep(5)
        self.majc_etape('resynchro', 'fait', majcluster.texte_drbd(ds))

    def majc_attendre_clients(self):
        p = self.majc
        avant = p['noeuds'][self.c['node']].get('clients_avant') or []
        self.majc_etape('clients', 'encours', f'{len(avant)} client(s) connecté(s) avant')
        t0 = time.time()
        while True:
            self.local = agent('ha.status')
            manque = majcluster.clients_manquants(avant, self.majc_conns())
            if not manque:
                break
            if time.time() - t0 > majcluster.DELAIS['clients']:
                raise RuntimeError('clients de stockage pas reconnectés (chemins iSCSI / NVMe-TCP / NFS / SMB) : '
                                   + ', '.join(manque) + ' ; vérifier leurs chemins puis relancer la mise à jour du cluster')
            time.sleep(5)
        self.majc_etape('clients', 'fait', f'{len(avant)} client(s) de nouveau connecté(s)' if avant else 'aucun client avant')

    def majc_attendre_vsphere(self):
        """Plan lancé par le plugin vCenter (attente_vsphere) : le plugin contrôle par l'API vSphere que les ESXi voient
        de nouveau tous leurs chemins iSCSI / NVMe-TCP et que les datastores sont accessibles, puis rend son verdict
        (POST /api/v1/vsphere/ha/maj-cluster/chemins → majc_chemins). Pas de verdict en 30 min, ou verdict négatif :
        arrêt net (le nœud suivant ne commence pas)."""
        moi = self.c['node']
        with self.majc_verrou:
            self.majc['noeuds'][moi].pop('vsphere', None)
        self.majc_etape('chemins_esxi', 'encours', 'en attente du contrôle des chemins ESXi par le plugin vCenter')
        t0 = time.time()
        while True:
            v = (self.majc['noeuds'][moi].get('vsphere') or {}) if self.majc else {}
            if v:
                break
            if time.time() - t0 > majcluster.DELAIS['chemins_esxi']:
                raise RuntimeError(f'aucun verdict du plugin vCenter sur les chemins ESXi en '
                                   f'{majcluster.DELAIS["chemins_esxi"] // 60} min (plugin arrêté ou session vCenter '
                                   'perdue) : vérifier les chemins dans vSphere puis relancer la mise à jour du cluster')
            time.sleep(5)
        if not v.get('ok'):
            raise RuntimeError('chemins ESXi incomplets selon le plugin vCenter : ' + (v.get('detail') or '?'))
        self.majc_etape('chemins_esxi', 'fait', (v.get('detail') or 'chemins ESXi complets')
                        + (f' ({v["par"]})' if v.get('par') else ''))

    def majc_chemins(self, a: dict) -> dict:
        """Verdict du plugin vCenter pour un nœud : gardé ici si c'est ce nœud (il fait foi pour sa progression),
        sinon relayé au nœud visé par le canal signé."""
        n = str(a.get('noeud') or '')
        if n != self.c['node']:
            if n not in self.autres_noms():
                raise ValueError(f'nœud inconnu : {n}')
            m = self.requete(n, {'k': 'majc-chemins', 'verdict': {k: a.get(k) for k in ('plan', 'noeud', 'ok',
                                                                                         'detail', 'par')}}, timeout=20)
            if m is None:
                raise ValueError(f'{n} injoignable par le canal HA')
            if not m.get('ok'):
                raise ValueError(m.get('error') or 'refusé')
            return {'ok': True, 'noeud': n, 'relaye': True}
        with self.majc_verrou:
            v = majcluster.verdict_chemins(self.majc, a)
            self.majc['noeuds'][n]['vsphere'] = v
            self.majc_sauver()
        self.majc_j(('chemins ESXi complets' if v['ok'] else 'chemins ESXi incomplets') + ' selon le plugin vCenter'
                    + (f' : {v["detail"]}' if v['detail'] else ''), 'info' if v['ok'] else 'erreur', 'chemins_esxi')
        return {'ok': True, 'noeud': n, 'relaye': False}

    # ---------------------------------------------------------------- actions sur un autre nœud (page HA, 1.9.7)
    def noeud_distant(self, a: dict):
        """Action de la page HA visant un autre nœud (maintenance, redémarrage, mise à jour, arrêt) : relayée par le
        canal signé ; le nœud visé refait ses propres contrôles (maintenance, rien servi)."""
        node, action = str(a.get('node') or ''), str(a.get('action') or '')
        if node == self.c['node']:
            if action == 'maintenance':
                return self.maintenance(bool(a.get('on')))
            raise ValueError('action locale : passer par l\'API du nœud')
        if node not in self.autres_noms():
            raise ValueError(f'nœud inconnu : {node}')
        if action not in ('maintenance', 'reboot', 'poweroff', 'update'):
            raise ValueError('action : maintenance, reboot, poweroff ou update')
        par = str(a.get('actor') or '?')[:100]
        journal(f'{action}{" " + ("entrée" if a.get("on") else "sortie") if action == "maintenance" else ""} de {node} '
                f'demandé par {par} depuis {self.c["node"]}')
        m = self.requete(node, {'k': 'noeud', 'action': action, 'on': bool(a.get('on')), 'par': par,
                                'image_seule': bool(a.get('image_seule'))}, timeout=60)
        if m is None:
            raise ValueError(f'{node} injoignable par le canal HA (réplication et management)')
        if not m.get('ok'):
            raise ValueError(m.get('error') or 'refusé')
        return m.get('result')

    def noeud_recu(self, m: dict):
        moi, orig = self.c['node'], m.get('_n')
        action, par = m.get('action'), str(m.get('par') or '?')[:100]
        if action == 'maintenance':
            r = self.maintenance(bool(m.get('on')))
            journal(f'{"mise en" if m.get("on") else "sortie de"} maintenance de {moi} demandée par {par} depuis {orig}')
            return r
        if action not in ('reboot', 'poweroff', 'update'):
            raise ValueError(f'action inconnue : {action}')
        l = self.local
        if not l.get('maintenance') and action == 'update' and m.get('image_seule'):
            # nœud qui sert seul (2026-12-27) : nouvelle image écrite sans redémarrer, système immuable seulement,
            # et seulement si l'autre nœud est en maintenance ou en resynchronisation ; jamais apt
            seul = bool(l.get('pairs_coupes')) or bool((self.pair or {}).get('maint')) or majcluster.resynchro_en_cours(l)
            if not seul:
                raise ValueError(f'{moi} ne sert pas seul : le mettre en maintenance d\'abord')
            if not (agent('socle.etat', timeout=90) or {}).get('actif'):
                raise ValueError(f'{moi} n\'a pas le système immuable : apt redémarre des services, maintenance d\'abord')
            journal(f'image écrite sur {moi} (sert seul, sans redémarrage) demandée par {par} depuis {orig}')
            return agent('socle.maj_lancer', {}, timeout=60)
        if not l.get('maintenance'):
            raise ValueError(f'{moi} n\'est pas en maintenance : action refusée (il sert peut-être des données)')
        if l.get('role') == 'active' or any(x.get('role') == 'active' for x in (l.get('ressources') or {}).values()):
            raise ValueError(f'{moi} sert encore des données : action refusée')
        journal(f'{action} de {moi} (en maintenance) demandé par {par} depuis {orig} ; les données restent servies par {orig}')
        if action == 'update':
            if (agent('socle.etat', timeout=90) or {}).get('actif'):
                return agent('socle.maj_lancer', {}, timeout=60)
            threading.Thread(target=lambda: agent('updates.upgrade', {'packages': None}, timeout=7200),
                             daemon=True, name='maj-apt').start()
            return {'lance': 'apt'}
        return agent(action, timeout=60)


class Demon(MajCluster, clecluster.RenouvellementCle, juge.Juge, bilan.Bilans, recul.Recul):
    def __init__(self):
        self.c = json.load(open(CONF))
        signe, aussi = clecluster.cles(open(KEY).read().strip(), clecluster.lire(clecluster.ETAT))
        self.sig = Signe(signe.encode(), self.c['node'], [k.encode() for k in aussi])
        self.vu = {'repl': 0.0, 'mgmt': 0.0}        # « st » s'y ajoute quand le chemin du stockage est en service
        self.st_pair: dict[str, str] = {}           # autre nœud → son adresse de stockage, chemin en service
        self.st_sans: dict[str, str] = {}           # autre nœud → pourquoi ce chemin manque (chemin_stockage, « version »)
        self.st_depuis: dict[str, float] = {}       # autre nœud → heure de cette mise en service (ou de cet arrêt)
        self.st_ici = ''
        self.st_sock: tuple[str, socket.socket] | None = None
        self.pair: dict = {}
        self.pair_vu_actif = False
        self.local: dict = {}
        self.cede = False
        self.alerte = ''
        self.dernier_rejoin = None
        self.verrou = threading.Lock()      # une action de rôle à la fois
        self.depart = time.time()
        self.annonce = 0.0
        self.aa = (self.c.get('mode') or 'ap') == 'aa'
        self.t_vu = 0.0             # dernière réponse du témoin
        self.t_info: dict = {}      # dernière réponse : vus {nœud: s}, depuis
        self.pret: dict[str, float] = {}    # ressource → instant où son retour au nœud préféré est devenu possible
        self.libre = 0.0            # l'autre nœud s'est mis en passif et reste coupé du stockage, depuis
        self.perte_depuis: float | None = None  # agrégat : membre perdu constaté depuis (nœud local)
        self.essai_agregat = 0.0                # agrégat : dernière tentative de bascule ou de rattachement
        self.coupe_demandee = False         # entrée en maintenance : battements « je coupe le lien HA » (accusé attendu)
        self.en_cours = False               # procédure de maintenance en cours : aucune décision automatique
        self.vol_ici = False                # opération demandée en cours ici (annoncée au pair, V13)
        self.essais: dict[str, tuple[int, float]] = {}   # reprise incomplète : r → (essais, heure du dernier)
        self.echecs: dict[str, float] = {}  # r rendue au pair après échec de sa reprise ici → heure (bug 11)
        try:
            with open(MAINT_PROC) as fh:
                self.proc = json.load(fh)
        except (OSError, ValueError):
            self.proc = {}
        if self.proc.get('etapes') and not self.proc.get('fin'):
            # démon arrêté pendant une procédure (redémarrage, mise à jour) : elle ne reprend pas toute seule
            for e in self.proc['etapes']:
                if e.get('etat') == 'encours':
                    e.update({'etat': 'echec', 'detail': 'interrompue (démon kstore-ha redémarré) : relancer'})
            self.proc.update({'fin': time.time(), 'erreur': 'procédure interrompue par un redémarrage du démon'})
        self.lire_bilans()
        self.lire_compteurs()
        self.majc_init()
        self.cle_init()
        self.mesureur = mesure.Mesureur()     # débit actuel des liens (schéma HA, 1.9.7)
        self.debits: dict = {'if': {}, 'drbd': {}}

    # ------------------------------------------------------------------ réseau
    def ecouter_udp(self):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        u.bind(('0.0.0.0', self.c['port_ha']))
        while True:
            data, (ip, _) = u.recvfrom(65536)
            if not self.local or self.local.get('coupe_lien'):
                continue        # maintenance, lien HA coupé volontairement : ce nœud n'écoute plus le pair
                # (état local pas encore lu au démarrage du démon : rien n'est écouté avant de savoir si le lien est coupé)
            canal = 'repl' if ip == self.c['peer_ip'] else 'mgmt' if ip == self.c['peer_mgmt'] else \
                'st' if ip == self.st_pair.get(self.c['peer']) else None
            if not canal:
                continue
            m = self.sig.deballer(data, 'udp-' + canal)
            if m and m.get('k') == 'hb' and (canal == 'st') == (m.get('ch') == 'st'):
                quand = self.entendu(m, (m.get('entend') or {}).get(self.c['node'])) if canal == 'st' and self.aa else time.time()
                if quand is None:
                    continue
                self.noter_compteur(self.c['peer'], m)
                self.pair = m           # avant l'horodatage : « vivant » n'est jamais vu avec un état vide
                self.vu[canal] = quand
                # lu par kstore.fence : le pair vit (n'importe quel chemin, management compris) et ce qu'il sert
                _ecrire(PAIR_VU, json.dumps({'t': self.vu[canal], 'maint': bool(m.get('maint')),
                                             'res': {r: x.get('role') for r, x in (m.get('res') or {}).items()},
                                             # lu par l'agrégation (tableau de bord) : membres de l'autre tête
                                             'agregat_ok': m.get('agregat_ok'),
                                             # lu par le moteur : réglages que le pair sait appliquer (verify-alg)
                                             'caps': [str(x) for x in (m.get('caps') or [])][:16]}))
                if m.get('role') == 'active':
                    self.pair_vu_actif = True

    # ------------------------------------------------------------------ chemin du stockage
    def entendu(self, m: dict, age) -> float | None:
        """Actif / actif et 3 nœuds : un battement par le stockage ne vaut que depuis la dernière fois où l'autre nœud nous a
        entendus. Un chemin coupé dans un seul sens ne garde donc pas ici une ressource que l'autre va prendre avec la majorité."""
        return time.time() - float(age) if isinstance(age, (int, float)) and 0 <= age < DEAD else None

    def poser_chemins(self, x: str, d: dict):
        self.vu = d

    def suivre_stockage(self):
        """Chemin du stockage avec chaque autre nœud : mis en service quand les deux ont leur adresse, d'après les battements
        reçus ; gardé tel quel tant que l'autre nœud est muet ou qu'un câble est débranché (il est alors coupé, pas absent)."""
        l = self.local
        if l.get('st_ip') or (l.get('liens') or {}).get('st') is not False:
            self.st_ici = str(l.get('st_ip') or '')
        for x in self.autres_noms():
            garde, p = str((l.get('st_pairs') or {}).get(x) or ''), self.hb_de(x)
            lui, sans = garde, ''
            if p and self.vivant_de(x):
                if CAP_ST not in (p.get('caps') or []):
                    lui, sans = '', 'version'
                elif p.get('st_ip') or (p.get('liens') or {}).get('st') is not False:
                    lui = str(p.get('st_ip') or '')
            sans = sans or chemin_stockage(self.st_ici, lui)
            if lui != garde:
                self.local = agent('ha.pair_stockage', {'node': x, 'ip': lui})
            ip, avant = '' if sans else lui.split('/')[0], self.st_pair.get(x) or ''
            self.st_sans[x] = sans
            if ip == avant:
                continue
            ch = {k: v for k, v in self.chemins_de(x).items() if k != 'st'}
            if ip:
                self.st_pair[x] = ip
                ch['st'] = 0.0
            else:
                self.st_pair.pop(x, None)
            self.st_depuis[x] = time.time()
            self.poser_chemins(x, ch)
            journal(f'surveillance de {x} par le réseau de stockage : ' + (f'en service ({ip})' if ip else 'arrêtée'))

    def etat_chemins(self) -> dict:
        """Pour chaque autre nœud : chemin → « ok », « coupe » ou « attente » ; stockage absent : « sans:<raison> »."""
        maintenant, out = time.time(), {}
        for x in self.autres_noms():
            out[x] = {}
            for k, t in list(self.chemins_de(x).items()):
                neuf = max(self.depart, self.st_depuis.get(x, 0.0) if k == 'st' else 0.0)
                out[x][k] = 'ok' if maintenant - t < DEAD else 'attente' if maintenant - neuf < DEAD else 'coupe'
            if 'st' not in out[x] and x in self.st_sans:
                out[x]['st'] = 'sans:' + self.st_sans[x]
        return out

    def envoyer_stockage(self, m: dict, noms):
        """Le même battement par le réseau de stockage, depuis l'adresse propre de ce nœud, sans passer par une passerelle."""
        src = self.st_ici.split('/')[0]
        dest = [self.st_pair[x] for x in noms if self.st_pair.get(x)]
        if not src or not dest:
            return
        if self.st_sock is None or self.st_sock[0] != src:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                u.setsockopt(socket.SOL_SOCKET, socket.SO_DONTROUTE, 1)
                u.bind((src, 0))
            except OSError:                 # adresse absente (câble, carte) : nouvel essai au battement suivant
                u.close()
                return
            if self.st_sock is not None:
                self.st_sock[1].close()
            self.st_sock = (src, u)
        for ip in dest:
            try:
                self.st_sock[1].sendto(self.sig.emballer({**m, 'ch': 'st'}), (ip, self.c['port_ha']))
            except OSError:
                pass

    def battre(self):
        # un socket par chemin, lié à l'adresse locale de ce chemin : le pair reconnaît le chemin à l'adresse source
        chemins = []
        for src, dst in ((self.c['local_ip'], self.c['peer_ip']), (self.c['mgmt_ip'], self.c['peer_mgmt'])):
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                u.bind((src, 0))
            except OSError as e:
                journal(f'chemin {src} → {dst} : {e}', syslog.LOG_WARNING)
            chemins.append((u, dst))
        while True:
            l = self.local
            if l.get('coupe_lien'):
                time.sleep(0.3)     # maintenance, lien HA coupé volontairement : plus aucun battement
                continue
            if not l or (self.aa and not l.get('ressources')):
                # démon qui vient de démarrer : rien à annoncer tant que l'état local n'est pas lu (un battement vide
                # faisait croire au pair que les ressources de ce nœud étaient libres : banc 2026-12-20, 07:24)
                time.sleep(0.2)
                continue
            d = l.get('drbd', {})
            self.debits = self.mesureur.mesurer()
            m = {'k': 'hb', 'deb': self.debits, 'role': l.get('role'), 'maint': l.get('maintenance'), 'gen': l.get('gen'),
                 'auto': l.get('auto'), 'was_active': l.get('was_active'), 'cede': self.cede,
                 'disk': self.disque_annonce(d.get('disk')), 'hash': l.get('state_hash'), **self.annonce_config(), 'tls': l.get('tls_sha256'), 'caps': CAPACITES,
                 'vip': f"{self.c['vip']}/{self.c['prefix']}",
                 # raccordement du pair, affiché sur le schéma de la page HA (2026-12-20)
                 'iface': l.get('iface'), 'mgmt_iface': l.get('mgmt_iface'), 'rep_iface': l.get('rep_iface'),
                 'st_ip': l.get('st_ip'), 'since': l.get('since'), 'msince': l.get('maint_since'), 'liens': l.get('liens'),
                 **self.annonce_juge(), **self.annonce_bilans(), **self.annonce_recul(), 'roles': l.get('roles'), 'agregat_ok': l.get('agregat_ok'), 'cs': d.get('cs'),
                 # maintenance coupée : « je coupe le lien HA » / nœuds notés en maintenance coupée ici (accusé)
                 'coupe': self.coupe_demandee, 'ack': l.get('pairs_coupes') or [], 'crepl': bool(l.get('coupe_repl')),
                 # opération demandée en cours ici (V13) : le pair ne signale pas comme une panne la bascule qui suit
                 'vol': self.vol_ici,
                 # clients connectés à l'adresse du cluster (actif / passif) : accusés « tickle » à la reprise
                 'conns': l.get('conns') or []}
            if self.aa:
                m.update({'res': {r: {k: x.get(k) for k in ('role', 'auto', 'gen', 'since')} |
                                  {'disk': self.disque_annonce(x.get('drbd', {}).get('disk')), 'cs': x.get('drbd', {}).get('cs'),
                                   'inc': bool(x.get('incomplete')), 'conns': x.get('conns') or []}
                                  for r, x in (l.get('ressources') or {}).items()},
                          'echecs': self.echecs_recents(),
                          'vip_b': l.get('vip_b'), 'temoin_ok': self.temoin_ok(), 'mode': 'aa',
                          'entend': {self.c['peer']: round(time.time() - max(self.vu.values()), 1)}})
            for u, ip in chemins:
                try:
                    u.sendto(self.sig.emballer(m), (ip, self.c['port_ha']))
                except OSError:
                    pass
            self.envoyer_stockage(m, self.autres_noms())
            time.sleep(1)

    def serveur_tcp(self):
        d = self

        class H(socketserver.StreamRequestHandler):
            def handle(self):
                m = d.sig.deballer(self.rfile.readline(1 << 16), f'tcp-{self.client_address[0]}')
                if not m:
                    return
                if m.get('k') == 'etat':
                    try:
                        rep = {'ok': True, 'bundle': agent('ha.export')}
                    except Exception as e:
                        rep = {'ok': False, 'error': str(e)}
                    self.wfile.write(d.sig.emballer(rep) + b'\n')
                elif m.get('k') == 'gi':           # générations DRBD (contrôle de cohérence, sortie de maintenance)
                    try:
                        rep = {'ok': True, 'gi': agent('ha.gi'), 'gen': {r: x.get('gen') for r, x in
                                                                        (agent('ha.status').get('ressources') or {}).items()}}
                    except Exception as e:
                        rep = {'ok': False, 'error': str(e)}
                    self.wfile.write(d.sig.emballer(rep) + b'\n')
                elif m.get('k') == 'sert':         # ce que ce nœud sert, relu maintenant (mise en service d'un nœud en maintenance)
                    try:
                        rep = {'ok': True, **agent('ha.sert', {'nonce': m.get('nonce')}, timeout=30)}
                    except Exception as e:
                        rep = {'ok': False, 'error': str(e)}
                    self.wfile.write(d.sig.emballer(rep) + b'\n')
                elif m.get('k') == 'redemarrage':  # accord pour le redémarrage d'un autre nœud
                    try:
                        rep = {'ok': True, **agent('ha.redemarrage', {'qui': m['_n'], **{x: m.get(x) for x in (
                            'action', 'id', 'nonce', 'cluster')}}, timeout=30)}
                    except Exception as e:
                        rep = {'ok': False, 'error': str(e)}
                    self.wfile.write(d.sig.emballer(rep) + b'\n')
                elif str(m.get('k') or '').startswith('majc-') or m.get('k') == 'noeud':
                    # mise à jour du cluster, actions de nœud (1.9.7) : kstore/majcluster.py
                    try:
                        rep = d.tcp_majc(m)
                    except Exception as e:
                        rep = {'ok': False, 'error': str(e)}
                    self.wfile.write(d.sig.emballer(rep) + b'\n')
                elif str(m.get('k') or '').startswith('cle-'):      # renouvellement de la clé du cluster
                    try:
                        rep = d.tcp_cle(m)
                    except Exception as e:
                        rep = {'ok': False, 'error': str(e)}
                    self.wfile.write(d.sig.emballer(rep) + b'\n')
                elif m.get('k') in ('config-lire', 'config-objets', 'config-choix', 'config-garder'):
                    # configuration refusée par un nœud, prise de service forcée : kstore/agent/hagen.py
                    try:
                        rep = d.config_recue(m)
                    except Exception as e:
                        rep = {'ok': False, 'error': str(e)}
                    self.wfile.write(d.sig.emballer(rep) + b'\n')
                elif m.get('k') == 'copie':        # copie à garder, choisie par un administrateur sur l'autre nœud
                    try:
                        rep = d.copie_recue(m)
                    except Exception as e:
                        rep = {'ok': False, 'error': str(e)}
                    self.wfile.write(d.sig.emballer(rep) + b'\n')
                elif m.get('k') == 'support':      # paquet de logs de support demandé par le partenaire
                    try:
                        rep = {'ok': True, 'paquet': agent('support.bundle', {'inline': True}, timeout=900)}
                    except Exception as e:
                        rep = {'ok': False, 'error': str(e)}
                    self.wfile.write(d.sig.emballer(rep) + b'\n')

        class S(socketserver.ThreadingMixIn, socketserver.TCPServer):
            allow_reuse_address = True
            daemon_threads = True
        S(('0.0.0.0', self.c['port_ha']), H).serve_forever()

    def temoin(self):
        """Actif / actif : un message signé par seconde au témoin (par le réseau de management), sa réponse dit depuis
        quand il a reçu des nouvelles du pair."""
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            u.bind((self.c['mgmt_ip'], 0))
        except OSError as e:
            journal(f'témoin : liaison à {self.c["mgmt_ip"]} : {e}', syslog.LOG_WARNING)
        u.settimeout(1)
        dest = (self.c['temoin'], int(self.c.get('port_temoin') or 7796))
        while True:
            t0 = time.time()
            try:
                # 't' : renvoyé par le témoin ; 'res' : ressources servies ici et état de la copie du pair (le témoin
                # retient, par ressource, le dernier serveur et les copies à jour : reprise d'un nœud qui démarre seul)
                u.sendto(self.sig.emballer({'k': 'w', 'c': self.c['cluster'], 't': t0,
                                            'res': {r: {'pdsk': d['pdsk']} for r, d in drbd_brut().items()
                                                    if d['role'] == 'Primary'}}), dest)
            except OSError:
                pass
            while time.time() - t0 < 1:
                try:
                    data, _ = u.recvfrom(65536)
                except (socket.timeout, OSError):
                    break
                m = self.sig.deballer(data, 'udp-temoin')
                if m and m.get('k') == 'wa' and m.get('c') == self.c['cluster']:
                    self.t_info, self.t_vu = m, time.time()
                    # lu par kstore.fence (gel DRBD) : heure d'envoi du message auquel le témoin a répondu (un message
                    # envoyé après le gel prouve que ce nœud joint encore le témoin)
                    _ecrire(TEMOIN_VU, str(m.get('t') or self.t_vu))
            reste = 1 - (time.time() - t0)
            if reste > 0:
                time.sleep(reste)

    def cle_agent(self, op: str, args: dict | None = None):
        return agent(op, args or {}, timeout=300)

    def cle_journal(self, msg: str):
        journal(msg)

    def cle_demander_temoin(self, req: dict) -> dict | None:
        """Renouvellement de la clé : demande au témoin (UDP signé, comme le message de chaque seconde, sur un socket à
        part) ; répétée si la réponse se perd, chaque opération pouvant être rejouée sans effet."""
        dest = (self.c['temoin'], int(self.c.get('port_temoin') or 7796))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            try:
                u.bind((self.c['mgmt_ip'], 0))
            except OSError:
                return None
            u.settimeout(0.5)
            for _ in range(5):
                q = os.urandom(8).hex()
                try:
                    u.sendto(self.sig.emballer({'k': 'wk', 'c': self.c['cluster'], 'q': q, 'd': req}), dest)
                except OSError:
                    return None
                fin = time.monotonic() + 4
                while time.monotonic() < fin:
                    try:
                        data, _ = u.recvfrom(65536)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    m = self.sig.deballer(data, 'udp-temoin-cle')
                    if m and m.get('k') == 'wka' and m.get('c') == self.c['cluster'] and m.get('q') == q:
                        return m.get('r')
        return None

    def temoin_ok(self) -> bool:
        return time.time() - self.t_vu < DEAD

    def demander_etat(self) -> dict | None:
        for ip in self.adresses_de(self.c['peer']):
            try:
                with socket.create_connection((ip, self.c['port_ha']), timeout=10) as s:
                    s.sendall(self.sig.emballer({'k': 'etat'}) + b'\n')
                    f = s.makefile('rb')
                    m = self.sig.deballer(f.readline(64 << 20), f'tcp-rep-{ip}')
                    if m and m.get('ok'):
                        return m['bundle']
            except OSError:
                continue
        return None

    def paquet_support_pair(self) -> dict:
        """Paquet de logs de support du partenaire (canal TCP signé, réplication, management, puis stockage)."""
        erreurs = []
        for ip in self.adresses_de(self.c['peer']):
            try:
                with socket.create_connection((ip, self.c['port_ha']), timeout=900) as s:
                    s.sendall(self.sig.emballer({'k': 'support'}) + b'\n')
                    m = self.sig.deballer(s.makefile('rb').readline(256 << 20), f'tcp-sup-{ip}')
                    if m and m.get('ok'):
                        return m['paquet']
                    erreurs.append(f'{ip} : {(m or {}).get("error") or "réponse refusée"}')
            except OSError as e:
                erreurs.append(f'{ip} : {e}')
        raise RuntimeError(f'{self.c["peer"]} injoignable : ' + ' ; '.join(erreurs))

    # ------------------------------------------------------------------ décisions
    def noter_volontaire(self, pairs: list[dict]):
        """V13 : heure de la dernière opération demandée vue (ici ou chez un nœud vivant), lue par les alertes."""
        maintenant = time.time()
        self.vol_ici = volontaire(self.local or {}, self.proc or {}, self.en_cours, bool(self.cede),
                                  bool(self.coupe_demandee), [], maintenant)
        if self.vol_ici or volontaire({}, {}, False, False, False, pairs, maintenant):
            _ecrire(VOLONTAIRE, json.dumps({'t': maintenant}))

    def muet(self) -> int:
        """Silence (s) au-delà duquel le pair est perdu : DEAD_AP en actif / passif, DEAD en actif / actif."""
        return DEAD if self.aa else DEAD_AP

    def pair_debout(self) -> bool:
        """La machine du pair répond-elle, démon muet ou non ? Connexion au port du démon : refusée = machine allumée sans démon ; sans
        réponse sur aucun chemin = machine arrêtée ou coupée du réseau."""
        for ip in self.adresses_de(self.c['peer']):
            try:
                socket.create_connection((ip, self.c['port_ha']), timeout=2).close()
                return True
            except ConnectionRefusedError:
                return True
            except OSError:
                continue
        return False

    def pair_vivant(self) -> bool:
        return time.time() - max(self.vu.values()) < self.muet()

    def boucle(self):
        while True:
            try:
                self.local = agent('ha.status', timeout=60)
                self.suivre_incompletes()
                self.suivre_coupes()
                self.suivre_stockage()
                self.suivre_bilans()
                self.noter_volontaire([self.pair] if self.pair_vivant() else [])
                # procédure de maintenance en cours, ou lien HA coupé : aucune décision automatique
                if not (self.en_cours or self.local.get('coupe_lien') or self.suivre_recul()):
                    self.decider_aa() if self.aa else self.decider()
            except Exception as e:
                journal(f'boucle : {e}', syslog.LOG_WARNING)
            time.sleep(1)

    def action(self, op: str, args: dict | None = None, quoi: str = ''):
        with self.verrou:
            journal(quoi or op)
            if op == 'ha.promote':
                self.reprendre_config((args or {}).get('res') or 'kha')
                self.prend = ((args or {}).get('res') or 'kha',)        # annoncé : l'autre nœud ne la prend pas au même instant
                if not any(self.chemins_de(self.partenaire_de(self.prend[0])).values()):
                    args = {**(args or {}), 'inconnu': True}
            try:
                self.local = agent(op, args or {}, timeout=1800)
                return self.local
            except Exception as e:
                journal(f'{quoi or op} : échec : {e}', syslog.LOG_ERR)
                raise
            finally:
                self.prend = ()

    # ------------------------------------------------------------------ configuration du cluster : numéro, refus, choix (kstore/agent/hagen.py)
    def annonce_config(self) -> dict:
        l = self.local or {}
        r = l.get('etat_refus') or {}
        # listes bornées : un battement doit tenir dans un paquet UDP ; au-delà, le choix se fait sur le nœud lui-même
        return {'config': l.get('etat_gen'), 'config_refus': {**{k: r.get(k) for k in ('motif', 'n', 'ici', 'date', 't')}, **{
            k: (r.get(k) or [])[:MAX_LISTE] for k in ('pertes', 'cles', 'manque')}, 'tronque': len(r.get('cles') or []) > MAX_LISTE} if r and not r.get('accord') else None}

    def recevoir_etat(self, x: str, b: dict | None, de: str, delai: int = 1800) -> bool:
        """État du porteur transmis au moteur. Faux : rien n'a changé ici (injoignable, ou refusé : alerte, choix d'un administrateur)."""
        if not b:
            return False
        rep = agent('ha.store', {'bundle': b}, timeout=delai) or {}
        self.local = agent('ha.status')
        f = rep.get('refus')
        if f:
            journal(f'configuration de {x} refusée ({f.get("motif")})' + (f' : {", ".join(f.get("pertes") or f.get("manque") or [])}' if f.get('pertes') or f.get('manque')
                    else '') + ' ; choix d\'un administrateur attendu', syslog.LOG_ERR)
            return False
        journal('état désiré recopié depuis ' + de)
        return True

    def porteur(self) -> str | None:
        """Nœud qui porte la configuration : celui qui sert kha."""
        l = self.local or {}
        if (((l.get('ressources') or {}).get('kha') or l).get('role')) == 'active':
            return self.c['node']
        return next((x for x in self.autres_noms() if self.vivant_de(x) and self.role_de(x, 'kha') == 'active'), None)

    def reprendre_config(self, r: str):
        """Avant de prendre le service qui porte la configuration : celle d'un nœud joignable, si elle est plus récente. Jamais bloquant."""
        l = self.local or {}
        if r != 'kha' or self.porteur() == self.c['node']:
            return
        n = (l.get('etat_gen') or {}).get('n') or 0
        mieux = sorted(((g['n'], x) for x in self.autres_noms() if self.vivant_de(x) for g in [(self.hb_de(x) or {}).get('config') or {}]
                        if isinstance(g.get('n'), int) and g['n'] > n), reverse=True)
        for _, x in mieux:
            try:
                b = self.lire_config(x, 3)
                if b and self.recevoir_etat(x, b, f'{x}, plus récent, avant la prise du service'):
                    return
            except Exception as e:  # noqa: BLE001 - le service passe d'abord ; les autres nœuds refuseront une configuration plus ancienne
                journal(f'configuration de {x} non reprise : {e}', syslog.LOG_WARNING)

    def lire_config(self, x: str, delai: int = 20) -> dict | None:
        m = self.requete(x, {'k': 'config-lire'}, timeout=delai, taille=64 << 20)
        return m.get('bundle') if m and m.get('ok') else None

    def force_apercu(self) -> dict:
        """Prise de service forcée : avec quelle configuration, ce qu'elle sert, et ce que d'autres nœuds connaissent en plus."""
        ici = agent('ha.etat_objets')
        gen, mes = ici.get('gen') or {}, ici.get('objets') or {}
        absents, repris, muets, plus = {}, {}, [], []
        for x in self.autres_noms():
            h = (self.hb_de(x) or {}).get('config') or {}
            if not self.vivant_de(x):
                muets.append(x)
                if isinstance(h.get('n'), int) and h['n'] > (gen.get('n') or 0):
                    plus.append({'noeud': x, 'n': h['n'], 't': h.get('t')})
                continue
            m = self.requete(x, {'k': 'config-objets', 'connait': gen.get('id') or ''}, timeout=10) or {}
            if not m.get('ok'):
                continue                                # version d'avant : ne sait pas répondre
            en_plus = sorted(k for k, t in (m.get('objets') or {}).items() if k not in mes or mes[k] < t)
            # configuration issue de celle d'ici, ou ce nœud n'a pas encore de numéro : reprise avant la prise du service
            if ((m.get('gen') or {}).get('n') or 0) > (gen.get('n') or 0) and (m.get('suite') or not gen) and self.porteur() != self.c['node']:
                repris.update(dict.fromkeys(en_plus, x))
            else:
                absents.update(dict.fromkeys(en_plus, x))
        nom = lambda k: {'raids': 'RAID', 'zpools': 'pool', 'volume_groups': 'groupe', 'volumes': 'volume'}[k.split(':', 1)[0]] + ' ' + k.split(':', 1)[1]  # noqa: E731
        return {'gen': gen or None, 'volumes': sorted(k.split(':', 1)[1] for k in mes if k.startswith('volumes:')),
                'absents': [{'nom': nom(k), 'noeud': x} for k, x in sorted(absents.items()) if k not in repris],
                'repris': [{'nom': nom(k), 'noeud': x} for k, x in sorted(repris.items())], 'muets': muets, 'plus_recents': plus}

    def force_controle(self, a: dict):
        """Refusée tant que l'administrateur n'a pas vu, et renvoyé, la liste de ce que cette configuration ne connaît pas."""
        la = sorted(x['nom'] for x in self.force_apercu()['absents'])
        if la and sorted(str(x) for x in a.get('sans') or []) != la:
            raise ValueError('la configuration de ce nœud ne connaît pas : ' + ', '.join(la) + ' ; relire l\'aperçu et confirmer cette liste')

    def config_refus(self) -> dict:
        """Nœuds qui refusent la configuration en service : ce que l'administrateur voit pour choisir."""
        out = {}
        r = (self.local or {}).get('etat_refus')
        if r and not r.get('accord'):
            out[self.c['node']] = {k: v for k, v in r.items() if k not in ('hash', 'contenu', 'id')}
        for x in self.autres_noms():
            r = (self.hb_de(x) or {}).get('config_refus')
            if isinstance(r, dict) and self.vivant_de(x):
                out[x] = r
        return out

    def config_choisir(self, a: dict) -> dict:
        """Configuration refusée par un nœud : « garder » la sienne (le porteur la reprend), ou « accepter » celle du porteur, suppressions
        comprises. cles : la liste que l'administrateur a vue. Peut être lancé de n'importe quel nœud."""
        x, choix, cles = str(a.get('noeud') or ''), str(a.get('choix') or ''), [str(k) for k in a.get('cles') or []]
        if choix not in ('garder', 'accepter') or x not in (self.c['node'], *self.autres_noms()):
            raise ValueError('choix ou nœud inconnu')
        if x != self.c['node']:
            m = self.requete(x, {'k': 'config-choix', 'choix': choix, 'cles': cles}, timeout=600)
            if not (m or {}).get('ok'):
                raise ValueError(f'{x} : ' + str((m or {}).get('error') or 'pas de réponse'))
            return {'ok': True}
        r = (self.local or {}).get('etat_refus') or {}
        if not r:
            raise ValueError('aucune configuration refusée en attente d\'un choix')
        if sorted(cles) != sorted(r.get('cles') or []):
            raise ValueError('la configuration refusée a changé : relire la liste')
        if choix == 'accepter':
            agent('ha.etat_accepter', {'cles': cles})
            self.local = agent('ha.status')
            return {'ok': True}
        p = self.porteur()
        if not p or p == self.c['node']:
            raise ValueError('aucun nœud joignable ne porte la configuration')
        if CAP_CONFIG not in ((self.hb_de(p) or {}).get('caps') or []):
            raise ValueError(f'{p} est dans une version d\'avant : le mettre à jour d\'abord')
        m = self.requete(p, {'k': 'config-garder'}, timeout=600)
        if not (m or {}).get('ok'):
            raise ValueError(f'{p} : ' + str((m or {}).get('error') or 'pas de réponse'))
        return {'ok': True}

    def config_recue(self, m: dict) -> dict:
        x, k = str(m.get('_n') or ''), m.get('k')
        if x not in self.autres_noms():
            raise ValueError('nœud inconnu')
        if k == 'config-lire':
            return {'ok': True, 'bundle': dict(agent('ha.etat_lire'), noeud=self.c['node'])}
        if k == 'config-objets':
            return {'ok': True, **agent('ha.etat_objets', {'connait': str(m['connait'])[:16]} if m.get('connait') else {})}
        if k == 'config-choix':
            return self.config_choisir({'noeud': self.c['node'], 'choix': m.get('choix'), 'cles': m.get('cles')})
        b = self.lire_config(x)
        if not b:
            raise ValueError(f'configuration de {x} illisible')
        journal(f'configuration de {x} gardée, choix d\'un administrateur')
        agent('ha.etat_reprendre', {'bundle': b}, timeout=1800)
        self.local = agent('ha.status')
        return {'ok': True}

    # ------------------------------------------------------------------ départage des copies (kstore/bilan.py)
    def voix(self, r: str, depuis: float) -> bool:
        return not self.aa or max(self.t_vu, *self.vu.values()) > depuis

    def oublier_temoin(self):
        self.t_vu = 0.0

    def majorite(self, r: str) -> bool:
        return not self.aa or self.temoin_ok()

    def departager(self, l: dict, p: dict) -> bool:
        """Actif / passif, autre nœud entendu, réplication coupée. Vrai : un geste est fait ou attendu, rien d'autre à décider."""
        actif = l.get('role') == 'active'
        if l.get('sb') and l.get('drbd', {}).get('cs') in bilan.HORS:
            self.alerte = bilan.MSG_COPIES.format(r='kha')
            if not (actif and p.get('role') == 'active'):
                return not actif
        v = self.verdict_de('kha')
        if v is None or (l.get('maintenance') and not actif):
            return False
        geste, servir = v
        if geste == 'suspendre':
            self.alerte = bilan.MSG_COPIES.format(r='kha')
            self.suspendre_copies('kha', servir)
        elif geste == 'ecarter':
            self.action('ha.resolve', {}, f'{self.c["peer"]} a servi pendant la coupure : la copie de ce nœud est refaite depuis la sienne')
        elif geste == 'relier' and l.get('drbd', {}).get('cs') == 'StandAlone':
            journal('réplication reprise, copie de ce nœud gardée')
            agent('ha.reconnect', {'res': 'kha'})
        elif geste == 'attendre':
            journal(f'servi des deux côtés après une coupure : {self.c["peer"]} rend la main', syslog.LOG_WARNING)
        else:
            return False
        return True

    def reprendre_isole(self, l: dict, p: dict, vivant: bool) -> bool:
        """Ce nœud s'est mis en passif : il reprend au retour du réseau de stockage si l'autre ne sert pas. Vrai : rien d'autre à décider."""
        t0 = (l.get('isoles') or {}).get('kha')
        if not t0 or l.get('role') == 'active' or l.get('maintenance'):
            return False
        if vivant and (p.get('role') == 'active' or 'kha' in (p.get('prend') or [])):
            return False
        self.alerte = bilan.MSG_PASSIF.format(r='kha')
        dk, seul = l.get('drbd', {}).get('disk'), l.get('drbd', {}).get('seul')
        if not self.st_stable() or not (dk == 'UpToDate' or (dk == 'Consistent' and seul)):
            return True
        if not vivant and (time.time() - t0 < bilan.ATTENTE_MUET or time.time() - self.depart < self.muet() or agent('ha.adresse_servie', timeout=20).get('servie')):
            return True
        if vivant and bilan.bloque(self.bilan_de(self.c['peer'], 'kha')) and l.get('drbd', {}).get('cs') in bilan.HORS:
            return True
        self.action('ha.promote', {'force': dk != 'UpToDate', 'tickle': self.conns_pair('kha')}, 'réseau de stockage revenu : ce nœud, qui a la copie à jour, reprend le service')
        return True

    def decider(self):
        l, p = self.local, self.pair
        vivant = self.pair_vivant()
        # annonce périodique sur les deux nœuds : l'actif rafraîchit l'ARP (et remet l'IP si elle a disparu), un nœud
        # non actif rend l'IP du cluster s'il la porte encore (double IP constatée le 2026-12-20)
        if time.time() - self.annonce >= ANNONCE:
            self.annonce = time.time()
            agent('ha.announce', timeout=30)
        maintenant = time.time()
        if l.get('agregat_ok') is False:
            self.perte_depuis = self.perte_depuis or maintenant
        else:
            self.perte_depuis = None
        if self.alerte in (MSG_DEBOUT, MSG_RETARD) and (vivant or l.get('role') == 'active'):
            self.alerte = ''
        perdu = disque_local_perdu(l, self.perte_depuis, maintenant)
        if perdu and not self.alerte:
            self.alerte = MSG_PERTE
        elif not perdu and self.alerte == MSG_PERTE:
            self.alerte = ''
        if self.c['peer'] in (l.get('pairs_coupes') or []):
            # pair en maintenance, réplication et lien HA coupés volontairement : ce nœud sert seul, aucune décision
            # sur le pair (pas de bascule, pas de double actif à résoudre, pas d'alerte). Redémarré passif : il
            # reprend le service (copie « Consistent » après un démarrage seul : la copie du pair est plus ancienne).
            # La perte d'un membre d'agrégat reste signalée (pas de pair vers qui basculer).
            if self.alerte != MSG_PERTE:
                self.alerte = ''
            dk = l.get('drbd', {}).get('disk')
            if l.get('role') != 'active' and not l.get('maintenance') and dk in ('UpToDate', 'Consistent'):
                self.action('ha.promote', {'force': dk != 'UpToDate'},
                            f'{self.c["peer"]} en maintenance (réplication et lien HA coupés) : ce nœud reprend le service')
            return
        self.ranger()
        l = self.local
        if self.alerte in (bilan.MSG_PASSIF.format(r='kha'), bilan.MSG_COPIES.format(r='kha')) and not l.get('isoles') and not l.get('sb'):
            self.alerte = ''
        self.verifier_reveil()
        l = self.local
        if self.isoler_si_coupe():
            return
        if vivant and l.get('drbd', {}).get('cs') in bilan.HORS and self.departager(l, p):
            return
        if self.figee:
            return                      # service suspendu le temps de revoir l'autre nœud
        if l.get('role') == 'active' and l.get('incomplete') and not l.get('maintenance') and not self.cede:
            # reprise incomplète : rejouée, ESSAIS fois toutes les REESSAI s puis toutes les ECHEC_MEMOIRE s
            n, t = self.essais.get('kha', (0, 0.0))
            if maintenant - t >= (REESSAI if n < ESSAIS else ECHEC_MEMOIRE):
                self.essais['kha'] = (n + 1, maintenant)
                try:
                    self.action('ha.promote', {}, f'reprise incomplète : nouvel essai ({n + 1})')
                    journal(f'reprise menée à bout après {n + 1} essai(s)')
                    self.essais.pop('kha', None)
                except Exception:
                    pass                # déjà au journal ; nouvel essai plus tard
                return
        jugement = self.suivre_juge().get(self.c['peer'], '')
        self.st_blocage = ''
        self.perimer()
        if self.alerte == MSG_ISOLE and (vivant or l.get('role') == 'active' or self.etat_stockage() not in juge.MAUVAIS):
            self.alerte = ''
        if l.get('role') == 'active':
            # (le drapeau « cède » n'est remis à zéro que par ceder() : pendant la rétrogradation, le rôle lu ici est
            # encore « actif » et l'effacer ferait attendre le pair pour rien)
            if perdu:
                if pair_pret(l, p, vivant) and maintenant - self.essai_agregat >= ESSAI:
                    self.essai_agregat = maintenant
                    journal('copie locale perdue (membre de l\'agrégat) : bascule vers ' + self.c['peer'],
                            syslog.LOG_ERR)
                    try:
                        self.ceder(maintenance=False)
                    except Exception as e:
                        journal(f'bascule pour copie locale perdue : {e}', syslog.LOG_ERR)
                return
            if jugement == 'bascule' and not self.cede and not self.verrou.locked():
                # coupé du réseau de stockage, l'autre nœud y est : bascule coordonnée, ce nœud rend la main avant que l'autre prenne
                self.st_blocage = 'copie' if not (pair_pret(l, p, vivant) and l.get('drbd', {}).get('cs') == 'Connected') else \
                    '' if juge.permise(self.st_bascules.get('kha', []), maintenant) else 'limite'
                if not self.st_blocage:
                    self.noter_bascule('kha')
                    journal(f'ce nœud est coupé du réseau de stockage, {self.c["peer"]} y est : bascule vers {self.c["peer"]}', syslog.LOG_ERR)
                    try:
                        self.ceder(maintenance=False)
                    except Exception as e:
                        journal(f'bascule pour réseau de stockage coupé : {e}', syslog.LOG_ERR)
                    return
            return
        # agrégat : copie locale détachée (membre perdu) → rattachée quand tous les membres sont revenus
        if l.get('drbd', {}).get('disk') == 'Diskless' and l.get('agregat_ok') and maintenant - self.essai_agregat >= ESSAI:
            self.essai_agregat = maintenant
            try:
                self.local = agent('ha.attach', timeout=300)
                journal('copie locale rattachée (membres de l\'agrégat revenus) : resynchronisation depuis le pair')
            except Exception as e:
                journal(f'rattachement de la copie locale : {e}', syslog.LOG_WARNING)
        # nœud passif : copie de l'état désiré dès que le pair actif en annonce un autre (même en maintenance ou
        # pendant la resynchronisation)
        if vivant and p.get('role') == 'active':
            if l.get('was_active'):     # l'ancien actif redémarré voit le pair actif : il reste passif pour de bon
                self.local = agent('ha.seen_active')
            if etat_a_recopier(p, l):
                self.recevoir_etat(self.c['peer'], self.demander_etat(), 'le nœud actif', 300)
            return
        if l.get('maintenance') or self.reprendre_isole(l, p, vivant):
            return
        if l.get('drbd', {}).get('disk') != 'UpToDate':
            return
        if vivant and self.laisse_le_service(p, 'kha') and self.etat_stockage() not in juge.MAUVAIS and not bilan.bloque(self.bilan_de(self.c['peer'], 'kha')):
            self.action('ha.promote', {'auto': True, 'tickle': self.conns_pair('kha')},
                        f'{self.c["peer"]} revenu à un ancien état de ses disques, sa copie est refaite : ce nœud prend le service')
            return
        if not (vivant and 'kha' in (p.get('isoles') or [])):
            self.libre = 0.0
        else:
            # l'autre nœud s'est mis en passif : ce nœud prend, s'il a le réseau de stockage et si rien n'a été écrit sans lui
            if p.get('st') not in juge.MAUVAIS or not self.st_stable() or 'kha' in (p.get('prend') or []) or bilan.bloque(self.bilan_de(self.c['peer'], 'kha')):
                self.libre = 0.0
                return
            self.libre = self.libre or maintenant
            # réplication revenue avant le stockage de l'autre nœud : confirmé quelques secondes, il revient peut-être aussi
            if l.get('drbd', {}).get('cs') in bilan.HORS or maintenant - self.libre >= juge.STABLE:
                self.action('ha.promote', {'auto': True, 'tickle': self.conns_pair('kha')},
                            f'{self.c["peer"]} coupé de la réplication et du stockage, passé en passif : ce nœud prend le service')
            return
        if vivant:
            if p.get('maint') or p.get('cede'):
                self.action('ha.promote', {}, 'bascule volontaire : ce nœud devient actif')
                return
            if p.get('role') == 'passive' and l.get('was_active') and not p.get('was_active'):
                self.action('ha.promote', {}, 'reprise après redémarrage : ce nœud était actif')
            return
        # pair muet sur tous les chemins
        if l.get('drbd', {}).get('peer_role') == 'Primary':
            return      # DRBD n'a pas encore constaté la perte du pair (ping DRBD) : la promotion serait refusée
        if (self.pair_vu_actif or l.get('was_active')) and time.time() - self.depart > self.muet():
            # jamais entendu depuis le démarrage de ce démon (revenu tard) : l'autre nœud a pu prendre la suite et servir sans son démon,
            # réplication coupée. Sa machine répond = ce nœud reste passif : jamais deux actifs
            if not self.pair_vu_actif and self.pair_debout():
                self.alerte = MSG_DEBOUT
                return
            st = self.etat_stockage()
            if st in juge.MAUVAIS:
                self.alerte = MSG_ISOLE         # tous les réseaux coupés ici : l'autre nœud sert peut-être encore ses clients
                return
            if st == 'mesure' and time.time() - max([*self.vu.values(), self.depart]) < self.muet() + ATTENTE_MESURE:
                return
            muet = time.time() - max([*self.vu.values(), self.depart])
            if bilan.bloque(self.bilan_de(self.c['peer'], 'kha')) and bilan.CAP in (p.get('caps') or []):
                self.alerte = MSG_RETARD        # il servait déjà des clients sans réplication : cette copie n'a pas leurs écritures
                return
            if muet < bilan.prise(p.get('arret')):
                return                          # il est peut-être seulement coupé : le temps qu'il se mette en passif
            if agent('ha.adresse_servie', timeout=20).get('servie'):
                self.alerte = MSG_DEBOUT        # l'adresse du cluster répond encore : ses clients sont servis
                return
            self.action('ha.promote', {'auto': True, 'tickle': self.conns_pair('kha')},
                        f'pair {self.c["peer"]} muet depuis {muet:.0f} s sur tous les chemins ('
                        + ', '.join(CHEMINS[k] for k in self.vu) + ') : bascule automatique')
            self.pair_vu_actif = False

    def entree_aa(self) -> dict:
        l, maintenant = self.local, time.time()
        rs = l.get('ressources') or {}
        moi = {r: {'role': x.get('role'), 'auto': x.get('auto'), 'disk': x.get('drbd', {}).get('disk'),
                   'cs': x.get('drbd', {}).get('cs'), 'peer_role': x.get('drbd', {}).get('peer_role'),
                   'incomplete': x.get('incomplete')} for r, x in rs.items()}
        ti = self.t_info
        return {'node': self.c['node'], 'peer': self.c['peer'], 'ressources': sorted(rs),
                'pref': {r: x.get('pref') for r, x in rs.items()}, 'moi': moi, 'maint': bool(l.get('maintenance')),
                'pair_vivant': self.pair_vivant(), 'pair': self.pair, 'hash': l.get('state_hash'),
                'temoin_ok': self.temoin_ok(), 'temoin_pair': (ti.get('vus') or {}).get(self.c['peer']),
                'temoin_depuis': ti.get('depuis'), 'temoin_res': ti.get('ress') or {}, 'demarre': maintenant - self.depart > DEAD,
                'pret': {r: maintenant - t for r, t in self.pret.items()},
                'essais': {r: n for r, (n, _) in self.essais.items()}, 'echecs_ici': self.echecs_recents(),
                'essai_depuis': {r: maintenant - t for r, (_, t) in self.essais.items()},
                'pair_coupe': self.c['peer'] in (l.get('pairs_coupes') or []), **self.champs_juge(self.c['peer']),
                **self.champs_copies(self.c['peer'], sorted(rs))}

    def conns_pair(self, r: str) -> list:
        """Derniers clients TCP annoncés par le pair qui servait r (accusés « tickle » envoyés à la prise)."""
        p = self.pair or {}
        if not self.aa:
            return p.get('conns') or []
        return (_res_pair(p).get(r) or {}).get('conns') or []

    def echecs_recents(self) -> list[str]:
        return sorted(r for r, t in self.echecs.items() if time.time() - t < ECHEC_MEMOIRE)

    def suivre_incompletes(self):
        """Compteur d'essais remis à zéro dès qu'une ressource n'est plus incomplète (reprise réussie ou rendue)."""
        rs = (self.local or {}).get('ressources') or {'kha': self.local or {}}
        for r in list(self.essais):
            x = rs.get(r) or {}
            if not (x.get('role') == 'active' and x.get('incomplete')):
                if x.get('role') == 'active':
                    journal(f'reprise de {r} menée à bout après {self.essais[r][0]} essai(s) : adresse posée')
                self.essais.pop(r)

    def incomplete(self, op: str, r: str, motif: str):
        """Bug 11 : reprise incomplète. reessai : la prise est rejouée (DRBD déjà Primary : seule la configuration
        est appliquée, puis l'adresse posée si tout passe) ; rendre : la ressource part au pair."""
        n = self.essais.get(r, (0, 0.0))[0]
        if op == 'rendre':
            self.echecs[r] = time.time()
            self.essais.pop(r, None)
            self.action('ha.demote', {'res': r}, motif)
            return
        self.essais[r] = (n + 1, time.time())
        try:
            self.action('ha.promote', {'res': r}, motif)
        except Exception:
            pass

    def decider_aa(self):
        l, p = self.local, self.pair
        if time.time() - self.annonce >= ANNONCE:
            self.annonce = time.time()
            agent('ha.announce', timeout=30)
        if self.verrou.locked():
            return      # maintenance en cours (ceder_aa) : pas de décision concurrente
        self.verdicts = self.suivre_juge()
        self.perimer()
        self.ranger()
        self.verifier_reveil()
        if self.isoler_si_coupe():
            return
        l = self.local
        e = self.entree_aa()
        self.retenue(e)
        for r in e['ressources']:      # chronomètre du retour au nœud préféré
            if retour_possible(e, r):
                self.pret.setdefault(r, time.time())
            else:
                self.pret.pop(r, None)
        e['pret'] = {r: time.time() - t for r, t in self.pret.items()}
        # copie de l'état désiré depuis le nœud qui porte la configuration (détenteur de kha)
        pres = _res_pair(p)
        if e['pair_vivant'] and pres.get('kha', {}).get('role') == 'active' and e['moi'].get('kha', {}).get('role') != 'active':
            if l.get('was_active'):
                self.local = agent('ha.seen_active')
            if etat_a_recopier(p, l) and self.recevoir_etat(self.c['peer'], self.demander_etat(), self.c['peer'] + ' (porteur de la configuration)'):
                return
        d = regles_aa(e)
        if d['alerte'] and d['alerte'] != self.alerte:
            journal(d['alerte'], syslog.LOG_WARNING)
        elif self.alerte and not d['alerte']:
            journal('fin de l\'alerte : ' + self.alerte)
        self.alerte = d['alerte']
        for op, r, motif in d['actions']:
            if op in ('reconnect', 'rejoin'):
                if (op, r) != self.dernier_rejoin:
                    journal(motif)
                self.dernier_rejoin = (op, r)
                agent('ha.reconnect', {'res': r, 'discard': op == 'rejoin'})
                continue
            if op == 'departager':
                self.suspendre_copies(r, self.verdict_de(r)[1])
                return
            if op == 'isoler':
                self.isoler(r, motif)
                self.pret.pop(r, None)
                return
            if op in ('reessai', 'rendre'):
                self.incomplete(op, r, motif)
                return
            if op == 'ceder':
                self.ceder_ressource(r, motif)
                return
            try:
                self.action({'promote': 'ha.promote', 'promote_auto': 'ha.promote', 'promote_force': 'ha.promote',
                             'demote': 'ha.demote', 'resolve': 'ha.resolve'}[op],
                            {'res': r, 'auto': op in ('promote_auto', 'promote_force'), 'force': op == 'promote_force'}
                            | ({'tickle': self.conns_pair(r)} if op.startswith('promote') else {}),
                            motif)
            except Exception:
                pass
            if op == 'demote':
                self.pret.pop(r, None)
            return          # une action par tour : le tour suivant relit l'état réel

    # ------------------------------------------------------------------ contrôle local (API)
    def controle(self):
        d = self
        os.makedirs(os.path.dirname(CTL), exist_ok=True)
        if os.path.exists(CTL):
            os.unlink(CTL)

        class H(socketserver.StreamRequestHandler):
            def handle(self):
                try:
                    req = json.loads(self.rfile.readline(1 << 16))
                    rep = {'ok': True, 'result': d.commande(req.get('op'), req.get('args') or {})}
                except Exception as e:
                    rep = {'ok': False, 'error': str(e)}
                self.wfile.write((json.dumps(rep, default=str) + '\n').encode())

        class S(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True
        old = os.umask(0o117)
        srv = S(CTL, H)
        os.umask(old)
        srv.serve_forever()

    def ecart(self) -> str:
        """IP du cluster différente sur le partenaire (réseau modifié d'un seul côté) : une bascule changerait l'adresse."""
        ici, la = f"{self.c['vip']}/{self.c['prefix']}", self.pair.get('vip')
        if la and la != ici and self.pair_vivant():
            return (f'Adresse IP du cluster différente sur {self.c["peer"]} ({la}) et ici ({ici}) : faites la même '
                    'modification sur les deux nœuds (« Modifier le réseau »).')
        if self.aa and self.pair_vivant():
            ici_b, la_b = f"{self.c['vip_b']}/{self.c['prefix']}", self.pair.get('vip_b')
            if la_b and la_b != ici_b:
                return (f'Adresse IP B du cluster différente sur {self.c["peer"]} ({la_b}) et ici ({ici_b}) : faites la '
                        'même modification sur les deux nœuds (« Modifier le réseau »).')
        return ''

    def commande(self, op: str, a: dict):
        if op in ('cle_statut', 'cle_lancer', 'cle_code', 'cle_accepter', 'cle_annuler', 'cle_reprendre'):
            return self.cle_statut() if op == 'cle_statut' else getattr(self, op)(a)
        if op.startswith('majc_') or op == 'noeud':
            return self.majc_commande(op, a)
        if op == 'status':
            maintenant = time.time()
            out = {'local': self.local, 'peer': {k: v for k, v in self.pair.items() if not k.startswith('_')},
                   'peer_alive': self.pair_vivant(),
                   'seen': {k: (round(maintenant - v, 1) if v else None) for k, v in self.vu.items()},
                   'chemins': self.etat_chemins(), 'stockage': self.etat_juge(), 'copies': self.local.get('sb') or {}, 'config': self.config_refus(), 'alert': self.alerte, 'events': EVENEMENTS[-30:], 'ecart': self.ecart(), 'proc': self.proc,
                   'en_cours': self.en_cours, 'debits': self.debits}
            if self.aa:
                out['temoin'] = {'ok': self.temoin_ok(), 'adresse': f"{self.c['temoin']}:{self.c.get('port_temoin', 7796)}",
                                 'vu': round(maintenant - self.t_vu, 1) if self.t_vu else None,
                                 'pair': (self.t_info.get('vus') or {}).get(self.c['peer']),
                                 'depuis': self.t_info.get('depuis')}
                out['retour'] = {r: round(maintenant - t, 1) for r, t in self.pret.items()}
            return out
        if op == 'maintenance':
            return self.maintenance(bool(a.get('on')))
        if op == 'arret':
            return self.arreter()
        if op == 'switchover' and self.aa:
            raise ValueError('actif / actif : chaque ressource revient seule à son nœud préféré ; pour libérer ce nœud, '
                             'le mettre en maintenance')
        if op == 'force':
            self.force_controle(a)
        if op == 'force' and self.aa:
            res = None
            for r, x in (self.local.get('ressources') or {}).items():
                if x.get('role') != 'active':
                    res = self.action('ha.promote', {'res': r, 'force': True}, f'prise forcée de {r} par l\'administrateur')
            return res or self.local
        if op == 'force_apercu':
            return self.force_apercu()
        if op == 'config':
            return self.config_choisir(a)
        if op == 'copie':
            return self.choisir_copie(str(a.get('res') or 'kha'), str(a.get('garder') or ''))
        if op == 'ack':
            self.alerte = ''
            return {'ok': True}
        if op == 'support_pair':
            return self.paquet_support_pair()
        if op == 'switchover':
            return self.ceder(maintenance=False)
        if op == 'force':
            return self.action('ha.promote', {'force': True}, 'promotion forcée par l\'administrateur')
        raise ValueError(f'commande inconnue : {op}')

    def ceder_aa(self):
        """Actif / actif : ce nœud rend toutes ses ressources au pair puis reste en maintenance (le pair, voyant
        « maintenance », prend chaque ressource libre). Échec du pair en 2 min : ce nœud reprend ce qu'il servait."""
        p, l = self.pair, self.local
        tenues = [r for r, x in (l.get('ressources') or {}).items() if x.get('role') == 'active']
        if tenues:
            if not self.pair_vivant():
                raise ValueError('pair injoignable : maintenance impossible (le service s\'arrêterait)')
            pres = _res_pair(p)
            if p.get('maint'):
                raise ValueError('le pair est déjà en maintenance')
            for r in tenues:
                if pres.get(r, {}).get('disk') != 'UpToDate':
                    raise ValueError(f'copie de {r} sur le pair pas à jour ({pres.get(r, {}).get("disk")})')
            if 'kha' in tenues and p.get('hash') != l.get('state_hash'):
                raise ValueError('l\'état désiré n\'est pas encore recopié sur le pair : réessayer dans quelques secondes')
        with self.verrou:
            journal('mise en maintenance : ressources ' + (', '.join(tenues) or 'aucune') + ' rendues au pair')
            self.local = agent('ha.maintenance', {'on': True})
            try:
                for r in tenues:
                    self.local = agent('ha.demote', {'res': r, 'maintenance': True, 'connecte': True}, timeout=1800)
            except Exception as e:
                journal(f'maintenance : rétrogradation en échec ({e}) : ce nœud reprend', syslog.LOG_ERR)
                agent('ha.maintenance', {'on': False})
                for r in tenues:
                    try:
                        agent('ha.promote', {'res': r, 'force': True}, timeout=1800)
                    except Exception:
                        pass
                raise
        for _ in range(120):
            pres = _res_pair(self.pair)
            if all(pres.get(r, {}).get('role') == 'active' for r in tenues):
                journal(f'{self.c["peer"]} sert ' + (', '.join(tenues) or 'tout'))
                return agent('ha.status')
            time.sleep(1)
        journal('le pair n\'a pas repris les ressources en 2 min : ce nœud reprend', syslog.LOG_ERR)
        agent('ha.maintenance', {'on': False})
        for r in tenues:
            if _res_pair(self.pair).get(r, {}).get('role') != 'active':
                self.action('ha.promote', {'res': r, 'force': True}, f'reprise de {r} après échec de la maintenance')
        return agent('ha.status')

    def ceder(self, maintenance: bool):
        """Nœud actif : rend la main au pair (qui se promeut en voyant « maintenance » ou « cède ») ; nœud passif :
        simple marque de maintenance."""
        l = self.local
        if l.get('role') != 'active':
            if not maintenance:
                raise ValueError('ce nœud n\'est pas actif')
            return self.action('ha.maintenance', {'on': True}, 'maintenance du nœud passif')
        p = self.pair
        if not self.pair_vivant():
            raise ValueError('pair injoignable : bascule impossible (le service s\'arrêterait)')
        if p.get('role') != 'passive' or p.get('maint') or p.get('disk') != 'UpToDate':
            raise ValueError(f'pair pas prêt : rôle {p.get("role")}, maintenance {p.get("maint")}, copie {p.get("disk")}')
        if p.get('agregat_ok') is False:
            raise ValueError('pair pas prêt : un membre de son agrégat est injoignable')
        if p.get('hash') != l.get('state_hash'):
            raise ValueError('l\'état désiré n\'est pas encore recopié sur le pair : réessayer dans quelques secondes')
        self.cede = not maintenance
        try:
            res = self.action('ha.demote', {'maintenance': maintenance, 'connecte': True},
                              'mise en maintenance : bascule vers le pair' if maintenance else 'bascule volontaire vers le pair')
        except Exception:
            # rétrogradation interrompue : ce nœud reprend le service tel quel (le pair n'a pas été sollicité)
            self.cede = False
            self.action('ha.promote', {'force': True}, 'rétrogradation en échec : ce nœud reprend le service')
            raise
        for _ in range(120):
            if self.pair.get('role') == 'active':
                self.cede = False
                journal(f'{self.c["peer"]} est actif')
                return res
            time.sleep(1)
        # le pair n'a pas repris : ce nœud reprend le service
        journal('le pair n\'a pas repris le service en 2 min : ce nœud reprend', syslog.LOG_ERR)
        self.cede = False
        self.action('ha.maintenance', {'on': False})
        return self.action('ha.promote', {}, 'reprise du service après échec de la bascule')


    # ------------------------------------------------------------------ maintenance coupée (2026-12-24)
    # Interface commune aux modes 2 nœuds (Demon) et 3 nœuds (DemonN3, qui redéfinit les quatre accès ci-dessous).
    def autres_noms(self) -> list[str]:
        return [self.c['peer']]

    def vivant_de(self, x: str) -> bool:
        return self.pair_vivant()

    def hb_de(self, x: str) -> dict:
        return self.pair

    def chemins_de(self, x: str) -> dict:
        return self.vu

    def ressources_locales(self) -> list[str]:
        return sorted(self.local.get('ressources') or {}) or ['kha']

    def serveur_de(self, r: str) -> str | None:
        """Nœud (autre que celui-ci) qui sert r d'après son battement ; None si personne d'autre."""
        for x in self.autres_noms():
            if not self.vivant_de(x):
                continue
            p = self.hb_de(x)
            if (_res_pair(p).get(r) or {}).get('role') == 'active':
                return x
        return None

    def cs_vu_par(self, x: str, r: str):
        p = self.hb_de(x)
        return (p.get('res') or {}).get(r, {}).get('cs') if p.get('res') else p.get('cs')

    def suivre_coupes(self):
        """Un autre nœud annonce qu'il coupe son lien HA pour maintenance : noté sur disque (accusé dans nos
        battements : « ack ») ; il annonce le lien rétabli : la note est effacée. Rien sur un battement périmé."""
        coupes = self.local.get('pairs_coupes') or []
        for x in self.autres_noms():
            if not self.vivant_de(x):
                continue
            veut = bool(self.hb_de(x).get('coupe'))
            if veut and x not in coupes:
                self.local = agent('ha.pair_coupe', {'node': x, 'on': True})
                journal(f'{x} en maintenance : réplication et lien HA coupés volontairement, ce nœud sert seul et ne '
                        'décide plus rien à son sujet')
            elif not veut and x in coupes and time.time() - max(self.chemins_de(x).values()) < 3:
                self.local = agent('ha.pair_coupe', {'node': x, 'on': False})
                journal(f'{x} rétablit le lien HA (sortie de maintenance)')

    def _proc_sauver(self):
        try:
            with open(MAINT_PROC + '.tmp', 'w') as fh:
                json.dump(self.proc, fh)
            os.replace(MAINT_PROC + '.tmp', MAINT_PROC)
        except OSError as e:
            journal(f'étapes de maintenance : {e}', syslog.LOG_WARNING)

    def _proc_debut(self, sens: str):
        self.proc = {'sens': sens, 'debut': time.time(), 'fin': None, 'erreur': '',
                     'etapes': [{'id': i, 'etat': 'attente', 't': None, 'detail': ''} for i in ETAPES[sens]]}
        self._proc_sauver()

    def _etape(self, i: str, etat: str, detail: str = ''):
        for e in self.proc.get('etapes') or []:
            if e['id'] == i:
                if e['etat'] != etat:
                    journal(f'maintenance ({self.proc["sens"]}) : étape {i} {etat}' + (f' : {detail}' if detail else ''),
                            syslog.LOG_ERR if etat == 'echec' else syslog.LOG_NOTICE)
                e.update({'etat': etat, 't': time.time(), 'detail': detail})
        if etat == 'echec':
            self.proc['erreur'], self.proc['fin'] = detail, time.time()
        self._proc_sauver()

    def _proc_fin(self):
        self.proc['fin'] = time.time()
        self._proc_sauver()

    def _proc_sync(self, sens: str, fn, debut: bool = True):
        """Procédure de maintenance exécutée dans le fil appelant (mise à jour du cluster) ; l'erreur marque l'étape
        en cours en échec puis remonte."""
        if debut:
            self._proc_debut(sens)
        self.en_cours = True
        try:
            fn()
        except Exception as e:      # étape en cours marquée en échec, le nœud reste en maintenance
            en = next((x['id'] for x in self.proc.get('etapes') or [] if x['etat'] == 'encours'), None)
            if en:
                self._etape(en, 'echec', str(e))
            else:
                self.proc['erreur'] = str(e)
                self._proc_fin()
            raise
        finally:
            self.coupe_demandee = False
            self.en_cours = False

    def _lancer(self, sens: str, fn):
        self._proc_debut(sens)
        self.en_cours = True

        def corps():
            try:
                self._proc_sync(sens, fn, debut=False)
            except Exception:
                pass                    # déjà noté dans les étapes (page HA)
        threading.Thread(target=corps, daemon=True, name='maintenance-' + sens).start()
        return {'started': sens, 'proc': self.proc}

    def maintenance(self, on: bool):
        if self.en_cours:
            raise ValueError('une procédure de maintenance est déjà en cours : attendre sa fin')
        l = self.local
        if on and clecluster.lire(clecluster.ETAT).get('phase'):
            raise ValueError('un renouvellement de la clé du cluster est en cours : attendre sa fin (Haute '
                             'disponibilité › Clé du cluster)')
        if on:
            if l.get('maintenance'):
                raise ValueError('ce nœud est déjà en maintenance')
            self.verifier_entree()
            return self._lancer('entree', self._entree)
        if not l.get('maintenance'):
            raise ValueError('ce nœud n\'est pas en maintenance')
        if l.get('arret'):
            return self._lancer('reprise', self._reprise)
        self.alerte = ''
        return self._lancer('sortie', self._sortie)

    def verifier_entree(self):
        """Refus immédiat (réponse de l'API) si un autre nœud ne peut pas tout servir seul."""
        l = self.local
        if l.get('redemarrage'):
            raise ValueError(f'{l["redemarrage"]} : réessayer quand il est de retour')
        for x in self.autres_noms():
            if self.mode_n3() and x not in self.voisins():
                continue
            if not self.vivant_de(x):
                raise ValueError(f'{x} injoignable : maintenance impossible (personne ne servirait les données)')
            if self.hb_de(x).get('maint') or x in (l.get('pairs_coupes') or []):
                raise ValueError(f'{x} est déjà en maintenance : pour arrêter tout le cluster, « Arrêter le cluster » '
                                 'sur le dernier nœud en service')
        if self.aa:
            p, pres = self.pair, _res_pair(self.pair)
            for r, x in (l.get('ressources') or {}).items():
                if x.get('role') == 'active' and pres.get(r, {}).get('disk') != 'UpToDate':
                    raise ValueError(f'copie de {r} sur {self.c["peer"]} pas à jour ({pres.get(r, {}).get("disk")})')
            if ((l.get('ressources') or {}).get('kha') or {}).get('role') == 'active' and p.get('hash') != l.get('state_hash'):
                raise ValueError('l\'état désiré n\'est pas encore recopié sur le pair : réessayer dans quelques secondes')
        if not self.mode_n3() and not self.aa:
            p = self.pair
            if l.get('role') == 'active':
                if p.get('role') != 'passive' or p.get('disk') != 'UpToDate':
                    raise ValueError(f'pair pas prêt : rôle {p.get("role")}, copie {p.get("disk")}')
                if p.get('hash') != l.get('state_hash'):
                    raise ValueError('l\'état désiré n\'est pas encore recopié sur le pair : réessayer dans quelques secondes')
            elif p.get('role') != 'active':
                raise ValueError(f'{self.c["peer"]} ne sert pas les données (rôle {p.get("role")}) : maintenance impossible')

    def mode_n3(self) -> bool:
        return False

    def voisins(self) -> list[str]:
        return self.autres_noms()

    def ceder_tout(self):
        if self.aa:
            return self.ceder_aa()
        if self.local.get('role') == 'active':
            return self.ceder(maintenance=True)
        return self.action('ha.maintenance', {'on': True}, 'maintenance du nœud passif')

    def _entree(self):
        moi = self.c['node']
        # 1. bascule propre de ce que sert ce nœud ; vérifiée : tout est servi par un autre nœud
        self._etape('bascule', 'encours')
        self.ceder_tout()
        self.local = agent('ha.status')
        if not self.local.get('maintenance'):
            raise RuntimeError('bascule refusée ou reprise par ce nœud : voir les événements')
        manque = [r for r in self.ressources_locales() if not self.serveur_de(r)]
        if manque:
            raise RuntimeError('aucun autre nœud ne sert ' + ', '.join(manque))
        self._etape('bascule', 'fait', ', '.join(f'{r} → {self.serveur_de(r)}' for r in self.ressources_locales()))
        # 2. réplication coupée proprement : ce nœud StandAlone, l'autre nœud continue seul (attente de connexion)
        self._etape('replication', 'encours')
        self.local = agent('ha.coupure', {'repl': True}, timeout=120)
        for _ in range(ATTENTE_ACCUSE):
            vus = {r: (self.serveur_de(r), self.cs_vu_par(self.serveur_de(r), r) if self.serveur_de(r) else None)
                   for r in self.ressources_locales()}
            if all(x and cs not in (None, 'Connected') for x, cs in vus.values()):
                break
            time.sleep(1)
        else:
            raise RuntimeError('le partenaire voit encore la réplication connectée : ' + ', '.join(
                f'{r} {cs}' for r, (_, cs) in vus.items()))
        loc = {r: (x.get('drbd') or {}).get('cs') for r, x in (self.local.get('ressources') or {}).items()} or \
            {'kha': (self.local.get('drbd') or {}).get('cs')}
        self._etape('replication', 'fait', ', '.join(f'{r} : {loc.get(r)} ici, {cs} sur {x}' for r, (x, cs) in vus.items()))
        # 3. lien HA coupé proprement : annonce dans les battements, accusé de chaque autre nœud, puis silence
        self._etape('lien', 'encours')
        self.coupe_demandee = True
        for _ in range(ATTENTE_ACCUSE * 2):
            sans = [x for x in self.voisins() if moi not in (self.hb_de(x).get('ack') or [])]
            if not sans:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError('pas d\'accusé de ' + ', '.join(sans) + ' : lien HA laissé ouvert (réplication coupée)')
        self.local = agent('ha.coupure', {'lien': True})
        self.coupe_demandee = False
        self._etape('lien', 'fait', 'accusé de ' + ', '.join(self.voisins()) + ' ; plus aucun battement émis ni écouté')
        self._proc_fin()
        journal('maintenance : réplication et lien HA coupés ; ce nœud peut être mis à jour, redémarré ou éteint')

    def _sortie(self):
        moi = self.c['node']
        l = self.local
        # sortie demandée : nouvelle tentative pour les ressources rendues après des reprises en échec (bug 11)
        self.echecs.clear()
        self.essais.clear()
        # 1. lien HA : battements sur les deux chemins, l'autre nœud efface sa note, contrôle de cohérence
        self._etape('lien', 'encours')
        etait_coupe = bool(l.get('coupe_lien'))
        if etait_coupe:
            for x in self.autres_noms():
                self.chemins_de(x).update({k: 0.0 for k in self.chemins_de(x)})
            self.local = agent('ha.coupure', {'lien': False})
        ok = False
        for _ in range(ATTENTE_ACCUSE * 3):
            time.sleep(1)
            prets = []
            for x in self.voisins():
                ch, p = self.chemins_de(x), self.hb_de(x)
                deux = all(time.time() - ch[k] < 3 for k in ('repl', 'mgmt'))     # stockage coupé : alerte, pas un refus
                prets.append(deux and moi not in (p.get('ack') or []) and not p.get('coupe') and not p.get('maint'))
            if prets and all(prets):
                ok = True
                break
        if not ok:
            etat = '; '.join(f'{x} : ' + ', '.join(f'{CHEMINS[k]} {"vu" if time.time() - t < 3 else "muet"}' for k, t in
                                                    self.chemins_de(x).items()) for x in self.voisins())
            if etait_coupe:
                self.local = agent('ha.coupure', {'lien': True})
            raise RuntimeError(f'lien HA non rétabli en {ATTENTE_ACCUSE * 3} s ({etat}) : ' +
                               ('lien de nouveau coupé, ' if etait_coupe else '') + 'nœud toujours en maintenance')
        manque = [r for r in self.ressources_locales() if not self.serveur_de(r)]
        if manque:
            raise RuntimeError('personne ne sert ' + ', '.join(manque) + ' : reprise de la réplication refusée')
        self.coherence()
        self._etape('lien', 'fait', 'battements reçus par la réplication et le management ; générations DRBD cohérentes')
        # 2. réplication reprise, resynchronisation (ce nœud SyncTarget) jusqu'à UpToDate des deux côtés
        self._etape('synchro', 'encours')
        self.local = agent('ha.coupure', {'repl': False}, timeout=120)
        seul, muet = {}, 0.0
        while True:
            time.sleep(1)
            st = agent('ha.status')
            self.local = st
            ds = {r: (x.get('drbd') or {}) for r, x in (st.get('ressources') or {}).items()} or {'kha': st.get('drbd') or {}}
            if all(d.get('cs') == 'Connected' and d.get('disk') == 'UpToDate' and d.get('peer_disk') == 'UpToDate'
                   for d in ds.values()):
                break
            self._etape('synchro', 'encours', ', '.join(
                f'{r} {d.get("cs")}' + (f' {d["sync"]} %' if d.get('sync') is not None else '') +
                (f' (fin {d["finish"]})' if d.get('finish') else '') for r, d in ds.items()))
            for r, d in ds.items():
                seul[r] = (seul.get(r) or time.time()) if d.get('cs') == 'StandAlone' else None
                if seul[r] and time.time() - seul[r] > 20:
                    raise RuntimeError(f'DRBD refuse de reconnecter {r} (StandAlone : split-brain ?) ; réplication arrêtée, '
                                       'nœud toujours en maintenance')
            if not all(self.vivant_de(x) for x in self.voisins()):
                muet = muet or time.time()
                if time.time() - muet > DEAD * 3:
                    raise RuntimeError('partenaire perdu pendant la resynchronisation : nœud toujours en maintenance')
            else:
                muet = 0.0
        self._etape('synchro', 'fait', ', '.join(f'{r} UpToDate/UpToDate' for r in ds))
        # 3. seulement maintenant : fin de la maintenance (passif éligible ; ressources préférées reprises)
        self._etape('activation', 'encours')
        self.en_cours = False       # le démon décide de nouveau (copie de l'état, retour des ressources préférées)
        self.local = agent('ha.maintenance', {'on': False})
        pref = self.preferees()
        t0 = time.time()
        while pref and time.time() - t0 < RETOUR + 180:
            rs = self.local.get('ressources') or {}
            # bug 10 (1.7.1) : une ressource reprise dont la configuration n'a pas pu être appliquée (« incomplète »,
            # adresse non posée) n'est pas servie : l'activation n'est pas « faite ». Le démon rejoue la reprise
            # (REESSAI s) puis la rend au pair après ESSAIS échecs ; l'étape échoue dès que la reprise est abandonnée.
            tenues = [r for r, x in rs.items() if x.get('role') == 'active' and not x.get('incomplete')]
            if all(r in tenues for r in pref):
                break
            inc = [r for r in pref if (rs.get(r) or {}).get('role') == 'active' and (rs.get(r) or {}).get('incomplete')]
            rendues = [r for r in pref if r in self.echecs_recents() and (rs.get(r) or {}).get('role') != 'active']
            if rendues:
                raise RuntimeError(f'reprise de {", ".join(rendues)} incomplète sur ce nœud (configuration non '
                                   f'appliquée, voir le journal d\'audit) : rendue au partenaire après {ESSAIS} essais ; '
                                   'maintenance levée, ce nœud ne sert pas ' + ', '.join(rendues))
            if inc:
                self._etape('activation', 'encours', f'reprise de {", ".join(inc)} incomplète (configuration non appliquée, '
                            f'adresse non posée) : essai {max(self.essais.get(r, (0, 0))[0] for r in inc)} / {ESSAIS}')
            else:
                self._etape('activation', 'encours', 'retour de ' + ', '.join(pref) + f' après {RETOUR} s de copie à jour')
            time.sleep(1)
        else:
            if pref:
                rs = self.local.get('ressources') or {}
                inc = [r for r in pref if (rs.get(r) or {}).get('incomplete')]
                if inc:
                    raise RuntimeError(f'reprise de {", ".join(inc)} incomplète sur ce nœud (configuration non appliquée, '
                                       'adresse non posée, voir le journal d\'audit) ; maintenance levée')
                raise RuntimeError(', '.join(pref) + ' pas revenues sur ce nœud (voir les événements) ; maintenance levée')
        self._etape('activation', 'fait', ('sert ' + ', '.join(pref)) if pref else 'passif, prêt à prendre le relais')
        self._proc_fin()

    def preferees(self) -> list[str]:
        return [r for r, x in (self.local.get('ressources') or {}).items() if x.get('pref') == self.c['node']]

    def demander(self, x: str, req: dict) -> dict | None:
        ips = self.adresses_de(x)
        for ip in ips:
            try:
                with socket.create_connection((ip, self.c['port_ha']), timeout=20) as s:
                    s.sendall(self.sig.emballer(req) + b'\n')
                    m = self.sig.deballer(s.makefile('rb').readline(1 << 20), f'tcp-{req.get("k")}-{ip}')
                    if m and m.get('ok'):
                        return m
            except OSError:
                continue
        return None

    def coherence(self):
        """Avant de reprendre la réplication : ce nœud n'a rien servi pendant la maintenance (génération inchangée)
        et sa génération DRBD courante est connue du serveur de chaque ressource (égale à sa courante, à son bitmap
        ou à un historique : resynchronisation normale, ce nœud cible). Sinon les deux copies ont divergé
        (split-brain) : refus, rien n'est écrasé."""
        ici = agent('ha.gi')
        avant = self.local.get('gen_entree') or {}
        gen_ici = ({r: x.get('gen') for r, x in (self.local.get('ressources') or {}).items()}
                   or {'kha': self.local.get('gen')})
        for r, g in avant.items():
            if r in gen_ici and g is not None and int(gen_ici[r] or 0) != int(g):
                raise RuntimeError(f'split-brain : ce nœud a servi {r} pendant sa maintenance (génération {g} → '
                                   f'{gen_ici[r]}) ; réplication laissée coupée, rien n\'est écrasé')
        for r in self.ressources_locales():
            x = self.serveur_de(r)
            m = self.demander(x, {'k': 'gi'}) if x else None
            if not m:
                raise RuntimeError(f'générations DRBD de {x or "?"} illisibles : réplication laissée coupée')
            la = (m.get('gi') or {}).get(r)
            moi = ici.get(r)
            if not la or not moi:
                raise RuntimeError(f'générations DRBD de {r} illisibles : réplication laissée coupée')
            nu = lambda u: int(u, 16) & ~1      # bit 0 : drapeau « primaire », hors identité
            c = nu(moi[0])
            if c == 0 or c not in {nu(u) for u in la if int(u, 16)}:
                raise RuntimeError(f'split-brain sur {r} : copie de ce nœud ({moi[0][:8]}…) inconnue de {x} '
                                   f'(courante {la[0][:8]}…, bitmap {la[1][:8]}…) ; les deux copies ont divergé, '
                                   'réplication laissée coupée, rien n\'est écrasé (choisir à la main la copie à garder)')

    def _reprise(self):
        self._etape('reprise', 'encours')
        self.local = agent('ha.reprise_arret', timeout=1800)
        self._etape('reprise', 'fait', 'ce nœud sert ' + ', '.join(
            [r for r, x in (self.local.get('ressources') or {}).items() if x.get('role') == 'active']
            or (['kha'] if self.local.get('role') == 'active' else [])) + ' ; sortir ensuite les autres nœuds de maintenance')
        self._proc_fin()

    def arreter(self):
        """Arrêt propre du cluster (bug 6) : refusé tant qu'un autre nœud n'est pas en maintenance coupée."""
        if self.en_cours:
            raise ValueError('une procédure de maintenance est déjà en cours : attendre sa fin')
        manquent = [x for x in self.autres_noms() if x not in (self.local.get('pairs_coupes') or [])]
        if manquent:
            raise ValueError(', '.join(manquent) + ' pas en maintenance : y mettre d\'abord les autres nœuds')

        def corps():
            self._etape('services', 'encours')
            self.local = agent('ha.arret_cluster', timeout=1800)
            self._etape('services', 'fait', 'plus rien n\'est servi : ce nœud peut être éteint ; au redémarrage, '
                                            '« Remettre le cluster en service » ici d\'abord')
            self._proc_fin()
        return self._lancer('arret', corps)


class DemonN3(Demon):
    """3 nœuds : chaque nœud bat vers les deux autres (deux chemins chacun) ; décisions par ressource (regles_n3)."""

    def conns_pair(self, r: str) -> list:
        """Clients de r annoncés par le dernier nœud vu la servir."""
        for x in self.autres:
            y = ((self.hb.get(x) or {}).get('res') or {}).get(r) or {}
            if y.get('role') == 'active' and y.get('conns'):
                return y['conns']
        return []

    def __init__(self):
        super().__init__()
        me = self.c['node']
        self.autres = {n['name']: n for n in self.c['nodes'] if n['name'] != me}
        self.vus = {x: {'repl': 0.0, 'mgmt': 0.0} for x in self.autres}
        self.hb: dict[str, dict] = {x: {} for x in self.autres}
        self.ip_noeud = {}
        for x, n in self.autres.items():
            self.ip_noeud[n['rep_ip']] = (x, 'repl')
            self.ip_noeud[n['mgmt_ip']] = (x, 'mgmt')
        try:
            with open(MEMOIRE) as fh:
                self.memoire = json.load(fh)
        except (OSError, ValueError):
            self.memoire = {}
        self.memo = json.dumps(self.memoire, sort_keys=True)
        self.mverrou = threading.Lock()     # mémoire modifiée par la réception et par l'envoi des battements

    # ------------------------------------------------------------------ maintenance coupée : accès aux autres nœuds
    def autres_noms(self) -> list[str]:
        return list(self.autres)

    def vivant_de(self, x: str) -> bool:
        return self.vivant(x)

    def hb_de(self, x: str) -> dict:
        return self.hb[x]

    def chemins_de(self, x: str) -> dict:
        return self.vus[x]

    def poser_chemins(self, x: str, d: dict):
        self.vus[x] = d

    def mode_n3(self) -> bool:
        return True

    def partenaire_de(self, r: str) -> str:
        a, b, _ = anneau(self.c, r)
        return b if self.c['node'] == a else a

    def voix(self, r: str, depuis: float) -> bool:
        return any(max(v.values()) > depuis for v in self.vus.values())

    def gel_a_lever(self, r: str) -> bool:
        """Écritures gelées par kstore.fence alors qu'un autre nœud répond et que le réseau de stockage est là : noter la copie perdue les
        rend (sinon ce nœud se croirait isolé au bout de DEAD s)."""
        b = self.bilans.get(r) or {}
        return bool(b) and b.get('n') is None and self.voix(r, self.relie_a(r))

    def oublier_temoin(self):
        pass

    def majorite(self, r: str) -> bool:
        return any(self.vivant(x) for x in self.autres)

    def muet(self) -> int:
        return DEAD

    def ceder_tout(self):
        return self.ceder_n3()

    def adresses_de(self, x: str) -> tuple:
        n = self.autres[x]
        return (n['rep_ip'], n['mgmt_ip'], *([self.st_pair[x]] if self.st_pair.get(x) else []))

    def demander(self, x: str, req: dict) -> dict | None:
        for ip in self.adresses_de(x):
            try:
                with socket.create_connection((ip, self.c['port_ha']), timeout=20) as s:
                    s.sendall(self.sig.emballer(req) + b'\n')
                    m = self.sig.deballer(s.makefile('rb').readline(1 << 20), f'tcp-{req.get("k")}-{ip}')
                    if m and m.get('ok'):
                        return m
            except OSError:
                continue
        return None

    # ------------------------------------------------------------------ réseau
    def vivant(self, x: str) -> bool:
        return time.time() - max(self.vus[x].values()) < DEAD

    def vu_il_y_a(self, x: str) -> float | None:
        t = max(self.vus[x].values())
        return round(time.time() - t, 1) if t else None

    def ecouter_udp(self):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        u.bind(('0.0.0.0', self.c['port_ha']))
        while True:
            data, (ip, _) = u.recvfrom(65536)
            qui = self.ip_noeud.get(ip) or next(((x, 'st') for x, a in list(self.st_pair.items()) if a == ip), None)
            if not qui:
                continue
            if not self.local or self.local.get('coupe_lien'):
                continue        # maintenance, lien HA coupé volontairement : ce nœud n'écoute plus les autres
                # (état local pas encore lu au démarrage du démon : rien n'est écouté avant de savoir si le lien est coupé)
            x, canal = qui
            m = self.sig.deballer(data, f'udp-{x}-{canal}')
            if m and m.get('k') == 'hb' and m.get('_n') == x and (canal == 'st') == (m.get('ch') == 'st'):
                quand = self.entendu(m, (m.get('vus') or {}).get(self.c['node'])) if canal == 'st' else time.time()
                if quand is None:
                    continue
                self.noter_compteur(x, m)
                self.hb[x] = m
                self.vus[x][canal] = quand
                self.fusionner(m.get('mem') or {})
                # lu par kstore.fence : nœuds entendus, ressources qu'ils servent, mémoire qu'ils annoncent
                _ecrire(NOEUDS_VU, json.dumps({y: {'t': max(self.vus[y].values()),
                                                   'res': {r: d.get('role') for r, d in (self.hb[y].get('res') or {}).items()},
                                                   'mem': self.hb[y].get('mem') or {},
                                                   'caps': [str(c) for c in (self.hb[y].get('caps') or [])][:16]}
                                               for y in self.autres}))

    def battre(self):
        chemins = []
        for cle in ('rep_ip', 'mgmt_ip'):
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            src = self.c['local_ip'] if cle == 'rep_ip' else self.c['mgmt_ip']
            try:
                u.bind((src, 0))
            except OSError as e:
                journal(f'chemin {src} : {e}', syslog.LOG_WARNING)
            chemins.append((u, cle))
        while True:
            l = self.local
            if l.get('coupe_lien'):
                time.sleep(0.3)     # maintenance, lien HA coupé volontairement : plus aucun battement
                continue
            if not l or not l.get('ressources'):
                time.sleep(0.2)
                continue
            brut = drbd_brut()      # état DRBD du moment (comme le message au témoin en actif / actif)
            self.noter(brut)
            maintenant = time.time()
            self.debits = self.mesureur.mesurer()
            m = {'k': 'hb', 'deb': self.debits, 'mode': 'n3', 'tt': maintenant, 'role': l.get('role'), 'maint': l.get('maintenance'),
                 'caps': CAPACITES,
                 'gen': l.get('gen'), 'auto': l.get('auto'), 'was_active': l.get('was_active'), 'hash': l.get('state_hash'), **self.annonce_config(),
                 'tls': l.get('tls_sha256'), 'vips': l.get('vips'), 'iface': l.get('iface'), 'mgmt_iface': l.get('mgmt_iface'),
                 'rep_iface': l.get('rep_iface'), 'st_ip': l.get('st_ip'), 'mgmt_ip': self.c['mgmt_ip'],
                 'since': l.get('since'), 'msince': l.get('maint_since'), 'liens': l.get('liens'), 'roles': l.get('roles'),
                 'rep_membres': l.get('rep_membres'), **self.annonce_juge(), **self.annonce_bilans(), **self.annonce_recul(),
                 'res': {r: {k: x.get(k) for k in ('role', 'auto', 'gen', 'since')} |
                         {'disk': self.disque_annonce((brut.get(r) or {}).get('disk') or x.get('drbd', {}).get('disk')),
                          'cs': (brut.get(r) or {}).get('cs') or x.get('drbd', {}).get('cs'),
                          'pdsk': (brut.get(r) or {}).get('pdsk'), 'inc': bool(x.get('incomplete')),
                          'conns': x.get('conns') or []}
                         for r, x in (l.get('ressources') or {}).items()},
                 'echecs': self.echecs_recents(),
                 'vus': {x: self.vu_il_y_a(x) for x in self.autres}, 'depuis': round(maintenant - self.depart, 1),
                 'coupe': self.coupe_demandee, 'ack': l.get('pairs_coupes') or [], 'crepl': bool(l.get('coupe_repl')),
                 'vol': self.vol_ici, 'mem': {r: dict(v) for r, v in list(self.memoire.items()) if r in RES_N3}}
            for u, cle in chemins:
                for n in self.autres.values():
                    try:
                        u.sendto(self.sig.emballer(m), (n[cle], self.c['port_ha']))
                    except OSError:
                        pass
            self.envoyer_stockage(m, self.autres)
            time.sleep(1)

    # ------------------------------------------------------------------ mémoire des ressources
    def fusionner(self, mem: dict):
        """Mémoire annoncée par un autre nœud : pour chaque ressource, le relevé le plus récent gagne."""
        with self.mverrou:
            self._fusionner(mem)

    def _fusionner(self, mem: dict):
        for r, v in mem.items():
            if r in RES_N3 and isinstance(v, dict) and float(v.get('t') or 0) > float((self.memoire.get(r) or {}).get('t') or 0):
                self.memoire[r] = v
        self.sauver()

    def noter(self, brut: dict):
        """Ressources servies ICI : serveur, copie de l'autre nœud à jour ou non (relevé /proc/drbd du moment)."""
        with self.mverrou:
            self._noter(brut)

    def _noter(self, brut: dict):
        maintenant = time.time()
        for r, d in brut.items():
            if d.get('role') != 'Primary' or r not in RES_N3:
                continue
            a, b, _ = anneau(self.c, r)
            autre = b if self.c['node'] == a else a
            prec = self.memoire.get(r) or {}
            if d.get('pdsk') != 'UpToDate' and prec.get('serveur') == self.c['node'] and autre in (prec.get('a_jour') or []) and \
                    (self.bilans.get(r) or {}).get('clients') in (None, '?', 'non') and not self.gel_a_lever(r):
                continue        # coupure en cours, aucun client servi sans l'autre copie : elle reste à jour (kstore/bilan.py)
            v = {'serveur': self.c['node'], 'a_jour': [self.c['node']] + ([autre] if d.get('pdsk') == 'UpToDate' else []),
                 't': maintenant}
            v['gen'] = int(prec.get('gen') or 0) + (prec.get('serveur') != self.c['node'])
            self.memoire[r] = v
        if not self.memoire.get('_complet') and all(self.hb[x] for x in self.autres):
            self.memoire['_complet'] = True
        self.sauver()

    def sauver(self):
        m = json.dumps({r: ({k: v for k, v in x.items() if k != 't'} if isinstance(x, dict) else x)
                        for r, x in self.memoire.items()}, sort_keys=True)
        if m == self.memo:      # écrit seulement quand serveur ou copies à jour changent
            return
        self.memo = m
        try:
            os.makedirs(os.path.dirname(MEMOIRE), exist_ok=True)
            with open(MEMOIRE + '.tmp', 'w') as fh:
                json.dump(self.memoire, fh)
            os.replace(MEMOIRE + '.tmp', MEMOIRE)
        except OSError as e:
            journal(f'mémoire des ressources : {e}', syslog.LOG_WARNING)

    # ------------------------------------------------------------------ état désiré, support
    def etat_de(self, x: str) -> dict | None:
        for ip in self.adresses_de(x):
            try:
                with socket.create_connection((ip, self.c['port_ha']), timeout=10) as s:
                    s.sendall(self.sig.emballer({'k': 'etat'}) + b'\n')
                    m = self.sig.deballer(s.makefile('rb').readline(64 << 20), f'tcp-rep-{ip}')
                    if m and m.get('ok'):
                        return m['bundle']
            except OSError:
                continue
        return None

    def paquet_support_pair(self) -> list:
        out, erreurs = [], []
        for x in self.autres:
            for ip in self.adresses_de(x):
                try:
                    with socket.create_connection((ip, self.c['port_ha']), timeout=900) as s:
                        s.sendall(self.sig.emballer({'k': 'support'}) + b'\n')
                        m = self.sig.deballer(s.makefile('rb').readline(256 << 20), f'tcp-sup-{ip}')
                        if m and m.get('ok'):
                            out.append(m['paquet'])
                            break
                        erreurs.append(f'{x} {ip} : {(m or {}).get("error") or "réponse refusée"}')
                except OSError as e:
                    erreurs.append(f'{x} {ip} : {e}')
        if not out:
            raise RuntimeError('autres nœuds injoignables : ' + ' ; '.join(erreurs))
        return out

    # ------------------------------------------------------------------ décisions
    def entree(self, r: str) -> dict:
        a, b, t = anneau(self.c, r)
        me = self.c['node']
        p = b if me == a else a
        l, maintenant = self.local, time.time()
        x = (l.get('ressources') or {}).get(r) or {}
        dr = x.get('drbd') or {}
        ht = self.hb[t]
        return {'node': me, 'peer': p, 'ressources': [r], 'pref': {r: a},
                'moi': {r: {'role': x.get('role'), 'auto': x.get('auto'), 'disk': dr.get('disk'), 'cs': dr.get('cs'),
                            'peer_role': dr.get('peer_role'), 'incomplete': x.get('incomplete')}},
                'maint': bool(l.get('maintenance')), 'pair_vivant': self.vivant(p), 'pair': self.hb[p],
                'hash': l.get('state_hash'), 'temoin_ok': self.vivant(t), 'temoin_nom': t,
                'temoin_pair': (ht.get('vus') or {}).get(p) if self.vivant(t) else None,
                'temoin_depuis': ht.get('depuis') or 0, 'temoin_res': {k: v for k, v in self.memoire.items() if k in RES_N3},
                'demarre': maintenant - self.depart > DEAD,
                'pret': {r: maintenant - self.pret[r]} if r in self.pret else {},
                'essais': {r: self.essais[r][0]} if r in self.essais else {}, 'echecs_ici': self.echecs_recents(),
                'essai_depuis': {r: maintenant - self.essais[r][1]} if r in self.essais else {},
                'pair_coupe': p in (l.get('pairs_coupes') or []), 'tiers_coupe': t in (l.get('pairs_coupes') or []), **self.champs_juge(p), **self.champs_copies(p, [r])}

    def decider_n3(self):
        l = self.local
        if time.time() - self.annonce >= ANNONCE:
            self.annonce = time.time()
            agent('ha.announce', timeout=30)
        if self.verrou.locked():
            return
        manque = [x for x in self.autres if not self.hb[x]]
        if not self.memoire.get('_complet') and manque:
            # création du cluster : tant que les 3 nœuds ne se sont jamais vus, pas de règle d'isolement
            self.alerte = 'cluster en cours de constitution : en attente de ' + ', '.join(manque)
            return
        # copie de l'état désiré depuis le nœud qui sert A (porteur de la configuration)
        porteur = next((x for x in self.autres if self.vivant(x)
                        and ((self.hb[x].get('res') or {}).get('kha') or {}).get('role') == 'active'), None)
        if porteur and ((l.get('ressources') or {}).get('kha') or {}).get('role') != 'active':
            if l.get('was_active'):
                self.local = agent('ha.seen_active')
            if etat_a_recopier(self.hb[porteur], l) and self.recevoir_etat(porteur, self.etat_de(porteur), f'{porteur} (porteur de la configuration)'):
                return
        self.verdicts, self.st_blocage = self.suivre_juge(), ''
        self.perimer()
        self.ranger()
        self.verifier_reveil()
        if self.isoler_si_coupe():
            return
        l = self.local
        alertes, actions = [], []
        for r in sorted(l.get('ressources') or {}):
            e = self.entree(r)
            self.retenue(e, garder=True)
            if retour_possible(e, r):
                self.pret.setdefault(r, time.time())
            else:
                self.pret.pop(r, None)
            e['pret'] = {r: time.time() - self.pret[r]} if r in self.pret else {}
            d = regles_n3(e)
            if d['alerte']:
                alertes.append(d['alerte'])
            actions += d['actions']
        alerte = ' ; '.join(dict.fromkeys(alertes))
        if alerte and alerte != self.alerte:
            journal(alerte, syslog.LOG_WARNING)
        elif self.alerte and not alerte:
            journal('fin de l\'alerte : ' + self.alerte)
        self.alerte = alerte
        for op, r, motif in actions:
            if op in ('reconnect', 'rejoin'):
                if (op, r) != self.dernier_rejoin:
                    journal(motif)
                self.dernier_rejoin = (op, r)
                agent('ha.reconnect', {'res': r, 'discard': op == 'rejoin'})
                continue
            if op == 'departager':
                self.suspendre_copies(r, self.verdict_de(r)[1])
                return
            if op == 'isoler':
                self.isoler(r, motif)
                self.pret.pop(r, None)
                return
            if op in ('reessai', 'rendre'):
                self.incomplete(op, r, motif)
                return
            if op == 'ceder':
                self.ceder_ressource(r, motif)
                return
            try:
                self.action({'promote': 'ha.promote', 'promote_auto': 'ha.promote', 'promote_force': 'ha.promote',
                             'demote': 'ha.demote', 'resolve': 'ha.resolve'}[op],
                            {'res': r, 'auto': op in ('promote_auto', 'promote_force'), 'force': op == 'promote_force'}
                            | ({'tickle': self.conns_pair(r)} if op.startswith('promote') else {}),
                            motif)
            except Exception:
                pass
            if op == 'demote':
                self.pret.pop(r, None)
            return          # une action par tour : le tour suivant relit l'état réel

    def boucle(self):
        while True:
            try:
                self.local = agent('ha.status', timeout=60)
                self.suivre_incompletes()
                self.suivre_coupes()
                self.suivre_stockage()
                self.suivre_bilans()
                self.noter_volontaire([self.hb[x] for x in self.autres if self.vivant(x)])
                if not (self.en_cours or self.local.get('coupe_lien') or self.suivre_recul()):
                    self.decider_n3()
            except Exception as e:
                journal(f'boucle : {e}', syslog.LOG_WARNING)
            time.sleep(1)

    def ecart(self) -> str:
        ici = self.local.get('vips') or {}
        for x in self.autres:
            la = self.hb[x].get('vips')
            if self.vivant(x) and la and ici and la != ici:
                return (f'Adresses du stockage différentes sur {x} et ici : faites la même modification sur les trois '
                        'nœuds (« Modifier le réseau »).')
        return ''

    def commande(self, op: str, a: dict):
        if op in ('cle_statut', 'cle_lancer', 'cle_code', 'cle_accepter', 'cle_annuler', 'cle_reprendre'):
            return self.cle_statut() if op == 'cle_statut' else getattr(self, op)(a)
        if op.startswith('majc_') or op == 'noeud':
            return self.majc_commande(op, a)
        if op == 'status':
            maintenant = time.time()
            return {'local': self.local, 'peer': None, 'peer_alive': None, 'mode': 'n3',
                    'peers': {x: {k: v for k, v in self.hb[x].items() if not k.startswith('_') and k != 'mem'}
                              for x in self.autres},
                    'peers_alive': {x: self.vivant(x) for x in self.autres},
                    'seen': {x: {k: (round(maintenant - v, 1) if v else None) for k, v in self.vus[x].items()}
                             for x in self.autres},
                    'memoire': {r: v for r, v in self.memoire.items() if r in RES_N3},
                    'complet': bool(self.memoire.get('_complet')),
                    'chemins': self.etat_chemins(), 'stockage': self.etat_juge(), 'copies': self.local.get('sb') or {}, 'config': self.config_refus(), 'alert': self.alerte, 'events': EVENEMENTS[-30:], 'ecart': self.ecart(),
                    'retour': {r: round(maintenant - t, 1) for r, t in self.pret.items()}, 'proc': self.proc,
                    'en_cours': self.en_cours, 'debits': self.debits}
        if op == 'maintenance':
            return self.maintenance(bool(a.get('on')))
        if op == 'arret':
            return self.arreter()
        if op == 'switchover':
            raise ValueError('3 nœuds : chaque ressource revient seule à son nœud ; pour libérer ce nœud, le mettre en '
                             'maintenance')
        if op == 'force':
            self.force_controle(a)
            res = None
            for r, x in (self.local.get('ressources') or {}).items():
                if x.get('role') != 'active':
                    res = self.action('ha.promote', {'res': r, 'force': True}, f'prise forcée de {r} par l\'administrateur')
            return res or self.local
        if op == 'force_apercu':
            return self.force_apercu()
        if op == 'config':
            return self.config_choisir(a)
        if op == 'copie':
            return self.choisir_copie(str(a.get('res') or 'kha'), str(a.get('garder') or ''))
        if op == 'ack':
            self.alerte = ''
            return {'ok': True}
        if op == 'support_pair':
            return self.paquet_support_pair()
        raise ValueError(f'commande inconnue : {op}')

    def ceder_n3(self):
        """Maintenance : chaque ressource servie ici est rendue à l'autre nœud qui la porte (il la prend en voyant
        « maintenance ») ; échec en 2 min : ce nœud reprend ce qu'il servait."""
        l = self.local
        tenues = [r for r, x in (l.get('ressources') or {}).items() if x.get('role') == 'active']
        autre = {}
        for r in tenues:
            a, b, _ = anneau(self.c, r)
            p = autre[r] = b if self.c['node'] == a else a
            if not self.vivant(p):
                raise ValueError(f'{p} injoignable : {r} ne peut pas lui être rendue (le service s\'arrêterait)')
            hp = self.hb[p]
            if hp.get('maint'):
                raise ValueError(f'{p} est déjà en maintenance : {r} n\'aurait plus de nœud')
            if ((hp.get('res') or {}).get(r) or {}).get('disk') != 'UpToDate':
                raise ValueError(f'copie de {r} sur {p} pas à jour')
            if r == 'kha' and hp.get('hash') != l.get('state_hash'):
                raise ValueError(f'l\'état désiré n\'est pas encore recopié sur {p} : réessayer dans quelques secondes')
        with self.verrou:
            journal('mise en maintenance : ' + (', '.join(f'{r} rendue à {autre[r]}' for r in tenues) or 'aucune ressource servie'))
            self.local = agent('ha.maintenance', {'on': True})
            try:
                for r in tenues:
                    self.local = agent('ha.demote', {'res': r, 'maintenance': True, 'connecte': True}, timeout=1800)
            except Exception as e:
                journal(f'maintenance : rétrogradation en échec ({e}) : ce nœud reprend', syslog.LOG_ERR)
                agent('ha.maintenance', {'on': False})
                for r in tenues:
                    try:
                        agent('ha.promote', {'res': r, 'force': True}, timeout=1800)
                    except Exception:
                        pass
                raise
        for _ in range(120):
            if all(((self.hb[autre[r]].get('res') or {}).get(r) or {}).get('role') == 'active' for r in tenues):
                journal(', '.join(f'{autre[r]} sert {r}' for r in tenues) or 'maintenance')
                return agent('ha.status')
            time.sleep(1)
        journal('les ressources n\'ont pas été reprises en 2 min : ce nœud reprend', syslog.LOG_ERR)
        agent('ha.maintenance', {'on': False})
        for r in tenues:
            if ((self.hb[autre[r]].get('res') or {}).get(r) or {}).get('role') != 'active':
                self.action('ha.promote', {'res': r, 'force': True}, f'reprise de {r} après échec de la maintenance')
        return agent('ha.status')


def main():
    syslog.openlog('kstore-ha', syslog.LOG_PID, syslog.LOG_DAEMON)
    if not os.path.exists(CONF):
        print('haute disponibilité non configurée', flush=True)
        return 0
    with open(CONF) as fh:
        n3 = json.load(fh).get('mode') == 'n3'
    if n3:
        d = DemonN3()
        for f in (d.ecouter_udp, d.battre, d.serveur_tcp, d.controle, d.cle_suivre, d.boucle_juge, d.veiller_gel, d.compter):
            threading.Thread(target=f, daemon=True, name=f.__name__).start()
        journal(f'kstore-ha démarré : nœud {d.c["node"]} du cluster à 3 nœuds {d.c["cluster"]} ('
                + ', '.join(f'{x} {n["rep_ip"]} / {n["mgmt_ip"]}' for x, n in d.autres.items()) + ')')
        d.boucle()
        return 0
    d = Demon()
    for f in (d.ecouter_udp, d.battre, d.serveur_tcp, d.controle, d.majc_suivi, d.cle_suivre, d.boucle_juge, d.veiller_gel, d.compter) + ((d.temoin,) if d.aa else ()):
        threading.Thread(target=f, daemon=True, name=f.__name__).start()
    journal(f'kstore-ha démarré : nœud {d.c["node"]}, pair {d.c["peer"]} ({d.c["peer_ip"]} / {d.c["peer_mgmt"]})')
    d.boucle()


if __name__ == '__main__':
    sys.exit(main())
