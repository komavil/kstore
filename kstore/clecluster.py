# SPDX-License-Identifier: AGPL-3.0-or-later
"""Renouvellement de la clé du cluster (haute disponibilité), sans détruire le cluster ni couper le service.

La clé du cluster (/etc/kstore/ha.key, 43 caractères) signe les messages des démons kstore-ha et du témoin, sert de
« shared-secret » aux ressources DRBD et se trouve dans les jetons d'appairage. Les sauvegardes .kbak faites avant la
revue du 2026-12-28 la contiennent : la remplacer leur retire toute valeur contre le cluster.

DRBD 8.4 (module du noyau de Debian 13), vérifié dans les sources officielles :
- drbdsetup(8) 8.4, « connect, net-options » : « The net-options command allows you to change options while the
  connection is established » ; drbdadm(8), « adjust » : aligne la configuration en service sur le fichier ;
- noyau 6.12, drivers/block/drbd/drbd_nl.c, drbd_adm_net_opts() : nouvelle configuration réseau posée sans toucher à
  la connexion (« shared_secret » n'est pas un champ DRBD_F_INVARIANT, include/linux/drbd_genl.h) ;
- drbd_receiver.c, conn_connect() → drbd_do_auth() : le secret ne sert qu'à la poignée de main. Changer le secret ne
  coupe donc rien ; mais si le lien tombe entre les deux « adjust » des nœuds, l'authentification échoue et DRBD passe
  la ressource en StandAlone (« Discarding network configuration ») : il n'essaie plus. « drbdadm adjust » la
  reconnecte dès que les deux côtés ont le nouveau secret. Le nœud qui sert les données continue pendant ce temps.

La nouvelle clé ne passe JAMAIS par le réseau (revue du 2026-12-29) : les messages entre nœuds ne sont signés que par
l'ancienne clé, celle qui a pu fuir. Elle est dans un « code de renouvellement » que l'administrateur copie du nœud où
il lance l'opération et colle sur chaque autre machine (page Haute disponibilité, ré-authentification), comme un jeton
d'appairage. Ensuite chaque ordre et chaque réponse du renouvellement portent une preuve (HMAC) faite avec la NOUVELLE
clé, liée au numéro, à l'expéditeur, au destinataire et à un aléa : qui n'a que l'ancienne clé ne peut ni lancer, ni
faire avancer, ni annuler, ni faire croire à une fin.

Protocole (chaque étape peut être rejouée ; l'état de chaque machine est dans UN fichier remplacé d'un coup) :
  1. codes : la nouvelle clé est posée (« posee ») sur le nœud pilote, puis sur chaque machine où le code est collé :
     elle ACCEPTE les deux clés et signe encore avec l'ancienne. Annulable tant que toutes ne l'ont pas prouvé.
  2. activation : chacun signe avec la nouvelle (« active »), écrit ha.key et le shared-secret DRBD (adjust), et
     accepte encore l'ancienne. À partir d'ici on ne revient plus en arrière, on finit.
  3. réplication : le secret en service dans DRBD est le nouveau sur chaque nœud.
  4. confirmation : chacun efface l'ancienne clé (il n'en garde qu'une empreinte SHA-256, pour refuser un vieux jeton
     d'appairage) ; le pilote en dernier.
Coupure à n'importe quel moment : le pilote reprend au redémarrage, d'après l'état OBSERVÉ et prouvé de chaque machine
et non d'après ce qu'il croyait avoir fait. Une machine laissée au milieu demande aux autres où ils en sont
(« suivi ») et termine toute seule sur preuve.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time

ETAT = '/etc/kstore/ha-cles.json'               # moteur root (0640 root:kstore) ; jamais dans un .kbak
PILOTE = '/var/lib/kstore-ha/cle.json'          # démon du nœud pilote : avancement, sans aucune clé
CAP = 'cle'                                     # capacité annoncée dans les battements (kstore/had.py)
TEMOIN = '@temoin'                              # « @ » : jamais un nom de nœud
CLE_RE = re.compile(r'[A-Za-z0-9_-]{43,63}')    # DRBD : SHARED_SECRET_MAX 64, zéro final compris
ID_RE = re.compile(r'[0-9a-f]{16}')
CODE_PREFIXE = 'kcle1.'        # code de renouvellement : jamais confondu avec un jeton d'appairage
REVOQUEES_MAX = 50
ETAPES = ['controle', 'codes', 'activation', 'replication', 'confirmation']
TOUR = 2                    # s entre deux tours du pilote
SUIVI_TEMOIN = 60           # s entre deux essais auprès d'un témoin laissé de côté
SUIVI = 15                  # s : une machine laissée au milieu demande où en sont les autres
ALERTE_APRES = 300          # s d'attente avant l'alerte


class Refus(ValueError):
    pass


# --------------------------------------------------------------------------------------------- fichier d'état
def revoquee(cle: str) -> str:
    """Empreinte d'une clé retirée. La clé est aléatoire sur 256 bits : l'empreinte ne la donne pas."""
    return hashlib.sha256(b'kstore-cle-cluster-revoquee-v1\n' + cle.strip().encode()).hexdigest()


def lire(chemin: str = ETAT) -> dict:
    """État du renouvellement sur cette machine ({} : aucun). Fichier présent mais illisible : ValueError (jamais
    « rien en cours » : la machine signerait peut-être avec une clé que les autres n'acceptent plus)."""
    try:
        with open(chemin, encoding='utf-8') as fh:
            d = json.load(fh)
    except FileNotFoundError:
        return {}
    if not isinstance(d, dict) or d.get('phase') not in (None, 'posee', 'active'):
        raise ValueError(f'{chemin} : contenu inattendu')
    if d.get('phase') and not (CLE_RE.fullmatch(str(d.get('cle_nouvelle') or ''))
                               and ID_RE.fullmatch(str(d.get('id') or ''))):
        raise ValueError(f'{chemin} : contenu inattendu')
    return d


def cles(cle_fichier: str, etat: dict) -> tuple[str, list[str]]:
    """(clé qui signe, autres clés acceptées)."""
    if etat.get('phase') == 'active':
        return etat['cle_nouvelle'], [k for k in (etat.get('cle_ancienne'),) if k]
    if etat.get('phase') == 'posee':
        return cle_fichier, [etat['cle_nouvelle']]
    return cle_fichier, []


def situation(etat: dict, ident: str) -> str:
    """Où en est une machine pour le renouvellement « ident » : absent, posee, active, confirmee ou autre."""
    if etat.get('phase'):
        return etat['phase'] if etat.get('id') == ident else 'autre'
    return 'confirmee' if (etat.get('derniere') or {}).get('id') == ident else 'absent'


# --------------------------------------------------------------------------------------------- code et preuves
def faire_code(cluster: str, ident: str, pilote: str, cle: str) -> str:
    """Code à coller sur les autres machines. Il contient la future clé du cluster : même soin qu'un jeton d'appairage."""
    d = json.dumps({'cluster': cluster, 'id': ident, 'pilote': pilote, 'cle': cle}, separators=(',', ':'))
    return CODE_PREFIXE + base64.urlsafe_b64encode(d.encode()).decode().rstrip('=')


def lire_code(texte: str, cluster: str) -> dict:
    t = ''.join(str(texte or '').split())
    if not t.startswith(CODE_PREFIXE) or len(t) > 2000:
        raise Refus('ce n\'est pas un code de renouvellement (il commence par « kcle1. » ; un jeton d\'appairage ne '
                    'convient pas)')
    try:
        t = t[len(CODE_PREFIXE):]
        d = json.loads(base64.urlsafe_b64decode(t + '=' * (-len(t) % 4)))
        ok = (ID_RE.fullmatch(d['id']) and CLE_RE.fullmatch(d['cle']) and isinstance(d['pilote'], str)
              and isinstance(d['cluster'], str))
    except (ValueError, KeyError, TypeError):
        ok = False
    if not ok:
        raise Refus('code de renouvellement illisible : le copier de nouveau en entier')
    if d['cluster'] != cluster:
        raise Refus(f'ce code est celui du cluster {d["cluster"][:31]}, pas de {cluster}')
    return {k: d[k] for k in ('id', 'pilote', 'cle')}


def preuve(cle: str, *parts) -> str:
    """Preuve qu'on détient la nouvelle clé, liée à tout ce qui est dans parts."""
    return hmac.new(cle.encode(), b'kstore-cle-cluster-v2|' + json.dumps(parts, sort_keys=True).encode(),
                    hashlib.sha256).hexdigest()


def prouve(p, cle: str, *parts) -> bool:
    return isinstance(p, str) and hmac.compare_digest(p.encode(), preuve(cle, *parts).encode())


def cle_de(etat: dict, courante: str, ident: str) -> str | None:
    """La clé du renouvellement « ident » sur cette machine ; None : elle ne l'a pas (code jamais collé, ou annulé)."""
    s = situation(etat, ident)
    return etat['cle_nouvelle'] if s in ('posee', 'active') else courante if s == 'confirmee' else None


def ordre(cle: str, ident: str, op: str, de: str, vers: str) -> dict:
    n = secrets.token_hex(16)
    return {'k': 'cle-ordre', 'id': ident, 'o': op, 'n': n, 'p': preuve(cle, 'ordre', op, ident, de, vers, n)}


def reponse_sure(rep: dict | None, cle: str, req: dict, qui: str) -> bool:
    """Réponse faite par « qui », avec la nouvelle clé, à cette demande-là."""
    return bool(rep and rep.get('ok') and isinstance(rep.get('releve'), dict)
                and prouve(rep.get('p'), cle, 'reponse', req['o'], req['id'], qui, req['n'], rep['releve']))


def traiter_ordre(m: dict, de: str, moi: str, cle: str | None, faire) -> dict:
    """Côté receveur (nœud ou témoin). faire(op, ident) exécute l'ordre et rend le relevé. Rien n'est fait sans preuve."""
    ident, op, n = m.get('id'), m.get('o'), m.get('n')
    if not (isinstance(ident, str) and ID_RE.fullmatch(ident) and isinstance(n, str) and len(n) <= 64
            and op in ('etat', 'activer', 'adjust', 'confirmer', 'annuler')):
        return {'ok': False, 'error': 'demande invalide'}
    if cle is None:
        return {'ok': False, 'absent': True, 'error': 'code de renouvellement pas encore saisi sur cette machine'}
    if not prouve(m.get('p'), cle, 'ordre', op, ident, de, moi, n):
        return {'ok': False, 'error': 'ordre sans la preuve de la nouvelle clé : refusé'}
    rel = json.loads(json.dumps(faire(op, ident)))
    return {'ok': True, 'releve': rel, 'p': preuve(cle, 'reponse', op, ident, moi, n, rel)}


# --------------------------------------------------------------------------------------------- règles
def refus(moi: dict, autres: dict[str, dict], temoin: dict | None = None) -> str | None:
    """Raison de refuser de COMMENCER un renouvellement (None : possible). Fonction pure.
    moi : relevé de ce nœud ; autres : {nœud: {vivant, caps, releve}} ; temoin (actif / actif) : {vivant, caps, releve}.
    Relevé : {phase, id, pilote, noeud, version, maint, majc, occupe, drbd {r: {cs, disk, peer_disk}}}."""
    if moi.get('phase'):
        return 'un renouvellement de la clé est déjà ouvert sur ce nœud'
    for n, a in sorted(autres.items()):
        if not a.get('vivant'):
            return f'le nœud {n} ne répond pas : la clé se change quand tous les nœuds du cluster sont en service'
        if CAP not in (a.get('caps') or []):
            return (f'le nœud {n} est dans une version de kstore qui ne sait pas changer la clé : mettre d\'abord tout '
                    'le cluster à jour')
        r = a.get('releve')
        if not r:
            return f'le nœud {n} ne répond pas à la demande de contrôle : réessayer dans quelques secondes'
        if r.get('version') != moi.get('version'):
            return (f'le nœud {n} n\'est pas dans la même version de kstore ({r.get("version")}, ici '
                    f'{moi.get("version")}) : mettre d\'abord tout le cluster à jour')
        if r.get('phase') and not (r['phase'] == 'posee' and r.get('pilote') == moi.get('noeud')):
            return f'un renouvellement de la clé est déjà ouvert sur le nœud {n} (lancé depuis {r.get("pilote")})'
    if temoin is not None:
        if not temoin.get('vivant'):
            return 'le témoin ne répond pas : il doit recevoir la nouvelle clé en même temps que les nœuds'
        if CAP not in (temoin.get('caps') or []):
            return 'le témoin est dans une version de kstore qui ne sait pas changer la clé : le mettre d\'abord à jour'
        if not temoin.get('releve'):
            return 'le témoin ne répond pas à la demande de contrôle : réessayer dans quelques secondes'
        r = temoin['releve']
        if r.get('phase') and not (r['phase'] == 'posee' and r.get('pilote') == moi.get('noeud')):
            return f'un renouvellement de la clé est déjà ouvert sur le témoin (lancé depuis {r.get("pilote")})'
    for n, r in [(moi.get('noeud'), moi)] + [(n, a['releve']) for n, a in sorted(autres.items())]:
        if r.get('maint'):
            return f'le nœud {n} est en maintenance : l\'en sortir d\'abord'
        if r.get('majc'):
            return f'une mise à jour du cluster est planifiée ou en cours (nœud {n}) : attendre sa fin'
        if r.get('occupe'):
            return f'une procédure est en cours sur le nœud {n} : attendre sa fin'
        for x, d in sorted((r.get('drbd') or {}).items()):
            if not d.get('up') or d.get('cs') != 'Connected':
                return f'réplication de {x} non connectée sur {n} ({d.get("cs") or "arrêtée"})'
            if d.get('disk') != 'UpToDate' or d.get('peer_disk') != 'UpToDate':
                return (f'copies de {x} pas à jour ({d.get("disk")} / {d.get("peer_disk")}) : attendre la fin de la '
                        'synchronisation')
    return None


def drbd_ok(releve: dict) -> bool:
    """Le secret en service dans DRBD est la nouvelle clé (ou aucune connexion n'est configurée : la prochaine lira le
    fichier, déjà réécrit)."""
    return all(d.get('secret') in ('nouveau', 'aucun') for d in (releve.get('drbd') or {}).values())


# --------------------------------------------------------------------------------------------- démon kstore-ha
class RenouvellementCle:
    """Mixin du démon kstore-ha (2 nœuds, actif / actif, 3 nœuds). Le démon fournit : c, sig, autres_noms(),
    vivant_de(), hb_de(), requete(), aa, temoin_ok(), local, en_cours, majc, cle_agent(op, args), cle_journal(msg)."""

    def cle_init(self):
        self.cle_verrou = threading.RLock()         # état du pilote
        self.cle_tour_verrou = threading.Lock()     # un seul tour à la fois
        self.cle_relu = threading.Lock()
        self.cle_temoin_fait, self.cle_temoin_t = None, 0.0
        self.cle_vu_mtime = None
        self.cle_vue_t, self.cle_vue = 0.0, None
        self.cle_suivi_t = 0.0
        self.cle_alerte_posee = False
        try:
            with open(PILOTE) as fh:
                self.cle_p = json.load(fh)
            if not isinstance(self.cle_p, dict) or not ID_RE.fullmatch(str(self.cle_p.get('id') or '')):
                self.cle_p = None
        except (OSError, ValueError):
            self.cle_p = None

    # ---------------------------------------------------------------- outils
    def cle_sauver(self):
        with self.cle_verrou:
            t = PILOTE + '.tmp'
            with open(t, 'w') as fh:
                json.dump(self.cle_p, fh)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(t, PILOTE)
            fd = os.open(os.path.dirname(PILOTE), os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)                # « engage » ne se perd pas dans une coupure d'alimentation
            finally:
                os.close(fd)

    def cle_etape(self, eid: str, etat: str, detail: str = ''):
        with self.cle_verrou:
            for e in self.cle_p['etapes']:
                if e['id'] == eid:
                    if (e['etat'], e['detail']) == (etat, detail):
                        return
                    if e['etat'] != etat:
                        self.cle_journal(f'renouvellement de la clé : étape {eid} {etat}' + (f' : {detail}' if detail else ''))
                    e.update(etat=etat, detail=detail, t=time.time())
            if etat == 'fait':
                self.cle_p.update(attente='', attente_t=None)
            self.cle_sauver()
        if etat == 'fait' and self.cle_alerte_posee:
            self.cle_alerter(False)

    def cle_commencer(self, eid: str):
        """Étape en cours, sans écraser le détail d'une attente déjà notée."""
        if any(e['id'] == eid and e['etat'] == 'attente' for e in self.cle_p['etapes']):
            self.cle_etape(eid, 'encours')

    def cle_recharger(self, force: bool = False):
        """Clés du démon relues quand le moteur a changé le fichier d'état (sans redémarrer le démon)."""
        from . import had
        with self.cle_relu:             # deux fils à la fois : jamais d'anciennes clés notées comme à jour
            try:
                st = os.stat(ETAT)
                m = (st.st_ino, st.st_mtime_ns)
            except FileNotFoundError:
                m = None
            if m == self.cle_vu_mtime and not force:
                return
            with open(had.KEY) as fh:
                signe, aussi = cles(fh.read().strip(), lire(ETAT))
            self.sig.poser(signe.encode(), [k.encode() for k in aussi])
            self.cle_vu_mtime = m

    def cle_op(self, op: str, **args):
        """Opération du moteur, puis clés relues avant de répondre à qui que ce soit."""
        r = self.cle_agent(op, args)
        self.cle_recharger(force=True)
        if r.get('support'):
            self.cle_agent('ha.cle_support', {})
        return r

    def cle_releve(self) -> dict:
        from . import __version__
        r = dict(self.cle_agent('ha.cle_etat', {}))
        if r.pop('support', None):          # clé USB : rien n'est annoncé fait avant d'y être (lève sinon)
            self.cle_agent('ha.cle_support', {})
        r.update(noeud=self.c['node'], version=__version__, maint=bool((self.local or {}).get('maintenance')),
                 occupe=bool(self.en_cours),
                 majc=bool(self.majc and self.majc.get('etat') in ('planifie', 'en_cours')))
        return r

    def cle_demander(self, x: str, req: dict, cle: bytes | None = None) -> dict | None:
        """Requête à un nœud ou au témoin ; None : pas de réponse valable."""
        if x == TEMOIN:
            return self.cle_demander_temoin(req)
        return self.requete(x, req, timeout=30, cle=cle)

    def cle_participants(self, exclus=()) -> list[str]:
        return [x for x in self.autres_noms() + ([TEMOIN] if self.aa else []) if x not in exclus]

    def cle_ouvert(self) -> bool:
        return bool(self.cle_p and self.cle_p.get('etat') == 'en_cours')

    def cle_ma_cle(self, ident: str) -> str | None:
        return cle_de(lire(ETAT), self.sig.key.decode(), ident)

    def cle_ordonner(self, x: str, ident: str, op: str) -> tuple[dict | None, str]:
        """Ordre prouvé à x. (réponse, situation) ; situation : attente (code pas saisi là-bas), posee, active, confirmee
        ou muet (pas de réponse, ou réponse sans preuve : traitée comme une absence de réponse)."""
        cle = self.cle_ma_cle(ident)
        req = ordre(cle, ident, op, self.c['node'], x)
        r = self.cle_demander(x, req)
        if reponse_sure(r, cle, req, x):
            return r, situation(r['releve'], ident)
        if r and r.get('absent'):
            return r, 'attente'
        return r, 'muet'

    # ---------------------------------------------------------------- demandes reçues d'un autre nœud
    def tcp_cle(self, m: dict) -> dict:
        k, ident, qui = m.get('k'), str(m.get('id') or ''), str(m.get('_n') or '')
        if qui not in self.autres_noms():
            return {'ok': False, 'error': 'demande invalide'}
        if k == 'cle-etat':
            return {'ok': True, 'releve': self.cle_releve()}
        if k == 'cle-suivi' and ID_RE.fullmatch(ident):
            return self.cle_repondre_suivi(ident, qui)
        if k != 'cle-ordre':
            return {'ok': False, 'error': f'message inconnu : {k}'}

        def faire(op: str, i: str) -> dict:
            if op != 'etat':
                if self.cle_ouvert() and self.cle_p['id'] == i:
                    raise Refus('ce nœud mène ce renouvellement : il ne reçoit pas d\'ordre')
                self.cle_op('ha.cle_' + op, id=i)
            return self.cle_releve()
        return traiter_ordre(m, qui, self.c['node'], self.cle_ma_cle(ident), faire)

    def cle_repondre_suivi(self, ident: str, qui: str) -> dict:
        """« Où en es-tu ? » d'une machine laissée au milieu : fini ou annulé, avec la preuve ; sinon en cours."""
        s = situation(lire(ETAT), ident)
        if s == 'confirmee':
            return {'ok': True, 'suivi': 'fini', 'preuve': preuve(self.sig.key.decode(), 'fini', ident, self.c['node'], qui)}
        p = self.cle_p or {}
        if s == 'absent' and p.get('id') == ident and p.get('etat') == 'annule':
            # preuve faite au moment de l'annulation : ce nœud a oublié la clé depuis
            return {'ok': True, 'suivi': 'annule', 'preuve': (p.get('annule') or {}).get(qui)}
        return {'ok': True, 'suivi': 'en_cours'}

    # ---------------------------------------------------------------- commandes de la page
    def cle_statut(self) -> dict:
        """Avancement, état local (sans clé) et raison d'un refus ; relevé des autres gardé 5 s."""
        p = self.cle_p
        if self.cle_ouvert():
            ref = 'renouvellement en cours'
        elif self.cle_vue is not None and time.monotonic() - self.cle_vue_t < 5:
            ref = self.cle_vue
        else:
            ref = self.cle_refus()
            self.cle_vue, self.cle_vue_t = ref or '', time.monotonic()
        loc = self.cle_agent('ha.cle_etat', {})
        p = {k: v for k, v in p.items() if k != 'annule'} if p else None
        return {'cluster': self.c['cluster'], 'node': self.c['node'], 'pilote': p, 'local': loc, 'refus': ref or None,
                'etapes': ETAPES, 'temoin': bool(self.aa),
                'muets': [x for x in self.cle_participants() if not self.cle_vivant(x)]}

    def cle_vivant(self, x: str) -> bool:
        return self.temoin_ok() if x == TEMOIN else self.vivant_de(x)

    def cle_refus(self) -> str | None:
        autres = {}
        for x in self.autres_noms():
            v = self.vivant_de(x)
            caps = list(self.hb_de(x).get('caps') or [])
            r = self.cle_demander(x, {'k': 'cle-etat'}) if v and CAP in caps else None
            autres[x] = {'vivant': v, 'caps': caps, 'releve': (r or {}).get('releve') if (r or {}).get('ok') else None}
        tem = None
        if self.aa:
            v, caps = self.temoin_ok(), list(self.t_info.get('caps') or [])
            r = self.cle_demander(TEMOIN, {'k': 'cle-etat'}) if v and CAP in caps else None
            tem = {'vivant': v, 'caps': caps, 'releve': (r or {}).get('releve') if (r or {}).get('ok') else None}
        return refus(self.cle_releve(), autres, tem)

    def cle_nouvel_etat(self, ident: str, par: str, exclus: list[str], engage: bool) -> dict:
        return {'id': ident, 'etat': 'en_cours', 'par': par[:120], 'debut': time.time(), 'fin': None, 'erreur': '',
                'attente': '', 'attente_t': None, 'engage': engage, 'exclus': exclus,
                'etapes': [{'id': i, 'etat': 'attente', 't': None, 'detail': ''} for i in ETAPES],
                'noeuds': {x: {'situation': None} for x in self.cle_participants(exclus)}}

    def cle_lancer(self, a: dict) -> dict:
        with self.cle_tour_verrou:
            if self.cle_ouvert():
                raise Refus('un renouvellement de la clé est déjà en cours')
            r = self.cle_refus()
            if r:
                raise Refus(r)
            ident = secrets.token_hex(8)
            with self.cle_verrou:
                # avancement écrit AVANT la clé : arrêt entre les deux = « rien distribué », annulé au redémarrage
                self.cle_p = self.cle_nouvel_etat(ident, str(a.get('actor') or '?'), [], False)
                self.cle_sauver()
            self.cle_etape('controle', 'fait', 'tous les nœuds répondent, copies à jour')
            try:
                self.cle_op('ha.cle_poser', id=ident, cle=secrets.token_urlsafe(32), pilote=self.c['node'])
            except Exception as e:
                # réponse perdue mais clé posée : le renouvellement est bien ouvert, le fil du démon continue
                if situation(lire(ETAT), ident) != 'posee':
                    self.cle_finir('echec', str(e))
                    raise
                self.cle_recharger(force=True)
        self.cle_journal(f'renouvellement de la clé du cluster lancé par {self.cle_p["par"]} ({ident})')
        return dict(self.cle_code({}), statut=self.cle_statut_sur(ident))

    def cle_code(self, a: dict) -> dict:
        """Code à coller sur les autres machines, tant que le renouvellement mené par ce nœud est ouvert."""
        e = lire(ETAT)
        if not self.cle_ouvert() or not e.get('phase') or e['id'] != self.cle_p['id']:
            raise Refus('aucun renouvellement de la clé mené par ce nœud')
        self.cle_releve()                   # clé USB : aucun code tant que la clé n'est pas enregistrée ici (lève)
        # ce nœud, pas e['pilote'] : il a pu reprendre l'opération d'un pilote perdu, que personne ne peut plus interroger
        return {'code': faire_code(self.c['cluster'], e['id'], self.c['node'], e['cle_nouvelle']), 'id': e['id']}

    def cle_accepter(self, a: dict) -> dict:
        """Code collé sur ce nœud par son administrateur : la nouvelle clé y est acceptée."""
        d = lire_code(a.get('code'), self.c['cluster'])
        if d['pilote'] == self.c['node']:
            raise Refus('ce code vient de ce nœud : le coller sur les autres machines du cluster')
        if d['pilote'] not in self.autres_noms():
            raise Refus(f'{d["pilote"][:31]} ne fait pas partie de ce cluster')
        # code d'un essai annulé ou déjà fini : la clé resterait posée ici sans que personne ne la mette en service
        req = ordre(d['cle'], d['id'], 'etat', self.c['node'], d['pilote'])
        r = self.cle_demander(d['pilote'], req)
        if not r:
            raise Refus(f'le nœud {d["pilote"]} ne répond pas : recommencer dès qu\'il répond')
        if not reponse_sure(r, d['cle'], req, d['pilote']) or situation(r['releve'], d['id']) not in ('posee', 'active'):
            raise Refus(f'ce code n\'est plus valable : reprendre celui que {d["pilote"]} affiche maintenant')
        self.cle_op('ha.cle_poser', id=d['id'], cle=d['cle'], pilote=d['pilote'])
        self.cle_journal(f'renouvellement de la clé {d["id"]} : code saisi sur ce nœud par {a.get("actor") or "?"}')
        return self.cle_statut_sur(d['id'])

    def cle_statut_sur(self, ident: str) -> dict:
        """Après un geste réussi : un relevé en échec n'est jamais rendu comme un refus."""
        try:
            return self.cle_statut()
        except Exception:
            return {'cluster': self.c['cluster'], 'node': self.c['node'], 'local': {'id': ident}}

    def cle_annuler(self, a: dict) -> dict:
        """Possible tant qu'aucune machine n'a reçu l'ordre de signer avec la nouvelle clé."""
        with self.cle_tour_verrou:
            if not self.cle_ouvert():
                raise Refus('aucun renouvellement de la clé lancé depuis ce nœud')
            if self.cle_p['engage']:
                raise Refus('la nouvelle clé est déjà en service sur au moins une machine : le renouvellement ne '
                            's\'annule plus, il se termine')
            ident = self.cle_p['id']
            for x in self.autres_noms():        # fini là-bas : il ne répond plus qu'à la nouvelle clé
                r = self.cle_demander(x, {'k': 'cle-suivi', 'id': ident}, cle=self.cle_ma_cle(ident).encode()) or {}
                if r.get('suivi') == 'fini' and prouve(r.get('preuve'), self.cle_ma_cle(ident), 'fini', ident, x,
                                                       self.c['node']):
                    raise Refus(f'le renouvellement est déjà fini sur {x} : il se termine ici de lui-même')
            for x in self.cle_p['noeuds']:      # un autre nœud a pu reprendre l'opération pendant que celui-ci était arrêté
                if self.cle_ordonner(x, self.cle_p['id'], 'etat')[1] in ('active', 'confirmee'):
                    raise Refus(f'la nouvelle clé est déjà en service sur {x} : le renouvellement ne s\'annule plus, il '
                                'se termine')
            self.cle_defaire(f'annulé par {a.get("actor") or "?"}')
        return self.cle_statut()

    def cle_defaire(self, motif: str):
        """Clé retirée partout où elle n'est que posée. Une machine muette la retirera d'elle-même (« suivi »), sur une
        preuve faite maintenant : ce nœud oublie la clé juste après."""
        ident = self.cle_p['id']
        cle = self.cle_ma_cle(ident)
        if cle:
            with self.cle_verrou:
                self.cle_p['annule'] = {x: preuve(cle, 'annule', ident, self.c['node'], x) for x in self.autres_noms()}
                if self.aa:         # le témoin ne demande rien de lui-même : ordre gardé et redonné
                    self.cle_p['annule'][TEMOIN] = ordre(cle, ident, 'annuler', self.c['node'], TEMOIN)
                self.cle_sauver()
            for x in self.cle_p['noeuds']:
                self.cle_ordonner(x, ident, 'annuler')
        self.cle_op('ha.cle_annuler', id=ident)
        self.cle_finir('annule', motif)

    def cle_reprendre(self, a: dict) -> dict:
        """Terminer sans une machine définitivement perdue (elle devra rejoindre le cluster avec un nouveau jeton). Tout
        nœud qui a la nouvelle clé peut reprendre la main, même si le pilote d'origine est la machine perdue."""
        exclus = sorted({str(x) for x in a.get('exclure') or []})
        with self.cle_tour_verrou:
            e = lire(ETAT)
            if not e.get('phase'):
                raise Refus('aucun renouvellement de la clé ouvert sur ce nœud')
            if not exclus or any(x not in self.cle_participants() for x in exclus):
                raise Refus('machine à exclure : une des autres machines du cluster')
            vivants = [x for x in exclus if self.cle_vivant(x)]
            if vivants:
                raise Refus(f'{", ".join(vivants)} répond : seule une machine perdue peut être laissée de côté')
            if not self.cle_ouvert() and e.get('pilote') != self.c['node'] and e.get('pilote') not in exclus:
                raise Refus(f'le renouvellement est mené par {e.get("pilote")}, qui n\'est pas exclu : le reprendre là-bas')
            avant = self.cle_p if self.cle_ouvert() else {}
            if e['phase'] != 'active' and avant and not avant.get('engage'):
                # une machine perdue avant d'avoir la nouvelle clé reviendrait sourde aux autres, et pourrait reprendre
                # le service de son côté (deux actifs) : rien n'est encore en service, annuler ne perd rien
                raise Refus('la nouvelle clé n\'est encore en service nulle part : annuler le renouvellement, puis '
                            'remplacer la machine perdue')
            if avant:                               # exclusions cumulées (deux machines perdues l'une après l'autre)
                exclus = sorted(set(exclus) | set(avant.get('exclus') or []))
            with self.cle_verrou:
                # engagé jusqu'à preuve du contraire : le pilote perdu a pu faire activer une machine muette maintenant ;
                # une machine qui attend encore le code prouve l'inverse (cle_tour)
                self.cle_p = self.cle_nouvel_etat(e['id'], str(a.get('actor') or '?'), exclus, True)
                self.cle_sauver()
            self.cle_etape('controle', 'fait', 'repris sans ' + ', '.join(exclus))
        self.cle_journal(f'renouvellement de la clé repris sans {", ".join(exclus)} par {self.cle_p["par"]}')
        return self.cle_statut()

    def cle_finir(self, etat: str, detail: str = ''):
        with self.cle_verrou:
            self.cle_p.update(etat=etat, fin=time.time(), erreur='' if etat == 'fini' else detail, attente='',
                              attente_t=None)
            self.cle_sauver()
        self.cle_vue = None
        self.cle_alerter(False)
        self.cle_journal(f'renouvellement de la clé du cluster : {etat}' + (f' ({detail})' if detail else ''))

    def cle_alerter(self, active: bool, detail: str = ''):
        if active and self.cle_alerte_posee:
            return                          # la levée, elle, est toujours demandée : l'alerte survit au démon
        try:
            self.cle_agent('alerts.signal', {
                'key': 'cle-cluster', 'level': 'warn', 'detail': detail[:4000],
                'title': {'fr': 'Renouvellement de la clé du cluster en attente',
                          'en': 'Cluster key renewal waiting'}} if active else {'key': 'cle-cluster', 'active': False})
            self.cle_alerte_posee = active
        except Exception as e:
            self.cle_journal(f'alerte du renouvellement de la clé : {e}')

    def cle_attendre(self, motif: str) -> bool:
        with self.cle_verrou:
            p = self.cle_p
            if p['attente'] != motif:
                p['attente'], p['attente_t'] = motif, p.get('attente_t') or time.time()
                self.cle_journal(f'renouvellement de la clé : en attente : {motif}')
                self.cle_sauver()
        if time.time() - p['attente_t'] >= ALERTE_APRES:
            self.cle_alerter(True, motif)
        return False

    # ---------------------------------------------------------------- pilote : un tour, d'après l'état observé et prouvé
    def cle_tour(self) -> bool:
        """Un tour du pilote ; vrai quand le renouvellement est terminé (fini ou annulé)."""
        p = self.cle_p
        ident, xs = p['id'], list(p['noeuds'])
        self.cle_releve()                   # clé USB : l'étape précédente de ce nœud y est (lève sinon)
        moi = situation(lire(ETAT), ident)
        if moi == 'confirmee':
            self.cle_etape('confirmation', 'fait')
            self.cle_finir('fini')
            return True
        if moi in ('absent', 'autre'):
            # arrêt entre l'écriture de l'avancement et celle de la clé : aucun code n'a pu être donné
            self.cle_finir('annule', 'interrompu avant de commencer : relancer')
            return True
        if p.get('annule'):                 # arrêt au milieu d'une annulation : décidée, donc terminée
            self.cle_defaire('annulé')
            return True
        rs, sit = {}, {}

        def envoyer(x: str, op: str):
            r, s = self.cle_ordonner(x, ident, op)
            with self.cle_verrou:
                n = p['noeuds'][x]
                n['situation'] = s
                if s in ('muet', 'attente') and r and r.get('error') and not r.get('absent'):
                    n['erreur'] = str(r['error'])[:300]
                else:
                    n.pop('erreur', None)
            sit[x], rs[x] = s, r

        def pousser(op: str, depuis: str, vers: tuple) -> list[str]:
            """Ordonne op à chaque machine en « depuis » ; rend celles qui ne sont pas arrivées dans « vers »."""
            for x in xs:
                if sit[x] == depuis:
                    envoyer(x, op)
            return [x for x in xs if sit[x] not in vers]

        def en_attente(eid: str, reste: list[str]) -> bool:
            noms = ', '.join('le témoin' if x == TEMOIN else x for x in reste)
            err = '; '.join(p['noeuds'][x]['erreur'] for x in reste if p['noeuds'][x].get('erreur'))
            attendus = all(sit[x] == 'attente' for x in reste)
            self.cle_etape(eid, 'encours', noms)
            return self.cle_attendre(f'{noms} : ' + (err or ('code de renouvellement à saisir' if attendus else
                                                             'pas de réponse')))
        for x in xs:
            envoyer(x, 'etat')
        if moi == 'posee':
            # ce nœud ne signe avec la nouvelle clé que si CHACUN a prouvé l'avoir, y compris après une reprise : une
            # machine sans elle ne l'entendrait plus (témoin sourd = service arrêté)
            reste = [x for x in xs if sit[x] not in ('posee', 'active', 'confirmee')]
            engage = not reste or p['engage'] and all(sit[x] != 'attente' for x in reste)
            if engage != p['engage']:
                with self.cle_verrou:
                    p['engage'] = engage        # sur disque avant le premier ordre : plus d'annulation possible
                    self.cle_sauver()
            if reste:
                self.cle_commencer('codes')
                return en_attente('codes', reste)
        self.cle_etape('codes', 'fait')
        self.cle_commencer('activation')
        if moi == 'posee':
            # tous acceptent déjà les deux clés : ce nœud n'attend personne. Attendre une machine muette laisserait
            # deux secrets DRBD différents, donc une réplication qui ne se reconnecte plus après une coupure du lien
            self.cle_op('ha.cle_activer', id=ident)
        reste = pousser('activer', 'posee', ('active', 'confirmee'))
        if not drbd_ok(self.cle_agent('ha.cle_etat', {})):
            self.cle_op('ha.cle_adjust', id=ident)          # aussi pendant l'attente : ressource passée en StandAlone
        if reste:
            return en_attente('activation', reste)
        self.cle_etape('activation', 'fait')
        self.cle_commencer('replication')
        for x in xs:
            if x != TEMOIN and not drbd_ok(rs[x]['releve']):
                envoyer(x, 'adjust')
        en_retard = [x for x in xs if x != TEMOIN and (sit[x] == 'muet' or not drbd_ok(rs[x]['releve']))]
        if not drbd_ok(self.cle_agent('ha.cle_etat', {})):
            en_retard.append(self.c['node'])
        if en_retard:
            self.cle_etape('replication', 'encours', ', '.join(en_retard))
            return self.cle_attendre('nouveau secret pas encore en service dans la réplication : ' + ', '.join(en_retard))
        self.cle_etape('replication', 'fait')
        self.cle_commencer('confirmation')
        reste = pousser('confirmer', 'active', ('confirmee',))
        if reste:
            return en_attente('confirmation', reste)
        self.cle_op('ha.cle_confirmer', id=ident)
        self.cle_etape('confirmation', 'fait')
        self.cle_finir('fini')
        return True

    # ---------------------------------------------------------------- machine laissée au milieu
    def cle_se_rattraper(self) -> bool:
        """Clé posée ou active ici : demande aux autres nœuds où ils en sont. Fini, prouvé par la nouvelle clé : ce nœud
        termine. Annulé, prouvé par qui menait, et clé seulement posée ici : retirée."""
        e = lire(ETAT)
        if not e.get('phase'):
            return False
        cle = e['cle_nouvelle']
        if e.get('pilote') == self.c['node'] and not self.cle_ouvert():
            p = self.cle_p or {}
            if p.get('id') == e['id'] and p.get('etat') in ('annule', 'echec') and e['phase'] == 'posee':
                # annulé, ou annoncé en échec (moteur trop lent), mais la clé est posée ici : retirée
                self.cle_op('ha.cle_annuler', id=e['id'])
                return True
            # avancement perdu : ce nœud est le pilote, il finit (l'état de chaque machine est observé, pas supposé)
            with self.cle_verrou:
                self.cle_p = self.cle_nouvel_etat(e['id'], 'reprise automatique', [], e['phase'] == 'active')
                self.cle_sauver()
            return False
        if self.cle_ouvert() and e['phase'] == 'active':
            return False                    # pilote : son tour suffit
        for x in self.autres_noms():
            req = {'k': 'cle-suivi', 'id': e['id']}
            r = self.cle_demander(x, req, cle=cle.encode())
            if not r and e['phase'] == 'posee':
                r = self.cle_demander(x, req)       # x a annulé et oublié la nouvelle clé ; seule la preuve compte
            if not r or not r.get('ok'):
                continue
            if r.get('suivi') == 'fini' and prouve(r.get('preuve'), cle, 'fini', e['id'], x, self.c['node']):
                self.cle_journal(f'renouvellement de la clé terminé sur {x} : ce nœud termine à son tour')
                if e['phase'] == 'posee':
                    self.cle_op('ha.cle_activer', id=e['id'])
                self.cle_op('ha.cle_confirmer', id=e['id'])
                return True
            if (r.get('suivi') == 'annule' and e['phase'] == 'posee'
                    and prouve(r.get('preuve'), cle, 'annule', e['id'], x, self.c['node'])):
                self.cle_journal(f'renouvellement de la clé annulé sur {x} : nouvelle clé retirée ici')
                self.cle_op('ha.cle_annuler', id=e['id'])
                return True
        return False

    def cle_finir_temoin(self):
        """Renouvellement fini ici ; le témoin, laissé de côté parce qu'il était muet, a pu garder les deux clés : il ne
        sait pas demander (il ne connaît pas l'adresse des nœuds), chaque nœud le fait terminer dès son retour."""
        if not self.aa:
            return
        p = self.cle_p or {}
        if p.get('etat') == 'annule' and TEMOIN in (p.get('annule') or {}):
            # redonné jusqu'au renouvellement suivant : le code annulé a pu être collé là-bas après coup
            self.cle_demander(TEMOIN, p['annule'][TEMOIN])
        e = lire(ETAT)
        ident = (e.get('derniere') or {}).get('id')
        if e.get('phase') or not ident or self.cle_temoin_fait == ident:
            return
        r, s = self.cle_ordonner(TEMOIN, ident, 'etat')
        if s == 'muet':
            # clé seulement posée là-bas : il répond avec l'ancienne, refusée ici ; l'ordre, lui, est prouvé
            r, s = self.cle_ordonner(TEMOIN, ident, 'activer')
        if s == 'posee':
            r, s = self.cle_ordonner(TEMOIN, ident, 'activer')
        if s == 'active':
            r, s = self.cle_ordonner(TEMOIN, ident, 'confirmer')
        if s == 'confirmee':
            self.cle_temoin_fait = ident
        elif s == 'muet':
            self.cle_temoin_t += 9 * SUIVI_TEMOIN       # éteint ou à déclarer de nouveau : un essai toutes les 10 min

    def cle_suivre(self):
        """Fil du démon."""
        while True:
            try:
                self.cle_recharger()
                if self.cle_ouvert():
                    with self.cle_tour_verrou:
                        if self.cle_ouvert():
                            try:
                                self.cle_tour()
                            except Exception as e:      # dit sur la page et par l'alerte, pas seulement au journal
                                self.cle_attendre(f'{self.c["node"]} : {str(e)[:300]}')
                if time.monotonic() - self.cle_suivi_t >= SUIVI:
                    self.cle_suivi_t = time.monotonic()
                    with self.cle_tour_verrou:
                        self.cle_se_rattraper()
                if time.monotonic() - self.cle_temoin_t >= SUIVI_TEMOIN:
                    self.cle_temoin_t = time.monotonic()
                    self.cle_finir_temoin()
            except Exception as e:
                self.cle_journal(f'renouvellement de la clé : {type(e).__name__} : {str(e)[:300]}')
            time.sleep(TOUR)
