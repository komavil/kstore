# SPDX-License-Identifier: AGPL-3.0-or-later
"""Haute disponibilité : quand un nœud se met en passif tout seul, et quelle copie est gardée quand la réplication a été coupée.

Se mettre en passif (Bilans.a_isoler) : le nœud qui sert perd la réplication ET le réseau de stockage (donc aussi quand il est coupé de tout) :
il arrête de servir sans attendre l'accord de l'autre. État gardé sur disque ; encore passif après un redémarrage. Réplication seule coupée :
il continue. L'autre nœud ne prend que si sa copie est à jour ; sinon celui qui a la bonne copie reprend au retour de son réseau de stockage.

Garder une copie (trancher, verdict) : celle du nœud qui a servi les clients. Les deux ont pu servir (machine figée, réseau coupé entre les nœuds
seulement), ou au moindre doute : aucune copie n'est écartée, un seul nœud sert, la réplication reste arrêtée, un administrateur choisit. Même
conduite que Synology High Availability (« split-brain » : attente du choix) et que le mode manuel de DRBD (after-sb disconnect).

Chaque nœud tient, par ressource, le bilan de sa période seul (écritures non répliquées), sur disque et dans ses battements :
  de     : depuis quand il écrit seul ;  a : jusqu'à quand (None : encore) ;
  clients: « oui » (le réseau de stockage répondait), « non » (prouvé, voir suite), « doute » (tout le reste) ;
  seul   : DRBD a des écritures inconnues de l'autre copie (identifiant « bitmap » non nul) ;  kib : leur volume.
"""
from __future__ import annotations

import json
import os
import syslog
import time
from collections.abc import Callable

CAP = 'bilan'
FICHIER = '/var/lib/kstore-ha/service.json'
HORS = ('StandAlone', 'WFConnection', 'Unconnected', 'Timeout', 'BrokenPipe', 'NetworkFailure', 'ProtocolError', 'TearDown', 'Disconnecting')
CONFIRME = 1        # s : réplication et stockage coupés sur deux relevés de suite avant l'arrêt du service
MARGE = 5           # s : au plus, de la coupure à la décision d'arrêt ; s'y ajoute l'arrêt lui-même, mesuré par chaque nœud
ARRET_DEFAUT = 5.0  # s : temps d'arrêt compté tant que l'autre nœud n'en a mesuré aucun
ARRET_BORNES = (2.0, 10.0)      # au-delà, l'arrêt est forcé (kstore/agent/ha.py, ARRET_LIMITE) et l'adresse est déjà rejetée
RETOUR_ST = 5       # s : réseau de stockage revenu et stable avant de servir de nouveau
ATTENTE_MUET = 30   # s : passif isolé, autre nœud toujours muet : délai avant de reprendre (l'autre a eu le temps de prendre)
HORLOGE = 0.5       # s : au-delà, l'heure de la machine a changé depuis le dernier relevé : ses heures ne prouvent plus rien
GEL = 5             # s sans que ce nœud ait tourné (VM suspendue, saut d'horloge) : l'autre a pu prendre
MAUVAIS = ('coupe', 'muet')
MSG_PASSIF = ('{r} : ce nœud a perdu la réplication et le réseau de stockage, il s\'est mis en passif ; il reprendra ou se resynchronisera au retour '
              'du réseau. Vérifier ses câbles, ses cartes et le switch')
MSG_COPIES = ('{r} : les deux nœuds ont pu recevoir des écritures pendant la coupure ; aucune copie n\'est écartée, la réplication est arrêtée. '
              'Choisir la copie à garder')


def suite(b: dict | None, t: float, st: str, st_vu: float, st_mesure: float, preuve: bool = False, relie: float = 0.0) -> dict:
    """Bilan d'un nœud qui sert avec la réplication coupée, au tour t (pur). st : son réseau de stockage maintenant ; st_vu : dernier battement
    reçu par ce réseau ; st_mesure : heure de la dernière interrogation des voisins ; relie : dernière fois que la réplication a été vue en état.

    preuve : aucune écriture faite seul n'a pu être confirmée à un client (preuve_de). Sans elle, jamais « non » : entre la perte de la
    réplication et celle du stockage, même d'une seconde, des clients ont pu recevoir la confirmation d'écritures que l'autre copie n'a pas."""
    if b is None or b.get('a'):                 # nouvelle période ; une période d'avant non résolue compte toujours
        b = {'de': (b or {}).get('de') or t, 'du': t, 'a': None, 'clients': (b or {}).get('clients') or '?'}
    c, du = b['clients'], b.get('du') or b['de']
    depuis = min(du, relie or du)
    if not preuve and (st_vu > depuis or (st == 'ok' and st_mesure > depuis)):
        c = 'oui'
    elif c in ('?', 'non'):
        c = 'non' if preuve else 'doute'
    return dict(b, clients=c)


def annonce(b: dict | None, drbd: dict) -> dict:
    """Bilan envoyé à l'autre nœud. Sans période notée (arrêt brutal juste après la coupure) : « doute » s'il a écrit seul."""
    b = b or {}
    c = b.get('clients') or '?'
    return {'de': b.get('de'), 'a': b.get('a'), 'clients': 'doute' if c == '?' else c, 'seul': bool(drbd.get('seul')), 'kib': drbd.get('oos_kib')}


def trancher(moi: dict, lui: dict) -> str:
    """Copie à garder, vue de ce nœud (pur, symétrique) : « ici », « lui », « choix », ou « » (rien n'a divergé)."""
    a, b = bool(moi.get('seul')), bool(lui.get('seul'))
    if not a and not b:
        return ''
    if a != b:
        return 'ici' if a else 'lui'
    x, y = moi.get('clients'), lui.get('clients')
    if x == 'non' and y == 'non' and moi.get('de') and lui.get('de') and moi['de'] != lui['de']:
        return 'ici' if moi['de'] > lui['de'] else 'lui'        # aucun client servi seul, ni ici ni là : la dernière à avoir servi
    if x == 'non' and y != 'non':
        return 'lui'
    if y == 'non' and x != 'non':
        return 'ici'
    return 'choix'


def prise(arret) -> float:
    """Silence (s) avant de prendre la suite d'un nœud muet : il a eu le temps de décider son arrêt puis de le finir (pur)."""
    a = float(arret) if isinstance(arret, (int, float)) and arret > 0 else ARRET_DEFAUT
    return MARGE + min(max(a, ARRET_BORNES[0]), ARRET_BORNES[1])


def bloque(b: dict | None) -> bool:
    """L'autre nœud a peut-être des écritures de clients que cette copie n'a pas : ne pas prendre d'office (pur)."""
    return bool(b and b.get('seul') and b.get('clients') != 'non')


def garde_le_service(moi: tuple, lui: tuple) -> bool:
    """Deux nœuds actifs, aucune copie écartée : lequel continue de servir (pur, un seul des deux répond vrai). (stockage en état, heure de
    prise du service, nom) : le dernier à avoir pris a l'adresse du cluster aux yeux des clients."""
    return moi > lui


def verdict(moi: dict, lui: dict) -> str:
    """Geste de ce nœud, l'autre étant joignable et la réplication coupée (pur). moi, lui : {'actif', 'bilan', 'rang' (garde_le_service)}.
      attendre  l'autre nœud doit d'abord rendre la main ;      relier    réplication reprise, copie d'ici gardée ;
      ecarter   rend la main et prend la copie de l'autre ;     suspendre deux copies à départager : choix d'un administrateur."""
    v = trancher(moi['bilan'], lui['bilan'])
    if v == 'choix':
        return 'suspendre'
    if moi['actif'] and lui['actif']:
        if v == '':
            return 'attendre' if garde_le_service(moi['rang'], lui['rang']) else 'ecarter'
        return 'attendre' if v == 'ici' else 'ecarter'
    if lui['actif'] and moi['bilan'].get('clients') == 'non':
        return 'ecarter'                                     # rien reçu d'un client ici, l'autre sert
    if moi['actif'] and lui['bilan'].get('clients') == 'non':
        return 'relier'
    if moi['actif']:
        return 'suspendre' if v == 'lui' else 'relier'       # l'autre, arrêté, a des écritures que la copie servie ici n'a pas
    if lui['actif']:
        return 'suspendre' if v == 'ici' else 'ecarter'
    return 'ecarter' if v == 'lui' else 'relier'


def regles_copies(e: dict, d: dict) -> dict:
    """Actif / actif et 3 nœuds : les mêmes règles, ressource par ressource, après les autres (pur). e : copies {r: verdict ou None}, choix
    [r en attente d'un administrateur], isoles [r], st_stable, lui_bloque {r: bool}, lui_prend [r]."""
    copies, isoles = e.get('copies') or {}, e.get('isoles') or []
    acts, alertes = [], [d['alerte']] if d['alerte'] else []
    for op, r, motif in d['actions']:
        hors = e['moi'][r].get('cs') in HORS
        if op in ('rejoin', 'reconnect') and (copies.get(r) or r in (e.get('choix') or [])):
            continue
        if op.startswith('promote') and not e.get('pair_coupe'):
            if r in (e.get('choix') or []) or (e['pair_vivant'] and hors and ((e.get('lui_bloque') or {}).get(r) or r in (e.get('lui_prend') or []))):
                continue
            if hors and (e.get('st_ici') in MAUVAIS or (r in isoles and not e.get('st_stable'))):
                alertes.append(MSG_PASSIF.format(r=r))
                continue
        acts.append((op, r, motif))
    for r in e['ressources']:
        v = copies.get(r)
        if r in (e.get('choix') or []):
            alertes.append(MSG_COPIES.format(r=r))
        elif v == 'suspendre':
            alertes.append(MSG_COPIES.format(r=r))
            acts = [('departager', r, MSG_COPIES.format(r=r)), *[a for a in acts if a[1] != r]]
        elif v == 'ecarter':
            acts = [('resolve', r, f'{r} servie par {e["peer"]} pendant la coupure : la copie de ce nœud est refaite depuis la sienne'),
                    *[a for a in acts if a[1] != r]]
        elif v == 'relier' and e['moi'][r].get('cs') == 'StandAlone' and not e['maint']:
            acts = [('reconnect', r, f'réplication de {r} reprise, copie de ce nœud gardée'), *[a for a in acts if a[1] != r]]
        elif v == 'attendre':
            alertes.append(f'{r} servie des deux côtés après une coupure : {e["peer"]} rend la main')
            acts = [a for a in acts if a[1] != r]
    return dict(d, actions=acts, alerte=' ; '.join(dict.fromkeys(alertes)))


class Bilans:
    """Tenue par le démon (repris par had.Demon). bilans : ressource → bilan."""
    bilans: dict = {}
    bilans_ecrits = ('', 0.0)
    iso: dict = {}                  # ressource → depuis quand réplication et stockage sont coupés tous les deux
    relies: dict = {}               # ressource → (heure, horloge monotone) de la dernière fois que la réplication a été vue en état
    preuves: dict = {}              # ressource → porteuse du stockage déjà absente à ce moment-là : son compteur de changements, sinon None
    st_sain = 0.0                   # depuis quand le réseau de stockage n'est plus coupé
    figee: dict = {}                # machine figée puis réveillée : {'t', 'res'} à vérifier avant de servir de nouveau
    prend: tuple[str, ...] = ()     # ressources que ce nœud est en train de prendre (annoncé)
    en_cours: bool
    c: dict
    local: dict
    st_mesure: float
    st_pair: dict
    action: Callable
    muet: Callable
    aa: bool

    def partenaire_de(self, r: str) -> str:
        return self.c['peer']

    def voix(self, r: str, depuis: float) -> bool:
        """Actif / actif et 3 nœuds : les écritures sont gelées à la coupure (kstore.fence) et ne reprennent, acquittées, que si l'autre nœud ou
        le témoin a répondu depuis."""
        return True

    def acquitte(self, r: str, relie: float) -> bool:
        """Des écritures faites seul ont pu être confirmées à des clients depuis la coupure : voix, ou autre nœud noté en maintenance coupée
        (kstore.fence rend alors les écritures sans attendre personne). Machine figée puis réveillée : l'adresse est retirée, aucune."""
        return r not in (self.figee.get('res') or ()) and (self.partenaire_de(r) in ((self.local or {}).get('pairs_coupes') or []) or self.voix(r, relie))

    # ------------------------------------------------------------------ preuve qu'aucun client n'a été servi seul
    def porteuse_st(self) -> tuple[bool, int] | None:
        """(porteuse présente, compteur de ses changements tenu par le noyau) de la carte de stockage ; illisible : None."""
        try:
            d = f'/sys/class/net/{self.c["iface"]}'
            with open(f'{d}/carrier_changes') as fh:
                n = int(fh.read())
            with open(f'{d}/carrier') as fh:
                return fh.read().strip() != '0', n
        except (OSError, ValueError, KeyError):
            return None

    def connexions(self) -> dict[str, str]:
        """État de la réplication de chaque ressource, lu à l'instant dans /proc/drbd."""
        from . import had
        return {r: d['cs'] for r, d in had.drbd_brut().items() if d.get('cs')}

    def relever_liaisons(self):
        """Deux fois par seconde : la porteuse du stockage, PUIS la réplication. Porteuse absente alors que la réplication est encore en état :
        tout ce qui suivra sera écrit sans client, tant que le compteur du noyau ne bouge pas. Heures relevées avant la lecture."""
        t, m, avant = time.time(), time.monotonic(), self.porteuse_st()
        for r, cs in self.connexions().items():
            if cs not in HORS:
                self.relies = {**self.relies, r: (t, m)}
                self.preuves = {**self.preuves, r: avant[1] if avant and not avant[0] else None}

    def relie_a(self, r: str) -> float:
        """Heure où la réplication de r a été vue en état pour la dernière fois ; 0 : inconnue, ou heure de la machine changée depuis."""
        v = self.relies.get(r)
        return v[0] if v and abs((time.time() - v[0]) - (time.monotonic() - v[1])) <= HORLOGE else 0.0

    def porteuse_absente_depuis_la_coupure(self, r: str, b: dict | None) -> int | None:
        """Compteur de la porteuse si elle manquait déjà avant la perte de la réplication et n'est pas revenue depuis. Gardé dans le bilan :
        un redémarrage du démon ne perd pas la preuve, celui de la machine la perd (la période est alors close)."""
        p, n = self.porteuse_st(), self.preuves.get(r)
        if n is None and b and not b.get('a'):
            n = b.get('n')
        return n if p and not p[0] and n is not None and p[1] == n else None

    # ------------------------------------------------------------------ bilan
    def lire_bilans(self):
        try:
            with open(FICHIER) as fh:
                d = json.load(fh)
            self.bilans = {r: b for r, b in d.items() if r in ('kha', 'khb', 'khc') and isinstance(b, dict) and isinstance(b.get('de'), (int, float))}
        except (OSError, ValueError, AttributeError):
            self.bilans = {}

    def garder_bilans(self):
        """Écrit dès qu'un bilan change, et toutes les 10 s pendant une période seul (heure de fin en cas d'arrêt brutal)."""
        txt = json.dumps({r: {k: v for k, v in b.items() if k != 'vu'} for r, b in self.bilans.items()}, sort_keys=True)
        t = time.time()
        if txt == self.bilans_ecrits[0] and (not self.bilans or t - self.bilans_ecrits[1] < 10):
            return
        self.bilans_ecrits = (txt, t)
        self._poser_bilans(json.dumps(self.bilans))

    def _poser_bilans(self, txt: str):
        try:
            with open(FICHIER + '.tmp', 'w') as fh:
                fh.write(txt)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(FICHIER + '.tmp', FICHIER)
        except OSError:
            pass

    def vues_res(self) -> dict:
        l = self.local or {}
        return l['ressources'] if l.get('ressources') else {'kha': l} if l else {}

    def suivre_bilans(self):
        self.relever_liaisons()
        t, neuf, st = time.time(), dict(self.bilans), self.etat_stockage()
        self.st_sain = 0.0 if st in (*MAUVAIS, 'mesure') else self.st_sain or t
        for r, x in self.vues_res().items():
            d = x.get('drbd') or {}
            b = neuf.get(r)
            if d.get('cs') and d['cs'] not in HORS:
                neuf.pop(r, None)                      # copies reliées : plus rien à départager
            elif x.get('role') == 'active' and d.get('cs') in HORS:
                relie, n = self.relie_a(r), self.porteuse_absente_depuis_la_coupure(r, b)
                servi = self.acquitte(r, relie)
                vu = self.chemins_de(self.partenaire_de(r)).get('st', 0.0)
                neuf[r] = dict(suite(b, t, st if servi else 'coupe', vu if servi else 0.0, self.st_mesure, n is not None or not servi, relie), vu=t, n=n)
            elif b and not b.get('a'):
                # porteuse revenue, ou écritures reprises, entre le dernier tour et l'arrêt du service : la preuve ne tient plus
                p, n = self.porteuse_st(), b.get('n')
                perdue = b.get('clients') == 'non' and ((not p or p[1] != n) if n is not None else self.acquitte(r, self.relie_a(r)))
                neuf[r] = dict(b, a=b.get('vu') or t, clients='doute' if perdue else b.get('clients'))
        self.bilans = neuf
        self.garder_bilans()

    def annonce_bilans(self) -> dict:
        l = self.local or {}
        return {'bil': {r: annonce(self.bilans.get(r), x.get('drbd') or {}) for r, x in self.vues_res().items()},
                'choix': sorted(l.get('sb') or {}), 'isoles': sorted(l.get('isoles') or {}), 'prend': list(self.prend), 'arret': l.get('arret_s')}

    # ------------------------------------------------------------------ passif tout seul
    def a_isoler(self) -> list[str]:
        """Ressources servies ici alors que la réplication et le réseau de stockage sont coupés tous les deux."""
        l, t, st, out = self.local, time.time(), self.etat_stockage(), []
        for r, x in self.vues_res().items():
            if x.get('role') == 'active' and (x.get('drbd') or {}).get('cs') in HORS and st in MAUVAIS and not l.get('maintenance') \
                    and self.partenaire_de(r) not in (l.get('pairs_coupes') or []):
                self.iso = {r: t, **self.iso}
                if t - self.iso[r] >= CONFIRME:
                    out.append(r)
            elif r in self.iso:
                self.iso = {k: v for k, v in self.iso.items() if k != r}
        return out

    def ranger(self):
        """Réplication de nouveau en état : notes de la coupure effacées ; un nœud qui s'est mis en passif attend que l'autre serve."""
        from . import had
        l = self.local
        for r, x in self.vues_res().items():
            cs, iso = (x.get('drbd') or {}).get('cs'), r in (l.get('isoles') or {})
            if cs and cs not in HORS and ((iso and self.role_de(self.partenaire_de(r), r) == 'active') or
                                          (not iso and (r in (l.get('sb') or {}) or r in (l.get('tenir') or [])))):
                self.local = had.agent('ha.revenu', {'res': r}, timeout=30)

    def isoler(self, r: str, motif: str):
        """Adresse rejetée tout de suite, hors de tout verrou ; puis arrêt complet (partages, volumes, DRBD secondaire)."""
        from . import had
        had.agent('ha.suspendre', {'res': r}, timeout=30)
        self.action('ha.isoler', {'res': r}, motif)

    def isoler_si_coupe(self) -> bool:
        rs = self.a_isoler()
        for r in rs:
            self.isoler(r, f'réplication et réseau de stockage coupés : ce nœud passe en passif ({r})')
        return bool(rs)

    def st_stable(self) -> bool:
        return bool(self.st_sain) and time.time() - self.st_sain >= RETOUR_ST

    # ------------------------------------------------------------------ machine figée puis réveillée
    def veiller_gel(self):
        """Fil à part : pause de VM, machine figée, saut d'horloge. L'autre nœud a pu prendre la suite entre-temps."""
        avant = horloges()
        while True:
            time.sleep(0.5)
            self.relever_liaisons()
            ici = horloges()
            if saut(avant, ici):
                self.reveil()
            avant = horloges()

    def reveil(self):
        from . import had
        t = time.time()
        for x in self.autres_noms():                    # rien de ce qui a été entendu avant ne compte
            self.poser_chemins(x, dict.fromkeys(self.chemins_de(x), 0.0))
        self.oublier_temoin()
        if self.en_cours or not self.local:
            return
        rs = [r for r, x in self.vues_res().items() if x.get('role') == 'active' and self.partenaire_de(r) not in (self.local.get('pairs_coupes') or [])]
        had.journal('machine figée ou horloge changée : ' + (f'{", ".join(rs)} suspendue le temps de vérifier l\'autre nœud' if rs else 'autre nœud à revoir'),
                    syslog.LOG_WARNING)
        self.figee = {'t': t, 'res': tuple(rs)} if rs else {}
        for r in rs:
            try:
                hors = (had.agent('ha.suspendre', {'res': r}, timeout=30) or {}).get('hors')
            except Exception as e:  # noqa: BLE001 - moteur muet : l'état reste à vérifier
                had.journal(f'suspension de {r} : {e}', syslog.LOG_ERR)
                hors = True
            if hors:            # réplication déjà coupée : une écriture a pu être acquittée avant la suspension
                b = self.bilans.get(r) or {'de': t, 'du': t, 'a': None}
                self.bilans = {**self.bilans, r: dict(b, clients='oui' if b.get('clients') == 'oui' else 'doute')}

    def oublier_temoin(self):
        pass

    def majorite(self, r: str) -> bool:
        return True

    def verifier_reveil(self):
        """L'autre nœud est revu avant de servir de nouveau ; muet, l'adresse du cluster ne doit répondre nulle part ailleurs."""
        from . import had
        if not self.figee:
            return
        t, reste = time.time(), []
        for r in self.figee['res']:
            x, p = self.vues_res().get(r) or {}, self.partenaire_de(r)
            if x.get('role') != 'active':
                continue
            if self.vivant_de(p):
                if self.role_de(p, r) == 'active':
                    reste.append(r)                     # deux actifs : verdict() départage, l'adresse reste retirée ici
                    continue
            elif t - self.figee['t'] < self.muet() or (self.etat_stockage() == 'mesure' and t - self.figee['t'] < self.muet() + 8):
                reste.append(r)
                continue
            elif self.etat_stockage() in MAUVAIS or not self.majorite(r) or had.agent('ha.adresse_servie', {'res': r}, timeout=20).get('servie'):
                self.isoler(r, f'machine réveillée, {p} muet : {r} n\'est pas reprise sans l\'avoir revu')
                continue
            had.journal(f'{r} : {p} vérifié, service repris')
            had.agent('ha.rendre_adresse', {'res': r}, timeout=60)
        self.figee = {'t': self.figee['t'], 'res': tuple(reste)} if reste else {}

    # ------------------------------------------------------------------ départage
    def role_de(self, p: str, r: str) -> str | None:
        h = self.hb_de(p) or {}
        return ((h['res'].get(r) or {}) if h.get('res') else h).get('role')

    def bilan_de(self, p: str, r: str) -> dict | None:
        """Bilan annoncé par l'autre nœud ; version d'avant : il a pu servir s'il est actif."""
        h = self.hb_de(p) or {}
        if CAP not in (h.get('caps') or []):
            return {'seul': self.role_de(p, r) == 'active', 'clients': 'doute'}
        b = (h.get('bil') or {}).get(r)
        return b if isinstance(b, dict) else None

    def verdict_de(self, r: str) -> tuple[str, bool] | None:
        """(geste, ce nœud garde le service). None : rien à départager (réplication en état, simple attente de reconnexion, autre nœud muet)."""
        l, p = self.local, self.partenaire_de(r)
        h, x = self.hb_de(p) or {}, self.vues_res().get(r) or {}
        cs, lb = (x.get('drbd') or {}).get('cs'), self.bilan_de(p, r)
        actif, lui = x.get('role') == 'active', self.role_de(p, r) == 'active'
        if lb is None or not self.vivant_de(p) or cs not in HORS or not (cs == 'StandAlone' or (actif and lui) or r in (h.get('choix') or [])) \
                or l.get('coupe_repl') or h.get('crepl'):
            return None
        hx = ((h.get('res') or {}).get(r) or {}) if h.get('res') else h
        if CAP in (h.get('caps') or []):
            moi_r = (self.etat_stockage() not in MAUVAIS, int(x.get('since') or 0), self.c['node'])
            lui_r = (h.get('st') not in MAUVAIS, int(hx.get('since') or 0), p)
        else:                       # version d'avant : elle applique sa règle (promu d'office, génération, nom), suivie ici pour n'en garder qu'un
            moi_r = (not x.get('auto'), int(x.get('gen') or 0), self.c['node'] < p)
            lui_r = (not hx.get('auto'), int(hx.get('gen') or 0), p < self.c['node'])
        if r in self.entiers(p):        # un des deux est revenu à un ancien état de ses disques : rien ne dit ce qui diffère
            return 'suspendre', garde_le_service(moi_r, lui_r) if actif and lui else actif
        v = verdict({'actif': actif, 'bilan': annonce(self.bilans.get(r), x.get('drbd') or {}), 'rang': moi_r}, {'actif': lui, 'bilan': lb, 'rang': lui_r})
        if v == 'relier' and not actif and r in (l.get('isoles') or {}) and not self.st_stable():
            return None                 # l'autre nœud peut encore prendre : cette copie reste retenue jusqu'au retour du stockage
        return v, garde_le_service(moi_r, lui_r) if actif and lui else actif

    def entiers(self, p: str) -> set:
        """Ressources dont la copie écartée doit être refaite en entier (kstore/recul.py), vues d'ici ou de p."""
        return {*((self.local or {}).get('entier') or []), *((self.hb_de(p) or {}).get('entier') or [])}

    def copies(self, r: str) -> dict:
        """Ce que l'administrateur voit pour choisir : période et volume écrit de chaque côté."""
        p, x = self.partenaire_de(r), self.vues_res().get(r) or {}
        ici, lui = annonce(self.bilans.get(r), x.get('drbd') or {}), self.bilan_de(p, r) or {}
        return {n: {k: b.get(k) for k in ('de', 'a', 'clients', 'kib')} for n, b in ((self.c['node'], ici), (p, lui))}

    def suspendre_copies(self, r: str, servir: bool):
        from . import had
        had.journal(MSG_COPIES.format(r=r), syslog.LOG_ERR)
        self.action('ha.departager', {'res': r, 'copies': self.copies(r), 't': int(time.time()), 'servir': servir}, f'{r} : aucune copie écartée, '
                    + ('ce nœud garde le service' if servir else 'ce nœud ne sert plus'))

    def champs_copies(self, p: str, rs) -> dict:
        h, v = self.hb_de(p) or {}, {r: self.verdict_de(r) for r in rs}
        return {'copies': {r: x[0] if x else None for r, x in v.items()}, 'choix': [r for r in self.local.get('sb') or {} if r in rs],
                'isoles': list(self.local.get('isoles') or {}), 'st_stable': self.st_stable(), 'lui_prend': h.get('prend') or [],
                'lui_bloque': {r: bloque(self.bilan_de(p, r)) and CAP in (h.get('caps') or []) for r in rs}}

    # ------------------------------------------------------------------ choix d'un administrateur
    def choisir_copie(self, r: str, noeud: str) -> dict:
        """Copie de r à garder : l'autre est écartée d'abord, puis la réplication reprend. Rejouable."""
        moi, p = self.c['node'], self.partenaire_de(r) if r in self.vues_res() else ''
        if r not in self.vues_res() or noeud not in (moi, p):
            raise ValueError('ressource ou nœud inconnu')
        if r not in (self.local.get('sb') or {}):
            raise ValueError(f'aucun choix de copie en attente pour {r}')
        if not self.vivant_de(p):
            raise ValueError(f'{p} ne répond pas : les deux nœuds doivent être joignables')

        entier = r in self.entiers(p)

        def lui():
            m = self.requete(p, {'k': 'copie', 'res': r, 'garder': noeud == p, 'entier': entier}, timeout=300)
            if not (m or {}).get('ok'):
                raise ValueError(f'{p} : ' + str((m or {}).get('error') or 'pas de réponse'))

        def ici():
            self.action('ha.garder_copie', {'res': r, 'garder': noeud == moi, 'entier': entier}, f'{r} : copie de {noeud} gardée, choix d\'un administrateur')
        for f in ((lui, ici) if noeud == moi else (ici, lui)):
            f()
        return self.local

    def copie_recue(self, m: dict) -> dict:
        r = str(m.get('res') or '')
        if r not in self.vues_res() or self.partenaire_de(r) != m.get('_n'):
            raise ValueError('ressource inconnue')
        self.action('ha.garder_copie', {'res': r, 'garder': bool(m.get('garder')), 'entier': bool(m.get('entier')) or r in self.entiers(m['_n'])}, f'{r} : choix d\'un administrateur fait sur {m["_n"]}')
        return {'ok': True}


def horloges() -> tuple[float, float, float]:
    return time.monotonic(), time.clock_gettime(time.CLOCK_BOOTTIME), time.time()


def saut(avant: tuple, ici: tuple) -> bool:
    """La machine n'a pas tourné, ou son heure a changé, entre deux relevés espacés d'une demi-seconde (pur)."""
    d = [y - x for x, y in zip(avant, ici)]
    return max(d) > GEL or min(d) < -GEL
