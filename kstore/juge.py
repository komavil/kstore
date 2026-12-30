# SPDX-License-Identifier: AGPL-3.0-or-later
"""Haute disponibilité : chaque réseau juge son propre rôle.

- Stockage : dit si le nœud qui sert rend le service. Coupé du seul côté de ce nœud : bascule coordonnée, il rend la main (services,
  adresse, volumes, DRBD secondaire), puis l'autre prend. Jamais deux nœuds à la fois.
- Réplication : dit si la copie est à jour. Coupée seule : pas de bascule, la copie est marquée en retard et ne peut plus servir d'office.
- Management : coupé seul, une alerte.
- Réplication et stockage coupés, donc aussi coupé de tout : le nœud qui sert se met en passif (kstore/bilan.py).
- Muet partout : prise automatique, sauf par un nœud lui-même coupé du réseau de stockage.

Quel côté est en panne : porteuse de la carte, puis réponse ARP des machines déjà vues sur ce réseau (clients, passerelle), l'autre nœud du
cluster jamais compté. Même ordre que l'agent ocf:heartbeat:ethmonitor de Pacemaker (lien, puis arping des voisins connus). Son compteur de
trames reçues n'est pas repris : un switch isolé continue d'en émettre. Aucune preuve d'un côté ou de l'autre : pas de bascule.

Règles pures (juger, permise, regles_stockage) et relevés du démon (Juge, repris par had.Demon)."""
from __future__ import annotations

import json
import os
import socket
import syslog
import time
from collections.abc import Callable

FICHIER = '/var/lib/kstore-ha/stockage.json'      # voisins connus et bascules de la dernière heure
CAP = 'juge'
SILENCE = 2.5       # s sans battement par le stockage : les voisins sont interrogés
STABLE = 3          # s : jugement inchangé avant d'agir
PAUSE = 120         # s entre deux bascules pour cause de stockage d'une même ressource
HEURE = 3600
MAXI = 3            # bascules de ce genre par ressource et par heure
RETOUR = 300        # s après une telle bascule avant le retour au nœud préféré (actif / actif, 3 nœuds)
VOISINS = 32
DOUTE = 8           # s : réplication coupée sans entendre l'autre nœud par le stockage, avant de marquer la copie d'ici en retard
MAUVAIS = ('coupe', 'muet')


def etat(porteuse: bool | None, pair_vu: bool, repond: bool | None) -> str:
    """Réseau de stockage vu d'un nœud (pur). repond : un voisin connu a répondu ; None : aucun voisin connu."""
    if porteuse is False:
        return 'coupe'
    if pair_vu or repond:
        return 'ok'
    return 'muet' if repond is False else 'indecis'


def juger(sert: str | None, autre: str | None, vu: bool, vip: bool | None, chemin: bool = True) -> str:
    """Le nœud qui sert et l'autre ne s'entendent plus par le stockage (pur). '' : rien à dire ; « bascule » ; « passif » : l'autre est
    coupé ; « deux » ; « indecis ». vip : l'adresse du cluster répond encore à l'autre nœud."""
    if sert in (None, 'mesure') or autre in (None, 'mesure') or vu:
        return ''
    if not chemin:                  # pas d'adresse de stockage propre à chaque nœud : seule la porteuse parle, jamais de bascule
        return 'deux' if sert == autre == 'coupe' else 'indecis' if sert == 'coupe' else 'passif' if autre == 'coupe' else ''
    if vip:
        return ''                   # le service est rendu : seul le chemin de surveillance est coupé (déjà signalé)
    if sert in MAUVAIS:
        return 'bascule' if autre == 'ok' else 'deux' if autre in MAUVAIS else 'indecis'
    return 'passif' if autre in MAUVAIS and sert == 'ok' else 'indecis'


def permise(quand: list[float], maintenant: float) -> bool:
    """Encore une bascule pour cause de stockage ? (pur)"""
    r = [t for t in quand if 0 <= maintenant - t < HEURE]
    return len(r) < MAXI and not any(maintenant - t < PAUSE for t in r)


def retour_permis(quand: list[float], maintenant: float) -> bool:
    r = [t for t in quand if 0 <= maintenant - t < HEURE]
    return len(r) < MAXI and not any(maintenant - t < RETOUR for t in r)


def copie_en_retard(role, disque, cs, pair_vivant: bool, pair_role, pair_cs) -> bool:
    """La réplication est coupée et l'autre nœud, vivant, continue d'écrire : la copie d'ici n'est plus à jour (pur). L'état DRBD de l'autre
    nœud vient de lui : s'il était mort sans avoir vu la coupure, il n'aurait rien écrit seul."""
    hors = lambda c: c in ('StandAlone', 'WFConnection', 'Unconnected', 'Timeout', 'BrokenPipe', 'NetworkFailure', 'ProtocolError', 'TearDown',  # noqa: E731
                           'Disconnecting')
    return role != 'active' and disque in ('UpToDate', 'Consistent') and pair_vivant and pair_role == 'active' and hors(cs) and hors(pair_cs)


def regles_stockage(e: dict, d: dict) -> dict:
    """Actif / actif et 3 nœuds : même jugement, ressource par ressource, après les règles de majorité (pur). e : st_ici, st_pair, st_v,
    st_permise {r: bool}, st_retour {r: bool}, st_recent {r: bool}."""
    ici, lui, moi = e.get('st_ici'), e.get('st_pair'), e['moi']
    pres = e['pair'].get('res') or {}
    acts, alerte = [], d['alerte']
    for op, r, motif in d['actions']:
        if op in ('promote_auto', 'promote_force') and ici in MAUVAIS and not e.get('pair_coupe'):
            alerte = 'ce nœud est coupé du réseau de stockage : il ne prend pas ' + r
            continue
        if op == 'promote' and ici in MAUVAIS and lui == 'ok' and e['pair_vivant'] and not e['pair'].get('maint') and \
                (pres.get(r) or {}).get('disk') == 'UpToDate' and r not in (e['pair'].get('echecs') or []) and (e.get('st_recent') or {}).get(r):
            continue                # rendue à l'instant : l'autre nœud, qui a le réseau de stockage, la prend
        acts.append((op, r, motif))
    deja = {r for _, r, _ in acts}
    for r in e['ressources']:
        m, p = moi[r], pres.get(r) or {}
        if e.get('st_v') != 'bascule' or m.get('role') != 'active' or r in deja or e['maint'] or not e['pair_vivant']:
            continue
        pret = (p.get('role') == 'passive' and not p.get('inc') and p.get('disk') == 'UpToDate' and m.get('cs') == 'Connected' and not e['pair'].get('maint')
                and r not in (e['pair'].get('echecs') or []) and (r != 'kha' or e['pair'].get('hash') == e.get('hash')))
        if pret and (e.get('st_permise') or {}).get(r):
            acts.append(('ceder', r, f'ce nœud est coupé du réseau de stockage, {e["peer"]} y est : {r} lui est rendue'))
    return dict(d, actions=acts, alerte=alerte)


class Juge:
    """Relevés et jugement du démon. Valeurs de classe : état avant la première mesure."""
    c: dict
    local: dict
    st_ici: str
    st_pair: dict[str, str]
    st_etat = 'mesure'
    st_mesure = 0.0                         # heure de début de la dernière interrogation des voisins
    st_repond: bool | None = None
    st_voisins: tuple[str, ...] = ()
    st_ports: tuple[int, ...] = ()
    st_vip: dict[str, bool | None] = {}     # autre nœud → son adresse du cluster répond d'ici par le stockage
    st_bascules: dict[str, list[float]] = {}
    st_verdicts: dict[str, tuple[str, float]] = {}
    st_blocage = ''
    st_relu = 0.0
    retards: dict = {}
    verdicts: dict[str, str] = {}
    chemins_de: Callable[[str], dict]
    autres_noms: Callable[[], list[str]]
    hb_de: Callable[[str], dict]
    vivant_de: Callable[[str], bool]
    action: Callable

    # ------------------------------------------------------------------ mémoire
    def lire_juge(self):
        try:
            with open(FICHIER) as fh:
                d = json.load(fh)
            self.st_voisins = tuple(str(x) for x in d.get('voisins') or [])[:VOISINS]
            self.fusion_bascules(d.get('bascules'))
        except (OSError, ValueError, AttributeError):
            pass

    def _garder(self):
        try:
            with open(FICHIER + '.tmp', 'w') as fh:
                json.dump({'voisins': list(self.st_voisins), 'bascules': self.st_bascules}, fh)
            os.replace(FICHIER + '.tmp', FICHIER)
        except OSError:
            pass

    def fusion_bascules(self, d):
        """Bascules connues d'un autre nœud ou du disque : le nombre est borné pour le cluster, pas pour chaque nœud."""
        t = time.time()
        if not isinstance(d, dict):
            return
        neuf = dict(self.st_bascules)
        for r, v in d.items():
            if r in ('kha', 'khb', 'khc') and isinstance(v, list):
                bons = {round(float(x), 1) for x in v[:50] if isinstance(x, (int, float)) and -5 <= t - x < HEURE}
                neuf[r] = sorted(bons | {x for x in neuf.get(r, []) if t - x < HEURE})[-10:]
        if neuf != self.st_bascules:
            self.st_bascules = neuf

    def noter_bascule(self, r: str):
        self.st_bascules = {**self.st_bascules, r: [*self.st_bascules.get(r, []), round(time.time(), 1)]}
        self._garder()

    # ------------------------------------------------------------------ relevé
    def _vu_st(self, delai: float) -> bool:
        return any(time.time() - self.chemins_de(x).get('st', 0.0) < delai for x in self.autres_noms())

    def candidats(self) -> list[str]:
        """Machines du réseau de stockage à interroger : clients annoncés par l'actif, voisins des autres nœuds, voisins d'ici ; jamais un
        nœud ni une adresse du cluster."""
        out = []
        for x in self.autres_noms():
            p = self.hb_de(x) or {}
            for l in (p.get('conns') or [], *((v or {}).get('conns') or [] for v in (p.get('res') or {}).values())):
                out += [str(y[0]) for y in l if isinstance(y, (list, tuple)) and y]
            out += [str(y) for y in p.get('vois') or []]
        out += self.st_voisins
        non = {self.st_ici.split('/')[0], *self.st_pair.values(), *self.adresses_cluster().values()}
        return [x for x in dict.fromkeys(out) if x and x not in non][:VOISINS]

    def adresses_cluster(self) -> dict[str, str]:
        c = self.c
        d = dict(c['vips']) if c.get('vips') else {'kha': c.get('vip'), **({'khb': c['vip_b']} if c.get('vip_b') else {})}
        return {r: str(v).split('/')[0] for r, v in d.items() if v}

    def servies_par(self, x: str) -> list[str]:
        p = self.hb_de(x) or {}
        return [r for r, v in p['res'].items() if (v or {}).get('role') == 'active'] if p.get('res') else ['kha'] if p.get('role') == 'active' else []

    def sonder_vip(self, x: str) -> bool | None:
        """Une adresse du cluster servie par x répond-elle, sur un port d'un service configuré, par le réseau de stockage seulement ?"""
        src, vips = self.st_ici.split('/')[0], self.adresses_cluster()
        cibles = [(vips[r], p) for r in self.servies_par(x) if r in vips for p in self.st_ports]
        if not src or not cibles:
            return None
        for ip, port in cibles:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(1)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_DONTROUTE, 1)
                    s.bind((src, 0))
                    s.connect((ip, port))
                return True
            except ConnectionRefusedError:
                return True
            except OSError:
                continue
        return False

    def mesurer_juge(self, agent):
        """Un relevé (fil à part : une décision n'attend jamais une réponse ARP)."""
        l, debut = self.local or {}, time.time()
        porteuse = (l.get('liens') or {}).get('st')
        muet_partout = not any(self.vivant_de(x) for x in self.autres_noms())
        if l.get('coupe_lien') or not l:
            return
        if self._vu_st(SILENCE):
            self.st_repond, self.st_vip = None, {}
            self.st_etat = etat(porteuse, True, None)
            if debut - self.st_relu >= 30:
                self.st_relu = debut
                r = agent('ha.voisins', {'ips': []}, timeout=20) or {}
                self.st_ports = tuple(r.get('ports') or ())
                vus = tuple(dict.fromkeys([*(r.get('voisins') or []), *self.st_voisins]))
                non = {*self.st_pair.values(), *self.adresses_cluster().values()}
                vus = tuple(x for x in vus if x not in non)[:VOISINS]
                if set(vus) != set(self.st_voisins):
                    self.st_voisins = vus
                    self._garder()
            return
        if porteuse is False:
            self.st_etat, self.st_vip = 'coupe', {}
            return
        if not self.st_pair and not muet_partout:
            self.st_etat, self.st_vip = 'indecis', {}           # pas d'adresse propre à chaque nœud : rien à comparer
            return
        ips = self.candidats()
        r = agent('ha.voisins', {'ips': ips}, timeout=20) or {}
        self.st_ports = tuple(r.get('ports') or ()) or self.st_ports
        self.st_vip = {x: self.sonder_vip(x) for x in self.autres_noms() if self.vivant_de(x)}
        self.st_repond = bool(r.get('repond')) if r.get('essayes') else None
        self.st_mesure = debut
        self.st_etat = etat(porteuse, False, self.st_repond)

    def boucle_juge(self):
        from . import had
        self.lire_juge()
        while True:
            try:
                self.mesurer_juge(had.agent)
            except Exception as e:  # noqa: BLE001 - moteur occupé ou en redémarrage : relevé suivant
                had.journal(f'réseau de stockage : relevé raté : {e}', syslog.LOG_WARNING)
                self.st_etat, self.st_mesure = 'indecis', time.time()          # une bascule sur panne n'attend pas ce relevé
            time.sleep(1)

    # ------------------------------------------------------------------ jugement
    def etat_stockage(self) -> str:
        """État d'ici ; « mesure » tant que les voisins n'ont pas été interrogés depuis le début du silence."""
        if (self.local.get('liens') or {}).get('st') is False:
            return 'coupe'
        dernier = max([self.chemins_de(x).get('st', 0.0) for x in self.autres_noms()] or [0.0])
        if self.st_etat in ('ok', 'muet') and not self._vu_st(SILENCE) and self.st_mesure < dernier + 1:
            return 'mesure'
        return self.st_etat

    def etat_de_pair(self, x: str) -> str | None:
        """Annoncé dans ses battements ; None : nœud muet, ou version sans ce jugement."""
        if not self.vivant_de(x):
            return None
        e = (self.hb_de(x) or {}).get('st')
        return e if e in ('ok', 'coupe', 'muet', 'indecis', 'mesure') else None

    def suivre_juge(self) -> dict[str, str]:
        """Jugement stable pour chaque autre nœud ; « sert » : ce nœud s'il sert quelque chose, sinon l'autre."""
        t, neuf, out = time.time(), {}, {}
        for x in self.autres_noms():
            p = self.hb_de(x) or {}
            self.fusion_bascules(p.get('stb'))
            ici, lui = self.etat_stockage(), self.etat_de_pair(x)
            vu, chemin = t - self.chemins_de(x).get('st', 0.0) < SILENCE * 2, bool(self.st_pair.get(x))
            if self.sert_ici():
                v = juger(ici, lui, vu, (p.get('stvip') or {}).get(self.c['node']), chemin)
            elif self.servies_par(x):
                v = juger(lui, ici, vu, self.st_vip.get(x), chemin)
            else:
                v = ''
            if x in (self.local.get('pairs_coupes') or []) or p.get('maint') or self.local.get('maintenance'):
                v = ''
            avant = self.st_verdicts.get(x, ('', 0.0))
            neuf[x] = avant if avant[0] == v else (v, t)
            out[x] = v if t - neuf[x][1] >= STABLE else ''
        self.st_verdicts = neuf
        return out

    def champs_juge(self, x: str) -> dict:
        t, b = time.time(), self.st_bascules
        rs = list(self.local.get('ressources') or {})
        return {'st_ici': self.etat_stockage(), 'st_pair': self.etat_de_pair(x), 'st_v': self.verdicts.get(x, ''),
                'st_permise': {r: permise(b.get(r, []), t) for r in rs}, 'st_retour': {r: retour_permis(b.get(r, []), t) for r in rs},
                'st_recent': {r: any(0 <= t - q < PAUSE for q in b.get(r, [])) for r in rs}}

    def retenue(self, e: dict, garder: bool = False):
        """Pourquoi une ressource servie ici, coupée du stockage, n'est pas rendue (affiché et signalé)."""
        if not garder:
            self.st_blocage = ''
        if e['st_v'] != 'bascule':
            return
        pres = e['pair'].get('res') or {}
        for r in e['ressources']:
            m = e['moi'][r]
            if m.get('role') == 'active':
                if m.get('cs') != 'Connected' or (pres.get(r) or {}).get('disk') != 'UpToDate':
                    self.st_blocage = 'copie'
                elif not e['st_permise'].get(r):
                    self.st_blocage = self.st_blocage or 'limite'

    def ceder_ressource(self, r: str, motif: str):
        """Rend r (services, adresse, volumes, DRBD secondaire) ; l'autre nœud la prend en la voyant libre. Échec : ce nœud la garde."""
        self.noter_bascule(r)
        try:
            self.action('ha.demote', {'res': r, 'connecte': True}, motif)
        except Exception:  # noqa: BLE001 - déjà au journal
            try:
                self.action('ha.promote', {'res': r, 'force': True}, f'{r} non rendue : ce nœud la garde')
            except Exception:  # noqa: BLE001 - reprise incomplète : rejouée par les règles
                pass

    def perimer(self):
        """Réplication coupée alors que l'autre nœud continue d'écrire : la copie d'ici est marquée en retard dans DRBD ; aucune prise
        automatique avant sa resynchronisation."""
        from . import had
        l = self.local
        for r, x in (l.get('ressources') or {'kha': l}).items():
            d = x.get('drbd') or {}
            for n in self.autres_noms():
                p = self.hb_de(n) or {}
                q = (p.get('res') or {}).get(r) if p.get('res') else p
                if not (q and copie_en_retard(x.get('role'), d.get('disk'), d.get('cs'), self.vivant_de(n), q.get('role'), q.get('cs'))):
                    self.retards = {k: v for k, v in self.retards.items() if k != (r, n)}
                    continue
                # pas entendu par le stockage depuis la coupure : l'autre nœud est peut-être en train de se mettre en passif (kstore/bilan.py), cette copie servira
                depuis = self.retards.get((r, n)) or time.time()
                self.retards = {**self.retards, (r, n): depuis}
                if self.chemins_de(n).get('st', 0.0) <= depuis + 1 and p.get('st') is not None and \
                        (p['st'] in (*MAUVAIS, 'mesure') or time.time() - depuis < DOUTE):
                    continue
                had.journal(f'réplication de {r} coupée, {n} continue d\'écrire : la copie de ce nœud est marquée en retard')
                had.agent('ha.perimer', {'res': r}, timeout=60)

    def sert_ici(self) -> bool:
        l = self.local
        return any((x or {}).get('role') == 'active' for x in l['ressources'].values()) if l.get('ressources') else l.get('role') == 'active'

    def annonce_juge(self) -> dict:
        """Ajouté à chaque battement."""
        return {'st': self.etat_stockage(), 'stvip': self.st_vip, 'stb': self.st_bascules, 'vois': list(self.st_voisins[:12])}

    def etat_juge(self) -> dict:
        """Page HA et alertes : état d'ici et de chaque autre nœud, jugement, raison d'une bascule retenue, nœud en cause."""
        t, noeuds = time.time(), {}
        for x in self.autres_noms():
            v, depuis = self.st_verdicts.get(x, ('', 0.0))
            v = v if t - depuis >= STABLE else ''
            sert = self.c['node'] if self.sert_ici() else x
            autre = x if sert == self.c['node'] else self.c['node']
            code = (self.st_blocage or '') if v == 'bascule' else v
            noeuds[x] = {'etat': self.etat_de_pair(x), 'jugement': code, 'noeud': autre if v == 'passif' else sert}
        return {'ici': self.etat_stockage(), 'noeuds': noeuds}
