# SPDX-License-Identifier: AGPL-3.0-or-later
"""Haute disponibilité : nœud revenu à un ancien état de ses disques (VM remise à un snapshot, disque restauré d'une sauvegarde).

DRBD ne le voit pas. Ses identifiants de génération ne changent pas tant que les deux copies sont reliées : au retour, le nœud présente la
génération que l'autre a notée à la coupure. DRBD ne recopie alors que les blocs écrits depuis la coupure, ou rien du tout si l'autre n'a pas écrit
(drbd_uuid_compare, règles 50 et 40 du noyau). Les blocs écrits entre le snapshot et la coupure restent anciens sur une copie dite « à jour ».

Chaque nœud tient donc un compteur : augmenté toutes les PAS secondes, écrit sur son disque AVANT d'être annoncé, et gardé aussi par les autres
nœuds. Un nœud qui entend, de lui-même, un numéro plus grand que le sien est revenu en arrière. L'inverse est impossible après une simple panne.
Il ne sert plus rien, puis sa copie est refaite en entier depuis l'autre. S'il a écrit seul depuis son retour, ou si l'autre copie n'est pas à jour,
rien n'est jeté : choix d'un administrateur, et la copie écartée, quelle qu'elle soit, est refaite en entier.

Limites : snapshot pris moins de PAS secondes avant l'arrêt ; nœud revenu alors qu'aucun autre ne répond (signalé dès qu'un autre répond)."""
from __future__ import annotations

import json
import os
import syslog
import threading
import time

CAP = 'recul'
MOI = '/var/lib/kstore-ha/compteur.json'
AUTRES = '/var/lib/kstore-ha/compteurs-vus.json'
PAS = 2             # s
ANCIENS = 8         # identités précédentes gardées
MSG = ('ce nœud est revenu à un ancien état de ses disques (snapshot ou sauvegarde restaurée) : il ne sert rien tant que sa copie n\'a pas été '
       'refaite en entier')
BONNE = ('UpToDate', 'Consistent')


def valide(m) -> dict | None:
    if isinstance(m, dict) and isinstance(m.get('id'), str) and 0 < len(m['id']) <= 32 and type(m.get('n')) is int and m['n'] >= 0:
        return {'id': m['id'], 'n': m['n'], 'ids': [x for x in m.get('ids') or [] if isinstance(x, str)][:ANCIENS]}
    return None


def recule(moi: dict | None, vu: dict | None) -> bool:
    """moi : compteur d'un nœud ; vu : ce qu'un autre nœud en a retenu (pur)."""
    if not moi or not vu:
        return False
    return moi['n'] < vu['n'] if moi['id'] == vu['id'] else moi['id'] in vu['ids']


def retenir(vu: dict | None, lui: dict) -> dict:
    """Ce qu'on garde d'un autre nœud après l'avoir entendu : jamais en arrière ; nouvelle identité, l'ancienne est notée (pur)."""
    if not vu:
        return {'id': lui['id'], 'n': lui['n'], 'ids': []}
    if recule(lui, vu):
        return vu
    if lui['id'] == vu['id']:
        return dict(vu, n=lui['n'])
    return {'id': lui['id'], 'n': lui['n'], 'ids': [vu['id'], *vu['ids']][:ANCIENS]}


def geste(actif: bool, seul: bool, hors: bool, disque_autre: str | None, vivant: bool) -> str:
    """Ce que fait un nœud revenu en arrière, pour une ressource (pur). « arreter » : il rend le service ; « choix » : rien n'est jeté, un
    administrateur choisit ; « refaire » : copie refaite en entier depuis l'autre ; « attendre » : l'autre ne répond pas, ou pas encore son disque."""
    if actif:
        return 'arreter'
    if not vivant or not disque_autre:
        return 'attendre'
    if (seul and hors) or disque_autre not in BONNE:
        return 'choix'
    return 'refaire'


def _lire(f: str) -> dict:
    try:
        with open(f) as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _poser(f: str, d: dict) -> bool:
    """Sur le disque, et pas seulement dans sa mémoire, quand la fonction rend vrai."""
    try:
        with open(f + '.tmp', 'w') as fh:
            fh.write(json.dumps(d))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(f + '.tmp', f)
        fd = os.open(os.path.dirname(f), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return True
    except OSError:
        return False


class Recul:
    """Tenu par le démon (repris par had.Demon)."""
    compteur: dict | None = None            # annoncé : toujours déjà écrit sur le disque
    compteurs_vus: dict = {}                # autre nœud → {id, n, ids}
    local: dict
    c: dict

    def lire_compteurs(self):
        self.verrou_compteur = threading.Lock()
        self.compteurs_vus = {x: v for x, v in ((x, valide(v)) for x, v in _lire(AUTRES).items()) if v}
        if self.sur_cle():
            return                          # système en mémoire vive : le compteur reculerait à chaque démarrage
        d = valide(_lire(MOI))
        self.compteur = d and {'id': d['id'], 'n': d['n']}
        if not d:
            self.nouveau_compteur()

    def sur_cle(self) -> bool:
        from . import usbsys
        return usbsys.actif()

    def nouveau_compteur(self):
        with self.verrou_compteur:
            neuf = {'id': os.urandom(8).hex(), 'n': 1}
            if _poser(MOI, neuf):
                self.compteur = neuf

    def compter(self):
        """Fil à part : une écriture lente du disque ne retient ni les battements ni les décisions."""
        gardes = None
        while True:
            time.sleep(PAS)
            with self.verrou_compteur:
                if self.compteur:
                    neuf = dict(self.compteur, n=self.compteur['n'] + 1)
                    if _poser(MOI, neuf):
                        self.compteur = neuf
            vus = dict(self.compteurs_vus)
            if vus != gardes and _poser(AUTRES, vus):
                gardes = vus

    def annonce_recul(self) -> dict:
        return {'cpt': self.compteur, 'cpt_vus': self.compteurs_vus, 'entier': (self.local or {}).get('entier') or [],
                'recule': sorted({*((self.local or {}).get('recul') or {}), *((self.local or {}).get('refaites') or [])})}

    def noter_compteur(self, x: str, m: dict):
        """Battement reçu de x."""
        lui = valide(m.get('cpt'))
        if lui:
            self.compteurs_vus = {**self.compteurs_vus, x: retenir(self.compteurs_vus.get(x), lui)}

    def disque_annonce(self, disque: str | None) -> str | None:
        """Disque annoncé aux autres : une copie ancienne n'est jamais dite à jour, aucun ne lui laisse le service."""
        return 'Outdated' if disque in BONNE and (self.local or {}).get('recul') else disque

    def revenu_en_arriere(self) -> bool:
        return any(recule(self.compteur, valide(((self.hb_de(x) or {}).get('cpt_vus') or {}).get(self.c['node'])))
                   for x in self.autres_noms() if self.vivant_de(x))

    def demander_choix(self, r: str, servir: bool):
        from . import had
        self.local = had.agent('ha.recul_fini', {'res': r, 'entier': True}, timeout=60)
        self.suspendre_copies(r, servir)

    def laisse_le_service(self, p: dict, r: str) -> bool:
        """Battement p : l'autre nœud est revenu en arrière, ou refait sa copie ; il ne servira pas r de sitôt."""
        return r in (p.get('recule') or []) and r not in (p.get('prend') or []) and r not in (p.get('choix') or [])

    def suivre_recul(self) -> bool:
        """Vrai : ce nœud est revenu en arrière, aucune autre décision ce tour-ci."""
        from . import had
        for r in self.local.get('refaites') or []:
            if ((self.vues_res().get(r) or {}).get('drbd') or {}).get('disk') == 'UpToDate':
                had.journal(f'{r} : copie refaite en entier, de nouveau à jour')
                self.local = had.agent('ha.recul_fini', {'res': r}, timeout=60)
        if self.local.get('coupe_repl'):
            return False                    # maintenance, réplication coupée exprès : vu à la sortie
        if not (self.local.get('recul') or {}):
            if not self.revenu_en_arriere():
                if self.alerte == MSG:
                    self.alerte = ''
                return False
            had.journal(MSG, syslog.LOG_ERR)
            # réplication arrêtée avant tout : DRBD prendrait cette copie pour bonne, et pourrait en recopier des morceaux sur l'autre
            seules = [r for r, x in self.vues_res().items() if x.get('role') == 'active' and (x.get('drbd') or {}).get('cs') in had.bilan.HORS
                      and self.role_de(self.partenaire_de(r), r) != 'active']
            # copies encore reliées : tout ce qui est confirmé jusqu'ici est aussi sur l'autre ; adresse bloquée, plus rien ne l'est ensuite
            relies = [r for r, x in self.vues_res().items() if (x.get('drbd') or {}).get('cs') not in had.bilan.HORS]
            for r in relies:
                if self.vues_res()[r].get('role') == 'active':
                    had.agent('ha.suspendre', {'res': r}, timeout=30)
            self.local = had.agent('ha.recul', {'relies': relies}, timeout=60)
            for r in seules:                # servie ici avant le retour de l'autre nœud, et nulle part ailleurs : pas de coupure de plus
                self.demander_choix(r, True)
        self.alerte = MSG
        for r in sorted(self.local.get('recul') or {}):
            x, p = self.vues_res().get(r), self.partenaire_de(r)
            if x is None:
                self.local = had.agent('ha.recul_fini', {'res': r}, timeout=60)
                continue
            h, d = self.hb_de(p) or {}, x.get('drbd') or {}
            hx = ((h.get('res') or {}).get(r) or {}) if h.get('res') else h
            fait = geste(x.get('role') == 'active', bool(d.get('seul')) and not (self.local['recul'][r] or {}).get('relie'), d.get('cs') in had.bilan.HORS, hx.get('disk'), self.vivant_de(p))
            if fait == 'arreter':
                self.isoler(r, f'{r} : copie ancienne, ce nœud ne sert plus')
            elif fait == 'choix':
                self.demander_choix(r, False)
            elif fait == 'refaire':
                self.action('ha.refaire', {'res': r}, f'{r} : copie ancienne, refaite en entier depuis {p}')
        if not (self.local.get('recul') or {}):
            self.nouveau_compteur()         # l'ancienne identité reste connue des autres : un second retour au même snapshot est vu aussi
            self.alerte = ''
        return True
