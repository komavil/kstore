"""kstore-witness : témoin (3e voix) des clusters haute disponibilité actif / actif (utilisateur kstore, sans privilège).

Inspiré du serveur de quorum corosync-qnetd (algorithme « ffsplit ») et du nœud « tiebreaker » sans disque de DRBD 9 :
une 3e machine, hors des deux nœuds, qui ne stocke rien et ne décide rien. Elle dit seulement à chaque nœud depuis
quand elle a reçu des nouvelles de l'autre. Le démon kstore-ha de chaque nœud en tire la majorité :
  - nœud qui ne voit ni son pair ni le témoin : isolé, il rend ses ressources (il est minoritaire) ;
  - nœud qui ne voit plus son pair mais voit le témoin, et à qui le témoin confirme que le pair est muet depuis
    PRISE secondes : il prend les ressources du pair (lui + témoin = majorité) ;
  - pair muet pour ce nœud mais vu par le témoin (lien coupé entre les deux nœuds seulement) : rien ne bouge.

Protocole : UDP, un datagramme par seconde de chaque nœud {"k": "w", "c": <cluster>} signé HMAC-SHA256 avec la clé
du cluster (la même que celle des battements kstore-ha, apportée par le jeton d'appairage), horodaté (± 30 s) et
numéroté (anti-rejeu) ; réponse signée {"k": "wa", "c": <cluster>, "vus": {<nœud>: secondes}, "depuis": secondes}.
Configuration : /etc/kstore/witness.json (port, clusters → clé et noms des deux nœuds), écrite par le moteur
(opération ha.temoin_setup, page Haute disponibilité → Témoin).
"""
from __future__ import annotations

import json
import os
import socket
import sys
import syslog
import threading
import time

from . import __version__, clecluster
from .had import Signe, agent

CONF = '/etc/kstore/witness.json'
ETAT = '/run/kstore-witness/etat.json'
MEMOIRE = '/var/lib/kstore-witness/ressources.json'   # dernier serveur de chaque ressource (survit au redémarrage)
NOM_TEMOIN = 'temoin'


class Temoin:
    def __init__(self, conf: dict):
        self.port = int(conf['port'])
        self.clusters = conf['clusters']
        self.sig = {}
        for n, d in self.clusters.items():
            signe, aussi = clecluster.cles(d['key'], d.get('renouvellement') or {})
            self.sig[n] = Signe(signe.encode(), NOM_TEMOIN, [k.encode() for k in aussi])
        self.relu = threading.Lock()
        self.conf_vu = None
        self.occupes = {n: threading.Lock() for n in self.clusters}
        self.vus: dict[str, dict[str, dict]] = {n: {} for n in self.clusters}
        self.depart = time.time()
        self.ecrit = 0.0
        # cluster → ressource → {serveur, gen (compteur de changements de serveur), a_jour [nœuds], t}
        try:
            self.ress = {n: v for n, v in json.load(open(MEMOIRE)).items() if n in self.clusters}
        except (OSError, ValueError):
            self.ress = {}
        for n in self.clusters:
            self.ress.setdefault(n, {})
        self.memo = json.dumps(self.ress, sort_keys=True)

    def lire_corps(self, data: bytes) -> dict | None:
        """Corps PAS ENCORE vérifié, lu pour savoir quel cluster et quel nœud il annonce : n'importe qui peut l'envoyer,
        aucun contenu ne doit arrêter le témoin."""
        try:
            corps = json.loads(data.strip().split(b' ', 1)[1])
        except (ValueError, IndexError, RecursionError):
            return None
        if not isinstance(corps, dict) or not isinstance(corps.get('c'), str) or not isinstance(corps.get('_n'), str):
            return None
        return corps if corps['c'] in self.sig and corps['_n'] in self.clusters[corps['c']]['nodes'] else None

    def traiter(self, data: bytes, ip: str) -> bytes | None:
        """Un datagramme reçu → réponse signée, ou None (inconnu, mal signé, rejoué, nœud étranger au cluster)."""
        corps = self.lire_corps(data)
        if not corps:
            return None
        cluster, node = corps['c'], corps['_n']
        sig = self.sig[cluster]
        m = sig.deballer(data, f'n:{node}')
        if not m or m.get('k') != 'w':
            return None
        maintenant = time.time()
        self.vus[cluster][node] = {'t': maintenant, 'ip': ip}
        self.noter(cluster, node, m.get('res') or {})
        vus = {x: round(maintenant - v['t'], 1) for x, v in self.vus[cluster].items()}
        return sig.emballer({'k': 'wa', 'c': cluster, 'vus': vus, 'depuis': round(maintenant - self.depart, 1),
                             't': m.get('t'), 'ress': self.ress[cluster], 'caps': [clecluster.CAP]})

    # ------------------------------------------------------------------ renouvellement de la clé du cluster
    def recharger(self, force: bool = False):
        """Clés relues quand le moteur a changé witness.json (code saisi sur cette machine, étape faite)."""
        with self.relu:
            st = os.stat(CONF)
            m = (st.st_ino, st.st_mtime_ns)
            if m == self.conf_vu and not force:
                return
            with open(CONF) as f:
                clusters = json.load(f)['clusters']
            for n, sig in self.sig.items():
                if n in clusters:
                    signe, aussi = clecluster.cles(clusters[n]['key'], clusters[n].get('renouvellement') or {})
                    sig.poser(signe.encode(), [k.encode() for k in aussi])
            self.conf_vu = m

    def demande_cle(self, data: bytes) -> tuple[str, dict] | None:
        """Datagramme « wk » valable (signé, frais, d'un nœud du cluster) → (cluster, message) ; None sinon. Compteur
        anti-rejeu à part : ces demandes viennent d'un autre socket que le message de chaque seconde."""
        corps = self.lire_corps(data)
        if not corps or corps.get('k') != 'wk':
            return None
        cluster, node = corps['c'], corps['_n']
        m = self.sig[cluster].deballer(data, f'cle:{node}')
        return (cluster, m) if m else None

    def repondre_cle(self, cluster: str, m: dict) -> bytes | None:
        """Traite la demande (les fichiers sont écrits par le moteur root) et rend la réponse signée. Une seule demande à
        la fois par cluster : le nœud répète la sienne si elle est ignorée."""
        if not self.occupes[cluster].acquire(blocking=False):
            return None
        try:
            r = self.appliquer_cle(cluster, m)
        except Exception as e:
            r = {'ok': False, 'error': str(e)[:300]}
        finally:
            self.occupes[cluster].release()
        return self.sig[cluster].emballer({'k': 'wka', 'c': cluster, 'q': str(m.get('q') or '')[:32], 'r': r})

    def appliquer_cle(self, cluster: str, m: dict) -> dict:
        def releve() -> dict:
            r = agent('ha.temoin_cle_etat', {'cluster': cluster}, timeout=60)
            if r.pop('support', None):
                agent('ha.cle_support', {}, timeout=60)
            return dict(r, version=__version__)
        d = m.get('d') if isinstance(m.get('d'), dict) else {}
        if d.get('k') == 'cle-etat':
            return {'ok': True, 'releve': releve()}
        if d.get('k') != 'cle-ordre':
            raise ValueError('message inconnu')

        def faire(op: str, ident: str) -> dict:
            if op in ('activer', 'confirmer', 'annuler'):
                agent('ha.temoin_cle', {'action': op, 'cluster': cluster, 'id': ident}, timeout=60)
                self.recharger(force=True)
            return releve()
        with open(CONF) as f:
            c = json.load(f)['clusters'][cluster]
        r = c.get('renouvellement') or {'derniere': c.get('derniere')}
        return clecluster.traiter_ordre(d, m['_n'], clecluster.TEMOIN,
                                        clecluster.cle_de(r, c['key'], str(d.get('id') or '')), faire)

    def noter(self, cluster: str, node: str, res: dict):
        """Le nœud sert les ressources de res ; pour chacune, copie du pair à jour ou non (pdsk DRBD). Retenu : dernier
        serveur, compteur de changements, nœuds dont la copie était à jour au dernier compte rendu."""
        pair = next((x for x in self.clusters[cluster]['nodes'] if x != node), None)
        for r, x in res.items():
            if r not in ('kha', 'khb') or not isinstance(x, dict):
                continue
            prec = self.ress[cluster].get(r) or {}
            gen = int(prec.get('gen') or 0) + (prec.get('serveur') != node)
            self.ress[cluster][r] = {'serveur': node, 'gen': gen, 't': round(time.time()),
                                     'a_jour': [node] + ([pair] if pair and x.get('pdsk') == 'UpToDate' else [])}
            if prec.get('serveur') != node:
                syslog.syslog(syslog.LOG_NOTICE, f'{cluster} : {r} servie par {node} (changement n° {gen})')
        m = json.dumps({n: {r: {k: v for k, v in d.items() if k != 't'} for r, d in rs.items()}
                        for n, rs in self.ress.items()}, sort_keys=True)
        if m != self.memo:      # écrit seulement quand serveur ou copies à jour changent
            self.memo = m
            try:
                os.makedirs(os.path.dirname(MEMOIRE), exist_ok=True)
                with open(MEMOIRE + '.tmp', 'w') as f:
                    json.dump(self.ress, f)
                os.replace(MEMOIRE + '.tmp', MEMOIRE)
            except OSError as e:
                syslog.syslog(syslog.LOG_WARNING, f'mémoire des ressources : {e}')

    def etat(self):
        os.makedirs(os.path.dirname(ETAT), exist_ok=True)
        tmp = ETAT + '.tmp'
        with open(tmp, 'w') as f:
            json.dump({'depuis': round(time.time() - self.depart, 1), 'vus': self.vus, 'ress': self.ress}, f)
        os.replace(tmp, ETAT)

    def servir_cle(self, u, w: tuple, dest: tuple):
        rep = self.repondre_cle(*w)
        if rep:
            try:
                u.sendto(rep, dest)
            except OSError as e:
                syslog.syslog(syslog.LOG_WARNING, f'réponse : {e}')

    def servir(self):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        u.bind(('0.0.0.0', self.port))
        u.settimeout(1)
        while True:
            try:
                data, (ip, port) = u.recvfrom(65536)
                self.recharger()
                w = self.demande_cle(data)
                if w:                       # dans un fil : le message de chaque seconde des nœuds n'attend pas
                    threading.Thread(target=self.servir_cle, args=(u, w, (ip, port)), daemon=True).start()
                    continue
                rep = self.traiter(data, ip)
                if rep:
                    u.sendto(rep, (ip, port))
            except socket.timeout:
                pass
            except OSError as e:
                syslog.syslog(syslog.LOG_WARNING, f'réception : {e}')
            except Exception as e:          # un datagramme ne doit jamais arrêter le témoin
                syslog.syslog(syslog.LOG_WARNING, f'datagramme ignoré : {type(e).__name__}')
            if time.time() - self.ecrit >= 2:
                self.ecrit = time.time()
                try:
                    self.etat()
                except OSError as e:
                    syslog.syslog(syslog.LOG_WARNING, f'état : {e}')


def main():
    syslog.openlog('kstore-witness', syslog.LOG_PID, syslog.LOG_DAEMON)
    if not os.path.exists(CONF):
        print('témoin non configuré', flush=True)
        return 0
    t = Temoin(json.load(open(CONF)))
    syslog.syslog(syslog.LOG_NOTICE, f'kstore-witness démarré : port UDP {t.port}, clusters '
                                     f'{", ".join(f"{n} ({", ".join(d["nodes"])})" for n, d in t.clusters.items())}')
    t.servir()


if __name__ == '__main__':
    sys.exit(main())
