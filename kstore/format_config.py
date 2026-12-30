# SPDX-License-Identifier: AGPL-3.0-or-later
"""Format de la configuration signée de kstore (document « kstore-config ») pour ksocle.appliance."""
from __future__ import annotations

import copy
import ipaddress

from ksocle.appliance.formats import Format

from . import socle_kstore as sk

DNS_MAX = 3                                # le socle n'en montre pas plus à la console


def _v4(a: str) -> bool:
    return ipaddress.ip_interface(a).version == 4


def _uniques(blocs: list[dict], cle: str) -> list[str]:
    return list(dict.fromkeys(x for e in blocs for x in e.get(cle) or []))


class FormatKstore(Format):
    """Document kstore-config (configfile.KstoreConfig) ; l'identité du socle en est une vue : nom, heure, réseau."""

    def valider(self, d) -> dict:
        from . import configfile as cf
        return cf.to_dict(cf.KstoreConfig.model_validate(d))

    def texte(self, d: dict) -> str:
        from . import configfile as cf
        return sk.texte_config(cf.KstoreConfig.model_validate(d))

    def lire(self, octets: bytes) -> dict:
        from . import configfile as cf
        return cf.to_dict(cf.load(octets.decode()))

    def langue(self, d: dict) -> str:
        from .firstconfig import VAR
        try:
            with open(f'{VAR}/langue', encoding='ascii') as f:
                return 'en' if f.read(8).strip() == 'en' else 'fr'
        except (OSError, ValueError):
            return 'fr'

    def reels(self, signee: dict | None) -> dict:
        from .agent import reglages
        return self.lire(reglages.texte().encode())

    def ecrire(self, d: dict) -> dict:
        from . import configfile as cf
        return {'sections': sk.ecrire_systeme(cf.KstoreConfig.model_validate(d))}

    def appliquer(self, d: dict) -> dict:
        """À chaud, par le moteur : ce que la console ou un retour change (nom, heure, réseau), le reste est déjà en service.
        Configuration reprise entière (tout était perdu) : refus, le socle redémarre et le démarrage l'écrit."""
        from .agent import engine
        from .cli import call
        from .schema import DesiredState
        vide = DesiredState()
        if d.get('storage') and engine.applied() == vide and DesiredState.model_validate(d['storage']) != vide:
            raise RuntimeError('configuration reprise entière sur une machine sans stockage déclaré : mise en service au redémarrage')
        s, n = d.get('system') or {}, (d.get('network') or {}).get('full')
        try:
            call('host.set', {k: s[k] for k in ('hostname', 'timezone', 'ntp') if s.get(k) is not None}, actor='console')
            if n:
                call('net.direct', {'config': n}, actor='console', timeout=110)
        except SystemExit as e:
            raise RuntimeError(str(e)) from None
        return {}

    def revenir(self, courante: dict, ancienne: dict) -> dict:
        """Retour à une ancienne version au démarrage ou depuis la destination : nom, heure et réseau seulement, ce que `appliquer` met en
        service. Stockage, partages, utilisateurs, clés, annuaire et cluster restent ceux d'aujourd'hui ; ils se reprennent un par un dans
        l'interface web, avec leur aperçu."""
        d = {**courante, **{k: ancienne[k] for k in ('system', 'network') if ancienne.get(k)}}
        if courante.get('ha') and self.identite(d) != self.identite(courante):
            raise ValueError('nœud d\'un cluster : son nom et son réseau se changent dans l\'interface web, l\'autre nœud les connaît')
        return self.valider(d)

    # ------------------------------------------------------------------------------------------ identité
    @staticmethod
    def _blocs(d: dict) -> list[tuple[tuple[str, int], dict]]:
        """((carte, VLAN), bloc) de ce que la console montre ; carte membre d'un agrégat : seul l'agrégat a une adresse."""
        n = (d.get('network') or {}).get('full') or {}
        membres = {x for g in ('bonds', 'bridges') for b in n.get(g) or [] for x in b.get('interfaces') or []}
        return [((e['name'], 0), e) for g in ('ethernets', 'bonds', 'bridges') for e in n.get(g) or [] if e['name'] not in membres] + \
            [((e['link'], e['id']), e) for e in n.get('vlans') or []]

    def identite(self, d: dict) -> dict:
        s, itf, blocs = d.get('system') or {}, [], [e for _, e in self._blocs(d)]
        for (carte, vlan), e in self._blocs(d):
            fixe = next((a for a in e.get('addresses') or [] if _v4(a)), '')
            itf.append({'carte': carte, 'vlan': vlan, 'mode': 'dhcp' if e.get('dhcp4') else 'statique' if fixe else 'aucune',
                        'adresse': '' if e.get('dhcp4') else fixe})
        return {'hostname': s.get('hostname') or 'kstore', 'domaine': next(iter(_uniques(blocs, 'search')), ''),
                'ntp': list(s.get('ntp') or []), 'fuseau': s.get('timezone') or 'UTC', 'interfaces': itf,
                'passerelle': next((e['gateway4'] for e in blocs if e.get('gateway4')), ''), 'dns': _uniques(blocs, 'dns')[:DNS_MAX]}

    def avec_identite(self, d: dict, identite: dict) -> dict:
        """Seul ce qui a changé est touché : adresses supplémentaires, IPv6, routes, agrégats, rôles et pare-feu restent."""
        avant, d = self.identite(d), copy.deepcopy(d)
        reseau = {k: identite.get(k) or type(avant[k])() for k in ('interfaces', 'passerelle', 'dns', 'domaine')}
        cle = lambda x: (x['carte'], x['vlan'])  # noqa: E731
        change = sorted(reseau['interfaces'], key=cle) != sorted(avant['interfaces'], key=cle) or \
            any(reseau[k] != avant[k] for k in ('passerelle', 'dns', 'domaine'))
        if d.get('ha') and (change or identite.get('hostname') != avant['hostname']):
            raise ValueError('nœud d\'un cluster : son nom et son réseau se changent dans l\'interface web, l\'autre nœud les connaît')
        d['system'] = {**(d.get('system') or {}), 'hostname': identite['hostname'], 'timezone': identite['fuseau'], 'ntp': list(identite.get('ntp') or [])}
        if change:
            self._reseau(d, {cle(x): x for x in avant['interfaces']}, reseau)
        return self.valider(d)

    def _reseau(self, d: dict, avant: dict, r: dict) -> None:
        n = d.setdefault('network', {}).setdefault('full', {})
        voulues, blocs = {(x['carte'], x['vlan']): x for x in r['interfaces']}, dict(self._blocs(d))
        membres = {x for g in ('bonds', 'bridges') for b in n.get(g) or [] for x in b.get('interfaces') or []}
        for (carte, vlan), x in voulues.items():
            if carte in membres:
                raise ValueError(f'{carte} fait partie d\'un agrégat : l\'adresse se règle sur l\'agrégat')
            if (carte, vlan) not in blocs:
                if vlan and (carte, 0) not in blocs:
                    n.setdefault('ethernets', []).append({'name': carte})
                e = {'name': f'{carte}.{vlan}', 'id': vlan, 'link': carte} if vlan else {'name': carte}
                n.setdefault('vlans' if vlan else 'ethernets', []).append(e)
                blocs = dict(self._blocs(d))
        for k, e in blocs.items():
            x = voulues.get(k)
            if x is None and k[1]:
                n['vlans'].remove(e)
            if x == avant.get(k):
                continue
            ancienne = next((a for a in e.get('addresses') or [] if _v4(a)), None)
            autres = [a for a in e.get('addresses') or [] if a != ancienne]
            fixe = x['adresse'] if x and x['mode'] == 'statique' else None
            e['dhcp4'] = bool(x and x['mode'] == 'dhcp')
            e['addresses'] = ([fixe] if fixe else []) + (autres if fixe else [a for a in autres if not _v4(a)])
            if ancienne and n.get('web_listen') == ancienne.split('/')[0]:
                n['web_listen'] = fixe.split('/')[0] if fixe else None
        blocs = [e for _, e in self._blocs(d)]
        porteuse = None
        for e in blocs:
            e['gateway4'] = None
        if r['passerelle']:
            gw = ipaddress.ip_address(r['passerelle'])
            porteuse = next((e for e in blocs if any(_v4(a) and gw in ipaddress.ip_interface(a).network for a in e.get('addresses') or [])), None)
            if porteuse is None:
                raise ValueError(f'passerelle {gw} : aucune carte dans son réseau')
            porteuse['gateway4'] = str(gw)
        porteuse = porteuse or next((e for e in blocs if e.get('addresses')), None) or next((e for e in blocs if e.get('dhcp4')), None)
        for champ, valeur, lu in (('dns', r['dns'], lambda l: l[:DNS_MAX]), ('search', [r['domaine']] if r['domaine'] else [], lambda l: l[:1])):
            if porteuse is not None and lu(_uniques(blocs, champ)) != valeur:
                for e in blocs:
                    e[champ] = []
                porteuse[champ] = list(valeur)
