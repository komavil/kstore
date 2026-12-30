"""Fichier de configuration kstore (kstore/configfile.py) sur une machine : export de la configuration courante,
aperçu des différences avant import, application par section.

Utilisé par l'API (page Configuration : import avec confirmation nom + TOTP, audit) et par « kstore-ctl firstboot »
(lecture automatique au premier démarrage, kstore/firstconfig.py). Le moteur root est appelé par une fonction
call(op, args, timeout) fournie par l'appelant (client de l'API ou de kstore-ctl) : même liste fermée d'opérations.
"""
from __future__ import annotations

import re

import socket
import time
from typing import Callable

from .. import __version__, administration
from .. import configfile as cf
from ..schema import DesiredState
from . import db

Call = Callable[..., object]

TITRES = {'system': 'Système', 'network': 'Réseau', 'admin': 'Compte admin local', 'directory': 'Annuaire',
          'ha': 'Haute disponibilité', 'storage': 'Stockage', 'secrets': 'Secrets'}


# ============================================================================================== configuration courante
def current(call: Call, desired: dict | None = None, compte: bool = True) -> cf.KstoreConfig:
    """Configuration courante de la machine, au format du fichier (sans aucun secret). `compte` faux : sans le compte
    administrateur, dont le fichier porte l'empreinte du mot de passe."""
    s = administration.en_place()
    h = call('host.info')
    d: dict = {'format': cf.FORMAT, 'version': cf.VERSION,
               'meta': {'created': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'source_host': socket.gethostname(),
                        'kstore_version': __version__, 'generator': 'kstore (export)'},
               'system': {'hostname': h['hostname'], 'timezone': h.get('timezone') or None,
                          'ntp': list(h.get('ntp_servers') or [])}}
    d['network'] = {'full': cf.reseau_propre(call('net.current'))}      # illisible : l'export échoue, il ne part pas sans le réseau
    a = _principal(s) if compte else None
    if a and re.fullmatch(cf.ADMIN, a['utilisateur']):
        d['admin'] = {'username': a['utilisateur'], 'password_hash': a['hash']}
    o = s.acces.oidc_cfg()
    direc: dict = {}
    if o['actif'] or o['emetteur']:
        direc['oidc'] = {'enabled': bool(o['actif']), 'issuer': o['emetteur'], 'client_id': o['client_id'] or 'kstore',
                         'groups_claim': o['claim_groupes'] or 'groups', 'public_url': o['url_publique'],
                         'roles': {'admin': list(o['groupes_admin']), 'operator': list(o['groupes_operateur']),
                                   'reader': list(o['groupes_lecture'])}}
        if o['ca_pem']:                                # absent sinon : le fichier reste lisible par une version sans ce champ
            direc['oidc']['ca_pem'] = o['ca_pem']
    ad = call('ad.status')
    if ad.get('mode') == 'ad' and ad.get('realm'):
        direc['ad'] = {'realm': ad['realm'], 'ou': ad.get('ou') or None}
    if direc:
        d['directory'] = direc
    hs = call('ha.status')
    if hs.get('enabled') and hs.get('mode') in ('ap', 'aa'):
        d['ha'] = cf.ha_depuis_status(hs)
    d['storage'] = desired if desired is not None else call('applied')
    return cf.KstoreConfig.model_validate(cf.sans_none(d))


def _principal(s) -> dict | None:
    """Administrateur principal, avec son empreinte et l'état de sa double authentification."""
    u = administration.principal(s.stock)
    r = s.stock.lire('SELECT utilisateur, hash, totp_secret, totp_etat FROM socle_comptes WHERE utilisateur=?', (u,)) if u else []
    return dict(r[0]) if r else None


def secrets_courants(call: Call) -> cf.Secrets:
    """Secrets de la machine, pour un export chiffré (clonage / sauvegarde)."""
    s: dict = {'chap': {}}
    a = _principal(administration.en_place())
    if a and a['totp_etat'] == 'on':
        s['admin_totp'] = a['totp_secret']
    for nom, cle in (('oidc-client-secret', 'oidc_client_secret'), ('update-token', 'update_token')):
        v = db.read_secret(nom)
        if v:
            s[cle] = v
    for ref, val in (call('secrets.export') or {}).items():
        val = str(val).strip()
        if 12 <= len(val) <= 16:
            s['chap'][ref] = val
    try:
        hs = call('ha.status')
        if hs.get('enabled') and hs.get('role') == 'active' and hs.get('mode') in ('ap', 'aa'):
            s['ha_jeton'] = call('ha.jeton')
    except Exception:
        pass
    return cf.Secrets.model_validate(s)


def export(call: Call, desired: dict, passphrase: str | None) -> str:
    """Sans phrase de passe : aucun secret, donc pas de compte administrateur (empreinte du mot de passe)."""
    cfg = current(call, desired, compte=bool(passphrase))
    if passphrase:
        cfg.secrets = cf.encrypt_secrets(secrets_courants(call), passphrase)
    return cf.dump_yaml(cfg)


# ============================================================================================== aperçu
def _ordre_naturel(nom: str) -> list:
    """ens33 avant ens192 (ordre de sort -V, celui de postinstall.sh) et non l'ordre alphabétique."""
    return [int(x) if x.isdigit() else x for x in re.split(r'(\d+)', nom)]


def _mgmt_iface(call: Call) -> str:
    """Carte du réseau de management simple sans « interface » : celle qui porte la route par défaut (posée par
    l'installation), sinon la première carte Ethernet adressée, sinon la première carte Ethernet (ordre naturel)."""
    o = call('net.observe')
    ifs = o.get('interfaces') or []
    eth = sorted((i['name'] for i in ifs if i.get('kind') == 'ethernet'), key=_ordre_naturel)
    for r in o.get('routes') or []:
        if r.get('to') == 'default' and r.get('dev'):
            base = r['dev'].split('.')[0]
            if base in eth:
                return base
    for n in eth:
        if any(':' not in a for i in ifs if i.get('name') == n for a in i.get('addresses') or []):
            return n
    return eth[0] if eth else 'ens192'


def reseau_cible(cfg: cf.KstoreConfig, call: Call) -> dict | None:
    if not cfg.network:
        return None
    if cfg.network.full:
        return cfg.network.full.model_dump(mode='json', exclude_none=True)
    return cf.management_to_full(cfg.network.management, _mgmt_iface(call))


def preview(cfg: cf.KstoreConfig, sec: cf.Secrets, call: Call, desired: dict) -> dict:
    cur = current(call, desired)
    curd = cf.to_dict(cur)
    sections = []

    def ajoute(key, changes, applicable=True, note=None, destructive=None):
        sections.append({'key': key, 'title': TITRES[key], 'changes': changes, 'applicable': applicable,
                         'note': note, 'destructive': destructive or []})

    if cfg.system:
        voulu = cfg.system.model_dump(mode='json', exclude_none=True)
        ajoute('system', cf.diff({k: curd.get('system', {}).get(k) for k in voulu}, voulu, 'system'))
    if cfg.network:
        cible = reseau_cible(cfg, call)
        avant = (curd.get('network') or {}).get('full') or {}
        ch = cf.diff(_net_compare(avant), _net_compare(cible), 'network')
        ajoute('network', ch, note='appliqué par essai : à confirmer dans les 120 s (page Réseau), sinon retour '
                                  'arrière automatique' if ch else None)
    if cfg.admin:
        a = curd.get('admin') or {}
        ch = []
        if a.get('username') != cfg.admin.username:
            ch.append({'path': 'admin.username', 'before': a.get('username'), 'after': cfg.admin.username})
        if a.get('password_hash') != cfg.admin.password_hash:
            ch.append({'path': 'admin.password_hash', 'before': '(hash actuel)' if a else None, 'after': '(hash du fichier)'})
        ok, note = True, None
        if ch and a and a.get('username') != cfg.admin.username and not sec.admin_totp:
            ok, note = False, 'nouveau compte sans secret TOTP (secrets.admin_totp) : il ne pourrait pas se connecter'
        ajoute('admin', ch, ok, note)
    if cfg.directory:
        voulu = cf.to_dict(cf.KstoreConfig(format=cf.FORMAT, version=1, directory=cfg.directory)).get('directory', {})
        avant = curd.get('directory') or {}
        ch = []
        ok, note = True, None
        if 'oidc' in voulu:
            ch += cf.diff(avant.get('oidc'), voulu['oidc'], 'directory.oidc')
        if 'ad' in voulu:
            ca = avant.get('ad') or {}
            if ca.get('realm') != voulu['ad']['realm']:
                ch.append({'path': 'directory.ad.realm', 'before': ca.get('realm'), 'after': voulu['ad']['realm']})
                if ca.get('realm'):
                    ok, note = False, 'machine déjà jointe à un autre domaine : la faire sortir d\'abord (page Annuaire)'
                elif not (sec.ad_password and voulu['ad'].get('user')):
                    ok, note = False, 'jonction AD : compte (directory.ad.user) et mot de passe (secrets.ad_password) requis'
        ajoute('directory', ch, ok, note)
    if cfg.ha:
        hs = call('ha.status')
        voulu = cfg.ha.model_dump(mode='json', exclude_none=True)
        if hs.get('enabled'):
            # sans « mode » : rôle du moment (actif / passif), pas un réglage
            ch = [x for x in cf.diff(curd.get('ha') or {}, voulu, 'ha') if x.get('path') != 'ha.mode']
            ajoute('ha', ch, False, 'haute disponibilité déjà configurée : la modifier depuis la page HA' if ch else None)
        else:
            ok = cfg.ha.mode == 'creer' or bool(sec.ha_jeton)
            ajoute('ha', cf.diff(None, voulu, 'ha'), ok,
                   None if ok else 'rejoindre un cluster : jeton d\'appairage (secrets.ha_jeton) requis',
                   [d for d in (cfg.ha.disk, cfg.ha.disk_b) if d])
    if cfg.storage:
        voulu = cfg.storage.model_dump(mode='json')
        avant = DesiredState.model_validate(desired).model_dump(mode='json')
        ajoute('storage', cf.diff(avant, voulu, 'storage'),
               note='appliqué par le plan habituel (aperçu, noms à saisir pour les opérations destructives)')
    noms = [k for k, v in sec.model_dump(exclude_none=True).items() if v]
    if noms:
        ajoute('secrets', [{'path': f'secrets.{k}', 'before': None, 'after': '(chiffré)'} for k in noms])
    return {'sections': sections, 'install_only': [k for k in ('install', 'console') if getattr(cfg, k)],
            'meta': cfg.meta.model_dump(exclude_none=True) if cfg.meta else {}}


def _net_compare(n: dict) -> dict:
    """Document réseau normalisé (valeurs par défaut explicites) pour comparer export et fichier."""
    n = n or {}
    out = {}
    for k, mod in (('ethernets', cf.NetEthernet), ('bonds', cf.NetBond), ('bridges', cf.NetBridge), ('vlans', cf.NetVlan)):
        lst = []
        for e in n.get(k) or []:
            try:
                lst.append(mod.model_validate({c: v for c, v in e.items() if c in mod.model_fields}).model_dump(mode='json'))
            except Exception:
                lst.append(e)
        if lst:
            out[k] = {e['name']: e for e in lst}
    if n.get('firewall'):
        out['firewall'] = n['firewall']
    if n.get('web_listen'):
        out['web_listen'] = n['web_listen']
    return out


# ============================================================================================== application
def apply(cfg: cf.KstoreConfig, sec: cf.Secrets, sections: list[str], call: Call, actor: str, *,
          firstboot: bool = False, log: Callable[[str], None] = print, desired: dict | None = None,
          preuve: dict | None = None) -> list[dict]:
    """Applique les sections demandées, dans l'ordre système → (réseau au 1er démarrage) → compte admin → annuaire
    Keycloak → secrets → stockage (1er démarrage) → mots de passe SMB → jonction AD → HA → (réseau en essai, interface).
    Renvoie un compte rendu par section ; une section en échec n'empêche pas les suivantes (sauf le réseau du premier
    démarrage, préalable à tout le reste). `preuve` : mot de passe de l'administrateur (auth.preuve_admin), pour que root
    approuve le compte et l'annuaire du fichier."""
    res: list[dict] = []

    def fait(key, ok, detail):
        res.append({'section': key, 'ok': ok, 'detail': detail})
        log(f'{"✔" if ok else "✖"} {TITRES.get(key, key)} : {detail}')

    def essai(key, fn):
        if key not in sections:
            return
        try:
            fait(key, True, fn())
        except Exception as e:
            fait(key, False, str(e))

    def systeme():
        s = cfg.system
        args = {'hostname': s.hostname, 'timezone': s.timezone, 'ntp': s.ntp}
        call('host.set', {k: v for k, v in args.items() if v is not None})
        return ', '.join(f'{k} {v}' for k, v in args.items() if v is not None) or 'rien à changer'

    def reseau_direct():
        doc = reseau_cible(cfg, call)
        call('net.direct', {'config': doc}, timeout=300)
        return 'réseau appliqué'

    def reseau_essai():
        doc = reseau_cible(cfg, call)
        r = call('net.try', {'config': doc, 'timeout': 120}, timeout=180)
        return f'essai réseau lancé, à confirmer avant {r.get("deadline", "120 s")}' if isinstance(r, dict) else 'essai réseau lancé'

    def admin():
        with administration.prouver(preuve, comptes=[cfg.admin.username]):
            return _admin()

    def _admin():
        a, s = cfg.admin, administration.en_place()
        noms = s.acces.admins_locaux()
        if sec.admin_totp:
            administration.poser_compte(s, a.username, a.password_hash, sec.admin_totp, 'on')
            return f'compte {a.username} créé avec son TOTP'
        if a.username in noms:
            administration.poser_compte(s, a.username, a.password_hash)
            return f'mot de passe du compte {a.username} remplacé (double authentification inchangée)'
        if noms:
            raise ValueError('nouveau compte sans secret TOTP : refusé (il ne pourrait pas se connecter)')
        administration.poser_compte(s, a.username, a.password_hash, etat='pending')
        return f'compte {a.username} créé : double authentification à enregistrer à la première connexion (QR code)'

    def annuaire():
        out = []
        d = cfg.directory
        if d.oidc:
            with administration.prouver(preuve, connexions=['oidc']):
                administration.poser_oidc_fichier(administration.en_place(), d.oidc.model_dump(), sec.oidc_client_secret)
            out.append(f'OIDC {"activé" if d.oidc.enabled else "désactivé"} ({d.oidc.issuer or "sans émetteur"})')
        return '; '.join(out) or 'rien à changer'

    def secrets_simples():
        n = 0
        for ref, v in sec.chap.items():
            call('secret.set', {'ref': ref, 'value': v})
            n += 1
        if sec.update_token:
            db.write_secret('update-token', sec.update_token)
            n += 1
        return f'{n} secret(s) enregistré(s)'

    def stockage():
        d = cfg.storage.model_dump()
        p = call('plan', {'desired': d}, timeout=600)
        confirm = list(p.get('confirm') or [])
        if confirm and not cfg.options.wipe_disks:
            raise ValueError('le plan efface des données (' + ', '.join(confirm) + ') : options.wipe_disks: true requis '
                             'au premier démarrage')
        r = call('apply', {'desired': d, 'hash': p['hash'], 'confirm': confirm}, timeout=7200)
        if r.get('result') != 'applied':
            raise ValueError(f'plan défait : {r.get("error")}')
        db.add_revision(actor, 'fichier de configuration (premier démarrage)', d, p, r, 'applied')
        return f'{len(p.get("units") or [])} unité(s) appliquée(s)'

    def mots_de_passe():
        faits, sautes = [], []
        for u, pw in sec.user_passwords.items():
            try:
                call('user.password', {'name': u, 'password': pw})
                faits.append(u)
            except Exception:
                sautes.append(u)       # utilisateur pas encore créé (stockage appliqué ensuite par le plan)
        return f'{len(faits)} mot(s) de passe SMB' + (f' ; non posés (utilisateur absent) : {", ".join(sautes)}'
                                                     if sautes else '')

    def ad():
        a = cfg.directory.ad
        if not (a.user and sec.ad_password):
            raise ValueError('compte de jonction (directory.ad.user) et mot de passe (secrets.ad_password) requis')
        st = call('ad.status')
        if st.get('mode') == 'ad':
            if st.get('realm') == a.realm:
                return f'déjà joint à {a.realm}'
            raise ValueError(f'déjà joint à {st.get("realm")}')
        call('ad.join', {'realm': a.realm, 'user': a.user, 'password': sec.ad_password, 'ou': a.ou}, timeout=900)
        return f'joint à {a.realm}'

    def ha():
        if call('ha.status').get('enabled'):
            raise ValueError('haute disponibilité déjà configurée')
        p = cfg.ha.model_dump(mode='json', exclude_none=True)
        if cfg.ha.mode == 'rejoindre':
            if not sec.ha_jeton:
                raise ValueError('jeton d\'appairage (secrets.ha_jeton) requis')
            p['jeton'] = sec.ha_jeton
        confirm = [d for d in (cfg.ha.disk, cfg.ha.disk_b) if d]
        if firstboot and not cfg.options.wipe_disks:
            raise ValueError('le disque répliqué est effacé : options.wipe_disks: true requis au premier démarrage')
        r = call('ha.setup', {'params': p, 'confirm': confirm}, timeout=3600)
        return f'nœud {r.get("node")} : {r.get("role")}'

    if cfg.system:
        essai('system', systeme)
    if firstboot and cfg.network:
        essai('network', reseau_direct)
    if cfg.admin:
        essai('admin', admin)
    if cfg.directory and cfg.directory.oidc:
        essai('directory', annuaire)
    if sec.chap or sec.update_token:
        essai('secrets', secrets_simples)
    if firstboot and cfg.storage:
        essai('storage', stockage)
    if sec.user_passwords:
        essai('secrets', mots_de_passe)
    if cfg.directory and cfg.directory.ad:
        essai('directory', ad)
    if cfg.ha:
        essai('ha', ha)
    if not firstboot and cfg.network:
        essai('network', reseau_essai)
    return res
