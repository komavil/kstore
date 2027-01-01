"""Premier démarrage : réglages donnés à l'installation, lus une seule fois (kstore-ctl firstboot, root).

Sources, dans cet ordre (la première trouvée gagne) :
  1. fichier de setup d'une clé USB ou d'un CD « KSTORE-CFG » / « CIDATA » (page kstore-setup.html, format commun des appliances,
     ksocle/setup.py) ; refusé, il est ignoré et signalé (alerte « fichier-setup », console) ;
  2. /etc/kstore/installation.json : réponses données à l'installateur de l'ISO, ou fichier de setup qu'il y a recopié ;
  3. outil de déploiement (plugin vCenter), configuration complète au format « kstore-config » : /etc/kstore/install-config.yaml, que
     l'installateur tire de l'emplacement réservé de l'ISO, ou propriété guestinfo.kstore.config (YAML ou base64:<…>). Une carte y est
     désignée par son nom ou son adresse MAC. Phrase de passe des secrets chiffrés : install-config.pass, guestinfo.kstore.passphrase ;
  4. propriétés OVF communes des appliances (docs/socle-appliances-acces-admin.md du workspace) :
     kstore.hostname, kstore.mgmt_nic (carte de management : numéro, 1 = première carte de la VM, ou adresse MAC ;
     1.9.3), kstore.ip (IPv4/préfixe, vide = DHCP), kstore.gateway, kstore.dns, kstore.domain, kstore.ntp,
     kstore.admin_user, kstore.admin_password, kstore.admin_totp (double authentification, défaut false).
Stockage et haute disponibilité : dans l'interface, ou par la restauration d'une sauvegarde.

Appliance immuable : les sources 2 et 3 du disque de données ne sont plus lues après le premier démarrage, et rien n'est rejoué sur une
machine enrôlée, même si le compte rendu a été effacé du disque de données (kstore/scelles.py).

Appliqué une seule fois (source illisible : essai refait au démarrage suivant ; coupure au milieu : rejoué
en entier) : compte rendu dans /var/lib/kstore/config-firstboot.json (lu par GET /api/config/firstboot),
journal d'audit « config.firstboot ». Les fichiers d'installation sont ensuite effacés (empreinte du mot de passe).
"""
from __future__ import annotations

import base64
import glob
import json
import os
import re
import shutil
import subprocess
import time

from . import configfile as cf

VAR = '/var/lib/kstore'
REPORT = f'{VAR}/config-firstboot.json'
INSTALL = '/etc/kstore/install-config.yaml'
INSTALL_PASS = '/etc/kstore/install-config.pass'
REPONSES = '/etc/kstore/installation.json'
LABEL = 'KSTORE'
# réglage propre à kstore dans la page de setup (packaging/setup/setup.json : même motif)
SETUP_PLUS = ({'cle': 'mgmt_nic', 'motif': r'^(?:[1-9][0-9]?|[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})$'},)


def _rpc(cle: str) -> str | None:
    outil = shutil.which('vmware-rpctool')
    if not outil:
        return None
    p = subprocess.run([outil, f'info-get {cle}'], capture_output=True, text=True, timeout=10)
    v = p.stdout.strip()
    return v if p.returncode == 0 and v else None


def _ovf() -> dict:
    xml = _rpc('guestinfo.ovfEnv')
    if not xml:
        return {}
    return ovf_props(xml)


def ovf_props(xml: str) -> dict:
    """Propriétés kstore.* de l'environnement OVF (valeurs XML décodées : &amp; &lt; &quot;… d'un mot de passe)."""
    import html
    return {k: html.unescape(v) for k, v in
            re.findall(r'<Property[^>]*oe:key="(kstore\.[a-z_]+)"[^>]*oe:value="([^"]*)"', xml)}


# ------------------------------------------------------------------ propriétés OVF communes des appliances (1.7.4)
SOURCE_OVF_SIMPLE = 'propriétés OVF (nom, réseau, compte admin)'
SOURCE_SETUP = 'fichier de setup'
SOURCE_REPONSES = 'installation (ISO)'
REPONSES_CLES = ('hostname', 'mgmt_nic', 'ip', 'gateway', 'dns', 'domain', 'ntp', 'timezone', 'syslog', 'language', 'admin_user', 'admin_hash',
                 'admin_totp', 'root_password')
OVF_SIMPLES = ('hostname', 'mgmt_nic', 'ip', 'gateway', 'dns', 'domain', 'ntp', 'admin_user', 'admin_password', 'admin_totp', 'root_password')


def ovf_simples(o: dict) -> dict:
    """Valeurs non vides des propriétés communes (kstore.hostname…), sans le préfixe."""
    return {k: o[f'kstore.{k}'].strip() for k in OVF_SIMPLES if (o.get(f'kstore.{k}') or '').strip()}


def vrai(v: str | None) -> bool:
    return (v or '').strip().lower() in ('true', '1', 'yes', 'oui', 'on')


def _liste(v: str | None) -> list[str]:
    return [x for x in re.split(r'[\s,;]+', v or '') if x]


def doc_ovf(v: dict) -> dict | None:
    """Document de configuration (système, réseau de management, compte admin avec TOTP) tiré des propriétés communes.
    Le compte sans double authentification (admin_totp false) n'est pas dans le document : il est créé par
    admin_ovf(), le format du fichier n'ayant pas ce cas."""
    d: dict = {'format': cf.FORMAT, 'version': cf.VERSION, 'meta': {'generator': 'kstore (propriétés OVF)'}}
    sy = {}
    if v.get('hostname'):
        sy['hostname'] = v['hostname']
    if v.get('ntp'):
        sy['ntp'] = _liste(v['ntp'])
    if v.get('timezone'):
        sy['timezone'] = v['timezone']
    if sy:
        d['system'] = sy
    if any(v.get(k) for k in ('ip', 'gateway', 'dns', 'domain')):
        m: dict = {'mode': 'static' if v.get('ip') else 'dhcp'}
        # 1.9.3 : carte désignée par son ordre ou sa MAC (kstore.mgmt_nic), jamais par la route par défaut
        nom = _carte(v.get('mgmt_nic'))
        if nom:
            m['interface'] = nom
        if v.get('ip'):
            m['address'] = v['ip']
        if v.get('gateway'):
            m['gateway'] = v['gateway']
        if v.get('dns'):
            m['dns'] = _liste(v['dns'])
        if v.get('domain'):
            m['search'] = _liste(v['domain'])
        d['network'] = {'management': m}
    empreinte = v.get('admin_hash') or ''
    if not empreinte and vrai(v.get('admin_totp')) and len(v.get('admin_password') or '') >= 12:
        from ksocle.admin.acces import hacher
        empreinte = hacher(v['admin_password'])
    if empreinte and vrai(v.get('admin_totp')):
        d['admin'] = {'username': v.get('admin_user') or 'kstore-admin', 'password_hash': empreinte}
    if v.get('syslog'):
        hote, _, port = v['syslog'].partition(':')
        d['storage'] = {'format': 1, 'syslog': {'host': hote, 'port': int(port or 514)}}
    return d if len(d) > 3 else None


def _carte(choix: str | None) -> str | None:
    """Nom de la carte de management désignée (kstore.mgmt_nic : numéro ou MAC, défaut 1) d'une VM déployée depuis
    l'OVA ; None sans choix ni environnement OVF (machine physique, clé USB : carte de la route par défaut) ou si la
    carte est introuvable."""
    from . import cartes
    macs = cartes.adaptateurs_ovf(cartes.ovf_env())
    if not macs and not choix:
        return None
    return cartes.choisir_ou_1(choix, macs, cartes.ethernets())[0]


def admin_ovf(v: dict, console: bool = True) -> dict | None:
    """Compte admin des propriétés OVF. Sans TOTP : créé directement (connexion par mot de passe). Avec TOTP : préparé
    par le document (doc_ovf), enrôlé à la première connexion avec QR code. Image Raspberry ou clé
    USB : le compte console kstore-ops prend le même mot de passe. Résultat au format
    des sections du compte rendu, ou None sans mot de passe."""
    pw, empreinte = v.get('admin_password') or '', v.get('admin_hash') or ''
    if not pw and not empreinte:
        return None
    user = v.get('admin_user') or 'kstore-admin'
    if not re.fullmatch(cf.ADMIN, user):
        return {'section': 'admin', 'ok': False,
                'detail': f'identifiant {user} refusé (minuscules, 3 à 32 caractères) : code de premier accès en console'}
    if not empreinte and len(pw) < 12:
        return {'section': 'admin', 'ok': False,
                'detail': 'mot de passe de moins de 12 caractères : compte non créé, code de premier accès en console'}
    out = []
    if not vrai(v.get('admin_totp')):
        from ksocle.admin.acces import hacher

        from . import administration
        s = administration.en_place()
        if not s.acces.besoin_enrolement():
            out.append('un compte admin existe déjà : inchangé')
        else:
            administration.poser_compte(s, user, empreinte or hacher(pw), etat='off')
            out.append(f'compte {user} créé, sans double authentification (connexion par mot de passe)')
    else:
        out.append(f'compte {user} : double authentification à enrôler à la première connexion (QR code)')
    from . import socle_kstore
    if console and pw and not socle_kstore.actif():
        try:
            subprocess.run(['id', 'kstore-ops'], check=True, capture_output=True)
            subprocess.run(['chpasswd'], input=f'kstore-ops:{pw}\n', text=True, check=True, capture_output=True)
            subprocess.run(['usermod', '-U', 'kstore-ops'], check=False, capture_output=True)
            out.append('compte console kstore-ops : même mot de passe')
        except (OSError, subprocess.CalledProcessError):
            out.append('compte console kstore-ops absent : mot de passe console inchangé')
    return {'section': 'admin', 'ok': True, 'detail': ' ; '.join(out)}


def root_ovf(v: dict) -> dict | None:
    """Mot de passe root de l'appliance donné au déploiement ; un refus n'arrête rien, il se définit ensuite dans l'interface."""
    from . import socle_kstore
    if not v.get('root_password') or not socle_kstore.actif():
        return None
    s = socle_kstore.socle()
    try:
        s._acces().root_mot_de_passe(v['root_password'], 'première mise en service', s.CONSOLE)
    except Exception as e:  # noqa: BLE001
        raison = str(e)[:300]
        socle_kstore.alerte('kstore-root', 'warn', f'mot de passe root du déploiement refusé : {raison}\nroot password of the deployment rejected: {raison}',
                            ('Mot de passe root non défini', 'Root password not set'))
        return {'section': 'root', 'ok': False, 'detail': f'mot de passe root du déploiement refusé : {raison}'}
    return {'section': 'root', 'ok': True, 'detail': 'mot de passe root défini'}


def _sans_disques(storage: dict) -> dict | None:
    """Après une réinitialisation (kstore/reinit.py) : du stockage donné au déploiement, seul le renvoi syslog est repris ; aucun disque
    n'est jamais effacé ni recréé."""
    return {'format': 1, 'syslog': storage['syslog']} if storage.get('syslog') else None


def _decode(v: str) -> str:
    """Valeur de propriété : YAML direct, ou « base64:… » (les propriétés vSphere tiennent sur une ligne)."""
    if v.startswith('base64:'):
        return base64.b64decode(v[7:]).decode('utf-8')
    return v.replace('\\n', '\n') if '\n' not in v and '\\n' in v else v


def valider_simples(v: dict) -> dict:
    """Réponses simples → document accepté par les règles de kstore ; ConfigError sinon."""
    from . import cartes
    choix = v.get('mgmt_nic') or ''
    if choix and not (choix.isdigit() and int(choix) > 0 or cartes.MAC.match(choix.lower().replace('-', ':'))):
        raise cf.ConfigError(f'carte de management « {choix} » : numéro (1, 2…) ou adresse MAC attendus')
    d = doc_ovf(v) or {'format': cf.FORMAT, 'version': cf.VERSION}
    cf.load(json.dumps(d))
    if v.get('admin_user') and not re.fullmatch(cf.ADMIN, v['admin_user']):
        raise cf.ConfigError(f'identifiant {v["admin_user"]} refusé (minuscules, 3 à 32 caractères)')
    return d


def fichier_setup(signaler: bool = True) -> tuple[dict | None, dict | None]:
    """Fichier de setup branché : (réponses, None) ; (None, None) sans fichier ; (None, raison {'fr', 'en'}) s'il est refusé : ni
    l'installation ni le démarrage n'en sont empêchés."""
    from ksocle import setup

    from . import socle_kstore
    try:
        r = setup.charger('kstore', LABEL, SETUP_PLUS)
        if r is None:
            return None, None
        v = {k.partition('.')[2]: x for k, x in r[1].items()}
        valider_simples(v)
        return v, None
    except setup.SetupErreur as e:
        raison = {'fr': e.texte('fr')[:500], 'en': e.texte('en')[:500]}
    except Exception as e:  # noqa: BLE001 - jamais bloquant, quelle que soit la cause
        raison = {'fr': str(e)[:500], 'en': str(e)[:500]}
    if signaler:
        try:
            socle_kstore.alerte('fichier-setup', 'warn', f'Rien n\'en a été appliqué : {raison["fr"]}\nNothing was applied from it: {raison["en"]}',
                                ('Fichier de setup refusé', 'Setup file rejected'))
        except Exception as e:  # noqa: BLE001
            print(f'kstore : alerte non enregistrée : {e}', flush=True)
        print(f'kstore : fichier de setup refusé : {raison["fr"]}', flush=True)
    return None, raison


def reponses() -> dict | None:
    """Réponses laissées par l'installateur de l'ISO ; jamais au travers d'un lien, clés connues seulement."""
    try:
        with open(os.open(REPONSES, os.O_RDONLY | os.O_NOFOLLOW), encoding='utf-8') as f:
            d = json.loads(f.read(65536))
    except (OSError, ValueError):
        return None
    return {k: d[k] for k in REPONSES_CLES if isinstance(d.get(k), str) and d[k]} if isinstance(d, dict) else None


def par_mac(texte: str) -> str:
    """Cartes désignées par leur adresse MAC (outil de déploiement qui ne connaît que la BMC du serveur) → nom de la carte. MAC absente de la
    machine : erreur qui la nomme."""
    from . import cartes
    d, vues = cf.parse_text(texte), []
    noms = {m: n for n, m, _ in cartes.ethernets()}

    def nom(x):
        if isinstance(x, dict):
            return {k: nom(v) for k, v in x.items()}
        if isinstance(x, list):
            return [nom(v) for v in x]
        if isinstance(x, str) and cartes.MAC.match(x.lower()):
            vues.append(x)
            if x.lower() not in noms:
                raise cf.ConfigError(f'aucune carte réseau d\'adresse {x} sur cette machine')
            return noms[x.lower()]
        return x
    d = nom(d)
    return json.dumps(d) if vues else texte


def find(deposees: bool = False) -> tuple[str, str, str | None, dict | None] | None:
    """(texte, source, phrase de passe, réponses simples) de la première source trouvée, ou None. deposees : seulement ce que l'installateur a
    laissé sur le disque de données."""
    v = None if deposees else fichier_setup()[0]
    source = SOURCE_SETUP
    if v is None and (v := reponses()):
        source = SOURCE_REPONSES
    if v is None:
        if os.path.isfile(INSTALL):
            pas = open(INSTALL_PASS).read().strip() if os.path.isfile(INSTALL_PASS) else None
            return open(INSTALL, encoding='utf-8').read(), 'installation (outil de déploiement)', pas, None
        if deposees:
            return None
        g = _rpc('guestinfo.kstore.config')
        if g:
            return _decode(g), 'propriété guestinfo.kstore.config', _rpc('guestinfo.kstore.passphrase'), None
        v, source = ovf_simples(_ovf()), SOURCE_OVF_SIMPLE
        if not set(v) - {'mgmt_nic'}:      # kstore.mgmt_nic seule (valeur par défaut 1) : rien à configurer
            return None
    # compte sans TOTP seul : document sans section, le compte est créé par admin_ovf()
    return json.dumps(doc_ovf(v) or {'format': cf.FORMAT, 'version': cf.VERSION}), source, None, v


def rendre_au_service():
    """La base et les secrets écrits par root appartiennent à l'utilisateur de l'API ; jamais au travers d'un lien."""
    import pwd
    try:
        p = pwd.getpwnam('kstore')
    except KeyError:
        return
    for f in glob.glob(f'{VAR}/kstore.db*') + [f'{VAR}/secrets'] + glob.glob(f'{VAR}/secrets/*') + [REPORT]:
        if os.path.lexists(f):
            os.chown(f, p.pw_uid, p.pw_gid, follow_symlinks=False)


def _a_faire() -> bool:
    """Aucun compte rendu, ou celui d'une source qui n'a pas pu être lue : rien n'a été appliqué, rien n'est perdu."""
    try:
        with open(REPORT, encoding='utf-8') as f:
            return json.load(f).get('a_rejouer') is True
    except FileNotFoundError:
        return True
    except (OSError, ValueError, AttributeError):
        return False


def run(call, reprise: bool = False) -> dict | None:
    """Lit et applique le fichier (une seule fois). call : client du moteur root (kstore-ctl). reprise : système réinstallé, disque de
    données gardé ; seuls le nom et le réseau donnés à l'installateur s'appliquent, comptes et stockage restent ceux des données."""
    if not reprise and not _a_faire():
        return None
    try:
        trouve = find(deposees=reprise)
    except Exception as e:
        trouve = None
        rapport = {'found': False, 'error': f'source illisible : {e}', 'a_rejouer': True, 'ts': int(time.time())}
        _ecrire(rapport)
        return rapport
    if not trouve:
        return None
    texte, source, pas, simples = trouve
    rapport = {'found': True, 'source': source, 'ts': int(time.time()), 'sections': []}
    os.environ.setdefault('KSTORE_VAR', VAR)
    from .api import cfgfile, db
    try:
        cfg = cf.load(texte if simples is not None else par_mac(texte))
        sec = cf.decrypt_secrets(cfg.secrets, pas)
    except cf.ConfigError as e:
        rapport['error'] = str(e)
        print(f'kstore : fichier de configuration refusé ({source}) : {e}', flush=True)
        _ecrire(rapport)
        return rapport
    print(f'kstore : fichier de configuration trouvé ({source})', flush=True)
    m = cfg.network.management if cfg.network else None
    if m is not None and not m.interface and source != 'installation (outil de déploiement)':
        # 1.9.3 : réseau de management sans carte nommée : la carte 1 de la VM (ou kstore.mgmt_nic), jamais celle de
        # la route par défaut (un DHCP qui répond sur une autre carte y mettait l'IP de management)
        nom = _carte((simples or {}).get('mgmt_nic') or _ovf().get('kstore.mgmt_nic'))
        if nom:
            cfg.network.management = m.model_copy(update={'interface': nom})
            print(f'kstore : réseau de management sur la carte {nom}', flush=True)
    from . import reinit
    if cfg.storage is not None and os.path.lexists(reinit.MARQUE):
        reste = _sans_disques(cfg.storage.model_dump())
        cfg.storage = type(cfg.storage).model_validate(reste) if reste else None
        print('kstore : appliance réinitialisée : disques du fichier de configuration ignorés ; ils reviennent en restaurant une sauvegarde de l\'application', flush=True)
    sections = [k for k in cfgfile.TITRES if k == 'secrets' or getattr(cfg, k, None) is not None]
    if reprise:
        sections, simples = [k for k in sections if k in ('system', 'network')], None
    rapport['sections'] = cfgfile.apply(cfg, sec, sections, call, 'premier démarrage (fichier de configuration)',
                                        firstboot=True, log=lambda m: print(m, flush=True))
    if simples is not None:
        if simples.get('language') in ('fr', 'en'):
            from .agent.sysrun import write_atomic
            write_atomic(f'{VAR}/langue', simples['language'] + '\n', 0o644)
        try:
            r = admin_ovf(simples)
        except Exception as e:
            r = {'section': 'admin', 'ok': False, 'detail': f'compte admin des propriétés OVF : {e}'}
        if r:
            rapport['sections'] = [x for x in rapport['sections'] if x['section'] != 'admin'] + [r]
            print(f'{"✔" if r["ok"] else "✖"} Compte admin local : {r["detail"]}', flush=True)
        if r := root_ovf(simples):
            rapport['sections'].append(r)
            print(f'{"✔" if r["ok"] else "✖"} Mot de passe root : {r["detail"]}', flush=True)
    rapport['ok'] = all(x['ok'] for x in rapport['sections'])
    db.audit('premier démarrage', 'console', 'config.firstboot', source,
             {'resultats': rapport['sections']}, result='ok' if rapport['ok'] else 'partiel')
    _ecrire(rapport)
    for f in (INSTALL, INSTALL_PASS, REPONSES, reinit.MARQUE):
        if os.path.lexists(f):
            os.unlink(f)
    return rapport


def _ecrire(r: dict):
    from .agent.sysrun import write_atomic
    write_atomic(REPORT, json.dumps(r, ensure_ascii=False, indent=1), 0o640)     # nom imprévisible : le dossier est au service
    rendre_au_service()
