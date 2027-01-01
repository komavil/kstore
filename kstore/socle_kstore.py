"""kstore sur le socle « OS immuable » (1.8.0) : intégration de kstore au socle commun des appliances
(/usr/lib/socle-immuable, docs/socle-os-immuable.md du workspace ; README, section « Système immuable »).

Le socle fournit l'image système vérifiée (dm-verity), les emplacements A/B (systemd-sysupdate, systemd-boot et ses
compteurs d'essais), la racine en RAM, la partition de configuration (versions signées) et le disque de données. kstore
y branche :
  - socle-appliquer (avant le réseau et le moteur) : la dernière version signée du fichier de configuration déclaratif
    (format kstore-config, validé par son schéma) est réappliquée à l'identique — système (nom, fuseau, NTP), réseau
    (netplan, pare-feu), état de stockage désiré (volumes, partages NFS/SMB, cibles iSCSI/NVMe-TCP, utilisateurs…) que
    le moteur rétablit à son démarrage ; une version modifiée hors de l'interface (signature fausse) est refusée ;
  - l'enregistrement automatique de la configuration après chaque changement (API : export → nouvelle version signée) ;
  - santé du démarrage (API + moteur), alertes, accord du redémarrage « nettoyage » (un nœud HA après l'autre),
    questions de l'installateur (ISO).
État de l'appli conservé sur le disque de données (SOCLE_PERSISTE de app.conf) : /etc/kstore (certificats, clés, réglages
HA, secrets), /var/lib/kstore (base, comptes, journal d'audit), /var/lib/kstore-agent (état appliqué), /var/lib/kstore-ha (plan de « Mettre à jour le cluster », 1.9.9), /var/lib/samba
(comptes SMB, jonction AD) ; tout le reste de /etc est reconstruit à chaque démarrage depuis ces données et le fichier.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
import sys
import time

ETC = '/etc'
RAPPORT = '/run/kstore/socle-appliquer.json'


def actif() -> bool:
    try:
        return 'boot=socle' in open('/proc/cmdline').read().split()
    except OSError:
        return False


def socle():
    """Module du socle, chargé par ksocle.appliance.moteur."""
    from . import appliance
    return appliance.SOCLE()


def messages_socle():
    """Catalogue anglais des messages du socle ; None hors appliance ou illisible : message en français."""
    from . import appliance
    try:
        return appliance.moteur._catalogue()
    except Exception:  # noqa: BLE001
        return None


def _ecrire(p: str, t: str, mode=0o644):
    from .agent.sysrun import write_atomic
    os.makedirs(os.path.dirname(p), exist_ok=True)
    write_atomic(p, t, mode)


# ============================================================================================== au démarrage
def stockage_au_demarrage(signee: dict, actuel: dict | None, cluster: bool) -> dict:
    """Nœud de cluster : l'état commun, recopié entre les nœuds, fait foi ; une version signée en retard n'en retire jamais un volume."""
    return actuel if cluster and actuel is not None else garder_retires(signee, actuel)


def appliquer_demarrage() -> dict:
    """kstore-ctl socle-appliquer (unité kstore-socle-appliquer, avant systemd-networkd et le moteur)."""
    r = _appliquer_demarrage()
    if actif():
        from . import voie
        with contextlib.suppress(OSError):                   # le moteur la pose aussi
            voie.suspendre_essai()
        from .agent import persistants
        persistants.ecarter()
    return r


def _appliquer_demarrage() -> dict:
    """Dernière version signée valable, choisie et alertes levées par ksocle.appliance.cycle ; compte rendu gardé dans RAPPORT
    pour la page Système immuable."""
    from . import appliance
    from .agent import hascelle
    hascelle.controler()                    # clé et membres du cluster, avant le réseau et kstore-ha
    s, r = socle(), {'ts': int(time.time()), 'sections': [], 'refusees': [], 'version': None}
    try:
        c = appliance.cycle.demarrage()
        r.update(version=c['n'], refusees=c['refusees'], cle_absente=c['cle_absente'], indisponible=c['indisponible'],
                 sections=c.get('sections') or [])
        cc = s.config_courante()
        r['retour_arriere'] = bool(cc.get('retour_arriere'))
        ech = cc.get('echec_enregistrement')
        if isinstance(ech, dict):
            # l'état de kstore avait changé sans nouvelle version signée : celle réappliquée ici est plus ancienne
            r['echec_enregistrement'] = ech
            quand = time.strftime('%Y-%m-%d %H:%M', time.localtime(int(ech.get('depuis') or ech.get('ts') or 0)))
            s.alerte('socle-config-enregistrement', 'danger',
                     f'configuration : l\'enregistrement échouait depuis le {quand} ({ech.get("erreur") or "erreur inconnue"}) ; '
                     f'version {c["n"] or "aucune"} réappliquée, les changements faits depuis ne sont pas dedans')
        if c['n'] is None:
            nommer_par_defaut()
            r['detail'] = ('aucune configuration enregistrée (premier démarrage : fichier de configuration d\'installation, propriétés OVF '
                           'ou assistant)' if c['etat'] == 'aucune' else
                           'disque de données absent ou refusé : configuration signée invérifiable, aucune version appliquée' if c['indisponible'] else
                           'clé de signature de la configuration absente : aucune version appliquée' if c['cle_absente'] else
                           'aucune version à signature valable : configuration illisible, rien n\'est appliqué ni enregistré')
            print(r['detail'], flush=True)
        else:
            r['ok'] = all(x['ok'] for x in r['sections'])
    except Exception as e:  # noqa: BLE001 - le démarrage continue, la page montre la raison
        r.update(ok=False, detail=f'configuration signée non appliquée : {erreur_sans_valeur(e)}')
        print(r['detail'], flush=True)
        s.alerte('socle-config-invalide', 'danger', r['detail'])
    _ecrire(RAPPORT, json.dumps(r, ensure_ascii=False, indent=1))
    return r


def nommer(h: str) -> None:
    """Nom de la machine : /etc (en RAM) et noyau."""
    _ecrire(f'{ETC}/hostname', h + '\n')
    hosts = open(f'{ETC}/hosts').read() if os.path.exists(f'{ETC}/hosts') else ''
    hosts = re.sub(r'^127\.0\.1\.1\s.*$', f'127.0.1.1\t{h}', hosts, flags=re.M)
    if '127.0.1.1' not in hosts:
        hosts += f'127.0.1.1\t{h}\n'
    _ecrire(f'{ETC}/hosts', hosts)
    _ecrire(f'{ETC}/mailname', h + '\n')
    subprocess.run(['hostname', h], check=False)


def nommer_par_defaut() -> None:
    """Machine neuve ou réinitialisée : « kstore » au lieu de « localhost », jusqu'au nom du premier démarrage ou de l'assistant."""
    if not (os.path.exists(f'{ETC}/hostname') and open(f'{ETC}/hostname').read().strip()):
        nommer('kstore')


def ecrire_systeme(cfg) -> list[dict]:
    """Version signée écrite dans le système (/etc est en RAM), avant le réseau et le moteur ; compte rendu par section."""
    from .agent import network
    from .schema import DesiredState
    sections: list[dict] = []

    def fait(sec, ok, detail):
        sections.append({'section': sec, 'ok': ok, 'detail': detail})
        print(f'{"✔" if ok else "✖"} {sec} : {detail}', flush=True)
    # système
    if cfg.system:
        try:
            out = []
            h = cfg.system.hostname
            if h:
                nommer(h)
                out.append(f'nom {h}')
            tz = cfg.system.timezone
            if tz and re.fullmatch(r'[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}', tz) and os.path.exists(f'/usr/share/zoneinfo/{tz}'):
                if os.path.lexists(f'{ETC}/localtime'):
                    os.unlink(f'{ETC}/localtime')
                os.symlink(f'/usr/share/zoneinfo/{tz}', f'{ETC}/localtime')
                _ecrire(f'{ETC}/timezone', tz + '\n')
                out.append(f'fuseau {tz}')
            if cfg.system.ntp:
                from . import heure
                _ecrire(heure.fichier(), heure.texte(cfg.system.ntp, heure.moteur()))
                out.append(f'NTP {", ".join(cfg.system.ntp)}')
            fait('system', True, ', '.join(out) or 'rien')
        except Exception as e:
            fait('system', False, str(e))
    # réseau (mêmes contrôles que la page Réseau : validation, netplan generate dans une racine de test)
    if cfg.network and cfg.network.full:
        try:
            c = network.validate(cfg.network.full.model_dump(mode='json', exclude_none=True))
            y = network.netplan_yaml(c)
            for f in os.listdir(network.NETPLAN_DIR):
                if f.endswith('.yaml') and f != os.path.basename(network.NETPLAN_FILE):
                    os.unlink(os.path.join(network.NETPLAN_DIR, f))
            _ecrire(network.NETPLAN_FILE, y, 0o600)
            _ecrire(network.NFT_FILE, network.nft_conf(c['firewall']), 0o600)
            _ecrire(network.API_ENV, f"KSTORE_BIND={c['web_listen'] or '0.0.0.0'}\n")
            _ecrire(network.NET_CONFIG, json.dumps(c, indent=1))
            subprocess.run(['netplan', 'generate'], check=True, capture_output=True, text=True)
            fait('network', True, f'{len(c.get("ethernets") or [])} carte(s), {len(c.get("bonds") or [])} bond(s), '
                                  f'{len(c.get("vlans") or [])} VLAN(s)')
        except Exception as e:
            fait('network', False, str(e))
    # état de stockage désiré : rétabli par le moteur à son démarrage (engine.startup → retablir_tout)
    if cfg.storage is not None:
        try:
            from .agent import engine, ha
            try:
                actuel = json.loads(open(engine.APPLIED).read()) if os.path.exists(engine.APPLIED) else None
            except (OSError, ValueError):
                actuel = None
            if actuel is not None and DesiredState.model_validate(actuel) == DesiredState():
                actuel = None                  # machine sans stockage déclaré : version reprise entière
            d = DesiredState.model_validate(stockage_au_demarrage(cfg.storage.model_dump(), actuel, ha.enabled()))
            _ecrire(engine.APPLIED, d.model_dump_json(indent=1), 0o600)
            fait('storage', True, f'{len(d.volumes)} volume(s), {len(d.nfs_exports)} export(s) NFS, '
                                  f'{len(d.smb_shares)} partage(s) SMB, {len(d.users)} utilisateur(s)')
        except Exception as e:
            fait('storage', False, str(e))
    # annuaire AD (jonction gardée dans /var/lib/samba et /etc/kstore/directory.json) : fichiers système reconstruits
    try:
        from .agent import identity, shares
        d = json.loads(open(shares.DIRECTORY).read()) if os.path.exists(shares.DIRECTORY) else {}
        if d.get('mode') == 'ad' and d.get('realm'):
            _ecrire(identity.KRB5, identity._krb5(d['realm']))
            identity._nss(True)
            fait('directory', True, f'jonction {d["realm"]} : krb5.conf et nsswitch.conf reconstruits')
    except Exception as e:
        fait('directory', False, str(e))
    return sections


def minuteries_demarrage():
    """Moteur démarré (système immuable) : minuteries écrites par kstore dans /etc/systemd/system recréées depuis leurs
    réglages (sauvegarde de l'application, rapport programmé)."""
    from .agent import appbackup
    try:
        appbackup.ecrire_timer(appbackup.config())
    except Exception as e:
        print(f'minuterie de sauvegarde de l\'application : {e}', flush=True)


# ============================================================================================== crochets du socle
def coupee() -> bool:
    """Interface d'administration coupée sur une faille d'un module de connexion (ksocle.coupure), état lu en root."""
    from ksocle.coupure import Coupure

    from . import administration
    from .api import db
    try:
        return Coupure(db.VAR, administration.RACINE_COUPURE, appli='kstore').coupee()
    except Exception as e:  # noqa: BLE001 - état illisible : le contrôle de santé suit son cours
        print(f'coupure : {e}', flush=True)
        return False


def sante(delai: int = 10) -> dict:
    """{'version', 'agent', 'coupee'} de l'API locale. Interface coupée volontairement : elle répond 503 à tout, contrôle de
    santé compris ; l'image n'est pas malade pour autant (sinon la version qui corrige la faille serait annulée). Le moteur est
    alors interrogé directement, il donne sa version. Exception : l'API ne répond pas."""
    import ssl
    import urllib.error
    import urllib.request
    ctx = ssl.create_default_context()       # contrôle local : certificat autosigné possible
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen('https://127.0.0.1/api/health', context=ctx, timeout=delai) as r:
            h = json.loads(r.read())
        return {'version': h.get('version'), 'agent': h.get('agent'), 'coupee': False}
    except urllib.error.HTTPError as e:
        if e.code != 503 or not coupee():
            raise
    from .api import agent
    try:
        p = agent.call('ping', timeout=delai) or {}
    except agent.AgentError as e:
        return {'version': None, 'agent': str(e) or 'injoignable', 'coupee': True}
    return {'version': p.get('version'), 'agent': 'ok', 'coupee': True}


def sain(attente: int = 900) -> int:
    """API et moteur de cette version répondent, et une mise en service par les seuls services n'a perdu aucun partage (SOCLE_SAIN de
    app.conf)."""
    from . import __version__, voie
    fin = time.time() + attente
    dernier, perdus_depuis = '', None
    while time.time() < fin:
        try:
            h = sante()
            if h['agent'] == 'ok':                           # le moteur aussi : l'ancien a pu rester derrière la nouvelle interface
                from .api import agent
                m = (agent.call('ping', timeout=10) or {}).get('version')
                h['version'] = h['version'] if m == __version__ else f'{h["version"]} (moteur {m})'
            perdus = voie.partages_perdus()
            if h['agent'] == 'ok' and h['version'] != __version__:
                dernier = f'version servie {h["version"]}, attendue {__version__}'
            elif h['agent'] == 'ok' and perdus:
                perdus_depuis = perdus_depuis or time.time()
                dernier = 'partages perdus : ' + ', '.join(perdus[:10])
                if time.time() - perdus_depuis > voie.PARTAGES_MAX:
                    break
            elif h['agent'] == 'ok':
                with contextlib.suppress(Exception):         # en service : l'alerte « mise à jour retenue » n'a plus d'objet
                    voie.plus_retenue()
                print(f'kstore {h["version"]} : API et moteur sains'
                      + (', interface d\'administration coupée volontairement' if h['coupee'] else ''), flush=True)
                return 0
            else:
                dernier = f'moteur : {h["agent"]}'
        except Exception as e:
            dernier = str(e)
        time.sleep(5)
    print(f'kstore non sain : {dernier}', flush=True)
    return 1


def alerte(code: str, niveau: str, message: str, titre: tuple[str, str] | None = None):
    """Alerte du socle → alertes kstore (tableau de bord, e-mail) et journal d'audit."""
    from .agent import alertes
    if code == 'socle-nettoyage' and '(demande)' in message:
        return                                               # l'administrateur qui l'a demandé a déjà la réponse
    if niveau == 'ok':
        try:
            alertes.lever(code)
        except Exception:
            pass
        return
    titres = {'socle-integrite': ('Contrôle d\'intégrité du système en échec', 'System integrity check failed'),
              'socle-config-refusee': ('Configuration modifiée hors de l\'interface : refusée', 'Configuration modified outside the interface: rejected'),
              'socle-config-invalide': ('Configuration enregistrée invalide', 'Saved configuration is invalid'),
              'socle-config-cle': ('Clé de signature de la configuration absente', 'Configuration signing key missing'),
              'socle-publication-ancienne': ('Publication ancienne : mises à jour non garanties',
                                             'Old publication: updates not guaranteed'),
              'socle-config-indisponible': ('Configuration signée invérifiable : disque de données absent ou refusé',
                                            'Signed configuration cannot be verified: data disk missing or rejected'),
              'socle-config-enregistrement': ('Enregistrement de la configuration en échec',
                                              'Configuration could not be saved'),
              'socle-config-retour-arriere': ('Configuration revenue en arrière hors de l\'interface',
                                              'Configuration rolled back outside the interface'),
              'socle-sante': ('Démarrage non sain', 'Unhealthy boot'),
              'socle-voie': ('Mise en service d\'une mise à jour', 'Update put into service'),
              'socle-voie-nextroot': ('Racine de redémarrage inattendue', 'Unexpected restart root'),
              'kstore-maj-retenue': ('Mise à jour installée mais pas en service', 'Update installed but not in service'),
              'socle-nettoyage': ('Redémarrage « nettoyage » non fait', 'Clean-up reboot not done')}
    fr, en = titre or titres.get(code, ('Système immuable', 'Immutable system'))
    try:
        alertes.signaler(code, {'fr': fr, 'en': en}, message[:4000], 'danger' if niveau == 'danger' else 'warn')
    except Exception as e:
        print(f'alerte non enregistrée : {e}', file=sys.stderr)


def nettoyage_pret(motif: str, reprise: int = 0) -> int:
    """Accord du redémarrage « nettoyage ». 0 = oui ; 75 = plus tard (le socle réessaie dans 10 min) ;
    1 = refus, pour un administrateur (« demande ») : il lit la raison et redemande. Remise à plus tard, sa demande redémarrerait la
    machine des heures après, quand elle sert de nouveau.
    Haute disponibilité : jamais deux nœuds ensemble, quel que soit le motif (planifie, integrite, demande) et à chaque reprise :
    copies à jour des deux côtés et accord de chaque autre nœud (agent/redemarrage.py). Un nœud actif qui redémarre est relayé
    par son pair (reprise automatique, comme une coupure franche mais avec l'arrêt ordonné de kstore-drbd-arret)."""
    from .cli import call
    non = 1 if motif == 'demande' else 75
    try:
        r = call('ha.redemarrage_reserver', {'motif': motif}, timeout=300)
    except (Exception, SystemExit) as e:                     # cli.call sort par SystemExit
        print(f'moteur injoignable ou en échec : {e}')
        return non
    if r.get('accord') is not True:
        print(f'{r.get("raison")} : ' + ('refusé' if non == 1 else 'plus tard'))
        return non
    alerte('socle-nettoyage', 'ok', '')                      # celle d'un essai précédent n'a plus d'objet
    print(f'{r.get("raison")} : accord')
    return 0


SLOT_ISO = '/run/socle/media/kstore/config-slot.bin'
SLOT_MAGIE = 'KSTORE-CONFIG-SLOT-V1'


def lire_slot(chemin: str = SLOT_ISO) -> tuple[str, str | None] | None:
    """Emplacement de configuration de l'ISO, écrit en place par le plugin vCenter (1 Mio : magie, blocs « pass » et « yaml », octets
    nuls) : (yaml, phrase) ou None."""
    try:
        with open(chemin, 'rb') as f:
            t = f.read(1 << 20).replace(b'\0', b'').decode('utf-8')
    except (OSError, UnicodeDecodeError):
        return None
    lignes = t.split('\n')
    if not lignes or lignes[0] != SLOT_MAGIE or '---8<--- fin' not in lignes:
        return None

    def bloc(debut, fin):
        try:
            i, j = lignes.index(debut), lignes.index(fin)
        except ValueError:
            return ''
        return '\n'.join(lignes[i + 1:j])
    yaml_txt = bloc('---8<--- yaml', '---8<--- fin')
    pas = bloc('---8<--- pass', '---8<--- yaml').strip()
    if not yaml_txt.strip():
        return None
    return yaml_txt + '\n', pas or None


def installation_auto(media: str) -> int:
    """SOCLE_INSTALLATION_AUTO : réponses JSON d'une installation sans question ; rien : l'installateur pose les siennes. Sources : fichier de
    setup (page kstore-setup.html) ; sinon emplacement de configuration de l'ISO rempli par le plugin vCenter (serveur installé par sa BMC),
    section install. Le disque de données de l'appli est par défaut une partition du disque système (les autres disques d'un serveur
    restent libres pour les pools) ; miroir du disque système : non pris en charge (refus)."""
    from ksocle import setup

    from . import configfile as cf
    from . import firstconfig
    try:
        r = setup.charger('kstore', firstconfig.LABEL, firstconfig.SETUP_PLUS)
        if r:
            d = setup.installation(r[0])
            if d is not None:
                print(json.dumps({'donnees': 'partition', **d}))
            return 0
    except Exception:  # noqa: BLE001 - refus affiché par installation_questions ; l'installateur pose ses questions
        return 0
    s = lire_slot(os.path.join(media, 'kstore', 'config-slot.bin'))
    if not s:
        return 0
    try:
        c = cf.load(firstconfig.par_mac(s[0]))
    except Exception as e:
        print(f'emplacement de configuration refusé : {e}', file=sys.stderr)
        return 1
    i = c.install
    if not i or not (i.unattended or i.disks):
        return 0
    if i.mirror:
        print('install.mirror : miroir du disque système non pris en charge par le système immuable', file=sys.stderr)
        return 1
    print(json.dumps({'langue': i.language or 'fr', 'systeme': i.disks[0] if i.disks else None, 'donnees': 'partition',
                      **({'effacer': True} if i.erase else {}), **({'garder': True} if i.keep else {})}))
    return 0


def installation_questions(langue: str, montage: str, mode: str) -> int:
    """SOCLE_INSTALLATION_QUESTIONS (installateur de l'ISO) : réglages du premier démarrage déposés sur le disque de données, lus par
    kstore-ctl firstboot. Fichier de setup branché : recopié là (/etc/kstore/installation.json), aucune question, le support peut être
    retiré ; sinon emplacement de configuration de l'ISO (/etc/kstore/install-config.yaml) ; sinon questions : nom d'hôte, réseau de
    management (DHCP ou IP fixe). Le compte admin se crée ensuite dans l'interface (code de premier accès affiché en console).
    Données gardées : seuls le nom et le réseau en seront appliqués, les comptes et le stockage restent ceux des données."""
    from . import firstconfig
    fr = langue != 'en'
    if os.environ.get('SOCLE_DONNEES_GARDEES') == '1':
        print('Données gardées : seuls le nom et le réseau sont demandés, comptes et stockage restent ceux des données.' if fr
              else 'Data kept: only the name and the network are needed, accounts and storage stay those of the data.')
    dst = f'{montage}/persiste/etc/kstore'
    os.makedirs(dst, mode=0o750, exist_ok=True)

    def garder(r: dict) -> int:
        _ecrire(f'{dst}/installation.json', json.dumps(r), 0o600)
        return 0
    v, refus = firstconfig.fichier_setup(signaler=False)
    if v is not None:
        print('Fichier de setup lu.' if fr else 'Setup file read.')
        return garder(v)
    if refus:
        print(('Fichier de setup refusé : ' if fr else 'Setup file rejected: ') + refus['fr' if fr else 'en'])
    s = lire_slot()
    if s:
        from . import configfile as cf
        cf.load(firstconfig.par_mac(s[0]))
        _ecrire(f'{dst}/install-config.yaml', s[0], 0o600)
        if s[1]:
            _ecrire(f'{dst}/install-config.pass', s[1], 0o600)
        print('Configuration de l\'outil de déploiement reprise.' if fr else 'Configuration of the deployment tool taken over.')
        return 0
    if mode == 'auto':
        return 0

    def q(t_fr, t_en, defaut=''):
        try:
            v = input((t_fr if fr else t_en) + (f' [{defaut}]' if defaut else '') + ' : ').strip()
        except EOFError:
            v = ''
        return v or defaut
    while True:
        try:
            r = {'hostname': q('Nom d\'hôte', 'Host name', 'kstore'),
                 'ip': q('Adresse IPv4/préfixe (vide = DHCP)', 'IPv4 address/prefix (empty = DHCP)')}
            if r['ip']:
                r['gateway'] = q('Passerelle', 'Gateway')
                r['dns'] = q('Serveurs DNS (séparés par des virgules)', 'DNS servers (comma separated)', r['gateway'])
            r = {k: v for k, v in r.items() if v}
            firstconfig.valider_simples(r)
            return garder(r)
        except Exception as e:
            print(('Valeur refusée : ' if fr else 'Rejected: ') + str(e))


# ============================================================================================== enregistrement
# Sections jamais gardées dans la configuration signée (revue de sécurité kastel 0.6.0, N2-3, reportée en 1.9.1) :
# compte admin local (empreinte du mot de passe), compte console, secrets, Keycloak (issuer et mappage des rôles).
# Un retour à une ancienne version ne doit ni rétablir un ancien mot de passe ni rendre un rôle retiré, et la
# partition de configuration (disque système, lisible hors ligne) ne doit porter aucune empreinte de mot de passe.
SECTIONS_EXCLUES = ('admin', 'console', 'secrets')


def _sans_comptes(d: dict) -> dict:
    for k in SECTIONS_EXCLUES:
        d.pop(k, None)
    direc = d.get('directory')
    if isinstance(direc, dict):
        direc.pop('oidc', None)
        if not direc:
            d.pop('directory', None)
    return d


def texte_config(cfg) -> str:
    """Texte déterministe du fichier (sans l'horodatage d'export, porté par la version signée), sans comptes ni
    secrets (SECTIONS_EXCLUES, Keycloak)."""
    from . import configfile as cf
    d = _sans_comptes(cf.to_dict(cfg))
    if d.get('meta'):
        d['meta'].pop('created', None)
    ha = d.get('ha')
    if ha and ha.get('node') and ha.get('peer'):
        # « creer » / « rejoindre » suit le rôle du moment (actif / passif) : chaque bascule ou redémarrage ferait une version de plus sans que
        # rien n'ait été réglé. Ici, d'après les noms : toujours le même sur un nœud
        ha['mode'] = 'creer' if ha['node'] < ha['peer'] else 'rejoindre'
    return cf.dump_yaml(cf.KstoreConfig.model_validate(d))


PERMISSIONS = ('read', 'change', 'full')


def _communs(anciens: list[dict], actuels: list[dict], cle: str, resserrer) -> list[dict]:
    """Accès de l'ancienne liste qui existent encore, jamais plus larges qu'aujourd'hui. Une liste vide laisse entrer tout le monde (cible
    iSCSI, partage) : si rien n'est commun, la liste d'aujourd'hui est gardée."""
    ici = {x[cle]: x for x in actuels}
    out = [resserrer(dict(x), ici[x[cle]]) for x in anciens if x[cle] in ici]
    return [x for x in out if x] or actuels


def _acl_iscsi(x: dict, ici: dict) -> dict | None:
    """Liste de LUN vide : toutes."""
    a, b = x.get('luns') or [], ici.get('luns') or []
    x['luns'] = [n for n in a if n in b] if a and b else a or b
    return x if x['luns'] or not (a and b) else None


def garder_retires(storage: dict, actuel: dict | None) -> dict:
    """Ancienne version relue pour un retour : un accès retiré depuis reste retiré. Utilisateurs locaux supprimés ou désactivés, leurs
    groupes ; droits des partages SMB et NFS, initiateurs iSCSI et hôtes NVMe d'un partage ou d'une cible qui existe encore ; clés S3 ;
    réception des réplications ; métriques ouvertes. `actuel` None : rien en service à comparer."""
    if not storage or not actuel:
        return storage

    def ici(k: str, cle) -> dict:
        return {cle(x): x for x in actuel.get(k) or []}
    comptes, groupes = ici('users', lambda x: x['name']), {g['name'] for g in storage.get('groups') or []}
    supprimes = {x['name'] for x in storage.get('users') or []} - comptes.keys()
    users = []
    for x in storage.get('users') or []:
        if x['name'] in comptes:
            c = comptes[x['name']]
            siens = {g for g in (c.get('groups') or []) + [c.get('primary_group')] if g}
            users.append({**x, 'disabled': bool(x.get('disabled') or c.get('disabled')), 'groups': [g for g in x.get('groups') or [] if g in siens],
                          'primary_group': x.get('primary_group') if x.get('primary_group') in siens
                          else c.get('primary_group') if c.get('primary_group') in groupes else None})
    if 'users' in storage:
        storage['users'] = users
    partages = ici('smb_shares', lambda x: x['name'])
    for x in storage.get('smb_shares') or []:
        acl, vide = [a for a in x.get('acl') or [] if a.get('kind') != 'user' or a['principal'] not in supprimes], not x.get('acl')
        c = partages.get(x['name'])
        if c is None:
            if not acl and not vide:
                x['read_only'], x['guest_ok'] = True, False
            x['acl'] = acl
            continue
        x['guest_ok'] = bool(x.get('guest_ok') and c.get('guest_ok'))
        x['read_only'] = bool(x.get('read_only') or c.get('read_only'))
        x['acl'] = acl if not c.get('acl') and acl else _communs(acl, c.get('acl') or [], 'principal', lambda a, b: {
            **a, 'perm': min(a['perm'], b['perm'], key=PERMISSIONS.index)})
    exports = ici('nfs_exports', lambda x: (x['volume'], x.get('subpath') or ''))
    for x in storage.get('nfs_exports') or []:
        c = exports.get((x['volume'], x.get('subpath') or ''))
        if c:
            x['clients'] = _communs(x['clients'], c['clients'], 'host', lambda a, b: {
                **a, 'access': 'ro' if 'ro' in (a.get('access'), b.get('access')) else 'rw',
                'squash': b.get('squash', 'root_squash') if a.get('squash') == 'no_root_squash' else a.get('squash', 'root_squash')})
    cibles = ici('iscsi_targets', lambda x: x['iqn'])
    for x in storage.get('iscsi_targets') or []:
        c = cibles.get(x['iqn'])
        if c:
            luns = {n['lun'] for n in x.get('luns') or []}
            acls = x.get('acls') or []
            x['acls'] = acls if not c.get('acls') and acls else _communs(acls, c.get('acls') or [], 'initiator', _acl_iscsi)
            x['acls'] = [{**a, 'luns': [n for n in a.get('luns') or [] if n in luns]} for a in x['acls']]
            for k in ('auth', 'chap_user', 'chap_secret', 'mutual_user', 'mutual_secret'):
                x[k] = c.get(k)
    nvme = ici('nvme_subsystems', lambda x: x['nqn'])
    for x in storage.get('nvme_subsystems') or []:
        c = nvme.get(x['nqn'])
        if c and c.get('hosts'):
            x['hosts'] = [h for h in x.get('hosts') or [] if h in c['hosts']] or c['hosts']
    s3, s3_ici = storage.get('s3'), actuel.get('s3') or {}
    if s3:
        cles, noms, gardees = {k['access_key']: k for k in s3_ici.get('keys') or []}, {b['name'] for b in s3.get('buckets') or []}, []
        for k in s3.get('keys') or []:
            c = cles.get(k['access_key'])
            if c:
                a, b = k['buckets'], c['buckets']
                communs = b if a == ['*'] else a if b == ['*'] else [n for n in a if n in b]
                communs = [n for n in communs if n == '*' or n in noms]
                if communs:
                    gardees.append({**k, 'buckets': communs, 'access': 'ro' if 'ro' in (k.get('access'), c.get('access')) else 'rw'})
        s3['keys'] = gardees
    if storage.get('repl_recv') and not actuel.get('repl_recv'):
        storage['repl_recv'] = None
    if (storage.get('metrics') or {}).get('public') and not (actuel.get('metrics') or {}).get('public'):
        storage['metrics'] = actuel.get('metrics')
    return storage


def filtrer_version(texte: str, actuel: dict | None) -> str:
    """Version signée relue pour « Différences et retour » : sections exclues retirées (versions d'avant la 1.9.1),
    accès retirés depuis laissés retirés. Texte illisible : rendu tel quel (l'aperçu dira pourquoi)."""
    from . import configfile as cf
    try:
        d = cf.to_dict(cf.load(texte))
    except Exception:
        return texte
    d = _sans_comptes(d)
    if isinstance(d.get('storage'), dict):
        garder_retires(d['storage'], actuel)
    return cf.dump_yaml(cf.KstoreConfig.model_validate(d))


def a_expurger(brut) -> bool:
    """Le document (YAML relu tel quel) porte une section qui n'a plus sa place dans la configuration signée."""
    if not isinstance(brut, dict):
        return False
    direc = brut.get('directory')
    return any(k in brut for k in SECTIONS_EXCLUES) or (isinstance(direc, dict) and 'oidc' in direc)


def expurger_version(texte: str) -> str:
    """Filtre de l'historique signé (crochet SOCLE_CONFIG_EXPURGER du socle, revue 1.9.1 S2-B3) : une version écrite
    avant la 1.9.1 garde l'empreinte du mot de passe admin, le compte console et Keycloak jusqu'à sa rotation
    (100 versions) ; elle est rendue sans ces sections, le socle la réécrit et la resigne. Une version qui n'en
    porte pas est rendue octet pour octet (elle n'est donc pas réécrite). Version que le schéma d'aujourd'hui refuse :
    sections retirées du document brut. ValueError si le résultat porte encore une de ces sections."""
    import yaml
    from . import configfile as cf
    try:
        brut = yaml.safe_load(texte)
    except yaml.YAMLError as e:
        raise ValueError('version illisible (YAML)') from e
    if not a_expurger(brut):
        return texte
    try:
        d = _sans_comptes(cf.to_dict(cf.load(texte)))
        sortie = cf.dump_yaml(cf.KstoreConfig.model_validate(d))
    except Exception:
        sortie = cf.dump_yaml(_sans_comptes(brut))
    if a_expurger(yaml.safe_load(sortie)):
        raise ValueError('sections encore présentes après le filtre')
    return sortie


def expurger_crochet() -> int:
    """kstore-ctl socle-config-expurger : texte d'une version sur l'entrée standard, texte filtré sur la sortie.
    Code 1 sans rien écrire si le filtre échoue (le socle laisse alors la version telle quelle)."""
    import sys
    texte = sys.stdin.buffer.read(4 << 20).decode('utf-8', 'strict')
    try:
        sortie = expurger_version(texte)
    except ValueError as e:
        print(f'kstore : version non filtrée : {e}', file=sys.stderr)       # jamais le contenu
        return 1
    sys.stdout.buffer.write(sortie.encode())
    return 0


def erreur_sans_valeur(e: BaseException) -> str:
    """Texte d'une erreur pour le journal et l'alerte du socle, sans les valeurs saisies (pydantic les recopie)."""
    err = getattr(e, 'errors', None)
    if callable(err):
        try:
            return '; '.join('.'.join(str(x) for x in er.get('loc', ())) + ' : ' + str(er.get('type', '')) for er in err()[:8])
        except Exception:
            pass
    return f'{type(e).__name__} : {str(e)[:200]}'
