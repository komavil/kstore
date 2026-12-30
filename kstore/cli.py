"""kstore-ctl : outil console root (premier démarrage, minuteries de snapshots, mise à jour de kstore, secours).

  kstore-ctl firstboot                 secrets, certificat autosigné, code d'enrôlement affiché en console
  kstore-ctl reseau-initial            avant systemd-networkd, tant qu'aucun réseau n'est enregistré : DHCP sur la seule
                                       carte de management (propriété OVF kstore.mgmt_nic, défaut carte 1)
  kstore-ctl enroll-code               (ré)affiche / régénère le code d'enrôlement si aucun admin local n'existe
  kstore-ctl reset-admin               supprime le compte admin local de secours (un nouvel enrôlement est proposé)
  kstore-ctl snapshot-run <politique>  appelé par les minuteries kstore-snap-<politique>.timer
  kstore-ctl job-run <tâche>           appelé par les minuteries kstore-job-<tâche>.timer (vérification RAID, scrub, SMART)
  kstore-ctl repl-run <réplication>   appelé par les minuteries kstore-replication-<nom>.timer (transfert en root)
  kstore-ctl repl-restore <réplication> <version> dossier|ecraser   restauration (lancée par l'interface)
  kstore-ctl recycle-purge              purge des corbeilles SMB (minuterie quotidienne kstore-recycle.timer)
  kstore-ctl nvmet-restore             rejoue /etc/kstore/nvmet.json au démarrage
  kstore-ctl self-update <deb> <deb précédent>   installe, contrôle, et revient à la version précédente si échec
  kstore-ctl seal [--poweroff]         prépare un modèle (OVA) : retire secrets, certificat, base, état du moteur,
                                       clés SSH d'hôte et de connexion, identifiant machine ; tout est régénéré au
                                       premier démarrage de chaque copie (nouveau code d'enrôlement)
  kstore-ctl appbackup-run             appelé par kstore-appbackup.timer : sauvegarde de l'application (.kbak) vers les
                                       destinations (Administration › Sauvegarde de l'application)
  kstore-ctl appbackup-apply           restauration d'un .kbak contrôlé par l'interface (unité transitoire
                                       kstore-appbackup-restore, lancée par le moteur ; jamais à la main)
  kstore-ctl approuver [compte|--ad]   administrateur (ou annuaire) ajouté sans mot de passe d'un administrateur : l'autoriser à
                                       confirmer les actions du système ; sans compte : liste gardée par root
  kstore-ctl coupure [etat|question|appliquer]   administration coupée par la page Sécurité (faille connue) : état, remise
                                       en service, règle réseau (unités kstore-coupure*)
  kstore-ctl call <op> [json]          appel direct du moteur (diagnostic)

  Système immuable (1.8.0, README « Système immuable » ; appelés par les unités et le socle /usr/sbin/socle) :
  kstore-ctl socle-appliquer           configuration signée réappliquée au démarrage (système, réseau, stockage)
  kstore-ctl socle-sain                santé du démarrage (API + moteur)
  kstore-ctl socle-alerte <code> <niveau> <message>    alerte du socle → alertes kstore
  kstore-ctl socle-nettoyage-pret <motif> [reprise]    accord du redémarrage « nettoyage » (HA : un nœud après l'autre)
  kstore-ctl socle-voie-prete verifier|avant <voie>, apres <voie> <résultat>    mise en service sans vrai redémarrage
  kstore-ctl socle-installation <langue> <montage> <mode>   questions de l'installateur de l'ISO
  kstore-ctl socle-installation-auto <montage du CD>        installation sans question (fichier de setup, emplacement de configuration)
  kstore-ctl socle-config-expurger     filtre de l'historique signé (crochet du socle : version sur l'entrée standard,
                                       version sans compte admin, console, secrets ni Keycloak sur la sortie)

  kstore-ctl socle-config-revenir <actuelle|-> <ancienne> <sortie>    ce qu'un retour à une ancienne version remet en service
  kstore-ctl socle-config-reelle       réglages en service, au format des versions signées (comparaison au démarrage et à l'arrêt)

  kstore sur clé USB (README « kstore sur clé USB ») :
  kstore-ctl usb-etat                  emplacements A/B, version, configuration enregistrée, écritures sur la clé
  kstore-ctl usb-save                  enregistre tout de suite la configuration sur la clé (si elle a changé)
  kstore-ctl usb-basculer <a|b>        essaie l'autre image au prochain démarrage (retour manuel)
  kstore-ctl usb-persist | usb-bootok | usb-update <deb> | usb-integrer | usb-echec-essai   (unités systemd, construction)
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import time

SOCK = '/run/kstore/agent.sock'
VAR = '/var/lib/kstore'
COUPURE_ENV = '/usr/lib/kstore/coupure.env'      # dans l'image ou le paquet, jamais sur le disque de données
API_ENV = '/etc/kstore/api.env'
TLS_CERT = '/etc/kstore/tls/cert.pem'
ISSUE = '/etc/issue.d/kstore.issue'


def call(op: str, args: dict | None = None, actor: str = 'kstore-ctl', timeout: int = 3600):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    for _ in range(60):
        try:
            s.connect(SOCK)
            break
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(1)
    else:
        raise SystemExit(f'moteur injoignable ({SOCK})')
    s.sendall((json.dumps({'op': op, 'args': args or {}, 'actor': actor}) + '\n').encode())
    f = s.makefile('rb')
    for line in f:
        m = json.loads(line)
        if 'log' in m:
            print(m['log'], flush=True)
            continue
        s.close()
        if not m['ok']:
            raise SystemExit(f'erreur ({m.get("kind")}) : {m["error"]}')
        return m['result']
    raise SystemExit('réponse du moteur interrompue')


def _cmdline() -> list[str]:
    try:
        with open('/proc/cmdline', encoding='ascii', errors='replace') as f:
            return f.read().split()
    except OSError:
        return []


def issue_texte(ips: list[str], code: str | None, pending: str | None = None, comptes: list[str] | None = None,
                empreinte: str | None = None) -> str:
    """Bannière de la console (/etc/issue.d/kstore.issue), en français et en anglais (règle commune des appliances,
    1.7.4) : adresse https, empreinte SHA-256 du certificat (1.7.5), compte admin, code d'enrôlement, procédure de
    secours."""
    adr = [f'    https://{ip}/' for ip in ips if ':' not in ip] or ['    (aucune adresse IPv4 / no IPv4 address)']
    lines = ['', 'kstore — interface d\'administration / administration interface :'] + adr
    if empreinte:
        lines += [f'Empreinte du certificat / certificate fingerprint : {empreinte}']
    if comptes and not pending:
        lines += ['', f'Compte administrateur / Administrator account : {", ".join(comptes)}']
    if pending:
        lines += ['', f'Compte administrateur / Administrator account : {pending}',
                  '  Première connexion : identifiant + mot de passe, puis double authentification (QR code).',
                  '  First sign-in: username + password, then two-factor authentication (QR code).']
    if code:
        lines += ['', f'Code d\'enrôlement / Enrolment code : {code}',
                  '  Saisir ce code dans l\'interface web pour créer le compte administrateur.',
                  '  Enter this code in the web interface to create the administrator account.']
    if os.path.exists('/run/socle') or 'boot=socle' in _cmdline():
        # système immuable : menu de la console du socle, ouvert par root ; mot de passe root perdu : ISO de dépannage
        lines += ['', 'Secours / Recovery : se connecter ici avec le compte root (menu de la console) ;',
                  '                     mot de passe root perdu : démarrer depuis l\'ISO de dépannage.',
                  '                     Sign in here with the root account (console menu);',
                  '                     lost root password: start from the repair ISO.', '']
    else:
        lines += ['', 'Secours / Recovery : connexion en console avec le compte kstore-ops, puis',
                  '                     sign in on the console with the kstore-ops account, then',
                  '    sudo kstore-ctl reset-admin', '']
    return '\n'.join(lines) + '\n'


def empreinte_cert(chemin: str | None = None) -> str | None:
    """SHA-256 du certificat du serveur (premier certificat du fichier PEM), en hexadécimal majuscule séparé par
    « : » (format du navigateur et de vCenter) ; None sans certificat lisible."""
    try:
        with open(chemin or TLS_CERT, encoding='ascii') as f:
            pem = f.read()
        debut, fin = pem.index(ssl.PEM_HEADER), pem.index(ssl.PEM_FOOTER) + len(ssl.PEM_FOOTER)
        der = ssl.PEM_cert_to_DER_cert(pem[debut:fin])
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return hashlib.sha256(der).digest().hex(':').upper()


def _issue(etat: dict):
    ips = subprocess.run(['hostname', '-I'], capture_output=True, text=True).stdout.split()
    os.makedirs(os.path.dirname(ISSUE), exist_ok=True)
    with open(ISSUE, 'w', encoding='utf-8') as f:
        f.write(issue_texte(ips, etat['code'], etat['attente'], etat['comptes'], empreinte_cert()))
    try:                                           # agetty relit /etc/issue.d sur les consoles déjà affichées
        subprocess.run(['agetty', '--reload'], check=False, capture_output=True)
    except OSError:
        pass


def banniere() -> str | None:
    """Bannière réécrite selon l'état courant : code d'enrôlement tant qu'aucun compte administrateur n'existe, compte dont
    la double authentification reste à enregistrer, sinon comptes existants. Rend le code affiché, ou None."""
    from . import scelles
    e = scelles.etat_console()
    _issue(e)
    return e['code']


def _call_cfg(op, args=None, timeout=3600):
    """Client du moteur pour le fichier de configuration : erreur du moteur → exception ordinaire (une section en
    échec n'arrête pas les suivantes), au lieu du SystemExit de call()."""
    try:
        return call(op, args, actor='premier démarrage (fichier de configuration)', timeout=timeout)
    except SystemExit as e:
        raise RuntimeError(str(e)) from None


def _jamais_ouverte(c) -> bool:
    """Appliance dont le premier démarrage n'est pas allé au bout : aucune copie des accès, et personne ne s'est connecté. Une liste
    d'administrateurs approuvés sans copie : retour d'une version d'avant ; accès repris avec leur alerte."""
    from ksocle import confiance

    from . import socle_kstore
    try:
        partition, copie = c.garde.depot.lire()
        if confiance.lire(socle_kstore.socle()) is not None:
            return False
    except Exception:  # noqa: BLE001 - copie illisible : contrôle ordinaire, qui le signale
        return False
    return bool(partition) and copie is None and not c.stock.lire('SELECT 1 FROM socle_comptes WHERE derniere IS NOT NULL')


def _acces_au_demarrage(garde):
    """Appliance : comptes, jetons et connexions comparés à la copie du disque système avant tout usage. Machine déjà scellée : le fichier de configuration d'installation
    posé sur le disque de données n'est plus lu ; machine enrôlée : aucun premier démarrage n'est rejoué."""
    from ksocle import sceau

    from . import firstconfig, socle_kstore
    try:
        connue = garde.depot.lire()[1] is not None
        garde.demarrer()
    except (sceau.SceauErreur, OSError, RuntimeError) as e:
        # rien n'est vérifié : pas de premier démarrage rejoué ; l'API refuse les connexions et réessaie
        print(f'kstore : {e}', file=sys.stderr, flush=True)
        garde.rapport = {'enrole': True}
        return
    garde.rapport['enrole'] = any(garde.magasin.lire().get(g) for g in ('comptes', 'connexions'))
    garde.rapport['reprise'] = not connue
    if connue:
        poses = [f for f in (firstconfig.INSTALL, firstconfig.INSTALL_PASS, firstconfig.REPONSES) if os.path.lexists(f)]
        for f in poses:
            os.unlink(f)
        if poses:
            socle_kstore.alerte('acces-installation', 'danger',
                                'Un fichier de configuration d\'installation a été posé sur le disque de données d\'une machine '
                                'déjà installée : effacé sans être lu.\nAn installation configuration file was placed on the data '
                                'disk of an already installed machine: deleted without being read.',
                                ('Fichier d\'installation refusé', 'Installation file rejected'))


def firstboot():
    os.makedirs(f'{VAR}/secrets', exist_ok=True)
    # système immuable : identités propres à la machine créées au premier démarrage puis gardées sur le disque de
    # données par le socle (SOCLE_FICHIERS) — jamais celles de l'image, commune à toutes les machines
    from . import socle_kstore
    if socle_kstore.actif():
        if not os.path.exists('/etc/hostid') and os.path.exists('/usr/bin/zgenhostid'):
            subprocess.run(['/usr/bin/zgenhostid'], check=False)
        if not os.path.exists('/etc/iscsi/initiatorname.iscsi') and os.path.exists('/usr/sbin/iscsi-iname'):
            iqn = subprocess.run(['/usr/sbin/iscsi-iname'], capture_output=True, text=True).stdout.strip()
            if iqn:
                os.makedirs('/etc/iscsi', exist_ok=True)
                with open('/etc/iscsi/initiatorname.iscsi', 'w') as f:
                    f.write(f'InitiatorName={iqn}\n')
    from . import administration, firstconfig
    os.environ.setdefault('KSTORE_VAR', VAR)
    c = administration.Console(root=True)            # administration d'une version d'avant reprise ici, avant l'interface
    # premier démarrage : la copie des accès n'est écrite qu'à la fin ; coupé avant, il est rejoué en entier
    neuve = c.garde is not None and _jamais_ouverte(c)
    if c.garde is not None and not neuve:
        _acces_au_demarrage(c.garde)
    try:
        call('tls.selfsigned', {'force': False})
    except SystemExit as e:
        print(e, file=sys.stderr)
    # réglages donnés à l'installation (fichier de setup, installateur, propriétés de la VM) — une seule fois
    try:
        if c.garde is None or neuve or not c.garde.rapport.get('enrole'):
            firstconfig.run(_call_cfg)
        elif c.garde.rapport.get('reprise'):         # système réinstallé, disque de données gardé : nom et réseau seulement
            firstconfig.run(_call_cfg, reprise=True)
    except Exception as e:
        print(f'kstore : fichier de configuration : {e}', file=sys.stderr, flush=True)
    # appliance pas encore enrôlée : nouveau code à chaque démarrage (celui du disque de données a pu être lu ou choisi)
    besoin = c.acces.besoin_enrolement()
    code = c.acces.code_enrolement(nouveau=c.garde is not None) if besoin else None
    etat = {'comptes': sorted(c.acces.admins_locaux()), 'attente': administration.en_attente(c.stock), 'code': code}
    if c.garde is not None and (neuve or c.garde.etat == 'prete'):
        try:
            c.garde.adopter() if neuve else c.garde.valider(abandonner=False)
        except Exception as e:  # noqa: BLE001 - l'interface refuse les connexions et réessaie
            print(f'kstore : accès non scellés : {e}', file=sys.stderr, flush=True)
    administration.fermer()
    firstconfig.rendre_au_service()
    _issue(etat)
    if code:
        print(f'kstore : code d\'enrôlement {code}', flush=True)


def self_update(new: str, prev: str):
    def ver():
        return subprocess.run(['dpkg-query', '-W', '-f', '${Version}', 'kstore'], capture_output=True, text=True).stdout.replace('~', '-')
    target = subprocess.run(['dpkg-deb', '-f', new, 'Version'], capture_output=True, text=True, check=True).stdout.strip().replace('~', '-')
    state_f = '/var/lib/kstore-agent/selfupdate.json'
    st = json.load(open(state_f)) if os.path.exists(state_f) else {}
    print(f'mise à jour kstore {ver()} → {target}', flush=True)
    env = dict(os.environ, DEBIAN_FRONTEND='noninteractive')
    r = subprocess.run(['apt-get', 'install', '-y', '--allow-downgrades', new], env=env)
    ok = r.returncode == 0 and ver() == target and _healthy(target)
    if ok:
        st.update(state='done', ended=int(time.time()), result=f'kstore {target} installé et contrôlé')
        print(st['result'], flush=True)
    else:
        print('échec de la mise à jour : retour à la version précédente', flush=True)
        if prev and os.path.exists(prev):
            subprocess.run(['apt-get', 'install', '-y', '--allow-downgrades', prev], env=env)
        back = ver()
        if os.path.dirname(os.path.abspath(new)) == '/var/lib/kstore-agent/debs' and back != target:
            os.unlink(new)            # paquet en échec : retiré des versions conservées pour retour arrière
        st.update(state='rolled_back', ended=int(time.time()), result=f'échec ; version {back} rétablie',
                  healthy_after_rollback=_healthy(back))
        print(st['result'], flush=True)
    with open(state_f, 'w') as f:
        json.dump(st, f)
    if not ok:
        sys.exit(1)


def _healthy(version: str, wait: int = 90) -> bool:
    from . import socle_kstore
    t0 = time.time()
    while time.time() - t0 < wait:
        try:
            h = socle_kstore.sante(5)
            if h['version'] == version and h['agent'] == 'ok':
                print(f'contrôle : API {h["version"]} et moteur joignables'
                      + (' (interface d\'administration coupée volontairement)' if h['coupee'] else ''), flush=True)
                return True
        except Exception:
            pass
        time.sleep(2)
    print('contrôle : API ou moteur injoignable après installation', flush=True)
    return False


def seal(poweroff: bool):
    import glob
    import shutil
    subprocess.run(['systemctl', 'stop', 'kstore-api.service', 'kstore-firstboot.service', 'kstore-agent.service'],
                   check=False)
    retirer = [f'{VAR}/kstore.db', f'{VAR}/kstore.db-wal', f'{VAR}/kstore.db-shm', f'{VAR}/secrets', f'{VAR}/updates',
               '/etc/kstore/tls', '/etc/kstore/secrets', '/var/lib/kstore-agent/applied.json',
               '/var/lib/kstore-agent/iscsi-chap.json', '/var/lib/kstore-agent/selfupdate.json',
               '/var/lib/kstore-agent/net-last-rollback.json', '/etc/issue.d/kstore.issue', '/var/lib/dbus/machine-id',
               '/etc/kstore/alertes', '/var/lib/kstore-agent/alertes',
               # réplication hors site (1.7.0) : clés SSH de la machine, appairages et jetons propres à chaque copie
               '/etc/kstore/repl', '/var/lib/kstore-agent/repl', '/var/lib/kstore-agent/maintenance.json',
               # fichier de configuration du premier démarrage (1.7.0) : relu par chaque copie de l'OVA
               f'{VAR}/config-firstboot.json', '/etc/kstore/install-config.yaml', '/etc/kstore/install-config.pass',
               # intégration vCenter : origines des vCenter de la machine de construction
               '/etc/kstore/vsphere.json', '/etc/kstore/appbackup', '/var/lib/kstore/appbackup',
               '/var/lib/kstore-agent/appbackup.json', '/etc/systemd/system/kstore-appbackup.timer']
    retirer += glob.glob('/etc/ssh/ssh_host_*') + glob.glob('/home/*/.ssh/authorized_keys') + \
        glob.glob('/root/.ssh/authorized_keys') + glob.glob('/var/lib/kstore-agent/netplan-avant*')
    for p in retirer:
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p, ignore_errors=True)
        elif os.path.lexists(p):
            os.unlink(p)
        print('retiré :', p)
    # comptes de console : mot de passe verrouillé ; l'administration passe par l'interface web
    import pwd as _pwd
    for p in _pwd.getpwall():
        if p.pw_uid >= 1000 and p.pw_dir.startswith('/home/'):
            subprocess.run(['usermod', '-L', p.pw_name], check=False)
            print('mot de passe verrouillé :', p.pw_name)
    # sudo de kstore-ops limité à /usr/sbin/kstore-ctl (/etc/sudoers.d/kstore-ops, socle des appliances § 3.2) : la
    # machine de construction l'avait dans le groupe sudo (outillage du lab) ; chaque copie de l'OVA ne l'a plus
    if subprocess.run(['gpasswd', '-d', 'kstore-ops', 'sudo'], check=False, capture_output=True).returncode == 0:
        print('retiré du groupe sudo : kstore-ops (sudo limité à kstore-ctl)')
    open('/etc/machine-id', 'w').close()           # vide : systemd en génère un nouveau au démarrage
    if shutil.which('cloud-init'):                # absent d'une installation Debian (preseed)
        subprocess.run(['cloud-init', 'clean', '--logs', '--seed'], check=False)
    # historiques et journaux de la machine modèle (adresses du réseau de construction, commandes tapées) : une OVA
    # diffusée ne doit rien en garder (1.6.1)
    traces = ['/var/log/installer', '/var/log/kstore-postinstall.log', '/root/.bash_history', '/root/.lesshst',
              '/root/.ssh/known_hosts', '/root/.wget-hsts',
              # 1.7.0 : réseau de la machine de construction (DNS du DHCP d'installation) ; 01-installation.yaml
              # (DHCP sur toutes les cartes en*) et systemd-resolved suffisent à la copie importée
              '/etc/netplan/00-installer-config.yaml', '/etc/.resolv.conf.systemd-resolved.bak']
    traces += glob.glob('/home/*/.bash_history') + glob.glob('/home/*/.lesshst') + glob.glob('/home/*/.ssh/known_hosts') \
        + glob.glob('/var/lib/dhcp/*.lease*') + glob.glob('/var/lib/systemd/network/*')
    subprocess.run(['systemctl', 'stop', 'rsyslog.service', 'syslog.socket'], check=False)
    for p in traces:
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p, ignore_errors=True)
        elif os.path.lexists(p):
            os.unlink(p)
    for racine, dossiers, fichiers in os.walk('/var/log'):
        dossiers[:] = [d for d in dossiers if d != 'journal']   # journal systemd : journalctl ci-dessous
        for f in fichiers:
            p = os.path.join(racine, f)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            if re.search(r'\.(gz|xz|old|\d+)$', f):
                os.unlink(p)
            else:
                open(p, 'w').close()                   # vidé, droits et propriétaire conservés
    print('journaux et historiques vidés')
    subprocess.run(['journalctl', '--rotate'], check=False)
    subprocess.run(['journalctl', '--vacuum-time=1s'], check=False)
    subprocess.run(['apt-get', 'clean'], check=False)
    subprocess.run(['fstrim', '-av'], check=False)
    print('modèle scellé : secrets et identités régénérés au premier démarrage de chaque copie')
    if poweroff:
        subprocess.run(['systemctl', 'poweroff'], check=False)


def reset_admin() -> int:
    """Administrateurs locaux et leur double authentification effacés, sessions fermées, nouveau code d'enrôlement. Code de
    retour non nul si le geste n'est pas fait, ou pas gardé (copie scellée non écrite)."""
    # interface arrêtée pendant le geste : une demande en cours remettrait un administrateur retiré ; relancée quoi qu'il arrive
    marche = subprocess.run(['systemctl', 'is-active', '--quiet', 'kstore-api.service'], check=False).returncode == 0
    # console fermée ou processus arrêté pendant le geste : il va au bout, relance comprise
    avant = {s: signal.signal(s, signal.SIG_IGN) for s in (signal.SIGHUP, signal.SIGTERM)}
    try:
        return _reset_admin(marche)
    finally:
        for s, f in avant.items():
            signal.signal(s, f)


def _reset_admin(marche: bool) -> int:
    from . import scelles
    if marche:
        subprocess.run(['systemctl', 'stop', 'kstore-api.service'], check=False, capture_output=True)
    try:
        p = scelles.en_compte('reset-admin')
        if p.returncode != 0:
            print(p.stderr.strip()[-2000:] or f'échec (code {p.returncode})', file=sys.stderr)
            return 1
        code = p.stdout.strip().split('\n')[-1]
        scelle = scelles.sceller_console(True)       # avant la relance de l'interface, qui compare la base à cette copie
    finally:
        if marche:
            subprocess.run(['systemctl', 'start', 'kstore-api.service'], check=False, capture_output=True)
    _issue({'comptes': [], 'attente': None, 'code': code})
    print(f'comptes administrateurs locaux supprimés ; nouveau code d\'enrôlement : {code}\n'
          f'local administrator accounts removed; new enrolment code: {code}')
    return 0 if scelle else 1


def enroll_code(nouveau: bool) -> int:
    """Code d'enrôlement affiché (ou renouvelé) tant qu'aucun administrateur n'existe."""
    from . import scelles
    scelle = True
    if nouveau and scelles.en_compte('enroll-code').returncode == 0:
        scelle = scelles.sceller_console(False)
        subprocess.run(['systemctl', 'try-restart', 'kstore-api.service'], check=False, capture_output=True)
    print(banniere() or 'un compte administrateur local existe déjà (kstore-ctl reset-admin pour le réinitialiser)')
    return 0 if scelle else 1


def approuver(compte: str) -> int:
    from ksocle.admin import ctl

    from . import scelles, socle_kstore
    if not scelles.actif():
        print('système immuable seulement : ailleurs, tout compte administrateur confirme les actions du système / '
              'immutable system only: elsewhere, any administrator account confirms system actions', file=sys.stderr)
        return 1
    return ctl.approuver(socle_kstore.socle(), compte, scelles.alerter)


def coupure(argv: list[str]) -> int:
    """Coupure automatique de l'administration : règle réseau appliquée par root (unités kstore-coupure*), remise en service
    à la console. Réglages de COUPURE_ENV, jamais de l'environnement du service."""
    from ksocle.admin import alertes, ctl

    from . import administration
    from .api import pont
    try:
        with open(COUPURE_ENV, encoding='utf-8') as f:
            os.environ.update({k: v for k, v in (x.strip().split('=', 1) for x in f if '=' in x and not x.lstrip().startswith('#'))
                               if k.startswith('KSTORE_')})
    except OSError:
        os.environ['KSTORE_COUPURE_PORTS'] = '443'       # réglages illisibles : le port est coupé sur toutes les adresses
    try:                                             # port d'écoute changé à la main : coupé aussi
        with open(API_ENV, encoding='utf-8') as f:
            p = re.findall(r'^KSTORE_PORT=([0-9]{1,5})$', f.read(), re.M)
        if p:
            os.environ['KSTORE_COUPURE_PORTS'] = f"{os.environ.get('KSTORE_COUPURE_PORTS', '443')},{p[-1]}"
    except (OSError, ValueError):
        pass

    class AlertesConsole(pont.AlertesKstore):        # e-mail de remise en service : serveur d'envoi de l'état désiré
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self.acces = pont.SecretsEnvoi(self)
    alertes.Alertes = AlertesConsole
    return ctl.coupure(administration.appli(), argv)


def main(argv=None):
    a = argv or sys.argv[1:]
    if not a:
        print(__doc__)
        return 2
    if os.geteuid() != 0:
        raise SystemExit('kstore-ctl : root requis')
    cmd = a[0]
    if cmd == 'firstboot':
        firstboot()
    elif cmd == 'reseau-initial':
        from . import cartes
        r = cartes.reseau_initial()
        print('kstore : réseau du premier démarrage : ' + (f'DHCP sur la carte {r.get("carte") or "?"} '
                                                          f'({r.get("mac") or "MAC inconnue"}) seule' if r['fait']
                                                          else r['raison']), flush=True)
    elif cmd == 'enroll-code':
        return enroll_code('--new' in a)
    elif cmd == 'reset-admin':
        return reset_admin()
    elif cmd == 'controle-services':
        from . import gardien
        return gardien.controler()
    elif cmd == 'coupure':
        return coupure(a[1:])
    elif cmd == 'approuver':
        return approuver(a[1] if len(a) > 1 else '')
    elif cmd == 'snapshot-run' and len(a) == 2:
        return _minuterie(f'kstore-snap-{a[1]}', lambda: print(call('snapshot.run', {'policy': a[1]}, actor=f'minuterie {a[1]}')))
    elif cmd == 'job-run' and len(a) == 2:
        return _minuterie(f'kstore-job-{a[1]}', lambda: print(call('job.run', {'name': a[1]}, actor=f'minuterie {a[1]}')))
    elif cmd == 'appbackup-run':
        def sauver():
            r = call('appbackup.run', {'manual': False}, actor='minuterie kstore-appbackup', timeout=7200)
            print(json.dumps(r, ensure_ascii=False, default=str))
            return 0 if r.get('ok') else 1
        return _minuterie('kstore-appbackup', sauver)
    elif cmd == 'appbackup-apply':
        from .agent import appbackup
        from .agent.sysrun import set_logger
        set_logger(lambda m: print(m, flush=True))
        r = appbackup.appliquer_restauration()
        print(json.dumps(r, ensure_ascii=False, default=str))
        return 0 if r.get('ok') else 1
    elif cmd in ('repl-run', 'repl-restore') and len(a) == (2 if cmd == 'repl-run' else 4):
        from .agent import repl
        from .agent.sysrun import set_logger
        set_logger(lambda m: print(m, flush=True))
        if cmd == 'repl-run':
            return _minuterie(f'kstore-replication-{a[1]}', lambda: print(json.dumps(repl.run_job(a[1]), ensure_ascii=False)))
        print(json.dumps(repl.restaurer(a[1], a[2], a[3]), ensure_ascii=False))
    elif cmd == 'recycle-purge':
        return _minuterie('kstore-recycle', lambda: print(json.dumps(call('recycle.purge', actor='minuterie corbeille'),
                                                                     ensure_ascii=False)))
    elif cmd == 'nvmet-restore':
        from .agent import block
        block.nvme_restore()
    elif cmd == 'self-update' and len(a) == 3:
        self_update(a[1], a[2])
    elif cmd == 'seal':
        seal('--poweroff' in a)
    elif cmd.startswith('usb-'):
        return _usb(a)
    elif cmd.startswith('socle-'):
        return _socle(a)
    elif cmd == 'call' and len(a) >= 2:
        print(json.dumps(call(a[1], json.loads(a[2]) if len(a) > 2 else {}), indent=1, ensure_ascii=False,
                         default=str))
    else:
        print(__doc__)
        return 2
    return 0


def _minuterie(unite: str, f) -> int:
    """Travail d'une minuterie. Pendant la mise en service d'une mise à jour : reporté puis relancé (kstore/voie.py), sans échec."""
    from . import voie
    if voie.reporter(unite + '.service'):
        return 0
    try:
        return f() or 0
    except (SystemExit, voie.EnPause):
        if voie.reporter(unite + '.service'):         # pause posée entre-temps : refusé par le moteur, rien n'a commencé
            return 0
        raise


def _socle(a: list[str]) -> int:
    from . import socle_kstore as sk
    cmd = a[0]
    if cmd == 'socle-appliquer':
        if not sk.actif():
            print('kstore n\'a pas démarré sur le socle immuable (boot=socle absent) : rien à faire')
            return 0
        sk.appliquer_demarrage()
        return 0
    if cmd == 'socle-appliquer-version' and len(a) == 2:
        from . import appliance
        return appliance.appliquer(a[1])
    if cmd == 'socle-console':
        from . import appliance
        return appliance.console(a[1:])
    if cmd == 'socle-config-revenir':
        from . import appliance
        return appliance.revenir(a[1:])
    if cmd == 'socle-config-destination':
        from . import appliance
        return appliance.destination(a[1:])
    if cmd == 'socle-reinitialiser':
        from . import reinit
        return reinit.crochet(a[1:])
    if cmd == 'socle-sain':
        return sk.sain()
    if cmd == 'socle-alerte' and len(a) >= 4:
        sk.alerte(a[1], a[2], ' '.join(a[3:]))
        return 0
    if cmd == 'socle-nettoyage-pret' and len(a) >= 2:
        return sk.nettoyage_pret(a[1], int(a[2]) if len(a) > 2 and a[2].isdigit() else 0)
    if cmd == 'socle-voie-prete':
        from . import voie
        return voie.crochet(a[1:])
    if cmd == 'socle-installation' and len(a) == 4:
        return sk.installation_questions(a[1], a[2], a[3])
    if cmd == 'socle-config-expurger':
        return sk.expurger_crochet()
    if cmd == 'socle-config-reelle':
        from .agent import reglages
        try:
            t = reglages.texte()
        except Exception as e:  # noqa: BLE001 - jamais un texte partiel : le socle signale et ne compare pas
            print(f'réglages en service : {sk.erreur_sans_valeur(e)}', file=sys.stderr)
            return 1
        sys.stdout.write(t)
        return 0
    if cmd == 'socle-installation-auto' and len(a) == 2:
        return sk.installation_auto(a[1])
    print(__doc__)
    return 2


def _usb(a: list[str]) -> int:
    from . import usbsys
    cmd = a[0]
    if cmd == 'usb-integrer':
        usbsys.integrer(a[1] if len(a) > 1 else '/')
        return 0
    if not usbsys.actif():
        print('kstore n\'a pas démarré sur une clé USB kstore (paramètre noyau boot=kstore absent)', file=sys.stderr)
        return 0 if cmd in ('usb-persist', 'usb-bootok', 'usb-echec-essai') else 1
    if cmd == 'usb-persist':
        usbsys.persist_daemon()
    elif cmd == 'usb-bootok':
        usbsys.bootok()
    elif cmd == 'usb-echec-essai':
        usbsys.echec_essai()
    elif cmd == 'usb-save':
        r = usbsys.demander_enregistrement()
        print(json.dumps(r, ensure_ascii=False) if r else 'configuration inchangée : rien écrit sur la clé')
    elif cmd == 'usb-etat':
        print(json.dumps(usbsys.etat(), indent=1, ensure_ascii=False, default=str))
    elif cmd == 'usb-update' and len(a) == 2:
        usbsys.mise_a_jour_kstore(a[1])
    elif cmd == 'usb-basculer' and len(a) == 2:
        print(json.dumps(usbsys.basculer(a[1]), ensure_ascii=False))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
