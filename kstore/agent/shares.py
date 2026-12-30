"""Partages de fichiers : NFS (exports.d + exportfs) et SMB (globales générées + partages dans le registre Samba).

Chaque domaine s'applique comme une transaction : copie de l'existant, écriture, rechargement, contrôle, et
restauration de la copie si le contrôle échoue.
"""
from __future__ import annotations

import json
import os
import pwd
import re
import stat
import grp
import uuid

from ..schema import SRV, AclEntry, DesiredState, SmbShare
from .plan import PlanError, Step, Unit, dossier_ouvert, dossier_sans_lien, sans_controle
from .sysrun import CmdError, fault, log, read, run, systemctl, unit_props, write_atomic

EXPORTS = '/etc/exports.d/kstore.exports'
NFS_CONF = '/etc/nfs.conf.d/kstore.conf'
SMB_CONF = '/etc/samba/smb.conf'
DIRECTORY = '/etc/kstore/directory.json'
SNAPROOT = f'{SRV}/.snap'
RECYCLE_DIR = '.corbeille'
CORBEILLE_PREP = '/usr/libexec/kstore/corbeille-prep'
PARTAGE_CONTROLE = '/usr/libexec/kstore/partage-controle'     # partage sur un sous-dossier : kstore/partage.py


# --------------------------------------------------------------------------------------------- NFS
def _fsid(state: DesiredState, volume: str, subpath: str) -> str:
    """fsid stable par export : dérivé du nom du volume et du sous-chemin (stable après restauration)."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f'kstore-nfs:{volume}/{subpath}'))


def _path(state: DesiredState, volume: str, subpath: str) -> str:
    v = next(x for x in state.volumes if x.name == volume)
    return f'{v.mountpoint}/{subpath}'.rstrip('/') if subpath else v.mountpoint


def _subtree(subpath: str) -> str:
    """Export d'un sous-dossier : « subtree_check » (revue 1.9.1, X3-B2). exports(5), « Subdirectory Exports » : un
    utilisateur peut atteindre des fichiers hors du sous-dossier exporté en devinant des descripteurs de fichier, ou en
    remplaçant le sous-dossier exporté par un lien symbolique vers un autre dossier ; « The only way to prevent this is
    by using the subtree_check option ». Contrepartie (même page) : un fichier ouvert par un client et déplacé dans un
    autre dossier devient inaccessible par son descripteur (ESTALE) ; un export du volume entier n'a ni le risque ni la
    contrepartie et reste en « no_subtree_check » (datastores ESXi compris : toujours le volume entier).
    Jamais « crossmnt » ni « nohide » : un système de fichiers monté sous un export n'est pas servi."""
    return 'subtree_check' if subpath else 'no_subtree_check'


def _chemin_exports(p: str) -> str:
    """exports(5) : espace écrit « \\040 » ; sinon la suite du chemin est lue comme un client, et le contrôle des liens porte sur un
    autre dossier que celui exporté."""
    return p.replace(' ', '\\040')


def render_exports(state: DesiredState) -> str:
    lines = ['# Généré par kstore — modifié uniquement depuis l\'interface (sinon écart signalé).']
    for e in sorted(state.nfs_exports, key=lambda x: x.key):
        sans_controle(e.model_dump(), EXPORTS)
        path = _chemin_exports(_path(state, e.volume, e.subpath))
        opts = []
        for c in e.clients:
            o = [c.access, 'sync', _subtree(e.subpath), c.squash, f'sec={c.sec}', f'fsid={_fsid(state, e.volume, e.subpath)}']
            opts.append(f'{c.host}({",".join(o)})')
        lines.append(f'{path} {" ".join(opts)}')
    return '\n'.join(lines) + '\n'


def render_nfs_conf(state: DesiredState) -> str:
    g = state.nfs_globals
    v = set(g.versions)
    sans_controle(g.model_dump(), NFS_CONF)
    return ('# Généré par kstore\n[nfsd]\n'
            f'threads={g.threads}\n' + (f'host={g.listen}\n' if g.listen else '') +
            f'vers3={"y" if "3" in v else "n"}\nvers4={"y" if v & {"4.1", "4.2"} else "n"}\n'
            'vers4.0=n\n'
            f'vers4.1={"y" if "4.1" in v else "n"}\nvers4.2={"y" if "4.2" in v else "n"}\n'
            '[mountd]\nport=20048\n[statd]\nport=32765\noutgoing-port=32766\n[lockd]\nport=32803\nudp-port=32769\n')


def exportfs_state() -> dict[str, set[str]]:
    """exportfs -s : « chemin  client(options) » — seule sortie disponible, format stable et testé."""
    return _parse_exportfs(run(['exportfs', '-s'], check=False, quiet=True).stdout)


def _parse_exportfs(texte: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    cur = None
    for line in (texte or '').splitlines():
        if not line.strip():
            continue
        if line[0] not in ' \t':
            m = re.match(r'(.*?)\s+(\S+\(.*)$', line)          # le chemin peut contenir des espaces
            cur = (m[1] if m else line).rstrip().replace('\\040', ' ')
            out.setdefault(cur, set())
            rest = m[2].split() if m else []
        else:
            rest = line.split()
        for r in rest:
            if cur and '(' in r:
                out[cur].add(r.split('(', 1)[0])
    return out


def instances_nfs(desired: DesiredState) -> dict[str, dict] | None:
    """Haute disponibilité actif / actif ou 3 nœuds : une instance NFS par ressource DRBD de ce nœud (bug 8, identité
    NFS 4.1 propre : kstore/nfsinst.py). Renvoie {ressource: {exports, conf, instance, fw}} (exports vides : instance
    à arrêter), ou None hors de ces modes (tout reste au nfsd de l'hôte)."""
    from . import ha, network
    c = ha.conf()
    if not c or not ha.multi(c):
        return None
    from .. import nfsinst
    vr = ha._vols_par_res(desired)
    fw = network.fw_courant()
    g = desired.nfs_globals
    out = {}
    for r in ha.ressources(c):
        st = desired.model_copy(update={'nfs_exports': [e for e in desired.nfs_exports if vr.get(e.volume) == r]})
        vip = ha._rc(c, r)['vip']
        out[r] = {'exports': render_exports(st) if st.nfs_exports else '',
                  'conf': nfsinst.render_conf(g.threads, list(g.versions), c['cluster'], r),
                  'instance': json.dumps({'res': r, 'cluster': c['cluster'], 'vip': vip, 'iface': c['iface'],
                                          'scope': nfsinst.scope(c['cluster'], r)}, indent=1, sort_keys=True) + '\n',
                  'fw': nfsinst.render_fw(fw, c['iface'])}
    return out


def _inst_actif(r: str) -> bool:
    from .. import nfsinst
    return unit_props(nfsinst.UNITE.format(r)).get('ActiveState') == 'active'


def _inst_fichiers(r: str) -> dict:
    from .. import nfsinst
    d = f'{nfsinst.ETC}/{r}'
    return {k: read(f'{d}/{f}', '') for k, f in (('exports', 'exports'), ('conf', 'nfs.conf'),
                                                 ('instance', 'instance.json'), ('fw', 'fw.nft'))}


def _inst_ecrire(r: str, f: dict):
    from .. import nfsinst
    d = f'{nfsinst.ETC}/{r}'
    for k, nom in (('exports', 'exports'), ('conf', 'nfs.conf'), ('instance', 'instance.json'), ('fw', 'fw.nft')):
        write_atomic(f'{d}/{nom}', f.get(k) or '', 0o644 if k != 'fw' else 0o600)


def _inst_appliquer(r: str, voulu: dict, avant: dict, actif: bool):
    """Instance r : démarrée (exports présents), exports relus (exportfs -ra dans l'instance), redémarrée si son
    identité, son adresse, sa configuration ou son pare-feu changent, arrêtée sans exports."""
    from .. import nfsinst
    u = nfsinst.UNITE.format(r)
    if not voulu['exports']:
        if actif:
            systemctl('stop', u, check=False)
        return
    _inst_ecrire(r, voulu)
    if not actif:
        systemctl('reset-failed', u, check=False)
        systemctl('start', u)
    elif any(voulu[k] != avant.get(k) for k in ('conf', 'instance', 'fw')):
        systemctl('restart', u)
    else:
        nfsinst.dans(r, ['exportfs', '-ra'])


def _inst_exports(r: str) -> dict[str, set[str]]:
    from .. import nfsinst
    return _parse_exportfs(nfsinst.dans(r, ['exportfs', '-s'], check=False).stdout)


def plan_nfs(desired: DesiredState) -> list[Unit]:
    nfs_off = any(sv.name == 'nfs' and not sv.enabled for sv in desired.services)
    inst = instances_nfs(desired)
    hote = desired
    if inst is not None:
        # exports des volumes d'une ressource DRBD : servis par l'instance de la ressource, pas par l'hôte
        from . import ha
        vr = ha._vols_par_res(desired)
        dans_inst = {e.key for e in desired.nfs_exports if vr.get(e.volume) in inst}
        hote = desired.model_copy(update={'nfs_exports': [e for e in desired.nfs_exports if e.key not in dans_inst]})
        if nfs_off:
            inst = {r: dict(v, exports='') for r, v in inst.items()}
    want = render_exports(hote)
    conf = render_nfs_conf(desired)
    have, have_conf = read(EXPORTS, ''), read(NFS_CONF, '')
    # nfs-server en échec alors qu'il y a des exports : au démarrage, le générateur nfs-server-generator (nfs.systemd(7))
    # fait dépendre nfs-server du montage de chaque chemin exporté ; un volume haute disponibilité pas encore monté
    # (copie DRBD Secondary au démarrage) le fait échouer. Il faut le relancer une fois le volume monté (banc
    # actif / actif 2026-12-20 : datastore B muet après le redémarrage brutal de 01a).
    relancer = bool(hote.nfs_exports) and not nfs_off and \
        unit_props('nfs-server.service').get('ActiveState') != 'active'
    inst_avant = {r: _inst_fichiers(r) for r in inst or {}}
    inst_actif = {r: _inst_actif(r) for r in inst or {}}
    inst_change = [r for r, v in (inst or {}).items()
                   if (bool(v['exports']) != inst_actif[r]) or
                   (v['exports'] and any(v[k] != inst_avant[r][k] for k in ('exports', 'conf', 'instance', 'fw')))]
    if want == have and conf == have_conf and not relancer and not inst_change:
        return []
    old_lines = {l.split()[0]: l for l in (have or '').splitlines() if l and not l.startswith('#')}
    new_lines = {l.split()[0]: l for l in want.splitlines() if l and not l.startswith('#')}
    steps = []
    for p_, l in new_lines.items():
        if p_ not in old_lines:
            steps.append(Step('nfs.export.add', p_, '—', ' '.join(x.split('(')[0] for x in l.split()[1:])))
        elif old_lines[p_] != l:
            steps.append(Step('nfs.export.set', p_, 'modifié', ' '.join(x.split('(')[0] for x in l.split()[1:])))
    for p_ in old_lines:
        if p_ not in new_lines:
            steps.append(Step('nfs.export.remove', p_, 'exporté', '—'))
    if relancer:
        steps.append(Step('nfs.server.start', 'nfs-server', 'arrêté', 'actif'))
    if conf != have_conf:
        steps.append(Step('nfs.conf.set', NFS_CONF, 'modifié' if have_conf else '—',
                          'versions ' + ', '.join(desired.nfs_globals.versions)))
    for r in inst_change:
        v = inst[r]
        chemins = ' '.join(l.split()[0] for l in v['exports'].splitlines() if l and not l.startswith('#'))
        if not v['exports']:
            steps.append(Step('nfs.instance.stop', f'NFS {r}', 'servi', '—'))
        elif not inst_actif[r]:
            steps.append(Step('nfs.instance.start', f'NFS {r}', '—', chemins))
        else:
            steps.append(Step('nfs.instance.set', f'NFS {r}', 'modifié', chemins))

    def do():
        for e in desired.nfs_exports:
            v = next(x for x in desired.volumes if x.name == e.volume)
            dossier_sans_lien(v.mountpoint, e.subpath)      # aucun lien suivi : jamais d'export hors du volume
        write_atomic(EXPORTS, want)
        if conf != have_conf:
            write_atomic(NFS_CONF, conf)
            if unit_props('nfs-server.service').get('ActiveState') == 'active':
                systemctl('restart', 'nfs-server.service')
        if relancer:
            systemctl('reset-failed', 'nfs-server.service', check=False)
            systemctl('start', 'nfs-server.service')
        run(['exportfs', '-ra'])
        for r in inst_change:
            _inst_appliquer(r, inst[r], inst_avant[r], inst_actif[r])
        fault('nfs')

    def verify():
        st = exportfs_state()
        for e in hote.nfs_exports:
            p_ = _path(desired, e.volume, e.subpath)
            if unit_props('nfs-server.service').get('ActiveState') != 'active':
                break
            if p_ not in st or not {c.host for c in e.clients} <= st[p_]:
                raise RuntimeError(f'export {p_} absent de exportfs -s après application')
        for r, v in (inst or {}).items():
            if not v['exports']:
                if _inst_actif(r):
                    raise RuntimeError(f'instance NFS {r} encore active sans export')
                continue
            si = _inst_exports(r)
            for l in v['exports'].splitlines():
                if l and not l.startswith('#') and l.split()[0].replace('\\040', ' ') not in si:
                    raise RuntimeError(f'export {l.split()[0]} absent de l\'instance NFS {r} après application')

    def undo():
        if have:
            write_atomic(EXPORTS, have)
        elif os.path.exists(EXPORTS):
            os.unlink(EXPORTS)
        if conf != have_conf:
            if have_conf:
                write_atomic(NFS_CONF, have_conf)
            elif os.path.exists(NFS_CONF):
                os.unlink(NFS_CONF)
            if unit_props('nfs-server.service').get('ActiveState') == 'active':
                systemctl('restart', 'nfs-server.service', check=False)
        run(['exportfs', '-ra'], check=False)
        for r in inst_change:
            try:
                if inst_actif[r]:
                    _inst_ecrire(r, inst_avant[r])
                    systemctl('restart', nfsinst_unite(r), check=False)
                else:
                    systemctl('stop', nfsinst_unite(r), check=False)
            except Exception as e:
                log(f'instance NFS {r} : retour arrière : {e}')
    imp = 'redémarrage nfs-server (versions/threads)' if conf != have_conf else ''
    return [Unit('nfs', 'Exports NFS', steps, do, undo, verify, impact=imp)]


def nfs_fw_refresh():
    """Pare-feu changé : règles NFS reportées dans les instances NFS en marche (sans les redémarrer)."""
    from . import ha, network
    from .. import nfsinst
    c = ha.conf()
    if not c or not ha.multi(c):
        return
    fw = network.fw_courant()
    for r in ha.ressources(c):
        if not _inst_actif(r):
            continue
        texte = nfsinst.render_fw(fw, c['iface'])
        write_atomic(f'{nfsinst.ETC}/{r}/fw.nft', texte, 0o600)
        nfsinst.dans(r, ['nft', '-f', f'{nfsinst.ETC}/{r}/fw.nft'] if texte else
                     ['nft', 'delete', 'table', 'inet', 'kstore'], check=False)


def nfsinst_unite(r: str) -> str:
    from .. import nfsinst
    return nfsinst.UNITE.format(r)


# --------------------------------------------------------------------------------------------- SMB
def directory() -> dict:
    return json.loads(read(DIRECTORY, '{"mode": "local"}'))


# valeurs de la jonction : écrites dans smb.conf et krb5.conf, relues par root
REALM_RE = re.compile(r'^[a-z0-9]([a-z0-9-]{0,62}\.)+[a-z]{2,63}$')
WG_RE = re.compile(r'^[A-Z0-9][A-Z0-9-]{0,14}$')


def valeurs_ad(d: dict):
    """Domaine et noms NetBIOS de la jonction, contrôlés avant chaque écriture d'un fichier de configuration."""
    for k, m, vide in (('realm', REALM_RE, False), ('workgroup', WG_RE, False), ('netbios', WG_RE, True)):
        v = d.get(k)
        if v is None and vide:
            continue
        if not isinstance(v, str) or not m.fullmatch(v):
            raise PlanError(f'jonction au domaine : {k} invalide ({str(v)[:40]!r})')


def render_smb_conf(state: DesiredState, d: dict | None = None) -> str:
    g = state.smb_globals
    d = d if d is not None else directory()
    sans_controle(g.model_dump(), SMB_CONF)
    if d.get('mode') == 'ad':
        valeurs_ad(d)
    proto = {'SMB2': 'SMB2_10', 'SMB3': 'SMB3_00'}[g.min_protocol]
    lines = ['# Généré par kstore — globales uniquement ; partages dans le registre Samba (net conf).',
             '[global]',
             f'   server string = {g.server_string}',
             f'   server min protocol = {proto}',
             f'   server smb encrypt = {g.smb_encrypt}',
             '   disable netbios = yes', '   smb ports = 445',
             '   registry shares = yes',
             '   map to guest = never', '   restrict anonymous = 2',
             '   load printers = no', '   printing = bsd', '   printcap name = /dev/null', '   disable spoolss = yes',
             '   log level = 1', '   logging = systemd',
             '   ea support = yes', '   vfs objects = acl_xattr',
             '   map acl inherit = yes', '   store dos attributes = yes',
             '   unix extensions = no',
             # liens symboliques (revue 1.9.1, X3-B2) : smbd ne suit jamais un lien qui sort du dossier partagé
             # (« wide links = no », posé sur chaque partage) ; valeurs par défaut de Samba écrites en clair pour
             # qu'un réglage ajouté à la main ne les renverse pas sans être vu
             '   allow insecure wide links = no',
             # corbeille (partages avec vfs_recycle) : un dossier par utilisateur ; en AD « DOMAINE.nom », pour qu'un
             # compte local et un compte du domaine (ou de deux domaines) de même nom n'aient pas le même dossier
             # (déplacement impossible = fichier effacé définitivement par vfs_recycle)
             f'   recycle:repository = {RECYCLE_DIR}/' + ('%D.%U' if d.get('mode') == 'ad' else '%U')]
    if g.interfaces:
        lines += [f'   interfaces = lo {" ".join(g.interfaces)}', '   bind interfaces only = yes']
    if d.get('mode') == 'ad':
        wg = d['workgroup']
        if d.get('netbios'):
            # haute disponibilité : compte machine commun au nom du cluster, secret partagé par les deux nœuds —
            # pas de rotation automatique (un nœud qui le changerait seul couperait l'autre)
            lines += [f'   netbios name = {d["netbios"]}', '   machine password timeout = 0']
        lines += ['   security = ads', f'   realm = {d["realm"].upper()}', f'   workgroup = {wg}',
                  '   kerberos method = secrets and keytab', '   winbind use default domain = no',
                  '   winbind enum users = no', '   winbind enum groups = no', '   winbind refresh tickets = yes',
                  '   winbind offline logon = no', '   template shell = /usr/sbin/nologin',
                  '   template homedir = /nonexistent',
                  '   idmap config * : backend = tdb', '   idmap config * : range = 3000000-3999999',
                  f'   idmap config {wg} : backend = rid', f'   idmap config {wg} : range = 100000-2999999',
                  '   passdb backend = tdbsam']
    else:
        lines += ['   security = user', '   server role = standalone server', f'   workgroup = {g.workgroup}',
                  '   passdb backend = tdbsam']
    return '\n'.join(lines) + '\n'


def _smb_principal(e: AclEntry) -> str:
    n = e.principal
    if e.kind == 'group':
        return f'@"{n}"' if ' ' in n else f'@{n}'
    return f'"{n}"' if ' ' in n else n


def share_params(state: DesiredState, s: SmbShare) -> list[tuple[str, str]]:
    v = next(x for x in state.volumes if x.name == s.volume)
    path = f'{v.mountpoint}/{s.subpath}'.rstrip('/') if s.subpath else v.mountpoint
    p = [('path', path), ('comment', s.comment), ('browseable', 'yes' if s.browseable else 'no'),
         ('read only', 'yes' if s.read_only else 'no'), ('guest ok', 'yes' if s.guest_ok else 'no'),
         ('access based share enum', 'yes' if s.abe else 'no'), ('inherit acls', 'yes'),
         ('map acl inherit', 'yes'),
         # un lien posé dans le partage qui pointe hors du partage n'est jamais suivi (smb.conf(5), wide links) ;
         # les liens internes au partage restent suivis (follow symlinks, défaut)
         ('wide links', 'no')]
    if s.subpath:
        # partage sur un sous-dossier : le chemin est recontrôlé par root à chaque connexion (aucun lien symbolique du
        # point de montage au dossier), connexion refusée sinon — kstore/partage.py (X3-B2)
        p += [('root preexec', f"{PARTAGE_CONTROLE} '{v.mountpoint}' '{s.subpath}'"), ('root preexec close', 'yes')]
    vfs = []
    if v.acl_master == 'smb':
        vfs.append('acl_xattr')
    if s.shadow_copy:
        vfs.append('shadow_copy2')
        # noms des snapshots kstore (storage.snap_stamp, UTC) : ZFS <pool>/<vol>@GMT-AAAA.MM.JJ-hh.mm.ss (lus dans
        # .zfs/snapshot, relatif au point de montage du volume) ; LVM fin : montés en lecture seule sous
        # /srv/kstore/.snap/<vol>/@GMT-… (chemin absolu). Partage sur un sous-dossier : shadow:snapsharepath = chemin
        # du partage dans le snapshot (incompatible avec shadow:basedir, d'où son absence, vfs_shadow_copy2(8)).
        if v.zpool:
            p += [('shadow:snapdir', '.zfs/snapshot'), ('shadow:format', 'GMT-%Y.%m.%d-%H.%M.%S')]
        else:
            p += [('shadow:snapdir', f'{SNAPROOT}/{v.name}'), ('shadow:format', '@GMT-%Y.%m.%d-%H.%M.%S')]
        p += [('shadow:sort', 'desc'), ('shadow:localtime', 'no')]
        if s.subpath:
            p.append(('shadow:snapsharepath', s.subpath))
    if s.recycle:
        vfs.append('recycle')
        # recycle:touch : date d'accès = date de suppression, lue par la purge quotidienne (recycle_purge) ;
        # .corbeille créée par kstore en 1777 sans ACL (_corbeille_racine), puis un dossier 0700 par utilisateur :
        # chacun ne voit que ses propres fichiers supprimés. recycle:repository est dans les globales (nom du dossier
        # selon le mode local / AD, render_smb_conf) ; le dossier de l'utilisateur est préparé à la connexion par
        # kstore.corbeille (root preexec : créé à son nom, dossier usurpé écarté). Samba neutralise ' " ` ; $ % dans
        # ses substitutions : les apostrophes protègent l'appel.
        p += [('recycle:keeptree', 'yes'), ('recycle:versions', 'yes'),
              ('recycle:touch', 'yes'), ('recycle:directory_mode', '0700')]
        if s.subpath:
            # une seule commande « root preexec » par partage : le contrôle du chemin prépare ensuite la corbeille
            p = [(k, f"{val} '%D' '%U' '%u'" if k == 'root preexec' else val) for k, val in p]
        else:
            p.append(('root preexec', f"{CORBEILLE_PREP} '{path}' '%D' '%U' '%u'"))
        if s.recycle_exclude:
            p.append(('recycle:exclude', ','.join(s.recycle_exclude)))
        if s.recycle_exclude_dir:
            p.append(('recycle:exclude_dir', ','.join(s.recycle_exclude_dir)))
        if s.recycle_maxsize_mib:
            p.append(('recycle:maxsize', str(s.recycle_maxsize_mib << 20)))
    if s.audit:
        vfs.append('full_audit')
        p += [('full_audit:prefix', '%u|%I|%S'), ('full_audit:success', 'connect disconnect mkdirat renameat unlinkat'),
              ('full_audit:failure', 'connect'), ('full_audit:facility', 'local5'), ('full_audit:priority', 'notice')]
    p.append(('vfs objects', ' '.join(vfs) if vfs else ''))
    if s.acl:
        p.append(('valid users', ' '.join(_smb_principal(e) for e in s.acl)))
        rd = [_smb_principal(e) for e in s.acl if e.perm == 'read']
        wr = [_smb_principal(e) for e in s.acl if e.perm in ('full', 'change')]
        if rd:
            p.append(('read list', ' '.join(rd)))
        if wr and s.read_only:
            p.append(('write list', ' '.join(wr)))
    return [(k, val) for k, val in p if val != '' or k == 'vfs objects']


def share_path(state: DesiredState, s: SmbShare) -> str:
    v = next(x for x in state.volumes if x.name == s.volume)
    return f'{v.mountpoint}/{s.subpath}'.rstrip('/') if s.subpath else v.mountpoint


def _corbeille_racine(base: str, sous: str = ''):
    """Dossier .corbeille d'un partage (<base>/<sous>/.corbeille) : root, 1777 (chacun y crée son dossier, sans
    pouvoir toucher à celui des autres), sans ACL héritée de la racine du partage (sinon les groupes du partage
    verraient toutes les corbeilles). Tout par le descripteur du dossier (dossier_ouvert) : un lien posé à la place
    de .corbeille, même entre le contrôle et l'action, n'est jamais suivi (revue 1.9.1, X3-B2)."""
    with dossier_ouvert(base, f'{sous or ""}/{RECYCLE_DIR}') as d:
        st = os.fstat(d.fd)
        if st.st_uid != 0 or (st.st_mode & 0o7777) != 0o1777 or current_acl(d.par_fd).count(':') > 6:
            run(['setfacl', '-b', '-k', d.par_fd], check=False)
            os.fchown(d.fd, 0, 0)
            os.fchmod(d.fd, 0o1777)


def recycle_purge(state: DesiredState, now: float | None = None, arret=None) -> dict:
    """Purge quotidienne des corbeilles (minuterie kstore-recycle.timer) : fichiers supprimés depuis plus de
    recycle_days jours (date d'accès posée à la suppression par recycle:touch), puis dossiers vides. Jamais de
    lien suivi ; rien hors de <partage>/.corbeille."""
    import time as _t
    now = now or _t.time()
    out = {}
    for s in state.smb_shares:
        if not s.recycle or not s.recycle_days:
            continue
        racine = f'{share_path(state, s)}/{RECYCLE_DIR}'
        if not os.path.isdir(racine) or os.path.islink(racine):
            continue
        limite = now - s.recycle_days * 86400
        n = octets = 0
        # os.fwalk : chaque dossier est ouvert sans suivre de lien et chaque suppression est relative à son
        # descripteur ; un dossier remplacé par un lien pendant la purge (course) ne mène jamais hors de la corbeille
        # (revue kastel 0.6.0, N1-4 : root ne suit aucun lien posé par un utilisateur)
        for d, dirs, files, dfd in os.fwalk(racine, topdown=False, follow_symlinks=False):
            if arret and arret():
                # 1.9.3 : une bascule HA ne doit jamais attendre la purge (démontage du volume) : arrêt, reprise demain
                log(f'corbeille {s.name} : purge interrompue (bascule de la haute disponibilité), reprise au prochain passage')
                out[s.name] = {'fichiers': n, 'octets': octets, 'jours': s.recycle_days, 'interrompu': True}
                return out
            for f in files:
                try:
                    st = os.lstat(f, dir_fd=dfd)
                    if st.st_atime < limite:
                        os.unlink(f, dir_fd=dfd)
                        n += 1
                        octets += st.st_size
                except FileNotFoundError:
                    pass
            for x in dirs:
                try:
                    st = os.lstat(x, dir_fd=dfd)
                except FileNotFoundError:
                    continue
                if stat.S_ISLNK(st.st_mode):        # liens vers des dossiers : listés dans dirs, jamais parcourus
                    if st.st_atime < limite:
                        os.unlink(x, dir_fd=dfd)
                elif d != racine:                    # arborescence recréée par keeptree, vide
                    try:
                        os.rmdir(x, dir_fd=dfd)
                    except OSError:
                        pass
        out[s.name] = {'fichiers': n, 'octets': octets, 'jours': s.recycle_days}
        if n:
            log(f'corbeille {s.name} : {n} fichier(s) de plus de {s.recycle_days} j purgé(s) ({octets} octets)')
    return out


def render_registry(state: DesiredState) -> str:
    out = []
    for s in sorted(state.smb_shares, key=lambda x: x.name.lower()):
        out.append(f'[{s.name}]')
        for k, v in share_params(state, s):
            out.append(f'\t{k} = {v}')
        out.append('')
    return '\n'.join(out)


def registry_dump() -> str:
    p = run(['net', 'conf', 'list'], check=False, quiet=True)
    return p.stdout if p.returncode == 0 else ''


def _parse_conf(text: str) -> dict[str, dict[str, str]]:
    out, cur = {}, None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(('#', ';')):
            continue
        if line.startswith('[') and line.endswith(']'):
            cur = line[1:-1]
            out[cur] = {}
        elif cur is not None and '=' in line:
            k, v = line.split('=', 1)
            out[cur][k.strip().lower()] = v.strip()
    return out


def _import_registry(text: str):
    """Remplace tout le registre par text (net conf import, après test à blanc -T)."""
    tmp = '/run/kstore/smb-registry.conf'
    write_atomic(tmp, text or '\n', 0o600)
    try:
        if text.strip():
            run(['net', 'conf', 'import', '-T', tmp], quiet=True)
            run(['net', 'conf', 'import', tmp])
        else:
            run(['net', 'conf', 'drop'], check=False)
    finally:
        os.unlink(tmp)


def _reload_smb():
    if unit_props('smbd.service').get('ActiveState') == 'active':
        run(['smbcontrol', 'smbd', 'reload-config'], check=False)


def _acl_spec(e: AclEntry) -> str:
    perm = 'rwx' if e.perm in ('full', 'change') else 'r-x'
    return f'{"g" if e.kind == "group" else "u"}:{e.principal}:{perm}'


def _resolve_principal(e: AclEntry, desired: DesiredState):
    if e.principal in ({g.name for g in desired.groups} if e.kind == 'group' else {u.name for u in desired.users}):
        return                         # créé par une unité précédente du même plan
    try:
        (grp.getgrnam if e.kind == 'group' else pwd.getpwnam)(e.principal)
    except KeyError:
        raise PlanError(f'principal {e.principal} introuvable (compte local ou groupe AD résolu par winbind)')


def current_acl(path: str) -> str:
    p = run(['getfacl', '-cp', path], check=False, quiet=True)
    return p.stdout if p.returncode == 0 else ''


def plan_smb(desired: DesiredState) -> list[Unit]:
    units = []
    conf = render_smb_conf(desired)
    have_conf = read(SMB_CONF, '')
    reg = render_registry(desired)
    have_reg = registry_dump()
    vols = {v.name: v for v in desired.volumes}
    for s in desired.smb_shares:
        for e in s.acl:
            _resolve_principal(e, desired)
    if conf != have_conf or _parse_conf(reg) != _parse_conf(have_reg):
        old, new = _parse_conf(have_reg), _parse_conf(reg)
        steps = []
        if conf != have_conf:
            steps.append(Step('smb.globals.set', SMB_CONF, 'modifié' if have_conf else '—', 'généré (testparm)'))
        for n in new:
            if n not in old:
                steps.append(Step('smb.share.add', n, '—', new[n].get('path', '')))
            elif old[n] != new[n]:
                diff = [k for k in new[n] if old[n].get(k) != new[n][k]] + [k for k in old[n] if k not in new[n]]
                steps.append(Step('smb.share.set', n, 'modifié', ', '.join(sorted(set(diff)))[:120]))
        for n in old:
            if n not in new:
                steps.append(Step('smb.share.remove', n, old[n].get('path', ''), '—'))
        restart = conf != have_conf and ('interfaces' in conf or 'security' in conf) and \
            _parse_conf(conf).get('global', {}).get('security') != _parse_conf(have_conf or '').get('global', {}).get('security')

        def do():
            for s in desired.smb_shares:
                v = vols[s.volume]
                dossier_sans_lien(v.mountpoint, s.subpath)  # aucun lien suivi : jamais de partage hors du volume
                if s.recycle:
                    _corbeille_racine(v.mountpoint, s.subpath)
            if conf != have_conf:
                tmp = '/etc/samba/.smb.conf.kstore-new'
                write_atomic(tmp, conf)
                run(['testparm', '-s', '--suppress-prompt', tmp], quiet=True)
                os.replace(tmp, SMB_CONF)
            _import_registry(reg)
            if restart and unit_props('smbd.service').get('ActiveState') == 'active':
                systemctl('restart', 'smbd.service')
            else:
                _reload_smb()
            fault('smb')

        def verify():
            names = set(run(['net', 'conf', 'listshares'], quiet=True).stdout.split())
            want = {s.name for s in desired.smb_shares}
            if {n.lower() for n in names} != {n.lower() for n in want}:
                raise RuntimeError(f'registre Samba : {sorted(names)} au lieu de {sorted(want)}')
            run(['testparm', '-s', '--suppress-prompt'], quiet=True)

        def undo():
            if conf != have_conf:
                if have_conf:
                    write_atomic(SMB_CONF, have_conf)
            _import_registry(have_reg)
            _reload_smb()
        units.append(Unit('smb', 'Partages SMB', steps, do, undo, verify,
                          impact='redémarrage smbd (sessions coupées)' if restart else 'rechargement à chaud'))
    # ACL POSIX racine des partages (héritage par ACL par défaut)
    for s in desired.smb_shares:
        if not s.acl:
            continue
        v = vols[s.volume]
        path = f'{v.mountpoint}/{s.subpath}'.rstrip('/') if s.subpath else v.mountpoint
        specs = [_acl_spec(e) for e in s.acl]
        voulu = _acl_text(specs)
        avant = current_acl(path) if os.path.isdir(path) else ''
        if avant and _acl_norm(avant) == _acl_norm(voulu):
            continue

        def do(path=path, specs=specs, v=v, s=s):
            fault('acl')
            # dossier tenu par son descripteur : chmod / setfacl jamais au travers d'un lien, même posé entre le
            # contrôle et l'action (revue 1.9.1, X3-B2)
            with dossier_ouvert(v.mountpoint, s.subpath) as d:
                os.fchmod(d.fd, 0o770)
                run(['setfacl', '-b', d.par_fd])
                mod = ','.join(specs + ['m::rwx'])
                run(['setfacl', '-m', mod, d.par_fd])
                run(['setfacl', '-d', '-m', ','.join(specs + ['m::rwx', 'u::rwx', 'g::---', 'o::---']), d.par_fd])

        def undo(path=path, avant=avant, v=v, s=s):
            if avant:
                try:
                    with dossier_ouvert(v.mountpoint, s.subpath, creer=False) as d:
                        tmp = '/run/kstore/acl.restore'
                        write_atomic(tmp, f'# file: {d.par_fd}\n' + avant, 0o600)
                        run(['setfacl', '--restore', tmp], check=False)
                        os.unlink(tmp)
                except PlanError as e:
                    log(f'ACL de {path} non remise : {e}')
        units.append(Unit('smb', f'ACL du partage {s.name}',
                          [Step('acl.set', path, 'existante' if avant else '—', ', '.join(specs))], do, undo))
    return units


def _acl_text(specs):
    return '\n'.join(specs)


def _unescape_acl(n: str) -> str:
    """getfacl échappe « \\ » en « \\\\ » et les caractères spéciaux en \\ooo (octal) : TESTAD\\\\dl-x → TESTAD\\dl-x."""
    import re
    return re.sub(r'\\(\\|[0-7]{3})', lambda m: '\\' if m.group(1) == '\\' else chr(int(m.group(1), 8)), n)


def _acl_norm(getfacl_out: str) -> set[str]:
    """Entrées nommées (group:x / user:x) effectives de getfacl — comparées aux specs voulues."""
    out = set()
    for l in getfacl_out.splitlines():
        l = l.strip()
        if l.startswith(('group:', 'user:')) and l.count(':') >= 2:
            k, n, perm = l.split(':')[:3]
            n = _unescape_acl(n)
            if n:
                out.add(f'{k[0]}:{n}:{perm.split()[0]}')
        elif l.startswith(('g:', 'u:')):
            out.add(l)
    return out


def smb_status() -> dict:
    p = run(['smbstatus', '-j'], check=False, quiet=True)
    try:
        return json.loads(p.stdout)
    except json.JSONDecodeError:
        return {}


def nfs_clients() -> list[str]:
    out = []
    if os.path.isdir('/proc/fs/nfsd/clients'):
        for d in os.listdir('/proc/fs/nfsd/clients'):
            info = read(f'/proc/fs/nfsd/clients/{d}/info', '') or ''
            for l in info.splitlines():
                if l.startswith('address:'):
                    out.append(l.split(':', 1)[1].strip().strip('"'))
    from . import ha
    c = ha.conf()
    if c and ha.multi(c):       # clients des instances NFS des ressources haute disponibilité
        from .. import nfsinst
        for r in ha.ressources(c):
            out += nfsinst.clients(r)
    return out


def directory_principals(prefix: str = '') -> list[dict]:
    """Groupes et utilisateurs résolvables (locaux kstore + AD via winbind) pour la complétion des ACL."""
    out = []
    for g in grp.getgrall():
        if 10000 <= g.gr_gid <= 59999 and g.gr_name.lower().startswith(prefix.lower()):
            out.append({'principal': g.gr_name, 'kind': 'group', 'source': 'local'})
    if directory().get('mode') == 'ad':
        p = run(['wbinfo', '-g'], check=False, quiet=True)
        for n in p.stdout.splitlines():
            short = n.split('\\', 1)[-1]
            if short.lower().startswith(prefix.lower()) or n.lower().startswith(prefix.lower()):
                out.append({'principal': n, 'kind': 'group', 'source': 'ad'})
        out.sort(key=lambda x: (not x['principal'].split('\\')[-1].lower().startswith('dl-'), x['principal'].lower()))
    return out[:200]


__all__ = ['plan_nfs', 'plan_smb', 'recycle_purge', 'share_path', 'render_exports', 'render_smb_conf', 'render_registry', 'smb_status',
           'nfs_clients', 'directory_principals', 'exportfs_state', 'directory', 'CmdError']
