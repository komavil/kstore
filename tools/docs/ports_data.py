"""Flux réseau de kstore : source unique de la section Ports (page Administration → Ports de l'interface,
docs/ports.html, docs/ports.md, docs/ports.en.md, docs/images/ports-*.svg), format commun v2.

Relevé dans le code et sur une OVA réelle (1.7.2 : ss -tulpn, rpcinfo -p, nft, /etc/nfs.conf.d, chrony.conf, sources
apt), repris tel quel de la page Ports 1.7.3 : chaque flux garde son port et son protocole. Références principales :
kstore/agent/network.py (PORTS, nft_conf), kstore/agent/shares.py et kstore/nfsinst.py (ports NFS 3 fixés),
kstore/schema.py (iSCSI, NVMe/TCP, S3, réception des réplications, SMTP, syslog), kstore/agent/ha.py, kstore/had.py,
kstore/witness.py (HA, témoin), kstore/agent/repl.py, kstore/agent/agregat.py, kstore/agent/identity.py (AD),
kstore/agent/alertes.py, kstore/api/updates.py, kstore/api/auth.py, kstore/vsphere.py et le plugin kstore-vcenter.
Adresses : exemples RFC 5737 uniquement. tests/unit/test_ports.py vérifie que les ports du code y figurent.
Données littérales seulement (aucune fonction, aucun appel, aucun import) : le site public les lit sans exécuter le
fichier ; tests/unit/test_ports.py le vérifie.
"""


ADM = {'fr': "Poste d'administration", 'en': 'Admin workstation'}
K = 'kstore'
NFS3 = {'fr': 'Clients NFS 3', 'en': 'NFS 3 clients'}
NOEUD = {'fr': 'Nœud HA', 'en': 'HA node'}
AUTRE = {'fr': 'Autre nœud', 'en': 'Other node'}
DC = {'fr': 'Contrôleurs de domaine', 'en': 'Domain controllers'}
APP = {'fr': 'Appliance kstore-vcenter', 'en': 'kstore-vcenter appliance'}
ESX = {'fr': 'Hôtes ESXi', 'en': 'ESXi hosts'}
BMC = {'fr': 'BMC du serveur physique', 'en': 'Physical server BMC'}
SYSLOG = {'fr': 'Serveur syslog', 'en': 'Syslog server'}
VSC = {'fr': 'Navigateur (vSphere Client)', 'en': 'Browser (vSphere Client)'}
NAS = {'fr': 'Destination des sauvegardes (NAS)', 'en': 'Backup destination (NAS)'}


FLOWS = [
    # administration
    {'id': 'web', 'src': ADM, 'dst': K, 'port': '443', 'proto': 'TCP', 'required': True,
     'note': {'fr': 'interface web et API (HTTPS)', 'en': 'web interface and API (HTTPS)'}},
    {'id': 'ssh', 'src': ADM, 'dst': K, 'port': '22', 'proto': 'TCP', 'required': False,
     'note': {'fr': 'SSH de root, seulement pendant un accès système ouvert avec SSH', 'en': 'root SSH, only while system access is open with SSH'}},
    {'id': 'metrics', 'src': {'fr': 'Serveur Prometheus', 'en': 'Prometheus server'}, 'dst': K, 'port': '443',
     'proto': 'TCP', 'required': False, 'note': {'fr': '/metrics', 'en': '/metrics'}},
    {'id': 'kc-nav', 'src': {'fr': 'Navigateur', 'en': 'Browser'}, 'dst': 'Keycloak (OIDC)', 'port': '443',
     'proto': 'TCP', 'required': False,
     'note': {'fr': "port de l'URL de l'émetteur", 'en': 'port of the issuer URL'}, 'hors_schema': True},
    # partages et stockage
    {'id': 'nfs', 'src': {'fr': 'Clients NFS', 'en': 'NFS clients'}, 'dst': K, 'port': '2049', 'proto': 'TCP',
     'required': True, 'note': {'fr': 'NFS 3, 4.1 et 4.2', 'en': 'NFS 3, 4.1 and 4.2'}},
    {'id': 'rpcbind', 'src': NFS3, 'dst': K, 'port': '111', 'proto': 'TCP+UDP', 'required': True,
     'note': {'fr': 'rpcbind', 'en': 'rpcbind'}},
    {'id': 'mountd', 'src': NFS3, 'dst': K, 'port': '20048', 'proto': 'TCP+UDP', 'required': True,
     'note': {'fr': 'rpc.mountd (fixé par kstore)', 'en': 'rpc.mountd (fixed by kstore)'}},
    {'id': 'statd', 'src': NFS3, 'dst': K, 'port': '32765', 'proto': 'TCP+UDP', 'required': True,
     'note': {'fr': 'rpc.statd (fixé par kstore)', 'en': 'rpc.statd (fixed by kstore)'}},
    {'id': 'lockd-t', 'src': NFS3, 'dst': K, 'port': '32803', 'proto': 'TCP', 'required': True,
     'note': {'fr': 'lockd (fixé par kstore)', 'en': 'lockd (fixed by kstore)'}},
    {'id': 'lockd-u', 'src': NFS3, 'dst': K, 'port': '32769', 'proto': 'UDP', 'required': True,
     'note': {'fr': 'lockd (fixé par kstore)', 'en': 'lockd (fixed by kstore)'}},
    {'id': 'statd-out', 'src': K, 'dst': NFS3, 'port': '32766', 'proto': 'UDP', 'required': True,
     'note': {'fr': 'port source des avis de redémarrage de rpc.statd',
              'en': 'source port of rpc.statd reboot notices'},
     'hors_schema': True},
    {'id': 'smb', 'src': {'fr': 'Clients SMB', 'en': 'SMB clients'}, 'dst': K, 'port': '445', 'proto': 'TCP',
     'required': True, 'note': {'fr': 'SMB 2 et 3, NetBIOS désactivé', 'en': 'SMB 2 and 3, NetBIOS disabled'}},
    {'id': 'iscsi', 'src': {'fr': 'Initiateurs iSCSI', 'en': 'iSCSI initiators'}, 'dst': K, 'port': '3260',
     'proto': 'TCP', 'required': True, 'note': {'fr': 'par cible', 'en': 'per target'}},
    {'id': 'nvme', 'src': {'fr': 'Hôtes NVMe/TCP', 'en': 'NVMe/TCP hosts'}, 'dst': K, 'port': '4420', 'proto': 'TCP',
     'required': True, 'note': {'fr': 'par sous-système', 'en': 'per subsystem'}},
    {'id': 's3', 'src': {'fr': 'Applications S3', 'en': 'S3 applications'}, 'dst': K, 'port': '9000', 'proto': 'TCP',
     'required': False,
     'note': {'fr': 'port réglable (page Stockage objet S3)', 'en': 'configurable port (S3 object storage page)'}},
    # haute disponibilité
    {'id': 'drbd-a', 'src': NOEUD, 'dst': AUTRE, 'port': '7789', 'proto': 'TCP', 'required': True,
     'note': {'fr': 'DRBD, ressource A', 'en': 'DRBD, resource A'}},
    {'id': 'drbd-b', 'src': NOEUD, 'dst': AUTRE, 'port': '7790', 'proto': 'TCP', 'required': True,
     'note': {'fr': 'DRBD, ressource B (actif / actif, 3 nœuds)', 'en': 'DRBD, resource B (active / active, 3 nodes)'}},
    {'id': 'drbd-c', 'src': NOEUD, 'dst': AUTRE, 'port': '7791', 'proto': 'TCP', 'required': True,
     'note': {'fr': 'DRBD, 3e ressource (3 nœuds)', 'en': 'DRBD, 3rd resource (3 nodes)'}, 'hors_schema': True},
    {'id': 'ha-u', 'src': NOEUD, 'dst': AUTRE, 'port': '7795', 'proto': 'UDP', 'required': True,
     'note': {'fr': 'kstore-ha : battements, par la réplication, le management et le stockage', 'en': 'kstore-ha: heartbeats, over replication, management and storage'}},
    {'id': 'ha-t', 'src': NOEUD, 'dst': AUTRE, 'port': '7795', 'proto': 'TCP', 'required': True,
     'note': {'fr': 'kstore-ha : requêtes', 'en': 'kstore-ha: requests'}},
    {'id': 'temoin', 'src': NOEUD, 'dst': {'fr': 'Témoin', 'en': 'Witness'}, 'port': '7796', 'proto': 'UDP',
     'required': True, 'note': {'fr': 'actif / actif à 2 nœuds', 'en': '2-node active / active'}},
    # réplication et agrégation
    {'id': 'repl-pair', 'src': {'fr': 'kstore source', 'en': 'Source kstore'},
     'dst': {'fr': 'kstore cible', 'en': 'Target kstore'}, 'port': '443', 'proto': 'TCP', 'required': False,
     'note': {'fr': 'appairage, une fois', 'en': 'pairing, once'}},
    {'id': 'repl', 'src': {'fr': 'kstore source', 'en': 'Source kstore'},
     'dst': {'fr': 'kstore cible', 'en': 'Target kstore'}, 'port': '2222', 'proto': 'TCP', 'required': False,
     'note': {'fr': 'transferts (SSH dédié), port réglable', 'en': 'transfers (dedicated SSH), configurable port'}},
    {'id': 'agregat', 'src': {'fr': "Tête d'agrégat", 'en': 'Aggregate head'},
     'dst': {'fr': 'Membre', 'en': 'Member'}, 'port': '3260', 'proto': 'TCP', 'required': False,
     'note': {'fr': 'LUN iSCSI du membre', 'en': "member's iSCSI LUN"}, 'hors_schema': True},
    # services sortants
    {'id': 'dns', 'src': K, 'dst': {'fr': 'Serveurs DNS', 'en': 'DNS servers'}, 'port': '53', 'proto': 'TCP+UDP',
     'required': True},
    {'id': 'ntp', 'src': K, 'dst': {'fr': 'Serveurs NTP', 'en': 'NTP servers'}, 'port': '123', 'proto': 'UDP',
     'required': False,
     'note': {'fr': 'indispensable avec Active Directory', 'en': 'required with Active Directory'}},
    {'id': 'dhcp', 'src': K, 'dst': {'fr': 'Serveur DHCP', 'en': 'DHCP server'}, 'port': '67', 'proto': 'UDP',
     'required': False, 'note': {'fr': 'réponse sur 68/UDP', 'en': 'reply on 68/UDP'}, 'hors_schema': True},
    {'id': 'dhcp6', 'src': K, 'dst': {'fr': 'Serveur DHCPv6', 'en': 'DHCPv6 server'}, 'port': '547', 'proto': 'UDP',
     'required': False, 'note': {'fr': 'réponse sur 546/UDP', 'en': 'reply on 546/UDP'}, 'hors_schema': True},
    {'id': 'apt', 'src': K, 'dst': 'deb.debian.org, security.debian.org', 'port': '80', 'proto': 'TCP',
     'required': False,
     'note': {'fr': 'mises à jour Debian (paquets signés)', 'en': 'Debian updates (signed packages)'}},
    {'id': 'maj', 'src': K, 'dst': 'api.github.com, github.com', 'port': '443', 'proto': 'TCP', 'required': False,
     'note': {'fr': 'mises à jour de kstore', 'en': 'kstore updates'}},
    {'id': 'cve', 'src': K, 'dst': {'fr': 'Bases de failles (Debian, OSV)', 'en': 'Vulnerability databases (Debian, OSV)'},
     'port': '443', 'proto': 'TCP', 'required': False,
     'note': {'fr': 'security-tracker.debian.org, api.osv.dev ; après accord, rien si import par fichier',
              'en': 'security-tracker.debian.org, api.osv.dev; once allowed, none with file import'}},
    {'id': 'smtp', 'src': K, 'dst': {'fr': 'Serveur SMTP', 'en': 'SMTP server'}, 'port': '587', 'proto': 'TCP',
     'required': False,
     'note': {'fr': 'alertes par e-mail (465 ou 25 selon le réglage)',
              'en': 'e-mail alerts (465 or 25 depending on setting)'}},
    {'id': 'm365', 'src': K, 'dst': 'login.microsoftonline.com', 'port': '443', 'proto': 'TCP', 'required': False,
     'note': {'fr': 'jeton OAuth 2.0 pour Microsoft 365', 'en': 'OAuth 2.0 token for Microsoft 365'},
     'hors_schema': True},
    {'id': 'syslog-u', 'src': K, 'dst': SYSLOG, 'port': '514', 'proto': 'UDP', 'required': False},
    {'id': 'syslog-t', 'src': K, 'dst': SYSLOG, 'port': '514', 'proto': 'TCP', 'required': False},
    {'id': 'syslog-tls', 'src': K, 'dst': SYSLOG, 'port': '6514', 'proto': 'TCP', 'required': False,
     'note': {'fr': 'TLS (RFC 5425)', 'en': 'TLS (RFC 5425)'}},
    {'id': 'kc', 'src': K, 'dst': 'Keycloak (OIDC)', 'port': '443', 'proto': 'TCP', 'required': False},
    # sauvegarde de l'application (.kbak, 1.7.8) : copie vers la destination choisie
    {'id': 'ab-smb', 'src': K, 'dst': NAS, 'port': '445', 'proto': 'TCP', 'required': False,
     'note': {'fr': "sauvegarde de l'application, SMB 2/3", 'en': 'application backup, SMB 2/3'}},
    {'id': 'ab-nfs', 'src': K, 'dst': NAS, 'port': '2049', 'proto': 'TCP', 'required': False,
     'note': {'fr': "sauvegarde de l'application, NFS 4 (NFS 3 : 111 et les ports du "
                    "serveur en plus)",
              'en': 'application backup, NFS 4 (NFS 3: 111 and the '
"server's ports as well)"}},
    {'id': 'ab-sftp', 'src': K, 'dst': NAS, 'port': '22', 'proto': 'TCP', 'required': False,
     'note': {'fr': "sauvegarde de l'application, SFTP", 'en': 'application backup, SFTP'}},
    # Active Directory
    {'id': 'ad-dns', 'src': K, 'dst': DC, 'port': '53', 'proto': 'TCP+UDP', 'required': True},
    {'id': 'ad-krb', 'src': K, 'dst': DC, 'port': '88', 'proto': 'TCP+UDP', 'required': True,
     'note': {'fr': 'Kerberos', 'en': 'Kerberos'}},
    {'id': 'ad-ldap', 'src': K, 'dst': DC, 'port': '389', 'proto': 'TCP', 'required': True,
     'note': {'fr': 'LDAP signé et scellé', 'en': 'signed and sealed LDAP'}},
    {'id': 'ad-cldap', 'src': K, 'dst': DC, 'port': '389', 'proto': 'UDP', 'required': True,
     'note': {'fr': 'CLDAP', 'en': 'CLDAP'}},
    {'id': 'ad-smb', 'src': K, 'dst': DC, 'port': '445', 'proto': 'TCP', 'required': True,
     'note': {'fr': 'jonction, winbind', 'en': 'join, winbind'}},
    {'id': 'ad-kpw', 'src': K, 'dst': DC, 'port': '464', 'proto': 'TCP+UDP', 'required': True,
     'note': {'fr': 'kpasswd', 'en': 'kpasswd'}},
    # intégration vCenter
    {'id': 'vc-ui', 'src': VSC, 'dst': APP, 'port': '443', 'proto': 'TCP', 'required': True},
    {'id': 'vc-api', 'src': APP, 'dst': 'vCenter Server', 'port': '443', 'proto': 'TCP', 'required': True},
    {'id': 'vc-k', 'src': APP, 'dst': K, 'port': '443', 'proto': 'TCP', 'required': True,
     'note': {'fr': 'API /api/v1/vsphere', 'en': 'API /api/v1/vsphere'}},
    {'id': 'vc-bmc', 'src': APP, 'dst': BMC, 'port': '443', 'proto': 'TCP', 'required': False,
     'note': {'fr': 'Redfish, serveur physique', 'en': 'Redfish, physical server'}},
    {'id': 'vc-iso', 'src': BMC, 'dst': APP, 'port': '443', 'proto': 'TCP', 'required': False,
     'note': {'fr': 'ISO en média virtuel', 'en': 'ISO as virtual media'}},
    {'id': 'esx-nfs', 'src': ESX, 'dst': K, 'port': '2049', 'proto': 'TCP', 'required': True,
     'note': {'fr': 'datastore NFS 3', 'en': 'NFS 3 datastore'}},
    {'id': 'esx-rpc', 'src': ESX, 'dst': K, 'port': '111', 'proto': 'TCP', 'required': True,
     'note': {'fr': 'montage NFS 3', 'en': 'NFS 3 mount'}},
    {'id': 'esx-mnt', 'src': ESX, 'dst': K, 'port': '20048', 'proto': 'TCP', 'required': True,
     'note': {'fr': 'montage NFS 3', 'en': 'NFS 3 mount'}},
    {'id': 'esx-iscsi', 'src': ESX, 'dst': K, 'port': '3260', 'proto': 'TCP', 'required': True,
     'note': {'fr': 'datastore VMFS', 'en': 'VMFS datastore'}},
    {'id': 'esx-nvme', 'src': ESX, 'dst': K, 'port': '4420', 'proto': 'TCP', 'required': False},
    {'id': 'vc-cadre', 'src': VSC, 'dst': K, 'port': '443', 'proto': 'TCP', 'required': False,
     'note': {'fr': 'pages de kstore dans le vSphere Client', 'en': 'kstore pages in the vSphere Client'}},
    # Debian
    {'id': 'llmnr', 'src': {'fr': 'Réseau local', 'en': 'Local network'}, 'dst': K, 'port': '5355',
     'proto': 'TCP+UDP', 'required': False,
     'note': {'fr': 'LLMNR de Debian, inutile à kstore', 'en': 'Debian LLMNR, not used by kstore'},
     'hors_schema': True},
]


SEUL = {
    'id': 'seul', 'title': {'fr': 'kstore seul', 'en': 'Standalone kstore'},
    'desc': {'fr': "NFS 4.1 et 4.2 n'utilisent que 2049/TCP ; les autres ports NFS ne servent qu'aux clients NFS 3.",
             'en': 'NFS 4.1 and 4.2 only use 2049/TCP; the other NFS ports are only for NFS 3 clients.'},
    'nodes': [
        {'id': 'adm', 'col': 0, 'row': 0, 'rows': 2, 'label': ADM, 'icon': 'navigateur',
         'sub': [{'fr': 'navigateur, SSH', 'en': 'browser, SSH'}]},
        {'id': 'prom', 'col': 0, 'row': 2, 'rows': 2, 'label': 'Prometheus', 'icon': 'journal'},
        {'id': 'nfs4', 'col': 0, 'row': 4, 'rows': 2,
         'label': {'fr': 'Clients NFS 4.1 / 4.2', 'en': 'NFS 4.1 / 4.2 clients'}, 'icon': 'linux'},
        {'id': 'nfs3', 'col': 0, 'row': 6, 'rows': 2, 'label': NFS3, 'icon': 'serveur'},
        {'id': 'smb', 'col': 0, 'row': 8, 'rows': 2, 'label': {'fr': 'Clients SMB', 'en': 'SMB clients'},
         'icon': 'poste'},
        {'id': 'blk', 'col': 0, 'row': 10, 'rows': 2, 'label': {'fr': 'Hyperviseurs', 'en': 'Hypervisors'},
         'icon': 'hyperviseur', 'sub': ['iSCSI, NVMe/TCP']},
        {'id': 's3', 'col': 0, 'row': 12, 'rows': 2, 'label': {'fr': 'Applications S3', 'en': 'S3 applications'},
         'icon': 'app'},
        {'id': 'k', 'col': 1, 'row': 0, 'rows': 20, 'label': K, 'icon': 'self', 'sub': ['192.0.2.10']},
        {'id': 'cve', 'col': 2, 'row': 18, 'rows': 2, 'icon': 'internet',
         'label': {'fr': 'Bases de failles', 'en': 'Vulnerability data'}, 'sub': ['Debian, OSV']},
        {'id': 'dns', 'col': 2, 'row': 0, 'rows': 2, 'label': {'fr': 'Serveurs DNS', 'en': 'DNS servers'},
         'icon': 'dns'},
        {'id': 'ntp', 'col': 2, 'row': 2, 'rows': 2, 'label': {'fr': 'Serveurs NTP', 'en': 'NTP servers'},
         'icon': 'horloge'},
        {'id': 'deb', 'col': 2, 'row': 4, 'rows': 2, 'label': {'fr': 'Dépôts Debian', 'en': 'Debian mirrors'},
         'icon': 'internet'},
        {'id': 'gh', 'col': 2, 'row': 6, 'rows': 2, 'label': 'GitHub', 'icon': 'github',
         'sub': [{'fr': 'mises à jour', 'en': 'updates'}]},
        {'id': 'smtp', 'col': 2, 'row': 8, 'rows': 2, 'label': {'fr': 'Serveur SMTP', 'en': 'SMTP server'},
         'icon': 'mail'},
        {'id': 'sys', 'col': 2, 'row': 10, 'rows': 2, 'label': SYSLOG, 'icon': 'journal'},
        {'id': 'kc', 'col': 2, 'row': 12, 'rows': 2, 'label': 'Keycloak', 'icon': 'keycloak'},
        {'id': 'ad', 'col': 2, 'row': 14, 'rows': 2, 'label': DC, 'icon': 'annuaire', 'sub': ['Active Directory']},
        {'id': 'nas', 'col': 2, 'row': 16, 'rows': 2, 'label': NAS, 'icon': 'serveur',
         'sub': [{'fr': "sauvegarde de l'application", 'en': 'application backup'}]},
    ],
    'links': [
        {'from': 'adm', 'to': 'k', 'port': '443', 'proto': 'tcp', 'flow': 'web'},
        {'from': 'adm', 'to': 'k', 'port': '22', 'proto': 'tcp', 'flow': 'ssh'},
        {'from': 'prom', 'to': 'k', 'port': '443', 'proto': 'tcp', 'flow': 'metrics'},
        {'from': 'nfs4', 'to': 'k', 'port': '2049', 'proto': 'tcp', 'flow': 'nfs'},
        {'from': 'nfs3', 'to': 'k', 'port': '111 · 2049 · 20048 · 32765 · 32803', 'proto': 'tcp', 'flow': 'rpcbind'},
        {'from': 'nfs3', 'to': 'k', 'port': '111 · 2049 · 20048 · 32765 · 32803', 'proto': 'tcp', 'flow': 'nfs'},
        {'from': 'nfs3', 'to': 'k', 'port': '111 · 2049 · 20048 · 32765 · 32803', 'proto': 'tcp', 'flow': 'mountd'},
        {'from': 'nfs3', 'to': 'k', 'port': '111 · 2049 · 20048 · 32765 · 32803', 'proto': 'tcp', 'flow': 'statd'},
        {'from': 'nfs3', 'to': 'k', 'port': '111 · 2049 · 20048 · 32765 · 32803', 'proto': 'tcp', 'flow': 'lockd-t'},
        {'from': 'nfs3', 'to': 'k', 'port': '111 · 20048 · 32765 · 32769', 'proto': 'udp', 'flow': 'rpcbind'},
        {'from': 'nfs3', 'to': 'k', 'port': '111 · 20048 · 32765 · 32769', 'proto': 'udp', 'flow': 'mountd'},
        {'from': 'nfs3', 'to': 'k', 'port': '111 · 20048 · 32765 · 32769', 'proto': 'udp', 'flow': 'statd'},
        {'from': 'nfs3', 'to': 'k', 'port': '111 · 20048 · 32765 · 32769', 'proto': 'udp', 'flow': 'lockd-u'},
        {'from': 'smb', 'to': 'k', 'port': '445', 'proto': 'tcp', 'flow': 'smb'},
        {'from': 'blk', 'to': 'k', 'port': '3260 · 4420', 'proto': 'tcp', 'flow': 'iscsi'},
        {'from': 'blk', 'to': 'k', 'port': '3260 · 4420', 'proto': 'tcp', 'flow': 'nvme'},
        {'from': 's3', 'to': 'k', 'port': '9000', 'proto': 'tcp', 'flow': 's3'},
        {'from': 'k', 'to': 'dns', 'port': '53', 'proto': 'tcp+udp', 'flow': 'dns'},
        {'from': 'k', 'to': 'ntp', 'port': '123', 'proto': 'udp', 'flow': 'ntp'},
        {'from': 'k', 'to': 'deb', 'port': '80', 'proto': 'tcp', 'flow': 'apt'},
        {'from': 'k', 'to': 'gh', 'port': '443', 'proto': 'tcp', 'flow': 'maj'},
        {'from': 'k', 'to': 'smtp', 'port': '587', 'proto': 'tcp', 'flow': 'smtp'},
        {'from': 'k', 'to': 'sys', 'port': '514', 'proto': 'udp', 'flow': 'syslog-u'},
        {'from': 'k', 'to': 'sys', 'port': '514 · 6514', 'proto': 'tcp', 'flow': 'syslog-t'},
        {'from': 'k', 'to': 'sys', 'port': '514 · 6514', 'proto': 'tcp', 'flow': 'syslog-tls'},
        {'from': 'k', 'to': 'kc', 'port': '443', 'proto': 'tcp', 'flow': 'kc'},
        {'from': 'k', 'to': 'ad', 'port': '88 · 389 · 445 · 464', 'proto': 'tcp', 'flow': 'ad-krb'},
        {'from': 'k', 'to': 'ad', 'port': '88 · 389 · 445 · 464', 'proto': 'tcp', 'flow': 'ad-ldap'},
        {'from': 'k', 'to': 'ad', 'port': '88 · 389 · 445 · 464', 'proto': 'tcp', 'flow': 'ad-smb'},
        {'from': 'k', 'to': 'ad', 'port': '88 · 389 · 445 · 464', 'proto': 'tcp', 'flow': 'ad-kpw'},
        {'from': 'k', 'to': 'ad', 'port': '88 · 389 · 464', 'proto': 'udp', 'flow': 'ad-krb'},
        {'from': 'k', 'to': 'ad', 'port': '88 · 389 · 464', 'proto': 'udp', 'flow': 'ad-cldap'},
        {'from': 'k', 'to': 'ad', 'port': '88 · 389 · 464', 'proto': 'udp', 'flow': 'ad-kpw'},
        {'from': 'k', 'to': 'dns', 'port': '53', 'proto': 'tcp+udp', 'flow': 'ad-dns'},
        {'from': 'k', 'to': 'nas', 'port': '445 · 2049 · 22', 'proto': 'tcp', 'flow': 'ab-smb'},
        {'from': 'k', 'to': 'nas', 'port': '445 · 2049 · 22', 'proto': 'tcp', 'flow': 'ab-nfs'},
        {'from': 'k', 'to': 'nas', 'port': '445 · 2049 · 22', 'proto': 'tcp', 'flow': 'ab-sftp'},
        {'from': 'k', 'to': 'cve', 'port': '443', 'proto': 'tcp', 'flow': 'cve'},
    ],
}

HA = {
    'id': 'ha', 'title': {'fr': 'Cluster HA à 2 nœuds et témoin', 'en': '2-node HA cluster with witness'},
    'desc': {'fr': "Les clients joignent l'adresse du cluster, portée par le nœud actif. Entre nœuds, les connexions "
                   "s'ouvrent dans les deux sens ; les battements passent par la réplication, le management et le stockage. Le témoin ne sert qu'en actif / actif.",
             'en': 'Clients reach the cluster address, held by the active node. Between nodes, connections open both '
                   'ways; heartbeats go over replication, management and storage. The witness is only used in active / active.'},
    'nodes': [
        {'id': 'a', 'col': 0, 'row': 0, 'rows': 10, 'label': 'kstore-01a', 'icon': 'self',
         'sub': [{'fr': 'management 192.0.2.11 · stockage 198.51.100.11', 'en': 'management 192.0.2.11 · storage 198.51.100.11'},
                 {'fr': 'cluster A 198.51.100.20', 'en': 'cluster A 198.51.100.20'}]},
        {'id': 'adm', 'col': 1, 'row': 0, 'rows': 2, 'label': ADM, 'icon': 'navigateur'},
        {'id': 'cli', 'col': 1, 'row': 3, 'rows': 2, 'label': {'fr': 'Clients du stockage', 'en': 'Storage clients'},
         'icon': 'serveur', 'sub': ['NFS, SMB, iSCSI, NVMe/TCP']},
        {'id': 'w', 'col': 1, 'row': 8, 'rows': 2, 'label': {'fr': 'Témoin', 'en': 'Witness'}, 'icon': 'serveur',
         'sub': ['kstore-witness, 192.0.2.30']},
        {'id': 'b', 'col': 2, 'row': 0, 'rows': 10, 'label': 'kstore-01b', 'icon': 'self',
         'sub': [{'fr': 'management 192.0.2.12 · stockage 198.51.100.12', 'en': 'management 192.0.2.12 · storage 198.51.100.12'},
                 {'fr': 'cluster B 198.51.100.21', 'en': 'cluster B 198.51.100.21'}]},
    ],
    'links': [
        {'from': 'adm', 'to': 'a', 'port': '443', 'proto': 'tcp', 'flow': 'web'},
        {'from': 'adm', 'to': 'b', 'port': '443', 'proto': 'tcp', 'flow': 'web'},
        {'from': 'cli', 'to': 'a', 'port': '2049 · 445 · 3260 · 4420', 'proto': 'tcp', 'flow': 'nfs'},
        {'from': 'cli', 'to': 'b', 'port': '2049 · 445 · 3260 · 4420', 'proto': 'tcp', 'flow': 'nfs'},
        {'from': 'a', 'to': 'b', 'port': '7789 · 7790 · 7795', 'proto': 'tcp', 'flow': 'drbd-a'},
        {'from': 'a', 'to': 'b', 'port': '7789 · 7790 · 7795', 'proto': 'tcp', 'flow': 'drbd-b'},
        {'from': 'a', 'to': 'b', 'port': '7789 · 7790 · 7795', 'proto': 'tcp', 'flow': 'ha-t'},
        {'from': 'a', 'to': 'b', 'port': '7795', 'proto': 'udp', 'flow': 'ha-u'},
        {'from': 'a', 'to': 'w', 'port': '7796', 'proto': 'udp', 'flow': 'temoin'},
        {'from': 'b', 'to': 'w', 'port': '7796', 'proto': 'udp', 'flow': 'temoin'},
    ],
}

REPL = {
    'id': 'repl', 'title': {'fr': 'Réplication vers un 3e site', 'en': 'Replication to a 3rd site'},
    'desc': {'fr': "Le nœud qui sert le volume l'envoie au kstore distant ; la cible n'ouvre aucune connexion.",
             'en': 'The node serving the volume sends it to the remote kstore; the target opens no connection.'},
    'zones': [{'label': {'fr': 'Sites 1 et 2', 'en': 'Sites 1 and 2'}, 'nodes': ['a', 'b']},
              {'label': {'fr': '3e site', 'en': '3rd site'}, 'nodes': ['dr']}],
    'nodes': [
        {'id': 'a', 'col': 0, 'row': 0, 'rows': 3, 'label': 'kstore-01a', 'icon': 'self', 'sub': ['192.0.2.11']},
        {'id': 'b', 'col': 0, 'row': 3, 'rows': 3, 'label': 'kstore-01b', 'icon': 'self', 'sub': ['192.0.2.12']},
        {'id': 'dr', 'col': 1, 'row': 0, 'rows': 6, 'label': 'kstore-dr', 'icon': 'self',
         'sub': [{'fr': 'cible de réplication', 'en': 'replication target'}, '203.0.113.50']},
    ],
    'links': [
        {'from': 'a', 'to': 'dr', 'port': '443', 'proto': 'tcp', 'flow': 'repl-pair'},
        {'from': 'a', 'to': 'dr', 'port': '2222', 'proto': 'tcp', 'flow': 'repl'},
        {'from': 'b', 'to': 'dr', 'port': '443', 'proto': 'tcp', 'flow': 'repl-pair'},
        {'from': 'b', 'to': 'dr', 'port': '2222', 'proto': 'tcp', 'flow': 'repl'},
    ],
}

VCENTER = {
    'id': 'vcenter', 'title': {'fr': 'Avec vCenter et le plugin kstore-vcenter',
                               'en': 'With vCenter and the kstore-vcenter plugin'},
    'desc': {'fr': 'Le plugin crée les datastores et installe kstore sur un serveur physique par sa BMC ; les hôtes ESXi '
                   'montent les datastores directement sur kstore.',
             'en': 'The plugin creates datastores and installs kstore on a physical server through its BMC; ESXi hosts '
                   'mount the datastores directly from kstore.'},
    'nodes': [
        {'id': 'nav', 'col': 0, 'row': 0, 'rows': 6, 'label': {'fr': 'Navigateur', 'en': 'Browser'},
         'icon': 'navigateur', 'sub': ['vSphere Client']},
        {'id': 'esx', 'col': 0, 'row': 7, 'rows': 2, 'label': ESX, 'icon': 'vmware'},
        {'id': 'vc', 'col': 1, 'row': 0, 'rows': 2, 'label': 'vCenter Server', 'icon': 'vmware'},
        {'id': 'k', 'col': 1, 'row': 4, 'rows': 5, 'label': K, 'icon': 'self', 'sub': ['/api/v1/vsphere']},
        {'id': 'app', 'col': 2, 'row': 0, 'rows': 6, 'label': APP, 'icon': 'app',
         'sub': [{'fr': 'plugin du vSphere Client', 'en': 'vSphere Client plugin'}]},
        {'id': 'bmc', 'col': 3, 'row': 1, 'rows': 4, 'label': BMC, 'icon': 'bmc',
         'sub': [{'fr': 'Redfish, média virtuel', 'en': 'Redfish, virtual media'}]},
    ],
    'links': [
        {'from': 'nav', 'to': 'vc', 'port': '443', 'proto': 'tcp', 'flow': 'vc-ui'},
        {'from': 'nav', 'to': 'app', 'port': '443', 'proto': 'tcp', 'flow': 'vc-ui'},
        {'from': 'nav', 'to': 'k', 'port': '443', 'proto': 'tcp', 'flow': 'vc-cadre'},
        {'from': 'app', 'to': 'vc', 'port': '443', 'proto': 'tcp', 'flow': 'vc-api'},
        {'from': 'app', 'to': 'k', 'port': '443', 'proto': 'tcp', 'flow': 'vc-k'},
        {'from': 'app', 'to': 'bmc', 'port': '443', 'proto': 'tcp', 'flow': 'vc-bmc'},
        {'from': 'bmc', 'to': 'app', 'port': '443', 'proto': 'tcp', 'flow': 'vc-iso'},
        {'from': 'esx', 'to': 'k', 'port': '111 · 2049 · 20048', 'proto': 'tcp', 'flow': 'esx-nfs'},
        {'from': 'esx', 'to': 'k', 'port': '111 · 2049 · 20048', 'proto': 'tcp', 'flow': 'esx-rpc'},
        {'from': 'esx', 'to': 'k', 'port': '111 · 2049 · 20048', 'proto': 'tcp', 'flow': 'esx-mnt'},
        {'from': 'esx', 'to': 'k', 'port': '3260 · 4420', 'proto': 'tcp', 'flow': 'esx-iscsi'},
        {'from': 'esx', 'to': 'k', 'port': '3260 · 4420', 'proto': 'tcp', 'flow': 'esx-nvme'},
    ],
}

DONNEES = {
    'id': 'kstore',
    'name': 'kstore',
    'intro': {'fr': "Ports TCP et UDP de kstore, par façon de déployer. La flèche part de qui ouvre la connexion : avec un "
                    "pare-feu à états, les réponses repassent sans règle.",
              'en': 'kstore TCP and UDP ports, per deployment option. The arrow starts from who opens the connection: with '
                    'a stateful firewall, replies pass without a rule.'},
    # icône de kstore (trait 24×24) : pile de trois disques et bras du « k »
    'icon_app': 'M4 4h6v4H4z M4 10h6v4H4z M4 16h6v4H4z M10 12l9-8 M13 9.5L20 20',
    'flows': FLOWS,
    'notes': [
        {'fr': 'Syslog : un seul protocole à la fois (514/UDP, 514/TCP ou 6514/TCP en TLS).',
         'en': 'Syslog: one protocol at a time (514/UDP, 514/TCP or 6514/TCP with TLS).'},
        {'fr': 'Écoutes locales seulement (127.0.0.1), jamais joignables : 25/TCP exim4, 53 résolveur local, '
               '323/UDP chronyd (paquet Debian ; rien sur l\'appliance), 662/UDP rpc.statd.',
         'en': 'Local listeners only (127.0.0.1), never reachable: 25/TCP exim4, 53 local resolver, 323/UDP chronyd (Debian package; nothing on the appliance), '
               '662/UDP rpc.statd.'},
        {'fr': 'Absents de kstore : 80/TCP (HTTPS seul), 137-139 NetBIOS, 8009/TCP, 636 et 3268/TCP, 2049/UDP.',
         'en': 'Not used by kstore: 80/TCP (HTTPS only), 137-139 NetBIOS, 8009/TCP, 636 and 3268/TCP, 2049/UDP.'},
    ],
    'deployments': [SEUL, HA, REPL, VCENTER],
}
