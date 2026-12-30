# kstore — Ports et flux réseau

Ports TCP et UDP de kstore, par façon de déployer. La flèche part de qui ouvre la connexion : avec un pare-feu à états, les réponses repassent sans règle.

### kstore seul

NFS 4.1 et 4.2 n'utilisent que 2049/TCP ; les autres ports NFS ne servent qu'aux clients NFS 3.

![kstore seul](images/ports-seul-fr.svg)

### Cluster HA à 2 nœuds et témoin

Les clients joignent l'adresse du cluster, portée par le nœud actif. Entre nœuds, les connexions s'ouvrent dans les deux sens ; les battements passent par la réplication, le management et le stockage. Le témoin ne sert qu'en actif / actif.

![Cluster HA à 2 nœuds et témoin](images/ports-ha-fr.svg)

### Réplication vers un 3e site

Le nœud qui sert le volume l'envoie au kstore distant ; la cible n'ouvre aucune connexion.

![Réplication vers un 3e site](images/ports-repl-fr.svg)

### Avec vCenter et le plugin kstore-vcenter

Le plugin crée les datastores et installe kstore sur un serveur physique par sa BMC ; les hôtes ESXi montent les datastores directement sur kstore.

![Avec vCenter et le plugin kstore-vcenter](images/ports-vcenter-fr.svg)

_TCP ━━ · UDP ╍╍ · Autre (série, Bluetooth, local…) ┈┈ — la flèche part de qui ouvre la connexion ; pastille en tirets : optionnel._

## Flux

| Source → Destination | Port | Protocole |
|---|---|---|
| Poste d'administration → kstore — interface web et API (HTTPS) | 443 | TCP |
| Poste d'administration → kstore _(optionnel)_ — SSH de root, seulement pendant un accès système ouvert avec SSH | 22 | TCP |
| Serveur Prometheus → kstore _(optionnel)_ — /metrics | 443 | TCP |
| Navigateur → Keycloak (OIDC) _(optionnel)_ — port de l'URL de l'émetteur | 443 | TCP |
| Clients NFS → kstore — NFS 3, 4.1 et 4.2 | 2049 | TCP |
| Clients NFS 3 → kstore — rpcbind | 111 | TCP+UDP |
| Clients NFS 3 → kstore — rpc.mountd (fixé par kstore) | 20048 | TCP+UDP |
| Clients NFS 3 → kstore — rpc.statd (fixé par kstore) | 32765 | TCP+UDP |
| Clients NFS 3 → kstore — lockd (fixé par kstore) | 32803 | TCP |
| Clients NFS 3 → kstore — lockd (fixé par kstore) | 32769 | UDP |
| kstore → Clients NFS 3 — port source des avis de redémarrage de rpc.statd | 32766 | UDP |
| Clients SMB → kstore — SMB 2 et 3, NetBIOS désactivé | 445 | TCP |
| Initiateurs iSCSI → kstore — par cible | 3260 | TCP |
| Hôtes NVMe/TCP → kstore — par sous-système | 4420 | TCP |
| Applications S3 → kstore _(optionnel)_ — port réglable (page Stockage objet S3) | 9000 | TCP |
| Nœud HA → Autre nœud — DRBD, ressource A | 7789 | TCP |
| Nœud HA → Autre nœud — DRBD, ressource B (actif / actif, 3 nœuds) | 7790 | TCP |
| Nœud HA → Autre nœud — DRBD, 3e ressource (3 nœuds) | 7791 | TCP |
| Nœud HA → Autre nœud — kstore-ha : battements, par la réplication, le management et le stockage | 7795 | UDP |
| Nœud HA → Autre nœud — kstore-ha : requêtes | 7795 | TCP |
| Nœud HA → Témoin — actif / actif à 2 nœuds | 7796 | UDP |
| kstore source → kstore cible _(optionnel)_ — appairage, une fois | 443 | TCP |
| kstore source → kstore cible _(optionnel)_ — transferts (SSH dédié), port réglable | 2222 | TCP |
| Tête d'agrégat → Membre _(optionnel)_ — LUN iSCSI du membre | 3260 | TCP |
| kstore → Serveurs DNS | 53 | TCP+UDP |
| kstore → Serveurs NTP _(optionnel)_ — indispensable avec Active Directory | 123 | UDP |
| kstore → Serveur DHCP _(optionnel)_ — réponse sur 68/UDP | 67 | UDP |
| kstore → Serveur DHCPv6 _(optionnel)_ — réponse sur 546/UDP | 547 | UDP |
| kstore → deb.debian.org, security.debian.org _(optionnel)_ — mises à jour Debian (paquets signés) | 80 | TCP |
| kstore → api.github.com, github.com _(optionnel)_ — mises à jour de kstore | 443 | TCP |
| kstore → Bases de failles (Debian, OSV) _(optionnel)_ — security-tracker.debian.org, api.osv.dev ; après accord, rien si import par fichier | 443 | TCP |
| kstore → Serveur SMTP _(optionnel)_ — alertes par e-mail (465 ou 25 selon le réglage) | 587 | TCP |
| kstore → login.microsoftonline.com _(optionnel)_ — jeton OAuth 2.0 pour Microsoft 365 | 443 | TCP |
| kstore → Serveur syslog _(optionnel)_ | 514 | UDP |
| kstore → Serveur syslog _(optionnel)_ | 514 | TCP |
| kstore → Serveur syslog _(optionnel)_ — TLS (RFC 5425) | 6514 | TCP |
| kstore → Keycloak (OIDC) _(optionnel)_ | 443 | TCP |
| kstore → Destination des sauvegardes (NAS) _(optionnel)_ — sauvegarde de l'application, SMB 2/3 | 445 | TCP |
| kstore → Destination des sauvegardes (NAS) _(optionnel)_ — sauvegarde de l'application, NFS 4 (NFS 3 : 111 et les ports du serveur en plus) | 2049 | TCP |
| kstore → Destination des sauvegardes (NAS) _(optionnel)_ — sauvegarde de l'application, SFTP | 22 | TCP |
| kstore → Contrôleurs de domaine | 53 | TCP+UDP |
| kstore → Contrôleurs de domaine — Kerberos | 88 | TCP+UDP |
| kstore → Contrôleurs de domaine — LDAP signé et scellé | 389 | TCP |
| kstore → Contrôleurs de domaine — CLDAP | 389 | UDP |
| kstore → Contrôleurs de domaine — jonction, winbind | 445 | TCP |
| kstore → Contrôleurs de domaine — kpasswd | 464 | TCP+UDP |
| Navigateur (vSphere Client) → Appliance kstore-vcenter | 443 | TCP |
| Appliance kstore-vcenter → vCenter Server | 443 | TCP |
| Appliance kstore-vcenter → kstore — API /api/v1/vsphere | 443 | TCP |
| Appliance kstore-vcenter → BMC du serveur physique _(optionnel)_ — Redfish, serveur physique | 443 | TCP |
| BMC du serveur physique → Appliance kstore-vcenter _(optionnel)_ — ISO en média virtuel | 443 | TCP |
| Hôtes ESXi → kstore — datastore NFS 3 | 2049 | TCP |
| Hôtes ESXi → kstore — montage NFS 3 | 111 | TCP |
| Hôtes ESXi → kstore — montage NFS 3 | 20048 | TCP |
| Hôtes ESXi → kstore — datastore VMFS | 3260 | TCP |
| Hôtes ESXi → kstore _(optionnel)_ | 4420 | TCP |
| Navigateur (vSphere Client) → kstore _(optionnel)_ — pages de kstore dans le vSphere Client | 443 | TCP |
| Réseau local → kstore _(optionnel)_ — LLMNR de Debian, inutile à kstore | 5355 | TCP+UDP |

**À savoir**

- Syslog : un seul protocole à la fois (514/UDP, 514/TCP ou 6514/TCP en TLS).
- Écoutes locales seulement (127.0.0.1), jamais joignables : 25/TCP exim4, 53 résolveur local, 323/UDP chronyd (paquet Debian ; rien sur l'appliance), 662/UDP rpc.statd.
- Absents de kstore : 80/TCP (HTTPS seul), 137-139 NetBIOS, 8009/TCP, 636 et 3268/TCP, 2049/UDP.

_Logos : Simple Icons (CC0). Les noms et logos cités sont des marques de leurs propriétaires respectifs, utilisés pour désigner les produits._

_Généré par tools/docs/schema-ports.py à partir de tools/docs/ports_data.py._
