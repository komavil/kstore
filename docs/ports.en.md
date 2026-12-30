# kstore — Ports and network flows

kstore TCP and UDP ports, per deployment option. The arrow starts from who opens the connection: with a stateful firewall, replies pass without a rule.

### Standalone kstore

NFS 4.1 and 4.2 only use 2049/TCP; the other NFS ports are only for NFS 3 clients.

![Standalone kstore](images/ports-seul-en.svg)

### 2-node HA cluster with witness

Clients reach the cluster address, held by the active node. Between nodes, connections open both ways; heartbeats go over replication, management and storage. The witness is only used in active / active.

![2-node HA cluster with witness](images/ports-ha-en.svg)

### Replication to a 3rd site

The node serving the volume sends it to the remote kstore; the target opens no connection.

![Replication to a 3rd site](images/ports-repl-en.svg)

### With vCenter and the kstore-vcenter plugin

The plugin creates datastores and installs kstore on a physical server through its BMC; ESXi hosts mount the datastores directly from kstore.

![With vCenter and the kstore-vcenter plugin](images/ports-vcenter-en.svg)

_TCP ━━ · UDP ╍╍ · Other (serial, Bluetooth, local…) ┈┈ — the arrow starts from who opens the connection ; dashed badge: optional._

## Flows

| Source → Destination | Port | Protocol |
|---|---|---|
| Admin workstation → kstore — web interface and API (HTTPS) | 443 | TCP |
| Admin workstation → kstore _(optional)_ — root SSH, only while system access is open with SSH | 22 | TCP |
| Prometheus server → kstore _(optional)_ — /metrics | 443 | TCP |
| Browser → Keycloak (OIDC) _(optional)_ — port of the issuer URL | 443 | TCP |
| NFS clients → kstore — NFS 3, 4.1 and 4.2 | 2049 | TCP |
| NFS 3 clients → kstore — rpcbind | 111 | TCP+UDP |
| NFS 3 clients → kstore — rpc.mountd (fixed by kstore) | 20048 | TCP+UDP |
| NFS 3 clients → kstore — rpc.statd (fixed by kstore) | 32765 | TCP+UDP |
| NFS 3 clients → kstore — lockd (fixed by kstore) | 32803 | TCP |
| NFS 3 clients → kstore — lockd (fixed by kstore) | 32769 | UDP |
| kstore → NFS 3 clients — source port of rpc.statd reboot notices | 32766 | UDP |
| SMB clients → kstore — SMB 2 and 3, NetBIOS disabled | 445 | TCP |
| iSCSI initiators → kstore — per target | 3260 | TCP |
| NVMe/TCP hosts → kstore — per subsystem | 4420 | TCP |
| S3 applications → kstore _(optional)_ — configurable port (S3 object storage page) | 9000 | TCP |
| HA node → Other node — DRBD, resource A | 7789 | TCP |
| HA node → Other node — DRBD, resource B (active / active, 3 nodes) | 7790 | TCP |
| HA node → Other node — DRBD, 3rd resource (3 nodes) | 7791 | TCP |
| HA node → Other node — kstore-ha: heartbeats, over replication, management and storage | 7795 | UDP |
| HA node → Other node — kstore-ha: requests | 7795 | TCP |
| HA node → Witness — 2-node active / active | 7796 | UDP |
| Source kstore → Target kstore _(optional)_ — pairing, once | 443 | TCP |
| Source kstore → Target kstore _(optional)_ — transfers (dedicated SSH), configurable port | 2222 | TCP |
| Aggregate head → Member _(optional)_ — member's iSCSI LUN | 3260 | TCP |
| kstore → DNS servers | 53 | TCP+UDP |
| kstore → NTP servers _(optional)_ — required with Active Directory | 123 | UDP |
| kstore → DHCP server _(optional)_ — reply on 68/UDP | 67 | UDP |
| kstore → DHCPv6 server _(optional)_ — reply on 546/UDP | 547 | UDP |
| kstore → deb.debian.org, security.debian.org _(optional)_ — Debian updates (signed packages) | 80 | TCP |
| kstore → api.github.com, github.com _(optional)_ — kstore updates | 443 | TCP |
| kstore → Vulnerability databases (Debian, OSV) _(optional)_ — security-tracker.debian.org, api.osv.dev; once allowed, none with file import | 443 | TCP |
| kstore → SMTP server _(optional)_ — e-mail alerts (465 or 25 depending on setting) | 587 | TCP |
| kstore → login.microsoftonline.com _(optional)_ — OAuth 2.0 token for Microsoft 365 | 443 | TCP |
| kstore → Syslog server _(optional)_ | 514 | UDP |
| kstore → Syslog server _(optional)_ | 514 | TCP |
| kstore → Syslog server _(optional)_ — TLS (RFC 5425) | 6514 | TCP |
| kstore → Keycloak (OIDC) _(optional)_ | 443 | TCP |
| kstore → Backup destination (NAS) _(optional)_ — application backup, SMB 2/3 | 445 | TCP |
| kstore → Backup destination (NAS) _(optional)_ — application backup, NFS 4 (NFS 3: 111 and the server's ports as well) | 2049 | TCP |
| kstore → Backup destination (NAS) _(optional)_ — application backup, SFTP | 22 | TCP |
| kstore → Domain controllers | 53 | TCP+UDP |
| kstore → Domain controllers — Kerberos | 88 | TCP+UDP |
| kstore → Domain controllers — signed and sealed LDAP | 389 | TCP |
| kstore → Domain controllers — CLDAP | 389 | UDP |
| kstore → Domain controllers — join, winbind | 445 | TCP |
| kstore → Domain controllers — kpasswd | 464 | TCP+UDP |
| Browser (vSphere Client) → kstore-vcenter appliance | 443 | TCP |
| kstore-vcenter appliance → vCenter Server | 443 | TCP |
| kstore-vcenter appliance → kstore — API /api/v1/vsphere | 443 | TCP |
| kstore-vcenter appliance → Physical server BMC _(optional)_ — Redfish, physical server | 443 | TCP |
| Physical server BMC → kstore-vcenter appliance _(optional)_ — ISO as virtual media | 443 | TCP |
| ESXi hosts → kstore — NFS 3 datastore | 2049 | TCP |
| ESXi hosts → kstore — NFS 3 mount | 111 | TCP |
| ESXi hosts → kstore — NFS 3 mount | 20048 | TCP |
| ESXi hosts → kstore — VMFS datastore | 3260 | TCP |
| ESXi hosts → kstore _(optional)_ | 4420 | TCP |
| Browser (vSphere Client) → kstore _(optional)_ — kstore pages in the vSphere Client | 443 | TCP |
| Local network → kstore _(optional)_ — Debian LLMNR, not used by kstore | 5355 | TCP+UDP |

**Good to know**

- Syslog: one protocol at a time (514/UDP, 514/TCP or 6514/TCP with TLS).
- Local listeners only (127.0.0.1), never reachable: 25/TCP exim4, 53 local resolver, 323/UDP chronyd (Debian package; nothing on the appliance), 662/UDP rpc.statd.
- Not used by kstore: 80/TCP (HTTPS only), 137-139 NetBIOS, 8009/TCP, 636 and 3268/TCP, 2049/UDP.

_Logos: Simple Icons (CC0). Names and logos shown are trademarks of their respective owners, used to identify the products._

_Generated by tools/docs/schema-ports.py from tools/docs/ports_data.py._
