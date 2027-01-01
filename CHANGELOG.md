# Changelog

## 0.0.1-alpha

First public version.

- Disks, RAID, LVM, ZFS, snapshots, quotas
- NFS, SMB, iSCSI, NVMe/TCP, S3
- High availability with 2 or 3 nodes, automatic failover
- High availability: after an outage, no copy is discarded unless it is proven that no client wrote to it
- High availability: a volume is never deleted because a node has an older configuration
- High availability: forcing a node to serve first shows the volumes it does not know
- High availability: an old backup that would remove a volume is refused
- High availability: a node restored from a snapshot rebuilds its whole copy before it serves
- Replication to another kstore
- Active Directory, Keycloak, Entra ID, two-factor authentication
- Active Directory groups: account name or full DN
- Keycloak or Entra ID session: 4 hours at most
- Encrypted application backup, including backups made by kstore 1.9.x
- Signed, read-only system with automatic return to the previous version
- ISO, OVA and USB image
- Restores and updates never interrupted by a requested restart
- Console: short home screen, one language at a time

Alpha version: try it first and keep backups.
