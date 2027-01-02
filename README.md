<h1><picture><source media="(prefers-color-scheme: dark)" srcset="docs/logo/kstore-logo-sombre.svg"><img src="docs/logo/kstore-logo-clair.svg" alt="kstore" height="64"></picture></h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**A storage system managed from your browser**: disks, shares, snapshots and high availability. Alpha version.

[Version française](README.fr.md)

![Dashboard](docs/screenshots/dashboard-en-dark.png)

## Download

[Latest release](https://github.com/komavil/kstore/releases/latest)

| Machine | File |
|---|---|
| VMware | `kstore-<version>.ova` |
| Proxmox, Hyper-V, KVM, physical server | `kstore-<version>-amd64.iso` |
| USB stick | `kstore-<version>-usb-amd64.img.xz` |
| Settings prepared in advance (optional) | `kstore-setup.html` |

UEFI required, Secure Boot off. After installation, the screen shows the address to open and a code to create the administrator.

## Features

- **Disks**: health, replacement, spares, SSD cache
- **Volumes**: RAID, LVM, ZFS, compression, deduplication, quotas
- **Shares**: NFS, SMB, iSCSI, NVMe/TCP, S3
- **Snapshots**, scheduled, visible as Windows "Previous Versions"
- **High availability**: 2 or 3 nodes, automatic failover
- **Replication** to another kstore
- **VMware**: [plug-in for vCenter](https://github.com/komavil/kstore-vcenter)
- **Sign-in**: local accounts, Active Directory, Keycloak, Entra ID, two-factor authentication
- **Safe changes**: preview first, network settings undone if you lose access
- **Backup** of the application, encrypted, by hand or scheduled
- **Updates** with automatic return to the previous version
- **Alerts** by e-mail, syslog, Prometheus
- **Theme**: light or dark
- **Languages**: English, French

| | |
|---|---|
| ![Disks](docs/screenshots/disks-en-dark.png) | ![Volumes](docs/screenshots/volumes-en-dark.png) |
| ![Shares](docs/screenshots/shares-en-dark.png) | ![High availability](docs/screenshots/ha-aa-en-dark.png) |

## Documentation

[Network ports](docs/ports.en.md) · [Build](docs/building.md) · [Changelog](CHANGELOG.md)

## License

[AGPL-3.0-or-later](LICENSE) — Gregory Roche and Claude Code. Lucide icons: ISC.

> **Artificial intelligence is amazing — don't trust it.** Written with the help of an AI: check your backups 😊
