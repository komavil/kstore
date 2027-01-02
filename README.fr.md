<h1><picture><source media="(prefers-color-scheme: dark)" srcset="docs/logo/kstore-logo-sombre.svg"><img src="docs/logo/kstore-logo-clair.svg" alt="kstore" height="64"></picture></h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**Un système de stockage administré depuis le navigateur** : disques, partages, snapshots et haute disponibilité. Version alpha.

[English version](README.md)

![Tableau de bord](docs/screenshots/dashboard-fr-dark.png)

## Télécharger

[Dernière version](https://github.com/komavil/kstore/releases/latest)

| Machine | Fichier |
|---|---|
| VMware | `kstore-<version>.ova` |
| Proxmox, Hyper-V, KVM, serveur physique | `kstore-<version>-amd64.iso` |
| Clé USB | `kstore-<version>-usb-amd64.img.xz` |
| Réglages préparés à l'avance (facultatif) | `kstore-setup.html` |

UEFI obligatoire, Secure Boot désactivé. Après l'installation, l'écran affiche l'adresse à ouvrir et un code pour créer l'administrateur.

## Fonctions

- **Disques** : santé, remplacement, secours, cache SSD
- **Volumes** : RAID, LVM, ZFS, compression, déduplication, quotas
- **Partages** : NFS, SMB, iSCSI, NVMe/TCP, S3
- **Snapshots** planifiés, visibles dans les « Versions précédentes » de Windows
- **Haute disponibilité** : 2 ou 3 nœuds, bascule automatique
- **Réplication** vers un autre kstore
- **VMware** : [plugin pour vCenter](https://github.com/komavil/kstore-vcenter)
- **Connexion** : comptes locaux, Active Directory, Keycloak, Entra ID, double authentification
- **Changements sûrs** : aperçu avant, réglage réseau annulé si l'accès est perdu
- **Sauvegarde** de l'application, chiffrée, à la main ou planifiée
- **Mises à jour** avec retour automatique à l'ancienne version
- **Alertes** par e-mail, syslog, Prometheus
- **Thème** : clair ou sombre
- **Langues** : français, anglais

| | |
|---|---|
| ![iSCSI et NVMe](docs/screenshots/block-fr-dark.png) | ![Haute disponibilité](docs/screenshots/ha-aa-fr-dark.png) |

## Documentation

[Ports réseau](docs/ports.md) · [Construire](docs/building.md) (en anglais) · [Journal des versions](CHANGELOG.md) (en anglais)

## Licence

[AGPL-3.0-or-later](LICENSE) — Gregory Roche et Claude Code. Icônes Lucide : ISC.

> **L'intelligence artificielle est formidable, ne lui faites pas confiance.** Écrit avec l'aide d'une IA : vérifiez vos sauvegardes 😊
