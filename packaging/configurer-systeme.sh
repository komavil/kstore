#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Réglages de l'image de kstore, exécutés dans la racine de construction (chroot, socle dessous) par build-appli.sh,
# après l'installation du paquet kstore. Tout ce qui est écrit ici part dans l'image de kstore ; les fichiers du socle
# qu'elle remplace sont ceux de socle/repris. Nom, fuseau, serveurs de temps et réseau viennent de la configuration
# signée, appliquée à chaque démarrage (kstore-socle-appliquer).
set -e
export LC_ALL=C.UTF-8
[ "$(id -u kstore):$(id -g kstore)" = 950:950 ] || { echo "kstore : uid/gid 950 attendus" >&2; exit 1; }
install -d -m 0755 /etc/netplan
cat > /etc/netplan/01-installation.yaml <<'NP'
# Réseau de secours du premier démarrage (DHCP sur les cartes Ethernet) : réécrit avant systemd-networkd par
# kstore-reseau-initial (DHCP sur la seule carte de management) ; remplacé par 90-kstore.yaml dès que la configuration
# est enregistrée (réécrit à chaque démarrage depuis la configuration signée).
network:
  version: 2
  renderer: networkd
  ethernets:
    tous:
      match: {name: "en*"}
      dhcp4: true
      optional: true
    eth:
      match: {name: "eth*"}
      dhcp4: true
      optional: true
NP
chmod 0600 /etc/netplan/01-installation.yaml
# le socle les laisse arrêtés ; volumes LVM (dont les volumes à allocation dynamique) surveillés par kstore
systemctl enable lvm2-monitor.service lvm2-lvmpolld.socket blk-availability.service
# import des pools ZFS : par kstore seul (storage.reprendre, ha.importer_pools). L'import automatique lirait l'étiquette d'un pool répliqué sur
# le disque placé sous DRBD et l'ouvrirait sur le nœud passif
systemctl mask zfs-import-cache.service zfs-import-scan.service
# winbind / nmbd : démarrés seulement quand kstore est joint à AD (générateur kstore-socle-generator)
systemctl disable winbind.service nmbd.service
# rsyslog (service du socle, activé) et sa prise : seulement quand un serveur syslog distant est réglé. Prise laissée ouverte :
# journald y écrit, systemd relance un service dont la condition est fausse, puis la prise tombe en échec. Condition lue avant que le réglage soit
# remis dans /etc (journald attend la prise, impossible de la retarder) : le moteur rouvre la prise avec le réglage.
install -d -m 0755 /etc/systemd/system/rsyslog.service.d
printf '[Unit]\nConditionPathExists=/etc/rsyslog.d/60-kstore-distant.conf\n' > /etc/systemd/system/rsyslog.service.d/kstore.conf
install -d -m 0755 /etc/systemd/system/syslog.socket.d
printf '[Unit]\nConditionPathExists=/etc/rsyslog.d/60-kstore-distant.conf\n' > /etc/systemd/system/syslog.socket.d/kstore.conf
# /var/log est en mémoire : dossier que smbd et winbind ouvrent au démarrage, avant d'écrire au journal
printf 'd /var/log/samba 0750 root adm -\n' > /usr/lib/tmpfiles.d/kstore.conf
install -d -o kstore-repl -g kstore-repl -m 0755 /var/lib/kstore-repl
# aucun exécutable setuid ou setgid ajouté au socle : montages NFS faits par le moteur root. OpenSSH est au socle : y toucher
# ferait refuser la couche (garde_fou_couche.py)
find /usr/sbin/mount.nfs -perm /6000 -exec chmod u-s,g-s {} +
visudo -cf /etc/sudoers.d/kstore-repl
# identité propre à chaque machine : créée au premier démarrage, gardée sur le disque de données (SOCLE_FICHIERS)
rm -f /etc/hostid /etc/iscsi/initiatorname.iscsi /etc/nvme/hostnqn /etc/nvme/hostid /etc/krb5.keytab /etc/ssh/ssh_host_*
