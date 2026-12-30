#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Modules ZFS (paquet Debian zfs-dkms, section contrib, CDDL-1.0) compilés dans l'atelier jetable de
# socle-immuable/construction/compiler-modules.sh (recette) :
#   preparer   zfs-dkms et ses outils ; paquet vide « kstore-zfs-modules » déposé dans /sortie/paquets : il fournit
#              « zfs-modules », exigé par zfs-zed, sans faire entrer dkms ni compilateur dans l'image. La version de
#              zfs-dkms est écrite dans /sortie/zfs-version : l'image prend zfsutils-linux à la même version.
#   compiler   zfs.ko et spl.ko pour le noyau $KVER, déposés dans $SORTIE ; appelé une fois par noyau, une fois ses
#              en-têtes installés
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
case "${1:-}" in
  preparer)
    apt-get install -y --no-install-recommends zfs-dkms xz-utils zstd
    V="$(dpkg-query -W -f '${Version}' zfs-dkms)"
    install -d /sortie/paquets
    printf '%s\n' "$V" > /sortie/zfs-version
    P=/root/kstore-zfs-modules
    rm -rf "$P"; install -d "$P/DEBIAN" "$P/usr/share/doc/kstore-zfs-modules"
    cat > "$P/DEBIAN/control" <<CONTROL
Package: kstore-zfs-modules
Version: $V
Architecture: all
Maintainer: kstore
Provides: zfs-modules
Section: contrib/kernel
Priority: optional
Description: modules ZFS livrés avec l'image de kstore
 Les modules zfs et spl sont compilés à la construction de l'image, pour le noyau exact du socle.
CONTROL
    # licence des modules livrés (CDDL-1.0) : gardée dans l'image
    install -m 0644 /usr/share/doc/zfs-dkms/copyright "$P/usr/share/doc/kstore-zfs-modules/copyright"
    dpkg-deb --root-owner-group --build "$P" /sortie/paquets/kstore-zfs-modules.deb >/dev/null
    ;;
  compiler)
    # l'installation des en-têtes a pu déjà lancer dkms (crochet du paquet) : « autoinstall » ne refait que ce qui manque
    dkms autoinstall -k "$KVER" || { tail -60 /var/lib/dkms/zfs/*/build/make.log 2>/dev/null; exit 1; }
    for m in spl zfs; do
      F="$(ls "/lib/modules/$KVER/updates/dkms/$m.ko"* 2>/dev/null | head -1)"
      case "$F" in
        *.ko) cp "$F" "$SORTIE/$m.ko" ;;
        *.ko.xz) xz -dc "$F" > "$SORTIE/$m.ko" ;;
        *.ko.zst) zstd -q -dc "$F" > "$SORTIE/$m.ko" ;;
        *) echo "module $m absent après la compilation pour le noyau $KVER" >&2; exit 1 ;;
      esac
      # symboles de débogage retirés, et avec eux la signature faite par la clé jetable de dkms : construction reproductible
      strip --strip-debug "$SORTIE/$m.ko"
      chmod 0644 "$SORTIE/$m.ko"
    done
    ;;
  *) echo "usage : $0 preparer|compiler" >&2; exit 2 ;;
esac
