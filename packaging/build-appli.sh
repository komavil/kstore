#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# kstore « système immuable » à deux images : ce script construit l'image de l'APPLI (kstore et ksocle figé, modules ZFS,
# paquets Debian propres à kstore), superposée au démarrage à l'image du SOCLE, commune à toutes les appliances et
# construite à part (packaging/socle-immuable/construction/build-socle.sh). Documentation : README.md,
# « Deux images : socle et kstore ».
#
# ZFS vient du paquet Debian zfs-dkms, compilé dans un atelier jetable (packaging/modules-zfs.sh) : ni compilateur ni
# dkms dans l'image, rien n'est compilé sur l'appliance. Un module n'est chargeable que par le noyau pour lequel il a été
# compilé : l'image porte ceux du socle de construction et du socle précédent, et son manifeste n'accepte que ces noyaux.
#
# Usage (root, via sudo : le paquet kstore et la signature se font sous le compte appelant) :
#   sudo packaging/build-appli.sh image <version> --socle DIR [--socle-precedent DIR] {--signature GNUPGHOME | --sans-signature}
#                                 [--out DIR]
#       → dist/appli-<v>/ : kstore_<v>_<uuid>.appli.raw, .appli-verity.raw, kstore_<v>.manifeste(.sig), couche.env,
#         paquets-kstore-<v>.txt
#       --socle-precedent  socle d'avant : demandé dès le deuxième socle publié (l'appli se met à jour avant lui)
#       --sans-signature   manifeste signé plus tard
#       --cles-essai DIR   essai (flux GitHub sans secret) : kstore.gpg et socle.gpg de DIR, clés publiques jetables, remplacent
#                          celles du dépôt ; livrables nommés kstore-essai-…, avec ESSAI.txt, jamais à publier
#       --phrase-fd N      phrase de passe de la clé lue (une ligne) sur le descripteur N au lieu du clavier (0 avec sudo)
#   sudo packaging/build-appli.sh livrables <version> --socle DIR [--appli DIR] {--signature GNUPGHOME | --sans-signature}
#                                 [--out DIR] [--formats iso,usb,ova,bruts] (ou --livrables)
#       livrables assemblés à partir des deux images signées, sans rien reconstruire → dist/livrables-<v>/ :
#         kstore-<v>.ova                      VM EFI : disque système 8 Gio + disque de données 8 Gio, propriétés OVF
#         kstore-<v>-amd64.iso                installation EFI en console (disque système, disque de données)
#         kstore-<v>-usb-amd64.img.xz         appliance complète sur clé USB (12 Gio) ; -arm64 : Raspberry Pi
#         kstore-<v>-systeme.img.xz, kstore-<v>-donnees.img.xz   disques bruts (Proxmox VE, KVM, XCP-ng ; Hyper-V après conversion)
#         un .sha256 par fichier, SHA256SUMS(.gpg)
# Entre les deux : paire (socle, appli) ajoutée à dist/appli-<v>/kstore.paires par
# packaging/socle-immuable/outils/paires.py, puis signée ; refus des livrables sans elle.
# Paquets hôtes : mmdebstrap squashfs-tools zstd fdisk dosfstools e2fsprogs xorriso mtools qemu-utils xz-utils gnupg
# kmod rsync
set -euo pipefail
umask 022
ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE="$(cd "$ICI/.." && pwd)"
SOCLE="$ICI/socle-immuable"
CLE="$ICI/socle/kstore-publication.gpg"
CLE_SOCLE="$ICI/socle/socle-publication.gpg"
ETAPE="${1:-}"
case "$ETAPE" in image|livrables) shift ;; *) echo "usage : $0 image|livrables <version> …" >&2; exit 2 ;; esac
V="${1:?version attendue (ex. 1.9.13)}"; shift
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc))?$ ]] || { echo "version x.y.z ou x.y.z-alpha attendue" >&2; exit 2; }
SIGN="" SANS=0 PHRASE_FD="" OUT="" DSOCLE="" PREC="" DAPPLI="" FORMATS=iso,usb,ova,bruts ESSAI=""
while [ $# -gt 0 ]; do
  case "$1" in
    --signature) SIGN="$2"; shift 2 ;;
    --sans-signature) SANS=1; shift ;;
    --phrase-fd) PHRASE_FD="$2"; shift 2 ;;
    --socle) DSOCLE="$2"; shift 2 ;;
    --socle-precedent) PREC="$2"; shift 2 ;;
    --appli) DAPPLI="$2"; shift 2 ;;
    --formats|--livrables) FORMATS="${2//disques/bruts}"; shift 2 ;;     # --livrables : nom de l'option d'avant les deux images
    --cles-essai) ESSAI="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
done
# construction d'essai : clés jetables à la place des clés de publication ; contrôles de signature inchangés
[ -z "$ESSAI" ] || { ESSAI="$(cd "$ESSAI" && pwd)"; CLE="$ESSAI/kstore.gpg"; CLE_SOCLE="$ESSAI/socle.gpg"; }
[ "$(id -u)" = 0 ] || { echo "à lancer en root (sudo)" >&2; exit 1; }
[ -n "${SUDO_USER:-}" ] || { echo "lancer par sudo (paquet et signature sous le compte appelant)" >&2; exit 1; }
[ "$SANS" = 1 ] || [ -d "$SIGN" ] || { echo "--signature <GNUPGHOME> requis (clé de signature des images, hors dépôt)" >&2; exit 2; }
[ -f "$DSOCLE/socle.env" ] || { echo "--socle <dossier des fichiers publiés du socle> requis" >&2; exit 2; }
# architecture : celle du socle (amd64, ou arm64 pour Raspberry Pi : image USB seule)
ARCH="$(sed -n 's/^ARCH=//p' "$DSOCLE/socle.env" | tr -d '"')"; ARCH="${ARCH:-amd64}"
case "$ARCH" in amd64) SUFFIXE="" ;; arm64) SUFFIXE="-arm64" ;; *) echo "architecture du socle inconnue : $ARCH" >&2; exit 2 ;; esac
[ -x "$SOCLE/construction/construire-couche.sh" ] || { echo "socle absent : $SOCLE" >&2; exit 1; }
[ -s "$CLE" ] || { echo "clé publique absente : packaging/socle/kstore-publication.gpg" >&2; exit 1; }
[ -s "$CLE_SOCLE" ] || { echo "clé publique du socle absente : packaging/socle/socle-publication.gpg" >&2; exit 1; }
# les accès sont gardés dans le socle (sceau « acces », 0.0.2) : sur un socle d'avant, l'interface resterait fermée
for d in "$DSOCLE" ${PREC:+"$PREC"}; do
  sv="$(sed -n 's/^VERSION=//p' "$d/socle.env" | head -1 | tr -d '"')"
  [ "$(printf '%s\n' 0.0.2 "$sv" | sort -V | head -1)" = 0.0.2 ] || { echo "socle $sv ($d) : socle 0.0.2 au moins requis" >&2; exit 2; }
done
# clé protégée par une phrase de passe (demandée ici, jamais passée en argument)
PHRASE=""
if [ -n "$PHRASE_FD" ]; then
  [[ "$PHRASE_FD" =~ ^[0-9]$ ]] || { echo "--phrase-fd : descripteur 0 à 9 attendu" >&2; exit 2; }
  IFS= read -r PHRASE <&"$PHRASE_FD" || true
  [ -n "$PHRASE" ] || { echo "--phrase-fd $PHRASE_FD : aucune phrase de passe lue" >&2; exit 2; }
  exec </dev/null
fi
gpg_signer() {   # $1 = fichier, $2 = signature ; phrase de passe au clavier, ou par un tube (--phrase-fd)
  if [ -n "$PHRASE" ]; then
    runuser -u "$SUDO_USER" -- gpg --homedir "$SIGN" --batch --yes --pinentry-mode loopback --passphrase-fd 3 \
      --detach-sign --output "$2" "$1" 3< <(printf '%s\n' "$PHRASE")
  else
    runuser -u "$SUDO_USER" -- gpg --homedir "$SIGN" --yes --pinentry-mode loopback --detach-sign --output "$2" "$1"
  fi
}
signer() {   # $1 = fichier, $2 = signature
  gpg_signer "$1" "$2"
  gpgv --keyring "$CLE" "$2" "$1"
}

if [ "$ETAPE" = livrables ]; then
  A="${DAPPLI:-$RACINE/dist/appli-$V}"
  OUT="${OUT:-$RACINE/dist/livrables-$V}"
  for f in "kstore_$V.manifeste" "kstore_$V.manifeste.sig" kstore.paires kstore.paires.sig; do
    [ -s "$A/$f" ] || { echo "$A/$f absent (image signée et paire validée requises)" >&2; exit 1; }
  done
  PAIRE="$(sed -n 's/^VERSION=//p' "$DSOCLE/socle.env" | head -1):$V"
  grep -qx "COURANTE=$PAIRE" "$A/kstore.paires" || { echo "kstore.paires : la paire courante n'est pas $PAIRE" >&2; exit 1; }
  install -d "$OUT"
  # emplacement de configuration de l'ISO (plugin vCenter, installation par la BMC)
  X="$(mktemp -d /var/tmp/kstore-iso.XXXXXX)"
  trap 'rm -rf "$X"' EXIT
  install -d "$X/kstore"
  { printf 'KSTORE-CONFIG-SLOT-V1\n'; head -c $((1048576 - 22)) /dev/zero; } > "$X/kstore/config-slot.bin"
  chmod 0755 "$X"
  "$SOCLE/construction/construire.sh" assembler --socle "$DSOCLE" --cle-socle "$CLE_SOCLE" --appli "$A" --sortie "$OUT" --formats "$FORMATS" \
    --ovf "$RACINE/tools/immuable-ova.py" --disque-go 8 --donnees-go 8 --usb-go 12 --iso-extra "$X"
  mv "$OUT/kstore-$V$SUFFIXE.SHA256SUMS" "$OUT/SHA256SUMS"
  # page qui prépare le fichier de setup : publiée avec l'ISO et l'OVA, sous les mêmes empreintes signées
  python3 -I "$RACINE/kstore/_vendor/ksocle/page_setup/generer.py" "$ICI/setup/setup.json" --version "$V" --sortie "$OUT/kstore-setup.html"
  (cd "$OUT" && sha256sum kstore-setup.html >> SHA256SUMS)
  if [ -n "$ESSAI" ]; then
    printf '%s\n' "Construction d'essai : images signées par des clés jetables. Ne pas publier, ne pas garder en service :" \
      "aucune mise à jour publiée ne sera acceptée par cette appliance." > "$OUT/ESSAI.txt"
    rm -f "$OUT"/kstore-essai-* "$OUT"/kstore-*.sha256
    for f in "$OUT/kstore-"*; do mv "$f" "$OUT/kstore-essai-${f##*/kstore-}"; done
    sed -i 's/  kstore-/  kstore-essai-/' "$OUT/SHA256SUMS"
    (cd "$OUT" && sha256sum --quiet -c SHA256SUMS)
  fi
  while read -r h f; do printf '%s  %s\n' "$h" "$f" > "$OUT/$f.sha256"; done < "$OUT/SHA256SUMS"
  chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
  [ "$SANS" = 1 ] || signer "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.gpg"
  chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
  cat "$OUT/SHA256SUMS"
  exit 0
fi

for c in mmdebstrap mksquashfs zstd gpg gpgv modinfo dpkg-deb rsync; do
  command -v "$c" >/dev/null || { echo "$c absent (voir les paquets hôtes en tête du script)" >&2; exit 1; }
done
PV="$(python3 -I -c 'import re,sys; print(re.search(r"__version__ = \"([^\"]+)\"", open(sys.argv[1]).read()).group(1))' "$RACINE/kstore/__init__.py")"
[ "$PV" = "$V" ] || { echo "version $V différente de celle du paquet ($PV, kstore/__init__.py)" >&2; exit 2; }
KSOCLE="$(sed -n '1s/^ksocle-\([0-9.]*\)-py3-none-any\.whl$/\1/p' "$RACINE/kstore/_vendor/KSOCLE")"
[[ "$KSOCLE" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version de ksocle illisible (kstore/_vendor/KSOCLE)" >&2; exit 2; }
OUT="${OUT:-$RACINE/dist/appli-$V}"
BUILD="${KSTORE_BUILD_DIR:-/var/tmp/kstore-appli}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$RACINE" log -1 --format=%ct 2>/dev/null || date +%s)}"
# provenance : l'image signée contient exactement le commit annoncé
git -C "$RACINE" rev-parse HEAD >/dev/null 2>&1 || { echo "dépôt git requis (provenance de l'image)" >&2; exit 2; }
SALE="$(git -C "$RACINE" status --porcelain --untracked-files=all -- kstore packaging docs/kstore-config.schema.json README.md LICENSE CHANGELOG.md)"
[ -z "$SALE" ] || { printf 'modifications non commitées (commiter ou retirer avant de construire) :\n%s\n' "$SALE" >&2; exit 2; }

# dossier de travail root 0700 : ni lien, ni dossier créé d'avance par un autre compte (/var/tmp est partagé)
[ ! -L "$BUILD" ] || { echo "$BUILD : lien symbolique refusé" >&2; exit 1; }
[ ! -e "$BUILD" ] || [ "$(stat -c %u "$BUILD")" = 0 ] || { echo "$BUILD : appartient à un autre compte, refusé" >&2; exit 1; }
install -d -m 0700 -o root -g root "$BUILD"
[ ! -L "$BUILD" ] && [ "$(stat -c %u:%a "$BUILD")" = "0:700" ] || { echo "$BUILD : dossier root 0700 attendu" >&2; exit 1; }
install -d "$OUT"
OUT="$(cd "$OUT" && pwd)"
W="$(mktemp -d "$BUILD/appli.XXXXXX")"
C="$W/couche"
R="$C/racine"
FINI=""
nettoyer() {
  set +e
  "$SOCLE/construction/construire-couche.sh" demonter --travail "$C"
  if [ -n "$FINI" ]; then rm -rf --one-file-system "$W"; else echo "échec : dossier de travail conservé pour diagnostic dans $W" >&2; fi
}
trap nettoyer EXIT
install -d "$C" "$W/atelier" "$W/zfs"

echo "== paquet kstore $V"
install -d -o "$SUDO_UID" -g "$SUDO_GID" "$OUT"
runuser -u "$SUDO_USER" -- env SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" bash "$ICI/build-deb.sh" "$OUT/paquet" >/dev/null
DEB="$OUT/paquet/kstore_${V}_all.deb"
[ -f "$DEB" ] || { echo "paquet absent : $DEB" >&2; exit 1; }

echo "== ZFS : modules pour le noyau exact de chaque socle accepté (atelier jetable)"
"$SOCLE/construction/compiler-modules.sh" --socle "$DSOCLE" ${PREC:+--socle-precedent "$PREC"} --cle-socle "$CLE_SOCLE" \
  --recette "$ICI/modules-zfs.sh" --travail "$W/atelier" --sortie "$W/zfs"
ZV="$(cat "$W/zfs/zfs-version")"

echo "== paquets Debian de kstore, sur l'image du socle"
"$SOCLE/construction/construire-couche.sh" monter --socle "$DSOCLE" --travail "$C" --cle-socle "$CLE_SOCLE"
# comptes à identifiants fixes avant tout paquet : ceux-ci trouvent leurs comptes déjà créés
install -m 0644 "$ICI/sysusers.d/00-kstore.conf" "$R/usr/lib/sysusers.d/00-kstore.conf"
chroot "$R" systemd-sysusers /usr/lib/sysusers.d/00-kstore.conf
install -d "$R/tmp/paquets"
install -m 0644 "$W"/zfs/paquets/*.deb "$DEB" "$R/tmp/paquets/"
# zfsutils-linux et zfs-zed sont en section contrib, que le socle n'a pas : dépôt ajouté le temps de l'installation, seul
# son index est téléchargé (les autres restent ceux du socle, donc les mêmes versions de paquets)
SRC="$R/run/kstore-contrib.list"
printf 'deb http://deb.debian.org/debian %s contrib\n' trixie trixie-updates > "$SRC"
printf 'deb http://security.debian.org/debian-security trixie-security contrib\n' >> "$SRC"
install -m 0644 "$SRC" "$R/etc/apt/sources.list.d/kstore-contrib.list"
chroot "$R" apt-get update -o Dir::Etc::sourcelist=/run/kstore-contrib.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0
# seulement ce que le socle n'a pas ; les autres dépendances viennent du paquet kstore
PAQUETS="zfsutils-linux=$ZV zfs-zed=$ZV lm-sensors console-setup keyboard-configuration"
printf 'keyboard-configuration keyboard-configuration/%s\n' 'xkb-keymap select fr' 'layoutcode string fr' 'modelcode string pc105' \
  | chroot "$R" debconf-set-selections
chroot "$R" env DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 sh -c \
  'apt-get install -y --no-install-recommends '"$PAQUETS"' /tmp/paquets/*.deb'
rm -rf "$R/tmp/paquets" "$R/etc/apt/sources.list.d/kstore-contrib.list"

echo "== modules noyau"
"$SOCLE/construction/construire-couche.sh" modules --travail "$C" --depuis "$W/zfs" ${PREC:+--socle-precedent "$PREC"}

echo "== réglages de l'image"
sed "s/@VERSION@/$V/" "$ICI/socle/app.conf" | install -m 0644 /dev/stdin "$R/usr/lib/socle-immuable/app.conf"
# logo, nom et couleur à l'écran de la machine
for i in demarrage accueil nom couleur; do install -D -m 0644 "$ICI/ecran/$i.png" "$R/usr/share/plymouth/themes/socle/$i.png"; done
# failles connues examinées une par une (page Sécurité, KSTORE_VEX)
install -D -m 0644 "$ICI/vex.cdx.json" "$R/usr/share/kstore/vex.cdx.json"
# appliance seulement : l'unité est aussi celle du paquet Debian, sans ces fichiers
install -d "$R/usr/lib/systemd/system/kstore-api.service.d"
printf '[Service]\nEnvironment=KSTORE_VEX=/usr/share/kstore/vex.cdx.json:/usr/lib/socle-immuable/vex.cdx.json\n' > "$R/usr/lib/systemd/system/kstore-api.service.d/vex.conf"
install -m 0755 "$ICI/configurer-systeme.sh" "$R/tmp/configurer-systeme.sh"
chroot "$R" sh /tmp/configurer-systeme.sh
rm -f "$R/tmp/configurer-systeme.sh"

echo "== contrôles bloquants de l'image"
RESTE="$(chroot "$R" dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' | grep -E '^ii +((unattended-upgrades|chrony|ifupdown|gcc|g\+\+|cpp|binutils|make|dpkg-dev|libc6-dev|linux-libc-dev|dkms|build-essential|libtool|autoconf|automake|zfs-dkms)(-[0-9.]+)?(-x86-64-linux-gnu)?|linux-headers(-.*)?)$' || true)"
[ -z "$RESTE" ] || { echo "paquets interdits dans l'image : $RESTE" >&2; exit 1; }
for f in /usr/sbin/kstore-ctl /usr/sbin/zpool /usr/sbin/zfs /usr/sbin/smbd /usr/sbin/rpc.nfsd /usr/sbin/drbdadm /usr/sbin/netplan \
         /usr/lib/systemd/system-generators/kstore-socle-generator /usr/lib/kstore/coupure.env \
         /usr/lib/python3/dist-packages/kstore/_vendor/ksocle/__init__.py /usr/lib/socle-immuable/socle.py; do
  [ -e "$R$f" ] || { echo "image : $f absent" >&2; exit 1; }
done
chroot "$R" /bin/sh -c 'cd / && python3 -P -s -B -c "import kstore, kstore.cli, kstore.api.main, kstore.agent.server, kstore.socle_kstore, kstore.had; assert kstore.__version__ == \"'"$V"'\""' \
  || { echo "image : kstore $V non importable" >&2; exit 1; }
[ -z "$(ls -A "$R/etc/ssh" 2>/dev/null | grep ssh_host_ || true)" ] || { echo "clé d'hôte SSH dans l'image" >&2; exit 1; }
for m in zfs spl; do
  [ "$(cut -d- -f1 <<< "$(chroot "$R" modinfo -F version -k "$(sed -n 's/^NOYAU=//p' "$DSOCLE/socle.env" | tr -d '"')" "$m")")" = "$(cut -d- -f1 <<< "$ZV")" ] \
    || { echo "module $m : version différente de zfsutils-linux ($ZV)" >&2; exit 1; }
done
# aucun exécutable setuid ou setgid ajouté au socle
SUID="$(find "$C/haut" -xdev -type f -perm /6000 2>/dev/null || true)"
[ -z "$SUID" ] || { echo "exécutable setuid ajouté : $SUID" >&2; exit 1; }
chroot "$R" systemctl is-enabled kstore-agent.service kstore-api.service kstore-firstboot.service kstore-firewall.service \
  kstore-socle-appliquer.service kstore-reseau-initial.service srv-kstore.mount kstore-nfs-racine.service kstore-coupure.service kstore-coupure.path kstore-coupure.timer kstore-controle.timer smbd.service nfs-server.service \
  lvm2-monitor.service socle-sain.service socle-integrite.timer systemd-networkd.service systemd-timesyncd.service >/dev/null

echo "== image, empreinte, manifeste"
"$SOCLE/construction/construire-couche.sh" finir --travail "$C" --app kstore --label KSTORE --version "$V" --ksocle "$KSOCLE" \
  --sortie "$OUT" --repris "$ICI/socle/repris" --cle-socle "$CLE_SOCLE" ${PREC:+--socle-precedent "$PREC"}
grep -q '^NOYAU=' "$OUT/kstore_$V.manifeste" || { echo "manifeste sans noyau : modules de ZFS absents" >&2; exit 1; }
chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
if [ "$SANS" = 1 ]; then echo "manifeste NON SIGNÉ (--sans-signature)"
else signer "$OUT/kstore_$V.manifeste" "$OUT/kstore_$V.manifeste.sig"; fi
FINI=1
ls -la "$OUT"
