# Build

On Debian 13, with `sudo`. Packages needed: `mmdebstrap squashfs-tools zstd fdisk dosfstools e2fsprogs xorriso mtools qemu-utils xz-utils
gnupg gpgv kmod rsync`.

1. Build or download the base system: [socle-immuable-debian](https://github.com/komavil/socle-immuable-debian).
2. Build the kstore image, signed with your own key:

   ```
   sudo packaging/build-appli.sh image <version> --socle <base folder> --signature <GnuPG home>
   ```

3. Make the installation files (ISO, OVA, USB image), in `dist/livrables-<version>/`:

   ```
   sudo packaging/build-appli.sh livrables <version> --socle <base folder> --signature <GnuPG home>
   ```

GitHub does the same with `.github/workflows/appliance.yml`. Started with `essai` ticked (the default), it needs no secret: it builds the base
system and kstore with throwaway keys and keeps the files (`kstore-essai-…`) for 7 days. Use them for testing only.
Unticked, one run builds amd64 (ISO, OVA, USB image) and arm64 (USB image for Raspberry Pi) and prepares one draft release.
