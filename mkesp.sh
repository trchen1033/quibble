#!/bin/sh
# Build a FAT disk image which boots Quibble as the removable-media default loader.
#   nix-shell --run './mkesp.sh build-arm64 freeldr.ini quibble-esp.img'
set -e
build=$1 ini=$2 out=$3
rm -f "$out"
truncate -s 64M "$out"
mkfs.vfat -F 32 -n QUIBBLE "$out" >/dev/null
mmd -i "$out" ::/EFI ::/EFI/BOOT ::/EFI/BOOT/drivers
mcopy -i "$out" "$build/quibble.efi" ::/EFI/BOOT/BOOTAA64.EFI
mcopy -i "$out" "$build/ntfs/ntfs.efi" ::/EFI/BOOT/drivers/ntfs.efi
mcopy -i "$out" "$ini" ::/EFI/BOOT/freeldr.ini
mdir -i "$out" -/ ::/EFI
