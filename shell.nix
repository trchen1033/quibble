# Development shell for cross-building Quibble for aarch64 UEFI.
#   nix-shell --run 'cmake -B build-arm64 -G Ninja -DCMAKE_TOOLCHAIN_FILE=clang-arm64.cmake -DCMAKE_POLICY_VERSION_MINIMUM=3.5 && ninja -C build-arm64'
{ pkgs ? import <nixpkgs> { } }:
let
  win = pkgs.pkgsCross.ucrtAarch64;
in
pkgs.mkShell {
  nativeBuildInputs = [
    win.stdenv.cc
    pkgs.cmake
    pkgs.ninja
    pkgs.llvmPackages.llvm # llvm-objdump, llvm-readobj
    pkgs.mtools
    pkgs.dosfstools
  ];
  EFI_INCLUDE_DIR = "${pkgs.gnu-efi}/include/efi";
}
