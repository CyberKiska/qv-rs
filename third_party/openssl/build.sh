#!/bin/sh
# Builds the reviewed OpenSSL release that qvault-openssl-provider links statically.
#
#   third_party/openssl/build.sh <path to openssl-3.5.10.tar.gz>
#
# The archive must be the upstream release whose SHA-256 is pinned below (see README.md for how it
# was verified). The result is a static-only install in third_party/openssl/3.5.10 (ignored by Git),
# which .cargo/config.toml names as OPENSSL_DIR. Nothing is downloaded and an existing install is
# never replaced: remove the directory first to rebuild.
set -eu
VERSION=3.5.10
SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
# The release date (2026-12-01T00:00:00Z): with it, no file name and no archive timestamp, the same
# archive and compiler give the same libraries in any directory.
SOURCE_DATE_EPOCH=1796083200

[ "$#" -eq 1 ] || { echo "usage: $0 <openssl-$VERSION.tar.gz>" >&2; exit 2; }
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
prefix="$here/$VERSION"
[ ! -e "$prefix" ] || { echo "$prefix exists; remove it to rebuild" >&2; exit 1; }
actual=$(shasum -a 256 "$1" | cut -d ' ' -f 1)
[ "$actual" = "$SHA256" ] || { echo "SHA-256 mismatch: $actual" >&2; exit 1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/qv-openssl-build-XXXXXX")
trap 'rm -rf "$work"' EXIT
tar -xzf "$1" -C "$work"
cd "$work/openssl-$VERSION"
# Static libraries only, no loadable modules, engines or command-line tools, and no configuration
# file ever loaded: the provider builds its own library context with the built-in default provider.
# The compiled-in prefix is a neutral path, so no local directory name ends up in a binary; the files
# are installed through DESTDIR and moved into place. no-filenames keeps source paths out as well.
case "$(uname -s)/$(uname -m)" in
  Darwin/arm64) target=darwin64-arm64-cc ;;
  Darwin/x86_64) target=darwin64-x86_64-cc ;;
  Linux/x86_64) target=linux-x86_64 ;;
  Linux/aarch64) target=linux-aarch64 ;;
  *) echo "unsupported OpenSSL build platform" >&2; exit 1 ;;
esac
set -- "$target" --prefix=/qv-openssl --libdir=lib --openssldir=/var/empty/qv-openssl \
  no-shared no-module no-dso no-engine no-autoload-config no-apps no-docs no-tests no-filenames \
  no-ssl3 no-comp no-zlib no-weak-ssl-ciphers \
  no-ec no-ecx no-ec2m no-sm2 no-dh no-dsa \
  no-des no-rc2 no-rc4 no-md4 no-mdc2 no-idea no-seed no-bf no-cast no-whirlpool no-rmd160 no-legacy
case "$target" in darwin*) set -- "$@" -mmacosx-version-min=11.0 ;; esac
run() { /usr/bin/env -i PATH=/usr/bin:/bin SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" ZERO_AR_DATE=1 "$@"; }
run /usr/bin/perl ./Configure "$@"
(umask 022; run /usr/bin/make -j"$(getconf _NPROCESSORS_ONLN)" build_libs)
run /usr/bin/make install_dev DESTDIR="$work/dest"
mv "$work/dest/qv-openssl" "$prefix"
{
  echo "version $VERSION"
  echo "source-sha256 $SHA256"
  echo "configure $*"
  echo "compiler $(/usr/bin/cc --version | head -n 1)"
  echo "libcrypto-sha256 $(shasum -a 256 "$prefix/lib/libcrypto.a" | cut -d ' ' -f 1)"
} > "$prefix/qv-provenance.txt"
echo "$prefix"
