#!/bin/sh
# Builds the static program for all Linux or FreeBSD systems into target/debug, and with
# --release also into target/release. On Linux it needs docker. On FreeBSD it changes the
# computer, so run it as root in a throwaway one, with curl, gmake, llvm, mise and pkgconf.
# Usage: .github/build-static.sh [--release]
set -eu
cd "$(dirname "$0")/.."
source=$PWD
if [ "$(uname)" = FreeBSD ]; then
    export MAKE=gmake # also for configure
    target=x86_64-unknown-freebsd
elif [ "${1-}" != --inside ]; then
    exec docker run --rm -v "$PWD:/src" alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e \
        /src/.github/build-static.sh --inside "$@"
else
    shift
    apk add -q build-base curl linux-headers mise openssl-dev openssl-libs-static pkgconf
    target=$(uname -m)-unknown-linux-musl
fi

# The systems' own TPM library loads its parts while running, which a static program cannot.
version=4.2.3
cd /tmp
curl -sfLO "https://github.com/tpm2-software/tpm2-tss/releases/download/$version/tpm2-tss-$version.tar.gz"
echo "8c383fca3ccc1c37c4103ecc7b10e8bfad5663bd4968237d02e9fd8367c8dae5  tpm2-tss-$version.tar.gz" >checksum
sha256sum -c checksum
tar -xzf "tpm2-tss-$version.tar.gz"
cd "tpm2-tss-$version"
./configure --quiet --prefix=/opt/tss --disable-shared --enable-static --enable-nodl --disable-fapi \
    --disable-policy --disable-doxygen-doc --disable-tcti-mssim --disable-tcti-swtpm --disable-tcti-pcap \
    --disable-tcti-cmd --disable-tcti-libtpms --disable-tcti-spi-helper --disable-tcti-spi-ltt2go \
    --disable-tcti-spidev --disable-tcti-spi-ftdi --disable-tcti-i2c-helper --disable-tcti-i2c-ftdi
"${MAKE:-make}" -s -j"$(nproc)" install >/tmp/make.log 2>&1 || { tail -50 /tmp/make.log; exit 1; }
# Its parts need each other in an order that cargo does not keep, so join them.
cd /opt/tss/lib
{
    echo "create all.a"
    for part in esys sys mu tctildr tcti-device; do echo "addlib libtss2-$part.a"; done
    echo save
} | ar -M
mv all.a libtss2-esys.a

cd "$source"
export CARGO_TARGET_DIR=/tmp/target PKG_CONFIG_PATH=/opt/tss/lib/pkgconfig PKG_CONFIG_ALL_STATIC=1
export RUSTFLAGS="-C target-feature=+crt-static"
mise trust -q
# The target is named, so that the flags are not for build tools.
mise exec -- cargo build --locked --target "$target"
[ "${1-}" != --release ] || mise exec -- cargo build --locked --target "$target" --release
for folder in debug release; do
    [ -f "/tmp/target/$target/$folder/pinentry-bio" ] || continue
    if readelf -d "/tmp/target/$target/$folder/pinentry-bio" | grep NEEDED; then exit 1; fi # not static
    mkdir -p "target/$folder"
    cp "/tmp/target/$target/$folder/pinentry-bio" "target/$folder/"
    [ "$(uname)" = FreeBSD ] || chown -R "$(stat -c %u:%g Cargo.toml)" target
done
