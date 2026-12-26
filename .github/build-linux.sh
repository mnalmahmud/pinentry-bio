#!/bin/sh
# Builds the static program for all Linux systems into target/debug or target/release.
# Needs docker. Usage: .github/build-linux.sh [--release]
set -eu
if [ "${1-}" != --inside ]; then
    cd "$(dirname "$0")/.."
    exec docker run --rm -v "$PWD:/src" -w /src alpine:3.25 .github/build-linux.sh --inside "$@"
fi
shift
apk add -q build-base linux-headers mise openssl-dev openssl-libs-static pkgconf

# Distributions' TPM library loads its parts while running, which a static program cannot.
version=4.1.7
cd /tmp
wget -q "https://github.com/tpm2-software/tpm2-tss/releases/download/$version/tpm2-tss-$version.tar.gz"
echo "d54293e9dab7f6457783c229ed63737912cfed22443aa52534af3498a70f45c3  tpm2-tss-$version.tar.gz" | sha256sum -c
tar -xzf "tpm2-tss-$version.tar.gz"
cd "tpm2-tss-$version"
./configure --quiet --prefix=/opt/tss --disable-shared --enable-static --enable-nodl --disable-fapi \
    --disable-policy --disable-doxygen-doc --disable-tcti-mssim --disable-tcti-swtpm --disable-tcti-pcap \
    --disable-tcti-cmd --disable-tcti-libtpms --disable-tcti-spi-helper --disable-tcti-spi-ltt2go \
    --disable-tcti-spidev --disable-tcti-spi-ftdi --disable-tcti-i2c-helper --disable-tcti-i2c-ftdi
make -s -j"$(nproc)" install >/tmp/make.log 2>&1 || { tail -50 /tmp/make.log; exit 1; }
# Its parts need each other in an order that cargo does not keep, so join them.
cd /opt/tss/lib
{
    echo "create all.a"
    for part in esys sys mu tctildr tcti-device; do echo "addlib libtss2-$part.a"; done
    echo save
} | ar -M
mv all.a libtss2-esys.a

cd /src
export CARGO_TARGET_DIR=/tmp/target PKG_CONFIG_PATH=/opt/tss/lib/pkgconfig PKG_CONFIG_ALL_STATIC=1
export RUSTFLAGS="-C target-feature=+crt-static"
target=$(uname -m)-unknown-linux-musl # named, so that the flags are not for build tools
mise trust -q
mise exec -- cargo build --locked --target "$target" "$@"
for folder in debug release; do
    [ -f "/tmp/target/$target/$folder/pinentry-bio" ] || continue
    if readelf -d "/tmp/target/$target/$folder/pinentry-bio" | grep NEEDED; then exit 1; fi # not static
    mkdir -p "target/$folder"
    cp "/tmp/target/$target/$folder/pinentry-bio" "target/$folder/"
    chown -R "$(stat -c %u:%g Cargo.toml)" target
done
