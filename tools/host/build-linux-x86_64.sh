#!/usr/bin/env bash
# Build the Linux/x86-64 host-tool bundle as static musl executables, so one set
# runs on SteamOS and other distributions regardless of their glibc or sonames.
#
# Usage: tools/host/build-linux-x86_64.sh [work-directory]
# Needs: git, curl, make, perl, autoconf, automake, libtool, pkg-config, python3.
set -euo pipefail

HOST_DIR=$(cd "$(dirname "$0")" && pwd)
OUT="$HOST_DIR/linux-x86_64"
WORK=$(mkdir -p "${1:-$HOST_DIR/../../work/host-build}" && cd "${1:-$HOST_DIR/../../work/host-build}" && pwd)
SRC="$WORK/src"
PREFIX="$WORK/prefix"
JOBS=$(nproc)
ZIG_VERSION=0.13.0
SSHPASS_VERSION=1.10
SSHPASS_SHA256=ad1106c203cbb56185ca3bad8c6ccafca3b4064696194da879f81c8d7bdfeeda

mkdir -p "$SRC" "$PREFIX" "$WORK/bin" "$OUT"

[ -x "$WORK/venv/bin/python" ] || python3 -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install -q "ziglang==$ZIG_VERSION"
for tool in cc c++ ar ranlib; do
    case $tool in
        cc | c++) args="$tool -target x86_64-linux-musl" ;;
        *) args="$tool" ;;
    esac
    printf '#!/bin/sh\nexec "%s" -m ziglang %s "$@"\n' "$WORK/venv/bin/python" "$args" >"$WORK/bin/$tool"
    chmod +x "$WORK/bin/$tool"
done

export CC="$WORK/bin/cc" CXX="$WORK/bin/c++" AR="$WORK/bin/ar" RANLIB="$WORK/bin/ranlib"
export CFLAGS="-O2" CPPFLAGS="-I$PREFIX/include" LDFLAGS="-L$PREFIX/lib"
export PKG_CONFIG="pkg-config --static" PKG_CONFIG_LIBDIR="$PREFIX/lib/pkgconfig"

# fetch <name> <repository> <tag-or-commit>
fetch() {
    local dir="$SRC/$1"
    if [ ! -d "$dir/.git" ]; then
        git init -q "$dir"
        git -C "$dir" remote add origin "https://github.com/$2"
    fi
    git -C "$dir" fetch -q --depth 1 origin "$3"
    git -C "$dir" checkout -q --force FETCH_HEAD
}

# autotools <name> [configure arguments...]
autotools() {
    local name=$1
    shift
    echo "== $name"
    (
        cd "$SRC/$name"
        NOCONFIGURE=1 ./autogen.sh >"$WORK/$name.log" 2>&1
        ./configure --prefix="$PREFIX" --enable-static --disable-shared "$@" >>"$WORK/$name.log" 2>&1
        make -j"$JOBS" LDFLAGS="-all-static $LDFLAGS" >>"$WORK/$name.log" 2>&1
        make install >>"$WORK/$name.log" 2>&1
    ) || { tail -40 "$WORK/$name.log"; exit 1; }
}

fetch zlib madler/zlib refs/tags/v1.3.1
fetch openssl openssl/openssl refs/tags/openssl-3.5.0
fetch curl curl/curl refs/tags/curl-8_14_1
fetch libzip nih-at/libzip refs/tags/v1.11.4
fetch libusb libusb/libusb refs/tags/v1.0.29
fetch libplist libimobiledevice/libplist refs/tags/2.7.0
fetch glue libimobiledevice/libimobiledevice-glue refs/tags/1.3.2
fetch libusbmuxd libimobiledevice/libusbmuxd refs/tags/2.1.1
fetch libtatsu libimobiledevice/libtatsu refs/tags/1.0.5
fetch libirecovery libimobiledevice/libirecovery refs/tags/1.3.1
fetch libimobiledevice libimobiledevice/libimobiledevice refs/tags/1.4.0
fetch usbmuxd libimobiledevice/usbmuxd 78a75a31a6c016782a7aeb82cc14b331a7adbc83
fetch idevicerestore libimobiledevice/idevicerestore 60192e97f87d1bbab5c493684e0a245b0966363f
fetch img4lib xerub/img4lib 69772c72f3c08f021ec9fa4c386f2b3df60a38b7
git -C "$SRC/img4lib" submodule update -q --init --depth 1

echo "== zlib"
(cd "$SRC/zlib" && ./configure --static --prefix="$PREFIX" && make -j"$JOBS" install) >"$WORK/zlib.log" 2>&1

echo "== openssl"
(
    cd "$SRC/openssl"
    ./Configure linux-x86_64 no-shared no-tests no-docs no-apps no-dso \
        --prefix="$PREFIX" --libdir=lib --openssldir=/etc/ssl
    make -j"$JOBS"
    make install_sw
) >"$WORK/openssl.log" 2>&1 || { tail -40 "$WORK/openssl.log"; exit 1; }

echo "== curl"
(
    cd "$SRC/curl"
    autoreconf -fi
    ./configure --prefix="$PREFIX" --enable-static --disable-shared --with-openssl="$PREFIX" \
        --with-zlib="$PREFIX" --with-ca-bundle=/etc/ssl/certs/ca-certificates.crt \
        --without-libpsl --without-brotli --without-zstd --without-libidn2 --without-nghttp2 \
        --disable-ldap --disable-docs
    make -j"$JOBS" -C lib install
    make -C include install
    make install-pkgconfigDATA
) >"$WORK/curl.log" 2>&1 || { tail -40 "$WORK/curl.log"; exit 1; }

echo "== libzip"
(
    cmake -S "$SRC/libzip" -B "$SRC/libzip/build" -DCMAKE_INSTALL_PREFIX="$PREFIX" \
        -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_PREFIX_PATH="$PREFIX" -DCMAKE_SYSTEM_NAME=Linux \
        -DCMAKE_AR="$AR" -DCMAKE_RANLIB="$RANLIB" -DBUILD_SHARED_LIBS=OFF \
        -DENABLE_OPENSSL=OFF -DENABLE_GNUTLS=OFF -DENABLE_MBEDTLS=OFF -DENABLE_BZIP2=OFF \
        -DENABLE_LZMA=OFF -DENABLE_ZSTD=OFF -DBUILD_TOOLS=OFF -DBUILD_REGRESS=OFF \
        -DBUILD_EXAMPLES=OFF -DBUILD_DOC=OFF -DBUILD_OSSFUZZ=OFF
    cmake --build "$SRC/libzip/build" -j"$JOBS" --target install
) >"$WORK/libzip.log" 2>&1 || { tail -40 "$WORK/libzip.log"; exit 1; }

autotools libusb --disable-udev
autotools libplist --without-cython
autotools glue
autotools libusbmuxd
autotools libtatsu
autotools libirecovery --without-udev
autotools libimobiledevice --without-cython
autotools usbmuxd --without-systemd --with-udevrulesdir="$PREFIX/udev"
autotools idevicerestore

echo "== img4"
(
    cd "$SRC/img4lib"
    make -C lzfse clean
    make -C lzfse CC="$CC" AR="$AR" build/bin/liblzfse.a
    make clean
    # The Makefile defines __unused globally, which breaks musl's headers (struct
    # stat has a member of that name). Drop it and patch the one user instead.
    sed -i '/^CFLAGS += -D__unused=/d' Makefile
    sed -i 's/^__unused /__attribute__((unused)) /' libDER/oids.c
    # Keep the Makefile's other CFLAGS; only add the OpenSSL include and static link flags.
    env -u CFLAGS -u LDFLAGS make CC="$CC -I$PREFIX/include" AR="$AR" LD="$CC" \
        LDFLAGS="-static -L$PREFIX/lib -Llzfse/build/bin" LDLIBS="-llzfse -lcrypto -lpthread"
) >"$WORK/img4.log" 2>&1 || { tail -40 "$WORK/img4.log"; exit 1; }

echo "== sshpass"
(
    cd "$WORK"
    curl -fsSL -o sshpass.tar.gz \
        "https://sourceforge.net/projects/sshpass/files/sshpass/$SSHPASS_VERSION/sshpass-$SSHPASS_VERSION.tar.gz/download"
    echo "$SSHPASS_SHA256  sshpass.tar.gz" | sha256sum -c -
    tar -xzf sshpass.tar.gz -C "$SRC"
    cd "$SRC/sshpass-$SSHPASS_VERSION"
    ./configure --prefix="$PREFIX" LDFLAGS="-static"
    make -j"$JOBS" install
) >"$WORK/sshpass.log" 2>&1 || { tail -40 "$WORK/sshpass.log"; exit 1; }

install -m755 "$HOST_DIR/linux-aarch64/usbliter8ctl" "$OUT/usbliter8ctl"
install -m755 "$SRC/img4lib/img4" "$OUT/img4"
install -m755 "$PREFIX/bin/idevicerestore" "$PREFIX/bin/irecovery" "$PREFIX/bin/iproxy" \
    "$PREFIX/bin/sshpass" "$PREFIX/bin/idevice_id" "$PREFIX/bin/idevicepair" "$OUT/"
install -m755 "$PREFIX/sbin/usbmuxd" "$OUT/usbmuxd"
command -v strip >/dev/null && strip "$OUT"/{img4,idevicerestore,irecovery,iproxy,usbmuxd,sshpass,idevice_id,idevicepair}
install -m644 "$HOST_DIR/linux-aarch64/apple-tss-ca-bundle.pem" "$OUT/"
(cd "$OUT" && sha256sum usbliter8ctl img4 idevicerestore irecovery iproxy usbmuxd sshpass \
    idevice_id idevicepair apple-tss-ca-bundle.pem >SHA256SUMS)
echo "[+] bundle written to $OUT"
