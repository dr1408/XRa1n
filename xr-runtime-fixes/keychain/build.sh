#!/bin/sh
set -eu
BASE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
command -v xcrun >/dev/null 2>&1 || { echo '[!] Xcode/xcrun is required' >&2; exit 1; }
SDK="${XRA1N_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iPhoneOS SDK missing: $SDK" >&2; exit 1; }
LDID="${LDID:-$(command -v ldid || true)}"
[ -n "$LDID" ] || { echo '[!] ldid is required for the final ad-hoc signature' >&2; exit 1; }
OUT="$BASE/l8keychain.dylib"
( cd "$BASE" && ./build-host-test.sh )
for arch in arm64 arm64e; do
  xcrun clang -isysroot "$SDK" -arch "$arch" \
    -miphoneos-version-min=18.0 -O2 -Wall -Wextra -Werror \
    -dynamiclib -Wl,-not_for_dyld_shared_cache \
    -install_name /usr/lib/l8keychain.dylib \
    "$BASE/AppleKeyStore.tbd" -o "$BASE/l8keychain_$arch.dylib" \
    "$BASE/l8keychain.m"
done
lipo -create "$BASE/l8keychain_arm64.dylib" "$BASE/l8keychain_arm64e.dylib" -output "$OUT"
rm -f "$BASE/l8keychain_arm64.dylib" "$BASE/l8keychain_arm64e.dylib"
"$LDID" -S -Icom.xra1n.l8keychain -Cadhoc "$OUT"
archs=$(lipo -archs "$OUT")
case " $archs " in *' arm64 '*) ;; *) echo '[!] missing arm64 slice' >&2; exit 1;; esac
case " $archs " in *' arm64e '*) ;; *) echo '[!] missing arm64e slice' >&2; exit 1;; esac
size=$(otool -arch arm64 -l "$OUT" | awk '/sectname __interpose/{f=1} f&&/size/{print $2; exit}')
[ "$size" = 0x0000000000000020 ] || { echo "[!] unexpected __interpose size: ${size:-missing}" >&2; exit 1; }
otool -arch arm64 -L "$OUT" | grep -Fq '/System/Library/PrivateFrameworks/AppleKeyStore.framework/AppleKeyStore'
imports=$(otool -arch arm64 -Iv "$OUT" | grep '_aks_' | awk '{print $3}' | sort -u | wc -l | tr -d ' ')
[ "$imports" = 2 ] || { echo "[!] expected 2 AppleKeyStore imports, got $imports" >&2; exit 1; }
[ -z "$($LDID -e "$OUT")" ] || { echo '[!] unexpected entitlements' >&2; exit 1; }
shasum -a 256 "$OUT"
echo "[+] built $OUT ($archs)"
