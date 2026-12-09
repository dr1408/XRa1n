# XR 22H390 l8keychain

XR-only build of Liter8's `l8keychain.dylib` component. This directory is
intentionally limited to the securityd keychain interposer and its host probe;
it does not include LocalAuthentication, passcode, or Wi-Fi shim code.

The host probe checks the software blob contract, class/keybag gates,
pass-through behavior, tamper rejection, and round trips. `build.sh` builds
arm64 and arm64e on macOS with the iPhoneOS SDK and verifies the two
AppleKeyStore imports and the `__interpose` section.

The runtime markers are `/usr/lib/.xra1n-keychain` and
`/private/var/root/Library/.xra1n-keychain`; the master-key path is
`/private/var/Keychains/xra1n-keychain.master`. The master key is never part
of this repository or a build artifact.
