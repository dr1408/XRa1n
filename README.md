# XRa1n

Tethered jailbreak for **iPhone XR (iPhone11,8 / n841ap)** on **iOS 18.7.12
(22H390)**. The phone must be booted through the host after a reboot.

<p align="center">
  <img src="images/IMG_20261026_201057_934.jpg" alt="iPhone XR running XRa1n beside a Kali NetHunter phone connected over SSH" width="560">
</p>

## Status

### Working

- Erase restore and tethered iOS boot
- SSH and USB pairing
- Wi-Fi, Bluetooth, and VPN
- Calls and SMS
- Camera, flashlight, and audio
- Photos, Files, and wallpapers
- App Store downloads
- App push notifications
- Keychain: Wi-Fi and app logins persist across reboots
- Passcode: setup, change, removal, and lock-screen verification
- iCloud account services after the manual same-device account-state restore:
  Photos, Contacts, FaceTime, Messages, and Find My device
- Sileo, APT, and tweaks

> Calls and SMS worked after restoring activation records from a
> pre-jailbreak backup. Before performing the erase-restore jailbreak, back up
> the records from this device and follow
> [`activation/README.md`](activation/README.md). The restore helper connects
> to SSHRD over USB, detects the active Data/System UUID, writes the records to
> the documented Data-volume locations, and verifies readback. Never use
> records from another device or commit the device-specific files.

> **First Setup:** remove the SIM before Setup Assistant after a fresh restore.
> Cellular data may be unavailable during Setup and can cause it to hang.
> Reinsert the SIM after reaching the Home Screen.

### Not working

- Face ID

The account-state restore is manual and device-specific; never use an
`Accounts3.sqlite` database from another device.

## Host and files

The usbliter8 exploit requires a compatible **RP2350 board**, such as a
**Raspberry Pi Pico 2** or **Waveshare RP2350 USB-A**, flashed with compatible
usbliter8 firmware. Use it to put the XR into pwned DFU before each tethered
boot stage. **DCSD serial capture is optional**; it requires a separate serial
setup, such as the Pico B4 Ultra used during development.

An x86-64 bundle is also provided for hosts such as the Steam Deck; it has not
yet been validated against a device.

XRa1n was built and tested on **Kali NetHunter Linux ARM64**. The bundled
Linux/aarch64 host tools came from the RBIS environment used for testing. They
are not binaries for macOS or x86-64 Linux. Another host needs compatible
builds of the tools and shared libraries, followed by validation of the boot
and restore workflow. Liter8 builds its pinned
[`idevicerestore`](https://github.com/Xplo8E/Liter8/blob/main/setup.sh) from
the official [libimobiledevice source](https://github.com/libimobiledevice/idevicerestore/commit/60192e97f87d1bbab5c493684e0a245b0966363f);
it is not a Liter8-specific fork. See [host tools](tools/host/README.md).

Provide your own **stock 22H390 iPhone XR IPSW**. From the repository root,
create `work/cfw/` and extract the IPSW directly into it (not into a nested
directory):

```sh
mkdir -p work/cfw
unzip -q /path/to/iPhone11,8_18.7.12_22H390_Restore.ipsw -d work/cfw
test -f work/cfw/BuildManifest.plist
```

The scripts do not download or extract the IPSW. Place these
[release assets](https://github.com/dr1408/XRa1n/releases)
at the following repository paths:

| File | SHA-256 |
| --- | --- |
| `kernelcache.patched-0x891-full-aks.im4p` | `6d8e8a0a3ed455df63057180aca4f745ec5d77cff2feb32609a8f3228352df51` |
| `RestoreRamDisk.patched.im4p` | `73d8aadd30f8c94e4920282b1b707c6b371b83a7aca7b057d660dfe88eb3a029` |
| `RestoreRamDisk.sshrd.im4p` | `5a5157f25fd18b37834749e5e3d087bfd2d196b4e95364e848eec8cdde421226` |
| `dist/install-bundle-iphone11.8-22H390.tar.gz` | `1ec97553664a658366608323c6df28a89b49c9359cb1afa0f451bdc666aa25be` |

Check the bundled host tools before using the device:

```sh
python3 host_tools.py --check
```

## Restore, install, boot

Run from the repository root. Each boot stage starts with the XR in
USBLiter8-pwned DFU. **No serial hardware is needed for the default commands:**

1. **Erase restore:** `python3 -u run_restore.py`
2. **Return to pwned DFU; boot SSHRD:** `python3 -u run_sshrd_boot.py --boot`
3. **Install from SSHRD:** `python3 -u install_sshrd_userland.py --install`
4. **Return to pwned DFU; boot iOS:** `python3 -u run_normal_boot.py --boot`
5. **Finish on normally booted iOS:**

   ```sh
   python3 tools/xra1n-finalize.py --check
   python3 tools/xra1n-finalize.py --apply
   python3 tools/xra1n-finalize.py --check
   ```

   The finalizer installs the bundled rootless tunecc PreferenceLoader
   `2.3.3-14` (including upgrades from the reviewed earlier package) and
   verifies its ElleKit copy. PreferenceLoader is not installed by SSHRD.

If you have DCSD serial capture connected, add `--serial` to the three boot
commands instead:

```sh
python3 -u run_restore.py --serial
python3 -u run_sshrd_boot.py --boot --serial
python3 -u run_normal_boot.py --boot --serial
```

`--serial` adds `serial=3` to the iBoot boot arguments and requires the logger
to open `/dev/ttyACM0`; the default omits `serial=3` and never starts that
logger. Both modes retain the other boot arguments. Serial mode can detect
kernel panics in its log; without it, `bootx` only confirms image transfer, so
confirm the resulting device or SSH state. The no-serial path passed offline
patch and orchestration checks; the recorded hardware boots used serial.
The chosen mode is checked against
the prepared images and restore record: use the same mode for a prepared
restore, or run `python3 run_restore.py --prepare-only [--serial]` to prepare a
different mode from the verified pristine inputs before another restore.

The SSHRD installer generates a host-only SSH private key if one is missing;
retain that key for later normal-boot access. The finalizer does not enable
`lhook`, respring, or restart already-running daemons. To use tweaks and the
App Store/VPN/Files compatibility hooks on each normal boot, run the following
as root **on the iPhone** after finalization:

```sh
/var/jb/usr/bin/lhookctl enable
for name in installd installcoordinationd nehelper fileproviderd coreauthd; do
    killall -9 "$name" 2>/dev/null || true
done
killall -9 SpringBoard 2>/dev/null || true
```

`installd` and `installcoordinationd` reload the App Store persona hook;
`nehelper` reloads the VPN approval hook; `fileproviderd` reloads the Files
hook; `coreauthd` reloads the coreauth ratchet guard. Launchd respawns them.
Restarting `SpringBoard` loads the lock-screen passcode UI hook. This step is
manual and must be repeated after a new normal
boot; do not run it from SSHRD. See the detailed
[restore](BOOT_WORKFLOW.md), [SSHRD install](POST_SSHRD_INSTALL.md), and
[normal boot](NORMAL_BOOT.md) guides for checks and stage-specific behavior.

If an installed app has a stale or missing icon, refresh only that app after
lhook is enabled:

```sh
killall -9 iconservicesagent 2>/dev/null || true
/var/jb/usr/bin/uicache -p /var/jb/Applications/<AppName>.app
/var/jb/usr/bin/sbreload
```

This is a manual icon-refresh recovery step, not a required restart on every
boot. For an app that was removed but remains registered, use
`uicache -u /var/jb/Applications/<AppName>.app` instead.

### iCloud account-state restore (manual, XR-specific)

For the tested XR sequence, first sign in through the App Store, then open
Settings and select **Start Using iCloud**. If the account view remains
incomplete, boot SSHRD and follow
[`ACCOUNT_STATE_RESTORE.md`](ACCOUNT_STATE_RESTORE.md) to restore the
same-device account database. After normal boot, enable lhook and restart the
listed services before activating FaceTime, Messages, and Find My.

The SSHRD installer also installs the pinned XR `securityd` weak-load artifact,
the matching `l8keychain.dylib`, and its guarded marker/master/sidecar state.
`securityd` loads the dylib on the next normal boot; do not restart it manually.

### Optional: NewTerm root shell

NewTerm's bundled login path cannot gain root on XR 22H390 because the Data
volume is mounted `nosuid`, so a stock NewTerm launch opens as `mobile` and
exits before a shell appears. The optional `--newterm-root` finalizer flag
installs a signed `persona-99` spawn adapter over `/var/jb/usr/bin/login` and
a replacement `NewTermLoginHelper` with the correct tty and environment setup.
Both stock originals are preserved as `.liter8-real`. This is opt-in because
it only takes effect at the device owner's explicit request.

After installing **NewTerm** from Sileo (`ws.hbang.Terminal`):

```sh
python3 tools/xra1n-finalize.py --check --newterm-root
python3 tools/xra1n-finalize.py --apply --newterm-root
python3 tools/xra1n-finalize.py --check --newterm-root
```

Re-run `--apply --newterm-root` after any Sileo upgrade of NewTerm so the
helper is restored on top of the fresh package. The `.liter8-real` backups
are preserved across re-applies. Without the flag, the finalizer never
touches `login` or NewTerm.

## Credits

- **[Paradigm Shift](https://web.archive.org/web/20260618141609/https://ps.tc/pages/blog-usbliter8.html):** original usbliter8 SecureROM exploit.
- **wh1te4ever and [usbliter8-fun](https://github.com/wh1te4ever/usbliter8-fun):** early custom-firmware and ramdisk work.
- **0xjohnnydev and [his usbliter8-fun fork](https://github.com/0xjohnnydev/usbliter8-fun):** standard-iPhone-11 port and documented restore/boot work that informed the XR workflow.
- **Xplo8E and [Liter8](https://github.com/Xplo8E/Liter8):** firmware patching and boot workflow, restore/userland work, and the basis for several XR runtime fixes.
- **gru2007 and [Liter8-iPad8](https://github.com/gru2007/Liter8-iPad8):** task-port and Files compatibility research used in the XR port.
- **[Procursus](https://github.com/ProcursusTeam/Procursus):** rootless bootstrap and package repository.
- **[ElleKit](https://github.com/opa334/ElleKit) and [Sileo](https://github.com/Sileo/Sileo):** tweak injection and package manager.
- **[libimobiledevice](https://github.com/libimobiledevice/idevicerestore) and [tihmstar](https://github.com/tihmstar/img4tool):** restore/USB tooling and Image4 tooling.

Thanks to all upstream contributors. Bundled third-party code, tools and
payloads retain their respective licenses; XRa1n's XR-specific changes do
not replace those upstream projects.
