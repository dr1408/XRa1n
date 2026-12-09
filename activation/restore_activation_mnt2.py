from pathlib import Path
import sys
import hashlib

ROOT = Path('/Project-Cascadia/XRa1n')
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import install_sshrd_userland as m

# Users must back up their own device records and place the copies beside this
# script.  Do not ship or infer device-specific activation material.
REQUIRED = (
    'activation_record.plist',
    'mobileactivationd_data_ark.plist',
    'IC-Info.sisv',
    'com.apple.commcenter.device_specific_nobackup.plist',
    'disabled.plist',
    'com.apple.purplebuddy.plist',
)
missing = [name for name in REQUIRED if not (HERE / name).is_file()]
if missing:
    raise SystemExit(
        '[!] missing activation inputs in %s: %s\n'
        '    Back up the records from your own device and place them here.'
        % (HERE, ', '.join(missing))
    )

files = {name: (HERE / name).read_bytes() for name in REQUIRED}

mount = r'''
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/libexec:/System/Library/Filesystems/apfs.fs
apfs_util=/System/Library/Filesystems/apfs.fs/apfs.util
volume_for_role() {
  wanted="$1"
  for dev in /dev/disk1s[1-9] /dev/disk0s1s[1-9]; do
    [ -e "$dev" ] || continue
    role=$("$apfs_util" -p "$dev" 2>/dev/null) || true
    [ "$role" = "$wanted" ] && { printf '%s\n' "$dev"; return 0; }
  done
  return 1
}
system=$(volume_for_role System) || { echo 'missing APFS System role' >&2; exit 1; }
data=$(volume_for_role Data) || { echo 'missing APFS Data role' >&2; exit 1; }
[ -d /mnt1 ] && true || { echo 'missing /mnt1' >&2; exit 1; }
[ -d /mnt2 ] && true || { echo 'missing /mnt2' >&2; exit 1; }
if ! /sbin/mount | /usr/bin/grep -q ' on /mnt1 '; then /sbin/mount_apfs "$system" /mnt1; fi
/sbin/mount -u -o rw "$system"
if ! /sbin/mount | /usr/bin/grep -q ' on /mnt2 '; then /sbin/mount_apfs "$data" /mnt2; fi
/sbin/mount | /usr/bin/grep -E ' on /mnt(1|2) '
printf 'SYSTEM_DATA_MOUNTS_OK\n'
'''

usb = m.USBSSH(ROOT / 'logs/install/activation-restore-20261207')
try:
    usb.start()
    print(usb.script(mount), end='')
    uuids = usb.script("find /mnt2/containers/Data/System -maxdepth 3 -type d -name internal -print").splitlines()
    if len(uuids) != 1:
        raise RuntimeError(f'expected one active System UUID, found {uuids!r}')
    active = uuids[0].rsplit('/Library/internal', 1)[0]
    uuid = active.rsplit('/', 1)[-1]
    if len(uuid) != 36:
        raise RuntimeError(f'invalid active UUID: {uuid}')
    print(f'[+] active Data/System UUID: {uuid}')

    base = f'/mnt2/containers/Data/System/{uuid}'
    dests = {
        'activation_record.plist': f'{base}/Library/activation_records/activation_record.plist',
        'mobileactivationd_data_ark.plist': f'{base}/Library/internal/data_ark.plist',
        'IC-Info.sisv': '/mnt2/mobile/Library/FairPlay/iTunes_Control/iTunes/IC-Info.sisv',
        'com.apple.commcenter.device_specific_nobackup.plist': '/mnt2/wireless/Library/Preferences/com.apple.commcenter.device_specific_nobackup.plist',
        'disabled.plist': '/mnt2/db/com.apple.xpc.launchd/disabled.plist',
        'com.apple.purplebuddy.plist': '/mnt2/mobile/Library/Preferences/com.apple.purplebuddy.plist',
    }
    owners = {
        'activation_record.plist': 'mobile:nobody',
        'mobileactivationd_data_ark.plist': 'mobile:nobody',
        'IC-Info.sisv': 'mobile:mobile',
        'com.apple.commcenter.device_specific_nobackup.plist': '_wireless:_wireless',
        'disabled.plist': 'root:wheel',
        'com.apple.purplebuddy.plist': 'root:wheel',
    }
    modes = {
        'activation_record.plist': '0666',
        'mobileactivationd_data_ark.plist': '0666',
        'IC-Info.sisv': '0664',
        'com.apple.commcenter.device_specific_nobackup.plist': '0600',
        'disabled.plist': '0644',
        'com.apple.purplebuddy.plist': '0600',
    }
    stage = '/mnt2/xra1n-activation-stage-20261207'
    backup = '/mnt2/xra1n-backup/activation-restore-20261207'
    usb.script(f"set -eu; /bin/mkdir -p {m.q(stage)} {m.q(backup)}")
    for key, dest in dests.items():
        data = files[key]
        digest = hashlib.sha256(data).hexdigest()
        parent = dest.rsplit('/', 1)[0]
        usb.script(f"set -eu; /bin/mkdir -p {m.q(parent)}; if [ -e {m.q(dest)} ]; then if [ -x /bin/chflags ]; then /bin/chflags nouchg,noschg {m.q(dest)} 2>/dev/null || /bin/chflags 0 {m.q(dest)}; fi; /bin/cp -p {m.q(dest)} {m.q(backup + '/' + key + '.before')}; fi")
        staged = f'{stage}/{key}'
        usb.call(f"/bin/cat > {m.q(staged)}", input_data=data)
        usb.script(f"set -eu; if [ -x /bin/chflags ]; then /bin/chflags nouchg,noschg {m.q(staged)} 2>/dev/null || /bin/chflags 0 {m.q(staged)}; fi; /bin/cp {m.q(staged)} {m.q(dest)}; /usr/sbin/chown {owners[key]} {m.q(dest)}; /bin/chmod {modes[key]} {m.q(dest)}; if [ -x /bin/chflags ]; then /bin/chflags nouchg,noschg {m.q(dest)} 2>/dev/null || /bin/chflags 0 {m.q(dest)}; fi")
        got = hashlib.sha256(usb.read(dest)).hexdigest()
        if got != digest:
            raise RuntimeError(f'{key} readback mismatch: {got} != {digest}')
        print(f'[+] restored {key} -> {dest} ({digest})')
    usb.script(f"/bin/sync; /bin/rm -rf {m.q(stage)}")
    print(f'[+] activation/setup records restored to mnt2 only; backups: {backup}')
finally:
    usb.close()
