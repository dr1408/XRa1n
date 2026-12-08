# Activation-record restore

This is a local, device-specific restore helper. No activation records are
included in the repository.

Before running it, back up the records from the same device and place these
files beside `restore_activation_mnt2.py`:

```text
activation_record.plist
mobileactivationd_data_ark.plist
IC-Info.sisv
com.apple.commcenter.device_specific_nobackup.plist
disabled.plist
com.apple.purplebuddy.plist
```

Boot SSHRD, verify root SSH is available, then run from the repository root:

```sh
python3 activation/restore_activation_mnt2.py
```

The script detects the active Data/System UUID, backs up destination files on
the device, writes the supplied records to the documented `mnt2` locations,
verifies readback hashes, and syncs. It does not download, extract, or infer
records from an archive, and it does not restore records from another device.

The repository intentionally tracks only the generic `disabled.plist` and
`com.apple.purplebuddy.plist` inputs. Keep the device-specific activation,
Data Ark, IC-Info, and CommCenter files private; local Git ignores cover them.
