# XR account-state restore

This is a manual, reversible procedure for the iPhone XR 22H390 workflow. It
uses an encrypted backup made from the **same XR**. Never use another
device's database, and never commit the database, backup, credentials, or
device-specific identifiers.

## Tested sequence

1. Boot normal iOS and sign in through the App Store.
2. Open Settings and select **Start Using iCloud**. Complete the account
   prompt. This seeds the account/service transition before the database test.
3. If the iCloud view remains incomplete, boot SSHRD and mount the System,
   Data, and Preboot volumes with the repository's `USBSSH`/`MOUNT_SCRIPT`
   path.
4. Back up all live files from `/mnt2/mobile/Library/Accounts/`:

   ```text
   Accounts3.sqlite
   Accounts3.sqlite-wal
   Accounts3.sqlite-shm
   ```

5. Stage the decrypted same-device `Accounts3.sqlite` and verify its host
   SHA-256 and SSHRD readback.
6. Preserve the live database backup and rename existing sidecars to:

   ```text
   Accounts3.sqlite-wal.xra1n-disabled
   Accounts3.sqlite-shm.xra1n-disabled
   ```

7. Atomically replace only `Accounts3.sqlite`, preserve `mobile:mobile` and
   mode `0644`, then sync.
8. Boot normal iOS. Do not restart daemons while still in SSHRD.
9. Enable lhook and restart the normal-boot account-dependent processes from
   `README.md`.
10. Verify the account UI, then activate FaceTime, Messages, and Find My.

## Rollback

Boot SSHRD, restore the backed-up `Accounts3.sqlite`, remove the replacement
database, and rename the saved `.xra1n-disabled` sidecars back to their
original names. Verify ownership, mode, and readback before booting normally.

This procedure is not run by `install_sshrd_userland.py`; the installer is
non-destructive and must not create, delete, or replace account databases.
