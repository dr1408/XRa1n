"""Shared device/build identity constants for iPhone11,8 (n841ap).

Both builds listed here have their kernel and iBoot patch plans verified
byte-for-byte identical at every patch site (see patch_kernel.py /
patch_iboot.py): 22H374 is iOS 18.7.10, 22H390 is iOS 18.7.12. Userland
daemon patches (CommCenter/Setup/launchd/lockdownd/wifid) are still pinned
to 22H374-specific pristine binaries pulled from a live device and have not
been re-verified against 22H390.
"""

from __future__ import annotations

BUILD_VERSIONS: tuple[str, ...] = ("22H374", "22H390")
PROFILE_IDS: tuple[str, ...] = tuple(
    f"iphone11,8-n841ap-{build}" for build in BUILD_VERSIONS
)
DEFAULT_PROFILE_ID = PROFILE_IDS[0]
