#!/usr/bin/env python3
"""Add securityd's weak l8keychain load command in unused Mach-O header slack.

This is deliberately narrow: it refuses to move sections/segments or rewrite the
file layout. It changes only the Mach-O header ncmds/sizeofcmds and one zeroed
load-command slot, then leaves CodeDirectory repair to the existing tool.
"""
from pathlib import Path
import hashlib, struct, sys

SRC_SHA256 = "8033ff23ad607b52fc2d952c9019642f885f4b1f20d25d69d92b4b7511e5eacf"
MAGIC = 0xFEEDFACF
MH_EXECUTE = 2
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x80000018
HEADER = 32
NAME = b"/usr/lib/l8keychain.dylib\0"
CMD_SIZE = (24 + len(NAME) + 7) & ~7


def u32(b, off): return struct.unpack_from("<I", b, off)[0]
def u64(b, off): return struct.unpack_from("<Q", b, off)[0]


def main(src, dst):
    blob = bytearray(Path(src).read_bytes())
    digest = hashlib.sha256(blob).hexdigest()
    if digest != SRC_SHA256:
        raise SystemExit(f"source hash mismatch: {digest} != {SRC_SHA256}")
    if u32(blob, 0) != MAGIC:
        raise SystemExit("not a thin 64-bit Mach-O")
    if u32(blob, 12) != MH_EXECUTE:
        raise SystemExit("not an executable Mach-O")

    ncmds = u32(blob, 16)
    sizeofcmds = u32(blob, 20)
    cmd_end = HEADER + sizeofcmds
    pos = HEADER
    first_section = None
    code_sig = None
    existing = False
    commands = []
    for i in range(ncmds):
        if pos + 8 > len(blob): raise SystemExit("truncated load command")
        cmd, cmdsize = struct.unpack_from("<II", blob, pos)
        if cmdsize < 8 or pos + cmdsize > len(blob):
            raise SystemExit(f"invalid load command {i}: off={pos} size={cmdsize}")
        commands.append((i, pos, cmd, cmdsize))
        if cmd == LC_SEGMENT_64:
            nsects = u32(blob, pos + 64)
            secpos = pos + 72
            for j in range(nsects):
                so = secpos + 80*j
                if so + 80 > pos + cmdsize: raise SystemExit("section table outside segment command")
                off = u32(blob, so + 48)
                size = u64(blob, so + 40)
                if off and size:
                    first_section = off if first_section is None else min(first_section, off)
        elif cmd == LC_CODE_SIGNATURE:
            if code_sig is not None: raise SystemExit("multiple LC_CODE_SIGNATURE commands")
            code_sig = (u32(blob, pos + 8), u32(blob, pos + 12))
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB):
            nameoff = u32(blob, pos + 8)
            nm = bytes(blob[pos+nameoff:pos+cmdsize]).split(b"\0", 1)[0]
            if nm == NAME[:-1]: existing = True
        pos += cmdsize

    if pos != cmd_end:
        raise SystemExit(f"load-command parse ended at {pos}, header says {cmd_end}")
    if existing:
        raise SystemExit("l8keychain load command already present")
    if code_sig is None:
        raise SystemExit("no LC_CODE_SIGNATURE")
    if first_section is None or first_section <= cmd_end:
        raise SystemExit("no load-command slack before first section")
    slack = first_section - cmd_end
    if slack < CMD_SIZE:
        raise SystemExit(f"insufficient slack: {slack} bytes, need {CMD_SIZE}")
    if any(blob[cmd_end:first_section]):
        raise SystemExit("load-command slack is not all zero; refusing to overwrite it")
    sigoff, sigsize = code_sig
    if sigoff + sigsize > len(blob): raise SystemExit("code signature outside file")

    newcmd = bytearray(CMD_SIZE)
    struct.pack_into("<IIIIII", newcmd, 0,
                     LC_LOAD_WEAK_DYLIB, CMD_SIZE, 24, 0, 0x10000, 0x10000)
    newcmd[24:24+len(NAME)] = NAME
    blob[cmd_end:cmd_end+CMD_SIZE] = newcmd
    struct.pack_into("<I", blob, 16, ncmds + 1)
    struct.pack_into("<I", blob, 20, sizeofcmds + CMD_SIZE)
    Path(dst).write_bytes(blob)
    print(f"[+] wrote {dst}")
    print(f"    added LC_LOAD_WEAK_DYLIB at file offset 0x{cmd_end:x}, size {CMD_SIZE}")
    print(f"    path {NAME[:-1].decode()}")
    print(f"    slack remaining {slack-CMD_SIZE} bytes")
    print(f"    bytes unchanged after first section: yes")
    print(f"    sha256 {hashlib.sha256(blob).hexdigest()}")

if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(f"usage: {sys.argv[0]} ORIGINAL PATCHED")
    main(sys.argv[1], sys.argv[2])
