#!/usr/bin/env python3
"""Patch an SDK v0.50 payload ELF so its crt kernel switch accepts firmware 14.23.

SDK v0.50 predates upstream's 14.23 case; it compiles `case 0x14220000:` into
`cmp ebx, 0x14220000; je ...` (`81 fb 00 00 22 14 0f 84`).  PR #417's elfldr.elf
used the same three-byte patch (0x22 -> 0x23 at the firmware immediate).
"""
import sys

src, dst = sys.argv[1], sys.argv[2]
data = bytearray(open(src, "rb").read())
pat = bytes.fromhex("81fb000022140f84")
rep = bytes.fromhex("81fb000023140f84")
count = data.count(pat)
if count == 0:
    sys.exit("pattern not found; check SDK/crt build")
i = 0
while True:
    i = data.find(pat, i)
    if i < 0:
        break
    data[i:i+len(pat)] = rep
    i += len(pat)
open(dst, "wb").write(data)
print(f"patched {count} firmware comparison site(s); wrote {dst} ({len(data)} bytes)")
