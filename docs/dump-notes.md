# 14.23 kernel dump — notes

A live kernel dump was read on retail firmware 14.23 (`26.07-14.23.00.00-00.00.0.1`) through the
public 14.23 chain (PR #417 bundle) and `kdump.elf`, using the chain's kernel R/W primitive
(`kernel_copyout` with the pipe/socket `payload_args`).

## Build

```
r230729/releases/14.23 Nov 17 2026 03:16:55
```

Found at `text + 0x1ab4380` (rw data + `0x2f380`), link-time VA `0xffffffff81cc4380`.

## Dumped sections

| Section | Link-time VA | Bytes | SHA-256 (that run) |
|---|---:|---:|---|
| `.rodata` | `0xffffffff80ef0000` | 14,307,328 (`0xda5000`) | `bb9a2077216cbafeb11db85942800ac2aa883086ae929ce3c341dd5a49981421` |
| `.data` (file-backed RW) | `0xffffffff81c95000` | 19,778,600 (`0x12dcc28`) | `a67b922021e5541648baebe99beac3227e74c908da3c85482283cb2656dc02e0` |
| `.bss` (live) | `0xffffffff82f71c28` | 17,826,840 (`0x1100418`) | `e4bbc042db6396c9597219026bde2b082eb35ede93a100959038f23110730cf8` |

Total streamed: **51,912,768 bytes**, **0 failed chunks**. BSS end: `0xffffffff84072040`.

The SHA-256 values are of the raw runtime dump files and are recorded for provenance; the raw files
are not published (see below).

## Validation performed

1. **Segment layout** matches the 14.22 `KIMUNAKI` kernel image exactly
   (text `0xce0000`, rodata `0xda5000`, data filesz `0x12dcc28`, memsz `0x23dd040`, BSS end
   `0xffffffff84072040`).
2. **Build string** present at the expected rw-data offset and reads cleanly.
3. **Security flags page** (`rodata + 0xda4064`, VA `0xffffffff81c94064 + slide`):
   `17 00 00 00 00 00 00 01` → `0x0100000000000017`. That matches the chain's own GPU-DMA write
   (`srcFlags=0x100000000000017`), and the low dword read back through `krw`-style `kernel_copyout`
   is `0x00000017`. Before the write the page held `0x0100000000000003`.
4. **QA flags** (`rodata + 0xda4088`): `00 03 01 00 …` → `0x10300`. **utoken** (`+0xda40f0`): `01`.
5. **Native sysent** at `rodata + 0x1ba950` (`0xffffffff810aa950` link-time): 735 entries of
   `0x30` bytes, handler pointer at `+0x08`; all 735 handlers point into kernel text + slide
   (e.g. `sysent[20]` getpid thunk = `0xffffffff8046ea38 + slide`). Compat sysent at
   `rodata + 0x1b20c0` (677 entries).
6. **Live globals in BSS**:
   - `allproc` (`text + 0x35b9ea0`) → nonzero kernel heap pointer
   - `rootvnode` (`text + 0x3e3b510`) → nonzero kernel heap pointer
   - `pidhashtbl` (`text + 0x35b9e38`) → nonzero kernel heap pointer
   - `pidhash_mask` (`text + 0x35b9e30`) → small bitmask
7. **Comparison against the 14.22 image**: `.rodata` differs in ~10.09% of bytes; the RW segment
   differs in ~32.99% (includes runtime-modified state, so this is an upper bound on build delta).
   None of the symbols above moved relative to the 14.22 offsets.

## Not dumped: `.text`

Kernel `.text` is mapped execute-only (XOM / NPT), and the kernel has a copyout guard for
kernel-text reads. A data read of `.text` can fault and panic the console, so it was skipped
(`text_dump=0` in the payload). The dump is `.rodata` + `.data` + `.bss` only.

## Why the raw dump is not published

- The live `.bss` includes kernel log ring-buffer strings with account identifiers
  (user names / numeric user IDs) and other runtime data from the console.
- The kernel image contents are Sony code/data. Only derived offsets, hashes and tooling are
  released here.
