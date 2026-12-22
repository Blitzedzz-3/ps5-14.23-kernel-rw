# PS5 14.23 kernel offsets — from a live dump

**Provenance:** live kernel reads through the public 14.23 chain (PR #417 bundle) with `kdump.elf`,
on retail firmware 14.23 (`26.07-14.23.00.00-00.00.0.1`).

- **Build string:** `r230729/releases/14.23 Nov 17 2026 03:16:55`
  (read from `text + 0x1ab4380`, i.e. rw data + `0x2f380`)
- **Image segment layout** (same sizes as the 14.22 `KIMUNAKI` image):

| Segment | Link base | Size | Notes |
|---|---:|---:|---|
| `.text` (R-X) | `0xffffffff80210000` | `0x0ce0000` | execute-only at runtime (XOM); not dumped |
| `.rodata` (R--) | `0xffffffff80ef0000` | `0x0da5000` | dumped (`rodata.bin`) |
| `.data` (RW-) | `0xffffffff81c95000` | filesz `0x12dcc28`, memsz `0x23dd040` | dumped (`data.bin` + `bss.bin`); BSS ends `0xffffffff84072040` |

Runtime address = link base + slide. The chain sets `payload_args.kdata_base_addr =
0xffffffff80ef0000 + slide` (the rodata base; "kdata" in the SDK offset table).

## Symbols (unslid link-time VAs; add the per-boot slide)

| Symbol | Link-time VA | Text-relative offset | Evidence |
|---|---:|---:|---|
| `security_flags` | `0xffffffff81c94064` | `0x1a84064` | live read `0x17` low dword (`0x0100000000000017` qword) after the chain's GPU write; matches PR #417's `srcFlags` |
| `target_id` | `0xffffffff81c9406d` | `0x1a8406d` | `security_flags + 9` |
| `qa_flags` | `0xffffffff81c94088` | `0x1a84088` | live bytes `00 03 01 00 …` (`0x10300` low qword) |
| `utoken_flags` | `0xffffffff81c940f0` | `0x1a840f0` | live bytes `01 00 …` |
| native `sysent[]` | `0xffffffff810aa950` | `0x0e9a950` | 735 entries × `0x30`, handler at `+0x08`; all 735 handlers point into kernel text + slide (e.g. `getpid` thunk `0xffffffff8046ea38`) |
| compat `sysent[]` | `0xffffffff810a20c0` | `0x0e920c0` | 677 entries (14.22 layout) |
| build string | `0xffffffff81cc4380` | `0x1ab4380` | rw data + `0x2f380`; `r230729/releases/14.23 Nov 17 2026 03:16:55` |
| `prison0` | `0xffffffff82e36fe0` | `0x2c26fe0` | 14.22 analysis; carried over |
| `pidhash_mask` | `0xffffffff837c9e30` | `0x35b9e30` | live value read by `krw.elf` `STATUS` |
| `pidhashtbl` | `0xffffffff837c9e38` | `0x35b9e38` | live qword resolves to a kernel heap pointer |
| `allproc_lock` | `0xffffffff837c9e80` | `0x35b9e80` | 14.22 analysis |
| `allproc` | `0xffffffff837c9ea0` | `0x35b9ea0` | live qword resolves to a kernel heap pointer |
| `rootvnode` | `0xffffffff8404b510` | `0x3e3b510` | live qword resolves to a kernel heap pointer |

`security_flags`, `qa_flags`, `utoken_flags`, `prison0`, `pidhash_mask`, `pidhashtbl`,
`allproc_lock`, `allproc` and `rootvnode` sit at the **same offsets as 14.22**.

> Note: some early 14.23 SDK forks used `SECURITY_FLAGS = DATA_BASE + 0x22a3064`; that address is an
> unrelated global. The live-verified flag page is at text + `0x1a84064`.

## Struct offsets (14.22 analysis, carried by the live 14.23 reads)

| Struct | Offset | Field |
|---|---:|---|
| `proc` | `+0x40` | `p_ucred` |
| `proc` | `+0x48` | `p_fd` |
| `proc` | `+0xB8` | `p_state` |
| `proc` | `+0xBC` | `p_pid` |
| `proc` | `+0xC0` | `p_hash_next` (pidhash chain) |
| `ucred` | `+0x04` | `cr_uid` |
| `ucred` | `+0x08` | `cr_ruid` |
| `ucred` | `+0x0C` | `cr_svuid` |
| `ucred` | `+0x30` | `cr_prison` |
| `ucred` | `+0x58` | `sceAuthId` |
| `ucred` | `+0x60` / `+0x68` | `sceCaps[0]` / `sceCaps[1]` |
| `ucred` | `+0x80` | `sceAttr` |
| `filedesc` | `+0x08` / `+0x10` | `fd_cdir` / `fd_rdir` |

## Live-read validation (from the dump)

- `rodata + 0xda4064` (security flags): `17 00 00 00 00 00 00 01` → `0x0100000000000017`
- `rodata + 0xda4088` (QA): `00 03 01 00 …` → `0x0000000000010300`
- `rodata + 0x1ba950` (`sysent[0..]`): 735/735 nonzero handlers in kernel text range
- `bss` at `allproc`, `rootvnode`, `pidhashtbl`: nonzero kernel heap pointers

## Notes / limits

- **Kernel `.text` is not readable through `kernel_copyout`** (XOM / copyout guard). Reading it may
  fault/panic.
- Flags/QA/utoken live in the protected `LOAD2` page; writers must use the GPU DMA path (as the
  chain does), not `kernel_copyin`.
- Raw dump files are not distributed: live BSS contains kernel log strings (account names/IDs and
  runtime data) and the kernel image is Sony code/data.
