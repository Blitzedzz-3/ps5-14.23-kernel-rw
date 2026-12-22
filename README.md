# PS5 14.23 (r230729) — kernel offsets, dump notes & R/W payload tooling

**Verified on a retail PS5 running firmware 14.23 (`26.07-14.23.00.00-00.00.0.1`), kernel
`r230729/releases/14.23 Nov 17 2026 03:16:55`.**

This repo holds the 14.23-specific pieces produced from a live kernel dump:

- **Live-verified 14.23 kernel offsets** (`OFFSETS-14.23.md`) — build string, segment layout,
  `security_flags`, `allproc`, `rootvnode`, `pidhashtbl`, `sysent`, etc.
- **`kdump.elf`** — SDK payload that streams kernel `.rodata`, `.data` and `.bss` to a host over
  TCP 9999 (51,912,768 bytes, 0 failed chunks in the verified run).
- **`krw.elf` + `krw.py`** — SDK payload that exposes kernel read/write, process/ucred helpers and a
  `status`/`selftest` check over TCP 9998.
- Dump notes and sanitized on-console verification markers.

> **No raw kernel dump is included.** The live dump contains kernel log strings with account
> identifiers and Sony kernel image bytes; only derived offsets, hashes and tooling are published.

## Verified on console (2026-12-22)

- Chain reached root in the WebProcess: `p12fd-root-check|getuid=0x00000000|geteuid=0x00000000`.
- GPU DMA write to the protected `LOAD2` flags page verified:
  `p12fd-gpu-srccheck|srcFlags=0x100000000000017|want=0x100000000000017` — **★Debug Settings** then
  appeared in Settings.
- On-device kernel R/W checks: `p12esc2-sdk-rw|...ok=1`, `copyout|...ok=1`, `copyin|...ok=1`.
- `kdump.elf` loaded in-process (`p12esc2-elx-fetch|status=200|len=99656`,
  `elx-loaded|...rwx=1`, `elx-pre`) and streamed:
  - `rodata.bin` 14,307,328 bytes (`0xda5000`), base `0xffffffff80ef0000 + slide`
  - `data.bin` 19,778,600 bytes (`0x12dcc28`), base `0xffffffff81c95000 + slide`
  - `bss.bin` 17,826,840 bytes (`0x1100418`), base `0xffffffff82f71c28 + slide`
  - total **51,912,768 bytes**, **0 failed chunks**.
- Live values read back: `security_flags` low 32 bits `0x00000017` (full qword
  `0x0100000000000017`), `allproc`, `rootvnode` and `pidhashtbl` resolve to plausible kernel heap
  pointers, and the native `sysent[]` table at text + `0xe9a950` has all 735 handlers pointing into
  kernel text + slide.

Sanitized beacon excerpts: [`docs/verification.log`](docs/verification.log).
Dump analysis: [`docs/dump-notes.md`](docs/dump-notes.md).

## How it works

The 14.23 userland → kernel chain is **not** in this repo. The payloads are designed to drop into an
existing 14.23 in-process ELF loader chain — at the time of writing, the public candidate is
[PR #417](https://github.com/ZigZagBoi1/V14.00-v14.23-Research/pull/417) (`payloads/14.23-full/`, an
adaptation of [PR #415](https://github.com/ZigZagBoi1/V14.00-v14.23-Research/pull/415)'s 14.20
chain). That chain:

1. gets userland code execution + kernel R/W inside User's Guide's WebProcess and sets `uid=0`;
2. writes `security_flags` via GPU DMA (unlocking ★Debug Settings);
3. fetches `/elfldr.elf` from its own HTTPS host, maps it into a jitshm RWX region, and calls its
   entry with crafted `payload_args` (`rwpair`, `rwpipe`, `kpipe_addr`, `kdata_base_addr = 0xffffffff80ef0000 + slide`,
   and a libkernel syscall stub in the `sys_dynlib_dlsym` slot).

The SDK crt initialises its offset table from `kdata_base_addr`, so `kernel_copyout` /
`kernel_copyin` become arbitrary kernel read / write:

- `kdump.elf` reads `.rodata` + `.data` + `.bss` in 64 KB `kernel_copyout` chunks and sends records
  over TCP `9999`.
- `krw.elf` serves a line protocol on TCP `9998` (`R`, `W`, `R64`, `W64`, `PROC`, `CRED`, `STR`,
  `STATUS`, `SELFTEST`).

### Running a payload

1. Start the host client first — the payload listens, accepts one client, and the WebProcess can be
   OOM-killed by the console shortly after a run, so connect immediately:
   - dump: `python3 tools/wait_recv.py <PS5_IP> --out kdump-out` (polls TCP 9999 every 100 ms)
   - KRW:  `python3 tools/krw.py <PS5_IP> --wait 900 shell` (polls TCP 9998); optional
     `python3 tools/bridge.py --ps5 <PS5_IP>` holds the session behind a local proxy.
2. Serve the payload in place of the chain bundle's `elfldr.elf` (keep a backup of the original).
   `krw.elf` and `kdump.elf` are the same size (99,656 bytes) and both fit the chain's `0x5e000`
   image-copy window.
3. Run the chain (fresh host process + cold-booted PS5, User's Guide as the first browser page).
   When it reaches `p12esc2-elx-pre`, the payload runs and your waiting client connects.

## Repository layout

```
OFFSETS-14.23.md            verified symbols / struct offsets / layout
docs/dump-notes.md          dump sizes, hashes, validation, comparison with 14.22
docs/verification.log       sanitized on-console milestones
payloads/kdump/             ps5_kdump.c + kdump.elf + build.sh + fw patch script
payloads/krw/               ps5_krw.h, krw_payload.c + krw.elf + build.sh + fw patch script
payloads/krw/README.md      KRW protocol + usage
tools/krw.py                KRW client (interactive shell / one-shot commands)
tools/bridge.py             auto-connect + local proxy for the one-shot KRW session
tools/recv_kdump.py         dump receiver / saver
tools/wait_recv.py          auto-connect dump receiver
```

## Building

Payloads were built with the official prebuilt **ps5-payload-sdk v0.50** (GPLv3+):

```sh
PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk ./payloads/krw/build.sh
PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk ./payloads/kdump/build.sh
```

SDK v0.50 predates a 14.23 case in `crt/kernel.c`; `patch_fw_1422_to_1423.py` applies the same
3-byte firmware-comparison change (`cmp ebx, 0x14220000` → `0x14230000`) used by the chain's
`elfldr.elf` so the 14.22 branch applies on 14.23. With the chain's `kdata_base_addr`
(`0xffffffff80ef0000 + slide`), that branch resolves the correct 14.23 addresses
(`text = D - 0xce0000`, `allproc = D + 0x28d9ea0`, `rootvnode = D + 0x315b510`,
`security_flags = D + 0xda4064`).

Prebuilt hashes:

| File | Size | SHA-256 |
|---|---:|---|
| `payloads/kdump/kdump.elf` | 99,656 | `6d5f81925b6dfaf9c4db7974fb795d81f5b9ea10b90598e35a3f2971ac67a3c7` |
| `payloads/krw/krw.elf` | 99,656 | `478c81218a23e1e205e676e263580057b91054fcf92442db3a744ccdfedf6e6f` |

## Limits and safety

- **Tethered.** Reboot clears all kernel patches and the Debug Settings unlock. Secure Boot prevents
  persistence.
- **Kernel `.text` is execute-only (XOM)** and is not readable via `kernel_copyout`; reading it can
  fault/panic. The dump covers `.rodata`, `.data` and live `.bss` only.
- **`W` / `kernel_copyin` targets ordinary RW kernel memory only.** The `LOAD2` flag page
  (`security_flags`/`qa_flags` at text + `0x1a84064`/`+0x1a84088`) is write-protected; the chain
  reaches it via GPU DMA. Direct CPU writes there fault/panic.
- **OOM window:** the WebProcess can be killed by the console shortly after the chain completes;
  connect to payload listeners immediately and do KRW work quickly. One client per payload run.
- **Read path proven on-device** (the 51.9 MB dump). **`krw.elf` write path** uses the same SDK
  `kernel_copyin` mechanism whose raw pipe path the chain verified as `p12esc2-sdk-copyin ok=1`;
  `krw.elf` itself builds and its client is mock-tested, but `SELFTEST` has not yet been run on a
  console in this repo's evidence.
- Experimental kernel research on hardware you own, on an isolated LAN. It can crash, wedge or drop
  the console into Safe Mode; back up saves and keep a recovery PUP. No piracy / DRM circumvention /
  targeting other consoles or services.

## Credits

- **14.23/14.20 chain:** [Unkown607](https://github.com/Unkown607) (14.20 full chain, PR #415),
  [nyck511](https://github.com/nyck511) (14.23 adaptation, PR #417), in
  [ZigZagBoi1/V14.00-v14.23-Research](https://github.com/ZigZagBoi1/V14.00-v14.23-Research).
- **SDK / 14.23 payload work:** [BreadJS](https://github.com/BreadJS) (ps5-payload-sdk 14.22/14.23
  offset forks), [ps5-payload-dev/sdk](https://github.com/ps5-payload-dev/sdk) and
  [ps5-payload-dev/elfldr](https://github.com/ps5-payload-dev/elfldr).
- **WebKit userland lineage:** Andrew-dll / galberik-userland, MotoSquid, mja00 and the other
  researchers credited in the chain PRs.
- **Dump/KRW payloads & tools here:** built on the live 14.23 dump from the PR #417 chain.

## License

GPL-3.0-or-later (see `LICENSE`). Payloads link the GPLv3+ ps5-payload-sdk crt; host tools and docs
are provided under the same license for simplicity.
