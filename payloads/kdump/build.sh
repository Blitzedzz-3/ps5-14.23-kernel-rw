#!/usr/bin/env bash
# Rebuild kdump.elf with official prebuilt ps5-payload-sdk v0.50.
# Usage: PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk ./build.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
: "${PS5_PAYLOAD_SDK:?set PS5_PAYLOAD_SDK to ps5-payload-sdk v0.50}"
"$PS5_PAYLOAD_SDK/bin/prospero-clang" -Wall -Wextra -O2 -o "$HERE/kdump_raw.elf" "$HERE/ps5_kdump.c"
"$PS5_PAYLOAD_SDK/bin/prospero-strip" -s "$HERE/kdump_raw.elf" -o "$HERE/kdump_stripped.elf"
python3 "$HERE/patch_fw_1422_to_1423.py" "$HERE/kdump_stripped.elf" "$HERE/kdump.elf"
sha256sum "$HERE/kdump.elf"
