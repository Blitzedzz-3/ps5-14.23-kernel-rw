#!/usr/bin/env python3
"""Receiver for ps5_kdump.c: connects to PS5_IP:9999 and saves the dump sections."""
import argparse
import os
import socket
import struct
import sys
import time

def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"connection closed after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("host", help="PS5 LAN IP")
    ap.add_argument("--port", type=int, default=9999)
    ap.add_argument("--out", default="kdump-out")
    ap.add_argument("--timeout", type=float, default=30.0)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    s = socket.create_connection((args.host, args.port), timeout=args.timeout)
    s.settimeout(None)
    linebuf = b""
    while True:
        ch = s.recv(1)
        if not ch:
            sys.exit("closed before BEGIN")
        linebuf += ch
        if linebuf.endswith(b"\n"):
            print("[ps5]", linebuf.decode(errors="replace").rstrip())
            if linebuf == b"BEGIN\n":
                break
            linebuf = b""

    files = {}
    bases = {}
    failures = 0
    total = 0
    t0 = time.time()
    try:
        while True:
            hdr = recv_exact(s, 32)
            tag_raw, addr, length = struct.unpack("<16sQQ", hdr)
            tag = tag_raw.split(b"\0", 1)[0].decode(errors="replace")
            if tag == "END":
                break
            if tag.startswith("FAIL_"):
                failures += 1
                print(f"[!] {tag} at 0x{addr:x} (kernel_copyout failed)")
                continue
            if tag not in files:
                bases[tag] = addr
                path = os.path.join(args.out, f"{tag}.bin")
                files[tag] = open(path, "wb")
                print(f"[+] section {tag}: base 0x{addr:x} -> {path}")
            off = addr - bases[tag]
            files[tag].seek(off)
            data = recv_exact(s, length)
            files[tag].write(data)
            total += len(data)
            if total % (8 * 1024 * 1024) < length:
                dt = max(time.time() - t0, 1e-6)
                print(f"    {total/1048576:.1f} MiB received ({total/1048576/dt:.1f} MiB/s)")
    except EOFError as e:
        print(f"[!] {e}")
    finally:
        for f in files.values():
            f.close()
        s.close()
    print(f"[+] done: {total} bytes in {len(files)} section(s), {failures} failed chunk(s)")

if __name__ == "__main__":
    main()
