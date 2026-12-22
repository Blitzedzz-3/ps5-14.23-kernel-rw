#!/usr/bin/env python3
"""Wait for the PS5 kdump listener, connect the instant it opens, and save the dump."""
import argparse, os, socket, struct, sys, time

def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"connection closed after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host")
    ap.add_argument("--port", type=int, default=9999)
    ap.add_argument("--out", default="kdump-out")
    ap.add_argument("--wait", type=float, default=900.0)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    deadline = time.time() + args.wait
    s = None
    attempt = 0
    t_start = time.time()
    while time.time() < deadline:
        attempt += 1
        try:
            s = socket.create_connection((args.host, args.port), timeout=0.5)
            print(f"[+] CONNECTED to {args.host}:{args.port} on attempt {attempt} after {time.time()-t_start:.1f}s", flush=True)
            break
        except OSError:
            time.sleep(0.1)
    if s is None:
        sys.exit("[!] timed out waiting for dumper listener")

    s.settimeout(15.0)
    linebuf = b""
    while True:
        try:
            ch = s.recv(1)
        except socket.timeout:
            print("[!] timeout waiting for INFO/BEGIN", flush=True)
            time.sleep(0.2)
            continue
        if not ch:
            sys.exit("closed before BEGIN")
        linebuf += ch
        if linebuf.endswith(b"\n"):
            print("[ps5]", linebuf.decode(errors="replace").rstrip(), flush=True)
            if linebuf == b"BEGIN\n":
                break
            linebuf = b""

    s.settimeout(None)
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
                print(f"[!] {tag} at 0x{addr:x} (kernel_copyout failed)", flush=True)
                continue
            if tag not in files:
                bases[tag] = addr
                path = os.path.join(args.out, f"{tag}.bin")
                files[tag] = open(path, "wb")
                print(f"[+] section {tag}: base 0x{addr:x} -> {path}", flush=True)
            off = addr - bases[tag]
            files[tag].seek(off)
            data = recv_exact(s, length)
            files[tag].write(data)
            files[tag].flush()
            total += len(data)
            if total % (4 * 1024 * 1024) < length:
                dt = max(time.time() - t0, 1e-6)
                print(f"    {total/1048576:.1f} MiB received ({total/1048576/dt:.1f} MiB/s)", flush=True)
    except EOFError as e:
        print(f"[!] {e}", flush=True)
    finally:
        for f in files.values():
            f.close()
        s.close()
    print(f"[+] done: {total} bytes in {len(files)} section(s), {failures} failed chunk(s)", flush=True)

if __name__ == "__main__":
    main()
