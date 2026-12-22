#!/usr/bin/env python3
"""Hold the PS5 krw.elf session: poll PS5:9998, connect the instant it opens,
then expose it as a local TCP proxy (127.0.0.1:9997) that can be reconnected to."""
import argparse, selectors, socket, sys, time

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ps5", required=True)
    ap.add_argument("--remote-port", type=int, default=9998)
    ap.add_argument("--local-port", type=int, default=9997)
    ap.add_argument("--wait", type=float, default=1800.0)
    a = ap.parse_args()

    deadline = time.time() + a.wait
    n = 0
    ps5 = None
    while time.time() < deadline:
        n += 1
        try:
            ps5 = socket.create_connection((a.ps5, a.remote_port), timeout=0.5)
            break
        except OSError:
            time.sleep(0.1)
    if ps5 is None:
        sys.exit("timeout waiting for krw listener")
    ps5.settimeout(None)
    print(f"[{time.strftime('%H:%M:%S')}] CONNECTED to {a.ps5}:{a.remote_port} after {n} attempts", flush=True)

    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", a.local_port))
    srv.listen(4)
    srv.setblocking(False)
    print(f"[{time.strftime('%H:%M:%S')}] local proxy on 127.0.0.1:{a.local_port}", flush=True)

    local = None
    while True:
        rlist = [srv, ps5] + ([local] if local else [])
        r, _, _ = select_helper(rlist)
        if srv in r and local is None:
            c, addr = srv.accept()
            c.setblocking(False)
            local = c
            print(f"[{time.strftime('%H:%M:%S')}] local client {addr[0]}:{addr[1]} connected", flush=True)
        if local is not None and local in r:
            try:
                data = local.recv(65536)
            except OSError:
                data = b""
            if not data:
                local.close(); local = None
                print(f"[{time.strftime('%H:%M:%S')}] local client disconnected", flush=True)
            else:
                ps5.sendall(data)
        if ps5 in r:
            try:
                data = ps5.recv(65536)
            except OSError:
                data = b""
            if not data:
                print(f"[{time.strftime('%H:%M:%S')}] PS5 closed the krw session", flush=True)
                break
            if local is not None:
                local.sendall(data)
            else:
                sys.stdout.write(data.decode(errors="replace")); sys.stdout.flush()

def select_helper(rlist):
    import select
    while True:
        try:
            return select.select(rlist, [], [], 1.0)
        except InterruptedError:
            continue

if __name__ == "__main__":
    main()
