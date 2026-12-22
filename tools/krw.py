#!/usr/bin/env python3
"""Host client for krw.elf (PS5 14.23 kernel read/write server on TCP 9998).

Examples:
  # start BEFORE running the chain: waits for the payload listener, then opens a shell
  python3 krw.py <PS5_IP> --wait 900 shell

  python3 krw.py <PS5_IP> status
  python3 krw.py <PS5_IP> selftest
  python3 krw.py <PS5_IP> read 0xffffffff837c9ea0 32
  python3 krw.py <PS5_IP> read 0xffffffff81c94064 16
  python3 krw.py <PS5_IP> write <addr> <hexbytes>
  python3 krw.py <PS5_IP> proc 79
  python3 krw.py <PS5_IP> cred 79
"""
import argparse, shlex, socket, sys, time

class Conn:
    def __init__(self, host, port, wait):
        deadline = time.time() + wait
        n = 0
        while True:
            n += 1
            try:
                self.s = socket.create_connection((host, port), timeout=0.5)
                print(f"[+] connected to {host}:{port} (attempt {n})", file=sys.stderr)
                break
            except OSError:
                if time.time() >= deadline:
                    raise SystemExit(f"[!] timeout waiting for {host}:{port}")
                time.sleep(0.1)
        self.buf = bytearray()

    def send(self, line):
        self.s.sendall(line.encode() + b"\n")

    def line(self):
        while True:
            i = self.buf.find(b"\n")
            if i >= 0:
                out = bytes(self.buf[:i]).decode(errors="replace")
                del self.buf[:i+1]
                return out
            chunk = self.s.recv(65536)
            if not chunk:
                raise EOFError("connection closed")
            self.buf.extend(chunk)

    def cmd(self, line):
        self.send(line)
        return self.line()

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass

def map_command(cmd, args):
    if cmd in ("status", "selftest", "ping"):
        return cmd.upper()
    if cmd == "read":
        if len(args) < 2: raise SystemExit("usage: read <hexaddr> <len>")
        return f"R {args[0]} {args[1]}"
    if cmd == "write":
        if len(args) < 2: raise SystemExit("usage: write <hexaddr> <hexbytes>")
        return f"W {args[0]} {args[1]}"
    if cmd in ("r64", "w64"):
        if len(args) < (1 if cmd == "r64" else 2): raise SystemExit(f"usage: {cmd} ...")
        return f"{cmd.upper()} " + " ".join(args[:2 if cmd == "w64" else 1])
    if cmd in ("proc", "cred"):
        if len(args) < 1: raise SystemExit(f"usage: {cmd} <pid>")
        return f"{cmd.upper()} {args[0]}"
    if cmd == "str":
        if len(args) < 1: raise SystemExit("usage: str <hexaddr> [max]")
        return f"STR {args[0]} {args[1] if len(args) > 1 else 128}"
    if cmd == "raw":
        return " ".join(args)
    if cmd in ("quit", "exit"):
        return "QUIT"
    raise SystemExit(f"unknown command {cmd!r}")

def shell(conn):
    print("krw shell — commands: status, selftest, r/read, w/write, r64, w64, proc, cred, str, quit")
    while True:
        try:
            line = input("krw> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        try:
            parts = shlex.split(line)
        except ValueError as e:
            print("parse error:", e); continue
        try:
            req = map_command(parts[0], parts[1:])
        except SystemExit as e:
            print(e); continue
        try:
            resp = conn.cmd(req)
        except EOFError as e:
            print("[!]", e); break
        if resp.startswith("OK ") and parts[0] in ("r", "read"):
            hexpart = resp[3:].strip()
            print(f"OK ({len(hexpart)//2} bytes)")
            print(hexpart)
        else:
            print(resp)
        if parts[0] in ("quit", "exit"):
            break

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("host")
    ap.add_argument("command", nargs="?", default="shell")
    ap.add_argument("args", nargs="*")
    ap.add_argument("--port", type=int, default=9998)
    ap.add_argument("--wait", type=float, default=10.0, help="seconds to wait for the listener")
    a = ap.parse_args()
    conn = Conn(a.host, a.port, a.wait)
    try:
        if a.command == "shell":
            shell(conn)
        else:
            req = map_command(a.command, a.args)
            resp = conn.cmd(req)
            print(resp)
    finally:
        conn.close()

if __name__ == "__main__":
    main()
