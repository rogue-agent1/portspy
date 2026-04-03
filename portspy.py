#!/usr/bin/env python3
"""portspy - Port and process inspector.

Check what's listening on ports, find processes by port, scan local ports.

Usage:
    portspy list                        # list all listening ports
    portspy check 8080                  # what's on port 8080
    portspy check 3000 5000 8080        # check multiple ports
    portspy scan 8000-8100              # scan port range
    portspy find node                   # find ports used by process name
    portspy free 8080                   # kill process on port
"""
import argparse
import os
import re
import signal
import socket
import subprocess
import sys


def get_listeners() -> list[dict]:
    """Get all listening TCP/UDP ports via lsof."""
    try:
        result = subprocess.run(
            ["/usr/sbin/lsof", "-i", "-P", "-n"],
            capture_output=True, text=True, timeout=5
        )
        lines = result.stdout.strip().split('\n')
    except Exception:
        # Fallback to netstat
        try:
            result = subprocess.run(
                ["netstat", "-tlnp"], capture_output=True, text=True, timeout=5
            )
            lines = result.stdout.strip().split('\n')
        except Exception:
            return []

    listeners = []
    for line in lines[1:]:  # skip header
        if "LISTEN" not in line:
            continue
        parts = line.split()
        if len(parts) < 9:
            continue
        name = parts[0]
        pid = parts[1]
        addr = parts[8]
        # Parse address
        m = re.match(r'(.+):(\d+)$', addr)
        if m:
            host = m.group(1)
            port = int(m.group(2))
            listeners.append({
                "process": name, "pid": pid, "host": host,
                "port": port, "addr": addr
            })
    return listeners


def cmd_list(args):
    listeners = get_listeners()
    if not listeners:
        print("  No listening ports found (try with sudo)")
        return

    # Deduplicate by port
    seen = {}
    for l in listeners:
        key = l["port"]
        if key not in seen:
            seen[key] = l

    print(f"  {'PORT':>6}  {'PID':>7}  {'PROCESS':<20}  ADDRESS")
    print(f"  {'─'*6}  {'─'*7}  {'─'*20}  {'─'*25}")
    for port in sorted(seen):
        l = seen[port]
        print(f"  {l['port']:>6}  {l['pid']:>7}  {l['process']:<20}  {l['host']}")

    print(f"\n  {len(seen)} listening ports")


def cmd_check(args):
    listeners = get_listeners()
    for port in args.ports:
        matches = [l for l in listeners if l["port"] == port]
        if matches:
            for m in matches:
                print(f"  ✅ Port {port}: {m['process']} (PID {m['pid']}) on {m['host']}")
        else:
            # Quick connect check
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1)
                result = s.connect_ex(('127.0.0.1', port))
                s.close()
                if result == 0:
                    print(f"  ⚠️  Port {port}: open but process unknown (try sudo)")
                else:
                    print(f"  ❌ Port {port}: not in use")
            except Exception:
                print(f"  ❌ Port {port}: not in use")


def cmd_scan(args):
    m = re.match(r'(\d+)-(\d+)', args.range)
    if not m:
        print(f"Error: Invalid range format. Use: 8000-8100", file=sys.stderr)
        sys.exit(1)

    start, end = int(m.group(1)), int(m.group(2))
    if end - start > 10000:
        print(f"Error: Range too large (max 10000 ports)", file=sys.stderr)
        sys.exit(1)

    listeners = {l["port"]: l for l in get_listeners()}
    open_ports = []

    print(f"  Scanning {start}-{end} ({end-start+1} ports)...")
    for port in range(start, end + 1):
        if port in listeners:
            l = listeners[port]
            print(f"  ✅ {port}: {l['process']} (PID {l['pid']})")
            open_ports.append(port)
        elif not args.known_only:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.1)
                if s.connect_ex(('127.0.0.1', port)) == 0:
                    print(f"  ⚠️  {port}: open (unknown process)")
                    open_ports.append(port)
                s.close()
            except Exception:
                pass

    print(f"\n  {len(open_ports)} open ports found")


def cmd_find(args):
    listeners = get_listeners()
    name = args.name.lower()
    matches = [l for l in listeners if name in l["process"].lower()]

    if matches:
        for m in matches:
            print(f"  {m['process']} (PID {m['pid']}): port {m['port']} on {m['host']}")
        print(f"\n  {len(matches)} matches")
    else:
        print(f"  No listening processes matching '{args.name}'")


def cmd_free(args):
    listeners = get_listeners()
    matches = [l for l in listeners if l["port"] == args.port]

    if not matches:
        print(f"  Port {args.port} is not in use")
        return

    for m in matches:
        pid = int(m["pid"])
        print(f"  Killing {m['process']} (PID {pid}) on port {m['port']}...")
        try:
            os.kill(pid, signal.SIGTERM)
            print(f"  ✅ Sent SIGTERM to PID {pid}")
        except PermissionError:
            print(f"  ❌ Permission denied. Try: sudo kill {pid}")
        except ProcessLookupError:
            print(f"  ⚠️  Process {pid} already gone")


def main():
    parser = argparse.ArgumentParser(description="Port and process inspector")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="List all listening ports")

    p = sub.add_parser("check", help="Check specific port(s)")
    p.add_argument("ports", nargs="+", type=int)

    p = sub.add_parser("scan", help="Scan port range")
    p.add_argument("range", help="Port range (e.g. 8000-8100)")
    p.add_argument("--known-only", action="store_true", help="Only show known processes")

    p = sub.add_parser("find", help="Find ports by process name")
    p.add_argument("name")

    p = sub.add_parser("free", help="Kill process on port")
    p.add_argument("port", type=int)

    args = parser.parse_args()
    {"list": cmd_list, "check": cmd_check, "scan": cmd_scan,
     "find": cmd_find, "free": cmd_free}[args.command](args)


if __name__ == "__main__":
    main()
