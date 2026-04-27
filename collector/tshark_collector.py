#!/usr/bin/env python3
import json
import os
import signal
import subprocess
import sys
import time
from typing import Optional, Dict, Any


def build_tshark_cmd() -> list[str]:
    iface = os.environ.get("KPI_TSHARK_IFACE", "any")
    cap_filter = os.environ.get("KPI_CAPTURE_FILTER", "tcp or udp")

    # Field output: TSV
    return [
        "tshark",
        "-l",
        "-n",
        "-i", iface,
        "-f", cap_filter,
        "-T", "fields",
        "-E", "separator=\t",
        "-E", "occurrence=f",
        "-E", "header=n",
        "-E", "quote=n",
        "-e", "frame.time_epoch",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "udp.srcport",
        "-e", "udp.dstport",
        "-e", "ip.proto",
    ]


def parse_line(line: str) -> Optional[Dict[str, Any]]:
    # Expected 8 TSV columns
    parts = line.rstrip("\n").split("\t")
    if len(parts) < 3:
        return None

    ts = parts[0] or ""
    src_ip = parts[1] or ""
    dst_ip = parts[2] or ""
    tcp_sport = parts[3] if len(parts) > 3 else ""
    tcp_dport = parts[4] if len(parts) > 4 else ""
    udp_sport = parts[5] if len(parts) > 5 else ""
    udp_dport = parts[6] if len(parts) > 6 else ""
    ip_proto = parts[7] if len(parts) > 7 else ""

    if not ts or not src_ip or not dst_ip:
        return None

    proto = None
    src_port = None
    dst_port = None

    if tcp_sport and tcp_dport:
        proto = "tcp"
        src_port = int(tcp_sport)
        dst_port = int(tcp_dport)
    elif udp_sport and udp_dport:
        proto = "udp"
        src_port = int(udp_sport)
        dst_port = int(udp_dport)
    else:
        # Not tcp/udp (or missing ports); ignore for prototype
        return None

    return {
        "ts": float(ts),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "proto": proto,
        "src_port": src_port,
        "dst_port": dst_port,
        "ip_proto": int(ip_proto) if ip_proto.isdigit() else None,
    }


def main() -> int:
    out_path = os.environ.get("KPI_OUT", "").strip()
    if out_path:
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        out_fh = open(out_path, "a", buffering=1)
    else:
        out_fh = sys.stdout

    cmd = build_tshark_cmd()
    print(f"[collector] starting: {' '.join(cmd)}", file=sys.stderr)

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )

    def shutdown(*_args):
        print("[collector] shutting down...", file=sys.stderr)
        try:
            proc.terminate()
        except Exception:
            pass

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    # Forward tshark stderr to our stderr (helpful for debugging permissions)
    # Non-blocking-ish: read lines in main loop if available.
    start = time.time()
    count = 0

    assert proc.stdout is not None
    while True:
        line = proc.stdout.readline()
        if not line:
            break

        rec = parse_line(line)
        if rec is None:
            continue

        out_fh.write(json.dumps(rec) + "\n")
        count += 1

        # Periodic status
        if count % 10 == 0:
            dur = time.time() - start
            print(f"[collector] emitted {count} records in {dur:.1f}s", file=sys.stderr)

    rc = proc.wait(timeout=5)
    if out_path:
        out_fh.close()

    # Print stderr tail if tshark died unexpectedly
    if rc != 0 and proc.stderr is not None:
        err_tail = proc.stderr.read()[-2000:]
        print(f"[collector] tshark exited rc={rc}\n{err_tail}", file=sys.stderr)

    print(f"[collector] total emitted records: {count}", file=sys.stderr)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())

