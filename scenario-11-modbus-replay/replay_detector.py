#!/usr/bin/env python3
"""Blue-team replay detector for Scenario 11.

Raises alerts on the recognizable Modbus replay fingerprints from the lab
guide (Section 10):

  R1  Repeated identical writes -- same (source, unit, func, address, value),
      count >= threshold within a time window. This is the Suricata rule from
      the guide:
        modbus function 5; threshold type both, track by_src, count 3, seconds 10
  R2  Write to the valve coil from a source IP that is NOT the known HMI.
  R3  Many distinct source ports hitting the PLC within the window -- the
      signature of a looped mbpoll / tcpliveplay opening fresh sessions.

Three ingest sources -- pick one:

  --iface eth0     LIVE capture on real hardware via tshark (needs tshark and
                   capture privileges). This is the mode for a real M221 + HMI.
  --pcap FILE      Offline analysis of a capture (via tshark -r).
  --log FILE       JSON-lines write log from the bundled simulator (rehearsal).

Live/pcap modes pull raw tcp.payload bytes from tshark and decode the Modbus
PDU with the shared parser, so they do not depend on Wireshark's per-version
Modbus field names.

    # real hardware
    sudo python3 replay_detector.py --iface eth0 \
        --hmi-ip 192.168.10.20 --plc-ip 192.168.10.50 --valve-coil 5

For authorized, isolated ICS/OT training labs only.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from collections import deque

import modbus_tcp as mb


class Detector:
    def __init__(self, hmi_ip, valve_coil, count, window, portscan_ports):
        self.hmi_ip = hmi_ip
        self.valve_coil = valve_coil
        self.count = count
        self.window = window
        self.portscan_ports = portscan_ports

        self.dup_events = deque()       # (ts, key) for R1
        self.port_events = deque()      # (ts, src_ip, src_port) for R3
        self.fired = {}                 # de-dupe: key -> last_fire_ts

    def _prune(self, dq, now):
        while dq and (now - dq[0][0]) > self.window:
            dq.popleft()

    def _alert(self, rule, msg, dedupe_key):
        now = time.time()
        if now - self.fired.get(dedupe_key, 0) < self.window:
            return  # don't spam the same alert within one window
        self.fired[dedupe_key] = now
        print(f"[ALERT {rule}] {time.strftime('%H:%M:%S')}  {msg}", flush=True)

    def process(self, rec):
        """rec: {ts(float), src_ip, src_port, unit, func, address, value}."""
        func = rec.get("func")
        if func not in (mb.WRITE_SINGLE_COIL, mb.WRITE_SINGLE_REGISTER):
            return
        now = rec.get("ts") or time.time()
        src_ip = rec.get("src_ip", "?")
        src_port = rec.get("src_port", 0)
        address = rec.get("address")
        value = rec.get("value")

        # R2: unauthorized master writing the valve coil.
        if (func == mb.WRITE_SINGLE_COIL and address == self.valve_coil
                and self.hmi_ip and src_ip != self.hmi_ip):
            self._alert("R2", f"valve-coil write from non-HMI source {src_ip} "
                              f"(HMI is {self.hmi_ip}) addr={address} value={value}",
                        dedupe_key=("R2", src_ip))

        # R1: repeated identical writes.
        key = (src_ip, rec.get("unit"), func, address, value)
        self.dup_events.append((now, key))
        self._prune(self.dup_events, now)
        matching = sum(1 for _, k in self.dup_events if k == key)
        if matching >= self.count:
            self._alert("R1", f"repeated identical write x{matching} in "
                              f"{self.window:.0f}s from {src_ip} "
                              f"func={func} addr={address} value={value} "
                              f"-> possible REPLAY",
                        dedupe_key=("R1", key))

        # R3: burst of fresh source ports (session churn).
        self.port_events.append((now, src_ip, src_port))
        self._prune(self.port_events, now)
        ports = {(ip, p) for _, ip, p in self.port_events if ip == src_ip}
        if len(ports) >= self.portscan_ports:
            self._alert("R3", f"{len(ports)} distinct source ports from {src_ip} "
                              f"in {self.window:.0f}s -> looped/session-churning replay",
                        dedupe_key=("R3", src_ip))


# --- Ingest sources -------------------------------------------------------
def _epoch(s):
    try:
        return float(s)
    except (TypeError, ValueError):
        return time.time()


def tshark_records(iface=None, pcap=None, port=502, plc_ip=None):
    """Yield normalized records from live tshark (--iface) or a pcap (--pcap).

    Pulls frame time, ip.src, tcp.srcport and the raw tcp.payload, then decodes
    the Modbus write PDU(s) with the shared parser.
    """
    exe = shutil.which("tshark")
    if not exe:
        raise SystemExit("error: tshark not found. Install Wireshark/tshark, "
                         "or use --log with the simulator.")
    cap_filter = f"tcp port {port}"
    if plc_ip:
        cap_filter += f" and host {plc_ip}"
    cmd = [exe]
    cmd += ["-r", pcap] if pcap else ["-i", iface, "-l"]
    cmd += ["-f", cap_filter, "-T", "fields",
            "-e", "frame.time_epoch", "-e", "ip.src", "-e", "tcp.srcport",
            "-e", "tcp.payload", "-E", "separator=|", "-E", "occurrence=a"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, bufsize=1)
    try:
        for line in proc.stdout:
            parts = line.rstrip("\n").split("|")
            if len(parts) < 4 or not parts[3]:
                continue
            ts = _epoch(parts[0])
            src_ip = parts[1] or "?"
            try:
                src_port = int(parts[2]) if parts[2] else 0
            except ValueError:
                src_port = 0
            payload_hex = parts[3].replace(":", "").replace(",", "")
            try:
                payload = bytes.fromhex(payload_hex)
            except ValueError:
                continue
            for _tid, unit, pdu in mb.iter_frames(payload):
                decoded = mb.decode_write_pdu(pdu)
                if decoded is None:
                    continue
                yield {"ts": ts, "src_ip": src_ip, "src_port": src_port,
                       "unit": unit, "func": decoded["func"],
                       "address": decoded["address"], "value": decoded["value"]}
    finally:
        proc.terminate()


def log_records(path, from_start):
    """Yield normalized records from the simulator's JSONL write log."""
    while True:
        try:
            fh = open(path, "r")
            break
        except FileNotFoundError:
            time.sleep(0.3)
    with fh:
        if not from_start:
            fh.seek(0, 2)
        while True:
            line = fh.readline()
            if not line:
                time.sleep(0.3)
                continue
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            yield {"ts": _epoch_iso(rec.get("ts")), "src_ip": rec.get("src_ip", "?"),
                   "src_port": rec.get("src_port", 0), "unit": rec.get("unit"),
                   "func": rec.get("func"), "address": rec.get("address"),
                   "value": rec.get("value")}


def _epoch_iso(s):
    try:
        return time.mktime(time.strptime(s[:19], "%Y-%m-%dT%H:%M:%S"))
    except Exception:
        return time.time()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--iface", help="live capture interface (real hardware, via tshark)")
    src.add_argument("--pcap", help="analyze a capture file (via tshark -r)")
    src.add_argument("--log", help="simulator JSONL write log (rehearsal mode)")

    ap.add_argument("--port", type=int, default=502, help="Modbus/TCP port (default 502)")
    ap.add_argument("--plc-ip", help="restrict live/pcap capture to this PLC host")
    ap.add_argument("--hmi-ip", default=None, help="known-good HMI source IP (enables R2)")
    ap.add_argument("--valve-coil", type=int, default=5, help="valve-open coil address")
    ap.add_argument("--count", type=int, default=3, help="R1 identical-write threshold")
    ap.add_argument("--window", type=float, default=10.0, help="detection window (s)")
    ap.add_argument("--portscan-ports", type=int, default=4,
                    help="R3 distinct-source-port threshold")
    ap.add_argument("--from-start", action="store_true",
                    help="(--log) process existing lines too (default: only new)")
    args = ap.parse_args(argv)

    if not (args.iface or args.pcap or args.log):
        ap.error("choose an ingest source: --iface (hardware), --pcap, or --log")

    det = Detector(args.hmi_ip, args.valve_coil, args.count, args.window,
                   args.portscan_ports)
    where = args.iface and f"iface {args.iface}" or args.pcap and f"pcap {args.pcap}" \
        or f"log {args.log}"
    print(f"[DET] watching {where}  (HMI={args.hmi_ip or 'unset'}, "
          f"valve coil={args.valve_coil}, rule: >={args.count} identical writes / "
          f"{args.window:.0f}s)", flush=True)

    if args.log:
        records = log_records(args.log, args.from_start)
    else:
        records = tshark_records(iface=args.iface, pcap=args.pcap,
                                 port=args.port, plc_ip=args.plc_ip)
    try:
        for rec in records:
            det.process(rec)
    except KeyboardInterrupt:
        print("\n[DET] stopped", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
