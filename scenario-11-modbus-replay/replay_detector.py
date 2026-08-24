#!/usr/bin/env python3
"""Blue-team replay detector for Scenario 11.

A runnable stand-in for the Zeek/Suricata detection logic in the lab guide. It
tails the PLC's write log (plc_writes.log, JSON-lines) and raises alerts on the
recognizable replay fingerprints:

  R1  Repeated identical writes -- same (unit, func, address, value) from one
      source, count >= threshold within a time window. This is the Suricata
      rule from the guide:
        modbus function 5; threshold type both, track by_src, count 3, seconds 10
  R2  Write to the valve coil from a source IP that is NOT the known HMI.
  R3  Many distinct source ports hitting the PLC within the window -- the
      signature of a looped mbpoll / tcpliveplay opening fresh sessions.

Usage:
    python3 replay_detector.py --log plc_writes.log --hmi-ip 127.0.0.1 \
        --valve-coil 5 --count 3 --window 10

Reads the whole file once, then follows appended lines (like `tail -f`).
For authorized, isolated ICS/OT training labs only.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import deque


class Detector:
    def __init__(self, hmi_ip, valve_coil, count, window, portscan_ports):
        self.hmi_ip = hmi_ip
        self.valve_coil = valve_coil
        self.count = count
        self.window = window
        self.portscan_ports = portscan_ports

        self.dup_events = deque()       # (ts, key) for R1
        self.port_events = deque()      # (ts, src_ip, src_port) for R3
        self.fired = {}                 # de-dupe alerts: key -> last_fire_ts

    def _prune(self, dq, now, key_ts=lambda x: x[0]):
        while dq and (now - key_ts(dq[0])) > self.window:
            dq.popleft()

    def _alert(self, rule, msg, dedupe_key):
        now = time.time()
        last = self.fired.get(dedupe_key, 0)
        if now - last < self.window:
            return  # don't spam the same alert within one window
        self.fired[dedupe_key] = now
        stamp = time.strftime("%H:%M:%S")
        print(f"[ALERT {rule}] {stamp}  {msg}", flush=True)

    def process(self, rec):
        # Only writes are logged, but be defensive.
        func = rec.get("func")
        if func not in (5, 6):
            return
        try:
            now = time.mktime(time.strptime(rec["ts"][:19], "%Y-%m-%dT%H:%M:%S"))
        except Exception:
            now = time.time()
        src_ip = rec.get("src_ip", "?")
        src_port = rec.get("src_port", 0)
        address = rec.get("address")
        value = rec.get("value")

        # R2: unauthorized master writing the valve coil.
        if func == 5 and address == self.valve_coil and src_ip != self.hmi_ip:
            self._alert("R2", f"valve-coil write from non-HMI source {src_ip} "
                              f"(HMI is {self.hmi_ip}) addr={address} value={value}",
                        dedupe_key=("R2", src_ip))

        # R1: repeated identical writes.
        key = (src_ip, func, address, value)
        self.dup_events.append((now, key))
        self._prune(self.dup_events, now)
        matching = sum(1 for _, k in self.dup_events if k == key)
        if matching >= self.count:
            self._alert("R1", f"repeated identical write x{matching} in "
                              f"{self.window}s from {src_ip} "
                              f"func={func} addr={address} value={value} "
                              f"-> possible REPLAY",
                        dedupe_key=("R1", key))

        # R3: burst of fresh source ports (session churn).
        self.port_events.append((now, src_ip, src_port))
        self._prune(self.port_events, now)
        ports = {(ip, p) for _, ip, p in self.port_events if ip == src_ip}
        if len(ports) >= self.portscan_ports:
            self._alert("R3", f"{len(ports)} distinct source ports from {src_ip} "
                              f"in {self.window}s -> looped/session-churning replay",
                        dedupe_key=("R3", src_ip))


def follow(path, from_start=True):
    """Yield JSON records from a growing JSONL file (tail -f style)."""
    # Wait for the file to appear.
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
            if line:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue
            else:
                time.sleep(0.3)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", default="plc_writes.log", help="PLC write log (JSONL)")
    ap.add_argument("--hmi-ip", default="127.0.0.1", help="known-good HMI source IP")
    ap.add_argument("--valve-coil", type=int, default=5, help="valve-open coil address")
    ap.add_argument("--count", type=int, default=3, help="R1 identical-write threshold")
    ap.add_argument("--window", type=float, default=10.0, help="detection window (s)")
    ap.add_argument("--portscan-ports", type=int, default=4,
                    help="R3 distinct-source-port threshold")
    ap.add_argument("--from-start", action="store_true",
                    help="process existing log lines too (default: only new)")
    args = ap.parse_args(argv)

    det = Detector(args.hmi_ip, args.valve_coil, args.count, args.window,
                   args.portscan_ports)
    print(f"[DET] watching {args.log}  (HMI={args.hmi_ip}, valve coil={args.valve_coil}, "
          f"rule: >={args.count} identical writes / {args.window:.0f}s)", flush=True)
    try:
        for rec in follow(args.log, from_start=args.from_start):
            det.process(rec)
    except KeyboardInterrupt:
        print("\n[DET] stopped", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
