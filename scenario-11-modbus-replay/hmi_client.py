#!/usr/bin/env python3
"""Legitimate 'HMI' client for Scenario 11 (baseline traffic).

Represents the authorized operator station: it polls the tank level and valve
state, and can issue an occasional *legitimate* valve command. Use it to create
the honest baseline the attacker captures and replays -- and to show that the
detector's rate/duplication rules flag the replay burst, not this normal poll.

    python3 hmi_client.py --target 127.0.0.1 --port 5020 --poll 2
    python3 hmi_client.py --target 127.0.0.1 --port 5020 --open   # one legit open
    python3 hmi_client.py --target 127.0.0.1 --port 5020 --close  # one legit close

For authorized, isolated ICS/OT training labs only.
"""

from __future__ import annotations

import argparse
import socket
import struct
import sys
import time

import modbus_tcp as mb


def _txn(host, port, frame, timeout=3.0):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(frame)
        sock.settimeout(timeout)
        return mb.recv_frame(sock)


def read_valve(host, port, coil, unit, timeout=3.0):
    resp = _txn(host, port, mb.build_read_coils(coil, 1, unit_id=unit), timeout)
    if not resp:
        return None
    _, _, pdu = resp
    if len(pdu) >= 3 and pdu[0] == mb.READ_COILS:
        return bool(pdu[2] & 0x01)
    return None


def read_tank(host, port, reg, unit, timeout=3.0):
    resp = _txn(host, port, mb.build_read_holding_registers(reg, 1, unit_id=unit), timeout)
    if not resp:
        return None
    _, _, pdu = resp
    if len(pdu) >= 4 and pdu[0] == mb.READ_HOLDING_REGISTERS:
        return struct.unpack(">H", pdu[2:4])[0]
    return None


def write_valve(host, port, coil, on, unit, timeout=3.0):
    _txn(host, port, mb.build_write_single_coil(coil, on, unit_id=unit), timeout)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5020)
    ap.add_argument("--unit", type=int, default=1)
    ap.add_argument("--valve-coil", type=int, default=5)
    ap.add_argument("--tank-reg", type=int, default=30)
    ap.add_argument("--poll", type=float, default=2.0, help="seconds between polls")
    ap.add_argument("--open", action="store_true", help="issue one legit valve-open, then exit")
    ap.add_argument("--close", action="store_true", help="issue one legit valve-close, then exit")
    args = ap.parse_args(argv)

    try:
        if args.open or args.close:
            write_valve(args.target, args.port, args.valve_coil, args.open, args.unit)
            print(f"[HMI] legitimate valve {'OPEN' if args.open else 'CLOSE'} command sent",
                  flush=True)
            return 0

        print(f"[HMI] polling {args.target}:{args.port} every {args.poll}s (Ctrl+C to stop)",
              flush=True)
        while True:
            valve = read_valve(args.target, args.port, args.valve_coil, args.unit)
            tank = read_tank(args.target, args.port, args.tank_reg, args.unit)
            v = "OPEN" if valve else "closed" if valve is not None else "?"
            t = f"{tank}%" if tank is not None else "?"
            print(f"[HMI] valve={v:<6} tank={t}", flush=True)
            time.sleep(args.poll)
    except KeyboardInterrupt:
        print("\n[HMI] stopped", flush=True)
    except OSError as exc:
        print(f"[HMI] connection error: {exc}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
