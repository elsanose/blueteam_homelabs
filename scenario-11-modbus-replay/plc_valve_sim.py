#!/usr/bin/env python3
"""Simulated Modicon-style Modbus/TCP PLC: a water-transmission valve + tank.

Stands in for the lab M221 so the whole Scenario 11 replay demo runs on one
machine with no OT hardware. It:

  * listens for Modbus/TCP (default 127.0.0.1:5020 — real Modbus is :502),
  * serves reads/writes for a valve coil, a setpoint register and a tank-level
    register,
  * physically "simulates" the process: while the valve coil is ON the tank
    fills, while OFF it drains, with high/low alarms, and
  * appends a structured JSON line for every WRITE it receives (source ip:port,
    unit, function, address, value) to a log the blue-team detector consumes.

The point of the exercise: this PLC has no way to tell a *replayed* valve-open
write from a legitimate one, so it obeys every copy. That is what the detector
(replay_detector.py) has to catch after the fact.

For authorized, isolated ICS/OT training labs only.
"""

from __future__ import annotations

import argparse
import json
import socket
import socketserver
import struct
import sys
import threading
import time
from datetime import datetime, timezone

import modbus_tcp as mb


class ProcessState:
    """Thread-safe valve/tank state with a tiny physics simulation."""

    def __init__(self, valve_coil, setpoint_reg, tank_reg,
                 fill_rate=6.0, drain_rate=3.0,
                 high_alarm=90.0, low_alarm=10.0, start_level=50.0):
        self.valve_coil = valve_coil
        self.setpoint_reg = setpoint_reg
        self.tank_reg = tank_reg
        self.fill_rate = fill_rate
        self.drain_rate = drain_rate
        self.high_alarm = high_alarm
        self.low_alarm = low_alarm

        self._lock = threading.Lock()
        self.coils = {valve_coil: False}
        self.registers = {setpoint_reg: 0, tank_reg: int(start_level)}
        self._level = start_level  # float, exposed to tank_reg as int
        self._last_alarm = None

    def read_coil(self, address):
        with self._lock:
            return self.coils.get(address, False)

    def read_register(self, address):
        with self._lock:
            return self.registers.get(address, 0)

    def write_coil(self, address, value):
        with self._lock:
            self.coils[address] = bool(value)

    def write_register(self, address, value):
        with self._lock:
            self.registers[address] = value & 0xFFFF

    def tick(self, dt):
        """Advance the tank level based on valve state; return alarm changes."""
        with self._lock:
            valve_open = self.coils.get(self.valve_coil, False)
            if valve_open:
                self._level += self.fill_rate * dt
            else:
                self._level -= self.drain_rate * dt
            self._level = max(0.0, min(100.0, self._level))
            self.registers[self.tank_reg] = int(self._level)

            alarm = None
            if self._level >= self.high_alarm:
                alarm = "HIGH"
            elif self._level <= self.low_alarm:
                alarm = "LOW"
            changed = alarm != self._last_alarm
            self._last_alarm = alarm
            return valve_open, self._level, alarm, changed


class WriteLogger:
    """Appends one JSON object per received write; also mirrors to stdout."""

    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()

    def log(self, record):
        line = json.dumps(record)
        with self._lock:
            if self.path:
                with open(self.path, "a") as fh:
                    fh.write(line + "\n")
            print(f"[PLC] write  {record['src_ip']}:{record['src_port']:<5} "
                  f"unit={record['unit']} {record['func_name']} "
                  f"addr={record['address']} value={record['value']}",
                  flush=True)


class ModbusHandler(socketserver.BaseRequestHandler):
    def handle(self):
        state: ProcessState = self.server.state
        logger: WriteLogger = self.server.write_logger
        sock = self.request
        src_ip, src_port = self.client_address[0], self.client_address[1]
        try:
            while True:
                frame = mb.recv_frame(sock)
                if frame is None:
                    break
                tid, unit, pdu = frame
                resp_pdu = self._dispatch(state, logger, unit, pdu,
                                          src_ip, src_port)
                if resp_pdu is not None:
                    sock.sendall(mb.build_mbap(tid, unit, resp_pdu))
        except (ConnectionResetError, BrokenPipeError, mb.ModbusError):
            pass

    def _dispatch(self, state, logger, unit, pdu, src_ip, src_port):
        if not pdu:
            return None
        func = pdu[0]

        if func == mb.READ_COILS and len(pdu) >= 5:
            address, count = struct.unpack(">HH", pdu[1:5])
            bits = [state.read_coil(address + i) for i in range(count)]
            byte_count = (count + 7) // 8
            packed = bytearray(byte_count)
            for i, bit in enumerate(bits):
                if bit:
                    packed[i // 8] |= 1 << (i % 8)
            return struct.pack(">BB", func, byte_count) + bytes(packed)

        if func == mb.READ_HOLDING_REGISTERS and len(pdu) >= 5:
            address, count = struct.unpack(">HH", pdu[1:5])
            regs = [state.read_register(address + i) for i in range(count)]
            return (struct.pack(">BB", func, count * 2)
                    + b"".join(struct.pack(">H", r) for r in regs))

        if func in mb.WRITE_FUNCS:
            decoded = mb.decode_write_pdu(pdu)
            if decoded is None:
                return struct.pack(">BB", func | mb.EXCEPTION_MASK,
                                   mb.EXC_ILLEGAL_DATA_ADDRESS)
            if func == mb.WRITE_SINGLE_COIL:
                state.write_coil(decoded["address"], decoded["value"])
            else:
                state.write_register(decoded["address"], decoded["value"])
            logger.log({
                "ts": datetime.now(timezone.utc).isoformat(),
                "src_ip": src_ip,
                "src_port": src_port,
                "unit": unit,
                "func": decoded["func"],
                "func_name": decoded["func_name"],
                "address": decoded["address"],
                "value": decoded["value"],
            })
            # Echo request back verbatim (Modbus write responses do exactly this).
            return pdu

        return struct.pack(">BB", func | mb.EXCEPTION_MASK, mb.EXC_ILLEGAL_FUNCTION)


class ThreadedModbusServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _process_loop(state: ProcessState, interval: float, stop: threading.Event):
    last = time.monotonic()
    last_print = 0.0
    while not stop.is_set():
        time.sleep(interval)
        now = time.monotonic()
        dt = now - last
        last = now
        valve_open, level, alarm, changed = state.tick(dt)
        # Print a status line periodically, and immediately on alarm change.
        if changed or (now - last_print) >= 2.0:
            last_print = now
            valve = "OPEN " if valve_open else "closed"
            alarm_txt = f"  *** {alarm} ALARM ***" if alarm else ""
            print(f"[PLC] valve={valve} tank_level={level:5.1f}%{alarm_txt}",
                  flush=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5020,
                    help="listen port (default 5020; real Modbus/TCP is 502)")
    ap.add_argument("--valve-coil", type=int, default=5, help="valve-open coil (%%M5)")
    ap.add_argument("--setpoint-reg", type=int, default=40, help="valve setpoint reg (%%MW40)")
    ap.add_argument("--tank-reg", type=int, default=30, help="tank-level feedback reg (%%MW30)")
    ap.add_argument("--log", default="plc_writes.log",
                    help="JSONL file the detector consumes ('' to disable)")
    ap.add_argument("--fill-rate", type=float, default=6.0, help="%%/s while valve open")
    ap.add_argument("--drain-rate", type=float, default=3.0, help="%%/s while valve closed")
    args = ap.parse_args(argv)

    state = ProcessState(args.valve_coil, args.setpoint_reg, args.tank_reg,
                         fill_rate=args.fill_rate, drain_rate=args.drain_rate)
    logger = WriteLogger(args.log or None)

    server = ThreadedModbusServer((args.host, args.port), ModbusHandler)
    server.state = state
    server.write_logger = logger

    stop = threading.Event()
    proc = threading.Thread(target=_process_loop, args=(state, 0.5, stop), daemon=True)
    proc.start()

    print(f"[PLC] Simulated M221 valve/tank on {args.host}:{args.port} "
          f"(valve coil %M{args.valve_coil}, tank reg %MW{args.tank_reg})", flush=True)
    if args.log:
        print(f"[PLC] Writes logged to {args.log}", flush=True)
    print("[PLC] Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[PLC] shutting down", flush=True)
    finally:
        stop.set()
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
