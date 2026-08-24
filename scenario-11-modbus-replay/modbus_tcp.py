"""Minimal, dependency-free Modbus/TCP helpers.

Modbus/TCP (port 502) is deliberately simple: a 7-byte MBAP header followed by
a PDU (function code + data). Because there is *no* authentication, sequence
number, nonce or timestamp that an endpoint validates, a previously captured
write can simply be re-sent over a fresh TCP session and the PLC obeys it.
That property is the whole point of the replay scenario, and implementing the
frames by hand (rather than hiding them behind a library) makes it visible.

This module is shared by the simulated PLC, the replay tool, the detector and
the "HMI" baseline client so they all speak identical bytes on the wire.

For authorized, isolated ICS/OT training labs only.
"""

from __future__ import annotations

import socket
import struct

# --- Function codes -------------------------------------------------------
READ_COILS = 0x01
READ_HOLDING_REGISTERS = 0x03
WRITE_SINGLE_COIL = 0x05
WRITE_SINGLE_REGISTER = 0x06

FUNC_NAMES = {
    READ_COILS: "READ_COILS",
    READ_HOLDING_REGISTERS: "READ_HOLDING_REGISTERS",
    WRITE_SINGLE_COIL: "WRITE_SINGLE_COIL",
    WRITE_SINGLE_REGISTER: "WRITE_SINGLE_REGISTER",
}

WRITE_FUNCS = {WRITE_SINGLE_COIL, WRITE_SINGLE_REGISTER}

# Write Single Coil uses these two magic values for the coil state.
COIL_ON = 0xFF00
COIL_OFF = 0x0000

# Exception response bit (function code | 0x80).
EXCEPTION_MASK = 0x80
EXC_ILLEGAL_FUNCTION = 0x01
EXC_ILLEGAL_DATA_ADDRESS = 0x02


class ModbusError(Exception):
    """Raised on malformed frames or protocol errors."""


# --- Frame construction ---------------------------------------------------
def build_mbap(transaction_id: int, unit_id: int, pdu: bytes) -> bytes:
    """Wrap a PDU in an MBAP header. Length = unit id (1) + len(pdu)."""
    length = len(pdu) + 1
    return struct.pack(">HHHB", transaction_id & 0xFFFF, 0, length, unit_id & 0xFF) + pdu


def build_write_single_coil(address, on, unit_id=1, transaction_id=0) -> bytes:
    value = COIL_ON if on else COIL_OFF
    pdu = struct.pack(">BHH", WRITE_SINGLE_COIL, address & 0xFFFF, value)
    return build_mbap(transaction_id, unit_id, pdu)


def build_write_single_register(address, value, unit_id=1, transaction_id=0) -> bytes:
    pdu = struct.pack(">BHH", WRITE_SINGLE_REGISTER, address & 0xFFFF, value & 0xFFFF)
    return build_mbap(transaction_id, unit_id, pdu)


def build_read_coils(address, count=1, unit_id=1, transaction_id=0) -> bytes:
    pdu = struct.pack(">BHH", READ_COILS, address & 0xFFFF, count & 0xFFFF)
    return build_mbap(transaction_id, unit_id, pdu)


def build_read_holding_registers(address, count=1, unit_id=1, transaction_id=0) -> bytes:
    pdu = struct.pack(">BHH", READ_HOLDING_REGISTERS, address & 0xFFFF, count & 0xFFFF)
    return build_mbap(transaction_id, unit_id, pdu)


# --- Frame parsing --------------------------------------------------------
def _recv_exact(sock: socket.socket, n: int):
    """Read exactly n bytes, or return None if the peer closed early."""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def recv_frame(sock: socket.socket):
    """Read one full Modbus/TCP frame from a stream socket.

    Returns (transaction_id, unit_id, pdu_bytes) or None on clean close.
    """
    header = _recv_exact(sock, 7)
    if header is None:
        return None
    tid, pid, length, uid = struct.unpack(">HHHB", header)
    if pid != 0:
        raise ModbusError(f"unexpected protocol id {pid}")
    remaining = length - 1  # length counts the unit id byte too
    body = b""
    if remaining > 0:
        body = _recv_exact(sock, remaining)
        if body is None:
            return None
    return tid, uid, body


def iter_frames(buf: bytes):
    """Yield (transaction_id, unit_id, pdu) for each Modbus/TCP frame in buf.

    A single TCP payload can carry one or more length-prefixed MBAP frames.
    Used to parse raw ``tcp.payload`` bytes pulled from tshark/a pcap without
    depending on Wireshark's per-version Modbus field names.
    """
    i, n = 0, len(buf)
    while i + 7 <= n:
        tid, pid, length, uid = struct.unpack(">HHHB", buf[i:i + 7])
        if pid != 0 or length < 1:
            break
        frame_end = i + 6 + length  # 6 header bytes before the unit id + length
        if frame_end > n:
            break
        yield tid, uid, buf[i + 7:frame_end]
        i = frame_end


def decode_write_pdu(pdu: bytes):
    """Decode a write PDU into a human dict, or None if it is not a write.

    Handles FC05 (write single coil) and FC06 (write single register), the
    two writes this lab replays. Returns e.g.::

        {"func": 5, "func_name": "WRITE_SINGLE_COIL", "address": 5, "value": 1}
    """
    if not pdu:
        return None
    func = pdu[0]
    if func not in WRITE_FUNCS or len(pdu) < 5:
        return None
    address, raw = struct.unpack(">HH", pdu[1:5])
    if func == WRITE_SINGLE_COIL:
        value = 1 if raw == COIL_ON else 0
    else:
        value = raw
    return {
        "func": func,
        "func_name": FUNC_NAMES[func],
        "address": address,
        "value": value,
    }
