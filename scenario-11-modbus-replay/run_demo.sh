#!/usr/bin/env bash
#
# Scenario 11 -- self-contained Modbus/TCP replay demo (loopback only).
#
# Brings up the simulated PLC + blue-team detector, sends one LEGITIMATE
# valve-open (the traffic an attacker would capture), then runs the scheduled
# replay attack. Watch the detector fire R1/R2/R3 while the tank oscillates.
#
# No hardware, no root, no external packages. Ctrl+C or wait for it to finish.
# For authorized, isolated ICS/OT training labs only.

set -euo pipefail
cd "$(dirname "$0")"

HOST=127.0.0.1
PORT=5020
LOG=plc_writes.log
PY=${PYTHON:-python3}

REPLAYS=${REPLAYS:-8}      # number of replayed valve-opens
INTERVAL=${INTERVAL:-2}    # seconds between replays

pids=()
cleanup() {
  echo
  echo "[demo] cleaning up..."
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

rm -f "$LOG"

echo "[demo] starting simulated PLC..."
$PY plc_valve_sim.py --host "$HOST" --port "$PORT" --log "$LOG" &
pids+=($!)
sleep 1

echo "[demo] starting blue-team detector..."
$PY replay_detector.py --log "$LOG" --hmi-ip "$HOST" --valve-coil 5 --count 3 --window 10 &
pids+=($!)
sleep 1

echo "[demo] HMI issues ONE legitimate valve-open (this is what gets captured)..."
$PY hmi_client.py --target "$HOST" --port "$PORT" --open
sleep 2

echo "[demo] === launching scheduled REPLAY attack (${REPLAYS}x every ${INTERVAL}s) ==="
$PY replay_attack.py --target "$HOST" --port "$PORT" \
    --func coil --address 5 --value on \
    --interval "$INTERVAL" --count "$REPLAYS"

echo
echo "[demo] replay finished. Note the R1/R2/R3 detector alerts above."
echo "[demo] draining a moment so you can see the tank recover..."
sleep 4
echo "[demo] done."
