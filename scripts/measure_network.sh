#!/usr/bin/env bash
# ============================================================================
# measure_network.sh - End-to-end latency & packet-loss measurement.
#
# Sweeps a matrix of emulated network conditions (added one-way delay + random
# packet loss) on the loopback interface using `tc netem`, runs the EDHOC P2P
# benchmark under each condition, and records the resulting per-variant full-
# handshake completion time.
#
# Because both directions of a loopback flow traverse the `lo` egress qdisc,
# the emulated round-trip time (RTT) is approximately 2 x DELAY_MS.
#
# Output: results/benchmark_lossy_network.csv
#   columns: condition,delay_ms,rtt_ms,loss_pct,variant,role,
#            total_us,processing_us,txrx_us,iters
#
# Requirements: root privileges (tc netem). Run with: sudo ./scripts/measure_network.sh
# ============================================================================
set -euo pipefail

# ---- configuration ---------------------------------------------------------
IFACE="${IFACE:-lo}"
PORT="${PORT:-19601}"
ITERS="${ITERS:-30}"
WARMUP="${WARMUP:-5}"
HOST="127.0.0.1"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/results/benchmark_lossy_network.csv"
INIT_CSV="$ROOT/results/benchmark_fullhandshake_processing_p2p_initiator.csv"
RESP_CSV="$ROOT/results/benchmark_fullhandshake_processing_p2p_responder.csv"

# condition matrix: "label;delay_ms;loss_pct"
CONDITIONS=(
  "baseline;0;0"
  "delay_5ms;5;0"
  "delay_25ms;25;0"
  "delay_50ms;50;0"
  "delay_100ms;100;0"
  "loss_1pct;10;1"
  "loss_5pct;10;5"
  "loss_10pct;10;10"
  "loss_20pct;10;20"
  "lossy_wan;50;5"
)

# ---- preconditions ---------------------------------------------------------
if [[ $EUID -ne 0 ]]; then
  echo "error: must run as root (tc netem). Use: sudo $0" >&2
  exit 1
fi
if [[ ! -x "$ROOT/build/p2p_responder" || ! -x "$ROOT/build/p2p_initiator" ]]; then
  echo "error: build the harness first (make)" >&2
  exit 1
fi

cleanup_netem() { tc qdisc del dev "$IFACE" root 2>/dev/null || true; }
trap cleanup_netem EXIT
cleanup_netem   # start from a clean qdisc

apply_netem() {
  local delay="$1" loss="$2"
  cleanup_netem
  if [[ "$delay" == "0" && "$loss" == "0" ]]; then
    return 0   # pristine loopback
  fi
  local spec=""
  [[ "$delay" != "0" ]] && spec+=" delay ${delay}ms"
  [[ "$loss"  != "0" ]] && spec+=" loss ${loss}%"
  # shellcheck disable=SC2086
  tc qdisc add dev "$IFACE" root netem $spec
}

# extract "variant,role,total_us,processing_us,txrx_us" rows from a processing CSV
emit_rows() {
  local csv="$1" cond="$2" delay="$3" rtt="$4" loss="$5"
  # processing CSV: type,role,processing_us,txrx_us,precomputation_us,overhead_us,total_us
  tail -n +2 "$csv" | while IFS=',' read -r type role proc txrx pre ovh total; do
    [[ -z "$type" ]] && continue
    echo "$cond,$delay,$rtt,$loss,$type,$role,$total,$proc,$txrx,$ITERS" >> "$OUT"
  done
}

# ---- run -------------------------------------------------------------------
mkdir -p "$ROOT/results"
echo "condition,delay_ms,rtt_ms,loss_pct,variant,role,total_us,processing_us,txrx_us,iters" > "$OUT"

for entry in "${CONDITIONS[@]}"; do
  IFS=';' read -r label delay loss <<< "$entry"
  rtt=$(( delay * 2 ))
  echo "==> condition: $label (delay=${delay}ms rtt~${rtt}ms loss=${loss}%)"
  apply_netem "$delay" "$loss"

  # start responder, wait for it to listen, then run initiator
  "$ROOT/build/p2p_responder" "$PORT" >/tmp/edhoc_resp.log 2>&1 &
  resp_pid=$!
  sleep 0.5
  if ! "$ROOT/build/p2p_initiator" "$HOST" "$PORT" "$ITERS" "$WARMUP" \
        >/tmp/edhoc_init.log 2>&1; then
    echo "   initiator failed under $label; see /tmp/edhoc_init.log" >&2
  fi
  wait "$resp_pid" 2>/dev/null || true

  emit_rows "$INIT_CSV" "$label" "$delay" "$rtt" "$loss"
  emit_rows "$RESP_CSV" "$label" "$delay" "$rtt" "$loss"
done

cleanup_netem
echo "done -> $OUT"
