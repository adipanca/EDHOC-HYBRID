#!/usr/bin/env bash
# ============================================================================
# measure_interop.sh - Interoperability + latency with a REAL EDHOC stack.
#
# Drives the Fraunhofer AISEC uoscore-uedhoc reference implementation
# (RFC 9528 EDHOC, method 1 / cipher suite 2, P-256) shipped under
# third_party/uoscore-uedhoc/samples/linux_edhoc. The responder is a CoAP/UDP
# server; the initiator performs one handshake and exits 0 on success
# (it derives the OSCORE master secret).
#
# This establishes that the test host interoperates with a standards-compliant
# EDHOC implementation, and measures real end-to-end handshake latency under
# the same emulated network conditions used for the custom harness.
#
# IMPORTANT: the reference sample carries EDHOC over *plain* CoAP/UDP with no
# message retransmission, so a single dropped datagram makes the handshake
# stall. Each run is therefore bounded by a timeout and counted as a failure
# if it does not complete -- this is itself a measured result.
#
# Output: results/benchmark_interop_edhoc.csv
#   columns: condition,delay_ms,rtt_ms,loss_pct,runs,successes,
#            fail_rate_pct,mean_latency_ms,min_ms,max_ms
#
# Requirements: root for tc netem (sweeps the matrix); without root only the
# baseline condition is measured. Build deps are git submodules under
# third_party/uoscore-uedhoc/externals (auto-initialised on first build).
# ============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SAMPLE="$ROOT/third_party/uoscore-uedhoc/samples/linux_edhoc"
RESP_BIN="$SAMPLE/responder/build/responder"
INIT_BIN="$SAMPLE/initiator/build/initiator"
OUT="$ROOT/results/benchmark_interop_edhoc.csv"
IFACE="${IFACE:-lo}"
RUNS="${RUNS:-30}"
RUN_TIMEOUT="${RUN_TIMEOUT:-5}"   # seconds per handshake before giving up
RESP_LOG="$(mktemp /tmp/uedhoc_resp.XXXXXX.log)"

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

# ---- build (best effort) ---------------------------------------------------
build_real_edhoc() {
  echo "==> building real EDHOC reference (uoscore-uedhoc)"
  ( cd "$ROOT/third_party/uoscore-uedhoc" && \
    git submodule update --init externals/cantcoap externals/compact25519 \
        externals/mbedtls externals/tinycrypt externals/zcbor >/dev/null 2>&1 )
  ( cd "$SAMPLE/responder" && make >/tmp/uedhoc_build_resp.log 2>&1 ) || {
      echo "error: responder build failed (see /tmp/uedhoc_build_resp.log)" >&2; return 1; }
  ( cd "$SAMPLE/initiator" && make >/tmp/uedhoc_build_init.log 2>&1 ) || {
      echo "error: initiator build failed (see /tmp/uedhoc_build_init.log)" >&2; return 1; }
}
if [[ ! -x "$RESP_BIN" || ! -x "$INIT_BIN" ]]; then
  build_real_edhoc || exit 1
fi

# ---- netem helpers ---------------------------------------------------------
HAVE_ROOT=0; [[ $EUID -eq 0 ]] && HAVE_ROOT=1
cleanup_netem() { [[ $HAVE_ROOT -eq 1 ]] && tc qdisc del dev "$IFACE" root 2>/dev/null || true; }
apply_netem() {
  local delay="$1" loss="$2"
  [[ $HAVE_ROOT -eq 1 ]] || return 0
  cleanup_netem
  [[ "$delay" == "0" && "$loss" == "0" ]] && return 0
  local spec=""
  [[ "$delay" != "0" ]] && spec+=" delay ${delay}ms"
  [[ "$loss"  != "0" ]] && spec+=" loss ${loss}%"
  # shellcheck disable=SC2086
  tc qdisc add dev "$IFACE" root netem $spec
}
cleanup() { pkill -f "$RESP_BIN" 2>/dev/null || true; cleanup_netem; }
trap cleanup EXIT

if [[ $HAVE_ROOT -eq 0 ]]; then
  echo "warning: not root -> measuring baseline only (no tc netem)." >&2
  CONDITIONS=("baseline;0;0")
fi

# ---- run -------------------------------------------------------------------
mkdir -p "$ROOT/results"
echo "condition,delay_ms,rtt_ms,loss_pct,runs,successes,fail_rate_pct,mean_latency_ms,min_ms,max_ms" > "$OUT"

for entry in "${CONDITIONS[@]}"; do
  IFS=';' read -r label delay loss <<< "$entry"
  rtt=$(( delay * 2 ))
  echo "==> condition: $label (delay=${delay}ms rtt~${rtt}ms loss=${loss}%)"
  apply_netem "$delay" "$loss"

  pkill -f "$RESP_BIN" 2>/dev/null || true
  sleep 0.3
  "$RESP_BIN" >"$RESP_LOG" 2>&1 &
  sleep 0.6

  succ=0; sum=0; mn=""; mx=""
  for ((i=0; i<RUNS; i++)); do
    t0=$(date +%s.%N)
    if timeout "$RUN_TIMEOUT" "$INIT_BIN" >/dev/null 2>&1; then
      t1=$(date +%s.%N)
      ms=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f",(b-a)*1000}')
      succ=$((succ+1))
      sum=$(awk -v s="$sum" -v m="$ms" 'BEGIN{printf "%.3f",s+m}')
      [[ -z "$mn" ]] && mn="$ms" || mn=$(awk -v a="$mn" -v b="$ms" 'BEGIN{print (b<a)?b:a}')
      [[ -z "$mx" ]] && mx="$ms" || mx=$(awk -v a="$mx" -v b="$ms" 'BEGIN{print (b>a)?b:a}')
    fi
    # responder handles one client then loops; ensure it is still up
    kill -0 %1 2>/dev/null || { "$RESP_BIN" >"$RESP_LOG" 2>&1 & sleep 0.3; }
  done
  pkill -f "$RESP_BIN" 2>/dev/null || true

  fails=$((RUNS-succ))
  failrate=$(awk -v f="$fails" -v r="$RUNS" 'BEGIN{printf "%.1f",(r>0)?100.0*f/r:0}')
  mean=$(awk -v s="$sum" -v n="$succ" 'BEGIN{printf "%.3f",(n>0)?s/n:0}')
  [[ -z "$mn" ]] && mn=0; [[ -z "$mx" ]] && mx=0
  echo "    runs=$RUNS ok=$succ fail=${failrate}% mean=${mean}ms"
  echo "$label,$delay,$rtt,$loss,$RUNS,$succ,$failrate,$mean,$mn,$mx" >> "$OUT"
done

cleanup_netem
echo "done -> $OUT"
