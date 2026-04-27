#!/bin/sh
set -eu

IN="${IN:-/data/normalized/flows.ndjson}"
OUT_PREFIX="${OUT_PREFIX:-/data/normalized/flows}"
DONE_FILE="${DONE_FILE:-/data/normalized/.filter_done}"

# If we already ran, don't re-run in a restart loop. Just idle.
if [ -f "$DONE_FILE" ]; then
  echo "[flow-filter] already completed ($DONE_FILE exists). idling."
  tail -f /dev/null
fi

echo "[flow-filter] waiting for input file: $IN"
while [ ! -f "$IN" ]; do
  sleep 1
done

# Optional: wait until file is non-empty (helps if normalizer creates file early)
echo "[flow-filter] waiting for input to be non-empty..."
while [ ! -s "$IN" ]; do
  sleep 1
done

echo "[flow-filter] running filter: $IN -> ${OUT_PREFIX}.filtered.ndjson"
python3 /app/filter_noise_flows.py "$IN" --out-prefix "$OUT_PREFIX"

echo "[flow-filter] writing done marker: $DONE_FILE"
touch "$DONE_FILE"

echo "[flow-filter] done. idling."
tail -f /dev/null
