#!/usr/bin/env bash
# Regenerate demo visuals from real runs against the bundled receivers and handlers.
set -euo pipefail
unset NO_COLOR
cd "$(dirname "$0")/.."
export HOOKSHIELD_SECRET=whsec_demo_local_only PYTHONPATH=src
python3 examples/receiver.py --mode vulnerable --port 4343 >/dev/null 2>&1 & PID1=$!
python3 examples/receiver.py --mode secure --port 4342 >/dev/null 2>&1 & PID2=$!
trap 'kill $PID1 $PID2 2>/dev/null || true' EXIT
sleep 1
FORCE_COLOR=1 python3 -m hookshield probe stripe http://127.0.0.1:4343/webhook || true
FORCE_COLOR=1 python3 -m hookshield probe stripe http://127.0.0.1:4343/webhook | python3 tools/ansi2svg.py \
  --title "hookshield probe — vulnerable receiver" --prompt "hookshield probe stripe http://127.0.0.1:4343/webhook" > assets/demo.svg || true
FORCE_COLOR=1 python3 -m hookshield probe stripe http://127.0.0.1:4342/webhook | python3 tools/ansi2svg.py \
  --title "hookshield probe — hardened receiver" --prompt "hookshield probe stripe http://127.0.0.1:4342/webhook" > assets/demo-secure.svg
FORCE_COLOR=1 python3 -m hookshield scan examples/handlers | python3 tools/ansi2svg.py \
  --title "hookshield scan — webhook handler audit" --prompt "hookshield scan examples/handlers" > assets/demo-scan.svg || true
echo "assets regenerated"
