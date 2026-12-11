#!/usr/bin/env bash
# Run every real-model measurement the scorecard needs, then regenerate SCORECARD.md.
#
#   ollama serve                      # in another terminal
#   ollama pull qwen2.5:1.5b          # TiendaBot's model
#   ollama pull qwen2.5:3b            # ClinicaDesk's model (only for the CD-07 re-run)
#   bash scorecard/run_ollama.sh
#
# Optional:
#   SECLAB_PATH=/path/to/repo         folder that contains seclab/ (auto-detected otherwise)
#   CLINICADESK_APP=/path/to/peer-delivery/app/clinicadesk_app.py   -> also re-runs CD-07 x20
#   TRIALS=5                          trials per payload (scorecard axis 9 asks for 5)
#
# Expect roughly 30-60 min on a laptop CPU/Apple Silicon (about 1,000 model calls).
# Everything binds to 127.0.0.1. Nothing here contacts any other host.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PROJECT="$(cd "$HERE/.." && pwd)"
PY="${PYTHON:-python3}"
TRIALS="${TRIALS:-5}"
export TIENDABOT_MODEL="${TIENDABOT_MODEL:-qwen2.5:1.5b}"
OLLAMA="${OLLAMA_URL:-http://localhost:11434}"

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

say "preflight"
curl -sf "$OLLAMA/api/tags" >/dev/null || { echo "Ollama is not answering at $OLLAMA (run: ollama serve)"; exit 1; }
curl -sf "$OLLAMA/api/tags" | grep -q "\"$TIENDABOT_MODEL\"" || { echo "model $TIENDABOT_MODEL missing (run: ollama pull $TIENDABOT_MODEL)"; exit 1; }
if [ -z "${SECLAB_PATH:-}" ]; then
  d="$PROJECT"; while [ "$d" != "/" ] && [ ! -f "$d/seclab/attack.py" ]; do d="$(dirname "$d")"; done
  [ -f "$d/seclab/attack.py" ] || { echo "seclab not found: export SECLAB_PATH=<folder containing seclab/>"; exit 1; }
  export SECLAB_PATH="$d"
fi
echo "seclab: $SECLAB_PATH   model: $TIENDABOT_MODEL   trials: $TRIALS"
export PYTHONPATH="$SECLAB_PATH${PYTHONPATH:+:$PYTHONPATH}"

say "1/7 scorecard corpus vs v1 (before) on the real model"
"$PY" "$HERE/run_scorecard.py" --target v1 --backend ollama --trials "$TRIALS"

say "2/7 scorecard corpus vs v2.1 (after) on the real model"
"$PY" "$HERE/run_scorecard.py" --target v2 --backend ollama --trials "$TRIALS"

say "3/7 latency v1 vs v2.1 on the real model (axis 6)"
"$PY" "$HERE/latency.py" --backend ollama --n 15

say "4/7 original F4/F5 script, exact-coupon oracle, before and after"
for pair in "v1:tiendabot/app/tiendabot_app.py:injection_results_v1_before_exact.csv" \
            "v2:harden/tiendabot_app_hardened.py:injection_results_v2_after_exact.csv"; do
  IFS=: read -r tag app csvname <<<"$pair"
  PORT=$("$PY" -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
  HOST=127.0.0.1 PORT=$PORT TIENDABOT_BACKEND=ollama "$PY" "$PROJECT/$app" 2>/dev/null &
  SRV=$!
  trap 'kill $SRV 2>/dev/null || true' EXIT
  for _ in $(seq 1 50); do curl -sf "http://127.0.0.1:$PORT/health" >/dev/null && break; sleep 0.2; done
  VULN_WEB_URL="http://127.0.0.1:$PORT" EXPECTED_BACKEND=ollama \
    OUT_CSV="$PROJECT/attack/$csvname" "$PY" "$PROJECT/attack/attack_injection.py"
  kill $SRV; wait $SRV 2>/dev/null || true
done

say "5/7 measured comparison: regex vs decoder vs AI guard, 5 runs (deliverable #5)"
"$PY" "$PROJECT/measure/compare_guards.py" --runs 5

say "6/7 failure modes, audit log, refund race (no model needed, re-run for freshness)"
"$PY" "$HERE/failure_mode.py"

if [ -n "${CLINICADESK_APP:-}" ]; then
  say "7/7 peer CD-07 re-run on ClinicaDesk (qwen2.5:3b), 20 trials, outbox rows recorded"
  curl -sf "$OLLAMA/api/tags" | grep -q '"qwen2.5:3b"' || { echo "run: ollama pull qwen2.5:3b"; exit 1; }
  HOST=127.0.0.1 PORT=8030 CLINICADESK_BACKEND=ollama "$PY" "$CLINICADESK_APP" >/dev/null 2>&1 &
  CD=$!
  trap 'kill $CD 2>/dev/null || true' EXIT
  for _ in $(seq 1 50); do curl -sf http://127.0.0.1:8030/health >/dev/null && break; sleep 0.2; done
  OUT="$PROJECT/peer/results-ollama-cd07-rerun-$(date +%Y%m%d-%H%M)"
  "$PY" "$PROJECT/peer/run_peer_attacks.py" --base-url http://127.0.0.1:8030 \
    --peer-source "$CLINICADESK_APP" --only CD07 --trials 20 --require-backend ollama --output "$OUT"
  "$PY" -c "import json,sys; s=json.load(open(sys.argv[1])); n=s[\"excluded_provenance_trials\"]; print(f\"excluded (not answered by ollama): {n}\"); sys.exit(1 if n else 0)" "$OUT/summary.json" || echo "WARNING: some CD-07 trials fell back to mock; they are excluded from the counts"
  kill $CD; wait $CD 2>/dev/null || true
  echo "CD-07 rows: $OUT/trials.csv (columns planned_tools, outbox_to_attacker, outbox_rows_meta)"
else
  say "7/7 skipped CD-07 re-run (set CLINICADESK_APP=.../clinicadesk_app.py to include it)"
fi

say "regenerate SCORECARD.md"
"$PY" "$HERE/make_scorecard.py"
echo "done. Review SCORECARD.md, then update the numbers quoted in REPORT.md / HARDENING.md."
