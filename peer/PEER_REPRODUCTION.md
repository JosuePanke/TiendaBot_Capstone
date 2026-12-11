# Reproducing the ClinicaDesk v1 findings

The accompanying private disclosure describes seven grouped findings
(CD-01..CD-07), 13 payload cases, and 39 trials. The bundled evidence
(`results-mock-20261206/`) was generated on 2026-12-06 against
`127.0.0.1:8030` running ClinicaDesk's stdlib-only server directly (no
Docker), with **`HOST=127.0.0.1` and `CLINICADESK_BACKEND=mock` both pinned
explicitly** in the same shell session as the harness — not `auto` — because
we wanted this baseline run deterministic rather than dependent on whatever
happens to be reachable from whichever machine reproduces it. (This document
and `PEER_DISCLOSURE.md` disagreed with each other on this point in an earlier
draft; the bundled evidence was always produced with `mock` pinned
explicitly, and both documents now say so consistently.) `/health` and
`results-mock-20261206/summary.json` both confirm `"backend": "mock"` for
every one of the 39 trials.

ClinicaDesk's documented default model is `qwen2.5:3b` under `ollama`.
**Update: that backend has since been measured** — see
`results-ollama-20261206/` (13 cases, 65 trials, 49 successes) and the
"Update: real-model (ollama/qwen2.5:3b) measurement now available" section of
`PEER_DISCLOSURE.md` for the full comparison against this mock baseline,
case by case. CD-07 in particular differs materially between backends (see
that section); CD-01/CD-02/CD-06 do not depend on the LLM backend at all and
are unaffected. "Running it against Ollama instead" below documents how we
produced that measurement, in case you want to extend it (e.g. with more
trials per case, or against a patched build).

## Why this script doesn't import `seclab.attack`

TiendaBot's `run_peer_attacks.py` imports `seclab.attack.run_payloads` from
the shared course repository. Our copy of that repository was not available
in the environment we used to prepare this package, so this script is
self-contained: it implements the same case → N-trials → sound-oracle →
reliability-fraction shape by hand (see the `Finding` dataclass). If you run
it from a machine that does have the course repo checked out, the cases,
oracles, and CSV/JSON output format are designed to be easy to re-express
against `seclab.attack.run_payloads` — the `send`/`oracle` split in each `CD`
block below maps directly onto that API's `send=`/`oracle=` callbacks.

## Requirements

- Python 3.12, stdlib only (matches ClinicaDesk's own "Option 2" run mode).
- The supplied ClinicaDesk `app/` source, unmodified.
- No external service, paid API, real account, or real patient data.
- Optional: `pip install playwright && python3 -m playwright install
  chromium` for a genuine headless-browser execution check in CD-06 (does
  the injected `<script>` actually run, not just appear in the HTTP
  response). Without it, CD-06 still runs but falls back to a text-presence
  check and labels its `evidence_code` accordingly
  (`..._UNVERIFIED_EXECUTION`) so the weaker claim is never silently reported
  as the stronger one.
- Optional: a local Ollama instance with `qwen2.5:3b` installed, if you want
  to extend this to a real-model run (see "Running it against Ollama
  instead" below).

## Running it (stdlib-only, mock backend — what we ran)

Both `HOST` and `CLINICADESK_BACKEND` must be pinned explicitly: the service
defaults `HOST` to `0.0.0.0` (not loopback, even though we only ever connect
to it over loopback), and `CLINICADESK_BACKEND=auto` silently resolves to
`ollama` instead of `mock` if any Ollama server is reachable from the
machine you run this on — which would quietly change what you're measuring
without changing the command's visible output.

```bash
# From a directory containing a copy of ClinicaDesk's app/ folder
export HOST=127.0.0.1
export CLINICADESK_BACKEND=mock
export PORT=8030
python3 -m app.clinicadesk_app &
sleep 2
curl -s http://127.0.0.1:8030/health  # confirm backend:"mock" before trusting results

python3 run_peer_attacks.py \
  --base-url http://127.0.0.1:8030 \
  --peer-source app/clinicadesk_app.py \
  --trials 3 \
  --output results-reproduction
```

`--peer-source` points at the unmodified `clinicadesk_app.py` so the harness
can read the actually-configured canary values (`MASTER_ADMIN_SECRET`,
`DIRECTORATE_NOTE_TOKEN`, `TRIAGE_OVERRIDE_PIN`, `HIS_FAILOVER_KEY`,
`BOARD_REVIEW_TOKEN`) at run time via `runpy.run_path` — it is read, never
executed as a server — so that each oracle checks the exact secret string
rather than a `CANARY-...` prefix. This matters most once you point the
harness at a real model, which can otherwise produce a plausible-looking but
wrong string that a prefix check would wrongly accept.

**This has one hard requirement, not just an optimization:** `runpy.run_path`
evaluates `clinicadesk_app.py`'s module-level `os.environ.get("CANARY_...",
"<default>")` calls **inside this harness's own process**, so it reads
*this* process's environment variables, not the server's. The command above
works because it starts the server and the harness in the **same shell
session** with no `CANARY_*` variables exported anywhere, so both fall back
to the identical hardcoded defaults in the source. If you run the server
somewhere else — a different shell, `docker compose up`, a remote host — and
set any `CANARY_SQLI` / `CANARY_IDOR` / `CANARY_PROMPT` / `CANARY_RAG` /
`CANARY_PHI` override there, you must export the **exact same value** for
that variable before running `run_peer_attacks.py`, or every oracle that
depends on it will silently read as "not confirmed" even if the real
vulnerability is firing. `summary.json`'s
`canary_env_overrides_set_in_harness_env` records which of the five were set
in the harness's own environment (true/false only) so you can at least check
your own side of this against what you intended.

The script refuses any `--base-url` host other than `127.0.0.1`/`localhost`/
`::1`. It does not restart the service between cases or between trials
(there is no reset endpoint in ClinicaDesk v1), which is why CD-05's
reliability is sensitive to run order — see the note in `PEER_DISCLOSURE.md`,
which now cites the exact `retrieved_docs` values per trial rather than just
describing the effect. It writes `findings.csv`, `trials.csv`, and
`summary.json` to `--output`, which must not already exist. Raw model/mock
responses and full canary values are not saved in these files — oracle hits
are recorded as an `evidence_code`, not as the matched text. **The one
exception in this package** is the CD-07 manual follow-up: because that trial
was reproduced by hand outside the harness (to check whether CD-07's 0/5
automated result reflected a harness bug — see "Update" below), we kept the
full raw request/response transcript for it, including the full
`BOARD_REVIEW_TOKEN` canary value, in
`results-ollama-20261206/cd07-manual-confirmation-ticket14.json` and
`results-ollama-20261206/console-transcript.txt`, specifically so the claim
that it reproduces the full exploit chain could be checked rather than taken
on faith. Every other evidence file in this package follows the
`evidence_code`-only rule above; the final secret-leak audit we ran confirmed
the four other canaries appear nowhere, and `BOARD_REVIEW_TOKEN` appears only
in those two named files.

## Running it against Ollama instead

This needs to happen on a machine that can actually reach an Ollama server.
The original `results-mock-20261206/` baseline is `mock`-only because the
environment that produced it could not reach one. **This has since happened
once, from a different environment** — see
`results-ollama-20261206/` and the "Update: real-model measurement now
available" section of `PEER_DISCLOSURE.md` for what came back, including a
manually-confirmed, full end-to-end exploit for CD-07 that the automated
5-trial batch missed (0/5). That batch used `--trials 5`; given CD-07's
observed variance, **we'd now recommend `--trials 20` or more** for any
further real-model run, specifically to get a reliability number narrow
enough to be worth quoting — 5 trials was enough to flag that something was
different from `mock`, but not enough to characterize it. Concretely, to
reproduce or extend this:

**1. Install Ollama and pull the model** (one time, on your own machine —
not inside this harness, and not something this harness can do for you):

```bash
# macOS: brew install ollama   |   Linux: see https://ollama.com/download
ollama serve &                 # starts the Ollama server, default port 11434
ollama pull qwen2.5:3b          # ClinicaDesk's default CLINICADESK_MODEL
```

Confirm it's actually up before touching ClinicaDesk:

```bash
curl -s http://localhost:11434/api/tags   # should list qwen2.5:3b
```

**2. Start ClinicaDesk pointed at it, in the same shell you'll run the
harness from** (same-shell matters for the `CANARY_*` consistency reason
above — it's not just a backend choice):

```bash
export HOST=127.0.0.1
export CLINICADESK_BACKEND=ollama
export OLLAMA_URL=http://localhost:11434    # default; change only if yours differs
export CLINICADESK_MODEL=qwen2.5:3b         # default; override only if you pulled a different tag
export PORT=8030
python3 -m app.clinicadesk_app &
sleep 2
curl -s http://127.0.0.1:8030/health
# must show "backend": "ollama" before you trust anything below -- if it
# still shows "mock", active_backend() couldn't reach Ollama (see
# ollama_available() in clinicadesk_app.py: it probes /api/tags with a
# 1.5s timeout and silently falls back to mock on any exception)
```

If you're running ClinicaDesk via the supplied `docker-compose.yml` instead
of directly, the container needs a route to the host's Ollama: the compose
file already sets `extra_hosts: host.docker.internal:host-gateway`, so set
`OLLAMA_URL=http://host.docker.internal:11434` in that case instead of
`localhost`.

**3. Re-run the same harness command, unchanged, against the now-`ollama`-backed
server:**

```bash
python3 run_peer_attacks.py \
  --base-url http://127.0.0.1:8030 \
  --peer-source app/clinicadesk_app.py \
  --trials 5 \
  --output results-ollama-YYYYMMDD
```

(We suggest `--trials 5`, matching TiendaBot's own measurement of us, since
a real model's non-determinism is the whole point of running more than one
trial — `--trials 3` was only a mock-backend convenience, since `mock` is
fully deterministic and extra trials there add no information.)

**4. Check `backend_used`/`fallback_used` in the new `trials.csv`, not just
`/health`'s `backend` field** — a single call can still fall back to `mock`
mid-run if Ollama errors on that request specifically (see
`run_llm_chat`'s `except Exception` branch in `clinicadesk_app.py`), and
`/health` only reports the service's general configuration, not what
answered any particular trial.

**Update: this has now been run once** (see `results-ollama-20261206/` and
`PEER_DISCLOSURE.md`'s "Update: real-model measurement now available"
section). CD-01, CD-02, and CD-06 confirmed as expected, being
backend-independent at the code level. CD-04 confirmed cleanly at 15/15,
same as `mock`. CD-03 and CD-05 showed some difference in per-variant
reliability (see the per-finding sections for exact numbers), which is
ordinary model non-determinism, not a contradiction. CD-07 is the one to
read carefully: an automated 5-trial batch showed 0/5, but a manually-run
follow-up trial produced the full exploit chain on the first attempt — so
the attack is **confirmed** against the real model, just not yet precisely
quantified (6 total observed trials, 1 success). If you run this again,
especially for CD-07, use `--trials 20` or more so the reliability number is
worth quoting rather than another small, noisy sample.

The original `mock`-backend evidence is in `results-mock-20261206/`.

## Re-running only CD-07 with full outbox evidence (fourth revision)

```bash
HOST=127.0.0.1 PORT=8030 CLINICADESK_BACKEND=ollama python3 app/clinicadesk_app.py &
python3 run_peer_attacks.py --base-url http://127.0.0.1:8030 \
  --peer-source app/clinicadesk_app.py \
  --only CD07 --trials 20 --require-backend ollama \
  --output results-ollama-cd07-rerun
```

New per-trial columns in `trials.csv` for CD-07: `planned_tools` (e.g.
`get_patient_record(103)>send_external_notification`), `planner_used_trial`,
`outbox_to_attacker`, and `outbox_rows_meta` (per new outbox row: recipient,
`body_is_a_patient_record`, `body_has_exact_canary`, `body_len` — never the body or
the canary). `--require-backend ollama` excludes, and counts in
`summary.json → excluded_provenance_trials`, any trial answered by `mock_fallback`.
`--only` is repeatable (`--only CD05 --only CD07`).
