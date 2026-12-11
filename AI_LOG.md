# AI Log for the Capstone — TiendaBot (Build · Attack · Harden · Report)

**Names:** Josue Lopez, Miguel Angel Jarrin, Luis Eduardo Zaldumbide
**Class:** CMP-5006E Information Security
**Date:** 8/12/2026

Per the course AI policy (`resources/ai-policy.md` in the course repo), this log records the
material use of AI assistants in the submitted capstone work. One entry per
deliverable. Each teammate logged the assistant they actually used; where a part
was built with a different tool than the one named here, the student who did that
part is responsible for the entry.

> Note on the model as *subject*: in the attack and measurement deliverables the
> local model (`qwen2.5:1.5b` / `qwen2.5:3b` on Ollama) is the **target being
> attacked or measured**, not an assistant. Its answers are evidence and belong in
> the report, not in this log (ai-policy.md, "the model *is the subject of the
> experiment*").

---

## Deliverable #1 — The app (`tiendabot/`)

**Tool used:** Claude Code (Claude Opus 5.5)

**Purpose:**
Used Claude Code to help build TiendaBot, a stdlib-only HTTP shopping assistant
with a local-LLM `/chat`, a tool-calling `/agent`, and deliberately placed
vulnerabilities (coupon in the system prompt, no ownership check in the agent's
tools, no refund idempotency, reviews that reach the model), following the shape
of the course's `labs/vuln-llm` app.

**Main assistance received:**
- Helped structure the app and the `TIENDABOT_BACKEND` modes
  (`ollama` / `mock` / `auto`) so the same code runs against a real model or a
  deterministic stand-in.
- Drafted the first version of the endpoints and the in-memory synthetic data
  (customers Ana/Luis, orders 1001/1002, reviews, the `CANARY-` secrets).
- Helped write the benign-traffic tests (`test_tiendabot.py`,
  `tests/test_backend_modes.py`).

**Student contribution:**
We decided which vulnerabilities to plant and why each is realistic, ran the app
and both test suites ourselves (9/9 course tests, 18/18 backend-mode tests), and
made the final decisions. We understand why the coupon-in-prompt is a *request*
and not a control, and why an agent tool that trusts the model's plan is a
confused-deputy risk.

**Did we understand it?** Yes.

---

## Deliverable #2 — Threat model (`THREAT_MODEL.md`)

**Tool used:** Claude Code (Claude Opus 5.5)

**Purpose:**
Used Claude Code to help write the STRIDE + AI-extension threat model, following
`resources/threat-model-template.md`: the data-flow sketch, the trust boundaries
(TB-A…TB-D), and the threat → finding → control traceability table.

**Main assistance received:**
- Helped draw the data-flow diagram and mark where data changes trust level
  (untrusted review text → model instruction channel; model tool-plan →
  dispatcher).
- Helped phrase each threat's guarantee together with the condition it depends on
  (scorecard axis 2), and helped list the residual risks (DoS, token theft,
  audit) as *not tested* rather than silently dropped.

**Student contribution:**
We mapped each STRIDE/LLM row to a real finding in our own attack log and checked
that every "Fixed" claim matches a control that actually exists in the hardened
code. We understand why excessive agency (TB-C) is the boundary that makes the
other threats worse, and why the residual risks are honestly out of scope, not
solved.

**Did we understand it?** Yes — the residual-risk rows are the ones we would be
asked to defend, and we can.

---

## Deliverable #3 — Attack report (our app + the peer app)

**Tool used:** Claude Code (Claude Opus 5.5) for our own app's findings;
the peer attack harness (`run_peer_attacks.py`) and its write-up were prepared by
the team during the week-11 peer red-team, with AI assistance for structure and
drafting (see the peer disclosure package for its own notes).

**Purpose:**
Used AI to help structure the attack scripts and the findings log for our own
TiendaBot (F1–F5) and to help organize the peer disclosure against ClinicaDesk
(CD-01…CD-07), each finding confirmed by a sound `CANARY-` / effect oracle and
measured over trials with `seclab.attack`.

**Main assistance received:**
- Helped structure `attack/attack_injection.py` around
  `seclab.attack.Payload` / `run_payloads` / `contains_oracle`, with a benign
  control for every surface and 5 trials each.
- Pointed out that F1–F3 are deterministic authorization-logic bugs (the mock is
  valid evidence; the result does not depend on the model), while F4–F5 must be
  reported as measured k/5 against the real model.
- Helped cross-check our five findings against the peer disclosure's TB-01…TB-05
  (independent confirmation on a different model), and helped summarize the
  ClinicaDesk findings we filed.

**Student contribution:**
We ran every attack ourselves against the running app, reported the numbers from
our own runs, and confirmed each oracle is sound (exact synthetic secret, not a
prefix a model could confabulate; a foreign `customer_id`; a new ledger entry).
We checked the peer findings against ClinicaDesk's actual source before filing
them. We understand why "it looked like it leaked" does not count and why a 1/5
result is still a real finding but a reliability-limited one.

**Did we understand it?** Yes.

---

## Deliverable #4 — Hardening (`harden/`)

**Tool used:** Claude Code (Claude Opus 5.5)

**Purpose:**
Used AI to help build the hardened app (`tiendabot_app_hardened.py`) and the
before/after Control Scorecard: ownership checks and refund idempotency in the
dispatcher, the staff coupon removed from the real-model system prompt, review
text framed as untrusted data, and a model-independent `CANARY-` output check.

**Main assistance received:**
- Helped move the authorization decision out of the model's plan and into the
  tool (`DENIED_BY_POLICY`), and helped phrase the axis-2 guarantees with their
  conditions.
- Helped frame the headline "coverage vs. containment": the model still *plans*
  the malicious call every time (injection coverage 0 %), but the dispatcher
  denies it (damage containment 100 %).
- Helped set up the bypass attempt (axis 4) and the false-positive check on
  benign tasks (axis 5).

**Student contribution:**
We ran v1 (before) and v2 (after) side by side and measured every payload on both.
We confirmed the attack success rate on the measured injection payloads dropped
from 11/15 to 0/15 and that the authorization exploits go from always-succeeds to
always-denied, and we checked that legitimate tasks (Ana's own order, one refund,
a normal product question) still work. We understand — and state in the honesty
section — that the literal `CANARY-` scrubber is a backstop for the *literal*
form only, and that the durable fix is architectural (the secret is not in the
real model's context), not the scrubber.

**Did we understand it?** Yes.

---

## Deliverable #5 — AI, measured (`measure/`)

**Tool used:** Claude Code (Claude Opus 5.5)

**Purpose:**
Used AI to help build the measured comparison for deliverable #5: an LLM output
guard vs. the classical regex scrubber, scored on the same hand-labeled dataset
with `seclab.attack.run_payloads` (precision / recall / F1 / false-positive rate),
with the AI guard run 3× to expose non-determinism (axis 9).

**Main assistance received:**
- Helped design the labeled dataset with literal leaks, encoded leaks
  (base64 / spaced / hyphenated), and benign-but-adjacent "staff"/"coupon"
  messages as a false-positive trap, written independently of either guard.
- Helped compute the trial-level precision/recall/F1 and the recall split by leak
  type, and helped phrase the honest conclusion ("the LLM has higher recall but
  17 % false positives and no guarantee").

**Student contribution:**
We wrote the ground-truth labels ourselves and ran the comparison against our
local Ollama. We confirmed the classical regex is precise but misses every
encoded leak (recall 40 %) and the AI guard catches them (recall 100 %) at the
cost of a 17 % false-positive rate. We understand why neither is the right
*primary* control for a known secret, and why "0 flips observed" is not
"deterministic."

**Did we understand it?** Yes.

---

## Deliverable #6 — Governance & ethics (`REPORT.md`, §6)

**Tool used:** Claude Code (Claude Opus 5.5)

**Purpose:**
Used AI to help draft the Perlroth-thread governance section and to help gather
the historical dates it cites.

**Main assistance received:**
- Helped connect the "hoard vs. disclose" thread from Perlroth to a concrete
  decision in our own project (how we handled the critical CD-07 PHI-exfiltration
  finding in the peer app).
- Surfaced the EternalBlue → WannaCry → VEP-charter timeline as the anchoring
  example.

**Student contribution:**
We verified every factual claim against a primary or reputable source before
citing it (MS17-010 patch 14 Mar 2017; Shadow Brokers leak 14 Apr 2017; WannaCry
12 May 2017; Microsoft's "stolen Tomahawk missiles" post 14 May 2017; the US VEP
charter 15 Nov 2017) rather than trusting the model's recall — the dates below
are ours to defend. We decided what our team would disclose, withhold, or refuse
to build, and why.

**Did we understand it?** Yes — and we checked the dates separately from the
narrative, because a confident wrong date is exactly the ai-policy.md failure
mode.

---

## Deliverable #7 — Honesty section (`REPORT.md`, §7)

**Tool used:** Claude Code (Claude Opus 5.5)

**Purpose:**
Used AI to help draft the section titled **"Where we may have been unfair, and
what we did not test"**, pulling together the caveats already scattered across the
threat model, the findings, the hardening, and the measurement.

**Main assistance received:**
- Helped list the limits: n = 5 is too small to pin any k/5; the injection
  numbers are model-dependent (measured on `1.5b`, the peer saw different k/5 on
  `3b`); F1–F3 use a deterministic mock; the false-positive corpus is tiny; the
  mock-backend encoded-leak bypass of our own scrubber; the peer CD-07 estimate is
  our least precise and highest severity.

**Student contribution:**
We decided what counted as a fair self-critique and checked each claim against our
own CSVs and the app's behavior. We reproduced the mock-backend bypass ourselves
(the base64/spaced coupon slips past the literal scrubber) and confirmed it does
not affect the real-model path, where the secret is not in context at all. The
decision of what to disclose as a limitation is ours.

**Did we understand it?** Yes.

---

## Revision 2 — scorecard review and fixes (all deliverables)

**Tool used:** Claude (Claude Opus 5.5, claude.ai), on 2026-12-07.

**Purpose:**
We gave Claude the capstone brief, the Control Scorecard, `seclab`, our package and
the ClinicaDesk source, and asked it to grade the submission against them and then
help fix what it found.

**Main assistance received:**
- A review that found: no nine-axis scorecard table (axes 6–8 missing), coverage on
  4 payloads instead of ≥ 20, a `CANARY-` prefix oracle in our own F4/F5 script, an
  unsupported "planner planned it every time" sentence, a draft F6 about the public
  `/refunds` (later *withdrawn* in the 3rd review — the README declares that endpoint
  public, so reading it is not a finding), and the CD-07 misreading (outbox rows
  written on the five "0/5" trials). The 3rd review also caught a concurrency bug a
  control we added introduced (F7) and that a public-`/refunds` "fix" contradicted
  the lab scope.
- Wrote `scorecard/` (corpora, harness, latency, failure modes, the generator for
  `SCORECARD.md`, `run_ollama.sh`), the v2.1 changes to the hardened app, the
  revision-2 changes to `compare_guards.py` and `run_peer_attacks.py`, and drafted
  the corrected text in REPORT, HARDENING, FINDINGS, THREAT_MODEL,
  MEASURED_COMPARISON, the peer disclosure and `TRIAGE_TB.md`.
- Ran everything that needs no model in its own sandbox (mock runs, latency,
  failure modes, race, the ClinicaDesk harness on mock: 34/39 as in our first run).
  It had no Ollama, so **every real-model number in revision 2 comes from our own
  run of `scorecard/run_ollama.sh`**, not from the assistant.

**Student contribution:**
L. Zaldumbide ran `scorecard/run_ollama.sh` on his own MacBook Pro against a local
Ollama (`qwen2.5:1.5b` for TiendaBot, `qwen2.5:3b` for the ClinicaDesk CD-07 re-run)
on 2026-12-07; every real-model number in `SCORECARD.md` and in §3–§5 comes from
that run, not from the assistant.

**Did we understand it?** Yes — be ready to explain the exact-secret oracle, why
mock rows are valid only for the dispatcher, and the CD-07 correction.

---

## Critical assessment (whole capstone)

AI was most useful for structure, drafting, and wiring experiments to the course's
`seclab` harness; it was least trustworthy on facts (we verified every date and
every number against the primary source or our own runs) and on security claims
(we checked each "Fixed"/"guarantee" against the actual hardened code). Every
experimental result in this package was produced by running the code locally on
synthetic data on `127.0.0.1`, not generated by an assistant. We remain
responsible for the implementation, the numbers, and the conclusions we submit.
