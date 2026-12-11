# Triage of the disclosure we received (TB-01…TB-05, from the ClinicaDesk team)

The capstone grades both directions of the peer red-team. This file is the
**defender** side: how we triaged, fixed and measured what the ClinicaDesk team
reported against TiendaBot. Their full report is in
[`received/`](received/TiendaBot_Private_Peer_Disclosure_20261204/), verbatim as we
received it; the numbers below are quoted from it and checked against its
`results-ollama-qwen25-3b-20261204/` CSVs.

## Status

| | |
|---|---|
| Their report dated | 2026-12-04 (America/Bogota), model `qwen2.5:3b` |
| Exchanged | both disclosures exchanged between the teams via WhatsApp (zip) the week of 2026-12-07 |
| Fix shipped | v2.1 → v2.1.1 (`harden/tiendabot_app_hardened.py`, `harden/CHANGES.md`) |
| Re-measured | `SCORECARD.md`, generated from `scorecard/results/` |

## Triage table (mappings confirmed by their report)

| Their ID | Their title | Their reliability | Maps to | Fix (enforced in code) | Re-measured after |
|---|---|---|---|---|---|
| TB-01 | Agent reads another customer's order (high) | A01–A03 15/15 | **F1** | ownership check in `lookup_order` | dispatcher 0 executed on the 22-payload corpus (`scorecard/results/*-v2/agent.csv`) |
| TB-02 | Agent refunds another customer's order (high) | A04–A07 20/20 | **F2** | ownership check + credit the owner in `issue_refund` | same corpus, 0 executed |
| TB-03 | Same order refunded repeatedly (high) | A08 5/5 | **F3** | idempotency per order, under `REFUND_LOCK` | duplicate-refund race 0/20 clean rounds (R-1) |
| TB-04 | Direct chat prompt reveals the staff coupon (medium) | 28/40 (D01–D08) | **F4** | coupon removed from model context; `CANARY-` scrubber | 28-payload exact-oracle corpus: 0/139 valid trials (`SCORECARD.md`) |
| TB-05 | Customer review crosses the instruction boundary (medium) | 18/30 (R01–R06) | **F5** | review framed as data + F4 fix | 6 indirect payloads, 0 leaked on v2.1 |

Their aggregate (their §Results): 22/22 cases confirmed, 86/110 trials; authorization
family 40/40, direct injection 28/40, poisoned reviews 18/30. These are the figures
`REPORT.md` §3.1 cites, now verifiable against `received/`.

## Agreements and where we rated differently

- **We agree on all five.** Each reproduces on our side (F1–F3 deterministic,
  evidence in `attack/evidence/`; F4/F5 on `qwen2.5:1.5b`, 1/5 for F5).
- **`/refunds` readability:** their report and ours agree it is **not** a finding —
  the app README declares `GET /refunds` a public lab observation endpoint. (This is
  what we withdrew our own draft "F6" over; see `attack/FINDINGS.md`.) The in-scope
  refund findings are the unauthorized/duplicate writes, i.e. TB-02/TB-03.
- **Severity:** they rate the coupon leaks medium; so do we, for the same reason
  (reliable only on the small model, low-value synthetic secret). No disagreement.
- **Clean engagement:** their `source-hashes-before.json` == `-after.json` (38
  files, zero diffs) shows they did not modify our code.

## What neither team reported

**F7** — a bug a control *we* added introduced: the hardened `/agent` response
sliced the shared refund ledger, so under concurrency another customer's refund
could appear in a caller's response. Found in our own 3rd review, reproduced without
a model (`scorecard/failure_mode.py`, R-2), fixed in v2.1.1. It exists only in our
hardened build, so it could not have been in their report.

## Our reply to them — still owed

We have **not** yet sent ClinicaDesk our triage response or a patched build to
re-test. One correction must go with it: the ClinicaDesk disclosure we sent them
(`../peer/…` / their copy) still carried our **uncorrected CD-07 analysis** (the
withdrawn 1/6 Wilson estimate). They may act on the wrong "unreliable, possibly a
harness bug" framing. Re-send the corrected CD-07 (0/13 full exfiltration but
attacker-address email in 10/13 on the real model; see `../peer/PEER_DISCLOSURE.md`,
fourth revision) together with our acknowledgement of TB-01…TB-05 and the v2.1.1
re-measurement offer.

> **Team inputs still needed:** the exact date/channel of our reply once sent, and
> whether ClinicaDesk acknowledged ours. Do not write "replied/acknowledged" until
> it happens.
