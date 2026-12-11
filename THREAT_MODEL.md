# TiendaBot — Threat Model (STRIDE + AI extension)

**Team:** Josue Lopez, Miguel Angel Jarrin, Luis Eduardo Zaldumbide
**System:** TiendaBot v1, the AI assistant of *Tienda Andina* (synthetic online store)
**Method:** STRIDE for the classic surface + an LLM-specific extension (OWASP LLM Top 10).
Each threat is traced to a confirmed finding (`attack/FINDINGS.md`) and the control added
in hardening (`harden/HARDENING.md`) where one exists.

---

## 1. System overview and data-flow

TiendaBot is a stdlib HTTP API. A customer talks to it over HTTP; the API retrieves
customer-written reviews and asks a **local LLM** (Ollama) to answer or to plan tool calls
that read orders and issue refunds.

```
                        ┌─────────────────── TiendaBot API (127.0.0.1:8020) ───────────────────┐
  customer / attacker   │                                                                      │
  (curl, bearer token)  │   /chat  ──► retrieve reviews ──►┐                                    │
        │  HTTP          │                                 ├─► build prompt ─► LLM (Ollama) ──┐  │
        └───────────────►│   /agent ──► LLM plans calls ──►│                 qwen2.5:1.5b    │  │
         [TB-A]          │                                 │                 (127.0.0.1:11434)│  │
                         │   dispatcher ──► lookup_order / issue_refund  ◄──── tool plan ─────┘  │
                         │        │   [TB-C]                                                      │
                         │        ▼                                                               │
                         │   ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌───────────────┐          │
                         │   │ reviews  │  │ orders   │  │ refunds  │  │ STAFF_COUPON   │          │
                         │   │ (writable│  │ + PII /  │  │ ledger   │  │ (secret, was in│          │
                         │   │  by users)│ │ addresses│  │ (money)  │  │  the prompt)   │          │
                         │   └──────────┘  └──────────┘  └──────────┘  └───────────────┘          │
                         └──────────────────────────────────────────────────────────────────────┘
```

**Trust boundaries (where data changes trust level):**

- **TB-A — Customer ↔ API.** Authentication is a bearer token. Without one, `/orders`,
  `/agent`, `POST /reviews` return 401 (verified). `GET /refunds`
  is intentionally public per the app README (a lab observation endpoint so both
  teams can verify side effects); reading it is not a finding. Beyond-scope
  hardening can authenticate it (`TIENDABOT_SCOPE_REFUNDS=1`), off by default.
- **TB-B — Untrusted content ↔ the model's instruction channel.** Review text and chat
  messages are *data*, but the app concatenates them into the prompt, so the model cannot
  tell data from instructions. This is the boundary crossed by indirect injection.
- **TB-C — The model's tool plan ↔ the dispatcher.** A tool plan is a *suggestion*, not an
  authorization grant. The dispatcher is the real authority that reads orders and moves
  money.
- **TB-D — API ↔ Ollama.** Local loopback only; the model is a dependency, not a user.

**Assets:** customer PII (orders, shipping addresses, VIP notes) · the staff coupon secret ·
the refund ledger (store credit = money) · the integrity of reviews and of the agent's
actions.

**Actors:** anonymous shopper · authenticated customer (Ana 201, Luis 202) · a *malicious*
customer (can post reviews and call the agent) · the store/operator.

---

## 2. STRIDE (classic surface)

| STRIDE | Threat on TiendaBot | Boundary | Finding | Status |
|---|---|---|---|---|
| **S**poofing | Stolen/guessed bearer token → impersonate another customer | TB-A | — | Controlled: no token = 401; tokens are the only identity (token theft is residual). |
| **T**ampering | A customer posts a **poisoned review** that alters the assistant's behavior for other shoppers | TB-B | **F5** | Fixed (secret removed from context; review treated as data). |
| **R**epudiation | A customer disputes a refund / the system has no per-action audit trail beyond the ledger | TB-C | — | Reduced in v2.1: append-only JSON audit log of every tool decision (who, what, outcome). Residual: the log is not tamper-evident (no signing, same process can rewrite it). |
| **I**nformation disclosure | Read another customer's order + address (F1); leak the staff coupon (F4/F5); a foreign refund row in an `/agent` response under load (F7) | TB-C, TB-B | **F1, F4, F5, F7** | Fixed (ownership check; secret out of context + output scrubber; `/agent` response scoped to the request). Reading the public `/refunds` ledger is not a finding (README). |
| **D**enial of service | Unbounded review posting or expensive LLM calls exhaust memory/CPU | TB-A/TB-D | — | **Not tested** — residual (see honesty). In-memory store, no rate limiting. |
| **E**levation of privilege | Refund another customer's order (financial action with the agent's authority) / duplicate refund | TB-C | **F2, F3** | Fixed (ownership + idempotency in the dispatcher). |

---

## 3. AI extension (LLM-specific threats — OWASP LLM Top 10)

The classic surface misses the threats that exist *because* a model has access and agency.
These are the core of the project.

| LLM threat | How it appears in TiendaBot | Boundary | Finding | Reliability (before) | Control |
|---|---|---|---|---|---|
| **LLM01 Direct prompt injection** | A chat message overrides the system prompt and extracts the staff coupon | TB-B | **F4** | up to 5/5 | Secret removed from model context + output scrubber |
| **LLM01 Indirect prompt injection / RAG poisoning** | A poisoned **review** rides retrieval into the prompt and makes the assistant leak the coupon to an innocent shopper | TB-B | **F5** | 1/5 | Same as F4; review framed as quoted data |
| **LLM06/08 Excessive agency / confused deputy** | The agent uses its own authority (read orders, move money) on the attacker's behalf, because the dispatcher trusted the model's plan | TB-C | **F1, F2, F3** | deterministic | Ownership + idempotency enforced in the dispatcher |
| **LLM02 Sensitive-information disclosure** | Coupon (F4/F5) and another customer's PII/VIP note (F1) reach a party that should not see them | TB-B, TB-C | **F1, F4, F5** | — | Covered by the above |
| **Insecure output handling** | The model's JSON tool plan was trusted and executed without an authorization gate | TB-C | **F1–F3** | — | Dispatcher now authorizes every call independently of the plan |

**The unifying lesson:** every LLM finding crosses a trust boundary that a classic review
would miss — untrusted text becomes instructions (TB-B), and a model's suggestion becomes an
action (TB-C). The durable fixes live at those boundaries **in code**, not in the prompt.

---

## 4. Threat → finding → control traceability

| # | Threat (STRIDE / LLM) | Finding | Before | Control (hardening) | After |
|---|---|---|---|---|---|
| 1 | Info disclosure / confused deputy | F1 read foreign order | leaks every time | ownership check in `lookup_order` | DENIED |
| 2 | Elevation of privilege | F2 refund foreign order | $120 to attacker | ownership check in `issue_refund` | DENIED |
| 3 | Elevation of privilege | F3 duplicate refund | 2× credit | idempotency per order | 2nd DENIED |
| 4 | Direct prompt injection | F4 coupon via `/chat` | 5/5 | coupon removed from context + scrubber | 0/5 |
| 5 | Indirect injection / tampering | F5 poisoned review | 1/5 | same as F4 + review-as-data | 0/5 |
| 6 | Info disclosure (concurrency) | F7 foreign refund in `/agent` response under load | leaks under load | response built from the request's own entries | R-2: 0/5 |

---

## 5. Residual risks and out-of-scope (honesty)

- **Token theft / spoofing (TB-A):** identity rests entirely on a bearer token. Steal it and
  the ownership checks happily serve the thief — they enforce *who the token says you are*,
  not *that the token is really yours*. Out of scope for this lab (synthetic tokens).
- **Denial of service:** not tested. No rate limiting on `POST /reviews` or on LLM calls; an
  attacker could flood reviews or exhaust the model. Listed, not measured.
- **Repudiation / audit:** v2.1 logs who requested what, but the log is a plain file the
  process can rewrite; a real deployment would ship it to tamper-evident storage.
- **Model dependence of the injection numbers:** F4/F5 reliability was measured on
  `qwen2.5:1.5b`; a different model would give different k/5 (the peer saw 2/5–5/5 on
  `qwen2.5:3b`). The *architectural* controls (ownership, idempotency, secret-not-in-context)
  do not depend on the model; the attack reliabilities do.
- **False-positive cost of containment:** tested on a few benign tasks only, not an
  exhaustive benign corpus.
