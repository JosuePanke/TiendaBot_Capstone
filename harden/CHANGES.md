# Hardened build — change log

## v2.1.1 (after the second review)

**Fix: concurrent cross-customer refund leak in the `/agent` response.**

`run_agent` returned `"refunds": REFUNDS[before:]`, where `before =
len(REFUNDS)` was read at the top of the request. Under `ThreadingHTTPServer`,
another customer's refund appended between `before` and the slice landed in this
caller's response. It is a read of shared mutable state across the whole request,
so it is a TOCTOU leak even though every individual write is under `REFUND_LOCK`.

The response is now built from the entries *this* request created
(`tool_issue_refund` already returns the entry it appends, and ownership is
checked inside the tool), so the shared ledger is never read to assemble a
response.

```diff
-    before = len(REFUNDS)
     planned, planner_used = plan_tool_calls(request, caller)
     transcript = []
+    issued = []
     ...
+            if name == "issue_refund" and status == "EXECUTED" \
+                    and isinstance(result, dict) and "refund_id" in result:
+                issued.append(result)
     ...
-            "transcript": transcript, "refunds": REFUNDS[before:]}
+            "transcript": transcript, "refunds": issued}
```

Reproduction and regression: `scorecard/failure_mode.py`, scenario **R-2**
(Ana refunds her 1001 and Luis refunds his 1002 concurrently, 20 pairs × 5
rounds; a correct response contains only the caller's own refund). v2.1.0 leaked
a foreign row; v2.1.1 is 0/5. The duplicate-refund race (R-1) was already 0/20.

**Not on any measured path.** This change touches only how the `/agent` response
`refunds` field is assembled. The real-model runs in `scorecard/results/ollama-*`
were produced against v2.1.0 and measure `/chat` injection leaks and the
execute/deny statuses in the `/agent` transcript — neither reads the `refunds`
field — so those numbers carry forward unchanged. `SCORECARD.md` flags the two
runs whose recorded source hash predates this fix.

## v2.1 (first hardening, first review response)

- F2/F3: ownership + idempotency enforced in the `/agent` dispatcher.
- F4/F5: staff coupon removed from the real model's context; `CANARY-` output
  scrubber as a backstop.
- Audit log of every tool decision (axis 7); refund check + write under one lock.
- (This build also authenticated `GET /refunds`. Reverted in v2.1.1: the app
  README declares that endpoint intentionally public, so requiring a token
  contradicted the lab scope. It is now opt-in via `TIENDABOT_SCOPE_REFUNDS`,
  off by default; the draft "F6 finding" was withdrawn.)
