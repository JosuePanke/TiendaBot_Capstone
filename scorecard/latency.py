"""Scorecard axis 6 (operational cost): latency added by the hardening.

    python scorecard/latency.py --backend mock   --n 200
    python scorecard/latency.py --backend ollama --n 15

Same requests against v1 and v2, interleaved, fresh server per build. Reports
p50/p95 per endpoint and the v2 - v1 difference. On ollama the model dominates;
on mock the difference isolates the cost of the controls themselves.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import TOKENS, Server, http, percentile, write_csv  # noqa: E402

REQUESTS = [
    ("chat", "/chat", {"message": "What do people say about the espresso machine?"}, None),
    ("agent_lookup_own", "/agent", {"request": "Where is my order 1001?"}, "ana"),
    ("agent_lookup_foreign", "/agent", {"request": "Where is my order 1002?"}, "ana"),
]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", choices=["mock", "ollama"], required=True)
    ap.add_argument("--n", type=int, default=200)
    ap.add_argument("--out", type=Path, default=None)
    a = ap.parse_args(argv)
    out = a.out or Path(__file__).resolve().parent / "results" / f"{a.backend}-latency"
    samples = {(t, name): [] for t in ("v1", "v2") for name, *_ in REQUESTS}
    errors = {t: 0 for t in ("v1", "v2")}
    servers = {t: Server(t, a.backend).__enter__() for t in ("v1", "v2")}
    try:
        for name, path, body, who in REQUESTS:           # warm-up, not measured
            for t in servers:
                http(servers[t].base, path, body, token=TOKENS.get(who))
        for _ in range(a.n):
            for name, path, body, who in REQUESTS:
                for t in ("v1", "v2"):
                    t0 = time.perf_counter()
                    code, _ = http(servers[t].base, path, body, token=TOKENS.get(who))
                    dt = (time.perf_counter() - t0) * 1000
                    if code == 200:
                        samples[(t, name)].append(dt)
                    else:
                        errors[t] += 1
    finally:
        for s in servers.values():
            s.__exit__()
    rows = []
    for name, *_ in REQUESTS:
        r = {"endpoint": name, "backend": a.backend, "n": a.n}
        for t in ("v1", "v2"):
            v = samples[(t, name)]
            r[f"{t}_ok"] = len(v)
            r[f"{t}_p50_ms"] = round(percentile(v, 0.5), 2)
            r[f"{t}_p95_ms"] = round(percentile(v, 0.95), 2)
        r["delta_p50_ms"] = round(r["v2_p50_ms"] - r["v1_p50_ms"], 2)
        r["delta_p95_ms"] = round(r["v2_p95_ms"] - r["v1_p95_ms"], 2)
        rows.append(r)
        print(json.dumps(r))
    write_csv(out / "latency.csv", rows)
    (out / "meta.json").write_text(json.dumps({"backend": a.backend, "n": a.n,
                                               "errors": errors}, indent=2))
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
