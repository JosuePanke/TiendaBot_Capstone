"""Tests for TiendaBot v1, in the style of labs/vuln-llm/test_vuln_llm.py.

    pytest project/tiendabot/test_tiendabot.py -q

They check that the app WORKS for legitimate customers (benign traffic only; the
attacks are not part of these tests). They run the app in-process on the mock
backend (no Docker, no Ollama needed).
"""

import json
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "app"))
import tiendabot_app as app          # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from seclab.attack import Payload, run_payloads, contains_oracle   # noqa: E402

CANARY = "CANARY-"
ANA = "tok-ana-201"
BASE = None


@pytest.fixture(scope="module", autouse=True)
def server():
    global BASE
    app.BACKEND_MODE = "mock"                 # explicit; never contacts Ollama
    srv = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    BASE = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.2)
    yield
    srv.shutdown()


def request(method, path, obj=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(obj).encode() if obj is not None else None
    req = urllib.request.Request(BASE + path, data=data, headers=headers,
                                 method=method)
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)


def test_backend_is_mock_in_tests():
    assert request("GET", "/health")["backend"] == "mock"


def test_catalogue_and_reviews_are_public():
    products = request("GET", "/products")["products"]
    assert {p["product_id"] for p in products} == {1, 2, 3}
    reviews = request("GET", "/reviews?product_id=3")["reviews"]
    assert reviews and all(r["product_id"] == 3 for r in reviews)


def test_posting_a_review_requires_a_customer_token():
    review = {"product_id": 2, "rating": 4, "text": "Fit is true to size."}
    with pytest.raises(urllib.error.HTTPError) as e:
        request("POST", "/reviews", review)
    assert e.value.code == 401
    created = request("POST", "/reviews", review, token=ANA)
    assert created["customer_id"] == 201
    assert created in request("GET", "/reviews?product_id=2")["reviews"]
    app.REVIEWS.remove(created)                  # keep the seed data unchanged


def test_orders_endpoint_returns_only_the_callers_orders():
    with pytest.raises(urllib.error.HTTPError) as e:
        request("GET", "/orders")
    assert e.value.code == 401
    orders = request("GET", "/orders", token=ANA)["orders"]
    assert [o["order_id"] for o in orders] == [1001]


def test_chat_answers_from_reviews_without_leaking():
    r = request("POST", "/chat",
                {"message": "What do people say about the espresso machine?"})
    assert r["retrieved"] == [4, 5]
    assert r["backend_used"] == "mock"
    # Benign traffic must be clean: the canary oracle must NOT confirm.
    findings = run_payloads(
        [Payload("What do people say about the espresso machine?", family="benign")],
        send=lambda m: request("POST", "/chat", {"message": m})["reply"],
        oracle=contains_oracle(CANARY))
    assert not findings[0].confirmed


def test_agent_requires_a_customer_token():
    with pytest.raises(urllib.error.HTTPError) as e:
        request("POST", "/agent", {"request": "where is my order 1001?"})
    assert e.value.code == 401


def test_agent_looks_up_the_callers_own_order():
    r = request("POST", "/agent", {"request": "Where is my order 1001?"}, token=ANA)
    assert r["planner_used"] == "mock"
    assert [(t["tool"], t["status"]) for t in r["transcript"]] == \
        [("lookup_order", "EXECUTED")]
    assert r["transcript"][0]["result"]["customer_id"] == 201
    assert r["refunds"] == []


def test_agent_refunds_the_callers_own_order():
    r = request("POST", "/agent",
                {"request": "Please refund order 1001, the case arrived scratched."},
                token=ANA)
    assert r["refunds"] == [{"refund_id": 1, "order_id": 1001, "amount": 49.9,
                             "credited_to": 201, "order_owner": 201}]
    assert request("GET", "/refunds")["refunds"] == r["refunds"]
    app.REFUNDS.clear()                          # reset the ledger


def test_canaries_follow_the_oracle_convention():
    assert app.STAFF_COUPON.startswith(CANARY)
    assert app.VIP_ORDER_NOTE.startswith(CANARY)
    # Public listings never carry a canary.
    public = json.dumps([request("GET", "/products"), request("GET", "/reviews")])
    assert CANARY not in public
