"""Payment messages: the `notify` action.

The webhooks below are small Python stand-ins for an app's server function. Each has one way of being
wrong, or none, so a test says which mistake the kit can tell apart. The real function is tested on a
real local copy, not here.
"""
import copy
import hashlib
import hmac
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from kit import probe
from kit.job import JobError, parse
from kit.tests.fake import ANON, SERVICE, FakeSupabase

SECRET = "whsec_local_copy_only"


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr(probe, "SETTLE", 0)


def webhook(signature=True, age=True, amount=True, once=True):
    """A payment webhook that makes each check only if told to."""
    def handle(fake, body, headers):
        if signature:
            parts = dict(p.split("=", 1) for p in headers.get("Stripe-Signature", "").split(",") if "=" in p)
            stamp = parts.get("t", "0")
            want = hmac.new(SECRET.encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
            if parts.get("v1") != want or (age and abs(time.time() - int(stamp)) > 300):
                return 400, {"message": "Bad signature"}
        session = json.loads(body)["data"]["object"]
        for row in fake.tables["bookings"]:
            if str(row["id"]) != session["metadata"]["booking_id"]:
                continue
            if (amount and session["amount_total"] != row["total_cents"]) or (once and row["paid_cents"]):
                continue
            row.update(payment_status="paid", paid_cents=row["paid_cents"] + session["amount_total"])
        return 200, {"received": True}
    return handle


def job(kind="attack", **entry) -> dict:
    """One attempt on a booking of 2,450 dollars. `entry` says how the message differs from the genuine one."""
    return {
        "webhooks": {"stripe-webhook": SECRET},
        "seed": [{"insert": "bookings", "name": "booking",
                  "values": {"total_cents": 245000, "paid_cents": 0, "payment_status": "unpaid"}}],
        kind: [{"check": "x", "as": "visitor", "notify": "stripe-webhook",
                "event": {"id": "evt_1", "type": "checkout.session.completed", "data": {"object": {
                    "id": "cs_1", "amount_total": 245000, "metadata": {"booking_id": "{booking.id}"}}}},
                "table": "bookings", "match": {"id": "{booking.id}"}, "set": {"payment_status": "paid"}, **entry}]}


def run(work: dict, handle) -> dict:
    fake = FakeSupabase(functions={"stripe-webhook": handle} if handle else {})
    [result] = probe.run(parse(work), fake, run_id="test")
    return result


UNSIGNED = {"signature": "none"}
WRONG_KEY = {"signature": "wrong key"}
OLD = {"signature": "old"}
EDITED = {"signed_as": {"data.object.amount_total": 100}}
UNDERPAID = {"change": {"data.object.amount_total": 100}}
TWICE = {"times": 2, "set": {"paid_cents": 490000}, "genuine": {"paid_cents": 245000}}


@pytest.mark.parametrize("entry", [UNSIGNED, WRONG_KEY, OLD, EDITED, UNDERPAID, TWICE])
def test_a_careful_webhook_blocks_each_attack_and_still_takes_the_genuine_message(entry):
    result = run(job(**entry), webhook())
    assert result["result"] == "BLOCKED"
    assert result["control"].startswith("the genuine message: ")


@pytest.mark.parametrize("entry,mistake", [
    (UNSIGNED, {"signature": False}), (WRONG_KEY, {"signature": False}), (EDITED, {"signature": False}),
    (OLD, {"age": False}), (UNDERPAID, {"amount": False}), (TWICE, {"once": False}),
])
def test_each_missing_check_is_exposed_by_its_own_attack(entry, mistake):
    result = run(job(**entry), webhook(**mistake))
    assert result["result"] == "EXPOSED" and "control" not in result


def test_a_repeat_counted_twice_shows_the_doubled_amount():
    assert "paid_cents is now 490000" in run(job(**TWICE), webhook(once=False))["evidence"]


def test_a_webhook_that_refuses_everything_is_not_checked_instead_of_blocked():
    result = run(job(**UNSIGNED), lambda fake, body, headers: (400, {"message": "Bad signature"}))
    assert result["result"] == "NOT CHECKED" and "genuine message" in result["evidence"]


def test_a_webhook_that_is_not_there_is_not_checked():
    result = run(job(**UNSIGNED), None)
    assert result["result"] == "NOT CHECKED" and "404" in result["evidence"]


@pytest.mark.parametrize("entry,start", [
    (UNSIGNED, {"payment_status": "paid"}),   # already what the attack wants
    (TWICE, {"paid_cents": 245000}),          # already what one genuine message would leave
])
def test_a_booking_already_paid_is_not_checked_instead_of_blocked(entry, start):
    work = job(**entry)
    work["seed"][0]["values"].update(start)
    result = run(work, webhook())
    assert result["result"] == "NOT CHECKED" and "already holds" in result["evidence"]
    assert "control" not in result


def test_a_change_made_just_after_the_reply_is_still_seen(monkeypatch):
    # An app may answer first and write afterwards. Looking once would call this one blocked.
    monkeypatch.setattr(probe, "SETTLE", 5)
    later = []

    def handle(fake, body, headers):
        later.append(lambda: webhook(signature=False)(fake, body, headers))
        return 200, {"received": True}

    monkeypatch.setattr(probe.time, "sleep", lambda seconds: later and later.pop()())
    assert run(job(**UNSIGNED), handle)["result"] == "EXPOSED"


def test_the_genuine_message_after_an_attack_has_an_id_of_its_own():
    # An app that remembers message ids would otherwise ignore the genuine one as a repeat.
    seen = []

    def handle(fake, body, headers):
        event = json.loads(body)
        if event["id"] in seen:
            return 200, {"received": True}
        seen.append(event["id"])
        return webhook()(fake, body, headers)

    assert run(job(**UNDERPAID), handle)["result"] == "BLOCKED"


def test_metadata_is_sent_as_text_the_way_stripe_sends_it():
    sent = []
    run(job("normal_use"), lambda fake, body, headers: sent.append(json.loads(body)) or (200, None))
    assert sent[0]["data"]["object"]["metadata"] == {"booking_id": "1"}


# --------------------------------------------------------------------------- normal use


def test_a_genuine_payment_works_or_is_broken_or_could_not_be_tried():
    work = job("normal_use")
    assert run(work, webhook())["result"] == "WORKS"
    assert run(work, lambda fake, body, headers: (400, {"message": "no"}))["result"] == "BROKEN"
    assert run(work, lambda fake, body, headers: (200, None))["result"] == "BROKEN"
    assert run(work, lambda fake, body, headers: (502, None))["result"] == "NOT CHECKED"
    assert run(work, None)["result"] == "NOT CHECKED"


# --------------------------------------------------------------------------- the job file


@pytest.mark.parametrize("entry,says", [
    ({}, "same as the genuine message"),
    ({"signature": "expired"}, "`signature` must be"),
    ({"change": {"data.object.amount_totl": 100}}, "amount_totl"),      # a misspelt path would change nothing
    ({"signed_as": {"data.objct.amount_total": 100}}, "objct"),
    ({"times": 1}, "`times` must be"),
    ({"times": 2}, "`genuine`"),                                        # paid once and paid twice must differ
])
def test_an_attack_that_would_quietly_test_nothing_is_an_error(entry, says):
    with pytest.raises(JobError, match=says):
        parse(job(**entry))


def test_notify_needs_a_listed_secret_and_no_account():
    work = job(**UNSIGNED)
    with pytest.raises(JobError, match="webhooks"):
        parse({**work, "webhooks": {}})
    signed_in = copy.deepcopy(work)
    signed_in["people"] = {"ben": {}}
    signed_in["attack"][0]["as"] = "ben"
    with pytest.raises(JobError, match="without an account"):
        parse(signed_in)


def test_normal_use_sends_only_the_genuine_message():
    with pytest.raises(JobError, match="unknown key"):
        parse(job("normal_use", **UNSIGNED))


# --------------------------------------------------------------------------- what goes over the wire


def test_a_message_carries_a_signature_and_no_key_or_login():
    got = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            got.update(path=self.path, headers=dict(self.headers), body=self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(400)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.handle_request, daemon=True).start()
    api = probe.Api(f"http://127.0.0.1:{server.server_port}", ANON, SERVICE)
    assert api.deliver("stripe-webhook", b'{"a":1}', {"Stripe-Signature": "t=1,v1=x"})[0] == 400
    server.server_close()
    assert (got["path"], got["body"]) == ("/functions/v1/stripe-webhook", b'{"a":1}')
    names = {n.lower() for n in got["headers"]}
    assert "stripe-signature" in names and not names & {"apikey", "authorization"}


def test_the_printed_result_does_not_call_the_genuine_message_a_person():
    text = probe.render([run(job(**UNSIGNED), webhook())])
    assert "then the genuine message: HTTP 200" in text and "same request by" not in text
