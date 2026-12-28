"""Requests to an app's own address: the `request` action, apps without Supabase, and other payment providers.

The apps below are small Python stand-ins. Each is wrong in one way or right, so a test says which the kit
can tell apart. Real functions and a real app are tested on real local copies, not here.
"""
import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from kit import probe
from kit.job import JobError, parse
from kit.tests.fake import ANON, SERVICE, FakeSupabase

EXPORT = "POST /functions/v1/export-bookings"


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr(probe, "SETTLE", 0)


def job(kind="attack", people=("ava", "mallory"), **entry) -> dict:
    return {"people": {p: {} for p in people},
            "seed": [{"insert": "bookings", "name": "booking", "values": {"passport": "X0000000", "price": 100}}],
            kind: [{"check": "x", "as": "mallory", "request": EXPORT, "returns": "X0000000", **entry}]}


def one(data: dict, reply) -> dict:
    """The result of the only attempt, against an app that answers with `reply(fake, who, body)`."""
    path = (data.get("attack") or data.get("normal_use"))[0]["request"].split(" ")[1].replace("{booking.id}", "3")
    return probe.run(parse(data), FakeSupabase(replies={path: reply}))[0]


def only(name, good=(200, "passport\nX0000000"), bad=(403, "Forbidden")):
    return lambda fake, who, body: good if who.startswith(f"token-of-{name}.") else bad


# --------------------------------------------------------------------------- what counts as an answer


def test_an_attack_that_gets_the_data_is_exposed():
    r = one(job(), lambda *_: (200, "passport\nX0000000"))
    assert (r["result"], r["evidence"]) == ("EXPOSED", "HTTP 200, the reply holds 'X0000000'")


@pytest.mark.parametrize("code", [401, 403])
def test_a_refusal_is_blocked(code):
    assert one(job(), lambda *_: (code, "Forbidden"))["result"] == "BLOCKED"


@pytest.mark.parametrize("reply", [(200, ""), (200, "passport\n"), (404, {"message": "Not found"}), (500, "oops"),
                                   (400, {"message": "bad request"}), (500, "crash near X0000000")])
def test_any_other_answer_is_not_checked(reply):
    assert one(job(), lambda *_: reply)["result"] == "NOT CHECKED"


def test_not_found_is_blocked_if_the_same_request_works_for_its_owner():
    r = one(job(allowed="ava"), only("ava", bad=(404, {"message": "Not found"})))
    assert r["result"] == "BLOCKED" and r["control"].startswith("ava: HTTP 200")


def test_a_function_that_turns_everyone_away_is_not_checked_when_allowed_is_given():
    assert one(job(allowed="ava"), lambda *_: (403, "Forbidden"))["result"] == "NOT CHECKED"


def test_instead_says_what_a_correct_app_answers():
    entry = {"returns": '"price":1', "instead": '"price":100'}
    assert one(job(**{**entry, "returns": '"price":1}'}), lambda *_: (200, {"price": 1}))["result"] == "EXPOSED"
    r = one(job(**{**entry, "returns": '"price":1}'}), lambda *_: (200, {"price": 100}))
    assert (r["result"], r["evidence"]) == ("BLOCKED", "HTTP 200, the reply holds '\"price\":100'")


def test_normal_use_works_breaks_or_is_not_checked():
    use = job("normal_use", **{"as": "ava"})
    assert one(use, only("ava"))["result"] == "WORKS"
    assert one(use, only("nobody"))["result"] == "BROKEN"
    assert one(use, lambda *_: (500, "oops"))["result"] == "NOT CHECKED"


def test_the_database_decides_when_the_job_says_what_the_row_would_hold():
    def saves(fake, who, body):
        fake.tables["bookings"][0].update(body)
        return 200, {"ok": True}

    entry = job(request="PATCH /api/bookings/{booking.id}", body={"price": 1}, table="bookings",
                match={"id": "{booking.id}"}, set={"price": 1})
    del entry["attack"][0]["returns"]
    r = one(entry, saves)
    assert (r["result"], r["evidence"]) == ("EXPOSED", "HTTP 200, price is now 1")
    # A cheerful reply is not evidence: the row did not change, and nothing says the app refused.
    assert one(entry, lambda *_: (200, {"ok": True}))["result"] == "NOT CHECKED"
    assert one(entry, lambda *_: (403, {}))["result"] == "BLOCKED"


def test_a_deleted_row_is_seen_in_the_database():
    def deletes(fake, who, body):
        fake.tables["bookings"].clear()
        return 204, None

    entry = job(request="DELETE /api/bookings/{booking.id}", table="bookings", match={"id": "{booking.id}"}, gone=True)
    del entry["attack"][0]["returns"]
    r = one(entry, deletes)
    assert (r["result"], r["evidence"]) == ("EXPOSED", "HTTP 204, row deleted")
    assert one(entry, lambda *_: (204, None))["result"] == "NOT CHECKED"
    assert one(entry, lambda *_: (403, None))["result"] == "BLOCKED"
    entry["attack"][0]["allowed"] = "ava"
    r = one(entry, lambda fake, who, body: deletes(fake, who, body) if who.startswith("token-of-ava.") else (404, {}))
    assert r["result"] == "BLOCKED" and r["control"] == "ava: HTTP 204, row deleted"


def test_names_are_filled_in_the_address_and_the_body():
    seen = []

    def reply(fake, who, body):
        seen.append(body)
        return 200, "X0000000"

    data = job(request="POST /api/bookings/{booking.id}", body={"id": "{booking.id}"})
    assert one(data, reply)["result"] == "EXPOSED" and seen == [{"id": 3}]


@pytest.mark.parametrize("entry, says", [
    ({"request": "export-bookings"}, "a method and a path"),
    ({"request": "FETCH /x"}, "a method and a path"),
    ({"request": "GET https://example.com/x"}, "a method and a path"),
    ({"request": "GET //example.com/x"}, "a method and a path"),
    ({"returns": ""}, "`returns`"),
    ({"table": "bookings"}, "either `returns` or"),
    ({"returns": "x", "gone": True}, "either `returns` or"),
    ({"instead": "X0000000"}, "`instead`"),
    ({"instead": ""}, "`instead`"),
])
def test_a_request_that_could_not_show_anything_is_an_error(entry, says):
    with pytest.raises(JobError, match=says):
        parse(job(**entry))


def test_a_request_needs_a_way_to_tell_whether_it_worked():
    data = job()
    del data["attack"][0]["returns"]
    with pytest.raises(JobError, match="either `returns` or"):
        parse(data)


def test_instead_is_for_attacks_only():
    with pytest.raises(JobError, match="unknown key"):
        parse(job("normal_use", instead="x"))


# --------------------------------------------------------------------------- people the app trusts more


def test_app_metadata_is_set_by_the_service_role():
    data = {"people": {"root": {"app_metadata": {"is_admin": True}}}}
    fake = FakeSupabase()
    probe.create_people(parse(data), fake, "1")
    assert next(iter(fake.users.values()))["app_metadata"] == {"is_admin": True}


# --------------------------------------------------------------------------- an app without Supabase

APP = {"sign_up": "POST /signup", "sign_in": "POST /login", "id": "user.id", "token": "session.token"}


class Handler(BaseHTTPRequestHandler):
    def _answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.seen.append((self.command, self.path, dict(self.headers), body))
        reply = {"/signup": {"user": {"id": 7}}, "/login": {"session": {"token": "t-1"}}}.get(self.path, {"ok": 1})
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(reply).encode())

    do_GET = do_POST = _answer

    def log_message(self, *args):
        pass


@pytest.fixture
def app():
    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.seen = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def test_people_sign_up_and_sign_in_through_the_app(app):
    parsed = parse({"app": APP, "people": {"ava": {"metadata": {"company": "Acme"}}}})
    api = probe.Api("http://127.0.0.1:1", ANON, SERVICE, parsed.app, f"http://127.0.0.1:{app.server_port}")
    names = probe.create_people(parsed, api, "9")
    assert names["ava"]["id"] == 7
    assert api.sign_in(names["ava"]["email"]) == "t-1"
    assert json.loads(app.seen[0][3]) == {"company": "Acme", "email": "ava.9@example.test", "password": probe.PASSWORD}

    api.request("GET", "/bookings", None, "t-1")
    api.request("GET", "/bookings", None, None)
    assert app.seen[2][2]["Authorization"] == "Bearer t-1"
    # The app is not Supabase: it must never be handed the keys of the window onto its database.
    assert not {"apikey", "Apikey", "Authorization"} & set(app.seen[3][2])
    assert SERVICE not in str(app.seen) and ANON not in str(app.seen)


def test_the_window_onto_the_database_is_postgrest_itself(app):
    """Without Supabase there is no gateway in front of PostgREST, so its tables are at the top."""
    window = f"http://127.0.0.1:{app.server_port}"
    probe.Api(window, ANON, SERVICE, APP, "http://127.0.0.1:1").admin("GET", "/rest/v1/invoices?id=eq.1")
    probe.Api(window, ANON, SERVICE).admin("GET", "/rest/v1/invoices?id=eq.1")
    assert [path for _, path, _, _ in app.seen] == ["/invoices?id=eq.1", "/rest/v1/invoices?id=eq.1"]


def test_the_app_must_be_local_too():
    with pytest.raises(probe.SetupError, match="not local"):
        probe.Api("http://127.0.0.1:1", ANON, SERVICE, APP, "https://app.example.com")


@pytest.mark.parametrize("data, says", [
    ({"app": {"sign_up": "POST /signup"}}, "sign_in"),
    ({"app": {**APP, "colour": 1}}, "colour"),
    ({"app": {**APP, "sign_in": "login"}}, "a method and a path"),
    ({"app": APP, "people": {"ava": {"app_metadata": {"x": 1}}}}, "Supabase"),
    ({"app": APP, "people": {"ava": {}}, "attack": [{"check": "x", "as": "ava", "self_metadata": {"a": 1},
                                                     "request": "GET /x", "returns": "y"}]}, "Supabase"),
])
def test_mistakes_in_the_app_table(data, says):
    with pytest.raises(JobError, match=says):
        parse(data)


# --------------------------------------------------------------------------- another payment provider


def paddle(webhooks):
    return {"webhooks": webhooks, "seed": [{"insert": "bookings", "name": "booking", "values": {"paid": 0}}],
            "attack": [{"check": "x", "as": "visitor", "notify": "/webhooks/paddle", "signature": "wrong key",
                        "event": {"event_id": "evt_1", "data": {"id": "txn_1"}},
                        "table": "bookings", "match": {"id": "{booking.id}"}, "set": {"paid": 1}}]}


def test_paddle_signs_in_its_own_way(monkeypatch):
    monkeypatch.setattr(probe.time, "time", lambda: 1_700_000_000)
    body = b'{"a":1}'
    made = hmac.new(b"pdl_secret", b"1700000000:" + body, hashlib.sha256).hexdigest()
    assert probe._signature(body, "pdl_secret", "valid", "paddle") == {"Paddle-Signature": f"ts=1700000000;h1={made}"}
    assert probe._signature(body, "pdl_secret", "none", "paddle") == {}


def test_a_message_goes_to_an_address_of_the_app(app):
    api = probe.Api("http://127.0.0.1:1", ANON, SERVICE, APP, f"http://127.0.0.1:{app.server_port}")
    api.deliver("/webhooks/paddle", b"{}", {"Paddle-Signature": "x"})
    assert app.seen[0][1] == "/webhooks/paddle" and app.seen[0][2]["Paddle-Signature"] == "x"


def test_the_genuine_paddle_message_is_the_control():
    def handle(fake, body, headers):
        parts = dict(p.split("=", 1) for p in headers.get("Paddle-Signature", "").split(";") if "=" in p)
        want = hmac.new(b"pdl_secret", parts.get("ts", "").encode() + b":" + body, hashlib.sha256).hexdigest()
        if parts.get("h1") != want:
            return 400, "Bad signature"
        fake.tables["bookings"][0]["paid"] = 1
        return 200, "ok"

    data = paddle({"/webhooks/paddle": {"provider": "paddle", "secret": "pdl_secret"}})
    r = probe.run(parse(data), FakeSupabase(functions={"/webhooks/paddle": handle}))[0]
    assert r["result"] == "BLOCKED" and "paid is now 1" in r["control"]


def test_the_genuine_paddle_message_has_an_event_number_of_its_own():
    """An app that remembers the numbers it has seen must not mistake the genuine message for the attack's."""
    seen = []
    data = paddle({"/webhooks/paddle": {"provider": "paddle", "secret": "pdl_secret"}})
    probe.run(parse(data), FakeSupabase(functions={
        "/webhooks/paddle": lambda fake, body, headers: (seen.append(json.loads(body)), (400, "no"))[1]}))
    assert [m["event_id"] for m in seen] == ["evt_1", "evt_1_genuine"] and "id" not in seen[1]


@pytest.mark.parametrize("entry", [{"provider": "paypal", "secret": "x"}, {"provider": "paddle"}, {"secret": ""}, 5, ""])
def test_a_webhook_needs_a_known_provider_and_a_secret(entry):
    with pytest.raises(JobError, match="webhooks"):
        parse(paddle({"/webhooks/paddle": entry}))
