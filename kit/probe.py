"""Run a job file's attacks and normal-use checks against a LOCAL copy and record what happened.

    python -m kit probe jobs/tripnest.toml --project sample            # print a table
    python -m kit probe jobs/tripnest.toml --project sample --json     # machine-readable

Every attempt uses only what a browser has: the public anon key, or a normal sign-up. The service role
is used for three things only: to create the test people, to seed rows, and to look at the database
before and after an attempt to see what was there and whether a write really happened.

An attack has three outcomes, not two:

    EXPOSED      it worked: the row was read, written or deleted, the function answered, the file came down
    BLOCKED      it did not work, and the app's access rules are what stopped it
    NOT CHECKED  it did not work, and nothing shows the access rules are why

An attack that fails proves something only if it could have succeeded. A misspelt table, a column the
job file left out, a row other rows still point at, a function that answers with nothing: each of these
makes an attack fail on an app that is wide open. So an attempt is BLOCKED only when

  - the service role confirmed the target is there, and the reply was a refusal about who is asking
    (HTTP 401 or 403, or Postgres's insufficient-privilege code), or the rows were simply not shown or
    not changed, which is how row-level security answers; or
  - the job file names someone the same request must work for (`allowed`), and it did work for them.

Everything else is NOT CHECKED, with the reason. Normal use has the same third outcome: WORKS, BROKEN
(the access rules refused it), or NOT CHECKED.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import quote

from .job import VISITOR, Attempt, Job, fill
from .local import is_local

PASSWORD = "sample-password-1"  # test accounts on the local copy only

DONE, REFUSED, UNCLEAR = "done", "refused", "unclear"
NOT_CHECKED = "NOT CHECKED"
RESULTS = {("attack", DONE): "EXPOSED", ("attack", REFUSED): "BLOCKED",
           ("legit", DONE): "WORKS", ("legit", REFUSED): "BROKEN"}
INSUFFICIENT_PRIVILEGE = "42501"  # Postgres: a row-level-security rule or a missing grant said no


class SetupError(RuntimeError):
    """The copy is not in the state the job file expects, so no attempt can be made at all."""


class NotChecked(Exception):
    """This one attempt cannot give a verdict; the message is the reason shown in the results."""


class Api:
    def __init__(self, url: str, anon: str, service: str):
        if not is_local(url):
            raise SetupError(f"refusing to run: {url!r} is not a local Supabase")
        self.url, self.anon, self.service = url.rstrip("/"), anon, service

    def call(self, method: str, path: str, body=None, token: str | None = None, key: str | None = None,
             extra: dict | None = None) -> tuple[int, Any]:
        headers = {"apikey": key or self.anon, "Authorization": f"Bearer {token or key or self.anon}",
                   "Content-Type": "application/json"}
        headers.update(extra or {})
        data = body if isinstance(body, bytes) else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, _decode(r.read())
        except urllib.error.HTTPError as e:
            return e.code, _decode(e.read())

    def admin(self, method: str, path: str, body=None, extra: dict | None = None) -> tuple[int, Any]:
        return self.call(method, path, body, key=self.service, extra=extra)

    def sign_in(self, email: str) -> str:
        code, res = self.call("POST", "/auth/v1/token?grant_type=password", {"email": email, "password": PASSWORD})
        if code != 200:
            raise SetupError(f"could not sign in {email}: HTTP {code} {res!r}"[:200])
        return res["access_token"]


def _decode(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return raw.decode(errors="replace")


def _rows(res: Any) -> list[dict]:
    return [r for r in res if isinstance(r, dict)] if isinstance(res, list) else []


def _query(match: dict | None = None, select: list[str] | None = None) -> str:
    parts = [f"{quote(str(k))}=eq.{quote(str(v), safe='')}" for k, v in (match or {}).items()]
    if select:
        parts.append("select=" + ",".join(quote(c) for c in select))
    return "?" + "&".join(parts) if parts else ""


def _refusal(code: int, res: Any) -> bool:
    """The reply says this caller is not allowed, as opposed to the request being wrong."""
    return code in (401, 403) or (isinstance(res, dict) and str(res.get("code")) == INSUFFICIENT_PRIVILEGE)


def _went_through(code: int) -> bool:
    return 200 <= code < 300


def _why(code: int, res: Any) -> str:
    if isinstance(res, dict):
        detail = " ".join(str(res[k]) for k in ("code", "message") if res.get(k))
    else:
        detail = str(res) if res else ""
    return (f"HTTP {code}" + (f": {detail}" if detail else ""))[:160]


def _looked(api: Api, table: str, path: str) -> list[dict]:
    """What the service role sees at this path. If even it cannot look, the names in the job file are wrong."""
    code, res = api.admin("GET", path)
    if code != 200:
        raise NotChecked(f"the service role could not look in `{table}` this way ({_why(code, res)}): "
                         f"check the table and column names")
    return _rows(res)


# --------------------------------------------------------------------------- people and seed


def create_people(job: Job, api: Api, run_id: str) -> dict[str, dict]:
    names: dict[str, dict] = {}
    for who, person in job.people.items():
        email = f"{who}.{run_id}@example.test"
        code, res = api.admin("POST", "/auth/v1/admin/users", {
            "email": email, "password": PASSWORD, "email_confirm": True,
            "user_metadata": person.get("metadata", {})})
        if code not in (200, 201):
            raise SetupError(f"could not create test person {who}: HTTP {code} {res!r}"[:200])
        names[who] = {"id": res["id"], "email": email}
    return names


def seed(job: Job, api: Api, names: dict[str, dict]) -> None:
    for i, raw in enumerate(job.seed, 1):
        step = fill(raw, names)
        if "insert" in step:
            code, res = api.admin("POST", f"/rest/v1/{step['insert']}", step["values"],
                                  extra={"Prefer": "return=representation"})
            if code not in (200, 201) or not _rows(res):
                raise SetupError(f"seed step {i} could not insert into `{step['insert']}`: HTTP {code} {res!r}"[:300])
            if "name" in step:
                names[step["name"]] = _rows(res)[0]
        elif "update" in step:
            code, res = api.admin("PATCH", f"/rest/v1/{step['update']}{_query(step['match'])}", step["set"],
                                  extra={"Prefer": "return=representation"})
            if code != 200 or not _rows(res):
                raise SetupError(f"seed step {i} changed no row in `{step['update']}`: HTTP {code} {res!r}"[:300])
        else:
            path = f"/storage/v1/object/{step['upload']}/{quote(step['path'])}"
            code, res = api.admin("POST", path, step["text"].encode(),
                                  extra={"Content-Type": "text/plain", "x-upsert": "true"})
            if code != 200:
                raise SetupError(f"seed step {i} could not upload to `{step['upload']}`: HTTP {code} {res!r}"[:300])


# --------------------------------------------------------------------------- the six actions
# Each returns (what happened, evidence): DONE, REFUSED by the access rules, or UNCLEAR. It raises
# NotChecked when the target is not there to try. Whether DONE is good news depends on who tried.


def _matching(rows: list[dict], opts: dict) -> list[dict]:
    exposes = opts.get("exposes")
    return [r for r in rows if r.get(exposes)] if exposes else rows


def do_read(api: Api, table: str, opts: dict, token: str | None) -> tuple[str, str]:
    select = opts.get("select") or ([opts["exposes"]] if opts.get("exposes") else ["*"])
    path = f"/rest/v1/{table}{_query(opts.get('match'), select)}"
    if not _matching(_looked(api, table, path), opts):
        raise NotChecked(f"nothing to read in `{table}`: seed a row first, or a blocked read would prove nothing")
    code, res = api.call("GET", path, token=token)
    if code != 200:
        return (REFUSED if _refusal(code, res) else UNCLEAR), _why(code, res)
    got = _matching(_rows(res), opts)
    done = len(got) == opts["rows"] if "rows" in opts else bool(got)
    # The service role saw the rows with this same request, so rows missing here were hidden by a rule.
    return (DONE if done else REFUSED), f"{len(got)} row(s) returned"


def _rows_holding(api: Api, table: str, values: dict) -> int:
    """How many rows hold these values. A local copy holds only what the job seeded, so a count is exact."""
    known = {k: v for k, v in values.items() if isinstance(v, (str, int, float)) and not isinstance(v, bool)}
    return len(_looked(api, table, f"/rest/v1/{table}{_query(known, list(known) or None)}"))


def do_insert(api: Api, table: str, opts: dict, token: str | None) -> tuple[str, str]:
    before = _rows_holding(api, table, opts["values"])
    code, res = api.call("POST", f"/rest/v1/{table}", opts["values"], token=token)
    if _rows_holding(api, table, opts["values"]) > before:
        return DONE, f"HTTP {code}, the row is in the table"
    if _refusal(code, res):
        return REFUSED, _why(code, res)
    if _went_through(code):
        return UNCLEAR, f"HTTP {code}, but no row was added"
    return UNCLEAR, _why(code, res)


def do_update(api: Api, table: str, opts: dict, token: str | None) -> tuple[str, str]:
    wanted: dict = opts["set"]
    look = f"/rest/v1/{table}{_query(opts['match'], list(wanted))}"

    def holding(rows: list[dict]) -> int:
        return sum(all(r.get(k) == v for k, v in wanted.items()) for r in rows)

    before = _looked(api, table, look)
    if not before:
        raise NotChecked(f"no row in `{table}` matches {opts['match']}: seed it first")
    if holding(before) == len(before):
        raise NotChecked(f"the row in `{table}` already holds {wanted}: choose a value that differs")
    code, res = api.call("PATCH", f"/rest/v1/{table}{_query(opts['match'])}", wanted, token=token)
    after = _rows(api.admin("GET", look)[1])
    row = after[0] if after else {}
    evidence = ", ".join(f"{k} is now {row.get(k)}" for k in wanted)
    if holding(after) > holding(before):
        return DONE, evidence
    # Row-level security answers an update of a row the caller may not touch with success and no change.
    if _went_through(code) or _refusal(code, res):
        return REFUSED, evidence
    return UNCLEAR, f"{evidence}; {_why(code, res)}"


def do_delete(api: Api, table: str, opts: dict, token: str | None) -> tuple[str, str]:
    look = f"/rest/v1/{table}{_query(opts['match'])}"
    before = _looked(api, table, look)
    if not before:
        raise NotChecked(f"no row in `{table}` matches {opts['match']}: seed it first")
    code, res = api.call("DELETE", look, token=token)
    left = _rows(api.admin("GET", look)[1])
    if len(left) < len(before):
        return DONE, "row deleted"
    if _went_through(code) or _refusal(code, res):
        return REFUSED, "row still there"
    return UNCLEAR, f"row still there; {_why(code, res)}"


def do_call(api: Api, function: str, opts: dict, token: str | None) -> tuple[str, str]:
    code, res = api.call("POST", f"/rest/v1/rpc/{function}", opts.get("args", {}), token=token)
    if code == 200 and res not in (None, 0, "", [], {}, False):
        return DONE, f"HTTP {code}, returned {res!r}"[:80]
    if _refusal(code, res):
        return REFUSED, _why(code, res)
    if code == 404:
        raise NotChecked(f"no function `{function}` takes these arguments ({_why(code, res)}): "
                         f"check its name and `args`")
    if code == 200:
        # It ran and gave nothing back. That is a refusal only if it gives something to someone.
        return UNCLEAR, f"HTTP 200, returned {res!r}: name someone it answers in `allowed`"[:160]
    return UNCLEAR, _why(code, res)


def do_download(api: Api, bucket: str, opts: dict, token: str | None) -> tuple[str, str]:
    path = f"{bucket}/{quote(opts['path'])}"
    code, res = api.admin("GET", f"/storage/v1/object/authenticated/{path}")
    if code != 200:
        raise NotChecked(f"no file at `{path}` ({_why(code, res)}): upload it in a seed step first")
    # A visitor tries the public address first; someone signed in tries their own access first.
    routes = ["public", "authenticated"] if token is None else ["authenticated", "public"]
    first, opened = None, False
    for route in routes:
        code, body = api.call("GET", f"/storage/v1/object/{route}/{path}", token=token)
        first = first if first is not None else code
        if code == 200 and opts.get("contains", "") in str(body):
            return DONE, f"HTTP {code}"
        opened = opened or code == 200
    if opened:
        return UNCLEAR, "the file came down, but the text in `contains` is not in it"
    if first is not None and first >= 500:
        return UNCLEAR, f"HTTP {first}"
    # The service role fetched this file a moment ago, so a refusal here is about who is asking.
    return REFUSED, f"HTTP {first}"


ACTIONS = {"read": do_read, "insert": do_insert, "update": do_update, "delete": do_delete,
           "call": do_call, "download": do_download}


# --------------------------------------------------------------------------- the run


def _try(a: Attempt, api: Api, opts: dict, token: str | None) -> tuple[str, str]:
    try:
        return ACTIONS[a.action](api, a.target, opts, token)
    except NotChecked as e:
        return UNCLEAR, str(e)


def attempt(a: Attempt, api: Api, names: dict[str, dict], tokens: dict[str, str]) -> dict:
    opts = fill(a.options, names)

    def token_of(who: str) -> str:
        if who not in tokens:
            tokens[who] = api.sign_in(names[who]["email"])
        return tokens[who]

    token = None
    if a.who != VISITOR:
        token = token_of(a.who)
        if "self_metadata" in opts:  # set it on their own account, then sign in again so the token carries it
            api.call("PUT", "/auth/v1/user", {"data": opts.pop("self_metadata")}, token=token)
            token = tokens[a.who] = api.sign_in(names[a.who]["email"])
    status, evidence = _try(a, api, opts, token)
    out = {"kind": a.kind, "check": a.check}
    control = None
    if a.allowed and status != DONE:
        # The positive control: the same request by someone it must work for. Only then does the
        # attacker's failure say something about the access rules.
        worked, shown = _try(a, api, opts, token_of(a.allowed))
        control = f"{a.allowed}: {shown}"
        if worked == DONE:
            status = REFUSED
        else:
            status, evidence = UNCLEAR, f"{evidence}; it did not work for {a.allowed} either"
    out["result"] = RESULTS.get((a.kind, status), NOT_CHECKED)
    out["evidence"] = evidence
    if control:
        out["control"] = control
    return out


def run(job: Job, api: Api, run_id: str | None = None) -> list[dict]:
    """Create the people, seed the rows, then make every attempt in the order the job file lists them."""
    names = create_people(job, api, run_id or str(int(time.time())))
    seed(job, api, names)
    tokens: dict[str, str] = {}
    return [attempt(a, api, names, tokens) for a in job.attacks + job.normal]


def render(results: list[dict]) -> str:
    lines = []
    for r in results:
        lines.append(f"{r['result']:11} {r['check']}  ({r['evidence']})")
        if r.get("control"):
            lines.append(f"{'':11}   same request by {r['control']}")
    exposed = sum(r["result"] == "EXPOSED" for r in results)
    broken = sum(r["result"] == "BROKEN" for r in results)
    unchecked = sum(r["result"] == NOT_CHECKED for r in results)
    return ("\n".join(lines) + f"\n\n{exposed} attack(s) succeeded, {broken} normal use(s) broken, "
            f"{unchecked} check(s) could not be made")
