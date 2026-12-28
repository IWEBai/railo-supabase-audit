"""A tiny in-memory stand-in for a local Supabase, for tests that must not need Docker.

It has two moods. Open: every request is allowed, like an app with no access rules. Closed: only the
service role gets through, like an app locked so hard its own users are shut out. Three switches make
the cases in between:

    open_to   people (by job-file name) who are let through even when the app is closed
    missing   tables and functions that do not exist: everyone gets HTTP 404, as PostgREST answers
    refuse    {(method, table): (status, body)}: the reply to a request that the access rules would
              have allowed, for a failure that is not about who is asking (a NOT NULL column left out,
              a row other rows still point at)
    functions {name: function(fake, body, headers) -> (status, reply)}: what answers payment messages
    replies   {path: function(fake, who, body) -> (status, reply)}: the app's own addresses

Real access rules are tested against a real local Supabase, not here.
"""
from __future__ import annotations

import itertools
from urllib.parse import parse_qsl, unquote, urlsplit

SERVICE = "service-key"
ANON = "anon-key"
DENIED = {"code": "42501", "message": "new row violates row-level security policy"}


class FakeSupabase:
    url = "http://127.0.0.1:54321"

    def __init__(self, open_to_all: bool = True, rpc: dict | None = None, open_to: tuple[str, ...] = (),
                 missing: tuple[str, ...] = (), refuse: dict | None = None, functions: dict | None = None,
                 replies: dict | None = None):
        self.open = open_to_all
        self.rpc = rpc or {}
        self.open_to = open_to
        self.missing = set(missing)
        self.refuse = refuse or {}
        self.functions = functions or {}
        self.replies = replies or {}
        self.tables: dict[str, list[dict]] = {}
        self.files: dict[str, bytes] = {}
        self.users: dict[str, dict] = {}
        self._ids = itertools.count(1)
        self.calls: list[tuple[str, str, str]] = []  # (who, method, path)

    # Same surface as kit.probe.Api
    def call(self, method, path, body=None, token=None, key=None, extra=None):
        who = "service" if key == SERVICE else (token or "visitor")
        self.calls.append((who, method, path))
        return self._route(method, path, body, who, extra or {})

    def admin(self, method, path, body=None, extra=None):
        return self.call(method, path, body, key=SERVICE, extra=extra)

    def deliver(self, function, body, headers):
        self.calls.append(("provider", "POST", f"/functions/v1/{function}"))
        if function not in self.functions:
            return 404, {"message": "Function not found"}
        return self.functions[function](self, body, headers)

    def request(self, method, path, body, token):
        who = token or "visitor"
        self.calls.append((who, method, path))
        return self.replies[path](self, who, body) if path in self.replies else (404, {"message": "Not found"})

    def sign_in(self, email):
        return f"token-of-{email}-{next(self._ids)}"

    def _allowed(self, who: str) -> bool:
        return who == "service" or self.open or any(who.startswith(f"token-of-{name}.") for name in self.open_to)

    def _route(self, method, path, body, who, extra):
        parts = urlsplit(path)
        if parts.path == "/auth/v1/admin/users":
            user = {"id": f"user-{next(self._ids)}", "email": body["email"],
                    "app_metadata": body.get("app_metadata", {})}
            self.users[user["id"]] = user
            # The sample's sign-up trigger makes a profile row for every new user.
            self.tables.setdefault("profiles", []).append(
                {"id": user["id"], "email": user["email"], "phone": None, "role": "client"})
            return 200, user
        if parts.path == "/auth/v1/user":
            return 200, {}
        allowed = self._allowed(who)
        if parts.path.startswith("/rest/v1/rpc/"):
            name = parts.path.rsplit("/", 1)[1]
            if name in self.missing:
                return 404, {"code": "PGRST202", "message": f"Could not find the function public.{name}"}
            if not allowed:
                return 401, DENIED
            answer = self.rpc.get(name)
            return 200, answer(who) if callable(answer) else answer
        if parts.path.startswith("/rest/v1/"):
            table = parts.path.rsplit("/", 1)[1]
            if table in self.missing:
                return 404, {"code": "PGRST205", "message": f"Could not find the table 'public.{table}'"}
            return self._table(method, table, parts.query, body, allowed, extra)
        if parts.path.startswith("/storage/v1/object/"):
            name = unquote(parts.path[len("/storage/v1/object/"):])
            for route in ("public/", "authenticated/"):
                name = name.removeprefix(route)
            if method == "POST":
                self.files[name] = body
                return 200, {"Key": name}
            if allowed and name in self.files:
                return 200, self.files[name].decode()
            return 400, {"message": "not found"}
        raise AssertionError(f"the fake has no route for {method} {path}")

    def _table(self, method, table, query, body, allowed, extra):
        rows = self.tables.setdefault(table, [])
        params = parse_qsl(query)
        wanted = {k: v.removeprefix("eq.") for k, v in params if k != "select"}
        columns = next((v.split(",") for k, v in params if k == "select"), None)
        hits = [r for r in rows if all(str(r.get(k)) == v for k, v in wanted.items())]
        if method == "GET":
            if not allowed:
                return 200, []
            return 200, [r if columns in (None, ["*"]) else {c: r.get(c) for c in columns} for r in hits]
        if allowed and (method, table) in self.refuse:
            return self.refuse[(method, table)]
        if method == "POST":
            if not allowed:
                return 403, DENIED
            row = {"id": next(self._ids), **body}
            rows.append(row)
            return 201, [row] if "return=representation" in extra.get("Prefer", "") else None
        if method == "PATCH":
            if allowed:
                for r in hits:
                    r.update(body)
            return 200, hits if allowed else []
        if method == "DELETE":
            if allowed:
                self.tables[table] = [r for r in rows if r not in hits]
            return 204, None
        raise AssertionError(f"the fake does not handle {method}")
