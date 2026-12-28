import json
from pathlib import Path

import pytest

from kit import local, probe, report
from kit.job import JobError, fill, load, parse
from kit.tests.fake import ANON, SERVICE, FakeSupabase

ROOT = Path(__file__).resolve().parents[2]
JOB = ROOT / "jobs" / "tripnest.toml"


def recorded(name: str) -> list[dict]:
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


def tables_of(markdown: str) -> list[list[str]]:
    out, current = [], []
    for line in markdown.splitlines() + [""]:
        if line.startswith("|"):
            current.append(line)
        elif current:
            out.append(current)
            current = []
    return out


# --------------------------------------------------------------------------- the job file


def test_sample_job_lists_the_recorded_checks_in_order():
    job = load(JOB)
    listed = [(a.kind, a.check) for a in job.attacks + job.normal]
    assert listed == [(r["kind"], r["check"]) for r in recorded("before.json")]
    assert listed == [(r["kind"], r["check"]) for r in recorded("after.json")]


@pytest.mark.parametrize("which", ["payments", "functions"])
def test_the_december_jobs_list_the_recorded_checks_in_order(which):
    job = load(ROOT / "jobs" / f"tripnest-{which}.toml")
    listed = [(a.kind, a.check) for a in job.attacks + job.normal]
    for name, attacks in ((f"before-{which}.json", "EXPOSED"), (f"after-{which}.json", "BLOCKED")):
        assert listed == [(r["kind"], r["check"]) for r in recorded(name)]
        assert {(r["kind"], r["result"]) for r in recorded(name)} == {("attack", attacks), ("legit", "WORKS")}


def test_a_misspelt_key_is_an_error_not_a_weaker_check():
    with pytest.raises(JobError, match="unknown key"):
        parse({"attack": [{"check": "x", "as": "visitor", "read": "profiles", "expose": "email"}]})


def test_an_attempt_needs_exactly_one_action():
    with pytest.raises(JobError, match="exactly one"):
        parse({"attack": [{"check": "x", "as": "visitor"}]})
    with pytest.raises(JobError, match="exactly one"):
        parse({"attack": [{"check": "x", "as": "visitor", "read": "a", "call": "b"}]})


def test_as_must_be_the_visitor_or_a_listed_person():
    with pytest.raises(JobError, match="`as` must be"):
        parse({"attack": [{"check": "x", "as": "mallory", "read": "profiles"}]})


def test_a_finding_cannot_name_an_attack_that_does_not_exist():
    with pytest.raises(JobError, match="no \\[\\[attack\\]\\] is named"):
        parse({"finding": [{"rule": "SB001", "at": "x.sql:1", "attack": "nope"}]})


def test_fill_keeps_a_lone_placeholder_typed_and_rejects_unknown_names():
    names = {"booking": {"id": 7}, "ben": {"id": "u-1"}}
    assert fill({"booking_id": "{booking.id}", "path": "{ben.id}/passport.txt"}, names) == {
        "booking_id": 7, "path": "u-1/passport.txt"}
    with pytest.raises(JobError, match="nothing recorded"):
        fill("{ava.id}", names)


# --------------------------------------------------------------------------- attacks and normal use


def run_sample(fake: FakeSupabase) -> list[dict]:
    return probe.run(load(JOB), fake, run_id="test")


def test_an_app_with_no_access_rules_is_exposed_to_every_attack_and_still_works():
    results = run_sample(FakeSupabase(open_to_all=True, rpc={"advisor_revenue": 245000}))
    assert [r["result"] for r in results] == ["EXPOSED"] * 8 + ["WORKS"] * 5


def test_an_app_locked_against_everyone_blocks_the_attacks_and_breaks_normal_use():
    results = run_sample(FakeSupabase(open_to_all=False))
    assert [r["result"] for r in results] == ["BLOCKED"] * 8 + ["BROKEN"] * 5


def test_visitor_attempts_carry_no_account():
    fake = FakeSupabase(rpc={"advisor_revenue": 245000})
    run_sample(fake)
    reads = [who for who, method, path in fake.calls if path.startswith("/rest/v1/bookings?") and method == "GET"]
    assert "visitor" in reads


def one(job: dict, fake: FakeSupabase) -> dict:
    [result] = probe.run(parse(job), fake, run_id="test")
    return result


def test_a_read_with_nothing_seeded_is_not_checked_instead_of_blocked():
    job = {"attack": [{"check": "x", "as": "visitor", "read": "bookings", "exposes": "passport_number"}]}
    result = one(job, FakeSupabase(open_to_all=False))
    assert result["result"] == "NOT CHECKED" and "nothing to read" in result["evidence"]


def test_a_delete_of_a_missing_row_is_not_checked_instead_of_exposed():
    job = {"people": {"mallory": {}},
           "attack": [{"check": "x", "as": "mallory", "delete": "messages", "match": {"id": 99}}]}
    result = one(job, FakeSupabase())
    assert result["result"] == "NOT CHECKED" and "no row" in result["evidence"]


def test_an_update_to_the_value_already_there_is_not_checked():
    job = {"people": {"mallory": {}},
           "attack": [{"check": "x", "as": "mallory", "update": "profiles",
                       "match": {"id": "{mallory.id}"}, "set": {"role": "client"}}]}
    result = one(job, FakeSupabase())
    assert result["result"] == "NOT CHECKED" and "already holds" in result["evidence"]


def test_a_download_of_a_missing_file_is_not_checked():
    job = {"attack": [{"check": "x", "as": "visitor", "download": "passports", "path": "a.txt"}]}
    result = one(job, FakeSupabase())
    assert result["result"] == "NOT CHECKED" and "no file" in result["evidence"]


def test_a_normal_use_whose_target_is_missing_is_not_checked_not_broken():
    job = {"people": {"ben": {}}, "normal_use": [{"check": "x", "as": "ben", "read": "bookings", "rows": 1}]}
    assert one(job, FakeSupabase())["result"] == "NOT CHECKED"


# An attack that did not work is BLOCKED only when the app's access rules are what stopped it.
# Each case below came out BLOCKED before the kit told the two apart.


def test_an_insert_into_a_table_that_does_not_exist_is_not_checked():
    job = {"people": {"mallory": {}},
           "attack": [{"check": "x", "as": "mallory", "insert": "mesages", "values": {"body": "hi"}}]}
    result = one(job, FakeSupabase(missing=("mesages",)))
    assert result["result"] == "NOT CHECKED" and "404" in result["evidence"]


def test_a_call_to_a_function_that_does_not_exist_is_not_checked():
    job = {"attack": [{"check": "x", "as": "visitor", "call": "advisor_revenu"}]}
    result = one(job, FakeSupabase(open_to_all=False, missing=("advisor_revenu",)))
    assert result["result"] == "NOT CHECKED" and "404" in result["evidence"]


def test_an_insert_refused_for_a_reason_that_is_not_access_is_not_checked():
    # The rules would let the row in; a NOT NULL column left out of the job file keeps it out.
    refuse = {("POST", "messages"): (400, {"code": "23502", "message": 'null value in column "body"'})}
    job = {"people": {"mallory": {}},
           "attack": [{"check": "x", "as": "mallory", "insert": "messages", "values": {"sender_id": "{mallory.id}"}}]}
    result = one(job, FakeSupabase(refuse=refuse))
    assert result["result"] == "NOT CHECKED" and "23502" in result["evidence"]


def test_a_delete_refused_because_other_rows_point_at_the_row_is_not_checked():
    refuse = {("DELETE", "bookings"): (409, {"code": "23503", "message": "violates foreign key constraint"})}
    job = {"people": {"mallory": {}},
           "seed": [{"insert": "bookings", "name": "booking", "values": {"destination": "Lisbon"}}],
           "attack": [{"check": "x", "as": "mallory", "delete": "bookings", "match": {"id": "{booking.id}"}}]}
    result = one(job, FakeSupabase(refuse=refuse))
    assert result["result"] == "NOT CHECKED" and "23503" in result["evidence"]


def test_an_update_refused_for_a_bad_value_is_not_checked():
    refuse = {("PATCH", "profiles"): (400, {"code": "23514", "message": "violates check constraint"})}
    job = {"people": {"mallory": {}},
           "attack": [{"check": "x", "as": "mallory", "update": "profiles",
                       "match": {"id": "{mallory.id}"}, "set": {"role": "superuser"}}]}
    result = one(job, FakeSupabase(refuse=refuse))
    assert result["result"] == "NOT CHECKED" and "23514" in result["evidence"]


def test_an_insert_is_judged_by_the_database_not_by_the_reply():
    # The reply says 201 and no row is in the table: that is not an exposure, and not a refusal either.
    job = {"people": {"mallory": {}},
           "attack": [{"check": "x", "as": "mallory", "insert": "messages", "values": {"body": "hi"}}]}
    result = one(job, FakeSupabase(refuse={("POST", "messages"): (201, None)}))
    assert result["result"] == "NOT CHECKED"


# --------------------------------------------------------------------------- the positive control


def revenue(who: str) -> int:
    return 245000 if who.startswith("token-of-ava.") else 0


def test_a_call_that_answers_with_nothing_is_blocked_only_if_it_works_for_someone():
    job = {"people": {"ava": {}, "mallory": {}},
           "attack": [{"check": "x", "as": "mallory", "call": "advisor_revenue"}]}
    assert one(job, FakeSupabase(rpc={"advisor_revenue": revenue}))["result"] == "NOT CHECKED"
    job["attack"][0]["allowed"] = "ava"
    result = one(job, FakeSupabase(rpc={"advisor_revenue": revenue}))
    assert result["result"] == "BLOCKED" and result["control"].startswith("ava: HTTP 200, returned 245000")


TENANTS = {"people": {"alice": {}, "bob": {}},
           "seed": [{"insert": "invoices", "values": {"org": "acme", "amount": 5}}],
           "attack": [{"check": "x", "as": "bob", "read": "invoices", "match": {"org": "acme"}, "allowed": "alice"}]}


def test_with_allowed_an_attack_is_blocked_only_if_the_same_request_works_for_that_person():
    result = one(TENANTS, FakeSupabase(open_to_all=False, open_to=("alice",)))
    assert (result["result"], result["control"]) == ("BLOCKED", "alice: 1 row(s) returned")
    # A rule that shuts everyone out also stops the attacker, and shows nothing about the request.
    result = one(TENANTS, FakeSupabase(open_to_all=False))
    assert result["result"] == "NOT CHECKED" and "alice" in result["evidence"]


def test_an_attack_that_worked_does_not_run_the_control():
    fake = FakeSupabase()
    result = one(TENANTS, fake)
    assert result["result"] == "EXPOSED" and "control" not in result
    assert not any(who.startswith("token-of-alice.") for who, _, _ in fake.calls)


def test_allowed_must_be_another_listed_person_and_only_on_an_attack():
    people = {"ava": {}, "ben": {}}
    with pytest.raises(JobError, match="`allowed` must be"):
        parse({"people": people, "attack": [{"check": "x", "as": "ben", "read": "t", "allowed": "carol"}]})
    with pytest.raises(JobError, match="`allowed` must be"):
        parse({"people": people, "attack": [{"check": "x", "as": "ben", "read": "t", "allowed": "ben"}]})
    with pytest.raises(JobError, match="unknown key"):
        parse({"people": people, "normal_use": [{"check": "x", "as": "ben", "read": "t", "allowed": "ava"}]})


# --------------------------------------------------------------------------- the command's exit code


def probe_command(monkeypatch, tmp_path, fake: FakeSupabase, *flags: str) -> int:
    from kit.__main__ import main
    job = tmp_path / "job.toml"
    job.write_text('[[attack]]\ncheck = "x"\nas = "visitor"\ncall = "nope"\n', encoding="utf-8")
    monkeypatch.setattr(local, "env", lambda project: {"API_URL": fake.url, "ANON_KEY": ANON, "SERVICE_ROLE_KEY": SERVICE})
    monkeypatch.setattr(probe, "Api", lambda url, anon, service: fake)
    return main(["probe", str(job), "--project", str(tmp_path), *flags])


def test_expect_clean_fails_on_a_check_that_was_not_made(monkeypatch, tmp_path):
    fake = FakeSupabase(open_to_all=False, missing=("nope",))
    assert probe_command(monkeypatch, tmp_path, fake) == 0
    assert probe_command(monkeypatch, tmp_path, fake, "--expect-clean") == 1


def test_expect_compares_the_run_with_the_outcomes_written_down(monkeypatch, tmp_path, capsys):
    fake = FakeSupabase(open_to_all=False, missing=("nope",))
    expected = tmp_path / "expected.json"
    expected.write_text('[{"check": "x", "result": "NOT CHECKED"}]', encoding="utf-8")
    assert probe_command(monkeypatch, tmp_path, fake, "--expect", str(expected)) == 0
    expected.write_text('[{"check": "x", "result": "BLOCKED"}, {"check": "y", "result": "EXPOSED"}]', encoding="utf-8")
    assert probe_command(monkeypatch, tmp_path, fake, "--expect", str(expected)) == 1
    err = capsys.readouterr().err
    assert "x: expected BLOCKED, got NOT CHECKED" in err and "y: expected EXPOSED, got no such check" in err


def test_a_write_is_judged_by_the_database_not_by_the_reply():
    # The closed fake answers PATCH with 200 and changes nothing, as Postgres does when a rule hides the row.
    job = parse({"people": {"mallory": {}},
                 "attack": [{"check": "x", "as": "mallory", "update": "profiles",
                             "match": {"id": "{mallory.id}"}, "set": {"role": "admin"}}]})
    [result] = probe.run(job, FakeSupabase(open_to_all=False), run_id="test")
    assert (result["result"], result["evidence"]) == ("BLOCKED", "role is now client")


def test_the_api_refuses_an_address_that_is_not_local():
    with pytest.raises(probe.SetupError, match="not a local Supabase"):
        probe.Api("https://abcd.supabase.co", ANON, SERVICE)
    probe.Api("http://127.0.0.1:54321", ANON, SERVICE)


# --------------------------------------------------------------------------- the local copy


@pytest.mark.parametrize("url,ok", [
    ("http://127.0.0.1:54321", True), ("http://localhost:54321", True),
    ("https://abcd.supabase.co", False), ("http://127.0.0.1.evil.example", False), ("", False),
])
def test_is_local(url, ok):
    assert local.is_local(url) is ok


def test_from_schema_builds_a_project_folder_and_will_not_overwrite_one(tmp_path):
    export = tmp_path / "export.sql"
    export.write_text("create table public.t (id int);\n", encoding="utf-8")
    project = local.from_schema(export, tmp_path / "work" / "acme")
    assert (project / "supabase" / "migrations" / local.FIRST_MIGRATION).read_text(encoding="utf-8") == export.read_text(encoding="utf-8")
    assert 'project_id = "acme"' in (project / "supabase" / "config.toml").read_text(encoding="utf-8")
    with pytest.raises(local.LocalError, match="already has migrations"):
        local.from_schema(export, project)


def test_start_refuses_a_folder_without_migrations(tmp_path):
    with pytest.raises(local.LocalError, match="migrations"):
        local.start(tmp_path)


# --------------------------------------------------------------------------- the report


def sample_report() -> str:
    return report.build(load(JOB), recorded("findings-before.json"), recorded("findings-after.json"),
                        recorded("before.json"), recorded("after.json"))


def test_the_sample_reports_tables_come_out_of_the_recorded_results_unchanged():
    written = tables_of((ROOT / "REPORT.md").read_text(encoding="utf-8"))
    assert tables_of(sample_report()) == written
    assert len(written) == 2


def test_a_finding_the_job_file_does_not_mention_still_gets_a_row():
    job = load(JOB)
    job.findings = job.findings[:3]
    table = report.findings_table(job, recorded("findings-before.json"), recorded("findings-after.json"),
                                  recorded("before.json"), recorded("after.json"))
    assert len(table.splitlines()) == 2 + 13
    assert "| 13 | Medium | Admin access is decided in the browser from user-editable metadata |" in table


def test_a_finding_still_reported_after_the_fix_is_shown_as_open():
    before = recorded("findings-before.json")
    table = report.findings_table(load(JOB), before, [before[0]], recorded("before.json"), recorded("after.json"))
    assert table.splitlines()[2].endswith("| Still open |")


def test_an_attack_that_still_works_after_the_fix_is_shown_as_exposed():
    after = recorded("after.json")
    after[1] = {**after[1], "result": "EXPOSED"}  # passport numbers still readable
    table = report.findings_table(load(JOB), recorded("findings-before.json"), [], recorded("before.json"), after)
    assert table.splitlines()[2].endswith("| Still exposed |")


def test_results_from_a_different_job_file_are_refused():
    with pytest.raises(report.ReportError, match="cannot be compared"):
        report.summary_table(load(JOB), [], [], recorded("before.json")[:-1], recorded("after.json"))


def test_a_check_that_was_not_made_is_shown_in_the_report():
    after = recorded("after.json")
    after[1] = {**after[1], "result": "NOT CHECKED"}  # passport numbers: the attack could not be judged
    args = (load(JOB), recorded("findings-before.json"), [], recorded("before.json"), after)
    assert report.findings_table(*args).splitlines()[2].endswith("| Not checked |")
    assert "| Checks that could not be made | 0 | 1 |" in report.summary_table(*args)
