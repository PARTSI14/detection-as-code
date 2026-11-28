#!/usr/bin/env python3
"""Unit-test Sigma rules against sample events.

For a rule at   rules/<path>.yml
the tests are   tests/<path>.yml

Test file format:

    match:                  # each case MUST trigger the rule
      - name: short description
        event: {Field: value, ...}         # one event, or
        events: [{...}, {...}]             # several (needed for correlation rules)
    no_match:               # each case must NOT trigger the rule
      - name: ...
        event: {...}
    known_false_positive:   # cases that trigger today but should not.
      - name: ...           # They document a limit of the rule. If one stops
        reason: ...         # matching, the test fails so the file gets updated.
        event: {...}
    known_false_negative:   # attacks the rule misses today. Same idea: if the
      - name: ...           # rule starts catching one, the test fails with a
        reason: ...         # note to move it to match.
        event: {...}

Each case runs in its own in-memory SQLite database. The rule is converted
with the pySigma SQLite backend and executed against a "logs" table built from
the case's events. Fieldless keyword searches match the "_raw" column, which
holds the event's "message" field if it has one.

Exit code: non-zero if any case fails, or if --require-all is given and a rule
has no test file.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
from pathlib import Path

import yaml
from sigma.collection import SigmaCollection
from sigma.backends.sqlite import sqliteBackend

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
TESTS = ROOT / "tests"
OUT = ROOT / "build"
RAW = "_raw"
EXPECTATIONS = {"match": True, "no_match": False,
                "known_false_positive": True, "known_false_negative": False}


def events_of(case: dict) -> list[dict]:
    if "events" in case:
        return case["events"]
    if "event" in case:
        return [case["event"]]
    raise ValueError(f"case '{case.get('name')}' has no 'event' or 'events'")


def run_case(queries: list[str], events: list[dict]) -> bool:
    """True if any query returns at least one row for these events."""
    columns: list[str] = []
    for ev in events:
        for key in ev:
            if key not in columns:
                columns.append(key)
    for extra in ("timestamp", RAW):
        if extra not in columns:
            columns.append(extra)

    # A field the rule checks but the events do not have is absent from the
    # log, just like in a real SIEM: add it as an empty (NULL) column and retry.
    for _ in range(50):
        try:
            return _execute(queries, events, columns)
        except sqlite3.OperationalError as exc:
            msg = str(exc)
            if not msg.startswith("no such column: "):
                raise
            columns.append(msg.removeprefix("no such column: ").strip())
    raise RuntimeError("too many missing columns")


def _execute(queries: list[str], events: list[dict], columns: list[str]) -> bool:
    db = sqlite3.connect(":memory:")
    # SQLite has no built-in REGEXP; "X REGEXP Y" calls regexp(Y, X).
    db.create_function("REGEXP", 2,
                       lambda pattern, value: value is not None and re.search(pattern, str(value)) is not None,
                       deterministic=True)
    try:
        cols_sql = ", ".join(f'"{c}"' for c in columns)
        db.execute(f"CREATE TABLE logs ({cols_sql})")
        for i, ev in enumerate(events):
            row = dict(ev)
            row.setdefault("timestamp", f"2026-01-01T00:00:{i:02d}Z")
            row.setdefault(RAW, str(ev.get("message", "")))
            values = [v if isinstance(v, (int, float)) or v is None else str(v)
                      for v in (row.get(c) for c in columns)]
            db.execute(f"INSERT INTO logs ({cols_sql}) VALUES ({', '.join('?' * len(columns))})", values)
        return any(db.execute(q).fetchone() is not None for q in queries)
    finally:
        db.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-all", action="store_true",
                        help="fail if any rule has no test file")
    args = parser.parse_args()

    backend = sqliteBackend(fulltext_field=RAW)
    rows, failures, untested = [], [], []
    counts = {"pass": 0, "fail": 0}

    for rule_path in sorted(RULES.rglob("*.yml")):
        rel = rule_path.relative_to(RULES).with_suffix("")
        test_path = TESTS / f"{rel}.yml"
        if not test_path.exists():
            untested.append(str(rel))
            continue
        spec = yaml.safe_load(test_path.read_text()) or {}
        try:
            queries = backend.convert(SigmaCollection.from_yaml(rule_path.read_text()))
        except Exception as exc:  # noqa: BLE001 - a broken rule is a test failure, not a crash
            counts["fail"] += 1
            failures.append(f"{rel}: rule could not be converted to SQL: {str(exc).splitlines()[0]}")
            rows.append((str(rel), {k: [0, 0] for k in EXPECTATIONS}))
            continue
        per_kind = {k: [0, 0] for k in EXPECTATIONS}   # kind -> [passed, total]
        for kind, expected in EXPECTATIONS.items():
            for case in spec.get(kind, []) or []:
                per_kind[kind][1] += 1
                try:
                    got = run_case(queries, events_of(case))
                    error = None
                except Exception as exc:  # noqa: BLE001
                    got, error = None, str(exc).splitlines()[0]
                if got == expected:
                    per_kind[kind][0] += 1
                    counts["pass"] += 1
                else:
                    counts["fail"] += 1
                    why = error or (f"expected {'a match' if expected else 'no match'}, "
                                    f"got {'a match' if got else 'no match'}")
                    if kind == "known_false_positive" and got is False:
                        why += " (the false positive seems fixed: move this case to no_match)"
                    if kind == "known_false_negative" and got is True:
                        why += " (the rule now catches this: move this case to match)"
                    failures.append(f"{rel} [{kind}] {case.get('name', '?')}: {why}")
        rows.append((str(rel), per_kind))

    total_rules = len(rows) + len(untested)
    ok = "✅"
    lines = ["# Unit test report", "",
             f"**{counts['pass']} passed, {counts['fail']} failed** across "
             f"{len(rows)} tested rules ({len(rows)} / {total_rules} rules have tests).", "",
             "| Rule | Must match | Must not match | Known false positives | Known false negatives |",
             "|---|---|---|---|---|"]
    for rel, pk in rows:
        cells = []
        for kind in EXPECTATIONS:
            passed, total = pk[kind]
            cells.append("–" if total == 0 else f"{ok if passed == total else '❌'} {passed}/{total}")
        lines.append(f"| `{rel}` | " + " | ".join(cells) + " |")
    if failures:
        lines += ["", "## Failures", ""] + [f"- {f}" for f in failures]
    if untested:
        lines += ["", f"<details><summary>{len(untested)} rules without tests yet</summary>", ""]
        lines += [f"- `{u}`" for u in untested] + ["", "</details>"]

    report = "\n".join(lines) + "\n"
    OUT.mkdir(exist_ok=True)
    (OUT / "test-report.md").write_text(report)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as fh:
            fh.write(report)
    print(report)

    if failures or (args.require_all and untested):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
