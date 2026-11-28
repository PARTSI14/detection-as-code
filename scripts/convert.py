#!/usr/bin/env python3
"""Convert every Sigma rule to Splunk SPL, Sentinel KQL and Elastic Lucene.

Writes one query file per rule and target under build/queries/<target>/,
plus a conversion report (build/conversion-report.md). The report is also
appended to the GitHub Actions job summary when GITHUB_STEP_SUMMARY is set.

Exit code is non-zero only if a rule converts to NO target at all, or if a
rule that is listed in config/conversion-expected.yml stops converting.
Unsupported log sources on one backend are expected and only reported.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import yaml
from sigma.collection import SigmaCollection
from sigma.backends.splunk import SplunkBackend
from sigma.backends.kusto import KustoBackend
from sigma.backends.elasticsearch import LuceneBackend
from sigma.pipelines.splunk import splunk_windows_pipeline
from sigma.pipelines.sentinelasim import sentinel_asim_pipeline
from sigma.pipelines.elasticsearch import ecs_windows, ecs_zeek_beats

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
OUT = ROOT / "build"
EXPECTED = ROOT / "config" / "conversion-expected.yml"


def product_of(collection: SigmaCollection) -> str | None:
    for rule in collection.rules:
        logsource = getattr(rule, "logsource", None)
        if logsource is not None:
            return logsource.product
    return None


@dataclass
class Target:
    name: str          # folder name and report column
    label: str         # human-readable name
    ext: str
    make_backend: Callable[[str | None], object]


def splunk(product):
    # Windows rules get Splunk's source conditions; the rest stay generic.
    return SplunkBackend(splunk_windows_pipeline() if product == "windows" else None)


def kql(product):
    # Microsoft Sentinel with ASIM normalized tables.
    return KustoBackend(sentinel_asim_pipeline())


def lucene(product):
    pipelines = {"windows": ecs_windows, "zeek": ecs_zeek_beats}
    make = pipelines.get(product)
    return LuceneBackend(make() if make else None)


TARGETS = [
    Target("splunk", "Splunk SPL", "spl", splunk),
    Target("sentinel_kql", "Sentinel KQL (ASIM)", "kql", kql),
    Target("elastic_lucene", "Elastic Lucene (ECS)", "lucene", lucene),
]


def short_error(exc: Exception) -> str:
    msg = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
    return (msg[:117] + "...") if len(msg) > 120 else msg


def escape_pipes(text: str) -> str:
    return text.replace("|", "\\|")


def main() -> int:
    expected = {}
    if EXPECTED.exists():
        expected = yaml.safe_load(EXPECTED.read_text()) or {}

    rule_files = sorted(RULES.rglob("*.yml"))
    results: dict[str, dict[str, str | None]] = {}   # rule -> target -> error (None = ok)
    regressions, unconverted = [], []

    for path in rule_files:
        rel = path.relative_to(RULES).with_suffix("")
        text = path.read_text()
        product = product_of(SigmaCollection.from_yaml(text))
        results[str(rel)] = {}
        for t in TARGETS:
            try:
                # Parse again for every target: processing pipelines change the
                # rule objects in place, so a shared collection would leak one
                # backend's field mappings into the next.
                collection = SigmaCollection.from_yaml(text)
                queries = t.make_backend(product).convert(collection)
                if not queries:
                    raise ValueError("backend returned no query")
                dst = OUT / "queries" / t.name / f"{rel}.{t.ext}"
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text("\n\n".join(str(q) for q in queries) + "\n")
                results[str(rel)][t.name] = None
            except Exception as exc:  # noqa: BLE001 - every failure goes in the report
                results[str(rel)][t.name] = short_error(exc)

        ok = [t for t, err in results[str(rel)].items() if err is None]
        if not ok:
            unconverted.append(str(rel))
        for t in expected.get(str(rel), []):
            if t not in results[str(rel)]:
                regressions.append(f"{rel} -> {t} (unknown target)")
            elif results[str(rel)][t] is not None:
                regressions.append(f"{rel} -> {t}")

    # ---- report ----
    total = len(rule_files)
    lines = ["# Conversion report", ""]
    lines.append("| Target | Converted |")
    lines.append("|---|---|")
    for t in TARGETS:
        n = sum(1 for r in results.values() if r[t.name] is None)
        lines.append(f"| {t.label} | {n} / {total} |")
    lines += ["", "| Rule | " + " | ".join(t.label for t in TARGETS) + " |",
              "|---|" + "---|" * len(TARGETS)]
    for rule, res in results.items():
        cells = ["✅" if res[t.name] is None else "❌" for t in TARGETS]
        lines.append(f"| `{rule}` | " + " | ".join(cells) + " |")

    failures = [(r, t.label, res[t.name]) for r, res in results.items()
                for t in TARGETS if res[t.name] is not None]
    if failures:
        lines += ["", "<details><summary>Why conversions failed</summary>", "",
                  "| Rule | Target | Reason |", "|---|---|---|"]
        lines += [f"| `{r}` | {t} | {escape_pipes(e)} |" for r, t, e in failures]
        lines += ["", "</details>"]
    if unconverted:
        lines += ["", "**Rules that convert to no target:** " + ", ".join(f"`{r}`" for r in unconverted)]
    if regressions:
        lines += ["", "**Regressions (expected to convert, now failing):** " + ", ".join(regressions)]

    report = "\n".join(lines) + "\n"
    OUT.mkdir(exist_ok=True)
    (OUT / "conversion-report.md").write_text(report)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as fh:
            fh.write(report)
    print(report)

    if unconverted or regressions:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
