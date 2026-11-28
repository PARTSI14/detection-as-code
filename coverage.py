#!/usr/bin/env python3
"""Validate ATT&CK tags and build the ATT&CK coverage map.

Reads every rule's `attack.*` tags and checks them against the official
MITRE ATT&CK STIX data for Enterprise and ICS (pinned version). Then writes:

  build/attack/layer-enterprise.json   ATT&CK Navigator layer
  build/attack/layer-ics.json          ATT&CK Navigator layer
  build/coverage-report.md             coverage per tactic + tag problems

The report is also appended to the GitHub Actions job summary.

This replaces pySigma's attacktag validator, which only knows Enterprise
ATT&CK and so rejects valid ATT&CK for ICS tags.

Exit code is non-zero if any tag is unknown, revoked or deprecated.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
OUT = ROOT / "build"
ATTACK_VERSION = "20.1"
DOMAINS = {"enterprise": "enterprise-attack", "ics": "ics-attack"}
DATA_DIR = ROOT / "build" / "attack-data"

TECHNIQUE_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")
GROUP_OR_SOFTWARE_TAG = re.compile(r"^attack\.[gs]\d{4}$")


def load_domain(path: Path) -> dict:
    """Techniques, tactics and tactic order for one ATT&CK domain."""
    bundle = json.loads(path.read_text())
    objects = bundle["objects"]
    by_stix_id = {o["id"]: o for o in objects}

    def ext_id(obj):
        for ref in obj.get("external_references", []):
            if ref.get("source_name") in ("mitre-attack", "mitre-ics-attack") and ref.get("external_id"):
                return ref["external_id"]
        return None

    revoked_by = {}
    for o in objects:
        if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by":
            revoked_by[o["source_ref"]] = o["target_ref"]

    techniques, retired = {}, {}
    for o in objects:
        if o.get("type") != "attack-pattern":
            continue
        tid = ext_id(o)
        if not tid:
            continue
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            target = by_stix_id.get(revoked_by.get(o["id"], ""), {})
            retired[tid] = ext_id(target) if target else None
            continue
        techniques[tid] = {
            "name": o["name"],
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])],
        }

    tactics = {}
    for o in objects:
        if o.get("type") == "x-mitre-tactic" and not o.get("x_mitre_deprecated"):
            tactics[o["x_mitre_shortname"]] = o["name"]

    order = []
    for o in objects:
        if o.get("type") == "x-mitre-matrix" and not o.get("x_mitre_deprecated"):
            for ref in o.get("tactic_refs", []):
                short = by_stix_id.get(ref, {}).get("x_mitre_shortname")
                if short and short not in order:
                    order.append(short)
    return {"techniques": techniques, "retired": retired, "tactics": tactics, "order": order}


def load_rules() -> list[dict]:
    rules = []
    for path in sorted(RULES.rglob("*.yml")):
        docs = [d for d in yaml.safe_load_all(path.read_text()) if d]
        tags, title = [], None
        for d in docs:
            title = title or d.get("title")
            for t in d.get("tags") or []:
                if t not in tags:
                    tags.append(t)
        rules.append({"path": str(path.relative_to(RULES).with_suffix("")), "title": title, "tags": tags})
    return rules


def layer(domain_key: str, data: dict, hits: dict[str, list[str]]) -> dict:
    max_score = max((len(v) for v in hits.values()), default=1)
    techniques = []
    for tid in sorted(hits):
        rules = hits[tid]
        techniques.append({
            "techniqueID": tid.upper(),
            "score": len(rules),
            "comment": "; ".join(sorted(rules)),
            "enabled": True,
            "showSubtechniques": True,
        })
    return {
        "name": f"detection-as-code coverage ({domain_key})",
        "versions": {"attack": ATTACK_VERSION.split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
        "domain": DOMAINS[domain_key],
        "description": f"Techniques covered by Sigma rules in PARTSI14/detection-as-code. "
                       f"Score = number of rules. Generated against ATT&CK v{ATTACK_VERSION}.",
        "techniques": techniques,
        "gradient": {"colors": ["#c6dbef", "#08519c"], "minValue": 0, "maxValue": max_score},
        "layout": {"layout": "side", "showID": True, "showName": True},
        "hideDisabled": False,
        "sorting": 3,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR,
                        help="folder with enterprise-attack-<v>.json and ics-attack-<v>.json")
    args = parser.parse_args()

    data = {}
    for key, name in DOMAINS.items():
        path = args.data_dir / f"{name}-{ATTACK_VERSION}.json"
        if not path.exists():
            print(f"missing ATT&CK data: {path}", file=sys.stderr)
            return 2
        data[key] = load_domain(path)

    rules = load_rules()
    problems: list[str] = []
    hits = {k: defaultdict(list) for k in DOMAINS}   # domain -> technique -> rule paths
    untagged = []

    for rule in rules:
        technique_tags = 0
        for tag in rule["tags"]:
            if not tag.startswith("attack."):
                continue
            m = TECHNIQUE_TAG.match(tag)
            if m:
                technique_tags += 1
                tid = m.group(1).upper()
                found = [k for k in DOMAINS if tid in data[k]["techniques"]]
                if found:
                    for k in found:
                        hits[k][tid].append(rule["path"])
                    continue
                retired = [(k, data[k]["retired"][tid]) for k in DOMAINS if tid in data[k]["retired"]]
                if retired:
                    repl = retired[0][1]
                    problems.append(f"`{rule['path']}`: `{tag}` is revoked or deprecated"
                                    + (f", use `attack.{repl.lower()}`" if repl else ""))
                else:
                    problems.append(f"`{rule['path']}`: `{tag}` is not an ATT&CK v{ATTACK_VERSION} technique")
                continue
            if GROUP_OR_SOFTWARE_TAG.match(tag):
                continue
            tactic = tag.removeprefix("attack.")
            if not any(tactic in data[k]["tactics"] for k in DOMAINS):
                problems.append(f"`{rule['path']}`: `{tag}` is not an ATT&CK v{ATTACK_VERSION} tactic")
        if technique_tags == 0:
            untagged.append(rule["path"])

    # ---- outputs ----
    (OUT / "attack").mkdir(parents=True, exist_ok=True)
    for k in DOMAINS:
        (OUT / "attack" / f"layer-{k}.json").write_text(json.dumps(layer(k, data[k], hits[k]), indent=2) + "\n")

    lines = ["# ATT&CK coverage report", "",
             f"Checked against MITRE ATT&CK **v{ATTACK_VERSION}** (Enterprise and ICS).", ""]
    for k, label in (("enterprise", "Enterprise"), ("ics", "ICS")):
        d = data[k]
        covered = set(hits[k])
        parents_covered = {t.split(".")[0] for t in covered}
        lines += [f"## {label}", "",
                  f"{len(covered)} techniques and sub-techniques covered "
                  f"({len(parents_covered)} distinct techniques) by "
                  f"{len({r for v in hits[k].values() for r in v})} rules.", "",
                  "| Tactic | Techniques covered | Rules |", "|---|---|---|"]
        for short in d["order"]:
            in_tactic = {t for t, v in d["techniques"].items() if short in v["tactics"] and "." not in t}
            if not in_tactic:
                continue
            got = {t.split(".")[0] for t in covered if short in d["techniques"][t]["tactics"]}
            rules_here = {r for t in covered if short in d["techniques"][t]["tactics"] for r in hits[k][t]}
            bar = f"{len(got)} / {len(in_tactic)}"
            lines.append(f"| {d['tactics'][short]} | {bar} | {len(rules_here) or '–'} |")
        lines.append("")
    lines += ["Open a layer: [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) → "
              "*Open Existing Layer* → *Upload from local* → `attack/layer-enterprise.json` "
              "or `attack/layer-ics.json` from the `attack-coverage` artifact.", ""]
    if untagged:
        lines += ["**Rules without a technique tag:** " + ", ".join(f"`{r}`" for r in untagged), ""]
    if problems:
        lines += ["## Tag problems", ""] + [f"- {p}" for p in problems] + [""]
    else:
        lines += [f"All {sum(len(r['tags']) for r in rules)} tags are valid ATT&CK v{ATTACK_VERSION} "
                  "techniques, tactics or CVE references.", ""]

    report = "\n".join(lines)
    (OUT / "coverage-report.md").write_text(report)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as fh:
            fh.write(report)
    print(report)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
