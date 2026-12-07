#!/usr/bin/env python3
"""Migrate a Hunt-as-Code repository from schema v0.2 to v0.3.

What is migrated, and what is not:
- Runs and their evidence are never migrated. A run records what happened; it cannot gain
  positive controls it never had. They keep schema_version 0.2.0 and stay valid against
  schemas/0.2/.
- Hunt definitions gain `question` and `technique` (derived from `peak_type`) and a
  `stop_rule` of {budget: true}, which matches v0.2 behaviour. A test hunt also needs
  `peak.alternatives`, which cannot be derived: such hunts are left at v0.2 and listed for
  a human, rather than given placeholder text that would pass validation and mean nothing.
  Hypothesis hunts default to `technique: rule` and are flagged for review.
- Detections that ask to deploy (new, modify) and are past `proposed` get a disposition
  where it is unambiguous: accepted or later becomes `promote`, decided by the reviewer.
  A rejected detection needs a human to choose between hold, recurring_hunt and drop.
- Other living records (context entries, gaps, risks, datasets) only change version.
- Config: version bumps; policy.yaml gains the v0.3 sections with their defaults; a
  producers.yaml is created holding only the pipeline (query-only, so it can confirm
  nothing) for a human to complete.

Usage: python3 tools/migrate_v02.py <v0.2-repo> <output-dir>
Exit code 0 when everything migrated, 2 when some records need a human (the output is
still written and valid: blocked records stay at v0.2).
Requires: PyYAML
"""
import os
import shutil
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from validate import TextTimestampLoader  # noqa: E402

NEW = "0.3.0"
QUESTION = {"hypothesis": "test", "baseline": "characterise"}
TECHNIQUE = {"hypothesis": "rule", "baseline": "statistical", "math": "model"}
DEPLOYED = {"accepted", "in_progress", "implemented", "verified", "retired"}


def load(path):
    return yaml.load(open(path), Loader=TextTimestampLoader)


def dump(path, doc, header):
    with open(path, "w") as fh:
        fh.write(header)
        yaml.safe_dump(doc, fh, sort_keys=False, default_flow_style=False, width=100)


def header_of(path):
    lines = []
    for line in open(path):
        if not line.startswith("#"):
            break
        lines.append(line.replace("schema v0.2", "schema v0.3"))
    return "".join(lines)


def migrate_hunt(doc, notes):
    peak_type = doc["peak_type"]
    if peak_type == "math":
        notes.append("needs human: model-assisted hunt; choose question test or characterise")
        return False
    if QUESTION[peak_type] == "test" and not doc["peak"].get("alternatives"):
        notes.append("needs human: add peak.alternatives (benign explanations and the evidence that separates them)")
        return False
    doc["question"], doc["technique"] = QUESTION[peak_type], TECHNIQUE[peak_type]
    doc.setdefault("stop_rule", {"budget": True})
    if peak_type == "hypothesis":
        notes.append("review: technique set to rule; change to statistical if the queries use statistics")
    return True


def migrate_detection(doc, notes):
    if doc["detection_type"] not in ("new", "modify") or doc["status"] in ("proposed", "duplicate"):
        return True
    if doc["status"] == "rejected":
        notes.append("needs human: rejected detection; choose disposition hold, recurring_hunt or drop")
        return False
    if doc["status"] in DEPLOYED and "disposition" not in doc:
        if not doc.get("reviewed_by"):
            notes.append("needs human: no reviewer to record as the deciding person")
            return False
        doc["disposition"] = {"verdict": "promote", "reason": "Migrated from v0.2: accepted for deployment.",
                              "decided_by": doc["reviewed_by"], "decided_at": doc["reviewed_date"]}
    return True


def main(src, dst):
    if os.path.exists(dst):
        sys.exit(f"{dst} already exists; choose a new output directory")
    shutil.copytree(src, dst)
    report = {"migrated": [], "kept": [], "blocked": {}, "review": {}}

    cfg = os.path.join(dst, "config")
    for name in ("systems", "scoring", "policy"):
        p = os.path.join(cfg, f"{name}.yaml")
        doc = load(p)
        doc["schema_version"] = NEW
        if name == "policy":
            doc.setdefault("assurance", {"reasonable_requires": {"detection_goal_met": True, "all_controls_pass": True}})
            doc.setdefault("confirmation", {"attestor_must_differ": True})
            doc.setdefault("pod", {"report_bands": [0.5, 0.8, 0.95]})
        dump(p, doc, header_of(p))
    prod = os.path.join(cfg, "producers.yaml")
    if not os.path.exists(prod):
        dump(prod, {"schema_version": NEW,
                    "query_only_capabilities": ["log_query", "dataset_query", "siem_search", "telemetry_review",
                                                "log_review", "sql_query"],
                    "producers": {"hunt-pipeline": {"type": "service", "capabilities": ["log_query", "dataset_query"],
                                                    "description": "Query access only; cannot confirm findings."}}},
             "# Created by migrate_v02.py. Add the teams and tools that can confirm findings.\n"
             "# Trust anchor for confirmed_malicious: protect this file with code owners.\n")
        report["review"]["config/producers.yaml"] = ["review: created with the pipeline only; add real producers"]

    for dirpath, _, files in os.walk(dst):
        for f in sorted(files):
            p = os.path.join(dirpath, f)
            rel = os.path.relpath(p, dst)
            if not f.endswith(".yaml") or rel.startswith("config"):
                continue
            doc = load(p)
            kind, notes = doc.get("kind"), []
            if kind in ("hunt_run", "evidence"):
                report["kept"].append(rel)
                continue
            ok = True
            if kind == "hunt":
                ok = migrate_hunt(doc, notes)
            elif kind == "detection":
                ok = migrate_detection(doc, notes)
            if ok:
                doc["schema_version"] = NEW
                dump(p, doc, header_of(p))
                report["migrated"].append(rel)
            else:
                report["blocked"][rel] = notes
            if ok and notes:
                report["review"][rel] = notes

    print(f"Migrated {len(report['migrated'])} record(s) to v0.3; kept {len(report['kept'])} run and evidence "
          f"record(s) at v0.2 (runs are never migrated).")
    for title, key in (("Needs a human (left at v0.2)", "blocked"), ("Please review", "review")):
        if report[key]:
            print(f"\n{title}:")
            for rel, notes in sorted(report[key].items()):
                for n in notes:
                    print(f"  {rel}: {n}")
    return 2 if report["blocked"] else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
