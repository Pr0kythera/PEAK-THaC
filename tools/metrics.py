#!/usr/bin/env python3
"""Programme measures for a Hunt-as-Code repository (S39).

Computed from run records on demand and never stored, so they cannot drift from the
records. The measures follow the attributes used to evaluate public health
surveillance systems (CDC, 2001), adapted to hunting:

- Sensitivity: how often positive controls are matched (control recall).
- Predictive value positive: share of escalations confirmed as true positives.
- Timeliness: hours from queued to completed.
- Representativeness: detection probability by segment, and how often goals are met.
- Assurance: results and assurance levels across runs.

Runs at schema v0.2 carry no controls or detection probabilities, so they are counted as
"strength not measured" rather than mixed into the measures.

Usage: python3 tools/metrics.py <repo-root> [--json]
Requires: PyYAML
"""
import argparse
import datetime
import json
import os
import statistics
import sys

import yaml


def parse_ts(v):
    if isinstance(v, datetime.datetime):
        return v
    return datetime.datetime.fromisoformat(str(v).replace("Z", "+00:00"))


def collect(root):
    hunts, runs = {}, []
    for dirpath, _, files in os.walk(root):
        for f in files:
            if f.endswith(".yaml") and "config" not in os.path.relpath(dirpath, root).split(os.sep):
                doc = yaml.safe_load(open(os.path.join(dirpath, f)))
                if doc.get("kind") == "hunt":
                    hunts[doc["id"]] = doc
                elif doc.get("kind") == "hunt_run" and doc.get("status") == "completed":
                    runs.append(doc)
    return hunts, runs


def measures(hunts, runs):
    v03 = [r for r in runs if str(r["schema_version"]).startswith("0.3.")]
    controls = [c for r in v03 for c in r["execution"].get("positive_controls", []) if c["status"] != "unavailable"]
    planted = sum(c["planted"] for c in controls)
    matched = sum(c["matched"] for c in controls)
    outcomes = [o for r in runs for o in r.get("escalation_outcomes", [])]
    tps = sum(o["verdict"] == "true_positive" for o in outcomes)
    hours = [(parse_ts(r["timeline"]["completed"]) - parse_ts(r["timeline"]["queued"])).total_seconds() / 3600
             for r in runs if r["timeline"].get("completed")]
    segments = {}
    goals_set = goals_met = 0
    for r in v03:
        for p in r.get("assessment", {}).get("pod", []):
            key = f"{p['segment']['entity_type']}/{p['segment']['data_type']}"
            segments.setdefault(key, []).append(p["pod"])
        if "detection_goal_met" in r.get("assessment", {}):
            goals_set += 1
            goals_met += bool(r["assessment"]["detection_goal_met"])

    def count(values):
        out = {}
        for v in values:
            out[v] = out.get(v, 0) + 1
        return dict(sorted(out.items()))

    by_type = count(f"{hunts[r['hunt_ref']['id']].get('question', 'v0.2')}/"
                    f"{hunts[r['hunt_ref']['id']].get('technique', 'v0.2')}"
                    for r in runs if r["hunt_ref"]["id"] in hunts)
    return {
        "runs_completed": len(runs),
        "runs_strength_not_measured": len(runs) - len(v03),
        "runs_by_question_and_technique": by_type,
        "sensitivity": {"controls": len(controls), "planted": planted, "matched": matched,
                        "recall": round(matched / planted, 2) if planted else None,
                        "controls_unavailable": sum(c["status"] == "unavailable" for r in v03
                                                    for c in r["execution"].get("positive_controls", []))},
        "predictive_value_positive": {"escalations_resolved": len(outcomes), "true_positives": tps,
                                      "ppv": round(tps / len(outcomes), 2) if outcomes else None},
        "timeliness_hours": {"median": round(statistics.median(hours), 1) if hours else None,
                             "max": round(max(hours), 1) if hours else None},
        "representativeness": {
            "pod_by_segment": {k: {"runs": len(v), "median": round(statistics.median(v), 2), "min": min(v)}
                               for k, v in sorted(segments.items())},
            "detection_goals": {"set": goals_set, "met": goals_met}},
        "results": count(r["outcome"]["result"] for r in runs),
        "assurance": count(r["outcome"].get("assurance", "not recorded (v0.2)") for r in runs),
        "ruled_out": count(x["verdict"] for r in v03 for x in r.get("ruled_out", [])),
    }


def markdown(m):
    s, p = m["sensitivity"], m["predictive_value_positive"]
    lines = ["# Hunt programme measures", "",
             f"Completed runs: {m['runs_completed']} ({m['runs_strength_not_measured']} at v0.2, strength not measured).",
             "", "| Measure | Value | Inputs |", "| --- | --- | --- |",
             f"| Sensitivity (control recall) | {s['recall']} | {s['matched']} of {s['planted']} planted events matched "
             f"across {s['controls']} controls; {s['controls_unavailable']} unavailable |",
             f"| Predictive value positive | {p['ppv']} | {p['true_positives']} of {p['escalations_resolved']} "
             f"resolved escalations were true positives |",
             f"| Timeliness, median hours | {m['timeliness_hours']['median']} | queued to completed; "
             f"longest {m['timeliness_hours']['max']} |",
             f"| Detection goals met | {m['representativeness']['detection_goals']['met']} of "
             f"{m['representativeness']['detection_goals']['set']} | every segment must reach the target |",
             "", "## Detection probability by segment", "", "| Segment | Runs | Median | Lowest |", "| --- | --- | --- | --- |"]
    for k, v in m["representativeness"]["pod_by_segment"].items():
        lines.append(f"| {k} | {v['runs']} | {v['median']} | {v['min']} |")
    for title, key in (("Results", "results"), ("Assurance", "assurance"), ("Ruled out", "ruled_out"),
                       ("Runs by question and technique", "runs_by_question_and_technique")):
        lines += ["", f"## {title}", ""] + [f"- {k}: {n}" for k, n in m[key].items()]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    m = measures(*collect(args.root))
    print(json.dumps(m, indent=2) if args.json else markdown(m), end="")


if __name__ == "__main__":
    sys.exit(main())
