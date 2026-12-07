#!/usr/bin/env python3
"""Conformance tests for Hunt-as-Code v0.3.

Every validation rule (V1 to V11 in the schemas, C1 to C12 in the checker) is tested both
ways: the example repository must pass, and a copy with one targeted change must fail
with the expected message. A few pass cases prove that valid edge cases are accepted.

Each case copies examples/php2shell, edits parsed records (never raw text), and runs
tools/validate.py in a separate process, so one case cannot affect another.

Usage: python3 tests/conformance.py [-k <substring>] [-v]
Requires: PyYAML, jsonschema >= 4.18
"""
import argparse
import copy
import os
import shutil
import subprocess
import sys
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
EXAMPLE = os.path.join(ROOT, "examples", "php2shell")
V02_FIXTURE = os.path.join(HERE, "fixtures", "v0.2", "php2shell")
VALIDATE = os.path.join(ROOT, "tools", "validate.py")
sys.path.insert(0, os.path.join(ROOT, "tools"))
from validate import TextTimestampLoader  # noqa: E402


class Repo:
    """Parsed copy of a repository that a case may edit before it is written out."""

    def __init__(self, src):
        self.src, self.docs = src, {}
        for dirpath, _, files in os.walk(src):
            for f in files:
                if f.endswith(".yaml"):
                    p = os.path.join(dirpath, f)
                    self.docs[os.path.relpath(p, src)] = yaml.load(open(p), Loader=TextTimestampLoader)

    def find(self, kind, pred=lambda r: True):
        hits = [rel for rel, r in self.docs.items() if r.get("kind") == kind and pred(r)]
        assert len(hits) == 1, f"expected one {kind}, found {len(hits)}"
        return self.docs[hits[0]]

    def config(self, name):
        return self.docs[os.path.join("config", f"{name}.yaml")]

    def add(self, rel, doc):
        self.docs[rel] = doc

    def write(self, dst):
        shutil.copytree(self.src, dst)
        for rel, doc in self.docs.items():
            with open(os.path.join(dst, rel), "w") as fh:
                yaml.safe_dump(doc, fh, sort_keys=False, default_flow_style=False, width=100)


# ---------------------------------------------------------------- record finders
def php_hunt(repo):
    return repo.find("hunt", lambda r: r["question"] == "test")
def php_run(repo):
    return repo.find("hunt_run", lambda r: r["outcome"]["result"] == "confirmed")
def bl_hunt(repo):
    return repo.find("hunt", lambda r: r["question"] == "characterise")
def bl_run(repo):
    return repo.find("hunt_run", lambda r: r["outcome"]["result"] == "null_supported")
def baseline(repo):
    return repo.find("baseline")
def det_mod(repo):
    return repo.find("detection", lambda r: r["detection_type"] == "modify")
def det_new(repo):
    return repo.find("detection", lambda r: r["detection_type"] == "new")
def confirmed_finding(repo):
    return next(f for f in php_run(repo)["findings"] if f["class"] == "confirmed_malicious")
def ruled(repo, verdict):
    return next(x for x in php_run(repo)["ruled_out"] if x["verdict"] == verdict)


# ---------------------------------------------------------------- mutations
def m_v1_hypothesis_characterise(r): php_hunt(r)["question"] = "characterise"
def m_v1_model_not_math(r): php_hunt(r)["technique"] = "model"
def m_v2_no_alternatives(r): del php_hunt(r)["peak"]["alternatives"]
def m_v2_characterise_goal(r):
    bl_hunt(r)["detection_goal"] = {"target_pod": 0.8, "period_days": 7, "behaviour": "Rare outbound destinations"}
def m_v3_empty_stop_rule(r): php_hunt(r)["stop_rule"] = {}

def make_math(r, validation=True, windows=None):
    h = bl_hunt(r)
    h["peak_type"], h["technique"] = "math", "model"
    h["peak"].update({"method": "clustering", "features": ["destination_rarity", "bytes_out"],
                      "training_window_days": 54, "scoring_window_days": 7, "threshold": 0.9})
    if validation:
        pits = ["sampling_bias", "label_inaccuracy", "data_snooping", "spurious_correlations",
                "biased_parameter_selection", "inappropriate_baseline", "inappropriate_performance_measures",
                "base_rate_fallacy", "lab_only_evaluation", "inappropriate_threat_model"]
        h["model_validation"] = {"label_source": "none", "base_rate": {"basis": "No labelled compromises in scope"},
                                 "attacker_influence": "high",
                                 "pitfalls": [{"pitfall": p, "status": "addressed"} for p in pits]}
    if windows:
        bl_run(r)["model_windows"] = windows
def m_v4_no_validation(r): make_math(r, validation=False)
def m_v4_missing_pitfall(r):
    make_math(r)
    bl_hunt(r)["model_validation"]["pitfalls"].pop()
W_TRAIN = {"start": "2026-08-01T00:00:00Z", "end": "2026-10-01T00:00:00Z"}
W_SCORE = {"start": "2026-10-01T00:00:00Z", "end": "2026-10-08T00:00:00Z"}
def p_model_hunt(r): make_math(r, windows={"training": W_TRAIN, "scoring": W_SCORE})
def m_c11_model_windows_overlap(r):
    make_math(r, windows={"training": W_TRAIN, "scoring": {"start": "2026-09-20T00:00:00Z", "end": "2026-10-08T00:00:00Z"}})
def m_c11_model_no_windows(r): make_math(r)

def m_v5_no_controls(r): del bl_run(r)["execution"]["positive_controls"]
def m_v5_no_pod(r): del bl_run(r)["assessment"]
def m_v6_no_assurance(r): del bl_run(r)["outcome"]["assurance"]
def m_v6_no_stopped_by(r): del bl_run(r)["stopped_by"]
def m_v6_no_protocol(r): del bl_run(r)["analysis_protocol"]
def m_v7_anv_no_control(r): del ruled(r, "attempted_not_vulnerable")["control"]
def m_v7_inconclusive_no_missing(r): ruled(r, "benign")["verdict"] = "inconclusive"
def m_v8_no_confirmation(r): del confirmed_finding(r)["confirmation"]
def m_v9_narrowing_flag(r): php_run(r)["deviations"][0]["diff_labels"] = ["added_exclusion"]
def m_v10_no_disposition(r): del det_mod(r)["disposition"]
def m_v10_drop_but_deployed(r): det_mod(r)["disposition"]["verdict"] = "drop"
def m_v10_time_box_no_revisit(r): det_mod(r)["disposition"]["verdict"] = "time_box"
def m_v11_failed_check_active(r): baseline(r)["build"]["cleanliness_checks"][0]["result"] = "fail"
def m_v11_high_influence_one_window(r): baseline(r)["build"]["windows"].pop()

def m_c1_wrong_pod(r): php_run(r)["assessment"]["pod"][0]["pod"] = 0.7
def m_c1_control_status(r): php_run(r)["execution"]["positive_controls"][0]["status"] = "pass"
def m_c2_coverage_mismatch(r): php_run(r)["assessment"]["pod"][0]["coverage"]["reporting"] = 20
def m_c3_goal_met_lie(r): php_run(r)["assessment"]["detection_goal_met"] = True
def m_c3_goal_met_without_goal(r): bl_run(r)["assessment"]["detection_goal_met"] = True
def m_c4_reasonable_without_goal(r): bl_run(r)["outcome"]["assurance"] = "reasonable"
def m_c4_null_with_none(r): bl_run(r)["outcome"]["assurance"] = "none"
def m_c5_null_but_likely(r): bl_run(r)["outcome"]["likelihood"] = "very_likely"
def m_c5_confirmed_but_unlikely(r): php_run(r)["outcome"]["likelihood"] = "unlikely"
def m_c6_no_deviation(r): del php_run(r)["deviations"]
def m_c6_narrowing_unreviewed(r):
    d = php_run(r)["deviations"][0]
    d.update({"diff_labels": ["added_exclusion"], "narrowing": True, "after_seeing_results": True})
def m_c7_unknown_producer(r): confirmed_finding(r)["confirmation"]["produced_by"] = "red-team"
def m_c7_missing_capability(r): confirmed_finding(r)["confirmation"]["method"] = "owner_confirmation"
def m_c7_query_only(r):
    r.config("producers")["producers"]["ir-team"]["capabilities"].append("log_query")
    confirmed_finding(r)["confirmation"]["method"] = "log_query"
def m_c7_self_attested(r): confirmed_finding(r)["confirmation"]["attested_by"] = "human/ir-team"
def m_c7_confirmed_before_seen(r): confirmed_finding(r)["confirmation"]["at"] = "2026-11-01T00:00:00Z"
def m_c8_capability_removed(r): r.config("producers")["producers"]["ir-team"]["capabilities"] = ["memory_forensics"]
def m_c9_bad_alternative(r): ruled(r, "benign")["alternative_ref"] = "alt-9"

NEW_DET_ID = "det-01M8P0000000000000000000AB"
def drop_and_repropose(r, cite):
    d = det_new(r)
    d["status"] = "rejected"
    d["disposition"] = {"verdict": "drop", "reason": "Too noisy for the value it adds at current coverage.",
                        "decided_by": "human/detection-lead-1", "decided_at": "2026-12-01T09:00:00Z"}
    again = copy.deepcopy(d)
    again.update({"id": NEW_DET_ID, "status": "proposed", "title": "PHP worker child processes (again)"})
    del again["disposition"]
    if cite:
        again["reconsiders"] = {"detection": d["id"], "changed_reason": "Coverage now includes the Partner API hosts."}
    r.add(os.path.join("detections", f"{NEW_DET_ID}.yaml"), again)
def m_c10_repropose_dropped(r): drop_and_repropose(r, cite=False)
def p_c10_repropose_with_citation(r): drop_and_repropose(r, cite=True)

def m_c11_window_overlaps_build(r): bl_run(r)["lookback"]["achieved"]["start"] = "2026-09-20T00:00:00Z"
def m_c11_version_mismatch(r): bl_run(r)["baseline_ref"] = {"id": baseline(r)["id"], "version": "9.9.9"}
def m_c11_outside_validity(r):
    bl_run(r)["baseline_ref"] = {"id": baseline(r)["id"], "version": "1.0.0"}
    baseline(r)["validity"]["valid_from"] = "2026-10-05"
def m_c11_hunt_not_pointing(r): del bl_hunt(r)["baseline_ref"]
def m_c12_goal_met_stop(r): php_run(r)["stopped_by"] = "goal_met"

def p_unavailable_control(r):
    run = bl_run(r)
    run["execution"]["positive_controls"] = [{"query_id": "q-b01", "status": "unavailable",
                                              "reason": "No safe way to plant outbound traffic on production hosts"}]
    run["assessment"]["pod"] = [{"segment": {"entity_type": "host", "data_type": "network"},
                                 "coverage": {"reporting": 19, "expected": 23}, "recall": "unknown",
                                 "pod": 0.83, "upper_bound": True}]
def m_q6_unknown_recall_not_bound(r):
    p_unavailable_control(r)
    del bl_run(r)["assessment"]["pod"][0]["upper_bound"]
def m_q6_reasonable_with_unavailable(r):
    p_unavailable_control(r)
    bl_run(r)["outcome"]["assurance"] = "reasonable"
def p_extension_key(r): php_run(r)["x-org-note"] = "Extension keys are allowed everywhere"
def m_unknown_version(r): baseline(r)["schema_version"] = "0.9.0"


# (name, rule, mutation or None, expected: 'pass' or a substring that must appear in the output)
CASES = [
    ("example passes", "-", None, "pass"),
    ("V1 hypothesis hunt asks characterise", "V1", m_v1_hypothesis_characterise, "question"),
    ("V1 model technique on a non-math hunt", "V1", m_v1_model_not_math, "peak_type"),
    ("V2 test hunt without alternatives", "V2", m_v2_no_alternatives, "alternatives"),
    ("V2 characterise hunt with a detection goal", "V2", m_v2_characterise_goal, "detection_goal"),
    ("V3 stop rule without a condition", "V3", m_v3_empty_stop_rule, "stop_rule"),
    ("V4 model hunt without validation", "V4", m_v4_no_validation, "model_validation"),
    ("V4 model validation missing a pitfall", "V4", m_v4_missing_pitfall, "pitfalls"),
    ("V4 model hunt with validation and windows", "V4", p_model_hunt, "pass"),
    ("V5 null result without positive controls", "V5", m_v5_no_controls, "positive_controls"),
    ("V5 null result without detection probability", "V5", m_v5_no_pod, "assessment"),
    ("V6 completed run without assurance", "V6", m_v6_no_assurance, "assurance"),
    ("V6 completed run without stopped_by", "V6", m_v6_no_stopped_by, "stopped_by"),
    ("V6 completed run without analysis protocol", "V6", m_v6_no_protocol, "analysis_protocol"),
    ("V7 blocked attempt without its control", "V7", m_v7_anv_no_control, "control"),
    ("V7 inconclusive without the missing field", "V7", m_v7_inconclusive_no_missing, "missing"),
    ("V8 confirmed_malicious without confirmation", "V8", m_v8_no_confirmation, "confirmation"),
    ("V9 narrowing label with narrowing false", "V9", m_v9_narrowing_flag, "True was expected"),
    ("V10 accepted detection without disposition", "V10", m_v10_no_disposition, "disposition"),
    ("V10 drop verdict on a deployed detection", "V10", m_v10_drop_but_deployed, "rejected"),
    ("V10 time_box without revisit_by", "V10", m_v10_time_box_no_revisit, "revisit_by"),
    ("V11 active baseline with a failed check", "V11", m_v11_failed_check_active, "'pass' was expected"),
    ("V11 high attacker influence, one window", "V11", m_v11_high_influence_one_window, "windows"),
    ("C1 detection probability miscalculated", "C1", m_c1_wrong_pod, "C1 segment"),
    ("C1 control status disagrees with counts", "C1", m_c1_control_status, "C1 control"),
    ("C2 coverage differs from prepare", "C2", m_c2_coverage_mismatch, "C2"),
    ("C3 goal reported met when a segment missed", "C3", m_c3_goal_met_lie, "C3 detection_goal_met should be"),
    ("C3 goal met recorded without a goal", "C3", m_c3_goal_met_without_goal, "C3 detection_goal_met recorded"),
    ("C4 reasonable assurance without the goal", "C4", m_c4_reasonable_without_goal, "C4 reasonable"),
    ("C4 null result with assurance none", "C4", m_c4_null_with_none, "C4 null_supported"),
    ("C5 null result rated very likely", "C5", m_c5_null_but_likely, "C5"),
    ("C5 confirmed result rated unlikely", "C5", m_c5_confirmed_but_unlikely, "C5"),
    ("C6 changed query without a deviation", "C6", m_c6_no_deviation, "C6 q-02"),
    ("C6 narrowing after results, unreviewed", "C6", m_c6_narrowing_unreviewed, "needs reviewed_by"),
    ("C7 producer not registered", "C7", m_c7_unknown_producer, "not in config/producers.yaml"),
    ("C7 method the producer lacks", "C7", m_c7_missing_capability, "has no capability"),
    ("C7 query-only method", "C7", m_c7_query_only, "cannot confirm"),
    ("C7 producer attests its own work", "C7", m_c7_self_attested, "attestor"),
    ("C7 confirmation before first seen", "C7", m_c7_confirmed_before_seen, "predates"),
    ("C8 confirmed result, confirmation invalid", "C8", m_c8_capability_removed, "C8"),
    ("C9 alternative not in the definition", "C9", m_c9_bad_alternative, "C9"),
    ("C10 dropped detection proposed again", "C10", m_c10_repropose_dropped, "C10"),
    ("C10 re-proposal that cites the drop", "C10", p_c10_repropose_with_citation, "pass"),
    ("C11 evaluation overlaps baseline build", "C11", m_c11_window_overlaps_build, "overlaps the baseline"),
    ("C11 baseline version mismatch", "C11", m_c11_version_mismatch, "baseline version"),
    ("C11 hunted window outside validity", "C11", m_c11_outside_validity, "validity"),
    ("C11 hunt ignores its active baseline", "C11", m_c11_hunt_not_pointing, "baseline_ref does not point"),
    ("C11 model run without windows", "C11", m_c11_model_no_windows, "needs model_windows"),
    ("C11 model training and scoring overlap", "C11", m_c11_model_windows_overlap, "windows overlap"),
    ("C12 stopped on goal that was not met", "C12", m_c12_goal_met_stop, "C12"),
    ("Q6 unavailable control, coverage as upper bound", "Q6", p_unavailable_control, "pass"),
    ("Q6 unknown recall not marked as upper bound", "Q6", m_q6_unknown_recall_not_bound, "upper_bound"),
    ("Q6 reasonable assurance with unavailable control", "Q6", m_q6_reasonable_with_unavailable, "capped at limited"),
    ("x- extension keys accepted", "-", p_extension_key, "pass"),
    ("unknown schema version refused", "-", m_unknown_version, "has no schema set"),
]


def run_case(src, mutate, workdir):
    repo = Repo(src)
    if mutate:
        mutate(repo)
    dst = os.path.join(workdir, "repo")
    repo.write(dst)
    out = subprocess.run([sys.executable, VALIDATE, dst], capture_output=True, text=True)
    shutil.rmtree(dst)
    return out.returncode, out.stdout + out.stderr


def migration_case(tmp, add_alternatives, want_code):
    """tools/migrate_v02.py on the v0.2 fixture: expected exit code, and a valid result."""
    src = os.path.join(tmp, "v02")
    repo = Repo(V02_FIXTURE)
    if add_alternatives:
        hunt = repo.find("hunt")
        hunt["peak"]["alternatives"] = [{"id": "alt-1", "explanation": "Deployment hooks run bash from PHP workers.",
                                         "discriminating_evidence": "Executions match an approved change record."}]
    repo.write(src)
    dst = os.path.join(tmp, "migrated")
    mig = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "migrate_v02.py"), src, dst],
                         capture_output=True, text=True)
    val = subprocess.run([sys.executable, VALIDATE, dst], capture_output=True, text=True)
    shutil.rmtree(src)
    shutil.rmtree(dst, ignore_errors=True)
    if mig.returncode != want_code:
        return False, f"migration exit code {mig.returncode}, expected {want_code}: {mig.stdout[-300:]}"
    if val.returncode != 0:
        return False, f"migrated repository does not validate: {val.stdout[-500:]}"
    return True, ""


ATHF_REQUIRED = ["hunt_id", "title", "status", "date", "hunter", "platform", "tactics", "techniques", "data_sources"]
ATHF_TACTICS = {"reconnaissance", "resource-development", "initial-access", "execution", "persistence",
                "privilege-escalation", "defense-evasion", "credential-access", "discovery", "lateral-movement",
                "collection", "command-and-control", "exfiltration", "impact"}


def athf_export_problems(tmp):
    """Check every exported run against the rules in ATHF's hunts/FORMAT_GUIDELINES.md (ATHF 0.25.0)."""
    import re
    problems = []
    out = os.path.join(tmp, "athf")
    os.makedirs(out, exist_ok=True)
    exporter = os.path.join(ROOT, "tools", "export_athf.py")
    cfg = yaml.safe_load(subprocess.run([sys.executable, exporter, EXAMPLE, "--athf-config"],
                                        capture_output=True, text=True).stdout)["provenance"]["producers"]
    query_only = {"log_query", "dataset_query", "siem_search", "telemetry_review", "log_review", "sql_query"}
    gap_ids = [d["id"] for d in Repo(EXAMPLE).docs.values() if d.get("kind") == "gap"]
    runs = [d["id"] for d in Repo(EXAMPLE).docs.values() if d.get("kind") == "hunt_run"]
    for run_id in runs:
        res = subprocess.run([sys.executable, exporter, EXAMPLE, run_id, "-o", out], capture_output=True, text=True)
        if res.returncode:
            problems.append(f"{run_id}: export failed: {res.stderr[-200:]}")
            continue
        path = res.stdout.strip()
        text = open(path).read()
        front = yaml.safe_load(text.split("---\n")[1])
        where = os.path.basename(path)
        problems += [f"{where}: missing {k}" for k in ATHF_REQUIRED if k not in front]
        if not re.fullmatch(r"[A-Z]+-\d+", str(front.get("hunt_id"))) or where != f"{front['hunt_id']}.md":
            problems.append(f"{where}: hunt_id must match ^[A-Z]+-\\d+$ and the file name")
        if front.get("hunt_type") not in ("hypothesis", "baseline", "model-assisted"):
            problems.append(f"{where}: hunt_type {front.get('hunt_type')!r}")
        if front.get("output_type") not in ("detection", "finding", "control_gap", "negative_finding", "inconclusive"):
            problems.append(f"{where}: output_type {front.get('output_type')!r}")
        problems += [f"{where}: tactic {t!r} not lowercase hyphenated" for t in front["tactics"] if t not in ATHF_TACTICS]
        for h in ("## LEARN", "## OBSERVE", "## CHECK", "## KEEP"):
            if h not in text:
                problems.append(f"{where}: missing LOCK heading {h}")
        for f in front.get("findings", []):
            if f["verdict"] not in ("confirmed", "suspected"):
                problems.append(f"{where}: {f['verdict']} routed to findings")
            if f["verdict"] == "confirmed":
                c = f.get("confirmation") or {}
                prod = cfg.get(c.get("produced_by"), {})
                if c.get("method") not in prod.get("capabilities", []) or c.get("method") in query_only:
                    problems.append(f"{where}: confirmed finding fails ATHF's producer gate")
                if not c.get("attested_by") or c.get("attested_by") == c.get("produced_by"):
                    problems.append(f"{where}: attestor must be a person other than the producer")
        for x in front.get("ruled_out", []):
            if x["verdict"] not in ("attempted_not_vulnerable", "benign", "inconclusive"):
                problems.append(f"{where}: {x['verdict']} routed to ruled_out")
            if x["verdict"] == "attempted_not_vulnerable" and not x.get("control"):
                problems.append(f"{where}: attempted_not_vulnerable without a control")
        problems += [f"{where}: discloses gap {g}" for g in gap_ids if g in text]
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-k", default="", help="only run cases whose name contains this")
    ap.add_argument("-v", action="store_true", help="print validator output for failing cases")
    args = ap.parse_args()
    failures, ran = 0, 0
    with tempfile.TemporaryDirectory() as tmp:
        cases = [("v0.2 records still validate", "-", None, "pass", V02_FIXTURE)] + \
                [(n, rule, m, e, EXAMPLE) for n, rule, m, e in CASES]
        for name, rule, mutate, expect, src in cases:
            if args.k not in name:
                continue
            ran += 1
            code, out = run_case(src, mutate, tmp)
            ok = (code == 0) if expect == "pass" else (code != 0 and expect in out)
            print(f"{'ok  ' if ok else 'FAIL'} {rule:4s} {name}")
            if not ok:
                failures += 1
                why = "expected to pass" if expect == "pass" else f"expected failure mentioning {expect!r}"
                print(f"     {why}; exit code {code}")
                if args.v:
                    print("     " + "\n     ".join(out.strip().splitlines()[:12]))
        if "migration" in "migration" + args.k:
            for name, add_alternatives, want in (("migration leaves an underivable hunt at v0.2", False, 2),
                                                 ("migration completes once alternatives exist", True, 0)):
                if args.k and args.k not in name:
                    continue
                ran += 1
                ok, detail = migration_case(tmp, add_alternatives, want)
                print(f"{'ok  ' if ok else 'FAIL'} mig  {name}")
                if not ok:
                    failures += 1
                    print(f"     {detail}")
        if not args.k or args.k in "athf export follows ATHF's documented rules":
            ran += 1
            problems = athf_export_problems(tmp)
            print(f"{'ok  ' if not problems else 'FAIL'} S40  athf export follows ATHF's documented rules")
            if problems:
                failures += 1
                print("     " + "\n     ".join(problems))
    print(f"{ran} case(s), {failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
