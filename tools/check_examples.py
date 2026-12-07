#!/usr/bin/env python3
"""Reference checks for a Hunt-as-Code repository (schema v0.2 and v0.3).

Implements the cross-record rules from the specification's "Validation and
write rules" section that JSON Schema alone cannot express: ID and path rules,
reference integrity, review-field obligations, ATT&CK pairs, snapshot
integrity, fingerprints, escalation consistency, evidence isolation and report
dissemination rules. Records at v0.3 also get rules C1 to C12 (arithmetic,
dates, config and other records). Per-record JSON Schema validation is in
tools/validate.py, which calls this module.

Usage: python3 tools/check_examples.py examples/php2shell
Requires: PyYAML
"""
import datetime
import hashlib
import os
import re
import sys

import yaml

SCHEMA_VERSIONS = {"0.2.0", "0.3.0"}
PREFIX = {"hunt": "hunt", "hunt_run": "run", "evidence": "evd", "context_entry": "ctx", "gap": "gap",
          "detection": "det", "risk": "rsk", "dataset": "ds", "baseline": "bsl"}
STATUS = {
    "hunt": {"draft", "proposed", "approved", "active", "retired", "superseded"},
    "hunt_run": {"queued", "preparing", "executing", "acting", "needs_human", "completed", "abandoned", "failed"},
    "evidence": {"sealed", "redacted", "disposed"},
    "context_entry": {"candidate", "promoted", "rejected", "expired", "superseded", "revoked"},
    "gap": {"open", "triaged", "accepted", "in_progress", "resolved", "verified", "rejected", "wont_fix", "duplicate"},
    "detection": {"proposed", "accepted", "in_progress", "implemented", "verified", "rejected", "duplicate", "retired"},
    "risk": {"proposed", "raised", "accepted", "mitigating", "mitigated", "transferred", "closed", "rejected"},
    "dataset": {"active", "degraded", "missing", "retired"},
    "baseline": {"draft", "validated", "active", "expired", "retired"},
}
REVIEW_REQUIRED = {
    "hunt": {"approved", "active"},
    "gap": {"accepted", "wont_fix"},
    "detection": {"accepted", "in_progress", "implemented", "verified", "retired"},
    "risk": {"raised", "accepted", "mitigating", "mitigated", "transferred", "closed"},
    "baseline": {"validated", "active"},
}
RESERVED_NS = {"attack", "cve", "url"}
# Subset of the pinned ATT&CK release used by the example. Real CI loads the full release data.
ATTACK_TACTICS = {"T1190": {"TA0001"}, "T1059.004": {"TA0002"}, "T1105": {"TA0011"},
                  "T1505.003": {"TA0003"}, "T1595.002": {"TA0043"}, "T1071.001": {"TA0011"}}
ID_RE = re.compile(r"^(hunt|run|evd|ctx|gap|det|rsk|ds|fnd|bsl|rul)-[0-9A-HJKMNP-TV-Z]{26}$")
REF_FIELDS = {"target", "ref", "escalation_ref", "target_rule"}

errors = []
def err(path, msg):
    errors.append(f"{path}: {msg}")

def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()

def walk(obj, fn, key=None):
    if isinstance(obj, dict):
        for k, v in obj.items():
            walk(v, fn, k)
    elif isinstance(obj, list):
        for v in obj:
            walk(v, fn, key)
    else:
        fn(key, obj)

def main(root):
    systems = yaml.safe_load(open(os.path.join(root, "config", "systems.yaml")))
    scoring = yaml.safe_load(open(os.path.join(root, "config", "scoring.yaml")))
    policy = yaml.safe_load(open(os.path.join(root, "config", "policy.yaml")))
    aliases = set(systems["systems"]) | set(systems.get("stores", {}))
    records, texts = {}, {}
    for dirpath, _, files in os.walk(root):
        for f in files:
            p = os.path.join(dirpath, f)
            rel = os.path.relpath(p, root)
            text = open(p, encoding="utf-8").read()
            texts[rel] = text
            if any(ord(c) > 127 for c in text):
                err(rel, "non-ASCII content")
            if f.endswith(".yaml") and not rel.startswith("config"):
                try:
                    records[rel] = yaml.safe_load(text)
                except yaml.YAMLError as e:
                    err(rel, f"YAML error: {e}")

    by_id, inner_ids = {}, set()
    for rel, r in records.items():
        kind = r.get("kind")
        if kind not in PREFIX:
            err(rel, f"unknown kind {kind!r}"); continue
        for field in ["schema_version", "kind", "id", "title", "status", "created", "modified", "author", "tlp"]:
            if field not in r:
                err(rel, f"missing envelope field {field}")
        if r.get("schema_version") not in SCHEMA_VERSIONS:
            err(rel, f"schema_version {r.get('schema_version')} not one of {sorted(SCHEMA_VERSIONS)}")
        rid = r.get("id", "")
        if not ID_RE.match(rid) or not rid.startswith(PREFIX[kind] + "-"):
            err(rel, f"bad id {rid} for kind {kind}")
        if os.path.basename(rel)[:-5] != rid and kind != "hunt":
            err(rel, "file name does not match id")
        if kind == "hunt" and rel != os.path.join("hunts", rid, "hunt.yaml"):
            err(rel, "hunt definition must live at hunts/<id>/hunt.yaml")
        if rid in by_id:
            err(rel, f"duplicate id {rid}")
        by_id[rid] = (rel, r)
        if r.get("status") not in STATUS[kind]:
            err(rel, f"status {r.get('status')!r} not valid for {kind}")
        if r.get("author", {}).get("type") == "agent" and "provenance" not in r:
            err(rel, "agent-authored record without provenance")
        if kind not in ("hunt_run", "evidence") and "history" not in r:
            err(rel, "missing history")
        needs = r.get("status") in REVIEW_REQUIRED.get(kind, set())
        if kind == "context_entry" and r.get("status") == "promoted" and (
                r.get("effect") == "reduces_hunting" or "suppression" in r.get("permitted_uses", [])):
            needs = True
        if needs and not (r.get("reviewed_by") and r.get("reviewed_date")):
            err(rel, f"status {r['status']} requires reviewed_by and reviewed_date")
        if kind == "hunt_run":
            for f in r.get("findings", []) + r.get("finding_groups", []) + r.get("ruled_out", []):
                inner_ids.add(f["id"])

    # Reference integrity
    for rel, r in records.items():
        def check(key, val):
            if not isinstance(val, str):
                return
            if ID_RE.match(val) and val != r.get("id") and val not in by_id and val not in inner_ids:
                err(rel, f"unresolved reference {val}")
            if key in REF_FIELDS and ":" in val and not val.startswith(("http://", "https://")):
                ns = val.split(":", 1)[0]
                if ns not in RESERVED_NS and ns not in aliases:
                    err(rel, f"reference {val} uses undeclared alias {ns!r}")
        walk(r, check)
        # ATT&CK technique and tactic pairs
        def pairs(obj):
            if isinstance(obj, dict):
                if "technique" in obj and "tactics" in obj:
                    t = obj["technique"].split(":", 1)[1]
                    valid = ATTACK_TACTICS.get(t)
                    for ta in obj["tactics"]:
                        if valid is None or ta.split(":", 1)[1] not in valid:
                            err(rel, f"tactic {ta} not valid for {obj['technique']} at the pinned release")
                for v in obj.values():
                    pairs(v)
            elif isinstance(obj, list):
                for v in obj:
                    pairs(v)
        pairs(r)

    type_field = {"gaps": ("gap", "gap_type"), "detections": ("detection", "detection_type"),
                  "context": ("context_entry", None), "risks": ("risk", "risk_category"),
                  "baselines": ("baseline", "population")}
    w = scoring["notability"]["weights"]
    threshold = scoring["notability"]["threshold"]
    always = set(scoring["notability"]["always_escalate_classes"])
    for rel, r in records.items():
        kind = r["kind"]
        if kind == "hunt_run":
            # Snapshot integrity
            for group, entries in r.get("outcomes", {}).items():
                want_kind, tfield = type_field[group]
                for e in entries:
                    target = by_id.get(e["id"])
                    if not target or target[1]["kind"] != want_kind:
                        err(rel, f"snapshot {group} entry {e['id']} does not resolve to a {want_kind}")
                        continue
                    if want_kind == "baseline":
                        actual = target[1]["population"]["entity_type"]
                    else:
                        actual = target[1].get(tfield) if tfield else target[1]["assertion"]["predicate"]
                    if actual != e["type"]:
                        err(rel, f"snapshot {e['id']} type {e['type']} != record {actual}")
            # Escalation consistency
            for f in r.get("findings", []):
                c = f["notability"]["components"]
                n = round(sum(w[k] * c[k] for k in w), 2)
                if abs(n - f["notability"]["score"]) > 0.011:
                    err(rel, f"{f['id']} score {f['notability']['score']} != computed {n}")
                should = n >= threshold or f["class"] in always
                if should != (f.get("decision") == "escalated"):
                    err(rel, f"{f['id']} decision {f.get('decision')} inconsistent with score and class")
                if should and f["evidence"]["mode"] != "embedded":
                    err(rel, f"{f['id']} escalated but evidence not embedded")
            for g in r.get("finding_groups", []):
                if (g["score"] >= threshold) != (g["decision"] == "escalated"):
                    err(rel, f"group {g['id']} decision inconsistent with score")
            # Evidence isolation
            def no_rows(key, _):
                if key == "rows":
                    err(rel, "raw result rows found in a run record")
            walk(r, no_rows)
            # Executed hashes in evidence must match the run
            run_hashes = {q["query_id"]: q["executed_query_sha256"] for q in r["execution"]["queries"]}
            for erel, e in records.items():
                if e["kind"] == "evidence" and e["run_ref"] == r["id"] and e.get("purpose", "finding") == "finding":
                    for b in e["blocks"]:
                        if run_hashes.get(b["query_id"]) != b["executed_query_sha256"]:
                            err(erel, f"executed hash for {b['query_id']} does not match the run")
            # Report dissemination rules
            report = r.get("reporting", {}).get("report")
            text = texts.get(report, "") if report else ""
            if not text:
                err(rel, "generated report missing")
            else:
                if f"TLP:{r['tlp'].upper()}" not in text:
                    err(report, "report TLP marking missing or lower than the run")
                for gid, (_, g) in by_id.items():
                    if g["kind"] == "gap" and (gid in text or g["title"] in text):
                        err(report, f"report discloses gap details ({gid})")
        if kind == "context_entry" and policy["context"]["require_human_corroboration_for_reducing_entries"]:
            if r.get("status") == "promoted" and (r.get("effect") == "reduces_hunting"
                                                  or "suppression" in r.get("permitted_uses", [])):
                if not any(c.get("method") == "human" for c in r.get("corroboration", [])):
                    err(rel, "policy requires a human corroboration on promoted entries that reduce hunting")
        if kind == "evidence":
            caps, pol = r["caps"], policy["evidence"]
            if caps["max_rows_per_query"] > pol["max_rows_per_query"] or caps["max_cell_chars"] > pol["max_cell_chars"]:
                err(rel, "declared caps exceed config/policy.yaml")
            for b in r.get("blocks", []):
                if len(b["rows"]) > caps["max_rows_per_query"] or b["rows_embedded"] != len(b["rows"]):
                    err(rel, f"block {b['query_id']} exceeds its declared row cap or miscounts rows")
                def cell_len(key, val):
                    if key == "value" and isinstance(val, str) and len(val) > caps["max_cell_chars"]:
                        err(rel, f"block {b['query_id']} has a cell longer than its declared cap")
                walk(b["rows"], cell_len)
        if kind == "gap":
            keys = ["analytics", "attack_platforms", "environments", "applications", "asset_groups", "data_components"]
            parts = [r["gap_type"]] + [",".join(sorted(r["coverage_cell"][k])) for k in keys] + [""]
            if sha("|".join(parts)) != r["fingerprint"]:
                err(rel, "gap fingerprint does not match its coverage cell")
        if kind == "detection":
            impls = r.get("implementations") or []
            src = impls[0]["query"] if impls else (r.get("change") or {}).get("diff") or r["detection_type"]
            parts = [r["detection_type"], r.get("target_rule") or "", ",".join(sorted(r["attack"]["analytics"])),
                     sha(" ".join(src.split()))]
            if sha("|".join(parts)) != r["fingerprint"]:
                err(rel, "detection fingerprint does not match its content")

    producers_path = os.path.join(root, "config", "producers.yaml")
    producers = yaml.safe_load(open(producers_path)) if os.path.exists(producers_path) else None
    check_v03(records, by_id, policy, producers)

    print(f"Checked {len(records)} records under {root}")
    for e in errors:
        print("ERROR", e)
    print("OK" if not errors else f"{len(errors)} error(s)")
    return 1 if errors else 0

# ---------------------------------------------------------------- v0.3 rules C1 to C12
LIKELIHOOD = ["almost_no_chance", "very_unlikely", "unlikely", "roughly_even", "likely", "very_likely", "almost_certain"]
QUERY_ONLY = {"log_query", "dataset_query", "siem_search", "telemetry_review", "log_review", "sql_query"}


def ts(v):
    """One comparable text form for timestamps and dates, whether YAML parsed them or kept them as text."""
    if isinstance(v, datetime.datetime):
        v = v.astimezone(datetime.timezone.utc) if v.tzinfo else v
        return v.strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(v, datetime.date):
        return v.isoformat()
    return str(v)


def day(v):
    """The date part of a timestamp or date, for whole-day comparisons."""
    return ts(v)[:10]


def overlaps(a, b):
    return ts(a["start"]) < ts(b["end"]) and ts(b["start"]) < ts(a["end"])


def expected_pod(entry):
    cov = entry["coverage"]["reporting"] / entry["coverage"]["expected"]
    rec = entry["recall"]
    if rec == "unknown":
        return round(cov, 2)
    return round(cov * rec["matched"] / rec["planted"], 2)


def check_v03(records, by_id, policy, producers):
    v03 = {rel: r for rel, r in records.items() if str(r.get("schema_version", "")).startswith("0.3.")}
    if not v03:
        return
    if producers is None:
        err("config", "v0.3 records need config/producers.yaml")
        producers = {"producers": {}, "query_only_capabilities": []}
    query_only = QUERY_ONLY | set(producers.get("query_only_capabilities", []))
    registry = producers.get("producers", {})
    hunts = {r["id"]: r for r in v03.values() if r["kind"] == "hunt"}
    baselines = {r["id"]: (rel, r) for rel, r in v03.items() if r["kind"] == "baseline"}

    def confirmation_ok(rel, item):
        """C7. Returns True when the confirmation passes; reports each failure."""
        c = item.get("confirmation")
        if not c:
            return False
        ok = True
        prod = registry.get(c["produced_by"])
        if prod is None:
            err(rel, f"C7 {item['id']}: producer {c['produced_by']!r} is not in config/producers.yaml"); ok = False
        elif c["method"] not in prod["capabilities"]:
            err(rel, f"C7 {item['id']}: producer {c['produced_by']!r} has no capability {c['method']!r}"); ok = False
        if c["method"] in query_only:
            err(rel, f"C7 {item['id']}: {c['method']!r} only reads the log corpus and cannot confirm"); ok = False
        if policy.get("confirmation", {}).get("attestor_must_differ", True) and \
                c["attested_by"].split("/", 1)[1] == c["produced_by"]:
            err(rel, f"C7 {item['id']}: the attestor must be a person other than the producer"); ok = False
        if "first_seen" in item and ts(c["at"]) < ts(item["first_seen"]):
            err(rel, f"C7 {item['id']}: confirmation predates the activity it confirms"); ok = False
        return ok

    for rel, r in v03.items():
        if r["kind"] == "hunt_run":
            hunt = hunts.get(r["hunt_ref"]["id"])
            if hunt is None:
                err(rel, "run's hunt definition is not a v0.3 record")
                continue
            ex = r.get("execution", {})
            out = r.get("outcome", {})
            ass = r.get("assessment", {})
            controls = ex.get("positive_controls", [])
            # Control status agrees with its counts
            for c in controls:
                if c["status"] == "unavailable":
                    continue
                if c["matched"] > c["planted"]:
                    err(rel, f"C1 control on {c['query_id']}: matched exceeds planted")
                want = "pass" if c["matched"] == c["planted"] else "fail" if c["matched"] == 0 else "partial"
                if c["status"] != want:
                    err(rel, f"C1 control on {c['query_id']}: status {c['status']} should be {want}")
            # C1 and C2: detection probability arithmetic and coverage
            cov = {(c["entity_type"], c.get("data_type")): c for c in r.get("prepare", {}).get("coverage", [])}
            for p in ass.get("pod", []):
                seg = (p["segment"]["entity_type"], p["segment"]["data_type"])
                if p["recall"] != "unknown" and p["recall"]["matched"] > p["recall"]["planted"]:
                    err(rel, f"C1 segment {seg}: matched exceeds planted")
                elif abs(p["pod"] - expected_pod(p)) > 0.005:
                    err(rel, f"C1 segment {seg}: pod {p['pod']} != computed {expected_pod(p)}")
                pc = cov.get(seg)
                if pc is None or (pc["reporting"], pc["expected"]) != (p["coverage"]["reporting"], p["coverage"]["expected"]):
                    err(rel, f"C2 segment {seg}: coverage does not match prepare.coverage")
            # C3: goal met only when every segment reaches the target (Q1)
            goal = hunt.get("detection_goal")
            if goal:
                if "detection_goal_met" not in ass and ass.get("pod"):
                    err(rel, "C3 the hunt sets a detection goal but the run does not say whether it was met")
                elif "detection_goal_met" in ass:
                    met = bool(ass.get("pod")) and all(p["pod"] >= goal["target_pod"] for p in ass["pod"])
                    if ass["detection_goal_met"] != met:
                        err(rel, f"C3 detection_goal_met should be {met}: every segment must reach {goal['target_pod']}")
            elif "detection_goal_met" in ass:
                err(rel, "C3 detection_goal_met recorded but the hunt sets no detection goal")
            # C4: assurance
            result, assurance = out.get("result"), out.get("assurance")
            if result == "null_supported" and assurance not in ("limited", "reasonable"):
                err(rel, "C4 null_supported needs assurance limited or reasonable")
            if assurance == "none" and result not in ("inconclusive", "visibility_gap", "handed_over"):
                err(rel, f"C4 assurance none cannot support result {result}")
            if assurance == "reasonable":
                req = policy.get("assurance", {}).get("reasonable_requires", {})
                if req.get("detection_goal_met", True) and not ass.get("detection_goal_met"):
                    err(rel, "C4 reasonable assurance needs the detection goal met (config/policy.yaml)")
                if req.get("all_controls_pass", True) and not (controls and all(c["status"] == "pass" for c in controls)):
                    err(rel, "C4 reasonable assurance needs every positive control to pass (config/policy.yaml)")
                if any(c["status"] == "unavailable" for c in controls):
                    err(rel, "C4 assurance is capped at limited when a positive control is unavailable (Q6)")
            # C5: likelihood agrees with the result
            lk = out.get("likelihood")
            if lk in LIKELIHOOD:
                if result == "confirmed" and LIKELIHOOD.index(lk) < LIKELIHOOD.index("likely"):
                    err(rel, f"C5 result confirmed with likelihood {lk}")
                if result == "null_supported" and LIKELIHOOD.index(lk) > LIKELIHOOD.index("roughly_even"):
                    err(rel, f"C5 result null_supported with likelihood {lk}")
            # C6: executed templates match the definition unless a deviation is logged
            dev_ids = {d["query_id"] for d in r.get("deviations", [])}
            defs = {q["id"]: q for q in hunt["queries"]}
            for q in ex.get("queries", []):
                qd = defs.get(q["query_id"])
                impl = next((i for i in (qd or {}).get("implementations", []) if i["language"] == q["language"]), None)
                if impl is None:
                    err(rel, f"C6 {q['query_id']}: no {q['language']} implementation in the definition")
                    continue
                if sha(impl["query"]) != q["template_sha256"] and q["query_id"] not in dev_ids:
                    err(rel, f"C6 {q['query_id']}: ran a changed query without a deviations entry")
            for d in r.get("deviations", []):
                if d["narrowing"] and d["after_seeing_results"] and not d.get("reviewed_by"):
                    err(rel, f"C6 {d['query_id']}: narrowing change after seeing results needs reviewed_by")
            # C7 and C8: confirmation
            items = r.get("findings", []) + r.get("finding_groups", [])
            confirmed_ok = [i for i in items if i["class"] == "confirmed_malicious" and confirmation_ok(rel, i)]
            if result == "confirmed" and not confirmed_ok:
                err(rel, "C8 result confirmed needs a confirmed_malicious finding with a valid confirmation")
            # C9: references inside the run and to the definition
            alt_ids = {a["id"] for a in hunt["peak"].get("alternatives", [])}
            inner = {i["id"] for i in items}
            for ro in r.get("ruled_out", []):
                if ro.get("alternative_ref") and ro["alternative_ref"] not in alt_ids:
                    err(rel, f"C9 {ro['id']}: {ro['alternative_ref']} is not an alternative in the hunt definition")
                for k in ("finding", "finding_group"):
                    if k in ro["subject"] and ro["subject"][k] not in inner:
                        err(rel, f"C9 {ro['id']}: {k} {ro['subject'][k]} is not in this run")
            # C11: model windows and baseline windows
            if hunt["technique"] == "model":
                mw = r.get("model_windows")
                if not mw:
                    err(rel, "C11 model hunt run needs model_windows")
                elif overlaps(mw["training"], mw["scoring"]):
                    err(rel, "C11 training and scoring windows overlap")
            if hunt["question"] == "characterise" and r.get("status") == "completed":
                built_here = any(b["build"]["built_by_run"] == r["id"] for _, b in baselines.values())
                bref = r.get("baseline_ref")
                if not bref and not built_here:
                    err(rel, "C11 characterise run must use a baseline or build one")
                for _, b in baselines.values():
                    if b["build"]["built_by_run"] == r["id"]:
                        for w in b["build"]["windows"] + [b["monitoring"]["tuned_on"]]:
                            if overlaps(r["lookback"]["achieved"], w):
                                err(rel, "C11 the run's evaluation window overlaps the baseline it built")
                if bref:
                    b = baselines.get(bref["id"])
                    if b is None:
                        err(rel, f"C11 baseline {bref['id']} not found")
                    else:
                        b = b[1]
                        if b["version"] != bref["version"]:
                            err(rel, f"C11 baseline version {bref['version']} != record {b['version']}")
                        hunted = r["lookback"]["achieved"]
                        for w in b["build"]["windows"] + [b["monitoring"]["tuned_on"]]:
                            if overlaps(hunted, w):
                                err(rel, "C11 hunted window overlaps the baseline's build or tuning window")
                        v = b["validity"]
                        if day(hunted["start"]) < day(v["valid_from"]) or day(hunted["end"]) > day(v["valid_until"]):
                            err(rel, "C11 hunted window falls outside the baseline's validity")
                        if b["status"] != "active":
                            err(rel, f"C11 run uses baseline in status {b['status']}")
            # C12
            if r.get("stopped_by") == "goal_met" and not ass.get("detection_goal_met"):
                err(rel, "C12 stopped_by goal_met but the detection goal was not met")
        if r["kind"] == "baseline":
            ev = by_id.get(r["build"]["summary_ref"])
            if ev is None or ev[1].get("purpose") != "baseline_summary" or ev[1].get("baseline_ref") != r["id"]:
                err(rel, "C11 summary_ref must be baseline_summary evidence that points back to this baseline")
            if r["build"]["built_by_run"] not in by_id:
                err(rel, "C11 built_by_run does not resolve")
        if r["kind"] == "hunt" and r.get("question") == "characterise":
            active = [b for _, b in baselines.values() if b["metric"]["hunt_ref"] == r["id"] and b["status"] == "active"]
            if active and r.get("baseline_ref") not in {b["id"] for b in active}:
                err(rel, "hunt has an active baseline but baseline_ref does not point to it")
    # C10: dropped ideas are not proposed again silently
    parked = {r["fingerprint"]: r["id"] for r in v03.values()
              if r["kind"] == "detection" and r.get("disposition", {}).get("verdict") in ("drop", "recurring_hunt")}
    for rel, r in v03.items():
        if r["kind"] == "detection" and r["fingerprint"] in parked and parked[r["fingerprint"]] != r["id"]:
            if r.get("reconsiders", {}).get("detection") != parked[r["fingerprint"]]:
                err(rel, f"C10 matches dropped detection {parked[r['fingerprint']]}; cite it in reconsiders")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "examples/php2shell"))
