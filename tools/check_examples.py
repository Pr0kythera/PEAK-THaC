#!/usr/bin/env python3
"""Reference checks for a Hunt-as-Code repository (schema v0.2).

Implements the cross-record rules from the specification's "Validation and
write rules" section that JSON Schema alone cannot express: ID and path rules,
reference integrity, review-field obligations, ATT&CK pairs, snapshot
integrity, fingerprints, escalation consistency, evidence isolation and report
dissemination rules. Per-kind JSON Schema validation is not included yet.

Usage: python3 tools/check_examples.py examples/php2shell
Requires: PyYAML
"""
import hashlib
import os
import re
import sys

import yaml

SCHEMA_VERSION = "0.2.0"
PREFIX = {"hunt": "hunt", "hunt_run": "run", "evidence": "evd", "context_entry": "ctx", "gap": "gap",
          "detection": "det", "risk": "rsk", "dataset": "ds"}
STATUS = {
    "hunt": {"draft", "proposed", "approved", "active", "retired", "superseded"},
    "hunt_run": {"queued", "preparing", "executing", "acting", "needs_human", "completed", "abandoned", "failed"},
    "evidence": {"sealed", "redacted", "disposed"},
    "context_entry": {"candidate", "promoted", "rejected", "expired", "superseded", "revoked"},
    "gap": {"open", "triaged", "accepted", "in_progress", "resolved", "verified", "rejected", "wont_fix", "duplicate"},
    "detection": {"proposed", "accepted", "in_progress", "implemented", "verified", "rejected", "duplicate", "retired"},
    "risk": {"proposed", "raised", "accepted", "mitigating", "mitigated", "transferred", "closed", "rejected"},
    "dataset": {"active", "degraded", "missing", "retired"},
}
REVIEW_REQUIRED = {
    "hunt": {"approved", "active"},
    "gap": {"accepted", "wont_fix"},
    "detection": {"accepted", "in_progress", "implemented", "verified", "retired"},
    "risk": {"raised", "accepted", "mitigating", "mitigated", "transferred", "closed"},
}
RESERVED_NS = {"attack", "cve", "url"}
# Subset of the pinned ATT&CK release used by the example. Real CI loads the full release data.
ATTACK_TACTICS = {"T1190": {"TA0001"}, "T1059.004": {"TA0002"}, "T1105": {"TA0011"},
                  "T1505.003": {"TA0003"}, "T1595.002": {"TA0043"}}
ID_RE = re.compile(r"^(hunt|run|evd|ctx|gap|det|rsk|ds|fnd)-[0-9A-HJKMNP-TV-Z]{26}$")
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
        if r.get("schema_version") != SCHEMA_VERSION:
            err(rel, f"schema_version {r.get('schema_version')} != {SCHEMA_VERSION}")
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
            for f in r.get("findings", []) + r.get("finding_groups", []):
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
                  "context": ("context_entry", None), "risks": ("risk", "risk_category")}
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
                if e["kind"] == "evidence" and e["run_ref"] == r["id"]:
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

    print(f"Checked {len(records)} records under {root}")
    for e in errors:
        print("ERROR", e)
    print("OK" if not errors else f"{len(errors)} error(s)")
    return 1 if errors else 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "examples/php2shell"))
