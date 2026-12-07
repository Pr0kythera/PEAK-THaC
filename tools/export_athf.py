#!/usr/bin/env python3
"""Export a Hunt-as-Code run as an ATHF hunt file (LOCK Markdown with YAML frontmatter). S40.

The output is a generated view, like the run report: never edit it by hand; change the
records and export again. It follows the frontmatter fields, verdict ladder and LOCK
headings documented in ATHF's hunts/FORMAT_GUIDELINES.md (checked against ATHF 0.25.0).
It is tested against those documented rules, not by running ATHF's own validator.

Field mapping (Hunt-as-Code to ATHF):
  run id (ULID time)            -> hunt_id HAC-<milliseconds>, also the file name
  hunt peak_type                -> hunt_type (math -> model-assisted)
  hunt attack techniques        -> techniques, tactics (lowercase hyphenated names)
  scope attack_platforms        -> platform
  dataset names                 -> data_sources
  confirmed_malicious finding   -> findings, verdict confirmed, with its confirmation
  other findings and groups     -> findings, verdict suspected, confirmation null
  ruled_out entries             -> ruled_out, same verdict names; control becomes text
  outcome result                -> output_type
  assurance, likelihood, confidence, detection probability -> hunt_as_code block
Gap details are never exported, matching the report's dissemination rule.

To let ATHF credit a confirmed finding, its producer must also be declared in ATHF's
.athfconfig.yaml; --athf-config prints that section from config/producers.yaml.

Usage: python3 tools/export_athf.py <repo-root> <run-id> [-o <dir>] [--athf-config]
Requires: PyYAML
"""
import argparse
import datetime
import os
import sys

import yaml

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
TACTICS = {"TA0043": "reconnaissance", "TA0042": "resource-development", "TA0001": "initial-access",
           "TA0002": "execution", "TA0003": "persistence", "TA0004": "privilege-escalation",
           "TA0005": "defense-evasion", "TA0006": "credential-access", "TA0007": "discovery",
           "TA0008": "lateral-movement", "TA0009": "collection", "TA0011": "command-and-control",
           "TA0010": "exfiltration", "TA0040": "impact"}
PLATFORMS = {"linux": "Linux", "windows": "Windows", "macos": "macOS", "iaas": "Cloud", "saas": "SaaS",
             "office-suite": "Cloud", "identity-provider": "Identity", "containers": "Containers",
             "network-devices": "Network", "esxi": "ESXi"}
DOMAINS = {"Linux": "endpoint", "Windows": "endpoint", "macOS": "endpoint", "Network": "network",
           "Identity": "identity", "SaaS": "saas", "Containers": "containers"}
OUTPUT_TYPE = {"confirmed": "finding", "null_supported": "negative_finding", "visibility_gap": "control_gap",
               "inconclusive": "inconclusive", "handed_over": "inconclusive"}
CRITICALITY = {"confirmed_malicious": "high", "likely_malicious": "medium", "injection_attempt": "medium",
               "suspicious": "low"}


def athf_id(run_id):
    """HAC-<milliseconds> from the ULID's time component; ATHF ids must match ^[A-Z]+-\\d+$."""
    ms = 0
    for ch in run_id.split("-", 1)[1][:10]:
        ms = ms * 32 + CROCKFORD.index(ch)
    return f"HAC-{ms}"


def load_repo(root):
    by_id = {}
    for dirpath, _, files in os.walk(root):
        for f in files:
            if f.endswith(".yaml") and not os.path.relpath(dirpath, root).startswith("config"):
                doc = yaml.safe_load(open(os.path.join(dirpath, f)))
                by_id[doc["id"]] = doc
    return by_id


MAIN_IDENTIFIER = {"account": "name", "host": "hostname", "mailbox": "primary_address", "cloud_resource": "resource_id",
                   "security_group": "distinguished_name", "application": "name", "ip": "address", "network_range": "cidr",
                   "url": "url", "domain": "domain_name", "file": "name", "file_hash": "value", "process": "command_line",
                   "registry_key": "key", "registry_value": "name", "malware": "name", "mail_message": "message_id"}
ASSETS = ("host", "account", "mailbox", "cloud_resource", "security_group", "application")


def subject_text(entities):
    """ATHF's subject names what was affected: assets first, otherwise the evidence entities."""
    chosen = [e for e in entities if e["type"] in ASSETS] or entities
    parts = []
    for e in chosen:
        ids = e["identifiers"]
        parts.append(str(ids.get(MAIN_IDENTIFIER.get(e["type"], ""), next(iter(ids.values())))))
    return " / ".join(dict.fromkeys(parts))


def text(s):
    return " ".join(str(s).split())


def build(root, run_id):
    recs = load_repo(root)
    run = recs[run_id]
    hunt = recs[run["hunt_ref"]["id"]]
    datasets = sorted({recs[d]["name"] for q in hunt["data_requirements"] for d in q["datasets"] if d in recs})
    platforms = sorted({PLATFORMS.get(p, p.title()) for p in hunt["scope_template"].get("attack_platforms", [])})
    domains = {DOMAINS.get(p) for p in platforms} - {None}
    out = run["outcome"]

    findings = []
    for f in run.get("findings", []) + run.get("finding_groups", []):
        entry = {"subject": subject_text(f.get("entities", [])) or f.get("behaviour", f["id"]),
                 "verdict": "confirmed" if f["class"] == "confirmed_malicious" and f.get("confirmation") else "suspected",
                 "evidence": text(f["evidence"]["summary"] if "evidence" in f else f["summary"])}
        if f.get("escalation_ref"):
            entry["ticket"] = f["escalation_ref"]
        if entry["verdict"] == "confirmed":
            c = f["confirmation"]
            entry["confirmation"] = {"method": c["method"], "produced_by": c["produced_by"],
                                     "attested_by": c["attested_by"].split("/", 1)[1], "detail": text(c["detail"])}
        else:
            entry["confirmation"] = None
        findings.append(entry)
    ruled = []
    for x in run.get("ruled_out", []):
        subj = x["subject"]
        entry = {"subject": subject_text(subj["entities"]) if "entities" in subj else
                 subj.get("finding_group") or subj.get("finding"), "verdict": x["verdict"], "reason": text(x["reason"])}
        if x["verdict"] == "attempted_not_vulnerable":
            entry["control"] = f"{x['control']['name']} (verified: {x['control']['verified_by']})"
        if x["verdict"] == "inconclusive":
            entry["reason"] = f"{entry['reason']} Missing: {x['missing']}"
        ruled.append(entry)

    classes = [f["class"] for f in run.get("findings", []) + run.get("finding_groups", [])]
    crit = next((CRITICALITY[c] for c in CRITICALITY if c in classes), "info")
    completed = str(run["timeline"]["completed"])[:10]
    pods = run.get("assessment", {}).get("pod", [])
    front = {
        "hunt_id": athf_id(run["id"]), "title": run["title"], "status": "completed", "date": completed,
        "hunter": run["author"]["identity"], "hunt_type": {"math": "model-assisted"}.get(hunt["peak_type"], hunt["peak_type"]),
        "platform": platforms,
        "tactics": sorted({TACTICS[ta.split(":")[1]] for t in hunt["attack"]["techniques"] for ta in t["tactics"]}),
        "techniques": [t["technique"].split(":")[1] for t in hunt["attack"]["techniques"]],
        "data_sources": datasets, "related_hunts": [], "findings_count": len(findings),
        "findings": findings, "ruled_out": ruled,
        "technology_domain": domains.pop() if len(domains) == 1 else None,
        "data_sources_available": bool(run["prepare"]["feasible"]), "completed_date": completed,
        "output_type": OUTPUT_TYPE[out["result"]], "output_criticality": crit,
        "tags": list(hunt.get("tags", [])) + ["hunt-as-code"],
        "hunt_as_code": {"run": run["id"], "hunt": hunt["id"], "hunt_version": run["hunt_ref"]["version"],
                         "schema_version": run["schema_version"], "tlp": run["tlp"],
                         "assurance": out.get("assurance"), "likelihood": out.get("likelihood"),
                         "confidence": (out.get("confidence") or {}).get("level"),
                         "weakest_detection_probability": min((p["pod"] for p in pods), default=None)},
    }
    if front["technology_domain"] is None:
        del front["technology_domain"]

    peak = hunt["peak"]
    lines = [f"**TLP:{run['tlp'].upper()}** - generated from {run['id']}; do not edit by hand.", "",
             f"# {front['hunt_id']}: {run['title']}", "", "## LEARN: Prepare the Hunt", ""]
    if peak.get("hypothesis"):
        lines += ["### Hypothesis Statement", "", text(peak["hypothesis"]), "", text(peak.get("rationale", "")), ""]
    if peak.get("question"):
        lines += ["### Question", "", text(peak["question"]), ""]
    srcs = hunt.get("research", {}).get("sources", [])
    if srcs:
        lines += ["### Threat Context", ""] + [f"- [{s.get('publisher', s['url'])}]({s['url']})" for s in srcs] + [""]
    lines += ["## OBSERVE: Expected Behaviors", ""]
    lines += [f"- Supports the hypothesis: {text(m)}" for m in peak.get("met_hypothesis", [])]
    lines += [f"- Supports the null hypothesis: {text(m)}" for m in peak.get("null_hypothesis", [])]
    lines += [f"- Benign alternative ({a['id']}): {text(a['explanation'])} Told apart by: {text(a['discriminating_evidence'])}"
              for a in peak.get("alternatives", [])]
    if peak.get("deviation_rule"):
        lines += [f"- Deviation rule: {text(peak['deviation_rule'])}"]
    lb = run["lookback"]["achieved"]
    lines += ["", "## CHECK: Execute & Analyze", "",
              f"Window: {str(lb['start'])[:10]} to {str(lb['end'])[:10]}. Data sources: {', '.join(datasets)}.", ""]
    for c in run["prepare"].get("coverage", []):
        lines.append(f"- Coverage, {c['entity_type']} {c.get('data_type', '')}: {c['reporting']} of {c['expected']} reporting")
    for p in pods:
        rec = p["recall"]
        rtext = "recall unknown, upper bound" if rec == "unknown" else f"{rec['matched']} of {rec['planted']} planted events matched"
        lines.append(f"- Detection probability, {p['segment']['entity_type']} {p['segment']['data_type']}: {p['pod']} ({rtext})")
    for q in hunt["queries"]:
        impl = q["implementations"][0]
        lines += ["", f"### {q['id']}: {q['purpose']}", "", f"```{impl['language']}", impl["query"].rstrip(), "```"]
    lines += ["", "## KEEP: Findings & Response", "", text(out.get("statement") or out["summary"]), "",
              f"Result: {out['result']}; assurance {out.get('assurance')}; likelihood {out.get('likelihood')}; "
              f"confidence {(out.get('confidence') or {}).get('level')}."]
    snaps = run.get("outcomes", {})
    lines += ["", f"Outcomes: {len(snaps.get('detections', []))} detection(s), {len(snaps.get('gaps', []))} gap(s) "
                  "(details withheld), "
                  f"{len(snaps.get('risks', []))} risk(s), {len(snaps.get('baselines', []))} baseline(s)."]
    for fu in run.get("follow_ups", []):
        if fu.get("summary"):
            lines.append(f"- Next: {text(fu['summary'])}")
    body = "\n".join(lines) + "\n"
    head = yaml.safe_dump(front, sort_keys=False, default_flow_style=False, width=100)
    content = f"---\n{head}---\n\n{body}"
    # Never disclose gap details (the report rule): redact gap IDs and titles wherever they appear.
    for gid, g in recs.items():
        if g.get("kind") == "gap":
            content = content.replace(gid, "[a coverage gap, details withheld]").replace(g["title"], "[withheld]")
    return front["hunt_id"], content


def athf_config(root):
    prod = yaml.safe_load(open(os.path.join(root, "config", "producers.yaml")))
    section = {"provenance": {"producers": {n: {"capabilities": p["capabilities"]} for n, p in prod["producers"].items()}}}
    return yaml.safe_dump(section, sort_keys=False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("run_id", nargs="?")
    ap.add_argument("-o", "--out", default=".", help="directory for the exported file")
    ap.add_argument("--athf-config", action="store_true", help="print the .athfconfig.yaml provenance section")
    args = ap.parse_args()
    if args.athf_config:
        print(athf_config(args.root), end="")
        return 0
    if not args.run_id:
        ap.error("run_id is required unless --athf-config is given")
    hid, content = build(args.root, args.run_id)
    path = os.path.join(args.out, f"{hid}.md")
    with open(path, "w") as fh:
        fh.write(content)
    print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
