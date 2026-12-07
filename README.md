# Hunt-as-Code

A vendor-neutral YAML schema for recording threat hunts as structured,
machine-readable data: the hunt plan, every execution of it, and everything a
hunt produces (gaps, detections, environment knowledge and risks).

> **Status: draft v0.3 (pre-release).** Breaking changes are expected before
> 1.0. Feedback and issues are welcome.

## Why

Most hunt programmes record their work as documents: a write-up per hunt,
stored on a file share, read once and rarely reused. That makes it hard to
answer basic questions such as which techniques were hunted recently, what the
hunt found missing, or whether a proposed detection was ever built. It is
harder still for an automated or agent-assisted pipeline, which needs to read
prior hunts as context and write new ones safely.

Hunt-as-Code treats a hunt like detection-as-code treats a rule:

- **Structured:** every field a program depends on is typed and validated.
- **Versioned:** records live in Git, with an append-only history.
- **Linked:** hunts, runs and outcomes reference each other by stable IDs.
- **Measurable:** coverage, outcomes and grades are fields, not prose, and
  every conclusion states how strong it is.
- **Safe for automation:** content that an attacker can influence is labelled
  and isolated, so agents that read past hunts cannot be steered by it.

It follows the [PEAK threat hunting framework](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html)
(Prepare, Execute, Act with Knowledge) and its three hunt types: hypothesis,
baseline and model-assisted (M-ATH). Version 0.3 extends PEAK with methods
borrowed from fields that face the same problem of finding something rare and
hidden: detection probability from search and rescue and wildlife ecology,
positive controls from laboratory science, assurance levels from auditing,
separate likelihood and confidence from intelligence analysis, blind analysis
from particle physics, and control-chart baselines from quality engineering.

## What a clean result means

A hunt that finds nothing is only as good as the search behind it. Each v0.3
run records:

- **positive controls:** known-bad data each query was shown to match;
- **detection probability per segment:** coverage x control recall, so 19 of
  23 hosts reporting and 4 of 5 planted events matched gives 0.66;
- **a conclusion in three parts:** assurance (reasonable, limited or none),
  likelihood (seven fixed terms) and confidence (level with a basis), plus a
  negative-form statement of what was not covered;
- **what was ruled out, and why:** benign activity, attacks a named control
  stopped, or what data was missing;
- **any change made to a query after approval**, so analysis cannot quietly
  bend to the data.

A finding is `confirmed_malicious` only with independent confirmation from a
producer registered in `config/producers.yaml` and attested by a named human
other than the producer; reading the logs again cannot confirm what the logs
show.

## Core ideas

**Two core files per hunt.** A *definition* holds the reusable plan:
hypothesis, scope, data requirements and queries. A *run* records one
execution of a definition version: what was achieved, what was found, and a
fixed snapshot of every outcome it produced.

**Outcome kinds, each with its own lifecycle.** What a hunt produces
outlives the run that produced it, so each outcome is its own record:

| Kind | What it is | Typical next step |
| --- | --- | --- |
| `gap` | Something the organisation cannot see, or sees but does not detect well | Onboard data, or build a detection |
| `detection` | A new rule, a rule change, or confirmation that an existing rule already covers the behaviour | Work item on a detection backlog |
| `context_entry` | One fact about the environment (ownership, software, expected behaviour), promoted only after corroboration | Used to scope and score later hunts |
| `risk` | A risk the security team must raise to another function | Entry in a risk register |
| `baseline` | A versioned reference of normal, checked for poisoning before use and expired on a date | Judged against by later runs |

Two supporting kinds complete the model: `evidence` (isolated, untrusted
result rows for notable findings) and `dataset` (the data catalogue, including
which fields an attacker can control).

```mermaid
flowchart LR
    DEF["Hunt definition"] -->|1 to many| RUN["Hunt run"]
    RUN -->|notable only| EVD["Evidence"]
    RUN --> GAP["Gap"]
    RUN --> DET["Detection"]
    RUN --> CTX["Context entry"]
    RUN --> RSK["Risk"]
    RUN --> BSL["Baseline"]
    BSL -->|active only| DEF
    CTX -->|promoted only| DEF
    DS["Dataset"] --> DEF
```

**Vendor neutral.** No field name or enumerated value names a product. Query
languages appear only as values (`kql`, `spl`, `esql`, `sql`, `sigma`, ...).
External systems such as case management, work tracking or a risk register are
referenced through aliases declared in `config/systems.yaml`. Anything
implementation-specific goes in keys prefixed `x-`, which core validation
ignores.

## Repository layout

A Hunt-as-Code repository looks like this:

```text
config/
  systems.yaml          aliases for external systems and data stores
  scoring.yaml          notability weights, thresholds, risk matrix
  policy.yaml           evidence caps, context, assurance and confirmation policy
  producers.yaml        who can confirm a finding, and with what
schemas/<version>/      JSON Schema files for one version, one per kind and config file
hunts/<hunt-id>/
  hunt.yaml             hunt definition
  runs/<run-id>.yaml    run record, with its outcome snapshot
  runs/<run-id>.md      generated report (never hand-edited)
evidence/<run-id>/<evidence-id>.yaml
baselines/<baseline-id>.yaml
context/<subject-type>/<context-id>.yaml
gaps/<gap-id>.yaml
detections/<detection-id>.yaml
risks/<risk-id>.yaml
datasets/<dataset-id>.yaml
```

Record IDs are a kind prefix plus a [ULID](https://github.com/ulid/spec), for
example `hunt-01M8K96NR073XRWWKKD7PR53DW`. ULIDs sort by time and do not
collide when several writers work on parallel branches.

**Entities with strong and weak identifiers.** Findings, finding groups and
detection entity mappings share one entity model, adapted from
[Microsoft's entity reference](https://learn.microsoft.com/en-us/azure/sentinel/entities)
with vendor-neutral names. Each entity declares whether its identifiers are
strong (unique, safe to merge) or weak (not guaranteed unique), and the schema
rejects a strong claim that its identifiers do not support.

**Policy in config, ceilings in the schema.** Organisation choices, such as how
many result rows a notable finding may embed, live in `config/policy.yaml`.
The schemas fix hard ceilings above the defaults, so caps can be raised within
a margin without forking the schema.

## A taste of the format

A hypothesis hunt asks a test question with rule-based queries, sets a
detection goal, and lists the benign explanation it must rule out:

```yaml
peak_type: hypothesis
question: test
technique: rule
detection_goal: {target_pod: 0.8, period_days: 70, behaviour: PHP workers spawning shells or download tools}
stop_rule: {goal_met: true, budget: true}
peak:
  hypothesis: An internet-facing PHP web server was exploited through PHP2Shell, and the
    PHP worker process then spawned a shell, interpreter or download tool.
  rationale: The bug gives code execution inside the PHP runtime.
  met_hypothesis:
  - A PHP worker child process downloads or executes a file from a public host
  null_hypothesis:
  - No shell, interpreter or downloader children of PHP workers in the achieved lookback
  alternatives:
  - id: alt-1
    explanation: Deployment hooks legitimately run bash from PHP workers during releases.
    discriminating_evidence: Executions line up with an approved change record.
attack:
  release: v18
  techniques:
  - {technique: 'attack:T1190', tactics: ['attack:TA0001']}
  - {technique: 'attack:T1059.004', tactics: ['attack:TA0002']}
```

A run's conclusion carries its own strength:

```yaml
assessment:
  pod:
  - segment: {entity_type: host, data_type: endpoint}
    coverage: {reporting: 19, expected: 23}
    recall: {matched: 4, planted: 5}
    pod: 0.66
  detection_goal_met: false
outcome:
  result: confirmed
  assurance: limited
  likelihood: almost_certain
  confidence: {level: high, basis: Confirmed by disk forensics; the hunt reached 19 of 23 hosts}
```

And its outcome snapshot stays fixed while each record's live status moves on:

```yaml
outcomes:
  detections:
  - id: det-01M8NVMA1GK4526NTXPPAHVZ68
    title: PHP worker spawning shells or download tools on Linux
    type: new
    action: created
    status_at_run: proposed
```

## Documentation and example

- [`docs/specification.md`](docs/specification.md): the full draft
  specification, covering every kind, field, status and validation rule, and
  the design decisions behind them.
- [`examples/php2shell/`](examples/php2shell/): a complete **synthetic**
  repository with two hunts: a hypothesis hunt that confirms one compromise
  (with positive controls, detection probabilities, ruled-out entries and a
  forensic confirmation), and a characterise hunt that builds a baseline and
  finds nothing unexplained. Start with its [README](examples/php2shell/README.md).

## Validation

**Which source is normative.** The JSON Schemas are normative for structure:
field names, types, enumerated values and rules within one record. The
specification is normative for meaning, for rules across records and commits,
and for process. Where the two disagree on structure, the schema governs.

Two layers, both run by one command:

1. **JSON Schema** (`schemas/<version>/`, draft 2020-12): one schema per record
   kind and per config file. Each record is checked against the set its own
   `schema_version` names, so older runs stay valid as the schema moves on.
   Objects are closed except for `x-` keys, and status-dependent rules use
   `if`/`then`.
2. **Cross-record checks** (`tools/check_examples.py`): rules that need more
   than one record or external data:
   - ID formats, paths and uniqueness;
   - reference integrity, including declared system aliases;
   - ATT&CK technique and tactic pairs;
   - outcome snapshot integrity;
   - gap and detection fingerprints;
   - notability and escalation consistency;
   - evidence isolation and caps against `config/policy.yaml`;
   - the optional human-corroboration rule for context entries;
   - dissemination rules for generated reports;
   - for v0.3 records, rules C1 to C12: detection probability arithmetic,
     assurance and likelihood against the result, deviations, the
     confirmation gate, dropped detections, and baseline windows.

```sh
pip install -r requirements.txt
python3 tools/validate.py examples/php2shell
```

The same command is meant for repository CI and for any pipeline step that
writes records before it commits them.

A third check keeps the specification honest: every YAML example in
`docs/specification.md` is validated against the schemas. Examples may be
fragments, so missing fields and `<placeholder>` values are tolerated.

```sh
python3 tools/check_spec_examples.py
```

The conformance suite breaks each rule in turn and checks it is caught, and
proves valid edge cases still pass. CI runs it with the checks above.

```sh
python3 tests/conformance.py
```

## Tools

| Tool | What it does |
| --- | --- |
| `tools/validate.py` | Schema and cross-record validation |
| `tools/check_spec_examples.py` | Validates the specification's examples |
| `tools/migrate_v02.py` | Upgrades a v0.2 repository; runs are never migrated, and records that need a human are left at v0.2 and listed |
| `tools/metrics.py` | Programme measures computed from run records: control recall, predictive value of escalations, timeliness, detection probability by segment |
| `tools/export_athf.py` | Writes a run as an [ATHF](https://github.com/Nebulock-Inc/agentic-threat-hunting-framework) hunt file (LOCK Markdown with ATHF's verdict ladder), and prints the matching producer registry |

## Roadmap

| Item | Status |
| --- | --- |
| JSON Schema files for all kinds and config files | Done (v0.2.0) |
| Measured conclusions, confirmation gate, `baseline` kind, conformance tests | Done (v0.3.0) |
| Drift checks between baseline versions | To design |
| Calibration of likelihood judgements against escalation outcomes | Needs real runs |
| Randomised hunt scheduling | Deferred |
| Generate the specification's field tables from the schemas | Before v1.0 |
| Alignment with the Open Detection Standards project (IDs, relationships, field obligations) | At joint ratification |
| Finding groups that persist across runs, for campaign tracking | Open question |
| v1.0: schemas complete, two independent implementations validated | Target |

See [`CHANGELOG.md`](CHANGELOG.md) for what changed between drafts.

## Related work

- [PEAK threat hunting framework](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html):
  the hunt process this schema records.
- [HEARTH](https://github.com/THORCollective/HEARTH) (THOR Collective): a
  community library of PEAK-categorised hunt hypotheses.
- [Agentic Threat Hunting Framework](https://github.com/Nebulock-Inc/agentic-threat-hunting-framework)
  (Nebulock): Markdown hunt documentation using the LOCK pattern. Its verdict
  ladder and producer-based confirmation gate shaped S34 and S36, and
  `tools/export_athf.py` writes runs in its format.
- [MITRE ATT&CK](https://attack.mitre.org/): v18 introduced Detection
  Strategies and Analytics, which this schema uses as its coverage unit.

## License

To be decided before the first tagged release.
