# Hunt-as-Code

A vendor-neutral YAML schema for recording threat hunts as structured,
machine-readable data: the hunt plan, every execution of it, and everything a
hunt produces (gaps, detections, environment knowledge and risks).

> **Status: draft v0.2 (pre-release).** Breaking changes are expected before
> 1.0. Feedback and issues are welcome.

## Why

Many hunt programmes record their work as documents: a write-up per hunt,
stored on a file share, and rarely reused. That makes it hard to
answer basic questions such as which techniques were hunted recently, what the
hunt found missing, or whether a proposed detection was ever built. Often key metadata is captured and stored alongside a hunt but why not just store it all in hunt output itself?

It is harder still for an automated or agent-assisted pipeline, which needs to read
prior hunts as context and write new ones safely. 

Detection as Code has been a huge shift in the industry over the past few years and I fully expect Hunting as Code to follow the same route. There are many advantages and I likely don't have to wax lyrical about why producing structured output has benefits over unstructured results. But the main use cases are:

- Metrics, so many metrics (number of hunts per Mitre Technique, Number of queries per hunt, number of findings per quarter)
- Markdown reports can easily be extracted from these results
- Pretty Dashboards become much easier to produce with structured data
- Rerunning hunts becomes a programming problem not a "Where did I save all the queries from that Hunt we did 9 months ago problem"

Hunt-as-Code treats a hunt like detection-as-code treats a rule:

- **Structured:** every field a program depends on is typed and validated.
- **Versioned:** records live in Git, with an append-only history.
- **Linked:** hunts, runs and outcomes reference each other by stable IDs.
- **Measurable:** coverage, outcomes and grades are fields, not prose.
- **Safe for automation:** content that an attacker can influence is labelled
  and isolated, so agents that read past hunts cannot be steered by it.

It follows the [PEAK threat hunting framework](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html)
(Prepare, Execute, Act with Knowledge) and its three hunt types: hypothesis,
baseline and model-assisted (M-ATH).

## Core ideas

**Two core files per hunt.** 
- A *definition* holds the reusable plan: hypothesis, scope, data requirements and queries.
- A *run* records one execution of a definition version: what was achieved, what was found, and a
fixed snapshot of every outcome it produced.

**Four outcome kinds, each with its own lifecycle.** What a hunt produces
outlives the run that produced it, so each outcome is its own record:

| Kind | What it is | Typical next step |
| --- | --- | --- |
| `gap` | Something the organisation cannot see, or sees but does not detect well | Onboard data, or build a detection |
| `detection` | A new rule, a rule change, or confirmation that an existing rule already covers the behaviour | Work item on a detection backlog |
| `context_entry` | One fact about the environment (ownership, software, expected behaviour), promoted only after corroboration | Used to scope and score later hunts |
| `risk` | A risk the security team must raise to another function | Entry in a risk register |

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
schemas/                JSON Schema files, one per kind (planned)
hunts/<hunt-id>/
  hunt.yaml             hunt definition
  runs/<run-id>.yaml    run record, with its outcome snapshot
  runs/<run-id>.md      generated report (never hand-edited)
evidence/<run-id>/<evidence-id>.yaml
context/<subject-type>/<context-id>.yaml
gaps/<gap-id>.yaml
detections/<detection-id>.yaml
risks/<risk-id>.yaml
datasets/<dataset-id>.yaml
```

Record IDs are a kind prefix plus a [ULID](https://github.com/ulid/spec), for
example `hunt-01M8K96NR073XRWWKKD7PR53DW`. ULIDs sort by time and do not
collide when several writers work on parallel branches.

## A taste of the format

A hypothesis hunt's PEAK block, with ATT&CK techniques paired with the tactics
they are hunted under:

```yaml
peak_type: hypothesis
peak:
  hypothesis: An internet-facing PHP web server was exploited through PHP2Shell, and the
    PHP worker process then spawned a shell, interpreter or download tool.
  rationale: The bug gives code execution inside the PHP runtime.
  met_hypothesis:
  - A PHP worker child process downloads or executes a file from a public host
  null_hypothesis:
  - No shell, interpreter or downloader children of PHP workers in the achieved lookback
attack:
  release: v18
  techniques:
  - {technique: 'attack:T1190', tactics: ['attack:TA0001']}
  - {technique: 'attack:T1059.004', tactics: ['attack:TA0002']}
```

And a run's outcome snapshot, which stays fixed while each record's live
status moves on:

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
- [`examples/php2shell/`](examples/php2shell/): a complete **synthetic** hunt
  with its run, evidence, four gaps, three detections, five context entries,
  two risks, five datasets and a generated report. Start with its
  [README](examples/php2shell/README.md).

## Validation

`tools/check_examples.py` implements the specification's cross-record rules
that JSON Schema alone cannot express:

- ID formats, paths and uniqueness;
- reference integrity, including declared system aliases;
- review fields wherever a status records a human approval;
- ATT&CK technique and tactic pairs;
- outcome snapshot integrity;
- gap and detection fingerprints;
- notability and escalation consistency;
- evidence isolation;
- dissemination rules for generated reports.

```sh
pip install pyyaml
python3 tools/check_examples.py examples/php2shell
```

Per-kind JSON Schema files (draft 2020-12) are the next milestone.

## Roadmap

| Item | Status |
| --- | --- |
| JSON Schema files for all kinds and both config files | Next |
| `baseline` kind: versioned baselines with drift and poisoning checks | Decided, fields to design |
| Composite confidence score behind human-in-the-loop gates | To design |
| Alignment with the Open Detection Standards project (IDs, relationships, field obligations) | At joint ratification |
| Finding groups that persist across runs, for campaign tracking | Open question |
| v1.0: schemas complete, two independent implementations validated | Target |

See [`CHANGELOG.md`](CHANGELOG.md) for what changed between drafts.

## Related work

- [PEAK threat hunting framework](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html):
  the hunt process this schema records.
- [HEARTH](https://github.com/THORCollective/HEARTH) (THOR Collective): a
  community library of PEAK-categorised hunt hypotheses.
- [Agentic Threat Hunting Framework](https://pypi.org/project/agentic-threat-hunting-framework/)
  (Nebulock): markdown hunt documentation using the LOCK pattern.
- [MITRE ATT&CK](https://attack.mitre.org/): v18 introduced Detection
  Strategies and Analytics, which this schema uses as its coverage unit.

## License

To be decided before the first tagged release.
