# Hunt-as-Code Schema Specification

Draft v0.2 - 4 December 2026

## Status and decisions

This is draft v0.2 of the Hunt-as-Code schema, revised after reviewing the synthetic sample hunt. The schema is vendor neutral: it names no product, and implementation details live in extension keys and in each implementation's own design documentation. It defines eight record kinds in YAML, validated by JSON Schema.

| # | Decision | Consequence |
| --- | --- | --- |
| S1 | Two core files per hunt: a definition (hypothesis, scope, queries) and one run record per execution. Each run keeps an immutable snapshot of every outcome it produced. | A run reads as complete on its own. Live status sits in the outcome records. |
| S2 | Outcomes have four parents, each its own record kind with a lifecycle: `gap`, `detection`, `context_entry` and `risk`. | A risk raised to a governance function is handled like a detection put on a backlog: proposed, tracked externally, closed. |
| S3 | The schema is vendor neutral. Implementation specifics go in `x-` extension keys, and external systems are named through aliases declared in repo config. | The same schema works with any SIEM, orchestration, work tracking or case management product. |
| S4 | Hypothesis hunts use `hypothesis`, `rationale`, `null_hypothesis` and `met_hypothesis`. | The separate confirm and refute criteria are folded into these fields. |
| S5 | Every record carries `reviewed_by` and `reviewed_date`, required whenever its status records a human approval. | Approval is evidenced on the record, and the full trail stays in `history`. |
| S6 | ATT&CK techniques carry the tactics they are hunted under. | A technique that serves several tactics records which ones this hunt covers. |
| S7 | Evidence is embedded for notable findings and summarised for the rest. One score threshold decides both escalation and embedding. Low-scoring findings are aggregated, not escalated. | Fixes the noise seen in the sample, where routine scanning became a case. |
| S8 | Evidence is kept indefinitely, governed by the organisation's records retention policy. | Evidence records support `redacted` and `disposed` states for when that policy acts. |
| S9 | The data catalogue is a record kind, `dataset`, in the same repo. | Dataset references resolve inside the same validation. |
| S10 | Legacy .docx hunt migration is out of scope. The archive starts fresh. | No migration fields or folder. |
| S11 | Records are validated by a linter workflow before commit, and by repository CI, both using the same JSON Schema files. | One definition of "valid" for agents and humans. |
| S12 | Run records store only the executed query hash, not the template hash. | The template is already pinned by query ID plus definition version. |
| S13 | Alignment with Open Detection Standards is deferred to a joint ratification once both projects are complete. | IDs, relationship names and field obligations here may change at ratification. |

Sample feedback items F1 to F11 are resolved as follows: F1 evidence kind added; F2 `asset_group` added; F3 store routing and slices added; F4 outcome kinds (S2); F5 coverage cells take lists; F6 per-segment lookback added; F7 `definition_patch` added; F8 aggregation and threshold (S7); F9 report generation enforces dissemination rules; F10 executed hash only (S12); F11 gates gain hold and release.

**S14 (4 Dec 2026):** baselines get their own record kind, `baseline`, approved one version at a time, with automated drift and poisoning checks (option B under Baselines). Its fields are still to be designed, so the eight kinds above do not include it yet.

## Design principles and prior art

The schema is machine-first and vendor neutral. Agents, dashboards, the coverage model and the report generator all read it, so every field a program depends on is typed, enumerated where possible, and validated. Human-readable reports are generated from the YAML, never maintained alongside it.

**Principles.**

1. **Structured over prose.** Free text is allowed only where judgement must be expressed, and it is always length-capped.
2. **Separate what changes at different rates.** Definitions change rarely, runs are written once, and outcome records change state over their lives. Each gets its own file.
3. **Trust travels with data.** Any field that can hold attacker-influenced content carries a trust label, and untrusted content is isolated from the fields later agents read.
4. **Provenance and review on every record.** Who or what wrote it, with which workflow, prompt and model version, and who approved it.
5. **Append-only history.** Records are corrected by new versions, never silently rewritten. Outcome records log every state change in `history`.
6. **Measurable by construction.** The fields that metrics and the coverage model need are required, so metrics never depend on parsing prose.
7. **Vendor neutral core, extensible edges.** No field name or enum value names a product. Query languages appear only as values (for example `kql`, `spl`, `esql`, `sql`, `sigma`). Implementation-specific data goes in keys prefixed `x-`, which core validation ignores. External systems are referenced through aliases defined in `config/systems.yaml`.

**Prior art reviewed.** Existing open hunt formats are written for human hunters first:

- Nebulock's [Agentic Threat Hunting Framework](https://pypi.org/project/agentic-threat-hunting-framework/0.5.2/) documents hunts as markdown using its LOCK pattern (Learn, Observe, Check, Keep), to keep a searchable repository of past investigations.
- THOR Collective's [HEARTH](https://github.com/THORCollective/HEARTH) is a library of 130+ hunt hypotheses, each categorised using PEAK.

This schema borrows their vocabulary (PEAK hunt types, and the learn-observe-check-keep flow mapped onto Prepare, Execute and Act). It adds what an automated pipeline needs: run records, lifecycle-managed outcomes, and trust labels on content.

## Object model

Each hunt has two core files: the definition and its runs. Everything a run produces either lives inside it (findings) or gets an outcome record with its own lifecycle (context, gaps, detections, risks). The run keeps a fixed snapshot of each outcome as it stood at the time.

```mermaid
flowchart TB
    DS["Dataset<br/>datasets/&lt;id&gt;.yaml"] -->|referenced by| DEF["Hunt definition<br/>hunts/&lt;id&gt;/hunt.yaml"]
    DEF -->|1 to many| RUN["Hunt run<br/>runs/&lt;run-id&gt;.yaml<br/>snapshot of outcomes"]
    RUN -->|notable only| EVD["Evidence<br/>evidence/&lt;run-id&gt;/"]
    RUN -->|creates or observes| OUT
    subgraph OUT["Outcome records"]
        CTX["Context entry"]
        GAP["Gap"]
        DET["Detection"]
        RSK["Risk"]
    end
    CTX -->|promoted only| DEF
    GAP -->|tracked in| EXT["Outside the repo<br/>work tracking, case management, risk register"]
    DET -->|tracked in| EXT
    RSK -->|raised to| EXT
```

Only promoted context flows back into hunt definitions. Raw evidence is read only by case triage, never by the agents that plan new hunts. Datasets are profiled in Prepare and referenced by definitions and runs.

## Repository layout, IDs and versioning

All records live in one Git repository with restricted access, because it holds the gap list and the org context store. Runs sit under their hunt; outcome records, evidence and datasets have their own trees.

```text
hunt-repo/
  config/
    systems.yaml                aliases for external systems and data stores
    scoring.yaml                notability weights and thresholds
  schemas/                      JSON Schema files, one per kind, versioned
  hunts/<hunt-id>/
    hunt.yaml                   hunt definition
    runs/<run-id>.yaml          run record, with its outcome snapshot
    runs/<run-id>.md            generated report (never hand-edited)
  evidence/<run-id>/<evidence-id>.yaml
  context/<subject-type>/<context-id>.yaml
  gaps/<gap-id>.yaml
  detections/<detection-id>.yaml
  risks/<risk-id>.yaml
  datasets/<dataset-id>.yaml
```

**System aliases.** Records never name a product. They name an alias, and `config/systems.yaml` says what kind of system each alias is. The organisation fills in its own products there, outside the schema.

```yaml
systems:
  case-mgmt:     {type: case_management}
  backlog:       {type: work_tracking, status_map: {<external state>: <gap or detection status>}}
  risk-register: {type: risk_register}
  change-mgmt:   {type: change_management}
  log-platform:  {type: log_platform}
  cmdb:          {type: asset_inventory}
stores:
  recent:   {system: log-platform, max_age_days: 30}
  retained: {system: log-platform, max_age_days: 365}
```

**IDs.** Every record ID is a kind prefix plus a [ULID](https://github.com/ulid/spec), for example `hunt-01JDXK7Q3V8M2N4P6R8T0W2Y4A`. ULIDs sort by creation time and do not collide when several workflows write on parallel branches. Each hunt also has a short `slug` for display.

| Kind | Prefix | Path |
| --- | --- | --- |
| Hunt definition | `hunt-` | `hunts/<id>/hunt.yaml` |
| Hunt run | `run-` | `hunts/<hunt-id>/runs/<id>.yaml` |
| Evidence | `evd-` | `evidence/<run-id>/<id>.yaml` |
| Context entry | `ctx-` | `context/<subject-type>/<id>.yaml` |
| Gap | `gap-` | `gaps/<id>.yaml` |
| Detection | `det-` | `detections/<id>.yaml` |
| Risk | `rsk-` | `risks/<id>.yaml` |
| Dataset | `ds-` | `datasets/<id>.yaml` |
| Finding (inside a run) | `fnd-` | Embedded in the run record |
| Query (inside a definition) | `q-` | Embedded in the hunt definition |

**Versioning.**

- `schema_version` on every record follows semantic versioning. A major bump requires a migration script in `schemas/`.
- Hunt definitions carry their own `version`. A change to scope or query logic is a minor bump; a change of PEAK type or core hypothesis is a major bump. Every run records the definition version it ran.
- A run is immutable once completed, with two exceptions that may only be added, never edited: `grading` and `escalation_outcomes`. CI enforces this.
- Outcome records (context entries, gaps, detections, risks) and datasets change state over time. Each change is appended to the record's `history`.

## Common envelope

Every record, of every kind, starts with the same envelope. Tooling can route, validate, audit and link any record without knowing its kind.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `schema_version` | semver string | Yes | Version of the schema for this kind |
| `kind` | enum: `hunt`, `hunt_run`, `evidence`, `context_entry`, `gap`, `detection`, `risk`, `dataset` | Yes | Selects the JSON Schema |
| `id` | string | Yes | Kind prefix plus ULID |
| `title` | string, max 120 | Yes | Human label |
| `status` | enum, per kind | Yes | Lifecycle state, defined in each kind's section |
| `created`, `modified` | RFC 3339 UTC timestamp | Yes | Set by the writer, checked in CI |
| `author` | object: `type` (`agent` or `human`), `identity` | Yes | `workflow/<name>` for agents, `human/<id>` for people |
| `provenance` | object: `pipeline_version`, `workflow`, `workflow_version`, `prompt_version`, `model`, `execution_ref` | Yes when `author.type` is `agent` | Makes every agent-written record reproducible |
| `reviewed_by` | identity string, `human/<id>` | When the status records a human approval (table below) | The person who approved the record in its current state |
| `reviewed_date` | RFC 3339 UTC timestamp | With `reviewed_by` | When that approval was given |
| `tlp` | enum: `clear`, `green`, `amber`, `amber+strict`, `red` | Yes | TLP 2.0 marking. Drives dissemination rules |
| `relationships` | list of `{type, target, note}` | No | Typed links to other records and external objects |
| `tags` | list of strings | No | Free labels, never used for logic |
| `history` | list of `{at, actor, change, from, to, note}` | Yes, except on `hunt_run` and `evidence` | Append-only change log, including every review |
| `x-*` | any | No | Implementation extensions, allowed at any level and ignored by core validation |

**When review fields are required.** `reviewed_by` and `reviewed_date` hold the latest approval. Earlier approvals remain in `history`, so a re-approved record keeps its full trail.

| Kind | Required when status is |
| --- | --- |
| `hunt` | `approved`, `active` |
| `context_entry` | `promoted`, if its effect is `reduces_hunting` or its permitted uses include `suppression` |
| `detection` | `accepted` and every later state |
| `risk` | `raised` and every later state |
| `gap` | `accepted`, `wont_fix` |

A hunt run has no review fields; its human assessment is `grading`.

**Relationship types** (enum): `instance_of`, `derived_from`, `references`, `supersedes`, `related_to`, `discovered`, `corroborates`, `contradicts`, `escalated_to`, `tracked_by`, `covers`, `uses_data`, `addresses`.

**Targets** are either an internal record ID (`hunt-...`, `ds-...`), a reserved namespace, or a system alias from `config/systems.yaml`:

| Form | Example | Points at |
| --- | --- | --- |
| Internal ID | `gap-01JDXN...` | Another record in the repo |
| `attack:` | `attack:T1190`, `attack:TA0001` | An ATT&CK object at the pinned release |
| `cve:` | `cve:CVE-2026-109618` | A CVE |
| `url:` | `url:https://...` | An external source, only in research fields |
| `<alias>:` | `case-mgmt:4821`, `backlog:18452`, `risk-register:R-0091`, `log-platform:rule/<id>` | An object in a system declared in `config/systems.yaml` |

CI rejects a target whose prefix is neither reserved nor a declared alias.

```yaml
schema_version: 0.2.0
kind: hunt
id: hunt-01JDXK7Q3V8M2N4P6R8T0W2Y4A
title: PHP2Shell exploitation of internet-facing PHP web servers
status: approved
created: 2026-11-29T09:12:00Z
modified: 2026-11-29T15:40:00Z
author: {type: agent, identity: workflow/hunt-research}
provenance:
  pipeline_version: 0.1.0
  workflow: hunt-research
  workflow_version: 9
  prompt_version: research-planner@2.4.0
  model: <model id>
  execution_ref: <execution id>
reviewed_by: human/hunt-lead-1
reviewed_date: 2026-11-29T15:40:00Z
tlp: amber
relationships:
  - {type: covers, target: "attack:T1190"}
history:
  - {at: 2026-11-29T09:12:00Z, actor: workflow/hunt-research, change: created, to: proposed}
  - {at: 2026-11-29T15:40:00Z, actor: human/hunt-lead-1, change: approved, from: proposed, to: approved}
```

The example is illustrative; values in angle brackets are placeholders.

## Hunt definition (`kind: hunt`)

A hunt definition is the reusable plan: why the hunt exists, what it tests, where and over what window, which data and queries it uses, and how a result is judged. It holds no results.

**Status values:** `draft`, `proposed`, `approved`, `active` (scheduled to repeat), `retired`, `superseded`. `approved` and `active` require `reviewed_by` and `reviewed_date`.

| Block | Required | Contents |
| --- | --- | --- |
| `slug`, `version` | Yes | Short display name; semantic version of this definition |
| `peak_type` | Yes | `hypothesis`, `baseline` or `math` |
| `origin` | Yes | `trigger` (`self_research`, `request`, `incident_followup`, `manual`), `request_ref`, and `topic`: name, type (`vulnerability`, `tool`, `actor`, `technique`, `behaviour`) and refs such as `cve:` and `attack:` |
| `research` | Yes for `self_research` | Sources (URL, tier 1 to 4, publisher, retrieved date, typed claims) and a prevalence snapshot (score, source confidence, each factor, weights version) |
| `peak` | Yes | Depends on `peak_type`; see the PEAK block below |
| `attack` | Yes | Pinned ATT&CK release; `techniques` as objects pairing each technique with the tactics it is hunted under; Detection Strategies and Analytics |
| `scope_template` | Yes | `environments` (organisation-defined values), ATT&CK platforms, applications, asset groups and identity groups as context entry references. Any `exclusions` must reference a promoted context entry |
| `lookback_policy` | Yes | Rule (`cve_disclosure`, `tool_availability`, `default_90`, `persistence_full`, `baseline_30_7`, `math`, `request`), anchor dates, per-asset end rule, `max_days` |
| `data_requirements` | Yes | Per ATT&CK data component: dataset references and required fields |
| `queries` | Yes | Portable core plus one or more implementations; see the query block below |
| `criteria` | Yes | `inconclusive_when` conditions and `notability_rules` |
| `schedule` | Yes for baseline and math | Cadence (`once`, `daily`, `weekly`, `monthly`) and next due date |
| `act_plan` | No | Expected outcome kinds and dissemination audience |

### PEAK block

For `peak_type: hypothesis`:

| Field | Type | Meaning |
| --- | --- | --- |
| `hypothesis` | string, max 500 | The testable statement: what the adversary did and what it would leave behind |
| `rationale` | string, max 500 | Why this hypothesis is worth testing here |
| `met_hypothesis` | list of conditions | Observations that support the hypothesis |
| `null_hypothesis` | list of conditions | Observations that support the hypothesis being false |

The first draft had this pairing split across two places: `peak.refuted_by`, and `criteria.confirm` with `criteria.refute`. The requested `met_hypothesis` corresponds to the old `criteria.confirm`, so it was there but in the wrong block. Both now live in `peak`, and `criteria` keeps only what is not part of the hypothesis.

**One rule that matters:** a hunt can conclude for the null hypothesis only if no `inconclusive_when` condition holds. Finding nothing is evidence of absence only when the data could have shown presence. Without that rule, missing telemetry would read as a clean result.

For `peak_type: baseline`: `question`, `metric`, `entity_keys`, `method` (`stack_count`, `frequency`, `percentile`, `time_series`), `normal_window_days`, `evaluation_window_days`, `deviation_rule`. For `peak_type: math`: `method`, `features`, `training_window_days`, `scoring_window_days`, `threshold`, `model_ref`. Both may also carry the four hypothesis fields when a specific deviation is suspected.

### ATT&CK block

Each technique records the tactics it is hunted under, because many techniques serve several tactics. Valid Accounts (T1078), for example, sits under Initial Access, Persistence, Privilege Escalation and Defense Evasion. A hunt for its use in initial access should not earn coverage credit under persistence.

```yaml
attack:
  release: v18
  techniques:
    - {technique: "attack:T1190", tactics: ["attack:TA0001"]}
    - {technique: "attack:T1059.004", tactics: ["attack:TA0002"]}
  detection_strategies: [<ids>]
  analytics: [<ids>]
```

CI checks every technique and tactic pair against the pinned release.

### Query block

Each query has a portable core and one or more implementations, one per query language or log platform:

- **core:** `id`, `purpose` (max 200 characters), `phase` (`prepare` or `execute`), `depends_on`, and a `logic_summary` in plain words, so the intent survives a platform change;
- **implementations:** `language` (a value such as `kql`, `spl`, `esql`, `sql`, `sigma`), `datasets` (references), `query`, `parameters`, `expected_columns` with types, `max_rows`, and `routing`.

`routing` is an ordered list of store aliases, each with an optional `max_age_days`. A window older than the first store's limit is split into slices and each slice goes to the store that holds it (F3). Parameters declare `name`, `type`, `source` (`builder`, `config` or `results`), and where relevant `from` and `escaping`. Values are inserted by the deterministic query builder, never written inline.

```yaml
schema_version: 0.2.0
kind: hunt
id: hunt-01JDXK7Q3V8M2N4P6R8T0W2Y4A
slug: php2shell-webserver-exploitation
version: 1.1.0
title: PHP2Shell exploitation of internet-facing PHP web servers
status: approved
reviewed_by: human/hunt-lead-1
reviewed_date: 2026-11-29T15:40:00Z
tlp: amber
peak_type: hypothesis
peak:
  hypothesis: >-
    An internet-facing PHP web server was exploited through PHP2Shell, leaving
    the PHP worker process spawning a shell or download tool.
  rationale: Successful exploitation executes as the PHP worker process.
  met_hypothesis:
    - A PHP worker child process downloads or executes a file from a public host
    - An executable is written to a temp directory by the PHP worker process tree
  null_hypothesis:
    - No shell, interpreter or downloader children of PHP workers across the achieved lookback
attack:
  release: v18
  techniques:
    - {technique: "attack:T1190", tactics: ["attack:TA0001"]}
    - {technique: "attack:T1059.004", tactics: ["attack:TA0002"]}
scope_template:
  environments: [cloud-a, cloud-b]
  attack_platforms: [linux]
  asset_groups: [ctx-<internet-facing-php-hosts>]
lookback_policy: {rule: cve_disclosure, anchors: {disclosure_date: 2026-10-21}, pre_disclosure_buffer_days: 30, max_days: 365}
data_requirements:
  - {data_component: <process creation>, datasets: [ds-<process-events>], required_fields: [ParentProcess, ProcessName, CommandLine]}
queries:
  - id: q-01
    purpose: PHP worker processes spawning shells or download tools
    phase: execute
    logic_summary: Child processes of PHP workers that are shells, interpreters or downloaders, grouped per host.
    implementations:
      - language: kql
        datasets: [ds-<process-events>]
        routing: [{store: recent, max_age_days: 30}, {store: retained}]
        parameters:
          - {name: window_start, type: datetime, source: builder}
          - {name: window_end, type: datetime, source: builder}
        max_rows: 2000
        expected_columns: [{name: DeviceName, type: string}, {name: Count, type: long}]
        query: |
          <query text in the implementation language, with {{window_start}} and {{window_end}} placeholders>
criteria:
  inconclusive_when: [Process telemetry missing or degraded on any in-scope host]
  notability_rules: [class at or above likely_malicious, any injection_attempt]
```

The example is illustrative; values in angle brackets are placeholders, and environment names are organisation-defined.

## Hunt run (`kind: hunt_run`)

A run record is one execution of one definition version: the scope and window actually achieved, every query run, the outcome and its confidence, the findings, a fixed snapshot of every outcome produced, the gate decisions and the budget spent. Coverage credit, metrics and grades attach here.

**Status values:** `queued`, `preparing`, `executing`, `acting`, `needs_human`, `completed`, `abandoned`, `failed`.

| Block | Required | Contents |
| --- | --- | --- |
| `hunt_ref` | Yes | Definition ID and the exact version run |
| `intake` | Yes | Request reference if triggered, priority snapshot with its components, scheduled slot |
| `timeline` | Yes | Timestamps for queued, each phase start, and completion |
| `scope_resolved` | Yes | Applications, groups, the context entries used (promoted only), host and identity counts, and named `segments` |
| `lookback` | Yes | `intended`, `achieved`, `achieved_by_segment` (per segment and data type: `full`, `partial` or `none`), and the reason for any shortfall (F6) |
| `prepare` | Yes | Per dataset reference: status (`ok`, `degraded`, `missing`), last event, retention, population of each required field. A `feasible` flag |
| `execution` | Yes | Iteration count, and per query: query ID, definition version, implementation language, `executed_query_sha256`, `parameters_used`, dry-run attempts with any fixer changes, and `slices` (store alias, window, status, row count, `partial` flag, duration) |
| `outcome` | Yes | `result` (`confirmed`, `null_supported`, `inconclusive`, `visibility_gap`, `handed_over`), a validated summary (max 1,000 characters), and the composite confidence with its components |
| `findings` | No | Individual findings; see below |
| `finding_groups` | No | Aggregated low-scoring findings (F8); see below |
| `outcomes` | Yes | The outcome snapshot: four lists, `gaps`, `detections`, `context` and `risks` |
| `reporting` | Yes | Report path, and dissemination: lists, TLP, time sent, and any hold with its reason |
| `gates` | Yes | One entry per gate decision: step, mode (`always`, `confidence`, `auto`), threshold, confidence, decision (`approve`, `reject`, `edit`, `escalate`, `hold`, `release`), actor, time, note (F11) |
| `budget` | Yes | Limits, consumption per dimension, any dimension exceeded, handover reference |
| `security` | Yes | Untrusted fields seen, injection-marker hits, egress-filter blocks, canary hits |
| `follow_ups` | No | Typed proposals: `definition_patch`, `new_hunt`, `re_hunt` |
| `grading` | Added after completion | Grader, scores from 1 to 5 for the five criteria, accept-without-review flag, comments, time |
| `escalation_outcomes` | Added after completion | Per escalated finding or group: external reference, verdict (`true_positive`, `benign_true_positive`, `false_positive`) and time |

**Why only the executed query hash (S12).** A run records `executed_query_sha256` and the `parameters_used`. The template is already identified by query ID plus definition version, and CI blocks edits to a definition without a version bump, so a template hash would duplicate that. The executed hash proves exactly what ran. Together with the parameters, it lets anyone rebuild and verify the query from the pinned definition.

### Outcome snapshot

Each list holds one entry per outcome record the run created or touched. The entries are fixed when the run completes; live status is read from the record itself.

| Field | Contents |
| --- | --- |
| `id` | The outcome record ID |
| `title` | Its title at the time |
| `type` | The record's own type field: gap type, detection type, context predicate or risk category |
| `action` | `created`, `observed` (seen again) or `updated` |
| `status_at_run` | The record's status when the run completed |

### Findings and finding groups

Each finding has an `id` (`fnd-` plus ULID), a `class` (`suspicious`, `likely_malicious`, `confirmed_malicious`, `injection_attempt`), a notability score with components, typed entities with trust labels, first and last seen, and `evidence` (`mode`: `embedded` or `summary`; summary; query IDs; evidence reference when embedded).

Escalation and embedding share one decision (S7). A finding at or above the threshold in `config/scoring.yaml` is escalated as its own case and its evidence is embedded. So is any finding of class `likely_malicious` or higher, or `injection_attempt`, whatever its score. Findings below the threshold join a `finding_group`, keyed by class, behaviour and source cluster. The group records counts, the entity set, first and last seen, and a summary. A group escalates as a whole only if its own score crosses the threshold, for example when volume or spread makes routine scanning notable.

```yaml
schema_version: 0.2.0
kind: hunt_run
id: run-01JDXM2B6C8D0E2F4G6H8J0K2M
status: completed
tlp: amber
hunt_ref: {id: hunt-01JDXK7Q3V8M2N4P6R8T0W2Y4A, version: 1.1.0}
lookback:
  intended: {start: 2026-09-21T00:00:00Z, end: 2026-11-30T06:00:00Z}
  achieved: {start: 2026-09-21T00:00:00Z, end: 2026-11-30T06:00:00Z}
  achieved_by_segment:
    - {segment: app-a, endpoint: full, web_access: full}
    - {segment: app-b-no-sensor, endpoint: none, web_access: none}
  reason: Four hosts in app-b have no endpoint sensor.
execution:
  iterations: 3
  queries:
    - query_id: q-01
      definition_version: 1.1.0
      language: kql
      executed_query_sha256: <hash>
      parameters_used: {window_start: 2026-09-21T00:00:00Z, window_end: 2026-11-30T06:31:00Z}
      dry_run: {status: ok, fixer_attempts: 0}
      slices:
        - {store: recent, window: {start: 2026-10-31T06:31:00Z, end: 2026-11-30T06:31:00Z}, status: ok, row_count: 9}
        - {store: retained, window: {start: 2026-09-21T00:00:00Z, end: 2026-10-31T06:31:00Z}, status: ok, row_count: 4}
outcome:
  result: confirmed
  confidence: {composite: 0.86, components: {model: 0.90, data_quality: 0.83, corroboration: 1.0}}
finding_groups:
  - id: fnd-01JDXQ...
    class: suspicious
    behaviour: php2shell-scanning
    findings: 6
    sources: 6
    score: 0.49
    decision: recorded
    summary: Six scanner IPs sent large POSTs with exploit-scanner user agents; no follow-on activity.
outcomes:
  gaps:
    - {id: gap-01JDXN..., title: Four hosts have no endpoint telemetry, type: visibility, action: created, status_at_run: open}
  detections:
    - {id: det-01JDXR..., title: PHP worker spawning shells on Linux, type: new, action: created, status_at_run: proposed}
  context:
    - {id: ctx-01JDXP..., title: Deployment hook runs bash from PHP workers, type: expected_behaviour, action: created, status_at_run: candidate}
  risks:
    - {id: rsk-01JDXS..., title: Host unpatched for 37 days after fix, type: exposure, action: created, status_at_run: proposed}
gates:
  - {step: dissemination, mode: confidence, decision: hold, actor: auto, at: 2026-11-30T09:40:00Z, note: Open escalation on an in-scope entity}
  - {step: dissemination, mode: always, decision: release, actor: human/hunt-lead-1, at: 2026-12-01T17:02:00Z}
follow_ups:
  - {type: definition_patch, query_id: q-02, change: Rename column to match dataset schema, source: fixer, reason: Dry run failed on an unknown column}
```

The example is abbreviated and uses fictitious values.

## Notability, escalation and evidence (`kind: evidence`)

Every finding gets a notability score from a predefined model. One threshold decides both whether the finding is escalated and whether its result rows are embedded as an evidence record (S7). The score is led by deterministic signals, so injected text cannot talk a finding out of being recorded.

### Notability score

```latex
N = 0.35\,k + 0.25\,d + 0.20\,a + 0.10\,r + 0.10\,m
```

| Term | Meaning | Values |
| --- | --- | --- |
| k | Finding class | `suspicious` 0.4, `likely_malicious` 0.7, `injection_attempt` 0.8, `confirmed_malicious` 1.0 |
| d | Deterministic signal strength | Known-bad indicator match 1.0; first seen in the environment or bottom-percentile rarity 0.6; rule pattern match only 0.5; none 0 |
| a | Asset or identity criticality, from promoted context only | Crown jewel or privileged identity 1.0; internet-facing 0.7; standard 0.3; unknown 0.5 |
| r | Corroboration | Two or more independent queries or datasets agree 1.0; a single query 0.5 |
| m | Model judgement from the quarantined reader | 0 to 1 |

**Decision.** With the starting threshold of 0.6 in `config/scoring.yaml`, a finding is escalated and embedded if N is 0.6 or more, if its class is `likely_malicious` or higher, if it is an `injection_attempt`, or if it matches a `notability_rules` entry in the definition. Anything else joins a finding group and keeps a summary only. The model term carries 10% of the weight and can only add: a manipulated model can cause extra escalation, which is bounded and visible, but cannot suppress a deterministic signal.

In the sample, routine scanning scored 0.49. Under this rule it becomes a recorded finding group instead of a case.

### Evidence record

Embedded rows go to `evidence/<run-id>/<evidence-id>.yaml`, never into the run record. Run records are what planning agents read for prior-hunt context, and raw rows contain attacker-controlled text, so keeping them apart stops the repository becoming a stored-injection channel.

**Status values:** `sealed` (written once, unchanged), `redacted` (content removed or masked under the retention policy, structure and hashes kept), `disposed` (content deleted; a tombstone remains with IDs, hashes and the disposal reason).

| Block | Required | Contents |
| --- | --- | --- |
| `run_ref`, `finding_ref` | Yes | The run and the finding or finding group this supports |
| `notability_score`, `embed_reason` | Yes | The score and the rules that caused embedding |
| `caps` | Yes | Rows per query and characters per cell applied |
| `blocks` | Yes, unless disposed | Per query: query ID, `executed_query_sha256`, window, total and embedded row counts, column list, and rows |
| `marker_scan` | Yes | Injection-marker hits, the action taken (`flagged_not_stripped`), and the effect on classification (always none) |
| `disposition` | When redacted or disposed | Policy reference, actor, time, and the hashes of the removed content |

**Cell handling.** At most 25 rows per query, limited to the query's expected columns. Each string cell is stored as `{value, trust}`, capped at 512 characters, with control, zero-width and bidirectional characters escaped. Cells with injection-marker hits also carry `markers`.

**Readers.** Only the escalation and case triage flow reads `evidence/`, through its own quarantined reader. Planning agents never do. Reports show the summary and a link, never raw cells. `evidence/` has tighter repository permissions than the rest, and keeps real identifiers because incident response needs them.

**Retention (S8).** Evidence is kept indefinitely and governed by the organisation's records retention policy. The schema supports that policy through the `redacted` and `disposed` states, not through a built-in expiry.

## Context entry (`kind: context_entry`)

A context entry is one typed assertion about one subject in the organisation, with its source, trust, corroboration and expiry. Entries start as `candidate` and influence nothing until promoted. Any entry whose effect would reduce hunting needs a human to promote it, and that person is recorded in `reviewed_by` and `reviewed_date`.

**Lifecycle:** `candidate` becomes `promoted` or `rejected`. A promoted entry later becomes `expired` (its validity lapsed), `superseded` (a newer entry replaced it) or `revoked` (found to be wrong or poisoned).

| Block | Required | Contents |
| --- | --- | --- |
| `subject` | Yes | `type` (`host`, `identity`, `application`, `asset_group`, `network_range`, `software`, `process`, `data_source`), a canonical `key` (an inventory ID, directory object ID, CIDR, or `<alias>:<id>`), and a display name |
| `assertion` | Yes | A `predicate` from a fixed list, plus a typed `value` |
| `effect` | Yes | `neutral`, `increases_hunting` or `reduces_hunting`. `reduces_hunting` always needs human promotion |
| `source` | Yes | `type` (`asset_inventory`, `vulnerability_management`, `identity_directory`, `endpoint_inventory`, `people_risk`, `case_management`, `knowledge_base`, `hunt_run`, `human`), a reference, `trust` (`trusted`, `semi_trusted`, `untrusted`), and `extracted_by` (`deterministic`, `reader_agent`, `human`) |
| `confidence` | Yes | 0 to 1 |
| `corroboration` | Yes for promotion | Checks: method (`deterministic_check`, `second_source`, `human`), reference, actor, time, result |
| `validity` | Yes | Observed time, TTL in days or valid-until, last confirmed time |
| `conflicts` | No | Entries that disagree. A trusted structured source wins; otherwise a human decides |
| `permitted_uses` | Yes | Any of `scoping`, `scoring`, `suppression`. `suppression` requires human promotion |

**Starter predicate list:** `owned_by`, `member_of`, `criticality_tier`, `crown_jewel`, `internet_facing`, `runs_software`, `approved_tool`, `expected_behaviour`, `data_source_present`, `business_hours`. New predicates are a schema change, not something an agent can invent. Whether baselines belong here is an open question.

**Starting TTLs** by predicate: software inventory 30 days, approved tools 90 days, ownership and criticality 180 days. An entry past its TTL drops out of use until reconfirmed.

```yaml
schema_version: 0.2.0
kind: context_entry
id: ctx-01JDXP4Q6R8S0T2V4W6X8Y0Z2A
title: Deployment hook runs bash from PHP workers on app-a hosts
status: candidate
tlp: amber
subject: {type: process, key: "cmdb:<application id>/deploy-hook.sh", display_name: deploy-hook.sh}
assertion:
  predicate: expected_behaviour
  value: {parent: php-fpm, child: bash, when: during approved change windows}
effect: reduces_hunting
source: {type: hunt_run, ref: run-01JDXM2B6C8D0E2F4G6H8J0K2M, trust: untrusted, extracted_by: reader_agent}
confidence: 0.7
corroboration:
  - {method: second_source, ref: "change-mgmt:CHG0041231", actor: workflow/context-check, at: 2026-11-30T09:05:30Z, result: match}
validity: {observed_at: 2026-11-30T09:05:00Z, ttl_days: 90}
permitted_uses: [scoping]
history:
  - {at: 2026-11-30T09:05:00Z, actor: workflow/hunt-act, change: created, to: candidate}
```

Its effect is `reduces_hunting`, so it stays a candidate, even with corroboration, until a human promotes it. Promotion would add `reviewed_by` and `reviewed_date`.

## Gap (`kind: gap`)

A gap is one coverage shortfall: something the organisation cannot see, or can see but does not detect well. It is identified by a deterministic fingerprint, can be rediscovered by any number of runs, and links to whatever remediates it: a detection record, a risk record, or a work item for data onboarding.

**Status values:** `open`, `triaged`, `accepted`, `in_progress`, `resolved`, `verified`, `rejected`, `wont_fix`, `duplicate`. `accepted` and `wont_fix` require review fields.

| Block | Required | Contents |
| --- | --- | --- |
| `gap_type` | Yes | `visibility` (data missing), `data_quality` (present but degraded), `detection_missing`, `detection_weakness` (a rule exists but misses the behaviour), `process` |
| `coverage_cell` | Yes | Lists (F5): `analytics`, `attack_platforms`, `environments`, `applications`, `asset_groups`, `data_components`, and `techniques` with their tactics |
| `fingerprint` | Yes | SHA-256 over gap type, the sorted values of every cell list, and any target rule, computed by the pipeline, never by a model |
| `priority` | Yes | Score and components, recomputed on each observation |
| `observations` | Yes | One entry per run that saw the gap: run reference, time, short detail |
| `remediation` | Yes once triaged | Entries of `kind` (`onboard_data`, `fix_parser`, `extend_retention`, `detection`, `risk`) with a reference (a `det-` or `rsk-` record, or a work item alias) and a summary |
| `work_item` | Once raised | Alias reference, current external status, last sync time |
| `verification` | For `verified` | How the fix was confirmed: a re-hunt run, an emulation test, or true-positive history |

**Deduplication on each new observation.**

- **Fingerprint matches an open or in-progress gap:** append the observation and recompute priority.
- **The new cell is a subset of an open gap's cell, with the same type and analytics:** treat it as the same gap and append the observation. With list-valued cells, an exact hash alone would miss a narrower sighting of a gap already recorded.
- **Matches a gap rejected or won't-fix within the last 90 days:** append, and reopen only if priority rose past the configured margin.
- **Matches a `resolved` or `verified` gap:** a regression. Raise a new `detection_weakness` gap linked with `related_to`.
- **No match:** create the gap.

**External status.** Status changes from a work tracking system are mapped through a `status_map` declared for that alias in `config/systems.yaml`. Product-specific state names live there, not in the schema.

**Coverage credit.** A gap earns nothing by itself. Credit comes from the records that remediate it: an implemented or verified detection, or onboarded data confirmed by a later run's Prepare checks.

## Detection (`kind: detection`)

A detection record is one detection outcome of a hunt: a new rule to build, an existing rule to change or retire, or confirmation that an existing rule already covers the hunted behaviour well. It holds the proposed logic, its backtest and its delivery status.

**Status values:** `proposed`, `accepted`, `in_progress`, `implemented`, `verified`, `rejected`, `duplicate`, `retired`. `accepted` and every later state require review fields.

| Block | Required | Contents |
| --- | --- | --- |
| `detection_type` | Yes | `new`, `modify`, `retire`, or `coverage_confirmed` |
| `target_rule` | For `modify`, `retire`, `coverage_confirmed` | Alias reference to the existing rule |
| `attack` | Yes | Techniques with tactics, Detection Strategies and Analytics |
| `implementations` | For `new` and `modify` | Same structure as a query implementation: language, datasets, query, expected columns |
| `change` | For `modify` | A diff against the current rule, `narrowing` (true or false), and `diff_labels` |
| `backtest` | For `new` and `modify` | Window, total alerts, alerts per day, true positives, known-benign count with the context entries that explain them |
| `entity_mapping` | For `new` and `modify` | Pairs of entity type (`host`, `account`, `ip`, `process`, `file`, `url`) and result field |
| `suggested_settings` | No | Run frequency and lookback as ISO 8601 durations, and severity |
| `coverage_evidence` | For `coverage_confirmed` | Runs, emulation tests or alerts showing the rule fired on the hunted behaviour |
| `fingerprint` | Yes | SHA-256 over type, target rule, analytics and the normalised query, for deduplicating proposals |
| `work_item` | Once raised | Alias reference, external status, last sync |
| `verification` | For `verified` | How the rule was confirmed to fire |

**Diff labels.** Narrowing labels: `added_exclusion`, `added_allowlist`, `raised_threshold`, `removed_dataset`, `shortened_lookback`. Widening labels: `widened_scope`, `new_rule`. Any narrowing label sets `narrowing: true`, which requires a second reviewer.

**Why `coverage_confirmed` matters.** A hunt that finds an existing rule already catches the behaviour produces positive evidence for the coverage model. Without this type, good coverage would leave no trace, and the model would only ever learn about gaps. It records validation of a rule, not just its existence.

How a proposal is delivered (as text in a work item, or as a rule file change) is up to the implementation. The record stays the same either way.

## Risk (`kind: risk`)

A risk record is a hunt outcome that the security team cannot fix itself and must raise to another function, typically governance, risk and compliance or a system owner. It is handled like a detection on a backlog: proposed by the pipeline, approved by a human, raised to an external register, and closed when that register closes it (S2).

**Status values:** `proposed`, `raised`, `accepted`, `mitigating`, `mitigated`, `transferred`, `closed`, `rejected`. `raised` and every later state require review fields.

| Block | Required | Contents |
| --- | --- | --- |
| `risk_category` | Yes | `exposure`, `control_weakness`, `process`, `third_party`, `compliance` |
| `statement` | Yes | What could happen, to what, and why, max 500 characters |
| `affected` | Yes | References to hosts, applications, asset groups or identities (context entries or aliases) |
| `likelihood`, `impact` | Yes | Integers on the organisation's scale, declared in `config/scoring.yaml` |
| `severity` | Yes | Derived from likelihood and impact by the configured matrix, never set by a model |
| `evidence_refs` | Yes | Findings, runs, gaps or context entries that support the risk |
| `owner_function` | Yes | The function expected to own treatment, as an organisation-defined value |
| `register` | Once raised | Alias reference to the external risk register entry, its external status, last sync |
| `treatment` | When decided | `accept`, `mitigate`, `transfer` or `avoid`, with a target date. Decided by the owner, recorded from the register |

The pipeline may propose a risk, but only a human may raise it. The owner function, not the security team, decides treatment. The record mirrors that decision rather than making it.

## Dataset (`kind: dataset`)

A dataset record is one entry in the data catalogue: a queryable source, its fields, its health, and which store serves which age of data (S9). Prepare-phase profiling writes and refreshes these records, and every `datasets` reference in a definition or run resolves to one.

**Status values:** `active`, `degraded`, `missing`, `retired`.

| Block | Required | Contents |
| --- | --- | --- |
| `name` | Yes | The source's native identifier on its platform, stored as a plain value |
| `routing` | Yes | Ordered store aliases with `max_age_days`, matching the query block's routing |
| `description` | Yes | What the dataset records, max 300 characters |
| `data_components` | Yes | ATT&CK data components it can evidence |
| `fields` | Yes | Per field: `name`, `type`, `population_ratio`, `sensitivity` (`none`, `personal`, `secret`), and `trust` (`trusted` or `untrusted`, meaning attacker-controllable) |
| `retention_days` | Yes | Effective retention per store |
| `latency` | No | Ingestion delay, for example the 95th percentile in minutes |
| `coverage` | No | Counts of reporting entities, for example hosts sending data against hosts expected |
| `health` | Yes | `status`, last event time, time checked, and the profiling run that checked it |

**Field trust drives the injection controls.** Declaring per field whether an attacker can control its content (a command line, a user agent, an email subject) lets the pipeline route those fields to quarantined readers and spotlighting automatically, instead of relying on each query to say so.

## Validation and write rules

Records are validated twice, against the same JSON Schema files: by a linter workflow before any commit, and by repository CI on every change, which is authoritative (S11). Records that only describe what happened merge automatically once valid. Anything that changes what later hunts trust needs a human.

**Schema and parsing.**

- One JSON Schema (draft 2020-12) per kind in `schemas/`, plus schemas for `config/systems.yaml` and `config/scoring.yaml`.
- Objects reject unknown keys, except keys prefixed `x-`. This keeps the core vendor neutral while allowing extensions.
- YAML is parsed with a safe loader: no custom tags, and alias expansion limited.

**Checks on every change.**

1. Schema validation, including types and required fields.
2. ID format and uniqueness, and every path matching its kind.
3. Referential integrity: internal IDs and dataset references resolve, and every external reference uses a reserved namespace or a declared alias.
4. Review fields present wherever the status requires them (see the envelope).
5. Every ATT&CK technique and tactic pair is valid at the pinned release.
6. Immutability: a completed run may only gain `grading` and `escalation_outcomes`, and its outcome snapshot never changes.
7. Snapshot integrity: every snapshot entry resolves to a record of the matching kind.
8. Context rules: a promoted entry that reduces hunting or permits suppression shows a human in `corroboration` and in `reviewed_by`.
9. Fingerprints for gaps and detections are recomputed and must match. A `narrowing` detection needs a second reviewer.
10. Escalation consistency: every finding at or above the threshold, or matching an override, is escalated; everything else sits in a finding group.
11. Content rules: no URLs or markdown in validated summary fields, length caps enforced, and control, zero-width and bidirectional characters rejected everywhere except escaped cells in `evidence/`.
12. Evidence isolation: no raw result rows in run records.
13. Generated reports: no gap details, and no marking below the run's TLP (F9).

**Who may merge what.**

| Change | Written by | Merge rule |
| --- | --- | --- |
| New hunt definition, or a new definition version | Pipeline or human | Human approval, recorded in `reviewed_by` |
| New run record and evidence | Pipeline | Automatic once valid; immutable records of fact |
| New outcome record in its initial state (`candidate`, `open`, `proposed`) | Pipeline | Automatic once valid; initial states influence nothing |
| Context promotion that reduces hunting, revocation, or suppression use | Pipeline proposes, human approves | Human approval always |
| Detection `accepted`, risk `raised`, gap `accepted` or `wont_fix` | Human | Human approval, recorded in `reviewed_by` |
| Status sync from work tracking or a risk register | Sync workflow | Automatic once valid; the external system is the source of truth |
| Dataset refresh from profiling | Pipeline | Automatic once valid |
| `grading` and `escalation_outcomes` additions | Human, or the escalation workflow | Automatic once valid |
| Schema or config changes | Human | Human approval, plus a migration script for a major version |

**Generated output.** Reports are rendered from the run record by a deterministic template, not written by a model. The only model-written text in a report is the validated summary, so every report inherits the checks above.

## Open questions

1. **Baselines:** decided in S14 as a \`baseline\` kind. Its fields, data file format and drift checks are still to be designed.
2. **Composite confidence:** the formula behind `outcome.confidence` and the gate thresholds; to be designed once this schema is concrete.
3. **ODS ratification:** IDs, relationship names and field obligations to be cross-checked with Open Detection Standards when both are complete (S13).
4. **Run size:** when a long multi-day run should split into several records; to be decided in testing.
5. **Linter workflow:** confirm the chosen orchestration platform can run JSON Schema draft 2020-12 validation, or call a small validation service.
6. **Finding groups across runs:** should a group persist across runs, so a scanning campaign seen weekly becomes one tracked object, or stay per run?

## Baselines: the problem and the options

A baseline hunt's main product is a description of normal behaviour, and that does not fit the one-fact-per-record shape of a context entry. Examples: the set of child processes each PHP worker normally spawns, the 95th-percentile daily outbound bytes per server, or the service accounts that normally log on interactively and from where.

**Why it does not fit a context entry.**

- **Volume:** one baseline can hold thousands of entity and value pairs. As context entries, that is thousands of files, each needing its own promotion. No human can review that.
- **Shape:** a baseline is a distribution or a time series, and a value only means something alongside its window, method and parameters. A context entry holds a single assertion.
- **Versions over time:** each baseline run produces a new version, and the change between versions (drift) is itself a hunting signal. Context entries model the current truth, not a series.
- **Poisoning:** if an attacker was active during the window used to learn normal, their behaviour becomes part of normal. A baseline that makes deviations stand out therefore also hides anything inside it, which is a `reduces_hunting` effect that needs governance. Review has to happen once per baseline version, not once per row.

| Option | How it works | Strengths | Weaknesses |
| --- | --- | --- | --- |
| A. Context entries | One `baseline_value` entry per entity and metric | One model to maintain | Unreviewable volume; no version or drift tracking |
| B. A `baseline` kind (adopted, S14) | A record holds the metric, entity keys, window, method, summary statistics, version, and drift against the previous version. The bulk values sit in a referenced data file. Approval is per version, supported by automated checks | Reviewable, versioned, drift is first-class; M-ATH can train from the same records | One more kind, and a data file format to choose |
| C. Keep baselines in the log platform | A lookup table in the log platform, referenced by alias | No new records | No review trail; the data becomes platform-specific, which conflicts with S3 |

The automated checks for option B would include: excluding entities with open escalations from the learning window, comparing each new version with the previous one, and flagging large shifts for human review before the version is approved.
