# Changelog

All notable changes to the Hunt-as-Code schema. The schema is pre-1.0, so any
version may contain breaking changes.

## 0.3.0 - 2026-12-07

Adds the methodology changes adopted after a review of threat hunting practice
and of methods from other fields (decisions S24 to S40). Not backward
compatible for living records; runs are never migrated (see Migration).

### Added
- Hunt `question` (`test`, `characterise`) and `technique` (`rule`,
  `statistical`, `model`), which must agree with `peak_type` (S24).
- `detection_goal` on test hunts; a goal is met only when every segment
  reaches it (S25).
- `peak.alternatives`: benign explanations and the evidence that separates
  them, required on test hunts (S26).
- `stop_rule` on hunts and `stopped_by` on runs, including `plan_complete` (S27).
- `model_validation` covering the ten pitfalls of Arp et al. (2022), and run
  `model_windows` that must not overlap (S28).
- Run `execution.positive_controls`, with `unavailable` allowed when a reason
  is given (S29).
- Run `assessment.pod`: detection probability per segment as coverage x
  control recall, an upper bound when recall is unknown; no overall figure
  (S30). Optional `assessment.containment` (S31).
- Outcome `assurance`, `likelihood`, `confidence` (level and basis) and a
  negative-form `statement` (S32).
- Run `deviations` and per-query `template_sha256` (S33).
- Run `ruled_out` with verdicts `attempted_not_vulnerable` (control named),
  `benign` and `inconclusive` (missing data named) (S34).
- Run `analysis_protocol.context_exposure` (S35).
- Finding `confirmation` and `config/producers.yaml`: `confirmed_malicious`
  needs a registered producer with a non-query-only capability, attested by a
  human other than the producer (S36).
- Detection `disposition` (`promote`, `conditional`, `time_box`, `hold`,
  `recurring_hunt`, `drop`) and `reconsiders` (S37).
- Record kind `baseline` with build windows, exclusions, cleanliness checks,
  validity, a deviation rule with a false-alarm budget, and attacker influence
  (S38). Evidence `purpose: baseline_summary` holds its statistics.
- `config/policy.yaml` sections `assurance`, `confirmation` and `pod`.
- Versioned schema sets (`schemas/0.2/`, `schemas/0.3/`); the validator picks
  the set from each record's `schema_version`.
- `tests/conformance.py`: pass and fail tests for every rule (V1 to V11,
  C1 to C12), migration and the ATHF export; GitHub Actions workflow.
- `tools/migrate_v02.py`, `tools/metrics.py` (S39), `tools/export_athf.py` (S40).
- A second example hunt: a characterise hunt that builds a baseline.

### Changed
- Outcome `confidence` is a level with a basis; the v0.2 numeric composite is
  removed.
- The example's web-a-07 finding is `confirmed_malicious`, confirmed by
  incident response forensics.
- Validator messages name the failing rule instead of repeating a large record.

### Fixed
- The checker compared timestamps as text in two different formats; it now
  normalises them first.

### Migration
- Runs and their evidence stay at v0.2 and keep validating against
  `schemas/0.2/`.
- Hunt definitions gain `question`, `technique` and `stop_rule`. Test hunts
  without alternatives stay at v0.2 and are listed for a human.
- Accepted or later detections get `disposition: promote`; rejected ones need
  a human.

## 0.2.0 - 2026-12-04

### Added
- Record kinds `detection` (new, modify, retire, coverage_confirmed), `risk`,
  `evidence` and `dataset`.
- Outcome snapshot on runs: `outcomes.gaps`, `.detections`, `.context`, `.risks`.
- `reviewed_by` and `reviewed_date`, required wherever a status records a human
  approval.
- ATT&CK techniques paired with the tactics they are hunted under.
- Query implementations (one or more per query, any language) with store
  routing and execution slices.
- `lookback.achieved_by_segment`, `finding_groups`, gate `hold` and `release`
  decisions, `definition_patch` follow-ups.
- `config/systems.yaml` aliases, `config/scoring.yaml` and `config/policy.yaml`
  (evidence caps; optional human corroboration for context entries that reduce
  hunting, default on).
- Entity model with strong and weak identifiers, adapted from Microsoft's entity
  reference with vendor-neutral names. Used by findings, finding groups and
  detection entity mappings. Adds `network_range`; omits mail cluster and
  submission mail; makes IP `scope` explicit.
- `peak.method` split by hunt type (baseline methods and M-ATH methods);
  `other` requires `method_detail`.
- Query parameter `escaping` (`string_literal`, `identifier`, `none`); parameters
  sourced from query results cannot use `none`.
- Run `prepare.coverage` list; follow-ups record their `source`, and `new_hunt`
  and `re_hunt` require a `summary`.
- Typed detection `coverage_evidence` (`run`, `alerts`, `emulation`).
- "Normative sources" section: schemas govern structure, the specification
  governs meaning, cross-record rules and process.
- `x-` extension keys.
- JSON Schema (draft 2020-12) files for all eight kinds, the envelope and both
  config files, with URN `$id` values.
- `tools/validate.py` (schema validation plus cross-record checks),
  `tools/check_examples.py` (cross-record checks) and
  `tools/check_spec_examples.py` (validates the specification's YAML examples),
  with `requirements.txt`.

### Changed
- The schema is vendor neutral: no field or enumerated value names a product.
- PEAK hypothesis fields are now `hypothesis`, `rationale`, `met_hypothesis`
  and `null_hypothesis`. `criteria` keeps only `inconclusive_when` and
  `notability_rules`.
- Coverage cells on gaps take lists.
- Evidence caps are policy (defaults 25 rows, 512 characters) with schema
  ceilings of 100 rows and 2,048 characters.
- The detection `narrowing` flag must match the diff labels in both directions.
- A system of type `other` in `config/systems.yaml` requires a `description`.
- Context subject type `identity` renamed to `account`, matching the entity model.
- Gaps no longer carry detection proposals; they link to `detection` records.
- One threshold decides both escalation and evidence embedding; findings below
  it are aggregated into finding groups.
- Runs store only `executed_query_sha256` plus `parameters_used`.
- Run `case_outcomes` renamed to `escalation_outcomes`; outcome result
  `refuted` renamed to `null_supported`.

### Removed
- Legacy document migration fields and folder.
- Product-specific namespaces and route values.

### Decided, not yet specified
- A `baseline` kind for versioned baselines with drift and poisoning checks.

## 0.1.0 - 2026-11-29

- First draft: hunt definition, hunt run, context entry and gap kinds; common
  envelope; evidence policy; validation and write rules.
