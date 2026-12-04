# Changelog

All notable changes to the Hunt-as-Code schema. The schema is pre-1.0, so any
version may contain breaking changes.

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
- `config/systems.yaml` aliases and `config/scoring.yaml`.
- `x-` extension keys.
- Reference checker: `tools/check_examples.py`.

### Changed
- The schema is vendor neutral: no field or enumerated value names a product.
- PEAK hypothesis fields are now `hypothesis`, `rationale`, `met_hypothesis`
  and `null_hypothesis`. `criteria` keeps only `inconclusive_when` and
  `notability_rules`.
- Coverage cells on gaps take lists.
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
