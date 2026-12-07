# schemas/

JSON Schema (draft 2020-12) files for Hunt-as-Code, one directory per version:
`0.2/` (frozen) and `0.3/` (current). Each holds one schema per record kind, one
for the shared envelope, and one for each config file. `tools/validate.py`
checks every record against the set its own `schema_version` names, so runs
written under 0.2 stay valid: runs are never migrated.

These files are normative for structure. `docs/specification.md` is normative
for meaning, rules across records and commits, and process; where the two
disagree on structure, these files govern (see "Normative sources" in the
specification). `tools/check_spec_examples.py` validates the specification's
examples against these files so the two cannot drift silently.

| File | Validates |
| --- | --- |
| `envelope.schema.json` | Fields shared by every record, plus shared definitions (`$defs`) used by all other schemas |
| `hunt.schema.json` | `hunts/<id>/hunt.yaml` |
| `hunt_run.schema.json` | `hunts/<id>/runs/<run-id>.yaml` |
| `evidence.schema.json` | `evidence/<run-id>/<id>.yaml` |
| `context_entry.schema.json` | `context/<subject-type>/<id>.yaml` |
| `gap.schema.json` | `gaps/<id>.yaml` |
| `detection.schema.json` | `detections/<id>.yaml` |
| `risk.schema.json` | `risks/<id>.yaml` |
| `dataset.schema.json` | `datasets/<id>.yaml` |
| `systems.schema.json` | `config/systems.yaml` |
| `scoring.schema.json` | `config/scoring.yaml` |
| `policy.schema.json` | `config/policy.yaml` |
| `baseline.schema.json` | `baselines/<id>.yaml` (0.3 only) |
| `producers.schema.json` | `config/producers.yaml` (0.3 only) |

## Identifiers

Schema `$id` values are URNs that include the version, for example
`urn:hunt-as-code:schema:0.3:hunt`, so they resolve without depending on any
hosting location and two versions never collide. Kind schemas reference their
own version's envelope, such as `urn:hunt-as-code:schema:0.3:envelope`. Load
one version's files into one registry before validating; `tools/validate.py`
does this.

## Conventions

- **Closed objects.** Every object rejects unknown keys, except keys starting
  with `x-`. Kind schemas use `unevaluatedProperties: false` so the envelope
  and kind properties are checked together.
- **Timestamps are strings.** `YYYY-MM-DDThh:mm:ssZ` (UTC, whole seconds);
  dates are `YYYY-MM-DD`. Load YAML without timestamp conversion before
  validating, as `tools/validate.py` does.
- **Status-dependent rules** are expressed with `if`/`then`. Examples: review
  fields on approved hunts, a register reference on raised risks, and the full
  run body on completed runs.
- **Free text that later agents read** (run summaries, statements) rejects
  URLs, markdown links and images.

## What the schemas do not check

Rules that need more than one record, or external data, are in
`tools/check_examples.py`:
- references resolving to records that exist;
- aliases being declared in `config/systems.yaml`;
- ATT&CK technique and tactic pairs against the pinned release;
- snapshot integrity;
- fingerprints;
- notability arithmetic;
- report dissemination rules;
- for v0.3: detection probability arithmetic, assurance and likelihood against
  the result, deviations, the confirmation gate, dropped detections, and
  baseline and model windows (C1 to C12 in the specification).

Every rule in both layers has pass and fail cases in `tests/conformance.py`.

## Entity rules

`$defs/entity` and `$defs/entity_mapping` in the envelope encode the strong and
weak identifier sets from the specification's Entities table. For each entity
type the schema checks that:
- only that type's identifier names are used;
- a `strong` claim is backed by at least one strong set (a `url` is strong only
  when absolute);
- a `weak` claim is backed by at least a weak set;
- types with no weak sets are always `strong`;
- type `other` carries a `type_detail`.

## Caps: ceilings here, policy in config

`max_rows_per_query` and `max_cell_chars` may be set from 1 to 100 and from 64 to
2,048. Those ceilings are four times the defaults in `config/policy.yaml` (25
and 512). An organisation raises its caps in policy; the cross-record checker
confirms that declared caps do not exceed policy and that rows respect them.
Raising a ceiling is a schema change.
