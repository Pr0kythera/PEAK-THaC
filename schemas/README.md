# schemas/

JSON Schema (draft 2020-12) files for Hunt-as-Code v0.2: one per record kind,
one for the shared envelope, and one for each config file.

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

## Identifiers

Schema `$id` values are URNs, for example `urn:hunt-as-code:schema:0.2:hunt`,
so they resolve without depending on any hosting location. Kind schemas
reference the envelope as `urn:hunt-as-code:schema:0.2:envelope`. Load all
files into one registry before validating; `tools/validate.py` does this.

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
- report dissemination rules.

## Detail added beyond the specification text

Writing the schemas forced some choices the prose does not yet state. They
should be confirmed, then folded into `docs/specification.md`:

| Where | Choice |
| --- | --- |
| Finding entities | `type` also allows `domain`, `application` and `other` |
| `peak.method` | Also allows `clustering`, `classification` and `other`, for M-ATH |
| Parameters | `escaping` is one of `string_literal`, `identifier`, `none` |
| Run `prepare` | Generic `coverage` list (entity type, data type, expected, reporting, missing) |
| Run `follow_ups` | `source` is one of `fixer`, `grader`, `analyst`, `agent`; `definition_patch` requires `query_id`, `change` and `source` |
| Detection `coverage_evidence` | `type` is one of `run`, `alerts`, `emulation` |
| Detection `change` | `narrowing` must be true when any narrowing label is present, and false otherwise |
| Context entry | A promoted entry must have at least one corroboration; one that reduces hunting must include a `human` corroboration |
| `config/systems.yaml` | System `type` is one of a fixed list ending in `other`; aliases cannot be `attack`, `cve` or `url` |
| Evidence | At most 25 rows per block and 512 characters per string cell, enforced |
