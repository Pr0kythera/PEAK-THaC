# schemas/

JSON Schema (draft 2020-12) files will live here, one per kind, plus shared
definitions and the two config files:

- `envelope.schema.json` (shared definitions referenced by the others)
- `hunt.schema.json`, `hunt_run.schema.json`, `evidence.schema.json`
- `context_entry.schema.json`, `gap.schema.json`, `detection.schema.json`
- `risk.schema.json`, `dataset.schema.json`
- `systems.schema.json`, `scoring.schema.json`

Objects reject unknown keys, except keys prefixed `x-`. Until these exist,
`tools/check_examples.py` covers the cross-record rules.
