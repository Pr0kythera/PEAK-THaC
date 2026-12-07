#!/usr/bin/env python3
"""Validate the YAML examples in docs/specification.md against the JSON Schemas.

This is guardrail 1 of "Normative sources" in the specification: the examples in the
text must not drift from the schemas. Examples are allowed to be fragments, so:

- Missing required fields are ignored: presence-demanding `required` keywords are
  removed from in-memory copies of the schemas. Those inside if, anyOf, oneOf or not
  are rule logic and are kept,
  and any error they raise is ignored only when it is a `required` error and its
  object holds a placeholder.
- Errors on placeholder values are ignored. A placeholder is a string containing "<"
  or "...", for example "<ids>" or "<64 hex characters>".
- A block with a `kind` key is validated against that kind's schema. A block whose
  top-level key is a known fragment (see FRAGMENTS) is validated against that part
  of the envelope schema. A block with a config file's top-level key (`systems`,
  `producers`, `notability`, `evidence`) is validated as that config file.
- Limit: rules that only demand presence (such as "method other requires
  method_detail", or status rules) are not enforced here, since fragments omit fields on
  purpose. tools/validate.py enforces them on full records.
- Any other block is reported as unchecked, which fails the run, so that every
  example is covered by a rule.

Usage: python3 tools/check_spec_examples.py [--spec docs/specification.md] [--schemas schemas]
Requires: PyYAML, jsonschema >= 4.18
"""
import argparse
import os
import re
import sys

import yaml
from jsonschema import Draft202012Validator

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from validate import SCHEMA_ROOT, TextTimestampLoader, available_versions, latest_version, load_schemas, version_of  # noqa: E402
from referencing import Registry, Resource  # noqa: E402

# A top-level key that identifies a config file example.
CONFIG_KEYS = {"systems": "systems", "producers": "producers", "notability": "scoring", "evidence": "policy"}


def fragments(version):
    """Top-level fragment key -> schema for its value, built on that version's envelope $defs."""
    env = f"urn:hunt-as-code:schema:{version}:envelope"
    return {
        "entities": {"type": "array", "items": {"$ref": env + "#/$defs/entity"}},
        "entity_mapping": {"type": "array", "items": {"$ref": env + "#/$defs/entity_mapping"}},
        "attack": {"$ref": env + "#/$defs/attack"},
    }


def is_placeholder(value):
    if isinstance(value, str):
        return "<" in value or "..." in value
    if isinstance(value, list):
        # A list of scalars that holds a placeholder, such as [<ids>]. Mappings never
        # count, so a placeholder deep inside a record cannot excuse errors elsewhere.
        return any(is_placeholder(v) for v in value if not isinstance(v, (dict, list)))
    return False


LOGIC_KEYWORDS = ("if", "anyOf", "oneOf", "not")


def strip_required(node, in_logic=False):
    """Copy of a schema with presence-demanding `required` keywords removed.

    A `required` under if, anyOf, oneOf or not is part of a rule's logic (for example
    "method is other" or "these identifiers make a strong set") and is kept. Anywhere
    else, including then-branches of status rules, it only demands that fields be
    present, which fragments may skip, so it is removed.

    Ignoring `required` errors after the fact is not enough: a failed allOf branch drops
    its annotations, and unevaluatedProperties then rejects fields the branch defined.
    """
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            if k == "required" and not in_logic:
                continue
            out[k] = strip_required(v, in_logic or k in LOGIC_KEYWORDS)
        return out
    if isinstance(node, list):
        return [strip_required(v, in_logic) for v in node]
    return node


def ignorable(err):
    if err.validator == "required" and isinstance(err.instance, dict) and any(
        is_placeholder(v) for v in err.instance.values()
    ):
        return True
    if is_placeholder(err.instance):
        return True
    # Errors raised inside anyOf/oneOf/if branches: ignore if every sub-error is ignorable.
    if err.context:
        return all(ignorable(c) for c in err.context)
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--spec", default=os.path.join(HERE, "..", "docs", "specification.md"))
    ap.add_argument("--schemas", default=SCHEMA_ROOT, help="directory holding one sub-directory per schema version")
    args = ap.parse_args()

    sets = {}
    for ver in available_versions(args.schemas):
        loaded, _ = load_schemas(os.path.join(args.schemas, ver))
        loaded = {k: strip_required(v) for k, v in loaded.items()}
        reg = Registry().with_resources((sch["$id"], Resource.from_contents(sch)) for sch in loaded.values())
        sets[ver] = (loaded, reg)
    latest = latest_version(args.schemas)
    text = open(args.spec, encoding="utf-8").read()
    blocks = re.findall(r"```yaml\n(.*?)```", text, re.S)
    failures = 0

    for i, block in enumerate(blocks, 1):
        line = text[: text.index(block)].count("\n") + 1
        label = f"example {i} (line {line})"
        try:
            doc = yaml.load(block, Loader=TextTimestampLoader)
        except yaml.YAMLError as exc:
            print(f"PARSE {label}: {str(exc).splitlines()[0]}")
            failures += 1
            continue
        if not isinstance(doc, dict):
            print(f"UNCHECKED {label}: not a mapping")
            failures += 1
            continue

        targets = []
        ver = version_of(doc) or latest  # fragments carry no version: checked against the latest set
        if ver not in sets:
            print(f"SCHEMA {label}: schema_version {doc.get('schema_version')!r} has no schema set")
            failures += 1
            continue
        schemas, registry = sets[ver]
        FRAGMENTS = fragments(ver)
        if "kind" in doc and doc["kind"] in schemas:
            targets.append(("(root)", schemas[doc["kind"]], doc))
        elif any(k in doc for k in CONFIG_KEYS):
            name = next(CONFIG_KEYS[k] for k in CONFIG_KEYS if k in doc)
            targets.append(("(root)", schemas[name], doc))
        else:
            for key, value in doc.items():
                if key in FRAGMENTS:
                    targets.append((key, FRAGMENTS[key], value))
                else:
                    print(f"UNCHECKED {label}: no rule for top-level key '{key}'")
                    failures += 1

        for where, schema, instance in targets:
            validator = Draft202012Validator(schema, registry=registry)
            for err in validator.iter_errors(instance):
                if ignorable(err):
                    continue
                loc = "/".join(str(p) for p in err.absolute_path) or where
                print(f"SCHEMA {label}: {loc}: {err.message[:300]}")
                failures += 1

    print(f"Spec examples: {len(blocks)} block(s), {failures} error(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
