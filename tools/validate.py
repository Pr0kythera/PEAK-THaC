#!/usr/bin/env python3
"""Validate a Hunt-as-Code repository.

1. Validates every config file and every record against the JSON Schema set that
   matches its own schema_version (schemas/<major.minor>/, draft 2020-12). Records
   written under an older version keep validating against that version's schemas:
   runs are immutable and are never migrated.
2. Runs the cross-record checks in tools/check_examples.py.

Usage: python3 tools/validate.py <repo-root> [--schemas <dir>]
Requires: PyYAML, jsonschema >= 4.18
"""
import argparse
import json
import os
import re
import sys

import yaml
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check_examples  # noqa: E402

SCHEMA_ROOT = os.path.join(HERE, "..", "schemas")
CONFIG_NAMES = ("systems", "scoring", "policy", "producers")
NOT_RECORD_KINDS = ("envelope",) + CONFIG_NAMES


class TextTimestampLoader(yaml.SafeLoader):
    """Safe loader that keeps timestamps and dates as strings, as JSON Schema expects."""


TextTimestampLoader.yaml_implicit_resolvers = {
    ch: [(tag, rx) for tag, rx in resolvers if tag != "tag:yaml.org,2002:timestamp"]
    for ch, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def load_schemas(schema_dir):
    """Load one version's schema set. Returns (schemas by name, registry)."""
    schemas, resources = {}, []
    for f in sorted(os.listdir(schema_dir)):
        if f.endswith(".schema.json"):
            sch = json.load(open(os.path.join(schema_dir, f)))
            schemas[f[: -len(".schema.json")]] = sch
            resources.append((sch["$id"], Resource.from_contents(sch)))
    return schemas, Registry().with_resources(resources)


def available_versions(root=SCHEMA_ROOT):
    """Schema set directories, oldest first, e.g. ['0.2', '0.3']."""
    vers = [d for d in os.listdir(root) if re.fullmatch(r"\d+\.\d+", d) and os.path.isdir(os.path.join(root, d))]
    return sorted(vers, key=lambda v: tuple(int(x) for x in v.split(".")))


def latest_version(root=SCHEMA_ROOT):
    return available_versions(root)[-1]


def version_of(doc):
    """major.minor of a document's schema_version, or None."""
    sv = doc.get("schema_version") if isinstance(doc, dict) else None
    m = re.fullmatch(r"(\d+\.\d+)\.\d+", str(sv)) if sv is not None else None
    return m.group(1) if m else None


def describe(e):
    """A readable message: names the rule instead of repeating a large instance."""
    if e.validator == "not":
        return f"must not match {json.dumps(e.validator_value)}"
    msg = e.message
    if isinstance(e.instance, (dict, list)):
        msg = msg.replace(repr(e.instance), f"<{type(e.instance).__name__}>")
    return msg[:300]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--schemas", default=SCHEMA_ROOT, help="directory holding one sub-directory per schema version")
    args = ap.parse_args()

    sets = {}
    for ver in available_versions(args.schemas):
        schemas, registry = load_schemas(os.path.join(args.schemas, ver))
        sets[ver] = {k: Draft202012Validator(v, registry=registry) for k, v in schemas.items()}
    failures, count, per_version = 0, 0, {}

    def check(rel, doc, schema_name):
        nonlocal failures, count
        ver = version_of(doc)
        if ver not in sets:
            print(f"SCHEMA {rel}: schema_version {doc.get('schema_version') if isinstance(doc, dict) else None!r} "
                  f"has no schema set (available: {', '.join(sets)})")
            failures += 1
            return
        if schema_name not in sets[ver]:
            print(f"SCHEMA {rel}: no {schema_name!r} schema in version {ver}")
            failures += 1
            return
        count += 1
        per_version[ver] = per_version.get(ver, 0) + 1
        errs = sorted(sets[ver][schema_name].iter_errors(doc), key=lambda e: list(e.absolute_path))
        for e in errs:
            loc = "/".join(str(p) for p in e.absolute_path) or "(root)"
            print(f"SCHEMA {rel}: {loc}: {describe(e)}")
        failures += len(errs)

    cfg_dir = os.path.join(args.root, "config")
    for f in sorted(os.listdir(cfg_dir)):
        name = f[:-5] if f.endswith(".yaml") else None
        if name not in CONFIG_NAMES:
            print(f"SCHEMA config/{f}: unexpected config file")
            failures += 1
            continue
        check(f"config/{f}", yaml.load(open(os.path.join(cfg_dir, f)), Loader=TextTimestampLoader), name)

    for dirpath, _, files in os.walk(args.root):
        for f in sorted(files):
            p = os.path.join(dirpath, f)
            rel = os.path.relpath(p, args.root)
            if not f.endswith(".yaml") or rel.startswith("config"):
                continue
            doc = yaml.load(open(p), Loader=TextTimestampLoader)
            kind = doc.get("kind") if isinstance(doc, dict) else None
            if not isinstance(kind, str) or kind in NOT_RECORD_KINDS:
                print(f"SCHEMA {rel}: unknown kind {kind!r}")
                failures += 1
                continue
            check(rel, doc, kind)

    by_ver = ", ".join(f"{n} at v{v}" for v, n in sorted(per_version.items()))
    print(f"Schema validation: {count} documents ({by_ver}), {failures} error(s)")
    cross = check_examples.main(args.root)
    return 1 if failures or cross else 0


if __name__ == "__main__":
    sys.exit(main())
