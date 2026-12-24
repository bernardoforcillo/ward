#!/usr/bin/env python3
"""Validate Ward's exported documents against the official JSON schemas.

Usage: validate-schemas.py EXPORT_DIR [SCHEMA_CACHE_DIR]

EXPORT_DIR is produced by `WARD_SCHEMA_EXPORT_DIR=... cargo test -p ward-core --test schema_export`.
Schemas are downloaded once into SCHEMA_CACHE_DIR (default: ./.schema-cache).
Requires: pip install jsonschema referencing pyshacl rdflib
"""
import json
import sys
import urllib.request
from pathlib import Path

from jsonschema import validators
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

CDX = "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/"
SCHEMAS = {
    "bom-1.6.schema.json": CDX + "bom-1.6.schema.json",
    "bom-1.7.schema.json": CDX + "bom-1.7.schema.json",
    "spdx.schema.json": CDX + "spdx.schema.json",
    "jsf-0.82.schema.json": CDX + "jsf-0.82.schema.json",
    "cryptography-defs.schema.json": CDX + "cryptography-defs.schema.json",
    "spdx3.schema.json": "https://spdx.org/schema/3.0.1/spdx-json-schema.json",
    "csaf.schema.json": "https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json",
    "openvex.schema.json": "https://raw.githubusercontent.com/openvex/spec/main/openvex_json_schema.json",
    "spdx23.schema.json": "https://raw.githubusercontent.com/spdx/spdx-spec/support/v2.3/schemas/spdx-schema.json",
    "spdx3-context.jsonld": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
    "spdx3-model.ttl": "https://spdx.org/rdf/3.0.1/spdx-model.ttl",
}
JSON_SCHEMAS = [n for n in SCHEMAS if n.endswith(".schema.json")]
# (document, schema)
CHECKS = [
    ("sbom.cdx.json", "bom-1.6.schema.json"),
    ("vex.cdx.json", "bom-1.6.schema.json"),
    ("sbom.cdx17.json", "bom-1.7.schema.json"),
    ("vex.cdx17.json", "bom-1.7.schema.json"),
    ("sbom.spdx3.json", "spdx3.schema.json"),
    ("sbom.spdx.json", "spdx23.schema.json"),
    ("vex.csaf.json", "csaf.schema.json"),
    ("vex.openvex.json", "openvex.schema.json"),
    # The file that `ward vex add` writes.
    ("decisions.openvex.json", "openvex.schema.json"),
    # A scan without components and findings. It has no CSAF and OpenVEX document.
    ("empty-sbom.cdx.json", "bom-1.6.schema.json"),
    ("empty-vex.cdx.json", "bom-1.6.schema.json"),
    ("empty-sbom.cdx17.json", "bom-1.7.schema.json"),
    ("empty-vex.cdx17.json", "bom-1.7.schema.json"),
    ("empty-sbom.spdx3.json", "spdx3.schema.json"),
    ("empty-sbom.spdx.json", "spdx23.schema.json"),
    # The inventory of an image (--sbom-only).
    ("image-sbom.cdx.json", "bom-1.6.schema.json"),
    ("image-sbom.cdx17.json", "bom-1.7.schema.json"),
    ("image-sbom.spdx3.json", "spdx3.schema.json"),
    ("image-sbom.spdx.json", "spdx23.schema.json"),
]


def download(cache: Path, name: str) -> Path:
    path = cache / name
    if not path.exists():
        last = None
        for _ in range(3):
            try:
                with urllib.request.urlopen(SCHEMAS[name], timeout=60) as r:
                    path.write_bytes(r.read())
                break
            except OSError as e:  # retry transient network failures
                last = e
        else:
            sys.exit(f"cannot download {SCHEMAS[name]}: {last}")
    return path


def fetch(cache: Path, name: str) -> dict:
    return json.loads(download(cache, name).read_text())


def shacl_check(export: Path, cache: Path, name: str) -> int:
    """Validate the SPDX 3 graph `name` against the official SHACL shapes (needs pyshacl, rdflib)."""
    try:
        from pyshacl import validate
        from rdflib import Graph
    except ImportError:
        print(f"{name:22} vs spdx-model.ttl (SHACL)   skipped (pip install pyshacl)")
        return 0
    doc = json.loads((export / name).read_text())
    ctx = json.loads(download(cache, "spdx3-context.jsonld").read_text())
    doc["@context"] = ctx.get("@context", ctx)  # avoid rdflib fetching the remote context
    data = Graph().parse(data=json.dumps(doc), format="json-ld")
    shapes = Graph().parse(str(download(cache, "spdx3-model.ttl")), format="turtle")
    conforms, _, report = validate(data, shacl_graph=shapes, ont_graph=shapes, inference="none")
    print(f"{name:22} vs spdx-model.ttl (SHACL)   {'0' if conforms else 'N'} violation(s)")
    if not conforms:
        print(report[:2000])
    return 0 if conforms else 1


def main() -> int:
    export = Path(sys.argv[1])
    cache = Path(sys.argv[2] if len(sys.argv) > 2 else ".schema-cache")
    cache.mkdir(parents=True, exist_ok=True)
    docs = {n: fetch(cache, n) for n in JSON_SCHEMAS}
    registry = Registry()
    for schema in docs.values():
        if "$id" in schema:
            registry = registry.with_resource(
                schema["$id"],
                Resource.from_contents(schema, default_specification=DRAFT202012),
            )
    failed = False
    for doc_name, schema_name in CHECKS:
        schema = docs[schema_name]
        cls = validators.validator_for(schema, default=validators.Draft202012Validator)
        errors = sorted(
            cls(schema, registry=registry).iter_errors(
                json.loads((export / doc_name).read_text())
            ),
            key=lambda e: list(e.path),
        )
        print(f"{doc_name:22} vs {schema_name:24} {len(errors)} error(s)")
        for e in errors[:10]:
            print(f"    {'/'.join(map(str, e.path)) or '<root>'}: {e.message[:200]}")
        failed |= bool(errors)
    for doc_name in ("sbom.spdx3.json", "image-sbom.spdx3.json"):
        failed |= bool(shacl_check(export, cache, doc_name))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
