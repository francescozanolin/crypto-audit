#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Validate CycloneDX 1.7 JSON offline using the unmodified official schemas.

This verifies the document structure, declared formats and internal references.
It does not verify certificate signatures, trust, completeness or PQC readiness.
Optional validation dependencies are imported only when validation is requested.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path
from typing import Any

from audit_common import read_limited

SPEC_VERSION = "1.7"
SCHEMA_FILES = (
    "bom-1.7.schema.json",
    "cryptography-defs.schema.json",
    "spdx.schema.json",
    "jsf-0.82.schema.json",
)
SCHEMA_DIRECTORY = Path(__file__).resolve().parent / "schemas"
MAX_VALIDATION_ERRORS = 100


def _objects(value: Any, path: str = "$") -> Iterator[tuple[str, dict[str, Any]]]:
    if isinstance(value, dict):
        yield path, value
        for key, child in value.items():
            yield from _objects(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _objects(child, f"{path}[{index}]")


@lru_cache(maxsize=1)
def _validator() -> Any:
    try:
        from jsonschema import Draft7Validator, FormatChecker
        from referencing import Registry, Resource
        from referencing.exceptions import NoSuchResource
    except ImportError as error:
        raise RuntimeError(
            "Missing validation dependencies: install requirements-validation.txt "
            "in the Python environment being used."
        ) from error

    def offline_only(uri: str) -> Any:
        raise NoSuchResource(ref=uri)

    registry = Registry(retrieve=offline_only)
    documents: dict[str, dict[str, Any]] = {}
    try:
        for filename in SCHEMA_FILES:
            content = read_limited(SCHEMA_DIRECTORY / filename, 1024 * 1024)
            document = json.loads(content.decode("utf-8"))
            documents[filename] = document
            resource = Resource.from_contents(document)
            registry = registry.with_resource(document["$id"], resource)
            # The schemas use canonical HTTP identifiers. HTTPS aliases permit
            # equivalent local identifiers without any network retrieval.
            registry = registry.with_resource(
                document["$id"].replace("http://", "https://", 1), resource
            )
        schema = documents[SCHEMA_FILES[0]]
        Draft7Validator.check_schema(schema)
    except (OSError, ValueError, KeyError) as error:
        raise RuntimeError("Local CycloneDX schemas are missing or unreadable") from error

    checker = FormatChecker()
    required_formats = {
        obj["format"]
        for document in documents.values()
        for _, obj in _objects(document)
        if isinstance(obj.get("format"), str)
    }
    missing = required_formats.difference(checker.checkers)
    if missing:
        raise RuntimeError(
            "Missing format validators (" + ", ".join(sorted(missing))
            + "): install jsonschema[format] through requirements-validation.txt."
        )
    return Draft7Validator(schema, registry=registry, format_checker=checker)


def ensure_validation_available() -> None:
    """Fail before scanning if optional dependencies or schemas are unavailable."""
    _validator()


def _reference_errors(document: dict[str, Any]) -> list[str]:
    """Check identity uniqueness and local graph links beyond JSON Schema.

    External BOM-Link references are permitted by the standard and intentionally
    not fetched. Their resolution requires the external BOM and is out of scope.
    """
    objects = list(_objects(document))
    definitions: dict[str, tuple[str, dict[str, Any]]] = {}
    errors = []
    for path, obj in objects:
        reference = obj.get("bom-ref")
        if isinstance(reference, str):
            if reference in definitions:
                errors.append(f"{path}.bom-ref: duplicate reference {reference!r}")
            else:
                definitions[reference] = path, obj

    def check(reference: Any, path: str, crypto: bool = False, external: bool = False) -> None:
        if not isinstance(reference, str):
            return  # The JSON Schema reports invalid scalar types.
        if external and re.fullmatch(
            r"urn:cdx:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/[1-9][0-9]*#[^\s]+",
            reference,
        ):
            return
        if reference not in definitions:
            errors.append(f"{path}: undefined local reference {reference!r}")
        elif crypto and definitions[reference][1].get("type") != "cryptographic-asset":
            errors.append(f"{path}: reference does not identify a cryptographic asset")

    dependency_refs: set[str] = set()
    for index, dependency in enumerate(document.get("dependencies", [])):
        if not isinstance(dependency, dict):
            continue
        path = f"$.dependencies[{index}]"
        reference = dependency.get("ref")
        check(reference, path + ".ref")
        if isinstance(reference, str):
            if reference in dependency_refs:
                errors.append(f"{path}.ref: repeated node in the dependency graph")
            dependency_refs.add(reference)
        for field in ("dependsOn", "provides"):
            values = dependency.get(field)
            if isinstance(values, list):
                for position, value in enumerate(values):
                    check(value, f"{path}.{field}[{position}]")

    for path, obj in objects:
        related = obj.get("relatedCryptographicAssets")
        if isinstance(related, list):
            for index, item in enumerate(related):
                if isinstance(item, dict):
                    check(item.get("ref"), f"{path}.relatedCryptographicAssets[{index}].ref", crypto=True)
        if ".cryptoProperties" in path:
            for field in ("signatureAlgorithmRef", "subjectPublicKeyRef", "algorithmRef"):
                if field in obj:
                    check(obj[field], path + "." + field, crypto=True)
            if isinstance(obj.get("cryptoRefArray"), list):
                for index, reference in enumerate(obj["cryptoRefArray"]):
                    check(reference, f"{path}.cryptoRefArray[{index}]", crypto=True)
            if ".cipherSuites[" in path and isinstance(obj.get("algorithms"), list):
                for index, reference in enumerate(obj["algorithms"]):
                    check(reference, f"{path}.algorithms[{index}]", crypto=True)

    for index, composition in enumerate(document.get("compositions", [])):
        if not isinstance(composition, dict):
            continue
        for field in ("assemblies", "dependencies", "vulnerabilities"):
            references = composition.get(field)
            if isinstance(references, list):
                for position, reference in enumerate(references):
                    check(reference, f"$.compositions[{index}].{field}[{position}]", external=field == "assemblies")
    for index, annotation in enumerate(document.get("annotations", [])):
        if isinstance(annotation, dict) and isinstance(annotation.get("subjects"), list):
            for position, reference in enumerate(annotation["subjects"]):
                check(reference, f"$.annotations[{index}].subjects[{position}]", external=True)
    return errors


def validate_bom(document: Any) -> list[str]:
    """Return validation errors, or an empty list for a conforming local BOM.

    This function always applies the bundled CycloneDX 1.7 schema, independently
    of the document's optional ``$schema`` string. No external URL is resolved.
    A missing optional dependency raises RuntimeError instead of a false pass.
    """
    validator = _validator()
    errors = []
    if not isinstance(document, dict):
        return ["$: the BOM document must be a JSON object"]
    if document.get("specVersion") != SPEC_VERSION:
        errors.append("$.specVersion: this validator requires CycloneDX 1.7")
    try:
        for error in validator.iter_errors(document):
            path = "$" + "".join(
                f"[{part}]" if isinstance(part, int) else "." + str(part)
                for part in error.absolute_path
            )
            errors.append(f"{path}: {error.message[:1500]}")
            if len(errors) >= MAX_VALIDATION_ERRORS:
                errors.append("Maximum number of errors reached; correct the errors and validate again.")
                break
        # Malformed container types have already been rejected by the schema.
        # Avoid obscuring those diagnostics with type errors in graph traversal.
        if not errors:
            errors.extend(_reference_errors(document))
    except RecursionError:
        errors.append("$: document depth exceeds the supported limit")
    except Exception as error:
        # Reference resolution or invalid installed schemas are validator
        # failures, not evidence that the submitted document is conforming.
        raise RuntimeError(f"Validation did not complete: {type(error).__name__}") from error
    return errors


def _unique_json_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON contains duplicate fields")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Non-finite JSON number: {value}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="CycloneDX 1.7 JSON BOM to validate")
    args = parser.parse_args(argv)
    try:
        data = read_limited(args.file, max_bytes=64 * 1024 * 1024)
        document = json.loads(
            data.decode("utf-8-sig"), object_pairs_hook=_unique_json_fields,
            parse_constant=_reject_json_constant,
        )
    except (OSError, ValueError, RecursionError) as error:
        print(f"BOM input is unreadable: {error}", file=sys.stderr)
        return 2
    try:
        errors = validate_bom(document)
    except RuntimeError as error:
        print(error, file=sys.stderr)
        return 2
    if errors:
        print("Non-conforming BOM:", file=sys.stderr)
        for error in errors:
            print("  " + error, file=sys.stderr)
        return 1
    print("PASS: CycloneDX 1.7, official schema and local references are valid; no cryptographic verification is implied.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
