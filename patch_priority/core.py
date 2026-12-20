"""Deterministic offline risk triage against fictional advisories only."""

from __future__ import annotations

import csv
import json
import re
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

MAX_INPUT_BYTES = 2 * 1024 * 1024
MAX_ENTRIES = 1000
_COMPONENT = re.compile(r"[a-z][a-z0-9._-]{0,79}")
_MOCK_ID = re.compile(r"MOCK-[A-Z0-9-]{1,40}")
_VERSION = re.compile(r"(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})")
_ECOSYSTEMS = {"python", "javascript", "other"}


class InputError(Exception):
    """Unrecognized, unsafe or contradictory input."""


def parse_version(value: Any) -> tuple[int, int, int]:
    if not isinstance(value, str) or not _VERSION.fullmatch(value):
        raise InputError("Only canonical numeric major.minor.patch versions are supported")
    return tuple(map(int, value.split(".")))


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    output: dict[str, Any] = {}
    for k, v in pairs:
        if k in output:
            raise InputError(f"Duplicate JSON field: {k}")
        output[k] = v
    return output


def read_json(path: Path | str) -> dict[str, Any]:
    with Path(path).open("rb") as f:
        payload = f.read(MAX_INPUT_BYTES + 1)
    if len(payload) > MAX_INPUT_BYTES:
        raise InputError("Input exceeds 2 MiB limit")
    try:
        result = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique, parse_float=Decimal)
    except (ValueError, UnicodeError, RecursionError, InvalidOperation) as e:
        raise InputError("Invalid JSON input") from e
    if not isinstance(result, dict):
        raise InputError("Input must be a JSON object")
    return result


def _records(data: dict[str, Any], field: str) -> list[dict[str, Any]]:
    if (
        not isinstance(data, dict)
        or set(data) != {"schema_version", "synthetic", field}
        or type(data["schema_version"]) is not int
        or data["schema_version"] != 1
        or data["synthetic"] is not True
        or not isinstance(data[field], list)
        or len(data[field]) > MAX_ENTRIES
    ):
        raise InputError(f"Invalid schema or synthetic marker for {field}")
    return data[field]


def _identity(entry: dict[str, Any]) -> tuple[str, str]:
    ecosystem, name = entry["ecosystem"], entry["name"]
    if not isinstance(ecosystem, str) or ecosystem not in _ECOSYSTEMS or not isinstance(name, str) or not _COMPONENT.fullmatch(name):
        raise InputError("Invalid ecosystem or lowercase canonical package name")
    return ecosystem, name


def _score(value: Any) -> Decimal:
    if isinstance(value, bool) or not isinstance(value, (Decimal, int, float)):
        raise InputError("Severity score must be numeric")
    try:
        score = Decimal(str(value))
        if not score.is_finite() or not 0 <= score <= 10 or score.quantize(Decimal("0.1")) != score:
            raise InputError("Severity must be 0–10 with at most one decimal")
    except InvalidOperation as e:
        raise InputError("Invalid numeric severity score") from e
    return score


def _component_inventory(data: dict[str, Any]) -> list[dict[str, Any]]:
    result = []
    seen = set()
    for entry in _records(data, "components"):
        if not isinstance(entry, dict) or set(entry) != {"ecosystem", "name", "version", "internet_exposed", "business_critical"}:
            raise InputError("Invalid component record")
        identity = _identity(entry)
        version = parse_version(entry["version"])
        if (*identity, version) in seen:
            raise InputError("Duplicate component version")
        seen.add((*identity, version))
        for key in ("internet_exposed", "business_critical"):
            if type(entry[key]) is not bool:
                raise InputError("Exposure and criticality must be booleans")
        result.append({**entry, "_version": version, "_identity": identity})
    return result


def _advisories(data: dict[str, Any]) -> list[dict[str, Any]]:
    results = []
    seen = set()
    for entry in _records(data, "advisories"):
        if not isinstance(entry, dict) or set(entry) != {"id", "ecosystem", "name", "introduced", "fixed", "severity", "exploit_observed_mock"}:
            raise InputError("Invalid advisory record")
        identity = _identity(entry)
        if not isinstance(entry["id"], str) or not _MOCK_ID.fullmatch(entry["id"]) or entry["id"] in seen:
            raise InputError("Only unique fictional MOCK-* advisory IDs are supported")
        seen.add(entry["id"])
        introduced = parse_version(entry["introduced"])
        fixed = parse_version(entry["fixed"]) if entry["fixed"] is not None else None
        if fixed is not None and fixed <= introduced:
            raise InputError("Fixed version must be later than introduced version")
        if type(entry["exploit_observed_mock"]) is not bool:
            raise InputError("Mock exploitation flag must be boolean")
        results.append({**entry, "_identity": identity, "_start": introduced, "_fixed": fixed, "_severity": _score(entry["severity"])})
    return results


def _priority(component: dict[str, Any], advisory: dict[str, Any]) -> tuple[Decimal, str, list[str]]:
    parts = [(advisory["_severity"], f"mock severity {advisory['_severity']:.1f}")]
    if component["internet_exposed"]:
        parts.append((Decimal("2.0"), "internet exposure +2.0"))
    if component["business_critical"]:
        parts.append((Decimal("1.0"), "business criticality +1.0"))
    if advisory["exploit_observed_mock"]:
        parts.append((Decimal("2.0"), "fictional observed exploitation +2.0"))
    score = sum((amount for amount, _ in parts), Decimal("0"))
    priority = "P1" if score >= Decimal("10") else "P2" if score >= Decimal("7") else "P3" if score >= Decimal("4") else "P4"
    return score, priority, [reason for _, reason in parts]


def assess(sbom: dict[str, Any], knowledge: dict[str, Any]) -> dict[str, Any]:
    """Match identity and introduced-inclusive/fixed-exclusive version ranges."""
    components = _component_inventory(sbom)
    advisories = _advisories(knowledge)
    index: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for advisory in advisories:
        index.setdefault(advisory["_identity"], []).append(advisory)
    findings, unmatched = [], []
    count = {p: 0 for p in ("P1", "P2", "P3", "P4")}
    for component in components:
        found = False
        for advisory in index.get(component["_identity"], []):
            version, start, fixed = component["_version"], advisory["_start"], advisory["_fixed"]
            if version < start or (fixed is not None and version >= fixed):
                continue
            found = True
            score, priority, rationale = _priority(component, advisory)
            count[priority] += 1
            recommendation = "Review upgrade and regression test" if fixed is not None else "Review compensating controls; no mock fixed version supplied"
            findings.append({
                "ecosystem": component["ecosystem"], "name": component["name"],
                "version": component["version"], "advisory": advisory["id"],
                "introduced": advisory["introduced"], "fixed": advisory["fixed"],
                "score": float(score), "priority": priority, "rationale": rationale,
                "recommendation": recommendation,
            })
        if not found:
            unmatched.append({k: component[k] for k in ("ecosystem", "name", "version")})
    findings.sort(key=lambda v: (v["priority"], -v["score"], v["ecosystem"], v["name"], parse_version(v["version"]), v["advisory"]))
    unmatched.sort(key=lambda v: (v["ecosystem"], v["name"], parse_version(v["version"])))
    return {
        "synthetic": True,
        "notice": "Fictional advisory matching only. No claim of actual vulnerabilities or security.",
        "components_count": len(components),
        "advisories_count": len(advisories),
        "matched_components": len(components) - len(unmatched),
        "findings_count": len(findings),
        "priorities": count,
        "findings": findings,
        "no_mock_match": unmatched,
    }


def export_csv(report: dict[str, Any], output: Path | str) -> None:
    """Write a new file only; safe when supplied with an assess() result."""
    keys = ("ecosystem", "name", "version", "advisory", "introduced", "fixed", "score", "priority", "rationale", "recommendation")
    with Path(output).open("x", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=("synthetic", *keys))
        writer.writeheader()
        for item in report["findings"]:
            row = {"synthetic": "true", **{k: item[k] for k in keys}}
            row["rationale"] = "; ".join(row["rationale"])
            # Os textos são provenientes de campos validados ou constantes do programa.
            writer.writerow(row)
