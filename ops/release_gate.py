#!/usr/bin/env python3
"""Fail-closed inventory/digest review of a local OAAP full-production evidence manifest.

This is NOT a signature verifier, auditor or publisher. Human attestations need an
independent authenticated review process outside this script. This script checks
completeness, paths, hashes and two explicitly named reviewers per criterion.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GATES = (
    "protocol-frozen", "schemas-published", "l3-conformance", "independent-sdk-parity",
    "offline-signature-and-checkpoint", "revocation-five-seconds",
    "approval-and-budget-hard-stop", "withheld-receipt-detection",
    "independent-security-review", "signed-sbom-and-artifacts",
    "five-consenting-design-partners", "first-sep-merged",
    "approved-license-and-notices", "five-minute-clean-demo",
    "public-conformance-report", "incident-kill-switch-drill",
)
HEX = re.compile(r"^[0-9a-f]{64}$")
VERSION = re.compile(r"^\d+\.\d+\.\d+$")


def load_json(path: Path):
    def unique(pairs):
        out = {}
        for key, val in pairs:
            if key in out:
                raise ValueError(f"Duplicate key: {key}")
            out[key] = val
        return out
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def artifact(ref, root: Path) -> str:
    if not isinstance(ref, dict) or set(ref) != {"path", "sha256"}:
        raise ValueError("Expected artifact path and SHA-256")
    path, expected = ref["path"], ref["sha256"]
    if not isinstance(path, str) or not path or Path(path).is_absolute():
        raise ValueError("Expected relative path")
    rel = Path(path)
    if ".." in rel.parts or any(x in (".", "..") for x in rel.parts):
        raise ValueError("Traversal not permitted")
    if not isinstance(expected, str) or not HEX.fullmatch(expected):
        raise ValueError("Expected lowercase SHA-256")
    base = root.resolve(strict=True)
    candidate = base / rel
    for parent in [candidate, *candidate.parents]:
        if parent == base:
            break
        if parent.is_symlink():
            raise ValueError("Symlink not permitted")
    actual = candidate.resolve(strict=True)
    if actual == base or not actual.is_relative_to(base) or not actual.is_file():
        raise ValueError("Expected regular evidence file inside release evidence root")
    h = hashlib.sha256()
    with actual.open("rb") as fp:
        for block in iter(lambda: fp.read(1024 * 1024), b""):
            h.update(block)
    if h.hexdigest() != expected:
        raise ValueError(f"Digest mismatch for {path}")
    return str(actual)


def evaluate(manifest: dict, root: Path) -> list[str]:
    errors: list[str] = []
    try:
        expected_ids = {f["id"] for f in load_json(HERE / "features.json")["features"]}
        if expected_ids != set(range(1,101)):
            raise ValueError("Feature register must contain IDs 1–100")
    except (ValueError, OSError, TypeError, KeyError) as exc:
        return [f"Feature register invalid: {exc}"]
    if not isinstance(manifest, dict):
        return ["Manifest must be an object"]
    required = {"schema_version", "profile", "version", "source_artifact", "reviewers", "features", "ship_gates"}
    if set(manifest) != required:
        errors.append("Manifest fields do not match expected layout")
    if manifest.get("schema_version") != 1 or manifest.get("profile") != "full-production":
        errors.append("Only full-production manifest schema v1 is accepted")
    version=manifest.get("version")
    if not isinstance(version,str) or not VERSION.fullmatch(version):
        errors.append("Production version must be a stable numeric semantic version")
    try:
        artifact(manifest.get("source_artifact"), root)
    except (OSError, ValueError) as exc:
        errors.append(f"Source artifact: {exc}")
    source = manifest.get("source_artifact")
    source_digest = source.get("sha256") if isinstance(source,dict) else None
    reviewers = manifest.get("reviewers")
    if not isinstance(reviewers, list) or not all(isinstance(s,str) and s.strip() == s and len(s) >= 3 for s in reviewers):
        reviewers = []
    if len(set(reviewers)) < 2 or len(set(reviewers)) != len(reviewers):
        errors.append("At least two distinct declared reviewers required")

    def review(label:str, item):
        if not isinstance(item, dict):
            errors.append(f"{label}: missing review")
            return
        if item.get("status") != "verified-independent" or item.get("source_sha256") != source_digest:
            errors.append(f"{label}: missing independently verified, artifact-bound status")
        declared = item.get("reviewers")
        if not isinstance(declared, list) or not all(isinstance(x,str) for x in declared) or len(set(declared)) < 2 or not set(declared) <= set(reviewers):
            errors.append(f"{label}: expected two distinct declared reviewers")
        result = item.get("review_summary")
        if not isinstance(result, str) or len(result.strip()) < 15:
            errors.append(f"{label}: review summary missing")
        refs = item.get("evidence")
        if not isinstance(refs, list) or not refs:
            errors.append(f"{label}: no supporting evidence")
            return
        seen=set()
        for ref in refs:
            try:
                filename=artifact(ref,root)
                if filename in seen:
                    raise ValueError("Duplicate evidence reference")
                if source is not None and isinstance(source,dict) and filename == str((root/source.get("path","")).resolve()):
                    raise ValueError("Source artifact alone is not acceptance evidence")
                seen.add(filename)
            except (OSError, ValueError, TypeError) as exc:
                errors.append(f"{label}: {exc}")

    features=manifest.get("features")
    if not isinstance(features,list):
        errors.append("Feature list missing")
        features=[]
    found={}
    for item in features:
        id_ = item.get("id") if isinstance(item,dict) else None
        if type(id_) is not int or id_ not in expected_ids or id_ in found:
            errors.append(f"Invalid or duplicate feature ID: {id_}")
            continue
        found[id_] = item
    for id_ in sorted(expected_ids):
        review(f"Feature {id_}", found.get(id_))
    gates=manifest.get("ship_gates")
    if not isinstance(gates,dict):
        gates={}
    for name in sorted(GATES):
        review(f"Ship gate {name}", gates.get(name))
    if set(gates)-set(GATES):
        errors.append("Unknown ship gate(s)")
    return errors


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest",type=Path,nargs="?",default=HERE/"production-evidence.example.json")
    parser.add_argument("--evidence-root",type=Path,default=HERE.parent)
    args=parser.parse_args()
    try:
        errors=evaluate(load_json(args.manifest),args.evidence_root)
    except (OSError, ValueError, TypeError) as exc:
        errors=[str(exc)]
    if errors:
        print(f"PRODUCTION BLOCKED — {len(errors)} evidence issue(s)")
        for error in errors:
            print(f"- {error}")
        return 1
    print("Evidence inventory complete. Independent authenticated review and explicit publication authorization STILL REQUIRED.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
