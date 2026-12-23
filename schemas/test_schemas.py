#!/usr/bin/env python3
"""Offline schema validation; this suite checks shapes, not cryptographic authenticity."""
from __future__ import annotations
import argparse
import copy
import json
from datetime import datetime
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

HERE = Path(__file__).parent
SCHEMAS = {p.name.removesuffix(".schema.json"): json.loads(p.read_text())
           for p in sorted(HERE.glob("*.schema.json"))}
REGISTRY = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in SCHEMAS.values())
CHECKER = FormatChecker()

# The local profile uses a UTC timestamp with ordinary seconds (no leap seconds).
# Define the checker explicitly so validation does not silently weaken when the
# optional jsonschema RFC3339 validation dependency isn't installed.
@CHECKER.checks("date-time", raises=ValueError)
def _utc_date_time(value):
    if not isinstance(value, str):
        return True  # type validator handles this
    if not value.endswith("Z"):
        return False
    parsed = datetime.fromisoformat(value)
    return parsed.utcoffset() is not None and parsed.utcoffset().total_seconds() == 0


def validator(name: str) -> Draft202012Validator:
    return Draft202012Validator(SCHEMAS[name], registry=REGISTRY, format_checker=CHECKER)


def example(name: str):
    return copy.deepcopy(SCHEMAS[name]["examples"][0])


def tests() -> None:
    n = 0
    for name, schema in SCHEMAS.items():
        Draft202012Validator.check_schema(schema)
        n += 1
        assert schema["$id"].startswith("https://uniqueoss.com/oaap/schemas/")
        for item in schema.get("examples", []):
            validator(name).validate(item)
            n += 1

    def reject(name: str, doc, label: str) -> None:
        nonlocal n
        errors = list(validator(name).iter_errors(doc))
        assert errors, f"unexpected acceptance: {name}: {label}"
        n += 1

    def accept(name: str, doc) -> None:
        nonlocal n
        validator(name).validate(doc)
        n += 1

    # Every object at a trust boundary rejects unknown fields.
    for name in ("grant-request", "authority-manifest", "invoke-request",
                 "approval-request", "revocation-request", "delegation-token",
                 "receipt", "receipt-body", "checkpoint", "checkpoint-body",
                 "invoke-response", "consent-object", "policy-rule", "budget", "key-set"):
        value = example(name)
        value["surprise"] = True
        reject(name, value, "unexpected field")

    bad_grant = {
        "tools": ["crm.read", "crm.read"], "data_scopes": [],
        "expires_at": "2026-02-31T12:00:00Z", "budget_minor": -1, "currency": "EUR",
        "agent": "../agent",
    }
    for key, value in bad_grant.items():
        doc = example("grant-request")
        doc[key] = value
        reject("grant-request", doc, key)
    for value in (9007199254740992, 1.25, "12", True):
        doc = example("grant-request"); doc["budget_minor"] = value
        reject("grant-request", doc, "unsafe monetary amount")
    doc = example("grant-request"); doc["cnf"] = {"jkt": "A"*43}
    reject("grant-request", doc, "unimplemented confirmation profile")
    doc = example("grant-request"); doc["agent"] = "agent-id\n"
    reject("grant-request", doc, "trailing newline in ID")
    doc = example("grant-request"); doc["parent_grant_id"] = "grant-parent"
    accept("grant-request", doc)

    doc = example("authority-manifest"); doc["capabilities"][0]["cost_minor"] = 1.5
    reject("authority-manifest", doc, "nonintegral cost")
    doc = example("invoke-request"); doc["principal"] = "fake-human"
    reject("invoke-request", doc, "agent self-asserts principal")
    doc = example("invoke-request"); doc["arguments"]["extra"] = 1
    accept("invoke-request", doc)
    reject("crm-arguments", doc["arguments"], "arbitrary CRM args")
    doc = example("invoke-request"); doc["arguments"] = {"record_id": "x"*129}
    reject("crm-arguments", doc["arguments"], "oversized ID")
    doc = example("invoke-request"); doc["dry_run"] = "false"
    reject("invoke-request", doc, "wrong dry run type")
    doc = example("invoke-request"); doc["arguments"] = {"x":{"invalid":1.5}}
    reject("invoke-request", doc, "unsafe numeric argument")
    doc = example("grant-request"); doc["expires_at"] = "2027-01-01T00:00:00.1Z"
    reject("grant-request", doc, "noncanonical time fraction")
    doc = example("approval-request"); doc["reason"] = "x"*501
    reject("approval-request", doc, "oversized approval reason")

    for key, value in {"aud":"something-other", "iss":"unknown", "scope":"crm.read",
                       "exp":-1, "jti":None, "act":{"sub":"agent-1","spoof":"admin"}}.items():
        doc = example("delegation-token"); doc[key] = value
        reject("delegation-token", doc, key)

    for key, value in {"receipt_id":"g"*64,"signature":"A"*85,"kid":"unknown",
                       "body":None}.items():
        doc = example("receipt"); doc[key] = value
        reject("receipt", doc, key)
    for key, value in {"sequence":0, "previous_receipt_id":"b"*64,
                       "version":"oaap/2", "decision":"SUCCESS","reason":"freeform reason",
                       "argument_digest":"A"*64,"action_digest":"f"*63,"dry_run":"false",
                       "data_scope":"../demo","created_at":"not-a-date"}.items():
        doc = example("receipt-body"); doc[key] = value
        reject("receipt-body", doc, key)
    # OUTCOME is the only decision with an outcome and result digest requires success.
    doc = example("receipt-body"); doc["decision"] = "OUTCOME"; doc["reason"] = "OK"
    reject("receipt-body", doc, "missing outcome")
    doc["outcome"] = "FAILED"; doc["result_digest"] = "e"*64
    reject("receipt-body", doc, "failed result digest")
    doc["outcome"] = "SUCCEEDED"; accept("receipt-body", doc)
    doc["sequence"] = 2; reject("receipt-body", doc, "missing predecessor")
    doc["previous_receipt_id"] = "f"*64; accept("receipt-body", doc)
    doc["decision"] = "ALLOW"; reject("receipt-body", doc, "allow with outcome")
    doc = example("receipt-body"); del doc["data_scope"]
    reject("receipt-body", doc, "missing resource binding")
    doc = example("receipt-body"); doc["approval_reason_digest"] = "not-a-digest"
    reject("receipt-body", doc, "malformed approval reason digest")
    doc = example("receipt-body"); doc.update(decision="APPROVE",reason="OK")
    reject("receipt-body", doc, "approval without authenticated approver evidence")
    doc.update(approver="admin",approval_reason_digest="e"*64); accept("receipt-body", doc)
    doc = example("receipt-body"); doc["reason"] = "OK"
    reject("receipt-body", doc, "inconsistent hold reason")

    doc = example("key-set"); doc["keys"][0]["d"] = "A"*43
    reject("key-set", doc, "private key material")
    doc = example("checkpoint-body"); doc["sequence"] = 0
    reject("checkpoint-body", doc, "zero nonempty head")
    doc["head_receipt_id"] = None; accept("checkpoint-body", doc)
    doc["sequence"] = 2; reject("checkpoint-body", doc, "positive null head")
    doc = example("checkpoint"); doc["signature"] += "="
    reject("checkpoint", doc, "padded signature")

    # Confirm the bundled raw field references resolve without network access.
    doc = example("grant-request")
    assert list(validator("grant-request").iter_errors(doc)) == []
    print(f"PASS: {n} schema/fixture/negative checks across {len(SCHEMAS)} bundled schemas")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schema", choices=sorted(SCHEMAS), help="validate a supplied JSON file")
    parser.add_argument("json_file", nargs="?", type=Path)
    args = parser.parse_args()
    if args.schema or args.json_file:
        if args.schema is None or args.json_file is None:
            parser.error("--schema and JSON_FILE are required together")
        validator(args.schema).validate(json.loads(args.json_file.read_text()))
        print(f"PASS: {args.json_file} conforms to {args.schema}")
    else:
        tests()
