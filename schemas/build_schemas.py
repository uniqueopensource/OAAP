"""Deterministically generate OAAP 0.1 draft JSON schemas."""
import json
from pathlib import Path

ROOT = Path(__file__).parent
BASE = "https://uniqueoss.com/oaap/schemas/"
DRAFT = "https://json-schema.org/draft/2020-12/schema"

def url(name): return BASE + name + ".v0.1.json"
def ref(name, path=""): return {"$ref": url(name) + path}
def common(name): return ref("common", "#/$defs/" + name)
def obj(properties, required=None, **extra):
    return {"type": "object", "additionalProperties": False, "properties": properties,
            "required": list(properties if required is None else required), **extra}
def enum(*values): return {"enum": list(values)}
def array(items, **extra): return {"type": "array", "items": items, **extra}
def string(**kwargs): return {"type": "string", **kwargs}
def write(name, title, data, examples=()):
    schema = {"$schema": DRAFT, "$id": url(name), "title": title, **data}
    if examples: schema["examples"] = list(examples)
    (ROOT / (name + ".schema.json")).write_text(json.dumps(schema, indent=2, ensure_ascii=False) + "\n")

identifier = string(minLength=1, maxLength=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$(?![\s\S])")
text = string(minLength=1, maxLength=1024)
safe = {"type": "integer", "minimum": 0, "maximum": 9007199254740991}
positive = {**safe, "minimum": 1}
time = string(format="date-time", pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$")
digest = string(minLength=64,maxLength=64,pattern=r"^[0-9a-f]{64}$(?![\s\S])")
jkt = string(minLength=43,maxLength=43,pattern=r"^[A-Za-z0-9_-]{43}$(?![\s\S])")
sig = string(minLength=86,maxLength=86,pattern=r"^[A-Za-z0-9_-]{86}$(?![\s\S])")
ids = array(common("id"), minItems=1, maxItems=32, uniqueItems=True)
decision = enum("ALLOW", "DENY", "HOLD", "APPROVE", "EXPIRE", "OUTCOME")
write("common", "Shared definitions", {"$defs": {
    "id": identifier, "text": text, "safeInteger": safe, "positiveInteger": positive,
    "timestamp": time, "sha256": digest, "jkt": jkt, "signature": sig,
    "ids": ids, "currency": {"const": "USD"}, "version": {"const": "oaap/0.1"},
    "decision": decision,
    "jsonValue": {"anyOf":[{"type":"null"},{"type":"boolean"},{"type":"string"},
        {"type":"integer","minimum":-9007199254740991,"maximum":9007199254740991},
        {"type":"array","items":common("jsonValue")},
        {"type":"object","additionalProperties":common("jsonValue")}]} 
}})

capability = obj({"tool": common("id"), "description": common("text"), "data_scopes": common("ids"),
                  "risk": enum("low", "medium", "high"), "cost_minor": common("safeInteger"),
                  "currency": common("currency"), "approval_required": {"type":"boolean"}})
manifest = obj({"version": common("version"), "capabilities": array(capability, maxItems=128)})
write("authority-manifest", "Authority manifest (reference profile)", manifest, [{
    "version": "oaap/0.1", "capabilities": [
        {"tool":"crm.read", "description":"Read synthetic CRM record", "data_scopes":["demo"], "risk":"low",
         "cost_minor":1,"currency":"USD","approval_required":False},
        {"tool":"crm.delete", "description":"Delete synthetic CRM record", "data_scopes":["demo"], "risk":"high",
         "cost_minor":5, "currency":"USD","approval_required":True}]}])

grant_props = {"principal": common("id"), "agent": common("id"), "tools": common("ids"),
               "data_scopes": common("ids"), "expires_at": common("timestamp"), "budget_minor": common("safeInteger"),
               "currency": common("currency"), "parent_grant_id": common("id")}
grant_required = list(grant_props)[:7]
grant = {"principal":"human-1","agent":"agent-1","tools":["crm.read","crm.delete"],
         "data_scopes":["demo"],"expires_at":"2027-01-01T12:00:00Z","budget_minor":20,"currency":"USD"}
write("grant-request", "Grant issuance request", obj(grant_props, grant_required), [grant])

# The JWT is a compact signed JWS; the payload is validated here independently of the signature.
payload_props = {"iss": {"const":"oaap-gateway"}, "aud": {"const":"oaap/v1"}, "sub": common("id"),
                 "act": obj({"sub": common("id")}), "jti": common("id"), "exp": common("positiveInteger"),
                 "grant_id": common("id"), "scope": common("ids")}
payload_example = {"iss":"oaap-gateway","aud":"oaap/v1","sub":"human-1","act":{"sub":"agent-1"},
                   "jti":"grant-1","exp":1798804800,"grant_id":"grant-1","scope":["crm.read"]}
write("delegation-token", "Decoded delegation JWT claims; cryptographic verification required", obj(payload_props), [payload_example])
write("compact-token", "Compact JWS credential syntax only", string(pattern=r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{86}$(?![\s\S])", maxLength=8192), ["eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJodW1hbi0xIn0." + "A"*86])
grant_response = dict(grant_props)
grant_response["parent_grant_id"] = {"anyOf":[common("id"),{"type":"null"}]}
grant_response["grant_id"] = common("id")
grant_response["token"] = ref("compact-token")
write("grant-response", "Successful grant issuance response", obj(grant_response),
      [{**grant,"parent_grant_id":None,"grant_id":"grant-1","token":"eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJodW1hbi0xIn0."+"A"*86}])


consent = obj({"consent_id": common("id"), "display": common("text"), "grant": ref("grant-request"),
               "revocable": {"const":True}, "approval_required": array(common("id"), maxItems=32, uniqueItems=True)})
write("consent-object", "Portable consent statement (future transport; not a credential)", consent,
      [{"consent_id":"consent-1","display":"Allow agent-1 to read and request approval for deletion in the synthetic demo.",
        "grant":grant,"revocable":True,"approval_required":["crm.delete"]}])

budget = obj({"currency":common("currency"), "per_call_minor":common("safeInteger"),
              "per_session_minor":common("safeInteger"),"per_day_minor":common("safeInteger")})
write("budget", "Policy budget shape (roadmap; grant-wide budget is current profile)", budget,
      [{"currency":"USD","per_call_minor":5,"per_session_minor":20,"per_day_minor":50}])

policy = obj({"rule_id": common("id"), "effect": enum("allow","deny","require_approval"), "tools": common("ids"),
              "data_scopes": common("ids"), "risk_levels": array(enum("low","medium","high"), minItems=1, uniqueItems=True),
              "budget": ref("budget"),"time_window":obj({"not_before":common("timestamp"),"not_after":common("timestamp")})},
             ["rule_id","effect","tools","data_scopes"])
write("policy-rule", "Policy rule grammar (portable configuration extension; not an HTTP API)", policy,
      [{"rule_id":"delete-hold","effect":"require_approval","tools":["crm.delete"],"data_scopes":["demo"],
        "risk_levels":["high"],"budget":{"currency":"USD","per_call_minor":5,"per_session_minor":20,"per_day_minor":50}}])

recordargs = obj({"record_id": common("id")})
write("crm-arguments", "Synthetic CRM adapter arguments", recordargs, [{"record_id":"record-1"}])
invoke = obj({"tool":common("id"),"data_scope":common("id"),"arguments":{"type":"object","additionalProperties":common("jsonValue")},
              "idempotency_key":common("id"),"correlation_id":common("id"),"dry_run":{"type":"boolean"}},
             ["tool","data_scope","arguments","idempotency_key","correlation_id"])
inv = {"tool":"crm.delete","data_scope":"demo","arguments":{"record_id":"record-1"},
       "idempotency_key":"operation-1","correlation_id":"workflow-1"}
write("invoke-request", "Invocation request (synthetic CRM profile)", invoke, [inv])
write("approval-request", "Authenticated approval decision", obj({"decision":enum("approve","deny"),"reason":string(minLength=1,maxLength=500,pattern=r"\S")}),
      [{"decision":"deny","reason":"Do not remove this demo record"}])
write("revocation-request", "Revocation request", obj({"grant_id":common("id")}), [{"grant_id":"grant-1"}])

receipt_props = {"version":common("version"),"principal":common("id"),"agent":common("id"),
                 "grant_id":common("id"),"invocation_id":common("id"),"idempotency_key":common("id"),
                 "tool":common("id"),"data_scope":common("id"),"argument_digest":common("sha256"),"action_digest":common("sha256"),"dry_run":{"type":"boolean"},"correlation_id":common("id"),
                 "decision":common("decision"),"reason":enum("DENIED_SCOPE","DENIED_BUDGET","EXPIRED","REVOKED","APPROVAL_TIMEOUT","ATTENUATION_VIOLATION","TOOL_NOT_FOUND","INVALID_ARGUMENTS","IDEMPOTENCY_CONFLICT","APPROVAL_REJECTED","APPROVAL_REQUIRED","OK","DRY_RUN","POLICY_DENIED","POLICY_UNAVAILABLE"),"sequence":common("positiveInteger"),
                 "previous_receipt_id":{"anyOf":[common("sha256"),{"type":"null"}]},
                 "created_at":common("timestamp"),"outcome":enum("SUCCEEDED","FAILED","UNKNOWN","SIMULATED"),
                 "result_digest":common("sha256"),"approver":common("id"),"approval_reason_digest":common("sha256")}
receipt_required = list(receipt_props)[:17]
receipt_body = obj(receipt_props, receipt_required, allOf=[
    {"if":{"properties":{"decision":{"const":"HOLD"}}},"then":{"properties":{"reason":{"const":"APPROVAL_REQUIRED"}}}},
    {"if":{"properties":{"decision":{"const":"EXPIRE"}}},"then":{"properties":{"reason":{"const":"APPROVAL_TIMEOUT"}}}},
    {"if":{"properties":{"decision":{"enum":["ALLOW","APPROVE"]}}},"then":{"properties":{"reason":{"const":"OK"}}}},
    {"if":{"properties":{"decision":{"const":"APPROVE"}}},"then":{"required":["approver","approval_reason_digest"]}},
    {"if":{"required":["approval_reason_digest"]},"then":{"required":["approver"],"properties":{"decision":{"enum":["APPROVE","DENY"]}}}},
    {"if":{"properties":{"decision":{"const":"DENY"}}},"then":{"properties":{"reason":{"enum":["DENIED_SCOPE","DENIED_BUDGET","EXPIRED","REVOKED","ATTENUATION_VIOLATION","TOOL_NOT_FOUND","INVALID_ARGUMENTS","IDEMPOTENCY_CONFLICT","APPROVAL_REJECTED","POLICY_DENIED","POLICY_UNAVAILABLE"]}}}},
    {"if":{"properties":{"outcome":{"const":"SIMULATED"}},"required":["outcome"]},"then":{"properties":{"reason":{"const":"DRY_RUN"},"dry_run":{"const":True}}}},
    {"if":{"properties":{"outcome":{"const":"SUCCEEDED"}},"required":["outcome"]},"then":{"properties":{"reason":{"const":"OK"},"dry_run":{"const":False}}}},
    {"if":{"properties":{"decision":{"const":"OUTCOME"}}},"then":{"required":["outcome"]},
     "else":{"not":{"anyOf":[{"required":["outcome"]},{"required":["result_digest"]}]}}},
    {"if":{"properties":{"outcome":{"const":"SUCCEEDED"}},"required":["outcome"]},"then":{},"else":{"not":{"required":["result_digest"]}}},
    {"if":{"properties":{"sequence":{"const":1}}},"then":{"properties":{"previous_receipt_id":{"type":"null"}}},
     "else":{"properties":{"previous_receipt_id":common("sha256")}}}
])
bodyex = {"version":"oaap/0.1","principal":"human-1","agent":"agent-1","grant_id":"grant-1","invocation_id":"invoke-1",
          "idempotency_key":"operation-1","tool":"crm.delete","data_scope":"demo","argument_digest":"a"*64,"action_digest":"d"*64,"dry_run":False,"correlation_id":"workflow-1",
          "decision":"HOLD","reason":"APPROVAL_REQUIRED","sequence":1,"previous_receipt_id":None,
          "created_at":"2026-12-22T21:48:00Z"}
write("receipt-body", "Signed receipt body", receipt_body, [bodyex])
# Example is shape-valid only; signed conformance vectors are separate.
envelope = obj({"body":ref("receipt-body"),"receipt_id":common("sha256"),"signature":common("signature"),"kid":common("sha256")})
write("receipt", "Signed receipt envelope (example is structurally valid, not a signed vector)", envelope,
      [{"body":bodyex, "receipt_id":"b"*64,"signature":"A"*86,"kid":"c"*64}])

response = obj({"invocation_id":common("id"),"decision":common("decision"),"receipt":ref("receipt"),
                "result":common("jsonValue"),"outcome_receipt":ref("receipt")}, ["invocation_id","decision","receipt"])
write("invoke-response", "Invocation decision response", response,
      [{"invocation_id":"invoke-1","decision":"HOLD","receipt":{"body":bodyex,"receipt_id":"b"*64,"signature":"A"*86,"kid":"c"*64}}])

# Signed checkpoint; retain receipt/checkpoint independently.
checkpoint_body = obj({"version":common("version"),"principal":common("id"),"sequence":common("safeInteger"),
                       "head_receipt_id":{"anyOf":[common("sha256"),{"type":"null"}]},"issued_at":common("timestamp")},
                       allOf=[{"if":{"properties":{"sequence":{"const":0}}},
                               "then":{"properties":{"head_receipt_id":{"type":"null"}}},
                               "else":{"properties":{"head_receipt_id":common("sha256")}}}])
checkpoint_ex = {"version":"oaap/0.1","principal":"human-1","sequence":1,"head_receipt_id":"b"*64,
                 "issued_at":"2026-12-22T21:48:00Z"}
write("checkpoint-body", "Signed chain checkpoint body", checkpoint_body, [checkpoint_ex])
checkpoint = obj({"body":ref("checkpoint-body"),"checkpoint_id":common("sha256"),"kid":common("sha256"),"signature":common("signature")})
write("checkpoint", "Independent signed chain checkpoint (example is structural, not signed)", checkpoint,
      [{"body":checkpoint_ex,"checkpoint_id":"d"*64,"kid":"c"*64,"signature":"A"*86}])

key = obj({"kty":{"const":"OKP"},"crv":{"const":"Ed25519"},"x":common("jkt"),"kid":common("sha256")})
write("key-set", "Public verification keys (no private key material)", obj({"keys":array(key,minItems=1,maxItems=128)}),
      [{"keys":[{"kty":"OKP","crv":"Ed25519","x":"A"*43,"kid":"c"*64}]}])

write("approval-status", "Administrator pending action details", obj({"invocation_id":common("id"),"request":ref("invoke-request"),"response":ref("invoke-response"),"expires_at":{"anyOf":[common("timestamp"),{"type":"null"}]}}))
write("receipt-list", "Administrator receipt export", obj({"receipts":array(ref("receipt"))}), [{"receipts":[]}])

write("revocation-response", "Revocation acknowledgement", obj({"grant_id":common("id"),"revoked":{"const":True}}),[{"grant_id":"grant-1","revoked":True}])
write("error-response", "HTTP error response", obj({"error":string(minLength=1,maxLength=64,pattern=r"^[A-Z][A-Z0-9_]*$")}), [{"error":"INVALID_REQUEST"}])
