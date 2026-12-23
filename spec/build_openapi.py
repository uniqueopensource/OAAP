"""Emit the local OAAP HTTP profile as OpenAPI 3.1; no external dereference."""
import json
from pathlib import Path

HERE = Path(__file__).parent
def schema(name): return {"$ref": "../schemas/" + name + ".schema.json"}
def content(name): return {"content":{"application/json":{"schema":schema(name)}}}
def response(name, description): return {"description":description, **content(name)}
def error(description): return response("error-response",description)
def op(operation_id, description, auth=None, req=None, resp=None, code="200", extra=None):
    data = {"operationId":operation_id,"description":description,"security":[] if auth is None else [{auth:[]}],
            "responses": {code:response(resp,"Successful protocol response") if resp else {"description":"Success"}}}
    if req: data["requestBody"]={"required":True,**content(req)}
    if auth: data["responses"]["401"]=error("Missing or invalid credential.")
    if req: data["responses"]["400"]=error("Malformed input or unsupported feature.")
    data["responses"]["429"]=error("Rate limit exceeded.")
    data["responses"]["503"]=error("Gateway cannot safely evaluate current authority.")
    if extra: data["responses"].update(extra)
    return data

principal = {"name":"principal","in":"query","required":True,"schema":{"$ref":"../schemas/common.schema.json#/$defs/id"}}
invocation = {"name":"invocation_id","in":"path","required":True,"schema":{"$ref":"../schemas/common.schema.json#/$defs/id"}}
not_found={"404":error("No matching resource.")}
paths = {
    "/v1/manifest":{"get":op("declare","List the operator-controlled capability manifest.",resp="authority-manifest")},
    "/v1/keys":{"get":op("getKeys","Discover public receipt keys; discovery alone is not trust.",resp="key-set")},
    "/v1/grants":{"post":op("grant","Issue a bounded credential; operator only.",auth="AdministratorBearer",req="grant-request",resp="grant-response",code="201")},
    "/v1/invoke":{"post":op("invoke","Evaluate the authenticated action. ALLOW, HOLD, and DENY are structured HTTP 200 outcomes; never retry a terminal denial blindly.",auth="GrantBearer",req="invoke-request",resp="invoke-response")},
    "/v1/approvals/{invocation_id}":{
        "parameters":[invocation],
        "get":op("approvalStatus","Retrieve stored pending action or terminal response.",auth="AdministratorBearer",resp="approval-status",extra=not_found),
        "post":op("resolveApproval","Resolve exactly the stored action with current authority revalidation.",auth="AdministratorBearer",req="approval-request",resp="invoke-response",extra=not_found)},
    "/v1/revoke":{"post":op("revoke","Mark grant revoked; descendants fail current-authority checks.",auth="AdministratorBearer",req="revocation-request",resp="revocation-response",extra=not_found)},
    "/v1/receipts":{"get":{"parameters":[principal],**op("getReceipts","Read a principal's chain as administrator. Principal-level access is a future extension.",auth="AdministratorBearer",resp="receipt-list")}},
    "/v1/checkpoints":{"get":{"parameters":[principal],**op("getCheckpoint","Export signed chain-head assertion for independent retention.",auth="AdministratorBearer",resp="checkpoint")}},
    "/healthz":{"get":{"operationId":"liveness","security":[],"responses":{"200":{"description":"Process is live","content":{"application/json":{"schema":{"type":"object","additionalProperties":False,"properties":{"status":{"const":"ok"}},"required":["status"]}}}},"429":error("Rate limit exceeded.")}}},
    "/readyz":{"get":{"operationId":"readiness","security":[],"responses":{"200":{"description":"Local readiness status","content":{"application/json":{"schema":{"type":"object","additionalProperties":False,"properties":{"status":{"enum":["ready","unavailable"]}},"required":["status"]}}}},"429":error("Rate limit exceeded."),"503":error("Authoritative store unavailable.")}}},
    "/metrics":{"get":{"operationId":"metrics","security":[],"responses":{"200":{"description":"Local Prometheus text exposition; protect in production.","content":{"text/plain":{"schema":{"type":"string"}}}},"429":error("Rate limit exceeded.")}}}
}
doc={"openapi":"3.1.0","jsonSchemaDialect":"https://json-schema.org/draft/2020-12/schema",
    "info":{"title":"OAAP local HTTP reference profile","version":"0.1.0-draft",
            "description":"Experimental synthetic CRM profile. Not an external production or OAuth authorization server."},
    "servers":[{"url":"http://127.0.0.1:8787","description":"Development loopback only"}],
    "paths":paths,
    "components":{"securitySchemes":{
        "AdministratorBearer":{"type":"http","scheme":"bearer","description":"Separate secret administrator credential; never supplied by an agent."},
        "GrantBearer":{"type":"http","scheme":"bearer","bearerFormat":"JWT","description":"Gateway-issued Ed25519 signed grant. No DPoP support in this version."}}}}
(HERE/"openapi.json").write_text(json.dumps(doc,indent=2)+"\n")
