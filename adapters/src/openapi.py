"""Offline OpenAPI -> reviewed OAAP capability manifest. No URL fetching or grants."""
from __future__ import annotations
import argparse
from pathlib import Path
import hashlib
import json
import re
import sys

MAX_BYTES = 512 * 1024
METHODS = frozenset(("get", "put", "post", "delete", "options", "head", "patch", "trace"))
ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$")
MAX_OPS = 128

def unique_mapping(pairs):
    result={}
    for key,val in pairs:
        if not isinstance(key,str) or key in result:
            raise ValueError("Invalid or duplicate mapping key")
        result[key]=val
    return result

def read_file(path):
    p=Path(path)
    if not p.is_file() or p.stat().st_size>MAX_BYTES:
        raise ValueError("Input must be a local file smaller than 512 KiB")
    raw=p.read_bytes()
    if len(raw)>MAX_BYTES: raise ValueError("Input too large")
    text=raw.decode("utf-8",errors="strict")
    if p.suffix.lower() in (".yaml",".yml"):
        try:
            import yaml
        except ImportError as exc:
            raise ValueError("YAML requires optional PyYAML; use JSON without dependencies") from exc
        class StrictYaml(yaml.SafeLoader):
            def compose_node(self,parent,index):
                if self.check_event(yaml.AliasEvent):
                    raise ValueError("YAML aliases are unsupported")
                return super().compose_node(parent,index)
            def construct_mapping(self,node,deep=False):
                return unique_mapping([(self.construct_object(key,deep=deep),self.construct_object(val,deep=deep)) for key,val in node.value])
        return yaml.load(text,Loader=StrictYaml)
    return json.loads(text,object_pairs_hook=unique_mapping,parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Non-finite value")))

def ident(value):
    return isinstance(value,str) and ID.fullmatch(value) is not None

def inspect_spec(spec):
    if not isinstance(spec,dict) or not isinstance(spec.get("openapi"),str) or not re.fullmatch(r"3\.[01]\.\d+",spec["openapi"]):
        raise ValueError("OpenAPI 3.0/3.1 JSON or YAML is required")
    paths=spec.get("paths")
    if not isinstance(paths,dict): raise ValueError("Missing paths")
    operations=[]
    seen=set()
    for path,item in sorted(paths.items()):
        if not isinstance(path,str) or not re.fullmatch(r"/[A-Za-z0-9_./:{}~@%+-]{0,300}",path) or not isinstance(item,dict) or "$ref" in item:
            raise ValueError("Unresolved or malformed path item")
        for method,operation in sorted(item.items()):
            if method not in METHODS:
                continue
            if not isinstance(operation,dict) or "$ref" in operation:
                raise ValueError("Unresolved or malformed operation")
            route=method.upper()+" "+path
            operation_id=operation.get("operationId")
            if operation_id is None:
                operation_id="http."+method+"."+hashlib.sha256(route.encode()).hexdigest()[:24]
            if not ident(operation_id) or operation_id in seen:
                raise ValueError("Invalid or duplicate operationId")
            seen.add(operation_id)
            operations.append({"operation":route,"tool":operation_id,"review_required":True,"write_method":method not in ("get","head","options")})
            if len(operations)>MAX_OPS: raise ValueError("Operation limit exceeded")
    if not operations: raise ValueError("No operations found")
    return operations

def generate(spec,review=None):
    ops=inspect_spec(spec)
    if review is None:
        return {"version":"oaap/0.1","status":"review-required","operations":ops}
    if not isinstance(review,dict) or set(review)!={o["operation"] for o in ops}:
        raise ValueError("Review must explicitly cover every operation once")
    caps=[]
    for op in ops:
        entry=review[op["operation"]]
        if not isinstance(entry,dict) or set(entry)!={"data_scopes","risk","cost_minor","currency","approval_required"}:
            raise ValueError("Review must explicitly specify scope, risk, cost, currency and approval")
        scopes=entry["data_scopes"]
        if not isinstance(scopes,list) or not 1<=len(scopes)<=32 or not all(ident(s) for s in scopes) or len(set(scopes))!=len(scopes):
            raise ValueError("Invalid review data scopes")
        cost=entry["cost_minor"]
        if type(cost) is not int or not 0<=cost<=2**53-1 or entry["currency"]!="USD" or entry["risk"] not in ("low","medium","high") or type(entry["approval_required"]) is not bool:
            raise ValueError("Invalid review policy")
        if op["write_method"] and (entry["risk"]=="low" or not entry["approval_required"]):
            raise ValueError("Potentially mutating methods require approval and at least medium risk")
        caps.append({"tool":op["tool"],"description":"Reviewed operation "+op["operation"],**entry})
    return {"version":"oaap/0.1","capabilities":caps}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input")
    parser.add_argument("--review")
    args=parser.parse_args()
    try:
        print(json.dumps(generate(read_file(args.input),read_file(args.review) if args.review else None),indent=2,ensure_ascii=False))
        return 0
    except Exception:
        print("Cannot generate manifest: invalid input, unresolved path references, or incomplete operator review.",file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(main())
