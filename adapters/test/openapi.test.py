import importlib.util
from pathlib import Path
import tempfile
import unittest
import json
from copy import deepcopy

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("oaap_openapi",ROOT/"src/openapi.py")
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
OPENAPI=json.loads((ROOT/"examples/openapi.json").read_text())
REVIEW=json.loads((ROOT/"examples/openapi-review.json").read_text())

class OpenApiTests(unittest.TestCase):
    def test_review_required_output_not_manifest(self):
        result=mod.generate(OPENAPI)
        self.assertEqual(result["status"],"review-required")
        self.assertNotIn("capabilities",result)
        self.assertEqual(len(result["operations"]),2)
    def test_explicit_review(self):
        manifest=mod.generate(OPENAPI,REVIEW)
        self.assertEqual(len(manifest["capabilities"]),2)
        self.assertTrue(next(c for c in manifest["capabilities"] if c["tool"]=="crm.delete")["approval_required"])
    def test_review_must_be_complete(self):
        with self.assertRaises(ValueError):
            mod.generate(OPENAPI,{})
    def test_mutating_method_requires_approval(self):
        review=deepcopy(REVIEW)
        review["DELETE /records/{id}"]["approval_required"]=False
        with self.assertRaises(ValueError):
            mod.generate(OPENAPI,review)
    def test_invalid_budget_and_scope(self):
        for update in [{"cost_minor":True},{"cost_minor":-1},{"data_scopes":[]},{"currency":"EUR"}]:
            review=deepcopy(REVIEW);review["GET /records/{id}"].update(update)
            with self.assertRaises(ValueError):
                mod.generate(OPENAPI,review)
    def test_external_ref_not_fetched(self):
        value=deepcopy(OPENAPI);value["paths"]["/external"]={"$ref":"https://invalid.example/openapi.json"}
        with self.assertRaises(ValueError):
            mod.generate(value)
    def test_duplicate_operation_id(self):
        value=deepcopy(OPENAPI);value["paths"]["/other"]={"get":{"operationId":"crm.read"}}
        with self.assertRaises(ValueError):
            mod.generate(value)
    def test_duplicate_json_keys_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"test.json";p.write_text('{"openapi":"3.0.0","openapi":"3.1.0"}')
            with self.assertRaises(ValueError):
                mod.read_file(p)
    def test_yaml_optional_and_alias_rejected(self):
        try: import yaml
        except ImportError: self.skipTest("PyYAML optional dependency not installed")
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"openapi.yaml"
            p.write_text(yaml.safe_dump(OPENAPI))
            self.assertEqual(len(mod.generate(mod.read_file(p))["operations"]),2)
            p.write_text("openapi: &v 3.1.0\npaths: *v\n")
            with self.assertRaises(ValueError):
                mod.read_file(p)
    def test_fallback_ids_are_deterministic(self):
        value=deepcopy(OPENAPI);del value["paths"]["/records/{id}"]["get"]["operationId"]
        self.assertEqual(mod.generate(value),mod.generate(value))
        self.assertTrue(any(op["tool"].startswith("http.get.") for op in mod.generate(value)["operations"]))
if __name__=="__main__":
    unittest.main(verbosity=2)
