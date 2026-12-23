import copy
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from release_gate import evaluate, artifact, load_json, GATES, HERE


class GateTest(unittest.TestCase):
    def test_baseline_blocks(self):
        missing = evaluate(load_json(HERE/"production-evidence.example.json"), HERE.parent)
        self.assertTrue(any("Feature 100" in x for x in missing))
        self.assertTrue(any("five-consenting-design-partners" in x for x in missing))

    def test_manifest_structure_and_digest(self):
        # An intentionally synthetic complete inventory tests mechanics, not production readiness.
        with TemporaryDirectory() as d:
            p=Path(d)
            (p/"source").write_text("synthetic mock source")
            source={"path":"source","sha256":hashlib.sha256((p/"source").read_bytes()).hexdigest()}
            (p/"evidence").write_text("synthetic mock evidence; no actual review")
            evidence={"path":"evidence","sha256":hashlib.sha256((p/"evidence").read_bytes()).hexdigest()}
            detail={"source_sha256":source["sha256"],"status":"verified-independent","reviewers":["test-reviewer-a","test-reviewer-b"],"review_summary":"Synthetic unit test only.","evidence":[evidence]}
            fixture={"schema_version":1,"profile":"full-production","version":"0.1.0","source_artifact":source,"reviewers":["test-reviewer-a","test-reviewer-b"],"features":[{"id":i,**detail} for i in range(1,101)],"ship_gates":{g:detail for g in GATES}}
            self.assertEqual(evaluate(fixture,p),[])
            clone=copy.deepcopy(fixture); clone["features"][1]["id"]=1
            self.assertTrue(any("duplicate" in e for e in evaluate(clone,p)))
            clone=copy.deepcopy(fixture); clone["features"][0]["reviewers"]=["test-reviewer-a","test-reviewer-a"]
            self.assertTrue(any("distinct" in e for e in evaluate(clone,p)))
            clone=copy.deepcopy(fixture); clone["version"]="0.1.0-alpha.1"
            self.assertTrue(any("stable" in e for e in evaluate(clone,p)))
            (p/"evidence").write_text("tampered")
            self.assertTrue(any("Digest mismatch" in e for e in evaluate(fixture,p)))

    def test_path_traversal_and_symlink(self):
        with TemporaryDirectory() as d:
            p=Path(d); (p/"ok").write_text("ok")
            sha=hashlib.sha256(b"ok").hexdigest()
            (p/"sym").symlink_to(p/"ok")
            self.assertEqual(artifact({"path":"ok","sha256":sha},p),str(p/"ok"))
            for name in ("../ok","sym",str(p/"ok")):
                with self.assertRaises((OSError,ValueError)):
                    artifact({"path":name,"sha256":sha},p)
    def test_duplicate_json_keys_rejected(self):
        with TemporaryDirectory() as d:
            f=Path(d)/"x.json"; f.write_text('{"status":1,"status":2}')
            with self.assertRaises(ValueError):
                load_json(f)

if __name__=="__main__":
    unittest.main()
