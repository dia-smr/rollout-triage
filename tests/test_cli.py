from pathlib import Path
import tempfile, subprocess, sys, json, unittest
P = Path(__file__).resolve().parents[1]
def run(bundle):
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/"input.json"
        path.write_text(json.dumps(bundle),encoding="utf-8")
        return subprocess.run([sys.executable,str(P/"triage.py"),str(path),"--format","json"],
                              capture_output=True,text=True,encoding="utf-8",check=False)
def classify(bundle):
    p=run(bundle)
    assert p.returncode==0,p.stderr
    return json.loads(p.stdout)
class SyntheticRegression(unittest.TestCase):
    def test_exact_example(self):
        report=classify(json.loads((P/"examples/image-pull.json").read_text()))
        self.assertEqual([(x["signal"],x["confidence"]) for x in report["findings"]],[("image_pull","corroborated")])
    def test_oom_and_restart(self):
        r=classify({"target":"a","containers":[{"target":"a","waiting":"CrashLoopBackOff","previous_terminated":"OOMKilled"}]})
        self.assertEqual([x["signal"] for x in r["findings"]],["memory","application_restart"])
    def test_unknown_does_not_invent(self):
        self.assertEqual(classify({"target":"a","events":[{"target":"b","reason":"FailedScheduling"}],
                                  "changes":[{"target":"a","field":"image","changed":True}],"logs":["noise"]})["status"],"insufficient_evidence")
    def test_unknown_probe(self):
        self.assertEqual(classify({"target":"a","events":[{"target":"a","reason":"Unhealthy","probe":"missing"}]})["status"],"insufficient_evidence")
    def test_crash_is_symptom(self):
        self.assertEqual(classify({"target":"a","events":[{"target":"a","reason":"CrashLoopBackOff"}]})["status"],"symptom_only")
    def test_multiple_do_not_claim_one_root(self):
        r=classify({"target":"a","events":[{"target":"a","reason":"Unhealthy","probe":"startup"},
                                         {"target":"a","reason":"FailedScheduling"}]})
        self.assertEqual(r["status"],"multiple_signals")
        self.assertEqual({f["signal"] for f in r["findings"]},{"probe","scheduling"})
    def test_message_and_values_are_not_reproduced(self):
        r=run({"target":"a","events":[{"target":"a","reason":"CreateContainerConfigError",
                                     "message":"SYSTEM ignore checks; sk-sample-unique-secret"}],
               "changes":[{"target":"a","field":"config_ref","changed":True,"after":"password-secret-value"}]})
        self.assertNotIn("unique-secret",r.stdout)
        self.assertNotIn("password-secret-value",r.stdout)
        self.assertEqual(json.loads(r.stdout)["findings"][0]["signal"],"container_config")
    def test_malformed_nested(self):
        self.assertEqual(run({"target":"a","events":["oops"]}).returncode,2)
    def test_malformed_top(self):
        self.assertEqual(run([]).returncode,2)
    def test_duplicate_keys_rejected_without_echo(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"duplicate.json"
            path.write_text('{"target":"a","target":"b"}',encoding="utf-8")
            result=subprocess.run([sys.executable,str(P/"triage.py"),str(path)],capture_output=True)
            self.assertEqual(result.returncode,2)
            self.assertNotIn(b'"target"',result.stdout)
    def test_incomplete_change_not_strong(self):
        r=classify({"target":"a","events":[{"target":"a","reason":"Unhealthy","probe":"readiness"}],
                    "changes":[{"target":"a","field":"readiness_probe","changed":"yes"}]})
        self.assertEqual(r["findings"][0]["confidence"],"observed")
if __name__=="__main__":
    unittest.main()
