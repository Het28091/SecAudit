import json
import unittest
import test_app
from test_local_fields import cases


class Recovery(unittest.TestCase):
    setUpClass = classmethod(test_app.ApiTests.setUpClass.__func__)
    tearDownClass = classmethod(test_app.ApiTests.tearDownClass.__func__)
    setUp = test_app.ApiTests.setUp
    post = test_app.ApiTests.post
    get = test_app.ApiTests.get
    setup_project = test_app.ApiTests.setup_project
    confirmed_post = test_app.ApiTests.confirmed_post

    def submit(self, kind, raw, source=None):
        suffix = f"/{source}/reimport" if source else ""
        return self.confirmed_post("/projects/1/uploads"+suffix, base_url=test_app.BASE,
                                   headers={**test_app.HEADERS, "X-SecAudit-Format": kind},
                                   content_type="application/xml" if kind=="zap-xml" else "application/json",
                                   data=raw)

    def interrupt(self):
        self.setup_project()
        self.raw = next(raw for k,raw,_ in cases() if k=="semgrep")
        self.assertEqual(self.submit("semgrep", self.raw).status_code, 201)
        self.delta = self.raw.replace(b"forms.py", b"added.py")
        self.server.replies = [(503,{})]
        self.assertEqual(self.submit("semgrep", self.delta, 1).status_code, 502)
        self.before = self.get("/uploads").json["uploads"][0]
        self.attempt = json.loads(self.get("/uploads").json["uploads"][1]["metadata"])["attempt"]

    def remote(self, count=0):
        test = {"engagement":9,"id":8,"scan_type":"Semgrep JSON Report","title":self.attempt}
        return [(200, {"count":1,"results":[test]}),
                (200, {"count":count,"results":[{"id":10+i,"test":8,"active":True} for i in range(count)]})]

    def resolve(self, action, count=0):
        self.server.replies = self.remote(count)*2
        report = self.get("/uploads/2/reconcile").json
        self.assertIn(action, report["actions"])
        self.assertEqual(report["tests"][0]["count"],count)
        return self.post("/uploads/2/resolve",json={"receipt":report["receipt"],"confirm":True,
                                                   "processing_finished":True,"action":action})

    def successful_delta(self):
        self.server.replies += [(201,{"test_id":9}), (200,{"engagement":9,"id":9}),
            (200,{"count":1,"results":[{"id":12,"test":9,"severity":"Low"}]})]

    def test_retry_once(self):
        self.interrupt()
        self.assertEqual(self.resolve("retry").json["state"],"RetryReady")
        self.assertEqual(self.submit("semgrep",self.raw,1).status_code,409)
        self.server.replies = self.remote()
        self.successful_delta()
        result = self.submit("semgrep", self.delta, 1)
        self.assertEqual(result.status_code,201)
        self.assertEqual(result.json["new"],1)
        self.assertEqual(self.get("/uploads").json["uploads"][0],self.before)
        self.assertEqual(self.get("/uploads").json["uploads"][1]["state"],"Retried")
        self.assertEqual(len(self.get("/uploads/1/history").json["findings"]),2)
        self.assertEqual(sum(bool(data) for _,data,_ in self.server.calls),3)
        self.assertNotIn(b"forms.py",self.server.calls[-3][1])

    def test_discard_preserves_previous_and_unblocks(self):
        self.interrupt()
        self.assertEqual(self.resolve("discard").json["state"],"Discarded")
        self.successful_delta()
        self.assertEqual(self.submit("semgrep",self.delta.replace(b"added",b"third"),1).status_code,201)
        self.assertEqual(self.get("/uploads").json["uploads"][0],self.before)
        self.assertEqual(len(self.get("/uploads/1/history").json["findings"]),2)
        self.assertTrue(all("delete" not in path for path,_,_ in self.server.calls))

    def test_response_lost_link_no_write(self):
        self.interrupt()
        self.assertEqual(self.resolve("link",1).json["state"],"Imported")
        self.assertEqual(sum(bool(data) for _,data,_ in self.server.calls),2)
        self.assertEqual(self.get("/uploads").json["uploads"][0],self.before)

    def test_stale_evidence_fails_closed(self):
        self.interrupt()
        self.server.replies = self.remote()+self.remote(1)+self.remote(2)
        receipt=self.get("/uploads/2/reconcile").json["receipt"]
        self.assertEqual(self.post("/uploads/2/resolve",json={"action":"retry","confirm":True,
                         "processing_finished":True,"receipt":receipt}).status_code,409)
        self.assertEqual(self.get("/uploads/2/reconcile").json["actions"],[])
        self.assertEqual(self.get("/uploads").json["uploads"][1]["state"],"Unconfirmed")

    def test_late_result_blocks_retry_and_preserves_inactive_finding(self):
        self.interrupt()
        self.resolve("retry")
        self.server.replies = self.remote(1)
        self.server.replies[-1][1]["results"][0]["active"] = False
        self.assertEqual(self.submit("semgrep", self.delta, 1).status_code, 409)
        self.assertEqual(self.get("/uploads").json["uploads"][1]["state"], "Unconfirmed")
        self.assertEqual(sum(bool(data) for _,data,_ in self.server.calls), 2)

    def test_no_test_confirmation_required_and_retry_can_be_abandoned(self):
        self.interrupt()
        self.server.replies = [(200, {"count":0,"results":[]})]*5
        report = self.get("/uploads/2/reconcile").json
        body = dict(action="retry", receipt=report["receipt"])
        self.assertEqual(self.post("/uploads/2/resolve", json=body).status_code, 400)
        body["confirm"] = True
        self.assertEqual(self.post("/uploads/2/resolve", json=body).status_code, 409)
        body["processing_finished"] = True
        self.assertEqual(self.post("/uploads/2/resolve", json=body).json["state"], "RetryReady")
        body.update(action="discard", receipt=self.get("/uploads/2/reconcile").json["receipt"])
        self.assertEqual(self.post("/uploads/2/resolve", json=body).json["state"], "Discarded")
        self.assertEqual(self.get("/uploads").json["uploads"][0], self.before)
        self.assertEqual(sum(bool(data) for _,data,_ in self.server.calls), 2)

    def test_reported_revisions_leave_status_alone(self):
        self.setup_project()
        replies = self.server.replies.copy()
        for i,(kind,field,old,new) in enumerate([
            ("semgrep","severity","WARNING","ERROR"),
            ("zap-xml","solution","Use a private cache policy.","Check the cache settings."),
            ("trivy","FixedVersion","2.0.1","2.1.0"),
            ("nuclei-json","severity","low","high"),
        ]):
            raw = next(r for k,r,_ in cases() if k==kind)
            self.server.replies = replies.copy()
            first=self.submit(kind,raw).json
            before=len(self.server.calls)
            self.server.replies = replies[1:]*2
            changed=self.submit(kind,raw.replace(old.encode(),new.encode()),first["id"])
            self.assertEqual(changed.json["changed"],1)
            self.assertEqual(changed.json["new"],0)
            report=self.get(f"/uploads/{first['id']}/history").json["findings"]
            self.assertEqual(len(report),1)
            self.assertIn(new, report[0]["latest"]["values"][field])
            self.assertIn(old, report[0]["history"][0]["values"][field])
            reverted=self.submit(kind,raw,first["id"])
            self.assertEqual(reverted.json["changed"],1)
            report=self.get(f"/uploads/{first['id']}/history").json["findings"]
            self.assertEqual(len(report[0]["history"]),3)
            self.assertIn(old,report[0]["latest"]["values"][field])
            self.assertFalse(any(data for _,data,_ in self.server.calls[before:]))
