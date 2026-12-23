import json
import unittest
from unittest.mock import patch

import test_app


class Creation(unittest.TestCase):
    setUpClass = classmethod(test_app.ApiTests.setUpClass.__func__)
    tearDownClass = classmethod(test_app.ApiTests.tearDownClass.__func__)
    post = test_app.ApiTests.post
    confirmed_post = test_app.ApiTests.confirmed_post
    get = test_app.ApiTests.get

    def setUp(self):
        test_app.ApiTests.setUp(self)
        self.post("/login", json={"password":"test-only"})
        self.payload = dict(name="Library", allow=["example.test"], test=True)
        self.product = (200, {"count":1, "results":[{"id":4}]})
        self.marker = "SecAudit " + "b"*32
        self.record = {"name": self.marker, "id": 23, "product": 4}
        self.match = (200, {"count":1,"results":[self.record]})
        fixed = patch("workspace.secrets.token_hex", return_value="b"*32)
        fixed.start()
        self.addCleanup(fixed.stop)

    def submit(self, *responses):
        self.server.replies = list(responses)
        return self.post("/projects", json=self.payload)

    def test_offline_rejected_and_retry(self):
        self.assertEqual(self.submit((503,{})).status_code,503)
        self.assertEqual(self.submit(self.product, (403,{})).status_code,503)
        self.assertEqual(self.get("/projects").json["projects"], [])
        self.assertEqual(self.submit(self.product,(201,self.record)).status_code,201)
        self.assertEqual(self.submit(self.product).json, {"id":1,"reused":True})
        self.assertEqual(len(self.get("/projects").json["projects"]),1)
        posts = [json.loads(data) for path,data,_ in self.server.calls if data]
        self.assertEqual(len(posts),2)
        self.assertNotIn("example.test",str(posts))
        self.assertNotIn("Library",str(posts))

    def test_lost_response_read_only_retry(self):
        reply=self.submit(self.product,(502,{}),(200,{"count":0,"results":[]}))
        self.assertEqual(reply.status_code,503)
        self.assertEqual(self.get("/projects").json["projects"],[])
        self.assertEqual(self.submit(self.product,self.match).status_code,201)
        self.assertEqual(self.get("/projects").json["projects"][0]["engagement"],23)
        self.assertEqual(sum(bool(data) for _,data,_ in self.server.calls),1)

    def test_invalid_scope_or_multiple_products(self):
        self.assertEqual(self.post("/projects",json=dict(self.payload, allow=[])).status_code,400)
        self.assertFalse(self.server.calls)
        self.assertEqual(self.submit((200,{"count":2,"results":[{"id":1},{"id":2}]})).status_code,503)
        self.assertFalse(any(data for _,data,_ in self.server.calls))

    def test_ambiguous_response_cannot_link_a_different_product(self):
        wrong=dict(self.record,product=5)
        self.assertEqual(self.submit(self.product,(201,wrong),(200,{"count":1,"results":[wrong]})).status_code,503)
        self.assertEqual(self.get("/projects").json["projects"],[])
