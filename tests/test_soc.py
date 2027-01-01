import concurrent.futures
import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from jun_soc.core import Store, normalize, now, strict_json
from jun_soc.__main__ import create_server

def sample(i=1, typ="gateway_change"):
    return {"schema_version":1,"mode":"demo","source_event_id":f"demo-{i}","event_type":typ,"observed_at":now()}

class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.store=Store(self.temp.name)
    def tearDown(self):
        self.temp.cleanup()
    def test_fixture_replay(self):
        self.assertEqual(self.store.replay(),{"added":240,"duplicates":0})
        self.assertEqual(self.store.replay(),{"added":0,"duplicates":240})
        self.assertEqual(self.store.summary()["total"],240)
    def test_counts_separate(self):
        self.store.replay()
        s=self.store.summary()
        self.assertEqual(sum(s["counts"].values()),240)
        self.assertEqual(s["open_cases"],s["counts"]["alert"])
        self.assertEqual(s["review_ratio"],0)
        self.assertTrue(all(not x["live_connected"] for x in s["sources"]))
    def test_restart(self):
        self.store.replay()
        c=self.store.cases()["items"][0]
        self.store.action(c["id"],"triage","reviewed synthetic evidence")
        s=Store(self.temp.name)
        self.assertEqual(s.replay()["duplicates"],240)
        self.assertEqual(s.detail(c["id"])["state"],"triage")
        self.assertEqual(s.summary()["reviewed"],1)
    def test_invalid_transition(self):
        self.store.ingest([sample()])
        with self.assertRaises(ValueError): self.store.action(1,"resolved","skip")
        self.assertEqual(self.store.detail(1)["state"],"new")
    def test_review_and_reopen(self):
        self.store.ingest([sample()])
        self.store.action(1,"investigating","investigate")
        self.store.action(1,"resolved","closed")
        self.assertEqual(self.store.summary()["open_cases"],0)
        self.store.action(1,"new","reopen")
        self.assertEqual(self.store.summary()["open_cases"],1)
        self.assertEqual(self.store.summary()["reviewed"],1)
        self.assertEqual(len(self.store.detail(1)["actions"]),3)
    def test_note_required(self):
        self.store.ingest([sample()])
        with self.assertRaises(ValueError): self.store.action(1,"triage"," ")
    def test_import_atomic(self):
        with self.assertRaises(ValueError): self.store.ingest([sample(),dict(sample(2),mode="live")])
        self.assertEqual(self.store.summary()["total"],0)
    def test_changed_evidence_rejected(self):
        first=sample()
        self.store.ingest([first])
        with self.assertRaises(ValueError): self.store.ingest([sample(2),dict(first,event_type="unknown_device")])
        self.assertEqual(self.store.summary()["total"],1)
    def test_concurrent_idempotency(self):
        row=sample()
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results=list(pool.map(lambda _:self.store.ingest([row]),range(24)))
        self.assertEqual(sum(x["added"] for x in results),1)
        self.assertEqual(sum(x["duplicates"] for x in results),23)
    def test_tick_persistence(self):
        self.store.tick()
        Store(self.temp.name).tick()
        self.assertEqual(self.store.summary()["total"],2)
    def test_paging(self):
        self.store.replay()
        seen=[]; cursor=None
        while True:
            data=self.store.events(limit=31,before=cursor)
            seen.extend(e["seq"] for e in data["items"])
            cursor=data["next_cursor"]
            if cursor is None:break
        self.assertEqual(len(set(seen)),240)
        self.assertEqual(len(seen),240)
        self.assertTrue(all(x["kind"]=="alert" for x in self.store.events(kind="alert")["items"]))
    def test_zero_denominator(self):
        self.assertIsNone(self.store.summary()["review_ratio"])
    def test_reject_unsupported_db(self):
        import sqlite3
        with sqlite3.connect(self.store.path) as db: db.execute("PRAGMA user_version=99")
        with self.assertRaises(ValueError): Store(self.temp.name)
    def test_private_permissions(self):
        self.assertEqual(self.store.path.stat().st_mode & 0o777,0o600)
        path=Path(self.temp.name)/"unsafe";path.mkdir(mode=0o755);path.chmod(0o755)
        with self.assertRaises(ValueError): Store(path)
    def test_symlink_refused(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/"demo.sqlite3").symlink_to(self.store.path)
            with self.assertRaises(ValueError):Store(d)

class ContractTests(unittest.TestCase):
    def test_strict_json(self):
        for bad in ('{"a":1,"a":2}','{"x":NaN}','['):
            with self.subTest(bad=bad),self.assertRaises(ValueError):strict_json(bad)
    def test_contract_rejects_live_secret_unknown(self):
        for bad in [dict(sample(),mode="live"),dict(sample(),secret="x"),dict(sample(),event_type="bad"),dict(sample(),source_event_id="real@example.com"),dict(sample(),observed_at="2027-01-01"),dict(sample(),schema_version=True)]:
            with self.subTest(bad=bad),self.assertRaises(ValueError):normalize(bad)
    def test_fixed_event_evidence(self):
        e=normalize(sample())
        self.assertEqual(e["verification"],"synthetic")
        self.assertEqual(e["severity"],"high")

class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.store=Store(self.temp.name);self.store.replay()
        self.server,self.token=create_server(self.store,0)
        self.port=self.server.server_port
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join();self.temp.cleanup()
    def request(self,path,method="GET",body=None,headers=None,auth=True):
        h={"Host":f"127.0.0.1:{self.port}"}
        if auth:h["Authorization"]="Bearer "+self.token
        if method=="POST":h.update({"Origin":f"http://127.0.0.1:{self.port}","Content-Type":"application/json"})
        if headers:h.update(headers)
        conn=http.client.HTTPConnection("127.0.0.1",self.port,timeout=5)
        try:
            conn.request(method,path,body=body,headers=h);r=conn.getresponse();return r.status,dict(r.getheaders()),r.read()
        finally:conn.close()
    def test_html_security_headers(self):
        code,h,body=self.request("/",auth=False)
        self.assertEqual(code,200)
        self.assertIn("frame-ancestors 'none'",h["Content-Security-Policy"])
        self.assertEqual(h["Cache-Control"],"no-store")
        self.assertNotIn(self.token.encode(),body)
    def test_authentication_required(self):
        self.assertEqual(self.request("/api/v1/summary",auth=False)[0],401)
    def test_host_boundary(self):
        self.assertEqual(self.request("/",headers={"Host":"evil.example"},auth=False)[0],403)
    def test_cross_origin(self):
        self.assertEqual(self.request("/api/v1/demo/tick","POST","{}",headers={"Origin":"http://evil.example"})[0],403)
        self.assertEqual(self.request("/api/v1/summary",headers={"Sec-Fetch-Site":"cross-site"})[0],403)
    def test_replay_and_tick(self):
        code,_,data=self.request("/api/v1/demo/replay","POST","{}")
        self.assertEqual(code,200);self.assertEqual(json.loads(data)["duplicates"],240)
        self.assertEqual(self.request("/api/v1/demo/tick","POST","{}")[0],200)
        self.assertEqual(self.store.summary()["total"],241)
    def test_invalid_import(self):
        before=self.store.summary()["total"]
        self.assertEqual(self.request("/api/v1/import","POST",'{"events":[],"events":[]}')[0],400)
        self.assertEqual(self.request("/api/v1/import","POST",json.dumps({"events":[dict(sample(),mode="live")]}))[0],400)
        self.assertEqual(self.store.summary()["total"],before)
    def test_content_type_and_size(self):
        self.assertEqual(self.request("/api/v1/demo/tick","POST","{}",headers={"Content-Type":"text/plain"})[0],400)
        self.assertEqual(self.request("/api/v1/import","POST"," "*(256*1024+1))[0],400)
    def test_case_action_and_export(self):
        c=self.store.cases()["items"][0]["id"]
        code,_,data=self.request(f"/api/v1/cases/{c}/actions","POST",json.dumps({"state":"triage","note":"<img src=x onerror=alert(1)>"}))
        self.assertEqual(code,200);self.assertEqual(json.loads(data)["state"],"triage")
        code,h,data=self.request("/api/v1/export.json")
        self.assertEqual(code,200);self.assertEqual(json.loads(data)["mode"],"demo")
        self.assertNotIn(b"onerror",data);self.assertIn("attachment",h["Content-Disposition"])
        self.assertEqual(self.request("/api/v1/export.csv")[0],200)
    def test_bad_queries_and_routes(self):
        for path in ("/api/v1/events?limit=999","/api/v1/events?before=0","/api/v1/events?kind=live"):
            self.assertEqual(self.request(path)[0],400)
        self.assertEqual(self.request("/api/v1/cases/999999")[0],404)
        self.assertEqual(self.request("/demo.sqlite3")[0],404)
if __name__=="__main__":unittest.main()
