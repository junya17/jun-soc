import datetime as dt
import json
import tempfile
import unittest
import http.client
import threading
from jun_soc.live import LiveStore, record
from jun_soc.core import Store, UTC
from jun_soc.__main__ import create_server

def stamp(offset=0):
    return (dt.datetime.now(UTC)+dt.timedelta(seconds=offset)).isoformat()
def report(at=None):
    return {"schema_version":1,"target":"PRIVATE_PROJECT_PATH","observed_at":at or stamp(-10),"mode":"sast",
            "summary":{"pass":1,"warning":1,"danger":1,"unverified":1},
            "findings":[{"check":c,"status":s,"evidence":"PRIVATE_EVIDENCE","recommendation":"PRIVATE_REC"}
                        for c,s in [("sast.coverage","pass"),("sast.dom-html","warning"),("dependency.online.match","danger"),("secret.PRIVATE_CHECK","unverified")]],
            "extra":"PRIVATE_EXTRA"}
class AuditorTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.s=LiveStore(self.temp.name);self.report=report()
    def tearDown(self):self.temp.cleanup()
    def test_import_minimized_and_findings_not_alerts(self):
        result=self.s.import_auditor(self.report)
        self.assertEqual(result["added"],4)
        self.assertEqual(self.s.summary()["counts"],{"finding":4})
        self.assertEqual(self.s.summary()["open_cases"],0)
        self.assertEqual(self.s.summary()["unverified"],1)
        data=json.dumps([self.s.events(),self.s.summary()])
        self.assertNotIn("PRIVATE",data)
        self.assertEqual(self.s.summary()["sources"][2]["status"],"imported")
        self.assertFalse(self.s.summary()["sources"][2]["live_connected"])
    def test_restart_and_reordered_report_dedup(self):
        self.s.import_auditor(self.report)
        self.report["findings"].reverse()
        other=LiveStore(self.temp.name)
        self.assertEqual(other.import_auditor(self.report)["duplicates"],4)
        self.assertEqual(other.audit_reports()["total"],1)
        self.assertEqual(other.summary()["total"],4)
    def test_malformed_summary_atomic(self):
        self.report["summary"]["pass"]=2
        with self.assertRaises(ValueError):self.s.import_auditor(self.report)
        self.assertEqual(self.s.summary()["total"],0)
        self.assertEqual(self.s.audit_reports()["total"],0)
    def test_invalid_mode_and_schema(self):
        for bad in (dict(self.report,mode="unknown"),dict(self.report,schema_version=True),dict(self.report,findings=[])):
            with self.assertRaises(ValueError):self.s.import_auditor(bad)
    def test_new_report_different_time(self):
        self.s.import_auditor(self.report)
        result=self.s.import_auditor(report(stamp(-20)))
        self.assertEqual(result["added"],4);self.assertEqual(self.s.audit_reports()["total"],2)
    def test_unknown_check_coarsened(self):
        self.report["findings"][1]["check"]="PRIVATE_UNKNOWN"
        self.s.import_auditor(self.report)
        self.assertTrue(any(e["evidence"]["check"]=="other" for e in self.s.events()["items"]))
    def test_http_import_auth_and_demo_boundary(self):
        def trial(store,expected):
            srv,token=create_server(store,0);t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
            port=srv.server_port
            def post(auth):
                c=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
                h={"Origin":f"http://127.0.0.1:{port}","Content-Type":"application/json"}
                if auth:h["Authorization"]="Bearer "+token
                try:
                    c.request("POST","/api/v1/auditor/import",json.dumps(self.report),h);r=c.getresponse();r.read();return r.status
                finally:c.close()
            try:
                self.assertEqual(post(False),401)
                self.assertEqual(post(True),expected)
            finally:srv.shutdown();srv.server_close();t.join()
        trial(Store(self.temp.name),403)
        trial(self.s,200)

class CorrelationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.s=LiveStore(self.temp.name)
    def tearDown(self):self.temp.cleanup()
    def test_nearest_match_no_case_merge(self):
        at=stamp(-60)
        self.s.ingest([record("gateway_mac_changed",1,at,{"upstream_severity":"high"}),
                       record("signal_drop",2,stamp(-80),{"value":-10,"unit":"dB"}),
                       record("low_snr",3,stamp(-150),{"value":10,"unit":"dB"}),
                       record("low_signal",4,stamp(-700),{"value":-80,"unit":"dBm"})])
        c=self.s.correlations()
        self.assertEqual(len(c["items"]),1)
        self.assertEqual(c["items"][0]["wifi"]["event_type"],"signal_drop")
        self.assertEqual(c["items"][0]["verification"],"temporal_coincidence_only")
        self.assertEqual(self.s.summary()["open_cases"],4)
    def test_no_match_outside_window(self):
        self.s.ingest([record("gateway_mac_changed",1,stamp(-600),{"upstream_severity":"high"}),record("signal_drop",2,stamp(-10),{"value":-10,"unit":"dB"})])
        self.assertEqual(self.s.correlations()["items"],[])
    def test_recent_lower_sev_case_before_old_high(self):
        self.s.ingest([record("gateway_mac_changed",1,stamp(-86400),{"upstream_severity":"high"}),record("low_snr",2,stamp(-10),{"value":10,"unit":"dB"})])
        self.assertEqual(self.s.cases()["items"][0]["event"]["event_type"],"low_snr")
