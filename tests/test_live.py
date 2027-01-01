import datetime as dt
import http.client
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from jun_soc.core import Store, UTC
from jun_soc.__main__ import create_server
from jun_soc.live import LiveStore, Poller, wifi_fetch, arp_fetch, get_json

def stamp(seconds=0):
    return (dt.datetime.now(UTC)+dt.timedelta(seconds=seconds)).isoformat()

def wifi_data(at):
    return {"/api/monitor/status":{"running":True,"interval":30},
            "/api/history?limit=120":{"count":1,"measurements":[{"id":1,"timestamp":at,"rssi":-75,"noise":-90,"snr":15,"ssid":"PRIVATE_SSID"}]},
            "/api/anomalies?all_history=true&limit=120":{"count":1,"events":[{"sample_id":1,"timestamp":at,"type":"LOW_SNR","severity":"warning","value":15,"unit":"dB"}]}}

def arp_data(at):
    return {"/monitor":{"status":"online","last_heartbeat":at,"age_seconds":0,"device_count":4,"gateway_status":"ok"},
            "/events":[{"id":1,"timestamp":at,"event_type":"gateway_mac_changed","severity":"high","event_data":"PRIVATE_MAC 00:11:22:33:44:55","analysis":"PRIVATE_TEXT","status":"pending"}]}

class LiveTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.store=LiveStore(self.temp.name)
        self.at=stamp()
        self.wifi=wifi_data(self.at);self.arp=arp_data(self.at)
        self.get=lambda port,path:(self.wifi if port==8782 else self.arp)[path]
        self.poller=Poller(self.store,{"wifi-lab":8782,"security-box":8781},get=self.get)
    def tearDown(self):self.temp.cleanup()
    def test_db_separation(self):
        demo=Store(self.temp.name);demo.replay()
        self.poller.once("wifi-lab")
        self.assertEqual(demo.summary()["total"],240)
        self.assertEqual(self.store.summary()["total"],2)
        self.assertEqual(self.store.summary()["mode"],"live")
        self.assertNotEqual(demo.path,self.store.path)
        self.assertTrue(all(row["mode"]=="live" for row in self.store.events()["items"]))
    def test_wifi_atomic_dedupe(self):
        self.poller.once("wifi-lab");self.poller.once("wifi-lab")
        s=self.store.summary()
        self.assertEqual(s["total"],2);self.assertEqual(s["counts"]["alert"],1)
        self.assertEqual(s["wifi_series"][0]["snr_db"],15)
        self.assertEqual(s["sources"][1]["last_duplicates"],2)
        self.assertEqual(s["sources"][1]["status"],"active")
        self.assertNotIn("PRIVATE_SSID",json.dumps(self.store.events()))
    def test_arp_minimizes(self):
        self.poller.once("security-box");self.poller.once("security-box")
        events=self.store.events()["items"];raw=json.dumps(events)
        self.assertEqual(len(events),2);self.assertNotIn("PRIVATE",raw);self.assertNotIn("00:11:22",raw)
        alert=next(e for e in events if e["kind"]=="alert")
        self.assertEqual(alert["severity"],"high")
        self.assertEqual(self.store.summary()["sources"][0]["status"],"active")
        self.assertIn("50",self.store.summary()["sources"][0]["coverage"])
    def test_stopped_and_stale(self):
        self.wifi["/api/monitor/status"]["running"]=False
        self.poller.once("wifi-lab")
        self.assertEqual(self.store.summary()["sources"][1]["status"],"stopped")
        self.wifi=wifi_data(stamp(-600))
        self.poller.once("wifi-lab")
        self.assertEqual(self.store.summary()["sources"][1]["status"],"stale")
    def test_arp_unknown_and_stale(self):
        self.arp["/monitor"]={"status":"unknown"}
        self.poller.once("security-box")
        self.assertEqual(self.store.summary()["sources"][0]["status"],"unknown")
        self.arp=arp_data(stamp(-60))
        self.poller.once("security-box")
        self.assertEqual(self.store.summary()["sources"][0]["status"],"stale")
    def test_malformed_batch_rolls_back(self):
        self.wifi["/api/history?limit=120"]["measurements"][0]["rssi"]="bad"
        self.poller.once("wifi-lab")
        self.assertEqual(self.store.summary()["total"],0)
        self.assertEqual(self.store.summary()["sources"][1]["status"],"error")
    def test_missing_sample_anomaly_skipped(self):
        self.wifi["/api/anomalies?all_history=true&limit=120"]["events"][0]["sample_id"]=9
        self.poller.once("wifi-lab")
        self.assertEqual(self.store.summary()["total"],1)
        self.assertIn("1 unmatched",self.store.summary()["sources"][1]["coverage"])
    def test_disconnect_retains_last_success(self):
        self.poller.once("wifi-lab")
        last=self.store.summary()["sources"][1]["last_success"]
        self.poller.get=lambda *_: (_ for _ in ()).throw(ConnectionError("PRIVATE PATH"))
        self.poller.once("wifi-lab")
        s=self.store.summary()["sources"][1]
        self.assertEqual(s["status"],"error")
        self.assertEqual(s["last_success"],last)
        self.assertNotIn("PRIVATE PATH",json.dumps(s))
    def test_conflicting_evidence_rejected(self):
        self.poller.once("wifi-lab")
        self.wifi["/api/history?limit=120"]["measurements"][0]["snr"]=14
        self.poller.once("wifi-lab")
        self.assertEqual(self.store.summary()["total"],2)
        self.assertEqual(self.store.summary()["sources"][1]["status"],"error")
    def test_unknown_arp_type_fails_closed(self):
        self.arp["/events"][0]["event_type"]="untrusted arbitrary"
        self.poller.once("security-box")
        self.assertEqual(self.store.summary()["total"],0)
        self.assertEqual(self.store.summary()["sources"][0]["status"],"error")
    def test_source_restart_dedup(self):
        self.poller.once("security-box")
        new=LiveStore(self.temp.name)
        Poller(new,{"security-box":8781},get=self.get).once("security-box")
        self.assertEqual(new.summary()["total"],2)
    def test_demo_mutations_disabled(self):
        for f in (self.store.replay,self.store.tick):
            with self.assertRaises(ValueError):f()
    def test_live_http_guards_and_export(self):
        self.poller.once("wifi-lab")
        server,token=create_server(self.store,0);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        port=server.server_port
        def request(path,method="GET",extra=None,auth=True):
            h={"Host":f"127.0.0.1:{port}"}
            if auth:h["Authorization"]="Bearer "+token
            if method=="POST":h.update({"Origin":f"http://127.0.0.1:{port}","Content-Type":"application/json"})
            if extra:h.update(extra)
            c=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
            try:
                c.request(method,path,body="{}" if method=="POST" else None,headers=h)
                r=c.getresponse();return r.status,r.read(),dict(r.getheaders())
            finally:c.close()
        try:
            for path in ("/api/v1/demo/tick","/api/v1/demo/replay","/api/v1/import"):
                self.assertEqual(request(path,"POST")[0],403)
            self.assertEqual(request("/api/v1/summary",auth=False)[0],401)
            navigation={"Sec-Fetch-Site":"cross-site","Sec-Fetch-Mode":"navigate","Sec-Fetch-Dest":"document"}
            self.assertEqual(request("/?utm_source=chatgpt.com",extra=navigation,auth=False)[0],200)
            self.assertEqual(request("/api/v1/summary",extra=navigation)[0],403)
            self.assertEqual(request("/app.js",extra=navigation,auth=False)[0],403)
            self.assertEqual(request("/",extra={"Sec-Fetch-Site":"cross-site","Sec-Fetch-Mode":"no-cors","Sec-Fetch-Dest":"iframe"},auth=False)[0],403)
            code,body,h=request("/api/v1/export.json")
            self.assertEqual(code,200);self.assertEqual(json.loads(body)["mode"],"live")
            self.assertIn("jun-soc-live.json",h["Content-Disposition"])
        finally:server.shutdown();server.server_close();thread.join()

class TransportTests(unittest.TestCase):
    def test_get_only_and_no_redirect(self):
        paths=[]
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_GET(self):
                paths.append(self.path)
                if self.path=="/redirect":
                    self.send_response(302);self.send_header("Location","http://127.0.0.1:1/");self.end_headers();return
                if self.path=="/large":
                    raw=b"x"*(512*1024+1)
                elif self.path=="/duplicate":
                    raw=b'{"x":1,"x":2}'
                else:raw=b'{"ok":true}'
                self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(raw)));self.end_headers()
                self.wfile.write(raw)
        server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        try:
            self.assertEqual(get_json(server.server_port,"/good"),{"ok":True})
            for path in ("/redirect","/large","/duplicate"):
                with self.assertRaises(ValueError):get_json(server.server_port,path)
            self.assertEqual(paths,["/good","/redirect","/large","/duplicate"])
        finally:server.shutdown();server.server_close();t.join()

class LocalEndToEndTests(unittest.TestCase):
    def test_real_loopback_http_to_store_and_soc_api(self):
        at=stamp()
        requested=[]
        routes={**wifi_data(at),**arp_data(at)}
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_GET(self):
                requested.append(self.path)
                payload=json.dumps(routes[self.path]).encode()
                self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(payload)));self.end_headers();self.wfile.write(payload)
        upstream=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        thread=threading.Thread(target=upstream.serve_forever,daemon=True);thread.start()
        try:
            with tempfile.TemporaryDirectory() as d:
                store=LiveStore(d)
                poller=Poller(store,{"wifi-lab":upstream.server_port,"security-box":upstream.server_port})
                # Same mock port for two contracts solely inside this test.
                poller.once("wifi-lab");poller.once("security-box")
                self.assertEqual(store.summary()["total"],4)
                self.assertEqual(store.summary()["counts"],{"alert":2,"observation":2})
                self.assertEqual(set(requested),set(routes))
                self.assertTrue(all(s["status"]=="active" for s in store.summary()["sources"][:2]))
                self.assertNotIn("PRIVATE",json.dumps(store.events()))
                self.assertEqual(store.summary()["wifi_series"][0]["rssi_dbm"],-75)
        finally:upstream.shutdown();upstream.server_close();thread.join()
