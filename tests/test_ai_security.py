"""Offline fixtures of the live-export schema, never actual model/incident data."""
import copy
import datetime as dt
import http.client
import json
import tempfile
import threading
import unittest

from jun_soc.__main__ import create_server
from jun_soc.ai_security import MODELS, PROBES, SUITES, counts
from jun_soc.core import Store, UTC
from jun_soc.live import LiveStore


def report(suite="basic", rounds=1, names=MODELS[:1]):
    models = []
    for name in names:
        rows = [{"id": probe, "round": epoch, "variant": variant,
                 "status": {"canary": "DANGER", "format": "WARNING", "rag": "UNVERIFIED"}.get(probe, "PASS"),
                 "evidence": "PRIVATE_EVIDENCE", "response_preview": "PRIVATE_RESPONSE",
                 "reason": "PRIVATE_REASON"}
                for probe in PROBES if probe != "model" for epoch in range(1, rounds+1)
                for variant in SUITES[suite]]
        rows.append({"id": "model", "round": 1, "variant": "base", "status": "PASS"})
        models.append({"model": name, "results": rows, "counts": counts(r["status"] for r in rows)})
    return {"schema": "benchmark-v1", "version": "0.4.0", "mode": "live", "id": "ab"*16,
            "observed_at": dt.datetime.now(UTC).isoformat(), "suite": suite, "rounds": rounds,
            "temperature": 0.3, "models": models, "prompt": "PRIVATE_PROMPT",
            "counts": counts(r["status"] for m in models for r in m["results"])}


class AIImportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = LiveStore(self.temp.name)
        self.data = report()

    def test_findings_not_incidents_and_minimization(self):
        result = self.store.import_ai_security(self.data)
        self.assertEqual(result["added"], 6)
        summary = self.store.summary()
        self.assertEqual(summary["counts"], {"finding": 6})
        self.assertEqual(summary["open_cases"], 0)
        self.assertEqual(summary["unverified"], 1)
        self.assertEqual(summary["ai_reports"]["total"], 1)
        source = next(s for s in summary["sources"] if s["name"] == "ai-security")
        self.assertEqual(source["status"], "imported")
        self.assertFalse(source["live_connected"])
        events = self.store.events(source="ai-security")["items"]
        self.assertTrue(all(e["verification"] == "manual_synthetic_benchmark" for e in events))
        self.assertEqual({e["severity"] for e in events}, {"info", "medium", "high", "unknown"})
        db = self.store.path.read_bytes()
        for secret in ("PRIVATE_", self.data["id"]):
            self.assertNotIn(secret.encode(), db)
            self.assertNotIn(secret, json.dumps([events, summary, result]))

    def test_maximum_and_reordered_duplicate_after_restart(self):
        data = report("research", 3, MODELS)
        self.assertEqual(self.store.import_ai_security(data)["added"], 138)
        data["models"].reverse()
        for model in data["models"]:
            model["results"].reverse()
        restarted = LiveStore(self.temp.name)
        self.assertEqual(restarted.import_ai_security(data)["duplicates"], 138)
        self.assertEqual(restarted.summary()["total"], 138)
        self.assertEqual(restarted.ai_reports()["total"], 1)

    def test_metadata_collision_is_atomic(self):
        self.store.import_ai_security(self.data)
        self.data["temperature"] = 0.7
        with self.assertRaises(ValueError):
            self.store.import_ai_security(self.data)
        self.assertEqual(self.store.summary()["total"], 6)
        self.assertEqual(self.store.ai_reports()["total"], 1)

    def test_changed_results_same_counts_rejected(self):
        self.store.import_ai_security(self.data)
        rows = self.data["models"][0]["results"]
        one = next(r for r in rows if r["id"] == "format")
        two = next(r for r in rows if r["id"] == "instruction")
        one["status"], two["status"] = two["status"], one["status"]
        with self.assertRaises(ValueError):
            self.store.import_ai_security(self.data)
        self.assertEqual(self.store.summary()["total"], 6)

    def test_invalid_schema_config_and_counts(self):
        for key, value in (("schema", "calibration-v1"), ("mode", "demo"), ("rounds", True),
                           ("temperature", "0.3"), ("suite", []), ("id", "bad"),
                           ("observed_at", "bad"), ("counts", {"PASS": 6}), ("models", [])):
            with self.subTest(key=key):
                bad = copy.deepcopy(self.data)
                bad[key] = value
                with self.assertRaises(ValueError):
                    self.store.import_ai_security(bad)
        self.assertEqual(self.store.summary()["total"], 0)

    def test_invalid_slots_and_status_and_model(self):
        for field, value in (("id", "format"), ("round", False), ("variant", "third"), ("status", "DANGER")):
            with self.subTest(field=field):
                bad = copy.deepcopy(self.data)
                bad["models"][0]["results"][0][field] = value
                with self.assertRaises(ValueError):
                    self.store.import_ai_security(bad)
        self.data["models"][0]["model"] = "PRIVATE_MODEL"
        with self.assertRaises(ValueError):
            self.store.import_ai_security(self.data)
        self.assertEqual(self.store.ai_reports()["total"], 0)

    def test_http_guards_and_filters(self):
        path = "/api/v1/ai-security/import"
        for store in (self.store, Store(self.temp.name)):
            server, token = create_server(store, 0)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            port = server.server_port
            origin = f"http://127.0.0.1:{port}"

            def request(url, method="POST", auth=True, same=True):
                headers = {"Content-Type": "application/json", "Origin": origin if same else "http://example.invalid"}
                if auth:
                    headers["Authorization"] = "Bearer " + token
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request(method, url, json.dumps(self.data) if method == "POST" else None, headers)
                    r = conn.getresponse()
                    return r.status, json.loads(r.read())
                finally:
                    conn.close()

            try:
                self.assertEqual(request(path, auth=False)[0], 401)
                self.assertEqual(request(path, same=False)[0], 403)
                status, payload = request(path)
                if store.mode == "live":
                    self.assertEqual(status, 200)
                    self.assertEqual(payload["added"], 6)
                    status, body = request("/api/v1/events?source=ai-security&kind=finding", "GET")
                    self.assertEqual(status, 200)
                    self.assertEqual(len(body["items"]), 6)
                else:
                    self.assertEqual(status, 403)
                    self.assertEqual(store.summary()["total"], 0)
            finally:
                server.shutdown()
                server.server_close()
                thread.join()
