"""Read-only, explicitly opted-in local adapter pipeline. Never starts sensors."""
import datetime as dt
import hashlib
import json
import secrets
from .auditor import prepare_report, normalize_finding
from . import ai_security
import http.client
import threading
import time
from .core import Store, SOURCES, UTC, now, strict_json

WINDOW_WIFI = 120
WINDOW_ARP = 50
MAX_RESPONSE = 512 * 1024
RULES = {
    "wifi_sample": ("wifi-lab", "observation", "info", "Wi-Fi measurement received", "WIFI-OBS"),
    "signal_drop": ("wifi-lab", "alert", "low", "Wi-Fi signal drop — quality indicator", "WIFI-001"),
    "noise_spike": ("wifi-lab", "alert", "low", "Wi-Fi noise increase — quality indicator", "WIFI-002"),
    "low_signal": ("wifi-lab", "alert", "low", "Weak Wi-Fi signal — quality indicator", "WIFI-003"),
    "low_snr": ("wifi-lab", "alert", "low", "Low SNR — quality indicator", "WIFI-004"),
    "signal_recovery": ("wifi-lab", "observation", "info", "Wi-Fi signal recovery", "WIFI-005"),
    "data_gap": ("wifi-lab", "observation", "info", "Wi-Fi measurement gap — coverage incomplete", "WIFI-006"),
    "arp_heartbeat": ("security-box", "observation", "info", "ARP monitor heartbeat", "ARP-OBS"),
    "gateway_mac_changed": ("security-box", "alert", "high", "Gateway baseline mismatch — verify independently", "ARP-001"),
    "unknown_device": ("security-box", "alert", "medium", "Unregistered device observed — verify independently", "ARP-002"),
    "gateway_not_observed": ("security-box", "alert", "medium", "Gateway not observed — coverage warning", "ARP-003"),
}
WIFI_ANOMALIES = {"SIGNAL_DROP":("signal_drop","dB",-150,0),"NOISE_SPIKE":("noise_spike","dB",0,150),
                  "LOW_SIGNAL":("low_signal","dBm",-150,0),"LOW_SNR":("low_snr","dB",-150,150),
                  "SIGNAL_RECOVERY":("signal_recovery","dB",0,150),"DATA_GAP":("data_gap","s",0,86400*365)}
ARP_SEVERITIES = {"gateway_mac_changed":"high","unknown_device":"warning","gateway_not_observed":"warning"}

def timestamp(raw):
    if not isinstance(raw,str) or len(raw)>48:
        raise ValueError("invalid upstream timestamp")
    t=dt.datetime.fromisoformat(raw.replace("Z","+00:00"))
    if t.tzinfo is None or t.year<2000 or t>dt.datetime.now(UTC)+dt.timedelta(minutes=5):
        raise ValueError("upstream timestamp outside accepted range")
    return t.astimezone(UTC).isoformat(timespec="microseconds")

def integer(v,lo,hi,nullable=False):
    if v is None and nullable:
        return None
    if type(v) is not int or not lo<=v<=hi:
        raise ValueError("upstream value out of range")
    return v

def numeric(v,lo,hi):
    if type(v) not in (int,float) or not lo<=v<=hi:
        raise ValueError("upstream numeric value invalid")
    return v

def row_id(v):
    return integer(v,1,2**63-1)

def record(typ, upstream_id, observed_at, evidence):
    return {"event_type":typ,"upstream_id":upstream_id,"observed_at":observed_at,"evidence":evidence}

def normalize_live(item):
    if isinstance(item,dict) and item.get("event_type")=="auditor_finding":
        return normalize_finding(item,timestamp)
    if isinstance(item,dict) and item.get("event_type")=="ai_benchmark_result":
        return ai_security.normalize_finding(item,timestamp)
    if type(item) is not dict or set(item)!={"event_type","upstream_id","observed_at","evidence"}:
        raise ValueError("invalid internal live record")
    typ=item["event_type"]
    if not isinstance(typ,str) or typ not in RULES:
        raise ValueError("unsupported source event")
    source,kind,severity,summary,rule=RULES[typ]
    moment=timestamp(item["observed_at"])
    upstream_id=item["upstream_id"]
    if typ=="arp_heartbeat":
        if upstream_id!="heartbeat": raise ValueError("invalid heartbeat ID")
    else:
        row_id(upstream_id)
    evidence=item["evidence"]
    if not isinstance(evidence,dict):
        raise ValueError("invalid evidence")
    if typ=="wifi_sample":
        if set(evidence)!={"rssi_dbm","noise_dbm","snr_db"}: raise ValueError("invalid Wi-Fi evidence")
        r=integer(evidence["rssi_dbm"],-150,0,True); n=integer(evidence["noise_dbm"],-150,0,True); snr=integer(evidence["snr_db"],-150,150,True)
        if snr!=(r-n if r is not None and n is not None else None): raise ValueError("inconsistent SNR")
        evidence={"rssi_dbm":r,"noise_dbm":n,"snr_db":snr}
    elif typ=="arp_heartbeat":
        if set(evidence)!={"device_count"}: raise ValueError("invalid heartbeat evidence")
        evidence={"device_count":integer(evidence["device_count"],0,100000)}
    elif source=="wifi-lab":
        if set(evidence)!={"value","unit"}: raise ValueError("invalid anomaly evidence")
        _,unit,lo,hi=next(x for x in WIFI_ANOMALIES.values() if x[0]==typ)
        if evidence["unit"]!=unit: raise ValueError("unexpected unit")
        evidence={"value":numeric(evidence["value"],lo,hi),"unit":unit}
    else:
        if set(evidence)!={"upstream_severity"} or evidence["upstream_severity"]!=ARP_SEVERITIES[typ]:
            raise ValueError("unexpected ARP event severity")
        evidence={"upstream_severity":ARP_SEVERITIES[typ]}
    identity=hashlib.sha256(f"{source}:{typ}:{upstream_id}:{moment}".encode()).hexdigest()[:32]
    return {"event_id":f"live:{source}:{identity}","source_event_id":str(upstream_id),"source":source,
            "mode":"live","kind":kind,"event_type":typ,"severity":severity,"observed_at":moment,
            "asset_id":"local-source-unverified","summary":summary,"rule_id":rule,
            "verification":"source_reported","evidence":evidence}

class LiveStore(Store):
    mode="live"
    sources=(*SOURCES,"ai-security")
    db_name="live.sqlite3"
    normalize_record=staticmethod(normalize_live)
    def __init__(self,directory):
        super().__init__(directory)
        with self.connect() as db:
            db.execute("INSERT OR IGNORE INTO metadata VALUES('auditor_key',?)",(secrets.token_hex(32),))
            db.execute("""CREATE TABLE IF NOT EXISTS audit_reports(
                report_id TEXT PRIMARY KEY, target_id TEXT NOT NULL, diagnostic_mode TEXT NOT NULL,
                observed_at TEXT NOT NULL, imported_at TEXT NOT NULL, counts TEXT NOT NULL)""")
            db.execute("INSERT OR IGNORE INTO metadata VALUES('ai_security_key',?)",(secrets.token_hex(32),))
            db.execute("""CREATE TABLE IF NOT EXISTS ai_reports(
                report_id TEXT PRIMARY KEY, observed_at TEXT NOT NULL,
                imported_at TEXT NOT NULL, report TEXT NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS ix_source_kind_time ON events(source,kind,observed_at)")
        self._lock=threading.Lock()
        self._status={s:{"status":"disabled","live_connected":False,"last_success":None,"coverage":"not configured","source_mode":"unverified"}
                      for s in self.sources}
    def set_status(self,source,**fields):
        with self._lock:
            self._status[source].update(fields)
    def import_auditor(self,data):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            key=bytes.fromhex(db.execute("SELECT value FROM metadata WHERE key='auditor_key'").fetchone()[0])
            rows,report=prepare_report(data,key,timestamp)
            result=self._ingest(db,rows)
            db.execute("INSERT OR IGNORE INTO audit_reports VALUES(?,?,?,?,?,?)",
                       (report["report_id"],report["target_id"],report["diagnostic_mode"],report["observed_at"],now(),json.dumps(report["counts"],sort_keys=True)))
        return {**result,"report":report}
    def audit_reports(self):
        with self.connect() as db:
            rows=db.execute("SELECT * FROM audit_reports ORDER BY observed_at DESC,report_id DESC LIMIT 50").fetchall()
            total=db.execute("SELECT COUNT(*) FROM audit_reports").fetchone()[0]
        return {"total":total,"items":[dict(r,counts=json.loads(r["counts"])) for r in rows],"limit":50}
    def import_ai_security(self,data):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            key=bytes.fromhex(db.execute("SELECT value FROM metadata WHERE key='ai_security_key'").fetchone()[0])
            rows,report=ai_security.prepare_report(data,key,timestamp)
            canonical=ai_security.canonical_report(report)
            old=db.execute("SELECT report FROM ai_reports WHERE report_id=?",(report["report_id"],)).fetchone()
            if old and old[0]!=canonical:
                raise ValueError("AI benchmark report ID collision with changed metadata")
            result=self._ingest(db,rows)
            db.execute("INSERT OR IGNORE INTO ai_reports VALUES(?,?,?,?)",
                       (report["report_id"],report["observed_at"],now(),canonical))
        return {**result,"report":report}
    def ai_reports(self):
        with self.connect() as db:
            rows=db.execute("SELECT report,imported_at FROM ai_reports ORDER BY observed_at DESC,report_id DESC LIMIT 50").fetchall()
            total=db.execute("SELECT COUNT(*) FROM ai_reports").fetchone()[0]
        return {"total":total,"items":[dict(json.loads(r["report"]),imported_at=r["imported_at"]) for r in rows],"limit":50}
    def correlations(self):
        # Bounded newest 100 ARP alert anchors; only nearest Wi-Fi quality alert within 5 minutes.
        with self.connect() as db:
            arp=db.execute("SELECT event_id,observed_at,payload FROM events WHERE source='security-box' AND kind='alert' ORDER BY observed_at DESC LIMIT 100").fetchall()
            result=[]
            for a in arp:
                t=dt.datetime.fromisoformat(a["observed_at"])
                lo=(t-dt.timedelta(minutes=5)).isoformat(timespec="microseconds")
                hi=(t+dt.timedelta(minutes=5)).isoformat(timespec="microseconds")
                w=db.execute("""SELECT event_id,observed_at,payload FROM events
                    WHERE source='wifi-lab' AND kind='alert' AND observed_at BETWEEN ? AND ?
                    ORDER BY ABS(julianday(observed_at)-julianday(?)),event_id LIMIT 1""",(lo,hi,a["observed_at"])).fetchone()
                if w:
                    delta=round(abs((dt.datetime.fromisoformat(w["observed_at"])-t).total_seconds()),1)
                    result.append({"arp":json.loads(a["payload"]),"wifi":json.loads(w["payload"]),"difference_seconds":delta,
                                   "verification":"temporal_coincidence_only"})
            return {"items":result,"anchors_examined":len(arp),"anchor_limit":100,"window_seconds":300}
    def replay(self):
        raise ValueError("demo replay disabled in live mode")
    def tick(self):
        raise ValueError("demo generation disabled in live mode")
    def summary(self):
        value=super().summary()
        with self._lock:
            for source in value["sources"]:
                source.update(self._status[source["name"]])
        reports=self.audit_reports()
        if reports["items"]:
            latest=reports["items"][0]
            for source in value["sources"]:
                if source["name"]=="security-auditor":
                    source.update(status="imported",live_connected=False,last_success=latest["imported_at"],last_sample=latest["observed_at"],coverage=f"{reports['total']} manually imported reports; not live scanned")
        ai_reports=self.ai_reports()
        if ai_reports["items"]:
            latest=ai_reports["items"][0]
            for source in value["sources"]:
                if source["name"]=="ai-security":
                    source.update(status="imported",live_connected=False,last_success=latest["imported_at"],last_sample=latest["observed_at"],
                                  coverage=f"{ai_reports['total']} manually imported synthetic benchmark reports; not a live sensor")
        value["ai_reports"]=ai_reports
        value["audit_reports"]=reports
        value["correlations"]=self.correlations()
        value["source_provenance"]="Local API and manual reports; upstream identity and synthetic/real origin are not authenticated."
        # Only numeric, minimized Wi-Fi evidence. Bounded latest 120 measurements.
        with self.connect() as db:
            rows=db.execute("SELECT payload FROM events WHERE source='wifi-lab' AND kind='observation' ORDER BY observed_at DESC LIMIT 480").fetchall()
            series=[json.loads(r[0]) for r in rows]
        samples=[{"at":e["observed_at"],**e["evidence"]} for e in series if e["event_type"]=="wifi_sample"][:120]
        value["wifi_series"]=list(reversed(samples))
        return value

def get_json(port,path):
    """Fixed numeric loopback, GET only, no proxy or redirect following."""
    conn=http.client.HTTPConnection("127.0.0.1",port,timeout=3)
    try:
        conn.request("GET",path,headers={"Accept":"application/json","Connection":"close","Accept-Encoding":"identity"})
        response=conn.getresponse()
        if response.status!=200 or response.getheader("Content-Type","").split(";")[0].strip()!="application/json":
            raise ValueError("upstream HTTP or format error")
        if response.getheader("Content-Encoding","identity").lower()!="identity":
            raise ValueError("compressed response unsupported")
        raw=response.read(MAX_RESPONSE+1)
        if len(raw)>MAX_RESPONSE:
            raise ValueError("upstream response too large")
        return strict_json(raw)
    finally:
        conn.close()

def age_seconds(moment):
    return (dt.datetime.now(UTC)-dt.datetime.fromisoformat(moment)).total_seconds()

def wifi_fetch(port, get=get_json):
    status=get(port,"/api/monitor/status")
    if not isinstance(status,dict) or type(status.get("running")) is not bool:
        raise ValueError("invalid Wi-Fi monitor status")
    interval=integer(status.get("interval"),1,3600)
    history=get(port,f"/api/history?limit={WINDOW_WIFI}")
    if not isinstance(history,dict) or not isinstance(history.get("measurements"),list):
        raise ValueError("invalid Wi-Fi history")
    rows=history["measurements"]
    if len(rows)>WINDOW_WIFI or type(history.get("count")) is not int or history["count"]!=len(rows):
        raise ValueError("invalid Wi-Fi history count")
    result=[]; samples={}
    for row in rows:
        if not isinstance(row,dict) or not {"id","timestamp","rssi","noise","snr"}<=set(row):
            raise ValueError("invalid Wi-Fi row")
        key=row_id(row["id"]); at=timestamp(row["timestamp"])
        if key in samples: raise ValueError("duplicate upstream sample ID")
        samples[key]=at
        result.append(record("wifi_sample",key,at,{"rssi_dbm":row["rssi"],"noise_dbm":row["noise"],"snr_db":row["snr"]}))
    anomalies=get(port,f"/api/anomalies?all_history=true&limit={WINDOW_WIFI}")
    if not isinstance(anomalies,dict) or not isinstance(anomalies.get("events"),list) or len(anomalies["events"])>WINDOW_WIFI*6 or type(anomalies.get("count")) is not int or anomalies["count"]!=len(anomalies["events"]):
        raise ValueError("invalid Wi-Fi anomaly list")
    skipped=0
    for event in anomalies["events"]:
        if not isinstance(event,dict) or not {"sample_id","timestamp","type","severity","value","unit"}<=set(event):
            raise ValueError("invalid anomaly row")
        key=row_id(event["sample_id"]); at=timestamp(event["timestamp"])
        if not isinstance(event["type"],str) or event["type"] not in WIFI_ANOMALIES:
            raise ValueError("unknown Wi-Fi anomaly rule")
        typ,unit,lo,hi=WIFI_ANOMALIES[event["type"]]
        expected="info" if typ in ("signal_recovery","data_gap") else "warning"
        if event["unit"]!=unit or event["severity"]!=expected: raise ValueError("unexpected anomaly fields")
        numeric(event["value"],lo,hi)
        # Two upstream GETs are not atomic; do not invent a measurement association.
        if samples.get(key)!=at:
            skipped+=1; continue
        result.append(record(typ,key,at,{"value":event["value"],"unit":unit}))
    latest=max(samples.values(),default=None)
    state="stopped" if not status["running"] else ("active" if latest and 0<=age_seconds(latest)<=3*interval+10 else "stale")
    return result,{"status":state,"live_connected":True,"last_sample":latest,"upstream_running":status["running"],
                   "coverage":f"Latest {WINDOW_WIFI} samples only; {skipped} unmatched anomaly rows skipped; historical completeness unknown."}

def arp_fetch(port,get=get_json):
    monitor=get(port,"/monitor")
    if not isinstance(monitor,dict) or monitor.get("status") not in ("online","stale","unknown"):
        raise ValueError("invalid ARP monitor status")
    result=[]; latest=None
    if monitor["status"]!="unknown":
        latest=timestamp(monitor.get("last_heartbeat"))
        result.append(record("arp_heartbeat","heartbeat",latest,{"device_count":integer(monitor.get("device_count"),0,100000)}))
    rows=get(port,"/events")
    if not isinstance(rows,list) or len(rows)>WINDOW_ARP:
        raise ValueError("invalid ARP event window")
    for row in rows:
        if not isinstance(row,dict) or not {"id","timestamp","event_type","severity"}<=set(row):
            raise ValueError("invalid ARP event row")
        typ=row["event_type"]
        if not isinstance(typ,str) or typ not in ARP_SEVERITIES or row["severity"]!=ARP_SEVERITIES[typ]:
            raise ValueError("unsupported ARP event")
        # Never retain event_data, analysis, devices, IP/MAC/interface, or worker status.
        result.append(record(typ,row_id(row["id"]),timestamp(row["timestamp"]),{"upstream_severity":ARP_SEVERITIES[typ]}))
    active=monitor["status"]=="online" and latest and 0<=age_seconds(latest)<=15
    state="active" if active else ("unknown" if monitor["status"]=="unknown" else "stale")
    return result,{"status":state,"live_connected":True,"last_sample":latest,"upstream_running":bool(active),
                   "coverage":"Latest 50 alerts only; missed events possible; historical completeness unknown."}

class Poller:
    def __init__(self,store,ports,interval=10,get=get_json):
        self.store=store; self.ports=ports; self.interval=interval; self.get=get
        self.stop_event=threading.Event(); self.threads=[]
        for name,port in ports.items():
            self.store.set_status(name,status="waiting",coverage="Waiting for first read",port=port)
    def once(self,name):
        try:
            fetch=wifi_fetch if name=="wifi-lab" else arp_fetch
            records,state=fetch(self.ports[name],self.get)
            result=self.store.ingest(records) if records else {"added":0,"duplicates":0}
            self.store.set_status(name,**state,last_success=now(),last_poll=now(),last_added=result["added"],last_duplicates=result["duplicates"],error=None)
        except Exception:
            # Do not reflect source response text, exception details, or paths.
            self.store.set_status(name,status="error",live_connected=False,last_poll=now(),error="Source unavailable or incompatible response; no partial batch saved.")
    def _loop(self,name):
        while not self.stop_event.is_set():
            began=time.monotonic()
            self.once(name)
            self.stop_event.wait(max(0,self.interval-(time.monotonic()-began)))
    def start(self):
        for name in self.ports:
            t=threading.Thread(target=self._loop,args=(name,),daemon=True)
            t.start(); self.threads.append(t)
    def close(self):
        self.stop_event.set()
        for t in self.threads:t.join(timeout=12)
