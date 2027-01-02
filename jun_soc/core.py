"""Validated demo events, storage, and analyst workflow. No live collectors."""
import contextlib
import datetime as dt
import json
import os
import re
import sqlite3
import stat
from pathlib import Path

UTC = dt.timezone.utc
RULES = {
    "arp_observation": ("security-box", "observation", "info", "ARP near-neighbor observation", "ARP-OBS"),
    "gateway_change": ("security-box", "alert", "high", "Gateway baseline mismatch", "ARP-001"),
    "unknown_device": ("security-box", "alert", "medium", "Unregistered device observed", "ARP-002"),
    "wifi_sample": ("wifi-lab", "observation", "info", "Signal measurement received", "WIFI-OBS"),
    "signal_drop": ("wifi-lab", "alert", "low", "Wi-Fi signal drop (quality indicator)", "WIFI-001"),
    "noise_spike": ("wifi-lab", "alert", "low", "Wi-Fi noise increase (quality indicator)", "WIFI-002"),
    "audit_match": ("security-auditor", "finding", "medium", "Synthetic dependency advisory match", "AUD-001"),
    "audit_pass": ("security-auditor", "finding", "info", "Synthetic check passed", "AUD-002"),
    "audit_unverified": ("security-auditor", "finding", "unknown", "Synthetic check not verified", "AUD-003"),
}
SOURCES = ("security-box", "wifi-lab", "security-auditor")
STATES = ("new", "triage", "investigating", "resolved", "false_positive")
TRANSITIONS = {
    "new": {"triage", "investigating", "false_positive"},
    "triage": {"investigating", "resolved", "false_positive"},
    "investigating": {"triage", "resolved", "false_positive"},
    "resolved": {"new"}, "false_positive": {"new"},
}
MAX_EVENTS = 100_000
MAX_IMPORT = 1000

def now():
    return dt.datetime.now(UTC).isoformat(timespec="seconds")

def strict_json(raw):
    def pairs(items):
        obj = {}
        for key, value in items:
            if key in obj:
                raise ValueError("duplicate JSON key")
            obj[key] = value
        return obj
    def reject(value):
        raise ValueError("non-finite JSON number")
    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)
    except (RecursionError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid JSON") from exc

def normalize(item):
    if type(item) is not dict or set(item) != {"schema_version", "mode", "source_event_id", "event_type", "observed_at"}:
        raise ValueError("event fields do not match demo schema")
    if type(item["schema_version"]) is not int or item["schema_version"] != 1 or item["mode"] != "demo":
        raise ValueError("only demo schema v1 is supported")
    key = item["source_event_id"]
    if not isinstance(key, str) or not re.fullmatch(r"(?:fixture|tick|demo)-[0-9]{1,12}", key):
        raise ValueError("invalid synthetic event ID")
    typ = item["event_type"]
    if not isinstance(typ, str) or typ not in RULES:
        raise ValueError("unknown event type")
    raw = item["observed_at"]
    if not isinstance(raw, str) or len(raw) > 40:
        raise ValueError("invalid timestamp")
    try:
        moment = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if moment.tzinfo is None or moment.year < 2000 or moment > dt.datetime.now(UTC) + dt.timedelta(minutes=5):
            raise ValueError("timestamp outside accepted range")
        observed = moment.astimezone(UTC).isoformat(timespec="seconds")
    except (ValueError, OverflowError) as exc:
        raise ValueError("timestamp must be timezone-aware, 2000 or later, not future") from exc
    source, kind, severity, summary, rule = RULES[typ]
    return {"event_id": f"demo:{source}:{key}", "source": source, "source_event_id": key,
            "mode": "demo", "kind": kind, "event_type": typ, "severity": severity,
            "observed_at": observed, "asset_id": "demo-host-01", "summary": summary,
            "rule_id": rule, "verification": "synthetic"}

def fixture(anchor):
    start = dt.datetime.fromisoformat(anchor)
    rows = []
    for i in range(240):
        typ = ("wifi_sample", "arp_observation", "wifi_sample", "arp_observation")[i % 4]
        if i % 37 == 0:
            typ = "gateway_change"
        elif i % 29 == 0:
            typ = "unknown_device"
        elif i % 19 == 0:
            typ = "signal_drop"
        elif i % 41 == 0:
            typ = "audit_unverified"
        elif i % 13 == 0:
            typ = "audit_match"
        elif i % 17 == 0:
            typ = "audit_pass"
        rows.append({"schema_version": 1, "mode": "demo", "source_event_id": f"fixture-{i}",
                     "event_type": typ, "observed_at": (start - dt.timedelta(minutes=(239-i)*6)).isoformat(timespec="seconds")})
    return rows

class Store:
    mode = "demo"
    sources = SOURCES
    db_name = "demo.sqlite3"
    normalize_record = staticmethod(normalize)
    def __init__(self, directory):
        self.directory = Path(directory).expanduser().absolute()
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("use an owner-only real data directory (0700)")
        self.path = self.directory / self.db_name
        for name in (self.db_name, self.db_name+"-wal", self.db_name+"-shm", self.db_name+"-journal"):
            p = self.directory / name
            if p.exists() or p.is_symlink():
                st = p.lstat()
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or st.st_mode & 0o077:
                    raise ValueError("unsafe database file")
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1):
                raise ValueError("unsupported DB version")
            db.executescript("""
            CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events(
              seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL,
              source TEXT NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL,
              observed_at TEXT NOT NULL, ingested_at TEXT NOT NULL, payload TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_events_time ON events(observed_at);
            CREATE TABLE IF NOT EXISTS cases(
              id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL REFERENCES events(event_id),
              state TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, reviewed_at TEXT);
            CREATE TABLE IF NOT EXISTS actions(id INTEGER PRIMARY KEY AUTOINCREMENT,
              case_id INTEGER NOT NULL REFERENCES cases(id), state TEXT NOT NULL,
              note TEXT NOT NULL, at TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_actions_case ON actions(case_id);
            PRAGMA user_version=1;
            """)
            db.execute("INSERT OR IGNORE INTO metadata VALUES('anchor',?)", (now(),))
            db.execute("INSERT OR IGNORE INTO metadata VALUES('tick','0')")
    @contextlib.contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            with db:
                yield db
        finally:
            db.close()
    def _ingest(self, db, rows):
        count = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        added = duplicate = 0
        for item in rows:
            event = self.normalize_record(item)
            payload = json.dumps(event, sort_keys=True, ensure_ascii=False)
            old = db.execute("SELECT payload FROM events WHERE event_id=?", (event["event_id"],)).fetchone()
            if old:
                if old[0] != payload:
                    raise ValueError("event ID collision with changed evidence")
                duplicate += 1
                continue
            if count + added >= MAX_EVENTS:
                raise ValueError("demo capacity reached; use a new private data directory")
            at = now()
            db.execute("INSERT INTO events(event_id,source,kind,severity,observed_at,ingested_at,payload) VALUES(?,?,?,?,?,?,?)",
                       (event["event_id"], event["source"], event["kind"], event["severity"], event["observed_at"], at, payload))
            if event["kind"] == "alert":
                db.execute("INSERT INTO cases(event_id,state,created_at,updated_at) VALUES(?,?,?,?)", (event["event_id"], "new", at, at))
            added += 1
        return {"added": added, "duplicates": duplicate}
    def ingest(self, rows):
        if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_IMPORT:
            raise ValueError("import must contain 1–1000 synthetic events")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            return self._ingest(db, rows)
    def replay(self):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            anchor = db.execute("SELECT value FROM metadata WHERE key='anchor'").fetchone()[0]
            return self._ingest(db, fixture(anchor))
    def tick(self):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            n = int(db.execute("SELECT value FROM metadata WHERE key='tick'").fetchone()[0]) + 1
            choices = ("wifi_sample","arp_observation","signal_drop","wifi_sample","audit_match","unknown_device","wifi_sample","gateway_change")
            row = {"schema_version":1,"mode":"demo","source_event_id":f"tick-{n}","event_type":choices[(n-1)%len(choices)],"observed_at":now()}
            result = self._ingest(db, [row])
            db.execute("UPDATE metadata SET value=? WHERE key='tick'", (str(n),))
            return result
    def events(self, kind="all", source="all", limit=100, before=None):
        where, params = [], []
        if kind != "all":
            where.append("kind=?"); params.append(kind)
        if source != "all":
            where.append("source=?"); params.append(source)
        if before is not None:
            where.append("seq<?"); params.append(before)
        sql = "SELECT seq,payload,ingested_at FROM events" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY seq DESC LIMIT ?"
        with self.connect() as db:
            rows = db.execute(sql, (*params, limit+1)).fetchall()
        return {"items":[dict(json.loads(r["payload"]), seq=r["seq"], ingested_at=r["ingested_at"], schema_version=1) for r in rows[:limit]],
                "next_cursor":rows[limit-1]["seq"] if len(rows)>limit else None}
    def cases(self):
        with self.connect() as db:
            rows = db.execute("""SELECT c.*,e.payload FROM cases c JOIN events e ON e.event_id=c.event_id
              ORDER BY CASE WHEN c.state IN ('new','triage','investigating') THEN 0 ELSE 1 END,
              CASE WHEN julianday(e.observed_at) >= julianday(?) THEN 0 ELSE 1 END,
              CASE e.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END,julianday(e.observed_at) DESC,c.id DESC LIMIT 250""", ((dt.datetime.now(UTC)-dt.timedelta(minutes=15)).isoformat(),)).fetchall()
            total = db.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
        return {"total":total, "items":[self.case_row(r) for r in rows], "limit":250}
    @staticmethod
    def case_row(row):
        result = dict(row)
        result["event"] = json.loads(result.pop("payload"))
        return result
    def detail(self, case_id):
        with self.connect() as db:
            row = db.execute("SELECT c.*,e.payload FROM cases c JOIN events e ON e.event_id=c.event_id WHERE c.id=?", (case_id,)).fetchone()
            if not row:
                raise LookupError("case not found")
            result = self.case_row(row)
            result["actions"] = [dict(r) for r in db.execute("SELECT state,note,at FROM actions WHERE case_id=? ORDER BY id DESC LIMIT 100", (case_id,))]
            return result
    def action(self, case_id, state, note):
        if state not in STATES or not isinstance(note, str) or len(note) > 500 or any(ord(x)<32 and x not in "\n\t" for x in note):
            raise ValueError("invalid case action")
        if not note.strip():
            raise ValueError("review note is required")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT state,reviewed_at FROM cases WHERE id=?", (case_id,)).fetchone()
            if not row:
                raise LookupError("case not found")
            if state != row["state"] and state not in TRANSITIONS[row["state"]]:
                raise ValueError("invalid state transition")
            at = now()
            db.execute("UPDATE cases SET state=?,updated_at=?,reviewed_at=COALESCE(reviewed_at,?) WHERE id=?", (state, at, at, case_id))
            db.execute("INSERT INTO actions(case_id,state,note,at) VALUES(?,?,?,?)", (case_id,state,note.strip(),at))
        return self.detail(case_id)
    def summary(self):
        current = dt.datetime.now(UTC)
        start = current.replace(minute=0,second=0,microsecond=0)-dt.timedelta(hours=23)
        with self.connect() as db:
            counts = dict(db.execute("SELECT kind,COUNT(*) FROM events GROUP BY kind").fetchall())
            statuses = dict(db.execute("SELECT state,COUNT(*) FROM cases GROUP BY state").fetchall())
            reviewed = db.execute("SELECT COUNT(*) FROM cases WHERE reviewed_at IS NOT NULL").fetchone()[0]
            totals = dict(db.execute("SELECT source,COUNT(*) FROM events GROUP BY source").fetchall())
            recent = dict(db.execute("SELECT substr(observed_at,1,13),COUNT(*) FROM events WHERE observed_at>=? GROUP BY substr(observed_at,1,13)", (start.isoformat(timespec="seconds"),)).fetchall())
            severe = dict(db.execute("SELECT severity,COUNT(*) FROM events WHERE kind='alert' GROUP BY severity").fetchall())
            last = dict(db.execute("SELECT source,MAX(observed_at) FROM events GROUP BY source").fetchall())
            unverified = db.execute("SELECT COUNT(*) FROM events WHERE severity='unknown'").fetchone()[0]
        alerts = counts.get("alert",0)
        return {"mode":self.mode,"counts":counts,"total":sum(counts.values()),"open_cases":sum(statuses.get(s,0) for s in STATES[:3]),
                "reviewed":reviewed,"review_ratio":reviewed/alerts if alerts else None,"unverified":unverified,
                "severities":severe,"states":statuses,"as_of":current.isoformat(timespec="seconds"),
                "history":[{"hour":(start+dt.timedelta(hours=i)).isoformat(timespec="seconds"),"count":recent.get((start+dt.timedelta(hours=i)).isoformat()[:13],0)} for i in range(24)],
                "sources":[{"name":s,"status":"demo_only","live_connected":False,"events":totals.get(s,0),"last_sample":last.get(s)} for s in self.sources]}
