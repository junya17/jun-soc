"""Minimized, explicit import of jun-security-auditor schema v1 reports."""
import collections
import hashlib
import hmac
import json
import re

STATUSES=("pass","warning","danger","unverified")
MODES=("standard","sast","dependency-online")
CHECKS=frozenset(("https","tls","csp","cookies","http-headers","cors","http-response","secrets","dependencies","permissions",
 "dependency.vulnerability","dependency.inventory","kev","kev.match","dependency.online.match","dependency.online","dependency.online.coverage",
 "dependency.online.details","dependency.online.kev","dependency.online.risk","sast.coverage","sast.sql-dynamic","sast.shell-command",
 "sast.dynamic-code","sast.deserialization","sast.tls-verification","sast.archive-extraction","sast.dom-html","sast.weak-hash",
 "secret","permission","other"))
LEVEL={"pass":"info","warning":"medium","danger":"high","unverified":"unknown"}

def check_name(value):
    if not isinstance(value,str) or not 1<=len(value)<=200:
        raise ValueError("invalid finding check")
    if value in CHECKS:return value
    if value.startswith("secret."):return "secret"
    if value.startswith("permission."):return "permission"
    return "other"

def digest(key,data):
    return hmac.new(key,data.encode(),hashlib.sha256).hexdigest()

def prepare_report(data,key,timestamp):
    if type(data) is not dict or type(data.get("schema_version")) is not int or data["schema_version"]!=1:
        raise ValueError("Security Auditor schema v1 required")
    target=data.get("target")
    if not isinstance(target,str) or not 1<=len(target)<=1024:raise ValueError("invalid report target")
    at=timestamp(data.get("observed_at"))
    mode=data.get("mode","standard")
    if not isinstance(mode,str) or mode not in MODES:raise ValueError("unsupported diagnostic mode")
    rows=data.get("findings")
    if not isinstance(rows,list) or not 1<=len(rows)<=1000:raise ValueError("1–1000 findings required")
    normalized=[]; content=[]
    for row in rows:
        if type(row) is not dict or not {"check","status","evidence","recommendation"}<=set(row):
            raise ValueError("invalid finding fields")
        status=row["status"]
        if not isinstance(status,str) or status not in STATUSES:raise ValueError("invalid diagnostic status")
        if not isinstance(row["evidence"],str) or not isinstance(row["recommendation"],str):raise ValueError("invalid finding evidence")
        normalized.append((check_name(row["check"]),status))
        # Only an installation-keyed digest of source material is persisted, not raw target/check/evidence.
        content.append(digest(key,json.dumps([row["check"],status,row["evidence"],row["recommendation"]],ensure_ascii=True,separators=(",",":"))))
    counts={s:0 for s in STATUSES};counts.update(collections.Counter(status for _,status in normalized))
    supplied=data.get("summary")
    if type(supplied) is not dict or set(supplied)!=set(STATUSES) or any(type(supplied[k]) is not int or supplied[k]!=counts[k] for k in STATUSES):
        raise ValueError("report summary does not match findings")
    target_id="project-"+digest(key,target)[:16]
    report_id=digest(key,json.dumps([target_id,mode,at,sorted(content)],separators=(",",":")))[:32]
    records=[{"event_type":"auditor_finding","report_id":report_id,"ordinal":i,"target_id":target_id,"observed_at":at,
              "diagnostic_mode":mode,"check":check,"status":status}
             for i,(check,status) in enumerate(sorted(normalized))]
    return records,{"report_id":report_id,"target_id":target_id,"diagnostic_mode":mode,"observed_at":at,"counts":counts}

def normalize_finding(item,timestamp):
    required={"event_type","report_id","ordinal","target_id","observed_at","diagnostic_mode","check","status"}
    if type(item) is not dict or set(item)!=required:raise ValueError("invalid internal finding")
    rid=item["report_id"];target=item["target_id"];ordinal=item["ordinal"];mode=item["diagnostic_mode"];check=item["check"];status=item["status"]
    if not isinstance(rid,str) or not re.fullmatch("[0-9a-f]{32}",rid) or not isinstance(target,str) or not re.fullmatch("project-[0-9a-f]{16}",target):
        raise ValueError("invalid finding identity")
    if type(ordinal) is not int or not 0<=ordinal<1000 or mode not in MODES or check not in CHECKS or status not in STATUSES:
        raise ValueError("invalid finding fields")
    at=timestamp(item["observed_at"])
    return {"event_id":f"live:security-auditor:{rid}:{ordinal}","source_event_id":f"{rid}:{ordinal}","source":"security-auditor",
            "mode":"live","kind":"finding","event_type":"auditor_finding","severity":LEVEL[status],"observed_at":at,"asset_id":target,
            "summary":f"{check} — {status.upper()} (diagnostic result)","rule_id":"AUD-"+check.upper(),"verification":"manual_report",
            "evidence":{"check":check,"status":status,"diagnostic_mode":mode,"report_id":rid}}
