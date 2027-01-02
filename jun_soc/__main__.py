import argparse
import csv
import hmac
import io
import json
import os
import re
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from .core import Store, strict_json, STATES
from .live import LiveStore, Poller

STATIC = Path(__file__).parent / "static"
MAX_BODY = 256 * 1024
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

def create_server(store, port=8780, token=None):
    token = token or secrets.token_urlsafe(32)
    class Handler(BaseHTTPRequestHandler):
        server_version = "JUN-SOC"
        sys_version = ""
        def setup(self):
            super().setup()
            self.connection.settimeout(10)
        def log_message(self, *_):
            pass
        @property
        def origin(self):
            return f"http://127.0.0.1:{self.server.server_port}"
        def send(self, code, data, mime, filename=None):
            self.send_response(code)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Connection", "close")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(data)
            self.close_connection = True
        def js(self, code, data):
            self.send(code,json.dumps(data,ensure_ascii=False,allow_nan=False).encode(),"application/json; charset=utf-8")
        def guard(self, api=True, write=False, page_navigation=False):
            if self.headers.get_all("Host") != [self.origin.removeprefix("http://")]:
                self.js(403,{"error":"loopback Host required"}); return False
            origins = self.headers.get_all("Origin")
            if (write and origins != [self.origin]) or (origins and origins != [self.origin]):
                self.js(403,{"error":"same Origin required"}); return False
            site = self.headers.get_all("Sec-Fetch-Site")
            navigation = (page_navigation and not write and not api and site == ["cross-site"]
                          and self.headers.get_all("Sec-Fetch-Mode") == ["navigate"]
                          and self.headers.get_all("Sec-Fetch-Dest") == ["document"])
            if site and site not in (["same-origin"],["none"]) and not navigation:
                self.js(403,{"error":"cross-site request denied"}); return False
            if api:
                auth = self.headers.get_all("Authorization") or []
                if len(auth)!=1 or not hmac.compare_digest(auth[0].encode(),("Bearer "+token).encode()):
                    self.js(401,{"error":"session token required"}); return False
            return True
        def body(self):
            lengths = self.headers.get_all("Content-Length") or []
            if self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Content-Type") != ["application/json"] or len(lengths)!=1 or not lengths[0].isdigit():
                raise ValueError("JSON body required")
            size = int(lengths[0])
            if not 0 < size <= MAX_BODY:
                raise ValueError("request size exceeds limit")
            return strict_json(self.rfile.read(size))
        def do_GET(self):
            url = urlsplit(self.path)
            path = url.path
            if not self.guard(api=path.startswith("/api/"),page_navigation=path=="/"):
                return
            try:
                files = {"/":("index.html","text/html"),"/app.js":("app.js","text/javascript"),"/style.css":("style.css","text/css")}
                if path in files:
                    name,mime=files[path]
                    return self.send(200,(STATIC/name).read_bytes(),mime+"; charset=utf-8")
                if path == "/health":
                    return self.js(200,{"status":"ok","mode":store.mode,"live_monitoring":False if store.mode=="demo" else None,"note":"HTTP health only; check authenticated source statuses"})
                if path == "/api/v1/summary":
                    return self.js(200,store.summary())
                if path == "/api/v1/cases":
                    return self.js(200,store.cases())
                match = re.fullmatch(r"/api/v1/cases/([1-9][0-9]{0,9})",path)
                if match:
                    return self.js(200,store.detail(int(match[1])))
                if path == "/api/v1/events":
                    q=parse_qs(url.query,max_num_fields=5,strict_parsing=True) if url.query else {}
                    if set(q)-{"kind","source","limit","before"} or any(len(v)!=1 for v in q.values()):
                        raise ValueError("invalid query")
                    kind=q.get("kind",["all"])[0]; source=q.get("source",["all"])[0]
                    limit=int(q.get("limit",["100"])[0]); before=int(q["before"][0]) if "before" in q else None
                    if kind not in ("all","observation","alert","finding") or source not in ("all",*store.sources) or not 1<=limit<=250 or (before is not None and not 1<=before<2**63):
                        raise ValueError("invalid filter")
                    return self.js(200,store.events(kind,source,limit,before))
                if path in ("/api/v1/export.json","/api/v1/export.csv"):
                    snapshot=store.summary()
                    # Bounded export; full event browsing uses pagination.
                    events=store.events(limit=250)
                    if path.endswith(".json"):
                        data={"mode":store.mode,"summary":snapshot,"events":events,"export_limit":250}
                        return self.send(200,json.dumps(data,ensure_ascii=False,indent=2).encode(),"application/json",f"jun-soc-{store.mode}.json")
                    output=io.StringIO(); writer=csv.writer(output)
                    columns=("event_id","mode","source","kind","severity","observed_at","summary")
                    writer.writerow(columns)
                    for row in events["items"]:
                        writer.writerow([("'"+str(row[k])) if str(row[k]).lstrip().startswith(("=","+","-","@")) else row[k] for k in columns])
                    return self.send(200,output.getvalue().encode("utf-8-sig"),"text/csv; charset=utf-8",f"jun-soc-{store.mode}.csv")
                return self.js(404,{"error":"not found"})
            except (ValueError, OverflowError) as exc:
                return self.js(400,{"error":str(exc)})
            except LookupError:
                return self.js(404,{"error":"case not found"})
            except Exception:
                return self.js(500,{"error":"local operation failed"})
        def do_POST(self):
            if not self.guard(write=True):
                return
            try:
                if "?" in self.path:
                    raise ValueError("query not allowed")
                data=self.body()
                if self.path in ("/api/v1/demo/replay","/api/v1/demo/tick","/api/v1/import") and store.mode!="demo":
                    return self.js(403,{"error":"synthetic write operations disabled in live mode"})
                if self.path in ("/api/v1/demo/replay","/api/v1/demo/tick"):
                    if data!={}: raise ValueError("empty object required")
                    return self.js(200,store.replay() if self.path.endswith("replay") else store.tick())
                if self.path=="/api/v1/ai-security/import":
                    if store.mode!="live":return self.js(403,{"error":"AI benchmark reports require live mode"})
                    return self.js(200,store.import_ai_security(data))
                if self.path=="/api/v1/auditor/import":
                    if store.mode!="live":return self.js(403,{"error":"auditor reports require live mode"})
                    return self.js(200,store.import_auditor(data))
                if self.path=="/api/v1/import":
                    if type(data) is not dict or set(data)!={"events"}: raise ValueError("events field required")
                    return self.js(200,store.ingest(data["events"]))
                match=re.fullmatch(r"/api/v1/cases/([1-9][0-9]{0,9})/actions",self.path)
                if match:
                    if type(data) is not dict or set(data)!={"state","note"} or not isinstance(data["state"],str) or data["state"] not in STATES:
                        raise ValueError("state and note required")
                    return self.js(200,store.action(int(match[1]),data["state"],data["note"]))
                return self.js(404,{"error":"not found"})
            except (ValueError, OverflowError) as exc:
                return self.js(400,{"error":str(exc)})
            except LookupError:
                return self.js(404,{"error":"case not found"})
            except Exception:
                return self.js(500,{"error":"local operation failed"})
    class Server(ThreadingHTTPServer):
        daemon_threads=True
        request_queue_size=16
    return Server(("127.0.0.1",port),Handler),token

def main():
    parser=argparse.ArgumentParser(description="JUN SOC — local, demo by default")
    parser.add_argument("--port",type=int,default=8780)
    parser.add_argument("--data-dir",type=Path,default=Path.home()/".jun-soc")
    parser.add_argument("--live",action="store_true",help="Opt in to read-only local source polling")
    parser.add_argument("--wifi-port",type=int,help="Explicit Wi-Fi Lab loopback port")
    parser.add_argument("--security-box-port",type=int,help="Explicit Security Box loopback port")
    parser.add_argument("--poll-seconds",type=int,default=10)
    parser.add_argument("--import-only",action="store_true",help="Live database for manual reports only; no source polling")
    args=parser.parse_args()
    if not 1024<=args.port<=65535:
        parser.error("port must be within 1024–65535")
    ports={k:v for k,v in (("wifi-lab",args.wifi_port),("security-box",args.security_box_port)) if v is not None}
    if args.import_only:
        if not args.live or ports:
            parser.error("--import-only requires --live and no source ports")
    elif args.live != bool(ports):
        parser.error("--live requires at least one explicit source port or --import-only; source ports require --live")
    if any(not 1024<=p<=65535 or p==args.port for p in ports.values()) or len(set(ports.values()))!=len(ports):
        parser.error("source ports must be distinct, valid, and different from SOC port")
    if not 5<=args.poll_seconds<=300:
        parser.error("poll-seconds must be 5–300")
    os.umask(0o077)
    store=LiveStore(args.data_dir) if args.live else Store(args.data_dir)
    server,token=create_server(store,args.port)
    poller=Poller(store,ports,args.poll_seconds) if ports else None
    try:
        if poller: poller.start()
        elif not args.live: store.replay()
        print(f"JUN SOC {store.mode.upper()} — http://127.0.0.1:{args.port}/",flush=True)
        print(f"Session token: {token}",flush=True)
        print("Read-only loopback polling; source provenance unverified. Ctrl+C to stop." if poller else ("Manual report import only; provenance unverified. Ctrl+C to stop." if args.live else "Synthetic data only. Ctrl+C to stop."),flush=True)
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        if poller: poller.close()
        server.server_close()

if __name__=="__main__":
    main()
