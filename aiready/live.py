"""
Live view of a scan: watch the read-only Graph calls as they happen.

    python -m aiready live            # scans the FAKE company (aiready/mock.py), paced so you can watch

What it shows: the request path (ids masked), HTTP status, how many rows came back,
which stage the scan is in, and at the end the score and findings. It never shows file
names, user names or any other row content, only counts.

Safety: the page is served on 127.0.0.1 only, is view-only (no buttons that act), and the
scan underneath is the normal GET-only scanner. A real-tenant live view is deliberately
not offered yet: the scanner has not run against a real tenant.
"""

import json
import queue
import re
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from . import rules

_ID = re.compile(r"^(?:[0-9a-fA-F-]{16,}|[A-Za-z0-9!_=.-]{24,})$")


def mask_path(url):
    """Path of a Graph URL with long id-like segments replaced, and no query string."""
    path = urlparse(url).path
    parts = [("{id}" if _ID.match(p) else p) for p in path.split("/")]
    return "/".join(parts)


class Feed:
    """Fan-out of events to any number of browser tabs, plus a replay of past events."""

    def __init__(self):
        self.history, self.listeners, self.lock = [], [], threading.Lock()

    def emit(self, kind, **data):
        event = {"kind": kind, "t": round(time.time(), 2), **data}
        with self.lock:
            self.history.append(event)
            for q in self.listeners:
                q.put(event)

    def subscribe(self):
        q = queue.Queue()
        with self.lock:
            for event in self.history:
                q.put(event)
            self.listeners.append(q)
        return q

    def unsubscribe(self, q):
        with self.lock:
            if q in self.listeners:
                self.listeners.remove(q)


class TracedSession:
    """Wraps a requests-style session: reports each GET to the feed, then passes it on."""

    def __init__(self, inner, feed, delay=0.0):
        self.inner, self.feed, self.delay = inner, feed, delay
        self.headers = inner.headers
        self.count = 0

    def get(self, url, params=None, headers=None, timeout=None):
        response = self.inner.get(url, params=params, headers=headers, timeout=timeout)
        self.count += 1
        rows = None
        try:
            body = response.json()
            if isinstance(body, dict) and isinstance(body.get("value"), list):
                rows = len(body["value"])
        except ValueError:
            pass
        self.feed.emit("call", n=self.count, method="GET", path=mask_path(url),
                       status=response.status_code, rows=rows)
        if self.delay:
            time.sleep(self.delay)
        return response


def run_mock_scan(feed, delay=0.15, seed=7, users=40, sites=10):
    from .collect import collect
    from .graph import Graph
    from .mock import NOW, MockSession, MockTenant
    tenant = MockTenant(seed=seed, users=users, sites=sites)
    session = TracedSession(MockSession(tenant), feed, delay=delay)
    feed.emit("start", source="Fake company (mock.py): no real tenant is touched")
    stage = lambda text: (feed.emit("stage", text=text.replace(" ...", "")), time.sleep(delay * 4))
    snapshot = collect(Graph("mock-token", session=session), now=NOW, log=stage)
    findings = rules.evaluate(snapshot)
    points, grade = rules.score(findings)
    feed.emit("done", calls=session.count, score=points, grade=grade,
              findings=[{"id": f.id, "severity": f.severity, "area": f.area, "title": f.title}
                        for f in findings if f.severity != "info"])


def make_handler(feed):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/":
                body = PAGE.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/events":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                q = feed.subscribe()
                try:
                    while True:
                        try:
                            event = q.get(timeout=15)
                            self.wfile.write(f"data: {json.dumps(event)}\n\n".encode("utf-8"))
                        except queue.Empty:
                            self.wfile.write(b": keep-alive\n\n")
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    feed.unsubscribe(q)
            else:
                self.send_error(404)

        do_POST = do_PUT = do_PATCH = do_DELETE = lambda self: self.send_error(405)

    return Handler


def serve(port=8765, delay=0.15, open_browser=True, seed=7, users=40, sites=10):
    feed = Feed()
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(feed))
    server.daemon_threads = True
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"Live view: {url}  (Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    time.sleep(1.0)   # let a browser tab connect before the first call
    run_mock_scan(feed, delay=delay, seed=seed, users=users, sites=sites)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    server.shutdown()


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Live scan view</title>
<style>
:root{--bg:#0f172a;--card:#1e293b;--ink:#e2e8f0;--mut:#94a3b8;--ok:#34d399;--warn:#fbbf24;--bad:#f87171;--acc:#60a5fa}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}
main{max-width:980px;margin:0 auto;padding:24px 16px}
h1{font-size:20px;margin:0 0 4px}.sub{color:var(--mut);margin:0 0 16px}
.banner{background:#422006;border:1px solid #92400e;color:#fde68a;padding:8px 12px;border-radius:8px;margin-bottom:16px;font-size:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:16px}
.tile{background:var(--card);border-radius:10px;padding:12px 14px}.tile b{display:block;font-size:26px}.tile span{color:var(--mut);font-size:13px}
.stages{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}
.stage{padding:4px 12px;border-radius:999px;background:var(--card);color:var(--mut);font-size:13px}
.stage.on{background:var(--acc);color:#0b1220;font-weight:600}.stage.past{color:var(--ok)}
.feed{background:#0b1220;border-radius:10px;padding:8px 0;height:340px;overflow:auto;font:13px/1.6 ui-monospace,Consolas,monospace}
.row{padding:0 12px;white-space:nowrap}.row .s2{color:var(--ok)}.row .s4{color:var(--warn)}.row .n{color:var(--mut)}
.row.new{background:#1e293b}
.result{display:none;background:var(--card);border-radius:10px;padding:16px;margin-top:16px}
.sev{display:inline-block;min-width:64px;text-align:center;border-radius:4px;padding:0 6px;font-size:12px;font-weight:700;color:#0b1220;margin-right:8px}
.sev.high{background:var(--bad)}.sev.medium{background:var(--warn)}.sev.low{background:var(--acc)}
ul{list-style:none;padding:0;margin:8px 0 0}li{padding:3px 0}
.foot{color:var(--mut);font-size:13px;margin-top:16px}
</style></head><body><main>
<h1>Live scan view</h1>
<p class="sub" id="src">Waiting for the scan to start…</p>
<div class="banner">Demo on a made-up company. Nothing here comes from a real tenant. Read-only: the scanner only sends GET requests.</div>
<div class="stages" id="stages"></div>
<div class="grid">
<div class="tile"><b id="calls">0</b><span>Graph calls (GET)</span></div>
<div class="tile"><b id="rows">0</b><span>rows read (counts only)</span></div>
<div class="tile"><b id="denied">0</b><span>refused (403/404)</span></div>
<div class="tile"><b id="score">–</b><span>readiness score</span></div>
</div>
<div class="feed" id="feed" aria-live="off"></div>
<div class="result" id="result"></div>
<p class="foot">Request paths are shown with ids masked; no names or file contents are ever sent to this page.</p>
</main>
<script>
const STAGES=["identity","sharing","labels and apps"];
const $=id=>document.getElementById(id);
let calls=0,rows=0,denied=0,cur=-1;
$("stages").innerHTML=STAGES.map((s,i)=>`<span class="stage" id="st${i}">${s}</span>`).join("");
function setStage(text){const i=STAGES.findIndex(s=>text.startsWith(s.split(" ")[0]));if(i<0)return;cur=i;
 STAGES.forEach((_,j)=>{$("st"+j).className="stage"+(j<i?" past":j===i?" on":"")});}
function esc(s){return String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]))}
const es=new EventSource("/events");
es.onmessage=m=>{const e=JSON.parse(m.data);
 if(e.kind==="start"){$("src").textContent=e.source;}
 else if(e.kind==="stage"){setStage(e.text);}
 else if(e.kind==="call"){calls++;rows+=e.rows||0;if(e.status>=400)denied++;
  $("calls").textContent=calls;$("rows").textContent=rows;$("denied").textContent=denied;
  const f=$("feed"),atEnd=f.scrollTop+f.clientHeight>=f.scrollHeight-30;
  const d=document.createElement("div");d.className="row";
  d.innerHTML=`<span class="n">${String(e.n).padStart(3," ")}</span> ${e.method} ${esc(e.path)} <span class="s${String(e.status)[0]}">${e.status}</span>`+(e.rows!=null?` <span class="n">· ${e.rows} rows</span>`:"");
  f.appendChild(d);if(atEnd)f.scrollTop=f.scrollHeight;}
 else if(e.kind==="done"){STAGES.forEach((_,j)=>{$("st"+j).className="stage past"});
  $("score").textContent=e.score+" ("+e.grade+")";
  const r=$("result");r.style.display="block";
  r.innerHTML=`<b>Scan finished: ${e.calls} read-only calls, ${e.findings.length} problems found.</b><ul>`+
   e.findings.map(x=>`<li><span class="sev ${x.severity}">${x.severity}</span>${esc(x.area)}: ${esc(x.title)}</li>`).join("")+"</ul>";
  es.close();}
};
</script></body></html>
"""
