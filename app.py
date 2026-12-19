#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
app.py  -  Local web UI for the smart-energy threat-intelligence pipeline.

Runs entirely on your machine (localhost). It wraps the existing pipeline:
upload a log file, pick a source adapter, analyse, review findings as cards,
then stage the selected ones into MISP as drafts (same flow as the CLI).

No third-party dependencies - Python standard library only.

Start:
    python3 app.py            # then open http://127.0.0.1:8765
    python3 app.py --port 9000

Everything stays local. Findings are only sent to MISP when you click "Stage",
and only to the MISP URL you provide.
"""
import json, argparse, io, os, tempfile, webbrowser, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Reuse the existing pipeline modules
import analyze_to_misp as engine
import generate_logs
from adapters.fusionsolar import FusionSolarAdapter

# --------------------------------------------------------------------------
# Adapter registry - add one line here to expose a new source in the UI
# Each entry maps: key -> (label, function(content_str) -> list[canonical dict])
# --------------------------------------------------------------------------
def _synthetic_passthrough(content):
    """Content is already canonical JSON Lines - just parse it."""
    out = []
    for line in content.splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def _fusionsolar(content):
    """Content is a FusionSolar Northbound JSON payload - translate it."""
    raw = json.loads(content)
    return list(FusionSolarAdapter().to_canonical(raw))


ADAPTERS = {
    "synthetic":  ("Synthetic / canonical logs (JSON Lines)", _synthetic_passthrough),
    "fusionsolar": ("Huawei FusionSolar (Northbound JSON)", _fusionsolar),
}

# In-memory state for the current session (local, single user)
STATE = {"findings": []}


# --------------------------------------------------------------------------
# Core operations
# --------------------------------------------------------------------------
def analyse(source, content):
    """Run the selected adapter + detection rules, return finding summaries."""
    if source not in ADAPTERS:
        raise ValueError(f"unknown source: {source}")
    logs = ADAPTERS[source][1](content)
    findings = []
    for rule in engine.RULES:
        findings += rule(logs)
    findings.sort(key=lambda f: f["t_start"])
    STATE["findings"] = findings
    return {
        "log_count": len(logs),
        "finding_count": len(findings),
        "findings": [
            {
                "id": i,
                "scenario": f["scenario"],
                "title": f["title"],
                "site": f["site"],
                "src_ip": f["src_ip"],
                "device_count": len(f["devices"]),
                "devices": f["devices"][:8],
                "t_start": f["t_start"],
                "t_end": f["t_end"],
                "grid_impact": f["grid_impact"],
                "cascading": f["cascading"],
                "safety": f["safety"],
                "severity": ("critical" if f["safety"] != "none" else
                             "high" if f["cascading"] in ("lv-feeder", "aggregator-fleet") else "medium"),
                "evidence_count": len(f["evidence"]),
            }
            for i, f in enumerate(findings)
        ],
    }


def make_synthetic_sample():
    """Generate a synthetic log file in-memory and return its text content."""
    tmp = os.path.join(tempfile.gettempdir(), "webapp_synth.jsonl")
    generate_logs.generate(hours=24, seed=42, out_path=tmp)
    return open(tmp, encoding="utf-8").read()


def stage(ids, url, key):
    """Build draft events for the selected finding ids and POST them to MISP."""
    results = []
    for i in ids:
        if i < 0 or i >= len(STATE["findings"]):
            continue
        f = STATE["findings"][i]
        event = engine.build_draft_event(f)
        try:
            eid, ac = engine.post_to_misp(event, url, key)
            results.append({"id": i, "ok": True, "event_id": eid,
                            "attributes": ac, "scenario": f["scenario"]})
        except Exception as ex:
            results.append({"id": i, "ok": False, "error": str(ex),
                            "scenario": f["scenario"]})
    return results


# --------------------------------------------------------------------------
# HTTP handler
# --------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json_body(self):
        n = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(n).decode("utf-8")) if n else {}

    def log_message(self, *a):
        pass  # keep the console quiet

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, PAGE, "text/html; charset=utf-8")
        elif self.path == "/adapters":
            self._send(200, json.dumps(
                [{"key": k, "label": v[0]} for k, v in ADAPTERS.items()]))
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        try:
            if self.path == "/analyze":
                b = self._json_body()
                content = b.get("content", "")
                if b.get("source") == "synthetic" and b.get("use_sample"):
                    content = make_synthetic_sample()
                self._send(200, json.dumps(analyse(b.get("source", "synthetic"), content)))
            elif self.path == "/stage":
                b = self._json_body()
                if not b.get("url") or not b.get("key"):
                    self._send(400, json.dumps({"error": "MISP url and key are required"}))
                    return
                res = stage(b.get("ids", []), b["url"], b["key"])
                self._send(200, json.dumps({"results": res}))
            else:
                self._send(404, json.dumps({"error": "not found"}))
        except Exception as ex:
            self._send(500, json.dumps({"error": str(ex)}))


# --------------------------------------------------------------------------
# Front-end (single page, no external assets)
# --------------------------------------------------------------------------
PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Smart-Energy TI Pipeline</title>
<style>
  :root{--bg:#f6fafd;--card:#fff;--ink:#111;--mut:#667085;--acc:#4f5bd9;--orange:#f59a1f;
        --ok:#16a34a;--warn:#d98a12;--crit:#e5483a;--line:#e6eaf0;--inset:#f3f7fb}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--ink);
       font:15px/1.5 Poppins,system-ui,Segoe UI,Roboto,Arial;
       background-image:radial-gradient(circle at 10% -5%,rgba(191,224,246,.6),transparent 40%)}
  header{padding:20px 28px;border-bottom:1px solid var(--line);
         background:#fff;display:flex;align-items:center;gap:14px;position:relative}
  header::before{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:linear-gradient(90deg,var(--orange),var(--acc))}
  .mark{width:22px;height:22px;border:2.5px solid #111;border-radius:2px;background:linear-gradient(#111 50%,#fff 50%)}
  .wm{font-weight:300;letter-spacing:.06em;font-size:20px}
  header h1{font-size:18px;margin:0}
  header .sub{color:var(--mut);font-size:13px}
  main{max-width:1000px;margin:0 auto;padding:24px 20px 80px}
  .panel{background:var(--card);border:1px solid var(--line);border-radius:20px;
         padding:18px 20px;margin-bottom:20px;box-shadow:0 10px 30px -18px rgba(17,24,39,.2)}
  .panel h2{font-size:14px;margin:0 0 14px;color:var(--mut);
            text-transform:uppercase;letter-spacing:.06em}
  label{display:block;font-size:13px;color:var(--mut);margin:10px 0 4px}
  select,input[type=text],input[type=password]{width:100%;padding:9px 11px;
    background:var(--inset);border:1px solid var(--line);border-radius:10px;
    color:var(--ink);font:inherit}
  .row{display:flex;gap:14px}.row>div{flex:1}
  .btn{display:inline-flex;align-items:center;gap:8px;cursor:pointer;
    background:var(--acc);color:#fff;border:0;border-radius:999px;
    padding:10px 16px;font:inherit;font-weight:600}
  .btn.ghost{background:transparent;border:1px solid var(--line);color:var(--ink)}
  .btn:disabled{opacity:.5;cursor:default}
  .drop{border:1.5px dashed var(--line);border-radius:10px;padding:22px;
    text-align:center;color:var(--mut);cursor:pointer}
  .drop.hot{border-color:var(--acc);color:var(--ink)}
  .muted{color:var(--mut);font-size:13px}
  .cards{display:flex;flex-direction:column;gap:12px}
  .fc{background:#fff;border:1px solid var(--line);border-left:4px solid var(--acc);
    border-radius:10px;padding:14px 16px}
  .fc.safety{border-left-color:var(--crit)}
  .fc .top{display:flex;align-items:flex-start;gap:12px}
  .fc .top input{margin-top:4px;transform:scale(1.2)}
  .fc h3{margin:0;font-size:15px}
  .fc .scn{color:var(--mut);font-size:12px;margin-top:2px}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
    gap:8px 18px;margin-top:12px;font-size:13px}
  .grid b{color:var(--mut);font-weight:500;display:block;font-size:11px;
    text-transform:uppercase;letter-spacing:.04em}
  .pill{display:inline-block;padding:2px 8px;border-radius:20px;font-size:11px;
    background:#eef2f7;color:var(--ink)}
  .pill.crit{background:#fdeceb;color:#b3301f}
  .sev{display:inline-block;margin-left:8px;padding:1px 10px;border-radius:999px;font-size:10.5px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;vertical-align:middle}
  .sev.critical{background:#fdeceb;color:#b3301f}.sev.high{background:#fff4de;color:#a86a00}.sev.medium{background:#eaf2ff;color:#2f55c4}
  .fc.sev-high{border-left-color:var(--orange)}
  .summary{display:flex;gap:26px;margin-bottom:8px}
  .summary .n{font-size:26px;font-weight:700}
  .summary .l{color:var(--mut);font-size:12px}
  .bar{display:flex;justify-content:space-between;align-items:center;
    margin:6px 0 14px}
  .res{font-size:13px;padding:8px 10px;border-radius:8px;margin-top:6px}
  .res.ok{background:#e9f8ef;border:1px solid #bfe6cc}
  .res.err{background:#fdeceb;border:1px solid #f3c6bc}
  .hide{display:none}
  a{color:var(--acc)}
</style></head><body>
<header><span class="mark"></span><span class="wm">PARITY</span><h1>Smart-Energy TI Pipeline</h1>
  <span class="sub">local &middot; logs &rarr; findings &rarr; MISP drafts</span></header>
<main>

  <div class="panel">
    <h2>1 &middot; Source &amp; logs</h2>
    <label>Source adapter</label>
    <select id="src"></select>
    <div id="drop" class="drop" style="margin-top:12px">
      Drop a log file here, or click to choose
      <input id="file" type="file" class="hide">
    </div>
    <div id="fileinfo" class="muted" style="margin-top:8px"></div>
    <div style="margin-top:12px;display:flex;gap:10px">
      <button id="analyzeBtn" class="btn" disabled>Analyse</button>
      <button id="sampleBtn" class="btn ghost">Use built-in synthetic sample</button>
    </div>
  </div>

  <div id="resultsPanel" class="panel hide">
    <h2>2 &middot; Findings</h2>
    <div class="summary">
      <div><div class="n" id="nLogs">0</div><div class="l">logs analysed</div></div>
      <div><div class="n" id="nFind">0</div><div class="l">findings</div></div>
    </div>
    <div class="bar">
      <label style="margin:0"><input type="checkbox" id="selAll"> select all</label>
      <span class="muted" id="selCount">0 selected</span>
    </div>
    <div id="cards" class="cards"></div>
  </div>

  <div id="stagePanel" class="panel hide">
    <h2>3 &middot; Stage selected into MISP (as drafts)</h2>
    <div class="row">
      <div><label>MISP URL</label>
        <input id="url" type="text" value="https://localhost"></div>
      <div><label>Auth key</label>
        <input id="key" type="password" placeholder="your MISP auth key"></div>
    </div>
    <p class="muted">Events are created unpublished, organisation-only, tagged
      workflow:todo="review". Approve them by clicking Publish inside MISP.</p>
    <button id="stageBtn" class="btn" disabled>Stage selected as drafts</button>
    <div id="stageOut"></div>
  </div>

</main>
<script>
let CONTENT="", FINDINGS=[], USE_SAMPLE=false;
const $=s=>document.querySelector(s);

fetch("/adapters").then(r=>r.json()).then(list=>{
  $("#src").innerHTML=list.map(a=>`<option value="${a.key}">${a.label}</option>`).join("");
});

const drop=$("#drop"), file=$("#file");
drop.onclick=()=>file.click();
["dragover","dragenter"].forEach(e=>drop.addEventListener(e,ev=>{ev.preventDefault();drop.classList.add("hot")}));
["dragleave","drop"].forEach(e=>drop.addEventListener(e,ev=>{ev.preventDefault();drop.classList.remove("hot")}));
drop.addEventListener("drop",ev=>{if(ev.dataTransfer.files[0])readFile(ev.dataTransfer.files[0])});
file.onchange=()=>{if(file.files[0])readFile(file.files[0])};
function readFile(f){
  const r=new FileReader();
  r.onload=()=>{CONTENT=r.result;USE_SAMPLE=false;
    $("#fileinfo").textContent=`Loaded: ${f.name} (${(f.size/1024).toFixed(1)} KB)`;
    $("#analyzeBtn").disabled=false;};
  r.readAsText(f);
}

$("#sampleBtn").onclick=()=>{USE_SAMPLE=true;CONTENT="";
  $("#src").value="synthetic";
  $("#fileinfo").textContent="Using built-in synthetic sample (24h, seed 42).";
  runAnalyze();};

$("#analyzeBtn").onclick=runAnalyze;
function runAnalyze(){
  $("#analyzeBtn").disabled=true;
  fetch("/analyze",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({source:$("#src").value,content:CONTENT,use_sample:USE_SAMPLE})})
  .then(r=>r.json()).then(render).catch(e=>alert("Error: "+e))
  .finally(()=>{$("#analyzeBtn").disabled=false;});
}

function render(d){
  if(d.error){alert("Error: "+d.error);return;}
  FINDINGS=d.findings;
  $("#nLogs").textContent=d.log_count;
  $("#nFind").textContent=d.finding_count;
  $("#resultsPanel").classList.remove("hide");
  $("#stagePanel").classList.toggle("hide",d.finding_count===0);
  $("#cards").innerHTML=d.findings.map(f=>{
    const safety=f.safety&&f.safety!=="none";
    return `<div class="fc ${safety?'safety':'sev-'+f.severity}">
      <div class="top">
        <input type="checkbox" class="pick" data-id="${f.id}">
        <div style="flex:1">
          <h3>${esc(f.title)}<span class="sev ${esc(f.severity)}">${esc(f.severity)}</span></h3>
          <div class="scn">${esc(f.scenario)}</div>
          <div class="grid">
            <div><b>Site</b>${esc(f.site)}</div>
            <div><b>Suspect IP</b>${esc(f.src_ip)}</div>
            <div><b>Devices</b>${f.device_count}</div>
            <div><b>Grid impact</b>${esc(f.grid_impact)}</div>
            <div><b>Cascading</b>${esc(f.cascading)}</div>
            <div><b>Evidence</b>${f.evidence_count} log lines</div>
            <div><b>Window</b>${f.t_start.slice(11,19)}&ndash;${f.t_end.slice(11,19)}</div>
            <div><b>Safety</b>${safety?'<span class="pill crit">'+esc(f.safety)+'</span>':'none'}</div>
          </div>
        </div>
      </div></div>`;}).join("");
  document.querySelectorAll(".pick").forEach(c=>c.onchange=updateSel);
  $("#selAll").checked=false; updateSel();
}
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}

$("#selAll").onchange=()=>{document.querySelectorAll(".pick").forEach(c=>c.checked=$("#selAll").checked);updateSel();};
function updateSel(){
  const n=document.querySelectorAll(".pick:checked").length;
  $("#selCount").textContent=n+" selected";
  $("#stageBtn").disabled=n===0;
}

$("#stageBtn").onclick=()=>{
  const ids=[...document.querySelectorAll(".pick:checked")].map(c=>+c.dataset.id);
  $("#stageBtn").disabled=true;$("#stageOut").innerHTML='<p class="muted">Staging…</p>';
  fetch("/stage",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({ids,url:$("#url").value,key:$("#key").value})})
  .then(r=>r.json()).then(d=>{
    if(d.error){$("#stageOut").innerHTML=`<div class="res err">${esc(d.error)}</div>`;return;}
    $("#stageOut").innerHTML=d.results.map(r=>r.ok
      ?`<div class="res ok">✓ Event ${r.event_id} (${r.attributes} attrs) — ${esc(r.scenario)}</div>`
      :`<div class="res err">✗ ${esc(r.scenario)}: ${esc(r.error)}</div>`).join("");
  }).catch(e=>{$("#stageOut").innerHTML=`<div class="res err">${esc(e)}</div>`;})
  .finally(()=>{$("#stageBtn").disabled=false;});
};
</script></body></html>"""


def main():
    ap = argparse.ArgumentParser(description="Local web UI for the TI pipeline")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()

    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    url = f"http://{a.host}:{a.port}"
    print(f"Smart-Energy TI Pipeline UI running at {url}")
    print("Press Ctrl+C to stop.")
    if not a.no_browser:
        threading.Thread(target=lambda: (time.sleep(0.6), webbrowser.open(url)),
                         daemon=True).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
