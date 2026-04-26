"""
NETGHOST — Web Dashboard
Flask-based interface for PCAP analysis.
"""

import os
import json
import time
from flask import Flask, request, jsonify, render_template_string, send_from_directory
from werkzeug.utils import secure_filename

app = Flask(__name__)

UPLOAD_DIR = os.path.join(os.path.dirname(__file__), "uploads")
REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

analyses: dict[str, dict] = {}

DASHBOARD = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <title>NETGHOST | Network Forensics</title>
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;700&display=swap" rel="stylesheet">
  <style>
    :root{--bg:#0a0a0f;--bg2:#111118;--card:#16161e;--border:#1e1e2e;--cyan:#06b6d4;--green:#22c55e;--red:#ef4444;--yellow:#eab308;--orange:#f97316;--text:#e4e4e7;--dim:#71717a}
    *{margin:0;padding:0;box-sizing:border-box}
    body{font-family:'JetBrains Mono',monospace;background:var(--bg);color:var(--text);min-height:100vh}
    .header{background:var(--bg2);border-bottom:1px solid var(--border);padding:16px 24px;display:flex;align-items:center;justify-content:space-between}
    .header h1{font-size:18px;color:var(--cyan);letter-spacing:2px}
    .container{max-width:1200px;margin:0 auto;padding:20px}
    .upload{background:var(--card);border:2px dashed var(--border);border-radius:8px;padding:30px;text-align:center;margin-bottom:20px;cursor:pointer;transition:border-color .2s}
    .upload:hover{border-color:var(--cyan)}
    .upload input{display:none}
    .btn{font-family:'JetBrains Mono',monospace;font-size:12px;padding:8px 16px;border-radius:6px;background:var(--cyan);color:var(--bg);border:none;cursor:pointer;font-weight:bold}
    .btn:hover{opacity:.85}
    .btn-outline{background:transparent;border:1px solid var(--border);color:var(--text)}
    .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:20px}
    .stat{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:16px;text-align:center}
    .stat .v{font-size:24px;font-weight:bold;color:var(--cyan)}
    .stat .l{font-size:10px;color:var(--dim);text-transform:uppercase;letter-spacing:1px;margin-top:4px}
    .panel{background:var(--card);border:1px solid var(--border);border-radius:8px;overflow:hidden;margin-bottom:16px}
    .panel-h{background:var(--bg2);padding:12px 16px;border-bottom:1px solid var(--border);font-size:13px;color:var(--cyan);letter-spacing:1px}
    .panel-b{padding:12px;max-height:400px;overflow-y:auto}
    .anomaly{padding:10px 12px;border-bottom:1px solid var(--border);font-size:12px}
    .anomaly:last-child{border-bottom:none}
    .sev{padding:2px 8px;border-radius:4px;font-size:10px;font-weight:bold}
    .sev-CRITICAL{background:rgba(239,68,68,.15);color:var(--red)}
    .sev-HIGH{background:rgba(249,115,22,.15);color:var(--orange)}
    .sev-MEDIUM{background:rgba(234,179,8,.15);color:var(--yellow)}
    .sev-LOW{background:rgba(34,197,94,.15);color:var(--green)}
    .timeline-item{display:flex;gap:12px;padding:6px 12px;border-bottom:1px solid rgba(30,30,46,.5);font-size:11px}
    .timeline-item .t{color:var(--dim);min-width:100px}
    .timeline-item .type{color:var(--cyan);min-width:70px}
    .pkt-row{display:flex;gap:8px;padding:4px 12px;border-bottom:1px solid rgba(30,30,46,.5);font-size:11px}
    .pkt-row .proto{color:var(--cyan);min-width:50px}
    table{width:100%;border-collapse:collapse;font-size:11px}
    th{text-align:left;color:var(--dim);padding:6px 8px;border-bottom:1px solid var(--border)}
    td{padding:6px 8px;border-bottom:1px solid rgba(30,30,46,.3)}
    ::-webkit-scrollbar{width:6px}::-webkit-scrollbar-track{background:var(--bg)}::-webkit-scrollbar-thumb{background:var(--border);border-radius:3px}
  </style>
</head>
<body>
  <div class="header">
    <h1>NETGHOST</h1>
    <span style="color:var(--dim);font-size:12px">Network Forensics Analyzer — Educational</span>
  </div>
  <div class="container">
    <div class="upload" onclick="document.getElementById('pcap-file').click()">
      <input type="file" id="pcap-file" accept=".pcap,.pcapng,.cap" onchange="uploadPcap(this)">
      <div style="color:var(--dim);margin-bottom:8px">Drop a PCAP file or click to upload</div>
      <button class="btn" onclick="event.stopPropagation()">Upload PCAP</button>
      <span style="margin:0 8px;color:var(--dim)">or</span>
      <button class="btn btn-outline" onclick="event.stopPropagation();runDemo()">Run Demo Analysis</button>
    </div>

    <div id="results" style="display:none">
      <div class="grid" id="stats-grid"></div>

      <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px">
        <div class="panel">
          <div class="panel-h">ANOMALIES DETECTED</div>
          <div class="panel-b" id="anomalies"></div>
        </div>
        <div class="panel">
          <div class="panel-h">PROTOCOL DISTRIBUTION</div>
          <div class="panel-b" id="protocols"></div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-h">EVENT TIMELINE</div>
        <div class="panel-b" id="timeline" style="max-height:300px"></div>
      </div>

      <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px">
        <div class="panel">
          <div class="panel-h">TOP TALKERS (Source)</div>
          <div class="panel-b" id="top-src"></div>
        </div>
        <div class="panel">
          <div class="panel-h">TOP DESTINATIONS</div>
          <div class="panel-b" id="top-dst"></div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-h">PACKET SAMPLE</div>
        <div class="panel-b" id="packets" style="max-height:300px"></div>
      </div>
    </div>
  </div>

  <script>
    async function uploadPcap(input) {
      if (!input.files.length) return;
      const form = new FormData();
      form.append('file', input.files[0]);
      const res = await fetch('/api/analyze', {method:'POST', body: form});
      const data = await res.json();
      renderResults(data);
    }

    async function runDemo() {
      const res = await fetch('/api/demo', {method:'POST'});
      const data = await res.json();
      renderResults(data);
    }

    function renderResults(data) {
      document.getElementById('results').style.display = 'block';
      const s = data.stats || {};

      // Stats
      document.getElementById('stats-grid').innerHTML = [
        {v:data.total_packets,l:'Packets'},
        {v:s.total_bytes_human||'0 B',l:'Total Size'},
        {v:s.duration_seconds||0,l:'Duration (s)'},
        {v:s.avg_bandwidth_human||'0 bps',l:'Avg Bandwidth'},
        {v:data.anomaly_count||0,l:'Anomalies',c:data.anomaly_count>0?'var(--red)':'var(--green)'},
        {v:s.unique_src_ips||0,l:'Unique Sources'},
      ].map(x=>`<div class="stat"><div class="v" style="color:${x.c||'var(--cyan)'}">${x.v}</div><div class="l">${x.l}</div></div>`).join('');

      // Anomalies
      const anomalies = data.anomalies || [];
      document.getElementById('anomalies').innerHTML = anomalies.length ?
        anomalies.map(a=>`<div class="anomaly"><span class="sev sev-${a.severity}">${a.severity}</span> <strong>${a.type}</strong><br><span style="color:var(--dim)">${a.detail}</span><br><em style="color:var(--dim);font-size:10px">${a.recommendation||''}</em></div>`).join('') :
        '<div style="color:var(--green);text-align:center;padding:20px">No anomalies detected</div>';

      // Protocols
      const protos = s.protocols || {};
      document.getElementById('protocols').innerHTML = '<table><tr><th>Protocol</th><th>Count</th><th>Bar</th></tr>' +
        Object.entries(protos).sort((a,b)=>b[1]-a[1]).map(([k,v])=>{
          const max = Math.max(...Object.values(protos));
          const pct = (v/max*100);
          return `<tr><td style="color:var(--cyan)">${k}</td><td>${v}</td><td><div style="background:rgba(6,182,212,.2);height:12px;width:${pct}%;border-radius:2px"></div></td></tr>`;
        }).join('') + '</table>';

      // Timeline
      const tl = data.timeline || [];
      document.getElementById('timeline').innerHTML = tl.slice(0,100).map(e =>
        `<div class="timeline-item"><span class="t">${e.time}</span><span class="type">${e.type}</span><span>${e.src||''} → ${e.dst||''}</span><span style="color:var(--dim)">${e.info||''}</span></div>`
      ).join('');

      // Top talkers
      const src = s.top_src_ips || {};
      document.getElementById('top-src').innerHTML = '<table><tr><th>IP</th><th>Packets</th></tr>' +
        Object.entries(src).map(([k,v])=>`<tr><td style="color:var(--cyan)">${k}</td><td>${v}</td></tr>`).join('') + '</table>';

      const dst = s.top_dst_ips || {};
      document.getElementById('top-dst').innerHTML = '<table><tr><th>IP</th><th>Packets</th></tr>' +
        Object.entries(dst).map(([k,v])=>`<tr><td style="color:var(--cyan)">${k}</td><td>${v}</td></tr>`).join('') + '</table>';

      // Packets
      const pkts = data.packets_sample || [];
      document.getElementById('packets').innerHTML = '<table><tr><th>Time</th><th>Protocol</th><th>Source</th><th>Destination</th><th>Info</th></tr>' +
        pkts.slice(0,80).map(p=>`<tr><td style="color:var(--dim)">${new Date(p.timestamp*1000).toLocaleTimeString()}</td><td class="proto" style="color:var(--cyan)">${p.protocol}</td><td>${p.src_ip}${p.src_port?':'+p.src_port:''}</td><td>${p.dst_ip}${p.dst_port?':'+p.dst_port:''}</td><td style="color:var(--dim)">${p.info||''}</td></tr>`).join('') + '</table>';
    }
  </script>
</body>
</html>"""


@app.route("/")
def dashboard():
    return render_template_string(DASHBOARD)


@app.route("/api/analyze", methods=["POST"])
def analyze():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    f = request.files["file"]
    filename = secure_filename(f.filename or "capture.pcap")
    filepath = os.path.join(UPLOAD_DIR, filename)
    f.save(filepath)

    from analyzer.engine import analyze_pcap
    result = analyze_pcap(filepath)
    analyses[result["analysis_id"]] = result
    return jsonify(result)


@app.route("/api/demo", methods=["POST"])
def demo():
    from analyzer.engine import analyze_live_sample
    result = analyze_live_sample()
    analyses[result["analysis_id"]] = result
    return jsonify(result)


@app.route("/api/analyses")
def list_analyses():
    return jsonify(list(analyses.values()))


if __name__ == "__main__":
    print("""
    ╔══════════════════════════════════════════════╗
    ║   NETGHOST | Network Forensics Analyzer       ║
    ║   Educational Demo                            ║
    ║   Dashboard: http://localhost:9090             ║
    ╚══════════════════════════════════════════════╝
    """)
    app.run(host="127.0.0.1", port=9090, debug=False)
