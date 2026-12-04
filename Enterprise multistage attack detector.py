"""Live threat monitor. Stdlib only. Python 3.8+.

Sources (combine freely):
  --tail FILE        follow a log file (lines in the same format as before)
  --udp PORT         receive one log line per UDP datagram (e.g. forwarded from rsyslog/SIEM)
  POST /ingest       send lines in the request body (header X-Token if --token is set)
  (default)          built-in demo: replays sample attack logs, then benign live traffic
  --no-demo          disable the demo (use with POST /ingest only)
Detection is detection.py, unchanged: analyse_activity / multistage_attack.
"""
import sys, os

# Do not let files named after standard-library modules in the script directory
# shadow modules such as socket.py.
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path[:] = [
    p for p in sys.path
    if os.path.abspath(p or os.getcwd()) != SCRIPT_DIR
]

# Ensure the standard-library socket module wins when this directory contains
# a local file with the same name.
if "socket" not in sys.modules:
    import importlib.util, sysconfig
    stdlib_socket = os.path.join(sysconfig.get_path("stdlib"), "socket.py")
    if os.path.isfile(stdlib_socket):
        spec = importlib.util.spec_from_file_location("socket", stdlib_socket)
        if spec and spec.loader:
            socket_module = importlib.util.module_from_spec(spec)
            sys.modules["socket"] = socket_module
            spec.loader.exec_module(socket_module)

import argparse, collections, contextlib, io, json, queue, socketserver, threading, time
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
# ===== DETECTION LOGIC (unchanged) =====
sensitive_files = ["payroll.csv","employee_data.xlsx","customer_data.csv","salary.xlsx"]
def analyse_activity(logs):
    user_activity={}
    for line in logs:
        parts=line.split()
        if len(parts) < 5:
            raise ValueError("log line has fewer than 5 fields")
        time, user, ip, event, status = parts[:5]
        if event not in {"LOGIN", "PRIVILEGE", "NETWORK", "FILE", "USB", "TRANSFER"}:
            raise ValueError("unknown event type")
        if len(time.split(":")) != 2:
            raise ValueError("time must use HH:MM format")
        hour, minute = time.split(":")
        if not (hour.isdigit() and minute.isdigit() and 0 <= int(hour) <= 23 and 0 <= int(minute) <= 59):
            raise ValueError("invalid time")
        if user not in user_activity:
            user_activity[user]={"failed_logins":0,"successful_logins":0,"source_ips":set(),"admin_privileges":0,"successful_connections":0,"sensitive_downloads":0,"file_accessed":set(),"usb_copy":0,"usb_data":0,"sensitive_transfers":0,"total_externaltransfers":0,"login_time":[],"download_time":[],"transfer_time":[]}
        user_activity[user]["source_ips"].add(ip)
        if event=="LOGIN":
            if status=="FAILED":
                user_activity[user]["failed_logins"]+=1
            elif status=="SUCCESS":
                user_activity[user]["successful_logins"]+=1
                user_activity[user]["login_time"].append(time)
        elif event=="PRIVILEGE":
            user_level=status
            if user_level=="ADMIN":
                user_activity[user]["admin_privileges"]+=1
        elif event=="NETWORK":
            network_connection=status
            if network_connection=="SUCCESS":
                user_activity[user]["successful_connections"]+=1
        elif event=="FILE":
            if len(parts) < 6:
                raise ValueError("FILE log line is incomplete")
            file,status_action=parts[4],parts[5]
            action=status_action
            if file in sensitive_files and action=="DOWNLOAD":
                user_activity[user]["file_accessed"].add(file)
                user_activity[user]["download_time"].append(time)
                user_activity[user]["sensitive_downloads"]+=1
        elif event=="USB":
            if len(parts) < 7:
                raise ValueError("USB log line is incomplete")
            usb_file=parts[4]
            usb_activity=parts[5]
            usb_size=parts[6]
            total_size=int(usb_size.replace("MB",""))
            if usb_file in sensitive_files and usb_activity=="COPY":
                user_activity[user]["usb_copy"]+=1
                user_activity[user]["usb_data"]+=total_size
        elif event=="TRANSFER":
            if len(parts) < 7:
                raise ValueError("TRANSFER log line is incomplete")
            transfile=parts[4]
            transsize=parts[5]
            location=parts[6]
            total_transsize=int(transsize.replace("MB",""))
            if transfile in sensitive_files and location=="EXTERNAL":
                user_activity[user]["sensitive_transfers"]+=1
                user_activity[user]["transfer_time"].append(time)
                user_activity[user]["total_externaltransfers"]+=total_transsize
    return user_activity
def multistage_attack(logs):
    result=analyse_activity(logs)
    for user,count in result.items():
        unique_ips=len(count["source_ips"])
        unique_sensitivefiles=len(count["file_accessed"])
        login_timee=count["login_time"]
        download_count=0
        transfer_count=0
        for login in login_timee:
            loghr=int(login.split(":")[0])
            logmin=int(login.split(":")[1])
            total_log=loghr*60 + logmin
            download_timee=count["download_time"]
            for download in download_timee:
                dwnldhr=int(download.split(":")[0])
                dwnldmin=int(download.split(":")[1])
                total_dwnld=dwnldhr*60 + dwnldmin
                dwnld_diff=total_dwnld-total_log
                if 0<=dwnld_diff<=30:
                    download_count+=1
            transfer_timee=count["transfer_time"]
            for transfer in transfer_timee:
                transhr=int(transfer.split(":")[0])
                transmin=int(transfer.split(":")[1])
                total_transfer=transhr*60 + transmin
                trans_diff=total_transfer-total_log
                if 0<=trans_diff<=30:
                    transfer_count+=1
        if count["failed_logins"]>=2 and count["successful_logins"]>=1 and unique_ips>=3 and count["admin_privileges"]>=1 and count["successful_connections"]>=1 and count["sensitive_downloads"]>=3 and unique_sensitivefiles>=3 and count["usb_copy"]>=2 and count["usb_data"]>=60 and count["sensitive_transfers"]>=3 and count["total_externaltransfers"]>=100 and download_count>=2 and transfer_count>=2:
            print("ALERT!!!",user,"-","Enterprise level attack detected")
# ===== END DETECTION LOGIC =====
SAMPLE = r'''09:00 mahadev 192.168.1.10 LOGIN FAILED
09:03 mahadev 192.168.1.10 LOGIN FAILED
09:05 mahadev 192.168.1.20 LOGIN SUCCESS
09:08 mahadev 192.168.1.20 PRIVILEGE ADMIN
09:10 mahadev 192.168.1.20 FILE payroll.csv DOWNLOAD
09:12 mahadev 192.168.1.20 FILE employee_data.xlsx DOWNLOAD
09:15 mahadev 192.168.1.20 USB payroll.csv COPY 30MB
09:18 mahadev 192.168.1.20 USB employee_data.xlsx COPY 35MB
09:22 mahadev 192.168.1.20 TRANSFER payroll.csv 40MB EXTERNAL
09:25 mahadev 192.168.1.20 TRANSFER employee_data.xlsx 35MB EXTERNAL
09:28 mahadev 192.168.1.30 NETWORK SUCCESS
09:32 mahadev 192.168.1.30 FILE salary.xlsx DOWNLOAD
09:35 mahadev 192.168.1.30 TRANSFER salary.xlsx 30MB EXTERNAL
09:00 john 192.168.1.40 LOGIN SUCCESS
09:05 john 192.168.1.40 FILE report.pdf DOWNLOAD
09:10 john 192.168.1.40 USB report.pdf COPY 15MB
09:15 john 192.168.1.40 TRANSFER report.pdf 15MB EXTERNAL
09:00 alex 192.168.1.50 LOGIN FAILED
09:03 alex 192.168.1.50 LOGIN FAILED
09:06 alex 192.168.1.60 LOGIN SUCCESS
09:08 alex 192.168.1.60 PRIVILEGE ADMIN
09:10 alex 192.168.1.60 FILE customer_data.csv DOWNLOAD
09:15 alex 192.168.1.60 USB customer_data.csv COPY 60MB
09:20 alex 192.168.1.60 TRANSFER customer_data.csv 70MB INTERNAL
09:00 david 192.168.1.70 LOGIN FAILED
09:03 david 192.168.1.70 LOGIN FAILED
09:06 david 192.168.1.80 LOGIN SUCCESS
09:08 david 192.168.1.80 PRIVILEGE ADMIN
09:10 david 192.168.1.80 FILE salary.xlsx DOWNLOAD
09:12 david 192.168.1.80 FILE customer_data.csv DOWNLOAD
09:15 david 192.168.1.80 USB salary.xlsx COPY 35MB
09:18 david 192.168.1.80 USB customer_data.csv COPY 30MB
09:22 david 192.168.1.80 TRANSFER salary.xlsx 40MB EXTERNAL
09:25 david 192.168.1.80 TRANSFER customer_data.csv 35MB EXTERNAL
09:30 david 192.168.1.90 NETWORK SUCCESS
09:00 michael 192.168.1.100 LOGIN FAILED
09:03 michael 192.168.1.100 LOGIN FAILED
09:06 michael 192.168.1.110 LOGIN SUCCESS
09:08 michael 192.168.1.110 PRIVILEGE ADMIN
09:10 michael 192.168.1.110 FILE payroll.csv DOWNLOAD
09:12 michael 192.168.1.110 FILE salary.xlsx DOWNLOAD
09:15 michael 192.168.1.110 USB payroll.csv COPY 30MB
09:18 michael 192.168.1.110 USB salary.xlsx COPY 30MB
09:22 michael 192.168.1.110 TRANSFER payroll.csv 35MB EXTERNAL
09:25 michael 192.168.1.110 TRANSFER salary.xlsx 35MB EXTERNAL
09:30 michael 192.168.1.120 NETWORK SUCCESS
09:35 michael 192.168.1.120 FILE customer_data.csv DOWNLOAD
09:40 michael 192.168.1.120 TRANSFER customer_data.csv 40MB EXTERNAL
'''
DASHBOARD = r'''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Threat Monitor</title>
<style>
:root{--bg:#0b1020;--card:#121a31;--line:#22305a;--tx:#dbe4ff;--mut:#7d8bb5;--ok:#2ee59d;--warn:#ffb020;--bad:#ff4d6d;--acc:#4da3ff}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(1200px 600px at 20% -10%,#16224a,var(--bg));color:var(--tx);font:14px/1.4 system-ui,sans-serif;min-height:100vh}
header{display:flex;align-items:center;justify-content:space-between;padding:16px 24px;border-bottom:1px solid var(--line)}
h1{font-size:18px;margin:0;letter-spacing:.5px}
.live{display:flex;align-items:center;gap:8px;color:var(--mut)}
.dot{width:10px;height:10px;border-radius:50%;background:var(--ok);animation:pulse 1.6s infinite}
.off .dot{background:var(--bad);animation:none}
@keyframes pulse{0%{box-shadow:0 0 0 0 #2ee59d99}100%{box-shadow:0 0 0 12px #2ee59d00}}
main{padding:20px 24px;display:grid;gap:16px;grid-template-columns:1fr 360px}
@media(max-width:900px){main{grid-template-columns:1fr}}
.tiles{grid-column:1/-1;display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
.tile,.card,.feed{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px}
.tile b{display:block;font-size:28px;margin-top:4px;font-variant-numeric:tabular-nums}
.tile.bad b{color:var(--bad)}
canvas{width:100%;height:50px;display:block;margin-top:6px}
#banner{grid-column:1/-1;display:none;padding:14px 18px;border-radius:12px;background:#3a0f1b;border:1px solid var(--bad);color:#ffd6de;font-weight:600;animation:flash 1s infinite alternate}
@keyframes flash{to{background:#5a1226;box-shadow:0 0 24px #ff4d6d66}}
#users{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:12px;align-content:start}
.card{transition:border-color .4s,box-shadow .4s;animation:in .5s}
@keyframes in{from{opacity:0;transform:translateY(10px)}}
.card.alert{border-color:var(--bad);box-shadow:0 0 22px #ff4d6d44}
.card .top{display:flex;justify-content:space-between;align-items:center}
.tag{font-size:11px;padding:2px 8px;border-radius:99px;background:#16365a;color:var(--acc)}
.alert .tag{background:var(--bad);color:#fff;animation:flash 1s infinite alternate}
.bar{height:6px;border-radius:9px;background:#1b2750;margin:10px 0;overflow:hidden}
.bar i{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--ok),var(--warn),var(--bad));transition:width .8s cubic-bezier(.2,.8,.2,1)}
.m{display:grid;grid-template-columns:repeat(4,1fr);gap:4px;color:var(--mut);font-size:11px}.m b{display:block;color:var(--tx);font-size:15px}
.chips{display:flex;flex-wrap:wrap;gap:4px;margin-top:10px}
.chip{font-size:10px;padding:2px 6px;border-radius:6px;background:#1b2750;color:var(--mut);transition:all .4s}
.chip.on{background:#3b2a0a;color:var(--warn)}.alert .chip.on{background:#4a1424;color:#ff8fa5}
.feed{max-height:70vh;overflow:hidden}.feed h3{margin:0 0 8px;font-size:13px;color:var(--mut)}
.flt{display:flex;gap:6px;margin-bottom:8px}.flt button{background:#1b2750;color:var(--mut);border:0;border-radius:6px;padding:3px 10px;cursor:pointer;font-size:11px}.flt button.on{background:var(--acc);color:#04122b}
.row{font:12px ui-monospace,monospace;padding:4px 6px;border-left:3px solid var(--line);margin-bottom:3px;animation:slide .4s;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.row.w{border-color:var(--warn)}.row.x{border-color:var(--bad);color:#ffb3c1}
@keyframes slide{from{opacity:0;transform:translateX(16px)}}
</style></head><body>
<header><h1>🛡 ENTERPRISE THREAT MONITOR</h1><div class="live" id="live"><span class="dot"></span><span id="st">connecting…</span></div></header>
<main>
<div id="banner"></div>
<div class="tiles">
<div class="tile">Events processed<b id="t1">0</b></div>
<div class="tile">Users tracked<b id="t2">0</b></div>
<div class="tile bad">Active alerts<b id="t3">0</b></div>
<div class="tile">Events / sec<canvas id="spark" width="300" height="50"></canvas></div>
</div>
<div class="tiles" id="types"></div>
<div id="users"></div>
<div class="feed"><h3>LIVE EVENT STREAM</h3><div class="flt"><button class="on" data-f="ALL">ALL</button><button data-f="RISKY">RISKY ONLY</button></div><div id="feed"></div></div>
</main>
<script>
const $=id=>document.getElementById(id);
const cards={},counters={};
function count(el,to){const from=+el.dataset.v||0;el.dataset.v=to;const t0=performance.now();
 (function f(t){const p=Math.min(1,(t-t0)/600);el.textContent=Math.round(from+(to-from)*p).toLocaleString();if(p<1)requestAnimationFrame(f)})(t0)}
let flt='ALL',last=0,rate=Array(60).fill(0),tick=0;
setInterval(()=>{rate.push(tick);rate.shift();tick=0;draw()},1000);
function draw(){const c=$('spark'),x=c.getContext('2d');x.clearRect(0,0,300,50);const m=Math.max(1,...rate);
 x.strokeStyle='#4da3ff';x.lineWidth=2;x.beginPath();rate.forEach((v,i)=>{const px=i*5,py=48-v/m*44;i?x.lineTo(px,py):x.moveTo(px,py)});x.stroke();
 x.lineTo(295,50);x.lineTo(0,50);x.fillStyle='#4da3ff22';x.fill()}
document.querySelectorAll('.flt button').forEach(b=>b.onclick=()=>{flt=b.dataset.f;document.querySelectorAll('.flt button').forEach(x=>x.classList.toggle('on',x===b))});
const TY=['LOGIN','PRIVILEGE','NETWORK','FILE','USB','TRANSFER'];
function render(d){
 if(!$('types').children.length)$('types').innerHTML=TY.map(t=>`<div class=tile>${t}<b id=ty_${t}>0</b></div>`).join('');
 TY.forEach(t=>count($('ty_'+t),d.types[t]||0));
 if(d.total>last)tick+=d.total-last;last=d.total;
 count($('t1'),d.total);count($('t2'),Object.keys(d.users).length);count($('t3'),d.alerts.length);
 const b=$('banner');
 if(d.alerts.length){b.style.display='block';b.textContent='🚨 ALERT — Enterprise level attack detected: '+d.alerts.map(a=>a.user+' (at '+a.at+')').join(', ')}else b.style.display='none';
 for(const [u,s] of Object.entries(d.users)){
  let c=cards[u];
  if(!c){c=cards[u]=document.createElement('div');c.className='card';
   c.innerHTML=`<div class=top><b>${u}</b><span class=tag></span></div><div class=bar><i></i></div>
   <div class=m><span>FAILED<b data-k=failed></b></span><span>IPs<b data-k=ips></b></span><span>USB MB<b data-k=usb_mb></b></span><span>EXT MB<b data-k=ext_mb></b></span></div><div class=chips></div>`;
   $('users').appendChild(c)}
  const n=s.ind.filter(i=>i[1]).length;
  c.classList.toggle('alert',s.alert);
  c.querySelector('.tag').textContent=s.alert?'THREAT':n>=6?'SUSPICIOUS':n>=3?'WATCH':'NORMAL';
  c.querySelector('.bar i').style.width=(n/11*100)+'%';
  c.querySelectorAll('[data-k]').forEach(e=>{if(e.textContent!=s[e.dataset.k])e.textContent=s[e.dataset.k]});
  c.querySelector('.chips').innerHTML=s.ind.map(i=>`<span class="chip ${i[1]?'on':''}">${i[0]}</span>`).join('')}
 const f=$('feed');f.innerHTML=d.feed.slice().reverse().filter(l=>flt=='ALL'||/EXTERNAL|ADMIN|USB|DOWNLOAD|FAILED/.test(l)).slice(0,28).map(l=>{
  const cls=/EXTERNAL|PRIVILEGE ADMIN/.test(l)?'x':/USB|DOWNLOAD|FAILED/.test(l)?'w':'';
  return `<div class="row ${cls}">${l.replace(/</g,'&lt;')}</div>`}).join('')}
function connect(){const es=new EventSource('/events');
 es.onopen=()=>{$('live').classList.remove('off');$('st').textContent='LIVE'};
 es.onmessage=e=>render(JSON.parse(e.data));
 es.onerror=()=>{$('live').classList.add('off');$('st').textContent='reconnecting…'}}
connect();
</script></body></html>
'''


BUF = collections.deque(maxlen=200000)      # rolling window of raw log lines
FEED = collections.deque(maxlen=40)
LOCK = threading.Lock()
CLIENTS = []
CLIENT_LOCK = threading.Lock()
ALERTED = {}                                # user -> first detection time
TOKEN = None
HERE = os.path.dirname(os.path.abspath(__file__))

def snapshot(new_alerts=()):
    logs = list(BUF)
    stats = analyse_activity(logs)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        multistage_attack(logs)
    alerts = [l.split()[1] for l in out.getvalue().splitlines() if l.startswith("ALERT!!!")]
    users = {}
    for u, s in stats.items():
        ind = [("Failed logins ≥2", s["failed_logins"] >= 2), ("Login success", s["successful_logins"] >= 1),
               ("3+ source IPs", len(s["source_ips"]) >= 3), ("Admin privilege", s["admin_privileges"] >= 1),
               ("Network success", s["successful_connections"] >= 1), ("3+ sensitive downloads", s["sensitive_downloads"] >= 3),
               ("3+ distinct files", len(s["file_accessed"]) >= 3), ("2+ USB copies", s["usb_copy"] >= 2),
               ("USB ≥60MB", s["usb_data"] >= 60), ("3+ external transfers", s["sensitive_transfers"] >= 3),
               ("External ≥100MB", s["total_externaltransfers"] >= 100)]
        users[u] = {"failed": s["failed_logins"], "ips": len(s["source_ips"]), "downloads": s["sensitive_downloads"],
                    "usb_mb": s["usb_data"], "ext_mb": s["total_externaltransfers"], "ind": ind,
                    "alert": u in alerts}
    event_types = collections.Counter(
        parts[3] for l in logs
        if len(parts := l.split()) >= 4
    )
    return {"total": len(logs), "users": users, "alerts": [{"user": u, "at": ALERTED.get(u, "")} for u in alerts],
            "new": list(new_alerts), "types": dict(event_types), "feed": list(FEED)}

def ingest(lines):
    good = []
    for l in lines:
        l = l.strip()
        if not l:
            continue
        try:
            analyse_activity([l])           # reject malformed lines without touching the logic
            good.append(l)
        except Exception:
            pass
    if not good:
        return 0
    with LOCK:
        BUF.extend(good)
        FEED.extend(good)
        before = set(ALERTED)
        snap = snapshot()
        new = [a["user"] for a in snap["alerts"] if a["user"] not in before]
        for u in new:
            ALERTED[u] = time.strftime("%H:%M:%S")
        snap = snapshot(new)
        data = json.dumps(snap)
    with CLIENT_LOCK:
        clients = list(CLIENTS)
    for q in clients:
        q.put(data)
    return len(good)

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            q = queue.Queue()
            with CLIENT_LOCK:
                CLIENTS.append(q)
            try:
                with LOCK:
                    q.put(json.dumps(snapshot()))
                while True:
                    try: msg = q.get(timeout=15); self.wfile.write(f"data: {msg}\n\n".encode())
                    except queue.Empty: self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
            except Exception:
                pass
            finally:
                with CLIENT_LOCK:
                    if q in CLIENTS:
                        CLIENTS.remove(q)
        else:
            body = DASHBOARD.encode()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        if self.path != "/ingest" or (TOKEN and self.headers.get("X-Token") != TOKEN):
            self.send_response(403); self.end_headers(); return
        n = ingest(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="ignore").splitlines())
        self.send_response(200); self.end_headers(); self.wfile.write(str(n).encode())

def tail(path, from_start):
    with open(path) as f:
        if not from_start: f.seek(0, 2)
        while True:
            line = f.readline()
            if line: ingest([line])
            else: time.sleep(0.3)

def demo(delay):
    import random
    for l in SAMPLE.splitlines():
        ingest([l]); time.sleep(delay)
    users = ["john", "priya", "sam", "lee"]
    while True:                              # keep the stream alive with benign traffic
        u = random.choice(users)
        ev = random.choice(["LOGIN SUCCESS", "FILE report.pdf DOWNLOAD", "NETWORK SUCCESS", "LOGIN FAILED"])
        ingest([f"{time.strftime('%H:%M')} {u} 192.168.2.{10+users.index(u)} {ev}"])
        time.sleep(random.uniform(0.8, 2.2))

class UDP(socketserver.BaseRequestHandler):
    def handle(self): ingest(self.request[0].decode(errors="ignore").splitlines())

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--tail"); ap.add_argument("--from-start", action="store_true")
    ap.add_argument("--udp", type=int); ap.add_argument("--token")
    ap.add_argument("--no-demo", action="store_true"); ap.add_argument("--delay", type=float, default=0.6)
    a = ap.parse_args(); TOKEN = a.token
    if a.tail: threading.Thread(target=tail, args=(a.tail, a.from_start), daemon=True).start()
    if a.udp: threading.Thread(target=socketserver.ThreadingUDPServer((a.host, a.udp), UDP).serve_forever, daemon=True).start()
    if not (a.no_demo or a.tail or a.udp): threading.Thread(target=demo, args=(a.delay,), daemon=True).start()
    server = ThreadingHTTPServer((a.host, a.port), H)
    host, port = server.server_address[:2]
    print(f"Dashboard: http://{host}:{port}")
    server.serve_forever()