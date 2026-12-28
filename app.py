"""
SQLi Guard - SQL Injection Detection & Prevention System (Flask + SQLite)
Run:  pip install -r requirements.txt  ->  python app.py  ->  http://127.0.0.1:5000
Panel login: admin / Admin@123      Lab users: admin/admin123, ali/ali123
"""
import csv, hashlib, io, re, secrets, sqlite3, time
import os
from collections import Counter
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path
from urllib.parse import unquote_plus
from flask import Flask, request, jsonify, session, redirect, Response
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.getenv("SQLI_GUARD_SECRET", secrets.token_hex(32))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("SQLI_GUARD_HTTPS", "").lower() in ("1", "true", "yes"),
)
DB = str(Path(os.getenv("SQLI_GUARD_DB", Path(__file__).with_name("sqli_guard.db"))))
BLOCK_LIMIT, THRESHOLD = int(os.getenv("SQLI_GUARD_BLOCK_LIMIT", "5")), 50
MAX_SCAN_CHARS = 4096
USER_RE = re.compile(r"^[A-Za-z0-9_.@-]{3,32}$")


# ---------------- Database ----------------
def q(sql, args=(), one=False, commit=False):
    con = sqlite3.connect(DB); con.row_factory = sqlite3.Row
    cur = con.execute(sql, args)
    rows = cur.fetchone() if one else cur.fetchall()
    if commit: con.commit()
    con.close(); return rows


def now(): return time.strftime("%Y-%m-%d %H:%M:%S")
def sha(p): return hashlib.sha256(p.encode()).hexdigest()


def init_db():
    con = sqlite3.connect(DB)
    con.executescript("""
    CREATE TABLE IF NOT EXISTS admins(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT);
    CREATE TABLE IF NOT EXISTS lab_users(id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, role TEXT);
    CREATE TABLE IF NOT EXISTS attack_logs(id INTEGER PRIMARY KEY, time TEXT, ip TEXT, endpoint TEXT,
        payload TEXT, attack_type TEXT, score INTEGER, action TEXT);
    CREATE TABLE IF NOT EXISTS blocked_ips(ip TEXT PRIMARY KEY, since TEXT);
    CREATE TABLE IF NOT EXISTS strikes(ip TEXT PRIMARY KEY, n INTEGER);""")
    if not con.execute("SELECT 1 FROM admins").fetchone():
        con.execute("INSERT INTO admins(username,password_hash) VALUES(?,?)",
                    ("admin", generate_password_hash("Admin@123")))
        con.executemany("INSERT INTO lab_users(username,password_hash,role) VALUES(?,?,?)",
                        [("admin", sha("admin123"), "administrator"), ("ali", sha("ali123"), "user")])
    con.commit(); con.close()


# ---------------- Detection engine ----------------
RULES = [
    ("Tautology (OR 1=1)", 60, r"\b(or|and)\b\s+['\"]?(\w+)['\"]?\s*=\s*['\"]?\2['\"]?"),
    ("Tautology (OR 1=1)", 60, r"['\"]\s*(or|and)\s+['\"\d]"),
    ("UNION based", 70, r"\bunion\b(\s+all)?\s+\bselect\b"),
    ("Boolean SQLi", 55, r"\b(or|and)\b\s+(true|false|\d+\s*=\s*\d+)"),
    ("Boolean SQLi", 55, r"\b(and|or)\b\s+['\"][^'\"]+['\"]\s*(and|or)?"),
    ("Boolean SQLi", 55, r"\b(or|and)\b\s+(?:'[^']*'|\"[^\"]*\")\s*(?:=|like\b)\s*(?:'[^']*'|\"[^\"]*\")"),
    ("Boolean SQLi", 55, r"\b(or|and)\b\s+\d+\s+(?:between|in)\s*\(?\s*\d+"),
    ("Comment injection", 40, r"(--|#|/\*)"),
    ("Quote + comment", 30, r"['\"]\s*(--|#|/\*)"),
    ("Stacked query", 70, r";\s*(drop|delete|insert|update|alter|create|truncate|select|exec(?:ute)?)\b"),
    ("Destructive command", 80, r"\b(drop|truncate)\s+(table|database)\b"),
    ("Time-based blind", 70, r"\b(sleep|benchmark|pg_sleep|waitfor\s+delay|dbms_pipe\.receive_message)\b"),
    ("Schema enumeration", 60, r"(information_schema|sqlite_master|sys\.tables|pg_catalog)"),
    ("Error-based", 60, r"\b(extractvalue|updatexml|convert|cast)\s*\("),
    ("Encoded payload", 40, r"(0x[0-9a-f]{6,}|\bchar\(\s*\d+)"),
    ("Quote + keyword", 30, r"['\"]\s*;?\s*(select|insert|update|delete)\b"),
    ("File or command access", 70, r"\b(load_file|xp_cmdshell|into\s+(?:outfile|dumpfile))\b"),
]


def variants(text):
    """URL-decode twice and neutralise /**/ comment tricks (UN/**/ION) in two ways."""
    t = unquote_plus(unquote_plus(text or ""))
    f = lambda r: re.sub(r"\s+", " ", re.sub(r"/\*.*?\*/", r, t)).lower()
    return {f(" "), f("")}


def detect(text):
    text = text or ""
    best = (0, [])
    normalized = variants(text)
    for t in normalized:
        score, types = 0, []
        for name, w, pat in RULES:
            if re.search(pat, t):
                score += w
                if name not in types: types.append(name)
        if score > best[0]: best = (score, types)
    malicious = best[0] >= THRESHOLD
    sql_syntax = any(re.search(r"\b(select|insert|update|delete|drop|alter|create|union|exec(?:ute)?|pragma)\b", t)
                     for t in normalized)
    if malicious:
        verdict, summary = "MALICIOUS", "SQL injection indicators matched: " + ", ".join(best[1])
    elif best[1]:
        verdict, summary = "REVIEW", "A suspicious indicator matched, but the score is below the block threshold."
    elif sql_syntax:
        verdict, summary = "NO_MATCH", "SQL syntax found, but no SQL injection indicator matched."
    else:
        verdict, summary = "NO_MATCH", "No known SQL injection pattern matched. This heuristic scan cannot prove input is safe."
    return {
        "score": min(best[0], 100),
        "types": best[1],
        "malicious": malicious,
        "verdict": verdict,
        "summary": summary,
        "sql_syntax": sql_syntax,
    }


# ---------------- Prevention helpers ----------------
def record(ip, endpoint, payload, res, action):
    q("INSERT INTO attack_logs(time,ip,endpoint,payload,attack_type,score,action) VALUES(?,?,?,?,?,?,?)",
      (now(), ip, endpoint, payload[:300], ", ".join(res["types"]), res["score"], action), commit=True)
    q("INSERT INTO strikes(ip,n) VALUES(?,1) ON CONFLICT(ip) DO UPDATE SET n=n+1", (ip,), commit=True)
    if q("SELECT n FROM strikes WHERE ip=?", (ip,), one=True)["n"] >= BLOCK_LIMIT:
        q("INSERT OR IGNORE INTO blocked_ips VALUES(?,?)", (ip, now()), commit=True)


def guard(endpoint, fields):
    """Layer 1: IP block check + SQLi detection. Returns a response if request must stop."""
    ip = request.remote_addr
    if q("SELECT 1 FROM blocked_ips WHERE ip=?", (ip,), one=True):
        return jsonify(ok=False, blocked=True, msg=f"Your IP {ip} is BLOCKED due to repeated attacks."), 403
    for name, val in fields.items():
        r = detect(val)
        if r["malicious"]:
            record(ip, endpoint, f"{name}={val}", r, "BLOCKED")
            return jsonify(ok=False, blocked=True, detection=r,
                           msg="SQL Injection detected and BLOCKED: " + ", ".join(r["types"])), 400


def valid(u, p):
    """Layer 2: input validation / sanitization."""
    return bool(USER_RE.match(u)) and 1 <= len(p) <= 64


def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if "admin" not in session:
            return (jsonify(ok=False, msg="Unauthorized"), 401) if request.path.startswith("/api/") else redirect("/login")
        return f(*a, **k)
    return w


def csrf_required(f):
    @wraps(f)
    def w(*a, **k):
        token = request.headers.get("X-CSRF-Token") or request.form.get("_csrf")
        if not session.get("csrf_token") or not token or not secrets.compare_digest(token, session["csrf_token"]):
            return jsonify(ok=False, msg="Invalid or missing CSRF token"), 403
        return f(*a, **k)
    return w


# ---------------- Routes ----------------
@app.get("/api/health")
def health():
    q("SELECT 1")
    return jsonify(ok=True, status="healthy")


@app.get("/api/csrf")
def csrf_token():
    session.setdefault("csrf_token", secrets.token_hex(32))
    return jsonify(token=session["csrf_token"])


@app.post("/api/admin-login")
@csrf_required
def admin_login():
    u, p = request.form.get("username", "").strip(), request.form.get("password", "")
    stop = guard("/admin-login", {"username": u, "password": p})
    if stop: return stop
    if not valid(u, p): return jsonify(ok=False, msg="Invalid username or password format"), 422
    row = q("SELECT * FROM admins WHERE username=?", (u,), one=True)          # Layer 3: parameterized
    if row and check_password_hash(row["password_hash"], p):
        session["admin"] = u
        return jsonify(ok=True)
    return jsonify(ok=False, msg="Wrong username or password"), 401


@app.get("/logout")
def logout():
    session.clear(); return redirect("/login")


@app.post("/api/vulnerable-login")
@login_required
@csrf_required
def vulnerable_login():
    u, p = request.form.get("username", ""), request.form.get("password", "")
    query = f"SELECT * FROM lab_users WHERE username='{u}' AND password_hash='{sha(p)}'"   # UNSAFE ON PURPOSE
    try:
        row = q(query, one=True)
    except sqlite3.Error as e:
        return jsonify(ok=False, query=query, msg=f"SQL Error: {e}")
    if row: return jsonify(ok=True, query=query, msg=f"LOGIN SUCCESS as {row['username']} ({row['role']}) - system was NOT protected!")
    return jsonify(ok=False, query=query, msg="Login failed")


@app.post("/api/secure-login")
@login_required
@csrf_required
def secure_login():
    u, p = request.form.get("username", "").strip(), request.form.get("password", "")
    stop = guard("/secure-login", {"username": u, "password": p})
    if stop: return stop
    if not valid(u, p): return jsonify(ok=False, msg="Rejected by validation (username: 3-32 letters/digits/_.@-)")
    row = q("SELECT * FROM lab_users WHERE username=? AND password_hash=?", (u, sha(p)), one=True)
    if row: return jsonify(ok=True, msg=f"Welcome {row['username']} ({row['role']}) - safe login")
    return jsonify(ok=False, msg="Invalid username or password")


@app.post("/api/scan")
@login_required
@csrf_required
def scan():
    text = request.form.get("text", "")
    if len(text) > MAX_SCAN_CHARS:
        return jsonify(ok=False, msg=f"Input is too long (maximum {MAX_SCAN_CHARS} characters)."), 413
    return jsonify(detect(text))


@app.get("/api/stats")
@login_required
def stats():
    logs = q("SELECT * FROM attack_logs ORDER BY id DESC")
    types = Counter(t for l in logs for t in l["attack_type"].split(", ") if t)
    days = [(datetime.now() - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(6, -1, -1)]
    return jsonify(
        total=len(logs), today=sum(l["time"].startswith(days[-1]) for l in logs),
        ips=len({l["ip"] for l in logs}), avg=round(sum(l["score"] for l in logs) / len(logs)) if logs else 0,
        timeline=[{"d": d, "n": sum(l["time"].startswith(d) for l in logs)} for d in days],
        types=types.most_common(8), top=Counter(l["ip"] for l in logs).most_common(5),
        blocked=[r["ip"] for r in q("SELECT ip FROM blocked_ips")], recent=[dict(l) for l in logs[:5]])


@app.get("/api/logs")
@login_required
def logs():
    s = f"%{request.args.get('q', '')}%"
    rows = q("SELECT * FROM attack_logs WHERE payload LIKE ? OR ip LIKE ? OR attack_type LIKE ? ORDER BY id DESC LIMIT 200", (s, s, s))
    return jsonify([dict(r) for r in rows])


@app.get("/api/export.csv")
@login_required
def export():
    safe = lambda v: "'" + str(v) if str(v)[:1] in ("=", "+", "-", "@") else v      # CSV-injection safe
    out = io.StringIO(); w = csv.writer(out)
    w.writerow(["ID", "Time", "IP", "Endpoint", "Payload", "Attack Type", "Risk Score", "Action"])
    for r in q("SELECT * FROM attack_logs ORDER BY id DESC"):
        w.writerow([safe(x) for x in tuple(r)])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=attack_logs.csv"})


@app.post("/api/unblock")
@login_required
@csrf_required
def unblock():
    ip = request.form.get("ip", "")
    q("DELETE FROM blocked_ips WHERE ip=?", (ip,), commit=True)
    q("DELETE FROM strikes WHERE ip=?", (ip,), commit=True)
    return jsonify(ok=True)


@app.post("/api/reset")
@login_required
@csrf_required
def reset():
    for t in ("attack_logs", "blocked_ips", "strikes"): q(f"DELETE FROM {t}", commit=True)
    return jsonify(ok=True)


# ---------------- Frontend ----------------
BASE = r"""*{box-sizing:border-box;margin:0}
:root{--bg:#0a0e1a;--card:#121829;--line:#1f2940;--tx:#e6ebf5;--mut:#8a96b0;--ac:#6366f1;--ac2:#22d3ee;--red:#f43f5e;--grn:#10b981;--amb:#f59e0b}
body{font-family:Inter,system-ui,'Segoe UI',sans-serif;background:radial-gradient(1100px 600px at 85% -10%,#1d2557 0,transparent 60%),var(--bg);color:var(--tx);min-height:100vh}
input,textarea{width:100%;padding:12px 14px;border-radius:10px;border:1px solid var(--line);background:#0c1120;color:var(--tx);font:inherit;margin-top:8px;outline:0}
input:focus,textarea:focus{border-color:var(--ac);box-shadow:0 0 0 3px #6366f133}
.btn{padding:11px 18px;border:0;border-radius:10px;font:600 14px inherit;color:#fff;cursor:pointer;background:linear-gradient(135deg,var(--ac),#8b5cf6);margin-top:10px;transition:.2s}
.btn:hover{transform:translateY(-1px);filter:brightness(1.1)}.btn.red{background:linear-gradient(135deg,#f43f5e,#e11d48)}
.btn.grn{background:linear-gradient(135deg,#10b981,#059669)}.btn.ghost{background:#1a2238;border:1px solid var(--line)}.btn.sm{padding:6px 12px;margin:0;font-size:12px}
.card{background:linear-gradient(160deg,#141b2f,var(--card));border:1px solid var(--line);border-radius:16px;padding:18px}
"""

LOGIN = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SQLi Guard - Login</title><style>""" + BASE + r"""
body{display:grid;place-items:center;padding:20px}.box{width:100%;max-width:400px;padding:34px}
.logo{width:56px;height:56px;border-radius:16px;background:linear-gradient(135deg,var(--ac),var(--ac2));display:grid;place-items:center;font-size:28px;margin:0 auto 14px}
h1{text-align:center;font-size:24px}p{text-align:center;color:var(--mut);font-size:14px;margin:6px 0 20px}
label{font-size:13px;color:var(--mut)}.btn{width:100%}#msg{margin-top:14px;font-size:13px;text-align:center;min-height:18px}
.shake{animation:s .4s}@keyframes s{25%{transform:translateX(-8px)}75%{transform:translateX(8px)}}
.hint{margin-top:18px;padding:10px;border-radius:10px;background:#0c1120;font-size:12px;color:var(--mut);text-align:center}
</style></head><body><div class="card box" id="box"><div class="logo">🛡️</div><h1>SQLi Guard</h1><p>SQL Injection Detection &amp; Prevention System</p>
<label>Username</label><input id="u" autocomplete="username"><label style="display:block;margin-top:12px">Password</label><input id="p" type="password" autocomplete="current-password">
<button class="btn" onclick="go()">Sign in securely</button><div id="msg"></div>
<div class="hint">Demo: <b>admin</b> / <b>Admin@123</b><br>This login is protected by the detection engine too.</div></div>
<script>
document.addEventListener('keydown',e=>{if(e.key==='Enter')go()});
async function go(){const csrf=await fetch('/api/csrf').then(r=>r.json());const r=await fetch('/api/admin-login',{method:'POST',headers:{'X-CSRF-Token':csrf.token},body:new URLSearchParams({username:u.value,password:p.value})}).then(r=>r.json());
if(r.ok)return location.href='/';msg.style.color='#f87171';msg.textContent=(r.blocked?'🚫 ':'')+r.msg;box.classList.remove('shake');void box.offsetWidth;box.classList.add('shake')}
</script></body></html>"""

APP = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SQLi Guard - Dashboard</title><style>""" + BASE + r"""
.app{display:grid;grid-template-columns:230px 1fr;min-height:100vh}
aside{background:#0d1222;border-right:1px solid var(--line);padding:20px 14px;display:flex;flex-direction:column;gap:6px;position:sticky;top:0;height:100vh}
.logo{display:flex;gap:10px;align-items:center;font-weight:700;font-size:18px;margin-bottom:20px;padding:0 6px}
.logo i{width:36px;height:36px;border-radius:10px;background:linear-gradient(135deg,var(--ac),var(--ac2));display:grid;place-items:center;font-style:normal}
nav button{display:flex;gap:10px;align-items:center;width:100%;padding:11px 12px;border:0;border-radius:10px;background:none;color:var(--mut);font:500 14px inherit;cursor:pointer;text-align:left}
nav button:hover{background:#151c30;color:var(--tx)}nav button.on{background:linear-gradient(135deg,#6366f126,#22d3ee1a);color:#fff;box-shadow:inset 3px 0 var(--ac)}
.me{margin-top:auto;font-size:13px;color:var(--mut);padding:10px;border-top:1px solid var(--line)}.me a{color:var(--red);text-decoration:none}
main{padding:26px;max-width:1150px;width:100%}h2{font-size:22px}.sub{color:var(--mut);font-size:14px;margin:4px 0 20px}
.sec{display:none}.sec.on{display:block}.g4{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}.g2{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:14px}
.k{font-size:13px;color:var(--mut)}.v{font-size:32px;font-weight:700;margin-top:6px;background:linear-gradient(135deg,#fff,var(--ac2));-webkit-background-clip:text;background-clip:text;color:transparent}
h3{font-size:15px;margin-bottom:14px}.bars{display:flex;gap:10px;align-items:flex-end;height:160px}.bar{flex:1;height:100%;display:flex;flex-direction:column;justify-content:flex-end;align-items:center;font-size:11px;color:var(--mut)}
.bar i{width:100%;border-radius:8px 8px 0 0;background:linear-gradient(180deg,var(--ac2),var(--ac));min-height:3px;transition:.5s}.bar b{color:var(--tx);margin-bottom:4px}
.donutw{display:flex;gap:20px;align-items:center;flex-wrap:wrap}#donut{width:140px;height:140px;border-radius:50%;position:relative;flex:none}
#donut:after{content:'';position:absolute;inset:26px;background:var(--card);border-radius:50%}.lg div{font-size:13px;margin:5px 0;display:flex;align-items:center;gap:8px}.lg i{width:10px;height:10px;border-radius:3px}
.row{display:flex;justify-content:space-between;align-items:center;padding:9px 0;border-bottom:1px solid var(--line);font-size:13px;gap:8px}.row:last-child{border:0}
.badge{padding:3px 9px;border-radius:99px;font-size:11px;font-weight:600}.low{background:#10b98126;color:#34d399}.med{background:#f59e0b26;color:#fbbf24}.high{background:#f43f5e26;color:#fb7185}.crit{background:#be123c;color:#fff}
.out{margin-top:12px;padding:12px;border-radius:10px;background:#0a0f1d;font:12.5px ui-monospace,Consolas,monospace;word-break:break-all;white-space:pre-wrap;min-height:46px;color:var(--mut)}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}.chip{padding:5px 10px;border-radius:99px;background:#1a2238;border:1px solid var(--line);font-size:11.5px;cursor:pointer;color:var(--mut)}.chip:hover{color:#fff;border-color:var(--ac)}
.gauge{height:14px;border-radius:99px;background:#1a2238;margin:14px 0 8px;overflow:hidden}.gauge i{display:block;height:100%;width:0;transition:.4s;border-radius:99px}
.tw{overflow-x:auto;margin-top:14px}table{width:100%;border-collapse:collapse;font-size:12.5px}th{color:var(--mut);text-align:left;font-weight:500}td,th{padding:10px 8px;border-bottom:1px solid var(--line)}td.p{max-width:280px;word-break:break-all;font-family:ui-monospace,monospace}
.bar2{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.bar2 input{flex:1;min-width:180px;margin:0}.bar2 .btn{margin:0}
#toast{position:fixed;right:20px;top:20px;background:#1a2238;border:1px solid var(--line);padding:12px 18px;border-radius:12px;opacity:0;transition:.3s;pointer-events:none;z-index:9}#toast.on{opacity:1}
@media(max-width:850px){.app{grid-template-columns:1fr}aside{position:fixed;bottom:0;left:0;right:0;top:auto;height:auto;flex-direction:row;z-index:5;padding:8px;border:0;border-top:1px solid var(--line)}
.logo,.me{display:none}nav{display:flex;width:100%}nav button{flex-direction:column;gap:2px;font-size:10.5px;justify-content:center;align-items:center;padding:8px 2px}main{padding:16px 14px 90px}.g4{grid-template-columns:1fr 1fr}.g2{grid-template-columns:1fr}}
</style></head><body><div id="toast"></div><div class="app"><aside><div class="logo"><i>🛡️</i>SQLi Guard</div>
<nav><button class="on" data-t="dash">📊 Dashboard</button><button data-t="lab">⚔️ Attack Lab</button><button data-t="scan">🔍 Scanner</button><button data-t="logs">📜 Logs</button></nav>
<div class="me">👤 __USER__ &nbsp;·&nbsp; <a href="/logout">Logout</a></div></aside><main>

<section class="sec on" id="t-dash"><h2>Security Dashboard</h2><p class="sub">Live overview of detected and blocked SQL injection attempts</p>
<div class="g4"><div class="card"><div class="k">Total Attacks</div><div class="v" id="k1">0</div></div><div class="card"><div class="k">Attacks Today</div><div class="v" id="k2">0</div></div>
<div class="card"><div class="k">Unique Attackers</div><div class="v" id="k3">0</div></div><div class="card"><div class="k">Avg Risk Score</div><div class="v" id="k4">0</div></div></div>
<div class="g2"><div class="card"><h3>Attacks - last 7 days</h3><div class="bars" id="bars"></div></div>
<div class="card"><h3>Attack types</h3><div class="donutw"><div id="donut"></div><div class="lg" id="lg"></div></div></div></div>
<div class="g2"><div class="card"><h3>🚫 Blocked IPs</h3><div id="blk"></div><h3 style="margin-top:18px">Top attacker IPs</h3><div id="top"></div></div>
<div class="card"><h3>Recent attacks</h3><div id="rec"></div></div></div></section>

<section class="sec" id="t-lab"><h2>Attack Lab</h2><p class="sub">Compare the vulnerable and protected logins. Choose an example or add your own payload to test it.</p>
<div class="chips" style="margin:0 0 14px" id="pl"></div>
<div class="card" style="margin-bottom:14px"><h3>Test your own payload</h3><textarea id="customPayload" rows="2" maxlength="4096" placeholder="Paste or type any payload here (maximum 4096 characters)"></textarea>
<button class="btn" id="addPayload">Add to my payloads</button><p class="k" id="payloadMsg" style="margin-top:10px">Your custom payloads are saved in this browser. Click one below to load it into both login tests.</p><div class="chips" id="customPayloadList"></div></div>
<div class="g2" style="margin:0">
<div class="card"><h3 style="color:#fb7185">❌ Vulnerable login (string concatenation)</h3><input id="vu" placeholder="username"><input id="vp" type="password" placeholder="password">
<button class="btn red" onclick="login('v')">Login - unprotected</button><div class="out" id="vo">Result will appear here</div></div>
<div class="card"><h3 style="color:#34d399">✅ Secure login (detection + validation + prepared statements)</h3><input id="su" placeholder="username"><input id="sp" type="password" placeholder="password">
<button class="btn grn" onclick="login('s')">Login - protected</button><div class="out" id="so">Result will appear here</div></div></div></section>

<section class="sec" id="t-scan"><h2>Live Payload Scanner</h2><p class="sub">Test your own input. Results explain matched SQLi indicators; an unmatched payload is not guaranteed safe.</p>
<div class="card"><textarea id="sc" rows="3" maxlength="4096" placeholder="Enter any text or SQL payload to scan (max 4096 characters)"></textarea><div class="k" id="scanCount">0 / 4096 characters</div><button class="btn" id="scanNow">Scan now</button><div class="chips" id="sp2"></div>
<div class="gauge"><i id="gi"></i></div><div style="display:flex;justify-content:space-between"><b id="gv">Risk: 0/100</b><span id="gs" class="badge low">WAITING</span></div><div class="chips" id="gt"></div><p class="k" id="scanSummary" style="margin-top:12px">Enter any input above to begin scanning.</p></div></section>

<section class="sec" id="t-logs"><h2>Attack Logs</h2><p class="sub">Every detected attempt is stored in the database</p>
<div class="card"><div class="bar2"><input id="fq" placeholder="🔎 Search IP, payload or type..."><a class="btn ghost" style="text-decoration:none" href="/api/export.csv">⬇ Export CSV</a><button class="btn red" onclick="resetAll()">Reset all</button></div>
<div class="tw"><table><thead><tr><th>Time</th><th>IP</th><th>Payload</th><th>Type</th><th>Risk</th><th>Action</th></tr></thead><tbody id="tb"></tbody></table></div></div></section>
</main></div>
<script>
const $=s=>document.querySelector(s),esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let csrfToken='';
async function ensureCsrf(){if(!csrfToken){csrfToken=(await fetch('/api/csrf').then(r=>r.json())).token}return csrfToken}
const post=async(u,d={},signal)=>{const response=await fetch(u,{method:'POST',headers:{'X-CSRF-Token':await ensureCsrf()},body:new URLSearchParams(d),signal});const result=await response.json();if(!response.ok&&!result.blocked)throw new Error(result.msg||`Request failed (${response.status})`);return result};
const sev=s=>s>=80?'crit':s>=50?'high':s>=30?'med':'low';
const PL=["' OR '1'='1' --","admin' --","1 UNION SELECT username,password_hash FROM lab_users","x'; DROP TABLE lab_users;--","1 AND SLEEP(5)","UN/**/ION SELECT 1,2","' OR 1=1#"];
const CUSTOM_PAYLOAD_KEY='sqli-guard-custom-payloads',MAX_CUSTOM_PAYLOADS=20;
let customPayloads=[];
try{const saved=JSON.parse(localStorage.getItem(CUSTOM_PAYLOAD_KEY)||'[]');if(!Array.isArray(saved))throw new Error('Saved payload data is invalid');customPayloads=saved.filter(p=>typeof p==='string'&&p.trim()&&p.length<=4096).slice(0,MAX_CUSTOM_PAYLOADS)}
catch(error){$('#payloadMsg').textContent='Could not load saved payloads: '+error.message}
function toast(m){const t=$('#toast');t.textContent=m;t.classList.add('on');setTimeout(()=>t.classList.remove('on'),2200)}
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>{document.querySelectorAll('nav button,.sec').forEach(e=>e.classList.remove('on'));b.classList.add('on');$('#t-'+b.dataset.t).classList.add('on');refresh()});
$('#pl').innerHTML='<b style="font-size:12px;color:var(--mut);padding:5px 0">Payloads:</b>'+PL.map(p=>`<span class="chip" data-p="${esc(p)}">${esc(p)}</span>`).join('');
function renderCustomPayloads(){$('#customPayloadList').innerHTML=customPayloads.map((p,i)=>`<span class="chip" data-p="${esc(p)}" title="Click to load into both login tests">${esc(p)}</span><button class="btn sm ghost" data-scan-p="${esc(p)}">Scan</button><button class="btn sm ghost" data-remove-p="${i}" aria-label="Remove custom payload">×</button>`).join('')||'<span class="k">No custom payloads added yet.</span>'}
function loadPayloadInLab(payload){$('#vu').value=$('#su').value=payload;$('#vp').value=$('#sp').value='x'}
function scanPayload(payload){document.querySelector('nav button[data-t="scan"]').click();$('#sc').value=payload;$('#scanCount').textContent=payload.length+' / 4096 characters';scan()}
renderCustomPayloads();
$('#sp2').innerHTML=PL.concat(["john","O'Brien","hello world"]).map(p=>`<span class="chip" data-s="${esc(p)}">${esc(p)}</span>`).join('');
$('#addPayload').onclick=()=>{const payload=$('#customPayload').value.trim();if(!payload){$('#payloadMsg').textContent='Enter a payload first.';return}
if(payload.length>4096){$('#payloadMsg').textContent='Payload is too long (maximum 4096 characters).';return}
if(customPayloads.includes(payload)){$('#payloadMsg').textContent='This payload is already in your saved list.';loadPayloadInLab(payload);return}
if(customPayloads.length>=MAX_CUSTOM_PAYLOADS){$('#payloadMsg').textContent=`You can save up to ${MAX_CUSTOM_PAYLOADS} custom payloads. Remove one before adding another.`;return}
customPayloads.push(payload);try{localStorage.setItem(CUSTOM_PAYLOAD_KEY,JSON.stringify(customPayloads));$('#payloadMsg').textContent='Payload saved. Click it below to load it into both login tests.';renderCustomPayloads();loadPayloadInLab(payload);$('#customPayload').value=''}
catch(error){customPayloads.pop();$('#payloadMsg').textContent='Could not save this payload in your browser: '+error.message}};
document.addEventListener('click',e=>{const target=e.target.closest('[data-remove-p],[data-scan-p],.chip');if(!target)return;
if(target.dataset.removeP!==undefined){const index=Number(target.dataset.removeP),updated=customPayloads.filter((_,i)=>i!==index);try{localStorage.setItem(CUSTOM_PAYLOAD_KEY,JSON.stringify(updated));customPayloads=updated;renderCustomPayloads();$('#payloadMsg').textContent='Custom payload removed.'}catch(error){$('#payloadMsg').textContent='Could not update saved payloads: '+error.message}return}
if(target.dataset.scanP){scanPayload(target.dataset.scanP);return}
if(target.dataset.p){loadPayloadInLab(target.dataset.p);toast('Payload loaded into both login tests')}
if(target.dataset.s)scanPayload(target.dataset.s)});
async function login(k){const o=$('#'+k+'o');try{const r=await post('/api/'+(k=='v'?'vulnerable':'secure')+'-login',{username:$('#'+k+'u').value,password:$('#'+k+'p').value});
o.style.color=r.ok?'#f87171':(r.blocked?'#fbbf24':'#8a96b0');if(k=='s')o.style.color=r.ok?'#34d399':(r.blocked?'#fbbf24':'#8a96b0');
o.textContent=(r.query?'SQL: '+r.query+'\\n\\n':'')+(r.blocked?'🚫 ':'')+r.msg+(r.detection?'\\nRisk score: '+r.detection.score+'/100':'');refresh()}
catch(error){o.style.color='#f87171';o.textContent='Request failed: '+error.message}}
let scanTimer,scanSequence=0,scanController;
async function scan(){const sequence=++scanSequence;if(scanController)scanController.abort();const text=$('#sc').value;
if(!text.trim()){$('#gi').style.width='0';$('#gv').textContent='Risk: 0/100';$('#gs').className='badge low';$('#gs').textContent='WAITING';$('#gt').innerHTML='';$('#scanSummary').textContent='Enter any input above to begin scanning.';return}
const controller=new AbortController();scanController=controller;$('#gs').className='badge med';$('#gs').textContent='SCANNING';$('#scanSummary').textContent='Analyzing your input...';
try{const r=await post('/api/scan',{text},controller.signal);if(sequence!==scanSequence)return;const c={low:'#10b981',med:'#f59e0b',high:'#f43f5e',crit:'#be123c'}[sev(r.score)];
$('#gi').style.width=r.score+'%';$('#gi').style.background=c;$('#gv').textContent='Risk: '+r.score+'/100';const s=$('#gs');
s.className='badge '+(r.verdict==='REVIEW'?'med':sev(r.score));s.textContent=r.verdict==='MALICIOUS'?'🚫 SQLi DETECTED':r.verdict==='REVIEW'?'⚠ REVIEW':r.sql_syntax?'SQL SYNTAX · NO SQLi MATCH':'NO KNOWN MATCH';
$('#gt').innerHTML=r.types.map(t=>`<span class="chip">${esc(t)}</span>`).join('')||`<span class="k">${r.sql_syntax?'SQL syntax detected; no injection signatures matched.':'No known indicators matched.'}</span>`;
$('#scanSummary').textContent=r.summary}
catch(error){if(sequence!==scanSequence||error.name==='AbortError')return;$('#gi').style.width='0';$('#gv').textContent='Scan unavailable';$('#gs').className='badge high';$('#gs').textContent='SCAN ERROR';$('#gt').innerHTML='';$('#scanSummary').textContent='Could not scan this input: '+error.message}}
$('#sc').oninput=()=>{const text=$('#sc').value;$('#scanCount').textContent=text.length+' / 4096 characters';clearTimeout(scanTimer);scanTimer=setTimeout(scan,220)};
async function stats(){const s=await fetch('/api/stats').then(r=>r.json());$('#k1').textContent=s.total;$('#k2').textContent=s.today;$('#k3').textContent=s.ips;$('#k4').textContent=s.avg;
const mx=Math.max(1,...s.timeline.map(t=>t.n));$('#bars').innerHTML=s.timeline.map(t=>`<div class="bar"><b>${t.n}</b><i style="height:${t.n/mx*115}px"></i><span>${t.d.slice(5)}</span></div>`).join('');
const C=['#6366f1','#22d3ee','#f43f5e','#f59e0b','#10b981','#a855f7','#ec4899','#14b8a6'],T=s.types.reduce((a,t)=>a+t[1],0);let a=0;
$('#donut').style.background='conic-gradient('+(T?s.types.map((t,i)=>{const x=a/T*360;a+=t[1];return `${C[i]} ${x}deg ${a/T*360}deg`}).join(','):'#1a2238 0 360deg')+')';
$('#lg').innerHTML=s.types.map((t,i)=>`<div><i style="background:${C[i]}"></i>${esc(t[0])} <b>${t[1]}</b></div>`).join('')||'<span class="k">No attacks yet</span>';
$('#blk').innerHTML=s.blocked.map(ip=>`<div class="row"><span>🚫 ${esc(ip)}</span><button class="btn sm ghost" onclick="unb('${esc(ip)}')">Unblock</button></div>`).join('')||'<span class="k">No blocked IPs</span>';
$('#top').innerHTML=s.top.map(t=>`<div class="row"><span>${esc(t[0])}</span><b>${t[1]} attacks</b></div>`).join('')||'<span class="k">No data</span>';
$('#rec').innerHTML=s.recent.map(l=>`<div class="row"><div><div style="font-family:monospace">${esc(l.payload.slice(0,38))}</div><div class="k">${l.time} · ${esc(l.attack_type)}</div></div><span class="badge ${sev(l.score)}">${l.score}</span></div>`).join('')||'<span class="k">No attacks yet - try the Attack Lab</span>'}
async function logs(){const r=await fetch('/api/logs?q='+encodeURIComponent($('#fq').value)).then(r=>r.json());
$('#tb').innerHTML=r.map(l=>`<tr><td>${l.time}</td><td>${esc(l.ip)}</td><td class="p">${esc(l.payload)}</td><td>${esc(l.attack_type)}</td><td><span class="badge ${sev(l.score)}">${l.score}</span></td><td><span class="badge high">${l.action}</span></td></tr>`).join('')||'<tr><td colspan=6 class="k">No logs</td></tr>'}
$('#fq').oninput=logs;
async function unb(ip){try{await post('/api/unblock',{ip});toast('IP unblocked');refresh()}catch(error){toast('Unblock failed: '+error.message)}}
async function resetAll(){if(confirm('Delete all logs and unblock all IPs?')){try{await post('/api/reset');toast('Reset done');refresh()}catch(error){toast('Reset failed: '+error.message)}}}
function refresh(){stats();logs()}refresh();setInterval(stats,5000);
</script></body></html>"""


@app.get("/login")
def login_page(): return LOGIN


@app.get("/")
@login_required
def index(): return APP.replace("__USER__", session["admin"])


init_db()


if __name__ == "__main__":
    print("\n  SQLi Guard running -> http://127.0.0.1:5000   (admin / Admin@123)\n")
    app.run(debug=False)
