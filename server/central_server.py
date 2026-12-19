#!/usr/bin/env python3
"""守網安檢 ShieldPosture HK 中央內網伺服器版（零依賴，Python 標準庫）。
機構內網一台機做中央：多用戶登入、角色權限、部門/房間範圍、審計紀錄。
資料只存呢台機（server/data/），唔出外網。密碼 PBKDF2 強雜湊，閒置自動上鎖。
啟動：python3 server/central_server.py [--port 8765] [--host 0.0.0.0]
首次啟動會引導建立管理員帳戶（密碼只喺本機輸入，唔寫入任何檔案明文）。
警告：只限機構內網使用，唔好將連接埠公開到互聯網。
"""
import argparse, getpass, hashlib, hmac, json, os, secrets, socket, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(__file__).resolve().parent / "data"
IDLE_LOCK_SECONDS = 15 * 60
ROLES = {"admin": "IT 管理員", "manager": "管理層", "staff": "員工", "volunteer": "義工"}
# role -> 可做嘅嘢；volunteer/staff 只睇自己部門/房間範圍
ROLE_PERMS = {
    "admin": {"read_all", "write", "manage_users", "audit"},
    "manager": {"read_all", "audit"},
    "staff": {"read_scope", "write_scope"},
    "volunteer": {"read_scope"},
}

def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 240000)
    return {"salt": salt.hex(), "hash": dk.hex(), "algo": "pbkdf2-sha256-240k"}

def verify_password(password, record):
    try:
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(record["salt"]), 240000)
        return hmac.compare_digest(dk.hex(), record["hash"])
    except Exception:
        return False

def can(role, perm):
    return perm in ROLE_PERMS.get(role, set())

def scope_filter(state, user):
    """staff/volunteer 只見自己部門/房間範圍嘅資產同房間。"""
    if can(user["role"], "read_all"):
        return state
    scope_rooms = set(user.get("roomIds") or [])
    scope_depts = set(user.get("departments") or [])
    out = dict(state)
    rooms = [r for r in state.get("rooms", []) if r.get("id") in scope_rooms or r.get("owner") in scope_depts]
    room_ids = {r.get("id") for r in rooms}
    out["rooms"] = rooms
    out["assets"] = [a for a in state.get("assets", []) if a.get("roomId") in room_ids]
    asset_ids = {a.get("id") for a in out["assets"]}
    out["vulns"] = [v for v in state.get("vulns", []) if asset_ids & set(v.get("assetIds") or [])]
    return out

class Store:
    def __init__(self, data_dir=DATA):
        self.dir = Path(data_dir); self.dir.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
    def _load(self, name, default):
        p = self.dir / name
        if p.exists():
            try: return json.loads(p.read_text(encoding="utf-8"))
            except Exception: return default
        return default
    def _save(self, name, obj):
        p = self.dir / name
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
        tmp.replace(p)
    def users(self): return self._load("users.json", {})
    def save_users(self, u): self._save("users.json", u)
    def state(self): return self._load("state.json", {"assets": [], "rooms": [], "vulns": []})
    def save_state(self, s): self._save("state.json", s)
    def audit(self, user, action, detail=""):
        log = self._load("audit.json", [])
        log.append({"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "user": user, "action": action, "detail": detail})
        self._save("audit.json", log[-2000:])
    def audit_log(self): return self._load("audit.json", [])
    def intel(self): return self._load("intel.json", {"meta": None, "items": []})
    def save_intel(self, i): self._save("intel.json", i)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
def fetch_intel(store, opener=None):
    """中央機定時下載官方情報，派畀內網用戶；職員機唔使各自出外網。失敗保留舊資料。"""
    try:
        req = urllib.request.Request(KEV_URL, headers={"User-Agent": "ShieldPostureHK/1.2.0"})
        with (opener or urllib.request.urlopen)(req, timeout=30) as r:
            raw = json.loads(r.read().decode("utf-8"))
        items = raw.get("vulnerabilities", [])
        store.save_intel({"meta": {"source": "CISA KEV", "fetchedAt": time.strftime("%Y-%m-%dT%H:%M:%S"),
                                   "count": len(items)}, "items": items})
        return True, len(items)
    except Exception as e:
        return False, str(e)[:200]

def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]; s.close(); return ip
    except Exception:
        return "127.0.0.1"

SESSIONS = {}
def make_handler(store):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _send(self, code, body, ctype="application/json; charset=utf-8"):
            data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers(); self.wfile.write(data)
        def _user(self):
            tok = (self.headers.get("Authorization") or "").replace("Bearer ", "")
            sess = SESSIONS.get(tok)
            if not sess: return None
            if time.time() - sess["last"] > IDLE_LOCK_SECONDS:
                del SESSIONS[tok]; return None  # 閒置上鎖
            sess["last"] = time.time()
            return sess["user"]
        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n).decode() or "{}") if n else {}
        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/api/health":
                return self._send(200, {"ok": True, "app": "ShieldPostureHK", "version": "1.2.0"})
            if path == "/qr.svg":
                sys.path.insert(0, str(Path(__file__).resolve().parent))
                import qr
                url = f"http://{lan_ip()}:{self.server.server_port}/"
                return self._send(200, qr.to_svg(url).encode(), "image/svg+xml")
            if path.startswith("/api/"):
                user = self._user()
                if not user: return self._send(401, {"error": "login required / session locked"})
                if path == "/api/state":
                    return self._send(200, scope_filter(store.state(), user))
                if path == "/api/intel":
                    return self._send(200, store.intel())
                if path == "/api/audit":
                    if not can(user["role"], "audit"): return self._send(403, {"error": "forbidden"})
                    return self._send(200, store.audit_log()[-200:])
                if path == "/api/me":
                    return self._send(200, {k: user.get(k) for k in ("username", "role", "departments", "roomIds")})
                return self._send(404, {"error": "not found"})
            # static files (WebApp)
            rel = "index.html" if path in ("/", "") else path.lstrip("/")
            target = (ROOT / rel).resolve()
            if ROOT not in target.parents and target != ROOT: return self._send(403, {"error": "forbidden"})
            if not target.is_file(): return self._send(404, {"error": "not found"})
            ctype = {".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css",
                     ".webmanifest": "application/manifest+json", ".svg": "image/svg+xml",
                     ".png": "image/png", ".md": "text/markdown; charset=utf-8"}.get(target.suffix, "application/octet-stream")
            return self._send(200, target.read_bytes(), ctype)
        def do_POST(self):
            path = self.path.split("?")[0]
            try: body = self._body()
            except Exception: return self._send(400, {"error": "bad json"})
            if path == "/api/login":
                users = store.users(); rec = users.get(body.get("username", ""))
                if not rec or not verify_password(body.get("password", ""), rec["pw"]):
                    store.audit(body.get("username", "?"), "login_failed")
                    return self._send(401, {"error": "invalid credentials"})
                tok = secrets.token_urlsafe(32)
                user = {"username": body["username"], "role": rec["role"],
                        "departments": rec.get("departments", []), "roomIds": rec.get("roomIds", [])}
                SESSIONS[tok] = {"user": user, "last": time.time()}
                store.audit(user["username"], "login")
                return self._send(200, {"token": tok, "role": rec["role"], "idleLockSeconds": IDLE_LOCK_SECONDS})
            user = self._user()
            if not user: return self._send(401, {"error": "login required / session locked"})
            if path == "/api/logout":
                tok = (self.headers.get("Authorization") or "").replace("Bearer ", "")
                SESSIONS.pop(tok, None); store.audit(user["username"], "logout")
                return self._send(200, {"ok": True})
            if path == "/api/state":
                if not (can(user["role"], "write") or can(user["role"], "write_scope")):
                    return self._send(403, {"error": "forbidden"})
                # 剔除任何憑證欄位先儲存
                def strip(o):
                    if isinstance(o, dict):
                        return {k: strip(v) for k, v in o.items()
                                if not any(s in k.lower() for s in ("password", "apikey", "api_key", "token", "secret"))}
                    if isinstance(o, list): return [strip(x) for x in o]
                    return o
                store.save_state(strip(body)); store.audit(user["username"], "state_save")
                return self._send(200, {"ok": True})
            if path == "/api/users":
                if not can(user["role"], "manage_users"): return self._send(403, {"error": "forbidden"})
                if body.get("role") not in ROLES or not body.get("username") or not body.get("password"):
                    return self._send(400, {"error": "username/password/role required"})
                users = store.users()
                users[body["username"]] = {"pw": hash_password(body["password"]), "role": body["role"],
                    "departments": body.get("departments", []), "roomIds": body.get("roomIds", [])}
                store.save_users(users); store.audit(user["username"], "user_upsert", body["username"])
                return self._send(200, {"ok": True})
            if path == "/api/intel/refresh":
                if not can(user["role"], "write"): return self._send(403, {"error": "forbidden"})
                ok, info = fetch_intel(store); store.audit(user["username"], "intel_refresh", str(info))
                return self._send(200 if ok else 502, {"ok": ok, "info": info})
            return self._send(404, {"error": "not found"})
    return H

def intel_scheduler(store, interval_hours=6):
    while True:
        fetch_intel(store)
        time.sleep(interval_hours * 3600)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--intel-hours", type=float, default=6)
    args = ap.parse_args()
    store = Store()
    if not store.users():
        print("首次啟動：建立管理員帳戶（密碼只喺本機輸入，強雜湊儲存）")
        username = input("管理員用戶名 [admin]: ").strip() or "admin"
        pw = getpass.getpass("管理員密碼: ")
        if len(pw) < 10: print("密碼太短（最少 10 字元）"); return 1
        store.save_users({username: {"pw": hash_password(pw), "role": "admin", "departments": [], "roomIds": []}})
        store.audit(username, "admin_created")
    threading.Thread(target=intel_scheduler, args=(store, args.intel_hours), daemon=True).start()
    srv = ThreadingHTTPServer((args.host, args.port), make_handler(store))
    url = f"http://{lan_ip()}:{args.port}/"
    print(f"守網安檢中央伺服器已啟動：{url}")
    print(f"職員掃 QR 入：{url}qr.svg （喺中央機瀏覽器開呢個地址顯示 QR）")
    print("警告：只限機構內網，唔好公開到互聯網；資料只存呢台機 server/data/")
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
