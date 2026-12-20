#!/usr/bin/env python3
"""守網安檢 ShieldPosture HK 中央內網伺服器版（零依賴，Python 標準庫）。
機構內網一台機做中央：多用戶登入、角色權限、部門/房間範圍、審計紀錄。
資料只存呢台機（server/data/），唔出外網。密碼 PBKDF2 強雜湊，閒置自動上鎖。
啟動：python3 server/central_server.py [--port 8765] [--host 0.0.0.0]
首次啟動會引導建立管理員帳戶（密碼只喺本機輸入，唔寫入任何檔案明文）。
警告：只限機構內網使用，唔好將連接埠公開到互聯網。
"""
import argparse, datetime, getpass, gzip, hashlib, hmac, json, os, re, secrets, socket, sys, threading, time, urllib.request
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
    # v1.4.0 cross-device: pairing codes (hash only), paired devices, data version
    def pairing(self): return self._load("pairing.json", None)
    def save_pairing(self, rec): self._save("pairing.json", rec)
    def devices(self): return self._load("devices.json", [])
    def save_devices(self, d): self._save("devices.json", d)
    def state_meta(self): return self._load("state_meta.json",
        {"dataVersion": 1, "updatedAt": "", "updatedBy": "", "updatedByDevice": ""})
    def save_state_meta(self, m): self._save("state_meta.json", m)
    def scan_jobs(self): return self._load("scan_jobs.json", [])
    def save_scan_jobs(self, j): self._save("scan_jobs.json", j[-200:])
    def vendor_advisories(self): return self._load("vendor_advisories.json", {"meta": {}, "items": []})
    def save_vendor_advisories(self, v): self._save("vendor_advisories.json", v)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
HKCERT_URL = "https://www.hkcert.org/getrss/security-bulletin"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GHSA_URL = "https://api.github.com/advisories?per_page=100&sort=published&direction=desc"
MSRC_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
# Official/polite minimum intervals (seconds) between requests to the SAME
# source. User rate settings can slow these down, never speed them past
# the source limit. Different hosts may download in parallel.
SOURCE_MIN_INTERVAL = {"kev": 6, "epss": 6, "hkcert": 15, "nvd": 6,
                       "ghsa": 60, "msrc": 3600, "vendor": 900}
def _fetch_bytes(url, opener=None, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "ShieldPostureHK/2.1.0"})
    with (opener or urllib.request.urlopen)(req, timeout=timeout) as r:
        return r.read()
def _source_interval(settings, source):
    try:
        value = float(((settings or {}).get("rate") or {})
                      .get("sourceIntervalSec", {}).get(source, SOURCE_MIN_INTERVAL[source]))
    except Exception:
        value = SOURCE_MIN_INTERVAL[source]
    return max(SOURCE_MIN_INTERVAL[source], value)
def _retry_cfg(settings):
    rate = (settings or {}).get("rate") or {}
    try: attempts = int(rate.get("retryMax", 3))
    except Exception: attempts = 3
    try: base_min = float(rate.get("retryIntervalMin", 1))
    except Exception: base_min = 1
    return max(0, min(5, attempts)), max(0.05, min(60, base_min))
def _backoff_seconds(attempt, base_min, source=""):
    base = max(3.0, base_min * 60)
    exp = min(3600.0, base * (2 ** max(0, attempt - 1)))
    jitter = exp * 0.2 * ((hash((source, attempt)) % 100) / 100)
    return round(min(3600.0, exp + jitter), 1)
def _fetch_conditional(url, validators=None, opener=None, timeout=30,
                       settings=None, sleep=time.sleep, source=""):
    """Conditional GET (ETag/Last-Modified) with retry + exponential
    backoff. Returns (status, data_bytes, headers). 304 = unchanged,
    nothing re-downloaded. Retry-After honoured (capped)."""
    validators = validators or {}
    headers = {"User-Agent": "ShieldPostureHK/2.1.0",
               "Accept": "application/json, text/xml, */*"}
    if validators.get("etag"):
        headers["If-None-Match"] = validators["etag"]
    if validators.get("lastModified"):
        headers["If-Modified-Since"] = validators["lastModified"]
    max_retry, base_min = _retry_cfg(settings)
    attempt = 0
    while True:
        attempt += 1
        try:
            req = urllib.request.Request(url, headers=headers)
            with (opener or urllib.request.urlopen)(req, timeout=timeout) as r:
                status = getattr(r, "status", 200) or 200
                hdrs = {}
                raw_h = getattr(r, "headers", None)
                if raw_h:
                    try: hdrs = {k.lower(): v for k, v in raw_h.items()}
                    except Exception: hdrs = {}
                if status == 304:
                    return 304, b"", hdrs
                return status, r.read(), hdrs
        except urllib.error.HTTPError as e:
            if e.code == 304:
                hdrs = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
                return 304, b"", hdrs
            retryable = e.code in (408, 429, 500, 502, 503, 504)
            if not retryable or attempt > max_retry:
                raise
            wait = _backoff_seconds(attempt, base_min, source)
            try:
                ra = float((e.headers or {}).get("Retry-After", 0))
                if ra: wait = max(wait, min(3600.0, ra))
            except Exception:
                pass
            sleep(wait)
        except Exception:
            if attempt > max_retry:
                raise
            sleep(_backoff_seconds(attempt, base_min, source))
def _stamp():
    return time.strftime("%Y-%m-%dT%H:%M:%S")
def _meta_ok(sources, sid, name, stamp, count, hdrs, licence="", extra=None):
    m = dict(sources.get(sid) or {})
    m.update({"source": name, "fetchedAt": stamp, "checkedAt": stamp,
              "count": count, "lastError": "", "attempts": 0, "nextRetryAt": ""})
    if licence: m["licence"] = licence
    if hdrs.get("etag"): m["etag"] = hdrs["etag"]
    if hdrs.get("last-modified"): m["lastModified"] = hdrs["last-modified"]
    if extra: m.update(extra)
    sources[sid] = m
    return m
def _meta_304(sources, sid, name, stamp, hdrs):
    m = dict(sources.get(sid) or {})
    m.update({"source": name, "checkedAt": stamp, "lastError": "",
              "attempts": 0, "nextRetryAt": ""})
    m.setdefault("fetchedAt", ""); m.setdefault("count", 0)
    if hdrs.get("etag"): m["etag"] = hdrs["etag"]
    if hdrs.get("last-modified"): m["lastModified"] = hdrs["last-modified"]
    sources[sid] = m
    return m.get("count", 0)
def _meta_err(sources, sid, name, stamp, err, settings):
    m = dict(sources.get(sid) or {})
    attempts = int(m.get("attempts") or 0) + 1
    _, base_min = _retry_cfg(settings)
    wait = _backoff_seconds(attempts, base_min, sid)
    m.update({"source": name, "checkedAt": stamp, "attempts": attempts,
              "lastError": str(err)[:160],
              "nextRetryAt": time.strftime("%Y-%m-%dT%H:%M:%S",
                                            time.localtime(time.time() + wait))})
    m.setdefault("fetchedAt", ""); m.setdefault("count", 0)
    sources[sid] = m
    return "error: " + str(err)[:160]
def _validators(sources, sid):
    m = sources.get(sid) or {}
    return {"etag": m.get("etag", ""), "lastModified": m.get("lastModified", "")}
def fetch_intel_sources(store, opener=None, settings=None, sleep=time.sleep):
    """v2.1.0: central machine downloads official intel INTO the intranet
    and distributes it locally; asset lists never leave. Sources run in
    PARALLEL (different hosts), each with conditional requests so only
    changed data downloads, retry with backoff, and NVD incremental
    date-window pagination with a resumable cursor. EPSS waits only for
    KEV so scores can be filtered to relevant CVEs. Each source keeps
    old data on failure. Returns (any_ok, {source: count-or-error})."""
    import concurrent.futures, urllib.parse
    old = store.intel() or {}
    sources = dict(old.get("sources") or {})
    state = {"items": old.get("items") or [], "epss": dict(old.get("epss") or {}),
             "bulletins": old.get("bulletins") or [],
             "nvd": old.get("nvd") or [], "ghsa": old.get("ghsa") or [],
             "msrc": old.get("msrc") or []}
    results = {}
    stamp = _stamp()
    lock = threading.Lock()
    def do_kev():
        try:
            status, data, hdrs = _fetch_conditional(
                KEV_URL, _validators(sources, "kev"), opener, settings=settings,
                sleep=sleep, source="kev")
            if status == 304:
                with lock: results["kev"] = _meta_304(sources, "kev", "CISA KEV", stamp, hdrs)
                return
            raw = json.loads(data.decode("utf-8"))
            state["items"] = raw.get("vulnerabilities", [])
            products = len({(v.get("vendorProject"), v.get("product")) for v in state["items"]})
            with lock:
                _meta_ok(sources, "kev", "CISA KEV", stamp, len(state["items"]), hdrs,
                         "CC0 1.0", {"products": products})
                results["kev"] = len(state["items"])
        except Exception as e:
            with lock: results["kev"] = _meta_err(sources, "kev", "CISA KEV", stamp, e, settings)
    def do_epss():
        try:
            status, data, hdrs = _fetch_conditional(
                EPSS_URL, _validators(sources, "epss"), opener, settings=settings,
                sleep=sleep, source="epss")
            if status == 304:
                with lock: results["epss"] = _meta_304(sources, "epss", "FIRST EPSS", stamp, hdrs)
                return
            try: text = gzip.decompress(data).decode("utf-8", "ignore")
            except Exception: text = data.decode("utf-8", "ignore")
            wanted = {str(v.get("cveID", "")).upper() for v in state["items"] if v.get("cveID")}
            fresh = {}
            for line in text.splitlines():
                if not line or line.startswith("#") or line.lower().startswith("cve,"):
                    continue
                cells = line.split(",")
                if len(cells) >= 3 and cells[0].strip().upper() in wanted:
                    try:
                        fresh[cells[0].strip().upper()] = {
                            "epss": float(cells[1]), "percentile": float(cells[2])}
                    except ValueError:
                        pass
            if fresh: state["epss"] = fresh
            with lock:
                _meta_ok(sources, "epss", "FIRST EPSS", stamp, len(state["epss"]), hdrs,
                         "free public, no registration")
                results["epss"] = len(state["epss"])
        except Exception as e:
            with lock: results["epss"] = _meta_err(sources, "epss", "FIRST EPSS", stamp, e, settings)
    def do_hkcert():
        try:
            status, data, hdrs = _fetch_conditional(
                HKCERT_URL, _validators(sources, "hkcert"), opener, settings=settings,
                sleep=sleep, source="hkcert")
            if status == 304:
                with lock: results["hkcert"] = _meta_304(sources, "hkcert", "HKCERT", stamp, hdrs)
                return
            xml = data.decode("utf-8", "ignore")
            fresh_bulletins = []
            for chunk in re.split(r"<item[ >]", xml)[1:]:
                def tag(name, chunk=chunk):
                    m = re.search(r"<" + name + r">(?:<!\[CDATA\[)?([\s\S]*?)(?:\]\]>)?</" + name + r">", chunk)
                    return re.sub(r"<[^>]+>", "", m.group(1)).strip() if m else ""
                title = tag("title")
                if title:
                    cves = sorted(set(c.upper() for c in re.findall(r"CVE-\d{4}-\d+", title + chunk, re.I)))
                    fresh_bulletins.append({"title": title, "link": tag("link"),
                                            "pubDate": tag("pubDate"), "cves": cves})
            if fresh_bulletins: state["bulletins"] = fresh_bulletins
            with lock:
                _meta_ok(sources, "hkcert", "HKCERT", stamp, len(state["bulletins"]), hdrs,
                         "HKCERT-created content CC 3.0 HK; third-party excluded")
                results["hkcert"] = len(state["bulletins"])
        except Exception as e:
            with lock: results["hkcert"] = _meta_err(sources, "hkcert", "HKCERT", stamp, e, settings)
    def do_nvd():
        # Incremental: only CVEs modified since last success (1-day overlap,
        # NVD window capped at 120 days), paged with a resumable cursor.
        try:
            m = sources.get("nvd") or {}
            now = datetime.datetime.now(datetime.timezone.utc)
            last = m.get("fetchedAt") or ""
            try:
                start = datetime.datetime.fromisoformat(last.replace("Z", "+00:00")) - datetime.timedelta(days=1)
                if start.tzinfo is None: start = start.replace(tzinfo=datetime.timezone.utc)
            except Exception:
                start = now - datetime.timedelta(days=7)
            start = max(start, now - datetime.timedelta(days=119))
            cursor = m.get("cursor") or {}
            start_iso = start.strftime("%Y-%m-%dT%H:%M:%S.000")
            index = int(cursor.get("startIndex") or 0) if cursor.get("lastModStart") == start_iso else 0
            by_id = {str(x.get("id")): x for x in state["nvd"]}
            total = None; pages = 0
            while pages < 5:  # cap per run; cursor resumes next run
                q = urllib.parse.urlencode({
                    "lastModStartDate": start_iso,
                    "lastModEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
                    "resultsPerPage": 200, "startIndex": index})
                if pages: sleep(_source_interval(settings, "nvd"))
                status, data, hdrs = _fetch_conditional(
                    NVD_URL + "?" + q, {}, opener, settings=settings,
                    sleep=sleep, source="nvd")
                raw = json.loads(data.decode("utf-8"))
                total = raw.get("totalResults", 0)
                for item in raw.get("vulnerabilities") or []:
                    cve = item.get("cve") or {}
                    if cve.get("id"):
                        by_id[cve["id"]] = {"id": cve["id"],
                            "published": cve.get("published", ""),
                            "lastModified": cve.get("lastModified", "")}
                index += raw.get("resultsPerPage") or len(raw.get("vulnerabilities") or [])
                pages += 1
                if index >= (total or 0) or not raw.get("vulnerabilities"):
                    index = 0; break
            state["nvd"] = list(by_id.values())[-5000:]
            with lock:
                _meta_ok(sources, "nvd", "NVD API 2.0", stamp, len(state["nvd"]), {},
                         "NVD Terms of Use; no-key 5 req/30s",
                         {"cursor": {"lastModStart": start_iso, "startIndex": index},
                          "windowTotal": total})
                results["nvd"] = len(state["nvd"])
        except Exception as e:
            with lock:
                results["nvd"] = _meta_err(sources, "nvd", "NVD API 2.0", stamp, e, settings)
                # keep cursor so the next run resumes mid-pagination
                if "cursor" in (sources.get("nvd") or {}):
                    pass
    def do_ghsa():
        try:
            status, data, hdrs = _fetch_conditional(
                GHSA_URL, _validators(sources, "ghsa"), opener, settings=settings,
                sleep=sleep, source="ghsa")
            if status == 304:
                with lock: results["ghsa"] = _meta_304(sources, "ghsa", "GitHub Advisory Database", stamp, hdrs)
                return
            raw = json.loads(data.decode("utf-8"))
            items = raw if isinstance(raw, list) else []
            state["ghsa"] = [{"id": x.get("cve_id") or x.get("ghsa_id"),
                              "ghsaId": x.get("ghsa_id"), "summary": x.get("summary", ""),
                              "severity": x.get("severity", ""),
                              "publishedAt": x.get("published_at", ""),
                              "url": x.get("html_url", "")} for x in items][:500]
            with lock:
                _meta_ok(sources, "ghsa", "GitHub Advisory Database", stamp,
                         len(state["ghsa"]), hdrs, "CC BY 4.0")
                results["ghsa"] = len(state["ghsa"])
        except Exception as e:
            with lock: results["ghsa"] = _meta_err(sources, "ghsa", "GitHub Advisory Database", stamp, e, settings)
    def do_msrc():
        try:
            status, data, hdrs = _fetch_conditional(
                MSRC_URL, _validators(sources, "msrc"), opener, settings=settings,
                sleep=sleep, source="msrc")
            if status == 304:
                with lock: results["msrc"] = _meta_304(sources, "msrc", "Microsoft MSRC", stamp, hdrs)
                return
            raw = json.loads(data.decode("utf-8", "ignore"))
            rows = raw.get("value") or []
            state["msrc"] = [{"id": r.get("ID") or r.get("id"),
                              "title": r.get("DocumentTitle", ""),
                              "date": str(r.get("InitialReleaseDate") or "")[:40],
                              "url": r.get("CvrfUrl", "")} for r in rows][:200]
            with lock:
                _meta_ok(sources, "msrc", "Microsoft MSRC", stamp, len(state["msrc"]), hdrs,
                         "public API, no key")
                results["msrc"] = len(state["msrc"])
        except Exception as e:
            with lock: results["msrc"] = _meta_err(sources, "msrc", "Microsoft MSRC", stamp, e, settings)
    try:
        concurrency = int(((settings or {}).get("rate") or {}).get("concurrency", 3))
    except Exception:
        concurrency = 3
    concurrency = max(1, min(4, concurrency))
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        kev_f = pool.submit(do_kev)
        others = [pool.submit(fn) for fn in (do_hkcert, do_nvd, do_ghsa, do_msrc)]
        kev_f.result()
        epss_f = pool.submit(do_epss)  # after KEV so scores filter to KEV CVEs
        for f in others + [epss_f]:
            f.result()
    meta = sources.get("kev") or {"source": "CISA KEV", "fetchedAt": "", "count": len(state["items"])}
    store.save_intel({"meta": meta, "items": state["items"], "sources": sources,
                      "epss": state["epss"], "bulletins": state["bulletins"],
                      "nvd": state["nvd"], "ghsa": state["ghsa"], "msrc": state["msrc"],
                      "assetsUploaded": False, "updatedAt": stamp})
    store.audit("system", "intel_update",
                " ".join(f"{k}={v}" for k, v in sorted(results.items()))[:300])
    return any(isinstance(v, int) for v in results.values()), results
def fetch_intel(store, opener=None, settings=None, sleep=time.sleep):
    """Backward-compatible wrapper: (ok, KEV count or error summary)."""
    ok, results = fetch_intel_sources(store, opener=opener, settings=settings, sleep=sleep)
    if isinstance(results.get("kev"), int):
        return True, results["kev"]
    return ok, results
def intel_offline_pack(store):
    """One-click offline pack from the central machine for branches with
    no external network: intel + source meta/validators, no assets."""
    intel = store.intel() or {}
    adv = store.vendor_advisories() or {}
    return {"app": "ShieldPostureHK", "kind": "offline-intel-pack", "packVersion": 3,
            "version": "2.1.0", "generatedAt": _stamp(),
            "sources": intel.get("sources") or {},
            "kev": intel.get("items") or [], "epss": intel.get("epss") or {},
            "bulletins": intel.get("bulletins") or [], "nvd": intel.get("nvd") or [],
            "ghsa": intel.get("ghsa") or [], "msrc": intel.get("msrc") or [],
            "vendorAdvisories": adv.get("items") or [],
            "containsAssets": False, "containsSecrets": False,
            "assetsUploaded": False}


# ---------- v1.6.0 vendor advisory centre (central download only) ----------
# Only official feeds verified 2026-12-19 are fetched by the central machine.
# Vendors without an official feed stay subscription/manual in the WebApp;
# they are never pretended to be connected. Asset lists never leave.
VENDOR_FEEDS = {
    "microsoft": ("Microsoft MSRC", "https://api.msrc.microsoft.com/cvrf/v3.0/updates"),
    "google_chrome": ("Google Chrome Releases", "https://chromereleases.googleblog.com/feeds/posts/default"),
    "fortinet": ("Fortinet FortiGuard PSIRT", "https://filestore.fortinet.com/fortiguard/rss/ir.xml"),
    "paloalto": ("Palo Alto Networks", "https://security.paloaltonetworks.com/rss.xml"),
    "cisco": ("Cisco PSIRT", "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"),
    "synology": ("Synology", "https://www.synology.com/api/rssfeed/security/en-global"),
    "qnap": ("QNAP", "https://www.qnap.com/en/security-advisory/feed"),
    "ubiquiti": ("Ubiquiti", "https://community.ui.com/rss/releases/Security/f3f45fa2-1784-4594-b48d-28baf317b208"),
    "ubuntu": ("Ubuntu USN", "https://ubuntu.com/security/notices/rss.xml"),
    "redhat": ("Red Hat RHSA", "https://access.redhat.com/security/data/metrics/rhsa.rss"),
    "hkcert": ("HKCERT", HKCERT_URL),
}
def _xml_text(chunk, names):
    for name in names:
        m = re.search(r"<" + name + r"(?:\s[^>]*)?>(?:<!\[CDATA\[)?([\s\S]*?)(?:\]\]>)?</" + name + r">", chunk, re.I)
        if m:
            return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", m.group(1))).strip()
    return ""
def parse_vendor_feed(vendor_id, source_name, text):
    items = []
    chunks = re.split(r"<(?:item|entry)(?:\s|>)", text or "")[1:]
    for chunk in chunks[:200]:
        title = _xml_text(chunk, ["title"])
        if not title:
            continue
        link = _xml_text(chunk, ["link", "guid", "id"])
        if not link.startswith("http"):
            m = re.search(r'<link[^>]+href=["\']([^"\']+)', chunk, re.I)
            link = m.group(1) if m else ""
        date = _xml_text(chunk, ["pubDate", "published", "updated", "date"])[:40]
        summary = _xml_text(chunk, ["description", "summary", "content"])[:1000]
        cves = sorted(set(c.upper() for c in re.findall(r"CVE-\d{4}-\d+", title + " " + summary, re.I)))
        fixed = ""
        m = re.search(r"(?:fixed|upgrade to|update to|修補|升級至)\D{0,30}(\d+(?:\.\d+){1,4})", title + " " + summary, re.I)
        if m: fixed = m.group(1)
        sev = "medium"
        low = (title + " " + summary).lower()
        if "critical" in low: sev = "critical"
        elif "high" in low: sev = "high"
        elif "low" in low: sev = "low"
        items.append({"id": link or title, "vendor": vendor_id, "title": title,
                      "date": date, "severity": sev, "cves": cves,
                      "affected": [title], "fixedVersion": fixed, "url": link,
                      "source": source_name, "summary": summary})
    return items
def fetch_vendor_advisories(store, vendor_ids=None, opener=None, settings=None, sleep=time.sleep):
    """Download official vendor advisories INTO the intranet for local
    matching. Respects schedule/rate centre vendor interval (min 900s
    between vendors by default setting). Old data kept on failure."""
    old = store.vendor_advisories() or {}
    items = list(old.get("items") or [])
    meta = dict(old.get("meta") or {})
    wanted = [v for v in (vendor_ids or list(VENDOR_FEEDS)) if v in VENDOR_FEEDS]
    results = {}
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S")
    for i, vendor_id in enumerate(wanted):
        if i:
            sleep(_source_interval(settings, "vendor"))
        source_name, url = VENDOR_FEEDS[vendor_id]
        try:
            _vstatus, _vdata, _vhdrs = _fetch_conditional(
                url, _validators(meta, vendor_id), opener, settings=settings,
                sleep=sleep, source="vendor")
            if _vstatus == 304:
                results[vendor_id] = _meta_304(meta, vendor_id, source_name, stamp, _vhdrs)
                continue
            text = _vdata.decode("utf-8", "ignore")
            fresh = parse_vendor_feed(vendor_id, source_name, text)
            if vendor_id == "microsoft" and not fresh:
                # MSRC /updates is JSON/XML list of bulletins, not RSS.
                try:
                    data = json.loads(text)
                    for row in (data.get("value") or [])[:50]:
                        fresh.append({"id": row.get("ID") or row.get("id") or row.get("DocumentTitle", ""),
                            "vendor": vendor_id, "title": row.get("DocumentTitle") or row.get("ID") or "MSRC update",
                            "date": str(row.get("InitialReleaseDate") or "")[:40],
                            "severity": "medium", "cves": [], "affected": ["Microsoft Windows"],
                            "fixedVersion": "", "url": row.get("CvrfUrl") or "https://msrc.microsoft.com/update-guide",
                            "source": source_name, "summary": ""})
                except Exception:
                    pass
            keys = {(x.get("vendor"), x.get("id") or x.get("url") or x.get("title")) for x in items}
            added = 0
            for item in fresh:
                key = (item.get("vendor"), item.get("id") or item.get("url") or item.get("title"))
                if key not in keys:
                    items.append(item); keys.add(key); added += 1
            _meta_ok(meta, vendor_id, source_name, stamp, len(fresh), _vhdrs,
                     extra={"added": added, "url": url})
            results[vendor_id] = len(fresh)
        except Exception as e:
            results[vendor_id] = _meta_err(meta, vendor_id, source_name, stamp, e, settings)
            meta[vendor_id]["url"] = url
    store.save_vendor_advisories({"meta": meta, "items": items[-1000:],
                                  "assetsUploaded": False})
    return any(isinstance(v, int) for v in results.values()), results

def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]; s.close(); return ip
    except Exception:
        return "127.0.0.1"

PAIRING_TTL_SECONDS = 10 * 60
PAIRING_CHARS = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
def pairing_code_hash(code):
    return hashlib.sha256(("sp-pair:" + str(code).strip().upper()).encode()).hexdigest()
def issue_pairing(store, username, now=None):
    """One-time pairing code: 10-min expiry, single use, only hash stored."""
    now = time.time() if now is None else now
    code = "".join(secrets.choice(PAIRING_CHARS) for _ in range(8))
    rec = {"codeHash": pairing_code_hash(code), "createdBy": username,
           "createdAt": now, "expiresAt": now + PAIRING_TTL_SECONDS, "used": False}
    store.save_pairing(rec)
    return code, rec
def redeem_pairing(store, code, now=None):
    """Returns (ok, reason). Marks used on success so it cannot be reused."""
    now = time.time() if now is None else now
    rec = store.pairing()
    if not rec: return False, "no_code"
    if rec.get("used"): return False, "already_used"
    if now > rec.get("expiresAt", 0): return False, "expired"
    if not hmac.compare_digest(pairing_code_hash(code), rec.get("codeHash", "")):
        return False, "wrong_code"
    rec["used"] = True; rec["usedAt"] = now
    store.save_pairing(rec)
    return True, "paired"
def register_device(store, username, device_id, name, dtype, now=None):
    """Register/refresh a paired device. Returns (device, is_new)."""
    now = time.time() if now is None else now
    devices = store.devices()
    for d in devices:
        if d.get("id") == device_id:
            d["lastSeen"] = now
            if name: d["name"] = name
            if dtype: d["type"] = dtype
            store.save_devices(devices)
            return d, False
    dev = {"id": device_id or ("dev-" + secrets.token_hex(5)), "name": name or "未命名裝置",
           "type": dtype if dtype in ("desktop", "ipad", "tablet", "phone") else "desktop",
           "username": username, "pairedAt": now, "lastSeen": now, "revoked": False}
    devices.append(dev); store.save_devices(devices)
    return dev, True
def revoke_device(store, device_id, now=None):
    now = time.time() if now is None else now
    devices = store.devices(); hit = None
    for d in devices:
        if d.get("id") == device_id:
            d["revoked"] = True; d["revokedAt"] = now; hit = d
    if hit: store.save_devices(devices)
    return hit
def device_revoked(store, device_id):
    return any(d.get("id") == device_id and d.get("revoked") for d in store.devices())
def strip_credentials(o):
    if isinstance(o, dict):
        return {k: strip_credentials(v) for k, v in o.items()
                if not any(x in k.lower() for x in ("password", "apikey", "api_key", "token", "secret"))}
    if isinstance(o, list): return [strip_credentials(x) for x in o]
    return o


# ---------- v1.6.0 scheduled detection jobs (central, unattended) ----------
# Central server creates jobs on schedule; collectors/clients inside the
# institution claim and complete them. The server also does local intel
# matching on stored data. It never reaches into devices by itself and
# never stores collector credentials.
def _scan_task(state):
    settings = (state or {}).get("scheduleSettings") or {}
    task = ((settings.get("tasks") or {}).get("scan") or {})
    rate = settings.get("rate") or {}
    return task, rate
def _occurrence(task, now, previous=True):
    if not task or task.get("enabled") is False or task.get("freq") in (None, "manual"):
        return None
    at = now or datetime.datetime.now()
    hh, mm = (str(task.get("time") or "16:30").split(":") + ["0"])[:2]
    cand = at.replace(hour=int(hh or 0), minute=int(mm or 0), second=0, microsecond=0)
    freq = task.get("freq")
    if freq == "hourly":
        cand = at.replace(minute=int(mm or 0), second=0, microsecond=0)
        if previous and cand > at: cand -= datetime.timedelta(hours=1)
        if not previous and cand <= at: cand += datetime.timedelta(hours=1)
    elif freq == "daily":
        if previous and cand > at: cand -= datetime.timedelta(days=1)
        if not previous and cand <= at: cand += datetime.timedelta(days=1)
    elif freq == "weekly":
        weekday = int(task.get("weekday") or 1)  # JS: 0=Sun..6=Sat
        py_weekday = (weekday + 6) % 7          # Python: 0=Mon..6=Sun
        diff = (cand.weekday() - py_weekday) % 7
        cand -= datetime.timedelta(days=diff)
        if previous and cand > at: cand -= datetime.timedelta(days=7)
        if not previous and cand <= at: cand += datetime.timedelta(days=7)
    elif freq == "monthly":
        cand = cand.replace(day=1)
        if previous and cand > at:
            cand = (cand - datetime.timedelta(days=1)).replace(day=1)
        if not previous and cand <= at:
            cand = (cand + datetime.timedelta(days=32)).replace(day=1)
    else:
        return None
    return cand
def _scoped_assets(state, scope, scope_id):
    assets = state.get("assets") or []
    if scope == "room":
        return [a for a in assets if a.get("roomId") == scope_id]
    if scope == "vlan":
        return [a for a in assets if str(a.get("vlanId") or "") == str(scope_id or "")]
    if scope == "virtualization":
        return [a for a in assets if a.get("type") in ("host", "vm", "container", "vdi")]
    if scope == "cloud":
        return [a for a in assets if a.get("type") in ("cloud", "web")]
    if scope == "network":
        return [a for a in assets if a.get("networkId") == scope_id
                or a.get("collectorNetwork") == scope_id]
    if scope == "ssid":
        return [a for a in assets if a.get("ssid") == scope_id]
    return list(assets)
def create_scan_job(store, trigger="schedule", now=None, scope=None, scope_id=None):
    at = now or datetime.datetime.now()
    state = store.state() or {}
    task, rate = _scan_task(state)
    sched = state.get("scheduledScan") or {}
    scope = scope or sched.get("scope") or "all"
    scope_id = scope_id if scope_id is not None else (sched.get("scopeId") or "")
    prev = _occurrence(task, at, previous=True)
    occurrence = (prev or at).strftime("%Y-%m-%dT%H:%M")
    jobs = store.scan_jobs()
    for job in jobs:
        if job.get("occurrence") == occurrence and job.get("scope") == scope \
                and (job.get("scopeId") or "") == (scope_id or "") \
                and job.get("status") in ("pending_collectors", "claimed", "done"):
            return job, False
    assets = _scoped_assets(state, scope, scope_id)
    intel = store.intel() or {}
    kev_ids = {str(x.get("cveID") or x.get("id") or "") for x in intel.get("items") or []}
    related_kev = [v for v in state.get("vulns") or []
                   if v.get("kev") or str(v.get("id")) in kev_ids]
    job = {
        "id": "job-" + secrets.token_hex(6), "occurrence": occurrence,
        "createdAt": at.isoformat(timespec="seconds"), "trigger": trigger,
        "scope": scope, "scopeId": scope_id, "collectorNetwork": scope_id if scope in ("network", "ssid") else "", "status": "pending_collectors",
        "attempts": 0, "maxRetries": int(rate.get("retryMax", 3)),
        "retryIntervalMin": int(rate.get("retryIntervalMin", 30)),
        "nextRetryAt": at.isoformat(timespec="seconds"),
        "intensity": rate.get("scanIntensity") or "gentle",
        "serverMatching": {
            "assetCount": len(assets), "relatedKev": len(related_kev),
            "wifiAps": len(((state.get("wifi") or {}).get("aps") or [])),
            "cloudSnapshots": len(state.get("cloudSnapshots") or []),
            "intelSources": list((intel.get("sources") or {}).keys())},
        "claimedBy": "", "result": None}
    jobs.append(job); store.save_scan_jobs(jobs)
    store.audit("system", "scan_job_created", f"{job['id']} {scope} {trigger}")
    return job, True
def claim_scan_job(store, collector_id, now=None, collector_network=""):
    at = now or datetime.datetime.now()
    jobs = store.scan_jobs()
    for job in jobs:
        if job.get("status") == "pending_collectors" and \
                (not job.get("collectorNetwork") or not collector_network or
                 job.get("collectorNetwork") == collector_network) and \
                (job.get("nextRetryAt") or "") <= at.isoformat(timespec="seconds"):
            job["status"] = "claimed"; job["claimedBy"] = collector_id or "collector"
            job["claimedAt"] = at.isoformat(timespec="seconds")
            job["attempts"] = int(job.get("attempts") or 0) + 1
            store.save_scan_jobs(jobs)
            store.audit(collector_id or "collector", "scan_job_claimed", job["id"])
            return job
    return None
def complete_scan_job(store, job_id, success, summary=None, now=None):
    at = now or datetime.datetime.now()
    jobs = store.scan_jobs(); hit = None
    for job in jobs:
        if job.get("id") == job_id:
            hit = job; break
    if not hit:
        return None
    summary = strip_credentials(summary or {})
    if success:
        hit["status"] = "done"; hit["finishedAt"] = at.isoformat(timespec="seconds")
        hit["result"] = summary
        state = store.state() or {}
        sched = state.get("scheduledScan") or {}
        record = {"id": hit["id"], "startedAt": hit.get("createdAt"),
                  "finishedAt": hit["finishedAt"], "scope": hit.get("scope"),
                  "scopeId": hit.get("scopeId") or "", "trigger": hit.get("trigger"),
                  "status": "success", "score": summary.get("score"),
                  "findings": summary.get("findings")}
        sched["records"] = ((sched.get("records") or []) + [record])[-100:]
        sched["lastRun"] = hit["finishedAt"]; sched["lastSuccess"] = hit["finishedAt"]
        sched["lastResult"] = "success"
        state["scheduledScan"] = sched
        if hit.get("scope") == "network" and hit.get("scopeId"):
            schedules = state.get("networkSchedules") or []
            for row in schedules:
                if row.get("networkId") == hit.get("scopeId"):
                    row["lastRun"] = hit["finishedAt"]
                    row["lastSuccess"] = hit["finishedAt"]
                    row["lastResult"] = "success"
            state["networkSchedules"] = schedules
        if summary.get("score") is not None:
            hist = state.get("scanHistory") or []
            hist.append({"date": hit["finishedAt"][:10], "score": summary.get("score")})
            state["scanHistory"] = hist[-60:]
        store.save_state(strip_credentials(state))
    else:
        hit["result"] = summary
        if int(hit.get("attempts") or 0) > int(hit.get("maxRetries") or 0):
            hit["status"] = "failed"
        else:
            hit["status"] = "pending_collectors"
            hit["nextRetryAt"] = (at + datetime.timedelta(
                minutes=int(hit.get("retryIntervalMin") or 30))).isoformat(timespec="seconds")
    store.save_scan_jobs(jobs)
    store.audit("system", "scan_job_done" if success else "scan_job_failed", job_id)
    return hit
def scan_schedule_status(store, now=None):
    at = now or datetime.datetime.now()
    state = store.state() or {}
    task, rate = _scan_task(state)
    sched = state.get("scheduledScan") or {}
    prev = _occurrence(task, at, previous=True)
    nxt = _occurrence(task, at, previous=False)
    last_success = sched.get("lastSuccess") or ""
    grace = int(sched.get("graceMinutes") or 60)
    status = "ok"
    if not task or task.get("enabled") is False or task.get("freq") in (None, "manual"):
        status = "manual"
    elif prev and (not last_success or last_success < prev.isoformat(timespec="seconds")):
        status = "missed" if (at - prev).total_seconds() > grace * 60 else "due"
    return {"status": status, "missed": status == "missed", "due": status == "due",
            "previousRun": prev.isoformat(timespec="seconds") if prev else None,
            "nextRun": nxt.isoformat(timespec="seconds") if nxt else None,
            "lastSuccess": last_success or None,
            "scope": sched.get("scope") or "all", "scopeId": sched.get("scopeId") or "",
            "intensity": rate.get("scanIntensity") or "gentle",
            "jobs": store.scan_jobs()[-20:],
            "centralUnattended": True, "standaloneBackground": False,
            "networks": (store.state() or {}).get("networks") or [],
            "networkSchedules": (store.state() or {}).get("networkSchedules") or [],
            "vendorAdvisoryCount": len((store.vendor_advisories() or {}).get("items") or [])}
def scan_scheduler(store, check_seconds=60):
    """Unattended central scheduling: create a job when due; collectors
    inside the institution claim it. Missed runs stay visible as missed."""
    while True:
        try:
            status = scan_schedule_status(store)
            if status["status"] in ("due", "missed"):
                create_scan_job(store, trigger="schedule")
        except Exception:
            pass
        time.sleep(check_seconds)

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
                return self._send(200, {"ok": True, "app": "ShieldPostureHK", "version": "2.1.0"})
            if path == "/qr.svg":
                sys.path.insert(0, str(Path(__file__).resolve().parent))
                import qr
                url = f"http://{lan_ip()}:{self.server.server_port}/"
                return self._send(200, qr.to_svg(url).encode(), "image/svg+xml")
            if path.startswith("/api/"):
                user = self._user()
                if not user: return self._send(401, {"error": "login required / session locked"})
                if path == "/api/state":
                    meta = store.state_meta()
                    return self._send(200, {"state": scope_filter(store.state(), user),
                        "dataVersion": meta["dataVersion"], "updatedAt": meta["updatedAt"],
                        "updatedBy": meta["updatedBy"], "updatedByDevice": meta["updatedByDevice"]})
                if path == "/api/devices":
                    return self._send(200, {"devices": store.devices(),
                        "dataVersion": store.state_meta()["dataVersion"]})
                if path == "/api/scan-jobs":
                    return self._send(200, scan_schedule_status(store))
                if path == "/api/intel":
                    return self._send(200, store.intel())
                if path == "/api/intel/offline-pack":
                    store.audit(user["username"], "intel_offline_pack", "")
                    return self._send(200, intel_offline_pack(store))
                if path == "/api/vendor-advisories":
                    return self._send(200, store.vendor_advisories())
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
                device_id = body.get("deviceId") or ""
                if device_id and device_revoked(store, device_id):
                    store.audit(body["username"], "login_revoked_device", device_id)
                    return self._send(403, {"error": "device revoked"})
                tok = secrets.token_urlsafe(32)
                user = {"username": body["username"], "role": rec["role"],
                        "departments": rec.get("departments", []), "roomIds": rec.get("roomIds", [])}
                is_new = False
                if device_id:
                    dev, is_new = register_device(store, body["username"], device_id,
                        body.get("deviceName", ""), body.get("deviceType", ""))
                    user["deviceId"] = dev["id"]
                SESSIONS[tok] = {"user": user, "last": time.time()}
                store.audit(user["username"], "new_device_login" if is_new else "login",
                            device_id or "")
                return self._send(200, {"token": tok, "role": rec["role"],
                    "idleLockSeconds": IDLE_LOCK_SECONDS, "newDevice": is_new,
                    "dataVersion": store.state_meta()["dataVersion"]})
            if path == "/api/pairing/redeem":
                users = store.users(); rec = users.get(body.get("username", ""))
                if not rec or not verify_password(body.get("password", ""), rec["pw"]):
                    store.audit(body.get("username", "?"), "pairing_login_failed")
                    return self._send(401, {"error": "invalid credentials"})
                ok, reason = redeem_pairing(store, body.get("code", ""))
                if not ok:
                    store.audit(body["username"], "pairing_failed", reason)
                    return self._send(400, {"error": reason})
                dev, _ = register_device(store, body["username"], body.get("deviceId", ""),
                    body.get("deviceName", ""), body.get("deviceType", ""))
                tok = secrets.token_urlsafe(32)
                user = {"username": body["username"], "role": rec["role"],
                        "departments": rec.get("departments", []), "roomIds": rec.get("roomIds", []),
                        "deviceId": dev["id"]}
                SESSIONS[tok] = {"user": user, "last": time.time()}
                store.audit(body["username"], "device_paired", dev["id"])
                return self._send(200, {"token": tok, "role": rec["role"], "device": dev,
                    "idleLockSeconds": IDLE_LOCK_SECONDS,
                    "dataVersion": store.state_meta()["dataVersion"]})
            user = self._user()
            if not user: return self._send(401, {"error": "login required / session locked"})
            if path == "/api/logout":
                tok = (self.headers.get("Authorization") or "").replace("Bearer ", "")
                SESSIONS.pop(tok, None); store.audit(user["username"], "logout")
                return self._send(200, {"ok": True})
            if path == "/api/pairing/issue":
                if not can(user["role"], "write"):
                    return self._send(403, {"error": "forbidden"})
                code, rec = issue_pairing(store, user["username"])
                store.audit(user["username"], "pairing_issued")
                url = f"http://{lan_ip()}:{self.server.server_port}/?pair={code}"
                svg = ""
                try:
                    sys.path.insert(0, str(Path(__file__).resolve().parent))
                    import qr; svg = qr.to_svg(url)
                except Exception:
                    svg = ""
                return self._send(200, {"code": code, "expiresAt": rec["expiresAt"],
                    "ttlSeconds": PAIRING_TTL_SECONDS, "url": url, "qrSvg": svg})
            if path == "/api/devices/revoke":
                if not can(user["role"], "manage_users"):
                    return self._send(403, {"error": "forbidden"})
                hit = revoke_device(store, body.get("deviceId", ""))
                if not hit: return self._send(404, {"error": "device not found"})
                for tok in [t for t, sess in SESSIONS.items()
                            if sess["user"].get("deviceId") == hit["id"]]:
                    del SESSIONS[tok]
                store.audit(user["username"], "device_revoked", hit["id"])
                return self._send(200, {"ok": True, "device": hit})
            if path == "/api/state":
                if not (can(user["role"], "write") or can(user["role"], "write_scope")):
                    return self._send(403, {"error": "forbidden"})
                meta = store.state_meta()
                wrapped = isinstance(body, dict) and "state" in body and "baseVersion" in body
                incoming = body["state"] if wrapped else body
                base = body.get("baseVersion") if wrapped else None
                # conflict: someone else saved since this device last synced.
                # Never silently overwrite — client must let the user choose.
                if wrapped and base is not None and base < meta["dataVersion"] \
                        and not body.get("force"):
                    store.audit(user["username"], "state_conflict",
                                f"base={base} server={meta['dataVersion']}")
                    return self._send(409, {"error": "conflict",
                        "serverVersion": meta["dataVersion"], "updatedAt": meta["updatedAt"],
                        "updatedBy": meta["updatedBy"],
                        "updatedByDevice": meta["updatedByDevice"]})
                store.save_state(strip_credentials(incoming))
                meta = {"dataVersion": meta["dataVersion"] + 1,
                        "updatedAt": time.strftime("%Y-%m-%dT%H:%M:%S"),
                        "updatedBy": user["username"],
                        "updatedByDevice": body.get("deviceId", "") if wrapped else ""}
                store.save_state_meta(meta)
                store.audit(user["username"], "state_save", f"v{meta['dataVersion']}")
                return self._send(200, {"ok": True, "dataVersion": meta["dataVersion"],
                    "updatedAt": meta["updatedAt"]})
            if path == "/api/users":
                if not can(user["role"], "manage_users"): return self._send(403, {"error": "forbidden"})
                if body.get("role") not in ROLES or not body.get("username") or not body.get("password"):
                    return self._send(400, {"error": "username/password/role required"})
                users = store.users()
                users[body["username"]] = {"pw": hash_password(body["password"]), "role": body["role"],
                    "departments": body.get("departments", []), "roomIds": body.get("roomIds", [])}
                store.save_users(users); store.audit(user["username"], "user_upsert", body["username"])
                return self._send(200, {"ok": True})
            if path == "/api/scan-jobs/run":
                if not can(user["role"], "write"): return self._send(403, {"error": "forbidden"})
                job, created = create_scan_job(store, trigger="manual",
                    scope=body.get("scope"), scope_id=body.get("scopeId"))
                store.audit(user["username"], "scan_job_run", job["id"])
                return self._send(200, {"ok": True, "created": created, "job": job,
                    "status": scan_schedule_status(store)})
            if path == "/api/scan-jobs/claim":
                if not (can(user["role"], "write") or can(user["role"], "write_scope")):
                    return self._send(403, {"error": "forbidden"})
                job = claim_scan_job(store, body.get("collectorId") or user["username"], collector_network=body.get("collectorNetwork") or "")
                return self._send(200, {"ok": True, "job": job})
            if path == "/api/scan-jobs/complete":
                if not (can(user["role"], "write") or can(user["role"], "write_scope")):
                    return self._send(403, {"error": "forbidden"})
                job = complete_scan_job(store, body.get("jobId", ""),
                    bool(body.get("success")), body.get("summary") or {})
                if not job: return self._send(404, {"error": "job not found"})
                return self._send(200, {"ok": True, "job": job,
                    "status": scan_schedule_status(store)})
            if path == "/api/vendor-advisories/refresh":
                if not can(user["role"], "write"): return self._send(403, {"error": "forbidden"})
                settings = (store.state() or {}).get("scheduleSettings")
                ok, info = fetch_vendor_advisories(store, vendor_ids=body.get("vendorIds"), settings=settings)
                store.audit(user["username"], "vendor_advisories_refresh", str(info)[:300])
                return self._send(200 if ok else 502, {"ok": ok, "info": info,
                    "advisories": store.vendor_advisories()})
            if path == "/api/vendor-advisories/import":
                if not can(user["role"], "write"): return self._send(403, {"error": "forbidden"})
                incoming = strip_credentials(body.get("items") or [])
                current = store.vendor_advisories() or {"meta": {}, "items": []}
                keys = {(x.get("vendor"), x.get("id") or x.get("url") or x.get("title"))
                        for x in current.get("items") or []}
                added = 0
                for item in incoming:
                    if not isinstance(item, dict) or not item.get("title"):
                        continue
                    key = (item.get("vendor"), item.get("id") or item.get("url") or item.get("title"))
                    if key not in keys:
                        current.setdefault("items", []).append(item); keys.add(key); added += 1
                current["assetsUploaded"] = False
                store.save_vendor_advisories(current)
                store.audit(user["username"], "vendor_advisories_import", str(added))
                return self._send(200, {"ok": True, "added": added, "advisories": current})
            if path == "/api/intel/refresh":
                if not can(user["role"], "write"): return self._send(403, {"error": "forbidden"})
                settings = (store.state() or {}).get("scheduleSettings")
                ok, info = fetch_intel_sources(store, settings=settings)
                store.audit(user["username"], "intel_refresh", str(info)[:300])
                return self._send(200 if ok else 502, {"ok": ok, "info": info})
            return self._send(404, {"error": "not found"})
    return H

def intel_scheduler(store, interval_hours=6):
    """Respect the in-app schedule/rate settings where present. Manual =
    no automatic download; hourly/daily/weekly/monthly map to a check
    interval. Source minimum intervals are always enforced in fetch."""
    while True:
        settings = (store.state() or {}).get("scheduleSettings") or {}
        task = ((settings.get("tasks") or {}).get("intel") or {})
        freq = task.get("freq")
        if task.get("enabled") is False or freq == "manual":
            time.sleep(3600)
            continue
        fetch_intel_sources(store, settings=settings)
        hours = {"hourly": 1, "daily": 24, "weekly": 168, "monthly": 720}.get(freq, interval_hours)
        time.sleep(hours * 3600)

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
    threading.Thread(target=scan_scheduler, args=(store,), daemon=True).start()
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
