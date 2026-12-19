#!/usr/bin/env python3
"""ShieldPosture HK — Linux read-only collector （守網安檢唯讀收集器）.

READ-ONLY: reads OS release, kernel, listening ports (from /proc), firewall /
antivirus / disk-encryption presence hints and package count, then writes a
JSON file to import into the ShieldPosture HK web app.
Changes NOTHING, uploads NOTHING, stdlib only, no root needed for most items
(some report null = unknown, honestly). Only run on machines you own or are
authorised for. Read this file before running it.

Usage: python3 collect_linux.py [output.json] [network-label]
Quick scan (opt-in): python3 collect_linux.py --quick --subnets 192.168.1.0/24 --rate 10 --concurrency 8
Quick scan probes ONLY authorised private subnets you list, gently (rate-capped
TCP connect to common ports + ARP/neighbour table), read-only, no login attempts.
Public or oversized (>1024 hosts) subnets are rejected and never probed.
Network label example: net-lan-staff or "Staff LAN". It only labels which
institution network this collector belongs to; never enter a WiFi password.
"""
import datetime
import json
import os
import platform
import shutil
import socket
import subprocess
import sys


def read_os_release():
    info = {}
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            for line in f:
                if "=" in line:
                    k, v = line.rstrip("\n").split("=", 1)
                    info[k] = v.strip().strip('"')
    except OSError:
        pass
    return info


def listening_ports():
    ports = set()
    for path in ("/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"):
        try:
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()[1:]
        except OSError:
            continue
        is_tcp = "tcp" in path
        for line in lines:
            parts = line.split()
            if len(parts) < 4:
                continue
            state = parts[3]
            if is_tcp and state != "0A":  # 0A = LISTEN
                continue
            try:
                ports.add(int(parts[1].rsplit(":", 1)[1], 16))
            except (ValueError, IndexError):
                pass
    return sorted(p for p in ports if 0 < p < 65536)


def run_quiet(cmd, timeout=10):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception:
        return None, ""


def firewall_status():
    if shutil.which("ufw"):
        code, out = run_quiet(["ufw", "status"])
        if "Status: active" in out:
            return True
        if "Status: inactive" in out:
            return False
    if shutil.which("firewall-cmd"):
        code, out = run_quiet(["firewall-cmd", "--state"])
        if "running" in out:
            return True
    if shutil.which("nft"):
        code, out = run_quiet(["nft", "list", "ruleset"])
        if code == 0:
            return bool(out.strip())
    if shutil.which("iptables"):
        code, out = run_quiet(["iptables", "-S"])
        if code == 0:
            return len(out.strip().splitlines()) > 3
    return None  # unknown without privileges/tools — honest null


EDR_TOOLS = [("CrowdStrike Falcon", "falcon-sensor"), ("SentinelOne", "sentinelctl"),
             ("Sophos", "savd"), ("ESET", "esets_daemon"), ("ClamAV", "clamscan"),
             ("ClamAV", "clamdscan"), ("WithSecure", "fsavd"), ("Trend Micro", "ds_agent")]


def endpoint_info():
    """Read-only endpoint detection: known AV/EDR binaries + ClamAV definitions date."""
    for product, tool in EDR_TOOLS:
        if shutil.which(tool):
            defs = ""
            for path in ("/var/lib/clamav/main.cvd", "/var/lib/clamav/daily.cvd",
                         "/var/lib/clamav/main.cld", "/var/lib/clamav/daily.cld"):
                try:
                    defs = datetime.date.fromtimestamp(os.path.getmtime(path)).isoformat()
                    break
                except OSError:
                    continue
            return {"product": product, "vendor": "", "realtime": None,
                    "edr": product != "ClamAV", "definitionsDate": defs,
                    "licenceUntil": "", "source": "collector"}
    return {"product": "", "vendor": "", "realtime": None, "edr": False,
            "definitionsDate": "", "licenceUntil": "", "source": "unknown"}


def antivirus_status():
    return True if endpoint_info()["product"] else None


def patch_history():
    """Read-only patch install dates from dpkg.log / rpm (never installs)."""
    hist = []
    try:
        with open("/var/log/dpkg.log", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 4 and parts[2] in ("install", "upgrade"):
                    hist.append({"id": parts[3], "title": "dpkg " + parts[2],
                                 "date": parts[0]})
    except OSError:
        pass
    if not hist and shutil.which("rpm"):
        code, out = run_quiet(["rpm", "-qa", "--last"], timeout=30)
        if code == 0:
            for line in out.splitlines()[:20]:
                bits = line.rsplit(None, 5)
                if len(bits) >= 2:
                    hist.append({"id": bits[0], "title": "rpm package", "date": ""})
    hist = [h for h in hist if h["date"]]
    hist.sort(key=lambda h: h["date"], reverse=True)
    return hist[:20]


def health_info():
    """Read-only disk/memory/uptime hints."""
    disk = mem = uptime = None
    try:
        st = os.statvfs("/")
        disk = round(st.f_bavail / st.f_blocks * 100) if st.f_blocks else None
    except OSError:
        pass
    try:
        info = {}
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                if ":" in line:
                    k, v = line.split(":", 1)
                    info[k] = int(v.split()[0])
        if info.get("MemTotal"):
            mem = round((1 - info.get("MemAvailable", 0) / info["MemTotal"]) * 100)
    except (OSError, ValueError, IndexError):
        pass
    try:
        with open("/proc/uptime", encoding="utf-8") as f:
            uptime = int(float(f.read().split()[0]) // 86400)
    except (OSError, ValueError, IndexError):
        pass
    return disk, mem, uptime


def encryption_status():
    code, out = run_quiet(["lsblk", "-o", "TYPE", "-n"])
    if code == 0 and out:
        return "crypt" in out.split()
    return None


def package_info():
    if shutil.which("dpkg-query"):
        code, out = run_quiet(["dpkg-query", "-f", ".\n", "-W"], timeout=30)
        if code == 0:
            return len([l for l in out.splitlines() if l.strip()])
    if shutil.which("rpm"):
        code, out = run_quiet(["rpm", "-qa"], timeout=30)
        if code == 0:
            return len([l for l in out.splitlines() if l.strip()])
    return None


def updates_status():
    """Read-only hint from local package cache; never refreshes or installs."""
    if shutil.which("apt-get"):
        code, out = run_quiet(["apt-get", "-s", "upgrade"], timeout=60)
        if code == 0:
            for line in out.splitlines():
                if "upgraded," in line and "newly installed" in line:
                    try:
                        n = int(line.split()[0])
                    except (ValueError, IndexError):
                        return None
                    return "ok" if n == 0 else ("pending" if n <= 20 else "overdue")
    return None  # unknown on other distros without a safe read-only check


# --- WiFi (read-only): nmcli -t -f SSID,BSSID,SECURITY,CHAN,SIGNAL device wifi list
# Parse into wifi.aps[] for import; never collect WiFi passwords.
def collect_wifi_nmcli():
    import shutil, subprocess
    if not shutil.which("nmcli"):
        return []
    try:
        out = subprocess.run(["nmcli", "-t", "-f", "SSID,BSSID,SECURITY,CHAN,SIGNAL",
                              "device", "wifi", "list"], capture_output=True, text=True, timeout=15).stdout
    except Exception:
        return []
    aps = []
    for line in out.splitlines():
        parts = line.replace("\\:", "\0").split(":")
        if len(parts) < 5:
            continue
        ssid, bssid, sec, chan, sig = [p.replace("\0", ":") for p in parts[:5]]
        enc = "open" if sec in ("", "--") else ("wpa3" if "SAE" in sec else ("wep" if "WEP" in sec else "wpa2"))
        aps.append({"ssid": ssid, "bssid": bssid, "encryption": enc,
                    "channel": int(chan) if chan.isdigit() else None, "known": None})
    return aps

# --- v2.0.0 quick scan (opt-in, authorised private subnets only, read-only) ---
QUICK_PORTS = [22, 23, 53, 80, 135, 139, 443, 445, 515, 554, 631, 3389,
               5000, 5900, 8000, 8080, 8443, 9100]
DISCOVERY_PORTS = [80, 443, 445, 22]

def _is_private(ip):
    import ipaddress
    return ip.is_private and not ip.is_loopback and not ip.is_multicast

def validate_subnets(subnets):
    import ipaddress
    valid, rejected, hosts = [], [], []
    for raw in subnets[:16]:
        try:
            net = ipaddress.ip_network(raw.strip(), strict=False)
        except ValueError:
            rejected.append({"subnet": raw, "reason": "invalid"}); continue
        if not isinstance(net, ipaddress.IPv4Network) or not _is_private(net.network_address) \
                or not _is_private(net.broadcast_address):
            rejected.append({"subnet": raw, "reason": "not_private"}); continue
        if net.num_addresses > 1024:
            rejected.append({"subnet": raw, "reason": "too_large"}); continue
        valid.append(str(net))
        hosts.extend(str(h) for h in net.hosts())
    return valid, rejected, hosts[:4096]

def neighbour_table():
    """Read-only ARP/neighbour table: /proc/net/arp plus `ip neigh` if present."""
    found = {}
    try:
        with open("/proc/net/arp", encoding="utf-8") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if len(p) >= 4 and p[3] != "00:00:00:00:00:00":
                    found[p[0]] = {"ip": p[0], "mac": p[3].upper(), "online": True,
                                   "source": "arp"}
    except OSError:
        pass
    code, out = run_quiet(["ip", "neigh", "show"], timeout=10)
    if code == 0:
        for line in out.splitlines():
            p = line.split()
            if len(p) >= 5 and "lladdr" in p:
                ip = p[0]; mac = p[p.index("lladdr") + 1].upper()
                state = p[-1]
                if state not in ("FAILED", "INCOMPLETE") and ip.count(".") == 3:
                    found.setdefault(ip, {"ip": ip, "mac": mac, "online": True,
                                          "source": "neighbour"})
    return found

class _RateLimiter:
    def __init__(self, per_sec):
        import threading, time
        self.interval = 1.0 / max(1, per_sec)
        self.lock = threading.Lock(); self.next_at = 0.0; self.time = time
    def wait(self):
        with self.lock:
            now = self.time.monotonic()
            start = max(now, self.next_at)
            self.next_at = start + self.interval
        delay = start - self.time.monotonic()
        if delay > 0:
            self.time.sleep(delay)

def _probe(ip, port, timeout, limiter):
    import errno
    limiter.wait()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        code = s.connect_ex((ip, port))
    except OSError:
        return None
    finally:
        s.close()
    if code == 0:
        return "open"
    if code == errno.ECONNREFUSED:
        return "refused"  # host answered: online, port closed
    return None

def quick_scan(subnets, concurrency=8, rate=10, timeout_ms=600):
    """Gentle parallel discovery on authorised private subnets only.
    TCP connect only: no login, no banner grab, no exploitation."""
    import concurrent.futures, datetime as _dt
    concurrency = max(1, min(32, int(concurrency)))
    rate = max(1, min(50, int(rate)))
    timeout = max(0.2, min(2.0, int(timeout_ms) / 1000.0))
    valid, rejected, hosts = validate_subnets(subnets)
    started = _dt.datetime.now(_dt.timezone.utc).isoformat()
    neighbours = neighbour_table()
    limiter = _RateLimiter(rate)
    responsive = {}
    def discover(ip):
        open_ports, alive = [], ip in neighbours
        for port in DISCOVERY_PORTS:
            r = _probe(ip, port, timeout, limiter)
            if r == "open":
                open_ports.append(port); alive = True
            elif r == "refused":
                alive = True
        return ip, alive, open_ports
    if hosts:
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
            for ip, alive, open_ports in ex.map(discover, hosts):
                if alive:
                    responsive[ip] = open_ports
    def detail(ip):
        open_ports = list(responsive.get(ip, []))
        for port in QUICK_PORTS:
            if port in open_ports or port in DISCOVERY_PORTS:
                continue
            if _probe(ip, port, timeout, limiter) == "open":
                open_ports.append(port)
        return ip, sorted(open_ports)
    if responsive:
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
            for ip, open_ports in ex.map(detail, list(responsive)):
                responsive[ip] = open_ports
    now = _dt.datetime.now(_dt.timezone.utc).isoformat()
    rows = []
    for ip in sorted(set(list(neighbours) + list(responsive)),
                     key=lambda x: tuple(int(p) for p in x.split("."))):
        if not any(_ip_in(ip, v) for v in valid):
            continue  # neighbour outside authorised subnets: never report/probe
        base = neighbours.get(ip, {})
        rows.append({"id": "quick-" + ip, "ip": ip, "mac": base.get("mac", ""),
                     "hostname": "", "openPorts": responsive.get(ip, []),
                     "online": True, "lastSeenAt": now,
                     "source": base.get("source", "quick-probe")})
    return {"mode": "quick", "focusOnly": True, "readOnly": True, "complete": True,
            "startedAt": started, "finishedAt": now,
            "settings": {"concurrency": concurrency, "probesPerSec": rate,
                         "timeoutMs": int(timeout * 1000)},
            "rejected": rejected, "observed": len(rows)}, rows, valid

def _ip_in(ip, cidr):
    import ipaddress
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False

def parse_args(argv):
    """Backward compatible: [output.json] [network-label] [--quick ...]."""
    positional, opts = [], {"quick": False, "subnets": [], "concurrency": 8,
                            "rate": 10, "timeout_ms": 600}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--quick":
            opts["quick"] = True
        elif a in ("--subnets", "--subnet") and i + 1 < len(argv):
            i += 1; opts["subnets"] += [x for x in argv[i].replace(";", ",").split(",") if x.strip()]
        elif a == "--concurrency" and i + 1 < len(argv):
            i += 1; opts["concurrency"] = int(argv[i])
        elif a == "--rate" and i + 1 < len(argv):
            i += 1; opts["rate"] = int(argv[i])
        elif a == "--timeout-ms" and i + 1 < len(argv):
            i += 1; opts["timeout_ms"] = int(argv[i])
        elif a.startswith("--subnets="):
            opts["subnets"] += [x for x in a.split("=", 1)[1].split(",") if x.strip()]
        else:
            positional.append(a)
        i += 1
    return positional, opts


def main():
    positional, opts = parse_args(sys.argv[1:])
    out_file = positional[0] if positional else "shieldposture-linux.json"
    network_label = positional[1] if len(positional) > 1 else os.environ.get("SHIELDPOSTURE_NETWORK", "")
    osr = read_os_release()
    host = socket.gethostname()
    today = datetime.date.today().isoformat()
    result = {
        "collector": "ShieldPostureHK collect_linux.py v2.0.0 (read-only)",
        "collectorNetwork": network_label,
        "networkId": network_label if network_label.startswith("net-") else "",
        "networkName": "" if network_label.startswith("net-") else network_label,
        "wifi": {"aps": collect_wifi_nmcli()},
        "collectedAt": today,
        "asset": {
            "id": "linux-" + host.lower(),
            "name": host,
            "type": "linux",
            "os": osr.get("NAME", platform.system()),
            "version": osr.get("VERSION_ID", platform.release()),
            "host": host,
            "vendor": osr.get("NAME", ""),
            "model": platform.machine(),
            "collectorNetwork": network_label,
            "networkId": network_label if network_label.startswith("net-") else "",
            "networkName": "" if network_label.startswith("net-") else network_label,
            "lastSeen": today,
            "softwareCount": package_info(),
            "endpoint": endpoint_info(),
            "patchHistory": patch_history(),
            "lastPatchDate": (patch_history() or [{}])[0].get("date", ""),
            "diskFreePct": health_info()[0], "memoryPct": health_info()[1],
            "cpuPct": None, "batteryHealthPct": None, "uptimeDays": health_info()[2],
            "checks": {
                "updates": updates_status(),
                "firewall": firewall_status(),
                "antivirus": antivirus_status(),
                "encryption": encryption_status(),
                "backup": None,  # cannot reliably detect; set manually in the app
                "mfa": None,
                "openPorts": listening_ports(),
                "eol": False,  # verify distro support dates manually / in app
            },
            "notes": "kernel=" + platform.release() + "; uid=" + str(os.getuid() if hasattr(os, "getuid") else "?"),
        },
    }
    if opts["quick"]:
        if not opts["subnets"]:
            print("Quick scan needs --subnets with authorised private CIDR(s), e.g. 192.168.1.0/24. Nothing probed.")
            return 2
        meta, rows, valid = quick_scan(opts["subnets"], opts["concurrency"],
                                       opts["rate"], opts["timeout_ms"])
        result["quickScan"] = meta
        result["neighbours"] = rows
        result["authorizedSubnets"] = valid
        result["asset"]["online"] = True
        result["asset"]["lastSeenAt"] = meta["finishedAt"]
        print("Quick scan: %d device(s) observed, %d subnet(s) rejected." %
              (len(rows), len(meta["rejected"])))
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print("Done. Wrote %s (read-only collection, nothing uploaded)." % out_file)
    print("Import this JSON into ShieldPosture HK > Reports & import. Review the file first; it contains your hostname and open ports.")


if __name__ == "__main__":
    sys.exit(main() or 0)

# --- Optional authenticated check credential (non-authenticated is the default) ---
# Most checks above need NO password. If your company later adds an authenticated
# check, prompt locally with masking (getpass) and keep it in memory only:
#   import getpass; pw = getpass.getpass("Read-only assessment account: ")
#   ... use pw only inside this machine/session ...; pw = None  # clear after use
# NEVER put passwords in this script, command-line arguments, or the output JSON.
# Use a dedicated read-only account with MFA; disable/rotate it after scanning.

# WiFi helper is defined above main(). Never collect WiFi passwords.
