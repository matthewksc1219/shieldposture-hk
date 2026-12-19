#!/usr/bin/env python3
"""ShieldPosture HK — Linux read-only collector （守網安檢唯讀收集器）.

READ-ONLY: reads OS release, kernel, listening ports (from /proc), firewall /
antivirus / disk-encryption presence hints and package count, then writes a
JSON file to import into the ShieldPosture HK web app.
Changes NOTHING, uploads NOTHING, stdlib only, no root needed for most items
(some report null = unknown, honestly). Only run on machines you own or are
authorised for. Read this file before running it.

Usage: python3 collect_linux.py [output.json]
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


def antivirus_status():
    for tool in ("clamdscan", "clamscan", "freshclam"):
        if shutil.which(tool):
            return True
    return None  # absence of ClamAV does not prove no AV; report unknown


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


def main():
    out_file = sys.argv[1] if len(sys.argv) > 1 else "shieldposture-linux.json"
    osr = read_os_release()
    host = socket.gethostname()
    today = datetime.date.today().isoformat()
    result = {
        "collector": "ShieldPostureHK collect_linux.py v1.0.0 (read-only)",
        "collectedAt": today,
        "asset": {
            "id": "linux-" + host.lower(),
            "name": host,
            "type": "linux",
            "os": osr.get("NAME", platform.system()),
            "version": osr.get("VERSION_ID", platform.release()),
            "host": host,
            "lastSeen": today,
            "softwareCount": package_info(),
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
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print("Done. Wrote %s (read-only collection, nothing uploaded)." % out_file)
    print("Import this JSON into ShieldPosture HK > Reports & import. Review the file first; it contains your hostname and open ports.")


if __name__ == "__main__":
    main()

# --- Optional authenticated check credential (non-authenticated is the default) ---
# Most checks above need NO password. If your company later adds an authenticated
# check, prompt locally with masking (getpass) and keep it in memory only:
#   import getpass; pw = getpass.getpass("Read-only assessment account: ")
#   ... use pw only inside this machine/session ...; pw = None  # clear after use
# NEVER put passwords in this script, command-line arguments, or the output JSON.
# Use a dedicated read-only account with MFA; disable/rotate it after scanning.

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
