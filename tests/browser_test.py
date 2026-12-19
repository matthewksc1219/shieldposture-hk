#!/usr/bin/env python3
"""Browser test + screenshots using headless Chromium (no Playwright dependency).
Loads index.html?demo=1&autotest=1, checks in-page autotest, captures
mobile/tablet/desktop screenshots. Screenshots stay local (not pushed)."""
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SHOTS = ROOT / "screenshots"
SHOTS.mkdir(exist_ok=True)
URL = (ROOT / "index.html").as_uri() + "?demo=1"

CANDIDATES = [
    pathlib.Path.home() / ".cache/ms-playwright/chromium_headless_shell-1260/chrome-headless-shell-linux64/chrome-headless-shell",
    pathlib.Path(shutil.which("chromium") or "/nonexistent"),
    pathlib.Path(shutil.which("chromium-browser") or "/nonexistent"),
    pathlib.Path(shutil.which("google-chrome") or "/nonexistent"),
]
CHROME = next((str(p) for p in CANDIDATES if p.exists()), None)
if not CHROME:
    print("FAIL - no headless Chromium found")
    sys.exit(1)

checks = []
def ok(cond, name):
    checks.append(bool(cond))
    print(("  ok - " if cond else "  FAIL - ") + name)

def run_chrome(args, timeout=60):
    return subprocess.run([CHROME, "--headless", "--disable-gpu", "--no-sandbox",
                           "--hide-scrollbars", "--virtual-time-budget=6000"] + args,
                          capture_output=True, text=True, timeout=timeout)

res = run_chrome(["--dump-dom", URL + "&autotest=1"])
dom = res.stdout
ok("autotest-results" in dom, "autotest block present")
for line in ["PASS demo score", "PASS demo banner", "PASS top3", "PASS i18n aligned",
             "PASS scan plan", "PASS scan summary", "PASS uncovered", "PASS big scan button",
             "PASS report demo flag", "PASS report mask", "PASS vuln csv rows",
             "PASS vc categories", "PASS role tabs boss", "PASS assignment overdue", "PASS no ads internal",
             "PASS room summary", "PASS cloud virtual room", "PASS single room external stubs",
             "PASS floor filter", "PASS org templates 5", "PASS school demo rooms", "PASS org role names", "PASS report org type", "PASS room boxes generated", "PASS report room overview",
             "PASS wifi findings demo", "PASS ai advisor top5", "PASS intel centre visible", "PASS tutorial tasks 7", "PASS faq search", "PASS practice isolation", "PASS centre honest not SOC", "PASS unified todos", "PASS backup missed alert", "PASS security centre visible",
             "PASS no horizontal overflow"]:
    ok(line in dom, "autotest: " + line)
ok("一次過掃描所有漏洞" in dom, "big scan button text on home")

for name, size in [("mobile", "390,844"), ("tablet", "820,1180"), ("desktop", "1280,900")]:
    out = SHOTS / f"{name}.png"
    r = run_chrome([f"--window-size={size}", f"--screenshot={out}", URL])
    ok(out.exists() and out.stat().st_size > 5000, f"screenshot {name} ({out.stat().st_size if out.exists() else 0} bytes)")

res2 = run_chrome(["--dump-dom", URL + "&tab=network"])
dom2 = res2.stdout
ok("分房間睇圖" in dom2, "room cards on network tab")
ok("伺服器房" in dom2 and "roomcard" in dom2, "room card names")
ok("roombox" in dom2, "room boxes in diagram")
for name, size in [("rooms-desktop", "1280,1100"), ("rooms-mobile", "390,1100")]:
    out = SHOTS / f"{name}.png"
    r = run_chrome([f"--window-size={size}", f"--screenshot={out}", URL + "&tab=network"])
    ok(out.exists() and out.stat().st_size > 5000, f"screenshot {name} ({out.stat().st_size if out.exists() else 0} bytes)")

res3 = run_chrome(["--dump-dom", URL + "&tab=learn"])
ok("教學中心" in res3.stdout and "第一次掃描" in res3.stdout, "tutorial centre tab")
res4 = run_chrome(["--dump-dom", URL + "&tab=guard"])
ok("防護中心" in res4.stdout and "定時備份" in res4.stdout, "defence centre tab")
for name, size, q in [("learn-mobile", "390,1100", "&tab=learn"), ("guard-desktop", "1280,1100", "&tab=guard")]:
    out = SHOTS / f"{name}.png"
    r = run_chrome([f"--window-size={size}", f"--screenshot={out}", URL + q])
    ok(out.exists() and out.stat().st_size > 5000, f"screenshot {name}")

# print layout: render report tab via hash-less param is not available; use print-to-pdf of home as A4 check
pdf = SHOTS / "print-a4.pdf"
r = run_chrome(["--print-to-pdf=" + str(pdf), "--no-pdf-header-footer", URL])
ok(pdf.exists() and pdf.stat().st_size > 5000, f"print PDF generated ({pdf.stat().st_size if pdf.exists() else 0} bytes)")

print(f"\n{sum(checks)} passed, {len(checks) - sum(checks)} failed")
sys.exit(0 if all(checks) else 1)
