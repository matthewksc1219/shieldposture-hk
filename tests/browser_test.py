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
                           "--hide-scrollbars", "--virtual-time-budget=3000"] + args,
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
             "PASS wifi findings demo", "PASS ai advisor top5", "PASS intel centre visible", "PASS tutorial tasks 10", "PASS devices tab all roles", "PASS pairing redeem", "PASS pairing single use", "PASS offline queue conflict not overwrite", "PASS relay diff self", "PASS relay strips keys", "PASS faq search", "PASS practice isolation", "PASS centre honest not SOC", "PASS unified todos", "PASS backup missed alert", "PASS security centre visible",
             "PASS ops tab all roles", "PASS ops coverage", "PASS ops sla template", "PASS intel db health 10 sources", "PASS intel unverified labelled", "PASS schedule official rate cap", "PASS schedule preview 6 tasks", "PASS vlan groups uncovered", "PASS vlan honest boundary", "PASS vlan diagram filter", "PASS virtualization host vm", "PASS snapshot age warning", "PASS report virtualization section", "PASS trilingual v15 strings", "PASS transparent scoring 9 categories", "PASS score gain preview", "PASS score confidence", "PASS scheduled scan honest standalone", "PASS popup never advertising", "PASS popup candidates merged", "PASS trilingual score sched popup", "PASS multi wan entrances", "PASS multi weakest uncovered", "PASS ssid mesh grouped", "PASS network diagram filter", "PASS vendor recommendations hkcert", "PASS vendor advisory relevant", "PASS vendor unverified labelled", "PASS multi network visible", "PASS onboarding no registration", "PASS share pack no leaks", "PASS work orders generated", "PASS asset qr labels", "PASS offline pack no assets", "PASS a11y review", "PASS onboarding visible", "PASS multi site review", "PASS budget estimates", "PASS ai answer evidence", "PASS weakness chain defence", "PASS ics calendar export", "PASS maturity no certification", "PASS quick scan big button", "PASS quick focus only 17 checklist", "PASS quick public subnet rejected", "PASS fingerprint confidence", "PASS quick new offline demo", "PASS quick onepager mask", "PASS log secrets redacted", "PASS log search filter", "PASS trilingual quick log strings", "PASS intel freshness dashboard 11 rows", "PASS intel plan no asset upload", "PASS nvd incremental date window", "PASS vuln index built", "PASS trilingual intel dashboard strings", "PASS no horizontal overflow"]:
    ok(line in dom, "autotest: " + line)
ok("一次過掃描所有漏洞" in dom, "big scan button text on home")
ok("快速掃描" in dom and "重點版" in dom, "quick scan button + focus-only on home")

for name, size in [("mobile", "390,844"), ("tablet", "820,1180"), ("desktop", "1280,900")]:
    out = SHOTS / f"{name}.png"
    r = run_chrome([f"--window-size={size}", f"--screenshot={out}", URL])
    ok(out.exists() and out.stat().st_size > 5000, f"screenshot {name} ({out.stat().st_size if out.exists() else 0} bytes)")

res2 = run_chrome(["--dump-dom", URL + "&tab=network"])
dom2 = res2.stdout
ok("多個網絡" in dom2 and "最弱網絡" in dom2, "multi network cards on network tab")
ok("SSID 對應 VLAN" in dom2, "ssid mapping table visible")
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
res5 = run_chrome(["--dump-dom", URL + "&tab=devices"])
ok("跨裝置配合" in res5.stdout and "機構內網中央伺服器（推薦）" in res5.stdout, "cross-device tab three modes")
ok("加密檔案接力" in res5.stdout and "同步狀態" in res5.stdout, "relay + sync status visible")
ok("加入主畫面" in res5.stdout and "Alt+1" in res5.stdout, "install guide + shortcuts")
res6 = run_chrome(["--dump-dom", URL + "&tab=learn"])
ok("電腦+iPad 點配合" in res6.stdout or "跨裝置" in res6.stdout, "cross-device tutorial reachable")
res7 = run_chrome(["--dump-dom", URL + "&tab=ops"])
ok("營運跟進" in res7.stdout and "綜合安全評分" in res7.stdout, "ops scoring visible")
ok("定時檢測" in res7.stdout and "智能提醒" in res7.stdout, "scheduled + popup visible")
ok("VLAN" in res7.stdout and "虛擬化" in res7.stdout and "漏洞庫健康" in res7.stdout, "ops vlan virt intel visible")
ok("廠商公告中心" in res7.stdout and "資產唔會上傳" in res7.stdout, "vendor advisory centre visible")
ok("逐網絡定時檢測" in res7.stdout, "per-network schedule visible")
ok("smart-popup" in dom or "bellBtn" in dom, "bell/popup present")
res8 = run_chrome(["--dump-dom", URL + "&tab=report"])
ok("綜合安全評分" in res8.stdout or "報告" in res8.stdout, "report tab scoring/report visible")
res9 = run_chrome(["--dump-dom", URL + "&tab=assets"])
ok("每部電腦健康卡" in res9.stdout and "Endpoint 覆蓋率" in res9.stdout, "health cards visible")
ok("最近 patch" in res9.stdout, "patch dates visible")
res10 = run_chrome(["--dump-dom", URL + "&tab=scan"])
ok("全面檢查清單" in res10.stdout and "覆蓋率" in res10.stdout, "checklist visible")
res11 = run_chrome(["--dump-dom", URL + "&tab=report"])
ok("IT 審計支援" in res11.stdout and "報表庫" in res11.stdout, "audit + replib visible")
for name, size, q in [("health-desktop", "1280,1100", "&tab=assets"), ("health-mobile", "390,1100", "&tab=assets"), ("health-ipad", "820,1180", "&tab=assets"), ("checklist-mobile", "390,1100", "&tab=scan"), ("home-mobile", "390,1100", ""), ("home-desktop", "1280,1100", ""),("learn-mobile", "390,1100", "&tab=learn"), ("guard-desktop", "1280,1100", "&tab=guard"),
                      ("ops-desktop", "1280,1100", "&tab=ops"), ("ops-mobile", "390,1100", "&tab=ops"),
                      ("ops-ipad-portrait", "820,1180", "&tab=ops"), ("ops-ipad-landscape", "1180,820", "&tab=ops"),
                      ("devices-ipad-portrait", "820,1180", "&tab=devices"),
                      ("devices-ipad-landscape", "1180,820", "&tab=devices"),
                      ("devices-mobile", "390,1100", "&tab=devices"), ("networks-desktop", "1280,1100", "&tab=network"), ("networks-mobile", "390,1100", "&tab=network"), ("vendor-desktop", "1280,1100", "&tab=ops")]:
    out = SHOTS / f"{name}.png"
    r = run_chrome([f"--window-size={size}", f"--screenshot={out}", URL + q])
    ok(out.exists() and out.stat().st_size > 5000, f"screenshot {name}")

res9 = run_chrome(["--dump-dom", URL + "&tab=report"])
ok("報告分享包" in res9.stdout and "修補工單" in res9.stdout and "離線情報包" in res9.stdout, "share/workorder/offline cards")
res10 = run_chrome(["--dump-dom", URL + "&tab=help"])
ok("收集器一鍵安裝引導" in res10.stdout and "QR" in res10.stdout, "collector guide qr")
res11 = run_chrome(["--dump-dom", URL + "&tab=assets"])
ok("資產 QR 標籤" in res11.stdout, "asset qr labels card")
res12 = run_chrome(["--dump-dom", URL + "&tab=settings"])
ok("無障礙再審核" in res12.stdout and "效能" in res12.stdout, "a11y perf cards")
res9 = run_chrome(["--dump-dom", URL + "&tab=assets"])
ok("每部電腦健康卡" in res9.stdout and "Endpoint 覆蓋率" in res9.stdout, "health cards visible")
ok("最近 patch" in res9.stdout, "patch dates visible")
res10 = run_chrome(["--dump-dom", URL + "&tab=scan"])
ok("全面檢查清單" in res10.stdout and "覆蓋率" in res10.stdout, "checklist visible")
res11 = run_chrome(["--dump-dom", URL + "&tab=report"])
ok("IT 審計支援" in res11.stdout and "報表庫" in res11.stdout, "audit + replib visible")
for name, size, q in [("health-desktop", "1280,1100", "&tab=assets"), ("health-mobile", "390,1100", "&tab=assets"), ("health-ipad", "820,1180", "&tab=assets"), ("checklist-mobile", "390,1100", "&tab=scan"), ("home-mobile", "390,1100", ""), ("home-desktop", "1280,1100", ""),("share-desktop", "1280,1100", "&tab=report"), ("share-mobile", "390,1100", "&tab=report"),
                      ("labels-desktop", "1280,1100", "&tab=assets"), ("collector-mobile", "390,1100", "&tab=help")]:
    out = SHOTS / f"{name}.png"
    r = run_chrome([f"--window-size={size}", f"--screenshot={out}", URL + q])
    ok(out.exists() and out.stat().st_size > 5000, f"screenshot {name}")

res13 = run_chrome(["--dump-dom", URL + "&tab=ops"])
ok("多分點總覽" in res13.stdout and "預算規劃" in res13.stdout and "演練模式" in res13.stdout, "multi-site budget exercise cards")
res14 = run_chrome(["--dump-dom", URL + "&tab=ai"])
ok("AI 問答助手" in res14.stdout and "弱點連鎖推演" in res14.stdout and "培訓測驗" in res14.stdout, "ai defence plus cards")
res15 = run_chrome(["--dump-dom", URL + "&tab=guard"])
ok("防守日曆" in res15.stdout and "政策範本庫" in res15.stdout and "成熟度分級" in res15.stdout, "governance calendar cards")
for name, size, q in [("sites-desktop", "1280,1100", "&tab=ops"), ("sites-mobile", "390,1100", "&tab=ops"),
                      ("aiplus-desktop", "1280,1100", "&tab=ai"), ("calendar-mobile", "390,1100", "&tab=guard")]:
    out = SHOTS / f"{name}.png"
    r = run_chrome([f"--window-size={size}", f"--screenshot={out}", URL + q])
    ok(out.exists() and out.stat().st_size > 5000, f"screenshot {name}")

res16 = run_chrome(["--dump-dom", URL + "&tab=scan"])
ok("快速掃描" in res16.stdout and "紀錄中心" in res16.stdout, "quick + log centre on scan tab")
ok("最後出現" in res16.stdout and "指紋準確度" in res16.stdout or "快速掃描一頁紙" in res16.stdout, "offline last-seen + onepager visible")
res17 = run_chrome(["--dump-dom", URL + "&tab=report"])
ok("紀錄中心" in res17.stdout and "永遠唔會寫入紀錄" in res17.stdout, "log centre on report tab")
for name, size, q in [("quick-desktop", "1280,1100", "&tab=scan"), ("quick-mobile", "390,1100", "&tab=scan"),
                      ("quick-ipad", "820,1180", "&tab=scan"), ("log-desktop", "1280,1100", "&tab=report"),
                      ("log-mobile", "390,1100", "&tab=report"), ("home-quick-mobile", "390,1100", "")]:
    out = SHOTS / f"{name}.png"
    r = run_chrome([f"--window-size={size}", f"--screenshot={out}", URL + q])
    ok(out.exists() and out.stat().st_size > 5000, f"screenshot {name}")

res18 = run_chrome(["--dump-dom", URL + "&tab=ops"])
ok("漏洞庫新鮮度儀表板" in res18.stdout and "一次過更新全部來源" in res18.stdout, "intel dashboard on ops tab")
ok("覆蓋產品" in res18.stdout and "本機索引" in res18.stdout, "intel dashboard products + index")
for name, size, q in [("intel-desktop", "1280,1100", "&tab=ops"), ("intel-mobile", "390,1100", "&tab=ops"),
                      ("intel-ipad", "820,1180", "&tab=ops")]:
    out = SHOTS / f"{name}.png"
    r = run_chrome([f"--window-size={size}", f"--screenshot={out}", URL + q])
    ok(out.exists() and out.stat().st_size > 5000, f"screenshot {name}")

# print layout: render report tab via hash-less param is not available; use print-to-pdf of home as A4 check
pdf = SHOTS / "print-a4.pdf"
r = run_chrome(["--print-to-pdf=" + str(pdf), "--no-pdf-header-footer", URL])
ok(pdf.exists() and pdf.stat().st_size > 5000, f"print PDF generated ({pdf.stat().st_size if pdf.exists() else 0} bytes)")

print(f"\n{sum(checks)} passed, {len(checks) - sum(checks)} failed")
sys.exit(0 if all(checks) else 1)
