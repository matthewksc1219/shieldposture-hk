#!/usr/bin/env python3
"""ShieldPosture HK one-click pipeline:
tests -> i18n alignment -> secret scan -> package zip + SHA-256 -> manifest -> report.
Usage: python3 scripts/automate.py [--skip-browser]
"""
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
VERSION = "1.9.0"
DIST = ROOT / "dist"
EXCLUDE_DIRS = {"dist", "screenshots", ".git", "__pycache__"}
SECRET_RE = re.compile(
    r"(sk-ant-[A-Za-z0-9_-]{10,}|sk-[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{10,}|"
    r"AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{20,})")


def run(cmd):
    print("$", " ".join(cmd))
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    print(r.stdout[-3000:])
    if r.returncode != 0:
        print(r.stderr[-2000:])
    return r.returncode == 0


def main():
    ok = True
    ok &= run(["node", "tests/run-tests.js"])
    if "--skip-browser" not in sys.argv:
        ok &= run(["python3", "tests/browser_test.py"])
    # linux collector smoke test (read-only, this machine)
    ok &= run(["python3", "collectors/collect_linux.py", "/tmp/shieldposture-smoke.json"])
    ok &= run(["python3", "tests/server_test.py"])

    # secret scan over text files
    hits = []
    files = []
    for p in sorted(ROOT.rglob("*")):
        if any(part in EXCLUDE_DIRS for part in p.parts):
            continue
        if p.is_file():
            files.append(p)
            if p.suffix.lower() in {".js", ".html", ".css", ".md", ".py", ".ps1", ".sh", ".json", ".yml", ".yaml", ".txt", ".webmanifest"}:
                text = p.read_text(encoding="utf-8", errors="ignore")
                # test fixtures with obviously fake keys are excluded by pattern length rules above
                for m in SECRET_RE.finditer(text):
                    hits.append(f"{p.relative_to(ROOT)}: {m.group(0)[:12]}...")
    print("secret scan:", "CLEAN" if not hits else hits)
    ok &= not hits
    # v1.9.0 quality: version consistency + no ads/trackers anywhere
    core_v = re.search(r"VERSION = '([0-9.]+)'", (ROOT / "js/core.js").read_text(encoding="utf-8")).group(1)
    vjson = json.loads((ROOT / "version.json").read_text(encoding="utf-8"))["version"]
    sw_v = re.search(r"shieldposture-hk-v([0-9.]+)", (ROOT / "sw.js").read_text(encoding="utf-8")).group(1)
    consistent = core_v == vjson == sw_v == VERSION
    print("version consistency:", core_v, vjson, sw_v, VERSION, "OK" if consistent else "MISMATCH")
    ok &= consistent
    tracker_re = re.compile(r"adsense|googletagmanager|google-analytics|doubleclick|data-ad-client|gtag\(|fbq\(", re.I)
    tracker_hits = []
    for p in files:
        if p.suffix.lower() in {".js", ".html", ".css"} and "tests" not in p.parts:
            if tracker_re.search(p.read_text(encoding="utf-8", errors="ignore")):
                tracker_hits.append(str(p.relative_to(ROOT)))
    print("ads/tracker scan:", "CLEAN" if not tracker_hits else tracker_hits)
    ok &= not tracker_hits

    DIST.mkdir(exist_ok=True)
    zip_path = DIST / f"ShieldPostureHK-v{VERSION}.zip"
    manifest = {"name": "ShieldPostureHK", "version": VERSION, "files": []}
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for p in files:
            rel = p.relative_to(ROOT).as_posix()
            data = p.read_bytes()
            z.writestr(rel, data)
            manifest["files"].append({"path": rel, "bytes": len(data),
                                       "sha256": hashlib.sha256(data).hexdigest()})
    zip_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    manifest["zip"] = {"path": zip_path.name, "sha256": zip_sha, "bytes": zip_path.stat().st_size}
    (DIST / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    (DIST / "SHA256SUMS.txt").write_text(f"{zip_sha}  {zip_path.name}\n", encoding="utf-8")
    print(f"packaged {zip_path} ({zip_path.stat().st_size} bytes) sha256={zip_sha}")
    print("PIPELINE", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
