/* ShieldPosture HK core logic — pure, testable, zero dependency.
Read-only assessment only: no scanning, no exploitation, no remote fixing.
Works in browser (window.SP) and Node (module.exports) for tests. */
(function (root) {
'use strict';

var VERSION = '1.0.0';
var RISKY_PORTS = { 21: 'FTP', 23: 'Telnet', 445: 'SMB', 3389: 'RDP', 5900: 'VNC', 6379: 'Redis', 27017: 'MongoDB'};
var SEV_DEDUCT = { critical: 15, high: 10, medium: 5, low: 2};
var SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3};

function clone(o) { return JSON.parse(JSON.stringify(o));}
function clamp(n, lo, hi) { return Math.max(lo, Math.min(hi, n));}

/* ---------- demo data (clearly labelled, NOT real CVE data) ---------- */
function demoData() {
return {
demo: true,
assets: [
{ id: 'demo-router', name: '家中路由器 Router', type: 'network', os: 'RouterOS (示範)', version: '6.49', host: '192.168.1.1', lastSeen: '2026-12-19', demo: true,
checks: { updates: 'overdue', firewall: true, antivirus: null, encryption: null, backup: false, mfa: false, openPorts: [23, 80], eol: false}},
{ id: 'demo-win', name: '辦公室 Windows 電腦', type: 'windows', os: 'Windows 11', version: '23H2', host: 'OFFICE-PC01', lastSeen: '2026-12-19', demo: true,
checks: { updates: 'pending', firewall: true, antivirus: true, encryption: false, backup: true, mfa: null, openPorts: [3389], eol: false}},
{ id: 'demo-linux', name: 'Linux 伺服器', type: 'linux', os: 'Ubuntu', version: '22.04 LTS', host: 'srv-demo', lastSeen: '2026-12-18', demo: true,
checks: { updates: 'ok', firewall: true, antivirus: false, encryption: true, backup: true, mfa: null, openPorts: [22, 443], eol: false}},
{ id: 'demo-oldwin', name: '舊 Windows 10 電腦', type: 'windows', os: 'Windows 10', version: '21H2', host: 'OLD-PC', lastSeen: '2026-12-10', demo: true,
checks: { updates: 'overdue', firewall: false, antivirus: false, encryption: false, backup: false, mfa: null, openPorts: [445], eol: true}},
{ id: 'demo-cloud', name: '雲端帳戶 Cloud account', type: 'cloud', os: 'Microsoft Azure (示範)', version: '-', host: 'demo-subscription', lastSeen: '2026-12-19', demo: true,
checks: { updates: null, firewall: true, antivirus: null, encryption: true, backup: false, mfa: false, openPorts: [], eol: false}},
{ id: 'demo-web', name: '網站 Website', type: 'web', os: 'WordPress (示範)', version: '6.4', host: 'demo.example', lastSeen: '2026-12-19', demo: true,
checks: { updates: 'pending', firewall: null, antivirus: null, encryption: true, backup: true, mfa: false, openPorts: [443], eol: false}}
],
vulns: [
{ id: 'DEMO-2026-001', demo: true, title: '路由器韌體過舊（示範漏洞，非真實 CVE）', cvss: 9.1, kev: true, assetIds: ['demo-router'],
fix: '到廠商官網下載最新韌體，備份設定後更新，再改管理員密碼。', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
source: '示範資料（格式參考 CISA KEV）', date: '2026-12-19', effortMins: 30},
{ id: 'DEMO-2026-002', demo: true, title: 'Windows 未安裝保安更新（示範漏洞，非真實 CVE）', cvss: 7.8, kev: false, assetIds: ['demo-win', 'demo-oldwin'],
fix: '開啟 Windows Update 安裝全部保安更新，重新啟動後覆檢。', url: 'https://msrc.microsoft.com/update-guide',
source: '示範資料（格式參考 Microsoft MSRC）', date: '2026-12-19', effortMins: 45},
{ id: 'DEMO-2026-003', demo: true, title: '網站外掛版本過舊（示範漏洞，非真實 CVE）', cvss: 6.5, kev: false, assetIds: ['demo-web'],
fix: '備份網站後更新核心與外掛，移除用不到的外掛。', url: 'https://nvd.nist.gov/',
source: '示範資料（格式參考 NVD）', date: '2026-12-19', effortMins: 20}
]
};
}

/* ---------- findings from asset checks (local rules) ---------- */
function assetFindings(a) {
var c = a.checks || {}, out = [];
function add(code, sev, effort) { out.push({ code: code, severity: sev, assetId: a.id, assetName: a.name, effortMins: effort});}
if (c.eol) add('eol_os', 'critical', 120);
if (c.updates === 'overdue') add('updates_overdue', 'high', 45);
else if (c.updates === 'pending') add('updates_pending', 'medium', 30);
if (c.firewall === false) add('firewall_off', 'high', 10);
if (c.antivirus === false && (a.type === 'windows' || a.type === 'macos')) add('no_antivirus', 'high', 20);
if (c.encryption === false && (a.type === 'windows' || a.type === 'linux' || a.type === 'macos')) add('no_encryption', 'medium', 40);
if (c.mfa === false && (a.type === 'cloud' || a.type === 'web')) add('no_mfa', 'high', 15);
if (c.backup === false) add('no_backup', 'medium', 30);
(c.openPorts || []).forEach(function (p) {
if (RISKY_PORTS[p]) add('risky_port_' + p, (p === 23 || p === 3389 || p === 445)? 'high': 'medium', 15);
});
return out;
}

function vulnSeverity(v) {
if (v.kev || v.cvss >= 9) return 'critical';
if (v.cvss >= 7) return 'high';
if (v.cvss >= 4) return 'medium';
return 'low';
}

function allFindings(state) {
var out = [];
(state.assets || []).forEach(function (a) { out = out.concat(assetFindings(a));});
(state.vulns || []).forEach(function (v) {
out.push({ code: 'vuln', severity: vulnSeverity(v), vulnId: v.id, title: v.title, cvss: v.cvss, kev:!!v.kev,
assetId: (v.assetIds || [])[0] || '', effortMins: v.effortMins || 30});
});
out.sort(function (x, y) {
return (SEV_ORDER[x.severity] - SEV_ORDER[y.severity]) || ((y.cvss || 0) - (x.cvss || 0));
});
return out;
}

/* Score: 100 minus deductions (critical -15, high -10, medium -5, low -2),
per-asset deduction capped at 60 so one bad device cannot hide the rest. */
function assetScore(a, vulns) {
var d = 0;
assetFindings(a).forEach(function (f) { d += SEV_DEDUCT[f.severity];});
(vulns || []).forEach(function (v) {
if ((v.assetIds || []).indexOf(a.id) >= 0) d += SEV_DEDUCT[vulnSeverity(v)];
});
return clamp(100 - Math.min(d, 60) - Math.max(0, d - 60) * 0.25, 0, 100);
}
function overallScore(state) {
var assets = state.assets || [];
if (!assets.length) return null;
var sum = 0;
assets.forEach(function (a) { sum += assetScore(a, state.vulns);});
return Math.round(sum / assets.length);
}
function scoreBand(score) {
if (score === null || score === undefined) return 'unknown';
if (score >= 85) return 'good';
if (score >= 65) return 'fair';
if (score >= 40) return 'poor';
return 'critical';
}
function topActions(state, n) { return allFindings(state).slice(0, n || 3);}

/* ---------- patch plan: batches, preview-only commands ---------- */
function fixCommand(finding, asset) {
var t = asset? asset.type: '';
switch (finding.code) {
case 'updates_overdue': case 'updates_pending': case 'vuln':
if (t === 'windows') return 'Settings > Windows Update > Check for updates（或管理員 PowerShell: Install-WindowsUpdate 需 PSWindowsUpdate 模組）';
if (t === 'linux') return 'sudo apt update && sudo apt upgrade # Debian/Ubuntu；先備份，逐項確認';
if (t === 'macos') return 'System Settings > General > Software Update';
return '到廠商官方網站下載最新版本/韌體，備份設定後更新';
case 'firewall_off':
if (t === 'windows') return 'Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True';
if (t === 'linux') return 'sudo ufw enable # 先確認 SSH 規則，避免鎖死自己';
return '在裝置設定開啟防火牆';
case 'no_antivirus':
return t === 'windows'? '確認 Windows Security 即時保護已開啟：Get-MpComputerStatus': '安裝可信防毒/EDR 並開啟即時保護';
case 'no_encryption':
if (t === 'windows') return 'Settings > Privacy & security > Device encryption / BitLocker（先保存復原金鑰）';
if (t === 'macos') return 'System Settings > Privacy & Security > FileVault（先保存復原金鑰）';
return '啟用磁碟加密（LUKS/FileVault/BitLocker），先備份並保存復原金鑰';
case 'no_mfa': return '在帳戶保安設定啟用多重驗證 MFA（優先用驗證器 App/通行密鑰）';
case 'no_backup': return '設定自動備份（3-2-1 原則），完成後做一次還原測試';
case 'eol_os': return '規劃升級到受支援版本；過渡期隔離網絡、限制用途、加強備份';
default:
if (String(finding.code).indexOf('risky_port_') === 0) {
var p = String(finding.code).replace('risky_port_', '');
return '關閉或限制連接埠 ' + p + '（' + (RISKY_PORTS[p] || '') + '）：只容許需要的來源 IP，或改用 VPN/SSH 跳板';
}
return '按官方指引修補，修補前備份，修補後覆檢';
}
}

function patchPlan(state) {
var byId = {};
(state.assets || []).forEach(function (a) { byId[a.id] = a;});
var findings = allFindings(state);
var batches = [
{ id: 'batch1', windowKey: 'batch1_window', items: []},
{ id: 'batch2', windowKey: 'batch2_window', items: []},
{ id: 'batch3', windowKey: 'batch3_window', items: []}
];
findings.forEach(function (f) {
var idx = f.severity === 'critical' || f.severity === 'high'? 0: (f.severity === 'medium'? 1: 2);
var item = clone(f);
item.command = fixCommand(f, byId[f.assetId]);
item.approved = false;
batches[idx].items.push(item);
});
batches.forEach(function (b) {
b.totalMins = b.items.reduce(function (s, i) { return s + (i.effortMins || 0);}, 0);
});
return batches;
}

/* ---------- import: collector JSON / CSV ---------- */
function normalizeAsset(raw) {
if (!raw || typeof raw!== 'object') return null;
var c = raw.checks || {};
function boolOrNull(v) { return v === true || v === false? v: null;}
var ports = [];
if (Array.isArray(c.openPorts)) ports = c.openPorts.map(Number).filter(function (n) { return n > 0 && n < 65536;});
else if (Array.isArray(raw.openPorts)) ports = raw.openPorts.map(Number).filter(function (n) { return n > 0 && n < 65536;});
return {
id: String(raw.id || ('asset-' + Math.random().toString(36).slice(2, 9))),
name: String(raw.name || raw.hostname || raw.host || '未命名設備'),
type: ['network', 'windows', 'linux', 'macos', 'cloud', 'web'].indexOf(raw.type) >= 0? raw.type: 'network',
os: String(raw.os || ''), version: String(raw.version || ''),
host: String(raw.host || raw.hostname || raw.ip || ''),
lastSeen: String(raw.lastSeen || raw.collectedAt || '').slice(0, 10),
demo:!!raw.demo,
softwareCount: typeof raw.softwareCount === 'number'? raw.softwareCount: null,
checks: {
updates: ['ok', 'pending', 'overdue'].indexOf(c.updates) >= 0? c.updates: null,
firewall: boolOrNull(c.firewall), antivirus: boolOrNull(c.antivirus),
encryption: boolOrNull(c.encryption), backup: boolOrNull(c.backup),
mfa: boolOrNull(c.mfa), openPorts: ports, eol:!!c.eol
}
};
}

function parseCollectorJSON(text) {
var data = JSON.parse(text); /* throws on invalid — caller shows error */
var list = [];
if (Array.isArray(data)) list = data;
else if (Array.isArray(data.assets)) list = data.assets;
else if (data.asset) list = [data.asset];
else list = [data];
var assets = list.map(normalizeAsset).filter(Boolean);
var vulns = [];
if (data && Array.isArray(data.vulns)) {
vulns = data.vulns.filter(function (v) { return v && v.id;}).map(function (v) {
return { id: String(v.id), title: String(v.title || v.id), cvss: clamp(Number(v.cvss) || 0, 0, 10),
kev:!!v.kev, assetIds: Array.isArray(v.assetIds)? v.assetIds.map(String): [],
fix: String(v.fix || ''), url: String(v.url || ''), source: String(v.source || ''),
date: String(v.date || ''), demo:!!v.demo, effortMins: Number(v.effortMins) || 30};
});
}
return { assets: assets, vulns: vulns, collector: data && data.collector? String(data.collector): ''};
}

function parseCSV(text) {
var lines = String(text).split(/\r?\n/).filter(function (l) { return l.trim();});
if (lines.length < 2) return { assets: [], vulns: []};
var head = lines[0].split(',').map(function (h) { return h.trim().toLowerCase();});
var assets = [];
for (var i = 1; i < lines.length; i++) {
var cells = lines[i].split(',').map(function (c) { return c.trim();});
var row = {};
head.forEach(function (h, j) { row[h] = cells[j] || '';});
function yn(v) { v = String(v || '').toLowerCase(); return v === 'yes' || v === 'true' || v === '1' || v === '是'? true: (v === 'no' || v === 'false' || v === '0' || v === '否'? false: null);}
assets.push(normalizeAsset({
name: row.name, type: row.type, os: row.os, version: row.version, host: row.host || row.ip,
checks: { updates: row.updates || null, firewall: yn(row.firewall), antivirus: yn(row.antivirus),
encryption: yn(row.encryption), backup: yn(row.backup), mfa: yn(row.mfa),
openPorts: row.openports? row.openports.split(/[;]+/).filter(Boolean): [], eol: yn(row.eol) === true}
}));
}
return { assets: assets.filter(Boolean), vulns: []};
}

/* ---------- export / privacy ---------- */
var SECRET_KEYS = /key|token|secret|password|passwd|credential|authorization/i;
function stripSecrets(obj) {
if (Array.isArray(obj)) return obj.map(stripSecrets);
if (obj && typeof obj === 'object') {
var out = {};
Object.keys(obj).forEach(function (k) { if (!SECRET_KEYS.test(k)) out[k] = stripSecrets(obj[k]);});
return out;
}
return obj;
}
function exportState(state) {
return stripSecrets({ app: 'ShieldPostureHK', version: VERSION, exportedAt: new Date().toISOString(),
demo:!!state.demo, assets: state.assets || [], vulns: state.vulns || [], history: state.history || []});
}
/* Anonymous summary for optional AI: counts only, no hostnames/IPs/names. */
function anonymizedSummary(state) {
var byType = {}, bySev = { critical: 0, high: 0, medium: 0, low: 0}, codes = {};
(state.assets || []).forEach(function (a) { byType[a.type] = (byType[a.type] || 0) + 1;});
allFindings(state).forEach(function (f) { bySev[f.severity]++; codes[f.code] = (codes[f.code] || 0) + 1;});
return { assetCount: (state.assets || []).length, assetsByType: byType,
overallScore: overallScore(state), findingsBySeverity: bySev, findingCodes: codes,
vulnCount: (state.vulns || []).length, kevCount: (state.vulns || []).filter(function (v) { return v.kev;}).length,
demo:!!state.demo};
}
function localAnalysis(state) {
var s = anonymizedSummary(state), tips = [];
if (s.kevCount > 0) tips.push('tip_kev');
if (s.findingCodes.updates_overdue) tips.push('tip_updates');
if (s.findingCodes.no_mfa) tips.push('tip_mfa');
if (s.findingCodes.firewall_off) tips.push('tip_firewall');
if (Object.keys(s.findingCodes).some(function (c) { return c.indexOf('risky_port_') === 0;})) tips.push('tip_ports');
if (s.findingCodes.no_backup) tips.push('tip_backup');
if (s.findingCodes.eol_os) tips.push('tip_eol');
if (!tips.length && s.assetCount) tips.push('tip_good');
if (!s.assetCount) tips.push('tip_empty');
return { summary: s, tipKeys: tips};
}

/* ---------- cloud read-only checklist (guidance, no credentials) ---------- */
var CLOUD_CHECKS = [
{ id: 'azure', items: ['cloud_mfa', 'cloud_least_privilege', 'cloud_public_storage', 'cloud_defender', 'cloud_backup', 'cloud_logs']},
{ id: 'aws', items: ['cloud_mfa', 'cloud_least_privilege', 'cloud_public_storage', 'cloud_guardduty', 'cloud_backup', 'cloud_logs']},
{ id: 'gcp', items: ['cloud_mfa', 'cloud_least_privilege', 'cloud_public_storage', 'cloud_scc', 'cloud_backup', 'cloud_logs']},
{ id: 'cloudflare', items: ['cloud_mfa', 'cloud_least_privilege', 'cloud_waf', 'cloud_tls', 'cloud_logs']},
{ id: 'github', items: ['cloud_mfa', 'cloud_least_privilege', 'cloud_dependabot', 'cloud_secret_scan', 'cloud_branch_protection']}
];

/* ---------- AI providers: local first, free next, paid optional ---------- */
var AI_PROVIDERS = [
{ id: 'ollama', name: 'Ollama', kind: 'local', url: 'https://ollama.com', baseUrl: 'http://localhost:11434/v1', noteKey: 'ai_ollama_note'},
{ id: 'lmstudio', name: 'LM Studio', kind: 'local', url: 'https://lmstudio.ai', baseUrl: 'http://localhost:1234/v1', noteKey: 'ai_lmstudio_note'},
{ id: 'jan', name: 'Jan', kind: 'local', url: 'https://jan.ai', baseUrl: 'http://localhost:1337/v1', noteKey: 'ai_jan_note'},
{ id: 'gpt4all', name: 'GPT4All', kind: 'local', url: 'https://www.nomic.ai/gpt4all', baseUrl: 'http://localhost:4891/v1', noteKey: 'ai_gpt4all_note'},
{ id: 'groq', name: 'Groq', kind: 'free', url: 'https://console.groq.com', baseUrl: 'https://api.groq.com/openai/v1', noteKey: 'ai_free_note'},
{ id: 'openrouter', name: 'OpenRouter (free models)', kind: 'free', url: 'https://openrouter.ai', baseUrl: 'https://openrouter.ai/api/v1', noteKey: 'ai_free_note'},
{ id: 'openai', name: 'OpenAI', kind: 'paid', url: 'https://platform.openai.com', baseUrl: 'https://api.openai.com/v1', noteKey: 'ai_paid_note'},
{ id: 'anthropic', name: 'Anthropic Claude', kind: 'paid', url: 'https://console.anthropic.com', baseUrl: 'https://api.anthropic.com/v1', noteKey: 'ai_paid_note'}
];
function guessProvider(key) {
var k = String(key || '').trim();
if (/^sk-ant-/.test(k)) return 'anthropic';
if (/^gsk_/.test(k)) return 'groq';
if (/^sk-or-/.test(k)) return 'openrouter';
if (/^sk-/.test(k)) return 'openai';
return '';
}


  /* ---------- one-click full scan orchestration ---------- */
  var SCAN_CATEGORIES = ['windows', 'linux', 'macos', 'network', 'cloud', 'web', 'vulnmatch'];
  function scanPlan(state, opts) {
    opts = opts || {};
    var scope = opts.scope && opts.scope.length ? opts.scope : SCAN_CATEGORIES.slice();
    var steps = [];
    scope.forEach(function (cat) {
      if (cat === 'vulnmatch') {
        steps.push({ id: 'vulnmatch', category: cat, assetIds: (state.assets || []).map(function (a) { return a.id; }),
          status: (state.vulns || []).length ? 'ready' : 'uncovered', reason: (state.vulns || []).length ? '' : 'no_vuln_data' });
        return;
      }
      if (cat === 'cloud') {
        var cloudAssets = (state.assets || []).filter(function (a) { return a.type === 'cloud'; });
        steps.push({ id: 'cloud', category: cat, assetIds: cloudAssets.map(function (a) { return a.id; }),
          status: 'ready', reason: cloudAssets.length ? '' : 'checklist_only' });
        return;
      }
      var list = (state.assets || []).filter(function (a) { return a.type === cat; });
      steps.push({ id: cat, category: cat, assetIds: list.map(function (a) { return a.id; }),
        status: list.length ? 'ready' : 'uncovered', reason: list.length ? '' : 'no_assets' });
    });
    return steps;
  }
  function findingSignature(f) { return f.code + ':' + (f.assetId || '') + ':' + (f.vulnId || ''); }
  function needsReboot(f, asset) {
    if (!asset) return false;
    if (f.code === 'eol_os') return true;
    if ((f.code === 'updates_overdue' || f.code === 'updates_pending' || f.code === 'vuln') &&
        (asset.type === 'windows' || asset.type === 'linux' || asset.type === 'macos' || asset.type === 'network')) return true;
    if (f.code === 'no_encryption') return true;
    return false;
  }
  function summarizeScan(state) {
    var findings = allFindings(state);
    var byId = {};
    (state.assets || []).forEach(function (a) { byId[a.id] = a; });
    var counts = { critical: 0, high: 0, medium: 0, low: 0 };
    findings.forEach(function (f) { counts[f.severity]++; });
    var top = findings.slice(0, 5).map(function (f) {
      var item = clone(f);
      item.command = fixCommand(f, byId[f.assetId]);
      item.reboot = needsReboot(f, byId[f.assetId]);
      return item;
    });
    return { score: overallScore(state), counts: counts, total: findings.length, top: top,
      signatures: findings.map(findingSignature) };
  }
  /* What the one-click scan could NOT cover, with how to add it. Never pretend. */
  function uncoveredList(state, cloudDone) {
    var out = [];
    SCAN_CATEGORIES.forEach(function (cat) {
      if (cat === 'vulnmatch') {
        if (!(state.vulns || []).length) out.push({ category: cat, reason: 'no_vuln_data', how: 'import_vuln' });
        return;
      }
      if (cat === 'cloud') {
        var total = 0, done = 0;
        CLOUD_CHECKS.forEach(function (g) { g.items.forEach(function (i) {
          total++; if (cloudDone && cloudDone[g.id + ':' + i]) done++;
        }); });
        if (done < total) out.push({ category: cat, reason: 'cloud_incomplete', how: 'cloud_checklist', done: done, total: total });
        return;
      }
      var list = (state.assets || []).filter(function (a) { return a.type === cat; });
      if (!list.length) out.push({ category: cat, reason: 'no_assets', how: cat === 'network' ? 'add_network' : 'run_collector' });
    });
    (state.assets || []).forEach(function (a) {
      var c = a.checks || {};
      var unknown = ['updates', 'firewall', 'antivirus', 'encryption', 'backup'].filter(function (k) {
        return c[k] === null || c[k] === undefined;
      });
      if (unknown.length >= 3) out.push({ category: a.type, reason: 'partial_data', how: 'run_collector', assetName: a.name });
    });
    return out;
  }
  function diffScans(prevSignatures, currSignatures) {
    var prev = {}, curr = {};
    (prevSignatures || []).forEach(function (s) { prev[s] = true; });
    (currSignatures || []).forEach(function (s) { curr[s] = true; });
    return {
      newItems: (currSignatures || []).filter(function (s) { return !prev[s]; }),
      fixedItems: (prevSignatures || []).filter(function (s) { return !curr[s]; }),
      persistentItems: (currSignatures || []).filter(function (s) { return prev[s]; })
    };
  }


  /* ---------- report generation (local only) ---------- */
  function maskValue(v) {
    var s = String(v || '');
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
      var parts = s.split('.'); return parts[0] + '.' + parts[1] + '.*.*';
    }
    if (!s) return s;
    return s.charAt(0) + '***';
  }
  function reportData(state, kind, opts) {
    opts = opts || {};
    var mask = !!opts.mask;
    var byId = {};
    (state.assets || []).forEach(function (a) { byId[a.id] = a; });
    var sum = summarizeScan(state);
    var assets = (state.assets || []).map(function (a) {
      var c = clone(a);
      if (mask) { c.host = maskValue(c.host); c.name = maskValue(c.name); }
      c.score = Math.round(assetScore(a, state.vulns));
      c.findings = assetFindings(a).map(function (f) { return f.code; });
      return c;
    });
    var vulns = (state.vulns || []).map(function (v) {
      var c = clone(v);
      c.severity = vulnSeverity(v);
      c.affected = (v.assetIds || []).map(function (id) {
        var a = byId[id]; if (!a) return id;
        return mask ? maskValue(a.name) : a.name;
      });
      return c;
    });
    var batches = patchPlan(state).map(function (b) {
      var approved = 0;
      b.items.forEach(function (f, i) {
        var key = b.id + ':' + f.code + ':' + f.assetId + ':' + i;
        f.approved = !!(state.patchApproved && state.patchApproved[key]);
        if (f.approved) approved++;
        if (mask && f.assetName) f.assetName = maskValue(f.assetName);
      });
      return { id: b.id, windowKey: b.windowKey, totalMins: b.totalMins,
        items: b.items, approvedCount: approved, openCount: b.items.length - approved };
    });
    var hist = state.scanHistory || [];
    var diff = hist.length >= 2
      ? diffScans(hist[hist.length - 2].signatures, hist[hist.length - 1].signatures)
      : { newItems: [], fixedItems: [], persistentItems: sum.signatures };
    var sources = [];
    (state.vulns || []).forEach(function (v) {
      var label = (v.source || 'unknown') + ' (' + (v.date || '?') + ')';
      if (sources.indexOf(label) < 0) sources.push(label);
    });
    var data = {
      app: 'ShieldPostureHK', version: VERSION, kind: kind || 'simple',
      generatedAt: new Date().toISOString(), demo: !!state.demo, masked: mask,
      score: sum.score, counts: sum.counts, total: sum.total,
      top: sum.top.map(function (f) {
        var c = clone(f);
        var a = byId[f.assetId];
        c.assetName = a ? (mask ? maskValue(a.name) : a.name) : '';
        return c;
      }),
      scope: { assetCount: (state.assets || []).length,
        byType: anonymizedSummary(state).assetsByType },
      sources: sources,
      uncovered: uncoveredList(state, state.cloudDone || {})
    };
    if (kind === 'pro') {
      data.assets = assets; data.vulns = vulns;
      data.cloudDone = state.cloudDone || {};
      data.batches = batches;
    }
    if (kind === 'followup') {
      data.batches = batches; data.diff = diff;
      data.trend = (state.history || []).slice(-30);
      data.scanHistory = hist.slice(-10).map(function (h) {
        return { date: h.date, score: h.score, counts: h.counts };
      });
      data.overdue = batches[0] ? batches[0].items.filter(function (f) { return !f.approved; }) : [];
    }
    return stripSecrets(data);
  }
  function vulnCsvRows(state, opts) {
    opts = opts || {};
    var mask = !!opts.mask, byId = {};
    (state.assets || []).forEach(function (a) { byId[a.id] = a; });
    var rows = [['id', 'title', 'severity', 'cvss', 'kev', 'affected', 'fix', 'source', 'date', 'url', 'demo']];
    (state.vulns || []).forEach(function (v) {
      rows.push([v.id, v.title, vulnSeverity(v), v.cvss, v.kev ? 'yes' : 'no',
        (v.assetIds || []).map(function (id) {
          var a = byId[id]; return a ? (mask ? maskValue(a.name) : a.name) : id;
        }).join('; '),
        v.fix || '', v.source || '', v.date || '', v.url || '', v.demo ? 'demo' : '']);
    });
    allFindings(state).filter(function (f) { return f.code !== 'vuln'; }).forEach(function (f) {
      var a = byId[f.assetId];
      rows.push([f.code, f.code, f.severity, '', 'no',
        a ? (mask ? maskValue(a.name) : a.name) : '', fixCommand(f, a),
        'local-rules', '', '', state.demo ? 'demo' : '']);
    });
    return rows;
  }


  /* ---------- Vulnerability Check categories ---------- */
  var VULN_CATEGORIES = [
    { id: 'os', checks: ['os_version', 'os_eol', 'security_updates', 'pending_reboot'] },
    { id: 'software', checks: ['software_cve', 'browser_version', 'plugin_version', 'outdated_software'] },
    { id: 'config', checks: ['firewall', 'antivirus_edr', 'disk_encryption', 'auto_update', 'rdp_smb', 'account_privilege', 'password_policy', 'mfa_policy'] },
    { id: 'network', checks: ['open_ports', 'tls_version', 'cert_expiry', 'wifi_encryption', 'router_firmware'] },
    { id: 'web', checks: ['https', 'security_headers', 'web_cert', 'cms_plugins'] },
    { id: 'cloud', checks: ['public_storage', 'wide_permissions', 'cloud_mfa', 'public_admin_ports'] },
    { id: 'backup', checks: ['backup_exists', 'backup_recency', 'restore_drill'] }
  ];
  function findingCategory(f, asset) {
    var code = f.code || '';
    if (code === 'eol_os' || code.indexOf('updates_') === 0) return 'os';
    if (code === 'vuln') return asset && asset.type === 'web' ? 'web' : 'software';
    if (['firewall_off', 'no_antivirus', 'no_encryption', 'no_mfa'].indexOf(code) >= 0) {
      return asset && (asset.type === 'cloud' || asset.type === 'web') && code === 'no_mfa' ? 'cloud' : 'config';
    }
    if (code.indexOf('risky_port_') === 0) return 'network';
    if (code === 'no_backup') return 'backup';
    return 'config';
  }
  function categorizedFindings(state) {
    var byId = {};
    (state.assets || []).forEach(function (a) { byId[a.id] = a; });
    var groups = {};
    VULN_CATEGORIES.forEach(function (c) { groups[c.id] = []; });
    allFindings(state).forEach(function (f) {
      var item = clone(f);
      item.category = findingCategory(f, byId[f.assetId]);
      item.signature = findingSignature(f);
      var mark = state.riskMarks && state.riskMarks[item.signature];
      item.mark = mark ? mark.status : '';
      item.markReason = mark ? mark.reason : '';
      groups[item.category].push(item);
    });
    return groups;
  }


  /* ---------- company-internal roles & assignment ---------- */
  function roleTabs(role, mode) {
    if (role === 'boss') return ['home', 'scan', 'network', 'report', 'help'];
    if (role === 'staff') return ['home', 'scan', 'patch', 'report', 'help'];
    return mode === 'advanced'
      ? ['home', 'scan', 'assets', 'vulns', 'patch', 'network', 'cloud', 'ai', 'report', 'settings', 'help']
      : ['home', 'scan', 'vulns', 'network', 'assets', 'patch', 'report', 'settings', 'help'];
  }
  function assignmentStatus(assignment, today) {
    if (!assignment) return 'open';
    if (assignment.status === 'done' || assignment.status === 'accepted') return assignment.status;
    if (assignment.due && today && assignment.due < today) return 'overdue';
    return assignment.status || 'open';
  }


  /* ---------- network / architecture diagrams ---------- */
  function nodeHealth(state, asset) {
    var sc = assetScore(asset, state.vulns);
    return sc >= 85 ? 'green' : (sc >= 65 ? 'yellow' : 'red');
  }
  function buildDiagram(state, kind) {
    var nodes = [], edges = [];
    function add(id, label, type, x, y, extra) {
      var n = { id: id, label: label, type: type, x: x, y: y, group: '', note: '', manual: false };
      if (extra) Object.keys(extra).forEach(function (k) { n[k] = extra[k]; });
      nodes.push(n); return n;
    }
    if (kind === 'arch') {
      add('internet', 'Internet', 'cloud', 400, 40, { group: 'external' });
      add('auth', 'Identity / MFA', 'auth', 120, 160, { group: 'internal' });
      add('backup', 'Backup', 'backup', 680, 160, { group: 'internal' });
      var webs = (state.assets || []).filter(function (a) { return a.type === 'web'; });
      var clouds = (state.assets || []).filter(function (a) { return a.type === 'cloud'; });
      var servers = (state.assets || []).filter(function (a) { return a.type === 'linux' || a.type === 'windows'; });
      webs.forEach(function (a, i) {
        add('n-' + a.id, a.name, 'web', 160 + i * 220, 160, { assetId: a.id, health: nodeHealth(state, a), group: 'external' });
        edges.push({ from: 'internet', to: 'n-' + a.id, inferred: true });
        edges.push({ from: 'auth', to: 'n-' + a.id, inferred: true });
      });
      servers.forEach(function (a, i) {
        add('n-' + a.id, a.name, 'server', 120 + (i % 4) * 190, 320 + Math.floor(i / 4) * 130,
          { assetId: a.id, health: nodeHealth(state, a), group: 'internal' });
        edges.push({ from: 'backup', to: 'n-' + a.id, inferred: true });
      });
      clouds.forEach(function (a, i) {
        add('n-' + a.id, a.name, 'cloud', 560 + i * 200, 320, { assetId: a.id, health: nodeHealth(state, a), group: 'cloud' });
        edges.push({ from: 'internet', to: 'n-' + a.id, inferred: true });
      });
      if (!webs.length && !clouds.length && !servers.length) {
        add('uncovered', 'uncovered', 'unknown', 400, 320, { group: 'uncovered' });
      }
      return { kind: kind, nodes: nodes, edges: edges };
    }
    /* network diagram */
    add('internet', 'Internet', 'cloud', 400, 40, { group: 'external' });
    var routers = (state.assets || []).filter(function (a) { return a.type === 'network'; });
    var others = (state.assets || []).filter(function (a) { return a.type !== 'network' && a.type !== 'cloud'; });
    var clouds2 = (state.assets || []).filter(function (a) { return a.type === 'cloud'; });
    if (routers.length) {
      routers.forEach(function (a, i) {
        add('n-' + a.id, a.name, 'router', 280 + i * 240, 150, { assetId: a.id, health: nodeHealth(state, a), group: 'network' });
        edges.push({ from: 'internet', to: 'n-' + a.id, inferred: true });
      });
    } else {
      add('router-unknown', 'router?', 'router', 400, 150, { group: 'uncovered', health: 'yellow' });
      edges.push({ from: 'internet', to: 'router-unknown', inferred: true });
    }
    var hubId = routers.length ? 'n-' + routers[0].id : 'router-unknown';
    others.forEach(function (a, i) {
      var col = i % 4, row = Math.floor(i / 4);
      add('n-' + a.id, a.name, a.type, 90 + col * 210, 300 + row * 140,
        { assetId: a.id, health: nodeHealth(state, a), group: a.dept || a.type });
      edges.push({ from: hubId, to: 'n-' + a.id, inferred: true });
    });
    clouds2.forEach(function (a, i) {
      add('n-' + a.id, a.name, 'cloud', 640 + i * 180, 150, { assetId: a.id, health: nodeHealth(state, a), group: 'cloud' });
      edges.push({ from: 'internet', to: 'n-' + a.id, inferred: true });
    });
    var unc = uncoveredList(state, state.cloudDone || {});
    if (unc.length) add('uncovered-zone', 'uncovered (' + unc.length + ')', 'unknown', 400, 300 + Math.ceil(Math.max(others.length, 1) / 4) * 140, { group: 'uncovered', health: 'yellow' });
    return { kind: 'network', nodes: nodes, edges: edges };
  }
  /* Re-scan merge: keep manual positions/names/edges, highlight new, flag missing. */
  function mergeDiagram(existing, fresh) {
    if (!existing || !existing.nodes) return { diagram: fresh, added: fresh.nodes.map(function (n) { return n.id; }), missing: [], conflicts: [] };
    var oldById = {}, freshIds = {}, added = [], missing = [], conflicts = [];
    existing.nodes.forEach(function (n) { oldById[n.id] = n; });
    var nodes = fresh.nodes.map(function (n) {
      freshIds[n.id] = true;
      var old = oldById[n.id];
      if (!old) { added.push(n.id); var c = clone(n); c.isNew = true; return c; }
      var merged = clone(n);
      if (old.manual) {
        merged.x = old.x; merged.y = old.y; merged.manual = true;
        if (old.label !== n.label) { merged.label = old.label; conflicts.push({ id: n.id, field: 'label', kept: old.label, scanned: n.label }); }
        merged.group = old.group || n.group; merged.note = old.note || '';
      }
      return merged;
    });
    existing.nodes.forEach(function (n) {
      if (!freshIds[n.id] && n.assetId) {
        missing.push(n.id);
        var c = clone(n); c.missing = true; nodes.push(c);
      } else if (!freshIds[n.id] && n.manual) {
        nodes.push(clone(n)); /* keep manually added nodes */
      }
    });
    var edgeKey = function (e) { return e.from + '>' + e.to; };
    var edges = fresh.edges.slice();
    var seen = {};
    edges.forEach(function (e) { seen[edgeKey(e)] = true; });
    (existing.edges || []).forEach(function (e) {
      if (e.manual && !seen[edgeKey(e)]) edges.push(clone(e));
    });
    return { diagram: { kind: fresh.kind, nodes: nodes, edges: edges }, added: added, missing: missing, conflicts: conflicts };
  }
  function autoLayout(diagram) {
    var d = clone(diagram);
    d.nodes.forEach(function (n, i) {
      if (n.id === 'internet') { n.x = 400; n.y = 40; return; }
      var idx = i - 1;
      n.x = 90 + (idx % 4) * 210;
      n.y = 170 + Math.floor(idx / 4) * 140;
    });
    return d;
  }

var api = { VERSION: VERSION, RISKY_PORTS: RISKY_PORTS, demoData: demoData, assetFindings: assetFindings,
vulnSeverity: vulnSeverity, allFindings: allFindings, assetScore: assetScore, overallScore: overallScore,
scoreBand: scoreBand, topActions: topActions, fixCommand: fixCommand, patchPlan: patchPlan,
normalizeAsset: normalizeAsset, parseCollectorJSON: parseCollectorJSON, parseCSV: parseCSV,
stripSecrets: stripSecrets, exportState: exportState, anonymizedSummary: anonymizedSummary,
localAnalysis: localAnalysis, SCAN_CATEGORIES: SCAN_CATEGORIES, scanPlan: scanPlan,
    findingSignature: findingSignature, needsReboot: needsReboot, summarizeScan: summarizeScan,
    uncoveredList: uncoveredList, diffScans: diffScans, maskValue: maskValue,
    reportData: reportData, vulnCsvRows: vulnCsvRows, VULN_CATEGORIES: VULN_CATEGORIES,
    findingCategory: findingCategory, categorizedFindings: categorizedFindings, roleTabs: roleTabs, assignmentStatus: assignmentStatus, buildDiagram: buildDiagram, mergeDiagram: mergeDiagram,
    autoLayout: autoLayout, nodeHealth: nodeHealth, CLOUD_CHECKS: CLOUD_CHECKS, AI_PROVIDERS: AI_PROVIDERS, guessProvider: guessProvider};
if (typeof module!== 'undefined' && module.exports) module.exports = api;
root.SP = api;
})(typeof window!== 'undefined'? window: globalThis);
