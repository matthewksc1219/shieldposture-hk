/* ShieldPosture HK core logic — pure, testable, zero dependency.
Read-only assessment only: no scanning, no exploitation, no remote fixing.
Works in browser (window.SP) and Node (module.exports) for tests. */
(function (root) {
'use strict';

var VERSION = '1.3.0';
var RISKY_PORTS = { 21: 'FTP', 23: 'Telnet', 445: 'SMB', 3389: 'RDP', 5900: 'VNC', 6379: 'Redis', 27017: 'MongoDB'};
var SEV_DEDUCT = { critical: 15, high: 10, medium: 5, low: 2};
var SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4};

function clone(o) { return JSON.parse(JSON.stringify(o));}
function clamp(n, lo, hi) { return Math.max(lo, Math.min(hi, n));}


/* ---------- organisation templates: company / school / care home / NGO / church ---------- */
var ORG_TEMPLATES = {
  company: { privacyKey: 'org_privacy_company', rooms: [
    { name: '辦公室', template: 'office', floor: '1樓', owner: '行政部' },
    { name: '會議室', template: 'meeting', floor: '1樓', owner: '行政部' },
    { name: '伺服器房', template: 'server', floor: '1樓', owner: 'IT 部' },
    { name: '財務室', template: 'finance', floor: '1樓', owner: '財務部' },
    { name: '接待處', template: 'reception', floor: '地下', owner: '行政部' },
    { name: '倉庫', template: 'warehouse', floor: '地下', owner: '倉務部' } ] },
  school: { privacyKey: 'org_privacy_school', rooms: [
    { name: '課室', nameKey: 'org_room_classroom', template: 'classroom', floor: '1樓', owner: 'IT 統籌' },
    { name: '電腦室', nameKey: 'org_room_computer', template: 'classroom', floor: '1樓', owner: 'IT 統籌' },
    { name: '圖書館', nameKey: 'org_room_library', template: 'activity', floor: '地下', owner: '圖書館主任' },
    { name: '教員室', nameKey: 'org_room_staffroom', template: 'office', floor: '1樓', owner: '校務處' },
    { name: '校務處', nameKey: 'org_room_schooloffice', template: 'office', floor: '地下', owner: '校務處' },
    { name: '禮堂', nameKey: 'org_room_hall', template: 'activity', floor: '地下', owner: '總務組' },
    { name: '伺服器房', nameKey: 'room_tpl_server', template: 'server', floor: '1樓', owner: 'IT 統籌' } ] },
  carehome: { privacyKey: 'org_privacy_carehome', rooms: [
    { name: '護士站', nameKey: 'org_room_nurse', template: 'office', floor: '1樓', owner: '護士主管' },
    { name: '藥房/藥物室', nameKey: 'org_room_pharmacy', template: 'custom', floor: '1樓', owner: '護士主管' },
    { name: '院友房間區', nameKey: 'org_room_resident', template: 'custom', floor: '2樓', owner: '院長' },
    { name: '活動室', nameKey: 'room_tpl_activity', template: 'activity', floor: '地下', owner: '社工' },
    { name: '辦公室', nameKey: 'room_tpl_office', template: 'office', floor: '地下', owner: '行政' },
    { name: '廚房', nameKey: 'org_room_kitchen', template: 'custom', floor: '地下', owner: '行政' },
    { name: '伺服器房', nameKey: 'room_tpl_server', template: 'server', floor: '地下', owner: '行政' } ] },
  ngo: { privacyKey: 'org_privacy_ngo', rooms: [
    { name: '活動室', nameKey: 'room_tpl_activity', template: 'activity', floor: '地下', owner: '中心主任' },
    { name: '輔導室', nameKey: 'org_room_counselling', template: 'custom', floor: '1樓', owner: '社工' },
    { name: '辦公室', nameKey: 'room_tpl_office', template: 'office', floor: '1樓', owner: '行政' },
    { name: '接待處', nameKey: 'room_tpl_reception', template: 'reception', floor: '地下', owner: '中心主任' },
    { name: '分中心', nameKey: 'org_room_branch', template: 'office', site: '分中心', floor: '地下', owner: '中心主任' },
    { name: '伺服器房', nameKey: 'room_tpl_server', template: 'server', floor: '1樓', owner: '行政' } ] },
  church: { privacyKey: 'org_privacy_church', rooms: [
    { name: '禮堂', nameKey: 'org_room_hall', template: 'activity', floor: '地下', owner: '堂務' },
    { name: '辦公室', nameKey: 'room_tpl_office', template: 'office', floor: '1樓', owner: '堂務' },
    { name: '活動室', nameKey: 'room_tpl_activity', template: 'activity', floor: '1樓', owner: '堂務' },
    { name: '接待處', nameKey: 'room_tpl_reception', template: 'reception', floor: '地下', owner: '堂務' },
    { name: '伺服器房', nameKey: 'room_tpl_server', template: 'server', floor: '1樓', owner: '影音/IT' } ] }
};
function applyOrgTemplate(state, orgType, labels) {
  var tpl = ORG_TEMPLATES[orgType];
  if (!tpl) return 0;
  state.orgType = orgType;
  state.rooms = state.rooms || [];
  var added = 0;
  tpl.rooms.forEach(function (r, i) {
    var name = (labels && labels[i]) || r.name;
    var exists = state.rooms.some(function (x) {
      return x.name === name && (x.floor || '') === (r.floor || '') && (x.site || '') === (r.site || '');
    });
    if (!exists) {
      addRoom(state, { name: name, template: r.template, floor: r.floor || '', site: r.site || '', owner: r.owner || '' });
      added++;
    }
  });
  return added;
}
function orgRoleKey(orgType, role) {
  var valid = ['company', 'school', 'carehome', 'ngo', 'church'];
  var org = valid.indexOf(orgType) >= 0 ? orgType : 'company';
  return 'org_role_' + org + '_' + role;
}

/* ---------- demo data (clearly labelled, NOT real CVE data) ---------- */
function demoData(orgType) {
var demo = {
demo: true, orgType: orgType || 'company',
rooms: [
{ id: 'room-office', name: '辦公室', site: '總公司', floor: '1樓', template: 'office', owner: '行政部', demo: true },
{ id: 'room-meeting', name: '會議室', site: '總公司', floor: '1樓', template: 'meeting', owner: '行政部', demo: true },
{ id: 'room-server', name: '伺服器房', site: '總公司', floor: '1樓', template: 'server', owner: 'IT 部', demo: true },
{ id: 'room-finance', name: '財務室', site: '總公司', floor: '1樓', template: 'finance', owner: '財務部', demo: true },
{ id: 'room-warehouse', name: '倉庫', site: '總公司', floor: '地下', template: 'warehouse', owner: '倉務部', demo: true }
],
assets: [
{ id: 'demo-router', roomId: 'room-server', name: '家中路由器 Router', type: 'network', os: 'RouterOS (示範)', version: '6.49', host: '192.168.1.1', lastSeen: '2026-12-19', demo: true,
checks: { updates: 'overdue', firewall: true, antivirus: null, encryption: null, backup: false, mfa: false, openPorts: [23, 80], eol: false}},
{ id: 'demo-win', roomId: 'room-office', name: '辦公室 Windows 電腦', type: 'windows', os: 'Windows 11', version: '23H2', host: 'OFFICE-PC01', lastSeen: '2026-12-19', demo: true,
checks: { updates: 'pending', firewall: true, antivirus: true, encryption: false, backup: true, mfa: null, openPorts: [3389], eol: false}},
{ id: 'demo-linux', roomId: 'room-server', name: 'Linux 伺服器', type: 'linux', os: 'Ubuntu', version: '22.04 LTS', host: 'srv-demo', lastSeen: '2026-12-18', demo: true,
checks: { updates: 'ok', firewall: true, antivirus: false, encryption: true, backup: true, mfa: null, openPorts: [22, 443], eol: false}},
{ id: 'demo-oldwin', roomId: 'room-warehouse', name: '舊 Windows 10 電腦', type: 'windows', os: 'Windows 10', version: '21H2', host: 'OLD-PC', lastSeen: '2026-12-10', demo: true,
checks: { updates: 'overdue', firewall: false, antivirus: false, encryption: false, backup: false, mfa: null, openPorts: [445], eol: true}},
{ id: 'demo-cloud', roomId: 'room-cloud', name: '雲端帳戶 Cloud account', type: 'cloud', os: 'Microsoft Azure (示範)', version: '-', host: 'demo-subscription', lastSeen: '2026-12-19', demo: true,
checks: { updates: null, firewall: true, antivirus: null, encryption: true, backup: false, mfa: false, openPorts: [], eol: false}},
{ id: 'demo-web', roomId: 'room-cloud', name: '網站 Website', type: 'web', os: 'WordPress (示範)', version: '6.4', host: 'demo.example', lastSeen: '2026-12-19', demo: true,
checks: { updates: 'pending', firewall: null, antivirus: null, encryption: true, backup: true, mfa: false, openPorts: [443], eol: false}},
{ id: 'demo-printer', roomId: 'room-meeting', name: '會議室打印機', type: 'network', os: 'Printer firmware (示範)', version: '2.1', host: 'PRN-MEET', lastSeen: '2026-12-19', demo: true,
checks: { updates: 'pending', firewall: true, antivirus: null, encryption: null, backup: null, mfa: null, openPorts: [9100], eol: false}},
{ id: 'demo-finance-pc', roomId: 'room-finance', name: '財務室電腦', type: 'windows', os: 'Windows 11', version: '24H2', host: 'FIN-PC01', lastSeen: '2026-12-19', demo: true,
checks: { updates: 'ok', firewall: true, antivirus: true, encryption: true, backup: true, mfa: null, openPorts: [], eol: false}},
{ id: 'demo-nas', roomId: 'room-server', name: 'NAS 備份機', type: 'linux', os: 'NAS OS (示範)', version: '5.2', host: 'nas-demo', lastSeen: '2026-12-19', demo: true,
checks: { updates: 'ok', firewall: true, antivirus: null, encryption: true, backup: true, mfa: true, openPorts: [443], eol: false}}
],
wifi: { aps: [
{ id:'demo-ap1', ssid:'Office-WiFi (示範)', bssid:'AA:BB:CC:00:00:01', encryption:'wpa2', wps:true, guest:true, guestIsolated:false, firmwareOutdated:true, defaultAdminPasswordChanged:false, hiddenSsid:false, enterpriseAuth:false, channel:6, signal:-55, known:true, roomId:'room-office', demo:true },
{ id:'demo-ap2', ssid:'Guest (示範)', bssid:'AA:BB:CC:00:00:02', encryption:'open', wps:false, guest:true, guestIsolated:true, firmwareOutdated:false, defaultAdminPasswordChanged:true, hiddenSsid:false, enterpriseAuth:false, channel:6, signal:-70, known:true, roomId:'room-meeting', demo:true }
]},
intelMeta: { source:'示範資料', fetchedAt:'2026-12-19' },
cloudSnapshots: [ { provider:'azure', assetId:'demo-cloud', publicStorage:false, broadPermissions:true, mfaEnabled:false, publicAdminPorts:false, loggingEnabled:true, backupEnabled:false, demo:true } ],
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
if (orgType && orgType !== 'company' && ORG_TEMPLATES[orgType]) {
  var orgRooms = ORG_TEMPLATES[orgType].rooms.map(function (r, i) {
    return { id: 'room-org-' + i, name: r.name, site: r.site || '', floor: r.floor || '',
      template: r.template, owner: r.owner || '', demo: true };
  });
  demo.rooms = orgRooms;
  var map = { 'demo-router': 6, 'demo-win': 0, 'demo-linux': 6, 'demo-oldwin': 0,
    'demo-printer': 1, 'demo-finance-pc': 2, 'demo-nas': 6 };
  demo.assets.forEach(function (a) {
    if (a.type === 'cloud' || a.type === 'web') { a.roomId = 'room-cloud'; return; }
    var idx = Math.min(map[a.id] !== undefined ? map[a.id] : 0, orgRooms.length - 1);
    a.roomId = orgRooms[idx].id;
  });
}
return demo;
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
out = out.concat(wifiFindings(state));
(state.cloudSnapshots || []).forEach(function (s) { out = out.concat(cloudSnapshotFindings(s)); });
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
case 'wifi_open': case 'wifi_wep': return '即刻改用 WPA3（或至少 WPA2-AES）加密並設定強密碼，通知使用者重新連接';
case 'wifi_wps': return '在路由器/AP 設定關閉 WPS';
case 'wifi_guest_not_isolated': case 'wifi_guest_isolation_unknown': return '開啟訪客網絡隔離（AP/Client isolation、獨立 VLAN），訪客唔可入內網';
case 'wifi_default_admin': return '更改路由器/AP 管理員預設密碼（只提醒，唔試密碼）';
case 'wifi_unknown_ap': case 'wifi_suspect_ap': return '請確認係咪機構設備：核對資產清單同實物位置，唔好斷言係攻擊；唔明就通知 IT';
case 'cloud_public_storage': return '關閉公開存取，改私有 + 需要時用限時簽名連結';
case 'cloud_broad_permissions': return '收窄權限到最小唯讀/職責所需，移除過寬角色';
case 'cloud_no_mfa': return '為雲端管理帳戶啟用 MFA';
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
demo:!!raw.demo, roomId: String(raw.roomId || ''), site: String(raw.site || ''), floor: String(raw.floor || ''), roomName: String(raw.roomName || raw.room || ''),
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
var rooms = (data && Array.isArray(data.rooms)) ? data.rooms.map(normalizeRoom).filter(Boolean) : [];
return { assets: assets, vulns: vulns, rooms: rooms, collector: data && data.collector? String(data.collector): ''};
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
name: row.name, type: row.type, os: row.os, version: row.version, host: row.host || row.ip, roomId: row.roomid || '', roomName: row.room || '', site: row.site || '', floor: row.floor || '',
checks: { updates: row.updates || null, firewall: yn(row.firewall), antivirus: yn(row.antivirus),
encryption: yn(row.encryption), backup: yn(row.backup), mfa: yn(row.mfa),
openPorts: row.openports? row.openports.split(/[;]+/).filter(Boolean): [], eol: yn(row.eol) === true}
}));
}
return { assets: assets.filter(Boolean), vulns: [], rooms: []};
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
demo:!!state.demo, orgType: state.orgType || 'company', rooms: state.rooms || [], assets: state.assets || [], vulns: state.vulns || [], history: state.history || []});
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
  var SCAN_CATEGORIES = ['windows', 'linux', 'macos', 'network', 'wifi', 'cloud', 'web', 'vulnmatch'];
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
      if (cat === 'wifi') {
        var aps = wifiAps(state);
        steps.push({ id: 'wifi', category: cat, assetIds: aps.map(function (a) { return a.id || a.ssid; }),
          status: aps.length ? 'ready' : 'uncovered', reason: aps.length ? '' : 'no_wifi_data' });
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
    var counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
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
      if (cat === 'wifi') {
        if (!wifiAps(state).length) out.push({ category: cat, reason: 'no_wifi_data', how: 'add_wifi' });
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
      var rm = roomById(state, assetRoomId(state, a));
      c.roomId = rm ? rm.id : ''; c.roomName = rm ? (mask ? maskValue(rm.name) : rm.name) : '';
      c.site = rm ? (rm.site || '') : ''; c.floor = rm ? (rm.floor || '') : '';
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
    var roomRows = roomSummary(state).map(function (r) {
      return { id: r.room.id, name: mask ? maskValue(r.room.name) : r.room.name,
        site: r.room.site || '', floor: r.room.floor || '', owner: mask ? maskValue(r.room.owner || '') : (r.room.owner || ''),
        assetCount: r.assetCount, score: r.score, counts: r.counts, critical: r.counts.critical,
        worstAsset: r.worstAsset ? (mask ? maskValue(r.worstAsset.name) : r.worstAsset.name) : '',
        worstScore: r.worstAsset ? r.worstAsset.score : null };
    });
    var sources = [];
(state.vulns || []).forEach(function (v) {
      var label = (v.source || 'unknown') + ' (' + (v.date || '?') + ')';
      if (sources.indexOf(label) < 0) sources.push(label);
    });
    var data = {
      app: 'ShieldPostureHK', version: VERSION, kind: kind || 'simple',
      generatedAt: new Date().toISOString(), demo: !!state.demo, masked: mask, orgType: state.orgType || 'company',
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
      rooms: roomRows,
      wifi: { apCount: wifiAps(state).length, findings: wifiFindings(state).map(function(f){ var c=clone(f); if(mask){c.ssid=maskValue(c.ssid); c.bssid=maskValue(c.bssid); c.assetName=maskValue(c.assetName);} return c; }) },
      intel: intelFreshness(state.intelMeta),
      updatePlan: updateRecommendations(state),
      aiAdvisor: aiAdvisor(state),
      cloudProviders: (state.cloudSnapshots||[]).map(function(s){ return {provider:s.provider, findings: cloudSnapshotFindings(s).map(function(f){return f.code;})}; }),
      guard: { backupSchedules: backupScheduleReview(state), backup321: backupReview(state).passed + '/' + backupReview(state).total,
        accounts: accountReview(state), lifecycleBudgetHKD: assetLifecycle(state).totalBudgetHKD,
        complianceCertification: false, centre: securityCentre(state), todos: unifiedTodos(state).length },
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
    { id: 'backup', checks: ['backup_exists', 'backup_recency', 'restore_drill'] },
    { id: 'wifi', checks: ['wifi_encryption', 'wifi_wps', 'wifi_guest_isolation', 'wifi_firmware', 'wifi_default_admin', 'wifi_suspect_ap', 'wifi_enterprise_auth'] }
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
    if (code.indexOf('wifi_') === 0) return 'wifi';
    if (code.indexOf('cloud_') === 0) return 'cloud';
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
    if (role === 'boss') return ['home', 'scan', 'network', 'report', 'learn', 'guard', 'help'];
    if (role === 'staff') return ['home', 'scan', 'patch', 'report', 'learn', 'guard', 'help'];
    return mode === 'advanced'
      ? ['home', 'scan', 'assets', 'vulns', 'patch', 'network', 'cloud', 'ai', 'report', 'learn', 'guard', 'settings', 'help']
      : ['home', 'scan', 'vulns', 'network', 'assets', 'patch', 'report', 'learn', 'guard', 'settings', 'help'];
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
  /* ---------- rooms: site -> floor -> room -> device ---------- */
  var ROOM_TEMPLATES = ['office', 'meeting', 'server', 'reception', 'finance', 'it', 'warehouse', 'classroom', 'activity', 'cloud', 'custom'];
  var CLOUD_ROOM = { id: 'room-cloud', name: '雲端 Cloud', site: '', floor: '', template: 'cloud', owner: 'IT 部', virtual: true };
  var UNASSIGNED_ROOM = { id: 'room-unassigned', name: '未分配', site: '', floor: '', template: 'custom', owner: '', virtual: true };
  function normalizeRoom(raw) {
    if (!raw || typeof raw !== 'object' || !raw.name) return null;
    return { id: String(raw.id || ('room-' + Math.random().toString(36).slice(2, 9))),
      name: String(raw.name), site: String(raw.site || ''), floor: String(raw.floor || ''),
      template: ROOM_TEMPLATES.indexOf(raw.template) >= 0 ? raw.template : 'custom',
      owner: String(raw.owner || ''), demo: !!raw.demo, virtual: !!raw.virtual };
  }
  function effectiveRooms(state) {
    var rooms = (state.rooms || []).map(normalizeRoom).filter(Boolean)
      .filter(function (r) { return r.id !== CLOUD_ROOM.id && r.id !== UNASSIGNED_ROOM.id; });
    rooms.push(clone(CLOUD_ROOM));
    var hasUnassigned = (state.assets || []).some(function (a) { return !assetRoomId(state, a); });
    if (hasUnassigned) rooms.push(clone(UNASSIGNED_ROOM));
    return rooms;
  }
  function roomById(state, id) {
    if (id === CLOUD_ROOM.id) return clone(CLOUD_ROOM);
    if (id === UNASSIGNED_ROOM.id) return clone(UNASSIGNED_ROOM);
    var found = (state.rooms || []).filter(function (r) { return r.id === id; })[0];
    return found ? normalizeRoom(found) : null;
  }
  function assetRoomId(state, asset) {
    if (!asset) return '';
    if (asset.roomId === CLOUD_ROOM.id) return CLOUD_ROOM.id;
    if (asset.roomId && (state.rooms || []).some(function (r) { return r.id === asset.roomId; })) return asset.roomId;
    if (asset.type === 'cloud' || asset.type === 'web') return CLOUD_ROOM.id;
    return '';
  }
  function addRoom(state, raw) {
    var room = normalizeRoom(raw);
    if (!room) return null;
    state.rooms = state.rooms || [];
    if (state.rooms.some(function (r) { return r.id === room.id; })) room.id = room.id + '-' + Math.random().toString(36).slice(2, 6);
    state.rooms.push(room);
    return room;
  }
  function renameRoom(state, id, patch) {
    if (id === CLOUD_ROOM.id || id === UNASSIGNED_ROOM.id) return false;
    var room = (state.rooms || []).filter(function (r) { return r.id === id; })[0];
    if (!room) return false;
    ['name', 'site', 'floor', 'owner', 'template'].forEach(function (k) {
      if (patch && patch[k] !== undefined && String(patch[k]).trim()) room[k] = String(patch[k]).trim();
    });
    return true;
  }
  function deleteRoom(state, id) {
    if (id === CLOUD_ROOM.id || id === UNASSIGNED_ROOM.id) return false;
    var before = (state.rooms || []).length;
    state.rooms = (state.rooms || []).filter(function (r) { return r.id !== id; });
    if (state.rooms.length === before) return false;
    (state.assets || []).forEach(function (a) { if (a.roomId === id) a.roomId = ''; });
    return true;
  }
  function assignAssets(state, assetIds, roomId) {
    if (roomId && !roomById(state, roomId)) return 0;
    var n = 0;
    (state.assets || []).forEach(function (a) {
      if ((assetIds || []).indexOf(a.id) >= 0) { a.roomId = roomId || ''; n++; }
    });
    return n;
  }
  function roomSummary(state) {
    return effectiveRooms(state).map(function (room) {
      var assets = (state.assets || []).filter(function (a) {
        var rid = assetRoomId(state, a);
        return room.id === UNASSIGNED_ROOM.id ? !rid : rid === room.id;
      });
      var counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
      var worst = null, scoreSum = 0;
      assets.forEach(function (a) {
        var sc = Math.round(assetScore(a, state.vulns));
        scoreSum += sc;
        if (!worst || sc < worst.score) worst = { id: a.id, name: a.name, score: sc };
        assetFindings(a).forEach(function (f) { counts[f.severity]++; });
      });
      wifiFindings(state).forEach(function (f) { if (f.roomId === room.id) counts[f.severity]++; });
      (state.vulns || []).forEach(function (v) {
        var inRoom = (v.assetIds || []).some(function (id) {
          return assets.some(function (a) { return a.id === id; });
        });
        if (inRoom) counts[vulnSeverity(v)]++;
      });
      var score = assets.length ? Math.round(scoreSum / assets.length) : null;
      return { room: room, assetCount: assets.length, assetIds: assets.map(function (a) { return a.id; }),
        score: score, band: scoreBand(score), counts: counts, worstAsset: worst,
        health: score === null ? 'yellow' : (score >= 85 ? 'green' : (score >= 65 ? 'yellow' : 'red')) };
    });
  }
  function roomCsvRows(state) {
    var rows = [['room_id', 'room', 'site', 'floor', 'template', 'owner', 'asset_id', 'asset_name', 'host']];
    effectiveRooms(state).forEach(function (room) {
      var assets = (state.assets || []).filter(function (a) {
        var rid = assetRoomId(state, a);
        return room.id === UNASSIGNED_ROOM.id ? !rid : rid === room.id;
      });
      if (!assets.length) rows.push([room.id, room.name, room.site || '', room.floor || '', room.template, room.owner || '', '', '', '']);
      assets.forEach(function (a) {
        rows.push([room.id, room.name, room.site || '', room.floor || '', room.template, room.owner || '', a.id, a.name, a.host || '']);
      });
    });
    return rows;
  }
  /* Parse room CSV (export format or simple room,site,floor,asset_name). Returns rooms + assignments by asset id/name/host. */
  function parseRoomCSV(text) {
    var lines = String(text).split(/\r?\n/).filter(function (l) { return l.trim(); });
    if (lines.length < 2) return { rooms: [], assignments: [] };
    function splitCsv(line) {
      var out = [], cur = '', q = false;
      for (var i = 0; i < line.length; i++) {
        var ch = line[i];
        if (q) { if (ch === '"') { if (line[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += ch; }
        else if (ch === '"') q = true;
        else if (ch === ',') { out.push(cur.trim()); cur = ''; }
        else cur += ch;
      }
      out.push(cur.trim()); return out;
    }
    var head = splitCsv(lines[0]).map(function (h) { return h.toLowerCase(); });
    var roomsByKey = {}, rooms = [], assignments = [];
    for (var i = 1; i < lines.length; i++) {
      var cells = splitCsv(lines[i]), row = {};
      head.forEach(function (h, j) { row[h] = cells[j] || ''; });
      var roomName = row.room || row.room_name || '';
      if (!roomName) continue;
      var key = (row.room_id || '') + '|' + roomName + '|' + (row.site || '') + '|' + (row.floor || '');
      if (!roomsByKey[key]) {
        var room = normalizeRoom({ id: row.room_id || undefined, name: roomName, site: row.site,
          floor: row.floor, template: row.template, owner: row.owner });
        roomsByKey[key] = room; rooms.push(room);
      }
      if (row.asset_id || row.asset_name || row.host) {
        assignments.push({ roomId: roomsByKey[key].id, assetId: row.asset_id || '',
          assetName: row.asset_name || '', host: row.host || '' });
      }
    }
    return { rooms: rooms, assignments: assignments };
  }
  function applyRoomImport(state, parsed) {
    state.rooms = state.rooms || [];
    var idMap = {};
    (parsed.rooms || []).forEach(function (r) {
      if (r.id === CLOUD_ROOM.id || r.id === UNASSIGNED_ROOM.id) { idMap[r.id] = r.id; return; }
      var existing = state.rooms.filter(function (x) { return x.id === r.id; })[0] ||
        state.rooms.filter(function (x) { return x.name === r.name && (x.site || '') === (r.site || '') && (x.floor || '') === (r.floor || ''); })[0];
      if (existing) { idMap[r.id] = existing.id; }
      else { var added = addRoom(state, r); idMap[r.id] = added.id; }
    });
    var n = 0;
    (parsed.assignments || []).forEach(function (asg) {
      var asset = (state.assets || []).filter(function (a) {
        return (asg.assetId && a.id === asg.assetId) || (asg.host && a.host === asg.host) ||
          (asg.assetName && a.name === asg.assetName);
      })[0];
      if (asset && idMap[asg.roomId]) { asset.roomId = idMap[asg.roomId]; n++; }
    });
    return n;
  }

  function buildDiagram(state, kind) {
    var nodes = [], edges = [], roomBoxes = [];
    function add(id, label, type, x, y, extra) {
      var n = { id: id, label: label, type: type, x: x, y: y, group: '', note: '', manual: false, roomId: '' };
      if (extra) Object.keys(extra).forEach(function (k) { n[k] = extra[k]; });
      nodes.push(n); return n;
    }
    add('internet', 'Internet', 'cloud', 400, 42, { group: 'external' });
    var summaries = roomSummary(state);
    var y = 104;
    var assetNodeId = {};
    summaries.forEach(function (sum) {
      var room = sum.room;
      var assets = sum.assetIds.map(function (id) {
        return (state.assets || []).filter(function (a) { return a.id === id; })[0];
      }).filter(Boolean);
      if (kind === 'arch') {
        assets = assets.filter(function (a) { return a.type !== 'macos' && a.type !== 'phone'; });
      }
      var rows = Math.max(1, Math.ceil(Math.max(assets.length, 1) / 4));
      var boxH = 58 + rows * 112 + 14;
      roomBoxes.push({ id: room.id, name: room.name, site: room.site || '', floor: room.floor || '',
        x: 14, y: y, w: 792, h: boxH, assetCount: assets.length, score: sum.score, health: sum.health });
      if (!assets.length) {
        add('empty-' + room.id, room.name + ' (0)', 'unknown', 400, y + 78,
          { roomId: room.id, group: room.name, health: 'yellow' });
      }
      assets.forEach(function (a, i) {
        var col = i % 4, row = Math.floor(i / 4);
        var type = kind === 'arch'
          ? (a.type === 'web' ? 'web' : a.type === 'cloud' ? 'cloud' : a.type === 'network' ? 'router' : 'server')
          : (a.type === 'network' ? 'router' : a.type);
        add('n-' + a.id, a.name, type, 112 + col * 198, y + 86 + row * 112,
          { assetId: a.id, health: nodeHealth(state, a), group: room.name, roomId: room.id });
        assetNodeId[a.id] = 'n-' + a.id;
      });
      y += boxH + 22;
    });
    if (kind === 'arch') {
      add('auth', 'Identity / MFA', 'auth', 150, y + 44, { group: 'internal' });
      add('backup', 'Backup', 'backup', 650, y + 44, { group: 'internal' });
      y += 104;
      (state.assets || []).forEach(function (a) {
        var nid = assetNodeId[a.id]; if (!nid) return;
        if (a.type === 'web' || a.type === 'cloud') {
          edges.push({ from: 'internet', to: nid, inferred: true });
          edges.push({ from: 'auth', to: nid, inferred: true });
        } else {
          edges.push({ from: 'backup', to: nid, inferred: true });
        }
      });
    } else {
      var routers = (state.assets || []).filter(function (a) { return a.type === 'network'; });
      var hubId = routers.length ? 'n-' + routers[0].id : null;
      if (!hubId) {
        add('router-unknown', 'router?', 'router', 400, y + 44, { group: 'uncovered', health: 'yellow' });
        hubId = 'router-unknown'; y += 104;
      }
      edges.push({ from: 'internet', to: hubId, inferred: true });
      (state.assets || []).forEach(function (a) {
        var nid = assetNodeId[a.id]; if (!nid || nid === hubId) return;
        if (a.type === 'cloud' || a.type === 'web') edges.push({ from: 'internet', to: nid, inferred: true });
        else edges.push({ from: hubId, to: nid, inferred: true });
      });
      var unc = uncoveredList(state, state.cloudDone || {});
      if (unc.length) {
        add('uncovered-zone', 'uncovered (' + unc.length + ')', 'unknown', 400, y + 44, { group: 'uncovered', health: 'yellow' });
        y += 104;
      }
    }
    return { kind: kind, nodes: nodes, edges: edges, rooms: roomBoxes, width: 820, height: y + 30 };
  }
  /* Filter a diagram to all / one room / one floor. Outside links become labelled stubs. */
  function filterDiagram(diagram, state, filter) {
    filter = filter || { mode: 'all' };
    if (!filter.mode || filter.mode === 'all') return diagram;
    var rooms = effectiveRooms(state);
    var inScopeRoom = {};
    rooms.forEach(function (r) {
      if (filter.mode === 'room' && r.id === filter.roomId) inScopeRoom[r.id] = true;
      if (filter.mode === 'floor' && (r.floor || '') === (filter.floor || '') &&
          (!filter.site || (r.site || '') === filter.site)) inScopeRoom[r.id] = true;
    });
    var byId = {};
    diagram.nodes.forEach(function (n) { byId[n.id] = n; });
    function nodeInScope(n) {
      if (n.id === 'internet') return true;
      if (n.roomId) return !!inScopeRoom[n.roomId];
      return filter.mode === 'floor' ? false : false;
    }
    var kept = diagram.nodes.filter(nodeInScope);
    var keptIds = {};
    kept.forEach(function (n) { keptIds[n.id] = true; });
    var stubs = {}, edges = [];
    diagram.edges.forEach(function (e) {
      var aIn = keptIds[e.from], bIn = keptIds[e.to];
      if (aIn && bIn) { edges.push(e); return; }
      if (!aIn && !bIn) return;
      var outside = aIn ? byId[e.to] : byId[e.from];
      if (!outside) return;
      var room = outside.roomId ? roomById(state, outside.roomId) : null;
      var stubId = 'ext-' + (outside.roomId || outside.id);
      if (!stubs[stubId]) {
        stubs[stubId] = { id: stubId, label: room ? room.name : outside.label, type: outside.type,
          x: 400, y: 42, group: room ? room.name : (outside.group || ''), note: '', manual: false,
          roomId: outside.roomId || '', external: true, externalRoom: room ? room.name : '',
          health: outside.health || 'yellow' };
        if (outside.id === 'internet') { stubs[stubId].label = 'Internet'; }
      }
      var extEdge = aIn ? { from: e.from, to: stubId, inferred: e.inferred, external: true }
                        : { from: stubId, to: e.to, inferred: e.inferred, external: true };
      if (!edges.some(function (x) { return x.from === extEdge.from && x.to === extEdge.to; })) edges.push(extEdge);
    });
    var stubList = Object.keys(stubs).map(function (k, i) {
      var st = stubs[k];
      st.x = 130 + (i % 4) * 190; st.y = 42 + Math.floor(i / 4) * 96;
      return st;
    });
    var boxes = (diagram.rooms || []).filter(function (b) { return inScopeRoom[b.id]; });
    var minY = boxes.length ? Math.min.apply(null, boxes.map(function (b) { return b.y; })) : 104;
    var shift = 150 - minY;
    var nodes = kept.map(function (n) {
      var c = clone(n);
      if (c.id !== 'internet') c.y += shift;
      return c;
    }).concat(stubList);
    boxes = boxes.map(function (b) { var c = clone(b); c.y += shift; return c; });
    var maxY = Math.max.apply(null, nodes.map(function (n) { return n.y; }).concat(boxes.map(function (b) { return b.y + b.h; })).concat([320])) + 60;
    return { kind: diagram.kind, nodes: nodes, edges: edges, rooms: boxes, width: 820, height: maxY, filter: filter };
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
    return { diagram: { kind: fresh.kind, nodes: nodes, edges: edges, rooms: fresh.rooms || [], width: fresh.width || 820, height: fresh.height || 600 }, added: added, missing: missing, conflicts: conflicts };
  }
  function autoLayout(diagram) {
    var d = clone(diagram);
    d.nodes.forEach(function (n, i) {
      if (n.id === 'internet') { n.x = 400; n.y = 40; return; }
      var idx = i - 1;
      n.x = 90 + (idx % 4) * 210;
      n.y = 170 + Math.floor(idx / 4) * 140;
    });
    d.rooms = diagram.rooms || [];
    return d;
  }

/* ---------- v1.2.0: WiFi checks (8th category), intel matching, cloud readonly ---------- */
function wifiAps(state){ return (state.wifi&&state.wifi.aps)||state.wifiAps||[]; }
function wifiFindings(state){
  var out=[], aps=wifiAps(state), bySsid={}, chanCount={};
  aps.forEach(function(ap){ (bySsid[ap.ssid]=bySsid[ap.ssid]||[]).push(ap); if(ap.channel) chanCount[ap.channel]=(chanCount[ap.channel]||0)+1; });
  aps.forEach(function(ap){
    function add(code,sev,mins){ out.push({code:code,severity:sev,assetId:ap.assetId||ap.id||'',assetName:ap.ssid||ap.name||'WiFi',ssid:ap.ssid||'',bssid:ap.bssid||'',roomId:ap.roomId||'',effortMins:mins||20}); }
    var enc=String(ap.encryption||'').toLowerCase();
    if(enc==='open'||enc==='none'||enc==='') add('wifi_open','critical',20);
    else if(enc.indexOf('wep')>=0) add('wifi_wep','critical',30);
    else if(enc.indexOf('wpa3')>=0) {}
    else if(enc.indexOf('wpa2')>=0) add('wifi_wpa2','low',30);
    else add('wifi_enc_unknown','medium',15);
    if(ap.wps===true) add('wifi_wps','high',10);
    if(ap.guest===true&&ap.guestIsolated===false) add('wifi_guest_not_isolated','high',30);
    if(ap.guest===true&&ap.guestIsolated==null) add('wifi_guest_isolation_unknown','medium',15);
    if(ap.firmwareOutdated===true) add('wifi_firmware','medium',30);
    if(ap.defaultAdminPasswordChanged===false) add('wifi_default_admin','high',10);
    if(/password|passwd|admin|finance|財務|薪金|payroll|server|伺服器/i.test(ap.ssid||'')) add('wifi_ssid_sensitive','low',10);
    if(ap.hiddenSsid===true) add('wifi_hidden_note','low',5);
    if(ap.enterpriseAuth===false&&(state.orgType==='school'||state.orgType==='carehome'||state.orgType==='ngo')) add('wifi_no_enterprise','medium',60);
    if(ap.known===false) add('wifi_unknown_ap','high',15);
    var same=(bySsid[ap.ssid]||[]).filter(function(x){return x!==ap&&x.bssid&&ap.bssid&&x.bssid!==ap.bssid;});
    if(same.length&&ap.known===false) add('wifi_suspect_ap','high',15);
    if(ap.channel&&chanCount[ap.channel]>=3) add('wifi_channel_congestion','low',20);
    if(typeof ap.signal==='number'&&ap.signal<-75) add('wifi_weak_signal','low',30);
  });
  return out;
}
/* Intel: download-only, matched locally. Asset list never leaves device. */
var INTEL_SOURCES={
 kev:{name:'CISA KEV',url:'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',licence:'CC0'},
 nvd:{name:'NVD API 2.0',url:'https://services.nvd.nist.gov/rest/json/cves/2.0',licence:'NVD terms; no-key rate limit 5 req/30s respected'}
};
function parseKEV(json){
  var list=(json&&json.vulnerabilities)||[];
  return list.map(function(v){ return {id:v.cveID,title:(v.vendorProject||'')+' '+(v.product||'')+' — '+(v.vulnerabilityName||''),product:v.product||'',vendor:v.vendorProject||'',kev:true,cvss:9,source:'CISA KEV',date:v.dateAdded||'',fix:v.requiredAction||'按廠商指引更新',url:'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'}; });
}
function parseNVD(json){
  var list=(json&&json.vulnerabilities)||[];
  return list.map(function(item){ var c=item.cve||{}; var m=c.metrics||{}; var cvss=0;
    ['cvssMetricV31','cvssMetricV30','cvssMetricV2'].forEach(function(k){ if(m[k]&&m[k][0]&&m[k][0].cvssData) cvss=Math.max(cvss,m[k][0].cvssData.baseScore||0); });
    var desc=((c.descriptions||[]).filter(function(d){return d.lang==='en';})[0]||{}).value||c.id||'';
    var cpes=[]; (c.configurations||[]).forEach(function(cfg){ (cfg.nodes||[]).forEach(function(n){ (n.cpeMatch||[]).forEach(function(x){ if(x.criteria) cpes.push(x.criteria); }); }); });
    return {id:c.id,title:desc.slice(0,160),product:cpes.join(' '),vendor:'',kev:false,cvss:cvss,source:'NVD',date:(c.published||'').slice(0,10),fix:'按廠商公告更新到已修復版本',url:'https://nvd.nist.gov/vuln/detail/'+(c.id||'')};
  });
}
function intelFreshness(meta,now){
  if(!meta||!meta.fetchedAt) return {status:'none',stale:true,ageDays:null};
  var age=(new Date(now||Date.now())-new Date(meta.fetchedAt))/86400000;
  return {status:age<=7?'fresh':(age<=30?'aging':'stale'),stale:age>7,ageDays:Math.floor(age),source:meta.source||'',fetchedAt:meta.fetchedAt};
}
function matchIntel(assets,intel){
  var out=[];
  (intel||[]).forEach(function(v){
    var hay=String((v.vendor||'')+' '+(v.product||'')+' '+(v.title||'')).toLowerCase();
    var ids=[];
    (assets||[]).forEach(function(a){
      var terms=[a.os,a.name].concat((a.software||[]).map(function(s){return s.name||s;}));
      var hit=terms.some(function(t){ t=String(t||'').toLowerCase().trim(); return t.length>=3&&hay.indexOf(t)>=0; });
      if(hit) ids.push(a.id);
    });
    if(ids.length){ var c=clone(v); c.assetIds=ids; out.push(c); }
  });
  return out;
}
/* Cloud readonly connectors: templates + snapshot evaluation (mock-tested). */
var CLOUD_PROVIDERS=[
 {id:'azure',name:'Microsoft Azure',readonlyRole:'Reader + Security Reader（唯讀）',auth:'Entra ID 唯讀帳戶 + MFA'},
 {id:'aws',name:'Amazon AWS',readonlyRole:'SecurityAudit + ViewOnlyAccess（唯讀）',auth:'IAM Identity Center 唯讀 + MFA'},
 {id:'gcp',name:'Google Cloud',readonlyRole:'roles/viewer + roles/iam.securityReviewer（唯讀）',auth:'Google 帳戶 + 兩步驗證'},
 {id:'cloudflare',name:'Cloudflare',readonlyRole:'Read-only API token（Zone/DNS 唯讀）',auth:'API token 最小權限 + MFA'},
 {id:'github',name:'GitHub',readonlyRole:'Fine-grained token: Metadata/Contents read-only',auth:'GitHub 帳戶 + 2FA'}
];
function cloudSnapshotFindings(snap){
  var out=[]; snap=snap||{};
  function add(code,sev){ out.push({code:code,severity:sev,assetId:snap.assetId||('cloud-'+(snap.provider||'')),assetName:snap.provider||'cloud',effortMins:20}); }
  if(snap.publicStorage===true) add('cloud_public_storage','critical');
  if(snap.broadPermissions===true) add('cloud_broad_permissions','high');
  if(snap.mfaEnabled===false) add('cloud_no_mfa','high');
  if(snap.publicAdminPorts===true) add('cloud_public_admin','critical');
  if(snap.loggingEnabled===false) add('cloud_no_logging','medium');
  if(snap.backupEnabled===false) add('cloud_no_backup','medium');
  return out;
}

/* ---------- v1.2.0: update advisor + safe update flow (never auto-install) ---------- */
function updateRecommendations(state){
  var out=[];
  (state.assets||[]).forEach(function(a){
    var c=a.checks||{};
    if(c.eol) out.push({assetId:a.id,assetName:a.name,kind:'os_upgrade',urgency:'high',reboot:true,effortMins:120,
      risk:'已過支援期，唔好亂升：先核對硬件要求同軟件相容，唔得就規劃更換/隔離',source:'廠商官方支援週期頁面'});
    else if(c.updates==='overdue') out.push({assetId:a.id,assetName:a.name,kind:'security_update',urgency:'critical',reboot:true,effortMins:45,
      risk:'已知漏洞未修，優先更新',source:'官方更新渠道'});
    else if(c.updates==='pending') out.push({assetId:a.id,assetName:a.name,kind:'security_update',urgency:'medium',reboot:true,effortMins:30,
      risk:'有更新未安裝',source:'官方更新渠道'});
  });
  wifiAps(state).forEach(function(ap){
    if(ap.firmwareOutdated) out.push({assetId:ap.id||'',assetName:ap.ssid,kind:'firmware',urgency:'medium',reboot:true,effortMins:30,
      risk:'AP/路由器韌體過舊；更新期間全房 WiFi 中斷，揀非繁忙時間',source:'廠商官方韌體頁面'});
  });
  (state.vulns||[]).filter(function(v){return v.kev;}).forEach(function(v){
    out.push({assetId:(v.assetIds||[])[0]||'',assetName:v.title,kind:'kev_patch',urgency:'critical',reboot:true,effortMins:v.effortMins||30,
      risk:'已知俾人利用緊（KEV），最優先',source:v.source||'CISA KEV',url:v.url||''});
  });
  var order={critical:0,high:1,medium:2,low:3};
  out.sort(function(x,y){return order[x.urgency]-order[y.urgency];});
  return out;
}
/* Pre-update compatibility gate: mismatch = red stop, do not proceed. */
function checkUpdateCompatibility(asset,target){
  target=target||{}; var problems=[];
  if(target.model&&asset.model&&String(target.model).toLowerCase()!==String(asset.model).toLowerCase()) problems.push('model_mismatch');
  if(target.arch&&asset.arch&&String(target.arch).toLowerCase()!==String(asset.arch).toLowerCase()) problems.push('arch_mismatch');
  if(target.language&&asset.language&&target.language!==asset.language) problems.push('language_mismatch');
  if(target.minRamGB&&asset.ramGB&&asset.ramGB<target.minRamGB) problems.push('ram_insufficient');
  if(target.official!==true) problems.push('not_official_channel');
  if(target.checksumVerified!==true) problems.push('checksum_unverified');
  if(target.knownConflicts&&target.knownConflicts.length) problems.push('known_conflict');
  return {ok:problems.length===0,problems:problems,stop:problems.length>0};
}
var UPDATE_FLOW_STEPS=['backup','pilot','offpeak','update','postcheck','rollout','rollback_plan'];
function updateFlow(orgType){
  var offpeak={school:'避開上課/考試時間',carehome:'避開派藥/交更時間',ngo:'避開活動/服務時間',church:'避開崇拜/聚會時間',company:'避開繁忙工作時間'}[orgType]||'揀非繁忙時間';
  return UPDATE_FLOW_STEPS.map(function(id){ return {id:id,note:id==='offpeak'?offpeak:''}; });
}

/* ---------- v1.2.0: AI defence advisor (advice only, human approves) ---------- */
function aiAdvisor(state){
  var findings=allFindings(state);
  var top5=findings.slice(0,5).map(function(f,i){
    return {rank:i+1,code:f.code,severity:f.severity,assetName:f.assetName||'',effortMins:f.effortMins||30,
      rationale:'severity='+f.severity+', effort~'+(f.effortMins||30)+'min',confidence:f.code==='vuln'?'medium':'high',
      autoExecute:false,requiresApproval:true};
  });
  var anomalies=[];
  wifiFindings(state).filter(function(f){return f.code==='wifi_unknown_ap'||f.code==='wifi_suspect_ap';})
    .forEach(function(f){ anomalies.push({type:'suspect_ap',ssid:f.ssid,next:'核對資產清單同實物位置，請確認係咪機構設備，唔好斷言攻擊'}); });
  (state.assets||[]).filter(function(a){return a.isNew;})
    .forEach(function(a){ anomalies.push({type:'new_device',assetName:a.name,next:'確認係邊個部門新設備、歸房、查更新同加密'}); });
  (state.loginAnomalies||[]).forEach(function(l){
    anomalies.push({type:'login_anomaly',detail:l.detail||'',next:'核對係咪本人/出差/VPN，唔明就改密碼+開 MFA+通知 IT'});
  });
  var training={school:'防釣魚：老師/學生唔好亂撳連結、核對寄件人、懷疑即通知 IT 統籌',
    carehome:'防勒索：備份離線一份、唔好開陌生附件、派藥系統同辦公網絡分開',
    ngo:'防詐騙訊息：捐款/受助者訊息核實身份、唔好經訊息俾密碼/驗證碼',
    church:'防詐騙：奉獻/活動訊息核實、帳戶開 MFA',
    company:'防釣魚同 MFA：全員開 MFA、密碼唔重用、懷疑即報告'}[state.orgType||'company'];
  var playbooks={
    malware:['斷開網絡（拔線/關 WiFi）唔好關機','通知 IT/負責人','唔好俾贖金、唔好自己亂刪檔案','用乾淨備份還原','改相關帳戶密碼+開 MFA'],
    ransomware:['即刻隔離受影響機同 NAS','通知管理層/IT','保留證據唔好重裝住','評估備份還原','檢討分網同備份'],
    account_compromise:['即刻改密碼+撤銷工作階段','開 MFA','查最近登入/轉寄規則','通知聯絡人防冒充','留紀錄入報告']};
  var hist=state.scanHistory||[];
  var weekly={score:overallScore(state),
    scoreDelta:hist.length>=2?(hist[hist.length-1].score-hist[hist.length-2].score):null,
    relatedIntel:(state.vulns||[]).filter(function(v){return v.kev;}).length,
    overdue:(state.assignments?Object.keys(state.assignments).filter(function(k){return assignmentStatus(state.assignments[k],new Date().toISOString().slice(0,10))==='overdue';}).length:0)};
  return {top5:top5,anomalies:anomalies,training:training,playbooks:playbooks,weekly:weekly,
    disclaimer:'AI 只做防守分析同建議，唔攻擊、唔自動封鎖/改設定/安裝；所有行動要人批准，重要決定請人核實。'};
}

/* ---------- v1.2.1: tutorial centre (defensive teaching only) ---------- */
var TOUR_STEPS=[
 {id:'welcome',tab:'home',target:'scanBigBtn'},{id:'scan',tab:'scan',target:''},
 {id:'assets',tab:'assets',target:''},{id:'report',tab:'report',target:''},
 {id:'learn',tab:'learn',target:''},{id:'guard',tab:'guard',target:''},{id:'help',tab:'help',target:''}];
var TUTORIAL_TASKS=[
 {id:'first_scan',mins:5,steps:3},{id:'add_room',mins:5,steps:3},{id:'read_report',mins:5,steps:3},
 {id:'update_flow',mins:10,steps:3},{id:'wifi_check',mins:5,steps:3},{id:'ai_advisor',mins:5,steps:3},
 {id:'central_server',mins:15,steps:3}];
var ROLE_PATHS={boss:['read_report','ai_advisor'],admin:['first_scan','add_room','update_flow','wifi_check','central_server'],
 staff:['first_scan','read_report'],volunteer:['first_scan','read_report']};
var FAQ_ITEMS=[
 {id:'password_leak',kw:'密碼 password 流出 洩漏 泄露 leak'},
 {id:'scan_break',kw:'掃描 整壞 壞機 scan break 影響'},
 {id:'red_light',kw:'紅燈 紅色 red 嚴重 點算'},
 {id:'update_wrong',kw:'更新 裝錯 還原 update restore 復原'},
 {id:'who_sees',kw:'邊個 睇到 資料 上傳 私隱 privacy upload'},
 {id:'no_it',kw:'冇 IT 無人 唔識 電腦 staff help'},
 {id:'wifi_guest',kw:'wifi 訪客 guest 隔離 密碼'},
 {id:'suspect_msg',kw:'釣魚 詐騙 電郵 訊息 qr phishing scam'}];
function tutorialPath(role){ return (ROLE_PATHS[role]||ROLE_PATHS.admin).slice(); }
function searchFaq(query){
  var q=String(query||'').trim().toLowerCase(); if(!q) return FAQ_ITEMS.slice();
  return FAQ_ITEMS.filter(function(f){ return (f.id+' '+f.kw).toLowerCase().indexOf(q)>=0; });
}
function makePracticeState(state){
  var d=demoData((state&&state.orgType)||'company');
  var p=clone(state||{}); p.assets=d.assets; p.vulns=d.vulns; p.rooms=d.rooms||[];
  p.wifi=d.wifi; p.demo=true; p.practice=true; p.diagrams={}; p.scanHistory=[];
  return p;
}
function practiceIsolationOk(real,practice){
  return !!practice && practice.practice===true && practice.assets!==real.assets &&
    JSON.stringify(practice.assets)!==JSON.stringify(real.assets||[]);
}

/* ---------- v1.3.0: defence strengthening ---------- */
function backupReview(state){
  var assets=(state&&state.assets)||[]; var info=(state&&state.backupInfo)||{};
  var withBackup=assets.filter(function(a){return a.checks&&a.checks.backup;}).length;
  var checks=[
   {id:'copies3',ok:(info.copies||0)>=3},{id:'media2',ok:(info.media||0)>=2},
   {id:'offsite1',ok:!!info.offsite},{id:'offline',ok:!!info.offline},
   {id:'encrypted',ok:!!info.encrypted},{id:'restore_tested',ok:!!info.lastRestoreTest},
   {id:'coverage',ok:assets.length>0&&withBackup===assets.length}];
  var passed=checks.filter(function(c){return c.ok;}).length;
  return {checks:checks,passed:passed,total:checks.length,withBackup:withBackup,assetCount:assets.length,
    drillSteps:['drill_pick','drill_restore','drill_open','drill_record','drill_fix'],schedules:backupScheduleReview(state)};
}
function accountReview(state){
  var accts=(state&&state.accounts)||[];
  var active=accts.filter(function(a){return a.status!=='left';});
  var mfa=active.filter(function(a){return a.mfa;}).length;
  return {total:accts.length,active:active.length,mfa:mfa,
    mfaCoverage:active.length?Math.round(mfa/active.length*100):null,
    leftToClean:accts.filter(function(a){return a.status==='left'&&!a.cleaned;}).map(function(a){return a.name;}),
    shared:active.filter(function(a){return a.shared;}).map(function(a){return a.name;}),
    noMfa:active.filter(function(a){return !a.mfa;}).map(function(a){return a.name;}),
    collectsPasswords:false};
}
function phishingCheck(text){
  var s=String(text||''); var low=s.toLowerCase(); var flags=[];
  if(/密碼|驗證碼|password|one-time code|otp/.test(low)) flags.push('asks_secret');
  if(/即刻|立即|urgent|24小時|凍結|停用|suspend/.test(low)) flags.push('urgency');
  if(/中獎|獎金|退款|refund|prize|免費送/.test(low)) flags.push('too_good');
  var urls=s.match(/https?:\/\/[^\s]+/gi)||[];
  urls.forEach(function(u){ if(/bit\.ly|tinyurl|t\.co\/|@/.test(u)) flags.push('short_link'); });
  if(urls.length&&/銀行|bank|政府|gov|學校|school/.test(low)&&!/\.gov\.hk|\.edu\.hk/.test(low)) flags.push('impersonation');
  if(/附件|attachment|\.zip|\.exe/.test(low)) flags.push('attachment');
  var level=flags.length>=3?'high':(flags.length?'medium':'low');
  return {flags:flags,level:level,autoOpen:false,advice:'phish_advice_'+level};
}
var REPLACEMENT_COST={windows:6000,linux:5000,macos:9000,network:2500,cloud:0,web:0};
function assetLifecycle(state,today){
  today=today||new Date().toISOString().slice(0,10);
  var rows=((state&&state.assets)||[]).map(function(a){
    var eol=!!(a.checks&&a.checks.eol);
    var warranty=a.warrantyUntil||''; var expired=warranty&&warranty<today;
    var soon=warranty&&!expired&&warranty<new Date(Date.parse(today)+180*864e5).toISOString().slice(0,10);
    return {id:a.id,name:a.name,type:a.type,eol:eol,warrantyUntil:warranty,
      warrantyStatus:!warranty?'unknown':(expired?'expired':(soon?'soon':'ok')),
      budgetHKD:(eol||expired)?(REPLACEMENT_COST[a.type]||3000):0};
  });
  return {rows:rows,totalBudgetHKD:rows.reduce(function(s,r){return s+r.budgetHKD;},0),
    eolCount:rows.filter(function(r){return r.eol;}).length,estimateOnly:true};
}
function complianceReview(state){
  var b=backupReview(state), a=accountReview(state);
  var items=[
   {id:'pdpo_purpose',ok:null},{id:'pdpo_minimise',ok:null},{id:'pdpo_access',ok:a.shared.length===0},
   {id:'mfa',ok:a.mfaCoverage===100},{id:'backup',ok:b.passed>=5},
   {id:'updates',ok:!allFindings(state).some(function(f){return f.code==='updates_overdue'||f.code==='eol_os';})},
   {id:'incident_plan',ok:null},{id:'staff_notice',ok:null}];
  return {items:items,certification:false,note:'self_check_only_not_certification'};
}
function trendReview(state){
  var hist=((state&&state.scanHistory)||[]).slice();
  var patch=(state&&state.patchApproved)||{};
  var approved=Object.keys(patch).filter(function(k){return patch[k];}).length;
  var findings=allFindings(state).length;
  return {points:hist.map(function(h){return {date:h.date,score:h.score};}),
    delta:hist.length>=2?hist[hist.length-1].score-hist[hist.length-2].score:null,
    approved:approved,openFindings:findings,
    patchRate:(approved+findings)?Math.round(approved/(approved+findings)*100):null,
    schedule:(state&&state.scanSchedule)||'weekly'};
}
function vendorReview(state,today){
  today=today||new Date().toISOString().slice(0,10);
  var vendors=(state&&state.vendors)||[];
  return {vendors:vendors.map(function(v){return {name:v.name,access:v.access||'',
      contractUntil:v.contractUntil||'',expired:!!(v.contractUntil&&v.contractUntil<today),
      mfa:!!v.mfa,leastPrivilege:!!v.leastPrivilege};}),
    handoverSteps:['vendor_list','vendor_revoke','vendor_passwords','vendor_docs','vendor_confirm']};
}

/* ---------- v1.2.0: update advisor + safe update flow (never auto-install) ---------- */
function updateRecommendations(state){
  var out=[];
  (state.assets||[]).forEach(function(a){
    var c=a.checks||{};
    if(c.eol) out.push({assetId:a.id,assetName:a.name,kind:'os_upgrade',urgency:'high',reboot:true,effortMins:120,
      risk:'已過支援期，唔好亂升：先核對硬件要求同軟件相容，唔得就規劃更換/隔離',source:'廠商官方支援週期頁面'});
    else if(c.updates==='overdue') out.push({assetId:a.id,assetName:a.name,kind:'security_update',urgency:'critical',reboot:true,effortMins:45,
      risk:'已知漏洞未修，優先更新',source:'官方更新渠道'});
    else if(c.updates==='pending') out.push({assetId:a.id,assetName:a.name,kind:'security_update',urgency:'medium',reboot:true,effortMins:30,
      risk:'有更新未安裝',source:'官方更新渠道'});
  });
  wifiAps(state).forEach(function(ap){
    if(ap.firmwareOutdated) out.push({assetId:ap.id||'',assetName:ap.ssid,kind:'firmware',urgency:'medium',reboot:true,effortMins:30,
      risk:'AP/路由器韌體過舊；更新期間全房 WiFi 中斷，揀非繁忙時間',source:'廠商官方韌體頁面'});
  });
  (state.vulns||[]).filter(function(v){return v.kev;}).forEach(function(v){
    out.push({assetId:(v.assetIds||[])[0]||'',assetName:v.title,kind:'kev_patch',urgency:'critical',reboot:true,effortMins:v.effortMins||30,
      risk:'已知俾人利用緊（KEV），最優先',source:v.source||'CISA KEV',url:v.url||''});
  });
  var order={critical:0,high:1,medium:2,low:3};
  out.sort(function(x,y){return order[x.urgency]-order[y.urgency];});
  return out;
}
/* Pre-update compatibility gate: mismatch = red stop, do not proceed. */
function checkUpdateCompatibility(asset,target){
  target=target||{}; var problems=[];
  if(target.model&&asset.model&&String(target.model).toLowerCase()!==String(asset.model).toLowerCase()) problems.push('model_mismatch');
  if(target.arch&&asset.arch&&String(target.arch).toLowerCase()!==String(asset.arch).toLowerCase()) problems.push('arch_mismatch');
  if(target.language&&asset.language&&target.language!==asset.language) problems.push('language_mismatch');
  if(target.minRamGB&&asset.ramGB&&asset.ramGB<target.minRamGB) problems.push('ram_insufficient');
  if(target.official!==true) problems.push('not_official_channel');
  if(target.checksumVerified!==true) problems.push('checksum_unverified');
  if(target.knownConflicts&&target.knownConflicts.length) problems.push('known_conflict');
  return {ok:problems.length===0,problems:problems,stop:problems.length>0};
}
var UPDATE_FLOW_STEPS=['backup','pilot','offpeak','update','postcheck','rollout','rollback_plan'];
function updateFlow(orgType){
  var offpeak={school:'避開上課/考試時間',carehome:'避開派藥/交更時間',ngo:'避開活動/服務時間',church:'避開崇拜/聚會時間',company:'避開繁忙工作時間'}[orgType]||'揀非繁忙時間';
  return UPDATE_FLOW_STEPS.map(function(id){ return {id:id,note:id==='offpeak'?offpeak:''}; });
}

/* v1.3.0 scheduled backup: schedule/remind/check records only; never accesses or copies organisation files. */
var BACKUP_TIME_TEMPLATES={school:'16:30',carehome:'21:30',ngo:'18:30',church:'22:00',company:'23:00'};
var BACKUP_FREQ_HOURS={daily:24,weekly:168,monthly:720};
function backupScheduleReview(state,now){
  now=now?Date.parse(now):Date.now();
  var rows=((state&&state.backupSchedules)||[]).map(function(b){
    var last=b.lastSuccess?Date.parse(b.lastSuccess):null;
    var limit=(BACKUP_FREQ_HOURS[b.freq]||168)*3600e3;
    var overdue=!last||(now-last)>limit*1.5;
    var locs=b.locations||[];
    return {name:b.name,freq:b.freq||'weekly',time:b.time||BACKUP_TIME_TEMPLATES[state.orgType||'company']||'23:00',
      retention:b.retention||3,locations:locs,owner:b.owner||'',lastSuccess:b.lastSuccess||'',
      lastStatus:b.lastStatus||'',overdue:overdue,
      has321:locs.length>=3,hasOffline:locs.indexOf('offline')>=0||locs.indexOf('external')>=0,
      verified:!!b.lastRestoreTest};
  });
  return {rows:rows,scheduled:rows.length,overdueCount:rows.filter(function(r){return r.overdue;}).length,
    suggestedTime:BACKUP_TIME_TEMPLATES[(state&&state.orgType)||'company']||'23:00',
    accessesFiles:false,selfBackupReminder:true};
}

/* v1.3.0 integrated security centre: periodic checks + live intel + todo follow-up.
   Honest positioning: NOT a SOC, NOT 24h monitoring, NOT real-time intrusion detection. */
function securityCentre(state){
  var cats=categorizedFindings(state); var catStatus={};
  Object.keys(cats).forEach(function(k){
    var sev=cats[k].map(function(f){return f.severity;});
    catStatus[k]=sev.indexOf('critical')>=0||sev.indexOf('high')>=0?'red':(cats[k].length?'yellow':'green');
  });
  var sched=backupScheduleReview(state), acct=accountReview(state), adv=aiAdvisor(state);
  var overdue=Object.keys(state.assignments||{}).filter(function(k){
    return assignmentStatus(state.assignments[k],new Date().toISOString().slice(0,10))==='overdue';}).length;
  var incidents=(state.incidents||[]).filter(function(i){return i.status!=='closed';});
  return {score:overallScore(state),categories:catStatus,
    backup:{scheduled:sched.scheduled,overdue:sched.overdueCount},
    accounts:{mfaCoverage:acct.mfaCoverage,leftToClean:acct.leftToClean.length,shared:acct.shared.length},
    wifiFindings:wifiFindings(state).length,
    cloudFindings:(state.cloudSnapshots||[]).reduce(function(s,c){return s+cloudSnapshotFindings(c).length;},0),
    intelRelated:(state.vulns||[]).filter(function(v){return v.kev;}).length,
    aiTop5:adv.top5,overduePatches:overdue,openIncidents:incidents.length,
    anomalies:adv.anomalies.length,isSoc:false,realtimeIntrusionDetection:false};
}
function unifiedTodos(state){
  var todos=[];
  allFindings(state).slice(0,20).forEach(function(f){
    todos.push({kind:'risk',title:f.code,assetName:f.assetName||'',severity:f.severity,
      effortMins:f.effortMins||30,tab:'vulns',owner:'',due:''});
  });
  backupScheduleReview(state).rows.filter(function(r){return r.overdue;}).forEach(function(r){
    todos.push({kind:'backup_missed',title:r.name,severity:'high',tab:'guard',owner:r.owner,due:''});
  });
  if(!(state.backupSchedules||[]).length)
    todos.push({kind:'backup_not_set',title:'backup_not_set',severity:'medium',tab:'guard',owner:'',due:''});
  accountReview(state).leftToClean.forEach(function(n){
    todos.push({kind:'account_cleanup',title:n,severity:'high',tab:'guard',owner:'',due:''});
  });
  accountReview(state).noMfa.forEach(function(n){
    todos.push({kind:'mfa',title:n,severity:'medium',tab:'guard',owner:'',due:''});
  });
  complianceReview(state).items.filter(function(i){return i.ok===false;}).forEach(function(i){
    todos.push({kind:'compliance',title:i.id,severity:'medium',tab:'guard',owner:'',due:''});
  });
  (state.incidents||[]).filter(function(i){return i.status!=='closed';}).forEach(function(i){
    todos.push({kind:'incident',title:i.title,severity:i.severity||'high',tab:'guard',owner:i.owner||'',due:i.due||''});
  });
  var rank={critical:0,high:1,medium:2,low:3};
  var saved=state.todoMeta||{};
  todos.forEach(function(td){ var m=saved[td.kind+':'+td.title]; if(m){td.owner=m.owner||td.owner;td.due=m.due||td.due;} });
  return todos.sort(function(a,b){return (rank[a.severity]||9)-(rank[b.severity]||9);});
}
function incidentTimeline(incident){
  return ((incident&&incident.timeline)||[]).slice().sort(function(a,b){return String(a.at).localeCompare(String(b.at));});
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
    autoLayout: autoLayout, nodeHealth: nodeHealth, ROOM_TEMPLATES: ROOM_TEMPLATES, ORG_TEMPLATES: ORG_TEMPLATES, applyOrgTemplate: applyOrgTemplate, orgRoleKey: orgRoleKey, CLOUD_ROOM: CLOUD_ROOM, UNASSIGNED_ROOM: UNASSIGNED_ROOM, normalizeRoom: normalizeRoom, effectiveRooms: effectiveRooms, roomById: roomById, assetRoomId: assetRoomId, addRoom: addRoom, renameRoom: renameRoom, deleteRoom: deleteRoom, assignAssets: assignAssets, roomSummary: roomSummary, roomCsvRows: roomCsvRows, parseRoomCSV: parseRoomCSV, applyRoomImport: applyRoomImport, filterDiagram: filterDiagram, CLOUD_CHECKS: CLOUD_CHECKS, AI_PROVIDERS: AI_PROVIDERS, guessProvider: guessProvider, wifiAps: wifiAps, wifiFindings: wifiFindings, INTEL_SOURCES: INTEL_SOURCES, parseKEV: parseKEV, parseNVD: parseNVD, intelFreshness: intelFreshness, matchIntel: matchIntel, CLOUD_PROVIDERS: CLOUD_PROVIDERS, cloudSnapshotFindings: cloudSnapshotFindings, updateRecommendations: updateRecommendations, checkUpdateCompatibility: checkUpdateCompatibility, UPDATE_FLOW_STEPS: UPDATE_FLOW_STEPS, updateFlow: updateFlow, aiAdvisor: aiAdvisor, TOUR_STEPS: TOUR_STEPS, TUTORIAL_TASKS: TUTORIAL_TASKS, ROLE_PATHS: ROLE_PATHS, FAQ_ITEMS: FAQ_ITEMS, tutorialPath: tutorialPath, searchFaq: searchFaq, makePracticeState: makePracticeState, practiceIsolationOk: practiceIsolationOk, backupReview: backupReview, accountReview: accountReview, phishingCheck: phishingCheck, assetLifecycle: assetLifecycle, complianceReview: complianceReview, trendReview: trendReview, vendorReview: vendorReview, BACKUP_TIME_TEMPLATES: BACKUP_TIME_TEMPLATES, backupScheduleReview: backupScheduleReview, securityCentre: securityCentre, unifiedTodos: unifiedTodos, incidentTimeline: incidentTimeline};
if (typeof module!== 'undefined' && module.exports) module.exports = api;
root.SP = api;
})(typeof window!== 'undefined'? window: globalThis);
