/* ShieldPosture HK core logic — pure, testable, zero dependency.
Read-only assessment only: no scanning, no exploitation, no remote fixing.
Works in browser (window.SP) and Node (module.exports) for tests. */
(function (root) {
'use strict';

var VERSION = '1.5.0';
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
{ id: 'demo-router', roomId: 'room-server', name: '家中路由器 Router', type: 'network', os: 'RouterOS (示範)', version: '6.49', host: '192.168.1.1', lastSeen: '2026-12-19', demo: true, vlanId: '10', vlanName: '伺服器', subnet: '10.10.10.0/24', source: 'collector',
checks: { updates: 'overdue', firewall: true, antivirus: null, encryption: null, backup: false, mfa: false, openPorts: [23, 80], eol: false}},
{ id: 'demo-win', roomId: 'room-office', name: '辦公室 Windows 電腦', type: 'windows', os: 'Windows 11', version: '23H2', host: 'OFFICE-PC01', lastSeen: '2026-12-19', demo: true, vlanId: '20', vlanName: '職員', subnet: '10.10.20.0/24', source: 'collector',
checks: { updates: 'pending', firewall: true, antivirus: true, encryption: false, backup: true, mfa: null, openPorts: [3389], eol: false}},
{ id: 'demo-linux', roomId: 'room-server', name: 'Linux 伺服器', type: 'linux', os: 'Ubuntu', version: '22.04 LTS', host: 'srv-demo', lastSeen: '2026-12-18', demo: true, vlanId: '10', vlanName: '伺服器', subnet: '10.10.10.0/24', source: 'collector',
checks: { updates: 'ok', firewall: true, antivirus: false, encryption: true, backup: true, mfa: null, openPorts: [22, 443], eol: false}},
{ id: 'demo-oldwin', roomId: 'room-warehouse', name: '舊 Windows 10 電腦', type: 'windows', os: 'Windows 10', version: '21H2', host: 'OLD-PC', lastSeen: '2026-12-10', demo: true,
checks: { updates: 'overdue', firewall: false, antivirus: false, encryption: false, backup: false, mfa: null, openPorts: [445], eol: true}},
{ id: 'demo-cloud', roomId: 'room-cloud', name: '雲端帳戶 Cloud account', type: 'cloud', os: 'Microsoft Azure (示範)', version: '-', host: 'demo-subscription', lastSeen: '2026-12-19', demo: true,
checks: { updates: null, firewall: true, antivirus: null, encryption: true, backup: false, mfa: false, openPorts: [], eol: false}},
{ id: 'demo-web', roomId: 'room-cloud', name: '網站 Website', type: 'web', os: 'WordPress (示範)', version: '6.4', host: 'demo.example', lastSeen: '2026-12-19', demo: true,
checks: { updates: 'pending', firewall: null, antivirus: null, encryption: true, backup: true, mfa: false, openPorts: [443], eol: false}},
{ id: 'demo-printer', roomId: 'room-meeting', name: '會議室打印機', type: 'network', os: 'Printer firmware (示範)', version: '2.1', host: 'PRN-MEET', lastSeen: '2026-12-19', demo: true, vlanId: '40', vlanName: 'IoT/打印', subnet: '10.10.40.0/24', source: 'import',
checks: { updates: 'pending', firewall: true, antivirus: null, encryption: null, backup: null, mfa: null, openPorts: [9100], eol: false}},
{ id: 'demo-finance-pc', roomId: 'room-finance', name: '財務室電腦', type: 'windows', os: 'Windows 11', version: '24H2', host: 'FIN-PC01', lastSeen: '2026-12-19', demo: true,
checks: { updates: 'ok', firewall: true, antivirus: true, encryption: true, backup: true, mfa: null, openPorts: [], eol: false}},
{ id: 'demo-nas', roomId: 'room-server', name: 'NAS 備份機', type: 'linux', os: 'NAS OS (示範)', version: '5.2', host: 'nas-demo', lastSeen: '2026-12-19', demo: true,
checks: { updates: 'ok', firewall: true, antivirus: null, encryption: true, backup: true, mfa: true, openPorts: [443], eol: false}},
{ id: 'demo-host', roomId: 'room-server', name: '虛擬化宿主機 Host (示範)', type: 'host', os: 'VMware ESXi (示範)', version: '7.0', host: 'esxi-demo', lastSeen: '2026-12-19', demo: true, vlanId: '10', vlanName: '伺服器', subnet: '10.10.10.0/24', hypervisor: 'VMware ESXi', hypervisorVersion: '7.0', supportUntil: '2027-10-02', managementExposed: true, owner: 'IT 部', source: 'import',
checks: { updates: 'pending', firewall: true, antivirus: null, encryption: true, backup: true, mfa: true, openPorts: [443], eol: false}},
{ id: 'demo-vm-file', roomId: 'room-server', name: 'VM 檔案伺服器 (示範)', type: 'vm', os: 'Windows Server', version: '2022', host: 'vm-file-demo', lastSeen: '2026-12-19', demo: true, vlanId: '10', vlanName: '伺服器', subnet: '10.10.10.0/24', hostId: 'demo-host', hypervisor: 'VMware ESXi', powerState: 'on', owner: 'IT 部', critical: true, snapshotAgeDays: 45, backupScheduled: true, lastBackup: '2026-12-18', vswitch: 'vSwitch0', portGroup: 'Server-VLAN10', source: 'import',
checks: { updates: 'ok', firewall: true, antivirus: true, encryption: true, backup: true, mfa: null, openPorts: [445], eol: false}},
{ id: 'demo-vm-test', roomId: 'room-server', name: 'VM 測試機 (示範)', type: 'vm', os: 'Ubuntu', version: '20.04', host: 'vm-test-demo', lastSeen: '2026-08-01', demo: true, vlanId: '30', vlanName: '訪客/學生', subnet: '10.10.30.0/24', hostId: 'demo-host', hypervisor: 'VMware ESXi', powerState: 'off', owner: '', testVm: true, snapshotAgeDays: 120, backupScheduled: false, vswitch: 'vSwitch0', portGroup: 'Guest-VLAN30', source: 'import',
checks: { updates: 'overdue', firewall: false, antivirus: false, encryption: false, backup: false, mfa: null, openPorts: [22], eol: false}},
{ id: 'demo-container', roomId: 'room-server', name: '容器 Container (示範)', type: 'container', os: 'Docker (示範)', version: '24', host: 'docker-demo', lastSeen: '2026-12-19', demo: true, vlanId: '10', vlanName: '伺服器', hostId: 'demo-vm-file', image: 'nginx:1.24 (示範)', imageAgeDays: 210, owner: 'IT 部', source: 'import',
checks: { updates: 'pending', firewall: true, antivirus: null, encryption: true, backup: false, mfa: null, openPorts: [8080], eol: false}},
{ id: 'demo-vdi', roomId: 'room-office', name: 'VDI 虛擬桌面 (示範)', type: 'vdi', os: 'Windows 11 VDI (示範)', version: '23H2', host: 'vdi-demo', lastSeen: '2026-12-19', demo: true, vlanId: '20', vlanName: '職員', hostId: 'demo-host', powerState: 'on', owner: '行政部', backupScheduled: true, source: 'manual',
checks: { updates: 'ok', firewall: true, antivirus: true, encryption: true, backup: true, mfa: true, openPorts: [], eol: false}}
],
vlans: [
{ id: '10', name: '伺服器', subnet: '10.10.10.0/24', purpose: 'server', collector: true, demo: true },
{ id: '20', name: '職員', subnet: '10.10.20.0/24', purpose: 'staff', collector: true, demo: true },
{ id: '30', name: '訪客/學生', subnet: '10.10.30.0/24', purpose: 'guest', collector: false, demo: true },
{ id: '40', name: 'IoT/打印', subnet: '10.10.40.0/24', purpose: 'iot', collector: true, demo: true },
{ id: '50', name: '財務', subnet: '10.10.50.0/24', purpose: 'finance', collector: false, demo: true }
],
vlanRules: [
{ fromVlan: '30', toVlan: '10', action: 'allow', declared: false, note: '示範：未申報跨 VLAN 規則' }
],
domains: [
{ domain: 'demo.example', sslExpires: '2027-01-05', spf: true, dkim: false, dmarc: false, publicPorts: [443, 8443], declaredPorts: [443], demo: true }
],
software: [
{ id: 'sw-demo-1', name: 'openssl', version: '3.0.0', assetId: 'demo-linux', licensed: true, eol: false, knownVuln: true, demo: true },
{ id: 'sw-demo-2', name: '舊軟件 (示範)', version: '1.0', assetId: 'demo-win', licensed: false, eol: true, knownVuln: false, demo: true }
],
shadowIt: [
{ name: '未登記雲端儲存 (示範)', kind: 'cloud', owner: '', approved: false, demo: true }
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
    'demo-printer': 1, 'demo-finance-pc': 2, 'demo-nas': 6, 'demo-host': 6,
    'demo-vm-file': 6, 'demo-vm-test': 6, 'demo-container': 6, 'demo-vdi': 0 };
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
if (a.type === 'host' && a.managementExposed === true) add('virt_mgmt_exposed', 'high', 30);
if (a.type === 'host' && a.supportUntil && a.supportUntil < new Date().toISOString().slice(0,10)) add('virt_host_eol', 'critical', 180);
if ((a.type === 'vm' || a.type === 'vdi') && Number(a.snapshotAgeDays) > 30) add('virt_snapshot_old', 'medium', 20);
if ((a.type === 'vm' || a.type === 'vdi') && a.backupScheduled === false) add('virt_vm_no_backup', 'high', 45);
if (a.type === 'container' && Number(a.imageAgeDays) > 180) add('virt_image_old', 'medium', 30);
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
type: ['network', 'windows', 'linux', 'macos', 'cloud', 'web', 'host', 'vm', 'container', 'vdi'].indexOf(raw.type) >= 0? raw.type: 'network',
os: String(raw.os || ''), version: String(raw.version || ''),
host: String(raw.host || raw.hostname || raw.ip || ''),
lastSeen: String(raw.lastSeen || raw.collectedAt || '').slice(0, 10),
demo:!!raw.demo, roomId: String(raw.roomId || ''), site: String(raw.site || ''), floor: String(raw.floor || ''), roomName: String(raw.roomName || raw.room || ''),
softwareCount: typeof raw.softwareCount === 'number'? raw.softwareCount: null,
source: String(raw.source || ''), owner: String(raw.owner || ''),
vlanId: String(raw.vlanId == null ? (raw.vlan == null ? '' : raw.vlan) : raw.vlanId),
vlanName: String(raw.vlanName || ''), subnet: String(raw.subnet || ''),
hostId: String(raw.hostId || raw.hostAssetId || ''),
hypervisor: String(raw.hypervisor || ''), hypervisorVersion: String(raw.hypervisorVersion || ''),
supportUntil: String(raw.supportUntil || '').slice(0, 10),
powerState: String(raw.powerState || ''), critical: !!raw.critical,
testVm: !!raw.testVm, template: !!raw.template,
snapshotAgeDays: raw.snapshotAgeDays == null || raw.snapshotAgeDays === '' ? null : Number(raw.snapshotAgeDays),
snapshotDate: String(raw.snapshotDate || '').slice(0, 10),
backupScheduled: raw.backupScheduled === true || raw.backupScheduled === false ? raw.backupScheduled : null,
lastBackup: String(raw.lastBackup || '').slice(0, 10),
managementExposed: raw.managementExposed === true || raw.managementExposed === false ? raw.managementExposed : null,
vswitch: String(raw.vswitch || ''), portGroup: String(raw.portGroup || ''),
image: String(raw.image || ''),
imageAgeDays: raw.imageAgeDays == null || raw.imageAgeDays === '' ? null : Number(raw.imageAgeDays),
lastUsed: String(raw.lastUsed || '').slice(0, 10),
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
return { assets: assets, vulns: vulns, rooms: rooms, vlans: (data && data.vlans) || [], vlanRules: (data && data.vlanRules) || [], domains: (data && data.domains) || [], software: (data && data.software) || [], shadowIt: (data && data.shadowIt) || [], collector: data && data.collector? String(data.collector): ''};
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
id: row.id || undefined, name: row.name, type: row.type, os: row.os, version: row.version, host: row.host || row.ip, roomId: row.roomid || '', roomName: row.room || '', site: row.site || '', floor: row.floor || '', vlanId: row.vlanid || row.vlan || '', vlanName: row.vlanname || '', subnet: row.subnet || '', hostId: row.hostid || '', hypervisor: row.hypervisor || '', hypervisorVersion: row.hypervisorversion || '', supportUntil: row.supportuntil || '', powerState: row.powerstate || '', owner: row.owner || '', critical: yn(row.critical) === true, testVm: yn(row.testvm) === true, snapshotAgeDays: row.snapshotagedays || '', backupScheduled: yn(row.backupscheduled), lastBackup: row.lastbackup || '', managementExposed: yn(row.managementexposed), vswitch: row.vswitch || '', portGroup: row.portgroup || '', image: row.image || '', imageAgeDays: row.imageagedays || '', lastSeen: row.lastseen || '', source: row.source || 'import',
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
demo:!!state.demo, orgType: state.orgType || 'company', rooms: state.rooms || [], assets: state.assets || [], vulns: state.vulns || [], history: state.history || [], vlans: state.vlans || [], vlanRules: state.vlanRules || [], domains: state.domains || [], software: state.software || [], shadowIt: state.shadowIt || [], scheduleSettings: state.scheduleSettings || null, scoreWeights: state.scoreWeights || null, scheduledScan: state.scheduledScan || null, popupSettings: state.popupSettings || null});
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
      uncovered: uncoveredList(state, state.cloudDone || {}),
      ops: { coverage: coverageReview(state), sla: slaReview(state),
        exceptions: exceptionReview(state), exposure: exposureReview(state),
        sbom: sbomReview(state), weekly: weeklySummary(state),
        intelDb: vulnDbHealth(state), schedule: schedulePreview(state.scheduleSettings) },
      vlan: vlanReview(state), virtualization: virtualizationReview(state), scoring: securityScore(state), scheduledScan: scheduledScanReview(state), popups: popupDecision(state).bell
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
    if (mask) {
      (data.vlan.rows || []).forEach(function (r) { r.name = maskValue(r.name); r.subnet = maskValue(r.subnet); });
      (data.virtualization.hosts || []).forEach(function (h) { h.name = maskValue(h.name); });
      (data.virtualization.vms || []).forEach(function (v) { v.name = maskValue(v.name); });
      (data.virtualization.containers || []).forEach(function (v) { v.name = maskValue(v.name); });
      (data.scoring.rooms || []).forEach(function (r) { r.name = maskValue(r.name); r.worstAsset = maskValue(r.worstAsset); });
      (data.scoring.vlans || []).forEach(function (r) { r.name = maskValue(r.name); });
      (data.scoring.hosts || []).forEach(function (r) { r.name = maskValue(r.name); });
      (data.scoring.devices || []).forEach(function (r) { r.name = maskValue(r.name); });
      (data.ops.coverage.uncoveredNames || []).forEach(function (_, i, a) { a[i] = maskValue(a[i]); });
      (data.vlan.unassigned || []).forEach(function (_, i, a) { a[i] = maskValue(a[i]); });
    }
    return stripSecrets(data);
  }
  function vulnCsvRows(state, opts) {
    opts = opts || {};
    var mask = !!opts.mask, byId = {};
    (state.assets || []).forEach(function (a) { byId[a.id] = a; });
    var rows = [['id', 'title', 'severity', 'cvss', 'kev', 'epss', 'affected', 'fix', 'source', 'date', 'url', 'demo']];
(state.vulns || []).forEach(function (v) {
      rows.push([v.id, v.title, vulnSeverity(v), v.cvss, v.kev ? 'yes' : 'no', v.epss == null ? '' : v.epss,
        (v.assetIds || []).map(function (id) {
          var a = byId[id]; return a ? (mask ? maskValue(a.name) : a.name) : id;
        }).join('; '),
        v.fix || '', v.source || '', v.date || '', v.url || '', v.demo ? 'demo' : '']);
    });
    allFindings(state).filter(function (f) { return f.code !== 'vuln'; }).forEach(function (f) {
      var a = byId[f.assetId];
      rows.push([f.code, f.code, f.severity, '', 'no', '',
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
    if (role === 'boss') return ['home', 'scan', 'network', 'report', 'devices', 'learn', 'guard', 'ops', 'help'];
    if (role === 'staff') return ['home', 'scan', 'patch', 'report', 'devices', 'learn', 'guard', 'ops', 'help'];
    return mode === 'advanced'
      ? ['home', 'scan', 'assets', 'vulns', 'patch', 'network', 'cloud', 'ai', 'report', 'devices', 'learn', 'guard', 'ops', 'settings', 'help']
      : ['home', 'scan', 'vulns', 'network', 'assets', 'patch', 'report', 'devices', 'learn', 'guard', 'ops', 'settings', 'help'];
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
          { assetId: a.id, health: nodeHealth(state, a), group: room.name, roomId: room.id, vlanId: a.vlanId || '', vlanName: a.vlanName || '', hostId: a.hostId || '', assetType: a.type });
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
        if (a.hostId && assetNodeId[a.hostId]) edges.push({ from: assetNodeId[a.hostId], to: nid, inferred: false, hostLink: true });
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
        if (a.hostId && assetNodeId[a.hostId]) edges.push({ from: assetNodeId[a.hostId], to: nid, inferred: false, hostLink: true });
        else if (a.type === 'cloud' || a.type === 'web') edges.push({ from: 'internet', to: nid, inferred: true });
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
      if (filter.mode === 'vlan') inScopeRoom[r.id] = true;
    });
    var byId = {};
    diagram.nodes.forEach(function (n) { byId[n.id] = n; });
    function nodeInScope(n) {
      if (n.id === 'internet') return true;
      if (filter.mode === 'vlan') {
        var asset = (state.assets || []).filter(function (a) { return a.id === n.assetId; })[0];
        return !!asset && String(asset.vlanId || '') === String(filter.vlanId || '');
      }
      if (n.roomId) return !!inScopeRoom[n.roomId];
      return false;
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
      var stubId = filter.mode === 'vlan' ? 'ext-' + outside.id : 'ext-' + (outside.roomId || outside.id);
      if (!stubs[stubId]) {
        stubs[stubId] = { id: stubId, label: filter.mode === 'vlan' ? outside.label : (room ? room.name : outside.label), type: outside.type,
          x: 400, y: 42, group: room ? room.name : (outside.group || ''), note: '', manual: false,
          roomId: outside.roomId || '', external: true, externalRoom: filter.mode === 'vlan' ? ('VLAN ' + (outside.vlanId || '?')) : (room ? room.name : ''),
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
    var boxes = filter.mode === 'vlan' ? [] : (diagram.rooms || []).filter(function (b) { return inScopeRoom[b.id]; });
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
 {id:'central_server',mins:15,steps:3},{id:'cross_device',mins:10,steps:3},{id:'virtualization',mins:10,steps:3}];
var ROLE_PATHS={boss:['read_report','cross_device','ai_advisor'],admin:['first_scan','add_room','update_flow','wifi_check','central_server','cross_device','virtualization'],
 staff:['first_scan','read_report','cross_device'],volunteer:['first_scan','read_report']};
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
  p.wifi=d.wifi; p.vlans=d.vlans||[]; p.vlanRules=d.vlanRules||[]; p.domains=d.domains||[]; p.software=d.software||[]; p.shadowIt=d.shadowIt||[]; p.demo=true; p.practice=true; p.diagrams={}; p.scanHistory=[];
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

/* ---------- v1.4.0: cross-device (computer + iPad/phone) ----------
   A central intranet server (recommended, one shared copy, real-time sync)
   B standalone PWA per device (independent copies)
   C encrypted relay file (AirDrop/USB/shared drive) with diff preview.
   Never sync sensitive scan data through third-party cloud by default. */
var DEVICE_TYPES=['desktop','ipad','tablet','phone'];
function deviceKind(ua,width,touch){
  ua=String(ua||'');
  if(/iPad/i.test(ua)||(/Macintosh/i.test(ua)&&touch)) return 'ipad';
  if(/iPhone|Android.*Mobile/i.test(ua)) return 'phone';
  if(/Android|Tablet/i.test(ua)||(touch&&width&&width>=700&&width<=1200)) return 'tablet';
  return 'desktop';
}
function ensureSync(state){
  state.sync=state.sync||{};
  var y=state.sync;
  if(!y.deviceId) y.deviceId='dev-'+Math.random().toString(36).slice(2,10);
  y.deviceName=y.deviceName||''; y.deviceType=DEVICE_TYPES.indexOf(y.deviceType)>=0?y.deviceType:'desktop';
  y.mode=['central','standalone','relay'].indexOf(y.mode)>=0?y.mode:'standalone';
  y.dataVersion=y.dataVersion||1; y.baseVersion=y.baseVersion||y.dataVersion;
  y.lastSyncAt=y.lastSyncAt||''; y.queue=Array.isArray(y.queue)?y.queue:[];
  y.devices=Array.isArray(y.devices)?y.devices:[]; y.conflict=y.conflict||null;
  y.serverUrl=y.serverUrl||''; y.username=y.username||'';
  return y;
}
function queueChange(state,label,now){
  var y=ensureSync(state);
  var at=now||new Date().toISOString();
  /* coalesce: one pending entry per label, latest timestamp wins */
  var found=null;
  y.queue.forEach(function(q){ if(q.label===label) found=q; });
  if(found){ found.at=at; found.count=(found.count||1)+1; }
  else y.queue.push({id:'q-'+Math.random().toString(36).slice(2,9),label:label||'edit',at:at,
    deviceId:y.deviceId,deviceName:y.deviceName,count:1});
  return y.queue;
}
/* Decide what to do when back on the intranet: never silently overwrite. */
function flushDecision(state,serverVersion){
  var y=ensureSync(state);
  if(!y.queue.length) return serverVersion>y.baseVersion?'pull':'uptodate';
  if(serverVersion>y.baseVersion) return 'conflict';
  return 'push';
}
function markSynced(state,serverVersion,now){
  var y=ensureSync(state);
  y.queue=[]; y.conflict=null;
  y.dataVersion=serverVersion||y.dataVersion; y.baseVersion=y.dataVersion;
  y.lastSyncAt=now||new Date().toISOString();
  return y;
}
function syncStatus(state,online){
  var y=ensureSync(state||{});
  return {mode:y.mode,deviceId:y.deviceId,deviceName:y.deviceName,deviceType:y.deviceType,
    dataVersion:y.dataVersion,baseVersion:y.baseVersion,lastSyncAt:y.lastSyncAt,
    pending:y.queue.length,pendingLabels:y.queue.map(function(q){return q.label;}),
    online:!!online,conflict:!!y.conflict,
    state:y.conflict?'conflict':(y.queue.length?(online?'pending':'offline_queued'):'synced')};
}
/* Pairing code logic (server stores only a SHA-256 hash; this pure version
   mirrors the rules for tests/UI: 10-minute expiry, single use). */
function pairingHash(code,salt){
  var h=5381,str=String(salt||'')+':'+String(code||'').toUpperCase();
  for(var i=0;i<str.length;i++) h=((h<<5)+h+str.charCodeAt(i))>>>0;
  return 'h'+h.toString(16);
}
function pairingIssue(now,ttlMinutes,codeOverride){
  var t=now?Date.parse(now):Date.now();
  var code=codeOverride||'';
  if(!code){ var chars='ABCDEFGHJKMNPQRSTUVWXYZ23456789';
    for(var i=0;i<8;i++) code+=chars[Math.floor(Math.random()*chars.length)]; }
  return {code:code,record:{codeHash:pairingHash(code,'sp-pair'),createdAt:new Date(t).toISOString(),
    expiresAt:new Date(t+(ttlMinutes||10)*60000).toISOString(),used:false}};
}
function pairingRedeem(record,code,now){
  if(!record) return {ok:false,reason:'no_code'};
  if(record.used) return {ok:false,reason:'already_used'};
  var t=now?Date.parse(now):Date.now();
  if(t>Date.parse(record.expiresAt)) return {ok:false,reason:'expired'};
  if(pairingHash(code,'sp-pair')!==record.codeHash) return {ok:false,reason:'wrong_code'};
  record.used=true; record.usedAt=new Date(t).toISOString();
  return {ok:true,reason:'paired'};
}
function revokeDevice(devices,deviceId,now){
  var hit=null;
  (devices||[]).forEach(function(d){ if(d.id===deviceId){ d.revoked=true;
    d.revokedAt=now||new Date().toISOString(); hit=d; } });
  return hit;
}
function activeDevices(devices){ return (devices||[]).filter(function(d){return !d.revoked;}); }

/* Encrypted relay package (mode C). Secrets stripped BEFORE encryption;
   master password never written into the file or uploaded. */
var RELAY_FIELDS=['orgType','demo','rooms','assets','vulns','wifi','backupSchedules',
  'accounts','vendors','incidents','assignments','todoMeta','scanHistory','cloudSnapshots',
  'vlans','vlanRules','domains','software','shadowIt','slaDays','intelSources','scheduleSettings','riskMarks','scoreWeights','scheduledScan','popupSettings'];
function relayPackage(state,meta){
  var y=ensureSync(state); var pkg={app:'ShieldPostureHK',kind:'relay',version:VERSION,
    exportedAt:(meta&&meta.exportedAt)||new Date().toISOString(),
    deviceName:y.deviceName||'',deviceType:y.deviceType,dataVersion:y.dataVersion};
  RELAY_FIELDS.forEach(function(k){ pkg[k]=clone(state[k]==null?(k==='wifi'?{aps:[]}:[]):state[k]); });
  return stripSecrets(pkg);
}
function relayDiff(current,incoming){
  function diffList(a,b){
    var am={},bm={}; (a||[]).forEach(function(x){am[x.id]=x;}); (b||[]).forEach(function(x){bm[x.id]=x;});
    var added=0,changed=0,removed=0;
    Object.keys(bm).forEach(function(id){ if(!am[id]) added++;
      else if(JSON.stringify(am[id])!==JSON.stringify(bm[id])) changed++; });
    Object.keys(am).forEach(function(id){ if(!bm[id]) removed++; });
    return {added:added,changed:changed,removed:removed,total:(b||[]).length};
  }
  return {assets:diffList(current.assets,incoming.assets),
    rooms:diffList(current.rooms,incoming.rooms),
    vulns:diffList(current.vulns,incoming.vulns),
    fromDevice:incoming.deviceName||'',exportedAt:incoming.exportedAt||'',
    incomingVersion:incoming.dataVersion||null,
    currentVersion:ensureSync(current).dataVersion,
    versionNote:(incoming.dataVersion||0)>ensureSync(current).dataVersion?'incoming_newer':
      ((incoming.dataVersion||0)<ensureSync(current).dataVersion?'incoming_older':'same_version')};
}
/* choice: 'mine' keep current | 'theirs' replace | 'merge' union by id (incoming wins per item) */
function relayMerge(current,incoming,choice){
  if(choice==='mine') return {applied:false,choice:choice};
  RELAY_FIELDS.forEach(function(k){
    if(incoming[k]==null) return;
    if(choice==='merge'&&Array.isArray(incoming[k])&&Array.isArray(current[k])){
      var byId={}; current[k].forEach(function(x){ if(x&&x.id) byId[x.id]=x; });
      var rest=current[k].filter(function(x){ return !(x&&x.id); });
      incoming[k].forEach(function(x){ if(x&&x.id) byId[x.id]=clone(x); else rest.push(clone(x)); });
      current[k]=Object.keys(byId).map(function(id){return byId[id];}).concat(rest);
    } else current[k]=clone(incoming[k]);
  });
  current.diagrams={};
  var y=ensureSync(current);
  y.dataVersion=Math.max(y.dataVersion,incoming.dataVersion||y.dataVersion);
  y.baseVersion=y.dataVersion; y.lastSyncAt=new Date().toISOString(); y.queue=[]; y.conflict=null;
  return {applied:true,choice:choice};
}
function b64encode(buf){ var s=''; new Uint8Array(buf).forEach(function(b){s+=String.fromCharCode(b);});
  return typeof btoa!=='undefined'?btoa(s):Buffer.from(buf).toString('base64'); }
function b64decode(str){ var s=typeof atob!=='undefined'?atob(str):Buffer.from(str,'base64').toString('binary');
  var out=new Uint8Array(s.length); for(var i=0;i<s.length;i++) out[i]=s.charCodeAt(i); return out; }
/* AES-GCM-256 + PBKDF2-SHA256 (210k) via WebCrypto. Needs a secure context
   (https / localhost / installed PWA); on plain LAN http the UI must say so
   honestly and offer AirDrop/USB transfer of the encrypted file instead. */
function relayCryptoAvailable(){
  return typeof crypto!=='undefined'&&!!crypto.subtle&&!!crypto.getRandomValues;
}
function relayKey(password,salt){
  return crypto.subtle.importKey('raw',new TextEncoder().encode(password),'PBKDF2',false,['deriveKey'])
    .then(function(km){ return crypto.subtle.deriveKey(
      {name:'PBKDF2',salt:salt,iterations:210000,hash:'SHA-256'},km,
      {name:'AES-GCM',length:256},false,['encrypt','decrypt']); });
}
function encryptRelay(state,password){
  if(!relayCryptoAvailable()) return Promise.reject(new Error('webcrypto_unavailable'));
  if(!password||password.length<8) return Promise.reject(new Error('password_too_short'));
  var pkg=relayPackage(state);
  var salt=crypto.getRandomValues(new Uint8Array(16));
  var iv=crypto.getRandomValues(new Uint8Array(12));
  return relayKey(password,salt).then(function(key){
    return crypto.subtle.encrypt({name:'AES-GCM',iv:iv},key,
      new TextEncoder().encode(JSON.stringify(pkg)));
  }).then(function(ct){
    return {app:'ShieldPostureHK',kind:'relay-encrypted',version:VERSION,
      exportedAt:pkg.exportedAt,deviceName:pkg.deviceName,dataVersion:pkg.dataVersion,
      kdf:'PBKDF2-SHA256',iterations:210000,cipher:'AES-GCM-256',
      salt:b64encode(salt),iv:b64encode(iv),data:b64encode(ct)};
  });
}
function decryptRelay(envelope,password){
  if(!relayCryptoAvailable()) return Promise.reject(new Error('webcrypto_unavailable'));
  if(!envelope||envelope.kind!=='relay-encrypted') return Promise.reject(new Error('not_relay_file'));
  return relayKey(password,b64decode(envelope.salt)).then(function(key){
    return crypto.subtle.decrypt({name:'AES-GCM',iv:b64decode(envelope.iv)},key,
      b64decode(envelope.data));
  }).then(function(pt){ return JSON.parse(new TextDecoder().decode(pt)); });
}
var CROSS_DEVICE_MODES=[
 {id:'central',recommended:true,sync:'realtime',needs:'intranet_server'},
 {id:'standalone',recommended:false,sync:'none',needs:'per_device_pwa'},
 {id:'relay',recommended:false,sync:'manual_file',needs:'encrypted_file'}];
var ROLE_DEVICE_EXAMPLES=[
 {role:'admin',device:'desktop',tab:'scan'},{role:'boss',device:'ipad',tab:'home'},
 {role:'staff',device:'phone',tab:'learn'}];


/* ---------- v1.5.0: comparison gap-filling (read-only, human approves) ---------- */
/* 1. Accuracy: evidence confidence, rescan compare, exception expiry, coverage */
function findingConfidence(finding,asset){
  var score=40, reasons=[];
  if(asset&&asset.source==='collector'){score+=25;reasons.push('collector_evidence');}
  else if(asset&&asset.source==='import'){score+=15;reasons.push('imported_evidence');}
  else reasons.push('manual_declaration');
  if(finding&&finding.code==='vuln'&&(finding.source||finding.kev)){score+=20;reasons.push('official_vuln_source');}
  if(asset&&asset.lastSeen){score+=10;reasons.push('recently_seen');}
  if(asset&&asset.checks&&Object.keys(asset.checks).filter(function(k){
    return asset.checks[k]!==null&&asset.checks[k]!==undefined;}).length>=4){score+=5;reasons.push('checks_complete');}
  score=Math.min(100,score);
  return {score:score,level:score>=75?'high':(score>=55?'medium':'low'),reasons:reasons};
}
function coverageReview(state){
  var assets=(state&&state.assets)||[];
  function covered(a){
    if(!a.checks) return false;
    return Object.keys(a.checks).some(function(k){return a.checks[k]!==null&&a.checks[k]!==undefined;});
  }
  var cov=assets.filter(covered), unc=assets.filter(function(a){return !covered(a);});
  return {total:assets.length,covered:cov.length,uncovered:unc.length,
    pct:assets.length?Math.round(cov.length/assets.length*100):null,
    uncoveredNames:unc.map(function(a){return a.name;})};
}
function rescanReview(state){
  var hist=((state&&state.scanHistory)||[]).filter(function(h){return h.signatures;});
  if(hist.length<2) return {available:false,note:'need_two_scans'};
  var d=diffScans(hist[hist.length-2].signatures,hist[hist.length-1].signatures);
  return {available:true,from:hist[hist.length-2].date,to:hist[hist.length-1].date,
    newCount:d.newItems.length,fixedCount:d.fixedItems.length,
    persistentCount:d.persistentItems.length,
    newItems:d.newItems,fixedItems:d.fixedItems,persistentItems:d.persistentItems};
}
function exceptionReview(state,today){
  today=today||new Date().toISOString().slice(0,10);
  var marks=(state&&state.riskMarks)||{};
  var rows=Object.keys(marks).map(function(k){
    var m=marks[k]; var exp=m.expires||'';
    return {signature:k,status:m.status,reason:m.reason||'',expires:exp,
      state:!exp?'no_expiry':(exp<today?'expired':
        (exp<new Date(Date.parse(today)+14*864e5).toISOString().slice(0,10)?'expiring_soon':'active'))};
  });
  return {rows:rows,expired:rows.filter(function(r){return r.state==='expired';}),
    expiringSoon:rows.filter(function(r){return r.state==='expiring_soon';}),
    noExpiry:rows.filter(function(r){return r.state==='no_expiry';})};
}
/* 2. Patch SLA */
var SLA_DEFAULT_DAYS={critical:7,high:30,medium:90,low:180};
function slaReview(state,today){
  today=today||new Date().toISOString().slice(0,10);
  var days=Object.assign({},SLA_DEFAULT_DAYS,(state&&state.slaDays)||{});
  var assignments=(state&&state.assignments)||{};
  var rows=allFindings(state).map(function(f){
    var sig=findingSignature(f); var a=assignments[sig]||{};
    var first=a.firstSeen||a.created||today;
    var due=a.due||new Date(Date.parse(first)+(days[f.severity]||90)*864e5).toISOString().slice(0,10);
    var done=a.status==='done'||a.status==='accepted'||!!(state.patchApproved&&state.patchApproved[sig]);
    return {signature:sig,code:f.code,severity:f.severity,assetName:f.assetName||'',
      owner:a.owner||'',firstSeen:first,due:due,done:done,
      overdue:!done&&due<today,
      daysLeft:Math.round((Date.parse(due)-Date.parse(today))/864e5)};
  });
  var open=rows.filter(function(r){return !r.done;});
  var overdue=open.filter(function(r){return r.overdue;});
  var hist=(state&&state.scanHistory)||[];
  return {days:days,rows:rows,open:open.length,overdue:overdue,
    escalate:overdue.filter(function(r){return r.severity==='critical'||r.severity==='high';}),
    patchRate:rows.length?Math.round(rows.filter(function(r){return r.done;}).length/rows.length*100):null,
    trend:hist.map(function(h){return {date:h.date,score:h.score,
      total:h.counts?Object.keys(h.counts).reduce(function(s,k){return s+h.counts[k];},0):null};})};
}
/* 3. Discovery + shadow IT */
function discoveryReview(state,incoming){
  var known={}; ((state&&state.assets)||[]).forEach(function(a){known[a.id]=a;});
  var incomingIds={};
  var fresh=(incoming||[]).filter(function(a){incomingIds[a.id]=true;return !known[a.id];});
  var missing=((state&&state.assets)||[]).filter(function(a){
    return incoming&&incoming.length&&!incomingIds[a.id];});
  var shadow=((state&&state.shadowIt)||[]).map(function(x){
    return {name:x.name,kind:x.kind||'cloud',owner:x.owner||'',approved:!!x.approved,
      note:x.note||''};});
  return {newDevices:fresh.map(function(a){return {id:a.id,name:a.name,type:a.type};}),
    missingDevices:missing.map(function(a){return {id:a.id,name:a.name};}),
    shadowIt:shadow,unapprovedShadow:shadow.filter(function(x){return !x.approved;})};
}
/* 4. External exposure (own domains only, declared/imported data, read-only) */
function exposureReview(state,today){
  today=today||new Date().toISOString().slice(0,10);
  var rows=((state&&state.domains)||[]).map(function(d){
    var issues=[];
    var sslDays=d.sslExpires?Math.round((Date.parse(d.sslExpires)-Date.parse(today))/864e5):null;
    if(sslDays===null) issues.push('ssl_unknown');
    else if(sslDays<0) issues.push('ssl_expired');
    else if(sslDays<=30) issues.push('ssl_expiring');
    if(!d.spf) issues.push('spf_missing');
    if(!d.dkim) issues.push('dkim_missing');
    if(!d.dmarc) issues.push('dmarc_missing');
    var declared=(d.declaredPorts||[]).map(Number);
    var undeclared=(d.publicPorts||[]).map(Number).filter(function(pt){
      return declared.indexOf(pt)<0;});
    if(undeclared.length) issues.push('undeclared_ports');
    return {domain:d.domain,sslExpires:d.sslExpires||'',sslDays:sslDays,
      spf:!!d.spf,dkim:!!d.dkim,dmarc:!!d.dmarc,
      publicPorts:d.publicPorts||[],undeclaredPorts:undeclared,issues:issues,
      guidance:['exp_guide_ssl','exp_guide_dns','exp_guide_ports']};
  });
  return {rows:rows,issueCount:rows.reduce(function(s,r){return s+r.issues.length;},0),
    ownDomainsOnly:true,activeProbing:false};
}
/* 5. SBOM-lite */
function parseSoftwareCSV(text){
  var lines=String(text||'').split(/\r?\n/).filter(function(l){return l.trim();});
  if(lines.length<2) return [];
  var head=lines[0].split(',').map(function(h){return h.trim().toLowerCase();});
  return lines.slice(1).map(function(line,i){
    var cells=line.split(',').map(function(c){return c.trim();}); var row={};
    head.forEach(function(h,j){row[h]=cells[j]||'';});
    function yn(v){v=String(v||'').toLowerCase();
      return v==='yes'||v==='true'||v==='1'||v==='是'?true:(v==='no'||v==='false'||v==='0'||v==='否'?false:null);}
    return {id:row.id||('sw-'+(i+1)),name:row.name||'',version:row.version||'',
      assetId:row.assetid||row.asset||'',licensed:yn(row.licensed),
      eol:yn(row.eol)===true,knownVuln:yn(row.knownvuln)===true};
  }).filter(function(x){return x.name;});
}
function sbomReview(state){
  var software=(state&&state.software)||[]; var vulns=(state&&state.vulns)||[];
  var rows=software.map(function(sw){
    var matched=vulns.filter(function(v){
      return (v.software&&String(v.software).toLowerCase()===String(sw.name).toLowerCase())||
        String(v.title||'').toLowerCase().indexOf(String(sw.name).toLowerCase())>=0;});
    var flags=[];
    if(sw.knownVuln||matched.length) flags.push('known_vuln');
    if(sw.licensed===false) flags.push('unlicensed');
    if(sw.eol) flags.push('eol_software');
    return {id:sw.id,name:sw.name,version:sw.version||'',assetId:sw.assetId||'',
      licensed:sw.licensed,eol:!!sw.eol,vulnIds:matched.map(function(v){return v.id;}),flags:flags};
  });
  return {rows:rows,total:rows.length,
    flagged:rows.filter(function(r){return r.flags.length;}),
    unlicensed:rows.filter(function(r){return r.flags.indexOf('unlicensed')>=0;}),
    eol:rows.filter(function(r){return r.eol;})};
}
/* 6. Notifications / weekly summary (never auto-send externally) */
function weeklySummary(state,today){
  var centre=securityCentre(state), sla=slaReview(state,today), cov=coverageReview(state);
  var trend=trendReview(state);
  return {score:centre.score,scoreDelta:trend.delta,coveragePct:cov.pct,
    openFindings:sla.open,overdue:sla.overdue.length,escalate:sla.escalate.length,
    backupOverdue:centre.backup.overdue,openIncidents:centre.openIncidents,
    top5:centre.aiTop5,autoSend:false,requiresUserConfirm:true};
}
function notificationTemplate(state,kind,today){
  var w=weeklySummary(state,today);
  var lines=['score='+(w.score===null?'?':w.score),
    'coverage='+(w.coveragePct===null?'?':w.coveragePct+'%'),
    'open='+w.openFindings,'overdue='+w.overdue,'escalate='+w.escalate,
    'backupOverdue='+w.backupOverdue,'incidents='+w.openIncidents];
  (w.top5||[]).forEach(function(x){lines.push('top: '+x.code+' '+(x.assetName||''));});
  return {kind:kind||'weekly',subjectKey:'notify_subject',bodyLines:lines,
    autoSend:false,requiresUserConfirm:true,channel:'intranet_email_or_print'};
}
/* 7. Search / pagination / bulk assign */
function searchAssets(state,query,page,pageSize){
  var q=String(query||'').trim().toLowerCase();
  var list=((state&&state.assets)||[]).filter(function(a){
    if(!q) return true;
    return [a.name,a.type,a.os,a.host,a.version,a.vlanId,a.vlanName,a.subnet,a.hypervisor,a.image,a.owner].join(' ').toLowerCase().indexOf(q)>=0;
  });
  pageSize=Math.max(5,Math.min(100,pageSize||20));
  var pages=Math.max(1,Math.ceil(list.length/pageSize));
  page=Math.max(1,Math.min(pages,page||1));
  return {total:list.length,page:page,pages:pages,pageSize:pageSize,
    items:list.slice((page-1)*pageSize,page*pageSize)};
}
function bulkAssign(state,signatures,owner,due){
  state.assignments=state.assignments||{};
  var n=0;
  (signatures||[]).forEach(function(sig){
    state.assignments[sig]=Object.assign({},state.assignments[sig],
      {owner:owner||'',due:due||'',status:(state.assignments[sig]||{}).status||'open'});
    n++;
  });
  return n;
}
var SHORTCUTS=[{keys:'Alt+1…9',actionKey:'shortcut_tabs'},{keys:'Tab',actionKey:'shortcut_focus'},
  {keys:'Enter / Space',actionKey:'shortcut_activate'}];


/* ---------- v1.5.0 multi-source vulnerability intelligence ----------
   Verified 2026-12-19 (official/docs pages). Download intel INTO the
   institution and match locally; asset lists never leave. No copying
   proprietary feeds, no bypassing paid licences, no exploit validation. */
var VULN_SOURCE_REGISTRY=[
 {id:'kev',name:'CISA KEV',verified:true,connected:'fetch',licence:'CC0 1.0',
  update:'工作日 JSON',coverage:'已知被利用漏洞',
  url:'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'},
 {id:'nvd',name:'NVD API 2.0 (CPE)',verified:true,connected:'parser+offline',
  licence:'NVD Terms of Use；無 Key 5 次/30 秒、有 Key 50 次/30 秒',
  update:'API 按 lastMod 增量（≤120 日窗）',coverage:'CVE/CVSS/CPE 比對',
  url:'https://services.nvd.nist.gov/rest/json/cves/2.0'},
 {id:'osv',name:'OSV.dev',verified:true,connected:'parser+offline',
  licence:'逐來源授權（GHSA/PyPI/Go CC BY 4.0、RustSec CC0、Ubuntu CC BY-SA 4.0 等，保留出處）',
  update:'api.osv.dev 查詢 / 生態系批量檔',coverage:'開源套件精確版本範圍',
  url:'https://api.osv.dev/v1/query'},
 {id:'ghsa',name:'GitHub Advisory Database',verified:true,connected:'parser+offline',
  licence:'CC BY 4.0（標示出處）',update:'GraphQL/REST API',coverage:'開源生態系公告',
  url:'https://github.com/advisories'},
 {id:'epss',name:'FIRST EPSS',verified:true,connected:'fetch',
  licence:'免費公開、免登記（FIRST EPSS SIG / Empirical Security）',
  update:'每日 CSV / API 小批量查詢',coverage:'30 日被利用概率排序',
  url:'https://api.first.org/data/v1/epss'},
 {id:'msrc',name:'Microsoft MSRC CVRF',verified:true,connected:'parser+offline',
  licence:'公開 API 免 Key；跟 Security Update Guide 條款，CORS 不支援要經中央機',
  update:'每月 Patch Tuesday CVRF JSON',coverage:'Microsoft 產品/KB',
  url:'https://api.msrc.microsoft.com/cvrf/v3.0/updates'},
 {id:'ubuntu',name:'Ubuntu USN/OSV',verified:true,connected:'parser+offline',
  licence:'CC BY-SA 4.0（canonical/ubuntu-security-notices，標示+相同授權）',
  update:'OSV/USN JSON + OVAL',coverage:'Ubuntu 套件修復版本',
  url:'https://github.com/canonical/ubuntu-security-notices'},
 {id:'redhat',name:'Red Hat CSAF/VEX',verified:true,connected:'parser+offline',
  licence:'CC BY 4.0（Red Hat Security Data）',update:'CSAF/VEX 公開檔+週壓縮檔',
  coverage:'RHEL/Red Hat 產品受影響狀態',
  url:'https://access.redhat.com/security/data'},
 {id:'debian',name:'Debian (via OSV)',verified:false,connected:'parser-only',
  licence:'經 OSV 取得；Debian 直接授權未逐項核實，標示未直接接入',
  update:'OSV Debian 生態系',coverage:'Debian 套件',url:'https://www.debian.org/security/'},
 {id:'hkcert',name:'HKCERT 保安快訊 RSS',verified:true,connected:'fetch',
  licence:'HKCERT 自創內容 CC 3.0 香港版（第三方內容除外，保留出處連結）',
  update:'RSS 警報頻道',coverage:'本地警報/廣泛軟件漏洞公告',
  url:'https://www.hkcert.org/getrss/security-bulletin'}];
function normalizePackageName(name){
  return String(name||'').toLowerCase().trim()
    .replace(/[\s_]+/g,'-').replace(/[^a-z0-9.@/-]/g,'');
}
function parseCPE(cpe){
  var parts=String(cpe||'').split(':');
  if(parts.length<6||parts[0]!=='cpe') return null;
  return {part:parts[2],vendor:parts[3],product:parts[4],version:parts[5]};
}
function compareVersions(a,b){
  function seg(v){return String(v||'0').split(/[^0-9a-z]+/i).filter(Boolean)
    .map(function(x){return /^\d+$/.test(x)?parseInt(x,10):x.toLowerCase();});}
  var x=seg(a),y=seg(b),n=Math.max(x.length,y.length);
  for(var i=0;i<n;i++){
    var xi=x[i]==null?0:x[i], yi=y[i]==null?0:y[i];
    if(xi===yi) continue;
    if(typeof xi==='number'&&typeof yi==='number') return xi<yi?-1:1;
    return String(xi)<String(yi)?-1:1;
  }
  return 0;
}
function versionInRange(version,range){
  range=range||{};
  if(range.introduced&&compareVersions(version,range.introduced)<0) return false;
  if(range.fixed&&compareVersions(version,range.fixed)>=0) return false;
  if(range.lastAffected&&compareVersions(version,range.lastAffected)>0) return false;
  return true;
}
function cvssFromSeverityText(txt){
  var m=String(txt||'').match(/(\d+(?:\.\d+)?)/);
  if(m) return parseFloat(m[1]);
  var map={critical:9,high:7.5,medium:5.5,moderate:5.5,low:2.5};
  return map[String(txt||'').toLowerCase()]||0;
}
function parseOSV(json){
  var list=Array.isArray(json)?json:(json&&json.vulns)||(json&&json.id?[json]:[]);
  return list.map(function(v){
    var aliases=v.aliases||[];
    var cve=aliases.filter(function(a){return /^CVE-/.test(a);})[0];
    var affected=(v.affected||[]).map(function(a){
      var ranges=[];
      (a.ranges||[]).forEach(function(r){var cur={};
        (r.events||[]).forEach(function(e){
          if(e.introduced) cur.introduced=e.introduced;
          if(e.fixed){cur.fixed=e.fixed;ranges.push(cur);cur={};}
          if(e.last_affected){cur.lastAffected=e.last_affected;ranges.push(cur);cur={};}
        });
        if(Object.keys(cur).length) ranges.push(cur);});
      return {package:normalizePackageName(a.package&&a.package.name),
        ecosystem:(a.package&&a.package.ecosystem)||'',ranges:ranges,
        versions:a.versions||[]};});
    var cvss=0;
    (v.severity||[]).forEach(function(sv){cvss=Math.max(cvss,cvssFromSeverityText(sv.score));});
    return {id:cve||v.id,aliases:aliases,title:(v.summary||v.details||v.id||'').slice(0,200),
      product:affected.map(function(a){return a.package;}).join(' '),vendor:'',
      kev:false,cvss:cvss,source:'OSV.dev',date:(v.published||v.modified||'').slice(0,10),
      fix:'更新到已修復版本（見 affected ranges）',affected:affected,
      url:'https://osv.dev/vulnerability/'+(v.id||'')};
  }).filter(function(v){return v.id;});
}
function parseGHSA(json){
  var list=Array.isArray(json)?json:((json&&json.data&&json.data.securityAdvisories&&
    json.data.securityAdvisories.nodes)||(json&&json.advisories)||[]);
  return list.map(function(v){
    var cve=(v.identifiers||[]).filter(function(i){return i.type==='CVE';})[0];
    var pkgs=((v.vulnerabilities&&v.vulnerabilities.nodes)||v.affected||[]).map(function(n){
      return {package:normalizePackageName(n.package&&n.package.name||n.packageName),
        ecosystem:(n.package&&n.package.ecosystem)||'',
        ranges:[{fixed:(n.firstPatchedVersion&&n.firstPatchedVersion.identifier)||''}],
        vulnerableRange:n.vulnerableVersionRange||''};});
    return {id:(cve&&cve.value)||v.ghsaId||v.id,title:(v.summary||v.description||'').slice(0,200),
      product:pkgs.map(function(x){return x.package;}).join(' '),vendor:'',kev:false,
      cvss:cvssFromSeverityText(v.cvss&&(v.cvss.score||v.cvss))||cvssFromSeverityText(v.severity),
      source:'GitHub Advisory Database',date:(v.publishedAt||v.published||'').slice(0,10),
      fix:'更新到 first patched version',affected:pkgs,
      url:v.permalink||('https://github.com/advisories/'+(v.ghsaId||''))};
  }).filter(function(v){return v.id;});
}
function parseEPSS(input){
  var out={};
  if(typeof input==='string'){
    input.split(/\r?\n/).forEach(function(line){
      if(!line||line[0]==='#'||/^cve,/i.test(line)) return;
      var c=line.split(',');
      if(c.length>=3&&/^CVE-/i.test(c[0]))
        out[c[0].trim().toUpperCase()]={epss:parseFloat(c[1]),percentile:parseFloat(c[2])};
    });
  } else {
    ((input&&input.data)||[]).forEach(function(d){
      out[String(d.cve).toUpperCase()]={epss:parseFloat(d.epss),
        percentile:parseFloat(d.percentile),date:d.date||''};});
  }
  return out;
}
function applyEPSS(vulns,epssMap){
  return (vulns||[]).map(function(v){
    var c=clone(v); var e=epssMap&&epssMap[String(v.id).toUpperCase()];
    if(e){c.epss=e.epss;c.epssPercentile=e.percentile;}
    return c;
  });
}
function sortByRisk(vulns){
  return (vulns||[]).slice().sort(function(a,b){
    if(!!a.kev!==!!b.kev) return a.kev?-1:1;
    var ea=a.epss||0,eb=b.epss||0;
    if(ea!==eb) return eb-ea;
    return (b.cvss||0)-(a.cvss||0);
  });
}
function parseMSRC(json){
  var list=(json&&(json.Vulnerability||json.vulnerabilities))||[];
  return list.map(function(v){
    var title=''; (v.Notes||[]).forEach(function(n){if(n.Type===7||n.Title==='Description')title=n.Value||title;});
    var sev=''; var exploited=false;
    (v.Threats||[]).forEach(function(th){
      if(th.Type===3) sev=(th.Description&&th.Description.Value)||sev;
      if(th.Type===1&&/Exploited:Yes/i.test((th.Description&&th.Description.Value)||'')) exploited=true;
    });
    var cvss=0; (v.CVSSScoreSets||[]).forEach(function(s){cvss=Math.max(cvss,s.BaseScore||0);});
    return {id:v.CVE,title:(v.Title&&v.Title.Value)||title||v.CVE,product:'Microsoft',vendor:'Microsoft',
      kev:exploited,cvss:cvss||cvssFromSeverityText(sev),source:'Microsoft MSRC',
      date:'',fix:'安裝 Microsoft 安全更新（KB 見 MSRC 公告）',
      url:'https://msrc.microsoft.com/update-guide/vulnerability/'+(v.CVE||'')};
  }).filter(function(v){return v.id;});
}
function parseCSAF(json){
  var doc=(json&&json.document)||{};
  var products={};
  (function walk(node){
    if(!node) return;
    if(node.product_id) products[node.product_id]=node.name||node.product_id;
    (node.branches||[]).forEach(walk);
    if(node.product) walk(node.product);
  })((json&&json.product_tree)||{});
  return ((json&&json.vulnerabilities)||[]).map(function(v){
    var cvss=0;
    (v.scores||[]).forEach(function(s){var c=s.cvss_v3||s.cvss_v4||{};
      cvss=Math.max(cvss,c.baseScore||0);});
    var affectedIds=[];
    var ps=v.product_status||{};
    ['known_affected','first_affected'].forEach(function(k){
      (ps[k]||[]).forEach(function(id){affectedIds.push(products[id]||id);});});
    return {id:v.cve||(v.ids&&v.ids[0]&&v.ids[0].text)||'',title:(v.title||doc.title||'').slice(0,200),
      product:affectedIds.join(' '),vendor:(doc.publisher&&doc.publisher.name)||'',
      kev:false,cvss:cvss,source:'CSAF/VEX ('+((doc.publisher&&doc.publisher.name)||'vendor')+')',
      date:((doc.tracking&&doc.tracking.current_release_date)||'').slice(0,10),
      fix:'按廠商 CSAF 公告更新',affectedProducts:affectedIds,url:''};
  }).filter(function(v){return v.id;});
}
function parseHKCERTRss(xml){
  var out=[]; var items=String(xml||'').split(/<item[ >]/).slice(1);
  items.forEach(function(chunk){
    function tag(name){
      var m=chunk.match(new RegExp('<'+name+'>(?:<!\\[CDATA\\[)?([\\s\\S]*?)(?:\\]\\]>)?</'+name+'>'));
      return m?m[1].trim().replace(/<[^>]+>/g,''):'';
    }
    var title=tag('title'),link=tag('link'),date=tag('pubDate');
    var cves=(title+' '+chunk).match(/CVE-\d{4}-\d+/gi)||[];
    out.push({id:(cves[0]||'').toUpperCase()||('HKCERT-'+out.length),title:title,
      product:'',vendor:'',kev:false,cvss:0,source:'HKCERT',
      date:date?new Date(date).toISOString().slice(0,10):'',
      fix:'睇 HKCERT 公告並按廠商指引更新',url:link,aliases:cves.map(function(c){return c.toUpperCase();})});
  });
  return out.filter(function(v){return v.title;});
}
/* External scanner report import (read-only parse of the institution's own
   Nessus/Greenbone/Wazuh exports; no proprietary feed copying). */
function splitCsvLine(line){
  var out=[],cur='',q=false;
  for(var i=0;i<line.length;i++){var ch=line[i];
    if(q){if(ch==='"'&&line[i+1]==='"'){cur+='"';i++;}else if(ch==='"')q=false;else cur+=ch;}
    else if(ch==='"')q=true;else if(ch===','){out.push(cur);cur='';}else cur+=ch;}
  out.push(cur);return out.map(function(x){return x.trim();});
}
function parseScannerCSV(text,tool){
  var lines=String(text||'').split(/\r?\n/).filter(function(l){return l.trim();});
  if(lines.length<2) return [];
  var head=splitCsvLine(lines[0]).map(function(h){return h.toLowerCase();});
  function col(row,names){for(var i=0;i<names.length;i++){var j=head.indexOf(names[i]);
    if(j>=0&&row[j])return row[j];}return '';}
  return lines.slice(1).map(function(line){
    var row=splitCsvLine(line);
    var cve=(col(row,['cve','cves','vulnerability id'])||'').match(/CVE-\d{4}-\d+/i);
    var name=col(row,['name','nvt name','title','vulnerability']);
    var host=col(row,['host','ip','hostname','agent name']);
    return {id:cve?cve[0].toUpperCase():'',title:name,product:'',vendor:'',
      kev:false,cvss:parseFloat(col(row,['cvss','cvss score','severity score']))||0,
      source:'Scanner import ('+(tool||'CSV')+')',date:col(row,['date','last seen']).slice(0,10),
      fix:col(row,['solution','remediation'])||'按掃描報告建議修補',
      assetNames:host?[host]:[],url:''};
  }).filter(function(v){return v.id||v.title;});
}
function parseWazuhJSON(json){
  var list=Array.isArray(json)?json:((json&&json.data&&json.data.affected_items)||
    (json&&json.vulnerabilities)||[]);
  return list.map(function(v){
    var vuln=v.vulnerability||v;
    return {id:vuln.id||vuln.cve||'',title:vuln.title||vuln.description||vuln.id||'',
      product:(v.package&&v.package.name)||vuln.package||'',vendor:'',kev:false,
      cvss:parseFloat((vuln.cvss&&vuln.cvss.cvss3&&vuln.cvss.cvss3.base_score)||vuln.cvss_score)||0,
      source:'Scanner import (Wazuh)',date:(vuln.detected_at||'').slice(0,10),
      fix:'更新套件到已修復版本',
      assetNames:(v.agent&&v.agent.name)?[v.agent.name]:[],url:''};
  }).filter(function(v){return v.id;});
}
function parseScannerXML(xml,tool){
  var out=[]; var chunks=String(xml||'').split(/<(?:result|ReportItem)[ >]/).slice(1);
  chunks.forEach(function(chunk){
    function tag(name){var m=chunk.match(new RegExp('<'+name+'[^>]*>([\\s\\S]*?)</'+name+'>'));
      return m?m[1].trim().replace(/<[^>]+>/g,''):'';}
    var cve=(chunk.match(/CVE-\d{4}-\d+/i)||[])[0]||'';
    var name=tag('name')||tag('pluginName')||tag('nvt');
    if(!cve&&!name) return;
    out.push({id:cve.toUpperCase(),title:name,product:'',vendor:'',kev:false,
      cvss:parseFloat(tag('severity')||tag('cvss_base_score'))||0,
      source:'Scanner import ('+(tool||'XML')+')',date:'',
      fix:tag('solution')||'按掃描報告建議修補',
      assetNames:tag('host')?[tag('host')]:[],url:''});
  });
  return out;
}
function parseScannerReport(text,filename){
  var name=String(filename||'').toLowerCase(); var trimmed=String(text||'').trim();
  if(name.endsWith('.xml')||trimmed[0]==='<')
    return parseScannerXML(text,/greenbone|openvas/.test(name)?'Greenbone':'Nessus');
  if(name.endsWith('.json')||trimmed[0]==='{'||trimmed[0]==='[')
    return parseWazuhJSON(JSON.parse(text));
  return parseScannerCSV(text,/greenbone|openvas/.test(name)?'Greenbone':'Nessus');
}
/* Dedupe/merge across sources by CVE id + aliases; keep richest fields,
   union sources/assets, KEV if any source says so, max CVSS/EPSS. */
function mergeVulns(existing,incoming){
  var byKey={},order=[];
  function keysOf(v){
    var ks=[String(v.id||'').toUpperCase()];
    (v.aliases||[]).forEach(function(a){ks.push(String(a).toUpperCase());});
    return ks.filter(Boolean);
  }
  function add(v){
    var hit=null;
    keysOf(v).forEach(function(k){if(byKey[k])hit=byKey[k];});
    if(!hit){
      var c=clone(v); c.sources=Array.from(new Set([].concat(v.sources||[],[v.source].filter(Boolean))));
      order.push(c); keysOf(c).forEach(function(k){byKey[k]=c;});
      return 'added';
    }
    hit.kev=!!hit.kev||!!v.kev;
    hit.cvss=Math.max(hit.cvss||0,v.cvss||0);
    if(v.epss!=null) hit.epss=Math.max(hit.epss||0,v.epss);
    if(v.epssPercentile!=null) hit.epssPercentile=Math.max(hit.epssPercentile||0,v.epssPercentile);
    if(!hit.title&&v.title) hit.title=v.title;
    if((v.title||'').length>(hit.title||'').length&&hit.source==='HKCERT') hit.title=v.title;
    if(!hit.fix&&v.fix) hit.fix=v.fix;
    if(!hit.url&&v.url) hit.url=v.url;
    if(v.date&&(!hit.date||v.date>hit.date)) hit.date=v.date;
    hit.sources=hit.sources||[hit.source].filter(Boolean);
    [].concat(v.sources||[],[v.source].filter(Boolean)).forEach(function(src){
      if(hit.sources.indexOf(src)<0) hit.sources.push(src);});
    hit.source=hit.sources.join(' + ');
    hit.assetIds=Array.from(new Set([].concat(hit.assetIds||[],v.assetIds||[])));
    hit.aliases=Array.from(new Set([].concat(hit.aliases||[],v.aliases||[],
      String(v.id||'').toUpperCase()!==String(hit.id).toUpperCase()?[v.id]:[])));
    if(v.affected&&v.affected.length) hit.affected=v.affected;
    keysOf(hit).forEach(function(k){byKey[k]=hit;});
    return 'merged';
  }
  (existing||[]).forEach(add);
  var added=0,merged=0;
  (incoming||[]).forEach(function(v){add(v)==='added'?added++:merged++;});
  return {vulns:sortByRisk(order),added:added,merged:merged,total:order.length};
}
/* Precise software matching: exact package name + version range (less FP). */
function matchSoftwareVulns(software,vulns){
  var out=[];
  (vulns||[]).forEach(function(v){
    (v.affected||[]).forEach(function(aff){
      (software||[]).forEach(function(sw){
        if(normalizePackageName(sw.name)!==aff.package) return;
        var inRange=(aff.versions&&aff.versions.indexOf(sw.version)>=0)||
          (aff.ranges||[]).some(function(r){return versionInRange(sw.version,r);})||
          (!aff.ranges||!aff.ranges.length);
        if(inRange) out.push({vulnId:v.id,software:sw.name,version:sw.version,
          assetId:sw.assetId||'',confidence:(aff.ranges&&aff.ranges.length)?'high':'medium'});
      });
    });
    var cpe=parseCPE(v.product);
    if(cpe&&(software||[]).some(function(sw){
      return normalizePackageName(sw.name)===normalizePackageName(cpe.product)&&
        (cpe.version==='*'||compareVersions(sw.version,cpe.version)===0);})){
      out.push({vulnId:v.id,software:cpe.product,version:cpe.version,assetId:'',confidence:'high'});
    }
  });
  return out;
}
function vulnDbHealth(state,now){
  var meta=(state&&state.intelSources)||{};
  var vulns=(state&&state.vulns)||[];
  return VULN_SOURCE_REGISTRY.map(function(src){
    var m=meta[src.id]||{};
    var count=vulns.filter(function(v){
      return (v.sources||[v.source||'']).join(' ').toLowerCase()
        .indexOf(src.id==='kev'?'kev':src.id)>=0||
        String(v.source||'').toLowerCase().indexOf(src.name.split(' ')[0].toLowerCase())>=0;}).length;
    var fresh=m.fetchedAt?intelFreshness({fetchedAt:m.fetchedAt},now):{status:'none',stale:true,ageDays:null};
    return {id:src.id,name:src.name,verified:src.verified,connected:src.connected,
      licence:src.licence,coverage:src.coverage,update:src.update,
      count:m.count!=null?m.count:count,lastSuccess:m.fetchedAt||'',
      freshness:fresh.status,stale:fresh.stale};
  });
}
function intelOfflinePack(state){
  return stripSecrets({app:'ShieldPostureHK',kind:'intel-offline-pack',version:VERSION,
    exportedAt:new Date().toISOString(),sources:state.intelSources||{},
    vulns:state.vulns||[]});
}
function importIntelPack(state,pack){
  if(!pack||pack.kind!=='intel-offline-pack') throw new Error('not_intel_pack');
  var merged=mergeVulns(state.vulns||[],pack.vulns||[]);
  state.vulns=merged.vulns;
  state.intelSources=Object.assign({},state.intelSources||{},pack.sources||{});
  return merged;
}



/* ---------- v1.5.0 VLAN + virtualization (key scenario) ----------
   Honest boundary: a browser cannot cross VLANs or log into hypervisors.
   Coverage comes from a collector in each VLAN, an authorised trunk/
   central host, firewall/hypervisor read-only exports, or declaration.
   Everything here is read-only import/declaration; credentials stay
   inside the institution and are never stored in state or exports. */
var HYPERVISORS=['Hyper-V','VMware ESXi','Proxmox VE','XCP-ng','KVM','cloud','other'];
function assetCovered(a){
  return !!(a&&a.checks&&Object.keys(a.checks).some(function(k){
    return a.checks[k]!==null&&a.checks[k]!==undefined;}));
}
function vlanReview(state){
  var assets=(state&&state.assets)||[];
  var declared={};
  ((state&&state.vlans)||[]).forEach(function(v){
    var id=String(v.id==null?'':v.id); if(id) declared[id]=v;});
  var ids={};
  Object.keys(declared).forEach(function(id){ids[id]=true;});
  assets.forEach(function(a){ if(a.vlanId) ids[String(a.vlanId)]=true; });
  var rows=Object.keys(ids).sort(function(x,y){return Number(x)-Number(y)||String(x).localeCompare(String(y));})
    .map(function(id){
      var list=assets.filter(function(a){return String(a.vlanId||'')===id;});
      var cov=list.filter(assetCovered);
      var scores=list.map(function(a){return assetScore(a,(state&&state.vulns)||[]);});
      var d=declared[id]||{};
      var hasCollector=d.collector===true||list.some(function(a){return a.source==='collector';});
      return {id:id,name:d.name||(list[0]&&list[0].vlanName)||'',
        subnet:d.subnet||(list[0]&&list[0].subnet)||'',purpose:d.purpose||'',
        assetCount:list.length,covered:cov.length,
        coveragePct:list.length?Math.round(cov.length/list.length*100):null,
        score:scores.length?Math.round(scores.reduce(function(x,y){return x+y;},0)/scores.length):null,
        health:!list.length?'yellow':(scores.some(function(x){return x<65;})?'red':
          (scores.some(function(x){return x<85;})?'yellow':'green')),
        hasCollector:hasCollector,declared:!!declared[id],
        uncovered:!hasCollector,
        howToJoin:hasCollector?'':'collector_per_vlan_or_trunk_or_firewall_declaration',
        assetIds:list.map(function(a){return a.id;})};
    });
  var rules=((state&&state.vlanRules)||[]).map(function(r){
    return {fromVlan:String(r.fromVlan||''),toVlan:String(r.toVlan||''),
      action:r.action||'allow',declared:r.declared===true,note:r.note||'',
      issue:(r.action!=='deny'&&r.declared!==true)?'undeclared_cross_vlan':''};});
  var purposes=rows.map(function(r){return (r.purpose+' '+r.name).toLowerCase();});
  function hasPurpose(words){return purposes.some(function(x){
    return words.some(function(w){return x.indexOf(w)>=0;});});}
  var checklist=[
    {id:'guest_isolated',ok:hasPurpose(['guest','訪客','学生','學生'])},
    {id:'iot_isolated',ok:hasPurpose(['iot','打印','printer'])},
    {id:'server_isolated',ok:hasPurpose(['server','伺服'])},
    {id:'staff_isolated',ok:hasPurpose(['staff','職員','员工','員工'])},
    {id:'rules_declared',ok:rules.every(function(r){return !r.issue;})}];
  return {rows:rows,total:rows.length,
    uncovered:rows.filter(function(r){return r.uncovered;}),
    unassigned:assets.filter(function(a){return !a.vlanId;}).map(function(a){return a.name;}),
    rules:rules,undeclaredRules:rules.filter(function(r){return r.issue;}),
    checklist:checklist,browserCanCrossVlan:false,
    scanMethods:['collector_per_vlan','central_trunk_authorised','firewall_readonly_declaration','hypervisor_export']};
}
function daysBetween(from,to){
  if(!from||!to) return null;
  var n=Math.round((Date.parse(to)-Date.parse(from))/864e5);
  return isNaN(n)?null:n;
}
function virtualizationReview(state,today){
  today=today||new Date().toISOString().slice(0,10);
  var assets=(state&&state.assets)||[];
  var byId={}; assets.forEach(function(a){byId[a.id]=a;});
  var hosts=assets.filter(function(a){return a.type==='host';});
  var vms=assets.filter(function(a){return a.type==='vm'||a.type==='vdi';});
  var containers=assets.filter(function(a){return a.type==='container';});
  function vmRow(a){
    var snap=a.snapshotAgeDays!=null?Number(a.snapshotAgeDays):
      (a.snapshotDate?daysBetween(a.snapshotDate,today):null);
    var lastUsedDays=a.lastUsed?daysBetween(a.lastUsed,today):
      (a.lastSeen?daysBetween(a.lastSeen,today):null);
    var flags=[];
    if(!a.owner) flags.push('unclaimed');
    if(a.powerState==='off'&&(lastUsedDays==null||lastUsedDays>90)) flags.push('long_off');
    if(a.testVm||/test|測試|测试/i.test(a.name||'')) flags.push('test_vm');
    if(snap!=null&&snap>30) flags.push('snapshot_old');
    if(a.backupScheduled===false) flags.push('no_scheduled_backup');
    if(a.hostId&&!byId[a.hostId]) flags.push('host_missing');
    return {id:a.id,name:a.name,type:a.type,hostId:a.hostId||'',
      hostName:byId[a.hostId]?byId[a.hostId].name:'',roomId:a.roomId||'',
      vlanId:a.vlanId||'',vlanName:a.vlanName||'',vswitch:a.vswitch||'',
      portGroup:a.portGroup||'',powerState:a.powerState||'',owner:a.owner||'',
      critical:!!a.critical,snapshotAgeDays:snap,backupScheduled:a.backupScheduled,
      lastBackup:a.lastBackup||'',flags:flags};
  }
  var vmRows=vms.map(vmRow);
  var hostRows=hosts.map(function(h){
    var mine=vmRows.filter(function(v){return v.hostId===h.id;});
    var crit=mine.filter(function(v){return v.critical;});
    var supportDays=h.supportUntil?daysBetween(today,h.supportUntil):null;
    var flags=[];
    if(h.checks&&h.checks.updates&&h.checks.updates!=='ok') flags.push('hypervisor_patch_pending');
    if(supportDays!=null&&supportDays<0) flags.push('host_eol');
    else if(supportDays!=null&&supportDays<=180) flags.push('host_support_ending');
    if(h.managementExposed===true) flags.push('management_exposed');
    if(crit.length>=2||(crit.length>=1&&hosts.length===1)) flags.push('single_host_critical');
    return {id:h.id,name:h.name,hypervisor:h.hypervisor||h.os||'',
      hypervisorVersion:h.hypervisorVersion||h.version||'',supportUntil:h.supportUntil||'',
      supportDays:supportDays,roomId:h.roomId||'',vlanId:h.vlanId||'',
      vmCount:mine.length,criticalVmCount:crit.length,
      managementExposed:h.managementExposed,flags:flags,
      patchFlow:'safe_update_flow_never_auto_install',
      vmIds:mine.map(function(v){return v.id;})};
  });
  var containerRows=containers.map(function(a){
    var flags=[];
    if(Number(a.imageAgeDays)>180) flags.push('image_old');
    if(!a.owner) flags.push('unclaimed');
    return {id:a.id,name:a.name,image:a.image||'',imageAgeDays:a.imageAgeDays,
      hostId:a.hostId||'',vlanId:a.vlanId||'',owner:a.owner||'',flags:flags};});
  var allFlags=[];
  hostRows.concat(vmRows,containerRows).forEach(function(r){
    (r.flags||[]).forEach(function(f){allFlags.push({assetId:r.id,assetName:r.name,flag:f});});});
  return {hosts:hostRows,vms:vmRows,containers:containerRows,
    hostCount:hostRows.length,vmCount:vmRows.length,
    vdiCount:vms.filter(function(a){return a.type==='vdi';}).length,
    containerCount:containerRows.length,
    unclaimed:vmRows.filter(function(v){return v.flags.indexOf('unclaimed')>=0;}),
    longOff:vmRows.filter(function(v){return v.flags.indexOf('long_off')>=0;}),
    testVms:vmRows.filter(function(v){return v.flags.indexOf('test_vm')>=0;}),
    oldSnapshots:vmRows.filter(function(v){return v.flags.indexOf('snapshot_old')>=0;}),
    noBackup:vmRows.filter(function(v){return v.flags.indexOf('no_scheduled_backup')>=0;}),
    exposedManagement:hostRows.filter(function(h){return h.flags.indexOf('management_exposed')>=0;}),
    singleHostRisk:hostRows.filter(function(h){return h.flags.indexOf('single_host_critical')>=0;}),
    flags:allFlags,snapshotIsNotBackup:true,autoChangeVmSettings:false,
    credentialsStored:false,collectorInsideVmSameAsPhysical:true,
    importTemplates:HYPERVISORS};
}
function parseVirtualizationCSV(text){
  var parsed=parseCSV(text);
  return parsed.assets.map(function(a){a.source=a.source||'import';return a;});
}
function parseVirtualizationJSON(text){
  var data=JSON.parse(text);
  var list=Array.isArray(data)?data:(data.assets||data.vms||data.hosts||data.containers||[]);
  var assets=list.map(function(raw){
    var r=Object.assign({},raw);
    if(!r.type) r.type=r.hypervisor&&!r.hostId?'host':(r.image?'container':'vm');
    r.source=r.source||'import';
    return normalizeAsset(r);}).filter(Boolean);
  return {assets:assets,vlans:(data&&data.vlans)||[],vlanRules:(data&&data.vlanRules)||[]};
}
function virtualizationTemplate(kind){
  var head='id,name,type,os,version,host,room,vlanId,vlanName,subnet,hostId,hypervisor,hypervisorVersion,supportUntil,powerState,owner,critical,testVm,snapshotAgeDays,backupScheduled,lastBackup,managementExposed,vswitch,portGroup,image,imageAgeDays,lastSeen,updates,firewall,antivirus,encryption,backup,mfa,openPorts,eol';
  var rows={
    hyperv:'host-hv1,Hyper-V Host,host,Windows Server,2022,hv1,伺服器房,10,伺服器,10.10.10.0/24,,Hyper-V,2022,,on,IT 部,yes,no,,yes,,no,vSwitch,Server-VLAN10,,,2026-12-19,ok,yes,,yes,yes,yes,443,no\nvm-1,VM File,vm,Windows Server,2022,vm-file,伺服器房,10,伺服器,10.10.10.0/24,host-hv1,Hyper-V,,,on,IT 部,yes,no,7,yes,2026-12-18,no,vSwitch,Server-VLAN10,,,2026-12-19,ok,yes,yes,yes,yes,,445,no',
    vmware:'host-esxi1,ESXi Host,host,VMware ESXi,8.0,esxi1,伺服器房,10,伺服器,10.10.10.0/24,,VMware ESXi,8.0,,on,IT 部,yes,no,,yes,,no,vSwitch0,Server-VLAN10,,,2026-12-19,ok,yes,,yes,yes,yes,443,no\nvm-1,VM File,vm,Windows Server,2022,vm-file,伺服器房,10,伺服器,10.10.10.0/24,host-esxi1,VMware ESXi,,,on,IT 部,yes,no,7,yes,2026-12-18,no,vSwitch0,Server-VLAN10,,,2026-12-19,ok,yes,yes,yes,yes,,445,no',
    proxmox:'host-pve1,Proxmox Host,host,Proxmox VE,8,pve1,伺服器房,10,伺服器,10.10.10.0/24,,Proxmox VE,8,,on,IT 部,yes,no,,yes,,no,vmbr0,Server-VLAN10,,,2026-12-19,ok,yes,,yes,yes,yes,8006,no\nvm-1,VM App,vm,Ubuntu,24.04,vm-app,伺服器房,10,伺服器,10.10.10.0/24,host-pve1,Proxmox VE,,,on,IT 部,yes,no,7,yes,2026-12-18,no,vmbr0,Server-VLAN10,,,2026-12-19,ok,yes,no,yes,yes,,443,no',
    xcpng:'host-xcp1,XCP-ng Host,host,XCP-ng,8.3,xcp1,伺服器房,10,伺服器,10.10.10.0/24,,XCP-ng,8.3,,on,IT 部,yes,no,,yes,,no,xenbr0,Server-VLAN10,,,2026-12-19,ok,yes,,yes,yes,yes,443,no',
    container:'ctr-1,Container Web,container,Docker,24,docker1,伺服器房,10,伺服器,10.10.10.0/24,vm-1,,,,on,IT 部,no,no,,no,,no,,,,nginx:stable,30,2026-12-19,ok,yes,,yes,no,,8080,no'
  };
  return head+'\n'+(rows[kind]||rows.vmware)+'\n';
}
function vlanTemplate(){
  return 'id,name,subnet,purpose,collector\n10,伺服器,10.10.10.0/24,server,yes\n20,職員,10.10.20.0/24,staff,yes\n30,訪客/學生,10.10.30.0/24,guest,no\n40,IoT/打印,10.10.40.0/24,iot,yes\n';
}
function parseVlanCSV(text){
  var lines=String(text||'').split(/\r?\n/).filter(function(l){return l.trim();});
  if(lines.length<2) return [];
  var head=splitCsvLine(lines[0]).map(function(h){return h.toLowerCase();});
  return lines.slice(1).map(function(line){
    var cells=splitCsvLine(line),row={};
    head.forEach(function(h,j){row[h]=cells[j]||'';});
    return {id:String(row.id||row.vlanid||row.vlan||''),name:row.name||row.vlanname||'',
      subnet:row.subnet||'',purpose:row.purpose||'',
      collector:/^(yes|true|1|是)$/i.test(row.collector||'')};
  }).filter(function(v){return v.id;});
}


/* ---------- v1.5.0 transparent security scoring ----------
   Composite 0-100 + nine category scores. Method and weights are public,
   deductions are listed item by item, and low data coverage lowers the
   confidence label (not hidden inside the score). This is a local
   management aid only: not certification and not a guarantee of safety. */
var SCORE_CATEGORIES=['system_software','network_vlan','wifi','cloud',
  'accounts_mfa','backup_recovery','virtualization','exposure','training_compliance'];
var SCORE_WEIGHT_TEMPLATES={
  company:{system_software:20,network_vlan:15,wifi:8,cloud:10,accounts_mfa:12,
    backup_recovery:15,virtualization:8,exposure:7,training_compliance:5},
  school:{system_software:18,network_vlan:15,wifi:12,cloud:8,accounts_mfa:10,
    backup_recovery:14,virtualization:8,exposure:7,training_compliance:8},
  carehome:{system_software:18,network_vlan:14,wifi:8,cloud:8,accounts_mfa:12,
    backup_recovery:18,virtualization:8,exposure:7,training_compliance:7},
  ngo:{system_software:18,network_vlan:13,wifi:8,cloud:10,accounts_mfa:12,
    backup_recovery:16,virtualization:7,exposure:8,training_compliance:8},
  church:{system_software:18,network_vlan:12,wifi:10,cloud:8,accounts_mfa:12,
    backup_recovery:16,virtualization:6,exposure:8,training_compliance:10}};
function scoreGrade(score){
  if(score==null||isNaN(score)) return 'unknown';
  if(score>=90) return 'excellent';
  if(score>=75) return 'good';
  if(score>=60) return 'fair';
  if(score>=40) return 'improve';
  return 'high_risk';
}
function normalizeScoreWeights(state){
  var org=(state&&state.orgType)||'company';
  var base=clone(SCORE_WEIGHT_TEMPLATES[org]||SCORE_WEIGHT_TEMPLATES.company);
  var custom=(state&&state.scoreWeights)||{};
  SCORE_CATEGORIES.forEach(function(k){
    if(custom[k]!=null&&isFinite(Number(custom[k])))
      base[k]=Math.max(0,Math.min(60,Number(custom[k])));});
  var total=SCORE_CATEGORIES.reduce(function(n,k){return n+base[k];},0);
  if(total<=0){base=clone(SCORE_WEIGHT_TEMPLATES.company);total=100;}
  SCORE_CATEGORIES.forEach(function(k){base[k]=Math.round(base[k]/total*1000)/10;});
  return {weights:base,template:org,custom:Object.keys(custom).length>0};
}
function securityScore(state,opts){
  state=state||{}; opts=opts||{};
  var assets=state.assets||[], vulns=state.vulns||[];
  var weightInfo=normalizeScoreWeights(state), weights=weightInfo.weights;
  function ded(list,code,points,count,action){
    if(points>0) list.push({code:code,points:Math.round(points*10)/10,
      count:count||1,action:action||code});
  }
  function finish(id,deductions,completeness,hasData){
    var total=deductions.reduce(function(n,d){return n+d.points;},0);
    var score=hasData?clamp(Math.round(100-total),0,100):null;
    return {id:id,score:score,grade:scoreGrade(score),weight:weights[id],
      deductions:deductions.sort(function(a,b){return b.points-a.points;}),
      completeness:Math.round(clamp(completeness==null?0:completeness,0,100)),
      hasData:!!hasData};
  }
  function countCode(code){
    return allFindings(state).filter(function(f){return f.code===code;}).length;
  }
  var cats={};
  /* System & software */
  (function(){
    var d=[], kev=vulns.filter(function(v){return v.kev;}).length;
    var crit=vulns.filter(function(v){return vulnSeverity(v)==='critical'&&!v.kev;}).length;
    ded(d,'kev',Math.min(36,kev*12),kev,'kev');
    ded(d,'critical_vuln',Math.min(24,crit*8),crit,'critical_vuln');
    ded(d,'eol_os',Math.min(20,countCode('eol_os')*10),countCode('eol_os'),'eol');
    ded(d,'updates_overdue',Math.min(18,countCode('updates_overdue')*6),
      countCode('updates_overdue'),'updates_overdue');
    ded(d,'updates_pending',Math.min(8,countCode('updates_pending')*2),
      countCode('updates_pending'),'updates_pending');
    ded(d,'no_antivirus',Math.min(10,countCode('no_antivirus')*5),
      countCode('no_antivirus'),'endpoint_protection');
    ded(d,'no_encryption',Math.min(10,countCode('no_encryption')*5),
      countCode('no_encryption'),'encryption');
    var avg=assets.length?assets.reduce(function(n,a){return n+assetScore(a,vulns);},0)/assets.length:null;
    if(avg!=null&&avg<90) ded(d,'asset_average',Math.min(25,(90-avg)*0.5),assets.length,'asset_average');
    cats.system_software=finish('system_software',d,
      coverageReview(state).pct||0,assets.length>0||vulns.length>0);
  })();
  /* Network & VLAN */
  (function(){
    var d=[], vr=vlanReview(state);
    ded(d,'uncovered_vlan',Math.min(36,vr.uncovered.length*12),vr.uncovered.length,'uncovered_vlan');
    ded(d,'undeclared_cross_vlan',Math.min(20,vr.undeclaredRules.length*10),
      vr.undeclaredRules.length,'undeclared_rule');
    if(assets.length&&!vr.rows.length) ded(d,'no_vlan_declared',15,1,'declare_vlan');
    if(assets.length&&vr.unassigned.length)
      ded(d,'vlan_unassigned',Math.min(20,vr.unassigned.length/assets.length*20),
        vr.unassigned.length,'assign_vlan');
    var risky=allFindings(state).filter(function(f){
      return String(f.code).indexOf('risky_port_')===0;}).length;
    ded(d,'risky_port',Math.min(20,risky*4),risky,'risky_port');
    ded(d,'firewall_off',Math.min(15,countCode('firewall_off')*5),
      countCode('firewall_off'),'firewall');
    cats.network_vlan=finish('network_vlan',d,
      assets.length?100-(vr.unassigned.length/assets.length*60)-(vr.uncovered.length*8):0,
      assets.length>0);
  })();
  /* WiFi */
  (function(){
    var d=[], findings=wifiFindings(state), aps=wifiAps(state);
    var points={critical:20,high:12,medium:6,low:2};
    var byCode={};
    findings.forEach(function(f){byCode[f.code]=(byCode[f.code]||0)+(points[f.severity]||2);});
    Object.keys(byCode).forEach(function(code){
      ded(d,code,Math.min(30,byCode[code]),findings.filter(function(f){return f.code===code;}).length,'wifi');});
    cats.wifi=finish('wifi',d,aps.length?85:0,aps.length>0);
  })();
  /* Cloud */
  (function(){
    var d=[], snaps=state.cloudSnapshots||[];
    var cloudAssets=assets.filter(function(a){return a.type==='cloud'||a.type==='web';});
    snaps.forEach(function(snap){
      cloudSnapshotFindings(snap).forEach(function(f){
        ded(d,f.code,f.severity==='critical'?25:f.severity==='high'?15:8,1,'cloud');});});
    ded(d,'cloud_no_mfa',Math.min(20,cloudAssets.filter(function(a){
      return a.checks&&a.checks.mfa===false;}).length*10),cloudAssets.length,'mfa');
    cats.cloud=finish('cloud',d,(snaps.length||cloudAssets.length)?75:0,
      snaps.length>0||cloudAssets.length>0);
  })();
  /* Accounts & MFA */
  (function(){
    var d=[], acct=accountReview(state);
    if(acct.mfaCoverage!=null&&acct.mfaCoverage<100)
      ded(d,'mfa_missing',(100-acct.mfaCoverage)*0.45,acct.noMfa.length,'mfa');
    ded(d,'shared_account',Math.min(20,acct.shared.length*10),acct.shared.length,'shared_account');
    ded(d,'leaver_account',Math.min(30,acct.leftToClean.length*15),
      acct.leftToClean.length,'leaver_account');
    var cloudNoMfa=assets.filter(function(a){
      return (a.type==='cloud'||a.type==='web')&&a.checks&&a.checks.mfa===false;}).length;
    if(!acct.total&&cloudNoMfa) ded(d,'mfa_missing',20,cloudNoMfa,'mfa');
    cats.accounts_mfa=finish('accounts_mfa',d,acct.total?90:(cloudNoMfa?45:0),
      acct.total>0||cloudNoMfa>0);
  })();
  /* Scheduled backup & recovery */
  (function(){
    var d=[], sched=backupScheduleReview(state), review=backupReview(state);
    if(assets.length&&!sched.scheduled) ded(d,'backup_not_set',35,1,'backup_not_set');
    ded(d,'backup_overdue',Math.min(40,sched.overdueCount*20),sched.overdueCount,'backup_overdue');
    review.checks.forEach(function(c){ if(!c.ok) ded(d,'backup_'+c.id,6,1,'backup_321'); });
    var noBackup=assets.filter(function(a){return a.checks&&a.checks.backup===false;}).length;
    if(assets.length&&noBackup)
      ded(d,'assets_no_backup',Math.min(20,noBackup/assets.length*20),noBackup,'backup_coverage');
    cats.backup_recovery=finish('backup_recovery',d,
      sched.scheduled?85:(assets.length?35:0),assets.length>0||sched.scheduled>0);
  })();
  /* Virtualization */
  (function(){
    var d=[], virt=virtualizationReview(state);
    var flagPoints={management_exposed:25,host_eol:30,host_support_ending:12,
      hypervisor_patch_pending:10,single_host_critical:15,no_scheduled_backup:10,
      snapshot_old:5,unclaimed:4,long_off:4,test_vm:3,image_old:6,host_missing:8};
    var byFlag={};
    virt.flags.forEach(function(x){byFlag[x.flag]=(byFlag[x.flag]||0)+1;});
    Object.keys(byFlag).forEach(function(flag){
      ded(d,'virt_'+flag,Math.min(30,(flagPoints[flag]||4)*byFlag[flag]),byFlag[flag],
        flag==='management_exposed'?'virt_management':
        flag==='no_scheduled_backup'?'vm_backup':
        flag==='snapshot_old'?'snapshot':'virtualization');});
    cats.virtualization=finish('virtualization',d,
      (virt.hostCount||virt.vmCount||virt.containerCount)?85:0,
      virt.hostCount>0||virt.vmCount>0||virt.containerCount>0);
  })();
  /* Website / external exposure */
  (function(){
    var d=[], expo=exposureReview(state);
    var issuePoints={ssl_expired:30,ssl_expiring:15,ssl_unknown:8,spf_missing:8,
      dkim_missing:8,dmarc_missing:8,undeclared_ports:15};
    var byIssue={};
    expo.rows.forEach(function(r){r.issues.forEach(function(i){byIssue[i]=(byIssue[i]||0)+1;});});
    Object.keys(byIssue).forEach(function(i){
      ded(d,i,Math.min(35,(issuePoints[i]||8)*byIssue[i]),byIssue[i],'exposure');});
    cats.exposure=finish('exposure',d,expo.rows.length?80:0,expo.rows.length>0);
  })();
  /* Training & compliance */
  (function(){
    var d=[], comp=complianceReview(state);
    var failed=comp.items.filter(function(i){return i.ok===false;}).length;
    var unknown=comp.items.filter(function(i){return i.ok==null;}).length;
    ded(d,'compliance_failed',Math.min(48,failed*12),failed,'compliance');
    ded(d,'compliance_unknown',Math.min(25,unknown*5),unknown,'compliance');
    var done=Object.keys(state.tutorialDone||{}).filter(function(k){
      return state.tutorialDone[k];}).length;
    if(done<3) ded(d,'training_incomplete',(3-done)*5,3-done,'training');
    cats.training_compliance=finish('training_compliance',d,
      comp.items.length?Math.round((comp.items.length-unknown)/comp.items.length*100):0,true);
  })();
  var available=SCORE_CATEGORIES.filter(function(k){return cats[k].score!=null;});
  var availableWeight=available.reduce(function(n,k){return n+weights[k];},0);
  var composite=availableWeight?Math.round(available.reduce(function(n,k){
    return n+cats[k].score*weights[k];},0)/availableWeight):null;
  var coverage=coverageReview(state);
  var completeness=available.length?available.reduce(function(n,k){
    return n+cats[k].completeness;},0)/available.length:0;
  var categoryCoverage=available.length/SCORE_CATEGORIES.length*100;
  var confidenceScore=Math.round(clamp(
    (coverage.pct==null?0:coverage.pct)*0.45+completeness*0.35+categoryCoverage*0.20,0,100));
  var confidenceLevel=confidenceScore>=80?'high':(confidenceScore>=55?'medium':'low');
  var sortedCats=available.map(function(k){return cats[k];})
    .sort(function(a,b){return a.score-b.score;});
  var weakest=sortedCats.slice(0,3);
  /* Improvement preview: estimated composite gain if a deduction is fixed. */
  var improvements=[];
  available.forEach(function(k){
    cats[k].deductions.forEach(function(d){
      var effective=Math.min(d.points,100-cats[k].score);
      var gain=availableWeight?effective*weights[k]/availableWeight:0;
      if(gain>0.05) improvements.push({category:k,code:d.code,action:d.action,
        count:d.count,categoryPoints:Math.round(effective*10)/10,
        estimatedGain:Math.round(gain*10)/10,
        projectedScore:composite==null?null:Math.min(100,Math.round((composite+gain)*10)/10)});
    });
  });
  improvements.sort(function(a,b){return b.estimatedGain-a.estimatedGain;});
  /* Trend from recorded history (current score is not written back). */
  var points=((state.scanHistory&&state.scanHistory.length)?state.scanHistory:(state.history||[]))
    .filter(function(h){return h&&h.score!=null;})
    .map(function(h){return {date:h.date,score:h.score};});
  var last=points.length?points[points.length-1]:null;
  var previous=points.length>1?points[points.length-2]:null;
  var monthAgo=null;
  if(points.length){
    var target=Date.parse(points[points.length-1].date)-30*864e5;
    points.forEach(function(pt){
      if(Date.parse(pt.date)<=target) monthAgo=pt;});
  }
  var trend={points:points,current:composite,last:last,previous:previous,monthAgo:monthAgo,
    deltaLast:(composite!=null&&previous)?composite-previous.score:null,
    deltaMonth:(composite!=null&&monthAgo)?composite-monthAgo.score:null};
  /* Per-room / VLAN / host / device scores. */
  var rooms=roomSummary(state).map(function(r){
    return {id:r.room.id,name:r.room.name,site:r.room.site||'',floor:r.room.floor||'',
      score:r.score,grade:scoreGrade(r.score),assetCount:r.assetCount,
      critical:r.counts.critical,worstAsset:r.worstAsset?r.worstAsset.name:''};});
  var vlans=vlanReview(state).rows.map(function(r){
    return {id:r.id,name:r.name,score:r.score,grade:scoreGrade(r.score),
      coveragePct:r.coveragePct,assetCount:r.assetCount,uncovered:r.uncovered};});
  var virt=virtualizationReview(state);
  var hosts=virt.hosts.map(function(h){
    var asset=assets.filter(function(a){return a.id===h.id;})[0];
    var base=asset?assetScore(asset,vulns):100;
    var penalty=h.flags.reduce(function(n,f){
      return n+({management_exposed:20,host_eol:25,host_support_ending:10,
        hypervisor_patch_pending:8,single_host_critical:12}[f]||4);},0);
    var score=clamp(Math.round(base-penalty),0,100);
    return {id:h.id,name:h.name,score:score,grade:scoreGrade(score),
      vmCount:h.vmCount,criticalVmCount:h.criticalVmCount,flags:h.flags};});
  var devices=assets.map(function(a){
    var score=Math.round(assetScore(a,vulns));
    return {id:a.id,name:a.name,type:a.type,score:score,grade:scoreGrade(score),
      roomId:assetRoomId(state,a),vlanId:a.vlanId||'',hostId:a.hostId||''};})
    .sort(function(a,b){return a.score-b.score;});
  return {score:composite,grade:scoreGrade(composite),
    interpretationKey:'score_interp_'+scoreGrade(composite),
    weakest:weakest,categories:cats,categoryOrder:SCORE_CATEGORIES.slice(),
    weights:weights,weightTemplate:weightInfo.template,weightsCustom:weightInfo.custom,
    availableWeight:Math.round(availableWeight*10)/10,
    confidence:{score:confidenceScore,level:confidenceLevel,
      coveragePct:coverage.pct,completeness:Math.round(completeness),
      categoryCoverage:Math.round(categoryCoverage),
      incomplete:confidenceScore<80,
      noteKey:confidenceScore<80?'score_confidence_incomplete':'score_confidence_ok'},
    trend:trend,improvements:improvements.slice(0,8),
    rooms:rooms,vlans:vlans,hosts:hosts,devices:devices,
    method:{version:'1.5.0',categories:SCORE_CATEGORIES.slice(),
      heavyDeductions:['kev','critical_vuln','backup_overdue','mfa_missing',
        'virt_management_exposed','uncovered_vlan'],
      certification:false,guarantee:false,noteKey:'score_method_note'}};
}


/* ---------- v1.5.0 scheduled detection ----------
   Central server creates jobs on schedule and collectors/clients claim
   them; standalone PWA can only remind when opened (browser closed means
   no background scan — stated honestly in UI/docs). */
var SCAN_SCOPES=['all','room','vlan','virtualization','cloud'];
function defaultScheduledScan(){
  return {scope:'all',scopeId:'',graceMinutes:60,lastRun:null,lastSuccess:null,
    lastResult:'',records:[]};
}
function ensureScheduledScan(state){
  if(!state.scheduledScan||typeof state.scheduledScan!=='object')
    state.scheduledScan=defaultScheduledScan();
  var ss=state.scheduledScan;
  if(SCAN_SCOPES.indexOf(ss.scope)<0) ss.scope='all';
  ss.scopeId=ss.scopeId||''; ss.graceMinutes=Math.max(5,Math.min(1440,Number(ss.graceMinutes)||60));
  ss.records=Array.isArray(ss.records)?ss.records:[];
  return ss;
}
function previousRun(task,now,taskId){
  if(!task||task.enabled===false||task.freq==='manual') return null;
  var base=now?new Date(now):new Date();
  var parts=String(task.time||'16:30').split(':');
  var hh=Number(parts[0])||0, mm=Number(parts[1])||0;
  var cand=new Date(base); cand.setSeconds(0,0);
  if(task.freq==='hourly'){
    cand.setMinutes(mm);
    if(cand>base) cand.setHours(cand.getHours()-1);
  }else if(task.freq==='daily'){
    cand.setHours(hh,mm,0,0);
    if(cand>base) cand.setDate(cand.getDate()-1);
  }else if(task.freq==='weekly'){
    cand.setHours(hh,mm,0,0);
    var diff=(cand.getDay()-(Number(task.weekday)||1)+7)%7;
    cand.setDate(cand.getDate()-diff);
    if(cand>base) cand.setDate(cand.getDate()-7);
  }else if(task.freq==='monthly'){
    cand.setDate(1); cand.setHours(hh,mm,0,0);
    if(cand>base) cand.setMonth(cand.getMonth()-1);
  }else return null;
  cand.setMinutes(cand.getMinutes()+jitterOffsetMinutes(taskId||'scan',task.jitterMinutes||task.jitter||0,base));
  if(cand>base){
    /* jitter pushed it into future: step back one period */
    if(task.freq==='hourly') cand.setHours(cand.getHours()-1);
    else if(task.freq==='daily') cand.setDate(cand.getDate()-1);
    else if(task.freq==='weekly') cand.setDate(cand.getDate()-7);
    else if(task.freq==='monthly') cand.setMonth(cand.getMonth()-1);
  }
  return cand.toISOString();
}
function scheduledScanReview(state,now){
  var ss=ensureScheduledScan(state);
  var settings=clampScheduleSettings(state.scheduleSettings||defaultScheduleSettings(state.orgType));
  var task=settings.tasks.scan, rate=settings.rate;
  var at=now?new Date(now):new Date();
  var prev=previousRun(task,at,'scan');
  var next=nextRun(task,at,'scan');
  var lastSuccess=ss.lastSuccess?Date.parse(ss.lastSuccess):null;
  var prevMs=prev?Date.parse(prev):null;
  var status='ok';
  if(task.enabled===false||task.freq==='manual') status='manual';
  else if(prevMs&&(!lastSuccess||lastSuccess<prevMs)){
    status=(at.getTime()-prevMs>ss.graceMinutes*60000)?'missed':'due';
  }
  var records=ss.records.slice(-20).reverse();
  var trend=records.filter(function(r){return r.score!=null;}).reverse()
    .map(function(r){return {date:r.finishedAt||r.startedAt,score:r.score};});
  return {scope:ss.scope,scopeId:ss.scopeId,task:task,rate:rate,
    nextRun:next,previousRun:prev,lastRun:ss.lastRun,lastSuccess:ss.lastSuccess,
    lastResult:ss.lastResult,status:status,missed:status==='missed',due:status==='due',
    graceMinutes:ss.graceMinutes,records:records,trend:trend,
    centralUnattended:true,standaloneBackground:false,
    retry:{intervalMinutes:rate.retryIntervalMin,max:rate.retryMax},
    intensity:rate.scanIntensity};
}
function scopedAssets(state,scope,scopeId){
  var assets=state.assets||[];
  if(scope==='room') return assets.filter(function(a){return assetRoomId(state,a)===scopeId;});
  if(scope==='vlan') return assets.filter(function(a){return String(a.vlanId||'')===String(scopeId||'');});
  if(scope==='virtualization') return assets.filter(function(a){
    return ['host','vm','container','vdi'].indexOf(a.type)>=0;});
  if(scope==='cloud') return assets.filter(function(a){
    return a.type==='cloud'||a.type==='web';});
  return assets.slice();
}
function runScheduledScan(state,opts){
  opts=opts||{};
  var ss=ensureScheduledScan(state);
  var scope=opts.scope||ss.scope, scopeId=opts.scopeId!=null?opts.scopeId:ss.scopeId;
  var at=opts.now?new Date(opts.now):new Date();
  var assets=scopedAssets(state,scope,scopeId);
  var ids={}; assets.forEach(function(a){ids[a.id]=true;});
  var findings=allFindings(state).filter(function(f){
    return scope==='all'||ids[f.assetId]||(scope==='cloud'&&!f.assetId);});
  var counts={critical:0,high:0,medium:0,low:0};
  findings.forEach(function(f){counts[f.severity]++;});
  var scoring=securityScore(state);
  var scopedScore=assets.length?Math.round(assets.reduce(function(n,a){
    return n+assetScore(a,state.vulns||[]);},0)/assets.length):null;
  var record={id:'scan-'+at.getTime(),startedAt:at.toISOString(),
    finishedAt:at.toISOString(),scope:scope,scopeId:scopeId||'',
    trigger:opts.trigger||'manual',status:'success',assetCount:assets.length,
    findings:findings.length,counts:counts,score:scoring.score,
    scopedScore:scopedScore,grade:scoring.grade,
    confidence:scoring.confidence.level};
  ss.records.push(record); ss.records=ss.records.slice(-100);
  ss.lastRun=record.finishedAt; ss.lastSuccess=record.finishedAt;
  ss.lastResult='success'; ss.scope=scope; ss.scopeId=scopeId||'';
  state.scanHistory=state.scanHistory||[];
  state.scanHistory.push({date:record.finishedAt.slice(0,10),score:scoring.score,
    counts:counts,signatures:findings.map(findingSignature)});
  state.scanHistory=state.scanHistory.slice(-60);
  if(state.scheduleSettings&&state.scheduleSettings.tasks&&state.scheduleSettings.tasks.scan){
    state.scheduleSettings.tasks.scan.lastRun=record.finishedAt;
    state.scheduleSettings.tasks.scan.lastResult='success';
  }
  return {record:record,scoring:scoring,todos:unifiedTodos(state).slice(0,10),
    weekly:weeklySummary(state),findings:findings.slice(0,20)};
}
function scanNoticeTemplate(state,opts){
  opts=opts||{};
  var review=scheduledScanReview(state,opts.now);
  return {kind:'scheduled_scan_notice',scope:review.scope,scopeId:review.scopeId,
    nextRun:review.nextRun,intensity:review.intensity,autoSend:false,
    requiresUserConfirm:true,
    lines:['scan_notice_line1','scan_notice_line2','scan_notice_line3']};
}

/* ---------- v1.5.0 smart pop-up reminders ----------
   Important items only, merged by category, de-duplicated, quiet hours,
   snooze, daily cap, low-stimulus bell-only. Never advertising. */
var POPUP_CATEGORIES=['kev','score_drop','missed','overdue','new_device','expiry','restart'];
var QUIET_TEMPLATES={
  none:{start:'',end:'',weekday:null},
  school_class:{start:'08:00',end:'16:00',weekday:null},
  carehome_medication:{start:'07:00',end:'09:00',weekday:null},
  carehome_handover:{start:'20:30',end:'21:30',weekday:null},
  church_worship:{start:'09:00',end:'12:30',weekday:0},
  ngo_activity:{start:'10:00',end:'17:00',weekday:null},
  night:{start:'22:00',end:'07:00',weekday:null}};
function defaultPopupSettings(orgType){
  var template=orgType==='school'?'school_class':
    orgType==='carehome'?'carehome_medication':
    orgType==='church'?'church_worship':
    orgType==='ngo'?'ngo_activity':'night';
  var q=QUIET_TEMPLATES[template];
  return {enabled:true,categories:{kev:true,score_drop:true,missed:true,
      overdue:true,new_device:true,expiry:true,restart:true},
    quietTemplate:template,quietStart:q.start,quietEnd:q.end,
    snoozeMinutes:240,dailyCap:3,lowStimulusOnlyBell:false};
}
function ensurePopup(state){
  if(!state.popupSettings) state.popupSettings=defaultPopupSettings(state.orgType);
  var ps=state.popupSettings;
  ps.categories=ps.categories||{};
  POPUP_CATEGORIES.forEach(function(k){if(ps.categories[k]==null)ps.categories[k]=true;});
  ps.snoozeMinutes=Math.max(15,Math.min(10080,Number(ps.snoozeMinutes)||240));
  ps.dailyCap=Math.max(0,Math.min(20,Number(ps.dailyCap==null?3:ps.dailyCap)));
  if(!state.popupState) state.popupState={seen:{},shownDate:'',shownCount:0};
  state.popupState.seen=state.popupState.seen||{};
  return ps;
}
function isQuietTime(state,now){
  var ps=ensurePopup(state);
  var q=QUIET_TEMPLATES[ps.quietTemplate]||QUIET_TEMPLATES.none;
  var start=ps.quietStart||q.start, end=ps.quietEnd||q.end;
  if(!start||!end) return false;
  var at=now?new Date(now):new Date();
  if(q.weekday!=null&&at.getDay()!==q.weekday) return false;
  function mins(v){var p=String(v).split(':');return (Number(p[0])||0)*60+(Number(p[1])||0);}
  var cur=at.getHours()*60+at.getMinutes(), a=mins(start), b=mins(end);
  return a<=b?(cur>=a&&cur<b):(cur>=a||cur<b);
}
function popupCandidates(state,now){
  var out=[];
  function add(category,key,severity,tab,count,detail){
    out.push({category:category,key:key,severity:severity,tab:tab,
      count:count||1,detail:detail||'',titleKey:'popup_'+category+'_title',
      reasonKey:'popup_'+category+'_reason'});
  }
  var kev=(state.vulns||[]).filter(function(v){
    return v.kev&&(v.assetIds||[]).length;});
  if(kev.length) add('kev','kev:'+kev.map(function(v){return v.id;}).sort().join(','),
    'critical','vulns',kev.length,kev[0].id);
  var scoring=securityScore(state);
  if(scoring.trend.deltaLast!=null&&scoring.trend.deltaLast<=-5)
    add('score_drop','score_drop:'+scoring.score,'high','ops',1,
      String(scoring.trend.deltaLast));
  var scan=scheduledScanReview(state,now);
  if(scan.missed) add('missed','scan_missed:'+scan.previousRun,'high','ops',1,scan.previousRun||'');
  var backup=backupScheduleReview(state,now);
  if(backup.overdueCount) add('missed','backup_overdue:'+backup.overdueCount,
    'high','guard',backup.overdueCount,'');
  var sla=slaReview(state);
  if(sla.escalate.length) add('overdue','sla_escalate:'+sla.escalate.length,
    'high','ops',sla.escalate.length,'');
  var fresh=(state.newDevices||[]).filter(function(d){return !d.acknowledged;});
  if(fresh.length) add('new_device','new_device:'+fresh.length,'medium','assets',fresh.length,'');
  var suspicious=wifiFindings(state).filter(function(f){
    return f.code==='wifi_suspect_ap'||f.code==='wifi_unknown_ap';});
  if(suspicious.length) add('new_device','suspicious_ap:'+suspicious.length,
    'high','scan',suspicious.length,'');
  var expo=exposureReview(state);
  var ssl=expo.rows.filter(function(r){
    return r.issues.indexOf('ssl_expired')>=0||r.issues.indexOf('ssl_expiring')>=0;});
  if(ssl.length) add('expiry','ssl_expiry:'+ssl.map(function(r){return r.domain;}).join(','),
    'medium','ops',ssl.length,ssl[0].domain);
  var todayMs=(now?new Date(now):new Date()).getTime();
  var expiring=(state.assets||[]).filter(function(a){
    var d=a.warrantyUntil||a.supportUntil;
    return d&&Date.parse(d)-todayMs<=30*864e5;});
  if(expiring.length) add('expiry','lifecycle_expiry:'+expiring.length,'medium','guard',expiring.length,'');
  var vendors=vendorReview(state);
  var contracts=(vendors.vendors||[]).filter(function(v){
    return v.contractUntil&&Date.parse(v.contractUntil)-todayMs<=30*864e5;});
  if(contracts.length) add('expiry','contract_expiry:'+contracts.length,'medium','guard',contracts.length,'');
  var restart=allFindings(state).filter(function(f){
    var a=(state.assets||[]).filter(function(x){return x.id===f.assetId;})[0];
    return needsReboot(f,a);});
  if(restart.length) add('restart','restart_needed:'+restart.length,'medium','patch',restart.length,'');
  /* merge same category into one pop-up */
  var merged={};
  out.forEach(function(c){
    if(!merged[c.category]) merged[c.category]=clone(c);
    else{
      merged[c.category].count+=c.count;
      merged[c.category].key+='|'+c.key;
      if(SEV_ORDER[c.severity]<SEV_ORDER[merged[c.category].severity]){
        merged[c.category].severity=c.severity;merged[c.category].tab=c.tab;}
    }
  });
  return Object.keys(merged).map(function(k){return merged[k];})
    .sort(function(a,b){return SEV_ORDER[a.severity]-SEV_ORDER[b.severity];});
}
function popupDecision(state,now){
  var ps=ensurePopup(state);
  var at=now?new Date(now):new Date();
  var today=at.toISOString().slice(0,10);
  if(state.popupState.shownDate!==today){
    state.popupState.shownDate=today;state.popupState.shownCount=0;}
  var all=popupCandidates(state,at);
  var bell=all.filter(function(c){return ps.categories[c.category]!==false;});
  var lowStimulus=ps.lowStimulusOnlyBell||(state.settings&&(state.settings.motion||state.settings.focus));
  var quiet=isQuietTime(state,at);
  var eligible=bell.filter(function(c){
    var seen=state.popupState.seen[c.key];
    if(!seen) return true;
    if(seen.handledAt) return false;
    if(seen.snoozedUntil&&Date.parse(seen.snoozedUntil)>at.getTime()) return false;
    return true;
  });
  var suppressed=[];
  if(!ps.enabled) suppressed.push('disabled');
  if(lowStimulus) suppressed.push('low_stimulus_bell_only');
  if(quiet) suppressed.push('quiet_hours');
  if(state.popupState.shownCount>=ps.dailyCap) suppressed.push('daily_cap');
  var show=(!suppressed.length&&eligible.length)?[eligible[0]]:[];
  return {show:show,bell:bell,eligible:eligible,quiet:quiet,
    lowStimulus:!!lowStimulus,shownToday:state.popupState.shownCount,
    dailyCap:ps.dailyCap,suppressed:suppressed,advertising:false};
}
function markPopup(state,key,action,now){
  var ps=ensurePopup(state);
  var at=now?new Date(now):new Date();
  var seen=state.popupState.seen[key]||{};
  if(action==='shown'){
    seen.shownAt=at.toISOString();
    var today=at.toISOString().slice(0,10);
    if(state.popupState.shownDate!==today){
      state.popupState.shownDate=today;state.popupState.shownCount=0;}
    state.popupState.shownCount++;
  }else if(action==='snooze'){
    seen.snoozedUntil=new Date(at.getTime()+ps.snoozeMinutes*60000).toISOString();
  }else if(action==='handled'||action==='dismiss'){
    seen.handledAt=at.toISOString();
  }
  state.popupState.seen[key]=seen;
  return seen;
}

/* ---------- v1.5.0 schedule & rate centre ---------- */
var SCHEDULE_TASKS=['intel','security_info','backup_reminder','scan','weekly_summary'];
var OFFPEAK_TEMPLATES={school:'16:30',carehome:'21:30',ngo:'18:30',church:'22:00',company:'23:00'};
var SOURCE_RATE_LIMITS={
  nvd_no_key:{maxPer30s:5,minIntervalSec:6,note:'NVD no-key official limit'},
  nvd_with_key:{maxPer30s:50,minIntervalSec:1,note:'NVD with-key official limit'},
  kev:{maxPer30s:5,minIntervalSec:6,note:'polite single JSON download'},
  epss:{maxPer30s:5,minIntervalSec:6,note:'API small batches; bulk via daily CSV'},
  hkcert:{maxPer30s:2,minIntervalSec:15,note:'polite RSS polling'}};
function defaultScheduleSettings(orgType){
  var t=OFFPEAK_TEMPLATES[orgType||'company']||'23:00';
  function task(freq,time,weekday){return {freq:freq,time:time,weekday:weekday==null?1:weekday,
    jitterMinutes:15,enabled:true,lastRun:'',lastResult:''};}
  return {preset:'balanced',
    tasks:{intel:task('daily',t),security_info:task('daily','08:00'),
      backup_reminder:task('daily',t),scan:task('weekly',t,1),
      weekly_summary:task('weekly','09:00',1)},
    rate:{downloadKBps:512,concurrency:2,scanIntensity:'gentle',
      retryIntervalMin:30,retryMax:3,sourceIntervalSec:{nvd:6,kev:6,epss:6,hkcert:15}}};
}
function applySchedulePreset(settings,preset,orgType){
  var s=clone(settings||defaultScheduleSettings(orgType));
  s.preset=preset;
  if(preset==='saver'){
    s.rate={downloadKBps:128,concurrency:1,scanIntensity:'gentle',retryIntervalMin:60,retryMax:2,
      sourceIntervalSec:{nvd:10,kev:10,epss:10,hkcert:30}};
    s.tasks.intel.freq='weekly'; s.tasks.security_info.freq='daily';
  } else if(preset==='realtime'){
    s.rate={downloadKBps:2048,concurrency:4,scanIntensity:'standard',retryIntervalMin:10,retryMax:5,
      sourceIntervalSec:{nvd:6,kev:6,epss:6,hkcert:15}};
    s.tasks.intel.freq='hourly'; s.tasks.security_info.freq='hourly';
  } else {
    s.preset='balanced';
    s.rate={downloadKBps:512,concurrency:2,scanIntensity:'gentle',retryIntervalMin:30,retryMax:3,
      sourceIntervalSec:{nvd:6,kev:6,epss:6,hkcert:15}};
    s.tasks.intel.freq='daily'; s.tasks.security_info.freq='daily';
  }
  return clampScheduleSettings(s);
}
/* Never allow faster than official source limits, whatever the user picks. */
function clampScheduleSettings(settings,hasNvdKey){
  var s=clone(settings||defaultScheduleSettings());
  s.rate=s.rate||{}; s.rate.sourceIntervalSec=s.rate.sourceIntervalSec||{};
  s.rate.downloadKBps=Math.max(16,Math.min(10240,s.rate.downloadKBps||512));
  s.rate.concurrency=Math.max(1,Math.min(8,s.rate.concurrency||2));
  if(['gentle','standard','fast'].indexOf(s.rate.scanIntensity)<0) s.rate.scanIntensity='gentle';
  s.rate.retryIntervalMin=Math.max(1,Math.min(1440,s.rate.retryIntervalMin||30));
  s.rate.retryMax=Math.max(0,Math.min(10,s.rate.retryMax==null?3:s.rate.retryMax));
  var mins={nvd:hasNvdKey?SOURCE_RATE_LIMITS.nvd_with_key.minIntervalSec
      :SOURCE_RATE_LIMITS.nvd_no_key.minIntervalSec,
    kev:SOURCE_RATE_LIMITS.kev.minIntervalSec,epss:SOURCE_RATE_LIMITS.epss.minIntervalSec,
    hkcert:SOURCE_RATE_LIMITS.hkcert.minIntervalSec};
  Object.keys(mins).forEach(function(k){
    s.rate.sourceIntervalSec[k]=Math.max(mins[k],s.rate.sourceIntervalSec[k]||mins[k]);});
  s.clampedToOfficialLimits=true;
  return s;
}
function jitterOffsetMinutes(taskId,jitterMinutes,seedDate){
  if(!jitterMinutes) return 0;
  var str=taskId+':'+seedDate,h=0;
  for(var i=0;i<str.length;i++) h=((h<<5)-h+str.charCodeAt(i))>>>0;
  return h%(jitterMinutes*2+1)-jitterMinutes;
}
function nextRun(task,now,taskId){
  if(!task||task.enabled===false||task.freq==='manual') return null;
  var base=now?new Date(now):new Date();
  var parts=String(task.time||'23:00').split(':');
  var hh=parseInt(parts[0],10)||0, mm=parseInt(parts[1],10)||0;
  var d=new Date(base); d.setSeconds(0,0);
  if(task.freq==='hourly'){
    d.setMinutes(mm);
    if(d<=base) d.setHours(d.getHours()+1);
  } else if(task.freq==='daily'){
    d.setHours(hh,mm);
    if(d<=base) d.setDate(d.getDate()+1);
  } else if(task.freq==='weekly'){
    d.setHours(hh,mm);
    var target=task.weekday==null?1:task.weekday;
    var add=(target-d.getDay()+7)%7;
    d.setDate(d.getDate()+add);
    if(d<=base) d.setDate(d.getDate()+7);
  } else if(task.freq==='monthly'){
    d.setHours(hh,mm); d.setDate(1);
    if(d<=base){d.setMonth(d.getMonth()+1);}
  } else return null;
  var off=jitterOffsetMinutes(taskId||'task',task.jitterMinutes||0,d.toISOString().slice(0,10));
  d.setMinutes(d.getMinutes()+off);
  if(d<=base&&task.freq!=='hourly') d.setDate(d.getDate()+1);
  return d.toISOString();
}
function schedulePreview(settings,now){
  var s=clampScheduleSettings(settings||defaultScheduleSettings());
  return SCHEDULE_TASKS.map(function(id){
    var task=s.tasks[id]||{};
    return {id:id,freq:task.freq,time:task.time,weekday:task.weekday,
      jitterMinutes:task.jitterMinutes||0,enabled:task.enabled!==false,
      lastRun:task.lastRun||'',lastResult:task.lastResult||'',
      next:nextRun(task,now,id)};
  });
}
function exportScheduleSettings(settings){
  return stripSecrets({app:'ShieldPostureHK',kind:'schedule-settings',version:VERSION,
    settings:clampScheduleSettings(settings)});
}
function importScheduleSettings(pack,orgType){
  if(!pack||pack.kind!=='schedule-settings'||!pack.settings) throw new Error('not_schedule_pack');
  var base=defaultScheduleSettings(orgType);
  var merged=Object.assign(base,clone(pack.settings));
  merged.tasks=Object.assign(base.tasks,(pack.settings||{}).tasks||{});
  return clampScheduleSettings(merged);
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
    autoLayout: autoLayout, nodeHealth: nodeHealth, ROOM_TEMPLATES: ROOM_TEMPLATES, ORG_TEMPLATES: ORG_TEMPLATES, applyOrgTemplate: applyOrgTemplate, orgRoleKey: orgRoleKey, CLOUD_ROOM: CLOUD_ROOM, UNASSIGNED_ROOM: UNASSIGNED_ROOM, normalizeRoom: normalizeRoom, effectiveRooms: effectiveRooms, roomById: roomById, assetRoomId: assetRoomId, addRoom: addRoom, renameRoom: renameRoom, deleteRoom: deleteRoom, assignAssets: assignAssets, roomSummary: roomSummary, roomCsvRows: roomCsvRows, parseRoomCSV: parseRoomCSV, applyRoomImport: applyRoomImport, filterDiagram: filterDiagram, CLOUD_CHECKS: CLOUD_CHECKS, AI_PROVIDERS: AI_PROVIDERS, guessProvider: guessProvider, wifiAps: wifiAps, wifiFindings: wifiFindings, INTEL_SOURCES: INTEL_SOURCES, parseKEV: parseKEV, parseNVD: parseNVD, intelFreshness: intelFreshness, matchIntel: matchIntel, CLOUD_PROVIDERS: CLOUD_PROVIDERS, cloudSnapshotFindings: cloudSnapshotFindings, updateRecommendations: updateRecommendations, checkUpdateCompatibility: checkUpdateCompatibility, UPDATE_FLOW_STEPS: UPDATE_FLOW_STEPS, updateFlow: updateFlow, aiAdvisor: aiAdvisor, TOUR_STEPS: TOUR_STEPS, TUTORIAL_TASKS: TUTORIAL_TASKS, ROLE_PATHS: ROLE_PATHS, FAQ_ITEMS: FAQ_ITEMS, tutorialPath: tutorialPath, searchFaq: searchFaq, makePracticeState: makePracticeState, practiceIsolationOk: practiceIsolationOk, backupReview: backupReview, accountReview: accountReview, phishingCheck: phishingCheck, assetLifecycle: assetLifecycle, complianceReview: complianceReview, trendReview: trendReview, vendorReview: vendorReview, BACKUP_TIME_TEMPLATES: BACKUP_TIME_TEMPLATES, backupScheduleReview: backupScheduleReview, securityCentre: securityCentre, unifiedTodos: unifiedTodos, incidentTimeline: incidentTimeline, DEVICE_TYPES: DEVICE_TYPES, deviceKind: deviceKind, ensureSync: ensureSync, queueChange: queueChange, flushDecision: flushDecision, markSynced: markSynced, syncStatus: syncStatus, pairingIssue: pairingIssue, pairingRedeem: pairingRedeem, revokeDevice: revokeDevice, activeDevices: activeDevices, relayPackage: relayPackage, relayDiff: relayDiff, relayMerge: relayMerge, encryptRelay: encryptRelay, decryptRelay: decryptRelay, relayCryptoAvailable: relayCryptoAvailable, CROSS_DEVICE_MODES: CROSS_DEVICE_MODES, ROLE_DEVICE_EXAMPLES: ROLE_DEVICE_EXAMPLES, findingConfidence: findingConfidence, coverageReview: coverageReview, rescanReview: rescanReview, exceptionReview: exceptionReview, SLA_DEFAULT_DAYS: SLA_DEFAULT_DAYS, slaReview: slaReview, discoveryReview: discoveryReview, exposureReview: exposureReview, parseSoftwareCSV: parseSoftwareCSV, sbomReview: sbomReview, weeklySummary: weeklySummary, notificationTemplate: notificationTemplate, searchAssets: searchAssets, bulkAssign: bulkAssign, SHORTCUTS: SHORTCUTS, VULN_SOURCE_REGISTRY: VULN_SOURCE_REGISTRY, normalizePackageName: normalizePackageName, parseCPE: parseCPE, compareVersions: compareVersions, versionInRange: versionInRange, parseOSV: parseOSV, parseGHSA: parseGHSA, parseEPSS: parseEPSS, applyEPSS: applyEPSS, sortByRisk: sortByRisk, parseMSRC: parseMSRC, parseCSAF: parseCSAF, parseHKCERTRss: parseHKCERTRss, parseScannerCSV: parseScannerCSV, parseWazuhJSON: parseWazuhJSON, parseScannerXML: parseScannerXML, parseScannerReport: parseScannerReport, mergeVulns: mergeVulns, matchSoftwareVulns: matchSoftwareVulns, vulnDbHealth: vulnDbHealth, intelOfflinePack: intelOfflinePack, importIntelPack: importIntelPack, SCHEDULE_TASKS: SCHEDULE_TASKS, OFFPEAK_TEMPLATES: OFFPEAK_TEMPLATES, SOURCE_RATE_LIMITS: SOURCE_RATE_LIMITS, defaultScheduleSettings: defaultScheduleSettings, applySchedulePreset: applySchedulePreset, clampScheduleSettings: clampScheduleSettings, nextRun: nextRun, schedulePreview: schedulePreview, exportScheduleSettings: exportScheduleSettings, importScheduleSettings: importScheduleSettings, HYPERVISORS: HYPERVISORS, vlanReview: vlanReview, virtualizationReview: virtualizationReview, parseVirtualizationCSV: parseVirtualizationCSV, parseVirtualizationJSON: parseVirtualizationJSON, virtualizationTemplate: virtualizationTemplate, vlanTemplate: vlanTemplate, parseVlanCSV: parseVlanCSV, SCORE_CATEGORIES: SCORE_CATEGORIES, SCORE_WEIGHT_TEMPLATES: SCORE_WEIGHT_TEMPLATES, scoreGrade: scoreGrade, normalizeScoreWeights: normalizeScoreWeights, securityScore: securityScore, SCAN_SCOPES: SCAN_SCOPES, defaultScheduledScan: defaultScheduledScan, ensureScheduledScan: ensureScheduledScan, previousRun: previousRun, scheduledScanReview: scheduledScanReview, scopedAssets: scopedAssets, runScheduledScan: runScheduledScan, scanNoticeTemplate: scanNoticeTemplate, POPUP_CATEGORIES: POPUP_CATEGORIES, QUIET_TEMPLATES: QUIET_TEMPLATES, defaultPopupSettings: defaultPopupSettings, ensurePopup: ensurePopup, isQuietTime: isQuietTime, popupCandidates: popupCandidates, popupDecision: popupDecision, markPopup: markPopup};
if (typeof module!== 'undefined' && module.exports) module.exports = api;
root.SP = api;
})(typeof window!== 'undefined'? window: globalThis);
