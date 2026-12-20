/* ShieldPosture HK core logic — pure, testable, zero dependency.
Read-only assessment only: no scanning, no exploitation, no remote fixing.
Works in browser (window.SP) and Node (module.exports) for tests. */
(function (root) {
'use strict';

var VERSION = '2.1.0';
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
{ id:'demo-ap1', ssid:'Office-WiFi (示範)', bssid:'AA:BB:CC:00:00:01', encryption:'wpa2', wps:true, guest:true, guestIsolated:false, firmwareOutdated:true, defaultAdminPasswordChanged:false, hiddenSsid:false, enterpriseAuth:false, channel:6, signal:-55, known:true, roomId:'room-office', networkId:'net-wifi-staff', vendor:'Ubiquiti (示範)', model:'U6 (示範)', firmware:'6.5.0', demo:true },
{ id:'demo-ap1b', ssid:'Office-WiFi (示範)', bssid:'AA:BB:CC:00:00:11', encryption:'wpa2', wps:true, guest:true, guestIsolated:false, firmwareOutdated:true, defaultAdminPasswordChanged:false, hiddenSsid:false, enterpriseAuth:false, channel:11, signal:-62, known:true, roomId:'room-meeting', networkId:'net-wifi-staff', vendor:'Ubiquiti (示範)', model:'U6 (示範)', firmware:'6.5.0', demo:true },
{ id:'demo-ap2', ssid:'Guest (示範)', bssid:'AA:BB:CC:00:00:02', encryption:'open', wps:false, guest:true, guestIsolated:true, firmwareOutdated:false, defaultAdminPasswordChanged:true, hiddenSsid:false, enterpriseAuth:false, channel:6, signal:-70, known:true, roomId:'room-meeting', networkId:'net-wifi-guest', vendor:'TP-Link (示範)', model:'EAP (示範)', firmware:'1.0', demo:true },
{ id:'demo-ap3', ssid:'IoT-Print (示範)', bssid:'AA:BB:CC:00:00:03', encryption:'wpa3', wps:false, guest:false, guestIsolated:true, firmwareOutdated:false, defaultAdminPasswordChanged:true, hiddenSsid:false, enterpriseAuth:false, channel:1, signal:-58, known:true, roomId:'room-meeting', networkId:'net-wifi-iot', vendor:'Ubiquiti (示範)', model:'U6 (示範)', firmware:'6.6.0', demo:true },
{ id:'demo-ap4', ssid:'Mgmt (示範)', bssid:'AA:BB:CC:00:00:04', encryption:'wpa3', wps:false, guest:false, guestIsolated:true, firmwareOutdated:false, defaultAdminPasswordChanged:true, hiddenSsid:true, enterpriseAuth:true, channel:36, signal:-50, known:true, roomId:'room-server', networkId:'net-wifi-mgmt', vendor:'Fortinet (示範)', model:'FortiAP (示範)', firmware:'7.4.0', demo:true }
]},
networks: [
{ id:'net-wan-main', name:'主寬頻 WAN 1 (示範)', type:'wan', site:'總公司', floor:'1樓', roomId:'room-server', purpose:'wan', owner:'IT 部', isolation:'isolated', provider:'ISP A (示範)', collector:true, demo:true },
{ id:'net-wan-backup', name:'後備寬頻 WAN 2 (示範)', type:'wan', site:'總公司', floor:'1樓', roomId:'room-server', purpose:'wan', owner:'IT 部', isolation:'unknown', provider:'ISP B (示範)', collector:false, demo:true },
{ id:'net-lan-server', name:'伺服器有線網 (示範)', type:'wired', site:'總公司', floor:'1樓', roomId:'room-server', vlanId:'10', vlanName:'伺服器', subnet:'10.10.10.0/24', purpose:'server', owner:'IT 部', isolation:'isolated', collector:true, demo:true },
{ id:'net-lan-staff', name:'職員有線網 (示範)', type:'wired', site:'總公司', floor:'1樓', roomId:'room-office', vlanId:'20', vlanName:'職員', subnet:'10.10.20.0/24', purpose:'staff', owner:'行政部', isolation:'isolated', collector:true, demo:true },
{ id:'net-lan-guest', name:'訪客/學生網 (示範)', type:'wired', site:'總公司', floor:'地下', roomId:'room-meeting', vlanId:'30', vlanName:'訪客/學生', subnet:'10.10.30.0/24', purpose:'guest', owner:'行政部', isolation:'not_isolated', reachesInternal:true, collector:false, demo:true },
{ id:'net-lan-iot', name:'IoT/打印網 (示範)', type:'wired', site:'總公司', floor:'1樓', roomId:'room-meeting', vlanId:'40', vlanName:'IoT/打印', subnet:'10.10.40.0/24', purpose:'iot', owner:'IT 部', isolation:'isolated', collector:true, demo:true },
{ id:'net-lan-finance', name:'財務網 (示範)', type:'wired', site:'總公司', floor:'1樓', roomId:'room-finance', vlanId:'50', vlanName:'財務', subnet:'10.10.50.0/24', purpose:'finance', owner:'財務部', isolation:'isolated', collector:false, demo:true },
{ id:'net-wifi-staff', name:'職員 WiFi (示範)', type:'wifi', site:'總公司', floor:'1樓', roomId:'room-office', vlanId:'20', vlanName:'職員', subnet:'10.10.20.0/24', ssid:'Office-WiFi (示範)', purpose:'staff', owner:'IT 部', isolation:'not_isolated', reachesInternal:true, collector:true, demo:true },
{ id:'net-wifi-guest', name:'訪客 WiFi (示範)', type:'wifi', site:'總公司', floor:'地下', roomId:'room-meeting', vlanId:'30', vlanName:'訪客/學生', subnet:'10.10.30.0/24', ssid:'Guest (示範)', purpose:'guest', owner:'行政部', isolation:'isolated', collector:true, demo:true },
{ id:'net-wifi-iot', name:'IoT WiFi (示範)', type:'wifi', site:'總公司', floor:'1樓', roomId:'room-meeting', vlanId:'40', vlanName:'IoT/打印', subnet:'10.10.40.0/24', ssid:'IoT-Print (示範)', purpose:'iot', owner:'IT 部', isolation:'isolated', collector:true, demo:true },
{ id:'net-wifi-mgmt', name:'管理 WiFi (示範)', type:'wifi', site:'總公司', floor:'1樓', roomId:'room-server', vlanId:'10', vlanName:'伺服器', subnet:'10.10.10.0/24', ssid:'Mgmt (示範)', purpose:'management', owner:'IT 部', isolation:'isolated', collector:true, demo:true }
],
networkSchedules: [
{ networkId:'net-lan-server', freq:'weekly', time:'23:00', weekday:1, enabled:true, lastSuccess:'2026-12-18T23:00:00', demo:true },
{ networkId:'net-wifi-guest', freq:'weekly', time:'23:30', weekday:2, enabled:true, lastSuccess:'', demo:true }
],
vendorAdvisories: [
{ id:'DEMO-VENDOR-001', vendorId:'microsoft', vendor:'Microsoft', title:'Windows 保安更新公告（示範，非真實公告）', date:'2026-12-19', severity:'high', affectedProducts:['Windows 11'], affectedModels:[], fixedVersion:'24H2', url:'https://msrc.microsoft.com/update-guide', source:'示範資料（格式參考 Microsoft MSRC）', demo:true },
{ id:'DEMO-VENDOR-002', vendorId:'ubiquiti', vendor:'Ubiquiti', title:'UniFi AP 韌體公告（示範，非真實公告）', date:'2026-12-19', severity:'medium', affectedProducts:['U6'], affectedModels:['U6 (示範)'], fixedVersion:'6.6.0', url:'https://community.ui.com/releases', source:'示範資料（格式參考 Ubiquiti Security Advisory）', demo:true },
{ id:'DEMO-VENDOR-003', vendorId:'synology', vendor:'Synology', title:'NAS DSM 公告（示範，非真實公告）', date:'2026-12-19', severity:'high', affectedProducts:['NAS OS'], affectedModels:[], fixedVersion:'5.3', url:'https://www.synology.com/en-us/security/advisory', source:'示範資料（格式參考 Synology Advisory）', demo:true }
],
vendorSubscriptions: { microsoft:true, ubiquiti:true, synology:true, hkcert:true },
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
var demoAssetMeta={'demo-router':{vendor:'Fortinet (示範)',model:'FortiGate (示範)',networkId:'net-lan-server',collectorNetwork:'net-lan-server',warrantyUntil:'2027-06-30',supportUntil:'2028-06-30'},'demo-win':{vendor:'Microsoft',model:'Windows PC (示範)',networkId:'net-lan-staff',collectorNetwork:'net-lan-staff'},'demo-linux':{vendor:'Canonical',model:'Ubuntu Server (示範)',networkId:'net-lan-server',collectorNetwork:'net-lan-server'},'demo-oldwin':{vendor:'Microsoft',model:'舊 PC (示範)',networkId:'net-lan-guest'},'demo-printer':{vendor:'HP (示範)',model:'Printer (示範)',networkId:'net-lan-iot'},'demo-finance-pc':{vendor:'Microsoft',model:'Finance PC (示範)',networkId:'net-lan-finance'},'demo-nas':{vendor:'Synology (示範)',model:'NAS (示範)',networkId:'net-lan-server',warrantyUntil:'2026-12-31'},'demo-host':{vendor:'Broadcom VMware (示範)',model:'ESXi Host (示範)',networkId:'net-lan-server'},'demo-vm-file':{vendor:'Microsoft',model:'Windows Server VM (示範)',networkId:'net-lan-server'},'demo-vm-test':{vendor:'Canonical',model:'Ubuntu VM (示範)',networkId:'net-lan-guest'},'demo-container':{vendor:'Docker (示範)',model:'Container (示範)',networkId:'net-lan-server'},'demo-vdi':{vendor:'Microsoft',model:'VDI (示範)',networkId:'net-lan-staff'}};
var demoHealth={'demo-win':{endpoint:{product:'Microsoft Defender (示範)',vendor:'Microsoft',realtime:true,edr:false,definitionsDate:'2026-12-18',licenceUntil:'',source:'collector'},patchHistory:[{id:'KB5034441 (示範)',title:'Windows 安全更新 (示範)',date:'2026-12-10'}],lastPatchDate:'2026-12-10',diskFreePct:42,memoryPct:63,cpuPct:38,batteryHealthPct:86,uptimeDays:6,supportUntil:'2026-10-13'},
'demo-linux':{endpoint:{product:'ClamAV (示範)',vendor:'Cisco Talos',realtime:false,edr:false,definitionsDate:'2026-11-20',licenceUntil:'',source:'collector'},patchHistory:[{id:'apt (示範)',title:'Ubuntu 安全更新 (示範)',date:'2026-12-15'}],lastPatchDate:'2026-12-15',diskFreePct:18,memoryPct:71,cpuPct:44,uptimeDays:42},
'demo-oldwin':{endpoint:{product:'',vendor:'',realtime:false,edr:false,definitionsDate:'',licenceUntil:'2026-01-31',source:'declared'},patchHistory:[{id:'KB5020000 (示範)',title:'舊更新 (示範)',date:'2026-08-01'}],lastPatchDate:'2026-08-01',diskFreePct:7,memoryPct:92,cpuPct:88,batteryHealthPct:61,uptimeDays:95,supportUntil:'2025-10-14'},
'demo-finance-pc':{endpoint:{product:'Microsoft Defender for Endpoint (示範)',vendor:'Microsoft',realtime:true,edr:true,definitionsDate:'2026-12-19',licenceUntil:'2027-06-30',source:'collector'},patchHistory:[{id:'KB5035000 (示範)',title:'Windows 安全更新 (示範)',date:'2026-12-17'}],lastPatchDate:'2026-12-17',diskFreePct:65,memoryPct:48,cpuPct:25,batteryHealthPct:94,uptimeDays:3,supportUntil:'2027-10-12'},
'demo-vm-file':{endpoint:{product:'Microsoft Defender (示範)',vendor:'Microsoft',realtime:true,edr:true,definitionsDate:'2026-12-18',licenceUntil:'2027-03-31',source:'collector'},patchHistory:[{id:'KB5034442 (示範)',title:'Windows Server 更新 (示範)',date:'2026-12-12'}],lastPatchDate:'2026-12-12',diskFreePct:35,memoryPct:68,cpuPct:52,uptimeDays:20},
'demo-vm-test':{endpoint:{product:'',vendor:'',realtime:null,edr:false,definitionsDate:'',licenceUntil:'',source:'unknown'},patchHistory:[],lastPatchDate:'',diskFreePct:12,memoryPct:null,cpuPct:null,uptimeDays:null},
'demo-vdi':{endpoint:{product:'Microsoft Defender (示範)',vendor:'Microsoft',realtime:true,edr:true,definitionsDate:'2026-12-16',licenceUntil:'2027-06-30',source:'collector'},patchHistory:[{id:'KB5035001 (示範)',title:'VDI 更新 (示範)',date:'2026-12-14'}],lastPatchDate:'2026-12-14',diskFreePct:55,memoryPct:57,cpuPct:41,uptimeDays:9}};
demo.assets.forEach(function(a){ var h=demoHealth[a.id]; if(h) Object.keys(h).forEach(function(k){a[k]=h[k];}); });
var demoQuick={'demo-router':{mac:'AA:BB:CC:00:00:01',ip:'192.168.1.1',online:true,lastSeenAt:'2026-12-19T12:30:00'},'demo-win':{mac:'AA:BB:CC:00:00:21',ip:'10.10.20.21',online:true,lastSeenAt:'2026-12-19T12:31:00'},'demo-linux':{mac:'AA:BB:CC:00:00:11',ip:'10.10.10.11',online:true,lastSeenAt:'2026-12-19T12:29:00'},'demo-oldwin':{mac:'AA:BB:CC:00:00:99',ip:'10.10.30.99',online:false,lastSeenAt:'2026-12-10T09:00:00'},'demo-printer':{mac:'AA:BB:CC:00:00:41',ip:'10.10.40.41',online:true,lastSeenAt:'2026-12-19T12:28:00'},'demo-finance-pc':{mac:'AA:BB:CC:00:00:51',ip:'10.10.50.51',online:true,lastSeenAt:'2026-12-19T12:32:00'},'demo-vm-test':{online:false,lastSeenAt:'2026-08-01T09:00:00'}};
demo.assets.forEach(function(a){ var q=demoQuick[a.id]; if(q) Object.keys(q).forEach(function(k){a[k]=q[k];}); });
demo.assets.forEach(function(a){ var m=demoAssetMeta[a.id]; if(m) Object.keys(m).forEach(function(k){a[k]=m[k];}); });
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
if (typeof endpointStatus === 'function' && isComputer(a)) {
  var ep = endpointStatus(a);
  if (ep.status === 'missing') add('endpoint_missing', 'high', 20);
  else if (ep.issues.indexOf('realtime_off') >= 0) add('endpoint_realtime_off', 'high', 10);
  if (ep.issues.indexOf('definitions_old') >= 0) add('endpoint_definitions_old', 'medium', 10);
  if (ep.issues.indexOf('licence_expired') >= 0) add('endpoint_licence_expired', 'high', 30);
  var pi = patchInfo(a);
  if (pi.band === 'red' && pi.lastDate) add('patch_stale', 'high', 45);
  else if (pi.band === 'unknown' && c.updates == null) add('patch_unknown', 'low', 15);
  if (a.diskFreePct != null && Number(a.diskFreePct) < 10) add('disk_low', 'medium', 30);
  if (a.uptimeDays != null && Number(a.uptimeDays) > 30) add('uptime_long', 'low', 15);
}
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
if (typeof networkFindings === 'function') out = out.concat(networkFindings(state));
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
case 'network_guest_reaches_internal': case 'network_ssid_not_isolated': return '將訪客/學生 SSID 放獨立 VLAN，防火牆拒絕去內網/伺服器/財務網，再覆檢申報';
case 'network_uncovered': return '喺該網絡放唯讀收集器，或用授權 trunk/防火牆唯讀匯出/申報加入覆蓋';
case 'network_isolation_unknown': return '核對防火牆/VLAN 規則並申報隔離狀態，唔好估';
case 'vendor_advisory_affected': return '按廠商官方公告備份後更新到修補版本，更新後覆檢型號版本';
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
function numOrNull(v){ return v==null||v===''||!isFinite(Number(v))?null:Number(v); }
function normalizeEndpoint(ep, raw){
  ep = (ep && typeof ep==='object') ? ep : {};
  var av = raw && raw.checks ? raw.checks.antivirus : null;
  return { product:String(ep.product||''), vendor:String(ep.vendor||''),
    realtime: ep.realtime===true||ep.realtime===false?ep.realtime:(av===true||av===false?av:null),
    edr: !!ep.edr, definitionsDate:String(ep.definitionsDate||'').slice(0,10),
    licenceUntil:String(ep.licenceUntil||ep.licenseUntil||'').slice(0,10),
    source:String(ep.source||(ep.product?'collector':'unknown')) };
}
function normalizePatchHistory(list){
  if(!Array.isArray(list)) return [];
  return list.filter(function(p){return p&&(p.date||p.installedOn);}).map(function(p){
    return { id:String(p.id||p.kb||p.hotfixId||''), title:String(p.title||p.description||''),
      date:String(p.date||p.installedOn||'').slice(0,10) };
  }).sort(function(a,b){return b.date.localeCompare(a.date);}).slice(0,50);
}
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
lastSeenAt: String(raw.lastSeenAt || raw.seenAt || raw.collectedAt || ''), firstSeenAt: String(raw.firstSeenAt || ''),
mac: String(raw.mac || raw.macAddress || '').toUpperCase(), ip: String(raw.ip || ''),
online: raw.online === true || raw.online === false ? raw.online : null,
fingerprint: raw.fingerprint && raw.fingerprint.kind ? {kind:String(raw.fingerprint.kind),confidence:Number(raw.fingerprint.confidence)||50,band:String(raw.fingerprint.band||'medium'),reasons:Array.isArray(raw.fingerprint.reasons)?raw.fingerprint.reasons:[],inferred:true} : null,
quickCheckedAt: String(raw.quickCheckedAt || ''), quickHash: String(raw.quickHash || ''),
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
vendor: String(raw.vendor || ''), model: String(raw.model || ''), networkId: String(raw.networkId || ''), networkName: String(raw.networkName || ''), collectorNetwork: String(raw.collectorNetwork || raw.collectorNetworkId || ''), ssid: String(raw.ssid || ''), warrantyUntil: String(raw.warrantyUntil || '').slice(0, 10), contractUntil: String(raw.contractUntil || '').slice(0, 10), supplier: String(raw.supplier || ''),
lastUsed: String(raw.lastUsed || '').slice(0, 10),
endpoint: normalizeEndpoint(raw.endpoint, raw),
patchHistory: normalizePatchHistory(raw.patchHistory),
lastPatchDate: String(raw.lastPatchDate || '').slice(0, 10),
diskFreePct: numOrNull(raw.diskFreePct), memoryPct: numOrNull(raw.memoryPct),
cpuPct: numOrNull(raw.cpuPct), batteryHealthPct: numOrNull(raw.batteryHealthPct),
uptimeDays: numOrNull(raw.uptimeDays),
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
var collectorNetwork=data&&(data.collectorNetwork||data.networkId||data.networkName)?String(data.collectorNetwork||data.networkId||data.networkName):'';
assets.forEach(function(a){ if(collectorNetwork&&!a.collectorNetwork)a.collectorNetwork=collectorNetwork; if(collectorNetwork&&!a.networkId&&/^net-/.test(collectorNetwork))a.networkId=collectorNetwork; });
return { assets: assets, vulns: vulns, rooms: rooms, vlans: (data && data.vlans) || [], vlanRules: (data && data.vlanRules) || [], domains: (data && data.domains) || [], software: (data && data.software) || [], shadowIt: (data && data.shadowIt) || [], networks:(data&&Array.isArray(data.networks))?data.networks.map(normalizeNetwork).filter(Boolean):[], wifi:(data&&data.wifi&&Array.isArray(data.wifi.aps))?{aps:data.wifi.aps.map(normalizeWifiAp).filter(Boolean)}:null, vendorAdvisories:(data&&Array.isArray(data.vendorAdvisories))?data.vendorAdvisories.map(function(x){return normalizeVendorAdvisory(x,x.vendorId);}).filter(Boolean):[], collectorNetwork:collectorNetwork, collector: data && data.collector? String(data.collector): '',
quickScan: (data && data.quickScan) || null,
neighbours: (data && Array.isArray(data.neighbours)) ? data.neighbours.map(function(x){return normalizeQuickObservation(x);}) : [],
authorizedSubnets: (data && Array.isArray(data.authorizedSubnets)) ? data.authorizedSubnets.map(String) : []};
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
id: row.id || undefined, name: row.name, type: row.type, os: row.os, version: row.version, host: row.host || row.ip, roomId: row.roomid || '', roomName: row.room || '', site: row.site || '', floor: row.floor || '', vlanId: row.vlanid || row.vlan || '', vlanName: row.vlanname || '', subnet: row.subnet || '', hostId: row.hostid || '', hypervisor: row.hypervisor || '', hypervisorVersion: row.hypervisorversion || '', supportUntil: row.supportuntil || '', powerState: row.powerstate || '', owner: row.owner || '', critical: yn(row.critical) === true, testVm: yn(row.testvm) === true, snapshotAgeDays: row.snapshotagedays || '', backupScheduled: yn(row.backupscheduled), lastBackup: row.lastbackup || '', managementExposed: yn(row.managementexposed), vswitch: row.vswitch || '', portGroup: row.portgroup || '', image: row.image || '', imageAgeDays: row.imageagedays || '', vendor: row.vendor || '', model: row.model || '', networkId: row.networkid || '', networkName: row.network || row.networkname || '', collectorNetwork: row.collectornetwork || '', ssid: row.ssid || '', warrantyUntil: row.warrantyuntil || '', contractUntil: row.contractuntil || '', supplier: row.supplier || '', lastSeen: row.lastseen || '', source: row.source || 'import',
endpoint:{product:row.endpointproduct||'',vendor:row.endpointvendor||'',realtime:yn(row.endpointrealtime),edr:yn(row.endpointedr)===true,definitionsDate:row.endpointdefinitions||'',licenceUntil:row.endpointlicenceuntil||'',source:'declared'},
mac: row.mac||'', ip: row.ip||'', lastSeenAt: row.lastseenat||'', online: yn(row.online), lastPatchDate: row.lastpatchdate||'', diskFreePct: row.diskfreepct||'', memoryPct: row.memorypct||'', cpuPct: row.cpupct||'', batteryHealthPct: row.batteryhealthpct||'', uptimeDays: row.uptimedays||'',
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
demo:!!state.demo, orgType: state.orgType || 'company', rooms: state.rooms || [], assets: state.assets || [], vulns: state.vulns || [], history: state.history || [], vlans: state.vlans || [], vlanRules: state.vlanRules || [], domains: state.domains || [], software: state.software || [], shadowIt: state.shadowIt || [], scheduleSettings: state.scheduleSettings || null, scoreWeights: state.scoreWeights || null, scheduledScan: state.scheduledScan || null, popupSettings: state.popupSettings || null, networks: state.networks || [], networkSchedules: state.networkSchedules || [], wifi: state.wifi || {aps:[]}, vendorAdvisories: state.vendorAdvisories || [], vendorSubscriptions: state.vendorSubscriptions || {}, vendorMeta: state.vendorMeta || {}, siteName: state.siteName || '', siteSummaries: state.siteSummaries || [], exercises: state.exercises || [], responsibility: state.responsibility || {}, policiesAdopted: state.policiesAdopted || [], updatePref: state.updatePref || {}, quickSettings: state.quickSettings || null, quickCache: state.quickCache || {}, quickHistory: state.quickHistory || [], newDevices: state.newDevices || [], logs: state.logs || [], logSettings: state.logSettings || {}, reportLibrary: state.reportLibrary || []});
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
      if (mask) { c.host = maskValue(c.host); c.name = maskValue(c.name); if(c.ip)c.ip=maskValue(c.ip); if(c.mac)c.mac=maskValue(c.mac); }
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
        intelDb: vulnDbHealth(state), intelDashboard: intelFreshnessDashboard(state), schedule: schedulePreview(state.scheduleSettings) },
      vlan: vlanReview(state), virtualization: virtualizationReview(state), scoring: securityScore(state), scheduledScan: scheduledScanReview(state), popups: popupDecision(state).bell, networks: networkReview(state), ssidGroups: wifiSsidReview(state), vendorAdvisories: vendorAdvisoryReview(state), networkSchedules: networkScheduleReview(state), deviceHealth: healthReview(state), audit: auditPack(state,{mask:mask}), checklist: comprehensiveChecklist(state), quick: quickOnePager(state,null,{mask:mask}), presence: devicePresence(state), logs: logReview(state,{mask:mask,limit:50})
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
      (data.networks.rows || []).forEach(function (r) { r.name = maskValue(r.name); r.ssid = maskValue(r.ssid); r.subnet = maskValue(r.subnet); r.owner = maskValue(r.owner); r.site = maskValue(r.site); r.floor = maskValue(r.floor); r.provider = maskValue(r.provider); if(r.worstAsset) r.worstAsset.name = maskValue(r.worstAsset.name); });
      if (data.networks.weakest) { data.networks.weakest.name = maskValue(data.networks.weakest.name); data.networks.weakest.ssid = maskValue(data.networks.weakest.ssid); }
      (data.networks.ssidMapping || []).forEach(function (r) { r.ssid = maskValue(r.ssid); r.networkName = maskValue(r.networkName); r.subnet = maskValue(r.subnet); });
      (data.ssidGroups || []).forEach(function (r) { r.ssid = maskValue(r.ssid); });
      (data.scoring.networks || []).forEach(function (r) { r.name = maskValue(r.name); r.ssid = maskValue(r.ssid); });
      if (data.scoring.weakestNetwork) { data.scoring.weakestNetwork.name = maskValue(data.scoring.weakestNetwork.name); data.scoring.weakestNetwork.ssid = maskValue(data.scoring.weakestNetwork.ssid); }
      var sensitiveKeys = { ssid:1, networkName:1, assetName:1, bssid:1, subnet:1, provider:1, owner:1, site:1, floor:1 };
      function maskDeep(obj) {
        if (Array.isArray(obj)) { obj.forEach(maskDeep); return; }
        if (!obj || typeof obj !== 'object') return;
        Object.keys(obj).forEach(function (k) {
          if (sensitiveKeys[k] && typeof obj[k] === 'string') obj[k] = maskValue(obj[k]);
          else maskDeep(obj[k]);
        });
      }
      maskDeep(data.networks); maskDeep(data.ssidGroups); maskDeep(data.networkSchedules);
      maskDeep(data.scoring.networks); maskDeep(data.scoring.weakestNetwork);
      maskDeep(data.vendorAdvisories); maskDeep(data.wifi); maskDeep(data.deviceHealth); maskDeep(data.audit); maskDeep(data.presence);
      ((data.presence && data.presence.rows) || []).forEach(function (r) { r.name = maskValue(r.name); if(r.ip)r.ip=maskValue(r.ip); if(r.mac)r.mac=maskValue(r.mac); if(r.host)r.host=maskValue(r.host); });
      ((data.deviceHealth && data.deviceHealth.rows) || []).forEach(function (r) { r.name = maskValue(r.name); r.roomName = maskValue(r.roomName); });
      ((data.deviceHealth && data.deviceHealth.worst10) || []).forEach(function (r) { r.name = maskValue(r.name); r.roomName = maskValue(r.roomName); });
      ((data.audit && data.audit.deviceHealth) || []).forEach(function (r) { if (r.name) r.name = maskValue(r.name); if (r.roomName) r.roomName = maskValue(r.roomName); });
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
      : ['home', 'scan', 'vulns', 'network', 'assets', 'patch', 'ai', 'report', 'devices', 'learn', 'guard', 'ops', 'settings', 'help'];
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
    var netReview = (typeof networkReview === 'function') ? networkReview(state) : { rows: [], wan: [] };
    var wanRows = netReview.wan || [];
    wanRows.forEach(function (n, i) {
      var x = wanRows.length === 1 ? 400 : 150 + i * (500 / Math.max(1, wanRows.length - 1));
      add('wan-' + n.id, n.name, 'router', x, 112, { group: 'wan', networkId: n.id, networkName: n.name,
        health: n.health, note: n.provider || '' });
      edges.push({ from: 'internet', to: 'wan-' + n.id, inferred: true, wan: true });
    });
    var summaries = roomSummary(state);
    var y = wanRows.length ? 176 : 104;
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
          { assetId: a.id, health: nodeHealth(state, a), group: room.name, roomId: room.id, vlanId: a.vlanId || '', vlanName: a.vlanName || '', hostId: a.hostId || '', assetType: a.type, networkId: a.networkId || '', ssid: a.ssid || '' });
        assetNodeId[a.id] = 'n-' + a.id;
      });
      y += boxH + 22;
    });
    var apNodeIds = [];
    wifiAps(state).forEach(function (ap, i) {
      var col = i % 4, row = Math.floor(i / 4);
      var id = 'ap-' + (ap.id || i);
      add(id, (ap.ssid || 'WiFi AP') + ' AP', 'wifi', 112 + col * 198, y + 54 + row * 104,
        { assetId: ap.id || '', health: ap.known === false ? 'red' : 'yellow',
          group: 'WiFi', roomId: ap.roomId || '', networkId: ap.networkId || '',
          ssid: ap.ssid || '', bssid: ap.bssid || '', assetType: 'wifi' });
      apNodeIds.push(id);
    });
    if (apNodeIds.length) y += 54 + Math.ceil(apNodeIds.length / 4) * 104;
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
      if (wanRows.length) wanRows.forEach(function (n) { edges.push({ from: 'wan-' + n.id, to: hubId, inferred: true, wan: true }); });
      else edges.push({ from: 'internet', to: hubId, inferred: true });
      (state.assets || []).forEach(function (a) {
        var nid = assetNodeId[a.id]; if (!nid || nid === hubId) return;
        if (a.hostId && assetNodeId[a.hostId]) edges.push({ from: assetNodeId[a.hostId], to: nid, inferred: false, hostLink: true });
        else if (a.type === 'cloud' || a.type === 'web') edges.push({ from: 'internet', to: nid, inferred: true });
        else edges.push({ from: hubId, to: nid, inferred: true });
      });
      apNodeIds.forEach(function (id) { edges.push({ from: hubId, to: id, inferred: true }); });
      var unc = uncoveredList(state, state.cloudDone || {});
      if (unc.length) {
        add('uncovered-zone', 'uncovered (' + unc.length + ')', 'unknown', 400, y + 44, { group: 'uncovered', health: 'yellow' });
        y += 104;
      }
    }
    return { kind: kind, nodes: nodes, edges: edges, rooms: roomBoxes, width: 820, height: y + 30, networks: netReview.rows || [], wan: wanRows };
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
      if (filter.mode === 'vlan' || filter.mode === 'network' || filter.mode === 'ssid') inScopeRoom[r.id] = true;
    });
    var byId = {};
    diagram.nodes.forEach(function (n) { byId[n.id] = n; });
    function nodeInScope(n) {
      if (n.id === 'internet') return true;
      if (filter.mode === 'vlan') {
        var asset = (state.assets || []).filter(function (a) { return a.id === n.assetId; })[0];
        return !!asset && String(asset.vlanId || '') === String(filter.vlanId || '');
      }
      if (filter.mode === 'network') {
        if (n.networkId) return String(n.networkId) === String(filter.networkId || '');
        var na = (state.assets || []).filter(function (a) { return a.id === n.assetId; })[0];
        return !!na && assetNetworkId(state, na) === String(filter.networkId || '');
      }
      if (filter.mode === 'ssid') {
        if (n.ssid) return String(n.ssid) === String(filter.ssid || '');
        var sa = (state.assets || []).filter(function (a) { return a.id === n.assetId; })[0];
        if (sa && sa.ssid) return String(sa.ssid) === String(filter.ssid || '');
        var net = networkById(state, sa ? assetNetworkId(state, sa) : '');
        return !!net && String(net.ssid || '') === String(filter.ssid || '');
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
      var stubId = (filter.mode === 'vlan' || filter.mode === 'network' || filter.mode === 'ssid') ? 'ext-' + outside.id : 'ext-' + (outside.roomId || outside.id);
      if (!stubs[stubId]) {
        stubs[stubId] = { id: stubId, label: (filter.mode === 'vlan' || filter.mode === 'network' || filter.mode === 'ssid') ? outside.label : (room ? room.name : outside.label), type: outside.type,
          x: 400, y: 42, group: room ? room.name : (outside.group || ''), note: '', manual: false,
          roomId: outside.roomId || '', networkId: outside.networkId || '', ssid: outside.ssid || '', external: true, externalRoom: filter.mode === 'vlan' ? ('VLAN ' + (outside.vlanId || '?')) : filter.mode === 'network' ? (outside.networkName || outside.label) : filter.mode === 'ssid' ? (outside.ssid || outside.label) : (room ? room.name : ''),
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
    var boxes = (filter.mode === 'vlan' || filter.mode === 'network' || filter.mode === 'ssid') ? [] : (diagram.rooms || []).filter(function (b) { return inScopeRoom[b.id]; });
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
  var seen={},deduped=[];
  out.forEach(function(f){
    var perAp=['wifi_unknown_ap','wifi_suspect_ap','wifi_channel_congestion','wifi_weak_signal'].indexOf(f.code)>=0;
    var key=perAp?f.code+':'+f.bssid:f.code+':'+f.ssid;
    if(!seen[key]){seen[key]=true;deduped.push(f);}
  });
  return deduped;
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
 {id:'central_server',mins:15,steps:3},{id:'cross_device',mins:10,steps:3},{id:'virtualization',mins:10,steps:3},{id:'multi_network',mins:10,steps:3}];
var ROLE_PATHS={boss:['read_report','cross_device','ai_advisor'],admin:['first_scan','add_room','update_flow','wifi_check','central_server','cross_device','virtualization','multi_network'],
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
  p.wifi=d.wifi; p.networks=d.networks||[]; p.networkSchedules=d.networkSchedules||[]; p.vendorAdvisories=d.vendorAdvisories||[]; p.vendorSubscriptions=d.vendorSubscriptions||{}; p.vlans=d.vlans||[]; p.vlanRules=d.vlanRules||[]; p.domains=d.domains||[]; p.software=d.software||[]; p.shadowIt=d.shadowIt||[]; p.demo=true; p.practice=true; p.diagrams={}; p.scanHistory=[];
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
var RELAY_FIELDS=['orgType','demo','rooms','assets','vulns','wifi','networks','networkSchedules','vendorAdvisories','vendorSubscriptions','vendorMeta','backupSchedules',
  'accounts','vendors','incidents','assignments','todoMeta','scanHistory','cloudSnapshots',
  'vlans','vlanRules','domains','software','shadowIt','slaDays','intelSources','scheduleSettings','riskMarks','scoreWeights','scheduledScan','popupSettings','quickSettings','quickCache','quickHistory','newDevices','logs','logSettings','reportLibrary'];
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
    var pkgs=((v.vulnerabilities&&v.vulnerabilities.nodes)||
      (Array.isArray(v.vulnerabilities)?v.vulnerabilities:null)||v.affected||[]).map(function(n){
      return {package:normalizePackageName(n.package&&n.package.name||n.packageName),
        ecosystem:(n.package&&n.package.ecosystem)||'',
        ranges:[{fixed:(n.firstPatchedVersion&&n.firstPatchedVersion.identifier)||
          n.first_patched_version||''}],
        vulnerableRange:n.vulnerableVersionRange||n.vulnerable_version_range||''};});
    return {id:(cve&&cve.value)||v.cve_id||v.ghsaId||v.ghsa_id||v.id,title:(v.summary||v.description||'').slice(0,200),
      product:pkgs.map(function(x){return x.package;}).join(' '),vendor:'',kev:false,
      cvss:cvssFromSeverityText(v.cvss&&(v.cvss.score||v.cvss))||cvssFromSeverityText(v.severity),
      source:'GitHub Advisory Database',date:(v.publishedAt||v.published_at||v.published||'').slice(0,10),
      fix:'更新到 first patched version',affected:pkgs,
      url:v.html_url||v.permalink||('https://github.com/advisories/'+(v.ghsaId||v.ghsa_id||''))};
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
    ded(d,'endpoint_missing',Math.min(15,countCode('endpoint_missing')*6),countCode('endpoint_missing'),'endpoint_protection');
    ded(d,'endpoint_realtime_off',Math.min(10,countCode('endpoint_realtime_off')*5),countCode('endpoint_realtime_off'),'endpoint_protection');
    ded(d,'patch_stale',Math.min(15,countCode('patch_stale')*6),countCode('patch_stale'),'updates_overdue');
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
    var nr=networkReview(state);
    ded(d,'network_uncovered',Math.min(18,nr.uncovered.length*6),nr.uncovered.length,'network_uncovered');
    ded(d,'network_guest_reaches_internal',Math.min(20,countCode('network_guest_reaches_internal')*10),countCode('network_guest_reaches_internal'),'network_isolation');
    ded(d,'network_isolation_unknown',Math.min(9,countCode('network_isolation_unknown')*3),countCode('network_isolation_unknown'),'network_isolation');
    cats.network_vlan=finish('network_vlan',d,
      assets.length?100-(vr.unassigned.length/assets.length*60)-(vr.uncovered.length*8)-(nr.uncovered.length*6):0,
      assets.length>0||nr.rows.length>0);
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
    rooms:rooms,vlans:vlans,hosts:hosts,devices:devices,networks:networkReview(state).rows,weakestNetwork:networkReview(state).weakest,networkAggregate:networkReview(state).aggregateScore,
    method:{version:VERSION,categories:SCORE_CATEGORIES.slice(),
      heavyDeductions:['kev','critical_vuln','backup_overdue','mfa_missing',
        'virt_management_exposed','uncovered_vlan'],
      certification:false,guarantee:false,noteKey:'score_method_note'}};
}


/* ---------- v1.5.0 scheduled detection ----------
   Central server creates jobs on schedule and collectors/clients claim
   them; standalone PWA can only remind when opened (browser closed means
   no background scan — stated honestly in UI/docs). */
var SCAN_SCOPES=['all','room','vlan','network','ssid','virtualization','cloud'];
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
    centralUnattended:true,standaloneBackground:false,networkSchedules:networkScheduleReview(state,at),uncoveredNetworks:networkReview(state).uncovered,
    retry:{intervalMinutes:rate.retryIntervalMin,max:rate.retryMax},
    intensity:rate.scanIntensity};
}
function scopedAssets(state,scope,scopeId){
  var assets=state.assets||[];
  if(scope==='room') return assets.filter(function(a){return assetRoomId(state,a)===scopeId;});
  if(scope==='vlan') return assets.filter(function(a){return String(a.vlanId||'')===String(scopeId||'');});
  if(scope==='network') return assets.filter(function(a){return assetNetworkId(state,a)===String(scopeId||'');});
  if(scope==='ssid') return assets.filter(function(a){ var n=networkById(state,assetNetworkId(state,a)); return String(a.ssid||(n&&n.ssid)||'')===String(scopeId||''); });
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
var POPUP_CATEGORIES=['kev','vendor','score_drop','missed','overdue','new_device','expiry','restart'];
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
  return {enabled:true,categories:{kev:true,vendor:true,score_drop:true,missed:true,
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
  var vendorRel=vendorAdvisoryReview(state).importantRelevant;
  if(vendorRel.length) add('vendor','vendor:'+vendorRel.map(function(x){return x.advisory.id;}).sort().join(','),
    vendorRel.some(function(x){return x.advisory.severity==='critical';})?'critical':'high','ops',vendorRel.length,vendorRel[0].advisory.id);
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
var SCHEDULE_TASKS=['intel','vendor_advisories','security_info','backup_reminder','scan','weekly_summary'];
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
    tasks:{intel:task('daily',t),vendor_advisories:task('daily','08:15'),security_info:task('daily','08:00'),
      backup_reminder:task('daily',t),scan:task('weekly',t,1),
      weekly_summary:task('weekly','09:00',1)},
    rate:{downloadKBps:512,concurrency:2,scanIntensity:'gentle',
      retryIntervalMin:30,retryMax:3,sourceIntervalSec:{nvd:6,kev:6,epss:6,hkcert:15,vendor:3600}}};
}
function applySchedulePreset(settings,preset,orgType){
  var s=clone(settings||defaultScheduleSettings(orgType));
  s.preset=preset;
  if(preset==='saver'){
    s.rate={downloadKBps:128,concurrency:1,scanIntensity:'gentle',retryIntervalMin:60,retryMax:2,
      sourceIntervalSec:{nvd:10,kev:10,epss:10,hkcert:30,vendor:7200}};
    s.tasks.intel.freq='weekly'; s.tasks.security_info.freq='daily';
  } else if(preset==='realtime'){
    s.rate={downloadKBps:2048,concurrency:4,scanIntensity:'standard',retryIntervalMin:10,retryMax:5,
      sourceIntervalSec:{nvd:6,kev:6,epss:6,hkcert:15,vendor:3600}};
    s.tasks.intel.freq='hourly'; s.tasks.security_info.freq='hourly';
  } else {
    s.preset='balanced';
    s.rate={downloadKBps:512,concurrency:2,scanIntensity:'gentle',retryIntervalMin:30,retryMax:3,
      sourceIntervalSec:{nvd:6,kev:6,epss:6,hkcert:15,vendor:3600}};
    s.tasks.intel.freq='daily'; s.tasks.security_info.freq='daily';
  }
  return clampScheduleSettings(s);
}
/* Never allow faster than official source limits, whatever the user picks. */
function clampScheduleSettings(settings,hasNvdKey){
  var s=clone(settings||defaultScheduleSettings());
  s.tasks=s.tasks||{}; var defaults=defaultScheduleSettings();
  SCHEDULE_TASKS.forEach(function(id){ if(!s.tasks[id]) s.tasks[id]=clone(defaults.tasks[id]); });
  s.rate=s.rate||{}; s.rate.sourceIntervalSec=s.rate.sourceIntervalSec||{};
  s.rate.downloadKBps=Math.max(16,Math.min(10240,s.rate.downloadKBps||512));
  s.rate.concurrency=Math.max(1,Math.min(8,s.rate.concurrency||2));
  if(['gentle','standard','fast'].indexOf(s.rate.scanIntensity)<0) s.rate.scanIntensity='gentle';
  s.rate.retryIntervalMin=Math.max(1,Math.min(1440,s.rate.retryIntervalMin||30));
  s.rate.retryMax=Math.max(0,Math.min(10,s.rate.retryMax==null?3:s.rate.retryMax));
  var mins={nvd:hasNvdKey?SOURCE_RATE_LIMITS.nvd_with_key.minIntervalSec
      :SOURCE_RATE_LIMITS.nvd_no_key.minIntervalSec,
    kev:SOURCE_RATE_LIMITS.kev.minIntervalSec,epss:SOURCE_RATE_LIMITS.epss.minIntervalSec,
    hkcert:SOURCE_RATE_LIMITS.hkcert.minIntervalSec,vendor:900};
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


/* ---------- v1.6.0 multi-network + vendor advisory centre ----------
   Read-only / declaration / import only. WiFi passwords and broadband
   credentials are never collected or stored. Vendor advisories are
   downloaded or imported into the local device and matched locally;
   the asset list is never uploaded. Unverified vendor routes are
   labelled not directly connected instead of being faked. */
var NETWORK_TYPES=['wired','wan','wifi'];
var NETWORK_PURPOSES=['staff','student','resident','guest','iot','management','server','finance','wan','other'];
var NETWORK_ISOLATION=['isolated','not_isolated','unknown'];
function normalizeNetwork(raw){
  if(!raw||typeof raw!=='object'||!(raw.name||raw.ssid)) return null;
  var type=NETWORK_TYPES.indexOf(raw.type)>=0?raw.type:(raw.ssid?'wifi':'wired');
  return {id:String(raw.id||('net-'+Math.random().toString(36).slice(2,9))),
    name:String(raw.name||raw.ssid||'未命名網絡'),type:type,
    site:String(raw.site||''),floor:String(raw.floor||''),roomId:String(raw.roomId||''),
    roomName:String(raw.roomName||raw.room||''),
    vlanId:String(raw.vlanId==null?(raw.vlan==null?'':raw.vlan):raw.vlanId),
    vlanName:String(raw.vlanName||''),subnet:String(raw.subnet||''),
    ssid:String(raw.ssid||''),purpose:NETWORK_PURPOSES.indexOf(raw.purpose)>=0?raw.purpose:'other',
    owner:String(raw.owner||''),isolation:NETWORK_ISOLATION.indexOf(raw.isolation)>=0?raw.isolation:'unknown',
    reachesInternal:raw.reachesInternal===true?true:(raw.reachesInternal===false?false:null),
    provider:String(raw.provider||''),collector:raw.collector===true,
    collectorLabel:String(raw.collectorLabel||raw.collectorNetwork||''),
    lastChecked:String(raw.lastChecked||'').slice(0,10),demo:!!raw.demo,derived:!!raw.derived};
}
function normalizeWifiAp(raw){
  if(!raw||typeof raw!=='object'||!(raw.ssid||raw.name)) return null;
  function b(v){return v===true||v===false?v:null;}
  return {id:String(raw.id||('ap-'+Math.random().toString(36).slice(2,9))),
    ssid:String(raw.ssid||raw.name||''),bssid:String(raw.bssid||''),
    encryption:String(raw.encryption||''),wps:b(raw.wps),guest:!!raw.guest,
    guestIsolated:b(raw.guestIsolated),firmwareOutdated:b(raw.firmwareOutdated),
    defaultAdminPasswordChanged:b(raw.defaultAdminPasswordChanged),
    hiddenSsid:!!raw.hiddenSsid,enterpriseAuth:b(raw.enterpriseAuth),
    channel:raw.channel==null?null:Number(raw.channel),
    signal:raw.signal==null?null:Number(raw.signal),known:raw.known!==false,
    roomId:String(raw.roomId||''),networkId:String(raw.networkId||''),
    vendor:String(raw.vendor||''),model:String(raw.model||''),
    firmware:String(raw.firmware||raw.version||''),vlanId:String(raw.vlanId||''),
    subnet:String(raw.subnet||''),demo:!!raw.demo};
}
function derivedNetworks(state){
  var out=[],seen={};
  function push(n){n=normalizeNetwork(n);if(n&&!seen[n.id]){seen[n.id]=true;out.push(n);}}
  ((state&&state.vlans)||[]).forEach(function(v){
    push({id:'net-vlan-'+v.id,name:(v.name||('VLAN '+v.id))+' 網絡',type:'wired',
      vlanId:String(v.id),vlanName:v.name||'',subnet:v.subnet||'',
      purpose:NETWORK_PURPOSES.indexOf(v.purpose)>=0?v.purpose:'other',
      isolation:'unknown',collector:v.collector===true,derived:true,demo:!!v.demo});});
  wifiAps(state||{}).forEach(function(ap){
    if(!ap.ssid) return;
    var id=ap.networkId||('net-ssid-'+String(ap.ssid).toLowerCase().replace(/[^a-z0-9]+/g,'-'));
    push({id:id,name:ap.ssid,type:'wifi',ssid:ap.ssid,roomId:ap.roomId||'',
      vlanId:ap.vlanId||'',subnet:ap.subnet||'',
      purpose:/guest|訪客/i.test(ap.ssid)?'guest':(/iot|print/i.test(ap.ssid)?'iot':'staff'),
      isolation:ap.guestIsolated===true?'isolated':(ap.guestIsolated===false?'not_isolated':'unknown'),
      collector:true,derived:true,demo:!!ap.demo});});
  return out;
}
function effectiveNetworks(state){
  var explicit=((state&&state.networks)||[]).map(normalizeNetwork).filter(Boolean);
  if(explicit.length) return explicit;
  return derivedNetworks(state||{});
}
function ensureNetworks(state){
  state.networks=effectiveNetworks(state);
  return state.networks;
}
function networkById(state,id){
  if(!id) return null;
  return effectiveNetworks(state||{}).filter(function(n){return n.id===String(id);})[0]||null;
}
function addNetwork(state,raw){
  var n=normalizeNetwork(raw); if(!n) return null;
  ensureNetworks(state);
  if(state.networks.some(function(x){return x.id===n.id;}))
    n.id=n.id+'-'+Math.random().toString(36).slice(2,6);
  state.networks.push(n); return n;
}
function updateNetwork(state,id,patch){
  ensureNetworks(state);
  var n=state.networks.filter(function(x){return x.id===id;})[0];
  if(!n) return false;
  var merged=normalizeNetwork(Object.assign({},n,patch||{},{id:n.id}));
  Object.keys(merged).forEach(function(k){n[k]=merged[k];});
  return true;
}
function deleteNetwork(state,id){
  ensureNetworks(state);
  var before=state.networks.length;
  state.networks=state.networks.filter(function(n){return n.id!==id;});
  if(state.networks.length===before) return false;
  (state.assets||[]).forEach(function(a){if(a.networkId===id)a.networkId='';});
  wifiAps(state).forEach(function(ap){if(ap.networkId===id)ap.networkId='';});
  state.networkSchedules=(state.networkSchedules||[]).filter(function(x){return x.networkId!==id;});
  return true;
}
function assignAssetsToNetwork(state,assetIds,networkId){
  if(networkId&&!networkById(state,networkId)) return 0;
  var n=0;
  (state.assets||[]).forEach(function(a){
    if((assetIds||[]).indexOf(a.id)>=0){a.networkId=networkId||'';n++;}});
  return n;
}
function assetNetworkId(state,asset){
  if(!asset) return '';
  if(asset.networkId&&networkById(state,asset.networkId)) return asset.networkId;
  var nets=effectiveNetworks(state||{});
  var byName=nets.filter(function(n){return asset.networkName&&n.name===asset.networkName;})[0];
  if(byName) return byName.id;
  var bySsid=nets.filter(function(n){return asset.ssid&&n.ssid===asset.ssid;})[0];
  if(bySsid) return bySsid.id;
  var byVlan=nets.filter(function(n){return asset.vlanId&&n.type!=='wan'&&String(n.vlanId)===String(asset.vlanId);});
  if(byVlan.length===1) return byVlan[0].id;
  var wired=byVlan.filter(function(n){return n.type==='wired';});
  if(wired.length===1) return wired[0].id;
  var bySubnet=nets.filter(function(n){return asset.subnet&&n.subnet===asset.subnet&&n.type==='wired';});
  if(bySubnet.length===1) return bySubnet[0].id;
  return asset.networkId||'';
}
function suggestNetworkForAsset(state,asset){
  var id=assetNetworkId(state,asset);
  return {networkId:id,requiresConfirmation:true,
    reason:id?'matched_by_declared_vlan_subnet_ssid_or_name':'no_match_please_choose'};
}
function wifiSsidReview(state){
  var groups={};
  wifiAps(state||{}).forEach(function(ap){
    var ssid=ap.ssid||'(unknown SSID)';
    (groups[ssid]=groups[ssid]||[]).push(ap);});
  var all=wifiFindings(state||{});
  return Object.keys(groups).sort().map(function(ssid){
    var aps=groups[ssid];
    var raw=all.filter(function(f){return f.ssid===ssid;});
    var seen={},findings=[];
    raw.forEach(function(f){
      var key=(f.code==='wifi_suspect_ap'||f.code==='wifi_unknown_ap')?f.code+':'+f.bssid:f.code;
      if(!seen[key]){seen[key]=true;findings.push(f);}});
    var encRank={open:0,wep:1,wpa2:2,wpa3:3};
    var weakest=aps.map(function(ap){
      var e=String(ap.encryption||'').toLowerCase();
      return e.indexOf('wpa3')>=0?'wpa3':e.indexOf('wpa2')>=0?'wpa2':e.indexOf('wep')>=0?'wep':'open';})
      .sort(function(a,b){return encRank[a]-encRank[b];})[0]||'open';
    var net=effectiveNetworks(state||{}).filter(function(n){return n.ssid===ssid;})[0]||null;
    var penalty=findings.reduce(function(n,f){
      return n+({critical:25,high:15,medium:8,low:3}[f.severity]||3);},0);
    var score=clamp(Math.round(100-penalty),0,100);
    return {ssid:ssid,apCount:aps.length,mesh:aps.length>1,aps:aps.map(function(ap){
        return {id:ap.id,bssid:ap.bssid,roomId:ap.roomId||'',vendor:ap.vendor||'',
          model:ap.model||'',firmware:ap.firmware||'',known:ap.known!==false};}),
      weakestEncryption:weakest,wpsAny:aps.some(function(ap){return ap.wps===true;}),
      firmwareOutdatedCount:aps.filter(function(ap){return ap.firmwareOutdated===true;}).length,
      guest:aps.some(function(ap){return ap.guest===true;}),
      guestIsolated:aps.some(function(ap){return ap.guest&&ap.guestIsolated===false;})?false:
        (aps.some(function(ap){return ap.guest&&ap.guestIsolated==null;})?null:true),
      suspiciousCount:aps.filter(function(ap){return ap.known===false;}).length,
      networkId:net?net.id:(aps[0].networkId||''),vlanId:net?net.vlanId:(aps[0].vlanId||''),
      subnet:net?net.subnet:(aps[0].subnet||''),findings:findings,score:score,
      health:score>=85?'green':(score>=65?'yellow':'red')};
  });
}
function networkFindings(state){
  var out=[];
  effectiveNetworks(state||{}).forEach(function(n){
    function add(code,sev,mins){
      out.push({code:code,severity:sev,assetId:'',assetName:n.name,networkId:n.id,
        networkName:n.name,ssid:n.ssid||'',effortMins:mins||30});}
    var publicPurpose=['guest','student','resident','iot'].indexOf(n.purpose)>=0;
    if(publicPurpose&&(n.isolation==='not_isolated'||n.reachesInternal===true))
      add('network_guest_reaches_internal','high',45);
    else if(n.type==='wifi'&&n.isolation==='not_isolated')
      add('network_ssid_not_isolated','medium',30);
    if(n.isolation==='unknown'&&n.type!=='wan') add('network_isolation_unknown','medium',20);
    if(n.purpose==='management'&&n.reachesInternal===true)
      add('network_management_exposed','high',30);
    if(!n.owner) add('network_no_owner','low',10);
  });
  return out;
}
function networkReview(state){
  state=state||{};
  var nets=effectiveNetworks(state),assets=state.assets||[],aps=wifiAps(state);
  var ssidGroups=wifiSsidReview(state);
  var findingsByNetwork={};
  networkFindings(state).forEach(function(f){
    (findingsByNetwork[f.networkId]=findingsByNetwork[f.networkId]||[]).push(f);});
  var rows=nets.map(function(n){
    var list=assets.filter(function(a){return assetNetworkId(state,a)===n.id;});
    var netAps=aps.filter(function(ap){
      return ap.networkId===n.id||(n.ssid&&ap.ssid===n.ssid);});
    var covered=list.filter(assetCovered);
    var collector=n.collector===true||list.some(function(a){
      return a.source==='collector'||a.collectorNetwork===n.id||a.collectorNetwork===n.name;})||
      netAps.length>0;
    var counts={critical:0,high:0,medium:0,low:0,info:0};
    list.forEach(function(a){assetFindings(a).forEach(function(f){counts[f.severity]++;});});
    (state.vulns||[]).forEach(function(v){
      if((v.assetIds||[]).some(function(id){return list.some(function(a){return a.id===id;});}))
        counts[vulnSeverity(v)]++;});
    var group=n.ssid?ssidGroups.filter(function(g){return g.ssid===n.ssid;})[0]:null;
    if(group) group.findings.forEach(function(f){counts[f.severity]++;});
    var own=findingsByNetwork[n.id]||[];
    own.forEach(function(f){counts[f.severity]++;});
    var assetAvg=list.length?list.reduce(function(x,a){
      return x+assetScore(a,state.vulns||[]);},0)/list.length:null;
    var base=assetAvg;
    if(base==null&&group) base=group.score;
    if(base==null) base=n.type==='wan'?(n.isolation==='isolated'?90:70):75;
    var penalty=own.reduce(function(x,f){
      return x+({critical:20,high:12,medium:6,low:2}[f.severity]||2);},0);
    if(!collector&&n.type!=='wan') penalty+=12;
    if(list.length&&covered.length<list.length)
      penalty+=(1-covered.length/list.length)*15;
    var score=clamp(Math.round(base-penalty),0,100);
    var worst=null;
    list.forEach(function(a){
      var sc=Math.round(assetScore(a,state.vulns||[]));
      if(!worst||sc<worst.score) worst={id:a.id,name:a.name,score:sc};});
    var coveragePct=list.length?Math.round(covered.length/list.length*100):
      (netAps.length?100:(collector?100:0));
    return {id:n.id,name:n.name,type:n.type,site:n.site,floor:n.floor,roomId:n.roomId,
      roomName:n.roomName,vlanId:n.vlanId,vlanName:n.vlanName,subnet:n.subnet,ssid:n.ssid,
      purpose:n.purpose,owner:n.owner,isolation:n.isolation,reachesInternal:n.reachesInternal,
      provider:n.provider,collector:collector,derived:!!n.derived,demo:!!n.demo,
      assetCount:list.length,assetIds:list.map(function(a){return a.id;}),
      apCount:netAps.length,covered:covered.length,coveragePct:coveragePct,
      score:score,grade:scoreGrade(score),health:score>=85?'green':(score>=65?'yellow':'red'),
      counts:counts,worstAsset:worst,findings:own,
      uncovered:!collector&&n.type!=='wan',
      howToJoin:collector?'':'collector_per_network_or_authorised_trunk_or_firewall_ap_declaration'};
  });
  var weighted=rows.reduce(function(x,r){
    var w=Math.max(1,r.assetCount+r.apCount); return x+r.score*w;},0);
  var weight=rows.reduce(function(x,r){return x+Math.max(1,r.assetCount+r.apCount);},0);
  var weakest=rows.slice().sort(function(a,b){return a.score-b.score;})[0]||null;
  var assigned={};
  rows.forEach(function(r){r.assetIds.forEach(function(id){assigned[id]=true;});});
  return {rows:rows,total:rows.length,wan:rows.filter(function(r){return r.type==='wan';}),
    wired:rows.filter(function(r){return r.type==='wired';}),
    wifi:rows.filter(function(r){return r.type==='wifi';}),
    aggregateScore:weight?Math.round(weighted/weight):null,weakest:weakest,
    uncovered:rows.filter(function(r){return r.uncovered;}),
    unassignedAssets:assets.filter(function(a){return !assigned[a.id];})
      .map(function(a){return {id:a.id,name:a.name};}),
    unassignedAps:aps.filter(function(ap){
      return !rows.some(function(r){return r.id===ap.networkId||(r.ssid&&r.ssid===ap.ssid);});})
      .map(function(ap){return {id:ap.id,ssid:ap.ssid,bssid:ap.bssid};}),
    ssidMapping:ssidGroups.map(function(g){
      var net=rows.filter(function(r){return r.id===g.networkId;})[0]||null;
      return {ssid:g.ssid,networkId:g.networkId,networkName:net?net.name:'',
        vlanId:g.vlanId,subnet:g.subnet,apCount:g.apCount,mesh:g.mesh,
        isolation:net?net.isolation:(g.guestIsolated===true?'isolated':
          g.guestIsolated===false?'not_isolated':'unknown'),
        warning:(net&&(net.isolation==='not_isolated'||net.reachesInternal===true))||
          g.guestIsolated===false?'ssid_not_isolated':''};}),
    browserCanScanAllNetworks:false,collectsWifiPasswords:false};
}
function networkCsvRows(state){
  var rows=[['id','name','type','site','floor','room_id','vlan_id','vlan_name','subnet','ssid','purpose','owner','isolation','reaches_internal','provider','collector']];
  effectiveNetworks(state||{}).forEach(function(n){
    rows.push([n.id,n.name,n.type,n.site,n.floor,n.roomId,n.vlanId,n.vlanName,n.subnet,n.ssid,
      n.purpose,n.owner,n.isolation,n.reachesInternal==null?'':String(n.reachesInternal),n.provider,String(n.collector)]);});
  return rows;
}
function parseNetworkCSV(text){
  var lines=String(text||'').split(/\r?\n/).filter(function(l){return l.trim();});
  if(lines.length<2) return {networks:[]};
  var head=splitCsvLine(lines[0]).map(function(h){return h.toLowerCase();});
  var networks=[];
  for(var i=1;i<lines.length;i++){
    var cells=splitCsvLine(lines[i]),row={};
    head.forEach(function(h,j){row[h]=cells[j]||'';});
    function yn(v){v=String(v||'').toLowerCase();
      return v==='yes'||v==='true'||v==='1'||v==='是'?true:
        (v==='no'||v==='false'||v==='0'||v==='否'?false:null);}
    var n=normalizeNetwork({id:row.id||undefined,name:row.name,type:row.type,site:row.site,
      floor:row.floor,roomId:row.room_id||row.roomid,roomName:row.room,vlanId:row.vlan_id||row.vlanid||row.vlan,
      vlanName:row.vlan_name||row.vlanname,subnet:row.subnet,ssid:row.ssid,purpose:row.purpose,
      owner:row.owner,isolation:row.isolation,reachesInternal:yn(row.reaches_internal||row.reachesinternal),
      provider:row.provider,collector:yn(row.collector)===true});
    if(n) networks.push(n);
  }
  return {networks:networks};
}
function applyNetworkImport(state,parsed){
  ensureNetworks(state); var added=0,updated=0;
  ((parsed&&parsed.networks)||[]).forEach(function(raw){
    var n=normalizeNetwork(raw); if(!n) return;
    var existing=state.networks.filter(function(x){return x.id===n.id;})[0]||
      state.networks.filter(function(x){return x.name===n.name&&x.type===n.type;})[0];
    if(existing){Object.keys(n).forEach(function(k){if(k!=='id')existing[k]=n[k];});updated++;}
    else{state.networks.push(n);added++;}
  });
  return {added:added,updated:updated,total:state.networks.length};
}
function ensureNetworkSchedules(state){
  state.networkSchedules=Array.isArray(state.networkSchedules)?state.networkSchedules:[];
  effectiveNetworks(state).forEach(function(n){
    if(n.type==='wan') return;
    if(!state.networkSchedules.some(function(x){return x.networkId===n.id;}))
      state.networkSchedules.push({networkId:n.id,freq:'weekly',time:'23:00',weekday:1,
        enabled:true,lastSuccess:'',lastResult:'',graceMinutes:60});
  });
  return state.networkSchedules;
}
function networkScheduleReview(state,now){
  var schedules=ensureNetworkSchedules(state||{});
  var review=networkReview(state||{});
  var at=now?new Date(now):new Date();
  return schedules.map(function(s){
    var net=review.rows.filter(function(r){return r.id===s.networkId;})[0]||null;
    var task={freq:s.freq||'weekly',time:s.time||'23:00',weekday:s.weekday==null?1:s.weekday,
      jitterMinutes:s.jitterMinutes||0,enabled:s.enabled!==false};
    var prev=previousRun(task,at,'network-'+s.networkId);
    var next=nextRun(task,at,'network-'+s.networkId);
    var last=s.lastSuccess?Date.parse(s.lastSuccess):null;
    var status='ok';
    if(task.enabled===false||task.freq==='manual') status='manual';
    else if(prev&&(!last||last<Date.parse(prev)))
      status=(at.getTime()-Date.parse(prev)>(s.graceMinutes||60)*60000)?'missed':'due';
    return {networkId:s.networkId,networkName:net?net.name:s.networkId,
      freq:task.freq,time:task.time,weekday:task.weekday,enabled:task.enabled,
      lastSuccess:s.lastSuccess||'',lastResult:s.lastResult||'',previousRun:prev,nextRun:next,
      status:status,missed:status==='missed',due:status==='due',
      collector:net?net.collector:false,uncovered:net?net.uncovered:true,
      howToJoin:net?net.howToJoin:'network_not_found'};
  });
}
function runNetworkScheduledScan(state,networkId,opts){
  opts=opts||{};
  var result=runScheduledScan(state,{scope:'network',scopeId:networkId,
    now:opts.now,trigger:opts.trigger||'network_schedule'});
  ensureNetworkSchedules(state);
  state.networkSchedules.forEach(function(s){
    if(s.networkId===networkId){s.lastSuccess=result.record.finishedAt;s.lastResult='success';}});
  result.network=networkReview(state).rows.filter(function(r){return r.id===networkId;})[0]||null;
  return result;
}

/* Vendor registry: official routes checked 2026-12-19 from vendor pages /
   search-indexed official pages. status:
   feed_parser = official feed/API found, parser + central/manual import;
   subscription_manual = official email/portal subscription, no feed;
   unverified_manual = route or licence not fully verified, manual only.
   Browser direct fetch is never promised because CORS varies. */
var VENDOR_REGISTRY=[
 {id:'microsoft',name:'Microsoft MSRC / Windows Update',match:['microsoft','windows','azure','office','exchange','sharepoint'],
  officialUrl:'https://msrc.microsoft.com/update-guide',feedUrl:'https://api.msrc.microsoft.com/cvrf/v3.0/updates',
  feedType:'CVRF API',subscriptionUrl:'https://msrc.microsoft.com/update-guide',subscriptionType:'portal',
  status:'feed_parser',connected:true,verifiedAt:'2026-12-19',licence:'API data terms not fully verified; link/attribute, do not republish full text',
  route:'central_or_manual',rateLimitSec:3600},
 {id:'apple',name:'Apple',match:['apple','macos','iphone','ipad','ios'],
  officialUrl:'https://support.apple.com/en-us/100100',feedUrl:'',feedType:'',
  subscriptionUrl:'https://lists.apple.com/mailman/listinfo/security-announce',subscriptionType:'email',
  status:'subscription_manual',connected:false,verifiedAt:'2026-12-19',licence:'No official security RSS verified; mailing list + manual import',
  route:'subscription_manual',rateLimitSec:86400},
 {id:'google_chrome',name:'Google Chrome',match:['chrome','chromium','google chrome'],
  officialUrl:'https://chromereleases.googleblog.com/',feedUrl:'https://chromereleases.googleblog.com/feeds/posts/default',
  feedType:'Atom',subscriptionUrl:'https://chromereleases.googleblog.com/',subscriptionType:'blog_feed',
  status:'feed_parser',connected:true,verifiedAt:'2026-12-19',licence:'Official blog feed; attribute and link, terms/CORS to re-check before redistribution',
  route:'central_or_manual',rateLimitSec:3600},
 {id:'google_android',name:'Google Android',match:['android','pixel'],
  officialUrl:'https://source.android.com/docs/security/bulletin',feedUrl:'',feedType:'',
  subscriptionUrl:'https://source.android.com/docs/security/bulletin',subscriptionType:'portal',
  status:'subscription_manual',connected:false,verifiedAt:'2026-12-19',licence:'No official RSS verified; bulletin page + manual import',
  route:'subscription_manual',rateLimitSec:86400},
 {id:'adobe',name:'Adobe',match:['adobe','acrobat','reader','photoshop'],
  officialUrl:'https://www.adobe.com/trust/security/bulletins-and-advisories.html',feedUrl:'',feedType:'',
  subscriptionUrl:'https://www.adobe.com/subscription/adobesecuritynotifications.html',subscriptionType:'email',
  status:'subscription_manual',connected:false,verifiedAt:'2026-12-19',licence:'Official email notification; structured feed not verified',
  route:'subscription_manual',rateLimitSec:86400},
 {id:'broadcom_vmware',name:'VMware / Broadcom',match:['vmware','esxi','vsphere','broadcom'],
  officialUrl:'https://support.broadcom.com/web/ecx/security-advisory?segment=VC',feedUrl:'',feedType:'',
  subscriptionUrl:'https://support.broadcom.com/',subscriptionType:'portal_email',
  status:'unverified_manual',connected:false,verifiedAt:'2026-12-19',licence:'No official RSS verified; portal notifications may need entitlement/account',
  route:'subscription_manual',rateLimitSec:86400},
 {id:'fortinet',name:'Fortinet',match:['fortinet','fortigate','fortiap','fortios'],
  officialUrl:'https://www.fortiguard.com/psirt',feedUrl:'https://filestore.fortinet.com/fortiguard/rss/ir.xml',
  feedType:'RSS',subscriptionUrl:'https://www.fortiguard.com/rss-feeds',subscriptionType:'rss',
  status:'feed_parser',connected:true,verifiedAt:'2026-12-19',licence:'Official PSIRT RSS; attribute/link, do not republish full text',
  route:'central_or_manual',rateLimitSec:3600},
 {id:'paloalto',name:'Palo Alto Networks',match:['palo alto','pan-os','globalprotect'],
  officialUrl:'https://security.paloaltonetworks.com/',feedUrl:'https://security.paloaltonetworks.com/rss.xml',
  feedType:'RSS',subscriptionUrl:'https://security.paloaltonetworks.com/',subscriptionType:'rss_email',
  status:'feed_parser',connected:true,verifiedAt:'2026-12-19',licence:'Official advisories RSS; attribute/link',
  route:'central_or_manual',rateLimitSec:3600},
 {id:'cisco',name:'Cisco',match:['cisco','catalyst','meraki'],
  officialUrl:'https://sec.cloudapps.cisco.com/security/center/rss.x?i=44',
  feedUrl:'https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml',
  feedType:'RSS',subscriptionUrl:'https://sec.cloudapps.cisco.com/security/center/rss.x?i=44',subscriptionType:'rss_email',
  status:'feed_parser',connected:true,verifiedAt:'2026-12-19',licence:'Cisco RSS terms require attribution and not publishing full text',
  route:'central_or_manual',rateLimitSec:3600},
 {id:'synology',name:'Synology',match:['synology','diskstation','dsm'],
  officialUrl:'https://www.synology.com/en-us/security/advisory',
  feedUrl:'https://www.synology.com/api/rssfeed/security/en-global',feedType:'RSS',
  subscriptionUrl:'https://www.synology.com/en-us/security/advisory',subscriptionType:'rss',
  status:'feed_parser',connected:true,verifiedAt:'2026-12-19',licence:'Official advisory RSS; attribute/link',
  route:'central_or_manual',rateLimitSec:3600},
 {id:'qnap',name:'QNAP',match:['qnap','qts','qumagie'],
  officialUrl:'https://www.qnap.com/en/security-advisories',
  feedUrl:'https://www.qnap.com/en/security-advisory/feed',feedType:'RSS',
  subscriptionUrl:'https://www.qnap.com/en/security-advisories',subscriptionType:'rss_email',
  status:'feed_parser',connected:true,verifiedAt:'2026-12-19',licence:'Official advisory RSS; attribute/link',
  route:'central_or_manual',rateLimitSec:3600},
 {id:'tplink',name:'TP-Link',match:['tp-link','tplink','omada','deco','archer'],
  officialUrl:'https://www.tp-link.com/hk/landing/security-commitment/',feedUrl:'',feedType:'',
  subscriptionUrl:'https://www.tp-link.com/hk/landing/security-commitment/',subscriptionType:'portal',
  status:'unverified_manual',connected:false,verifiedAt:'2026-12-19',licence:'Official advisory/subscription feed not verified; check model firmware page + manual import',
  route:'subscription_manual',rateLimitSec:86400},
 {id:'ubiquiti',name:'Ubiquiti',match:['ubiquiti','unifi','u6','uap'],
  officialUrl:'https://community.ui.com/releases',
  feedUrl:'https://community.ui.com/rss/releases/Security/f3f45fa2-1784-4594-b48d-28baf317b208',
  feedType:'RSS',subscriptionUrl:'https://community.ui.com/releases',subscriptionType:'rss',
  status:'feed_parser',connected:true,verifiedAt:'2026-12-19',licence:'Official community security RSS found; licence/CORS not fully verified, attribute/link only',
  route:'central_or_manual',rateLimitSec:3600},
 {id:'ubuntu',name:'Ubuntu / Canonical',match:['ubuntu','canonical'],
  officialUrl:'https://ubuntu.com/security/notices',feedUrl:'https://ubuntu.com/security/notices/rss.xml',
  feedType:'RSS',subscriptionUrl:'https://lists.ubuntu.com/mailman/listinfo/ubuntu-security-announce',subscriptionType:'rss_email',
  status:'feed_parser',connected:true,verifiedAt:'2026-12-19',licence:'USN data CC BY-SA 4.0 in existing registry; keep attribution/share-alike caution',
  route:'central_or_manual',rateLimitSec:3600},
 {id:'debian',name:'Debian',match:['debian'],
  officialUrl:'https://www.debian.org/security/',feedUrl:'https://www.debian.org/security/dsa-long',
  feedType:'RSS',subscriptionUrl:'https://lists.debian.org/debian-security-announce/',subscriptionType:'rss_email',
  status:'unverified_manual',connected:false,verifiedAt:'2026-12-19',licence:'Feed/mailing list found; redistribution licence not verified, parser/manual only',
  route:'subscription_manual',rateLimitSec:86400},
 {id:'redhat',name:'Red Hat',match:['red hat','redhat','rhel','centos'],
  officialUrl:'https://access.redhat.com/security/data',
  feedUrl:'https://access.redhat.com/security/data/metrics/rhsa.rss',feedType:'RSS/CSAF',
  subscriptionUrl:'https://access.redhat.com/security/updates/advisory',subscriptionType:'rss_account',
  status:'feed_parser',connected:true,verifiedAt:'2026-12-19',licence:'Security data CC BY 4.0 per official page; RSS covers recent days, poll daily',
  route:'central_or_manual',rateLimitSec:3600},
 {id:'hkcert',name:'HKCERT',match:['hkcert'],
  officialUrl:'https://www.hkcert.org/',feedUrl:'https://www.hkcert.org/getrss/security-bulletin',
  feedType:'RSS',subscriptionUrl:'https://www.hkcert.org/',subscriptionType:'rss',
  status:'feed_parser',connected:true,verifiedAt:'2026-12-19',licence:'HKCERT self-created content CC 3.0 HK; third-party content excluded, attribute/link',
  route:'central_or_manual',rateLimitSec:900}
];
function vendorById(id){
  return VENDOR_REGISTRY.filter(function(v){return v.id===id;})[0]||null;
}
function vendorRecommendations(state){
  state=state||{};
  var hay=[];
  (state.assets||[]).forEach(function(a){
    hay.push([a.vendor,a.model,a.os,a.name,a.type].join(' '));});
  wifiAps(state).forEach(function(ap){hay.push([ap.vendor,ap.model,ap.ssid].join(' '));});
  (state.software||[]).forEach(function(s){hay.push([s.vendor,s.name].join(' '));});
  var text=hay.join('\n').toLowerCase();
  return VENDOR_REGISTRY.map(function(v){
    var hits=v.match.filter(function(m){return text.indexOf(m.toLowerCase())>=0;});
    var always=v.id==='hkcert';
    return {vendor:v,recommended:always||hits.length>0,always:always,
      matchedTerms:hits,reasonKey:always?'vendor_reason_hk':'vendor_reason_assets',
      subscribed:!!(state.vendorSubscriptions&&state.vendorSubscriptions[v.id])};
  }).filter(function(r){return r.recommended;})
    .sort(function(a,b){return (b.always-a.always)||(b.matchedTerms.length-a.matchedTerms.length);});
}
function normalizeVendorAdvisory(raw,vendorId){
  if(!raw||typeof raw!=='object') return null;
  var v=vendorById(vendorId||raw.vendorId)||{};
  var title=String(raw.title||raw.name||raw.id||'').trim();
  if(!title) return null;
  var sev=String(raw.severity||'').toLowerCase();
  if(['critical','high','medium','low'].indexOf(sev)<0){
    var cvss=Number(raw.cvss)||0;
    sev=cvss>=9?'critical':cvss>=7?'high':cvss>=4?'medium':cvss>0?'low':'medium';}
  function arr(x){return Array.isArray(x)?x.map(String):
    (x?String(x).split(/[;,]/).map(function(y){return y.trim();}).filter(Boolean):[]);}
  return {id:String(raw.id||raw.guid||raw.url||title).slice(0,160),
    vendorId:String(vendorId||raw.vendorId||v.id||''),vendor:String(raw.vendor||v.name||''),
    title:title.slice(0,300),date:String(raw.date||raw.published||raw.updated||'').slice(0,10),
    severity:sev,cvss:Number(raw.cvss)||null,
    cves:arr(raw.cves||raw.cve||raw.id).filter(function(x){return /^CVE-/i.test(x);}),
    affectedProducts:arr(raw.affectedProducts||raw.products||raw.product),
    affectedModels:arr(raw.affectedModels||raw.models||raw.model),
    affectedVersions:String(raw.affectedVersions||raw.versions||''),
    fixedVersion:String(raw.fixedVersion||raw.fixVersion||raw.fixed||''),
    url:String(raw.url||raw.link||v.officialUrl||''),source:String(raw.source||v.name||'manual import'),
    summary:String(raw.summary||raw.description||'').slice(0,600),demo:!!raw.demo,
    importedAt:String(raw.importedAt||'')};
}
function decodeXmlText(s){
  return String(s||'').replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g,'$1')
    .replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&quot;/g,'"')
    .replace(/&#39;|&apos;/g,"'").replace(/&amp;/g,'&').replace(/<[^>]+>/g,' ')
    .replace(/\s+/g,' ').trim();
}
function xmlTag(block,tags){
  for(var i=0;i<tags.length;i++){
    var re=new RegExp('<'+tags[i]+'(?:\\s[^>]*)?>([\\s\\S]*?)</'+tags[i]+'>','i');
    var m=String(block).match(re); if(m) return decodeXmlText(m[1]);
    var re2=new RegExp('<'+tags[i]+'[^>]*href=["\']([^"\']+)["\']','i');
    var m2=String(block).match(re2); if(m2) return m2[1];
  }
  return '';
}
function parseVendorFeed(xml,vendorId){
  var text=String(xml||'');
  var blocks=text.split(/<(?:item|entry)(?:\s[^>]*)?>/i).slice(1);
  return blocks.map(function(block){
    var title=xmlTag(block,['title']);
    var link=xmlTag(block,['link']);
    var date=xmlTag(block,['pubDate','published','updated','dc:date']);
    var desc=xmlTag(block,['description','summary','content']);
    var guid=xmlTag(block,['guid','id'])||link||title;
    var cves=(title+' '+desc).match(/CVE-\d{4}-\d{4,}/gi)||[];
    var fixed=(desc.match(/(?:fixed|upgrade to|update to|修補版本|更新到)\s*[:：]?\s*([0-9][0-9A-Za-z._-]*)/i)||[])[1]||'';
    var sev=/critical|嚴重/i.test(title+' '+desc)?'critical':
      /high|高危/i.test(title+' '+desc)?'high':
      /low|低/i.test(title+' '+desc)?'low':'medium';
    return normalizeVendorAdvisory({id:guid,title:title,url:link,date:date?new Date(date).toISOString().slice(0,10):'',
      severity:sev,cves:cves,fixedVersion:fixed,summary:desc,
      source:(vendorById(vendorId)||{}).name||vendorId},vendorId);
  }).filter(Boolean);
}
function parseVendorAdvisoryImport(text,vendorId,filename){
  var raw=String(text||'').trim();
  if(!raw) return [];
  if(raw.charAt(0)==='<') return parseVendorFeed(raw,vendorId);
  if(raw.charAt(0)==='{'||raw.charAt(0)==='['){
    var json=JSON.parse(raw);
    if(json&&json.document&&json.vulnerabilities)
      return parseCSAF(json).map(function(v){return normalizeVendorAdvisory(v,vendorId);}).filter(Boolean);
    if(json&&(json.Vulnerability||json.vulnerabilities)&&vendorId==='microsoft')
      return parseMSRC(json).map(function(v){return normalizeVendorAdvisory(v,vendorId);}).filter(Boolean);
    var list=Array.isArray(json)?json:(json.advisories||json.vendorAdvisories||[json]);
    return list.map(function(x){return normalizeVendorAdvisory(x,vendorId);}).filter(Boolean);
  }
  if(/,/.test(raw.split(/\r?\n/)[0])&&/title/i.test(raw.split(/\r?\n/)[0])){
    var lines=raw.split(/\r?\n/).filter(function(l){return l.trim();});
    var head=splitCsvLine(lines[0]).map(function(h){return h.toLowerCase();});
    return lines.slice(1).map(function(line){
      var cells=splitCsvLine(line),row={};
      head.forEach(function(h,j){row[h]=cells[j]||'';});
      return normalizeVendorAdvisory({id:row.id,title:row.title,date:row.date,severity:row.severity,
        affectedProducts:row.affectedproducts||row.product,affectedModels:row.affectedmodels||row.model,
        fixedVersion:row.fixedversion||row.fixed,url:row.url,summary:row.summary},vendorId);
    }).filter(Boolean);
  }
  return [normalizeVendorAdvisory({title:raw.split(/\r?\n/)[0].slice(0,200),
    summary:raw.slice(0,600),source:'manual text import'},vendorId)].filter(Boolean);
}
function mergeVendorAdvisories(existing,incoming){
  var byKey={},order=[];
  function add(raw){
    var a=normalizeVendorAdvisory(raw,raw&&raw.vendorId); if(!a) return;
    var key=(a.vendorId||a.vendor)+'|'+(a.id||a.url||a.title);
    if(!byKey[key]){byKey[key]=a;order.push(key);}
    else byKey[key]=Object.assign({},byKey[key],a);
  }
  (existing||[]).forEach(add); (incoming||[]).forEach(add);
  return order.map(function(k){return byKey[k];})
    .sort(function(a,b){return String(b.date).localeCompare(String(a.date));});
}
function advisoryMatchesAsset(advisory,asset){
  var hay=[asset.vendor,asset.model,asset.os,asset.name,asset.type].join(' ').toLowerCase();
  var terms=(advisory.affectedModels||[]).concat(advisory.affectedProducts||[]);
  var vendor=vendorById(advisory.vendorId);
  if(!terms.length&&vendor) terms=vendor.match;
  var hits=terms.filter(function(t){
    t=String(t||'').toLowerCase().replace(/\(示範\)/g,'').trim();
    return t.length>=2&&hay.indexOf(t)>=0;});
  if(!hits.length) return null;
  var current=String(asset.firmware||asset.version||'');
  var status='confirm',confidence=hits.length>1?'high':'medium';
  if(advisory.fixedVersion&&current&&/\d/.test(current)){
    status=compareVersions(current,advisory.fixedVersion)<0?'affected':'fixed_or_newer';
    confidence='high';
  }
  return {assetId:asset.id,assetName:asset.name,currentVersion:current,
    fixedVersion:advisory.fixedVersion||'',status:status,confidence:confidence,matchedTerms:hits};
}
function matchVendorAdvisories(state,advisories){
  state=state||{};
  var targets=(state.assets||[]).concat(wifiAps(state).map(function(ap){
    return {id:ap.id,name:ap.ssid,vendor:ap.vendor,model:ap.model,os:'WiFi AP',
      version:ap.firmware||'',firmware:ap.firmware||'',type:'wifi'};}));
  return (advisories||state.vendorAdvisories||[]).map(function(raw){
    var advisory=normalizeVendorAdvisory(raw,raw.vendorId);
    var matches=targets.map(function(a){return advisoryMatchesAsset(advisory,a);}).filter(Boolean);
    var relevant=matches.filter(function(m){return m.status!=='fixed_or_newer';});
    return {advisory:advisory,matches:matches,relevant:relevant.length>0,
      affected:matches.filter(function(m){return m.status==='affected';}),
      confirm:matches.filter(function(m){return m.status==='confirm';}),
      important:advisory.severity==='critical'||advisory.severity==='high'};
  });
}
function vendorAdvisoryReview(state){
  state=state||{};
  var matched=matchVendorAdvisories(state);
  var relevant=matched.filter(function(x){return x.relevant;});
  return {recommendations:vendorRecommendations(state),registry:VENDOR_REGISTRY,
    advisories:matched,relevant:relevant,
    importantRelevant:relevant.filter(function(x){return x.important;}),
    total:matched.length,relevantCount:relevant.length,
    lastChecked:(state.vendorMeta&&state.vendorMeta.lastChecked)||'',
    assetsUploaded:false,manualImport:true};
}
function vendorFetchPlan(state,now){
  state=state||{};
  var settings=clampScheduleSettings(state.scheduleSettings||defaultScheduleSettings(state.orgType));
  var task=settings.tasks.vendor_advisories;
  var interval=Math.max(900,settings.rate.sourceIntervalSec.vendor||3600);
  var recs=vendorRecommendations(state);
  return {task:task,nextRun:nextRun(task,now,'vendor_advisories'),
    previousRun:previousRun(task,now,'vendor_advisories'),
    concurrency:settings.rate.concurrency,downloadKBps:settings.rate.downloadKBps,
    sourceIntervalSec:interval,assetsUploaded:false,
    vendors:recs.map(function(r){
      return {id:r.vendor.id,name:r.vendor.name,status:r.vendor.status,
        connected:r.vendor.connected,feedUrl:r.vendor.feedUrl,
        officialUrl:r.vendor.officialUrl,subscriptionUrl:r.vendor.subscriptionUrl,
        route:r.vendor.route,rateLimitSec:Math.max(interval,r.vendor.rateLimitSec||interval),
        subscribed:r.subscribed};})};
}

/* ---------- v1.6.1 endpoint / patch dates / device health / audit / checklist ---------- */
var ENDPOINT_BRANDS=['Microsoft Defender','Defender for Endpoint','CrowdStrike','SentinelOne','Sophos','ESET','Kaspersky','Trend Micro','Bitdefender','Norton','McAfee','Trellix','Avast','AVG','Malwarebytes','ClamAV','XProtect','Jamf Protect','WithSecure','FortiClient','Palo Alto Cortex','Cylance','Carbon Black'];
function isComputer(a){ return !!a && ['windows','macos','linux','vm','vdi'].indexOf(a.type)>=0 && !/NAS/i.test(a.os||''); }
function daysAgo(date,now){
  if(!date) return null;
  var t=Date.parse(date), n=now?Date.parse(now):Date.now();
  if(isNaN(t)||isNaN(n)) return null;
  return Math.floor((n-t)/864e5);
}
function endpointStatus(a,now){
  if(!isComputer(a)) return {applicable:false,status:'na',band:'na',issues:[],product:'',coverage:false};
  var ep=normalizeEndpoint(a.endpoint,a), issues=[];
  var has=!!ep.product || ep.realtime===true || (a.checks&&a.checks.antivirus===true);
  var defAge=daysAgo(ep.definitionsDate,now);
  var licDays=ep.licenceUntil? -daysAgo(ep.licenceUntil,now) : null;
  if(!has) issues.push('missing');
  if(has&&ep.realtime===false) issues.push('realtime_off');
  if(has&&ep.realtime==null) issues.push('realtime_unknown');
  if(has&&defAge!=null&&defAge>7) issues.push('definitions_old');
  if(has&&defAge==null&&ep.product) issues.push('definitions_unknown');
  if(licDays!=null&&licDays<0) issues.push('licence_expired');
  else if(licDays!=null&&licDays<=30) issues.push('licence_expiring');
  var status=!has?'missing':(issues.indexOf('realtime_off')>=0||issues.indexOf('licence_expired')>=0||defAge>30)?'red':(issues.length?'yellow':'green');
  return {applicable:true,status:status,band:status==='green'?'green':(status==='yellow'?'yellow':'red'),
    issues:issues,product:ep.product,vendor:ep.vendor,realtime:ep.realtime,edr:ep.edr,
    definitionsDate:ep.definitionsDate,definitionsAgeDays:defAge,licenceUntil:ep.licenceUntil,
    licenceDaysLeft:licDays,source:ep.source,coverage:has};
}
function patchInfo(a,now){
  var hist=normalizePatchHistory(a&&a.patchHistory);
  var last=(hist[0]&&hist[0].date)||String((a&&a.lastPatchDate)||'').slice(0,10);
  var age=daysAgo(last,now);
  var band=!isComputer(a)?'na':(age==null?'unknown':(age<=35?'green':(age<=90?'yellow':'red')));
  return {applicable:isComputer(a),lastDate:last,daysAgo:age,band:band,history:hist,
    latest:hist[0]||(last?{id:'',title:'',date:last}:null),count:hist.length};
}
function deviceHealth(a,state,now){
  state=state||{}; var ep=endpointStatus(a,now), pi=patchInfo(a,now), c=a.checks||{}, factors=[];
  function ded(code,points){ if(points>0) factors.push({code:code,points:points}); }
  if(ep.applicable){ if(ep.status==='missing')ded('endpoint_missing',15);
    else { if(ep.issues.indexOf('realtime_off')>=0)ded('endpoint_realtime_off',12);
      if(ep.issues.indexOf('definitions_old')>=0)ded('endpoint_definitions_old',8);
      if(ep.issues.indexOf('licence_expired')>=0)ded('endpoint_licence_expired',8);
      if(ep.band==='yellow'&&!factors.length)ded('endpoint_unknown',4); } }
  if(pi.applicable){ if(pi.band==='red')ded('patch_stale',15); else if(pi.band==='yellow')ded('patch_aging',8); else if(pi.band==='unknown')ded('patch_unknown',8); }
  if(c.eol)ded('eol_os',15);
  if(a.supportUntil&&daysAgo(a.supportUntil,now)>0&&!c.eol)ded('support_ended',12);
  if(c.firewall===false)ded('firewall_off',10);
  if(c.encryption===false&&isComputer(a))ded('no_encryption',5);
  if(c.backup===false)ded('no_backup',8);
  if(a.diskFreePct!=null){ if(a.diskFreePct<10)ded('disk_low',12); else if(a.diskFreePct<20)ded('disk_tight',6); }
  if(a.memoryPct!=null&&a.memoryPct>90)ded('memory_high',6); else if(a.memoryPct!=null&&a.memoryPct>80)ded('memory_high',3);
  if(a.cpuPct!=null&&a.cpuPct>90)ded('cpu_high',6); else if(a.cpuPct!=null&&a.cpuPct>80)ded('cpu_high',3);
  if(a.batteryHealthPct!=null){ if(a.batteryHealthPct<70)ded('battery_low',6); else if(a.batteryHealthPct<80)ded('battery_low',3); }
  if(a.uptimeDays!=null){ if(a.uptimeDays>30)ded('uptime_long',6); else if(a.uptimeDays>14)ded('uptime_long',3); }
  var vulnPts=0; (state.vulns||[]).forEach(function(v){ if((v.assetIds||[]).indexOf(a.id)>=0) vulnPts+=SEV_DEDUCT[vulnSeverity(v)]; });
  ded('vuln',Math.min(30,vulnPts));
  var total=factors.reduce(function(n,f){return n+f.points;},0);
  var score=clamp(100-total,0,100);
  var rm=typeof roomById==='function'?roomById(state,assetRoomId(state,a)):null;
  return {assetId:a.id,name:a.name,type:a.type,os:a.os,version:a.version,roomId:a.roomId||'',
    roomName:rm?rm.name:'',vlanId:a.vlanId||'',score:score,band:scoreBand(score),
    endpoint:ep,patch:pi,supportUntil:a.supportUntil||'',eol:!!c.eol,
    diskFreePct:a.diskFreePct==null?null:Number(a.diskFreePct),
    memoryPct:a.memoryPct==null?null:Number(a.memoryPct),cpuPct:a.cpuPct==null?null:Number(a.cpuPct),
    batteryHealthPct:a.batteryHealthPct==null?null:Number(a.batteryHealthPct),
    uptimeDays:a.uptimeDays==null?null:Number(a.uptimeDays),
    backup:c.backup,lastBackup:a.lastBackup||'',factors:factors.sort(function(x,y){return y.points-x.points;})};
}
function healthReview(state,opts){
  state=state||{}; opts=opts||{};
  var rows=(state.assets||[]).filter(isComputer).map(function(a){return deviceHealth(a,state,opts.now);});
  if(opts.roomId) rows=rows.filter(function(r){return r.roomId===opts.roomId;});
  if(opts.vlanId) rows=rows.filter(function(r){return String(r.vlanId)===String(opts.vlanId);});
  rows.sort(function(a,b){return a.score-b.score;});
  var covered=rows.filter(function(r){return r.endpoint.coverage;}).length;
  return {rows:rows,worst10:rows.slice(0,10),total:rows.length,
    endpointCovered:covered,endpointCoveragePct:rows.length?Math.round(covered/rows.length*100):null,
    noEndpoint:rows.filter(function(r){return r.endpoint.status==='missing';}),
    patchStale:rows.filter(function(r){return r.patch.band==='red'||r.patch.band==='unknown';}),
    avgScore:rows.length?Math.round(rows.reduce(function(n,r){return n+r.score;},0)/rows.length):null};
}
function hashText(str){ /* cyrb53 checksum for tamper-evidence labelling (not a signature) */
  var h1=0xdeadbeef,h2=0x41c6ce57;
  for(var i=0;i<str.length;i++){var ch=str.charCodeAt(i);
    h1=Math.imul(h1^ch,2654435761); h2=Math.imul(h2^ch,1597334677);}
  h1=Math.imul(h1^(h1>>>16),2246822507)^Math.imul(h2^(h2>>>13),3266489909);
  h2=Math.imul(h2^(h2>>>16),2246822507)^Math.imul(h1^(h1>>>13),3266489909);
  return ('0000000'+(h2>>>0).toString(16)).slice(-8)+('0000000'+(h1>>>0).toString(16)).slice(-8);
}
function auditControls(state){
  var h=healthReview(state), acct=typeof accountReview==='function'?accountReview(state):{};
  var bk=typeof backupScheduleReview==='function'?backupScheduleReview(state):{};
  function st(ok,partial){ return ok?'met':(partial?'partial':'gap'); }
  return [
   {framework:'PDPO',control:'DPP4 security safeguards',status:st(h.endpointCoveragePct>=90,h.endpointCoveragePct>=50),evidence:'endpoint_coverage'},
   {framework:'PDPO',control:'Access control & MFA',status:st(acct.mfaCoverage>=90,acct.mfaCoverage>=50),evidence:'accounts_mfa'},
   {framework:'ISO27001',control:'A.8.7 Protection against malware',status:st(h.endpointCoveragePct>=90,h.endpointCoveragePct>=50),evidence:'endpoint_coverage'},
   {framework:'ISO27001',control:'A.8.8 Technical vulnerabilities',status:st(!h.patchStale.length,h.patchStale.length<=2),evidence:'patch_dates'},
   {framework:'ISO27001',control:'A.8.13 Information backup',status:st(bk.scheduled>0&&!bk.overdueCount,bk.scheduled>0),evidence:'backup_records'},
   {framework:'ISO27001',control:'A.5.15 Access control',status:st(acct.mfaCoverage>=90,acct.mfaCoverage>=50),evidence:'accounts_mfa'},
   {framework:'CIS',control:'CIS 2 Software inventory',status:st((state.software||[]).length>0,(state.assets||[]).length>0),evidence:'asset_inventory'},
   {framework:'CIS',control:'CIS 7 Vulnerability management',status:st((state.vulns||[]).length>=0&&!h.patchStale.length,true),evidence:'patch_dates'},
   {framework:'CIS',control:'CIS 10 Malware defenses',status:st(h.endpointCoveragePct>=90,h.endpointCoveragePct>=50),evidence:'endpoint_coverage'},
   {framework:'CIS',control:'CIS 11 Data recovery',status:st(bk.scheduled>0&&!bk.overdueCount,bk.scheduled>0),evidence:'backup_records'}];
}
function auditSample(state,n,seed){
  var list=(state.assets||[]).filter(isComputer).slice();
  var s=Number(seed)||42;
  function rnd(){ s=(s*1103515245+12345)%2147483648; return s/2147483648; }
  for(var i=list.length-1;i>0;i--){var j=Math.floor(rnd()*(i+1));var t=list[i];list[i]=list[j];list[j]=t;}
  return list.slice(0,Math.max(1,Math.min(n||5,list.length||1))).map(function(a){
    var h=deviceHealth(a,state);
    return {assetId:a.id,name:a.name,roomId:a.roomId||'',vlanId:a.vlanId||'',
      score:h.score,endpoint:h.endpoint.product||'',lastPatchDate:h.patch.lastDate};});
}
function auditPack(state,opts){
  state=state||{}; opts=opts||{};
  var h=healthReview(state);
  var pack={generatedAt:new Date().toISOString(),version:VERSION,demo:!!state.demo,
    disclaimer:'self_assessment_not_certification',
    evidence:{assetCount:(state.assets||[]).length,computerCount:h.total,
      endpointCoveragePct:h.endpointCoveragePct,noEndpointCount:h.noEndpoint.length,
      patchStaleCount:h.patchStale.length,
      backup:typeof backupScheduleReview==='function'?backupScheduleReview(state):null,
      accounts:typeof accountReview==='function'?accountReview(state):null,
      policies:['password_mfa','byod','leaver','supplier'],
      remediationOpen:allFindings(state).length,
      incidents:(state.incidents||[]).length},
    deviceHealth:h.rows,controls:auditControls(state),
    findings:allFindings(state).slice(0,100).map(function(f){
      var asg=(state.assignments||{})[f.code+':'+f.assetId]||{};
      return {code:f.code,severity:f.severity,assetId:f.assetId,assetName:f.assetName||'',
        owner:asg.owner||asg.dept||'',due:asg.due||'',status:asg.status||'open'};}),
    sample:auditSample(state,opts.sampleSize||5,opts.seed||42)};
  pack.checksum=hashText(JSON.stringify(pack));
  return stripSecrets(pack);
}
var CHECKLIST_ITEMS=['system','software','config','network','vlan','multi_network_wifi','cloud','website','virtualization','endpoint','patch_dates','device_health','backup','accounts_mfa','vendor_advisories','vuln_db','audit_evidence'];
function comprehensiveChecklist(state){
  state=state||{}; var assets=state.assets||[], h=healthReview(state);
  var has=function(fn){return assets.some(fn);};
  var cov={};
  cov.system=has(function(a){return !!a.os;});
  cov.software=(state.software||[]).length>0||has(function(a){return a.softwareCount!=null;});
  cov.config=has(function(a){return a.checks&&(a.checks.firewall!=null||a.checks.encryption!=null);});
  cov.network=has(function(a){return a.type==='network'||(a.checks&&(a.checks.openPorts||[]).length);});
  cov.vlan=has(function(a){return !!a.vlanId;})||(state.vlans||[]).length>0;
  cov.multi_network_wifi=(typeof wifiAps==='function'&&wifiAps(state).length>0)||(state.networks||[]).length>0;
  cov.cloud=has(function(a){return a.type==='cloud';})||(state.cloudSnapshots||[]).length>0;
  cov.website=has(function(a){return a.type==='web';})||(state.domains||[]).length>0;
  cov.virtualization=has(function(a){return ['host','vm','container','vdi'].indexOf(a.type)>=0;});
  cov.endpoint=h.total>0&&h.endpointCovered>0;
  cov.patch_dates=h.rows.some(function(r){return !!r.patch.lastDate;});
  cov.device_health=h.total>0;
  cov.backup=has(function(a){return a.checks&&a.checks.backup!=null;})||(state.backupSchedules||[]).length>0;
  cov.accounts_mfa=has(function(a){return a.checks&&a.checks.mfa!=null;})||(state.accounts||[]).length>0;
  cov.vendor_advisories=(state.vendorAdvisories||[]).length>0;
  cov.vuln_db=(state.vulns||[]).length>0||!!(state.intelMeta&&state.intelMeta.lastSuccess);
  cov.audit_evidence=assets.length>0;
  var items=CHECKLIST_ITEMS.map(function(id){
    return {id:id,covered:!!cov[id],how:'checklist_how_'+id};});
  var done=items.filter(function(i){return i.covered;}).length;
  return {items:items,covered:done,total:items.length,
    pct:Math.round(done/items.length*100),
    uncovered:items.filter(function(i){return !i.covered;})};
}

var REPORT_TYPES=['simple','pro','followup','device_health','endpoint_coverage','patch_dates','rooms_vlan_networks','virtualization','backup','audit_evidence','budget','weekly_monthly_trend'];
function reportTypeData(state,type,opts){
  opts=opts||{}; var h=healthReview(state);
  if(type==='device_health') return {type:type,rows:h.rows,worst10:h.worst10,avgScore:h.avgScore};
  if(type==='endpoint_coverage') return {type:type,coveragePct:h.endpointCoveragePct,covered:h.endpointCovered,total:h.total,noEndpoint:h.noEndpoint,rows:h.rows};
  if(type==='patch_dates') return {type:type,rows:h.rows.map(function(r){return {name:r.name,lastPatchDate:r.patch.lastDate,daysAgo:r.patch.daysAgo,band:r.patch.band,history:r.patch.history};}),stale:h.patchStale};
  if(type==='rooms_vlan_networks') return {type:type,rooms:roomSummary(state),vlan:vlanReview(state),networks:networkReview(state)};
  if(type==='virtualization') return {type:type,data:virtualizationReview(state)};
  if(type==='backup') return {type:type,schedules:backupScheduleReview(state),review:backupReview(state)};
  if(type==='audit_evidence') return {type:type,pack:auditPack(state,opts)};
  if(type==='budget') return {type:type,data:assetLifecycle(state)};
  if(type==='weekly_monthly_trend') return {type:type,weekly:weeklySummary(state),trend:trendReview(state),history:(state.scanHistory||[]).slice(-30)};
  return {type:type,data:reportData(state,type==='pro'?'pro':(type==='followup'?'followup':'simple'),opts)};
}
function saveReportRecord(state,type,opts){
  opts=opts||{}; state.reportLibrary=state.reportLibrary||[];
  var rec={id:'rep-'+Date.now().toString(36)+'-'+state.reportLibrary.length,type:type,
    generatedAt:new Date().toISOString(),masked:!!opts.mask,demo:!!state.demo,
    score:overallScore(state),storage:opts.central?'central_intranet':'local_device',
    checksum:hashText(JSON.stringify(reportTypeData(state,type,opts)))};
  state.reportLibrary.push(rec);
  return pruneReports(state,opts.retentionDays||365);
}
function searchReports(state,query,type){
  var q=String(query||'').toLowerCase();
  return (state.reportLibrary||[]).filter(function(r){
    return (!type||r.type===type)&&(!q||(r.type+' '+r.generatedAt+' '+r.id).toLowerCase().indexOf(q)>=0);
  }).slice().sort(function(a,b){return b.generatedAt.localeCompare(a.generatedAt);});
}
function pruneReports(state,retentionDays){
  var cutoff=Date.now()-(retentionDays||365)*864e5;
  var before=(state.reportLibrary||[]).length;
  state.reportLibrary=(state.reportLibrary||[]).filter(function(r){return Date.parse(r.generatedAt)>=cutoff;});
  return {kept:state.reportLibrary.length,removed:before-state.reportLibrary.length,retentionDays:retentionDays||365};
}

/* ---------- v1.7.0 public onboarding / sharing / labels / offline pack / performance ---------- */
/* QR encoder: JS port of server/qr.py (byte mode, ECC M, v1-6, fixed mask 0).
   Same algorithm as the central server so labels match; capacity ~106 bytes. */
var QR_ECC=[-1,10,16,26,18,24,16], QR_BLOCKS=[-1,1,1,1,2,2,4],
  QR_ALIGN=[[],[],[6,18],[6,22],[6,26],[6,30],[6,34]];
function qrRawModules(ver){var r=(16*ver+128)*ver+64;
  if(ver>=2){var n=Math.floor(ver/7)+2;r-=(25*n-10)*n-55;if(ver>=7)r-=36;}return r;}
function qrDataCodewords(ver){return Math.floor(qrRawModules(ver)/8)-QR_ECC[ver]*QR_BLOCKS[ver];}
function qrGfMul(x,y){var z=0;for(var i=7;i>=0;i--){z=(z<<1)^((z>>7)*0x11D);if((y>>i)&1)z^=x;}return z;}
function qrRsDivisor(deg){var result=[];for(var i=0;i<deg-1;i++)result.push(0);result.push(1);var root=1;
  for(var j=0;j<deg;j++){for(var k=0;k<result.length;k++){result[k]=qrGfMul(result[k],root);
    if(k+1<result.length)result[k]^=result[k+1];}root=qrGfMul(root,0x02);}return result;}
function qrRsRemainder(data,div){var result=div.map(function(){return 0;});
  data.forEach(function(b){var factor=b^result.shift();result.push(0);
    div.forEach(function(d,i){result[i]^=qrGfMul(d,factor);});});return result;}
function qrUtf8(text){var out=[];var s=unescape(encodeURIComponent(String(text)));
  for(var i=0;i<s.length;i++)out.push(s.charCodeAt(i));return out;}
function qrEncode(text){
  var data=qrUtf8(text),ver=null,v;
  for(v=1;v<7;v++){if(4+8+data.length*8<=qrDataCodewords(v)*8){ver=v;break;}}
  if(ver===null)return null;
  var bits=[];function put(val,n){for(var i=n-1;i>=0;i--)bits.push((val>>i)&1);}
  put(4,4);put(data.length,8);data.forEach(function(b){put(b,8);});
  var cap=qrDataCodewords(ver)*8;
  put(0,Math.min(4,cap-bits.length));
  while(bits.length%8)bits.push(0);
  var pad=[0xEC,0x11],pi=0;
  while(bits.length<cap){put(pad[pi%2],8);pi++;}
  var codewords=[];for(var i=0;i<bits.length;i+=8){
    var cw=0;for(var j=0;j<8;j++)cw=(cw<<1)|bits[i+j];codewords.push(cw);}
  var numBlocks=QR_BLOCKS[ver],eccLen=QR_ECC[ver],totalCw=Math.floor(qrRawModules(ver)/8);
  var shortLen=Math.floor(totalCw/numBlocks),longBlocks=totalCw%numBlocks;
  var blocks=[],k=0,div=qrRsDivisor(eccLen);
  for(var bi=0;bi<numBlocks;bi++){
    var datLen=shortLen-eccLen+(bi>=numBlocks-longBlocks?1:0);
    var block=codewords.slice(k,k+datLen);k+=datLen;
    blocks.push(block.concat(qrRsRemainder(block,div)));}
  var result=[],maxLen=Math.max.apply(null,blocks.map(function(b){return b.length;}));
  for(var ri=0;ri<maxLen;ri++)blocks.forEach(function(b){if(ri<b.length)result.push(b[ri]);});
  return qrDraw(ver,result);
}
function qrDraw(ver,codewords){
  var size=ver*4+17,mod=[],y,x;
  for(y=0;y<size;y++){mod.push([]);for(x=0;x<size;x++)mod[y].push(null);}
  function setf(xx,yy,v){if(xx>=0&&xx<size&&yy>=0&&yy<size)mod[yy][xx]=v;}
  for(var i=0;i<size;i++){setf(6,i,i%2===0);setf(i,6,i%2===0);}
  function finder(cx,cy){for(var dy=-4;dy<=4;dy++)for(var dx=-4;dx<=4;dx++){
    var xx=cx+dx,yy=cy+dy;
    if(xx>=0&&xx<size&&yy>=0&&yy<size){var d=Math.max(Math.abs(dx),Math.abs(dy));
      mod[yy][xx]=(d!==2&&d!==4);}}}
  finder(3,3);finder(size-4,3);finder(3,size-4);
  var centers=QR_ALIGN[ver];
  centers.forEach(function(cy){centers.forEach(function(cx){
    if((cx===centers[0]&&cy===centers[0])||(cx===centers[0]&&cy===centers[centers.length-1])||
       (cx===centers[centers.length-1]&&cy===centers[0]))return;
    for(var dy=-2;dy<=2;dy++)for(var dx=-2;dx<=2;dx++)
      mod[cy+dy][cx+dx]=(Math.max(Math.abs(dx),Math.abs(dy))!==1);});});
  for(i=0;i<6;i++){setf(8,i,false);setf(i,8,false);}
  setf(8,7,false);setf(8,8,false);setf(7,8,false);
  for(i=0;i<8;i++){setf(size-1-i,8,false);setf(8,size-1-i,false);}
  setf(8,size-8,true);
  var bits=[];codewords.forEach(function(b){for(var j=7;j>=0;j--)bits.push((b>>j)&1);});
  var idx=0,right=size-1;
  while(right>=1){
    if(right===6)right=5;
    for(var vert=0;vert<size;vert++)for(var jj=0;jj<2;jj++){
      var xx2=right-jj,upward=(Math.floor((right+1)/2)%2)===0;
      var yy2=upward?vert:size-1-vert;
      if(mod[yy2][xx2]===null){
        var bit=idx<bits.length?bits[idx]:0;idx++;
        if((xx2+yy2)%2===0)bit^=1;
        mod[yy2][xx2]=!!bit;}}
    right-=2;}
  var rem=0;for(i=0;i<10;i++)rem=(rem<<1)^((rem>>9)*0x537);
  var fmt=rem^0x5412;
  function getbit(vv,ii){return ((vv>>ii)&1)!==0;}
  for(i=0;i<6;i++)setf(8,i,getbit(fmt,i));
  setf(8,7,getbit(fmt,6));setf(8,8,getbit(fmt,7));setf(7,8,getbit(fmt,8));
  for(i=9;i<15;i++)setf(14-i,8,getbit(fmt,i));
  for(i=0;i<8;i++)setf(size-1-i,8,getbit(fmt,i));
  for(i=8;i<15;i++)setf(8,size-15+i,getbit(fmt,i));
  setf(8,size-8,true);
  return mod;
}
function qrSvg(text,scale,border){
  var mod=qrEncode(text);if(!mod)return '';
  scale=scale||8;border=border==null?4:border;
  var size=mod.length,dim=(size+border*2)*scale,rects=[];
  mod.forEach(function(row,yy){row.forEach(function(v,xx){
    if(v)rects.push('<rect x="'+((xx+border)*scale)+'" y="'+((yy+border)*scale)+
      '" width="'+scale+'" height="'+scale+'"/>');});});
  return '<svg xmlns="http://www.w3.org/2000/svg" width="'+dim+'" height="'+dim+
    '" viewBox="0 0 '+dim+' '+dim+'" role="img" aria-label="QR"><rect width="'+dim+
    '" height="'+dim+'" fill="#fff"/><g fill="#000">'+rects.join('')+'</g></svg>';
}

/* Public onboarding: no registration, demo in one click, honest boundaries. */
var ONBOARD_STEPS=[
 {id:'demo',tab:'home'},{id:'scan',tab:'scan'},{id:'top3',tab:'home'},
 {id:'collector',tab:'help'},{id:'report',tab:'report'},{id:'own',tab:'assets'}];
function onboardingReview(state){
  state=state||{};
  return {steps:ONBOARD_STEPS,registrationRequired:false,uploadsData:false,
    demoLoaded:!!state.demo,assetCount:(state.assets||[]).length,
    honestKeys:['onb_no_register','onb_local_only','onb_demo_labelled','onb_authorised_only']};
}
var COLLECTOR_GUIDES=[
 {os:'windows',file:'collectors/Collect-Windows.ps1',
  command:'powershell -ExecutionPolicy Bypass -File collectors\\Collect-Windows.ps1',
  steps:['col_step_download','col_step_read','col_step_run_win','col_step_import']},
 {os:'linux',file:'collectors/collect_linux.py',
  command:'python3 collectors/collect_linux.py',
  steps:['col_step_download','col_step_read','col_step_run_linux','col_step_import']},
 {os:'macos',file:'collectors/collect_macos.sh',
  command:'sh collectors/collect_macos.sh',
  steps:['col_step_download','col_step_read','col_step_run_macos','col_step_import']}];
function collectorGuide(os,baseUrl){
  var g=COLLECTOR_GUIDES.filter(function(x){return x.os===os;})[0]||COLLECTOR_GUIDES[0];
  var url=baseUrl?String(baseUrl).replace(/\/?$/,'/')+g.file:'';
  return {os:g.os,file:g.file,command:g.command,steps:g.steps,downloadUrl:url,
    qrSvg:url?qrSvg(url):'',readOnly:true,uploads:false,
    networkLabelHint:'net-lan-staff'};
}

/* Board/funder share pack: aggregates only, no internal detail. */
function sharePack(state,opts){
  opts=opts||{};state=state||{};
  var sc=securityScore(state),sum=summarizeScan(state);
  var cats=sc.categoryOrder.map(function(id){
    return {id:id,score:sc.categories[id].score,weight:sc.categories[id].weight};});
  var byType={};(state.assets||[]).forEach(function(a){byType[a.type]=(byType[a.type]||0)+1;});
  var nets=networkReview(state);
  var pack={app:'ShieldPostureHK',kind:'board-share-pack',version:VERSION,
    generatedAt:new Date().toISOString(),demo:!!state.demo,orgType:state.orgType||'company',
    score:sc.score,grade:sc.grade,confidence:sc.confidence.level,
    assetCount:(state.assets||[]).length,assetsByType:byType,
    counts:sum.counts,totalFindings:sum.total,categories:cats,
    weakestCategories:sc.weakest.map(function(c){return {id:c.id,score:c.score};}),
    improvements:sc.improvements.slice(0,5).map(function(x){
      return {action:x.action,estimatedGain:x.estimatedGain,projectedScore:x.projectedScore};}),
    networkCount:nets.total,networkAggregate:nets.aggregateScore,
    uncoveredNetworks:nets.uncovered.length,
    kevCount:(state.vulns||[]).filter(function(v){return v.kev;}).length,
    trend:(state.history||[]).slice(-12).map(function(h){return {date:h.date,score:h.score};}),
    containsInternalDetail:false,containsSecrets:false,
    disclaimerKeys:['share_disclaimer','score_method_note','centre_honest']};
  pack.leaks=sharePackLeaks(pack,state);
  return pack;
}
function sharePackLeaks(pack,state){
  var text=JSON.stringify(pack),leaks=[];
  (state.assets||[]).forEach(function(a){
    [a.host,a.name].forEach(function(v){
      if(v&&String(v).length>=4&&text.indexOf(String(v))>=0)leaks.push(String(v));});});
  wifiAps(state).forEach(function(ap){
    if(ap.ssid&&text.indexOf(ap.ssid)>=0)leaks.push(ap.ssid);
    if(ap.bssid&&text.indexOf(ap.bssid)>=0)leaks.push(ap.bssid);});
  (state.rooms||[]).forEach(function(r){
    if(r.name&&String(r.name).length>=3&&text.indexOf(r.name)>=0)leaks.push(r.name);});
  effectiveNetworks(state).forEach(function(n){
    if(n.subnet&&text.indexOf(n.subnet)>=0)leaks.push(n.subnet);
    if(n.ssid&&text.indexOf(n.ssid)>=0)leaks.push(n.ssid);});
  return leaks.filter(function(v,i){return leaks.indexOf(v)===i;});
}

/* Patch work orders for outsourced IT: CSV/print, approval stays with owner. */
function workOrders(state,opts){
  opts=opts||{};state=state||{};
  var byId={};(state.assets||[]).forEach(function(a){byId[a.id]=a;});
  var sla=slaReview(state,opts.today);
  var dueByKey={};(sla.rows||[]).forEach(function(it){
    if(it.signature)dueByKey[it.signature]=it.due||'';});
  var orders=[],n=0;
  patchPlan(state).forEach(function(b){
    b.items.forEach(function(f,i){
      n++;
      var a=byId[f.assetId]||{};
      var rm=a.id?roomById(state,assetRoomId(state,a)):null;
      var key=b.id+':'+f.code+':'+f.assetId+':'+i;
      orders.push({id:'WO-'+String(n).padStart(3,'0'),batch:b.id,windowKey:b.windowKey,
        severity:f.severity,code:f.code,title:f.title||'',
        assetId:f.assetId,assetName:opts.mask?maskValue(a.name||f.assetName||''):(a.name||f.assetName||''),
        host:opts.mask?maskValue(a.host||''):(a.host||''),
        room:rm?(opts.mask?maskValue(rm.name):rm.name):'',
        owner:(state.assignments&&state.assignments[f.assetId])||a.owner||'',
        due:dueByKey[findingSignature(f)]||'',
        effortMins:f.effortMins||30,reboot:needsReboot(f,a),
        steps:f.command||fixCommand(f,a),
        approved:!!(state.patchApproved&&state.patchApproved[key]),
        status:(state.patchApproved&&state.patchApproved[key])?'approved':'awaiting_approval',
        verifyKey:'wo_verify'});});});
  return {orders:orders,total:orders.length,
    totalMins:orders.reduce(function(s,o){return s+o.effortMins;},0),
    autoExecute:false,approvalRequired:true};
}
function workOrderCsvRows(state,opts){
  var rows=[['work_order','batch','severity','code','asset','host','room','owner','due',
    'effort_mins','reboot','status','steps']];
  workOrders(state,opts).orders.forEach(function(o){
    rows.push([o.id,o.batch,o.severity,o.code,o.assetName,o.host,o.room,o.owner,o.due,
      o.effortMins,o.reboot?'yes':'no',o.status,o.steps]);});
  return rows;
}

/* Asset QR label: opens local/intranet page only, nothing uploaded. */
function assetLabel(state,assetId,baseUrl){
  state=state||{};
  var a=(state.assets||[]).filter(function(x){return x.id===assetId;})[0];
  if(!a)return null;
  var base=String(baseUrl||'').split('#')[0].split('?')[0];
  var payload=base?base+'#asset='+encodeURIComponent(a.id):'shieldposture:asset/'+a.id;
  var svg=qrSvg(payload);
  var rm=roomById(state,assetRoomId(state,a));
  return {assetId:a.id,name:a.name,type:a.type,os:a.os,version:a.version,
    score:Math.round(assetScore(a,state.vulns)),band:scoreBand(assetScore(a,state.vulns)),
    lastSeen:a.lastSeen||'',room:rm?rm.name:'',owner:a.owner||'',
    payload:payload,qrSvg:svg,qrTooLong:!svg,uploads:false,
    noteKey:'label_note'};
}
function assetLabels(state,baseUrl,limit){
  return (state.assets||[]).slice(0,limit||60).map(function(a){
    return assetLabel(state,a.id,baseUrl);}).filter(Boolean);
}

/* Offline intel pack v2: central machine builds, branch imports, no upload. */
function offlineIntelPack(state){
  state=state||{};
  var base=intelOfflinePack(state);
  return {app:'ShieldPostureHK',kind:'offline-intel-pack',packVersion:3,version:VERSION,
    dashboard:intelFreshnessDashboard(state),indexStats:getVulnIndex(state.vulns||[]).index.stats,
    generatedAt:new Date().toISOString(),
    vulns:base.vulns||state.vulns||[],
    vendorAdvisories:state.vendorAdvisories||[],
    intelMeta:state.intelMeta||null,
    sources:(base.sources||{}),
    vendorRegistry:VENDOR_REGISTRY.map(function(v){
      return {id:v.id,name:v.name,status:v.status,connected:v.connected,
        officialUrl:v.officialUrl,feedUrl:v.feedUrl,verifiedAt:v.verifiedAt,
        licence:v.licence};}),
    containsAssets:false,containsSecrets:false,
    noteKey:'offline_pack_note'};
}
function importOfflineIntelPack(state,pack){
  if(!pack||pack.kind!=='offline-intel-pack')return {ok:false,error:'not_offline_intel_pack'};
  var before=(state.vulns||[]).length;
  var newerSources={};
  Object.keys(pack.sources||{}).forEach(function(id){
    var cur=(state.intelSources||{})[id]||{}, inc=pack.sources[id]||{};
    if(!cur.fetchedAt||(inc.fetchedAt&&inc.fetchedAt>=cur.fetchedAt)) newerSources[id]=inc;});
  var r=importIntelPack(state,{kind:'intel-offline-pack',vulns:pack.vulns||[],sources:newerSources});
  _vulnIndexCache={key:'',index:null};
  addLog(state,{category:'import',action:'offline_intel_pack_import',actor:'admin',
    result:'success',detail:'pack v'+(pack.packVersion||2)+' vulns='+(pack.vulns||[]).length,
    source:'offline_pack'});
  var advBefore=(state.vendorAdvisories||[]).length;
  state.vendorAdvisories=mergeVendorAdvisories(state.vendorAdvisories||[],
    pack.vendorAdvisories||[]);
  return {ok:true,vulnsBefore:before,vulnsAfter:(state.vulns||[]).length,
    advisoriesAdded:state.vendorAdvisories.length-advBefore,
    intel:r,assetsUploaded:false};
}

/* Performance: pagination is the virtualisation equivalent for tables. */
function paginate(items,page,pageSize){
  items=items||[];pageSize=Math.max(5,Math.min(100,pageSize||20));
  var pages=Math.max(1,Math.ceil(items.length/pageSize));
  page=Math.max(1,Math.min(pages,page||1));
  return {items:items.slice((page-1)*pageSize,page*pageSize),
    page:page,pages:pages,total:items.length,pageSize:pageSize,
    rendered:Math.min(pageSize,items.length)};
}
function perfReview(state){
  state=state||{};
  var n=(state.assets||[]).length;
  return {assetCount:n,pageSize:20,pages:Math.max(1,Math.ceil(n/20)),
    strategy:'pagination',rendersAllRows:false,
    noteKey:'perf_note'};
}
function accessibilityReview(state){
  state=state||{};var s=state.settings||{};
  var checks=[
   {id:'font_sizes',ok:true},{id:'high_contrast',ok:true},
   {id:'reduce_motion',ok:true},{id:'read_aloud',ok:true},
   {id:'keyboard',ok:true},{id:'screen_reader_labels',ok:true},
   {id:'touch_targets',ok:true},{id:'focus_visible',ok:true},
   {id:'skip_link',ok:true},{id:'no_ads',ok:true},
   {id:'colour_not_only',ok:true}];
  return {checks:checks,passed:checks.filter(function(c){return c.ok;}).length,
    total:checks.length,settings:{font:s.font||'normal',contrast:!!s.contrast,
    motion:!!s.motion},noteKey:'a11y_note',wcagClaim:false};
}

/* ---------- v1.8.0 multi-site / AI defence+ / governance / calendar ---------- */
function siteSummaryFile(state,siteName){
  var p=sharePack(state);
  return {app:'ShieldPostureHK',kind:'site-summary',version:VERSION,
    site:String(siteName||'').slice(0,80)||'site',
    generatedAt:p.generatedAt,demo:p.demo,orgType:p.orgType,
    score:p.score,grade:p.grade,confidence:p.confidence,
    assetCount:p.assetCount,counts:p.counts,totalFindings:p.totalFindings,
    categories:p.categories,weakestCategories:p.weakestCategories,
    networkCount:p.networkCount,uncoveredNetworks:p.uncoveredNetworks,
    kevCount:p.kevCount,trend:p.trend,
    containsInternalDetail:false,uploads:false};
}
function importSiteSummaries(state,files){
  state.siteSummaries=Array.isArray(state.siteSummaries)?state.siteSummaries:[];
  var added=0,updated=0,rejected=0;
  (Array.isArray(files)?files:[files]).forEach(function(f){
    if(!f||f.kind!=='site-summary'||!f.site){rejected++;return;}
    var clean={site:String(f.site).slice(0,80),generatedAt:String(f.generatedAt||''),
      demo:!!f.demo,orgType:f.orgType||'company',
      score:(typeof f.score==='number')?clamp(f.score,0,100):null,
      grade:f.grade||scoreGrade(f.score),assetCount:Number(f.assetCount)||0,
      counts:f.counts||{critical:0,high:0,medium:0,low:0},
      totalFindings:Number(f.totalFindings)||0,
      networkCount:Number(f.networkCount)||0,
      uncoveredNetworks:Number(f.uncoveredNetworks)||0,
      kevCount:Number(f.kevCount)||0};
    var ex=state.siteSummaries.filter(function(x){return x.site===clean.site;})[0];
    if(ex){Object.keys(clean).forEach(function(k){ex[k]=clean[k];});updated++;}
    else{state.siteSummaries.push(clean);added++;}
  });
  return {added:added,updated:updated,rejected:rejected,total:state.siteSummaries.length,
    uploads:false};
}
function multiSiteReview(state,ownSiteName){
  state=state||{};
  var own=siteSummaryFile(state,ownSiteName||'own_site');
  var rows=[Object.assign({},own,{own:true})].concat(
    (state.siteSummaries||[]).map(function(s){return Object.assign({},s,{own:false});}));
  var scored=rows.filter(function(r){return r.score!==null&&r.score!==undefined;});
  var weight=scored.reduce(function(s,r){return s+Math.max(1,r.assetCount||1);},0);
  var aggregate=weight?Math.round(scored.reduce(function(s,r){
    return s+r.score*Math.max(1,r.assetCount||1);},0)/weight):null;
  var weakest=scored.slice().sort(function(a,b){return a.score-b.score;})[0]||null;
  return {rows:rows,total:rows.length,aggregateScore:aggregate,weakest:weakest,
    totalAssets:rows.reduce(function(s,r){return s+(r.assetCount||0);},0),
    totalCritical:rows.reduce(function(s,r){return s+((r.counts||{}).critical||0);},0),
    uploads:false,noteKey:'sites_note'};
}
function budgetPlan(state,opts){
  opts=opts||{};state=state||{};
  var life=assetLifecycle(state,opts.today);
  var items=[];
  life.rows.filter(function(r){return r.budgetHKD>0;}).forEach(function(r){
    items.push({kind:r.eol?'replace_eol':'replace_warranty',assetName:r.name,
      estimateHKD:r.budgetHKD,basisKey:'budget_basis_replace'});});
  var wo=workOrders(state);
  var labourHKD=Math.round(wo.totalMins/60*(opts.hourlyHKD||600));
  if(wo.total)items.push({kind:'patch_labour',assetName:'',count:wo.total,
    estimateHKD:labourHKD,basisKey:'budget_basis_labour'});
  var noBackup=(state.assets||[]).filter(function(a){
    return a.checks&&a.checks.backup===false;}).length;
  if(noBackup)items.push({kind:'backup',assetName:'',count:noBackup,
    estimateHKD:noBackup*(opts.backupHKD||800),basisKey:'budget_basis_backup'});
  var contracts=(state.vendors||[]).filter(function(v){
    return v.contractUntil&&v.contractUntil<(opts.today||new Date().toISOString().slice(0,10));}).length;
  if(contracts)items.push({kind:'contract_renewal',assetName:'',count:contracts,
    estimateHKD:contracts*(opts.contractHKD||5000),basisKey:'budget_basis_contract'});
  return {items:items,totalHKD:items.reduce(function(s,i){return s+i.estimateHKD;},0),
    estimateOnly:true,disclaimerKey:'budget_disclaimer'};
}
var EXERCISE_SCENARIOS={
 ransomware:{steps:['ex_ransom_1','ex_ransom_2','ex_ransom_3','ex_ransom_4','ex_ransom_5','ex_ransom_6']},
 phishing:{steps:['ex_phish_1','ex_phish_2','ex_phish_3','ex_phish_4','ex_phish_5','ex_phish_6']},
 account:{steps:['ex_acct_1','ex_acct_2','ex_acct_3','ex_acct_4','ex_acct_5','ex_acct_6']}};
function exerciseReview(state){
  state=state||{};
  var records=state.exercises||[];
  return {scenarios:Object.keys(EXERCISE_SCENARIOS).map(function(id){
      return {id:id,steps:EXERCISE_SCENARIOS[id].steps,
        lastDone:(records.filter(function(r){return r.scenario===id;})
          .sort(function(a,b){return String(b.date).localeCompare(String(a.date));})[0]||{}).date||''};}),
    records:records.slice(-10),defenceOnly:true,noteKey:'ex_note'};
}
function recordExercise(state,scenario,date,notes){
  if(!EXERCISE_SCENARIOS[scenario])return {ok:false};
  state.exercises=Array.isArray(state.exercises)?state.exercises:[];
  var rec={scenario:scenario,date:String(date||new Date().toISOString().slice(0,10)),
    notes:String(notes||'').slice(0,500)};
  state.exercises.push(rec);
  return {ok:true,record:rec,total:state.exercises.length};
}
function contractRegister(state,today){
  today=today||new Date().toISOString().slice(0,10);
  var rows=[];
  (state.vendors||[]).forEach(function(v){
    rows.push({kind:'vendor',name:v.name||'',supplier:v.supplier||v.name||'',
      until:v.contractUntil||'',owner:v.owner||'',
      status:!v.contractUntil?'unknown':(v.contractUntil<today?'expired':
        (v.contractUntil<new Date(Date.parse(today)+90*864e5).toISOString().slice(0,10)?'soon':'ok'))});});
  (state.assets||[]).forEach(function(a){
    if(a.warrantyUntil||a.contractUntil)rows.push({kind:'asset',name:a.name,
      supplier:a.supplier||'',until:a.contractUntil||a.warrantyUntil,
      owner:a.owner||'',
      status:(a.contractUntil||a.warrantyUntil)<today?'expired':
        ((a.contractUntil||a.warrantyUntil)<new Date(Date.parse(today)+90*864e5).toISOString().slice(0,10)?'soon':'ok')});});
  rows.sort(function(a,b){return String(a.until||'9999').localeCompare(String(b.until||'9999'));});
  return {rows:rows,expired:rows.filter(function(r){return r.status==='expired';}),
    soon:rows.filter(function(r){return r.status==='soon';})};
}
var POSTER_LINES=['poster_1','poster_2','poster_3','poster_4','poster_5','poster_6'];
function feedbackTemplate(state){
  return {subjectKey:'feedback_subject',bodyKeys:['feedback_1','feedback_2','feedback_3','feedback_4'],
    autoSend:false,noteKey:'feedback_note'};
}
function compareVersionsSimple(a,b){return compareVersions(String(a||'0'),String(b||'0'));}
function versionUpdateReview(state,remote){
  state=state||{};
  var pref=state.updatePref||{};
  if(!remote||!remote.version)return {status:'unknown',current:VERSION,
    offlineSilent:true,noteKey:'updcheck_offline'};
  var newer=compareVersionsSimple(remote.version,VERSION)>0;
  if(!newer)return {status:'current',current:VERSION,remote:remote.version};
  if(pref.skipVersion===remote.version)return {status:'skipped',current:VERSION,
    remote:remote.version};
  if(pref.snoozeUntil&&pref.snoozeUntil>new Date().toISOString().slice(0,10))
    return {status:'snoozed',current:VERSION,remote:remote.version};
  return {status:'available',current:VERSION,remote:remote.version,
    notes:String(remote.notes||'').slice(0,300),
    flowKeys:['updcheck_flow_1','updcheck_flow_2','updcheck_flow_3','updcheck_flow_4'],
    sendsUserData:false,autoInstall:false};
}

/* AI defence+: local rules first; cloud only with anonymised preview. */
function aiAnswer(state,question){
  state=state||{};
  var q=String(question||'').toLowerCase();
  var findings=allFindings(state);
  var byAsset={};
  (state.assets||[]).forEach(function(a){
    byAsset[a.id]={asset:a,score:Math.round(assetScore(a,state.vulns)),
      findings:findings.filter(function(f){return f.assetId===a.id;})};});
  var ranked=Object.keys(byAsset).map(function(id){return byAsset[id];})
    .sort(function(a,b){return a.score-b.score;});
  var sc=securityScore(state);
  var intent=/點解|为什么|why|扣分|deduct/.test(q)?'why_score':
    /邊部|哪台|which|最危險|最危险|danger/.test(q)?'most_dangerous':
    /先做|優先|优先|first|priority/.test(q)?'priority':'general';
  var evidence=[];
  if(ranked.length)evidence.push({kind:'asset_score',assetName:ranked[0].asset.name,
    score:ranked[0].score,findingCodes:ranked[0].findings.map(function(f){return f.code;})});
  evidence.push({kind:'overall',score:sc.score,grade:sc.grade,
    weakest:sc.weakest.map(function(c){return {id:c.id,score:c.score};})});
  evidence.push({kind:'counts',counts:summarizeScan(state).counts});
  return {intent:intent,answerKey:'aians_'+intent,
    mostDangerous:ranked.slice(0,3).map(function(r){
      return {assetName:r.asset.name,score:r.score,
        topCodes:r.findings.slice(0,3).map(function(f){return f.code;})};}),
    topActions:topActions(state,3).map(function(f){
      return {code:f.code,severity:f.severity,assetName:f.assetName||'',
        effortMins:f.effortMins};}),
    evidence:evidence,basedOnLocalData:true,autoExecute:false,
    anonymizedPreview:anonymizedSummary(state)};
}
function weaknessChain(state){
  state=state||{};
  var findings=allFindings(state);
  var codes={};findings.forEach(function(f){codes[f.code]=(codes[f.code]||0)+1;});
  var chains=[];
  function has(re){return Object.keys(codes).some(function(c){return re.test(c);});}
  if(has(/risky_port/)&&codes.firewall_off)chains.push({id:'exposed_service',
    defenceKeys:['chain_exposed_1','chain_exposed_2','chain_exposed_3']});
  if(codes.no_mfa&&has(/updates/))chains.push({id:'account_takeover',
    defenceKeys:['chain_acct_1','chain_acct_2','chain_acct_3']});
  if(codes.no_backup&&has(/vuln|updates_overdue/))chains.push({id:'ransomware_impact',
    defenceKeys:['chain_ransom_1','chain_ransom_2','chain_ransom_3']});
  var nets=networkReview(state);
  if(nets.rows.some(function(r){return r.reachesInternal===true||r.isolation==='not_isolated';}))
    chains.push({id:'guest_to_internal',
      defenceKeys:['chain_guest_1','chain_guest_2','chain_guest_3']});
  if(!chains.length)chains.push({id:'general',defenceKeys:['chain_general_1','chain_general_2']});
  return {chains:chains,defenceOnly:true,teachesAttack:false,noteKey:'chain_note'};
}
function vendorSummary(state){
  var rev=vendorAdvisoryReview(state);
  return {relevant:rev.relevant.map(function(x){
      return {title:x.advisory.title,severity:x.advisory.severity,
        vendor:x.advisory.vendor,source:x.advisory.source,date:x.advisory.date,
        fixedVersion:x.advisory.fixedVersion,url:x.advisory.url,
        affected:x.affected.length,confirm:x.confirm.length,
        summaryKey:'vendor_sum_'+x.advisory.severity,
        impactKey:x.affected.length?'vendor_impact_affected':'vendor_impact_confirm'};}),
    relevantCount:rev.relevantCount,assetsUploaded:false,
    noteKey:'vendor_sum_note'};
}
function phishingExplain(text){
  var r=phishingCheck(text);
  var extra=[];
  var s=String(text||'');
  if(/親愛的|dear customer|尊敬的/.test(s))extra.push('generic_greeting');
  if(/掃描|scan|qr/i.test(s)&&/登入|login|驗證/.test(s))extra.push('qr_login');
  if(/唔好話|不要告诉|保密|secret/.test(s))extra.push('secrecy');
  if(/\d{4,}/.test(s)&&/驗證碼|code/.test(s))extra.push('code_present');
  var flags=r.flags.concat(extra.filter(function(f){return r.flags.indexOf(f)<0;}));
  return {flags:flags,level:flags.length>=3?'high':(flags.length?'medium':'low'),
    explanations:flags.map(function(f){return {flag:f,explainKey:'phish_flag_'+f};}),
    adviceKeys:['phish_advice_verify','phish_advice_official','phish_advice_report'],
    autoOpen:false,uploads:false};
}
function patchSchedule(state,opts){
  opts=opts||{};state=state||{};
  var capacity=Math.max(1,opts.perDay||3);
  var busyDays=opts.busyWeekdays||[0,6];
  var start=opts.startDate?Date.parse(opts.startDate):Date.now();
  var wo=workOrders(state).orders.filter(function(o){return !o.approved;});
  var sevRank={critical:0,high:1,medium:2,low:3};
  wo.sort(function(a,b){
    return (sevRank[a.severity]-sevRank[b.severity])||
      String(a.due||'9999').localeCompare(String(b.due||'9999'));});
  var plan=[],dayOffset=0,idx=0;
  while(idx<wo.length&&dayOffset<365){
    var d=new Date(start+dayOffset*864e5);
    if(busyDays.indexOf(d.getUTCDay())<0){
      var batch=wo.slice(idx,idx+capacity);idx+=batch.length;
      plan.push({date:d.toISOString().slice(0,10),
        orders:batch.map(function(o){return o.id;}),count:batch.length,
        totalMins:batch.reduce(function(s,o){return s+o.effortMins;},0)});}
    dayOffset++;
  }
  return {plan:plan,totalOrders:wo.length,perDay:capacity,
    avoidsWeekdays:busyDays,autoExecute:false,noteKey:'patchsched_note'};
}
function anomalyReview(state){
  state=state||{};
  var hist=state.history||[],scanHist=state.scanHistory||[];
  var anomalies=[];
  if(hist.length>=2){
    var last=hist[hist.length-1],prev=hist[hist.length-2];
    if(prev.score-last.score>=10)anomalies.push({id:'score_drop',
      detail:prev.score+' -> '+last.score});}
  var stale=(state.assets||[]).filter(function(a){
    return a.lastSeen&&daysAgo(a.lastSeen)>30;});
  if(stale.length)anomalies.push({id:'stale_assets',count:stale.length,
    names:stale.slice(0,5).map(function(a){return a.name;})});
  var newCrit=scanHist.length>=2?diffScans(
    scanHist[scanHist.length-2].signatures||[],
    scanHist[scanHist.length-1].signatures||[]).newItems.length:0;
  if(newCrit>=5)anomalies.push({id:'many_new_findings',count:newCrit});
  var overdue=slaReview(state).overdue.length;
  if(overdue)anomalies.push({id:'sla_overdue',count:overdue});
  return {anomalies:anomalies,localOnly:true,uploads:false,
    isSoc:false,noteKey:'anomaly_note'};
}
function managementSummary(state){
  var p=sharePack(state),w=weeklySummary(state);
  return {score:p.score,grade:p.grade,counts:p.counts,assetCount:p.assetCount,
    weakest:p.weakestCategories,improvements:p.improvements,
    coveragePct:w.coveragePct,overdue:w.overdue,escalate:w.escalate,
    backupOverdue:w.backupOverdue,trend:p.trend,
    lineKeys:['mgmt_line_score','mgmt_line_risk','mgmt_line_next'],
    containsInternalDetail:false,autoSend:false};
}
function trainingQuiz(state){
  state=state||{};
  var codes={};allFindings(state).forEach(function(f){codes[f.code]=(codes[f.code]||0)+1;});
  var bank={
   no_mfa:{q:'quiz_mfa_q',options:['quiz_mfa_a','quiz_mfa_b','quiz_mfa_c'],answer:0},
   phishing:{q:'quiz_phish_q',options:['quiz_phish_a','quiz_phish_b','quiz_phish_c'],answer:1},
   no_backup:{q:'quiz_backup_q',options:['quiz_backup_a','quiz_backup_b','quiz_backup_c'],answer:2},
   updates:{q:'quiz_update_q',options:['quiz_update_a','quiz_update_b','quiz_update_c'],answer:0},
   wifi:{q:'quiz_wifi_q',options:['quiz_wifi_a','quiz_wifi_b','quiz_wifi_c'],answer:1},
   password:{q:'quiz_pw_q',options:['quiz_pw_a','quiz_pw_b','quiz_pw_c'],answer:2}};
  var picks=[];
  if(codes.no_mfa)picks.push('no_mfa');
  if(codes.no_backup)picks.push('no_backup');
  if(Object.keys(codes).some(function(c){return /updates/.test(c);}))picks.push('updates');
  if(wifiFindings(state).length)picks.push('wifi');
  ['phishing','password'].forEach(function(k){if(picks.indexOf(k)<0)picks.push(k);});
  return {questions:picks.slice(0,5).map(function(k){
      return Object.assign({topic:k},bank[k]);}),
    basedOnWeakness:true,noteKey:'quiz_note'};
}

/* Governance: policies, responsibility, calendar, maturity, command, meeting. */
var POLICY_TEMPLATES=['password','mfa','byod','leaver','supplier','backup','acceptable_use'];
function policyLibrary(state){
  var org=(state&&state.orgType)||'company';
  return {orgType:org,policies:POLICY_TEMPLATES.map(function(id){
      return {id:id,titleKey:'policy_'+id,orgNoteKey:'policy_org_'+org,
        sections:['policy_sec_purpose','policy_sec_scope','policy_sec_rules',
          'policy_sec_roles','policy_sec_review']};}),
    noteKey:'policy_note',legalAdvice:false};
}
var GOV_ROLES=['owner','it_lead','deputy','finance','staff_rep','vendor_contact'];
function responsibilityMatrix(state){
  state=state||{};var saved=state.responsibility||{};
  return {roles:GOV_ROLES.map(function(id){
      return {id:id,titleKey:'gov_role_'+id,
        person:(saved[id]&&saved[id].person)||'',
        deputy:(saved[id]&&saved[id].deputy)||'',
        missing:!(saved[id]&&saved[id].person),
        noDeputy:!!(saved[id]&&saved[id].person&&!saved[id].deputy)};}),
    noteKey:'gov_note'};
}
function maturityReview(state){
  state=state||{};
  var sc=securityScore(state),cov=coverageReview(state);
  var checks=[
   {id:'inventory',ok:(state.assets||[]).length>0},
   {id:'coverage',ok:cov.pct!==null&&cov.pct>=80},
   {id:'backup',ok:backupReview(state).passed>=5},
   {id:'mfa',ok:accountReview(state).mfaCoverage===100},
   {id:'patch_sla',ok:slaReview(state).overdue.length===0},
   {id:'networks',ok:networkReview(state).uncovered.length===0},
   {id:'exercise',ok:(state.exercises||[]).length>0},
   {id:'policies',ok:!!(state.policiesAdopted&&state.policiesAdopted.length>=3)}];
  var passed=checks.filter(function(c){return c.ok;}).length;
  var level=passed>=7&&sc.score>=85?'mature':(passed>=4?'steady':'starter');
  return {level:level,levelKey:'maturity_'+level,checks:checks,passed:passed,
    total:checks.length,score:sc.score,
    roadmap:checks.filter(function(c){return !c.ok;}).map(function(c){
      return {id:c.id,actionKey:'maturity_fix_'+c.id};}),
    certification:false,noteKey:'maturity_note'};
}
var INCIDENT_ROLES=['commander','tech','comms','records','vendor_liaison'];
function incidentCommand(state){
  return {roles:INCIDENT_ROLES.map(function(id){
      return {id:id,titleKey:'cmd_'+id,taskKey:'cmd_'+id+'_task'};}),
    steps:['cmd_step_1','cmd_step_2','cmd_step_3','cmd_step_4','cmd_step_5'],
    noteKey:'cmd_note'};
}
var MEETING_AGENDA=['meet_1','meet_2','meet_3','meet_4','meet_5','meet_6'];
function defenceCalendar(state,year){
  state=state||{};year=year||new Date().getFullYear();
  var events=[];
  function add(month,day,kind,titleKey,detail){
    events.push({date:year+'-'+String(month).padStart(2,'0')+'-'+
      String(day).padStart(2,'0'),kind:kind,titleKey:titleKey,
      detail:detail||'',genericTitle:true});}
  for(var m=1;m<=12;m++){
    add(m,5,'scheduled_scan','cal_scan');
    add(m,10,'backup_drill','cal_backup');
    add(m,15,'defence_meeting','cal_meeting');
    if(m%3===0)add(m,20,'training','cal_training');
    if(m%6===0)add(m,25,'exercise','cal_exercise');
  }
  contractRegister(state,year+'-01-01').rows.forEach(function(r){
    if(r.until&&r.until.slice(0,4)===String(year))
      events.push({date:r.until,kind:'contract_expiry',titleKey:'cal_contract',
        detail:r.name,genericTitle:true});});
  events.sort(function(a,b){return a.date.localeCompare(b.date);});
  return {year:year,events:events,noteKey:'cal_note'};
}
function icsEscape(s){
  return String(s||'').replace(/\\/g,'\\\\').replace(/;/g,'\\;')
    .replace(/,/g,'\\,').replace(/\n/g,'\\n');
}
function buildIcs(events,opts){
  opts=opts||{};
  var detail=opts.detail||'generic';
  var lines=['BEGIN:VCALENDAR','VERSION:2.0',
    'PRODID:-//ShieldPosture HK//Defence Calendar//ZH',
    'CALSCALE:GREGORIAN','METHOD:PUBLISH'];
  (events||[]).forEach(function(ev,i){
    var date=String(ev.date||'').replace(/-/g,'');
    if(!/^\d{8}$/.test(date))return;
    var title=opts.titles&&opts.titles[ev.titleKey]?opts.titles[ev.titleKey]:ev.titleKey;
    var desc=detail==='detailed'&&ev.detail?ev.detail:'';
    lines.push('BEGIN:VEVENT',
      'UID:shieldposture-'+date+'-'+ev.kind+'-'+i+'@local',
      'DTSTAMP:'+date+'T000000Z',
      'DTSTART;VALUE=DATE:'+date,
      'SUMMARY:'+icsEscape(title),
      'DESCRIPTION:'+icsEscape(desc),
      'BEGIN:VALARM','TRIGGER:-P'+(opts.reminderDays==null?1:opts.reminderDays)+'D',
      'ACTION:DISPLAY','DESCRIPTION:'+icsEscape(title),'END:VALARM',
      'END:VEVENT');});
  lines.push('END:VCALENDAR');
  return lines.join('\r\n')+'\r\n';
}
function calendarExport(state,opts){
  opts=opts||{};
  var cal=defenceCalendar(state,opts.year);
  var kinds=opts.kinds||null;
  var events=kinds?cal.events.filter(function(e){return kinds.indexOf(e.kind)>=0;}):cal.events;
  return {ics:buildIcs(events,opts),events:events,count:events.length,
    detail:opts.detail||'generic',collectsGooglePassword:false,
    subscriptionWarningKey:'cal_sub_warn',
    importGuideKeys:['cal_import_1','cal_import_2','cal_import_3'],
    preview:events.slice(0,10)};
}

/* ---------- v2.0.0 quick scan (focus check) + log centre ----------
   Quick scan is a FOCUS check, not the full 17-item comprehensive check.
   Browser side only analyses connected/imported/collector-reported data;
   gentle port probing runs only in collectors, only on authorised private
   subnets the user explicitly lists, read-only, rate-limited. */
var QUICK_COMMON_PORTS=[22,23,53,80,135,139,443,445,515,554,631,3389,5000,5900,8000,8080,8443,9100];
var QUICK_FOCUS_ITEMS=['neighbours','fingerprint','os_version','endpoint','patch','risky_ports','new_devices','offline'];
function parseIPv4(v){
  var p=String(v||'').trim().split('.');
  if(p.length!==4) return null;
  var n=0;
  for(var i=0;i<4;i++){ if(!/^\d{1,3}$/.test(p[i])) return null;
    var o=Number(p[i]); if(o>255) return null; n=n*256+o; }
  return n;
}
function isPrivateIPv4(v){
  var n=typeof v==='number'?v:parseIPv4(v); if(n==null) return false;
  var a=Math.floor(n/16777216), b=Math.floor(n/65536)%256;
  return a===10||(a===172&&b>=16&&b<=31)||(a===192&&b===168)||(a===169&&b===254);
}
function parseCIDR(v){
  var m=String(v||'').trim().match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
  if(!m) return null;
  var ip=parseIPv4(m[1]), prefix=Number(m[2]);
  if(ip==null||prefix<0||prefix>32) return null;
  var size=Math.pow(2,32-prefix);
  var base=Math.floor(ip/size)*size;
  return {cidr:m[1]+'/'+prefix,base:base,prefix:prefix,size:size,
    hosts:Math.max(0,size-2),isPrivate:isPrivateIPv4(base)&&isPrivateIPv4(base+size-1)};
}
function ipInCidr(ip,cidr){
  var n=parseIPv4(ip), c=typeof cidr==='string'?parseCIDR(cidr):cidr;
  if(n==null||!c) return false;
  return n>=c.base&&n<c.base+c.size;
}
function defaultQuickSettings(){
  return {authorizedSubnets:[],concurrency:8,probesPerSec:10,timeoutMs:600,
    incremental:true,offlineAfterHours:24};
}
function clampQuickSettings(s){
  var d=defaultQuickSettings(); s=s||{};
  var subs=Array.isArray(s.authorizedSubnets)?s.authorizedSubnets:
    String(s.authorizedSubnets||'').split(/[\s,;]+/).filter(Boolean);
  return {authorizedSubnets:subs.map(function(x){return String(x).trim();}).filter(Boolean).slice(0,16),
    concurrency:clamp(Math.round(Number(s.concurrency)||d.concurrency),1,32),
    probesPerSec:clamp(Math.round(Number(s.probesPerSec)||d.probesPerSec),1,50),
    timeoutMs:clamp(Math.round(Number(s.timeoutMs)||d.timeoutMs),200,2000),
    incremental:s.incremental!==false,
    offlineAfterHours:clamp(Math.round(Number(s.offlineAfterHours)||d.offlineAfterHours),1,720)};
}
function ensureQuick(state){
  state=state||{};
  state.quickSettings=clampQuickSettings(state.quickSettings);
  state.quickCache=state.quickCache&&typeof state.quickCache==='object'?state.quickCache:{};
  state.quickCache.entries=state.quickCache.entries||{};
  state.quickHistory=Array.isArray(state.quickHistory)?state.quickHistory:[];
  state.newDevices=Array.isArray(state.newDevices)?state.newDevices:[];
  return state;
}
/* Only private, explicitly authorised subnets, capped size — never public. */
function authorizedQuickTargets(subnets,opts){
  opts=opts||{}; var maxHosts=opts.maxHosts||1024;
  var valid=[],rejected=[],hosts=0;
  (subnets||[]).forEach(function(s){
    var c=parseCIDR(s);
    if(!c) rejected.push({subnet:String(s),reason:'invalid_cidr'});
    else if(!c.isPrivate) rejected.push({subnet:String(s),reason:'not_private'});
    else if(c.hosts>maxHosts) rejected.push({subnet:String(s),reason:'too_large'});
    else { valid.push(c); hosts+=c.hosts; }
  });
  return {valid:valid,rejected:rejected,hostCount:hosts,maxHosts:maxHosts,
    authorisedOnly:true,publicScan:false};
}
function quickEstimateSeconds(hostCount,settings,assetCount){
  var s=clampQuickSettings(settings);
  var probes=Math.max(0,hostCount||0)*QUICK_COMMON_PORTS.length;
  var byRate=probes/Math.max(1,s.probesPerSec);
  var byParallel=(Math.max(0,hostCount||0)/s.concurrency)*(s.timeoutMs/1000);
  var local=Math.max(2,Math.ceil((assetCount||0)/25));
  if(!hostCount) return local;
  return Math.max(local,Math.ceil(Math.min(byRate,byParallel*4)+2));
}
function quickScanPlan(state,opts){
  state=state||{}; opts=opts||{};
  ensureQuick(state);
  var settings=clampQuickSettings(opts.settings||state.quickSettings);
  var targets=authorizedQuickTargets(settings.authorizedSubnets,opts);
  var assetCount=(state.assets||[]).length;
  return {kind:'quick',focusOnly:true,fullChecklistItems:CHECKLIST_ITEMS.length,
    focusItems:QUICK_FOCUS_ITEMS.slice(),settings:settings,targets:targets,
    steps:[
      {id:'neighbours',labelKey:'quick_step_neighbours'},
      {id:'fingerprint',labelKey:'quick_step_fingerprint'},
      {id:'system_focus',labelKey:'quick_step_system'},
      {id:'compare_cache',labelKey:'quick_step_compare'},
      {id:'summary',labelKey:'quick_step_summary'}],
    assetCount:assetCount,
    estimateSeconds:quickEstimateSeconds(targets.hostCount,settings,assetCount),
    browserCanProbeLan:false,collectorProbes:true,readOnly:true};
}
function normalizeMac(v){
  var s=String(v||'').trim().toUpperCase().replace(/-/g,':');
  return /^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/.test(s)?s:'';
}
function fingerprintDevice(obs){
  obs=obs||{};
  var ports=(obs.openPorts||(obs.checks&&obs.checks.openPorts)||[]).map(Number);
  function has(p){return ports.indexOf(p)>=0;}
  var text=((obs.hostname||obs.name||'')+' '+(obs.vendor||'')+' '+(obs.model||'')+' '+
    (obs.os||'')+' '+(obs.type||'')).toLowerCase();
  var scores={},reasons={};
  function add(kind,pts,reason){ scores[kind]=(scores[kind]||0)+pts;
    (reasons[kind]=reasons[kind]||[]).push(reason); }
  if(has(9100)||has(515)||has(631)) add('printer',55,'fp_reason_printer_port');
  if(/printer|laserjet|officejet|mfc|打印/.test(text)) add('printer',35,'fp_reason_name');
  if(has(554)) add('camera',55,'fp_reason_camera_port');
  if(/camera|cctv|ipcam|攝錄|鏡頭/.test(text)) add('camera',35,'fp_reason_name');
  if(/synology|qnap|nas|diskstation/.test(text)) add('nas',55,'fp_reason_vendor');
  if(has(5000)&&has(445)) add('nas',25,'fp_reason_nas_ports');
  if(/fortigate|fortinet|palo alto|firewall|router|gateway|路由器|防火牆/.test(text)) add('router_firewall',55,'fp_reason_vendor');
  if(has(53)&&(has(80)||has(443))&&/\.1$/.test(String(obs.ip||obs.host||''))) add('router_firewall',30,'fp_reason_gateway');
  if(/cisco|aruba|switch|交換器/.test(text)) add('switch',45,'fp_reason_vendor');
  if(/windows|win-|desktop-|laptop/.test(text)) add('windows_pc',45,'fp_reason_os');
  if(has(3389)) add('windows_pc',30,'fp_reason_rdp');
  if(has(445)&&has(135)) add('windows_pc',25,'fp_reason_smb');
  if(/ubuntu|debian|linux|centos|red hat/.test(text)) add('linux_server',50,'fp_reason_os');
  if(has(22)&&!/windows/.test(text)) add('linux_server',20,'fp_reason_ssh');
  if(/macos|macbook|imac|mac mini/.test(text)) add('mac',55,'fp_reason_os');
  if(/server|srv-|esxi|hyper-v|proxmox|伺服器/.test(text)) add('server',40,'fp_reason_name');
  if(/iphone|android|ipad|tablet|phone|手機|平板/.test(text)) add('mobile',50,'fp_reason_name');
  if(/access point|unifi|fortiap|wi-?fi ap|無線/.test(text)) add('wifi_ap',45,'fp_reason_vendor');
  var best='unknown',bestScore=0;
  Object.keys(scores).forEach(function(k){ if(scores[k]>bestScore){best=k;bestScore=scores[k];} });
  var confidence=best==='unknown'?15:clamp(Math.round(bestScore),20,95);
  if(obs.os&&obs.vendor&&best!=='unknown') confidence=clamp(confidence+5,20,97);
  return {kind:best,confidence:confidence,
    band:confidence>=75?'high':(confidence>=50?'medium':'low'),
    reasons:reasons[best]||['fp_reason_unknown'],inferred:true};
}
function normalizeQuickObservation(raw,opts){
  raw=raw||{}; opts=opts||{};
  var ip=String(raw.ip||(/^\d{1,3}(\.\d{1,3}){3}$/.test(String(raw.host||''))?raw.host:'')||'');
  var mac=normalizeMac(raw.mac||raw.macAddress);
  var hostname=String(raw.hostname||raw.name||'');
  var ports=(raw.openPorts||(raw.checks&&raw.checks.openPorts)||[]).map(Number)
    .filter(function(p){return p>0&&p<65536;});
  var obs={id:String(raw.id||raw.assetId||(mac?'mac-'+mac.replace(/:/g,'').toLowerCase():
      (ip?'ip-'+ip:(hostname?'host-'+hostname.toLowerCase():'unknown')))),
    assetId:String(raw.assetId||''),ip:ip,mac:mac,hostname:hostname,
    vendor:String(raw.vendor||''),model:String(raw.model||''),
    os:String(raw.os||''),version:String(raw.version||''),
    type:String(raw.type||''),openPorts:ports,
    subnet:String(raw.subnet||''),networkId:String(raw.networkId||''),
    online:raw.online===true||raw.online===false?raw.online:true,
    lastSeenAt:String(raw.lastSeenAt||raw.seenAt||opts.now||new Date().toISOString()),
    source:String(raw.source||opts.source||'collector'),
    endpoint:raw.endpoint?normalizeEndpoint(raw.endpoint,raw):null,
    lastPatchDate:String(raw.lastPatchDate||'').slice(0,10),
    patchHistory:normalizePatchHistory(raw.patchHistory),
    checks:raw.checks||null,demo:!!raw.demo};
  obs.fingerprint=raw.fingerprint&&raw.fingerprint.kind?
    {kind:String(raw.fingerprint.kind),
     confidence:clamp(Math.round(Number(raw.fingerprint.confidence)||50),0,100),
     band:String(raw.fingerprint.band||'medium'),
     reasons:Array.isArray(raw.fingerprint.reasons)?raw.fingerprint.reasons:['fp_reason_collector'],
     inferred:true}:fingerprintDevice(obs);
  return obs;
}
function quickObservationHash(obs){
  var o=normalizeQuickObservation(obs);
  return hashText(JSON.stringify([o.ip,o.mac,o.hostname,o.vendor,o.model,o.os,
    o.version,o.openPorts.slice().sort(function(a,b){return a-b;}),o.fingerprint.kind,
    o.endpoint?o.endpoint.product:'',o.endpoint?o.endpoint.realtime:null,
    o.lastPatchDate]));
}
function quickAssetKey(a){
  if(!a) return '';
  if(a.mac&&normalizeMac(a.mac)) return 'mac:'+normalizeMac(a.mac);
  if(a.host&&parseIPv4(a.host)!=null) return 'ip:'+a.host;
  return 'id:'+a.id;
}
function matchQuickAsset(state,obs){
  var assets=(state&&state.assets)||[];
  return assets.filter(function(a){return obs.assetId&&a.id===obs.assetId;})[0]||
    assets.filter(function(a){return obs.mac&&normalizeMac(a.mac)===obs.mac;})[0]||
    assets.filter(function(a){return obs.ip&&(a.host===obs.ip||a.ip===obs.ip);})[0]||
    assets.filter(function(a){return obs.hostname&&(a.host===obs.hostname||a.name===obs.hostname);})[0]||
    assets.filter(function(a){return a.id===obs.id;})[0]||null;
}
function quickFocusFindings(obs,asset){
  var out=[],ports=obs.openPorts||[];
  ports.forEach(function(p){ if(RISKY_PORTS[p]) out.push({code:'risky_port_'+p,severity:(p===23||p===3389||p===445)?'high':'medium',port:p}); });
  var probe=asset?Object.assign({},asset,{endpoint:obs.endpoint||asset.endpoint,
    lastPatchDate:obs.lastPatchDate||asset.lastPatchDate,patchHistory:obs.patchHistory.length?obs.patchHistory:asset.patchHistory}):
    {type:obs.type||(obs.fingerprint.kind==='windows_pc'?'windows':(obs.fingerprint.kind==='linux_server'||obs.fingerprint.kind==='server'?'linux':'network')),
     os:obs.os,endpoint:obs.endpoint,checks:obs.checks||{},lastPatchDate:obs.lastPatchDate,patchHistory:obs.patchHistory};
  if(isComputer(probe)){
    var ep=endpointStatus(probe);
    if(ep.status==='missing') out.push({code:'endpoint_missing',severity:'high'});
    else if(ep.issues.indexOf('realtime_off')>=0) out.push({code:'endpoint_realtime_off',severity:'high'});
    var pi=patchInfo(probe);
    if(pi.band==='red'&&pi.lastDate) out.push({code:'patch_stale',severity:'high'});
    else if(pi.band==='unknown') out.push({code:'patch_unknown',severity:'low'});
  }
  if(obs.checks&&obs.checks.eol) out.push({code:'eol_os',severity:'critical'});
  return out;
}
function classifyQuickObservation(state,rawObs,opts){
  opts=opts||{}; ensureQuick(state);
  var obs=normalizeQuickObservation(rawObs,opts);
  var asset=matchQuickAsset(state,obs);
  var key=asset?quickAssetKey(asset):(obs.mac?'mac:'+obs.mac:(obs.ip?'ip:'+obs.ip:'id:'+obs.id));
  var hash=quickObservationHash(obs);
  var cached=state.quickCache.entries[key]||null;
  var incremental=clampQuickSettings(opts.settings||state.quickSettings).incremental;
  var changed=!cached||cached.hash!==hash;
  var findings=(!incremental||changed||!cached)?quickFocusFindings(obs,asset):(cached.findings||[]);
  return {key:key,hash:hash,observation:obs,assetId:asset?asset.id:'',
    assetName:asset?asset.name:(obs.hostname||obs.ip||obs.id),
    known:!!asset,isNew:!asset,changed:changed,
    skippedDeepCheck:!!(incremental&&cached&&!changed),
    fingerprint:obs.fingerprint,findings:findings,
    endpoint:obs.endpoint||(asset?normalizeEndpoint(asset.endpoint,asset):null),
    lastPatchDate:obs.lastPatchDate||(asset?asset.lastPatchDate||'':''),
    os:obs.os||(asset?asset.os||'':''),version:obs.version||(asset?asset.version||'':''),
    online:obs.online,lastSeenAt:obs.lastSeenAt};
}
function devicePresence(state,opts){
  state=state||{}; opts=opts||{};
  var now=opts.now?Date.parse(opts.now):Date.now();
  var threshold=(opts.offlineAfterHours||clampQuickSettings(state.quickSettings).offlineAfterHours)*3600e3;
  var rows=(state.assets||[]).map(function(a){
    var seen=a.lastSeenAt||a.lastSeen||'';
    var t=seen?Date.parse(seen):NaN;
    var ageMs=isNaN(t)?null:Math.max(0,now-t);
    var online=a.online===true?true:(a.online===false?false:
      (ageMs==null?null:ageMs<=threshold));
    return {assetId:a.id,name:a.name,type:a.type,host:a.host||'',mac:a.mac||'',
      online:online,lastSeenAt:seen,ageHours:ageMs==null?null:Math.round(ageMs/3600e3*10)/10,
      fingerprint:a.fingerprint||null};
  });
  rows.sort(function(x,y){
    if(x.online!==y.online) return x.online===false?-1:(y.online===false?1:0);
    return String(x.lastSeenAt).localeCompare(String(y.lastSeenAt)); });
  return {rows:rows,online:rows.filter(function(r){return r.online===true;}).length,
    offline:rows.filter(function(r){return r.online===false;}).length,
    unknown:rows.filter(function(r){return r.online==null;}).length,
    offlineAfterHours:threshold/3600e3};
}
function runQuickScan(state,observations,opts){
  state=state||{}; opts=opts||{}; ensureQuick(state);
  var started=opts.now||new Date().toISOString();
  var plan=quickScanPlan(state,opts);
  var items=(observations||[]).map(function(o){return classifyQuickObservation(state,o,opts);});
  var seenKeys={}; items.forEach(function(i){seenKeys[i.key]=true;if(i.assetId)seenKeys['id:'+i.assetId]=true;});
  var presence=devicePresence(state,opts);
  var offline=presence.rows.filter(function(r){
    return r.online===false||(opts.collectorComplete&&!seenKeys['id:'+r.assetId]&&
      !seenKeys[r.mac?'mac:'+normalizeMac(r.mac):'']&&!seenKeys[r.host?'ip:'+r.host:'']);
  });
  var counts={critical:0,high:0,medium:0,low:0};
  items.forEach(function(i){i.findings.forEach(function(f){if(counts[f.severity]!=null)counts[f.severity]++;});});
  return {id:'quick-'+Date.parse(started),kind:'quick',focusOnly:true,
    startedAt:started,finishedAt:opts.finishedAt||started,
    estimateSeconds:plan.estimateSeconds,plan:plan,items:items,
    newDevices:items.filter(function(i){return i.isNew;}),
    changed:items.filter(function(i){return i.changed;}),
    unchanged:items.filter(function(i){return !i.changed;}),
    offline:offline,counts:counts,
    summary:{observed:items.length,known:items.filter(function(i){return i.known;}).length,
      newCount:items.filter(function(i){return i.isNew;}).length,
      changedCount:items.filter(function(i){return i.changed;}).length,
      skippedCount:items.filter(function(i){return i.skippedDeepCheck;}).length,
      offlineCount:offline.length},
    honest:{browserCanProbeLan:false,collectorProbes:true,authorisedOnly:true,
      fullChecklistItems:CHECKLIST_ITEMS.length,focusItems:QUICK_FOCUS_ITEMS.slice()},
    demo:!!state.demo,cancelled:!!opts.cancelled,partial:!!opts.partial};
}
function applyQuickScan(state,result,opts){
  state=state||{}; opts=opts||{}; ensureQuick(state);
  var at=result.finishedAt||new Date().toISOString();
  (result.items||[]).forEach(function(item){
    var obs=item.observation;
    state.quickCache.entries[item.key]={hash:item.hash,findings:item.findings,
      fingerprint:item.fingerprint,lastSeenAt:item.lastSeenAt,assetId:item.assetId};
    var asset=item.assetId?(state.assets||[]).filter(function(a){return a.id===item.assetId;})[0]:null;
    if(asset){
      asset.lastSeenAt=item.lastSeenAt; asset.lastSeen=String(item.lastSeenAt).slice(0,10);
      asset.online=item.online; asset.fingerprint=item.fingerprint;
      if(obs.mac) asset.mac=obs.mac;
      if(obs.ip&&!asset.host) asset.host=obs.ip;
      if(obs.os) asset.os=obs.os;
      if(obs.version) asset.version=obs.version;
      if(obs.openPorts&&obs.openPorts.length){ asset.checks=asset.checks||{}; asset.checks.openPorts=obs.openPorts; }
      if(obs.endpoint) asset.endpoint=obs.endpoint;
      if(obs.lastPatchDate) asset.lastPatchDate=obs.lastPatchDate;
      if(obs.patchHistory&&obs.patchHistory.length) asset.patchHistory=obs.patchHistory;
      asset.quickCheckedAt=at; asset.quickHash=item.hash;
    } else {
      var existing=state.newDevices.filter(function(d){return d.key===item.key;})[0];
      var rec={key:item.key,id:obs.id,name:item.assetName,ip:obs.ip,mac:obs.mac,
        hostname:obs.hostname,fingerprint:item.fingerprint,firstSeenAt:existing?existing.firstSeenAt:at,
        lastSeenAt:item.lastSeenAt,acknowledged:existing?!!existing.acknowledged:false,
        demo:!!obs.demo};
      if(existing) Object.assign(existing,rec); else state.newDevices.push(rec);
    }
  });
  if(opts.collectorComplete){
    (result.offline||[]).forEach(function(r){
      var a=(state.assets||[]).filter(function(x){return x.id===r.assetId;})[0];
      if(a&&!(result.items||[]).some(function(i){return i.assetId===a.id;})) a.online=false;
    });
  }
  state.quickCache.updatedAt=at;
  state.quickCache.baselineAt=state.quickCache.baselineAt||at;
  var hist={id:result.id,at:at,observed:result.summary.observed,
    newCount:result.summary.newCount,changedCount:result.summary.changedCount,
    skippedCount:result.summary.skippedCount,offlineCount:result.summary.offlineCount,
    counts:result.counts,cancelled:!!result.cancelled,partial:!!result.partial,demo:!!result.demo};
  state.quickHistory.push(hist); state.quickHistory=state.quickHistory.slice(-60);
  addLog(state,{category:'scan',action:result.cancelled?'quick_scan_cancelled':'quick_scan_done',
    actor:opts.actor||state.role||'admin',result:result.cancelled?'partial':'success',
    detail:'observed='+hist.observed+' new='+hist.newCount+' changed='+hist.changedCount+
      ' offline='+hist.offlineCount,at:at});
  (result.newDevices||[]).forEach(function(d){
    addLog(state,{category:'system',action:'new_device',actor:'quick_scan',
      result:'warning',detail:d.assetName+' '+(d.observation.ip||''),at:at}); });
  return hist;
}
function acknowledgeNewDevice(state,key){
  ensureQuick(state);
  var hit=null;
  state.newDevices.forEach(function(d){ if(d.key===key){d.acknowledged=true;hit=d;} });
  if(hit) addLog(state,{category:'system',action:'new_device_acknowledged',
    actor:state.role||'admin',result:'success',detail:hit.name});
  return hit;
}
function quickOnePager(state,result,opts){
  state=state||{}; opts=opts||{};
  if(!result) result=runQuickScan(state,quickObservationsFromState(state),opts);
  var mask=!!opts.mask;
  function mv(v){ return mask?maskValue(v):String(v||''); }
  var rows=(result.items||[]).map(function(i){
    return {name:mv(i.assetName),ip:mv(i.observation.ip),mac:mask?maskValue(i.observation.mac):i.observation.mac,
      kind:i.fingerprint.kind,confidence:i.fingerprint.confidence,band:i.fingerprint.band,
      os:i.os,version:i.version,endpoint:i.endpoint?i.endpoint.product:'',
      lastPatchDate:i.lastPatchDate,online:i.online,lastSeenAt:i.lastSeenAt,
      isNew:i.isNew,changed:i.changed,findings:i.findings.map(function(f){return f.code;})};
  });
  var risks=[];
  (result.items||[]).forEach(function(i){ i.findings.forEach(function(f){
    risks.push({name:mv(i.assetName),code:f.code,severity:f.severity}); }); });
  risks.sort(function(a,b){return SEV_ORDER[a.severity]-SEV_ORDER[b.severity];});
  return {kind:'quick_one_pager',generatedAt:new Date().toISOString(),version:VERSION,
    demo:!!state.demo,masked:mask,focusOnly:true,
    fullChecklistItems:CHECKLIST_ITEMS.length,summary:result.summary,
    counts:result.counts,rows:rows,topRisks:risks.slice(0,10),
    newDevices:(result.newDevices||[]).map(function(d){return mv(d.assetName);}),
    offline:(result.offline||[]).map(function(r){return {name:mv(r.name),lastSeenAt:r.lastSeenAt};}),
    checklist:comprehensiveChecklist(state)};
}
function quickObservationsFromState(state,opts){
  opts=opts||{};
  var obs=(state.assets||[]).map(function(a){
    return {id:a.id,assetId:a.id,hostname:a.name,ip:parseIPv4(a.host)!=null?a.host:'',
      mac:a.mac||'',vendor:a.vendor||'',model:a.model||'',os:a.os,version:a.version,
      type:a.type,openPorts:(a.checks&&a.checks.openPorts)||[],
      endpoint:a.endpoint,lastPatchDate:a.lastPatchDate,patchHistory:a.patchHistory,
      checks:a.checks,lastSeenAt:a.lastSeenAt||a.lastSeen||opts.now||new Date().toISOString(),
      online:a.online,source:'inventory',demo:!!a.demo,fingerprint:a.fingerprint};
  });
  if(state.demo){
    obs.push({id:'demo-neighbour-unknown',hostname:'UNKNOWN-DEVICE (示範)',ip:'10.10.20.87',
      mac:'AA:BB:CC:00:00:87',vendor:'',model:'',os:'',version:'',type:'network',
      openPorts:[80,554],lastSeenAt:opts.now||new Date().toISOString(),online:true,
      source:'demo_neighbour',demo:true});
  }
  return obs;
}


/* ---------- v2.1.0 faster + fuller vulnerability DB updates ----------
   Incremental (ETag/Last-Modified/date-window), parallel across hosts,
   local CPE/package index, freshness dashboard, retry with backoff and
   resumable cursors. Intel is downloaded INTO the institution only;
   asset/software lists are never sent to any source (that is why OSV
   per-package query is deliberately NOT used: it would upload package
   names; OSV stays bulk-file/parser + offline import). */
var INTEL_UPDATE_META={
 kev:{route:'browser+central',incremental:'etag',minIntervalSec:6,staleDays:7},
 nvd:{route:'browser+central',incremental:'date-window',minIntervalSec:6,staleDays:7},
 osv:{route:'parser+offline',incremental:'bulk-file',minIntervalSec:3600,staleDays:30},
 ghsa:{route:'browser+central',incremental:'etag',minIntervalSec:60,staleDays:7},
 epss:{route:'central',incremental:'etag',minIntervalSec:6,staleDays:3},
 msrc:{route:'central',incremental:'etag',minIntervalSec:3600,staleDays:40},
 ubuntu:{route:'central',incremental:'etag',minIntervalSec:3600,staleDays:30},
 redhat:{route:'central',incremental:'etag',minIntervalSec:3600,staleDays:30},
 debian:{route:'parser-only',incremental:'bulk-file',minIntervalSec:3600,staleDays:30},
 hkcert:{route:'browser+central',incremental:'etag',minIntervalSec:15,staleDays:14},
 vendor:{route:'central',incremental:'etag',minIntervalSec:900,staleDays:30}};
function intelSourceMeta(id){
  var src=VULN_SOURCE_REGISTRY.filter(function(s){return s.id===id;})[0]||{};
  var m=INTEL_UPDATE_META[id]||{};
  return Object.assign({},src,m,{id:id});
}
function retryBackoffSeconds(attempt,opts){
  opts=opts||{};
  var base=Math.max(5,Math.min(3600,(opts.baseMin||1)*60));
  var cap=Math.max(base,Math.min(86400,opts.capSec||3600));
  var exp=Math.min(cap,base*Math.pow(2,Math.max(0,(attempt||1)-1)));
  var jitter=exp*0.2*((parseInt(hashText(String(opts.sourceId||'')+':'+attempt),16)%100)/100);
  return Math.round(Math.min(cap,exp+jitter));
}
function isoDay(d){return new Date(d).toISOString();}
function intelUpdatePlan(state,now){
  state=state||{}; var nowMs=now?Date.parse(now):Date.now();
  var settings=clampScheduleSettings(state.scheduleSettings||defaultScheduleSettings(state.orgType));
  var meta=state.intelSources||{};
  var ids=VULN_SOURCE_REGISTRY.map(function(s){return s.id;}).concat(['vendor']);
  return ids.map(function(id){
    var src=intelSourceMeta(id), m=meta[id]||{};
    var interval=Math.max(src.minIntervalSec||6,
      (settings.rate.sourceIntervalSec||{})[id]||0,
      id==='vendor'?(settings.rate.sourceIntervalSec||{}).vendor||0:0);
    var url=src.url||'';
    if(id==='ghsa') url='https://api.github.com/advisories?per_page=100&sort=published&direction=desc';
    if(id==='ubuntu') url='https://ubuntu.com/security/notices/rss.xml';
    if(id==='redhat') url='https://access.redhat.com/security/data/metrics/rhsa.rss';
    var cursor=m.cursor||null;
    if(id==='nvd'){
      var last=m.fetchedAt?Date.parse(m.fetchedAt):NaN;
      var start=isNaN(last)?nowMs-7*864e5:Math.max(last-864e5,nowMs-119*864e5);
      var startIndex=(cursor&&cursor.lastModStart===isoDay(start))?(cursor.startIndex||0):0;
      url=src.url+'?lastModStartDate='+encodeURIComponent(isoDay(start))+
        '&lastModEndDate='+encodeURIComponent(isoDay(nowMs))+
        '&resultsPerPage=200&startIndex='+startIndex;
      cursor={lastModStart:isoDay(start),lastModEnd:isoDay(nowMs),startIndex:startIndex};
    }
    var headers={};
    if(m.etag) headers['If-None-Match']=m.etag;
    if(m.lastModified) headers['If-Modified-Since']=m.lastModified;
    var nextRetryAt=m.nextRetryAt||'';
    return {id:id,name:src.name||id,verified:!!src.verified,route:src.route,
      incremental:src.incremental,url:url,headers:headers,
      conditional:!!(m.etag||m.lastModified),minIntervalSec:interval,
      concurrency:Math.max(1,Math.min(4,settings.rate.concurrency||2)),
      retryMax:settings.rate.retryMax,retryIntervalMin:settings.rate.retryIntervalMin,
      staleDays:src.staleDays,cursor:cursor,lastSuccess:m.fetchedAt||'',
      lastChecked:m.checkedAt||'',lastError:m.lastError||'',
      nextRetryAt:nextRetryAt,due:!nextRetryAt||Date.parse(nextRetryAt)<=nowMs,
      assetsUploaded:false};
  });
}
function applyIntelUpdate(state,id,result,now){
  state=state||{}; result=result||{};
  state.intelSources=state.intelSources||{}; state.vulns=state.vulns||[];
  var stamp=now||new Date().toISOString();
  var m=Object.assign({},state.intelSources[id]||{});
  var settings=clampScheduleSettings(state.scheduleSettings||defaultScheduleSettings(state.orgType));
  if(result.status===304){
    m.checkedAt=stamp; m.lastError=''; m.nextRetryAt=''; m.attempts=0;
    if(result.etag) m.etag=result.etag;
    if(result.lastModified) m.lastModified=result.lastModified;
    state.intelSources[id]=m;
    addLog(state,{at:stamp,category:'import',action:'intel_not_modified',actor:'system',
      result:'success',detail:id+' unchanged (304), no re-download',source:'intel_update'});
    return {id:id,status:304,changed:false,count:m.count||0,added:0,merged:0};
  }
  if(result.error||(result.status&&result.status>=400)){
    var attempts=(m.attempts||0)+1;
    var wait=retryBackoffSeconds(attempts,{baseMin:settings.rate.retryIntervalMin,sourceId:id});
    m.checkedAt=stamp; m.attempts=attempts;
    m.lastError=String(result.error||('HTTP '+result.status)).slice(0,200);
    m.nextRetryAt=new Date(Date.parse(stamp)+wait*1000).toISOString();
    if(result.cursor) m.cursor=result.cursor; /* resume point kept */
    state.intelSources[id]=m;
    addLog(state,{at:stamp,category:'import',action:'intel_update_failed',actor:'system',
      result:'failed',detail:id+' '+m.lastError+' retry in '+wait+'s',source:'intel_update'});
    return {id:id,status:result.status||0,changed:false,error:m.lastError,
      attempts:attempts,retryInSec:wait,nextRetryAt:m.nextRetryAt,count:m.count||0};
  }
  var added=0,merged=0;
  if(result.epssMap){
    state.vulns=applyEPSS(state.vulns,result.epssMap);
    merged=Object.keys(result.epssMap).length;
  }
  if(result.vulns&&result.vulns.length){
    var r=mergeVulns(state.vulns,result.vulns);
    state.vulns=r.vulns; added=r.added; merged+=r.merged;
  }
  m.count=result.count!=null?result.count:(result.vulns?result.vulns.length:(m.count||0));
  m.fetchedAt=stamp; m.checkedAt=stamp; m.lastError=''; m.nextRetryAt=''; m.attempts=0;
  if(result.etag) m.etag=result.etag;
  if(result.lastModified) m.lastModified=result.lastModified;
  if(result.cursor!==undefined) m.cursor=result.cursor;
  if(result.products!=null) m.products=result.products;
  state.intelSources[id]=m;
  state.intelMeta={source:id,fetchedAt:stamp};
  _vulnIndexCache={key:'',index:null};
  addLog(state,{at:stamp,category:'import',action:'intel_update',actor:'system',
    result:'success',detail:id+' count='+m.count+' added='+added+' merged='+merged,
    source:'intel_update'});
  return {id:id,status:200,changed:true,count:m.count,added:added,merged:merged};
}
/* Local index: CPE product / package / vendor-product tokens -> vulns.
   Matching then touches only candidate vulns instead of the whole DB. */
var _vulnIndexCache={key:'',index:null};
function vulnProductTokens(v){
  var toks={};
  String((v.vendor||'')+' '+(v.product||'')).toLowerCase()
    .split(/[^a-z0-9]+/).forEach(function(t){if(t.length>=3)toks[t]=true;});
  (v.affectedProducts||[]).forEach(function(p){
    String(p).toLowerCase().split(/[^a-z0-9]+/)
      .forEach(function(t){if(t.length>=3)toks[t]=true;});});
  return Object.keys(toks);
}
function buildVulnIndex(vulns){
  var byId={},byPackage={},byCpe={},byToken={},products={};
  (vulns||[]).forEach(function(v){
    byId[String(v.id||'').toUpperCase()]=v;
    (v.aliases||[]).forEach(function(a){byId[String(a).toUpperCase()]=v;});
    (v.affected||[]).forEach(function(aff){
      if(!aff.package) return;
      (byPackage[aff.package]=byPackage[aff.package]||[]).push(v);
      products[aff.package]=true;});
    String(v.product||'').split(/\s+/).forEach(function(p){
      var cpe=parseCPE(p);
      if(cpe){var k=normalizePackageName(cpe.product);
        (byCpe[k]=byCpe[k]||[]).push(v); products[k]=true;}});
    vulnProductTokens(v).forEach(function(t){
      (byToken[t]=byToken[t]||[]).push(v);});
    if(v.product&&v.product.indexOf('cpe:')<0)
      products[normalizePackageName(v.product)]=true;
  });
  return {byId:byId,byPackage:byPackage,byCpe:byCpe,byToken:byToken,
    stats:{total:(vulns||[]).length,packages:Object.keys(byPackage).length,
      cpeProducts:Object.keys(byCpe).length,tokens:Object.keys(byToken).length,
      products:Object.keys(products).filter(Boolean).length}};
}
function getVulnIndex(vulns){
  vulns=vulns||[];
  var key=vulns.length+':'+hashText(vulns.map(function(v){
    return v.id+'@'+(v.date||'');}).join('|'));
  if(_vulnIndexCache.key===key&&_vulnIndexCache.index)
    return {index:_vulnIndexCache.index,cached:true};
  var index=buildVulnIndex(vulns);
  _vulnIndexCache={key:key,index:index};
  return {index:index,cached:false};
}
function matchSoftwareVulnsIndexed(software,vulns){
  var index=(vulns&&vulns.byPackage)?vulns:getVulnIndex(vulns).index;
  var candidates={},list=[];
  (software||[]).forEach(function(sw){
    var name=normalizePackageName(sw.name);
    [].concat(index.byPackage[name]||[],index.byCpe[name]||[])
      .forEach(function(v){if(!candidates[v.id]){candidates[v.id]=true;list.push(v);}});
  });
  return matchSoftwareVulns(software,list);
}
function matchIntelIndexed(assets,vulns){
  var index=(vulns&&vulns.byToken)?vulns:getVulnIndex(vulns).index;
  var candidates={},list=[];
  (assets||[]).forEach(function(a){
    var terms=[a.os,a.name].concat((a.software||[]).map(function(s){return s.name||s;}));
    terms.forEach(function(t){
      String(t||'').toLowerCase().split(/[^a-z0-9]+/).forEach(function(tok){
        (index.byToken[tok]||[]).forEach(function(v){
          if(!candidates[v.id]){candidates[v.id]=true;list.push(v);}});});
    });
  });
  return matchIntel(assets,list);
}
function intelFreshnessDashboard(state,now){
  state=state||{}; var nowMs=now?Date.parse(now):Date.now();
  var meta=state.intelSources||{}, vulns=state.vulns||[];
  var plan={}; intelUpdatePlan(state,now).forEach(function(p){plan[p.id]=p;});
  var rows=VULN_SOURCE_REGISTRY.map(function(src){
    var m=meta[src.id]||{}, sm=intelSourceMeta(src.id);
    var mine=vulns.filter(function(v){
      return (v.sources||[v.source||'']).join(' ').toLowerCase()
        .indexOf(src.id==='kev'?'kev':src.id)>=0||
        String(v.source||'').toLowerCase()
          .indexOf(src.name.split(' ')[0].toLowerCase())>=0;});
    var products={};
    mine.forEach(function(v){vulnProductTokens(v).forEach(function(t){products[t]=true;});
      (v.affected||[]).forEach(function(a){if(a.package)products[a.package]=true;});});
    var age=m.fetchedAt?(nowMs-Date.parse(m.fetchedAt))/864e5:null;
    var status=!src.verified?'unverified':(age==null?'none':
      (age<=sm.staleDays?'fresh':(age<=sm.staleDays*3?'aging':'stale')));
    return {id:src.id,name:src.name,verified:src.verified,route:sm.route,
      incremental:sm.incremental,count:m.count!=null?m.count:mine.length,
      products:m.products!=null?m.products:Object.keys(products).length,
      coverage:src.coverage,licence:src.licence,lastSuccess:m.fetchedAt||'',
      lastChecked:m.checkedAt||'',ageDays:age==null?null:Math.floor(age),
      status:status,stale:status==='stale'||status==='none',
      lastError:m.lastError||'',nextRetryAt:m.nextRetryAt||'',
      conditional:!!(m.etag||m.lastModified),
      nextDue:plan[src.id]?(plan[src.id].nextRetryAt||''):''};
  });
  var adv=state.vendorAdvisories||[];
  rows.push({id:'vendor',name:'Vendor advisories',verified:true,route:'central',
    incremental:'etag',count:adv.length,
    products:Object.keys(adv.reduce(function(o,a){o[a.vendor||'']=true;return o;},{})).length,
    coverage:'廠商公告',licence:'逐廠商官方渠道',
    lastSuccess:(meta.vendor||{}).fetchedAt||'',lastChecked:(meta.vendor||{}).checkedAt||'',
    ageDays:(meta.vendor||{}).fetchedAt?
      Math.floor((nowMs-Date.parse(meta.vendor.fetchedAt))/864e5):null,
    status:adv.length?'fresh':'none',stale:!adv.length,
    lastError:(meta.vendor||{}).lastError||'',nextRetryAt:(meta.vendor||{}).nextRetryAt||'',
    conditional:!!((meta.vendor||{}).etag||(meta.vendor||{}).lastModified),nextDue:''});
  var idx=getVulnIndex(vulns);
  return {rows:rows,totalVulns:vulns.length,
    totalCount:rows.reduce(function(n,r){return n+(r.count||0);},0),
    staleCount:rows.filter(function(r){return r.stale&&r.verified;}).length,
    unverifiedCount:rows.filter(function(r){return !r.verified;}).length,
    errorCount:rows.filter(function(r){return r.lastError;}).length,
    index:idx.index.stats,indexCached:idx.cached,assetsUploaded:false,
    generatedAt:new Date(nowMs).toISOString()};
}

/* ---------- v2.0.0 log centre: one clear list, secrets never logged ---------- */
var LOG_CATEGORIES=['scan','patch','login','system','notification','report','import','settings','incident'];
function redactLogText(v){
  var s=String(v==null?'':v);
  s=s.replace(/(password|passwd|pwd|token|secret|api[_-]?key|authorization)\s*[:=]\s*\S+/gi,'$1=[redacted]');
  s=s.replace(/Bearer\s+[A-Za-z0-9._-]+/gi,'Bearer [redacted]');
  s=s.replace(/\b(sk-ant-|sk-|gsk_|ghp_)[A-Za-z0-9_-]{8,}/g,'[redacted-key]');
  s=s.replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,'[redacted-key]');
  return s.slice(0,500);
}
function normalizeLogEntry(raw){
  raw=raw||{};
  var at=raw.at||raw.time||raw.date||new Date().toISOString();
  if(!isNaN(Date.parse(at))&&String(at).length===10) at=at+'T00:00:00.000Z';
  return {id:String(raw.id||('log-'+hashText(JSON.stringify([at,raw.category,raw.action,raw.actor,raw.detail])))),
    at:String(at),category:LOG_CATEGORIES.indexOf(raw.category)>=0?raw.category:'system',
    action:redactLogText(raw.action||'event'),actor:redactLogText(raw.actor||'system'),
    result:['success','warning','failed','partial','info'].indexOf(raw.result)>=0?raw.result:'info',
    detail:redactLogText(raw.detail||''),source:String(raw.source||'app')};
}
function ensureLogs(state){
  state=state||{};
  state.logs=Array.isArray(state.logs)?state.logs:[];
  state.logSettings=state.logSettings||{};
  state.logSettings.retentionDays=clamp(Math.round(Number(state.logSettings.retentionDays)||365),30,3650);
  state.logSettings.maskSensitive=state.logSettings.maskSensitive!==false;
  return state;
}
function pruneLogs(state,opts){
  ensureLogs(state); opts=opts||{};
  var days=clamp(Math.round(Number(opts.retentionDays)||state.logSettings.retentionDays),30,3650);
  var cutoff=(opts.now?Date.parse(opts.now):Date.now())-days*864e5;
  var before=state.logs.length;
  state.logs=state.logs.filter(function(l){return Date.parse(l.at)>=cutoff;}).slice(-2000);
  return {kept:state.logs.length,removed:before-state.logs.length,retentionDays:days};
}
function addLog(state,entry){
  ensureLogs(state);
  var rec=normalizeLogEntry(entry);
  if(!state.logs.some(function(l){return l.id===rec.id&&l.at===rec.at;})) state.logs.push(rec);
  pruneLogs(state);
  return rec;
}
function derivedLogs(state){
  state=state||{}; var out=[];
  (state.scanHistory||[]).forEach(function(h,i){
    out.push({id:'derived-scan-'+i+'-'+h.date,at:h.date,category:'scan',action:'full_scan_done',
      actor:'admin',result:'success',detail:'score='+(h.score==null?'':h.score),source:'scan_history'}); });
  ((state.scheduledScan&&state.scheduledScan.records)||[]).forEach(function(r){
    out.push({id:'derived-'+r.id,at:r.finishedAt||r.startedAt,category:'scan',
      action:'scheduled_scan_'+(r.status||'done'),actor:r.trigger||'schedule',
      result:r.status==='success'?'success':'warning',
      detail:'scope='+(r.scope||'')+' assets='+(r.assetCount||0),source:'scheduled_scan'}); });
  (state.quickHistory||[]).forEach(function(h){
    out.push({id:'derived-'+h.id,at:h.at,category:'scan',
      action:h.cancelled?'quick_scan_cancelled':'quick_scan_done',actor:'admin',
      result:h.cancelled?'partial':'success',
      detail:'observed='+h.observed+' new='+h.newCount,source:'quick_history'}); });
  Object.keys(state.assignments||{}).forEach(function(k){
    var a=state.assignments[k]||{};
    if(a.status==='done'||a.completedAt) out.push({id:'derived-patch-'+hashText(k),
      at:a.completedAt||a.due||new Date().toISOString().slice(0,10),category:'patch',
      action:'patch_done',actor:a.owner||'admin',result:'success',detail:k,source:'assignments'});
  });
  Object.keys(state.patchApproved||{}).forEach(function(k){
    if(state.patchApproved[k]) out.push({id:'derived-approve-'+hashText(k),
      at:(state.patchApprovedAt&&state.patchApprovedAt[k])||new Date().toISOString().slice(0,10),
      category:'patch',action:'patch_approved',actor:'admin',result:'info',detail:k,source:'patch_plan'});
  });
  (state.reportLibrary||[]).forEach(function(r){
    out.push({id:'derived-'+r.id,at:r.generatedAt,category:'report',action:'report_generated',
      actor:'admin',result:'success',detail:r.type+(r.masked?' masked':''),source:'report_library'}); });
  (state.incidents||[]).forEach(function(inc,ii){
    (inc.timeline||[]).forEach(function(t,ti){
      out.push({id:'derived-incident-'+ii+'-'+ti,at:t.at||inc.date||new Date().toISOString().slice(0,10),
        category:'incident',action:'incident_update',actor:inc.owner||'admin',
        result:inc.status==='closed'?'success':'warning',
        detail:(inc.title||'')+' '+(t.note||''),source:'incidents'}); });
  });
  var seen=(state.popupState&&state.popupState.seen)||{};
  Object.keys(seen).forEach(function(k){
    if(seen[k].shownAt) out.push({id:'derived-popup-'+hashText(k),at:seen[k].shownAt,
      category:'notification',action:'notification_shown',actor:'system',result:'info',
      detail:k.split(':')[0],source:'popup'});
    if(seen[k].handledAt) out.push({id:'derived-popup-handled-'+hashText(k),at:seen[k].handledAt,
      category:'notification',action:'notification_handled',actor:'admin',result:'success',
      detail:k.split(':')[0],source:'popup'});
  });
  ((state.sync&&state.sync.devices)||[]).forEach(function(d){
    if(d.lastSeen) out.push({id:'derived-login-'+d.id,at:typeof d.lastSeen==='number'?new Date(d.lastSeen*1000).toISOString():d.lastSeen,
      category:'login',action:d.revoked?'device_revoked':'device_seen',
      actor:d.name||d.id,result:d.revoked?'warning':'info',detail:d.type||'',source:'devices'});
  });
  (state.serverAudit||[]).forEach(function(a){
    var action=String(a.action||'');
    out.push({id:'derived-server-'+hashText(JSON.stringify(a)),at:a.at||a.time||a.date,
      category:/login|pair|device|logout/.test(action)?'login':(/scan/.test(action)?'scan':'system'),
      action:action,actor:a.user||a.username||'server',
      result:/fail|revoked|conflict/.test(action)?'warning':'success',
      detail:a.detail||'',source:'central_server'}); });
  return out.map(normalizeLogEntry);
}
function maskLogEntry(entry){
  var e=clone(entry);
  e.detail=String(e.detail||'').replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g,function(ip){return maskValue(ip);})
    .replace(/\b[0-9A-F]{2}(?::[0-9A-F]{2}){5}\b/gi,'AA:BB:**:**:**:**');
  e.actor=maskValue(e.actor);
  return e;
}
function logReview(state,opts){
  state=state||{}; opts=opts||{}; ensureLogs(state);
  var all=state.logs.map(normalizeLogEntry).concat(derivedLogs(state));
  var seen={},dedup=[];
  all.forEach(function(l){ var k=l.id+'|'+l.at+'|'+l.action;
    if(!seen[k]){seen[k]=true;dedup.push(l);} });
  var q=String(opts.query||'').toLowerCase();
  var rows=dedup.filter(function(l){
    return (!opts.category||opts.category==='all'||l.category===opts.category)&&
      (!opts.result||opts.result==='all'||l.result===opts.result)&&
      (!opts.from||l.at>=opts.from)&&(!opts.to||l.at<=opts.to)&&
      (!q||(l.at+' '+l.category+' '+l.action+' '+l.actor+' '+l.result+' '+l.detail).toLowerCase().indexOf(q)>=0);
  }).sort(function(a,b){return b.at.localeCompare(a.at);});
  var total=rows.length;
  if(opts.limit) rows=rows.slice(0,opts.limit);
  if(opts.mask) rows=rows.map(maskLogEntry);
  var byCategory={}; LOG_CATEGORIES.forEach(function(c){byCategory[c]=0;});
  dedup.forEach(function(l){byCategory[l.category]++;});
  return {rows:rows,total:total,allTotal:dedup.length,byCategory:byCategory,
    retentionDays:state.logSettings.retentionDays,
    maskSensitive:state.logSettings.maskSensitive,secretsLogged:false};
}
function logCsvRows(state,opts){
  var review=logReview(state,Object.assign({},opts||{},{limit:0}));
  return [['time','category','action','actor','result','detail','source']].concat(
    review.rows.map(function(l){return [l.at,l.category,l.action,l.actor,l.result,l.detail,l.source];}));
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
    autoLayout: autoLayout, nodeHealth: nodeHealth, ROOM_TEMPLATES: ROOM_TEMPLATES, ORG_TEMPLATES: ORG_TEMPLATES, applyOrgTemplate: applyOrgTemplate, orgRoleKey: orgRoleKey, CLOUD_ROOM: CLOUD_ROOM, UNASSIGNED_ROOM: UNASSIGNED_ROOM, normalizeRoom: normalizeRoom, effectiveRooms: effectiveRooms, roomById: roomById, assetRoomId: assetRoomId, addRoom: addRoom, renameRoom: renameRoom, deleteRoom: deleteRoom, assignAssets: assignAssets, roomSummary: roomSummary, roomCsvRows: roomCsvRows, parseRoomCSV: parseRoomCSV, applyRoomImport: applyRoomImport, filterDiagram: filterDiagram, CLOUD_CHECKS: CLOUD_CHECKS, AI_PROVIDERS: AI_PROVIDERS, guessProvider: guessProvider, wifiAps: wifiAps, wifiFindings: wifiFindings, INTEL_SOURCES: INTEL_SOURCES, parseKEV: parseKEV, parseNVD: parseNVD, intelFreshness: intelFreshness, matchIntel: matchIntel, CLOUD_PROVIDERS: CLOUD_PROVIDERS, cloudSnapshotFindings: cloudSnapshotFindings, updateRecommendations: updateRecommendations, checkUpdateCompatibility: checkUpdateCompatibility, UPDATE_FLOW_STEPS: UPDATE_FLOW_STEPS, updateFlow: updateFlow, aiAdvisor: aiAdvisor, TOUR_STEPS: TOUR_STEPS, TUTORIAL_TASKS: TUTORIAL_TASKS, ROLE_PATHS: ROLE_PATHS, FAQ_ITEMS: FAQ_ITEMS, tutorialPath: tutorialPath, searchFaq: searchFaq, makePracticeState: makePracticeState, practiceIsolationOk: practiceIsolationOk, backupReview: backupReview, accountReview: accountReview, phishingCheck: phishingCheck, assetLifecycle: assetLifecycle, complianceReview: complianceReview, trendReview: trendReview, vendorReview: vendorReview, BACKUP_TIME_TEMPLATES: BACKUP_TIME_TEMPLATES, backupScheduleReview: backupScheduleReview, securityCentre: securityCentre, unifiedTodos: unifiedTodos, incidentTimeline: incidentTimeline, DEVICE_TYPES: DEVICE_TYPES, deviceKind: deviceKind, ensureSync: ensureSync, queueChange: queueChange, flushDecision: flushDecision, markSynced: markSynced, syncStatus: syncStatus, pairingIssue: pairingIssue, pairingRedeem: pairingRedeem, revokeDevice: revokeDevice, activeDevices: activeDevices, relayPackage: relayPackage, relayDiff: relayDiff, relayMerge: relayMerge, encryptRelay: encryptRelay, decryptRelay: decryptRelay, relayCryptoAvailable: relayCryptoAvailable, CROSS_DEVICE_MODES: CROSS_DEVICE_MODES, ROLE_DEVICE_EXAMPLES: ROLE_DEVICE_EXAMPLES, findingConfidence: findingConfidence, coverageReview: coverageReview, rescanReview: rescanReview, exceptionReview: exceptionReview, SLA_DEFAULT_DAYS: SLA_DEFAULT_DAYS, slaReview: slaReview, discoveryReview: discoveryReview, exposureReview: exposureReview, parseSoftwareCSV: parseSoftwareCSV, sbomReview: sbomReview, weeklySummary: weeklySummary, notificationTemplate: notificationTemplate, searchAssets: searchAssets, bulkAssign: bulkAssign, SHORTCUTS: SHORTCUTS, VULN_SOURCE_REGISTRY: VULN_SOURCE_REGISTRY, normalizePackageName: normalizePackageName, parseCPE: parseCPE, compareVersions: compareVersions, versionInRange: versionInRange, parseOSV: parseOSV, parseGHSA: parseGHSA, parseEPSS: parseEPSS, applyEPSS: applyEPSS, sortByRisk: sortByRisk, parseMSRC: parseMSRC, parseCSAF: parseCSAF, parseHKCERTRss: parseHKCERTRss, parseScannerCSV: parseScannerCSV, parseWazuhJSON: parseWazuhJSON, parseScannerXML: parseScannerXML, parseScannerReport: parseScannerReport, mergeVulns: mergeVulns, matchSoftwareVulns: matchSoftwareVulns, vulnDbHealth: vulnDbHealth, intelOfflinePack: intelOfflinePack, importIntelPack: importIntelPack, SCHEDULE_TASKS: SCHEDULE_TASKS, OFFPEAK_TEMPLATES: OFFPEAK_TEMPLATES, SOURCE_RATE_LIMITS: SOURCE_RATE_LIMITS, defaultScheduleSettings: defaultScheduleSettings, applySchedulePreset: applySchedulePreset, clampScheduleSettings: clampScheduleSettings, nextRun: nextRun, schedulePreview: schedulePreview, exportScheduleSettings: exportScheduleSettings, importScheduleSettings: importScheduleSettings, HYPERVISORS: HYPERVISORS, vlanReview: vlanReview, virtualizationReview: virtualizationReview, parseVirtualizationCSV: parseVirtualizationCSV, parseVirtualizationJSON: parseVirtualizationJSON, virtualizationTemplate: virtualizationTemplate, vlanTemplate: vlanTemplate, parseVlanCSV: parseVlanCSV, SCORE_CATEGORIES: SCORE_CATEGORIES, SCORE_WEIGHT_TEMPLATES: SCORE_WEIGHT_TEMPLATES, scoreGrade: scoreGrade, normalizeScoreWeights: normalizeScoreWeights, securityScore: securityScore, SCAN_SCOPES: SCAN_SCOPES, defaultScheduledScan: defaultScheduledScan, ensureScheduledScan: ensureScheduledScan, previousRun: previousRun, scheduledScanReview: scheduledScanReview, scopedAssets: scopedAssets, runScheduledScan: runScheduledScan, scanNoticeTemplate: scanNoticeTemplate, POPUP_CATEGORIES: POPUP_CATEGORIES, QUIET_TEMPLATES: QUIET_TEMPLATES, defaultPopupSettings: defaultPopupSettings, ensurePopup: ensurePopup, isQuietTime: isQuietTime, popupCandidates: popupCandidates, popupDecision: popupDecision, markPopup: markPopup,NETWORK_TYPES:NETWORK_TYPES,NETWORK_PURPOSES:NETWORK_PURPOSES,NETWORK_ISOLATION:NETWORK_ISOLATION,normalizeNetwork:normalizeNetwork,normalizeWifiAp:normalizeWifiAp,derivedNetworks:derivedNetworks,effectiveNetworks:effectiveNetworks,ensureNetworks:ensureNetworks,networkById:networkById,addNetwork:addNetwork,updateNetwork:updateNetwork,deleteNetwork:deleteNetwork,assignAssetsToNetwork:assignAssetsToNetwork,assetNetworkId:assetNetworkId,suggestNetworkForAsset:suggestNetworkForAsset,wifiSsidReview:wifiSsidReview,networkFindings:networkFindings,networkReview:networkReview,networkCsvRows:networkCsvRows,parseNetworkCSV:parseNetworkCSV,applyNetworkImport:applyNetworkImport,ensureNetworkSchedules:ensureNetworkSchedules,networkScheduleReview:networkScheduleReview,runNetworkScheduledScan:runNetworkScheduledScan,VENDOR_REGISTRY:VENDOR_REGISTRY,vendorById:vendorById,vendorRecommendations:vendorRecommendations,normalizeVendorAdvisory:normalizeVendorAdvisory,parseVendorFeed:parseVendorFeed,parseVendorAdvisoryImport:parseVendorAdvisoryImport,mergeVendorAdvisories:mergeVendorAdvisories,matchVendorAdvisories:matchVendorAdvisories,vendorAdvisoryReview:vendorAdvisoryReview,vendorFetchPlan:vendorFetchPlan,ENDPOINT_BRANDS:ENDPOINT_BRANDS,isComputer:isComputer,endpointStatus:endpointStatus,patchInfo:patchInfo,deviceHealth:deviceHealth,healthReview:healthReview,auditControls:auditControls,auditSample:auditSample,auditPack:auditPack,CHECKLIST_ITEMS:CHECKLIST_ITEMS,comprehensiveChecklist:comprehensiveChecklist,hashText:hashText,REPORT_TYPES:REPORT_TYPES,reportTypeData:reportTypeData,saveReportRecord:saveReportRecord,searchReports:searchReports,pruneReports:pruneReports,qrEncode:qrEncode,qrSvg:qrSvg,ONBOARD_STEPS:ONBOARD_STEPS,onboardingReview:onboardingReview,COLLECTOR_GUIDES:COLLECTOR_GUIDES,collectorGuide:collectorGuide,sharePack:sharePack,sharePackLeaks:sharePackLeaks,workOrders:workOrders,workOrderCsvRows:workOrderCsvRows,assetLabel:assetLabel,assetLabels:assetLabels,offlineIntelPack:offlineIntelPack,importOfflineIntelPack:importOfflineIntelPack,paginate:paginate,perfReview:perfReview,accessibilityReview:accessibilityReview,siteSummaryFile:siteSummaryFile,importSiteSummaries:importSiteSummaries,multiSiteReview:multiSiteReview,budgetPlan:budgetPlan,EXERCISE_SCENARIOS:EXERCISE_SCENARIOS,exerciseReview:exerciseReview,recordExercise:recordExercise,contractRegister:contractRegister,POSTER_LINES:POSTER_LINES,feedbackTemplate:feedbackTemplate,versionUpdateReview:versionUpdateReview,aiAnswer:aiAnswer,weaknessChain:weaknessChain,vendorSummary:vendorSummary,phishingExplain:phishingExplain,patchSchedule:patchSchedule,anomalyReview:anomalyReview,managementSummary:managementSummary,trainingQuiz:trainingQuiz,POLICY_TEMPLATES:POLICY_TEMPLATES,policyLibrary:policyLibrary,GOV_ROLES:GOV_ROLES,responsibilityMatrix:responsibilityMatrix,maturityReview:maturityReview,INCIDENT_ROLES:INCIDENT_ROLES,incidentCommand:incidentCommand,MEETING_AGENDA:MEETING_AGENDA,defenceCalendar:defenceCalendar,buildIcs:buildIcs,calendarExport:calendarExport,
QUICK_COMMON_PORTS:QUICK_COMMON_PORTS,QUICK_FOCUS_ITEMS:QUICK_FOCUS_ITEMS,parseIPv4:parseIPv4,isPrivateIPv4:isPrivateIPv4,parseCIDR:parseCIDR,ipInCidr:ipInCidr,defaultQuickSettings:defaultQuickSettings,clampQuickSettings:clampQuickSettings,ensureQuick:ensureQuick,authorizedQuickTargets:authorizedQuickTargets,quickEstimateSeconds:quickEstimateSeconds,quickScanPlan:quickScanPlan,normalizeMac:normalizeMac,fingerprintDevice:fingerprintDevice,normalizeQuickObservation:normalizeQuickObservation,quickObservationHash:quickObservationHash,classifyQuickObservation:classifyQuickObservation,devicePresence:devicePresence,runQuickScan:runQuickScan,applyQuickScan:applyQuickScan,acknowledgeNewDevice:acknowledgeNewDevice,quickOnePager:quickOnePager,quickObservationsFromState:quickObservationsFromState,
INTEL_UPDATE_META:INTEL_UPDATE_META,intelSourceMeta:intelSourceMeta,retryBackoffSeconds:retryBackoffSeconds,intelUpdatePlan:intelUpdatePlan,applyIntelUpdate:applyIntelUpdate,buildVulnIndex:buildVulnIndex,getVulnIndex:getVulnIndex,matchSoftwareVulnsIndexed:matchSoftwareVulnsIndexed,matchIntelIndexed:matchIntelIndexed,intelFreshnessDashboard:intelFreshnessDashboard,LOG_CATEGORIES:LOG_CATEGORIES,redactLogText:redactLogText,normalizeLogEntry:normalizeLogEntry,ensureLogs:ensureLogs,pruneLogs:pruneLogs,addLog:addLog,derivedLogs:derivedLogs,logReview:logReview,logCsvRows:logCsvRows};
if (typeof module!== 'undefined' && module.exports) module.exports = api;
root.SP = api;
})(typeof window!== 'undefined'? window: globalThis);
