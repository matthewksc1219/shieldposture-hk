#!/usr/bin/env node
/* ShieldPosture HK tests — core logic, i18n alignment, privacy, scan orchestration. */
'use strict';
const SP = require('../js/core.js');
const I18N = require('../js/i18n.js');
let pass = 0, fail = 0;
function ok(cond, name) { if (cond) { pass++; console.log('  ok - ' + name); } else { fail++; console.log('  FAIL - ' + name); } }
function eq(a, b, name) { ok(a === b, name + ' (got ' + a + ', want ' + b + ')'); }

const demo = SP.demoData();
ok(demo.demo === true && demo.assets.every(a => a.demo), 'demo data labelled');
ok(demo.vulns.every(v => v.demo && !/^CVE-/.test(v.id)), 'demo vulns not fake CVE');

const score = SP.overallScore(demo);
ok(score !== null && score >= 0 && score <= 100, 'overall score in range: ' + score);
eq(SP.overallScore({ assets: [], vulns: [] }), null, 'empty score null');
eq(SP.scoreBand(90), 'good', 'band good'); eq(SP.scoreBand(10), 'critical', 'band critical');

const clean = { id: 'c1', name: 'clean', type: 'windows', checks: { updates: 'ok', firewall: true, antivirus: true, encryption: true, backup: true, openPorts: [443], eol: false } };
eq(SP.assetScore(clean, []), 100, 'clean asset scores 100');
const bad = { id: 'b1', name: 'bad', type: 'windows', checks: { updates: 'overdue', firewall: false, antivirus: false, encryption: false, backup: false, openPorts: [23, 3389], eol: true } };
ok(SP.assetScore(bad, []) < 40, 'bad asset scores low');
ok(SP.assetFindings(bad).some(f => f.code === 'risky_port_23'), 'risky port finding');
eq(SP.topActions(demo, 3).length, 3, 'top3');

const plan = SP.patchPlan(demo);
eq(plan.length, 3, 'patch plan 3 batches');
ok(plan[0].items.length > 0 && plan[0].items.every(i => i.command && i.approved === false), 'batch1 preview commands, not auto-approved');
ok(plan.every(b => b.totalMins >= 0), 'batch totals');

const collector = JSON.stringify({ collector: 'test', asset: { id: 'win-x', name: 'X', type: 'windows', os: 'Windows 11', checks: { updates: 'ok', firewall: true, openPorts: [445, 99999, -1] } } });
const parsed = SP.parseCollectorJSON(collector);
eq(parsed.assets.length, 1, 'collector parse');
eq(JSON.stringify(parsed.assets[0].checks.openPorts), '[445]', 'invalid ports filtered');
let threw = false; try { SP.parseCollectorJSON('{nope'); } catch (e) { threw = true; }
ok(threw, 'invalid JSON throws for UI error');

const csv = 'name,type,os,version,host,updates,firewall,antivirus,encryption,backup,mfa,openports,eol\n' +
  'PC1,windows,Windows 11,23H2,PC1,pending,yes,yes,no,yes,,3389;443,no\n';
const csvParsed = SP.parseCSV(csv);
eq(csvParsed.assets.length, 1, 'csv parse');
eq(csvParsed.assets[0].checks.encryption, false, 'csv bool');
eq(JSON.stringify(csvParsed.assets[0].checks.openPorts), '[3389,443]', 'csv ports');

const withSecrets = { assets: demo.assets, vulns: demo.vulns, apiKey: 'sk-secret', nested: { token: 'abc', keep: 1 } };
const exported = SP.exportState(withSecrets);
ok(!JSON.stringify(exported).includes('sk-secret') && !JSON.stringify(exported).includes('abc'), 'export strips keys');
eq(SP.stripSecrets(withSecrets).nested.keep, 1, 'strip keeps safe fields');

const anon = SP.anonymizedSummary(demo);
ok(!JSON.stringify(anon).includes('192.168') && !JSON.stringify(anon).includes('OFFICE'), 'anonymous summary has no host/IP');
ok(anon.kevCount === 1, 'anon kev count');
const local = SP.localAnalysis(demo);
ok(local.tipKeys.includes('tip_kev') && local.tipKeys.includes('tip_mfa'), 'local analysis tips');
ok(SP.localAnalysis({ assets: [], vulns: [] }).tipKeys.includes('tip_empty'), 'local analysis empty');

eq(SP.guessProvider('sk-ant-xyz'), 'anthropic', 'guess anthropic');
eq(SP.guessProvider('gsk_xyz'), 'groq', 'guess groq');
eq(SP.guessProvider('sk-or-xyz'), 'openrouter', 'guess openrouter');
eq(SP.guessProvider('hello'), '', 'guess unknown empty');
ok(SP.AI_PROVIDERS.filter(p => p.kind === 'local').length >= 4, 'local AI providers listed');
ok(SP.CLOUD_CHECKS.length === 5, 'cloud checklists 5 providers');

/* one-click full scan */
const steps = SP.scanPlan(demo);
eq(steps.length, 8, 'scan plan 8 categories (incl wifi)');
ok(steps.find(s => s.category === 'macos').status === 'uncovered', 'missing category uncovered, not faked');
ok(steps.find(s => s.category === 'windows').status === 'ready', 'present category ready');
ok(steps.find(s => s.category === 'vulnmatch').status === 'ready', 'vulnmatch ready with data');
eq(SP.scanPlan({ assets: [], vulns: [] }).filter(s => s.status === 'uncovered').length, 7, 'empty state mostly uncovered (cloud checklist ready)');
eq(SP.scanPlan(demo, { scope: ['windows', 'vulnmatch'] }).length, 2, 'custom scope');

const sum = SP.summarizeScan(demo);
eq(sum.total, SP.allFindings(demo).length, 'summary total matches findings');
eq(sum.counts.critical + sum.counts.high + sum.counts.medium + sum.counts.low, sum.total, 'summary counts add up');
ok(sum.top.length === 5 && sum.top.every(f => f.command && typeof f.reboot === 'boolean'), 'summary top5 with fix+reboot');
ok(sum.top.some(f => f.reboot === true), 'some fixes need reboot');

const unc = SP.uncoveredList(demo, {});
ok(unc.some(u => u.category === 'macos' && u.how === 'run_collector'), 'uncovered macos with how-to');
ok(unc.some(u => u.category === 'cloud' && u.reason === 'cloud_incomplete'), 'uncovered cloud incomplete');
const uncDone = SP.uncoveredList(demo, Object.fromEntries(
  SP.CLOUD_CHECKS.flatMap(g => g.items.map(i => [g.id + ':' + i, true]))));
ok(!uncDone.some(u => u.category === 'cloud'), 'cloud covered when checklist done');

const diff = SP.diffScans(['a:1:', 'b:2:'], ['b:2:', 'c:3:']);
eq(JSON.stringify(diff.newItems), '["c:3:"]', 'diff new');
eq(JSON.stringify(diff.fixedItems), '["a:1:"]', 'diff fixed');
eq(JSON.stringify(diff.persistentItems), '["b:2:"]', 'diff persistent');


/* report generation */
const repSimple = SP.reportData(demo, 'simple', {});
ok(repSimple.demo === true && repSimple.top.length === 5, 'simple report demo+top5');
const repPro = SP.reportData(demo, 'pro', { mask: true });
ok(repPro.assets.length === demo.assets.length && repPro.vulns.length === 3, 'pro report assets+vulns');
ok(!JSON.stringify(repPro).includes('192.168.1.1') && !JSON.stringify(repPro).includes('OFFICE-PC01'), 'masked report hides IP/host');
eq(SP.maskValue('192.168.1.1'), '192.168.*.*', 'mask IP');
const repFollow = SP.reportData(Object.assign({}, demo, { scanHistory: [
  { date: '2026-12-18', score: 60, counts: {critical:1,high:1,medium:1,low:0}, signatures: ['a:1:'] },
  { date: '2026-12-19', score: 72, counts: {critical:0,high:1,medium:1,low:0}, signatures: ['b:2:'] }] }), 'followup', {});
ok(repFollow.diff.fixedItems.length === 1 && repFollow.batches.length === 3, 'followup diff+batches');
const repSecret = SP.reportData(Object.assign({}, demo, { apiKey: 'sk-should-not-appear' }), 'pro', {});
ok(!JSON.stringify(repSecret).includes('sk-should-not-appear'), 'report strips keys');
const rows = SP.vulnCsvRows(demo, {});
ok(rows[0][0] === 'id' && rows.length > 10 && rows.some(r => r[0] === 'DEMO-2026-001' && r[4] === 'yes'), 'vuln CSV content');
ok(!JSON.stringify(SP.vulnCsvRows(demo, { mask: true })).includes('OFFICE'), 'vuln CSV masked');

/* vulnerability check categories */
const groups = SP.categorizedFindings(demo);
eq(Object.keys(groups).length, 8, 'vc 8 categories (incl wifi)');
ok(groups.os.length > 0 && groups.network.length > 0 && groups.backup.length > 0, 'vc categories populated');
eq(SP.VULN_CATEGORIES.length, 8, 'vc category defs');
const marked = SP.categorizedFindings(Object.assign({}, demo,
  { riskMarks: { 'eol_os:demo-oldwin:': { status: 'accept', reason: 'test', date: '2026-12-19' } } }));
ok(marked.os.some(f => f.mark === 'accept' && f.markReason === 'test'), 'risk mark recorded');


/* company-internal: roles, assignment, credential safety */
eq(JSON.stringify(SP.roleTabs('boss', 'general')), JSON.stringify(['home','scan','network','report','devices','learn','guard','ops','help']), 'boss tabs');
ok(!SP.roleTabs('staff', 'advanced').includes('cloud'), 'staff no cloud tab');
ok(SP.roleTabs('admin', 'advanced').includes('vulns'), 'admin advanced tabs');
eq(SP.assignmentStatus({ status: 'open', due: '2020-01-01' }, '2026-12-19'), 'overdue', 'assignment overdue');
eq(SP.assignmentStatus({ status: 'done', due: '2020-01-01' }, '2026-12-19'), 'done', 'done not overdue');
const SECRET = 'TEST-PASSWORD-DO-NOT-LEAK-123';
const dirty = Object.assign({}, demo, { password: SECRET, agents: [{ provider: 'x', key: SECRET }],
  nested: { token: SECRET, credential: SECRET } });
ok(!JSON.stringify(SP.exportState(dirty)).includes(SECRET), 'export has no test password');
ok(!JSON.stringify(SP.reportData(dirty, 'pro', {})).includes(SECRET), 'report has no test password');
ok(!JSON.stringify(SP.reportData(dirty, 'followup', {})).includes(SECRET), 'followup report has no test password');
ok(!JSON.stringify(SP.anonymizedSummary(dirty)).includes(SECRET), 'AI summary has no credential');
ok(!/password|token|credential|key/i.test(Object.keys(SP.anonymizedSummary(dirty)).join(',')), 'AI summary no credential fields');
ok(!JSON.stringify(SP.vulnCsvRows(dirty, {})).includes(SECRET), 'CSV has no test password');
const fs = require('fs');
ok(fs.existsSync(__dirname + '/../docs/EMPLOYEE_NOTICE.md'), 'employee notice template exists');
ok(fs.existsSync(__dirname + '/../docs/STAFF_ONE_PAGER.md'), 'staff one-pager exists');
ok(fs.existsSync(__dirname + '/../docs/INTERNAL_DEPLOYMENT.md'), 'internal deployment guide exists');
const appSrc = fs.readFileSync(__dirname + '/../js/app.js', 'utf8');
ok(appSrc.includes('delete a.key'), 'keys stripped before localStorage save');
ok(!appSrc.includes('adSlot') && !appSrc.includes('adsOff'), 'no ad slot / ad-removal switch in code');
const codeFiles = ['index.html', 'js/app.js', 'js/core.js', 'js/i18n.js', 'css/app.css'];
const codeAll = codeFiles.map(f => fs.readFileSync(__dirname + '/../' + f, 'utf8')).join('\n');
ok(!/adsense|googletagmanager|google-analytics|doubleclick|adslot|data-ad-client|fbq\(|gtag\(/i.test(codeAll), 'no ad/tracker code anywhere');
ok(!I18N.STR['zh-Hant'].ad_demo && !!I18N.STR['zh-Hant'].no_ads_note, 'no ad strings, no-ads principle string');


/* diagrams */
const diag = SP.buildDiagram(demo, 'network');
ok(diag.nodes.length >= 8 && diag.edges.some(e => e.inferred), 'network diagram generated with inferred edges');
ok(diag.nodes.some(n => n.health === 'red' || n.health === 'yellow'), 'diagram health lights');
const arch = SP.buildDiagram(demo, 'arch');
ok(arch.nodes.some(n => n.id === 'internet') && arch.nodes.some(n => n.id === 'backup'), 'arch diagram layers');
const manual = JSON.parse(JSON.stringify(diag));
const target = manual.nodes.find(n => n.assetId === 'demo-win');
target.x = 111; target.y = 222; target.label = 'My PC'; target.manual = true;
manual.nodes.push({ id: 'manual-1', label: 'Printer', type: 'printer', x: 10, y: 10, manual: true });
manual.edges.push({ from: 'manual-1', to: 'n-demo-win', inferred: false, manual: true });
const merged = SP.mergeDiagram(manual, SP.buildDiagram(demo, 'network'));
const kept = merged.diagram.nodes.find(n => n.assetId === 'demo-win');
ok(kept.x === 111 && kept.label === 'My PC', 'merge preserves manual position/name');
ok(merged.diagram.nodes.some(n => n.id === 'manual-1'), 'merge keeps manual node');
ok(merged.diagram.edges.some(e => e.manual), 'merge keeps manual edge');
ok(merged.conflicts.length >= 1, 'merge lists conflicts');
const shrunk = SP.mergeDiagram(diag, SP.buildDiagram({ assets: [], vulns: [] }, 'network'));
ok(shrunk.missing.length > 0 && shrunk.diagram.nodes.some(n => n.missing), 'missing devices flagged');
const laid = SP.autoLayout(diag);
ok(laid.nodes.every(n => typeof n.x === 'number' && typeof n.y === 'number'), 'auto layout positions');


/* rooms: site -> floor -> room -> device */
const roomState = SP.demoData();
ok(roomState.rooms.length === 5 && roomState.assets.every(a => a.roomId), 'demo rooms assigned');
const sums = SP.roomSummary(roomState);
ok(sums.length === 6 && sums.some(r => r.room.id === 'room-cloud' && r.assetCount === 2), 'cloud virtual room summary');
ok(sums.find(r => r.room.id === 'room-server').assetCount === 7, 'server room devices');
ok(sums.every(r => r.score === null || (r.score >= 0 && r.score <= 100)), 'room scores in range');
ok(sums.find(r => r.room.id === 'room-warehouse').worstAsset.id === 'demo-oldwin', 'room worst asset');
ok(sums.find(r => r.room.id === 'room-warehouse').counts.critical >= 1, 'room critical count');
const newRoom = SP.addRoom(roomState, { name: '接待處', site: '分店', floor: '地下', template: 'reception', owner: '行政部' });
ok(!!newRoom && SP.roomById(roomState, newRoom.id).floor === '地下', 'add room with floor/site');
ok(SP.renameRoom(roomState, newRoom.id, { name: '接待大堂' }) && SP.roomById(roomState, newRoom.id).name === '接待大堂', 'rename room');
eq(SP.assignAssets(roomState, ['demo-win', 'demo-printer'], newRoom.id), 2, 'bulk assign to room');
ok(SP.assetRoomId(roomState, roomState.assets.find(a => a.id === 'demo-win')) === newRoom.id, 'bulk assign applied');
ok(SP.deleteRoom(roomState, newRoom.id) && roomState.assets.find(a => a.id === 'demo-win').roomId === '', 'delete room unassigns, keeps device');
ok(SP.roomSummary(roomState).some(r => r.room.id === 'room-unassigned' && r.assetCount === 2), 'unassigned room appears');
ok(!SP.deleteRoom(roomState, 'room-cloud'), 'cannot delete cloud virtual room');
const roomDiag = SP.buildDiagram(SP.demoData(), 'network');
ok(roomDiag.rooms.length === 6 && roomDiag.nodes.filter(n => n.assetId).every(n => n.roomId), 'diagram room boxes + node rooms');
const boxesSorted = roomDiag.rooms.slice().sort((a, b) => a.y - b.y);
ok(boxesSorted.every((b, i) => i === 0 || b.y >= boxesSorted[i - 1].y + boxesSorted[i - 1].h), 'room boxes do not overlap');
const single = SP.filterDiagram(roomDiag, SP.demoData(), { mode: 'room', roomId: 'room-server' });
ok(single.rooms.length === 1 && single.nodes.some(n => n.external && n.externalRoom), 'single room filter + external stubs labelled');
ok(single.nodes.filter(n => n.assetId && !n.external).every(n => n.roomId === 'room-server'), 'single room only its devices');
const floorF = SP.filterDiagram(roomDiag, SP.demoData(), { mode: 'floor', floor: '地下', site: '總公司' });
ok(floorF.rooms.length === 1 && floorF.rooms[0].id === 'room-warehouse', 'floor filter');
const archRooms = SP.buildDiagram(SP.demoData(), 'arch');
ok(archRooms.nodes.some(n => n.assetId === 'demo-cloud' && n.roomId === 'room-cloud'), 'arch cloud in virtual room');
ok(archRooms.nodes.some(n => n.assetId === 'demo-nas' && n.roomId === 'room-server'), 'arch server room components');
const roomCsv = SP.roomCsvRows(SP.demoData());
ok(roomCsv[0].includes('room') && roomCsv.some(r => r[1] === '伺服器房' && r[7] === 'NAS 備份機'), 'room CSV rows');
const parsedRooms = SP.parseRoomCSV(roomCsv.map(r => r.map(c => '"' + String(c).replace(/"/g, '""') + '"').join(',')).join('\n'));
ok(parsedRooms.rooms.length >= 5 && parsedRooms.assignments.length === 14, 'room CSV parse roundtrip');
const importState = SP.demoData();
importState.assets.forEach(a => { a.roomId = ''; });
ok(SP.applyRoomImport(importState, parsedRooms) === 14, 'room CSV import assigns');
ok(importState.assets.find(a => a.id === 'demo-nas').roomId === 'room-server', 'room import mapping correct');
const repRooms = SP.reportData(SP.demoData(), 'simple', {});
ok(repRooms.rooms.length === 6 && repRooms.rooms.some(r => r.name === '伺服器房' && r.owner === 'IT 部'), 'simple report room overview');
ok(!JSON.stringify(SP.reportData(SP.demoData(), 'pro', { mask: true })).includes('伺服器房'), 'masked report hides room names');
ok(SP.exportState(SP.demoData()).rooms.length === 5, 'export includes rooms');
const collectorRoom = SP.parseCollectorJSON(JSON.stringify({ rooms: [{ id: 'r1', name: 'IT 房', floor: '2樓' }],
  assets: [{ id: 'a1', name: 'PC', type: 'windows', roomId: 'r1', checks: {} }] }));
ok(collectorRoom.rooms.length === 1 && collectorRoom.assets[0].roomId === 'r1', 'collector rooms import');
const csvRoom = SP.parseCSV('name,type,room,floor,site\nPC9,windows,辦公室,1樓,總公司\n');
ok(csvRoom.assets[0].roomName === '辦公室' && csvRoom.assets[0].floor === '1樓', 'asset CSV room columns');
ok(SP.ROOM_TEMPLATES.includes('server') && SP.ROOM_TEMPLATES.includes('classroom'), 'room templates');
ok(!JSON.stringify(SP.roomCsvRows(Object.assign({}, SP.demoData(), { password: SECRET }))).includes(SECRET), 'room CSV no password');


/* organisation templates */
eq(Object.keys(SP.ORG_TEMPLATES).length, 5, 'org templates 5 types');
ok(SP.ORG_TEMPLATES.school.rooms.some(r => r.name === '電腦室'), 'school rooms');
ok(SP.ORG_TEMPLATES.carehome.rooms.some(r => r.name.includes('藥房')), 'carehome rooms');
ok(SP.ORG_TEMPLATES.ngo.rooms.some(r => r.name === '輔導室'), 'ngo rooms');
const orgState = { rooms: [], assets: [], orgType: 'company' };
eq(SP.applyOrgTemplate(orgState, 'school'), 7, 'apply school template rooms');
eq(orgState.orgType, 'school', 'org type set');
eq(SP.applyOrgTemplate(orgState, 'school'), 0, 'apply template no duplicates');
eq(SP.orgRoleKey('school', 'boss'), 'org_role_school_boss', 'school role name key');
eq(SP.orgRoleKey('ngo', 'staff'), 'org_role_ngo_staff', 'ngo role name key');
const schoolDemo = SP.demoData('school');
ok(schoolDemo.orgType === 'school' && schoolDemo.rooms.some(r => r.name === '伺服器房'), 'school demo data');
ok(schoolDemo.assets.every(a => a.roomId), 'school demo assets assigned');
const careDemo = SP.demoData('carehome');
ok(careDemo.rooms.some(r => r.name.includes('護士站')), 'carehome demo data');
eq(SP.reportData(Object.assign({}, SP.demoData(), { orgType: 'ngo' }), 'simple', {}).orgType, 'ngo', 'report org wording type');
ok(!!I18N.STR['zh-Hant'].org_privacy_school && !!I18N.STR['en'].rep_org_disclaimer, 'org privacy + report disclaimer strings');

/* v1.2.0 wifi / intel / cloud / update / advisor */
const wifiState={orgType:'school',assets:[],vulns:[],wifi:{aps:[
 {id:'ap1',ssid:'School',bssid:'AA:1',encryption:'open',wps:true,guest:true,guestIsolated:false,known:true,roomId:'r1'},
 {id:'ap2',ssid:'School',bssid:'BB:2',encryption:'wep',known:false},
 {id:'ap3',ssid:'Staff',bssid:'CC:3',encryption:'wpa3',wps:false,known:true,enterpriseAuth:true}]}};
const wf=SP.wifiFindings(wifiState).map(f=>f.code);
ok(wf.includes('wifi_open')&&wf.includes('wifi_wep')&&wf.includes('wifi_wps')&&wf.includes('wifi_guest_not_isolated'),'wifi open/wep/wps/guest rules');
ok(wf.includes('wifi_suspect_ap')&&wf.includes('wifi_unknown_ap'),'wifi suspect AP confirm-first');
eq(SP.categorizedFindings(wifiState).wifi.length,wf.length,'wifi 8th category');
ok(SP.scanPlan(wifiState).some(s=>s.id==='wifi'&&s.status==='ready'),'wifi in one-click scan');
const kev=SP.parseKEV({vulnerabilities:[{cveID:'CVE-2026-1',vendorProject:'Microsoft',product:'Windows 11',vulnerabilityName:'RCE',dateAdded:'2026-12-01',requiredAction:'patch'}]});
eq(kev[0].kev,true,'KEV parse');
const matched=SP.matchIntel([{id:'a1',os:'Windows 11',name:'PC'}],kev);
eq(matched[0].assetIds[0],'a1','intel local matching');
const nvd=SP.parseNVD({vulnerabilities:[{cve:{id:'CVE-2026-2',descriptions:[{lang:'en',value:'flaw'}],metrics:{cvssMetricV31:[{cvssData:{baseScore:8.1}}]},published:'2026-12-02T00:00:00'}}]});
eq(nvd[0].cvss,8.1,'NVD parse cvss');
ok(SP.intelFreshness({fetchedAt:'2026-11-01'},'2026-12-19').stale,'intel stale label');
ok(SP.cloudSnapshotFindings({provider:'aws',publicStorage:true,broadPermissions:true,mfaEnabled:false}).length===3,'cloud snapshot findings');
eq(SP.CLOUD_PROVIDERS.length,5,'cloud providers 5');
ok(SP.updateRecommendations(SP.demoData()).some(u=>u.urgency==='critical'),'update recommendations urgent first');
const compat=SP.checkUpdateCompatibility({model:'X1',arch:'x64',ramGB:4},{model:'X2',arch:'arm64',minRamGB:8,official:false,checksumVerified:false});
ok(compat.stop&&compat.problems.includes('model_mismatch')&&compat.problems.includes('arch_mismatch'),'update compatibility red stop');
eq(SP.updateFlow('carehome').length,7,'update flow 7 steps');
ok(SP.updateFlow('school')[2].note.includes('上課'),'update offpeak school');
const adv=SP.aiAdvisor(SP.demoData('ngo'));
eq(adv.top5.length,5,'advisor top5');
ok(adv.top5.every(x=>x.autoExecute===false&&x.requiresApproval),'advisor never auto-executes');
ok(adv.training.includes('詐騙'),'advisor training by org');
ok(!!adv.playbooks.ransomware&&!!adv.playbooks.account_compromise,'advisor playbooks');
const anon2=JSON.stringify(SP.anonymizedSummary(SP.demoData()));
ok(!/192\.168|OFFICE-PC|password/i.test(anon2),'anonymized summary no sensitive fields');
ok(SP.reportData(SP.demoData(),'simple').updatePlan.length>0,'report update plan');
ok(SP.reportData(SP.demoData(),'simple').wifi.apCount===5,'report wifi section');


/* v1.2.1 tutorial + v1.3.0 defence/centre */
eq(SP.TUTORIAL_TASKS.length,10,'tutorial tasks 10');
eq(SP.TOUR_STEPS.length,7,'tour steps');
eq(SP.tutorialPath('boss').join(','),'read_report,cross_device,ai_advisor','role path boss');
eq(SP.tutorialPath('volunteer').length,2,'role path volunteer');
ok(SP.searchFaq('密碼').some(f=>f.id==='password_leak'),'faq search password');
ok(SP.searchFaq('紅燈').some(f=>f.id==='red_light'),'faq search red');
eq(SP.searchFaq('').length,8,'faq all');
const realState={orgType:'school',assets:[{id:'real-1',name:'REAL'}],vulns:[]};
const practice=SP.makePracticeState(realState);
ok(SP.practiceIsolationOk(realState,practice),'practice isolation');
practice.assets[0].name='CHANGED';
eq(realState.assets[0].name,'REAL','practice does not touch real data');
const schedState={orgType:'carehome',assets:[],vulns:[],backupSchedules:[
 {name:'派藥系統',freq:'daily',time:'21:30',retention:14,locations:['local','external','offline'],owner:'護士主管',lastSuccess:'2026-12-18'},
 {name:'辦公文件',freq:'weekly',retention:4,locations:['local','cloud'],lastSuccess:'2026-12-18'}]};
const sched=SP.backupScheduleReview(schedState,'2026-12-19T12:00:00');
eq(sched.suggestedTime,'21:30','carehome backup time template');
eq(sched.overdueCount,0,'backup on time');
ok(sched.rows[0].has321&&sched.rows[0].hasOffline,'backup 3-2-1 offline');
eq(sched.accessesFiles,false,'backup scheduler never accesses files');
eq(SP.backupScheduleReview({orgType:'school',backupSchedules:[{name:'x',freq:'daily',lastSuccess:'2026-12-01'}]},'2026-12-19').overdueCount,1,'missed backup red alert');
eq(SP.backupScheduleReview({orgType:'school',backupSchedules:[]}).scheduled,0,'backup not set listed');
const acct=SP.accountReview({accounts:[{name:'a',mfa:true},{name:'b',shared:true},{name:'c',status:'left'}]});
eq(acct.mfaCoverage,50,'mfa coverage');
eq(acct.leftToClean[0],'c','leaver cleanup list');
eq(acct.shared[0],'b','shared account warning');
eq(acct.collectsPasswords,false,'accounts never collect passwords');
const phish=SP.phishingCheck('即刻撳連結俾驗證碼 http://bit.ly/abc');
ok(phish.level==='high'&&phish.autoOpen===false,'phishing high, never auto-open');
eq(SP.phishingCheck('明天會議改三點').level,'low','phishing low');
const life=SP.assetLifecycle({assets:[{id:'1',name:'old',type:'windows',checks:{eol:true},warrantyUntil:'2020-01-01'}]},'2026-12-19');
ok(life.eolCount===1&&life.totalBudgetHKD===6000&&life.estimateOnly,'lifecycle budget estimate');
const comp=SP.complianceReview(SP.demoData());
eq(comp.certification,false,'compliance not certification');
ok(comp.items.length===8,'compliance checklist 8');
const trend=SP.trendReview({assets:[],vulns:[],scanHistory:[{date:'2026-12-01',score:60},{date:'2026-12-19',score:80}],patchApproved:{a:true}});
eq(trend.delta,20,'trend delta');
const vend=SP.vendorReview({vendors:[{name:'外判IT',contractUntil:'2020-01-01'}]},'2026-12-19');
ok(vend.vendors[0].expired&&vend.handoverSteps.length===5,'vendor expiry + handover');
const centre=SP.securityCentre(SP.demoData('school'));
eq(Object.keys(centre.categories).length,8,'centre eight categories');
ok(centre.isSoc===false&&centre.realtimeIntrusionDetection===false,'centre honest positioning');
const todos=SP.unifiedTodos(Object.assign(SP.demoData(),{backupSchedules:[],accounts:[{name:'left1',status:'left'}]}));
ok(todos.some(x=>x.kind==='backup_not_set')&&todos.some(x=>x.kind==='account_cleanup'),'unified todos merge sources');
ok(todos.every(x=>x.tab),'todos link to features');
eq(SP.incidentTimeline({timeline:[{at:'2026-12-19',note:'b'},{at:'2026-12-18',note:'a'}]})[0].note,'a','incident timeline sorted');
ok(SP.reportData(schedState,'simple').guard.backupSchedules.scheduled===2,'report lists scheduled backups');
ok(SP.reportData({assets:[],vulns:[],backupSchedules:[]},'simple').guard.backupSchedules.scheduled===0,'report lists backup not set');
ok(SP.roleTabs('staff','general').includes('learn')&&SP.roleTabs('staff','general').includes('guard'),'learn/guard tabs all roles');

/* v1.4.0 cross-device */
eq(SP.deviceKind('Mozilla/5.0 (iPad; CPU OS 17_0)',820,true),'ipad','device kind ipad');
eq(SP.deviceKind('Mozilla/5.0 (Macintosh; Intel Mac OS X)',1180,true),'ipad','ipad desktop UA + touch');
eq(SP.deviceKind('Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)',390,true),'phone','device kind phone');
eq(SP.deviceKind('Mozilla/5.0 (Windows NT 10.0)',1280,false),'desktop','device kind desktop');
ok(SP.roleTabs('boss','general').includes('devices')&&SP.roleTabs('staff','general').includes('devices')
  &&SP.roleTabs('admin','advanced').includes('devices'),'devices tab all roles/modes');
eq(SP.CROSS_DEVICE_MODES.length,3,'three cross-device modes');
ok(SP.CROSS_DEVICE_MODES[0].recommended&&SP.CROSS_DEVICE_MODES[0].id==='central','central recommended');
const pair=SP.pairingIssue('2026-12-19T10:00:00',10,'ABCD2345');
ok(!JSON.stringify(pair.record).includes('ABCD2345'),'pairing record stores hash only');
eq(SP.pairingRedeem(pair.record,'XXXX9999','2026-12-19T10:01:00').reason,'wrong_code','pairing wrong code');
ok(SP.pairingRedeem(pair.record,'abcd2345','2026-12-19T10:05:00').ok,'pairing redeem once');
eq(SP.pairingRedeem(pair.record,'ABCD2345','2026-12-19T10:06:00').reason,'already_used','pairing single use');
const pair2=SP.pairingIssue('2026-12-19T10:00:00',10,'EFGH6789');
eq(SP.pairingRedeem(pair2.record,'EFGH6789','2026-12-19T10:11:00').reason,'expired','pairing expiry');
const devs=[{id:'d1',name:'PC'},{id:'d2',name:'iPad'}];
SP.revokeDevice(devs,'d2');
eq(SP.activeDevices(devs).length,1,'revoke device');
ok(devs[1].revoked&&devs[1].revokedAt,'revoked stamped');
const qs={sync:{mode:'central',baseVersion:2,dataVersion:2,queue:[],deviceName:'iPad'}};
SP.queueChange(qs,'edit','2026-12-19T11:00:00'); SP.queueChange(qs,'edit','2026-12-19T11:05:00');
eq(qs.sync.queue.length,1,'offline queue coalesces');
eq(SP.syncStatus(qs,false).state,'offline_queued','offline queued status');
eq(SP.flushDecision(qs,2),'push','flush push when server unchanged');
eq(SP.flushDecision(qs,3),'conflict','flush conflict never silent overwrite');
SP.markSynced(qs,3,'2026-12-19T11:10:00');
eq(qs.sync.queue.length,0,'mark synced clears queue');
eq(SP.flushDecision(qs,4),'pull','pull when server newer and no edits');
const relayState={orgType:'school',assets:[{id:'a1',name:'PC1',apiKey:'sk-should-not-leak'}],
  rooms:[{id:'r1',name:'課室'}],vulns:[],sync:{deviceName:'辦公室電腦',dataVersion:5}};
const pkg=SP.relayPackage(relayState);
ok(!JSON.stringify(pkg).includes('sk-should-not-leak'),'relay package strips keys');
eq(pkg.dataVersion,5,'relay carries data version');
const incoming=JSON.parse(JSON.stringify(pkg));
incoming.assets.push({id:'a2',name:'PC2'}); incoming.assets[0].name='PC1改名'; incoming.dataVersion=6;
const rdiff=SP.relayDiff(relayState,incoming);
eq(rdiff.assets.added,1,'relay diff added'); eq(rdiff.assets.changed,1,'relay diff changed');
eq(rdiff.versionNote,'incoming_newer','relay diff version note');
const mineState=JSON.parse(JSON.stringify(relayState));
eq(SP.relayMerge(mineState,incoming,'mine').applied,false,'relay keep mine');
eq(mineState.assets.length,1,'keep mine unchanged');
const mergeState=JSON.parse(JSON.stringify(relayState));
SP.relayMerge(mergeState,incoming,'merge');
eq(mergeState.assets.length,2,'relay merge union');
eq(mergeState.assets.filter(a=>a.id==='a1')[0].name,'PC1改名','merge incoming wins per item');
const theirsState=JSON.parse(JSON.stringify(relayState));
SP.relayMerge(theirsState,incoming,'theirs');
eq(theirsState.sync.dataVersion,6,'theirs adopts version');


{ /* v1.5.0 ops / intel / schedule / VLAN / virtualization / scoring / scheduled / popup */
const demo15=SP.demoData('school');
demo15.scheduleSettings=SP.defaultScheduleSettings('school');
ok(SP.roleTabs('boss','general').includes('ops')&&SP.roleTabs('staff','general').includes('ops'),'ops tab all roles');
ok(SP.tutorialPath('admin').includes('virtualization'),'virtualization tutorial admin path');
ok(SP.coverageReview(demo15).pct!==null,'coverage metric');
ok(SP.findingConfidence({code:'vuln',kev:true},demo15.assets[0]).score>=55,'confidence score');
eq(SP.slaReview(demo15).days.critical,7,'sla critical 7d');
eq(SP.slaReview(Object.assign({},demo15,{slaDays:{critical:3}})).days.critical,3,'sla adjustable');
ok(SP.exposureReview(demo15).rows[0].issues.includes('dmarc_missing'),'exposure dmarc');
ok(SP.sbomReview(demo15).flagged.length>=1,'sbom flagged');
ok(SP.weeklySummary(demo15).autoSend===false,'weekly no auto send');
ok(SP.notificationTemplate(demo15,'weekly').autoSend===false,'notification no auto send');
ok(SP.searchAssets(demo15,'VM',1,5).total>=2,'asset search pagination');
const bulkState=JSON.parse(JSON.stringify(demo15));
ok(SP.bulkAssign(bulkState,['x'],'IT','2026-12-31')===1,'bulk assign');
ok(SP.discoveryReview(demo15,[{id:'new-1',name:'New'}]).newDevices.length===1,'discovery new device');
ok(SP.discoveryReview(demo15).unapprovedShadow.length>=1,'shadow IT list');
/* intel parsers */
const osv=SP.parseOSV({vulns:[{id:'GHSA-x',aliases:['CVE-2026-0001'],summary:'openssl issue',affected:[{package:{name:'openssl',ecosystem:'Debian'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'3.0.1'}]}]}],severity:[{type:'CVSS_V3',score:'CVSS:3.1/AV:N'}]}]});
eq(osv[0].id,'CVE-2026-0001','osv parser CVE alias');
ok(SP.matchSoftwareVulns([{name:'OpenSSL',version:'3.0.0'}],osv).length===1,'precise version match');
eq(SP.matchSoftwareVulns([{name:'openssl',version:'3.0.1'}],osv).length,0,'fixed version no match');
const epss=SP.parseEPSS('# comment\ncve,epss,percentile,date\nCVE-2026-0001,0.42,0.9,2026-12-19\n');
eq(epss['CVE-2026-0001'].epss,0.42,'epss csv parser');
const sorted=SP.sortByRisk([{id:'A',cvss:10,epss:0.1},{id:'B',cvss:5,epss:0.9},{id:'C',cvss:4,kev:true,epss:0.01}]);
eq(sorted.map(v=>v.id).join(','),'C,B,A','risk sort KEV EPSS CVSS');
const mergedIntel=SP.mergeVulns([{id:'CVE-2026-0001',title:'short',sources:['HKCERT']}],osv);
eq(mergedIntel.total,1,'merge dedupe'); ok(mergedIntel.vulns[0].sources.length>=2,'merge sources union');
eq(SP.vulnDbHealth(demo15).length,10,'vuln db health 10');
eq(SP.vulnDbHealth(demo15).filter(x=>!x.verified).length,1,'debian unverified labelled');
const pack=SP.intelOfflinePack(Object.assign({},demo15,{apiKey:'sk-nope'}));
ok(!JSON.stringify(pack).includes('sk-nope'),'offline pack strips secrets');
ok(SP.parseScannerCSV('CVE,Name,Host,CVSS,Solution\nCVE-2026-9,Test,host1,7.5,Patch').length===1,'scanner csv import');
ok(SP.parseScannerReport('<ReportItem><cve>CVE-2026-8</cve><plugin_name>X</plugin_name></ReportItem>','nessus.xml').length>=1,'scanner xml import');
ok(SP.parseWazuhJSON({data:{affected_items:[{cve:'CVE-2026-7',name:'pkg',agent:{name:'srv'}}]}}).length===1,'wazuh json import');
ok(SP.parseHKCERTRss('<item><title>CVE-2026-6 alert</title><link>https://hkcert.example/x</link><pubDate>Fri, 19 Dec 2026</pubDate></item>').length===1,'hkcert rss parser');
ok(SP.parseMSRC({Vulnerability:[{CVE:'CVE-2026-5',Title:{Value:'MS issue'},Threats:[{Type:3,Description:{Value:'Critical'}}]}]}).length===1,'msrc parser');
ok(SP.parseCSAF({document:{title:'RHSA',publisher:{name:'Red Hat'}},vulnerabilities:[{cve:'CVE-2026-4',title:'RH issue'}]}).length===1,'csaf parser');
ok(SP.parseGHSA({data:{securityAdvisories:{nodes:[{ghsaId:'GHSA-y',summary:'GH issue',identifiers:[{type:'CVE',value:'CVE-2026-3'}]}]}}}).length===1,'ghsa parser');
/* schedule */
const sched15=SP.defaultScheduleSettings('school');
eq(sched15.tasks.intel.time,'16:30','offpeak school template');
ok(SP.schedulePreview(sched15,new Date('2026-12-19T10:00:00')).length===6,'schedule preview 6');
eq(SP.clampScheduleSettings({rate:{downloadKBps:99999,concurrency:99,sourceIntervalSec:{nvd:1}}}).rate.sourceIntervalSec.nvd,6,'nvd official cap');
ok(SP.nextRun({freq:'manual',enabled:true},new Date())===null,'manual no next run');
ok(SP.exportScheduleSettings(Object.assign({},sched15,{apiKey:'sk-nope'})).kind==='schedule-settings','schedule export kind');
ok(!JSON.stringify(SP.exportScheduleSettings(Object.assign({},sched15,{apiKey:'sk-nope'}))).includes('sk-nope'),'schedule export strips secrets');
/* VLAN + virtualization */
const vr=SP.vlanReview(demo15);
ok(vr.rows.length>=5&&vr.uncovered.length>=1,'vlan groups uncovered');
eq(vr.browserCanCrossVlan,false,'browser cannot cross vlan');
ok(SP.filterDiagram(SP.buildDiagram(demo15,'network'),demo15,{mode:'vlan',vlanId:'10'}).nodes.some(n=>n.assetId==='demo-host'),'vlan diagram filter');
const virt=SP.virtualizationReview(demo15);
eq(virt.hostCount,1,'virt host count'); ok(virt.vmCount>=3,'virt vm count');
ok(virt.oldSnapshots.length>=1&&virt.exposedManagement.length===1,'snapshot + mgmt exposure');
eq(virt.snapshotIsNotBackup,true,'snapshot not backup');
ok(SP.parseVirtualizationCSV(SP.virtualizationTemplate('proxmox')).length>=1,'proxmox template parses');
ok(SP.parseVlanCSV(SP.vlanTemplate()).length>=1,'vlan template parses');
ok(SP.reportData(demo15,'simple',{}).virtualization.hostCount===1,'report virtualization');
/* scoring */
const scoring=SP.securityScore(demo15);
ok(scoring.score>=0&&scoring.score<=100,'composite score range');
eq(scoring.categoryOrder.length,9,'nine score categories');
ok(scoring.weakest.length===3,'weakest three');
ok(scoring.improvements.length>0&&scoring.improvements[0].estimatedGain>0,'gain preview');
ok(scoring.rooms.length>=1&&scoring.vlans.length>=1&&scoring.hosts.length===1&&scoring.devices.length>=10,'room vlan host device scores');
eq(scoring.method.certification,false,'score not certification');
const lowCov=SP.demoData('company'); lowCov.assets.forEach(a=>a.checks={});
ok(SP.securityScore(lowCov).confidence.incomplete,'low coverage confidence incomplete');
const noKev=JSON.parse(JSON.stringify(demo15)); noKev.vulns=noKev.vulns.filter(v=>!v.kev);
ok(SP.securityScore(noKev).score>scoring.score,'fixing KEV raises score');
const customW=SP.normalizeScoreWeights({orgType:'school',scoreWeights:{system_software:60}});
ok(Math.abs(Object.values(customW.weights).reduce((a,b)=>a+b,0)-100)<1,'custom weights normalised');
/* scheduled detection */
const schedState=JSON.parse(JSON.stringify(demo15));
eq(SP.scheduledScanReview(schedState,new Date('2026-12-21T18:00:00')).status,'missed','scheduled missed red');
const runResult=SP.runScheduledScan(schedState,{scope:'vlan',scopeId:'10',now:'2026-12-21T18:00:00'});
eq(runResult.record.status,'success','scheduled run success');
ok(runResult.record.assetCount>=3,'scheduled scope vlan assets');
eq(SP.scheduledScanReview(schedState,new Date('2026-12-21T18:05:00')).status,'ok','scheduled ok after run');
eq(SP.scanNoticeTemplate(schedState).autoSend,false,'scan notice no auto send');
/* popup */
const popState=JSON.parse(JSON.stringify(demo15));
const decision=SP.popupDecision(popState,new Date('2026-12-21T18:00:00'));
ok(decision.bell.length>=1&&decision.advertising===false,'popup bell no ads');
eq(decision.show.length,1,'popup shows one merged');
ok(new Set(SP.popupCandidates(popState,new Date('2026-12-21T18:00:00')).map(c=>c.category)).size===SP.popupCandidates(popState,new Date('2026-12-21T18:00:00')).length,'popup merged by category');
SP.markPopup(popState,decision.show[0].key,'snooze',new Date('2026-12-21T18:00:00'));
ok(!SP.popupDecision(popState,new Date('2026-12-21T19:00:00')).eligible.some(c=>c.key===decision.show[0].key),'popup snooze dedupe');
ok(SP.isQuietTime(popState,new Date('2026-12-21T10:00:00')),'school quiet hours');
eq(SP.popupDecision(popState,new Date('2026-12-21T10:00:00')).show.length,0,'quiet hours suppress popup');
const lowStim=JSON.parse(JSON.stringify(demo15)); lowStim.popupSettings=SP.defaultPopupSettings('school'); lowStim.popupSettings.lowStimulusOnlyBell=true;
eq(SP.popupDecision(lowStim,new Date('2026-12-21T18:00:00')).show.length,0,'low stimulus bell only');
ok(I18N.LANGS.every(l=>!!I18N.STR[l].score_title&&!!I18N.STR[l].sched_scan_title&&!!I18N.STR[l].popup_title),'trilingual score sched popup');

/* v1.6.0 multi-network + vendor advisory centre */
const multi16=SP.demoData('school');
const netRev=SP.networkReview(multi16);
eq(netRev.total,11,'multi network total');
eq(netRev.wan.length,2,'multi wan entrances');
ok(netRev.weakest && netRev.weakest.score<50,'multi weakest highlighted');
ok(netRev.uncovered.length>=2 && netRev.uncovered.every(r=>r.howToJoin),'multi uncovered honest how join');
ok(netRev.rows.every(r=>typeof r.score==='number'&&typeof r.coveragePct==='number'),'per network score coverage');
ok(netRev.ssidMapping.some(r=>r.ssid==='Office-WiFi (示範)'&&r.warning),'ssid mapping isolation warning');
eq(netRev.collectsWifiPasswords,false,'no wifi password collection');
const ssid16=SP.wifiSsidReview(multi16);
ok(ssid16.some(g=>g.ssid==='Office-WiFi (示範)'&&g.mesh&&g.apCount===2),'mesh ssid grouped');
ok(SP.wifiFindings(multi16).filter(f=>f.code==='wifi_guest_not_isolated').length===1,'mesh findings deduped per ssid');
ok(SP.networkFindings(multi16).some(f=>f.code==='network_guest_reaches_internal'),'guest reaches internal warning');
const diag16=SP.buildDiagram(multi16,'network');
eq(diag16.wan.length,2,'diagram multiple wan nodes');
ok(SP.filterDiagram(diag16,multi16,{mode:'network',networkId:'net-lan-server'}).nodes.some(n=>n.assetId==='demo-host'),'diagram network filter');
ok(SP.filterDiagram(diag16,multi16,{mode:'ssid',ssid:'Office-WiFi (示範)'}).nodes.some(n=>n.ssid==='Office-WiFi (示範)'),'diagram ssid filter');
const netState=JSON.parse(JSON.stringify(multi16));
const addedNet=SP.addNetwork(netState,{name:'新學生網',type:'wifi',ssid:'Student-WiFi',purpose:'student',isolation:'isolated',wifiPassword:'never-store'});
ok(addedNet.id && !JSON.stringify(netState.networks).includes('never-store'),'add network strips wifi password');
eq(SP.assignAssetsToNetwork(netState,['demo-win'],'net-lan-staff'),1,'assign asset network');
const csv16=SP.networkCsvRows(netState).map(r=>r.join(',')).join('\n');
ok(SP.parseNetworkCSV(csv16).networks.length>=11,'network csv round trip');
const sched16=SP.networkScheduleReview(multi16,new Date('2026-12-21T18:00:00'));
ok(sched16.length>=9 && sched16.some(r=>r.uncovered),'per network schedules uncovered');
const runNet=SP.runNetworkScheduledScan(netState,'net-lan-server',{now:'2026-12-21T18:00:00'});
eq(runNet.record.scope,'network','network scheduled run scope');
ok(netState.networkSchedules.find(r=>r.networkId==='net-lan-server').lastSuccess,'network schedule last success');
const vendorRec=SP.vendorRecommendations(multi16);
ok(vendorRec.some(r=>r.vendor.id==='microsoft')&&vendorRec.some(r=>r.vendor.id==='hkcert'),'vendor recommendations assets hkcert');
ok(SP.VENDOR_REGISTRY.length===17 && SP.VENDOR_REGISTRY.some(v=>!v.connected),'vendor registry unverified labelled');
ok(SP.VENDOR_REGISTRY.every(v=>v.officialUrl&&v.verifiedAt==='2026-12-19'&&v.licence),'vendor registry source licence date');
const feed16=SP.parseVendorFeed('<rss><channel><item><title>Synology DSM critical CVE-2026-12345</title><link>https://example.invalid/sa</link><pubDate>2026-12-19</pubDate><description>Upgrade to 5.3</description></item></channel></rss>','synology');
eq(feed16.length,1,'vendor rss parser'); eq(feed16[0].fixedVersion,'5.3','vendor fixed version parser');
const manual16=SP.parseVendorAdvisoryImport('title,severity,fixedVersion,url\nApple macOS security update,high,15.2,https://support.apple.com/100100','apple');
eq(manual16.length,1,'vendor manual csv import');
const vendorRev=SP.vendorAdvisoryReview(multi16);
ok(vendorRev.relevantCount>=3&&vendorRev.assetsUploaded===false,'vendor relevant local matching no upload');
ok(vendorRev.relevant.some(x=>x.matches.some(m=>m.status==='affected')),'vendor affected version match');
ok(SP.VENDOR_REGISTRY.some(r=>r.id==='apple'&&r.route==='subscription_manual'),'vendor no feed subscription route');
ok(SP.vendorFetchPlan(multi16).sourceIntervalSec>=900,'vendor schedule rate floor');
const popVendor=JSON.parse(JSON.stringify(multi16));
ok(SP.popupCandidates(popVendor,new Date('2026-12-21T18:00:00')).some(c=>c.category==='vendor'),'vendor popup important relevant');
const rep16=SP.reportData(multi16,'simple',{mask:true});
ok(rep16.networks.rows.length===11&&rep16.vendorAdvisories.relevantCount>=1,'report multi vendor sections');
ok(!JSON.stringify(rep16.networks).includes('Office-WiFi (示範)'),'report mask hides ssid');
ok(I18N.LANGS.every(l=>!!I18N.STR[l].multi_title&&!!I18N.STR[l].vendor_title&&!!I18N.STR[l].task_multi_network),'trilingual multi vendor tutorial');

}
{ /* i18n duplicate-key guard (v1.6 fix) */
const fs=require('fs'); const src=fs.readFileSync(__dirname+'/../js/i18n.js','utf8');
const counts={}; (src.match(/^      \w+:/gm)||[]).forEach(m=>{const k=m.trim().slice(0,-1);counts[k]=(counts[k]||0)+1;});
ok(Object.values(counts).every(v=>v===3),'i18n no duplicate keys');
}

{ /* v1.7.0 onboarding/share/work orders/labels/offline/perf/a11y */
const d17=SP.demoData('school');
ok(SP.onboardingReview(d17).registrationRequired===false&&SP.ONBOARD_STEPS.length===6,'onboarding no registration');
ok(SP.COLLECTOR_GUIDES.length===3&&SP.collectorGuide('linux','https://example.invalid/app/').qrSvg.includes('<svg'),'collector guides qr');
ok(SP.collectorGuide('windows','').qrSvg===''&&SP.collectorGuide('windows','').readOnly,'collector offline honest');
const pack17=SP.sharePack(d17);
ok(pack17.leaks.length===0&&pack17.containsInternalDetail===false,'share pack no leaks');
ok(!JSON.stringify(pack17).includes('192.168.1.1')&&!JSON.stringify(pack17).includes('Office-WiFi'),'share pack hides ip ssid');
const wo17=SP.workOrders(d17);
ok(wo17.total>0&&wo17.autoExecute===false&&wo17.orders[0].id==='WO-001','work orders approval');
ok(SP.workOrderCsvRows(d17)[0][0]==='work_order'&&SP.workOrderCsvRows(d17,{mask:true}).length===wo17.total+1,'work order csv masked');
const lab17=SP.assetLabel(d17,'demo-win','http://192.168.1.10:8765/');
ok(lab17.qrSvg.includes('<svg')&&lab17.uploads===false&&lab17.payload.includes('#asset=demo-win'),'asset qr label local only');
ok(SP.assetLabel(d17,'demo-win','http://'+'x'.repeat(120)+'/').qrTooLong===true,'asset label too long honest');
const qrM=SP.qrEncode('https://example.invalid/'); ok(qrM&&qrM.length>=21&&qrM[0][0]===true,'qr matrix finder');
eq(SP.qrEncode('x'.repeat(200)),null,'qr over capacity null');
const off17=SP.offlineIntelPack(d17);
ok(off17.kind==='offline-intel-pack'&&off17.containsAssets===false&&off17.vendorRegistry.length===17,'offline pack no assets');
const branch={assets:[],vulns:[],vendorAdvisories:[]};
const imp17=SP.importOfflineIntelPack(branch,JSON.parse(JSON.stringify(off17)));
ok(imp17.ok&&branch.vulns.length>0&&branch.vendorAdvisories.length>0,'offline pack branch import');
eq(SP.importOfflineIntelPack(branch,{kind:'nope'}).ok,false,'offline pack rejects wrong kind');
const big={assets:[],vulns:[],rooms:[],orgType:'school'};
for(let i=0;i<1000;i++)big.assets.push({id:'a'+i,name:'PC-'+i,type:'windows',os:'Windows 11',version:'23H2',host:'h'+i,lastSeen:'2026-12-19',checks:{updates:i%3?'ok':'pending',firewall:true,antivirus:true,encryption:true,backup:true,mfa:null,openPorts:[],eol:false}});
const t0=Date.now(); const found17=SP.searchAssets(big,'PC-99',1,20); const sc17=SP.securityScore(big); const ms17=Date.now()-t0;
ok(found17.items.length<=20&&found17.total>=11,'perf 1000 assets paginated render');
ok(ms17<5000,'perf 1000 assets search+score ms='+ms17);
ok(SP.paginate(big.assets,50,20).items.length===20&&SP.perfReview(big).rendersAllRows===false,'perf pagination strategy');
const a11y17=SP.accessibilityReview(d17);
ok(a11y17.passed===a11y17.total&&a11y17.wcagClaim===false,'a11y re-audit no wcag claim');
ok(I18N.LANGS.every(l=>!!I18N.STR[l].onb_title&&!!I18N.STR[l].share_title&&!!I18N.STR[l].label_note),'trilingual v17 strings');
}

{ /* v1.6.1 endpoint/patch/health/audit/checklist/replib */
const st=SP.demoData(); const h=SP.healthReview(st);
ok(h.total>=7&&h.endpointCoveragePct!=null&&h.noEndpoint.length>=2,'health endpoint coverage + missing list');
ok(h.worst10[0].score<=h.worst10[h.worst10.length-1].score,'health worst first sorted');
const fin=st.assets.find(a=>a.id==='demo-finance-pc');
ok(SP.endpointStatus(fin).band==='green'&&SP.endpointStatus(fin).edr,'endpoint green edr');
ok(SP.patchInfo(fin).lastDate==='2026-12-17'&&SP.patchInfo(fin).history.length===1,'patch date + timeline');
const old=st.assets.find(a=>a.id==='demo-oldwin');
ok(SP.endpointStatus(old).status==='missing'&&SP.patchInfo(old).band==='red','old pc no endpoint patch stale');
ok(SP.deviceHealth(old,st).factors.length>=4,'health deductions explained');
ok(SP.healthReview(st,{roomId:'room-office'}).rows.every(r=>r.roomId==='room-office'),'health room filter');
const imp=SP.parseCollectorJSON(JSON.stringify({asset:{name:'PC-X',type:'windows',os:'Windows 11',endpoint:{product:'ESET',realtime:true,definitionsDate:'2026-12-19'},patchHistory:[{id:'KB1',date:'2026-12-01'}],diskFreePct:30}}));
ok(imp.assets[0].endpoint.product==='ESET'&&imp.assets[0].patchHistory[0].id==='KB1','collector endpoint patch import');
const chk=SP.comprehensiveChecklist(st);
ok(chk.total===17&&chk.pct===100,'checklist 17 items demo covered');
ok(SP.comprehensiveChecklist({assets:[]}).pct<50,'checklist empty honest uncovered');
const pack=SP.auditPack(st);
ok(pack.checksum.length===16&&pack.controls.length===10&&pack.sample.length===5,'audit pack controls sample checksum');
ok(pack.disclaimer==='self_assessment_not_certification','audit disclaimer');
ok(SP.auditSample(st,3,42).map(x=>x.assetId).join()===SP.auditSample(st,3,42).map(x=>x.assetId).join(),'audit sample deterministic');
const rep=SP.reportData(st,'pro',{mask:true});
ok(rep.deviceHealth.rows.length>=7&&rep.checklist.total===17&&rep.audit.checksum,'report health checklist audit sections');
ok(SP.REPORT_TYPES.length===12,'report types 12');
SP.saveReportRecord(st,'device_health',{});
ok(SP.searchReports(st,'device').length===1,'replib search');
ok(SP.pruneReports(st,0).removed>=0,'replib retention prune');
ok(I18N.LANGS.every(l=>!!I18N.STR[l].health_title&&!!I18N.STR[l].audit_title&&!!I18N.STR[l].checklist_title&&!!I18N.STR[l].replib_title),'trilingual health audit checklist replib');
}

{ /* v1.8.0 multi-site / budget / exercise / contracts / AI+ / governance / calendar */
const d18=SP.demoData('school');
const siteFile=SP.siteSummaryFile(d18,'分校A');
ok(siteFile.kind==='site-summary'&&siteFile.containsInternalDetail===false,'site summary no internal detail');
ok(!JSON.stringify(siteFile).includes('192.168.1.1'),'site summary hides ip');
const hq=JSON.parse(JSON.stringify(d18));
const imp18=SP.importSiteSummaries(hq,[siteFile,{kind:'nope'}]);
ok(imp18.added===1&&imp18.rejected===1&&imp18.uploads===false,'site import reject wrong kind');
const ms18=SP.multiSiteReview(hq,'總部');
ok(ms18.total===2&&ms18.aggregateScore!==null&&ms18.weakest,'multi site aggregate weakest');
const bud18=SP.budgetPlan(d18);
ok(bud18.estimateOnly===true&&bud18.totalHKD>0&&bud18.items.every(i=>i.basisKey),'budget estimates labelled');
const ex18=SP.exerciseReview(d18);
ok(ex18.scenarios.length===3&&ex18.defenceOnly===true,'exercise scenarios defence only');
const exState={exercises:[]}; ok(SP.recordExercise(exState,'ransomware','2026-12-19').ok&&exState.exercises.length===1,'exercise record');
eq(SP.recordExercise(exState,'attack').ok,false,'exercise rejects attack scenario');
const con18=SP.contractRegister({vendors:[{name:'外判',contractUntil:'2020-01-01'}],assets:[{name:'PC',warrantyUntil:'2099-01-01'}]},'2026-12-19');
ok(con18.expired.length===1&&con18.rows.length===2,'contract register expired');
ok(SP.POSTER_LINES.length===6&&SP.feedbackTemplate(d18).autoSend===false,'poster lines feedback no autosend');
eq(SP.versionUpdateReview(d18,null).status,'unknown','update check offline silent');
eq(SP.versionUpdateReview(d18,{version:'9.9.9'}).status,'available','update check available');
eq(SP.versionUpdateReview(Object.assign({},d18,{updatePref:{skipVersion:'9.9.9'}}),{version:'9.9.9'}).status,'skipped','update check skip');
ok(SP.versionUpdateReview(d18,{version:'9.9.9'}).autoInstall===false,'update never auto install');
const ai18=SP.aiAnswer(d18,'邊部機最危險？');
ok(ai18.intent==='most_dangerous'&&ai18.mostDangerous.length===3&&ai18.evidence.length>=2,'ai answer evidence');
ok(ai18.autoExecute===false&&ai18.anonymizedPreview.assetCount>0,'ai answer local anonymised preview');
eq(SP.aiAnswer(d18,'點解扣分').intent,'why_score','ai answer why score');
const chain18=SP.weaknessChain(d18);
ok(chain18.chains.length>=1&&chain18.teachesAttack===false,'weakness chain defence only');
const vs18=SP.vendorSummary(d18);
ok(vs18.assetsUploaded===false&&vs18.relevant.every(x=>x.summaryKey&&x.impactKey),'vendor summary impact');
const ph18=SP.phishingExplain('即刻俾驗證碼，唔係凍結戶口，掃描 QR 登入 http://bit.ly/x');
ok(ph18.level==='high'&&ph18.explanations.length>=3&&ph18.uploads===false,'phishing explain flags');
const ps18=SP.patchSchedule(d18,{perDay:2,startDate:'2026-12-21'});
ok(ps18.plan.length>=1&&ps18.plan.every(d=>d.count<=2)&&ps18.autoExecute===false,'patch schedule capacity');
ok(ps18.plan.every(d=>[0,6].indexOf(new Date(d.date+'T00:00:00Z').getUTCDay())<0),'patch schedule avoids weekend');
const an18=SP.anomalyReview(Object.assign({},d18,{history:[{date:'2026-12-01',score:90},{date:'2026-12-19',score:70}]}));
ok(an18.anomalies.some(a=>a.id==='score_drop')&&an18.isSoc===false,'anomaly local not soc');
const mg18=SP.managementSummary(d18);
ok(mg18.containsInternalDetail===false&&mg18.autoSend===false,'management summary masked');
const quiz18=SP.trainingQuiz(d18);
ok(quiz18.questions.length>=3&&quiz18.questions.every(q=>q.options.length===3),'training quiz weakness');
const pol18=SP.policyLibrary(d18);
ok(pol18.policies.length===7&&pol18.legalAdvice===false,'policy library org wording');
const gov18=SP.responsibilityMatrix({responsibility:{owner:{person:'陳校長'}}});
ok(gov18.roles[0].noDeputy===true&&gov18.roles[1].missing===true,'responsibility deputy flags');
const mat18=SP.maturityReview(d18);
ok(['starter','steady','mature'].indexOf(mat18.level)>=0&&mat18.certification===false,'maturity no certification');
ok(SP.incidentCommand(d18).roles.length===5&&SP.MEETING_AGENDA.length===6,'incident command meeting agenda');
const cal18=SP.defenceCalendar(d18,2027);
ok(cal18.events.length>=40&&cal18.events.every(e=>e.genericTitle),'defence calendar year generic');
const ics18=SP.calendarExport(d18,{year:2027,detail:'generic',titles:{cal_scan:'保安定時檢測',cal_backup:'備份演練',cal_meeting:'防守會議',cal_training:'保安培訓',cal_exercise:'桌面演練',cal_contract:'合約到期跟進'}});
ok(ics18.ics.includes('BEGIN:VCALENDAR')&&ics18.ics.includes('BEGIN:VEVENT')&&ics18.ics.includes('VALARM'),'ics export events alarm');
ok(!ics18.ics.includes('192.168')&&ics18.collectsGooglePassword===false,'ics generic no ip no google password');
ok(SP.calendarExport(d18,{year:2027,kinds:['defence_meeting']}).count===12,'ics kinds filter');
ok(I18N.LANGS.every(l=>!!I18N.STR[l].sites_title&&!!I18N.STR[l].cal_title&&!!I18N.STR[l].policy_title),'trilingual v18 strings');
}

{ /* v1.9.0 quality closing regression */
const fs19=require('fs');
const core19=fs19.readFileSync(__dirname+'/../js/core.js','utf8');
const vjson19=JSON.parse(fs19.readFileSync(__dirname+'/../version.json','utf8'));
eq(SP.VERSION,vjson19.version,'version core matches version.json');
ok(core19.includes("VERSION = '"+SP.VERSION+"'"),'version in core source');
const exp19=SP.exportState(Object.assign({},SP.demoData(),{agents:[{provider:'x',key:'sk-should-not-export'}],siteSummaries:[{site:'A'}],exercises:[{scenario:'phishing'}]}));
ok(!JSON.stringify(exp19).includes('sk-should-not-export')&&exp19.siteSummaries.length===1,'export strips keys keeps v18 fields');
ok(SP.sharePack(SP.demoData()).leaks.length===0,'regression share pack still no leaks');
ok(SP.calendarExport(SP.demoData(),{year:2027}).ics.includes('BEGIN:VCALENDAR'),'regression ics still builds');
ok(SP.qrSvg('https://example.invalid/').includes('<svg'),'regression qr still builds');
ok(I18N.LANGS.every(l=>Object.keys(I18N.STR[l]).length===Object.keys(I18N.STR['zh-Hant']).length),'regression i18n aligned');
}

/* v2.0.0 quick scan + log centre */
{
  const targets = SP.authorizedQuickTargets(['192.168.1.0/24', '8.8.8.0/24', '10.0.0.0/16', 'junk']);
  ok(targets.valid.length === 1 && targets.hostCount === 254, 'quick authorised subnet hosts');
  ok(targets.rejected.some(r => r.reason === 'not_private'), 'quick public subnet rejected');
  ok(targets.rejected.some(r => r.reason === 'too_large'), 'quick oversized subnet rejected');
  ok(targets.rejected.some(r => r.reason === 'invalid_cidr'), 'quick invalid subnet rejected');
  const clamped = SP.clampQuickSettings({ concurrency: 99, probesPerSec: 999, timeoutMs: 9999 });
  ok(clamped.concurrency === 32 && clamped.probesPerSec === 50 && clamped.timeoutMs === 2000,
    'quick settings gentle caps');
  const plan = SP.quickScanPlan(SP.demoData());
  ok(plan.focusOnly === true && plan.fullChecklistItems === 17 && plan.browserCanProbeLan === false &&
     plan.readOnly === true && plan.estimateSeconds > 0, 'quick plan honest focus-only');
  ok(SP.fingerprintDevice({ openPorts: [9100], hostname: 'office-printer' }).kind === 'printer' &&
     SP.fingerprintDevice({ openPorts: [9100], hostname: 'office-printer' }).confidence >= 75, 'fingerprint printer high confidence');
  ok(SP.fingerprintDevice({ openPorts: [554] }).kind === 'camera', 'fingerprint camera');
  ok(SP.fingerprintDevice({}).band === 'low' && SP.fingerprintDevice({}).inferred === true,
    'fingerprint unknown low inferred');
  const demo = SP.demoData();
  const result = SP.runQuickScan(demo, SP.quickObservationsFromState(demo));
  ok(result.summary.newCount === 1 && result.summary.offlineCount >= 1, 'quick new + offline demo');
  ok(result.items.every(i => i.fingerprint && typeof i.fingerprint.confidence === 'number'),
    'quick fingerprint confidence every item');
  SP.applyQuickScan(demo, result);
  ok(demo.newDevices.length === 1 && demo.quickHistory.length === 1, 'quick apply new device + history');
  const again = SP.runQuickScan(demo, SP.quickObservationsFromState(demo));
  ok(again.summary.skippedCount >= 10, 'quick incremental cache skips unchanged');
  const presence = SP.devicePresence(demo);
  ok(presence.offline >= 1 && presence.rows[0].online === false && !!presence.rows[0].lastSeenAt,
    'presence offline last-seen first');
  const page = SP.quickOnePager(demo, result, { mask: true });
  ok(page.focusOnly === true && !JSON.stringify(page).includes('10.10.20.87') &&
     !JSON.stringify(page).includes('AA:BB:CC'), 'quick one-pager masked');
  const parsed = SP.parseCollectorJSON(JSON.stringify({
    collector: 'test', authorizedSubnets: ['192.168.1.0/24'],
    quickScan: { mode: 'quick', focusOnly: true, complete: true },
    neighbours: [{ ip: '192.168.1.50', mac: 'aa-bb-cc-00-00-50', openPorts: [9100] }],
    asset: { id: 'x', name: 'PC', type: 'windows', checks: {} } }));
  ok(parsed.neighbours.length === 1 && parsed.neighbours[0].fingerprint.kind === 'printer' &&
     parsed.authorizedSubnets.length === 1, 'collector quick neighbours parsed');
  const logs = SP.demoData();
  SP.addLog(logs, { category: 'login', action: 'login_failed', actor: 'admin',
    result: 'failed', detail: 'password=should-not-appear Bearer abc.def.ghi' });
  SP.addLog(logs, { category: 'patch', action: 'patch_approved', actor: 'admin', result: 'success' });
  const review = SP.logReview(logs);
  ok(!JSON.stringify(review).includes('should-not-appear') &&
     !JSON.stringify(review).includes('abc.def.ghi') && review.secretsLogged === false,
    'log secrets never stored');
  ok(SP.logReview(logs, { category: 'login' }).total === 1 &&
     SP.logReview(logs, { query: 'patch' }).total >= 1, 'log search + category filter');
  ok(SP.logCsvRows(logs).length >= 3, 'log csv export rows');
  logs.serverAudit = [{ at: '2026-12-19T09:00:00', user: 'admin', action: 'login', detail: 'ok' }];
  ok(SP.logReview(logs, { category: 'login' }).total === 2, 'log central audit merged');
  logs.logSettings.retentionDays = 30;
  SP.addLog(logs, { at: '2020-01-01T00:00:00', category: 'system', action: 'system_event' });
  ok(!logs.logs.some(l => l.at.startsWith('2020')), 'log retention prunes old');
  ok(I18N.LANGS.every(l => I18N.STR[l].quick_title && I18N.STR[l].log_title &&
     I18N.STR[l].fp_confidence), 'trilingual quick log strings');
  const rep = SP.reportData(SP.demoData(), 'pro', { mask: true });
  ok(rep.quick && rep.presence && rep.logs &&
     !JSON.stringify(rep).includes('192.168.1.1'), 'report quick presence logs masked');
}


/* v2.1.0 faster + fuller vuln DB updates */
{
  const st = SP.demoData();
  st.intelSources = { kev: { etag: '"abc"', fetchedAt: '2026-12-19T00:00:00Z', count: 3 },
                      nvd: { fetchedAt: '2026-12-18T00:00:00Z', count: 10 } };
  const plan = SP.intelUpdatePlan(st, '2026-12-20T00:00:00Z');
  ok(plan.length === 11 && plan.every(x => x.assetsUploaded === false), 'intel plan 11 sources no upload');
  const kevPlan = plan.find(x => x.id === 'kev');
  ok(kevPlan.conditional && kevPlan.headers['If-None-Match'] === '"abc"', 'intel conditional etag header');
  const nvdPlan = plan.find(x => x.id === 'nvd');
  ok(nvdPlan.url.includes('lastModStartDate=2026-12-17') && nvdPlan.url.includes('resultsPerPage=200'),
     'nvd incremental date window with overlap');
  ok(plan.find(x => x.id === 'debian').verified === false, 'debian unverified in plan');
  ok(plan.find(x => x.id === 'osv').route === 'parser+offline', 'osv no per-package query upload');
  ok(SP.retryBackoffSeconds(3, { baseMin: 1, sourceId: 'kev' }) >
     SP.retryBackoffSeconds(1, { baseMin: 1, sourceId: 'kev' }), 'retry backoff grows');
  ok(SP.retryBackoffSeconds(99, { baseMin: 60 }) <= 3600, 'retry backoff capped');
  const before = st.vulns.length;
  const r304 = SP.applyIntelUpdate(st, 'kev', { status: 304 }, '2026-12-20T01:00:00Z');
  ok(r304.changed === false && st.vulns.length === before &&
     st.intelSources.kev.checkedAt === '2026-12-20T01:00:00Z', '304 keeps data, updates checkedAt');
  const rErr = SP.applyIntelUpdate(st, 'hkcert', { error: 'offline' }, '2026-12-20T01:00:00Z');
  ok(rErr.retryInSec > 0 && st.intelSources.hkcert.nextRetryAt > '2026-12-20T01:00:00Z',
     'failure schedules backoff retry');
  const rOk = SP.applyIntelUpdate(st, 'ghsa',
    { vulns: [{ id: 'CVE-2026-9999', title: 'x', product: 'openssl', source: 'GitHub Advisory Database', cvss: 7 }],
      count: 1, etag: '"g1"' }, '2026-12-20T02:00:00Z');
  ok(rOk.added === 1 && st.intelSources.ghsa.etag === '"g1"', 'update merges + stores etag');
  ok(SP.logReview(st, { query: 'intel_update' }).total >= 2, 'intel updates in log centre');
  const dash = SP.intelFreshnessDashboard(st, '2026-12-20T03:00:00Z');
  ok(dash.rows.length === 11 && dash.assetsUploaded === false, 'freshness dashboard rows');
  ok(dash.rows.find(x => x.id === 'debian').status === 'unverified', 'dashboard unverified labelled');
  ok(dash.rows.find(x => x.id === 'kev').status === 'fresh', 'dashboard fresh status');
  const staleDash = SP.intelFreshnessDashboard(
    { vulns: [], intelSources: { kev: { fetchedAt: '2026-01-01T00:00:00Z', count: 1 } } },
    '2026-12-20T00:00:00Z');
  ok(staleDash.rows.find(x => x.id === 'kev').status === 'stale' && staleDash.staleCount >= 1,
     'dashboard stale warning');
  const idx = SP.buildVulnIndex(st.vulns);
  ok(idx.stats.total === st.vulns.length && idx.stats.tokens > 0, 'vuln index stats');
  const sw = [{ name: 'openssl', version: '1.0', assetId: 'a1' }];
  const vulns2 = [{ id: 'CVE-1', product: 'openssl', source: 'OSV.dev',
    affected: [{ package: 'openssl', ranges: [{ introduced: '0', fixed: '2.0' }] }] },
    { id: 'CVE-2', product: 'other', source: 'OSV.dev',
    affected: [{ package: 'other', ranges: [{ fixed: '9' }] }] }];
  ok(JSON.stringify(SP.matchSoftwareVulnsIndexed(sw, vulns2)) ===
     JSON.stringify(SP.matchSoftwareVulns(sw, vulns2)), 'indexed software match equals full scan');
  ok(SP.matchIntelIndexed([{ id: 'a1', os: 'Windows', name: 'Office PC', software: [] }],
     [{ id: 'CVE-9', vendor: 'Microsoft', product: 'Windows', title: 'Windows flaw', source: 'CISA KEV' }]).length === 1,
     'indexed intel match finds candidate');
  SP.getVulnIndex(st.vulns);
  ok(SP.getVulnIndex(st.vulns).cached === true, 'vuln index cached');
  const pack = SP.offlineIntelPack(st);
  ok(pack.packVersion === 3 && pack.containsAssets === false && pack.dashboard.rows.length === 11,
     'offline pack v3 with dashboard');
  const st2 = SP.demoData(); const imp = SP.importOfflineIntelPack(st2, pack);
  ok(imp.ok && imp.assetsUploaded === false, 'offline pack v3 import');
  const ghsaRest = SP.parseGHSA([{ ghsa_id: 'GHSA-x', cve_id: 'CVE-2026-5', summary: 's',
    severity: 'high', published_at: '2026-12-19T00:00:00Z', html_url: 'https://github.com/advisories/GHSA-x',
    vulnerabilities: [{ package: { name: 'openssl', ecosystem: 'npm' },
      vulnerable_version_range: '< 2', first_patched_version: '2.0' }] }]);
  ok(ghsaRest[0].id === 'CVE-2026-5' && ghsaRest[0].affected[0].ranges[0].fixed === '2.0',
     'ghsa REST shape parsed');
  ok(I18N.LANGS.every(l => I18N.STR[l].intel_dash_title && I18N.STR[l].intel_update_all),
     'trilingual intel dashboard strings');
}

/* i18n alignment */
const langs = I18N.LANGS;
const keySets = langs.map(l => Object.keys(I18N.STR[l]).sort().join('|'));
ok(keySets[0] === keySets[1] && keySets[1] === keySets[2], 'i18n keys aligned x3 (' + Object.keys(I18N.STR['zh-Hant']).length + ' keys)');
ok(langs.every(l => Object.values(I18N.STR[l]).every(v => typeof v === 'string' && v.length > 0)), 'i18n no empty strings');
ok(!!I18N.STR['zh-Hant'].scan_big_btn, 'scan big button string');

/* v1.4.0 encrypted relay (async WebCrypto) */
(async () => {
  try {
    const env = await SP.encryptRelay(relayState, 'master-pass-123');
    eq(env.kind, 'relay-encrypted', 'relay envelope kind');
    ok(!JSON.stringify(env).includes('sk-should-not-leak') && !JSON.stringify(env).includes('PC1'),
      'encrypted relay hides content and keys');
    ok(!JSON.stringify(env).includes('master-pass-123'), 'master password not in file');
    const back = await SP.decryptRelay(env, 'master-pass-123');
    eq(back.assets[0].name, 'PC1', 'relay decrypt round-trip');
    ok(!JSON.stringify(back).includes('sk-should-not-leak'), 'decrypted relay has no keys');
    let wrongFailed = false;
    try { await SP.decryptRelay(env, 'wrong-password'); } catch (e) { wrongFailed = true; }
    ok(wrongFailed, 'wrong master password rejected');
    let shortFailed = false;
    try { await SP.encryptRelay(relayState, 'short'); } catch (e) { shortFailed = true; }
    ok(shortFailed, 'short master password rejected');
  } catch (e) { ok(false, 'relay crypto threw: ' + e.message); }
  console.log('\n' + pass + ' passed, ' + fail + ' failed');
  process.exit(fail ? 1 : 0);
})();
