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
eq(JSON.stringify(SP.roleTabs('boss', 'general')), JSON.stringify(['home','scan','network','report','learn','guard','help']), 'boss tabs');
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
ok(sums.find(r => r.room.id === 'room-server').assetCount === 3, 'server room devices');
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
ok(parsedRooms.rooms.length >= 5 && parsedRooms.assignments.length === 9, 'room CSV parse roundtrip');
const importState = SP.demoData();
importState.assets.forEach(a => { a.roomId = ''; });
ok(SP.applyRoomImport(importState, parsedRooms) === 9, 'room CSV import assigns');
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
ok(SP.reportData(SP.demoData(),'simple').wifi.apCount===2,'report wifi section');


/* v1.2.1 tutorial + v1.3.0 defence/centre */
eq(SP.TUTORIAL_TASKS.length,7,'tutorial tasks 7');
eq(SP.TOUR_STEPS.length,7,'tour steps');
eq(SP.tutorialPath('boss').join(','),'read_report,ai_advisor','role path boss');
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

/* i18n alignment */
const langs = I18N.LANGS;
const keySets = langs.map(l => Object.keys(I18N.STR[l]).sort().join('|'));
ok(keySets[0] === keySets[1] && keySets[1] === keySets[2], 'i18n keys aligned x3 (' + Object.keys(I18N.STR['zh-Hant']).length + ' keys)');
ok(langs.every(l => Object.values(I18N.STR[l]).every(v => typeof v === 'string' && v.length > 0)), 'i18n no empty strings');
ok(!!I18N.STR['zh-Hant'].scan_big_btn, 'scan big button string');

console.log('\n' + pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
