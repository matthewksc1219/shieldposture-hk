/* ShieldPosture HK app — local-first, read-only assessment UI. */
(function () {
  'use strict';
  var SP = window.SP, I18N = window.SPI18N;
  var LS = 'shieldposture-hk-v1';
  var params = new URLSearchParams(location.search);

  var state = load() || { lang: 'zh-Hant', mode: 'general', consent: false, demo: false,
    assets: [], vulns: [], history: [], cloudDone: {}, patchApproved: {}, agents: [],
    scanHistory: [], riskMarks: {}, rooms: [], roomBoxSizes: {}, orgType: 'company', role: 'admin', wizardDone: false, assignments: {}, diagrams: {}, diagramVersions: [], reportKind: 'simple', reportMask: false, reportLang: null, scanSchedule: 'weekly', scanScope: null, scanDepth: 'full',
    settings: { font: 'normal', contrast: false, motion: false, focus: false } };
  if (params.get('demo') === '1') { var d = SP.demoData(state.orgType); state.assets = d.assets; state.vulns = d.vulns; state.rooms = d.rooms || []; state.wifi = d.wifi; state.intelMeta = d.intelMeta; state.cloudSnapshots = d.cloudSnapshots; state.diagrams = {}; state.demo = true; state.consent = true; state.wizardDone = true; }
  state.rooms = state.rooms || []; state.wifi = state.wifi || { aps: [] }; state.intelMeta = state.intelMeta || null; state.intelHandled = state.intelHandled || {}; state.cloudSnapshots = state.cloudSnapshots || []; state.updateFlowDone = state.updateFlowDone || {}; state.roomBoxSizes = state.roomBoxSizes || {}; state.orgType = state.orgType || 'company'; state.tutorialDone = state.tutorialDone || {}; state.guardDone = state.guardDone || {}; state.backupSchedules = state.backupSchedules || []; state.accounts = state.accounts || []; state.vendors = state.vendors || []; state.incidents = state.incidents || []; state.todoMeta = state.todoMeta || {}; state.backupInfo = state.backupInfo || {};
  var tab = params.get('tab') || 'home', vulnFilter = 'all', aiResult = '';
  var scan = null; /* {steps, idx, paused, cancelled, timer, summary} */

  function load() { try { return JSON.parse(localStorage.getItem(LS)); } catch (e) { return null; } }
  function save() {
    var copy = JSON.parse(JSON.stringify(state));
    /* Keys: session-only by default — never persist API keys to localStorage. */
    (copy.agents || []).forEach(function (a) { delete a.key; });
    try { localStorage.setItem(LS, JSON.stringify(copy)); } catch (e) {}
  }
  function t(k) { return (I18N.STR[state.lang] && I18N.STR[state.lang][k]) || I18N.STR['zh-Hant'][k] || k; }
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  function $(id) { return document.getElementById(id); }
  function msg(s) { $('msg').textContent = s || ''; }

  var TABS = ['home', 'scan', 'assets', 'vulns', 'patch', 'network', 'cloud', 'ai', 'report', 'settings', 'help'];
  var GENERAL_TABS = ['home', 'scan', 'vulns', 'assets', 'patch', 'report', 'settings', 'help'];

  function findingTitle(f) {
    if (f.code === 'vuln') return f.title;
    if (f.code.indexOf('risky_port_') === 0) {
      var p = f.code.replace('risky_port_', '');
      return t('f_risky_port') + '：' + p + ' (' + (SP.RISKY_PORTS[p] || '') + ')';
    }
    return t('f_' + f.code);
  }
  function findingWhy(f) {
    if (f.code.indexOf('risky_port_') === 0) return t('f_risky_port_why');
    return t('f_' + f.code + '_why');
  }
  function assetById(id) { return state.assets.filter(function (a) { return a.id === id; })[0]; }


  var wizRole = null, wizHow = 'collector', wizOrg = 'company';
  function renderWizard() {
    var el = document.getElementById('wizardModal');
    if (!el) {
      el = document.createElement('div');
      el.id = 'wizardModal'; el.className = 'modal';
      el.setAttribute('role', 'dialog'); el.setAttribute('aria-modal', 'true');
      document.body.appendChild(el);
    }
    var show = state.consent && !state.wizardDone;
    el.hidden = !show;
    if (!show) return;
    el.innerHTML = '<div class="modal-card"><h2>' + esc(t('wiz_title')) + '</h2>' +
      '<h3>' + esc(t('org_title')) + '</h3><p class="muted">' + esc(t('org_pick')) + '</p>' +
      ['company', 'school', 'carehome', 'ngo', 'church'].map(function (o) {
        return '<button class="btn wiz-card' + (wizOrg === o ? ' primary' : '') + '" data-wiz-org="' + o +
          '" type="button"><strong>' + esc(t('org_' + o)) + '</strong><br>' + esc(t(SP.ORG_TEMPLATES[o].privacyKey)) + '</button>';
      }).join('') +
      '<h3>' + esc(t('wiz_step_role')) + '</h3>' +
      ['admin', 'staff', 'boss'].map(function (r) {
        return '<button class="btn wiz-card' + (wizRole === r ? ' primary' : '') + '" data-wiz-role="' + r +
          '" type="button"><strong>' + esc(t(SP.orgRoleKey(wizOrg, r))) + '</strong><br>' + esc(t('wiz_role_' + r + '_desc')) + '</button>';
      }).join('') +
      '<h3>' + esc(t('wiz_step_devices')) + '</h3>' +
      ['windows', 'linux', 'macos', 'network', 'cloud', 'web'].map(function (k) {
        return '<label class="check"><input type="checkbox" data-wiz-dev="' + k + '"> <span>' +
          esc(t('type_' + k)) + '</span></label>';
      }).join('') +
      '<h3>' + esc(t('wiz_step_how')) + '</h3>' +
      ['collector', 'manual', 'demo'].map(function (h) {
        return '<button class="btn wiz-card' + (wizHow === h ? ' primary' : '') + '" data-wiz-how="' + h +
          '" type="button">' + esc(t('wiz_how_' + h)) + '</button>';
      }).join('') +
      '<p class="muted">' + esc(t('wiz_privacy')) + '</p>' +
      '<button class="btn primary big" id="wizFinish" type="button"' + (wizRole ? '' : ' disabled') + '>' +
      esc(t('wiz_finish')) + '</button></div>';
    Array.prototype.forEach.call(el.querySelectorAll('[data-wiz-org]'), function (b) {
      b.addEventListener('click', function () { wizOrg = b.getAttribute('data-wiz-org'); renderWizard(); });
    });
    Array.prototype.forEach.call(el.querySelectorAll('[data-wiz-role]'), function (b) {
      b.addEventListener('click', function () { wizRole = b.getAttribute('data-wiz-role'); renderWizard(); });
    });
    Array.prototype.forEach.call(el.querySelectorAll('[data-wiz-how]'), function (b) {
      b.addEventListener('click', function () { wizHow = b.getAttribute('data-wiz-how'); renderWizard(); });
    });
    var fin = document.getElementById('wizFinish');
    if (fin) fin.addEventListener('click', function () {
      state.role = wizRole || 'admin';
      state.wizardDone = true;
      state.orgType = wizOrg;
      SP.applyOrgTemplate(state, wizOrg, SP.ORG_TEMPLATES[wizOrg].rooms.map(function (r) {
        return r.nameKey ? t(r.nameKey) : r.name;
      }));
      if (wizHow === 'demo' && !state.assets.length) {
        var d = SP.demoData(wizOrg); state.assets = d.assets; state.vulns = d.vulns;
        state.rooms = d.rooms || state.rooms; state.diagrams = {}; state.demo = true;
      }
      save(); render(); startScan();
    });
  }

  function renderChrome() {
    document.documentElement.lang = state.lang;
    $('appName').textContent = t('app_name');
    $('appSub').textContent = t('app_sub');
    $('langLabel').textContent = t('lang');
    $('langSel').value = state.lang;
    $('modeGeneral').textContent = t('mode_general');
    $('modeAdvanced').textContent = t('mode_advanced');
    $('modeGeneral').setAttribute('aria-pressed', state.mode === 'general');
    $('modeAdvanced').setAttribute('aria-pressed', state.mode === 'advanced');
    $('footerNote').textContent = t('footer_note');
    var tabs = SP.roleTabs(state.role || 'admin', state.mode);
    if (tabs.indexOf(tab) < 0) tab = 'home';
    $('tabs').innerHTML = tabs.map(function (k) {
      return '<button type="button" data-tab="' + k + '"' + (tab === k ? ' aria-current="page"' : '') + '>' + esc(t('tab_' + k)) + '</button>';
    }).join('');
    Array.prototype.forEach.call($('tabs').querySelectorAll('button'), function (b) {
      b.addEventListener('click', function () { tab = b.getAttribute('data-tab'); render(); });
    });
    $('demoBanner').hidden = !state.demo;
    $('demoBanner').textContent = t('demo_banner');
    var s = state.settings;
    document.body.className = 'font-' + s.font + (s.contrast ? ' contrast' : '') + (s.motion ? ' reduce-motion' : '');
    renderWizard();
    /* consent */
    $('consentModal').hidden = !!state.consent;
    if (!state.consent) {
      $('consentTitle').textContent = t('consent_title');
      $('consentIntro').textContent = t('consent_intro');
      $('consentBtn').textContent = t('consent_btn');
      Array.prototype.forEach.call(document.querySelectorAll('[data-consent]'), function (el) {
        el.textContent = t('consent_' + el.getAttribute('data-consent'));
      });
    }
  }

  function scoreCard() {
    var score = SP.overallScore(state);
    var band = SP.scoreBand(score);
    var findings = SP.allFindings(state);
    var kev = state.vulns.filter(function (v) { return v.kev; }).length;
    return '<div class="card"><h2>' + esc(t('step2')) + '</h2><div class="scorewrap">' +
      '<div><div class="score ' + band + '">' + (score === null ? '—' : score) + '</div>' +
      '<div>' + esc(t('score_label')) + '：<strong>' + esc(t('score_' + band)) + '</strong></div></div>' +
      '<div class="stats">' +
      '<div class="stat"><b>' + state.assets.length + '</b>' + esc(t('assets_count')) + '</div>' +
      '<div class="stat"><b>' + findings.length + '</b>' + esc(t('findings_count')) + '</div>' +
      '<div class="stat"><b>' + kev + '</b>' + esc(t('kev_count')) + '</div></div></div>' +
      '<p class="muted">' + esc(t('score_how')) + '</p>' +
      '<button class="btn" id="readBtn" type="button">' + esc(t('set_read')) + '</button></div>';
  }

  function top3Card() {
    var top = SP.topActions(state, 3);
    var html = '<div class="card"><h2>' + esc(t('step3')) + '</h2>';
    if (!top.length) html += '<p>' + esc(t('top3_empty')) + '</p>';
    top.forEach(function (f, i) {
      var a = assetById(f.assetId);
      html += '<div class="action ' + f.severity + '"><h3>' + (i + 1) + '. ' + esc(findingTitle(f)) +
        ' <span class="tag ' + f.severity + '">' + esc(t('sev_' + f.severity)) + '</span></h3>' +
        (a ? '<p><strong>' + esc(a.name) + '</strong></p>' : '') +
        '<p><strong>' + esc(t('risk_why')) + '：</strong>' + esc(findingWhy(f)) + '</p>' +
        '<p><strong>' + esc(t('risk_fix')) + '：</strong>' + esc(SP.fixCommand(f, a)) + '</p>' +
        '<p><strong>' + esc(t('risk_time')) + '：</strong>' + f.effortMins + ' ' + esc(t('minutes')) + ' · ' +
        esc(t(SP.needsReboot(f, a) ? 'scan_reboot_yes' : 'scan_reboot_no')) + '</p>' +
        '<p><strong>' + esc(t('who_does')) + '：</strong>' + esc(t('wiz_role_admin')) + '</p>' +
        '<p class="muted">' + esc(t('how_know_done')) + '</p></div>';
    });
    return html + '</div>';
  }


  function trafficCard() {
    var score = SP.overallScore(state);
    var band = SP.scoreBand(score);
    var key = band === 'good' ? 'traffic_green' : (band === 'fair' ? 'traffic_yellow' : 'traffic_red');
    if (score === null) key = 'traffic_yellow';
    return '<div class="card"><p style="font-size:1.2rem"><span aria-hidden="true">' +
      (key === 'traffic_green' ? '🟢' : key === 'traffic_yellow' ? '🟡' : '🔴') + '</span> <strong>' +
      esc(t(key)) + '</strong></p><p class="muted">' + esc(t('internal_note')) + '</p></div>';
  }
  function glossaryCard() {
    return '<div class="card"><h2>' + esc(t('glossary_title')) + '</h2><ul>' +
      ['gloss_cve', 'gloss_cvss', 'gloss_kev', 'gloss_port'].map(function (k) {
        return '<li>' + esc(t(k)) + '</li>';
      }).join('') + '</ul></div>';
  }


  function intelCard() {
    var fresh = SP.intelFreshness(state.intelMeta);
    var related = (state.vulns || []).filter(function (v) { return v.kev && !state.intelHandled[v.id]; }).length;
    var html = '<div class="card"><h2>' + esc(t('intel_title')) + '</h2><p class="muted">' + esc(t('intel_desc')) + '</p>' +
      '<p><strong>' + esc(related ? t('intel_related').replace('{n}', related) : t('intel_none_related')) + '</strong></p>' +
      '<p>' + esc(t('intel_last')) + ': ' + esc(fresh.fetchedAt || '—') +
      (fresh.stale ? ' <span class="tag high">' + esc(t('intel_stale')) + '</span>' : '') + '</p>' +
      '<button class="btn primary" id="intelUpdateBtn" type="button">' + esc(t('intel_update_now')) + '</button>' +
      '<label class="check"><input type="checkbox" id="intelNotify">' + esc(t('intel_notify')) + '</label>' +
      '<div id="intelMsg" role="status"></div></div>';
    return html;
  }
  function updateCard() {
    var recs = SP.updateRecommendations(state);
    var html = '<div class="card"><h2>' + esc(t('upd_title')) + '</h2><p class="muted">' + esc(t('upd_desc')) + '</p><ul>' +
      recs.slice(0, 8).map(function (r) {
        return '<li><strong>' + esc(r.assetName) + '</strong> <span class="tag ' + r.urgency + '">' + esc(t('sev_' + r.urgency)) +
          '</span> ' + esc(r.risk) + ' · ' + r.effortMins + ' ' + esc(t('minutes')) + ' · ' + esc(r.source) + '</li>';
      }).join('') + '</ul>';
    SP.updateFlow(state.orgType).forEach(function (s) {
      html += '<label class="check"><input type="checkbox" data-updstep="' + s.id + '"' +
        (state.updateFlowDone[s.id] ? ' checked' : '') + '> <span>' + esc(t('upd_step_' + s.id)) +
        (s.note ? '（' + esc(s.note) + '）' : '') + '</span></label>';
    });
    return html + '<p class="muted">' + esc(t('upd_self')) + '</p></div>';
  }
  function webappCard() {
    return '<div class="card"><h2>' + esc(t('webapp_title')) + '</h2><p>' + esc(t('webapp_1')) +
      '</p><p>' + esc(t('webapp_2')) + '</p><p>' + esc(t('webapp_3')) + '</p></div>';
  }

  function advisorCard() {
    var a = SP.aiAdvisor(state);
    var html = '<div class="card"><h2>' + esc(t('ai_adv_title')) + '</h2><p class="muted">' + esc(t('ai_adv_desc')) + '</p>' +
      '<h3>' + esc(t('ai_top5')) + '</h3><ol>' + a.top5.map(function (x) {
        return '<li><strong>' + esc(findingTitle({ code: x.code, title: x.assetName })) + '</strong> ' +
          esc(x.assetName) + ' <span class="tag ' + x.severity + '">' + esc(t('sev_' + x.severity)) + '</span> ' +
          x.effortMins + ' ' + esc(t('minutes')) + ' · ' + esc(x.confidence) + '</li>';
      }).join('') + '</ol>' +
      '<h3>' + esc(t('ai_weekly')) + '</h3><p>' + esc(t('score_label') || '') + ' ' + (a.weekly.score === null ? '—' : a.weekly.score) +
      ' · KEV ' + a.weekly.relatedIntel + '</p>' +
      '<h3>' + esc(t('ai_training')) + '</h3><p>' + esc(a.training) + '</p>' +
      '<h3>' + esc(t('ai_playbook')) + '</h3>' + Object.keys(a.playbooks).map(function (k) {
        return '<details><summary>' + esc(k) + '</summary><ol>' +
          a.playbooks[k].map(function (s) { return '<li>' + esc(s) + '</li>'; }).join('') + '</ol></details>';
      }).join('') + '<p class="muted">' + esc(a.disclaimer) + '</p></div>';
    return html;
  }
  function viewHome() {
    return centreCard() + '<div class="card scan-hero"><button class="btn primary scan-big" id="scanBigBtn" type="button">' +
      esc(t('scan_big_btn')) + '</button><p>' + esc(t('scan_big_desc')) + '</p>' +
      '<p class="muted">' + esc(t('scan_honest')) + '</p></div>' +
      '<div class="card"><h2>' + esc(t('step1')) + '</h2><p>' + esc(t('step1_desc')) + '</p>' +
      '<button class="btn primary" id="demoBtn" type="button">' + esc(t('btn_demo')) + '</button>' +
      '<button class="btn" id="importBtn" type="button">' + esc(t('btn_import')) + '</button>' +
      '<button class="btn" id="addBtn" type="button">' + esc(t('btn_add_asset')) + '</button></div>' +
      scoreCard() + todoCard(5) + advisorCard() + intelCard() + trafficCard() + top3Card() + glossaryCard();
  }

  function assetTable(showHost) {
    if (!state.assets.length) return '<p>' + esc(t('empty_assets')) + '</p>';
    var rows = state.assets.map(function (a) {
      var sc = Math.round(SP.assetScore(a, state.vulns));
      var rm = SP.roomById(state, SP.assetRoomId(state, a));
      return '<tr><td><input type="checkbox" data-asset-sel="' + esc(a.id) + '" aria-label="' + esc(t('room_select_assets')) + '"></td><td>' + esc(a.name) + (a.demo ? ' <span class="tag demo">' + esc(t('demo_tag')) + '</span>' : '') + '</td>' +
        '<td>' + esc(t('type_' + a.type)) + '</td><td>' + esc(a.os) + ' ' + esc(a.version) + '</td>' +
        (showHost ? '<td>' + esc(a.host) + '</td>' : '') +
        '<td>' + sc + '</td><td>' + esc(rm ? ((rm.site ? rm.site + ' · ' : '') + (rm.floor ? rm.floor + ' · ' : '') + rm.name) : t('room_unassigned')) + '</td><td>' + esc(a.lastSeen) + '</td>' +
        '<td><button class="btn" data-del="' + esc(a.id) + '" type="button">' + esc(t('btn_delete')) + '</button></td></tr>';
    }).join('');
    return '<div class="tablewrap"><table><thead><tr><th>' + esc(t('room_select_assets')) + '</th><th>' + esc(t('col_name')) + '</th><th>' + esc(t('col_type')) +
      '</th><th>' + esc(t('col_os')) + '</th>' + (showHost ? '<th>' + esc(t('col_host')) + '</th>' : '') +
      '<th>' + esc(t('col_score')) + '</th><th>' + esc(t('room_col')) + '</th><th>' + esc(t('col_last')) + '</th><th>' + esc(t('col_actions')) +
      '</th></tr></thead><tbody>' + rows + '</tbody></table></div>';
  }


  function scanSummaryHtml(sum) {
    var counts = t('scan_counts').replace('{c}', sum.counts.critical).replace('{h}', sum.counts.high)
      .replace('{m}', sum.counts.medium).replace('{l}', sum.counts.low);
    var html = '<div class="card"><h2>' + esc(t('scan_summary')) + '</h2>' +
      '<div class="scorewrap"><div class="score ' + SP.scoreBand(sum.score) + '">' +
      (sum.score === null ? '—' : sum.score) + '</div><div><strong>' + esc(counts) + '</strong></div></div>' +
      '<h3>' + esc(t('scan_top')) + '</h3>';
    if (!sum.top.length) html += '<p>' + esc(t('top3_empty')) + '</p>';
    sum.top.forEach(function (f, i) {
      var a = assetById(f.assetId);
      html += '<div class="action ' + f.severity + '"><h3>' + (i + 1) + '. ' + esc(findingTitle(f)) +
        ' <span class="tag ' + f.severity + '">' + esc(t('sev_' + f.severity)) + '</span></h3>' +
        (a ? '<p><strong>' + esc(a.name) + '</strong></p>' : '') +
        '<p><strong>' + esc(t('risk_fix')) + '：</strong>' + esc(f.command) + '</p>' +
        '<p>' + esc(t('risk_time')) + '：' + f.effortMins + ' ' + esc(t('minutes')) + ' · ' +
        esc(t(f.reboot ? 'scan_reboot_yes' : 'scan_reboot_no')) + '</p></div>';
    });
    html += '<button class="btn primary" id="makePlanBtn" type="button">' + esc(t('scan_make_plan')) + '</button></div>';
    var unc = SP.uncoveredList(state, state.cloudDone);
    html += '<div class="card"><h2>' + esc(t('scan_uncovered')) + '</h2>';
    if (!unc.length) html += '<p>—</p>';
    html += '<ul>' + unc.map(function (u) {
      return '<li><strong>' + esc(t('scan_cat_' + u.category)) + '</strong>' +
        (u.assetName ? ' — ' + esc(u.assetName) : '') + '：' + esc(t('scan_reason_' + u.reason)) +
        (u.total ? ' (' + u.done + '/' + u.total + ')' : '') +
        '<br>' + esc(t('scan_how_' + u.how)) + '</li>';
    }).join('') + '</ul></div>';
    return html;
  }

  function viewScan() {
    var html = '<div class="card scan-hero"><button class="btn primary scan-big" id="scanBigBtn" type="button">' +
      esc(t('scan_big_btn')) + '</button><p>' + esc(t('scan_big_desc')) + '</p>' +
      '<p class="muted">' + esc(t('scan_honest')) + '</p></div>';
    if (state.mode === 'advanced') {
      html += '<div class="card"><h2>' + esc(t('scan_advanced')) + '</h2>' +
        '<div class="field"><label>' + esc(t('scan_depth')) + '</label><select id="scanDepthSel">' +
        ['quick', 'full', 'custom'].map(function (d) {
          return '<option value="' + d + '"' + (state.scanDepth === d ? ' selected' : '') + '>' +
            esc(t('scan_depth_' + d)) + '</option>';
        }).join('') + '</select></div>';
      SP.SCAN_CATEGORIES.forEach(function (cat) {
        var on = !state.scanScope || state.scanScope.indexOf(cat) >= 0;
        html += '<label class="check"><input type="checkbox" data-scan-scope="' + cat + '"' +
          (on ? ' checked' : '') + '> <span>' + esc(t('scan_cat_' + cat)) + '</span></label>';
      });
      html += '<div class="field"><label>' + esc(t('scan_schedule')) + '</label><select id="scanScheduleSel">' +
        ['daily', 'weekly', 'none'].map(function (d) {
          return '<option value="' + d + '"' + (state.scanSchedule === d ? ' selected' : '') + '>' +
            esc(t('scan_schedule_' + d)) + '</option>';
        }).join('') + '</select></div></div>';
    }
    if (scan) {
      var doneCount = scan.steps.filter(function (st) { return ['ok', 'uncovered', 'failed'].indexOf(st.status) >= 0; }).length;
      html += '<div class="card" aria-live="polite"><h2>' + esc(t(scan.finished ? 'scan_done' : 'scan_running')) + '</h2>' +
        '<p>' + esc(t('scan_step_of').replace('{a}', Math.min(doneCount + (scan.finished ? 0 : 1), scan.steps.length)).replace('{b}', scan.steps.length)) + '</p>' +
        '<div class="progress" role="progressbar" aria-valuemin="0" aria-valuemax="' + scan.steps.length +
        '" aria-valuenow="' + doneCount + '"><div style="width:' + Math.round(doneCount / scan.steps.length * 100) + '%"></div></div><ul>' +
        scan.steps.map(function (st) {
          return '<li>' + esc(t('scan_cat_' + st.category)) + ' — <strong>' + esc(t('scan_status_' + st.status)) + '</strong>' +
            (st.status === 'uncovered' || st.status === 'failed'
              ? '<br><span class="muted">' + esc(t('scan_reason_' + (st.reason || 'no_assets'))) + '</span>' : '') + '</li>';
        }).join('') + '</ul>';
      if (!scan.finished) {
        html += '<button class="btn" id="scanPauseBtn" type="button">' + esc(t(scan.paused ? 'scan_resume' : 'scan_pause')) + '</button>' +
          '<button class="btn" id="scanCancelBtn" type="button">' + esc(t('scan_cancel')) + '</button>';
      }
      html += '</div>';
      if (scan.summary) html += scanSummaryHtml(scan.summary);
    }
    /* history + diff */
    html += '<div class="card"><h2>' + esc(t('scan_history')) + '</h2>';
    if (!state.scanHistory || !state.scanHistory.length) html += '<p>' + esc(t('scan_no_history')) + '</p>';
    else {
      html += '<ul>' + state.scanHistory.slice(-10).reverse().map(function (h) {
        return '<li>' + esc(h.date) + ' — ' + esc(t('score_label')) + ' ' + h.score + ' · ' +
          esc(t('scan_counts').replace('{c}', h.counts.critical).replace('{h}', h.counts.high)
            .replace('{m}', h.counts.medium).replace('{l}', h.counts.low)) + '</li>';
      }).join('') + '</ul>';
      if (state.scanHistory.length >= 2) {
        var prev = state.scanHistory[state.scanHistory.length - 2];
        var curr = state.scanHistory[state.scanHistory.length - 1];
        var diff = SP.diffScans(prev.signatures, curr.signatures);
        html += '<p>' + esc(t('scan_diff_new')) + '：' + diff.newItems.length + ' · ' +
          esc(t('scan_diff_fixed')) + '：' + diff.fixedItems.length + ' · ' +
          esc(t('scan_diff_persistent')) + '：' + diff.persistentItems.length + '</p>';
      }
    }
    return html + '</div>';
  }

  function startScan() {
    if (!state.consent) { msg(t('consent_needed')); return; }
    var scope = null;
    if (state.mode === 'advanced' && state.scanDepth === 'custom' && state.scanScope) scope = state.scanScope;
    if (state.mode === 'advanced' && state.scanDepth === 'quick') scope = ['windows', 'network', 'cloud', 'vulnmatch'];
    scan = { steps: SP.scanPlan(state, { scope: scope }), idx: 0, paused: false, cancelled: false, finished: false, summary: null, timer: null };
    tab = 'scan';
    render();
    scan.timer = setInterval(scanTick, 650);
  }
  function scanTick() {
    if (!scan || scan.paused) return;
    if (scan.idx >= scan.steps.length) { finishScan(); return; }
    var st = scan.steps[scan.idx];
    try {
      /* Real check work: recompute findings for this category's assets. */
      st.assetIds.forEach(function (id) { var a = assetById(id); if (a) SP.assetFindings(a); });
      if (st.status === 'ready') st.status = 'ok';
      /* uncovered stays uncovered — honest, and does not stop the scan */
    } catch (e) {
      st.status = 'failed'; st.reason = st.reason || 'partial_data';
    }
    scan.idx++;
    if (scan.idx >= scan.steps.length) finishScan(); else render();
  }
  function finishScan() {
    if (scan.timer) clearInterval(scan.timer);
    scan.finished = true;
    scan.summary = SP.summarizeScan(state);
    if (!scan.cancelled) {
      state.scanHistory = state.scanHistory || [];
      state.scanHistory.push({ date: new Date().toISOString().slice(0, 10), score: scan.summary.score,
        counts: scan.summary.counts, signatures: scan.summary.signatures });
      recordHistory();
    }
    render();
  }

  function roomOptions(selected) {
    return '<option value="">' + esc(t('room_unassigned')) + '</option>' +
      SP.effectiveRooms(state).filter(function (r) { return r.id !== SP.UNASSIGNED_ROOM.id; }).map(function (r) {
        return '<option value="' + esc(r.id) + '"' + (selected === r.id ? ' selected' : '') + '>' +
          esc((r.site ? r.site + ' · ' : '') + (r.floor ? r.floor + ' · ' : '') + r.name) + '</option>';
      }).join('');
  }
  function viewAssets() {
    var unassigned = state.assets.filter(function (a) { return !SP.assetRoomId(state, a); }).length;
    return '<div class="card"><h2>' + esc(t('tab_assets')) + '</h2>' +
      (unassigned ? '<p class="banner">' + esc(t('room_unassigned')) + '：' + unassigned + ' — ' + esc(t('room_unassigned_hint')) + '</p>' : '') +
      '<button class="btn primary" id="addBtn" type="button">' + esc(t('btn_add_asset')) + '</button>' +
      '<button class="btn" id="importBtn" type="button">' + esc(t('btn_import')) + '</button>' +
      '<div class="field"><label>' + esc(t('room_assign_selected')) + '</label>' +
      '<select id="bulkRoomSel">' + roomOptions('') + '</select></div>' +
      '<button class="btn primary" id="bulkAssignBtn" type="button">' + esc(t('room_assign')) + '</button>' +
      assetTable(state.mode === 'advanced') + '</div>';
  }

  function viewVulns() {
    var list = state.vulns.filter(function (v) {
      return vulnFilter === 'all' || SP.vulnSeverity(v) === vulnFilter;
    });
    var opts = ['all', 'critical', 'high', 'medium', 'low'].map(function (k) {
      return '<option value="' + k + '"' + (vulnFilter === k ? ' selected' : '') + '>' +
        esc(k === 'all' ? t('filter_all') : t('sev_' + k)) + '</option>';
    }).join('');
    var rows = list.map(function (v) {
      var names = (v.assetIds || []).map(function (id) { var a = assetById(id); return a ? a.name : id; }).join('、');
      return '<tr><td>' + esc(v.id) + (v.demo ? ' <span class="tag demo">' + esc(t('demo_tag')) + '</span>' : '') +
        '<br>' + esc(v.title) + '</td><td>' + v.cvss + '</td>' +
        '<td>' + (v.kev ? '<span class="tag critical">' + esc(t('kev_yes')) + '</span>' : '—') + '</td>' +
        '<td>' + esc(names) + '</td><td>' + esc(v.fix) +
        (v.url ? '<br><a href="' + esc(v.url) + '" target="_blank" rel="noopener noreferrer">' + esc(v.url) + '</a>' : '') +
        '</td><td>' + esc(v.source) + '<br>' + esc(v.date) + '</td></tr>';
    }).join('');
    var groups = SP.categorizedFindings(state);
    var catHtml = '<div class="card"><h2>' + esc(t('vc_title')) + '</h2><p class="muted">' + esc(t('vc_desc')) + '</p>' +
      '<p class="muted">' + esc(t('vc_rescan')) + '</p>' +
      SP.VULN_CATEGORIES.map(function (c) {
        var items = groups[c.id];
        return '<details' + (items.length ? ' open' : '') + '><summary>' + esc(t('vc_cat_' + c.id)) +
          '（' + items.length + '）</summary><p class="muted">' + esc(t('vc_cat_' + c.id + '_desc')) + '</p>' +
          (items.length ? items.map(function (f) {
            var a = assetById(f.assetId);
            return '<div class="action ' + f.severity + '"><strong>' + esc(findingTitle(f)) + '</strong> ' +
              '<span class="tag ' + f.severity + '">' + esc(t('sev_' + f.severity)) + '</span>' +
              (f.cvss ? ' CVSS ' + f.cvss : '') + (f.kev ? ' <span class="tag critical">KEV</span>' : '') +
              (a ? ' — ' + esc(a.name) : '') +
              '<p><strong>' + esc(t('rep_evidence')) + '：</strong>' + esc(findingWhy(f)) + '</p>' +
              '<p><strong>' + esc(t('risk_fix')) + '：</strong>' + esc(SP.fixCommand(f, a)) + '</p>' +
              (f.mark ? '<p><span class="tag">' + esc(t(f.mark === 'fp' ? 'vc_marked_fp' : 'vc_marked_accept')) +
                '</span> ' + esc(f.markReason) + ' <button class="btn" data-unmark="' + esc(f.signature) +
                '" type="button">' + esc(t('vc_unmark')) + '</button></p>'
              : '<button class="btn" data-mark="fp" data-sig="' + esc(f.signature) + '" type="button">' + esc(t('vc_mark_fp')) + '</button>' +
                '<button class="btn" data-mark="accept" data-sig="' + esc(f.signature) + '" type="button">' + esc(t('vc_mark_accept')) + '</button>') +
              '</div>';
          }).join('') : '<p class="muted">' + esc(t('vc_none')) + '</p>') + '</details>';
      }).join('') + '</div>';
    return catHtml + '<div class="card"><h2>' + esc(t('vuln_title')) + '</h2><p class="muted">' + esc(t('vuln_desc')) + '</p>' +
      '<label>' + esc(t('filter_sev')) + ' <select id="vulnFilter">' + opts + '</select></label>' +
      (list.length ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('col_vuln')) + '</th><th>' + esc(t('col_cvss')) +
        '</th><th>' + esc(t('col_kev')) + '</th><th>' + esc(t('col_affected')) + '</th><th>' + esc(t('col_fix')) +
        '</th><th>' + esc(t('col_source')) + '</th></tr></thead><tbody>' + rows + '</tbody></table></div>'
        : '<p>' + esc(t('empty_vulns')) + '</p>') + '</div>';
  }


  function assignmentHtml(key) {
    var a = (state.assignments || {})[key] || {};
    var today = new Date().toISOString().slice(0, 10);
    var st = SP.assignmentStatus(a, today);
    return '<div class="grid2">' +
      '<div class="field"><label>' + esc(t('assign_dept')) + '</label><input type="text" data-assign="' + esc(key) +
      '" data-afield="dept" value="' + esc(a.dept || '') + '"></div>' +
      '<div class="field"><label>' + esc(t('assign_owner')) + '</label><input type="text" data-assign="' + esc(key) +
      '" data-afield="owner" value="' + esc(a.owner || '') + '"></div>' +
      '<div class="field"><label>' + esc(t('assign_due')) + '</label><input type="date" data-assign="' + esc(key) +
      '" data-afield="due" value="' + esc(a.due || '') + '"></div>' +
      '<div class="field"><label>' + esc(t('assign_status')) + '：' + esc(t('status_' + st)) + '</label>' +
      '<select data-assign="' + esc(key) + '" data-afield="status">' +
      ['open', 'doing', 'done', 'accepted'].map(function (v) {
        return '<option value="' + v + '"' + ((a.status || 'open') === v ? ' selected' : '') + '>' +
          esc(t('status_' + v)) + '</option>';
      }).join('') + '</select></div></div>';
  }

  function viewPatch() {
    var batches = SP.patchPlan(state);
    var html = '<div class="card"><h2>' + esc(t('patch_title')) + '</h2><p class="muted">' + esc(t('patch_desc')) + '</p>';
    batches.forEach(function (b) {
      html += '<h3>' + esc(t(b.windowKey)) + '（' + esc(t('patch_total')) + '：' + b.totalMins + ' ' + esc(t('minutes')) + '）</h3>';
      if (!b.items.length) html += '<p class="muted">' + esc(t('patch_none')) + '</p>';
      b.items.forEach(function (f, i) {
        var key = b.id + ':' + f.code + ':' + f.assetId + ':' + i;
        var a = assetById(f.assetId);
        html += '<div class="action ' + f.severity + '"><strong>' + esc(findingTitle(f)) + '</strong> ' +
          '<span class="tag ' + f.severity + '">' + esc(t('sev_' + f.severity)) + '</span>' +
          (a ? ' — ' + esc(a.name) : '') + '（' + f.effortMins + ' ' + esc(t('minutes')) + '）' +
          '<p class="muted">' + esc(t('patch_cmd')) + '</p><code>' + esc(f.command) + '</code>' +
          assignmentHtml(key) +
          '<label class="check"><input type="checkbox" data-approve="' + esc(key) + '"' +
          (state.patchApproved[key] ? ' checked' : '') + '> <span>' + esc(t('patch_approve')) + '</span></label></div>';
      });
    });
    html += '<h3>' + esc(t('patch_recheck')) + '</h3><ul>' +
      [1, 2, 3, 4].map(function (i) { return '<li>' + esc(t('recheck_' + i)) + '</li>'; }).join('') + '</ul></div>';
    return html;
  }


  var diagKind = 'network', diagSel = null, diagZoom = 1, diagEdgeFrom = null;
  var diagFilter = { mode: 'all', roomId: '', floor: '', site: '' };
  var diagUndo = [], diagRedo = [];
  function getDiagram() {
    state.diagrams = state.diagrams || {};
    var fresh = SP.buildDiagram(state, diagKind);
    if (!state.diagrams[diagKind]) state.diagrams[diagKind] = fresh;
    else state.diagrams[diagKind] = SP.mergeDiagram(state.diagrams[diagKind], fresh).diagram;
    return state.diagrams[diagKind];
  }
  function filteredDiagram() { return SP.filterDiagram(getDiagram(), state, diagFilter); }
  function pushUndo(label) {
    diagUndo.push(JSON.stringify(getDiagram()));
    if (diagUndo.length > 30) diagUndo.shift();
    diagRedo = [];
    state.diagramVersions = state.diagramVersions || [];
    state.diagramVersions.push({ date: new Date().toISOString(), who: state.role || 'admin', what: label });
    if (state.diagramVersions.length > 50) state.diagramVersions.shift();
  }
  var NODE_ICON = { router: '📡', switch: '🔀', server: '🖥', computer: '💻', windows: '💻', linux: '🐧',
    macos: '🍎', phone: '📱', printer: '🖨', nas: '🗄', cloud: '☁', firewall: '🧱', web: '🌐',
    network: '📡', auth: '🔐', backup: '💾', unknown: '❓' };
  function diagramSvg(mask) {
    var d = filteredDiagram();
    var byId = {};
    d.nodes.forEach(function (n) { byId[n.id] = n; });
    var width = d.width || 820;
    var maxY = Math.max(d.height || 0,
      Math.max.apply(null, d.nodes.map(function (n) { return n.y; }).concat([300])) + 90);
    var boxes = (d.rooms || []).map(function (b) {
      var extra = (state.roomBoxSizes || {})[b.id] || {};
      var w = Math.min(width - 20, b.w + (extra.dw || 0));
      var h = b.h + (extra.dh || 0);
      var dot = b.health === 'red' ? '#b42318' : b.health === 'yellow' ? '#b45309' : '#067647';
      var title = (b.site ? b.site + ' · ' : '') + (b.floor ? b.floor + ' · ' : '') + b.name;
      if (mask) title = SP.maskValue(b.name);
      return '<g class="roombox" data-roombox="' + esc(b.id) + '">' +
        '<rect x="' + b.x + '" y="' + b.y + '" width="' + w + '" height="' + h + '" rx="18" ' +
        'fill="#ffffff" fill-opacity="0.55" stroke="#0e7c86" stroke-width="2.5" stroke-dasharray="2 0"/>' +
        '<circle cx="' + (b.x + 24) + '" cy="' + (b.y + 24) + '" r="9" fill="' + dot + '"/>' +
        '<text x="' + (b.x + 42) + '" y="' + (b.y + 30) + '" font-size="17" font-weight="700" fill="#12262e">' +
        esc(title) + ' · ' + b.assetCount + ' ' + esc(t('room_devices')) +
        (b.score === null || b.score === undefined ? '' : ' · ' + esc(t('room_score')) + ' ' + b.score) + '</text>' +
        (state.mode === 'advanced'
          ? '<circle class="room-resize" data-room-resize="' + esc(b.id) + '" cx="' + (b.x + w) + '" cy="' + (b.y + h) +
            '" r="13" fill="#0e7c86" stroke="#ffffff" stroke-width="3" tabindex="0" role="button" aria-label="' + esc(t('room_drag_hint')) + '"/>'
          : '') + '</g>';
    }).join('');
    var edges = d.edges.map(function (e) {
      var a = byId[e.from], b = byId[e.to];
      if (!a || !b) return '';
      var mid = '<text x="' + ((a.x + b.x) / 2) + '" y="' + ((a.y + b.y) / 2 - 4) +
        '" font-size="11" fill="#b45309" text-anchor="middle">';
      var note = e.external
        ? mid + esc(t('room_external_to')) + '：' + esc(mask ? SP.maskValue(b.externalRoom || b.label) : (b.externalRoom || b.label)) + '</text>'
        : (e.inferred ? mid + esc(t('diag_inferred')) + '</text>' : '');
      return '<line x1="' + a.x + '" y1="' + a.y + '" x2="' + b.x + '" y2="' + b.y +
        '" stroke="' + (e.external ? '#b45309' : '#7aa5b1') + '" stroke-width="2"' +
        (e.inferred || e.external ? ' stroke-dasharray="7 6"' : '') + '/>' + note;
    }).join('');
    var nodes = d.nodes.map(function (n) {
      var label = mask ? SP.maskValue(n.label) : n.label;
      var dot = n.health === 'red' ? '#b42318' : n.health === 'yellow' ? '#b45309' : '#067647';
      return '<g class="dnode" data-node="' + esc(n.id) + '" transform="translate(' + n.x + ',' + n.y +
        ')" tabindex="0" role="button" aria-label="' + esc(label) + '">' +
        '<rect x="-78" y="-34" width="156" height="68" rx="14" fill="' +
        (diagSel === n.id ? '#d9eef2' : (n.external ? '#fff4e0' : '#ffffff')) + '" stroke="' +
        (n.missing ? '#b42318' : n.external ? '#b45309' : '#0e7c86') +
        '" stroke-width="' + (diagSel === n.id ? 3.5 : 2) + '"' +
        (n.missing || n.external ? ' stroke-dasharray="6 4"' : '') + '/>' +
        '<text y="-6" font-size="22" text-anchor="middle">' + (NODE_ICON[n.type] || '💻') + '</text>' +
        '<circle cx="62" cy="-20" r="8" fill="' + dot + '"/>' +
        '<text y="18" font-size="12.5" text-anchor="middle" fill="#12262e">' +
        esc(label.length > 22 ? label.slice(0, 22) + '…' : label) + '</text>' +
        (n.external ? '<text y="46" font-size="11" fill="#b45309" text-anchor="middle">' +
          esc(t('room_external_to')) + '：' + esc(mask ? SP.maskValue(n.externalRoom || n.label) : (n.externalRoom || n.label)) + '</text>' : '') +
        (n.isNew ? '<text y="46" font-size="11" fill="#067647" text-anchor="middle">' + esc(t('diag_new')) + '</text>' : '') +
        (n.missing ? '<text y="46" font-size="11" fill="#b42318" text-anchor="middle">' + esc(t('diag_missing')) + '</text>' : '') +
        '</g>';
    }).join('');
    return '<svg id="diagSvg" viewBox="0 0 ' + width + ' ' + maxY + '" width="' + Math.round(width * diagZoom) +
      '" role="img" aria-label="' + esc(t('diag_title')) + '" style="max-width:none;background:#f4f7f8;border-radius:14px">' +
      boxes + edges + nodes + '</svg>';
  }
  function viewNetwork() {
    var d = getDiagram();
    var sel = d.nodes.filter(function (n) { return n.id === diagSel; })[0];
    var selAsset = sel && sel.assetId ? assetById(sel.assetId) : null;
    var adv = state.mode === 'advanced';
    var summaries = SP.roomSummary(state);
    var floors = [];
    summaries.forEach(function (r) {
      var key = (r.room.site || '') + '|' + (r.room.floor || '');
      if ((r.room.floor || r.room.site) && floors.indexOf(key) < 0) floors.push(key);
    });
    var html = '<div class="card"><h2>' + esc(t('room_title')) + ' · ' + esc(t('org_' + state.orgType)) + '</h2><p class="muted">' + esc(t('room_desc')) + '</p>' +
      '<p class="muted">' + esc(t(SP.ORG_TEMPLATES[state.orgType].privacyKey)) + '</p>' +
      '<div class="roomgrid">' +
      '<button class="btn roomcard' + (diagFilter.mode === 'all' ? ' primary' : '') + '" data-room-filter="all" type="button">' +
      '<strong>' + esc(t('room_all')) + '</strong><br>' + state.assets.length + ' ' + esc(t('room_devices')) + '</button>' +
      summaries.map(function (r) {
        var light = r.health === 'red' ? '🔴' : r.health === 'yellow' ? '🟡' : '🟢';
        var where = (r.room.site ? r.room.site + ' · ' : '') + (r.room.floor ? r.room.floor + ' · ' : '');
        return '<button class="btn roomcard' + (diagFilter.mode === 'room' && diagFilter.roomId === r.room.id ? ' primary' : '') +
          '" data-room-filter="' + esc(r.room.id) + '" type="button"><strong>' + light + ' ' + esc(where + r.room.name) + '</strong><br>' +
          r.assetCount + ' ' + esc(t('room_devices')) + ' · ' + esc(t('room_score')) + ' ' +
          (r.score === null ? '—' : r.score) + '<br>' + esc(t('room_critical')) + '：' + r.counts.critical +
          (r.worstAsset ? '<br>' + esc(t('room_worst')) + '：' + esc(r.worstAsset.name) + ' (' + r.worstAsset.score + ')' : '') +
          (r.room.owner ? '<br>' + esc(t('room_report_owner')) + '：' + esc(r.room.owner) : '') + '</button>';
      }).join('') + '</div>' +
      '<div class="field"><label>' + esc(t('room_view_floor')) + '</label><select id="floorFilterSel">' +
      '<option value="">' + esc(t('room_floor_all')) + '</option>' +
      floors.map(function (key) {
        var parts = key.split('|');
        var label = (parts[0] ? parts[0] + ' · ' : '') + (parts[1] || '');
        return '<option value="' + esc(key) + '"' +
          (diagFilter.mode === 'floor' && diagFilter.site === parts[0] && diagFilter.floor === parts[1] ? ' selected' : '') +
          '>' + esc(label) + '</option>';
      }).join('') + '</select></div>' +
      '<h3>' + esc(t('room_add')) + '</h3><div class="roomgrid">' +
      SP.ROOM_TEMPLATES.filter(function (k) { return k !== 'cloud'; }).map(function (k) {
        return '<button class="btn" data-room-template="' + k + '" type="button">＋ ' + esc(t('room_tpl_' + k)) + '</button>';
      }).join('') + '</div>' +
      summaries.filter(function (r) { return !r.room.virtual; }).map(function (r) {
        return '<p><strong>' + esc(r.room.name) + '</strong> ' +
          '<button class="btn" data-room-rename="' + esc(r.room.id) + '" type="button">' + esc(t('room_rename')) + '</button>' +
          '<button class="btn" data-room-delete="' + esc(r.room.id) + '" type="button">' + esc(t('room_delete')) + '</button></p>';
      }).join('') +
      '<p class="muted">' + esc(t('room_delete_hint')) + ' ' + esc(t('room_csv_hint')) + '</p>' +
      '<button class="btn" id="roomCsvExport" type="button">' + esc(t('room_export_csv')) + '</button>' +
      '<button class="btn" id="roomCsvImportBtn" type="button">' + esc(t('room_import_csv')) + '</button>' +
      '<input type="file" id="roomFileInput" accept=".csv,text/csv" hidden></div>';
    html += '<div class="card"><h2>' + esc(t('diag_title')) + '</h2><p class="muted">' + esc(t('diag_desc')) + '</p>' +
      '<p class="muted">' + esc(t('diag_edit_hint')) + ' ' + esc(t('room_drag_hint')) + '</p>' +
      '<button class="btn' + (diagKind === 'network' ? ' primary' : '') + '" data-diag-kind="network" type="button">' + esc(t('diag_network')) + '</button>' +
      '<button class="btn' + (diagKind === 'arch' ? ' primary' : '') + '" data-diag-kind="arch" type="button">' + esc(t('diag_arch')) + '</button>' +
      '<button class="btn" id="diagZoomIn" type="button">' + esc(t('diag_zoom_in')) + '</button>' +
      '<button class="btn" id="diagZoomOut" type="button">' + esc(t('diag_zoom_out')) + '</button>' +
      '<div style="overflow:auto">' + diagramSvg(false) + '</div>';
    if (sel) {
      html += '<div class="action"><h3>' + esc(sel.label) + '</h3>' +
        (sel.group ? '<p>' + esc(t('room_col')) + '：' + esc(sel.group) + '</p>' : '') +
        (selAsset ? '<div class="field"><label>' + esc(t('room_assign')) + '</label>' +
          '<select id="selRoomSel">' + roomOptions(SP.assetRoomId(state, selAsset)) + '</select></div>' : '') +
        (sel.note ? '<p>' + esc(sel.note) + '</p>' : '');
      if (selAsset) {
        var fs = SP.assetFindings(selAsset);
        html += '<p>' + esc(t('col_score')) + '：' + Math.round(SP.assetScore(selAsset, state.vulns)) + '</p><ul>' +
          fs.map(function (f) { return '<li>[' + esc(t('sev_' + f.severity)) + '] ' + esc(findingTitle(f)) +
            ' — ' + esc(SP.fixCommand(f, selAsset)) + '</li>'; }).join('') + '</ul>';
      }
      html += '</div>';
    }
    if (adv) {
      html += '<h3>' + esc(t('diag_add_node')) + '</h3>' +
        ['router', 'switch', 'server', 'computer', 'phone', 'printer', 'nas', 'cloud', 'firewall'].map(function (k) {
          return '<button class="btn" data-diag-add="' + k + '" type="button">' + (NODE_ICON[k] || '') + ' ' + esc(t('diag_node_' + k)) + '</button>';
        }).join('') +
        '<div><button class="btn" id="diagLayout" type="button">' + esc(t('diag_autolayout')) + '</button>' +
        '<button class="btn" id="diagUndoBtn" type="button">' + esc(t('diag_undo')) + '</button>' +
        '<button class="btn" id="diagRedoBtn" type="button">' + esc(t('diag_redo')) + '</button>' +
        '<button class="btn" id="diagRename" type="button">' + esc(t('diag_rename')) + '</button>' +
        '<button class="btn" id="diagDelete" type="button">' + esc(t('diag_delete_node')) + '</button>' +
        '<button class="btn" id="diagEdge" type="button">' + esc(t('diag_add_edge')) + '</button>' +
        '<button class="btn" id="diagMerge" type="button">' + esc(t('diag_rescan_merge')) + '</button></div>';
    }
    html += '<label class="check"><input type="checkbox" id="diagMask"> <span>' + esc(t('diag_mask')) + '</span></label>' +
      '<button class="btn" id="diagSvgBtn" type="button">' + esc(t('diag_export_svg')) + '</button>' +
      '<button class="btn" id="diagPngBtn" type="button">' + esc(t('diag_export_png')) + '</button>' +
      '<button class="btn" id="diagPdfBtn" type="button">' + esc(t('diag_export_pdf')) + '</button>';
    if (state.diagramVersions && state.diagramVersions.length) {
      html += '<h3>' + esc(t('diag_versions')) + '</h3><ul>' +
        state.diagramVersions.slice(-8).reverse().map(function (v) {
          return '<li>' + esc(v.date.slice(0, 16).replace('T', ' ')) + ' — ' + esc(v.who) + '：' + esc(v.what) + '</li>';
        }).join('') + '</ul>';
    }
    return html + '</div>';
  }

  function viewCloud() {
    var html = '<div class="card"><h2>' + esc(t('cloud_title')) + '</h2><p class="muted">' + esc(t('cloud_desc')) + '</p>';
    SP.CLOUD_CHECKS.forEach(function (g) {
      html += '<details><summary>' + esc(g.id === 'github' ? 'GitHub' : g.id.charAt(0).toUpperCase() + g.id.slice(1)) + '</summary>';
      g.items.forEach(function (item) {
        var key = g.id + ':' + item;
        html += '<label class="check"><input type="checkbox" data-cloud="' + esc(key) + '"' +
          (state.cloudDone[key] ? ' checked' : '') + '> <span>' + esc(t(item)) + '</span></label>';
      });
      html += '</details>';
    });
    html += '<h3>' + esc(t('cloud_conn_title')) + '</h3><p class="muted">' + esc(t('cloud_conn_desc')) + '</p><ul>' +
      SP.CLOUD_PROVIDERS.map(function (cp) {
        return '<li><strong>' + esc(cp.name) + '</strong>: ' + esc(cp.readonlyRole) + ' · ' + esc(cp.auth) + '</li>';
      }).join('') + '</ul></div>';
    return html + intelCard() + updateCard();
  }

  function viewAI() {
    var html = '<div class="card"><h2>' + esc(t('ai_title')) + '</h2><p class="muted">' + esc(t('ai_desc')) + '</p>' +
      '<button class="btn primary" id="aiLocalBtn" type="button">' + esc(t('ai_local_btn')) + '</button>' +
      '<div id="aiResult">' + aiResult + '</div></div>';
    html += '<div class="card"><h2>' + esc(t('ai_agents')) + '</h2>';
    SP.AI_PROVIDERS.forEach(function (p) {
      html += '<p><strong>' + esc(p.name) + '</strong> <span class="tag">' + esc(t('ai_kind_' + p.kind)) + '</span> ' +
        esc(t(p.noteKey)) + ' <a href="' + esc(p.url) + '" target="_blank" rel="noopener noreferrer">' + esc(p.url) + '</a></p>';
    });
    state.agents.forEach(function (ag, i) {
      var opts = SP.AI_PROVIDERS.map(function (p) {
        return '<option value="' + p.id + '"' + (ag.provider === p.id ? ' selected' : '') + '>' + esc(p.name) + '</option>';
      }).join('');
      html += '<div class="agent"><div class="grid2">' +
        '<div class="field"><label>' + esc(t('ai_provider')) + '</label><select data-agent="' + i + '" data-field="provider">' + opts + '</select></div>' +
        '<div class="field"><label>' + esc(t('ai_model')) + '</label><input type="text" data-agent="' + i + '" data-field="model" value="' + esc(ag.model || '') + '"></div>' +
        '<div class="field"><label>' + esc(t('ai_base')) + '</label><input type="text" data-agent="' + i + '" data-field="baseUrl" value="' + esc(ag.baseUrl || '') + '"></div>' +
        '<div class="field"><label>' + esc(t('ai_key')) + '</label><input type="password" autocomplete="off" data-agent="' + i + '" data-field="key" value="' + esc(ag.key || '') + '"><p class="muted">' + esc(t('cred_reassure')) + '</p></div>' +
        '</div><button class="btn" data-agent-test="' + i + '" type="button">' + esc(t('ai_test')) + '</button>' +
        '<button class="btn" data-agent-del="' + i + '" type="button">' + esc(t('btn_delete')) + '</button>' +
        '<span class="muted" id="agentMsg' + i + '"></span></div>';
    });
    html += '<button class="btn" id="aiAddBtn" type="button">' + esc(t('ai_add')) + '</button>';
    if (state.agents.length) {
      html += '<h3>' + esc(t('ai_preview')) + '</h3><p class="muted">' + esc(t('ai_preview_desc')) + '</p>' +
        '<pre id="aiPreview">' + esc(JSON.stringify(SP.anonymizedSummary(state), null, 2)) + '</pre>' +
        '<button class="btn primary" id="aiSendBtn" type="button">' + esc(t('ai_send')) + '</button>';
    }
    return html + '</div>';
  }


  function reportHtml(kind) {
    var lang = state.reportLang || state.lang;
    var L = I18N.STR[lang] || I18N.STR['zh-Hant'];
    function lt(k) { return L[k] || k; }
    var d = SP.reportData(state, kind, { mask: state.reportMask });
    var demoMark = d.demo ? '<p class="banner">' + esc(lt('rep_demo_page')) + '</p>' : '';
    var html = demoMark + '<h1>' + esc(lt('app_name')) + ' — ' + esc(lt('rep_' + kind)) + '</h1>' +
      '<p>' + esc(lt('rep_generated')) + '：' + esc(d.generatedAt) + '<br>' +
      esc(lt('rep_scope')) + '：' + d.scope.assetCount + ' ' + esc(lt('assets_count')) + '<br>' +
      esc(lt('rep_sources')) + '：' + esc(d.sources.join('; ') || '—') + '</p>' + demoMark +
      '<h2>' + esc(lt('score_label')) + '：' + (d.score === null ? '—' : d.score) + '</h2>' +
      '<p>' + esc(lt('scan_counts').replace('{c}', d.counts.critical).replace('{h}', d.counts.high)
        .replace('{m}', d.counts.medium).replace('{l}', d.counts.low)) + '</p>';
    var approvedTotal = 0, openTotal = 0, effortTotal = 0;
    SP.patchPlan(state).forEach(function (b) {
      b.items.forEach(function (f, i) {
        effortTotal += f.effortMins || 0;
        if (state.patchApproved && state.patchApproved[b.id + ':' + f.code + ':' + f.assetId + ':' + i]) approvedTotal++;
        else openTotal++;
      });
    });
    html += '<h2>' + esc(lt('org_report_title')) + '（' + esc(lt('org_' + (d.orgType || 'company'))) + '）</h2><ul>' +
      '<li>' + esc(lt('rep_org_risk')) + '：' + esc(lt('scan_counts').replace('{c}', d.counts.critical).replace('{h}', d.counts.high).replace('{m}', d.counts.medium).replace('{l}', d.counts.low)) + '</li>' +
      '<li>' + esc(lt('rep_org_fixed')) + '：' + approvedTotal + '</li>' +
      '<li>' + esc(lt('rep_org_pending')) + '：' + openTotal + '</li>' +
      '<li>' + esc(lt('rep_org_resources')) + '：' + effortTotal + ' ' + esc(lt('minutes')) + '</li></ul>' +
      '<p class="muted">' + esc(lt('rep_org_disclaimer')) + ' ' + esc(lt('no_ads_note')) + '</p>';
    html += '<h2>' + esc(lt('scan_top')) + '</h2>' + d.top.map(function (f, i) {
      return '<div class="action ' + f.severity + '"><h3>' + (i + 1) + '. ' +
        esc(f.code === 'vuln' ? f.title : lt('f_' + f.code) || f.code) + ' [' + esc(lt('sev_' + f.severity)) + ']</h3>' +
        (f.assetName ? '<p>' + esc(f.assetName) + '</p>' : '') +
        '<p>' + esc(lt('risk_fix')) + '：' + esc(f.command) + '</p>' +
        '<p>' + esc(lt('risk_time')) + '：' + f.effortMins + ' ' + esc(lt('minutes')) + ' · ' +
        esc(lt(f.reboot ? 'scan_reboot_yes' : 'scan_reboot_no')) + '</p></div>';
    }).join('');
    html += '<h2>' + esc(lt('room_report')) + '</h2><ul>' + (d.rooms || []).map(function (r) {
      return '<li><strong>' + esc((r.site ? r.site + ' · ' : '') + (r.floor ? r.floor + ' · ' : '') + r.name) + '</strong> — ' +
        r.assetCount + ' ' + esc(lt('room_devices')) + ' · ' + esc(lt('room_score')) + ' ' +
        (r.score === null ? '—' : r.score) + ' · ' + esc(lt('room_critical')) + '：' + r.critical +
        (r.worstAsset ? ' · ' + esc(lt('room_worst')) + '：' + esc(r.worstAsset) + ' (' + r.worstScore + ')' : '') +
        (r.owner ? ' · ' + esc(lt('room_report_owner')) + '：' + esc(r.owner) : '') + '</li>';
    }).join('') + '</ul>';
    if (kind === 'simple') html += '<p>' + esc(lt('rep_cost_hint')) + '</p>';
    if (kind === 'pro') {
      html += '<h2>' + esc(lt('rep_assets_list')) + '</h2><ul>' + d.assets.map(function (a) {
        return '<li>' + esc(a.name) + ' — ' + esc(a.os) + ' ' + esc(a.version) + ' · ' +
          esc(lt('col_score')) + ' ' + a.score + ' · ' + esc(a.findings.join(', ')) + '</li>';
      }).join('') + '</ul><h2>' + esc(lt('vuln_title')) + '</h2><ul>' + d.vulns.map(function (v) {
        return '<li>' + esc(v.id) + ' ' + esc(v.title) + ' · CVSS ' + v.cvss +
          (v.kev ? ' · KEV' : '') + ' · ' + esc(v.affected.join(', ')) + '<br>' + esc(v.fix) +
          (v.url ? '<br>' + esc(v.url) : '') + '<br>' + esc(v.source) + ' ' + esc(v.date) + '</li>';
      }).join('') + '</ul>';
    }
    if (kind === 'pro' || kind === 'followup') {
      html += '<h2>' + esc(lt('patch_title')) + '</h2>' + d.batches.map(function (b) {
        return '<h3>' + esc(lt(b.windowKey)) + ' — ' + esc(lt('rep_done')) + ' ' + b.approvedCount +
          ' / ' + esc(lt('rep_pending')) + ' ' + b.openCount + '</h3><ul>' + b.items.map(function (f) {
            return '<li>[' + esc(lt('sev_' + f.severity)) + '] ' + esc(f.code) +
              (f.assetName ? ' — ' + esc(f.assetName) : '') + ' · ' + esc(f.command) + '</li>';
          }).join('') + '</ul>';
      }).join('');
    }
    if (kind === 'followup') {
      html += '<h2>' + esc(lt('scan_history')) + '</h2><p>' + esc(lt('scan_diff_new')) + '：' +
        d.diff.newItems.length + ' · ' + esc(lt('scan_diff_fixed')) + '：' + d.diff.fixedItems.length +
        ' · ' + esc(lt('scan_diff_persistent')) + '：' + d.diff.persistentItems.length + '</p>' +
        '<h3>' + esc(lt('rep_trend')) + '</h3><ul>' + d.trend.map(function (h) {
          return '<li>' + esc(h.date) + '：' + h.score + '</li>';
        }).join('') + '</ul><h3>' + esc(lt('rep_overdue')) + '：' + d.overdue.length + '</h3>';
    }
    var marks = Object.keys(state.riskMarks || {});
    if (marks.length) {
      html += '<h2>' + esc(lt('vc_mark_fp')) + ' / ' + esc(lt('vc_mark_accept')) + '</h2><ul>' +
        marks.map(function (k) {
          var m = state.riskMarks[k];
          return '<li>' + esc(k) + ' — ' + esc(lt(m.status === 'fp' ? 'vc_marked_fp' : 'vc_marked_accept')) +
            '：' + esc(m.reason) + ' (' + esc(m.date) + ')</li>';
        }).join('') + '</ul>';
    }
    html += '<h2>' + esc(lt('rep_limitations')) + '</h2><ul>' + d.uncovered.map(function (u) {
      return '<li>' + esc(lt('scan_cat_' + u.category)) + '：' + esc(lt('scan_reason_' + u.reason)) + '</li>';
    }).join('') + '</ul>' + demoMark;
    return html;
  }

  function viewReport() {
    var kinds = ['simple', 'pro', 'followup'];
    var html = '<div class="card"><h2>' + esc(t('rep_title')) + '</h2><p class="muted">' + esc(t('rep_desc')) + '</p>' +
      '<p class="banner">' + esc(t('rep_warn')) + '</p>' +
      kinds.map(function (k) {
        return '<div class="action"><h3>' + esc(t('rep_' + k)) + '</h3><p>' + esc(t('rep_' + k + '_desc')) + '</p>' +
          '<button class="btn' + (state.reportKind === k ? ' primary' : '') + '" data-rep-kind="' + k +
          '" type="button">' + esc(t('rep_generate')) + '</button></div>';
      }).join('') +
      '<label class="check"><input type="checkbox" id="repMask"' + (state.reportMask ? ' checked' : '') +
      '> <span>' + esc(t('rep_mask')) + '</span></label>' +
      '<div class="field"><label>' + esc(t('rep_lang')) + '</label><select id="repLangSel">' +
      I18N.LANGS.map(function (l) {
        return '<option value="' + l + '"' + ((state.reportLang || state.lang) === l ? ' selected' : '') + '>' +
          ({ 'zh-Hant': '繁體中文', 'zh-Hans': '简体中文', en: 'English' })[l] + '</option>';
      }).join('') + '</select></div>' +
      '<button class="btn primary" id="repPrintBtn" type="button">' + esc(t('rep_print')) + '</button>' +
      '<button class="btn" data-rep-dl="html" type="button">' + esc(t('rep_download_html')) + '</button>' +
      '<button class="btn" data-rep-dl="md" type="button">' + esc(t('rep_download_md')) + '</button>' +
      '<button class="btn" data-rep-dl="json" type="button">' + esc(t('rep_download_json')) + '</button>' +
      '<button class="btn" data-rep-dl="csv" type="button">' + esc(t('rep_csv_vulns')) + '</button>' +
      '<button class="btn" id="repReadBtn" type="button">' + esc(t('rep_read_summary')) + '</button>' +
      '<h3>' + esc(t('btn_import')) + '</h3><p class="muted">' + esc(t('import_desc')) + '</p>' +
      '<button class="btn" id="importBtn" type="button">' + esc(t('btn_import')) + '</button></div>' +
      '<div class="card"><h2>' + esc(t('rep_preview')) + '</h2><div id="reportPreview">' +
      reportHtml(state.reportKind) + '</div></div>';
    var hist = state.history.slice(-30);
    html += '<div class="card"><h2>' + esc(t('history_title')) + '</h2>' +
      (hist.length ? '<ul>' + hist.map(function (h) { return '<li>' + esc(h.date) + '：' + h.score + '</li>'; }).join('') + '</ul>'
        : '<p>' + esc(t('history_none')) + '</p>') +
      '<h3>' + esc(t('reminders_title')) + '</h3><ul><li>' + esc(t('remind_daily')) + '</li><li>' +
      esc(t('remind_weekly')) + '</li><li>' + esc(t('remind_monthly')) + '</li></ul></div>';
    return html;
  }

  function viewSettings() {
    var s = state.settings;
    function chk(key, label) {
      return '<label class="check"><input type="checkbox" data-setting="' + key + '"' + (s[key] ? ' checked' : '') +
        '> <span>' + esc(t(label)) + '</span></label>';
    }
    return '<div class="card"><h2>' + esc(t('settings_title')) + '</h2>' +
      '<div class="field"><label>' + esc(t('set_font')) + '</label><select id="fontSel">' +
      ['normal', 'large', 'xlarge'].map(function (f) {
        return '<option value="' + f + '"' + (s.font === f ? ' selected' : '') + '>' + esc(t('font_' + f)) + '</option>';
      }).join('') + '</select></div>' +
      '<div class="field"><label>' + esc(t('set_role')) + '</label><select id="roleSel">' +
      ['admin', 'staff', 'boss'].map(function (r) {
        return '<option value="' + r + '"' + (state.role === r ? ' selected' : '') + '>' +
          esc(t(SP.orgRoleKey(state.orgType, r))) + '</option>';
      }).join('') + '</select></div><p class="muted">' + esc(t('internal_note')) + '</p>' +
      chk('contrast', 'set_contrast') + chk('motion', 'set_motion') + chk('focus', 'set_focus') +
      '<p class="muted">' + esc(t('no_ads_note')) + '</p></div>';
  }

  
  /* ---------- v1.2.1 tutorial + v1.3.0 defence/centre ---------- */
  var tourIdx = -1, practiceBackup = null, faqQuery = '', learnRole = null, phishResult = null, centreView = 'mgmt';
  function speakText(text) {
    if (!('speechSynthesis' in window)) return;
    var u = new SpeechSynthesisUtterance(text);
    u.lang = state.lang === 'en' ? 'en-US' : (state.lang === 'zh-Hans' ? 'zh-CN' : 'yue-Hant-HK');
    speechSynthesis.cancel(); speechSynthesis.speak(u);
  }
  function light(s) { return s === 'red' ? '🔴' : (s === 'yellow' ? '🟡' : '🟢'); }
  function centreCard() {
    var c = SP.securityCentre(state);
    var cats = Object.keys(c.categories).map(function (k) {
      return '<div class="stat">' + light(c.categories[k]) + ' ' + esc(t('cat_' + k)) + '</div>';
    }).join('');
    var detail = centreView === 'it' ?
      '<div class="stats"><div class="stat"><b>' + c.backup.scheduled + '/' + c.backup.overdue + '</b>' + esc(t('centre_backup')) + '</div>' +
      '<div class="stat"><b>' + (c.accounts.mfaCoverage === null ? '—' : c.accounts.mfaCoverage + '%') + '</b>' + esc(t('centre_accounts')) + '</div>' +
      '<div class="stat"><b>' + c.wifiFindings + '</b>' + esc(t('centre_wifi')) + '</div>' +
      '<div class="stat"><b>' + c.cloudFindings + '</b>' + esc(t('centre_cloud')) + '</div>' +
      '<div class="stat"><b>' + c.intelRelated + '</b>' + esc(t('centre_intel')) + '</div>' +
      '<div class="stat"><b>' + c.overduePatches + '</b>' + esc(t('centre_overdue')) + '</div>' +
      '<div class="stat"><b>' + (c.openIncidents + c.anomalies) + '</b>' + esc(t('centre_incidents')) + '</div></div>' : '';
    return '<div class="card"><h2>' + esc(t('centre_title')) + '</h2><p class="muted">' + esc(t('centre_honest')) + '</p>' +
      '<div class="seg"><button class="btn' + (centreView === 'mgmt' ? ' primary' : '') + '" data-centre="mgmt" type="button">' + esc(t('centre_mgmt')) + '</button>' +
      '<button class="btn' + (centreView === 'it' ? ' primary' : '') + '" data-centre="it" type="button">' + esc(t('centre_it')) + '</button></div>' +
      '<h3>' + esc(t('centre_categories')) + '</h3><div class="stats">' + cats + '</div>' + detail + trendSvg() + '</div>';
  }
  function trendSvg() {
    var tr = SP.trendReview(state); var pts = tr.points;
    var sched = SP.backupScheduleReview(state);
    var rate = sched.scheduled ? Math.round((sched.scheduled - sched.overdueCount) / sched.scheduled * 100) : null;
    var line = pts.length > 1 ? '<svg viewBox="0 0 300 80" width="100%" height="80" role="img" aria-label="' + esc(t('trend_title')) + '"><polyline fill="none" stroke="#0b7a6e" stroke-width="3" points="' +
      pts.map(function (p, i) { return (10 + i * (280 / Math.max(1, pts.length - 1))) + ',' + (70 - p.score * 0.6); }).join(' ') + '"/></svg>' : '';
    return '<h3>' + esc(t('trend_title')) + '</h3>' + line + '<p>' + esc(t('guard_patch_rate')) + ': ' +
      (tr.patchRate === null ? '—' : tr.patchRate + '%') + ' · ' + esc(t('backup_success_rate')) + ': ' + (rate === null ? '—' : rate + '%') +
      ' · ' + esc(t('guard_schedule')) + ': ' + esc(tr.schedule) + '</p>';
  }
  function todoCard(limit) {
    var todos = SP.unifiedTodos(state).slice(0, limit || 10);
    return '<div class="card"><h2>' + esc(t('todo_title')) + '</h2><p class="muted">' + esc(t('todo_desc')) + '</p>' +
      todos.map(function (td, i) {
        var title = td.kind === 'risk' ? findingTitle({ code: td.title, title: td.assetName }) : td.title;
        return '<div class="action ' + td.severity + '"><strong>' + (i + 1) + '. ' + esc(title) + '</strong> ' +
          '<span class="tag ' + td.severity + '">' + esc(t('sev_' + td.severity)) + '</span> ' + esc(td.assetName || '') +
          '<div class="grid2"><label>' + esc(t('todo_owner')) + '<input type="text" data-todo-owner="' + esc(td.kind + ':' + td.title) + '" value="' + esc(td.owner || '') + '"></label>' +
          '<label>' + esc(t('todo_due')) + '<input type="date" data-todo-due="' + esc(td.kind + ':' + td.title) + '" value="' + esc(td.due || '') + '"></label></div>' +
          '<button class="btn" data-todo-go="' + esc(td.tab) + '" type="button">' + esc(t('todo_go')) + '</button></div>';
      }).join('') + '</div>';
  }
  function taskCard(task) {
    var steps = [1, 2, 3].map(function (i) { return t('task_' + task.id + '_' + i); });
    return '<div class="card"><h3>' + esc(t('task_' + task.id)) + ' <span class="tag">' +
      esc(t('task_mins').replace('{n}', task.mins)) + '</span></h3><ol style="font-size:1.1rem;line-height:1.7">' +
      steps.map(function (s) { return '<li>' + esc(s) + '</li>'; }).join('') + '</ol>' +
      '<label class="check"><input type="checkbox" data-task-done="' + task.id + '"' +
      (state.tutorialDone[task.id] ? ' checked' : '') + '> ' + esc(t('task_done')) + '</label>' +
      '<button class="btn" data-speak-task="' + task.id + '" type="button">🔊 ' + esc(t('speak')) + '</button></div>';
  }
  function viewLearn() {
    var role = learnRole || (state.role === 'boss' ? 'boss' : (state.role === 'staff' ? 'staff' : 'admin'));
    var path = SP.tutorialPath(role);
    var faqs = SP.searchFaq(faqQuery);
    return '<div class="card"><h2>' + esc(t('learn_title')) + '</h2><p>' + esc(t('learn_desc')) + '</p>' +
      (state.practice ? '<p class="banner">' + esc(t('practice_banner')) + '</p>' : '') +
      '<button class="btn primary big" id="tourStart" type="button">' + esc(t('tour_start')) + '</button>' +
      (state.practice ? '<button class="btn" id="practiceExit" type="button">' + esc(t('practice_exit')) + '</button>'
        : '<button class="btn" id="practiceStart" type="button">' + esc(t('practice_start')) + '</button>') +
      '<button class="btn" id="learnPrint" type="button">' + esc(t('learn_print')) + '</button>' +
      '<button class="btn" id="learnHtml" type="button">' + esc(t('learn_export_html')) + '</button>' +
      '<button class="btn" id="learnMd" type="button">' + esc(t('learn_export_md')) + '</button></div>' +
      '<div class="card"><h2>' + esc(t('role_path_title')) + '</h2><div class="seg">' +
      ['boss', 'admin', 'staff', 'volunteer'].map(function (r) {
        return '<button class="btn' + (role === r ? ' primary' : '') + '" data-learn-role="' + r + '" type="button">' + esc(t('role_' + r)) + '</button>';
      }).join('') + '</div><h3>' + esc(t('org_scenario_title')) + '</h3><p>' + esc(t('org_scenario_' + state.orgType)) + '</p></div>' +
      path.map(function (id) { return taskCard(SP.TUTORIAL_TASKS.filter(function (x) { return x.id === id; })[0]); }).join('') +
      '<div class="card"><h2>' + esc(t('faq_title')) + '</h2>' +
      '<input type="search" id="faqSearch" placeholder="' + esc(t('faq_search')) + '" value="' + esc(faqQuery) + '" style="width:100%;padding:12px;font-size:1.05rem">' +
      faqs.map(function (f) {
        return '<details><summary><strong>' + esc(t('faq_' + f.id + '_q')) + '</strong></summary><p>' + esc(t('faq_' + f.id + '_a')) + '</p></details>';
      }).join('') + '<h3>' + esc(t('help_checklist_title')) + '</h3><p>' + esc(t('help_checklist')) + '</p></div>';
  }
  function checklist(items, prefix) {
    return items.map(function (c) {
      var id = typeof c === 'string' ? c : c.id; var ok = typeof c === 'string' ? state.guardDone[prefix + id] : c.ok;
      return '<label class="check"><input type="checkbox" data-guard-done="' + prefix + id + '"' + (ok ? ' checked' : '') +
        '> <span>' + esc(t(prefix === 'bk_' ? 'bk_' + id : (prefix === 'comp_' ? 'comp_' + id : id))) + '</span></label>';
    }).join('');
  }
  function viewGuard() {
    var b = SP.backupReview(state), sched = b.schedules, acct = SP.accountReview(state);
    var life = SP.assetLifecycle(state), comp = SP.complianceReview(state), vend = SP.vendorReview(state);
    var html = '<div class="card"><h2>' + esc(t('guard_title')) + '</h2><p>' + esc(t('guard_desc')) + '</p></div>' + todoCard(10);
    html += '<div class="card"><h2>' + esc(t('guard_backup')) + '</h2><p>' + esc(t('guard_backup_desc')) + '</p>' +
      '<p><strong>' + b.passed + '/' + b.total + '</strong> · ' + b.withBackup + '/' + b.assetCount + '</p>' + checklist(b.checks, 'bk_') +
      '<h3>' + esc(t('guard_sched')) + '</h3><p class="muted">' + esc(t('guard_sched_desc')) + '</p>' +
      (sched.rows.length ? sched.rows.map(function (r) {
        return '<div class="action ' + (r.overdue ? 'critical' : 'low') + '"><strong>' + esc(r.name) + '</strong> ' +
          esc(t('freq_' + r.freq)) + ' ' + esc(r.time) + ' · ' + esc(t('guard_retention')) + ' ' + r.retention + ' · ' +
          esc(r.locations.join(', ')) + ' · ' + esc(t('guard_last_success')) + ': ' + esc(r.lastSuccess || t('unknown')) +
          (r.overdue ? ' <span class="tag critical">🔴 ' + esc(t('guard_overdue')) + '</span>' : ' 🟢 ' + esc(t('guard_on_time'))) + '</div>';
      }).join('') : '<p>🔴 ' + esc(t('guard_not_set')) + '（' + esc(sched.suggestedTime) + '）</p>') +
      '<form id="schedForm"><div class="grid2">' +
      '<label>' + esc(t('guard_sched_name')) + '<input name="name" required></label>' +
      '<label>' + esc(t('guard_freq')) + '<select name="freq"><option value="daily">' + esc(t('freq_daily')) + '</option><option value="weekly" selected>' + esc(t('freq_weekly')) + '</option><option value="monthly">' + esc(t('freq_monthly')) + '</option></select></label>' +
      '<label>' + esc(t('guard_time')) + '<input name="time" type="time" value="' + esc(sched.suggestedTime) + '"></label>' +
      '<label>' + esc(t('guard_retention')) + '<input name="retention" type="number" min="1" value="7"></label>' +
      '<label>' + esc(t('guard_locations')) + '<input name="locations" value="local,external,offline"></label>' +
      '<label>' + esc(t('guard_owner')) + '<input name="owner"></label>' +
      '<label>' + esc(t('guard_last_success')) + '<input name="lastSuccess" type="date"></label></div>' +
      '<button class="btn primary" type="submit">' + esc(t('guard_sched_add')) + '</button></form>' +
      '<p class="muted">' + esc(t('guard_self_backup')) + '</p><ol>' +
      b.drillSteps.map(function (s) { return '<li>' + esc(t(s)) + '</li>'; }).join('') + '</ol></div>';
    html += '<div class="card"><h2>' + esc(t('guard_account')) + '</h2><p>' + esc(t('guard_account_desc')) + '</p>' +
      '<p>' + esc(t('guard_mfa_coverage')) + ': <strong>' + (acct.mfaCoverage === null ? '—' : acct.mfaCoverage + '%') + '</strong></p>' +
      (acct.leftToClean.length ? '<p>🔴 ' + esc(t('guard_left_clean')) + ': ' + esc(acct.leftToClean.join(', ')) + '</p>' : '') +
      (acct.shared.length ? '<p>🟡 ' + esc(t('guard_shared_warn')) + ': ' + esc(acct.shared.join(', ')) + '</p>' : '') +
      (acct.noMfa.length ? '<p>🟡 ' + esc(t('guard_no_mfa')) + ': ' + esc(acct.noMfa.join(', ')) + '</p>' : '') +
      '<form id="acctForm"><label>' + esc(t('guard_acct_name')) + '<input name="name" required></label>' +
      '<label class="check"><input type="checkbox" name="mfa"> ' + esc(t('guard_acct_mfa')) + '</label>' +
      '<label class="check"><input type="checkbox" name="shared"> ' + esc(t('guard_acct_shared')) + '</label>' +
      '<label class="check"><input type="checkbox" name="left"> ' + esc(t('guard_acct_left')) + '</label>' +
      '<button class="btn primary" type="submit">' + esc(t('guard_account_add')) + '</button></form>' +
      '<p class="muted">' + esc(t('guard_pwd_policy')) + '</p></div>';
    html += '<div class="card"><h2>' + esc(t('guard_phish')) + '</h2><p>' + esc(t('guard_phish_desc')) + '</p>' +
      '<textarea id="phishText" rows="4" style="width:100%" placeholder="' + esc(t('guard_phish_placeholder')) + '"></textarea>' +
      '<button class="btn primary" id="phishBtn" type="button">' + esc(t('guard_phish_check')) + '</button>' +
      (phishResult ? '<p><strong>' + esc(t(phishResult.advice)) + '</strong></p><ul>' +
        phishResult.flags.map(function (f) { return '<li>' + esc(t('phish_flag_' + f)) + '</li>'; }).join('') + '</ul>' : '') +
      '<p>' + esc(t('guard_phish_report')) + '</p><p>' + esc(t('guard_quiz')) + '</p></div>';
    html += '<div class="card"><h2>' + esc(t('guard_lifecycle')) + '</h2><p>' + esc(t('guard_lifecycle_desc')) + '</p>' +
      '<p><strong>' + esc(t('guard_budget')) + ': ' + life.totalBudgetHKD.toLocaleString() + '</strong></p><ul>' +
      life.rows.map(function (r) {
        return '<li>' + esc(r.name) + ' · ' + esc(t('warranty_' + r.warrantyStatus)) + (r.eol ? ' · 🔴 ' + esc(t('guard_eol')) : '') +
          (r.budgetHKD ? ' · HK$' + r.budgetHKD.toLocaleString() : '') + '</li>';
      }).join('') + '</ul></div>';
    html += '<div class="card"><h2>' + esc(t('guard_compliance')) + '</h2><p>' + esc(t('guard_compliance_desc')) + '</p>' + checklist(comp.items, 'comp_') + '</div>';
    html += '<div class="card"><h2>' + esc(t('guard_trend')) + '</h2><p>' + esc(t('guard_trend_desc')) + '</p>' + trendSvg() + '</div>';
    html += '<div class="card"><h2>' + esc(t('guard_vendor')) + '</h2><p>' + esc(t('guard_vendor_desc')) + '</p>' +
      (vend.vendors.length ? '<ul>' + vend.vendors.map(function (v) {
        return '<li>' + esc(v.name) + ' · ' + esc(t('guard_contract_until')) + ': ' + esc(v.contractUntil || t('unknown')) +
          (v.expired ? ' 🔴 ' + esc(t('guard_expired')) : '') + '</li>';
      }).join('') + '</ul>' : '<p>' + esc(t('guard_empty')) + '</p>') +
      '<form id="vendorForm"><div class="grid2"><label>' + esc(t('guard_vendor_name')) + '<input name="name" required></label>' +
      '<label>' + esc(t('guard_contract_until')) + '<input name="contractUntil" type="date"></label></div>' +
      '<button class="btn primary" type="submit">' + esc(t('guard_vendor_add')) + '</button></form><ol>' +
      vend.handoverSteps.map(function (s) { return '<li>' + esc(t(s)) + '</li>'; }).join('') + '</ol></div>';
    html += '<div class="card"><h2>' + esc(t('incident_title')) + '</h2>' +
      ((state.incidents || []).length ? (state.incidents || []).map(function (inc, i) {
        return '<div class="action ' + (inc.severity || 'high') + '"><strong>' + esc(inc.title) + '</strong> ' +
          esc(t(inc.status === 'closed' ? 'incident_closed' : 'incident_open')) + '<ol>' +
          SP.incidentTimeline(inc).map(function (e) { return '<li>' + esc(e.at) + ' ' + esc(e.note) + '</li>'; }).join('') + '</ol>' +
          (inc.status !== 'closed' ? '<button class="btn" data-incident-close="' + i + '" type="button">' + esc(t('incident_close')) + '</button>' : '') + '</div>';
      }).join('') : '<p>' + esc(t('guard_empty')) + '</p>') +
      '<form id="incidentForm"><label>' + esc(t('incident_name')) + '<input name="title" required></label>' +
      '<button class="btn primary" type="submit">' + esc(t('incident_add')) + '</button></form></div>';
    return html;
  }
  function renderTour() {
    var el = document.getElementById('tourModal');
    if (!el) {
      el = document.createElement('div'); el.id = 'tourModal'; el.className = 'modal';
      el.setAttribute('role', 'dialog'); el.setAttribute('aria-modal', 'true'); document.body.appendChild(el);
    }
    if (tourIdx < 0) { el.hidden = true; return; }
    var step = SP.TOUR_STEPS[tourIdx];
    el.hidden = false;
    el.innerHTML = '<div class="modal-card"><p class="muted">' +
      esc(t('tour_step').replace('{n}', tourIdx + 1).replace('{total}', SP.TOUR_STEPS.length)) + '</p>' +
      '<p style="font-size:1.25rem;line-height:1.7">' + esc(t('tour_' + step.id)) + '</p>' +
      '<button class="btn primary big" id="tourNext" type="button">' +
      esc(t(tourIdx === SP.TOUR_STEPS.length - 1 ? 'tour_done' : 'tour_next')) + '</button>' +
      '<button class="btn" id="tourSkip" type="button">' + esc(t('tour_skip')) + '</button></div>';
    document.getElementById('tourNext').addEventListener('click', function () {
      tourIdx++;
      if (tourIdx >= SP.TOUR_STEPS.length) { tourIdx = -1; state.tutorialDone.tour = true; save(); render(); return; }
      tab = SP.TOUR_STEPS[tourIdx].tab; render();
    });
    document.getElementById('tourSkip').addEventListener('click', function () { tourIdx = -1; render(); });
    var target = step.target && document.getElementById(step.target);
    if (target) { target.style.outline = '4px solid #e67e22'; target.scrollIntoView({ block: 'center' }); }
  }
  function tutorialText() {
    var lines = [t('learn_title'), t('learn_desc'), ''];
    SP.TUTORIAL_TASKS.forEach(function (task) {
      lines.push(t('task_' + task.id) + ' (' + t('task_mins').replace('{n}', task.mins) + ')');
      [1, 2, 3].forEach(function (i) { lines.push(i + '. ' + t('task_' + task.id + '_' + i)); });
      lines.push('');
    });
    lines.push(t('faq_title'));
    SP.FAQ_ITEMS.forEach(function (f) { lines.push(t('faq_' + f.id + '_q') + ' ' + t('faq_' + f.id + '_a')); });
    lines.push('', t('help_checklist_title'), t('help_checklist'));
    return lines.join('\n');
  }

  function viewHelp() {
    var sources = [
      ['NVD (CVE/CVSS)', 'https://nvd.nist.gov/'],
      ['CISA KEV', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'],
      ['Microsoft MSRC', 'https://msrc.microsoft.com/update-guide'],
      ['Ubuntu Security', 'https://ubuntu.com/security/notices'],
      ['Debian Security', 'https://www.debian.org/security/'],
      ['Red Hat Security', 'https://access.redhat.com/security/updates'],
      ['HKCERT', 'https://www.hkcert.org/']
    ];
    return webappCard() + '<div class="card"><h2>' + esc(t('help_title')) + '</h2><ul>' +
      [1, 2, 3, 4, 5].map(function (i) { return '<li>' + esc(t('help_' + i)) + '</li>'; }).join('') + '</ul>' +
      '<h3>' + esc(t('help_sources')) + '</h3><ul>' + sources.map(function (s) {
        return '<li><a href="' + s[1] + '" target="_blank" rel="noopener noreferrer">' + esc(s[0]) + '</a></li>';
      }).join('') + '</ul><p>' + esc(t(SP.ORG_TEMPLATES[state.orgType].privacyKey)) + '</p><p>' + esc(t('org_free_note')) + '</p><p>' + esc(t('help_collectors')) + '</p></div>';
  }

  var VIEWS = { home: viewHome, scan: viewScan, assets: viewAssets, vulns: viewVulns, patch: viewPatch, network: viewNetwork,
    cloud: viewCloud, ai: viewAI, report: viewReport, learn: viewLearn, guard: viewGuard, settings: viewSettings, help: viewHelp };

  function recordHistory() {
    var score = SP.overallScore(state);
    if (score === null) return;
    var today = new Date().toISOString().slice(0, 10);
    var last = state.history[state.history.length - 1];
    if (last && last.date === today) last.score = score;
    else state.history.push({ date: today, score: score });
  }

  function render() {
    renderChrome(); renderTour();
    $('view').innerHTML = VIEWS[tab]();
    bindView();
    save();
  }

  function bindView() {
    /* v1.2.1/v1.3.0 bindings */
    Array.prototype.forEach.call(document.querySelectorAll('[data-centre]'), function (b) {
      b.addEventListener('click', function () { centreView = b.getAttribute('data-centre'); render(); });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-todo-go]'), function (b) {
      b.addEventListener('click', function () { tab = b.getAttribute('data-todo-go'); render(); });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-todo-owner],[data-todo-due]'), function (el) {
      el.addEventListener('change', function () {
        var key = el.getAttribute('data-todo-owner') || el.getAttribute('data-todo-due');
        state.todoMeta[key] = state.todoMeta[key] || {};
        if (el.hasAttribute('data-todo-owner')) state.todoMeta[key].owner = el.value;
        else state.todoMeta[key].due = el.value;
        save();
      });
    });
    var tourStart = $('tourStart');
    if (tourStart) tourStart.addEventListener('click', function () { tourIdx = 0; tab = SP.TOUR_STEPS[0].tab; render(); });
    var pStart = $('practiceStart');
    if (pStart) pStart.addEventListener('click', function () {
      practiceBackup = JSON.parse(JSON.stringify(state));
      var keep = { lang: state.lang, mode: state.mode, tutorialDone: state.tutorialDone };
      state = SP.makePracticeState(state); state.lang = keep.lang; state.mode = keep.mode;
      state.tutorialDone = keep.tutorialDone; state.consent = true; state.wizardDone = true; render();
    });
    var pExit = $('practiceExit');
    if (pExit) pExit.addEventListener('click', function () {
      if (practiceBackup) { var done = state.tutorialDone; state = practiceBackup; state.tutorialDone = done; practiceBackup = null; }
      render();
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-learn-role]'), function (b) {
      b.addEventListener('click', function () { learnRole = b.getAttribute('data-learn-role'); render(); });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-task-done]'), function (c) {
      c.addEventListener('change', function () { state.tutorialDone[c.getAttribute('data-task-done')] = c.checked; save(); });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-speak-task]'), function (b) {
      b.addEventListener('click', function () {
        var id = b.getAttribute('data-speak-task');
        speakText(t('task_' + id) + '。' + [1, 2, 3].map(function (i) { return t('task_' + id + '_' + i); }).join('。'));
      });
    });
    var faq = $('faqSearch');
    if (faq) faq.addEventListener('input', function () {
      faqQuery = faq.value; var pos = faq.selectionStart; render();
      var f2 = $('faqSearch'); if (f2) { f2.focus(); f2.setSelectionRange(pos, pos); }
    });
    var lp = $('learnPrint');
    if (lp) lp.addEventListener('click', function () {
      var area = document.getElementById('printArea');
      if (!area) { area = document.createElement('div'); area.id = 'printArea'; document.body.appendChild(area); }
      area.innerHTML = '<pre style="white-space:pre-wrap;font-family:sans-serif;line-height:1.7">' + esc(tutorialText()) + '</pre>';
      document.body.classList.add('printing'); window.print();
      setTimeout(function () { document.body.classList.remove('printing'); }, 500);
    });
    var lh = $('learnHtml');
    if (lh) lh.addEventListener('click', function () {
      download('shieldposture-tutorial.html', '<!DOCTYPE html><html lang="' + state.lang + '"><meta charset="utf-8"><title>' +
        esc(t('learn_title')) + '</title><body style="font-family:sans-serif;max-width:820px;margin:24px auto;line-height:1.7"><pre style="white-space:pre-wrap">' +
        esc(tutorialText()) + '</pre></body></html>', 'text/html');
    });
    var lm = $('learnMd');
    if (lm) lm.addEventListener('click', function () { download('shieldposture-tutorial.md', '# ' + tutorialText(), 'text/markdown'); });
    Array.prototype.forEach.call(document.querySelectorAll('[data-guard-done]'), function (c) {
      c.addEventListener('change', function () { state.guardDone[c.getAttribute('data-guard-done')] = c.checked; save(); });
    });
    var sf = $('schedForm');
    if (sf) sf.addEventListener('submit', function (ev) {
      ev.preventDefault(); var fd = new FormData(sf);
      state.backupSchedules.push({ name: fd.get('name'), freq: fd.get('freq'), time: fd.get('time'),
        retention: Number(fd.get('retention')) || 7,
        locations: String(fd.get('locations') || '').split(/[,，\s]+/).filter(Boolean),
        owner: fd.get('owner') || '', lastSuccess: fd.get('lastSuccess') || '' });
      render();
    });
    var af = $('acctForm');
    if (af) af.addEventListener('submit', function (ev) {
      ev.preventDefault(); var fd = new FormData(af);
      state.accounts.push({ name: fd.get('name'), mfa: !!fd.get('mfa'), shared: !!fd.get('shared'),
        status: fd.get('left') ? 'left' : 'active', cleaned: false });
      render();
    });
    var pb = $('phishBtn');
    if (pb) pb.addEventListener('click', function () { phishResult = SP.phishingCheck($('phishText').value); render(); });
    var vf2 = $('vendorForm');
    if (vf2) vf2.addEventListener('submit', function (ev) {
      ev.preventDefault(); var fd = new FormData(vf2);
      state.vendors.push({ name: fd.get('name'), contractUntil: fd.get('contractUntil') || '' }); render();
    });
    var inf = $('incidentForm');
    if (inf) inf.addEventListener('submit', function (ev) {
      ev.preventDefault(); var fd = new FormData(inf);
      state.incidents.push({ title: fd.get('title'), status: 'open', severity: 'high',
        timeline: [{ at: new Date().toISOString().slice(0, 10), note: t('incident_open') }] });
      render();
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-incident-close]'), function (b) {
      b.addEventListener('click', function () {
        var inc = state.incidents[Number(b.getAttribute('data-incident-close'))];
        if (inc) { inc.status = 'closed'; inc.timeline.push({ at: new Date().toISOString().slice(0, 10), note: t('incident_closed') }); }
        render();
      });
    });

    var scanBig = $('scanBigBtn');
    if (scanBig) scanBig.addEventListener('click', startScan);
    var pauseBtn = $('scanPauseBtn');
    if (pauseBtn) pauseBtn.addEventListener('click', function () { if (scan) { scan.paused = !scan.paused; render(); } });
    var cancelBtn = $('scanCancelBtn');
    if (cancelBtn) cancelBtn.addEventListener('click', function () {
      if (scan) { scan.cancelled = true; msg(t('scan_cancelled')); finishScan(); }
    });
    var makePlan = $('makePlanBtn');
    if (makePlan) makePlan.addEventListener('click', function () { tab = 'patch'; render(); });
    var depthSel = $('scanDepthSel');
    if (depthSel) depthSel.addEventListener('change', function () { state.scanDepth = depthSel.value; save(); });
    var schedSel = $('scanScheduleSel');
    if (schedSel) schedSel.addEventListener('change', function () { state.scanSchedule = schedSel.value; save(); });
    Array.prototype.forEach.call(document.querySelectorAll('[data-scan-scope]'), function (c) {
      c.addEventListener('change', function () {
        state.scanScope = Array.prototype.map.call(
          document.querySelectorAll('[data-scan-scope]:checked'), function (x) { return x.getAttribute('data-scan-scope'); });
        save();
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-rep-kind]'), function (b) {
      b.addEventListener('click', function () { state.reportKind = b.getAttribute('data-rep-kind'); render(); });
    });
    var repMask = $('repMask');
    if (repMask) repMask.addEventListener('change', function () { state.reportMask = repMask.checked; render(); });
    var repLang = $('repLangSel');
    if (repLang) repLang.addEventListener('change', function () { state.reportLang = repLang.value; render(); });
    var repPrint = $('repPrintBtn');
    if (repPrint) repPrint.addEventListener('click', function () {
      var area = document.getElementById('printArea');
      if (!area) { area = document.createElement('div'); area.id = 'printArea'; document.body.appendChild(area); }
      area.innerHTML = reportHtml(state.reportKind);
      document.body.classList.add('printing');
      window.print();
      setTimeout(function () { document.body.classList.remove('printing'); }, 500);
    });
    var repRead = $('repReadBtn');
    if (repRead) repRead.addEventListener('click', readAloud);
    Array.prototype.forEach.call(document.querySelectorAll('[data-rep-dl]'), function (b) {
      b.addEventListener('click', function () { downloadReport(b.getAttribute('data-rep-dl')); });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-mark]'), function (b) {
      b.addEventListener('click', function () {
        var reason = window.prompt(t('vc_mark_reason'));
        if (!reason) return;
        state.riskMarks = state.riskMarks || {};
        state.riskMarks[b.getAttribute('data-sig')] = { status: b.getAttribute('data-mark'),
          reason: reason, date: new Date().toISOString().slice(0, 10) };
        render();
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-unmark]'), function (b) {
      b.addEventListener('click', function () { delete state.riskMarks[b.getAttribute('data-unmark')]; render(); });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-assign]'), function (el) {
      el.addEventListener('change', function () {
        state.assignments = state.assignments || {};
        var k = el.getAttribute('data-assign');
        state.assignments[k] = state.assignments[k] || {};
        state.assignments[k][el.getAttribute('data-afield')] = el.value;
        save();
      });
    });
    var roleSel = $('roleSel');
    if (roleSel) roleSel.addEventListener('change', function () { state.role = roleSel.value; render(); });
    var orgSel = $('orgSel');
    if (orgSel) orgSel.addEventListener('change', function () { state.orgType = orgSel.value; render(); });
    var orgApply = $('orgApplyBtn');
    if (orgApply) orgApply.addEventListener('click', function () {
      SP.applyOrgTemplate(state, state.orgType, SP.ORG_TEMPLATES[state.orgType].rooms.map(function (r) {
        return r.nameKey ? t(r.nameKey) : r.name;
      }));
      state.diagrams = {}; msg(t('org_applied')); render();
    });

    Array.prototype.forEach.call(document.querySelectorAll('[data-diag-kind]'), function (b) {
      b.addEventListener('click', function () { diagKind = b.getAttribute('data-diag-kind'); diagSel = null; render(); });
    });
    var zi = $('diagZoomIn'), zo = $('diagZoomOut');
    if (zi) zi.addEventListener('click', function () { diagZoom = Math.min(2, diagZoom + 0.2); render(); });
    if (zo) zo.addEventListener('click', function () { diagZoom = Math.max(0.5, diagZoom - 0.2); render(); });
    Array.prototype.forEach.call(document.querySelectorAll('.dnode'), function (g) {
      g.addEventListener('click', function () {
        var id = g.getAttribute('data-node');
        if (diagEdgeFrom && diagEdgeFrom !== id) {
          pushUndo('add-edge');
          getDiagram().edges.push({ from: diagEdgeFrom, to: id, inferred: false, manual: true });
          diagEdgeFrom = null; render(); return;
        }
        diagSel = id; render();
      });
      if (state.mode === 'advanced') {
        g.addEventListener('pointerdown', function (ev) {
          var svg = $('diagSvg'); if (!svg) return;
          var node = getDiagram().nodes.filter(function (n) { return n.id === g.getAttribute('data-node'); })[0];
          if (!node) return;
          var rect = svg.getBoundingClientRect();
          var scaleX = (getDiagram().width || 820) / rect.width;
          var startX = ev.clientX, startY = ev.clientY, ox = node.x, oy = node.y, moved = false;
          function mv(e) {
            node.x = Math.round(ox + (e.clientX - startX) * scaleX);
            node.y = Math.round(oy + (e.clientY - startY) * scaleX);
            node.manual = true; moved = true;
            g.setAttribute('transform', 'translate(' + node.x + ',' + node.y + ')');
          }
          function up() {
            document.removeEventListener('pointermove', mv);
            document.removeEventListener('pointerup', up);
            if (moved) {
              pushUndo('move-node');
              if (node.assetId) {
                var boxes = filteredDiagram().rooms || [];
                var hit = boxes.filter(function (b) {
                  return node.x >= b.x && node.x <= b.x + b.w && node.y >= b.y && node.y <= b.y + b.h;
                })[0];
                if (hit && diagFilter.mode === 'all') {
                  SP.assignAssets(state, [node.assetId], hit.id === SP.UNASSIGNED_ROOM.id ? '' : hit.id);
                  msg(t('room_assign_done'));
                }
              }
              save(); render();
            }
          }
          document.addEventListener('pointermove', mv);
          document.addEventListener('pointerup', up);
        });
      }
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-diag-add]'), function (b) {
      b.addEventListener('click', function () {
        pushUndo('add-node');
        var k = b.getAttribute('data-diag-add');
        getDiagram().nodes.push({ id: 'manual-' + Date.now(), label: t('diag_node_' + k), type: k,
          x: 400, y: 260, group: '', note: '', manual: true, health: 'yellow' });
        render();
      });
    });
    var dl = $('diagLayout');
    if (dl) dl.addEventListener('click', function () { pushUndo('auto-layout'); state.diagrams[diagKind] = SP.autoLayout(getDiagram()); render(); });
    var du = $('diagUndoBtn');
    if (du) du.addEventListener('click', function () {
      if (!diagUndo.length) return;
      diagRedo.push(JSON.stringify(getDiagram()));
      state.diagrams[diagKind] = JSON.parse(diagUndo.pop()); render();
    });
    var dr = $('diagRedoBtn');
    if (dr) dr.addEventListener('click', function () {
      if (!diagRedo.length) return;
      diagUndo.push(JSON.stringify(getDiagram()));
      state.diagrams[diagKind] = JSON.parse(diagRedo.pop()); render();
    });
    var dn = $('diagRename');
    if (dn) dn.addEventListener('click', function () {
      var node = getDiagram().nodes.filter(function (n) { return n.id === diagSel; })[0];
      if (!node) return;
      var label = window.prompt(t('diag_rename'), node.label); if (!label) return;
      var group = window.prompt(t('assign_dept'), node.group || '');
      var note = window.prompt(t('diag_rename'), node.note || '');
      pushUndo('rename-node');
      node.label = label; node.group = group || ''; node.note = note || ''; node.manual = true;
      render();
    });
    var dd = $('diagDelete');
    if (dd) dd.addEventListener('click', function () {
      if (!diagSel) return;
      pushUndo('delete-node');
      var d = getDiagram();
      d.nodes = d.nodes.filter(function (n) { return n.id !== diagSel; });
      d.edges = d.edges.filter(function (e) { return e.from !== diagSel && e.to !== diagSel; });
      diagSel = null; render();
    });
    var de = $('diagEdge');
    if (de) de.addEventListener('click', function () { diagEdgeFrom = diagSel; msg(t('diag_add_edge')); });
    var dm = $('diagMerge');
    if (dm) dm.addEventListener('click', function () {
      pushUndo('rescan-merge');
      var r = SP.mergeDiagram(getDiagram(), SP.buildDiagram(state, diagKind));
      state.diagrams[diagKind] = r.diagram;
      msg(t('diag_new') + '：' + r.added.length + ' · ' + t('diag_missing') + '：' + r.missing.length);
      render();
    });
    var dsvg = $('diagSvgBtn');
    if (dsvg) dsvg.addEventListener('click', function () {
      var mask = $('diagMask') && $('diagMask').checked;
      download('shieldposture-' + diagKind + '.svg',
        '<?xml version="1.0" encoding="UTF-8"?>\n' + diagramSvg(mask), 'image/svg+xml');
    });
    var dpng = $('diagPngBtn');
    if (dpng) dpng.addEventListener('click', function () {
      var mask = $('diagMask') && $('diagMask').checked;
      var svgText = diagramSvg(mask);
      var img = new Image();
      img.onload = function () {
        var canvas = document.createElement('canvas');
        canvas.width = img.width || 820; canvas.height = img.height || 600;
        canvas.getContext('2d').drawImage(img, 0, 0);
        canvas.toBlob(function (blob) {
          var a = document.createElement('a');
          a.href = URL.createObjectURL(blob); a.download = 'shieldposture-' + diagKind + '.png'; a.click();
        });
      };
      img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svgText);
    });

    Array.prototype.forEach.call(document.querySelectorAll('[data-room-filter]'), function (b) {
      b.addEventListener('click', function () {
        var v = b.getAttribute('data-room-filter');
        diagFilter = v === 'all' ? { mode: 'all', roomId: '', floor: '', site: '' }
          : { mode: 'room', roomId: v, floor: '', site: '' };
        diagSel = null; render();
      });
    });
    var floorSel = $('floorFilterSel');
    if (floorSel) floorSel.addEventListener('change', function () {
      if (!floorSel.value) diagFilter = { mode: 'all', roomId: '', floor: '', site: '' };
      else { var parts = floorSel.value.split('|');
        diagFilter = { mode: 'floor', roomId: '', site: parts[0], floor: parts[1] }; }
      diagSel = null; render();
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-room-template]'), function (b) {
      b.addEventListener('click', function () {
        var tpl = b.getAttribute('data-room-template');
        var name = window.prompt(t('room_name_prompt'), t('room_tpl_' + tpl));
        if (!name) return;
        var floor = window.prompt(t('room_floor_prompt'), '1樓') || '';
        var site = window.prompt(t('room_site_prompt'), '') || '';
        var owner = window.prompt(t('room_owner_prompt'), '') || '';
        SP.addRoom(state, { name: name, floor: floor, site: site, owner: owner, template: tpl });
        state.diagrams = {}; render();
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-room-rename]'), function (b) {
      b.addEventListener('click', function () {
        var room = SP.roomById(state, b.getAttribute('data-room-rename'));
        if (!room) return;
        var name = window.prompt(t('room_name_prompt'), room.name); if (!name) return;
        var floor = window.prompt(t('room_floor_prompt'), room.floor || '');
        var site = window.prompt(t('room_site_prompt'), room.site || '');
        var owner = window.prompt(t('room_owner_prompt'), room.owner || '');
        SP.renameRoom(state, room.id, { name: name, floor: floor || ' ', site: site || ' ', owner: owner || ' ' });
        var stored = state.rooms.filter(function (r) { return r.id === room.id; })[0];
        if (stored) { stored.floor = (floor || '').trim(); stored.site = (site || '').trim(); stored.owner = (owner || '').trim(); }
        state.diagrams = {}; render();
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-room-delete]'), function (b) {
      b.addEventListener('click', function () {
        if (!window.confirm(t('room_delete_hint'))) return;
        SP.deleteRoom(state, b.getAttribute('data-room-delete'));
        if (diagFilter.roomId === b.getAttribute('data-room-delete')) diagFilter = { mode: 'all', roomId: '', floor: '', site: '' };
        state.diagrams = {}; render();
      });
    });
    var bulkBtn = $('bulkAssignBtn');
    if (bulkBtn) bulkBtn.addEventListener('click', function () {
      var ids = Array.prototype.map.call(document.querySelectorAll('[data-asset-sel]:checked'),
        function (c) { return c.getAttribute('data-asset-sel'); });
      if (!ids.length) { msg(t('room_none_selected')); return; }
      SP.assignAssets(state, ids, $('bulkRoomSel').value);
      state.diagrams = {}; msg(t('room_assign_done')); render();
    });
    var selRoom = $('selRoomSel');
    if (selRoom) selRoom.addEventListener('change', function () {
      var node = getDiagram().nodes.filter(function (n) { return n.id === diagSel; })[0];
      if (node && node.assetId) {
        SP.assignAssets(state, [node.assetId], selRoom.value);
        node.manual = false; state.diagrams = {}; msg(t('room_assign_done')); render();
      }
    });
    var roomCsvBtn = $('roomCsvExport');
    if (roomCsvBtn) roomCsvBtn.addEventListener('click', function () {
      var rows = SP.stripSecrets(SP.roomCsvRows(state));
      download('shieldposture-rooms.csv', rows.map(function (r) {
        return r.map(function (c) { return '"' + String(c).replace(/"/g, '""') + '"'; }).join(',');
      }).join('\n'), 'text/csv');
    });
    var roomImportBtn = $('roomCsvImportBtn');
    if (roomImportBtn) roomImportBtn.addEventListener('click', function () { $('roomFileInput').click(); });
    var roomFile = $('roomFileInput');
    if (roomFile) roomFile.addEventListener('change', function () {
      var file = roomFile.files[0]; if (!file) return;
      file.text().then(function (text) {
        try {
          var n = SP.applyRoomImport(state, SP.parseRoomCSV(text));
          state.diagrams = {}; msg(t('ok_import') + ' ' + n); render();
        } catch (e) { msg(t('err_import')); }
      });
    });
    var diagPdf = $('diagPdfBtn');
    if (diagPdf) diagPdf.addEventListener('click', function () {
      var mask = $('diagMask') && $('diagMask').checked;
      var area = document.getElementById('printArea');
      if (!area) { area = document.createElement('div'); area.id = 'printArea'; document.body.appendChild(area); }
      area.innerHTML = '<h1>' + esc(t('diag_title')) + '</h1>' + diagramSvg(mask);
      document.body.classList.add('printing');
      window.print();
      setTimeout(function () { document.body.classList.remove('printing'); }, 500);
    });
    Array.prototype.forEach.call(document.querySelectorAll('.room-resize'), function (c) {
      c.addEventListener('pointerdown', function (ev) {
        ev.stopPropagation();
        var roomId = c.getAttribute('data-room-resize');
        var svg = $('diagSvg'); if (!svg) return;
        var scaleX = (getDiagram().width || 820) / svg.getBoundingClientRect().width;
        var startX = ev.clientX, startY = ev.clientY;
        var cur = (state.roomBoxSizes[roomId] || { dw: 0, dh: 0 });
        var odw = cur.dw || 0, odh = cur.dh || 0;
        function mv(e) {
          state.roomBoxSizes[roomId] = {
            dw: Math.max(-260, Math.min(0, Math.round(odw + (e.clientX - startX) * scaleX))),
            dh: Math.max(0, Math.round(odh + (e.clientY - startY) * scaleX)) };
        }
        function up() {
          document.removeEventListener('pointermove', mv);
          document.removeEventListener('pointerup', up);
          save(); render();
        }
        document.addEventListener('pointermove', mv);
        document.addEventListener('pointerup', up);
      });
    });
    var demoBtn = $('demoBtn');
    if (demoBtn) demoBtn.addEventListener('click', function () {
      var d = SP.demoData(state.orgType); state.assets = d.assets; state.vulns = d.vulns; state.rooms = d.rooms || []; state.diagrams = {}; state.demo = true;
      recordHistory(); render();
    });
    var importBtn = $('importBtn');
    if (importBtn) importBtn.addEventListener('click', function () { $('fileInput').click(); });
    var addBtn = $('addBtn');
    if (addBtn) addBtn.addEventListener('click', openAssetForm);
    var readBtn = $('readBtn');
    if (readBtn) readBtn.addEventListener('click', readAloud);
    Array.prototype.forEach.call(document.querySelectorAll('[data-del]'), function (b) {
      b.addEventListener('click', function () {
        state.assets = state.assets.filter(function (a) { return a.id !== b.getAttribute('data-del'); });
        render();
      });
    });
    var vf = $('vulnFilter');
    if (vf) vf.addEventListener('change', function () { vulnFilter = vf.value; render(); });
    Array.prototype.forEach.call(document.querySelectorAll('[data-approve]'), function (c) {
      c.addEventListener('change', function () { state.patchApproved[c.getAttribute('data-approve')] = c.checked; save(); });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-cloud]'), function (c) {
      c.addEventListener('change', function () { state.cloudDone[c.getAttribute('data-cloud')] = c.checked; save(); });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-updstep]'), function (c) {
      c.addEventListener('change', function () { state.updateFlowDone[c.getAttribute('data-updstep')] = c.checked; save(); });
    });
    var intelBtn = $('intelUpdateBtn');
    if (intelBtn) intelBtn.addEventListener('click', function () {
      var m = $('intelMsg'); if (m) m.textContent = '…';
      /* Download-only: asset list never leaves this device. Failure keeps old intel. */
      fetch(SP.INTEL_SOURCES.kev.url).then(function (r) { return r.json(); }).then(function (json) {
        var matched = SP.matchIntel(state.assets, SP.parseKEV(json));
        var ids = {}; (state.vulns || []).forEach(function (v) { ids[v.id] = true; });
        matched.forEach(function (v) { if (!ids[v.id]) state.vulns.push(v); });
        state.intelMeta = { source: 'CISA KEV', fetchedAt: new Date().toISOString() };
        save(); render();
      }).catch(function () { if (m) m.textContent = t('intel_failed'); });
    });
    var notify = $('intelNotify');
    if (notify) notify.addEventListener('change', function () {
      if (notify.checked && window.Notification) Notification.requestPermission();
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-export]'), function (b) {
      b.addEventListener('click', function () { doExport(b.getAttribute('data-export')); });
    });
    var fontSel = $('fontSel');
    if (fontSel) fontSel.addEventListener('change', function () { state.settings.font = fontSel.value; render(); });
    Array.prototype.forEach.call(document.querySelectorAll('[data-setting]'), function (c) {
      c.addEventListener('change', function () { state.settings[c.getAttribute('data-setting')] = c.checked; render(); });
    });
    var aiLocal = $('aiLocalBtn');
    if (aiLocal) aiLocal.addEventListener('click', function () {
      var r = SP.localAnalysis(state);
      aiResult = '<ul>' + r.tipKeys.map(function (k) { return '<li>' + esc(t(k)) + '</li>'; }).join('') + '</ul>' +
        '<pre>' + esc(JSON.stringify(r.summary, null, 2)) + '</pre>';
      render();
    });
    var aiAdd = $('aiAddBtn');
    if (aiAdd) aiAdd.addEventListener('click', function () {
      if (state.agents.length >= 5) { msg(t('err_key_limit')); return; }
      state.agents.push({ provider: 'ollama', baseUrl: SP.AI_PROVIDERS[0].baseUrl, model: '', key: '' });
      render();
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-agent]'), function (el) {
      el.addEventListener('change', function () {
        var ag = state.agents[Number(el.getAttribute('data-agent'))];
        var field = el.getAttribute('data-field');
        ag[field] = el.value;
        if (field === 'provider') {
          var p = SP.AI_PROVIDERS.filter(function (x) { return x.id === el.value; })[0];
          if (p) ag.baseUrl = p.baseUrl;
          render();
        }
        if (field === 'key' && el.value) {
          var g = SP.guessProvider(el.value);
          if (g && g !== ag.provider) { ag.provider = g; msg(t('ai_guess')); render(); }
        }
        save();
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-agent-del]'), function (b) {
      b.addEventListener('click', function () { state.agents.splice(Number(b.getAttribute('data-agent-del')), 1); render(); });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-agent-test]'), function (b) {
      b.addEventListener('click', function () { testAgent(Number(b.getAttribute('data-agent-test'))); });
    });
    var aiSend = $('aiSendBtn');
    if (aiSend) aiSend.addEventListener('click', sendAI);
  }

  function testAgent(i) {
    var ag = state.agents[i], el = $('agentMsg' + i);
    el.textContent = '…';
    fetch(ag.baseUrl.replace(/\/$/, '') + '/models', {
      headers: ag.key ? { Authorization: 'Bearer ' + ag.key } : {}
    }).then(function (r) { el.textContent = r.ok ? 'OK (' + r.status + ')' : 'HTTP ' + r.status; })
      .catch(function (e) { el.textContent = String(e.message || e); });
  }

  function sendAI() {
    var ag = state.agents[0];
    if (!ag) return;
    var summary = SP.anonymizedSummary(state);
    msg('…');
    fetch(ag.baseUrl.replace(/\/$/, '') + '/chat/completions', {
      method: 'POST',
      headers: Object.assign({ 'Content-Type': 'application/json' }, ag.key ? { Authorization: 'Bearer ' + ag.key } : {}),
      body: JSON.stringify({ model: ag.model || 'default', messages: [
        { role: 'system', content: 'You are a security advisor. Reply in Traditional Chinese (Hong Kong). Give prioritised, safe patching advice. Never suggest unauthorised access or exploitation.' },
        { role: 'user', content: 'Anonymous summary (counts only): ' + JSON.stringify(summary) }
      ] })
    }).then(function (r) { return r.json(); }).then(function (j) {
      var text = j && j.choices && j.choices[0] && j.choices[0].message ? j.choices[0].message.content : JSON.stringify(j).slice(0, 2000);
      aiResult = '<pre>' + esc(text) + '</pre>'; msg(''); render();
    }).catch(function (e) {
      /* Quota/network failure: fall back to local rules, no paid upgrade prompt. */
      var r = SP.localAnalysis(state);
      aiResult = '<p class="muted">' + esc(String(e.message || e)) + '</p><ul>' +
        r.tipKeys.map(function (k) { return '<li>' + esc(t(k)) + '</li>'; }).join('') + '</ul>';
      msg(''); render();
    });
  }

  function readAloud() {
    if (!('speechSynthesis' in window)) return;
    var score = SP.overallScore(state);
    var top = SP.topActions(state, 3).map(findingTitle).join('。');
    var u = new SpeechSynthesisUtterance(t('score_label') + ' ' + (score === null ? t('score_unknown') : score) + '。' + top);
    u.lang = state.lang === 'en' ? 'en-US' : (state.lang === 'zh-Hans' ? 'zh-CN' : 'yue-Hant-HK');
    speechSynthesis.cancel(); speechSynthesis.speak(u);
  }

  function openAssetForm() {
    $('assetModalTitle').textContent = t('btn_add_asset');
    function ynField(id, label) {
      return '<div class="field"><label>' + esc(t(label)) + '</label><select name="' + id + '">' +
        '<option value="">' + esc(t('opt_unknown')) + '</option><option value="yes">' + esc(t('opt_yes')) +
        '</option><option value="no">' + esc(t('opt_no')) + '</option></select></div>';
    }
    $('assetForm').innerHTML =
      '<div class="field"><label>' + esc(t('add_name')) + '</label><input type="text" name="name" required></div>' +
      '<div class="grid2"><div class="field"><label>' + esc(t('add_type')) + '</label><select name="type">' +
      ['network', 'windows', 'linux', 'macos', 'cloud', 'web'].map(function (k) {
        return '<option value="' + k + '">' + esc(t('type_' + k)) + '</option>'; }).join('') + '</select></div>' +
      '<div class="field"><label>' + esc(t('add_host')) + '</label><input type="text" name="host"></div>' +
      '<div class="field"><label>' + esc(t('add_os')) + '</label><input type="text" name="os"></div>' +
      '<div class="field"><label>' + esc(t('add_version')) + '</label><input type="text" name="version"></div></div>' +
      '<div class="field"><label>' + esc(t('chk_updates')) + '</label><select name="updates">' +
      '<option value="">' + esc(t('opt_unknown')) + '</option><option value="ok">' + esc(t('opt_ok')) +
      '</option><option value="pending">' + esc(t('opt_pending')) + '</option><option value="overdue">' +
      esc(t('opt_overdue')) + '</option></select></div>' +
      '<div class="grid2">' + ynField('firewall', 'chk_firewall') + ynField('antivirus', 'chk_antivirus') +
      ynField('encryption', 'chk_encryption') + ynField('backup', 'chk_backup') + ynField('mfa', 'chk_mfa') +
      ynField('eol', 'chk_eol') + '</div>' +
      '<div class="field"><label>' + esc(t('room_pick')) + '</label><select name="roomId">' + roomOptions('') + '</select></div>' +
      '<div class="field"><label>' + esc(t('chk_ports')) + '</label><input type="text" name="ports" placeholder="22, 443"></div>' +
      '<button class="btn primary" type="submit">' + esc(t('btn_save')) + '</button>' +
      '<button class="btn" type="button" id="assetCancel">' + esc(t('btn_cancel')) + '</button>';
    $('assetModal').hidden = false;
    $('assetCancel').addEventListener('click', function () { $('assetModal').hidden = true; });
  }

  $('assetForm').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var fd = new FormData(ev.target);
    function yn(name) { var v = fd.get(name); return v === 'yes' ? true : (v === 'no' ? false : null); }
    var a = SP.normalizeAsset({
      name: fd.get('name'), type: fd.get('type'), os: fd.get('os'), version: fd.get('version'), host: fd.get('host'), roomId: fd.get('roomId') || '',
      lastSeen: new Date().toISOString().slice(0, 10),
      checks: { updates: fd.get('updates') || null, firewall: yn('firewall'), antivirus: yn('antivirus'),
        encryption: yn('encryption'), backup: yn('backup'), mfa: yn('mfa'), eol: yn('eol') === true,
        openPorts: String(fd.get('ports') || '').split(/[,\s]+/).filter(Boolean) }
    });
    if (a) { state.assets.push(a); if (!a.roomId && a.type !== 'cloud' && a.type !== 'web') msg(t('room_new_prompt')); state.diagrams = {}; state.demo = state.assets.every(function (x) { return x.demo; }); }
    $('assetModal').hidden = true;
    recordHistory(); render();
  });

  $('fileInput').addEventListener('change', function () {
    var file = $('fileInput').files[0];
    if (!file) return;
    file.text().then(function (text) {
      try {
        var r = /\.csv$/i.test(file.name) ? SP.parseCSV(text) : SP.parseCollectorJSON(text);
        if (!r.assets.length && !r.vulns.length) throw new Error('empty');
        (r.rooms || []).forEach(function (room) {
          if (!state.rooms.some(function (x) { return x.id === room.id; })) state.rooms.push(room);
        });
        r.assets.forEach(function (a) {
          var i = state.assets.findIndex(function (x) { return x.id === a.id; });
          if (i >= 0) {
            if (!a.roomId && state.assets[i].roomId) a.roomId = state.assets[i].roomId;
            state.assets[i] = a;
          } else state.assets.push(a);
          if (!a.roomId && a.roomName) {
            var found = state.rooms.filter(function (x) {
              return x.name === a.roomName && (!a.floor || (x.floor || '') === a.floor) && (!a.site || (x.site || '') === a.site);
            })[0];
            if (found) a.roomId = found.id;
            else if (a.roomName) {
              var created = SP.addRoom(state, { name: a.roomName, site: a.site, floor: a.floor, template: 'custom' });
              if (created) a.roomId = created.id;
            }
          }
        });
        state.diagrams = {};
        if (state.assets.some(function (a) { return !SP.assetRoomId(state, a); })) msg(t('room_unassigned_hint'));
        r.vulns.forEach(function (v) {
          var i = state.vulns.findIndex(function (x) { return x.id === v.id; });
          if (i >= 0) state.vulns[i] = v; else state.vulns.push(v);
        });
        state.demo = state.assets.length > 0 && state.assets.every(function (x) { return x.demo; });
        recordHistory(); msg(t('ok_import')); render();
      } catch (e) { msg(t('err_import')); }
      $('fileInput').value = '';
    });
  });

  function download(name, content, type) {
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([content], { type: type }));
    a.download = name; a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 2000);
  }
  function reportLines() {
    var score = SP.overallScore(state);
    var lines = [t('app_name') + ' ' + t('app_sub'), new Date().toISOString(),
      t('score_label') + ': ' + (score === null ? t('score_unknown') : score),
      state.demo ? t('demo_banner') : '', ''];
    SP.allFindings(state).forEach(function (f) {
      var a = assetById(f.assetId);
      lines.push('[' + t('sev_' + f.severity) + '] ' + findingTitle(f) + (a ? ' — ' + a.name : '') +
        ' | ' + SP.fixCommand(f, a) + ' | ' + f.effortMins + ' ' + t('minutes'));
    });
    return lines;
  }
  function downloadReport(kind) {
    var stamp = new Date().toISOString().slice(0, 10);
    var name = 'shieldposture-' + state.reportKind + '-' + stamp;
    if (kind === 'json') {
      download(name + '.json', JSON.stringify(
        SP.reportData(state, state.reportKind, { mask: state.reportMask }), null, 2), 'application/json');
    } else if (kind === 'csv') {
      var rows = SP.vulnCsvRows(state, { mask: state.reportMask });
      download(name + '-vulns.csv', rows.map(function (r) {
        return r.map(function (c) { return '"' + String(c).replace(/"/g, '""') + '"'; }).join(',');
      }).join('\n'), 'text/csv');
    } else if (kind === 'md') {
      var tmp = document.createElement('div'); tmp.innerHTML = reportHtml(state.reportKind);
      download(name + '.md', tmp.textContent.replace(/\n{3,}/g, '\n\n'), 'text/markdown');
    } else {
      download(name + '.html', '<!DOCTYPE html><html lang="' + (state.reportLang || state.lang) +
        '"><meta charset="utf-8"><title>ShieldPosture HK</title>' +
        '<style>body{font-family:sans-serif;max-width:820px;margin:24px auto;line-height:1.65;padding:0 16px}' +
        '.banner{background:#fff4e0;border:1.5px solid #b45309;border-radius:10px;padding:10px 14px;font-weight:700}' +
        '@media print{body{margin:0}}</style><body>' + reportHtml(state.reportKind) + '</body></html>', 'text/html');
    }
  }
  function doExport(kind) {
    var stamp = new Date().toISOString().slice(0, 10);
    if (kind === 'json') download('shieldposture-' + stamp + '.json', JSON.stringify(SP.exportState(state), null, 2), 'application/json');
    else if (kind === 'md') download('shieldposture-' + stamp + '.md', '# ' + reportLines().join('\n\n- '), 'text/markdown');
    else if (kind === 'csv') {
      var rows = [['name', 'type', 'os', 'version', 'host', 'score', 'lastSeen', 'room', 'site', 'floor']];
      state.assets.forEach(function (a) {
        var rm2 = SP.roomById(state, SP.assetRoomId(state, a));
        rows.push([a.name, a.type, a.os, a.version, a.host, Math.round(SP.assetScore(a, state.vulns)), a.lastSeen, rm2 ? rm2.name : '', rm2 ? (rm2.site || '') : '', rm2 ? (rm2.floor || '') : '']);
      });
      download('shieldposture-assets-' + stamp + '.csv',
        rows.map(function (r) { return r.map(function (c) { return '"' + String(c).replace(/"/g, '""') + '"'; }).join(','); }).join('\n'), 'text/csv');
    } else {
      download('shieldposture-' + stamp + '.html',
        '<!DOCTYPE html><html lang="' + state.lang + '"><meta charset="utf-8"><title>' + esc(t('app_name')) +
        '</title><body style="font-family:sans-serif;max-width:800px;margin:24px auto;line-height:1.6"><h1>' +
        esc(t('app_name')) + '</h1>' + reportLines().map(function (l) { return '<p>' + esc(l) + '</p>'; }).join('') + '</body></html>', 'text/html');
    }
  }

  /* chrome events */
  $('modeGeneral').addEventListener('click', function () { state.mode = 'general'; render(); });
  $('modeAdvanced').addEventListener('click', function () { state.mode = 'advanced'; render(); });
  $('langSel').addEventListener('change', function () { state.lang = $('langSel').value; render(); });
  Array.prototype.forEach.call(document.querySelectorAll('.consentChk'), function (c) {
    c.addEventListener('change', function () {
      var all = Array.prototype.every.call(document.querySelectorAll('.consentChk'), function (x) { return x.checked; });
      $('consentBtn').disabled = !all;
    });
  });
  $('consentBtn').addEventListener('click', function () { state.consent = true; recordHistory(); render(); });

  if ('serviceWorker' in navigator && location.protocol.indexOf('http') === 0) {
    navigator.serviceWorker.register('sw.js').catch(function () {});
  }

  render();

  /* in-page autotest for headless checks: ?demo=1&autotest=1 */
  if (params.get('autotest') === '1') {
    var results = [];
    function ok(cond, name) { results.push((cond ? 'PASS ' : 'FAIL ') + name); }
    ok(SP.overallScore(state) !== null, 'demo score');
    ok(document.body.textContent.indexOf(t('demo_banner').slice(0, 6)) >= 0, 'demo banner visible');
    ok(SP.topActions(state, 3).length === 3, 'top3');
    var langs = I18N.LANGS.map(function (l) { return Object.keys(I18N.STR[l]).length; });
    ok(langs[0] === langs[1] && langs[1] === langs[2], 'i18n aligned ' + langs.join('/'));
    ok(SP.scanPlan(state).length === 8, 'scan plan 8 steps');
    ok(SP.summarizeScan(state).total === SP.allFindings(state).length, 'scan summary counts');
    ok(SP.uncoveredList(state, {}).length > 0, 'uncovered list');
    ok(!!document.getElementById('scanBigBtn'), 'big scan button');
    ok(SP.reportData(state, 'simple', {}).demo === true, 'report demo flag');
    ok(SP.reportData(state, 'pro', { mask: true }).assets.every(function (a) { return a.host.indexOf('192.168.1.1') < 0; }), 'report mask');
    ok(SP.vulnCsvRows(state, {}).length > 3, 'vuln csv rows');
    ok(Object.keys(SP.categorizedFindings(state)).length === 8, 'vc categories');
    ok(SP.roleTabs('boss', 'general').length === 7, 'role tabs boss');
    ok(SP.roleTabs('staff', 'general').indexOf('cloud') < 0, 'role tabs staff limited');
    ok(SP.assignmentStatus({ status: 'open', due: '2020-01-01' }, '2026-12-19') === 'overdue', 'assignment overdue');
    ok(!document.querySelector('aside'), 'no ads internal');
    ok(SP.buildDiagram(state, 'network').nodes.length > 3, 'diagram generated');
    ok(SP.buildDiagram(state, 'network').edges.some(function (e) { return e.inferred; }), 'diagram inferred edges');
    ok(SP.roomSummary(state).length >= 5, 'room summary');
    ok(SP.roomSummary(state).some(function (r) { return r.room.id === 'room-cloud'; }), 'cloud virtual room');
    ok(SP.filterDiagram(SP.buildDiagram(state, 'network'), state, { mode: 'room', roomId: 'room-server' }).nodes
      .some(function (n) { return n.external; }), 'single room external stubs');
    ok(SP.filterDiagram(SP.buildDiagram(state, 'arch'), state, { mode: 'floor', floor: '地下', site: '總公司' }).rooms.length === 1, 'floor filter');
    ok(SP.buildDiagram(state, 'network').rooms.length >= 5, 'room boxes generated');
    ok(SP.reportData(state, 'simple', {}).rooms.length >= 5, 'report room overview');
    ok(Object.keys(SP.ORG_TEMPLATES).length === 5, 'org templates 5');
    ok(SP.demoData('school').rooms.some(function (r) { return r.name === '電腦室'; }), 'school demo rooms');
    ok(SP.orgRoleKey('carehome', 'boss') === 'org_role_carehome_boss', 'org role names');
    ok(SP.reportData(state, 'simple', {}).orgType === state.orgType, 'report org type');
    ok(SP.wifiFindings(state).length > 0, 'wifi findings demo');
    ok(SP.aiAdvisor(state).top5.length === 5, 'ai advisor top5');
    ok(document.body.textContent.indexOf(t('intel_title')) >= 0, 'intel centre visible');
    ok(SP.TUTORIAL_TASKS.length === 7, 'tutorial tasks 7');
    ok(SP.tutorialPath('volunteer').length === 2, 'tutorial role path');
    ok(SP.searchFaq('密碼').length >= 1, 'faq search');
    ok(SP.practiceIsolationOk({assets:[{id:'real'}]}, SP.makePracticeState(state)), 'practice isolation');
    ok(SP.securityCentre(state).isSoc === false, 'centre honest not SOC');
    ok(SP.unifiedTodos(state).length > 0, 'unified todos');
    ok(SP.backupScheduleReview({orgType:'school',backupSchedules:[{name:'x',freq:'daily',lastSuccess:'2020-01-01'}]}).overdueCount === 1, 'backup missed alert');
    ok(SP.phishingCheck('即刻俾密碼').level !== 'low', 'phishing check');
    ok(document.body.textContent.indexOf(t('centre_title')) >= 0, 'security centre visible');
    ok(document.documentElement.scrollWidth <= window.innerWidth + 1, 'no horizontal overflow');
    var pre = document.createElement('pre'); pre.id = 'autotest-results';
    pre.textContent = results.join('\n'); document.body.appendChild(pre);
  }
})();
