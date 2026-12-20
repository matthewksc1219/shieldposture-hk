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
  if (params.get('demo') === '1') { loadDemoData(SP.demoData(state.orgType)); state.consent = true; state.wizardDone = true; }
  state.rooms = state.rooms || []; state.wifi = state.wifi || { aps: [] }; state.intelMeta = state.intelMeta || null; state.intelHandled = state.intelHandled || {}; state.cloudSnapshots = state.cloudSnapshots || []; state.updateFlowDone = state.updateFlowDone || {}; state.roomBoxSizes = state.roomBoxSizes || {}; state.orgType = state.orgType || 'company'; state.tutorialDone = state.tutorialDone || {}; state.guardDone = state.guardDone || {}; state.backupSchedules = state.backupSchedules || []; state.accounts = state.accounts || []; state.vendors = state.vendors || []; state.incidents = state.incidents || []; state.todoMeta = state.todoMeta || {}; state.backupInfo = state.backupInfo || {};
  SP.ensureSync(state);
  state.vlans = state.vlans || []; state.vlanRules = state.vlanRules || [];
  state.domains = state.domains || []; state.software = state.software || [];
  state.shadowIt = state.shadowIt || []; state.slaDays = state.slaDays || {}; state.networks = state.networks || []; state.networkSchedules = state.networkSchedules || []; state.vendorAdvisories = state.vendorAdvisories || []; state.vendorSubscriptions = state.vendorSubscriptions || {}; state.vendorMeta = state.vendorMeta || {};
  state.intelSources = state.intelSources || {};
  state.siteSummaries = state.siteSummaries || []; state.exercises = state.exercises || []; state.responsibility = state.responsibility || {}; state.policiesAdopted = state.policiesAdopted || []; state.updatePref = state.updatePref || {};
  state.scheduleSettings = SP.clampScheduleSettings(state.scheduleSettings || SP.defaultScheduleSettings(state.orgType));
  SP.ensureScheduledScan(state); SP.ensurePopup(state); SP.ensureQuick(state); SP.ensureLogs(state); state.scoreWeights = state.scoreWeights || {};
  if (!state.sync.deviceTypeSet) { state.sync.deviceType = SP.deviceKind(navigator.userAgent, window.innerWidth, 'ontouchstart' in window); }
  if (!state.sync.serverUrl && location.protocol.indexOf('http') === 0) state.sync.serverUrl = location.origin;
  var tab = params.get('tab') || 'home', vulnFilter = 'all', aiResult = '';
  var scan = null; /* {steps, idx, paused, cancelled, timer, summary} */

  function load() { try { return JSON.parse(localStorage.getItem(LS)); } catch (e) { return null; } }
  var lastDataHash = null, suppressQueue = false, syncTimer = null;
  function dataHash() {
    try { return JSON.stringify(SP.relayPackage(state)); } catch (e) { return ''; }
  }
  function save() {
    /* v1.4.0: in central mode, real data changes queue for sync (offline-safe). */
    if (!suppressQueue && state.sync && state.sync.mode === 'central') {
      var h = dataHash();
      if (lastDataHash !== null && h !== lastDataHash) { SP.queueChange(state, 'edit'); scheduleSync(); }
      lastDataHash = h;
    }
    var copy = JSON.parse(JSON.stringify(state));
    /* Keys: session-only by default — never persist API keys to localStorage. */
    (copy.agents || []).forEach(function (a) { delete a.key; });
    try { localStorage.setItem(LS, JSON.stringify(copy)); } catch (e) {}
  }
  function scheduleSync() {
    if (syncTimer) clearTimeout(syncTimer);
    syncTimer = setTimeout(function () { pushSync(false); }, 2500);
  }
  window.addEventListener('online', function () { if (state.sync.queue.length) pushSync(false); render(); });
  window.addEventListener('offline', function () { render(); });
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
        loadDemoData(SP.demoData(wizOrg));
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
    renderWizard(); renderBellPopup();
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

  var bellOpen = false, popupShownKey = '', popupSessionSuppressed = false;
  function renderBellPopup() {
    var btn = $('bellBtn'), centre = $('bellCentre'), area = $('popupArea');
    if (!btn || !centre || !area) return;
    SP.ensurePopup(state);
    var decision = SP.popupDecision(state);
    $('bellCount').textContent = decision.bell.length;
    btn.setAttribute('aria-label', t('popup_bell') + ' ' + decision.bell.length);
    btn.onclick = function () { bellOpen = !bellOpen; renderBellPopup(); };
    centre.hidden = !bellOpen;
    if (bellOpen) {
      centre.innerHTML = '<div class="card"><h2>🔔 ' + esc(t('popup_bell')) + '</h2>' +
        (decision.bell.length ? decision.bell.map(function (c) {
          return '<div class="action ' + c.severity + '"><h3>' + esc(t(c.titleKey)) +
            ' (' + c.count + ')</h3><p>' + esc(t(c.reasonKey)) + '</p>' +
            '<button class="btn primary" data-bell-go="' + esc(c.tab) + '" data-bell-key="' + esc(c.key) +
            '" type="button">' + esc(t('popup_handle')) + '</button></div>';
        }).join('') : '<p>' + esc(t('popup_none')) + '</p>') + '</div>';
      Array.prototype.forEach.call(centre.querySelectorAll('[data-bell-go]'), function (b) {
        b.addEventListener('click', function () {
          SP.markPopup(state, b.getAttribute('data-bell-key'), 'handled');
          bellOpen = false; tab = b.getAttribute('data-bell-go'); render();
        });
      });
    }
    if (!state.consent || popupSessionSuppressed || !decision.show.length) { area.innerHTML = ''; popupShownKey = ''; return; }
    var c = decision.show[0];
    if (popupShownKey !== c.key) {
      popupShownKey = c.key;
      SP.markPopup(state, c.key, 'shown'); save();
    }
    area.innerHTML = '<div class="smart-popup" role="alertdialog" aria-labelledby="popupTitle">' +
      '<h2 id="popupTitle">' + esc(t(c.titleKey)) + ' (' + c.count + ')</h2><p>' + esc(t(c.reasonKey)) + '</p>' +
      '<div class="popup-actions"><button class="btn primary big" id="popupHandle" type="button">' +
      esc(t('popup_handle')) + '</button><button class="btn big" id="popupSnoozeBtn" type="button">' +
      esc(t('popup_snooze')) + '</button></div></div>';
    $('popupHandle').addEventListener('click', function () {
      SP.markPopup(state, c.key, 'handled'); popupShownKey = ''; tab = c.tab; render();
    });
    $('popupSnoozeBtn').addEventListener('click', function () {
      SP.markPopup(state, c.key, 'snooze'); popupShownKey = ''; popupSessionSuppressed = true; save(); renderBellPopup();
    });
  }
  function scoreBar(score) {
    var v = score === null ? 0 : Math.max(0, Math.min(100, score));
    return '<span class="scorebar" aria-hidden="true"><span style="width:' + v + '%"></span></span>';
  }
  function scoreCard() {
    var sc = SP.securityScore(state);
    var findings = SP.allFindings(state);
    var kev = state.vulns.filter(function (v) { return v.kev; }).length;
    var weakest = sc.weakest.map(function (c) {
      return '<div class="stat"><b>' + (c.score === null ? '—' : c.score) + '</b>' +
        esc(t('score_cat_' + c.id)) + scoreBar(c.score) + '</div>';
    }).join('');
    var detail = '';
    if (state.mode === 'advanced') {
      detail = '<h3>' + esc(t('score_categories')) + '</h3><div class="stats">' +
        sc.categoryOrder.map(function (id) {
          var c = sc.categories[id];
          return '<div class="stat"><b>' + (c.score === null ? '—' : c.score) + '</b>' +
            esc(t('score_cat_' + id)) + '<br><span class="muted">' + esc(t('score_weight')) +
            ' ' + c.weight + '%</span>' + scoreBar(c.score) + '</div>';
        }).join('') + '</div>';
    }
    return '<div class="card"><h2>' + esc(t('score_title')) + '</h2><div class="scorewrap">' +
      '<div><div class="score ' + sc.grade + '">' + (sc.score === null ? '—' : sc.score) + '</div>' +
      '<div>' + esc(t('score_grade')) + '：<strong>' + esc(t('score_grade_' + sc.grade)) + '</strong></div></div>' +
      '<div><p><strong>' + esc(t(sc.interpretationKey)) + '</strong></p>' +
      '<p>' + esc(t('score_confidence')) + '：' + esc(t('score_confidence_' + sc.confidence.level)) +
      ' (' + sc.confidence.score + ') · ' + esc(t(sc.confidence.noteKey)) + '</p>' +
      '<div class="stats">' +
      '<div class="stat"><b>' + state.assets.length + '</b>' + esc(t('assets_count')) + '</div>' +
      '<div class="stat"><b>' + findings.length + '</b>' + esc(t('findings_count')) + '</div>' +
      '<div class="stat"><b>' + kev + '</b>' + esc(t('kev_count')) + '</div></div></div></div>' +
      '<h3>' + esc(t('score_weakest')) + '</h3><div class="stats">' + weakest + '</div>' + detail +
      '<p class="muted">' + esc(t('score_method_note')) + '</p>' +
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


  /* v2.1.0 freshness dashboard + parallel incremental update */
  function intelDashCard(adv) {
    ensureOps();
    var dash = SP.intelFreshnessDashboard(state);
    var html = '<div class="card"><h2>' + esc(t('intel_dash_title')) + '</h2><p>' +
      esc(t('intel_dash_desc')) + '</p><p class="muted">' + esc(t('intel_parallel_note')) + '</p>' +
      (dash.staleCount ? '<p class="banner">' + esc(t('intel_stale_warn').replace('{n}', dash.staleCount)) + '</p>'
        : '<p><strong>' + esc(t('intel_all_fresh')) + '</strong></p>') +
      '<div class="stats">' + opsStat(dash.totalVulns, t('intel_db_title')) +
      opsStat(dash.staleCount, t('intel_status_stale')) +
      opsStat(dash.index.products, t('intel_products')) +
      opsStat(dash.index.packages + '/' + dash.index.cpeProducts, t('intel_index')) + '</div>' +
      '<p class="muted">' + esc(t('intel_index_note')) + '</p>' +
      '<button class="btn primary" data-intel-update-all type="button">' + esc(t('intel_update_all')) + '</button>' +
      '<div data-intel-msg role="status"></div>' +
      '<details' + (adv ? ' open' : '') + '><summary>' + esc(t('intel_dash_title')) + '</summary>' +
      '<div class="tablewrap"><table><thead><tr><th>' + esc(t('intel_source')) + '</th><th>' +
      esc(t('intel_count')) + '</th><th>' + esc(t('intel_products')) + '</th><th>' +
      esc(t('intel_status')) + '</th><th>' + esc(t('intel_last_ok')) + '</th><th>' +
      esc(t('intel_mode')) + '</th><th>' + esc(t('intel_next_due')) + '</th></tr></thead><tbody>' +
      dash.rows.map(function (x) {
        var routeKey = x.route.indexOf('browser') >= 0 ? 'intel_route_browser' :
          (x.route.indexOf('central') >= 0 ? 'intel_route_central' : 'intel_route_parser');
        return '<tr><td><strong>' + esc(x.name) + '</strong><br>' +
          esc(t(x.verified ? 'intel_verified' : 'intel_unverified')) + '</td><td>' + x.count +
          '</td><td>' + x.products + '</td><td><span class="tag ' +
          (x.status === 'fresh' ? 'low' : (x.status === 'aging' ? 'medium' : 'high')) + '">' +
          esc(t('intel_status_' + x.status)) + '</span>' +
          (x.lastError ? '<br><span class="muted">' + esc(t('intel_last_error')) + ': ' + esc(x.lastError) + '</span>' : '') +
          '</td><td>' + esc(x.lastSuccess ? x.lastSuccess.slice(0, 16).replace('T', ' ') : t('intel_never')) +
          (x.ageDays != null ? '<br><span class="muted">' + esc(t('intel_age_days').replace('{n}', x.ageDays)) + '</span>' : '') +
          '</td><td>' + esc(t(routeKey)) + '<br><span class="muted">' + esc(x.incremental) +
          (x.conditional ? ' · ' + esc(t('intel_conditional')) : '') + '</span></td><td>' +
          esc(x.nextRetryAt ? x.nextRetryAt.slice(0, 16).replace('T', ' ') : '—') + '</td></tr>';
      }).join('') + '</tbody></table></div></details></div>';
    return html;
  }
  function fetchIntelSource(plan) {
    /* Browser cannot set If-None-Match (forbidden header); cache:'no-cache'
       lets the browser revalidate conditionally itself. Central server
       sends explicit ETag/Last-Modified headers. Assets never sent. */
    return fetch(plan.url, { cache: 'no-cache' }).then(function (r) {
      if (r.status === 304) return { status: 304 };
      if (!r.ok) throw new Error('HTTP ' + r.status);
      var etag = r.headers.get('ETag') || '', lm = r.headers.get('Last-Modified') || '';
      return r.text().then(function (text) {
        var vulns = [], count = 0, cursor = null;
        if (plan.id === 'kev') { vulns = SP.parseKEV(JSON.parse(text)); count = vulns.length; }
        else if (plan.id === 'hkcert') { vulns = SP.parseHKCERTRss(text); count = vulns.length; }
        else if (plan.id === 'ghsa') { vulns = SP.parseGHSA(JSON.parse(text)); count = vulns.length; }
        else if (plan.id === 'nvd') {
          var json = JSON.parse(text); vulns = SP.parseNVD(json); count = json.totalResults || vulns.length;
          var next = (json.startIndex || 0) + (json.resultsPerPage || vulns.length);
          cursor = next < (json.totalResults || 0) ?
            { lastModStart: plan.cursor.lastModStart, startIndex: next } : null;
        }
        return { status: 200, vulns: vulns, count: count, etag: etag, lastModified: lm, cursor: cursor };
      });
    });
  }
  function updateAllIntel(msgEl) {
    ensureOps();
    var plans = SP.intelUpdatePlan(state).filter(function (p) {
      return p.verified && p.route.indexOf('browser') >= 0 && p.due;
    });
    var concurrency = plans.length ? plans[0].concurrency : 2;
    var done = 0, okCount = 0;
    function progress() {
      if (msgEl) msgEl.textContent = t('intel_updating') + ' ' + done + '/' + plans.length;
    }
    progress();
    var queue = plans.slice();
    function worker() {
      var plan = queue.shift();
      if (!plan) return Promise.resolve();
      return fetchIntelSource(plan).then(function (res) {
        var r = SP.applyIntelUpdate(state, plan.id, res);
        if (r.status === 200 || r.status === 304) okCount++;
      }).catch(function (e) {
        SP.applyIntelUpdate(state, plan.id, { error: String(e && e.message || e), cursor: plan.cursor });
      }).then(function () { done++; progress(); save(); return worker(); });
    }
    var workers = [];
    for (var i = 0; i < Math.min(concurrency, plans.length); i++) workers.push(worker());
    return Promise.all(workers).then(function () {
      save(); render();
      var m = document.querySelector('[data-intel-msg]');
      if (m) m.textContent = t('intel_update_done') + ' ' + okCount + '/' + plans.length;
      return { ok: okCount, total: plans.length };
    });
  }
  function bindIntelDash() {
    Array.prototype.forEach.call(document.querySelectorAll('[data-intel-update-all]'), function (b) {
      b.addEventListener('click', function () {
        b.disabled = true;
        updateAllIntel(document.querySelector('[data-intel-msg]'));
      });
    });
  }

  function intelCard() {
    var fresh = SP.intelFreshness(state.intelMeta);
    var related = (state.vulns || []).filter(function (v) { return v.kev && !state.intelHandled[v.id]; }).length;
    var html = '<div class="card"><h2>' + esc(t('intel_title')) + '</h2><p class="muted">' + esc(t('intel_desc')) + '</p>' +
      '<p><strong>' + esc(related ? t('intel_related').replace('{n}', related) : t('intel_none_related')) + '</strong></p>' +
      '<p>' + esc(t('intel_last')) + ': ' + esc(fresh.fetchedAt || '—') +
      (fresh.stale ? ' <span class="tag high">' + esc(t('intel_stale')) + '</span>' : '') + '</p>' +
      '<button class="btn primary" data-intel-update-all type="button">' + esc(t('intel_update_all')) + '</button>' +
      '<div data-intel-msg role="status"></div>' +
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

  /* ---------- v1.6.0 multi-network + vendor advisory centre ---------- */
  var vendorMsg = '', multiMsg = '';
  function ensureMulti() {
    state.networks = state.networks || [];
    state.networkSchedules = state.networkSchedules || [];
    state.vendorAdvisories = state.vendorAdvisories || [];
    state.vendorSubscriptions = state.vendorSubscriptions || {};
    state.vendorMeta = state.vendorMeta || {};
    return state;
  }
  function loadDemoData(d) {
    state.assets = d.assets; state.vulns = d.vulns; state.rooms = d.rooms || [];
    state.wifi = d.wifi; state.intelMeta = d.intelMeta; state.cloudSnapshots = d.cloudSnapshots;
    state.vlans = d.vlans || []; state.vlanRules = d.vlanRules || [];
    state.domains = d.domains || []; state.software = d.software || []; state.shadowIt = d.shadowIt || [];
    state.networks = d.networks || []; state.networkSchedules = d.networkSchedules || [];
    state.vendorAdvisories = d.vendorAdvisories || [];
    state.vendorSubscriptions = d.vendorSubscriptions || {};
    state.diagrams = {}; state.demo = true;
  }
  function healthLight(health) { return health === 'red' ? '🔴' : health === 'yellow' ? '🟡' : '🟢'; }
  function multiNetworkCard(detailed) {
    ensureMulti();
    var review = SP.networkReview(state);
    var vendor = SP.vendorAdvisoryReview(state);
    var html = '<div class="card"><h2>' + esc(t('multi_title')) + '</h2><p>' + esc(t('multi_desc')) + '</p>' +
      '<p class="banner">' + esc(t('multi_no_password')) + '</p>' +
      (multiMsg ? '<p class="msg" role="status">' + esc(multiMsg) + '</p>' : '') +
      '<div class="stats"><div class="stat"><b>' + (review.aggregateScore === null ? '—' : review.aggregateScore) + '</b>' +
      esc(t('multi_aggregate')) + '</div><div class="stat"><b>' + review.total + '</b>' + esc(t('multi_title')) +
      '</div><div class="stat"><b>' + review.uncovered.length + '</b>' + esc(t('multi_uncovered')) +
      '</div><div class="stat"><b>' + vendor.importantRelevant.length + '</b>' + esc(t('vendor_important')) + '</div></div>';
    if (review.weakest) {
      html += '<p class="banner danger"><strong>' + esc(t('multi_weakest')) + '：' +
        healthLight(review.weakest.health) + ' ' + esc(review.weakest.name) + ' · ' + review.weakest.score +
        ' · ' + esc(t('multi_coverage')) + ' ' + review.weakest.coveragePct + '%</strong></p>';
    }
    html += '<div class="roomgrid">' + review.rows.map(function (r) {
      var where = [r.site, r.floor, r.roomName].filter(Boolean).join(' · ');
      return '<button class="btn roomcard' + (diagFilter.mode === 'network' && diagFilter.networkId === r.id ? ' primary' : '') +
        '" data-network-filter="' + esc(r.id) + '" type="button"><strong>' + healthLight(r.health) + ' ' + esc(r.name) +
        '</strong><br>' + esc(t('multi_type_' + r.type)) + ' · ' + esc(t('multi_purpose_' + r.purpose)) +
        '<br>' + esc(t('room_score')) + ' ' + r.score + ' · ' + esc(t('multi_coverage')) + ' ' + r.coveragePct + '%' +
        '<br>' + r.assetCount + ' ' + esc(t('room_devices')) + ' · ' + r.apCount + ' AP' +
        (r.ssid ? '<br>SSID: ' + esc(r.ssid) : '') +
        (r.vlanId ? '<br>VLAN ' + esc(r.vlanId) + ' ' + esc(r.subnet || '') : '') +
        (where ? '<br>' + esc(where) : '') +
        '<br>' + esc(t('multi_isolation')) + '：' + esc(t('multi_isolation_' + r.isolation)) +
        '<br>' + esc(t('multi_collector')) + '：' + esc(t(r.collector ? 'multi_collector_yes' : 'multi_collector_no')) +
        (r.owner ? '<br>' + esc(t('multi_owner')) + '：' + esc(r.owner) : '') +
        (r.provider ? '<br>' + esc(t('multi_provider')) + '：' + esc(r.provider) : '') +
        '</button>';
    }).join('') + '</div>';
    if (review.uncovered.length) {
      html += '<h3>' + esc(t('multi_uncovered')) + '</h3><ul>' + review.uncovered.map(function (r) {
        return '<li>🔴 <strong>' + esc(r.name) + '</strong> — ' + esc(t('multi_how_join')) + '</li>';
      }).join('') + '</ul>';
    }
    if (review.unassignedAssets.length) {
      html += '<p class="banner">' + esc(t('multi_unassigned')) + '：' +
        esc(review.unassignedAssets.map(function (a) { return a.name; }).join('、')) + '</p>';
    }
    html += '<h3>' + esc(t('multi_ssid_map')) + '</h3>' +
      (review.ssidMapping.length ? '<div class="tablewrap"><table><thead><tr><th>SSID</th><th>' +
        esc(t('multi_name')) + '</th><th>VLAN</th><th>' + esc(t('multi_subnet')) + '</th><th>AP</th><th>' +
        esc(t('multi_isolation')) + '</th></tr></thead><tbody>' + review.ssidMapping.map(function (r) {
          return '<tr><td><strong>' + esc(r.ssid) + '</strong>' + (r.mesh ? '<br><span class="tag">' + esc(t('multi_mesh')) + '</span>' : '') +
            '</td><td>' + esc(r.networkName || '—') + '</td><td>' + esc(r.vlanId || '—') + '</td><td>' +
            esc(r.subnet || '—') + '</td><td>' + r.apCount + '</td><td>' + esc(t('multi_isolation_' + r.isolation)) +
            (r.warning ? '<br><span class="tag high">' + esc(t('multi_warning_isolation')) + '</span>' : '') +
            '</td></tr>';
        }).join('') + '</tbody></table></div>' : '<p>—</p>');
    if (detailed) {
      html += '<div class="grid2"><div class="field"><label>' + esc(t('multi_filter')) + '</label>' +
        '<select id="networkFilterSel"><option value="">' + esc(t('multi_filter_all')) + '</option>' +
        review.rows.map(function (r) {
          return '<option value="' + esc(r.id) + '"' +
            (diagFilter.mode === 'network' && diagFilter.networkId === r.id ? ' selected' : '') + '>' +
            esc(r.name) + ' · ' + r.score + '</option>';
        }).join('') + '</select></div>' +
        '<div class="field"><label>' + esc(t('multi_ssid_filter')) + '</label>' +
        '<select id="ssidFilterSel"><option value="">' + esc(t('multi_ssid_all')) + '</option>' +
        review.ssidMapping.map(function (r) {
          return '<option value="' + esc(r.ssid) + '"' +
            (diagFilter.mode === 'ssid' && diagFilter.ssid === r.ssid ? ' selected' : '') + '>' +
            esc(r.ssid) + ' · ' + r.apCount + ' AP</option>';
        }).join('') + '</select></div></div>';
      if (state.mode === 'advanced') {
        html += '<h3>' + esc(t('multi_add')) + '</h3><form id="networkForm"><div class="grid2">' +
          '<div class="field"><label>' + esc(t('multi_name')) + '</label><input name="name" required></div>' +
          '<div class="field"><label>' + esc(t('multi_type')) + '</label><select name="type">' +
          SP.NETWORK_TYPES.map(function (x) { return '<option value="' + x + '">' + esc(t('multi_type_' + x)) + '</option>'; }).join('') + '</select></div>' +
          '<div class="field"><label>' + esc(t('multi_site')) + '</label><input name="site"></div>' +
          '<div class="field"><label>' + esc(t('multi_floor')) + '</label><input name="floor"></div>' +
          '<div class="field"><label>' + esc(t('multi_room')) + '</label><input name="roomName"></div>' +
          '<div class="field"><label>VLAN</label><input name="vlanId" inputmode="numeric"></div>' +
          '<div class="field"><label>' + esc(t('multi_subnet')) + '</label><input name="subnet" placeholder="10.10.20.0/24"></div>' +
          '<div class="field"><label>SSID</label><input name="ssid"></div>' +
          '<div class="field"><label>' + esc(t('multi_purpose')) + '</label><select name="purpose">' +
          SP.NETWORK_PURPOSES.map(function (x) { return '<option value="' + x + '">' + esc(t('multi_purpose_' + x)) + '</option>'; }).join('') + '</select></div>' +
          '<div class="field"><label>' + esc(t('multi_owner')) + '</label><input name="owner"></div>' +
          '<div class="field"><label>' + esc(t('multi_isolation')) + '</label><select name="isolation">' +
          SP.NETWORK_ISOLATION.map(function (x) { return '<option value="' + x + '">' + esc(t('multi_isolation_' + x)) + '</option>'; }).join('') + '</select></div>' +
          '<div class="field"><label>' + esc(t('multi_provider')) + '</label><input name="provider"></div></div>' +
          '<label class="check"><input type="checkbox" name="reachesInternal"> <span>' + esc(t('multi_reaches_internal')) + '</span></label>' +
          '<label class="check"><input type="checkbox" name="collector"> <span>' + esc(t('multi_collector_yes')) + '</span></label>' +
          '<button class="btn primary" type="submit">' + esc(t('multi_save')) + '</button></form>' +
          '<div>' + review.rows.map(function (r) {
            return '<p><strong>' + esc(r.name) + '</strong> <button class="btn" data-network-delete="' + esc(r.id) +
              '" type="button">' + esc(t('multi_delete')) + '</button></p>';
          }).join('') + '</div>' +
          '<button class="btn" id="networkCsvExport" type="button">' + esc(t('multi_export_csv')) + '</button>' +
          '<button class="btn" id="networkCsvImportBtn" type="button">' + esc(t('multi_import_csv')) + '</button>' +
          '<input type="file" id="networkFileInput" accept=".csv,text/csv" hidden>';
      }
    }
    return html + '</div>';
  }
  function networkScheduleCard() {
    ensureMulti();
    var rows = SP.networkScheduleReview(state);
    return '<div class="card"><h2>' + esc(t('multi_schedule_title')) + '</h2><p>' + esc(t('multi_schedule_desc')) + '</p>' +
      '<div class="tablewrap"><table><thead><tr><th>' + esc(t('multi_name')) + '</th><th>' +
      esc(t('sched_title')) + '</th><th>' + esc(t('multi_schedule_next')) + '</th><th>' +
      esc(t('multi_schedule_last')) + '</th><th>' + esc(t('multi_collector')) + '</th><th></th></tr></thead><tbody>' +
      rows.map(function (r) {
        return '<tr><td><strong>' + esc(r.networkName) + '</strong>' +
          (r.missed ? '<br><span class="tag critical">🔴 ' + esc(t('sched_status_missed')) + '</span>' : '') +
          '</td><td>' + esc(t('sched_freq_' + r.freq)) + ' ' + esc(r.time) + '</td><td>' +
          esc(r.nextRun ? new Date(r.nextRun).toLocaleString() : '—') + '</td><td>' +
          esc(r.lastSuccess ? new Date(r.lastSuccess).toLocaleString() : '—') + '</td><td>' +
          esc(t(r.collector ? 'multi_collector_yes' : 'multi_collector_no')) +
          (r.uncovered ? '<br>' + esc(t('multi_how_join')) : '') +
          '</td><td><button class="btn primary" data-network-run="' + esc(r.networkId) + '" type="button">' +
          esc(t('multi_schedule_run')) + '</button></td></tr>';
      }).join('') + '</tbody></table></div></div>';
  }
  function vendorCard() {
    ensureMulti();
    var review = SP.vendorAdvisoryReview(state);
    var plan = SP.vendorFetchPlan(state);
    var html = '<div class="card"><h2>' + esc(t('vendor_title')) + '</h2><p>' + esc(t('vendor_desc')) + '</p>' +
      '<p class="banner">' + esc(t('vendor_no_upload')) + ' · ' + esc(t('vendor_fetch_plan')) + '：' +
      esc(t('vendor_next')) + ' ' + esc(plan.nextRun ? new Date(plan.nextRun).toLocaleString() : '—') +
      ' · ' + plan.sourceIntervalSec + 's</p>' +
      (vendorMsg ? '<p class="msg" role="status">' + esc(vendorMsg) + '</p>' : '') +
      '<h3>' + esc(t('vendor_recommended')) + '</h3><div class="roomgrid">' +
      review.recommendations.map(function (r) {
        var v = r.vendor;
        return '<div class="action"><h3>' + esc(v.name) + '</h3><p>' + esc(t(r.reasonKey)) +
          (r.matchedTerms.length ? '：' + esc(r.matchedTerms.join(', ')) : '') + '</p>' +
          '<p><span class="tag ' + (v.connected ? 'low' : 'high') + '">' + esc(t('vendor_status_' + v.status)) + '</span></p>' +
          '<p>' + esc(t('vendor_route')) + '：' + esc(t('vendor_route_' + v.route)) + '<br>' +
          esc(t('vendor_licence')) + '：' + esc(v.licence) + '</p>' +
          '<p><a href="' + esc(v.officialUrl) + '" target="_blank" rel="noopener noreferrer">' + esc(t('vendor_official')) + '</a>' +
          (v.feedUrl ? ' · <a href="' + esc(v.feedUrl) + '" target="_blank" rel="noopener noreferrer">' + esc(t('vendor_feed')) + '</a>' : '') +
          ' · <a href="' + esc(v.subscriptionUrl) + '" target="_blank" rel="noopener noreferrer">' + esc(t('vendor_subscribe')) + '</a></p>' +
          '<label class="check"><input type="checkbox" data-vendor-subscribe="' + esc(v.id) + '"' +
          (r.subscribed ? ' checked' : '') + '> <span>' + esc(t('vendor_subscribed')) + '</span></label></div>';
      }).join('') + '</div>' +
      '<h3>' + esc(t('vendor_relevant')) + '（' + review.relevantCount + '）</h3>';
    if (!review.relevant.length) html += '<p>' + esc(t('vendor_none')) + '</p>';
    html += review.relevant.map(function (x) {
      var a = x.advisory;
      return '<div class="action ' + a.severity + '"><h3>' + esc(a.title) +
        (a.demo ? ' <span class="tag demo">' + esc(t('demo_tag')) + '</span>' : '') +
        ' <span class="tag ' + a.severity + '">' + esc(t('sev_' + a.severity)) + '</span></h3>' +
        '<p>' + esc(t('vendor_source_date')) + '：' + esc(a.source) + ' · ' + esc(a.date || '—') +
        (a.fixedVersion ? '<br>' + esc(t('vendor_fixed_version')) + '：' + esc(a.fixedVersion) : '') +
        (a.url ? '<br><a href="' + esc(a.url) + '" target="_blank" rel="noopener noreferrer">' + esc(t('vendor_official_link')) + '</a>' : '') + '</p><ul>' +
        x.matches.map(function (m) {
          return '<li><strong>' + esc(m.assetName) + '</strong> — ' +
            esc(t(m.status === 'affected' ? 'vendor_affected' : m.status === 'confirm' ? 'vendor_confirm_model' : 'vendor_fixed_or_newer')) +
            ' · ' + esc(t('vendor_current_version')) + ' ' + esc(m.currentVersion || '—') +
            ' · ' + esc(m.confidence) + '</li>';
        }).join('') + '</ul></div>';
    }).join('');
    html += '<h3>' + esc(t('vendor_import_title')) + '</h3><p class="muted">' + esc(t('vendor_import_desc')) + '</p>' +
      '<div class="field"><label>' + esc(t('vendor_title')) + '</label><select id="vendorImportSelect">' +
      SP.VENDOR_REGISTRY.map(function (v) { return '<option value="' + v.id + '">' + esc(v.name) + '</option>'; }).join('') +
      '</select></div><div class="field"><label>' + esc(t('vendor_import_title')) + '</label>' +
      '<textarea id="vendorImportText" rows="5"></textarea></div>' +
      '<button class="btn primary" id="vendorImportBtn" type="button">' + esc(t('vendor_import_btn')) + '</button>' +
      '<button class="btn" id="vendorImportFileBtn" type="button">' + esc(t('vendor_import_file')) + '</button>' +
      '<input type="file" id="vendorFileInput" accept=".xml,.rss,.atom,.json,.csv,.txt" hidden>' +
      '<details><summary>' + esc(t('vendor_all_registry')) + '</summary><div class="tablewrap"><table><thead><tr><th>' +
      esc(t('vendor_title')) + '</th><th>' + esc(t('vendor_route')) + '</th><th>' + esc(t('vendor_official')) +
      '</th><th>' + esc(t('vendor_licence')) + '</th></tr></thead><tbody>' +
      SP.VENDOR_REGISTRY.map(function (v) {
        return '<tr><td><strong>' + esc(v.name) + '</strong><br><span class="tag ' + (v.connected ? 'low' : 'high') + '">' +
          esc(t('vendor_status_' + v.status)) + '</span></td><td>' + esc(v.feedType || v.subscriptionType) +
          '<br>' + esc(t('vendor_route_' + v.route)) + '</td><td><a href="' + esc(v.officialUrl) +
          '" target="_blank" rel="noopener noreferrer">' + esc(t('vendor_official')) + '</a>' +
          (v.feedUrl ? '<br><a href="' + esc(v.feedUrl) + '" target="_blank" rel="noopener noreferrer">' + esc(t('vendor_feed')) + '</a>' : '') +
          '<br><a href="' + esc(v.subscriptionUrl) + '" target="_blank" rel="noopener noreferrer">' + esc(t('vendor_subscribe')) + '</a></td><td>' +
          esc(v.licence) + '<br>' + esc(v.verifiedAt) + '</td></tr>';
      }).join('') + '</tbody></table></div></details></div>';
    return html;
  }
  function bindMultiVendor() {
    ensureMulti();
    Array.prototype.forEach.call(document.querySelectorAll('[data-network-filter]'), function (b) {
      b.addEventListener('click', function () {
        diagFilter = { mode: 'network', networkId: b.getAttribute('data-network-filter') };
        if (tab !== 'network') tab = 'network';
        render();
      });
    });
    var nf = $('networkFilterSel');
    if (nf) nf.addEventListener('change', function () {
      diagFilter = nf.value ? { mode: 'network', networkId: nf.value } : { mode: 'all' }; render();
    });
    var sf = $('ssidFilterSel');
    if (sf) sf.addEventListener('change', function () {
      diagFilter = sf.value ? { mode: 'ssid', ssid: sf.value } : { mode: 'all' }; render();
    });
    var form = $('networkForm');
    if (form) form.addEventListener('submit', function (ev) {
      ev.preventDefault(); var fd = new FormData(form);
      SP.addNetwork(state, { name: fd.get('name'), type: fd.get('type'), site: fd.get('site'),
        floor: fd.get('floor'), roomName: fd.get('roomName'), vlanId: fd.get('vlanId'),
        subnet: fd.get('subnet'), ssid: fd.get('ssid'), purpose: fd.get('purpose'),
        owner: fd.get('owner'), isolation: fd.get('isolation'), provider: fd.get('provider'),
        reachesInternal: !!fd.get('reachesInternal'), collector: !!fd.get('collector') });
      state.diagrams = {}; multiMsg = t('ops_msg_ok'); render();
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-network-delete]'), function (b) {
      b.addEventListener('click', function () {
        SP.deleteNetwork(state, b.getAttribute('data-network-delete'));
        state.diagrams = {}; render();
      });
    });
    var exp = $('networkCsvExport');
    if (exp) exp.addEventListener('click', function () {
      var rows = SP.stripSecrets(SP.networkCsvRows(state));
      download('shieldposture-networks.csv', rows.map(function (r) {
        return r.map(function (c) { return '"' + String(c).replace(/"/g, '""') + '"'; }).join(',');
      }).join('\n'), 'text/csv');
    });
    var impBtn = $('networkCsvImportBtn'), impFile = $('networkFileInput');
    if (impBtn && impFile) impBtn.addEventListener('click', function () { impFile.click(); });
    if (impFile) impFile.addEventListener('change', function () {
      var file = impFile.files[0]; if (!file) return;
      file.text().then(function (text) {
        var result = SP.applyNetworkImport(state, SP.parseNetworkCSV(text));
        state.diagrams = {}; multiMsg = t('multi_import_done') + ': +' + result.added + ' / ' + result.updated;
        render();
      }).catch(function () { multiMsg = t('err_import'); render(); });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-network-run]'), function (b) {
      b.addEventListener('click', function () {
        var result = SP.runNetworkScheduledScan(state, b.getAttribute('data-network-run'));
        opsMsg = t('sched_status_ok') + ' · ' + result.network.name + ' · ' + result.network.score;
        render();
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-vendor-subscribe]'), function (c) {
      c.addEventListener('change', function () {
        state.vendorSubscriptions[c.getAttribute('data-vendor-subscribe')] = c.checked; save();
      });
    });
    function importVendor(text, filename) {
      var vendorId = $('vendorImportSelect') ? $('vendorImportSelect').value : '';
      var incoming = SP.parseVendorAdvisoryImport(text, vendorId, filename);
      state.vendorAdvisories = SP.mergeVendorAdvisories(state.vendorAdvisories, incoming);
      state.vendorMeta.lastChecked = new Date().toISOString();
      vendorMsg = t('vendor_import_done') + ': ' + incoming.length;
      render();
    }
    var vib = $('vendorImportBtn');
    if (vib) vib.addEventListener('click', function () {
      try { importVendor($('vendorImportText').value, 'manual.txt'); }
      catch (e) { vendorMsg = t('err_import'); render(); }
    });
    var vfb = $('vendorImportFileBtn'), vfile = $('vendorFileInput');
    if (vfb && vfile) vfb.addEventListener('click', function () { vfile.click(); });
    if (vfile) vfile.addEventListener('change', function () {
      var file = vfile.files[0]; if (!file) return;
      file.text().then(function (text) { importVendor(text, file.name); })
        .catch(function () { vendorMsg = t('err_import'); render(); });
    });
  }

  /* ---------- v2.0.0 quick scan + log centre ---------- */
  var quick = null; /* {observations, items, idx, paused, cancelled, finished, result, timer, startedAt, estimateSeconds} */
  var quickMask = false, logQuery = '', logCategory = 'all', logResult = 'all', logMsg = '';
  function fmtSeen(v) {
    if (!v) return t('quick_never_seen');
    var ms = Date.now() - Date.parse(v);
    if (isNaN(ms)) return String(v);
    var hours = Math.round(ms / 3600e3);
    var rel = hours < 48 ? t('quick_hours_ago').replace('{n}', Math.max(0, hours))
      : t('quick_days_ago').replace('{n}', Math.round(hours / 24));
    return String(v).replace('T', ' ').slice(0, 16) + ' (' + rel + ')';
  }
  function fpHtml(fp) {
    if (!fp) return '';
    var light = fp.band === 'high' ? '🟢' : (fp.band === 'medium' ? '🟡' : '🔴');
    return light + ' ' + esc(t('fp_kind_' + fp.kind)) + ' · ' + esc(t('fp_confidence')) +
      ' ' + fp.confidence + '% (' + esc(t('fp_band_' + fp.band)) + ')' +
      (state.mode === 'advanced' && fp.reasons && fp.reasons.length
        ? '<br><span class="muted">' + fp.reasons.map(function (r) { return esc(t(r)); }).join('；') + '</span>' : '');
  }
  function presenceHtml(online, lastSeenAt) {
    var tag = online === true ? '🟢 ' + t('quick_online')
      : (online === false ? '🔴 ' + t('quick_offline_tag') : '🟡 ' + t('quick_unknown_presence'));
    return esc(tag) + ' · ' + esc(t('quick_last_seen')) + '：' + esc(fmtSeen(lastSeenAt));
  }
  function quickItemHtml(item) {
    var sev = item.findings.length ? item.findings[0].severity : 'low';
    return '<article class="quick-item action ' + sev + '"><h3>' +
      (item.isNew ? '🆕 ' : '') + esc(item.assetName) +
      (item.observation.demo ? ' <span class="tag demo">' + esc(t('demo_tag')) + '</span>' : '') +
      (item.isNew ? ' <span class="tag high">' + esc(t('quick_new')) + '</span>' : '') +
      (item.skippedDeepCheck ? ' <span class="tag">' + esc(t('quick_unchanged')) + '</span>' : '') + '</h3>' +
      '<p>' + fpHtml(item.fingerprint) + '<br>' + presenceHtml(item.online, item.lastSeenAt) +
      (item.os ? '<br>' + esc(item.os) + ' ' + esc(item.version) : '') +
      (item.endpoint && item.endpoint.product ? '<br>Endpoint：' + esc(item.endpoint.product) : '') +
      (item.lastPatchDate ? '<br>' + esc(t('patch_last')) + '：' + esc(item.lastPatchDate) : '') +
      (state.mode === 'advanced' && item.observation.ip ? '<br><span class="muted">' +
        esc(item.observation.ip) + (item.observation.mac ? ' · ' + esc(item.observation.mac) : '') +
        ' · ' + esc((item.observation.openPorts || []).join(', ')) + '</span>' : '') + '</p>' +
      (item.findings.length ? '<p>' + item.findings.map(function (f) {
        return '<span class="tag ' + f.severity + '">' + esc(findingTitle(f)) + '</span>';
      }).join(' ') + '</p>' : '') +
      (item.isNew ? '<button class="btn" data-quick-ack="' + esc(item.key) + '" type="button">' +
        esc(t('quick_new_ack')) + '</button>' : '') + '</article>';
  }
  function quickResultNow() {
    if (quick && quick.result) return quick.result;
    if (quick && quick.items.length) {
      return SP.runQuickScan(state, quick.items.map(function (i) { return i.observation; }),
        { now: quick.startedAt, partial: !quick.finished, cancelled: quick.cancelled });
    }
    return null;
  }
  function quickCard() {
    SP.ensureQuick(state); SP.ensureLogs(state);
    var plan = SP.quickScanPlan(state);
    var presence = SP.devicePresence(state);
    var fresh = state.newDevices.filter(function (d) { return !d.acknowledged; });
    var html = '<div class="card scan-hero quick-hero"><h2>' + esc(t('quick_title')) +
      ' <span class="tag medium">' + esc(t('quick_focus_only')) + '</span></h2>' +
      '<button class="btn primary scan-big" id="quickBigBtn" type="button">' +
      esc(t('quick_btn')) + '</button><p>' + esc(t('quick_desc')) + '</p>' +
      '<p class="muted">' + esc(t('quick_honest')) + '</p>' +
      '<p>' + esc(t('quick_eta').replace('{n}', plan.estimateSeconds)) + ' · ' +
      esc(t('quick_incremental')) + '<br><span class="muted">' +
      esc(state.quickCache.updatedAt
        ? t('quick_cache_note').replace('{t}', fmtSeen(state.quickCache.updatedAt))
        : t('quick_no_cache')) + '</span></p>' +
      '<div class="stats"><div class="stat"><b>' + presence.online + '</b>' + esc(t('quick_online')) + '</div>' +
      '<div class="stat"><b>' + presence.offline + '</b>' + esc(t('quick_offline')) + '</div>' +
      '<div class="stat"><b>' + fresh.length + '</b>' + esc(t('quick_new')) + '</div></div>';
    if (fresh.length) {
      html += '<p class="banner danger"><strong>' + esc(t('quick_new_alert')) + '（' + fresh.length + '）</strong></p><ul>' +
        fresh.map(function (d) {
          return '<li>🆕 <strong>' + esc(d.name) + '</strong> · ' + fpHtml(d.fingerprint) +
            '<br>' + presenceHtml(true, d.lastSeenAt) +
            ' <button class="btn" data-quick-ack="' + esc(d.key) + '" type="button">' +
            esc(t('quick_new_ack')) + '</button></li>';
        }).join('') + '</ul>';
    }
    if (presence.offline) {
      html += '<h3>' + esc(t('quick_offline')) + '</h3><ul>' +
        presence.rows.filter(function (r) { return r.online === false; }).slice(0, 10).map(function (r) {
          return '<li>🔴 <strong>' + esc(r.name) + '</strong> · ' + esc(t('quick_last_seen')) +
            '：' + esc(fmtSeen(r.lastSeenAt)) + '</li>';
        }).join('') + '</ul>';
    }
    if (state.mode === 'advanced') {
      var s = state.quickSettings;
      html += '<details class="ux-more"><summary>' + esc(t('quick_settings')) + '</summary>' +
        '<div class="field"><label>' + esc(t('quick_subnets')) + '</label>' +
        '<textarea id="quickSubnets" rows="3" placeholder="192.168.1.0/24">' +
        esc(s.authorizedSubnets.join('\n')) + '</textarea><p class="muted">' +
        esc(t('quick_subnets_hint')) + '</p></div>' +
        '<div class="grid2"><div class="field"><label>' + esc(t('quick_concurrency')) +
        '</label><input type="number" id="quickConcurrency" min="1" max="32" value="' + s.concurrency + '"></div>' +
        '<div class="field"><label>' + esc(t('quick_rate')) +
        '</label><input type="number" id="quickRate" min="1" max="50" value="' + s.probesPerSec + '"></div>' +
        '<div class="field"><label>' + esc(t('quick_timeout')) +
        '</label><input type="number" id="quickTimeout" min="200" max="2000" step="100" value="' + s.timeoutMs + '"></div>' +
        '<div class="field"><label>' + esc(t('quick_offline_after')) +
        '</label><input type="number" id="quickOfflineAfter" min="1" max="720" value="' + s.offlineAfterHours + '"></div></div>' +
        '<label class="check"><input type="checkbox" id="quickIncremental"' +
        (s.incremental ? ' checked' : '') + '> <span>' + esc(t('quick_incremental')) + '</span></label>' +
        '<button class="btn primary" id="quickSaveSettings" type="button">' + esc(t('btn_save')) + '</button>' +
        (plan.targets.rejected.length ? '<p class="banner danger">' + esc(t('quick_rejected')) + '<br>' +
          plan.targets.rejected.map(function (r) {
            return esc(r.subnet) + ' — ' + esc(t('quick_reject_' + r.reason));
          }).join('<br>') + '</p>' : '') +
        '<h3>' + esc(t('quick_collector_cmd')) + '</h3>' +
        '<code>python3 collect_linux.py --quick --subnets 192.168.1.0/24 --rate 10 --concurrency 8</code>' +
        '<code>powershell -ExecutionPolicy Bypass -File .\\Collect-Windows.ps1 -Quick -Subnets 192.168.1.0/24 -Rate 10 -Concurrency 8</code>' +
        '<code>sh collect_macos.sh --quick --subnets 192.168.1.0/24 --rate 10 --concurrency 8</code></details>';
    }
    if (quick) {
      var total = quick.observations.length;
      var done = quick.items.length;
      var eta = quick.finished ? 0 : Math.max(1, Math.ceil((total - done) * quick.tickMs / 1000 /
        Math.max(1, quick.batch)));
      html += '<div aria-live="polite"><h3>' + esc(t(quick.finished
        ? (quick.cancelled ? 'quick_cancelled' : 'quick_done')
        : (quick.paused ? 'quick_paused' : 'quick_running'))) + '</h3>' +
        '<p>' + esc(t('quick_progress').replace('{a}', done).replace('{b}', total)) +
        (quick.finished ? '' : ' · ' + esc(t('quick_eta').replace('{n}', eta))) + '</p>' +
        '<div class="progress" role="progressbar" aria-valuemin="0" aria-valuemax="' + total +
        '" aria-valuenow="' + done + '"><div style="width:' +
        (total ? Math.round(done / total * 100) : 100) + '%"></div></div>' +
        plan.steps.map(function (st) {
          return '<span class="tag">' + esc(t(st.labelKey)) + '</span>';
        }).join(' ') +
        (!quick.finished
          ? '<p><button class="btn big" id="quickPauseBtn" type="button">' +
            esc(t(quick.paused ? 'scan_resume' : 'scan_pause')) + '</button>' +
            '<button class="btn big" id="quickCancelBtn" type="button">' +
            esc(t('scan_cancel')) + '</button></p>' : '') +
        '<h3>' + esc(t('quick_stream')) + '</h3><div class="quick-stream">' +
        quick.items.map(quickItemHtml).join('') + '</div></div>';
      if (quick.finished && quick.result) {
        var r = quick.result;
        html += '<h3>' + esc(t('quick_summary')) + '</h3><div class="stats">' +
          '<div class="stat"><b>' + r.summary.observed + '</b>' + esc(t('quick_observed')) + '</div>' +
          '<div class="stat"><b>' + r.summary.newCount + '</b>' + esc(t('quick_new')) + '</div>' +
          '<div class="stat"><b>' + r.summary.changedCount + '</b>' + esc(t('quick_changed')) + '</div>' +
          '<div class="stat"><b>' + r.summary.skippedCount + '</b>' + esc(t('quick_unchanged')) + '</div>' +
          '<div class="stat"><b>' + r.summary.offlineCount + '</b>' + esc(t('quick_offline')) + '</div></div>' +
          '<p>' + esc(t('scan_counts').replace('{c}', r.counts.critical).replace('{h}', r.counts.high)
            .replace('{m}', r.counts.medium).replace('{l}', r.counts.low)) + '</p>';
      }
    } else if (!state.assets.length) {
      html += '<p class="muted">' + esc(t('quick_no_result')) + '</p>';
    }
    html += '<h3>' + esc(t('quick_onepager')) + '</h3><p class="muted">' +
      esc(t('quick_onepager_desc')) + '</p>' +
      '<label class="check"><input type="checkbox" id="quickMask"' + (quickMask ? ' checked' : '') +
      '> <span>' + esc(t('quick_mask')) + '</span></label>' +
      '<button class="btn primary" id="quickOnePagerHtml" type="button">' + esc(t('quick_download_html')) + '</button>' +
      '<button class="btn" id="quickOnePagerMd" type="button">' + esc(t('quick_download_md')) + '</button>' +
      '<button class="btn" id="quickOnePagerPrint" type="button">' + esc(t('quick_print')) + '</button></div>';
    return html;
  }
  function startQuickScan() {
    if (!state.consent) { msg(t('consent_needed')); return; }
    if (quick && quick.timer) clearInterval(quick.timer);
    var observations = SP.quickObservationsFromState(state);
    (state.quickObservations || []).forEach(function (o) { observations.push(o); });
    var plan = SP.quickScanPlan(state);
    quick = { observations: observations, items: [], idx: 0, paused: false,
      cancelled: false, finished: false, result: null, timer: null,
      startedAt: new Date().toISOString(), estimateSeconds: plan.estimateSeconds,
      batch: Math.max(1, Math.min(4, state.quickSettings.concurrency)), tickMs: 240 };
    tab = 'scan';
    render();
    quick.timer = setInterval(quickTick, quick.tickMs);
  }
  function quickTick() {
    if (!quick || quick.paused || quick.finished) return;
    var n = 0;
    while (quick.idx < quick.observations.length && n < quick.batch) {
      quick.items.push(SP.classifyQuickObservation(state, quick.observations[quick.idx]));
      quick.idx++; n++;
    }
    if (quick.idx >= quick.observations.length) finishQuickScan(false);
    else render();
  }
  function finishQuickScan(cancelled) {
    if (!quick || quick.finished) return;
    if (quick.timer) clearInterval(quick.timer);
    quick.cancelled = !!cancelled;
    quick.finished = true;
    quick.result = SP.runQuickScan(state,
      quick.items.map(function (i) { return i.observation; }),
      { now: quick.startedAt, finishedAt: new Date().toISOString(),
        cancelled: quick.cancelled, partial: quick.cancelled });
    SP.applyQuickScan(state, quick.result, { actor: state.role || 'admin' });
    recordHistory();
    render();
  }
  function quickOnePagerHtml() {
    var page = SP.quickOnePager(state, quickResultNow(), { mask: quickMask });
    var html = '<h1>' + esc(t('app_name')) + ' — ' + esc(t('quick_onepager')) + '</h1>' +
      (page.demo ? '<p class="banner">' + esc(t('demo_banner')) + '</p>' : '') +
      '<p>' + esc(page.generatedAt) + ' · ' + esc(t('quick_focus_only')) + '</p>' +
      '<div class="stats"><div class="stat"><b>' + page.summary.observed + '</b>' + esc(t('quick_observed')) + '</div>' +
      '<div class="stat"><b>' + page.summary.newCount + '</b>' + esc(t('quick_new')) + '</div>' +
      '<div class="stat"><b>' + page.summary.offlineCount + '</b>' + esc(t('quick_offline')) + '</div>' +
      '<div class="stat"><b>' + page.checklist.pct + '%</b>' + esc(t('checklist_coverage')) + '</div></div>' +
      '<h2>' + esc(t('scan_top')) + '</h2>' +
      (page.topRisks.length ? '<ol>' + page.topRisks.map(function (r) {
        return '<li><strong>' + esc(r.name) + '</strong> — ' + esc(findingTitle(r)) +
          ' <span class="tag ' + r.severity + '">' + esc(t('sev_' + r.severity)) + '</span></li>';
      }).join('') + '</ol>' : '<p>' + esc(t('top3_empty')) + '</p>') +
      '<h2>' + esc(t('quick_observed')) + '</h2><div class="tablewrap"><table><thead><tr><th>' +
      esc(t('col_name')) + '</th><th>' + esc(t('fp_title')) + '</th><th>' + esc(t('col_os')) +
      '</th><th>Endpoint</th><th>' + esc(t('patch_last')) + '</th><th>' + esc(t('quick_last_seen')) +
      '</th></tr></thead><tbody>' + page.rows.map(function (r) {
        return '<tr><td>' + (r.isNew ? '🆕 ' : '') + esc(r.name) +
          (r.ip ? '<br><span class="muted">' + esc(r.ip) + '</span>' : '') + '</td><td>' +
          esc(t('fp_kind_' + r.kind)) + ' · ' + r.confidence + '% (' +
          esc(t('fp_band_' + r.band)) + ')</td><td>' + esc(r.os) + ' ' + esc(r.version) +
          '</td><td>' + esc(r.endpoint || '—') + '</td><td>' + esc(r.lastPatchDate || '—') +
          '</td><td>' + presenceHtml(r.online, r.lastSeenAt) + '</td></tr>';
      }).join('') + '</tbody></table></div>' +
      '<h2>' + esc(t('quick_offline')) + '</h2>' +
      (page.offline.length ? '<ul>' + page.offline.map(function (r) {
        return '<li>🔴 ' + esc(r.name) + ' · ' + esc(t('quick_last_seen')) + '：' +
          esc(fmtSeen(r.lastSeenAt)) + '</li>';
      }).join('') + '</ul>' : '<p>—</p>') +
      '<p class="muted">' + esc(t('quick_honest')) + '</p>';
    return html;
  }
  function logActionLabel(l) {
    var key = 'log_act_' + l.action;
    var label = t(key);
    return label === key ? l.action : label;
  }
  function logCard() {
    SP.ensureLogs(state);
    var review = SP.logReview(state, { query: logQuery, category: logCategory,
      result: logResult, mask: state.logSettings.maskSensitive, limit: 100 });
    var html = '<div class="card" id="logCentre"><h2>' + esc(t('log_title')) + '</h2>' +
      '<p>' + esc(t('log_desc')) + '</p><p class="muted">' + esc(t('log_no_secrets')) +
      '<br>' + esc(t('log_central_hint')) + '</p>' +
      (logMsg ? '<p class="msg" role="status">' + esc(logMsg) + '</p>' : '') +
      '<div class="stats">' + SP.LOG_CATEGORIES.map(function (c) {
        return '<div class="stat"><b>' + review.byCategory[c] + '</b>' + esc(t('log_cat_' + c)) + '</div>';
      }).join('') + '</div>' +
      '<div class="grid2"><div class="field"><label>' + esc(t('log_search')) + '</label>' +
      '<input type="search" id="logSearch" value="' + esc(logQuery) + '" placeholder="' +
      esc(t('log_search_ph')) + '"></div>' +
      '<div class="field"><label>' + esc(t('log_category')) + '</label><select id="logCategorySel">' +
      '<option value="all">' + esc(t('log_all')) + '</option>' +
      SP.LOG_CATEGORIES.map(function (c) {
        return '<option value="' + c + '"' + (logCategory === c ? ' selected' : '') + '>' +
          esc(t('log_cat_' + c)) + '</option>';
      }).join('') + '</select></div>' +
      '<div class="field"><label>' + esc(t('log_result')) + '</label><select id="logResultSel">' +
      '<option value="all">' + esc(t('log_all')) + '</option>' +
      ['success', 'warning', 'failed', 'partial', 'info'].map(function (r) {
        return '<option value="' + r + '"' + (logResult === r ? ' selected' : '') + '>' +
          esc(t('log_res_' + r)) + '</option>';
      }).join('') + '</select></div>' +
      '<div class="field"><label>' + esc(t('log_retention')) + '</label>' +
      '<input type="number" id="logRetention" min="30" max="3650" value="' +
      state.logSettings.retentionDays + '"></div></div>' +
      '<label class="check"><input type="checkbox" id="logMask"' +
      (state.logSettings.maskSensitive ? ' checked' : '') + '> <span>' +
      esc(t('log_mask')) + '</span></label>' +
      '<button class="btn primary" id="logSaveBtn" type="button">' + esc(t('log_save_settings')) + '</button>' +
      '<button class="btn" id="logCsvBtn" type="button">' + esc(t('log_export_csv')) + '</button>' +
       '<button class="btn" id="logJsonBtn" type="button">' + esc(t('log_export_json')) + '</button>' +
      '<button class="btn" id="logCentralBtn" type="button">' + esc(t('log_central_refresh')) + '</button>' +
      '<p><strong>' + esc(t('log_count').replace('{n}', review.total)) + '</strong></p>';
    if (!review.rows.length) html += '<p class="banner">' + esc(t('log_empty')) + '</p>';
    else if (state.mode === 'advanced') {
      html += '<div class="tablewrap"><table><thead><tr><th>' + esc(t('log_col_time')) +
        '</th><th>' + esc(t('log_category')) + '</th><th>' + esc(t('log_col_who')) +
        '</th><th>' + esc(t('log_col_what')) + '</th><th>' + esc(t('log_col_result')) +
        '</th><th>' + esc(t('log_col_detail')) + '</th></tr></thead><tbody>' +
        review.rows.map(function (l) {
          return '<tr><td>' + esc(fmtSeen(l.at)) + '</td><td>' + esc(t('log_cat_' + l.category)) +
            '</td><td>' + esc(l.actor) + '</td><td>' + esc(logActionLabel(l)) +
            '<br><span class="muted">' + esc(l.action) + ' · ' + esc(l.source) + '</span></td><td>' +
            esc(t('log_res_' + l.result)) + '</td><td>' + esc(l.detail) + '</td></tr>';
        }).join('') + '</tbody></table></div>';
    } else {
      html += '<ul class="log-list">' + review.rows.map(function (l) {
        var light = l.result === 'success' ? '🟢' : (l.result === 'failed' ? '🔴' : '🟡');
        return '<li>' + light + ' <strong>' + esc(fmtSeen(l.at)) + '</strong> — ' +
          esc(t('log_plain_' + l.category)) + '：' + esc(logActionLabel(l)) +
          '（' + esc(t('log_res_' + l.result)) + '）' +
          (l.detail ? '<br><span class="muted">' + esc(l.detail) + '</span>' : '') + '</li>';
      }).join('') + '</ul>';
    }
    return html + '</div>';
  }
  function bindV2() {
    var qb = $('quickBigBtn');
    if (qb) qb.addEventListener('click', startQuickScan);
    var qp = $('quickPauseBtn');
    if (qp) qp.addEventListener('click', function () {
      if (quick) { quick.paused = !quick.paused; render(); }
    });
    var qc = $('quickCancelBtn');
    if (qc) qc.addEventListener('click', function () { finishQuickScan(true); });
    Array.prototype.forEach.call(document.querySelectorAll('[data-quick-ack]'), function (b) {
      b.addEventListener('click', function () {
        SP.acknowledgeNewDevice(state, b.getAttribute('data-quick-ack'));
        msg(t('quick_new_ack_done')); save(); render();
      });
    });
    var qSave = $('quickSaveSettings');
    if (qSave) qSave.addEventListener('click', function () {
      state.quickSettings = SP.clampQuickSettings({
        authorizedSubnets: $('quickSubnets').value,
        concurrency: Number($('quickConcurrency').value),
        probesPerSec: Number($('quickRate').value),
        timeoutMs: Number($('quickTimeout').value),
        offlineAfterHours: Number($('quickOfflineAfter').value),
        incremental: $('quickIncremental').checked });
      SP.addLog(state, { category: 'settings', action: 'settings_saved',
        actor: state.role || 'admin', result: 'success',
        detail: 'quick_scan subnets=' + state.quickSettings.authorizedSubnets.length });
      save(); render();
    });
    var qMask = $('quickMask');
    if (qMask) qMask.addEventListener('change', function () { quickMask = qMask.checked; });
    var stamp = new Date().toISOString().slice(0, 10);
    var qHtml = $('quickOnePagerHtml');
    if (qHtml) qHtml.addEventListener('click', function () {
      download('shieldposture-quick-onepager-' + stamp + '.html',
        '<!DOCTYPE html><html lang="' + state.lang + '"><meta charset="utf-8"><title>' +
        esc(t('quick_onepager')) + '</title><style>body{font-family:sans-serif;max-width:900px;' +
        'margin:24px auto;line-height:1.6;padding:0 16px}table{width:100%;border-collapse:collapse}' +
        'th,td{border-bottom:1px solid #ccc;padding:8px;text-align:left}.banner{background:#fff4e0;' +
        'border:1.5px solid #b45309;padding:10px 14px}@media print{body{margin:0}}</style><body>' +
        quickOnePagerHtml() + '</body></html>', 'text/html');
      SP.addLog(state, { category: 'report', action: 'export_done', actor: state.role || 'admin',
        result: 'success', detail: 'quick_one_pager html' }); save();
    });
    var qMd = $('quickOnePagerMd');
    if (qMd) qMd.addEventListener('click', function () {
      var tmp = document.createElement('div'); tmp.innerHTML = quickOnePagerHtml();
      download('shieldposture-quick-onepager-' + stamp + '.md',
        '# ' + tmp.textContent.replace(/\n{3,}/g, '\n\n'), 'text/markdown');
      SP.addLog(state, { category: 'report', action: 'export_done', actor: state.role || 'admin',
        result: 'success', detail: 'quick_one_pager md' }); save();
    });
    var qPrint = $('quickOnePagerPrint');
    if (qPrint) qPrint.addEventListener('click', function () {
      var area = document.getElementById('printArea');
      if (!area) { area = document.createElement('div'); area.id = 'printArea'; document.body.appendChild(area); }
      area.innerHTML = quickOnePagerHtml();
      document.body.classList.add('printing'); window.print();
      setTimeout(function () { document.body.classList.remove('printing'); }, 500);
    });
    var ls = $('logSearch');
    if (ls) ls.addEventListener('input', function () {
      logQuery = ls.value; var pos = ls.selectionStart; render();
      var l2 = $('logSearch'); if (l2) { l2.focus(); try { l2.setSelectionRange(pos, pos); } catch (e) {} }
    });
    var lc = $('logCategorySel');
    if (lc) lc.addEventListener('change', function () { logCategory = lc.value; render(); });
    var lr = $('logResultSel');
    if (lr) lr.addEventListener('change', function () { logResult = lr.value; render(); });
    var lSave = $('logSaveBtn');
    if (lSave) lSave.addEventListener('click', function () {
      state.logSettings.retentionDays = Number(($('logRetention') || {}).value) || 365;
      state.logSettings.maskSensitive = !!($('logMask') && $('logMask').checked);
      SP.ensureLogs(state); SP.pruneLogs(state);
      SP.addLog(state, { category: 'settings', action: 'settings_saved',
        actor: state.role || 'admin', result: 'success', detail: 'log_centre' });
      logMsg = t('log_saved'); save(); render();
    });
    var lCsv = $('logCsvBtn');
    if (lCsv) lCsv.addEventListener('click', function () {
      var rows = SP.logCsvRows(state, { query: logQuery, category: logCategory,
        result: logResult, mask: state.logSettings.maskSensitive });
      download('shieldposture-logs-' + stamp + '.csv', rows.map(function (r) {
        return r.map(function (c) { return '"' + String(c).replace(/"/g, '""') + '"'; }).join(',');
      }).join('\n'), 'text/csv');
    });
    var lCentral = $('logCentralBtn');
    if (lCentral) lCentral.addEventListener('click', function () {
      apiFetch('/api/audit').then(function (res) {
        if (res.status !== 200) { logMsg = t('log_central_fail'); render(); return; }
        state.serverAudit = res.body.audit || res.body.entries || [];
        logMsg = t('log_central_ok'); save(); render();
      }).catch(function () { logMsg = t('log_central_fail'); render(); });
    });
    var lJson = $('logJsonBtn');
    if (lJson) lJson.addEventListener('click', function () {
      download('shieldposture-logs-' + stamp + '.json', JSON.stringify(
        SP.logReview(state, { query: logQuery, category: logCategory, result: logResult,
          mask: state.logSettings.maskSensitive }), null, 2), 'application/json');
    });
  }


  function viewHome() {
    var empty = !state.assets.length;
    return (empty ? onboardingCard() : '') + '<p class="muted ux-hint">' + esc(t('ux_home_hint')) + '</p>' + scoreCard() + quickCard() +
      '<div class="card scan-hero"><button class="btn primary scan-big" id="scanBigBtn" type="button">' +
      esc(t('scan_big_btn')) + '</button><p>' + esc(t('scan_big_desc')) + '</p>' +
      '<p class="muted">' + esc(t('scan_honest')) + '</p></div>' + top3Card() +
      (empty ? '<div class="card"><h2>' + esc(t('step1')) + '</h2><p>' + esc(t('ux_empty_next')) + '</p>' +
      '<button class="btn primary big" id="demoBtn" type="button">' + esc(t('btn_demo')) + '</button>' +
      '<button class="btn big" id="importBtn" type="button">' + esc(t('btn_import')) + '</button>' +
      '<button class="btn big" id="addBtn" type="button">' + esc(t('btn_add_asset')) + '</button></div>' : '') +
      '<details class="card ux-more"><summary>' + esc(t('ux_more')) + '</summary>' +
      onboardingCard('More') + centreCard() + multiNetworkCard(false) + todoCard(5) + advisorCard() + intelCard() + trafficCard() + glossaryCard() + '</details>';
  }

  var assetQuery = '', assetPage = 1;
  function assetTable(showHost, items) {
    var list = items || state.assets;
    if (!list.length) return '<p>' + esc(t('empty_assets')) + '</p>';
    var rows = list.map(function (a) {
      var sc = Math.round(SP.assetScore(a, state.vulns));
      var rm = SP.roomById(state, SP.assetRoomId(state, a));
      return '<tr><td><input type="checkbox" data-asset-sel="' + esc(a.id) + '" aria-label="' + esc(t('room_select_assets')) + '"></td><td>' + esc(a.name) + (a.demo ? ' <span class="tag demo">' + esc(t('demo_tag')) + '</span>' : '') +
        '<br><span class="muted">' + presenceHtml(a.online, a.lastSeenAt || a.lastSeen) + '</span>' +
        (a.fingerprint ? '<br><span class="muted">' + fpHtml(a.fingerprint) + '</span>' : '') + '</td>' +
        '<td>' + esc(t('type_' + a.type)) + '</td><td>' + esc(a.os) + ' ' + esc(a.version) + '</td>' +
        (showHost ? '<td>' + esc(a.host) + '</td>' : '') +
        '<td>' + sc + '</td><td>' + esc(rm ? ((rm.site ? rm.site + ' · ' : '') + (rm.floor ? rm.floor + ' · ' : '') + rm.name) : t('room_unassigned')) +
        (a.vlanId ? '<br>VLAN ' + esc(a.vlanId) + ' ' + esc(a.vlanName || '') : '') +
        (a.hostId ? '<br>' + esc(t('virt_host')) + ': ' + esc((assetById(a.hostId) || {}).name || a.hostId) : '') +
        '</td><td>' + esc(a.lastSeen) + '</td>' +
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
    var html = quickCard() + '<div class="card scan-hero"><button class="btn primary scan-big" id="scanBigBtn" type="button">' +
      esc(t('scan_big_btn')) + '</button><p>' + esc(t('scan_big_desc')) + '</p>' +
      '<p class="muted">' + esc(t('scan_honest')) + '</p></div>' + checklistCard();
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
    return html + '</div>' + logCard();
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
      SP.addLog(state, { category: 'scan', action: scan.cancelled ? 'quick_scan_cancelled' : 'full_scan_done',
        actor: state.role || 'admin', result: scan.cancelled ? 'partial' : 'success',
        detail: 'score=' + scan.summary.score + ' findings=' + scan.summary.total });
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

  var healthRoom = '', healthVlan = '', replibQuery = '';
  function bandLight(b) { return b === 'red' || b === 'critical' || b === 'poor' ? '🔴' : (b === 'yellow' || b === 'fair' || b === 'unknown' ? '🟡' : '🟢'); }
  function healthCard() {
    var h = SP.healthReview(state, { roomId: healthRoom, vlanId: healthVlan });
    var rooms = SP.effectiveRooms(state);
    var vlans = []; state.assets.forEach(function (a) { if (a.vlanId && vlans.indexOf(String(a.vlanId)) < 0) vlans.push(String(a.vlanId)); });
    function pct(v) { return v == null ? '—' : v + '%'; }
    var cards = h.worst10.map(function (r) {
      var ep = r.endpoint, pi = r.patch;
      return '<article class="healthcard"><h3>' + bandLight(r.band) + ' ' + esc(r.name) + ' · ' + r.score + '</h3>' +
        '<p class="muted">' + esc(r.os) + ' ' + esc(r.version) + (r.roomName ? ' · ' + esc(r.roomName) : '') + (r.vlanId ? ' · VLAN ' + esc(r.vlanId) : '') + '</p><ul>' +
        '<li>' + bandLight(ep.band) + ' ' + esc(t('endpoint_title')) + '：' + esc(ep.product || t('f_endpoint_missing')) +
        (ep.edr ? ' · ' + esc(t('endpoint_edr')) : '') + '<br>' + esc(t('endpoint_realtime')) + '：' + esc(ep.realtime === true ? t('opt_yes') : (ep.realtime === false ? t('opt_no') : t('opt_unknown'))) +
        ' · ' + esc(t('endpoint_defs')) + '：' + esc(ep.definitionsDate || '—') +
        (ep.licenceUntil ? ' · ' + esc(t('endpoint_licence')) + '：' + esc(ep.licenceUntil) : '') + '</li>' +
        '<li>' + bandLight(pi.band) + ' ' + esc(t('patch_last')) + '：' + esc(pi.lastDate || t('patch_unknown')) +
        (pi.daysAgo != null ? ' (' + pi.daysAgo + ' ' + esc(t('patch_days_ago')) + ')' : '') +
        (pi.history.length ? '<br>' + esc(t('patch_timeline')) + '：' + pi.history.slice(0, 5).map(function (p) { return esc(p.date + ' ' + (p.id || p.title)); }).join('；') : '') + '</li>' +
        '<li>' + esc(t('health_disk')) + ' ' + pct(r.diskFreePct) + ' · ' + esc(t('health_memory')) + ' ' + pct(r.memoryPct) +
        ' · ' + esc(t('health_cpu')) + ' ' + pct(r.cpuPct) + ' · ' + esc(t('health_battery')) + ' ' + pct(r.batteryHealthPct) +
        ' · ' + esc(t('health_uptime')) + ' ' + (r.uptimeDays == null ? '—' : r.uptimeDays) + '</li>' +
        '<li>' + esc(t('health_backup')) + '：' + esc(r.backup === true ? t('opt_yes') : (r.backup === false ? t('opt_no') : t('opt_unknown'))) +
        (r.supportUntil ? ' · ' + esc(t('health_support')) + '：' + esc(r.supportUntil) : '') + '</li></ul>' +
        (r.factors.length ? '<p><strong>' + esc(t('health_deductions')) + '：</strong>' + r.factors.map(function (f) {
          return esc(t('f_' + f.code) || f.code) + ' −' + f.points; }).join('；') + '</p>' : '') + '</article>';
    }).join('');
    return '<div class="card"><h2>' + esc(t('health_title')) + '</h2><p class="muted">' + esc(t('health_desc')) + '</p>' +
      '<div class="stats"><div class="stat"><b>' + (h.endpointCoveragePct == null ? '—' : h.endpointCoveragePct + '%') + '</b>' + esc(t('health_coverage')) + ' (' + h.endpointCovered + '/' + h.total + ')</div>' +
      '<div class="stat"><b>' + h.noEndpoint.length + '</b>' + esc(t('health_no_endpoint')) + '</div>' +
      '<div class="stat"><b>' + h.patchStale.length + '</b>' + esc(t('health_patch_stale')) + '</div></div>' +
      '<div class="grid2"><div class="field"><label>' + esc(t('health_filter_room')) + '</label><select id="healthRoomSel"><option value="">' + esc(t('health_all')) + '</option>' +
      rooms.map(function (r) { return '<option value="' + esc(r.id) + '"' + (healthRoom === r.id ? ' selected' : '') + '>' + esc(r.name) + '</option>'; }).join('') + '</select></div>' +
      '<div class="field"><label>' + esc(t('health_filter_vlan')) + '</label><select id="healthVlanSel"><option value="">' + esc(t('health_all')) + '</option>' +
      vlans.map(function (v) { return '<option value="' + esc(v) + '"' + (healthVlan === v ? ' selected' : '') + '>VLAN ' + esc(v) + '</option>'; }).join('') + '</select></div></div>' +
      (h.rows.length ? '<h3>' + esc(t('health_worst')) + '</h3><div class="healthgrid">' + cards + '</div>'
        : '<p class="banner">' + esc(t('health_empty')) + ' ' + esc(t('ux_empty_next')) + '</p>') + '</div>';
  }
  function checklistCard() {
    var c = SP.comprehensiveChecklist(state);
    return '<div class="card"><h2>' + esc(t('checklist_title')) + ' · ' + esc(t('checklist_coverage')) + ' ' + c.pct + '% (' + c.covered + '/' + c.total + ')</h2>' +
      '<p class="muted">' + esc(t('checklist_desc')) + '</p><div class="progress" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="' + c.pct + '"><div style="width:' + c.pct + '%"></div></div><ul class="checklist">' +
      c.items.map(function (i) {
        return '<li>' + (i.covered ? '🟢 ' + esc(t('checklist_covered')) : '🔴 ' + esc(t('checklist_uncovered'))) +
          ' <strong>' + esc(t('checklist_' + i.id)) + '</strong>' +
          (i.covered ? '' : '<br><span class="muted">' + esc(t(i.how)) + '</span>') + '</li>';
      }).join('') + '</ul></div>';
  }
  function auditCard() {
    var pack = SP.auditPack(state, { mask: state.reportMask });
    return '<div class="card"><h2>' + esc(t('audit_title')) + '</h2><p class="banner">' + esc(t('audit_desc')) + '</p>' +
      '<p>' + esc(t('health_coverage')) + '：' + (pack.evidence.endpointCoveragePct == null ? '—' : pack.evidence.endpointCoveragePct + '%') +
      ' · ' + esc(t('audit_checksum')) + '：<code>' + esc(pack.checksum) + '</code> · ' + esc(pack.generatedAt) + '</p>' +
      '<button class="btn primary" id="auditExportBtn" type="button">' + esc(t('audit_export')) + '</button>' +
      '<h3>' + esc(t('audit_controls')) + '</h3><div class="tablewrap"><table><tbody>' +
      pack.controls.map(function (c) {
        return '<tr><td>' + esc(c.framework) + '</td><td>' + esc(c.control) + '</td><td>' + (c.status === 'met' ? '🟢' : (c.status === 'partial' ? '🟡' : '🔴')) + ' ' + esc(c.status) + '</td></tr>';
      }).join('') + '</tbody></table></div>' +
      '<h3>' + esc(t('audit_sample')) + '</h3><ul>' + pack.sample.map(function (x) {
        return '<li>' + esc(x.name) + ' · ' + x.score + ' · ' + esc(x.endpoint || '—') + ' · ' + esc(t('patch_last')) + ' ' + esc(x.lastPatchDate || '—') + '</li>';
      }).join('') + '</ul><h3>' + esc(t('audit_findings')) + '</h3><p class="muted">' + pack.findings.length + ' · ' + esc(t('assign_owner')) + ' / ' + esc(t('assign_due')) + '</p></div>';
  }
  function replibCard() {
    var recs = SP.searchReports(state, replibQuery, '');
    return '<div class="card"><h2>' + esc(t('replib_title')) + '</h2><p class="muted">' + esc(t('replib_desc')) + '</p>' +
      '<ul>' + SP.REPORT_TYPES.map(function (k) {
        return '<li><strong>' + esc(t('rep_' + k)) + '</strong> — ' + esc(t('replib_audience')) + '：' + esc(t('aud_' + k)) + '</li>';
      }).join('') + '</ul>' +
      '<div class="field"><label>' + esc(t('replib_search')) + '</label><input type="search" id="replibSearch" value="' + esc(replibQuery) + '"></div>' +
      '<div class="field"><label>' + esc(t('replib_retention')) + '</label><input type="number" id="replibRetention" min="30" max="3650" value="' + esc(state.reportRetentionDays || 365) + '"></div>' +
      '<button class="btn primary" id="replibSaveBtn" type="button">' + esc(t('replib_save')) + '</button>' +
      (recs.length ? '<ul>' + recs.map(function (r) {
        return '<li>' + esc(r.generatedAt.slice(0, 10)) + ' · ' + esc(t('rep_' + r.type) || r.type) + ' · ' + esc(r.storage) + ' · ' + esc(r.checksum) + (r.masked ? ' · 🔒' : '') + '</li>';
      }).join('') + '</ul>' : '<p class="muted">' + esc(t('replib_empty')) + '</p>') + '</div>';
  }
  function viewAssets() {
    var unassigned = state.assets.filter(function (a) { return !SP.assetRoomId(state, a); }).length;
    var found = SP.searchAssets(state, assetQuery, assetPage, 20); assetPage = found.page;
    return '<div class="card"><h2>' + esc(t('tab_assets')) + '</h2>' +
      '<div class="field"><label>' + esc(t('ops_search')) + '</label>' +
      '<input type="search" id="assetSearch" value="' + esc(assetQuery) + '" placeholder="' + esc(t('ops_search_ph')) + '"></div>' +
      '<p class="muted">' + esc(t('ops_total')) + ': ' + found.total + ' · ' + esc(t('ops_page')) + ' ' + found.page + '/' + found.pages + '</p>' +
      '<button class="btn" id="assetPrev" type="button"' + (found.page <= 1 ? ' disabled' : '') + '>' + esc(t('ops_prev')) + '</button>' +
      '<button class="btn" id="assetNext" type="button"' + (found.page >= found.pages ? ' disabled' : '') + '>' + esc(t('ops_next')) + '</button>' +
      (unassigned ? '<p class="banner">' + esc(t('room_unassigned')) + '：' + unassigned + ' — ' + esc(t('room_unassigned_hint')) + '</p>' : '') +
      '<button class="btn primary" id="addBtn" type="button">' + esc(t('btn_add_asset')) + '</button>' +
      '<button class="btn" id="importBtn" type="button">' + esc(t('btn_import')) + '</button>' +
      '<div class="field"><label>' + esc(t('room_assign_selected')) + '</label>' +
      '<select id="bulkRoomSel">' + roomOptions('') + '</select></div>' +
      '<button class="btn primary" id="bulkAssignBtn" type="button">' + esc(t('room_assign')) + '</button>' +
      assetTable(state.mode === 'advanced', found.items) + '</div>' + healthCard() + labelsCard();
  }

  function viewVulns() {
    var list = SP.sortByRisk(state.vulns.filter(function (v) {
      return vulnFilter === 'all' || SP.vulnSeverity(v) === vulnFilter;
    }));
    var opts = ['all', 'critical', 'high', 'medium', 'low'].map(function (k) {
      return '<option value="' + k + '"' + (vulnFilter === k ? ' selected' : '') + '>' +
        esc(k === 'all' ? t('filter_all') : t('sev_' + k)) + '</option>';
    }).join('');
    var rows = list.map(function (v) {
      var names = (v.assetIds || []).map(function (id) { var a = assetById(id); return a ? a.name : id; }).join('、');
      return '<tr><td>' + esc(v.id) + (v.demo ? ' <span class="tag demo">' + esc(t('demo_tag')) + '</span>' : '') +
        '<br>' + esc(v.title) + '</td><td>' + v.cvss + '</td>' +
        '<td>' + (v.epss == null ? '—' : Math.round(v.epss * 1000) / 10 + '%') + '</td>' +
        '<td>' + (v.kev ? '<span class="tag critical">' + esc(t('kev_yes')) + '</span>' : '—') + '</td>' +
        '<td>' + SP.findingConfidence({ code: 'vuln', source: v.source, kev: v.kev }, assetById((v.assetIds || [])[0])).score + '</td>' +
        '<td>' + esc(names) + '</td><td>' + esc(v.fix) +
        (v.url ? '<br><a href="' + esc(v.url) + '" target="_blank" rel="noopener noreferrer">' + esc(v.url) + '</a>' : '') +
        '</td><td>' + esc((v.sources || [v.source]).join(' + ')) + '<br>' + esc(v.date) + '</td></tr>';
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
    return catHtml + '<div class="card"><h2>' + esc(t('vuln_title')) + '</h2><p class="muted">' + esc(t('vuln_desc')) + ' ' + esc(t('intel_sorted')) + '</p>' +
      '<label>' + esc(t('filter_sev')) + ' <select id="vulnFilter">' + opts + '</select></label>' +
      (list.length ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('col_vuln')) + '</th><th>' + esc(t('col_cvss')) +
        '</th><th>' + esc(t('intel_epss')) + '</th><th>' + esc(t('col_kev')) + '</th><th>' + esc(t('intel_confidence')) + '</th><th>' + esc(t('col_affected')) + '</th><th>' + esc(t('col_fix')) +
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
  var diagFilter = { mode: 'all', roomId: '', floor: '', site: '', vlanId: '' };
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
    network: '📡', auth: '🔐', backup: '💾', unknown: '❓', host: '🗄', vm: '🖥', container: '📦', vdi: '💻' };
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
      '<div class="field"><label>' + esc(t('vlan_filter')) + '</label><select id="vlanFilterSel">' +
      '<option value="">' + esc(t('vlan_all')) + '</option>' +
      SP.vlanReview(state).rows.map(function (r) {
        return '<option value="' + esc(r.id) + '"' + (diagFilter.mode === 'vlan' && diagFilter.vlanId === r.id ? ' selected' : '') + '>' +
          'VLAN ' + esc(r.id) + ' ' + esc(r.name) + ' · ' + r.assetCount + ' · ' + (r.coveragePct === null ? '—' : r.coveragePct + '%') + '</option>';
      }).join('') + '</select><p class="muted">' + esc(t('vlan_boundary')) + '</p></div>' +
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
        (selAsset && selAsset.vlanId ? '<p>VLAN ' + esc(selAsset.vlanId) + ' ' + esc(selAsset.vlanName || '') + ' · ' + esc(selAsset.subnet || '') + '</p>' : '') +
        (selAsset && selAsset.hostId ? '<p>' + esc(t('virt_host')) + '：' + esc((assetById(selAsset.hostId) || {}).name || selAsset.hostId) + '</p>' : '') +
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
    return multiNetworkCard(true) + html + '</div>';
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
    html += ai18Cards();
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
    html += '<h2>' + esc(lt('rep_multi_network')) + '</h2><p>' + esc(lt('multi_aggregate')) + '：' +
      (d.networks.aggregateScore === null ? '—' : d.networks.aggregateScore) +
      (d.networks.weakest ? ' · ' + esc(lt('multi_weakest')) + '：' + esc(d.networks.weakest.name) + ' ' + d.networks.weakest.score : '') +
      '</p><ul>' + d.networks.rows.map(function (r) {
        return '<li><strong>' + esc(r.name) + '</strong> — ' + esc(lt('multi_type_' + r.type)) + ' · ' +
          esc(lt('multi_purpose_' + r.purpose)) + ' · ' + esc(lt('room_score')) + ' ' + r.score +
          ' · ' + esc(lt('multi_coverage')) + ' ' + r.coveragePct + '% · ' + r.assetCount + ' ' +
          esc(lt('room_devices')) + ' · ' + r.apCount + ' AP' +
          (r.ssid ? ' · SSID ' + esc(r.ssid) : '') + (r.vlanId ? ' · VLAN ' + esc(r.vlanId) + ' ' + esc(r.subnet || '') : '') +
          ' · ' + esc(lt('multi_isolation')) + '：' + esc(lt('multi_isolation_' + r.isolation)) +
          (r.uncovered ? ' · 🔴 ' + esc(lt('multi_uncovered')) + ' — ' + esc(lt('multi_how_join')) : '') + '</li>';
      }).join('') + '</ul><h3>' + esc(lt('multi_ssid_map')) + '</h3><ul>' +
      d.networks.ssidMapping.map(function (r) {
        return '<li>' + esc(r.ssid) + ' → ' + esc(r.networkName || '—') + ' · VLAN ' + esc(r.vlanId || '—') +
          ' · ' + esc(r.subnet || '—') + ' · ' + r.apCount + ' AP' +
          (r.warning ? ' · ⚠️ ' + esc(lt('multi_warning_isolation')) : '') + '</li>';
      }).join('') + '</ul>';
    html += '<h2>' + esc(lt('rep_vendor_advisories')) + '</h2><p>' + esc(lt('vendor_no_upload')) + '</p>' +
      (d.vendorAdvisories.relevant.length ? '<ul>' + d.vendorAdvisories.relevant.map(function (x) {
        var a = x.advisory;
        return '<li><strong>' + esc(a.title) + '</strong> [' + esc(lt('sev_' + a.severity)) + '] · ' +
          esc(a.source) + ' · ' + esc(a.date || '—') +
          (a.fixedVersion ? ' · ' + esc(lt('vendor_fixed_version')) + ' ' + esc(a.fixedVersion) : '') +
          (a.url ? '<br>' + esc(a.url) : '') + '<br>' + x.matches.map(function (m) {
            return esc(m.assetName) + ' (' + esc(m.currentVersion || '—') + ', ' + esc(m.status) + ')';
          }).join('、') + '</li>';
      }).join('') + '</ul>' : '<p>' + esc(lt('vendor_none')) + '</p>');
    html += '<h2>' + esc(lt('rep_ops')) + '</h2><ul>' +
      '<li>' + esc(lt('rep_coverage')) + ': ' + (d.ops.coverage.pct === null ? '—' : d.ops.coverage.pct + '%') +
      ' (' + d.ops.coverage.covered + '/' + d.ops.coverage.total + ')</li>' +
      '<li>' + esc(lt('rep_sla_overdue')) + ': ' + d.ops.sla.overdue.length + ' · ' + esc(lt('ops_escalate')) + ': ' + d.ops.sla.escalate.length + '</li>' +
      '<li>' + esc(lt('rep_intel_db')) + ': ' + d.ops.intelDb.map(function (x) { return esc(x.name) + ' ' + x.count + (x.verified ? '' : ' (' + esc(lt('intel_unverified')) + ')'); }).join('; ') + '</li></ul>';
    html += '<h2>' + esc(lt('rep_vlan')) + '</h2><p>' + esc(lt('vlan_boundary')) + '</p><ul>' +
      d.vlan.rows.map(function (r) {
        return '<li>VLAN ' + esc(r.id) + ' ' + esc(r.name) + ' · ' + esc(r.subnet) + ' · ' + r.assetCount +
          ' · ' + esc(lt('ops_coverage')) + ' ' + (r.coveragePct === null ? '—' : r.coveragePct + '%') +
          ' · ' + esc(lt('room_score')) + ' ' + (r.score === null ? '—' : r.score) +
          (r.uncovered ? ' · 🔴 ' + esc(lt('vlan_uncovered')) + ' — ' + esc(lt('vlan_how_join')) : '') + '</li>';
      }).join('') + '</ul>';
    html += '<h2>' + esc(lt('rep_virtualization')) + '</h2><p>' + esc(lt('virt_desc')) + ' ' + esc(lt('virt_snapshot_note')) + '</p><ul>' +
      d.virtualization.hosts.map(function (h) {
        return '<li>' + esc(lt('virt_hosts')) + ': ' + esc(h.name) + ' · ' + esc(h.hypervisor) + ' ' + esc(h.hypervisorVersion) +
          ' · ' + esc(lt('virt_support_until')) + ' ' + esc(h.supportUntil || '—') + ' · VM ' + h.vmCount +
          (h.flags.length ? ' · ' + h.flags.map(function (f) { return esc(lt('virt_flag_' + f)); }).join(', ') : '') + '</li>';
      }).join('') +
      d.virtualization.vms.map(function (v) {
        return '<li>VM/VDI: ' + esc(v.name) + ' · ' + esc(lt('virt_host')) + ' ' + esc(v.hostName || '—') +
          ' · VLAN ' + esc(v.vlanId || '—') + ' · ' + esc(lt('virt_snapshot_age')) + ' ' + (v.snapshotAgeDays == null ? '—' : v.snapshotAgeDays) +
          (v.flags.length ? ' · ' + v.flags.map(function (f) { return esc(lt('virt_flag_' + f)); }).join(', ') : '') + '</li>';
      }).join('') +
      d.virtualization.containers.map(function (c) {
        return '<li>' + esc(lt('virt_containers')) + ': ' + esc(c.name) + ' · ' + esc(c.image) +
          (c.flags.length ? ' · ' + c.flags.map(function (f) { return esc(lt('virt_flag_' + f)); }).join(', ') : '') + '</li>';
      }).join('') + '</ul>';
    html += '<h2>' + esc(lt('rep_scoring')) + '：' + (d.scoring.score === null ? '—' : d.scoring.score) +
      ' · ' + esc(lt('score_grade_' + d.scoring.grade)) + '</h2><p>' + esc(lt(d.scoring.interpretationKey)) +
      '<br>' + esc(lt('score_confidence')) + '：' + esc(lt('score_confidence_' + d.scoring.confidence.level)) +
      ' (' + d.scoring.confidence.score + ') · ' + esc(lt(d.scoring.confidence.noteKey)) + '</p><ul>' +
      d.scoring.categoryOrder.map(function (id) {
        var c = d.scoring.categories[id];
        return '<li>' + esc(lt('score_cat_' + id)) + '：' + (c.score === null ? '—' : c.score) +
          ' (' + esc(lt('score_weight')) + ' ' + c.weight + '%)' +
          (c.deductions.length ? ' — ' + c.deductions.map(function (x) {
            return esc(lt('score_action_' + x.action)) + ' −' + x.points;
          }).join('; ') : '') + '</li>';
      }).join('') + '</ul><h3>' + esc(lt('score_improvements')) + '</h3><ol>' +
      d.scoring.improvements.map(function (x) {
        return '<li>' + esc(lt('score_action_' + x.action)) + ' · ' + esc(lt('score_gain')) + ' ' +
          x.estimatedGain + ' · ' + esc(lt('score_projected')) + ' ' + x.projectedScore + '</li>';
      }).join('') + '</ol><p class="muted">' + esc(lt('rep_score_method')) + '：' + esc(lt('score_method_note')) + '</p>';
    html += '<h2>' + esc(lt('rep_health_table')) + '</h2><ul>' + d.deviceHealth.rows.map(function (r) {
      return '<li>' + esc(r.name) + ' · ' + r.score + ' · ' + esc(lt('endpoint_title')) + '：' + esc(r.endpoint.product || '—') +
        ' · ' + esc(lt('patch_last')) + '：' + esc(r.patch.lastDate || '—') +
        (r.factors.length ? ' · ' + r.factors.map(function (f) { return esc(lt('f_' + f.code) || f.code) + ' −' + f.points; }).join('；') : '') + '</li>';
    }).join('') + '</ul><p>' + esc(lt('health_coverage')) + '：' + (d.deviceHealth.endpointCoveragePct == null ? '—' : d.deviceHealth.endpointCoveragePct + '%') + '</p>';
    html += '<h2>' + esc(lt('rep_checklist')) + ' · ' + d.checklist.pct + '%</h2><ul>' + d.checklist.items.map(function (i) {
      return '<li>' + (i.covered ? '🟢' : '🔴') + ' ' + esc(lt('checklist_' + i.id)) + '</li>'; }).join('') + '</ul>';
    html += '<h2>' + esc(lt('rep_audit')) + '</h2><p>' + esc(lt('audit_desc')) + '<br>' + esc(lt('audit_checksum')) + '：' + esc(d.audit.checksum) + '</p>';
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
    html += logCard() + auditCard() + replibCard() + checklistCard() + healthCard();
    html += sharePackCard() + workOrderCard() + offlinePackCard();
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
      '<p class="muted">' + esc(t('no_ads_note')) + '</p></div>' + a11yCard();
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
    html += governanceCards();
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
    return collectorGuideCard() + webappCard() + '<div class="card"><h2>' + esc(t('help_title')) + '</h2><ul>' +
      [1, 2, 3, 4, 5].map(function (i) { return '<li>' + esc(t('help_' + i)) + '</li>'; }).join('') + '</ul>' +
      '<h3>' + esc(t('help_sources')) + '</h3><ul>' + sources.map(function (s) {
        return '<li><a href="' + s[1] + '" target="_blank" rel="noopener noreferrer">' + esc(s[0]) + '</a></li>';
      }).join('') + '</ul><p>' + esc(t(SP.ORG_TEMPLATES[state.orgType].privacyKey)) + '</p><p>' + esc(t('org_free_note')) + '</p><p>' + esc(t('help_collectors')) + '</p></div>';
  }


  /* ---------- v1.4.0 cross-device ---------- */
  var serverDevices = null, pairInfo = null, relayPreview = null, devMsg = '';
  function syncToken() { try { return sessionStorage.getItem('sp-token') || ''; } catch (e) { return ''; } }
  function setSyncToken(tok) { try { tok ? sessionStorage.setItem('sp-token', tok) : sessionStorage.removeItem('sp-token'); } catch (e) {} }
  function serverBase() { return (state.sync.serverUrl || '').replace(/\/$/, ''); }
  function apiFetch(path, opts) {
    opts = opts || {}; opts.headers = Object.assign({ 'Content-Type': 'application/json' },
      syncToken() ? { Authorization: 'Bearer ' + syncToken() } : {}, opts.headers || {});
    return fetch(serverBase() + path, opts).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) { return { status: r.status, body: j }; });
    });
  }
  function applyRemoteState(remote, version) {
    suppressQueue = true;
    ['assets','rooms','vulns','wifi','orgType','backupSchedules','accounts','vendors',
     'incidents','assignments','todoMeta','scanHistory','cloudSnapshots','vlans','vlanRules','domains','software','shadowIt','slaDays','intelSources','scheduleSettings','riskMarks','scheduledScan','popupSettings','scoreWeights','quickSettings','quickCache','quickHistory','newDevices','logs','logSettings','reportLibrary','serverAudit'].forEach(function (k) {
      if (remote[k] != null) state[k] = remote[k];
    });
    state.diagrams = {};
    SP.markSynced(state, version);
    lastDataHash = dataHash();
    suppressQueue = false;
  }
  function pushSync(force) {
    if (state.sync.mode !== 'central' || !syncToken()) return Promise.resolve(false);
    if (!navigator.onLine) { devMsg = t('dev_msg_queued'); return Promise.resolve(false); }
    var payload = SP.stripSecrets(JSON.parse(JSON.stringify(state)));
    return apiFetch('/api/state', { method: 'POST', body: JSON.stringify({
      state: payload, baseVersion: state.sync.baseVersion, force: !!force,
      deviceId: state.sync.deviceId }) }).then(function (res) {
      if (res.status === 409) {
        state.sync.conflict = { serverVersion: res.body.serverVersion,
          updatedBy: res.body.updatedBy, updatedAt: res.body.updatedAt,
          updatedByDevice: res.body.updatedByDevice };
        devMsg = t('dev_state_conflict'); save(); render(); return false;
      }
      if (res.status !== 200) { devMsg = t('dev_msg_fail'); render(); return false; }
      SP.markSynced(state, res.body.dataVersion); lastDataHash = dataHash();
      devMsg = t('dev_msg_synced'); save(); render(); return true;
    }).catch(function () { devMsg = t('dev_msg_queued'); render(); return false; });
  }
  function pullSync() {
    if (!syncToken()) return Promise.resolve(false);
    return apiFetch('/api/state').then(function (res) {
      if (res.status !== 200) { devMsg = t('dev_msg_fail'); render(); return false; }
      var decision = SP.flushDecision(state, res.body.dataVersion);
      if (decision === 'conflict') {
        state.sync.conflict = { serverVersion: res.body.dataVersion,
          updatedBy: res.body.updatedBy, updatedAt: res.body.updatedAt,
          updatedByDevice: res.body.updatedByDevice };
        devMsg = t('dev_state_conflict'); save(); render(); return false;
      }
      if (decision === 'push') return pushSync(false);
      applyRemoteState(res.body.state || {}, res.body.dataVersion);
      devMsg = t('dev_msg_synced'); save(); render(); return true;
    }).catch(function () { devMsg = t('dev_msg_fail'); render(); return false; });
  }
  function refreshDevices() {
    if (!syncToken()) return;
    apiFetch('/api/devices').then(function (res) {
      if (res.status === 200) { serverDevices = res.body.devices; if (tab === 'devices') render(); }
    }).catch(function () {});
  }
  function fmtTime(ts) {
    if (!ts) return t('dev_never');
    var d = typeof ts === 'number' ? new Date(ts * 1000) : new Date(ts);
    return isNaN(d) ? String(ts) : d.toLocaleString();
  }
  function viewDevices() {
    var y = SP.ensureSync(state);
    var st = SP.syncStatus(state, navigator.onLine);
    var pairParam = params.get('pair') || '';
    function modeCard(id, titleKey, descKey, extra) {
      return '<div class="card dev-mode' + (y.mode === id ? ' dev-active' : '') + '"><h3>' + esc(t(titleKey)) +
        '</h3><p>' + esc(t(descKey)) + '</p>' + (extra || '') +
        '<button class="btn' + (y.mode === id ? ' primary' : '') + '" data-dev-mode="' + id +
        '" type="button">' + esc(t('dev_mode_pick')) + '</button></div>';
    }
    var html = '<div class="card"><h2>' + esc(t('dev_title')) + '</h2><p>' + esc(t('dev_desc')) + '</p>' +
      '<h3>' + esc(t('dev_sync_status')) + '</h3><div class="stats">' +
      '<div class="stat"><b>' + esc(t('dev_state_' + st.state)) + '</b>' + esc(navigator.onLine ? t('dev_online') : t('dev_offline')) + '</div>' +
      '<div class="stat"><b>v' + st.dataVersion + '</b>' + esc(t('dev_data_version')) + '</div>' +
      '<div class="stat"><b>' + st.pending + '</b>' + esc(t('dev_pending')) + '</div>' +
      '<div class="stat"><b>' + esc(fmtTime(st.lastSyncAt)) + '</b>' + esc(t('dev_last_sync')) + '</div></div>' +
      (devMsg ? '<p class="msg">' + esc(devMsg) + '</p>' : '') +
      '<h3>' + esc(t('dev_this')) + '</h3><div class="grid2">' +
      '<div class="field"><label>' + esc(t('dev_name')) + '</label>' +
      '<input type="text" id="devName" value="' + esc(y.deviceName) + '"></div>' +
      '<div class="field"><label>' + esc(t('dev_this')) + '</label><select id="devType">' +
      SP.DEVICE_TYPES.map(function (k) { return '<option value="' + k + '"' +
        (y.deviceType === k ? ' selected' : '') + '>' + esc(t('dev_type_' + k)) + '</option>'; }).join('') +
      '</select></div></div></div>';
    if (y.conflict) {
      html += '<div class="card dev-conflict"><h3>⚠️ ' + esc(t('dev_conflict_title')) + ' (v' +
        esc(y.conflict.serverVersion) + ')</h3><p>' + esc(t('dev_conflict_desc')) + '</p>' +
        '<button class="btn primary" id="devKeepMine" type="button">' + esc(t('dev_keep_mine')) + '</button>' +
        '<button class="btn" id="devUseServer" type="button">' + esc(t('dev_use_server')) + '</button></div>';
    }
    var centralExtra = '<p class="muted">' + esc(t('dev_mode_a_steps')) + '</p>' +
      '<div class="field"><label>' + esc(t('dev_server_url')) + '</label>' +
      '<input type="text" id="devServerUrl" value="' + esc(y.serverUrl) + '" placeholder="http://192.168.1.10:8765"></div>' +
      '<div class="grid2"><div class="field"><label>' + esc(t('dev_username')) + '</label>' +
      '<input type="text" id="devUser" value="' + esc(y.username) + '" autocomplete="username"></div>' +
      '<div class="field"><label>' + esc(t('dev_password')) + '</label>' +
      '<input type="password" id="devPass" autocomplete="current-password"></div></div>' +
      (syncToken()
        ? '<p>✅ ' + esc(t('dev_logged_in')) + '：' + esc(y.username) + '</p>' +
          '<button class="btn primary" id="devSyncNow" type="button">' + esc(t('dev_sync_now')) + '</button>' +
          '<button class="btn" id="devPull" type="button">' + esc(t('dev_pull')) + '</button>' +
          '<button class="btn" id="devPairIssue" type="button">' + esc(t('dev_pair_issue')) + '</button>' +
          '<button class="btn" id="devLogout" type="button">' + esc(t('dev_logout')) + '</button>'
        : '<button class="btn primary big" id="devLogin" type="button">' + esc(t('dev_login')) + '</button>') +
      (pairInfo ? '<div class="dev-pairbox"><p>' + esc(t('dev_pair_code')) + '</p>' +
        '<p class="dev-code">' + esc(pairInfo.code) + '</p>' +
        (pairInfo.qrSvg ? '<div class="dev-qr" aria-label="QR">' + pairInfo.qrSvg + '</div>' : '') +
        '<p class="muted">' + esc(pairInfo.url || '') + '</p></div>' : '') +
      '<h4>' + esc(t('dev_pair_join')) + '</h4><p class="muted">' + esc(t('dev_pair_scan_hint')) + '</p>' +
      '<div class="field"><label>' + esc(t('dev_pair_enter')) + '</label>' +
      '<input type="text" id="devPairCode" value="' + esc(pairParam) + '" autocapitalize="characters"></div>' +
      '<button class="btn primary" id="devPairJoin" type="button">' + esc(t('dev_pair_join')) + '</button>' +
      '<h4>' + esc(t('dev_paired_list')) + '</h4>' +
      (serverDevices && serverDevices.length
        ? '<div class="tablewrap"><table><tr><th>' + esc(t('dev_name')) + '</th><th>' +
          esc(t('dev_this')) + '</th><th>' + esc(t('dev_last_seen')) + '</th><th></th></tr>' +
          serverDevices.map(function (d) {
            return '<tr><td>' + esc(d.name) + (d.id === y.deviceId ? ' ★' : '') + '</td><td>' +
              esc(t('dev_type_' + (d.type || 'desktop'))) + '</td><td>' + esc(fmtTime(d.lastSeen)) + '</td><td>' +
              (d.revoked ? esc(t('dev_revoked'))
                : '<button class="btn" data-dev-revoke="' + esc(d.id) + '" type="button">' + esc(t('dev_revoke')) + '</button>') +
              '</td></tr>';
          }).join('') + '</table></div>'
        : '<p class="muted">' + esc(t('dev_login')) + ' → ' + esc(t('dev_paired_list')) + '</p>');
    html += modeCard('central', 'dev_mode_a', 'dev_mode_a_desc', centralExtra);
    html += modeCard('standalone', 'dev_mode_b', 'dev_mode_b_desc',
      '<h4>' + esc(t('dev_install_title')) + '</h4><p>' + esc(t('dev_install_ios')) + '</p><p>' +
      esc(t('dev_install_android')) + '</p><p class="muted">' + esc(t('dev_offline_scope')) + '</p>');
    var relayExtra = '<p class="banner">' + esc(t('dev_relay_warn')) + '</p>' +
      (SP.relayCryptoAvailable() ? '' : '<p class="banner">' + esc(t('dev_crypto_unavailable')) + '</p>') +
      '<div class="field"><label>' + esc(t('dev_master_pw')) + '</label>' +
      '<input type="password" id="devMasterPw" autocomplete="new-password"></div>' +
      '<button class="btn primary" id="devRelayExport" type="button">' + esc(t('dev_relay_export')) + '</button>' +
      '<button class="btn" id="devRelayImportBtn" type="button">' + esc(t('dev_relay_import')) + '</button>' +
      '<input type="file" id="devRelayFile" accept=".json,application/json" hidden>';
    if (relayPreview) {
      var d = relayPreview.diff;
      function diffLine(labelKey, x) {
        return '<li>' + esc(t(labelKey)) + '：+' + x.added + ' ' + esc(t('dev_diff_added')) +
          ' / ' + x.changed + ' ' + esc(t('dev_diff_changed')) + ' / ' + x.removed + ' ' +
          esc(t('dev_diff_removed')) + '</li>';
      }
      relayExtra += '<div class="dev-pairbox"><h4>' + esc(t('dev_diff_title')) + '</h4><p>' +
        esc(t('dev_diff_from')) + '：' + esc(d.fromDevice || '-') + ' · ' + esc(fmtTime(d.exportedAt)) +
        ' · v' + esc(d.incomingVersion) + '</p><ul>' +
        diffLine('dev_diff_assets', d.assets) + diffLine('dev_diff_rooms', d.rooms) +
        diffLine('dev_diff_vulns', d.vulns) + '</ul>' +
        '<button class="btn primary" data-relay-choice="merge" type="button">' + esc(t('dev_merge')) + '</button>' +
        '<button class="btn" data-relay-choice="theirs" type="button">' + esc(t('dev_theirs')) + '</button>' +
        '<button class="btn" data-relay-choice="mine" type="button">' + esc(t('dev_mine')) + '</button></div>';
    }
    html += modeCard('relay', 'dev_mode_c', 'dev_mode_c_desc', relayExtra);
    html += '<div class="card"><h3>' + esc(t('dev_role_title')) + '</h3><ul>' +
      '<li>' + esc(t('dev_role_admin')) + '</li><li>' + esc(t('dev_role_boss')) + '</li>' +
      '<li>' + esc(t('dev_role_staff')) + '</li></ul><p class="muted">' + esc(t('dev_role_note')) +
      '</p><p class="muted">' + esc(t('dev_shortcuts')) + '</p></div>' +
      '<div class="card"><h3>' + esc(t('dev_security_title')) + '</h3><p>' + esc(t('dev_security')) + '</p></div>';
    return html;
  }
  function bindDevices() {
    function val(id) { var el = $(id); return el ? el.value.trim() : ''; }
    Array.prototype.forEach.call(document.querySelectorAll('[data-dev-mode]'), function (b) {
      b.addEventListener('click', function () { state.sync.mode = b.getAttribute('data-dev-mode'); save(); render(); });
    });
    var nameEl = $('devName'), typeEl = $('devType');
    if (nameEl) nameEl.addEventListener('change', function () { state.sync.deviceName = nameEl.value.trim(); save(); });
    if (typeEl) typeEl.addEventListener('change', function () {
      state.sync.deviceType = typeEl.value; state.sync.deviceTypeSet = true; save(); render(); });
    function readConn() {
      state.sync.serverUrl = val('devServerUrl'); state.sync.username = val('devUser');
      state.sync.deviceName = val('devName') || state.sync.deviceName; save();
      return { username: state.sync.username, password: $('devPass') ? $('devPass').value : '' };
    }
    var loginBtn = $('devLogin');
    if (loginBtn) loginBtn.addEventListener('click', function () {
      var c = readConn(); state.sync.mode = 'central';
      apiFetch('/api/login', { method: 'POST', body: JSON.stringify(Object.assign(c, {
        deviceId: state.sync.deviceId, deviceName: state.sync.deviceName,
        deviceType: state.sync.deviceType })) }).then(function (res) {
        if (res.status !== 200) { SP.addLog(state,{category:'login',action:'login_failed',actor:c.username,result:'failed',detail:'central'}); devMsg = t('dev_msg_fail'); save(); render(); return; }
        SP.addLog(state,{category:'login',action:'login',actor:c.username,result:'success',detail:'central'});
        setSyncToken(res.body.token); devMsg = t('dev_msg_ok'); save(); refreshDevices(); pullSync();
      }).catch(function () { devMsg = t('dev_msg_fail'); render(); });
    });
    var logoutBtn = $('devLogout');
    if (logoutBtn) logoutBtn.addEventListener('click', function () {
      apiFetch('/api/logout', { method: 'POST', body: '{}' }).catch(function () {});
      SP.addLog(state,{category:'login',action:'logout',actor:state.sync.username||state.role,result:'success',detail:'central'}); setSyncToken(''); serverDevices = null; pairInfo = null; save(); render();
    });
    var issueBtn = $('devPairIssue');
    if (issueBtn) issueBtn.addEventListener('click', function () {
      apiFetch('/api/pairing/issue', { method: 'POST', body: '{}' }).then(function (res) {
        if (res.status !== 200) { devMsg = t('dev_msg_fail'); render(); return; }
        pairInfo = res.body; devMsg = t('dev_pair_code'); render();
      }).catch(function () { devMsg = t('dev_msg_fail'); render(); });
    });
    var joinBtn = $('devPairJoin');
    if (joinBtn) joinBtn.addEventListener('click', function () {
      var c = readConn(); state.sync.mode = 'central';
      apiFetch('/api/pairing/redeem', { method: 'POST', body: JSON.stringify(Object.assign(c, {
        code: val('devPairCode').toUpperCase(), deviceId: state.sync.deviceId,
        deviceName: state.sync.deviceName, deviceType: state.sync.deviceType })) })
        .then(function (res) {
          if (res.status !== 200) { devMsg = t('dev_msg_fail') + ' (' + (res.body.error || res.status) + ')'; render(); return; }
          setSyncToken(res.body.token); devMsg = t('dev_msg_paired');
          save(); refreshDevices(); pullSync();
        }).catch(function () { devMsg = t('dev_msg_fail'); render(); });
    });
    var syncBtn = $('devSyncNow'); if (syncBtn) syncBtn.addEventListener('click', function () { pushSync(false); });
    var pullBtn = $('devPull'); if (pullBtn) pullBtn.addEventListener('click', pullSync);
    var keepBtn = $('devKeepMine');
    if (keepBtn) keepBtn.addEventListener('click', function () { pushSync(true); });
    var useBtn = $('devUseServer');
    if (useBtn) useBtn.addEventListener('click', function () {
      state.sync.queue = []; state.sync.conflict = null; pullSync();
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-dev-revoke]'), function (b) {
      b.addEventListener('click', function () {
        apiFetch('/api/devices/revoke', { method: 'POST',
          body: JSON.stringify({ deviceId: b.getAttribute('data-dev-revoke') }) })
          .then(function () { refreshDevices(); render(); })
          .catch(function () { devMsg = t('dev_msg_fail'); render(); });
      });
    });
    var expBtn = $('devRelayExport');
    if (expBtn) expBtn.addEventListener('click', function () {
      SP.encryptRelay(state, $('devMasterPw').value).then(function (env) {
        download('shieldposture-relay-' + new Date().toISOString().slice(0, 10) + '.sprelay.json',
          JSON.stringify(env, null, 2), 'application/json');
        devMsg = t('dev_msg_ok'); render();
      }).catch(function (e) {
        devMsg = e.message === 'webcrypto_unavailable' ? t('dev_crypto_unavailable') : t('dev_msg_fail');
        render();
      });
    });
    var impBtn = $('devRelayImportBtn'), impFile = $('devRelayFile');
    if (impBtn && impFile) impBtn.addEventListener('click', function () { impFile.click(); });
    if (impFile) impFile.addEventListener('change', function () {
      var file = impFile.files[0]; if (!file) return;
      file.text().then(function (text) {
        return SP.decryptRelay(JSON.parse(text), $('devMasterPw').value);
      }).then(function (pkg) {
        relayPreview = { pkg: pkg, diff: SP.relayDiff(state, pkg) }; render();
      }).catch(function () { devMsg = t('dev_msg_fail'); render(); });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-relay-choice]'), function (b) {
      b.addEventListener('click', function () {
        var choice = b.getAttribute('data-relay-choice');
        if (relayPreview && choice !== 'mine') SP.relayMerge(state, relayPreview.pkg, choice);
        relayPreview = null; lastDataHash = dataHash(); devMsg = t('dev_msg_ok'); save(); render();
      });
    });
    if (syncToken() && !serverDevices) refreshDevices();
  }

  
  /* ---------- v1.5.0 operations: gaps + intel DB + schedule/rate + VLAN/virtualization ---------- */
  var opsQuery = '', opsPage = 1, opsMsg = '', weeklyText = '';
  function ensureOps() {
    state.vlans = state.vlans || []; state.vlanRules = state.vlanRules || [];
    state.domains = state.domains || []; state.software = state.software || [];
    state.shadowIt = state.shadowIt || []; state.slaDays = state.slaDays || {}; state.networks = state.networks || []; state.networkSchedules = state.networkSchedules || []; state.vendorAdvisories = state.vendorAdvisories || []; state.vendorSubscriptions = state.vendorSubscriptions || {}; state.vendorMeta = state.vendorMeta || {};
    state.intelSources = state.intelSources || {};
    state.scheduleSettings = SP.clampScheduleSettings(
      state.scheduleSettings || SP.defaultScheduleSettings(state.orgType));
    return state;
  }
  function opsStat(value, label) {
    return '<div class="stat"><b>' + esc(value) + '</b>' + esc(label) + '</div>';
  }
  function flagTags(flags, prefix) {
    return (flags || []).map(function (f) {
      return '<span class="tag high">' + esc(t(prefix + f)) + '</span>';
    }).join(' ');
  }
  function viewOps() {
    ensureOps();
    var adv = state.mode === 'advanced';
    var cov = SP.coverageReview(state), rescan = SP.rescanReview(state);
    var exc = SP.exceptionReview(state), sla = SP.slaReview(state);
    var disc = SP.discoveryReview(state), expo = SP.exposureReview(state);
    var sbom = SP.sbomReview(state), weekly = SP.weeklySummary(state);
    var db = SP.vulnDbHealth(state), vlan = SP.vlanReview(state);
    var virt = SP.virtualizationReview(state);
    var sched = state.scheduleSettings, preview = SP.schedulePreview(sched);
    var found = SP.searchAssets(state, opsQuery, opsPage, 20); opsPage = found.page;
    var topFindings = SP.allFindings(state).slice(0, 10);
    var html = '<div class="card"><h2>' + esc(t('ops_title')) + '</h2><p>' + esc(t('ops_desc')) + '</p>' +
      (opsMsg ? '<p class="msg" role="status">' + esc(opsMsg) + '</p>' : '') +
      '<div class="stats">' +
      opsStat(cov.pct === null ? '—' : cov.pct + '%', t('ops_coverage')) +
      opsStat(sla.overdue.length, t('ops_overdue')) +
      opsStat(sla.escalate.length, t('ops_escalate')) +
      opsStat(vlan.uncovered.length, t('vlan_uncovered')) +
      opsStat(virt.hostCount + '/' + virt.vmCount + '/' + virt.containerCount,
        t('virt_hosts') + '/' + t('virt_vms') + '/' + t('virt_containers')) +
      opsStat(db.reduce(function (n, x) { return n + (x.count || 0); }, 0), t('intel_db_title')) +
      '</div></div>';

    /* Transparent scoring */
    var scoring = SP.securityScore(state);
    html += '<div class="card"><h2>' + esc(t('score_title')) + '：' +
      (scoring.score === null ? '—' : scoring.score) + ' · ' + esc(t('score_grade_' + scoring.grade)) +
      '</h2><p><strong>' + esc(t(scoring.interpretationKey)) + '</strong></p>' +
      '<p>' + esc(t('score_confidence')) + '：' + esc(t('score_confidence_' + scoring.confidence.level)) +
      ' (' + scoring.confidence.score + ') · ' + esc(t(scoring.confidence.noteKey)) + '<br>' +
      esc(t('score_coverage')) + ' ' + (scoring.confidence.coveragePct === null ? '—' : scoring.confidence.coveragePct + '%') +
      ' · ' + esc(t('score_completeness')) + ' ' + scoring.confidence.completeness + '%' +
      ' · ' + esc(t('score_category_coverage')) + ' ' + scoring.confidence.categoryCoverage + '%</p>' +
      '<h3>' + esc(t('score_weakest')) + '</h3><div class="stats">' +
      scoring.weakest.map(function (c) {
        return '<div class="stat"><b>' + c.score + '</b>' + esc(t('score_cat_' + c.id)) + scoreBar(c.score) + '</div>';
      }).join('') + '</div>' +
      '<details' + (adv ? ' open' : '') + '><summary>' + esc(t('score_categories')) + ' · ' + esc(t('score_method')) + '</summary>' +
      '<p class="muted">' + esc(t('score_method_note')) + '<br>' + esc(t('score_weights_template')) + '：' +
      esc(t('org_' + scoring.weightTemplate)) + '</p>' +
      '<div class="tablewrap"><table><thead><tr><th>' + esc(t('score_categories')) + '</th><th>' +
      esc(t('score_title')) + '</th><th>' + esc(t('score_weight')) + '</th><th>' +
      esc(t('score_deductions')) + '</th></tr></thead><tbody>' +
      scoring.categoryOrder.map(function (id) {
        var c = scoring.categories[id];
        return '<tr><td><strong>' + esc(t('score_cat_' + id)) + '</strong>' + scoreBar(c.score) +
          '</td><td>' + (c.score === null ? '—' : c.score) + '</td><td>' + c.weight + '%</td><td>' +
          (c.deductions.length ? c.deductions.map(function (d) {
            return esc(t('score_action_' + d.action)) + ' −' + d.points + ' (' + d.count + ')';
          }).join('<br>') : '—') + '</td></tr>';
      }).join('') + '</tbody></table></div>' +
      (adv ? '<h3>' + esc(t('score_weights_custom')) + '</h3><div class="grid2">' +
        scoring.categoryOrder.map(function (id) {
          return '<label>' + esc(t('score_cat_' + id)) +
            '<input type="number" min="0" max="60" step="1" data-score-weight="' + id +
            '" value="' + scoring.weights[id] + '"></label>';
        }).join('') + '</div>' : '') +
      '<h3>' + esc(t('score_improvements')) + '</h3><ol>' +
      scoring.improvements.map(function (x) {
        return '<li>' + esc(t('score_action_' + x.action)) + ' · ' + esc(t('score_gain')) +
          ' ' + x.estimatedGain + ' ' + esc(t('score_points')) + ' · ' + esc(t('score_projected')) +
          ' ' + x.projectedScore + '</li>';
      }).join('') + '</ol>' +
      '<h3>' + esc(t('score_trend')) + '</h3><p>' + esc(t('score_vs_previous')) + '：' +
      (scoring.trend.deltaLast === null ? '—' : (scoring.trend.deltaLast > 0 ? '+' : '') + scoring.trend.deltaLast) +
      ' · ' + esc(t('score_vs_month')) + '：' +
      (scoring.trend.deltaMonth === null ? '—' : (scoring.trend.deltaMonth > 0 ? '+' : '') + scoring.trend.deltaMonth) + '</p>' +
      '<h3>' + esc(t('score_by_room')) + '</h3><ul>' + scoring.rooms.map(function (r) {
        return '<li>' + esc(r.name) + '：' + (r.score === null ? '—' : r.score) + ' (' + esc(t('score_grade_' + r.grade)) + ')</li>';
      }).join('') + '</ul><h3>' + esc(t('score_by_vlan')) + '</h3><ul>' + scoring.vlans.map(function (r) {
        return '<li>VLAN ' + esc(r.id) + ' ' + esc(r.name) + '：' + (r.score === null ? '—' : r.score) +
          ' (' + esc(t('score_grade_' + r.grade)) + ')</li>';
      }).join('') + '</ul><h3>' + esc(t('score_by_host')) + '</h3><ul>' + scoring.hosts.map(function (r) {
        return '<li>' + esc(r.name) + '：' + r.score + ' (' + esc(t('score_grade_' + r.grade)) + ')</li>';
      }).join('') + '</ul><h3>' + esc(t('score_by_device')) + '</h3><ul>' +
      scoring.devices.slice(0, 10).map(function (r) {
        return '<li>' + esc(r.name) + '：' + r.score + ' (' + esc(t('score_grade_' + r.grade)) + ')</li>';
      }).join('') + '</ul></details></div>';

    /* Scheduled detection */
    var schedScan = SP.scheduledScanReview(state);
    html += '<div class="card"><h2>' + esc(t('sched_scan_title')) + '</h2><p>' + esc(t('sched_scan_desc')) +
      '</p><p class="banner">' + esc(t('sched_scan_honest')) + '</p>' +
      (schedScan.missed ? '<p class="banner danger">🔴 ' + esc(t('sched_status_missed')) + '</p>' :
        schedScan.due ? '<p class="banner">🟡 ' + esc(t('sched_status_due')) + '</p>' :
        '<p>🟢 ' + esc(t('sched_status_' + schedScan.status)) + '</p>') +
      '<div class="stats">' + opsStat(schedScan.nextRun ? new Date(schedScan.nextRun).toLocaleString() : '—', t('sched_scan_next')) +
      opsStat(schedScan.lastSuccess ? new Date(schedScan.lastSuccess).toLocaleString() : '—', t('sched_last_success')) +
      opsStat(esc(t('sched_intensity_' + schedScan.intensity)), t('sched_intensity')) +
      opsStat(schedScan.retry.intervalMinutes + ' / ' + schedScan.retry.max, t('sched_retry')) + '</div>' +
      '<div class="grid2"><label>' + esc(t('sched_scan_scope')) + '<select id="schedScope">' +
      SP.SCAN_SCOPES.map(function (x) {
        return '<option value="' + x + '"' + (schedScan.scope === x ? ' selected' : '') + '>' +
          esc(t('sched_scope_' + x)) + '</option>';
      }).join('') + '</select></label>' +
      '<label>' + esc(t('sched_scope_id')) + '<select id="schedScopeId"><option value="">—</option>' +
      state.rooms.map(function (r) {
        return '<option value="' + esc(r.id) + '"' + (schedScan.scopeId === r.id ? ' selected' : '') +
          '>' + esc(r.name) + '</option>';
      }).join('') + SP.networkReview(state).rows.map(function (r) {
        return '<option value="' + esc(r.id) + '"' + (schedScan.scopeId === r.id ? ' selected' : '') +
          '>' + esc(r.name) + '</option>';
      }).join('') + SP.networkReview(state).ssidMapping.map(function (r) {
        return '<option value="' + esc(r.ssid) + '"' + (schedScan.scopeId === r.ssid ? ' selected' : '') +
          '>SSID ' + esc(r.ssid) + '</option>';
      }).join('') + vlan.rows.map(function (r) {
        return '<option value="' + esc(r.id) + '"' + (String(schedScan.scopeId) === String(r.id) ? ' selected' : '') +
          '>VLAN ' + esc(r.id) + ' ' + esc(r.name) + '</option>';
      }).join('') + '</select></label></div>' +
      '<button class="btn primary big" id="schedRunNow" type="button">' + esc(t('sched_run_now')) + '</button>' +
      '<button class="btn" id="schedNoticeCopy" type="button">' + esc(t('sched_notice_copy')) + '</button>' +
      '<p class="muted">' + esc(t('sched_after')) + '</p>' +
      '<details' + (adv ? ' open' : '') + '><summary>' + esc(t('sched_records')) + ' · ' + esc(t('sched_trend')) + '</summary>' +
      (schedScan.records.length ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('sched_last_success')) +
        '</th><th>' + esc(t('sched_scan_scope')) + '</th><th>' + esc(t('score_title')) + '</th><th>' +
        esc(t('findings_count')) + '</th></tr></thead><tbody>' + schedScan.records.map(function (r) {
          return '<tr><td>' + esc(new Date(r.finishedAt).toLocaleString()) + '</td><td>' +
            esc(t('sched_scope_' + r.scope)) + ' ' + esc(r.scopeId || '') + '</td><td>' +
            (r.score === null ? '—' : r.score) + '</td><td>' + r.findings + '</td></tr>';
        }).join('') + '</tbody></table></div>' : '<p>' + esc(t('ops_none')) + '</p>') +
      '</details></div>';

    /* Smart pop-up settings */
    var popup = SP.popupDecision(state);
    html += '<div class="card"><h2>' + esc(t('popup_title')) + '</h2><p class="muted">' + esc(t('popup_no_ads')) +
      '</p><label class="check"><input type="checkbox" id="popupEnabled"' +
      (state.popupSettings.enabled ? ' checked' : '') + '> ' + esc(t('popup_enabled')) + '</label>' +
      '<div class="grid2">' + SP.POPUP_CATEGORIES.map(function (cat) {
        return '<label class="check"><input type="checkbox" data-popup-cat="' + cat + '"' +
          (state.popupSettings.categories[cat] !== false ? ' checked' : '') + '> ' +
          esc(t('popup_cat_' + cat)) + '</label>';
      }).join('') + '</div><div class="grid2">' +
      '<label>' + esc(t('popup_quiet')) + '<select id="popupQuiet">' +
      Object.keys(SP.QUIET_TEMPLATES).map(function (q) {
        return '<option value="' + q + '"' + (state.popupSettings.quietTemplate === q ? ' selected' : '') +
          '>' + esc(t('quiet_' + q)) + '</option>';
      }).join('') + '</select></label>' +
      '<label>' + esc(t('popup_snooze_minutes')) + '<input type="number" id="popupSnooze" min="15" max="10080" value="' +
      state.popupSettings.snoozeMinutes + '"></label>' +
      '<label>' + esc(t('popup_daily_cap')) + '<input type="number" id="popupCap" min="0" max="20" value="' +
      state.popupSettings.dailyCap + '"></label></div>' +
      '<label class="check"><input type="checkbox" id="popupLowStimulus"' +
      (state.popupSettings.lowStimulusOnlyBell ? ' checked' : '') + '> ' + esc(t('popup_low_stimulus')) + '</label>' +
      '<p>' + esc(t('popup_bell')) + '：' + popup.bell.length + '</p></div>';

    /* Schedule presets first in general mode; fine tuning in details. */
    html += '<div class="card"><h2>' + esc(t('sched_title')) + '</h2><p>' + esc(t('sched_desc')) + '</p>' +
      '<p class="muted">' + esc(t('sched_offpeak')) + ': ' + esc(SP.OFFPEAK_TEMPLATES[state.orgType] || '23:00') +
      ' · ' + esc(t('sched_browser_note')) + '</p><div class="roomgrid">' +
      ['saver', 'balanced', 'realtime'].map(function (preset) {
        return '<button class="btn roomcard' + (sched.preset === preset ? ' primary' : '') +
          '" data-sched-preset="' + preset + '" type="button"><strong>' +
          esc(t('sched_preset_' + preset)) + '</strong><br>' +
          (preset === 'saver' ? '128 KB/s · 1' : preset === 'realtime' ? '2048 KB/s · 4' : '512 KB/s · 2') +
          '</button>';
      }).join('') + '</div>' +
      '<div class="tablewrap"><table><thead><tr><th>' + esc(t('sched_title')) + '</th><th>' +
      esc(t('sched_next')) + '</th><th>' + esc(t('sched_last')) + '</th></tr></thead><tbody>' +
      preview.map(function (row) {
        return '<tr><td>' + esc(t('sched_task_' + row.id)) + '<br><span class="muted">' +
          esc(t('sched_freq_' + row.freq)) + ' ' + esc(row.time || '') + '</span></td><td>' +
          esc(row.next ? new Date(row.next).toLocaleString() : t('sched_freq_manual')) + '</td><td>' +
          esc(row.lastResult || row.lastRun || t('sched_last_none')) + '</td></tr>';
      }).join('') + '</tbody></table></div>' +
      '<details' + (adv ? ' open' : '') + '><summary>' + esc(t('mode_advanced')) + ' · ' + esc(t('sched_rate')) + '</summary>' +
      SP.SCHEDULE_TASKS.map(function (id) {
        var task = sched.tasks[id];
        return '<div class="grid2"><div class="field"><label>' + esc(t('sched_task_' + id)) + '</label>' +
          '<select data-sched-task="' + id + '" data-sched-field="freq">' +
          ['hourly', 'daily', 'weekly', 'monthly', 'manual'].map(function (f) {
            return '<option value="' + f + '"' + (task.freq === f ? ' selected' : '') + '>' +
              esc(t('sched_freq_' + f)) + '</option>';
          }).join('') + '</select></div>' +
          '<div class="field"><label>' + esc(t('sched_time')) + '</label><input type="time" data-sched-task="' + id +
          '" data-sched-field="time" value="' + esc(task.time || '23:00') + '"></div>' +
          '<div class="field"><label>' + esc(t('sched_weekday')) + '</label><input type="number" min="0" max="6" data-sched-task="' + id +
          '" data-sched-field="weekday" value="' + esc(task.weekday) + '"></div>' +
          '<div class="field"><label>' + esc(t('sched_jitter')) + '</label><input type="number" min="0" max="120" data-sched-task="' + id +
          '" data-sched-field="jitterMinutes" value="' + esc(task.jitterMinutes || 0) + '"></div></div>' +
          '<label class="check"><input type="checkbox" data-sched-task="' + id + '" data-sched-field="enabled"' +
          (task.enabled !== false ? ' checked' : '') + '> ' + esc(t('sched_enabled')) + '</label>';
      }).join('') +
      '<h3>' + esc(t('sched_rate')) + '</h3><p class="banner">' + esc(t('sched_rate_limit_note')) + '</p><div class="grid2">' +
      '<div class="field"><label>' + esc(t('sched_download')) + '</label><input type="number" min="16" max="10240" data-sched-rate="downloadKBps" value="' + sched.rate.downloadKBps + '"></div>' +
      '<div class="field"><label>' + esc(t('sched_concurrency')) + '</label><input type="number" min="1" max="8" data-sched-rate="concurrency" value="' + sched.rate.concurrency + '"></div>' +
      '<div class="field"><label>' + esc(t('sched_intensity')) + '</label><select data-sched-rate="scanIntensity">' +
      ['gentle', 'standard', 'fast'].map(function (x) {
        return '<option value="' + x + '"' + (sched.rate.scanIntensity === x ? ' selected' : '') + '>' +
          esc(t('sched_intensity_' + x)) + '</option>';
      }).join('') + '</select></div>' +
      '<div class="field"><label>' + esc(t('sched_retry_interval')) + '</label><input type="number" min="1" max="1440" data-sched-rate="retryIntervalMin" value="' + sched.rate.retryIntervalMin + '"></div>' +
      '<div class="field"><label>' + esc(t('sched_retry_max')) + '</label><input type="number" min="0" max="10" data-sched-rate="retryMax" value="' + sched.rate.retryMax + '"></div></div>' +
      '<h4>' + esc(t('sched_source_interval')) + '</h4><div class="grid2">' +
      ['nvd', 'kev', 'epss', 'hkcert'].map(function (src) {
        return '<div class="field"><label>' + esc(src.toUpperCase()) + '</label>' +
          '<input type="number" min="1" data-sched-source="' + src + '" value="' +
          sched.rate.sourceIntervalSec[src] + '"></div>';
      }).join('') + '</div></details>' +
      '<button class="btn" id="schedExport" type="button">' + esc(t('sched_export')) + '</button>' +
      '<button class="btn" id="schedImportBtn" type="button">' + esc(t('sched_import')) + '</button>' +
      '<input type="file" id="schedFile" accept=".json,application/json" hidden></div>';

    /* VLAN */
    html += '<div class="card"><h2>' + esc(t('vlan_title')) + '</h2><p>' + esc(t('vlan_desc')) + '</p>' +
      '<p class="banner">' + esc(t('vlan_boundary')) + '</p>' +
      (vlan.rows.length ? '<div class="tablewrap"><table><thead><tr><th>VLAN</th><th>' + esc(t('vlan_subnet')) +
        '</th><th>' + esc(t('room_devices')) + '</th><th>' + esc(t('ops_coverage')) + '</th><th>' +
        esc(t('room_score')) + '</th><th>' + esc(t('vlan_collector')) + '</th></tr></thead><tbody>' +
        vlan.rows.map(function (r) {
          return '<tr><td><strong>' + esc(r.id) + ' ' + esc(r.name) + '</strong><br>' + esc(r.purpose) +
            '</td><td>' + esc(r.subnet) + '</td><td>' + r.assetCount + '</td><td>' +
            (r.coveragePct === null ? '—' : r.coveragePct + '%') + '</td><td>' +
            (r.score === null ? '—' : r.score) + '</td><td>' +
            (r.uncovered ? '🔴 ' + esc(t('vlan_uncovered')) + '<br>' + esc(t('vlan_how_join')) : '🟢') +
            '</td></tr>';
        }).join('') + '</tbody></table></div>' : '<p>' + esc(t('ops_none')) + '</p>') +
      '<p>' + esc(t('vlan_unassigned')) + ': ' + esc(vlan.unassigned.join(', ') || '—') + '</p>' +
      '<h3>' + esc(t('vlan_checklist')) + '</h3><ul>' + vlan.checklist.map(function (c) {
        return '<li>' + (c.ok ? '🟢' : '🟡') + ' ' + esc(t('vlan_check_' + c.id)) + '</li>';
      }).join('') + '</ul>' +
      '<h3>' + esc(t('vlan_rules')) + '</h3>' +
      (vlan.rules.length ? '<ul>' + vlan.rules.map(function (r) {
        return '<li>VLAN ' + esc(r.fromVlan) + ' → VLAN ' + esc(r.toVlan) + ' · ' + esc(r.action) +
          (r.issue ? ' <span class="tag high">' + esc(t('vlan_undeclared_rule')) + '</span>' : ' 🟢') +
          (r.note ? ' · ' + esc(r.note) : '') + '</li>';
      }).join('') + '</ul>' : '<p>' + esc(t('ops_none')) + '</p>') +
      '<details' + (adv ? ' open' : '') + '><summary>' + esc(t('vlan_add')) + ' / ' + esc(t('vlan_rule_add')) + '</summary>' +
      '<form id="vlanForm"><div class="grid2">' +
      '<label>' + esc(t('vlan_id')) + '<input name="id" required inputmode="numeric"></label>' +
      '<label>' + esc(t('vlan_name')) + '<input name="name"></label>' +
      '<label>' + esc(t('vlan_subnet')) + '<input name="subnet" placeholder="10.10.10.0/24"></label>' +
      '<label>' + esc(t('vlan_purpose')) + '<input name="purpose" placeholder="server/staff/guest/iot"></label></div>' +
      '<label class="check"><input type="checkbox" name="collector"> ' + esc(t('vlan_collector')) + '</label>' +
      '<button class="btn primary" type="submit">' + esc(t('vlan_add')) + '</button></form>' +
      '<form id="vlanRuleForm"><div class="grid2">' +
      '<label>' + esc(t('vlan_rule_from')) + '<input name="fromVlan" required></label>' +
      '<label>' + esc(t('vlan_rule_to')) + '<input name="toVlan" required></label>' +
      '<label>' + esc(t('vlan_rule_action')) + '<select name="action"><option>allow</option><option>deny</option></select></label></div>' +
      '<label class="check"><input type="checkbox" name="declared"> ' + esc(t('vlan_rule_declared')) + '</label>' +
      '<button class="btn primary" type="submit">' + esc(t('vlan_rule_add')) + '</button></form></details>' +
      '<button class="btn" id="vlanTemplateBtn" type="button">' + esc(t('vlan_template')) + '</button>' +
      '<button class="btn" id="vlanImportBtn" type="button">' + esc(t('vlan_import')) + '</button>' +
      '<input type="file" id="vlanFile" accept=".csv,text/csv" hidden></div>';

    /* Virtualization */
    html += '<div class="card"><h2>' + esc(t('virt_title')) + '</h2><p>' + esc(t('virt_desc')) + '</p>' +
      '<p class="banner">' + esc(t('virt_snapshot_note')) + ' ' + esc(t('virt_mgmt_note')) + '</p>' +
      '<div class="stats">' + opsStat(virt.hostCount, t('virt_hosts')) + opsStat(virt.vmCount, t('virt_vms')) +
      opsStat(virt.vdiCount, t('type_vdi')) + opsStat(virt.containerCount, t('virt_containers')) +
      opsStat(virt.unclaimed.length, t('virt_flag_unclaimed')) +
      opsStat(virt.oldSnapshots.length, t('virt_flag_snapshot_old')) + '</div>' +
      '<h3>' + esc(t('virt_hosts')) + '</h3>' +
      (virt.hosts.length ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('col_name')) + '</th><th>' +
        esc(t('virt_hypervisor')) + '</th><th>' + esc(t('virt_support_until')) + '</th><th>VM</th><th>' +
        esc(t('ops_flags')) + '</th></tr></thead><tbody>' + virt.hosts.map(function (h) {
          return '<tr><td><strong>' + esc(h.name) + '</strong><br>VLAN ' + esc(h.vlanId || '—') +
            '</td><td>' + esc(h.hypervisor) + ' ' + esc(h.hypervisorVersion) + '</td><td>' +
            esc(h.supportUntil || '—') + '</td><td>' + h.vmCount + ' (' + h.criticalVmCount + ' ' +
            esc(t('virt_critical_vms')) + ')</td><td>' + flagTags(h.flags, 'virt_flag_') + '</td></tr>';
        }).join('') + '</tbody></table></div>' : '<p>' + esc(t('ops_none')) + '</p>') +
      (virt.singleHostRisk.length ? '<p class="banner">' + esc(t('virt_single_host_note')) + '</p>' : '') +
      '<h3>' + esc(t('virt_vms')) + ' · ' + esc(t('virt_sprawl')) + '</h3>' +
      (virt.vms.length ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('col_name')) + '</th><th>' +
        esc(t('virt_host')) + '</th><th>VLAN / ' + esc(t('virt_portgroup')) + '</th><th>' +
        esc(t('virt_snapshot_age')) + '</th><th>' + esc(t('virt_backup')) + '</th><th>' +
        esc(t('ops_flags')) + '</th></tr></thead><tbody>' + virt.vms.map(function (v) {
          return '<tr><td><strong>' + esc(v.name) + '</strong><br>' + esc(t('type_' + v.type)) + ' · ' +
            esc(v.powerState || '—') + ' · ' + esc(v.owner || t('virt_flag_unclaimed')) + '</td><td>' +
            esc(v.hostName || '—') + '</td><td>VLAN ' + esc(v.vlanId || '—') + '<br>' +
            esc([v.vswitch, v.portGroup].filter(Boolean).join(' / ')) + '</td><td>' +
            (v.snapshotAgeDays == null ? '—' : v.snapshotAgeDays) + '</td><td>' +
            (v.backupScheduled === true ? '🟢 ' + esc(v.lastBackup || '') :
              v.backupScheduled === false ? '🔴' : '—') + '</td><td>' +
            flagTags(v.flags, 'virt_flag_') + '</td></tr>';
        }).join('') + '</tbody></table></div>' : '<p>' + esc(t('ops_none')) + '</p>') +
      '<h3>' + esc(t('virt_containers')) + '</h3>' +
      (virt.containers.length ? '<ul>' + virt.containers.map(function (c) {
        return '<li><strong>' + esc(c.name) + '</strong> · ' + esc(c.image) + ' · ' +
          esc(t('virt_image_age')) + ' ' + (c.imageAgeDays == null ? '—' : c.imageAgeDays) + ' ' +
          flagTags(c.flags, 'virt_flag_') + '</li>';
      }).join('') + '</ul>' : '<p>' + esc(t('ops_none')) + '</p>') +
      '<p class="muted">' + esc(t('virt_api_guide')) + '</p>' +
      '<button class="btn primary" id="virtImportBtn" type="button">' + esc(t('virt_import')) + '</button>' +
      '<input type="file" id="virtFile" accept=".csv,.json,text/csv,application/json" hidden>' +
      '<div>' + ['hyperv', 'vmware', 'proxmox', 'xcpng', 'container'].map(function (kind) {
        return '<button class="btn" data-virt-template="' + kind + '" type="button">' +
          esc(t('virt_template_' + kind)) + '</button>';
      }).join('') + '</div></div>';

    /* Accuracy + SLA */
    html += '<div class="card"><h2>' + esc(t('ops_coverage')) + ' / ' + esc(t('ops_sla')) + '</h2>' +
      '<div class="stats">' + opsStat(cov.covered + '/' + cov.total, t('ops_covered')) +
      opsStat(cov.uncovered, t('ops_uncovered')) +
      opsStat(sla.patchRate === null ? '—' : sla.patchRate + '%', t('ops_patch_rate')) +
      opsStat(exc.expired.length + '/' + exc.expiringSoon.length, t('ops_exceptions')) + '</div>' +
      '<p>' + esc(t('ops_uncovered')) + ': ' + esc(cov.uncoveredNames.join(', ') || '—') + '</p>' +
      '<h3>' + esc(t('ops_rescan')) + '</h3><p>' + (rescan.available ?
        esc(t('ops_new')) + ' ' + rescan.newCount + ' · ' + esc(t('ops_fixed')) + ' ' + rescan.fixedCount +
        ' · ' + esc(t('ops_persistent')) + ' ' + rescan.persistentCount : esc(t('ops_rescan_need'))) + '</p>' +
      '<h3>' + esc(t('ops_confidence')) + '</h3><ul>' + topFindings.slice(0, 5).map(function (f) {
        var a = assetById(f.assetId);
        var c = SP.findingConfidence(f, a);
        return '<li>' + esc(findingTitle(f)) + (a ? ' — ' + esc(a.name) : '') + ': <strong>' +
          c.score + '</strong> (' + esc(c.level) + ')</li>';
      }).join('') + '</ul>' +
      '<h3>' + esc(t('ops_exceptions')) + '</h3><p>' + esc(t('ops_exp_expired')) + ': ' + exc.expired.length +
      ' · ' + esc(t('ops_exp_soon')) + ': ' + exc.expiringSoon.length + '</p>' +
      '<h3>' + esc(t('ops_sla')) + '</h3><p class="muted">' + esc(t('ops_sla_desc')) + '</p><div class="grid2">' +
      ['critical', 'high', 'medium', 'low'].map(function (sev) {
        return '<div class="field"><label>' + esc(t('sev_' + sev)) + ' · ' + esc(t('ops_sla_days')) +
          '</label><input type="number" min="1" max="730" data-sla-days="' + sev + '" value="' +
          sla.days[sev] + '"></div>';
      }).join('') + '</div>' +
      (sla.overdue.length ? '<ul>' + sla.overdue.slice(0, 10).map(function (r) {
        return '<li>🔴 [' + esc(t('sev_' + r.severity)) + '] ' + esc(r.code) + ' — ' + esc(r.assetName) +
          ' · ' + esc(t('ops_due')) + ' ' + esc(r.due) + ' · ' + esc(r.owner || t('ops_owner')) + '</li>';
      }).join('') + '</ul>' : '<p>🟢 ' + esc(t('ops_none')) + '</p>') +
      '<p class="muted">' + esc(t('rep_trend')) + ': ' + sla.trend.map(function (x) {
        return esc(x.date) + '=' + esc(x.score == null ? '—' : x.score);
      }).join(' · ') + '</p></div>';

    /* Discovery/shadow + exposure + SBOM */
    html += '<div class="card"><h2>' + esc(t('ops_discovery')) + '</h2>' +
      '<p>' + esc(t('ops_new_devices')) + ': ' + disc.newDevices.length + ' · ' + esc(t('ops_shadow')) +
      ': ' + disc.shadowIt.length + ' (' + esc(t('ops_unapproved')) + ' ' + disc.unapprovedShadow.length + ')</p>' +
      (disc.shadowIt.length ? '<ul>' + disc.shadowIt.map(function (x) {
        return '<li>' + (x.approved ? '🟢' : '🔴') + ' ' + esc(x.name) + ' · ' + esc(x.kind) +
          ' · ' + esc(x.owner || '—') + ' · ' + esc(t(x.approved ? 'ops_approved' : 'ops_unapproved')) + '</li>';
      }).join('') + '</ul>' : '') +
      '<form id="shadowForm"><div class="grid2"><label>' + esc(t('ops_shadow_name')) +
      '<input name="name" required></label><label>' + esc(t('ops_shadow_kind')) +
      '<input name="kind" value="cloud"></label><label>' + esc(t('ops_shadow_owner')) +
      '<input name="owner"></label></div><label class="check"><input type="checkbox" name="approved"> ' +
      esc(t('ops_shadow_approved_chk')) + '</label><button class="btn primary" type="submit">' +
      esc(t('ops_shadow_add')) + '</button></form></div>';

    html += '<div class="card"><h2>' + esc(t('ops_exposure')) + '</h2><p class="muted">' +
      esc(t('ops_exposure_desc')) + '</p>' +
      (expo.rows.length ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('ops_domain')) +
        '</th><th>' + esc(t('exp_ssl_days')) + '</th><th>SPF/DKIM/DMARC</th><th>' +
        esc(t('exp_issues')) + '</th></tr></thead><tbody>' + expo.rows.map(function (r) {
          return '<tr><td><strong>' + esc(r.domain) + '</strong><br>' + esc(t('ops_public_ports')) +
            ': ' + esc((r.publicPorts || []).join(', ')) + '</td><td>' +
            (r.sslDays === null ? '—' : r.sslDays) + '<br>' + esc(r.sslExpires) + '</td><td>' +
            [r.spf, r.dkim, r.dmarc].map(function (x) { return x ? '🟢' : '🔴'; }).join(' ') +
            '</td><td>' + r.issues.map(function (i) {
              return '<span class="tag high">' + esc(t('exp_issue_' + i)) + '</span>';
            }).join(' ') + '</td></tr>';
        }).join('') + '</tbody></table></div>' : '<p>' + esc(t('ops_none')) + '</p>') +
      '<ul><li>' + esc(t('exp_guide_ssl')) + '</li><li>' + esc(t('exp_guide_dns')) +
      '</li><li>' + esc(t('exp_guide_ports')) + '</li></ul>' +
      '<form id="domainForm"><div class="grid2"><label>' + esc(t('ops_domain')) +
      '<input name="domain" required placeholder="example.edu.hk"></label><label>' +
      esc(t('ops_ssl_expires')) + '<input name="sslExpires" type="date"></label><label>' +
      esc(t('ops_public_ports')) + '<input name="publicPorts" placeholder="443,8443"></label><label>' +
      esc(t('ops_declared_ports')) + '<input name="declaredPorts" placeholder="443"></label></div>' +
      ['spf', 'dkim', 'dmarc'].map(function (k) {
        return '<label class="check"><input type="checkbox" name="' + k + '"> ' + esc(t('exp_' + k)) + '</label>';
      }).join('') + '<button class="btn primary" type="submit">' + esc(t('ops_domain_add')) + '</button></form></div>';

    var precise = SP.matchSoftwareVulns(state.software, state.vulns);
    html += '<div class="card"><h2>' + esc(t('ops_sbom')) + '</h2><p class="muted">' + esc(t('ops_sbom_desc')) +
      '</p><div class="stats">' + opsStat(sbom.total, t('ops_software')) +
      opsStat(sbom.flagged.length, t('ops_flagged')) + opsStat(precise.length, t('intel_confidence')) + '</div>' +
      (sbom.rows.length ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('ops_software')) +
        '</th><th>' + esc(t('ops_version')) + '</th><th>' + esc(t('ops_asset')) + '</th><th>' +
        esc(t('ops_flags')) + '</th></tr></thead><tbody>' + sbom.rows.slice(0, 30).map(function (r) {
          return '<tr><td>' + esc(r.name) + '</td><td>' + esc(r.version) + '</td><td>' +
            esc((assetById(r.assetId) || {}).name || r.assetId) + '</td><td>' +
            r.flags.map(function (f) { return '<span class="tag high">' + esc(t('sbom_flag_' + f)) + '</span>'; }).join(' ') +
            (r.vulnIds.length ? '<br>' + esc(r.vulnIds.join(', ')) : '') + '</td></tr>';
        }).join('') + '</tbody></table></div>' : '<p>' + esc(t('ops_none')) + '</p>') +
      '<button class="btn primary" id="sbomImportBtn" type="button">' + esc(t('ops_sbom_import')) + '</button>' +
      '<input type="file" id="sbomFile" accept=".csv,text/csv" hidden></div>';

    /* Weekly summary + search/bulk + shortcuts */
    html += '<div class="card"><h2>' + esc(t('ops_notify')) + '</h2><p class="muted">' + esc(t('ops_notify_desc')) +
      '</p><div class="stats">' + opsStat(weekly.score === null ? '—' : weekly.score, t('score_label')) +
      opsStat(weekly.openFindings, t('findings_count')) + opsStat(weekly.overdue, t('ops_overdue')) +
      opsStat(weekly.backupOverdue, t('guard_overdue')) + '</div>' +
      '<button class="btn primary" id="weeklyGen" type="button">' + esc(t('ops_weekly_gen')) + '</button>' +
      '<button class="btn" id="weeklyCopy" type="button">' + esc(t('ops_copy')) + '</button>' +
      '<button class="btn" id="weeklyPrint" type="button">' + esc(t('ops_print')) + '</button>' +
      '<div class="field"><label>' + esc(t('ops_weekly_text')) + '</label>' +
      '<textarea id="weeklyText" rows="9" style="width:100%">' + esc(weeklyText) + '</textarea></div></div>';

    html += '<div class="card"><h2>' + esc(t('ops_search')) + '</h2>' +
      '<div class="field"><label>' + esc(t('ops_search')) + '</label><input type="search" id="opsSearch" value="' +
      esc(opsQuery) + '" placeholder="' + esc(t('ops_search_ph')) + '"></div>' +
      '<p class="muted">' + esc(t('ops_total')) + ': ' + found.total + ' · ' + esc(t('ops_page')) + ' ' +
      found.page + '/' + found.pages + '</p>' +
      '<button class="btn" id="opsPrev" type="button"' + (found.page <= 1 ? ' disabled' : '') + '>' + esc(t('ops_prev')) + '</button>' +
      '<button class="btn" id="opsNext" type="button"' + (found.page >= found.pages ? ' disabled' : '') + '>' + esc(t('ops_next')) + '</button>' +
      assetTable(adv, found.items) +
      '<h3>' + esc(t('ops_bulk_owner')) + '</h3><p class="muted">' + esc(t('ops_bulk_hint')) + '</p>' +
      '<div class="grid2"><div class="field"><label>' + esc(t('ops_owner')) +
      '<input type="text" id="bulkOwner"></label></div><div class="field"><label>' + esc(t('ops_bulk_due')) +
      '<input type="date" id="bulkDue"></label></div></div>' +
      sla.rows.filter(function (r) { return !r.done; }).slice(0, 20).map(function (r) {
        return '<label class="check"><input type="checkbox" data-bulk-sig="' + esc(r.signature) + '"> <span>[' +
          esc(t('sev_' + r.severity)) + '] ' + esc(r.code) + ' — ' + esc(r.assetName) + ' · ' +
          esc(t('ops_due')) + ' ' + esc(r.due) + '</span></label>';
      }).join('') +
      '<button class="btn primary" id="bulkApply" type="button">' + esc(t('ops_bulk_apply')) + '</button>' +
      '<h3>' + esc(t('ops_shortcuts')) + '</h3><ul>' + SP.SHORTCUTS.map(function (x) {
        return '<li><strong>' + esc(x.keys) + '</strong> — ' + esc(t(x.actionKey)) + '</li>';
      }).join('') + '</ul></div>';

    /* Vulnerability DB freshness dashboard + import */
    html += intelDashCard(adv) +
      '<div class="card"><h3>' + esc(t('intel_import')) + '</h3><p class="muted">' + esc(t('intel_import_desc')) + '</p>' +
      '<button class="btn primary" id="intelImportBtn" type="button">' + esc(t('intel_import')) + '</button>' +
      '<input type="file" id="intelFile" accept=".json,.csv,.xml,.rss,application/json,text/csv,text/xml" hidden>' +
      '<button class="btn" id="intelPackExport" type="button">' + esc(t('intel_offline_export')) + '</button>' +
      '<button class="btn" id="intelPackImportBtn" type="button">' + esc(t('intel_pack_import')) + '</button>' +
      '<input type="file" id="intelPackFile" accept=".json,application/json" hidden></div>';
    html += vendorCard() + networkScheduleCard() + ops18Cards();
    return html;
  }
  function mergeAssets(incoming) {
    var added = 0, changed = 0;
    (incoming || []).forEach(function (a) {
      var i = state.assets.findIndex(function (x) { return x.id === a.id; });
      if (i >= 0) {
        if (!a.roomId && state.assets[i].roomId) a.roomId = state.assets[i].roomId;
        state.assets[i] = a; changed++;
      } else { state.assets.push(a); added++; }
    });
    state.diagrams = {};
    return { added: added, changed: changed };
  }
  function intelSourceId(vulns, fallback) {
    var src = ((vulns && vulns[0] && vulns[0].source) || fallback || '').toLowerCase();
    if (src.indexOf('kev') >= 0) return 'kev';
    if (src.indexOf('nvd') >= 0) return 'nvd';
    if (src.indexOf('osv') >= 0) return 'osv';
    if (src.indexOf('github') >= 0) return 'ghsa';
    if (src.indexOf('msrc') >= 0 || src.indexOf('microsoft') >= 0) return 'msrc';
    if (src.indexOf('ubuntu') >= 0) return 'ubuntu';
    if (src.indexOf('red hat') >= 0 || src.indexOf('csaf') >= 0) return 'redhat';
    if (src.indexOf('hkcert') >= 0) return 'hkcert';
    return fallback || 'scanner';
  }
  function importIntelText(text, filename) {
    ensureOps();
    var name = String(filename || '').toLowerCase();
    var trimmed = String(text || '').trim();
    var incoming = null, sourceId = '';
    if (/epss/.test(name) || /^#.*epss/i.test(trimmed) || /^cve\s*,\s*epss/i.test(trimmed)) {
      var map = SP.parseEPSS(text);
      state.vulns = SP.applyEPSS(state.vulns, map);
      SP.applyIntelUpdate(state, 'epss', { epssMap: map, count: Object.keys(map).length });
      return { added: 0, merged: Object.keys(map).length, total: state.vulns.length };
    }
    if (trimmed[0] === '<') {
      if (/hkcert|<rss|<channel/i.test(trimmed)) { incoming = SP.parseHKCERTRss(text); sourceId = 'hkcert'; }
      else incoming = SP.parseScannerReport(text, filename);
    } else if (/\.csv$/i.test(name)) {
      incoming = SP.parseScannerReport(text, filename);
    } else {
      var json = JSON.parse(text);
      if (json && json.kind === 'intel-offline-pack') return SP.importIntelPack(state, json);
      if (json && Array.isArray(json.vulnerabilities) && json.vulnerabilities[0] && json.vulnerabilities[0].cveID) {
        incoming = SP.parseKEV(json); sourceId = 'kev';
      } else if (json && Array.isArray(json.vulnerabilities) && json.vulnerabilities[0] && json.vulnerabilities[0].cve) {
        incoming = SP.parseNVD(json); sourceId = 'nvd';
      } else if (json && json.Vulnerability) { incoming = SP.parseMSRC(json); sourceId = 'msrc'; }
      else if (json && json.document && json.vulnerabilities) { incoming = SP.parseCSAF(json); sourceId = 'redhat'; }
      else if (json && ((json.data && json.data.securityAdvisories) || json.advisories)) {
        incoming = SP.parseGHSA(json); sourceId = 'ghsa';
      } else if (json && json.data && json.data.affected_items) incoming = SP.parseWazuhJSON(json);
      else if (json && (json.vulns || (Array.isArray(json) && json[0] && (json[0].affected || json[0].aliases)))) {
        incoming = SP.parseOSV(json); sourceId = 'osv';
      } else if (json && Array.isArray(json.data) && json.data[0] && json.data[0].epss != null) {
        var emap = SP.parseEPSS(json);
        state.vulns = SP.applyEPSS(state.vulns, emap);
        SP.applyIntelUpdate(state, 'epss', { epssMap: emap, count: Object.keys(emap).length });
        return { added: 0, merged: Object.keys(emap).length, total: state.vulns.length };
      } else incoming = SP.parseScannerReport(text, filename);
    }
    sourceId = intelSourceId(incoming, sourceId);
    if (SP.VULN_SOURCE_REGISTRY.some(function (x) { return x.id === sourceId; })) {
      var applied = SP.applyIntelUpdate(state, sourceId,
        { vulns: incoming || [], count: (incoming || []).length });
      return { added: applied.added, merged: applied.merged, total: state.vulns.length };
    }
    var result = SP.mergeVulns(state.vulns, incoming || []);
    state.vulns = result.vulns;
    SP.addLog(state, { category: 'import', action: 'intel_import', actor: 'admin',
      result: 'success', detail: sourceId + ' +' + result.added, source: 'intel_import' });
    return result;
  }
  function bindOps() {
    ensureOps();
    Array.prototype.forEach.call(document.querySelectorAll('[data-score-weight]'), function (el) {
      el.addEventListener('change', function () {
        state.scoreWeights = state.scoreWeights || {};
        state.scoreWeights[el.getAttribute('data-score-weight')] = Number(el.value);
        render();
      });
    });
    var schedScope = $('schedScope'), schedScopeId = $('schedScopeId');
    if (schedScope) schedScope.addEventListener('change', function () {
      state.scheduledScan.scope = schedScope.value; render();
    });
    if (schedScopeId) schedScopeId.addEventListener('change', function () {
      state.scheduledScan.scopeId = schedScopeId.value; render();
    });
    var runNow = $('schedRunNow');
    if (runNow) runNow.addEventListener('click', function () {
      var result = SP.runScheduledScan(state, { trigger: state.sync.mode === 'central' ? 'central' : 'standalone' });
      opsMsg = t('sched_status_ok') + ' · ' + t('score_title') + ' ' + result.record.score;
      render();
    });
    var noticeCopy = $('schedNoticeCopy');
    if (noticeCopy) noticeCopy.addEventListener('click', function () {
      var notice = SP.scanNoticeTemplate(state);
      var text = notice.lines.map(function (k) { return t(k); }).join('\n');
      if (navigator.clipboard) navigator.clipboard.writeText(text);
      opsMsg = t('ops_msg_ok'); render();
    });
    function popupBind(id, fn) { var el = $(id); if (el) el.addEventListener('change', function () { fn(el); render(); }); }
    popupBind('popupEnabled', function (el) { state.popupSettings.enabled = el.checked; });
    popupBind('popupQuiet', function (el) {
      state.popupSettings.quietTemplate = el.value;
      var q = SP.QUIET_TEMPLATES[el.value] || {};
      state.popupSettings.quietStart = q.start || ''; state.popupSettings.quietEnd = q.end || '';
    });
    popupBind('popupSnooze', function (el) { state.popupSettings.snoozeMinutes = Number(el.value); SP.ensurePopup(state); });
    popupBind('popupCap', function (el) { state.popupSettings.dailyCap = Number(el.value); SP.ensurePopup(state); });
    popupBind('popupLowStimulus', function (el) { state.popupSettings.lowStimulusOnlyBell = el.checked; });
    Array.prototype.forEach.call(document.querySelectorAll('[data-popup-cat]'), function (el) {
      el.addEventListener('change', function () {
        state.popupSettings.categories[el.getAttribute('data-popup-cat')] = el.checked; render();
      });
    });
    function on(id, event, fn) { var el = $(id); if (el) el.addEventListener(event, fn); }
    Array.prototype.forEach.call(document.querySelectorAll('[data-sched-preset]'), function (b) {
      b.addEventListener('click', function () {
        state.scheduleSettings = SP.applySchedulePreset(state.scheduleSettings,
          b.getAttribute('data-sched-preset'), state.orgType);
        opsMsg = t('ops_msg_ok'); render();
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-sched-task]'), function (el) {
      el.addEventListener('change', function () {
        var task = state.scheduleSettings.tasks[el.getAttribute('data-sched-task')];
        var field = el.getAttribute('data-sched-field');
        task[field] = field === 'enabled' ? el.checked :
          (field === 'weekday' || field === 'jitterMinutes') ? Number(el.value) : el.value;
        state.scheduleSettings = SP.clampScheduleSettings(state.scheduleSettings);
        state.scheduleSettings.preset = 'custom'; render();
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-sched-rate]'), function (el) {
      el.addEventListener('change', function () {
        var field = el.getAttribute('data-sched-rate');
        state.scheduleSettings.rate[field] = field === 'scanIntensity' ? el.value : Number(el.value);
        state.scheduleSettings = SP.clampScheduleSettings(state.scheduleSettings);
        state.scheduleSettings.preset = 'custom'; render();
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-sched-source]'), function (el) {
      el.addEventListener('change', function () {
        state.scheduleSettings.rate.sourceIntervalSec[el.getAttribute('data-sched-source')] = Number(el.value);
        state.scheduleSettings = SP.clampScheduleSettings(state.scheduleSettings);
        state.scheduleSettings.preset = 'custom'; opsMsg = t('sched_rate_limit_note'); render();
      });
    });
    on('schedExport', 'click', function () {
      download('shieldposture-schedule-settings.json',
        JSON.stringify(SP.exportScheduleSettings(state.scheduleSettings), null, 2), 'application/json');
    });
    on('schedImportBtn', 'click', function () { $('schedFile').click(); });
    on('schedFile', 'change', function () {
      var file = $('schedFile').files[0]; if (!file) return;
      file.text().then(function (text) {
        state.scheduleSettings = SP.importScheduleSettings(JSON.parse(text), state.orgType);
        opsMsg = t('ops_msg_ok'); render();
      }).catch(function () { opsMsg = t('ops_msg_fail'); render(); });
    });
    on('vlanForm', 'submit', function (ev) {
      ev.preventDefault(); var fd = new FormData(ev.target);
      var row = { id: String(fd.get('id')), name: fd.get('name') || '', subnet: fd.get('subnet') || '',
        purpose: fd.get('purpose') || '', collector: !!fd.get('collector') };
      var i = state.vlans.findIndex(function (x) { return String(x.id) === row.id; });
      if (i >= 0) state.vlans[i] = row; else state.vlans.push(row);
      opsMsg = t('ops_msg_ok'); render();
    });
    on('vlanRuleForm', 'submit', function (ev) {
      ev.preventDefault(); var fd = new FormData(ev.target);
      state.vlanRules.push({ fromVlan: fd.get('fromVlan'), toVlan: fd.get('toVlan'),
        action: fd.get('action'), declared: !!fd.get('declared') });
      opsMsg = t('ops_msg_ok'); render();
    });
    on('vlanTemplateBtn', 'click', function () {
      download('shieldposture-vlans.csv', SP.vlanTemplate(), 'text/csv');
    });
    on('vlanImportBtn', 'click', function () { $('vlanFile').click(); });
    on('vlanFile', 'change', function () {
      var file = $('vlanFile').files[0]; if (!file) return;
      file.text().then(function (text) {
        SP.parseVlanCSV(text).forEach(function (row) {
          var i = state.vlans.findIndex(function (x) { return String(x.id) === row.id; });
          if (i >= 0) state.vlans[i] = row; else state.vlans.push(row);
        });
        opsMsg = t('ops_msg_ok'); render();
      }).catch(function () { opsMsg = t('ops_msg_fail'); render(); });
    });
    on('virtImportBtn', 'click', function () { $('virtFile').click(); });
    on('virtFile', 'change', function () {
      var file = $('virtFile').files[0]; if (!file) return;
      file.text().then(function (text) {
        var result;
        if (/\.json$/i.test(file.name) || text.trim()[0] === '{' || text.trim()[0] === '[') {
          var parsed = SP.parseVirtualizationJSON(text);
          result = mergeAssets(parsed.assets);
          (parsed.vlans || []).forEach(function (row) {
            var i = state.vlans.findIndex(function (x) { return String(x.id) === String(row.id); });
            if (i >= 0) state.vlans[i] = row; else state.vlans.push(row);
          });
          state.vlanRules = state.vlanRules.concat(parsed.vlanRules || []);
        } else result = mergeAssets(SP.parseVirtualizationCSV(text));
        opsMsg = t('intel_import_result') + ': +' + result.added + ' / ' + result.changed;
        render();
      }).catch(function () { opsMsg = t('ops_msg_fail'); render(); });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-virt-template]'), function (b) {
      b.addEventListener('click', function () {
        var kind = b.getAttribute('data-virt-template');
        download('shieldposture-virtualization-' + kind + '.csv',
          SP.virtualizationTemplate(kind), 'text/csv');
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-sla-days]'), function (el) {
      el.addEventListener('change', function () {
        state.slaDays[el.getAttribute('data-sla-days')] =
          Math.max(1, Math.min(730, Number(el.value) || 30));
        render();
      });
    });
    on('shadowForm', 'submit', function (ev) {
      ev.preventDefault(); var fd = new FormData(ev.target);
      state.shadowIt.push({ name: fd.get('name'), kind: fd.get('kind') || 'cloud',
        owner: fd.get('owner') || '', approved: !!fd.get('approved') });
      render();
    });
    on('domainForm', 'submit', function (ev) {
      ev.preventDefault(); var fd = new FormData(ev.target);
      function ports(name) {
        return String(fd.get(name) || '').split(/[,;\s]+/).filter(Boolean).map(Number);
      }
      state.domains.push({ domain: fd.get('domain'), sslExpires: fd.get('sslExpires') || '',
        spf: !!fd.get('spf'), dkim: !!fd.get('dkim'), dmarc: !!fd.get('dmarc'),
        publicPorts: ports('publicPorts'), declaredPorts: ports('declaredPorts') });
      render();
    });
    on('sbomImportBtn', 'click', function () { $('sbomFile').click(); });
    on('sbomFile', 'change', function () {
      var file = $('sbomFile').files[0]; if (!file) return;
      file.text().then(function (text) {
        SP.parseSoftwareCSV(text).forEach(function (row) {
          var i = state.software.findIndex(function (x) { return x.id === row.id; });
          if (i >= 0) state.software[i] = row; else state.software.push(row);
        });
        opsMsg = t('ops_msg_ok'); render();
      }).catch(function () { opsMsg = t('ops_msg_fail'); render(); });
    });
    on('weeklyGen', 'click', function () {
      var w = SP.weeklySummary(state);
      weeklyText = [t('notify_subject'), t('score_label') + ': ' + (w.score === null ? '—' : w.score),
        t('ops_coverage') + ': ' + (w.coveragePct === null ? '—' : w.coveragePct + '%'),
        t('findings_count') + ': ' + w.openFindings,
        t('ops_overdue') + ': ' + w.overdue + ' · ' + t('ops_escalate') + ': ' + w.escalate,
        t('guard_overdue') + ': ' + w.backupOverdue,
        t('centre_incidents') + ': ' + w.openIncidents]
        .concat((w.top5 || []).map(function (x, i) {
          return (i + 1) + '. ' + findingTitle({ code: x.code, title: x.assetName }) + ' — ' + (x.assetName || '');
        })).join('\n');
      render();
    });
    on('weeklyCopy', 'click', function () {
      var el = $('weeklyText');
      if (el) {
        el.select();
        if (navigator.clipboard) navigator.clipboard.writeText(el.value);
        else document.execCommand('copy');
      }
      opsMsg = t('ops_msg_ok'); render();
    });
    on('weeklyPrint', 'click', function () {
      var area = document.getElementById('printArea');
      if (!area) { area = document.createElement('div'); area.id = 'printArea'; document.body.appendChild(area); }
      area.innerHTML = '<pre style="white-space:pre-wrap;font-family:sans-serif;line-height:1.7">' +
        esc($('weeklyText') ? $('weeklyText').value : weeklyText) + '</pre>';
      document.body.classList.add('printing'); window.print();
      setTimeout(function () { document.body.classList.remove('printing'); }, 500);
    });
    var search = $('opsSearch');
    if (search) search.addEventListener('input', function () {
      opsQuery = search.value; opsPage = 1; var pos = search.selectionStart; render();
      var next = $('opsSearch'); if (next) { next.focus(); next.setSelectionRange(pos, pos); }
    });
    on('opsPrev', 'click', function () { opsPage--; render(); });
    on('opsNext', 'click', function () { opsPage++; render(); });
    on('bulkApply', 'click', function () {
      var sigs = Array.prototype.map.call(
        document.querySelectorAll('[data-bulk-sig]:checked'),
        function (c) { return c.getAttribute('data-bulk-sig'); });
      var n = SP.bulkAssign(state, sigs, $('bulkOwner').value.trim(), $('bulkDue').value);
      opsMsg = t('ops_msg_ok') + ' ' + n; render();
    });
    on('intelImportBtn', 'click', function () { $('intelFile').click(); });
    on('intelFile', 'change', function () {
      var file = $('intelFile').files[0]; if (!file) return;
      file.text().then(function (text) {
        var result = importIntelText(text, file.name);
        opsMsg = t('intel_import_result') + ': ' + t('intel_added') + ' ' + result.added +
          ' · ' + t('intel_merged') + ' ' + result.merged;
        render();
      }).catch(function () { opsMsg = t('ops_msg_fail'); render(); });
    });
    on('intelPackExport', 'click', function () {
      download('shieldposture-intel-offline-pack.json',
        JSON.stringify(SP.intelOfflinePack(state), null, 2), 'application/json');
    });
    on('intelPackImportBtn', 'click', function () { $('intelPackFile').click(); });
    on('intelPackFile', 'change', function () {
      var file = $('intelPackFile').files[0]; if (!file) return;
      file.text().then(function (text) {
        var result = importIntelText(text, file.name);
        opsMsg = t('intel_import_result') + ': ' + t('intel_added') + ' ' + result.added +
          ' · ' + t('intel_merged') + ' ' + result.merged;
        render();
      }).catch(function () { opsMsg = t('ops_msg_fail'); render(); });
    });
  }

  /* ---------- v1.7.0 public onboarding / sharing / labels / offline ---------- */
  var colOs = 'windows', v17Msg = '', labelBase = '';
  function baseUrl() {
    return labelBase || (location.protocol.indexOf('http') === 0
      ? location.origin + location.pathname : '');
  }
  function printHtml(html) {
    var area = document.getElementById('printArea');
    if (!area) { area = document.createElement('div'); area.id = 'printArea'; document.body.appendChild(area); }
    area.innerHTML = html;
    document.body.classList.add('printing'); window.print();
    setTimeout(function () { document.body.classList.remove('printing'); }, 500);
  }
  function csvText(rows) {
    return rows.map(function (r) {
      return r.map(function (c) { return '"' + String(c == null ? '' : c).replace(/"/g, '""') + '"'; }).join(',');
    }).join('\n');
  }
  function onboardingCard(suffix) { suffix = suffix || '';
    var o = SP.onboardingReview(state);
    return '<div class="card"><h2>' + esc(t('onb_title')) + '</h2><p>' + esc(t('onb_desc')) + '</p>' +
      '<ol style="font-size:1.08rem;line-height:1.8">' + o.steps.map(function (s) {
        return '<li><strong>' + esc(t('onb_step_' + s.id)) + '</strong> — ' + esc(t('onb_step_' + s.id + '_desc')) + '</li>';
      }).join('') + '</ol>' +
      '<button class="btn primary big" id="onbDemoBtn' + suffix + '" type="button">' + esc(t('onb_demo_btn')) + '</button>' +
      '<ul>' + o.honestKeys.map(function (k) { return '<li>' + esc(t(k)) + '</li>'; }).join('') + '</ul></div>';
  }
  function collectorGuideCard() {
    var g = SP.collectorGuide(colOs, baseUrl());
    return '<div class="card"><h2>' + esc(t('col_title')) + '</h2><p>' + esc(t('col_desc')) + '</p>' +
      '<div class="seg" role="group" aria-label="OS">' + SP.COLLECTOR_GUIDES.map(function (x) {
        return '<button class="btn' + (colOs === x.os ? ' primary' : '') + '" data-col-os="' + x.os +
          '" type="button">' + esc(t('col_os_' + x.os)) + '</button>';
      }).join('') + '</div>' +
      '<ol style="font-size:1.08rem;line-height:1.8">' + g.steps.map(function (k) {
        return '<li>' + esc(t(k)) + '</li>'; }).join('') + '</ol>' +
      '<p><strong>' + esc(t('col_command')) + '</strong></p><code>' + esc(g.command) + '</code>' +
      '<p class="muted">' + esc(t('col_network_label')) + ' <code>net-lan-staff</code></p>' +
      (g.downloadUrl ? '<p><a class="btn" href="' + esc(g.downloadUrl) + '" download>' +
        esc(t('col_download')) + ' ' + esc(g.file) + '</a></p>' +
        '<div class="dev-qr" aria-label="QR">' + g.qrSvg + '</div><p class="muted">' +
        esc(t('col_qr_note')) + '</p>' : '<p class="banner">' + esc(t('col_qr_offline')) + '</p>') +
      '<p class="muted">' + esc(t('col_readonly')) + '</p></div>';
  }
  function sharePackCard() {
    var p = SP.sharePack(state);
    return '<div class="card"><h2>' + esc(t('share_title')) + '</h2><p>' + esc(t('share_desc')) + '</p>' +
      '<div class="stats"><div class="stat"><b>' + (p.score === null ? '—' : p.score) + '</b>' +
      esc(t('score_label')) + '</div><div class="stat"><b>' + p.assetCount + '</b>' +
      esc(t('assets_count')) + '</div><div class="stat"><b>' + p.totalFindings + '</b>' +
      esc(t('findings_count')) + '</div><div class="stat"><b>' + p.networkCount + '</b>' +
      esc(t('share_networks')) + '</div></div>' +
      '<p>' + esc(t(p.leaks.length ? 'share_leak_warn' : 'share_no_leak')) + '</p>' +
      '<button class="btn primary" id="sharePrintBtn" type="button">' + esc(t('share_print')) + '</button>' +
      '<button class="btn" id="shareJsonBtn" type="button">' + esc(t('share_download')) + '</button>' +
      '<p class="muted">' + esc(t('share_disclaimer')) + '</p></div>';
  }
  function sharePackHtml() {
    var p = SP.sharePack(state);
    return '<h1>' + esc(t('app_name')) + ' — ' + esc(t('share_title')) + '</h1>' +
      (p.demo ? '<p class="banner">' + esc(t('demo_banner')) + '</p>' : '') +
      '<p>' + esc(t('rep_generated')) + '：' + esc(p.generatedAt) + '</p>' +
      '<h2>' + esc(t('score_label')) + '：' + (p.score === null ? '—' : p.score) +
      '（' + esc(t('score_grade_' + p.grade)) + '）</h2>' +
      '<p>' + esc(t('scan_counts').replace('{c}', p.counts.critical).replace('{h}', p.counts.high)
        .replace('{m}', p.counts.medium).replace('{l}', p.counts.low)) + '</p>' +
      '<h2>' + esc(t('score_categories')) + '</h2><ul>' + p.categories.map(function (c) {
        return '<li>' + esc(t('score_cat_' + c.id)) + '：' + (c.score === null ? '—' : c.score) + '</li>';
      }).join('') + '</ul><h2>' + esc(t('score_improvements')) + '</h2><ol>' +
      p.improvements.map(function (x) {
        return '<li>' + esc(t('score_action_' + x.action)) + ' · ' + esc(t('score_gain')) + ' ' +
          x.estimatedGain + '</li>'; }).join('') + '</ol>' +
      '<p>' + esc(t('share_disclaimer')) + ' ' + esc(t('score_method_note')) + ' ' +
      esc(t('centre_honest')) + '</p>';
  }
  function workOrderCard() {
    var w = SP.workOrders(state);
    return '<div class="card"><h2>' + esc(t('wo_title')) + '</h2><p>' + esc(t('wo_desc')) + '</p>' +
      '<p><strong>' + w.total + '</strong> ' + esc(t('wo_count')) + ' · ' + w.totalMins + ' ' +
      esc(t('minutes')) + '</p>' +
      '<label class="check"><input type="checkbox" id="woMask"> <span>' + esc(t('wo_mask')) + '</span></label>' +
      '<button class="btn primary" id="woCsvBtn" type="button">' + esc(t('wo_csv')) + '</button>' +
      '<button class="btn" id="woPrintBtn" type="button">' + esc(t('wo_print')) + '</button>' +
      '<p class="muted">' + esc(t('wo_approval')) + ' ' + esc(t('wo_verify')) + '</p></div>';
  }
  function labelsCard() {
    var labels = SP.assetLabels(state, baseUrl(), 12);
    return '<div class="card"><h2>' + esc(t('label_title')) + '</h2><p>' + esc(t('label_desc')) + '</p>' +
      '<div class="field"><label>' + esc(t('label_base')) + '</label>' +
      '<input type="text" id="labelBaseInput" value="' + esc(baseUrl()) + '" placeholder="http://192.168.1.10:8765/"></div>' +
      '<button class="btn primary" id="labelPrintBtn" type="button">' + esc(t('label_print')) + '</button>' +
      '<div class="roomgrid">' + labels.map(function (l) {
        return '<div class="card" style="margin:0"><strong>' + esc(l.name) + '</strong><br>' +
          esc(t('col_score')) + ' ' + l.score + ' · ' + esc(l.room || '—') + '<br>' +
          (l.qrSvg ? '<span class="dev-qr">' + l.qrSvg + '</span>' : esc(t('label_too_long'))) +
          '<br><span class="muted">' + esc(l.payload) + '</span></div>';
      }).join('') + '</div><p class="muted">' + esc(t('label_note')) + '</p></div>';
  }
  function offlinePackCard() {
    var p = SP.offlineIntelPack(state);
    return '<div class="card"><h2>' + esc(t('offline_title')) + '</h2><p>' + esc(t('offline_desc')) + '</p>' +
      '<p>' + esc(t('offline_counts')) + '：' + p.vulns.length + ' · ' + p.vendorAdvisories.length + '</p>' +
      '<button class="btn primary" id="offlineExportBtn" type="button">' + esc(t('offline_export')) + '</button>' +
      '<button class="btn" id="offlineImportBtn" type="button">' + esc(t('offline_import')) + '</button>' +
      '<input type="file" id="offlineFile" accept=".json,application/json" hidden>' +
      (v17Msg ? '<p role="status">' + esc(v17Msg) + '</p>' : '') +
      '<p class="muted">' + esc(t('offline_pack_note')) + '</p></div>';
  }
  function a11yCard() {
    var r = SP.accessibilityReview(state), p = SP.perfReview(state);
    return '<div class="card"><h2>' + esc(t('a11y_title')) + '</h2><p>' + esc(t('a11y_desc')) + '</p><ul>' +
      r.checks.map(function (c) {
        return '<li>' + (c.ok ? '✅' : '⚠️') + ' ' + esc(t('a11y_' + c.id)) + '</li>'; }).join('') +
      '</ul><p class="muted">' + esc(t('a11y_note')) + '</p>' +
      '<h3>' + esc(t('perf_title')) + '</h3><p>' + esc(t('perf_note')) + ' ' +
      esc(t('perf_assets')) + '：' + p.assetCount + ' · ' + esc(t('ops_page')) + ' ' + p.pages + '</p></div>';
  }
  var hashAssetShown = false;
  function bindV17() {
    if (!hashAssetShown && location.hash.indexOf('#asset=') === 0) {
      hashAssetShown = true;
      var id = decodeURIComponent(location.hash.slice(7));
      var a = assetById(id);
      if (a) msg(t('label_scanned') + '：' + a.name + ' · ' + t('col_score') + ' ' +
        Math.round(SP.assetScore(a, state.vulns)));
    }
    var demoBtn = $('onbDemoBtn') || $('onbDemoBtnMore');
    if (demoBtn) demoBtn.addEventListener('click', function () {
      loadDemoData(SP.demoData(state.orgType)); state.consent = true; state.wizardDone = true;
      tab = 'scan'; render(); startScan();
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-col-os]'), function (b) {
      b.addEventListener('click', function () { colOs = b.getAttribute('data-col-os'); render(); });
    });
    var sp = $('sharePrintBtn');
    if (sp) sp.addEventListener('click', function () { printHtml(sharePackHtml()); });
    var sj = $('shareJsonBtn');
    if (sj) sj.addEventListener('click', function () {
      download('shieldposture-board-share-pack.json',
        JSON.stringify(SP.sharePack(state), null, 2), 'application/json');
    });
    var wo = $('woCsvBtn');
    if (wo) wo.addEventListener('click', function () {
      download('shieldposture-work-orders.csv',
        csvText(SP.workOrderCsvRows(state, { mask: !!($('woMask') && $('woMask').checked) })), 'text/csv');
    });
    var wp = $('woPrintBtn');
    if (wp) wp.addEventListener('click', function () {
      var w = SP.workOrders(state, { mask: !!($('woMask') && $('woMask').checked) });
      printHtml('<h1>' + esc(t('wo_title')) + '</h1><p>' + esc(t('wo_approval')) + '</p>' +
        w.orders.map(function (o) {
          return '<div class="action ' + o.severity + '"><h3>' + o.id + ' [' +
            esc(t('sev_' + o.severity)) + '] ' + esc(o.code) + ' — ' + esc(o.assetName) +
            '</h3><p>' + esc(o.host) + ' · ' + esc(o.room) + ' · ' + esc(t('todo_due')) + ' ' +
            esc(o.due || '—') + ' · ' + o.effortMins + ' ' + esc(t('minutes')) + '</p><p>' +
            esc(o.steps) + '</p><p>' + esc(t('wo_verify')) + '</p></div>';
        }).join(''));
    });
    var lb = $('labelBaseInput');
    if (lb) lb.addEventListener('change', function () { labelBase = lb.value.trim(); render(); });
    var lp2 = $('labelPrintBtn');
    if (lp2) lp2.addEventListener('click', function () {
      var labels = SP.assetLabels(state, baseUrl(), 60);
      printHtml('<h1>' + esc(t('label_title')) + '</h1><p>' + esc(t('label_note')) + '</p>' +
        labels.map(function (l) {
          return '<div style="display:inline-block;width:44%;border:1.5px solid #000;' +
            'border-radius:10px;padding:12px;margin:6px;vertical-align:top"><strong>' +
            esc(l.name) + '</strong><br>' + esc(t('col_score')) + ' ' + l.score + ' · ' +
            esc(l.room || '—') + '<br>' + (l.qrSvg || esc(l.payload)) + '<br>' +
            esc(t('label_scan_hint')) + '</div>';
        }).join(''));
    });
    var oe = $('offlineExportBtn');
    if (oe) oe.addEventListener('click', function () {
      download('shieldposture-offline-intel-pack.json',
        JSON.stringify(SP.offlineIntelPack(state), null, 2), 'application/json');
    });
    var oi = $('offlineImportBtn');
    if (oi) oi.addEventListener('click', function () { $('offlineFile').click(); });
    var of = $('offlineFile');
    if (of) of.addEventListener('change', function () {
      var file = of.files[0]; if (!file) return;
      file.text().then(function (text) {
        var r = SP.importOfflineIntelPack(state, JSON.parse(text));
        v17Msg = r.ok ? t('offline_imported') + '：' + r.vulnsAfter + ' · +' + r.advisoriesAdded
          : t('err_import');
        render();
      }).catch(function () { v17Msg = t('err_import'); render(); });
    });
  }

  /* ---------- v1.8.0 multi-site / AI defence+ / governance / calendar ---------- */
  var v18Msg = '', aiqResult = null, phishxResult = null, updCheckResult = null,
    quizShown = false, calDetail = 'generic', calReminder = 1;
  function sitesCard() {
    var r = SP.multiSiteReview(state, state.siteName || '');
    return '<div class="card"><h2>' + esc(t('sites_title')) + '</h2><p>' + esc(t('sites_desc')) + '</p>' +
      '<div class="stats"><div class="stat"><b>' + (r.aggregateScore === null ? '—' : r.aggregateScore) +
      '</b>' + esc(t('sites_aggregate')) + '</div><div class="stat"><b>' + r.total + '</b>' +
      esc(t('sites_title')) + '</div><div class="stat"><b>' + r.totalAssets + '</b>' +
      esc(t('assets_count')) + '</div><div class="stat"><b>' + r.totalCritical + '</b>' +
      esc(t('sev_critical')) + '</div></div>' +
      '<div class="tablewrap"><table><thead><tr><th>' + esc(t('sites_own')) + '</th><th>' +
      esc(t('score_label')) + '</th><th>' + esc(t('assets_count')) + '</th><th>' +
      esc(t('share_networks')) + '</th><th>KEV</th></tr></thead><tbody>' +
      r.rows.map(function (s) {
        return '<tr><td><strong>' + esc(s.site) + '</strong>' + (s.demo ? ' <span class="tag demo">' +
          esc(t('demo_tag')) + '</span>' : '') + '</td><td>' + (s.score === null ? '—' : s.score) +
          '</td><td>' + s.assetCount + '</td><td>' + s.networkCount + '</td><td>' + s.kevCount + '</td></tr>';
      }).join('') + '</tbody></table></div>' +
      (r.weakest ? '<p>' + esc(t('sites_weakest')) + '：<strong>' + esc(r.weakest.site) +
        '</strong> ' + r.weakest.score + '</p>' : '') +
      '<div class="field"><label>' + esc(t('sites_own')) + '</label>' +
      '<input type="text" id="siteNameInput" value="' + esc(state.siteName || '') + '"></div>' +
      '<button class="btn primary" id="siteExportBtn" type="button">' + esc(t('sites_export')) + '</button>' +
      '<button class="btn" id="siteImportBtn" type="button">' + esc(t('sites_import')) + '</button>' +
      '<input type="file" id="siteFile" accept=".json,application/json" hidden multiple>' +
      (v18Msg ? '<p role="status">' + esc(v18Msg) + '</p>' : '') +
      '<p class="muted">' + esc(t('sites_note')) + '</p></div>';
  }
  function budgetCard() {
    var b = SP.budgetPlan(state);
    return '<div class="card"><h2>' + esc(t('budget_title')) + '</h2><p>' + esc(t('budget_desc')) + '</p>' +
      '<div class="tablewrap"><table><thead><tr><th>' + esc(t('col_name')) + '</th><th>HK$</th><th>' +
      esc(t('col_source')) + '</th></tr></thead><tbody>' + b.items.map(function (i) {
        return '<tr><td>' + esc(i.assetName || i.kind) + (i.count ? ' ×' + i.count : '') +
          '</td><td>' + i.estimateHKD.toLocaleString() + '</td><td>' + esc(t(i.basisKey)) + '</td></tr>';
      }).join('') + '</tbody></table></div>' +
      '<p><strong>' + esc(t('budget_total')) + '：' + b.totalHKD.toLocaleString() + '</strong></p>' +
      '<p class="banner">' + esc(t('budget_disclaimer')) + '</p></div>';
  }
  function exerciseCard() {
    var r = SP.exerciseReview(state);
    return '<div class="card"><h2>' + esc(t('ex_title')) + '</h2><p>' + esc(t('ex_desc')) + '</p>' +
      r.scenarios.map(function (s) {
        return '<details><summary>' + esc(t('ex_' + s.id)) + ' · ' + esc(t('ex_last')) + '：' +
          esc(s.lastDone || '—') + '</summary><ol style="line-height:1.8">' +
          s.steps.map(function (k) { return '<li>' + esc(t(k)) + '</li>'; }).join('') +
          '</ol><button class="btn" data-exercise="' + s.id + '" type="button">' +
          esc(t('ex_record')) + '</button></details>';
      }).join('') + '<p class="muted">' + esc(t('ex_note')) + '</p></div>';
  }
  function contractCard() {
    var r = SP.contractRegister(state);
    return '<div class="card"><h2>' + esc(t('contract_title')) + '</h2><p>' + esc(t('contract_desc')) + '</p>' +
      '<div class="tablewrap"><table><thead><tr><th>' + esc(t('col_name')) + '</th><th>' +
      esc(t('contract_until')) + '</th><th>' + esc(t('todo_owner')) + '</th><th>' +
      esc(t('scan_status_ok')) + '</th></tr></thead><tbody>' +
      r.rows.slice(0, 30).map(function (x) {
        return '<tr><td>' + esc(x.name) + (x.supplier ? '<br><span class="muted">' + esc(x.supplier) +
          '</span>' : '') + '</td><td>' + esc(x.until || '—') + '</td><td>' + esc(x.owner || '—') +
          '</td><td>' + esc(t('contract_status_' + x.status)) + '</td></tr>';
      }).join('') + '</tbody></table></div></div>';
  }
  function posterFeedbackCard() {
    return '<div class="card"><h2>' + esc(t('poster_title')) + '</h2><p>' + esc(t('poster_desc')) + '</p>' +
      '<button class="btn primary" id="posterPrintBtn" type="button">' + esc(t('poster_print')) + '</button>' +
      '<h3>' + esc(t('feedback_title')) + '</h3><p>' + esc(t('feedback_desc')) + '</p>' +
      '<button class="btn" id="feedbackCopyBtn" type="button">' + esc(t('feedback_copy')) + '</button>' +
      '<p class="muted">' + esc(t('feedback_note')) + '</p></div>';
  }
  function updateCheckCard() {
    var r = updCheckResult;
    var body = '';
    if (r) {
      body = '<p><strong>' + esc(t(r.status === 'available' ? 'updcheck_available' :
        r.status === 'current' ? 'updcheck_current' : 'updcheck_offline')) + '</strong>' +
        (r.remote ? ' v' + esc(r.remote) : '') + '</p>' +
        (r.status === 'available' ? '<ol>' + r.flowKeys.map(function (k) {
          return '<li>' + esc(t(k)) + '</li>'; }).join('') + '</ol>' +
          '<button class="btn" id="updLaterBtn" type="button">' + esc(t('updcheck_later')) + '</button>' +
          '<button class="btn" id="updSkipBtn" type="button">' + esc(t('updcheck_skip')) + '</button>' : '');
    }
    return '<div class="card"><h2>' + esc(t('updcheck_title')) + '</h2><p>' + esc(t('updcheck_desc')) +
      '</p><button class="btn primary" id="updCheckBtn" type="button">' + esc(t('updcheck_check')) +
      '</button>' + body + '</div>';
  }
  function ops18Cards() {
    return sitesCard() + budgetCard() + exerciseCard() + contractCard() +
      posterFeedbackCard() + updateCheckCard();
  }
  function ai18Cards() {
    var chain = SP.weaknessChain(state), vs = SP.vendorSummary(state),
      an = SP.anomalyReview(state), mg = SP.managementSummary(state),
      quiz = SP.trainingQuiz(state), sched = SP.patchSchedule(state, { perDay: 3 });
    var html = '<div class="card"><h2>' + esc(t('aiq_title')) + '</h2><p>' + esc(t('aiq_desc')) + '</p>' +
      '<div class="field"><label>' + esc(t('aiq_title')) + '</label>' +
      '<input type="text" id="aiqInput" placeholder="' + esc(t('aiq_placeholder')) + '"></div>' +
      '<button class="btn primary big" id="aiqBtn" type="button">' + esc(t('aiq_ask')) + '</button>';
    if (aiqResult) {
      html += '<p><strong>' + esc(t(aiqResult.answerKey)) + '</strong></p><ul>' +
        aiqResult.mostDangerous.map(function (d) {
          return '<li>' + esc(d.assetName) + ' · ' + d.score + ' · ' + esc(d.topCodes.join(', ')) + '</li>';
        }).join('') + '</ul><h3>' + esc(t('aiq_evidence')) + '</h3><pre>' +
        esc(JSON.stringify(aiqResult.evidence, null, 2)) + '</pre>';
    }
    html += '</div>';
    html += '<div class="card"><h2>' + esc(t('chain_title')) + '</h2><p>' + esc(t('chain_desc')) + '</p>' +
      chain.chains.map(function (c) {
        return '<div class="action high"><h3>' + esc(t('chain_' + c.id)) + '</h3><ul>' +
          c.defenceKeys.map(function (k) { return '<li>' + esc(t(k)) + '</li>'; }).join('') + '</ul></div>';
      }).join('') + '<p class="muted">' + esc(t('chain_note')) + '</p></div>';
    html += '<div class="card"><h2>' + esc(t('vendor_sum_title')) + '</h2><p>' + esc(t('vendor_sum_desc')) + '</p>' +
      (vs.relevant.length ? '<ul>' + vs.relevant.map(function (x) {
        return '<li><strong>' + esc(x.title) + '</strong> [' + esc(t('sev_' + x.severity)) + '] ' +
          esc(t(x.summaryKey)) + '<br>' + esc(t(x.impactKey)) + ' · ' + x.affected + '/' + x.confirm +
          (x.fixedVersion ? ' · ' + esc(t('vendor_fixed_version')) + ' ' + esc(x.fixedVersion) : '') +
          (x.url ? '<br><a href="' + esc(x.url) + '" target="_blank" rel="noopener noreferrer">' +
            esc(t('vendor_official_link')) + '</a>' : '') + '</li>';
      }).join('') + '</ul>' : '<p>' + esc(t('vendor_none')) + '</p>') +
      '<p class="muted">' + esc(t('vendor_sum_note')) + '</p></div>';
    html += '<div class="card"><h2>' + esc(t('phishx_title')) + '</h2><p>' + esc(t('phishx_desc')) + '</p>' +
      '<textarea id="phishxText" rows="4" style="width:100%" placeholder="' +
      esc(t('phishx_placeholder')) + '"></textarea>' +
      '<button class="btn primary" id="phishxBtn" type="button">' + esc(t('phishx_btn')) + '</button>';
    if (phishxResult) {
      html += '<p><strong>' + esc(t('sev_' + phishxResult.level)) + '</strong></p><ul>' +
        phishxResult.explanations.map(function (e) {
          return '<li>' + esc(t(e.explainKey)) + '</li>'; }).join('') + '</ul><ol>' +
        phishxResult.adviceKeys.map(function (k) { return '<li>' + esc(t(k)) + '</li>'; }).join('') + '</ol>';
    }
    html += '</div>';
    html += '<div class="card"><h2>' + esc(t('patchsched_title')) + '</h2><p>' + esc(t('patchsched_desc')) + '</p>' +
      '<ul>' + sched.plan.slice(0, 14).map(function (d) {
        return '<li>' + esc(d.date) + ' · ' + d.count + ' · ' + esc(d.orders.join(', ')) +
          ' · ' + d.totalMins + ' ' + esc(t('minutes')) + '</li>';
      }).join('') + '</ul><p class="muted">' + esc(t('patchsched_note')) + '</p></div>';
    html += '<div class="card"><h2>' + esc(t('anomaly_title')) + '</h2><p>' + esc(t('anomaly_desc')) + '</p>' +
      (an.anomalies.length ? '<ul>' + an.anomalies.map(function (a) {
        return '<li><strong>' + esc(t('anomaly_' + a.id)) + '</strong>' +
          (a.count ? ' ×' + a.count : '') + (a.detail ? ' ' + esc(a.detail) : '') +
          (a.names ? '：' + esc(a.names.join(', ')) : '') + '</li>';
      }).join('') + '</ul>' : '<p>' + esc(t('anomaly_none')) + '</p>') +
      '<p class="muted">' + esc(t('anomaly_note')) + '</p></div>';
    html += '<div class="card"><h2>' + esc(t('mgmt_title')) + '</h2><p>' + esc(t('mgmt_desc')) + '</p>' +
      '<div class="stats"><div class="stat"><b>' + (mg.score === null ? '—' : mg.score) + '</b>' +
      esc(t('mgmt_line_score')) + '</div><div class="stat"><b>' + mg.counts.critical + '/' +
      mg.counts.high + '</b>' + esc(t('mgmt_line_risk')) + '</div><div class="stat"><b>' +
      (mg.coveragePct === null ? '—' : mg.coveragePct + '%') + '</b>' + esc(t('ops_coverage')) +
      '</div></div><ul>' + mg.lineKeys.map(function (k) {
        return '<li>' + esc(t(k)) + '</li>'; }).join('') + '</ul>' +
      '<button class="btn primary" id="mgmtPrintBtn" type="button">' + esc(t('mgmt_print')) + '</button></div>';
    html += '<div class="card"><h2>' + esc(t('quiz_title')) + '</h2><p>' + esc(t('quiz_desc')) + '</p>' +
      quiz.questions.map(function (q, i) {
        return '<div class="action"><h3>' + (i + 1) + '. ' + esc(t(q.q)) + '</h3><ol>' +
          q.options.map(function (o, j) {
            return '<li>' + esc(t(o)) + (quizShown && j === q.answer ? ' ✅' : '') + '</li>';
          }).join('') + '</ol></div>';
      }).join('') +
      '<button class="btn" id="quizShowBtn" type="button">' + esc(t('quiz_check')) + '</button>' +
      '<p class="muted">' + esc(t('quiz_note')) + '</p></div>';
    return html;
  }
  function governanceCards() {
    var pol = SP.policyLibrary(state), gov = SP.responsibilityMatrix(state),
      mat = SP.maturityReview(state), cmd = SP.incidentCommand(state);
    var cal = SP.calendarExport(state, { detail: calDetail, reminderDays: calReminder,
      titles: calTitles() });
    var html = '<div class="card"><h2>' + esc(t('gov18_title')) + '</h2></div>';
    html += '<div class="card"><h2>' + esc(t('policy_title')) + '</h2><p>' + esc(t('policy_desc')) + '</p>' +
      pol.policies.map(function (p) {
        return '<details><summary>' + esc(t(p.titleKey)) + '</summary><p>' +
          esc(t(p.orgNoteKey)) + '</p><ul>' + p.sections.map(function (s) {
            return '<li>' + esc(t(s)) + '</li>'; }).join('') + '</ul>' +
          '<label class="check"><input type="checkbox" data-policy="' + p.id + '"' +
          ((state.policiesAdopted || []).indexOf(p.id) >= 0 ? ' checked' : '') + '> <span>' +
          esc(t('task_done')) + '</span></label></details>';
      }).join('') + '<p class="muted">' + esc(t('policy_note')) + '</p></div>';
    html += '<div class="card"><h2>' + esc(t('gov_title')) + '</h2><p>' + esc(t('gov_desc')) + '</p>' +
      gov.roles.map(function (r) {
        return '<div class="grid2"><div class="field"><label>' + esc(t(r.titleKey)) + ' · ' +
          esc(t('gov_person')) + '</label><input type="text" data-gov="' + r.id +
          '" data-gov-field="person" value="' + esc(r.person) + '"></div>' +
          '<div class="field"><label>' + esc(t('gov_deputy')) + '</label>' +
          '<input type="text" data-gov="' + r.id + '" data-gov-field="deputy" value="' +
          esc(r.deputy) + '"></div></div>' +
          (r.missing ? '<p>⚠️ ' + esc(t('gov_missing')) + '</p>' :
            (r.noDeputy ? '<p>⚠️ ' + esc(t('gov_no_deputy')) + '</p>' : ''));
      }).join('') + '<p class="muted">' + esc(t('gov_note')) + '</p></div>';
    html += '<div class="card"><h2>' + esc(t('maturity_title')) + '</h2><p>' + esc(t('maturity_desc')) + '</p>' +
      '<p><strong>' + esc(t(mat.levelKey)) + '</strong> · ' + mat.passed + '/' + mat.total +
      ' · ' + esc(t('score_label')) + ' ' + (mat.score === null ? '—' : mat.score) + '</p><ul>' +
      mat.checks.map(function (c) {
        return '<li>' + (c.ok ? '✅' : '⬜') + ' ' + esc(t('maturity_fix_' + c.id)) + '</li>';
      }).join('') + '</ul><p class="muted">' + esc(t('maturity_note')) + '</p></div>';
    html += '<div class="card"><h2>' + esc(t('cmd_title')) + '</h2><p>' + esc(t('cmd_desc')) + '</p><ul>' +
      cmd.roles.map(function (r) {
        return '<li><strong>' + esc(t(r.titleKey)) + '</strong>：' + esc(t(r.taskKey)) + '</li>';
      }).join('') + '</ul><ol>' + cmd.steps.map(function (s) {
        return '<li>' + esc(t(s)) + '</li>'; }).join('') + '</ol>' +
      '<p class="muted">' + esc(t('cmd_note')) + '</p>' +
      '<h3>' + esc(t('meet_title')) + '</h3><p>' + esc(t('meet_desc')) + '</p><ol>' +
      SP.MEETING_AGENDA.map(function (k) { return '<li>' + esc(t(k)) + '</li>'; }).join('') +
      '</ol></div>';
    html += '<div class="card"><h2>' + esc(t('cal_title')) + '</h2><p>' + esc(t('cal_desc')) + '</p>' +
      '<div class="field"><label>' + esc(t('cal_title')) + '</label><select id="calDetailSel">' +
      '<option value="generic"' + (calDetail === 'generic' ? ' selected' : '') + '>' +
      esc(t('cal_detail_generic')) + '</option><option value="detailed"' +
      (calDetail === 'detailed' ? ' selected' : '') + '>' + esc(t('cal_detail_detailed')) +
      '</option></select></div>' +
      '<div class="field"><label>' + esc(t('cal_reminder')) + '</label>' +
      '<input type="number" id="calReminderInput" min="0" max="14" value="' + calReminder + '"></div>' +
      '<h3>' + esc(t('cal_preview')) + ' (' + cal.count + ')</h3><ul>' +
      cal.preview.map(function (e) {
        return '<li>' + esc(e.date) + ' · ' + esc(t(e.titleKey)) +
          (calDetail === 'detailed' && e.detail ? ' · ' + esc(e.detail) : '') + '</li>';
      }).join('') + '</ul>' +
      '<button class="btn primary big" id="calDownloadBtn" type="button">' +
      esc(t('cal_download')) + '</button><ol>' +
      cal.importGuideKeys.map(function (k) { return '<li>' + esc(t(k)) + '</li>'; }).join('') +
      '</ol><p class="banner">' + esc(t('cal_sub_warn')) + '</p>' +
      '<p class="muted">' + esc(t('cal_note')) + '</p></div>';
    return html;
  }
  function calTitles() {
    var out = {};
    ['cal_scan', 'cal_backup', 'cal_meeting', 'cal_training', 'cal_exercise', 'cal_contract']
      .forEach(function (k) { out[k] = t(k); });
    return out;
  }
  function bindV18() {
    var se = $('siteExportBtn');
    if (se) se.addEventListener('click', function () {
      state.siteName = ($('siteNameInput') && $('siteNameInput').value.trim()) || state.siteName || '';
      download('shieldposture-site-summary.json',
        JSON.stringify(SP.siteSummaryFile(state, state.siteName), null, 2), 'application/json');
      save();
    });
    var si = $('siteImportBtn');
    if (si) si.addEventListener('click', function () { $('siteFile').click(); });
    var sf = $('siteFile');
    if (sf) sf.addEventListener('change', function () {
      var files = Array.prototype.slice.call(sf.files || []);
      Promise.all(files.map(function (f) { return f.text(); })).then(function (texts) {
        var parsed = texts.map(function (x) { try { return JSON.parse(x); } catch (e) { return null; } });
        var r = SP.importSiteSummaries(state, parsed);
        v18Msg = t('sites_imported') + '：+' + r.added + ' · ' + r.updated + ' · ' + r.rejected;
        render();
      }).catch(function () { v18Msg = t('err_import'); render(); });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-exercise]'), function (b) {
      b.addEventListener('click', function () {
        SP.recordExercise(state, b.getAttribute('data-exercise')); render();
      });
    });
    var pp = $('posterPrintBtn');
    if (pp) pp.addEventListener('click', function () {
      var langs = ['zh-Hant', 'zh-Hans', 'en'];
      printHtml('<h1>' + esc(t('poster_title')) + '</h1>' + langs.map(function (l) {
        var L = I18N.STR[l];
        return '<h2>' + esc(L.poster_title) + '</h2><ol style="font-size:16pt;line-height:1.9">' +
          SP.POSTER_LINES.map(function (k) { return '<li>' + esc(L[k]) + '</li>'; }).join('') + '</ol>';
      }).join(''));
    });
    var fb = $('feedbackCopyBtn');
    if (fb) fb.addEventListener('click', function () {
      var f = SP.feedbackTemplate(state);
      var text = t(f.subjectKey) + '\n' + f.bodyKeys.map(function (k) { return t(k); }).join('\n');
      if (navigator.clipboard) navigator.clipboard.writeText(text);
      msg(t('feedback_copy'));
    });
    var uc = $('updCheckBtn');
    if (uc) uc.addEventListener('click', function () {
      fetch('version.json', { cache: 'no-store' }).then(function (r) {
        return r.ok ? r.json() : null;
      }).then(function (remote) {
        updCheckResult = SP.versionUpdateReview(state, remote); render();
      }).catch(function () {
        updCheckResult = SP.versionUpdateReview(state, null); render();
      });
    });
    var ul = $('updLaterBtn');
    if (ul) ul.addEventListener('click', function () {
      state.updatePref = state.updatePref || {};
      state.updatePref.snoozeUntil = new Date(Date.now() + 7 * 864e5).toISOString().slice(0, 10);
      updCheckResult = null; render();
    });
    var us = $('updSkipBtn');
    if (us) us.addEventListener('click', function () {
      state.updatePref = state.updatePref || {};
      if (updCheckResult) state.updatePref.skipVersion = updCheckResult.remote;
      updCheckResult = null; render();
    });
    var aq = $('aiqBtn');
    if (aq) aq.addEventListener('click', function () {
      aiqResult = SP.aiAnswer(state, $('aiqInput') ? $('aiqInput').value : ''); render();
    });
    var px = $('phishxBtn');
    if (px) px.addEventListener('click', function () {
      phishxResult = SP.phishingExplain($('phishxText') ? $('phishxText').value : ''); render();
    });
    var mp = $('mgmtPrintBtn');
    if (mp) mp.addEventListener('click', function () { printHtml(sharePackHtml()); });
    var qs = $('quizShowBtn');
    if (qs) qs.addEventListener('click', function () { quizShown = !quizShown; render(); });
    Array.prototype.forEach.call(document.querySelectorAll('[data-policy]'), function (c) {
      c.addEventListener('change', function () {
        state.policiesAdopted = state.policiesAdopted || [];
        var id = c.getAttribute('data-policy');
        if (c.checked && state.policiesAdopted.indexOf(id) < 0) state.policiesAdopted.push(id);
        if (!c.checked) state.policiesAdopted = state.policiesAdopted.filter(function (x) { return x !== id; });
        save();
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-gov]'), function (el) {
      el.addEventListener('change', function () {
        state.responsibility = state.responsibility || {};
        var id = el.getAttribute('data-gov');
        state.responsibility[id] = state.responsibility[id] || {};
        state.responsibility[id][el.getAttribute('data-gov-field')] = el.value;
        save();
      });
    });
    var cd = $('calDetailSel');
    if (cd) cd.addEventListener('change', function () { calDetail = cd.value; render(); });
    var cr = $('calReminderInput');
    if (cr) cr.addEventListener('change', function () {
      calReminder = Math.max(0, Math.min(14, Number(cr.value) || 0)); render();
    });
    var cdl = $('calDownloadBtn');
    if (cdl) cdl.addEventListener('click', function () {
      var cal = SP.calendarExport(state, { detail: calDetail, reminderDays: calReminder,
        titles: calTitles() });
      download('shieldposture-defence-calendar.ics', cal.ics, 'text/calendar');
    });
  }

var VIEWS = { home: viewHome, devices: viewDevices, ops: viewOps, scan: viewScan, assets: viewAssets, vulns: viewVulns, patch: viewPatch, network: viewNetwork,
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
    bindDevices(); bindOps(); bindMultiVendor(); bindV17(); bindV18(); bindV2();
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
    var auditBtn = $('auditExportBtn');
    if (auditBtn) auditBtn.addEventListener('click', function () {
      download('shieldposture-audit-evidence.json', JSON.stringify(SP.auditPack(state, { mask: state.reportMask }), null, 2), 'application/json');
    });
    var replibSave = $('replibSaveBtn');
    if (replibSave) replibSave.addEventListener('click', function () {
      var days = Number(($('replibRetention') || {}).value) || 365;
      state.reportRetentionDays = days;
      SP.saveReportRecord(state, state.reportKind || 'simple', { mask: state.reportMask, retentionDays: days });
      save(); render();
    });
    var replibSearch = $('replibSearch');
    if (replibSearch) replibSearch.addEventListener('change', function () { replibQuery = replibSearch.value; render(); });
    var hr = $('healthRoomSel'); if (hr) hr.addEventListener('change', function () { healthRoom = hr.value; render(); });
    var hv = $('healthVlanSel'); if (hv) hv.addEventListener('change', function () { healthVlan = hv.value; render(); });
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
    var assetSearch = $('assetSearch');
    if (assetSearch) assetSearch.addEventListener('input', function () {
      assetQuery = assetSearch.value; assetPage = 1; var pos = assetSearch.selectionStart; render();
      var next = $('assetSearch'); if (next) { next.focus(); next.setSelectionRange(pos, pos); }
    });
    var assetPrev = $('assetPrev'); if (assetPrev) assetPrev.addEventListener('click', function () { assetPage--; render(); });
    var assetNext = $('assetNext'); if (assetNext) assetNext.addEventListener('click', function () { assetPage++; render(); });
    var vlanSel = $('vlanFilterSel');
    if (vlanSel) vlanSel.addEventListener('change', function () {
      diagFilter = vlanSel.value ? { mode: 'vlan', roomId: '', floor: '', site: '', vlanId: vlanSel.value }
        : { mode: 'all', roomId: '', floor: '', site: '', vlanId: '' };
      render();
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
      loadDemoData(SP.demoData(state.orgType));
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
      c.addEventListener('change', function () { state.patchApproved[c.getAttribute('data-approve')] = c.checked; SP.addLog(state,{category:'patch',action:'patch_approved',actor:state.role||'admin',result:c.checked?'success':'info',detail:c.getAttribute('data-approve')}); save(); });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-cloud]'), function (c) {
      c.addEventListener('change', function () { state.cloudDone[c.getAttribute('data-cloud')] = c.checked; save(); });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-updstep]'), function (c) {
      c.addEventListener('change', function () { state.updateFlowDone[c.getAttribute('data-updstep')] = c.checked; save(); });
    });
    bindIntelDash();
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
      ['network', 'windows', 'linux', 'macos', 'cloud', 'web', 'host', 'vm', 'container', 'vdi'].map(function (k) {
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
      '<div class="grid2"><div class="field"><label>' + esc(t('vlan_id')) + '</label><input type="text" name="vlanId" inputmode="numeric"></div>' +
      '<div class="field"><label>' + esc(t('vlan_name')) + '</label><input type="text" name="vlanName"></div>' +
      '<div class="field"><label>' + esc(t('vlan_subnet')) + '</label><input type="text" name="subnet"></div>' +
      '<div class="field"><label>' + esc(t('virt_host')) + ' ID</label><input type="text" name="hostId"></div></div>' +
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
      name: fd.get('name'), type: fd.get('type'), os: fd.get('os'), version: fd.get('version'), host: fd.get('host'), roomId: fd.get('roomId') || '', vlanId: fd.get('vlanId') || '', vlanName: fd.get('vlanName') || '', subnet: fd.get('subnet') || '', hostId: fd.get('hostId') || '', source: 'manual',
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
        if (r.networks && r.networks.length) SP.applyNetworkImport(state, { networks: r.networks });
        if (r.wifi && r.wifi.aps && r.wifi.aps.length) {
          state.wifi = state.wifi || { aps: [] };
          r.wifi.aps.forEach(function (ap) {
            var i = state.wifi.aps.findIndex(function (x) { return x.id === ap.id || (x.bssid && x.bssid === ap.bssid); });
            if (i >= 0) state.wifi.aps[i] = ap; else state.wifi.aps.push(ap);
          });
        }
        if (r.vendorAdvisories && r.vendorAdvisories.length)
          state.vendorAdvisories = SP.mergeVendorAdvisories(state.vendorAdvisories, r.vendorAdvisories);
        ['vlans', 'vlanRules', 'domains', 'software', 'shadowIt'].forEach(function (k) {
          if (r[k] && r[k].length) state[k] = (state[k] || []).concat(r[k]);
        });
        state.demo = state.assets.length > 0 && state.assets.every(function (x) { return x.demo; });
        if (r.authorizedSubnets && r.authorizedSubnets.length) {
          state.quickSettings.authorizedSubnets = Array.from(new Set(
            state.quickSettings.authorizedSubnets.concat(r.authorizedSubnets)));
        }
        if (r.neighbours && r.neighbours.length) {
          state.quickObservations = r.neighbours;
          var qr = SP.runQuickScan(state, r.neighbours, { collectorComplete: !!(r.quickScan && r.quickScan.complete) });
          SP.applyQuickScan(state, qr, { collectorComplete: !!(r.quickScan && r.quickScan.complete), actor: 'collector' });
          quick = { observations: r.neighbours, items: qr.items, idx: r.neighbours.length,
            paused: false, cancelled: false, finished: true, result: qr, timer: null,
            startedAt: qr.startedAt, batch: 1, tickMs: 240 };
        }
        SP.addLog(state, { category: 'import', action: 'import_done', actor: state.role || 'admin',
          result: 'success', detail: file.name + ' assets=' + r.assets.length });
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

  document.addEventListener('keydown', function (ev) {
    if (!ev.altKey || ev.ctrlKey || ev.metaKey) return;
    var tag = (ev.target && ev.target.tagName) || '';
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
    var n = parseInt(ev.key, 10);
    if (n >= 1 && n <= 9) {
      var tabs = SP.roleTabs(state.role || 'admin', state.mode);
      if (tabs[n - 1]) { ev.preventDefault(); tab = tabs[n - 1]; render(); }
    }
  });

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
    ok(SP.roleTabs('boss', 'general').length === 9, 'role tabs boss');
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
    ok(SP.TUTORIAL_TASKS.length === 10, 'tutorial tasks 10');
    ok(SP.tutorialPath('volunteer').length === 2, 'tutorial role path');
    ok(SP.roleTabs('staff','general').indexOf('devices')>=0, 'devices tab all roles');
    var pr=SP.pairingIssue('2026-12-19T10:00:00',10,'ABCD2345');
    ok(SP.pairingRedeem(pr.record,'ABCD2345','2026-12-19T10:05:00').ok, 'pairing redeem');
    ok(!SP.pairingRedeem(pr.record,'ABCD2345','2026-12-19T10:06:00').ok, 'pairing single use');
    var qs={sync:{mode:'central',baseVersion:2,dataVersion:2,queue:[]}}; SP.queueChange(qs,'edit');
    ok(SP.flushDecision(qs,3)==='conflict', 'offline queue conflict not overwrite');
    ok(SP.relayDiff(state, SP.relayPackage(state)).assets.added===0, 'relay diff self');
    ok(!JSON.stringify(SP.relayPackage({assets:[{id:'x',apiKey:'sk-secretvalue'}],sync:{}})).includes('sk-secretvalue'), 'relay strips keys');
    ok(SP.searchFaq('密碼').length >= 1, 'faq search');
    ok(SP.practiceIsolationOk({assets:[{id:'real'}]}, SP.makePracticeState(state)), 'practice isolation');
    ok(SP.securityCentre(state).isSoc === false, 'centre honest not SOC');
    ok(SP.unifiedTodos(state).length > 0, 'unified todos');
    ok(SP.backupScheduleReview({orgType:'school',backupSchedules:[{name:'x',freq:'daily',lastSuccess:'2020-01-01'}]}).overdueCount === 1, 'backup missed alert');
    ok(SP.phishingCheck('即刻俾密碼').level !== 'low', 'phishing check');
    ok(document.body.textContent.indexOf(t('centre_title')) >= 0, 'security centre visible');
    ok(SP.roleTabs('boss','general').indexOf('ops')>=0 && SP.roleTabs('staff','general').indexOf('ops')>=0, 'ops tab all roles');
    ok(SP.coverageReview(state).pct !== null, 'ops coverage');
    ok(SP.slaReview(state).days.critical === 7, 'ops sla template');
    ok(SP.vulnDbHealth(state).length === 10, 'intel db health 10 sources');
    ok(SP.vulnDbHealth(state).filter(function(x){return !x.verified;}).length === 1, 'intel unverified labelled');
    ok(SP.clampScheduleSettings({rate:{downloadKBps:99999,concurrency:99,sourceIntervalSec:{nvd:1}}}).rate.sourceIntervalSec.nvd === 6, 'schedule official rate cap');
    ok(SP.schedulePreview(state.scheduleSettings).length === 6, 'schedule preview 6 tasks');
    ok(SP.vlanReview(state).rows.length >= 5 && SP.vlanReview(state).uncovered.length >= 1, 'vlan groups uncovered');
    ok(SP.vlanReview(state).browserCanCrossVlan === false, 'vlan honest boundary');
    ok(SP.filterDiagram(SP.buildDiagram(state,'network'),state,{mode:'vlan',vlanId:'10'}).nodes.some(function(n){return n.assetId==='demo-host';}), 'vlan diagram filter');
    ok(SP.virtualizationReview(state).hostCount === 1 && SP.virtualizationReview(state).vmCount >= 3, 'virtualization host vm');
    ok(SP.virtualizationReview(state).oldSnapshots.length >= 1, 'snapshot age warning');
    ok(SP.reportData(state,'simple',{}).virtualization.hostCount === 1, 'report virtualization section');
    ok(I18N.LANGS.every(function(l){return !!I18N.STR[l].virt_title && !!I18N.STR[l].vlan_title && !!I18N.STR[l].sched_title;}), 'trilingual v15 strings');
    ok(SP.securityScore(state).score !== null && SP.securityScore(state).categoryOrder.length === 9, 'transparent scoring 9 categories');
    ok(SP.securityScore(state).improvements.length > 0, 'score gain preview');
    ok(SP.securityScore(state).confidence.score >= 0, 'score confidence');
    ok(SP.scheduledScanReview(state).standaloneBackground === false, 'scheduled scan honest standalone');
    ok(SP.popupDecision(state).advertising === false, 'popup never advertising');
    ok(SP.popupCandidates(state).length >= 1, 'popup candidates merged');
    ok(I18N.LANGS.every(function(l){return !!I18N.STR[l].score_title && !!I18N.STR[l].sched_scan_title && !!I18N.STR[l].popup_title;}), 'trilingual score sched popup');
    ok(SP.networkReview(state).wan.length === 2, 'multi wan entrances');
    ok(SP.networkReview(state).weakest && SP.networkReview(state).uncovered.length >= 1, 'multi weakest uncovered');
    ok(SP.wifiSsidReview(state).some(function(g){return g.mesh && g.apCount === 2;}), 'ssid mesh grouped');
    ok(SP.filterDiagram(SP.buildDiagram(state,'network'),state,{mode:'network',networkId:'net-lan-server'}).nodes.some(function(n){return n.assetId==='demo-host';}), 'network diagram filter');
    ok(SP.vendorRecommendations(state).some(function(r){return r.vendor.id==='hkcert';}), 'vendor recommendations hkcert');
    ok(SP.vendorAdvisoryReview(state).relevantCount >= 1, 'vendor advisory relevant');
    ok(SP.VENDOR_REGISTRY.some(function(v){return !v.connected;}), 'vendor unverified labelled');
    ok(document.body.textContent.indexOf(t('multi_title')) >= 0, 'multi network visible');
ok(SP.onboardingReview(state).registrationRequired === false, 'onboarding no registration');
    ok(SP.sharePack(state).leaks.length === 0, 'share pack no leaks');
    ok(SP.workOrders(state).total > 0, 'work orders generated');
    ok(SP.assetLabels(state, 'http://192.168.1.10:8765/', 3).every(function(l){return l.qrSvg;}), 'asset qr labels');
    ok(SP.offlineIntelPack(state).containsAssets === false, 'offline pack no assets');
    ok(SP.accessibilityReview(state).passed >= 10, 'a11y review');
    ok(document.body.textContent.indexOf(t('onb_title')) >= 0, 'onboarding visible');
ok(SP.multiSiteReview(state).total >= 1, 'multi site review');
    ok(SP.budgetPlan(state).estimateOnly === true, 'budget estimates');
    ok(SP.aiAnswer(state, '邊部機最危險').mostDangerous.length === 3, 'ai answer evidence');
    ok(SP.weaknessChain(state).teachesAttack === false, 'weakness chain defence');
    ok(SP.calendarExport(state, {}).ics.indexOf('BEGIN:VCALENDAR') === 0, 'ics calendar export');
    ok(SP.maturityReview(state).certification === false, 'maturity no certification');
    ok(!!document.getElementById('quickBigBtn'), 'quick scan big button');
    ok(SP.quickScanPlan(state).focusOnly === true && SP.quickScanPlan(state).fullChecklistItems === 17, 'quick focus only 17 checklist');
    ok(SP.authorizedQuickTargets(['8.8.8.0/24','192.168.1.0/24']).rejected.length === 1, 'quick public subnet rejected');
    ok(SP.fingerprintDevice({openPorts:[9100], hostname:'printer'}).confidence >= 75, 'fingerprint confidence');
    var qr2 = SP.runQuickScan(state, SP.quickObservationsFromState(state));
    ok(qr2.summary.newCount === 1 && qr2.summary.offlineCount >= 1, 'quick new offline demo');
    ok(!JSON.stringify(SP.quickOnePager(state, qr2, {mask:true})).includes('10.10.20.87'), 'quick onepager mask');
    var ls2 = SP.demoData('company'); SP.addLog(ls2,{category:'login',action:'login_failed',actor:'admin',detail:'password=should-not-appear'});
    ok(!JSON.stringify(SP.logReview(ls2)).includes('should-not-appear'), 'log secrets redacted');
    ok(SP.logReview(ls2,{query:'login'}).total >= 1, 'log search filter');
    ok(document.body.textContent.indexOf(t('log_title')) >= 0 || document.body.textContent.indexOf(t('quick_title')) >= 0, 'quick log visible');
    ok(I18N.LANGS.every(function(l){return !!I18N.STR[l].quick_title && !!I18N.STR[l].log_title;}), 'trilingual quick log strings');
    ok(SP.intelFreshnessDashboard(state).rows.length === 11, 'intel freshness dashboard 11 rows');
    ok(SP.intelUpdatePlan(state).every(function(p){return p.assetsUploaded === false;}), 'intel plan no asset upload');
    ok(SP.intelUpdatePlan(state).filter(function(p){return p.id==='nvd';})[0].url.indexOf('lastModStartDate') >= 0, 'nvd incremental date window');
    ok(SP.getVulnIndex(state.vulns).index.stats.total === state.vulns.length, 'vuln index built');
    ok(I18N.LANGS.every(function(l){return !!I18N.STR[l].intel_dash_title && !!I18N.STR[l].intel_update_all;}), 'trilingual intel dashboard strings');
    ok(document.documentElement.scrollWidth <= window.innerWidth + 1, 'no horizontal overflow');
    var pre = document.createElement('pre'); pre.id = 'autotest-results';
    pre.textContent = results.join('\n'); document.body.appendChild(pre);
  }
})();
