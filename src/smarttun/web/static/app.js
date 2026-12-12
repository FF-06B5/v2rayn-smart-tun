const SESSION_TOKEN =
  document.querySelector('meta[name="smarttun-token"]')?.getAttribute("content") || "";
const BOOT_ID =
  document.querySelector('meta[name="smarttun-boot"]')?.getAttribute("content") ||
  SESSION_TOKEN.slice(0, 10);

const I18N = window.SMARTTUN_I18N || { zh: {}, en: {} };

const state = {
  lang: localStorage.getItem("smarttun_lang") === "en" ? "en" : "zh",
  theme:
    document.documentElement.dataset.theme === "dark" ||
    localStorage.getItem("smarttun_theme") === "dark"
      ? "dark"
      : "light",
  activeTab: "apps",
  addPolicy: "smart_proxy",
  selectedExePath: null,
  paused: false,
  stats: {},
  perAppStatus: {},
  lastStatusData: null,
  rules: [],
  recommendations: [],
  flows: [],
  runningApps: [],
  showSystemProcs: false,
  pickerOpen: false,
  wsConnected: false,
  testingLatency: false,
  ruleFilter: "all",
  expandedRules: new Set(),
  refreshTimer: null,
  flowFrameScheduled: false,
};

document.documentElement.dataset.theme = state.theme;

let latestSettings = {};

const SEARCH_SVG = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>`;

function t(key, vars = {}) {
  const dict = I18N[state.lang] || I18N.zh;
  let text = dict[key] ?? I18N.zh[key] ?? key;
  for (const [k, v] of Object.entries(vars)) {
    text = text.replaceAll(`{${k}}`, String(v ?? ""));
  }
  return text;
}

function applyStaticI18n() {
  document.documentElement.lang = state.lang === "en" ? "en" : "zh-CN";
  document.title = t("pageTitle");

  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.dataset.i18n;
    if (key) el.textContent = t(key);
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    const key = el.dataset.i18nPlaceholder;
    if (key) el.placeholder = t(key);
  });
  document.querySelectorAll("[data-i18n-title]").forEach((el) => {
    const key = el.dataset.i18nTitle;
    if (key) el.title = t(key);
  });

  document.querySelectorAll("#btnLangToggle .lang-opt").forEach((el) => {
    el.classList.toggle("active", el.dataset.lang === state.lang);
  });

  const wsText = document.getElementById("wsMiniText");
  if (wsText) {
    wsText.textContent = state.wsConnected ? t("wsOnline") : t("wsConnecting");
  }
}

function setLanguage(lang, { persist = true } = {}) {
  const normalized = lang === "en" ? "en" : "zh";
  state.lang = normalized;
  try {
    localStorage.setItem("smarttun_lang", normalized);
  } catch (_) {}

  applyStaticI18n();
  updateHeroAndSidebar(state.stats, state.paused, latestSettings);
  if (state.lastStatusData) {
    renderV2RayNNodeBar(state.lastStatusData.v2rayn);
    renderAlerts(state.lastStatusData);
  }
  renderRules();
  renderRecommendations();
  renderFlows();
  renderPickerList();

  if (persist) {
    api("/api/settings", {
      method: "POST",
      body: JSON.stringify({ ui_language: normalized }),
    }).catch(() => {});
  }
}

function setTheme(theme, { persist = true } = {}) {
  const normalized = theme === "dark" ? "dark" : "light";
  state.theme = normalized;
  document.documentElement.dataset.theme = normalized;
  try {
    localStorage.setItem("smarttun_theme", normalized);
  } catch (_) {}

  if (window.pywebview && window.pywebview.api && typeof window.pywebview.api.set_theme === "function") {
    try {
      window.pywebview.api.set_theme(normalized);
    } catch (_) {}
  }

  if (persist) {
    api("/api/settings", {
      method: "POST",
      body: JSON.stringify({ ui_theme: normalized }),
    }).catch(() => {});
  }
}

function esc(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function formatAppIdentity(exeName, identity) {
  const cleanExe = String(exeName || "");
  if (!identity) {
    return {
      title: cleanExe,
      showExeTag: false,
      vendor: "",
      catLabel: "",
      catClass: "",
      summary: "",
    };
  }
  const display = (identity.display_name || "").trim();
  const exeStem = cleanExe.toLowerCase().replace(/\.exe$/i, "");
  const title = display || cleanExe;
  const showExeTag = title.toLowerCase() !== cleanExe.toLowerCase() && title.toLowerCase() !== exeStem;
  const catLabel =
    state.lang === "en" ? identity.category_label_en || "" : identity.category_label_zh || "";
  const summary = state.lang === "en" ? identity.summary_en || "" : identity.summary_zh || "";
  return {
    title,
    showExeTag,
    vendor: (identity.vendor || "").trim(),
    catLabel,
    catClass: identity.category || "app",
    summary,
  };
}

function appIconUrl(exeName, exePath) {
  const params = new URLSearchParams({ exe: exeName || "" });
  if (exePath) params.set("path", exePath);
  if (BOOT_ID) params.set("v", BOOT_ID);
  return `/api/app-icon?${params.toString()}`;
}

function formatBytes(bytes) {
  const units = ["B", "KB", "MB", "GB"];
  let val = Number(bytes || 0);
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i++;
  }
  return `${val.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

async function api(path, options = {}) {
  const headers = {
    "Content-Type": "application/json",
    "X-SmartTun-Token": SESSION_TOKEN,
    ...(options.headers || {}),
  };
  const resp = await fetch(path, { ...options, headers });
  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(text || `HTTP ${resp.status}`);
  }
  return resp.json();
}

function switchTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${tabName}`);
  });
}

function showTransientAlert(msg) {
  const stack = document.getElementById("alertStack");
  if (!stack) return;
  const bar = document.createElement("div");
  bar.className = "alert-bar";
  bar.textContent = msg;
  stack.prepend(bar);
  setTimeout(() => bar.remove(), 4500);
}

function updateHeroAndSidebar(stats, paused, settings) {
  state.stats = stats || {};
  state.paused = Boolean(paused);

  const eff = state.stats.effective_state || (state.paused ? "paused" : "readonly");
  const banner = document.getElementById("heroBanner");
  const title = document.getElementById("heroTitle");
  const sub = document.getElementById("heroSubtitle");
  const chip = document.getElementById("heroMetricChip");
  const btnPause = document.getElementById("btnTogglePause");
  const btnElevate = document.getElementById("btnElevate");
  const btnProbe = document.getElementById("btnProbeNow");

  banner.className = `hero-banner state-${eff}`;

  const host = settings?.upstream_host || "127.0.0.1";
  const port = settings?.upstream_port || 10808;
  const lat = stats.upstream_latency_ms != null ? ` · ${stats.upstream_latency_ms}ms` : "";
  const totalBytes = formatBytes((stats.bytes_sent || 0) + (stats.bytes_received || 0));

  chip.textContent = t("heroChip", { flows: stats.active_tcp_flows || 0, bytes: totalBytes });
  chip.classList.toggle("hidden", eff === "companion_standby" || eff === "stopped");

  if (eff === "active") {
    title.textContent = t("heroActive");
    sub.textContent = t("heroActiveSub", { host, port, lat });
    btnPause.textContent = t("btnPause");
    btnPause.classList.remove("hidden");
    btnProbe.classList.add("hidden");
  } else if (eff === "waiting_upstream") {
    title.textContent = t("heroWaiting");
    sub.textContent = t("heroWaitingSub", { host, port });
    btnPause.classList.add("hidden");
    btnProbe.classList.remove("hidden");
  } else if (eff === "companion_standby") {
    title.textContent = t("heroStandby");
    sub.textContent = t("heroStandbySub");
    btnPause.classList.add("hidden");
    btnProbe.classList.remove("hidden");
  } else if (eff === "paused") {
    title.textContent = t("heroPaused");
    sub.textContent = t("heroPausedSub");
    btnPause.textContent = t("btnResume");
    btnPause.classList.remove("hidden");
    btnProbe.classList.add("hidden");
  } else {
    title.textContent = t("heroReadonly");
    sub.textContent =
      state.lang === "zh" && stats.last_error ? stats.last_error : t("heroReadonlySub");
    btnPause.classList.add("hidden");
    btnProbe.classList.add("hidden");
  }

  btnElevate.classList.toggle("hidden", Boolean(stats.is_admin));

  const upDot = document.getElementById("upstreamMiniDot");
  const upText = document.getElementById("upstreamMiniText");
  if (stats.upstream_ready) {
    upDot.className = "dot ok";
    upText.textContent = t("upstreamReady", { port, lat });
  } else {
    upDot.className = "dot warn";
    upText.textContent = t("upstreamWaiting", { port });
  }

  document.getElementById("statTcp").textContent = stats.total_tcp_redirected ?? 0;
  document.getElementById("statDns").textContent = stats.total_dns_intercepted ?? 0;
  document.getElementById("statQuic").textContent = stats.total_quic_dropped ?? 0;
  document.getElementById("statUdp").textContent = stats.total_udp_relayed ?? 0;

  // 同步底部三段式“零虚拟网卡实时链路”可视化状态条
  const interceptCount = state.rules.filter((r) => r.policy !== "direct_bypass").length;
  const pipeAppsDot = document.getElementById("pipeAppsDot");
  const pipeAppsText = document.getElementById("pipeAppsText");
  const pipeDriverDot = document.getElementById("pipeDriverDot");
  const pipeDriverText = document.getElementById("pipeDriverText");
  const pipeUpstreamDot = document.getElementById("pipeUpstreamDot");
  const pipeUpstreamText = document.getElementById("pipeUpstreamText");

  if (pipeAppsText) {
    pipeAppsText.textContent = t("pipeApps", { n: interceptCount });
    pipeAppsDot.className = `pipe-dot ${interceptCount > 0 ? "ok" : "idle"}`;
  }
  if (pipeDriverText) {
    const drvOk = eff === "active" || eff === "waiting_upstream" || Boolean(stats.driver_ready && stats.is_admin);
    pipeDriverText.textContent = drvOk ? t("pipeDriverOk") : t("pipeDriverWait");
    pipeDriverDot.className = `pipe-dot ${drvOk ? "ok" : "warn"}`;
  }
  if (pipeUpstreamText) {
    pipeUpstreamText.textContent = stats.upstream_ready
      ? t("pipeUpstreamOk", { port, lat })
      : t("pipeUpstreamWait", { port });
    pipeUpstreamDot.className = `pipe-dot ${stats.upstream_ready ? "ok" : "warn"}`;
  }
}

function renderV2RayNNodeBar(v2raynData) {
  const bar = document.getElementById("v2raynNodeBar");
  if (!bar) return;
  const node = v2raynData && v2raynData.active_node;
  if (!node || !node.available) {
    bar.classList.add("hidden");
    return;
  }
  bar.classList.remove("hidden");

  const regionPill = document.getElementById("nodeRegionPill");
  const remarksEl = document.getElementById("nodeRemarks");
  const protoPill = document.getElementById("nodeProtoPill");
  const delayDot = document.getElementById("nodeDelayDot");
  const delayText = document.getElementById("nodeDelayText");
  const trafficPill = document.getElementById("nodeTrafficPill");
  const routingPill = document.getElementById("nodeRoutingPill");

  const regionName = state.lang === "en" ? node.region_en : node.region_zh;
  const flag = node.region_flag || "";
  if (regionName) {
    regionPill.textContent = flag ? `${flag} ${regionName}` : regionName;
  } else {
    regionPill.textContent = t("nodeRegionUnknown");
  }

  // 若节点名称前自带与 regionPill 相同的旗帜，则去掉重复旗帜让展示更利落
  let cleanRemarks = (node.remarks || "").trim();
  if (flag && cleanRemarks.startsWith(flag)) {
    cleanRemarks = cleanRemarks.slice(flag.length).trim();
  }
  remarksEl.textContent = cleanRemarks || node.remarks || "-";
  remarksEl.title = node.subscription_name
    ? `${node.remarks} (${t("nodeSubTooltip", { sub: node.subscription_name })})`
    : node.remarks;

  if (node.protocol) {
    protoPill.textContent = node.protocol;
    protoPill.classList.remove("hidden");
  } else {
    protoPill.classList.add("hidden");
  }

  // 延迟优先显示本机实测值，其次显示 v2rayN 已测值
  if (!state.testingLatency) {
    const ms = node.live_delay_ms != null ? node.live_delay_ms : node.delay_ms;
    if (typeof ms === "number" && ms > 0) {
      delayText.textContent = `${ms} ms`;
      delayDot.className = `node-delay-dot ${ms < 160 ? "good" : ms < 350 ? "mid" : "slow"}`;
    } else {
      delayText.textContent = t("nodeUntested");
      delayDot.className = "node-delay-dot idle";
    }
  }

  // 剩余流量 + 重置/到期提示（若无订阅剩余信息则优雅回退今日节点用量）
  const trafficParts = [];
  if (node.remaining_traffic) {
    trafficParts.push(t("nodeTrafficRemain", { val: node.remaining_traffic }));
    if (node.reset_info) trafficParts.push(t("nodeTrafficReset", { val: node.reset_info }));
  } else if (node.today_bytes > 0) {
    trafficParts.push(t("nodeTodayUsed", { val: formatBytes(node.today_bytes) }));
  }

  if (trafficParts.length) {
    trafficPill.textContent = trafficParts.join(" · ");
    const tipParts = [];
    if (node.subscription_name) tipParts.push(t("nodeSubTooltip", { sub: node.subscription_name }));
    if (node.expire_date) tipParts.push(t("nodeTrafficExpire", { val: node.expire_date }));
    if (node.total_bytes > 0) tipParts.push(`Total: ${formatBytes(node.total_bytes)}`);
    trafficPill.title = tipParts.join(" · ");
    trafficPill.classList.remove("hidden");
  } else {
    trafficPill.classList.add("hidden");
  }

  if (node.routing_name) {
    routingPill.textContent = node.routing_name;
    routingPill.classList.remove("hidden");
  } else {
    routingPill.classList.add("hidden");
  }
}

function renderAlerts(statusData) {
  const stack = document.getElementById("alertStack");
  const bars = [];
  const v2 = statusData.v2rayn || {};
  const stats = statusData.stats || {};

  if (v2.tun_enabled) {
    bars.push(
      `<div class="alert-bar">
        <span>⚠ ${esc(t("alertTunOn"))}</span>
        <button type="button" class="btn btn-sm btn-soft" data-action="rescan">${esc(t("alertTunSync"))}</button>
      </div>`
    );
  }
  if (!stats.driver_ready) {
    bars.push(
      `<div class="alert-bar">
        <span>⚠ ${esc(t("alertNoDriver"))}</span>
        <button type="button" class="btn btn-sm btn-primary" data-action="install-driver">${esc(t("btnInstallDriver"))}</button>
      </div>`
    );
  }
  stack.innerHTML = bars.join("");
}

function renderRules() {
  const box = document.getElementById("rulesList");
  const totalCount = state.rules.length;
  const interceptCount = state.rules.filter((r) => r.policy !== "direct_bypass").length;
  const bypassCount = totalCount - interceptCount;
  document.getElementById("navRuleCount").textContent = totalCount;

  const fAll = document.getElementById("filterAll");
  const fInt = document.getElementById("filterIntercept");
  const fByp = document.getElementById("filterBypass");
  if (fAll) fAll.textContent = t("filterAll", { n: totalCount });
  if (fInt) fInt.textContent = t("filterIntercept", { n: interceptCount });
  if (fByp) fByp.textContent = t("filterBypass", { n: bypassCount });
  document.querySelectorAll("#ruleFilterPills .filter-pill").forEach((el) => {
    el.classList.toggle("active", el.dataset.ruleFilter === state.ruleFilter);
  });

  const pipeAppsText = document.getElementById("pipeAppsText");
  const pipeAppsDot = document.getElementById("pipeAppsDot");
  if (pipeAppsText) {
    pipeAppsText.textContent = t("pipeApps", { n: interceptCount });
    if (pipeAppsDot) pipeAppsDot.className = `pipe-dot ${interceptCount > 0 ? "ok" : "idle"}`;
  }

  if (!totalCount) {
    box.innerHTML = `<div class="empty-card">${esc(t("rulesEmpty"))}</div>`;
    return;
  }

  const visibleRules = state.rules.filter((r) => {
    if (state.ruleFilter === "intercept") return r.policy !== "direct_bypass";
    if (state.ruleFilter === "bypass") return r.policy === "direct_bypass";
    return true;
  });

  if (!visibleRules.length) {
    box.innerHTML = `<div class="empty-card">${esc(t("rulesFilterEmpty"))}</div>`;
    return;
  }

  const effActive = state.stats.effective_state === "active";

  box.innerHTML = visibleRules
    .map((r) => {
      const live = state.perAppStatus[r.exe_name] || {};
      const isInterceptPolicy = r.policy !== "direct_bypass";
      const isLiveNow = effActive && isInterceptPolicy && Boolean(live.active);
      const isExpanded = state.expandedRules.has(r.exe_name);
      const cardTone = !isInterceptPolicy
        ? "is-bypass"
        : isLiveNow
          ? "is-live"
          : r.policy === "force_proxy"
            ? "is-force"
            : "";

      let dotClass = "app-dot";
      let metaText = t("appMetaIdle");
      let metaClass = "app-live-meta";

      if (!isInterceptPolicy) {
        dotClass = "app-dot bypass";
        metaText = t("appMetaBypass");
      } else if (isLiveNow) {
        dotClass = "app-dot live";
        metaClass = "app-live-meta live-text";
        const parts = [t("appMetaLive")];
        if (live.active_flows > 0) parts.push(t("appMetaActiveFlows", { n: live.active_flows }));
        if (live.last_domain) parts.push(live.last_domain);
        else if (live.last_target) parts.push(live.last_target);
        if (live.bytes_transferred > 0) parts.push(formatBytes(live.bytes_transferred));
        metaText = parts.join(" · ");
      } else if (!effActive && isInterceptPolicy) {
        metaText =
          state.stats.effective_state === "waiting_upstream"
            ? t("appMetaWaitingUpstream")
            : t("appMetaInactive");
      } else if (live.total_connections > 0) {
        metaText = t("appMetaIdleCount", {
          n: live.total_connections,
          bytes: formatBytes(live.bytes_transferred),
        });
      }

      const exeAttr = esc(r.exe_name);
      const idInfo = formatAppIdentity(r.exe_name, r.identity);
      const subExeBadge = idInfo.showExeTag
        ? `<span class="app-exe-pill">${exeAttr}</span>`
        : idInfo.vendor && idInfo.vendor.toLowerCase() !== idInfo.title.toLowerCase()
          ? `<span class="app-exe-pill">${esc(idInfo.vendor)}</span>`
          : "";

      return `
        <div class="app-card ${cardTone}">
          <div class="app-row-main">
            <div class="app-identity">
              <div class="app-icon-wrap">
                <img class="app-exe-icon" src="${esc(appIconUrl(r.exe_name, r.exe_path))}" alt="" loading="lazy" />
                <span class="${dotClass}"></span>
              </div>
              <div class="app-title-col">
                <div class="app-title-line">
                  <span class="app-title">${esc(idInfo.title)}</span>
                  ${subExeBadge}
                </div>
                <div class="${metaClass}">${esc(metaText)}</div>
              </div>
            </div>

            <div class="app-controls">
              <div class="seg-control">
                <button type="button" class="seg-btn ${r.policy === "smart_proxy" ? "active" : ""}" data-val="smart_proxy" data-action="rule-policy" data-exe="${exeAttr}">${esc(t("policySmart"))}</button>
                <button type="button" class="seg-btn ${r.policy === "force_proxy" ? "active" : ""}" data-val="force_proxy" data-action="rule-policy" data-exe="${exeAttr}">${esc(t("policyForce"))}</button>
                <button type="button" class="seg-btn ${r.policy === "direct_bypass" ? "active" : ""}" data-val="direct_bypass" data-action="rule-policy" data-exe="${exeAttr}">${esc(t("policyDirect"))}</button>
              </div>
              <button type="button" class="btn-icon" title="${esc(t("btnAdvanced"))}" data-action="toggle-adv" data-exe="${exeAttr}">···</button>
              <button type="button" class="btn-icon danger" title="${esc(t("btnRemove"))}" data-action="remove-rule" data-exe="${exeAttr}">✕</button>
            </div>
          </div>

          <div class="app-advanced ${isExpanded ? "" : "hidden"}">
            <div class="adv-item">
              <span>${esc(t("flagOnlyOverseas"))}</span>
              <label class="switch sm">
                <input type="checkbox" ${r.only_overseas_ip ? "checked" : ""} data-rule-flag="only_overseas_ip" data-exe="${exeAttr}" />
                <span class="slider"></span>
              </label>
            </div>
            <div class="adv-item">
              <span>${esc(t("flagDropQuic"))}</span>
              <label class="switch sm">
                <input type="checkbox" ${r.drop_quic_udp443 ? "checked" : ""} data-rule-flag="drop_quic_udp443" data-exe="${exeAttr}" />
                <span class="slider"></span>
              </label>
            </div>
            <div class="adv-item">
              <span>${esc(t("flagUdpProxy"))}</span>
              <label class="switch sm">
                <input type="checkbox" ${r.enable_udp_proxy ? "checked" : ""} data-rule-flag="enable_udp_proxy" data-exe="${exeAttr}" />
                <span class="slider"></span>
              </label>
            </div>
            <div class="adv-item">
              <span>${esc(t("flagChildren"))}</span>
              <label class="switch sm">
                <input type="checkbox" ${r.include_children ? "checked" : ""} data-rule-flag="include_children" data-exe="${exeAttr}" />
                <span class="slider"></span>
              </label>
            </div>
          </div>
        </div>
      `;
    })
    .join("");
}

function renderRecommendations() {
  const box = document.getElementById("recommendationsList");
  const n = state.recommendations.length;
  const navBadge = document.getElementById("navRecCount");
  navBadge.textContent = n;
  navBadge.classList.toggle("hidden", n === 0);
  document.getElementById("recBadge").textContent = n;

  if (!n) {
    box.innerHTML = `<div class="empty-inline">${esc(t("discoverEmpty"))}</div>`;
    return;
  }

  box.innerHTML = state.recommendations
    .map((r) => {
      const exeAttr = esc(r.exe_name);
      const pathAttr = esc(r.exe_path || "");
      const idInfo = formatAppIdentity(r.exe_name, r.identity);
      const reasons = (r.reasons || []).map((x) => `<li>${esc(x)}</li>`).join("");
      const evRows = (r.evidences || [])
        .slice(-6)
        .map(
          (e) =>
            `<div class="ev-row">[${esc(e.protocol)}] ${esc(e.remote_ip)}:${e.remote_port} (${esc(
              e.country_code || "-"
            )}) — ${esc(e.summary)}</div>`
        )
        .join("");

      const metaSubParts = [r.exe_name];
      if (idInfo.vendor) metaSubParts.push(idInfo.vendor);
      const isCalmService =
        idInfo.catClass === "driver_service" ||
        idInfo.catClass === "system_store" ||
        idInfo.catClass === "background_service";

      return `
        <div class="rec-card ${isCalmService ? "is-service" : ""}">
          <div class="rec-top">
            <div class="rec-name-wrap">
              <img class="rec-exe-icon" src="${esc(appIconUrl(r.exe_name, r.exe_path))}" alt="" loading="lazy" />
              <div class="rec-title-col">
                <div class="rec-title-line">
                  <span class="rec-name">${esc(idInfo.title)}</span>
                  ${idInfo.catLabel ? `<span class="cat-badge cat-${esc(idInfo.catClass)}">${esc(idInfo.catLabel)}</span>` : ""}
                </div>
                <div class="rec-subline">${esc(metaSubParts.join(" · "))}</div>
              </div>
            </div>
            <span class="rec-score">${esc(t("riskScore", { score: r.score }))}</span>
          </div>
          ${idInfo.summary ? `<div class="rec-identity-hint">${esc(idInfo.summary)}</div>` : ""}
          <ul class="rec-reasons">${reasons}</ul>
          <details class="ev-details">
            <summary>${esc(t("viewEvidence", { n: (r.evidences || []).length }))}</summary>
            ${evRows}
          </details>
          <div class="rec-actions">
            <button type="button" class="btn btn-sm btn-green" data-action="quick-policy" data-exe="${exeAttr}" data-path="${pathAttr}" data-val="smart_proxy">${esc(t("policySmart"))}</button>
            <button type="button" class="btn btn-sm btn-violet" data-action="quick-policy" data-exe="${exeAttr}" data-path="${pathAttr}" data-val="force_proxy">${esc(t("policyForce"))}</button>
            <button type="button" class="btn btn-sm btn-soft" data-action="quick-policy" data-exe="${exeAttr}" data-path="${pathAttr}" data-val="direct_bypass">${esc(t("policyIgnore"))}</button>
          </div>
        </div>
      `;
    })
    .join("");
}

function renderFlows() {
  const box = document.getElementById("flowList");
  if (!state.flows.length) {
    box.innerHTML = `<div class="empty-inline">${esc(t("flowsEmpty"))}</div>`;
    return;
  }
  const labels = {
    tcp_proxy: t("flowTcp"),
    dns_proxy: t("flowDns"),
    quic_drop: t("flowQuic"),
    udp_proxy: t("flowUdp"),
    direct_skip: t("flowSkip"),
  };
  box.innerHTML = state.flows
    .slice()
    .reverse()
    .slice(0, 80)
    .map(
      (f) => `
      <div class="flow-row">
        <span class="flow-tag ${esc(f.action)}">${esc(labels[f.action] || f.action)}</span>
        <span title="PID ${f.pid}">${esc(f.exe_name)}</span>
        <span>${esc(f.domain ? `${f.domain} (${f.target})` : f.target)}</span>
      </div>
    `
    )
    .join("");
}

function scheduleFlowRender() {
  if (state.flowFrameScheduled) return;
  state.flowFrameScheduled = true;
  requestAnimationFrame(() => {
    state.flowFrameScheduled = false;
    renderFlows();
  });
}

function scheduleRefresh(delayMs = 180) {
  if (state.refreshTimer) clearTimeout(state.refreshTimer);
  state.refreshTimer = setTimeout(() => {
    state.refreshTimer = null;
    refreshAll().catch((err) => showTransientAlert(t("errRefresh", { err: err.message })));
  }, delayMs);
}

async function quickSetPolicy(exeName, policy, exePath = null) {
  try {
    await api("/api/rules", {
      method: "POST",
      body: JSON.stringify({ exe_name: exeName, exe_path: exePath || null, policy }),
    });
    await refreshAll();
  } catch (err) {
    showTransientAlert(t("errSetPolicy", { exe: exeName, err: err.message }));
  }
}

async function updateRuleField(exeName, field, value) {
  const existing = state.rules.find((r) => r.exe_name === exeName);
  if (!existing) return;
  try {
    const { identity: _ignoredIdentity, ...cleanRule } = existing;
    const updated = { ...cleanRule, [field]: value };
    await api("/api/rules", { method: "POST", body: JSON.stringify(updated) });
    await refreshAll();
  } catch (err) {
    showTransientAlert(t("errUpdate", { exe: exeName, err: err.message }));
  }
}

async function removeRule(exeName) {
  try {
    await api(`/api/rules/${encodeURIComponent(exeName)}`, { method: "DELETE" });
    state.expandedRules.delete(exeName);
    await refreshAll();
  } catch (err) {
    showTransientAlert(t("errDelete", { exe: exeName, err: err.message }));
  }
}

async function triggerRescan() {
  try {
    await api("/api/control/rescan-v2rayn", { method: "POST" });
    await refreshAll();
  } catch (err) {
    showTransientAlert(t("errRescan", { err: err.message }));
  }
}

async function installDriverFromUI(btnEl) {
  if (btnEl) {
    btnEl.disabled = true;
    btnEl.textContent = t("btnInstallingDriver");
  }
  try {
    await api("/api/control/setup-driver", { method: "POST" });
    showTransientAlert(t("driverInstallOk"));
    await refreshAll();
  } catch (err) {
    showTransientAlert(t("errOp", { err: err.message }));
    if (btnEl) {
      btnEl.disabled = false;
      btnEl.textContent = t("btnInstallDriver");
    }
  }
}

async function refreshAll() {
  const [statusData, recs, rules, flows] = await Promise.all([
    api("/api/status"),
    api("/api/recommendations"),
    api("/api/rules"),
    api("/api/flows"),
  ]);

  latestSettings = statusData.settings || {};
  if (
    (latestSettings.ui_language === "zh" || latestSettings.ui_language === "en") &&
    latestSettings.ui_language !== state.lang
  ) {
    state.lang = latestSettings.ui_language;
    try {
      localStorage.setItem("smarttun_lang", state.lang);
    } catch (_) {}
    applyStaticI18n();
  }
  if (
    (latestSettings.ui_theme === "light" || latestSettings.ui_theme === "dark") &&
    latestSettings.ui_theme !== state.theme
  ) {
    setTheme(latestSettings.ui_theme, { persist: false });
  }

  state.lastStatusData = statusData;
  state.perAppStatus = statusData.per_app_status || {};
  state.recommendations = recs;
  state.rules = rules;
  state.flows = flows;

  updateHeroAndSidebar(statusData.stats, statusData.paused, latestSettings);
  renderV2RayNNodeBar(statusData.v2rayn);
  renderAlerts(statusData);
  renderRules();
  renderRecommendations();
  renderFlows();

  document.getElementById("setHost").value = latestSettings.upstream_host || "127.0.0.1";
  document.getElementById("setPort").value = latestSettings.upstream_port || 10808;
  document.getElementById("setDns").value = latestSettings.remote_dns_server || "1.1.1.1";
  document.getElementById("setThreshold").value = latestSettings.auto_recommend_threshold || 60;
  document.getElementById("setV2rayDir").value = latestSettings.v2rayn_dir || "";
  document.getElementById("setKillSwitch").checked = Boolean(latestSettings.strict_kill_switch);
  document.getElementById("setCompanionPopup").checked =
    latestSettings.companion_popup_on_v2rayn !== false;
  document.getElementById("toggleCompanionTask").checked = Boolean(
    statusData.companion_task_installed
  );
  renderPickerList();
}

function updatePickerLeadingIcon(exeName, exePath) {
  const leading = document.getElementById("pickerLeading");
  if (!leading) return;
  if (exeName && exeName.includes(".")) {
    leading.innerHTML = `<img src="${esc(appIconUrl(exeName, exePath))}" alt="" />`;
  } else {
    leading.innerHTML = SEARCH_SVG;
  }
}

function setPickerOpen(open) {
  state.pickerOpen = Boolean(open);
  const dd = document.getElementById("pickerDropdown");
  if (!dd) return;
  dd.classList.toggle("hidden", !state.pickerOpen);
  if (state.pickerOpen) {
    renderPickerList();
  }
}

function renderPickerList() {
  const listEl = document.getElementById("pickerList");
  const headerEl = document.getElementById("pickerHeaderLabel");
  if (!listEl) return;

  const query = (document.getElementById("inputExeName")?.value || "").trim().toLowerCase();
  const managedSet = new Set(state.rules.map((r) => r.exe_name.toLowerCase()));

  const filtered = state.runningApps.filter((app) => {
    if (!query && !state.showSystemProcs && !app.is_user_app) {
      return false;
    }
    if (!query) return true;
    return (
      app.exe_name.toLowerCase().includes(query) ||
      (app.display_name || "").toLowerCase().includes(query) ||
      (app.vendor || "").toLowerCase().includes(query) ||
      (app.category_label_zh || "").toLowerCase().includes(query) ||
      (app.category_label_en || "").toLowerCase().includes(query) ||
      (app.folder_hint || "").toLowerCase().includes(query)
    );
  });

  if (headerEl) {
    headerEl.textContent = query
      ? t("pickerMatch", { n: filtered.length })
      : state.showSystemProcs
        ? t("pickerAllProcs", { n: filtered.length })
        : t("pickerDesktopApps", { n: filtered.length });
  }

  if (!filtered.length) {
    listEl.innerHTML = `<div class="picker-empty">${esc(
      query ? t("pickerEmptyQuery", { q: query }) : t("pickerEmptyAll")
    )}</div>`;
    return;
  }

  listEl.innerHTML = filtered
    .slice(0, 60)
    .map((app) => {
      const managed = managedSet.has(app.exe_name.toLowerCase());
      const primaryName = (app.display_name || "").trim() || app.exe_name;
      const subParts = [];
      if (primaryName.toLowerCase() !== app.exe_name.toLowerCase()) {
        subParts.push(app.exe_name);
      }
      if (app.vendor && !primaryName.toLowerCase().includes(app.vendor.toLowerCase())) {
        subParts.push(app.vendor);
      } else if (app.folder_hint) {
        subParts.push(app.folder_hint);
      }
      if (app.pid_count > 1) subParts.push(t("pickerProcsUnit", { n: app.pid_count }));
      return `
        <button type="button" class="picker-item" data-exe="${esc(app.exe_name)}" data-path="${esc(app.exe_path || "")}">
          <img class="picker-item-icon" src="${esc(appIconUrl(app.exe_name, app.exe_path))}" alt="" loading="lazy" />
          <div class="picker-item-info">
            <div class="picker-item-name">${esc(primaryName)}</div>
            <div class="picker-item-sub">${esc(subParts.join(" · ") || t("pickerSysProc"))}</div>
          </div>
          ${managed ? `<span class="picker-managed-tag">${esc(t("pickerManaged"))}</span>` : ""}
        </button>
      `;
    })
    .join("");
}

async function loadRunningProcesses() {
  try {
    state.runningApps = await api("/api/processes");
    if (state.pickerOpen) renderPickerList();
  } catch (_) {}
}

function connectWebSocket() {
  const dot = document.getElementById("wsMiniDot");
  const text = document.getElementById("wsMiniText");
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const qs = new URLSearchParams({ token: SESSION_TOKEN }).toString();
  const ws = new WebSocket(`${proto}://${location.host}/ws/events?${qs}`);

  ws.onopen = () => {
    state.wsConnected = true;
    dot.className = "dot ok";
    text.textContent = t("wsOnline");
  };

  ws.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      if (msg.type === "heartbeat") {
        state.perAppStatus = msg.data.per_app_status || state.perAppStatus;
        updateHeroAndSidebar(msg.data.stats, msg.data.paused, latestSettings);
        renderRules();
      } else if (msg.type === "stats") {
        updateHeroAndSidebar(msg.data, state.paused, latestSettings);
      } else if (msg.type === "flow") {
        state.flows.push(msg.data);
        if (state.flows.length > 150) state.flows.shift();
        scheduleFlowRender();
      } else if (
        msg.type === "recommendation" ||
        msg.type === "rules_updated" ||
        msg.type === "upstream_change" ||
        msg.type === "v2rayn_status"
      ) {
        scheduleRefresh(180);
      }
    } catch (_) {}
  };

  ws.onclose = () => {
    state.wsConnected = false;
    dot.className = "dot warn";
    text.textContent = t("wsReconnecting");
    setTimeout(connectWebSocket, 2200);
  };
}

// 顶栏暗夜 / 浅色主题一键切换按钮
document.getElementById("btnThemeToggle").addEventListener("click", () => {
  setTheme(state.theme === "dark" ? "light" : "dark", { persist: true });
});

// v2rayN 节点实时端到端延迟测速按钮
document.getElementById("btnTestNodeLatency").addEventListener("click", async () => {
  if (state.testingLatency) return;
  const btn = document.getElementById("btnTestNodeLatency");
  const delayText = document.getElementById("nodeDelayText");
  const delayDot = document.getElementById("nodeDelayDot");
  state.testingLatency = true;
  if (btn) btn.classList.add("is-testing");
  if (delayText) delayText.textContent = t("nodeTesting");
  try {
    const res = await api("/api/control/test-node-latency", { method: "POST" });
    if (res && typeof res.delay_ms === "number" && res.delay_ms > 0) {
      if (state.lastStatusData && state.lastStatusData.v2rayn && res.active_node) {
        state.lastStatusData.v2rayn.active_node = res.active_node;
      }
      if (delayText) delayText.textContent = `${res.delay_ms} ms`;
      if (delayDot) {
        delayDot.className = `node-delay-dot ${
          res.delay_ms < 160 ? "good" : res.delay_ms < 350 ? "mid" : "slow"
        }`;
      }
    } else {
      if (delayText) delayText.textContent = t("nodeTimeout");
      if (delayDot) delayDot.className = "node-delay-dot slow";
    }
  } catch (_) {
    if (delayText) delayText.textContent = t("nodeTimeout");
    if (delayDot) delayDot.className = "node-delay-dot slow";
  } finally {
    state.testingLatency = false;
    if (btn) btn.classList.remove("is-testing");
  }
});

// 顶栏中 / 英文一键切换按钮
document.getElementById("btnLangToggle").addEventListener("click", () => {
  setLanguage(state.lang === "zh" ? "en" : "zh", { persist: true });
});

// 统一事件委托（零内联 onclick/onchange，严格满足 CSP script-src 'self' 且杜绝 DOM XSS）
document.addEventListener("click", (ev) => {
  const target = ev.target.closest("[data-action]");
  if (target) {
    const action = target.dataset.action;
    const exe = target.dataset.exe || "";
    const val = target.dataset.val || "";
    const path = target.dataset.path || null;

    if (action === "rule-policy" && exe && val) {
      updateRuleField(exe, "policy", val);
    } else if (action === "quick-policy" && exe && val) {
      quickSetPolicy(exe, val, path);
    } else if (action === "toggle-adv" && exe) {
      if (state.expandedRules.has(exe)) state.expandedRules.delete(exe);
      else state.expandedRules.add(exe);
      renderRules();
    } else if (action === "remove-rule" && exe) {
      removeRule(exe);
    } else if (action === "rescan") {
      triggerRescan();
    } else if (action === "install-driver") {
      installDriverFromUI(target);
    }
    return;
  }

  const picker = document.getElementById("appPicker");
  if (picker && !picker.contains(ev.target)) {
    setPickerOpen(false);
  }
});

document.addEventListener("change", (ev) => {
  const input = ev.target;
  if (input && input.dataset && input.dataset.ruleFlag && input.dataset.exe) {
    updateRuleField(input.dataset.exe, input.dataset.ruleFlag, Boolean(input.checked));
  }
});

document.getElementById("pickerList").addEventListener("mousedown", (ev) => {
  const btn = ev.target.closest(".picker-item");
  if (!btn) return;
  ev.preventDefault();
  const exe = btn.dataset.exe || "";
  const path = btn.dataset.path || null;
  const input = document.getElementById("inputExeName");
  input.value = exe;
  state.selectedExePath = path;
  updatePickerLeadingIcon(exe, path);
  setPickerOpen(false);
});

document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

document.querySelectorAll("#ruleFilterPills .filter-pill").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.ruleFilter = btn.dataset.ruleFilter || "all";
    renderRules();
  });
});

document.querySelectorAll("#addPolicySeg .seg-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.addPolicy = btn.dataset.val;
    document.querySelectorAll("#addPolicySeg .seg-btn").forEach((b) => {
      b.classList.toggle("active", b === btn);
    });
  });
});

document.getElementById("addRuleForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = document.getElementById("inputExeName");
  const exe = input.value.trim();
  if (!exe) return;
  await quickSetPolicy(exe, state.addPolicy, state.selectedExePath);
  input.value = "";
  state.selectedExePath = null;
  updatePickerLeadingIcon("", null);
  setPickerOpen(false);
});

const exeInputEl = document.getElementById("inputExeName");
exeInputEl.addEventListener("focus", () => setPickerOpen(true));
exeInputEl.addEventListener("input", () => {
  state.selectedExePath = null;
  const val = exeInputEl.value.trim();
  const exact = state.runningApps.find((a) => a.exe_name.toLowerCase() === val.toLowerCase());
  updatePickerLeadingIcon(val, exact ? exact.exe_path : null);
  setPickerOpen(true);
});

document.getElementById("btnTogglePicker").addEventListener("click", () => {
  setPickerOpen(!state.pickerOpen);
  if (state.pickerOpen) exeInputEl.focus();
});

document.getElementById("chkShowSystemProcs").addEventListener("change", (e) => {
  state.showSystemProcs = Boolean(e.target.checked);
  renderPickerList();
});

document.getElementById("setCompanionPopup").addEventListener("change", async (e) => {
  try {
    await api("/api/settings", {
      method: "POST",
      body: JSON.stringify({ companion_popup_on_v2rayn: Boolean(e.target.checked) }),
    });
  } catch (err) {
    showTransientAlert(t("errCompanionPopup", { err: err.message }));
  }
});

document.getElementById("doctorForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const exe = document.getElementById("doctorExeInput").value.trim();
  const duration = Number(document.getElementById("doctorDuration").value);
  const btn = document.getElementById("btnRunDoctor");
  const box = document.getElementById("doctorResult");
  if (!exe) return;

  btn.disabled = true;
  btn.textContent = t("btnDoctorRunning", { n: duration });
  box.classList.remove("hidden");
  box.innerHTML = `<div class="empty-inline">${esc(t("doctorObserving", { exe }))}</div>`;

  try {
    const r = await api("/api/doctor", {
      method: "POST",
      body: JSON.stringify({ exe_name: exe, duration }),
    });
    const exeAttr = esc(r.exe_name);
    const idInfo = formatAppIdentity(r.exe_name, r.identity);
    const reasons = (r.reasons || []).map((x) => `<li>${esc(x)}</li>`).join("");
    const metaSubParts = [r.exe_name];
    if (idInfo.vendor) metaSubParts.push(idInfo.vendor);
    box.innerHTML = `
      <div class="rec-top">
        <div class="rec-name-wrap">
          <img class="rec-exe-icon" src="${esc(appIconUrl(r.exe_name, r.exe_path))}" alt="" />
          <div class="rec-title-col">
            <div class="rec-title-line">
              <span class="rec-name">${esc(idInfo.title)}</span>
              ${idInfo.catLabel ? `<span class="cat-badge cat-${esc(idInfo.catClass)}">${esc(idInfo.catLabel)}</span>` : ""}
            </div>
            <div class="rec-subline">${esc(metaSubParts.join(" · "))}</div>
          </div>
        </div>
        <span class="rec-score">${esc(r.verdict)} · ${r.score}/100</span>
      </div>
      ${idInfo.summary ? `<div class="rec-identity-hint">${esc(idInfo.summary)}</div>` : ""}
      <ul class="rec-reasons">${reasons}</ul>
      <div class="rec-actions">
        <button type="button" class="btn btn-sm btn-green" data-action="quick-policy" data-exe="${exeAttr}" data-val="smart_proxy">${esc(t("doctorSetSmart"))}</button>
        <button type="button" class="btn btn-sm btn-violet" data-action="quick-policy" data-exe="${exeAttr}" data-val="force_proxy">${esc(t("doctorSetForce"))}</button>
        <button type="button" class="btn btn-sm btn-soft" data-action="quick-policy" data-exe="${exeAttr}" data-val="direct_bypass">${esc(t("doctorSetDirect"))}</button>
      </div>
    `;
  } catch (err) {
    box.innerHTML = `<div class="alert-bar">${esc(t("doctorFailed", { err: err.message }))}</div>`;
  } finally {
    btn.disabled = false;
    btn.textContent = t("btnDoctor");
  }
});

document.getElementById("toggleCompanionTask").addEventListener("change", async (e) => {
  const checkbox = e.target;
  const msgEl = document.getElementById("companionMsg");
  checkbox.disabled = true;
  try {
    const res = await api("/api/control/companion-task", {
      method: "POST",
      body: JSON.stringify({ enabled: checkbox.checked }),
    });
    checkbox.checked = Boolean(res.installed);
    msgEl.textContent = res.message;
    msgEl.classList.remove("hidden");
  } catch (err) {
    checkbox.checked = !checkbox.checked;
    msgEl.textContent = t("errOp", { err: err.message });
    msgEl.classList.remove("hidden");
  } finally {
    checkbox.disabled = false;
  }
});

document.getElementById("settingsForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/settings", {
      method: "POST",
      body: JSON.stringify({
        upstream_host: document.getElementById("setHost").value.trim(),
        upstream_port: Number(document.getElementById("setPort").value),
        remote_dns_server: document.getElementById("setDns").value.trim(),
        auto_recommend_threshold: Number(document.getElementById("setThreshold").value),
        v2rayn_dir: document.getElementById("setV2rayDir").value.trim(),
        strict_kill_switch: document.getElementById("setKillSwitch").checked,
      }),
    });
    const hint = document.getElementById("settingsSavedHint");
    hint.classList.remove("hidden");
    setTimeout(() => hint.classList.add("hidden"), 2200);
    await refreshAll();
  } catch (err) {
    showTransientAlert(t("errSaveSettings", { err: err.message }));
  }
});

document.getElementById("btnTogglePause").addEventListener("click", async () => {
  await api(state.paused ? "/api/control/resume" : "/api/control/pause", { method: "POST" });
  await refreshAll();
});

document.getElementById("btnRescan").addEventListener("click", triggerRescan);

document.getElementById("btnProbeNow").addEventListener("click", async () => {
  await api("/api/control/probe-upstream", { method: "POST" });
  await refreshAll();
});

document.getElementById("btnElevate").addEventListener("click", async () => {
  await api("/api/control/elevate", { method: "POST" });
});

document.getElementById("btnRestart").addEventListener("click", async () => {
  const btn = document.getElementById("btnRestart");
  const label = document.getElementById("btnRestartLabel");
  if (btn) btn.disabled = true;
  if (label) label.textContent = t("btnRestarting");
  try {
    await api("/api/control/restart", { method: "POST" });
  } catch (err) {
    showTransientAlert(t("errOp", { err: err.message }));
    if (btn) btn.disabled = false;
    if (label) label.textContent = t("btnRestart");
  }
});

let nativeInitialized = false;
function initNativeWindowControls() {
  if (nativeInitialized) return;
  const controls = document.getElementById("windowControls");
  const titlebar = document.getElementById("titlebar");
  const resizeBox = document.getElementById("resizeHandles");
  const hasNativeApi = Boolean(window.pywebview && window.pywebview.api);
  if (!hasNativeApi || !controls) return;
  nativeInitialized = true;

  controls.classList.remove("hidden");
  if (resizeBox) {
    resizeBox.classList.remove("hidden");
    resizeBox.querySelectorAll(".resize-handle").forEach((handle) => {
      handle.addEventListener("mousedown", (ev) => {
        if (ev.button !== 0) return;
        ev.preventDefault();
        const dir = handle.dataset.resize;
        if (dir && typeof window.pywebview.api.start_resize === "function") {
          window.pywebview.api.start_resize(dir);
        }
      });
    });
  }

  const btnPick = document.getElementById("btnPickExeFile");
  if (btnPick && typeof window.pywebview.api.pick_exe_file === "function") {
    btnPick.classList.remove("hidden");
    btnPick.addEventListener("click", async () => {
      const picked = await window.pywebview.api.pick_exe_file();
      if (picked && picked.exe_name) {
        const input = document.getElementById("inputExeName");
        input.value = picked.exe_name;
        state.selectedExePath = picked.exe_path || null;
        updatePickerLeadingIcon(picked.exe_name, picked.exe_path);
        setPickerOpen(false);
      }
    });
  }

  if (window.pywebview.api && typeof window.pywebview.api.set_theme === "function") {
    try {
      window.pywebview.api.set_theme(state.theme);
    } catch (_) {}
  }

  document.getElementById("btnWinMin").addEventListener("click", () => {
    window.pywebview.api.minimize();
  });
  document.getElementById("btnWinMax").addEventListener("click", () => {
    window.pywebview.api.toggle_maximize();
  });
  document.getElementById("btnWinClose").addEventListener("click", () => {
    window.pywebview.api.close_window();
  });
  titlebar.addEventListener("dblclick", (ev) => {
    if (ev.target.closest(".window-controls") || ev.target.closest(".lang-toggle")) return;
    window.pywebview.api.toggle_maximize();
  });
}

document.addEventListener("contextmenu", (ev) => {
  const tag = (ev.target && ev.target.tagName) || "";
  if (tag === "INPUT" || tag === "TEXTAREA") return;
  ev.preventDefault();
});

window.addEventListener("pywebviewready", initNativeWindowControls);
if (window.pywebview && window.pywebview.api) {
  initNativeWindowControls();
}

applyStaticI18n();
refreshAll();
loadRunningProcesses();
connectWebSocket();
setInterval(() => {
  if (!document.hidden) {
    loadRunningProcesses();
  }
}, 20000);
setInterval(() => {
  if (!document.hidden) {
    api("/api/v2rayn-node")
      .then((v2raynData) => {
        if (state.lastStatusData) {
          state.lastStatusData.v2rayn = v2raynData;
        }
        renderV2RayNNodeBar(v2raynData);
      })
      .catch(() => {});
  }
}, 15000);
