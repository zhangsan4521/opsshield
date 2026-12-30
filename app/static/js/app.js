/* OpsShield V2.0 SPA Router, 4-Space Liquid Glass Rail & ⌘K AI Copilot Overlay */
window.OpsShield = window.OpsShield || {};

(function (ns) {
  let currentView = "dashboard";
  let currentMode = "intranet";
  let lastIntranetView = "dashboard";
  const THEME_KEY = "opsshield_theme_v20";

  const VIEW_RENDERERS = {
    dashboard: () => ns.renderDashboard(),
    assets: () => ns.renderAssets(),
    scanner: () => ns.renderScanner(),
    workshop: () => ns.renderWorkshop(),
    patcher: () => ns.renderPatcher(),
    rollback: () => ns.renderRollback(),
    guide: () => ns.renderGuide(),
  };

  const VIEW_SPACE = {
    dashboard: "mission",
    scanner: "discover",
    assets: "discover",
    workshop: "online",
    patcher: "remediate",
    rollback: "timeline",
    guide: "guide",
  };

  const VIEW_SUBTITLE = {
    dashboard: "内网离线端 · 智盾总览",
    scanner: "内网离线端 · 漏洞清单与离线摆渡",
    assets: "内网离线端 · 多架构资产纳管",
    workshop: "外网联网端 · 公网 CVE 同步与离线备包",
    patcher: "内网离线端 · 热修与逐项验真",
    rollback: "内网离线端 · 时光回滚与审计",
    guide: "内网离线端 · 使用说明与排障指南",
  };

  /* -------------------------------------------------------------------------
   * Counters & Badges
   * ------------------------------------------------------------------------- */
  ns.animateCounters = function (root = document) {
    if (ns.motion && typeof ns.motion.animateCounters === "function") {
      ns.motion.animateCounters(root);
    }
  };

  ns.updateSidebarBadges = function (kpis, lastScanAt) {
    const set = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.textContent = String(val ?? 0);
    };
    set("navHostCount", kpis.total_hosts ?? 0);
    set("navOpenVulnCount", kpis.open_vulns ?? 0);
    set("navBundleCount", kpis.bundles_ready ?? 0);
    set("navSnapCount", kpis.snapshots_total ?? 0);
    if (lastScanAt) set("sidebarLastScan", lastScanAt.slice(5, 16));
    const dot = document.getElementById("navOpenVulnDot");
    if (dot) dot.classList.toggle("hidden", !(Number(kpis.open_vulns || 0) > 0));
  };

  ns.intelStatus = null;

  ns.refreshIntelStatus = async function () {
    try {
      const st = await ns.api("/api/intel/status");
      ns.intelStatus = st;
      const topEl = document.getElementById("topbarCatalogVer");
      if (topEl) topEl.textContent = `${st.catalog_version} · ${st.total_rules} 条`;
      const kevEl = document.getElementById("topbarKevBadge");
      if (kevEl) {
        if (st.kev_count > 0) {
          kevEl.textContent = `KEV ${st.kev_count}`;
          kevEl.classList.remove("hidden");
        } else {
          kevEl.classList.add("hidden");
        }
      }
      const sideEl = document.getElementById("sidebarCatalogVer");
      if (sideEl) sideEl.textContent = st.catalog_version;
      return st;
    } catch (_) {
      return null;
    }
  };

  ns.refreshBadgesOnly = async function () {
    try {
      const data = await ns.api("/api/dashboard");
      ns.updateSidebarBadges(data.kpis, data.last_scan_at);
      await ns.refreshIntelStatus();
    } catch (_) {}
  };

  ns.openVulnDbModal = async function () {
    const st = (await ns.refreshIntelStatus()) || ns.intelStatus;
    if (!st) return ns.toast("无法获取漏洞库状态", "error");
    const esc = ns.escapeHtml;
    const osvStat = (st.sources_stats && st.sources_stats.osv) || {};
    const kevStat = (st.sources_stats && st.sources_stats.cisa_kev) || {};
    const body = `
      <div class="intel-metrics" style="margin-top:0;margin-bottom:14px;">
        <div class="intel-metric-box">
          <div class="intel-metric-label">当前知识库版本</div>
          <div class="intel-metric-val mono" style="font-size:13px;">${esc(st.catalog_version)}</div>
        </div>
        <div class="intel-metric-box">
          <div class="intel-metric-label">有效规则总数</div>
          <div class="intel-metric-val">${st.total_rules} 条</div>
        </div>
        <div class="intel-metric-box">
          <div class="intel-metric-label">CISA KEV 在野利用</div>
          <div class="intel-metric-val" style="color:var(--crimson);">${st.kev_count} 条</div>
        </div>
        <div class="intel-metric-box">
          <div class="intel-metric-label">整库 SHA256</div>
          <div class="intel-metric-val mono" style="font-size:12px;">${esc((st.sha256 || "").slice(0, 14))}...</div>
        </div>
      </div>

      <div class="alert-strip info">
        <div>
          <strong>数据源状态</strong>：
          OSV.dev <span class="mono">${esc(osvStat.status || "not_synced")}</span>（拉取 ${osvStat.fetched_details || 0} 条） ·
          CISA KEV <span class="mono">${esc(kevStat.status || "not_synced")}</span>（在野源 ${kevStat.feed_total || 0} 条，库内命中 ${st.kev_count} 条）<br/>
          最近更新：<span class="mono">${esc(st.updated_at)}</span>
        </div>
      </div>

      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;">
        <button class="btn btn-primary btn-sm" id="modalBtnSyncIntel">立即联网拉取最新 CVE (OSV + KEV)</button>
        <button class="btn btn-sm" id="modalBtnBrowseCves">浏览公网 CVE 情报库 (${st.total_rules} 条) →</button>
        <a class="btn btn-sm" href="/api/intel/vulndb/export">下载离线漏洞库包（方案一）</a>
        <label class="btn btn-sm" style="cursor:pointer;">
          导入离线漏洞库包 / 二合一包 (.json / .zip)
          <input type="file" id="modalVulnDbFile" accept=".json,.zip" class="hidden" />
        </label>
      </div>

      <div id="modalIntelFeedback"></div>

      <h4 style="margin:12px 0 8px;">近期同步与离线更新记录 (${(st.sync_history || []).length})</h4>
      ${
        st.sync_history && st.sync_history.length
          ? `<table class="data-table" style="border:1px solid var(--border);border-radius:8px;">
              <thead><tr><th>时间</th><th>版本演进</th><th>新增/更新</th><th>规则 / KEV</th></tr></thead>
              <tbody>
                ${st.sync_history
                  .map(
                    (h) => `<tr>
                      <td class="mono text-xs">${esc(h.synced_at)}</td>
                      <td class="mono text-xs">${esc(h.previous_version || "-")} → ${esc(h.new_version)}</td>
                      <td class="mono text-xs">+${h.added_count || 0} / ~${h.updated_count || 0}</td>
                      <td class="mono text-xs">${h.total_rules || 0} / KEV ${h.kev_count || 0}</td>
                    </tr>`
                  )
                  .join("")}
              </tbody>
            </table>`
          : `<div class="text-xs text-muted">尚未执行过公网同步或离线漏洞库导入，当前使用出厂基线种子库。</div>`
      }
    `;
    ns.openModal("漏洞知识库与离线情报同步中心", "出厂基线种子库只读保留 · 运行时版本化融合 OSV.dev 与 CISA KEV", body);

    const browseBtn = document.getElementById("modalBtnBrowseCves");
    if (browseBtn) {
      browseBtn.onclick = () => {
        ns.closeModal();
        ns.cveCatalogCache = null;
        ns.workshopTab = "cves";
        ns.navigate("workshop");
      };
    }

    document.getElementById("modalBtnSyncIntel").onclick = async () => {
      const btn = document.getElementById("modalBtnSyncIntel");
      btn.disabled = true;
      btn.textContent = "正在实时拉取 OSV.dev + CISA KEV...";
      try {
        const res = await ns.api("/api/intel/sync", { method: "POST", body: { max_per_component: 4 } });
        ns.toast(`公网情报同步完成：${res.new_version}（新增 ${res.added_count} / 更新 ${res.updated_count} / KEV ${res.kev_count}）`, res.degraded ? "warning" : "success");
        await ns.refreshIntelStatus();
        await ns.openVulnDbModal();
      } catch (e) {
        ns.toast(e.message, "error");
        btn.disabled = false;
        btn.textContent = "立即联网拉取最新 CVE (OSV + KEV)";
      }
    };

    document.getElementById("modalVulnDbFile").onchange = async (ev) => {
      const file = ev.target.files[0];
      if (!file) return;
      const fd = new FormData();
      fd.append("file", file);
      const fb = document.getElementById("modalIntelFeedback");
      if (fb) fb.innerHTML = `<div class="alert-strip info">正在验签并导入 <span class="mono">${esc(file.name)}</span>...</div>`;
      try {
        const res = await ns.api("/api/intel/vulndb/import", { method: "POST", body: fd });
        if (res.bundle_type === "all_in_one" && res.three_step_summary) {
          ns.latestAllInOneResult = res;
          const s = res.three_step_summary;
          ns.toast(
            `二合一总包单次导入三步就绪：库→${s.step1_catalog_version}，重算新发现 ${s.step2_newly_discovered_count} 洞，${s.step3_verified_packages} 补丁包配对完成！`,
            "success"
          );
          ns.closeModal();
          await ns.refreshIntelStatus();
          await ns.refreshBadgesOnly();
          ns.navigate("patcher");
          return;
        }
        ns.latestReevalReport = res;
        ns.toast(`离线漏洞库已升级至 ${res.new_version}，免连机重算新发现 ${res.reeval_report.newly_discovered_count} 个漏洞！`, "success");
        ns.closeModal();
        await ns.refreshIntelStatus();
        await ns.refreshBadgesOnly();
        ns.navigate("scanner");
      } catch (e) {
        if (fb) fb.innerHTML = `<div class="alert-strip danger">${esc(e.message)}</div>`;
        ns.toast(e.message, "error");
      } finally {
        ev.target.value = "";
      }
    };
  };

  ns.setWorkMode = function (mode) {
    const isOnline = mode === "online";
    currentMode = isOnline ? "online" : "intranet";
    document.documentElement.setAttribute("data-domain", isOnline ? "online" : "offline");
    document.title = isOnline
      ? "[外网联网端] OpsShield 御盾 2.0.1 — 公网情报与备包工坊"
      : "[内网离线端] OpsShield 御盾 2.0.1 — 零中断热修复平台";

    const btnOffline = document.getElementById("btnModeOffline");
    const btnOnline = document.getElementById("btnModeOnline");
    if (btnOffline) {
      btnOffline.classList.toggle("active", !isOnline);
      btnOffline.setAttribute("aria-selected", String(!isOnline));
    }
    if (btnOnline) {
      btnOnline.classList.toggle("active", isOnline);
      btnOnline.setAttribute("aria-selected", String(isOnline));
    }

    const railBadge = document.getElementById("railDomainBadge");
    if (railBadge) railBadge.textContent = isOnline ? "联网" : "离线";

    const lockIcon = document.getElementById("domainPillLockIcon");
    const globeIcon = document.getElementById("domainPillGlobeIcon");
    const pillPrefix = document.getElementById("domainPillPrefix");
    if (lockIcon) lockIcon.classList.toggle("hidden", isOnline);
    if (globeIcon) globeIcon.classList.toggle("hidden", !isOnline);
    if (pillPrefix) pillPrefix.textContent = isOnline ? "联网源 ·" : "离线库 ·";

    const scanBtn = document.getElementById("btnQuickScan");
    const scanLabel = document.getElementById("quickScanLabel");
    if (scanLabel) scanLabel.textContent = isOnline ? "同步公网 CVE" : "只读扫描";
    if (scanBtn) scanBtn.title = isOnline ? "联网拉取最新 OSV.dev + CISA KEV 漏洞情报" : "执行全量只读基线扫描";

    if (ns.motion && typeof ns.motion.refreshAmbientTheme === "function") {
      ns.motion.refreshAmbientTheme();
    }
  };

  ns.navigate = async function (view) {
    if (!VIEW_RENDERERS[view]) view = "dashboard";
    if (view !== "patcher" && ns.kittyStage && typeof ns.kittyStage.unmount === "function") {
      ns.kittyStage.unmount();
    }
    if (view === "workshop" && currentView && currentView !== "workshop") {
      lastIntranetView = currentView;
    } else if (view !== "workshop") {
      lastIntranetView = view;
    }
    currentView = view;
    ns.setWorkMode(view === "workshop" ? "online" : "intranet");

    const space = VIEW_SPACE[view] || "mission";
    document.querySelectorAll(".v2-rail-item").forEach((item) => {
      item.classList.toggle("active", item.dataset.space === space);
    });
    const subEl = document.getElementById("spaceSubtitle");
    if (subEl) subEl.textContent = VIEW_SUBTITLE[view] || "OpsShield 御盾 2.0";

    const container = document.getElementById("viewContainer");
    if (ns.motion) ns.motion.setScanningState(true);
    try {
      await VIEW_RENDERERS[view]();
      if (ns.motion) {
        ns.motion.choreographView(container);
      } else {
        ns.animateCounters(container);
      }
      ns.enhanceCodeBlocks(container);
    } catch (e) {
      container.innerHTML = `<div class="alert-strip danger">加载视图失败：${ns.escapeHtml(e.message)}</div>`;
    } finally {
      if (ns.motion) setTimeout(() => ns.motion.setScanningState(false), 160);
    }
  };

  /* -------------------------------------------------------------------------
   * Theme Switcher (Obsidian Titanium Dark ⇄ Ceramic Light)
   * ------------------------------------------------------------------------- */
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem(THEME_KEY, theme);
    const sun = document.getElementById("themeIconSun");
    const moon = document.getElementById("themeIconMoon");
    if (sun && moon) {
      sun.classList.toggle("hidden", theme !== "dark");
      moon.classList.toggle("hidden", theme === "dark");
    }
  }

  function toggleTheme() {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    const triggerEl = document.getElementById("btnThemeToggle");
    if (ns.motion && typeof ns.motion.transitionTheme === "function") {
      ns.motion.transitionTheme(next, triggerEl, applyTheme);
    } else {
      applyTheme(next);
    }
    ns.toast(next === "dark" ? "已切换至「Obsidian Titanium 曜石钛」" : "已切换至「Ceramic Light 陶瓷白」", "info");
  }

  ns.openArchModal = function () {
    const modalCard = document.getElementById("modalCard");
    if (modalCard) modalCard.classList.add("modal-arch");
    ns.openModal(
      "OpsShield 御盾 · 交互式跨网安全架构图",
      "点击任意模块检视对应源码、数据契约与安全红线；可切换方案一 / 方案二数据流向",
      `<iframe class="arch-iframe" src="/static/architecture.html?v=20261227-1" title="OpsShield 交互式架构拓扑"></iframe>`,
      `<a class="btn btn-sm" href="/static/architecture.html" target="_blank" rel="noopener">新标签页打开</a>
       <button class="btn btn-sm btn-primary" onclick="OpsShield.closeModal()">关闭</button>`
    );
  };

  const origCloseModal = ns.closeModal;
  ns.closeModal = function () {
    origCloseModal();
    setTimeout(() => {
      const modalCard = document.getElementById("modalCard");
      const backdrop = document.getElementById("modalBackdrop");
      if (modalCard && backdrop && backdrop.classList.contains("hidden")) {
        modalCard.classList.remove("modal-arch");
      }
    }, 170);
  };

  ns.jumpToScannerFilter = function (filter) {
    ns.pendingScanFilter = filter;
    ns.navigate("scanner");
  };

  /* -------------------------------------------------------------------------
   * Global ⌘K Liquid Glass AI Copilot Overlay (Figma Screen 04)
   * ------------------------------------------------------------------------- */
  const COMMANDS = [
    { id: "nav-dashboard", cat: "空间", title: "智盾总览 Mission Control", desc: "Shield Pulse 安全指数与智能修复波次计划", keywords: "dashboard mission 总览 首页 态势", run: () => ns.navigate("dashboard") },
    { id: "nav-scanner", cat: "空间", title: "发现中心 · 漏洞清单与 SBOM", desc: "Backport 防误报、方案一重算与二合一离线包导入", keywords: "scanner cve vuln 漏洞 扫描 清单 sbom 发现", run: () => ns.navigate("scanner") },
    { id: "nav-assets", cat: "空间", title: "发现中心 · 多架构资产", desc: "管理麒麟 ARM64、Ubuntu、CentOS 与 Windows 主机", keywords: "assets host 资产 主机 架构", run: () => ns.navigate("assets") },
    { id: "nav-workshop", cat: "空间", title: "发现中心 · 外网备包工坊", desc: "同步 OSV.dev + CISA KEV、构建二合一离线总包", keywords: "workshop online bundle 备包 外网 情报 二合一", run: () => ns.navigate("workshop") },
    { id: "nav-patcher", cat: "空间", title: "热修与逐项验证工作台", desc: "Blast-Radius 冲击半径预演、6 步流水线与 4 项探针验真", keywords: "patcher hotfix verify 热修 修复 验证", run: () => ns.navigate("patcher") },
    { id: "nav-rollback", cat: "空间", title: "时光回滚与合规审计", desc: "快照回滚与 HTML / MD / JSON 验收报告导出", keywords: "rollback audit report 回滚 快照 审计 报告", run: () => ns.navigate("rollback") },
    { id: "nav-guide", cat: "帮助", title: "使用说明与 SSH 排障指南", desc: "5 分钟上手、离线双方案、麒麟/QEMU SSH 排障与快捷键", keywords: "guide help docs manual ssh qemu 使用 说明 帮助 指南 排障 教程", run: () => ns.navigate("guide") },
    { id: "act-scan", cat: "执行", title: "立即执行全量只读扫描", desc: "无 Agent 只读采集所有纳管主机的软件底账", keywords: "scan run 扫描 全量", run: () => document.getElementById("btnQuickScan")?.click() },
    { id: "act-intel", cat: "情报", title: "打开漏洞知识库同步中心", desc: "查看 SHA256、KEV 计数并导入/导出离线漏洞库", keywords: "intel osv kev vulndb 漏洞库 同步", run: () => ns.openVulnDbModal() },
    { id: "act-theme", cat: "外观", title: "切换深色曜石钛 / 浅色陶瓷主题", desc: "平滑圆形转场切换双模设计系统", keywords: "theme dark light 主题 暗黑 浅色", run: () => toggleTheme() },
  ];

  let cmdFiltered = [...COMMANDS];
  let cmdActiveIdx = 0;

  function renderCmdList() {
    const listEl = document.getElementById("cmdList");
    if (!listEl) return;
    const esc = ns.escapeHtml;
    if (!cmdFiltered.length) {
      listEl.innerHTML = `<div class="text-xs text-muted" style="padding:10px 8px;">未匹配快捷指令 — 按 <kbd>Enter</kbd> 或点击「研判」直接向御盾 AI 副驾提问。</div>`;
      return;
    }
    listEl.innerHTML = cmdFiltered
      .slice(0, 6)
      .map(
        (c, i) => `
      <button type="button" class="cmd-item ${i === cmdActiveIdx ? "active" : ""}" data-cmd-idx="${i}">
        <div class="cmd-item-left">
          <span class="cmd-item-title">${esc(c.title)}</span>
          <span class="cmd-item-desc">${esc(c.desc)}</span>
        </div>
        <span class="cmd-item-cat">${esc(c.cat)}</span>
      </button>`
      )
      .join("");
    listEl.querySelectorAll(".cmd-item").forEach((btn) => {
      btn.onclick = () => executeCmd(Number(btn.dataset.cmdIdx));
    });
  }

  function executeCmd(idx) {
    const item = cmdFiltered[idx];
    if (!item) return;
    ns.closeCmdPalette();
    item.run();
  }

  async function refreshCopilotEngineBadge() {
    try {
      const cfg = await ns.api("/api/intelligence/copilot/config");
      const lbl = document.getElementById("copilotEngineLabel");
      if (lbl) {
        lbl.textContent = cfg.enabled
          ? `内网 LLM 已启用（${cfg.provider} · ${cfg.model}）· 异常自动降级离线图谱`
          : "纯内网离线引擎 · 可插拔 Ollama / vLLM / OpenAI 兼容接口（当前：规则图谱零模型模式）";
      }
      return cfg;
    } catch (_) {
      return null;
    }
  }

  function runCopilotAction(act) {
    ns.closeCmdPalette();
    if (act.type === "execute_wave") {
      ns.selectedWaveId = act.wave_id || "wave_1";
      ns.runWaveFlow(ns.selectedWaveId, act.mode || "dry_run");
    } else if (act.type === "open_finding") {
      ns.selectedFindingId = act.finding_id || null;
      ns.navigate("patcher");
    } else if (act.type === "export_sbom") {
      ns.exportSbomFlow();
    } else if (act.type === "export_report") {
      window.location.href = `/api/reports/export?fmt=${encodeURIComponent(act.fmt || "html")}`;
    } else if (act.type === "navigate_filter") {
      ns.jumpToScannerFilter(act.filter || "all");
    } else if (act.type === "open_vulndb") {
      ns.openVulnDbModal();
    } else if (act.type === "navigate") {
      ns.navigate(act.view || "dashboard");
    }
  }

  ns.askCopilot = async function (queryText) {
    const q = String(queryText || "").trim();
    if (!q) return;
    const slot = document.getElementById("copilotAnswerSlot");
    const cfgSlot = document.getElementById("copilotConfigSlot");
    const inp = document.getElementById("cmdInput");
    if (inp) inp.value = q;
    if (cfgSlot) cfgSlot.classList.add("hidden");
    if (!slot) return;
    const esc = ns.escapeHtml;
    slot.classList.remove("hidden");
    slot.innerHTML = `<div class="copilot-answer-card"><div class="text-xs text-secondary">正在检索本地 VulnDB、KEV 与资产活跃图谱…</div></div>`;
    try {
      const res = await ns.api("/api/intelligence/copilot/query", {
        method: "POST",
        body: { query: q, use_llm: true },
      });
      const modeTag = res.engine_mode === "intranet_llm" ? "内网 LLM 增强" : "确定性图谱";
      slot.innerHTML = `
        <div class="copilot-answer-card copilot-anim">
          <div class="copilot-ans-head">
            <span class="copilot-ans-title">${esc(res.title)}</span>
            <span class="copilot-conf-pill">置信度 ${res.confidence}% · ${esc(modeTag)}</span>
          </div>
          ${res.llm_note ? `<div class="alert-strip warning" style="margin:0;padding:8px 10px;font-size:11.5px;">${esc(res.llm_note)}</div>` : ""}
          <p class="copilot-ans-summary">${esc(res.summary)}</p>
          ${
            res.markdown
              ? `<div class="code-block" style="max-height:170px;margin:0;">${esc(res.markdown)}</div>`
              : ""
          }
          ${
            res.matches && res.matches.length
              ? `<div class="copilot-match-list">
                  ${res.matches
                    .map(
                      (m) => `<button type="button" class="copilot-match-row copilot-anim" data-copilot-fid="${m.finding_id}">
                        <div style="min-width:0;">
                          <div class="mono" style="font-size:12px;font-weight:600;">${esc(m.host_name)} <span class="text-muted">· ${m.arch === "aarch64" ? "ARM64" : "x64"}</span></div>
                          <div class="mono text-xs text-secondary">${esc(m.cve_id)} · ${esc(m.component)} · 风险分 ${m.risk_score}</div>
                        </div>
                        <span class="pill ${m.patch_level === "L4" ? "pill-warning" : "pill-safe"}">${esc(m.plan_label)}</span>
                      </button>`
                    )
                    .join("")}
                </div>`
              : ""
          }
          ${
            res.actions && res.actions.length
              ? `<div class="copilot-actions">
                  ${res.actions
                    .map(
                      (a, idx) => `<button type="button" class="btn btn-sm ${a.primary ? "btn-primary" : ""}" data-copilot-act="${idx}">${esc(a.label)}</button>`
                    )
                    .join("")}
                </div>`
              : ""
          }
        </div>
      `;
      slot.querySelectorAll("[data-copilot-fid]").forEach((btn) => {
        btn.onclick = () => {
          ns.selectedFindingId = Number(btn.dataset.copilotFid);
          ns.closeCmdPalette();
          ns.navigate("patcher");
        };
      });
      slot.querySelectorAll("[data-copilot-act]").forEach((btn) => {
        btn.onclick = () => runCopilotAction(res.actions[Number(btn.dataset.copilotAct)]);
      });
      if (ns.enhanceCodeBlocks) ns.enhanceCodeBlocks(slot);
      if (ns.motion && typeof ns.motion.animateCopilotAnswer === "function") {
        ns.motion.animateCopilotAnswer(slot);
      }
    } catch (e) {
      slot.innerHTML = `<div class="alert-strip danger" style="margin:0;">${esc(e.message)}</div>`;
    }
  };

  async function toggleLlmConfigPanel() {
    const slot = document.getElementById("copilotConfigSlot");
    if (!slot) return;
    if (!slot.classList.contains("hidden")) {
      slot.classList.add("hidden");
      return;
    }
    const cfg = (await refreshCopilotEngineBadge()) || {
      enabled: false,
      provider: "ollama",
      endpoint_url: "http://127.0.0.1:11434/api/chat",
      model: "qwen2.5:7b",
      timeout_sec: 6,
      api_key: "",
    };
    const esc = ns.escapeHtml;
    slot.classList.remove("hidden");
    slot.innerHTML = `
      <div class="copilot-config-card">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <strong style="font-size:12.5px;">可插拔内网 LLM 配置（可选 · 默认关闭走离线规则图谱）</strong>
          <label style="display:inline-flex;align-items:center;gap:6px;font-size:12px;cursor:pointer;">
            <input type="checkbox" id="llmEnabled" ${cfg.enabled ? "checked" : ""} /> 启用内网模型增强
          </label>
        </div>
        <div class="copilot-config-grid">
          <div>
            <label class="form-label">协议类型</label>
            <select class="select" id="llmProvider">
              <option value="ollama" ${cfg.provider === "ollama" ? "selected" : ""}>Ollama (/api/chat)</option>
              <option value="openai_compatible" ${cfg.provider === "openai_compatible" ? "selected" : ""}>OpenAI 兼容 (vLLM / OneAPI)</option>
            </select>
          </div>
          <div>
            <label class="form-label">模型名称</label>
            <input class="input mono" id="llmModel" value="${esc(cfg.model)}" />
          </div>
          <div style="grid-column:1 / -1;">
            <label class="form-label">内网接口地址</label>
            <input class="input mono" id="llmEndpoint" value="${esc(cfg.endpoint_url)}" />
          </div>
          <div>
            <label class="form-label">API Key（可选，留空保留）</label>
            <input class="input mono" type="password" id="llmKey" value="${esc(cfg.api_key || "")}" placeholder="无鉴权可留空" />
          </div>
          <div>
            <label class="form-label">超时降级秒数</label>
            <input class="input mono" type="number" min="2" max="30" id="llmTimeout" value="${cfg.timeout_sec || 6}" />
          </div>
        </div>
        <div style="display:flex;justify-content:flex-end;gap:8px;">
          <button type="button" class="btn btn-xs" id="btnCancelLlmCfg">收起</button>
          <button type="button" class="btn btn-xs btn-primary" id="btnSaveLlmCfg">保存配置</button>
        </div>
      </div>
    `;
    document.getElementById("btnCancelLlmCfg").onclick = () => slot.classList.add("hidden");
    document.getElementById("btnSaveLlmCfg").onclick = async () => {
      try {
        await ns.api("/api/intelligence/copilot/config", {
          method: "PUT",
          body: {
            enabled: document.getElementById("llmEnabled").checked,
            provider: document.getElementById("llmProvider").value,
            model: document.getElementById("llmModel").value,
            endpoint_url: document.getElementById("llmEndpoint").value,
            api_key: document.getElementById("llmKey").value,
            timeout_sec: Number(document.getElementById("llmTimeout").value || 6),
          },
        });
        ns.toast("内网 AI 副驾配置已保存（密钥已脱敏留存）", "success");
        await refreshCopilotEngineBadge();
        slot.classList.add("hidden");
      } catch (e) {
        ns.toast(e.message, "error");
      }
    };
  }

  ns.openCmdPalette = function () {
    const backdrop = document.getElementById("cmdBackdrop");
    const input = document.getElementById("cmdInput");
    if (!backdrop || !input) return;
    if (ns.motion) ns.motion.cancelOverlayClose(backdrop, null);
    cmdFiltered = [...COMMANDS];
    cmdActiveIdx = 0;
    input.value = "";
    backdrop.classList.remove("hidden");
    renderCmdList();
    refreshCopilotEngineBadge();
    requestAnimationFrame(() => input.focus());
  };

  ns.closeCmdPalette = function () {
    const backdrop = document.getElementById("cmdBackdrop");
    if (!backdrop) return;
    if (ns.motion) {
      ns.motion.closeOverlaySmooth(backdrop, null, 140);
    } else {
      backdrop.classList.add("hidden");
    }
  };

  function init() {
    const savedTheme = localStorage.getItem(THEME_KEY) || "dark";
    applyTheme(savedTheme);
    if (ns.motion) {
      ns.motion.initSpotlightBorders();
      ns.motion.initAmbientCanvas(document.getElementById("ambientCanvas"));
    }

    document.getElementById("btnThemeToggle").onclick = toggleTheme;
    document.getElementById("brandHome").onclick = () => ns.navigate("dashboard");

    document.querySelectorAll(".v2-rail-item").forEach((btn) => {
      btn.onclick = () => ns.navigate(btn.dataset.view);
    });

    const btnModeOffline = document.getElementById("btnModeOffline");
    if (btnModeOffline) {
      btnModeOffline.onclick = () => {
        if (currentMode === "online") {
          ns.navigate(lastIntranetView || "dashboard");
          ns.toast("已切换至 🔒 内网离线端（零外网隔离模式）", "info");
        }
      };
    }
    const btnModeOnline = document.getElementById("btnModeOnline");
    if (btnModeOnline) {
      btnModeOnline.onclick = () => {
        if (currentMode !== "online") {
          ns.navigate("workshop");
          ns.toast("已切换至 🌐 外网联网端（公网 CVE 同步与离线备包）", "info");
        }
      };
    }

    const cmdBtn = document.getElementById("btnCmdPalette");
    if (cmdBtn) cmdBtn.onclick = () => ns.openCmdPalette();
    const cmdBackdrop = document.getElementById("cmdBackdrop");
    if (cmdBackdrop) {
      cmdBackdrop.onclick = (ev) => {
        if (ev.target.id === "cmdBackdrop") ns.closeCmdPalette();
      };
    }

    const askBtn = document.getElementById("btnCopilotAsk");
    const cmdInput = document.getElementById("cmdInput");
    if (askBtn && cmdInput) {
      askBtn.onclick = () => ns.askCopilot(cmdInput.value);
    }
    if (cmdInput) {
      cmdInput.addEventListener("input", () => {
        const q = cmdInput.value.trim().toLowerCase();
        cmdFiltered = q
          ? COMMANDS.filter((c) => `${c.title} ${c.desc} ${c.cat} ${c.keywords}`.toLowerCase().includes(q))
          : [...COMMANDS];
        cmdActiveIdx = 0;
        renderCmdList();
      });
      cmdInput.addEventListener("keydown", (ev) => {
        if (ev.key === "ArrowDown" && cmdFiltered.length) {
          ev.preventDefault();
          cmdActiveIdx = (cmdActiveIdx + 1) % Math.min(6, cmdFiltered.length);
          renderCmdList();
        } else if (ev.key === "ArrowUp" && cmdFiltered.length) {
          ev.preventDefault();
          const len = Math.min(6, cmdFiltered.length);
          cmdActiveIdx = (cmdActiveIdx - 1 + len) % len;
          renderCmdList();
        } else if (ev.key === "Enter") {
          ev.preventDefault();
          const raw = cmdInput.value.trim();
          const looksNatural = raw.length >= 6 || /[？?]|哪些|怎么|为什么|解释|生成|报告|周报|cve-/i.test(raw);
          if (raw && (looksNatural || cmdFiltered.length === 0)) {
            ns.askCopilot(raw);
          } else if (cmdFiltered.length > 0) {
            executeCmd(cmdActiveIdx);
          }
        }
      });
    }

    document.querySelectorAll("[data-prompt]").forEach((btn) => {
      btn.onclick = () => ns.askCopilot(btn.dataset.prompt);
    });
    const cfgBtn = document.getElementById("btnToggleLlmConfig");
    if (cfgBtn) cfgBtn.onclick = () => toggleLlmConfigPanel();

    document.getElementById("btnQuickScan").onclick = async () => {
      const btn = document.getElementById("btnQuickScan");
      btn.disabled = true;
      if (ns.motion) ns.motion.setScanningState(true);
      try {
        if (currentMode === "online") {
          const res = await ns.api("/api/intel/sync", { method: "POST", body: { max_per_component: 4 } });
          ns.latestSyncResult = res;
          ns.cveCatalogCache = null;
          ns.toast(
            `公网情报同步完成：${res.new_version}（新增 ${res.added_count} / 更新 ${res.updated_count} / KEV ${res.kev_count}）`,
            res.degraded ? "warning" : "success"
          );
          await ns.refreshIntelStatus();
          await ns.navigate("workshop");
        } else {
          const res = await ns.api("/api/scan", { method: "POST", body: {} });
          if (res.warnings && res.warnings.length) {
            ns.toast(`扫描完成（${res.warnings.length} 台主机连接异常）：${res.warnings[0]}`, "warning");
          } else {
            ns.toast(`全量只读扫描完成：待修 ${res.open_vulns} 项 · Backport 免升 ${res.backport_safe} 项 · 内存旧库 ${res.stale_memory_so} 项`, "success");
          }
          await ns.refreshIntelStatus();
          await ns.navigate(currentView);
        }
      } catch (e) {
        ns.toast(e.message, "error");
      } finally {
        btn.disabled = false;
        if (ns.motion) ns.motion.setScanningState(false);
      }
    };

    const vulnPill = document.getElementById("btnVulnDbPill");
    if (vulnPill) vulnPill.onclick = () => ns.openVulnDbModal();

    document.getElementById("btnCloseDrawer").onclick = ns.closeDrawer;
    document.getElementById("drawerBackdrop").onclick = ns.closeDrawer;
    document.getElementById("btnCloseModal").onclick = ns.closeModal;
    document.getElementById("modalBackdrop").onclick = (ev) => {
      if (ev.target.id === "modalBackdrop") ns.closeModal();
    };

    document.addEventListener("keydown", (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        const isOpen = cmdBackdrop && !cmdBackdrop.classList.contains("hidden");
        if (isOpen) ns.closeCmdPalette();
        else ns.openCmdPalette();
        return;
      }
      if (ev.key === "Escape") {
        if (cmdBackdrop && !cmdBackdrop.classList.contains("hidden")) {
          ns.closeCmdPalette();
        } else {
          ns.closeDrawer();
          ns.closeModal();
        }
      }
    });

    ns.refreshIntelStatus();
    ns.navigate("dashboard");
  }

  document.addEventListener("DOMContentLoaded", init);
})(window.OpsShield);
