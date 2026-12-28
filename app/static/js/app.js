/* OpsShield SPA Router, Dual Work Mode Switcher, Spotlight FX & Ctrl+K Tactical Command Deck */
window.OpsShield = window.OpsShield || {};

(function (ns) {
  let currentView = "dashboard";
  let currentMode = "intranet"; // 'intranet' (Mode A) | 'online' (Mode B)
  const THEME_KEY = "opsshield_theme_v26";

  const VIEW_RENDERERS = {
    dashboard: () => ns.renderDashboard(),
    assets: () => ns.renderAssets(),
    scanner: () => ns.renderScanner(),
    workshop: () => ns.renderWorkshop(),
    patcher: () => ns.renderPatcher(),
    rollback: () => ns.renderRollback(),
  };

  /* -------------------------------------------------------------------------
   * Smooth Animated Telemetry Counters (delegates to motion.js engine)
   * ------------------------------------------------------------------------- */
  ns.animateCounters = function (root = document) {
    if (ns.motion && typeof ns.motion.animateCounters === "function") {
      ns.motion.animateCounters(root);
    }
  };

  /* -------------------------------------------------------------------------
   * Sidebar Badges & Vulnerability DB Status Pill
   * ------------------------------------------------------------------------- */
  ns.updateSidebarBadges = function (kpis, lastScanAt) {
    const set = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.textContent = String(val);
    };
    set("navHostCount", kpis.total_hosts);
    set("navOpenVulnCount", kpis.open_vulns);
    set("navBundleCount", kpis.bundles_ready);
    set("navSnapCount", kpis.snapshots_total);
    if (lastScanAt) set("sidebarLastScan", lastScanAt.slice(5, 16));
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

  ns.refreshBadgesOnly = async function () {
    try {
      const data = await ns.api("/api/dashboard");
      ns.updateSidebarBadges(data.kpis, data.last_scan_at);
      await ns.refreshIntelStatus();
    } catch (_) {}
  };

  ns.setWorkMode = function (mode) {
    currentMode = mode;
    document.querySelectorAll(".mode-btn").forEach((btn) => {
      const active = btn.dataset.mode === mode;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    const switcher = document.querySelector(".mode-switcher");
    if (ns.motion && switcher) ns.motion.updateSlidingIndicator(switcher);
  };

  ns.navigate = async function (view) {
    if (!VIEW_RENDERERS[view]) view = "dashboard";
    currentView = view;
    // Keep topbar dual-mode switcher faithfully synced with the active view
    ns.setWorkMode(view === "workshop" ? "online" : "intranet");
    document.querySelectorAll(".nav-item").forEach((item) => {
      item.classList.toggle("active", item.dataset.view === view);
    });
    const navList = document.querySelector(".nav-list");
    if (ns.motion && navList) ns.motion.updateSlidingIndicator(navList);

    const container = document.getElementById("viewContainer");
    if (ns.motion) ns.motion.setScanningState(true);
    try {
      await VIEW_RENDERERS[view]();
      if (ns.motion) {
        ns.motion.choreographView(container);
      } else {
        container.classList.remove("view-enter");
        void container.offsetWidth;
        container.classList.add("view-enter");
        ns.animateCounters(container);
      }
      ns.enhanceCodeBlocks(container);
    } catch (e) {
      container.innerHTML = `<div class="alert-strip danger">加载视图失败：${ns.escapeHtml(e.message)}</div>`;
    } finally {
      if (ns.motion) setTimeout(() => ns.motion.setScanningState(false), 180);
    }
  };

  /* -------------------------------------------------------------------------
   * Theme Switcher (Default: 2026 Obsidian Dark)
   * ------------------------------------------------------------------------- */
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem(THEME_KEY, theme);
    const sun = document.getElementById("themeIconSun");
    const moon = document.getElementById("themeIconMoon");
    if (sun && moon) {
      if (theme === "dark") {
        sun.classList.remove("hidden");
        moon.classList.add("hidden");
      } else {
        sun.classList.add("hidden");
        moon.classList.remove("hidden");
      }
    }
  }

  function toggleTheme() {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    const triggerEl = document.getElementById("btnThemeToggle");
    if (ns.motion && typeof ns.motion.transitionTheme === "function") {
      ns.motion.transitionTheme(next, triggerEl, applyTheme);
    } else {
      document.documentElement.classList.add("theme-switching");
      applyTheme(next);
      void document.documentElement.offsetHeight;
      requestAnimationFrame(() => {
        document.documentElement.classList.remove("theme-switching");
      });
    }
    ns.toast(next === "dark" ? "已切换至「曜石碳黑」外观" : "已切换至「钛金冷白」外观", "info");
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
   * Global Ctrl+K / ⌘K Tactical Command Palette
   * ------------------------------------------------------------------------- */
  const COMMANDS = [
    { id: "nav-dashboard", cat: "视图", title: "安全态势总览", desc: "Bento 遥测指标、环形仪表盘与高优漏洞矩阵", keywords: "dashboard overview home 总览 首页 态势", run: () => ns.navigate("dashboard") },
    { id: "nav-assets", cat: "视图", title: "多架构资产中心", desc: "管理麒麟 V10 RPM/DEB、Ubuntu、CentOS 与 Windows 主机", keywords: "assets host server 资产 主机 架构", run: () => ns.navigate("assets") },
    { id: "nav-scanner", cat: "视图", title: "漏洞扫描与离线清单", desc: "Backport 防误报、内存旧库检测、方案一重算与 SBOM 导出", keywords: "scanner cve vuln 漏洞 扫描 清单 sbom", run: () => ns.navigate("scanner") },
    { id: "nav-workshop", cat: "视图", title: "联网备包与情报工坊", desc: "同步 OSV.dev + CISA KEV、构建二合一离线总包", keywords: "workshop online bundle 备包 外网 情报 二合一", run: () => ns.navigate("workshop") },
    { id: "nav-patcher", cat: "视图", title: "离线平滑热修复", desc: "L1–L4 策略泳道、干跑预演、灰度执行与自动回滚", keywords: "patcher hotfix canary dry-run 热修 修复 灰度", run: () => ns.navigate("patcher") },
    { id: "nav-rollback", cat: "视图", title: "回滚快照与审计报告", desc: "查看快照、一键回滚并导出 HTML/MD/JSON 验收报告", keywords: "rollback audit report 回滚 快照 审计 报告", run: () => ns.navigate("rollback") },
    { id: "act-arch", cat: "架构", title: "打开交互式跨网安全架构图", desc: "Archify 可交互拓扑：检视双域摆渡、源码契约与回滚链路", keywords: "arch archify topology diagram 架构 拓扑 图", run: () => ns.openArchModal() },
    { id: "act-scan", cat: "执行", title: "立即执行全量只读扫描", desc: "无 Agent 只读采集所有纳管主机的组件与风险基线", keywords: "scan run 扫描 全量", run: () => document.getElementById("btnQuickScan")?.click() },
    { id: "act-intel", cat: "情报", title: "打开漏洞知识库与公网 CVE 同步中心", desc: "查看运行时版本号、SHA256、KEV 计数并同步或导入离线库", keywords: "intel osv kev vulndb 漏洞库 同步 情报", run: () => ns.openVulnDbModal() },
    { id: "act-manifest", cat: "导出", title: "导出脱敏需求清单 JSON", desc: "按 OS + 架构自动去重，零敏感凭据", keywords: "manifest export json 需求 清单 导出", run: () => ns.exportManifestFlow && ns.exportManifestFlow() },
    { id: "act-sbom", cat: "导出", title: "导出脱敏 SBOM 软件版本快照", desc: "用于方案二外网碰撞并打包二合一离线总包", keywords: "sbom export snapshot 快照 方案二 导出", run: () => ns.exportSbomFlow && ns.exportSbomFlow() },
    { id: "act-theme", cat: "外观", title: "切换曜石暗黑 / 全息钛金浅色主题", desc: "即时切换指挥舱双主题光学系统", keywords: "theme dark light 主题 暗黑 浅色 外观", run: () => toggleTheme() },
  ];

  let cmdFiltered = [...COMMANDS];
  let cmdActiveIdx = 0;

  function renderCmdList() {
    const listEl = document.getElementById("cmdList");
    if (!listEl) return;
    if (!cmdFiltered.length) {
      listEl.innerHTML = `<div class="empty-state" style="padding:24px;">未匹配到相关指令，请尝试输入「扫描」「SBOM」「热修」或「主题」。</div>`;
      return;
    }
    const esc = ns.escapeHtml;
    listEl.innerHTML = cmdFiltered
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
      btn.onmouseenter = () => {
        cmdActiveIdx = Number(btn.dataset.cmdIdx);
        listEl.querySelectorAll(".cmd-item").forEach((b, j) => b.classList.toggle("active", j === cmdActiveIdx));
      };
    });
  }

  function executeCmd(idx) {
    const item = cmdFiltered[idx];
    if (!item) return;
    ns.closeCmdPalette();
    item.run();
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

  function setupSpotlight() {
    if (ns.motion && typeof ns.motion.initSpotlightBorders === "function") {
      ns.motion.initSpotlightBorders();
    }
  }

  function init() {
    // Restore saved theme (default: Obsidian Carbon Dark flagship)
    const savedTheme = localStorage.getItem(THEME_KEY) || "dark";
    applyTheme(savedTheme);
    setupSpotlight();
    if (ns.motion) {
      ns.motion.initAmbientCanvas(document.getElementById("ambientCanvas"));
      ns.motion.attachSlidingIndicator(document.querySelector(".mode-switcher"), ".mode-btn", ".mode-btn.active", { orientation: "horizontal" });
      ns.motion.attachSlidingIndicator(document.querySelector(".nav-list"), ".nav-item", ".nav-item.active", { orientation: "vertical" });
    }

    document.getElementById("btnThemeToggle").onclick = toggleTheme;
    document.getElementById("brandHome").onclick = () => ns.navigate("dashboard");

    const cmdBtn = document.getElementById("btnCmdPalette");
    if (cmdBtn) cmdBtn.onclick = () => ns.openCmdPalette();

    const cmdBackdrop = document.getElementById("cmdBackdrop");
    if (cmdBackdrop) {
      cmdBackdrop.onclick = (ev) => {
        if (ev.target.id === "cmdBackdrop") ns.closeCmdPalette();
      };
    }

    const cmdInput = document.getElementById("cmdInput");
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
        if (ev.key === "ArrowDown") {
          ev.preventDefault();
          if (cmdFiltered.length) cmdActiveIdx = (cmdActiveIdx + 1) % cmdFiltered.length;
          renderCmdList();
        } else if (ev.key === "ArrowUp") {
          ev.preventDefault();
          if (cmdFiltered.length) cmdActiveIdx = (cmdActiveIdx - 1 + cmdFiltered.length) % cmdFiltered.length;
          renderCmdList();
        } else if (ev.key === "Enter") {
          ev.preventDefault();
          executeCmd(cmdActiveIdx);
        }
      });
    }

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.onclick = () => ns.navigate(btn.dataset.view);
    });

    document.querySelectorAll(".mode-btn").forEach((btn) => {
      btn.onclick = () => {
        const m = btn.dataset.mode;
        ns.setWorkMode(m);
        if (m === "online" && currentView !== "workshop") {
          ns.navigate("workshop");
        } else if (m === "intranet" && currentView === "workshop") {
          ns.navigate("dashboard");
        }
      };
    });

    document.getElementById("btnQuickScan").onclick = async () => {
      const btn = document.getElementById("btnQuickScan");
      btn.disabled = true;
      if (ns.motion) ns.motion.setScanningState(true);
      try {
        const res = await ns.api("/api/scan", { method: "POST", body: {} });
        ns.toast(`全量只读扫描完成：待修 ${res.open_vulns} 项 · Backport 免升 ${res.backport_safe} 项 · 内存旧库 ${res.stale_memory_so} 项`, "success");
        await ns.refreshIntelStatus();
        await ns.navigate(currentView);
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

    ns.setWorkMode("intranet");
    ns.refreshIntelStatus();
    ns.navigate("dashboard");
  }

  document.addEventListener("DOMContentLoaded", init);
})(window.OpsShield);
