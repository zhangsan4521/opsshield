/* OpsShield SPA Router, Dual Work Mode Switcher & Theme Controller */
window.OpsShield = window.OpsShield || {};

(function (ns) {
  let currentView = "dashboard";
  let currentMode = "intranet"; // 'intranet' (Mode A) | 'online' (Mode B)

  const VIEW_RENDERERS = {
    dashboard: () => ns.renderDashboard(),
    assets: () => ns.renderAssets(),
    scanner: () => ns.renderScanner(),
    workshop: () => ns.renderWorkshop(),
    patcher: () => ns.renderPatcher(),
    rollback: () => ns.renderRollback(),
  };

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
      if (topEl) topEl.textContent = `漏洞库 ${st.catalog_version} · ${st.total_rules} 条规则`;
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
          导入离线漏洞库包并秒级重算
          <input type="file" id="modalVulnDbFile" accept=".json" class="hidden" />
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
      try {
        const res = await ns.api("/api/intel/vulndb/import", { method: "POST", body: fd });
        ns.latestReevalReport = res;
        ns.toast(`离线漏洞库已升级至 ${res.new_version}，免连机重算新发现 ${res.reeval_report.newly_discovered_count} 个漏洞！`, "success");
        ns.closeModal();
        await ns.refreshIntelStatus();
        await ns.refreshBadgesOnly();
        ns.navigate("scanner");
      } catch (e) {
        ns.toast(e.message, "error");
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

    const banner = document.getElementById("modeBanner");
    const bannerText = document.getElementById("modeBannerText");
    const bannerAction = document.getElementById("btnModeBannerAction");

    document.querySelectorAll(".nav-item").forEach((item) => item.classList.remove("mode-highlight"));

    if (mode === "online") {
      banner.classList.add("mode-online");
      bannerText.textContent =
        "当前处于【模式 B：外网联网备包端】— 实时同步 OSV.dev + CISA KEV 最新 CVE → 方案一导出离线漏洞库，或方案二导入内网 SBOM 快照一趟流构建【最新漏洞库 + 补丁包】二合一总包 (.zip)。";
      bannerAction.textContent = "直达备包工坊";
      bannerAction.onclick = () => ns.navigate("workshop");
      document.querySelector('.nav-item[data-view="workshop"]')?.classList.add("mode-highlight");
    } else {
      banner.classList.remove("mode-online");
      bannerText.textContent =
        "当前处于【模式 A：内网离线端】— 支持方案一（导入离线漏洞库 1 秒免连机重算）与方案二（导出脱敏 SBOM → 单次导入二合一总包自动升库+重算+配对补丁）→ L1–L4 平滑热修复。";
      bannerAction.textContent = "前往离线热修复";
      bannerAction.onclick = () => ns.navigate("patcher");
      ["scanner", "patcher", "rollback"].forEach((v) =>
        document.querySelector(`.nav-item[data-view="${v}"]`)?.classList.add("mode-highlight")
      );
    }
  };

  ns.navigate = async function (view) {
    if (!VIEW_RENDERERS[view]) view = "dashboard";
    currentView = view;
    document.querySelectorAll(".nav-item").forEach((item) => {
      item.classList.toggle("active", item.dataset.view === view);
    });
    const container = document.getElementById("viewContainer");
    container.innerHTML = `<div class="loading-state">正在加载视图数据...</div>`;
    try {
      await VIEW_RENDERERS[view]();
    } catch (e) {
      container.innerHTML = `<div class="alert-strip danger">加载视图失败：${ns.escapeHtml(e.message)}</div>`;
    }
  };

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("opsshield_theme", theme);
    const sun = document.getElementById("themeIconSun");
    const moon = document.getElementById("themeIconMoon");
    if (theme === "dark") {
      sun.classList.add("hidden");
      moon.classList.remove("hidden");
    } else {
      sun.classList.remove("hidden");
      moon.classList.add("hidden");
    }
  }

  function init() {
    // Restore saved theme (default light Clean Enterprise Console)
    const savedTheme = localStorage.getItem("opsshield_theme") || "light";
    applyTheme(savedTheme);

    document.getElementById("btnThemeToggle").onclick = () => {
      const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
      applyTheme(next);
    };

    document.getElementById("brandHome").onclick = () => ns.navigate("dashboard");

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
      try {
        const res = await ns.api("/api/scan", { method: "POST", body: {} });
        ns.toast(`全量只读扫描完成：待修 ${res.open_vulns} 项 · Backport 免升 ${res.backport_safe} 项 · 内存旧库 ${res.stale_memory_so} 项`, "success");
        await ns.refreshIntelStatus();
        await ns.navigate(currentView);
      } catch (e) {
        ns.toast(e.message, "error");
      } finally {
        btn.disabled = false;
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
      if (ev.key === "Escape") {
        ns.closeDrawer();
        ns.closeModal();
      }
    });

    ns.setWorkMode("intranet");
    ns.refreshIntelStatus();
    ns.navigate("dashboard");
  }

  document.addEventListener("DOMContentLoaded", init);
})(window.OpsShield);
