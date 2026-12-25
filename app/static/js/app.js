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

  ns.refreshBadgesOnly = async function () {
    try {
      const data = await ns.api("/api/dashboard");
      ns.updateSidebarBadges(data.kpis, data.last_scan_at);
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
        "当前处于【模式 B：外网联网备包端】— 导入内网脱敏需求清单 JSON → 自动按架构/同 LTS 选包 → 联网校验官方源并构建带 SHA256 的离线升级包 (.zip)。";
      bannerAction.textContent = "直达备包工坊";
      bannerAction.onclick = () => ns.navigate("workshop");
      document.querySelector('.nav-item[data-view="workshop"]')?.classList.add("mode-highlight");
    } else {
      banner.classList.remove("mode-online");
      bannerText.textContent =
        "当前处于【模式 A：内网离线端】— 只读扫描多架构资产 → 导出脱敏需求清单 → 导入离线升级包验签 → L1–L4 分级平滑热修复与一键回滚。";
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
        await ns.navigate(currentView);
      } catch (e) {
        ns.toast(e.message, "error");
      } finally {
        btn.disabled = false;
      }
    };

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
    ns.navigate("dashboard");
  }

  document.addEventListener("DOMContentLoaded", init);
})(window.OpsShield);
