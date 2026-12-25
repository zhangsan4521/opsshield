/* OpsShield API client & shared UI utilities */
window.OpsShield = window.OpsShield || {};

(function (ns) {
  ns.escapeHtml = function (str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  };

  ns.api = async function (path, options = {}) {
    const opts = { ...options };
    if (opts.body && !(opts.body instanceof FormData) && typeof opts.body === "object") {
      opts.headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
      opts.body = JSON.stringify(opts.body);
    }
    const resp = await fetch(path, opts);
    if (!resp.ok) {
      let msg = `请求失败 (${resp.status})`;
      try {
        const err = await resp.json();
        msg = err.detail || err.message || msg;
      } catch (_) {}
      throw new Error(msg);
    }
    const ct = resp.headers.get("content-type") || "";
    if (ct.includes("application/json")) return resp.json();
    return resp.text();
  };

  ns.toast = function (message, type = "info") {
    const stack = document.getElementById("toastStack");
    if (!stack) return;
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = message;
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transition = "opacity 0.25s";
      setTimeout(() => el.remove(), 260);
    }, 3600);
  };

  ns.openDrawer = function (title, subtitle, html) {
    document.getElementById("drawerTitle").textContent = title;
    document.getElementById("drawerSubtitle").textContent = subtitle || "";
    document.getElementById("drawerBody").innerHTML = html;
    document.getElementById("drawerBackdrop").classList.remove("hidden");
    document.getElementById("detailDrawer").classList.remove("hidden");
    document.getElementById("detailDrawer").setAttribute("aria-hidden", "false");
  };

  ns.closeDrawer = function () {
    document.getElementById("drawerBackdrop").classList.add("hidden");
    document.getElementById("detailDrawer").classList.add("hidden");
    document.getElementById("detailDrawer").setAttribute("aria-hidden", "true");
  };

  ns.openModal = function (title, subtitle, bodyHtml, footerHtml = "") {
    document.getElementById("modalTitle").textContent = title;
    document.getElementById("modalSubtitle").textContent = subtitle || "";
    document.getElementById("modalBody").innerHTML = bodyHtml;
    document.getElementById("modalFooter").innerHTML =
      footerHtml || `<button class="btn" onclick="OpsShield.closeModal()">关闭</button>`;
    document.getElementById("modalBackdrop").classList.remove("hidden");
  };

  ns.closeModal = function () {
    document.getElementById("modalBackdrop").classList.add("hidden");
  };

  ns.severityBadge = function (sev) {
    const map = {
      critical: ["严重", "pill-critical"],
      high: ["高危", "pill-high"],
      medium: ["中危", "pill-L2"],
      low: ["低危/安全", "pill-safe"],
    };
    const [label, cls] = map[sev] || [sev, "pill-neutral"];
    return `<span class="pill ${cls}">${ns.escapeHtml(label)}</span>`;
  };

  ns.levelBadge = function (lvl) {
    const labels = {
      L1: "L1 真热修零中断",
      L2: "L2 集群滚动",
      L3: "L3 软链秒切",
      L4: "L4 静默预装",
    };
    return `<span class="pill pill-${ns.escapeHtml(lvl)}">${ns.escapeHtml(labels[lvl] || lvl)}</span>`;
  };

  ns.statusBadge = function (status, findingType) {
    if (findingType === "backport_fixed" || status === "safe_backport") {
      return `<span class="pill pill-safe">Backport 已修 · 免升级</span>`;
    }
    const map = {
      open: ["待修复", "pill-critical"],
      patched: ["已热修复", "pill-safe"],
      pending_reboot: ["已预装 · 待维护窗重启", "pill-L4"],
      rolled_back: ["已回滚", "pill-warning"],
      active: ["已生效 · 可回滚", "pill-safe"],
      succeeded: ["执行成功", "pill-safe"],
      preview: ["干跑预演", "pill-blue"],
      failed: ["执行异常", "pill-critical"],
    };
    const [label, cls] = map[status] || [status, "pill-neutral"];
    return `<span class="pill ${cls}">${ns.escapeHtml(label)}</span>`;
  };

  ns.archTag = function (arch) {
    const isArm = arch === "aarch64" || arch === "arm64";
    return `<span class="arch-tag ${isArm ? "arm" : ""}">${ns.escapeHtml(arch)}</span>`;
  };

  ns.kevBadge = function (isKev) {
    return isKev ? `<span class="pill pill-kev">在野利用 KEV</span>` : "";
  };

  ns.newBadge = function (isNew) {
    return isNew ? `<span class="pill pill-new">NEW 新检出</span>` : "";
  };

  ns.bundleTypeBadge = function (btype) {
    if (btype === "all_in_one") {
      return `<span class="pill pill-blue">二合一总包 (库+补丁)</span>`;
    }
    return `<span class="pill pill-neutral">补丁包</span>`;
  };

  ns.topologyLabel = function (topo) {
    return { standalone: "单机节点", cluster_node: "集群节点", lb_node: "负载均衡双节点" }[topo] || topo;
  };

  ns.downloadJson = function (obj, filename) {
    const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };
})(window.OpsShield);
