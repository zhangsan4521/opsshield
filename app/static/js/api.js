/* OpsShield API client, telemetry widgets & shared UI utilities */
window.OpsShield = window.OpsShield || {};

(function (ns) {
  ns.findingsById = ns.findingsById || {};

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
        const text = await resp.text();
        if (text) {
          try {
            const err = JSON.parse(text);
            msg = err.detail || err.message || msg;
          } catch (_) {
            msg = `${msg}: ${text.slice(0, 200)}`;
          }
        }
      } catch (_) {}
      throw new Error(msg);
    }
    const ct = resp.headers.get("content-type") || "";
    if (ct.includes("application/json")) return resp.json();
    return resp.text();
  };

  const TOAST_ICONS = {
    success: `<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9.5"/><path d="M8.5 12.2l2.4 2.4 4.8-5"/></svg>`,
    warning: `<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3L2.5 20h19L12 3z"/><path d="M12 9.5v4.5"/><path d="M12 17h.01"/></svg>`,
    error: `<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9.5"/><path d="M15 9l-6 6M9 9l6 6"/></svg>`,
    info: `<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9.5"/><path d="M12 11v5"/><path d="M12 8h.01"/></svg>`,
  };

  ns.toast = function (message, type = "info") {
    const stack = document.getElementById("toastStack");
    if (!stack) return;
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.innerHTML = `${TOAST_ICONS[type] || TOAST_ICONS.info}<span class="toast-msg">${ns.escapeHtml(message)}</span><span class="toast-progress" aria-hidden="true"></span>`;
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transform = "translate3d(0, 8px, 0) scale(0.98)";
      el.style.transition = "opacity 180ms cubic-bezier(0.2, 0, 0, 1), transform 180ms cubic-bezier(0.2, 0, 0, 1)";
      setTimeout(() => el.remove(), 200);
    }, 3600);
  };

  ns.enhanceCodeBlocks = function (root = document) {
    if (!root || !root.querySelectorAll) return;
    root.querySelectorAll(".code-block").forEach((block) => {
      if (block.dataset.copyEnhanced === "1") return;
      block.dataset.copyEnhanced = "1";
      const wrap = document.createElement("div");
      wrap.className = "code-block-wrap";
      block.parentNode.insertBefore(wrap, block);
      wrap.appendChild(block);

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "code-copy-btn";
      btn.textContent = "复制";
      btn.onclick = async (ev) => {
        ev.stopPropagation();
        const text = block.textContent || "";
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(text);
          } else {
            const ta = document.createElement("textarea");
            ta.value = text;
            ta.style.position = "fixed";
            ta.style.opacity = "0";
            document.body.appendChild(ta);
            ta.select();
            document.execCommand("copy");
            ta.remove();
          }
          btn.textContent = "已复制 ✓";
          btn.classList.add("copied");
          setTimeout(() => {
            btn.textContent = "复制";
            btn.classList.remove("copied");
          }, 1600);
        } catch (_) {
          ns.toast("复制失败，请手动选中复制", "warning");
        }
      };
      wrap.appendChild(btn);
    });
  };

  ns.openDrawer = function (title, subtitle, html) {
    const backdrop = document.getElementById("drawerBackdrop");
    const drawer = document.getElementById("detailDrawer");
    if (ns.motion) ns.motion.cancelOverlayClose(backdrop, drawer);
    document.getElementById("drawerTitle").textContent = title;
    document.getElementById("drawerSubtitle").textContent = subtitle || "";
    const body = document.getElementById("drawerBody");
    body.classList.remove("bars-revealed");
    body.innerHTML = html;
    ns.enhanceCodeBlocks(body);
    backdrop.classList.remove("hidden");
    drawer.classList.remove("hidden");
    drawer.setAttribute("aria-hidden", "false");
    requestAnimationFrame(() => requestAnimationFrame(() => body.classList.add("bars-revealed")));
  };

  ns.closeDrawer = function () {
    const backdrop = document.getElementById("drawerBackdrop");
    const drawer = document.getElementById("detailDrawer");
    if (ns.motion) {
      ns.motion.closeOverlaySmooth(backdrop, drawer, 160, () => {
        if (drawer) drawer.setAttribute("aria-hidden", "true");
      });
      return;
    }
    backdrop.classList.add("hidden");
    drawer.classList.add("hidden");
    drawer.setAttribute("aria-hidden", "true");
  };

  ns.openModal = function (title, subtitle, bodyHtml, footerHtml = "") {
    const backdrop = document.getElementById("modalBackdrop");
    const card = document.getElementById("modalCard");
    if (ns.motion) ns.motion.cancelOverlayClose(backdrop, card);
    document.getElementById("modalTitle").textContent = title;
    document.getElementById("modalSubtitle").textContent = subtitle || "";
    const body = document.getElementById("modalBody");
    body.classList.remove("bars-revealed");
    body.innerHTML = bodyHtml;
    ns.enhanceCodeBlocks(body);
    document.getElementById("modalFooter").innerHTML =
      footerHtml || `<button class="btn" onclick="OpsShield.closeModal()">关闭</button>`;
    backdrop.classList.remove("hidden");
    requestAnimationFrame(() => requestAnimationFrame(() => body.classList.add("bars-revealed")));
  };

  ns.closeModal = function () {
    const backdrop = document.getElementById("modalBackdrop");
    if (ns.motion) {
      ns.motion.closeOverlaySmooth(backdrop, null, 150);
      return;
    }
    backdrop.classList.add("hidden");
  };

  ns.cvssMeter = function (score, severity) {
    const val = Number(score || 0);
    const pct = Math.max(8, Math.min(100, Math.round(val * 10)));
    const cls = ["critical", "high", "medium", "low"].includes(severity) ? severity : val >= 9 ? "critical" : val >= 7 ? "high" : val >= 4 ? "medium" : "low";
    return `<span class="cvss-meter" title="CVSS ${val.toFixed(1)} / 10"><span class="cvss-track"><span class="cvss-fill ${cls}" style="width:${pct}%"></span></span><span class="cvss-num">${val.toFixed(1)}</span></span>`;
  };

  ns.openFindingDrawer = function (findingId) {
    const f = ns.findingsById[findingId];
    if (!f) return ns.toast("未找到漏洞详情，请刷新列表重试", "warning");
    const esc = ns.escapeHtml;
    const isStale = f.finding_type === "stale_memory_so";
    const isBackport = f.finding_type === "backport_fixed";
    const typeLabel = isBackport
      ? "发行版 Backport 安全回移植（免升级）"
      : isStale
      ? "内存旧动态库未重载（假修复告警）"
      : f.discovered_via === "vulndb_import"
      ? "方案一 · 离线漏洞库免连机重算检出"
      : f.discovered_via === "all_in_one_bundle"
      ? "方案二 · 二合一总包重算检出"
      : "无 Agent 只读基线检出";

    const html = `
      <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:14px;">
        ${ns.severityBadge(f.severity)}
        ${ns.cvssMeter(f.cvss, f.severity)}
        ${ns.kevBadge(f.kev_exploited)}
        ${ns.newBadge(f.is_newly_discovered)}
        ${ns.levelBadge(f.patch_level)}
      </div>

      <div class="alert-strip ${isBackport ? "success" : f.kev_exploited ? "danger" : "info"}">
        <div>
          <strong>智能判定来源</strong>：${esc(typeLabel)}<br/>
          ${f.title ? `<span>${esc(f.title)}</span>` : ""}
        </div>
      </div>

      <div class="inspector-kv-grid">
        <div class="inspector-kv">
          <div class="inspector-k">目标主机</div>
          <div class="inspector-v">${esc(f.host_name || "-")}</div>
        </div>
        <div class="inspector-kv">
          <div class="inspector-k">架构与包管理器</div>
          <div class="inspector-v">${ns.archTag(f.arch)} <span class="mono text-xs">${esc((f.pkg_manager || f.os_family || "-").toUpperCase())}</span></div>
        </div>
        <div class="inspector-kv">
          <div class="inspector-k">受影响组件</div>
          <div class="inspector-v">${esc(f.component)}</div>
        </div>
        <div class="inspector-kv">
          <div class="inspector-k">当前状态</div>
          <div class="inspector-v">${ns.statusBadge(f.status, f.finding_type)}</div>
        </div>
      </div>

      <div class="inspector-kv" style="margin-bottom:14px;">
        <div class="inspector-k">版本演进路径（同 LTS 分支优先 · 防破坏性升级）</div>
        <div class="mono fw-600" style="font-size:13.5px;word-break:break-all;">
          ${esc(f.current_version)} <span style="color:var(--brand);margin:0 4px;">→</span> <span style="color:var(--emerald);">${esc(f.target_version)}</span>
        </div>
      </div>

      <h4 style="margin:14px 0 6px;font-size:13.5px;">风险判定依据</h4>
      <div class="text-sm text-secondary" style="line-height:1.6;padding:11px 13px;background:var(--bg-subtle);border:1px solid var(--border);border-radius:10px;">
        ${esc(f.reason || "命中本地离线漏洞基线版本区间。")}
      </div>

      ${
        f.patch_strategy
          ? `<h4 style="margin:14px 0 6px;font-size:13.5px;">推荐平滑修复策略</h4>
             <div class="text-sm text-secondary" style="line-height:1.6;padding:11px 13px;background:var(--bg-subtle);border:1px solid var(--border);border-radius:10px;">
               ${esc(f.patch_strategy)}
             </div>`
          : ""
      }

      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:18px;padding-top:14px;border-top:1px solid var(--border);">
        ${
          isBackport
            ? `<button class="btn" onclick="OpsShield.closeDrawer()">已确认免升，关闭</button>`
            : isStale
            ? `<button class="btn btn-emerald" onclick="OpsShield.closeDrawer();OpsShield.jumpToPatch([${f.id}])">立即执行 L1 优雅重载</button>`
            : `<button class="btn" onclick="OpsShield.closeDrawer();OpsShield.navigate('workshop')">前往外网备包工坊</button>
               <button class="btn btn-primary" onclick="OpsShield.closeDrawer();OpsShield.jumpToPatch([${f.id}])">编排平滑热修复</button>`
        }
      </div>
    `;

    ns.openDrawer(f.cve_id, `${f.host_name || ""} · ${f.component} · ${f.os_family || ""}`, html);
  };

  ns.severityBadge = function (sev) {
    const map = {
      critical: ["严重", "pill-critical"],
      high: ["高危", "pill-high"],
      medium: ["中危", "pill-L2"],
      low: ["低危", "pill-safe"],
    };
    const [label, cls] = map[sev] || [sev, "pill-neutral"];
    return `<span class="pill ${cls}">${ns.escapeHtml(label)}</span>`;
  };

  ns.levelBadge = function (lvl) {
    const labels = {
      L1: "L1 热修零中断",
      L2: "L2 集群滚动",
      L3: "L3 软链秒切",
      L4: "L4 静默预装",
    };
    return `<span class="pill pill-${ns.escapeHtml(lvl)}">${ns.escapeHtml(labels[lvl] || lvl)}</span>`;
  };

  ns.statusBadge = function (status, findingType) {
    if (findingType === "backport_fixed" || status === "safe_backport") {
      return `<span class="pill pill-safe">Backport 免升</span>`;
    }
    const map = {
      open: ["待修复", "pill-critical"],
      patched: ["已热修复", "pill-safe"],
      pending_reboot: ["待维护窗重启", "pill-L4"],
      rolled_back: ["已回滚", "pill-warning"],
      active: ["可回滚", "pill-safe"],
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
    return isKev ? `<span class="pill pill-kev">KEV</span>` : "";
  };

  ns.newBadge = function (isNew) {
    return isNew ? `<span class="pill pill-new">NEW</span>` : "";
  };

  ns.bundleTypeBadge = function (btype) {
    if (btype === "all_in_one") {
      return `<span class="pill pill-blue">二合一总包</span>`;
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
