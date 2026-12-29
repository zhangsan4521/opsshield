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
        ${ns.verifyBadge(f.verify_status)}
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

      ${
        f.verify_note
          ? `<h4 style="margin:14px 0 6px;font-size:13.5px;">最近验证备注 <span class="mono text-xs text-muted fw-400">${esc(f.verified_at || "")}</span></h4>
             <div class="text-sm text-secondary" style="line-height:1.6;padding:10px 13px;background:var(--bg-subtle);border:1px solid var(--border);border-radius:10px;">
               ${esc(f.verify_note)}
             </div>`
          : ""
      }

      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:18px;padding-top:14px;border-top:1px solid var(--border);">
        <button class="btn" onclick="OpsShield.closeDrawer();OpsShield.openVerifyModal(${f.id})">手动验证此项</button>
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

  ns.verifyBadge = function (status) {
    const map = {
      passed: ["验证通过", "pill-safe"],
      failed: ["验证未通过", "pill-critical"],
      pending_reboot: ["待重启复验", "pill-warning"],
      unverified: ["未验证", "pill-neutral"],
    };
    const [label, cls] = map[status] || map.unverified;
    return `<span class="pill ${cls}">${ns.escapeHtml(label)}</span>`;
  };

  ns.openVerifyModal = async function (findingId, onAfterVerify = null) {
    const esc = ns.escapeHtml;
    let data;
    try {
      data = await ns.api(`/api/findings/${findingId}/verify-guide`);
    } catch (e) {
      return ns.toast(e.message, "error");
    }

    const renderModalContent = (d) => {
      const f = d.finding;
      const checks = (f.verify_result && f.verify_result.checks && f.verify_result.checks.length)
        ? f.verify_result.checks
        : (d.checklist || []).map((c) => ({ ...c, status: "idle", detail: c.desc }));
      const selectedStatus = f.verify_status === "passed" || f.verify_status === "failed" || f.verify_status === "pending_reboot"
        ? f.verify_status
        : (f.status === "pending_reboot" ? "pending_reboot" : "passed");

      const statusLabel = (st) =>
        st === "passed" ? "PASS" : st === "failed" ? "FAIL" : st === "warning" ? "待重启" : "待检";

      const body = `
        <div class="inspector-kv-grid" style="margin-bottom:12px;">
          <div class="inspector-kv">
            <div class="inspector-k">目标主机 / 架构</div>
            <div class="inspector-v">${esc(f.host_name)} ${ns.archTag(f.arch)}</div>
          </div>
          <div class="inspector-kv">
            <div class="inspector-k">组件与版本演进</div>
            <div class="inspector-v mono" style="font-size:12.5px;">${esc(f.component)}: ${esc(f.current_version)} → ${esc(f.target_version)}</div>
          </div>
          <div class="inspector-kv">
            <div class="inspector-k">修复分级 / 修复状态</div>
            <div class="inspector-v" style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">${ns.levelBadge(f.patch_level)} ${ns.statusBadge(f.status, f.finding_type)}</div>
          </div>
          <div class="inspector-kv">
            <div class="inspector-k">当前验证状态${f.verified_at ? ` (${esc(f.verified_at)})` : ""}</div>
            <div class="inspector-v">${ns.verifyBadge(f.verify_status)} ${f.verified_by ? `<span class="text-xs text-muted fw-400">by ${esc(f.verified_by)}</span>` : ""}</div>
          </div>
        </div>

        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin:14px 0 8px;flex-wrap:wrap;">
          <h4 style="margin:0;font-size:13.5px;">4 项只读核验清单</h4>
          <button type="button" class="btn btn-sm btn-emerald" id="btnRunAutoVerify">一键执行只读自动复验</button>
        </div>

        <div class="verify-check-grid" id="verifyCheckGrid">
          ${checks
            .map(
              (c) => `
            <div class="verify-check-card ${esc(c.status || "idle")}">
              <div class="verify-check-head">
                <span class="fw-600 text-sm">${esc(c.label)}</span>
                <span class="pill ${c.status === "passed" ? "pill-safe" : c.status === "failed" ? "pill-critical" : c.status === "warning" ? "pill-warning" : "pill-neutral"}">${statusLabel(c.status)}</span>
              </div>
              <div class="text-xs text-secondary" style="margin-top:4px;line-height:1.45;">${esc(c.detail || c.desc || "")}</div>
            </div>`
            )
            .join("")}
        </div>

        <div style="margin-top:14px;">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">
            <span class="form-label">目标主机只读手动验证命令（可一键复制上机执行，绝不修改或重启）</span>
          </div>
          <div class="code-block">${esc(d.verify_script)}</div>
        </div>

        <div class="verify-signoff-box">
          <div class="fw-600 text-sm" style="margin-bottom:8px;">人工复核签收结论</div>
          <div class="verify-status-picker" role="radiogroup" aria-label="人工验证结论">
            <button type="button" class="verify-pick-btn ${selectedStatus === "passed" ? "active passed" : ""}" data-vstatus="passed">验证通过</button>
            <button type="button" class="verify-pick-btn ${selectedStatus === "pending_reboot" ? "active warning" : ""}" data-vstatus="pending_reboot">待维护窗重启复验</button>
            <button type="button" class="verify-pick-btn ${selectedStatus === "failed" ? "active failed" : ""}" data-vstatus="failed">验证未通过</button>
          </div>
          ${
            f.status === "pending_reboot"
              ? `<label style="display:flex;align-items:center;gap:7px;font-size:12.5px;margin-top:10px;cursor:pointer;">
                  <input type="checkbox" id="chkL4Rebooted" />
                  <span>确认已在维护窗完成人工重启，并将该 L4 项同步转为「已热修复」状态</span>
                </label>`
              : ""
          }
          <div class="form-field" style="margin-top:10px;">
            <label class="form-label">验证备注 / 人工上机输出摘要（写入审计日志与验收报告）</label>
            <textarea class="textarea" id="verifyNoteInput" rows="2" placeholder="例如：已确认 nginx -v 升级到位、无旧 libssl.so 残留、业务接口 200 OK">${esc(f.verify_note || "")}</textarea>
          </div>
        </div>
      `;

      const footer = `
        <button type="button" class="btn" onclick="OpsShield.closeModal()">关闭</button>
        <button type="button" class="btn btn-primary" id="btnSaveManualVerify">保存人工验证结论</button>
      `;

      ns.openModal(
        `单项修复手动验证 · ${f.component} (${f.cve_id})`,
        `${f.host_name} · ${f.os_family}/${f.arch} · 100% 只读校验与人工签收`,
        body,
        footer
      );

      let chosenStatus = selectedStatus;
      document.querySelectorAll(".verify-pick-btn").forEach((btn) => {
        btn.onclick = () => {
          chosenStatus = btn.dataset.vstatus;
          document.querySelectorAll(".verify-pick-btn").forEach((b) => {
            const act = b === btn;
            b.classList.remove("active", "passed", "warning", "failed");
            if (act) {
              b.classList.add("active", chosenStatus === "pending_reboot" ? "warning" : chosenStatus);
            }
          });
        };
      });

      const autoBtn = document.getElementById("btnRunAutoVerify");
      if (autoBtn) {
        autoBtn.onclick = async () => {
          autoBtn.disabled = true;
          autoBtn.textContent = "正在只读复验...";
          try {
            const noteVal = document.getElementById("verifyNoteInput")?.value || "";
            const res = await ns.api(`/api/findings/${findingId}/verify`, {
              method: "POST",
              body: { mode: "auto_probe", note: noteVal },
            });
            ns.toast(res.message, res.verify_status === "passed" ? "success" : res.verify_status === "pending_reboot" ? "warning" : "error");
            const refreshed = await ns.api(`/api/findings/${findingId}/verify-guide`);
            renderModalContent(refreshed);
            if (typeof onAfterVerify === "function") onAfterVerify(res);
          } catch (e) {
            ns.toast(e.message, "error");
            autoBtn.disabled = false;
            autoBtn.textContent = "一键执行只读自动复验";
          }
        };
      }

      const saveBtn = document.getElementById("btnSaveManualVerify");
      if (saveBtn) {
        saveBtn.onclick = async () => {
          saveBtn.disabled = true;
          saveBtn.textContent = "正在保存签收...";
          try {
            const noteVal = document.getElementById("verifyNoteInput")?.value || "";
            const markL4 = Boolean(document.getElementById("chkL4Rebooted")?.checked);
            const res = await ns.api(`/api/findings/${findingId}/verify`, {
              method: "POST",
              body: {
                mode: "manual_signoff",
                manual_status: chosenStatus,
                note: noteVal,
                mark_l4_rebooted: markL4,
              },
            });
            ns.toast(res.message, chosenStatus === "passed" ? "success" : chosenStatus === "pending_reboot" ? "warning" : "error");
            ns.closeModal();
            if (typeof onAfterVerify === "function") onAfterVerify(res);
            if (ns.refreshBadgesOnly) ns.refreshBadgesOnly();
          } catch (e) {
            ns.toast(e.message, "error");
            saveBtn.disabled = false;
            saveBtn.textContent = "保存人工验证结论";
          }
        };
      }
    };

    renderModalContent(data);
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
