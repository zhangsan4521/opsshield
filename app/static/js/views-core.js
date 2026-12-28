/* Views 1-3: Dashboard, Multi-Arch Assets Center, Vulnerability Scanner & Manifest */
window.OpsShield = window.OpsShield || {};

(function (ns) {
  const esc = ns.escapeHtml;

  /* =========================================================================
   * VIEW 1: Security Posture Dashboard
   * ========================================================================= */
  ns.renderDashboard = async function () {
    const el = document.getElementById("viewContainer");
    const data = await ns.api("/api/dashboard");
    const k = data.kpis;
    const wf = data.workflow_steps;

    ns.updateSidebarBadges(k, data.last_scan_at);

    const shortOsName = (label) =>
      String(label || "")
        .replace("银河麒麟服务器", "麒麟服务器")
        .replace("银河麒麟桌面", "麒麟桌面");

    // Populate CVE inspector lookup cache
    (data.top_findings || []).forEach((f) => {
      ns.findingsById[f.id] = f;
    });

    // Compute telemetry proportions
    const totalHostsSafe = Math.max(1, k.total_hosts);
    const armPct = Math.round((k.arm64_hosts / totalHostsSafe) * 100);
    const x86Pct = Math.max(0, 100 - armPct);

    const threatTotal = Math.max(1, k.critical + k.high + (k.medium || 0) + k.backport_safe);
    const critPct = Math.round((k.critical / threatTotal) * 100);
    const highPct = Math.round((k.high / threatTotal) * 100);
    const medPct = Math.round(((k.medium || 0) / threatTotal) * 100);
    const bpPct = Math.max(0, 100 - critPct - highPct - medPct);

    const ringRadius = 25;
    const ringCirc = 2 * Math.PI * ringRadius;
    const ringOffset = ringCirc * (1 - Math.max(0, Math.min(100, Number(k.smooth_repair_rate || 0))) / 100);

    const bundleBarPct = k.bundles_ready > 0 ? Math.min(100, Math.max(20, k.bundles_ready * 28)) : 5;
    const snapBarPct = k.snapshots_total > 0 ? Math.min(100, Math.max(20, k.snapshots_total * 20)) : 5;
    const maxOsVulns = Math.max(1, ...data.os_matrix.map((o) => o.open_vulns || 0));
    const catVer = (data.intel && data.intel.catalog_version) || "基线";

    el.innerHTML = `
      <div class="view-header" data-stagger="0">
        <div class="view-header-copy">
          <h1 class="view-title">安全态势总览</h1>
          <p class="view-desc">内网离线域基线 ${esc(catVer)} · 多架构风险评估、Backport 免误报与 L1–L4 平滑热修复闭环。</p>
        </div>
        <div class="view-actions">
          <button class="btn" id="dashExportManifest">导出需求清单</button>
          <button class="btn btn-primary btn-shimmer" id="dashGoWorkshop">联网备包工坊</button>
        </div>
      </div>

      <!-- Asymmetric 3-Chamber Bento Telemetry Grid with Orbital Border Beam -->
      <section class="bento-hero-grid" data-stagger="1" aria-label="核心遥测指标">
        <!-- Chamber 1 (Primary Focus): Threat Spectrum & Actionable Chips -->
        <div class="bento-card has-border-beam ${k.open_vulns > 0 ? "bento-threat beam-threat" : "beam-safe"}">
          <div class="kpi-top">
            <span>待处置威胁光谱</span>
            ${k.stale_memory_so > 0 ? `<button type="button" class="kpi-chip-btn" onclick="OpsShield.jumpToScannerFilter('stale')"><span class="pill pill-warning">${k.stale_memory_so} 内存旧库</span></button>` : ""}
          </div>
          <div class="kpi-main-row">
            <div class="kpi-val ${k.open_vulns > 0 ? "val-alert" : ""}" data-count="${k.open_vulns}">${k.open_vulns}</div>
            <span class="text-xs text-muted">点击下方徽标直达筛选</span>
          </div>
          <div class="telemetry-bar" title="严重 ${k.critical} / 高危 ${k.high} / 中危 ${k.medium || 0} / 免升 ${k.backport_safe}">
            ${k.critical > 0 ? `<span class="telemetry-seg seg-critical" style="width:${critPct}%"></span>` : ""}
            ${k.high > 0 ? `<span class="telemetry-seg seg-high" style="width:${highPct}%"></span>` : ""}
            ${k.medium > 0 ? `<span class="telemetry-seg seg-medium" style="width:${medPct}%"></span>` : ""}
            ${k.backport_safe > 0 ? `<span class="telemetry-seg seg-safe" style="width:${bpPct}%"></span>` : ""}
          </div>
          <div class="kpi-chip-row">
            <button type="button" class="kpi-chip-btn" onclick="OpsShield.jumpToScannerFilter('open')"><span class="pill pill-critical">严重 ${k.critical}</span></button>
            <button type="button" class="kpi-chip-btn" onclick="OpsShield.jumpToScannerFilter('open')"><span class="pill pill-high">高危 ${k.high}</span></button>
            ${k.kev_open_count > 0 ? `<button type="button" class="kpi-chip-btn" onclick="OpsShield.jumpToScannerFilter('kev')"><span class="pill pill-kev">KEV ${k.kev_open_count}</span></button>` : ""}
            ${k.newly_discovered_count > 0 ? `<button type="button" class="kpi-chip-btn" onclick="OpsShield.jumpToScannerFilter('new')"><span class="pill pill-new">NEW ${k.newly_discovered_count}</span></button>` : ""}
            <button type="button" class="kpi-chip-btn" onclick="OpsShield.jumpToScannerFilter('backport')"><span class="pill pill-safe">免升 ${k.backport_safe}</span></button>
          </div>
        </div>

        <!-- Chamber 2: Smooth Hot-Patch Coverage Instrumented Ring Gauge -->
        <div class="bento-card">
          <div class="kpi-top"><span>平滑热修覆盖率</span><span class="kpi-meta-tag tag-safe">L1 / L2</span></div>
          <div class="bento-ring-row">
            <div>
              <div class="kpi-val" style="margin:2px 0 4px;"><span data-count="${k.smooth_repair_rate}" data-decimals="1">${k.smooth_repair_rate}</span><span class="kpi-unit">%</span></div>
              <div class="kpi-foot"><span>零中断 ${k.l1_l2_count} / ${k.actionable_total} 项</span></div>
            </div>
            <svg class="ring-gauge" viewBox="0 0 68 68" aria-hidden="true">
              <defs>
                <linearGradient id="ringGradEmerald" x1="0%" y1="0%" x2="100%" y2="100%">
                  <stop offset="0%" stop-color="#34D399" />
                  <stop offset="100%" stop-color="#06B6D4" />
                </linearGradient>
              </defs>
              <circle class="ring-ticks" cx="34" cy="34" r="31" />
              <circle class="ring-track" cx="34" cy="34" r="${ringRadius}" />
              <circle class="ring-progress" cx="34" cy="34" r="${ringRadius}"
                stroke="url(#ringGradEmerald)"
                stroke-dasharray="${ringCirc.toFixed(2)}"
                stroke-dashoffset="${ringCirc.toFixed(2)}"
                data-target-offset="${ringOffset.toFixed(2)}" />
            </svg>
          </div>
          <div class="kpi-foot"><span>L4 静默预装待维护窗重启 ${k.pending_reboot_count} 项</span></div>
        </div>

        <!-- Chamber 3: Stacked Dual Compact Telemetry Strip (Assets + Vault) -->
        <div class="bento-stack">
          <div class="bento-subcard">
            <div class="subcard-head">
              <span class="subcard-label">纳管多架构资产</span>
              <span class="subcard-val mono" data-count="${k.total_hosts}">${k.total_hosts}</span>
            </div>
            <div class="telemetry-bar">
              ${k.arm64_hosts > 0 ? `<span class="telemetry-seg seg-cyan" style="width:${armPct}%"></span>` : ""}
              ${k.x86_64_hosts > 0 ? `<span class="telemetry-seg seg-brand" style="width:${x86Pct}%"></span>` : ""}
            </div>
            <div class="subcard-meta"><span>ARM64 ${k.arm64_hosts} 台</span><span>x86_64 ${k.x86_64_hosts} 台</span></div>
          </div>

          <div class="bento-subcard">
            <div class="subcard-head">
              <span class="subcard-label">离线制品与回滚快照</span>
              <span class="subcard-val mono"><span data-count="${k.bundles_ready}">${k.bundles_ready}</span><span class="text-xs text-muted fw-400"> / <span data-count="${k.snapshots_total}">${k.snapshots_total}</span></span></span>
            </div>
            <div class="telemetry-bar">
              <span class="telemetry-seg seg-brand" style="width:${bundleBarPct}%"></span>
              <span class="telemetry-seg seg-safe" style="width:${snapBarPct}%"></span>
            </div>
            <div class="subcard-meta"><span>SHA256 验签就绪</span><span>支持一键回滚</span></div>
          </div>
        </div>
      </section>

      <!-- Photonic Embedded Interactive Cross-Network Topology -->
      <section class="archify-panel has-border-beam beam-cyan" data-stagger="2" aria-label="跨网隔离摆渡与平滑热修交互式拓扑">
        <div class="archify-head">
          <div class="archify-title-wrap">
            <span class="dot-live"></span>
            <span class="archify-title">跨网隔离摆渡与平滑热修拓扑</span>
            <span class="kpi-meta-tag">点击节点直达工作台</span>
          </div>
          <div class="archify-controls">
            <div class="arch-seg" role="tablist" aria-label="拓扑数据流向筛选">
              <button type="button" class="arch-seg-btn active" data-arch-flow="all">全部链路</button>
              <button type="button" class="arch-seg-btn" data-arch-flow="plan1">方案一 离线库</button>
              <button type="button" class="arch-seg-btn" data-arch-flow="plan2">方案二 二合一包</button>
            </div>
            <button type="button" class="btn btn-xs" id="btnOpenArchModal">全屏架构图</button>
          </div>
        </div>
        <div class="arch-canvas">
          <button type="button" class="arch-node" onclick="OpsShield.navigate('assets')" title="点击进入多架构资产中心">
            <div class="arch-node-top">
              <span class="arch-node-zone">隔离内网域</span>
              <span class="arch-node-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="4" width="20" height="6" rx="1.5"/><rect x="2" y="14" width="20" height="6" rx="1.5"/></svg></span>
            </div>
            <span class="arch-node-name">多架构目标资产</span>
            <span class="arch-node-meta">${wf.step1_hosts_scanned} 台在线 · ARM/x86</span>
          </button>

          <svg class="arch-link-svg" viewBox="0 0 82 50" aria-hidden="true">
            <path class="arch-wire wire-track" d="M 2 25 L 80 25" />
            <path id="wire1p1" class="arch-wire wire-p1" data-wire="plan1" d="M 2 18 L 80 18" />
            <path id="wire1p2" class="arch-wire wire-p2" data-wire="plan2" d="M 2 32 L 80 32" />
            <circle r="2.6" class="arch-packet p1" data-wire="plan1"><animateMotion dur="2.2s" repeatCount="indefinite" path="M 2 18 L 80 18" /></circle>
            <circle r="2.6" class="arch-packet p2" data-wire="plan2"><animateMotion dur="2.6s" begin="0.8s" repeatCount="indefinite" path="M 2 32 L 80 32" /></circle>
            <text x="41" y="10" text-anchor="middle" class="arch-gap-label">只读采集</text>
          </svg>

          <button type="button" class="arch-node" onclick="OpsShield.navigate('scanner')" title="点击进入漏洞扫描与 SBOM 导出">
            <div class="arch-node-top">
              <span class="arch-node-zone">隔离内网域</span>
              <span class="arch-node-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></span>
            </div>
            <span class="arch-node-name">漏洞扫描与 SBOM 底账</span>
            <span class="arch-node-meta">${wf.step1_open_findings} 待修 · ${wf.step2_manifest_groups} 组需求</span>
          </button>

          <svg class="arch-link-svg" viewBox="0 0 82 50" aria-hidden="true">
            <line x1="41" y1="2" x2="41" y2="48" stroke="var(--amber)" stroke-width="1.2" stroke-dasharray="3 3" opacity="0.72" />
            <path class="arch-wire wire-p2" data-wire="plan2" d="M 2 18 C 30 18, 52 18, 80 18" />
            <path class="arch-wire wire-p1" data-wire="plan1" d="M 80 32 C 52 32, 30 32, 2 32" />
            <circle r="2.6" class="arch-packet p2" data-wire="plan2"><animateMotion dur="2.4s" repeatCount="indefinite" path="M 2 18 L 80 18" /></circle>
            <circle r="2.6" class="arch-packet p1" data-wire="plan1"><animateMotion dur="2.4s" begin="1.1s" repeatCount="indefinite" path="M 80 32 L 2 32" /></circle>
            <text x="41" y="9" text-anchor="middle" class="arch-gap-label">网闸 SHA256</text>
          </svg>

          <button type="button" class="arch-node zone-ext" onclick="OpsShield.navigate('workshop')" title="点击进入外网备包工坊">
            <div class="arch-node-top">
              <span class="arch-node-zone">外网备包域</span>
              <span class="arch-node-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg></span>
            </div>
            <span class="arch-node-name">OSV + KEV 智能备包</span>
            <span class="arch-node-meta">${wf.step3_bundles_ready} 份就绪离线包</span>
          </button>

          <svg class="arch-link-svg" viewBox="0 0 82 50" aria-hidden="true">
            <path class="arch-wire wire-p1" data-wire="plan1" d="M 2 18 L 80 18" />
            <path class="arch-wire wire-p2" data-wire="plan2" d="M 2 32 L 80 32" />
            <circle r="2.6" class="arch-packet p1" data-wire="plan1"><animateMotion dur="2.3s" begin="0.4s" repeatCount="indefinite" path="M 2 18 L 80 18" /></circle>
            <circle r="2.6" class="arch-packet p2" data-wire="plan2"><animateMotion dur="2.5s" repeatCount="indefinite" path="M 2 32 L 80 32" /></circle>
            <text x="41" y="10" text-anchor="middle" class="arch-gap-label">验签导入</text>
          </svg>

          <button type="button" class="arch-node zone-safe" onclick="OpsShield.navigate('patcher')" title="点击进入离线平滑热修复流水线">
            <div class="arch-node-top">
              <span class="arch-node-zone">执行与灾备</span>
              <span class="arch-node-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg></span>
            </div>
            <span class="arch-node-name">L1–L4 零重启热修</span>
            <span class="arch-node-meta">${wf.step4_patched_or_staged} 已处置 · ${wf.step4_snapshots} 快照</span>
          </button>
        </div>
      </section>

      <!-- 5-Node OS Telemetry Matrix -->
      <section class="os-matrix" data-stagger="3" aria-label="操作系统分布">
        ${data.os_matrix
          .map((os) => {
            const fillPct = os.open_vulns > 0 ? Math.max(12, Math.round((os.open_vulns / maxOsVulns) * 100)) : 100;
            return `
          <div class="os-tile" title="${esc(os.label)} (${esc(os.pkg)})">
            <div class="os-tile-head">
              <div class="os-tile-label-wrap">
                <span class="os-status-dot ${os.open_vulns > 0 ? "risk" : "ok"}"></span>
                <span class="os-tile-name">${esc(shortOsName(os.label))}</span>
              </div>
              <span class="os-pkg-label mono">${esc(os.pkg.split(" / ")[0])}</span>
            </div>
            <div class="os-tile-metrics">
              <span>${os.hosts} 台 · ${os.archs.length ? os.archs.map((a) => `<span class="mono">${esc(a)}</span>`).join("/") : "—"}</span>
              <strong style="color:${os.open_vulns > 0 ? "var(--crimson)" : "var(--emerald)"}">${os.open_vulns} 项</strong>
            </div>
            <div class="os-risk-track"><div class="os-risk-fill ${os.open_vulns === 0 ? "clean" : ""}" style="width:${fillPct}%"></div></div>
          </div>`;
          })
          .join("")}
      </section>

      <!-- Primary Stage: Top Priority Vulns + Recent Audit Feed -->
      <section class="grid-2-1" data-stagger="4">
        <div class="panel">
          <div class="panel-header">
            <h2 class="panel-title">高优待处置漏洞 <span class="text-xs text-muted fw-400">· 点击任意行透视详情</span></h2>
            <button class="btn btn-xs btn-ghost" onclick="OpsShield.navigate('scanner')">查看全部 →</button>
          </div>
          <div class="table-wrap">
            ${
              data.top_findings.length
                ? `<table class="data-table dashboard-top-table">
                    <colgroup>
                      <col style="width:21%" />
                      <col style="width:25%" />
                      <col style="width:24%" />
                      <col style="width:15%" />
                      <col style="width:15%" />
                    </colgroup>
                    <thead>
                      <tr>
                        <th>主机 / 架构</th>
                        <th>CVE / 风险计量</th>
                        <th>组件与目标版本</th>
                        <th>分级</th>
                        <th style="text-align:right;">快捷处置</th>
                      </tr>
                    </thead>
                    <tbody>
                      ${data.top_findings
                        .map(
                          (f) => `
                        <tr class="clickable" onclick="OpsShield.openFindingDrawer(${f.id})">
                          <td>
                            <div class="fw-600 clamp-1" title="${esc(f.host_name)}">${esc(f.host_name)}</div>
                            <div class="cell-sub">${ns.archTag(f.arch)} <span class="text-xs text-muted">${esc(f.pkg_manager.toUpperCase())}</span></div>
                          </td>
                          <td>
                            <div class="cell-badges"><span class="mono fw-600">${esc(f.cve_id)}</span> ${ns.kevBadge(f.kev_exploited)} ${ns.newBadge(f.is_newly_discovered)}</div>
                            <div class="cell-sub">${ns.severityBadge(f.severity)} ${ns.cvssMeter(f.cvss, f.severity)}</div>
                          </td>
                          <td>
                            <div class="fw-600 clamp-1">${esc(f.component)}</div>
                            <div class="mono text-xs text-muted clamp-1" title="${esc(f.current_version)} → ${esc(f.target_version)}">${esc(f.current_version)} → ${esc(f.target_version)}</div>
                          </td>
                          <td>${ns.levelBadge(f.patch_level)}</td>
                          <td style="text-align:right;" onclick="event.stopPropagation()">
                            <div class="row-actions">
                              ${
                                f.finding_type === "stale_memory_so"
                                  ? `<button class="btn btn-xs btn-emerald" onclick="OpsShield.jumpToPatch([${f.id}])">重载</button>`
                                  : `<button class="btn btn-xs" onclick="OpsShield.navigate('workshop')">备包</button>
                                     <button class="btn btn-xs btn-primary" onclick="OpsShield.jumpToPatch([${f.id}])">热修</button>`
                              }
                            </div>
                          </td>
                        </tr>`
                        )
                        .join("")}
                    </tbody>
                  </table>`
                : `<div class="empty-state">当前所有高危漏洞均已修复或进入待维护窗重启队列。</div>`
            }
          </div>
        </div>

        <div class="panel">
          <div class="panel-header">
            <h2 class="panel-title">最近审计动态</h2>
            <button class="btn btn-xs btn-ghost" onclick="OpsShield.navigate('rollback')">完整记录 →</button>
          </div>
          <div class="panel-body">
            <div class="audit-list">
              ${data.recent_audits
                .map(
                  (a) => `
                <div class="audit-item">
                  <span class="audit-dot ${esc(a.result)}"></span>
                  <div style="flex:1;min-width:0;">
                    <div class="fw-600">${esc(a.action)}</div>
                    <div class="text-xs text-secondary clamp-1" title="${esc(a.target)}">${esc(a.target)}</div>
                    <div class="mono text-xs text-muted" style="margin-top:2px;">${esc(a.created_at)}</div>
                  </div>
                </div>`
                )
                .join("")}
            </div>
          </div>
        </div>
      </section>
    `;

    document.getElementById("dashExportManifest").onclick = () => ns.exportManifestFlow();
    document.getElementById("dashGoWorkshop").onclick = () => {
      ns.setWorkMode("online");
      ns.navigate("workshop");
    };
    const openArchBtn = document.getElementById("btnOpenArchModal");
    if (openArchBtn) openArchBtn.onclick = () => ns.openArchModal();
    const archSeg = el.querySelector(".arch-seg");
    if (ns.motion && archSeg) {
      ns.motion.attachSlidingIndicator(archSeg, ".arch-seg-btn", ".arch-seg-btn.active", { orientation: "horizontal" });
    }
    el.querySelectorAll("[data-arch-flow]").forEach((btn) => {
      btn.onclick = () => {
        const flow = btn.dataset.archFlow;
        el.querySelectorAll("[data-arch-flow]").forEach((b) => b.classList.toggle("active", b === btn));
        if (ns.motion && archSeg) ns.motion.updateSlidingIndicator(archSeg);
        el.querySelectorAll("[data-wire]").forEach((w) => {
          w.classList.toggle("dimmed", flow !== "all" && w.dataset.wire !== flow);
        });
      };
    });
  };

  /* =========================================================================
   * VIEW 2: Multi-Arch Host Assets Center
   * ========================================================================= */
  let assetArchFilter = "all";

  ns.renderAssets = async function () {
    const el = document.getElementById("viewContainer");
    const { hosts } = await ns.api("/api/hosts");
    const filtered = assetArchFilter === "all" ? hosts : hosts.filter((h) => h.arch === assetArchFilter);

    el.innerHTML = `
      <div class="view-header" data-stagger="0">
        <div class="view-header-copy">
          <h1 class="view-title">多架构主机资产中心</h1>
          <p class="view-desc">统一纳管银河麒麟 V10（服务器 RPM / 桌面 DEB）、Ubuntu、CentOS/Rocky 及 Windows Server，支持 SSH/WinRM/本机只读自检与演练节点。</p>
        </div>
        <div class="view-actions">
          <button class="btn" id="btnAddLocalHost">添加本机只读自检节点</button>
          <button class="btn btn-primary btn-shimmer" id="btnOpenAddHost">新增纳管主机</button>
        </div>
      </div>

      <div class="toolbar" data-stagger="1">
        <div class="filter-pills">
          <button class="filter-pill ${assetArchFilter === "all" ? "active" : ""}" data-arch="all">全部架构 (${hosts.length})</button>
          <button class="filter-pill ${assetArchFilter === "aarch64" ? "active" : ""}" data-arch="aarch64">ARM64 / aarch64 (${hosts.filter((h) => h.arch === "aarch64").length})</button>
          <button class="filter-pill ${assetArchFilter === "x86_64" ? "active" : ""}" data-arch="x86_64">x86_64 (${hosts.filter((h) => h.arch === "x86_64").length})</button>
        </div>
        <span class="text-xs text-muted">点击任意主机行展开右侧指纹、已装组件与快照抽屉（密码/私钥全脱敏显示）</span>
      </div>

      <div class="panel" data-stagger="2">
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>主机名 / 节点拓扑</th>
                <th>地址 / 接入协议</th>
                <th>操作系统与包体系</th>
                <th>CPU 架构</th>
                <th>KYSEC / 安全状态</th>
                <th>风险统计</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              ${filtered
                .map(
                  (h) => `
                <tr class="clickable" onclick="OpsShield.openHostDrawer(${h.id})">
                  <td>
                    <div class="fw-600" style="display:flex;align-items:center;gap:7px;">
                      <span class="os-status-dot ${h.open_findings > 0 ? "risk" : "ok"}"></span>
                      <span>${esc(h.name)}</span>
                    </div>
                    <div class="text-xs text-muted">${esc(ns.topologyLabel(h.topology))} · ${h.installed_components.length} 个组件</div>
                  </td>
                  <td>
                    <div class="mono">${esc(h.ip)}:${h.port}</div>
                    <div class="text-xs text-muted">${esc(h.protocol.toUpperCase())} · ${esc(h.username)} (${h.credential_configured ? "凭证已脱敏" : "无凭证"})</div>
                  </td>
                  <td>
                    <div>${esc(h.os_name)}</div>
                    <div class="text-xs text-muted">${esc(h.os_version)} · <span class="mono">${esc(h.pkg_manager.toUpperCase())}</span></div>
                  </td>
                  <td>${ns.archTag(h.arch)}</td>
                  <td>
                    ${
                      h.kysec_mode === "enforcing"
                        ? `<span class="pill pill-blue">KYSEC 强制</span>`
                        : h.kysec_mode === "softmode"
                        ? `<span class="pill pill-neutral">KYSEC 警告</span>`
                        : `<span class="text-xs text-muted">标准基线</span>`
                    }
                  </td>
                  <td>
                    <div style="display:flex;gap:5px;flex-wrap:wrap;">
                      <span class="pill ${h.open_findings > 0 ? "pill-critical" : "pill-safe"}">待修 ${h.open_findings}</span>
                      ${h.backport_safe > 0 ? `<span class="pill pill-safe">免升 ${h.backport_safe}</span>` : ""}
                      ${h.stale_memory_alerts > 0 ? `<span class="pill pill-warning">内存旧库 ${h.stale_memory_alerts}</span>` : ""}
                      ${h.pending_reboot > 0 ? `<span class="pill pill-L4">待重启 ${h.pending_reboot}</span>` : ""}
                    </div>
                  </td>
                  <td onclick="event.stopPropagation()">
                    <div style="display:flex;gap:6px;">
                      <button class="btn btn-xs" onclick="OpsShield.testHost(${h.id})">探测</button>
                      <button class="btn btn-xs" onclick="OpsShield.scanSingleHost(${h.id})">扫描</button>
                      <button class="btn btn-xs" onclick="OpsShield.openHostModal(${h.id})">编辑</button>
                      <button class="btn btn-xs btn-danger-outline" onclick="OpsShield.deleteHost(${h.id}, '${esc(h.name)}')">删除</button>
                    </div>
                  </td>
                </tr>`
                )
                .join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;

    el.querySelectorAll("[data-arch]").forEach((btn) => {
      btn.onclick = () => {
        assetArchFilter = btn.dataset.arch;
        ns.renderAssets();
      };
    });
    document.getElementById("btnOpenAddHost").onclick = () => ns.openHostModal(null);
    document.getElementById("btnAddLocalHost").onclick = async () => {
      try {
        await ns.api("/api/hosts", {
          method: "POST",
          body: {
            name: `本机自检节点-${Date.now().toString().slice(-4)}`,
            ip: "127.0.0.1",
            port: 0,
            protocol: "local",
            os_family: "windows",
            os_name: "本机只读自检环境",
            os_version: "Auto-Detect",
            arch: "x86_64",
            pkg_manager: "msu",
            topology: "standalone",
            username: "local-readonly",
            auth_type: "none",
            notes: "100% 只读采集本机操作系统与补丁基线",
          },
        });
        ns.toast("已添加本机只读自检节点，正在执行指纹采集...", "success");
        await ns.api("/api/scan", { method: "POST", body: {} });
        ns.renderAssets();
      } catch (e) {
        ns.toast(e.message, "error");
      }
    };
  };

  ns.openHostDrawer = async function (hostId) {
    const h = await ns.api(`/api/hosts/${hostId}`);
    const html = `
      <div class="alert-strip info">
        <div>
          <strong>完整系统与安全指纹</strong><br/>
          内核：<span class="mono">${esc(h.kernel_version || "-")}</span> · glibc：<span class="mono">${esc(h.glibc_version || "-")}</span> · KYSEC：<strong>${esc(h.kysec_mode)}</strong><br/>
          业务健康探针：<span class="mono">${esc(h.health_probe_url || "未配置")}</span> · 凭据状态：<span class="mono">${h.credential_configured ? "****** (已脱敏)" : "无"}</span>
        </div>
      </div>

      <h4 style="margin:14px 0 8px;">已安装组件清单 (${h.installed_components.length})</h4>
      <table class="data-table" style="border:1px solid var(--border);border-radius:8px;">
        <thead><tr><th>组件</th><th>当前版本</th><th>安装来源</th><th>端口</th></tr></thead>
        <tbody>
          ${h.installed_components
            .map(
              (c) => `<tr>
                <td class="fw-600">${esc(c.name)}</td>
                <td class="mono">${esc(c.version)}</td>
                <td class="text-xs text-secondary">${esc(c.source || "-")}</td>
                <td class="mono">${c.port || "-"}</td>
              </tr>`
            )
            .join("")}
        </tbody>
      </table>

      ${
        h.runtime_maps && h.runtime_maps.length
          ? `<div class="alert-strip warning" style="margin-top:14px;">
              <div>
                <strong>检测到进程内存旧动态库未重载 (${h.runtime_maps.length})</strong><br/>
                ${h.runtime_maps
                  .map((m) => `PID <span class="mono">${m.pid}</span> (${esc(m.process)}) 仍映射 <span class="mono">${esc(m.mapped_lib)}</span>`)
                  .join("<br/>")}
              </div>
            </div>`
          : ""
      }

      <h4 style="margin:18px 0 8px;">命中 CVE 与基线评估 (${h.findings.length})</h4>
      <div style="display:flex;flex-direction:column;gap:8px;">
        ${
          h.findings.length
            ? h.findings
                .map(
                  (f) => `
              <div style="border:1px solid var(--border);border-radius:8px;padding:10px 12px;background:var(--bg-subtle);">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;">
                  <span class="mono fw-600">${esc(f.cve_id)} · ${esc(f.component)}</span>
                  <div style="display:flex;gap:4px;">${ns.levelBadge(f.patch_level)} ${ns.statusBadge(f.status, f.finding_type)}</div>
                </div>
                <div class="mono text-xs text-muted" style="margin-top:4px;">${esc(f.current_version)} → ${esc(f.target_version)}</div>
                <div class="text-xs text-secondary" style="margin-top:4px;">${esc(f.reason)}</div>
              </div>`
                )
                .join("")
            : `<div class="text-xs text-muted">暂无命中漏洞记录。</div>`
        }
      </div>

      <h4 style="margin:18px 0 8px;">历史回滚快照 (${h.snapshots.length})</h4>
      ${
        h.snapshots.length
          ? h.snapshots
              .map(
                (s) => `
            <div style="border:1px solid var(--border);border-radius:8px;padding:9px 12px;margin-bottom:8px;display:flex;justify-content:space-between;align-items:center;">
              <div>
                <div class="fw-600 text-sm">${esc(s.component)} <span class="mono text-xs">${esc(s.prev_version)} → ${esc(s.new_version)}</span></div>
                <div class="mono text-xs text-muted">${esc(s.created_at)}</div>
              </div>
              ${ns.statusBadge(s.status)}
            </div>`
              )
              .join("")
          : `<div class="text-xs text-muted">该主机尚未生成变更快照。</div>`
      }
    `;
    ns.openDrawer(h.name, `${h.os_name} · ${h.arch} · ${h.ip}`, html);
  };

  ns.openHostModal = async function (hostId) {
    const existing = hostId ? await ns.api(`/api/hosts/${hostId}`) : null;
    const v = (k, def = "") => (existing && existing[k] != null ? existing[k] : def);
    const body = `
      <form id="hostForm" class="form-grid">
        <div class="form-field">
          <label class="form-label">主机名称 *</label>
          <input class="input" name="name" required value="${esc(v("name"))}" placeholder="例如：麒麟核心业务机-06" />
        </div>
        <div class="form-field">
          <label class="form-label">IP / 主机地址 *</label>
          <input class="input mono" name="ip" required value="${esc(v("ip", "10.20.50.66"))}" />
        </div>
        <div class="form-field">
          <label class="form-label">接入协议</label>
          <select class="select" name="protocol">
            <option value="ssh" ${v("protocol", "ssh") === "ssh" ? "selected" : ""}>SSH 无 Agent 只读</option>
            <option value="winrm" ${v("protocol") === "winrm" ? "selected" : ""}>WinRM PowerShell</option>
            <option value="local" ${v("protocol") === "local" ? "selected" : ""}>本机自检 (Local)</option>
            <option value="mock" ${v("protocol") === "mock" ? "selected" : ""}>仿真演练节点 (Mock)</option>
          </select>
        </div>
        <div class="form-field">
          <label class="form-label">端口</label>
          <input class="input mono" type="number" name="port" value="${esc(v("port", 22))}" />
        </div>
        <div class="form-field">
          <label class="form-label">操作系统家族</label>
          <select class="select" name="os_family">
            <option value="kylin-server" ${v("os_family") === "kylin-server" ? "selected" : ""}>银河麒麟服务器 V10 (RPM)</option>
            <option value="kylin-desktop" ${v("os_family") === "kylin-desktop" ? "selected" : ""}>银河麒麟桌面 V10 (DEB)</option>
            <option value="ubuntu" ${v("os_family") === "ubuntu" ? "selected" : ""}>Ubuntu LTS (DEB)</option>
            <option value="centos" ${v("os_family") === "centos" ? "selected" : ""}>CentOS / Rocky (RPM)</option>
            <option value="windows" ${v("os_family") === "windows" ? "selected" : ""}>Windows Server (MSU)</option>
          </select>
        </div>
        <div class="form-field">
          <label class="form-label">CPU 架构</label>
          <select class="select" name="arch">
            <option value="aarch64" ${v("arch", "aarch64") === "aarch64" ? "selected" : ""}>aarch64 (ARM64 飞腾/鲲鹏)</option>
            <option value="x86_64" ${v("arch") === "x86_64" ? "selected" : ""}>x86_64 (Intel/AMD/海光)</option>
          </select>
        </div>
        <div class="form-field">
          <label class="form-label">节点拓扑</label>
          <select class="select" name="topology">
            <option value="standalone" ${v("topology") === "standalone" ? "selected" : ""}>单机节点</option>
            <option value="cluster_node" ${v("topology") === "cluster_node" ? "selected" : ""}>主从/集群节点 (支持 L2 滚动)</option>
            <option value="lb_node" ${v("topology") === "lb_node" ? "selected" : ""}>负载均衡节点 (支持 L1/L2 摘流)</option>
          </select>
        </div>
        <div class="form-field">
          <label class="form-label">业务健康探针地址 (HTTP/TCP)</label>
          <input class="input mono" name="health_probe_url" value="${esc(v("health_probe_url", "http://10.20.50.66:80/healthz"))}" />
        </div>
        <div class="form-field">
          <label class="form-label">登录账号</label>
          <input class="input mono" name="username" value="${esc(v("username", "opsadmin"))}" />
        </div>
        <div class="form-field">
          <label class="form-label">密码 / 私钥（落库隔离，界面与导出全脱敏）</label>
          <input class="input" type="password" name="credential_secret" placeholder="${existing ? "留空保持原凭证不变" : "输入密码或私钥路径"}" />
        </div>
        <div class="form-field full">
          <label class="form-label">备注说明</label>
          <input class="input" name="notes" value="${esc(v("notes"))}" placeholder="业务归属、维护窗口、KYSEC 状态说明" />
        </div>
      </form>
    `;
    const footer = `
      <button class="btn" onclick="OpsShield.closeModal()">取消</button>
      <button class="btn btn-primary" id="btnSaveHost">${existing ? "保存主机变更" : "确认新增主机"}</button>
    `;
    ns.openModal(existing ? `编辑主机 · ${existing.name}` : "新增多架构纳管主机", "所有凭证均自动脱敏，绝不写入日志或离线需求清单", body, footer);

    document.getElementById("btnSaveHost").onclick = async () => {
      const fd = new FormData(document.getElementById("hostForm"));
      const payload = Object.fromEntries(fd.entries());
      payload.port = Number(payload.port) || 22;
      const osMeta = {
        "kylin-server": ["银河麒麟高级服务器操作系统 V10 SP3", "V10 SP3", "rpm", "enforcing"],
        "kylin-desktop": ["银河麒麟桌面操作系统 V10", "V10 SP1", "deb", "softmode"],
        ubuntu: ["Ubuntu 22.04.4 LTS", "22.04.4 LTS", "deb", "n/a"],
        centos: ["CentOS / Rocky Linux", "7.9 / 8.x", "rpm", "n/a"],
        windows: ["Windows Server 2019/2022", "Build 17763", "msu", "n/a"],
      }[payload.os_family] || ["Linux", "LTS", "rpm", "n/a"];
      payload.os_name = osMeta[0];
      payload.os_version = osMeta[1];
      payload.pkg_manager = osMeta[2];
      payload.kysec_mode = osMeta[3];
      try {
        if (existing) {
          await ns.api(`/api/hosts/${existing.id}`, { method: "PUT", body: payload });
          ns.toast("主机配置已更新", "success");
        } else {
          await ns.api("/api/hosts", { method: "POST", body: payload });
          ns.toast("已成功新增纳管主机", "success");
        }
        ns.closeModal();
        ns.renderAssets();
      } catch (e) {
        ns.toast(e.message, "error");
      }
    };
  };

  ns.testHost = async function (hostId) {
    try {
      const res = await ns.api(`/api/hosts/${hostId}/test`, { method: "POST" });
      ns.toast(res.message, res.ok ? "success" : "warning");
    } catch (e) {
      ns.toast(e.message, "error");
    }
  };

  ns.scanSingleHost = async function (hostId) {
    try {
      const res = await ns.api("/api/scan", { method: "POST", body: { host_ids: [hostId] } });
      ns.toast(`单机扫描完成：发现 ${res.open_vulns} 项待修，${res.backport_safe} 项 Backport 免升`, "success");
      ns.renderAssets();
    } catch (e) {
      ns.toast(e.message, "error");
    }
  };

  ns.deleteHost = async function (hostId, name) {
    if (!confirm(`确定移除纳管主机「${name}」及其扫描记录吗？`)) return;
    try {
      await ns.api(`/api/hosts/${hostId}`, { method: "DELETE" });
      ns.toast(`已移除主机 ${name}`, "success");
      ns.renderAssets();
    } catch (e) {
      ns.toast(e.message, "error");
    }
  };

  /* =========================================================================
   * VIEW 3: Vulnerability Scanner & Sanitized Manifest (Plan 1 + Plan 2)
   * ========================================================================= */
  let scanFilter = "all";
  ns.latestReevalReport = null;

  ns.renderScanner = async function () {
    if (ns.pendingScanFilter) {
      scanFilter = ns.pendingScanFilter;
      ns.pendingScanFilter = null;
    }
    const el = document.getElementById("viewContainer");
    const [{ findings }, { hosts }, intel] = await Promise.all([
      ns.api("/api/findings"),
      ns.api("/api/hosts"),
      ns.api("/api/intel/status"),
    ]);

    findings.forEach((f) => {
      ns.findingsById[f.id] = f;
    });

    const openCnt = findings.filter((f) => f.status === "open").length;
    const newCnt = findings.filter((f) => f.is_newly_discovered && f.status === "open").length;
    const kevCnt = findings.filter((f) => f.kev_exploited && f.status === "open").length;
    const bpCnt = findings.filter((f) => f.finding_type === "backport_fixed").length;
    const staleCnt = findings.filter((f) => f.finding_type === "stale_memory_so").length;
    const l4Cnt = findings.filter((f) => f.patch_level === "L4").length;

    const shown = findings.filter((f) => {
      if (scanFilter === "open") return f.status === "open";
      if (scanFilter === "new") return f.is_newly_discovered && f.status === "open";
      if (scanFilter === "kev") return f.kev_exploited && f.status === "open";
      if (scanFilter === "backport") return f.finding_type === "backport_fixed";
      if (scanFilter === "stale") return f.finding_type === "stale_memory_so";
      if (scanFilter === "L4") return f.patch_level === "L4";
      return true;
    });

    const rr = ns.latestReevalReport;
    const reevalHtml = rr
      ? (() => {
          const rep = rr.reeval_report || rr;
          const newly = rep.newly_discovered_findings || [];
          return `
          <div class="reeval-report-card">
            <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;margin-bottom:10px;">
              <div>
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                  <strong style="font-size:15px;">漏洞库升级与存量主机免连机重算增量报告</strong>
                  <span class="pill pill-safe">SHA256 验签通过</span>
                  <span class="pill pill-blue">耗时 ${rep.elapsed_ms || 1} ms · 0 远程连机</span>
                </div>
                <div class="text-xs text-secondary" style="margin-top:4px;">
                  知识库版本：<span class="mono fw-600">${esc(rr.previous_version || "-")}</span> → <span class="mono fw-600">${esc(rr.new_version || rep.catalog_version)}</span>
                  · 新增规则 <strong>${rr.added_count ?? 0}</strong> 条 / 更新 <strong>${rr.updated_count ?? 0}</strong> 条
                  · 已重算 <strong>${rep.evaluated_hosts_count || 0}</strong> 台存量主机底账，本次新发现 <strong style="color:var(--crimson);">${rep.newly_discovered_count || 0}</strong> 个待修漏洞！
                </div>
              </div>
              <div style="display:flex;gap:6px;flex-wrap:wrap;">
                <button class="btn btn-xs btn-primary" onclick="OpsShield.exportManifestFlow()">直接生成需求清单</button>
                <button class="btn btn-xs" id="btnRescanAfterReeval">重新连机复扫刷新底账</button>
                <button class="btn btn-xs" id="btnDismissReeval">收起</button>
              </div>
            </div>
            ${
              newly.length
                ? `<div class="table-wrap"><table class="data-table" style="border:1px solid var(--border);border-radius:8px;">
                    <thead><tr><th>主机 / 架构</th><th>组件与当前版本</th><th>新发现 CVE</th><th>推荐修复版本</th><th>修复分级</th></tr></thead>
                    <tbody>
                      ${newly
                        .map(
                          (nf) => `<tr>
                            <td><span class="fw-600">${esc(nf.host_name)}</span> ${ns.archTag(nf.arch)}</td>
                            <td><span class="fw-600">${esc(nf.component)}</span> <span class="mono text-xs">${esc(nf.current_version)}</span></td>
                            <td><span class="mono fw-600">${esc(nf.cve_id)}</span> ${ns.newBadge(true)} ${ns.kevBadge(nf.kev_exploited)} ${ns.severityBadge(nf.severity)}</td>
                            <td class="mono fw-600" style="color:var(--emerald);">${esc(nf.target_version)}</td>
                            <td>${ns.levelBadge(nf.patch_level)}</td>
                          </tr>`
                        )
                        .join("")}
                    </tbody>
                  </table></div>`
                : `<div class="text-xs text-muted">本次漏洞库升级未在存量主机软件底账上发现额外新增待修漏洞。</div>`
            }
          </div>`;
        })()
      : "";

    el.innerHTML = `
      <div class="view-header" data-stagger="0">
        <div class="view-header-copy">
          <h1 class="view-title">漏洞扫描与离线清单</h1>
          <p class="view-desc">100% 只读采集并持久化软件底账，支持方案一免连机重算与方案二脱敏 SBOM 导出。</p>
        </div>
        <div class="view-actions">
          <button class="btn" id="btnPreviewManifest">导出需求清单</button>
          <button class="btn btn-primary btn-shimmer" id="btnRunSelectedScan">全量连机扫描</button>
        </div>
      </div>

      <!-- Dual Offline Discovery Paths -->
      <section class="dual-path-bar" data-stagger="1">
        <div class="path-card path-plan1">
          <div class="path-card-copy">
            <div class="path-card-head">
              <span class="pill pill-blue">方案一</span>
              <strong class="text-sm">导入离线漏洞库 · 免连机秒级重算</strong>
            </div>
            <div class="text-xs text-muted">上传外网导出的 <span class="mono">opsshield_vulndb_*.json</span>，SHA256 验签并基于存量底账秒级重算。</div>
          </div>
          <div class="path-card-actions">
            <label class="btn btn-sm btn-primary" style="cursor:pointer;" title="支持导入方案一 .json 漏洞库或方案二二合一 .zip 总包">
              导入漏洞库包
              <input type="file" id="catalogFileInput" accept=".json,.zip" class="hidden" />
            </label>
            <button class="btn btn-sm" id="btnInstantReeval" title="不连机直接用当前漏洞库重算存量底账">现库重算</button>
          </div>
        </div>

        <div class="path-card path-plan2">
          <div class="path-card-copy">
            <div class="path-card-head">
              <span class="pill pill-safe">方案二 · 一趟流</span>
              <strong class="text-sm">导出脱敏 SBOM 快照 · 外网二合一合包</strong>
            </div>
            <div class="text-xs text-muted">导出零凭据的 <span class="mono">opsshield_sbom_snapshot_*.json</span>，外网碰撞打二合一总包单次导回。</div>
          </div>
          <div class="path-card-actions">
            <button class="btn btn-sm btn-emerald" id="btnExportSbom">导出 SBOM 快照</button>
            <label class="btn btn-sm btn-primary" style="cursor:pointer;" id="lblScannerAllInOne" title="直接选择二合一离线总包 (.zip)，自动执行升库 → 重算 → 补丁配对">
              导入二合一包 (.zip)
              <input type="file" id="scannerAllInOneInput" accept=".zip" class="hidden" />
            </label>
            <button class="btn btn-sm" type="button" onclick="OpsShield.openPatcherUpload && OpsShield.openPatcherUpload()" title="前往离线热修复页面拖拽上传">热修复页上传</button>
          </div>
        </div>
      </section>

      ${reevalHtml}

      <!-- Target Host Selection Strip -->
      <div class="host-scope-strip" data-stagger="2">
        <div class="host-scope-list">
          <span class="text-xs fw-600 text-muted">扫描范围</span>
          ${hosts
            .map(
              (h) => `
            <label class="scope-chip">
              <input type="checkbox" class="scan-host-cb" value="${h.id}" checked />
              <span>${esc(h.name)}</span>
              ${ns.archTag(h.arch)}
            </label>`
            )
            .join("")}
        </div>
        <span class="text-xs text-muted nowrap">
          基线 <span class="mono fw-600">${esc(intel.catalog_version)}</span> · ${intel.total_rules} 条 / KEV ${intel.kev_count}
        </span>
      </div>

      <div class="toolbar" data-stagger="3">
        <div class="filter-pills">
          <button class="filter-pill ${scanFilter === "all" ? "active" : ""}" data-sf="all">全部 (${findings.length})</button>
          <button class="filter-pill ${scanFilter === "open" ? "active" : ""}" data-sf="open">待修 (${openCnt})</button>
          ${newCnt > 0 ? `<button class="filter-pill ${scanFilter === "new" ? "active" : ""}" data-sf="new">NEW (${newCnt})</button>` : ""}
          ${kevCnt > 0 ? `<button class="filter-pill ${scanFilter === "kev" ? "active" : ""}" data-sf="kev">KEV (${kevCnt})</button>` : ""}
          <button class="filter-pill ${scanFilter === "backport" ? "active" : ""}" data-sf="backport">Backport 免升 (${bpCnt})</button>
          <button class="filter-pill ${scanFilter === "stale" ? "active" : ""}" data-sf="stale">内存旧库 (${staleCnt})</button>
          <button class="filter-pill ${scanFilter === "L4" ? "active" : ""}" data-sf="L4">L4 需重启 (${l4Cnt})</button>
        </div>
        <button class="btn btn-sm btn-primary" onclick="OpsShield.navigate('patcher')">送入热修复流水线</button>
      </div>

      <div class="panel" data-stagger="4">
        <div class="table-wrap">
          <table class="data-table scanner-table">
            <thead>
              <tr>
                <th>主机 / 架构</th>
                <th>CVE / 情报</th>
                <th>组件与版本演进</th>
                <th>判定来源</th>
                <th>分级</th>
                <th>状态</th>
              </tr>
            </thead>
            <tbody>
              ${
                shown.length
                  ? shown
                      .map(
                        (f) => `
                    <tr class="clickable" onclick="OpsShield.openFindingDrawer(${f.id})">
                      <td>
                        <div class="fw-600 nowrap">${esc(f.host_name)}</div>
                        <div class="cell-sub">${ns.archTag(f.arch)} <span class="text-xs text-muted">${esc(f.os_family)}</span></div>
                      </td>
                      <td>
                        <div class="cell-badges">
                          <span class="mono fw-600 nowrap">${esc(f.cve_id)}</span>
                          ${ns.kevBadge(f.kev_exploited)}
                          ${ns.newBadge(f.is_newly_discovered)}
                        </div>
                        <div class="cell-sub">${ns.severityBadge(f.severity)} ${ns.cvssMeter(f.cvss, f.severity)}</div>
                      </td>
                      <td>
                        <div class="fw-600">${esc(f.component)} <span class="mono text-xs text-muted">${esc(f.current_version)} → ${esc(f.target_version)}</span></div>
                        <div class="text-xs text-secondary clamp-2" style="max-width:340px;margin-top:3px;" title="${esc(f.reason)}">${esc(f.reason)}</div>
                      </td>
                      <td>
                        ${
                          f.finding_type === "backport_fixed"
                            ? `<span class="pill pill-safe">回移植免升</span>`
                            : f.finding_type === "stale_memory_so"
                            ? `<span class="pill pill-warning">内存旧 .so</span>`
                            : f.discovered_via === "vulndb_import"
                            ? `<span class="pill pill-blue">方案一重算</span>`
                            : f.discovered_via === "all_in_one_bundle"
                            ? `<span class="pill pill-blue">方案二合包</span>`
                            : `<span class="pill pill-neutral">版本基线</span>`
                        }
                      </td>
                      <td>${ns.levelBadge(f.patch_level)}</td>
                      <td>${ns.statusBadge(f.status, f.finding_type)}</td>
                    </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="6" class="empty-state">当前筛选条件下无匹配记录。</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>
    `;

    el.querySelectorAll("[data-sf]").forEach((btn) => {
      btn.onclick = () => {
        scanFilter = btn.dataset.sf;
        ns.renderScanner();
      };
    });

    const dismissBtn = document.getElementById("btnDismissReeval");
    if (dismissBtn) {
      dismissBtn.onclick = () => {
        ns.latestReevalReport = null;
        ns.renderScanner();
      };
    }
    const rescanBtn = document.getElementById("btnRescanAfterReeval");
    if (rescanBtn) {
      rescanBtn.onclick = async () => {
        const res = await ns.api("/api/scan", { method: "POST", body: {} });
        ns.latestReevalReport = null;
        ns.toast(`全量连机复扫完成：待修 ${res.open_vulns} 项，软件底账已刷新`, "success");
        ns.renderScanner();
        ns.refreshBadgesOnly();
      };
    }

    document.getElementById("btnRunSelectedScan").onclick = async () => {
      const ids = Array.from(el.querySelectorAll(".scan-host-cb:checked")).map((c) => Number(c.value));
      if (!ids.length) return ns.toast("请至少勾选一台目标主机", "warning");
      try {
        const res = await ns.api("/api/scan", { method: "POST", body: { host_ids: ids } });
        ns.latestReevalReport = null;
        ns.toast(`只读扫描完成：待修 ${res.open_vulns} 项 · Backport 免升 ${res.backport_safe} 项 · 内存旧库 ${res.stale_memory_so} 项`, "success");
        ns.renderScanner();
        ns.refreshBadgesOnly();
      } catch (e) {
        ns.toast(e.message, "error");
      }
    };

    document.getElementById("btnInstantReeval").onclick = async () => {
      try {
        const rep = await ns.api("/api/scan/reevaluate", { method: "POST", body: {} });
        ns.latestReevalReport = {
          previous_version: intel.catalog_version,
          new_version: rep.catalog_version,
          added_count: 0,
          updated_count: 0,
          reeval_report: rep,
        };
        ns.toast(`免连机重算完成 (${rep.elapsed_ms}ms)：待修 ${rep.open_vulns} 项，新发现 ${rep.newly_discovered_count} 项`, "success");
        ns.renderScanner();
        ns.refreshBadgesOnly();
      } catch (e) {
        ns.toast(e.message, "error");
      }
    };

    document.getElementById("btnExportSbom").onclick = () => ns.exportSbomFlow();
    document.getElementById("btnPreviewManifest").onclick = () => ns.exportManifestFlow();

    document.getElementById("catalogFileInput").onchange = async (ev) => {
      const file = ev.target.files[0];
      if (!file) return;
      const fd = new FormData();
      fd.append("file", file);
      if (ns.motion) ns.motion.setScanningState(true);
      try {
        const res = await ns.api("/api/intel/vulndb/import", { method: "POST", body: fd });
        if (res.bundle_type === "all_in_one" && res.three_step_summary) {
          ns.latestAllInOneResult = res;
          const s = res.three_step_summary;
          ns.toast(
            `二合一总包单次导入三步就绪：库→${s.step1_catalog_version}，重算新发现 ${s.step2_newly_discovered_count} 洞，${s.step3_verified_packages} 补丁包配对完成！`,
            "success"
          );
          await ns.refreshIntelStatus();
          await ns.refreshBadgesOnly();
          ns.navigate("patcher");
          return;
        }
        ns.latestReevalReport = res;
        ns.toast(
          `离线漏洞库已升级至 ${res.new_version}（+${res.added_count} 规则），免连机重算新检出 ${res.reeval_report.newly_discovered_count} 个漏洞！`,
          "success"
        );
        await ns.refreshIntelStatus();
        await ns.refreshBadgesOnly();
        ns.renderScanner();
      } catch (e) {
        ns.toast(e.message, "error");
      } finally {
        ev.target.value = "";
        if (ns.motion) ns.motion.setScanningState(false);
      }
    };

    const scannerAioInput = document.getElementById("scannerAllInOneInput");
    if (scannerAioInput) {
      scannerAioInput.onchange = async (ev) => {
        const file = ev.target.files[0];
        if (!file) return;
        const lbl = document.getElementById("lblScannerAllInOne");
        if (lbl) lbl.classList.add("disabled");
        if (ns.motion) ns.motion.setScanningState(true);
        ns.toast(`正在校验并导入二合一总包 ${file.name}...`, "info");
        const fd = new FormData();
        fd.append("file", file);
        try {
          const res = await ns.api("/api/bundles/upload", { method: "POST", body: fd });
          if (res.bundle_type === "all_in_one" && res.three_step_summary) {
            ns.latestAllInOneResult = res;
            const s = res.three_step_summary;
            ns.toast(
              `二合一总包单次导入三步就绪：库→${s.step1_catalog_version}，重算新发现 ${s.step2_newly_discovered_count} 洞，${s.step3_verified_packages} 补丁包配对完成！`,
              "success"
            );
            await ns.refreshIntelStatus();
          } else {
            ns.toast(`离线包验签入库成功！SHA256=${(res.sha256 || "").slice(0, 12)}，匹配 ${res.matched_findings_count} 项漏洞`, "success");
          }
          await ns.refreshBadgesOnly();
          ns.patcherShowUploadBox = false;
          ns.navigate("patcher");
        } catch (e) {
          ns.toast(e.message, "error");
        } finally {
          ev.target.value = "";
          if (lbl) lbl.classList.remove("disabled");
          if (ns.motion) ns.motion.setScanningState(false);
        }
      };
    }
  };

  ns.exportSbomFlow = async function () {
    try {
      const sbom = await ns.api("/api/sbom/export", { method: "POST", body: {} });
      ns.latestSbomSnapshot = sbom;
      const body = `
        <div class="alert-strip success">
          <div>
            <strong>严格脱敏核验通过</strong>：${esc(sbom.redaction_policy)}<br/>
            已导出 <strong>${sbom.summary.total_hosts}</strong> 台服务器的软件版本底账（共 <strong>${sbom.summary.total_components}</strong> 个组件，涵盖 ${sbom.summary.architectures.join(", ")}）。
          </div>
        </div>
        <div class="code-block" style="max-height:360px;">${esc(JSON.stringify(sbom, null, 2))}</div>
      `;
      const footer = `
        <button class="btn" onclick="OpsShield.closeModal()">关闭</button>
        <button class="btn btn-emerald" id="btnSendSbomToWorkshop">直接带入模式 B 一趟流碰撞</button>
        <button class="btn btn-primary" id="btnDownloadSbomJson">下载 ${esc(sbom.filename)}</button>
      `;
      ns.openModal("方案二 · 脱敏服务器软件版本快照 (SBOM)", "拷贝至外网联网机导入备包工坊，即可一次构建【最新漏洞库 + 适配补丁】二合一总包", body, footer);
      document.getElementById("btnDownloadSbomJson").onclick = () => {
        ns.downloadJson(sbom, sbom.filename);
        ns.toast(`已下载脱敏 SBOM 快照 ${sbom.filename}`, "success");
      };
      document.getElementById("btnSendSbomToWorkshop").onclick = () => {
        ns.closeModal();
        ns.workshopTab = "plan2";
        ns.setWorkMode("online");
        ns.navigate("workshop");
      };
    } catch (e) {
      ns.toast(e.message, "error");
    }
  };

  ns.exportManifestFlow = async function () {
    try {
      const manifest = await ns.api("/api/manifest/export", {
        method: "POST",
        body: { include_safe_backport: true },
      });
      ns.latestManifest = manifest;
      const body = `
        <div class="alert-strip success">
          <div>
            <strong>脱敏安全检查已通过</strong>：${esc(manifest.redaction_policy)}<br/>
            去重后共 <strong>${manifest.summary.deduplicated_package_groups}</strong> 组需下载安装包（涵盖 ${manifest.summary.architectures.join(", ")}），另有 <strong>${manifest.summary.memory_reload_only_count}</strong> 项仅需内网内存 reload 无需下载。
          </div>
        </div>
        <div class="code-block" style="max-height:360px;">${esc(JSON.stringify(manifest, null, 2))}</div>
      `;
      const footer = `
        <button class="btn" onclick="OpsShield.closeModal()">关闭</button>
        <button class="btn" id="btnSendManifestToWorkshop">直接带入联网备包工坊</button>
        <button class="btn btn-primary" id="btnDownloadManifestJson">下载 ${esc(manifest.filename)}</button>
      `;
      ns.openModal("离线补丁需求清单（已脱敏）", "可将此 JSON 拷贝至外网下载机导入备包工坊", body, footer);
      document.getElementById("btnDownloadManifestJson").onclick = () => {
        ns.downloadJson(manifest, manifest.filename);
        ns.toast(`已下载脱敏需求清单 ${manifest.filename}`, "success");
      };
      document.getElementById("btnSendManifestToWorkshop").onclick = () => {
        ns.closeModal();
        ns.setWorkMode("online");
        ns.navigate("workshop");
      };
    } catch (e) {
      ns.toast(e.message, "error");
    }
  };
})(window.OpsShield);
