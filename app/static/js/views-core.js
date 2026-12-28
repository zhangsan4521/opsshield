/* Views 1-3: Dashboard, Multi-Arch Assets Center, Vulnerability Scanner & Manifest */
window.OpsShield = window.OpsShield || {};

(function (ns) {
  const esc = ns.escapeHtml;

  /* =========================================================================
   * Shared Discover Segmented Sub-nav (Unifies Scanner / Assets / Workshop)
   * ========================================================================= */
  ns.renderDiscoverSubnav = function (activeView) {
    const items = [
      { view: "scanner", label: "漏洞与清单" },
      { view: "assets", label: "多架构资产" },
      { view: "workshop", label: "外网备包工坊" },
    ];
    return `
      <div class="discover-subnav" role="tablist" aria-label="发现中心子空间" data-stagger="0">
        ${items
          .map(
            (it) => `<button type="button" class="discover-tab ${it.view === activeView ? "active" : ""}" role="tab" aria-selected="${it.view === activeView ? "true" : "false"}" onclick="OpsShield.navigate('${it.view}')">${esc(it.label)}</button>`
          )
          .join("")}
      </div>
    `;
  };

  /* =========================================================================
   * VIEW 1: V2.0 Mission Control (Figma Screen 01 / 02 · Steve Jobs Craft)
   * ========================================================================= */
  ns.renderDashboard = async function () {
    const el = document.getElementById("viewContainer");
    const mission = await ns.api("/api/intelligence/mission");
    const s = mission.shield_score || {
      score: 92,
      projected_after_wave1: 98,
      grade: "A",
      headline: "安全态势加载完成",
      subheadline: "",
      primary_cta_label: "进入热修工作台",
      primary_wave_id: "wave_1",
    };
    const waves = mission.waves || [];
    const health = mission.host_health || [];
    const k = mission.kpis || {};
    const drift = mission.drift || {};
    const intel = mission.intel || {};

    ns.updateSidebarBadges(k, drift.last_scan_at || "");
    ns.latestWaves = waves;

    const ringR = 100;
    const ringCirc = 2 * Math.PI * ringR;
    const pct = Math.max(0, Math.min(100, Number(s.score || 0)));
    const ringOffset = ringCirc * (1 - pct / 100);
    const primaryWaveId = s.primary_wave_id || "wave_1";
    const primaryWave = waves.find((w) => w.id === primaryWaveId) || waves[0];
    const firstFindingId = primaryWave && primaryWave.finding_ids && primaryWave.finding_ids[0];

    el.innerHTML = `
      <section class="mission-hero" data-stagger="0" aria-label="御盾安全态核心总览">
        <div class="mission-halo" aria-hidden="true"></div>

        <div class="shield-ring-wrap">
          <svg class="shield-ring-svg" viewBox="0 0 224 224" aria-hidden="true">
            <defs>
              <linearGradient id="osShieldGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stop-color="#5396FF"/>
                <stop offset="58%" stop-color="#2F7CF6"/>
                <stop offset="100%" stop-color="#18B87A"/>
              </linearGradient>
            </defs>
            <circle class="shield-ring-track" cx="112" cy="112" r="${ringR}"/>
            <circle class="shield-ring-guide" cx="112" cy="112" r="86"/>
            <circle class="shield-ring-progress" cx="112" cy="112" r="${ringR}"
              stroke-dasharray="${ringCirc.toFixed(2)}"
              stroke-dashoffset="${ringCirc.toFixed(2)}"
              data-target-offset="${ringOffset.toFixed(2)}"/>
          </svg>
          <div class="shield-ring-center">
            <span class="shield-ring-label">御盾安全指数</span>
            <span class="shield-ring-score" data-count="${s.score}">${s.score}</span>
            <span class="shield-ring-delta">↗ 修复后可达 ${s.projected_after_wave1}</span>
          </div>
        </div>

        <h1 class="mission-headline">${esc(s.headline)}</h1>
        <p class="mission-subline">${esc(s.subheadline)}</p>

        <div class="mission-cta-row">
          <button type="button" class="btn-mission-primary btn-magnetic" id="btnMissionPrimary">
            <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>
            </svg>
            <span>${esc(s.primary_cta_label)}</span>
          </button>
          <button type="button" class="btn-mission-secondary" id="btnMissionBlast">
            <span>预演冲击半径</span>
            <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
              <path d="M5 12h14m-6-6 6 6-6 6"/>
            </svg>
          </button>
        </div>
      </section>

      <section class="wave-grid" data-stagger="1" aria-label="智能修复波次计划">
        ${waves
          .map((w) => {
            const isPrimary = w.id === primaryWaveId && w.count > 0;
            const footMetric =
              w.id === "wave_3"
                ? esc(w.eta_label)
                : w.count > 0
                  ? `${esc(w.downtime_label)} · 得分 +${w.score_gain}`
                  : "已清零";
            return `
            <button type="button" class="wave-card ${isPrimary ? "is-primary" : ""}" data-wave-open="${esc(w.id)}">
              <div class="wave-card-top">
                <span class="wave-card-code">${esc(w.code)}</span>
                <span class="wave-card-pill tone-${esc(w.tone)}"><span class="dot"></span>${esc(w.badge)}</span>
              </div>
              <h2 class="wave-card-title">${esc(w.title)}</h2>
              <p class="wave-card-desc">${esc(w.description)}</p>
              <div class="wave-card-foot">
                <span class="wave-card-metric">${footMetric}</span>
                <span class="wave-card-link">展开详情 →</span>
              </div>
            </button>`;
          })
          .join("")}
      </section>

      <section class="health-strip" data-stagger="2" aria-label="纳管多架构资产健康态">
        <div class="health-strip-title">
          <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/>
            <circle cx="7" cy="7" r="1" fill="currentColor"/><circle cx="7" cy="17" r="1" fill="currentColor"/>
          </svg>
          <span>纳管多架构资产健康态（${k.total_hosts || 0} 台 · 验真覆盖率 ${drift.verify_coverage_pct ?? 100}%）</span>
        </div>
        <div class="health-strip-list">
          ${health
            .map(
              (h) => `
            <button type="button" class="health-item" onclick="OpsShield.navigate('assets')" title="点击进入多架构资产中心">
              <span class="health-dot ${esc(h.tone)}"></span>
              <span class="mono" style="font-weight:600;">${esc(h.label)} · ${esc(h.arch)}</span>
              <span class="text-secondary">${esc(h.status_text)}</span>
            </button>`
            )
            .join("")}
        </div>
      </section>

      <section class="disclosure-panel" data-stagger="3">
        <button type="button" class="disclosure-toggle" id="btnToggleMissionTools" aria-expanded="false">
          <span>跨网隔离摆渡拓扑、快捷清单导出与基线详情（情报库 ${esc(intel.catalog_version || "基线")} · 免升 Backport ${k.backport_safe || 0} 项 · 内存旧库 ${k.stale_memory_so || 0} 项）</span>
          <span class="mono" id="missionToolsArrow">展开 ↓</span>
        </button>
        <div class="disclosure-body hidden" id="missionToolsBody">
          <div style="display:flex;gap:10px;flex-wrap:wrap;margin:12px 0 14px;">
            <button type="button" class="btn btn-sm" id="dashExportManifest">导出脱敏需求清单</button>
            <button type="button" class="btn btn-sm" id="dashExportSbom">导出脱敏 SBOM 快照</button>
            <button type="button" class="btn btn-sm" id="btnOpenArchModal">全屏交互架构图</button>
            <button type="button" class="btn btn-sm btn-primary" onclick="OpsShield.navigate('workshop')">前往外网备包工坊</button>
          </div>
          <div class="grid-3" style="gap:12px;">
            <div class="wb-section" style="cursor:pointer;" onclick="OpsShield.jumpToScannerFilter('kev')">
              <div class="text-xs text-muted">CISA KEV 在野利用</div>
              <div class="mono" style="font-size:22px;font-weight:700;color:var(--crimson);margin-top:4px;">${k.kev_open_count || 0} 项</div>
              <div class="text-xs text-secondary" style="margin-top:2px;">点击直达发现中心筛选</div>
            </div>
            <div class="wb-section" style="cursor:pointer;" onclick="OpsShield.jumpToScannerFilter('backport')">
              <div class="text-xs text-muted">Backport 防误报免升</div>
              <div class="mono" style="font-size:22px;font-weight:700;color:var(--emerald);margin-top:4px;">${k.backport_safe || 0} 项</div>
              <div class="text-xs text-secondary" style="margin-top:2px;">发行版已回移修复补丁</div>
            </div>
            <div class="wb-section" style="cursor:pointer;" onclick="OpsShield.navigate('rollback')">
              <div class="text-xs text-muted">快照与审计留痕</div>
              <div class="mono" style="font-size:22px;font-weight:700;color:var(--brand-hover);margin-top:4px;">${k.snapshots_total || 0} 份</div>
              <div class="text-xs text-secondary" style="margin-top:2px;">支持秒级一键回滚</div>
            </div>
          </div>
        </div>
      </section>
    `;

    document.getElementById("btnMissionPrimary").onclick = () => {
      if (primaryWave && primaryWave.count > 0 && primaryWave.id !== "wave_3") {
        ns.selectedWaveId = primaryWave.id;
        ns.selectedFindingId = primaryWave.finding_ids[0] || null;
        ns.runWaveFlow(primaryWave.id, "dry_run");
      } else {
        ns.navigate("patcher");
      }
    };
    document.getElementById("btnMissionBlast").onclick = () => {
      if (firstFindingId) ns.selectedFindingId = firstFindingId;
      ns.selectedWaveId = primaryWaveId;
      ns.navigate("patcher");
    };
    el.querySelectorAll("[data-wave-open]").forEach((btn) => {
      btn.onclick = () => {
        const wid = btn.dataset.waveOpen;
        const w = waves.find((x) => x.id === wid);
        ns.selectedWaveId = wid;
        ns.selectedFindingId = w && w.finding_ids && w.finding_ids[0] ? w.finding_ids[0] : null;
        ns.navigate("patcher");
      };
    });

    const tog = document.getElementById("btnToggleMissionTools");
    const body = document.getElementById("missionToolsBody");
    const arr = document.getElementById("missionToolsArrow");
    if (tog && body) {
      tog.onclick = () => {
        const open = body.classList.toggle("hidden") === false;
        tog.setAttribute("aria-expanded", open ? "true" : "false");
        if (arr) arr.textContent = open ? "收起 ↑" : "展开 ↓";
      };
    }

    const expMf = document.getElementById("dashExportManifest");
    if (expMf) expMf.onclick = () => ns.exportManifestFlow();
    const expSb = document.getElementById("dashExportSbom");
    if (expSb) expSb.onclick = () => ns.exportSbomFlow();
    const archBtn = document.getElementById("btnOpenArchModal");
    if (archBtn) archBtn.onclick = () => ns.openArchModal();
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
      ${ns.renderDiscoverSubnav("assets")}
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
      ${ns.renderDiscoverSubnav("scanner")}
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
