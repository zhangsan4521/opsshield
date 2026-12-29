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
    ];
    return `
      <div class="discover-subnav-row" data-stagger="0">
        <div class="discover-subnav" role="tablist" aria-label="发现中心子空间">
          ${items
            .map(
              (it) => `<button type="button" class="discover-tab ${it.view === activeView ? "active" : ""}" role="tab" aria-selected="${it.view === activeView ? "true" : "false"}" onclick="OpsShield.navigate('${it.view}')">${esc(it.label)}</button>`
            )
            .join("")}
        </div>
        <button type="button" class="discover-online-shortcut" onclick="OpsShield.navigate('workshop')" title="切换至外网联网端构建离线总包">
          <svg class="domain-switch-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8"/><path d="M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>
          </svg>
          <span>需要备包？切换至外网联网端 →</span>
        </button>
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

      <section class="mission-steps-ribbon" data-stagger="1" aria-label="三步使用流程">
        <button type="button" class="mission-step-btn" onclick="OpsShield.navigate('assets')">
          <span class="mission-step-num mono">1</span>
          <span class="mission-step-copy"><strong>确认主机与扫描</strong><small>只读采集系统与软件版本</small></span>
        </button>
        <span class="mission-step-sep" aria-hidden="true">→</span>
        <button type="button" class="mission-step-btn is-focus" onclick="OpsShield.navigate('patcher')">
          <span class="mission-step-num mono">2</span>
          <span class="mission-step-copy"><strong>按主机勾选修复</strong><small>优先处理「无感热修」零中断项</small></span>
        </button>
        <span class="mission-step-sep" aria-hidden="true">→</span>
        <button type="button" class="mission-step-btn" onclick="OpsShield.patcherTab='done'; OpsShield.navigate('patcher')">
          <span class="mission-step-num mono">3</span>
          <span class="mission-step-copy"><strong>一键验真与归档</strong><small>4 项探针留痕，随时可回滚</small></span>
        </button>
      </section>

      <section class="wave-grid" data-stagger="2" aria-label="智能修复波次计划">
        ${waves
          .map((w) => {
            const isPrimary = w.id === primaryWaveId && w.count > 0;
            const friendlyCode =
              w.id === "wave_1" ? "第一批 · 立刻无感修复"
              : w.id === "wave_2" ? "第二批 · 逐台滚动修复"
              : "第三批 · 维护窗人工重启";
            const friendlyBadge =
              w.id === "wave_1" ? "中断 0 秒"
              : w.id === "wave_2" ? "逐台切换"
              : "不自动重启";
            const footMetric =
              w.id === "wave_3"
                ? esc(w.eta_label)
                : w.count > 0
                  ? `${esc(w.downtime_label)} · 得分 +${w.score_gain}`
                  : "已清零";
            return `
            <button type="button" class="wave-card ${isPrimary ? "is-primary" : ""}" data-wave-open="${esc(w.id)}">
              <div class="wave-card-top">
                <span class="wave-card-code">${friendlyCode}</span>
                <span class="wave-card-pill tone-${esc(w.tone)}"><span class="dot"></span>${friendlyBadge}</span>
              </div>
              <h2 class="wave-card-title">${esc(w.title)}</h2>
              <p class="wave-card-desc">${esc(w.description)}</p>
              <div class="wave-card-foot">
                <span class="wave-card-metric">${footMetric}</span>
                <span class="wave-card-link">去处理 →</span>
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
          <label class="form-label">认证方式</label>
          <select class="select" name="auth_type">
            <option value="password" ${v("auth_type", "password") === "password" ? "selected" : ""}>密码认证 (password)</option>
            <option value="key" ${v("auth_type") === "key" ? "selected" : ""}>私钥认证 (key · RSA/Ed25519/ECDSA)</option>
          </select>
        </div>
        <div class="form-field full">
          <label class="form-label">密码 / 私钥路径或 PEM 内容（落库隔离，界面与导出全脱敏）</label>
          <input class="input" type="password" name="credential_secret" placeholder="${existing ? "留空保持原凭证不变" : "输入密码、私钥文件路径或粘贴 PEM 内容"}" />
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
      if (res.ok) {
        ns.toast(res.message, "success");
      } else {
        ns.toast("主机连接探测未通过，请查看诊断提示", "warning");
        ns.openModal(
          "主机连接诊断",
          `协议：${String(res.protocol || "ssh").toUpperCase()} · 只读探测未通过`,
          `<div class="alert-strip danger" style="margin-bottom:14px;">
             <div><strong>诊断结论：</strong><br/>${esc(res.message)}</div>
           </div>
           <div class="text-xs text-secondary" style="line-height:1.7;">
             快速排查命令（在目标虚拟机/服务器终端执行）：
           </div>
           <div class="code-block">sudo systemctl status ssh || sudo systemctl status sshd
sudo ss -tlnp | grep :22
ip -4 a</div>`,
          `<button class="btn" onclick="OpsShield.closeModal()">关闭</button>
           <button class="btn btn-primary" onclick="OpsShield.closeModal(); OpsShield.openGuideSection('ssh');">打开 SSH 排障指南</button>`
        );
      }
    } catch (e) {
      ns.toast(e.message, "error");
    }
  };

  ns.scanSingleHost = async function (hostId) {
    try {
      const res = await ns.api("/api/scan", { method: "POST", body: { host_ids: [hostId] } });
      if (res.warnings && res.warnings.length) {
        ns.toast(`单机扫描连接异常：${res.warnings[0]}`, "warning");
      } else {
        ns.toast(`单机扫描完成：发现 ${res.open_vulns} 项待修，${res.backport_safe} 项 Backport 免升`, "success");
      }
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

      <!-- Compact Collapsible Offline Import/Export Bar -->
      <section class="scanner-compact-bar" data-stagger="1">
        <div class="scanner-compact-main">
          <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;min-width:0;">
            <span class="text-xs fw-600 text-muted">离线摆渡</span>
            <span class="text-xs text-secondary">基线 <span class="mono fw-600">${esc(intel.catalog_version)}</span> · ${intel.total_rules} 条规则（在野 ${intel.kev_count}）</span>
          </div>
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <button type="button" class="btn btn-sm" id="btnExportSbom">导出 SBOM</button>
            <label class="btn btn-sm btn-primary" style="cursor:pointer;" id="lblScannerAllInOne" title="直接导入二合一离线总包 (.zip) 或离线漏洞库 (.json)">
              导入离线包
              <input type="file" id="scannerAllInOneInput" accept=".zip,.json" class="hidden" />
            </label>
            <button type="button" class="btn btn-sm btn-ghost" id="btnToggleOfflineMore">更多选项 ▾</button>
          </div>
        </div>
        <div class="scanner-compact-more hidden" id="scannerOfflineMore">
          <label class="btn btn-xs" style="cursor:pointer;">
            仅导入漏洞库 (.json)
            <input type="file" id="catalogFileInput" accept=".json,.zip" class="hidden" />
          </label>
          <button type="button" class="btn btn-xs" id="btnInstantReeval">用当前库免连机重算</button>
          <button type="button" class="btn btn-xs" type="button" onclick="OpsShield.openPatcherUpload && OpsShield.openPatcherUpload()">去修复中心拖拽上传</button>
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
        <span class="text-xs text-muted nowrap">只读采集，不修改目标机</span>
      </div>

      <div class="toolbar" data-stagger="3">
        <div class="filter-pills">
          <button class="filter-pill ${scanFilter === "all" ? "active" : ""}" data-sf="all">全部 (${findings.length})</button>
          <button class="filter-pill ${scanFilter === "open" ? "active" : ""}" data-sf="open">待修复 (${openCnt})</button>
          ${kevCnt > 0 ? `<button class="filter-pill ${scanFilter === "kev" ? "active" : ""}" data-sf="kev">在野高危 (${kevCnt})</button>` : ""}
          <button class="filter-pill ${scanFilter === "backport" ? "active" : ""}" data-sf="backport">免升安全 (${bpCnt})</button>
          <button class="filter-pill ${scanFilter === "stale" ? "active" : ""}" data-sf="stale">内存旧库 (${staleCnt})</button>
          <button class="filter-pill ${scanFilter === "L4" ? "active" : ""}" data-sf="L4">需维护窗 (${l4Cnt})</button>
        </div>
        <input type="search" class="input scanner-search" id="scannerSearchInput" placeholder="搜主机、组件或 CVE…" />
      </div>

      <div class="panel" data-stagger="4">
        <div class="table-wrap">
          <table class="data-table scanner-table">
            <thead>
              <tr>
                <th>主机</th>
                <th>组件与升级版本</th>
                <th>CVE / 严重度</th>
                <th>修复方式</th>
                <th style="text-align:right;">操作</th>
              </tr>
            </thead>
            <tbody>
              ${
                shown.length
                  ? shown
                      .map(
                        (f) => {
                          const km = f.patch_level === "L1" || f.patch_level === "L2"
                            ? { lbl: "无感热修", cls: "tag-zero" }
                            : f.patch_level === "L3"
                            ? { lbl: "滚动修复", cls: "tag-rolling" }
                            : { lbl: "需维护窗", cls: "tag-window" };
                          return `
                    <tr class="clickable scanner-row" data-search="${esc((f.host_name + ' ' + f.component + ' ' + f.cve_id + ' ' + f.reason).toLowerCase())}" onclick="OpsShield.openFindingDrawer(${f.id})">
                      <td>
                        <div class="fw-600 nowrap">${esc(f.host_name)}</div>
                        <div class="cell-sub">${ns.archTag(f.arch)}</div>
                      </td>
                      <td>
                        <div class="fw-600">${esc(f.component)}</div>
                        <div class="mono text-xs text-muted">${esc(f.current_version)} → ${esc(f.target_version)}</div>
                      </td>
                      <td>
                        <div class="cell-badges">
                          <span class="mono fw-600 nowrap">${esc(f.cve_id)}</span>
                          ${f.kev_exploited ? `<span class="fix-kev">在野</span>` : ""}
                        </div>
                        <div class="cell-sub">${ns.severityBadge(f.severity)}</div>
                      </td>
                      <td>
                        ${
                          f.finding_type === "backport_fixed"
                            ? `<span class="fix-tag tag-zero">免升安全</span>`
                            : `<span class="fix-tag ${km.cls}">${km.lbl}</span>`
                        }
                      </td>
                      <td style="text-align:right;" onclick="event.stopPropagation()">
                        ${
                          f.status === "open" && f.finding_type !== "backport_fixed"
                            ? `<button type="button" class="btn btn-xs btn-primary" onclick="OpsShield.jumpToPatch([${f.id}])">去修复</button>`
                            : f.status === "patched" || f.status === "pending_reboot"
                            ? `<button type="button" class="btn btn-xs" onclick="OpsShield.openVerifyModal(${f.id}, () => OpsShield.renderScanner())">验证</button>`
                            : `<span class="text-xs text-muted">无需处理</span>`
                        }
                      </td>
                    </tr>`;
                        }
                      )
                      .join("")
                  : `<tr><td colspan="5" class="empty-state">当前筛选条件下无匹配记录。</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>
    `;

    const togOff = document.getElementById("btnToggleOfflineMore");
    const moreOff = document.getElementById("scannerOfflineMore");
    if (togOff && moreOff) {
      togOff.onclick = () => {
        const opened = !moreOff.classList.toggle("hidden");
        togOff.textContent = opened ? "收起选项 ▴" : "更多选项 ▾";
      };
    }

    const searchInp = document.getElementById("scannerSearchInput");
    if (searchInp) {
      searchInp.addEventListener("input", () => {
        const q = searchInp.value.trim().toLowerCase();
        el.querySelectorAll(".scanner-row").forEach((tr) => {
          tr.classList.toggle("hidden", q && !(tr.dataset.search || "").includes(q));
        });
      });
    }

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

  /* =========================================================================
   * VIEW 7: V2.0 User Guide & SSH Troubleshooting Manual
   * ========================================================================= */
  ns.pendingGuideSection = null;
  ns.openGuideSection = function (sectionId) {
    ns.pendingGuideSection = sectionId;
    ns.navigate("guide");
  };

  ns.renderGuide = async function () {
    const el = document.getElementById("viewContainer");
    const targetSec = ns.pendingGuideSection;
    ns.pendingGuideSection = null;

    el.innerHTML = `
      <section class="guide-hero" data-stagger="0">
        <div class="guide-hero-copy">
          <div class="guide-eyebrow mono">OPSSHIELD V2.0 · 离线内置使用手册</div>
          <h1 class="view-title" style="font-size:28px;margin-top:6px;">使用说明与排障指南</h1>
          <p class="view-desc" style="max-width:740px;">
            从纳管多架构资产、跨网离线双方案摆渡、SSH / 虚拟机排障，到 L1–L4 零重启热修与逐项手动验证的全流程指引。
            本页所有文档与命令均 100% 离线内置，无任何外网依赖。
          </p>
        </div>
        <div class="guide-pills" role="navigation" aria-label="指南章节跳转">
          <button type="button" class="guide-pill active" data-guide-jump="guide-start">① 快速上手</button>
          <button type="button" class="guide-pill" data-guide-jump="guide-plans">② 离线双方案</button>
          <button type="button" class="guide-pill" data-guide-jump="guide-ssh">③ SSH 与虚拟机排障</button>
          <button type="button" class="guide-pill" data-guide-jump="guide-levels">④ 热修分级与验真</button>
          <button type="button" class="guide-pill" data-guide-jump="guide-copilot">⑤ AI 副驾与快捷键</button>
        </div>
      </section>

      <!-- Section 1: 4-Step Quick Start -->
      <section class="guide-section" id="guide-start" data-stagger="1">
        <div class="guide-sec-head">
          <h2>① 5 分钟快速上手（4 步闭环）</h2>
          <span class="text-xs text-muted">严格遵循只读采集 → 脱敏摆渡 → 零重启热修 → 人工验真</span>
        </div>
        <div class="guide-step-grid">
          <div class="guide-card">
            <div class="guide-step-no mono">STEP 01</div>
            <h3>纳管目标资产</h3>
            <p>支持银河麒麟 V10（服务器 RPM / 桌面 DEB）、Ubuntu、CentOS / Rocky 与 Windows Server。凭证落库隔离，导出与界面全脱敏。</p>
            <button type="button" class="btn btn-xs" onclick="OpsShield.navigate('assets')">前往多架构资产 →</button>
          </div>
          <div class="guide-card">
            <div class="guide-step-no mono">STEP 02</div>
            <h3>只读扫描与导出清单</h3>
            <p>无 Agent 只读采集软件版本与 /proc 内存旧库映射，自动识别发行版 Backport 免升项，一键导出脱敏需求清单或 SBOM。</p>
            <button type="button" class="btn btn-xs" onclick="OpsShield.navigate('scanner')">前往漏洞与清单 →</button>
          </div>
          <div class="guide-card">
            <div class="guide-step-no mono">STEP 03</div>
            <h3>外网备包构建总包</h3>
            <p>在联网备包端同步 OSV.dev + CISA KEV 情报，导入 SBOM 碰撞后一键打包【最新漏洞库 + 适配补丁】二合一离线总包。</p>
            <button type="button" class="btn btn-xs" onclick="OpsShield.navigate('workshop')">前往备包工坊 →</button>
          </div>
          <div class="guide-card">
            <div class="guide-step-no mono">STEP 04</div>
            <h3>热修、验真与回滚</h3>
            <p>单次导入二合一总包自动升库重算，按波次预演冲击半径、执行灰度热切，再完成 4 项独立探针手动验真与快照归档。</p>
            <button type="button" class="btn btn-xs btn-primary" onclick="OpsShield.navigate('patcher')">前往热修工作台 →</button>
          </div>
        </div>
      </section>

      <!-- Section 2: Air-Gap Dual Plans -->
      <section class="guide-section" id="guide-plans" data-stagger="2">
        <div class="guide-sec-head">
          <h2>② 跨网隔离双方案对照</h2>
          <span class="text-xs text-muted">所有离线包均携带 SHA256 校验，导入时自动验签并拒绝篡改或残缺包</span>
        </div>
        <div class="guide-dual-grid">
          <div class="guide-card">
            <div class="guide-card-tag mono">方案一 · 离线漏洞库增量更新</div>
            <h3>仅摆渡漏洞库 → 免连机秒级重算</h3>
            <p>适合内网已有软件底账、只想快速核查新增 0day / CISA KEV 的场景。导出 <span class="mono">opsshield_vulndb_*.json</span>，在内网「漏洞与清单」导入即可毫秒级重算存量主机。</p>
            <div class="guide-kv"><span>产出文件</span><span class="mono">opsshield_vulndb_*.json</span></div>
            <div class="guide-kv"><span>导入入口</span><span>顶部漏洞库徽标 / 发现中心</span></div>
          </div>
          <div class="guide-card guide-card-accent">
            <div class="guide-card-tag mono">方案二 · 一趟流二合一总包（推荐）</div>
            <h3>脱敏 SBOM → 漏洞库 + 补丁包一次摆渡</h3>
            <p>内网导出不含密码与完整 IP 的 SBOM 快照；外网完成碰撞并封装 <span class="mono">all_in_one</span> 总包（.zip）。拷回内网单次导入，自动完成「① 升库 → ② 重算 → ③ 补丁配对」。</p>
            <div class="guide-kv"><span>产出文件</span><span class="mono">opsshield_allinone_*.zip</span></div>
            <div class="guide-kv"><span>导入入口</span><span>热修页拖拽区 / 漏洞与清单</span></div>
          </div>
        </div>
      </section>

      <!-- Section 3: SSH & VM Troubleshooting -->
      <section class="guide-section" id="guide-ssh" data-stagger="3">
        <div class="guide-sec-head">
          <h2>③ 真实主机接入与 SSH 连不上排障手册</h2>
          <span class="text-xs text-muted">支持密码认证（含 PAM keyboard-interactive 自动回退）与 RSA / Ed25519 / ECDSA 私钥认证</span>
        </div>

        <div class="guide-alert">
          <strong>最常见故障：提示「TCP 端口已连通但未收到 SSH 握手（No existing session）」或「10.0.2.15 超时」？</strong>
          <span>① <strong>10.0.2.15</strong> 是 QEMU/VirtualBox NAT 内部地址，宿主机无法直连——请填写端口转发地址（例如 <span class="mono">127.0.0.1</span>，端口 <span class="mono">22223</span>）；② 若已用端口转发仍超时无握手，90% 是麒麟桌面「<strong>安全中心 → 网络保护/防火墙</strong>」拦截了 22 端口，或 <code>sshd</code> 未启动。</span>
        </div>

        <div class="guide-troubleshoot-grid">
          <div class="guide-card">
            <h3>1. 银河麒麟桌面 V10 (DEB) 开启 SSH 并放行防火墙</h3>
            <p>桌面版默认可能未安装 <code>openssh-server</code>，或安全中心防火墙默认拦截入站 22 端口：</p>
            <div class="code-block">sudo apt update && sudo apt install -y openssh-server
sudo systemctl enable --now ssh
sudo ss -tlnp | grep :22
sudo ufw allow 22/tcp 2>/dev/null || true
ip -4 a</div>
            <p class="text-xs text-muted" style="margin-top:8px;">若仍无响应，打开麒麟桌面 <strong>「安全中心 → 网络保护 → 防火墙」</strong> 将 22 端口加入允许列表，或临时切换为关闭状态再点 OpsShield 连接探测。</p>
          </div>

          <div class="guide-card">
            <h3>2. 银河麒麟服务器 V10 / CentOS / Rocky (RPM)</h3>
            <p>检查 <code>sshd</code> 服务、<code>firewalld</code> 与 <code>KYSEC</code> 访问控制状态：</p>
            <div class="code-block">sudo systemctl enable --now sshd
sudo firewall-cmd --permanent --add-service=ssh && sudo firewall-cmd --reload
sudo getstatus 2>/dev/null || true
sudo ss -tlnp | grep :22</div>
            <p class="text-xs text-muted" style="margin-top:8px;">如使用 root 密码登录且提示「认证失败」，请检查 <code>/etc/ssh/sshd_config</code> 中 <code>PasswordAuthentication yes</code> 与 <code>PermitRootLogin yes</code>。</p>
          </div>

          <div class="guide-card">
            <h3>3. QEMU / VirtualBox NAT 端口转发检查</h3>
            <p>若在 QEMU 启动参数中使用了 <code>hostfwd=tcp:127.0.0.1:22223-:22</code>，请确保 OpsShield 填写：</p>
            <div class="guide-kv"><span>IP / 主机地址</span><span class="mono">127.0.0.1</span></div>
            <div class="guide-kv"><span>SSH 端口</span><span class="mono">22223</span></div>
            <div class="guide-kv"><span>认证方式</span><span class="mono">password / key</span></div>
            <div class="code-block">Test-NetConnection 127.0.0.1 -Port 22223
ssh kylin@127.0.0.1 -p 22223</div>
          </div>

          <div class="guide-card">
            <h3>4. 常见报错对照表</h3>
            <div class="guide-kv"><span>10.0.2.x 超时</span><span>NAT 内部 IP，改用端口转发或桥接</span></div>
            <div class="guide-kv"><span>拒绝连接 (Refused)</span><span>sshd 未安装或未监听目标端口</span></div>
            <div class="guide-kv"><span>无 SSH 握手</span><span>防火墙/安全中心拦截 22 或转发失配</span></div>
            <div class="guide-kv"><span>认证失败 (Auth)</span><span>账号密码错误或 sshd 禁用了密码登录</span></div>
            <div class="guide-kv"><span>Windows WinRM</span><span>默认探测 5985/5986 TCP 端口连通性</span></div>
          </div>
        </div>
      </section>

      <!-- Section 4: L1-L4 Patching & Safety Guardrails -->
      <section class="guide-section" id="guide-levels" data-stagger="4">
        <div class="guide-sec-head">
          <h2>④ L1–L4 平滑热修分级与安全红线</h2>
          <span class="text-xs text-muted">所有脚本均经代码级零重启硬锁校验，杜绝误操作导致业务主机自动重启</span>
        </div>
        <div class="guide-step-grid">
          <div class="guide-card">
            <div class="guide-step-no mono" style="color:var(--emerald);">L1 · 真热修复</div>
            <h3>零中断热切 / 内存重载</h3>
            <p>Nginx USR2 平滑热切、OpenSSH 保活防失联看门狗、释放旧 <code>libssl.so</code> 映射，业务连接 0 断开。</p>
          </div>
          <div class="guide-card">
            <div class="guide-step-no mono" style="color:var(--brand-hover);">L2 · 集群滚动</div>
            <h3>摘流 → 升级 → 探针 → 挂回</h3>
            <p>面向主从/负载均衡节点，单节点摘流热修并校验健康探针后挂回，对外服务连续可用。</p>
          </div>
          <div class="guide-card">
            <div class="guide-step-no mono" style="color:var(--copilot-ink);">L3 · 软链蓝绿</div>
            <h3>原子切换 · 异常秒级回退</h3>
            <p>独立目录部署、校验配置后原子切换，先试点 1 台金丝雀并通过 4 项探针后再放量。</p>
          </div>
          <div class="guide-card">
            <div class="guide-step-no mono" style="color:var(--amber);">L4 · 静默预装</div>
            <h3>硬锁禁止自动重启</h3>
            <p>内核 / glibc / Windows KB 仅执行静默预装，待人工维护窗口重启后在验证弹窗确认转正。</p>
          </div>
        </div>
      </section>

      <!-- Section 5: AI Copilot & Shortcuts -->
      <section class="guide-section" id="guide-copilot" data-stagger="5">
        <div class="guide-sec-head">
          <h2>⑤ V2.0 智能 AI 副驾与快捷键速查</h2>
          <span class="text-xs text-muted">默认零模型纯内网规则图谱可用；亦可接入 Ollama / vLLM / OpenAI 兼容接口</span>
        </div>
        <div class="guide-dual-grid">
          <div class="guide-card">
            <h3>点击体验 ⌘K AI 副驾示例问法</h3>
            <div class="copilot-prompts" style="margin-top:8px;">
              <button type="button" class="copilot-prompt-row" data-guide-ask="哪些麒麟 ARM64 主机存在在野利用高危漏洞且可零中断修复？">
                <span>哪些麒麟 ARM64 主机存在在野利用高危漏洞且可零中断修复？</span>
                <span class="copilot-enter">↵</span>
              </button>
              <button type="button" class="copilot-prompt-row" data-guide-ask="解释当前资产的 Backport 安全免升核验结果">
                <span>解释当前资产的 Backport 安全免升核验结果</span>
                <span class="copilot-enter">↵</span>
              </button>
              <button type="button" class="copilot-prompt-row" data-guide-ask="生成面向管理层的本周零中断修复中文摘要">
                <span>生成面向管理层的本周零中断修复中文摘要</span>
                <span class="copilot-enter">↵</span>
              </button>
            </div>
          </div>
          <div class="guide-card">
            <h3>全局快捷键与效率技巧</h3>
            <div class="guide-shortcut-grid">
              <div class="guide-kv"><span>呼出 AI 副驾与指令岛</span><kbd class="v2-cmd-kbd mono">⌘ / Ctrl + K</kbd></div>
              <div class="guide-kv"><span>关闭弹窗 / 抽屉 / 指令岛</span><kbd class="v2-cmd-kbd mono">ESC</kbd></div>
              <div class="guide-kv"><span>命令列表上下选择</span><kbd class="v2-cmd-kbd mono">↑ / ↓</kbd></div>
              <div class="guide-kv"><span>执行选中指令或发起提问</span><kbd class="v2-cmd-kbd mono">Enter ↵</kbd></div>
              <div class="guide-kv"><span>内网大模型配置入口</span><span>指令岛左下角「内网 LLM 设置」</span></div>
            </div>
          </div>
        </div>
      </section>
    `;

    el.querySelectorAll("[data-guide-jump]").forEach((btn) => {
      btn.onclick = () => {
        const id = btn.dataset.guideJump;
        el.querySelectorAll("[data-guide-jump]").forEach((b) => b.classList.toggle("active", b === btn));
        const sec = document.getElementById(id);
        if (sec) sec.scrollIntoView({ behavior: "smooth", block: "start" });
      };
    });

    el.querySelectorAll("[data-guide-ask]").forEach((btn) => {
      btn.onclick = () => {
        ns.openCmdPalette();
        ns.askCopilot(btn.dataset.guideAsk);
      };
    });

    if (targetSec) {
      const secId = targetSec.startsWith("guide-") ? targetSec : `guide-${targetSec}`;
      const matchBtn = el.querySelector(`[data-guide-jump="${secId}"]`);
      if (matchBtn) {
        el.querySelectorAll("[data-guide-jump]").forEach((b) => b.classList.toggle("active", b === matchBtn));
      }
      setTimeout(() => {
        const sec = document.getElementById(secId);
        if (sec) sec.scrollIntoView({ behavior: "smooth", block: "start" });
      }, 120);
    }
  };
})(window.OpsShield);
