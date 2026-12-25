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

    el.innerHTML = `
      <div class="view-header">
        <div>
          <h1 class="view-title">安全态势总览</h1>
          <p class="view-desc">实时掌握多架构资产风险分布、Backport 免误报判定与 L1–L4 分级平滑热修复闭环进度。</p>
        </div>
        <div class="view-actions">
          <button class="btn" id="dashExportManifest">导出脱敏需求清单 JSON</button>
          <button class="btn btn-primary" id="dashGoWorkshop">进入联网智能备包</button>
        </div>
      </div>

      <!-- Interactive 4-Step Air-Gap Hot-Patching Closed Loop -->
      <section class="stepper-ribbon" aria-label="4步离线热修复闭环">
        <div class="step-card" onclick="OpsShield.navigate('scanner')">
          <div class="step-num">1</div>
          <div class="step-info">
            <div class="step-title">多架构资产漏洞扫描</div>
            <div class="step-sub">无 Agent 只读采集 · Backport 防误报</div>
            <div class="step-count">${wf.step1_hosts_scanned} 台主机 · ${wf.step1_open_findings} 项待修</div>
          </div>
        </div>
        <div class="step-card" onclick="OpsShield.exportManifestFlow()">
          <div class="step-num">2</div>
          <div class="step-info">
            <div class="step-title">导出脱敏需求清单</div>
            <div class="step-sub">按 OS + 架构自动去重 · 0 敏感凭证</div>
            <div class="step-count">${wf.step2_manifest_groups} 组去重升级需求</div>
          </div>
        </div>
        <div class="step-card" onclick="OpsShield.navigate('workshop')">
          <div class="step-num">3</div>
          <div class="step-info">
            <div class="step-title">联网智能批量备包</div>
            <div class="step-sub">同 LTS 稳定版 + 官方源 + SHA256 验签</div>
            <div class="step-count">${wf.step3_bundles_ready} 个就绪离线升级包</div>
          </div>
        </div>
        <div class="step-card" onclick="OpsShield.navigate('patcher')">
          <div class="step-num">4</div>
          <div class="step-info">
            <div class="step-title">导入离线包分级热修复</div>
            <div class="step-sub">Dry-Run 干跑 · L1-L4 热切与一键回滚</div>
            <div class="step-count">${wf.step4_patched_or_staged} 项已处置 · ${wf.step4_snapshots} 份快照</div>
          </div>
        </div>
      </section>

      <!-- Core KPI Cards -->
      <section class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-top"><span>纳管主机总数</span><span class="pill pill-blue">多架构</span></div>
          <div class="kpi-val">${k.total_hosts}</div>
          <div class="kpi-foot">
            <span>ARM64 (aarch64): <strong>${k.arm64_hosts}</strong> 台</span>
            <span>·</span>
            <span>x86_64: <strong>${k.x86_64_hosts}</strong> 台</span>
          </div>
        </div>
        <div class="kpi-card">
          <div class="kpi-top"><span>待修复 CVE 总数</span>${k.stale_memory_so > 0 ? `<span class="pill pill-warning">含 ${k.stale_memory_so} 项内存旧库</span>` : ""}</div>
          <div class="kpi-val">${k.open_vulns}</div>
          <div class="kpi-foot">
            <span class="pill pill-critical">严重 ${k.critical}</span>
            <span class="pill pill-high">高危 ${k.high}</span>
            <span class="pill pill-safe">Backport 免升 ${k.backport_safe}</span>
          </div>
        </div>
        <div class="kpi-card">
          <div class="kpi-top"><span>零中断/平滑可修率</span><span class="pill pill-L1">L1 + L2</span></div>
          <div class="kpi-val">${k.smooth_repair_rate}%</div>
          <div class="kpi-foot">
            <span>L1/L2 零中断项 ${k.l1_l2_count} / ${k.actionable_total}</span>
            <span>·</span>
            <span>L4 待重启 ${k.pending_reboot_count}</span>
          </div>
        </div>
        <div class="kpi-card">
          <div class="kpi-top"><span>离线制品与回滚保障</span><span class="pill pill-neutral">SHA256</span></div>
          <div class="kpi-val">${k.bundles_ready} <span class="text-muted text-sm">/ ${k.snapshots_total}</span></div>
          <div class="kpi-foot">
            <span>就绪离线包 <strong>${k.bundles_ready}</strong> 份</span>
            <span>·</span>
            <span>留存快照 <strong>${k.snapshots_total}</strong> 份</span>
          </div>
        </div>
      </section>

      <!-- OS Distribution Matrix -->
      <section class="os-matrix">
        ${data.os_matrix
          .map(
            (os) => `
          <div class="os-tile">
            <div class="os-tile-head">
              <span class="os-tile-name">${esc(os.label)}</span>
              <span class="pill pill-neutral">${esc(os.pkg)}</span>
            </div>
            <div class="os-tile-metrics">
              <span>主机 <strong style="color:var(--text-primary)">${os.hosts}</strong> 台</span>
              <span>待修 <strong style="color:${os.open_vulns > 0 ? "var(--crimson)" : "var(--emerald)"}">${os.open_vulns}</strong> 项</span>
            </div>
            <div style="display:flex;gap:4px;flex-wrap:wrap;">
              ${os.archs.length ? os.archs.map((a) => ns.archTag(a)).join("") : `<span class="text-xs text-muted">暂无资产</span>`}
            </div>
          </div>`
          )
          .join("")}
      </section>

      <!-- Bottom Split: Top Priority Vulns + Recent Audit Feed -->
      <section class="grid-2-1">
        <div class="panel">
          <div class="panel-header">
            <h2 class="panel-title">高优待处置漏洞 TOP 列表</h2>
            <button class="btn btn-xs" onclick="OpsShield.navigate('scanner')">查看全部扫描结果</button>
          </div>
          <div class="table-wrap">
            ${
              data.top_findings.length
                ? `<table class="data-table">
                    <thead>
                      <tr>
                        <th>主机 / 架构</th>
                        <th>CVE / CVSS</th>
                        <th>组件与版本演进</th>
                        <th>修复分级</th>
                        <th>快捷处置</th>
                      </tr>
                    </thead>
                    <tbody>
                      ${data.top_findings
                        .map(
                          (f) => `
                        <tr>
                          <td>
                            <div class="fw-600">${esc(f.host_name)}</div>
                            <div style="margin-top:2px;">${ns.archTag(f.arch)} <span class="text-xs text-muted">${esc(f.pkg_manager.toUpperCase())}</span></div>
                          </td>
                          <td>
                            <div class="mono fw-600">${esc(f.cve_id)}</div>
                            <div style="margin-top:2px;">${ns.severityBadge(f.severity)} <span class="mono text-xs text-muted">${Number(f.cvss).toFixed(1)}</span></div>
                          </td>
                          <td>
                            <div class="fw-600">${esc(f.component)}</div>
                            <div class="mono text-xs text-muted">${esc(f.current_version)} → ${esc(f.target_version)}</div>
                          </td>
                          <td>${ns.levelBadge(f.patch_level)}</td>
                          <td>
                            <div style="display:flex;gap:6px;">
                              ${
                                f.finding_type === "stale_memory_so"
                                  ? `<button class="btn btn-xs btn-emerald" onclick="OpsShield.jumpToPatch([${f.id}])">优雅重载</button>`
                                  : `<button class="btn btn-xs" onclick="OpsShield.navigate('workshop')">去备包</button>
                                     <button class="btn btn-xs btn-primary" onclick="OpsShield.jumpToPatch([${f.id}])">编排热修</button>`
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
            <h2 class="panel-title">最近修复与审计动态</h2>
            <button class="btn btn-xs" onclick="OpsShield.navigate('rollback')">完整审计</button>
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
                    <div class="text-xs text-secondary">${esc(a.target)}</div>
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
      <div class="view-header">
        <div>
          <h1 class="view-title">多架构主机资产中心</h1>
          <p class="view-desc">统一纳管银河麒麟 V10（服务器 RPM / 桌面 DEB）、Ubuntu、CentOS/Rocky 及 Windows Server，支持 SSH/WinRM/本机只读自检与演练节点。</p>
        </div>
        <div class="view-actions">
          <button class="btn" id="btnAddLocalHost">添加本机只读自检节点</button>
          <button class="btn btn-primary" id="btnOpenAddHost">新增纳管主机</button>
        </div>
      </div>

      <div class="toolbar">
        <div class="filter-pills">
          <button class="filter-pill ${assetArchFilter === "all" ? "active" : ""}" data-arch="all">全部架构 (${hosts.length})</button>
          <button class="filter-pill ${assetArchFilter === "aarch64" ? "active" : ""}" data-arch="aarch64">ARM64 / aarch64 (${hosts.filter((h) => h.arch === "aarch64").length})</button>
          <button class="filter-pill ${assetArchFilter === "x86_64" ? "active" : ""}" data-arch="x86_64">x86_64 (${hosts.filter((h) => h.arch === "x86_64").length})</button>
        </div>
        <span class="text-xs text-muted">点击任意主机行展开右侧指纹、已装组件与快照抽屉（密码/私钥全脱敏显示）</span>
      </div>

      <div class="panel">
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
                    <div class="fw-600">${esc(h.name)}</div>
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
   * VIEW 3: Vulnerability Scanner & Sanitized Manifest
   * ========================================================================= */
  let scanFilter = "all";

  ns.renderScanner = async function () {
    const el = document.getElementById("viewContainer");
    const [{ findings }, { hosts }, catalog] = await Promise.all([
      ns.api("/api/findings"),
      ns.api("/api/hosts"),
      ns.api("/api/catalog"),
    ]);

    const openCnt = findings.filter((f) => f.status === "open").length;
    const bpCnt = findings.filter((f) => f.finding_type === "backport_fixed").length;
    const staleCnt = findings.filter((f) => f.finding_type === "stale_memory_so").length;
    const l4Cnt = findings.filter((f) => f.patch_level === "L4").length;

    const shown = findings.filter((f) => {
      if (scanFilter === "open") return f.status === "open";
      if (scanFilter === "backport") return f.finding_type === "backport_fixed";
      if (scanFilter === "stale") return f.finding_type === "stale_memory_so";
      if (scanFilter === "L4") return f.patch_level === "L4";
      return true;
    });

    el.innerHTML = `
      <div class="view-header">
        <div>
          <h1 class="view-title">精准漏洞扫描与离线需求清单</h1>
          <p class="view-desc">100% 只读采集 · 自动识别发行版 Backport 安全回移植（防误报）及 /proc/&lt;pid&gt;/maps 内存旧动态库未重载假修复。</p>
        </div>
        <div class="view-actions">
          <label class="btn" style="cursor:pointer;">
            导入离线漏洞库 JSON
            <input type="file" id="catalogFileInput" accept=".json" class="hidden" />
          </label>
          <button class="btn" id="btnPreviewManifest">预览/导出脱敏需求清单</button>
          <button class="btn btn-primary" id="btnRunSelectedScan">执行所选主机扫描</button>
        </div>
      </div>

      <!-- Target Host Selection Strip -->
      <div class="panel" style="margin-bottom:16px;">
        <div class="panel-body" style="padding:12px 16px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;">
          <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;">
            <span class="text-xs fw-600 text-muted">扫描范围：</span>
            ${hosts
              .map(
                (h) => `
              <label style="display:inline-flex;align-items:center;gap:5px;font-size:12.5px;cursor:pointer;">
                <input type="checkbox" class="scan-host-cb" value="${h.id}" checked />
                <span>${esc(h.name)}</span>
                ${ns.archTag(h.arch)}
              </label>`
              )
              .join("")}
          </div>
          <span class="text-xs text-muted">当前漏洞基线：<span class="mono">${esc(catalog.catalog_version)}</span> (${catalog.advisories.length} 条规则)</span>
        </div>
      </div>

      <div class="toolbar">
        <div class="filter-pills">
          <button class="filter-pill ${scanFilter === "all" ? "active" : ""}" data-sf="all">全部评估项 (${findings.length})</button>
          <button class="filter-pill ${scanFilter === "open" ? "active" : ""}" data-sf="open">待修复漏洞 (${openCnt})</button>
          <button class="filter-pill ${scanFilter === "backport" ? "active" : ""}" data-sf="backport">Backport 已修免升 (${bpCnt})</button>
          <button class="filter-pill ${scanFilter === "stale" ? "active" : ""}" data-sf="stale">内存旧 .so 告警 (${staleCnt})</button>
          <button class="filter-pill ${scanFilter === "L4" ? "active" : ""}" data-sf="L4">L4 需重启项 (${l4Cnt})</button>
        </div>
        <button class="btn btn-sm btn-primary" onclick="OpsShield.navigate('patcher')">将待修项送入热修复流水线</button>
      </div>

      <div class="panel">
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>主机 / 架构</th>
                <th>CVE / CVSS</th>
                <th>影响组件与版本演进</th>
                <th>智能判定标签</th>
                <th>业务影响分级</th>
                <th>当前状态</th>
              </tr>
            </thead>
            <tbody>
              ${
                shown.length
                  ? shown
                      .map(
                        (f) => `
                    <tr>
                      <td>
                        <div class="fw-600">${esc(f.host_name)}</div>
                        <div style="margin-top:2px;">${ns.archTag(f.arch)} <span class="text-xs text-muted">${esc(f.os_family)}</span></div>
                      </td>
                      <td>
                        <div class="mono fw-600">${esc(f.cve_id)}</div>
                        <div style="margin-top:2px;">${ns.severityBadge(f.severity)} <span class="mono text-xs text-muted">CVSS ${Number(f.cvss).toFixed(1)}</span></div>
                      </td>
                      <td>
                        <div class="fw-600">${esc(f.component)}</div>
                        <div class="mono text-xs text-muted">${esc(f.current_version)} → ${esc(f.target_version)}</div>
                        <div class="text-xs text-secondary" style="max-width:410px;margin-top:3px;">${esc(f.reason)}</div>
                      </td>
                      <td>
                        ${
                          f.finding_type === "backport_fixed"
                            ? `<span class="pill pill-safe">发行版回移植防误报</span>`
                            : f.finding_type === "stale_memory_so"
                            ? `<span class="pill pill-warning">内存旧 .so 未重载</span>`
                            : `<span class="pill pill-neutral">版本基线检出</span>`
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

    document.getElementById("btnRunSelectedScan").onclick = async () => {
      const ids = Array.from(el.querySelectorAll(".scan-host-cb:checked")).map((c) => Number(c.value));
      if (!ids.length) return ns.toast("请至少勾选一台目标主机", "warning");
      try {
        const res = await ns.api("/api/scan", { method: "POST", body: { host_ids: ids } });
        ns.toast(`只读扫描完成：待修 ${res.open_vulns} 项 · Backport 免升 ${res.backport_safe} 项 · 内存旧库 ${res.stale_memory_so} 项`, "success");
        ns.renderScanner();
      } catch (e) {
        ns.toast(e.message, "error");
      }
    };

    document.getElementById("btnPreviewManifest").onclick = () => ns.exportManifestFlow();

    document.getElementById("catalogFileInput").onchange = async (ev) => {
      const file = ev.target.files[0];
      if (!file) return;
      const fd = new FormData();
      fd.append("file", file);
      try {
        const res = await ns.api("/api/catalog/import", { method: "POST", body: fd });
        ns.toast(`离线漏洞库已更新 (${res.catalog_version}，共 ${res.advisories_count} 条规则)`, "success");
        ns.renderScanner();
      } catch (e) {
        ns.toast(e.message, "error");
      }
    };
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
