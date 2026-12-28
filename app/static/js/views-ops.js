/* Views 4-6: Online Smart Package Workshop, Zero-Downtime Patch Center, Rollback & Audit */
window.OpsShield = window.OpsShield || {};

(function (ns) {
  const esc = ns.escapeHtml;

  /* =========================================================================
   * VIEW 4: Online Smart Package Workshop (Public CVE Sync + 3 Clear Tabs)
   * ========================================================================= */
  ns.workshopResolved = [];
  ns.workshopTab = "plan2"; // 'plan2' | 'plan1' | 'manual'
  ns.latestSyncResult = null;
  ns.latestCollision = null;
  ns.latestAllInOneBuilt = null;

  ns.renderWorkshop = async function () {
    const el = document.getElementById("viewContainer");
    const intel = (await ns.refreshIntelStatus()) || (await ns.api("/api/intel/status"));

    if (!ns.workshopResolved.length && ns.workshopTab !== "plan2") {
      try {
        const res = await ns.api("/api/workshop/resolve", {
          method: "POST",
          body: ns.latestManifest ? { manifest: ns.latestManifest } : { from_current_scan: true },
        });
        ns.workshopResolved = res.resolved_packages || [];
      } catch (_) {}
    }

    const osvStat = (intel.sources_stats && intel.sources_stats.osv) || {};
    const kevStat = (intel.sources_stats && intel.sources_stats.cisa_kev) || {};

    const syncBannerHtml = ns.latestSyncResult
      ? (() => {
          const sr = ns.latestSyncResult;
          const samples = (sr.sample_new_cves || []).slice(0, 6);
          return `
          <div class="alert-strip ${sr.degraded ? "warning" : "success"}" style="margin-top:12px;margin-bottom:0;">
            <div style="flex:1;">
              <strong>公网情报同步完成：${esc(sr.previous_version)} → ${esc(sr.new_version)}</strong>
              （新增 <strong>${sr.added_count}</strong> 条 · 更新 <strong>${sr.updated_count}</strong> 条 · 总计 <strong>${sr.total_rules}</strong> 条 · CISA KEV <strong>${sr.kev_count}</strong> 条）
              ${
                samples.length
                  ? `<div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px;">
                      ${samples
                        .map(
                          (c) => `<span class="pill ${c.kev_exploited ? "pill-kev" : "pill-blue"} mono">${esc(c.cve_id)} · ${esc(c.component)}</span>`
                        )
                        .join("")}
                    </div>`
                  : ""
              }
            </div>
          </div>`;
        })()
      : "";

    const renderPlan2Tab = () => {
      const sbom = ns.latestSbomSnapshot;
      const col = ns.latestCollision;
      const built = ns.latestAllInOneBuilt;
      return `
        <div class="grid-2" style="margin-bottom:16px;">
          <div class="panel">
            <div class="panel-header">
              <h2 class="panel-title">步骤 1：导入内网脱敏 SBOM 软件版本快照</h2>
              ${sbom ? `<span class="pill pill-safe">已载入 ${sbom.summary ? sbom.summary.total_hosts : (sbom.hosts || []).length} 台主机</span>` : `<span class="pill pill-neutral">待导入</span>`}
            </div>
            <div class="panel-body">
              <div class="text-xs text-secondary" style="margin-bottom:12px;">
                上传从内网导出的 <span class="mono">opsshield_sbom_snapshot_*.json</span>（不含密码、私钥与完整内网 IP），或点击下方快捷按钮直接载入本机当前资产底账做同机演练。
              </div>
              <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
                <label class="btn btn-sm" style="cursor:pointer;">
                  上传 SBOM 快照 JSON
                  <input type="file" id="sbomUploadInput" accept=".json" class="hidden" />
                </label>
                <button class="btn btn-sm btn-primary" id="btnLoadLocalSbom">一键载入本机当前资产快照</button>
              </div>
              <label style="display:flex;align-items:center;gap:7px;font-size:12.5px;margin-bottom:12px;cursor:pointer;">
                <input type="checkbox" id="chkSyncBeforeCollide" />
                <span>碰撞前先联网同步最新公网 CVE（OSV.dev + CISA KEV）</span>
              </label>
              <button class="btn btn-emerald" id="btnRunSbomCollision">开始外网本地离线碰撞 & 匹配补丁</button>
            </div>
          </div>

          <div class="panel">
            <div class="panel-header"><h2 class="panel-title">步骤 2：一键构建《二合一离线升级总包》(.zip)</h2></div>
            <div class="panel-body">
              <div class="text-xs text-secondary" style="margin-bottom:10px;">
                把「最新完整离线漏洞库 + 碰撞报告 + 全部多架构适配补丁包与 L1–L4 脚本」打成单个 <span class="mono">all_in_one</span> zip，内网只需上传这一次！
              </div>
              <div class="form-field" style="margin-bottom:10px;">
                <label class="form-label">二合一总包批次名称（可选）</label>
                <input class="input" id="allInOneNameInput" placeholder="留空自动命名为 opsshield_allinone_bundle_YYYYMMDD" />
              </div>
              <div style="display:flex;flex-direction:column;gap:6px;margin-bottom:12px;font-size:12.5px;">
                <label style="display:flex;align-items:center;gap:7px;cursor:pointer;">
                  <input type="checkbox" id="chkAllInOneVerifyOnline" checked />
                  <span>联网校验官方安全源可达性（不可达自动降级为标准离线包）</span>
                </label>
                <label style="display:flex;align-items:center;gap:7px;cursor:pointer;">
                  <input type="checkbox" id="chkAllInOneDeliver" checked />
                  <span>同时直接投递到本机离线制品库（同机联调快捷选项）</span>
                </label>
              </div>
              <button class="btn btn-primary btn-shimmer" id="btnBuildAllInOne">一键构建《二合一离线升级总包》(.zip)</button>
            </div>
          </div>
        </div>

        ${
          built
            ? `<div class="alert-strip success" style="justify-content:space-between;align-items:center;flex-wrap:wrap;">
                <div>
                  <strong>方案二《二合一离线总包》构建完成：${esc(built.filename)}</strong><br/>
                  内含漏洞库 <span class="mono fw-600">${esc(built.catalog_version)}</span>（${built.catalog_total_rules} 条规则 · KEV ${built.catalog_kev_count}）+ <strong>${built.total_items}</strong> 个多架构适配补丁包 · SHA256: <span class="mono">${esc(built.sha256.slice(0, 24))}...</span>
                </div>
                <div style="display:flex;gap:8px;flex-wrap:wrap;">
                  <a class="btn btn-sm" href="${esc(built.download_url)}">下载二合一 .zip 总包</a>
                  <button class="btn btn-sm btn-primary" onclick="OpsShield.openPatcherUpload()">前往内网端上传/热修复</button>
                </div>
              </div>`
            : ""
        }

        ${
          col
            ? `<div class="panel" style="margin-bottom:16px;">
                <div class="panel-header">
                  <h2 class="panel-title">外网 SBOM 碰撞结果（基于库 ${esc(col.catalog_version)}）</h2>
                  <div style="display:flex;gap:6px;flex-wrap:wrap;">
                    <span class="pill pill-critical">待修漏洞 ${col.summary.total_open_vulns}</span>
                    ${col.summary.kev_hit_count > 0 ? `<span class="pill pill-kev">在野利用 KEV ${col.summary.kev_hit_count}</span>` : ""}
                    <span class="pill pill-safe">Backport 免升 ${col.summary.backport_safe_count}</span>
                    <span class="pill pill-warning">内存旧库 ${col.summary.stale_memory_count}</span>
                    <span class="pill pill-blue">去重待备补丁 ${col.summary.deduplicated_packages_count} 组</span>
                  </div>
                </div>
                <div class="table-wrap">
                  <table class="data-table">
                    <thead><tr><th>内网主机 / 架构</th><th>系统</th><th>组件数</th><th>命中待修漏洞</th><th>KEV / 免升 / 内存旧库</th></tr></thead>
                    <tbody>
                      ${(col.host_reports || [])
                        .map(
                          (hr) => `<tr>
                            <td><div class="fw-600">${esc(hr.hostname)}</div><div class="mono text-xs text-muted">${esc(hr.host_uid)} · ${esc(hr.masked_ip)}</div></td>
                            <td><div>${esc(hr.os_name)}</div>${ns.archTag(hr.arch)}</td>
                            <td class="mono">${hr.components_count}</td>
                            <td>
                              <div style="display:flex;gap:5px;flex-wrap:wrap;">
                                ${(hr.open_findings || [])
                                  .slice(0, 5)
                                  .map((of) => `<span class="pill ${of.kev_exploited ? "pill-kev" : "pill-neutral"} mono">${esc(of.cve_id)} (${esc(of.component)})</span>`)
                                  .join("") || `<span class="pill pill-safe">0 漏洞</span>`}
                              </div>
                            </td>
                            <td>
                              ${hr.kev_count > 0 ? `<span class="pill pill-kev">KEV ${hr.kev_count}</span> ` : ""}
                              ${hr.backport_safe_count > 0 ? `<span class="pill pill-safe">免升 ${hr.backport_safe_count}</span> ` : ""}
                              ${hr.stale_memory_count > 0 ? `<span class="pill pill-warning">内存旧库 ${hr.stale_memory_count}</span>` : ""}
                            </td>
                          </tr>`
                        )
                        .join("")}
                    </tbody>
                  </table>
                </div>
              </div>`
            : `<div class="panel"><div class="empty-state">请先在上方「上传 SBOM 快照 JSON」或点击「一键载入本机当前资产快照」，再执行外网离线碰撞与二合一总包构建。</div></div>`
        }
      `;
    };

    const renderResolvedListHtml = () => `
      <div class="panel">
        <div class="panel-header">
          <h2 class="panel-title">智能选包决策透明化清单 (${ns.workshopResolved.length} 组去重包)</h2>
          <span class="text-xs text-muted">同 LTS 稳定版 + 二次 CVE 反查 0 高危 + 严格架构匹配</span>
        </div>
        <div class="panel-body">
          ${
            ns.workshopResolved.length
              ? ns.workshopResolved
                  .map(
                    (p, idx) => `
                <div class="decision-card">
                  <div class="decision-card-head">
                    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                      <strong style="font-size:14.5px;">${esc(p.component)}</strong>
                      <span class="mono pill pill-blue">推荐稳定版: ${esc(p.target_version)}</span>
                      ${ns.archTag(p.arch)}
                      <span class="pill pill-neutral">${esc(p.os_family)} / ${esc(p.pkg_manager.toUpperCase())}</span>
                      ${ns.levelBadge(p.patch_level)}
                      ${ns.kevBadge(p.kev_exploited)}
                      <span class="pill pill-safe">二次反查 0 高危 CVE</span>
                    </div>
                    <button class="btn btn-xs" onclick="OpsShield.removeWorkshopItem(${idx})">移除</button>
                  </div>
                  <div class="text-xs text-secondary">
                    主包文件：<span class="mono fw-600">${esc(p.package_filename)}</span> · 官方渠道：${esc(p.repo_name)}
                  </div>
                  ${
                    p.dependencies && p.dependencies.length
                      ? `<div class="text-xs text-muted" style="margin-top:4px;">自动补齐关联依赖 (${p.dependencies.length})：<span class="mono">${esc(p.dependencies.join(" , "))}</span></div>`
                      : ""
                  }
                  <ul class="decision-reasons">
                    ${(p.decision_reasons || []).map((r) => `<li>${esc(r)}</li>`).join("")}
                  </ul>
                </div>`
                  )
                  .join("")
              : `<div class="empty-state">备包清单为空，请先导入需求清单或手动添加目标组件。</div>`
          }
        </div>
      </div>
    `;

    const renderBuildStdPanel = () => `
      <div class="panel">
        <div class="panel-header"><h2 class="panel-title">构建标准补丁离线升级包 (.zip)</h2></div>
        <div class="panel-body">
          <div class="form-field" style="margin-bottom:10px;">
            <label class="form-label">离线包批次名称</label>
            <input class="input" id="bundleNameInput" placeholder="例如：202612_全架构季度安全热修包" />
          </div>
          <div style="display:flex;flex-direction:column;gap:7px;margin-bottom:14px;font-size:12.5px;">
            <label style="display:flex;align-items:center;gap:7px;cursor:pointer;">
              <input type="checkbox" id="chkVerifyOnline" checked />
              <span>联网实时探测官方安全源可达性（不可达自动降级生成标准结构离线包）</span>
            </label>
            <label style="display:flex;align-items:center;gap:7px;cursor:pointer;">
              <input type="checkbox" id="chkDeliverOffline" checked />
              <span>构建完成后直接投递到本机离线制品库</span>
            </label>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button class="btn btn-primary" id="btnBuildBundle">联网校验官方源 & 构建 .zip 离线包 (${ns.workshopResolved.length})</button>
            <button class="btn" id="btnClearWorkshop">清空清单</button>
          </div>
        </div>
      </div>
    `;

    const renderPlan1Tab = () => `
      <div class="grid-2" style="margin-bottom:18px;">
        <div class="panel">
          <div class="panel-header"><h2 class="panel-title">导入内网脱敏需求清单 JSON</h2></div>
          <div class="panel-body">
            <div class="text-xs text-secondary" style="margin-bottom:12px;">
              配合方案一使用：内网导入离线漏洞库完成免连机重算后，导出 <span class="mono">need_packages_*.json</span> 在此导入批量备包。
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              <button class="btn btn-primary" id="btnLoadCurrentScan">一键载入当前内网扫描待修清单</button>
              <label class="btn" style="cursor:pointer;">
                导入需求清单 JSON
                <input type="file" id="manifestUploadInput" accept=".json" class="hidden" />
              </label>
            </div>
          </div>
        </div>
        ${renderBuildStdPanel()}
      </div>
      <div id="workshopBuildResult"></div>
      ${renderResolvedListHtml()}
    `;

    const renderManualTab = () => `
      <div class="grid-2" style="margin-bottom:18px;">
        <div class="panel">
          <div class="panel-header"><h2 class="panel-title">手动按系统 + 架构 + 组件检索最佳无漏洞稳定版</h2></div>
          <div class="panel-body">
            <div class="form-grid">
              <div class="form-field">
                <label class="form-label">目标操作系统</label>
                <select class="select" id="manOs">
                  <option value="kylin-server">银河麒麟服务器 V10 (RPM)</option>
                  <option value="kylin-desktop">银河麒麟桌面 V10 (DEB)</option>
                  <option value="ubuntu">Ubuntu 22.04 LTS (DEB)</option>
                  <option value="centos">CentOS 7 / Rocky (RPM)</option>
                  <option value="windows">Windows Server (MSU/Win)</option>
                </select>
              </div>
              <div class="form-field">
                <label class="form-label">CPU 架构</label>
                <select class="select" id="manArch">
                  <option value="aarch64">aarch64 (ARM64)</option>
                  <option value="x86_64">x86_64</option>
                </select>
              </div>
              <div class="form-field">
                <label class="form-label">软件组件</label>
                <select class="select" id="manComp">
                  <option value="nginx">nginx</option>
                  <option value="openssh">openssh</option>
                  <option value="openssl">openssl</option>
                  <option value="redis">redis</option>
                  <option value="docker">docker</option>
                  <option value="postgresql">postgresql</option>
                  <option value="tomcat">tomcat</option>
                  <option value="mysql">mysql</option>
                  <option value="jdk">jdk</option>
                  <option value="glibc">glibc (L4)</option>
                  <option value="windows-kb">windows-kb (KB5039217 · L4)</option>
                </select>
              </div>
              <div class="form-field" style="justify-content:flex-end;">
                <button class="btn btn-primary" id="btnManualResolve" style="margin-top:20px;">智能选型并加入备包清单</button>
              </div>
            </div>
          </div>
        </div>
        ${renderBuildStdPanel()}
      </div>
      <div id="workshopBuildResult"></div>
      ${renderResolvedListHtml()}
    `;

    el.innerHTML = `
      ${ns.renderDiscoverSubnav ? ns.renderDiscoverSubnav("workshop") : ""}
      <div class="view-header" data-stagger="0">
        <div class="view-header-copy">
          <h1 class="view-title">联网备包与漏洞情报工坊</h1>
          <p class="view-desc">同步 OSV.dev 与 CISA KEV 权威漏洞源；导出离线漏洞库，或基于脱敏 SBOM 一趟流构建二合一总包。</p>
        </div>
        <div class="view-actions">
          <a class="btn" href="/api/intel/vulndb/export">下载离线漏洞库（方案一）</a>
          <button class="btn btn-primary btn-shimmer" id="btnLiveIntelSync">同步最新公网 CVE</button>
        </div>
      </div>

      <!-- Public CVE Intelligence Sync Console (Unified Metric Strip) -->
      <section class="intel-console has-border-beam beam-cyan" data-stagger="1">
        <div class="intel-console-top">
          <div class="intel-console-title">
            <span class="dot-live"></span>
            <h2 class="panel-title">公网权威漏洞情报库</h2>
            <span class="pill pill-blue">OSV.dev</span>
            <span class="pill pill-kev">CISA KEV</span>
          </div>
          <span class="text-xs text-muted">覆盖 Nginx / Redis / OpenSSH / OpenSSL / PostgreSQL / MySQL / Tomcat / Docker / Python / glibc / Kernel</span>
        </div>

        <div class="intel-metrics">
          <div class="intel-metric-box">
            <div class="intel-metric-label">运行时版本</div>
            <div class="intel-metric-val mono">${esc(intel.catalog_version)}</div>
          </div>
          <div class="intel-metric-box">
            <div class="intel-metric-label">有效规则</div>
            <div class="intel-metric-val">${intel.total_rules} <span class="text-xs text-muted fw-400">OSV ${osvStat.fetched_details || 0}</span></div>
          </div>
          <div class="intel-metric-box">
            <div class="intel-metric-label">CISA KEV 在野利用</div>
            <div class="intel-metric-val" style="color:var(--crimson);">${intel.kev_count} <span class="text-xs text-muted fw-400">源库 ${kevStat.feed_total || 0}</span></div>
          </div>
          <div class="intel-metric-box">
            <div class="intel-metric-label">最近同步</div>
            <div class="intel-metric-val mono">${esc((intel.updated_at || "").slice(0, 16))}</div>
          </div>
        </div>
        ${syncBannerHtml}
      </section>

      <!-- Three Concise Single-Line Segmented Tabs -->
      <div class="workshop-tabs" data-stagger="2" role="tablist">
        <button class="workshop-tab ${ns.workshopTab === "plan2" ? "active" : ""}" data-wtab="plan2" role="tab" aria-selected="${ns.workshopTab === "plan2"}">
          <span class="pill pill-safe">推荐</span>
          <span>方案二 · SBOM 一趟流（二合一总包）</span>
        </button>
        <button class="workshop-tab ${ns.workshopTab === "plan1" ? "active" : ""}" data-wtab="plan1" role="tab" aria-selected="${ns.workshopTab === "plan1"}">
          <span>方案一 · 需求清单备包</span>
        </button>
        <button class="workshop-tab ${ns.workshopTab === "manual" ? "active" : ""}" data-wtab="manual" role="tab" aria-selected="${ns.workshopTab === "manual"}">
          <span>手动选型备包</span>
        </button>
      </div>

      <div id="workshopTabBody" data-stagger="3">
        ${ns.workshopTab === "plan2" ? renderPlan2Tab() : ns.workshopTab === "plan1" ? renderPlan1Tab() : renderManualTab()}
      </div>
    `;

    // Tab switcher with gliding indicator
    const wTabs = el.querySelector(".workshop-tabs");
    if (ns.motion && wTabs) {
      ns.motion.attachSlidingIndicator(wTabs, ".workshop-tab", ".workshop-tab.active", { orientation: "horizontal" });
    }
    el.querySelectorAll("[data-wtab]").forEach((btn) => {
      btn.onclick = () => {
        ns.workshopTab = btn.dataset.wtab;
        ns.renderWorkshop();
        if (ns.motion) ns.motion.choreographView(el);
      };
    });

    // Live Public CVE Sync button
    document.getElementById("btnLiveIntelSync").onclick = async () => {
      const btn = document.getElementById("btnLiveIntelSync");
      btn.disabled = true;
      btn.textContent = "正在实时拉取 OSV.dev + CISA KEV...";
      try {
        const res = await ns.api("/api/intel/sync", { method: "POST", body: { max_per_component: 4 } });
        ns.latestSyncResult = res;
        ns.toast(
          `公网最新漏洞同步完成：${res.new_version}（新增 ${res.added_count} / 更新 ${res.updated_count} / KEV ${res.kev_count}）`,
          res.degraded ? "warning" : "success"
        );
        await ns.refreshIntelStatus();
        ns.renderWorkshop();
      } catch (e) {
        ns.toast(e.message, "error");
        btn.disabled = false;
        btn.textContent = "同步最新公网 CVE";
      }
    };

    // Tab 1 (Plan 2) bindings
    if (ns.workshopTab === "plan2") {
      const sbomInp = document.getElementById("sbomUploadInput");
      if (sbomInp) {
        sbomInp.onchange = async (ev) => {
          const file = ev.target.files[0];
          if (!file) return;
          const fd = new FormData();
          fd.append("file", file);
          try {
            const parsed = await ns.api("/api/sbom/parse", { method: "POST", body: fd });
            ns.latestSbomSnapshot = parsed;
            ns.toast(`已导入内网 SBOM 快照 ${file.name}（${parsed.summary.total_hosts} 台主机，0 敏感凭据）`, "success");
            ns.renderWorkshop();
          } catch (e) {
            ns.toast(e.message, "error");
          }
        };
      }

      document.getElementById("btnLoadLocalSbom").onclick = async () => {
        try {
          const snap = await ns.api("/api/sbom/export", { method: "POST", body: {} });
          ns.latestSbomSnapshot = snap;
          const res = await ns.api("/api/workshop/collide-sbom", {
            method: "POST",
            body: { sbom: snap, sync_public_first: false },
          });
          ns.latestCollision = res.collision;
          ns.toast(`已载入当前 ${snap.summary.total_hosts} 台主机快照并完成离线碰撞（检出 ${res.collision.summary.total_open_vulns} 项待修）`, "success");
          ns.renderWorkshop();
        } catch (e) {
          ns.toast(e.message, "error");
        }
      };

      document.getElementById("btnRunSbomCollision").onclick = async () => {
        const btn = document.getElementById("btnRunSbomCollision");
        btn.disabled = true;
        btn.textContent = "正在执行碰撞分析...";
        try {
          const syncFirst = document.getElementById("chkSyncBeforeCollide").checked;
          const body = ns.latestSbomSnapshot
            ? { sbom: ns.latestSbomSnapshot, sync_public_first: syncFirst }
            : { use_current_hosts: true, sync_public_first: syncFirst };
          const res = await ns.api("/api/workshop/collide-sbom", { method: "POST", body });
          if (res.sync_result) ns.latestSyncResult = res.sync_result;
          ns.latestCollision = res.collision;
          ns.toast(`外网碰撞完成：命中 ${res.collision.summary.total_open_vulns} 项漏洞，匹配 ${res.collision.summary.deduplicated_packages_count} 组补丁！`, "success");
          await ns.refreshIntelStatus();
          ns.renderWorkshop();
        } catch (e) {
          ns.toast(e.message, "error");
        } finally {
          btn.disabled = false;
          btn.textContent = "开始外网本地离线碰撞 & 匹配补丁";
        }
      };

      document.getElementById("btnBuildAllInOne").onclick = async () => {
        const btn = document.getElementById("btnBuildAllInOne");
        btn.disabled = true;
        btn.textContent = "正在封装【最新漏洞库 + 适配补丁】二合一总包...";
        try {
          const body = {
            bundle_name: document.getElementById("allInOneNameInput").value,
            sbom: ns.latestSbomSnapshot || null,
            use_current_hosts: !ns.latestSbomSnapshot,
            sync_public_first: document.getElementById("chkSyncBeforeCollide").checked,
            verify_online: document.getElementById("chkAllInOneVerifyOnline").checked,
            deliver_to_offline_repo: document.getElementById("chkAllInOneDeliver").checked,
          };
          const res = await ns.api("/api/workshop/build-allinone", { method: "POST", body });
          ns.latestAllInOneBuilt = res;
          if (res.sync_result) ns.latestSyncResult = res.sync_result;
          ns.toast(`方案二《二合一离线总包》${res.filename} 构建成功！`, "success");
          await ns.refreshBadgesOnly();
          ns.renderWorkshop();
        } catch (e) {
          ns.toast(e.message, "error");
        } finally {
          btn.disabled = false;
          btn.textContent = "一键构建《二合一离线升级总包》(.zip)";
        }
      };
    }

    // Tab 2 & Tab 3 shared standard bundle bindings
    const loadScanBtn = document.getElementById("btnLoadCurrentScan");
    if (loadScanBtn) {
      loadScanBtn.onclick = async () => {
        const res = await ns.api("/api/workshop/resolve", { method: "POST", body: { from_current_scan: true } });
        ns.workshopResolved = res.resolved_packages || [];
        ns.toast(`已从当前扫描结果载入并去重 ${ns.workshopResolved.length} 组最佳升级包`, "success");
        ns.renderWorkshop();
      };
    }

    const mfInp = document.getElementById("manifestUploadInput");
    if (mfInp) {
      mfInp.onchange = async (ev) => {
        const file = ev.target.files[0];
        if (!file) return;
        const fd = new FormData();
        fd.append("file", file);
        try {
          const parsed = await ns.api("/api/manifest/parse", { method: "POST", body: fd });
          const res = await ns.api("/api/workshop/resolve", { method: "POST", body: { manifest: parsed } });
          ns.workshopResolved = res.resolved_packages || [];
          ns.toast(`已导入 ${file.name} 并解析 ${ns.workshopResolved.length} 组升级包`, "success");
          ns.renderWorkshop();
        } catch (e) {
          ns.toast(e.message, "error");
        }
      };
    }

    const manResolveBtn = document.getElementById("btnManualResolve");
    if (manResolveBtn) {
      manResolveBtn.onclick = async () => {
        const item = {
          os_family: document.getElementById("manOs").value,
          arch: document.getElementById("manArch").value,
          component: document.getElementById("manComp").value,
        };
        const res = await ns.api("/api/workshop/resolve", { method: "POST", body: { items: [item] } });
        const added = res.resolved_packages[0];
        if (added) {
          const dup = ns.workshopResolved.find(
            (x) => x.os_family === added.os_family && x.arch === added.arch && x.component === added.component
          );
          if (!dup) ns.workshopResolved.unshift(added);
          ns.toast(`已选型 ${added.component} → ${added.target_version} (${added.arch})`, "success");
          ns.renderWorkshop();
        }
      };
    }

    const clrBtn = document.getElementById("btnClearWorkshop");
    if (clrBtn) {
      clrBtn.onclick = () => {
        ns.workshopResolved = [];
        ns.renderWorkshop();
      };
    }

    const buildStdBtn = document.getElementById("btnBuildBundle");
    if (buildStdBtn) {
      buildStdBtn.onclick = async () => {
        if (!ns.workshopResolved.length) return ns.toast("请先载入或添加待备包组件", "warning");
        buildStdBtn.disabled = true;
        buildStdBtn.textContent = "正在探测官方源并打包 SHA256 离线制品...";
        try {
          const res = await ns.api("/api/workshop/build-bundle", {
            method: "POST",
            body: {
              bundle_name: document.getElementById("bundleNameInput").value,
              items: ns.workshopResolved.map((p) => ({
                os_family: p.os_family,
                os_version: p.os_version || "",
                arch: p.arch,
                pkg_manager: p.pkg_manager,
                component: p.component,
                current_version: p.current_version || "",
                cve_ids: p.cve_ids || [],
              })),
              verify_online: document.getElementById("chkVerifyOnline").checked,
              deliver_to_offline_repo: document.getElementById("chkDeliverOffline").checked,
            },
          });
          ns.toast(`离线升级包 ${res.filename} 构建成功，SHA256 验签已生成！`, "success");
          const box = document.getElementById("workshopBuildResult");
          if (box) {
            box.innerHTML = `
              <div class="alert-strip success" style="justify-content:space-between;align-items:center;flex-wrap:wrap;">
                <div>
                  <strong>标准离线升级包构建完成：${esc(res.filename)}</strong><br/>
                  SHA256: <span class="mono">${esc(res.sha256.slice(0, 32))}...</span> · 含 ${res.total_items} 个主包 · 匹配当前内网 ${res.matched_findings_count} 项漏洞
                </div>
                <div style="display:flex;gap:8px;">
                  ${res.id ? `<a class="btn btn-sm" href="/api/bundles/${res.id}/download">下载 .zip 离线包</a>` : ""}
                  <button class="btn btn-sm btn-primary" onclick="OpsShield.openPatcherUpload()">前往离线热修复流水线</button>
                </div>
              </div>`;
          }
          ns.refreshBadgesOnly();
        } catch (e) {
          ns.toast(e.message, "error");
        } finally {
          buildStdBtn.disabled = false;
          buildStdBtn.textContent = `联网校验官方源 & 构建 .zip 离线包 (${ns.workshopResolved.length})`;
        }
      };
    }
  };

  ns.removeWorkshopItem = function (idx) {
    ns.workshopResolved.splice(idx, 1);
    ns.renderWorkshop();
  };

  /* =========================================================================
   * VIEW 5: Zero-Downtime Patch Orchestration Center
   * ========================================================================= */
  ns.preselectedFindingIds = null;
  ns.patcherShowUploadBox = false;

  ns.openPatcherUpload = function () {
    ns.patcherShowUploadBox = true;
    ns.setWorkMode("intranet");
    ns.navigate("patcher");
  };

  ns.jumpToPatch = function (ids) {
    ns.preselectedFindingIds = ids;
    ns.navigate("patcher");
  };

  ns.selectedWaveId = ns.selectedWaveId || null;
  ns.selectedFindingId = ns.selectedFindingId || null;

  ns.runWaveFlow = async function (waveId, mode = "dry_run") {
    try {
      const res = await ns.api(`/api/intelligence/waves/${encodeURIComponent(waveId)}/execute`, {
        method: "POST",
        body: { mode },
      });
      ns.renderPipelineModal(res);
    } catch (e) {
      ns.toast(e.message, "error");
    }
  };

  ns.renderPatcher = async function () {
    const el = document.getElementById("viewContainer");
    const [{ bundles }, { findings: allFindings }, { jobs }, wavesRes] = await Promise.all([
      ns.api("/api/bundles"),
      ns.api("/api/findings"),
      ns.api("/api/patch/jobs"),
      ns.api("/api/intelligence/waves").catch(() => ({ waves: [] })),
    ]);
    const waves = wavesRes.waves || [];
    const riskById = {};
    waves.forEach((w) => {
      (w.findings || []).forEach((wf) => {
        riskById[wf.id] = { score: wf.risk_score, wave_id: w.id, wave_code: w.code };
      });
    });

    allFindings.forEach((f) => {
      ns.findingsById[f.id] = f;
    });

    const findings = allFindings.filter((f) => f.status === "open");
    const remediatedFindings = allFindings.filter((f) => f.status === "patched" || f.status === "pending_reboot");
    const verifiedPassedCnt = remediatedFindings.filter((f) => f.verify_status === "passed").length;

    // Pick prioritized queue for Split Tactical Workbench (Figma Screen 03)
    const activeWave = ns.selectedWaveId ? waves.find((w) => w.id === ns.selectedWaveId) : null;
    const waveQueue =
      activeWave && activeWave.findings && activeWave.findings.length
        ? activeWave.findings
        : [...findings, ...remediatedFindings];
    const tacticalQueue = waveQueue.slice(0, 12);
    if (!ns.selectedFindingId || !tacticalQueue.some((x) => x.id === ns.selectedFindingId)) {
      ns.selectedFindingId = tacticalQueue[0] ? tacticalQueue[0].id : null;
    }
    const activeFinding = allFindings.find((x) => x.id === ns.selectedFindingId) || tacticalQueue[0] || null;
    let activeBlast = null;
    if (activeFinding) {
      try {
        activeBlast = await ns.api(`/api/intelligence/blast-radius/${activeFinding.id}`);
      } catch (_) {}
    }

    const levelCnt = { L1: 0, L2: 0, L3: 0, L4: 0 };
    findings.forEach((f) => {
      if (levelCnt[f.patch_level] !== undefined) levelCnt[f.patch_level]++;
    });

    const preIds = ns.preselectedFindingIds;
    ns.preselectedFindingIds = null;

    const buildWorkbenchHtml = (f, blast) => {
      if (!f) {
        return `<div class="empty-state">当前暂无待分析漏洞项，所有资产已达成洁净基线。</div>`;
      }
      const isDone = f.status === "patched" || f.status === "pending_reboot";
      const isL4 = f.patch_level === "L4";
      const chain = (blast && blast.chain) || [];
      const vr = f.verify_result || {};
      const checks = Array.isArray(vr.checks) ? vr.checks : [];
      const fallbackChecks = [
        { name: "软件包版本验证", status: isDone ? "PENDING" : "WAIT", detail: `${f.current_version} → ${f.target_version}` },
        { name: "运行态二进制验证", status: isDone ? "PENDING" : "WAIT", detail: "检查活跃 PID 与旧库映射" },
        { name: "服务健康与端口探针", status: isDone ? "PENDING" : "WAIT", detail: "TCP/HTTP 协议与 systemd 状态" },
        { name: "零重启合规确认", status: "PASS", detail: "代码级硬锁禁止自动重启" },
      ];
      const shownChecks = checks.length ? checks.slice(0, 4) : fallbackChecks;
      const pipeSteps = ["SHA256 验签", "创建快照", "原子热替换", "平滑 Reload", "探针自动复验", "审计归档"];
      return `
        <div class="wb-section-head" style="margin-bottom:2px;">
          <div style="min-width:0;">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              <span class="mono" style="font-size:18px;font-weight:700;">${esc(f.cve_id)}</span>
              ${ns.kevBadge(f.kev_exploited)}
              ${ns.severityBadge(f.severity)}
              ${ns.levelBadge(f.patch_level)}
              ${ns.verifyBadge(f.verify_status)}
            </div>
            <div class="mono text-xs text-secondary" style="margin-top:4px;">
              ${esc(f.host_name)} (${esc(f.arch)}) · ${esc(f.component)} ${esc(f.current_version)} → ${esc(f.target_version)}
            </div>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            ${
              !isDone
                ? `<button type="button" class="btn btn-xs" onclick="OpsShield.runPatchFlow([${f.id}], 'dry_run', null, false)">干跑预演</button>
                   <button type="button" class="btn btn-xs btn-primary" onclick="OpsShield.runPatchFlow([${f.id}], '${isL4 ? "dry_run" : "canary"}', null, false)">${isL4 ? "预演预装" : "灰度执行"}</button>`
                : `<button type="button" class="btn btn-xs btn-primary" onclick="OpsShield.openVerifyModal(${f.id}, () => OpsShield.renderPatcher())">打开完整验证与签核</button>`
            }
          </div>
        </div>

        <div class="wb-section">
          <div class="wb-section-head">
            <span>01 / 冲击半径预演链（Blast-Radius Simulator）</span>
            ${blast ? `<span class="mono text-xs text-secondary">快照预估 ${esc(blast.snapshot_size_est)} · 回滚 ${esc(blast.rollback_eta)} · 动态风险分 ${blast.risk_score}</span>` : ""}
          </div>
          <div class="br-chain">
            ${chain
              .map(
                (n, idx) => `
              <div class="br-node tone-${esc(n.tone || "neutral")}">
                <span class="br-node-label">${esc(n.label)}</span>
                <span class="br-node-val" title="${esc(n.value)}">${esc(n.value)}</span>
                <span class="br-node-sub">${esc(n.sub)}</span>
              </div>
              ${idx < chain.length - 1 ? `<div class="br-arrow" aria-hidden="true">→</div>` : ""}`
              )
              .join("")}
          </div>
        </div>

        <div class="wb-section">
          <div class="wb-section-head">
            <span>02 / 六步零中断热修流水线</span>
            <span class="mono text-xs ${isDone ? "" : "text-muted"}" style="${isDone ? "color:var(--emerald);" : ""}">${isDone ? (f.status === "pending_reboot" ? "已预装 · 待维护窗重启" : "全部通过") : "待执行 · 支持一键 Dry-Run"}</span>
          </div>
          <div class="pipe-strip">
            ${pipeSteps
              .map((st, idx) => {
                const cls = isDone ? (f.status === "pending_reboot" && idx >= 4 ? "pending" : "done") : "";
                return `<div class="pipe-chip ${cls}">${cls === "done" ? "✓ " : ""}${esc(st)}</div>`;
              })
              .join("")}
          </div>
        </div>

        <div class="wb-section">
          <div class="wb-section-head">
            <span>03 / 逐项手动验证证据（4 项独立探针）</span>
            <div style="display:flex;gap:6px;">
              <button type="button" class="btn btn-xs" id="btnWbAutoProbe" data-fid="${f.id}">一键运行自动探针</button>
              <button type="button" class="btn btn-xs btn-primary" onclick="OpsShield.openVerifyModal(${f.id}, () => OpsShield.renderPatcher())">人工签核</button>
            </div>
          </div>
          <div class="wb-probe-grid">
            ${shownChecks
              .map((ck) => {
                const rawSt = String(ck.status || "PENDING").toUpperCase();
                const isPass = rawSt === "PASS" || rawSt === "PASSED";
                const isFail = rawSt === "FAIL" || rawSt === "FAILED";
                const cls = isPass ? "pass" : isFail ? "fail" : rawSt === "WARN" ? "warn" : "";
                return `<div class="wb-probe-card ${cls}">
                  <div class="wb-probe-head">
                    <span>${esc(ck.name || ck.title || "验证项")}</span>
                    <span class="pill ${isPass ? "pill-safe" : isFail ? "pill-critical" : "pill-neutral"} mono">${esc(rawSt)}</span>
                  </div>
                  <div class="wb-probe-ev">${esc(ck.detail || ck.evidence || ck.command || "")}</div>
                </div>`;
              })
              .join("")}
          </div>
        </div>
      `;
    };

    const aio = ns.latestAllInOneResult && ns.latestAllInOneResult.three_step_summary ? ns.latestAllInOneResult.three_step_summary : null;
    const allInOneBannerHtml = aio
      ? `<div class="three-step-banner">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
            <strong style="font-size:14.5px;color:var(--emerald);">二合一总包单次导入 · 三步闭环已全部就绪！</strong>
            <button class="btn btn-xs" id="btnDismissAioBanner">收起横幅</button>
          </div>
          <div class="three-step-grid">
            <div class="three-step-cell">
              <div class="text-xs fw-600" style="color:var(--emerald);">① 离线漏洞库已自动同步</div>
              <div class="text-sm fw-600 mono" style="margin-top:4px;">${esc(aio.step1_catalog_version)}</div>
              <div class="text-xs text-muted">共 ${aio.step1_total_rules} 条规则（+${aio.step1_added_rules} 新增 · KEV ${aio.step1_kev_count}）</div>
            </div>
            <div class="three-step-cell">
              <div class="text-xs fw-600" style="color:var(--emerald);">② 存量服务器免连机重算完成</div>
              <div class="text-sm fw-600" style="margin-top:4px;">检出 ${aio.step2_open_vulns} 个待修漏洞（新发现 <span style="color:var(--crimson);">${aio.step2_newly_discovered_count}</span> 个）</div>
              <div class="text-xs text-muted">覆盖 ${aio.step2_evaluated_hosts} 台主机 · 耗时 ${aio.step2_elapsed_ms}ms</div>
            </div>
            <div class="three-step-cell">
              <div class="text-xs fw-600" style="color:var(--emerald);">③ 多架构补丁包已 SHA256 验签配对</div>
              <div class="text-sm fw-600" style="margin-top:4px;">${aio.step3_verified_packages} 个补丁包就绪 · 匹配 ${aio.step3_matched_findings_count} 项</div>
              <div class="text-xs text-muted">可立即点击右上角 Dry-Run 预演或单机灰度热修复</div>
            </div>
          </div>
        </div>`
      : "";

    el.innerHTML = `
      <div class="view-header" data-stagger="0">
        <div class="view-header-copy">
          <h1 class="view-title">离线平滑热修复</h1>
          <p class="view-desc">单次导入二合一总包自动升库、重算与配对，按 L1–L4 策略干跑预演、灰度热切与一键回滚。</p>
        </div>
        <div class="view-actions">
          <button class="btn" id="btnDryRun">干跑预演</button>
          <button class="btn" id="btnSimProbeFail" title="演示业务探针异常时如何秒级自动回滚保护业务">探针失败演练</button>
          <button class="btn btn-emerald" id="btnRunCanary">单机灰度</button>
          <button class="btn btn-primary btn-shimmer" id="btnRunBatch">全量热修复</button>
        </div>
      </div>

      ${allInOneBannerHtml}

      <!-- V2.0 Split Tactical Workbench (Figma Screen 03: Blast-Radius + 6-Step + 4 Probes) -->
      <section class="tactical-split" data-stagger="1" aria-label="热修与逐项验证战术工作台">
        <div class="tactical-queue">
          <div class="tactical-queue-title">
            <span>${activeWave ? esc(activeWave.code) : "智能优先修复队列"}（${tacticalQueue.length} 项）</span>
            ${activeWave ? `<button type="button" class="btn btn-xs btn-ghost" id="btnClearWaveFilter">全部</button>` : ""}
          </div>
          <div class="tactical-queue-list">
            ${
              tacticalQueue.length
                ? tacticalQueue
                    .map((qf) => {
                      const rk = riskById[qf.id];
                      const active = activeFinding && qf.id === activeFinding.id;
                      return `<button type="button" class="tq-item ${active ? "active" : ""}" data-select-finding="${qf.id}">
                        <div class="tq-row">
                          <span class="tq-cve">${esc(qf.cve_id)}</span>
                          ${qf.status === "open" ? ns.levelBadge(qf.patch_level) : ns.verifyBadge(qf.verify_status)}
                        </div>
                        <div class="tq-sub">${esc(qf.component)} · ${esc(qf.host_name)}</div>
                        <div class="tq-row text-xs text-muted">
                          <span>${qf.arch === "aarch64" ? "ARM64" : "x64"} · ${esc(qf.patch_level)}</span>
                          <span class="mono">${rk ? `风险分 ${rk.score}` : esc(qf.status)}</span>
                        </div>
                      </button>`;
                    })
                    .join("")
                : `<div class="empty-state" style="padding:18px;">暂无排队项</div>`
            }
          </div>
          <div class="wb-section" style="margin-top:auto;">
            <div class="text-xs text-muted">手动验真进度（逐项留痕）</div>
            <div class="mono" style="font-size:18px;font-weight:700;color:var(--emerald);margin:4px 0 6px;">${verifiedPassedCnt} / ${remediatedFindings.length} 项已通过</div>
            <div class="telemetry-bar" style="height:5px;">
              <span class="telemetry-seg seg-safe" style="width:${remediatedFindings.length ? Math.round((verifiedPassedCnt / remediatedFindings.length) * 100) : 0}%"></span>
            </div>
          </div>
        </div>

        <div class="tactical-wb" id="tacticalWorkbench">
          ${buildWorkbenchHtml(activeFinding, activeBlast)}
        </div>
      </section>

      <!-- L1-L4 Tiered Strategy Lanes -->
      <section class="lane-grid" data-stagger="1">
        <div class="lane-card L1">
          <div class="lane-title"><span>L1 真热修复</span><span class="pill pill-L1">${levelCnt.L1} 项</span></div>
          <div class="lane-desc">Nginx USR2 零断流热切 · OpenSSH 保活 + 300s 防失联看门狗 · 内存旧 libssl.so 优雅 reload。</div>
        </div>
        <div class="lane-card L2">
          <div class="lane-title"><span>L2 集群滚动</span><span class="pill pill-L2">${levelCnt.L2} 项</span></div>
          <div class="lane-desc">节点自动摘流 → 升级 → 三段式健康探针校验通过 → 挂回集群池，对外业务零中断。</div>
        </div>
        <div class="lane-card L3">
          <div class="lane-title"><span>L3 软链蓝绿秒切</span><span class="pill pill-L3">${levelCnt.L3} 项</span></div>
          <div class="lane-desc">独立版本目录解压 → 配置校验 → 原子 ln -sfn 切换，10s 探针异常自动回退旧版。</div>
        </div>
        <div class="lane-card L4">
          <div class="lane-title"><span>L4 静默预装</span><span class="pill pill-L4">${levelCnt.L4} 项</span></div>
          <div class="lane-desc">代码级硬锁：绝不自动重启业务机（Windows 强制 wusa /quiet /norestart），静默预装后待维护窗人工重启。</div>
        </div>
      </section>

      <!-- Offline Artifact Vault + Upload Dropzone -->
      <div class="panel" data-stagger="2" style="margin-bottom:18px;">
        <div class="panel-header">
          <h2 class="panel-title">离线制品库 (${bundles.length} 份已验签升级包)</h2>
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <select class="select" id="activeBundleSelect" style="width:auto;min-width:240px;">
              <option value="">自动匹配最新离线包 / 仅内存重载</option>
              ${bundles.map((b, i) => `<option value="${b.id}" ${i === 0 ? "selected" : ""}>#${b.id} ${esc(b.name)} (匹配 ${b.live_matched_findings_count} 项)</option>`).join("")}
            </select>
            <button class="btn btn-sm ${ns.patcherShowUploadBox || bundles.length === 0 ? "btn-primary" : ""}" id="btnToggleUploadBox">导入二合一总包 / 离线包</button>
          </div>
        </div>
        <div class="panel-body">
          <div id="uploadArtifactBox" class="dropzone ${ns.patcherShowUploadBox || bundles.length === 0 ? "" : "hidden"}" style="margin-bottom:14px;">
            <div class="fw-600" style="margin-bottom:6px;">拖拽或选择方案二《二合一离线总包》(.zip) / 标准补丁包 (.zip) / 单个官方包 (.rpm / .deb / .msu)</div>
            <div class="text-xs text-muted" style="margin-bottom:10px;">若检测到 <span class="mono">bundle_type=all_in_one</span>，将自动在一个原子流程内完成：① 验签升库 → ② 免连机秒级重算 → ③ 补丁包验签入库配对！</div>
            <div style="display:flex;justify-content:center;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px;">
              <label class="btn btn-sm" style="cursor:pointer;">
                选择离线包文件
                <input type="file" id="artifactFileInput" accept=".zip,.rpm,.deb,.msu,.gz,.tgz,.xz" class="hidden" />
              </label>
              <span class="text-xs text-secondary mono" id="artifactFileLabel">未选择文件（支持直接拖拽至此区域）</span>
            </div>
            <div id="singlePkgFields" class="hidden" style="display:flex;justify-content:center;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
              <select class="select" id="upOs" style="width:180px;">
                <option value="kylin-server">银河麒麟服务器 V10</option>
                <option value="kylin-desktop">银河麒麟桌面 V10</option>
                <option value="ubuntu">Ubuntu 22.04</option>
                <option value="centos">CentOS 7 / Rocky</option>
                <option value="windows">Windows Server</option>
              </select>
              <select class="select" id="upArch" style="width:130px;">
                <option value="aarch64">aarch64</option>
                <option value="x86_64">x86_64</option>
              </select>
              <input class="input" id="upComp" style="width:140px;" placeholder="组件名(单包选填)" />
            </div>
            <button class="btn btn-primary btn-sm" id="btnDoUploadArtifact">校验 SHA256 并导入制品库</button>
            <div id="uploadArtifactFeedback" style="margin-top:10px;text-align:left;"></div>
          </div>

          ${
            bundles.length
              ? `<div class="table-wrap"><table class="data-table">
                  <thead><tr><th>离线包名称</th><th>SHA256 验签</th><th>覆盖架构与包数</th><th>自动匹配当前漏洞</th><th>入库时间</th><th>操作</th></tr></thead>
                  <tbody>
                    ${bundles
                      .map(
                        (b) => `<tr>
                          <td>
                            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                              <span class="fw-600">${esc(b.name)}</span>
                              ${ns.bundleTypeBadge(b.bundle_type)}
                            </div>
                            <div class="mono text-xs text-muted">${esc(b.filename)}</div>
                          </td>
                          <td><span class="pill pill-safe">SHA256 通过</span> <span class="mono text-xs">${esc(b.sha256.slice(0, 12))}</span></td>
                          <td>${(b.manifest.architectures || []).map((a) => ns.archTag(a)).join(" ")} <span class="text-xs text-muted">共 ${b.total_items} 包</span></td>
                          <td><span class="pill ${b.live_matched_findings_count > 0 ? "pill-blue" : "pill-neutral"}">可修 ${b.live_matched_findings_count} 项 / ${b.live_matched_hosts_count} 台主机</span></td>
                          <td class="mono text-xs">${esc(b.created_at)}</td>
                          <td>
                            <div style="display:flex;gap:6px;">
                              <a class="btn btn-xs" href="/api/bundles/${b.id}/download">下载</a>
                              <button class="btn btn-xs btn-danger-outline" onclick="OpsShield.deleteBundle(${b.id})">删除</button>
                            </div>
                          </td>
                        </tr>`
                      )
                      .join("")}
                  </tbody>
                </table></div>`
              : `<div class="empty-state" style="padding:18px;">离线制品库暂无升级包。可前往「联网智能备包工坊」一键构建投递，或点击右上角上传本地离线包。</div>`
          }
        </div>
      </div>

      <!-- Select Open Findings to Orchestrate -->
      <div class="panel" data-stagger="3" style="margin-bottom:18px;">
        <div class="panel-header">
          <h2 class="panel-title">待修复任务编排列表 (${findings.length} 项待处置)</h2>
          <label style="font-size:12.5px;display:inline-flex;align-items:center;gap:6px;cursor:pointer;">
            <input type="checkbox" id="chkSelectAllFindings" checked /> 全选待修复项
          </label>
        </div>
        <div class="table-wrap">
          ${
            findings.length
              ? `<table class="data-table">
                  <thead><tr><th style="width:36px;"></th><th>目标主机</th><th>组件 / CVE</th><th>版本变更</th><th>分级策略</th><th>执行预览提示</th><th>手动验证</th></tr></thead>
                  <tbody>
                    ${findings
                      .map((f) => {
                        const checked = !preIds || preIds.includes(f.id) ? "checked" : "";
                        return `<tr>
                          <td><input type="checkbox" class="patch-finding-cb" value="${f.id}" ${checked} /></td>
                          <td><div class="fw-600">${esc(f.host_name)}</div><div>${ns.archTag(f.arch)} <span class="text-xs text-muted">${esc(f.os_family)}</span></div></td>
                          <td>
                            <div class="fw-600">${esc(f.component)}</div>
                            <div class="mono text-xs">${esc(f.cve_id)} ${ns.severityBadge(f.severity)} ${ns.kevBadge(f.kev_exploited)} ${ns.newBadge(f.is_newly_discovered)}</div>
                          </td>
                          <td class="mono text-xs">${esc(f.current_version)} → ${esc(f.target_version)}</td>
                          <td>${ns.levelBadge(f.patch_level)}</td>
                          <td class="text-xs text-secondary">${esc(f.patch_strategy)}</td>
                          <td>
                            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                              ${ns.verifyBadge(f.verify_status)}
                              <button class="btn btn-xs" onclick="OpsShield.openVerifyModal(${f.id}, () => OpsShield.renderPatcher())">手动验证</button>
                            </div>
                          </td>
                        </tr>`;
                      })
                      .join("")}
                  </tbody>
                </table>`
              : `<div class="empty-state">所有待修复漏洞均已处置完成！可在下方逐项手动验证或前往「回滚快照与审计」导出验收报告。</div>`
          }
        </div>
      </div>

      ${
        remediatedFindings.length
          ? `<div class="panel" id="remediatedVerifyPanel" data-stagger="4" style="margin-bottom:18px;">
              <div class="panel-header">
                <h2 class="panel-title">已处置修复项 · 逐项手动验证 (${verifiedPassedCnt} / ${remediatedFindings.length} 项已通过)</h2>
                <span class="text-xs text-muted">每项支持只读命令复制、一键自动复验与人工签收（L4 重启后可确认转正）</span>
              </div>
              <div class="table-wrap">
                <table class="data-table">
                  <thead><tr><th>目标主机</th><th>组件 / CVE</th><th>版本变更</th><th>分级 / 修复状态</th><th>验证状态</th><th>验证备注</th><th>操作</th></tr></thead>
                  <tbody>
                    ${remediatedFindings
                      .map(
                        (f) => `<tr>
                          <td><div class="fw-600">${esc(f.host_name)}</div><div>${ns.archTag(f.arch)} <span class="text-xs text-muted">${esc(f.os_family)}</span></div></td>
                          <td><div class="fw-600">${esc(f.component)}</div><div class="mono text-xs">${esc(f.cve_id)} ${ns.severityBadge(f.severity)}</div></td>
                          <td class="mono text-xs">${esc(f.current_version)} → ${esc(f.target_version)}</td>
                          <td><div style="display:flex;gap:5px;flex-wrap:wrap;">${ns.levelBadge(f.patch_level)} ${ns.statusBadge(f.status, f.finding_type)}</div></td>
                          <td>
                            <div>${ns.verifyBadge(f.verify_status)}</div>
                            ${f.verified_at ? `<div class="mono text-xs text-muted" style="margin-top:2px;">${esc(f.verified_at)}</div>` : ""}
                          </td>
                          <td class="text-xs text-secondary" style="max-width:240px;">
                            <div class="clamp-2" title="${esc(f.verify_note || "")}">${esc(f.verify_note || "尚未执行手动验证")}</div>
                          </td>
                          <td>
                            <button class="btn btn-xs ${f.verify_status === "passed" ? "" : "btn-primary"}" onclick="OpsShield.openVerifyModal(${f.id}, () => OpsShield.renderPatcher())">手动验证</button>
                          </td>
                        </tr>`
                      )
                      .join("")}
                  </tbody>
                </table>
              </div>
            </div>`
          : ""
      }

      <!-- Recent Patch Jobs -->
      <div class="panel">
        <div class="panel-header"><h2 class="panel-title">最近热修复与干跑任务记录 (${jobs.length})</h2></div>
        <div class="table-wrap">
          ${
            jobs.length
              ? `<table class="data-table">
                  <thead><tr><th>任务名称</th><th>执行模式</th><th>涉及项</th><th>状态</th><th>开始时间</th><th>详情</th></tr></thead>
                  <tbody>
                    ${jobs
                      .slice(0, 8)
                      .map(
                        (j) => `<tr>
                          <td class="fw-600">${esc(j.name)}</td>
                          <td><span class="pill pill-neutral">${esc(j.mode)}</span></td>
                          <td class="mono">${j.finding_ids.length} 项 / ${j.host_ids.length} 台主机</td>
                          <td>${ns.statusBadge(j.status)}</td>
                          <td class="mono text-xs">${esc(j.started_at)}</td>
                          <td><button class="btn btn-xs" onclick="OpsShield.inspectPatchJob(${j.id})">查看脚本与步骤</button></td>
                        </tr>`
                      )
                      .join("")}
                  </tbody>
                </table>`
              : `<div class="empty-state" style="padding:18px;">暂无热修复执行记录，请勾选上方待修复项点击「干跑预演」或「单机灰度执行」。</div>`
          }
        </div>
      </div>
    `;

    const selAll = document.getElementById("chkSelectAllFindings");
    if (selAll) {
      selAll.onchange = () => {
        el.querySelectorAll(".patch-finding-cb").forEach((cb) => (cb.checked = selAll.checked));
      };
    }

    document.getElementById("btnToggleUploadBox").onclick = () => {
      const box = document.getElementById("uploadArtifactBox");
      const nowHidden = box.classList.toggle("hidden");
      ns.patcherShowUploadBox = !nowHidden;
    };

    const dismissAio = document.getElementById("btnDismissAioBanner");
    if (dismissAio) {
      dismissAio.onclick = () => {
        ns.latestAllInOneResult = null;
        ns.renderPatcher();
      };
    }

    // Unified file selection & drag-and-drop state for Patcher upload dropzone
    let selectedArtifactFile = null;
    const dropzone = document.getElementById("uploadArtifactBox");
    const fileInput = document.getElementById("artifactFileInput");
    const fileLabel = document.getElementById("artifactFileLabel");
    const singleFields = document.getElementById("singlePkgFields");
    const feedbackEl = document.getElementById("uploadArtifactFeedback");

    const formatBytes = (n) => {
      if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
      if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
      return `${n} B`;
    };

    const applySelectedArtifact = (file) => {
      selectedArtifactFile = file || null;
      if (feedbackEl) feedbackEl.innerHTML = "";
      if (!file) {
        if (fileLabel) fileLabel.textContent = "未选择文件（支持直接拖拽至此区域）";
        if (singleFields) singleFields.classList.add("hidden");
        return;
      }
      const isZip = file.name.toLowerCase().endsWith(".zip");
      if (fileLabel) fileLabel.textContent = `${file.name} (${formatBytes(file.size)})`;
      if (singleFields) singleFields.classList.toggle("hidden", isZip);
      if (feedbackEl) {
        feedbackEl.innerHTML = isZip
          ? `<div class="alert-strip info" style="margin-bottom:0;"><div>已识别 <span class="mono">.zip</span> 离线包：若为二合一总包，将自动执行「① 验签升库 → ② 免连机重算 → ③ 补丁包配对」三步闭环。</div></div>`
          : `<div class="alert-strip info" style="margin-bottom:0;"><div>已识别单个安装包：请确认上方操作系统与 CPU 架构后点击导入。</div></div>`;
      }
    };

    if (fileInput) {
      fileInput.onchange = () => applySelectedArtifact(fileInput.files[0]);
    }
    if (dropzone) {
      ["dragenter", "dragover"].forEach((evt) => {
        dropzone.addEventListener(evt, (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          dropzone.classList.add("dragover");
        });
      });
      ["dragleave", "drop"].forEach((evt) => {
        dropzone.addEventListener(evt, (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          dropzone.classList.remove("dragover");
        });
      });
      dropzone.addEventListener("drop", (ev) => {
        const files = ev.dataTransfer && ev.dataTransfer.files;
        if (files && files.length) {
          applySelectedArtifact(files[0]);
        }
      });
    }

    document.getElementById("btnDoUploadArtifact").onclick = async () => {
      const btn = document.getElementById("btnDoUploadArtifact");
      const file = selectedArtifactFile || (fileInput && fileInput.files && fileInput.files[0]);
      if (!file) {
        if (feedbackEl) feedbackEl.innerHTML = `<div class="alert-strip warning" style="margin-bottom:0;">请先选择或拖拽要上传的离线包文件 (.zip / .rpm / .deb / .msu)。</div>`;
        return ns.toast("请先选择要上传的离线包文件", "warning");
      }
      const fd = new FormData();
      fd.append("file", file);
      fd.append("os_family", document.getElementById("upOs").value);
      fd.append("arch", document.getElementById("upArch").value);
      fd.append("component", document.getElementById("upComp").value);

      btn.disabled = true;
      btn.textContent = "正在验签并导入...";
      if (feedbackEl) feedbackEl.innerHTML = `<div class="alert-strip info" style="margin-bottom:0;">正在校验 <span class="mono">${esc(file.name)}</span> 的 SHA256 与清单结构...</div>`;
      if (ns.motion) ns.motion.setScanningState(true);
      try {
        const res = await ns.api("/api/bundles/upload", { method: "POST", body: fd });
        ns.patcherShowUploadBox = false;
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
        ns.renderPatcher();
      } catch (e) {
        if (feedbackEl) feedbackEl.innerHTML = `<div class="alert-strip danger" style="margin-bottom:0;"><strong>导入失败：</strong>${esc(e.message)}</div>`;
        ns.toast(e.message, "error");
        btn.disabled = false;
        btn.textContent = "校验 SHA256 并导入制品库";
      } finally {
        if (fileInput) fileInput.value = "";
        if (ns.motion) ns.motion.setScanningState(false);
      }
    };

    const getSelectedIds = () =>
      Array.from(el.querySelectorAll(".patch-finding-cb:checked")).map((cb) => Number(cb.value));

    const getBundleId = () => {
      const val = document.getElementById("activeBundleSelect")?.value;
      return val ? Number(val) : null;
    };

    document.getElementById("btnDryRun").onclick = () => ns.runPatchFlow(getSelectedIds(), "dry_run", getBundleId(), false);
    document.getElementById("btnSimProbeFail").onclick = () => ns.runPatchFlow(getSelectedIds().slice(0, 2), "batch", getBundleId(), true);
    document.getElementById("btnRunCanary").onclick = () => ns.runPatchFlow(getSelectedIds(), "canary", getBundleId(), false);
    document.getElementById("btnRunBatch").onclick = () => ns.runPatchFlow(getSelectedIds(), "batch", getBundleId(), false);

    // Bind V2.0 Split Tactical Workbench selectors & inline auto-probe
    const clrWave = document.getElementById("btnClearWaveFilter");
    if (clrWave) {
      clrWave.onclick = () => {
        ns.selectedWaveId = null;
        ns.renderPatcher();
      };
    }
    el.querySelectorAll("[data-select-finding]").forEach((btn) => {
      btn.onclick = () => {
        ns.selectedFindingId = Number(btn.dataset.selectFinding);
        const runSwitch = () => ns.renderPatcher();
        if (ns.motion && typeof ns.motion.flipTransition === "function") {
          ns.motion.flipTransition(".tactical-wb", runSwitch, { duration: 0.36 });
        } else {
          runSwitch();
        }
      };
    });
    const wbAuto = document.getElementById("btnWbAutoProbe");
    if (wbAuto) {
      wbAuto.onclick = async () => {
        const fid = Number(wbAuto.dataset.fid);
        wbAuto.disabled = true;
        wbAuto.textContent = "探针执行中...";
        try {
          await ns.api(`/api/findings/${fid}/verify`, {
            method: "POST",
            body: { mode: "auto_probe", verified_by: "opsadmin" },
          });
          ns.toast("4 项独立探针自动复验已完成", "success");
          ns.renderPatcher();
        } catch (e) {
          ns.toast(e.message, "error");
          wbAuto.disabled = false;
          wbAuto.textContent = "一键运行自动探针";
        }
      };
    }
  };

  ns.renderPipelineModal = function (res) {
      const modeTitleMap = {
        dry_run: "Dry-Run 干跑预演与脚本审查",
        canary: "单机灰度热修复执行流水线",
        batch: "批量平滑热修复执行流水线",
      };
      const title = res.auto_rolled_back
        ? "探针异常触发秒级自动回滚保护"
        : modeTitleMap[res.mode] || "执行流水线";

      if (res.mode === "dry_run") {
        const body = `
          <div class="alert-strip info">
            <div>
              <strong>零风险预演通过</strong>：共生成 <strong>${res.generated_scripts.length}</strong> 份跨平台修复脚本，
              已通过代码级安全硬锁校验（<strong>0 条自动重启指令</strong>）。
            </div>
          </div>
          ${res.generated_scripts
            .map(
              (sc) => `
            <div style="margin-bottom:14px;">
              <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;flex-wrap:wrap;gap:6px;">
                <span class="fw-600">${esc(sc.host_name)} · ${esc(sc.component)} (${esc(sc.cve_id)})</span>
                <span>${ns.archTag(sc.arch)} ${ns.levelBadge(sc.patch_level)}</span>
              </div>
              <div class="text-xs text-muted" style="margin-bottom:4px;">升级路径：<span class="mono">${esc(sc.current_version)} → ${esc(sc.target_version)}</span> · ${esc(sc.strategy)}</div>
              <div class="code-block">${esc(sc.exec_script)}</div>
            </div>`
            )
            .join("")}
        `;
        ns.openModal(title, `覆盖 ${res.target_hosts} 台主机 / ${res.total_items} 项 · 尚未修改任何目标主机`, body);
        return;
      }

      const renderStepsHtml = (revealedCount) => `
        <div class="pipeline-list">
          ${res.steps
            .map((st, idx) => {
              const cls = idx > revealedCount ? "pending" : st.status === "failed" ? "failed" : st.status === "rolled_back" ? "rolled_back" : "success";
              const badge =
                idx > revealedCount
                  ? `<span class="pill pill-neutral">等待中</span>`
                  : st.status === "failed"
                    ? `<span class="pill pill-critical">异常</span>`
                    : st.status === "rolled_back"
                      ? `<span class="pill pill-warning">已自动回滚</span>`
                      : `<span class="pill pill-safe">PASS · ${st.duration_ms}ms</span>`;
              return `
              <div class="pipeline-step ${cls} ${idx <= revealedCount ? "pipeline-step-enter" : ""}">
                <div class="pipeline-index">${st.step}</div>
                <div style="flex:1;min-width:0;">
                  <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                    <span class="fw-600">${esc(st.name)}</span>
                    ${badge}
                  </div>
                  <div class="text-xs text-secondary" style="margin-top:4px;">${idx <= revealedCount ? esc(st.detail) : "等待前序步骤完成..."}</div>
                </div>
              </div>`;
            })
            .join("")}
        </div>
        ${
          revealedCount >= res.steps.length
            ? `<div class="alert-strip ${res.auto_rolled_back ? "warning" : "success"}" style="margin-top:14px;">
                <div>
                  ${
                    res.auto_rolled_back
                      ? `<strong>自动秒级回滚保护已生效</strong>：探针失败后已将全部变更还原，业务零长期中断。`
                      : `<strong>流水线执行完毕</strong>：已消除风险 ${res.patched_count || 0} 项，L4 静默预装待重启 ${res.pending_reboot_count || 0} 项，生成可一键回滚快照 ${res.snapshots.length} 份。`
                  }
                </div>
              </div>`
            : ""
        }
      `;

      ns.openModal(title, `任务名：${res.name} · 覆盖 ${res.target_hosts} 台主机 / ${res.total_items} 项`, renderStepsHtml(0));
      let stepIdx = 0;
      const timer = setInterval(() => {
        stepIdx += 1;
        const mb = document.getElementById("modalBody");
        if (mb) mb.innerHTML = renderStepsHtml(stepIdx);
        if (stepIdx >= res.steps.length) {
          clearInterval(timer);
          ns.toast(
            res.auto_rolled_back ? "探针异常已触发自动回滚，业务已恢复！" : "平滑热修复流水线执行完成！",
            res.auto_rolled_back ? "warning" : "success"
          );
          ns.renderPatcher();
          ns.refreshBadgesOnly();
        }
      }, 260);
  };

  ns.runPatchFlow = async function (findingIds, mode, bundleId, simulateProbeFailure) {
    if (!findingIds.length) return ns.toast("请至少勾选一项待修复漏洞", "warning");
    try {
      const res = await ns.api("/api/patch/plan", {
        method: "POST",
        body: {
          finding_ids: findingIds,
          mode,
          bundle_id: bundleId,
          simulate_probe_failure: simulateProbeFailure,
        },
      });
      ns.renderPipelineModal(res);
    } catch (e) {
      ns.toast(e.message, "error");
    }
  };

  ns.inspectPatchJob = async function (jobId) {
    const { jobs } = await ns.api("/api/patch/jobs");
    const job = jobs.find((j) => j.id === jobId);
    if (!job) return;
    const html = `
      ${
        job.steps.length
          ? `<h4 style="margin:0 0 8px;">执行步骤流水线</h4>
             <div class="pipeline-list" style="margin-bottom:16px;">
               ${job.steps
                 .map(
                   (s) => `<div class="pipeline-step ${esc(s.status)}">
                     <div class="pipeline-index">${s.step}</div>
                     <div><div class="fw-600">${esc(s.name)} <span class="mono text-xs text-muted">(${s.duration_ms}ms)</span></div><div class="text-xs text-secondary">${esc(s.detail)}</div></div>
                   </div>`
                 )
                 .join("")}
             </div>`
          : ""
      }
      <h4 style="margin:0 0 8px;">生成脚本明细 (${job.generated_scripts.length})</h4>
      ${job.generated_scripts
        .map(
          (sc) => `<div style="margin-bottom:12px;">
            <div class="fw-600 text-sm">${esc(sc.host_name)} · ${esc(sc.component)} ${ns.levelBadge(sc.patch_level)}</div>
            <div class="code-block">${esc(sc.exec_script)}</div>
          </div>`
        )
        .join("")}
    `;
    ns.openDrawer(job.name, `模式：${job.mode} · 开始时间：${job.started_at}`, html);
  };

  ns.deleteBundle = async function (bundleId) {
    if (!confirm("确定从离线制品库移除该升级包吗？")) return;
    await ns.api(`/api/bundles/${bundleId}`, { method: "DELETE" });
    ns.toast("已删除离线升级包", "success");
    ns.renderPatcher();
    ns.refreshBadgesOnly();
  };

  /* =========================================================================
   * VIEW 6: Rollback Snapshots & Audit Report Center
   * ========================================================================= */
  ns.renderRollback = async function () {
    const el = document.getElementById("viewContainer");
    const [{ snapshots }, { logs }] = await Promise.all([ns.api("/api/snapshots"), ns.api("/api/audit")]);

    el.innerHTML = `
      <div class="view-header" data-stagger="0">
        <div class="view-header-copy">
          <h1 class="view-title">回滚快照与审计报告中心</h1>
          <p class="view-desc">完整留存每次热修复前后版本快照与健康探针记录，支持秒级一键回滚及多格式合规验收报告导出。</p>
        </div>
        <div class="view-actions">
          <a class="btn" href="/api/reports/export?fmt=json">导出 JSON 报告</a>
          <a class="btn" href="/api/reports/export?fmt=md">导出 Markdown 报告</a>
          <a class="btn btn-primary btn-shimmer" href="/api/reports/export?fmt=html">导出 HTML 验收报告</a>
        </div>
      </div>

      <div class="panel" data-stagger="1" style="margin-bottom:18px;">
        <div class="panel-header">
          <h2 class="panel-title">变更回滚快照 (${snapshots.length})</h2>
          <span class="text-xs text-muted">点击「一键回滚」可将组件安全恢复至升级前快照版本并自动刷新漏洞状态</span>
        </div>
        <div class="table-wrap">
          ${
            snapshots.length
              ? `<table class="data-table">
                  <thead>
                    <tr>
                      <th>快照ID</th>
                      <th>主机 / 架构</th>
                      <th>组件 / CVE</th>
                      <th>版本快照 (前 → 后)</th>
                      <th>分级</th>
                      <th>探针结果</th>
                      <th>状态</th>
                      <th>手动验证</th>
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${snapshots
                      .map(
                        (s) => `
                      <tr>
                        <td class="mono">#${s.id}</td>
                        <td><div class="fw-600">${esc(s.host_name)}</div>${ns.archTag(s.arch)}</td>
                        <td><div class="fw-600">${esc(s.component)}</div><div class="mono text-xs text-muted">${esc(s.cve_id || "-")}</div></td>
                        <td>
                          <div class="mono text-xs">${esc(s.prev_version)} → ${esc(s.new_version)}</div>
                          <div class="mono text-xs text-muted">${esc(s.backup_path)}</div>
                        </td>
                        <td>${ns.levelBadge(s.patch_level)}</td>
                        <td>
                          ${
                            s.probe_result && s.probe_result.protocol === false
                              ? `<span class="pill pill-critical">探针失败(已自动回滚)</span>`
                              : `<span class="pill pill-safe">进程/端口/协议 PASS</span>`
                          }
                        </td>
                        <td>${ns.statusBadge(s.status)}</td>
                        <td>
                          <div>${ns.verifyBadge(s.verify_status)}</div>
                          ${s.verified_at ? `<div class="mono text-xs text-muted" style="margin-top:2px;">${esc(s.verified_at)}</div>` : ""}
                        </td>
                        <td>
                          <div style="display:flex;gap:5px;flex-wrap:wrap;align-items:center;">
                            ${s.finding_id ? `<button class="btn btn-xs" onclick="OpsShield.openVerifyModal(${s.finding_id}, () => OpsShield.renderRollback())">手动验证</button>` : ""}
                            ${
                              s.status !== "rolled_back"
                                ? `<button class="btn btn-xs btn-danger-outline" onclick="OpsShield.doRollback(${s.id}, '${esc(s.host_name)}', '${esc(s.component)}')">一键回滚</button>`
                                : `<span class="mono text-xs text-muted">${esc(s.rolled_back_at || "已回滚")}</span>`
                            }
                          </div>
                        </td>
                      </tr>`
                      )
                      .join("")}
                  </tbody>
                </table>`
              : `<div class="empty-state">暂无变更回滚快照。在「离线平滑热修复」执行灰度或批量热修复后会自动生成快照。</div>`
          }
        </div>
      </div>

      <div class="panel" data-stagger="2">
        <div class="panel-header"><h2 class="panel-title">全链路脱敏审计日志 (${logs.length})</h2></div>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>时间</th><th>分类</th><th>操作动作</th><th>作用对象</th><th>结果</th><th>脱敏详情</th></tr></thead>
            <tbody>
              ${logs
                .map(
                  (l) => `
                <tr>
                  <td class="mono text-xs">${esc(l.created_at)}</td>
                  <td><span class="pill pill-neutral">${esc(l.category)}</span></td>
                  <td class="fw-600">${esc(l.action)}</td>
                  <td>${esc(l.target)}</td>
                  <td><span class="pill pill-${l.result === "success" ? "safe" : l.result === "warning" ? "warning" : "critical"}">${esc(l.result)}</span></td>
                  <td class="mono text-xs text-muted" style="max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(JSON.stringify(l.detail))}">${esc(JSON.stringify(l.detail))}</td>
                </tr>`
                )
                .join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;
  };

  ns.doRollback = async function (snapshotId, hostName, component) {
    if (!confirm(`确认将「${hostName}」的 ${component} 一键回滚至升级前快照版本吗？`)) return;
    try {
      const res = await ns.api(`/api/snapshots/${snapshotId}/rollback`, {
        method: "POST",
        body: { reason: "运维人员在回滚审计中心手动触发一键回滚" },
      });
      ns.toast(res.message, "success");
      ns.renderRollback();
      ns.refreshBadgesOnly();
    } catch (e) {
      ns.toast(e.message, "error");
    }
  };
})(window.OpsShield);
