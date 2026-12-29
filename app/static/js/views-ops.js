/* Views 4-6: Online Smart Package Workshop, Zero-Downtime Patch Center, Rollback & Audit */
window.OpsShield = window.OpsShield || {};

(function (ns) {
  const esc = ns.escapeHtml;

  /* =========================================================================
   * VIEW 4: Online Smart Package Workshop (Public CVE Sync + 3 Clear Tabs)
   * ========================================================================= */
  ns.workshopResolved = [];
  ns.workshopTab = "plan2"; // 'plan2' | 'plan1' | 'manual' | 'cves'
  ns.latestSyncResult = null;
  ns.latestCollision = null;
  ns.latestAllInOneBuilt = null;
  ns.cveCatalogCache = null;
  ns.cveFilterSource = "all"; // 'all' | 'OSV.dev' | 'kev' | 'OpsShield-Seed'
  ns.cveFilterSeverity = "all"; // 'all' | 'critical' | 'high' | 'medium' | 'low'
  ns.cveFilterComponent = "all";
  ns.cveSearchQuery = "";

  function cveSourceMeta(src) {
    if (src === "OSV.dev") return { label: "OSV.dev", cls: "src-osv" };
    if (src === "CISA KEV") return { label: "CISA KEV", cls: "src-kev" };
    return { label: "出厂基线", cls: "src-seed" };
  }

  function cvePatchMeta(level) {
    if (level === "L1") return { label: "无感热修", cls: "tag-zero" };
    if (level === "L4") return { label: "需维护窗", cls: "tag-window" };
    return { label: "滚动修复", cls: "tag-rolling" };
  }

  function cveSevLabel(sev) {
    if (sev === "critical") return "严重";
    if (sev === "high") return "高危";
    if (sev === "low") return "低危";
    return "中危";
  }

  ns.openCveDetailDrawer = function (item) {
    if (!item) return;
    const sm = cveSourceMeta(item.source);
    const pm = cvePatchMeta(item.default_patch_level);
    const bpEntries = Object.entries(item.backport_fixed || {});
    const refs = (item.references || []).filter((u) => /^https?:\/\//i.test(String(u)));
    const osFams = item.os_families || [];
    const safeComp = esc(item.component || "");
    const pubStr = item.published_at ? String(item.published_at).slice(0, 10) : "基线规则";
    const body = `
      <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:12px;">
        <span class="cve-source-tag ${sm.cls}">${sm.label}</span>
        ${item.kev_exploited ? `<span class="pill pill-kev">CISA KEV 在野利用</span>` : ""}
        <span class="fix-tag ${pm.cls}">${pm.label} · ${esc(item.default_patch_level)}</span>
        <span class="pill pill-neutral mono">${esc(item.component)}</span>
      </div>

      <h4 style="margin:0 0 12px;font-size:14.5px;line-height:1.5;color:var(--text-primary);">${esc(item.title || item.cve_id)}</h4>

      <div class="cve-meta-grid">
        <div class="cve-meta-cell">
          <div class="cve-meta-label">CVSS / 严重等级</div>
          <div class="cve-meta-val mono">${Number(item.cvss || 0).toFixed(1)} · ${cveSevLabel(item.severity)}</div>
        </div>
        <div class="cve-meta-cell">
          <div class="cve-meta-label">发布 / 录入日期</div>
          <div class="cve-meta-val mono">${esc(pubStr)}</div>
        </div>
        <div class="cve-meta-cell">
          <div class="cve-meta-label">受影响版本</div>
          <div class="cve-meta-val mono">${esc(item.affected_below ? `< ${item.affected_below}` : "见官方安全通告")}</div>
        </div>
        <div class="cve-meta-cell">
          <div class="cve-meta-label">安全修复版本</div>
          <div class="cve-meta-val mono" style="color:var(--emerald);">${esc(item.fixed_version || "按厂商通告修复")}</div>
        </div>
      </div>

      ${
        item.kev_exploited
          ? `<div class="alert-strip danger" style="margin-bottom:12px;padding:10px 12px;font-size:12px;">
              <div>
                <strong>CISA KEV 在野利用告警</strong>：
                录入 <span class="mono">${esc(item.kev_date_added || "--")}</span> ·
                勒索关联 <span class="mono">${esc(item.kev_ransomware || "Unknown")}</span>
              </div>
            </div>`
          : ""
      }

      ${
        osFams.length
          ? `<div style="margin-bottom:12px;">
              <div class="text-xs text-muted" style="margin-bottom:5px;">覆盖操作系统家族</div>
              <div style="display:flex;gap:5px;flex-wrap:wrap;">
                ${osFams.map((os) => `<span class="pill pill-neutral mono">${esc(os)}</span>`).join("")}
              </div>
            </div>`
          : ""
      }

      ${
        bpEntries.length
          ? `<div style="margin-bottom:12px;">
              <div class="text-xs text-muted" style="margin-bottom:5px;">发行版 Backport 安全修补版本</div>
              <table class="cve-backport-table">
                <thead><tr><th>发行版</th><th>官方安全修复版</th></tr></thead>
                <tbody>
                  ${bpEntries.map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td class="mono" style="color:var(--emerald);">${esc(v)}</td></tr>`).join("")}
                </tbody>
              </table>
            </div>`
          : ""
      }

      <div style="margin-bottom:12px;">
        <div class="text-xs text-muted" style="margin-bottom:5px;">修复策略与情报说明</div>
        <div class="fix-summary-banner" style="font-size:12.5px;">${esc(item.rationale || "请结合内网资产版本核验并优先安排同主线稳定版升级。")}</div>
      </div>

      ${
        refs.length
          ? `<div style="margin-bottom:14px;">
              <div class="text-xs text-muted" style="margin-bottom:4px;">权威参考通告（${refs.length}）</div>
              <div class="cve-ref-list">
                ${refs.map((u) => `<a class="cve-ref-link mono" href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(u)} ↗</a>`).join("")}
              </div>
            </div>`
          : ""
      }

      <div style="display:flex;gap:8px;flex-wrap:wrap;padding-top:8px;border-top:1px solid var(--border);">
        <button type="button" class="btn btn-primary btn-sm" id="drawerAddCveToManual">加入手动备包清单 (${safeComp})</button>
        <button type="button" class="btn btn-sm" onclick="OpsShield.closeDrawer()">关闭</button>
      </div>
    `;
    const sub = item.osv_id ? `${item.osv_id} · ${item.source}` : `${item.source} · ${item.match_mode === "advisory_only" ? "情报告警" : "精确版本规则"}`;
    ns.openDrawer(item.cve_id, sub, body);

    const addBtn = document.getElementById("drawerAddCveToManual");
    if (addBtn) {
      addBtn.onclick = async () => {
        const osFam = (osFams[0] && ["kylin-server", "kylin-desktop", "ubuntu", "centos", "windows"].includes(osFams[0])) ? osFams[0] : "ubuntu";
        const arch = osFam.startsWith("kylin") ? "aarch64" : "x86_64";
        try {
          const res = await ns.api("/api/workshop/resolve", {
            method: "POST",
            body: { items: [{ os_family: osFam, arch, component: item.component }] },
          });
          const added = res.resolved_packages && res.resolved_packages[0];
          if (added) {
            const dup = ns.workshopResolved.find(
              (x) => x.os_family === added.os_family && x.arch === added.arch && x.component === added.component
            );
            if (!dup) ns.workshopResolved.unshift(added);
            ns.toast(`已将 ${added.component} → ${added.target_version} (${added.arch}) 加入手动备包清单`, "success");
          } else {
            ns.toast(`已跳转至手动选型，可按需选择 ${item.component}`, "info");
          }
          ns.closeDrawer();
          ns.workshopTab = "manual";
          ns.renderWorkshop();
        } catch (e) {
          ns.toast(e.message, "error");
        }
      };
    }
  };

  ns.renderWorkshop = async function () {
    const el = document.getElementById("viewContainer");
    const intel = (await ns.refreshIntelStatus()) || (await ns.api("/api/intel/status"));

    if (ns.workshopTab === "cves" || !ns.cveCatalogCache) {
      try {
        ns.cveCatalogCache = await ns.api("/api/intel/cves");
      } catch (_) {
        ns.cveCatalogCache = { catalog_version: intel.catalog_version, total: 0, facets: { osv_count: 0, kev_count: 0, seed_count: 0, public_count: 0, components: [] }, items: [] };
      }
    }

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

    const cveData = ns.cveCatalogCache || { total: 0, facets: { osv_count: 0, kev_count: 0, seed_count: 0, components: [] }, items: [] };
    const cveFacets = cveData.facets || { osv_count: 0, kev_count: 0, seed_count: 0, components: [] };

    const getFilteredCves = () => {
      const q = (ns.cveSearchQuery || "").trim().toLowerCase();
      return (cveData.items || []).filter((it) => {
        if (ns.cveFilterSource === "kev" && !it.kev_exploited) return false;
        if (ns.cveFilterSource !== "all" && ns.cveFilterSource !== "kev" && it.source !== ns.cveFilterSource) return false;
        if (ns.cveFilterSeverity !== "all" && it.severity !== ns.cveFilterSeverity) return false;
        if (ns.cveFilterComponent !== "all" && it.component !== ns.cveFilterComponent) return false;
        if (q) {
          const hay = `${it.cve_id} ${it.osv_id || ""} ${it.component} ${it.title || ""} ${it.fixed_version || ""} ${it.rationale || ""}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
    };

    const renderCveRowsHtml = (list) => {
      if (!list.length) {
        return `<tr><td colspan="6"><div class="empty-state" style="padding:36px 16px;">当前筛选条件下没有匹配的 CVE 情报记录，试试清空搜索或切换「全部」。</div></td></tr>`;
      }
      return list
        .map((it, idx) => {
          const sm = cveSourceMeta(it.source);
          const pm = cvePatchMeta(it.default_patch_level);
          const pub = it.published_at ? String(it.published_at).slice(0, 10) : "基线";
          const sevCls = it.severity === "critical" ? "pill-critical" : it.severity === "high" ? "pill-warning" : it.severity === "low" ? "pill-safe" : "pill-blue";
          return `
            <tr class="cve-row" data-cve-idx="${idx}">
              <td>
                <div class="mono fw-600" style="font-size:12.5px;">${esc(it.cve_id)}</div>
                <div style="display:flex;gap:5px;flex-wrap:wrap;margin-top:4px;">
                  <span class="cve-source-tag ${sm.cls}">${sm.label}</span>
                  ${it.kev_exploited ? `<span class="fix-kev">在野 KEV</span>` : ""}
                </div>
              </td>
              <td>
                <div style="display:flex;align-items:center;gap:6px;margin-bottom:3px;">
                  <span class="pill pill-neutral mono" style="font-size:11px;">${esc(it.component)}</span>
                  ${it.osv_id ? `<span class="mono text-xs text-muted">${esc(it.osv_id)}</span>` : ""}
                </div>
                <div class="cve-row-title" title="${esc(it.title || "")}">${esc(it.title || "无摘要描述")}</div>
              </td>
              <td>
                <div class="mono fw-600" style="font-size:13px;">${Number(it.cvss || 0).toFixed(1)}</div>
                <span class="pill ${sevCls}" style="margin-top:3px;">${cveSevLabel(it.severity)}</span>
              </td>
              <td>
                <div class="mono text-xs" style="color:var(--emerald);max-width:190px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(it.fixed_version || "")}">${esc(it.fixed_version || "见通告")}</div>
                <div style="margin-top:4px;"><span class="fix-tag ${pm.cls}">${pm.label}</span></div>
              </td>
              <td class="mono text-xs text-muted">${esc(pub)}</td>
              <td onclick="event.stopPropagation()">
                <button type="button" class="btn btn-xs" data-cve-detail-idx="${idx}">详情</button>
              </td>
            </tr>`;
        })
        .join("");
    };

    const renderCveBrowserTab = () => {
      const initialList = getFilteredCves();
      return `
        <div class="panel">
          <div class="cve-toolbar">
            <div class="cve-toolbar-row">
              <div class="cve-filter-group">
                <button type="button" class="filter-pill ${ns.cveFilterSource === "all" ? "active" : ""}" data-csrc="all">全部 (${cveData.total || 0})</button>
                <button type="button" class="filter-pill ${ns.cveFilterSource === "OSV.dev" ? "active" : ""}" data-csrc="OSV.dev">公网 OSV.dev (${cveFacets.osv_count || 0})</button>
                <button type="button" class="filter-pill ${ns.cveFilterSource === "kev" ? "active" : ""}" data-csrc="kev">CISA KEV 在野 (${cveFacets.kev_count || 0})</button>
                <button type="button" class="filter-pill ${ns.cveFilterSource === "OpsShield-Seed" ? "active" : ""}" data-csrc="OpsShield-Seed">出厂基线 (${cveFacets.seed_count || 0})</button>
              </div>
              <span class="text-xs text-muted mono" id="cveResultCount">显示 ${initialList.length} / ${cveData.total || 0} 条</span>
            </div>
            <div class="cve-toolbar-row">
              <div class="cve-filter-group">
                <button type="button" class="filter-pill ${ns.cveFilterSeverity === "all" ? "active" : ""}" data-csev="all">全部等级</button>
                <button type="button" class="filter-pill ${ns.cveFilterSeverity === "critical" ? "active" : ""}" data-csev="critical">严重</button>
                <button type="button" class="filter-pill ${ns.cveFilterSeverity === "high" ? "active" : ""}" data-csev="high">高危</button>
                <button type="button" class="filter-pill ${ns.cveFilterSeverity === "medium" ? "active" : ""}" data-csev="medium">中危</button>
                <select class="select cve-comp-select" id="cveComponentFilter" aria-label="按组件筛选">
                  <option value="all" ${ns.cveFilterComponent === "all" ? "selected" : ""}>全部组件 (${(cveFacets.components || []).length})</option>
                  ${(cveFacets.components || []).map((c) => `<option value="${esc(c)}" ${ns.cveFilterComponent === c ? "selected" : ""}>${esc(c)}</option>`).join("")}
                </select>
              </div>
              <input type="search" class="input cve-search-input" id="cveSearchInput" value="${esc(ns.cveSearchQuery)}" placeholder="搜索 CVE 编号、组件、版本或描述..." />
            </div>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>CVE 编号 / 来源</th>
                  <th>组件与漏洞摘要</th>
                  <th>CVSS / 等级</th>
                  <th>安全修复版本 / 方式</th>
                  <th>发布日期</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody id="cveTableBody">
                ${renderCveRowsHtml(initialList)}
              </tbody>
            </table>
          </div>
        </div>
      `;
    };

    el.innerHTML = `
      <section class="domain-context-banner is-online" data-stagger="0" aria-label="当前处于外网联网端模式">
        <div class="domain-banner-left">
          <div class="domain-banner-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="12" cy="12" r="9"/>
              <path d="M3.6 9h16.8M3.6 15h16.8"/>
              <path d="M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>
            </svg>
          </div>
          <div class="domain-banner-copy">
            <div class="domain-banner-title">
              <span>当前处于：外网联网端</span>
              <span class="domain-banner-chip">联网备包 · 公网情报同步</span>
            </div>
            <p class="domain-banner-desc">此模式仅用于可连公网的备包机（同步 OSV/KEV 漏洞库、碰撞内网脱敏 SBOM 并构建离线总包），不会扫描或修改内网生产主机。</p>
          </div>
        </div>
        <button type="button" class="btn domain-banner-back" onclick="const b=document.getElementById('btnModeOffline'); if(b){b.click();}else{OpsShield.navigate('dashboard');}">
          ← 切回内网离线端
        </button>
      </section>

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
          <div class="intel-metric-box is-clickable" id="metricOpenAllCves" role="button" tabindex="0" title="点击查看全部漏洞规则与公网 CVE 详情">
            <div class="intel-metric-label">有效规则 <span class="intel-metric-hint">查看列表 →</span></div>
            <div class="intel-metric-val">${intel.total_rules} <span class="text-xs text-muted fw-400">OSV ${osvStat.fetched_details || 0}</span></div>
          </div>
          <div class="intel-metric-box is-clickable" id="metricOpenKevCves" role="button" tabindex="0" title="点击筛选查看全部 CISA KEV 在野利用漏洞">
            <div class="intel-metric-label">CISA KEV 在野利用 <span class="intel-metric-hint">查看列表 →</span></div>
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
        <button class="workshop-tab ${ns.workshopTab === "cves" ? "active" : ""}" data-wtab="cves" role="tab" aria-selected="${ns.workshopTab === "cves"}">
          <span>公网 CVE 情报库</span>
          <span class="pill pill-blue mono">${intel.total_rules || 0}</span>
        </button>
      </div>

      <div id="workshopTabBody" data-stagger="3">
        ${ns.workshopTab === "plan2" ? renderPlan2Tab() : ns.workshopTab === "plan1" ? renderPlan1Tab() : ns.workshopTab === "manual" ? renderManualTab() : renderCveBrowserTab()}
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

    // Metric box shortcuts -> jump straight into CVE browser
    const openAllMetric = document.getElementById("metricOpenAllCves");
    if (openAllMetric) {
      const goAll = () => {
        ns.cveFilterSource = "all";
        ns.cveFilterSeverity = "all";
        ns.cveFilterComponent = "all";
        ns.workshopTab = "cves";
        ns.renderWorkshop();
      };
      openAllMetric.onclick = goAll;
      openAllMetric.onkeydown = (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); goAll(); } };
    }
    const openKevMetric = document.getElementById("metricOpenKevCves");
    if (openKevMetric) {
      const goKev = () => {
        ns.cveFilterSource = "kev";
        ns.cveFilterSeverity = "all";
        ns.cveFilterComponent = "all";
        ns.workshopTab = "cves";
        ns.renderWorkshop();
      };
      openKevMetric.onclick = goKev;
      openKevMetric.onkeydown = (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); goKev(); } };
    }

    // Live Public CVE Sync button
    document.getElementById("btnLiveIntelSync").onclick = async () => {
      const btn = document.getElementById("btnLiveIntelSync");
      btn.disabled = true;
      btn.textContent = "正在实时拉取 OSV.dev + CISA KEV...";
      try {
        const res = await ns.api("/api/intel/sync", { method: "POST", body: { max_per_component: 4 } });
        ns.latestSyncResult = res;
        ns.cveCatalogCache = null;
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

    // Tab 4 (Public CVE Browser) live filtering bindings
    if (ns.workshopTab === "cves") {
      let currentShownCves = getFilteredCves();
      const bindCveRowClicks = () => {
        const tbody = document.getElementById("cveTableBody");
        if (!tbody) return;
        tbody.querySelectorAll("[data-cve-idx]").forEach((row) => {
          row.onclick = () => {
            const it = currentShownCves[Number(row.dataset.cveIdx)];
            if (it) ns.openCveDetailDrawer(it);
          };
        });
        tbody.querySelectorAll("[data-cve-detail-idx]").forEach((btn) => {
          btn.onclick = (ev) => {
            ev.stopPropagation();
            const it = currentShownCves[Number(btn.dataset.cveDetailIdx)];
            if (it) ns.openCveDetailDrawer(it);
          };
        });
      };

      const refreshCveTableOnly = () => {
        currentShownCves = getFilteredCves();
        const tbody = document.getElementById("cveTableBody");
        const cntEl = document.getElementById("cveResultCount");
        if (tbody) tbody.innerHTML = renderCveRowsHtml(currentShownCves);
        if (cntEl) cntEl.textContent = `显示 ${currentShownCves.length} / ${cveData.total || 0} 条`;
        bindCveRowClicks();
      };

      bindCveRowClicks();

      el.querySelectorAll("[data-csrc]").forEach((btn) => {
        btn.onclick = () => {
          ns.cveFilterSource = btn.dataset.csrc;
          el.querySelectorAll("[data-csrc]").forEach((b) => b.classList.toggle("active", b === btn));
          refreshCveTableOnly();
        };
      });
      el.querySelectorAll("[data-csev]").forEach((btn) => {
        btn.onclick = () => {
          ns.cveFilterSeverity = btn.dataset.csev;
          el.querySelectorAll("[data-csev]").forEach((b) => b.classList.toggle("active", b === btn));
          refreshCveTableOnly();
        };
      });
      const compSel = document.getElementById("cveComponentFilter");
      if (compSel) {
        compSel.onchange = () => {
          ns.cveFilterComponent = compSel.value;
          refreshCveTableOnly();
        };
      }
      const searchInp = document.getElementById("cveSearchInput");
      if (searchInp) {
        searchInp.oninput = () => {
          ns.cveSearchQuery = searchInp.value;
          refreshCveTableOnly();
        };
      }
    }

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
   * VIEW 5: Simplified 3-Tab Repair & Verification Center (v2.3 UX Overhaul)
   * ========================================================================= */
  ns.preselectedFindingIds = null;
  ns.patcherShowUploadBox = false;
  ns.patcherTab = ns.patcherTab || "open"; // 'open' | 'done' | 'vault'
  ns.patcherHostFilter = ns.patcherHostFilter || "all";
  ns.patcherKindFilter = ns.patcherKindFilter || "all"; // 'all' | 'zero' | 'rolling' | 'window'
  ns.patcherSelectedIds = ns.patcherSelectedIds || null;
  ns.selectedWaveId = ns.selectedWaveId || null;
  ns.selectedFindingId = ns.selectedFindingId || null;

  function patchKind(level) {
    if (level === "L1" || level === "L2") return "zero";
    if (level === "L3") return "rolling";
    return "window";
  }

  function patchKindMeta(level) {
    if (level === "L1" || level === "L2") {
      return { key: "zero", label: "无感热修", desc: "无需重启主机，平滑重载即可生效（预计中断 0 秒）", cls: "tag-zero" };
    }
    if (level === "L3") {
      return { key: "rolling", label: "滚动修复", desc: "先试点 1 台并自动跑通 4 项探针，通过后再放量", cls: "tag-rolling" };
    }
    return { key: "window", label: "需维护窗", desc: "已锁定禁止自动重启，仅支持静默预装，待人工维护窗重启", cls: "tag-window" };
  }

  ns.openPatcherUpload = function () {
    ns.patcherTab = "vault";
    ns.patcherShowUploadBox = true;
    ns.setWorkMode("intranet");
    ns.navigate("patcher");
  };

  ns.jumpToPatch = function (ids) {
    ns.patcherTab = "open";
    ns.preselectedFindingIds = ids;
    if (ids && ids.length) ns.selectedFindingId = ids[0];
    ns.navigate("patcher");
  };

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
    const prevListEl = el.querySelector(".patch-list-col");
    const prevScrollTop = prevListEl && ns._lastPatcherTab === ns.patcherTab ? prevListEl.scrollTop : 0;
    ns._lastPatcherTab = ns.patcherTab;
    const [{ bundles }, { findings: allFindings }, { jobs }] = await Promise.all([
      ns.api("/api/bundles"),
      ns.api("/api/findings"),
      ns.api("/api/patch/jobs"),
    ]);

    allFindings.forEach((f) => {
      ns.findingsById[f.id] = f;
    });

    const openAll = allFindings.filter((f) => f.status === "open" && f.finding_type !== "backport_fixed");
    const doneAll = allFindings.filter((f) => f.status === "patched" || f.status === "pending_reboot");
    const verifiedPassedCnt = doneAll.filter((f) => f.verify_status === "passed").length;
    const zeroCnt = openAll.filter((f) => patchKind(f.patch_level) === "zero").length;

    if (ns.preselectedFindingIds && ns.preselectedFindingIds.length) {
      ns.patcherSelectedIds = new Set(ns.preselectedFindingIds);
      ns.selectedFindingId = ns.preselectedFindingIds[0];
      ns.patcherTab = "open";
      ns.preselectedFindingIds = null;
    } else if (ns.selectedWaveId && openAll.length) {
      const wMap = { wave_1: "zero", wave_2: "rolling", wave_3: "window" };
      if (wMap[ns.selectedWaveId]) {
        ns.patcherKindFilter = wMap[ns.selectedWaveId];
        ns.patcherTab = "open";
      }
      ns.selectedWaveId = null;
    }

    if (!(ns.patcherSelectedIds instanceof Set)) {
      ns.patcherSelectedIds = new Set(openAll.filter((f) => patchKind(f.patch_level) === "zero").map((f) => f.id));
    }
    const validOpenIds = new Set(openAll.map((f) => f.id));
    for (const id of Array.from(ns.patcherSelectedIds)) {
      if (!validOpenIds.has(id)) ns.patcherSelectedIds.delete(id);
    }

    const hostList = [];
    const seenHost = new Set();
    allFindings.forEach((f) => {
      if (!seenHost.has(f.host_id)) {
        seenHost.add(f.host_id);
        hostList.push({ id: f.host_id, name: f.host_name, arch: f.arch });
      }
    });
    if (ns.patcherHostFilter !== "all" && !seenHost.has(Number(ns.patcherHostFilter))) {
      ns.patcherHostFilter = "all";
    }

    const filterItems = (list, applyKind) =>
      list.filter((f) => {
        if (ns.patcherHostFilter !== "all" && f.host_id !== Number(ns.patcherHostFilter)) return false;
        if (applyKind && ns.patcherKindFilter !== "all" && patchKind(f.patch_level) !== ns.patcherKindFilter) return false;
        return true;
      });

    const shownOpen = filterItems(openAll, true);
    const shownDone = filterItems(doneAll, false);
    const activeList = ns.patcherTab === "done" ? shownDone : shownOpen;

    if (!ns.selectedFindingId || !activeList.some((x) => x.id === ns.selectedFindingId)) {
      ns.selectedFindingId = activeList[0] ? activeList[0].id : null;
    }
    const activeFinding = activeList.find((x) => x.id === ns.selectedFindingId) || null;
    let activeBlast = null;
    if (activeFinding) {
      try {
        activeBlast = await ns.api(`/api/intelligence/blast-radius/${activeFinding.id}`);
      } catch (_) {}
    }

    const groupByHost = (list) => {
      const map = new Map();
      list.forEach((f) => {
        if (!map.has(f.host_id)) {
          map.set(f.host_id, { host_id: f.host_id, host_name: f.host_name, arch: f.arch, os_family: f.os_family, items: [] });
        }
        map.get(f.host_id).items.push(f);
      });
      return Array.from(map.values());
    };

    const selectedCount = ns.patcherSelectedIds.size;
    const defaultBundleId = bundles[0] ? bundles[0].id : null;

    const aio = ns.latestAllInOneResult && ns.latestAllInOneResult.three_step_summary ? ns.latestAllInOneResult.three_step_summary : null;
    const allInOneBannerHtml = aio
      ? `<div class="three-step-banner" style="margin-bottom:14px;">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
            <strong style="font-size:13.5px;color:var(--emerald);">二合一离线总包已导入：库→${esc(aio.step1_catalog_version)} · 新发现 ${aio.step2_newly_discovered_count} 项 · ${aio.step3_verified_packages} 包就绪</strong>
            <button class="btn btn-xs" id="btnDismissAioBanner">知道了</button>
          </div>
        </div>`
      : "";

    const renderOpenInspectorHtml = (finding, blast) => {
      if (!finding) {
        return `<div class="empty-state" style="padding:48px 18px;">请在左侧点选一项待修复项查看详情。</div>`;
      }
      const meta = patchKindMeta(finding.patch_level);
      const chain = (blast && blast.chain) || [];
      return `
        <div class="fix-inspector-head">
          <div>
            <div class="fix-inspector-title-row">
              <span class="fix-inspector-comp">${esc(finding.component)}</span>
              <span class="fix-tag ${meta.cls}">${meta.label}</span>
              ${finding.kev_exploited ? `<span class="fix-kev">在野高危</span>` : ""}
            </div>
            <div class="fix-inspector-sub mono">${esc(finding.host_name)} · ${esc(finding.current_version)} → ${esc(finding.target_version)}</div>
          </div>
        </div>

        <div class="fix-summary-banner ${meta.cls}">
          <strong>修复说明：</strong>${esc(meta.desc)}
        </div>

        <div class="fix-inspector-actions">
          <button type="button" class="btn btn-primary btn-magnetic" onclick="OpsShield.runPatchFlow([${finding.id}], '${finding.patch_level === "L4" ? "dry_run" : "canary"}', ${defaultBundleId ?? "null"}, false)">
            ${finding.patch_level === "L4" ? "预演静默预装（不重启）" : "立即修复此项"}
          </button>
          <button type="button" class="btn" onclick="OpsShield.runPatchFlow([${finding.id}], 'dry_run', ${defaultBundleId ?? "null"}, false)">预览脚本</button>
        </div>

        <div class="wb-section" style="margin-top:4px;">
          <div class="wb-section-head">
            <span>影响范围预演</span>
            ${blast ? `<span class="mono text-xs text-muted">快照 ${esc(blast.snapshot_size_est)} · 回滚 ${esc(blast.rollback_eta)}</span>` : ""}
          </div>
          <div class="br-chain">
            ${chain
              .map(
                (n, idx) => `
              <div class="br-node tone-${esc(n.tone || "neutral")}">
                <span class="br-node-label">${esc(n.label)}</span>
                <span class="br-node-val" title="${esc(n.value)}">${esc(n.value)}</span>
              </div>
              ${idx < chain.length - 1 ? `<div class="br-arrow" aria-hidden="true">→</div>` : ""}`
              )
              .join("")}
          </div>
        </div>

        <details class="fix-details">
          <summary>展开漏洞详情与技术依据</summary>
          <div class="fix-details-body">
            <div class="mono text-xs text-muted" style="margin-bottom:6px;">${esc(finding.cve_id)} · CVSS ${finding.cvss} · 策略 ${esc(finding.patch_level)}</div>
            <div class="text-xs text-secondary" style="line-height:1.65;">${esc(finding.reason || "")}</div>
          </div>
        </details>`;
    };

    const renderDoneInspectorHtml = (finding) => {
      if (!finding) {
        return `<div class="empty-state" style="padding:48px 18px;">请在左侧选择一项已修复记录查看验真结果。</div>`;
      }
      const vr = finding.verify_result || {};
      const checks = Array.isArray(vr.checks) ? vr.checks : [];
      const fallbackChecks = [
        { name: "软件包版本核对", status: "PENDING", detail: `${finding.current_version} → ${finding.target_version}` },
        { name: "运行态进程核对", status: "PENDING", detail: "确认未残留旧版动态库映射" },
        { name: "服务与端口健康", status: "PENDING", detail: "确认监听端口与协议正常" },
        { name: "零重启合规确认", status: "PASS", detail: "未触发任何自动重启指令" },
      ];
      const shownChecks = checks.length ? checks.slice(0, 4) : fallbackChecks;
      return `
        <div class="fix-inspector-head">
          <div>
            <div class="fix-inspector-title-row">
              <span class="fix-inspector-comp">${esc(finding.component)}</span>
              ${ns.verifyBadge(finding.verify_status)}
            </div>
            <div class="fix-inspector-sub mono">${esc(finding.host_name)} · ${esc(finding.cve_id)} · ${esc(finding.current_version)} → ${esc(finding.target_version)}</div>
          </div>
        </div>

        <div class="fix-inspector-actions">
          <button type="button" class="btn btn-primary" id="btnWbAutoProbe" data-fid="${finding.id}">一键自动验真</button>
          <button type="button" class="btn" onclick="OpsShield.openVerifyModal(${finding.id}, () => OpsShield.renderPatcher())">人工签收 / 填备注</button>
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

        ${
          finding.verify_note
            ? `<div class="fix-summary-banner tag-zero" style="margin-top:4px;"><strong>人工备注：</strong>${esc(finding.verify_note)}</div>`
            : ""
        }`;
    };

    const getKittyTipForFinding = (finding, tab) => {
      if (!finding) return "点选左侧任意修复项，我会陪你一起看影响范围～";
      if (tab === "done") return `${finding.component} 已处理好啦，点「一键自动验真」确认一下吧～`;
      if (finding.patch_level === "L1") return `${finding.component} 可以无感热修，业务 0 中断喔～`;
      if (finding.patch_level === "L4") return `${finding.component} 需要维护窗人工重启，已锁定禁止自动重启！`;
      return `已选中 ${finding.component}，建议先看一眼影响范围再滚动修复～`;
    };

    const renderKittyCardHtml = (tipText) => `
      <div class="kitty-stage-card" id="kittyStageCard">
        <div class="kitty-stage-head">
          <div class="kitty-stage-title">
            <span class="kitty-stage-name">Hello Kitty</span>
            <span class="kitty-stage-badge">3D 伴侣</span>
            <span class="kitty-stage-hint">可拖动 360° 旋转</span>
          </div>
          <div class="kitty-stage-actions">
            <button type="button" class="btn btn-xs" id="btnKittyGreet">打招呼</button>
            <button type="button" class="btn btn-xs" id="btnKittyPlay">暂停</button>
            <button type="button" class="btn btn-xs" id="btnKittyReset">重置</button>
          </div>
        </div>
        <div class="kitty-canvas-wrap" id="kittyCanvasWrap"></div>
        <div class="kitty-tip-bar">
          <span class="kitty-tip-dot" aria-hidden="true"></span>
          <span id="kittyTipText">${esc(tipText)}</span>
        </div>
      </div>
    `;

    const renderOpenTab = () => {
      const groups = groupByHost(shownOpen);
      const isAllChecked = shownOpen.length > 0 && shownOpen.every((f) => ns.patcherSelectedIds.has(f.id));

      return `
        <div class="patch-toolbar">
          <div class="patch-filters">
            <select class="select patch-host-select" id="patchHostFilter" aria-label="按主机筛选">
              <option value="all" ${ns.patcherHostFilter === "all" ? "selected" : ""}>全部主机 (${hostList.length} 台)</option>
              ${hostList.map((h) => `<option value="${h.id}" ${Number(ns.patcherHostFilter) === h.id ? "selected" : ""}>${esc(h.name)} (${h.arch === "aarch64" ? "ARM64" : "x64"})</option>`).join("")}
            </select>
            <div class="filter-pills">
              <button type="button" class="filter-pill ${ns.patcherKindFilter === "all" ? "active" : ""}" data-pk="all">全部 (${openAll.length})</button>
              <button type="button" class="filter-pill ${ns.patcherKindFilter === "zero" ? "active" : ""}" data-pk="zero">无感热修 (${zeroCnt})</button>
              <button type="button" class="filter-pill ${ns.patcherKindFilter === "rolling" ? "active" : ""}" data-pk="rolling">滚动修复 (${openAll.filter((f) => patchKind(f.patch_level) === "rolling").length})</button>
              <button type="button" class="filter-pill ${ns.patcherKindFilter === "window" ? "active" : ""}" data-pk="window">需维护窗 (${openAll.filter((f) => patchKind(f.patch_level) === "window").length})</button>
            </div>
          </div>
          <label class="patch-check-all">
            <input type="checkbox" id="chkSelectShown" ${isAllChecked ? "checked" : ""} />
            <span>全选当前 (${shownOpen.length})</span>
          </label>
        </div>

        <div class="patch-split">
          <div class="patch-list-col">
            ${
              groups.length
                ? groups
                    .map((g) => {
                      const hostAllChecked = g.items.every((it) => ns.patcherSelectedIds.has(it.id));
                      return `
                      <div class="host-group">
                        <div class="host-group-head">
                          <label class="host-group-label" title="勾选该主机下全部修复项">
                            <input type="checkbox" class="host-group-cb" data-host-group="${g.host_id}" ${hostAllChecked ? "checked" : ""} />
                            <span class="host-group-name">${esc(g.host_name)}</span>
                            <span class="host-group-arch mono">${g.arch === "aarch64" ? "ARM64" : "x64"}</span>
                          </label>
                          <span class="text-xs text-muted">${g.items.length} 项待修</span>
                        </div>
                        <div class="host-group-items">
                          ${g.items
                            .map((f) => {
                              const km = patchKindMeta(f.patch_level);
                              const active = activeFinding && f.id === activeFinding.id;
                              const checked = ns.patcherSelectedIds.has(f.id);
                              return `
                              <div class="fix-card ${active ? "active" : ""}" data-select-finding="${f.id}" role="button" tabindex="0">
                                <label class="fix-card-cb" onclick="event.stopPropagation()">
                                  <input type="checkbox" class="patch-finding-cb" value="${f.id}" ${checked ? "checked" : ""} />
                                </label>
                                <div class="fix-card-body">
                                  <div class="fix-card-top">
                                    <span class="fix-card-comp">${esc(f.component)}</span>
                                    <span class="fix-tag ${km.cls}">${km.label}</span>
                                  </div>
                                  <div class="fix-card-ver mono">${esc(f.current_version)} → ${esc(f.target_version)}</div>
                                  <div class="fix-card-meta">
                                    <span class="mono">${esc(f.cve_id)}</span>
                                    ${f.kev_exploited ? `<span class="fix-kev">在野高危</span>` : ""}
                                    <span>${f.severity === "critical" ? "严重" : f.severity === "high" ? "高危" : "中危"}</span>
                                  </div>
                                </div>
                              </div>`;
                            })
                            .join("")}
                        </div>
                      </div>`;
                    })
                    .join("")
                : `<div class="empty-state" style="padding:36px 18px;">
                    ${openAll.length ? "当前筛选条件下没有待修复项，试试切换「全部」。" : "所有待修复漏洞均已处置完成，请前往「已修复 · 待验真」逐项核验！"}
                  </div>`
            }
          </div>

          <div class="patch-right-col">
            <div class="patch-inspector" id="patchInspector">
              ${renderOpenInspectorHtml(activeFinding, activeBlast)}
            </div>
            ${renderKittyCardHtml(getKittyTipForFinding(activeFinding, "open"))}
          </div>
        </div>
      `;
    };

    const renderDoneTab = () => {
      const groups = groupByHost(shownDone);

      return `
        <div class="patch-toolbar">
          <div class="patch-filters">
            <select class="select patch-host-select" id="patchHostFilter" aria-label="按主机筛选">
              <option value="all" ${ns.patcherHostFilter === "all" ? "selected" : ""}>全部主机 (${hostList.length} 台)</option>
              ${hostList.map((h) => `<option value="${h.id}" ${Number(ns.patcherHostFilter) === h.id ? "selected" : ""}>${esc(h.name)}</option>`).join("")}
            </select>
            <span class="text-xs text-secondary">已验真通过 <strong class="mono" style="color:var(--emerald);">${verifiedPassedCnt}</strong> / ${doneAll.length} 项</span>
          </div>
          <button type="button" class="btn btn-sm" onclick="OpsShield.navigate('rollback')">查看回滚快照与报告 →</button>
        </div>

        <div class="patch-split" id="remediatedVerifyPanel">
          <div class="patch-list-col">
            ${
              groups.length
                ? groups
                    .map(
                      (g) => `
                    <div class="host-group">
                      <div class="host-group-head">
                        <span class="host-group-name">${esc(g.host_name)}</span>
                        <span class="host-group-arch mono">${g.items.length} 项</span>
                      </div>
                      <div class="host-group-items">
                        ${g.items
                          .map((f) => {
                            const active = activeFinding && f.id === activeFinding.id;
                            return `
                            <div class="fix-card ${active ? "active" : ""}" data-select-finding="${f.id}" role="button" tabindex="0">
                              <div class="fix-card-body">
                                <div class="fix-card-top">
                                  <span class="fix-card-comp">${esc(f.component)}</span>
                                  ${ns.verifyBadge(f.verify_status)}
                                </div>
                                <div class="fix-card-ver mono">${esc(f.current_version)} → ${esc(f.target_version)}</div>
                                <div class="fix-card-meta">
                                  <span class="mono">${esc(f.cve_id)}</span>
                                  <span>${f.status === "pending_reboot" ? "待人工重启" : "已处置"}</span>
                                </div>
                              </div>
                            </div>`;
                          })
                          .join("")}
                      </div>
                    </div>`
                    )
                    .join("")
                : `<div class="empty-state" style="padding:36px 18px;">暂无已修复项。在「待修复」页完成热修后，会在这里逐项显示验真证据。</div>`
            }
          </div>

          <div class="patch-right-col">
            <div class="patch-inspector" id="patchInspector">
              ${renderDoneInspectorHtml(activeFinding)}
            </div>
            ${renderKittyCardHtml(getKittyTipForFinding(activeFinding, "done"))}
          </div>
        </div>
      `;
    };

    const renderVaultTab = () => `
      <div class="panel" style="margin-bottom:16px;">
        <div class="panel-header">
          <h2 class="panel-title">离线升级包 (${bundles.length} 份已验签)</h2>
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <select class="select" id="activeBundleSelect" style="width:auto;min-width:220px;">
              <option value="">自动匹配最新离线包</option>
              ${bundles.map((b, i) => `<option value="${b.id}" ${i === 0 ? "selected" : ""}>#${b.id} ${esc(b.name)} (匹配 ${b.live_matched_findings_count} 项)</option>`).join("")}
            </select>
            <button type="button" class="btn btn-sm btn-primary" id="btnToggleUploadBox">${ns.patcherShowUploadBox || bundles.length === 0 ? "收起上传区" : "导入离线包 / 二合一包"}</button>
          </div>
        </div>
        <div class="panel-body">
          <div id="uploadArtifactBox" class="dropzone ${ns.patcherShowUploadBox || bundles.length === 0 ? "" : "hidden"}" style="margin-bottom:14px;">
            <div class="fw-600" style="margin-bottom:6px;">拖拽或选择二合一离线总包 (.zip) / 标准补丁包 (.zip) / 单个安装包 (.rpm / .deb / .msu)</div>
            <div class="text-xs text-muted" style="margin-bottom:10px;">若为二合一总包，导入后会自动完成「升库 → 重算漏洞 → 补丁配对」。</div>
            <div style="display:flex;justify-content:center;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px;">
              <label class="btn btn-sm" style="cursor:pointer;">
                选择文件
                <input type="file" id="artifactFileInput" accept=".zip,.rpm,.deb,.msu,.gz,.tgz,.xz" class="hidden" />
              </label>
              <span class="text-xs text-secondary mono" id="artifactFileLabel">未选择文件（支持直接拖拽）</span>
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
              <input class="input" id="upComp" style="width:140px;" placeholder="组件名(选填)" />
            </div>
            <button type="button" class="btn btn-primary btn-sm" id="btnDoUploadArtifact">校验 SHA256 并导入</button>
            <div id="uploadArtifactFeedback" style="margin-top:10px;text-align:left;"></div>
          </div>

          ${
            bundles.length
              ? `<div class="table-wrap"><table class="data-table">
                  <thead><tr><th>离线包名称</th><th>SHA256</th><th>覆盖包数</th><th>匹配漏洞</th><th>时间</th><th>操作</th></tr></thead>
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
                          <td><span class="pill pill-safe">已验签</span> <span class="mono text-xs">${esc(b.sha256.slice(0, 10))}</span></td>
                          <td class="text-xs">${b.total_items} 包</td>
                          <td><span class="pill ${b.live_matched_findings_count > 0 ? "pill-blue" : "pill-neutral"}">${b.live_matched_findings_count} 项</span></td>
                          <td class="mono text-xs">${esc(b.created_at)}</td>
                          <td>
                            <div style="display:flex;gap:6px;">
                              <a class="btn btn-xs" href="/api/bundles/${b.id}/download">下载</a>
                              <button type="button" class="btn btn-xs btn-danger-outline" onclick="OpsShield.deleteBundle(${b.id})">删除</button>
                            </div>
                          </td>
                        </tr>`
                      )
                      .join("")}
                  </tbody>
                </table></div>`
              : `<div class="empty-state" style="padding:18px;">暂无离线升级包，可从上方拖入二合一总包 (.zip)。</div>`
          }
        </div>
      </div>

      <div class="panel">
        <div class="panel-header">
          <h2 class="panel-title">修复任务记录 (${jobs.length})</h2>
          <button type="button" class="btn btn-xs" id="btnSimProbeFail" ${openAll.length ? "" : "disabled"}>探针异常自动回滚演练</button>
        </div>
        <div class="table-wrap">
          ${
            jobs.length
              ? `<table class="data-table">
                  <thead><tr><th>任务名称</th><th>模式</th><th>涉及项</th><th>状态</th><th>时间</th><th>详情</th></tr></thead>
                  <tbody>
                    ${jobs
                      .slice(0, 10)
                      .map(
                        (j) => `<tr>
                          <td class="fw-600">${esc(j.name)}</td>
                          <td><span class="pill pill-neutral">${esc(j.mode)}</span></td>
                          <td class="mono">${j.finding_ids.length} 项 / ${j.host_ids.length} 台</td>
                          <td>${ns.statusBadge(j.status)}</td>
                          <td class="mono text-xs">${esc(j.started_at)}</td>
                          <td><button type="button" class="btn btn-xs" onclick="OpsShield.inspectPatchJob(${j.id})">查看脚本</button></td>
                        </tr>`
                      )
                      .join("")}
                  </tbody>
                </table>`
              : `<div class="empty-state" style="padding:18px;">暂无执行记录。</div>`
          }
        </div>
      </div>
    `;

    el.innerHTML = `
      <div class="view-header" data-stagger="0">
        <div class="view-header-copy">
          <h1 class="view-title">修复中心</h1>
          <p class="view-desc">待修 <strong>${openAll.length}</strong> 项（可无感热修 <strong>${zeroCnt}</strong> 项）· 已验真 <strong>${verifiedPassedCnt} / ${doneAll.length}</strong> 项 · 离线包 ${bundles.length} 份就绪</p>
        </div>
        <div class="view-actions">
          <button type="button" class="btn" id="btnGoVault">导入离线包 (${bundles.length})</button>
          <button type="button" class="btn" id="btnDryRun" ${selectedCount ? "" : "disabled"}>预览脚本</button>
          <button type="button" class="btn btn-primary btn-magnetic" id="btnRunSelected" ${selectedCount ? "" : "disabled"}>一键修复选中项 (${selectedCount})</button>
        </div>
      </div>

      ${allInOneBannerHtml}

      <div class="discover-subnav" role="tablist" aria-label="修复中心视图" data-stagger="1">
        <button type="button" class="discover-tab ${ns.patcherTab === "open" ? "active" : ""}" data-ptab="open">待修复 (${openAll.length})</button>
        <button type="button" class="discover-tab ${ns.patcherTab === "done" ? "active" : ""}" data-ptab="done">已修复 · 待验真 (${doneAll.length})</button>
        <button type="button" class="discover-tab ${ns.patcherTab === "vault" ? "active" : ""}" data-ptab="vault">离线包与记录 (${bundles.length})</button>
      </div>

      <div data-stagger="2">
        ${ns.patcherTab === "done" ? renderDoneTab() : ns.patcherTab === "vault" ? renderVaultTab() : renderOpenTab()}
      </div>
    `;

    const syncSelectedButtons = () => {
      const n = ns.patcherSelectedIds.size;
      const runBtn = document.getElementById("btnRunSelected");
      const dryBtn = document.getElementById("btnDryRun");
      if (runBtn) {
        runBtn.textContent = `一键修复选中项 (${n})`;
        runBtn.disabled = n === 0;
      }
      if (dryBtn) dryBtn.disabled = n === 0;
      const selAll = document.getElementById("chkSelectShown");
      if (selAll) selAll.checked = shownOpen.length > 0 && shownOpen.every((f) => ns.patcherSelectedIds.has(f.id));
      el.querySelectorAll(".host-group-cb").forEach((hcb) => {
        const hid = Number(hcb.dataset.hostGroup);
        const hItems = shownOpen.filter((f) => f.host_id === hid);
        hcb.checked = hItems.length > 0 && hItems.every((f) => ns.patcherSelectedIds.has(f.id));
      });
    };

    el.querySelectorAll("[data-ptab]").forEach((btn) => {
      btn.onclick = () => {
        ns.patcherTab = btn.dataset.ptab;
        ns.selectedFindingId = null;
        ns.renderPatcher();
      };
    });
    const goVault = document.getElementById("btnGoVault");
    if (goVault) {
      goVault.onclick = () => {
        ns.patcherTab = "vault";
        ns.patcherShowUploadBox = true;
        ns.renderPatcher();
      };
    }

    const dismissAio = document.getElementById("btnDismissAioBanner");
    if (dismissAio) {
      dismissAio.onclick = () => {
        ns.latestAllInOneResult = null;
        ns.renderPatcher();
      };
    }

    const dryBtn = document.getElementById("btnDryRun");
    if (dryBtn) dryBtn.onclick = () => ns.runPatchFlow(Array.from(ns.patcherSelectedIds), "dry_run", defaultBundleId, false);
    const runBtn = document.getElementById("btnRunSelected");
    if (runBtn) {
      runBtn.onclick = () => {
        const ids = Array.from(ns.patcherSelectedIds);
        if (!ids.length) return ns.toast("请先勾选至少一项待修复项", "warning");
        ns.runPatchFlow(ids, ids.length === 1 ? "canary" : "batch", defaultBundleId, false);
      };
    }

    const hostSel = document.getElementById("patchHostFilter");
    if (hostSel) {
      hostSel.onchange = () => {
        ns.patcherHostFilter = hostSel.value;
        ns.selectedFindingId = null;
        ns.renderPatcher();
      };
    }
    el.querySelectorAll("[data-pk]").forEach((btn) => {
      btn.onclick = () => {
        ns.patcherKindFilter = btn.dataset.pk;
        ns.selectedFindingId = null;
        ns.renderPatcher();
      };
    });

    el.querySelectorAll(".patch-finding-cb").forEach((cb) => {
      cb.onchange = () => {
        const id = Number(cb.value);
        if (cb.checked) ns.patcherSelectedIds.add(id);
        else ns.patcherSelectedIds.delete(id);
        syncSelectedButtons();
      };
    });
    el.querySelectorAll(".host-group-cb").forEach((hcb) => {
      hcb.onchange = () => {
        const hid = Number(hcb.dataset.hostGroup);
        shownOpen
          .filter((f) => f.host_id === hid)
          .forEach((f) => {
            if (hcb.checked) ns.patcherSelectedIds.add(f.id);
            else ns.patcherSelectedIds.delete(f.id);
          });
        el.querySelectorAll(".patch-finding-cb").forEach((cb) => {
          cb.checked = ns.patcherSelectedIds.has(Number(cb.value));
        });
        syncSelectedButtons();
      };
    });
    const chkAll = document.getElementById("chkSelectShown");
    if (chkAll) {
      chkAll.onchange = () => {
        shownOpen.forEach((f) => {
          if (chkAll.checked) ns.patcherSelectedIds.add(f.id);
          else ns.patcherSelectedIds.delete(f.id);
        });
        el.querySelectorAll(".patch-finding-cb").forEach((cb) => {
          cb.checked = ns.patcherSelectedIds.has(Number(cb.value));
        });
        syncSelectedButtons();
      };
    }

    // Restore scroll position on full re-renders (never jump back to top!)
    const newListEl = el.querySelector(".patch-list-col");
    if (newListEl && prevScrollTop > 0) {
      newListEl.scrollTop = prevScrollTop;
    }

    const bindAutoProbeBtn = () => {
      const wbAuto = document.getElementById("btnWbAutoProbe");
      if (!wbAuto) return;
      wbAuto.onclick = async () => {
        const fid = Number(wbAuto.dataset.fid);
        wbAuto.disabled = true;
        wbAuto.textContent = "自动验真中...";
        try {
          await ns.api(`/api/findings/${fid}/verify`, {
            method: "POST",
            body: { mode: "auto_probe", verified_by: "opsadmin" },
          });
          ns.toast("4 项独立探针自动验真已完成", "success");
          ns.renderPatcher();
        } catch (e) {
          ns.toast(e.message, "error");
          wbAuto.disabled = false;
          wbAuto.textContent = "一键自动验真";
        }
      };
    };

    // Mount or unmount interactive 3D Hello Kitty companion
    const kittyWrap = document.getElementById("kittyCanvasWrap");
    if (kittyWrap && ns.kittyStage && typeof ns.kittyStage.mount === "function") {
      ns.kittyStage.mount(kittyWrap, getKittyTipForFinding(activeFinding, ns.patcherTab));
      const gBtn = document.getElementById("btnKittyGreet");
      if (gBtn) gBtn.onclick = () => ns.kittyStage.pulseGreet("嗨～今天也要稳稳零中断修复呀！");
      const pBtn = document.getElementById("btnKittyPlay");
      if (pBtn) pBtn.onclick = () => ns.kittyStage.togglePlay();
      const rBtn = document.getElementById("btnKittyReset");
      if (rBtn) rBtn.onclick = () => ns.kittyStage.resetView();
    } else if (ns.kittyStage && typeof ns.kittyStage.unmount === "function") {
      ns.kittyStage.unmount();
    }

    // In-place selection handler: updates ONLY #patchInspector — ZERO scroll jump!
    let selectSeq = 0;
    el.querySelectorAll("[data-select-finding]").forEach((card) => {
      card.onclick = async () => {
        const fid = Number(card.dataset.selectFinding);
        const found = activeList.find((x) => x.id === fid);
        if (!found) return;
        ns.selectedFindingId = fid;
        el.querySelectorAll(".fix-card[data-select-finding]").forEach((c) => {
          c.classList.toggle("active", Number(c.dataset.selectFinding) === fid);
        });

        const inspector = document.getElementById("patchInspector");
        if (!inspector) return;

        if (ns.kittyStage && typeof ns.kittyStage.pulseGreet === "function") {
          ns.kittyStage.pulseGreet(getKittyTipForFinding(found, ns.patcherTab));
        }

        if (ns.patcherTab === "done") {
          inspector.innerHTML = renderDoneInspectorHtml(found);
          bindAutoProbeBtn();
          return;
        }

        const mySeq = ++selectSeq;
        inspector.classList.add("is-updating");
        let blast = null;
        try {
          blast = await ns.api(`/api/intelligence/blast-radius/${fid}`);
        } catch (_) {}
        if (mySeq !== selectSeq) return;
        inspector.innerHTML = renderOpenInspectorHtml(found, blast);
        inspector.classList.remove("is-updating");
      };
    });

    bindAutoProbeBtn();

    const togUp = document.getElementById("btnToggleUploadBox");
    if (togUp) {
      togUp.onclick = () => {
        const box = document.getElementById("uploadArtifactBox");
        const nowHidden = box.classList.toggle("hidden");
        ns.patcherShowUploadBox = !nowHidden;
        togUp.textContent = ns.patcherShowUploadBox ? "收起上传区" : "导入离线包 / 二合一包";
      };
    }
    const simBtn = document.getElementById("btnSimProbeFail");
    if (simBtn) {
      simBtn.onclick = () => ns.runPatchFlow(openAll.slice(0, 2).map((x) => x.id), "batch", defaultBundleId, true);
    }

    let selectedArtifactFile = null;
    const dropzone = document.getElementById("uploadArtifactBox");
    const fileInput = document.getElementById("artifactFileInput");
    const fileLabel = document.getElementById("artifactFileLabel");
    const singleFields = document.getElementById("singlePkgFields");
    const feedbackEl = document.getElementById("uploadArtifactFeedback");

    const formatBytes = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(2)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);
    const applySelectedArtifact = (file) => {
      selectedArtifactFile = file || null;
      if (feedbackEl) feedbackEl.innerHTML = "";
      if (!file) {
        if (fileLabel) fileLabel.textContent = "未选择文件（支持直接拖拽）";
        if (singleFields) singleFields.classList.add("hidden");
        return;
      }
      const isZip = file.name.toLowerCase().endsWith(".zip");
      if (fileLabel) fileLabel.textContent = `${file.name} (${formatBytes(file.size)})`;
      if (singleFields) singleFields.classList.toggle("hidden", isZip);
      if (feedbackEl) {
        feedbackEl.innerHTML = isZip
          ? `<div class="alert-strip info" style="margin-bottom:0;">已识别 .zip 离线包：若为二合一总包，将自动执行「升库 → 重算 → 补丁配对」。</div>`
          : `<div class="alert-strip info" style="margin-bottom:0;">已识别单个安装包：请确认操作系统与 CPU 架构后导入。</div>`;
      }
    };
    if (fileInput) fileInput.onchange = () => applySelectedArtifact(fileInput.files[0]);
    if (dropzone) {
      ["dragenter", "dragover"].forEach((evt) =>
        dropzone.addEventListener(evt, (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          dropzone.classList.add("dragover");
        })
      );
      ["dragleave", "drop"].forEach((evt) =>
        dropzone.addEventListener(evt, (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          dropzone.classList.remove("dragover");
        })
      );
      dropzone.addEventListener("drop", (ev) => {
        if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length) {
          applySelectedArtifact(ev.dataTransfer.files[0]);
        }
      });
    }
    const doUp = document.getElementById("btnDoUploadArtifact");
    if (doUp) {
      doUp.onclick = async () => {
        const file = selectedArtifactFile || (fileInput && fileInput.files && fileInput.files[0]);
        if (!file) {
          if (feedbackEl) feedbackEl.innerHTML = `<div class="alert-strip warning" style="margin-bottom:0;">请先选择或拖拽要上传的离线包文件。</div>`;
          return ns.toast("请先选择离线包文件", "warning");
        }
        const fd = new FormData();
        fd.append("file", file);
        fd.append("os_family", document.getElementById("upOs").value);
        fd.append("arch", document.getElementById("upArch").value);
        fd.append("component", document.getElementById("upComp").value);
        doUp.disabled = true;
        doUp.textContent = "验签导入中...";
        try {
          const res = await ns.api("/api/bundles/upload", { method: "POST", body: fd });
          ns.patcherShowUploadBox = false;
          if (res.bundle_type === "all_in_one" && res.three_step_summary) {
            ns.latestAllInOneResult = res;
            ns.patcherTab = "open";
            ns.toast(`二合一总包导入完成：新发现 ${res.three_step_summary.step2_newly_discovered_count} 项漏洞`, "success");
            await ns.refreshIntelStatus();
          } else {
            ns.toast(`离线包验签成功：匹配 ${res.matched_findings_count} 项漏洞`, "success");
          }
          await ns.refreshBadgesOnly();
          ns.renderPatcher();
        } catch (e) {
          if (feedbackEl) feedbackEl.innerHTML = `<div class="alert-strip danger" style="margin-bottom:0;"><strong>导入失败：</strong>${esc(e.message)}</div>`;
          ns.toast(e.message, "error");
          doUp.disabled = false;
          doUp.textContent = "校验 SHA256 并导入";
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
