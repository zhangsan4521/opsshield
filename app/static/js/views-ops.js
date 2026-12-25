/* Views 4-6: Online Smart Package Workshop, Zero-Downtime Patch Center, Rollback & Audit */
window.OpsShield = window.OpsShield || {};

(function (ns) {
  const esc = ns.escapeHtml;

  /* =========================================================================
   * VIEW 4: Online Smart Package Workshop
   * ========================================================================= */
  ns.workshopResolved = [];

  ns.renderWorkshop = async function () {
    const el = document.getElementById("viewContainer");

    if (!ns.workshopResolved.length) {
      try {
        const res = await ns.api("/api/workshop/resolve", {
          method: "POST",
          body: ns.latestManifest ? { manifest: ns.latestManifest } : { from_current_scan: true },
        });
        ns.workshopResolved = res.resolved_packages || [];
      } catch (_) {}
    }

    el.innerHTML = `
      <div class="view-header">
        <div>
          <h1 class="view-title">联网智能批量备包工坊</h1>
          <p class="view-desc">遵循「同 LTS 分支优先 + 二次漏洞反查 0 高危 + OS 官方源优先 + 严格架构匹配」自动解析最佳稳定版并构建带 SHA256 签名的标准离线升级包 (.zip)。</p>
        </div>
        <div class="view-actions">
          <button class="btn" id="btnLoadCurrentScan">一键载入当前内网扫描待修清单</button>
          <label class="btn" style="cursor:pointer;">
            导入需求清单 JSON
            <input type="file" id="manifestUploadInput" accept=".json" class="hidden" />
          </label>
        </div>
      </div>

      <!-- Dual Entry: Manual Picker + Batch Build Controls -->
      <div class="grid-2" style="margin-bottom:18px;">
        <div class="panel">
          <div class="panel-header"><h2 class="panel-title">手动选型检索最佳无漏洞稳定版</h2></div>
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

        <div class="panel">
          <div class="panel-header"><h2 class="panel-title">构建标准离线升级包 (.zip)</h2></div>
          <div class="panel-body">
            <div class="form-field" style="margin-bottom:10px;">
              <label class="form-label">离线包批次名称</label>
              <input class="input" id="bundleNameInput" placeholder="例如：202612_全架构季度安全热修包" />
            </div>
            <div style="display:flex;flex-direction:column;gap:7px;margin-bottom:14px;font-size:12.5px;">
              <label style="display:flex;align-items:center;gap:7px;cursor:pointer;">
                <input type="checkbox" id="chkVerifyOnline" checked />
                <span>联网实时探测官方安全源可达性（若镜像不可达自动优雅降级生成标准结构离线包）</span>
              </label>
              <label style="display:flex;align-items:center;gap:7px;cursor:pointer;">
                <input type="checkbox" id="chkDeliverOffline" checked />
                <span>构建完成后直接投递到本机离线制品库（同机演练推荐开启）</span>
              </label>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              <button class="btn btn-primary" id="btnBuildBundle">联网校验官方源 & 构建 .zip 离线包 (${ns.workshopResolved.length})</button>
              <button class="btn" id="btnClearWorkshop">清空清单</button>
            </div>
          </div>
        </div>
      </div>

      <!-- Last Built Bundle Result Banner -->
      <div id="workshopBuildResult"></div>

      <!-- Transparent Decision Cards -->
      <div class="panel">
        <div class="panel-header">
          <h2 class="panel-title">智能选包决策透明化清单 (${ns.workshopResolved.length} 组去重包)</h2>
          <span class="text-xs text-muted">每组均附带同主版兼容评估、二次 CVE 反查结果与关联依赖链</span>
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
              : `<div class="empty-state">备包清单为空。可点击右上角「一键载入当前内网扫描待修清单」或左侧手动选型添加。</div>`
          }
        </div>
      </div>
    `;

    document.getElementById("btnLoadCurrentScan").onclick = async () => {
      const res = await ns.api("/api/workshop/resolve", { method: "POST", body: { from_current_scan: true } });
      ns.workshopResolved = res.resolved_packages || [];
      ns.toast(`已从当前扫描结果载入并去重 ${ns.workshopResolved.length} 组最佳升级包`, "success");
      ns.renderWorkshop();
    };

    document.getElementById("manifestUploadInput").onchange = async (ev) => {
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

    document.getElementById("btnManualResolve").onclick = async () => {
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

    document.getElementById("btnClearWorkshop").onclick = () => {
      ns.workshopResolved = [];
      ns.renderWorkshop();
    };

    document.getElementById("btnBuildBundle").onclick = async () => {
      if (!ns.workshopResolved.length) return ns.toast("请先载入或添加待备包组件", "warning");
      const btn = document.getElementById("btnBuildBundle");
      btn.disabled = true;
      btn.textContent = "正在探测官方源并打包 SHA256 离线制品...";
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
        box.innerHTML = `
          <div class="alert-strip success" style="justify-content:space-between;align-items:center;flex-wrap:wrap;">
            <div>
              <strong>标准离线升级包构建完成：${esc(res.filename)}</strong><br/>
              SHA256: <span class="mono">${esc(res.sha256.slice(0, 32))}...</span> · 含 ${res.total_items} 个主包 · 匹配当前内网 ${res.matched_findings_count} 项漏洞
            </div>
            <div style="display:flex;gap:8px;">
              ${res.id ? `<a class="btn btn-sm" href="/api/bundles/${res.id}/download">下载 .zip 离线包</a>` : ""}
              <button class="btn btn-sm btn-primary" onclick="OpsShield.setWorkMode('intranet');OpsShield.navigate('patcher')">前往离线热修复流水线</button>
            </div>
          </div>`;
        ns.refreshBadgesOnly();
      } catch (e) {
        ns.toast(e.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = `联网校验官方源 & 构建 .zip 离线包 (${ns.workshopResolved.length})`;
      }
    };
  };

  ns.removeWorkshopItem = function (idx) {
    ns.workshopResolved.splice(idx, 1);
    ns.renderWorkshop();
  };

  /* =========================================================================
   * VIEW 5: Zero-Downtime Patch Orchestration Center
   * ========================================================================= */
  ns.preselectedFindingIds = null;

  ns.jumpToPatch = function (ids) {
    ns.preselectedFindingIds = ids;
    ns.navigate("patcher");
  };

  ns.renderPatcher = async function () {
    const el = document.getElementById("viewContainer");
    const [{ bundles }, { findings }, { jobs }] = await Promise.all([
      ns.api("/api/bundles"),
      ns.api("/api/findings?status=open"),
      ns.api("/api/patch/jobs"),
    ]);

    const levelCnt = { L1: 0, L2: 0, L3: 0, L4: 0 };
    findings.forEach((f) => {
      if (levelCnt[f.patch_level] !== undefined) levelCnt[f.patch_level]++;
    });

    const preIds = ns.preselectedFindingIds;
    ns.preselectedFindingIds = null;

    el.innerHTML = `
      <div class="view-header">
        <div>
          <h1 class="view-title">离线升级编排与平滑热修复流水线</h1>
          <p class="view-desc">离线包上传即做 SHA256 完整性验签与资产匹配；按 L1–L4 自动编排热切策略，支持 Dry-Run 干跑、灰度执行与探针异常自动回滚。</p>
        </div>
        <div class="view-actions">
          <button class="btn" id="btnDryRun">干跑预演 (Dry-Run)</button>
          <button class="btn btn-amber-outline" id="btnSimProbeFail" title="演示业务探针异常时如何秒级自动回滚保护业务">模拟探针失败自动回滚</button>
          <button class="btn btn-emerald" id="btnRunCanary">单机灰度执行 (Canary)</button>
          <button class="btn btn-primary" id="btnRunBatch">全量批次热修复</button>
        </div>
      </div>

      <!-- L1-L4 Tiered Strategy Lanes -->
      <section class="lane-grid">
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
      <div class="panel" style="margin-bottom:18px;">
        <div class="panel-header">
          <h2 class="panel-title">离线制品库 (${bundles.length} 份已验签升级包)</h2>
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <select class="select" id="activeBundleSelect" style="width:auto;min-width:240px;">
              <option value="">自动匹配最新离线包 / 仅内存重载</option>
              ${bundles.map((b, i) => `<option value="${b.id}" ${i === 0 ? "selected" : ""}>#${b.id} ${esc(b.name)} (匹配 ${b.live_matched_findings_count} 项)</option>`).join("")}
            </select>
            <button class="btn btn-sm" id="btnToggleUploadBox">上传离线包 (.zip / .rpm / .deb / .msu)</button>
          </div>
        </div>
        <div class="panel-body">
          <div id="uploadArtifactBox" class="dropzone hidden" style="margin-bottom:14px;">
            <div class="fw-600" style="margin-bottom:6px;">拖拽或选择标准离线升级包 (.zip) 或单个官方包 (.rpm / .deb / .msu / .tar.gz)</div>
            <div class="text-xs text-muted" style="margin-bottom:10px;">上传 .zip 将自动校验 manifest.json 与全部文件 SHA256；上传单包将按所选系统/架构自动封装验签入库</div>
            <div style="display:flex;justify-content:center;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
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
              <input type="file" id="artifactFileInput" accept=".zip,.rpm,.deb,.msu,.gz,.tgz,.xz" />
            </div>
            <button class="btn btn-primary btn-sm" id="btnDoUploadArtifact">校验 SHA256 并导入制品库</button>
          </div>

          ${
            bundles.length
              ? `<div class="table-wrap"><table class="data-table">
                  <thead><tr><th>离线包名称</th><th>SHA256 验签</th><th>覆盖架构与包数</th><th>自动匹配当前漏洞</th><th>入库时间</th><th>操作</th></tr></thead>
                  <tbody>
                    ${bundles
                      .map(
                        (b) => `<tr>
                          <td><div class="fw-600">${esc(b.name)}</div><div class="mono text-xs text-muted">${esc(b.filename)}</div></td>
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
      <div class="panel" style="margin-bottom:18px;">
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
                  <thead><tr><th style="width:36px;"></th><th>目标主机</th><th>组件 / CVE</th><th>版本变更</th><th>分级策略</th><th>执行预览提示</th></tr></thead>
                  <tbody>
                    ${findings
                      .map((f) => {
                        const checked = !preIds || preIds.includes(f.id) ? "checked" : "";
                        return `<tr>
                          <td><input type="checkbox" class="patch-finding-cb" value="${f.id}" ${checked} /></td>
                          <td><div class="fw-600">${esc(f.host_name)}</div><div>${ns.archTag(f.arch)} <span class="text-xs text-muted">${esc(f.os_family)}</span></div></td>
                          <td><div class="fw-600">${esc(f.component)}</div><div class="mono text-xs">${esc(f.cve_id)} ${ns.severityBadge(f.severity)}</div></td>
                          <td class="mono text-xs">${esc(f.current_version)} → ${esc(f.target_version)}</td>
                          <td>${ns.levelBadge(f.patch_level)}</td>
                          <td class="text-xs text-secondary">${esc(f.patch_strategy)}</td>
                        </tr>`;
                      })
                      .join("")}
                  </tbody>
                </table>`
              : `<div class="empty-state">所有待修复漏洞均已处置完成！可在「回滚快照与审计」中查看记录或导出验收报告。</div>`
          }
        </div>
      </div>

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
      document.getElementById("uploadArtifactBox").classList.toggle("hidden");
    };

    document.getElementById("btnDoUploadArtifact").onclick = async () => {
      const inp = document.getElementById("artifactFileInput");
      if (!inp.files.length) return ns.toast("请先选择要上传的离线包文件", "warning");
      const fd = new FormData();
      fd.append("file", inp.files[0]);
      fd.append("os_family", document.getElementById("upOs").value);
      fd.append("arch", document.getElementById("upArch").value);
      fd.append("component", document.getElementById("upComp").value);
      try {
        const res = await ns.api("/api/bundles/upload", { method: "POST", body: fd });
        ns.toast(`离线包验签入库成功！SHA256=${res.sha256.slice(0, 12)}，匹配 ${res.matched_findings_count} 项漏洞`, "success");
        ns.renderPatcher();
        ns.refreshBadgesOnly();
      } catch (e) {
        ns.toast(e.message, "error");
      }
    };

    const getSelectedIds = () =>
      Array.from(el.querySelectorAll(".patch-finding-cb:checked")).map((cb) => Number(cb.value));

    const getBundleId = () => {
      const val = document.getElementById("activeBundleSelect")?.value;
      return val ? Number(val) : null;
    };

    document.getElementById("btnDryRun").onclick = () => ns.runPatchFlow(getSelectedIds(), "dry_run", getBundleId(), false);
    document.getElementById("btnRunCanary").onclick = () => ns.runPatchFlow(getSelectedIds(), "canary", getBundleId(), false);
    document.getElementById("btnRunBatch").onclick = () => ns.runPatchFlow(getSelectedIds(), "batch", getBundleId(), false);
    document.getElementById("btnSimProbeFail").onclick = () => ns.runPatchFlow(getSelectedIds().slice(0, 2), "batch", getBundleId(), true);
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

      if (mode === "dry_run") {
        const scriptsHtml = res.generated_scripts
          .map(
            (s) => `
          <div style="margin-bottom:16px;border:1px solid var(--border);border-radius:10px;padding:12px 14px;">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
              <div>
                <strong>${esc(s.host_name)}</strong> · <span class="mono">${esc(s.component)} (${esc(s.current_version)} → ${esc(s.target_version)})</span>
              </div>
              <div style="display:flex;gap:6px;">
                ${ns.levelBadge(s.patch_level)}
                <span class="pill pill-safe">无重启硬锁通过</span>
              </div>
            </div>
            <div class="text-xs text-muted">执行命令脚本：</div>
            <div class="code-block">${esc(s.exec_script)}</div>
            <div class="text-xs text-muted">预生成回滚脚本：</div>
            <div class="code-block">${esc(s.rollback_script)}</div>
          </div>`
          )
          .join("");

        ns.openModal(
          `Dry-Run 干跑命令预览 (${res.total_items} 项)`,
          "只读预演，未对目标主机做任何变更 · 已通过代码级零自动重启安全校验",
          scriptsHtml,
          `<button class="btn" onclick="OpsShield.closeModal()">关闭</button>
           <button class="btn btn-emerald" id="btnProceedCanaryFromDry">确认无误，单机灰度执行</button>`
        );
        document.getElementById("btnProceedCanaryFromDry").onclick = () => {
          ns.closeModal();
          ns.runPatchFlow(findingIds, "canary", bundleId, false);
        };
        return;
      }

      // Animated 6-step pipeline modal for Canary / Batch / Probe Failure Auto-Rollback
      const title = simulateProbeFailure
        ? "6 步流水线演练 · 探针异常自动回滚保护"
        : mode === "canary"
        ? "单机灰度热修复 · 6 步流水线"
        : "批量平滑热修复 · 6 步流水线";

      const renderStepsHtml = (revealedCount) => `
        <div class="pipeline-list">
          ${res.steps
            .map((st, idx) => {
              const cls = idx < revealedCount ? st.status : idx === revealedCount ? "running" : "";
              const badge =
                idx < revealedCount
                  ? st.status === "success"
                    ? `<span class="pill pill-safe">完成 · ${st.duration_ms}ms</span>`
                    : st.status === "failed"
                    ? `<span class="pill pill-critical">异常拦截</span>`
                    : `<span class="pill pill-warning">已自动回滚</span>`
                  : idx === revealedCount
                  ? `<span class="pill pill-blue">执行中...</span>`
                  : `<span class="pill pill-neutral">等待中</span>`;
              return `
              <div class="pipeline-step ${cls}">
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
      <div class="view-header">
        <div>
          <h1 class="view-title">回滚快照与审计报告中心</h1>
          <p class="view-desc">完整留存每次热修复前后版本快照与健康探针记录，支持秒级一键回滚及多格式合规验收报告导出。</p>
        </div>
        <div class="view-actions">
          <a class="btn" href="/api/reports/export?fmt=json">导出 JSON 报告</a>
          <a class="btn" href="/api/reports/export?fmt=md">导出 Markdown 报告</a>
          <a class="btn btn-primary" href="/api/reports/export?fmt=html">导出 HTML 验收报告</a>
        </div>
      </div>

      <div class="panel" style="margin-bottom:18px;">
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
                          ${
                            s.status !== "rolled_back"
                              ? `<button class="btn btn-xs btn-danger-outline" onclick="OpsShield.doRollback(${s.id}, '${esc(s.host_name)}', '${esc(s.component)}')">一键回滚</button>`
                              : `<span class="mono text-xs text-muted">${esc(s.rolled_back_at || "已回滚")}</span>`
                          }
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

      <div class="panel">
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
