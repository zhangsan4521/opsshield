# OpsShield · 御盾 — 项目记忆与交接档案导出

- **导出时间**：2026-12-26 04:43（CST）
- **适用范围**：仅包含 **OpsShield（御盾）** 项目记忆、架构地图、已交付能力、运行快照、安全红线与交接指引，可直接交给新的 AI 会话或团队成员继续维护。
- **脱敏声明**：本文档不含任何密码、私钥、Token 或敏感凭据。

---

## 0. 接手速览（当前最新状态）

相比早期的 `docs/handoff/运维开发专员-记忆导出-2026-12-25.md`（当时事项 44 仍处于半成品未提交状态），**截至 2026-12-26，OpsShield V1 及事项 44 升级已全部开发、验证并提交完毕**：

- **当前工程路径**：`d:\Users\zf458\Documents\Antigravity_work\opsshield`
- **历史来源路径**：原 Orca 工程 `D:\Users\zf458\Documents\orca_work\workspaces\orca_shield`（Orca 工作区 ID：`5cdb114c-8f76-49c0-a244-5ad4afd84ac5`）
- **Git 分支与基线**：`main`，工作区干净（导出本文件前无未提交代码改动）
- **最新提交**：`d694f93`（2026-12-26 03:46）
- **当前状态总结**：
  1. **事项 43（OpsShield V1）**：已完成（`a25b06c`）
  2. **事项 44（公网 CVE 实时同步 + 方案一离线库重算 + 方案二一趟流二合一包）**：已完成并验证（`794c810`）
  3. **UI 可读性优化（调大全局字号与侧栏宽度）**：已完成（`d694f93`）
  4. **Antigravity 内会话说明**：当前 Antigravity 项目下仅包含两条非代码改动会话（讨论 Antigravity 侧边栏项目目录、删除项目方式及本次记忆导出），未对业务代码做额外修改。

---

## 1. Git 提交历史

| Commit | 时间 | 说明 |
| :--- | :--- | :--- |
| `d694f93` | 2026-12-26 03:46 | `style: 调大工作区全局字号与侧栏宽度以提升阅读清晰度`（修改 `app/static/css/styles.css`） |
| `794c810` | 2026-12-26 03:44 | `feat: 新增公网权威漏洞实时同步(OSV+CISA KEV)与方案一/方案二离线闭环`（19 个文件，+3729 / -255） |
| `a25b06c` | 2026-12-25 14:37 | `feat: build OpsShield V1 multi-arch vulnerability scanner, smart packaging and zero-downtime hot-patching platform`（21 个文件，+7527） |
| `050f861` | 2026-12-25 14:20 | `chore: init orca_shield repository` |

---

## 2. 产品定位与已交付核心能力

**OpsShield（御盾）** 是面向政企隔离内网与信创多架构环境的独立安全运维平台，打通「**无 Agent 只读多架构漏洞扫描 → 脱敏离线需求/SBOM 导出 → 联网公网情报同步与智能备包（SHA256 验签）→ L1–L4 分级平滑热修复、探针保护与一键回滚**」全闭环。

### 2.1 双工作模式与多架构覆盖
- **双模式控制台**：顶栏一键切换「**模式 A：内网扫描与平滑热修复（离线端）**」与「**模式 B：联网智能批量备包工坊（外网端）**」，支持浅色企业控制台风（默认）与暗黑主题切换。
- **多架构与信创适配**：
  - 银河麒麟高级服务器 V10 SP3（`aarch64` / RPM / KYSEC）
  - 银河麒麟桌面 V10（`aarch64` / DEB）
  - Ubuntu 22.04 LTS（`x86_64` / DEB）
  - CentOS 7.9 / Rocky（`x86_64` / RPM）
  - Windows Server 2019（`x86_64` / MSU）

### 2.2 扫描与防误报能力
- **无 Agent 100% 只读采集**：支持 SSH（Paramiko）、WinRM/OpenSSH PowerShell、Local、Mock 仿真。
- **Backport 防误报**：自动识别发行版安全回移植版本（如 Ubuntu `nginx 1.18.0-6ubuntu14.3`、麒麟/CentOS 安全补丁版本），避免无谓跨大版本升级。
- **内存“假修复”识别**：检测 `/proc/<pid>/maps` 磁盘已升级但运行进程内存仍映射旧 `libssl.so` 的风险，支持 L1 优雅 `reload` 释放。
- **主机软件版本底账（SBOM）持久化**：每次扫描持久化 OS、架构、glibc、KYSEC、包管理器与全量已装组件版本。

### 2.3 公网权威漏洞实时同步 + 离线双方案闭环
- **公网权威情报同步（`app/services/intel_sync.py`）**：
  - 实时对接 **OSV.dev**（`https://api.osv.dev/v1/querybatch`）与 **CISA KEV**（`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`）。
  - 命中 CISA KEV 的 CVE 自动打标 `kev_exploited=true`，前端展示红色「在野利用 KEV」徽标。
  - 出厂种子库 `app/data/vuln_catalog.json` 保持只读不动；增量合并后的运行时库持久化在 `data/vuln_catalog_runtime.json`，附带版本号、SHA256、来源统计和同步历史。
- **方案一（离线漏洞库更新包 + 免连机秒级重算）**：
  - 联网端导出 `opsshield_vulndb_<version>.json`（带 SHA256）；
  - 内网上传验签合并后，无需重新 SSH/WinRM 连机，直接用 SQLite 中已保存的软件版本底账在内存中秒级重算，输出增量报告并标记 `NEW 新检出`。
- **方案二（一趟流 · 脱敏 SBOM → 外网碰撞 → 二合一总包单次导入）**：
  - 内网导出脱敏 `opsshield_sbom_snapshot_YYYYMMDD.json`（零密码/零私钥）；
  - 联网端（模式 B Tab 1）导入 SBOM（或一键载入本机快照）→ 可选同步公网最新 CVE → 外网碰撞 → 构建 `opsshield_allinone_bundle_YYYYMMDD.zip`（`bundle_type: "all_in_one"`，同时内含最新离线漏洞库、碰撞明细、多架构补丁包及 SHA256/L1–L4 脚本）；
  - 内网端上传该 `.zip` 一次完成三步原子闭环：① 验签升库 → ② 存量底账免连机秒级重算 → ③ 验签入库补丁并自动配对漏洞，随后可直接 Dry-Run 与灰度热修复。

### 2.4 分级平滑热修复与回滚
- **L1 真热修**（Nginx `USR2` 热切 / OpenSSH 300s 防失联看门狗）、**L2 集群滚动摘流**、**L3 软链原子蓝绿切换**、**L4 静默预装（待维护窗人工重启）**。
- 支持 Dry-Run 干跑命令预览、6 步可视化流水线、健康探针失败自动回滚、快照一键人工回滚，以及 HTML / Markdown / JSON 验收报告导出。

---

## 3. 技术栈与目录结构

- **后端**：Python 3（项目自带 `.venv`）+ FastAPI + Uvicorn + Pydantic + SQLite（`data/opsshield.db`）+ Paramiko + `httpx`/`urllib`
- **前端**：零构建依赖原生 SPA（HTML / CSS / Modular JS）

```text
opsshield/
├── run_server.py                    # 启动入口（--host/--port/--data-dir/--no-browser/--self-test 9段自检）
├── requirements.txt                 # Python 轻量依赖清单
├── README.md                        # 项目说明（注意：部分内容仍为 V1 概览，可按需补齐事项 44 章节）
├── app/
│   ├── __init__.py                  # 版本号定义
│   ├── main.py                      # FastAPI 路由入口（共 40 条路由）与静态资源挂载
│   ├── database.py                  # SQLite 架构、幂等迁移、脱敏过滤与 5 台多架构演练主机种子
│   ├── schemas.py                   # Pydantic 请求/响应模型
│   ├── data/
│   │   └── vuln_catalog.json        # 出厂只读种子漏洞库（13 条基线规则，勿直接覆盖）
│   ├── services/
│   │   ├── scanner.py               # 无 Agent 扫描、Backport 防误报、内存旧 .so、免连机重算
│   │   ├── intel_sync.py            # OSV.dev + CISA KEV 实时同步、运行时漏洞库管理、离线库导出导入
│   │   ├── manifest.py              # 脱敏需求清单与脱敏 SBOM 快照生成、校验、外网碰撞
│   │   ├── downloader.py            # 智能选包、普通补丁包 & 二合一总包构建、上传 SHA256 验签配对
│   │   └── patcher.py               # L1-L4 编排、零自动重启硬锁、看门狗、探针自动/手动回滚、验收报告
│   └── static/
│       ├── index.html               # 顶栏双模式切换、漏洞库版本胶囊、主容器/抽屉/弹窗
│       ├── css/styles.css           # 清爽企业浅色/深色主题样式（d694f93 已优化字号与侧栏宽度）
│       └── js/
│           ├── api.js               # API 封装、Toast、徽标（KEV/NEW/L1-L4/二合一包）工具
│           ├── views-core.js        # 总览、多架构资产中心、漏洞扫描与双离线路径操作栏
│           ├── views-ops.js         # 联网智能备包工坊（公网情报同步台 + 三大 Tab）、修复与回滚页
│           └── app.js               # 路由、模式切换、主题切换、漏洞库详情弹窗
├── data/
│   ├── opsshield.db                 # 运行时 SQLite 数据库
│   ├── vuln_catalog_runtime.json    # 运行时合并漏洞库（已包含公网实测拉取数据）
│   ├── packages/                    # 离线升级包存放目录
│   └── backups/                     # 热修回滚快照目录
├── tests/
│   └── test_opsshield.py            # 6 项端到端自动化 pytest 用例
└── docs/handoff/                    # 交接规格与历史记忆导出
    ├── spec_opsshield_vuln_sync.txt
    ├── spec_opsshield_vuln_sync_continue.txt
    ├── 运维开发专员-记忆导出-2026-12-25.md
    └── opsshield-记忆导出-2026-12-26.md  # 本文档
```

### 3.1 后端 API 路由速查（共 40 条）
- **基础与态势**：`GET /`、`GET /api/health`、`GET /api/dashboard`、`GET /api/audit`、`GET /api/reports/export`
- **资产管理**：`GET /api/hosts`、`GET /api/hosts/{host_id}`、`POST /api/hosts`、`PUT /api/hosts/{host_id}`、`DELETE /api/hosts/{host_id}`、`POST /api/hosts/{host_id}/test`
- **扫描与漏洞**：`POST /api/scan`、`POST /api/scan/reevaluate`、`GET /api/findings`、`GET /api/scan/history`、`GET /api/catalog`、`POST /api/catalog/import`
- **公网情报与方案一**：`GET /api/intel/status`、`POST /api/intel/sync`、`GET /api/intel/vulndb/export`、`POST /api/intel/vulndb/import`
- **方案二（SBOM 与二合一总包）**：`POST /api/sbom/export`、`GET /api/sbom/download`、`POST /api/sbom/parse`、`POST /api/workshop/collide-sbom`、`POST /api/workshop/build-allinone`、`GET /api/workshop/download/{filename}`
- **需求清单与普通备包**：`POST /api/manifest/export`、`GET /api/manifest/download`、`POST /api/manifest/parse`、`POST /api/workshop/resolve`、`POST /api/workshop/build-bundle`
- **离线制品库**：`GET /api/bundles`、`GET /api/bundles/{bundle_id}/download`、`DELETE /api/bundles/{bundle_id}`、`POST /api/bundles/upload`
- **热修复与回滚**：`POST /api/patch/plan`、`GET /api/patch/jobs`、`GET /api/snapshots`、`POST /api/snapshots/{snapshot_id}/rollback`

---

## 4. 截至 2026-12-26 的运行时数据快照

- **运行时漏洞库（`data/vuln_catalog_runtime.json`）**：
  - 当前版本：`v2026.12.26-0349`（更新时间 `2026-12-26 03:49:44`）
  - 规则总数：**65 条**（来源分布：`OpsShield-Seed` 13 条、`OSV.dev` 41 条、`CISA KEV` 11 条）
  - 命中在野利用（KEV）：**13 条**（示例：`CVE-2024-1086`、`CVE-2023-44487`、`CVE-2023-45648` 等）
  - 公网实测来源状态：
    - OSV.dev：`ok`（查询 11 个组件，原始匹配 2079 条，拉取详情 42 条，耗时 ~7.9s）
    - CISA KEV：`ok`（Feed 版本 `2026.12.23`，全量 1867 条，提取基础组件通告 11 条，命中 KEV 13 条，耗时 ~0.4s）
- **SQLite 数据库（`data/opsshield.db`）**：
  - 8 张表：`hosts`（5 台）、`scan_jobs`（2）、`findings`（23）、`package_bundles`（0）、`patch_jobs`（0）、`snapshots`（0）、`audit_logs`（10）、`sqlite_sequence`
  - 5 台预置演练主机：
    1. `麒麟信创网关-01`（银河麒麟高级服务器 V10 SP3，`aarch64`，`rpm`）
    2. `麒麟桌面运维节点-02`（银河麒麟桌面 V10，`aarch64`，`deb`）
    3. `核心业务接口机-03`（Ubuntu 22.04.4 LTS，`x86_64`，`deb`）
    4. `传统交易节点-04`（CentOS Linux 7.9，`x86_64`，`rpm`）
    5. `Windows业务主机-05`（Windows Server 2019 Datacenter，`x86_64`，`msu`）

---

## 5. 硬红线与防回归约束（后续维护必须遵守）

1. **安全护栏绝不可回退**：
   - 保持 L1–L4 热修复分级；
   - **L4 零自动重启代码级硬锁**：禁止任何补丁脚本包含 `reboot`、`shutdown -r`、`Restart-Computer`；Windows 补丁必须统一使用 `wusa.exe /quiet /norestart`；
   - 保持 OpenSSH 300s 防失联看门狗；
   - 保持 Backport 防误报与内存旧 `libssl.so` 检测；
   - 保持全链路脱敏（日志、API 响应、需求清单、SBOM 快照、审计记录均不可输出明文密码/私钥/令牌）。
2. **种子库与运行时库分离**：
   - `app/data/vuln_catalog.json` 是出厂只读种子库，严禁在同步时覆写；动态同步结果写入 `data/vuln_catalog_runtime.json`。
3. **本机 Windows 端口避让**：
   - 代码默认端口为 `8090`；但本机 Windows Hyper-V/WinNAT 保留段包含 `7960–8059`，且曾在 2026-12-25 动态保留 `8081–8180`（导致绑定 8090 报 `WinError 10013`）。
   - 本机调试推荐优先使用 **`--port 8890`**（如被占用则换空闲端口，冒烟测试完关闭自启进程）。
4. **D 盘与测试隔离规范**：
   - 优先使用 D 盘临时/缓存目录，避免污染 C 盘；自动化测试与 `--self-test` 必须隔离在临时数据目录，不污染 `data/opsshield.db`，且单元测试中的模拟 0day（`CVE-2026-99001` / `CVE-2026-99002`）不得依赖外网。
5. **UI 视觉一致性**：
   - 保持浅色企业控制台风 + 暗黑模式切换、线性 SVG 图标、`tabular-nums` 数字对齐，以及 `d694f93` 调整后的全局字号与侧栏宽度。

---

## 6. 常用启动与验收命令（PowerShell）

```powershell
# 1. 启动服务（本机推荐 8890，避让 Hyper-V/WinNAT 保留端口）
.\.venv\Scripts\python.exe run_server.py --host 0.0.0.0 --port 8890 --no-browser

# 2. 执行 9 段全链路离线自检（不污染 data/opsshield.db）
# 覆盖：SQLite+5主机、漏洞扫描+Backport+内存旧库、脱敏清单、SHA256离线包、
#       L1-L4干跑与零重启硬锁、灰度+探针自动回滚+一键回滚、多格式报告、
#       方案一(0day免连机重算)、方案二(SBOM+二合一总包单次导入三步就绪)
.\.venv\Scripts\python.exe run_server.py --self-test

# 3. 执行 6 项端到端自动化测试
.\.venv\Scripts\python.exe -m pytest -v

# 4. 检查前端全部 JS 语法
node --check app/static/js/api.js
node --check app/static/js/views-core.js
node --check app/static/js/views-ops.js
node --check app/static/js/app.js
```

---

## 7. 历史交接文件说明

`docs/handoff/` 下保留的历史文档及其时效状态：
- `spec_opsshield_vuln_sync.txt`：事项 44 完整需求规格（**已全部落地**，可作功能设计参考）。
- `spec_opsshield_vuln_sync_continue.txt`：事项 44 续作验收说明（**已完成**）。
- `运维开发专员-记忆导出-2026-12-25.md`：早期从 Orca 导出的综合记忆（**已过时**，其中事项 44 已在 2026-12-26 完成；且该旧文档混杂了另一项目 `OpsInspect / orca_xiyan` 的记录，本项目维护请以本文档为准）。

---

## 8. 后续迁移/继续开发建议

- **若计划删除本地 `opsshield` 目录**：请先将本文件（`docs/handoff/opsshield-记忆导出-2026-12-26.md`）复制到项目目录外妥善保存，再执行删除。
- **若后续继续迭代**：
  1. 可同步更新 `README.md`，补充事项 44 新增的公网情报同步（OSV + CISA KEV）、方案一与方案二操作说明及最新 API 列表。
  2. 如需将 OpsShield 打包为离线可分发制品（如 Windows `.exe` 或麒麟 V10 `aarch64` 离线运行包），需注意内置 `app/data/vuln_catalog.json`、前端 `app/static/`，并确保 `data/` 路径可写与端口冲突友好提示。
  3. 任何改动完成后，务必跑通 `--self-test`（9/9）、`pytest`（6/6）与前端 `node --check` 防回归。
