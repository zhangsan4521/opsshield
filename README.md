# OpsShield · 御盾 — 多架构漏洞扫描、公网情报同步与离线平滑热修复平台

**OpsShield（御盾）** 是一套面向政企隔离内网与信创多架构环境的独立安全运维平台，完整打通 **① 无 Agent 只读多架构漏洞扫描 → ② 公网权威情报同步（OSV.dev + CISA KEV）与离线双方案闭环 → ③ 联网智能批量备包与 SHA256 验签 → ④ L1–L4 分级平滑热修复、自动保护与一键回滚** 全流程。

- 当前版本：**`v1.1.0`**
- 版本升级计划：详见 [docs/ROADMAP.md](docs/ROADMAP.md)

---

## 核心特性

- **双工作模式控制台与新版视觉系统**：支持顶栏一键切换「模式 A：内网扫描与平滑热修复（离线端）」与「模式 B：联网智能批量备包工坊（外网端）」，支持浅色企业控制台与暗黑主题切换，内置跨网交互架构图（`/static/architecture.html`）。
- **多架构与信创精准识别**：覆盖银河麒麟高级服务器 V10（`aarch64`/RPM/KYSEC）、银河麒麟桌面 V10（`aarch64`/DEB）、Ubuntu LTS（`x86_64`/DEB）、CentOS/Rocky（`x86_64`/RPM）及 Windows Server（`x86_64`/MSU）。
- **公网权威漏洞实时同步 + 离线双闭环**：
  - 实时同步 **OSV.dev** 与 **CISA KEV**（在野利用标红），出厂只读种子库 `app/data/vuln_catalog.json` 与运行时合并库 `data/vuln_catalog_runtime.json` 严格分离。
  - **方案一**：外网导出带 SHA256 的离线漏洞库更新包，内网上传验签合并后免连机秒级内存重算并标记 `NEW` 新洞。
  - **方案二（一趟流）**：内网导出脱敏 SBOM → 外网碰撞并构建 `all_in_one` 二合一总包 → 内网单次上传原子完成升库、重算与补丁配对。
- **防误报与假修复识别**：
  - 自动判定发行版 Backport 安全回移植版本（例如 Ubuntu `nginx 1.18.0-6ubuntu14.3`），免去无谓跨大版本升级。
  - 检出 `/proc/<pid>/maps` 磁盘已升级但运行进程内存仍映射旧 `libssl.so` 的“假修复”风险，并支持 L1 优雅 `reload` 释放。
- **安全底线与代码级硬锁**：
  - 扫描阶段 100% 只读；日志、API 返回、需求清单、SBOM 快照与审计记录全链路脱敏。
  - 代码级硬锁禁止任何 L4 补丁脚本触发 `reboot`、`shutdown -r`、`Restart-Computer`（Windows 统一采用 `wusa.exe /quiet /norestart`）。
- **分级热修与秒级回滚**：支持 L1 真热修（Nginx `USR2` 热切 / OpenSSH 300s 防失联看门狗）、L2 集群滚动摘流、L3 软链原子蓝绿切换、Dry-Run 干跑命令预览、探针异常自动回滚及快照一键回滚。

---

## 快速启动

代码默认端口为 `8090`；在 Windows 本机调试时推荐优先使用 **`8890`**（避让 Hyper-V/WinNAT 动态保留端口段）：

```powershell
# 1. 启动服务（局域网可访问）
.\.venv\Scripts\python.exe run_server.py --host 0.0.0.0 --port 8890

# 2. 仅本机启动且不自动弹出浏览器
.\.venv\Scripts\python.exe run_server.py --host 127.0.0.1 --port 8890 --no-browser

# 3. 执行 9 段全链路离线自检（隔离临时目录，不污染生产库）
.\.venv\Scripts\python.exe run_server.py --self-test

# 4. 运行自动化 pytest 测试套件
.\.venv\Scripts\python.exe -m pytest -v
```

---

## 一键打包与发版

使用 `scripts/build_release.py` 自动执行回归门禁、构建 **Windows 免安装独立版**（`OpsShield-v<version>-win64.zip`）与 **跨平台离线部署包**（`OpsShield-v<version>-universal.zip`），并对打包后的 `OpsShield.exe` 实机执行 9 段离线自检：

```powershell
# 仅本地校验并打包当前版本到 dist/releases/v<version>/
.\.venv\Scripts\python.exe scripts/build_release.py

# 递增补丁号并打包
.\.venv\Scripts\python.exe scripts/build_release.py --bump patch

# 打包并推送 orca 分支 + Tag + 发布 GitHub Release
.\.venv\Scripts\python.exe scripts/build_release.py --publish
```

---

## 目录结构

```text
opsshield/
├── run_server.py                 # 启动入口（--host/--port/--data-dir/--no-browser/--self-test/--version）
├── requirements.txt              # Python 轻量依赖清单
├── AGENTS.md                     # 项目自动验证、提交与打包规范
├── scripts/
│   └── build_release.py          # 回归门禁 + 双目标离线打包 + SHA256 + GitHub Release 发布脚本
├── docs/
│   ├── ROADMAP.md                # 版本升级与发布计划（v1.0 → v2.0）
│   ├── design-system/            # UI 设计系统规范
│   └── handoff/                  # 项目交接与记忆导出文档
├── app/
│   ├── __init__.py               # 语义化版本号定义
│   ├── main.py                   # FastAPI 路由入口（40 条路由）与静态资源挂载
│   ├── database.py               # SQLite 架构、路径适配、脱敏过滤与 5 台多架构演练主机种子
│   ├── schemas.py                # Pydantic 数据契约
│   ├── data/vuln_catalog.json    # 出厂只读种子漏洞库
│   ├── services/
│   │   ├── scanner.py            # 无 Agent SSH/WinRM/Local/Mock 只读扫描与免连机重算引擎
│   │   ├── intel_sync.py         # OSV.dev + CISA KEV 实时同步、运行时库与离线库打包
│   │   ├── manifest.py           # 脱敏需求清单、脱敏 SBOM 快照与外网碰撞引擎
│   │   ├── downloader.py         # 智能选包、普通补丁包 & 二合一总包构建与 SHA256 验签
│   │   └── patcher.py            # L1-L4 分级热修编排、零重启硬锁、回滚与验收报告导出
│   └── static/                   # 零构建依赖的模块化前端 SPA 与跨网交互架构图
└── tests/
    └── test_opsshield.py         # 6 项端到端自动化测试
```
