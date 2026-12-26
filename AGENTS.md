# OpsShield · 御盾 — 项目开发、自动提交与打包规范

本仓库为 **OpsShield（御盾）** 工程，所有在本仓库进行的开发与维护任务必须遵守以下自动化闭环规范：

## 1. 安全硬红线（严禁回退）
- 保持 L1–L4 热修复分级与 **L4 零自动重启代码级硬锁**（禁止 `reboot`、`shutdown -r`、`Restart-Computer`；Windows 补丁统一使用 `wusa.exe /quiet /norestart`）。
- 保持 OpenSSH 300s 防失联看门狗、Backport 防误报、内存旧 `libssl.so` 检测及全链路脱敏。
- `app/data/vuln_catalog.json` 为只读出厂种子库，运行时同步/增量更新仅写入 `data/vuln_catalog_runtime.json`。
- 本机 Windows 调试优先使用 `--port 8890`（避让 Hyper-V/WinNAT 保留段），临时目录与构建缓存保持在 D 盘项目目录下。

## 2. 更新后自动验证与自动提交（默认强制执行）
每次对本项目完成功能开发、缺陷修复或文档/UI 迭代后，**无需等待用户再次提醒**，按以下顺序自动完成闭环：
1. **全量防回归验证**（任一失败则先修复，不得提交）：
   - `.\.venv\Scripts\python.exe run_server.py --self-test`（9/9 通过）
   - `.\.venv\Scripts\python.exe -m pytest -v`（全部通过）
   - `node --check app/static/js/api.js` / `views-core.js` / `views-ops.js` / `app.js`
2. **版本递增**：
   - 功能新增递升 `minor`（`X.(Y+1).0`），缺陷修复或小优化递升 `patch`（`X.Y.(Z+1)`），更新 `app/__init__.py` 中的 `__version__`（纯文档微调可保持同版本或在发版时按 patch 递升）。
3. **自动提交并推送到 `orca` 分支**：
   - 在 Orca 环境中统一提交并推送至 `orca` 分支（`git add` → 清晰中文/规范 commit message → `git push origin orca`）；严禁将 `dist/`、`build/`、`data/*.db*`、`data/vuln_catalog_runtime.json` 等运行态/大体积构建产物纳入 Git 跟踪。
4. **打包分工说明**：
   - 制品打包默认交由 Antigravity 桌面端执行，Orca 侧不主动触发本地打包（仓库内保留冻结路径兼容与 `scripts/build_release.py` 供随时按需调用）。
   - 完成后向用户汇报：新版本号、验证结果、Git 提交哈希与 `orca` 分支推送状态。

## 3. 版本升级规划参考
- 详见 [docs/ROADMAP.md](docs/ROADMAP.md)。
