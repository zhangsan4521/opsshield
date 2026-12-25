# OpsShield · 御盾 — 多架构漏洞扫描、联网智能备包与离线平滑热修复平台

OpsShield（御盾）是一套面向政企隔离内网与信创多架构环境的独立安全运维平台，完整打通 **① 无 Agent 只读多架构漏洞扫描 → ② 脱敏离线需求清单导出 → ③ 联网智能批量备包与 SHA256 验签 → ④ L1–L4 分级平滑热修复、自动保护与一键回滚** 闭环。

---

## 核心特性

- **双工作模式控制台**：支持顶栏一键切换「模式 A：内网扫描与平滑热修复（离线端）」与「模式 B：联网智能批量备包工坊（外网端）」，并支持清爽企业浅色主题与深邃暗黑主题无缝切换。
- **多架构与信创精准识别**：覆盖银河麒麟高级服务器 V10（`aarch64`/RPM/KYSEC）、银河麒麟桌面 V10（`aarch64`/DEB）、Ubuntu LTS（`x86_64`/DEB）、CentOS/Rocky（`x86_64`/RPM）及 Windows Server（`x86_64`/MSU）。
- **防误报与假修复识别**：
  - 自动判定发行版 Backport 安全回移植版本（例如 Ubuntu `nginx 1.18.0-6ubuntu14.3`），免去无谓大版本升级。
  - 检出 `/proc/<pid>/maps` 磁盘已升级但运行进程内存仍映射旧 `libssl.so` 的“假修复”风险，并支持 L1 优雅 `reload` 释放。
- **安全底线与代码级硬锁**：
  - 扫描阶段 100% 只读；所有日志、API 返回、脱敏需求清单与审计记录自动掩码脱敏，绝不泄漏密码/私钥。
  - 代码级硬锁禁止任何 L4 补丁脚本触发 `reboot`、`shutdown -r`、`Restart-Computer`（Windows 统一采用 `wusa.exe /quiet /norestart`），仅标记为「已静默预装·待维护窗人工重启」。
- **分级热修与秒级回滚**：支持 L1 真热修（Nginx `USR2` 热切 / OpenSSH 300s 防失联看门狗）、L2 集群滚动摘流、L3 软链原子蓝绿切换、Dry-Run 干跑命令预览、6 步可视化流水线、探针异常自动回滚及快照一键回滚。

---

## 快速启动

默认监听端口为 **`8090`**（避让 Windows Hyper-V/WinNAT `7960–8059` 保留段及 8080）：

```powershell
# 1. 启动服务（局域网可访问）
.\.venv\Scripts\python.exe run_server.py --host 0.0.0.0 --port 8090

# 2. 仅本机启动且不自动弹出浏览器
.\.venv\Scripts\python.exe run_server.py --host 127.0.0.1 --port 8090 --no-browser

# 3. 执行全链路离线自检（不污染生产库）
.\.venv\Scripts\python.exe run_server.py --self-test

# 4. 运行自动化 pytest 测试套件
.\.venv\Scripts\python.exe -m pytest -v
```

---

## 目录结构

```text
orca_shield/
├── run_server.py                 # 启动入口（--host/--port/--data-dir/--no-browser/--self-test）
├── requirements.txt              # Python 轻量依赖清单
├── app/
│   ├── main.py                   # FastAPI 路由入口与静态资源挂载
│   ├── database.py               # SQLite 架构、脱敏过滤与 5 台多架构演练主机种子
│   ├── schemas.py                # Pydantic 数据契约
│   ├── data/vuln_catalog.json    # 内置多平台离线漏洞与 Backport 基线库
│   ├── services/
│   │   ├── scanner.py            # 无 Agent SSH/WinRM/Local/Mock 只读扫描与评估引擎
│   │   ├── manifest.py           # 脱敏《离线补丁需求清单》生成与校验
│   │   ├── downloader.py         # 联网智能选包、官方源探测、.zip 离线包构建与 SHA256 验签
│   │   └── patcher.py            # L1-L4 分级热修编排、零重启硬锁、回滚与报告导出
│   └── static/                   # 零构建依赖的模块化前端 SPA（HTML/CSS/JS）
└── tests/
    └── test_opsshield.py         # 全链路自动化测试
```
