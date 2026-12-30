"""OpsShield (御盾) server launcher & offline full-pipeline self-test runner."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from typing import List, Optional

from app.database import get_data_dir, init_db, set_data_dir
from app.paths import is_frozen

FALLBACK_PORTS: List[int] = [8090, 8890, 8891, 8892, 8893, 8894, 8895, 18090, 18890]


def run_self_test() -> int:
    """Execute full offline end-to-end verification in an isolated temp directory on D: (never touches prod DB)."""
    print("=" * 68)
    print("  OpsShield · 御盾 全链路离线自检 (--self-test)")
    print("=" * 68)

    # Ensure temporary directory stays under writable data directory, never read-only _MEIPASS or /opt
    base_tmp = get_data_dir() / "_selftest_tmp"
    base_tmp.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix="opsshield_st_", dir=str(base_tmp)))

    try:
        set_data_dir(tmp_dir)
        init_db(seed=True)

        from app.services.scanner import collect_local_host_fingerprint, run_vulnerability_scan
        from app.services.manifest import generate_requirement_manifest
        from app.services.downloader import build_offline_bundle, import_uploaded_artifact, resolve_best_package
        from app.services.patcher import (
            FORBIDDEN_REBOOT_PATTERNS,
            execute_patch_orchestration,
            generate_acceptance_report,
            rollback_snapshot,
        )
        from app.database import get_conn

        # 1. Verify seeded 5 multi-arch hosts
        with get_conn() as conn:
            hosts = conn.execute("SELECT * FROM hosts ORDER BY id").fetchall()
        assert len(hosts) == 5, f"Expected 5 seeded hosts, got {len(hosts)}"
        archs = {h["arch"] for h in hosts}
        assert "aarch64" in archs and "x86_64" in archs, f"Missing multi-arch hosts: {archs}"
        pms = {h["os_family"]: h["pkg_manager"] for h in hosts}
        assert pms["kylin-server"] == "rpm" and pms["kylin-desktop"] == "deb", f"Kylin RPM/DEB mismatch: {pms}"
        print("[PASS] 1/9 SQLite 初始化与 5 台多架构代表性主机（麒麟 RPM/DEB、Ubuntu、CentOS、Windows）验证通过")

        # 2. Verify read-only local scan + full 5-host scan (backport anti-FP + stale memory .so)
        local_fp = collect_local_host_fingerprint()
        assert local_fp["arch"] in ("x86_64", "aarch64")
        scan_res = run_vulnerability_scan()
        assert scan_res["open_vulns"] >= 8, f"Expected open vulns, got {scan_res['open_vulns']}"
        assert scan_res["backport_safe"] >= 1, "Backport anti-false-positive not detected!"
        assert scan_res["stale_memory_so"] >= 1, "Stale memory libssl.so not detected!"
        print(
            f"[PASS] 2/9 漏洞扫描引擎验证通过（待修 {scan_res['open_vulns']} 项 · Backport 免升 {scan_res['backport_safe']} 项 · 内存旧库 {scan_res['stale_memory_so']} 项）"
        )

        # 3. Export redacted manifest JSON
        manifest = generate_requirement_manifest(include_safe_backport=True)
        manifest_str = json.dumps(manifest, ensure_ascii=False)
        assert "SEED_MOCK_" not in manifest_str, "Sensitive credential leaked into manifest!"
        assert manifest["summary"]["deduplicated_package_groups"] >= 5
        print(
            f"[PASS] 3/9 脱敏需求清单导出通过（去重包组 {manifest['summary']['deduplicated_package_groups']} 组 · 0 敏感信息泄漏）"
        )

        # 4. Resolve & build offline .zip bundle -> re-import & SHA256 verify
        resolved = [
            resolve_best_package(
                os_family=r["os_family"],
                os_version=r["os_version"],
                arch=r["arch"],
                pkg_manager=r["pkg_manager"],
                component=r["component"],
                cve_ids=r["cve_ids"],
            )
            for r in manifest["requirements"]
        ]
        built = build_offline_bundle(resolved, bundle_name="SelfTest_Bundle", verify_online=False, deliver_to_offline_repo=False)
        zip_bytes = Path(built["file_path"]).read_bytes()
        imported = import_uploaded_artifact(built["filename"], zip_bytes)
        assert imported["status"] == "verified"
        assert imported["matched_findings_count"] >= 5
        print(
            f"[PASS] 4/9 离线升级包构建与上传 SHA256 验签配对通过（含 {imported['total_items']} 个组件包，匹配 {imported['matched_findings_count']} 项漏洞）"
        )

        # 5. Dry-Run across all open findings & verify HARD NO-REBOOT LOCK
        with get_conn() as conn:
            open_ids = [r["id"] for r in conn.execute("SELECT id FROM findings WHERE status='open'").fetchall()]
        dry = execute_patch_orchestration(finding_ids=open_ids, mode="dry_run", bundle_id=imported["id"])
        assert dry["status"] == "preview"
        assert len(dry["level_groups"]["L4"]) >= 1, "Expected L4 items in Dry-Run"
        for sc in dry["generated_scripts"]:
            code_lines = [ln for ln in sc["exec_script"].splitlines() if not ln.strip().startswith("#")]
            code_text = "\n".join(code_lines)
            for pat in FORBIDDEN_REBOOT_PATTERNS:
                assert not pat.search(code_text), f"Forbidden reboot command found: {pat.pattern}"
            if sc["os_family"] == "windows" and sc["patch_level"] == "L4":
                assert "/quiet /norestart" in sc["exec_script"], "Windows MSU missing /quiet /norestart!"
        print(f"[PASS] 5/9 L1–L4 Dry-Run 预演与安全硬锁核验通过（{len(dry['generated_scripts'])} 份脚本均 0 自动重启指令）")

        # 6. Canary hot-patching + Batch L4 staging + Probe failure auto-rollback + Manual one-click rollback
        canary = execute_patch_orchestration(finding_ids=open_ids, mode="canary", bundle_id=imported["id"])
        assert canary["status"] in ("succeeded", "pending_reboot")
        assert len(canary["snapshots"]) >= 1

        # Verify simulated probe failure auto-rollback
        with get_conn() as conn:
            rem_open = [r["id"] for r in conn.execute("SELECT id FROM findings WHERE status='open' LIMIT 2").fetchall()]
        if rem_open:
            fail_sim = execute_patch_orchestration(
                finding_ids=rem_open, mode="batch", bundle_id=imported["id"], simulate_probe_failure=True
            )
            assert fail_sim["status"] == "rolled_back" and fail_sim["auto_rolled_back"] is True

        # Verify manual one-click rollback on first canary snapshot
        snap_id = canary["snapshots"][0]["id"]
        rb = rollback_snapshot(snap_id, reason="自检验证一键回滚")
        assert rb["status"] == "rolled_back"
        print("[PASS] 6/9 灰度热修复、探针异常自动回滚、一键人工回滚闭环验证通过")

        # 7. Acceptance report generation (HTML / MD / JSON)
        for fmt in ("html", "md", "json"):
            body, _, fname = generate_acceptance_report(fmt=fmt)
            assert len(body) > 100 and fname.endswith(f".{fmt}")
        print("[PASS] 7/9 HTML / Markdown / JSON 漏洞热修复与业务连续性验收报告生成通过")

        # 8. Plan 1 closed loop: Offline vulndb package (simulated 0day) -> SHA256 verify -> instant offline re-eval (NEW)
        from app.services.intel_sync import compute_advisories_sha256, export_vulndb_package, verify_and_merge_vulndb_package
        from app.services.scanner import reevaluate_stored_hosts

        vulndb_pkg = export_vulndb_package()
        sim_0day_p1 = {
            "cve_id": "CVE-2026-99001",
            "component": "nginx",
            "cvss": 9.6,
            "severity": "critical",
            "title": "模拟 0day: Nginx HTTP/3 远程代码执行漏洞 (方案一自检)",
            "affected_below": "1.26.9",
            "fixed_version": "1.26.9",
            "backport_fixed": {},
            "default_patch_level": "L1",
            "cluster_patch_level": "L1",
            "os_families": ["kylin-server", "ubuntu", "centos"],
            "kev_exploited": True,
            "source": "SelfTest-Plan1-0day",
            "match_mode": "version",
        }
        vulndb_pkg["catalog_version"] = "v2026.12.26-selftest-p1"
        vulndb_pkg["advisories"].append(sim_0day_p1)
        vulndb_pkg["sha256"] = compute_advisories_sha256(vulndb_pkg["advisories"])
        merged = verify_and_merge_vulndb_package(vulndb_pkg, source_label="selftest_plan1")
        assert merged["sha256_verified"] is True and merged["added_count"] >= 1
        reeval = reevaluate_stored_hosts(discovered_via="vulndb_import")
        new_cves = [f["cve_id"] for f in reeval["newly_discovered_findings"]]
        assert "CVE-2026-99001" in new_cves, f"Plan 1 0day not detected: {new_cves}"
        print(
            f"[PASS] 8/9 方案一闭环验证通过（SHA256 验签 + {reeval['elapsed_ms']}ms 免连机重算检出 NEW 0day CVE-2026-99001）"
        )

        # 9. Plan 2 closed loop: Sanitized SBOM -> external collision -> all_in_one zip -> single upload 3-step ready
        from app.services.intel_sync import runtime_catalog_path
        from app.services.manifest import export_sbom_snapshot
        from app.services.downloader import build_all_in_one_bundle

        sbom = export_sbom_snapshot()
        sbom_str = json.dumps(sbom, ensure_ascii=False).lower()
        for forbidden_kw in ("password", "secret", "token", "private_key", "credential", "seed_mock"):
            assert forbidden_kw not in sbom_str, f"Sensitive field leaked in SBOM: {forbidden_kw}"

        # Inject a second simulated 0day on external machine & build all_in_one zip
        vulndb_p2 = export_vulndb_package()
        sim_0day_p2 = {
            "cve_id": "CVE-2026-99002",
            "component": "redis",
            "cvss": 9.3,
            "severity": "critical",
            "title": "模拟 0day: Redis RESP3 协议堆溢出漏洞 (方案二自检)",
            "affected_below": "7.0.19",
            "fixed_version": "7.0.19",
            "backport_fixed": {},
            "default_patch_level": "L3",
            "cluster_patch_level": "L2",
            "os_families": ["kylin-server", "ubuntu", "centos", "windows"],
            "kev_exploited": True,
            "source": "SelfTest-Plan2-0day",
            "match_mode": "version",
        }
        vulndb_p2["catalog_version"] = "v2026.12.26-selftest-p2"
        vulndb_p2["advisories"].append(sim_0day_p2)
        vulndb_p2["sha256"] = compute_advisories_sha256(vulndb_p2["advisories"])
        verify_and_merge_vulndb_package(vulndb_p2, source_label="selftest_plan2_ext")

        aio_built = build_all_in_one_bundle(
            sbom_snapshot=sbom,
            bundle_name="SelfTest_AllInOne",
            sync_public_first=False,
            verify_online=False,
            deliver_to_offline_repo=False,
        )
        aio_bytes = Path(aio_built["file_path"]).read_bytes()

        # Simulate air-gapped intranet with clean/seed catalog before uploading the all_in_one zip
        if runtime_catalog_path().exists():
            runtime_catalog_path().unlink()
        run_vulnerability_scan()

        aio_imported = import_uploaded_artifact(aio_built["filename"], aio_bytes)
        assert aio_imported["bundle_type"] == "all_in_one"
        ts3 = aio_imported["three_step_summary"]
        assert ts3["step1_catalog_version"] == "v2026.12.26-selftest-p2"
        assert ts3["step2_newly_discovered_count"] >= 1
        assert "CVE-2026-99002" in [f["cve_id"] for f in ts3["step2_newly_discovered_findings"]]
        assert ts3["step3_matched_findings_count"] >= 5
        print(
            f"[PASS] 9/9 方案二一趟流闭环验证通过（SBOM 0 敏感泄漏 → 二合一 zip 单次导入自动升库+重算检出 {ts3['step2_newly_discovered_count']} 新洞+配对 {ts3['step3_matched_findings_count']} 项补丁）"
        )

        print("=" * 68)
        print("  ALL 9 SELF-TEST SUITES PASSED SUCCESSFULLY!")
        print("=" * 68)
        return 0
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        try:
            if base_tmp.exists() and not any(base_tmp.iterdir()):
                base_tmp.rmdir()
        except Exception:
            pass


def _ensure_stdio_streams() -> Optional[Path]:
    """Ensure sys.stdout/sys.stderr are valid writable streams in PyInstaller windowed (console=False) mode."""
    if sys.stdout is not None and sys.stderr is not None:
        return None
    log_path: Optional[Path] = None
    try:
        log_dir = get_data_dir()
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "opsshield.log"
        log_file = open(log_path, "a", encoding="utf-8", errors="replace", buffering=1)
        if sys.stdout is None:
            sys.stdout = log_file
        if sys.stderr is None:
            sys.stderr = log_file
    except Exception:
        devnull = open(os.devnull, "w", encoding="utf-8")
        if sys.stdout is None:
            sys.stdout = devnull
        if sys.stderr is None:
            sys.stderr = devnull
    return log_path


def _show_error_dialog(title: str, message: str) -> None:
    """Display a native Windows message box when running frozen without a console."""
    if sys.platform != "win32" or not is_frozen():
        return
    try:
        import ctypes

        ctypes.windll.user32.MessageBoxW(None, message, title, 0x10)  # MB_ICONERROR
    except Exception:
        pass


def _is_opsshield_healthy(host: str, port: int, timeout: float = 0.8) -> bool:
    url = f"http://{host}:{port}/api/health"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return False
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            return data.get("service") == "OpsShield"
    except (urllib.error.URLError, OSError, ValueError):
        return False


def _can_bind_port(host: str, port: int) -> Optional[OSError]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, port))
        return None
    except OSError as exc:
        return exc


def _find_desktop_browser() -> Optional[str]:
    """Locate a Chromium-based browser for frameless --app=<url> desktop window mode."""
    if sys.platform == "win32":
        candidates = [
            shutil.which("msedge.exe"),
            shutil.which("msedge"),
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            shutil.which("chrome.exe"),
            shutil.which("chrome"),
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            str(Path(os.environ.get("LOCALAPPDATA", "")) / "Google" / "Chrome" / "Application" / "chrome.exe"),
        ]
    else:
        candidates = [
            shutil.which("qaxbrowser-safe-stable"),
            shutil.which("qaxbrowser-safe"),
            shutil.which("qaxbrowser"),
            shutil.which("browser360-cn-stable"),
            shutil.which("chromium-browser"),
            shutil.which("chromium"),
            shutil.which("google-chrome"),
            shutil.which("microsoft-edge"),
        ]
    for cand in candidates:
        if cand and Path(cand).is_file():
            return str(cand)
    return None


def _open_desktop_window(url: str) -> None:
    """Open URL as a standalone Chromium app window when available, otherwise default browser."""
    browser = _find_desktop_browser()
    if browser:
        try:
            kwargs = {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
                "close_fds": True,
            }
            if sys.platform == "win32":
                kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0x00000008) | getattr(
                    subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200
                )
            else:
                kwargs["start_new_session"] = True
            subprocess.Popen([browser, f"--app={url}"], **kwargs)
            return
        except OSError:
            pass
    webbrowser.open(url)


def main() -> None:
    parser = argparse.ArgumentParser(description="OpsShield · 御盾多架构漏洞扫描与离线平滑热修复平台")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1，局域网可传 0.0.0.0）")
    parser.add_argument("--port", type=int, default=None, help="监听端口（默认自动选择 8090 或备选空闲端口，避让 Windows 保留段）")
    parser.add_argument("--data-dir", default="", help="数据目录路径（默认自动使用可写 data 目录）")
    parser.add_argument("--no-browser", action="store_true", help="启动时不自动打开浏览器/桌面窗口")
    parser.add_argument("--desktop", action="store_true", help="桌面应用模式（单实例复用 + 优先无地址栏 App 窗口打开）")
    parser.add_argument("--self-test", action="store_true", help="执行全链路离线自检并退出")
    args = parser.parse_args()

    if args.self_test:
        _ensure_stdio_streams()
        sys.exit(run_self_test())

    if args.data_dir:
        set_data_dir(args.data_dir)

    log_path = _ensure_stdio_streams()
    desktop_mode = bool(args.desktop or (is_frozen() and not args.no_browser))
    explicit_port = args.port is not None
    probe_host = "127.0.0.1" if args.host in ("0.0.0.0", "") else args.host

    if desktop_mode:
        check_ports = [args.port] if explicit_port else FALLBACK_PORTS
        for cp in check_ports:
            if _is_opsshield_healthy(probe_host, cp, timeout=0.6):
                existing_url = f"http://{probe_host}:{cp}"
                print(f"[INFO] 检测到 OpsShield 已在运行: {existing_url}，正在打开桌面窗口...")
                if not args.no_browser:
                    _open_desktop_window(existing_url)
                sys.exit(0)

    selected_port: Optional[int] = None
    last_exc: Optional[OSError] = None
    if explicit_port:
        last_exc = _can_bind_port(args.host, args.port)
        if last_exc is None:
            selected_port = args.port
    else:
        for candidate in FALLBACK_PORTS:
            err = _can_bind_port(args.host, candidate)
            if err is None:
                selected_port = candidate
                break
            last_exc = err

    if selected_port is None:
        target_port_desc = args.port if explicit_port else str(FALLBACK_PORTS)
        err_msg = (
            f"端口 {args.host}:{target_port_desc} 无法监听 ({last_exc})。\n"
            "若为 Windows WinError 10013，请运行 `netsh interface ipv4 show excludedportrange protocol=tcp` 检查保留段，"
            "或使用 `--port 8890` 指定其他空闲端口。"
        )
        print(f"[ERROR] {err_msg}")
        if desktop_mode:
            log_hint = f"\n\n日志：{log_path}" if log_path else ""
            _show_error_dialog("OpsShield 御盾启动失败", f"{err_msg}{log_hint}")
        sys.exit(1)

    url = f"http://{probe_host}:{selected_port}"
    skip_browser_open = os.environ.get("OPSSHIELD_SKIP_BROWSER_OPEN") == "1"
    if not args.no_browser and not skip_browser_open:
        def _open_when_ready() -> None:
            deadline = time.time() + 12.0
            while time.time() < deadline:
                if _is_opsshield_healthy(probe_host, selected_port, timeout=0.5):
                    break
                time.sleep(0.25)
            if desktop_mode:
                _open_desktop_window(url)
            else:
                webbrowser.open(url)

        threading.Thread(target=_open_when_ready, daemon=True).start()

    print(f"OpsShield · 御盾正在启动: {url}")
    print(f"数据目录: {get_data_dir()}")

    import uvicorn
    from app import __version__
    from app.main import app as fastapi_app
    from app.paths import get_resource_root

    use_colors = bool(sys.stdout and getattr(sys.stdout, "isatty", lambda: False)())
    config = uvicorn.Config(fastapi_app, host=args.host, port=selected_port, reload=False, log_level="info", use_colors=use_colors)
    server = uvicorn.Server(config)

    tray = None
    if sys.platform == "win32" and desktop_mode and not args.no_browser:
        try:
            from app.win_tray import WinTrayIcon

            ico_candidates = [
                get_resource_root() / "app" / "static" / "opsshield.ico",
                get_resource_root() / "packaging" / "assets" / "opsshield.ico",
            ]
            ico_path = next((p for p in ico_candidates if p.is_file()), None)

            def _request_shutdown() -> None:
                print("[INFO] 收到托盘退出指令，正在彻底关闭 OpsShield 后台进程...")
                server.should_exit = True

                def _failsafe() -> None:
                    time.sleep(3.0)
                    os._exit(0)

                threading.Thread(target=_failsafe, daemon=True).start()

            tray = WinTrayIcon(
                url=url,
                version=__version__,
                on_open=lambda: _open_desktop_window(url),
                on_exit=_request_shutdown,
                ico_path=ico_path,
                log_path=log_path or (get_data_dir() / "opsshield.log"),
                show_balloon=not skip_browser_open,
            )
            if tray.start():
                print("[INFO] Windows 系统托盘图标已启动（右下角右键可彻底退出 OpsShield）")
            else:
                print("[WARN] Windows 系统托盘图标未能创建，仍可通过「停止御盾桌面版.bat」退出。")
        except Exception as exc:
            print(f"[WARN] 启动系统托盘图标失败: {exc}")
            tray = None

    if desktop_mode:
        print("提示：已无黑框后台运行；关闭窗口后可通过右下角托盘图标重开或彻底退出。")

    try:
        server.run()
    except Exception as exc:
        print(f"[ERROR] 服务运行异常退出: {exc}")
        if desktop_mode:
            log_hint = f"\n\n日志：{log_path}" if log_path else ""
            _show_error_dialog("OpsShield 御盾运行异常", f"{exc}{log_hint}")
        raise
    finally:
        if tray is not None:
            tray.stop()


if __name__ == "__main__":
    main()
