"""OpsShield (御盾) server launcher & offline full-pipeline self-test runner."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
import threading
import time
import webbrowser
from pathlib import Path

from app.database import init_db, set_data_dir


def run_self_test() -> int:
    """Execute full offline end-to-end verification in an isolated temp directory on D: (never touches prod DB)."""
    print("=" * 68)
    print("  OpsShield · 御盾 全链路离线自检 (--self-test)")
    print("=" * 68)

    # Ensure temporary directory stays under project/D: drive, never C:
    base_tmp = Path(__file__).resolve().parent / "data" / "_selftest_tmp"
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
        print("[PASS] 1/7 SQLite 初始化与 5 台多架构代表性主机（麒麟 RPM/DEB、Ubuntu、CentOS、Windows）验证通过")

        # 2. Verify read-only local scan + full 5-host scan (backport anti-FP + stale memory .so)
        local_fp = collect_local_host_fingerprint()
        assert local_fp["arch"] in ("x86_64", "aarch64")
        scan_res = run_vulnerability_scan()
        assert scan_res["open_vulns"] >= 8, f"Expected open vulns, got {scan_res['open_vulns']}"
        assert scan_res["backport_safe"] >= 1, "Backport anti-false-positive not detected!"
        assert scan_res["stale_memory_so"] >= 1, "Stale memory libssl.so not detected!"
        print(
            f"[PASS] 2/7 漏洞扫描引擎验证通过（待修 {scan_res['open_vulns']} 项 · Backport 免升 {scan_res['backport_safe']} 项 · 内存旧库 {scan_res['stale_memory_so']} 项）"
        )

        # 3. Export redacted manifest JSON
        manifest = generate_requirement_manifest(include_safe_backport=True)
        manifest_str = json.dumps(manifest, ensure_ascii=False)
        assert "SEED_MOCK_" not in manifest_str, "Sensitive credential leaked into manifest!"
        assert manifest["summary"]["deduplicated_package_groups"] >= 5
        print(
            f"[PASS] 3/7 脱敏需求清单导出通过（去重包组 {manifest['summary']['deduplicated_package_groups']} 组 · 0 敏感信息泄漏）"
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
            f"[PASS] 4/7 离线升级包构建与上传 SHA256 验签配对通过（含 {imported['total_items']} 个组件包，匹配 {imported['matched_findings_count']} 项漏洞）"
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
        print(f"[PASS] 5/7 L1–L4 Dry-Run 预演与安全硬锁核验通过（{len(dry['generated_scripts'])} 份脚本均 0 自动重启指令）")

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
        print("[PASS] 6/7 灰度热修复、探针异常自动回滚、一键人工回滚闭环验证通过")

        # 7. Acceptance report generation (HTML / MD / JSON)
        for fmt in ("html", "md", "json"):
            body, _, fname = generate_acceptance_report(fmt=fmt)
            assert len(body) > 100 and fname.endswith(f".{fmt}")
        print("[PASS] 7/7 HTML / Markdown / JSON 漏洞热修复与业务连续性验收报告生成通过")
        print("=" * 68)
        print("  ALL 7 SELF-TEST SUITES PASSED SUCCESSFULLY!")
        print("=" * 68)
        return 0
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        try:
            if base_tmp.exists() and not any(base_tmp.iterdir()):
                base_tmp.rmdir()
        except Exception:
            pass


def main() -> None:
    parser = argparse.ArgumentParser(description="OpsShield · 御盾多架构漏洞扫描与离线平滑热修复平台")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1，局域网可传 0.0.0.0）")
    parser.add_argument("--port", type=int, default=8090, help="监听端口（默认 8090，避让 Windows 7960-8059 保留段）")
    parser.add_argument("--data-dir", default="", help="数据目录路径（默认 ./data）")
    parser.add_argument("--no-browser", action="store_true", help="启动时不自动打开浏览器")
    parser.add_argument("--self-test", action="store_true", help="执行全链路离线自检并退出")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())

    if args.data_dir:
        set_data_dir(args.data_dir)

    import socket
    import uvicorn

    # Pre-check port bindability to give an actionable diagnostic if Windows Hyper-V/WinNAT excludes the port
    probe_host = "127.0.0.1" if args.host in ("0.0.0.0", "") else args.host
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((args.host, args.port))
    except OSError as exc:
        print(f"[ERROR] 端口 {args.host}:{args.port} 无法监听 ({exc})。")
        print("        若为 Windows WinError 10013，请运行 `netsh interface ipv4 show excludedportrange protocol=tcp` 检查 Hyper-V/WinNAT 保留段，")
        print("        并改用空闲端口启动，例如：.\\.venv\\Scripts\\python.exe run_server.py --host 0.0.0.0 --port 8890")
        sys.exit(1)

    url = f"http://{probe_host}:{args.port}"
    if not args.no_browser:
        def _open():
            time.sleep(1.2)
            webbrowser.open(url)
        threading.Thread(target=_open, daemon=True).start()

    print(f"OpsShield · 御盾正在启动: {url}")
    uvicorn.run("app.main:app", host=args.host, port=args.port, reload=False, log_level="info")


if __name__ == "__main__":
    main()
