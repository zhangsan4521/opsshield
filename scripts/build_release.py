"""OpsShield (御盾) automated verification, multi-target offline packager & GitHub Release publisher.

Usage:
    # Build current version (runs full regression gates + builds win64 exe zip & universal zip + SHA256SUMS)
    .\\.venv\\Scripts\\python.exe scripts/build_release.py

    # Bump version and build
    .\\.venv\\Scripts\\python.exe scripts/build_release.py --bump patch

    # Build and publish GitHub Release (tags vX.Y.Z, pushes orca branch + tag, uploads artifacts via gh)
    .\\.venv\\Scripts\\python.exe scripts/build_release.py --publish
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
INIT_FILE = ROOT_DIR / "app" / "__init__.py"
TZ_CN = timezone(timedelta(hours=8))

UNIVERSAL_INCLUDE_FILES = [
    "run_server.py",
    "requirements.txt",
    "README.md",
    "AGENTS.md",
]
UNIVERSAL_INCLUDE_DIRS = [
    "app",
    "tests",
    "scripts",
    "docs",
]
SKIP_DIR_NAMES = {
    ".git",
    ".venv",
    ".pytest_cache",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
}
SKIP_SUFFIXES = {".pyc", ".pyo", ".db", ".db-shm", ".db-wal"}

PYINSTALLER_HIDDEN_IMPORTS = [
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.loops.auto",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.http.h11_impl",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",
    "uvicorn.lifespan.off",
    "multipart",
    "python_multipart",
    "paramiko",
    "bcrypt",
    "nacl",
    "cryptography",
    "httpx",
    "sqlite3",
    "email.mime.multipart",
    "email.mime.text",
]


def now_str() -> str:
    return datetime.now(TZ_CN).strftime("%Y-%m-%d %H:%M:%S CST")


def run_cmd(
    cmd: List[str],
    cwd: Path = ROOT_DIR,
    env: Dict[str, str] | None = None,
    capture: bool = False,
) -> subprocess.CompletedProcess:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    print(f"[CMD] {' '.join(cmd)}")
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=merged_env,
        text=True,
        capture_output=capture,
        check=False,
    )
    if proc.returncode != 0:
        if capture:
            if proc.stdout:
                print(proc.stdout)
            if proc.stderr:
                print(proc.stderr, file=sys.stderr)
        raise RuntimeError(f"Command failed (exit={proc.returncode}): {' '.join(cmd)}")
    return proc


def read_version() -> str:
    content = INIT_FILE.read_text(encoding="utf-8")
    m = re.search(r'__version__\s*=\s*"([^"]+)"', content)
    if not m:
        raise RuntimeError(f"Cannot locate __version__ in {INIT_FILE}")
    return m.group(1).strip()


def write_version(new_version: str) -> None:
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", new_version):
        raise ValueError(f"Invalid semantic version: {new_version}")
    content = INIT_FILE.read_text(encoding="utf-8")
    updated, count = re.subn(
        r'(__version__\s*=\s*)"([^"]+)"',
        rf'\g<1>"{new_version}"',
        content,
        count=1,
    )
    if count != 1:
        raise RuntimeError(f"Failed to update __version__ in {INIT_FILE}")
    INIT_FILE.write_text(updated, encoding="utf-8")
    print(f"[VERSION] Updated {INIT_FILE.relative_to(ROOT_DIR)} -> {new_version}")


def bump_semver(current: str, part: str) -> str:
    base = current.split("-", 1)[0]
    major, minor, patch = [int(x) for x in base.split(".")]
    if part == "major":
        return f"{major + 1}.0.0"
    if part == "minor":
        return f"{major}.{minor + 1}.0"
    if part == "patch":
        return f"{major}.{minor}.{patch + 1}"
    raise ValueError(f"Unsupported bump part: {part}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def git_info() -> Dict[str, str]:
    def _git(*args: str) -> str:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(ROOT_DIR),
            text=True,
            capture_output=True,
            check=False,
        )
        return proc.stdout.strip() if proc.returncode == 0 else ""

    return {
        "commit": _git("rev-parse", "--short", "HEAD"),
        "full_commit": _git("rev-parse", "HEAD"),
        "branch": _git("rev-parse", "--abbrev-ref", "HEAD"),
        "dirty": "yes" if _git("status", "--porcelain") else "no",
    }


def run_regression_gates(python_exe: str) -> None:
    print("\n=== [1/4] Running Full Regression Gates ===")
    run_cmd([python_exe, "run_server.py", "--self-test"])
    run_cmd([python_exe, "-m", "pytest", "-v"])

    node_bin = shutil.which("node")
    if not node_bin:
        raise RuntimeError("node is required to syntax-check frontend JS files")
    for js_file in sorted((ROOT_DIR / "app" / "static" / "js").glob("*.js")):
        run_cmd([node_bin, "--check", str(js_file)])
    print("[PASS] All regression gates passed (self-test 9/9, pytest, JS syntax check).")


def render_release_notes(version: str, ginfo: Dict[str, str]) -> str:
    return f"""# OpsShield · 御盾 v{version} 离线发布说明

- **版本号**：`v{version}`
- **构建时间**：{now_str()}
- **Git 基线**：分支 `{ginfo.get('branch') or 'orca'}` · 提交 `{ginfo.get('commit') or 'unknown'}`

## 核心能力摘要
1. **无 Agent 多架构只读漏洞扫描**：覆盖银河麒麟 V10（`aarch64` RPM/DEB + KYSEC）、Ubuntu LTS、CentOS/Rocky 与 Windows Server，内置 Backport 防误报与内存旧 `libssl.so` 检出。
2. **公网权威情报同步 + 离线双闭环**：
   - 实时对接 OSV.dev + CISA KEV（在野利用标红），种子库只读隔离；
   - **方案一**：离线漏洞库更新包 SHA256 验签 + 免连机秒级重算；
   - **方案二**：脱敏 SBOM → 外网碰撞 → 二合一总包单次导入三步原子就绪。
3. **L1–L4 分级平滑热修复与硬红线**：L1 真热修 / OpenSSH 300s 看门狗 / L4 零自动重启代码级硬锁（Windows 强制 `wusa.exe /quiet /norestart`）/ 探针失败自动回滚与快照一键回滚。
4. **新版 UI 与跨网交互架构图**：支持浅色企业控制台与暗黑模式切换，内置 `/static/architecture.html` 跨网交互架构视图。

## 快速启动
- **Windows 免安装版（`OpsShield-v{version}-win64.zip`）**：解压后直接双击 `启动御盾.bat`（默认监听 `8890` 端口，自动避让 Windows Hyper-V/WinNAT 保留段），或命令行执行 `OpsShield.exe --self-test` 做 9 段离线自检。
- **跨平台离线版（`OpsShield-v{version}-universal.zip`）**：适用于银河麒麟 V10 `aarch64` / Ubuntu / CentOS / Windows，Linux 执行 `bash start.sh --port 8890`，Windows 执行 `start.bat`。
"""


def build_universal_zip(version: str, out_dir: Path, release_notes: str) -> Path:
    print("\n=== [2/4] Building Cross-Platform Universal Package ===")
    stage_root = ROOT_DIR / "build" / f"stage_universal_v{version}"
    pkg_root = stage_root / f"OpsShield-v{version}-universal"
    if stage_root.exists():
        shutil.rmtree(stage_root, ignore_errors=True)
    pkg_root.mkdir(parents=True, exist_ok=True)

    for rel_file in UNIVERSAL_INCLUDE_FILES:
        src = ROOT_DIR / rel_file
        if src.exists():
            dst = pkg_root / rel_file
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)

    for rel_dir in UNIVERSAL_INCLUDE_DIRS:
        src_dir = ROOT_DIR / rel_dir
        if not src_dir.exists():
            continue
        for dp, dns, fns in os.walk(src_dir):
            dns[:] = [d for d in dns if d not in SKIP_DIR_NAMES]
            rel_dp = Path(dp).relative_to(ROOT_DIR)
            for fn in fns:
                src_f = Path(dp) / fn
                if src_f.suffix.lower() in SKIP_SUFFIXES:
                    continue
                dst_f = pkg_root / rel_dp / fn
                dst_f.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_f, dst_f)

    (pkg_root / "data").mkdir(parents=True, exist_ok=True)
    (pkg_root / "RELEASE_NOTES.md").write_text(release_notes, encoding="utf-8")

    # Cross-platform Linux/Kylin launcher (strict LF)
    start_sh = """#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

PYTHON_BIN="${OPSSHIELD_PYTHON:-}"
if [ -z "$PYTHON_BIN" ]; then
  if [ -x "$SCRIPT_DIR/.venv/bin/python" ]; then
    PYTHON_BIN="$SCRIPT_DIR/.venv/bin/python"
  elif command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python3)"
  else
    echo "[ERROR] 未检测到 python3，请先安装 Python 3.10+ 或指定 OPSSHIELD_PYTHON 环境变量。"
    exit 1
  fi
fi

if [ $# -eq 0 ]; then
  exec "$PYTHON_BIN" run_server.py --host 0.0.0.0 --port 8890 --no-browser
else
  exec "$PYTHON_BIN" run_server.py "$@"
fi
"""
    with (pkg_root / "start.sh").open("w", encoding="utf-8", newline="\n") as f:
        f.write(start_sh)

    # Windows launcher (CRLF)
    start_bat = (
        "@echo off\r\n"
        "chcp 65001 >nul\r\n"
        "setlocal\r\n"
        "cd /d \"%~dp0\"\r\n"
        "if exist \".venv\\Scripts\\python.exe\" (\r\n"
        "  set \"PY=.venv\\Scripts\\python.exe\"\r\n"
        ") else (\r\n"
        "  set \"PY=python\"\r\n"
        ")\r\n"
        "if \"%~1\"==\"\" (\r\n"
        "  \"%PY%\" run_server.py --host 0.0.0.0 --port 8890\r\n"
        ") else (\r\n"
        "  \"%PY%\" run_server.py %*\r\n"
        ")\r\n"
    )
    (pkg_root / "start.bat").write_bytes(start_bat.encode("utf-8"))

    zip_path = out_dir / f"OpsShield-v{version}-universal.zip"
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for p in sorted(stage_root.rglob("*")):
            if p.is_file():
                zf.write(p, p.relative_to(stage_root).as_posix())
    shutil.rmtree(stage_root, ignore_errors=True)
    print(f"[OK] Built universal package: {zip_path} ({zip_path.stat().st_size / 1024:.1f} KB)")
    return zip_path


def build_win64_exe_zip(python_exe: str, version: str, out_dir: Path, release_notes: str) -> Path:
    print("\n=== [3/4] Building Windows Standalone Executable Package (PyInstaller) ===")
    pyi_root = ROOT_DIR / "build" / "pyinstaller"
    work_dir = pyi_root / "work"
    dist_dir = pyi_root / "dist"
    spec_dir = pyi_root / "spec"
    cache_dir = pyi_root / "cache"
    for d in (work_dir, dist_dir, spec_dir):
        if d.exists():
            shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        python_exe,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--name",
        "OpsShield",
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(work_dir),
        "--specpath",
        str(spec_dir),
        "--add-data",
        f"{ROOT_DIR / 'app' / 'static'};app/static",
        "--add-data",
        f"{ROOT_DIR / 'app' / 'data' / 'vuln_catalog.json'};app/data",
    ]
    for mod in PYINSTALLER_HIDDEN_IMPORTS:
        cmd.extend(["--hidden-import", mod])
    cmd.append(str(ROOT_DIR / "run_server.py"))

    run_cmd(cmd, env={"PYINSTALLER_CONFIG_DIR": str(cache_dir)})

    built_dir = dist_dir / "OpsShield"
    exe_path = built_dir / "OpsShield.exe"
    if not exe_path.exists():
        raise RuntimeError(f"Expected built executable not found: {exe_path}")

    # Smoke-test the actual frozen executable before zipping!
    print("[VERIFY] Smoke-testing frozen OpsShield.exe (--version & --self-test 9/9)...")
    run_cmd([str(exe_path), "--version"], cwd=built_dir)
    run_cmd([str(exe_path), "--self-test"], cwd=built_dir)
    # Remove any empty data/_selftest_tmp residue created during smoke test
    smoke_data = built_dir / "data"
    if smoke_data.exists():
        shutil.rmtree(smoke_data, ignore_errors=True)
    smoke_data.mkdir(parents=True, exist_ok=True)

    (built_dir / "RELEASE_NOTES.md").write_text(release_notes, encoding="utf-8")

    launch_bat = (
        "@echo off\r\n"
        "chcp 65001 >nul\r\n"
        "setlocal\r\n"
        "cd /d \"%~dp0\"\r\n"
        "echo ============================================================\r\n"
        f"echo   OpsShield · 御盾 v{version} 离线独立版\r\n"
        "echo   默认监听 http://127.0.0.1:8890 （支持局域网 0.0.0.0 访问）\r\n"
        "echo ============================================================\r\n"
        "if \"%~1\"==\"\" (\r\n"
        "  \"%~dp0OpsShield.exe\" --host 0.0.0.0 --port 8890\r\n"
        ") else (\r\n"
        "  \"%~dp0OpsShield.exe\" %*\r\n"
        ")\r\n"
        "if errorlevel 1 pause\r\n"
    )
    (built_dir / "启动御盾.bat").write_bytes(launch_bat.encode("utf-8"))

    selftest_bat = (
        "@echo off\r\n"
        "chcp 65001 >nul\r\n"
        "cd /d \"%~dp0\"\r\n"
        "\"%~dp0OpsShield.exe\" --self-test\r\n"
        "pause\r\n"
    )
    (built_dir / "离线自检.bat").write_bytes(selftest_bat.encode("utf-8"))

    # Rename root folder inside zip to versioned directory name
    versioned_folder_name = f"OpsShield-v{version}-win64"
    zip_path = out_dir / f"{versioned_folder_name}.zip"
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for p in sorted(built_dir.rglob("*")):
            if p.is_file():
                arcname = f"{versioned_folder_name}/{p.relative_to(built_dir).as_posix()}"
                zf.write(p, arcname)

    print(f"[OK] Built & verified win64 exe package: {zip_path} ({zip_path.stat().st_size / (1024 * 1024):.2f} MB)")
    return zip_path


def write_checksums_and_manifest(
    version: str,
    ginfo: Dict[str, str],
    out_dir: Path,
    artifacts: List[Path],
    release_notes: str,
) -> Tuple[Path, Path]:
    print("\n=== [4/4] Generating SHA256SUMS & Release Manifest ===")
    sums_lines: List[str] = []
    manifest_files: List[Dict[str, object]] = []
    for art in artifacts:
        digest = sha256_file(art)
        size = art.stat().st_size
        sums_lines.append(f"{digest}  {art.name}")
        manifest_files.append(
            {
                "filename": art.name,
                "size_bytes": size,
                "sha256": digest,
            }
        )

    sums_path = out_dir / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    notes_path = out_dir / "RELEASE_NOTES.md"
    notes_path.write_text(release_notes, encoding="utf-8")

    manifest_path = out_dir / "release_manifest.json"
    manifest_payload = {
        "product": "OpsShield",
        "version": version,
        "tag": f"v{version}",
        "built_at": now_str(),
        "git": ginfo,
        "artifacts": manifest_files,
    }
    manifest_path.write_text(json.dumps(manifest_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[OK] Wrote {sums_path.name} and {manifest_path.name} in {out_dir}")
    return sums_path, manifest_path


def publish_github_release(version: str, out_dir: Path, upload_files: List[Path]) -> None:
    gh_bin = shutil.which("gh")
    if not gh_bin:
        raise RuntimeError("gh CLI not found; cannot publish GitHub Release")
    tag = f"v{version}"
    notes_file = out_dir / "RELEASE_NOTES.md"

    print(f"\n=== Publishing GitHub Release {tag} ===")
    run_cmd(["git", "tag", "-f", tag])
    run_cmd(["git", "push", "origin", "HEAD:orca"])
    run_cmd(["git", "push", "origin", tag, "--force"])

    # Check whether release already exists
    check = subprocess.run(
        [gh_bin, "release", "view", tag],
        cwd=str(ROOT_DIR),
        text=True,
        capture_output=True,
        check=False,
    )
    file_args = [str(p) for p in upload_files]
    if check.returncode == 0:
        run_cmd([gh_bin, "release", "edit", tag, "--title", f"OpsShield {tag}", "--notes-file", str(notes_file)])
        run_cmd([gh_bin, "release", "upload", tag, *file_args, "--clobber"])
    else:
        run_cmd(
            [
                gh_bin,
                "release",
                "create",
                tag,
                *file_args,
                "--title",
                f"OpsShield {tag}",
                "--notes-file",
                str(notes_file),
                "--target",
                "orca",
            ]
        )
    print(f"[OK] Published GitHub Release {tag} successfully!")


def main() -> int:
    parser = argparse.ArgumentParser(description="OpsShield automated verify, offline packager & release publisher")
    parser.add_argument("--bump", choices=("patch", "minor", "major"), help="Increment version in app/__init__.py before building")
    parser.add_argument("--version", dest="explicit_version", help="Set explicit semantic version X.Y.Z before building")
    parser.add_argument("--skip-tests", action="store_true", help="Skip pre-build regression gates (not recommended)")
    parser.add_argument("--skip-exe", action="store_true", help="Skip Windows PyInstaller executable build")
    parser.add_argument("--publish", action="store_true", help="Create/update GitHub Release & push orca branch + tag")
    args = parser.parse_args()

    python_exe = sys.executable
    current_ver = read_version()
    if args.explicit_version:
        write_version(args.explicit_version)
        version = args.explicit_version
    elif args.bump:
        version = bump_semver(current_ver, args.bump)
        write_version(version)
    else:
        version = current_ver

    print(f"=== OpsShield Release Builder (v{version}) ===")

    if not args.skip_tests:
        run_regression_gates(python_exe)

    ginfo = git_info()
    out_dir = ROOT_DIR / "dist" / "releases" / f"v{version}"
    out_dir.mkdir(parents=True, exist_ok=True)
    release_notes = render_release_notes(version, ginfo)

    artifacts: List[Path] = []
    artifacts.append(build_universal_zip(version, out_dir, release_notes))
    if not args.skip_exe:
        artifacts.append(build_win64_exe_zip(python_exe, version, out_dir, release_notes))

    sums_path, manifest_path = write_checksums_and_manifest(version, ginfo, out_dir, artifacts, release_notes)

    if args.publish:
        publish_github_release(version, out_dir, [*artifacts, sums_path, manifest_path])

    print("\n=== Release Build Summary ===")
    print(f"Version : v{version}")
    print(f"Output  : {out_dir}")
    for p in [*artifacts, sums_path, manifest_path]:
        print(f"  - {p.name} ({p.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
