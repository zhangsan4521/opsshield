#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-1.0.0}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CACHE_DIR="${REPO_ROOT}/build/cache"
DIST_DIR="${REPO_ROOT}/dist"

PY_TARBALL="${CACHE_DIR}/cpython-3.11.18+20261215-aarch64-unknown-linux-gnu-install_only_stripped.tar.gz"
WHEELS_DIR="${CACHE_DIR}/wheels_arm64"

if [[ ! -f "${PY_TARBALL}" ]]; then
    echo "[ERROR] Missing ARM64 Python tarball: ${PY_TARBALL}" >&2
    exit 1
fi
if [[ ! -d "${WHEELS_DIR}" ]]; then
    echo "[ERROR] Missing ARM64 wheels directory: ${WHEELS_DIR}" >&2
    exit 1
fi

BUILD_ROOT="/tmp/opsshield-kylin-arm64-build"
rm -rf "${BUILD_ROOT}"
mkdir -p "${BUILD_ROOT}" "${DIST_DIR}"

echo "[1/6] Extracting standalone Python 3.11 aarch64 runtime..."
PY_STAGE="${BUILD_ROOT}/python"
tar -xzf "${PY_TARBALL}" -C "${BUILD_ROOT}"
# Tarball extracts to 'python/'
if [[ ! -x "${PY_STAGE}/bin/python3" ]]; then
    echo "[ERROR] Extracted Python binary missing at ${PY_STAGE}/bin/python3" >&2
    exit 1
fi

# Trim unnecessary stdlib bloat to keep offline installer lean
rm -rf \
    "${PY_STAGE}/lib/python3.11/test" \
    "${PY_STAGE}/lib/python3.11/idlelib" \
    "${PY_STAGE}/lib/python3.11/tkinter" \
    "${PY_STAGE}/lib/python3.11/ensurepip" \
    "${PY_STAGE}/lib/python3.11/turtledemo" \
    "${PY_STAGE}/share" \
    2>/dev/null || true
find "${PY_STAGE}" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true

echo "[2/6] Unpacking ARM64 wheels into site-packages (PEP 427)..."
SITE_STAGE="${BUILD_ROOT}/site-packages"
mkdir -p "${SITE_STAGE}"
python3 - "${WHEELS_DIR}" "${SITE_STAGE}" <<'PYEOF'
import os
import stat
import sys
import zipfile
from pathlib import Path

wheels_dir = Path(sys.argv[1])
site_dir = Path(sys.argv[2])
wheels = sorted(wheels_dir.glob("*.whl"))
if not wheels:
    raise SystemExit("No .whl files found in " + str(wheels_dir))

for whl in wheels:
    with zipfile.ZipFile(whl, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            if name.endswith("/"):
                continue
            parts = name.split("/")
            # Map *.data/purelib/* and *.data/platlib/* directly into site-packages
            if len(parts) >= 3 and parts[0].endswith(".data") and parts[1] in ("purelib", "platlib"):
                rel = "/".join(parts[2:])
            elif parts[0].endswith(".data"):
                # Skip scripts/headers/data not needed for direct PYTHONPATH execution
                continue
            else:
                rel = name

            dest = site_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(dest, "wb") as dst:
                dst.write(src.read())

            unix_mode = info.external_attr >> 16
            if unix_mode:
                os.chmod(dest, stat.S_IMODE(unix_mode))
            elif dest.suffix == ".so" or ".so." in dest.name:
                os.chmod(dest, 0o755)
            else:
                os.chmod(dest, 0o644)

print(f"Unpacked {len(wheels)} wheels cleanly into {site_dir}")
PYEOF

# Remove __pycache__ inside site-packages if any
find "${SITE_STAGE}" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true

echo "[3/6] Staging OpsShield application files..."
APP_STAGE="${BUILD_ROOT}/app_bundle"
mkdir -p "${APP_STAGE}/app"
cp -a "${REPO_ROOT}/run_server.py" "${APP_STAGE}/run_server.py"
cp -a "${REPO_ROOT}/app/." "${APP_STAGE}/app/"
find "${APP_STAGE}" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
find "${APP_STAGE}" -type f -name "*.pyc" -delete 2>/dev/null || true
chmod 0644 "${APP_STAGE}/run_server.py"
find "${APP_STAGE}/app" -type d -exec chmod 0755 {} +
find "${APP_STAGE}/app" -type f -exec chmod 0644 {} +

echo "[4/6] Assembling .deb package (opsshield_${VERSION}_arm64.deb)..."
PKGROOT="${BUILD_ROOT}/deb_pkgroot"
OPT_DIR="${PKGROOT}/opt/opsshield"
mkdir -p \
    "${PKGROOT}/DEBIAN" \
    "${OPT_DIR}" \
    "${PKGROOT}/usr/bin" \
    "${PKGROOT}/usr/share/applications" \
    "${PKGROOT}/usr/share/icons/hicolor/scalable/apps" \
    "${PKGROOT}/usr/share/icons/hicolor/256x256/apps"

cp -a "${PY_STAGE}" "${OPT_DIR}/python"
cp -a "${SITE_STAGE}" "${OPT_DIR}/site-packages"
cp -a "${APP_STAGE}/run_server.py" "${OPT_DIR}/run_server.py"
cp -a "${APP_STAGE}/app" "${OPT_DIR}/app"

cat > "${OPT_DIR}/opsshield-launcher.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

APP_DIR="/opt/opsshield"
PY_BIN="${APP_DIR}/python/bin/python3"
export PYTHONPATH="${APP_DIR}:${APP_DIR}/site-packages"
export LD_LIBRARY_PATH="${APP_DIR}/python/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
export PYTHONDONTWRITEBYTECODE=1

USER_DATA_BASE="${XDG_DATA_HOME:-$HOME/.local/share}/opsshield"
DATA_DIR="${OPSSHIELD_DATA_DIR:-${USER_DATA_BASE}/data}"
PID_FILE="${USER_DATA_BASE}/opsshield.pid"
LOG_FILE="${USER_DATA_BASE}/opsshield.log"
PORT_FILE="${USER_DATA_BASE}/opsshield.port"
mkdir -p "${USER_DATA_BASE}" "${DATA_DIR}"

find_browser() {
    local b
    for b in qaxbrowser-safe-stable qaxbrowser-safe qaxbrowser browser360-cn-stable chromium-browser chromium google-chrome microsoft-edge; do
        if command -v "$b" >/dev/null 2>&1; then
            command -v "$b"
            return 0
        fi
    done
    return 1
}

open_window() {
    local url="$1"
    local browser
    if browser="$(find_browser)"; then
        nohup "${browser}" --app="${url}" >/dev/null 2>&1 &
    elif command -v xdg-open >/dev/null 2>&1; then
        nohup xdg-open "${url}" >/dev/null 2>&1 &
    else
        echo "请在浏览器中打开: ${url}"
    fi
}

check_health() {
    local port="$1"
    "${PY_BIN}" -c "
import json, sys, urllib.request
try:
    with urllib.request.urlopen('http://127.0.0.1:${port}/api/health', timeout=0.8) as r:
        d = json.loads(r.read().decode('utf-8', 'ignore'))
        sys.exit(0 if r.status == 200 and d.get('service') == 'OpsShield' else 1)
except Exception:
    sys.exit(1)
" >/dev/null 2>&1
}

find_running_port() {
    local p
    if [[ -f "${PORT_FILE}" ]]; then
        p="$(cat "${PORT_FILE}" 2>/dev/null || true)"
        if [[ -n "${p}" ]] && check_health "${p}"; then
            echo "${p}"
            return 0
        fi
    fi
    for p in 8090 8890 8891 8892 8893 8894 8895 18090 18890; do
        if check_health "${p}"; then
            echo "${p}"
            return 0
        fi
    done
    return 1
}

CMD="${1:-desktop}"
if [[ $# -gt 0 ]]; then
    shift || true
fi

case "${CMD}" in
    desktop)
        if existing_port="$(find_running_port)"; then
            echo "检测到 OpsShield 已在运行: http://127.0.0.1:${existing_port}"
            open_window "http://127.0.0.1:${existing_port}"
            exit 0
        fi

        TARGET_PORT="$("${PY_BIN}" -c "
import socket
for p in (8090, 8890, 8891, 8892, 8893, 8894, 8895, 18090, 18890):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('127.0.0.1', p))
        s.close()
        print(p)
        break
    except OSError:
        continue
")"
        if [[ -z "${TARGET_PORT}" ]]; then
            echo "[ERROR] 未找到可用监听端口 (8090, 8890-18890)。" >&2
            exit 1
        fi

        echo "${TARGET_PORT}" > "${PORT_FILE}"
        nohup "${PY_BIN}" "${APP_DIR}/run_server.py" \
            --host 127.0.0.1 \
            --port "${TARGET_PORT}" \
            --data-dir "${DATA_DIR}" \
            --no-browser \
            >> "${LOG_FILE}" 2>&1 < /dev/null &
        echo $! > "${PID_FILE}"

        for _ in $(seq 1 40); do
            if check_health "${TARGET_PORT}"; then
                break
            fi
            sleep 0.25
        done
        if ! check_health "${TARGET_PORT}"; then
            echo "[ERROR] OpsShield 启动超时，请查看日志: ${LOG_FILE}" >&2
            tail -n 30 "${LOG_FILE}" >&2 || true
            exit 1
        fi
        open_window "http://127.0.0.1:${TARGET_PORT}"
        ;;
    stop)
        if [[ -f "${PID_FILE}" ]]; then
            PID="$(cat "${PID_FILE}" 2>/dev/null || true)"
            if [[ -n "${PID}" ]] && kill -0 "${PID}" 2>/dev/null; then
                kill "${PID}" 2>/dev/null || true
                sleep 0.5
                kill -9 "${PID}" 2>/dev/null || true
            fi
            rm -f "${PID_FILE}"
        fi
        pkill -f "/opt/opsshield/run_server.py" 2>/dev/null || true
        rm -f "${PORT_FILE}"
        echo "OpsShield 已停止。"
        ;;
    status)
        if running_port="$(find_running_port)"; then
            echo "OpsShield 运行中: http://127.0.0.1:${running_port}"
            echo "数据目录: ${DATA_DIR}"
            echo "日志文件: ${LOG_FILE}"
        else
            echo "OpsShield 未运行。"
            exit 1
        fi
        ;;
    server)
        exec "${PY_BIN}" "${APP_DIR}/run_server.py" --data-dir "${DATA_DIR}" "$@"
        ;;
    --self-test)
        exec "${PY_BIN}" "${APP_DIR}/run_server.py" --data-dir "${DATA_DIR}" --self-test
        ;;
    *)
        exec "${PY_BIN}" "${APP_DIR}/run_server.py" --data-dir "${DATA_DIR}" "${CMD}" "$@"
        ;;
esac
EOF
chmod 0755 "${OPT_DIR}/opsshield-launcher.sh"
ln -sfn "/opt/opsshield/opsshield-launcher.sh" "${PKGROOT}/usr/bin/opsshield"

cat > "${PKGROOT}/usr/share/applications/opsshield.desktop" <<'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=OpsShield
Name[zh_CN]=御盾 OpsShield 漏洞热修平台
GenericName=Security Patching Console
GenericName[zh_CN]=多架构漏洞扫描与热修复控制台
Comment=Multi-architecture vulnerability scanner, air-gap intel sync and L1-L4 zero-downtime hot-patching platform
Comment[zh_CN]=多架构离线漏洞扫描、双态情报同步与零停机热修补平台
Exec=/usr/bin/opsshield desktop
Icon=opsshield
Terminal=false
Categories=System;Security;Utility;
StartupNotify=true
EOF
chmod 0644 "${PKGROOT}/usr/share/applications/opsshield.desktop"

cp -f "${REPO_ROOT}/packaging/assets/opsshield.svg" "${PKGROOT}/usr/share/icons/hicolor/scalable/apps/opsshield.svg"
cp -f "${REPO_ROOT}/packaging/assets/opsshield.png" "${PKGROOT}/usr/share/icons/hicolor/256x256/apps/opsshield.png"
chmod 0644 \
    "${PKGROOT}/usr/share/icons/hicolor/scalable/apps/opsshield.svg" \
    "${PKGROOT}/usr/share/icons/hicolor/256x256/apps/opsshield.png"

INSTALLED_SIZE="$(du -sk "${PKGROOT}/opt" "${PKGROOT}/usr" | awk '{sum += $1} END {print sum}')"
cat > "${PKGROOT}/DEBIAN/control" <<EOF
Package: opsshield
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: arm64
Installed-Size: ${INSTALLED_SIZE}
Depends: libc6 (>= 2.28)
Maintainer: OpsShield Team <ops@opsshield.local>
Description: OpsShield (御盾) multi-architecture vulnerability scanner and hot-patching desktop console
 Offline-ready desktop application bundling Python 3.11 aarch64 runtime and all
 backend/frontend dependencies for Kylin Desktop V10 (ARM64).
EOF
chmod 0644 "${PKGROOT}/DEBIAN/control"

cat > "${PKGROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi

# Create desktop shortcut for the invoking sudo user if available
TARGET_USER="${SUDO_USER:-}"
if [ -n "${TARGET_USER}" ] && [ "${TARGET_USER}" != "root" ]; then
    USER_HOME="$(getent passwd "${TARGET_USER}" | cut -d: -f6 || true)"
    if [ -n "${USER_HOME}" ]; then
        for DESK in "${USER_HOME}/桌面" "${USER_HOME}/Desktop"; do
            if [ -d "${DESK}" ]; then
                cp -f /usr/share/applications/opsshield.desktop "${DESK}/opsshield.desktop"
                chown "${TARGET_USER}:${TARGET_USER}" "${DESK}/opsshield.desktop" 2>/dev/null || true
                chmod 0755 "${DESK}/opsshield.desktop" 2>/dev/null || true
                break
            fi
        done
    fi
fi

echo "OpsShield (御盾) 安装完成！请从开始菜单/桌面图标启动，或在终端执行: opsshield desktop"
exit 0
EOF
chmod 0755 "${PKGROOT}/DEBIAN/postinst"

cat > "${PKGROOT}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ -x /usr/bin/opsshield ]; then
    /usr/bin/opsshield stop >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 0755 "${PKGROOT}/DEBIAN/prerm"

DEB_OUT="${DIST_DIR}/opsshield_${VERSION}_arm64.deb"
rm -f "${DEB_OUT}"
dpkg-deb --root-owner-group --build "${PKGROOT}" "${DEB_OUT}"

echo "[5/6] Assembling portable tarball (OpsShield-v${VERSION}-kylin-arm64.tar.gz)..."
PORTABLE_NAME="OpsShield-v${VERSION}-kylin-arm64"
PORTABLE_DIR="${BUILD_ROOT}/${PORTABLE_NAME}"
mkdir -p "${PORTABLE_DIR}/data"
cp -a "${PY_STAGE}" "${PORTABLE_DIR}/python"
cp -a "${SITE_STAGE}" "${PORTABLE_DIR}/site-packages"
cp -a "${APP_STAGE}/run_server.py" "${PORTABLE_DIR}/run_server.py"
cp -a "${APP_STAGE}/app" "${PORTABLE_DIR}/app"
cp -f "${REPO_ROOT}/packaging/assets/opsshield.png" "${PORTABLE_DIR}/opsshield.png"
cp -f "${REPO_ROOT}/packaging/assets/opsshield.svg" "${PORTABLE_DIR}/opsshield.svg"

cat > "${PORTABLE_DIR}/opsshield-desktop.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY_BIN="${APP_DIR}/python/bin/python3"
export PYTHONPATH="${APP_DIR}:${APP_DIR}/site-packages"
export LD_LIBRARY_PATH="${APP_DIR}/python/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
export PYTHONDONTWRITEBYTECODE=1

DATA_DIR="${OPSSHIELD_DATA_DIR:-${APP_DIR}/data}"
PID_FILE="${DATA_DIR}/opsshield.pid"
LOG_FILE="${DATA_DIR}/opsshield.log"
PORT_FILE="${DATA_DIR}/opsshield.port"
mkdir -p "${DATA_DIR}"

find_browser() {
    local b
    for b in qaxbrowser-safe-stable qaxbrowser-safe qaxbrowser browser360-cn-stable chromium-browser chromium google-chrome microsoft-edge; do
        if command -v "$b" >/dev/null 2>&1; then
            command -v "$b"
            return 0
        fi
    done
    return 1
}

open_window() {
    local url="$1"
    local browser
    if browser="$(find_browser)"; then
        nohup "${browser}" --app="${url}" >/dev/null 2>&1 < /dev/null &
    elif command -v xdg-open >/dev/null 2>&1; then
        nohup xdg-open "${url}" >/dev/null 2>&1 < /dev/null &
    else
        echo "请在浏览器中打开: ${url}"
    fi
}

notify_user() {
    local title="$1"
    local body="$2"
    if command -v notify-send >/dev/null 2>&1; then
        notify-send "${title}" "${body}" >/dev/null 2>&1 || true
    fi
}

check_health() {
    local port="$1"
    "${PY_BIN}" -c "
import json, sys, urllib.request
try:
    with urllib.request.urlopen('http://127.0.0.1:${port}/api/health', timeout=0.8) as r:
        d = json.loads(r.read().decode('utf-8', 'ignore'))
        sys.exit(0 if r.status == 200 and d.get('service') == 'OpsShield' else 1)
except Exception:
    sys.exit(1)
" >/dev/null 2>&1
}

find_running_port() {
    local p
    if [[ -f "${PORT_FILE}" ]]; then
        p="$(cat "${PORT_FILE}" 2>/dev/null || true)"
        if [[ -n "${p}" ]] && check_health "${p}"; then
            echo "${p}"
            return 0
        fi
    fi
    for p in 8090 8890 8891 8892 8893 8894 8895 18090 18890; do
        if check_health "${p}"; then
            echo "${p}"
            return 0
        fi
    done
    return 1
}

CMD="${1:-desktop}"
if [[ $# -gt 0 ]]; then
    shift || true
fi

case "${CMD}" in
    desktop)
        if existing_port="$(find_running_port)"; then
            echo "检测到 OpsShield 已在运行: http://127.0.0.1:${existing_port}"
            open_window "http://127.0.0.1:${existing_port}"
            exit 0
        fi

        TARGET_PORT="$("${PY_BIN}" -c "
import socket
for p in (8090, 8890, 8891, 8892, 8893, 8894, 8895, 18090, 18890):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('127.0.0.1', p))
        s.close()
        print(p)
        break
    except OSError:
        continue
")"
        if [[ -z "${TARGET_PORT}" ]]; then
            echo "[ERROR] 未找到可用监听端口 (8090, 8890-18890)。" >&2
            notify_user "OpsShield 御盾启动失败" "未找到可用监听端口 (8090, 8890-18890)"
            exit 1
        fi

        echo "${TARGET_PORT}" > "${PORT_FILE}"
        nohup "${PY_BIN}" "${APP_DIR}/run_server.py" \
            --host 127.0.0.1 \
            --port "${TARGET_PORT}" \
            --data-dir "${DATA_DIR}" \
            --no-browser \
            >> "${LOG_FILE}" 2>&1 < /dev/null &
        echo $! > "${PID_FILE}"

        for _ in $(seq 1 40); do
            if check_health "${TARGET_PORT}"; then
                break
            fi
            sleep 0.25
        done
        if ! check_health "${TARGET_PORT}"; then
            echo "[ERROR] OpsShield 启动超时，请查看日志: ${LOG_FILE}" >&2
            notify_user "OpsShield 御盾启动超时" "请查看日志: ${LOG_FILE}"
            tail -n 30 "${LOG_FILE}" >&2 || true
            exit 1
        fi
        open_window "http://127.0.0.1:${TARGET_PORT}"
        ;;
    stop)
        if [[ -f "${PID_FILE}" ]]; then
            PID="$(cat "${PID_FILE}" 2>/dev/null || true)"
            if [[ -n "${PID}" ]] && kill -0 "${PID}" 2>/dev/null; then
                kill "${PID}" 2>/dev/null || true
                sleep 0.5
                kill -9 "${PID}" 2>/dev/null || true
            fi
            rm -f "${PID_FILE}"
        fi
        pkill -f "${APP_DIR}/run_server.py" 2>/dev/null || true
        rm -f "${PORT_FILE}"
        echo "OpsShield 已停止。"
        notify_user "OpsShield 御盾" "后台服务已停止。"
        ;;
    status)
        if running_port="$(find_running_port)"; then
            echo "OpsShield 运行中: http://127.0.0.1:${running_port}"
            echo "数据目录: ${DATA_DIR}"
            echo "日志文件: ${LOG_FILE}"
        else
            echo "OpsShield 未运行。"
            exit 1
        fi
        ;;
    server)
        exec "${PY_BIN}" "${APP_DIR}/run_server.py" --data-dir "${DATA_DIR}" "$@"
        ;;
    --self-test)
        exec "${PY_BIN}" "${APP_DIR}/run_server.py" --data-dir "${DATA_DIR}" --self-test
        ;;
    *)
        exec "${PY_BIN}" "${APP_DIR}/run_server.py" --data-dir "${DATA_DIR}" "${CMD}" "$@"
        ;;
esac
EOF
chmod 0755 "${PORTABLE_DIR}/opsshield-desktop.sh"

cat > "${PORTABLE_DIR}/OpsShield.desktop" <<'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=OpsShield 御盾（便携版）
Exec=sh -c 'cd "$(dirname "$1")" && ./opsshield-desktop.sh desktop' _ %k
Icon=opsshield
Terminal=false
Categories=System;Security;Utility;
StartupNotify=true
EOF
chmod 0755 "${PORTABLE_DIR}/OpsShield.desktop"

cat > "${PORTABLE_DIR}/停止御盾桌面版.desktop" <<'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=停止 OpsShield 御盾
Exec=sh -c 'cd "$(dirname "$1")" && ./opsshield-desktop.sh stop' _ %k
Icon=opsshield
Terminal=false
Categories=System;Security;Utility;
StartupNotify=false
EOF
chmod 0755 "${PORTABLE_DIR}/停止御盾桌面版.desktop"

cat > "${PORTABLE_DIR}/使用说明.txt" <<EOF
OpsShield · 御盾 — 银河麒麟桌面版 V10 ARM64 (aarch64) 便携版 (v${VERSION})
=======================================================================

一、运行环境
- 适用平台：银河麒麟桌面操作系统 V10（飞腾/鲲鹏 ARM64 / aarch64，glibc >= 2.28）
- 内置离线 Python 3.11.18 ARM64 运行时与全部依赖，断网零依赖直接运行。

二、启动与停止（无黑框后台静默启动）
1. 双击「OpsShield.desktop」或运行 ./opsshield-desktop.sh：
   - 无黑色终端窗口，后台静默启动服务并自动拉起奇安信/360/Chromium 独立 App 窗口。
   - 若已在运行，重复双击直接唤起桌面窗口，不会重复启动进程。
2. 停止后台服务：双击「停止御盾桌面版.desktop」或运行 ./opsshield-desktop.sh stop。
3. 查看运行状态 / 局域网服务 / 自检：
   ./opsshield-desktop.sh status
   ./opsshield-desktop.sh server --host 0.0.0.0 --port 8090
   ./opsshield-desktop.sh --self-test
4. 数据与运行日志默认存放在同级 data/ 目录（日志：data/opsshield.log）。

三、如使用 .deb 安装包
   sudo dpkg -i opsshield_${VERSION}_arm64.deb
   安装后可直接点击桌面图标/开始菜单无黑框启动，或在终端运行：
   opsshield desktop    # 启动桌面窗口
   opsshield status     # 查看状态
   opsshield stop       # 停止后台服务
   opsshield --self-test

四、银河麒麟 KYSEC 提示
   若目标机器开启 KYSEC 强制执行模式（enforcing）阻止未签名二进制执行，
   请由管理员在系统安全中心放行 /opt/opsshield 或便携版解压目录，或执行：
   sudo setstatus softmode   # （仅排查验证时参考，生产环境推荐白名单放行）
EOF
chmod 0644 "${PORTABLE_DIR}/使用说明.txt"

TAR_OUT="${DIST_DIR}/${PORTABLE_NAME}.tar.gz"
rm -f "${TAR_OUT}"
tar -czf "${TAR_OUT}" -C "${BUILD_ROOT}" "${PORTABLE_NAME}"

echo "[6/6] Auditing ARM64 binaries, GLIBC ABI, and script line endings..."
echo "--- dpkg-deb --info ---"
dpkg-deb --info "${DEB_OUT}"

echo "--- dpkg-deb --contents (key entries) ---"
dpkg-deb --contents "${DEB_OUT}" | grep -E "python3$|libpython3\.11|index\.html|architecture\.html|vuln_catalog\.json|/usr/bin/opsshield|opsshield\.desktop|icons/hicolor" | head -n 30

echo "--- ELF architecture & max GLIBC audit ---"
python3 - "${OPT_DIR}" <<'PYEOF'
import re
import subprocess
import sys
from pathlib import Path

opt_dir = Path(sys.argv[1])
targets = []
py_bin = opt_dir / "python" / "bin" / "python3.11"
if py_bin.exists():
    targets.append(py_bin)
targets.extend(sorted((opt_dir / "python" / "lib").glob("libpython3.11.so*")))
targets.extend(sorted((opt_dir / "site-packages").rglob("*.so")))

# Deduplicate resolved symlinks
seen = set()
uniq_targets = []
for t in targets:
    if t.is_symlink():
        rt = t.resolve()
        if rt in seen:
            continue
        seen.add(rt)
        uniq_targets.append(rt)
    else:
        if t in seen:
            continue
        seen.add(t)
        uniq_targets.append(t)

if not uniq_targets:
    raise SystemExit("No ELF binaries found to audit!")

bad_arch = []
max_glibc = (0, 0)
max_glibc_file = ""
glibc_re = re.compile(r"GLIBC_(\d+)\.(\d+)(?:\.(\d+))?")

for bin_path in uniq_targets:
    f_out = subprocess.check_output(["file", "-b", str(bin_path)], text=True).strip()
    if "ELF" in f_out and "ARM aarch64" not in f_out:
        bad_arch.append((str(bin_path), f_out))
    if "ELF" in f_out:
        v_out = subprocess.check_output(["readelf", "-V", str(bin_path)], text=True, stderr=subprocess.DEVNULL)
        for m in glibc_re.finditer(v_out):
            ver = (int(m.group(1)), int(m.group(2)))
            if ver > max_glibc:
                max_glibc = ver
                max_glibc_file = str(bin_path.relative_to(opt_dir))

print(f"Audited {len(uniq_targets)} ELF files (python + libpython + site-packages .so)")
print(f"Max required GLIBC version: GLIBC_{max_glibc[0]}.{max_glibc[1]} (from {max_glibc_file})")
if bad_arch:
    print("NON-AARCH64 BINARIES FOUND:", bad_arch, file=sys.stderr)
    sys.exit(2)
if max_glibc > (2, 31):
    print(f"WARNING: GLIBC_{max_glibc[0]}.{max_glibc[1]} exceeds Kylin Desktop V10 SP1 (2.31)!", file=sys.stderr)
    sys.exit(3)
print("AUDIT PASSED: 100% ARM aarch64, GLIBC <= 2.31")
PYEOF

echo "--- Line ending & windowless desktop entry audit ---"
for f in \
    "${OPT_DIR}/opsshield-launcher.sh" \
    "${PKGROOT}/usr/share/applications/opsshield.desktop" \
    "${PKGROOT}/DEBIAN/control" \
    "${PKGROOT}/DEBIAN/postinst" \
    "${PKGROOT}/DEBIAN/prerm" \
    "${PORTABLE_DIR}/opsshield-desktop.sh" \
    "${PORTABLE_DIR}/OpsShield.desktop" \
    "${PORTABLE_DIR}/停止御盾桌面版.desktop"; do
    if grep -q $'\r' "$f"; then
        echo "[ERROR] CRLF detected in $f" >&2
        exit 4
    fi
done
for df in \
    "${PKGROOT}/usr/share/applications/opsshield.desktop" \
    "${PORTABLE_DIR}/OpsShield.desktop" \
    "${PORTABLE_DIR}/停止御盾桌面版.desktop"; do
    if ! grep -q "^Terminal=false$" "$df" || grep -q "^Terminal=true" "$df"; then
        echo "[ERROR] Expected Terminal=false in $df" >&2
        exit 5
    fi
done
echo "LF CHECK & WINDOWLESS DESKTOP CHECK PASSED"

rm -rf "${BUILD_ROOT}"
echo "SUCCESS: Built ${DEB_OUT} and ${TAR_OUT}"
ls -lh "${DEB_OUT}" "${TAR_OUT}"
