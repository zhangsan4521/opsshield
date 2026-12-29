"""Agentless multi-architecture vulnerability scanner, OS/KYSEC fingerprinter, backport analyzer & stale memory .so detector."""

from __future__ import annotations

import json
import platform
import re
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.database import add_audit_log, get_conn, get_data_dir, now_iso, redact_text, serialize_host
from app.paths import get_resource_root
from app.services.intel_sync import load_runtime_catalog, save_runtime_catalog

DEFAULT_CATALOG_PATH = get_resource_root() / "app" / "data" / "vuln_catalog.json"


def load_vuln_catalog() -> Dict[str, Any]:
    return load_runtime_catalog()


def save_custom_catalog(catalog: Dict[str, Any]) -> Dict[str, Any]:
    if "advisories" not in catalog or not isinstance(catalog["advisories"], list):
        raise ValueError("漏洞库 JSON 缺少 advisories 数组字段")
    saved = save_runtime_catalog(catalog)
    add_audit_log(
        category="scan",
        action="导入离线漏洞库",
        target=saved.get("catalog_version", "custom"),
        result="success",
        detail={"advisories_count": len(saved["advisories"]), "kev_count": saved.get("kev_count", 0)},
    )
    return saved


def parse_version_tuple(version_str: str) -> Tuple[Any, ...]:
    """Parse flexible Linux/Windows/OpenSSH/OpenSSL version strings into comparable tokens."""
    if not version_str:
        return (0,)
    # Extract leading numeric/alpha version core before distro suffix if needed
    tokens = re.findall(r"\d+|[a-zA-Z]+", version_str.lower())
    parsed: List[Any] = []
    for tok in tokens:
        if tok.isdigit():
            parsed.append((0, int(tok)))
        else:
            parsed.append((1, tok))
    return tuple(parsed)


def _strip_distro_release(version_str: str) -> str:
    """Return upstream base version before '-' (e.g. '1.18.0-6ubuntu14.3' -> '1.18.0')."""
    return version_str.split("-")[0].strip()


def compare_versions(v1: str, v2: str) -> int:
    """Return -1 if v1 < v2, 0 if equal, 1 if v1 > v2."""
    t1 = parse_version_tuple(v1)
    t2 = parse_version_tuple(v2)
    # Pad shorter tuple for fair numeric comparison
    max_len = max(len(t1), len(t2))
    p1 = list(t1) + [(0, 0)] * (max_len - len(t1))
    p2 = list(t2) + [(0, 0)] * (max_len - len(t2))
    for a, b in zip(p1, p2):
        if a == b:
            continue
        if a[0] == b[0]:
            return -1 if a[1] < b[1] else 1
        # Numeric vs alpha: e.g. '1.1.1f' vs '1.1.1z', or 'p1' vs release
        return -1 if a[0] < b[0] else 1
    return 0


def _os_backport_key(os_family: str, os_version: str) -> str:
    fam = (os_family or "").lower()
    ver = (os_version or "").lower()
    if fam == "ubuntu":
        m = re.search(r"(\d+\.\d+)", ver)
        return f"ubuntu-{m.group(1)}" if m else "ubuntu-22.04"
    if fam == "kylin-server":
        return "kylin-server-v10"
    if fam == "kylin-desktop":
        return "kylin-desktop-v10"
    if fam == "centos":
        m = re.search(r"(\d+)", ver)
        return f"centos-{m.group(1)}" if m else "centos-7"
    return fam


def _resolve_patch_level(advisory: Dict[str, Any], topology: str) -> str:
    if topology in ("cluster_node", "lb_node"):
        return advisory.get("cluster_patch_level") or advisory.get("default_patch_level", "L2")
    return advisory.get("default_patch_level", "L3")


PATCH_STRATEGY_LABELS = {
    "L1": "L1 真热修复（零中断平滑热切 / 防失联看门狗）",
    "L2": "L2 集群滚动升级（节点摘流→升级→探针恢复→挂回，对外零中断）",
    "L3": "L3 软链蓝绿秒级切换（原子 ln -sfn + 10s 探针异常自动回退）",
    "L4": "L4 静默预装待维护窗重启（严禁自动重启业务机）",
}


def collect_local_host_fingerprint() -> Dict[str, Any]:
    """100% read-only local machine inspection (Windows / Linux)."""
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    arch = "aarch64" if machine in ("arm64", "aarch64") else "x86_64"
    components: List[Dict[str, Any]] = [
        {
            "name": "python",
            "version": platform.python_version(),
            "source": "本机运行环境(只读采集)",
            "service": "runtime",
            "port": 0,
        }
    ]
    os_family = "windows" if sys_name == "windows" else "ubuntu"
    os_name = f"{platform.system()} {platform.release()}"
    os_version = platform.version()
    pkg_manager = "msu" if sys_name == "windows" else "deb"
    kysec_mode = "n/a"
    glibc_version = "N/A (Win32)" if sys_name == "windows" else ""
    kernel_version = platform.version()

    if sys_name == "windows":
        installed_kbs: List[str] = []
        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", "(Get-HotFix | Select-Object -ExpandProperty HotFixID) -join ','"],
                capture_output=True,
                text=True,
                timeout=6,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                installed_kbs = [kb.strip() for kb in proc.stdout.strip().split(",") if kb.strip()]
        except Exception:
            pass
        components.append(
            {
                "name": "windows-kb",
                "version": platform.version(),
                "source": f"Windows HotFix (已装 {len(installed_kbs)} 个补丁)",
                "service": "wuauserv",
                "port": 0,
                "installed_kbs": installed_kbs[:30],
            }
        )
    else:
        # Read-only Linux fingerprint
        os_release = Path("/etc/os-release")
        if os_release.exists():
            txt = os_release.read_text(encoding="utf-8", errors="ignore")
            m_name = re.search(r'PRETTY_NAME="([^"]+)"', txt)
            if m_name:
                os_name = m_name.group(1)
            if "kylin" in txt.lower():
                if Path("/usr/bin/rpm").exists():
                    os_family, pkg_manager = "kylin-server", "rpm"
                else:
                    os_family, pkg_manager = "kylin-desktop", "deb"
            elif "centos" in txt.lower():
                os_family, pkg_manager = "centos", "rpm"
            elif "rocky" in txt.lower():
                os_family, pkg_manager = "rocky", "rpm"

    return {
        "os_family": os_family,
        "os_name": os_name,
        "os_version": os_version,
        "arch": arch,
        "pkg_manager": pkg_manager,
        "kysec_mode": kysec_mode,
        "glibc_version": glibc_version,
        "kernel_version": kernel_version,
        "installed_components": components,
        "runtime_maps": [],
    }


def _probe_ssh_banner(ip: str, port: int, timeout: float = 6.0) -> Tuple[bool, str, str]:
    """Pre-flight raw TCP + SSH banner probe with actionable Chinese diagnostics."""
    host_ip = (ip or "").strip()
    if not host_ip:
        return False, "主机 IP/地址为空，请在主机设置中填写正确地址", ""

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        try:
            sock.connect((host_ip, port))
        except socket.timeout:
            if host_ip.startswith("10.0.2."):
                return (
                    False,
                    f"SSH 连接超时（{host_ip}:{port}）：检测到 10.0.2.x 是 VirtualBox/QEMU 的 NAT 内部地址，宿主机无法直连。"
                    "请改用端口转发地址（如 127.0.0.1:22223）或切换至桥接 / 仅主机模式。",
                    "",
                )
            return (
                False,
                f"TCP 连接超时（{host_ip}:{port}）：请确认目标 IP 与端口正确、网络路由可达，且目标主机防火墙已放行 {port} 端口。",
                "",
            )
        except ConnectionRefusedError:
            return (
                False,
                f"端口 {host_ip}:{port} 拒绝连接：目标主机未安装或未启动 SSH 服务。"
                "请在目标机执行：sudo apt install -y openssh-server && sudo systemctl enable --now ssh（麒麟服务器版使用 yum/dnf）。",
                "",
            )
        except OSError as exc:
            return False, redact_text(f"无法建立 TCP 连接（{host_ip}:{port}）：{exc}"), ""

        try:
            data = sock.recv(256)
        except socket.timeout:
            return (
                False,
                "TCP 端口已连通但未收到 SSH 握手（No SSH Banner / No existing session）："
                "常见原因 ① 麒麟桌面「安全中心 → 网络保护/防火墙」或 ufw/iptables 正在拦截 22 端口（请放行 22 端口或关闭防火墙拦截）；"
                "② 虚拟机未运行 sshd（执行 ss -tlnp | grep :22 核查）；"
                "③ QEMU 端口转发模式下虚拟机网卡 IP 不再是 10.0.2.15。",
                "",
            )
        except OSError as exc:
            return False, redact_text(f"读取 SSH 握手失败（{host_ip}:{port}）：{exc}"), ""

        if not data:
            return (
                False,
                f"TCP 端口 {host_ip}:{port} 连接后立即断开（空响应）："
                "常见于虚拟机端口转发目标端口未监听（sshd 未启动）或安全策略直接丢弃连接。",
                "",
            )

        banner = data.decode("utf-8", errors="ignore").strip().splitlines()[0]
        if not banner.upper().startswith("SSH-"):
            return (
                False,
                f"端口 {host_ip}:{port} 返回的不是 SSH 协议握手（收到：{banner[:40]}），请确认填写的是 SSH 端口。",
                banner,
            )
        return True, "SSH 协议握手正常", banner
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _load_pkey_from_string(pem_text: str) -> Any:
    """Load RSA / Ed25519 / ECDSA private key from raw PEM string."""
    import io
    import paramiko

    last_err: Optional[Exception] = None
    for cls_name in ("RSAKey", "Ed25519Key", "ECDSAKey"):
        cls = getattr(paramiko, cls_name, None)
        if cls is None:
            continue
        try:
            return cls.from_private_key(io.StringIO(pem_text))
        except Exception as exc:
            last_err = exc
    raise ValueError(f"无法解析私钥内容（仅支持 RSA/Ed25519/ECDSA PEM）: {last_err}")


def _collect_ssh_readonly(host: Dict[str, Any]) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """Read-only Paramiko SSH fingerprint & installed component collector."""
    try:
        import paramiko
    except ImportError:
        return False, "缺少 paramiko 依赖，无法执行 SSH 扫描", None

    ip = (host.get("ip") or "").strip()
    port = int(host.get("port") or 22)
    username = (host.get("username") or "root").strip()
    secret = host.get("_raw_secret", "")
    auth_type = (host.get("auth_type") or "password").strip()

    # Pre-flight raw TCP + SSH banner check for crisp Chinese diagnostics
    banner_ok, banner_msg, _ = _probe_ssh_banner(ip, port, timeout=6.0)
    if not banner_ok:
        return False, banner_msg, None

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    transport = None
    try:
        connect_kwargs: Dict[str, Any] = {
            "hostname": ip,
            "port": port,
            "username": username,
            "timeout": 10,
            "banner_timeout": 15,
            "auth_timeout": 10,
        }
        if auth_type == "key" and secret:
            if Path(secret).exists():
                connect_kwargs["key_filename"] = secret
            else:
                connect_kwargs["pkey"] = _load_pkey_from_string(secret)
        elif secret:
            connect_kwargs["password"] = secret
            # Prevent local ~/.ssh keys from exhausting server MaxAuthTries
            connect_kwargs["look_for_keys"] = False
            connect_kwargs["allow_agent"] = False

        used_kbi = False
        try:
            client.connect(**connect_kwargs)
        except (paramiko.ssh_exception.BadAuthenticationType, paramiko.ssh_exception.AuthenticationException):
            if auth_type != "password" or not secret:
                raise
            # Automatic PAM keyboard-interactive fallback (common on Kylin/CentOS hardened sshd)
            transport = paramiko.Transport((ip, port))
            transport.banner_timeout = 15
            transport.auth_timeout = 10
            transport.start_client(timeout=10)

            def _kbi_handler(_title: str, _instructions: str, prompt_list: List[Tuple[str, bool]]) -> List[str]:
                return [secret for _ in prompt_list]

            transport.auth_interactive(username, _kbi_handler)
            if not transport.is_authenticated():
                raise paramiko.ssh_exception.AuthenticationException("keyboard-interactive auth failed")
            used_kbi = True

        def run_ro(cmd: str) -> str:
            if used_kbi and transport is not None:
                chan = transport.open_session(timeout=8)
                chan.exec_command(cmd)
                out = chan.makefile("r", -1).read().decode("utf-8", errors="ignore").strip()
                chan.close()
                return out
            _, stdout, _ = client.exec_command(cmd, timeout=8)
            return stdout.read().decode("utf-8", errors="ignore").strip()

        arch = run_ro("uname -m") or host.get("arch", "x86_64")
        kernel = run_ro("uname -r") or host.get("kernel_version", "")
        os_rel = run_ro("cat /etc/os-release 2>/dev/null || true")
        kysec = run_ro("getstatus 2>/dev/null | head -n 3 || echo n/a")
        glibc = run_ro("ldd --version 2>/dev/null | head -n 1 || true")

        # Distinguish Kylin Server (RPM) vs Kylin Desktop (DEB)
        has_rpm = bool(run_ro("command -v rpm 2>/dev/null"))
        has_dpkg = bool(run_ro("command -v dpkg-query 2>/dev/null"))
        pkg_manager = "rpm" if has_rpm and not has_dpkg else ("deb" if has_dpkg else host.get("pkg_manager", "rpm"))
        os_family = host.get("os_family", "ubuntu")
        if "kylin" in os_rel.lower():
            os_family = "kylin-server" if pkg_manager == "rpm" else "kylin-desktop"
        elif "ubuntu" in os_rel.lower():
            os_family = "ubuntu"
        elif "centos" in os_rel.lower():
            os_family = "centos"
        elif "rocky" in os_rel.lower():
            os_family = "rocky"

        # Collect versions of key components (strictly read-only)
        target_pkgs = ["nginx", "openssh-server", "openssh", "openssl", "redis", "docker-ce", "postgresql", "mysql-community-server", "glibc"]
        installed: List[Dict[str, Any]] = []
        if pkg_manager == "rpm":
            raw_pkgs = run_ro("rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n' 2>/dev/null | grep -iE 'nginx|openssh|openssl|redis|docker|postgres|mysql|tomcat|glibc' | head -n 40")
        else:
            raw_pkgs = run_ro("dpkg-query -W -f='${Package}\t${Version}\n' 2>/dev/null | grep -iE 'nginx|openssh|openssl|libssl|redis|docker|postgres|mysql|tomcat|libc6' | head -n 40")

        seen = set()
        for line in raw_pkgs.splitlines():
            parts = line.split("\t")
            if len(parts) != 2:
                continue
            pkg_name, pkg_ver = parts[0].lower(), parts[1].strip()
            for norm in ("nginx", "openssh", "openssl", "redis", "docker", "postgresql", "mysql", "tomcat", "glibc"):
                if norm in pkg_name and norm not in seen:
                    seen.add(norm)
                    installed.append({
                        "name": norm,
                        "version": pkg_ver,
                        "source": f"系统源包({pkg_manager.upper()})",
                        "service": norm,
                        "port": 0,
                    })

        # Check stale deleted libssl.so in /proc/<pid>/maps (100% read-only)
        stale_raw = run_ro("grep -l 'libssl.*deleted' /proc/[0-9]*/maps 2>/dev/null | head -n 10 || true")
        runtime_maps: List[Dict[str, Any]] = []
        for path in stale_raw.splitlines():
            m = re.search(r"/proc/(\d+)/maps", path)
            if m:
                pid = int(m.group(1))
                comm = run_ro(f"cat /proc/{pid}/comm 2>/dev/null || echo unknown")
                runtime_maps.append({
                    "pid": pid,
                    "process": comm,
                    "component": "openssl",
                    "mapped_lib": "libssl.so (deleted)",
                    "loaded_version": "old-in-memory",
                    "disk_version": "updated-on-disk",
                    "cve_id": "CVE-2024-5535",
                })

        return True, "SSH 只读指纹与漏洞基线采集成功", {
            "os_family": os_family,
            "arch": "aarch64" if "aarch64" in arch or "arm64" in arch else "x86_64",
            "pkg_manager": pkg_manager,
            "kernel_version": kernel,
            "glibc_version": glibc[:60] if glibc else host.get("glibc_version", ""),
            "kysec_mode": "enforcing" if "enforcing" in kysec.lower() or "on" in kysec.lower() else ("softmode" if "soft" in kysec.lower() else "n/a"),
            "installed_components": installed if installed else host.get("installed_components", []),
            "runtime_maps": runtime_maps,
        }
    except paramiko.ssh_exception.AuthenticationException:
        return (
            False,
            "SSH 认证失败：请确认用户名、密码正确，且目标机 /etc/ssh/sshd_config 未禁止该用户密码登录（如 PermitRootLogin / PasswordAuthentication）。",
            None,
        )
    except Exception as exc:
        return False, redact_text(f"SSH 连接失败: {exc}"), None
    finally:
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        client.close()


def test_host_connection(host_row: Dict[str, Any]) -> Dict[str, Any]:
    """Test read-only reachability for mock / local / ssh / winrm hosts."""
    proto = host_row.get("protocol", "mock")
    if proto == "mock":
        return {
            "ok": True,
            "protocol": "mock",
            "latency_ms": 8,
            "message": f"仿真节点 {host_row['name']} ({host_row['arch']}/{host_row['pkg_manager'].upper()}) 连接探测正常（只读模式）",
        }
    if proto == "local":
        fp = collect_local_host_fingerprint()
        return {
            "ok": True,
            "protocol": "local",
            "latency_ms": 4,
            "message": f"本机只读自检就绪：{fp['os_name']} ({fp['arch']})",
            "fingerprint": fp,
        }
    if proto == "ssh":
        ok, msg, fp = _collect_ssh_readonly(host_row)
        return {"ok": ok, "protocol": "ssh", "message": msg, "fingerprint": fp}
    if proto == "winrm":
        # Non-intrusive TCP port probe for WinRM 5985/5986
        try:
            with socket.create_connection((host_row["ip"], int(host_row.get("port") or 5985)), timeout=3):
                return {"ok": True, "protocol": "winrm", "message": f"WinRM 端口 {host_row['ip']}:{host_row.get('port', 5985)} 连通正常（只读探测）"}
        except Exception as exc:
            return {"ok": False, "protocol": "winrm", "message": redact_text(f"WinRM 端口不可达: {exc}")}
    return {"ok": False, "protocol": proto, "message": "未知协议类型"}


def evaluate_host_findings(host: Dict[str, Any], catalog: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Evaluate installed components + runtime memory maps against the vulnerability catalog."""
    findings: List[Dict[str, Any]] = []
    os_family = host["os_family"]
    os_version = host["os_version"]
    arch = host["arch"]
    pkg_manager = host["pkg_manager"]
    topology = host["topology"]
    bp_key = _os_backport_key(os_family, os_version)
    components = host.get("installed_components") or []
    runtime_maps = host.get("runtime_maps") or []
    advisories = catalog.get("advisories", [])

    comp_map = {c["name"].lower(): c for c in components}

    for adv in advisories:
        if adv.get("match_mode") == "advisory_only":
            continue
        if os_family not in adv.get("os_families", []):
            continue
        comp_name = adv["component"].lower()
        comp = comp_map.get(comp_name)
        if not comp:
            continue

        cur_ver = str(comp.get("version", ""))
        cve_id = adv["cve_id"]
        cvss = float(adv.get("cvss", 7.0))
        severity = adv.get("severity", "high")
        patch_level = _resolve_patch_level(adv, topology)
        strategy_label = PATCH_STRATEGY_LABELS.get(patch_level, patch_level)
        kev_exploited = bool(adv.get("kev_exploited", False))
        references = list(adv.get("references") or [])
        cat_ver = str(catalog.get("catalog_version") or "")

        # Special handling for Windows KB cumulative update
        if comp_name == "windows-kb":
            req_kb = adv.get("required_kb", "")
            installed_kbs = [k.upper() for k in comp.get("installed_kbs", [])]
            if req_kb and req_kb.upper() not in installed_kbs and adv.get("affected_below") and compare_versions(cur_ver, adv["affected_below"]) < 0:
                findings.append({
                    "host_id": host["id"],
                    "cve_id": cve_id,
                    "cvss": cvss,
                    "severity": severity,
                    "component": comp_name,
                    "current_version": f"{cur_ver} (缺 {req_kb})",
                    "target_version": adv["fixed_version"],
                    "finding_type": "vuln",
                    "patch_level": "L4",
                    "patch_strategy": PATCH_STRATEGY_LABELS["L4"],
                    "status": "open",
                    "reason": f"{adv['title']}。当前系统未安装 {req_kb}，需通过 wusa.exe /quiet /norestart 静默预装（绝不自动重启）。",
                    "memory_pids": [],
                    "os_family": os_family,
                    "arch": arch,
                    "pkg_manager": pkg_manager,
                    "kev_exploited": kev_exploited,
                    "references": references,
                    "catalog_version": cat_ver,
                })
            continue

        # 1. Check OS Backport Fixed Threshold first (Anti-false-positive!)
        backport_map = adv.get("backport_fixed") or {}
        bp_fixed = backport_map.get(bp_key)
        if bp_fixed:
            cur_base = _strip_distro_release(cur_ver)
            bp_base = _strip_distro_release(bp_fixed)
            # Same distro base branch and release >= backport fixed version
            if cur_base == bp_base and "-" in cur_ver and compare_versions(cur_ver, bp_fixed) >= 0:
                # Check if stale memory .so exists for this component
                stale_entries = [m for m in runtime_maps if m.get("component", "").lower() == comp_name]
                if stale_entries:
                    pids_info = [
                        f"PID {e['pid']} ({e['process']}) -> {e['mapped_lib']}"
                        for e in stale_entries
                    ]
                    findings.append({
                        "host_id": host["id"],
                        "cve_id": cve_id,
                        "cvss": cvss,
                        "severity": severity,
                        "component": comp_name,
                        "current_version": f"{cur_ver} [内存旧库未重载]",
                        "target_version": f"{cur_ver} (优雅 reload 生效)",
                        "finding_type": "stale_memory_so",
                        "patch_level": "L1",
                        "patch_strategy": "L1 进程内存重载（优雅 reload / HUP 释放旧 .so，零中断）",
                        "status": "open",
                        "reason": f"磁盘包已更新至安全版 {cur_ver}，但检测到运行中进程内存仍映射旧动态库：{'; '.join(pids_info)}，属于假修复告警，需对关联进程执行优雅 reload 生效。",
                        "memory_pids": stale_entries,
                        "os_family": os_family,
                        "arch": arch,
                        "pkg_manager": pkg_manager,
                        "kev_exploited": kev_exploited,
                        "references": references,
                        "catalog_version": cat_ver,
                    })
                else:
                    findings.append({
                        "host_id": host["id"],
                        "cve_id": cve_id,
                        "cvss": cvss,
                        "severity": "low",
                        "component": comp_name,
                        "current_version": cur_ver,
                        "target_version": cur_ver,
                        "finding_type": "backport_fixed",
                        "patch_level": "L1",
                        "patch_strategy": "发行版安全回移植已修复（免升级）",
                        "status": "safe_backport",
                        "reason": f"版本号虽为旧主干分支 ({cur_base})，但发行版安全补丁 {cur_ver} 已满足回移植修复阈值 ({bp_fixed})，已免疫 {cve_id}，免升级防误报。",
                        "memory_pids": [],
                        "os_family": os_family,
                        "arch": arch,
                        "pkg_manager": pkg_manager,
                        "kev_exploited": kev_exploited,
                        "references": references,
                        "catalog_version": cat_ver,
                    })
                continue

        # 2. Check affected range or branch rules
        is_vulnerable = False
        target_version = bp_fixed if bp_fixed else adv.get("fixed_version", "")
        affected_below = adv.get("affected_below", "")
        affected_intro = str(adv.get("affected_introduced") or "0").strip()

        branch_rules = adv.get("branch_rules") or []
        if branch_rules:
            matched_branch = False
            for rule in branch_rules:
                if cur_ver.startswith(rule["prefix"]):
                    matched_branch = True
                    if compare_versions(cur_ver, rule["affected_below"]) < 0:
                        is_vulnerable = True
                        target_version = bp_fixed if (bp_fixed and cur_ver.startswith(_strip_distro_release(bp_fixed)[:3])) else rule["fixed_version"]
                    break
            if not matched_branch and affected_below and compare_versions(_strip_distro_release(cur_ver), affected_below) < 0:
                is_vulnerable = True
        elif adv.get("affected_range"):
            low_v, high_v = adv["affected_range"]
            base_v = _strip_distro_release(cur_ver)
            if compare_versions(base_v, low_v) >= 0 and compare_versions(base_v, high_v) < 0:
                is_vulnerable = True
        elif affected_below:
            # For distro-specific OSV Ubuntu rules, compare full version when same base branch or standard semver
            if "ubuntu" in affected_below.lower() and "-" in cur_ver:
                if _strip_distro_release(cur_ver) == _strip_distro_release(affected_below) and compare_versions(cur_ver, affected_below) < 0:
                    is_vulnerable = True
            elif "ubuntu" in affected_below.lower() and "-" not in cur_ver:
                # Distro-specific Ubuntu patch string should not match unrelated upstream versions unless base matches
                if _strip_distro_release(cur_ver) == _strip_distro_release(affected_below):
                    is_vulnerable = True
            else:
                if compare_versions(cur_ver, affected_below) < 0:
                    if affected_intro and affected_intro != "0":
                        if compare_versions(_strip_distro_release(cur_ver), affected_intro) >= 0:
                            is_vulnerable = True
                    else:
                        is_vulnerable = True

        # Avoid flagging if cur_ver already equals target_version
        if is_vulnerable and cur_ver == target_version:
            is_vulnerable = False

        if is_vulnerable:
            # Prefer OS backport version for Kylin/Ubuntu/CentOS when applicable
            if os_family == "kylin-server" and bp_fixed:
                target_version = bp_fixed
            elif os_family == "kylin-desktop" and bp_fixed:
                target_version = bp_fixed
            elif os_family == "ubuntu" and bp_fixed:
                target_version = bp_fixed

            findings.append({
                "host_id": host["id"],
                "cve_id": cve_id,
                "cvss": cvss,
                "severity": severity,
                "component": comp_name,
                "current_version": cur_ver,
                "target_version": target_version,
                "finding_type": "vuln",
                "patch_level": patch_level,
                "patch_strategy": strategy_label,
                "status": "open",
                "reason": f"{adv['title']}。{adv.get('rationale', '')}",
                "memory_pids": [],
                "os_family": os_family,
                "arch": arch,
                "pkg_manager": pkg_manager,
                "kev_exploited": kev_exploited,
                "references": references,
                "catalog_version": cat_ver,
            })

    return findings


def run_vulnerability_scan(host_ids: Optional[List[int]] = None) -> Dict[str, Any]:
    """Execute read-only vulnerability scan across selected (or all) hosts and persist findings."""
    catalog = load_vuln_catalog()
    ts_start = now_iso()

    with get_conn() as conn:
        if host_ids:
            placeholders = ",".join("?" for _ in host_ids)
            rows = conn.execute(f"SELECT * FROM hosts WHERE id IN ({placeholders}) ORDER BY id", host_ids).fetchall()
        else:
            rows = conn.execute("SELECT * FROM hosts ORDER BY id").fetchall()

        scanned_hosts: List[Dict[str, Any]] = []
        all_new_findings: List[Dict[str, Any]] = []
        scan_warnings: List[str] = []

        # Create scan_job first to get ID
        cur = conn.execute(
            """
            INSERT INTO scan_jobs (
                scope, host_ids_json, total_hosts, total_findings,
                critical_count, high_count, medium_count, backport_safe_count, stale_mem_count,
                status, started_at, finished_at, summary_json
            ) VALUES (?, ?, ?, 0, 0, 0, 0, 0, 0, 'running', ?, ?, '{}')
            """,
            (
                "all" if not host_ids else f"selected({len(rows)})",
                json.dumps([r["id"] for r in rows]),
                len(rows),
                ts_start,
                ts_start,
            ),
        )
        scan_job_id = cur.lastrowid

        for row in rows:
            raw_secret = row["credential_secret"]
            host = serialize_host(row)
            host["_raw_secret"] = raw_secret

            # Live read-only fingerprint refresh for local / ssh hosts
            scan_ts = now_iso()
            if host["protocol"] == "local":
                fp = collect_local_host_fingerprint()
                host.update(fp)
                conn.execute(
                    """
                    UPDATE hosts SET os_family=?, os_name=?, os_version=?, arch=?, pkg_manager=?,
                        kernel_version=?, glibc_version=?, installed_components_json=?, runtime_maps_json=?,
                        last_scan_at=?, sbom_collected_at=?, updated_at=?
                    WHERE id=?
                    """,
                    (
                        fp["os_family"], fp["os_name"], fp["os_version"], fp["arch"], fp["pkg_manager"],
                        fp["kernel_version"], fp["glibc_version"],
                        json.dumps(fp["installed_components"], ensure_ascii=False),
                        json.dumps(fp["runtime_maps"], ensure_ascii=False),
                        scan_ts, scan_ts, scan_ts, host["id"],
                    ),
                )
            elif host["protocol"] == "ssh":
                ok, msg, fp = _collect_ssh_readonly(host)
                if ok and fp:
                    host.update(fp)
                    conn.execute(
                        """
                        UPDATE hosts SET os_family=?, arch=?, pkg_manager=?, kernel_version=?, glibc_version=?,
                            kysec_mode=?, installed_components_json=?, runtime_maps_json=?,
                            status='online', last_scan_at=?, sbom_collected_at=?, updated_at=?
                        WHERE id=?
                        """,
                        (
                            fp["os_family"], fp["arch"], fp["pkg_manager"], fp["kernel_version"],
                            fp["glibc_version"], fp["kysec_mode"],
                            json.dumps(fp["installed_components"], ensure_ascii=False),
                            json.dumps(fp["runtime_maps"], ensure_ascii=False),
                            scan_ts, scan_ts, scan_ts, host["id"],
                        ),
                    )
                else:
                    scan_warnings.append(f"{host['name']}: {msg}")
                    conn.execute(
                        "UPDATE hosts SET status='offline', last_scan_at=?, sbom_collected_at=?, updated_at=? WHERE id=?",
                        (scan_ts, scan_ts, scan_ts, host["id"]),
                    )
            else:
                conn.execute(
                    "UPDATE hosts SET last_scan_at=?, sbom_collected_at=?, updated_at=? WHERE id=?",
                    (scan_ts, scan_ts, scan_ts, host["id"]),
                )

            host_findings = evaluate_host_findings(host, catalog)

            # Preserve previously-marked NEW flags if still open, or clear for live scan
            conn.execute(
                "DELETE FROM findings WHERE host_id=? AND status IN ('open', 'safe_backport', 'rolled_back')",
                (host["id"],),
            )

            existing_pending = {
                (r["cve_id"], r["component"])
                for r in conn.execute(
                    "SELECT cve_id, component FROM findings WHERE host_id=? AND status='pending_reboot'",
                    (host["id"],),
                ).fetchall()
            }

            now_t = now_iso()
            for f in host_findings:
                if (f["cve_id"], f["component"]) in existing_pending:
                    continue
                cur_f = conn.execute(
                    """
                    INSERT INTO findings (
                        scan_job_id, host_id, cve_id, cvss, severity, component,
                        current_version, target_version, finding_type, patch_level,
                        patch_strategy, status, reason, memory_pids_json,
                        os_family, arch, pkg_manager, kev_exploited, is_newly_discovered,
                        discovered_via, catalog_version, references_json, detected_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'live_scan', ?, ?, ?, ?)
                    """,
                    (
                        scan_job_id, f["host_id"], f["cve_id"], f["cvss"], f["severity"], f["component"],
                        f["current_version"], f["target_version"], f["finding_type"], f["patch_level"],
                        f["patch_strategy"], f["status"], f["reason"],
                        json.dumps(f["memory_pids"], ensure_ascii=False),
                        f["os_family"], f["arch"], f["pkg_manager"],
                        1 if f.get("kev_exploited") else 0,
                        f.get("catalog_version") or catalog.get("catalog_version", ""),
                        json.dumps(f.get("references") or [], ensure_ascii=False),
                        now_t, now_t,
                    ),
                )
                f["id"] = cur_f.lastrowid
                f["host_name"] = host["name"]
                f["is_newly_discovered"] = 0
                f["discovered_via"] = "live_scan"
                all_new_findings.append(f)

            scanned_hosts.append({"id": host["id"], "name": host["name"], "arch": host["arch"], "os_family": host["os_family"]})

        open_findings = [f for f in all_new_findings if f["status"] == "open"]
        critical_cnt = sum(1 for f in open_findings if f["severity"] == "critical")
        high_cnt = sum(1 for f in open_findings if f["severity"] == "high")
        medium_cnt = sum(1 for f in open_findings if f["severity"] == "medium")
        bp_cnt = sum(1 for f in all_new_findings if f["finding_type"] == "backport_fixed")
        stale_cnt = sum(1 for f in all_new_findings if f["finding_type"] == "stale_memory_so")

        ts_end = now_iso()
        summary = {
            "scanned_hosts": scanned_hosts,
            "open_vulns": len(open_findings),
            "critical": critical_cnt,
            "high": high_cnt,
            "medium": medium_cnt,
            "backport_safe": bp_cnt,
            "stale_memory_so": stale_cnt,
            "warnings": scan_warnings,
        }
        conn.execute(
            """
            UPDATE scan_jobs SET total_findings=?, critical_count=?, high_count=?, medium_count=?,
                backport_safe_count=?, stale_mem_count=?, status='completed', finished_at=?, summary_json=?
            WHERE id=?
            """,
            (len(open_findings), critical_cnt, high_cnt, medium_cnt, bp_cnt, stale_cnt, ts_end, json.dumps(summary, ensure_ascii=False), scan_job_id),
        )
        add_audit_log(
            category="scan",
            action="执行多架构漏洞只读扫描",
            target=f"{len(scanned_hosts)} 台主机",
            result="success",
            detail=summary,
            conn=conn,
        )

    return {
        "scan_job_id": scan_job_id,
        "started_at": ts_start,
        "finished_at": ts_end,
        **summary,
        "findings": all_new_findings,
    }


def reevaluate_stored_hosts(
    host_ids: Optional[List[int]] = None,
    discovered_via: str = "vulndb_import",
) -> Dict[str, Any]:
    """Plan 1 / Plan 2 instant offline re-evaluation against stored host SBOMs (ZERO SSH/WinRM connections)."""
    t0 = time.time()
    catalog = load_vuln_catalog()
    cat_ver = str(catalog.get("catalog_version") or "")
    ts_start = now_iso()

    with get_conn() as conn:
        if host_ids:
            placeholders = ",".join("?" for _ in host_ids)
            rows = conn.execute(f"SELECT * FROM hosts WHERE id IN ({placeholders}) ORDER BY id", host_ids).fetchall()
        else:
            rows = conn.execute("SELECT * FROM hosts ORDER BY id").fetchall()

        cur = conn.execute(
            """
            INSERT INTO scan_jobs (
                scope, host_ids_json, total_hosts, total_findings,
                critical_count, high_count, medium_count, backport_safe_count, stale_mem_count,
                status, started_at, finished_at, summary_json
            ) VALUES (?, ?, ?, 0, 0, 0, 0, 0, 0, 'running', ?, ?, '{}')
            """,
            (
                f"offline_reeval:{discovered_via}",
                json.dumps([r["id"] for r in rows]),
                len(rows),
                ts_start,
                ts_start,
            ),
        )
        scan_job_id = cur.lastrowid

        all_findings: List[Dict[str, Any]] = []
        newly_discovered: List[Dict[str, Any]] = []
        evaluated_hosts: List[Dict[str, Any]] = []

        for row in rows:
            host = serialize_host(row)
            # Capture pre-existing finding keys for incremental diffing
            prev_rows = conn.execute(
                "SELECT cve_id, component, status FROM findings WHERE host_id=?",
                (host["id"],),
            ).fetchall()
            prev_all_keys = {(str(r["cve_id"]).upper(), str(r["component"]).lower()) for r in prev_rows}
            preserved_keys = {
                (str(r["cve_id"]).upper(), str(r["component"]).lower())
                for r in prev_rows
                if r["status"] in ("patched", "pending_reboot")
            }

            # Pure in-memory evaluation from persisted SBOM底账 (NO remote connection!)
            host_findings = evaluate_host_findings(host, catalog)

            conn.execute(
                "DELETE FROM findings WHERE host_id=? AND status IN ('open', 'safe_backport', 'rolled_back')",
                (host["id"],),
            )

            now_t = now_iso()
            for f in host_findings:
                key = (str(f["cve_id"]).upper(), str(f["component"]).lower())
                if key in preserved_keys:
                    continue
                is_new = 1 if (f["status"] == "open" and key not in prev_all_keys) else 0
                via = discovered_via if is_new else "offline_reeval"

                cur_f = conn.execute(
                    """
                    INSERT INTO findings (
                        scan_job_id, host_id, cve_id, cvss, severity, component,
                        current_version, target_version, finding_type, patch_level,
                        patch_strategy, status, reason, memory_pids_json,
                        os_family, arch, pkg_manager, kev_exploited, is_newly_discovered,
                        discovered_via, catalog_version, references_json, detected_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_job_id,
                        f["host_id"],
                        f["cve_id"],
                        f["cvss"],
                        f["severity"],
                        f["component"],
                        f["current_version"],
                        f["target_version"],
                        f["finding_type"],
                        f["patch_level"],
                        f["patch_strategy"],
                        f["status"],
                        f["reason"],
                        json.dumps(f["memory_pids"], ensure_ascii=False),
                        f["os_family"],
                        f["arch"],
                        f["pkg_manager"],
                        1 if f.get("kev_exploited") else 0,
                        is_new,
                        via,
                        cat_ver,
                        json.dumps(f.get("references") or [], ensure_ascii=False),
                        now_t,
                        now_t,
                    ),
                )
                f["id"] = cur_f.lastrowid
                f["host_name"] = host["name"]
                f["is_newly_discovered"] = is_new
                f["discovered_via"] = via
                f["catalog_version"] = cat_ver
                all_findings.append(f)

                if is_new:
                    newly_discovered.append({
                        "finding_id": f["id"],
                        "host_id": host["id"],
                        "host_name": host["name"],
                        "os_family": host["os_family"],
                        "arch": host["arch"],
                        "component": f["component"],
                        "current_version": f["current_version"],
                        "target_version": f["target_version"],
                        "cve_id": f["cve_id"],
                        "cvss": f["cvss"],
                        "severity": f["severity"],
                        "patch_level": f["patch_level"],
                        "patch_strategy": f["patch_strategy"],
                        "kev_exploited": bool(f.get("kev_exploited")),
                        "reason": f["reason"],
                    })

            evaluated_hosts.append({
                "id": host["id"],
                "name": host["name"],
                "arch": host["arch"],
                "os_family": host["os_family"],
                "sbom_collected_at": host.get("sbom_collected_at") or host.get("last_scan_at") or "",
            })

        open_findings = [f for f in all_findings if f["status"] == "open"]
        critical_cnt = sum(1 for f in open_findings if f["severity"] == "critical")
        high_cnt = sum(1 for f in open_findings if f["severity"] == "high")
        medium_cnt = sum(1 for f in open_findings if f["severity"] == "medium")
        bp_cnt = sum(1 for f in all_findings if f["finding_type"] == "backport_fixed")
        stale_cnt = sum(1 for f in all_findings if f["finding_type"] == "stale_memory_so")
        kev_open_cnt = sum(1 for f in open_findings if f.get("kev_exploited"))

        elapsed_ms = max(1, int((time.time() - t0) * 1000))
        ts_end = now_iso()
        summary = {
            "mode": "offline_instant_reeval",
            "discovered_via": discovered_via,
            "catalog_version": cat_ver,
            "evaluated_hosts_count": len(evaluated_hosts),
            "open_vulns": len(open_findings),
            "critical": critical_cnt,
            "high": high_cnt,
            "medium": medium_cnt,
            "kev_open_count": kev_open_cnt,
            "backport_safe": bp_cnt,
            "stale_memory_so": stale_cnt,
            "newly_discovered_count": len(newly_discovered),
            "elapsed_ms": elapsed_ms,
        }
        conn.execute(
            """
            UPDATE scan_jobs SET total_findings=?, critical_count=?, high_count=?, medium_count=?,
                backport_safe_count=?, stale_mem_count=?, status='completed', finished_at=?, summary_json=?
            WHERE id=?
            """,
            (
                len(open_findings),
                critical_cnt,
                high_cnt,
                medium_cnt,
                bp_cnt,
                stale_cnt,
                ts_end,
                json.dumps(summary, ensure_ascii=False),
                scan_job_id,
            ),
        )
        add_audit_log(
            category="scan",
            action="免连机秒级重算存量主机漏洞底账",
            target=f"{len(evaluated_hosts)} 台主机 · 库 {cat_ver}",
            result="success",
            detail=summary,
            conn=conn,
        )

    newly_discovered.sort(key=lambda x: (1 if x["kev_exploited"] else 0, float(x["cvss"])), reverse=True)
    return {
        "scan_job_id": scan_job_id,
        "started_at": ts_start,
        "finished_at": ts_end,
        **summary,
        "evaluated_hosts": evaluated_hosts,
        "newly_discovered_findings": newly_discovered,
    }
