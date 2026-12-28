"""SQLite database setup, helpers, redaction, and pre-seeded representative multi-arch hosts."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from app.paths import get_app_root, get_default_data_dir

TZ_CN = timezone(timedelta(hours=8))

SENSITIVE_KEYS = (
    "password",
    "secret",
    "token",
    "private_key",
    "credential",
    "credential_secret",
    "passphrase",
    "api_key",
)

BASE_DIR = get_app_root()
_DATA_DIR: Optional[Path] = None


def get_data_dir() -> Path:
    env_dir = os.environ.get("OPSSHIELD_DATA_DIR", "").strip()
    if env_dir:
        path = Path(env_dir)
    elif _DATA_DIR is not None:
        path = _DATA_DIR
    else:
        path = get_default_data_dir()
    path.mkdir(parents=True, exist_ok=True)
    (path / "packages").mkdir(parents=True, exist_ok=True)
    (path / "backups").mkdir(parents=True, exist_ok=True)
    return path


def set_data_dir(path: str | Path) -> Path:
    global _DATA_DIR
    _DATA_DIR = Path(path)
    os.environ["OPSSHIELD_DATA_DIR"] = str(_DATA_DIR)
    return get_data_dir()


def get_db_path() -> Path:
    return get_data_dir() / "opsshield.db"


def now_iso() -> str:
    return datetime.now(TZ_CN).strftime("%Y-%m-%d %H:%M:%S")


def redact_text(text: str) -> str:
    """Automatically redact passwords, private keys, and tokens from any log or text."""
    if not text:
        return text
    redacted = re.sub(
        r"(?i)(password|passwd|secret|token|passphrase|api_key)\s*[:=]\s*['\"]?([^\s,'\";]+)['\"]?",
        r"\1=******",
        text,
    )
    redacted = re.sub(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
        "-----REDACTED PRIVATE KEY-----",
        redacted,
    )
    return redacted


def redact_dict(obj: Any) -> Any:
    """Recursively mask sensitive fields before exporting or auditing."""
    if isinstance(obj, dict):
        result = {}
        for k, v in obj.items():
            kl = k.lower()
            if any(sk in kl for sk in SENSITIVE_KEYS):
                result[k] = "******" if v else ""
            else:
                result[k] = redact_dict(v)
        return result
    if isinstance(obj, list):
        return [redact_dict(item) for item in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj


@contextmanager
def get_conn() -> Iterable[sqlite3.Connection]:
    conn = sqlite3.connect(str(get_db_path()), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    ip TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 22,
    protocol TEXT NOT NULL DEFAULT 'mock',
    os_family TEXT NOT NULL,
    os_name TEXT NOT NULL,
    os_version TEXT NOT NULL,
    arch TEXT NOT NULL,
    pkg_manager TEXT NOT NULL,
    topology TEXT NOT NULL DEFAULT 'standalone',
    health_probe_url TEXT DEFAULT '',
    health_probe_port INTEGER DEFAULT 80,
    username TEXT DEFAULT 'opsadmin',
    auth_type TEXT DEFAULT 'password',
    credential_secret TEXT DEFAULT '',
    kysec_mode TEXT DEFAULT 'n/a',
    glibc_version TEXT DEFAULT '',
    kernel_version TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'online',
    last_scan_at TEXT DEFAULT '',
    sbom_collected_at TEXT DEFAULT '',
    installed_components_json TEXT NOT NULL DEFAULT '[]',
    runtime_maps_json TEXT NOT NULL DEFAULT '[]',
    notes TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL,
    host_ids_json TEXT NOT NULL DEFAULT '[]',
    total_hosts INTEGER NOT NULL DEFAULT 0,
    total_findings INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    backport_safe_count INTEGER NOT NULL DEFAULT 0,
    stale_mem_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'completed',
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    summary_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_job_id INTEGER NOT NULL,
    host_id INTEGER NOT NULL,
    cve_id TEXT NOT NULL,
    cvss REAL NOT NULL DEFAULT 0.0,
    severity TEXT NOT NULL,
    component TEXT NOT NULL,
    current_version TEXT NOT NULL,
    target_version TEXT NOT NULL,
    finding_type TEXT NOT NULL DEFAULT 'vuln',
    patch_level TEXT NOT NULL DEFAULT 'L1',
    patch_strategy TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    reason TEXT NOT NULL DEFAULT '',
    memory_pids_json TEXT NOT NULL DEFAULT '[]',
    os_family TEXT NOT NULL,
    arch TEXT NOT NULL,
    pkg_manager TEXT NOT NULL,
    kev_exploited INTEGER NOT NULL DEFAULT 0,
    is_newly_discovered INTEGER NOT NULL DEFAULT 0,
    discovered_via TEXT NOT NULL DEFAULT 'live_scan',
    catalog_version TEXT NOT NULL DEFAULT '',
    references_json TEXT NOT NULL DEFAULT '[]',
    verify_status TEXT NOT NULL DEFAULT 'unverified',
    verify_note TEXT NOT NULL DEFAULT '',
    verify_result_json TEXT NOT NULL DEFAULT '{}',
    verified_at TEXT NOT NULL DEFAULT '',
    verified_by TEXT NOT NULL DEFAULT '',
    detected_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(host_id) REFERENCES hosts(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS package_bundles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    filename TEXT NOT NULL,
    file_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    source_mode TEXT NOT NULL DEFAULT 'online_auto',
    bundle_type TEXT NOT NULL DEFAULT 'patch_only',
    total_items INTEGER NOT NULL DEFAULT 0,
    matched_findings_count INTEGER NOT NULL DEFAULT 0,
    manifest_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'ready',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS patch_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'dry_run',
    bundle_id INTEGER,
    host_ids_json TEXT NOT NULL DEFAULT '[]',
    finding_ids_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'preview',
    simulate_probe_failure INTEGER NOT NULL DEFAULT 0,
    steps_log_json TEXT NOT NULL DEFAULT '[]',
    generated_scripts_json TEXT NOT NULL DEFAULT '[]',
    started_at TEXT NOT NULL,
    finished_at TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    patch_job_id INTEGER NOT NULL,
    host_id INTEGER NOT NULL,
    finding_id INTEGER NOT NULL,
    component TEXT NOT NULL,
    prev_version TEXT NOT NULL,
    new_version TEXT NOT NULL,
    backup_path TEXT NOT NULL,
    patch_level TEXT NOT NULL,
    probe_result_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'active',
    verify_status TEXT NOT NULL DEFAULT 'unverified',
    verify_note TEXT NOT NULL DEFAULT '',
    verify_result_json TEXT NOT NULL DEFAULT '{}',
    verified_at TEXT NOT NULL DEFAULT '',
    verified_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    rolled_back_at TEXT DEFAULT '',
    FOREIGN KEY(host_id) REFERENCES hosts(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'opsadmin',
    result TEXT NOT NULL DEFAULT 'success',
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);
"""


SEED_HOSTS: List[Dict[str, Any]] = [
    {
        "name": "麒麟信创网关-01",
        "ip": "10.20.10.11",
        "port": 22,
        "protocol": "mock",
        "os_family": "kylin-server",
        "os_name": "银河麒麟高级服务器操作系统 V10 SP3",
        "os_version": "V10 SP3 (2303)",
        "arch": "aarch64",
        "pkg_manager": "rpm",
        "topology": "lb_node",
        "health_probe_url": "http://10.20.10.11:80/healthz",
        "health_probe_port": 80,
        "username": "kylinops",
        "auth_type": "key",
        "credential_secret": "SEED_MOCK_SSH_KEY_REDACTED",
        "kysec_mode": "enforcing",
        "glibc_version": "2.28-49.p08.ky10",
        "kernel_version": "4.19.90-52.22.v2207.ky10.aarch64",
        "status": "online",
        "notes": "信创飞腾 ARM64 双活网关主节点，开启 KYSEC 强制访问控制",
        "installed_components": [
            {"name": "nginx", "version": "1.24.0", "source": "系统源包(RPM)", "service": "nginx", "port": 80},
            {"name": "openssh", "version": "8.2p1", "source": "系统源包(RPM)", "service": "sshd", "port": 22},
            {"name": "openssl", "version": "1.1.1f", "source": "系统源包(RPM)", "service": "library", "port": 0},
            {"name": "redis", "version": "7.0.11", "source": "系统源包(RPM)", "service": "redis", "port": 6379},
            {"name": "glibc", "version": "2.28-49.p08.ky10", "source": "系统底层库(RPM)", "service": "system", "port": 0},
        ],
        "runtime_maps": [],
    },
    {
        "name": "麒麟桌面运维节点-02",
        "ip": "10.20.10.22",
        "port": 22,
        "protocol": "mock",
        "os_family": "kylin-desktop",
        "os_name": "银河麒麟桌面操作系统 V10",
        "os_version": "V10 SP1 (2203)",
        "arch": "aarch64",
        "pkg_manager": "deb",
        "topology": "standalone",
        "health_probe_url": "tcp://10.20.10.22:22",
        "health_probe_port": 22,
        "username": "kylin",
        "auth_type": "password",
        "credential_secret": "SEED_MOCK_PASS_REDACTED",
        "kysec_mode": "softmode",
        "glibc_version": "2.31-0kylin9.2",
        "kernel_version": "5.4.18-85-generic aarch64",
        "status": "online",
        "notes": "鲲鹏/飞腾 ARM64 麒麟桌面运维终端（DEB 体系），部署本地 Docker 工具链",
        "installed_components": [
            {"name": "openssh", "version": "8.9p1", "source": "系统源包(DEB)", "service": "ssh", "port": 22},
            {"name": "docker", "version": "24.0.5", "source": "独立二进制/DEB", "service": "docker", "port": 2375},
            {"name": "python", "version": "3.10.12", "source": "系统源包(DEB)", "service": "runtime", "port": 0},
        ],
        "runtime_maps": [],
    },
    {
        "name": "核心业务接口机-03",
        "ip": "10.20.20.33",
        "port": 22,
        "protocol": "mock",
        "os_family": "ubuntu",
        "os_name": "Ubuntu 22.04.4 LTS (Jammy Jellyfish)",
        "os_version": "22.04.4 LTS",
        "arch": "x86_64",
        "pkg_manager": "deb",
        "topology": "cluster_node",
        "health_probe_url": "http://10.20.20.33:8080/api/health",
        "health_probe_port": 8080,
        "username": "ubuntu",
        "auth_type": "key",
        "credential_secret": "SEED_MOCK_KEY_UBUNTU",
        "kysec_mode": "n/a",
        "glibc_version": "2.35-0ubuntu3.8",
        "kernel_version": "5.15.0-113-generic x86_64",
        "status": "online",
        "notes": "核心交易 API 集群节点（用于验证 Ubuntu Backport 防误报与内存旧 libssl.so 未重载检出）",
        "installed_components": [
            {"name": "nginx", "version": "1.18.0-6ubuntu14.3", "source": "系统源包(DEB)", "service": "nginx", "port": 80},
            {"name": "openssl", "version": "3.0.2-0ubuntu1.18", "source": "系统源包(DEB)", "service": "library", "port": 0},
            {"name": "postgresql", "version": "14.9", "source": "系统源包(DEB)", "service": "postgresql", "port": 5432},
        ],
        "runtime_maps": [
            {
                "pid": 2418,
                "process": "nginx",
                "component": "openssl",
                "mapped_lib": "/usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)",
                "loaded_version": "3.0.2-0ubuntu1.12",
                "disk_version": "3.0.2-0ubuntu1.18",
                "cve_id": "CVE-2024-5535",
            }
        ],
    },
    {
        "name": "传统交易节点-04",
        "ip": "10.20.30.44",
        "port": 22,
        "protocol": "mock",
        "os_family": "centos",
        "os_name": "CentOS Linux 7.9 (Core)",
        "os_version": "7.9.2009",
        "arch": "x86_64",
        "pkg_manager": "rpm",
        "topology": "standalone",
        "health_probe_url": "http://10.20.30.44:8080/status",
        "health_probe_port": 8080,
        "username": "root",
        "auth_type": "password",
        "credential_secret": "SEED_MOCK_CENTOS_PASS",
        "kysec_mode": "n/a",
        "glibc_version": "2.17-326.el7_9",
        "kernel_version": "3.10.0-1160.119.1.el7.x86_64",
        "status": "online",
        "notes": "存量核心清算单机，运行 Tomcat 9 与 MySQL 8.0，需软链蓝绿快速切换",
        "installed_components": [
            {"name": "openssh", "version": "7.4p1", "source": "系统源包(RPM)", "service": "sshd", "port": 22},
            {"name": "tomcat", "version": "9.0.80", "source": "独立二进制(/opt/tomcat)", "service": "tomcat", "port": 8080},
            {"name": "mysql", "version": "8.0.32", "source": "系统源包(RPM)", "service": "mysqld", "port": 3306},
        ],
        "runtime_maps": [],
    },
    {
        "name": "Windows业务主机-05",
        "ip": "10.20.40.55",
        "port": 5985,
        "protocol": "mock",
        "os_family": "windows",
        "os_name": "Windows Server 2019 Datacenter",
        "os_version": "Build 17763",
        "arch": "x86_64",
        "pkg_manager": "msu",
        "topology": "standalone",
        "health_probe_url": "http://10.20.40.55:80/",
        "health_probe_port": 80,
        "username": "Administrator",
        "auth_type": "password",
        "credential_secret": "SEED_MOCK_WIN_PASS",
        "kysec_mode": "n/a",
        "glibc_version": "N/A (Win32)",
        "kernel_version": "10.0.17763.5576",
        "status": "online",
        "notes": "Windows Server 2019 业务应用服务器，补丁更新严禁自动重启",
        "installed_components": [
            {"name": "iis", "version": "10.0", "source": "Windows 系统服务", "service": "W3SVC", "port": 80},
            {"name": "redis", "version": "5.0.14", "source": "独立二进制(Windows Service)", "service": "Redis", "port": 6379},
            {"name": "windows-kb", "version": "17763.5576", "source": "Windows Update(缺失 KB5039217)", "service": "wuauserv", "port": 0, "installed_kbs": ["KB5005112", "KB5036896"]},
        ],
        "runtime_maps": [],
    },
]


def add_audit_log(
    category: str,
    action: str,
    target: str,
    result: str = "success",
    detail: Optional[Dict[str, Any]] = None,
    actor: str = "opsadmin",
    conn: Optional[sqlite3.Connection] = None,
) -> None:
    safe_detail = redact_dict(detail or {})
    safe_target = redact_text(target)
    ts = now_iso()
    if conn is not None:
        conn.execute(
            """
            INSERT INTO audit_logs (category, action, target, actor, result, detail_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (category, action, safe_target, actor, result, json.dumps(safe_detail, ensure_ascii=False), ts),
        )
        return
    with get_conn() as c:
        c.execute(
            """
            INSERT INTO audit_logs (category, action, target, actor, result, detail_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (category, action, safe_target, actor, result, json.dumps(safe_detail, ensure_ascii=False), ts),
        )


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db(seed: bool = True) -> None:
    """Initialize SQLite schema, safely migrate new columns, and pre-seed the 5 multi-arch hosts if empty."""
    get_data_dir()
    with get_conn() as conn:
        conn.executescript(SCHEMA_SQL)
        # Idempotent migrations for existing opsshield.db instances
        _ensure_column(conn, "hosts", "sbom_collected_at", "TEXT DEFAULT ''")
        _ensure_column(conn, "findings", "kev_exploited", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "findings", "is_newly_discovered", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "findings", "discovered_via", "TEXT NOT NULL DEFAULT 'live_scan'")
        _ensure_column(conn, "findings", "catalog_version", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "findings", "references_json", "TEXT NOT NULL DEFAULT '[]'")
        _ensure_column(conn, "findings", "verify_status", "TEXT NOT NULL DEFAULT 'unverified'")
        _ensure_column(conn, "findings", "verify_note", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "findings", "verify_result_json", "TEXT NOT NULL DEFAULT '{}'")
        _ensure_column(conn, "findings", "verified_at", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "findings", "verified_by", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "snapshots", "verify_status", "TEXT NOT NULL DEFAULT 'unverified'")
        _ensure_column(conn, "snapshots", "verify_note", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "snapshots", "verify_result_json", "TEXT NOT NULL DEFAULT '{}'")
        _ensure_column(conn, "snapshots", "verified_at", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "snapshots", "verified_by", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "package_bundles", "bundle_type", "TEXT NOT NULL DEFAULT 'patch_only'")
        if seed:
            count = conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
            if count == 0:
                ts = now_iso()
                for h in SEED_HOSTS:
                    conn.execute(
                        """
                        INSERT INTO hosts (
                            name, ip, port, protocol, os_family, os_name, os_version,
                            arch, pkg_manager, topology, health_probe_url, health_probe_port,
                            username, auth_type, credential_secret, kysec_mode,
                            glibc_version, kernel_version, status, last_scan_at,
                            installed_components_json, runtime_maps_json, notes,
                            created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            h["name"],
                            h["ip"],
                            h["port"],
                            h["protocol"],
                            h["os_family"],
                            h["os_name"],
                            h["os_version"],
                            h["arch"],
                            h["pkg_manager"],
                            h["topology"],
                            h["health_probe_url"],
                            h["health_probe_port"],
                            h["username"],
                            h["auth_type"],
                            h["credential_secret"],
                            h["kysec_mode"],
                            h["glibc_version"],
                            h["kernel_version"],
                            h["status"],
                            "",
                            json.dumps(h["installed_components"], ensure_ascii=False),
                            json.dumps(h["runtime_maps"], ensure_ascii=False),
                            h["notes"],
                            ts,
                            ts,
                        ),
                    )
                add_audit_log(
                    category="system",
                    action="系统初始化",
                    target="SQLite 资产库",
                    result="success",
                    detail={"seeded_hosts": len(SEED_HOSTS), "message": "已自动加载 5 台多架构代表性演练主机"},
                    conn=conn,
                )


def serialize_host(row: sqlite3.Row) -> Dict[str, Any]:
    """Convert host SQLite row to API-safe dict with masked credentials."""
    d = dict(row)
    d["installed_components"] = json.loads(d.pop("installed_components_json", "[]") or "[]")
    d["runtime_maps"] = json.loads(d.pop("runtime_maps_json", "[]") or "[]")
    secret = d.get("credential_secret") or ""
    d["credential_configured"] = bool(secret)
    d["credential_secret"] = "******" if secret else ""
    return d
