"""Sanitized offline patch requirement manifest generator and importer."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from app.database import TZ_CN, add_audit_log, get_conn, now_iso, redact_dict


def _mask_ip(ip: str) -> str:
    """Partially redact internal IP address for air-gap export safety."""
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.*.*"
    return "internal-host"


def generate_requirement_manifest(
    host_ids: Optional[List[int]] = None,
    include_safe_backport: bool = False,
) -> Dict[str, Any]:
    """Generate a redacted offline patch requirement manifest JSON grouped by OS + arch + component."""
    with get_conn() as conn:
        query = """
            SELECT f.*, h.name AS host_name, h.ip AS host_ip, h.os_name, h.os_version, h.topology, h.kysec_mode
            FROM findings f
            JOIN hosts h ON h.id = f.host_id
            WHERE f.status = 'open'
        """
        params: List[Any] = []
        if host_ids:
            placeholders = ",".join("?" for _ in host_ids)
            query += f" AND f.host_id IN ({placeholders})"
            params.extend(host_ids)
        query += " ORDER BY f.cvss DESC, f.id ASC"
        rows = conn.execute(query, params).fetchall()

        safe_rows = []
        if include_safe_backport:
            sq = """
                SELECT f.*, h.name AS host_name, h.os_name, h.os_version
                FROM findings f JOIN hosts h ON h.id = f.host_id
                WHERE f.finding_type = 'backport_fixed'
            """
            safe_rows = conn.execute(sq).fetchall()

    # Deduplicate & group by (os_family, os_version, arch, pkg_manager, component, target_version)
    grouped: Dict[str, Dict[str, Any]] = {}
    reload_only_items: List[Dict[str, Any]] = []

    for r in rows:
        if r["finding_type"] == "stale_memory_so":
            reload_only_items.append({
                "finding_id": r["id"],
                "host_alias": f"HOST-{r['host_id']:02d} ({r['host_name']})",
                "masked_ip": _mask_ip(r["host_ip"]),
                "component": r["component"],
                "cve_id": r["cve_id"],
                "action": "memory_reload_only",
                "note": "磁盘包已更新，仅需内网执行 L1 优雅 reload，无需外网重新下载安装包",
            })
            continue

        key = f"{r['os_family']}|{r['os_version']}|{r['arch']}|{r['pkg_manager']}|{r['component']}|{r['target_version']}"
        if key not in grouped:
            grouped[key] = {
                "requirement_id": hashlib.sha256(key.encode("utf-8")).hexdigest()[:12],
                "os_family": r["os_family"],
                "os_name": r["os_name"],
                "os_version": r["os_version"],
                "arch": r["arch"],
                "pkg_manager": r["pkg_manager"],
                "component": r["component"],
                "current_versions": [],
                "target_version": r["target_version"],
                "cve_ids": [],
                "max_cvss": 0.0,
                "severity": r["severity"],
                "patch_levels": [],
                "affected_hosts": [],
                "finding_ids": [],
            }
        item = grouped[key]
        if r["current_version"] not in item["current_versions"]:
            item["current_versions"].append(r["current_version"])
        if r["cve_id"] not in item["cve_ids"]:
            item["cve_ids"].append(r["cve_id"])
        item["max_cvss"] = max(item["max_cvss"], float(r["cvss"]))
        if r["severity"] == "critical":
            item["severity"] = "critical"
        if r["patch_level"] not in item["patch_levels"]:
            item["patch_levels"].append(r["patch_level"])
        host_ref = {
            "host_id": r["host_id"],
            "host_alias": r["host_name"],
            "masked_ip": _mask_ip(r["host_ip"]),
            "topology": r["topology"],
        }
        if host_ref not in item["affected_hosts"]:
            item["affected_hosts"].append(host_ref)
        item["finding_ids"].append(r["id"])

    requirements = sorted(grouped.values(), key=lambda x: (-x["max_cvss"], x["os_family"], x["arch"], x["component"]))
    date_tag = datetime.now(TZ_CN).strftime("%Y%m%d")

    manifest = {
        "schema_version": "opsshield.manifest.v1",
        "filename": f"need_packages_{date_tag}.json",
        "generated_at": now_iso(),
        "sanitized": True,
        "redaction_policy": "自动脱敏：不含主机真实完整IP(仅保留网段前缀)、不含任何明文密码/SSH私钥/Token",
        "summary": {
            "deduplicated_package_groups": len(requirements),
            "memory_reload_only_count": len(reload_only_items),
            "architectures": sorted({r["arch"] for r in requirements}),
            "os_families": sorted({r["os_family"] for r in requirements}),
            "total_open_findings_covered": sum(len(r["finding_ids"]) for r in requirements) + len(reload_only_items),
        },
        "requirements": requirements,
        "reload_only_items": reload_only_items,
        "backport_exemptions": [
            {
                "host_alias": r["host_name"],
                "component": r["component"],
                "version": r["current_version"],
                "cve_id": r["cve_id"],
                "reason": r["reason"],
            }
            for r in safe_rows
        ],
    }

    safe_manifest = redact_dict(manifest)
    add_audit_log(
        category="manifest",
        action="导出脱敏离线补丁需求清单",
        target=safe_manifest["filename"],
        result="success",
        detail=safe_manifest["summary"],
    )
    return safe_manifest


def validate_manifest(data: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(data, dict) or "requirements" not in data or not isinstance(data["requirements"], list):
        raise ValueError("无效的离线需求清单 JSON：缺少 requirements 列表")
    return redact_dict(data)
