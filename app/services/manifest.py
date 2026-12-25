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


def export_sbom_snapshot(host_ids: Optional[List[int]] = None) -> Dict[str, Any]:
    """Plan 2: Export strictly sanitized server software version snapshot (SBOM) with ZERO credentials/keys."""
    from app.services.intel_sync import load_runtime_catalog

    catalog = load_runtime_catalog()
    with get_conn() as conn:
        if host_ids:
            placeholders = ",".join("?" for _ in host_ids)
            rows = conn.execute(
                f"SELECT * FROM hosts WHERE id IN ({placeholders}) ORDER BY id",
                host_ids,
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM hosts ORDER BY id").fetchall()

    hosts_payload: List[Dict[str, Any]] = []
    total_components = 0
    for r in rows:
        comps_raw = json.loads(r["installed_components_json"] or "[]")
        safe_comps: List[Dict[str, Any]] = []
        for c in comps_raw:
            entry: Dict[str, Any] = {
                "name": str(c.get("name", "")),
                "version": str(c.get("version", "")),
                "source": str(c.get("source", "")),
                "service": str(c.get("service", "")),
                "port": int(c.get("port") or 0),
            }
            if c.get("installed_kbs"):
                entry["installed_kbs"] = list(c["installed_kbs"])
            safe_comps.append(entry)
        total_components += len(safe_comps)

        maps_raw = json.loads(r["runtime_maps_json"] or "[]")
        safe_maps = [
            {
                "pid": int(m.get("pid") or 0),
                "process": str(m.get("process", "")),
                "component": str(m.get("component", "")),
                "mapped_lib": str(m.get("mapped_lib", "")),
                "loaded_version": str(m.get("loaded_version", "")),
                "disk_version": str(m.get("disk_version", "")),
                "cve_id": str(m.get("cve_id", "")),
            }
            for m in maps_raw
        ]

        # Strictly allow-listed fields ONLY — NEVER emit password/secret/token/private_key/credential/username/raw IP
        hosts_payload.append({
            "host_uid": f"HOST-{r['id']:03d}",
            "host_id": r["id"],
            "hostname": r["name"],
            "masked_ip": _mask_ip(r["ip"]),
            "os_family": r["os_family"],
            "os_name": r["os_name"],
            "os_version": r["os_version"],
            "arch": r["arch"],
            "pkg_manager": r["pkg_manager"],
            "topology": r["topology"],
            "glibc_version": r["glibc_version"] or "",
            "kernel_version": r["kernel_version"] or "",
            "kysec_mode": r["kysec_mode"] or "n/a",
            "sbom_collected_at": r["sbom_collected_at"] or r["last_scan_at"] or now_iso(),
            "installed_components": safe_comps,
            "runtime_maps": safe_maps,
        })

    date_tag = datetime.now(TZ_CN).strftime("%Y%m%d")
    filename = f"opsshield_sbom_snapshot_{date_tag}.json"
    snapshot = {
        "schema_type": "opsshield_sbom_snapshot",
        "schema_version": "opsshield.sbom.v1",
        "filename": filename,
        "generated_at": now_iso(),
        "sanitized": True,
        "redaction_policy": "严格脱敏：仅包含主机架构指纹与软件版本底账，绝不含登录口令、SSH私钥、认证令牌、敏感凭据与完整内网IP",
        "source_catalog_version": catalog.get("catalog_version", ""),
        "summary": {
            "total_hosts": len(hosts_payload),
            "total_components": total_components,
            "architectures": sorted({h["arch"] for h in hosts_payload}),
            "os_families": sorted({h["os_family"] for h in hosts_payload}),
        },
        "hosts": hosts_payload,
    }
    safe_snapshot = redact_dict(snapshot)
    add_audit_log(
        category="manifest",
        action="导出内网脱敏软件版本快照 (SBOM · 方案二)",
        target=filename,
        result="success",
        detail=safe_snapshot["summary"],
    )
    return safe_snapshot


def validate_sbom_snapshot(data: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(data, dict) or not isinstance(data.get("hosts"), list):
        raise ValueError("无效的服务器软件版本快照 (SBOM)：缺少 hosts 列表")
    if data.get("schema_type") and data.get("schema_type") != "opsshield_sbom_snapshot":
        raise ValueError(f"不匹配的快照格式：{data.get('schema_type')}（预期 opsshield_sbom_snapshot）")
    return redact_dict(data)


def collide_sbom_with_catalog(
    sbom: Dict[str, Any],
    catalog: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Plan 2 external collision engine: collide sanitized SBOM snapshot against latest catalog & resolve optimal patches."""
    from app.services.downloader import resolve_best_package
    from app.services.scanner import evaluate_host_findings, load_vuln_catalog

    validated = validate_sbom_snapshot(sbom)
    cat = catalog or load_vuln_catalog()

    host_reports: List[Dict[str, Any]] = []
    all_open: List[Dict[str, Any]] = []
    all_backport: List[Dict[str, Any]] = []
    all_stale: List[Dict[str, Any]] = []

    # Group deduplicated package requirements across all hosts
    grouped_reqs: Dict[str, Dict[str, Any]] = {}

    for idx, h in enumerate(validated.get("hosts", []), start=1):
        eval_host = {
            "id": h.get("host_id") or idx,
            "name": h.get("hostname") or h.get("name") or f"HOST-{idx:03d}",
            "os_family": h["os_family"],
            "os_name": h.get("os_name", h["os_family"]),
            "os_version": h.get("os_version", ""),
            "arch": h["arch"],
            "pkg_manager": h.get("pkg_manager", "rpm"),
            "topology": h.get("topology", "standalone"),
            "installed_components": h.get("installed_components") or [],
            "runtime_maps": h.get("runtime_maps") or [],
        }
        findings = evaluate_host_findings(eval_host, cat)
        h_open = [f for f in findings if f["status"] == "open"]
        h_bp = [f for f in findings if f["finding_type"] == "backport_fixed"]
        h_stale = [f for f in findings if f["finding_type"] == "stale_memory_so"]

        for f in h_open:
            item = {**f, "host_uid": h.get("host_uid", f"HOST-{eval_host['id']:03d}"), "hostname": eval_host["name"]}
            all_open.append(item)
            if f["finding_type"] == "stale_memory_so":
                all_stale.append(item)
                continue
            key = f"{f['os_family']}|{eval_host['os_version']}|{f['arch']}|{f['pkg_manager']}|{f['component']}|{f['target_version']}"
            if key not in grouped_reqs:
                grouped_reqs[key] = {
                    "os_family": f["os_family"],
                    "os_version": eval_host["os_version"],
                    "arch": f["arch"],
                    "pkg_manager": f["pkg_manager"],
                    "component": f["component"],
                    "current_versions": [],
                    "target_version": f["target_version"],
                    "cve_ids": [],
                    "kev_exploited": False,
                    "max_cvss": 0.0,
                    "affected_hosts": [],
                }
            g = grouped_reqs[key]
            if f["current_version"] not in g["current_versions"]:
                g["current_versions"].append(f["current_version"])
            if f["cve_id"] not in g["cve_ids"]:
                g["cve_ids"].append(f["cve_id"])
            if f.get("kev_exploited"):
                g["kev_exploited"] = True
            g["max_cvss"] = max(g["max_cvss"], float(f.get("cvss", 0.0)))
            if eval_host["name"] not in g["affected_hosts"]:
                g["affected_hosts"].append(eval_host["name"])

        for f in h_bp:
            all_backport.append({**f, "hostname": eval_host["name"]})

        host_reports.append({
            "host_uid": h.get("host_uid", f"HOST-{eval_host['id']:03d}"),
            "hostname": eval_host["name"],
            "masked_ip": h.get("masked_ip", ""),
            "os_family": eval_host["os_family"],
            "os_name": eval_host["os_name"],
            "arch": eval_host["arch"],
            "pkg_manager": eval_host["pkg_manager"],
            "components_count": len(eval_host["installed_components"]),
            "open_vulns_count": len(h_open),
            "kev_count": sum(1 for f in h_open if f.get("kev_exploited")),
            "backport_safe_count": len(h_bp),
            "stale_memory_count": len(h_stale),
            "open_findings": [
                {
                    "cve_id": f["cve_id"],
                    "cvss": f["cvss"],
                    "severity": f["severity"],
                    "component": f["component"],
                    "current_version": f["current_version"],
                    "target_version": f["target_version"],
                    "finding_type": f["finding_type"],
                    "patch_level": f["patch_level"],
                    "kev_exploited": bool(f.get("kev_exploited")),
                    "reason": f["reason"],
                }
                for f in h_open
            ],
        })

    # Deduplicate by (os_family, arch, component) preferring highest target_version
    resolved_by_key: Dict[str, Dict[str, Any]] = {}
    for req in sorted(grouped_reqs.values(), key=lambda x: (-x["max_cvss"], x["os_family"], x["arch"], x["component"])):
        pkg = resolve_best_package(
            os_family=req["os_family"],
            os_version=req["os_version"],
            arch=req["arch"],
            pkg_manager=req["pkg_manager"],
            component=req["component"],
            current_version=", ".join(req["current_versions"]),
            cve_ids=req["cve_ids"],
            target_version_hint=req["target_version"],
        )
        pkg["kev_exploited"] = bool(req["kev_exploited"])
        pkg["affected_hosts"] = list(req["affected_hosts"])
        dedup_k = f"{pkg['os_family']}|{pkg['arch']}|{pkg['component']}"
        if dedup_k not in resolved_by_key:
            resolved_by_key[dedup_k] = pkg
        else:
            existing = resolved_by_key[dedup_k]
            existing["cve_ids"] = sorted(set(existing.get("cve_ids", []) + pkg.get("cve_ids", [])))
            existing["kev_exploited"] = bool(existing.get("kev_exploited") or pkg.get("kev_exploited"))
            existing["affected_hosts"] = sorted(set(existing.get("affected_hosts", []) + pkg.get("affected_hosts", [])))
            from app.services.scanner import compare_versions
            if compare_versions(pkg["target_version"], existing["target_version"]) > 0:
                pkg["cve_ids"] = existing["cve_ids"]
                pkg["kev_exploited"] = existing["kev_exploited"]
                pkg["affected_hosts"] = existing["affected_hosts"]
                resolved_by_key[dedup_k] = pkg

    resolved_packages = list(resolved_by_key.values())
    all_open.sort(key=lambda x: (1 if x.get("kev_exploited") else 0, float(x.get("cvss", 0.0))), reverse=True)

    return {
        "collided_at": now_iso(),
        "catalog_version": cat.get("catalog_version", ""),
        "catalog_total_rules": cat.get("total_rules", len(cat.get("advisories", []))),
        "catalog_kev_count": cat.get("kev_count", 0),
        "sbom_source_catalog_version": validated.get("source_catalog_version", ""),
        "summary": {
            "total_hosts": len(host_reports),
            "total_open_vulns": len(all_open),
            "critical_count": sum(1 for f in all_open if f["severity"] == "critical"),
            "high_count": sum(1 for f in all_open if f["severity"] == "high"),
            "kev_hit_count": sum(1 for f in all_open if f.get("kev_exploited")),
            "backport_safe_count": len(all_backport),
            "stale_memory_count": len(all_stale),
            "deduplicated_packages_count": len(resolved_packages),
            "architectures": sorted({h["arch"] for h in host_reports}),
        },
        "host_reports": host_reports,
        "open_findings": all_open,
        "backport_exemptions": all_backport,
        "stale_memory_items": all_stale,
        "resolved_packages": resolved_packages,
    }
