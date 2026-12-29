"""FastAPI backend entrypoint for OpsShield (御盾)."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.paths import get_resource_root
from app.database import add_audit_log, get_conn, init_db, now_iso, redact_dict, serialize_host
from app.schemas import (
    BuildAllInOneRequest,
    BuildBundleRequest,
    CopilotQueryRequest,
    HostCreate,
    HostUpdate,
    IntelSyncRequest,
    LlmConfigUpdate,
    ManifestExportRequest,
    ManualVerifyRequest,
    PatchPlanRequest,
    ReevaluateRequest,
    ResolvePackageItem,
    RollbackRequest,
    SbomCollideRequest,
    SbomExportRequest,
    ScanRequest,
    WaveExecuteRequest,
)
from app.services.downloader import (
    build_all_in_one_bundle,
    build_offline_bundle,
    import_uploaded_artifact,
    match_bundle_to_findings,
    resolve_best_package,
)
from app.services.intel_sync import (
    export_vulndb_package,
    get_intel_status,
    list_public_cves,
    sync_public_intel,
    verify_and_merge_vulndb_package,
)
from app.services.intelligence import (
    get_llm_config,
    get_mission_overview,
    get_waves_overview,
    query_copilot,
    save_llm_config,
    simulate_blast_radius,
)
from app.services.manifest import (
    collide_sbom_with_catalog,
    export_sbom_snapshot,
    generate_requirement_manifest,
    validate_manifest,
    validate_sbom_snapshot,
)
from app.services.patcher import (
    SecurityPolicyError,
    execute_patch_orchestration,
    generate_acceptance_report,
    get_finding_verify_guide,
    rollback_snapshot,
    run_manual_verification,
)
from app.services.scanner import (
    load_vuln_catalog,
    reevaluate_stored_hosts,
    run_vulnerability_scan,
    save_custom_catalog,
    test_host_connection,
)

STATIC_DIR = get_resource_root() / "app" / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db(seed=True)
    # Run initial read-only baseline scan if no findings exist yet so out-of-box dashboard is populated
    with get_conn() as conn:
        f_cnt = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        h_cnt = conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
    if h_cnt > 0 and f_cnt == 0:
        run_vulnerability_scan()
    yield


app = FastAPI(
    title="OpsShield · 御盾多架构漏洞扫描与离线平滑热修复平台",
    version=__version__,
    lifespan=lifespan,
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", response_class=HTMLResponse)
def serve_index():
    idx = STATIC_DIR / "index.html"
    if not idx.exists():
        return HTMLResponse("<h1>OpsShield Frontend Not Built</h1>", status_code=404)
    return HTMLResponse(idx.read_text(encoding="utf-8"))


@app.get("/api/health")
def api_health():
    return {"status": "ok", "service": "OpsShield", "version": __version__, "time": now_iso()}


# ---------------------------------------------------------------------------
# 1. Dashboard Overview
# ---------------------------------------------------------------------------
@app.get("/api/dashboard")
def api_dashboard():
    with get_conn() as conn:
        hosts = [serialize_host(r) for r in conn.execute("SELECT * FROM hosts ORDER BY id").fetchall()]
        findings = [
            dict(r)
            for r in conn.execute(
                """
                SELECT f.*, h.name AS host_name, h.ip AS host_ip, h.os_name, h.topology
                FROM findings f JOIN hosts h ON h.id = f.host_id
                ORDER BY f.cvss DESC, f.id ASC
                """
            ).fetchall()
        ]
        bundles = conn.execute("SELECT id, name, total_items, matched_findings_count, status, created_at FROM package_bundles ORDER BY id DESC").fetchall()
        snapshots = conn.execute("SELECT id, status FROM snapshots").fetchall()
        audits = [
            {
                **dict(r),
                "detail": json.loads(r["detail_json"] or "{}"),
            }
            for r in conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 12").fetchall()
        ]
        last_scan = conn.execute("SELECT * FROM scan_jobs ORDER BY id DESC LIMIT 1").fetchone()

    arm_cnt = sum(1 for h in hosts if h["arch"] == "aarch64")
    x86_cnt = sum(1 for h in hosts if h["arch"] == "x86_64")

    open_vulns = [f for f in findings if f["status"] == "open"]
    critical_cnt = sum(1 for f in open_vulns if f["severity"] == "critical")
    high_cnt = sum(1 for f in open_vulns if f["severity"] == "high")
    medium_cnt = sum(1 for f in open_vulns if f["severity"] == "medium")
    backport_cnt = sum(1 for f in findings if f["finding_type"] == "backport_fixed")
    stale_mem_cnt = sum(1 for f in open_vulns if f["finding_type"] == "stale_memory_so")
    kev_open_cnt = sum(1 for f in open_vulns if f.get("kev_exploited"))
    newly_disc_cnt = sum(1 for f in open_vulns if f.get("is_newly_discovered"))
    patched_cnt = sum(1 for f in findings if f["status"] == "patched")
    pending_reboot_cnt = sum(1 for f in findings if f["status"] == "pending_reboot")
    intel_status = get_intel_status()

    actionable = [f for f in findings if f["finding_type"] != "backport_fixed"]
    l1_l2_cnt = sum(1 for f in actionable if f["patch_level"] in ("L1", "L2"))
    smooth_rate = round((l1_l2_cnt / len(actionable)) * 100, 1) if actionable else 100.0

    # OS distribution matrix
    os_groups = {
        "kylin-server": {"key": "kylin-server", "label": "银河麒麟服务器 V10", "pkg": "RPM / KYSEC", "hosts": 0, "open_vulns": 0, "archs": set()},
        "kylin-desktop": {"key": "kylin-desktop", "label": "银河麒麟桌面 V10", "pkg": "DEB", "hosts": 0, "open_vulns": 0, "archs": set()},
        "ubuntu": {"key": "ubuntu", "label": "Ubuntu LTS", "pkg": "DEB", "hosts": 0, "open_vulns": 0, "archs": set()},
        "centos": {"key": "centos", "label": "CentOS / Rocky", "pkg": "RPM", "hosts": 0, "open_vulns": 0, "archs": set()},
        "windows": {"key": "windows", "label": "Windows Server", "pkg": "MSU / Service", "hosts": 0, "open_vulns": 0, "archs": set()},
    }
    for h in hosts:
        fam = "centos" if h["os_family"] in ("centos", "rocky") else h["os_family"]
        if fam not in os_groups:
            os_groups[fam] = {"key": fam, "label": h["os_name"], "pkg": h["pkg_manager"].upper(), "hosts": 0, "open_vulns": 0, "archs": set()}
        os_groups[fam]["hosts"] += 1
        os_groups[fam]["archs"].add(h["arch"])
    for f in open_vulns:
        fam = "centos" if f["os_family"] in ("centos", "rocky") else f["os_family"]
        if fam in os_groups:
            os_groups[fam]["open_vulns"] += 1

    os_matrix = []
    for g in os_groups.values():
        os_matrix.append({**g, "archs": sorted(g["archs"])})

    # Deduplicated package need count for step 2 badge
    need_keys = {
        (f["os_family"], f["arch"], f["component"], f["target_version"])
        for f in open_vulns
        if f["finding_type"] != "stale_memory_so"
    }

    return {
        "kpis": {
            "total_hosts": len(hosts),
            "arm64_hosts": arm_cnt,
            "x86_64_hosts": x86_cnt,
            "open_vulns": len(open_vulns),
            "critical": critical_cnt,
            "high": high_cnt,
            "medium": medium_cnt,
            "backport_safe": backport_cnt,
            "stale_memory_so": stale_mem_cnt,
            "kev_open_count": kev_open_cnt,
            "newly_discovered_count": newly_disc_cnt,
            "smooth_repair_rate": smooth_rate,
            "l1_l2_count": l1_l2_cnt,
            "actionable_total": len(actionable),
            "bundles_ready": len(bundles),
            "snapshots_total": len(snapshots),
            "active_snapshots": sum(1 for s in snapshots if s["status"] in ("active", "pending_reboot")),
            "patched_count": patched_cnt,
            "pending_reboot_count": pending_reboot_cnt,
        },
        "workflow_steps": {
            "step1_hosts_scanned": len(hosts),
            "step1_open_findings": len(open_vulns),
            "step2_manifest_groups": len(need_keys),
            "step3_bundles_ready": len(bundles),
            "step4_patched_or_staged": patched_cnt + pending_reboot_cnt,
            "step4_snapshots": len(snapshots),
        },
        "os_matrix": os_matrix,
        "top_findings": open_vulns[:8],
        "recent_audits": audits,
        "last_scan_at": last_scan["finished_at"] if last_scan else "",
        "intel": intel_status,
    }


# ---------------------------------------------------------------------------
# 2. Multi-Arch Assets Center
# ---------------------------------------------------------------------------
@app.get("/api/hosts")
def api_list_hosts():
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM hosts ORDER BY id").fetchall()
        f_counts = conn.execute(
            """
            SELECT host_id,
                SUM(CASE WHEN status='open' THEN 1 ELSE 0 END) AS open_cnt,
                SUM(CASE WHEN status='open' AND severity='critical' THEN 1 ELSE 0 END) AS critical_cnt,
                SUM(CASE WHEN finding_type='backport_fixed' THEN 1 ELSE 0 END) AS bp_cnt,
                SUM(CASE WHEN finding_type='stale_memory_so' AND status='open' THEN 1 ELSE 0 END) AS stale_cnt,
                SUM(CASE WHEN status='pending_reboot' THEN 1 ELSE 0 END) AS reboot_cnt
            FROM findings GROUP BY host_id
            """
        ).fetchall()
    cmap = {r["host_id"]: dict(r) for r in f_counts}
    result = []
    for row in rows:
        h = serialize_host(row)
        c = cmap.get(h["id"], {})
        h["open_findings"] = c.get("open_cnt") or 0
        h["critical_findings"] = c.get("critical_cnt") or 0
        h["backport_safe"] = c.get("bp_cnt") or 0
        h["stale_memory_alerts"] = c.get("stale_cnt") or 0
        h["pending_reboot"] = c.get("reboot_cnt") or 0
        result.append(h)
    return {"hosts": result}


@app.get("/api/hosts/{host_id}")
def api_get_host(host_id: int):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM hosts WHERE id=?", (host_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="主机不存在")
        findings = [
            dict(r)
            for r in conn.execute("SELECT * FROM findings WHERE host_id=? ORDER BY cvss DESC, id ASC", (host_id,)).fetchall()
        ]
        snapshots = [
            dict(r)
            for r in conn.execute("SELECT * FROM snapshots WHERE host_id=? ORDER BY id DESC", (host_id,)).fetchall()
        ]
    host = serialize_host(row)
    host["findings"] = findings
    host["snapshots"] = snapshots
    return host


@app.post("/api/hosts", status_code=201)
def api_create_host(payload: HostCreate):
    ts = now_iso()
    comps = payload.installed_components
    if comps is None:
        comps = (
            [{"name": "nginx", "version": "1.24.0", "source": "待扫描采集", "service": "nginx", "port": 80}]
            if payload.protocol == "mock"
            else []
        )
    try:
        with get_conn() as conn:
            cur = conn.execute(
                """
                INSERT INTO hosts (
                    name, ip, port, protocol, os_family, os_name, os_version,
                    arch, pkg_manager, topology, health_probe_url, health_probe_port,
                    username, auth_type, credential_secret, kysec_mode,
                    glibc_version, kernel_version, status, last_scan_at,
                    installed_components_json, runtime_maps_json, notes,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'online', '', ?, ?, ?, ?, ?)
                """,
                (
                    payload.name.strip(),
                    payload.ip.strip(),
                    payload.port,
                    payload.protocol,
                    payload.os_family,
                    payload.os_name,
                    payload.os_version,
                    payload.arch,
                    payload.pkg_manager,
                    payload.topology,
                    payload.health_probe_url,
                    payload.health_probe_port,
                    payload.username.strip(),
                    payload.auth_type,
                    payload.credential_secret,
                    payload.kysec_mode,
                    payload.glibc_version,
                    payload.kernel_version,
                    json.dumps(comps, ensure_ascii=False),
                    json.dumps(payload.runtime_maps or [], ensure_ascii=False),
                    payload.notes,
                    ts,
                    ts,
                ),
            )
            hid = cur.lastrowid
            row = conn.execute("SELECT * FROM hosts WHERE id=?", (hid,)).fetchone()
            add_audit_log(
                category="asset",
                action="新增纳管主机",
                target=payload.name,
                result="success",
                detail={"host_id": hid, "os_family": payload.os_family, "arch": payload.arch, "protocol": payload.protocol},
                conn=conn,
            )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"新增主机失败（名称可能重复）: {exc}")
    return serialize_host(row)


@app.put("/api/hosts/{host_id}")
def api_update_host(host_id: int, payload: HostUpdate):
    updates = payload.model_dump(exclude_none=True)
    if "ip" in updates:
        updates["ip"] = str(updates["ip"]).strip()
    if "username" in updates:
        updates["username"] = str(updates["username"]).strip()
    if "credential_secret" in updates and updates["credential_secret"] in ("", "******"):
        updates.pop("credential_secret")
    if not updates:
        raise HTTPException(status_code=400, detail="无需要更新的字段")
    updates["updated_at"] = now_iso()

    with get_conn() as conn:
        exists = conn.execute("SELECT id, name FROM hosts WHERE id=?", (host_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=404, detail="主机不存在")
        set_clause = ", ".join(f"{k}=?" for k in updates.keys())
        conn.execute(f"UPDATE hosts SET {set_clause} WHERE id=?", (*updates.values(), host_id))
        row = conn.execute("SELECT * FROM hosts WHERE id=?", (host_id,)).fetchone()
        add_audit_log(
            category="asset",
            action="更新主机配置",
            target=row["name"],
            result="success",
            detail=redact_dict(updates),
            conn=conn,
        )
    return serialize_host(row)


@app.delete("/api/hosts/{host_id}")
def api_delete_host(host_id: int):
    with get_conn() as conn:
        row = conn.execute("SELECT name FROM hosts WHERE id=?", (host_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="主机不存在")
        conn.execute("DELETE FROM hosts WHERE id=?", (host_id,))
        add_audit_log(category="asset", action="移除纳管主机", target=row["name"], result="success", conn=conn)
    return {"deleted": True, "id": host_id}


@app.post("/api/hosts/{host_id}/test")
def api_test_host(host_id: int):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM hosts WHERE id=?", (host_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="主机不存在")
        raw_secret = row["credential_secret"]
        host = serialize_host(row)
        host["_raw_secret"] = raw_secret

    res = test_host_connection(host)
    add_audit_log(
        category="asset",
        action="主机只读连接探测",
        target=host["name"],
        result="success" if res["ok"] else "warning",
        detail={"protocol": host["protocol"], "message": res["message"]},
    )
    return res


# ---------------------------------------------------------------------------
# 3. Scanner & Sanitized Manifest
# ---------------------------------------------------------------------------
@app.post("/api/scan")
def api_run_scan(payload: ScanRequest):
    return run_vulnerability_scan(payload.host_ids)


@app.get("/api/findings")
def api_list_findings(
    host_id: Optional[int] = None,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    patch_level: Optional[str] = None,
    finding_type: Optional[str] = None,
):
    query = """
        SELECT f.*, h.name AS host_name, h.ip AS host_ip, h.os_name, h.os_version, h.topology, h.kysec_mode
        FROM findings f JOIN hosts h ON h.id = f.host_id
        WHERE 1=1
    """
    params: List[Any] = []
    if host_id is not None:
        query += " AND f.host_id = ?"
        params.append(host_id)
    if status:
        query += " AND f.status = ?"
        params.append(status)
    if severity:
        query += " AND f.severity = ?"
        params.append(severity)
    if patch_level:
        query += " AND f.patch_level = ?"
        params.append(patch_level)
    if finding_type:
        query += " AND f.finding_type = ?"
        params.append(finding_type)
    query += " ORDER BY CASE f.status WHEN 'open' THEN 0 WHEN 'pending_reboot' THEN 1 WHEN 'patched' THEN 2 ELSE 3 END, f.cvss DESC, f.id ASC"

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    items = []
    for r in rows:
        d = dict(r)
        d["memory_pids"] = json.loads(d.pop("memory_pids_json", "[]") or "[]")
        d["references"] = json.loads(d.pop("references_json", "[]") or "[]")
        d["verify_result"] = json.loads(d.pop("verify_result_json", "{}") or "{}")
        d["verify_status"] = d.get("verify_status") or "unverified"
        d["verify_note"] = d.get("verify_note") or ""
        d["verified_at"] = d.get("verified_at") or ""
        d["verified_by"] = d.get("verified_by") or ""
        d["kev_exploited"] = bool(d.get("kev_exploited"))
        d["is_newly_discovered"] = bool(d.get("is_newly_discovered"))
        items.append(d)
    return {"findings": items, "total": len(items)}


@app.get("/api/findings/{finding_id}/verify-guide")
def api_finding_verify_guide(finding_id: int):
    try:
        return get_finding_verify_guide(finding_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/findings/{finding_id}/verify")
def api_verify_finding(finding_id: int, payload: ManualVerifyRequest):
    try:
        return run_manual_verification(
            finding_id=finding_id,
            mode=payload.mode,
            manual_status=payload.manual_status,
            note=payload.note,
            verified_by=payload.verified_by,
            mark_l4_rebooted=payload.mark_l4_rebooted,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/scan/history")
def api_scan_history():
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM scan_jobs ORDER BY id DESC LIMIT 20").fetchall()
    return {
        "jobs": [
            {**dict(r), "summary": json.loads(r["summary_json"] or "{}")}
            for r in rows
        ]
    }


@app.get("/api/catalog")
def api_get_catalog():
    return load_vuln_catalog()


@app.post("/api/catalog/import")
async def api_import_catalog(file: UploadFile = File(...)):
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="上传的漏洞库文件为空")
    fname = file.filename or "upload.json"
    is_zip = fname.lower().endswith(".zip") or raw[:4] == b"PK\x03\x04"
    try:
        if is_zip:
            up_res = import_uploaded_artifact(filename=fname, content=raw)
            if up_res.get("bundle_type") != "all_in_one":
                raise HTTPException(
                    status_code=400,
                    detail="该 .zip 仅为纯补丁包（不含离线漏洞库），请在「离线平滑热修复」页面导入，或上传方案二《二合一离线总包》",
                )
            vdb_meta = up_res.get("vulndb_update") or {}
            return {
                "ok": True,
                **up_res,
                "catalog_version": vdb_meta.get("new_version", ""),
                "previous_version": vdb_meta.get("previous_version", ""),
                "new_version": vdb_meta.get("new_version", ""),
                "advisories_count": vdb_meta.get("total_rules", 0),
                "total_rules": vdb_meta.get("total_rules", 0),
                "added_count": vdb_meta.get("added_count", 0),
                "updated_count": vdb_meta.get("updated_count", 0),
                "kev_count": vdb_meta.get("kev_count", 0),
                "sha256_verified": True,
            }
        data = json.loads(raw.decode("utf-8"))
        merged = verify_and_merge_vulndb_package(data, source_label="catalog_import")
        reeval = reevaluate_stored_hosts(discovered_via="vulndb_import")
        return {
            "ok": True,
            "catalog_version": merged["new_version"],
            "previous_version": merged["previous_version"],
            "advisories_count": merged["total_rules"],
            "added_count": merged["added_count"],
            "updated_count": merged["updated_count"],
            "kev_count": merged["kev_count"],
            "sha256_verified": merged["sha256_verified"],
            "reeval_report": reeval,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"导入漏洞库失败: {exc}")


# ---------------------------------------------------------------------------
# 3.5 Public CVE Intel Sync, Plan 1 Offline VulnDB & Plan 2 SBOM Snapshot
# ---------------------------------------------------------------------------
@app.get("/api/intel/status")
def api_intel_status():
    return get_intel_status()


@app.get("/api/intel/cves")
def api_intel_cves(
    q: str = "",
    source: str = "",
    component: str = "",
    severity: str = "",
    kev_only: bool = False,
):
    return list_public_cves(
        q=q,
        source=source,
        component=component,
        severity=severity,
        kev_only=kev_only,
    )


@app.post("/api/intel/sync")
def api_intel_sync(payload: Optional[IntelSyncRequest] = None):
    max_per = payload.max_per_component if payload else 4
    return sync_public_intel(max_per_component=max_per)


@app.get("/api/intel/vulndb/export")
def api_export_vulndb():
    pkg = export_vulndb_package()
    content = json.dumps(pkg, ensure_ascii=False, indent=2).encode("utf-8")
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{pkg["filename"]}"'},
    )


@app.post("/api/intel/vulndb/import")
async def api_import_vulndb_and_reeval(file: UploadFile = File(...)):
    """Plan 1 closed loop (also transparently accepts Plan 2 all_in_one .zip): verify SHA256 -> merge vulndb -> instant re-eval."""
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="上传的离线漏洞库文件为空")
    fname = file.filename or "upload.json"
    is_zip = fname.lower().endswith(".zip") or raw[:4] == b"PK\x03\x04"
    try:
        if is_zip:
            up_res = import_uploaded_artifact(filename=fname, content=raw)
            if up_res.get("bundle_type") != "all_in_one":
                raise HTTPException(
                    status_code=400,
                    detail="该 .zip 仅为纯补丁包（不含离线漏洞库），请在「离线平滑热修复」页面导入，或上传方案二《二合一离线总包》",
                )
            vdb_meta = up_res.get("vulndb_update") or {}
            return {
                "ok": True,
                **up_res,
                "sha256_verified": True,
                "previous_version": vdb_meta.get("previous_version", ""),
                "new_version": vdb_meta.get("new_version", ""),
                "added_count": vdb_meta.get("added_count", 0),
                "updated_count": vdb_meta.get("updated_count", 0),
                "total_rules": vdb_meta.get("total_rules", 0),
                "kev_count": vdb_meta.get("kev_count", 0),
                "sample_new_cves": vdb_meta.get("sample_new_cves", []),
            }
        data = json.loads(raw.decode("utf-8"))
        merged = verify_and_merge_vulndb_package(data, source_label="offline_vulndb_upload")
        reeval = reevaluate_stored_hosts(discovered_via="vulndb_import")
        return {
            "ok": True,
            "sha256_verified": merged["sha256_verified"],
            "sha256": merged["sha256"],
            "previous_version": merged["previous_version"],
            "new_version": merged["new_version"],
            "added_count": merged["added_count"],
            "updated_count": merged["updated_count"],
            "total_rules": merged["total_rules"],
            "kev_count": merged["kev_count"],
            "sample_new_cves": merged["sample_new_cves"],
            "reeval_report": reeval,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"导入离线漏洞库失败: {exc}")


@app.post("/api/scan/reevaluate")
def api_scan_reevaluate(payload: Optional[ReevaluateRequest] = None):
    host_ids = payload.host_ids if payload else None
    return reevaluate_stored_hosts(host_ids=host_ids, discovered_via="manual_reeval")


@app.post("/api/sbom/export")
def api_export_sbom(payload: Optional[SbomExportRequest] = None):
    host_ids = payload.host_ids if payload else None
    return export_sbom_snapshot(host_ids=host_ids)


@app.get("/api/sbom/download")
def api_download_sbom():
    snap = export_sbom_snapshot()
    content = json.dumps(snap, ensure_ascii=False, indent=2).encode("utf-8")
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{snap["filename"]}"'},
    )


@app.post("/api/sbom/parse")
async def api_parse_sbom(file: UploadFile = File(...)):
    raw = await file.read()
    try:
        return validate_sbom_snapshot(json.loads(raw.decode("utf-8")))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"解析服务器软件版本快照 (SBOM) 失败: {exc}")


@app.post("/api/workshop/collide-sbom")
def api_workshop_collide_sbom(payload: SbomCollideRequest):
    sync_res = None
    if payload.sync_public_first:
        sync_res = sync_public_intel(max_per_component=payload.max_per_component)

    sbom = payload.sbom
    if not sbom and payload.use_current_hosts:
        sbom = export_sbom_snapshot()
    if not sbom:
        raise HTTPException(status_code=400, detail="请上传 SBOM 快照文件或勾选载入当前主机快照")

    try:
        collision = collide_sbom_with_catalog(sbom)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    return {
        "sync_result": sync_res,
        "sbom_summary": sbom.get("summary") or {"total_hosts": len(sbom.get("hosts", []))},
        "collision": collision,
    }


@app.post("/api/workshop/build-allinone")
def api_workshop_build_allinone(payload: BuildAllInOneRequest):
    sbom = payload.sbom
    if not sbom and payload.use_current_hosts:
        sbom = export_sbom_snapshot()
    if not sbom:
        raise HTTPException(status_code=400, detail="请先导入内网 SBOM 快照或载入当前主机快照")
    try:
        return build_all_in_one_bundle(
            sbom_snapshot=sbom,
            bundle_name=payload.bundle_name,
            sync_public_first=payload.sync_public_first,
            verify_online=payload.verify_online,
            deliver_to_offline_repo=payload.deliver_to_offline_repo,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/workshop/download/{filename}")
def api_workshop_download_file(filename: str):
    from app.database import get_data_dir

    safe_name = Path(filename).name
    if safe_name != filename or not safe_name.endswith(".zip"):
        raise HTTPException(status_code=400, detail="非法文件名")
    fpath = get_data_dir() / "packages" / safe_name
    if not fpath.exists():
        raise HTTPException(status_code=404, detail="离线包文件不存在")
    return FileResponse(path=str(fpath), filename=safe_name, media_type="application/zip")


@app.post("/api/manifest/export")
def api_export_manifest(payload: ManifestExportRequest):
    return generate_requirement_manifest(payload.host_ids, payload.include_safe_backport)


@app.get("/api/manifest/download")
def api_download_manifest(include_safe_backport: bool = Query(default=True)):
    manifest = generate_requirement_manifest(include_safe_backport=include_safe_backport)
    content = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{manifest["filename"]}"'},
    )


@app.post("/api/manifest/parse")
async def api_parse_manifest(file: UploadFile = File(...)):
    raw = await file.read()
    try:
        data = validate_manifest(json.loads(raw.decode("utf-8")))
        return data
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"解析需求清单失败: {exc}")


# ---------------------------------------------------------------------------
# 4. Online Smart Package Workshop & Offline Artifact Repository
# ---------------------------------------------------------------------------
@app.post("/api/workshop/resolve")
def api_workshop_resolve(payload: Dict[str, Any]):
    """Resolve optimal vulnerability-free packages from manifest, manual items, or current scan."""
    resolved: List[Dict[str, Any]] = []
    if payload.get("from_current_scan"):
        manifest = generate_requirement_manifest()
        reqs = manifest.get("requirements", [])
        for req in reqs:
            resolved.append(
                resolve_best_package(
                    os_family=req["os_family"],
                    os_version=req.get("os_version", ""),
                    arch=req["arch"],
                    pkg_manager=req.get("pkg_manager", ""),
                    component=req["component"],
                    current_version=", ".join(req.get("current_versions", [])),
                    cve_ids=req.get("cve_ids", []),
                )
            )
    elif payload.get("manifest"):
        mf = validate_manifest(payload["manifest"])
        for req in mf.get("requirements", []):
            resolved.append(
                resolve_best_package(
                    os_family=req["os_family"],
                    os_version=req.get("os_version", ""),
                    arch=req["arch"],
                    pkg_manager=req.get("pkg_manager", ""),
                    component=req["component"],
                    current_version=", ".join(req.get("current_versions", [])) if isinstance(req.get("current_versions"), list) else str(req.get("current_version", "")),
                    cve_ids=req.get("cve_ids", []),
                )
            )
    elif payload.get("items"):
        for raw_it in payload["items"]:
            it = ResolvePackageItem(**raw_it)
            resolved.append(
                resolve_best_package(
                    os_family=it.os_family,
                    os_version=it.os_version,
                    arch=it.arch,
                    pkg_manager=it.pkg_manager,
                    component=it.component,
                    current_version=it.current_version,
                    cve_ids=it.cve_ids,
                )
            )
    else:
        raise HTTPException(status_code=400, detail="请提供 manifest、items 或设置 from_current_scan=true")

    # Deduplicate by (os_family, arch, component, target_version)
    dedup: Dict[str, Dict[str, Any]] = {}
    for item in resolved:
        k = f"{item['os_family']}|{item['arch']}|{item['component']}|{item['target_version']}"
        dedup[k] = item

    return {"resolved_packages": list(dedup.values()), "total": len(dedup)}


@app.post("/api/workshop/build-bundle")
def api_build_bundle(payload: BuildBundleRequest):
    resolved_items: List[Dict[str, Any]] = []
    if payload.manifest:
        mf = validate_manifest(payload.manifest)
        for req in mf.get("requirements", []):
            resolved_items.append(
                resolve_best_package(
                    os_family=req["os_family"],
                    os_version=req.get("os_version", ""),
                    arch=req["arch"],
                    pkg_manager=req.get("pkg_manager", ""),
                    component=req["component"],
                    current_version=", ".join(req.get("current_versions", [])) if isinstance(req.get("current_versions"), list) else "",
                    cve_ids=req.get("cve_ids", []),
                )
            )
    elif payload.items:
        for it in payload.items:
            resolved_items.append(
                resolve_best_package(
                    os_family=it.os_family,
                    os_version=it.os_version,
                    arch=it.arch,
                    pkg_manager=it.pkg_manager,
                    component=it.component,
                    current_version=it.current_version,
                    cve_ids=it.cve_ids,
                )
            )
    else:
        # Default to current open findings
        mf = generate_requirement_manifest()
        for req in mf.get("requirements", []):
            resolved_items.append(
                resolve_best_package(
                    os_family=req["os_family"],
                    os_version=req.get("os_version", ""),
                    arch=req["arch"],
                    pkg_manager=req.get("pkg_manager", ""),
                    component=req["component"],
                    current_version=", ".join(req.get("current_versions", [])),
                    cve_ids=req.get("cve_ids", []),
                )
            )

    try:
        return build_offline_bundle(
            resolved_items=resolved_items,
            bundle_name=payload.bundle_name,
            verify_online=payload.verify_online,
            deliver_to_offline_repo=payload.deliver_to_offline_repo,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/bundles")
def api_list_bundles():
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM package_bundles ORDER BY id DESC").fetchall()
    bundles = []
    for r in rows:
        d = dict(r)
        mf = json.loads(d.pop("manifest_json", "{}") or "{}")
        live_match = match_bundle_to_findings(mf)
        d["manifest"] = mf
        d["live_matched_finding_ids"] = live_match["matched_finding_ids"]
        d["live_matched_findings_count"] = live_match["matched_findings_count"]
        d["live_matched_hosts_count"] = live_match["matched_hosts_count"]
        d["file_exists"] = Path(d["file_path"]).exists()
        bundles.append(d)
    return {"bundles": bundles}


@app.get("/api/bundles/{bundle_id}/download")
def api_download_bundle(bundle_id: int):
    with get_conn() as conn:
        row = conn.execute("SELECT filename, file_path FROM package_bundles WHERE id=?", (bundle_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="离线升级包不存在")
    fpath = Path(row["file_path"])
    if not fpath.exists():
        raise HTTPException(status_code=404, detail="离线包磁盘文件缺失")
    return FileResponse(path=str(fpath), filename=row["filename"], media_type="application/zip")


@app.delete("/api/bundles/{bundle_id}")
def api_delete_bundle(bundle_id: int):
    with get_conn() as conn:
        row = conn.execute("SELECT filename, file_path FROM package_bundles WHERE id=?", (bundle_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="离线升级包不存在")
        conn.execute("DELETE FROM package_bundles WHERE id=?", (bundle_id,))
        add_audit_log(category="bundle", action="删除离线升级包", target=row["filename"], result="success", conn=conn)
    fpath = Path(row["file_path"])
    if fpath.exists():
        try:
            fpath.unlink()
        except Exception:
            pass
    return {"deleted": True, "id": bundle_id}


@app.post("/api/bundles/upload")
async def api_upload_bundle(
    file: UploadFile = File(...),
    os_family: str = Form(default="kylin-server"),
    arch: str = Form(default="aarch64"),
    component: str = Form(default=""),
    target_version: str = Form(default=""),
):
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="上传文件为空")
    try:
        return import_uploaded_artifact(
            filename=file.filename or "upload.bin",
            content=content,
            os_family=os_family,
            arch=arch,
            component=component,
            target_version=target_version,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# ---------------------------------------------------------------------------
# 5. Zero-Downtime Patch Orchestration Center
# ---------------------------------------------------------------------------
@app.post("/api/patch/plan")
def api_patch_plan(payload: PatchPlanRequest):
    try:
        return execute_patch_orchestration(
            finding_ids=payload.finding_ids,
            mode=payload.mode,
            bundle_id=payload.bundle_id,
            job_name=payload.job_name,
            simulate_probe_failure=payload.simulate_probe_failure,
        )
    except SecurityPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/patch/jobs")
def api_list_patch_jobs():
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM patch_jobs ORDER BY id DESC LIMIT 30").fetchall()
    jobs = []
    for r in rows:
        d = dict(r)
        d["host_ids"] = json.loads(d.pop("host_ids_json", "[]") or "[]")
        d["finding_ids"] = json.loads(d.pop("finding_ids_json", "[]") or "[]")
        d["steps"] = json.loads(d.pop("steps_log_json", "[]") or "[]")
        d["generated_scripts"] = json.loads(d.pop("generated_scripts_json", "[]") or "[]")
        jobs.append(d)
    return {"jobs": jobs}


# ---------------------------------------------------------------------------
# 6. Rollback Snapshots & Audit Report Center
# ---------------------------------------------------------------------------
@app.get("/api/snapshots")
def api_list_snapshots():
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT s.*, h.name AS host_name, h.ip AS host_ip, h.arch, h.os_name, f.cve_id
            FROM snapshots s
            JOIN hosts h ON h.id = s.host_id
            LEFT JOIN findings f ON f.id = s.finding_id
            ORDER BY s.id DESC
            """
        ).fetchall()
    items = []
    for r in rows:
        d = dict(r)
        d["probe_result"] = json.loads(d.pop("probe_result_json", "{}") or "{}")
        d["verify_result"] = json.loads(d.pop("verify_result_json", "{}") or "{}")
        d["verify_status"] = d.get("verify_status") or "unverified"
        d["verify_note"] = d.get("verify_note") or ""
        d["verified_at"] = d.get("verified_at") or ""
        d["verified_by"] = d.get("verified_by") or ""
        items.append(d)
    return {"snapshots": items}


@app.post("/api/snapshots/{snapshot_id}/rollback")
def api_rollback_snapshot(snapshot_id: int, payload: RollbackRequest):
    try:
        return rollback_snapshot(snapshot_id, reason=payload.reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/audit")
def api_list_audit(category: Optional[str] = None, limit: int = Query(default=80, le=300)):
    with get_conn() as conn:
        if category:
            rows = conn.execute(
                "SELECT * FROM audit_logs WHERE category=? ORDER BY id DESC LIMIT ?",
                (category, limit),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return {
        "logs": [
            {**dict(r), "detail": json.loads(r["detail_json"] or "{}")}
            for r in rows
        ]
    }


@app.get("/api/reports/export")
def api_export_report(fmt: str = Query(default="html", pattern="^(html|md|json)$")):
    content, media_type, filename = generate_acceptance_report(fmt=fmt)
    add_audit_log(category="system", action=f"导出 {fmt.upper()} 验收报告", target=filename, result="success")
    return Response(
        content=content.encode("utf-8"),
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------------------------------------------------------------------------
# 7. OpsShield V2.0 Intelligence, Waves, Blast-Radius & Pluggable AI Copilot
# ---------------------------------------------------------------------------
@app.get("/api/intelligence/mission")
def api_intelligence_mission():
    return get_mission_overview()


@app.get("/api/intelligence/waves")
def api_intelligence_waves():
    return get_waves_overview()


@app.get("/api/intelligence/blast-radius/{finding_id}")
def api_intelligence_blast_radius(finding_id: int):
    try:
        return simulate_blast_radius(finding_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/intelligence/waves/{wave_id}/execute")
def api_intelligence_execute_wave(wave_id: str, payload: WaveExecuteRequest):
    waves_data = get_waves_overview()["waves"]
    wave = next((w for w in waves_data if w["id"] == wave_id), None)
    if not wave:
        raise HTTPException(status_code=404, detail=f"未找到波次: {wave_id}")
    if not wave["finding_ids"]:
        raise HTTPException(status_code=400, detail=f"{wave['code']} 当前没有待执行的开放漏洞")
    bundle_id = payload.bundle_id if payload.bundle_id is not None else wave.get("matched_bundle_id")
    try:
        res = execute_patch_orchestration(
            finding_ids=wave["finding_ids"],
            mode=payload.mode,
            bundle_id=bundle_id,
            job_name=f"{wave['code']} ({payload.mode})",
            simulate_probe_failure=payload.simulate_probe_failure,
        )
        res["wave_id"] = wave_id
        return res
    except SecurityPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/intelligence/copilot/query")
def api_intelligence_copilot_query(payload: CopilotQueryRequest):
    return query_copilot(query=payload.query, use_llm=payload.use_llm, host_id=payload.host_id)


@app.get("/api/intelligence/copilot/config")
def api_intelligence_get_llm_config():
    return get_llm_config(redact=True)


@app.put("/api/intelligence/copilot/config")
def api_intelligence_update_llm_config(payload: LlmConfigUpdate):
    return save_llm_config(payload.model_dump())
