"""OpsShield V2.0 Offline-First Intelligence Engine.

Provides:
- Dynamic risk scoring (CVSS + CISA KEV + active memory maps + port exposure + topology)
- Smart Wave Planner (Wave 1 zero-downtime, Wave 2 L3 canary rolling, Wave 3 L4 manual window)
- Shield Health Index (0-100) with projected post-wave improvements
- Blast-Radius Dependency Simulator (package -> runtime -> exposure -> impact)
- Baseline drift & manual verification coverage metrics
- Offline-first AI Copilot + pluggable intranet LLM (Ollama / OpenAI-compatible)
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.database import add_audit_log, get_conn, now_iso, redact_dict, serialize_host
from app.services.intel_sync import get_intel_status

LLM_SETTING_KEY = "copilot_llm_config"

DEFAULT_LLM_CONFIG: Dict[str, Any] = {
    "enabled": False,
    "provider": "ollama",
    "endpoint_url": "http://127.0.0.1:11434/api/chat",
    "model": "qwen2.5:7b",
    "api_key": "",
    "timeout_sec": 6,
}

EXPOSED_STANDARD_PORTS = {22, 80, 443, 8080, 8443, 3306, 5432, 6379, 9200}

OS_SHORT_LABELS = {
    "kylin-server": "Kylin V10 Server",
    "kylin-desktop": "Kylin V10 Desktop",
    "ubuntu": "Ubuntu LTS",
    "centos": "CentOS / Rocky",
    "rocky": "CentOS / Rocky",
    "windows": "Windows Server",
}


# ---------------------------------------------------------------------------
# Internal DB helpers
# ---------------------------------------------------------------------------
def _deserialize_finding(row: Any) -> Dict[str, Any]:
    d = dict(row)
    d["memory_pids"] = json.loads(d.pop("memory_pids_json", "[]") or "[]")
    d["references"] = json.loads(d.pop("references_json", "[]") or "[]")
    d["verify_result"] = json.loads(d.pop("verify_result_json", "{}") or "{}")
    d["verify_status"] = d.get("verify_status") or "unverified"
    d["verify_note"] = d.get("verify_note") or ""
    d["verified_at"] = d.get("verified_at") or ""
    d["verified_by"] = d.get("verified_by") or ""
    d["kev_exploited"] = bool(d.get("kev_exploited"))
    d["is_newly_discovered"] = bool(d.get("is_newly_discovered"))
    return d


def _load_context(conn: Any) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    hosts = [serialize_host(r) for r in conn.execute("SELECT * FROM hosts ORDER BY id").fetchall()]
    findings = [
        _deserialize_finding(r)
        for r in conn.execute(
            """
            SELECT f.*, h.name AS host_name, h.ip AS host_ip, h.os_name, h.os_version,
                   h.topology, h.kysec_mode, h.health_probe_port, h.health_probe_url
            FROM findings f
            JOIN hosts h ON h.id = f.host_id
            ORDER BY f.cvss DESC, f.id ASC
            """
        ).fetchall()
    ]
    bundles = [
        dict(r)
        for r in conn.execute(
            "SELECT id, name, bundle_type, total_items, matched_findings_count, status, created_at "
            "FROM package_bundles ORDER BY id DESC"
        ).fetchall()
    ]
    return hosts, findings, bundles


def _find_component_meta(host: Dict[str, Any], component: str) -> Dict[str, Any]:
    comp_l = (component or "").lower()
    for c in host.get("installed_components") or []:
        name = str(c.get("name", "")).lower()
        if name == comp_l or comp_l in name or name in comp_l:
            return c
    return {}


# ---------------------------------------------------------------------------
# 1. Dynamic Risk Scoring
# ---------------------------------------------------------------------------
def compute_dynamic_risk_score(finding: Dict[str, Any], host: Dict[str, Any]) -> Dict[str, Any]:
    """Score a finding from 0-100 using exploitability, runtime exposure, and blast radius."""
    score = 0.0
    factors: List[str] = []

    cvss = float(finding.get("cvss") or 0.0)
    base_pts = min(45.0, cvss * 4.5)
    score += base_pts
    factors.append(f"CVSS {cvss:.1f} (+{round(base_pts)})")

    if finding.get("kev_exploited"):
        score += 22.0
        factors.append("CISA KEV 在野利用 (+22)")

    mem_pids = finding.get("memory_pids") or []
    if finding.get("finding_type") == "stale_memory_so" or len(mem_pids) > 0:
        score += 12.0
        factors.append(f"内存态活跃加载 ({len(mem_pids) or 1} 进程, +12)")

    comp_meta = _find_component_meta(host, finding.get("component", ""))
    port = int(comp_meta.get("port") or host.get("health_probe_port") or 0)
    if port in EXPOSED_STANDARD_PORTS:
        score += 8.0
        factors.append(f"暴露标准服务端口 :{port} (+8)")

    topo = host.get("topology") or "standalone"
    kysec = (host.get("kysec_mode") or "").lower()
    if topo in ("cluster_node", "lb_node"):
        score += 6.0
        factors.append("集群/网关关键节点 (+6)")
    elif kysec == "enforcing":
        score += 6.0
        factors.append("KYSEC 强管控核心节点 (+6)")

    if finding.get("is_newly_discovered"):
        score += 5.0
        factors.append("最新情报增量命中 (+5)")

    if finding.get("patch_level") in ("L1", "L2"):
        score += 2.0
        factors.append("支持零中断快速收敛 (+2)")

    final_score = max(1, min(100, int(round(score))))
    return {"score": final_score, "factors": factors}


# ---------------------------------------------------------------------------
# 2. Smart Wave Planner
# ---------------------------------------------------------------------------
def build_smart_waves(
    hosts: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    bundles: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    host_map = {h["id"]: h for h in hosts}
    verified_bundle = next((b for b in bundles if b.get("status") == "verified"), None)
    matched_bundle_id = verified_bundle["id"] if verified_bundle else (bundles[0]["id"] if bundles else None)

    open_actionable = [
        f for f in findings
        if f.get("status") == "open" and f.get("finding_type") != "backport_fixed"
    ]

    enriched: List[Dict[str, Any]] = []
    for f in open_actionable:
        h = host_map.get(f["host_id"], {})
        risk = compute_dynamic_risk_score(f, h)
        enriched.append({
            **f,
            "risk_score": risk["score"],
            "risk_factors": risk["factors"],
            "wave_id": (
                "wave_1" if f.get("patch_level") in ("L1", "L2")
                else ("wave_2" if f.get("patch_level") == "L3" else "wave_3")
            ),
        })
    enriched.sort(key=lambda x: (-x["risk_score"], -float(x.get("cvss") or 0), x["id"]))

    buckets: Dict[str, List[Dict[str, Any]]] = {"wave_1": [], "wave_2": [], "wave_3": []}
    for item in enriched:
        buckets[item["wave_id"]].append(item)

    def _gain(items: List[Dict[str, Any]], weight: float) -> int:
        if not items:
            return 0
        raw = sum(min(100, it["risk_score"]) for it in items) * weight / max(1, len(enriched))
        return max(1, int(round(raw)))

    total_score = _calc_raw_shield_score(open_actionable, host_map)
    headroom = max(0, 99 - total_score)
    w_sum = max(1.0, sum(min(100, it["risk_score"]) for it in enriched))
    r1 = sum(min(100, it["risk_score"]) for it in buckets["wave_1"])
    r2 = sum(min(100, it["risk_score"]) for it in buckets["wave_2"])
    r3 = sum(min(100, it["risk_score"]) for it in buckets["wave_3"])

    w1_gain = max(1 if (buckets["wave_1"] and headroom >= 1) else 0, int(round(headroom * (r1 / w_sum))))
    w2_gain = max(1 if (buckets["wave_2"] and headroom >= 2) else 0, int(round(headroom * (r2 / w_sum))))
    w3_gain = max(0, headroom - w1_gain - w2_gain) if buckets["wave_3"] else 0
    if w1_gain + w2_gain > headroom:
        w2_gain = max(0, headroom - w1_gain)

    def _summary_title(items: List[Dict[str, Any]], fallback: str) -> str:
        if not items:
            return fallback
        comps = []
        for it in items:
            c = it.get("component", "")
            if c and c not in comps:
                comps.append(c)
            if len(comps) == 2:
                break
        if len(items) == 1:
            return f"{comps[0]}（{items[0].get('cve_id', '')}）"
        return f"{' / '.join(comps)} 等 {len(items)} 项"

    w1_eta = len(buckets["wave_1"]) * 14
    w2_eta = len(buckets["wave_2"]) * 32
    w1_kev = sum(1 for x in buckets["wave_1"] if x.get("kev_exploited"))

    return [
        {
            "id": "wave_1",
            "code": "WAVE 01 · 即刻零中断",
            "badge": "L1–L2 热切",
            "tone": "success",
            "title": _summary_title(buckets["wave_1"], "暂无零中断待修项"),
            "description": (
                f"含 {w1_kev} 项 KEV 在野利用风险，自动创建快照后热替换或平滑重载。"
                if w1_kev
                else (
                    "优先处置支持 L1/L2 零中断热切的漏洞，自动生成回滚快照。"
                    if buckets["wave_1"]
                    else "全部 L1/L2 零中断项已处置完毕，保持运行态洁净。"
                )
            ),
            "downtime_label": "中断 0s",
            "downtime_sec": 0,
            "eta_seconds": w1_eta,
            "eta_label": f"预计 {w1_eta}s" if w1_eta else "已完成",
            "score_gain": w1_gain,
            "count": len(buckets["wave_1"]),
            "kev_count": w1_kev,
            "finding_ids": [x["id"] for x in buckets["wave_1"]],
            "findings": buckets["wave_1"],
            "matched_bundle_id": matched_bundle_id,
            "recommended_mode": "dry_run",
        },
        {
            "id": "wave_2",
            "code": "WAVE 02 · 金丝雀滚动",
            "badge": "L3 逐节点",
            "tone": "info",
            "title": _summary_title(buckets["wave_2"], "暂无滚动热修项"),
            "description": (
                "先试点单节点并自动跑通 4 项验证探针，通过后再滚动放量，异常即熔断。"
                if buckets["wave_2"]
                else "当前无待执行的 L3 服务平滑重启项。"
            ),
            "downtime_label": "逐节点 ~3s",
            "downtime_sec": 3,
            "eta_seconds": w2_eta,
            "eta_label": (
                f"预计 {w2_eta // 60}m {w2_eta % 60}s" if w2_eta >= 60 else (f"预计 {w2_eta}s" if w2_eta else "已完成")
            ),
            "score_gain": w2_gain,
            "count": len(buckets["wave_2"]),
            "kev_count": sum(1 for x in buckets["wave_2"] if x.get("kev_exploited")),
            "finding_ids": [x["id"] for x in buckets["wave_2"]],
            "findings": buckets["wave_2"],
            "matched_bundle_id": matched_bundle_id,
            "recommended_mode": "canary",
        },
        {
            "id": "wave_3",
            "code": "WAVE 03 · L4 维护窗预约",
            "badge": "需人工重启",
            "tone": "warning",
            "title": _summary_title(buckets["wave_3"], "暂无 L4 维护窗项"),
            "description": (
                "系统硬锁禁止自动重启；可先静默预装，待人工重启窗口后自动复验。"
                if buckets["wave_3"]
                else "当前无需要重启内核/基础库的 L4 风险项。"
            ),
            "downtime_label": "人工维护窗",
            "downtime_sec": -1,
            "eta_seconds": 0,
            "eta_label": "周六 02:00 窗口" if buckets["wave_3"] else "无需排期",
            "score_gain": w3_gain,
            "count": len(buckets["wave_3"]),
            "kev_count": sum(1 for x in buckets["wave_3"] if x.get("kev_exploited")),
            "finding_ids": [x["id"] for x in buckets["wave_3"]],
            "findings": buckets["wave_3"],
            "matched_bundle_id": matched_bundle_id,
            "recommended_mode": "dry_run",
        },
    ]


# ---------------------------------------------------------------------------
# 3. Shield Health Index (0-100)
# ---------------------------------------------------------------------------
def _calc_raw_shield_score(open_actionable: List[Dict[str, Any]], host_map: Dict[int, Dict[str, Any]]) -> int:
    if not host_map:
        return 100
    if not open_actionable:
        return 99
    penalty = 0.0
    for f in open_actionable:
        sev = f.get("severity", "medium")
        if sev == "critical":
            penalty += 5.5
        elif sev == "high":
            penalty += 3.2
        else:
            penalty += 1.4
        if f.get("kev_exploited"):
            penalty += 2.2
        if f.get("finding_type") == "stale_memory_so":
            penalty += 1.8
    # Normalize gracefully across host count so realistic demo fleets sit in 62–96
    norm = penalty / max(1.0, (len(host_map) * 0.55))
    return max(32, min(96, int(round(100.0 - norm))))


def compute_shield_score(
    hosts: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    waves: List[Dict[str, Any]],
) -> Dict[str, Any]:
    host_map = {h["id"]: h for h in hosts}
    open_actionable = [
        f for f in findings
        if f.get("status") == "open" and f.get("finding_type") != "backport_fixed"
    ]
    score = _calc_raw_shield_score(open_actionable, host_map)
    w1, w2, w3 = waves[0], waves[1], waves[2]
    proj_w1 = min(99, score + w1["score_gain"])
    proj_w2 = min(99, proj_w1 + w2["score_gain"])

    grade = "A+" if score >= 95 else ("A" if score >= 88 else ("B" if score >= 75 else ("C" if score >= 60 else "D")))

    if w1["count"] > 0:
        high_or_kev = sum(
            1 for x in w1["findings"]
            if x.get("severity") in ("critical", "high") or x.get("kev_exploited")
        )
        focus_n = high_or_kev if high_or_kev > 0 else w1["count"]
        headline = f"{focus_n} 项高危风险可零中断修复" if high_or_kev > 0 else f"{w1['count']} 项漏洞支持零中断热修"
        subheadline = (
            f"已基于 CVSS × CISA KEV × 内存态活跃加载完成动态排优 · "
            f"预计总耗时 {w1['eta_seconds']} 秒 · 业务中断 0 秒"
        )
        primary_cta = f"一键预演 Wave 1 · 零中断修复 {w1['count']} 项"
        primary_wave_id = "wave_1"
    elif w2["count"] > 0:
        headline = f"{w2['count']} 项服务漏洞待金丝雀滚动修复"
        subheadline = "所有 L1/L2 零中断项已清零 · 建议先试点 1 台并自动跑通 4 项验证探针"
        primary_cta = f"进入 Wave 2 · 金丝雀滚动 {w2['count']} 项"
        primary_wave_id = "wave_2"
    elif w3["count"] > 0:
        headline = f"零中断风险已清零，{w3['count']} 项 L4 待维护窗排期"
        subheadline = "系统零重启硬锁生效中 · 可先静默预装补丁，重启窗口结束后自动复验"
        primary_cta = "查看 L4 维护窗清单与预装方案"
        primary_wave_id = "wave_3"
    else:
        headline = "全网多架构资产已达成洁净基线"
        subheadline = "无待处置开放漏洞 · 可随时同步最新情报或导出合规验收报告"
        primary_cta = "进入逐项手动验证与审计时间轴"
        primary_wave_id = "wave_1"

    return {
        "score": score,
        "projected_after_wave1": proj_w1,
        "projected_after_wave2": proj_w2,
        "grade": grade,
        "headline": headline,
        "subheadline": subheadline,
        "primary_cta_label": primary_cta,
        "primary_wave_id": primary_wave_id,
        "open_actionable_count": len(open_actionable),
        "wave3_count": w3["count"],
    }


# ---------------------------------------------------------------------------
# 4. Blast-Radius Simulator
# ---------------------------------------------------------------------------
def simulate_blast_radius(finding_id: int) -> Dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT f.*, h.name AS host_name, h.ip AS host_ip, h.os_name, h.os_version,
                   h.topology, h.kysec_mode, h.health_probe_port, h.health_probe_url,
                   h.installed_components_json, h.runtime_maps_json
            FROM findings f
            JOIN hosts h ON h.id = f.host_id
            WHERE f.id = ?
            """,
            (finding_id,),
        ).fetchone()
        if not row:
            raise ValueError(f"漏洞记录不存在: id={finding_id}")

        finding = _deserialize_finding(row)
        host = {
            "id": row["host_id"],
            "name": row["host_name"],
            "ip": row["host_ip"],
            "os_name": row["os_name"],
            "os_version": row["os_version"],
            "os_family": row["os_family"],
            "arch": row["arch"],
            "topology": row["topology"],
            "kysec_mode": row["kysec_mode"],
            "health_probe_port": row["health_probe_port"],
            "health_probe_url": row["health_probe_url"],
            "installed_components": json.loads(row["installed_components_json"] or "[]"),
            "runtime_maps": json.loads(row["runtime_maps_json"] or "[]"),
        }

        siblings = [
            {
                "finding_id": s["id"],
                "host_id": s["host_id"],
                "host_name": s["host_name"],
                "arch": s["arch"],
                "status": s["status"],
                "patch_level": s["patch_level"],
            }
            for s in conn.execute(
                """
                SELECT f.id, f.host_id, h.name AS host_name, f.arch, f.status, f.patch_level
                FROM findings f JOIN hosts h ON h.id = f.host_id
                WHERE f.component = ? AND f.id != ?
                ORDER BY f.id
                """,
                (finding["component"], finding_id),
            ).fetchall()
        ]

    risk = compute_dynamic_risk_score(finding, host)
    comp_meta = _find_component_meta(host, finding["component"])
    daemon = comp_meta.get("service") or finding["component"]
    port = int(comp_meta.get("port") or host.get("health_probe_port") or 0)
    mem_pids = finding.get("memory_pids") or []
    patch_level = finding.get("patch_level", "L2")

    topo_label = {"lb_node": "双活网关/LB 节点", "cluster_node": "集群节点", "standalone": "单机节点"}.get(
        host["topology"], host["topology"]
    )
    kysec_label = f" · KYSEC {host['kysec_mode']}" if (host.get("kysec_mode") or "n/a") != "n/a" else ""

    if patch_level == "L1":
        downtime_val = "中断 0s · 仅重载配置/库"
        session_impact = "长连接零断开，热切换进程映射"
        snap_size = "18 MB"
        rollback_eta = "~4 秒"
        reboot_policy = "none"
    elif patch_level == "L2":
        downtime_val = "中断 0s · 会话保活"
        session_impact = "原子替换二进制后平滑 Reload，既有会话无感"
        snap_size = "42 MB"
        rollback_eta = "~7 秒"
        reboot_policy = "none"
    elif patch_level == "L3":
        downtime_val = "单节点 ~3s 滚动切换"
        session_impact = "建议金丝雀首发 1 台并通过 4 项探针后放量"
        snap_size = "68 MB"
        rollback_eta = "~12 秒"
        reboot_policy = "none"
    else:
        downtime_val = "需维护窗人工重启"
        session_impact = "硬锁禁止自动重启；可先静默预装等待维护窗口"
        snap_size = "185 MB"
        rollback_eta = "~30 秒（回退启动项）"
        reboot_policy = "manual_window_only"

    runtime_val = (
        f"{daemon} (PID {', '.join(str(p) for p in mem_pids[:3])})"
        if mem_pids
        else f"{daemon} ({'system' if daemon == 'system' else 'active'})"
    )
    port_val = f"TCP :{port} · {topo_label}" if port > 0 else f"本地库/进程 · {topo_label}"

    chain = [
        {
            "key": "package",
            "label": "漏洞软件包",
            "value": f"{finding['component']} {finding.get('installed_version', '')}",
            "sub": f"目标 → {finding.get('target_version', '无须升级')}",
            "tone": "accent",
        },
        {
            "key": "runtime",
            "label": "活跃进程 / 内存态",
            "value": runtime_val,
            "sub": "存在 (deleted) 旧映射" if finding.get("finding_type") == "stale_memory_so" else "运行态依赖已关联",
            "tone": "copilot" if mem_pids else "info",
        },
        {
            "key": "exposure",
            "label": "端口与安全域",
            "value": port_val,
            "sub": f"{host['os_name']}{kysec_label}",
            "tone": "warning" if port in EXPOSED_STANDARD_PORTS else "neutral",
        },
        {
            "key": "impact",
            "label": "业务影响预测",
            "value": downtime_val,
            "sub": session_impact,
            "tone": "warning" if patch_level == "L4" else ("info" if patch_level == "L3" else "success"),
        },
    ]

    return {
        "finding_id": finding_id,
        "cve_id": finding["cve_id"],
        "host_id": host["id"],
        "host_name": host["name"],
        "arch": host["arch"],
        "patch_level": patch_level,
        "risk_score": risk["score"],
        "risk_factors": risk["factors"],
        "chain": chain,
        "downtime_label": downtime_val,
        "session_impact": session_impact,
        "snapshot_size_est": snap_size,
        "rollback_eta": rollback_eta,
        "reboot_policy": reboot_policy,
        "fleet_siblings": siblings,
    }


# ---------------------------------------------------------------------------
# 5. Baseline Drift & Mission Control Payload
# ---------------------------------------------------------------------------
def compute_baseline_drift(conn: Any, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    last_scan = conn.execute("SELECT finished_at FROM scan_jobs ORDER BY id DESC LIMIT 1").fetchone()
    remediated = [f for f in findings if f.get("status") in ("patched", "pending_reboot")]
    verified_passed = [f for f in remediated if f.get("verify_status") == "passed"]
    newly_disc = [f for f in findings if f.get("status") == "open" and f.get("is_newly_discovered")]
    pending_reboot = [f for f in findings if f.get("status") == "pending_reboot"]
    cov = round((len(verified_passed) / len(remediated)) * 100, 1) if remediated else 100.0
    return {
        "newly_discovered": len(newly_disc),
        "remediated_total": len(remediated),
        "verified_passed": len(verified_passed),
        "pending_reboot": len(pending_reboot),
        "verify_coverage_pct": cov,
        "last_scan_at": last_scan["finished_at"] if last_scan else "",
    }


def _build_host_health_strip(hosts: List[Dict[str, Any]], findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    open_by_host: Dict[int, List[Dict[str, Any]]] = {}
    for f in findings:
        if f.get("status") == "open":
            open_by_host.setdefault(f["host_id"], []).append(f)

    groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for h in hosts:
        fam = "centos" if h["os_family"] in ("centos", "rocky") else h["os_family"]
        key = (fam, h["arch"])
        if key not in groups:
            groups[key] = {
                "os_family": fam,
                "label": OS_SHORT_LABELS.get(fam, h["os_name"]),
                "arch": "ARM64" if h["arch"] == "aarch64" else "x64",
                "host_count": 0,
                "open_count": 0,
                "critical_count": 0,
                "backport_only": 0,
            }
        g = groups[key]
        g["host_count"] += 1
        h_open = open_by_host.get(h["id"], [])
        g["open_count"] += len(h_open)
        g["critical_count"] += sum(1 for x in h_open if x.get("severity") == "critical" or x.get("kev_exploited"))
        if not h_open and any(
            x["host_id"] == h["id"] and x.get("finding_type") == "backport_fixed" for x in findings
        ):
            g["backport_only"] += 1

    items = []
    for g in groups.values():
        if g["critical_count"] > 0:
            tone = "critical"
            status_text = f"{g['host_count']} 台 · {g['open_count']} 项待修"
        elif g["open_count"] > 0:
            tone = "warning"
            status_text = f"{g['host_count']} 台 · {g['open_count']} 项待修"
        else:
            tone = "success"
            status_text = f"{g['host_count']} 台 · 已基线化"
        items.append({**g, "tone": tone, "status_text": status_text})
    return items


def get_mission_overview() -> Dict[str, Any]:
    with get_conn() as conn:
        hosts, findings, bundles = _load_context(conn)
        snapshots = conn.execute("SELECT id, status FROM snapshots").fetchall()
        drift = compute_baseline_drift(conn, findings)

    waves = build_smart_waves(hosts, findings, bundles)
    shield_score = compute_shield_score(hosts, findings, waves)
    host_health = _build_host_health_strip(hosts, findings)
    intel = get_intel_status()
    llm_cfg = get_llm_config(redact=True)

    open_vulns = [f for f in findings if f.get("status") == "open"]
    backport_cnt = sum(1 for f in findings if f.get("finding_type") == "backport_fixed")
    stale_mem_cnt = sum(1 for f in open_vulns if f.get("finding_type") == "stale_memory_so")

    return {
        "shield_score": shield_score,
        "waves": waves,
        "drift": drift,
        "host_health": host_health,
        "kpis": {
            "total_hosts": len(hosts),
            "open_vulns": len(open_vulns),
            "critical": sum(1 for f in open_vulns if f.get("severity") == "critical"),
            "high": sum(1 for f in open_vulns if f.get("severity") == "high"),
            "kev_open_count": sum(1 for f in open_vulns if f.get("kev_exploited")),
            "backport_safe": backport_cnt,
            "stale_memory_so": stale_mem_cnt,
            "bundles_ready": len(bundles),
            "snapshots_total": len(snapshots),
        },
        "intel": intel,
        "copilot_status": {
            "engine_mode": "intranet_llm" if llm_cfg.get("enabled") else "offline_graph",
            "llm_enabled": bool(llm_cfg.get("enabled")),
            "provider": llm_cfg.get("provider", "ollama"),
            "model": llm_cfg.get("model", "qwen2.5:7b"),
        },
    }


def get_waves_overview() -> Dict[str, Any]:
    with get_conn() as conn:
        hosts, findings, bundles = _load_context(conn)
    waves = build_smart_waves(hosts, findings, bundles)
    return {"waves": waves, "generated_at": now_iso()}


# ---------------------------------------------------------------------------
# 6. Pluggable Intranet LLM Configuration
# ---------------------------------------------------------------------------
def get_llm_config(redact: bool = True) -> Dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT value_json, updated_at FROM app_settings WHERE key=?", (LLM_SETTING_KEY,)).fetchone()
    cfg = dict(DEFAULT_LLM_CONFIG)
    updated_at = ""
    if row:
        try:
            saved = json.loads(row["value_json"] or "{}")
            if isinstance(saved, dict):
                cfg.update({k: saved[k] for k in DEFAULT_LLM_CONFIG if k in saved})
        except Exception:
            pass
        updated_at = row["updated_at"] or ""
    has_key = bool(cfg.get("api_key"))
    if redact:
        cfg["api_key"] = "******" if has_key else ""
    cfg["has_api_key"] = has_key
    cfg["updated_at"] = updated_at
    return cfg


def save_llm_config(payload: Dict[str, Any]) -> Dict[str, Any]:
    current = get_llm_config(redact=False)
    new_cfg = {
        "enabled": bool(payload.get("enabled", current["enabled"])),
        "provider": str(payload.get("provider", current["provider"])),
        "endpoint_url": str(payload.get("endpoint_url", current["endpoint_url"])).strip(),
        "model": str(payload.get("model", current["model"])).strip() or "qwen2.5:7b",
        "timeout_sec": int(payload.get("timeout_sec", current["timeout_sec"])),
        "api_key": current.get("api_key", ""),
    }
    incoming_key = payload.get("api_key")
    if incoming_key is not None and incoming_key != "******":
        new_cfg["api_key"] = str(incoming_key).strip()

    ts = now_iso()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO app_settings (key, value_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at
            """,
            (LLM_SETTING_KEY, json.dumps(new_cfg, ensure_ascii=False), ts),
        )
        add_audit_log(
            category="system",
            action="更新 AI 副驾内网模型配置",
            target=f"{new_cfg['provider']}:{new_cfg['model']}",
            result="success",
            detail=redact_dict(new_cfg),
            conn=conn,
        )
    return get_llm_config(redact=True)


def _call_intranet_llm(cfg: Dict[str, Any], user_query: str, sanitized_context: str) -> Optional[str]:
    endpoint = (cfg.get("endpoint_url") or "").strip()
    if not endpoint:
        return None
    headers: Dict[str, str] = {"Content-Type": "application/json"}
    if cfg.get("api_key"):
        headers["Authorization"] = f"Bearer {cfg['api_key']}"

    system_prompt = (
        "你是 OpsShield 御盾内网安全运维副驾。仅基于提供的脱敏态势摘要，用简练中文给出结论与可执行建议，"
        "严禁建议自动重启 L4 主机。"
    )
    user_prompt = f"用户问题：{user_query}\n\n当前内网脱敏态势摘要：\n{sanitized_context}"

    if cfg.get("provider") == "ollama":
        body = {
            "model": cfg.get("model") or "qwen2.5:7b",
            "stream": False,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
    else:
        body = {
            "model": cfg.get("model") or "qwen2.5-7b-instruct",
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.2,
            "max_tokens": 360,
        }

    resp = httpx.post(endpoint, json=body, headers=headers, timeout=float(cfg.get("timeout_sec", 6)))
    resp.raise_for_status()
    data = resp.json()
    if cfg.get("provider") == "ollama":
        return ((data.get("message") or {}).get("content") or "").strip() or None
    choices = data.get("choices") or []
    if choices:
        return ((choices[0].get("message") or {}).get("content") or "").strip() or None
    return None


# ---------------------------------------------------------------------------
# 7. Offline-First AI Copilot Query Engine
# ---------------------------------------------------------------------------
def query_copilot(query: str, use_llm: bool = True, host_id: Optional[int] = None) -> Dict[str, Any]:
    q_raw = (query or "").strip()
    q = q_raw.lower()

    with get_conn() as conn:
        hosts, findings, bundles = _load_context(conn)
        drift = compute_baseline_drift(conn, findings)
    waves = build_smart_waves(hosts, findings, bundles)
    shield = compute_shield_score(hosts, findings, waves)
    host_map = {h["id"]: h for h in hosts}

    scoped_findings = [f for f in findings if host_id is None or f["host_id"] == host_id]

    def _enrich(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out = []
        for f in items:
            h = host_map.get(f["host_id"], {})
            rk = compute_dynamic_risk_score(f, h)
            wave_label = (
                "L1–L2 零中断" if f.get("patch_level") in ("L1", "L2")
                else ("L3 滚动" if f.get("patch_level") == "L3" else "L4 维护窗")
            )
            out.append({
                "finding_id": f["id"],
                "host_id": f["host_id"],
                "host_name": f.get("host_name", ""),
                "arch": f.get("arch", ""),
                "os_family": f.get("os_family", ""),
                "cve_id": f.get("cve_id", ""),
                "component": f.get("component", ""),
                "severity": f.get("severity", ""),
                "patch_level": f.get("patch_level", ""),
                "status": f.get("status", ""),
                "verify_status": f.get("verify_status", "unverified"),
                "kev_exploited": bool(f.get("kev_exploited")),
                "risk_score": rk["score"],
                "plan_label": wave_label,
                "installed_version": f.get("installed_version", ""),
                "target_version": f.get("target_version", ""),
            })
        out.sort(key=lambda x: (-x["risk_score"], x["finding_id"]))
        return out

    intent = "smart_search"
    title = ""
    summary = ""
    matches: List[Dict[str, Any]] = []
    actions: List[Dict[str, Any]] = []
    markdown = ""

    cve_match = re.search(r"cve-\d{4}-\d{4,7}", q, re.IGNORECASE)
    if cve_match:
        intent = "cve_lookup"
        cve_id = cve_match.group(0).upper()
        hit = [f for f in scoped_findings if (f.get("cve_id") or "").upper() == cve_id]
        matches = _enrich(hit)
        if matches:
            title = f"{cve_id} · 命中 {len(matches)} 项资产记录"
            f0 = matches[0]
            summary = (
                f"涉及组件 {f0['component']}（最高动态风险分 {f0['risk_score']}），"
                f"建议方案：{f0['plan_label']}。可点击直达热修与冲击半径预演台。"
            )
            actions = [
                {"type": "open_finding", "label": "打开冲击半径与热修工作台", "finding_id": f0["finding_id"], "primary": True},
                {"type": "navigate", "label": "查看离线漏洞清单", "view": "scanner"},
            ]
        else:
            title = f"未在当前纳管资产中命中 {cve_id}"
            summary = "已检索全部纳管主机的当前评估记录。若需核验最新披露漏洞，可先导入离线 VulnDB 升级包。"
            actions = [{"type": "open_vulndb", "label": "打开漏洞库同步中心", "primary": True}]

    elif any(k in q for k in ("周报", "报告", "总结", "管理层", "等保", "汇报")):
        intent = "executive_report"
        w1, w2, w3 = waves[0], waves[1], waves[2]
        title = "管理层安全周报 · 离线直出摘要"
        summary = (
            f"当前御盾安全指数 {shield['score']}（等级 {shield['grade']}），"
            f"纳管 {len(hosts)} 台多架构主机；已完成修复 {drift['remediated_total']} 项，"
            f"人工验真覆盖率 {drift['verify_coverage_pct']}%。"
        )
        markdown = (
            f"### OpsShield 御盾安全态势简报（{now_iso()[:10]}）\n"
            f"- **安全指数**：{shield['score']} / 100（完成 Wave 1 后预计提升至 {shield['projected_after_wave1']}）\n"
            f"- **纳管资产**：{len(hosts)} 台（含 ARM64 麒麟与 x64 Ubuntu/CentOS/Windows）\n"
            f"- **待处置波次**：Wave 1 零中断 {w1['count']} 项 · Wave 2 金丝雀 {w2['count']} 项 · Wave 3 L4 维护窗 {w3['count']} 项\n"
            f"- **验真留痕**：已处置 {drift['remediated_total']} 项，逐项手动验证通过 {drift['verified_passed']} 项（覆盖率 {drift['verify_coverage_pct']}%）"
        )
        actions = [
            {"type": "export_report", "label": "下载 HTML 正式验收报告", "fmt": "html", "primary": True},
            {"type": "export_report", "label": "下载 Markdown 简报", "fmt": "md"},
        ]

    elif any(k in q for k in ("backport", "免升", "误报", "回溯")):
        intent = "backport_explain"
        bp = [f for f in scoped_findings if f.get("finding_type") == "backport_fixed"]
        matches = _enrich(bp)
        title = f"Backport 防误报核验 · 共 {len(matches)} 项安全免升"
        summary = (
            "以下组件虽主版本号较低，但发行版维护者已通过 Backport 回移修复补丁，"
            "御盾已自动识别为 safe_backport，避免无效升级与业务中断。"
            if matches
            else "当前扫描结果中暂无标记为 Backport 安全免升的组件。"
        )
        actions = [
            {"type": "navigate_filter", "label": "在发现中心筛选免升项", "filter": "backport", "primary": True}
        ]

    elif any(k in q for k in ("验证", "探针", "失败", "fail", "未验", "签收")):
        intent = "verify_diagnostics"
        rem = [f for f in scoped_findings if f.get("status") in ("patched", "pending_reboot")]
        unv = [f for f in rem if f.get("verify_status") != "passed"]
        matches = _enrich(unv if unv else rem)
        title = f"验证探针诊断 · 待核验 {len(unv)} / 已处置 {len(rem)} 项"
        summary = (
            f"当前人工验真覆盖率 {drift['verify_coverage_pct']}%。建议优先对未核验项执行自动探针复验（版本/运行态/服务健康/零重启硬锁）。"
            if rem
            else "尚未产生已处置修复项，完成 Wave 1 热修后可在此逐项追踪验证证据。"
        )
        actions = [
            {"type": "navigate", "label": "前往热修与逐项验证台", "view": "patcher", "primary": True}
        ]

    else:
        # Multi-facet deterministic smart filter
        os_filters = set()
        if any(k in q for k in ("麒麟", "kylin", "ky10")):
            os_filters.update({"kylin-server", "kylin-desktop"})
        if "ubuntu" in q:
            os_filters.add("ubuntu")
        if any(k in q for k in ("centos", "rocky")):
            os_filters.add("centos")
        if "windows" in q or "win" in q:
            os_filters.add("windows")

        want_arm64 = any(k in q for k in ("arm64", "aarch64", "飞腾", "鲲鹏"))
        want_x64 = any(k in q for k in ("x86", "x64", "amd64"))
        want_kev = any(k in q for k in ("在野", "kev", "利用"))
        want_high = any(k in q for k in ("高危", "严重", "critical", "high"))
        want_zero = any(k in q for k in ("零中断", "热修", "无感", "l1", "l2"))
        want_l4 = any(k in q for k in ("l4", "内核", "重启", "维护窗", "kernel", "glibc"))
        want_stale = any(k in q for k in ("内存", "stale", "旧库", ".so"))

        candidates = [f for f in scoped_findings if f.get("status") == "open" and f.get("finding_type") != "backport_fixed"]
        if os_filters:
            candidates = [f for f in candidates if f.get("os_family") in os_filters]
        if want_arm64:
            candidates = [f for f in candidates if f.get("arch") == "aarch64"]
        if want_x64:
            candidates = [f for f in candidates if f.get("arch") == "x86_64"]
        if want_kev:
            kev_hits = [f for f in candidates if f.get("kev_exploited")]
            if kev_hits:
                candidates = kev_hits
        if want_high:
            high_hits = [f for f in candidates if f.get("severity") in ("critical", "high")]
            if high_hits:
                candidates = high_hits
        if want_zero:
            candidates = [f for f in candidates if f.get("patch_level") in ("L1", "L2")]
        if want_l4:
            candidates = [f for f in candidates if f.get("patch_level") == "L4"]
        if want_stale:
            candidates = [f for f in candidates if f.get("finding_type") == "stale_memory_so"]

        matches = _enrich(candidates)
        if not any([os_filters, want_arm64, want_x64, want_kev, want_high, want_zero, want_l4, want_stale]):
            # Default strategic recommendation
            intent = "default_recommend"
            w1 = waves[0]
            matches = _enrich(w1["findings"][:4])
            title = f"御盾智能研判 · 当前安全指数 {shield['score']}（等级 {shield['grade']}）"
            summary = shield["headline"] + "。已为你筛选最值得立刻处置的高风险项："
            actions = [
                {"type": "execute_wave", "label": f"预演 {w1['code']}", "wave_id": w1["id"], "mode": "dry_run", "primary": True},
                {"type": "export_sbom", "label": "导出二合一离线补丁清单"},
            ]
        else:
            host_cnt = len({m["host_id"] for m in matches})
            title = f"御盾智能研判 · 命中 {host_cnt} 台主机 / {len(matches)} 项漏洞"
            summary = (
                "已交叉比对 CISA KEV、本地 VulnDB 与内存态活跃库，"
                "匹配结果已按动态风险分降序排列，可直接编排预演或导出离线清单。"
                if matches
                else "当前纳管资产中没有完全满足该组合条件的开放漏洞。"
            )
            if any(m["patch_level"] in ("L1", "L2") for m in matches):
                actions.append({
                    "type": "execute_wave",
                    "label": "一键编排为 Wave 1 并预演",
                    "wave_id": "wave_1",
                    "mode": "dry_run",
                    "primary": True,
                })
            elif matches:
                actions.append({
                    "type": "open_finding",
                    "label": "检视首项冲击半径",
                    "finding_id": matches[0]["finding_id"],
                    "primary": True,
                })
            actions.append({"type": "export_sbom", "label": "导出二合一离线补丁清单"})

    # Optional pluggable intranet LLM enhancement (graceful offline fallback)
    llm_cfg = get_llm_config(redact=False)
    engine_mode = "offline_graph"
    confidence = 99
    degraded = False
    llm_note = ""

    if use_llm and llm_cfg.get("enabled"):
        ctx = json.dumps(
            {
                "shield_score": shield["score"],
                "intent": intent,
                "matched_count": len(matches),
                "top_matches": [
                    {k: m[k] for k in ("host_name", "cve_id", "component", "risk_score", "plan_label")}
                    for m in matches[:5]
                ],
                "offline_summary": summary,
            },
            ensure_ascii=False,
        )
        try:
            enhanced = _call_intranet_llm(llm_cfg, q_raw, ctx)
            if enhanced:
                summary = enhanced
                engine_mode = "intranet_llm"
                confidence = 94
        except Exception as exc:
            degraded = True
            llm_note = f"内网模型不可达，已自动降级至离线规则图谱（{type(exc).__name__}）"

    return {
        "query": q_raw,
        "intent": intent,
        "title": title,
        "summary": summary,
        "confidence": confidence,
        "engine_mode": engine_mode,
        "degraded_to_offline": degraded,
        "llm_note": llm_note,
        "matches": matches[:6],
        "matched_hosts_count": len({m["host_id"] for m in matches}),
        "total_matches": len(matches),
        "actions": actions,
        "markdown": markdown,
        "answered_at": now_iso(),
    }
