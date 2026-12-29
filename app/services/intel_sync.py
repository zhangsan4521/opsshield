"""Public authoritative vulnerability intelligence sync engine (OSV.dev + CISA KEV), versioned runtime catalog & offline vulndb packager."""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.database import TZ_CN, add_audit_log, get_data_dir, now_iso
from app.paths import get_resource_root

DEFAULT_SEED_CATALOG_PATH = get_resource_root() / "app" / "data" / "vuln_catalog.json"

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
USER_AGENT = "OpsShield-IntelSync/1.2 (+https://opsshield.local)"

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

# Mainstream infrastructure & middleware targets queried live from OSV.dev
OSV_TARGETS: List[Dict[str, Any]] = [
    {
        "component": "nginx",
        "ecosystem": "Ubuntu:22.04:LTS",
        "package": "nginx",
        "default_patch_level": "L1",
        "cluster_patch_level": "L1",
        "os_families": ["ubuntu"],
    },
    {
        "component": "openssh",
        "ecosystem": "Ubuntu:22.04:LTS",
        "package": "openssh",
        "default_patch_level": "L1",
        "cluster_patch_level": "L1",
        "os_families": ["ubuntu"],
    },
    {
        "component": "openssl",
        "ecosystem": "Ubuntu:22.04:LTS",
        "package": "openssl",
        "default_patch_level": "L1",
        "cluster_patch_level": "L1",
        "os_families": ["ubuntu"],
    },
    {
        "component": "redis",
        "ecosystem": "Ubuntu:22.04:LTS",
        "package": "redis",
        "default_patch_level": "L3",
        "cluster_patch_level": "L2",
        "os_families": ["ubuntu"],
    },
    {
        "component": "postgresql",
        "ecosystem": "Ubuntu:22.04:LTS",
        "package": "postgresql-14",
        "default_patch_level": "L3",
        "cluster_patch_level": "L2",
        "os_families": ["ubuntu"],
    },
    {
        "component": "mysql",
        "ecosystem": "Ubuntu:22.04:LTS",
        "package": "mysql-8.0",
        "default_patch_level": "L3",
        "cluster_patch_level": "L2",
        "os_families": ["ubuntu"],
    },
    {
        "component": "tomcat",
        "ecosystem": "Ubuntu:22.04:LTS",
        "package": "tomcat9",
        "default_patch_level": "L3",
        "cluster_patch_level": "L2",
        "os_families": ["ubuntu"],
    },
    {
        "component": "docker",
        "ecosystem": "Ubuntu:22.04:LTS",
        "package": "docker.io",
        "default_patch_level": "L3",
        "cluster_patch_level": "L2",
        "os_families": ["ubuntu"],
    },
    {
        "component": "python",
        "ecosystem": "Ubuntu:22.04:LTS",
        "package": "python3.10",
        "default_patch_level": "L3",
        "cluster_patch_level": "L2",
        "os_families": ["ubuntu"],
    },
    {
        "component": "glibc",
        "ecosystem": "Ubuntu:22.04:LTS",
        "package": "glibc",
        "default_patch_level": "L4",
        "cluster_patch_level": "L4",
        "os_families": ["ubuntu"],
    },
    {
        "component": "kernel",
        "ecosystem": "Ubuntu:22.04:LTS",
        "package": "linux",
        "default_patch_level": "L4",
        "cluster_patch_level": "L4",
        "os_families": ["ubuntu"],
    },
]

KEV_COMPONENT_KEYWORDS: List[Tuple[str, Tuple[str, ...], str, List[str]]] = [
    ("openssh", ("openssh",), "L1", ["kylin-server", "kylin-desktop", "ubuntu", "centos", "rocky"]),
    ("openssl", ("openssl",), "L1", ["kylin-server", "kylin-desktop", "ubuntu", "centos", "rocky"]),
    ("nginx", ("nginx",), "L1", ["kylin-server", "kylin-desktop", "ubuntu", "centos", "rocky"]),
    ("redis", ("redis",), "L3", ["kylin-server", "kylin-desktop", "ubuntu", "centos", "rocky", "windows"]),
    ("postgresql", ("postgresql", "postgres"), "L3", ["kylin-server", "ubuntu", "centos", "rocky"]),
    ("mysql", ("mysql",), "L3", ["kylin-server", "ubuntu", "centos", "rocky"]),
    ("tomcat", ("tomcat",), "L3", ["kylin-server", "ubuntu", "centos", "rocky", "windows"]),
    ("docker", ("docker", "runc", "containerd"), "L3", ["kylin-server", "kylin-desktop", "ubuntu", "centos", "rocky"]),
    ("glibc", ("glibc", "gnu c library"), "L4", ["kylin-server", "kylin-desktop", "ubuntu", "centos", "rocky"]),
    ("kernel", ("linux kernel",), "L4", ["kylin-server", "ubuntu", "centos", "rocky"]),
    ("windows-kb", ("windows server", "microsoft windows"), "L4", ["windows"]),
]


def runtime_catalog_path() -> Path:
    return get_data_dir() / "vuln_catalog_runtime.json"


def legacy_custom_catalog_path() -> Path:
    return get_data_dir() / "custom_vuln_catalog.json"


def compute_advisories_sha256(advisories: List[Dict[str, Any]]) -> str:
    """Compute deterministic SHA256 over canonicalized advisories list."""
    ordered = sorted(
        advisories,
        key=lambda a: (str(a.get("cve_id", "")).upper(), str(a.get("component", "")).lower()),
    )
    canonical = json.dumps(ordered, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _normalize_catalog(catalog: Dict[str, Any]) -> Dict[str, Any]:
    advisories = list(catalog.get("advisories") or [])
    for adv in advisories:
        adv.setdefault("kev_exploited", False)
        adv.setdefault("source", "OpsShield-Seed")
        adv.setdefault("references", [])
        adv.setdefault("published_at", "")
        adv.setdefault("match_mode", "version")
    kev_cnt = sum(1 for a in advisories if a.get("kev_exploited"))
    sha = compute_advisories_sha256(advisories)
    norm = {
        "schema_type": "opsshield_vulndb",
        "catalog_version": catalog.get("catalog_version") or "v2026.12.25-seed",
        "updated_at": catalog.get("updated_at") or now_iso(),
        "description": catalog.get("description")
        or "OpsShield 御盾多架构漏洞知识库（出厂基线 + OSV.dev + CISA KEV 增量融合）",
        "total_rules": len(advisories),
        "kev_count": kev_cnt,
        "sha256": sha,
        "sources_stats": catalog.get("sources_stats")
        or {
            "seed": {"status": "loaded", "count": len(advisories)},
            "osv": {"status": "not_synced", "count": 0},
            "cisa_kev": {"status": "not_synced", "kev_matched": kev_cnt, "feed_total": 0},
        },
        "sync_history": catalog.get("sync_history") or [],
        "advisories": advisories,
    }
    return norm


def load_runtime_catalog() -> Dict[str, Any]:
    """Load versioned runtime vulnerability catalog, falling back to legacy custom or built-in seed."""
    rt = runtime_catalog_path()
    if rt.exists():
        try:
            return _normalize_catalog(json.loads(rt.read_text(encoding="utf-8")))
        except Exception:
            pass
    legacy = legacy_custom_catalog_path()
    if legacy.exists():
        try:
            return _normalize_catalog(json.loads(legacy.read_text(encoding="utf-8")))
        except Exception:
            pass
    seed = json.loads(DEFAULT_SEED_CATALOG_PATH.read_text(encoding="utf-8"))
    return _normalize_catalog(seed)


def save_runtime_catalog(catalog: Dict[str, Any]) -> Dict[str, Any]:
    norm = _normalize_catalog(catalog)
    rt = runtime_catalog_path()
    rt.parent.mkdir(parents=True, exist_ok=True)
    rt.write_text(json.dumps(norm, ensure_ascii=False, indent=2), encoding="utf-8")
    return norm


def get_intel_status() -> Dict[str, Any]:
    """Return lightweight metadata about the active vulnerability catalog (without full advisories payload)."""
    cat = load_runtime_catalog()
    advisories = cat.get("advisories", [])
    by_source: Dict[str, int] = {}
    by_severity: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for a in advisories:
        src = a.get("source", "OpsShield-Seed")
        by_source[src] = by_source.get(src, 0) + 1
        sev = str(a.get("severity", "high")).lower()
        by_severity[sev] = by_severity.get(sev, 0) + 1
    return {
        "schema_type": cat["schema_type"],
        "catalog_version": cat["catalog_version"],
        "updated_at": cat["updated_at"],
        "total_rules": cat["total_rules"],
        "kev_count": cat["kev_count"],
        "sha256": cat["sha256"],
        "sources_stats": cat.get("sources_stats", {}),
        "by_source": by_source,
        "by_severity": by_severity,
        "sync_history": (cat.get("sync_history") or [])[:8],
    }


def list_public_cves(
    q: str = "",
    source: str = "",
    component: str = "",
    severity: str = "",
    kev_only: bool = False,
) -> Dict[str, Any]:
    """List and filter public CVE advisories (OSV.dev + CISA KEV + seed rules) from the active runtime catalog."""
    cat = load_runtime_catalog()
    advisories = cat.get("advisories", [])

    osv_count = sum(1 for a in advisories if str(a.get("source", "")) == "OSV.dev")
    kev_count = sum(1 for a in advisories if bool(a.get("kev_exploited")))
    seed_count = sum(1 for a in advisories if str(a.get("source", "OpsShield-Seed")) == "OpsShield-Seed")
    public_count = sum(
        1
        for a in advisories
        if str(a.get("source", "")) in ("OSV.dev", "CISA KEV") or bool(a.get("kev_exploited"))
    )
    components = sorted({str(a.get("component", "")).lower() for a in advisories if a.get("component")})

    q_norm = (q or "").strip().lower()
    src_norm = (source or "").strip()
    comp_norm = (component or "").strip().lower()
    sev_norm = (severity or "").strip().lower()

    items: List[Dict[str, Any]] = []
    for a in advisories:
        item_src = str(a.get("source", "OpsShield-Seed"))
        item_kev = bool(a.get("kev_exploited"))
        item_comp = str(a.get("component", "")).lower()
        item_sev = str(a.get("severity", "medium")).lower()

        if kev_only and not item_kev:
            continue
        if src_norm and src_norm.lower() != "all":
            if src_norm.lower() == "public":
                if item_src not in ("OSV.dev", "CISA KEV") and not item_kev:
                    continue
            elif src_norm.lower() == "kev":
                if not item_kev:
                    continue
            elif item_src.lower() != src_norm.lower():
                continue
        if comp_norm and comp_norm != "all" and item_comp != comp_norm:
            continue
        if sev_norm and sev_norm != "all" and item_sev != sev_norm:
            continue
        if q_norm:
            haystack = " ".join(
                str(a.get(k, "") or "")
                for k in ("cve_id", "osv_id", "component", "title", "rationale", "fixed_version", "affected_below")
            ).lower()
            if q_norm not in haystack:
                continue

        items.append(
            {
                "cve_id": str(a.get("cve_id", "")),
                "osv_id": str(a.get("osv_id", "") or ""),
                "component": item_comp,
                "cvss": float(a.get("cvss") or 0.0),
                "severity": item_sev,
                "title": str(a.get("title", "") or ""),
                "affected_below": str(a.get("affected_below", "") or ""),
                "fixed_version": str(a.get("fixed_version", "") or ""),
                "backport_fixed": dict(a.get("backport_fixed") or {}),
                "default_patch_level": str(a.get("default_patch_level", "L1") or "L1"),
                "cluster_patch_level": str(a.get("cluster_patch_level", "L1") or "L1"),
                "os_families": list(a.get("os_families") or []),
                "match_mode": str(a.get("match_mode", "version") or "version"),
                "kev_exploited": item_kev,
                "kev_date_added": str(a.get("kev_date_added", "") or ""),
                "kev_ransomware": str(a.get("kev_ransomware", "") or ""),
                "source": item_src,
                "published_at": str(a.get("published_at", "") or ""),
                "references": list(a.get("references") or []),
                "rationale": str(a.get("rationale", "") or ""),
            }
        )

    items.sort(
        key=lambda x: (
            1 if x["kev_exploited"] else 0,
            x["cvss"],
            x["published_at"],
            x["cve_id"],
        ),
        reverse=True,
    )

    return {
        "catalog_version": cat["catalog_version"],
        "updated_at": cat["updated_at"],
        "total": len(advisories),
        "filtered_count": len(items),
        "facets": {
            "osv_count": osv_count,
            "kev_count": kev_count,
            "seed_count": seed_count,
            "public_count": public_count,
            "components": components,
        },
        "items": items,
    }


def _calc_cvss3_base_score(vector: str) -> Optional[float]:
    """Compute CVSS v3.0/v3.1 base score from a CVSS vector string."""
    if not vector or "CVSS:3." not in vector:
        return None
    metrics: Dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k.upper()] = v.upper()
    try:
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
        ac = {"L": 0.77, "H": 0.44}[metrics["AC"]]
        scope_changed = metrics.get("S", "U") == "C"
        pr_table = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.50 if scope_changed else 0.27}
        pr = pr_table[metrics["PR"]]
        ui = {"N": 0.85, "R": 0.62}[metrics["UI"]]
        c = {"N": 0.0, "L": 0.22, "H": 0.56}[metrics["C"]]
        i = {"N": 0.0, "L": 0.22, "H": 0.56}[metrics["I"]]
        a = {"N": 0.0, "L": 0.22, "H": 0.56}[metrics["A"]]
        iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
        if iss <= 0:
            return 0.0
        impact = (7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)) if scope_changed else (6.42 * iss)
        exploitability = 8.22 * av * ac * pr * ui
        if impact <= 0:
            return 0.0
        raw = min(1.08 * (impact + exploitability), 10.0) if scope_changed else min(impact + exploitability, 10.0)
        return round(math.ceil(raw * 10.0 - 1e-9) / 10.0, 1)
    except Exception:
        return None


def _extract_cvss_and_severity(vuln: Dict[str, Any]) -> Tuple[float, str]:
    best_cvss: Optional[float] = None
    label_sev = ""
    for sev_item in vuln.get("severity") or []:
        stype = str(sev_item.get("type", "")).upper()
        score = str(sev_item.get("score", "")).strip()
        if "CVSS_V3" in stype or score.startswith("CVSS:3."):
            val = _calc_cvss3_base_score(score)
            if val is not None:
                best_cvss = max(best_cvss or 0.0, val)
        elif score.lower() in ("critical", "high", "medium", "moderate", "low", "negligible"):
            label_sev = score.lower()
        else:
            try:
                num = float(score)
                if 0.0 <= num <= 10.0:
                    best_cvss = max(best_cvss or 0.0, num)
            except Exception:
                pass

    db_sev = str((vuln.get("database_specific") or {}).get("severity", "")).lower()
    if not label_sev and db_sev:
        label_sev = db_sev

    if best_cvss is not None:
        if best_cvss >= 9.0:
            return best_cvss, "critical"
        if best_cvss >= 7.0:
            return best_cvss, "high"
        if best_cvss >= 4.0:
            return best_cvss, "medium"
        return best_cvss, "low"

    sev_map = {
        "critical": (9.4, "critical"),
        "high": (7.8, "high"),
        "medium": (5.8, "medium"),
        "moderate": (5.8, "medium"),
        "low": (3.3, "low"),
        "negligible": (2.5, "low"),
    }
    return sev_map.get(label_sev, (6.5, "medium"))


def _extract_cve_id(vuln: Dict[str, Any]) -> str:
    candidates = [vuln.get("id", "")]
    candidates.extend(vuln.get("aliases") or [])
    candidates.extend(vuln.get("upstream") or [])
    for c in candidates:
        m = CVE_RE.search(str(c or ""))
        if m:
            return m.group(0).upper()
    return str(vuln.get("id") or "OSV-UNKNOWN").upper()


def _extract_osv_fixed_version(vuln: Dict[str, Any], target_pkg: str, target_eco: str) -> Tuple[str, str]:
    """Extract (introduced, fixed) version for the target ecosystem/package from OSV affected ranges."""
    affected = vuln.get("affected") or []
    # Prefer exact ecosystem match first (e.g., Ubuntu:22.04:LTS)
    prioritized = sorted(
        affected,
        key=lambda a: (
            0 if str((a.get("package") or {}).get("ecosystem", "")).lower() == target_eco.lower() else 1,
            0 if str((a.get("package") or {}).get("name", "")).lower() == target_pkg.lower() else 1,
        ),
    )
    for aff in prioritized:
        pkg = aff.get("package") or {}
        eco = str(pkg.get("ecosystem", ""))
        if target_eco.lower() not in eco.lower() and not eco.lower().startswith("ubuntu:22.04"):
            continue
        for rng in aff.get("ranges") or []:
            introduced = "0"
            fixed = ""
            for ev in rng.get("events") or []:
                if "introduced" in ev and ev["introduced"]:
                    introduced = str(ev["introduced"])
                if "fixed" in ev and ev["fixed"]:
                    fixed = str(ev["fixed"])
            if fixed:
                return introduced, fixed
    # Fallback: any fixed event in any affected range
    for aff in prioritized:
        for rng in aff.get("ranges") or []:
            introduced = "0"
            fixed = ""
            for ev in rng.get("events") or []:
                if "introduced" in ev and ev["introduced"]:
                    introduced = str(ev["introduced"])
                if "fixed" in ev and ev["fixed"]:
                    fixed = str(ev["fixed"])
            if fixed:
                return introduced, fixed
    return "0", ""


def _build_osv_advisory(vuln: Dict[str, Any], target: Dict[str, Any]) -> Dict[str, Any]:
    cve_id = _extract_cve_id(vuln)
    cvss, severity = _extract_cvss_and_severity(vuln)
    summary = (vuln.get("summary") or "").strip()
    if not summary:
        details = (vuln.get("details") or "").strip()
        first_line = details.splitlines()[0].strip() if details else ""
        summary = first_line[:140] if first_line else f"{target['component']} 公开安全漏洞 ({cve_id})"

    introduced, fixed_ver = _extract_osv_fixed_version(vuln, target["package"], target["ecosystem"])
    refs = [r.get("url") for r in (vuln.get("references") or []) if r.get("url")][:4]
    if vuln.get("id"):
        osv_link = f"https://osv.dev/vulnerability/{vuln['id']}"
        if osv_link not in refs:
            refs.insert(0, osv_link)

    comp = target["component"]
    has_fixed = bool(fixed_ver and re.search(r"\d", fixed_ver))
    backport_fixed: Dict[str, str] = {}
    if has_fixed and "ubuntu" in fixed_ver.lower():
        backport_fixed["ubuntu-22.04"] = fixed_ver

    return {
        "cve_id": cve_id,
        "osv_id": vuln.get("id", ""),
        "component": comp,
        "cvss": cvss,
        "severity": severity,
        "title": summary,
        "affected_below": fixed_ver if has_fixed else "",
        "fixed_version": fixed_ver if has_fixed else "待上游安全通告",
        "affected_introduced": introduced,
        "backport_fixed": backport_fixed,
        "default_patch_level": target["default_patch_level"],
        "cluster_patch_level": target["cluster_patch_level"],
        "os_families": list(target["os_families"]),
        "match_mode": "version" if has_fixed else "advisory_only",
        "kev_exploited": False,
        "source": "OSV.dev",
        "published_at": vuln.get("published") or vuln.get("modified") or "",
        "references": refs,
        "channels": {
            "ubuntu": {
                "repo_name": "Ubuntu Security Official (security.ubuntu.com)",
                "repo_url": f"https://security.ubuntu.com/ubuntu/pool/main/{comp[0]}/{target['package']}/",
                "package_template": f"{target['package']}_{fixed_ver or 'latest'}_{{deb_arch}}.deb",
                "dependencies": [],
            },
            "default": {
                "repo_name": "OSV / Upstream Official Security Channel",
                "repo_url": refs[0] if refs else "https://osv.dev/",
                "package_template": f"{comp}-{fixed_ver or 'latest'}.{{arch}}.tar.gz",
                "dependencies": [],
            },
        },
        "rationale": f"来源 OSV.dev 实时漏洞情报 ({vuln.get('id', cve_id)})，按同主线安全版本修复。",
    }


def _fetch_osv_live(max_per_component: int = 4, timeout: float = 15.0) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    t0 = time.time()
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    queries = [{"package": {"name": t["package"], "ecosystem": t["ecosystem"]}} for t in OSV_TARGETS]
    try:
        with httpx.Client(timeout=timeout, headers=headers, follow_redirects=True) as client:
            resp = client.post(OSV_BATCH_URL, json={"queries": queries})
            resp.raise_for_status()
            batch_results = resp.json().get("results") or []

            # Select newest IDs per component (prefer CVE/USN/GHSA)
            fetch_jobs: List[Tuple[str, Dict[str, Any]]] = []
            seen_ids: set[str] = set()
            total_hits = 0
            for target, res_item in zip(OSV_TARGETS, batch_results):
                vulns = res_item.get("vulns") or []
                total_hits += len(vulns)
                vulns_sorted = sorted(
                    vulns,
                    key=lambda v: (
                        1 if ("CVE-2026" in v.get("id", "") or "CVE-2025" in v.get("id", "") or "CVE-2024" in v.get("id", "")) else 0,
                        v.get("modified", ""),
                    ),
                    reverse=True,
                )
                picked = 0
                for v in vulns_sorted:
                    vid = v.get("id", "")
                    if not vid or vid in seen_ids:
                        continue
                    seen_ids.add(vid)
                    fetch_jobs.append((vid, target))
                    picked += 1
                    if picked >= max_per_component:
                        break

            advisories: List[Dict[str, Any]] = []

            def _fetch_detail(vid: str, tgt: Dict[str, Any]) -> Optional[Dict[str, Any]]:
                try:
                    r = client.get(OSV_VULN_URL.format(vuln_id=vid), timeout=10.0)
                    if r.status_code == 200:
                        return _build_osv_advisory(r.json(), tgt)
                except Exception:
                    return None
                return None

            with ThreadPoolExecutor(max_workers=10) as pool:
                futs = [pool.submit(_fetch_detail, vid, tgt) for vid, tgt in fetch_jobs]
                for fut in as_completed(futs):
                    adv = fut.result()
                    if adv:
                        advisories.append(adv)

        return advisories, {
            "status": "ok",
            "endpoint": OSV_BATCH_URL,
            "queried_components": len(OSV_TARGETS),
            "raw_matches": total_hits,
            "fetched_details": len(advisories),
            "elapsed_ms": int((time.time() - t0) * 1000),
        }
    except Exception as exc:
        return [], {
            "status": "degraded",
            "endpoint": OSV_BATCH_URL,
            "error": str(exc)[:180],
            "fetched_details": 0,
            "elapsed_ms": int((time.time() - t0) * 1000),
        }


def _fetch_cisa_kev_live(timeout: float = 20.0) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    t0 = time.time()
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    try:
        with httpx.Client(timeout=timeout, headers=headers, follow_redirects=True) as client:
            resp = client.get(CISA_KEV_URL)
            resp.raise_for_status()
            data = resp.json()

        vulns = data.get("vulnerabilities") or []
        kev_map: Dict[str, Dict[str, Any]] = {}
        matched_component_advisories: List[Dict[str, Any]] = []

        # Sort newest dateAdded first for component advisory enrichment
        vulns_sorted = sorted(vulns, key=lambda x: x.get("dateAdded", ""), reverse=True)
        comp_counts: Dict[str, int] = {}

        for v in vulns_sorted:
            cid = str(v.get("cveID", "")).upper().strip()
            if not cid:
                continue
            kev_info = {
                "cve_id": cid,
                "vendor": v.get("vendorProject", ""),
                "product": v.get("product", ""),
                "name": v.get("vulnerabilityName", ""),
                "date_added": v.get("dateAdded", ""),
                "due_date": v.get("dueDate", ""),
                "ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
                "short_description": v.get("shortDescription", ""),
                "required_action": v.get("requiredAction", ""),
            }
            kev_map[cid] = kev_info

            # Also map high-relevance infra KEV entries into advisory records (advisory_only unless versioned)
            haystack = f"{kev_info['vendor']} {kev_info['product']} {kev_info['name']}".lower()
            for comp, kws, lvl, os_fams in KEV_COMPONENT_KEYWORDS:
                if comp_counts.get(comp, 0) >= 2:
                    continue
                if any(kw in haystack for kw in kws):
                    comp_counts[comp] = comp_counts.get(comp, 0) + 1
                    matched_component_advisories.append({
                        "cve_id": cid,
                        "component": comp,
                        "cvss": 9.1 if lvl in ("L1", "L4") else 8.4,
                        "severity": "critical" if lvl in ("L1", "L4") else "high",
                        "title": f"[CISA KEV 在野利用] {kev_info['name'] or cid}",
                        "affected_below": "",
                        "fixed_version": "按厂商安全通告立即修复",
                        "backport_fixed": {},
                        "default_patch_level": lvl,
                        "cluster_patch_level": "L2" if lvl == "L3" else lvl,
                        "os_families": os_fams,
                        "match_mode": "advisory_only",
                        "kev_exploited": True,
                        "kev_date_added": kev_info["date_added"],
                        "kev_ransomware": kev_info["ransomware"],
                        "source": "CISA KEV",
                        "published_at": kev_info["date_added"],
                        "references": [f"https://nvd.nist.gov/vuln/detail/{cid}"],
                        "rationale": kev_info["required_action"] or kev_info["short_description"],
                    })
                    break

        return kev_map, matched_component_advisories, {
            "status": "ok",
            "endpoint": CISA_KEV_URL,
            "feed_version": data.get("catalogVersion", ""),
            "feed_total": len(kev_map),
            "infra_advisories_extracted": len(matched_component_advisories),
            "elapsed_ms": int((time.time() - t0) * 1000),
        }
    except Exception as exc:
        return {}, [], {
            "status": "degraded",
            "endpoint": CISA_KEV_URL,
            "error": str(exc)[:180],
            "feed_total": 0,
            "elapsed_ms": int((time.time() - t0) * 1000),
        }


def merge_advisories(
    base_advisories: List[Dict[str, Any]],
    incoming_advisories: List[Dict[str, Any]],
    kev_map: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Any]], int, int, List[Dict[str, Any]]]:
    """Incrementally merge advisories by (cve_id, component), preserving seed channels/backports & applying KEV tags."""
    merged_map: Dict[Tuple[str, str], Dict[str, Any]] = {}
    order: List[Tuple[str, str]] = []

    for adv in base_advisories:
        key = (str(adv.get("cve_id", "")).upper(), str(adv.get("component", "")).lower())
        merged_map[key] = dict(adv)
        order.append(key)

    added_count = 0
    updated_count = 0
    sample_new: List[Dict[str, Any]] = []

    for inc in incoming_advisories:
        cid = str(inc.get("cve_id", "")).upper().strip()
        comp = str(inc.get("component", "")).lower().strip()
        if not cid or not comp:
            continue
        key = (cid, comp)
        if key not in merged_map:
            item = dict(inc)
            item["cve_id"] = cid
            item["component"] = comp
            merged_map[key] = item
            order.append(key)
            added_count += 1
            sample_new.append({
                "cve_id": cid,
                "component": comp,
                "severity": item.get("severity", "medium"),
                "cvss": float(item.get("cvss", 0.0)),
                "fixed_version": item.get("fixed_version", ""),
                "kev_exploited": bool(item.get("kev_exploited", False)),
                "source": item.get("source", "OSV.dev"),
                "title": item.get("title", ""),
            })
        else:
            existing = merged_map[key]
            changed = False
            # Enrich without destroying seed channels or curated backport_fixed
            if inc.get("kev_exploited") and not existing.get("kev_exploited"):
                existing["kev_exploited"] = True
                changed = True
            if inc.get("references"):
                refs = list(existing.get("references") or [])
                for r in inc["references"]:
                    if r and r not in refs:
                        refs.append(r)
                        changed = True
                existing["references"] = refs[:6]
            if inc.get("published_at") and not existing.get("published_at"):
                existing["published_at"] = inc["published_at"]
                changed = True
            # If existing was advisory_only and incoming has concrete version info, upgrade it
            if existing.get("match_mode") == "advisory_only" and inc.get("affected_below"):
                existing["affected_below"] = inc["affected_below"]
                existing["fixed_version"] = inc.get("fixed_version", existing.get("fixed_version", ""))
                existing["match_mode"] = "version"
                changed = True
            # If incoming explicitly updates affected_below/fixed_version from an offline vulndb package
            if inc.get("_force_update"):
                for fld in ("affected_below", "fixed_version", "cvss", "severity", "title", "backport_fixed", "os_families", "rationale", "channels", "match_mode"):
                    if fld in inc and inc[fld] is not None:
                        existing[fld] = inc[fld]
                changed = True
            if changed:
                updated_count += 1

    # Apply CISA KEV enrichment across ALL rules (seed + OSV + custom)
    if kev_map:
        for key in order:
            adv = merged_map[key]
            cid = str(adv.get("cve_id", "")).upper()
            if cid in kev_map:
                was_kev = bool(adv.get("kev_exploited"))
                adv["kev_exploited"] = True
                adv["kev_date_added"] = kev_map[cid].get("date_added", "")
                adv["kev_ransomware"] = kev_map[cid].get("ransomware", "Unknown")
                if not was_kev:
                    updated_count += 1

    # Sync kev_exploited into sample_new after kev_map enrichment
    for s in sample_new:
        k = (s["cve_id"], s["component"])
        if k in merged_map:
            s["kev_exploited"] = bool(merged_map[k].get("kev_exploited"))

    merged_list = [merged_map[k] for k in order]
    # Sort sample_new: KEV first, then highest CVSS
    sample_new.sort(key=lambda x: (1 if x["kev_exploited"] else 0, x["cvss"]), reverse=True)
    return merged_list, added_count, updated_count, sample_new[:15]


def sync_public_intel(max_per_component: int = 4) -> Dict[str, Any]:
    """Live HTTPS sync against OSV.dev + CISA KEV, merging into versioned runtime catalog."""
    current = load_runtime_catalog()
    prev_version = current["catalog_version"]

    # Fetch OSV.dev and CISA KEV concurrently for speed
    with ThreadPoolExecutor(max_workers=2) as pool:
        fut_osv = pool.submit(_fetch_osv_live, max_per_component, 15.0)
        fut_kev = pool.submit(_fetch_cisa_kev_live, 20.0)
        osv_advisories, osv_stats = fut_osv.result()
        kev_map, kev_advisories, kev_stats = fut_kev.result()

    incoming = osv_advisories + kev_advisories
    merged_advisories, added_count, updated_count, sample_new = merge_advisories(
        current["advisories"], incoming, kev_map=kev_map
    )

    now_dt = datetime.now(TZ_CN)
    new_version = f"v{now_dt.strftime('%Y.%m.%d-%H%M')}"
    if new_version == prev_version:
        new_version = f"v{now_dt.strftime('%Y.%m.%d-%H%M%S')}"

    kev_total_in_catalog = sum(1 for a in merged_advisories if a.get("kev_exploited"))
    sources_stats = {
        "seed": current.get("sources_stats", {}).get("seed") or {"status": "loaded", "count": 13},
        "osv": osv_stats,
        "cisa_kev": {**kev_stats, "kev_matched": kev_total_in_catalog},
    }

    sync_record = {
        "synced_at": now_iso(),
        "previous_version": prev_version,
        "new_version": new_version,
        "added_count": added_count,
        "updated_count": updated_count,
        "total_rules": len(merged_advisories),
        "kev_count": kev_total_in_catalog,
        "osv_status": osv_stats.get("status"),
        "cisa_kev_status": kev_stats.get("status"),
    }
    history = [sync_record] + list(current.get("sync_history") or [])

    saved = save_runtime_catalog({
        **current,
        "catalog_version": new_version,
        "updated_at": now_iso(),
        "sources_stats": sources_stats,
        "sync_history": history[:20],
        "advisories": merged_advisories,
    })

    all_degraded = osv_stats.get("status") != "ok" and kev_stats.get("status") != "ok"
    add_audit_log(
        category="intel",
        action="公网权威漏洞情报实时同步 (OSV.dev + CISA KEV)",
        target=new_version,
        result="warning" if all_degraded else "success",
        detail={
            "previous_version": prev_version,
            "new_version": new_version,
            "added_count": added_count,
            "updated_count": updated_count,
            "total_rules": saved["total_rules"],
            "kev_count": saved["kev_count"],
            "osv_status": osv_stats.get("status"),
            "cisa_kev_status": kev_stats.get("status"),
        },
    )

    return {
        "ok": not all_degraded,
        "degraded": all_degraded,
        "previous_version": prev_version,
        "new_version": saved["catalog_version"],
        "synced_at": saved["updated_at"],
        "added_count": added_count,
        "updated_count": updated_count,
        "total_rules": saved["total_rules"],
        "kev_count": saved["kev_count"],
        "sha256": saved["sha256"],
        "sources_stats": sources_stats,
        "sample_new_cves": sample_new,
    }


def export_vulndb_package() -> Dict[str, Any]:
    """Export Plan 1 standalone offline vulnerability DB update package with SHA256."""
    cat = load_runtime_catalog()
    ver_clean = re.sub(r"[^a-zA-Z0-9._-]", "_", cat["catalog_version"])
    filename = f"opsshield_vulndb_{ver_clean}.json"
    pkg = {
        "schema_type": "opsshield_vulndb",
        "schema_version": "opsshield.vulndb.v1",
        "filename": filename,
        "catalog_version": cat["catalog_version"],
        "generated_at": now_iso(),
        "updated_at": cat["updated_at"],
        "total_rules": cat["total_rules"],
        "kev_count": cat["kev_count"],
        "sources_stats": cat.get("sources_stats", {}),
        "sha256": compute_advisories_sha256(cat["advisories"]),
        "advisories": cat["advisories"],
    }
    add_audit_log(
        category="intel",
        action="导出离线漏洞库更新包 (方案一)",
        target=filename,
        result="success",
        detail={
            "catalog_version": pkg["catalog_version"],
            "total_rules": pkg["total_rules"],
            "kev_count": pkg["kev_count"],
            "sha256": pkg["sha256"][:16],
        },
    )
    return pkg


def verify_and_merge_vulndb_package(
    pkg: Dict[str, Any],
    source_label: str = "offline_vulndb_upload",
) -> Dict[str, Any]:
    """Verify SHA256 integrity of an offline vulndb package and incrementally merge into runtime catalog."""
    if not isinstance(pkg, dict) or not isinstance(pkg.get("advisories"), list):
        raise ValueError("无效的离线漏洞库包：缺少 advisories 规则数组")

    advisories_in = pkg["advisories"]
    expected_sha = (pkg.get("sha256") or "").strip().lower()
    actual_sha = compute_advisories_sha256(advisories_in).lower()
    if expected_sha and expected_sha != actual_sha:
        raise ValueError(f"离线漏洞库 SHA256 验签失败（预期 {expected_sha[:12]}，实际 {actual_sha[:12]}）")

    current = load_runtime_catalog()
    prev_version = current["catalog_version"]

    marked_incoming = [{**a, "_force_update": True} for a in advisories_in]
    merged_advisories, added_count, updated_count, sample_new = merge_advisories(
        current["advisories"], marked_incoming, kev_map=None
    )
    for a in merged_advisories:
        a.pop("_force_update", None)

    incoming_ver = str(pkg.get("catalog_version") or "").strip()
    new_version = incoming_ver if incoming_ver else f"v{datetime.now(TZ_CN).strftime('%Y.%m.%d-%H%M')}-offline"

    kev_cnt = sum(1 for a in merged_advisories if a.get("kev_exploited"))
    sources_stats = pkg.get("sources_stats") or current.get("sources_stats", {})
    history = [
        {
            "synced_at": now_iso(),
            "previous_version": prev_version,
            "new_version": new_version,
            "added_count": added_count,
            "updated_count": updated_count,
            "total_rules": len(merged_advisories),
            "kev_count": kev_cnt,
            "source": source_label,
        }
    ] + list(current.get("sync_history") or [])

    saved = save_runtime_catalog({
        **current,
        "catalog_version": new_version,
        "updated_at": now_iso(),
        "sources_stats": sources_stats,
        "sync_history": history[:20],
        "advisories": merged_advisories,
    })

    add_audit_log(
        category="intel",
        action="验签并增量合并离线漏洞库包",
        target=new_version,
        result="success",
        detail={
            "source": source_label,
            "previous_version": prev_version,
            "new_version": new_version,
            "added_count": added_count,
            "updated_count": updated_count,
            "total_rules": saved["total_rules"],
            "kev_count": saved["kev_count"],
            "sha256_verified": True,
        },
    )

    return {
        "sha256_verified": True,
        "sha256": saved["sha256"],
        "previous_version": prev_version,
        "new_version": saved["catalog_version"],
        "added_count": added_count,
        "updated_count": updated_count,
        "total_rules": saved["total_rules"],
        "kev_count": saved["kev_count"],
        "sample_new_cves": sample_new,
        "catalog": saved,
    }
