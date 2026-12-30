"""Automated end-to-end test suite for OpsShield (御盾)."""

from __future__ import annotations

import io
import json
import shutil
import tempfile
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.database import init_db, set_data_dir
from app.main import app
from app.services.patcher import FORBIDDEN_REBOOT_PATTERNS, SecurityPolicyError, assert_no_forbidden_reboot
from app.services.scanner import collect_local_host_fingerprint


@pytest.fixture()
def client():
    base_tmp = Path(__file__).resolve().parent.parent / "data" / "_pytest_tmp"
    base_tmp.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix="opsshield_test_", dir=str(base_tmp)))
    set_data_dir(tmp_dir)
    init_db(seed=True)
    with TestClient(app) as tc:
        yield tc
    shutil.rmtree(tmp_dir, ignore_errors=True)
    try:
        if base_tmp.exists() and not any(base_tmp.iterdir()):
            base_tmp.rmdir()
    except Exception:
        pass


def test_seeded_multiarch_hosts_and_credential_redaction(client: TestClient):
    resp = client.get("/api/hosts")
    assert resp.status_code == 200
    hosts = resp.json()["hosts"]
    assert len(hosts) == 5

    # Verify ARM64 & x86_64 coverage and Kylin RPM vs DEB separation
    by_family = {h["os_family"]: h for h in hosts}
    assert by_family["kylin-server"]["arch"] == "aarch64"
    assert by_family["kylin-server"]["pkg_manager"] == "rpm"
    assert by_family["kylin-server"]["kysec_mode"] == "enforcing"

    assert by_family["kylin-desktop"]["arch"] == "aarch64"
    assert by_family["kylin-desktop"]["pkg_manager"] == "deb"

    assert by_family["ubuntu"]["arch"] == "x86_64"
    assert by_family["centos"]["pkg_manager"] == "rpm"
    assert by_family["windows"]["pkg_manager"] == "msu"

    # Verify credentials are strictly masked
    for h in hosts:
        assert h["credential_secret"] in ("******", "")
        assert "SEED_MOCK" not in json.dumps(h)


def test_scanner_backport_anti_fp_stale_memory_and_local_scan(client: TestClient):
    # Local read-only scan check
    fp = collect_local_host_fingerprint()
    assert fp["arch"] in ("x86_64", "aarch64")
    assert len(fp["installed_components"]) >= 1

    # Trigger full scan via API
    resp = client.post("/api/scan", json={})
    assert resp.status_code == 200
    scan = resp.json()
    assert scan["open_vulns"] >= 8
    assert scan["backport_safe"] >= 1
    assert scan["stale_memory_so"] >= 1

    findings = client.get("/api/findings").json()["findings"]
    # Ubuntu 22.04 Nginx 1.18.0-6ubuntu14.3 must be classified as backport_fixed (safe_backport)
    ubuntu_nginx = [f for f in findings if f["os_family"] == "ubuntu" and f["component"] == "nginx"]
    assert ubuntu_nginx and ubuntu_nginx[0]["finding_type"] == "backport_fixed"
    assert ubuntu_nginx[0]["status"] == "safe_backport"

    # Ubuntu 22.04 OpenSSL stale libssl.so in PID 2418 must be caught as stale_memory_so L1
    ubuntu_ssl = [f for f in findings if f["os_family"] == "ubuntu" and f["component"] == "openssl"]
    assert ubuntu_ssl and ubuntu_ssl[0]["finding_type"] == "stale_memory_so"
    assert ubuntu_ssl[0]["patch_level"] == "L1"


def test_manifest_export_workshop_bundle_and_sha256_import(client: TestClient):
    # 1. Export sanitized manifest
    mf_resp = client.post("/api/manifest/export", json={"include_safe_backport": True})
    assert mf_resp.status_code == 200
    manifest = mf_resp.json()
    assert manifest["sanitized"] is True
    assert "SEED_MOCK" not in json.dumps(manifest)
    assert manifest["summary"]["deduplicated_package_groups"] >= 5
    assert manifest["summary"]["memory_reload_only_count"] >= 1

    # 2. Build offline .zip bundle from manifest
    build_resp = client.post(
        "/api/workshop/build-bundle",
        json={
            "bundle_name": "PyTest_Offline_Bundle",
            "manifest": manifest,
            "verify_online": False,
            "deliver_to_offline_repo": True,
        },
    )
    assert build_resp.status_code == 200
    built = build_resp.json()
    assert built["status"] == "verified"
    assert built["matched_findings_count"] >= 5

    # 3. Download .zip and verify internal files
    dl = client.get(f"/api/bundles/{built['id']}/download")
    assert dl.status_code == 200
    with zipfile.ZipFile(io.BytesIO(dl.content), "r") as zf:
        names = zf.namelist()
        assert "manifest.json" in names
        assert "SHA256SUMS" in names
        assert "scripts/install_offline.sh" in names
        assert "scripts/install_offline.ps1" in names
        assert "scripts/rollback_offline.sh" in names

    # 4. Upload back into offline vault -> SHA256 check passes
    up = client.post(
        "/api/bundles/upload",
        files={"file": (built["filename"], dl.content, "application/zip")},
    )
    assert up.status_code == 200
    assert up.json()["status"] == "verified"
    assert up.json()["verified_files"] == built["total_items"]


def test_patch_hard_lock_dry_run_canary_probe_failure_and_rollback(client: TestClient):
    # Direct unit test of hard reboot lock
    with pytest.raises(SecurityPolicyError):
        assert_no_forbidden_reboot("rpm -Uvh kernel.rpm\nreboot\n")
    with pytest.raises(SecurityPolicyError):
        assert_no_forbidden_reboot("Restart-Computer -Force")
    with pytest.raises(SecurityPolicyError):
        assert_no_forbidden_reboot("shutdown -r now")

    findings = client.get("/api/findings?status=open").json()["findings"]
    open_ids = [f["id"] for f in findings]
    assert len(open_ids) >= 6

    # 1. Dry-Run across all L1-L4 items
    dry_resp = client.post("/api/patch/plan", json={"finding_ids": open_ids, "mode": "dry_run"})
    assert dry_resp.status_code == 200
    dry = dry_resp.json()
    assert dry["status"] == "preview"
    assert len(dry["level_groups"]["L4"]) >= 1

    for sc in dry["generated_scripts"]:
        exec_code = "\n".join(ln for ln in sc["exec_script"].splitlines() if not ln.strip().startswith("#"))
        for pat in FORBIDDEN_REBOOT_PATTERNS:
            assert not pat.search(exec_code)
        if sc["os_family"] == "windows" and sc["patch_level"] == "L4":
            assert "/quiet /norestart" in sc["exec_script"]
        if sc["component"] == "openssh":
            assert "opsshield-sshd-watchdog" in sc["exec_script"]

    # 2. Simulated health probe failure -> automatic rollback
    sim_resp = client.post(
        "/api/patch/plan",
        json={"finding_ids": open_ids[:2], "mode": "batch", "simulate_probe_failure": True},
    )
    assert sim_resp.status_code == 200
    assert sim_resp.json()["status"] == "rolled_back"
    assert sim_resp.json()["auto_rolled_back"] is True

    # 3. Real canary hot-patch -> vulnerability eliminated / L4 staged -> manual one-click rollback
    canary_resp = client.post("/api/patch/plan", json={"finding_ids": open_ids, "mode": "canary"})
    assert canary_resp.status_code == 200
    canary = canary_resp.json()
    assert canary["status"] in ("succeeded", "pending_reboot")
    assert len(canary["snapshots"]) >= 1

    first_snap_id = canary["snapshots"][0]["id"]
    rb_resp = client.post(f"/api/snapshots/{first_snap_id}/rollback", json={"reason": "pytest rollback verification"})
    assert rb_resp.status_code == 200
    assert rb_resp.json()["status"] == "rolled_back"

    # 4. Acceptance report exports (HTML / MD / JSON) & Dashboard
    for fmt in ("html", "md", "json"):
        r = client.get(f"/api/reports/export?fmt={fmt}")
        assert r.status_code == 200
        assert len(r.text) > 100

    dash = client.get("/api/dashboard")
    assert dash.status_code == 200
    assert dash.json()["kpis"]["total_hosts"] == 5


def test_plan1_offline_vulndb_import_and_instant_reeval(client: TestClient):
    """Plan 1 E2E: Export offline vulndb -> inject simulated 0day -> upload -> verify SHA256 + instant re-eval detects NEW."""
    from app.services.intel_sync import compute_advisories_sha256

    # 1. Verify intel status & export offline vulndb
    st = client.get("/api/intel/status")
    assert st.status_code == 200
    assert st.json()["total_rules"] >= 10

    exp = client.get("/api/intel/vulndb/export")
    assert exp.status_code == 200
    pkg = exp.json()
    assert pkg["schema_type"] == "opsshield_vulndb"
    assert pkg["sha256"]

    # 2. Tampered SHA256 must be rejected
    tampered = dict(pkg)
    tampered["sha256"] = "0" * 64
    bad_up = client.post(
        "/api/intel/vulndb/import",
        files={"file": ("tampered.json", json.dumps(tampered).encode("utf-8"), "application/json")},
    )
    assert bad_up.status_code == 400

    # 3. Inject simulated 0day CVE affecting nginx < 1.26.9 (hits Kylin Server nginx 1.24.0)
    pkg["catalog_version"] = "v2026.12.26-plan1-0day"
    pkg["advisories"].append({
        "cve_id": "CVE-2026-88001",
        "component": "nginx",
        "cvss": 9.8,
        "severity": "critical",
        "title": "PyTest 模拟 0day: Nginx HTTP/3 远程代码执行漏洞",
        "affected_below": "1.26.9",
        "fixed_version": "1.26.9",
        "backport_fixed": {},
        "default_patch_level": "L1",
        "cluster_patch_level": "L1",
        "os_families": ["kylin-server", "ubuntu", "centos"],
        "kev_exploited": True,
        "source": "PyTest-Plan1-0day",
        "match_mode": "version",
    })
    pkg["sha256"] = compute_advisories_sha256(pkg["advisories"])

    # 4. Upload to intranet -> instant in-memory re-evaluation without SSH/WinRM
    up = client.post(
        "/api/intel/vulndb/import",
        files={"file": ("opsshield_vulndb_p1.json", json.dumps(pkg, ensure_ascii=False).encode("utf-8"), "application/json")},
    )
    assert up.status_code == 200
    res = up.json()
    assert res["sha256_verified"] is True
    assert res["new_version"] == "v2026.12.26-plan1-0day"
    assert res["added_count"] == 1

    reeval = res["reeval_report"]
    assert reeval["newly_discovered_count"] >= 1
    assert reeval["elapsed_ms"] < 5000
    new_ids = [f["cve_id"] for f in reeval["newly_discovered_findings"]]
    assert "CVE-2026-88001" in new_ids

    # 5. Confirm findings API returns NEW + KEV badges
    findings = client.get("/api/findings?status=open").json()["findings"]
    hit = [f for f in findings if f["cve_id"] == "CVE-2026-88001"]
    assert hit and hit[0]["is_newly_discovered"] is True and hit[0]["kev_exploited"] is True


def test_plan2_sbom_allinone_single_upload_and_canary_hotpatch(client: TestClient):
    """Plan 2 E2E: Export sanitized SBOM -> collide externally with new 0day -> build all_in_one zip -> single upload on clean intranet -> Dry-Run & Canary hot-patch."""
    from app.services.intel_sync import compute_advisories_sha256, runtime_catalog_path, verify_and_merge_vulndb_package

    # 1. Intranet exports SBOM snapshot -> assert ZERO sensitive credentials/keys
    sbom_resp = client.post("/api/sbom/export", json={})
    assert sbom_resp.status_code == 200
    sbom = sbom_resp.json()
    assert sbom["schema_type"] == "opsshield_sbom_snapshot"
    assert sbom["sanitized"] is True
    assert len(sbom["hosts"]) == 5

    raw_sbom_lower = json.dumps(sbom, ensure_ascii=False).lower()
    for sensitive in ("password", "secret", "token", "private_key", "credential", "seed_mock"):
        assert sensitive not in raw_sbom_lower, f"Sensitive keyword leaked in SBOM: {sensitive}"

    # 2. External machine has a newer catalog containing a newly disclosed 0day for Redis
    exp_vdb = client.get("/api/intel/vulndb/export").json()
    exp_vdb["catalog_version"] = "v2026.12.26-plan2-0day"
    exp_vdb["advisories"].append({
        "cve_id": "CVE-2026-88002",
        "component": "redis",
        "cvss": 9.4,
        "severity": "critical",
        "title": "PyTest 模拟 0day: Redis RESP3 协议远程堆溢出漏洞",
        "affected_below": "7.0.19",
        "fixed_version": "7.0.19",
        "backport_fixed": {},
        "default_patch_level": "L3",
        "cluster_patch_level": "L2",
        "os_families": ["kylin-server", "ubuntu", "centos", "windows"],
        "kev_exploited": True,
        "source": "PyTest-Plan2-0day",
        "match_mode": "version",
    })
    exp_vdb["sha256"] = compute_advisories_sha256(exp_vdb["advisories"])
    verify_and_merge_vulndb_package(exp_vdb, source_label="pytest_external_sync")

    # 3. External machine collides SBOM snapshot & builds all_in_one .zip
    col_resp = client.post("/api/workshop/collide-sbom", json={"sbom": sbom, "sync_public_first": False})
    assert col_resp.status_code == 200
    col = col_resp.json()["collision"]
    assert any(f["cve_id"] == "CVE-2026-88002" for f in col["open_findings"])
    assert col["summary"]["deduplicated_packages_count"] >= 5

    build_resp = client.post(
        "/api/workshop/build-allinone",
        json={
            "bundle_name": "PyTest_AllInOne_Bundle",
            "sbom": sbom,
            "sync_public_first": False,
            "verify_online": False,
            "deliver_to_offline_repo": False,
        },
    )
    assert build_resp.status_code == 200
    built = build_resp.json()
    assert built["bundle_type"] == "all_in_one"

    dl = client.get(built["download_url"])
    assert dl.status_code == 200
    with zipfile.ZipFile(io.BytesIO(dl.content), "r") as zf:
        names = zf.namelist()
        assert "manifest.json" in names
        assert "vuln_db/opsshield_vulndb.json" in names
        assert "collision_summary.json" in names
        assert "SHA256SUMS" in names
        mf = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert mf["bundle_type"] == "all_in_one"

    # 4. Simulate clean/old air-gapped intranet (delete runtime catalog -> back to seed, rescan)
    if runtime_catalog_path().exists():
        runtime_catalog_path().unlink()
    client.post("/api/scan", json={})
    before_findings = client.get("/api/findings?status=open").json()["findings"]
    assert not any(f["cve_id"] == "CVE-2026-88002" for f in before_findings)

    # 5. Single upload of all_in_one .zip completes 3 steps atomically!
    up = client.post(
        "/api/bundles/upload",
        files={"file": (built["filename"], dl.content, "application/zip")},
    )
    assert up.status_code == 200
    up_res = up.json()
    assert up_res["bundle_type"] == "all_in_one"
    ts3 = up_res["three_step_summary"]
    assert ts3["step1_catalog_version"] == "v2026.12.26-plan2-0day"
    assert ts3["step2_newly_discovered_count"] >= 1
    assert any(f["cve_id"] == "CVE-2026-88002" for f in ts3["step2_newly_discovered_findings"])
    assert ts3["step3_matched_findings_count"] >= 5

    # 6. Verify the newly discovered 0day finding can immediately run Dry-Run & Canary hot-patch!
    after_findings = client.get("/api/findings?status=open").json()["findings"]
    target_0day = [f for f in after_findings if f["cve_id"] == "CVE-2026-88002"]
    assert target_0day and target_0day[0]["is_newly_discovered"] is True

    dry = client.post(
        "/api/patch/plan",
        json={"finding_ids": [target_0day[0]["id"]], "mode": "dry_run", "bundle_id": up_res["id"]},
    )
    assert dry.status_code == 200
    assert dry.json()["status"] == "preview"

    canary = client.post(
        "/api/patch/plan",
        json={"finding_ids": [target_0day[0]["id"]], "mode": "canary", "bundle_id": up_res["id"]},
    )
    assert canary.status_code == 200
    assert canary.json()["status"] == "succeeded"
    assert len(canary.json()["snapshots"]) == 1


def test_allinone_import_nested_dir_and_vulndb_endpoint_compat(client: TestClient):
    """Regression test: nested-folder re-zipped all_in_one, Plan 1 endpoint accepting .zip, and manifest-less bundle rejection."""
    sbom = client.post("/api/sbom/export", json={}).json()
    built = client.post(
        "/api/workshop/build-allinone",
        json={
            "bundle_name": "PyTest_Nested_AllInOne",
            "sbom": sbom,
            "sync_public_first": False,
            "verify_online": False,
            "deliver_to_offline_repo": False,
        },
    ).json()
    raw_zip = client.get(built["download_url"]).content

    # 1. Re-pack zip inside a single top-level directory with Windows backslashes
    nested_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zin, zipfile.ZipFile(nested_buf, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            zout.writestr(f"repacked_bundle\\{info.filename}", zin.read(info.filename))
    nested_up = client.post(
        "/api/bundles/upload",
        files={"file": ("repacked_allinone.zip", nested_buf.getvalue(), "application/zip")},
    )
    assert nested_up.status_code == 200
    nested_res = nested_up.json()
    assert nested_res["bundle_type"] == "all_in_one"
    assert nested_res["three_step_summary"]["step3_verified_packages"] == built["total_items"]

    # 2. Uploading an all_in_one .zip to Plan 1 /api/intel/vulndb/import succeeds transparently
    vdb_up = client.post(
        "/api/intel/vulndb/import",
        files={"file": (built["filename"], raw_zip, "application/zip")},
    )
    assert vdb_up.status_code == 200
    vdb_res = vdb_up.json()
    assert vdb_res["ok"] is True
    assert vdb_res["bundle_type"] == "all_in_one"
    assert "three_step_summary" in vdb_res
    assert "reeval_report" in vdb_res

    # 3. Pure patch_only .zip uploaded to /api/intel/vulndb/import returns helpful 400
    std_built = client.post(
        "/api/workshop/build-bundle",
        json={"bundle_name": "PyTest_Std_PatchOnly", "verify_online": False, "deliver_to_offline_repo": True},
    ).json()
    std_raw = client.get(f"/api/bundles/{std_built['id']}/download").content
    std_to_vdb = client.post(
        "/api/intel/vulndb/import",
        files={"file": (std_built["filename"], std_raw, "application/zip")},
    )
    assert std_to_vdb.status_code == 400
    assert "纯补丁包" in std_to_vdb.json()["detail"]

    # 4. Incomplete opsshield_allinone_*.zip missing manifest.json is rejected with 400 (never silently wrapped)
    broken_buf = io.BytesIO()
    with zipfile.ZipFile(broken_buf, "w", zipfile.ZIP_DEFLATED) as zout:
        zout.writestr("vuln_db/opsshield_vulndb.json", b"{}")
    broken_up = client.post(
        "/api/bundles/upload",
        files={"file": ("opsshield_allinone_broken.zip", broken_buf.getvalue(), "application/zip")},
    )
    assert broken_up.status_code == 400
    assert "manifest.json" in broken_up.json()["detail"]


def test_per_item_manual_verification_and_l4_signoff(client: TestClient):
    """Per-item manual verification: verify-guide read-only lock, auto_probe before/after patch, L4 signoff promotion & report output."""
    findings = client.get("/api/findings?status=open").json()["findings"]
    l1_item = next(f for f in findings if f["patch_level"] == "L1" and f["finding_type"] == "vuln")
    l4_item = next(f for f in findings if f["patch_level"] == "L4")

    # 1. Verify guide returns read-only script passing hard lock & 4 checklist items
    guide_resp = client.get(f"/api/findings/{l1_item['id']}/verify-guide")
    assert guide_resp.status_code == 200
    guide = guide_resp.json()
    assert len(guide["checklist"]) == 4
    assert_no_forbidden_reboot(guide["verify_script"])

    # 2. Auto probe on unpatched open finding -> failed
    pre_verify = client.post(
        f"/api/findings/{l1_item['id']}/verify",
        json={"mode": "auto_probe"},
    )
    assert pre_verify.status_code == 200
    assert pre_verify.json()["verify_status"] == "failed"

    # 3. Canary patch L1 and L4 items
    patch_resp = client.post(
        "/api/patch/plan",
        json={"finding_ids": [l1_item["id"], l4_item["id"]], "mode": "canary"},
    )
    assert patch_resp.status_code == 200

    # 4. Auto probe after patching L1 -> passed & synced to snapshot
    post_l1 = client.post(
        f"/api/findings/{l1_item['id']}/verify",
        json={"mode": "auto_probe"},
    )
    assert post_l1.status_code == 200
    assert post_l1.json()["verify_status"] == "passed"
    snaps = client.get("/api/snapshots").json()["snapshots"]
    l1_snap = next(s for s in snaps if s["finding_id"] == l1_item["id"])
    assert l1_snap["verify_status"] == "passed"

    # 5. Auto probe on staged L4 -> pending_reboot
    post_l4_auto = client.post(
        f"/api/findings/{l4_item['id']}/verify",
        json={"mode": "auto_probe"},
    )
    assert post_l4_auto.status_code == 200
    assert post_l4_auto.json()["verify_status"] == "pending_reboot"

    # 6. Manual signoff on L4 confirming maintenance-window reboot -> promotes to patched & snapshot active
    l4_note = "维护窗已人工重启并通过业务验收"
    signoff = client.post(
        f"/api/findings/{l4_item['id']}/verify",
        json={
            "mode": "manual_signoff",
            "manual_status": "passed",
            "note": l4_note,
            "verified_by": "qa-ops",
            "mark_l4_rebooted": True,
        },
    )
    assert signoff.status_code == 200
    s_data = signoff.json()
    assert s_data["verify_status"] == "passed"
    assert s_data["finding_status"] == "patched"
    assert s_data["verify_note"] == l4_note

    snaps_after = client.get("/api/snapshots").json()["snapshots"]
    l4_snap = next(s for s in snaps_after if s["finding_id"] == l4_item["id"])
    assert l4_snap["status"] == "active"
    assert l4_snap["verify_status"] == "passed"

    # 7. Verify acceptance reports (json/md/html) include verification counts & note
    rep_json = client.get("/api/reports/export?fmt=json").json()
    assert rep_json["summary"]["verified_passed_count"] >= 2
    rep_md = client.get("/api/reports/export?fmt=md").text
    assert l4_note in rep_md and "手动验证" in rep_md
    rep_html = client.get("/api/reports/export?fmt=html").text
    assert l4_note in rep_html and "手动验证" in rep_html


def test_v2_intelligence_mission_waves_and_blast_radius(client: TestClient):
    # 1. Mission overview returns shield score, 3 smart waves, host health strip & offline copilot status
    res = client.get("/api/intelligence/mission")
    assert res.status_code == 200
    m = res.json()
    assert 0 <= m["shield_score"]["score"] <= 100
    assert m["shield_score"]["projected_after_wave1"] >= m["shield_score"]["score"]
    assert len(m["waves"]) == 3
    assert [w["id"] for w in m["waves"]] == ["wave_1", "wave_2", "wave_3"]
    assert m["waves"][0]["count"] >= 1
    assert len(m["host_health"]) >= 3
    assert m["copilot_status"]["engine_mode"] == "offline_graph"

    # 2. Blast-radius simulator builds 4-stage dependency chain & preserves L4 hard lock
    w1_fid = m["waves"][0]["finding_ids"][0]
    br1 = client.get(f"/api/intelligence/blast-radius/{w1_fid}")
    assert br1.status_code == 200
    d1 = br1.json()
    assert len(d1["chain"]) == 4
    assert [c["key"] for c in d1["chain"]] == ["package", "runtime", "exposure", "impact"]
    assert 1 <= d1["risk_score"] <= 100
    assert d1["reboot_policy"] == "none"

    if m["waves"][2]["finding_ids"]:
        w3_fid = m["waves"][2]["finding_ids"][0]
        br3 = client.get(f"/api/intelligence/blast-radius/{w3_fid}")
        assert br3.status_code == 200
        assert br3.json()["reboot_policy"] == "manual_window_only"

    # 3. Execute Wave 1 in dry_run mode — returns generated scripts without mutating findings
    ex = client.post("/api/intelligence/waves/wave_1/execute", json={"mode": "dry_run"})
    assert ex.status_code == 200
    ex_data = ex.json()
    assert ex_data["wave_id"] == "wave_1"
    assert len(ex_data["generated_scripts"]) >= 1

    # 4. Version bumped to 2.0.2
    health = client.get("/api/health").json()
    assert health["version"] == "2.0.2"


def test_v2_copilot_offline_queries_and_llm_config_redaction(client: TestClient):
    # 1. Natural language Kylin ARM64 query
    q1 = client.post(
        "/api/intelligence/copilot/query",
        json={"query": "哪些麒麟 ARM64 主机存在在野利用高危漏洞且可零中断修复？"},
    )
    assert q1.status_code == 200
    a1 = q1.json()
    assert a1["engine_mode"] == "offline_graph"
    assert a1["total_matches"] >= 1
    assert any(m["arch"] == "aarch64" for m in a1["matches"])
    assert len(a1["actions"]) >= 1

    # 2. Backport explanation query
    q2 = client.post("/api/intelligence/copilot/query", json={"query": "解释 Backport 安全免升"})
    assert q2.status_code == 200
    assert q2.json()["intent"] == "backport_explain"
    assert q2.json()["total_matches"] >= 1

    # 3. Executive Chinese summary report query
    q3 = client.post("/api/intelligence/copilot/query", json={"query": "生成面向管理层的本周零中断修复中文周报"})
    assert q3.status_code == 200
    assert q3.json()["intent"] == "executive_report"
    assert "安全指数" in q3.json()["markdown"]

    # 4. LLM config persistence & strict API key redaction + graceful fallback when unreachable
    put_res = client.put(
        "/api/intelligence/copilot/config",
        json={
            "enabled": True,
            "provider": "openai_compatible",
            "endpoint_url": "http://127.0.0.1:19999/v1/chat/completions",
            "model": "qwen2.5-7b-instruct",
            "api_key": "SUPER_SECRET_INTRANET_KEY_123",
            "timeout_sec": 2,
        },
    )
    assert put_res.status_code == 200
    cfg = put_res.json()
    assert cfg["enabled"] is True
    assert cfg["has_api_key"] is True
    assert cfg["api_key"] == "******"
    assert "SUPER_SECRET" not in json.dumps(cfg)

    # Calling Copilot with unreachable intranet LLM degrades cleanly to offline graph
    q_fb = client.post("/api/intelligence/copilot/query", json={"query": "推荐最先修复的漏洞", "use_llm": True})
    assert q_fb.status_code == 200
    assert q_fb.json()["engine_mode"] == "offline_graph"
    assert q_fb.json()["degraded_to_offline"] is True

    # Reset LLM config disabled
    client.put(
        "/api/intelligence/copilot/config",
        json={"enabled": False, "provider": "ollama", "endpoint_url": "http://127.0.0.1:11434/api/chat", "model": "qwen2.5:7b"},
    )


def test_ssh_banner_probe_diagnostics_and_host_auth_type(client: TestClient):
    import socket
    import threading
    from app.services.scanner import _probe_ssh_banner

    # 1. NAT internal 10.0.2.x timeout yields friendly Chinese guidance
    ok_nat, msg_nat, _ = _probe_ssh_banner("10.0.2.15", 22, timeout=0.25)
    assert ok_nat is False
    assert "10.0.2.x" in msg_nat and "NAT" in msg_nat

    # 2. Local TCP socket that accepts connection and sends zero bytes triggers firewall/no-banner hint
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def _hold():
        conn, _ = srv.accept()
        stop.wait(timeout=3.0)
        conn.close()
        srv.close()

    t = threading.Thread(target=_hold, daemon=True)
    t.start()
    try:
        ok_b, msg_b, _ = _probe_ssh_banner("127.0.0.1", port, timeout=0.4)
        assert ok_b is False
        assert "未收到 SSH 握手" in msg_b and "防火墙" in msg_b
    finally:
        stop.set()
        t.join(timeout=1.5)

    # 3. Host create/update preserves auth_type and strips whitespace on ip & username
    created = client.post(
        "/api/hosts",
        json={
            "name": "SSH测试节点",
            "ip": " 127.0.0.1 ",
            "port": 22223,
            "protocol": "ssh",
            "username": " kylin ",
            "auth_type": "key",
            "credential_secret": "DUMMY_KEY_PATH",
        },
    )
    assert created.status_code == 201
    ch = created.json()
    assert ch["ip"] == "127.0.0.1"
    assert ch["username"] == "kylin"
    assert ch["auth_type"] == "key"

    updated = client.put(
        f"/api/hosts/{ch['id']}",
        json={"username": " root ", "auth_type": "password"},
    )
    assert updated.status_code == 200
    assert updated.json()["username"] == "root"
    assert updated.json()["auth_type"] == "password"


def test_public_cve_catalog_listing_and_filters(client: TestClient):
    """GET /api/intel/cves returns catalog rules with accurate facet counts and filter support."""
    resp = client.get("/api/intel/cves")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] >= 1
    assert data["filtered_count"] == len(data["items"]) == data["total"]
    assert "facets" in data and isinstance(data["facets"]["components"], list)
    first = data["items"][0]
    for field in ("cve_id", "component", "cvss", "severity", "source", "references", "backport_fixed"):
        assert field in first

    # Filter by component
    comp = first["component"]
    c_resp = client.get(f"/api/intel/cves?component={comp}")
    assert c_resp.status_code == 200
    c_data = c_resp.json()
    assert c_data["filtered_count"] >= 1
    assert all(it["component"] == comp for it in c_data["items"])

    # Filter by exact CVE ID search
    cid = first["cve_id"]
    q_resp = client.get(f"/api/intel/cves?q={cid.lower()}")
    assert q_resp.status_code == 200
    q_data = q_resp.json()
    assert q_data["filtered_count"] >= 1
    assert any(it["cve_id"] == cid for it in q_data["items"])

    # Filter by kev_only & source
    kev_resp = client.get("/api/intel/cves?kev_only=true")
    assert kev_resp.status_code == 200
    kev_data = kev_resp.json()
    assert all(it["kev_exploited"] is True for it in kev_data["items"])
    assert kev_data["filtered_count"] == data["facets"]["kev_count"]

    src_resp = client.get("/api/intel/cves?source=OpsShield-Seed")
    assert src_resp.status_code == 200
    src_data = src_resp.json()
    assert all(it["source"] == "OpsShield-Seed" for it in src_data["items"])
    assert src_data["filtered_count"] == data["facets"]["seed_count"]


def test_windows_tray_lifecycle():
    """Native Win32 system tray icon starts cleanly, registers icon, and exits cleanly on stop()."""
    import sys
    from pathlib import Path
    import pytest

    if sys.platform != "win32":
        pytest.skip("Windows-only tray icon test")

    from app.win_tray import WinTrayIcon

    ico = Path(__file__).resolve().parent.parent / "packaging" / "assets" / "opsshield.ico"
    tray = WinTrayIcon(
        url="http://127.0.0.1:8090",
        version="2.0.2",
        on_open=lambda: None,
        on_exit=lambda: None,
        ico_path=ico if ico.is_file() else None,
        show_balloon=False,
    )
    ok = tray.start(timeout=3.0)
    try:
        assert ok is True
        assert tray.hwnd != 0
        assert tray.icon_added is True
    finally:
        tray.stop(timeout=2.0)
    assert tray.icon_added is False
