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
