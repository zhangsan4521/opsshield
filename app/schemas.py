"""Pydantic models for OpsShield API requests and responses."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class HostCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    ip: str = Field(..., min_length=1, max_length=100)
    port: int = Field(default=22, ge=1, le=65535)
    protocol: str = Field(default="ssh", pattern="^(ssh|winrm|local|mock)$")
    os_family: str = Field(default="kylin-server")
    os_name: str = Field(default="银河麒麟高级服务器操作系统 V10 SP3")
    os_version: str = Field(default="V10 SP3")
    arch: str = Field(default="aarch64")
    pkg_manager: str = Field(default="rpm")
    topology: str = Field(default="standalone", pattern="^(standalone|cluster_node|lb_node)$")
    health_probe_url: str = Field(default="")
    health_probe_port: int = Field(default=80, ge=0, le=65535)
    username: str = Field(default="opsadmin")
    auth_type: str = Field(default="password", pattern="^(password|key|none)$")
    credential_secret: str = Field(default="")
    kysec_mode: str = Field(default="n/a")
    glibc_version: str = Field(default="")
    kernel_version: str = Field(default="")
    notes: str = Field(default="")
    installed_components: Optional[List[Dict[str, Any]]] = None
    runtime_maps: Optional[List[Dict[str, Any]]] = None


class HostUpdate(BaseModel):
    name: Optional[str] = None
    ip: Optional[str] = None
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    protocol: Optional[str] = Field(default=None, pattern="^(ssh|winrm|local|mock)$")
    os_family: Optional[str] = None
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    arch: Optional[str] = None
    pkg_manager: Optional[str] = None
    topology: Optional[str] = Field(default=None, pattern="^(standalone|cluster_node|lb_node)$")
    health_probe_url: Optional[str] = None
    health_probe_port: Optional[int] = Field(default=None, ge=0, le=65535)
    username: Optional[str] = None
    auth_type: Optional[str] = Field(default=None, pattern="^(password|key|none)$")
    credential_secret: Optional[str] = None
    kysec_mode: Optional[str] = None
    notes: Optional[str] = None


class ScanRequest(BaseModel):
    host_ids: Optional[List[int]] = None


class ManifestExportRequest(BaseModel):
    host_ids: Optional[List[int]] = None
    include_safe_backport: bool = False


class ResolvePackageItem(BaseModel):
    os_family: str
    os_version: str = ""
    arch: str = "x86_64"
    pkg_manager: str = "rpm"
    component: str
    current_version: str = ""
    cve_ids: List[str] = Field(default_factory=list)


class BuildBundleRequest(BaseModel):
    bundle_name: str = Field(default="")
    manifest: Optional[Dict[str, Any]] = None
    items: Optional[List[ResolvePackageItem]] = None
    verify_online: bool = True
    deliver_to_offline_repo: bool = True


class PatchPlanRequest(BaseModel):
    bundle_id: Optional[int] = None
    finding_ids: List[int] = Field(..., min_length=1)
    mode: str = Field(default="dry_run", pattern="^(dry_run|canary|batch)$")
    job_name: str = Field(default="")
    simulate_probe_failure: bool = False


class RollbackRequest(BaseModel):
    reason: str = Field(default="运维人工触发一键回滚")


class ManualVerifyRequest(BaseModel):
    mode: str = Field(default="auto_probe", pattern="^(auto_probe|manual_signoff)$")
    manual_status: str = Field(default="", pattern="^(|passed|failed|pending_reboot)$")
    note: str = Field(default="", max_length=500)
    verified_by: str = Field(default="opsadmin", max_length=80)
    mark_l4_rebooted: bool = False


class IntelSyncRequest(BaseModel):
    max_per_component: int = Field(default=4, ge=1, le=15)


class ReevaluateRequest(BaseModel):
    host_ids: Optional[List[int]] = None


class SbomExportRequest(BaseModel):
    host_ids: Optional[List[int]] = None


class SbomCollideRequest(BaseModel):
    sbom: Optional[Dict[str, Any]] = None
    use_current_hosts: bool = False
    sync_public_first: bool = False
    max_per_component: int = Field(default=4, ge=1, le=15)


class BuildAllInOneRequest(BaseModel):
    bundle_name: str = Field(default="")
    sbom: Optional[Dict[str, Any]] = None
    use_current_hosts: bool = False
    sync_public_first: bool = False
    verify_online: bool = True
    deliver_to_offline_repo: bool = True


class CopilotQueryRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=600)
    use_llm: bool = True
    host_id: Optional[int] = None


class LlmConfigUpdate(BaseModel):
    enabled: bool = False
    provider: str = Field(default="ollama", pattern="^(ollama|openai_compatible)$")
    endpoint_url: str = Field(default="http://127.0.0.1:11434/api/chat", max_length=300)
    model: str = Field(default="qwen2.5:7b", max_length=120)
    api_key: Optional[str] = None
    timeout_sec: int = Field(default=6, ge=2, le=30)


class WaveExecuteRequest(BaseModel):
    mode: str = Field(default="dry_run", pattern="^(dry_run|canary|batch)$")
    bundle_id: Optional[int] = None
    simulate_probe_failure: bool = False

