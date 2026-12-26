"""Unified path resolution for source, PyInstaller frozen, and read-only /opt install modes."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller frozen executable."""
    return bool(getattr(sys, "frozen", False))


def get_resource_root() -> Path:
    """Return the root directory containing read-only bundled app resources (static, vuln_catalog.json)."""
    if is_frozen():
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            return Path(meipass).resolve()
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_app_root() -> Path:
    """Return the application directory (directory of executable when frozen, repo root in source mode)."""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def _is_dir_writable(target: Path) -> bool:
    """Safely check whether target directory (or its closest existing parent) can be written to."""
    try:
        if target.exists():
            if not target.is_dir():
                return False
            with tempfile.NamedTemporaryFile(dir=str(target), prefix=".opsshield_wtest_", delete=True):
                return True
        parent = target.parent
        while not parent.exists() and parent != parent.parent:
            parent = parent.parent
        if not parent.exists():
            return False
        with tempfile.NamedTemporaryFile(dir=str(parent), prefix=".opsshield_wtest_", delete=True):
            return True
    except OSError:
        return False


def get_default_data_dir() -> Path:
    """Resolve the default writable data directory.

    Priority:
    1. Explicit OPSSHIELD_DATA_DIR environment variable.
    2. Portable <app_root>/data if writable (Windows green folder / Linux tarball / dev repo).
    3. Per-user writable directory when installed under read-only location (/opt/opsshield or Program Files).
    """
    env_dir = os.environ.get("OPSSHIELD_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir)

    portable_dir = get_app_root() / "data"
    if _is_dir_writable(portable_dir):
        return portable_dir

    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        base = Path(local_app) if local_app else Path.home()
        return base / "OpsShield" / "data"

    xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg_data) if xdg_data else (Path.home() / ".local" / "share")
    return base / "opsshield" / "data"
