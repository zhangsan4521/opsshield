# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for OpsShield (Windows x64 desktop onedir bundle)."""

from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent
ICON_PATH = ROOT / "packaging" / "assets" / "opsshield.ico"

datas = [
    (str(ROOT / "app" / "static"), "app/static"),
    (str(ROOT / "app" / "data" / "vuln_catalog.json"), "app/data"),
    (str(ICON_PATH), "app/static"),
]

hiddenimports = [
    "uvicorn",
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.loops.auto",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.http.h11_impl",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",
    "uvicorn.lifespan.off",
    "fastapi",
    "starlette",
    "starlette.staticfiles",
    "starlette.responses",
    "pydantic",
    "pydantic_core",
    "app",
    "app.main",
    "app.paths",
    "app.win_tray",
    "app.database",
    "app.schemas",
    "app.services",
    "app.services.scanner",
    "app.services.manifest",
    "app.services.downloader",
    "app.services.patcher",
    "app.services.intel_sync",
    "app.services.intelligence",
    "paramiko",
    "cryptography",
    "bcrypt",
    "nacl",
    "multipart",
    "python_multipart",
    "httpx",
    "httpcore",
    "anyio",
    "anyio._backends",
    "anyio._backends._asyncio",
]

a = Analysis(
    [str(ROOT / "run_server.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "_pytest", "tkinter", "unittest", "test"],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="OpsShield",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ICON_PATH) if ICON_PATH.exists() else None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="OpsShield",
)
