# Build OpsShield Windows x64 portable desktop bundle (onedir + zip)
param(
    [string]$Version = "1.0.0"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$Py = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $Py)) {
    throw "Python venv not found: $Py"
}

Write-Host "[1/5] Generating desktop icons..." -ForegroundColor Cyan
& $Py (Join-Path $Root "packaging\generate_icons.py")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[2/5] Running PyInstaller (onedir)..." -ForegroundColor Cyan
$BuildWork = Join-Path $Root "build\pyinstaller_win"
$DistRaw = Join-Path $Root "build\pyinstaller_dist"
if (Test-Path $BuildWork) { Remove-Item -Recurse -Force $BuildWork }
if (Test-Path $DistRaw) { Remove-Item -Recurse -Force $DistRaw }

& $Py -m PyInstaller --noconfirm --clean --workpath $BuildWork --distpath $DistRaw (Join-Path $Root "packaging\opsshield.spec")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[3/5] Assembling release directory..." -ForegroundColor Cyan
$BundleName = "OpsShield-v$Version-win-x64"
$DistDir = Join-Path $Root "dist"
$OutDir = Join-Path $DistDir $BundleName
if (-not (Test-Path $DistDir)) { New-Item -ItemType Directory -Path $DistDir | Out-Null }
if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }

Copy-Item -Recurse -Force (Join-Path $DistRaw "OpsShield") $OutDir

# Desktop launcher BAT (ASCII safe; `start ""` exits cmd immediately so no black window stays open)
$LaunchBat = @'
@echo off
cd /d "%~dp0"
start "" "%~dp0OpsShield.exe" --desktop
'@
[System.IO.File]::WriteAllText((Join-Path $OutDir "启动御盾桌面版.bat"), $LaunchBat.Replace("`r`n", "`n").Replace("`n", "`r`n"), [System.Text.Encoding]::ASCII)

# Stop background service BAT (since there is no console window to close)
$StopBat = @'
@echo off
chcp 65001 >nul
taskkill /F /IM OpsShield.exe >nul 2>&1
if %errorlevel%==0 (
  echo OpsShield background service stopped.
) else (
  echo OpsShield is not running.
)
timeout /t 2 >nul
'@
[System.IO.File]::WriteAllText((Join-Path $OutDir "停止御盾桌面版.bat"), $StopBat.Replace("`r`n", "`n").Replace("`n", "`r`n"), [System.Text.Encoding]::ASCII)

# Create desktop shortcut BAT (single-quoted here-string prevents PowerShell expanding $ws/$desk/$lnk)
$ShortcutBat = @'
@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "APPDIR=%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$dir = $env:APPDIR.TrimEnd('\'); $ws = New-Object -ComObject WScript.Shell; $desk = [Environment]::GetFolderPath('Desktop'); $lnk = $ws.CreateShortcut((Join-Path $desk 'OpsShield.lnk')); $lnk.TargetPath = (Join-Path $dir 'OpsShield.exe'); $lnk.Arguments = '--desktop'; $lnk.WorkingDirectory = $dir; $lnk.IconLocation = (Join-Path $dir 'OpsShield.exe') + ',0'; $lnk.Description = 'OpsShield Desktop Console'; $lnk.Save()"
echo Desktop shortcut created: OpsShield.lnk
pause
'@
[System.IO.File]::WriteAllText((Join-Path $OutDir "创建桌面快捷方式.bat"), $ShortcutBat.Replace("`r`n", "`n").Replace("`n", "`r`n"), [System.Text.Encoding]::ASCII)

# Readme (UTF-8)
$Readme = @"
OpsShield · 御盾 — Windows x64 桌面便携版 (v$Version)
====================================================

一、快速启动（无黑框 + 右下角托盘守护）
1. 直接双击「OpsShield.exe」或「启动御盾桌面版.bat」。
   - 无黑色控制台窗口，后台自动启动本地服务并在任务栏右下角显示御盾托盘图标。
   - 自动检测单实例：若已在运行，重复双击不会重复启动，而是直接打开窗口。
   - 自动优先调用 Microsoft Edge / Google Chrome 以无地址栏独立 App 桌面窗口打开（若均未安装则打开默认浏览器）。
2. 关闭窗口后，程序继续在任务栏右下角托盘图标中运行：
   - 左键或双击右下角御盾图标：随时重新打开控制台窗口。
   - 右键右下角御盾图标 →「彻底退出 OpsShield」：彻底结束后台进程并移除图标。
   - 也可随时双击「停止御盾桌面版.bat」一键停止后台进程。
3. 运行日志默认写入 `data\opsshield.log`（只读目录时为 `%LOCALAPPDATA%\OpsShield\data\opsshield.log`）。

二、创建桌面快捷方式
双击运行「创建桌面快捷方式.bat」，即可在桌面生成带御盾图标的「OpsShield.lnk」。

三、常用命令行参数
- 局域网共享访问（需自行放行防火墙端口）：
  OpsShield.exe --host 0.0.0.0 --port 8090
- 仅启动服务不自动弹窗口：
  OpsShield.exe --host 127.0.0.1 --port 8090 --no-browser
- 执行 9 项全链路离线自检（不污染生产库）：
  OpsShield.exe --self-test
- 指定自定义数据目录：
  OpsShield.exe --data-dir D:\OpsShieldData

四、数据与配置目录
- 默认随绿色便携目录保存在同级 `data\` 子目录（包含 `opsshield.db`、离线包与备份）。
- 若解压到只读目录（如 `C:\Program Files\`），自动回退至 `%LOCALAPPDATA%\OpsShield\data`。

五、安全说明
- 本程序完全离线可运行，不包含任何明文密码或私钥；扫描阶段 100% 只读。
- L4 补丁脚本已启用代码级零自动重启硬锁。
"@
[System.IO.File]::WriteAllText((Join-Path $OutDir "使用说明.txt"), $Readme.Replace("`r`n", "`n").Replace("`n", "`r`n"), (New-Object System.Text.UTF8Encoding($true)))

Write-Host "[4/5] Running self-test on packaged OpsShield.exe..." -ForegroundColor Cyan
$ExePath = Join-Path $OutDir "OpsShield.exe"
$StOut = Join-Path $DistDir "_selftest_stdout.log"
$StErr = Join-Path $DistDir "_selftest_stderr.log"
if (Test-Path $StOut) { Remove-Item -Force $StOut }
if (Test-Path $StErr) { Remove-Item -Force $StErr }
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"
$StProc = Start-Process -FilePath $ExePath -ArgumentList "--self-test" -Wait -PassThru -RedirectStandardOutput $StOut -RedirectStandardError $StErr
if (Test-Path $StOut) { Get-Content -Encoding UTF8 $StOut }
if (Test-Path $StErr) {
    $errText = Get-Content -Raw -Encoding UTF8 $StErr
    if ($errText) { Write-Host $errText -ForegroundColor Yellow }
}
$StExit = $StProc.ExitCode
Remove-Item -Force -ErrorAction SilentlyContinue $StOut, $StErr
if ($StExit -ne 0) {
    throw "Packaged OpsShield.exe --self-test failed with code $StExit"
}

# Remove any data directory created during self-test so zip stays completely clean
$DataTmp = Join-Path $OutDir "data"
if (Test-Path $DataTmp) { Remove-Item -Recurse -Force $DataTmp }

Write-Host "[5/5] Smoke-testing HTTP endpoints and creating zip archive..." -ForegroundColor Cyan
$TestPort = 18091
$Proc = Start-Process -FilePath $ExePath -ArgumentList "--host", "127.0.0.1", "--port", "$TestPort", "--no-browser" -PassThru -WindowStyle Hidden
try {
    $Ready = $false
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 300
        try {
            $h = Invoke-RestMethod -Uri "http://127.0.0.1:$TestPort/api/health" -TimeoutSec 2
            if ($h.service -eq "OpsShield") { $Ready = $true; break }
        } catch {}
    }
    if (-not $Ready) { throw "OpsShield.exe failed to become healthy on port $TestPort" }

    $rIndex = Invoke-WebRequest -Uri "http://127.0.0.1:$TestPort/" -UseBasicParsing -TimeoutSec 5
    $rArch  = Invoke-WebRequest -Uri "http://127.0.0.1:$TestPort/static/architecture.html" -UseBasicParsing -TimeoutSec 5
    $rDash  = Invoke-RestMethod -Uri "http://127.0.0.1:$TestPort/api/dashboard" -TimeoutSec 5
    Write-Host "  [OK] GET /api/health -> OpsShield v$($h.version)" -ForegroundColor Green
    Write-Host "  [OK] GET / -> HTTP $($rIndex.StatusCode) ($($rIndex.RawContentLength) bytes)" -ForegroundColor Green
    Write-Host "  [OK] GET /static/architecture.html -> HTTP $($rArch.StatusCode) ($($rArch.RawContentLength) bytes)" -ForegroundColor Green
    Write-Host "  [OK] GET /api/dashboard -> hosts=$($rDash.kpis.total_hosts), open_vulns=$($rDash.kpis.open_vulns)" -ForegroundColor Green
}
finally {
    if ($Proc -and -not $Proc.HasExited) {
        Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 400
    }
}

# Remove test data directory generated by smoke test before zipping
if (Test-Path $DataTmp) { Remove-Item -Recurse -Force $DataTmp }

$ZipPath = Join-Path $DistDir "$BundleName.zip"
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
Compress-Archive -Path $OutDir -DestinationPath $ZipPath -CompressionLevel Optimal
Write-Host "SUCCESS: Built $ZipPath ($([Math]::Round((Get-Item $ZipPath).Length / 1MB, 2)) MB)" -ForegroundColor Green
