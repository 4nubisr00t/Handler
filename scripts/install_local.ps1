param(
    [switch]$SkipShortcuts,
    [switch]$ResetConfig
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$InstallDir = Join-Path $env:LOCALAPPDATA "Handler"
$DesktopDir = Join-Path $RepoRoot "apps\handler-desktop"
$TauriDir = Join-Path $DesktopDir "src-tauri"

Write-Host "[1/5] Building headless handler-cli (release)..."
Push-Location $RepoRoot
try {
    cargo build --release -p handler-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build --release -p handler-cli failed" }
} finally {
    Pop-Location
}

Write-Host "[2/5] Building frontend dist bundle..."
Push-Location $DesktopDir
try {
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "npm run build failed" }
} finally {
    Pop-Location
}

Write-Host "[3/5] Building Tauri v2 desktop executable (release + custom-protocol)..."
Push-Location $TauriDir
try {
    cargo build --release --features custom-protocol
    if ($LASTEXITCODE -ne 0) { throw "Tauri release build failed" }
} finally {
    Pop-Location
}

Write-Host "[4/5] Deploying standalone Handler to $InstallDir ..."
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "logs") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "icons") | Out-Null

$CliExe = Join-Path $RepoRoot "target\release\handler.exe"
$DesktopExe = Join-Path $TauriDir "target\release\handler-desktop.exe"
if (-not (Test-Path $CliExe)) { throw "Missing CLI binary: $CliExe" }
if (-not (Test-Path $DesktopExe)) { throw "Missing Desktop binary: $DesktopExe" }

$LegacyLower = Join-Path $InstallDir "handler.exe"
$legacyEntry = Get-ChildItem -LiteralPath $InstallDir -Filter "handler.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($legacyEntry -and $legacyEntry.Name -ceq "handler.exe") {
    Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path -like "$InstallDir\*" } | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
    Remove-Item -Force $LegacyLower
} else {
    Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path -eq (Join-Path $InstallDir "Handler.exe") } | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
}

$InstalledCli = Join-Path $InstallDir "handler-cli.exe"
$InstalledDesktop = Join-Path $InstallDir "Handler.exe"
Copy-Item -Force $CliExe $InstalledCli
Copy-Item -Force $DesktopExe $InstalledDesktop
if (-not (Test-Path $InstalledCli)) { throw "Failed to deploy $InstalledCli" }
if (-not (Test-Path $InstalledDesktop)) { throw "Failed to deploy $InstalledDesktop" }

$TargetCfg = Join-Path $InstallDir "handler.toml"
if ($ResetConfig -or -not (Test-Path $TargetCfg)) {
    Copy-Item -Force (Join-Path $RepoRoot "handler.toml") $TargetCfg
}

foreach ($sub in @("prompts", "weapons")) {
    $src = Join-Path $RepoRoot $sub
    $dst = Join-Path $InstallDir $sub
    if (Test-Path $dst) { Remove-Item -Recurse -Force $dst }
    if (Test-Path $src) { Copy-Item -Recurse $src $dst }
}

$KbSrc = Join-Path $RepoRoot "kb"
$KbSeedDst = Join-Path $InstallDir "kb_seed"
if (Test-Path $KbSeedDst) { Remove-Item -Recurse -Force $KbSeedDst }
if (Test-Path $KbSrc) { Copy-Item -Recurse $KbSrc $KbSeedDst }

# Copy Apache-2.0 built-in skills cleanly without AGPL external packs
$SkillsDst = Join-Path $InstallDir "skills"
if (Test-Path $SkillsDst) { Remove-Item -Recurse -Force $SkillsDst }
New-Item -ItemType Directory -Force -Path $SkillsDst | Out-Null
Get-ChildItem (Join-Path $RepoRoot "skills") | Where-Object { $_.Name -ne "cyberstrike" } | ForEach-Object {
    Copy-Item -Recurse $_.FullName (Join-Path $SkillsDst $_.Name)
}

$IcoSrc = Join-Path $TauriDir "icons\icon.ico"
$IcoDst = Join-Path $InstallDir "icons\icon.ico"
if (Test-Path $IcoSrc) {
    Copy-Item -Force $IcoSrc $IcoDst
}

if (-not $SkipShortcuts) {
    Write-Host "[5/5] Creating Windows Desktop & Start Menu shortcuts (Handler.lnk)..."
    $WshShell = New-Object -ComObject WScript.Shell
    $ExeTarget = Join-Path $InstallDir "Handler.exe"
    $ShortcutLocations = @(
        (Join-Path ([Environment]::GetFolderPath("Desktop")) "Handler.lnk"),
        (Join-Path ([Environment]::GetFolderPath("Programs")) "Handler.lnk")
    )
    foreach ($lnkPath in $ShortcutLocations) {
        if (Test-Path -LiteralPath $lnkPath) {
            Remove-Item -LiteralPath $lnkPath -Force
        }
        $sc = $WshShell.CreateShortcut($lnkPath)
        $sc.TargetPath = $ExeTarget
        $sc.WorkingDirectory = $InstallDir
        $sc.Description = "Handler — Autonomous Offensive Security Orchestration Engine"
        if (Test-Path $IcoDst) {
            $sc.IconLocation = "$IcoDst,0"
        }
        $sc.Save()
    }
} else {
    Write-Host "[5/5] Skipping shortcut creation (-SkipShortcuts set)."
}

Write-Host "Standalone Handler v0.6.5 installed cleanly at: $InstallDir"
