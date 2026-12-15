param(
    [switch]$SkipDesktop
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$BundleRoot = Join-Path $RepoRoot "dist-bundle"
$StageDir = Join-Path $BundleRoot "handler-v0.5-windows"
$ZipPath = Join-Path $BundleRoot "handler-v0.5-windows.zip"

Write-Host "[1/5] Cleaning staging directory: $StageDir"
if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

Write-Host "[2/5] Building headless handler-cli (release)..."
Push-Location $RepoRoot
try {
    cargo build --release -p handler-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build --release -p handler-cli failed" }
} finally {
    Pop-Location
}

$HandlerExe = Join-Path $RepoRoot "target\release\handler.exe"
if (-not (Test-Path $HandlerExe)) {
    throw "Expected release binary not found at $HandlerExe"
}
Copy-Item $HandlerExe (Join-Path $StageDir "handler.exe")

Write-Host "[3/5] Building frontend dist bundle (apps/handler-desktop)..."
$DesktopDir = Join-Path $RepoRoot "apps\handler-desktop"
Push-Location $DesktopDir
try {
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "npm run build failed in $DesktopDir" }
} finally {
    Pop-Location
}

if (-not $SkipDesktop) {
    Write-Host "[4/5] Building Tauri v2 desktop binary (release)..."
    $TauriDir = Join-Path $DesktopDir "src-tauri"
    Push-Location $TauriDir
    try {
        cargo build --release
        if ($LASTEXITCODE -ne 0) { throw "Tauri release build failed" }
    } finally {
        Pop-Location
    }
    $DesktopExe = Join-Path $TauriDir "target\release\handler-desktop.exe"
    if (Test-Path $DesktopExe) {
        Copy-Item $DesktopExe (Join-Path $StageDir "handler-desktop.exe")
    }
} else {
    Write-Host "[4/5] Skipping Tauri desktop binary (-SkipDesktop set)."
}

Write-Host "[5/5] Staging handler.toml, prompts/, skills/, weapons/ and creating archive..."
Copy-Item (Join-Path $RepoRoot "handler.toml") (Join-Path $StageDir "handler.toml")
Copy-Item -Recurse (Join-Path $RepoRoot "prompts") (Join-Path $StageDir "prompts")
$SkillsDst = Join-Path $StageDir "skills"
New-Item -ItemType Directory -Force -Path $SkillsDst | Out-Null
Get-ChildItem (Join-Path $RepoRoot "skills") | Where-Object { $_.Name -ne "cyberstrike" } | ForEach-Object {
    Copy-Item -Recurse $_.FullName (Join-Path $SkillsDst $_.Name)
}
if (Test-Path (Join-Path $RepoRoot "weapons")) {
    Copy-Item -Recurse (Join-Path $RepoRoot "weapons") (Join-Path $StageDir "weapons")
}
if (Test-Path (Join-Path $RepoRoot "kb")) {
    Copy-Item -Recurse (Join-Path $RepoRoot "kb") (Join-Path $StageDir "kb_seed")
}

@"
Handler v0.5 Standalone Bundle (Windows)
========================================
1. Headless CLI:   .\handler.exe --help
2. Local Gateway:  .\handler.exe serve --config .\handler.toml (default 127.0.0.1:6520)
3. Second Brain:   .\handler.exe brain list --config .\handler.toml
4. LAN Team Room:  .\handler.exe team host --workspace <WS> --listen 0.0.0.0:6520
5. Desktop UI:     .\handler-desktop.exe (if bundled without -SkipDesktop)
"@ | Set-Content -Encoding UTF8 (Join-Path $StageDir "README.txt")

if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
Compress-Archive -Path "$StageDir\*" -DestinationPath $ZipPath
Write-Host "Bundle ready: $ZipPath"
