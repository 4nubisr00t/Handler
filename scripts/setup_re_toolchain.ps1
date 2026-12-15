param(
    [string]$Proxy = "",
    [switch]$CheckOnly,
    [switch]$SkipMcp,
    [switch]$SkipWsl,
    [string]$WslDistro = "kali-linux"
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$env:PATH = "$env:USERPROFILE\.local\bin;$env:USERPROFILE\.cargo\bin;$env:PATH"

if (-not [string]::IsNullOrWhiteSpace($Proxy)) {
    $env:HTTP_PROXY = $Proxy
    $env:HTTPS_PROXY = $Proxy
    Write-Host "[Handler-RE] Using proxy: $Proxy"
}

function Test-PyModule([string]$Mod) {
    $null = & python -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('$Mod') else 1)" 2>$null
    return ($LASTEXITCODE -eq 0)
}

function Find-LocalTool([string[]]$Candidates) {
    foreach ($c in $Candidates) {
        $cmd = Get-Command $c -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
        if (Test-Path -LiteralPath $c) { return $c }
    }
    return $null
}

Write-Host "=== [1/3] Windows Python RE Libraries ==="
$PyPkgs = @(
    @{ Pip = "z3-solver"; Mod = "z3" },
    @{ Pip = "unicorn"; Mod = "unicorn" },
    @{ Pip = "capstone"; Mod = "capstone" },
    @{ Pip = "pefile"; Mod = "pefile" },
    @{ Pip = "pycryptodome"; Mod = "Crypto" },
    @{ Pip = "lief"; Mod = "lief" },
    @{ Pip = "frida-tools"; Mod = "frida" }
)

if (Get-Command python -ErrorAction SilentlyContinue) {
    $MissingPip = @()
    foreach ($entry in $PyPkgs) {
        if (Test-PyModule $entry.Mod) {
            Write-Host "  [OK]   py:$($entry.Pip)"
        } else {
            Write-Host "  [MISS] py:$($entry.Pip)"
            $MissingPip += $entry.Pip
        }
    }
    if (-not $CheckOnly -and $MissingPip.Count -gt 0) {
        Write-Host "[Handler-RE] Installing missing Windows Python packages: $($MissingPip -join ', ')"
        & python -m pip install @MissingPip
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Some Windows Python packages failed to install."
        }
    }
} else {
    Write-Warning "Windows 'python' not found in PATH."
}

if (-not $SkipMcp) {
    Write-Host "`n=== [2/3] Windows RE MCPs & Local Binaries ==="
    $idaMcp = Find-LocalTool @("ida-pro-mcp", "$env:USERPROFILE\.local\bin\ida-pro-mcp.exe")
    if ($idaMcp) {
        Write-Host "  [OK]   ida-pro-mcp -> $idaMcp"
    } elseif (-not $CheckOnly -and (Get-Command uv -ErrorAction SilentlyContinue)) {
        Write-Host "  [INST] Installing ida-pro-mcp (pinned mcp<2)..."
        & uv tool install --force --with "mcp<2" ida-pro-mcp
    } else {
        Write-Host "  [MISS] ida-pro-mcp (install via: uv tool install --with `"mcp<2`" ida-pro-mcp)"
    }

    $reva = Find-LocalTool @("mcp-reva", "$env:USERPROFILE\.local\bin\mcp-reva.exe")
    if ($reva) {
        Write-Host "  [OK]   mcp-reva -> $reva"
    } else {
        Write-Host "  [MISS] mcp-reva (Ghidra ReVa MCP)"
    }
    if ($env:GHIDRA_INSTALL_DIR -and (Test-Path -LiteralPath $env:GHIDRA_INSTALL_DIR)) {
        Write-Host "  [OK]   GHIDRA_INSTALL_DIR -> $($env:GHIDRA_INSTALL_DIR)"
    } else {
        $ghidraGuess = Find-LocalTool @("F:\ctf_tools\reversing\ghidra_12.2_DEV", "C:\Tools\ghidra")
        if ($ghidraGuess) {
            Write-Host "  [OK]   Ghidra found -> $ghidraGuess (set GHIDRA_INSTALL_DIR if needed)"
        } else {
            Write-Host "  [MISS] GHIDRA_INSTALL_DIR not set"
        }
    }

    $x64Mcp = Find-LocalTool @(
        "F:\ctf_tools\reversing\x64dbg\release\x64\plugins\x64dbg-MCP-Server.dp64",
        "C:\Tools\x64dbg\release\x64\plugins\x64dbg-MCP-Server.dp64"
    )
    if ($x64Mcp) {
        Write-Host "  [OK]   x64dbg-MCP-Server.dp64 -> $x64Mcp"
    } else {
        Write-Host "  [MISS] x64dbg-MCP-Server.dp64"
    }

    $checks = @(
        @{ Name = "upx"; Cands = @("upx") },
        @{ Name = "wasm2wat"; Cands = @("wasm2wat") },
        @{ Name = "frida"; Cands = @("frida") },
        @{ Name = "jadx"; Cands = @("jadx", "D:\Workspace\ctf\apk\jadx\bin\jadx.bat", "G:\apk-reverse\tools\jadx\bin\jadx.bat") },
        @{ Name = "Il2CppDumper"; Cands = @("Il2CppDumper", "F:\ctf_tools\reversing\Il2CppDumper\Il2CppDumper.exe") }
    )
    foreach ($chk in $checks) {
        $found = Find-LocalTool $chk.Cands
        if ($found) {
            Write-Host "  [OK]   $($chk.Name) -> $found"
        } else {
            Write-Host "  [MISS] $($chk.Name)"
        }
    }
}

if (-not $SkipWsl) {
    Write-Host "`n=== [3/3] WSL ($WslDistro) RE Toolchain ==="
    if (Get-Command wsl.exe -ErrorAction SilentlyContinue) {
        $wslScript = Join-Path $PSScriptRoot "setup_re_wsl.sh"
        if (-not (Test-Path -LiteralPath $wslScript)) {
            throw "Missing WSL setup script: $wslScript"
        }
        $wslScriptUnix = (& wsl.exe -d $WslDistro -- wslpath -u ($wslScript -replace '\\', '/')).Trim()
        if ([string]::IsNullOrWhiteSpace($wslScriptUnix)) {
            throw "Failed to map WSL path for: $wslScript"
        }
        $bashArgs = @("-d", $WslDistro, "-u", "root", "--")
        if (-not [string]::IsNullOrWhiteSpace($Proxy)) {
            $bashArgs += @("env", "HTTP_PROXY=$Proxy", "HTTPS_PROXY=$Proxy", "http_proxy=$Proxy", "https_proxy=$Proxy")
        }
        $bashArgs += @("bash", $wslScriptUnix)
        if ($CheckOnly) {
            $bashArgs += "--check-only"
        }
        & wsl.exe @bashArgs
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "WSL setup_re_wsl.sh exited with code $LASTEXITCODE"
        }
    } else {
        Write-Host "  [SKIP] wsl.exe not available on this host."
    }
}
