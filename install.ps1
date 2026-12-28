# install.ps1 -- Install the peep binary on Windows (non-admin friendly).
#
# Usage (PowerShell 5.1+ or pwsh 7+, no Administrator privileges required):
#   irm https://raw.githubusercontent.com/thexsa/peep/main/install.ps1 | iex
#
# Optional environment overrides before running:
#   $env:PEEP_INSTALL_DIR   = "$HOME\bin"     # Custom user-writable directory
#   $env:PEEP_VERSION       = "v0.8.1"        # Pin a specific release tag
#   $env:PEEP_NO_PATH       = "1"             # Skip modifying user PATH
#   $env:PEEP_SOURCE_BINARY = "C:\...\peep"   # Reuse local binary if SHA-256 matches
#
# Or run locally with flags:
#   .\install.ps1 -InstallDir "$HOME\bin" -Version "v0.8.1" -NoModifyPath

function Install-Peep {
    [CmdletBinding()]
    param(
        [string]$InstallDir   = $env:PEEP_INSTALL_DIR,
        [string]$Version      = $env:PEEP_VERSION,
        [string]$SourceBinary = $env:PEEP_SOURCE_BINARY,
        [switch]$NoModifyPath
    )

    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $Repo = 'thexsa/peep'

    function Write-Info([string]$Msg) { Write-Host "  $Msg" }
    function Write-Ok([string]$Msg)   { Write-Host "[OK] $Msg" -ForegroundColor Green }
    function Write-Warn([string]$Msg) { Write-Host "[WARN] $Msg" -ForegroundColor Yellow }
    function Write-Fail([string]$Msg) { Write-Host "[FAIL] $Msg" -ForegroundColor Red }
    function Stop-Install([string]$Msg) { Write-Fail $Msg; throw $Msg }

    # Ensure TLS 1.2 is enabled for Windows PowerShell 5.1 on older systems.
    try {
        [Net.ServicePointManager]::SecurityProtocol = `
            [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch {
        # Modern .NET / PowerShell 7+ manages TLS versions automatically.
    }

    # Verify Windows OS when running under cross-platform pwsh 7+.
    if ($PSVersionTable.PSVersion.Major -ge 6 -and -not $IsWindows) {
        Write-Fail "install.ps1 is for Windows. On macOS, Linux, or AIX, run:"
        Write-Info "curl -sSfL https://raw.githubusercontent.com/$Repo/main/install.sh | sh"
        throw "install.ps1 is only supported on Windows."
    }

    # Detect native OS CPU architecture (handles x64/x86 WOW64 emulation on Windows on ARM).
    $Arch = $null
    try {
        $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToUpperInvariant()
        switch ($osArch) {
            'ARM64' { $Arch = 'arm64' }
            'X64'   { $Arch = 'amd64' }
        }
    } catch {
        # Fallback for older .NET Framework runtimes (< 4.7.1)
    }

    if (-not $Arch) {
        $rawArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
        switch -Wildcard ($rawArch) {
            '*ARM64*' { $Arch = 'arm64' }
            '*AMD64*' { $Arch = 'amd64' }
            '*x86_64*'{ $Arch = 'amd64' }
            default {
                Stop-Install "Unsupported Windows architecture: $rawArch (supported: amd64, arm64)."
            }
        }
    }

    # Resolve non-admin user-level installation directory (never touches Program Files or HKLM).
    if ([string]::IsNullOrWhiteSpace($InstallDir)) {
        if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\peep'
        } else {
            $userHome = [Environment]::GetFolderPath('UserProfile')
            if ([string]::IsNullOrWhiteSpace($userHome)) { $userHome = $HOME }
            $InstallDir = Join-Path $userHome '.local\bin'
        }
    }
    $InstallDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir)

    Write-Host "Installing peep (user-scope, no admin required)..."
    Write-Host ""

    # Resolve latest version from GitHub Releases if not pinned.
    $iwrParams = @{ ErrorAction = 'Stop' }
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        $iwrParams['UseBasicParsing'] = $true
    }

    if ([string]::IsNullOrWhiteSpace($Version)) {
        try {
            $releaseApi = "https://api.github.com/repos/$Repo/releases/latest"
            $releaseResp = Invoke-RestMethod -Uri $releaseApi -Headers @{ 'User-Agent' = 'peep-installer' } -ErrorAction Stop
            $Version = $releaseResp.tag_name
        } catch {
            Write-Fail "Could not determine latest peep release from GitHub: $($_.Exception.Message)"
            Write-Info "Check your network/proxy settings or visit https://github.com/$Repo/releases"
            throw
        }
    } elseif (-not $Version.StartsWith('v')) {
        $Version = "v$Version"
    }

    if ([string]::IsNullOrWhiteSpace($Version)) {
        Stop-Install "Could not resolve a release version tag."
    }
    if ($Version -notmatch '\Av[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\z') {
        Stop-Install "Invalid release version tag '$Version' (expected SemVer, e.g. v1.0.0)."
    }

    Write-Info "OS:          windows"
    Write-Info "Arch:        $Arch"
    Write-Info "Version:     $Version"
    Write-Info "Install dir: $InstallDir"
    Write-Host ""

    # Ensure target directory exists and is writable by the current non-admin user.
    try {
        if (-not (Test-Path -LiteralPath $InstallDir)) {
            New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        }
        $probeFile = Join-Path $InstallDir ".peep-write-test-$PID"
        [System.IO.File]::WriteAllText($probeFile, '')
        Remove-Item -LiteralPath $probeFile -Force -ErrorAction SilentlyContinue
    } catch {
        Write-Fail "Cannot write to '$InstallDir': $($_.Exception.Message)"
        Write-Info "Set a custom user-writable folder and re-run, for example:"
        Write-Info '  $env:PEEP_INSTALL_DIR = "$HOME\bin"'
        throw
    }

    $BinaryName   = "peep-windows-$Arch.exe"
    $DownloadUrl  = "https://github.com/$Repo/releases/download/$Version/$BinaryName"
    $ChecksumsUrl = "https://github.com/$Repo/releases/download/$Version/checksums-sha256.txt"

    $TmpRoot = if ($env:TEMP) { $env:TEMP } else { [System.IO.Path]::GetTempPath() }
    $TmpDir  = Join-Path $TmpRoot ("peep-install-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

    function Get-PeepSha256([string]$FilePath) {
        if (Get-Command Get-FileHash -ErrorAction SilentlyContinue) {
            return (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        try {
            $stream = [System.IO.File]::OpenRead($FilePath)
            try {
                $hashBytes = $sha256.ComputeHash($stream)
                return ([BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
            } finally {
                $stream.Dispose()
            }
        } finally {
            $sha256.Dispose()
        }
    }

    try {
        $TmpBin       = Join-Path $TmpDir $BinaryName
        $TmpChecksums = Join-Path $TmpDir 'checksums-sha256.txt'

        Write-Host "Downloading SHA-256 checksums..."
        try {
            Invoke-WebRequest -Uri $ChecksumsUrl -OutFile $TmpChecksums @iwrParams
        } catch {
            Write-Fail "Failed to download checksum file from $ChecksumsUrl"
            Write-Info "Aborting installation because SHA-256 integrity could not be verified."
            throw
        }

        # Parse expected SHA-256 checksum for our exact binary.
        $ExpectedHash = $null
        foreach ($line in [System.IO.File]::ReadAllLines($TmpChecksums)) {
            $trimmed = $line.Trim()
            if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
            $parts = $trimmed -split '\s+'
            if ($parts.Count -ge 2) {
                $fileField = $parts[$parts.Count - 1].TrimStart('*')
                if ($fileField -eq $BinaryName -or $fileField.EndsWith("/$BinaryName")) {
                    $ExpectedHash = $parts[0].ToLowerInvariant()
                    break
                }
            }
        }

        if ([string]::IsNullOrWhiteSpace($ExpectedHash)) {
            Stop-Install "No SHA-256 entry found for $BinaryName in checksums-sha256.txt."
        }

        # Reuse an already-downloaded local binary when its SHA-256 matches the release checksum.
        $UsedLocalBinary = $false
        if (-not [string]::IsNullOrWhiteSpace($SourceBinary) -and (Test-Path -LiteralPath $SourceBinary)) {
            try {
                $localHash = Get-PeepSha256 $SourceBinary
                if ($localHash -eq $ExpectedHash) {
                    Copy-Item -LiteralPath $SourceBinary -Destination $TmpBin -Force
                    $UsedLocalBinary = $true
                    Write-Info "Using verified local binary ($SourceBinary)"
                }
            } catch {
                # Fall through to downloading fresh from GitHub Releases.
            }
        }

        if (-not $UsedLocalBinary) {
            Write-Host "Downloading $BinaryName..."
            try {
                Invoke-WebRequest -Uri $DownloadUrl -OutFile $TmpBin @iwrParams
            } catch {
                Write-Fail "Failed to download binary from $DownloadUrl"
                Write-Info $_.Exception.Message
                throw
            }
        }

        $ActualHash = Get-PeepSha256 $TmpBin
        if ($ActualHash -ne $ExpectedHash) {
            Write-Fail "SHA-256 checksum mismatch for $BinaryName!"
            Write-Info "Expected: $ExpectedHash"
            Write-Info "Got:      $ActualHash"
            throw "SHA-256 checksum mismatch for $BinaryName."
        }
        Write-Ok "SHA-256 checksum verified ($ActualHash)"

        # Install to destination (preserve previous peep.exe as .old until new binary is in place for rollback).
        $DestBin = Join-Path $InstallDir 'peep.exe'
        $OldBin  = Join-Path $InstallDir 'peep.exe.old'
        $HasOld  = $false
        if (Test-Path -LiteralPath $OldBin) {
            Remove-Item -LiteralPath $OldBin -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $DestBin) {
            Move-Item -LiteralPath $DestBin -Destination $OldBin -Force
            $HasOld = $true
        }

        try {
            Move-Item -LiteralPath $TmpBin -Destination $DestBin -Force
        } catch {
            if ($HasOld -and (Test-Path -LiteralPath $OldBin)) {
                Move-Item -LiteralPath $OldBin -Destination $DestBin -Force -ErrorAction SilentlyContinue
            }
            throw
        }

        # Clear Mark-of-the-Web (Zone.Identifier) best-effort so SmartScreen does not prompt non-admin users.
        try {
            if (Get-Command Unblock-File -ErrorAction SilentlyContinue) {
                Unblock-File -LiteralPath $DestBin -ErrorAction SilentlyContinue
            }
        } catch {
            # Non-fatal if alternate data streams are unsupported or restricted.
        }

        if (Test-Path -LiteralPath $OldBin) {
            Remove-Item -LiteralPath $OldBin -Force -ErrorAction SilentlyContinue
        }

        Write-Host ""
        Write-Ok "peep $Version installed to $DestBin"

        # Add $InstallDir to user-level PATH (HKCU:\Environment) and current session $env:Path.
        $skipPath = $NoModifyPath.IsPresent -or ($env:PEEP_NO_PATH -eq '1') -or ($env:PEEP_NO_PATH -eq 'true')
        if (-not $skipPath) {
            $normTarget = $InstallDir.TrimEnd('\')

            # 1. Update current PowerShell session immediately.
            $sessionEntries = @(($env:Path -split ';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            $inSession = $false
            foreach ($entry in $sessionEntries) {
                if ($entry.Trim().TrimEnd('\').Equals($normTarget, [StringComparison]::OrdinalIgnoreCase)) {
                    $inSession = $true
                    break
                }
            }
            if (-not $inSession) {
                $env:Path = if ([string]::IsNullOrWhiteSpace($env:Path)) { $InstallDir } else { "$InstallDir;$env:Path" }
            }

            # 2. Persist in User-scope PATH (HKCU\Environment, preserving REG_EXPAND_SZ and unexpanded %VAR% entries).
            try {
                $envKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
                if ($null -eq $envKey) {
                    $envKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
                }
                try {
                    $rawUserPath = $envKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    $userEntries = @()
                    if (-not [string]::IsNullOrWhiteSpace($rawUserPath)) {
                        $userEntries = @(($rawUserPath -split ';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                    }

                    $inUserPath = $false
                    foreach ($entry in $userEntries) {
                        $rawTrimmed = $entry.Trim().TrimEnd('\')
                        $expandedTrimmed = [Environment]::ExpandEnvironmentVariables($entry).Trim().TrimEnd('\')
                        if ($rawTrimmed.Equals($normTarget, [StringComparison]::OrdinalIgnoreCase) -or
                            $expandedTrimmed.Equals($normTarget, [StringComparison]::OrdinalIgnoreCase)) {
                            $inUserPath = $true
                            break
                        }
                    }

                    if (-not $inUserPath) {
                        $newUserPath = if ($userEntries.Count -eq 0) {
                            $InstallDir
                        } else {
                            ($userEntries + $InstallDir) -join ';'
                        }
                        $envKey.SetValue('Path', $newUserPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
                        # Best-effort WM_SETTINGCHANGE broadcast so Explorer and new terminals pick up the change.
                        try {
                            $sig = '[DllImport("user32.dll", SetLastError=true, CharSet=CharSet.Auto)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);'
                            $win32 = Add-Type -MemberDefinition $sig -Name 'PeepEnvBroadcast' -Namespace 'Win32' -PassThru -ErrorAction Stop
                            $res = [UIntPtr]::Zero
                            [void]$win32::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, 'Environment', 2, 1000, [ref]$res)
                        } catch {
                            # Non-fatal; new shells still read HKCU\Environment directly.
                        }
                        Write-Ok "Added '$InstallDir' to your user PATH (new terminals will pick it up automatically)"
                    } else {
                        Write-Info "User PATH already contains '$InstallDir'"
                    }
                } finally {
                    $envKey.Dispose()
                }
            } catch {
                Write-Warn "Could not persist user PATH in registry (restricted by policy): $($_.Exception.Message)"
                Write-Info "peep is active in this PowerShell window. To persist it via your PowerShell profile, run:"
                Write-Info "  Add-Content -Path `$PROFILE -Value '`$env:Path = `"$InstallDir;`$env:Path`"'"
            }
        }

        Write-Host ""
        Write-Host "Get started:"
        Write-Info "peep google.com"
        Write-Info "peep --examples"
        Write-Info "peep --help"
    } finally {
        if (Test-Path -LiteralPath $TmpDir) {
            Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Install-Peep @args
