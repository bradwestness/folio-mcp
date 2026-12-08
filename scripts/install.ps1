<#
.SYNOPSIS
  User-level installer and updater for folio-mcp on Windows (no Administrator privileges required).
.DESCRIPTION
  Downloads the latest tagged GitHub Release archive for x86_64-pc-windows-msvc, verifies its
  SHA-256 checksum against SHA256SUMS.txt, installs or updates folio-mcp.exe in place under
  %LOCALAPPDATA%\Programs\folio-mcp, ensures the directory is on the user's PATH, and runs
  `folio-mcp.exe doctor`. Re-running skips downloading when already up to date unless -Force is passed.
#>
[CmdletBinding()]
param(
  [string]$Version = "",
  [string]$BinDir = (Join-Path $env:LOCALAPPDATA "Programs\folio-mcp"),
  [switch]$Force,
  [switch]$FromSource,
  [switch]$NoDoctor,
  [switch]$Help
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Repo = "bradwestness/folio-mcp"
$BinName = "folio-mcp.exe"
$Target = "x86_64-pc-windows-msvc"

if ($Help) {
  Write-Host @"
folio-mcp installer & updater for Windows (user-level, no Administrator required)

Re-running the installer detects an existing installation and updates it in place
to the latest tagged release (or exits cleanly if already up to date).

Usage:
  irm https://raw.githubusercontent.com/$Repo/main/scripts/install.ps1 | iex
  .\install.ps1 [-Version v0.1.0] [-BinDir <path>] [-Force] [-FromSource] [-NoDoctor]
"@
  exit 0
}

function Write-Info([string]$Message) {
  Write-Host "[folio-mcp] $Message"
}

function Assert-ValidTag([string]$Tag) {
  if ($Tag -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$') {
    throw "Invalid release tag '$Tag' (expected SemVer tag like v0.1.0)."
  }
}

function Get-InstalledVersion([string]$BinaryPath) {
  if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
    return $null
  }
  $prevEap = $ErrorActionPreference
  try {
    $ErrorActionPreference = 'SilentlyContinue'
    $global:LASTEXITCODE = 0
    $output = & $BinaryPath --version 2>$null
    if ($LASTEXITCODE -ne 0) {
      $global:LASTEXITCODE = 0
      return $null
    }
    foreach ($line in @($output)) {
      if ($null -ne $line) {
        $text = [string]$line
        if ($text -match '^\s*folio-mcp\s+v?([0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?)\s*$') {
          return "v$($Matches[1])"
        }
      }
    }
  } catch {
    $global:LASTEXITCODE = 0
    return $null
  } finally {
    $ErrorActionPreference = $prevEap
  }
  return $null
}

function Invoke-CargoInstall([string[]]$CargoArgs, [string]$CargoCommand = "cargo") {
  $prevEap = $ErrorActionPreference
  $exitCode = 0
  try {
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = 0
    & $CargoCommand @CargoArgs
    $exitCode = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $prevEap
  }
  if ($exitCode -ne 0) {
    throw "cargo install failed with exit code $exitCode"
  }
}

function Get-VerifiedVersionOutput([string]$BinaryPath) {
  $prevEap = $ErrorActionPreference
  $output = $null
  $exitCode = 0
  try {
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = 0
    $output = & $BinaryPath --version
    $exitCode = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $prevEap
  }
  if ($exitCode -ne 0) {
    throw "Installed binary '$BinaryPath' failed '--version' check with exit code $exitCode."
  }
  return ((@($output) | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ }) -join " ").Trim()
}

function Invoke-DoctorBestEffort([string]$BinaryPath) {
  $prevEap = $ErrorActionPreference
  try {
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = 0
    & $BinaryPath doctor
  } catch {
    # Best-effort diagnostics: match install.sh (`"$installed" doctor || true`).
  } finally {
    $ErrorActionPreference = $prevEap
    $global:LASTEXITCODE = 0
  }
}

function Resolve-LatestTag {
  $apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
  $headers = @{
    Accept       = "application/vnd.github+json"
    "User-Agent" = "folio-mcp-installer"
  }
  $token = $null
  if (-not [string]::IsNullOrWhiteSpace($env:GH_TOKEN)) {
    $token = $env:GH_TOKEN
  } elseif (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
    $token = $env:GITHUB_TOKEN
  }
  $resp = $null
  if ($null -ne $token -and $token -match '^[A-Za-z0-9_.+=/:-]+$') {
    $authHeaders = $headers.Clone()
    $authHeaders["Authorization"] = "Bearer $token"
    try {
      $resp = Invoke-RestMethod -Uri $apiUrl -Headers $authHeaders -Method Get
    } catch {
      $resp = $null
    }
  }
  if ($null -eq $resp) {
    $resp = Invoke-RestMethod -Uri $apiUrl -Headers $headers -Method Get
  }
  if (-not $resp.tag_name) {
    throw "Could not determine latest release tag from $apiUrl."
  }
  return [string]$resp.tag_name
}

function Initialize-TlsProtocol {
  if ($PSVersionTable.PSVersion.Major -lt 6) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  }
}

function Assert-Sha256Match([string]$SumsPath, [string]$ArchiveName, [string]$ArchivePath) {
  $expected = $null
  foreach ($line in @(Get-Content -LiteralPath $SumsPath)) {
    if ($null -ne $line -and $line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
      if ($Matches[2] -eq $ArchiveName) {
        $expected = $Matches[1].ToLowerInvariant()
        break
      }
    }
  }
  if (-not $expected) {
    throw "Checksum entry for '$ArchiveName' not found in SHA256SUMS.txt."
  }
  $actual = (Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -notmatch '^[0-9a-f]{64}$') {
    throw "Failed to compute valid SHA-256 digest for '$ArchiveName'."
  }
  if ($actual -ne $expected) {
    throw "SHA-256 mismatch for $ArchiveName (expected $expected, got $actual)."
  }
  Write-Info "SHA-256 verified: $actual"
}

function Expand-SingleBinary([string]$ArchivePath, [string]$BinaryName, [string]$DestinationPath) {
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
  try {
    $entry = $zip.GetEntry($BinaryName)
    if ($null -eq $entry) {
      throw "Archive did not contain expected binary '$BinaryName'."
    }
    $parent = Split-Path -Parent $DestinationPath
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
    [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $DestinationPath, $true)
  } finally {
    $zip.Dispose()
  }
}

function Split-PathEntries([string]$PathValue) {
  if ([string]::IsNullOrWhiteSpace($PathValue)) {
    return @()
  }
  return @($PathValue -split ';' | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}

function Test-PathContainsDir([string[]]$Entries, [string]$Dir) {
  $quoteChars = [char[]]@('"')
  $slashChars = [char[]]@('\')
  $normalized = $Dir.Trim().Trim($quoteChars).Trim().Replace('/', '\').TrimEnd($slashChars)
  if ([string]::IsNullOrWhiteSpace($normalized)) {
    return $false
  }
  foreach ($entry in $Entries) {
    if ([string]::IsNullOrWhiteSpace($entry)) {
      continue
    }
    $candidate = $entry.Trim().Trim($quoteChars).Trim().Replace('/', '\').TrimEnd($slashChars)
    if ($candidate.Equals($normalized, [System.StringComparison]::OrdinalIgnoreCase)) {
      return $true
    }
  }
  return $false
}

function Add-ToUserPath([string]$Dir) {
  $fullDir = [System.IO.Path]::GetFullPath($Dir)
  $current = [Environment]::GetEnvironmentVariable("Path", "User")
  $parts = @(Split-PathEntries $current)
  if (-not (Test-PathContainsDir -Entries $parts -Dir $fullDir)) {
    $newPath = ($parts + $fullDir) -join ';'
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Write-Info "Added $fullDir to your User PATH (restart terminals to pick it up everywhere)."
  }
  $sessionParts = @(Split-PathEntries $env:Path)
  if (-not (Test-PathContainsDir -Entries $sessionParts -Dir $fullDir)) {
    $env:Path = if ([string]::IsNullOrWhiteSpace($env:Path)) { $fullDir } else { "$fullDir;$env:Path" }
  }
}

function Remove-StaleBackups([string]$Dir) {
  Get-ChildItem -LiteralPath $Dir -Filter ".folio-mcp.old.*.exe" -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
    Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
  }
}

function Install-BinaryAtomic([string]$SourcePath, [string]$DestinationPath) {
  if (Test-Path -LiteralPath $DestinationPath -PathType Container) {
    throw "Install target '$DestinationPath' is a directory."
  }
  $destDir = Split-Path -Parent $DestinationPath
  New-Item -ItemType Directory -Force -Path $destDir | Out-Null
  Remove-StaleBackups -Dir $destDir

  $staged = Join-Path $destDir (".folio-mcp.tmp." + [Guid]::NewGuid().ToString("N") + ".exe")
  $backup = $null
  $installedOk = $false
  try {
    Copy-Item -LiteralPath $SourcePath -Destination $staged -Force
    if (Test-Path -LiteralPath $DestinationPath -PathType Leaf) {
      $backup = Join-Path $destDir (".folio-mcp.old." + [Guid]::NewGuid().ToString("N") + ".exe")
      Move-Item -LiteralPath $DestinationPath -Destination $backup -Force
    }
    Move-Item -LiteralPath $staged -Destination $DestinationPath -Force
    $staged = $null
    $installedOk = $true
  } catch {
    if ($null -ne $backup -and (Test-Path -LiteralPath $backup -PathType Leaf) -and (-not (Test-Path -LiteralPath $DestinationPath -PathType Leaf))) {
      try {
        Move-Item -LiteralPath $backup -Destination $DestinationPath -Force
        $backup = $null
      } catch {
        # Best-effort rollback; preserve $backup on disk for recovery and rethrow below.
      }
    }
    throw
  } finally {
    if ($null -ne $staged -and (Test-Path -LiteralPath $staged -PathType Leaf)) {
      Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
    }
    if ($installedOk -and $null -ne $backup -and (Test-Path -LiteralPath $backup -PathType Leaf)) {
      Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
    }
  }
}

Initialize-TlsProtocol

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
$BinDir = (Resolve-Path -LiteralPath $BinDir).ProviderPath
$Installed = Join-Path $BinDir $BinName
$TempDir = $null
$InstallAction = "installed"
$PreviousVersion = $null

try {
  if ($FromSource) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
      throw "cargo is required for -FromSource."
    }
    $PreviousVersion = Get-InstalledVersion -BinaryPath $Installed
    $InstallAction = if ($null -ne $PreviousVersion) { "updated" } else { "installed" }
    Write-Info "Building folio-mcp from source via cargo..."
    $TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("folio-mcp-install-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $TempDir | Out-Null
    $cargoArgs = @("install", "--git", "https://github.com/$Repo.git", "--locked", "--root", $TempDir, "folio-mcp")
    if (-not [string]::IsNullOrWhiteSpace($Version)) {
      Assert-ValidTag $Version
      $cargoArgs = @("install", "--git", "https://github.com/$Repo.git", "--tag", $Version, "--locked", "--root", $TempDir, "folio-mcp")
    }
    Invoke-CargoInstall -CargoArgs $cargoArgs
    $built = Join-Path (Join-Path $TempDir "bin") $BinName
    Install-BinaryAtomic -SourcePath $built -DestinationPath $Installed
  } else {
    $arch = $null
    try {
      $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {
      if ([Environment]::Is64BitOperatingSystem -and $env:PROCESSOR_ARCHITECTURE -ne 'ARM64') {
        $arch = 'X64'
      } else {
        $arch = $env:PROCESSOR_ARCHITECTURE
      }
    }
    if ($arch -ne "X64") {
      throw "Unsupported Windows architecture '$arch' for prebuilt binaries (use -FromSource)."
    }

    $tag = if ([string]::IsNullOrWhiteSpace($Version)) {
      Write-Info "Resolving latest release from github.com/$Repo..."
      Resolve-LatestTag
    } else {
      $Version
    }
    Assert-ValidTag $tag

    $PreviousVersion = Get-InstalledVersion -BinaryPath $Installed
    if (($null -ne $PreviousVersion) -and ($PreviousVersion -eq $tag) -and (-not $Force)) {
      $InstallAction = "up_to_date"
      Write-Info "Already up to date: $Installed ($tag). Pass -Force to reinstall."
    } else {
      if ($null -ne $PreviousVersion) {
        if ($PreviousVersion -eq $tag) {
          $InstallAction = "reinstalled"
          Write-Info "Reinstalling folio-mcp ($tag) because -Force was specified..."
        } else {
          $InstallAction = "updated"
          Write-Info "Updating folio-mcp: $PreviousVersion -> $tag..."
        }
      } else {
        $InstallAction = "installed"
      }

      $TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("folio-mcp-install-" + [Guid]::NewGuid().ToString("N"))
      New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

      $archiveName = "folio-mcp-$Target.zip"
      $baseUrl = "https://github.com/$Repo/releases/download/$tag"
      $archivePath = Join-Path $TempDir $archiveName
      $sumsPath = Join-Path $TempDir "SHA256SUMS.txt"

      Write-Info "Downloading $archiveName ($tag)..."
      Invoke-WebRequest -Uri "$baseUrl/$archiveName" -OutFile $archivePath -UseBasicParsing
      Write-Info "Downloading SHA256SUMS.txt..."
      Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath -UseBasicParsing

      Assert-Sha256Match -SumsPath $sumsPath -ArchiveName $archiveName -ArchivePath $archivePath

      $extractedBin = Join-Path (Join-Path $TempDir "extract") $BinName
      Expand-SingleBinary -ArchivePath $archivePath -BinaryName $BinName -DestinationPath $extractedBin
      if (-not (Test-Path -LiteralPath $extractedBin -PathType Leaf)) {
        throw "Archive did not contain expected binary '$BinName'."
      }
      Install-BinaryAtomic -SourcePath $extractedBin -DestinationPath $Installed
    }
  }
} finally {
  if ($null -ne $TempDir -and (Test-Path -LiteralPath $TempDir)) {
    Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}

Add-ToUserPath $BinDir
if ($InstallAction -ne "up_to_date") {
  $verOut = Get-VerifiedVersionOutput -BinaryPath $Installed
  if ($InstallAction -eq "updated") {
    Write-Info "Updated: $Installed ($PreviousVersion -> $verOut)"
  } elseif ($InstallAction -eq "reinstalled") {
    Write-Info "Reinstalled: $Installed ($verOut)"
  } else {
    Write-Info "Installed: $Installed ($verOut)"
  }
}

if ((-not $NoDoctor) -and ($InstallAction -ne "up_to_date")) {
  Write-Host ""
  Invoke-DoctorBestEffort -BinaryPath $Installed
}

if ($InstallAction -eq "installed") {
  $escapedPath = $Installed.Replace('\', '\\').Replace('"', '\"')
  Write-Host @"

Next step -- add folio-mcp to your MCP client config:

{
  "mcpServers": {
    "folio": {
      "command": "$escapedPath",
      "args": ["serve"]
    }
  }
}
"@
}
