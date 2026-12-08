<#
.SYNOPSIS
  User-level installer for folio-mcp on Windows (no Administrator privileges required).
.DESCRIPTION
  Downloads the latest tagged GitHub Release archive for x86_64-pc-windows-msvc, verifies its
  SHA-256 checksum against SHA256SUMS.txt, installs folio-mcp.exe into %LOCALAPPDATA%\Programs\folio-mcp,
  ensures the directory is on the user's PATH, and runs `folio-mcp.exe doctor`.
#>
[CmdletBinding()]
param(
  [string]$Version = "",
  [string]$BinDir = (Join-Path $env:LOCALAPPDATA "Programs\folio-mcp"),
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
folio-mcp installer for Windows (user-level, no Administrator required)

Usage:
  irm https://raw.githubusercontent.com/$Repo/main/scripts/install.ps1 | iex
  .\install.ps1 [-Version v0.1.0] [-BinDir <path>] [-FromSource] [-NoDoctor]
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

function Resolve-LatestTag {
  $apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
  $headers = @{
    Accept       = "application/vnd.github+json"
    "User-Agent" = "folio-mcp-installer"
  }
  $resp = Invoke-RestMethod -Uri $apiUrl -Headers $headers -Method Get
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

Initialize-TlsProtocol

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
$BinDir = (Resolve-Path -LiteralPath $BinDir).ProviderPath
$Installed = Join-Path $BinDir $BinName
$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("folio-mcp-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

try {
  if ($FromSource) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
      throw "cargo is required for -FromSource."
    }
    Write-Info "Building folio-mcp from source via cargo..."
    $cargoArgs = @("install", "--git", "https://github.com/$Repo.git", "--locked", "--root", $TempDir, "folio-mcp")
    if (-not [string]::IsNullOrWhiteSpace($Version)) {
      Assert-ValidTag $Version
      $cargoArgs = @("install", "--git", "https://github.com/$Repo.git", "--tag", $Version, "--locked", "--root", $TempDir, "folio-mcp")
    }
    & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) {
      throw "cargo install failed with exit code $LASTEXITCODE"
    }
    $built = Join-Path (Join-Path $TempDir "bin") $BinName
    Copy-Item -LiteralPath $built -Destination $Installed -Force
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
    Move-Item -LiteralPath $extractedBin -Destination $Installed -Force
  }
} finally {
  if (Test-Path -LiteralPath $TempDir) {
    Remove-Item -LiteralPath $TempDir -Recurse -Force
  }
}

Add-ToUserPath $BinDir
$verOut = & $Installed --version
Write-Info "Installed: $Installed ($verOut)"

if (-not $NoDoctor) {
  Write-Host ""
  & $Installed doctor
}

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
