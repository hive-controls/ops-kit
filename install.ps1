# Everything runs in its own scope so `irm ... | iex` leaves no variables, functions or
# $ErrorActionPreference behind in the caller's PowerShell window.
& {
$ErrorActionPreference = "Stop"

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = "hive-controls/ops-kit"
$ApiBase = "https://api.github.com/repos/$Repo"
$DownloadBase = "https://github.com/$Repo/releases/download"

function Get-TargetArch {
  $arch = $env:PROCESSOR_ARCHITECTURE
  if ($env:PROCESSOR_ARCHITEW6432) {
    # A 32-bit PowerShell on 64-bit Windows reports x86 here; the real machine is named in this variable.
    $arch = $env:PROCESSOR_ARCHITEW6432
  }
  if ($arch -eq "AMD64" -or $arch -eq "x86_64") {
    return "amd64"
  }
  throw "Unsupported Windows architecture '$arch'. Supported target: windows/amd64."
}

function Resolve-GitHubToken {
  if ($env:GITHUB_TOKEN) {
    return $env:GITHUB_TOKEN.Trim()
  }
  if ($env:GH_TOKEN) {
    return $env:GH_TOKEN.Trim()
  }
  $gh = Get-Command gh -ErrorAction SilentlyContinue
  if ($gh) {
    try {
      $tok = (& gh auth token 2>$null)
      if ($LASTEXITCODE -eq 0 -and $tok) {
        return $tok.Trim()
      }
    } catch {
      # Ignore gh fallback errors when unauthenticated.
    }
  }
  return ""
}

function Assert-SafeReleaseTag {
  param([string]$Value)
  if ([string]::IsNullOrWhiteSpace($Value) -or $Value.Contains("/") -or $Value.Contains("\") -or $Value.Contains("..") -or ($Value -match '[\x00-\x1F\x7F\s]')) {
    throw "Unsafe release tag '$Value'."
  }
}

function Invoke-PinnedHttpRequest {
  param(
    [string]$Url,
    [string]$Token,
    [string]$Accept,
    [string[]]$AllowedHosts,
    [string]$OutFile = "",
    [long]$MaxBytes = 268435456
  )
  Add-Type -AssemblyName System.Net.Http
  $Handler = New-Object System.Net.Http.HttpClientHandler
  $Handler.AllowAutoRedirect = $false
  $Client = New-Object System.Net.Http.HttpClient($Handler)
  $Client.Timeout = [TimeSpan]::FromSeconds(60)
  try {
    $CurrentUri = [Uri]$Url
    for ($hop = 0; $hop -lt 6; $hop++) {
      $HostLower = $CurrentUri.Host.ToLowerInvariant()
      if ($CurrentUri.Scheme -ne "https" -or (-not $CurrentUri.IsDefaultPort) -or (-not [string]::IsNullOrEmpty($CurrentUri.UserInfo)) -or ($AllowedHosts -notcontains $HostLower)) {
        throw "Blocked untrusted host: $($CurrentUri.AbsoluteUri)"
      }
      $Req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Get, $CurrentUri)
      $Req.Headers.TryAddWithoutValidation("Accept", $Accept) | Out-Null
      $Req.Headers.TryAddWithoutValidation("User-Agent", "opskit-installer") | Out-Null
      if ($Token -and $HostLower -eq "api.github.com") {
        $Req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", $Token)
      }
      $Resp = $Client.SendAsync($Req, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
      $Status = [int]$Resp.StatusCode
      if ($Status -ge 300 -and $Status -lt 400 -and $Resp.Headers.Location) {
        $NextLoc = $Resp.Headers.Location
        if (-not $NextLoc.IsAbsoluteUri) {
          $NextLoc = New-Object System.Uri($CurrentUri, $NextLoc)
        }
        $Resp.Dispose()
        $CurrentUri = $NextLoc
        continue
      }
      try {
        if (-not $Resp.IsSuccessStatusCode) {
          $Hint = ""
          if ($Status -eq 404) {
            $Hint = " (the release or file does not exist; see https://github.com/$Repo/releases)"
          }
          throw "Request failed with HTTP $Status for $($CurrentUri.AbsoluteUri)$Hint"
        }
        $InStream = $Resp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        try {
          $Buffer = New-Object byte[] 65536
          [long]$Total = 0
          if ($OutFile) {
            $OutStream = [System.IO.File]::Open($OutFile, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try {
              while (($Read = $InStream.Read($Buffer, 0, $Buffer.Length)) -gt 0) {
                $Total += $Read
                if ($Total -gt $MaxBytes) {
                  throw "Response exceeds $MaxBytes byte cap for $($CurrentUri.AbsoluteUri)"
                }
                $OutStream.Write($Buffer, 0, $Read)
              }
            } finally {
              $OutStream.Dispose()
            }
            return $null
          } else {
            $Mem = New-Object System.IO.MemoryStream
            try {
              while (($Read = $InStream.Read($Buffer, 0, $Buffer.Length)) -gt 0) {
                $Total += $Read
                if ($Total -gt $MaxBytes) {
                  throw "Response exceeds $MaxBytes byte cap for $($CurrentUri.AbsoluteUri)"
                }
                $Mem.Write($Buffer, 0, $Read)
              }
              return [System.Text.Encoding]::UTF8.GetString($Mem.ToArray())
            } finally {
              $Mem.Dispose()
            }
          }
        } finally {
          $InStream.Dispose()
        }
      } finally {
        $Resp.Dispose()
      }
    }
    throw "Too many redirects for $Url"
  } finally {
    $Client.Dispose()
    $Handler.Dispose()
  }
}

function Get-ReleaseMetadata {
  param(
    [string]$Url,
    [string]$Token
  )
  $Json = Invoke-PinnedHttpRequest -Url $Url -Token $Token -Accept "application/vnd.github+json" -AllowedHosts @("api.github.com") -MaxBytes 4194304
  return ($Json | ConvertFrom-Json)
}

function Invoke-AssetDownload {
  param(
    [string]$Url,
    [string]$OutFile,
    [string]$Token
  )
  Invoke-PinnedHttpRequest -Url $Url -Token $Token -Accept "application/octet-stream" -AllowedHosts @("api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com") -OutFile $OutFile -MaxBytes 268435456 | Out-Null
}

$Arch = Get-TargetArch
$InstallDir = if ($env:OPSKIT_INSTALL_DIR) { $env:OPSKIT_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "ops-kit\bin" }
$ReqVersion = if ($env:OPSKIT_VERSION) { $env:OPSKIT_VERSION.Trim() } else { "" }
$Token = Resolve-GitHubToken

$Tag = ""
$Release = $null
if ($ReqVersion) {
  $Tag = if ($ReqVersion.StartsWith("v")) { $ReqVersion } else { "v$ReqVersion" }
  Assert-SafeReleaseTag -Value $Tag
  if ($Token) {
    $Release = Get-ReleaseMetadata -Url "$ApiBase/releases/tags/$Tag" -Token $Token
  }
} else {
  $Release = Get-ReleaseMetadata -Url "$ApiBase/releases/latest" -Token $Token
  $Tag = $Release.tag_name
  if (-not $Tag) {
    throw "Could not determine latest release tag from GitHub API."
  }
  Assert-SafeReleaseTag -Value $Tag
}

$Ver = if ($Tag.StartsWith("v")) { $Tag.Substring(1) } else { $Tag }
Assert-SafeReleaseTag -Value $Ver
$ArchiveName = "opskit_${Ver}_windows_${Arch}.zip"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("opskit-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null
$StagePath = $null

try {
  $ChecksumsPath = Join-Path $TmpDir "checksums.txt"
  $ArchivePath = Join-Path $TmpDir $ArchiveName

  if ($Token) {
    $ChecksumsAsset = $Release.assets | Where-Object { $_.name -eq "checksums.txt" } | Select-Object -First 1
    $ArchiveAsset = $Release.assets | Where-Object { $_.name -eq $ArchiveName } | Select-Object -First 1
    if (-not $ChecksumsAsset) {
      throw "checksums.txt asset not found in release $Tag."
    }
    if (-not $ArchiveAsset) {
      throw "Archive asset $ArchiveName not found in release $Tag."
    }
    Write-Host "Downloading $ArchiveName and checksums.txt ($Tag) via authenticated GitHub API..."
    Invoke-AssetDownload -Url $ChecksumsAsset.url -OutFile $ChecksumsPath -Token $Token
    Invoke-AssetDownload -Url $ArchiveAsset.url -OutFile $ArchivePath -Token $Token
  } else {
    Write-Host "Downloading $ArchiveName and checksums.txt ($Tag)..."
    Invoke-AssetDownload -Url "$DownloadBase/$Tag/checksums.txt" -OutFile $ChecksumsPath -Token ""
    Invoke-AssetDownload -Url "$DownloadBase/$Tag/$ArchiveName" -OutFile $ArchivePath -Token ""
  }

  $ExpectedHash = ""
  foreach ($line in (Get-Content -Path $ChecksumsPath)) {
    if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
      if ($Matches[2] -eq $ArchiveName) {
        $ExpectedHash = $Matches[1].ToLowerInvariant()
        break
      }
    }
  }
  if (-not $ExpectedHash) {
    throw "No checksum entry found for $ArchiveName in checksums.txt."
  }

  $ActualHash = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($ActualHash -ne $ExpectedHash) {
    throw "SHA-256 verification failed for ${ArchiveName}: expected $ExpectedHash, got $ActualHash"
  }
  Write-Host "Verified SHA-256 for $ArchiveName."

  New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
  $StagePath = Join-Path $InstallDir (".opskit.exe.tmp." + $PID)
  $TargetPath = Join-Path $InstallDir "opskit.exe"
  $OldPath = "$TargetPath.old"

  $MaxBinaryBytes = 128 * 1024 * 1024
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $Zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
  try {
    $MatchingEntries = @($Zip.Entries | Where-Object { $_.FullName -eq "opskit.exe" -or $_.FullName -eq "./opskit.exe" })
    if ($MatchingEntries.Count -eq 0) {
      throw "opskit.exe entry not found in $ArchiveName."
    }
    if ($MatchingEntries.Count -gt 1) {
      throw "Duplicate opskit.exe entry in $ArchiveName."
    }
    $Entry = $MatchingEntries[0]
    $UnixType = ($Entry.ExternalAttributes -shr 16) -band 0xF000
    if ($UnixType -ne 0 -and $UnixType -ne 0x8000) {
      throw "Refusing non-regular zip entry '$($Entry.FullName)'."
    }
    if (($Entry.ExternalAttributes -band 0x410) -ne 0) {
      throw "Refusing directory or reparse-point zip entry '$($Entry.FullName)'."
    }
    if ($Entry.Length -lt 0 -or $Entry.Length -gt $MaxBinaryBytes) {
      throw "opskit.exe declared size ($($Entry.Length) bytes) exceeds $MaxBinaryBytes byte cap."
    }
    $InStream = $Entry.Open()
    try {
      $OutStream = [System.IO.File]::Open($StagePath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
      try {
        $Buf = New-Object byte[] 65536
        [long]$Written = 0
        while (($Read = $InStream.Read($Buf, 0, $Buf.Length)) -gt 0) {
          $Written += $Read
          if ($Written -gt $MaxBinaryBytes) {
            throw "Extracted opskit.exe exceeds $MaxBinaryBytes byte cap."
          }
          $OutStream.Write($Buf, 0, $Read)
        }
      } finally {
        $OutStream.Dispose()
      }
    } finally {
      $InStream.Dispose()
    }
  } finally {
    $Zip.Dispose()
  }

  if (Test-Path -LiteralPath $OldPath) {
    Remove-Item -LiteralPath $OldPath -Force -ErrorAction SilentlyContinue
  }
  if (Test-Path -LiteralPath $TargetPath) {
    Move-Item -LiteralPath $TargetPath -Destination $OldPath -Force
    try {
      Move-Item -LiteralPath $StagePath -Destination $TargetPath -Force
    } catch {
      if (Test-Path -LiteralPath $OldPath) {
        Move-Item -LiteralPath $OldPath -Destination $TargetPath -Force -ErrorAction SilentlyContinue
      }
      throw
    }
    Remove-Item -LiteralPath $OldPath -Force -ErrorAction SilentlyContinue
  } else {
    Move-Item -LiteralPath $StagePath -Destination $TargetPath -Force
  }

  & $TargetPath version
  if ($LASTEXITCODE -ne 0) {
    throw "Installed binary failed version check."
  }
  Write-Host "Installed opskit ($Tag) to $TargetPath"

  $PathEntries = ($env:PATH -split ';') | ForEach-Object { $_.Trim().TrimEnd('\') }
  $CleanDir = $InstallDir.Trim().TrimEnd('\')
  if ($PathEntries -notcontains $CleanDir) {
    Write-Host ""
    $QuotedDir = $InstallDir.Replace("'", "''")
    Write-Host "Note: $InstallDir is not in your PATH. For this PowerShell window only:"
    Write-Host "  `$env:PATH = `"$InstallDir;`$env:PATH`""
    Write-Host "To keep it for new windows, run this once, then open a new PowerShell window:"
    Write-Host "  [Environment]::SetEnvironmentVariable('Path', '$QuotedDir;' + [Environment]::GetEnvironmentVariable('Path', 'User'), 'User')"
  }
} finally {
  if ($StagePath -and (Test-Path -LiteralPath $StagePath)) {
    Remove-Item -LiteralPath $StagePath -Force -ErrorAction SilentlyContinue
  }
  Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
}
