# BRC 에이전트 설치·상태 확인·업데이트·삭제를 한 번에 처리합니다.
#   .\install.ps1
#   .\install.ps1 -Status
#   .\install.ps1 -Update
#   .\install.ps1 -Uninstall [-Purge] [-Yes] [-Force]
#   .\install.ps1 -Archive <압축파일 경로>
# Node.js는 따로 설치할 필요가 없습니다. 에이전트 패키지에 실행 환경이 포함되어 있습니다.
[CmdletBinding()]
param(
  [string]$Archive,
  [switch]$Update,
  [switch]$Uninstall,
  [switch]$Purge,
  [switch]$Status,
  [switch]$Force,
  [switch]$Yes,
  [switch]$NoBrowser,
  [switch]$NonInteractive,
  [string]$Relay,
  [string]$Name
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

$repo = if ($env:BRC_UPDATE_REPO) { $env:BRC_UPDATE_REPO } else { 'tngkrwlsmd/better-remote-commander' }
$localAppData = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { [Environment]::GetFolderPath('LocalApplicationData') }
$installDir = if ($env:BRC_INSTALL_DIR) { $env:BRC_INSTALL_DIR } else { Join-Path $localAppData 'Programs\brc-agent' }
$installDir = $installDir.TrimEnd('\')
$runtimeNode = Join-Path $installDir 'runtime\node.exe'
$cliJs = Join-Path $installDir 'dist\cli.js'
$brcHomeDir = if ($env:BRC_HOME) { $env:BRC_HOME } else { Join-Path $env:USERPROFILE '.brc' }

function Test-Installed {
  return (Test-Path -LiteralPath $runtimeNode -PathType Leaf) -and (Test-Path -LiteralPath $cliJs -PathType Leaf)
}

if ($Status) {
  if (Test-Installed) {
    & $runtimeNode $cliJs --status
    exit $LASTEXITCODE
  }
  Write-Host 'BRC 에이전트가 설치되어 있지 않습니다.'
  Write-Host "  설치 위치: $installDir"
  exit 0
}

if ($Uninstall) {
  if (Test-Installed) {
    $uninstallArgs = @('--uninstall')
    if ($Purge) { $uninstallArgs += '--purge' }
    if ($Yes) { $uninstallArgs += '--yes' }
    if ($Force) { $uninstallArgs += '--force' }
    & $runtimeNode $cliJs @uninstallArgs
    exit $LASTEXITCODE
  }
  if ($Purge -and $brcHomeDir -and $brcHomeDir -ne ([IO.Path]::GetPathRoot($brcHomeDir)) -and (Test-Path -LiteralPath $brcHomeDir)) {
    Remove-Item -LiteralPath $brcHomeDir -Recurse -Force
    Write-Host "BRC 에이전트는 설치되어 있지 않습니다. 남아 있던 연결 정보와 설정($brcHomeDir)을 삭제했습니다."
    exit 0
  }
  Write-Host 'BRC 에이전트가 설치되어 있지 않습니다.'
  exit 0
}

if ($Update) {
  if (-not (Test-Installed)) {
    Write-Host 'BRC 에이전트가 설치되어 있지 않습니다. 먼저 설치하세요.' -ForegroundColor Yellow
    exit 1
  }
  $updateArgs = @('--update')
  if ($Archive) {
    if (-not (Test-Path -LiteralPath $Archive -PathType Leaf)) {
      Write-Host "압축파일을 찾을 수 없습니다: $Archive" -ForegroundColor Red
      exit 1
    }
    $updateArgs += @('--from-archive', (Resolve-Path -LiteralPath $Archive).Path)
  }
  & $runtimeNode $cliJs @updateArgs
  exit $LASTEXITCODE
}

# 설치
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('brc-install-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
$exitCode = 0
try {
  $archivePath = $null
  if ($Archive) {
    if (-not (Test-Path -LiteralPath $Archive -PathType Leaf)) { throw "압축파일을 찾을 수 없습니다: $Archive" }
    $archivePath = (Resolve-Path -LiteralPath $Archive).Path
  } else {
    $arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
    $asset = "brc-agent-Windows-$arch.tar.gz"
    $baseUrl = "https://github.com/$repo/releases/latest/download"
    $archivePath = Join-Path $tmp $asset
    try {
      Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/$asset" -OutFile $archivePath -ErrorAction Stop
    } catch {
      $statusCode = $null
      try {
        if ($_.Exception.Response) { $statusCode = [int]$_.Exception.Response.StatusCode }
      } catch { }
      if ($statusCode -eq 404) {
        throw '아직 공개 릴리스가 게시되지 않았습니다. GitHub Actions에서 받은 압축파일을 -Archive <경로>로 넘겨 설치하세요.'
      }
      throw '설치 파일을 내려받지 못했습니다. 인터넷 연결을 확인하거나 GitHub Actions에서 받은 압축파일을 -Archive <경로>로 넘겨 설치하세요.'
    }
    $sumsPath = Join-Path $tmp 'SHA256SUMS.txt'
    $hasSums = $false
    try {
      Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath -ErrorAction Stop
      $hasSums = $true
    } catch { }
    if ($hasSums) {
      $expected = $null
      foreach ($line in (Get-Content -LiteralPath $sumsPath)) {
        $matched = [regex]::Match($line, '^([0-9a-fA-F]{64})\s+\*?(.+)$')
        if ($matched.Success -and $matched.Groups[2].Value.Trim() -eq $asset) {
          $expected = $matched.Groups[1].Value.ToLowerInvariant()
          break
        }
      }
      if ($expected) {
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $archivePath).Hash.ToLowerInvariant()
        if ($actual -ne $expected) { throw '압축파일의 SHA-256이 일치하지 않습니다. 다운로드가 손상되었을 수 있습니다.' }
      }
    }
  }

  $extractDir = Join-Path $tmp 'extracted'
  New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
  $extractError = '압축파일을 풀지 못했습니다. 파일이 손상되었거나 올바른 BRC 에이전트 압축파일이 아닙니다.'
  $tarExtracted = $false
  $previousErrorAction = $ErrorActionPreference
  try {
    $ErrorActionPreference = 'Continue'
    & tar.exe -xzf $archivePath -C $extractDir 2>$null
    if ($LASTEXITCODE -eq 0) { $tarExtracted = $true }
  } catch { } finally { $ErrorActionPreference = $previousErrorAction }
  if (-not $tarExtracted) {
    # 표준 Windows 권한(개발자 모드 아님)에서는 tar.exe가 디렉터리 심볼릭 링크를 만들지 못한다.
    # 추출에 필요한 런타임과 도우미 두 파일만 먼저 풀고, 번들 Node 추출기로 전체를 안전하게 푼다.
    if (Test-Path -LiteralPath $extractDir) { Remove-Item -LiteralPath $extractDir -Recurse -Force -ErrorAction SilentlyContinue }
    New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
    $bootstrapDir = Join-Path $tmp 'bootstrap'
    New-Item -ItemType Directory -Path $bootstrapDir -Force | Out-Null
    $bootNode = Join-Path $bootstrapDir 'runtime\node.exe'
    $bootExtractor = Join-Path $bootstrapDir 'tar-extract.mjs'
    $attempts = @(
      @('./runtime/node.exe', './tar-extract.mjs'),
      @('runtime/node.exe', 'tar-extract.mjs')
    )
    foreach ($patterns in $attempts) {
      if ((Test-Path -LiteralPath $bootNode -PathType Leaf) -and (Test-Path -LiteralPath $bootExtractor -PathType Leaf)) { break }
      try {
        $ErrorActionPreference = 'Continue'
        & tar.exe -xzf $archivePath -C $bootstrapDir @patterns 2>$null
      } catch { } finally { $ErrorActionPreference = $previousErrorAction }
    }
    if (-not ((Test-Path -LiteralPath $bootNode -PathType Leaf) -and (Test-Path -LiteralPath $bootExtractor -PathType Leaf))) { throw $extractError }
    & $bootNode $bootExtractor $archivePath $extractDir
    if ($LASTEXITCODE -ne 0) { throw $extractError }
  }

  $srcDir = $extractDir
  $srcNode = Join-Path $srcDir 'runtime\node.exe'
  if (-not (Test-Path -LiteralPath $srcNode -PathType Leaf)) {
    $found = Get-ChildItem -LiteralPath $extractDir -Directory | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'runtime\node.exe') } | Select-Object -First 1
    if ($found) {
      $srcDir = $found.FullName
      $srcNode = Join-Path $srcDir 'runtime\node.exe'
    }
  }
  $srcCli = Join-Path $srcDir 'dist\cli.js'
  if (-not (Test-Path -LiteralPath $srcNode -PathType Leaf) -or -not (Test-Path -LiteralPath $srcCli -PathType Leaf)) {
    throw '압축파일에서 BRC 에이전트를 찾지 못했습니다. 올바른 에이전트 압축파일인지 확인하세요.'
  }
  $restore = Join-Path $srcDir 'restore-windows-agent-links.mjs'
  if (Test-Path -LiteralPath $restore -PathType Leaf) {
    & $srcNode $restore
    if ($LASTEXITCODE -ne 0) { throw '패키지 파일 연결을 준비하지 못했습니다. 압축파일이 손상되었을 수 있습니다.' }
  }

  $installArgs = @('--install')
  if ($Relay) { $installArgs += @('--relay', $Relay) }
  if ($Name) { $installArgs += @('--name', $Name) }
  if ($NoBrowser) { $installArgs += '--no-browser' }
  if ($Yes) { $installArgs += '--yes' }
  if ($NonInteractive) { $installArgs += '--non-interactive' }
  & $srcNode $srcCli @installArgs
  $exitCode = $LASTEXITCODE
  # 설치 직후 시스템 트레이를 콘솔 없이 시작한다(이미 실행 중이면 단일 인스턴스 뮤텍스로 중복 실행되지 않는다).
  if ($exitCode -eq 0) {
    $trayLauncher = Join-Path $brcHomeDir 'start-tray.vbs'
    if (Test-Path -LiteralPath $trayLauncher -PathType Leaf) {
      try { Start-Process -FilePath 'wscript.exe' -ArgumentList ('"' + $trayLauncher + '"') -WindowStyle Hidden -ErrorAction SilentlyContinue } catch { }
    }
  }
} catch {
  Write-Host $_.Exception.Message -ForegroundColor Red
  $exitCode = 1
} finally {
  if ($tmp -and (Test-Path -LiteralPath $tmp)) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}
exit $exitCode
