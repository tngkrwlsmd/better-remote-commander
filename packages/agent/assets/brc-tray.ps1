# BRC 에이전트 Windows 시스템 트레이(앱 정보·재시작·업데이트·종료).
# 표시에는 버전·기기 이름·연결 상태·릴레이 주소·설치 경로만 사용하며 토큰/키는 표시하지 않는다.
param([string]$InstallDir = '')

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$createdNew = $false
$script:Mutex = New-Object System.Threading.Mutex($true, 'Local\BRC-Agent-Tray', [ref]$createdNew)
if (-not $createdNew) { exit 0 }

try {
  $script:InstallDir = if ($InstallDir) { $InstallDir } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
  $script:HomeDir = if ($env:BRC_HOME) { $env:BRC_HOME } else { Join-Path $env:USERPROFILE '.brc' }
  $script:NodeExe = Join-Path $script:InstallDir 'runtime\node.exe'
  $script:CliJs = Join-Path $script:InstallDir 'dist\cli.js'
  $script:IconPath = Join-Path $script:InstallDir 'brc-agent.ico'
  $script:UpdateResultFile = Join-Path ([IO.Path]::GetTempPath()) 'brc-tray-update-result.txt'
  $script:UpdatePendingFlag = Join-Path ([IO.Path]::GetTempPath()) 'brc-tray-update-pending.flag'
  $script:Busy = $false
  $script:Proc = $null
  $script:OutFile = ''
  $script:ErrFile = ''
  $script:RunnerFile = ''
  $script:ResultFile = ''
  $script:ActionTitle = 'BRC Agent'
  $script:Notify = $null
  $script:Menu = $null
  $script:ItemRestart = $null
  $script:ItemUpdate = $null
  $script:PollTimer = $null
  $script:RefreshTimer = $null

  function Get-PackageVersion {
    foreach ($name in @('brc-package.json', 'package.json')) {
      try {
        $path = Join-Path $script:InstallDir $name
        if (Test-Path -LiteralPath $path -PathType Leaf) {
          $raw = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8)
          $data = $raw | ConvertFrom-Json
          if ($data.version) { return [string]$data.version }
        }
      } catch { }
    }
    return '알 수 없음'
  }
  $script:Version = Get-PackageVersion

  function Get-DeviceInfo {
    $result = @{ Name = $null; RelayUrl = $null }
    try {
      $path = Join-Path $script:HomeDir 'device.json'
      if (Test-Path -LiteralPath $path -PathType Leaf) {
        $raw = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8)
        $data = $raw | ConvertFrom-Json
        if ($data.name) { $result.Name = [string]$data.name }
        if ($data.relayUrl) { $result.RelayUrl = [string]$data.relayUrl }
      }
    } catch { }
    return $result
  }

  function Get-AgentProcessIds {
    $ids = @()
    try {
      $dir = $script:InstallDir.TrimEnd('\').ToLowerInvariant()
      $procs = Get-CimInstance Win32_Process -Filter "Name = 'node.exe'" -ErrorAction SilentlyContinue
      foreach ($p in $procs) {
        $cmd = $p.CommandLine
        if (-not $cmd) { continue }
        $lc = $cmd.ToLowerInvariant()
        if (-not ($lc.Contains($dir) -or $lc.Contains('brc-agent'))) { continue }
        if ($lc -match '--(restart|stop|update|uninstall|install|status|install-service|uninstall-service)(\s|$)') { continue }
        $ids += [int]$p.ProcessId
      }
    } catch { }
    return $ids
  }

  function Test-AgentRunning {
    return (@(Get-AgentProcessIds).Count -gt 0)
  }

  function Get-ConnectionLabel {
    if (Test-AgentRunning) { return '연결됨' }
    return '중지됨'
  }

  function Update-TrayText {
    if ($null -eq $script:Notify) { return }
    if ($script:Busy) { return }
    $text = 'BRC Agent v' + $script:Version + ' - ' + (Get-ConnectionLabel)
    if ($text.Length -gt 63) { $text = $text.Substring(0, 63) }
    $script:Notify.Text = $text
  }

  function Get-TrayIcon {
    try {
      if (Test-Path -LiteralPath $script:IconPath -PathType Leaf) {
        return New-Object -TypeName System.Drawing.Icon -ArgumentList $script:IconPath, 16, 16
      }
    } catch { }
    return [System.Drawing.SystemIcons]::Application
  }

  function Show-AgentInfo {
    $device = Get-DeviceInfo
    $status = Get-ConnectionLabel
    $deviceName = if ($device.Name) { $device.Name } else { '등록 안 됨' }
    $relayUrl = if ($device.RelayUrl) { $device.RelayUrl } else { '등록 안 됨' }
    $nl = [Environment]::NewLine
    $lines = @(
      ('버전: v' + $script:Version),
      ('기기 이름: ' + $deviceName),
      ('연결 상태: ' + $status),
      ('릴레이 주소: ' + $relayUrl),
      ('설치 경로: ' + $script:InstallDir)
    )
    [void][System.Windows.Forms.MessageBox]::Show(($lines -join $nl), 'BRC Agent 앱 정보', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
  }

  function Set-MenuEnabled([bool]$enabled) {
    if ($null -ne $script:ItemRestart) { $script:ItemRestart.Enabled = $enabled }
    if ($null -ne $script:ItemUpdate) { $script:ItemUpdate.Enabled = $enabled }
  }

  function Remove-TempFile([string]$file) {
    if ($file) {
      try { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue } catch { }
    }
  }

  function Read-ResultText([string]$resultFile, [string]$outFile, [string]$errFile) {
    $parts = @()
    if ($resultFile -and (Test-Path -LiteralPath $resultFile -PathType Leaf)) {
      try {
        $text = [IO.File]::ReadAllText($resultFile, [Text.Encoding]::UTF8).Trim()
        if ($text) { $parts += $text }
      } catch { }
      Remove-TempFile $resultFile
    }
    if ($parts.Count -eq 0) {
      foreach ($file in @($outFile, $errFile)) {
        if ($file -and (Test-Path -LiteralPath $file -PathType Leaf)) {
          try {
            $text = [IO.File]::ReadAllText($file, [Text.Encoding]::UTF8).Trim()
            if ($text) { $parts += $text }
          } catch { }
        }
      }
    }
    Remove-TempFile $outFile
    Remove-TempFile $errFile
    return (($parts -join ([Environment]::NewLine)).Trim())
  }

  function Finish-Action([int]$exitCode) {
    $script:Busy = $false
    Set-MenuEnabled $true
    $text = Read-ResultText $script:ResultFile $script:OutFile $script:ErrFile
    if ($script:ResultFile -eq $script:UpdateResultFile) {
      Remove-TempFile $script:UpdatePendingFlag
    }
    if (-not $text) {
      if ($exitCode -eq 0) { $text = '작업을 완료했습니다.' } else { $text = '작업을 완료하지 못했습니다. 잠시 후 다시 시도하세요.' }
    }
    $script:ResultFile = ''
    $script:OutFile = ''
    $script:ErrFile = ''
    Remove-TempFile $script:RunnerFile
    $script:RunnerFile = ''
    Update-TrayText
    $icon = if ($exitCode -eq 0) { [System.Windows.Forms.MessageBoxIcon]::Information } else { [System.Windows.Forms.MessageBoxIcon]::Warning }
    [void][System.Windows.Forms.MessageBox]::Show($text, $script:ActionTitle, [System.Windows.Forms.MessageBoxButtons]::OK, $icon)
  }

  function Start-AgentAction([string]$cliArgs, [string]$title, [string]$pendingText, [bool]$useResultFile) {
    if ($script:Busy) { return }
    if (-not (Test-Path -LiteralPath $script:NodeExe -PathType Leaf) -or -not (Test-Path -LiteralPath $script:CliJs -PathType Leaf)) {
      [void][System.Windows.Forms.MessageBox]::Show('BRC 에이전트 설치 파일을 찾지 못했습니다. 다시 설치하세요.', 'BRC Agent', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
      return
    }
    $script:Busy = $true
    Set-MenuEnabled $false
    $script:ActionTitle = $title
    $script:ResultFile = if ($useResultFile) { $script:UpdateResultFile } else { '' }
    if ($useResultFile) {
      try { Set-Content -LiteralPath $script:UpdatePendingFlag -Value '1' -Encoding ASCII -Force } catch { }
      Remove-TempFile $script:UpdateResultFile
    }
    $stamp = [guid]::NewGuid().ToString('N')
    $script:OutFile = Join-Path ([IO.Path]::GetTempPath()) ('brc-tray-out-' + $stamp + '.txt')
    $script:ErrFile = Join-Path ([IO.Path]::GetTempPath()) ('brc-tray-err-' + $stamp + '.txt')
    $script:Notify.Text = ('BRC Agent v' + $script:Version + ' - ' + $pendingText)
    $previousResultEnv = $env:BRC_TRAY_RESULT_FILE
    try {
      if ($useResultFile) { $env:BRC_TRAY_RESULT_FILE = $script:UpdateResultFile }
      else { Remove-Item Env:BRC_TRAY_RESULT_FILE -ErrorAction SilentlyContinue }
      $runner = $script:NodeExe
      if ($useResultFile) {
        # 업데이트는 설치 폴더를 교체하므로 임시 복사한 실행 파일로 실행해 파일 잠금을 피한다.
        $script:RunnerFile = Join-Path ([IO.Path]::GetTempPath()) ('brc-tray-runner-' + $stamp + '.exe')
        Copy-Item -LiteralPath $script:NodeExe -Destination $script:RunnerFile -Force
        $runner = $script:RunnerFile
      }
      $argString = '"' + $script:CliJs + '" ' + $cliArgs
      $script:Proc = Start-Process -FilePath $runner -ArgumentList $argString -WindowStyle Hidden -PassThru -RedirectStandardOutput $script:OutFile -RedirectStandardError $script:ErrFile
    } catch {
      $script:Busy = $false
      Set-MenuEnabled $true
      Remove-TempFile $script:UpdatePendingFlag
      Remove-TempFile $script:RunnerFile
      $script:RunnerFile = ''
      Update-TrayText
      [void][System.Windows.Forms.MessageBox]::Show('작업을 시작하지 못했습니다.', $title, [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
      return
    } finally {
      if ($null -eq $previousResultEnv) { Remove-Item Env:BRC_TRAY_RESULT_FILE -ErrorAction SilentlyContinue }
      else { $env:BRC_TRAY_RESULT_FILE = $previousResultEnv }
    }
    $script:PollTimer.Start()
  }

  function Start-StopAgent {
    try {
      if (-not $script:Busy -and (Test-Path -LiteralPath $script:NodeExe -PathType Leaf) -and (Test-Path -LiteralPath $script:CliJs -PathType Leaf)) {
        $argString = '"' + $script:CliJs + '" --stop'
        $p = Start-Process -FilePath $script:NodeExe -ArgumentList $argString -WindowStyle Hidden -PassThru
        [void]$p.WaitForExit(8000)
      }
    } catch { }
    try { if ($null -ne $script:Notify) { $script:Notify.Visible = $false; $script:Notify.Dispose() } } catch { }
    [System.Windows.Forms.Application]::Exit()
  }

  $script:Notify = New-Object System.Windows.Forms.NotifyIcon
  $script:Notify.Icon = Get-TrayIcon
  $script:Notify.Visible = $true

  $script:Menu = New-Object System.Windows.Forms.ContextMenuStrip
  $script:ItemInfo = $script:Menu.Items.Add('앱 정보')
  $script:ItemRestart = $script:Menu.Items.Add('재시작')
  $script:ItemUpdate = $script:Menu.Items.Add('업데이트 확인 및 적용')
  [void]$script:Menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
  $script:ItemExit = $script:Menu.Items.Add('종료')
  $script:ItemInfo.Add_Click({ Show-AgentInfo })
  $script:ItemRestart.Add_Click({ Start-AgentAction '--restart' 'BRC 에이전트 재시작' '재시작 중...' $false })
  $script:ItemUpdate.Add_Click({ Start-AgentAction '--update' 'BRC 에이전트 업데이트' '업데이트 확인 중...' $true })
  $script:ItemExit.Add_Click({ Start-StopAgent })
  $script:Menu.Add_Opening({ Update-TrayText })
  $script:Notify.ContextMenuStrip = $script:Menu
  $script:Notify.Add_DoubleClick({ Show-AgentInfo })

  $script:PollTimer = New-Object System.Windows.Forms.Timer
  $script:PollTimer.Interval = 400
  $script:PollTimer.Add_Tick({
    if ($null -eq $script:Proc) { $script:PollTimer.Stop(); return }
    try {
      if ($script:Proc.HasExited) {
        $script:PollTimer.Stop()
        $code = $script:Proc.ExitCode
        $script:Proc = $null
        Finish-Action $code
      }
    } catch {
      $script:PollTimer.Stop()
      $script:Proc = $null
      Finish-Action 1
    }
  })

  $script:RefreshTimer = New-Object System.Windows.Forms.Timer
  $script:RefreshTimer.Interval = 15000
  $script:RefreshTimer.Add_Tick({ Update-TrayText })

  Update-TrayText
  $script:RefreshTimer.Start()

  # 업데이트 중 이전 트레이가 종료되고 새 트레이가 시작된 경우 결과 파일을 잠시 기다렸다가 표시한다.
  if (Test-Path -LiteralPath $script:UpdatePendingFlag -PathType Leaf) {
    $script:ResultWaitElapsed = 0
    $script:ResultWaitTimer = New-Object System.Windows.Forms.Timer
    $script:ResultWaitTimer.Interval = 250
    $script:ResultWaitTimer.Add_Tick({
      $script:ResultWaitElapsed += 250
      if (Test-Path -LiteralPath $script:UpdateResultFile -PathType Leaf) {
        $script:ResultWaitTimer.Stop()
        $text = Read-ResultText $script:UpdateResultFile '' ''
        Remove-TempFile $script:UpdatePendingFlag
        if ($text) {
          [void][System.Windows.Forms.MessageBox]::Show($text, 'BRC 에이전트 업데이트', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
        }
      } elseif ($script:ResultWaitElapsed -ge 15000) {
        $script:ResultWaitTimer.Stop()
        Remove-TempFile $script:UpdatePendingFlag
      }
    })
    $script:ResultWaitTimer.Start()
  }

  [System.Windows.Forms.Application]::Run()
} finally {
  try { if ($null -ne $script:Notify) { $script:Notify.Visible = $false; $script:Notify.Dispose() } } catch { }
  try { if ($null -ne $script:Mutex) { $script:Mutex.ReleaseMutex() } } catch { }
  try { if ($null -ne $script:Mutex) { $script:Mutex.Dispose() } } catch { }
}
