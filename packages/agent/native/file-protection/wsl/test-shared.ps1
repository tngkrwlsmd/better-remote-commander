# Actual WSL2 runner only. No user device or host boot policy changes.
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Disposable hosted runner required'}
. "$PSScriptRoot/bounded-process.ps1"
$wsl=Join-Path $env:SystemRoot 'System32/wsl.exe'
$curl=Join-Path $env:SystemRoot 'System32/curl.exe'
foreach($binary in @($wsl,$curl)){if(!(Test-Path -LiteralPath $binary -PathType Leaf)){throw "Required Windows executable missing: $binary"}}
$pwsh=(Get-Process -Id $PID).Path
$tag=[Guid]::NewGuid().ToString('N').Substring(0,12)
$distro="BrcWslFixture$tag"
$work=Join-Path $env:RUNNER_TEMP "brc-wsl-runner-$tag"
$fixture=Join-Path $env:RUNNER_TEMP "brc-wsl-fixture-$tag"
$linux="/tmp/brc-wsl-fixture-$tag"
$rootfs=Join-Path $work 'rootfs.tar.gz'
$importAttempted=$false
$installed=$false
function Invoke-Wsl([string]$Stage,[string[]]$Arguments,[int]$Timeout=30){
 Invoke-BrcChecked -Stage $Stage -Executable $wsl -Arguments $Arguments -TimeoutSeconds $Timeout
}
function Invoke-HostFiles([string]$Phase,[string]$Unc){
 Invoke-BrcChecked -Stage "windows-$Phase" -Executable $pwsh -Arguments @('-NoProfile','-NonInteractive','-File',(Join-Path $PSScriptRoot 'test-host-files.ps1'),'-Phase',$Phase,'-Fixture',$fixture,'-Unc',$Unc) -TimeoutSeconds 45
}
try{
 New-Item -ItemType Directory -Path $work,$fixture -Force|Out-Null
 Invoke-Wsl 'version' @('--version') | Write-Host
 Invoke-Wsl 'status' @('--status') | Write-Host
 Invoke-BrcChecked -Stage 'rootfs-download' -Executable $curl -Arguments @('--fail','--silent','--show-error','--location','--max-time','180','https://cloud-images.ubuntu.com/wsl/releases/noble/20240423/ubuntu-noble-wsl-amd64-24.04lts.rootfs.tar.gz','--output',$rootfs) -TimeoutSeconds 190 | Write-Host
 if((Get-FileHash -LiteralPath $rootfs -Algorithm SHA256).Hash.ToLowerInvariant() -ne '2a790896740b14d637dbdc583cce1ba081ac53b9e9cdb46dc09a2f73abbd9934'){throw 'Pinned Ubuntu rootfs hash mismatch'}
 'BRC_WSL2_ROOTFS_HASH_PASS'
 $install=Join-Path $work 'distro'
 New-Item -ItemType Directory -Path $install|Out-Null
 $importAttempted=$true
 Invoke-Wsl 'import-v2' @('--import',$distro,$install,$rootfs,'--version','2') 120 | Write-Host
 $installed=$true
 $prefix=@('-d',$distro,'-u','root','--exec')
 $kernel=(Invoke-Wsl 'boot-kernel' ($prefix+@('/bin/uname','-r')) 90).Trim()
 if($kernel -notmatch 'WSL2'){throw 'Actual WSL2 kernel not verified'}
 "BRC_WSL2_KERNEL $kernel"
 $win=(Invoke-Wsl 'windows-fixture-path' ($prefix+@('/usr/bin/wslpath','-a','-u',$fixture))).Trim()
 $src=(Invoke-Wsl 'source-path' ($prefix+@('/usr/bin/wslpath','-a','-u',(Join-Path $env:GITHUB_WORKSPACE 'packages/agent/native/file-protection/wsl')))).Trim()
 [IO.File]::WriteAllText((Join-Path $fixture 'public.txt'),'windows-public')
 [IO.File]::WriteAllText((Join-Path $fixture 'private.txt'),'windows-private')
 Invoke-Wsl 'linux-fixture' ($prefix+@('/bin/sh','-c','set -eu; mkdir -m 777 "$1"; printf linux-public > "$1/public.txt"; printf linux-private > "$1/private.txt"; chmod 666 "$1/"*.txt; test "$(cat "$2/public.txt")" = windows-public; test "$(cat "$2/private.txt")" = windows-private; printf linux-to-windows > "$2/cross.txt"','sh',$linux,$win)) | Write-Host
 $unc="\\wsl.localhost\$distro\tmp\brc-wsl-fixture-$tag"
 Invoke-HostFiles 'RoundTrip' $unc | Write-Host
 $cross=(Invoke-Wsl 'linux-verify-roundtrip' ($prefix+@('/bin/cat',"$linux/cross.txt"))).Trim()
 if($cross -ne 'windows-to-linux'){throw 'Windows to Linux write failed'}
 'BRC_WSL2_BIDIRECTIONAL_DATA_PATH_PASS'
 Invoke-Wsl 'native-kernel-enforcement' ($prefix+@('/bin/sh',"$src/test-native.sh",$src,"$win/public.txt","$win/private.txt","$linux/public.txt","$linux/private.txt")) 480 | Write-Host
 Invoke-HostFiles 'VerifyOwner' $unc | Write-Host
 Invoke-BrcChecked -Stage 'windows-distinct-account-boundary' -Executable $pwsh -Arguments @('-NoProfile','-NonInteractive','-File',(Join-Path $PSScriptRoot 'test-windows-account.ps1'),'-Unc',$unc) -TimeoutSeconds 120 | Write-Host
}finally{
 # An import can be interrupted after registering the distro but before
 # returning. Attempt cleanup for that exact unique name even on failure.
 $clean=$true
 if($importAttempted){
  try{
   if($installed){
    Invoke-Wsl 'terminate-fixture' @('--terminate',$distro) 30 | Write-Host
   }
  }catch{
   Write-Warning "Fixture termination failed: $($_.Exception.Message)"
  }
  try{
   Invoke-Wsl 'unregister-fixture' @('--unregister',$distro) 45 | Write-Host
  }catch{
   # Failed imports may never have registered anything; check rather than
   # assuming a failed unregister meant cleanup or removing live data.
   try{
    $list=Invoke-BrcProcess -Executable $wsl -Arguments @('--list','--quiet') -TimeoutSeconds 30
    if($list.TimedOut -or $list.ExitCode -ne 0 -or ($list.StdOut -split '\r?\n' | ForEach-Object {$_.Trim()}) -contains $distro){$clean=$false}
   }catch{$clean=$false}
   if($installed){$clean=$false}
  }
 }
 if($clean){
  foreach($p in @($fixture,$work)){if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Recurse -Force}}
  'BRC_WSL2_FIXTURE_CLEANUP_PASS'
 }else{throw 'Disposable distro cleanup could not be verified'}
}
