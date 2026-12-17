# Actual WSL2 runner only. No user device or host boot policy changes.
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Disposable hosted runner required'}
$tag=[Guid]::NewGuid().ToString('N').Substring(0,12)
$distro="BrcWslFixture$tag"
$work=Join-Path $env:RUNNER_TEMP "brc-wsl-runner-$tag"
$fixture=Join-Path $env:RUNNER_TEMP "brc-wsl-fixture-$tag"
$linux="/tmp/brc-wsl-fixture-$tag"
$rootfs=Join-Path $work 'rootfs.tar.gz'
$installed=$false
function Invoke-Wsl([string[]]$Arguments){
 $lines=& wsl.exe @Arguments
 $rc=$LASTEXITCODE
 if($rc -ne 0){$lines|Write-Host;throw "WSL command failed (exit $rc)"}
 return ($lines|ForEach-Object{([string]$_).Replace([string][char]0,'')})
}
try{
 New-Item -ItemType Directory -Path $work,$fixture -Force|Out-Null
 & wsl.exe --version
 & wsl.exe --list --verbose
 Invoke-WebRequest -Uri 'https://cloud-images.ubuntu.com/wsl/releases/noble/20240423/ubuntu-noble-wsl-amd64-24.04lts.rootfs.tar.gz' -OutFile $rootfs -TimeoutSec 180
 if((Get-FileHash -LiteralPath $rootfs -Algorithm SHA256).Hash.ToLowerInvariant() -ne '2a790896740b14d637dbdc583cce1ba081ac53b9e9cdb46dc09a2f73abbd9934'){throw 'Pinned Ubuntu rootfs hash mismatch'}
 $install=Join-Path $work 'distro'
 New-Item -ItemType Directory -Path $install|Out-Null
 & wsl.exe --import $distro $install $rootfs --version 2
 if($LASTEXITCODE -ne 0){throw "Actual WSL2 import failed ($LASTEXITCODE); no WSL1 substitute"}
 $installed=$true
 $prefix=@('-d',$distro,'-u','root','--exec')
 $kernel=Invoke-Wsl ($prefix+@('/bin/uname','-r'))
 if(($kernel -join '') -notmatch 'WSL2'){throw 'Actual WSL2 kernel not verified'}
 "BRC_WSL2_KERNEL $kernel"
 $win=(Invoke-Wsl ($prefix+@('/usr/bin/wslpath','-a','-u',$fixture)) -join '').Trim()
 $src=(Invoke-Wsl ($prefix+@('/usr/bin/wslpath','-a','-u',(Join-Path $env:GITHUB_WORKSPACE 'packages/agent/native/file-protection/wsl'))) -join '').Trim()
 [IO.File]::WriteAllText((Join-Path $fixture 'public.txt'),'windows-public')
 [IO.File]::WriteAllText((Join-Path $fixture 'private.txt'),'windows-private')
 Invoke-Wsl ($prefix+@('/bin/sh','-c','set -eu; mkdir -m 777 "$1"; printf linux-public > "$1/public.txt"; printf linux-private > "$1/private.txt"; chmod 666 "$1/"*.txt; test "$(cat "$2/public.txt")" = windows-public; test "$(cat "$2/private.txt")" = windows-private; printf linux-to-windows > "$2/cross.txt"','sh',$linux,$win))
 if([IO.File]::ReadAllText((Join-Path $fixture 'cross.txt')) -ne 'linux-to-windows'){throw 'Linux to Windows data path failed'}
 $unc="\\wsl.localhost\$distro\tmp\brc-wsl-fixture-$tag"
 if([IO.File]::ReadAllText((Join-Path $unc 'public.txt')) -ne 'linux-public'){throw 'Windows to Linux read failed'}
 [IO.File]::WriteAllText((Join-Path $unc 'cross.txt'),'windows-to-linux')
 $cross=Invoke-Wsl ($prefix+@('/bin/cat',"$linux/cross.txt"))
 if(($cross -join '') -ne 'windows-to-linux'){throw 'Windows to Linux write failed'}
 'BRC_WSL2_BIDIRECTIONAL_DATA_PATH_PASS'
 Invoke-Wsl ($prefix+@('/bin/sh',"$src/test-native.sh",$src,"$win/public.txt","$win/private.txt","$linux/public.txt","$linux/private.txt"))
 if([IO.File]::ReadAllText((Join-Path $fixture 'private.txt')) -ne 'windows-private'){throw 'Protected fixture contents changed'}
 if([IO.File]::ReadAllText((Join-Path $unc 'private.txt')) -ne 'linux-private'){throw 'Linux fixture contents changed'}
 'BRC_WSL2_WINDOWS_OWNER_READ_PASS'
}finally{
 if($installed){
  & wsl.exe --terminate $distro
  & wsl.exe --unregister $distro
  if($LASTEXITCODE -ne 0){throw 'Disposable distro cleanup failed'}
 }
 foreach($p in @($fixture,$work)){if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Recurse -Force}}
}
