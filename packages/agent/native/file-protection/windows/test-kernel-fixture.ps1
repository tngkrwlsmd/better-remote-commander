# CI-only signed test driver. No boot-policy changes, no production use.
param([Parameter(Mandatory=$true)][string]$Work,
      [Parameter(Mandatory=$true)][string]$Source)
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Disposable GitHub-hosted runner required' }
if ((Confirm-SecureBootUEFI) -ne $false) { throw 'Test runner must already permit test signing' }
$bcd = & bcdedit.exe /enum '{current}'
if (($bcd | Select-String -Pattern '^\s*testsigning\s+Yes\s*$').Count -eq 0) { throw 'Test signing not enabled; no boot settings will be changed' }
$driver=Join-Path $Work 'brc-kernel-fixture.sys'
$inc=Join-Path $Work 'c/Include/10.0.26100.0'
$lib=Join-Path $Work 'c/Lib/10.0.26100.0/km/x64'
foreach($f in @('ntoskrnl.lib','fltmgr.lib')){if(!(Test-Path (Join-Path $lib $f))){throw "Missing WDK library $f"}}
$env:PATH=(Join-Path $env:ProgramFiles 'LLVM/bin')+';'+$env:PATH
& clang-cl.exe /nologo /c /GS- /Zl /kernel /D_AMD64_ /DAMD64 /DNTDDI_VERSION=0x0A000000 /D_WIN32_WINNT=0x0A00 "/I$inc/km" "/I$inc/shared" "/I$inc/km/crt" "/I$inc/ucrt" "$Source/kernel-fixture-driver.c" "/Fo$Work/kernel-fixture-driver.obj"
if($LASTEXITCODE){throw 'Driver compilation failed'}
$vswhere=Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$vs=& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if(!$vs -or $LASTEXITCODE){throw 'Visual C++ unavailable'}
$vcvars=Join-Path $vs 'VC/Auxiliary/Build/vcvars64.bat'
$build=Join-Path $Work 'build-kernel-test.cmd'
@"
@echo off
call "$vcvars" >nul
if errorlevel 1 exit /b 1
link.exe /nologo /kernel /driver /subsystem:native /entry:DriverEntry /machine:x64 /nodefaultlib /integritycheck /dynamicbase /nxcompat /fixed:no /release /align:4096 /filealign:512 /out:"$driver" "$Work/kernel-fixture-driver.obj" "$Work/kernel-scope.obj" "$lib/ntoskrnl.lib" "$lib/fltmgr.lib"
if errorlevel 1 exit /b 1
cl.exe /nologo /std:c11 /W4 /WX /O2 "$Source\kernel-fixture-test.c" /Fo:"$Work\kernel-fixture-test.obj" /Fe:"$Work\kernel-fixture-test.exe" /link advapi32.lib
exit /b %ERRORLEVEL%
"@ | Set-Content -LiteralPath $build -Encoding ascii
& cmd.exe /d /c $build
if($LASTEXITCODE){throw 'Microsoft kernel link or worker compile failed'}
& llvm-readobj.exe --file-headers --sections --coff-basereloc $driver
if($LASTEXITCODE){throw 'Driver PE inspection failed'}
$worker=Join-Path $Work 'kernel-fixture-test.exe'
$tag=[Guid]::NewGuid().ToString('N').Substring(0,12)
$name="BrcKernelFixture$tag"
$fixture=Join-Path $env:RUNNER_TEMP "brc-kernel-fixture-$tag"
$serviceKey="HKLM:\SYSTEM\CurrentControlSet\Services\$name"
$cert=$null;$created=$false;$loaded=$false;$launcher=$null
function Read-FixtureShared([string]$Path){
 $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
 try{
  $reader=[IO.StreamReader]::new($stream)
  try{return $reader.ReadToEnd()}finally{$reader.Dispose()}
 }finally{$stream.Dispose()}
}
try {
 foreach($sub in @('public','private','individual','readonly','no-create','backup','read-denied')){New-Item -ItemType Directory -Path (Join-Path $fixture $sub) -Force|Out-Null}
 foreach($relative in @('public/a.txt','private/a.txt','private/later.txt','individual/keep.txt','individual/other.txt','readonly/old.txt','no-create/old.txt','backup/old.txt','read-denied/old.txt')){[IO.File]::WriteAllText((Join-Path $fixture $relative),'synthetic fixture')}
 [IO.File]::WriteAllText((Join-Path $fixture 'public/mapped.txt'),'mapped-fixture')
 New-Item -ItemType HardLink -Path (Join-Path $fixture 'public/private-alias.txt') -Target (Join-Path $fixture 'private/a.txt')|Out-Null
 New-Item -ItemType HardLink -Path (Join-Path $fixture 'public/keep-alias.txt') -Target (Join-Path $fixture 'individual/keep.txt')|Out-Null
 $plan=Join-Path $Work 'fixture-policy.bin'
 $objectPlan=Join-Path $Work 'fixture-objects.bin'
 & node.exe "$Source/policy-plan.mjs" $fixture $plan $worker $objectPlan
 if($LASTEXITCODE -or !(Test-Path -LiteralPath $plan)){throw 'Web policy compilation failed'}
 $ntName=& $worker --name $fixture
 if($LASTEXITCODE -or !$ntName){throw 'Resolve NT volume path failed'}
 $cert=New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=BRC disposable CI $tag" -CertStoreLocation Cert:\LocalMachine\My -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddDays(1)
 $cer=Join-Path $Work 'fixture-public.cer'
 Export-Certificate -Cert $cert -FilePath $cer|Out-Null
 Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\Root|Out-Null
 Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher|Out-Null
 $signTool=Get-ChildItem (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin') -Filter signtool.exe -Recurse | Where-Object {$_.DirectoryName -like '*\x64'} | Sort-Object FullName -Descending | Select-Object -First 1
 if(!$signTool){throw 'SignTool unavailable'}
 & $signTool.FullName sign /fd SHA256 /sm /s My /sha1 $cert.Thumbprint $driver
 if($LASTEXITCODE){throw 'Test driver signing failed'}
 & sc.exe create $name type= filesys start= demand error= normal binPath= $driver group= 'FSFilter Activity Monitor' depend= FltMgr
 if($LASTEXITCODE){throw 'Fixture service registration failed'}
 $created=$true
 New-ItemProperty -LiteralPath $serviceKey -Name FixtureRoot -PropertyType String -Value $ntName -Force|Out-Null
 New-ItemProperty -LiteralPath $serviceKey -Name FixtureRules -PropertyType Binary -Value ([IO.File]::ReadAllBytes($plan)) -Force|Out-Null
 New-ItemProperty -LiteralPath $serviceKey -Name FixtureObjectRules -PropertyType Binary -Value ([IO.File]::ReadAllBytes($objectPlan)) -Force|Out-Null
 # Dedicated launcher is gated until the filter has registered it.
 $gate=Join-Path $Work "fixture-go-$tag"
 $out=Join-Path $Work "fixture-out-$tag"
 $ready=Join-Path $Work "fixture-ready-$tag"
 $err=Join-Path $Work "fixture-error-$tag"
 $node=(Get-Command node.exe -ErrorAction Stop).Source
 $argsList=@('--launch',('"'+$fixture+'"'),('"'+$gate+'"'),('"'+$ready+'"'),('"'+$node+'"'),('"'+$Source+'/agent-test.mjs"'))
 $launcher=Start-Process -FilePath $worker -ArgumentList $argsList -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
 $deadline=[DateTime]::UtcNow.AddSeconds(30)
 while(!(Test-Path -LiteralPath $ready)){
  if($launcher.HasExited -or [DateTime]::UtcNow -ge $deadline){throw 'Native fixture launcher failed to prepare inherited handles'}
  Start-Sleep -Milliseconds 50
 }
 New-ItemProperty -LiteralPath $serviceKey -Name FixtureLauncherPid -PropertyType DWord -Value $launcher.Id -Force|Out-Null
 foreach($suffix in @('Instances','Parameters\Instances')){
  $instances=Join-Path $serviceKey $suffix
  New-Item -Path $instances -Force|Out-Null
  New-ItemProperty -LiteralPath $instances -Name DefaultInstance -PropertyType String -Value $name -Force|Out-Null
  $instance=Join-Path $instances $name
  New-Item -Path $instance -Force|Out-Null
  New-ItemProperty -LiteralPath $instance -Name Altitude -PropertyType String -Value '370123.73' -Force|Out-Null
  New-ItemProperty -LiteralPath $instance -Name Flags -PropertyType DWord -Value 0 -Force|Out-Null
 }
 $loadStart=Get-Date
 & fltmc.exe load $name
 $loadCode=$LASTEXITCODE
 if($loadCode){
  $record=Get-ItemProperty -LiteralPath $serviceKey
  if($null -ne $record.FixtureDriverStage){
   "BRC_DRIVER_ENTRY_STAGE=$($record.FixtureDriverStage) STATUS=0x$('{0:X8}' -f [uint32]$record.FixtureDriverStatus)"
  }else{'BRC_DRIVER_ENTRY_NOT_OBSERVED'}
  foreach($log in @('System','Microsoft-Windows-CodeIntegrity/Operational')){
   Get-WinEvent -FilterHashtable @{LogName=$log;StartTime=$loadStart.AddSeconds(-2)} -ErrorAction SilentlyContinue |
    Where-Object {$_.Message -match [regex]::Escape($name) -or $_.Message -match 'brc-kernel-fixture'} |
    Select-Object -First 8 Id,ProviderName,Message | Format-List
  }
  throw "Actual fixture minifilter load failed: $loadCode"
 }
 $loaded=$true
 & fltmc.exe instances -f $name
 if($LASTEXITCODE){throw 'Filter instance check failed'}
 # The PowerShell launcher itself is ordinary. Only its subsequently created
 # children are scoped. These checks use the same owner and same NTFS ACLs.
 if((Read-FixtureShared (Join-Path $fixture 'private/a.txt')) -ne 'synthetic fixture'){throw 'Owner precondition failed'}
 New-Item -ItemType HardLink -Path (Join-Path $fixture 'public/later-alias.txt') -Target (Join-Path $fixture 'private/later.txt')|Out-Null
 Move-Item -LiteralPath (Join-Path $fixture 'individual/keep.txt') -Destination (Join-Path $fixture 'public/owner-moved.txt')
 [IO.File]::WriteAllText((Join-Path $fixture 'individual/keep.txt'),'replacement')
 New-Item -ItemType File -Path $gate|Out-Null
 $drainReady=Join-Path $fixture 'public/drain-ready'
 $deadline=[DateTime]::UtcNow.AddSeconds(120)
 while(!(Test-Path -LiteralPath $drainReady)){
  if($launcher.HasExited -or [DateTime]::UtcNow -ge $deadline){
   if(Test-Path -LiteralPath $out){Get-Content -LiteralPath $out}
   if(Test-Path -LiteralPath $err){Get-Content -LiteralPath $err}
   throw 'Restricted mapping and lifecycle fixture did not reach gate'
  }
  Start-Sleep -Milliseconds 50
 }
 # Verify the registered instance exists on the exact fixture volume before
 # trying explicit teardown. A missing instance must not count as refusal.
 $volume=[IO.Path]::GetPathRoot($fixture).TrimEnd('\')
 $before=& fltmc.exe instances -f $name
 if($LASTEXITCODE -or !($before -match [regex]::Escape($volume))){throw 'Fixture volume instance missing'}
 & fltmc.exe detach $name $volume
 if(!$LASTEXITCODE){throw 'Explicit detach succeeded while worker active'}
 & fltmc.exe unload $name
 if(!$LASTEXITCODE){$loaded=$false;throw 'Explicit unload succeeded while worker active'}
 $after=& fltmc.exe instances -f $name
 if($LASTEXITCODE -or !($after -match [regex]::Escape($volume))){throw 'Filter instance did not survive removal request'}
 'BRC_WINDOWS_ACTIVE_FILTER_REMOVAL_REFUSED'
 New-Item -ItemType File -Path (Join-Path $fixture 'public/drain-release')|Out-Null
 if(!$launcher.WaitForExit(180000)){throw 'Fixture launcher timed out'}
 $code=$launcher.ExitCode
 $result=Get-Content -LiteralPath $out
 $result
 if(Test-Path -LiteralPath $err){Get-Content -LiteralPath $err}
 if($code -ne 0 -or $result -notcontains 'BRC_WINDOWS_KERNEL_FIXTURE_PASS 53/53'){throw 'Real kernel fixture test failed'}
 if((Read-FixtureShared (Join-Path $fixture 'private/a.txt')) -ne 'synthetic fixture'){throw 'Owner access or contents changed'}
 if($result -notcontains 'BRC_WINDOWS_NATIVE_AGENT_PASS 6'){throw 'Real BRC integration failed'}
 if((Read-FixtureShared (Join-Path $fixture 'public/mapped.txt')) -ne 'Mapped-fixture'){throw 'Mapped write did not persist'}
 'BRC_WINDOWS_MAPPED_WRITE_PERSISTED'
 if($result -notcontains 'BRC_WINDOWS_RESTRICTED_WORKER_PASS 15/15' -or $result -notcontains 'BRC_WINDOWS_RESTRICTED_JOB_DRAIN_PASS'){throw 'Restricted worker launch or drain verification failed'}
 'BRC_WINDOWS_KERNEL_OWNER_UNAFFECTED'
}finally{
 if($launcher -and !$launcher.HasExited){Stop-Process -Id $launcher.Id -Force; $launcher.WaitForExit()}
 if($loaded){
  & fltmc.exe unload $name
  if($LASTEXITCODE){throw 'Fixture filter unload failed'}
  $loaded=$false
  $diagnostic=Get-ItemProperty -LiteralPath $serviceKey
  "BRC_WINDOWS_PROBE_DIAGNOSTICS errors=$($diagnostic.FixtureProbeErrors) last=0x$('{0:X8}' -f $diagnostic.FixtureLastProbeStatus) name_errors=$($diagnostic.FixtureNameErrors) last_name=0x$('{0:X8}' -f $diagnostic.FixtureLastNameStatus)"
 }
 if($created){& sc.exe delete $name;if($LASTEXITCODE){throw 'Fixture service cleanup failed'}}
 if($cert){
  foreach($store in @('Root','TrustedPublisher','My')){
   $p="Cert:\LocalMachine\$store\$($cert.Thumbprint)"
   if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force}
  }
 }
 if(Test-Path -LiteralPath $fixture){Remove-Item -LiteralPath $fixture -Recurse -Force}
}
