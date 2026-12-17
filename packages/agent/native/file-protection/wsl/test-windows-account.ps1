# Actual Windows-account boundary, only on the disposable hosted WSL2 runner.
# This deliberately does NOT claim selective UNC policy enforcement.
param([Parameter(Mandatory=$true)][string]$Unc,
      [string]$Work,
      [string]$ExpectedSid,
      [switch]$Worker)
$ErrorActionPreference='Stop'
if($Worker){
 if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne $ExpectedSid){throw 'Incorrect worker account'}
 if([IO.File]::ReadAllText((Join-Path $Work 'ordinary.txt')) -ne 'ordinary-windows-account-fixture'){throw 'Ordinary NTFS read failed'}
 [IO.File]::WriteAllText((Join-Path $Work 'ordinary-written.txt'),'ordinary-write')
 foreach($name in @('public.txt','private.txt')){
  $allowed=$false
  try{$null=[IO.File]::ReadAllText(([IO.Path]::Combine($Unc,$name)));$allowed=$true}
  catch [System.IO.IOException]{} catch [System.UnauthorizedAccessException]{}
  if($allowed){throw 'Separate Windows worker unexpectedly reached the owner WSL distribution'}
 }
 [IO.File]::WriteAllText((Join-Path $Work 'worker-result.txt'),'BRC_WSL2_SEPARATE_WINDOWS_ACCOUNT_BOUNDARY_PASS')
 exit 0
}
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Disposable hosted runner required'}
$tag=[Guid]::NewGuid().ToString('N').Substring(0,10)
$name="brcwsl$tag"
$workRoot=Join-Path $env:PUBLIC "brc-wsl-account-$tag"
$user=$null;$proc=$null
try{
 if([IO.File]::ReadAllText((Join-Path $Unc 'public.txt')) -ne 'linux-public'){throw 'Owner UNC path unavailable'}
 if([IO.File]::ReadAllText((Join-Path $Unc 'private.txt')) -ne 'linux-private'){throw 'Owner private UNC path unavailable'}
 New-Item -ItemType Directory -Path $workRoot|Out-Null
 $password=ConvertTo-SecureString (([Guid]::NewGuid().ToString('N'))+'qA9!') -AsPlainText -Force
 $user=New-LocalUser -Name $name -Password $password -AccountNeverExpires -PasswordNeverExpires -Description 'Disposable BRC WSL scope fixture'
 $sid=$user.SID.Value
 if($sid -eq [Security.Principal.WindowsIdentity]::GetCurrent().User.Value){throw 'Worker is not a distinct account'}
 & icacls.exe $workRoot /grant ("*"+$sid+":(OI)(CI)M") | Out-Null
 if($LASTEXITCODE){throw 'Fixture ACL setup failed'}
 [IO.File]::WriteAllText((Join-Path $workRoot 'ordinary.txt'),'ordinary-windows-account-fixture')
 $script=Join-Path $workRoot 'worker.ps1'
 Copy-Item -LiteralPath $PSCommandPath -Destination $script
 $credential=[PSCredential]::new("$env:COMPUTERNAME\$name",$password)
 $windowsPowerShell=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $argsList=@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',('"'+$script+'"'),
             '-Worker','-Unc',('"'+$Unc+'"'),'-Work',('"'+$workRoot+'"'),'-ExpectedSid',$sid)
 $proc=Start-Process -FilePath $windowsPowerShell -ArgumentList $argsList -Credential $credential -LoadUserProfile -WorkingDirectory $workRoot -PassThru
 if(!$proc.WaitForExit(60000)){throw 'Separate Windows worker timed out'}
 if($proc.ExitCode -ne 0){throw "Separate Windows worker failed: $($proc.ExitCode)"}
 if([IO.File]::ReadAllText((Join-Path $workRoot 'worker-result.txt')) -ne 'BRC_WSL2_SEPARATE_WINDOWS_ACCOUNT_BOUNDARY_PASS'){throw 'Worker evidence missing'}
 if([IO.File]::ReadAllText((Join-Path $workRoot 'ordinary-written.txt')) -ne 'ordinary-write'){throw 'Ordinary NTFS write failed'}
 if([IO.File]::ReadAllText((Join-Path $Unc 'private.txt')) -ne 'linux-private'){throw 'Owner WSL access changed'}
 'BRC_WSL2_SEPARATE_WINDOWS_ACCOUNT_BOUNDARY_PASS'
}finally{
 if($proc -and !$proc.HasExited){$proc.Kill();if(!$proc.WaitForExit(10000)){throw 'Worker process cleanup failed'}}
 if($user){
  $profile=Get-CimInstance Win32_UserProfile -Filter ("SID='"+$user.SID.Value+"'")
  $until=[DateTime]::UtcNow.AddSeconds(10)
  while($profile -and $profile.Loaded -and [DateTime]::UtcNow -lt $until){
   Start-Sleep -Milliseconds 200
   $profile=Get-CimInstance Win32_UserProfile -Filter ("SID='"+$user.SID.Value+"'")
  }
  if($profile){
   if($profile.Loaded){throw 'Disposable worker profile still loaded'}
   $profile | Remove-CimInstance
  }
  Remove-LocalUser -SID $user.SID
  if(Get-LocalUser -SID $user.SID -ErrorAction SilentlyContinue){throw 'Disposable worker account remained'}
 }
 if(Test-Path -LiteralPath $workRoot){Remove-Item -LiteralPath $workRoot -Recurse -Force}
}
