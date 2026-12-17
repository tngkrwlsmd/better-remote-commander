$ErrorActionPreference='Stop'
. "$PSScriptRoot/bounded-process.ps1"
$exe=(Get-Process -Id $PID).Path
function Invoke-TestChild([string]$Code,[int]$Timeout){
 $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Code))
 Invoke-BrcProcess -Executable $exe -Arguments @('-NoProfile','-NonInteractive','-EncodedCommand',$encoded) -TimeoutSeconds $Timeout
}
$r=Invoke-TestChild 'Write-Output "expected output"; [Console]::Error.WriteLine("expected error"); exit 17' 20
if($r.TimedOut -or $r.ExitCode -ne 17 -or $r.StdOut -notmatch 'expected output' -or $r.StdErr -notmatch 'expected error'){throw 'Output or exit-code handling failed'}
$r=Invoke-TestChild '[Console]::WriteLine("before wait"); Start-Sleep -Seconds 60' 5
if(!$r.TimedOut){throw 'Child timeout was not enforced'}
# Test a child with enough output to fill both ordinary anonymous pipes.
$r=Invoke-TestChild '1..5000 | ForEach-Object { [Console]::WriteLine("stdout"); [Console]::Error.WriteLine("stderr") }; exit 0' 20
if($r.TimedOut -or $r.ExitCode -ne 0 -or ($r.StdOut -split 'stdout').Count -ne 5001 -or ($r.StdErr -split 'stderr').Count -ne 5001){throw 'Concurrent pipe drain failed'}
'BRC_WSL2_BOUNDED_PROCESS_PASS'
