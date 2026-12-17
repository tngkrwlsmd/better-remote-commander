# PowerShell 7 on a disposable Windows CI host.
function Invoke-BrcProcess {
 param([Parameter(Mandatory)][string]$Executable,[string[]]$Arguments=@(),
       [ValidateRange(1,900)][int]$TimeoutSeconds=30)
 $info=[Diagnostics.ProcessStartInfo]::new()
 $info.FileName=$Executable
 $info.UseShellExecute=$false
 $info.RedirectStandardOutput=$true
 $info.RedirectStandardError=$true
 $info.CreateNoWindow=$true
 $info.StandardOutputEncoding=[Text.Encoding]::UTF8
 $info.StandardErrorEncoding=[Text.Encoding]::UTF8
 foreach($arg in $Arguments){$info.ArgumentList.Add($arg)}
 $process=[Diagnostics.Process]::new()
 $process.StartInfo=$info
 try{
  if(!$process.Start()){throw 'Child process did not start'}
  # Read both pipes asynchronously before waiting: a full pipe must not
  # deadlock a child or prevent the caller's timeout from firing.
  $stdout=$process.StandardOutput.ReadToEndAsync()
  $stderr=$process.StandardError.ReadToEndAsync()
  $timedOut=!$process.WaitForExit($TimeoutSeconds*1000)
  if($timedOut){
   try{$process.Kill($true)}catch{if(!$process.HasExited){throw}}
   if(!$process.WaitForExit(5000)){throw 'Timed-out child did not terminate'}
  }
  if(![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout,$stderr),5000)){
   throw 'Child output pipes did not close'
  }
  # Some wsl.exe host diagnostics are UTF-16LE even on a UTF-8 console.
  # Actual Linux fixture paths and the machine-readable markers are ASCII.
  [pscustomobject]@{
   ExitCode=$process.ExitCode
   TimedOut=$timedOut
   StdOut=$stdout.Result.Replace([string][char]0,'').TrimStart([char]0xFEFF)
   StdErr=$stderr.Result.Replace([string][char]0,'').TrimStart([char]0xFEFF)
  }
 }finally{$process.Dispose()}
}
function Invoke-BrcChecked {
 param([Parameter(Mandatory)][string]$Stage,
       [Parameter(Mandatory)][string]$Executable,[string[]]$Arguments=@(),
       [ValidateRange(1,900)][int]$TimeoutSeconds=30)
 Write-Host "BRC_WSL2_STAGE_START $Stage (limit $TimeoutSeconds s)"
 try{
  $result=Invoke-BrcProcess -Executable $Executable -Arguments $Arguments -TimeoutSeconds $TimeoutSeconds
  if($result.StdErr){Write-Host $result.StdErr}
  if($result.TimedOut -or $result.ExitCode -ne 0){
   if($result.StdOut){Write-Host $result.StdOut}
   if($result.TimedOut){throw "$Stage exceeded $TimeoutSeconds seconds"}
   throw "$Stage failed (exit $($result.ExitCode))"
  }
  Write-Host "BRC_WSL2_STAGE_PASS $Stage"
  return $result.StdOut
 }catch{
  Write-Host "BRC_WSL2_STAGE_FAIL $Stage : $($_.Exception.Message)"
  throw
 }
}
