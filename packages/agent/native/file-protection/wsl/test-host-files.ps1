param([Parameter(Mandatory)][ValidateSet('RoundTrip','VerifyOwner')][string]$Phase,
      [Parameter(Mandatory)][string]$Fixture,[Parameter(Mandatory)][string]$Unc)
$ErrorActionPreference='Stop'
# Executed in a bounded child process; a stalled WSL UNC filesystem must
# not stall the Windows runner or block the parent cleanup.
if($Phase -eq 'RoundTrip'){
 if([IO.File]::ReadAllText((Join-Path $Fixture 'cross.txt')) -ne 'linux-to-windows'){throw 'Linux to Windows data path failed'}
 if([IO.File]::ReadAllText((Join-Path $Unc 'public.txt')) -ne 'linux-public'){throw 'Windows to Linux read failed'}
 [IO.File]::WriteAllText((Join-Path $Unc 'cross.txt'),'windows-to-linux')
}else{
 if([IO.File]::ReadAllText((Join-Path $Fixture 'private.txt')) -ne 'windows-private'){throw 'Protected Windows fixture contents changed'}
 if([IO.File]::ReadAllText((Join-Path $Unc 'private.txt')) -ne 'linux-private'){throw 'Protected Linux fixture contents changed'}
 'BRC_WSL2_WINDOWS_OWNER_READ_PASS'
}
