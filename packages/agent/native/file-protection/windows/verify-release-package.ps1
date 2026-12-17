# Local, read-only release acceptance gate. This never generates a
# certificate, changes test-signing/Secure Boot, registers or loads a driver.
# The trusted release manifest must come from the actual approved build.
param([Parameter(Mandatory=$true)][string]$Manifest,
      [Parameter(Mandatory=$true)][string]$Package,
      [Parameter(Mandatory=$true)][string]$SignTool)
$ErrorActionPreference='Stop'
$manifestPath=(Get-Item -LiteralPath $Manifest -ErrorAction Stop)
if($manifestPath.Length -gt 65536){throw 'Manifest too large'}
$doc=Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json
if($doc.version -ne 1 -or $doc.target -ne 'production-native-protection' -or $doc.kernelVerified -ne $true){throw 'Not an approved production driver manifest'}
$dir=(Get-Item -LiteralPath $Package -ErrorAction Stop)
if(!$dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Untrusted package directory'}
$paths=@{}
foreach($kind in @('driver','inf','catalog')){
 $item=$doc.$kind
 if(!$item -or $item.name -notmatch '^[A-Za-z0-9_.-]+$' -or $item.name -match '(?i)fixture|testsign' -or $item.sha256 -notmatch '^[0-9a-fA-F]{64}$'){throw "Invalid $kind manifest"}
 $file=Get-Item -LiteralPath (Join-Path $dir.FullName $item.name)
 if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw "Unsafe $kind artifact"}
 $extension=@{driver='.sys';inf='.inf';catalog='.cat'}[$kind]
 if($file.Extension -ne $extension){throw "Incorrect $kind extension"}
 if((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne $item.sha256){throw "$kind digest mismatch"}
 $paths[$kind]=$file.FullName
}
# Reject the known development-only registry contract even if renamed.
$binary=[IO.File]::ReadAllBytes($paths.driver)
$wide=[Text.Encoding]::Unicode.GetString($binary)
if($wide -match 'FixtureRoot|FixtureLauncherPid|brc-kernel-fixture'){throw 'Development-only minifilter cannot be released'}
$inf=Get-Content -LiteralPath $paths.inf -Raw
if($inf -match '(?i)fixture|testsign' -or $inf -notmatch '(?im)^\s*CatalogFile\s*='){throw 'Invalid production INF'}
# Catalog-based kernel policy and membership checks; a local test
# signature or merely a valid generic Authenticode signature is not enough.
$sig=Get-AuthenticodeSignature -LiteralPath $paths.catalog
if($sig.Status -ne 'Valid' -or !$sig.SignerCertificate -or
   $sig.SignerCertificate.Subject -notmatch '(?i)Microsoft Windows Hardware Compatibility Publisher|Microsoft Windows') {
 throw 'Microsoft production catalog signing not verified'
}
foreach($artifact in @($paths.driver,$paths.inf)){
 & $SignTool verify /kp /v /c $paths.catalog $artifact
 if($LASTEXITCODE){throw 'Kernel signing or catalog membership failed'}
}
'BRC_PRODUCTION_DRIVER_PACKAGE_VERIFIED'
