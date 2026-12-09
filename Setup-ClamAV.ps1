# Run in an elevated 64-bit PowerShell. Supply the extracted, verified ZIP directory.
param([Parameter(Mandatory=$true)][string]$Source)
$ErrorActionPreference = 'Stop'
$engine = Join-Path $env:ProgramFiles 'AndroidSecurityAdvisor\Engines\ClamAV'
$db = Join-Path $env:ProgramData 'AndroidSecurityAdvisor\Security\ClamAV\Database'
foreach ($name in 'clamscan.exe','freshclam.exe') {
    if (!(Test-Path -LiteralPath (Join-Path $Source $name) -PathType Leaf)) { throw "Missing $name in source directory" }
}
New-Item -ItemType Directory -Force -Path $engine,$db | Out-Null
Get-ChildItem -LiteralPath $Source -Force | Copy-Item -Destination $engine -Recurse -Force
# Allow the installing user (not all users) to update shared definitions.
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& icacls.exe $db /grant "*${user}:(OI)(CI)M"
if ($LASTEXITCODE -ne 0) { throw 'Database permissions failed' }
Write-Host "Engine: $engine`nDatabase: $db"
