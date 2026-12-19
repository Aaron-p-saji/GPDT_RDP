# Run on the host with -HostBinary and separately on the guest without it.
# Writes only build details and a checksum to stdout.
[CmdletBinding()]
param([string]$HostBinary)
$ErrorActionPreference = 'Stop'
$version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$report = [ordered]@{
    Edition = $version.EditionID
    Build = "$($version.CurrentBuild).$($version.UBR)"
    Client = (Get-Item "$env:SystemRoot\System32\mstsc.exe").VersionInfo.FileVersion
    Profiles = @((Get-NetConnectionProfile).NetworkCategory | ForEach-Object { $_.ToString() })
}
if ($HostBinary) {
    $report.HostSHA256 = (Get-FileHash -LiteralPath $HostBinary -Algorithm SHA256).Hash
    $report.Signature = (Get-AuthenticodeSignature -LiteralPath $HostBinary).Status.ToString()
}
[pscustomobject]$report | ConvertTo-Json
