# Run with Windows PowerShell as the account that will start GPDT.
# Supply an existing PEM chain, unencrypted DER PKCS#8 key and a new private folder.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Chain,
    [Parameter(Mandatory)][string]$KeyDer,
    [Parameter(Mandatory)][string]$Destination,
    [Parameter(Mandatory)][ipaddress]$Address,
    [ValidateRange(1024,65535)][int]$Port = 3390
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$ip = $Address.IPAddressToString
if ($ip -notmatch '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)') { throw 'Use a private IPv4 address.' }
if (Test-Path -LiteralPath $Destination) { throw 'Choose a new destination for this identity.' }
$certPath = (Get-Item -LiteralPath $Chain).FullName
$keyPath = (Get-Item -LiteralPath $KeyDer).FullName
$raw = [IO.File]::ReadAllBytes($keyPath)
try {
    $encrypted = [Security.Cryptography.ProtectedData]::Protect($raw, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
} finally {
    [Array]::Clear($raw,0,$raw.Length)
}
$folder = (New-Item -ItemType Directory -Path $Destination).FullName
[IO.File]::WriteAllBytes((Join-Path $folder 'key.dpapi'),$encrypted)
[IO.File]::Copy($certPath,(Join-Path $folder 'chain.pem'))
$profile = @(
    "full address:s:${ip}:$Port"
    'authentication level:i:1'
    'enablecredsspsupport:i:1'
    'prompt for credentials:i:1'
    'autoreconnection enabled:i:0'
    'redirectclipboard:i:0'
    'redirectprinters:i:0'
    'redirectsmartcards:i:0'
    'redirectcomports:i:0'
    'redirectdrives:i:0'
    'drivestoredirect:s:'
    'audiomode:i:2'
)
[IO.File]::WriteAllLines((Join-Path $folder 'Guest.rdp'),$profile,[Text.Encoding]::Unicode)
Write-Output "Prepared $folder. Send only Guest.rdp to the guest. Protect the original key separately."
