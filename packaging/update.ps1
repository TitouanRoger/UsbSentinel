param(
    [Parameter(Mandatory = $true)][string]$Version
)

$ErrorActionPreference = "Stop"
$Version = $Version.TrimStart("v")
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$base = "https://github.com/TitouanRoger/UsbSentinel/releases/download/v$Version"

function Get-Sha256($name) {
    $text = (Invoke-WebRequest -UseBasicParsing "$base/$name.sha256").Content
    if ($text -is [byte[]]) { $text = [System.Text.Encoding]::ASCII.GetString($text) }
    return ($text.Trim() -split "\s+")[0].ToUpper()
}

$setup = Get-Sha256 "UsbSentinel-Setup.exe"
$portable = Get-Sha256 "UsbSentinel.exe"
$date = Get-Date -Format "yyyy-MM-dd"
$utf8 = New-Object System.Text.UTF8Encoding($false)

$out = Join-Path $root "winget\$Version"
New-Item -ItemType Directory -Force $out | Out-Null
foreach ($f in Get-ChildItem (Join-Path $root "winget") -Filter "*.yaml") {
    $t = Get-Content -Raw $f.FullName
    $t = $t.Replace("{{VERSION}}", $Version).Replace("{{SHA256}}", $setup).Replace("{{DATE}}", $date)
    [System.IO.File]::WriteAllText((Join-Path $out $f.Name), $t, $utf8)
}

$scoopFile = Join-Path $root "scoop\usbsentinel.json"
$scoop = Get-Content -Raw $scoopFile | ConvertFrom-Json
$scoop.version = $Version
$scoop.url = "$base/UsbSentinel.exe"
$scoop.hash = $portable
[System.IO.File]::WriteAllText($scoopFile, ($scoop | ConvertTo-Json -Depth 10), $utf8)

Write-Host "winget : $out"
Write-Host "scoop  : $scoopFile"
