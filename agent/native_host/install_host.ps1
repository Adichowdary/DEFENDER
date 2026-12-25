# DEFENDER Native Messaging Host Installer (Windows 11, Per-User HKCU)
$ErrorActionPreference = "Stop"

$HostName = "com.defender.native_host"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ManifestPath = Join-Path $ScriptDir "defender_native_host.json"
$BatPath = Join-Path $ScriptDir "defender_host.bat"
$RegPath = "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$HostName"

if (-not (Test-Path $BatPath)) {
  throw "Missing launcher batch file: $BatPath"
}

$manifest = Get-Content -Path $ManifestPath -Raw | ConvertFrom-Json
$manifest.path = $BatPath
$jsonText = $manifest | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($ManifestPath, $jsonText + "`n", [System.Text.UTF8Encoding]::new($false))

New-Item -Path $RegPath -Force | Out-Null
Set-ItemProperty -Path $RegPath -Name "(default)" -Value $ManifestPath

Write-Output "DEFENDER Native Messaging host registered at $RegPath -> $ManifestPath"
