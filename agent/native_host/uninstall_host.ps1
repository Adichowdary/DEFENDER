# DEFENDER Native Messaging Host Uninstaller (Windows 11, Per-User HKCU)
$ErrorActionPreference = "Stop"

$HostName = "com.defender.native_host"
$RegPath = "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$HostName"

if (Test-Path $RegPath) {
  Remove-Item -Path $RegPath -Recurse -Force
  Write-Output "Removed DEFENDER Native Messaging host registry key: $RegPath"
} else {
  Write-Output "DEFENDER Native Messaging host is not currently registered."
}
