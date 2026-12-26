param(
  [Parameter(Mandatory = $true)]
  [string]$ExePath,
  [Parameter(Mandatory = $true)]
  [string]$StatusOutPath
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $ExePath)) {
  Write-Error "Missing agent executable: $ExePath"
  exit 2
}

function New-NativeFrame([string]$JsonText) {
  $payload = [System.Text.Encoding]::UTF8.GetBytes($JsonText)
  $lenBytes = [System.BitConverter]::GetBytes([uint32]$payload.Length)
  $frame = New-Object byte[] (4 + $payload.Length)
  [System.Array]::Copy($lenBytes, 0, $frame, 0, 4)
  [System.Array]::Copy($payload, 0, $frame, 4, $payload.Length)
  return $frame
}

function Read-NativeFrame([System.IO.Stream]$Stream) {
  $hdr = New-Object byte[] 4
  $read = 0
  while ($read -lt 4) {
    $n = $Stream.Read($hdr, $read, 4 - $read)
    if ($n -le 0) { throw "Unexpected EOF reading frame header." }
    $read += $n
  }
  $len = [System.BitConverter]::ToUInt32($hdr, 0)
  if ($len -eq 0 -or $len -gt 1048576) {
    throw "Invalid response frame length: $len"
  }
  $buf = New-Object byte[] $len
  $got = 0
  while ($got -lt $len) {
    $n = $Stream.Read($buf, $got, $len - $got)
    if ($n -le 0) { throw "Unexpected EOF reading frame payload." }
    $got += $n
  }
  return ([System.Text.Encoding]::UTF8.GetString($buf) | ConvertFrom-Json)
}

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $ExePath
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true

$proc = [System.Diagnostics.Process]::Start($psi)
$stderrTask = $proc.StandardError.ReadToEndAsync()
try {
  $pingFrame = New-NativeFrame '{"type":"PING","requestId":"install-ping"}'
  $defFrame = New-NativeFrame '{"type":"GET_DEFENDER_STATUS","requestId":"install-def"}'

  $inStream = $proc.StandardInput.BaseStream
  $inStream.Write($pingFrame, 0, $pingFrame.Length)
  $inStream.Write($defFrame, 0, $defFrame.Length)
  $inStream.Flush()
  $inStream.Close()

  $outStream = $proc.StandardOutput.BaseStream
  $pingResp = Read-NativeFrame $outStream
  $defResp = Read-NativeFrame $outStream

  if (-not $proc.WaitForExit(10000)) {
    $proc.Kill()
    $null = $proc.WaitForExit(2000)
    throw "Agent process did not exit cleanly after EOF."
  }

  $null = $stderrTask.Wait(2000)

  if (-not $pingResp.ok -or -not $pingResp.data.pong) {
    throw "PING verification failed."
  }
  if (-not $defResp.ok) {
    throw "GET_DEFENDER_STATUS verification failed."
  }

  $defStatus = [string]$defResp.data.status
  [System.IO.File]::WriteAllText($StatusOutPath, $defStatus, [System.Text.UTF8Encoding]::new($false))
  exit 0
} catch {
  $errMsg = $_.Exception.Message
  if ($stderrTask.IsCompleted -and -not $stderrTask.IsFaulted) {
    $stderrText = $stderrTask.Result
    if ($stderrText) {
      $errMsg = "$errMsg | stderr: $($stderrText.Substring(0, [Math]::Min(300, $stderrText.Length)))"
    }
  }
  Write-Error $errMsg
  exit 1
} finally {
  if ($proc -and -not $proc.HasExited) {
    try { $proc.Kill() } catch {}
  }
}
