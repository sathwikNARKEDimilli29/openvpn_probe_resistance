param(
  [string]$OpenVpnExe = "openvpn",                           # Path to openvpn executable
  [string]$ServerConf = "contrib/active-probe-resistance/openvpn-server.conf.example",
  [string]$GuardConfig = "contrib/active-probe-resistance/settings.json",
  [string]$PythonExe = "python"
)

Write-Host "[OpenVPN+Guard] Starting OpenVPN (loopback-only) and Front Guard" -ForegroundColor Cyan

# Start OpenVPN bound to loopback in a new window (or background)
$ovpnArgs = @("--config", $ServerConf)
$ovpn = Start-Process -FilePath $OpenVpnExe -ArgumentList $ovpnArgs -PassThru
Write-Host "[OpenVPN+Guard] OpenVPN PID: $($ovpn.Id)" -ForegroundColor DarkCyan

Start-Sleep -Seconds 1

# Start the front-guard
$guardArgs = @("contrib/active-probe-resistance/front_guard.py", "--config", $GuardConfig)
$guard = Start-Process -FilePath $PythonExe -ArgumentList $guardArgs -PassThru
Write-Host "[OpenVPN+Guard] Front Guard PID: $($guard.Id)" -ForegroundColor DarkCyan

Write-Host "[OpenVPN+Guard] OpenVPN listening: 127.0.0.1:1194 (loopback)" -ForegroundColor Green
Write-Host "[OpenVPN+Guard] Guard public bind: see settings.json (default 0.0.0.0:443)" -ForegroundColor Green
Write-Host "Press Ctrl+C to stop (terminate processes manually if needed)." -ForegroundColor Yellow

try {
  while ($true) { Start-Sleep -Seconds 5 }
} finally {
  if ($ovpn -and !$ovpn.HasExited) { try { $ovpn.CloseMainWindow() | Out-Null } catch {} }
  if ($guard -and !$guard.HasExited) { try { $guard.CloseMainWindow() | Out-Null } catch {} }
}

