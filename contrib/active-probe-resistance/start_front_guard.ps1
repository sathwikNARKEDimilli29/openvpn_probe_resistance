# Runs the front-guard with the provided settings.json
param(
  [string]$ConfigPath = "contrib/active-probe-resistance/settings.json",
  [string]$PythonExe = "python"
)

Write-Host "[FrontGuard] Starting with config: $ConfigPath" -ForegroundColor Cyan
& $PythonExe "contrib/active-probe-resistance/front_guard.py" --config "$ConfigPath"

