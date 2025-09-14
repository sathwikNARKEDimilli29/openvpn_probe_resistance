param(
  [string]$PythonExe = "python"
)

Write-Host "[FrontGuard Tests] Running with: $PythonExe" -ForegroundColor Cyan
& $PythonExe "contrib/active-probe-resistance/test_front_guard.py"
$code = $LASTEXITCODE
if ($code -ne 0) {
  Write-Host "[FrontGuard Tests] Failed with exit code $code" -ForegroundColor Red
  exit $code
}
Write-Host "[FrontGuard Tests] All tests passed" -ForegroundColor Green

