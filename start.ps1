# Starts the firewall daemon and the console. Ctrl+C stops both.
#   .\start.ps1            (add --build after pulling changes)
# If scripts are blocked: powershell -ExecutionPolicy Bypass -File .\start.ps1
$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    Write-Host "First run: creating .venv ..."
    python -m venv (Join-Path $PSScriptRoot ".venv")
    if (-not (Test-Path $python)) { Write-Host "Could not create .venv. Install Python 3.12 or newer."; exit 1 }
}
& $python -c "import mcpfw.launcher, uvicorn, onnxruntime" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installing Python dependencies (needs the network) ..."
    & $python -m pip install -e "$PSScriptRoot[dev]"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
& $python -m mcpfw.launcher @args
exit $LASTEXITCODE
