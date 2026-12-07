# Windows: first run = create venv, install, run setup, run the self-test, start the server.
# Later runs just start the server.   Usage:  powershell -ExecutionPolicy Bypass -File .\run.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not (Test-Path ".venv")) {
  if (Get-Command py -ErrorAction SilentlyContinue) { py -3 -m venv .venv } else { python -m venv .venv }
  .\.venv\Scripts\python.exe -m pip install --upgrade pip
  .\.venv\Scripts\python.exe -m pip install -r requirements.txt
  .\.venv\Scripts\python.exe selftest.py
  if ($LASTEXITCODE -ne 0) { throw "Self-test failed - see the FAIL lines above." }
}
if (-not (Test-Path "config.json")) { .\.venv\Scripts\python.exe tunnaude.py setup }
.\.venv\Scripts\python.exe tunnaude.py serve
