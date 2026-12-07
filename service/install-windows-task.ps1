# Starts Tunnaude automatically when you log on to Windows, hidden, restarting if it stops.
# Run from the Tunnaude folder in PowerShell:   powershell -ExecutionPolicy Bypass -File service\install-windows-task.ps1
# Remove later with:                            Unregister-ScheduledTask -TaskName Tunnaude -Confirm:$false
# cloudflared is installed as a Windows service by the dashboard's install command (README, Step 2).
$ErrorActionPreference = "Stop"
$Dir = Split-Path -Parent $PSScriptRoot
$Py = Join-Path $Dir ".venv\Scripts\pythonw.exe"
if (-not (Test-Path $Py))                       { throw "No .venv found - run .\run.ps1 once first." }
if (-not (Test-Path (Join-Path $Dir "config.json"))) { throw "No config.json - run .\run.ps1 (it starts setup)." }

$Action   = New-ScheduledTaskAction -Execute $Py `
              -Argument "`"$Dir\tunnaude.py`" --config `"$Dir\config.json`" serve" -WorkingDirectory $Dir
$Trigger  = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
              -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
              -StartWhenAvailable
Register-ScheduledTask -TaskName "Tunnaude" -Action $Action -Trigger $Trigger -Settings $Settings `
  -Description "Tunnaude MCP gateway (shares one folder with Claude)" -Force | Out-Null
Start-ScheduledTask -TaskName "Tunnaude"
Write-Host "Tunnaude task installed and started. Logs: $Dir\state\server.log and $Dir\state\audit.log"
