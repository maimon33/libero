# Lets the Libero agent on this Windows machine do a job. Run in PowerShell as administrator:
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/maimon33/libero/main/allow.ps1))) JOB [OPTIONS]
# The page shows the line for each job. It adds to policy.json and never removes anything.
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this in PowerShell as administrator.' }
$exe = 'C:\Program Files\Libero\liberod.exe'
if (-not (Test-Path $exe)) { throw 'The agent is not installed here.' }
& $exe allow @args
if ($LASTEXITCODE) { throw 'Nothing was changed. If this agent does not know "allow", update it first with the command on its page.' }
Stop-ScheduledTask liberod
Get-Process liberod -ErrorAction SilentlyContinue | Where-Object Path -EQ $exe | Stop-Process -Force -PassThru | Wait-Process
Start-ScheduledTask liberod
Write-Host "Done. Tick the job on the agent's page if you haven't yet."
