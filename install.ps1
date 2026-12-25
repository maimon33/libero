# Installs or updates the Libero agent on Windows. Run in PowerShell as administrator:
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/maimon33/libero/main/install.ps1))) HUB [code]
# The page fills in HUB: the address for agents, https://libero-hub.<account>.workers.dev
param([string]$Hub, [string]$Code)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue' # Windows PowerShell downloads very slowly with a progress bar
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$from = if ($env:LIBERO_RELEASE) { $env:LIBERO_RELEASE } else { 'https://github.com/maimon33/libero/releases/latest/download' }
$app = 'C:\Program Files\Libero'
$state = 'C:\ProgramData\Libero'
$exe = "$app\liberod.exe"
$enrolled = Test-Path "$state\agent.json"

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this in PowerShell as administrator.' }
if (-not $Hub -and -not $enrolled) { throw "Give the agents' address from the page, such as https://libero-hub.YOUR-ACCOUNT.workers.dev" }
$arch = switch ($env:PROCESSOR_ARCHITECTURE) { 'AMD64' { 'amd64' } 'ARM64' { 'arm64' } default { throw "No build for $_" } }

$tmp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid())
New-Item -ItemType Directory $tmp | Out-Null
# Any user may create folders in ProgramData, so don't trust one that an administrator didn't make.
$admins = [Security.Principal.SecurityIdentifier]'S-1-5-32-544'
if ((Test-Path $state) -and (Get-Acl $state).GetOwner([Security.Principal.SecurityIdentifier]) -ne $admins) {
  throw "$state exists already and does not belong to the administrators. Check it and remove it first."
}
try {
  $file = "libero-agent-windows-$arch.zip"
  Write-Host "Downloading $file"
  Invoke-WebRequest -UseBasicParsing "$from/$file" -OutFile "$tmp\$file"
  Invoke-WebRequest -UseBasicParsing "$from/SHA256SUMS" -OutFile "$tmp\SHA256SUMS"
  $line = Get-Content "$tmp\SHA256SUMS" | Where-Object { $_.EndsWith("  $file") }
  if (-not $line) { throw "The release has no checksum for $file" }
  if ((Get-FileHash "$tmp\$file" -Algorithm SHA256).Hash -ne $line.Split(' ')[0]) { throw 'The download is damaged.' }
  Expand-Archive "$tmp\$file" $tmp

  if (Get-ScheduledTask liberod -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask liberod
    Get-Process liberod -ErrorAction SilentlyContinue | Where-Object Path -EQ $exe | Stop-Process -Force -PassThru | Wait-Process
  }
  New-Item -ItemType Directory -Force $app, $state | Out-Null
  Copy-Item "$tmp\windows-$arch\liberod.exe" $exe -Force
  # What this machine lets the hub ask for. Never overwritten.
  if (-not (Test-Path "$app\policy.json")) { Copy-Item "$tmp\windows-$arch\policy.json" "$app\policy.json" }
} finally {
  Remove-Item -Recurse -Force $tmp
}

# The agent's key is here: only SYSTEM, administrators and the agent's own account (Local Service) get in.
icacls $state /setowner '*S-1-5-32-544' | Out-Null
if ($LASTEXITCODE) { throw 'Could not protect the state folder.' }
icacls $state /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)M' | Out-Null
if ($LASTEXITCODE) { throw 'Could not protect the state folder.' }

if (-not $enrolled) {
  if (-not $Code) { $Code = Read-Host 'Enrollment code' }
  $Code | & $exe enroll --hub $Hub
  if ($LASTEXITCODE) { throw 'Enrollment failed.' }
}

# A task with a limited account: starts with Windows, and again if it stops.
$action = New-ScheduledTaskAction -Execute $exe -Argument 'run'
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$account = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\LOCAL SERVICE' -LogonType ServiceAccount
Register-ScheduledTask liberod -Description 'Libero agent' -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $settings -Principal $account -Force | Out-Null
Start-ScheduledTask liberod

if ($enrolled) { Write-Host 'Updated and restarted.' }
else { Write-Host 'Running. Check that the page shows the same fingerprint, then approve it.' }
