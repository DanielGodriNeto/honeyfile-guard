#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$pythonExe = (Get-Command python.exe -ErrorAction Stop).Source
$pythonDir = Split-Path -Parent $pythonExe
$pythonwExe = Join-Path $pythonDir 'pythonw.exe'
if (-not (Test-Path -LiteralPath $pythonwExe)) {
    $pythonwExe = $pythonExe
}

Write-Host '[1/4] Enabling Windows File System object access auditing (Success)...'
& auditpol.exe /set /subcategory:"File System" /success:enable
if ($LASTEXITCODE -ne 0) {
    throw "auditpol failed with exit code $LASTEXITCODE"
}

Write-Host '[2/4] Creating honeyfiles and applying SACL audit rules...'
Push-Location $repoRoot
try {
    & $pythonExe -m honeyfile_guard setup
    if ($LASTEXITCODE -ne 0) {
        throw "honeyfile_guard setup failed with exit code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}

Write-Host '[3/4] Registering elevated Scheduled Task (HoneyfileGuard)...'
$taskName = 'HoneyfileGuard'
$action = New-ScheduledTaskAction `
    -Execute $pythonwExe `
    -Argument '-m honeyfile_guard watch' `
    -WorkingDirectory $repoRoot
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew

Register-ScheduledTask `
    -TaskName $taskName `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Settings $settings `
    -Force | Out-Null

Write-Host '[4/4] Starting HoneyfileGuard task...'
Start-ScheduledTask -TaskName $taskName
Write-Host 'HoneyfileGuard installed and running.'
