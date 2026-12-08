#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

$taskName = 'HoneyfileGuard'
$task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($task) {
    Write-Host '[1/3] Stopping and removing HoneyfileGuard scheduled task...'
    Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
} else {
    Write-Host '[1/3] HoneyfileGuard scheduled task not found.'
}

$targets = @(
    "$env:USERPROFILE\Documents\00_passwords_backup.txt",
    "$env:USERPROFILE\Downloads\00_wallet_seed_phrase.txt",
    "$env:APPDATA\00_credentials_export.csv"
)

Write-Host '[2/3] Clearing SACLs and removing default honeyfiles...'
$everyone = New-Object System.Security.Principal.NTAccount('Everyone')
foreach ($path in $targets) {
    if (Test-Path -LiteralPath $path) {
        try {
            $acl = Get-Acl -LiteralPath $path -Audit
            $acl.PurgeAuditRules($everyone)
            Set-Acl -LiteralPath $path -AclObject $acl
        } catch {
            Write-Warning "Could not purge SACL on $path : $_"
        }
        Remove-Item -LiteralPath $path -Force
        Write-Host "  Removed $path"
    }
}

Write-Host '[3/3] Uninstall complete.'
