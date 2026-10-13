# Run a command in the logged-on user's desktop session from SSH.
# A process started over SSH lives in a non-interactive session where windows
# and tray icons are invisible; a scheduled task with an Interactive principal
# runs on the user's real desktop instead.
#   interactive.ps1 -Exe <path> [-Args <string>] [-Name <task>]
param([Parameter(Mandatory)][string]$Exe, [string]$Args = "", [string]$Name = "AVSuiteInteractive")
$action = if ($Args) { New-ScheduledTaskAction -Execute $Exe -Argument $Args } else { New-ScheduledTaskAction -Execute $Exe }
# The token's own name: $env:USERDOMAIN is unreliable in an SSH session.
$principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0
Register-ScheduledTask -TaskName $Name -Action $action -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $Name
# Give a short-lived command time to finish before the task is removed; a
# long-running one (the app itself) keeps running after unregistering.
$deadline = (Get-Date).AddSeconds(30)
do { Start-Sleep -Milliseconds 500 } while ((Get-ScheduledTask -TaskName $Name).State -eq "Running" -and (Get-Date) -lt $deadline)
Unregister-ScheduledTask -TaskName $Name -Confirm:$false
