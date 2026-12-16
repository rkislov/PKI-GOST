$ErrorActionPreference = 'Stop'
$client = Join-Path $PSScriptRoot 'cus-gost-acme.exe'
$state = Join-Path $env:LOCALAPPDATA 'CUS-GOST-ACME'
if (!(Test-Path "$state\fullchain.pem")) { throw 'Run issue first.' }
$action = New-ScheduledTaskAction -Execute $client -Argument ('renew --state "' + $state + '"')
$triggers = @(New-ScheduledTaskTrigger -Daily -At 9am
              New-ScheduledTaskTrigger -Daily -At 6pm)
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable
Register-ScheduledTask -TaskName 'CUS-GOST-ACME' -Action $action -Trigger $triggers -Settings $settings -Description 'Renew the TLS certificate for the current user'
