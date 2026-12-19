# CyberTrace active response for Windows laptops (Day 27).
#
# Wazuh's agent runs this (as SYSTEM) when CyberTrace sends an approved action through the Wazuh API.
# It reads one JSON message on standard input, does ONE of four things, and reports the result as an
# Application event (source "CyberTrace", ID 1000 = done, 1001 = refused or failed) that the agent sends
# back to Wazuh, where CyberTrace reads it as its post-action check.
#
#   block_ip        firewall rules "CyberTrace block <ip>" (inbound and outbound)
#   unblock_ip      removes those rules (undo)
#   disable_account disables a LOCAL account; never an administrator or a built-in account
#   enable_account  enables it again (undo)
#
# Anything else is refused. Nothing here deletes files, users or data.

$ErrorActionPreference = 'Stop'
$log = Join-Path $PSScriptRoot '..\active-responses.log'

function Report([int]$id, [string]$text) {
    if (-not [System.Diagnostics.EventLog]::SourceExists('CyberTrace')) {
        New-EventLog -LogName Application -Source CyberTrace
    }
    $type = if ($id -eq 1000) { 'Information' } else { 'Warning' }
    Write-EventLog -LogName Application -Source CyberTrace -EventId $id -EntryType $type -Message $text
    Add-Content -Path $log -Value "$(Get-Date -Format s) cybertrace-ar: $text" -ErrorAction SilentlyContinue
}

$nonce = 'unknown'; $action = ''; $target = ''
try {
    $message = [Console]::In.ReadLine() | ConvertFrom-Json
    $data = $message.parameters.alert.data
    $nonce = [string]$data.cybertrace_nonce
    $action = [string]$data.cybertrace_action
    $target = [string]$data.cybertrace_target
    if ($message.command -ne 'add') { exit 0 }  # nothing to do for Wazuh's own "delete" messages

    switch ($action) {
        { $_ -in 'block_ip', 'unblock_ip' } {
            $ip = $null
            if (-not [System.Net.IPAddress]::TryParse($target, [ref]$ip)) { throw "not an IP address: $target" }
            if ($target -in '127.0.0.1', '::1', '0.0.0.0') { throw "refusing to block $target" }
            $name = "CyberTrace block $target"
            if ($action -eq 'block_ip') {
                Remove-NetFirewallRule -DisplayName "$name*" -ErrorAction SilentlyContinue
                New-NetFirewallRule -DisplayName $name -Direction Inbound -RemoteAddress $target -Action Block | Out-Null
                New-NetFirewallRule -DisplayName "$name out" -Direction Outbound -RemoteAddress $target -Action Block | Out-Null
                $n = @(Get-NetFirewallRule -DisplayName "$name*" | Where-Object Enabled -eq 'True').Count
                Report 1000 "CyberTrace $nonce block_ip done: $n firewall rules now block $target"
            } else {
                Remove-NetFirewallRule -DisplayName "$name*" -ErrorAction SilentlyContinue
                Report 1000 "CyberTrace $nonce unblock_ip done: no firewall rule blocks $target any more"
            }
        }
        { $_ -in 'disable_account', 'enable_account' } {
            if ($target -notmatch '^[A-Za-z0-9._ -]{1,20}$') { throw "not a local account name: $target" }
            $user = Get-LocalUser -Name $target -ErrorAction SilentlyContinue
            if (-not $user) { throw "no local account named $target" }
            $builtin = $user.SID.Value -match '-(500|501|503|504)$'
            $admins = Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID.Value -eq $user.SID.Value }
            if ($builtin -or $admins) { throw "refusing: $target is an administrator or built-in account" }
            if ($action -eq 'disable_account') {
                Disable-LocalUser -Name $target
                Get-CimInstance Win32_Process | Where-Object { $_.GetOwner().User -eq $target } |
                    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
            } else {
                Enable-LocalUser -Name $target
            }
            $state = if ((Get-LocalUser -Name $target).Enabled) { 'enabled' } else { 'disabled' }
            Report 1000 "CyberTrace $nonce $action done: account $target is now $state"
        }
        default { throw "action '$action' is not allowed on laptops" }
    }
} catch {
    Report 1001 "CyberTrace $nonce $action failed: $($_.Exception.Message)"
    exit 1
}
