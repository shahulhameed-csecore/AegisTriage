<#
.SYNOPSIS
    AegisTriage Standalone Windows Event Log (.evtx) Shipper
.DESCRIPTION
    Reads Windows binary Security (Event ID 4625 - Failed Logon) and Sysmon
    (Event ID 1 - Process Creation SHA-256, Event ID 22 - DNS Query) logs using
    Get-WinEvent, tracks a local bookmark in logs\.win_shipper_state.json, and
    POSTs normalized JSON events to the AegisTriage Webhook Receiver.
.PARAMETER WebhookUrl
    Target AegisTriage webhook URL (default: http://127.0.0.1:8080/webhook).
.PARAMETER Token
    Webhook secret token (if omitted, automatically reads WEBHOOK_SECRET_TOKEN from .env).
.PARAMETER StateFile
    Bookmark file path (default: logs\.win_shipper_state.json).
.PARAMETER LoopSeconds
    Polling interval in seconds. 0 runs once and exits (default: 0).
.PARAMETER DryRun
    Print extracted events without sending HTTP POST requests.
#>
param(
    [string]$WebhookUrl = "http://127.0.0.1:8080/webhook",
    [string]$Token = "",
    [string]$StateFile = "logs\.win_shipper_state.json",
    [int]$LoopSeconds = 0,
    [switch]$DryRun
)

$ErrorActionPreference = "SilentlyContinue"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$EnvPath = Join-Path $RepoRoot ".env"
if (-not [System.IO.Path]::IsPathRooted($StateFile)) {
    $StateFile = Join-Path $RepoRoot $StateFile
}

function Get-WebhookToken {
    if ($Token) { return $Token.Trim() }
    if (Test-Path $EnvPath) {
        foreach ($line in Get-Content $EnvPath) {
            if ($line -match '^WEBHOOK_SECRET_TOKEN=(.+)$') {
                return $matches[1].Trim()
            }
        }
    }
    return ""
}

function Load-ShipperState {
    if (Test-Path $StateFile) {
        try {
            return Get-Content $StateFile -Raw | ConvertFrom-Json
        } catch {}
    }
    return [PSCustomObject]@{
        last_security_time = (Get-Date).AddMinutes(-15).ToUniversalTime().ToString("o")
        last_sysmon_time   = (Get-Date).AddMinutes(-15).ToUniversalTime().ToString("o")
    }
}

function Save-ShipperState($state) {
    $parent = Split-Path -Parent $StateFile
    if ($parent -and -not (Test-Path $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $state | ConvertTo-Json | Set-Content -Path $StateFile -Encoding UTF8
}

function Send-AegisEvent($payload, $authToken) {
    $jsonBody = $payload | ConvertTo-Json -Depth 4 -Compress
    if ($DryRun) {
        Write-Host "[DRY-RUN][SHIPPER] $jsonBody"
        return $true
    }
    try {
        $headers = @{ "Content-Type" = "application/json"; "X-Aegis-Token" = $authToken }
        $resp = Invoke-RestMethod -Uri $WebhookUrl -Method Post -Headers $headers -Body $jsonBody -TimeoutSec 5
        return $true
    } catch {
        Write-Warning "[SHIPPER] Failed to POST to $WebhookUrl : $_"
        return $false
    }
}

function Invoke-ShipOnce($authToken) {
    $state = Load-ShipperState
    $secSince = [datetime]::Parse($state.last_security_time).ToUniversalTime()
    $sysSince = [datetime]::Parse($state.last_sysmon_time).ToUniversalTime()
    $sentCount = 0

    # 1. Windows Security Log: Event ID 4625 (Failed Logon)
    $secEvents = Get-WinEvent -FilterHashtable @{
        LogName   = "Security"
        Id        = 4625
        StartTime = $secSince.ToLocalTime()
    } -MaxEvents 50 2>$null

    if ($secEvents) {
        $newestSec = $secSince
        foreach ($ev in ($secEvents | Sort-Object TimeCreated)) {
            $evUtc = $ev.TimeCreated.ToUniversalTime()
            if ($evUtc -le $secSince) { continue }
            $xml = [xml]$ev.ToXml()
            $dataMap = @{}
            foreach ($d in $xml.Event.EventData.Data) {
                if ($d.Name) { $dataMap[$d.Name] = [string]$d.'#text' }
            }
            $srcIp = $dataMap["IpAddress"]
            $acct  = $dataMap["TargetUserName"]
            if ($srcIp -and $srcIp -ne "-" -and $srcIp -ne "::1" -and $srcIp -ne "127.0.0.1") {
                $payload = @{
                    event_type  = "auth_failure"
                    source_ip   = $srcIp
                    description = "Windows Security 4625 Failed Logon (User: $acct)"
                    host        = $env:COMPUTERNAME
                    timestamp   = $evUtc.ToString("o")
                }
                if (Send-AegisEvent $payload $authToken) { $sentCount++ }
            }
            if ($evUtc -gt $newestSec) { $newestSec = $evUtc }
        }
        $state.last_security_time = $newestSec.ToString("o")
    }

    # 2. Sysmon Operational Log (if installed): Event ID 1 (Process) & 22 (DNS)
    $sysEvents = Get-WinEvent -FilterHashtable @{
        LogName   = "Microsoft-Windows-Sysmon/Operational"
        Id        = @(1, 22)
        StartTime = $sysSince.ToLocalTime()
    } -MaxEvents 50 2>$null

    if ($sysEvents) {
        $newestSys = $sysSince
        foreach ($ev in ($sysEvents | Sort-Object TimeCreated)) {
            $evUtc = $ev.TimeCreated.ToUniversalTime()
            if ($evUtc -le $sysSince) { continue }
            $xml = [xml]$ev.ToXml()
            $dataMap = @{}
            foreach ($d in $xml.Event.EventData.Data) {
                if ($d.Name) { $dataMap[$d.Name] = [string]$d.'#text' }
            }
            if ($ev.Id -eq 1 -and $dataMap["Hashes"] -match 'SHA256=([A-Fa-f0-9]{64})') {
                $payload = @{
                    description = "Sysmon Event 1 Process Creation: $($dataMap['Image'])"
                    file_path   = $dataMap["Image"]
                    syscheck    = @{ sha256_after = $matches[1].ToLower(); path = $dataMap["Image"] }
                    host        = $env:COMPUTERNAME
                    timestamp   = $evUtc.ToString("o")
                }
                if (Send-AegisEvent $payload $authToken) { $sentCount++ }
            } elseif ($ev.Id -eq 22 -and $dataMap["QueryName"]) {
                $payload = @{
                    source_domain = $dataMap["QueryName"]
                    description   = "Sysmon Event 22 DNS Query: $($dataMap['QueryName'])"
                    host          = $env:COMPUTERNAME
                    timestamp     = $evUtc.ToString("o")
                }
                if (Send-AegisEvent $payload $authToken) { $sentCount++ }
            }
            if ($evUtc -gt $newestSys) { $newestSys = $evUtc }
        }
        $state.last_sysmon_time = $newestSys.ToString("o")
    }

    Save-ShipperState $state
    Write-Host "[SHIPPER] Cycle complete. Shipped $sentCount event(s) to AegisTriage."
}

$ResolvedToken = Get-WebhookToken
if (-not $DryRun -and -not $ResolvedToken) {
    Write-Error "No WEBHOOK_SECRET_TOKEN found in .env or -Token parameter. Start AegisTriage once or pass -Token."
    exit 1
}

if ($LoopSeconds -gt 0) {
    Write-Host "[SHIPPER] Watching Windows Security & Sysmon logs every ${LoopSeconds}s (Ctrl+C to stop)..."
    while ($true) {
        Invoke-ShipOnce $ResolvedToken
        Start-Sleep -Seconds $LoopSeconds
    }
} else {
    Invoke-ShipOnce $ResolvedToken
}
