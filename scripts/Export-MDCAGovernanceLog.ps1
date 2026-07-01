<#
.SYNOPSIS
    Export Microsoft Defender for Cloud Apps Governance Log entries to CSV for audit
    and compliance reporting.

.DESCRIPTION
    Queries the MDCA REST API to retrieve Governance Log entries — the immutable audit
    trail for all policy-driven actions performed by MDCA on connected apps and users.

    The Governance Log records:
    - Policy enforcement actions (alert, quarantine, notify, block, suspend)
    - App connector sync events and errors
    - Admin-initiated actions (sanction/ban app, suspend user)
    - Automated App Governance remediation actions

    Use this script for:
    - Monthly compliance evidence export
    - Incident investigation (what did MDCA do in response to an alert?)
    - Connector health monitoring (failed sync events indicate configuration drift)
    - SOC reporting (MDCA action volume and success rates)

.PARAMETER TenantId
    Your Microsoft Entra ID Tenant ID (GUID).

.PARAMETER ClientId
    App registration Client ID with MDCA API permissions.

.PARAMETER ClientSecret
    SecureString client secret.

.PARAMETER StartDate
    Start of the time range to export. Defaults to 30 days ago.

.PARAMETER EndDate
    End of the time range to export. Defaults to now.

.PARAMETER StatusFilter
    Filter by action status. Valid values: All, Success, Failed, Pending.
    Defaults to All.

.PARAMETER OutputPath
    Output CSV path. Defaults to .\GovernanceLog_<timestamp>.csv

.EXAMPLE
    .\Export-MDCAGovernanceLog.ps1 -TenantId $tid -ClientId $cid -ClientSecret $sec

.EXAMPLE
    .\Export-MDCAGovernanceLog.ps1 -TenantId $tid -ClientId $cid -ClientSecret $sec `
        -StartDate (Get-Date).AddDays(-7) -StatusFilter Failed
    Export only failed governance actions from the last 7 days.

.NOTES
    API Reference   : https://learn.microsoft.com/en-us/defender-cloud-apps/api-activities
    Author          : Lokesh Karnam — Celegence Systems
    Version         : 1.0
    Last Updated    : 2026-06-30
#>

[CmdletBinding()]
param (
    [Parameter(Mandatory = $true)]  [string]$TenantId,
    [Parameter(Mandatory = $true)]  [string]$ClientId,
    [Parameter(Mandatory = $true)]  [SecureString]$ClientSecret,
    [Parameter(Mandatory = $false)] [DateTime]$StartDate = (Get-Date).AddDays(-30),
    [Parameter(Mandatory = $false)] [DateTime]$EndDate   = (Get-Date),
    [Parameter(Mandatory = $false)]
    [ValidateSet('All','Success','Failed','Pending')]
    [string]$StatusFilter = 'All',
    [Parameter(Mandatory = $false)] [string]$OutputPath = ".\GovernanceLog_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
)

#region --- Acquire Token ---

Write-Host "`n[INFO] Acquiring MDCA API access token..." -ForegroundColor Cyan

$plainSecret = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto(
    [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ClientSecret)
)

$tokenBody = @{
    grant_type    = 'client_credentials'
    client_id     = $ClientId
    client_secret = $plainSecret
    scope         = 'https://graph.microsoft.com/.default'
}

$tokenResponse = Invoke-RestMethod `
    -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
    -Method Post -Body $tokenBody `
    -ContentType 'application/x-www-form-urlencoded' -ErrorAction Stop

$accessToken = $tokenResponse.access_token
$plainSecret = $null; [System.GC]::Collect()

Write-Host "[INFO] Token acquired." -ForegroundColor Green

#endregion

#region --- Build Query ---

$startUtc = $StartDate.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$endUtc   = $EndDate.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

Write-Host "[INFO] Querying Governance Log: $startUtc → $endUtc (Filter: $StatusFilter)" -ForegroundColor Cyan

$headers = @{
    Authorization  = "Bearer $accessToken"
    'Content-Type' = 'application/json'
}

$apiBase = "https://api.security.microsoft.com/api/cloudapps/v1"

$allEntries = [System.Collections.Generic.List[PSCustomObject]]::new()
$skip = 0; $top = 100

#endregion

#region --- Paginate Through Results ---

do {
    $uri = "$apiBase/governance-log?`$top=$top&`$skip=$skip" +
           "&filters[date][gte]=$startUtc&filters[date][lte]=$endUtc"

    if ($StatusFilter -ne 'All') {
        $uri += "&filters[status][eq]=$($StatusFilter.ToLower())"
    }

    try {
        $response = Invoke-RestMethod -Uri $uri -Headers $headers -Method Get -ErrorAction Stop
        $entries  = $response.value

        foreach ($e in $entries) {
            $allEntries.Add([PSCustomObject]@{
                Timestamp         = $e.timestamp
                App               = $e.appName
                ActionType        = $e.actionType
                ObjectType        = $e.objectType
                ObjectName        = $e.objectName
                Status            = $e.status
                StatusMessage     = $e.statusMessage
                PolicyName        = $e.policyName
                InitiatedBy       = $e.initiatedBy   # System or admin UPN
                TargetUser        = $e.targetUser
                Comment           = $e.comment
                GovernanceId      = $e.id
            })
        }

        $skip += $top
        Write-Host "[INFO] Retrieved $($allEntries.Count) entries..." -ForegroundColor Cyan

    }
    catch {
        Write-Warning "API call failed at offset $skip : $($_.Exception.Message)"
        break
    }

} while ($entries.Count -eq $top)

Write-Host "[INFO] Total entries retrieved: $($allEntries.Count)" -ForegroundColor Green

#endregion

#region --- Export ---

$allEntries | Sort-Object Timestamp -Descending |
    Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8

Write-Host "[SUCCESS] Governance Log exported to: $OutputPath" -ForegroundColor Green

#endregion

#region --- Summary ---

$successCount = ($allEntries | Where-Object { $_.Status -eq 'success' }).Count
$failedCount  = ($allEntries | Where-Object { $_.Status -eq 'failed'  }).Count
$pendingCount = ($allEntries | Where-Object { $_.Status -eq 'pending' }).Count

Write-Host "`n===== Governance Log Summary =====" -ForegroundColor Cyan
Write-Host "Date Range    : $($StartDate.ToString('yyyy-MM-dd')) → $($EndDate.ToString('yyyy-MM-dd'))"
Write-Host "Total Entries : $($allEntries.Count)"
Write-Host "Successful    : $successCount"
Write-Host "Failed        : $failedCount"
Write-Host "Pending       : $pendingCount"

if ($failedCount -gt 0) {
    Write-Warning "`n$failedCount FAILED entries detected — review connector or policy configuration."
    $allEntries | Where-Object { $_.Status -eq 'failed' } |
        Select-Object Timestamp, App, ActionType, StatusMessage |
        Sort-Object Timestamp -Descending |
        Select-Object -First 10 |
        Format-Table -AutoSize
}

Write-Host "==================================`n" -ForegroundColor Cyan

#endregion
