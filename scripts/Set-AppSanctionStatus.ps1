<#
.SYNOPSIS
    Set the sanction status of cloud applications in Microsoft Defender for Cloud Apps
    (Sanctioned, Unsanctioned, or Blocked) via the MDCA REST API.

.DESCRIPTION
    Manages the Cloud Discovery app sanctioning workflow — the process of formally
    classifying which cloud applications are approved, monitored, or blocked in the
    organisation.

    Sanction Status Meanings:
    - Sanctioned    : IT-approved app; treated as low-risk baseline in reports
    - Unsanctioned  : Not approved; visible in Shadow IT reports; monitoring continues
    - Blocked       : Not permitted; MDCA enforces blocking where Conditional Access
                      App Control is deployed; Block script tags are generated for
                      proxy/firewall download

    Use this script to:
    - Bulk-sanction a list of approved corporate apps from CSV
    - Block newly-discovered high-risk Shadow IT apps immediately
    - Update app status as part of a quarterly governance review

.PARAMETER TenantId
    Microsoft Entra ID Tenant ID (GUID).

.PARAMETER ClientId
    App registration Client ID.

.PARAMETER ClientSecret
    SecureString client secret.

.PARAMETER AppId
    Single MDCA App ID to update. Use with -Status for a single-app operation.

.PARAMETER Status
    Target status. Valid values: Sanctioned, Unsanctioned, Blocked.

.PARAMETER CsvPath
    Path to CSV file for bulk operations.
    CSV must have columns: AppId, Status
    Example row: "12345,Blocked"

.PARAMETER WhatIf
    Preview changes without calling the API.

.EXAMPLE
    # Block a single app
    .\Set-AppSanctionStatus.ps1 -TenantId $tid -ClientId $cid -ClientSecret $sec `
        -AppId "12345" -Status Blocked

.EXAMPLE
    # Bulk update from CSV
    .\Set-AppSanctionStatus.ps1 -TenantId $tid -ClientId $cid -ClientSecret $sec `
        -CsvPath ".\app-governance-list.csv"

.EXAMPLE
    # Preview bulk changes
    .\Set-AppSanctionStatus.ps1 -TenantId $tid -ClientId $cid -ClientSecret $sec `
        -CsvPath ".\app-governance-list.csv" -WhatIf

.NOTES
    API Reference  : https://learn.microsoft.com/en-us/defender-cloud-apps/api-discovery-cloud-app-set-tags
    Author         : Lokesh Karnam — Celegence Systems
    Version        : 1.0
    Last Updated   : 2026-06-30
#>

[CmdletBinding(DefaultParameterSetName='Single', SupportsShouldProcess)]
param (
    [Parameter(Mandatory = $true)]  [string]$TenantId,
    [Parameter(Mandatory = $true)]  [string]$ClientId,
    [Parameter(Mandatory = $true)]  [SecureString]$ClientSecret,

    [Parameter(ParameterSetName='Single', Mandatory = $true)]
    [string]$AppId,

    [Parameter(ParameterSetName='Single', Mandatory = $true)]
    [Parameter(ParameterSetName='Bulk',   Mandatory = $false)]
    [ValidateSet('Sanctioned','Unsanctioned','Blocked')]
    [string]$Status,

    [Parameter(ParameterSetName='Bulk', Mandatory = $true)]
    [ValidateScript({ Test-Path $_ -PathType Leaf })]
    [string]$CsvPath
)

#region --- Acquire Token ---

Write-Host "`n[INFO] Acquiring MDCA API token..." -ForegroundColor Cyan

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

$headers = @{
    Authorization  = "Bearer $accessToken"
    'Content-Type' = 'application/json'
}

Write-Host "[INFO] Token acquired." -ForegroundColor Green

#endregion

#region --- Map status to MDCA tag value ---

$statusTagMap = @{
    'Sanctioned'   = 'sanctioned'
    'Unsanctioned' = 'unsanctioned'
    'Blocked'      = 'blocked'
}

#endregion

#region --- Build App List ---

$appsToProcess = [System.Collections.Generic.List[PSCustomObject]]::new()

if ($PSCmdlet.ParameterSetName -eq 'Single') {
    $appsToProcess.Add([PSCustomObject]@{ AppId = $AppId; Status = $Status })
}
else {
    $csv = Import-Csv -Path $CsvPath -ErrorAction Stop
    foreach ($row in $csv) {
        if (-not $row.AppId -or -not $row.Status) {
            Write-Warning "Skipping row — missing AppId or Status: $($row | ConvertTo-Json -Compress)"
            continue
        }
        if ($row.Status -notin @('Sanctioned','Unsanctioned','Blocked')) {
            Write-Warning "Skipping '$($row.AppId)' — invalid status '$($row.Status)'. Must be: Sanctioned, Unsanctioned, Blocked"
            continue
        }
        $appsToProcess.Add([PSCustomObject]@{ AppId = $row.AppId; Status = $row.Status })
    }
    Write-Host "[INFO] Loaded $($appsToProcess.Count) apps from: $CsvPath" -ForegroundColor Cyan
}

#endregion

#region --- Process Each App ---

$succeeded = [System.Collections.Generic.List[string]]::new()
$failed    = [System.Collections.Generic.List[string]]::new()

$apiBase = "https://api.security.microsoft.com/api/cloudapps/v1"

foreach ($app in $appsToProcess) {

    $tag     = $statusTagMap[$app.Status]
    $apiBody = @{ status = $tag } | ConvertTo-Json

    if ($PSCmdlet.ShouldProcess("AppId: $($app.AppId)", "Set status to $($app.Status)")) {
        try {
            Invoke-RestMethod `
                -Uri "$apiBase/discovered-apps/$($app.AppId)/setStatus" `
                -Method Post `
                -Headers $headers `
                -Body $apiBody `
                -ErrorAction Stop | Out-Null

            Write-Host "[UPDATED] AppId: $($app.AppId) → $($app.Status)" -ForegroundColor Green
            $succeeded.Add($app.AppId)
        }
        catch {
            Write-Error "Failed to update AppId $($app.AppId): $($_.Exception.Message)"
            $failed.Add($app.AppId)
        }
    }
    else {
        Write-Host "[WHATIF] Would set AppId $($app.AppId) to status: $($app.Status)" -ForegroundColor Yellow
    }
}

#endregion

#region --- Summary ---

Write-Host "`n===== App Sanction Update Summary =====" -ForegroundColor Cyan
Write-Host "Total Processed : $($appsToProcess.Count)"
Write-Host "Succeeded       : $($succeeded.Count)"
Write-Host "Failed          : $($failed.Count)"
if ($failed.Count -gt 0) {
    Write-Warning "Failed App IDs: $($failed -join ', ')"
}
Write-Host "======================================`n" -ForegroundColor Cyan

#endregion
