<#
.SYNOPSIS
    Export the Microsoft Defender for Cloud Apps (MDCA) Cloud Discovery app inventory
    with risk scores, traffic data, and user counts.

.DESCRIPTION
    Queries the MDCA REST API to retrieve all discovered cloud applications in the
    Cloud Discovery dashboard, including:

    - Application name and category
    - Risk score (1–10, where 10 = highest risk)
    - Traffic volume (bytes uploaded/downloaded)
    - User count (distinct users who accessed the app)
    - Transaction count
    - Sanctioned / Unsanctioned / Blocked status
    - IP addresses accessing the app

    Use this script to:
    - Produce a Shadow IT discovery report for management
    - Identify high-risk apps for governance review
    - Track changes in the cloud app footprint over time (run weekly and diff the CSV)

.PARAMETER TenantId
    Your Microsoft Entra ID tenant ID (GUID).

.PARAMETER ClientId
    App registration Client ID with MDCA API permissions.
    Required permissions: WindowsDefenderATP.Read.All or CloudApp-Discovery.Read.All

.PARAMETER ClientSecret
    Client secret for the app registration (store in Azure Key Vault — never in plain text).

.PARAMETER OutputPath
    Path for the output CSV. Defaults to .\MDCADiscoveredApps_<timestamp>.csv

.PARAMETER MinRiskScore
    Only export apps with a risk score >= this value. Default = 1 (all apps).
    Set to 6 to export only medium-high and high-risk apps.

.EXAMPLE
    .\Get-MDCADiscoveredApps.ps1 -TenantId "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" `
                                  -ClientId "yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy" `
                                  -ClientSecret $secret

.EXAMPLE
    .\Get-MDCADiscoveredApps.ps1 -TenantId $tid -ClientId $cid -ClientSecret $sec `
                                  -MinRiskScore 6 -OutputPath "C:\Reports\HighRiskApps.csv"
    Export only apps with risk score 6 or higher.

.NOTES
    API Reference     : https://learn.microsoft.com/en-us/defender-cloud-apps/api-discovery
    Required Module   : None (uses native Invoke-RestMethod)
    Authentication    : OAuth 2.0 Client Credentials flow
    Author            : Lokesh Karnam — Celegence Systems
    Version           : 1.0
    Last Updated      : 2026-06-30

    SECURITY NOTE: Never hard-code ClientSecret in this script. Pass it via a
    secure mechanism (Azure Key Vault, PSCredential, environment variable).
#>

[CmdletBinding()]
param (
    [Parameter(Mandatory = $true)]
    [string]$TenantId,

    [Parameter(Mandatory = $true)]
    [string]$ClientId,

    [Parameter(Mandatory = $true)]
    [SecureString]$ClientSecret,

    [Parameter(Mandatory = $false)]
    [string]$OutputPath = ".\MDCADiscoveredApps_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv",

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 10)]
    [int]$MinRiskScore = 1
)

#region --- Acquire MDCA API Token ---

Write-Host "`n[INFO] Acquiring access token for MDCA API..." -ForegroundColor Cyan

# Decrypt the SecureString secret for the token request
$plainSecret = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto(
    [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ClientSecret)
)

$tokenBody = @{
    grant_type    = 'client_credentials'
    client_id     = $ClientId
    client_secret = $plainSecret
    scope         = 'https://graph.microsoft.com/.default'
}

try {
    $tokenResponse = Invoke-RestMethod `
        -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
        -Method Post `
        -Body $tokenBody `
        -ContentType 'application/x-www-form-urlencoded' `
        -ErrorAction Stop

    $accessToken = $tokenResponse.access_token
    Write-Host "[INFO] Access token acquired. Expires in $($tokenResponse.expires_in) seconds." -ForegroundColor Green
}
catch {
    Write-Error "Failed to acquire access token: $($_.Exception.Message)"
    exit 1
}
finally {
    # Clear the plain-text secret from memory immediately
    $plainSecret = $null
    [System.GC]::Collect()
}

#endregion

#region --- Query MDCA Cloud Discovery API ---

Write-Host "[INFO] Querying MDCA Cloud Discovery app catalogue..." -ForegroundColor Cyan

# MDCA API base URL (uses the tenant's data centre region)
# Format: https://<tenant-subdomain>.us2.portal.cloudappsecurity.com/api/v1/discovery/discovered_apps
# For Microsoft-managed tenants in the unified portal:
$mdcaApiBase = "https://api.security.microsoft.com/api/cloudapps/v1"

$headers = @{
    Authorization  = "Bearer $accessToken"
    'Content-Type' = 'application/json'
}

$allApps = [System.Collections.Generic.List[PSCustomObject]]::new()
$skip    = 0
$top     = 100  # Max page size

do {
    $uri = "$mdcaApiBase/discovered-apps?`$top=$top&`$skip=$skip"

    try {
        $response = Invoke-RestMethod -Uri $uri -Headers $headers -Method Get -ErrorAction Stop
        $apps = $response.value

        foreach ($app in $apps) {
            $allApps.Add([PSCustomObject]@{
                AppName          = $app.displayName
                AppId            = $app.id
                Category         = $app.category
                RiskScore        = $app.riskScore
                RiskLevel        = switch ($app.riskScore) {
                                       { $_ -ge 8 } { 'High' }
                                       { $_ -ge 5 } { 'Medium' }
                                       default       { 'Low' }
                                   }
                Status           = $app.sanctionedState   # Sanctioned / Unsanctioned / Blocked
                UserCount        = $app.userCount
                TransactionCount = $app.transactionCount
                BytesUploaded    = [math]::Round($app.bytesUploaded / 1MB, 2)
                BytesDownloaded  = [math]::Round($app.bytesDownloaded / 1MB, 2)
                TotalTrafficMB   = [math]::Round(($app.bytesUploaded + $app.bytesDownloaded) / 1MB, 2)
                LastSeen         = $app.lastSeen
                FirstSeen        = $app.firstSeen
                AppUrl           = $app.url
                Vendor           = $app.vendor
                Headquarters     = $app.headquarters
                GDPRReadiness    = $app.gdprReadiness
                SOC2Type2        = $app.soc2Type2
                ISO27001         = $app.iso27001
                HIPAA            = $app.hipaa
            })
        }

        $skip += $top
        Write-Host "[INFO] Retrieved $($allApps.Count) apps so far..." -ForegroundColor Cyan

    }
    catch {
        Write-Warning "API call failed at offset $skip : $($_.Exception.Message)"
        break
    }

} while ($apps.Count -eq $top)  # Continue while full page returned

Write-Host "[INFO] Total apps retrieved: $($allApps.Count)" -ForegroundColor Green

#endregion

#region --- Filter and Export ---

$filtered = $allApps | Where-Object { $_.RiskScore -ge $MinRiskScore }

$filtered | Sort-Object RiskScore -Descending |
    Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8

Write-Host "[SUCCESS] Exported $($filtered.Count) apps (Risk >= $MinRiskScore) to: $OutputPath" -ForegroundColor Green

#endregion

#region --- Summary Report ---

Write-Host "`n===== Cloud Discovery Summary =====" -ForegroundColor Cyan
Write-Host "Total Discovered Apps    : $($allApps.Count)"
Write-Host "High Risk (8–10)         : $(($allApps | Where-Object { $_.RiskScore -ge 8 }).Count)"
Write-Host "Medium Risk (5–7)        : $(($allApps | Where-Object { $_.RiskScore -ge 5 -and $_.RiskScore -lt 8 }).Count)"
Write-Host "Low Risk (1–4)           : $(($allApps | Where-Object { $_.RiskScore -lt 5 }).Count)"
Write-Host "Sanctioned               : $(($allApps | Where-Object { $_.Status -eq 'Sanctioned' }).Count)"
Write-Host "Unsanctioned             : $(($allApps | Where-Object { $_.Status -eq 'Unsanctioned' }).Count)"
Write-Host "Blocked                  : $(($allApps | Where-Object { $_.Status -eq 'Blocked' }).Count)"
Write-Host "Total Traffic (MB)       : $([math]::Round(($allApps | Measure-Object -Property TotalTrafficMB -Sum).Sum, 0))"
Write-Host "===================================`n" -ForegroundColor Cyan

# Display top 10 by risk score
Write-Host "Top 10 Highest-Risk Discovered Apps:" -ForegroundColor Yellow
$allApps | Sort-Object RiskScore -Descending |
    Select-Object -First 10 AppName, RiskScore, RiskLevel, Status, UserCount |
    Format-Table -AutoSize

#endregion
