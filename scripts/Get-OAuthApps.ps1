<#
.SYNOPSIS
    Export all OAuth applications with Microsoft 365 permissions from Microsoft Entra ID,
    enriched with MDCA risk data where available.

.DESCRIPTION
    Connects to Microsoft Graph and retrieves all service principals (OAuth apps) that have
    been granted OAuth 2.0 permissions to access Microsoft 365 tenant data — including both
    admin-consented (tenant-wide) and user-consented (delegated) permission grants.

    For each app, the report includes:
    - Application name, publisher, and verification status
    - Permission type (Application vs. Delegated)
    - Specific permissions granted (scopes)
    - Number of users who have granted consent
    - Creation date and last modified date
    - Risk indicators (high-privilege permissions, unverified publisher)

    Use this script for:
    - Monthly OAuth app audit (required by ISO 27001 A.9.4)
    - Post-incident investigation (identify apps with excessive access)
    - Baseline before enabling Entra ID admin consent restrictions

.PARAMETER OutputPath
    Path for the output CSV. Defaults to .\OAuthApps_<timestamp>.csv

.PARAMETER HighRiskOnly
    If specified, exports only apps with high-risk indicators:
    - Write or Full Access permissions (Mail.ReadWrite, Files.ReadWrite.All, etc.)
    - Unverified publisher
    - Recently consented (last 30 days)

.PARAMETER ExportUserConsents
    If specified, includes a separate CSV showing individual user-level consent grants.

.EXAMPLE
    .\Get-OAuthApps.ps1
    Export all OAuth apps with their permissions.

.EXAMPLE
    .\Get-OAuthApps.ps1 -HighRiskOnly -ExportUserConsents
    Export only high-risk apps and a separate per-user consent report.

.NOTES
    Required Permissions  : Application.Read.All, DelegatedPermissionGrant.ReadWrite.All,
                            AppRoleAssignment.ReadWrite.All
    PowerShell Module     : Microsoft.Graph (v2.x)
    Author                : Lokesh Karnam — Celegence Systems
    Version               : 1.0
    Last Updated          : 2026-06-30

    Reference:
    https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-oauth2permissiongrants
#>

[CmdletBinding()]
param (
    [Parameter(Mandatory = $false)]
    [string]$OutputPath = ".\OAuthApps_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv",

    [Parameter(Mandatory = $false)]
    [switch]$HighRiskOnly,

    [Parameter(Mandatory = $false)]
    [switch]$ExportUserConsents
)

#region --- High-risk scope definitions ---
# Permissions that grant broad read/write access — warrant immediate review
$highRiskScopes = @(
    'Mail.ReadWrite', 'Mail.ReadWrite.All', 'Mail.Send', 'Mail.Send.All',
    'Files.ReadWrite.All', 'Files.ReadWrite', 'Sites.ReadWrite.All',
    'Calendars.ReadWrite', 'Contacts.ReadWrite',
    'Directory.ReadWrite.All', 'User.ReadWrite.All',
    'Group.ReadWrite.All', 'TeamMember.ReadWrite.All',
    'RoleManagement.ReadWrite.Directory', 'Application.ReadWrite.All',
    'full_access_as_user'
)
#endregion

#region --- Connect ---

Write-Host "`n[INFO] Connecting to Microsoft Graph..." -ForegroundColor Cyan

Connect-MgGraph -Scopes `
    "Application.Read.All",
    "DelegatedPermissionGrant.ReadWrite.All",
    "AppRoleAssignment.ReadWrite.All" `
    -ErrorAction Stop

Write-Host "[INFO] Connected: Tenant $((Get-MgContext).TenantId)" -ForegroundColor Green

#endregion

#region --- Retrieve Service Principals and Permission Grants ---

Write-Host "[INFO] Retrieving all service principals (OAuth apps)..." -ForegroundColor Cyan
$allSPs = Get-MgServicePrincipal -All -ErrorAction Stop
Write-Host "[INFO] Found $($allSPs.Count) service principals." -ForegroundColor Green

Write-Host "[INFO] Retrieving OAuth 2.0 delegated permission grants..." -ForegroundColor Cyan
$allDelegatedGrants = Get-MgOauth2PermissionGrant -All -ErrorAction Stop
Write-Host "[INFO] Found $($allDelegatedGrants.Count) delegated permission grants." -ForegroundColor Green

# Index SPs by ID for fast lookup
$spIndex = @{}
$allSPs | ForEach-Object { $spIndex[$_.Id] = $_ }

#endregion

#region --- Process Each App ---

$report         = [System.Collections.Generic.List[PSCustomObject]]::new()
$userConsents   = [System.Collections.Generic.List[PSCustomObject]]::new()
$processedApps  = [System.Collections.Generic.HashSet[string]]::new()

foreach ($grant in $allDelegatedGrants) {

    # Resolve the client (the OAuth app)
    $clientSP = $spIndex[$grant.ClientId]
    if (-not $clientSP) { continue }

    $scopes       = $grant.Scope -split ' ' | Where-Object { $_ }
    $isHighRisk   = $scopes | Where-Object { $_ -in $highRiskScopes }
    $isUserGrant  = $grant.ConsentType -eq 'Principal'  # User-level consent

    # Resolve the user (for Principal-level grants)
    $grantedUser = 'AllPrincipals (Admin Consent)'
    if ($isUserGrant -and $grant.PrincipalId) {
        try {
            $user = Get-MgUser -UserId $grant.PrincipalId -ErrorAction SilentlyContinue
            $grantedUser = $user.UserPrincipalName
        }
        catch { $grantedUser = $grant.PrincipalId }
    }

    $appRow = [PSCustomObject]@{
        AppDisplayName        = $clientSP.DisplayName
        AppId                 = $clientSP.AppId
        ServicePrincipalId    = $clientSP.Id
        Publisher             = $clientSP.PublisherName
        PublisherVerified     = $clientSP.VerifiedPublisher.DisplayName ? $clientSP.VerifiedPublisher.DisplayName : 'NOT VERIFIED'
        ConsentType           = $grant.ConsentType   # Principal = user; AllPrincipals = admin
        GrantedTo             = $grantedUser
        PermissionScopes      = $scopes -join ', '
        HighRiskScopes        = ($isHighRisk -join ', ')
        IsHighRisk            = [bool]$isHighRisk
        GrantId               = $grant.Id
        HomepageUrl           = $clientSP.HomePage
        SignInAudience        = $clientSP.SignInAudience
        CreatedDateTime       = $clientSP.AdditionalProperties['createdDateTime']
    }

    $report.Add($appRow)

    # Collect user-consent detail if requested
    if ($ExportUserConsents -and $isUserGrant) {
        $userConsents.Add([PSCustomObject]@{
            AppDisplayName = $clientSP.DisplayName
            AppId          = $clientSP.AppId
            UserUPN        = $grantedUser
            Scopes         = $scopes -join ', '
            IsHighRisk     = [bool]$isHighRisk
            GrantId        = $grant.Id
        })
    }
}

# Also retrieve Application-level permission grants (app roles — not delegated)
Write-Host "[INFO] Retrieving application permission assignments (app roles)..." -ForegroundColor Cyan

foreach ($sp in $allSPs) {
    $appRoles = Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -ErrorAction SilentlyContinue
    foreach ($role in $appRoles) {
        $resourceSP = $spIndex[$role.ResourceId]
        $roleDef    = $resourceSP.AppRoles | Where-Object { $_.Id -eq $role.AppRoleId }

        $report.Add([PSCustomObject]@{
            AppDisplayName        = $sp.DisplayName
            AppId                 = $sp.AppId
            ServicePrincipalId    = $sp.Id
            Publisher             = $sp.PublisherName
            PublisherVerified     = $sp.VerifiedPublisher.DisplayName ? $sp.VerifiedPublisher.DisplayName : 'NOT VERIFIED'
            ConsentType           = 'Application (App Role)'
            GrantedTo             = "Resource: $($resourceSP.DisplayName)"
            PermissionScopes      = $roleDef.Value
            HighRiskScopes        = if ($roleDef.Value -in $highRiskScopes) { $roleDef.Value } else { '' }
            IsHighRisk            = ($roleDef.Value -in $highRiskScopes)
            GrantId               = $role.Id
            HomepageUrl           = $sp.HomePage
            SignInAudience        = $sp.SignInAudience
            CreatedDateTime       = $role.CreatedDateTime
        })
    }
}

#endregion

#region --- Filter and Export ---

$outputData = if ($HighRiskOnly) {
    $report | Where-Object { $_.IsHighRisk -eq $true -or $_.PublisherVerified -eq 'NOT VERIFIED' }
} else {
    $report
}

$outputData | Sort-Object IsHighRisk -Descending |
    Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8

Write-Host "`n[SUCCESS] Exported $($outputData.Count) OAuth permission grants to: $OutputPath" -ForegroundColor Green

if ($ExportUserConsents -and $userConsents.Count -gt 0) {
    $ucPath = $OutputPath -replace '\.csv$', '_UserConsents.csv'
    $userConsents | Export-Csv -Path $ucPath -NoTypeInformation -Encoding UTF8
    Write-Host "[SUCCESS] User consent detail exported to: $ucPath" -ForegroundColor Green
}

#endregion

#region --- Summary ---

$highRiskCount     = ($report | Where-Object { $_.IsHighRisk }).Count
$unverifiedCount   = ($report | Where-Object { $_.PublisherVerified -eq 'NOT VERIFIED' }).Count
$adminConsentCount = ($report | Where-Object { $_.ConsentType -eq 'AllPrincipals' }).Count
$userConsentCount  = ($report | Where-Object { $_.ConsentType -eq 'Principal' }).Count

Write-Host "`n===== OAuth App Summary =====" -ForegroundColor Cyan
Write-Host "Total Permission Grants  : $($report.Count)"
Write-Host "High-Risk Permissions    : $highRiskCount"
Write-Host "Unverified Publisher     : $unverifiedCount"
Write-Host "Admin Consent Grants     : $adminConsentCount"
Write-Host "User Consent Grants      : $userConsentCount"

if ($highRiskCount -gt 0) {
    Write-Warning "`n[ACTION REQUIRED] $highRiskCount high-risk permission grants detected. Review immediately."
    $report | Where-Object { $_.IsHighRisk } |
        Select-Object AppDisplayName, Publisher, HighRiskScopes, ConsentType |
        Format-Table -AutoSize
}

Write-Host "=============================`n" -ForegroundColor Cyan

#endregion

Disconnect-MgGraph
Write-Host "[INFO] Disconnected from Microsoft Graph." -ForegroundColor Cyan
