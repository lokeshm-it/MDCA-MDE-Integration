# Troubleshooting Guide — MDCA + MDE Integration

This guide covers the most common issues encountered when implementing and operating Microsoft Defender for Cloud Apps integrated with Microsoft Defender for Endpoint.

---

## Cloud Discovery Data Not Appearing After Enabling MDE Integration

**Symptom:** The MDCA Cloud Discovery dashboard shows no data 30+ minutes after enabling the MDE integration toggle.

**Causes and resolutions:**

1. **No enrolled endpoints generating traffic**  
   Cloud Discovery only works for devices enrolled in MDE. Verify device enrollment:
   - Navigate to **Defender XDR → Devices → Device Inventory**
   - Confirm at least one device shows **Onboarding Status = Onboarded** and **Health Status = Active**

2. **Integration toggle not saved**  
   The toggle must be saved explicitly. Return to **Settings → Endpoints → Advanced Features**, verify the MDCA toggle is still set to On, and click **Save preferences** again.

3. **New tenant — insufficient baseline traffic**  
   Cloud Discovery requires network events from endpoints. Open a browser on an enrolled device and visit several well-known cloud apps (Google Drive, Dropbox, GitHub). Within 15 minutes, these should appear in Cloud Discovery.

4. **Licensing issue**  
   Verify the tenant has an active Microsoft 365 E5, Defender for Cloud Apps Plan 1/2, or Defender for Endpoint Plan 2 licence assigned to the admin account configuring the integration.

---

## Microsoft 365 App Connector Shows "Not Connected" or Fails to Connect

**Symptom:** The Microsoft 365 App Connector shows a red error status or the connection attempt fails during authentication.

**Cause 1: Insufficient privileges on the authenticating account**  
The Microsoft 365 connector requires a **Global Administrator** account to grant API permissions. Security Administrator is not sufficient for the initial connection.

**Resolution:**
1. Use a Global Administrator account to connect the M365 app connector
2. After the connection is established, ongoing monitoring does not require Global Admin

**Cause 2: Conditional Access blocking the authentication flow**  
If the admin account is subject to a Conditional Access policy requiring a compliant device, and the connecting device is not compliant, the OAuth flow for the connector will fail.

**Resolution:**
1. Temporarily add the admin account to a CA exclusion group
2. Complete the M365 connector authentication
3. Remove the CA exclusion

**Cause 3: Legacy connector account was deleted or deactivated**  
If the connector was previously set up by a user whose account is now deleted or licences removed, the sync will silently stop.

**Resolution:**
1. Delete the existing M365 connector from the Connected Apps blade
2. Reconnect using an active, licenced admin account
3. Document the connector account in your offboarding checklist

---

## Governance Log Shows No Entries After M365 Connector Connected

**Symptom:** The Microsoft 365 connector shows Connected status but the Governance Log is empty.

**Resolution:**
1. Wait 24 hours — the initial historical sync for the M365 connector can take up to 24 hours
2. Verify that policies are actually configured — the Governance Log only shows entries when a policy matches an activity or when a sync event occurs
3. Filter the Governance Log by **App = Microsoft Exchange Online** and expand the date range to **Last 30 days**
4. Check whether MDCA has active policies under **Cloud Apps → Policies → Policy Management** — without policies, few governance actions are logged

---

## OAuth Apps Blade Is Empty

**Symptom:** The OAuth Apps page shows no apps even though users have consented to third-party apps.

**Cause:** The Microsoft 365 App Connector must be **connected** before OAuth app data is visible. OAuth consent data is retrieved via the M365 Graph API connector.

**Resolution:**
1. Verify the M365 connector is Connected (Phase 2 of this implementation)
2. Navigate to **Cloud Apps → Investigate → OAuth Apps**
3. Allow up to 24 hours for the initial OAuth app inventory to populate
4. Confirm the user account reviewing the page has the **Cloud App Security Administrator** or higher role in Entra ID

---

## App Governance Toggle Not Visible or Unavailable

**Symptom:** The App Governance section is missing from the MDCA portal or shows a licensing error.

**Cause:** App Governance is an add-on capability that requires explicit enablement and specific licensing.

**Required licences:** Microsoft 365 E5, Microsoft Defender for Cloud Apps Plan 2, or Microsoft 365 E5 Compliance

**Resolution:**
1. Navigate to **Cloud Apps → App Governance**
2. If a "Get App Governance" banner appears, click through to enable the feature (it is free with qualifying licences but must be explicitly activated)
3. After activation, allow up to 24 hours for App Governance data to populate

---

## PowerShell Script: MDCA API Returns 401 Unauthorized

**Symptom:** The MDCA REST API returns `401 Unauthorized` when running scripts.

**Resolution:**
1. Verify the Client ID and Client Secret are correct
2. Verify the app registration has the correct **Application Permissions** (not Delegated) granted and that an admin has provided **tenant-wide consent**:
   - `CloudApp-Discovery.Read.All`
   - `WindowsDefenderATP.Read.All`
3. Confirm the app registration is in the **correct tenant** (not a different Azure AD tenant)
4. Check that the token is being sent in the `Authorization: Bearer <token>` header correctly

---

## PowerShell Script: `Connect-MgGraph` Fails with Consent Required Error

**Symptom:** `Connect-MgGraph` prompts for permissions that cannot be granted by the current user.

**Resolution:**
Admin consent is required for certain Graph API scopes. An admin must grant consent once:

```powershell
# Admin consent URL (replace with your tenant ID and client ID)
$tenantId  = 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'
$clientId  = 'yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy'

$consentUrl = "https://login.microsoftonline.com/$tenantId/adminconsent?client_id=$clientId"
Start-Process $consentUrl
```

A Global Administrator must open this URL and grant consent before the scripts can run.

---

## High-Risk OAuth App Detected — How to Immediately Revoke Access

**Symptom:** MDCA or the `Get-OAuthApps.ps1` script flags an app with high-privilege permissions and an unverified publisher.

**Immediate remediation steps:**

1. **In the MDCA portal:**
   - Navigate to **Cloud Apps → Investigate → OAuth Apps**
   - Select the flagged app
   - Click **Ban** — this revokes all existing user consent tokens and blocks future authorisation

2. **Via Entra ID (belt and suspenders):**
   ```powershell
   Connect-MgGraph -Scopes "Application.ReadWrite.All"
   # Disable the service principal to prevent any further sign-ins
   Update-MgServicePrincipal -ServicePrincipalId "<SP-Object-ID>" -AccountEnabled:$false
   ```

3. **Remove all existing consent grants:**
   ```powershell
   # Remove all delegated OAuth permission grants for the app
   $spId = '<ServicePrincipal-ObjectId>'
   Get-MgOauth2PermissionGrant -Filter "clientId eq '$spId'" -All |
       ForEach-Object { Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId $_.Id }
   ```

4. **Notify affected users** that the app has been blocked and guide them to revoke it from their My Apps page as well.

---

## References

- [MDCA Troubleshooting Guide](https://learn.microsoft.com/en-us/defender-cloud-apps/troubleshooting-cloud-discovery)
- [MDE Integration Known Issues](https://learn.microsoft.com/en-us/defender-cloud-apps/mde-integration#known-issues)
- [App Connector Troubleshooting](https://learn.microsoft.com/en-us/defender-cloud-apps/troubleshooting-api-connectors-using-error-messages)
- [OAuth App Governance](https://learn.microsoft.com/en-us/defender-cloud-apps/app-governance-manage-app-governance)
- [Microsoft Graph Permissions Reference](https://learn.microsoft.com/en-us/graph/permissions-reference)
