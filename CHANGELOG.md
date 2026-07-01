# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [1.0.0] — 2026-06-30

### Added

**Phase 1 — Enable MDCA Integration**
- Enabled Microsoft Defender for Cloud Apps integration via MDE Advanced Features
- Confirmed Cloud Discovery data flow within 30 minutes of activation
- All MDE-enrolled endpoints now contributing cloud traffic metadata to MDCA

**Phase 2 — Microsoft 365 App Connector**
- Connected Microsoft 365 API connector (Exchange Online, SharePoint, Teams, OneDrive)
- Verified Connected status with active sync timestamp
- Governance Log confirmed to be receiving M365 activity events

**Phase 3 — Governance Log Validation**
- Reviewed Governance Log for successful synchronisation entries
- Confirmed end-to-end data pipeline operational
- No failed connector events detected during initial validation window

**Phase 4 — OAuth App Monitoring**
- Reviewed full OAuth application consent inventory for the tenant
- Identified and documented all apps with high-privilege permissions
- App Governance enabled and configured with alert policies

**Documentation & Scripts**
- `README.md` — Full portfolio documentation with 4 evidence screenshots and Mermaid diagrams
- `Get-MDCADiscoveredApps.ps1` — Cloud Discovery app inventory with risk scores
- `Get-OAuthApps.ps1` — OAuth app permission audit with risk analysis
- `Export-MDCAGovernanceLog.ps1` — Governance Log export for compliance reporting
- `Set-AppSanctionStatus.ps1` — Bulk app sanctioning and blocking via MDCA API
- `architecture/mdca-mde-architecture.md` — Full technical architecture with 5 Mermaid diagrams
- `docs/troubleshooting.md` — 8 real-world troubleshooting scenarios
- `index.html` — Interactive GitHub Pages portfolio page with screenshot gallery
