# MDCA + MDE Integration — Architecture Reference

## Overview

This document describes the technical architecture of the Microsoft Defender for Cloud Apps (MDCA) integration with Microsoft Defender for Endpoint (MDE), including the signal flow, API layers, governance stack, and Zero Trust application control plane.

## Core Architecture Principle

The MDE–MDCA integration is fundamentally different from traditional CASB deployments:

**Traditional CASB:** Network traffic is redirected through a proxy or CASB service. Requires changes to client proxy settings, PAC files, or firewall routing. Does not work for non-HTTP traffic or thick clients.

**MDE-integrated CASB:** The MDE sensor already running on endpoints captures cloud traffic metadata at the kernel level and forwards it to MDCA over a secure, encrypted channel. Zero network changes required.

```mermaid
graph LR
    subgraph Traditional["❌ Traditional CASB Approach"]
        C1[Client] -->|All traffic redirected| P[Proxy / CASB Appliance]
        P -->|Inspected traffic| I[Internet / Cloud Apps]
        note1["⚠️ Requires proxy config\n⚠️ Certificate pinning issues\n⚠️ App breakage risk\n⚠️ Hardware/licensing cost"]
    end

    subgraph MDE["✅ MDE-Integrated MDCA"]
        C2[Client + MDE Agent] -->|Direct connection| I2[Internet / Cloud Apps]
        C2 -->|Metadata only: app, user, bytes| MDCA[MDCA Cloud Discovery]
        note2["✓ No proxy needed\n✓ Zero network changes\n✓ Works for all apps\n✓ Uses existing MDE agent"]
    end
```

## Signal Flow Detail

```mermaid
sequenceDiagram
    participant App as Cloud App (e.g. Dropbox)
    participant EP as Windows Endpoint
    participant MDE_Agent as MDE Kernel Sensor
    participant MDE_Cloud as MDE Cloud Service
    participant MDCA as MDCA Cloud Discovery
    participant Dashboard as Security Admin

    EP->>App: HTTPS request (user accesses Dropbox)
    MDE_Agent->>MDE_Agent: Capture network event\n(destination, bytes, user SID, process)
    MDE_Agent->>MDE_Cloud: Telemetry upload (encrypted, batched)
    MDE_Cloud->>MDCA: Forward cloud discovery data\n(MDCA integration channel)
    MDCA->>MDCA: Match destination to app catalogue\nScore risk, map user via Entra ID
    MDCA-->>Dashboard: Update Cloud Discovery report\nAlert if risk threshold exceeded
    MDCA-->>MDE_Cloud: Return threat intelligence\n(risky app alert → MDE incident)
```

## API Architecture

```mermaid
graph TB
    subgraph AdminPlane["⚙️ Administration Plane"]
        Portal[Microsoft Defender XDR\nsecurity.microsoft.com]
        PS[PowerShell Scripts\nMDCA REST API + Graph]
    end

    subgraph APILayer["🔌 API Layer"]
        GraphAPI[Microsoft Graph API\ngraph.microsoft.com]
        MDCAApi[MDCA REST API\napi.security.microsoft.com/api/cloudapps]
        AtpApi[MDE API\napi.securitycenter.microsoft.com]
    end

    subgraph DataLayer["💾 Data Layer"]
        CD_DB[Cloud Discovery Database\nApp catalogue, risk scores, traffic]
        ACT_DB[Activity Log Database\nM365 connector events, 90-day retention]
        GOV_DB[Governance Log Database\nPolicy actions, immutable audit trail]
        OAUTH_DB[OAuth App Database\nConsent grants, permissions]
    end

    subgraph Sources["📡 Data Sources"]
        MDE_SRC[MDE Endpoints\nCloud traffic metadata]
        M365_SRC[Microsoft 365 API Connector\nActivity-level events]
        EID_SRC[Entra ID\nUser identity, OAuth grants]
    end

    Portal --> GraphAPI & MDCAApi & AtpApi
    PS --> GraphAPI & MDCAApi

    GraphAPI --> ACT_DB & OAUTH_DB
    MDCAApi --> CD_DB & GOV_DB & ACT_DB
    AtpApi --> CD_DB

    MDE_SRC --> CD_DB
    M365_SRC --> ACT_DB
    EID_SRC --> OAUTH_DB
```

## OAuth App Governance Architecture

```mermaid
stateDiagram-v2
    [*] --> Discovered : User grants consent\nor admin connects app

    Discovered --> Assessed : MDCA evaluates\npermissions + publisher

    Assessed --> LowRisk : Risk score < 5\nVerified publisher
    Assessed --> MediumRisk : Risk score 5-7\nor unverified publisher
    Assessed --> HighRisk : Risk score > 7\nor write/full access\nfrom unverified publisher

    LowRisk --> Sanctioned : Admin approves
    MediumRisk --> Monitored : Alert created, under review
    HighRisk --> Banned : Auto-disable\nor admin action

    Sanctioned --> [*] : Normal operation
    Monitored --> Sanctioned : Risk resolved
    Monitored --> Banned : Investigation confirms malicious
    Banned --> [*] : All consent tokens revoked
```

## Governance Policy Stack

```mermaid
flowchart TD
    subgraph Detect["🔍 Detection Layer"]
        D1[Cloud Discovery\nShadow IT apps]
        D2[OAuth App Monitor\nNew consent grants]
        D3[Activity Log\nAnomalous user behaviour]
        D4[App Governance\nApp behaviour anomalies]
    end

    subgraph Assess["📊 Assessment Layer"]
        A1[App Risk Score\n1-10 from catalogue]
        A2[Permission Analysis\nRead vs. Write vs. Full]
        A3[Behaviour Baseline\nUEBA-style deviation]
        A4[Publisher Trust\nVerified / Unverified]
    end

    subgraph Respond["⚙️ Response Layer"]
        R1[Generate Alert\nIn XDR incident queue]
        R2[Notify Admin\nEmail / Teams webhook]
        R3[Quarantine File\nMove to admin quarantine]
        R4[Suspend User\nTemporary account lock]
        R5[Ban OAuth App\nRevoke all consent tokens]
        R6[Block App\nConditional Access / Proxy script]
    end

    D1 --> A1 & A4
    D2 --> A2 & A4
    D3 --> A3
    D4 --> A3 & A2

    A1 -->|High risk| R1 & R6
    A2 -->|Write/Full| R1 & R5
    A3 -->|Deviation| R1 & R4
    A4 -->|Unverified| R1 & R2
```

## Compliance Mapping

| MDCA Capability | Compliance Control | Framework |
|----------------|-------------------|-----------|
| Cloud Discovery | Control over third-party data access | ISO 27001 A.15.1 |
| OAuth App Monitoring | Third-party access monitoring | SOC 2 CC6.6 |
| Governance Log | Audit trail of security actions | ISO 27001 A.12.4, SOC 2 CC7.2 |
| App Governance | Automated policy enforcement | NIST CSF PR.AC-3 |
| Activity Monitoring | User activity audit | GDPR Art. 32 |
| Shadow IT Report | Unauthorised software control | CIS Controls v8 — Control 2 |

## Network Requirements

The MDE–MDCA integration uses existing MDE network paths — no additional firewall rules are required for managed endpoints already enrolled in MDE.

The Microsoft 365 App Connector uses Graph API endpoints:
- `graph.microsoft.com` — Microsoft Graph API
- `login.microsoftonline.com` — OAuth 2.0 token endpoint
- `*.security.microsoft.com` — Defender XDR / MDCA portal and API

All communication is HTTPS (TLS 1.2+). No inbound firewall rules are required.
