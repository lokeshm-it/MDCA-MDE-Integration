# Contributing

## Welcome

Contributions that improve the quality, accuracy, or coverage of this MDCA + MDE portfolio project are welcome. This includes documentation improvements, PowerShell script enhancements, and additional Mermaid architecture diagrams.

## What Is In Scope

- Corrections to technical inaccuracies (API endpoints, Graph permission names, MDCA portal navigation paths)
- Additional PowerShell scripts for MDCA management scenarios not yet covered
- Improved Mermaid diagrams with more accurate data flow representations
- Troubleshooting entries based on real-world implementation experience

## What Is Out of Scope

- Screenshots from other tenants — all evidence must be authentic
- Fabricated configuration details or invented API responses
- Scripts using deprecated modules (MSOnline, AzureAD) — Microsoft.Graph v2.x only
- Scripts that store secrets in plain text

## Contribution Process

1. Fork the repository
2. Create a branch: `git checkout -b feature/improve-oauth-script`
3. Make your changes
4. Test all PowerShell scripts with `-WhatIf` before submitting
5. Submit a Pull Request

## PowerShell Code Standards

- `[CmdletBinding()]` and `param()` blocks on all scripts
- Complete comment-based help: `.SYNOPSIS`, `.DESCRIPTION`, `.PARAMETER`, `.EXAMPLE`, `.NOTES`
- `[SecureString]` for all secret parameters — never plain text
- Disconnect Graph / clean up tokens in a `finally` block or at script end
- `Write-Host` with `-ForegroundColor` for status; `Write-Warning` for cautions; `Write-Error` for failures

## Questions

Open a GitHub Discussion for questions about MDCA implementation. Issues are reserved for bugs and feature requests.
