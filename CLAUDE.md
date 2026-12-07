# CLAUDE.md

## Overview

`AD-Security-Assessment` is a PowerShell Active Directory security assessment tool forked from `gkm-automation/AD-Security-Assessment`. It runs read-only checks against an Active Directory domain and produces a self-contained HTML report (`Reports<timestamp>.htm`) and log file (`Log<timestamp>.log`).

## Repository Layout

- `AD_SecurityCheck.ps1` — Main PowerShell script (English default, Bulgarian optional via `-Language en|bg`, plus client-side EN/BG toggle in the HTML report).
- `Config.ini` — Runtime settings for target DC, inactivity thresholds, and optional SMTP delivery (must keep placeholder values only).
- `docs/screenshot.png` — Report preview image generated from fictitious `CONTOSO.LOCAL` data.
- `README.md` — Bilingual (Bulgarian + English) documentation.
- `LICENSE` — MIT License.

## Development Rules

- **Encoding:** `AD_SecurityCheck.ps1` contains Cyrillic strings and **must remain UTF-8 with BOM** (`EF BB BF`) so Windows PowerShell 5.1 parses it cleanly.
- **PowerShell 5.1 compatibility:** Avoid PowerShell 7-only syntax (`?:`, `??`, 3-argument `Join-Path`, `-Encoding utf8BOM`). Always verify syntax with `powershell.exe` (`[System.Management.Automation.Language.Parser]::ParseFile`).
- **Dot-source testability:** The script guards main execution behind `if ($MyInvocation.InvocationName -eq '.') { return }` so `Get-IniContent` and `New-ADSecurityHtmlReport` can be tested offline without a live domain controller.
- **Sensitive data:** Never commit generated `.htm`/`.log` reports, real DC hostnames, emails, or credentials. Keep `docs/screenshot.png` strictly fictitious.
- **README tree structure:** Keep files and folders in alphabetical order at all levels and ask before modifying the tree structure.
