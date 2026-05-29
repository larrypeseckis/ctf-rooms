---
tags:
  - CTF
  - TryHackMe
  - writeup
  - blue-team
  - SOC
  - phishing
  - incident-response
  - dfir
  - powershell
  - dns-exfiltration
  - data-staging
  - lateral-movement
  - sysmon
  - mitre-t1566
  - mitre-t1059
  - mitre-t1074
  - mitre-t1048
  - mitre-t1070
difficulty: Medium
platform: TryHackMe
date: 2026-05-13
status: Pwned ✅
flags:
  score: 1910 pts (1st place)
  tp_rate: 100%
  fp_rate: 100%
---

# Phishing Unfolding — TryHackMe SOC Simulator

## Summary

A live phishing attack against TryHatMe (e-commerce hat company) was monitored and documented in real time across 36 alerts. The attack chain began with a spear phishing email targeting CEO Michael Ascot (`win-3450`) with a malicious ZIP attachment disguised as an overdue invoice. Following execution, the threat actor dropped PowerView.ps1 for Active Directory reconnaissance, mapped a financial records network share, staged the data locally using Robocopy, covered tracks by unmapping the share, and exfiltrated the staged data via DNS tunneling to the attacker-controlled domain `haz4rdw4re.io` using base64-encoded subdomains. Of 36 total alerts, 15 were True Positives and 21 were False Positives (noisy Windows system process detections and spam emails). All 36 were classified correctly — 100% TP rate, 100% FP rate, 1910 points, 1st place.

---

## Company Directory (TryHatMe)

| Name | Role | Email | Host |
|---|---|---|---|
| Michael Ascot | CEO | michael.ascot@tryhatme.com | win-3450 |
| Sophie J | HR | sophie.j@tryhatme.com | win-3461 |
| Michelle Smith | Legal | michelle.smith@tryhatme.com | win-3459 |
| Roger Fedora | Marketing | roger.fedora@tryhatme.com | win-3460 |
| Yani Zubair | IT | yani.zubair@tryhatme.com | win-3449 |
| Miguel O'Donnell | Sales | miguel.odonnell@tryhatme.com | win-3451 |
| Cain Omoore | Sales | cain.omoore@tryhatme.com | win-3452 |
| Kyra Flores | Sales | kyra.flores@tryhatme.com | win-3453 |
| Amna Espinoza | Sales | amna.espinoza@tryhatme.com | win-3454 |
| Ashwin Johnston | Sales | ashwin.johnston@tryhatme.com | win-3455 |
| Safa Prince | Sales | safa.prince@tryhatme.com | win-3456 |
| Diego Summers | Sales | diego.summers@tryhatme.com | win-3457 |
| Armaan Terry | Sales | armaan.terry@tryhatme.com | win-3458 |

---

## Attack Chain Summary

```
T1566.001  04:18:15  Spear phish delivered → michael.ascot@tryhatme.com (win-3450)
                     Sender: john@hatmakereurope.xyz
                     Attachment: ImportantInvoice-Febrary.zip (typo = IoC)

T1204.002  ~04:39   Attachment opened → payload executed on win-3450

T1059.001  04:39:45  PowerView.ps1 dropped to C:\Users\michael.ascot\Downloads\
                     powershell.exe (PID 9060) — AD reconnaissance tool

T1021.002  04:41:40  net.exe maps \\FILESRV-01\SSF-FinancialRecords → Z:
                     Parent: powershell.exe (PID 3728) from Downloads directory

T1039      04:42:27  Robocopy.exe stages Z:\ → C:\Users\michael.ascot\Downloads\exfiltration\
T1074.001            Working dir: Z:\ | /E flag = all subdirectories
                     Parent: powershell.exe (PID 3728)

T1070      04:42:38  net use Z: /delete → drive unmapped (anti-forensics)
                     11 seconds after Robocopy began — fast cleanup

T1048.003  04:43:25  nslookup.exe queries UEsDBBQ...haz4rdw4re.io
T1071.004            DNS exfiltration — base64 ZIP chunks as subdomains
                     UEsDB = base64(PK\x03\x04) = ZIP magic bytes
                     ~10 additional DNS queries follow (batch)
```

**Total dwell time: ~25 minutes (04:18 spear phish → 04:43 exfiltration detected)**

---

## Alert-by-Alert Analysis

### FALSE POSITIVES (21 alerts)

The majority of alerts were noisy detections of legitimate Windows system processes and generic spam. All correctly classified as FP.

**Recurring FP patterns:**

| Pattern | Alerts | Reason |
|---|---|---|
| `taskhostw.exe KEYROAMING` from `svchost.exe` | 1002, 1007, 1019, 1021 | Legitimate Windows credential roaming task |
| `taskhostw.exe NGCKeyPregen` from `svchost.exe` | 1016 | Legitimate Windows Hello key pregeneration |
| `TrustedInstaller.exe` from `services.exe` | 1001, 1015 | Legitimate Windows Modules Installer service |
| `WUDFHost.exe` from `services.exe` | 1008, 1010 | Legitimate Windows User-Mode Driver Framework |
| `rdpclip.exe` from `svchost.exe` | 1006, 1009 | Legitimate RDP clipboard service |
| `svchost.exe -k wsappx` from `services.exe` | 1012 | Legitimate Windows Store app service |
| External domain spam (`.xyz`, `.me`, `.online`) | 1000, 1003, 1004, 1011, 1013, 1014, 1017, 1018 | Generic spam — detection rule needs tuning per SOC Lead |

> [!note]
> **The SOC Lead flagged the external TLD detection rule as needing fine-tuning.** All eight spam email alerts were low-severity FPs. A tuned rule would filter generic spam (no attachment, no link, no personalization) from targeted phishing attempts. Key differentiators: presence of attachment, personalized content, financial/urgency lure, and known-malicious sender domain.

> [!tip]
> **Memorize legitimate Windows parent-child process relationships.** The most common FP generators in Windows Sysmon environments: `services.exe → TrustedInstaller.exe`, `services.exe → svchost.exe`, `svchost.exe → taskhostw.exe`, `svchost.exe → rdpclip.exe`. These fire repeatedly and should be tuned out or auto-closed to reduce analyst fatigue.

---

### TRUE POSITIVES (15 alerts)

#### Alert 1005 — Initial Access: Spear Phishing with Malicious Attachment

**Time:** `05/13/2026 04:18:15`
**Host:** N/A (email)
**Severity:** Low → **Escalate as High**

This activity is classified as a True Positive. A targeted spear phishing email was sent from `john@hatmakereurope.xyz` to CEO Michael Ascot (`michael.ascot@tryhatme.com`) at `04:18:15`. The email employed a Business Email Compromise lure — urgent overdue payment with threat of legal action — designed to pressure the CEO into opening the attachment `ImportantInvoice-Febrary.zip` without scrutiny. The deliberate typo in the filename ("Febrary" instead of "February") is a common indicator of attacker-crafted documents. The sender domain `hatmakereurope.xyz` uses the same `.xyz` TLD observed in concurrent spam campaigns against TryHatMe, suggesting a coordinated campaign. The CEO is the highest-value target in the organization — compromise of `win-3450` provides domain admin-level access and access to all executive communications and files.

Escalation required immediately. The ZIP attachment likely contains a malicious payload (script, macro-enabled document, or executable). If opened, full compromise of `win-3450` is expected. The organizational impact of CEO account compromise includes exposure of board communications, financial data, strategic plans, and potential for BEC fraud using the CEO's identity.

**IOCs:**

| Indicator | Type | Notes |
|---|---|---|
| `john@hatmakereurope.xyz` | Email sender | Attacker-controlled spear phishing domain |
| `ImportantInvoice-Febrary.zip` | Attachment | Typo in filename — malicious payload |
| `hatmakereurope.xyz` | Domain | Attacker-controlled |
| `michael.ascot@tryhatme.com` | Target | CEO — highest value target |
| `win-3450` | Host | CEO workstation |

**MITRE:** T1566.001 (Spearphishing Attachment), T1204.002 (User Execution: Malicious File)

---

#### Alert 1020 — Execution: PowerView.ps1 Dropped to Downloads

**Time:** `05/13/2026 04:39:45`
**Host:** `win-3450` (Michael Ascot, CEO)
**Severity:** Low → **Escalate as Critical**

This activity is classified as a True Positive. `powershell.exe` (PID 9060) created `PowerView.ps1` in `C:\Users\michael.ascot\Downloads\` on `win-3450` at `04:39:45` — 21 minutes after the phishing email arrived, confirming the attachment was opened and the payload executed. PowerView is a well-known Active Directory enumeration tool from the PowerSploit framework, used by threat actors to discover domain users, groups, computers, trusts, and ACLs. It has no legitimate business use on an end-user workstation. This marks the transition from initial access to active reconnaissance. The 21-minute gap between email delivery and execution suggests the CEO manually opened the attachment after reading the email.

Immediate escalation required. The threat actor has achieved execution on the CEO's workstation and is conducting domain reconnaissance. Lateral movement to other hosts and data access are imminent. The organizational impact extends beyond `win-3450` — AD enumeration enables the attacker to identify high-value targets across the entire TryHatMe domain.

**IOCs:**

| Indicator | Type | Notes |
|---|---|---|
| `PowerView.ps1` | File | AD recon tool — PowerSploit framework |
| `C:\Users\michael.ascot\Downloads\PowerView.ps1` | File path | Payload drop location |
| `powershell.exe` PID 9060 | Process | Initial execution engine |
| `win-3450` | Host | Compromised CEO workstation |

**MITRE:** T1059.001 (PowerShell), T1087 (Account Discovery), T1069 (Permission Groups Discovery), T1018 (Remote System Discovery)

---

#### Alert 1022 — Collection: Financial Records Share Mapped

**Time:** `05/13/2026 04:41:40`
**Host:** `win-3450` (Michael Ascot, CEO)
**Severity:** Medium → **Escalate as Critical**

This activity is classified as a True Positive. `net.exe` (PID 5784) was spawned by `powershell.exe` (PID 3728) from `C:\Users\michael.ascot\Downloads\` at `04:41:40`, mapping `\\FILESRV-01\SSF-FinancialRecords` to drive `Z:`. The parent PowerShell session running from the Downloads directory is the attacker's established foothold. The attacker is leveraging CEO credentials — which carry broad organizational permissions — to access the company's financial records file server. The share name `SSF-FinancialRecords` indicates sensitive financial data. The attack has progressed from reconnaissance to active data access within 2 minutes of dropping PowerView.

Immediate escalation required. Financial records are being actively accessed using the CEO's credentials. Depending on the contents of `SSF-FinancialRecords`, this may constitute a breach of PCI-DSS, GDPR, or other regulatory frameworks, triggering mandatory notification obligations. `FILESRV-01` must be isolated and access logs preserved immediately.

**IOCs:**

| Indicator | Type | Notes |
|---|---|---|
| `net.exe` PID 5784 | Process | Share mapping — spawned by malicious PowerShell |
| `\\FILESRV-01\SSF-FinancialRecords` | Network share | Financial records — sensitive data |
| `Z:` | Drive letter | Mapped by attacker |
| `powershell.exe` PID 3728 | Parent | Attacker's persistent PowerShell session |
| `FILESRV-01` | Server | File server hosting financial data |

**MITRE:** T1021.002 (SMB/Windows Admin Shares), T1039 (Data from Network Shared Drive)

---

#### Alert 1023 — Collection: Data Staged Locally via Robocopy

**Time:** `05/13/2026 04:42:27`
**Host:** `win-3450` (Michael Ascot, CEO)
**Severity:** Low → **Escalate as Critical**

This activity is classified as a True Positive. `Robocopy.exe` (PID 8356) was spawned by `powershell.exe` (PID 3728) at `04:42:27`, executing from working directory `Z:\` (the mapped financial share) and copying all contents to `C:\Users\michael.ascot\Downloads\exfiltration\` using the `/E` flag (recursive, including empty directories). The destination folder name `exfiltration` leaves no ambiguity about intent. This is active data staging — the threat actor is consolidating financial records locally before exfiltration. The use of Robocopy (`/E` flag) suggests a thorough, automated copy of the entire share structure.

Immediate escalation required. Financial data is being actively staged for exfiltration. Network isolation of `win-3450` must occur immediately to prevent the staged data from leaving the organization. The organizational impact includes potential breach of financial records affecting business strategy, partner relationships, and regulatory compliance.

**IOCs:**

| Indicator | Type | Notes |
|---|---|---|
| `Robocopy.exe` PID 8356 | Process | Data staging tool |
| `C:\Users\michael.ascot\Downloads\exfiltration\` | File path | Staging directory — named by attacker |
| `Z:\` | Working directory | Source: mapped financial share |
| `/E` flag | Command argument | Recursive copy — all files and subdirectories |
| `powershell.exe` PID 3728 | Parent | Attacker's persistent PowerShell session |

**MITRE:** T1074.001 (Local Data Staging), T1039 (Data from Network Shared Drive)

---

#### Alert 1024 — Defense Evasion: Network Drive Unmapped

**Time:** `05/13/2026 04:42:38`
**Host:** `win-3450` (Michael Ascot, CEO)
**Severity:** Medium → **Escalate**

This activity is classified as a True Positive. `net.exe` (PID 8004) spawned by `powershell.exe` (PID 3728) at `04:42:38` executed `net use Z: /delete`, removing the mapped `\\FILESRV-01\SSF-FinancialRecords` drive — just 11 seconds after Robocopy began in alert 1023. This is deliberate anti-forensics: the attacker removed evidence of the network share connection immediately after staging completed (or while still in progress). The 11-second window suggests Robocopy either completed very quickly (small share) or the attacker removed the mapping while the copy was still running, relying on Robocopy's local buffering. The staged data remains in `C:\Users\michael.ascot\Downloads\exfiltration\`.

**IOCs:**

| Indicator | Type | Notes |
|---|---|---|
| `net use Z: /delete` | Command | Anti-forensics — share removal |
| `net.exe` PID 8004 | Process | Share deletion |
| `powershell.exe` PID 3728 | Parent | Attacker's persistent session |

**MITRE:** T1070 (Indicator Removal), T1070.005 (Network Share Connection Removal)

---

#### Alert 1025 — Exfiltration: DNS Tunneling via nslookup

**Time:** `05/13/2026 04:43:25`
**Host:** `win-3450` (Michael Ascot, CEO)
**Severity:** High

This activity is classified as a True Positive. `nslookup.exe` (PID 5520) was spawned by `powershell.exe` (PID 3728) at `04:43:25`, querying `UEsDBBQAAAAIANigLlfVU3cDIgAAAI.haz4rdw4re.io` from working directory `C:\Users\michael.ascot\Downloads\exfiltration\`. The subdomain `UEsDBBQAAAAIANigLlfVU3cDIgAAAI` is base64-encoded data — `UEsDB` decodes to `PK\x03\x04`, the ZIP file magic bytes, confirming the staged financial records are being exfiltrated as base64-encoded chunks embedded in DNS query subdomains to the attacker-controlled domain `haz4rdw4re.io`. DNS exfiltration bypasses egress firewall rules that block direct outbound connections while permitting DNS traffic. Approximately 10 additional `nslookup.exe` queries followed in rapid succession, each carrying subsequent chunks of the exfiltrated data.

This represents the completion of the attack chain — financial data has likely left the organization. Immediate notification to legal, compliance, and executive leadership is required. Regulatory breach notification obligations (PCI-DSS, GDPR) must be assessed.

**IOCs:**

| Indicator | Type | Notes |
|---|---|---|
| `haz4rdw4re.io` | Domain | Attacker C2 — DNS exfiltration endpoint |
| `UEsDBBQAAAAIANigLlfVU3cDIgAAAI.haz4rdw4re.io` | DNS query | Base64 ZIP data chunk |
| `UEsDB` | Base64 prefix | Decodes to `PK\x03\x04` — ZIP magic bytes |
| `nslookup.exe` PID 5520 | Process | DNS exfiltration tool |
| `powershell.exe` PID 3728 | Parent | Attacker's persistent session |
| `C:\Users\michael.ascot\Downloads\exfiltration\` | Working dir | Staged data source |
| `win-3450` | Host | Exfiltration source |

**MITRE:** T1048.003 (Exfiltration Over Unencrypted Protocol: DNS), T1071.004 (Application Layer Protocol: DNS)

---

#### Alerts 1026-1034 — Exfiltration: Continued DNS Tunneling (Batch)

**Time:** `04:43:25` onward
**Host:** `win-3450`

All subsequent high-severity `nslookup.exe` alerts follow the identical pattern established in alert 1025 — `nslookup.exe` spawned by `powershell.exe` PID 3728 from `C:\Users\michael.ascot\Downloads\exfiltration\`, querying base64-encoded subdomains of `haz4rdw4re.io`. Each query represents one chunk of the exfiltrated financial data ZIP. All classified as True Positive and batch-closed referencing alert 1025 analysis.

---

## Key Concepts

**DNS exfiltration via base64-encoded subdomains**
DNS is often permitted through firewalls that block direct outbound connections. Attackers encode data as base64 strings and embed them as subdomains of attacker-controlled domains. The DNS query travels through the corporate DNS resolver to the attacker's authoritative DNS server, which logs the subdomain (and thus the encoded data). The `UEsDB` prefix decoding to the ZIP magic bytes `PK\x03\x04` is a reliable indicator — legitimate DNS queries don't start with ZIP file headers. Detection: monitor for high-frequency DNS queries to a single domain with long, random-looking subdomains, especially from processes like `nslookup.exe`, `powershell.exe`, or `cmd.exe`.

**PowerView.ps1 as a post-exploitation indicator**
PowerView is part of the PowerSploit offensive framework, widely used in red team and threat actor operations for Active Directory enumeration. Its presence on an end-user workstation is an unambiguous malicious indicator — it has no legitimate business use case outside of authorized penetration testing. File creation events (Sysmon Event ID 11) for `PowerView.ps1`, `PowerSploit.ps1`, `BloodHound.ps1`, or `SharpHound.exe` in user profile directories are high-confidence TP indicators.

**Robocopy as a data staging tool**
`Robocopy.exe` is a legitimate Windows utility for robust file copying, but the `/E` flag (copy all subdirectories including empty ones) combined with a destination folder named `exfiltration` and a parent process of `powershell.exe` running from a user Downloads directory is unambiguously malicious. Defenders should alert on: Robocopy spawned by non-system parents, Robocopy with network share sources or suspicious destination paths, and Robocopy execution outside of normal business hours.

**The 11-second anti-forensics window**
The gap between Robocopy starting (`04:42:27`) and the drive being unmapped (`04:42:38`) reveals a scripted, automated attack. Human operators don't work that fast — this was a PowerShell script executing sequentially: map share → robocopy → unmap → exfiltrate. The automation speed is itself a detection signal: correlate `net use` (map) → `Robocopy` → `net use /delete` events within short windows on the same host.

**Spear phishing filename typos as IoCs**
`ImportantInvoice-Febrary.zip` contains "Febrary" — a misspelling of "February." Attackers frequently introduce deliberate or accidental typos in attachment filenames. Regex-based detection for common month misspellings (`Febrary`, `Januray`, `Decmber`) or financial document terms with typos (`Inovice`, `Invoiec`, `Recipt`) in email attachment names can catch phishing at the delivery stage before execution.

---

## Detection Engineering

### Sysmon Hunt Queries (Splunk/KQL)

```
# PowerView or offensive PS tools dropped in user directories
event.code:11 file.path:*PowerView* OR file.path:*PowerSploit* OR file.path:*SharpHound*

# Robocopy spawned by non-system process
event.code:1 process.name:Robocopy.exe NOT process.parent.name:(services.exe OR svchost.exe OR msiexec.exe)

# net.exe mapping network shares from PowerShell
event.code:1 process.name:net.exe process.parent.name:powershell.exe process.command_line:*use*\\\\*

# nslookup spawned by PowerShell (DNS exfil indicator)
event.code:1 process.name:nslookup.exe process.parent.name:powershell.exe

# Rapid map→copy→unmap sequence (within 60 seconds on same host)
event.code:1 process.name:net.exe process.command_line:*use* 
| correlate with Robocopy.exe within 60s on same host
| correlate with "net use * /delete" within 120s on same host
```

### DNS Exfiltration Detection

```
# Long subdomain queries (>50 chars) to uncommon domains
dns.query.name.length > 50 AND NOT dns.query.name:*.microsoft.com 
  AND NOT dns.query.name:*.google.com [etc]

# High-frequency queries to single domain from single host
| stats count by src_ip, dns.query.registered_domain
| where count > 20
```

---

## Lessons Learned

1. **Deliberate filename typos are phishing IoCs.** `ImportantInvoice-Febrary.zip` — "Febrary" is not a word. Build detection rules for common misspellings in financial document attachment names. Alert on these at Low severity; escalate if the recipient is a high-value target (C-suite, Finance, IT).

2. **PowerView.ps1 in a user's Downloads folder is a critical alert regardless of severity.** The room classified this as Low severity — in a real environment it should auto-escalate to Critical. Any offensive framework tool appearing outside of authorized pentest windows is an immediate incident.

3. **DNS exfiltration is detectable by base64 ZIP magic bytes in subdomain queries.** `UEsDB` in a DNS subdomain = ZIP file header. Build a regex for base64-encoded file magic bytes in DNS queries: `UEsD` (ZIP), `TVqQ` (MZ/PE), `f0VM` (ELF), `77ux` (PDF).

4. **The automation speed of an attack reveals scripted execution.** Map share → Robocopy → unmap in 11 seconds is machine speed. Correlating these events temporally on the same host provides high-confidence detection that doesn't depend on individual alert quality.

5. **Batch-closing identical alerts with a reference to the first TP analysis is correct SOC practice.** Alerts 1026-1034 were all the same DNS exfiltration pattern. Documenting once and referencing is efficient and accurate — don't write the same report 10 times.

6. **Organizational impact framing matters in escalation reports.** "Financial data accessed" is insufficient. "Access to `SSF-FinancialRecords` may trigger PCI-DSS breach notification requirements and constitutes material risk to TryHatMe's financial and competitive position" gives leadership the context to make isolation decisions quickly.

---

## Full IOC List

| Indicator | Type | Alert |
|---|---|---|
| `john@hatmakereurope.xyz` | Email sender | 1005 |
| `hatmakereurope.xyz` | Domain | 1005 |
| `ImportantInvoice-Febrary.zip` | Filename | 1005 |
| `PowerView.ps1` | Filename | 1020 |
| `C:\Users\michael.ascot\Downloads\PowerView.ps1` | File path | 1020 |
| `C:\Users\michael.ascot\Downloads\exfiltration\` | Directory | 1023, 1025 |
| `\\FILESRV-01\SSF-FinancialRecords` | Network share | 1022 |
| `FILESRV-01` | Server | 1022 |
| `haz4rdw4re.io` | C2 domain | 1025-1034 |
| `powershell.exe` PID 3728 | Process | 1022-1025 |
| `win-3450` | Host | 1005-1025 |
| `michael.ascot@tryhatme.com` | Account | 1005-1025 |

---

*TryHackMe — Phishing Unfolding | 1910 pts | 1st Place | 100% TP / 100% FP ✅*
