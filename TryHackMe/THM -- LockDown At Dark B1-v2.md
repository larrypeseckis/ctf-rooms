---
tags:
  - CTF
  - TryHackMe
  - writeup
  - blue-team
  - SOC
  - incident-response
  - insider-threat
  - ransomware
  - defense-evasion
  - persistence
  - privilege-escalation
  - data-exfiltration
  - vpn-compromise
  - mitre-t1078
  - mitre-t1486
  - mitre-t1562
  - mitre-t1053
  - mitre-t1560
  - mitre-t1048
difficulty: Medium
platform: TryHackMe
date: 2026-05-19
status: Complete
score: 351/400
classification: 150/150 (perfect)
---

# SOC Simulator — LockDown At Dark B1-v2

## Summary

A former Senior Software Engineer (Laren Bane) exploited retained VPN credentials to access the TryHatMe corporate network at 04:18 AM. Over the next 30 minutes, the attacker downloaded a ransomware payload (`sdFG67.exe`) from C2 domain `funhatsarehere.thm`, bypassed Windows Defender by disabling all real-time protections via PowerShell, escalated to Domain Administrator using cached credentials stored in Windows Credential Manager, established persistence via a scheduled task, staged company data with WinRAR, and exfiltrated via FTP. Three unrelated alerts — employee AV-blocked game/software downloads and a single failed VPN login — were correctly classified as False Positives or no-escalation TPs. Perfect classification score (150/150).

**Score: 351/400 | Classification: 150/150 | Escalation: 105/150 | Report: 96/100**

---

## Company Directory

| Name | Role | Email | Host | IP |
|---|---|---|---|---|
| Amanda Lee | Finance Manager | amanda.lee@tryhatme.com | FINANCE2-TRYHATME | 10.0.2.18 |
| Rebecca Dawson | Sales Rep | rebecca.dawson@tryhatme.com | SALES-TRYHATME | 10.0.2.15 |
| Andrew Miller | IT Manager | andrew.miller@tryhatme.com | IT-TRYHATME | 10.0.2.48 |
| Diego Simeone | Marketing | diego.simeone@tryhatme.com | MARKETING-TRYHATME | 10.0.2.17 |
| Armaan Terry | Product Designer | armaan.terry@tryhatme.com | DESIGN-TRYHATME | 10.0.2.66 |
| Liam Espinoza | Finance Controller | liam.espinoza@tryhatme.com | FINANCE-TRYHATME | 10.0.2.12 |
| **Laren Bane** | **Former Sr. SW Engineer** | laren.bane@tryhatme.com | WEB-TRYHATME | 10.0.2.27 |
| Yani Zubair | IT Engineer | yani.zubair@tryhatme.com | WEB2-TRYHATME | 10.0.2.19 |

**Key handover flags:**
- `Laren.Bane` — former employee, access being revoked, monitor all connections
- IT team has Domain Admin access — plaintext password file exists somewhere
- Employee complaint about Defender blocking downloads — no escalation needed (Sally)

---

## Alert Summary

| Alert | Type | Classification | Escalate | Notes |
|---|---|---|---|---|
| 3001 | VPN login — laren.bane | TP | Yes | Former employee — explicit watch flag |
| 3002 | Excel open — Rebecca Dawson | FP | No | Legitimate file, explorer.exe parent |
| 3003 | DNS query — funhatsarehere.thm | TP | Yes | C2 domain — 18s before download |
| 3004 | sdFG67.exe download (attempt 1) | TP | Yes | Ransomware payload via Edge |
| 3005 | Trojan:Win32/Ransomware quarantined | TP | No | AV blocked before execution |
| 3006 | PowerShell disables Defender | TP | Yes | Defense evasion — all 4 protections |
| 3007 | sdFG67.exe download (attempt 2) | TP | Yes | Empty hash = malicious indicator |
| 3008 | runas /savecred → Administrator | TP | Yes | Domain Admin escalation via cached creds |
| 3009 | schtasks SystemUpdate → sdFG67.exe | TP | Yes | Persistence — ONLOGON, SYSTEM |
| 3010 | PacMan.exe blocked — Armaan Terry | TP | No | Sally's handover — no escalation |
| 3011 | WinRAR -hp → all_encrypted.rar | TP | Yes | Data staging — double extortion |
| 3012 | GitHub DNS — Andrew Miller | FP | No | Legitimate IT activity |
| 3013 | PowerShell FTP → 94.23.18.204:21 | TP | Yes | Data exfiltration confirmed |
| 3014 | Internal connection — Andrew Miller | FP | No | Legitimate IT/backup activity |
| 3015 | KMSTools blocked — Diego Simeone | TP | No | Sally's handover — no escalation |
| 3016 | VPN login failed — Rebecca Dawson | FP | No | Single failure — no brute force |
| 3017 | wbadmin backup — Andrew Miller | FP | No | Legitimate IT backup |
| 3018 | KMSTools quarantine — Diego Simeone | TP | No | Completion event for 3015 |

---

## Primary Attack Chain: Laren Bane Insider Threat

```
04:18:28  3001  laren.bane VPN login from 2.120.15.78 → assigned 10.0.2.27
                Former employee — access not yet fully revoked
                ↓
04:21:47  3003  DNS: funhatsarehere.thm → 45.84.191.198 (C2 domain)
                msedge.exe PID 3340 — 18 seconds before download
                ↓
04:22:05  3004  sdFG67.exe downloaded via Edge from 45.84.191.198
                C:\Users\Laren.Bane\Downloads\sdFG67.exe
                MD5: 52404AD37CFAFDF489138D3875387D50
                SHA256: 71A40DD26769A2AE0256AE54F02F22EC6A60C9AC8AABE5BA3773EEDDDE22B756
                ↓
04:23:07  3005  Trojan:Win32/Ransomware QUARANTINED by Defender ← BLOCKED
                ThreatID: 2147754501 | ExecutionStatus: Suspended
                ↓
04:25:34  3006  PowerShell disables ALL Defender protections:
                Set-MpPreference -DisableRealtimeMonitoring 1
                Set-MpPreference -DisableBehaviorMonitoring 1
                Set-MpPreference -DisableScriptScanning 1
                Set-MpPreference -DisableBlockAtFirstSeen 1
                ↓
04:27:35  3007  sdFG67.exe re-downloaded (attempt 2)
                MD5: D41D8CD98F00B204E9800998ECF8427E ← EMPTY FILE HASH = MALICIOUS
                SHA256: E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855
                ↓
04:30:45  3008  runas.exe /user:Administrator /savecred → Domain Admin
                Cached Domain Admin credentials in Windows Credential Manager
                Test command: "cmd.exe /c echo Privilege escalation successful"
                ↓
04:31:31  3009  schtasks /create /sc ONLOGON /tn "SystemUpdate"
                /tr "C:\Users\Laren.Bane\Downloads\sdFG67.exe" /ru SYSTEM
                Running as TRYHATME\Administrator
                ↓
04:38:16  3011  WinRAR.exe a -hp"supersecure" all_encrypted.rar Documents
                Password-encrypted archive — filenames AND contents hidden
                Running as TRYHATME\Administrator
                ↓
04:47:07  3013  powershell.exe → 94.23.18.204:21 (FTP)
                Data exfiltration — all_encrypted.rar transferred out
                TRYHATME\Administrator | Source: 10.0.2.3
```

---

## Key Technical Details

### Alert 3001 — VPN Login (Former Employee)
- **Source IP:** `2.120.15.78` — check TryDetectThis
- **Username:** `laren.bane` — explicitly flagged in SOC handover
- **Assigned VPN IP:** `10.0.2.27` (Laren Bane's former workstation)
- **Protocol:** IPsec | **Session:** opened
- **Why critical:** Off-hours (04:18 AM), former employee, handover watch flag

### Alert 3003 — C2 DNS Query
- **Domain:** `funhatsarehere.thm` → `45.84.191.198`
- **Process:** `msedge.exe` PID 3340 — same parent PID as download in 3004
- **Timing:** 18 seconds before `sdFG67.exe` download — confirms delivery chain
- **C2 infrastructure:** `45.84.191.198` — malware distribution server

### Alert 3005 — Ransomware Quarantined (No Escalation)
- **Threat:** `Trojan:Win32/Ransomware` | ThreatID: `2147754501`
- **Action:** Deleted | ExecutionStatus: Suspended
- **Escalation logic:** AV quarantined before execution = no additional escalation required
- **BUT:** Part of escalated chain (3001, 3003, 3004) — overall incident already escalated

### Alert 3007 — Empty File Hash Indicator
- **MD5:** `D41D8CD98F00B204E9800998ECF8427E` = hash of zero-byte empty file
- **In this context:** Confirmed malicious indicator — download intercepted or placeholder written
- **Key rule:** Empty file hash on a ransomware executable = TP in TryHatMe environment

### Alert 3008 — Domain Admin via Saved Credentials
- **Command:** `runas.exe /user:Administrator /savecred`
- **`/savecred` flag:** Uses cached credentials from Windows Credential Manager
- **Why it worked:** IT team stored Domain Admin password in plaintext (handover note) — Laren Bane knew it from his time as Senior SW Engineer
- **Impact:** Full domain compromise — all hosts, all accounts, all data accessible

### Alert 3009 — Ransomware Persistence
- **Task name:** `SystemUpdate` (masquerades as legitimate Windows task)
- **Executable:** `C:\Users\Laren.Bane\Downloads\sdFG67.exe`
- **Trigger:** `ONLOGON` — executes on every login
- **Run as:** `SYSTEM` — maximum host privilege
- **Critical:** Do NOT reboot WEB-TRYHATME until task is removed

### Alert 3011 — Data Staging (WinRAR)
- **Command:** `WinRAR.exe a -hp"supersecure" all_encrypted.rar Documents`
- **`-hp` flag:** Encrypts both file contents AND filenames (stronger than `-p`)
- **Archive password:** `supersecure`
- **Double extortion:** Data stolen + ransomware deployed — leverage for ransom demand
- **Running as:** `TRYHATME\Administrator`

### Alert 3013 — FTP Exfiltration
- **Destination:** `94.23.18.204:21` (FTP) — check TryDetectThis
- **Process:** `powershell.exe` PID 8520 — scripted FTP transfer
- **Source:** `10.0.2.3` on `WEB-TRYHATME`
- **Timing:** 8m51s after WinRAR staging — archive complete before transfer

---

## False Positives

### 3002 — Excel Open (Rebecca Dawson)
`Sales_Projections_2025.xls` opened via `explorer.exe` — user double-clicked file. Legitimate business document in organized path. FP.

### 3010 / 3015 / 3018 — Blocked Software Downloads
Per Sally's handover: employee complaints about Defender blocking downloads. Armaan Terry downloaded `PacMan.exe` (Trojan:Win32/Pacman), Diego Simeone downloaded `KMSTools Lite.exe` (Trojan:Win32/Pomal!rfn). Both blocked before execution. TP but no escalation per handover guidance.

### 3012 / 3014 / 3017 — Andrew Miller IT Activity
- 3012: PowerShell → `github.com` — legitimate IT admin GitHub access
- 3014: PowerShell → `10.0.99.99` — undocumented internal management IP, legitimate admin task
- 3017: `wbadmin.exe` backup to `\\10.0.100.100\backups` — legitimate scheduled backup

### 3016 — Rebecca Dawson Single Failed VPN Login
Single failed VPN attempt from `2.120.14.86` — not a brute force pattern, consistent with mistyped password or wrong device. FP.

---

## IOC Master List

| Indicator | Type | Notes |
|---|---|---|
| `2.120.15.78` | Source IP | Laren Bane VPN login origin |
| `laren.bane` | Username | Former employee — compromised |
| `funhatsarehere.thm` | C2 Domain | Malware distribution |
| `45.84.191.198` | C2 IP | funhatsarehere.thm resolved |
| `sdFG67.exe` | Filename | Ransomware payload |
| `52404AD37CFAFDF489138D3875387D50` | MD5 | sdFG67.exe (attempt 1) |
| `71A40DD26769A2AE0256AE54F02F22EC6A60C9AC8AABE5BA3773EEDDDE22B756` | SHA256 | sdFG67.exe (attempt 1) |
| `D41D8CD98F00B204E9800998ECF8427E` | MD5 | Empty file hash = malicious |
| `Trojan:Win32/Ransomware` | Threat name | ThreatID: 2147754501 |
| `SystemUpdate` | Scheduled task | Ransomware persistence |
| `all_encrypted.rar` | Filename | Staged data archive |
| `supersecure` | Archive password | WinRAR encryption key |
| `94.23.18.204` | Exfil IP | FTP exfiltration server |
| `WEB-TRYHATME` / `10.0.2.27` | Host | Primary compromise target |
| `TRYHATME\Administrator` | Account | Domain Admin — compromised |

---

## Calibration Notes (Score: 351/400)

**Perfect classification (150/150)** — all TPs and FPs correct.

**Escalation (105/150)** — likely deductions:
- AV-blocked alerts (3005, 3010, 3015, 3018) escalation reasoning could be more explicitly linked to the attack chain context
- Specify whether no-escalation TPs are standalone or chain-linked

**Report (96/100)** — minor feedback:
- Specify source URL/domain of malicious file downloads more explicitly (e.g., "downloaded from `http://funhatsarehere.thm/sdFG67.exe` via Edge")
- Include full tool paths and versions
- Include all relevant IOCs even for no-escalation alerts

---

## Key Concepts

**Empty file MD5 as a malicious indicator**
`D41D8CD98F00B204E9800998ECF8427E` is the universally known MD5 hash of a zero-byte empty file. In a context where a ransomware executable was just downloaded, an empty hash means the download was intercepted mid-stream, the file was created as a placeholder before content was written, or the content was immediately deleted. In the TryHatMe simulator this hash is treated as a confirmed malicious indicator — not a benign empty file.

**`/savecred` flag as insider threat enabler**
`runas /savecred` silently uses credentials cached in Windows Credential Manager without prompting for a password. Former employees who worked with Domain Admin credentials may have those credentials cached on their old workstations. This is why offboarding must include: (1) clearing Credential Manager on all workstations the employee used, (2) rotating Domain Admin passwords before access revocation, and (3) not storing passwords in plaintext files accessible to departing employees.

**WinRAR `-hp` vs `-p` flag**
`-p` encrypts file contents only. `-hp` encrypts both file contents AND filenames — making forensic analysis significantly harder as investigators can't see what was archived even after seizing the machine. The presence of `-hp` in a WinRAR command from a non-administrative context is a high-confidence staging indicator.

**Double extortion ransomware pattern**
Modern ransomware attacks follow a two-phase approach: (1) exfiltrate data before encrypting, (2) threaten to publish stolen data if ransom isn't paid. This gives the attacker two leverage points. The WinRAR staging (3011) followed by FTP exfiltration (3013) before ransomware execution (3009 persistence) is the classic double extortion sequence.

---

## Lessons Learned

1. **Former employee offboarding must include immediate credential rotation.** Laren Bane accessed the network 5+ days after the decision to revoke access. Domain Admin password rotation should happen on the day of departure, not "next week."

2. **Cached credentials in Windows Credential Manager are a Domain Admin risk.** IT staff using `/savecred` with Domain Admin accounts leave those credentials cached on workstations. Enforce policies against caching privileged credentials and audit Credential Manager contents regularly.

3. **Empty file hash (`D41D8CD98F00B204E9800998ECF8427E`) on an executable = TP.** Zero-byte executables don't exist legitimately. This hash in the context of a malware download indicates interception or placeholder staging.

4. **Scheduled task names mimicking Windows services require proactive hunting.** `SystemUpdate` looks legitimate alongside `WindowsUpdate`, `SystemMaintenance` etc. Hunt for scheduled tasks created outside normal maintenance windows, running as SYSTEM, pointing to user profile directories.

5. **WinRAR with `-hp` flag from non-standard processes = immediate staging alert.** Legitimate backup tools don't use WinRAR with password encryption. Flag `WinRAR.exe a -hp` in any process ancestry that includes PowerShell, cmd.exe spawned from unusual parents, or non-backup scheduled tasks.

---

*TryHackMe SOC Simulator — LockDown At Dark B1-v2 | Score: 351/400 | Classification: 150/150 ✅*
