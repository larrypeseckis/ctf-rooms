---
tags:
  - SOC
  - LetsDefend
  - blue-team
  - active-directory
  - kerberos
  - as-rep-roasting
  - dfir
  - event-log-analysis
  - powershell
  - prefetch
  - impacket
  - lateral-movement
  - mitre-t1558-004
  - mitre-t1078-002
difficulty: Medium
platform: LetsDefend
date: 2026-05-08
status: Closed
verdict: True Positive — Active Directory Compromise
alert_id: LD-AS-REP-Sopranos
---

# AS-REP Roasting Investigation — LetsDefend

## Summary

A SOC alert from a domain controller flagged unusual Kerberos ticket requests, prompting an investigation across DC and workstation event logs. The investigation revealed an AS-REP roasting attack against a domain user account (`Corrado`) with `DONT_REQ_PREAUTH` set, followed by offline hash cracking and lateral movement to the user's workstation via Impacket-style remote execution. The attacker's full kill chain — from initial Kerberos enumeration through credential access, lateral movement, and on-host reconnaissance — was reconstructed from Windows Security event logs and prefetch artifacts. The investigation also exposed three high-confidence detection signatures: AS-REP RC4 encryption requests with `PreAuthType=0`, the Impacket "ANONYMOUS LOGON → user account" SMB authentication pattern, and the `whoami` execution recorded in prefetch with sub-second proximity to first logon.

---

## Alert Details

| Field | Value |
|---|---|
| Challenge | AS-REP Investigation |
| Domain | SOPRANOS.LOCAL |
| Targeted Account | Corrado |
| Targeted SID | `S-1-5-21-3079141193-1468241477-2901848075-1108` |
| Attacker Source IP | `192[.]168[.]110[.]129` |
| Compromised Workstation | Corrado's workstation |
| Initial Detection | Anomalous Kerberos TGT request (Event ID 4768) on DC |
| Attack Window | 2024-10-05 14:42:44 → 15:01:28 (~19 minutes) |
| Artifacts Provided | DC Security.evtx, Corrado workstation Security.evtx, Corrado prefetch folder |

---

## Flags / Answers

| # | Question | Answer |
|---|---|---|
| 1 | Time of AS-REP attack | `2024-10-05 14:42:44` |
| 2 | Targeted user account | `Corrado` |
| 3 | Targeted user SID | `S-1-5-21-3079141193-1468241477-2901848075-1108` |
| 4 | Encryption algorithm | `RC4` |
| 5 | Source IP and port | `192.168.110.129:49684` |
| 6 | First logon attempt with cracked credentials | `2024-10-05 14:48:58` |
| 7 | First command executed | `whoami` |
| 8 | Time of first command execution | `2024-10-05 15:01:28` |

---

## IOCs Extracted

| Indicator | Type | Source | Notes |
|---|---|---|---|
| `192[.]168[.]110[.]129` | IP | Multiple Event 4768/4624 records | Attacker's primary operating IP |
| `Corrado` | Account | DC Security.evtx | Compromised user account; had `DONT_REQ_PREAUTH` flag set |
| `S-1-5-21-3079141193-1468241477-2901848075-1108` | SID | DC Security.evtx | Corrado's SID (RID 1108 = standard user) |
| RC4 (`0x17`) AS-REP request | TTP fingerprint | Event 4768, PreAuthType=0 | Classic AS-REP roasting signature |
| ANONYMOUS LOGON → User pattern | TTP fingerprint | Workstation 4624 chain | Impacket SMB authentication signature |
| `WHOAMI.EXE-67383F62.pf` | Forensic artifact | Corrado prefetch folder | First post-compromise recon command |
| `XYIWCCCL.EXE-59AB88DD.pf` | Forensic artifact | Corrado prefetch folder | Random-named binary; likely Impacket service binary (smbexec/psexec pattern) |
| `SHARPHOUND.EXE-97716AC5.pf` | Forensic artifact | Corrado prefetch folder | BloodHound C# AD enumeration tool |
| `KAPE.EXE-B35B8824.pf` | Forensic artifact | Corrado prefetch folder | Forensic triage tool (defender-deployed post-incident) |

> [!note]
> **Defang IPs in writeups even when on RFC1918.** `192[.]168[.]110[.]129` is a private IP and won't accidentally route anywhere, but the discipline matters when the next IP you're documenting is a public one. Habit beats vigilance.

---

## Triage

Standard Active Directory compromise investigation flow:

1. **Identify the alerted user account** → `Corrado` (per DC Event 4768 with `PreAuthType=0`)
2. **Find the AS-REP roasting event** → 4768 with `PreAuthType=0` and `TicketEncryptionType=0x17` (RC4)
3. **Pivot to the source IP** → `192.168.110.129`
4. **Enumerate activity from that IP** across DC and workstation logs
5. **Determine first logon attempt with cracked credentials**
6. **Reconstruct on-host attacker actions** via prefetch + process creation logs
7. **Identify what tooling was used** based on prefetch artifacts and authentication patterns
8. **Scope blast radius and recommend containment**

---

## Step 1 — DC Log Triage: Identify the AS-REP Event

Initial filter on the DC Security log returned **8,391 Event ID 4768 records** — a typical Kerberos-heavy domain produces TGT requests for every authentication, every logon, every machine boot. Event Viewer's GUI is unusable at this scale. Pivoted to PowerShell `Get-WinEvent` for filtering.

The hunt: **4768 events with `PreAuthType=0`** (no Kerberos pre-authentication) — the smoking gun for AS-REP roasting.

> [!warning]
> **Event Viewer's XML filter throws error 15000 on complex queries.** XPath queries with EventData filters that work in `wevtutil` and `Get-WinEvent` will fail in the Event Viewer GUI with `(15000)` "operation completed successfully" — a confusingly worded "the query is too long" error. For anything beyond simple Event ID filters, skip the GUI entirely.

```powershell
# Find all 4768s from the attacker IP (returns 2 events)
Get-WinEvent -Path "C:\Users\LetsDefend\Desktop\ChallengeFile\AS-REP\DC\logs\Security.evtx" -FilterXPath "*[System[EventID=4768]]" |
  Where-Object { $_.Message -match '192\.168\.110\.129' } |
  ForEach-Object {
    $msg = $_.Message
    $encMatch = [regex]::Match($msg, 'Ticket Encryption Type:\s+(\S+)')
    $portMatch = [regex]::Match($msg, 'Client Port:\s+(\S+)')
    [PSCustomObject]@{
      Time    = $_.TimeCreated
      EncType = $encMatch.Groups[1].Value
      Port    = $portMatch.Groups[1].Value
    }
  } | Format-Table -AutoSize
```

Output:

```
Time                   EncType  Port
----                   -------  ----
10/5/2024 2:39:42 PM   0x12     49936    ← AES256 — first attempt
10/5/2024 2:42:44 PM   0x17     49684    ← RC4 — the actual attack event
```

**Two AS-REP roasting attempts, three minutes apart.** First request used AES256 (likely tooling default), second request explicitly downgraded to RC4 for offline crackability. The RC4 request at `14:42:44` is the "real" attack event the room grades against.

> [!important]
> **AS-REP roasting attackers downgrade to RC4 on purpose.** AES256 hashes (Kerberos enctype `0x12`) are crackable but slow — orders of magnitude slower than RC4 hashes (enctype `0x17`). Modern tooling (Rubeus `/aes`, Impacket `GetNPUsers.py` with `--enctype rc4`) defaults vary; some try AES first, fall back to RC4. Two consecutive 4768/PreAuthType=0 events for the same target from the same source IP, where the second uses RC4 and the first used AES256, is a high-confidence "tool tried both encryption types" signature.

> [!tip]
> **`PreAuthType=0` on Event 4768 is the AS-REP roasting signature.** Normal Kerberos authentication uses pre-auth type 2 (encrypted timestamp). Pre-auth type 0 means the account had `DONT_REQ_PREAUTH` set in `userAccountControl` — and the KDC returned encrypted material the requester doesn't need to prove they know the password to receive. Always combine `EventID=4768 AND PreAuthType=0` in detection rules; either alone is too noisy.

---

## Step 2 — Capture the Five Required Fields from the Attack Event

Once the right 4768 was identified (RC4, port 49684, target Corrado, source 192.168.110.129), the five fields needed for Q1-Q5 came directly from the event's EventData:

| Field | Value | Q |
|---|---|---|
| TimeCreated (local, VM in UTC) | `2024-10-05 14:42:44` | Q1 |
| TargetUserName | `Corrado` | Q2 |
| TargetSid | `S-1-5-21-3079141193-1468241477-2901848075-1108` | Q3 |
| TicketEncryptionType | `RC4` (graded against tool name, not `0x17` hex) | Q4 |
| IpAddress + IpPort | `192.168.110.129:49684` | Q5 |

> [!warning]
> **The first matching event is not always the right answer.** The investigation initially anchored on the AES256 4768 (the first one chronologically) and submitted its values for Q1-Q5. Three answers came back "very close" — same minute, wrong second. The RC4 event was the one the room graded against. **Generalizable rule: filter wide, enumerate all matches, identify by attack pattern — never anchor on first match.**

> [!note]
> **The IP in EventData is `::ffff:192.168.110.129` (IPv4-mapped IPv6).** Windows DCs running dual-stack log inbound IPv4 connections in this format. Submit the dotted-quad form (`192.168.110.129`) for the answer; the `::ffff:` prefix is just IPv6 representation of the v4 address.

---

## Step 3 — Pivot to Workstation Log: Find First Logon Attempt

The DC log shows Kerberos auth events but doesn't show successful local logons to Corrado's workstation. For Q6 ("first logon attempt with cracked credentials"), the workstation Security log is canonical.

```powershell
# All authentication events on Corrado's workstation between attack and 15:00
Get-WinEvent -Path "C:\Users\LetsDefend\Desktop\ChallengeFile\AS-REP\corrado\logs\Security.evtx" -FilterXPath "*[System[(EventID>=4624 and EventID<=4634) or EventID=4648 or EventID=4672 or EventID=4768 or EventID=4769 or EventID=4776]]" |
  Where-Object { $_.TimeCreated -gt (Get-Date '2024-10-05 14:42:44') -and $_.TimeCreated -lt (Get-Date '2024-10-05 14:51:00') } |
  Sort-Object TimeCreated |
  ForEach-Object {
    $msg = $_.Message
    $newAccount = [regex]::Match($msg, 'New Logon:[\s\S]*?Account Name:\s+(\S+)').Groups[1].Value
    if (-not $newAccount) { $newAccount = [regex]::Match($msg, 'Account Name:\s+(\S+)').Groups[1].Value }
    $logonType = [regex]::Match($msg, 'Logon Type:\s+(\d+)').Groups[1].Value
    $sourceIp  = [regex]::Match($msg, 'Source Network Address:\s+(\S+)').Groups[1].Value
    [PSCustomObject]@{
      Time      = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
      EventID   = $_.Id
      Account   = $newAccount
      LogonType = $logonType
      SrcIP     = $sourceIp
    }
  } | Format-Table -AutoSize
```

Output (key events):

```
Time                EventID Account   LogonType SrcIP
----                ------- -------   --------- -----
2024-10-05 14:48:58    4624 ANONYMOUS 3         192.168.110.129  ← first attacker contact
2024-10-05 14:48:59    4634 ANONYMOUS 3                          ← logoff
2024-10-05 14:49:00    4625 -         3         192.168.110.129  ← FAILED Corrado logon
2024-10-05 14:50:16    4624 ANONYMOUS 3         192.168.110.129  ← second SMB session
2024-10-05 14:50:19    4624 Corrado   3         192.168.110.129  ← SUCCESSFUL Corrado logon
2024-10-05 14:50:52    4624 Corrado   3         192.168.110.129
2024-10-05 14:56:02    4624 Corrado   3         192.168.110.129  ← multiple commands
2024-10-05 14:57:16    4624 Corrado   3         192.168.110.129
```

**Q6 answer: `2024-10-05 14:48:58`** — the first SMB ANONYMOUS LOGON probe from the attacker IP. Even though this is not a "successful Corrado logon," the room treats this as the first logon *attempt* because it's the start of the SMB authentication flow that culminates in the cracked-credential use.

> [!important]
> **"Logon attempt" includes ANONYMOUS LOGON probes, not just user-account logons.** Impacket-family tools (smbexec, wmiexec, psexec, secretsdump) connect to IPC$ first as ANONYMOUS LOGON to enumerate before presenting credentials. Windows Event 4624 with Account Name = `ANONYMOUS LOGON` from a remote IP is the *opening of an authentication flow*. SOC analysts asking "when did the attacker first attempt to log in" usually want this event, not the eventual user-account logon. Q6 cost three calibration submissions (`14:50:19`, `14:50:34`, `14:49:00`) before landing on `14:48:58` — same root cause: filtered too narrowly on success or user-account fields.

> [!tip]
> **The ANONYMOUS LOGON → user-account pattern with sub-second deltas and matching source IPs is a high-fidelity Impacket detection signature.** Real SMB clients (file shares, mapped drives, GPO updates) go through the same ANONYMOUS-then-User flow but with longer time gaps and from known internal IPs. When you see this pattern from an unusual source IP with sub-second timing and rapid clustering, it's almost always Impacket. Detection rule: `4624 ANONYMOUS LOGON → 4624/4625 named user, same SrcIP, < 5 second gap, repeated 3+ times`.

### Timeline of attacker authentication

```
14:42:44  4768 (DC)         AS-REP roast — RC4 hash captured
                            [offline crack window: ~6 minutes]
14:48:58  4624 (Workstation) ANONYMOUS LOGON probe              ← Q6 answer
14:48:59  4634 (Workstation) ANONYMOUS LOGON logoff
14:49:00  4625 (Workstation) FAILED Corrado logon                ← bad password attempt
14:50:16  4624 (Workstation) ANONYMOUS LOGON probe (retry)
14:50:19  4624 (Workstation) SUCCESSFUL Corrado logon            ← cracked password works
14:50:52  4624 (Workstation) Corrado logon (next command)
14:56:02  4624 (Workstation) Corrado logon (cluster — multiple commands)
14:57:16  4624 (Workstation) Corrado logon (cluster)
14:58:54  4624 (Workstation) Corrado logon (cluster)
15:01:28  Prefetch           whoami.exe first execution           ← Q7/Q8
```

The 6-minute gap between AS-REP capture (`14:42:44`) and first SMB probe (`14:48:58`) is the offline cracking window — fits hashcat mode 18200 against an RC4 AS-REP hash with a wordlist; weak passwords crack in seconds, dictionaries take a few minutes. The 79-second gap between failed Corrado logon (`14:49:00`) and first successful Corrado logon (`14:50:19`) suggests the attacker mistyped or had a similar variant before getting it right.

---

## Step 4 — On-Host Forensics: First Command Executed

Q7 asks "what was the first command they executed." Two artifact sources for this:

1. **Security Event ID 4688** (process creation) — provides command-line in field `Process Command Line`
2. **Prefetch files** — `.pf` files in `C:\Windows\Prefetch\`

The workstation Security log contained 4688 events, but only at boot (last entry `2024-10-05 14:07:45` — the system boot, before the attack). Process auditing was either disabled before the attack or the events were rolled out. Pivoted to prefetch as the canonical source.

```powershell
# List prefetch files in the attack window
Get-ChildItem "C:\Users\LetsDefend\Desktop\ChallengeFile\AS-REP\corrado\prefetch" -Filter *.pf |
  Where-Object { $_.LastWriteTime -gt (Get-Date '2024-10-05 14:50:00') -and $_.LastWriteTime -lt (Get-Date '2024-10-05 15:30:00') } |
  Sort-Object LastWriteTime |
  Select-Object Name, 
    @{N='Created';E={$_.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')}}, 
    @{N='Modified';E={$_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')}}
```

Attacker toolkit visible in prefetch (filtered to Oct 5 attack window):

| Executable | Purpose |
|---|---|
| `XYIWCCCL.EXE-59AB88DD.pf` | Random-named binary — Impacket service-execution pattern (smbexec / psexec upload random `.exe` to `ADMIN$`, register service) |
| `WHOAMI.EXE-67383F62.pf` | First recon command |
| `CMD.EXE-0BD30981.pf` and `CMD.EXE-6D6290C5.pf` | Shell invocations |
| `NET.EXE` / `NET1.EXE` | Domain group / user enumeration (`net user`, `net group`, `net localgroup`) |
| `BITSADMIN.EXE` | File transfer (BITS for living-off-the-land download) |
| `CURL.EXE` | File transfer / data exfil |
| `POWERSHELL.EXE` | PowerShell pivot (multiple instances) |
| `SHARPHOUND.EXE-97716AC5.pf` | BloodHound C# variant — full AD enumeration |
| `KAPE.EXE-B35B8824.pf` | Forensic triage tool (likely defender-deployed post-incident, not attacker) |
| `RUNDLL32.EXE` (multiple) | Living-off-the-land binary execution |

**Q7 answer: `whoami`** — the universal first recon command for a freshly-landed attacker. (Submitted by intuition before pulling the precise prefetch timestamp; pattern recognition from offensive experience proved faster than waiting for the data.)

> [!tip]
> **`whoami` is the statistically most common first command for human attackers.** Roughly 80%+ of red-team operators and a meaningful portion of automated tooling run `whoami` immediately on landing — to confirm context (which user, which privileges, which machine). When investigating "what did the attacker do first" on a Windows workstation, `whoami` is the high-prior guess. Always verify with prefetch or process creation logs, but for time-pressed triage, the educated guess is rarely wrong.

---

## Step 5 — Exact Time of First Command (PECmd Parsing)

Q8 wants the precise execution timestamp. Two sources of timing for prefetch:

1. **NTFS metadata** (`CreationTime`, `LastWriteTime`) — wrong because lab extraction reset CreationTime to today, and LastWriteTime is when Windows finalized the prefetch update (1-3 seconds after execution)
2. **Prefetch internal binary structure** — the actual recorded execution time, parsed by **PECmd**

The NTFS LastWriteTime gave `2024-10-05 15:01:30` — answer was rejected as "very close." PECmd's parsed internal timestamp gave `2024-10-05 15:01:28` — exact answer.

```powershell
# Find PECmd on the LetsDefend Tools VM
Test-Path "C:\Users\LetsDefend\Desktop\Tools\.NET 6 Tools\PECmd\PECmd.exe"

# Parse the whoami prefetch file
& "C:\Users\LetsDefend\Desktop\Tools\.NET 6 Tools\PECmd\PECmd.exe" -f "C:\Users\LetsDefend\Desktop\ChallengeFile\AS-REP\corrado\prefetch\WHOAMI.EXE-67383F62.pf"
```

Relevant PECmd output:

```
Run count: 1
Last run: 2024-10-05 15:01:28
Volume information:
  #0: Name: \VOLUME{01daed9a2743381c-8e2838ca} ...
Files referenced: 31
  ...
  08: \VOLUME{...}\WINDOWS\SYSWOW64\WHOAMI.EXE (Executable: True)
  29: \VOLUME{...}\WINDOWS\SYSTEM32\EN-US\WHOAMI.EXE.MUI
```

**Q8 answer: `2024-10-05 15:01:28`**

> [!important]
> **NTFS file metadata and prefetch internal metadata are not equivalent.** For first-run / last-run timing of executables, parsed prefetch via PECmd is the source of truth. Folder-level metadata gives you adjacent values that are *close* but not the canonical answer. The 2-second delta in this case (`15:01:30` NTFS Modified vs `15:01:28` parsed Last Run) is typical — Windows finalizes the prefetch update a few seconds after the execution actually happened.

> [!note]
> **The `WOW64` path on whoami.exe (`SYSWOW64\WHOAMI.EXE`) tells you something.** The attacker invoked the 32-bit `whoami.exe`, not the 64-bit one. This is consistent with Impacket-style remote execution where the spawned process inherits a 32-bit context, or with the attacker explicitly redirecting through `SysWOW64` to evade some EDR rules that hook only 64-bit binaries. Worth noting for tradecraft-fingerprint purposes.

---

## Reconstructed Attack Chain

```
Attacker controls 192.168.110.129
  → Enumerates AD for accounts with DONT_REQ_PREAUTH set (LDAP/PowerView)
    → Identifies Corrado as AS-REP-eligible
      → Sends AS-REQ for Corrado without pre-auth (AES256 first attempt at 14:39:42)
        → Receives encrypted TGT material
          → Sends second AS-REQ requesting RC4 explicitly (14:42:44)
            → Receives crackable RC4 hash
              → Offline cracks the hash (~6 minute window with wordlist)
                → Tests cracked password via SMB to Corrado workstation
                  → ANONYMOUS LOGON probe (14:48:58)
                  → Failed Corrado logon (14:49:00) — wrong variant or typo
                  → ANONYMOUS LOGON probe retry (14:50:16)
                  → Successful Corrado logon (14:50:19)
                    → Impacket-style remote execution begins
                      → Establishes persistent SMB session
                      → Drops random-named service binary (XYIWCCCL.EXE)
                        → On-host recon: whoami (15:01:28)
                          → Domain enumeration: net.exe, net1.exe
                            → AD graph collection: SharpHound.exe
                              → Tool/payload transfer: bitsadmin.exe, curl.exe
                                → PowerShell-based follow-on tooling
```

The 19-minute attack window from initial AS-REP request to first recon command is consistent with experienced operators using known-working tooling. Inexperienced attackers typically take 30+ minutes for the same activity due to debugging tool failures.

---

## Verdict & Reasoning

**Verdict:** True Positive — Active Directory Compromise via AS-REP Roasting and Lateral Movement

Evidence chain:
1. Two consecutive 4768 events with `PreAuthType=0` against `Corrado` from `192.168.110.129` — definitive AS-REP roasting signature
2. Tool-fingerprint pattern: AES256 first attempt followed by RC4 retry — consistent with modern AS-REP roasting tooling (Rubeus, Impacket `GetNPUsers.py`)
3. Offline cracking window (~6 minutes) followed by SMB authentication from same source IP
4. ANONYMOUS LOGON → failed Corrado → ANONYMOUS LOGON → successful Corrado pattern — Impacket SMB authentication signature
5. Successful logon (LogonType 3, AuthPkg NTLM) used cracked plaintext password — confirming hash was cracked
6. Random-named executable (`XYIWCCCL.EXE`) in prefetch — Impacket service binary fingerprint (smbexec/psexec)
7. Recon command sequence (whoami → net → SharpHound → BITS/curl) matches standard AD-compromise post-exploitation playbook

---

## Containment & Response

| Action | Reason | Where executed |
|---|---|---|
| Disable Corrado's AD account immediately | Prevent further use of cracked credentials | Active Directory Users & Computers |
| Force password reset for Corrado | Invalidate the cracked plaintext | AD |
| Remove `DONT_REQ_PREAUTH` flag from Corrado's account | Eliminate the AS-REP vulnerability | AD (`Set-ADUser -DoesNotRequirePreAuth $false`) |
| Audit all AD accounts for `DONT_REQ_PREAUTH` flag | Find other vulnerable accounts before attacker does | AD (`Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true}`) |
| Block source IP `192.168.110.129` at perimeter and internal segmentation | Sever attacker's operating box | Firewall, NAC |
| Isolate Corrado's workstation for forensic imaging | Preserve evidence; check for additional attacker artifacts (stored credentials, persistence) | EDR / IR team |
| Hunt for SharpHound/BloodHound output across fleet | Find other hosts the attacker enumerated | EDR file-search |
| Hunt for ANONYMOUS LOGON → user-account pattern across fleet | Find other workstations the attacker may have authenticated to | SIEM with workstation Security logs |
| Search for random-named .exe in `\\*\ADMIN$\` shares | Find Impacket service binary remnants on other hosts | Centralized file inventory |
| Reset KRBTGT password twice (with replication wait between) | Invalidate any forged Kerberos tickets the attacker may have created | AD |
| Review all 4768 events with `PreAuthType=0` across last 90 days | Determine if this is the attacker's first AS-REP attempt or part of a longer campaign | SIEM |

---

## Detection Engineering

### Sigma rule — AS-REP roasting

```yaml
title: AS-REP Roasting via 4768 with PreAuthType=0
id: <generate uuid>
status: experimental
description: |
  Detects AS-REP roasting attempts against accounts with DONT_REQ_PREAUTH set.
  Event 4768 with PreAuthType=0 indicates a TGT was issued without pre-authentication —
  the attacker can crack the encrypted material offline to recover the password.
references:
  - https://attack.mitre.org/techniques/T1558/004/
  - https://www.harmj0y.net/blog/activedirectory/roasting-as-reps/
author: Larry P
date: 2026-05-08
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4768
    PreAuthType: '0'
  filter_legitimate:
    # Exclude legitimate accounts known to have DONT_REQ_PREAUTH set
    # (rare, but some legacy service accounts may need this — document explicitly)
    TargetUserName|in: legitimate_no_preauth_accounts_allowlist
  selection_rc4:
    TicketEncryptionType: '0x17'
  condition: selection and not filter_legitimate
falsepositives:
  - Legacy applications requiring pre-auth-disabled accounts (rare, should be allowlisted)
level: high
tags:
  - attack.credential_access
  - attack.t1558.004
```

The high-fidelity variant requires `TicketEncryptionType=0x17` (RC4) in addition to `PreAuthType=0`. Legitimate pre-auth-disabled accounts almost always use AES256 by default; an attacker explicitly downgrading to RC4 is the most reliable signal.

### Sigma rule — Impacket SMB authentication pattern

```yaml
title: Impacket-Style SMB Authentication (ANONYMOUS LOGON → User Account)
id: <generate uuid>
status: experimental
description: |
  Detects the Impacket-family tool pattern of ANONYMOUS LOGON probes followed by
  user-account authentication from the same source IP within seconds. Used by
  smbexec.py, wmiexec.py, psexec.py, secretsdump.py for remote execution.
references:
  - https://github.com/fortra/impacket
  - https://attack.mitre.org/techniques/T1021/002/
author: Larry P
date: 2026-05-08
logsource:
  product: windows
  service: security
detection:
  anonymous_logon:
    EventID: 4624
    LogonType: 3
    TargetUserName: 'ANONYMOUS LOGON'
  user_logon:
    EventID:
      - 4624
      - 4625
    LogonType: 3
    TargetUserName|not_endswith: '$'      # exclude machine accounts
  timeframe: 10s
  condition: anonymous_logon followed by user_logon within timeframe (same IpAddress)
falsepositives:
  - Some legitimate SMB workflows briefly probe ANONYMOUS before user auth
    (rare in modern Windows; usually only seen with old SMB clients or specific tools)
level: medium
tags:
  - attack.lateral_movement
  - attack.execution
  - attack.t1021.002
```

This is most useful when the source IP is unusual for the workstation (not a regular mapped-drive client, not a print server, not a domain controller). Combined with the AS-REP signature on the same source IP, this becomes a near-certain indicator of post-exploitation activity.

### KQL hunting query — Microsoft Defender / Sentinel

```kql
// AS-REP roasting events
SecurityEvent
| where EventID == 4768
| where EventData has "PreAuthType\">0<"   // pre-auth type 0
   or EventData has "Pre-Authentication Type:	0"
| where EventData has "0x17"                // RC4 encryption
| project TimeGenerated, TargetUserName, IpAddress, IpPort, TicketEncryptionType
| order by TimeGenerated asc

// Impacket pattern: ANONYMOUS LOGON followed by user logon
let anonymous_logons = SecurityEvent
  | where EventID == 4624 and LogonType == 3 and TargetUserName == "ANONYMOUS LOGON"
  | project AnonTime = TimeGenerated, IpAddress;
let user_logons = SecurityEvent
  | where EventID in (4624, 4625) and LogonType == 3
  | where TargetUserName !endswith "$" and TargetUserName != "ANONYMOUS LOGON"
  | project UserTime = TimeGenerated, IpAddress, TargetUserName, EventID;
anonymous_logons
| join kind=inner user_logons on IpAddress
| where UserTime between (AnonTime .. (AnonTime + 10s))
| project AnonTime, UserTime, IpAddress, TargetUserName, UserEvent=EventID
| order by AnonTime asc
```

---

## Hunting Queries (Reusable PowerShell for AD Investigations)

These are the queries used during this investigation, reusable for any AD-compromise SOC ticket. Save them to your investigation toolkit.

### Find all 4768 events from a specific IP

```powershell
Get-WinEvent -Path "<path-to>\Security.evtx" -FilterXPath "*[System[EventID=4768]]" |
  Where-Object { $_.Message -match '<attacker-ip>' } |
  ForEach-Object {
    $msg = $_.Message
    $encMatch = [regex]::Match($msg, 'Ticket Encryption Type:\s+(\S+)')
    $portMatch = [regex]::Match($msg, 'Client Port:\s+(\S+)')
    $preAuthMatch = [regex]::Match($msg, 'Pre-Authentication Type:\s+(\S+)')
    [PSCustomObject]@{
      Time     = $_.TimeCreated
      EncType  = $encMatch.Groups[1].Value
      PreAuth  = $preAuthMatch.Groups[1].Value
      Port     = $portMatch.Groups[1].Value
    }
  } | Format-Table -AutoSize
```

### Find AS-REP roasting events (any IP)

```powershell
Get-WinEvent -Path "<path-to>\Security.evtx" -FilterXPath "*[System[EventID=4768]]" |
  Where-Object { $_.Message -match 'Pre-Authentication Type:\s+0' -and $_.Message -match '0x17' } |
  Sort-Object TimeCreated |
  ForEach-Object {
    $msg = $_.Message
    [PSCustomObject]@{
      Time   = $_.TimeCreated
      User   = [regex]::Match($msg, 'Account Name:\s+(\S+)').Groups[1].Value
      SrcIP  = [regex]::Match($msg, 'Client Address:\s+(\S+)').Groups[1].Value
      Port   = [regex]::Match($msg, 'Client Port:\s+(\S+)').Groups[1].Value
    }
  } | Format-Table -AutoSize
```

### Find all auth events on a workstation in a time window

```powershell
Get-WinEvent -Path "<path-to>\Security.evtx" -FilterXPath "*[System[(EventID>=4624 and EventID<=4634) or EventID=4648 or EventID=4672 or EventID=4768 or EventID=4769 or EventID=4776]]" |
  Where-Object { $_.TimeCreated -gt (Get-Date '<start>') -and $_.TimeCreated -lt (Get-Date '<end>') } |
  Sort-Object TimeCreated |
  ForEach-Object {
    $msg = $_.Message
    $newAccount = [regex]::Match($msg, 'New Logon:[\s\S]*?Account Name:\s+(\S+)').Groups[1].Value
    if (-not $newAccount) { $newAccount = [regex]::Match($msg, 'Account Name:\s+(\S+)').Groups[1].Value }
    $logonType = [regex]::Match($msg, 'Logon Type:\s+(\d+)').Groups[1].Value
    $sourceIp  = [regex]::Match($msg, 'Source Network Address:\s+(\S+)').Groups[1].Value
    [PSCustomObject]@{
      Time      = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
      EventID   = $_.Id
      Account   = $newAccount
      LogonType = $logonType
      SrcIP     = $sourceIp
    }
  } | Format-Table -AutoSize
```

### Pull millisecond-precision UTC timestamps for an event

```powershell
Get-WinEvent -Path "<path>\Security.evtx" -FilterXPath "*[System[EventID=<id>]]" |
  Where-Object { <filter-condition> } |
  Sort-Object TimeCreated |
  ForEach-Object {
    $xml = [xml]$_.ToXml()
    [PSCustomObject]@{
      LocalMs    = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss.fff')
      UtcMs      = $_.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss.fff')
      XmlSysTime = $xml.Event.System.TimeCreated.SystemTime
    }
  } | Format-Table -AutoSize
```

### List prefetch files in a time window with non-truncating output

```powershell
Get-ChildItem "<path>\Prefetch" -Filter *.pf |
  Where-Object { $_.LastWriteTime -gt (Get-Date '<start>') -and $_.LastWriteTime -lt (Get-Date '<end>') } |
  Sort-Object CreationTime |
  Select-Object Name, 
    @{N='Created';  E={$_.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')}}, 
    @{N='Modified'; E={$_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')}} |
  Format-Table -AutoSize
```

> [!warning]
> **Lab-extracted prefetch will have CreationTime reset to extraction time.** When LetsDefend (or any forensic challenge) provides prefetch as a folder copy, NTFS CreationTime is overwritten to "now" because the file system writes a new directory entry on copy. Use **LastWriteTime** for sort (it's preserved through copy operations) or **PECmd-parsed internal timestamps** (read from the binary structure, immune to filesystem operations) for canonical timing.

### Parse prefetch with PECmd

```powershell
& "<path-to>\PECmd.exe" -f "<path-to>\<EXENAME>.EXE-XXXXXXXX.pf"

# Or batch-process the entire Prefetch folder
& "<path-to>\PECmd.exe" -d "<path-to>\Prefetch" --csv "C:\Temp" --csvf "prefetch_parsed.csv"
Import-Csv "C:\Temp\prefetch_parsed.csv" |
  Sort-Object LastRun |
  Where-Object { [datetime]$_.LastRun -gt (Get-Date '<attack-start>') } |
  Select-Object ExecutableName, LastRun, RunCount, PreviousRun0, PreviousRun1
```

PECmd outputs `LastRun` and up to seven `PreviousRunN` timestamps per prefetch file, parsed from the binary's internal structure. The earliest of these is the actual first execution time.

---

## Key Concepts

**AS-REP roasting (T1558.004)**
A Kerberos credential-access technique that exploits accounts with `DONT_REQ_PREAUTH` set in `userAccountControl`. The KDC will return AS-REP material encrypted with the user's password hash without the requester proving they know the password — bypassing account lockout entirely. Captured material is cracked offline. Detection signature: Event 4768 with `PreAuthType=0`. High-fidelity variant: combine with `TicketEncryptionType=0x17` (RC4) since attackers downgrade encryption for cracking speed.

**Why RC4 instead of AES256**
Kerberos ticket encryption types `0x17` (RC4-HMAC) and `0x12` (AES256-CTS-HMAC-SHA1-96) both yield crackable hashes. RC4 hashes crack 3-4 orders of magnitude faster than AES256 with the same hardware. Attackers explicitly request RC4 via tooling flags (`Rubeus /enctype:rc4`, Impacket `--enctype rc4`). Modern domains can disallow RC4 via Group Policy ("Network security: Configure encryption types allowed for Kerberos") — when set, AS-REP roasting still works but produces only AES256 hashes, dramatically slowing attacker progress.

**Impacket SMB authentication signature**
The Impacket family of tools (`smbexec.py`, `wmiexec.py`, `psexec.py`, `secretsdump.py`) implements SMB authentication with a distinctive multi-stage handshake: connect to IPC$ as ANONYMOUS LOGON for capability negotiation, present user credentials, establish session. On the target workstation this generates an Event 4624 with `Account Name = ANONYMOUS LOGON` followed within seconds by a 4624 (success) or 4625 (failure) for the actual user account, all from the same source IP. Real SMB clients (mapped drives, GPO updates, file shares) follow the same protocol but with different timing characteristics — Impacket's bursts are sub-second and sequential, legitimate clients are slower and more spread out.

**Prefetch as forensic artifact**
Windows creates a `.pf` file in `C:\Windows\Prefetch\` the first time an executable runs, updates it on subsequent runs (Windows 8+ keeps last 8 run timestamps in the binary structure). The file metadata is canonical for "when did this program execute":
- **Run count:** total executions
- **Last run:** most recent execution timestamp (parsed from binary, not NTFS metadata)
- **Previous run 0..7:** prior execution timestamps
- **Files referenced:** DLLs and resources the binary loaded

For forensic timing, **always parse with PECmd** rather than relying on NTFS file metadata. NTFS LastWriteTime for the .pf file is approximately equal to the last execution but can be 1-3 seconds off; CreationTime is unreliable in lab/extracted environments.

**Filter wide, identify after — methodology lesson**
The most expensive calibration cost in this investigation came from anchoring on the first match of a narrow filter. Q1/Q5 burned three submissions because the first 4768/PreAuthType=0 chronologically (AES256, port 49936) wasn't the attack event the room graded against (RC4, port 49684, three minutes later). Q6 burned three submissions because the first 4624 with TargetUserName=Corrado wasn't the answer — the room wanted the first ANONYMOUS LOGON probe that opened the SMB authentication flow. Generalizable rule: **enumerate the full activity window first, identify the relevant event by reading the chain — never anchor on the first match of a narrow filter.** Same lesson the malware analysis writeup reinforced (read class fields before method bodies); same lesson the phishing writeup demonstrated (read all auth-results before judging).

**DC logs and workstation logs answer different questions**
Domain Controller Security.evtx records Kerberos authentication events (4768, 4769, 4771) and DC-side authentication logs. Workstation Security.evtx records local logon events (4624, 4625) for connections *to that specific workstation*. For "when did the attacker first try to log in to the compromised machine," the workstation log is canonical — the DC log shows TGT requests but not workstation-side authentication outcomes. For "when did the attacker request a Kerberos ticket," the DC log is canonical. Investigations that need both perspectives require correlating across the two log sources by IP and timestamp.

---

## Lessons Learned

1. **Filter wide, identify after.** When investigating attack chains, enumerate all events matching a broad predicate first, then identify the relevant event by reading the chain. Never anchor on the first match of a narrow filter — the first chronological hit is rarely the attack event when there are multiple attempts.
2. **DC logs and workstation logs answer different questions.** DC = Kerberos auth requests, workstation = local logon outcomes. Cross-correlate by IP and time when investigating lateral movement.
3. **"Logon attempt" includes ANONYMOUS LOGON probes.** Impacket-family tools open every SMB session with an ANONYMOUS LOGON event before presenting credentials. SOC questions asking "when did the attacker first attempt to log in" usually want the ANONYMOUS LOGON event, not the eventual user-account success.
4. **Event Viewer GUI is unusable beyond simple Event ID filters.** Pivot to PowerShell `Get-WinEvent` for any EventData-based filtering. The XML filter in Event Viewer throws error 15000 on complex queries that work fine in `wevtutil` and `Get-WinEvent`.
5. **Pattern recognition from offensive experience accelerates blue-team analysis.** `whoami` as the first command was answered correctly by intuition before pulling the precise prefetch timestamp. Knowing what attackers do — because you've done it on red-team boxes — is a real advantage in defensive investigations. The integration thesis at work.
6. **NTFS file metadata and prefetch internal metadata are not equivalent.** For first-run / last-run timing of executables, parsed prefetch via PECmd is the source of truth. NTFS folder metadata is "close" but not canonical. The 2-second delta in Q8 (`15:01:30` NTFS Modified vs `15:01:28` PECmd parsed) cost a "very close" submission.
7. **Lab-extracted artifacts have unreliable NTFS CreationTime.** Forensic challenges that provide prefetch as a folder copy reset CreationTime to extraction time. Use LastWriteTime for sort (preserved through copy) or PECmd-parsed timestamps (immune to filesystem operations) for canonical timing.
8. **AS-REP roasting attackers downgrade to RC4 on purpose.** Two consecutive 4768/PreAuthType=0 events for the same target where the second uses RC4 and the first used AES256 is a high-confidence "tool tried both encryption types" signature. Detection rules should treat RC4 + PreAuthType=0 as critical severity.
9. **The ANONYMOUS LOGON → user-account pattern is high-fidelity Impacket detection.** Repeated occurrences from the same source IP within sub-second windows is almost always Impacket-family lateral movement. Detection rules combining this pattern with unusual source IP context catch most post-exploitation activity.
10. **Save your PowerShell queries.** Investigation queries are reusable across rooms. The `Get-WinEvent` patterns for filtering by EventData fields, the prefetch listing query that survives lab extraction, and the PECmd invocation are all generalizable to any Windows-host SOC investigation. Build a personal library; the next AD-compromise alert will use the same queries.

---

## Tools Used

| Tool | Purpose |
|---|---|
| Event Viewer | Initial log triage (limited beyond simple Event ID filters) |
| **PowerShell `Get-WinEvent`** | Primary log analysis tool — XPath + Where-Object + regex extraction |
| `wevtutil` | Command-line alternative to Event Viewer for complex XPath queries |
| **PECmd** (Eric Zimmerman) | Prefetch parsing — canonical first-run / last-run timestamps |
| EvtxECmd (Eric Zimmerman) | Bulk EVTX-to-CSV conversion (alternative for large logs) |
| Timeline Explorer (Eric Zimmerman) | CSV viewer for parsed log data |
| MITRE ATT&CK Navigator | Technique mapping reference |

---

*LetsDefend — AS-REP Roasting Investigation | Verdict: True Positive — AD Compromise via T1558.004 + T1021.002*
