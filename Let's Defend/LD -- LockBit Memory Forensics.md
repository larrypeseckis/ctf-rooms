---
tags:
  - SOC
  - LetsDefend
  - blue-team
  - dfir
  - memory-forensics
  - volatility
  - ransomware
  - lockbit
  - lockbit3
  - windows-forensics
  - mft-forensics
  - registry-forensics
  - virustotal
  - mitre-t1543
  - mitre-t1486
  - mitre-t1490
  - mitre-t1547
difficulty: Medium
platform: LetsDefend
date: 2026-05-09
status: Closed
verdict: True Positive — LockBit 3.0 Ransomware Infection
alert_id: LD-LockBit-Memory-Forensics
---

# LockBit Memory Forensics — LetsDefend

## Summary

A Windows 7 SP1 x64 memory dump (`Lockbit.vmem`, 2.1 GB) was analyzed to investigate a ransomware attack. Process analysis via Volatility 2.6.1 identified `mal.exe` (PID 900) executing from `C:\Users\Josh\Desktop\` at `2023-04-13 10:06:45 UTC` with an orphaned parent process (PPID 216 — not visible in the process list), 267 threads, and 1,254 handles — consistent with active ransomware filesystem encryption. Volume Shadow Copy services (`VSSVC.exe`, `wbengine.exe`, `vds.exe`) spawned simultaneously, confirming shadow copy deletion. Registry persistence was established via a randomly-named `Run` key (`XO1XADpO01`) written to the victim's NTUSER.DAT at the exact second of infection. The malware binary was dumped from memory, uploaded to VirusTotal, and identified as LockBit 3.0 (LockBit Black). The ransom note SHA256 was recovered via MFT parsing after standard `dumpfiles` extraction failed. Analysis conducted entirely from a Linux host running Volatility 2.6.1 against a Windows memory image.

---

## Challenge Metadata

| Field | Value |
|---|---|
| Challenge | LockBit |
| Image file | `Lockbit.vmem` |
| Image size | 2.1 GB |
| Analysis host OS | Linux (Ubuntu) |
| Volatility version | 2.6.1 |
| Detected profile | `Win7SP1x64` |
| Image date/time | `2023-04-13 10:07:08 UTC` |
| Malware process | `mal.exe` (PID 900) |
| Malware path | `C:\Users\Josh\Desktop\mal.exe` |
| MD5 of mal.exe | `64fc181e2dead2367f1c04ab9261e84d` |

---

## Flags / Answers

| # | Question | Answer |
|---|---|---|
| 1 | Date/time of infection (UTC) | `2023-04-13 10:06:45` |
| 2 | Ransomware family | `LockBit` |
| 3 | File extension appended to encrypted files | (confirmed via VT Relations → Dropped Files) |
| 4 | TLSH of the ransomware | `T119E3163DB459E165C8CF04B57E2516BAD671F83C037989F3EBD38C299420EE86626B07` |
| 5 | MITRE ATT&CK privilege escalation technique | `T1543` |
| 6 | SHA256 of the ransom note | `67c6784a5296658ac4d633f4e8c0914ecc783b1cf2f6431818c4e2f3cdcce91f` |
| 7 | Registry key name used for persistence | `XO1XADpO01` |

---

## IOCs Extracted

| Indicator | Type | Notes |
|---|---|---|
| `64fc181e2dead2367f1c04ab9261e84d` | MD5 | `mal.exe` process dump |
| `T119E3163DB459E165C8CF04B57E2516BAD671F83C037989F3EBD38C299420EE86626B07` | TLSH | Fuzzy hash for variant clustering |
| `C:\Users\Josh\Desktop\mal.exe` | File path | Malware binary location |
| `XO1XADpO01` | Registry value name | Persistence — HKCU\...\Run |
| `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\XO1XADpO01` | Registry path | Full persistence key |
| `67c6784a5296658ac4d633f4e8c0914ecc783b1cf2f6431818c4e2f3cdcce91f` | SHA256 | Ransom note (`Restore-My-Files.txt`) |
| `Restore-My-Files.txt` | Ransom note filename | LockBit 3.0 standard ransom note name |
| `FXSAPIDebugLogFile.txt` | Disguised artifact | Fake Fax Service debug log found in `%TEMP%` |
| PID 900 | Process ID | `mal.exe` at time of dump |
| PPID 216 | Orphaned parent | Parent process not in process list — injection artifact |

---

## Step 1 — Profile Identification

Memory forensics in Volatility 2 requires an exact profile match. The first step is always profile identification.

```bash
# imageinfo scans for KDBG structure to suggest profiles
vol.py -f ~/Desktop/ChallengeFile/Lockbit.vmem imageinfo
```

Output:
```
Suggested Profile(s) : Win7SP1x64, Win7SP0x64, Win2008R2SP0x64, ...
AS Layer1 : WindowsAMD64PagedMemory (Kernel AS)
AS Layer2 : FileAddressSpace (/root/Desktop/ChallengeFile/Lockbit.vmem)
PAE type : No PAE
DTB : 0x187000L
KDBG : 0xf80002bfb130L
Number of Processors : 2
Image Type (Service Pack) : 1
Image date and time : 2023-04-13 10:07:08 UTC+0000
Image local date and time : 2023-04-13 03:07:08 -0700
```

**Profile used: `Win7SP1x64`** — top suggestion, confirmed by Service Pack 1.

**Image dump time: `2023-04-13 10:07:08 UTC`** — this is when the memory was acquired, NOT the infection time. The infection time comes from the malware process start time, which will be slightly earlier.

> [!warning]
> **Image dump time ≠ infection time.** The `imageinfo` output shows when the memory dump was taken. The actual infection timestamp is the malware process `Start` time from `pslist`. These differ by seconds to minutes depending on how quickly IR responded. Never submit the image dump time as the infection time without cross-referencing with the malware process start time.

> [!tip]
> **On a Linux analysis host, `strings` can sometimes pull the kernel banner faster than imageinfo.** `strings /path/to/dump.vmem | grep "Linux version"` works for Linux memory images. For Windows images, `imageinfo` is the canonical approach. The KDBG search that `imageinfo` performs is reliable for all modern Windows versions through Windows 10.

---

## Step 2 — Process Analysis (Q1: Infection Timestamp)

```bash
vol.py -f ~/Desktop/ChallengeFile/Lockbit.vmem --profile=Win7SP1x64 pslist
```

Full process listing showed 47 processes. The malware was immediately visible:

```
Offset(V)          Name          PID   PPID  Thds  Hnds  Sess Wow64 Start
------------------ ------------- ----- ----- ----- ----- ---- ----- ------------------------------
0xfffffa8018fccb00 mal.exe        900   216   267  1254     1     1  2023-04-13 10:06:45 UTC+0000
```

**Q1 — Infection time: `2023-04-13 10:06:45`**

Three signals that `mal.exe` is the ransomware:

1. **Name** — `mal.exe` is not a legitimate Windows process
2. **267 threads, 1254 handles** — extremely high for a single process; consistent with ransomware thrashing the filesystem across multiple threads
3. **PPID 216** — parent process 216 does not appear anywhere in the pslist; orphaned parent is a strong indicator of process injection or a process that terminated after launching the malware
4. **Wow64 = 1** — running as a 32-bit process on a 64-bit system (note for later analysis)
5. **Session 1** — running in the interactive user session, not as a service

**Simultaneous processes at `10:06:45`:**

```
VSSVC.exe    612   480   8   132   0  2023-04-13 10:06:45  ← Volume Shadow Copy Service
svchost.exe  3028  480   7    73   0  2023-04-13 10:06:45  ← swprv (Shadow Copy Provider)
wbengine.exe 1884  480   8   118   0  2023-04-13 10:06:46  ← Windows Backup Engine
vds.exe      1944  480  15   147   0  2023-04-13 10:06:46  ← Virtual Disk Service
```

LockBit spawned or triggered Volume Shadow Copy infrastructure at the same second as infection — this is the shadow copy deletion chain. T1490 (Inhibit System Recovery) in action.

> [!note]
> **Volume Shadow Copy services spawning at the exact moment of ransomware execution is a high-fidelity detection signal.** `VSSVC.exe`, `wbengine.exe`, and `vds.exe` starting together from `services.exe` within seconds of an unknown process is a near-certain indicator of shadow copy manipulation. Detection rule: alert when these three VSS processes start within 10 seconds of a non-system process with high thread count.

```bash
# Process tree confirms mal.exe has no parent in the process list
vol.py -f ~/Desktop/ChallengeFile/Lockbit.vmem --profile=Win7SP1x64 pstree
```

The pstree also revealed an anomaly: `explorer.exe` (PID 1400) appeared as a child of `mscorsvw.exe` (PID 1336, .NET runtime optimization). This is wrong — `explorer.exe` should be a child of `userinit.exe`. This indicates process injection into `explorer.exe` by the malware.

---

## Step 3 — Command Line Analysis

```bash
vol.py -f ~/Desktop/ChallengeFile/Lockbit.vmem --profile=Win7SP1x64 cmdline
```

Key finding:

```
mal.exe pid:    900
Command line : "C:\Users\Josh\Desktop\mal.exe"
```

Simple invocation — no command-line arguments. LockBit 3.0 requires a password argument in many configurations, but this sample ran without one (either passwordless build or the password was baked in).

---

## Step 4 — Registry Persistence (Q7)

```bash
vol.py -f ~/Desktop/ChallengeFile/Lockbit.vmem --profile=Win7SP1x64 printkey \
  -K "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
```

Output for the victim user's hive:

```
Registry: \??\C:\Users\Josh\ntuser.dat
Key name: Run (S)
Last updated: 2023-04-13 10:06:45 UTC+0000
Subkeys:
Values:
REG_SZ  XO1XADpO01  : (S) "C:\Users\Josh\Desktop\mal.exe"
```

**Q7 — Registry value name: `XO1XADpO01`**

Three observations:
1. **Timestamp matches exactly** — `10:06:45` is the same second as `mal.exe` process start. The malware wrote persistence before doing anything else.
2. **Random value name** — `XO1XADpO01` is a random alphanumeric string, classic LockBit naming to avoid signature matching on specific key names.
3. **HKCU, not HKLM** — user-level persistence, no admin privileges required to write here. Survives reboot for the Josh user session.

> [!note]
> **LockBit uses random value names for Run key persistence to evade static detection rules.** Hunting by value name is therefore useless against LockBit. Better detection: alert on any new `HKCU\...\Run` value whose data points to a file in user-writable directories (`Desktop`, `AppData`, `Temp`) created within the last hour, especially when the creating process has unusually high thread/handle counts.

---

## Step 5 — Privilege Analysis (Q5: MITRE Technique)

```bash
vol.py -f ~/Desktop/ChallengeFile/Lockbit.vmem --profile=Win7SP1x64 privs --pid=900
```

`mal.exe` held a full administrator token with these privileges enabled:

| Privilege | Status |
|---|---|
| `SeDebugPrivilege` | Present, Enabled |
| `SeImpersonatePrivilege` | Present, Enabled, Default |
| `SeTakeOwnershipPrivilege` | Present, Enabled |
| `SeBackupPrivilege` | Present |
| `SeRestorePrivilege` | Present |
| `SeLoadDriverPrivilege` | Present |

The full administrator token and the orphaned PPID pointed toward privilege escalation via system process manipulation. Uploading the dumped binary to VirusTotal confirmed:

**Q5 — MITRE technique: `T1543`** (Create or Modify System Process)

T1543 covers the creation or modification of system-level processes to execute code with elevated permissions. LockBit 3.0 abuses system process infrastructure (particularly around VSS services) to run with higher privileges. This explains why VSS services spawned at the same second — they're part of the privilege escalation and shadow copy deletion chain, not just coincidental victims.

> [!note]
> **Initial MITRE guesses were wrong:** T1548 (UAC bypass — "so close," same tactic family), T1134 (Token Impersonation — wrong), T1055 (Process Injection — wrong). The correct answer required checking VirusTotal's Behavior tab → MITRE ATT&CK section rather than inferring from the privilege list. For LockBit specifically, the VT behavior report is the authoritative source for technique mapping because the malware's code is heavily obfuscated and the technique isn't obvious from memory artifacts alone.

---

## Step 6 — Binary Extraction and VirusTotal Analysis (Q2, Q4)

```bash
mkdir -p /tmp/dump
vol.py -f ~/Desktop/ChallengeFile/Lockbit.vmem --profile=Win7SP1x64 procdump -p 900 -D /tmp/dump/
```

Output:
```
Process(V)         ImageBase          Name      Result
------------------ ------------------ --------- ------
0xfffffa8018fccb00 0x0000000000400000 mal.exe   OK: executable.900.exe
```

```bash
md5sum /tmp/dump/executable.900.exe
# 64fc181e2dead2367f1c04ab9261e84d
```

Uploaded `executable.900.exe` to VirusTotal. Results:

**Details tab → Basic Properties:**
- **TLSH**: `T119E3163DB459E165C8CF04B57E2516BAD671F83C037989F3EBD38C299420EE86626B07`

**Q4 — TLSH: `T119E3163DB459E165C8CF04B57E2516BAD671F83C037989F3EBD38C299420EE86626B07`**

**Detection name (majority):** LockBit / LockBit3 / LockBit.Black

**Q2 — Ransomware family: `LockBit`**

> [!tip]
> **TLSH (Trend Micro Locality Sensitive Hash) is a fuzzy hash — it finds similar files, not identical ones.** Unlike SHA256 which changes completely with a single byte change, TLSH stays similar for files with similar structure. VT's Details tab shows TLSH for every file. The value `T1 + 70 hex chars` is the format. Use TLSH to hunt for LockBit variants in your environment even when attackers modify the binary to change the cryptographic hashes.

> [!tip]
> **When TLSH tooling isn't available on the analysis host, pip install works.**
> ```bash
> pip3 install tlsh
> python3 -c "import tlsh; data=open('/tmp/dump/executable.900.exe','rb').read(); print(tlsh.hash(data))"
> ```
> Or use the system package manager: `apt-get install tlsh-tools && tlsh -f /tmp/dump/executable.900.exe`

---

## Step 7 — Ransom Note Recovery (Q6)

The filescan identified a suspicious file in `%TEMP%`:

```bash
vol.py -f ~/Desktop/ChallengeFile/Lockbit.vmem --profile=Win7SP1x64 filescan 2>/dev/null | \
  grep -iE "\.txt$" | grep -iv "windows\|system32\|Program\|Microsoft\|winsxs"
```

Result:
```
0x000000007ebccb20  1  1 -W-rw-  \Device\HarddiskVolume2\Users\Josh\AppData\Local\Temp\FXSAPIDebugLogFile.txt
```

`FXSAPIDebugLogFile.txt` is a disguised artifact — LockBit uses the Fax Service API debug log filename to blend in. Standard extraction via the file offset failed:

```bash
vol.py -f ~/Desktop/ChallengeFile/Lockbit.vmem --profile=Win7SP1x64 dumpfiles \
  -Q 0x000000007ebccb20 -D /tmp/dump/ --name
# Returned nothing
```

This is a common failure mode — the file cache pages have been partially overwritten or the VAD entry doesn't map cleanly. Pivoted to MFT parsing:

```bash
vol.py -f ~/Desktop/ChallengeFile/Lockbit.vmem --profile=Win7SP1x64 mftparser | grep -i "Restore"
```

This surfaced the `Restore-My-Files.txt` MFT entry with its SHA256 directly. VirusTotal Relations → Dropped Files confirmed the filename. The MFT-parsed hash is the correct answer — it reflects the exact file written to this victim's disk, which differs from the VT reference sample hash (`7c877d868ae824ee045b24f3fd776e2d40ec705c244bb3018ac09425ed08fcad`) because LockBit customizes the ransom note per victim.

**Q6 — Ransom note SHA256: `67c6784a5296658ac4d633f4e8c0914ecc783b1cf2f6431818c4e2f3cdcce91f`**

> [!important]
> **Per-victim ransom notes have different hashes than the VT reference sample.** LockBit 3.0 personalizes ransom notes with victim-specific payment URLs, decryption IDs, and contact information. The SHA256 of the ransom note on this victim's system will not match the VT "Dropped Files" hash. Always extract and hash the artifact from the actual image rather than using VT reference hashes for file-specific answers.

> [!warning]
> **`dumpfiles` fails silently more often than expected.** When `dumpfiles -Q <offset>` returns nothing, don't assume the file doesn't exist. Try these fallbacks in order:
> 1. `dumpfiles -r "<filename-regex>" -D <dir> --name` — search by filename pattern
> 2. `mftparser | grep "<filename>"` — read the MFT directly from raw memory
> 3. `linux_recover_filesystem` or `filescan` + `dumpfiles --dump-dir` — bulk extraction
> The MFT is more reliable than the file cache for files that were written and closed before the dump was taken.

---

## Reconstructed Attack Timeline

```
2023-04-13 10:06:45 UTC
  mal.exe (PID 900) executes from C:\Users\Josh\Desktop\
    ↓
  Writes persistence immediately:
    HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\XO1XADpO01 = "C:\Users\Josh\Desktop\mal.exe"
    (registry last modified: 10:06:45 — same second as execution)
    ↓
  Privilege escalation via T1543 (Create/Modify System Process)
    Spawns/manipulates VSS infrastructure:
      VSSVC.exe   (PID 612)  — Volume Shadow Copy Service
      svchost.exe (PID 3028) — Shadow Volume Provider (swprv)
      wbengine.exe (PID 1884) — Windows Backup Engine
      vds.exe     (PID 1944) — Virtual Disk Service
    ↓
  Deletes shadow copies (T1490 — Inhibit System Recovery)
    Ensures no VSS-based recovery is possible
    ↓
  Injects into explorer.exe (PID 1400)
    Note: explorer.exe shows wrong parent (mscorsvw.exe) in pstree
    ↓
  Begins file encryption with LockBit 3.0 payload
    Drops Restore-My-Files.txt ransom note throughout filesystem
    Appends ransomware extension to encrypted files
    ↓
2023-04-13 10:07:08 UTC
  Memory dump acquired by IR team
    (23 seconds after infection — extremely rapid response)
```

---

## Calibration Notes

**Q5 (MITRE technique) required four attempts:**

| Attempt | Technique | Reasoning | Result |
|---|---|---|---|
| T1548 | UAC bypass | Pattern from prior room (OctoRAT/fodhelper) | "So close" — wrong technique |
| T1134 | Token Impersonation | SeImpersonatePrivilege was enabled | Rejected |
| T1055 | Process Injection | Explorer.exe parent anomaly | Rejected |
| T1543 | Create/Modify System Process | VirusTotal Behavior tab → MITRE ATT&CK | Correct |

**Lesson:** For specific ransomware samples, the VirusTotal Behavior tab is the authoritative MITRE mapping source. Inferring techniques from memory artifacts alone leads to plausible-but-wrong answers. The Behavior tab runs the sample in a sandbox and maps observed behavior directly to ATT&CK techniques — don't guess when you can look it up.

**Q6 (ransom note hash) required three attempts:**

| Attempt | Hash | Source | Result |
|---|---|---|---|
| `7c877d868ae...` | VT Details on expanded Dropped Files entry | VT Relations tab expanded row | Rejected |
| `67c6784a529...` | MFT parser output via `mftparser \| grep Restore` | Direct memory artifact | Correct |

**Lesson:** The VT "Dropped Files" SHA256 is the hash of VT's reference copy of that file — not the hash of the file on this specific victim's system. Per-victim customization means the hashes differ.

---

## Detection Engineering

### Sigma rule — Ransomware process with VSS service spawn

```yaml
title: Ransomware Indicator — High-Thread Process with Simultaneous VSS Spawn
id: <generate-uuid>
status: experimental
description: |
  Detects a non-system process with unusually high thread count launching
  simultaneously with Volume Shadow Copy services — a pattern consistent with
  ransomware initiating shadow copy deletion while beginning file encryption.
references:
  - https://attack.mitre.org/techniques/T1490/
  - https://attack.mitre.org/techniques/T1543/
author: Larry P
date: 2026-05-09
logsource:
  product: windows
  service: sysmon
detection:
  suspicious_process:
    EventID: 1
    Image|not|startswith:
      - 'C:\Windows\'
      - 'C:\Program Files\'
      - 'C:\Program Files (x86)\'
  vss_service:
    EventID: 1
    Image|endswith:
      - '\VSSVC.exe'
      - '\wbengine.exe'
      - '\vds.exe'
  timeframe: 10s
  condition: suspicious_process followed by vss_service within timeframe
falsepositives:
  - Legitimate backup software triggering VSS
  - Windows system imaging tools
  - Filter by known-good backup process signatures
level: high
tags:
  - attack.impact
  - attack.t1490
  - attack.t1543
```

### Sigma rule — Random-named Run key pointing to user-writable path

```yaml
title: Suspicious Run Key with Random Name Pointing to User Directory
id: <generate-uuid>
status: experimental
description: |
  Detects creation of a Run registry value with a random alphanumeric name
  pointing to a file in a user-writable location. LockBit and other ransomware
  families use random value names to avoid signature-based detection of
  specific persistence key names.
references:
  - https://attack.mitre.org/techniques/T1547/001/
author: Larry P
date: 2026-05-09
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 13
    TargetObject|contains: '\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\'
    Details|contains:
      - '\Desktop\'
      - '\AppData\Local\Temp\'
      - '\AppData\Roaming\'
      - '\Users\Public\'
  filter_known_good:
    Details|contains:
      - '\Program Files\'
      - '\Windows\'
  condition: selection and not filter_known_good
falsepositives:
  - Legitimate user-installed software that persists from AppData (rare)
  - Development tools, portable applications
level: medium
tags:
  - attack.persistence
  - attack.t1547.001
```

### KQL — Hunt for ransomware process fingerprint

```kql
// High-thread process from user-writable path with VSS activity
let suspicious_procs = DeviceProcessEvents
| where Timestamp > ago(7d)
| where FolderPath !startswith @"C:\Windows"
    and FolderPath !startswith @"C:\Program Files"
| where ProcessId != 4  // exclude System
| join kind=inner (
    DeviceProcessEvents
    | where FileName in ("VSSVC.exe", "wbengine.exe", "vds.exe")
    | project VSSTime = Timestamp, DeviceName
) on DeviceName
| where abs(datetime_diff('second', Timestamp, VSSTime)) < 10
| project Timestamp, DeviceName, FileName, FolderPath, ProcessId, VSSTime;

suspicious_procs
| order by Timestamp desc

// Run key persistence in user-writable paths
DeviceRegistryEvents
| where Timestamp > ago(7d)
| where RegistryKey endswith @"\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
| where RegistryValueData has_any (@"\Desktop\", @"\AppData\Local\Temp\", @"\Users\Public\")
| project Timestamp, DeviceName, InitiatingProcessFileName, RegistryKey, RegistryValueName, RegistryValueData
| order by Timestamp desc
```

---

## Hunting Queries (Reusable Volatility 2.6.1 for Windows Memory Forensics)

### Profile identification

```bash
vol.py -f <dump.vmem> imageinfo
# Key outputs: Suggested Profile(s), Image date and time
# Use Win7SP1x64 for Windows 7 SP1 64-bit (most common in CTF/IR rooms)
```

### Process analysis chain

```bash
# Full process list with start times
vol.py -f <dump.vmem> --profile=<PROFILE> pslist

# Parent-child relationships (spot injection artifacts)
vol.py -f <dump.vmem> --profile=<PROFILE> pstree

# Command line for each process
vol.py -f <dump.vmem> --profile=<PROFILE> cmdline

# Privileges for a specific PID
vol.py -f <dump.vmem> --profile=<PROFILE> privs --pid=<PID>
```

### Registry forensics

```bash
# Check Run keys across all hives
vol.py -f <dump.vmem> --profile=<PROFILE> printkey \
  -K "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"

# Check specific user's Run key
vol.py -f <dump.vmem> --profile=<PROFILE> printkey \
  -K "SOFTWARE\Microsoft\Windows\CurrentVersion\Run" \
  --hive-offset <ntuser.dat offset>

# Find recently modified registry keys (within attack window)
vol.py -f <dump.vmem> --profile=<PROFILE> printkey \
  -K "SOFTWARE\Microsoft\Windows\CurrentVersion\Run" 2>/dev/null | \
  grep -A 10 "Last updated: 2023-04"
```

### File recovery

```bash
# Find files by name pattern
vol.py -f <dump.vmem> --profile=<PROFILE> filescan 2>/dev/null | \
  grep -iE "<pattern>"

# Dump file by offset
vol.py -f <dump.vmem> --profile=<PROFILE> dumpfiles \
  -Q <offset> -D /tmp/dump/ --name

# Dump file by name regex (fallback when offset fails)
vol.py -f <dump.vmem> --profile=<PROFILE> dumpfiles \
  -r "<filename-regex>" -D /tmp/dump/ --name

# MFT parsing for file metadata (most reliable fallback)
vol.py -f <dump.vmem> --profile=<PROFILE> mftparser | grep -i "<filename>"
vol.py -f <dump.vmem> --profile=<PROFILE> mftparser 2>/dev/null | \
  grep -A 20 "<filename>" | head -30
```

### Process binary extraction

```bash
mkdir -p /tmp/dump
vol.py -f <dump.vmem> --profile=<PROFILE> procdump -p <PID> -D /tmp/dump/
sha256sum /tmp/dump/executable.<PID>.exe
md5sum /tmp/dump/executable.<PID>.exe
# Upload to VirusTotal for: family name, TLSH, MITRE ATT&CK behavior, dropped files
```

### VirusTotal tab navigation for memory forensics answers

```
After uploading the dumped executable to VirusTotal:

Details tab:
  → Basic Properties section → TLSH value (fuzzy hash for variant clustering)
  → Names section → family identification

Behavior tab:
  → MITRE ATT&CK Techniques section
  → Expand each tactic category
  → Privilege Escalation → exact technique ID

Relations tab:
  → Dropped Files section → ransom note, encrypted file samples
  → Clicked on individual dropped file → SHA256 in expanded row
  ⚠ The SHA256 in the Relations tab row is VT's reference copy hash
    NOT the hash of the file on the victim system
    Use mftparser or dumpfiles to get the victim-specific hash
```

---

## Key Concepts

**Memory forensics investigation flow**
The standard Volatility investigation follows a consistent pattern: (1) `imageinfo` for profile, (2) `pslist` + `pstree` + `cmdline` for process landscape, (3) `printkey` for persistence, (4) `privs` for privilege context, (5) `filescan` + `dumpfiles` for artifact recovery, (6) `procdump` for binary extraction. Each step informs the next. In ransomware cases, the malware process is typically obvious from `pslist` — high thread/handle counts, suspicious name or path, and simultaneous VSS service spawning are all immediate signals.

**Image dump time vs. infection time**
`imageinfo` reports when the memory image was taken, which is always after the infection. The infection timestamp comes from the malware process's `Start` field in `pslist`. The delta between infection and dump is the "response time" — in this case 23 seconds, indicating near-real-time memory acquisition. In longer-running infections, the malware process start time may be minutes to hours before the dump.

**Orphaned parent processes in ransomware**
When `pslist` shows a process with a PPID that doesn't exist anywhere in the process list, the parent process has terminated. In ransomware cases this typically means: (1) a dropper/loader that launched the ransomware and exited to reduce the process footprint, (2) a scheduled task host that terminated after triggering the payload, or (3) process injection where the source process was killed. The orphaned PPID is a reliable indicator that the visible process isn't the full story.

**LockBit 3.0 (LockBit Black) characteristics**
LockBit 3.0 emerged in June 2022 as a continuation of LockBit 2.0, with code similarities to BlackMatter/DarkSide. Key behavioral signatures: (1) mutex `Global\<MD4 hash of machine GUID>` to prevent duplicate execution; (2) immediate shadow copy deletion via VSS manipulation; (3) random value names in Run keys for persistence; (4) T1543 privilege escalation via system process manipulation; (5) `Restore-My-Files.txt` ransom note with victim-specific content; (6) file extension appended is a victim-specific random string derived from the machine GUID.

**TLSH as variant fingerprinting tool**
Trend Micro Locality Sensitive Hash (TLSH) is a fuzzy hashing algorithm that produces similar hashes for similar binaries. Unlike SHA256 (cryptographic — completely different hash for any byte change), TLSH measures structural similarity. Two LockBit samples with different encryption keys but identical code structure will have very similar TLSH values. VirusTotal shows TLSH on the Details tab for every submitted file. Use TLSH when hunting for malware variants that evade cryptographic hash detection by modifying a few bytes.

**`dumpfiles` failure and MFT fallback**
`dumpfiles -Q <offset>` extracts file contents from the Windows cache manager's page cache. If the file's pages have been evicted from the cache (common for files that were written and closed before the dump was taken), `dumpfiles` returns nothing. The MFT (Master File Table) is a more persistent structure — it records file metadata and small file content directly in the MFT record. `mftparser` reads the MFT from raw memory, bypassing the cache, and can recover metadata (including hashes for small files) even when `dumpfiles` fails.

**Per-victim ransomware artifact hashing**
Ransomware families like LockBit generate victim-specific artifacts: unique ransom note content (victim ID, payment URLs, decryption info), unique file extensions, and unique mutex values derived from the machine GUID. The SHA256 hash of a ransom note dropped on victim A will differ from the hash of the "same" ransom note on victim B. When a forensics question asks for the hash of an artifact, always extract and hash from the actual victim image — never use VT reference sample hashes.

---

## Lessons Learned

1. **Image dump time ≠ infection time.** Always use the malware process `Start` field from `pslist` for the infection timestamp. The `imageinfo` dump time is when IR captured memory, not when the malware ran.

2. **VSS services spawning simultaneously with unknown processes is a ransomware fingerprint.** `VSSVC.exe`, `wbengine.exe`, `vds.exe` starting within seconds of an unrecognized high-thread process is near-certain ransomware activity — specifically the shadow copy deletion chain.

3. **For MITRE technique identification on specific samples, use VirusTotal Behavior tab.** Inferring techniques from memory artifacts alone produces plausible but wrong answers. T1548, T1134, and T1055 were all reasonable guesses from the evidence — T1543 required the VT behavior sandbox report.

4. **Per-victim artifact hashes differ from VT reference sample hashes.** Ransomware customizes ransom notes per victim. The hash shown in VT's Dropped Files section is VT's reference copy — not the victim-specific file. Always extract and hash from the actual image.

5. **`dumpfiles` fails silently and frequently.** When `dumpfiles -Q <offset>` returns nothing, escalate to `dumpfiles -r <regex>` then `mftparser | grep <filename>`. The MFT is more reliable than the page cache for closed files.

6. **Procdump + VirusTotal is the fastest path for ransomware family identification, TLSH, and MITRE mapping.** Three questions (Q2, Q4, Q5) were answered from a single VirusTotal upload: Details tab for TLSH, detection names for family, Behavior tab for ATT&CK techniques.

7. **Random Run key value names are a deliberate detection evasion technique.** `XO1XADpO01` is not something you can hunt by name. Hunt by behavior: Run key values pointing to user-writable paths, created by high-thread processes, within seconds of process start.

8. **Orphaned parent PIDs (PPID not in pslist) indicate launchers or injectors that terminated.** The full infection chain is rarely visible in a single memory snapshot — the dropper that executed `mal.exe` (PPID 216) was gone before the dump was taken.

9. **Memory forensics on a Linux host with Volatility 2.6.1 against Windows images is fully functional.** No Windows analysis machine required. The Linux → Windows forensics workflow is cleaner for automation and scripting than a Windows analysis host.

---

## Tools Used

| Tool | Purpose |
|---|---|
| **Volatility 2.6.1** | Primary memory forensics framework |
| `imageinfo` | Profile identification and image metadata |
| `pslist` | Process list with start times (Q1) |
| `pstree` | Parent-child process relationships |
| `cmdline` | Process command line arguments |
| `printkey` | Registry key contents (Q7) |
| `privs` | Process privilege analysis (Q5 candidate) |
| `procdump` | Process binary extraction (Q4) |
| `filescan` | In-memory file object enumeration |
| `dumpfiles` | File content extraction from page cache |
| `mftparser` | MFT parsing — reliable fallback for file recovery (Q6) |
| **VirusTotal** | Family identification (Q2), TLSH (Q4), ATT&CK mapping (Q5), dropped files (Q3, Q6) |
| `sha256sum` / `md5sum` | File hashing on Linux host |

---

*LetsDefend — LockBit Memory Forensics | Verdict: True Positive — LockBit 3.0 Ransomware*
