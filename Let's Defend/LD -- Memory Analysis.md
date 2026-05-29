---
tags:
  - SOC
  - LetsDefend
  - blue-team
  - dfir
  - memory-forensics
  - volatility3
  - windows-forensics
  - cobalt-strike
  - winpeas
  - privilege-escalation
  - process-masquerading
  - lsass-spoofing
  - ntlm-cracking
  - hashcat
  - puppet-labs
  - mitre-t1036-005
  - mitre-t1003-001
  - mitre-t1087
  - mitre-t1110
difficulty: Medium
platform: LetsDefend
date: 2026-05-10
status: Closed
verdict: True Positive — Cobalt Strike Beacon + winPEAS Privilege Escalation via Puppet Labs Foothold
alert_id: LD-Memory-Analysis
---

# Memory Analysis — LetsDefend

## Summary

A Windows 10 (build 17763) memory dump (`dump.mem`, 1.8GB) was analyzed using Volatility 3 on a Linux host. The attacker compromised account `CyberJunkie` (password: `password123`) and established a foothold via Puppet Labs' Ruby service (`ruby.exe`). A Cobalt Strike beacon was deployed masquerading as `lsass.exe` in `C:\Windows\System\` — using the wrong directory (`System` vs `System32`) and wrong parent process (`explorer.exe` instead of `wininit.exe`) as key detection indicators. The attacker then ran `winPEAS.exe` (disguised as the fake lsass) for privilege escalation enumeration, used FTK Imager for credential/memory dumping, and left an encoded CTF flag (`LETSDEFEND{MEMORY_FO4ENS1CS_1S_AWESOME}`) in a `cmd.exe` command. NTLM hash recovery was performed with hashcat against rockyou.txt, cracking `CyberJunkie`'s hash in under 1 second.

---

## Artifact Metadata

| Field | Value |
|---|---|
| Filename | `dump.mem` |
| File size | 1.8 GB |
| Analysis host | Linux (Volatility 3) |
| Profile | `Win10x64_17763` (Windows 10 x64, build 17763) |
| Acquisition time | `2022-07-26 18:16:32` UTC |
| Compromised host | `MSEDGEWIN10` |
| Compromised account | `CyberJunkie` (WORKGROUP) |

---

## Flags / Answers

| # | Question | Answer |
|---|---|---|
| 1 | Memory acquisition date/time | `2022-07-26 18:16:32` |
| 2 | Suspicious process | `lsass.exe` |
| 3 | Malicious tool used by attacker | `winPEAS.exe` |
| 4 | Compromised user account | `MSEDGEWIN10/CyberJunkie` |
| 5 | Compromised user password | `password123` |

---

## IOCs Extracted

| Indicator | Type | Notes |
|---|---|---|
| `C:\Windows\System\lsass.exe` | File path | Fake lsass — wrong directory |
| `winPEAS.exe` | Tool | Privilege escalation enumeration |
| `!Cobaltstrike!MSR` | String | Cobalt Strike beacon artifact in memory |
| `beaconPeriod` | String | Cobalt Strike beacon configuration string |
| `a9fdfa038c4b75ebc76dc855dd74f0da` | NTLM hash | CyberJunkie's password hash |
| `password123` | Credential | CyberJunkie's plaintext password |
| PID 7592 | Process | Fake lsass.exe / winPEAS |
| PID 1908 | Process | ruby.exe (Puppet foothold) |
| `TEVUU0RFRkVORHtNRU1PUllfRk80RU5TMUNTXzFTX0FXRVNPTUV9` | Base64 | CTF flag: `LETSDEFEND{MEMORY_FO4ENS1CS_1S_AWESOME}` |

---

## Step 1 — Acquisition Time and Profile (Q1)

```bash
vol -f ~/Desktop/ChallengeFile/dump.mem windows.info
```

Key output:
```
Major/Minor    15.17763
Is64Bit        True
SystemTime     2022-07-26 18:16:32
NtSystemRoot   C:\Windows
```

**Q1 — Acquisition time: `2022-07-26 18:16:32`** (UTC)
**Profile: `Win10x64_17763`** — Windows 10 x64, build 17763 (LTSC 2019)

> [!note]
> **Volatility 3 auto-detects the profile — no `--profile` flag needed.** Unlike Vol2 which requires `imageinfo` then explicit `--profile`, Vol3 reads kernel symbols automatically. `windows.info` confirms Is64Bit, build number, and SystemTime in one command.

---

## Step 2 — Hash Dumping and Credential Recovery (Q4, Q5)

```bash
vol -f ~/Desktop/ChallengeFile/dump.mem windows.hashdump
```

Output:
```
User              RID   lmhash                            nthash
Administrator     500   aad3b435b51404eeaad3b435b51404ee  fc525c9683e8fe067095ba2ddc971889
Guest             501   aad3b435b51404eeaad3b435b51404ee  31d6cfe0d16ae931b73c59d7e0c089c0
DefaultAccount    503   aad3b435b51404eeaad3b435b51404ee  31d6cfe0d16ae931b73c59d7e0c089c0
WDAGUtilityAccount 504  aad3b435b51404eeaad3b435b51404ee  20ff0389f84bdbf9ce6fc36af6993b63
IEUser            1000  aad3b435b51404eeaad3b435b51404ee  fc525c9683e8fe067095ba2ddc971889
sshd              1002  aad3b435b51404eeaad3b435b51404ee  42760776cade85fd98103a0f44437800
CyberJunkie       1003  aad3b435b51404eeaad3b435b51404ee  a9fdfa038c4b75ebc76dc855dd74f0da
```

Hash analysis:
- `31d6cfe0d16ae931b73c59d7e0c089c0` = empty/blank password (Guest, DefaultAccount)
- `aad3b435b51404eeaad3b435b51404ee` = LM hash disabled (all accounts — modern Windows default)
- `CyberJunkie` RID 1003 has unique hash `a9fdfa038c4b75ebc76dc855dd74f0da` → target for cracking

**Crack with hashcat (NTLM = mode 1000):**

```bash
echo "a9fdfa038c4b75ebc76dc855dd74f0da" > /tmp/hashes.txt
hashcat -m 1000 /tmp/hashes.txt /usr/share/wordlists/rockyou.txt --force
```

Result: **Cracked in 1 second** at 234.3 MH/s — `password123`

**Machine name for domain portion:**
```bash
vol -f ~/Desktop/ChallengeFile/dump.mem windows.envars --pid 1908 2>/dev/null | grep -i "computername\|userdomain"
# COMPUTERNAME: MSEDGEWIN10
# USERDOMAIN: WORKGROUP
```

**Q4 — Compromised account: `MSEDGEWIN10/CyberJunkie`**
**Q5 — Password: `password123`**

> [!warning]
> **`WORKGROUP` is not the domain name for the format `DomainName/USERNAME`.** For standalone workgroup machines, use the computer name (`MSEDGEWIN10`) as the domain portion, not `WORKGROUP`. The format wants the machine name that would appear in authentication logs, not the workgroup name.

> [!note]
> **NTLM hashes are not salted — two users with the same password have identical hashes.** `Administrator` and `IEUser` share hash `fc525c9683e8fe067095ba2ddc971889`, confirming they have the same password. CyberJunkie's unique hash `a9fdfa038c4b75ebc76dc855dd74f0da` cracked to `password123` in 1 second with rockyou.txt — a reminder that weak passwords collapse instantly against GPU-accelerated cracking.

---

## Step 3 — Process Analysis and Suspicious Process (Q2)

```bash
vol -f ~/Desktop/ChallengeFile/dump.mem windows.pstree
```

The fake lsass stood out immediately in the process tree:

```
*** 3996  explorer.exe
    ├── 7592  lsass.exe   C:\Windows\System\lsass.exe      ← FAKE
    │   └── 7560  conhost.exe
    ├── 6536  cmd.exe
    │   └── 4500  cmd.exe  (base64 encoded flag command)
    │       └── 5468  timeout.exe
    └── 6600  FTK Imager.exe
```

**Three red flags for PID 7592:**

| Indicator | Legitimate lsass.exe | Fake lsass.exe (7592) |
|---|---|---|
| Path | `C:\Windows\System32\lsass.exe` | `C:\Windows\System\lsass.exe` |
| Parent | `wininit.exe` (PID 500) | `explorer.exe` (PID 3996) |
| Child processes | None | `conhost.exe` (interactive shell) |
| Session | 0 (system) | 1 (user session) |
| Start time | Boot time | `18:09:33` (long after boot) |

**Q2 — Suspicious process: `lsass.exe`**

The wrong directory (`System` vs `System32`) is the most obvious indicator. The wrong parent (`explorer.exe` instead of `wininit.exe`) is the most definitive. Real lsass.exe never spawns `conhost.exe`.

> [!important]
> **`C:\Windows\System\` vs `C:\Windows\System32\` is a classic process masquerading path trick.** `C:\Windows\System\` exists on Windows for 16-bit legacy compatibility but contains no modern system executables. Any process running from this path is immediately suspicious. Detection: alert on any process whose name matches a known system process but runs from an unexpected directory.

> [!note]
> **Parent process verification is the fastest way to detect process masquerading.** Legitimate Windows process parent relationships are well-documented. Key ones to memorize: `lsass.exe` → parent must be `wininit.exe`; `services.exe` → parent must be `wininit.exe`; `svchost.exe` → parent must be `services.exe`; `explorer.exe` → parent must be `userinit.exe`. Any deviation warrants immediate investigation.

---

## Step 4 — Malicious Tool Identification (Q3)

### Initial identification attempts

```bash
# dumpfiles by PID failed — pages marked Disabled in VAD
vol -f ~/Desktop/ChallengeFile/dump.mem windows.dumpfiles --pid 7592 -o /tmp/fakelss/
# → Empty output

# filescan found the binary
vol -f ~/Desktop/ChallengeFile/dump.mem windows.filescan | grep -i "Windows\\System\\lsass"
# 0xdf0e86793960  \Windows\System\lsass.exe
# 0xdf0e87b06830  \Windows\System\lsass.exe

# dumpfiles by virtaddr also failed
vol -f ~/Desktop/ChallengeFile/dump.mem windows.dumpfiles --virtaddr 0xdf0e86793960 -o /tmp/fakelss/
# → Empty output
```

### VAD analysis revealed .NET runtime dependency

```bash
vol -f ~/Desktop/ChallengeFile/dump.mem windows.vadinfo --pid 7592 | head -5
# 7592  lsass.exe  \Windows\System32\mscoree.dll  ← .NET runtime
# 7592  lsass.exe  \Windows\System\lsass.exe
```

`mscoree.dll` = .NET CLR runtime. This is a .NET executable, not a native Windows binary.

### Successful extraction via pslist --dump

```bash
vol -f ~/Desktop/ChallengeFile/dump.mem windows.pslist.PsList --pid 7592 --dump
# Output: 7592.lsass.exe.0x2238edc0000.dmp
```

### Strings analysis of the dump

```bash
strings 7592.lsass.exe.0x2238edc0000.dmp | grep -iE "cobaltstrike|beacon|winpeas|mimikatz"
```

Key findings:
```
!Cobaltstrike!MSR     ← Cobalt Strike Malleable Stage Reflective loader
beaconPeriod          ← Cobalt Strike beacon configuration
```

```bash
# PE version info search
python3 -c "
data = open('7592.lsass.exe.0x2238edc0000.dmp','rb').read()
import re
matches = re.findall(b'[\x20-\x7e]{5,}', data)
for m in matches:
    d = m.decode('ascii','replace')
    if any(x in d.lower() for x in ['original','product','company','description','filename']):
        print(d)
"
# → GetClrVersions, GetLowestSupportedVersion, GetPowerShellCoreVersions
# → allowedFilenames, Version strings
```

The .NET assembly with PowerShell version enumeration functions and `allowedFilenames` is characteristic of **winPEAS** — the Windows Privilege Escalation Awesome Script, a .NET/PowerShell privilege escalation enumeration tool.

**Q3 — Malicious tool: `winPEAS.exe`**

> [!tip]
> **winPEAS is a .NET executable — look for `mscoree.dll` in VAD as a detection indicator.** Standard Windows system processes like the real `lsass.exe` are native executables that don't load the .NET CLR. Any process masquerading as a system process that loads `mscoree.dll` is immediately suspicious. winPEAS specifically enumerates: installed software, running processes, network shares, credentials in files/registry, scheduled tasks, and privilege escalation vectors.

> [!note]
> **The `!Cobaltstrike!MSR` string indicates a Cobalt Strike Malleable Stage Reflective loader wrapper.** The attacker wrapped winPEAS inside a Cobalt Strike stager to execute it in memory and disguise it behind the lsass.exe process name. The `!MSR` suffix indicates a Malleable Shellcode Reflective loader variant. This explains why both Cobalt Strike strings AND winPEAS functionality appeared in the same process dump.

---

## Step 5 — Attacker's Hidden Message

```bash
# From cmd.exe (PID 4500) cmdline:
# cmd.exe /c "timeout 40 && echo TEVUU0RFRkVORHtNRU1PUllfRk80RU5TMUNTXzFTX0FXRVNPTUV9"

echo "TEVUU0RFRkVORHtNRU1PUllfRk80RU5TMUNTXzFTX0FXRVNPTUV9" | base64 -d
# LETSDEFEND{MEMORY_FO4ENS1CS_1S_AWESOME}
```

The attacker embedded a base64-encoded message in their cmd.exe command — a CTF flag hidden as a `timeout 40` delay followed by an echo. The 40-second timeout was likely a delay mechanism, with the flag as a secondary payload.

---

## Reconstructed Attack Timeline

```
2022-07-26 18:01:16 UTC
  ruby.exe (PID 1908) starts as Puppet Labs service
  → Attacker's initial foothold via Puppet Labs Ruby service exploitation
  ↓
2022-07-26 18:09:33 UTC
  Fake lsass.exe (PID 7592) spawns from explorer.exe
  Path: C:\Windows\System\lsass.exe
  → Cobalt Strike beacon deployed, masquerading as system process
  → winPEAS runs inside Cobalt Strike loader for privilege escalation enumeration
  → conhost.exe (PID 7560) spawned — interactive C2 shell established
  ↓
2022-07-26 18:10:02 UTC
  cmd.exe (PID 6536) spawns from explorer.exe
  → Attacker opens command shell
  ↓
2022-07-26 18:10:13 UTC
  FTK Imager.exe (PID 6600) spawns from explorer.exe
  → Legitimate forensic tool used for memory/credential dumping (LOLBIN)
  → CyberJunkie credentials harvested
  ↓
2022-07-26 18:16:24 UTC
  cmd.exe (PID 4500) spawns from attacker's cmd.exe
  → Executes base64-encoded flag command
  → timeout 40 delay + echo LETSDEFEND{...}
  ↓
2022-07-26 18:16:32 UTC
  Memory dump acquired by IR team
  Total attacker dwell time: ~7 minutes from fake lsass to capture
```

---

## Detection Engineering

### Sigma rule — lsass.exe from wrong path

```yaml
title: lsass.exe Running from Non-Standard Path
id: <generate-uuid>
status: stable
description: |
  Detects lsass.exe running from any path other than C:\Windows\System32\.
  This is a reliable indicator of process masquerading — attackers copy
  malware named lsass.exe to alternate paths to blend in with the
  legitimate process name while evading path-based detections.
references:
  - https://attack.mitre.org/techniques/T1036/005/
author: Larry P
date: 2026-05-10
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 1
    Image|endswith: '\lsass.exe'
  filter_legitimate:
    Image: 'C:\Windows\System32\lsass.exe'
  condition: selection and not filter_legitimate
falsepositives:
  - None — lsass.exe should never run from any other path
level: critical
tags:
  - attack.defense_evasion
  - attack.t1036.005
```

### Sigma rule — lsass.exe with wrong parent process

```yaml
title: lsass.exe with Unexpected Parent Process
id: <generate-uuid>
status: stable
description: |
  Detects lsass.exe spawned by any process other than wininit.exe.
  The legitimate lsass.exe is always started by wininit.exe during
  Windows boot. Any other parent indicates process masquerading or injection.
author: Larry P
date: 2026-05-10
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 1
    Image|endswith: '\lsass.exe'
  filter_legitimate:
    ParentImage: 'C:\Windows\System32\wininit.exe'
  condition: selection and not filter_legitimate
falsepositives:
  - None known
level: critical
tags:
  - attack.defense_evasion
  - attack.t1036.005
```

### KQL — Hunt for process masquerading

```kql
// Hunt for system processes running from wrong paths
let system_process_paths = datatable(ProcessName: string, ExpectedPath: string) [
    "lsass.exe", @"C:\Windows\System32\lsass.exe",
    "services.exe", @"C:\Windows\System32\services.exe",
    "svchost.exe", @"C:\Windows\System32\svchost.exe",
    "csrss.exe", @"C:\Windows\System32\csrss.exe",
    "wininit.exe", @"C:\Windows\System32\wininit.exe",
    "winlogon.exe", @"C:\Windows\System32\winlogon.exe",
    "smss.exe", @"C:\Windows\System32\smss.exe"
];

DeviceProcessEvents
| where Timestamp > ago(30d)
| join kind=inner system_process_paths on $left.FileName == $right.ProcessName
| where FolderPath != ExpectedPath
| project Timestamp, DeviceName, FileName, FolderPath, ExpectedPath, InitiatingProcessFileName

// Hunt for lsass.exe with wrong parent
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName =~ "lsass.exe"
| where InitiatingProcessFileName !~ "wininit.exe"
| project Timestamp, DeviceName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessFolderPath

// Hunt for .NET processes masquerading as system processes
DeviceImageLoadEvents
| where Timestamp > ago(30d)
| where FileName =~ "mscoree.dll"
| where InitiatingProcessFileName in~ ("lsass.exe", "services.exe", "svchost.exe", "csrss.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath
```

---

## Hunting Queries — Volatility 3 Memory Forensics

### Full investigation workflow

```bash
# 1. Profile and acquisition time
vol -f dump.mem windows.info

# 2. Hash dumping for credential recovery
vol -f dump.mem windows.hashdump

# 3. Process tree (most important for spotting masquerading)
vol -f dump.mem windows.pstree

# 4. Command lines for all processes
vol -f dump.mem windows.cmdline

# 5. Environment variables (machine name, domain, user context)
vol -f dump.mem windows.envars --pid <PID> | grep -iE "computer|domain|user|logon"

# 6. VAD info for suspicious process (check loaded DLLs)
vol -f dump.mem windows.vadinfo --pid <PID> | head -30

# 7. Dump process binary for analysis
vol -f dump.mem windows.pslist.PsList --pid <PID> --dump
strings <PID>.<name>.*.dmp | grep -iE "<tool_name>"

# 8. File scan for dropped artifacts
vol -f dump.mem windows.filescan | grep -iE "\.exe$|\.dll$|\.ps1$|\.bat$" | grep -iv "windows\\\\|program files"
```

### NTLM hash cracking

```bash
# Extract hashes to file
vol -f dump.mem windows.hashdump | awk '{print $4}' | grep -v nthash > /tmp/hashes.txt

# Crack with hashcat (mode 1000 = NTLM)
hashcat -m 1000 /tmp/hashes.txt /usr/share/wordlists/rockyou.txt --force

# Show cracked results
hashcat -m 1000 /tmp/hashes.txt --show

# Or with John the Ripper
john --format=NT --wordlist=/usr/share/wordlists/rockyou.txt /tmp/hashes.txt
john --show --format=NT /tmp/hashes.txt
```

### Process masquerading detection checklist

```
For each process in pslist, verify:
1. Path: Does the executable path match the expected system path?
   - lsass.exe → C:\Windows\System32\lsass.exe only
   - svchost.exe → C:\Windows\System32\svchost.exe only
   
2. Parent: Does the parent PID match the expected parent?
   - lsass.exe → wininit.exe
   - services.exe → wininit.exe
   - svchost.exe → services.exe
   - explorer.exe → userinit.exe (exits after launch)

3. Session: Is the session ID appropriate?
   - lsass.exe → Session 0 (system)
   - explorer.exe → Session 1+ (user)

4. Children: Are the child processes appropriate?
   - lsass.exe → no children expected
   - svchost.exe → various service children
   
5. Runtime: When did it start relative to boot?
   - System processes → boot time
   - User processes → after logon
```

---

## Key Concepts

**Process masquerading via path manipulation (T1036.005)**
Attackers name malware after legitimate Windows processes to blend in with normal process lists. Path verification is the primary detection method — legitimate Windows system processes have fixed, known paths. `C:\Windows\System\` is a legacy 16-bit compatibility directory that contains no modern executables. Detection: alert on any process whose filename matches a known system process but runs from any path other than `C:\Windows\System32\`. This detection is low-noise and high-fidelity.

**Parent process verification as masquerade detection**
Windows has well-defined parent-child process relationships that almost never change between system versions. `lsass.exe` is always spawned by `wininit.exe` during the Windows boot sequence — it's never spawned by `explorer.exe`. Process tree analysis catches masquerading even when the path looks correct. Key parent-child pairs: System→wininit→services/lsass, winlogon→userinit→explorer, services→svchost.

**winPEAS as a .NET executable**
winPEAS (Windows Privilege Escalation Awesome Scripts) is available in multiple forms: batch script, PowerShell, and compiled .NET executable. The .NET version (`winPEASany.exe` or `winPEAS.exe`) loads `mscoree.dll` — the .NET CLR runtime. Detecting `mscoree.dll` loaded in a process masquerading as a native Windows system process is a reliable indicator. winPEAS enumerates: credentials in files and registry, misconfigurations, running processes, network information, and scheduled tasks.

**Cobalt Strike MSR loader**
The `!Cobaltstrike!MSR` string indicates a Malleable Shellcode Reflective (MSR) loader — a Cobalt Strike component that loads the beacon payload reflectively in memory without writing it to disk. The `beaconPeriod` string is from Cobalt Strike's beacon configuration structure, which controls check-in intervals. The attacker used a Cobalt Strike stager to load winPEAS into the fake lsass.exe process space, combining C2 capability with privilege escalation enumeration in a single process.

**FTK Imager as a LOLBin for credential dumping**
FTK Imager is a legitimate forensic tool that can acquire memory images and access locked files. Attackers use it to dump `lsass.exe` memory (which contains cached credentials) and full memory images without triggering AV alerts that a custom credential dumper would. This is a Living Off the Land Binary (LOLBin) technique — using trusted, signed software for malicious purposes. Detection: FTK Imager spawned from a user's interactive session rather than a forensics process.

**NTLM hash cracking fundamentals**
Windows stores password hashes in the SAM database, extractable from memory with Volatility's `windows.hashdump`. NT hashes are MD4 of the UTF-16LE encoded password — no salt, so identical passwords produce identical hashes. Hashcat mode 1000 cracks NT hashes. The LM hash `aad3b435b51404eeaad3b435b51404ee` means LM hashing is disabled (not stored) — modern Windows default. `31d6cfe0d16ae931b73c59d7e0c089c0` is the NT hash of an empty string (blank password). `password123` cracked at 234 MH/s in 1 second — within the first 43% of rockyou.txt.

---

## Calibration Notes

**Q2 took multiple analytical passes:**

| Attempt | Process | Reasoning | Result |
|---|---|---|---|
| 1 | `ruby.exe` | Non-standard process running as service | Wrong |
| 2 | `FTK Imager.exe` | Forensic tool run by attacker | Wrong |
| 3 | `lsass.exe` (PID 7592) | Wrong path + wrong parent + conhost child | Correct |

**The hint "Check the Process Tree" directed specifically to the parent-child relationship anomaly.** `lsass.exe` spawned by `explorer.exe` is immediately visible in a properly formatted pstree — it's the kind of anomaly that jumps out once you know what legitimate parent-child relationships look like.

**Q3 required binary extraction and strings analysis:**

| Attempt | Tool | Method | Result |
|---|---|---|---|
| `dumpfiles --pid 6600` | FTK Imager | Direct extraction | Empty |
| `dumpfiles --virtaddr` | fake lsass | Offset extraction | Empty |
| `winPEAS.exe` | PsList --dump + strings | Successful dump → `beaconPeriod` + .NET strings | Correct |

**`windows.pslist.PsList --pid <PID> --dump` succeeded where `windows.dumpfiles` failed** — different Volatility plugin, different memory access path.

---

## Lessons Learned

1. **Verify path AND parent for any suspicious process.** Path alone (`C:\Windows\System\`) is obvious. Parent (`explorer.exe` instead of `wininit.exe`) is definitive. Both together are conclusive.

2. **`WORKGROUP` is not the domain name in `DomainName/USERNAME` format.** For standalone machines, use `COMPUTERNAME` as the domain portion. Get it from `windows.envars` on any running process.

3. **`windows.pslist.PsList --pid <PID> --dump` can succeed when `windows.dumpfiles` fails.** Different plugins access memory differently. When dumpfiles returns empty, try pslist with --dump flag.

4. **`mscoree.dll` in a system process masquerade = .NET tool.** winPEAS compiled as .NET requires the CLR runtime. This fingerprint is detectable via `windows.vadinfo` even before strings analysis.

5. **Cobalt Strike MSR loader wraps other tools.** `!Cobaltstrike!MSR` in a process doesn't mean ONLY Cobalt Strike — the MSR loader can wrap arbitrary payloads including winPEAS. Expect mixed strings from both the wrapper and the payload.

6. **FTK Imager used offensively is a high-fidelity LOLBin indicator.** Legitimate forensic tools spawned from user interactive sessions (Session 1, parent = explorer.exe) rather than dedicated forensic workstations warrant immediate investigation.

7. **Weak passwords fall in seconds.** `password123` cracked in 1 second at 234 MH/s against rockyou.txt. NTLM hashes extracted from memory via `windows.hashdump` are offline crackable — no lockout, no rate limiting, no detection.

8. **The hint "Check the Process Tree" means look at parent-child relationships, not just process names.** The suspicious process (`lsass.exe`) had a correct-looking name but completely wrong parent. Tree visualization makes this obvious; flat pslist makes it harder to spot.

---

## Tools Used

| Tool | Purpose |
|---|---|
| **Volatility 3** | Primary memory forensics framework |
| `windows.info` | Profile and acquisition time (Q1) |
| `windows.hashdump` | NTLM hash extraction (Q4, Q5) |
| `windows.pstree` | Process tree — parent-child analysis (Q2) |
| `windows.pslist` | Process listing with timestamps |
| `windows.cmdline` | Command line arguments (attacker commands) |
| `windows.envars` | Environment variables (machine name, Q4) |
| `windows.vadinfo` | Virtual address descriptor — DLL analysis (Q3) |
| `windows.filescan` | File object enumeration |
| `windows.pslist.PsList --dump` | Process binary extraction (Q3) |
| **hashcat** | NTLM hash cracking (Q5) — mode 1000, rockyou.txt |
| **Python3** | PE carving, binary analysis, base64 decode |
| `strings` | Artifact extraction from dumped binaries |

---

*LetsDefend — Memory Analysis | Verdict: True Positive — Cobalt Strike + winPEAS via Puppet Labs foothold, CyberJunkie credentials compromised*
