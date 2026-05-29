---
tags:
  - SOC
  - LetsDefend
  - blue-team
  - dfir
  - memory-forensics
  - disk-forensics
  - volatility
  - volatility3
  - wannacry
  - ransomware
  - ad1-forensics
  - ole2-carving
  - outlook-forensics
  - windows-forensics
  - phishing
  - macro-malware
  - mitre-t1566-001
  - mitre-t1204-002
  - mitre-t1486
  - mitre-t1490
  - mitre-t1547-001
difficulty: Medium
platform: LetsDefend
date: 2026-05-09
status: Closed
verdict: True Positive — WannaCry Ransomware via Phishing Email with Malicious Word Document
alert_id: LD-WannaCry-DFIR
---

# WannaCry Ransomware — LetsDefend

## Summary

A LetsDefend DFIR investigation involving two forensic artifacts — a proprietary AccessData AD1 logical disk image (`Wanna-Desk.ad1`, 1.2 GB) and a Windows memory dump (`Wanna-MEM.vmem`, 1 GB) — was analyzed to reconstruct a WannaCry ransomware attack against a corporate workstation. The victim (`atamer@mmox.lab`) received a spearphishing email spoofed from an internal HR address (`hr@mm0x.lab`) with a malicious Word document (`RegistrationFormTemp.doc`) delivered from the internal Exchange relay (`192.168.30.5`). The document contained a macro that downloaded and executed `file.exe` from the attacker's C2 server (`192.168.30.50:8585`), which dropped `Thunder.exe` to `C:\Users\Public\Documents\`. Thunder.exe spawned `@WanaDecryptor@.exe` (two instances) and began encrypting files, appending `.WNCRY` extensions and dropping `Restore-My-Files.txt` ransom notes. Analysis was conducted from a Linux Kali host using Volatility 3, custom Python AD1 parsing, and process memory extraction. The investigation required developing a novel Zlib-carving technique to recover the initial access document SHA256 from the proprietary AD1 container without FTK.

---

## Artifact Metadata

| Field | Value |
|---|---|
| Disk image | `Wanna-Desk.ad1` (AccessData AD1 logical image) |
| Disk image size | 1,223,013,850 bytes (1.2 GB) |
| Memory dump | `Wanna-MEM.vmem` (VMware memory dump) |
| Memory dump size | 1,073,741,824 bytes (1.0 GB) |
| Analysis host | Kali Linux |
| Volatility version | Volatility 3 (pip3 install volatility3) |
| Detected profile | Win10x64_19041 (Windows 10 x64, build 19041) |
| Memory capture time | 2023-02-15 16:23:06 UTC |

---

## Flags / Answers

| # | Question | Answer |
|---|---|---|
| 1 | MD5 of disk and memory images | `54839173ec35223144d9a5ad393eb437_0891e428785566cb5772bdb45993d92b` |
| 2 | Suitable Volatility profile | `Win10x64_19041` |
| 3 | Memory image capture time | `2023-02-15 16:23:06` |
| 4 | Attacker and victim email addresses | `hr@mm0x.lab_atamer@mmox.lab` |
| 5 | SHA256 of initial access file | `12913f9984b8b5a940ef114579b831c0f361feb5f5618ccea11f5cb166a08c47` |
| 6 | IP and port used to deliver ransomware | `192.168.30.50:8585` |
| 7 | PIDs of 3 malicious processes (numerical) | `3780_4240_4296` |
| 8 | Bitcoin address for ransom payment | `13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94` |
| 9 | Suspicious file dumped by main process (offset_name) | `0xa20fea3487d0_hibsys.WNCRYT` |
| 10 | Mutex names malware checks to stop execution | `MsWinZonesCacheCounterMutexA0_MsWinZonesCacheCounterMutexA` |

---

## IOCs Extracted

| Indicator | Type | Notes |
|---|---|---|
| `54839173ec35223144d9a5ad393eb437` | MD5 | Wanna-Desk.ad1 disk image |
| `0891e428785566cb5772bdb45993d92b` | MD5 | Wanna-MEM.vmem memory dump |
| `hr@mm0x.lab` | Email | Attacker spoofed HR address (mm0x vs mmox — homoglyph) |
| `atamer@mmox.lab` | Email | Victim email address |
| `RegistrationFormTemp.doc` | Filename | Malicious Word document lure |
| `12913f9984b8b5a940ef114579b831c0f361feb5f5618ccea11f5cb166a08c47` | SHA256 | RegistrationFormTemp.doc |
| `7726f55012e1e26cc762c9982e7c6c54` | MD5 | RegistrationFormTemp.doc (from AD1 metadata) |
| `9e4482bd3f1ea0519bdad231d6457fd9ddeec2b4` | SHA1 | RegistrationFormTemp.doc (from AD1 metadata) |
| `192.168.30.5` | IP | Internal Exchange relay (EX01.mmox.lab) |
| `192.168.30.50:8585` | IP:Port | Attacker HTTP server delivering file.exe |
| `http://192.168.30.50:8585/file.exe` | URL | Macro download URL embedded in Word doc |
| `Thunder.exe` | Filename | Ransomware dropper/launcher |
| `C:\Users\Public\Documents\Thunder.exe` | Path | Dropper installation path |
| `@WanaDecryptor@.exe` | Filename | WannaCry ransom UI / encryption component |
| `C:\Users\Public\Documents\@WanaDecryptor@.exe` | Path | Decryptor installation path |
| `hibsys.WNCRYT` | Filename | WannaCry working file in %TEMP% |
| `13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94` | Bitcoin address | Ransom payment wallet |
| `Restore-My-Files.txt` | Filename | WannaCry ransom note |
| `.WNCRY` | Extension | Encrypted file extension |
| `MsWinZonesCacheCounterMutexA0` | Mutex | WannaCry anti-duplication mutex (checked first) |
| `MsWinZonesCacheCounterMutexA` | Mutex | WannaCry anti-duplication mutex (checked second) |
| `Mostafa Abdelaziz` | Document author | Identity embedded in Word doc metadata |
| PID 4296 | Process | Thunder.exe — main malicious process |
| PID 3780 | Process | @WanaDecryptor@.exe — instance 1 |
| PID 4240 | Process | @WanaDecryptor@.exe — instance 2 |

---

## Step 1 — Image Hashing (Q1)

First action on any forensic artifact — hash before analysis to establish chain of custody.

```bash
md5sum ~/ctf/wannacry/Wanna-Desk.ad1 ~/ctf/wannacry/Wanna-MEM.vmem
```

Output:
```
54839173ec35223144d9a5ad393eb437  Wanna-Desk.ad1
0891e428785566cb5772bdb45993d92b  Wanna-MEM.vmem
```

**Q1: `54839173ec35223144d9a5ad393eb437_0891e428785566cb5772bdb45993d92b`**

---

## Step 2 — Memory Profile and Capture Time (Q2, Q3)

Volatility 3 auto-detects the profile from KDBG structures — no `--profile` flag required unlike Vol2.

```bash
vol -f ~/ctf/wannacry/Wanna-MEM.vmem windows.info
```

Key output:
```
Major/Minor     15.19041
Is64Bit         True
SystemTime      2023-02-15 16:23:06+00:00
NtSystemRoot    C:\Windows
```

**Q2 — Profile: `Win10x64_19041`** (Windows 10 x64, build 19041)
**Q3 — Capture time: `2023-02-15 16:23:06`** (UTC)

> [!warning]
> **Volatility 2.6.1 installed on Kali Python 3.13 will fail with SyntaxError on `print` statements.** Vol2 is Python 2 only. On a modern Kali host, install Volatility 3: `pip3 install volatility3`. Vol3 syntax differs from Vol2: no `--profile` flag (auto-detection), plugins use dot notation (`windows.pslist` not `pslist`), global `-o` flag for output directory comes before the plugin name.

---

## Step 3 — Process Analysis (Q7, infection timestamp)

```bash
vol -f ~/ctf/wannacry/Wanna-MEM.vmem windows.pslist
```

The attack chain was immediately visible in the process list:

```
PID   PPID  Name                  Start
2064  ...   WINWORD.EXE           2023-02-15 13:52:40 UTC  (Word opened lure doc)
5796  ...   OUTLOOK.EXE           2023-02-15 16:20:45 UTC  (Outlook opened)
4296  2064  Thunder.exe           2023-02-15 16:21:14 UTC  ← MALICIOUS (child of Word)
3780  4296  @WanaDecryptor@.exe   2023-02-15 16:22:03 UTC  ← MALICIOUS
6916  3780  taskhsvc.exe          2023-02-15 16:22:09 UTC  (Tor client)
4240  4296  @WanaDecryptor@.exe   2023-02-15 16:22:16 UTC  ← MALICIOUS
```

**Q7 — Three malicious PIDs (numerical order): `3780_4240_4296`**

Attack chain decoded:
- `OUTLOOK.EXE` opened at 16:20:45 — victim read the phishing email
- `WINWORD.EXE` was already open from 13:52:40 — or opened an attachment
- `Thunder.exe` (PID 4296) spawned as a **child of WINWORD.EXE** at 16:21:14 — macro execution
- Two instances of `@WanaDecryptor@.exe` launched from Thunder.exe — ransom UI and encryption
- `taskhsvc.exe` (PID 6916) is WannaCry's embedded Tor client for C2 communication

> [!note]
> **A process spawned as a child of WINWORD.EXE is a high-confidence macro execution indicator.** Word should never spawn arbitrary executables from user profile directories (`C:\Users\Public\Documents\`). Detection rule: alert on any process with PPID matching a Microsoft Office application (WINWORD.EXE, EXCEL.EXE, POWERPNT.EXE) that spawns from a user-writable path.

---

## Step 4 — Network Analysis (Q6 context)

```bash
vol -f ~/ctf/wannacry/Wanna-MEM.vmem windows.netstat
```

Key network connections from malicious processes:

```
taskhsvc.exe  → 128.31.0.39:9101   SYN_SENT  (Tor directory)
taskhsvc.exe  → 149.56.45.200:9001 SYN_SENT  (Tor relay)
@WanaDecryptor → 127.0.0.1:9050    ESTABLISHED (Tor SOCKS)
taskhsvc.exe  → 127.0.0.1:9050    ESTABLISHED (Tor listener)
```

WannaCry routes C2 traffic through an embedded Tor client (`taskhsvc.exe`) using the local SOCKS proxy at `127.0.0.1:9050`. This is WannaCry's standard C2 architecture — all operator communications are anonymized through Tor.

The **delivery IP** (`192.168.30.50:8585`) was not visible in netstat because the HTTP download had already completed before the memory dump was taken.

---

## Step 5 — Email Forensics (Q4, Q6)

### Email addresses from Outlook process memory

```bash
mkdir -p ~/ctf/wannacry/volatility/outlook
vol -f ~/ctf/wannacry/Wanna-MEM.vmem -o ~/ctf/wannacry/volatility/outlook/ windows.memmap --pid=5796 --dump
strings ~/ctf/wannacry/volatility/outlook/pid.5796.dmp | grep -iE "from:|return-path:|received:" | grep -v "microsoft\|windows\|local" | sort -u | head -20
```

Key output:
```
From: HR <hr@mm0x.lab>
Return-Path: hr@mm0x.lab
Received: from [192.168.30.5] (EX01.mmox.lab [192.168.30.5])
        by EX01 with ESMTPA
        ; Tue, 14 Feb 2023 17:40:33 -0800
```

**Q4 — Email addresses: `hr@mm0x.lab_atamer@mmox.lab`**

**Homoglyph attack analysis:** The attacker used `mm0x.lab` (with digit zero) versus the legitimate domain `mmox.lab` (with letter O). Visually identical in most fonts — a classic domain spoofing technique requiring the recipient to carefully inspect the sender address to detect.

> [!tip]
> **Homoglyph/lookalike domain attacks are among the hardest phishing variants to detect visually.** Detection requires automated tools: (1) DMARC enforcement on the legitimate domain; (2) email gateway rules that flag domains with character substitutions (0→o, 1→l, rn→m); (3) user awareness training specifically covering domain inspection. The lure (`RegistrationFormTemp.doc` from "HR") leveraged urgency and authority — two of the most effective social engineering triggers.

### Delivery IP from malicious document

The Received header shows the Exchange relay at `192.168.30.5` as the last hop — this is internal mail infrastructure, not the attacker's origin. The actual delivery mechanism (Q6) was found inside the malicious document itself.

**Q6 was found in Step 6 below — the macro URL embedded in `RegistrationFormTemp.doc`.**

---

## Step 6 — Disk Image Forensics: AD1 Format Analysis

### AD1 Format Identification

```bash
file ~/ctf/wannacry/Wanna-Desk.ad1
# Output: data

python3 -c "
with open('/home/kali/ctf/wannacry/Wanna-Desk.ad1', 'rb') as f:
    header = f.read(32)
    print('Magic:', header)
"
# Output: Magic: b'ADSEGMENTEDFILE\x00...'
```

The .ad1 is an **AccessData Segmented Logical Image** — a proprietary container format. Tools that don't work on it:
- `ewfmount` / `ewfinfo` (EWF format only)
- `affuse` (AFF format only)
- Sleuthkit / `mmls` / `fls` (no partition table — logical image)
- Autopsy 2.24 (can load it but filesystem analysis tab is unavailable for raw logical images)

> [!important]
> **AccessData AD1 is a logical image format, not a raw disk image.** It stores a file tree in a proprietary container with Zlib-compressed content. Standard forensic tools (Sleuthkit, libewf, afflib) cannot parse it without FTK. On Linux without FTK, use Python with Zlib decompression to extract file content directly from the container.

### Strings-based artifact discovery

```bash
# Find victim identity
strings ~/ctf/wannacry/Wanna-Desk.ad1 | grep -iE "@[a-z]+\.(com|ru|cn|lab)" | sort -u
# Found: atamer@mmox.lab, Elessaway@outlook.com (cached contact)

# Find malicious document name
strings ~/ctf/wannacry/Wanna-Desk.ad1 | grep -iE "\.(doc|docx|docm)" | grep -iv "microsoft\|office\|word\|schema\|normal\|template"
# Found: RegistrationFormTemp.doc, RegistrationFormTemp.doc.WNCRY
```

The `.WNCRY` extension on the encrypted copy confirmed the file had already been encrypted by the time the image was taken.

### AD1 file content carving via Python

The AD1 format embeds MD5 and SHA1 hashes in plaintext metadata for each file. A custom parser found them:

```python
import re

filepath = '/home/kali/ctf/wannacry/Wanna-Desk.ad1'

with open(filepath, 'rb') as f:
    content = f.read()

target = b'RegistrationFormTemp.doc'
pos = 0
while True:
    pos = content.find(target, pos)
    if pos == -1:
        break
    chunk = content[max(0, pos-100):pos+400]
    printable = re.findall(b'[\x20-\x7e]{8,}', chunk)
    for s in printable:
        s_str = s.decode('ascii', errors='replace')
        if re.match(r'^[0-9a-f]{32}$', s_str):
            print(f"MD5: {s_str}")
        elif re.match(r'^[0-9a-f]{40}$', s_str):
            print(f"SHA1: {s_str}")
    pos += 1
```

Output:
```
MD5:  7726f55012e1e26cc762c9982e7c6c54
SHA1: 9e4482bd3f1ea0519bdad231d6457fd9ddeec2b4
```

Neither hash was in VirusTotal — the document was a room-specific custom file, not a real-world sample.

### Zlib carving for SHA256

The AD1 stores file content in Zlib-compressed streams. The filename appeared at offset `0x350c19a4` — the compressed content was nearby:

```python
import zlib

filepath = '/home/kali/ctf/wannacry/Wanna-Desk.ad1'
target_offset = 0x350c19a4

with open(filepath, 'rb') as f:
    search_start = max(0, target_offset - 500000)
    f.seek(search_start)
    chunk = f.read(600000)
    
    for header in [b'\x78\x9c', b'\x78\xda', b'\x78\x01', b'\x78\x5e']:
        pos = 0
        while True:
            pos = chunk.find(header, pos)
            if pos == -1:
                break
            try:
                test = zlib.decompress(chunk[pos:pos+200000])
                if b'RegistrationFormTemp' in test or b'\xD0\xCF\x11\xE0' in test:
                    print(f"Found zlib at offset {search_start + pos} (0x{search_start+pos:x})")
                    with open('/tmp/decompressed_doc.bin', 'wb') as out:
                        out.write(test)
            except:
                pass
            pos += 1
```

Output:
```
Found valid zlib at offset 889985500 (0x350c19dc)
Decompressed size: 45056
```

```bash
file /tmp/decompressed_doc.bin
# Composite Document File V2 Document (OLE2)
# Author: Mostafa Abdelaziz
# Created: Sat Feb 11 22:43:00 2023
# Last Saved: Wed Feb 15 01:39:00 2023

sha256sum /tmp/decompressed_doc.bin
# 12913f9984b8b5a940ef114579b831c0f361feb5f5618ccea11f5cb166a08c47
```

**Q5 — SHA256: `12913f9984b8b5a940ef114579b831c0f361feb5f5618ccea11f5cb166a08c47`**

### Delivery URL from document content

```bash
strings /tmp/decompressed_doc.bin | grep -iE "http://|192\.168\."
# http://192.168.30.50:8585/file.exe
```

**Q6 — IP:Port: `192.168.30.50:8585`**

The macro downloads `file.exe` from `192.168.30.50:8585` — a staging server on the internal network (192.168.30.x). The attacker had already compromised an internal host to serve the ransomware payload.

> [!tip]
> **When email delivery metadata points to internal infrastructure, check the malicious document for an embedded URL.** The phishing email was relayed through Exchange (`192.168.30.5:25/587`) — an internal hop, not the attacker's origin. The actual attacker IP (`192.168.30.50:8585`) was embedded as a macro URL inside the Word document. For Q6, the hint "check the file in Q6" meant extract and strings the initial access document, not the email headers.

---

## Step 7 — Registry Persistence

```bash
vol -f ~/ctf/wannacry/Wanna-MEM.vmem windows.printkey --key "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
```

No malicious Run key found for this variant. WannaCry 3.0 uses service installation for persistence in some variants, but the primary persistence mechanism in this sample was not via Run keys.

---

## Step 8 — Bitcoin Address (Q8)

```bash
strings ~/ctf/wannacry/Wanna-MEM.vmem | grep -E "12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw|115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn|13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94"
```

Output (7+ matches):
```
http://www.btcfrog.com/qr/bitcoinPNG.php?address=13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94
13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94
in address: 13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94
```

**Q8 — Bitcoin address: `13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94`**

WannaCry has three hardcoded Bitcoin wallets. This sample uses the `13AM4V...` address. The btcfrog.com QR code URL confirms it's the address displayed to the victim in the ransom UI. Search the vmem directly for WannaCry's known hardcoded addresses rather than pattern-matching all Bitcoin-format strings (which generates enormous noise).

> [!tip]
> **Search for WannaCry's known hardcoded Bitcoin addresses directly rather than generic Bitcoin address patterns.** The three WannaCry wallets are: `12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw`, `115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn`, `13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94`. Generic Bitcoin address regex (`1[A-HJ-NP-Za-km-z1-9]{25,34}`) returns thousands of false positives from random data. For known ransomware families with hardcoded wallets, direct string search is faster and cleaner.

---

## Step 9 — Suspicious Dumped File (Q9)

```bash
vol -f ~/ctf/wannacry/Wanna-MEM.vmem windows.filescan 2>/dev/null | grep -iE "\.wncryt|tasksche|mssecsvc"
```

Key finding:
```
0xa20fea3487d0  \Users\atamer\AppData\Local\Temp\hibsys.WNCRYT
```

**Q9 — `0xa20fea3487d0_hibsys.WNCRYT`**

`hibsys.WNCRYT` is WannaCry's working file during encryption — a temporary file in `%TEMP%` that the ransomware creates as part of the encryption process. The `.WNCRYT` extension (note: different from `.WNCRY` — this is a temporary working file, not a permanently encrypted file) identifies it as an in-progress WannaCry operation. Thunder.exe (the main malicious process) creates this file as part of its encryption workflow.

> [!note]
> **`.WNCRY` and `.WNCRYT` are different WannaCry artifacts.** `.WNCRY` is the permanently encrypted file extension appended to victim files. `.WNCRYT` is a temporary working file used during the encryption process, typically found in `%TEMP%`. Both are strong WannaCry indicators, but they serve different purposes in the attack chain.

---

## Step 10 — Mutex Analysis (Q10)

### Wrong approaches (calibration trail)

| Attempt | Value | Result |
|---|---|---|
| 1 | `MsWinZonesCacheCounterMutexA0` (single) | Wrong |
| 2 | `Global\MsWinZonesCacheCounterMutexA0` | Wrong |
| 3 | `MsWinZonesCacheCounterMutexA_MsWinZonesCacheCounterMutexA0` | Very close |
| 4 | `Global\MsWinZonesCacheCounterMutexA_Global\MsWinZonesCacheCounterMutexW` | Very close |
| 5 | `MsWinZonesCacheCounterMutexA0_MsWinZonesCacheCounterMutexA` | **Correct** |

### The right approach: windows.handles, not strings

```bash
vol -f ~/ctf/wannacry/Wanna-MEM.vmem windows.handles --pid=4296 2>/dev/null | grep -i "Mutant"
```

Output:
```
4296  Thunder.exe  0xa20fe8ee2cd0  0x11c  Mutant  0x1f0001  MsWinZonesCacheCounterMutexA0
4296  Thunder.exe  0xa20fe8ee3d50  0x194  Mutant  0x1f0001  MsWinZonesCacheCounterMutexA
```

**Q10 — `MsWinZonesCacheCounterMutexA0_MsWinZonesCacheCounterMutexA`**

Order matters — `A0` (handle 0x11c, opened first) before `A` (handle 0x194).

> [!important]
> **`windows.handles` gives canonical kernel object names; strings extraction gives code-level constructions.** Strings from process memory showed `Global\MsWinZonesCacheCounterMutexA` and `Global\MsWinZonesCacheCounterMutexW` — these are the strings the code builds before the `CreateMutex`/`OpenMutex` API call. The Windows kernel strips the `Global\` namespace prefix when registering the object name. `windows.handles` reads the kernel object table directly and shows the registered name without the namespace prefix. Always use `windows.handles` for canonical mutex names in investigation answers.

> [!note]
> **WannaCry checks two mutexes, not one.** Per Didier Stevens' analysis (confirmed by Mandiant and Secureworks): WannaCry checks `MsWinZonesCacheCounterMutexA0` and `MsWinZonesCacheCounterMutexA`. If either exists, the malware exits without encrypting. Early killswitch tools that only created `MsWinZonesCacheCounterMutexA` (without the `0`) did not protect against all WannaCry samples. The `0` suffix is a `%s%d` sprintf construction: `"MsWinZonesCacheCounterMutexA" + "0"`.

---

## Reconstructed Attack Timeline

```
2023-02-14 17:40:32 PST (-0800)
  Attacker sends phishing email
    From: HR <hr@mm0x.lab>  ← homoglyph (0 vs o)
    To: atamer@mmox.lab
    Subject: Free Workshop For our employees
    Attachment: RegistrationFormTemp.doc
    Relay: EX01.mmox.lab [192.168.30.5] via ESMTPA
    ↓
2023-02-15 13:52:40 UTC
  WINWORD.EXE (PID 2064) opens — document opened
  (likely the RegistrationFormTemp.doc attachment)
    ↓
2023-02-15 16:20:45 UTC
  OUTLOOK.EXE (PID 5796) opens — victim accesses email client
    ↓
2023-02-15 16:21:14 UTC
  Thunder.exe (PID 4296) spawns as child of WINWORD.EXE
    ← macro in RegistrationFormTemp.doc executes
    ← downloads http://192.168.30.50:8585/file.exe
    ← drops Thunder.exe to C:\Users\Public\Documents\
    ↓
2023-02-15 16:21:14 UTC
  Encryption begins
    hibsys.WNCRYT created in %TEMP% (working file)
    Files encrypted with .WNCRY extension
    Restore-My-Files.txt dropped throughout filesystem
    ↓
2023-02-15 16:22:03 UTC
  @WanaDecryptor@.exe (PID 3780) spawns from Thunder.exe
    Ransom UI displayed to victim
    Bitcoin address shown: 13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94
    ↓
2023-02-15 16:22:09 UTC
  taskhsvc.exe (PID 6916) spawns — embedded Tor client
    Connects to Tor network (128.31.0.39:9101, 149.56.45.200:9001)
    Routes C2 through Tor SOCKS on 127.0.0.1:9050
    ↓
2023-02-15 16:22:16 UTC
  Second @WanaDecryptor@.exe (PID 4240) spawns
    ↓
2023-02-15 16:23:06 UTC
  Memory dump acquired (23 minutes after initial execution)
```

---

## Detection Engineering

### Sigma rule — Word spawning executable from public/user directory

```yaml
title: Microsoft Word Spawning Executable from User-Writable Path
id: <generate-uuid>
status: experimental
description: |
  Detects Microsoft Word spawning a child process from a user-writable
  directory — a strong indicator of macro-based malware execution.
  Legitimate Word operations do not spawn executables from Public or AppData.
references:
  - https://attack.mitre.org/techniques/T1204/002/
author: Larry P
date: 2026-05-09
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 1
    ParentImage|endswith:
      - '\WINWORD.EXE'
      - '\EXCEL.EXE'
      - '\POWERPNT.EXE'
      - '\OUTLOOK.EXE'
    Image|contains:
      - '\Users\Public\'
      - '\AppData\Local\Temp\'
      - '\AppData\Roaming\'
      - '\ProgramData\'
  condition: selection
falsepositives:
  - Legitimate macro-enabled business documents with approved functionality
  - Filter by known-good document hashes and publisher signatures
level: critical
tags:
  - attack.execution
  - attack.t1204.002
  - attack.t1566.001
```

### Sigma rule — WannaCry mutex creation

```yaml
title: WannaCry Mutex Creation
id: <generate-uuid>
status: stable
description: |
  Detects creation of WannaCry's characteristic mutex names.
  WannaCry creates MsWinZonesCacheCounterMutexA0 and MsWinZonesCacheCounterMutexA
  to prevent multiple instances. Creating these mutexes as a defensive measure
  prevents WannaCry execution (killswitch technique).
references:
  - https://blog.didierstevens.com/2017/05/14/quickpost-wannacrys-mutex-is-mswinzonescachecountermutexa0-digit-zero-at-the-end/
  - https://attack.mitre.org/techniques/T1486/
author: Larry P
date: 2026-05-09
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 17  # Pipe Created — closest Sysmon event for mutex
    PipeName|contains:
      - 'MsWinZonesCacheCounterMutexA'
  condition: selection
falsepositives:
  - None known — these mutex names are WannaCry-specific
level: critical
tags:
  - attack.impact
  - attack.t1486
```

### KQL — Hunt for WannaCry indicators

```kql
// WannaCry process chain: Office app → suspicious child
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in ("WINWORD.EXE", "EXCEL.EXE", "POWERPNT.EXE", "OUTLOOK.EXE")
| where FolderPath has_any (@"\Users\Public\", @"\AppData\Local\Temp\", @"\ProgramData\")
| project Timestamp, DeviceName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine

// WannaCry Bitcoin address in network traffic or process strings
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where RemoteUrl has_any ("13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94",
                           "12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw",
                           "115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn",
                           "btcfrog.com")
| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteUrl

// Files with .WNCRY extension (active encryption)
DeviceFileEvents
| where Timestamp > ago(7d)
| where FileName endswith ".WNCRY" or FileName endswith ".WNCRYT"
| project Timestamp, DeviceName, FileName, FolderPath, InitiatingProcessFileName
| order by Timestamp desc
```

---

## Hunting Queries (Reusable for AD1 and Memory Forensics)

### Volatility 3 installation and basic workflow

```bash
# Install Volatility 3 on Kali
pip3 install volatility3

# Profile identification
vol -f <dump.vmem> windows.info

# Process analysis
vol -f <dump.vmem> windows.pslist
vol -f <dump.vmem> windows.pstree
vol -f <dump.vmem> windows.cmdline

# Network connections
vol -f <dump.vmem> windows.netstat

# File scanning
vol -f <dump.vmem> windows.filescan 2>/dev/null | grep -i "<pattern>"

# Registry Run keys
vol -f <dump.vmem> windows.printkey --key "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"

# Process memory dump (for strings extraction)
mkdir -p /tmp/procdump
vol -f <dump.vmem> -o /tmp/procdump/ windows.memmap --pid=<PID> --dump
strings /tmp/procdump/pid.<PID>.dmp | grep -iE "<pattern>"

# File extraction (Vol3 syntax)
vol -f <dump.vmem> -o /tmp/files/ windows.dumpfiles --virtaddr <offset>

# Mutex handles — CANONICAL names (not strings)
vol -f <dump.vmem> windows.handles --pid=<PID> 2>/dev/null | grep -i "Mutant"
```

### AD1 format identification and carving

```bash
# Identify AD1 magic header
python3 -c "
with open('<path>.ad1', 'rb') as f:
    print(f.read(32))
# ADSEGMENTEDFILE = AccessData AD1 logical image
"

# Extract embedded file hashes from AD1 metadata
python3 << 'EOF'
import re
filepath = '<path>.ad1'
with open(filepath, 'rb') as f:
    content = f.read()

target = b'<filename>'
pos = 0
while True:
    pos = content.find(target, pos)
    if pos == -1:
        break
    chunk = content[max(0, pos-100):pos+400]
    for s in re.findall(b'[\x20-\x7e]{8,}', chunk):
        s_str = s.decode('ascii', errors='replace')
        if re.match(r'^[0-9a-f]{32}$', s_str): print(f"MD5: {s_str}")
        elif re.match(r'^[0-9a-f]{40}$', s_str): print(f"SHA1: {s_str}")
    pos += 1
EOF

# Carve file content via Zlib decompression
python3 << 'EOF'
import zlib, re

filepath = '<path>.ad1'
target_offset = <offset_where_filename_found>  # from strings -t d

with open(filepath, 'rb') as f:
    search_start = max(0, target_offset - 500000)
    f.seek(search_start)
    chunk = f.read(600000)

for header in [b'\x78\x9c', b'\x78\xda', b'\x78\x01', b'\x78\x5e']:
    pos = 0
    while True:
        pos = chunk.find(header, pos)
        if pos == -1: break
        try:
            decompressed = zlib.decompress(chunk[pos:pos+200000])
            if b'<target_filename>' in decompressed or b'\xD0\xCF\x11\xE0' in decompressed:
                print(f"Found at offset {search_start + pos} (0x{search_start+pos:x})")
                with open('/tmp/carved_file.bin', 'wb') as out:
                    out.write(decompressed)
        except: pass
        pos += 1
EOF

sha256sum /tmp/carved_file.bin
```

### WannaCry-specific artifact hunting

```bash
# Search for WannaCry's hardcoded Bitcoin addresses (faster than regex)
strings <dump.vmem> | grep -E "12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw|115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn|13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94"

# Find encrypted files
vol -f <dump.vmem> windows.filescan 2>/dev/null | grep -iE "\.wncry$|\.wncryt$"

# Find WannaCry working files in TEMP
vol -f <dump.vmem> windows.filescan 2>/dev/null | grep -i "hibsys\|00000000\|\.eky\|\.dky\|\.pky"

# Find ransom note
vol -f <dump.vmem> windows.filescan 2>/dev/null | grep -i "Restore-My-Files\|@Please_Read_Me"
```

---

## Key Concepts

**AccessData AD1 logical image forensics without FTK**
The AD1 (`ADSEGMENTEDFILE`) format is AccessData's proprietary logical image container. It stores a file tree with Zlib-compressed content and inline MD5/SHA1 metadata per file. On Linux without FTK, options are limited: Autopsy 2.24 loads the image but cannot browse the filesystem; ewfmount/affuse don't support AD1; Sleuthkit has no AD1 parser. The practical approach: (1) `strings` extraction for filenames and metadata; (2) the AD1 embeds MD5/SHA1 per file in plaintext — find them near the filename in the binary; (3) for SHA256, scan for Zlib magic bytes (`\x78\x9c`, `\x78\xda`) near the filename offset and decompress to recover file content.

**Kernel handle names vs. code-level mutex strings**
When malware constructs a mutex name via `sprintf("%s%d", "Global\\MsWinZonesCacheCounterMutexA", 0)` and calls `OpenMutexA`, the Windows kernel strips the `Global\` namespace prefix when registering the object. `strings` from process memory shows the code-level string including namespace (`Global\MsWinZonesCacheCounterMutexA0`). `windows.handles` reads the kernel object table and shows the registered name without the prefix (`MsWinZonesCacheCounterMutexA0`). SOC investigation answers should use `windows.handles` output — it reflects the actual kernel object, which is what you'd create to implement the killswitch.

**WannaCry dual mutex killswitch**
WannaCry checks for two mutexes on startup: `MsWinZonesCacheCounterMutexA0` and `MsWinZonesCacheCounterMutexA`. If either exists, the malware exits without encrypting. The `A0` variant uses a `%s%d` sprintf construction appending digit zero. Early defensive tools that only created the `A` variant (without the `0`) provided incomplete protection. For a defensive killswitch, create both mutexes.

**Homoglyph domain spoofing**
The attacker used `mm0x.lab` (digit zero) vs. `mmox.lab` (letter O) — visually identical in most fonts. This is a homoglyph attack targeting the human visual system rather than email gateway rules. Detection requires: automated character substitution analysis at the email gateway, DMARC enforcement on the legitimate domain, and trained user awareness. The `Return-Path: hr@mm0x.lab` and `From: HR <hr@mm0x.lab>` headers are consistent — the attacker controlled the fake domain, making SPF potentially pass.

**Internal staging server as delivery mechanism**
The ransomware payload was served from `192.168.30.50:8585` — an internal IP in the same subnet as the Exchange server (`192.168.30.5`). This indicates the attacker had already compromised an internal host before sending the phishing email, using it as a staging server. Internal HTTP downloads bypass perimeter web filtering. Detection: monitor for HTTP connections to internal IPs on non-standard ports, especially from Office application child processes.

---

## Lessons Learned

1. **Use `windows.handles` for canonical mutex names, not strings from process memory.** Strings shows the code-level construction including namespace prefixes. The kernel strips `Global\` from handle names. Wrong tool = wrong answer format.

2. **Volatility 2 requires Python 2. Modern Kali runs Python 3.** If `vol.py` throws `SyntaxError: Missing parentheses in call to 'print'`, install Volatility 3 (`pip3 install volatility3`) and use the `vol` command with dot-notation plugins.

3. **AD1 logical images require custom Python extraction on Linux without FTK.** The proprietary `ADSEGMENTEDFILE` format stores Zlib-compressed content. Parse the binary to find filenames, extract nearby MD5/SHA1 metadata, and scan for Zlib headers to decompress file content for SHA256 hashing.

4. **The delivery IP in phishing investigations is in the document, not the email headers.** Email headers show relay infrastructure. The attacker's actual C2/staging server IP is typically embedded as a macro download URL inside the malicious attachment.

5. **WannaCry mutex checks require both `MsWinZonesCacheCounterMutexA0` AND `MsWinZonesCacheCounterMutexA`.** Handle order matters for room grading — `A0` (opened first, lower handle value) before `A`.

6. **Search for known ransomware Bitcoin addresses directly, not with generic regex.** WannaCry has three hardcoded wallets. Searching for them by exact string is faster and noise-free compared to Bitcoin address regex patterns which match thousands of false positives in raw memory.

7. **When Volatility `dumpfiles` returns 0-byte files, the page cache was evicted.** The initial access document was opened 2.5 hours before the memory dump — pages were long gone. Alternative: carve from the disk image using format-specific parsing.

8. **`.WNCRY` (encrypted files) and `.WNCRYT` (temporary working files) are different WannaCry artifacts.** Both are strong indicators but serve different purposes. `hibsys.WNCRYT` is the active encryption working file, not a victim file.

9. **Process parent-child relationships are the fastest triage tool.** `WINWORD.EXE` spawning `Thunder.exe` from `C:\Users\Public\Documents\` is immediately definitive — no further analysis needed to classify the infection vector.

10. **AD1 embeds MD5 and SHA1 per file in plaintext metadata.** Scan for the filename in the binary, then regex-match 32-char and 40-char hex strings in the surrounding bytes. This gives hashes without extracting file content — useful when you only need MD5/SHA1 for quick VT lookup.

---

## Tools Used

| Tool | Purpose |
|---|---|
| `md5sum` | Image hashing (Q1) |
| **Volatility 3** | Primary memory forensics framework |
| `windows.info` | Profile and capture time (Q2, Q3) |
| `windows.pslist` | Process identification and timestamps (Q7) |
| `windows.pstree` | Parent-child process relationships |
| `windows.cmdline` | Process command lines |
| `windows.netstat` | Network connections (C2 analysis) |
| `windows.filescan` | In-memory file enumeration (Q9) |
| `windows.memmap --dump` | Process memory extraction for strings |
| `windows.dumpfiles` | File content extraction (failed — pages evicted) |
| `windows.handles` | Canonical mutex names (Q10) |
| **Python3 + zlib** | Custom AD1 carving for SHA256 extraction (Q5) |
| `strings` | Memory artifact extraction (Q4, Q6, Q8) |
| **Autopsy 2.24** | AD1 loading (limited — filesystem analysis unavailable) |
| `binwalk` | Container analysis attempt (Zlib chunk identification) |
| `file` | File type identification |
| `sha256sum` / `md5sum` | File hashing |

---

*LetsDefend — WannaCry Ransomware DFIR | Verdict: True Positive — WannaCry via Homoglyph Phishing with Malicious Word Document Macro*
