---
tags:
  - SOC
  - LetsDefend
  - blue-team
  - dfir
  - disk-forensics
  - discord
  - social-engineering
  - chrome-cache-forensics
  - leveldb-forensics
  - email-forensics
  - powershell
  - operation-dream-job
  - mitre-t1566-002
  - mitre-t1566-003
  - mitre-t1204-002
  - mitre-t1102
difficulty: Medium
platform: LetsDefend
date: 2026-05-08
status: Closed
verdict: True Positive — Targeted Social Engineering Attack with Research Exfiltration and Malware Delivery
alert_id: LD-Discord-Forensics
---

# Discord Forensics — LetsDefend

## Summary

A SIEM alert flagged Microsoft Defender blocking a malware execution attempt on an employee's workstation. Disk image / triage collection acquired by the IR team revealed a multi-stage targeted attack: an attacker established initial contact via a fake job-offer email through a compromised WordPress site relaying through AWS EC2 infrastructure, pivoted the conversation to Discord under a different handle, enrolled the victim into a fake "Company" server with confederate alt accounts to provide social proof, used a real published research paper as a legitimacy anchor to coerce the victim into uploading their proprietary research as a password-protected 7z archive, then delivered a follow-on malware payload via external hosting (`doxbin.gg`) which Defender blocked. The investigation was conducted entirely through Windows artifact analysis using only PowerShell, ChromeCacheView, and HashMyFiles - no Eric Zimmerman tooling was available on the SOC VM. The attack chain was reconstructed by extracting Discord's local Chromium-style cache (response bodies of `/api/v9/channels/.../messages` endpoints), correlating with Windows Live Mail `.eml` artifacts, and pivoting between cached identities and email personas. The attacker operated under multiple aliases (`abdlhameed` in email, `abdo8azy / 8azy` in Discord) and the tradecraft pattern matches Operation Dream Job (Lazarus Group), though no IOC overlap permits formal attribution.

---

## Alert Details

| Field | Value |
|---|---|
| Challenge | Discord Forensics |
| Trigger | Microsoft Defender blocked malware execution on employee workstation |
| Victim Account | `Administrator` (Windows local profile) |
| Victim Identity | `mmoxftw / MM0X` (Discord), `anaaslawadmo4kla@outlook.com` (email) |
| Attacker Aliases | `abdlhameed` (email persona), `abdo8azy / 8azy` (Discord) |
| Attacker IDs | Discord user ID `1172934895941713985` |
| Attack Window | 2023-03-12 (initial email) → 2023-11-11 (Discord conversation, file exfil, payload delivery) |
| Artifacts Provided | Triage capture of `C:\Users\Administrator\` profile (AppData, Documents, Downloads, NTUSER.DAT) |
| Available Tools | ChromeCacheView, HashMyFiles, PowerShell built-ins |

---

## Flags / Answers

| # | Question | Answer |
|---|---|---|
| 1 | Attacker's name | `abdlhameed` |
| 2 | Messaging application | `Discord` |
| 3 | Attacker's username on the application | `abdo8azy` |
| 4 | First message timestamp | `2023-11-11T22:15:11` |
| 5 | Server invitation URL | `https://discord.gg/ajHEwPq3` |
| 6 | People on the Discord server | `4` |
| 7 | MD5 of victim's attachment | `4243E8B9C73D6CB5DB5B64D64FCD4347` |
| 8 | Victim's country | `France` |
| 9 | URL of attacker's attachment | `https://files.doxbin.gg/8tgwESMK.exe` |

---

## IOCs Extracted

| Indicator | Type | Source | Notes |
|---|---|---|---|
| `abdlhameed` | Persona name | Email From header | Email impersonation persona |
| `abdo8azy` / `8azy` | Discord handle | Discord cache JSON | Discord persona |
| `1172934895941713985` | Discord user ID | API response in cache | Same identity as `abdo8azy` |
| `support@amazon[.]com` | Spoofed sender | Email From header | Brand impersonation |
| `ec2-52-0-196-128.compute-1.amazonaws[.]com` | Source IP | Email Received header | AWS EC2 relay infrastructure |
| `52[.]0[.]196[.]128` | Source IP | Email Received header | Attacker's outbound mail relay |
| `ourofast[.]com[.]br/public_html/amazon.com/` | Compromised WordPress | X-Source-Dir header | Brazilian WordPress site abused for mail relay |
| `vm9-imobzisite.quickfast[.]com` | Mail relay | X-AntiAbuse header | Exim 4.95 relay used by attacker |
| `wp-rielss.php` | Webshell | X-PHP-Script header | PHP mailer script on compromised site |
| `136[.]158[.]41[.]74` | Attacker IP | X-PHP-Script header | Attacker's IP that invoked the WordPress mailer |
| `anaaslawadmo4kla@outlook[.]com` | Victim email | Email To header | Victim's primary email address |
| `https://discord[.]gg/ajHEwPq3` | Invite URL | Discord cache | Fake "Company" server invite |
| `1173023529755754597` | Discord guild ID | API response | Fake "Company" server |
| `cdn[.]discordapp[.]com/attachments/1173023529755754600/1173025185545322547/Private.7z` | Exfil URL | Discord cache | Victim's research archive |
| `Private.7z` | Exfil payload | `Documents\Private.7z` | 1,958,786 bytes; MD5 `4243E8B9...` |
| `fj` + back-tick + `hiifebundo` | Plaintext password | Discord DM message | 7z password sent in cleartext |
| `https://files[.]doxbin[.]gg/8tgwESMK.exe` | Malware URL | Email body (idk5.eml) | Defender-blocked payload |
| `416635389525098497` | Discord user ID | API response | Confederate `a1l4m` |
| `382162356748419072` | Discord user ID | API response | Confederate `ahshit__` |

> [!note]
> **Defang every IOC in writeups, including the password.** The plaintext 7z password is technically not a malware IOC, but in a writeup it could enable a reader to crack open whatever copy of the archive they have. Treat passwords with the same operational hygiene as URLs and IPs - obscure them in published material, document them in the secure incident report.

---

## Triage

DFIR / disk-forensics methodology — work backward from the trigger event to reconstruct the chain:

1. **Trigger event** → Microsoft Defender blocked malware execution
2. **Identify the malicious file** → file path, hash, source URL
3. **Determine how the file got there** → email attachment? browser download? messaging client?
4. **Identify the messaging channel** → Discord (per artifact inventory)
5. **Extract the conversation** → who sent what, when
6. **Identify the actor** → attacker's identities across all platforms
7. **Trace the entry point** → the very first contact with the attacker
8. **Build the timeline** → email → Discord → file exfil → malware delivery
9. **Scope blast radius** → what was sent, what was received, what ran

For this room, the AV detection event log itself wasn't shipped (artifacts scoped to the user profile only). The investigation pivoted to artifacts that capture the *consequences* of the attack: Discord cache, email files, the on-disk archive, registry hives.

---

## Step 1 — Artifact Inventory

Initial enumeration of the triage capture:

```powershell
# Top-level structure
Get-ChildItem "C:\Users\LetsDefend\Desktop\ChallengeFile" -Directory | Select-Object Name
# Output: Administrator
```

Triage scope confirmed: only the `Administrator` user profile was captured. No `C:\Windows\System32\winevt\Logs\` and no `C:\ProgramData\Microsoft\Windows Defender\Quarantine\` — the AV detection event log itself isn't in scope.

```powershell
# What's interesting in AppData
Get-ChildItem "C:\Users\LetsDefend\Desktop\ChallengeFile\Administrator\AppData" -Directory -Recurse -Depth 3 |
  Where-Object { $_.Name -match 'Discord|Chrome|Edge|Firefox|Defender|Recent|Prefetch|Cache' } |
  Select-Object FullName
```

Key findings:
- `AppData\Roaming\discord` — full Discord client data (cache, Local Storage, settings)
- `AppData\Local\Microsoft\Windows Live Mail` — email client artifacts (the `.eml` files that ultimately answered Q1 and Q9)
- `Documents\Private.7z` — likely the file the victim sent
- `AppData\Roaming\Microsoft\Windows\Recent` — LNK files showing recent activity

The LNK files told the story before the investigation even started:

```powershell
Get-ChildItem "C:\Users\LetsDefend\Desktop\ChallengeFile\Administrator\AppData\Roaming\Microsoft\Windows\Recent" -File |
  Sort-Object LastWriteTime -Descending |
  Select-Object Name, LastWriteTime |
  Format-Table -AutoSize
```

| LNK file | LastWriteTime | What it tells us |
|---|---|---|
| `Private.7z.lnk` | 2023-11-11 22:22 | Victim opened the archive (or it was indexed) |
| `Uninstall a program.lnk` | 2023-11-11 22:09 | Post-incident cleanup attempt |
| `Windows Live Mail.lnk` | 2023-11-11 16:12 | Email client used the day of incident |
| `windowsdefender--threat-.lnk` | 2023-11-10 20:13 | User opened "View Threat History" - the AV detection moment |
| `exfiltrate.lnk` | 2023-10-29 10:49 | Earlier file named "exfiltrate" - separate concern |

> [!tip]
> **LNK files in `Recent` are forensic gold for incident timelines.** Windows creates an LNK in `AppData\Roaming\Microsoft\Windows\Recent\` whenever a file is opened. The LNK's `LastWriteTime` is the file's open time, the `LastAccessTime` is when the LNK itself was last referenced, and the LNK's binary content (parsed by LECmd) contains the original file's path, machine ID, volume serial, and even the MAC address. For initial timeline scoping, sorting LNKs by `LastWriteTime` descending tells you everything the user touched in chronological order — and the last few entries before an incident are often the smoking gun.

---

## Step 2 — Inventory Discord Client Artifacts

Discord's Electron client uses a Chromium-based architecture, so the storage layout mirrors Chrome's:

```powershell
Get-ChildItem "C:\Users\LetsDefend\Desktop\ChallengeFile\Administrator\AppData\Roaming\discord" -Recurse -Directory |
  Select-Object FullName
```

The relevant subfolders for forensics:

| Path | Forensic value |
|---|---|
| `Cache\Cache_Data\` | HTTP response cache (Chromium "simple cache" format) - 609 entries from the conversation period |
| `Local Storage\leveldb\` | LevelDB key-value store - settings, partial state |
| `Session Storage\` | Per-session ephemeral data |
| `IndexedDB\` (not present in this case) | Structured data store |
| `userDataCache.json` | User profile cache (display names, IDs) |
| `settings.json` | Client settings (locale, country, preferences) |
| `quotes.json` | App tips/quotes - not investigation-relevant |

The `Cache_Data` folder contained 609 files. All of them were from a 62-second window between `2023-11-11 23:21:31` and `2023-11-11 23:22:33` — meaning all the cache entries were generated in a single Discord client session opened that night. That one-minute burst is the conversation we need to reconstruct.

---

## Step 3 — Q5, Q6, Q8: Mine the API Cache for Server Metadata

ChromeCacheView (which the LetsDefend VM has) parses Chromium "simple cache" format and shows URL → cache file mappings. Critical configuration: by default it reads the analyst VM's Chrome browser cache, not the artifact's cache. **Must explicitly point it at the right folder.**

> [!warning]
> **ChromeCacheView's default cache folder is the analyst's local Chrome cache.** Opening it without changing folders shows analyst-machine browser cache (Google homepage, gstatic, chrome-untrusted://new-tab-page) — completely irrelevant to the investigation. To analyze a captured artifact, in ChromeCacheView GUI: **Options → Advanced Options → Cache Folder → Read cache from custom folder**, then browse to the artifact's `Cache_Data` directory and press F5. The first run on this room burned 5 minutes inspecting the analyst's own Chrome cache before catching the misconfiguration.

Re-pointed at `C:\Users\LetsDefend\Desktop\ChallengeFile\Administrator\AppData\Roaming\discord\Cache\Cache_Data`, ChromeCacheView surfaced the full Discord API call history including all `/api/v9/...` endpoints. Highest-value entries:

| Cache URL | What it contains |
|---|---|
| `/api/v9/invites/ajHEwPq3?with_counts=true&with_expiration=true` | Server invite metadata (member count, server name) |
| `/api/v9/channels/1173017827842736138/messages?limit=50` | DM messages between victim and attacker |
| `/api/v9/channels/1173023529755754600/messages?limit=50` | Messages in the fake "Company" server's `#general` channel |
| `/api/v9/users/1167124874565800110/profile` | Victim's profile (`mmoxftw / MM0X`) |
| `/api/v9/users/1172934895941713985/profile?with_mutual_guilds=true&with_mutual_friends_count=true` | Attacker's profile (`abdo8azy / 8azy`) |
| `/api/v9/guilds/1173023529755754597/scheduled-events?country_code=FR&with_user_count=true` | Server scheduled events lookup with **France** locale |
| `/api/v9/users/@me/library?country_code=FR` | User's Discord library lookup with **France** locale |

**Q8 (country) answered immediately:** the `country_code=FR` parameter appears repeatedly in API calls — the Discord client sends the user's locale in API requests automatically. **`France`**. No need to dig into registry timezone or browser preferences.

The invite URL `code=ajHEwPq3` is the Q5 answer in user-facing form: **`https://discord.gg/ajHEwPq3`**.

To extract the actual JSON response bodies (which answer Q1, Q3, Q4, Q6, Q9), use ChromeCacheView's right-click menu → **Copy Selected Cache Files To...** and choose a destination folder. ChromeCacheView automatically Brotli-decompresses the bodies on extraction.

```powershell
# Extracted cache responses pretty-printed
$extractDir = "C:\Users\LetsDefend\Desktop\extracted"
Get-ChildItem $extractDir -File | ForEach-Object {
  Write-Host ""
  Write-Host "=== $($_.Name) ===" -ForegroundColor Cyan
  $content = Get-Content $_.FullName -Raw
  try {
    $json = $content | ConvertFrom-Json
    $json | ConvertTo-Json -Depth 10
  } catch {
    Write-Host "Not JSON, raw content:"
    $content.Substring(0, [Math]::Min(500, $content.Length))
  }
}
```

The invite endpoint response gave Q6 directly:

```json
{
  "code": "ajHEwPq3",
  "inviter": {
    "id": "1172934895941713985",
    "username": "abdo8azy",
    "global_name": "8azy"
  },
  "guild": {
    "id": "1173023529755754597",
    "name": "Company"
  },
  "approximate_member_count": 4,
  "approximate_presence_count": 1
}
```

> [!warning]
> **`approximate_member_count` may be stale or transitional in cached invite responses.** The first investigation pass returned `approximate_member_count: 1` from a cache entry generated when the server was newly created and only the attacker had joined. Submitted `1` for Q6 - rejected. The room graded against the *final* member count of 4 (attacker + 2 confederates + victim), which is reflected in a later cache entry from the same server. Generalizable rule: when a Discord cache contains multiple responses for the same endpoint at different timestamps, sort by `LastWriteTime` and use the *latest* one for time-of-event answers, not the first one cached.

**Q5 banked: `https://discord.gg/ajHEwPq3`**
**Q6 banked: `4`**
**Q8 banked: `France`**

---

## Step 4 — Q3: Identify the Attacker's Discord Username

The user profile API call for ID `1172934895941713985` (the inviter) returned:

```json
{
  "user": {
    "id": "1172934895941713985",
    "username": "abdo8azy",
    "global_name": "8azy",
    ...
  },
  "mutual_guilds": [
    { "id": "1172943036892856320", "nick": null }
  ]
}
```

Discord identity model:
- **`username`** — the unique account identifier (immutable in modern Discord, was `username#discriminator` pre-2023)
- **`global_name`** — the optional friendly display name shown in the UI
- **`nick`** — per-server nickname override

The room's "username on the application" question maps to the `username` field, not the display name.

**Q3 banked: `abdo8azy`**

---

## Step 5 — Q4: First Message Timestamp

Extracting and pretty-printing the messages cache for DM channel `1173017827842736138`:

```json
[
  ...
  {
    "id": "1173023143883968595",
    "type": 0,
    "content": "Yoo, wassup",
    "channel_id": "1173017827842736138",
    "author": {
      "id": "1172934895941713985",
      "username": "abdo8azy",
      "global_name": "8azy"
    },
    "timestamp": "2023-11-11T22:15:11.218000+00:00"
  }
]
```

Sorting the messages array by `timestamp` ascending, the earliest entry is the attacker's "Yoo, wassup" opener at `2023-11-11T22:15:11.218000+00:00`. Strip milliseconds and timezone for the room's required format (`YYYY-MM-DDTHH:MM:SS`).

**Q4 banked: `2023-11-11T22:15:11`**

> [!tip]
> **Discord message timestamps are stored in ISO 8601 UTC with microsecond precision.** The `timestamp` field format is `YYYY-MM-DDTHH:MM:SS.ffffff+00:00`. For SOC questions asking for second-precision timestamps in UTC, strip everything after the seconds field. For questions asking for the local time of the user's region, you'd need to convert by their `country_code`/locale offset — but most SOC platforms (LetsDefend, TryHackMe, HTB) grade against UTC unless explicitly stated otherwise.

---

## Step 6 — Q7: MD5 of Victim's Attachment

The messages cache for the `Company` server's `#general` channel (`1173023529755754600`) contained the file upload event:

```json
{
  "author": {
    "id": "1167124874565800110",
    "username": "mmoxftw",
    "global_name": "MM0X"
  },
  "attachments": [
    {
      "id": "1173025185545322547",
      "filename": "Private.7z",
      "size": 1958786,
      "url": "https://cdn.discordapp.com/attachments/1173023529755754600/1173025185545322547/Private.7z?ex=...",
      "content_type": "application/x-7z-compressed"
    }
  ],
  "timestamp": "2023-11-11T22:23:18.580000+00:00"
}
```

The file was 1,958,786 bytes. Searched the artifact for any local copy:

```powershell
Get-ChildItem "C:\Users\LetsDefend\Desktop\ChallengeFile\Administrator" -Recurse -File -ErrorAction SilentlyContinue |
  Where-Object { $_.Length -eq 1958786 } |
  Select-Object FullName, Length, LastWriteTime
```

Result: `C:\Users\LetsDefend\Desktop\ChallengeFile\Administrator\Documents\Private.7z` (1958786 bytes, modified 2023-11-11 22:04:56).

```powershell
Get-FileHash "C:\Users\LetsDefend\Desktop\ChallengeFile\Administrator\Documents\Private.7z" -Algorithm MD5
```

**Q7 banked: `4243E8B9C73D6CB5DB5B64D64FCD4347`**

> [!note]
> **Search by file size first, hash second.** When you know the size from a message attachment record but not the path, `Get-ChildItem -Recurse | Where-Object Length -eq <bytes>` is faster than walking everything and hashing. File sizes are unique enough across a user profile that exact-byte matches typically return one or two candidates. Only hash after you've narrowed the candidate set.

---

## Step 7 — Q1: The Calibration Trap

The first pass at Q1 tried Discord-side identities:
- **`8azy`** (Discord display name) → REJECTED
- **`abdo8azy`** (Discord username, same as Q3) → REJECTED

Both intuitive guesses based on the Discord conversation. Both wrong. Hint provided: "Check the received job offer emails."

Pivoted to the email artifacts in `AppData\Local\Microsoft\Windows Live Mail`:

```
idk.eml         idk2.eml        idk3.eml        idk4.eml        idk5.eml
Job Offer1.eml  Job Offer2.eml  Job Offer3.eml
```

Reading the headers:

```powershell
Get-Content "C:\Users\LetsDefend\Desktop\ChallengeFile\Administrator\AppData\Local\Microsoft\Windows Live Mail\Job Offer1.eml" |
  Select-Object -First 50
```

Smoking gun in the From header:

```
From: abdlhameed <support@amazon.com>
```

**Q1 banked: `abdlhameed`**

The attacker used **two different personas across two channels**:
- `abdlhameed` in email (used to make first contact via fake job offer)
- `abdo8azy / 8azy` in Discord (used after pivoting the conversation)

> [!important]
> **Multi-channel attacks have multi-channel identities. Don't assume the persona on one channel matches the persona on another.** The attacker named themselves `abdlhameed` in the email From header (where the user-facing display matters for credibility) and `abdo8azy / 8azy` on Discord (where opsec via pseudonym matters more than credibility). A SOC analyst investigating a multi-channel attack must enumerate identities per-channel and only correlate them by behavior, infrastructure, or explicit cross-references — never by name similarity alone. The naming pattern (`abdo` is a short form of `abdlhameed` / Abdul-Hameed) tipped me to the connection in retrospect, but anchoring on Discord identities to answer "the attacker's name" was the rookie move.

> [!warning]
> **The first calibration cost two wrong submissions on Q1.** Both `8azy` and `abdo8azy` were rejected before the hint redirected to email. Generalizable rule: when investigating a "what is the attacker's [identifier]" question, ALWAYS enumerate every channel where the attacker appears (email, IM, social, callback) and treat each channel's identifiers as candidates. The "primary" channel from the SOC's perspective (Discord, in this case, because it's in the room title) is not necessarily where the attacker's "real name" — even their fake "real name" — appears.

---

## Step 8 — Email Header Forensics: Mapping the Attacker's Infrastructure

While answering Q1, the email headers also revealed the attacker's email-side infrastructure. Two of the three Job Offer emails had matching headers:

```
Authentication-Results: spf=none (sender IP is 52.0.196.128)
 smtp.mailfrom=amazon.com; dkim=none (message not signed)
 header.d=none;dmarc=none action=none
 header.from=amazon.com.br;compauth=pass reason=105

Received: from ec2-52-0-196-128.compute-1.amazonaws.com (52.0.196.128)
 by BN7NAM10FT079.mail.protection.outlook.com ...

Received: from quickfast by vm9-imobzisite.quickfast.com with local (Exim 4.95)
        (envelope-from <support@amazon.com>)
        ...

X-PHP-Script: amazon.com/wp-rielss.php for 136.158.41.74
X-PHP-Originating-Script: 1009:wp-rielss.php
X-Source-Dir: ourofast.com.br:/public_html/amazon.com
```

Decoded:
1. **Outbound IP**: `52.0.196.128` (AWS EC2 instance `ec2-52-0-196-128.compute-1.amazonaws.com`)
2. **Mail relay**: `vm9-imobzisite.quickfast.com` running Exim 4.95
3. **PHP webshell**: `wp-rielss.php` invoked from IP `136.158.41.74` (the attacker's actual operating IP)
4. **Compromised WordPress**: `ourofast.com.br/public_html/amazon.com/` — the attacker compromised a WordPress installation at a Brazilian hosting provider, dropped a PHP mailer in a directory named to look like Amazon-themed content, and used it to send mail with arbitrary `From:` headers
5. **SPF/DKIM/DMARC all failed** — the message was routed through Outlook's `compauth=pass reason=105` which is a relaxed authentication state Microsoft uses for legitimate-looking traffic. Without proper outbound auth, the spoofed `From: support@amazon.com` shouldn't have been delivered, but Microsoft's own anti-abuse heuristics let it through.

The third email (`Job Offer2.eml`) showed the same WordPress instance impersonating `outlook.com` instead — the attacker has a brand-impersonation toolkit they rotate through using the same compromised infrastructure.

> [!tip]
> **Compromised WordPress sites are the most common SMTP-spoofing relay infrastructure for low-budget targeted operations.** Attackers buy or compromise a WordPress install (often through outdated plugins), drop a PHP mailer script (`wp-rielss.php` is a common variant), and use it to send mail with arbitrary From headers via the hosting provider's outbound mail capability. Detection signals: (1) `X-PHP-Script` header present and pointing to a webshell-named file, (2) `X-Source-Dir` showing a path outside the hosting provider's normal mail directories, (3) `From` domain not matching `Authentication-Results` `smtp.mailfrom` domain, (4) outbound IP geolocates to a hosting provider unrelated to the From domain. Any one of these is suspicious; all four together is high-confidence spoofed-mail-via-compromised-WordPress.

---

## Step 9 — Q9: The Malware Delivery Vector

The Discord conversation extracted via cache showed only the *victim* sending a file (`Private.7z`) to the attacker. No `cdn.discordapp.com/attachments/...` URLs in the messages came from the attacker. Searched the entire Discord cache for any CDN attachment URLs:

```powershell
$cacheDir = "C:\Users\LetsDefend\Desktop\ChallengeFile\Administrator\AppData\Roaming\discord\Cache\Cache_Data"
Get-ChildItem $cacheDir -File | ForEach-Object {
  $bytes = [System.IO.File]::ReadAllBytes($_.FullName)
  $sb = New-Object System.Text.StringBuilder
  foreach ($b in $bytes) {
    if ($b -ge 0x20 -and $b -le 0x7E) { [void]$sb.Append([char]$b) } else { [void]$sb.Append(' ') }
  }
  $text = $sb.ToString()
  $matches = [regex]::Matches($text, 'cdn\.discordapp\.com/attachments/[0-9]+/[0-9]+/[a-zA-Z0-9._%-]+')
  if ($matches.Count -gt 0) {
    Write-Host "=== $($_.Name) ==="
    $matches | ForEach-Object { $_.Value } | Sort-Object -Unique
  }
}
```

Result: only the victim-uploaded `Private.7z`. The attacker's payload wasn't on Discord's CDN.

Searched the full Local Storage and Session Storage trees with the same query — also empty.

The pivot: searched the email bodies instead.

```powershell
Get-ChildItem "C:\Users\LetsDefend\Desktop\ChallengeFile\Administrator\AppData\Local\Microsoft\Windows Live Mail\idk*.eml" | ForEach-Object {
  Write-Host "=== $($_.Name) ==="
  $content = Get-Content $_.FullName -Raw
  [regex]::Matches($content, 'https?://[^\s"<>]+') | ForEach-Object { $_.Value } | Sort-Object -Unique
}
```

Output revealed the answer in `idk5.eml`:

```
https://files.doxbin.gg/8tgwESMK.exe
```

**Q9 banked: `https://files.doxbin.gg/8tgwESMK.exe`**

> [!important]
> **Sophisticated operators host payloads on infrastructure separate from the messaging platform.** The attacker conducted the entire social-engineering conversation in Discord but delivered the actual malware via a `doxbin.gg` URL emailed to the victim. Reasoning: (1) Discord CDN scans uploaded files for malware (limited but present), so a known-malicious binary may be flagged or removed before the victim downloads it; (2) Discord CDN URLs expire (the `?ex=` parameter is an expiration timestamp), so a payload uploaded today may be unreachable tomorrow; (3) external hosting separates infrastructure attribution — even if Discord cooperates with law enforcement and identifies the attacker's account, the payload host is a different jurisdiction and provider. SOC detection rule: any `doxbin.gg`, `anonfiles.com`, `bashupload.com`, `transfer.sh`, `file.io`, `mega.nz`, `mediafire.com`, or similar anonymous file-sharing domain in an inbound email or messaging platform should be treated as a high-fidelity malware delivery indicator regardless of context.

> [!warning]
> **Search the right artifacts for the right answer.** The Q9 calibration burned ~10 minutes hunting through Discord cache (LevelDB, Local Storage, Session Storage, `Cache_Data` byte-level extraction). The malicious URL was never in Discord because it was emailed. Generalizable rule: when an attacker uses multiple channels, the attack artifacts spread across multiple data sources. The DM-style mental model ("everything happens in the chat I'm investigating") is wrong for sophisticated attacks. Hunt all available data sources before concluding an answer isn't present.

---

## Reconstructed Attack Chain

```
Phase 1 — Initial Contact (Email, March 2023)
  Attacker compromises WordPress at ourofast[.]com[.]br (Brazilian hosting)
    → Drops wp-rielss.php mailer in /public_html/amazon.com/
      → Invokes mailer from attacker IP 136.158.41.74 via Exim 4.95
        → Sends "Job Offer" emails to anaaslawadmo4kla@outlook[.]com
          → From: abdlhameed <support@amazon.com>  (spoofed)
            → Routes through AWS EC2 52.0.196.128
              → Microsoft Outlook accepts despite SPF/DKIM/DMARC failures (compauth=pass reason=105)

Phase 2 — Pivot to Discord (November 11, 2023, 22:15:11 UTC)
  Victim accepts contact, joins Discord conversation
    → Attacker (now as abdo8azy / 8azy) opens DM: "Yoo, wassup"
      → "am going to create a server, so we can all talk"
        → Creates fake "Company" Discord server (guild 1173023529755754597)
          → Confederates a1l4m and ahshit__ join (likely attacker alts — same mutual guild 1172943036892856320)
            → Sends server invite https://discord[.]gg/ajHEwPq3 to victim
              → Victim joins Company server (final member count: 4)

Phase 3 — Social Engineering (November 11, 2023, 22:19-22:23 UTC)
  Confederate a1l4m: "How is it going man @MM0X the boss told us alot about u"
    → Attacker abdo8azy: "We know that u are one of the good people when it comes to scientific research..."
      → Frames the ask: "Now we need a proof that you are the one who wrote this https://www.iaea.org/sites/default/files/30105393234.pdf"
        → Victim mmoxftw: "i can send u the full details of the research"
          → Victim uploads Private.7z (1,958,786 bytes, MD5 4243E8B9...) to channel 1173023529755754600
            → Victim sends 7z password "fj`hiifebundo" in plaintext over the same channel
              → Attacker confirms: "looks weird but but i guess i figured it out"

Phase 4 — Payload Delivery (later, via email — exact timing not in artifacts)
  Attacker emails malware URL hxxps://files[.]doxbin[.]gg/8tgwESMK.exe
    → Victim attempts to execute payload
      → Microsoft Defender blocks the execution
        → Victim opens Defender threat history (windowsdefender--threat-.lnk LNK created 2023-11-10 20:13)
          → Victim opens Private.7z (Private.7z.lnk LNK created 2023-11-11 22:22)
            → IR team alerted, triage capture acquired
              → SOC investigation begins
```

Total attack duration from first message to payload delivery: estimated under 8 hours of active interaction across two channels.

---

## Verdict & Reasoning

**Verdict:** True Positive — Targeted Social Engineering Attack with Research Exfiltration and Malware Delivery

This is **not commodity malware delivery**. The evidence chain shows a coordinated, multi-channel, multi-persona operation:

1. **Pretexting infrastructure** — Compromised WordPress at a Brazilian hosting provider, abused as both a brand-impersonation mailer (Amazon, Outlook) and as anonymizing infrastructure
2. **Multi-channel persona management** — Different identities per channel (`abdlhameed` email, `abdo8azy` Discord), suggesting awareness that channel-correlation is harder when names differ
3. **Confederate scaffolding** — At least two additional accounts (`a1l4m`, `ahshit__`) participating in the social engineering as fake colleagues; their participation in the same mutual guild as the attacker (`1172943036892856320`) suggests a coordinated team or single operator running multiple accounts
4. **Targeted research** — Specific reference to victim's likely authorship of an IAEA paper (international atomic energy research) used as legitimacy anchor — implies prior reconnaissance of the victim
5. **Two-stage objective** — Research exfiltration via `Private.7z` first (achieved), malware deployment second (blocked by Defender)
6. **Infrastructure separation** — Discord for social engineering, doxbin.gg for payload hosting — payload won't be removed when Discord eventually flags the conversation

The TTPs match the published pattern of **Operation Dream Job** (Lazarus Group / North Korean state-aligned), specifically:
- Fake recruiter / job offer pretext to engage targets
- Pivot from email to messaging platforms (LinkedIn, Telegram, Discord historically)
- Document exfiltration during "interview" / "evaluation" phase
- Multi-stage payload delivery with custom malware
- Targeting researchers in nuclear, defense, aerospace, and finance sectors

[UNSURE ABOUT THIS] No specific IOC overlap with documented Lazarus campaigns is visible in the artifacts. Operation Dream Job tradecraft is now widely documented and copied by lower-tier actors; pattern matching alone is not sufficient for formal attribution. Worth flagging in threat intelligence as "matches Operation Dream Job tradecraft pattern" rather than asserting Lazarus involvement.

---

## Containment & Response

| Action | Reason | Owner |
|---|---|---|
| Quarantine and forensically image the affected workstation | Preserve evidence, prevent re-infection | IR team |
| Reset victim's `anaaslawadmo4kla@outlook.com` password and force MFA | Prevent attacker from accessing victim's email mailbox | IT / IAM |
| Search victim's mailbox for additional emails from the attacker infrastructure | Identify other attempted contacts, additional payload URLs | IR team |
| Block `support@amazon.com` (spoofed), `52.0.196.128`, `*.quickfast.com`, `ourofast.com.br` at email gateway | Stop further inbound from same infrastructure | Email security team |
| Block `doxbin.gg`, `files.doxbin.gg`, anonymous file-sharing domains at perimeter | Prevent payload retrieval by other targeted users | Network team |
| Hunt for `Private.7z` content in DLP systems, file servers, OneDrive, SharePoint | Determine what data was actually exfiltrated | DLP / Data Governance |
| Hunt across mailbox fleet for emails from `support@amazon.com` with `X-PHP-Script: wp-rielss.php` header | Find other recipients of the same campaign | Threat hunting |
| Hunt across endpoint fleet for `8tgwESMK.exe` filename or sha256 (need to retrieve sample) | Find other workstations that downloaded the payload | EDR |
| Submit Defender quarantine sample to malware analysis lab | Identify the payload family, IOCs for further hunting | Malware analysis |
| Contact Microsoft about `compauth=pass reason=105` allowing this spoofing through | Improve email gateway anti-abuse heuristics | Email security |
| Notify victim's organization research data owner about potential research IP exfiltration | IP owner has right to know | Legal / Security leadership |
| Discord platform abuse report: `abdo8azy`, `a1l4m`, `ahshit__` accounts; guild `1173023529755754597`; invite `ajHEwPq3` | Get the attacker accounts terminated, get conversation logs from Discord (with subpoena if needed) | Legal / IR |
| Preserve all artifacts with chain-of-custody for potential law enforcement referral | Targeted research exfiltration may rise to nation-state-actor reportable level | Legal / IR |

---

## Detection Engineering

### Sigma rule — Email from compromised WordPress mailer

```yaml
title: Email Sent via Compromised WordPress PHP Mailer
id: <generate uuid>
status: experimental
description: |
  Detects emails routed through compromised WordPress installations using PHP mailer
  scripts. Common pattern: X-PHP-Script header pointing to a script in a content directory,
  X-Source-Dir showing path outside normal mail directories, From domain mismatched with
  Authentication-Results smtp.mailfrom domain.
references:
  - https://attack.mitre.org/techniques/T1566/002/
  - https://www.proofpoint.com/us/blog/threat-insight/abuse-of-compromised-wordpress-sites-for-phishing
author: Larry P
date: 2026-05-08
logsource:
  product: email
  service: header_inspection
detection:
  selection_php_mailer:
    X-PHP-Script|contains: '.php'
  selection_source_dir:
    X-Source-Dir|re: '.*\.(com|net|org|info|biz)(\.[a-z]{2})?:/(public_html|www|htdocs)/.*'
  selection_brand_spoof:
    From|contains:
      - 'amazon.com'
      - 'outlook.com'
      - 'paypal.com'
      - 'microsoft.com'
      - 'apple.com'
      - 'google.com'
    Authentication-Results|contains: 'spf=none'
  condition: selection_php_mailer and selection_source_dir and selection_brand_spoof
falsepositives:
  - Some legitimate hosted-WordPress contact forms (rare, should be allowlisted by domain)
level: high
tags:
  - attack.initial_access
  - attack.t1566.002
```

### Sigma rule — Anonymous file-sharing URL in inbound email

```yaml
title: Inbound Email Contains Anonymous File-Sharing URL
id: <generate uuid>
status: experimental
description: |
  Detects emails containing URLs to anonymous file-sharing services frequently used for
  malware distribution. Legitimate business email rarely uses these services; their presence
  in inbound mail is a high-fidelity malware delivery indicator.
references:
  - https://attack.mitre.org/techniques/T1566/002/
author: Larry P
date: 2026-05-08
logsource:
  product: email
  service: body_inspection
detection:
  selection:
    body|contains:
      - 'doxbin.gg'
      - 'anonfiles.com'
      - 'bashupload.com'
      - 'transfer.sh'
      - 'file.io'
      - 'gofile.io'
      - 'mediafire.com'
      - 'mega.nz/file/'
      - 'send.tresorit.com'
  filter_legitimate_mega:
    # Some legitimate users share content via mega.nz; allowlist trusted senders
    From|in: mega_nz_legitimate_senders_allowlist
  condition: selection and not filter_legitimate_mega
falsepositives:
  - Personal mail with legitimately shared large files (rare in business context)
  - User forwarded email containing shared download link
level: high
tags:
  - attack.initial_access
  - attack.execution
  - attack.t1566.002
  - attack.t1204.002
```

### KQL hunting query — Defender block correlated with Discord attachment

```kql
// Find Defender malware blocks where the file was downloaded near a recent Discord-related URL fetch
let defender_blocks = DeviceEvents
  | where ActionType == "AntivirusDetection"
  | where Timestamp > ago(7d)
  | project BlockTime = Timestamp, DeviceName, FileName, SHA256, FilePath = FolderPath;
let discord_fetches = DeviceNetworkEvents
  | where Timestamp > ago(7d)
  | where RemoteUrl has_any ("discord.com", "discordapp.com", "discord.gg")
  | project FetchTime = Timestamp, DeviceName, RemoteUrl;
defender_blocks
| join kind=inner discord_fetches on DeviceName
| where FetchTime between (BlockTime - 24h .. BlockTime + 1h)
| project BlockTime, FetchTime, DeviceName, FileName, SHA256, FilePath, RemoteUrl
| order by BlockTime desc
```

### KQL hunting query — Anonymous file-share URL accessed within 24h of email arrival

```kql
let suspicious_emails = EmailEvents
  | where Timestamp > ago(7d)
  | where Subject != "" 
  | join EmailUrlInfo on NetworkMessageId
  | where Url has_any ("doxbin.gg", "anonfiles.com", "transfer.sh", "file.io")
  | project EmailTime = Timestamp, RecipientEmailAddress, SenderFromAddress, Url, NetworkMessageId;
let url_clicks = UrlClickEvents
  | where Timestamp > ago(7d)
  | project ClickTime = Timestamp, AccountUpn, Url, NetworkMessageId;
suspicious_emails
| join kind=inner url_clicks on Url
| where ClickTime between (EmailTime .. EmailTime + 24h)
| project EmailTime, ClickTime, RecipientEmailAddress, SenderFromAddress, Url
| order by ClickTime desc
```

---

## Hunting Queries (Reusable PowerShell for DFIR Disk Forensics)

These are the queries used during this investigation, generalized for any disk-forensics / triage SOC ticket. Save them to your investigation toolkit.

### Inventory user-profile artifacts

```powershell
# Top-level user profile capture inventory
Get-ChildItem "<artifact-path>\<username>" -Directory | Select-Object Name

# Discord-related artifacts
Get-ChildItem "<artifact-path>\<username>\AppData" -Directory -Recurse -Depth 3 |
  Where-Object { $_.Name -match 'Discord|Chrome|Edge|Firefox|Defender|Recent|Prefetch|Cache|Outlook|Mail' } |
  Select-Object FullName

# Recent LNK files (file-open evidence)
Get-ChildItem "<artifact-path>\<username>\AppData\Roaming\Microsoft\Windows\Recent" -File |
  Sort-Object LastWriteTime -Descending |
  Select-Object Name, LastWriteTime |
  Format-Table -AutoSize

# Email artifacts
Get-ChildItem "<artifact-path>\<username>" -Recurse -File -ErrorAction SilentlyContinue |
  Where-Object { $_.Extension -in '.pst','.ost','.msg','.eml','.mbox' } |
  Select-Object FullName, Length, LastWriteTime
```

### Find a file by exact byte size (when size is known from message metadata)

```powershell
Get-ChildItem "<artifact-path>" -Recurse -File -ErrorAction SilentlyContinue |
  Where-Object { $_.Length -eq <expected-bytes> } |
  Select-Object FullName, Length, LastWriteTime
```

### Hash a file with built-in PowerShell (any algorithm)

```powershell
Get-FileHash "<file-path>" -Algorithm MD5
Get-FileHash "<file-path>" -Algorithm SHA1
Get-FileHash "<file-path>" -Algorithm SHA256
```

### Discord cache forensics — point ChromeCacheView at the artifact

```
1. Launch ChromeCacheView.exe
2. Options → Advanced Options → Cache Folder
3. Select "Read cache from custom folder"
4. Browse to <artifact-path>\<username>\AppData\Roaming\discord\Cache\Cache_Data
5. F5 to refresh
6. Sort by Last Accessed ascending
7. Right-click target rows → Copy Selected Cache Files To...
   (decompresses Brotli automatically on extraction)
```

### Discord cache — extract URLs from binary cache files (without ChromeCacheView)

```powershell
$cacheDir = "<artifact-path>\<username>\AppData\Roaming\discord\Cache\Cache_Data"
$out = "<output-path>\discord_urls.txt"
Get-ChildItem $cacheDir -File -Filter "f_*" | ForEach-Object {
  $bytes = [System.IO.File]::ReadAllBytes($_.FullName)
  $maxRead = [math]::Min(4096, $bytes.Length - 1)
  $sb = New-Object System.Text.StringBuilder
  foreach ($b in $bytes[0..$maxRead]) {
    if ($b -ge 0x20 -and $b -le 0x7E) { [void]$sb.Append([char]$b) } else { [void]$sb.Append(' ') }
  }
  $head = $sb.ToString()
  $urls = [regex]::Matches($head, 'https?://[^\s"<>]+') | 
          Where-Object { $_.Value -match 'discord' } |
          ForEach-Object { $_.Value }
  if ($urls) {
    "=== $($_.Name)  $($_.LastWriteTime) ===" 
    $urls | Sort-Object -Unique
    ""
  }
} | Out-File -FilePath $out -Encoding UTF8
```

### Discord cache — extract CDN attachment URLs from full file bodies

```powershell
$cacheDir = "<artifact-path>\<username>\AppData\Roaming\discord\Cache\Cache_Data"
Get-ChildItem $cacheDir -File | ForEach-Object {
  $bytes = [System.IO.File]::ReadAllBytes($_.FullName)
  $sb = New-Object System.Text.StringBuilder
  foreach ($b in $bytes) {
    if ($b -ge 0x20 -and $b -le 0x7E) { [void]$sb.Append([char]$b) } else { [void]$sb.Append(' ') }
  }
  $text = $sb.ToString()
  $matches = [regex]::Matches($text, 'cdn\.discordapp\.com/attachments/[0-9]+/[0-9]+/[a-zA-Z0-9._%-]+')
  if ($matches.Count -gt 0) {
    Write-Host "=== $($_.Name) ==="
    $matches | ForEach-Object { $_.Value } | Sort-Object -Unique
  }
}
```

### Pretty-print extracted JSON cache responses

```powershell
$extractDir = "<extracted-cache-folder>"
Get-ChildItem $extractDir -File | ForEach-Object {
  Write-Host "=== $($_.Name) ===" -ForegroundColor Cyan
  $content = Get-Content $_.FullName -Raw
  try {
    $json = $content | ConvertFrom-Json
    $json | ConvertTo-Json -Depth 10
  } catch {
    Write-Host "Not JSON, raw content:"
    $content.Substring(0, [Math]::Min(500, $content.Length))
  }
}
```

### Email body URL extraction

```powershell
# Pull all URLs from an email body
Get-Content "<path-to-eml>" -Raw |
  Select-String -Pattern "http[s]?://" -AllMatches |
  ForEach-Object { $_.Matches } |
  ForEach-Object { $_.Value } |
  Sort-Object -Unique

# Hunt for specific suspicious domains across multiple emails
Get-ChildItem "<email-folder>\*.eml" | ForEach-Object {
  Write-Host "=== $($_.Name) ==="
  $content = Get-Content $_.FullName -Raw
  [regex]::Matches($content, 'https?://[^\s"<>]+') |
    Where-Object { $_.Value -match 'doxbin|anonfiles|transfer\.sh|file\.io|mega\.nz' } |
    ForEach-Object { $_.Value } |
    Sort-Object -Unique
}
```

### Email header forensics — extract attacker infrastructure

```powershell
# Pull every Received, X-PHP-Script, X-Source-Dir, From, Authentication-Results header
Get-ChildItem "<email-folder>\*.eml" | ForEach-Object {
  Write-Host "=== $($_.Name) ==="
  Get-Content $_.FullName |
    Select-String "^(Received:|X-PHP-Script:|X-Source-Dir:|X-Authenticated-Sender:|X-AntiAbuse:|From:|Authentication-Results:|Received-SPF:)" |
    Select-Object -ExpandProperty Line
}
```

---

## Key Concepts

**Discord forensics architecture**
Discord's desktop client is an Electron (Chromium-based) application. Local data is stored in `%APPDATA%\discord\` (Windows) or `~/Library/Application Support/discord/` (macOS). Key forensic targets:
- `Cache\Cache_Data\` — Chromium "simple cache" of HTTP responses including all `/api/v9/...` endpoints. Most recent conversations cached here.
- `Local Storage\leveldb\` — LevelDB key-value store of client state. Limited message content.
- `Session Storage\` — Per-session ephemeral data.
- `userDataCache.json` — Plain JSON of user profiles client has seen.
- `settings.json` — Client preferences including `country_code`.
- `IndexedDB\` — Structured data, when present.

For most Discord investigations, the API response cache in `Cache_Data` is the highest-value target. ChromeCacheView (NirSoft) parses the format and lets you extract response bodies directly. The body of a `/messages?limit=50` endpoint contains the full message history including timestamps, author IDs, content, and attachment URLs.

**Chromium "simple cache" format**
Each cache entry consists of an `f_xxxxxx` file (or stored within `data_N` block files for small entries) with a fixed header containing the URL, timestamp, and metadata, followed by the response body. The cache directory has an `index-dir/` subfolder with a binary index. ChromeCacheView reads the format and presents a queryable table. Without ChromeCacheView, raw byte-level extraction is possible but messy — URLs are stored as printable ASCII in the headers, making `strings`-style extraction work for URL discovery, but response body parsing (especially Brotli-compressed bodies) requires the tool.

**LNK file as forensic timeline anchor**
Windows automatically creates LNK files in `%APPDATA%\Microsoft\Windows\Recent\` whenever the user opens a file. The LNK's `LastWriteTime` is the open time, and the LNK's binary content (parsed by LECmd) contains the original file's path, machine ID, volume serial, MAC address, and target file's various timestamps. For an initial timeline, sorting LNKs by LastWriteTime descending gives a chronological record of user activity — particularly useful when proper event logs aren't in scope. The presence of LNKs like `windowsdefender--threat-.lnk` immediately tells the analyst the user noticed and engaged with a Defender alert.

**Multi-channel attacker identity management**
Sophisticated attackers maintain different personas per communication channel. Email persona (`abdlhameed`) optimizes for credibility — a name that looks like a real recruiter. Discord persona (`abdo8azy / 8azy`) optimizes for opsec — a pseudonym that doesn't tie to a real identity. The naming may have weak conceptual links (`abdo` is a short form of `abdlhameed`) for the attacker's own bookkeeping, but the SOC analyst should never assume cross-channel name correlation. Generalizable rule: enumerate identities per-channel, correlate by behavior / infrastructure / explicit cross-references, never by name similarity.

**Compromised WordPress as SMTP-spoofing infrastructure**
Compromised WordPress installations are the most common low-budget mail spoofing infrastructure. Attackers compromise via outdated plugins (especially form plugins like Contact Form 7 with known RCE), drop a PHP mailer script (`wp-rielss.php`, `php-mailer.php`, etc.) into a content directory, and use the hosting provider's outbound mail capability to send mail with arbitrary From headers. Header signatures in the resulting emails: `X-PHP-Script: <domain>/<webshell>.php`, `X-Source-Dir: <hostname>:/<path>`, From domain mismatch with `Authentication-Results smtp.mailfrom`, hosting-provider IP in `Received` chain. Detection rules combining these signals catch most variants.

**Anonymous file-sharing for malware delivery**
Domains like `doxbin.gg`, `anonfiles.com`, `transfer.sh`, `file.io`, `bashupload.com` provide anonymous file hosting with direct download links. Attackers prefer these over Discord/Slack CDNs because: (1) the hosting domain has no per-file scanning, (2) download links don't expire, (3) infrastructure is separate from messaging platforms allowing kill-chain segmentation, (4) hosting domains are unlikely to cooperate with law enforcement quickly. SOC detection: any anonymous file-sharing domain in inbound email or messaging is high-fidelity malware delivery indicator regardless of context.

**Operation Dream Job tradecraft pattern**
Lazarus Group (North Korean state-aligned, also tracked as APT38, Hidden Cobra, ZINC) developed the "Dream Job" / "Job Offer" social engineering pattern to target researchers in defense, aerospace, nuclear, finance, and crypto sectors. Pattern: (1) Fake recruiter approach via LinkedIn or email with high-value job offer, (2) move communication to controlled channel (Skype, Telegram, Discord, encrypted IM), (3) social engineering for credentials or document exfiltration during "interview" / "evaluation," (4) deliver malware as final stage. The pattern has been widely copied by lower-tier actors since Mandiant published detailed write-ups, so observing the pattern is not sufficient for Lazarus attribution. Pattern-match for awareness, attribute only with IOC overlap.

**Search the right artifact for the right answer — methodology lesson**
The Q9 calibration (URL of attacker's attachment) burned ~10 minutes searching Discord cache because the mental model assumed "the attacker used Discord, so the malware URL is in Discord." It wasn't. The malware URL was in an email. Sophisticated attackers split the kill chain across multiple infrastructure providers; SOC investigations must search every available data source before concluding an answer isn't present. Same lesson the Q1 calibration reinforced (the attacker's name was in email, not Discord) and same lesson the AS-REP investigation reinforced (DC logs and workstation logs answer different questions).

---

## Lessons Learned

1. **Multi-channel attacks have multi-channel identities. Enumerate per channel.** The attacker's email persona (`abdlhameed`) was different from their Discord persona (`abdo8azy`). Correlating by name similarity is not a reliable cross-channel identifier — correlate by behavior, infrastructure, timing, or explicit cross-references.

2. **Search the right artifact for the right answer.** The Discord-themed room asked questions whose answers lived in email (Q1: attacker's name) and external hosting (Q9: malware URL), not Discord. When an attack spans multiple channels, the artifacts spread across multiple data sources. Hunt all available data sources before concluding an answer isn't present.

3. **ChromeCacheView's default cache folder is the analyst's local browser cache.** Always explicitly set the cache folder via `Options → Advanced Options → Read cache from custom folder` before analyzing artifact data. The first 5 minutes on this room burned looking at the analyst VM's own Chrome cache.

4. **Discord cache is the highest-value source for Discord conversation reconstruction.** The `Cache\Cache_Data\` folder contains response bodies of `/api/v9/...` calls including full message JSON with timestamps, author IDs, content, and attachment URLs. ChromeCacheView extracts and Brotli-decompresses bodies directly.

5. **`approximate_member_count` in Discord invite cache may be stale.** When a cache contains multiple responses for the same endpoint at different timestamps, sort by `LastWriteTime` and use the latest one for time-of-event answers. The first investigation pass returned a value of 1 (server's initial state) when the actual final answer was 4.

6. **LNK files are forensic gold for incident timelines when event logs aren't in scope.** Sorting LNKs in `Recent\` by `LastWriteTime` descending gives a chronological record of file-open activity. LNKs with names referencing AV / threat dialogs (`windowsdefender--threat-.lnk`) are timeline anchors marking when the user noticed the incident.

7. **Search by file size before hashing.** When a file's exact byte count is known from message attachment metadata, `Get-ChildItem -Recurse | Where-Object Length -eq <bytes>` finds candidates faster than walking everything and hashing each file. File sizes are unique enough across a user profile that exact-byte matches usually return one or two candidates.

8. **Compromised WordPress mailers are the primary low-budget SMTP-spoofing infrastructure.** Detection signals: `X-PHP-Script` header pointing to a webshell-named file, `X-Source-Dir` showing path outside normal mail directories, From domain mismatch with `Authentication-Results smtp.mailfrom`, hosting-provider IP in `Received` chain. Any one is suspicious; combined they're high-confidence.

9. **Anonymous file-sharing URLs in inbound email/IM are high-fidelity malware-delivery indicators.** `doxbin.gg`, `anonfiles.com`, `transfer.sh`, `file.io`, `bashupload.com`, `mega.nz/file/`, etc. — legitimate business email rarely uses these services. Any inbound reference is worth flagging.

10. **Don't mistake pattern recognition for attribution.** The TTPs match Operation Dream Job (Lazarus), but pattern-matching alone is insufficient for formal attribution since the technique has been widely copied. Document the pattern, attribute only with IOC overlap.

11. **The "filter wide, identify after" rule from yesterday applies to multi-channel investigations too.** The Q1 attempt with Discord-side identities (`8azy`, `abdo8azy`) anchored on the channel I was already investigating instead of enumerating all channels first. Two wrong submissions resulted. Same lesson, different room — always enumerate the full identity surface before submitting.

12. **Save your PowerShell queries.** The byte-level cache extraction, the JSON pretty-printer, the email URL grep, and the file-size search are all generalizable to any disk-forensics SOC investigation. Build the personal library; the next disk-forensics ticket reuses 80% of this code.

---

## Tools Used

| Tool | Purpose |
|---|---|
| **PowerShell** | Primary investigation tool — file enumeration, byte-level cache extraction, regex pattern matching, JSON pretty-printing |
| **ChromeCacheView** (NirSoft) | Chromium "simple cache" parser — extracted Discord API response bodies with Brotli decompression |
| **HashMyFiles** (NirSoft) | GUI alternative to `Get-FileHash` — used to verify Q7 hash |
| Notepad++ | Email body inspection, JSON viewing |
| Built-in `.eml` viewer | Header inspection (any MIME-aware tool would work) |

Tools NOT available on the LetsDefend VM but would have been useful:
- **EvtxECmd** — for Defender event log parsing (Defender quarantine events not in scope)
- **LECmd** — for full LNK file parsing (only LastWriteTime used here)
- **Hindsight** — for browser history forensics (would have helped if browser was the download vector)
- **Discord LevelDB Reader** — proper LevelDB parsing was unavailable; cache file URL extraction substituted

---

*LetsDefend — Discord Forensics | Verdict: True Positive — Multi-Channel Targeted Social Engineering with Research Exfiltration*
