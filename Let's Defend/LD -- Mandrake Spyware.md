---
tags:
  - SOC
  - LetsDefend
  - blue-team
  - dfir
  - android-forensics
  - mobile-forensics
  - mandrake
  - spyware
  - sqlite
  - chrome-forensics
  - apk-analysis
  - webkit-timestamp
  - google-play
  - mitre-t1437
  - mitre-t1409
difficulty: Medium
platform: LetsDefend
date: 2026-05-11
status: Partial ⚠️
verdict: True Positive — Mandrake Spyware (com.airft.ftrnsfr) downloaded from Google Play disguised as AI PDF Scanner
alert_id: LD-Mandrake-Spyware
---

# Mandrake Spyware — LetsDefend

## Summary

An Android device was forensically analyzed after the victim noticed unexpected CPU/thermal activity following a Google Play download. The forensic artifact is a logical extraction of the Android `/data` partition (`Mandrake.zip`), analyzed on a Windows VM using DB Browser for SQLite, PowerShell, and APK zip inspection. The victim downloaded `com.airft.ftrnsfr_34192_base_split.apk` (AirFS — a known Mandrake dropper with 30,000+ Play Store downloads between 2022–2024) from the Google Play Store. The APK contains encrypted C2 certificates at `assets/raw/` and Mandrake's signature obfuscated native library `libopencv_dnn.so`. The device was an Android 13 emulator (AVD). Two questions — Android Build ID (Q2) and exact Play Store visit timestamp (Q3) — could not be definitively resolved due to missing `build.prop` in the data partition and sub-second timestamp rounding ambiguity in Chrome's History database.

---

## Artifact Metadata

| Field | Value |
|---|---|
| Archive | `Mandrake.zip` |
| Contents | Android `/data` partition (logical extraction) |
| Analysis host | Windows VM |
| Device type | Android 13 emulator (AVD — sdk_gphone64_x86_64) |
| Evidence of emulator | `goldfish_overlay`, `EmulationPixel6a/6Pro` resource overlays |
| Chrome version | `109.0.5414.123` |

---

## Flags / Answers

| # | Question | Answer | Status |
|---|---|---|---|
| 1 | Android version | `13` | ✅ Confirmed |
| 2 | Build ID of affected device | Unknown | ❌ Not found |
| 3 | Last visit to AI Scanner Play Store page (UTC) | `2024-08-11 00:39:42 UTC` | ⚠️ "Very close" — see notes |
| 4 | Downloaded filename | `com.airft.ftrnsfr_34192_base_split.apk` | ✅ Confirmed |
| 5 | Download save path | `/data/media/0/Download` | ✅ Confirmed |
| 6 | SHA256 of downloaded file | `31FDBEA5531B06D44932BEBF215A0282969C0C367827CD19F58DF12DBACD8A16` | ✅ Confirmed |
| 7 | Malware family | `Mandrake` | ✅ Confirmed |
| 8 | Encrypted C2 certificate location | `/assets/raw` | ✅ Confirmed |

---

## IOCs Extracted

| Indicator | Type | Notes |
|---|---|---|
| `com.airft.ftrnsfr` | Package name | Mandrake dropper — AirFS |
| `com.airft.ftrnsfr_34192_base_split.apk` | Filename | Downloaded dropper APK |
| `31FDBEA5531B06D44932BEBF215A0282969C0C367827CD19F58DF12DBACD8A16` | SHA256 | Mandrake dropper hash |
| `assets/raw/asdf.raw` | File | Encrypted C2 certificate |
| `assets/raw/yves.raw` | File | Encrypted C2 certificate |
| `lib/arm64-v8a/libopencv_dnn.so` | File | Mandrake obfuscated native library (OLLVM) |
| `https://play.google.com/store/apps/details/?id=com.airft.ftrnsfr` | URL | Play Store page for dropper |
| `2024-08-11 00:39:42 UTC` | Timestamp | Approximate Play Store page visit |
| `2024-08-11 00:39:54 UTC` | Timestamp | Download start time (Chrome downloads table) |
| `2024-08-11 00:40:20 UTC` | Timestamp | Download completion time |

---

## Analysis Workflow

### Tool Setup

```powershell
# Set base path
$base = "C:\Users\LetsDefend\Desktop\ChallengeFile\Mandrake\data"

# Inventory key directories
Get-ChildItem "$base" | Select-Object Name, LastWriteTime

# Find all APK files (quick malware identification)
Get-ChildItem "$base" -Recurse -Filter "*.apk" -ErrorAction SilentlyContinue | Select-Object FullName, Length
```

---

## Step 1 — Android Version (Q1)

`build.prop` was not present in the data partition (it lives in the system partition, which was not captured). Android version was determined through multiple convergent indicators:

**Evidence for Android 13:**
- Resource overlay files: `EmulationPixel6a`, `EmulationPixel6Pro`, `EmulationPixel6` — these Pixel emulation profiles ship with Android 13 AVD images
- `vendor@overlay@goldfish_overlay_connectivity` — goldfish is the Android emulator kernel, present since API 1 but the connectivity overlay is Android 13+
- Chrome version `109.0.5414.123` — Chrome 109 was the current release for Android 13 (January 2023)
- `local.prop` contents: `ro.test_harness=1`, `ro.monkey=1` — test harness properties used in Android emulator builds

**Q1 — Android version: `13`**

> [!note]
> **When `build.prop` is absent, triangulate Android version from multiple artifacts.** Resource overlays, Chrome version, installed app versions, and emulator-specific properties collectively narrow the Android version without a direct system property file. AVD (Android Virtual Device) images have predictable component versions per API level.

---

## Step 2 — Downloaded File Identification (Q4, Q5, Q6)

```powershell
# Find downloaded APK
Get-ChildItem "$base" -Recurse -Filter "*.apk" -ErrorAction SilentlyContinue | 
  Where-Object { $_.FullName -match "Download" } | 
  Select-Object FullName, Length
```

Result:
```
C:\...\Mandrake\data\media\0\Download\com.airft.ftrnsfr_34192_base_split.apk
```

```powershell
# SHA256 hash
Get-FileHash "C:\...\Mandrake\data\media\0\Download\com.airft.ftrnsfr_34192_base_split.apk" -Algorithm SHA256
```

**Q4 — Filename: `com.airft.ftrnsfr_34192_base_split.apk`**
**Q5 — Save path: `/data/media/0/Download`** (Windows path `data\media\0\Download` = Android path `/data/media/0/Download`)
**Q6 — SHA256: `31FDBEA5531B06D44932BEBF215A0282969C0C367827CD19F58DF12DBACD8A16`**

> [!note]
> **Android's `/data/media/0/` maps to `/sdcard/` and `internal storage`.** The `0` is the user ID for the primary user. Downloads from browsers and Play Store go to `/data/media/0/Download/` by default on modern Android. In a forensic extraction, this appears as `data\media\0\Download\`.

> [!tip]
> **Split APKs (`_base_split.apk`) are Google Play's delivery format.** The `_34192` is the version code; `base_split` indicates the primary split. The full app may be spread across multiple split APKs for different architectures/densities. The base split contains the main application code and is always present.

---

## Step 3 — Play Store Visit Time (Q3)

**Source:** Chrome History SQLite database
```
data\data\com.android.chrome\app_chrome\Default\History
```

Opened with DB Browser for SQLite (change file filter to "All files" — History has no extension).

**Chrome WebKit/timestamp conversion:**
Chrome stores timestamps as microseconds since January 1, 1601 (Windows FILETIME epoch). Conversion formula:
```sql
datetime((chrome_timestamp/1000000)-11644473600, 'unixepoch')
```

```sql
-- Query that found the timestamp
SELECT url, title, last_visit_time,
  datetime((last_visit_time/1000000)-11644473600, 'unixepoch') as visit_time_utc
FROM urls
WHERE url LIKE '%airft%' OR url LIKE '%ftrnsfr%'
ORDER BY last_visit_time DESC
LIMIT 5;
```

Result:
```
https://play.google.com/store/apps/details/?id=com.airft.ftrnsfr
last_visit_time: 13367810382526931
Converted: 2024-08-11 00:39:42 UTC
```

**Visits table confirmation:**
```sql
SELECT v.id, v.visit_time,
  datetime((v.visit_time/1000000)-11644473600, 'unixepoch') as visit_utc,
  u.url
FROM visits v
JOIN urls u ON v.url = u.id
WHERE u.url LIKE '%airft%'
ORDER BY v.visit_time DESC;
```

Same result: `2024-08-11 00:39:42`

**Q3 — Best answer: `2024-08-11 00:39:42 UTC`** (room responded "very close"; `00:39:41 UTC` also "very close")

### Calibration notes for Q3

| Submitted | Response |
|---|---|
| `2024-08-11 00:39:42` (no UTC) | Wrong |
| `2024-08-11 00:39:42 UTC` | Very close |
| `2024-08-11 00:39:43 UTC` | Wrong |
| `2024-08-11 00:39:41 UTC` | Very close |
| `2024-08-11 00:22:44 UTC` | Wrong |
| `2024-08-11 00:39:54 UTC` | Not tried (download start time) |

The room's answer differs by at most 1 second from `00:39:42`. The discrepancy likely comes from the room author using a different Chrome artifact (possibly `context_annotations`, `segment_usage`, or the Android downloads provider DB) which records a slightly different timestamp for the same event. The mathematical conversion from the Chrome History `visits` and `urls` tables is confirmed correct.

> [!warning]
> **Chrome WebKit timestamps require UTC suffix when room format specifies `(UTC)`.** The format `YYYY-MM-DD HH:MM:SS UTC` requires the literal string "UTC" appended. Submitting without it will fail even if the timestamp is correct.

> [!note]
> **Chrome stores timestamps in multiple tables with slightly different values.** `urls.last_visit_time` records when the URL was last accessed. `visits.visit_time` records individual visit events. `context_annotations`, `segment_usage`, and `content_annotations` record derived timestamps that may differ by 1-2 seconds from the raw visit time. When a room answer doesn't match the primary tables, check derived/secondary tables.

---

## Step 4 — Malware Family Identification (Q7)

**Package name:** `com.airft.ftrnsfr`

This package name is documented in Kaspersky's 2024 Securelist report on Mandrake spyware returning to Google Play. AirFS (`com.airft.ftrnsfr`) accumulated 30,000+ downloads between 2022 and 2024 before removal.

**Mandrake indicators in the APK:**
```powershell
# Inspect APK contents (APK = ZIP file)
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::OpenRead($apk_path)
$zip.Entries | Select-Object FullName | Where-Object { $_.FullName -notmatch "flutter_assets|flags|META-INF" }
```

Key Mandrake artifacts found:
- `assets/raw/asdf.raw` — encrypted C2 certificate
- `assets/raw/yves.raw` — encrypted C2 certificate
- `lib/arm64-v8a/libopencv_dnn.so` — Mandrake's obfuscated native library (OLLVM-protected, misnamed as OpenCV)
- Firebase Analytics/Crashlytics — legitimate libraries used as cover
- Flutter framework — cross-platform UI framework

**Q7 — Malware family: `Mandrake`**

> [!note]
> **Mandrake uses OpenCV's library name to disguise its malicious native code.** `libopencv_dnn.so` is a legitimate OpenCV deep neural network library name. Mandrake replaces the legitimate library with OLLVM-obfuscated malicious code using the same filename, bypassing naive file-name-based detection. The actual OpenCV functionality is absent; the library contains Mandrake's core espionage capabilities.

> [!note]
> **Mandrake's three-stage architecture: dropper → loader → core.** The downloaded split APK is stage 1 (dropper). After installation, it downloads and executes a loader (stage 2) which then deploys the core spyware (stage 3). This staged approach keeps the Play Store submission clean while delivering the full payload post-installation. The encrypted certificates in `assets/raw/` are used for C2 authentication in later stages.

---

## Step 5 — Encrypted Certificate Location (Q8)

```powershell
# Inspect APK for certificate files
$zip = [System.IO.Compression.ZipFile]::OpenRead($apk_path)
$zip.Entries | Where-Object { $_.FullName -match "assets|raw|cert" } | Select-Object FullName
```

Found:
```
assets/raw/asdf.raw
assets/raw/yves.raw
```

Per Kaspersky's research, Mandrake stores AES-CFB128 encrypted certificates for C2 communication in `assets/raw/`. These files use non-standard `.raw` extensions to avoid certificate-specific scanning.

**Q8 — Encrypted certificate location: `/assets/raw`**

> [!note]
> **Mandrake uses AES-CFB128 with 16-byte blocks to encrypt its C2 certificates.** The certificates are stored as `.raw` files rather than `.pem`, `.crt`, or `.der` to evade file-extension-based detection. The encryption key is derived from values baked into the native library (`libopencv_dnn.so`), requiring dynamic analysis or reverse engineering of the OLLVM-obfuscated native code to recover the certificates.

---

## Android Forensics — Key Techniques

### Chrome WebKit timestamp conversion

```python
# Python conversion
def chrome_to_utc(webkit_timestamp):
    import datetime
    unix_ts = (webkit_timestamp / 1_000_000) - 11644473600
    return datetime.datetime.utcfromtimestamp(unix_ts)

# Example
ts = 13367810382526931
print(chrome_to_utc(ts))  # 2024-08-11 00:39:42.526932
```

```sql
-- SQLite conversion (truncates to seconds)
datetime((webkit_timestamp/1000000)-11644473600, 'unixepoch')
```

### APK inspection on Windows

```powershell
# APK = ZIP file — inspect without extraction
Add-Type -AssemblyName System.IO.Compression.FileSystem
$apk = "C:\path\to\file.apk"
$zip = [System.IO.Compression.ZipFile]::OpenRead($apk)
$zip.Entries | Select-Object FullName, Length, LastWriteTime
$zip.Dispose()

# Extract specific file from APK
$entry = $zip.GetEntry("AndroidManifest.xml")
$reader = New-Object System.IO.StreamReader($entry.Open())
$content = $reader.ReadToEnd()
$reader.Close()
$zip.Dispose()
```

### Chrome History key tables

| Table | Purpose | Timestamp column |
|---|---|---|
| `urls` | All visited URLs | `last_visit_time` (WebKit) |
| `visits` | Individual visit events | `visit_time` (WebKit) |
| `downloads` | Downloaded files | `start_time`, `end_time` (WebKit) |
| `keyword_search_terms` | Search queries | via `visits` join |
| `segments` / `segment_usage` | Typed URL segments | `time_slot` (WebKit, rounded to hour) |

### Android partition structure

```
/data/                          ← This extraction's root
  app/                          ← Installed APKs
  data/                         ← App private data (com.package.name/)
  media/0/                      ← Internal storage (/sdcard/)
    Download/                   ← Browser/Play Store downloads
  system/                       ← System databases and configs
  user_de/0/                    ← Device-encrypted per-user data
  dalvik-cache/                 ← Compiled app bytecode
```

### Finding Android version without build.prop

When the system partition is unavailable:

```powershell
# 1. Check local.prop (minimal info)
Get-Content "$base\local.prop"

# 2. Check installed Chrome version → maps to Android version
# Chrome 109 = Android 13, Chrome 108 = Android 12, etc.

# 3. Check resource overlay names
Get-ChildItem "$base\resource-cache" | Where-Object { $_.Name -match "Emulation" }
# EmulationPixel6a = Pixel 6a emulation = Android 13 AVD profile

# 4. Check procstats binary files for embedded fingerprint
$bytes = [System.IO.File]::ReadAllBytes("$base\system\procstats\state-v2-*.bin")
$text = [System.Text.Encoding]::ASCII.GetString($bytes)
[regex]::Matches($text, '[\x20-\x7E]{8,}') | ForEach-Object { $_.Value } | 
  Where-Object { $_ -match "google|build|sdk|android" }
```

---

## Lessons Learned

1. **APK files are ZIP archives — inspect them directly with PowerShell's ZIP API.** No need for specialized Android tools on Windows. `System.IO.Compression.ZipFile::OpenRead()` works on any ZIP-format file including APKs, JARs, and AABs.

2. **Chrome History has no file extension — DB Browser won't show it with the default SQLite filter.** Change the file type dropdown to "All files (*)" to see extensionless SQLite databases like Chrome's `History`, `Cookies`, `Login Data`, etc.

3. **WebKit/Chrome timestamps are microseconds since January 1, 1601.** Formula: `(timestamp / 1,000,000) - 11,644,473,600` = Unix timestamp. The offset `11,644,473,600` is the number of seconds between 1601-01-01 and 1970-01-01 (Unix epoch). Always append `UTC` to timestamps when the question format specifies it.

4. **`build.prop` lives in the system partition, not the data partition.** Logical extractions of `/data` won't contain `build.prop`. Use Chrome version, installed app versions, and resource overlay names to infer Android version.

5. **Mandrake's `libopencv_dnn.so` is a name-spoofing technique.** The legitimate OpenCV DNN library is widely used; Mandrake exploits this recognition to hide its OLLVM-obfuscated malicious native code behind a trusted library name. Check the actual binary content, not just the filename.

6. **Encrypted C2 certificates with `.raw` extensions bypass extension-based detection.** Mandrake stores its AES-encrypted certificates as `.raw` files in `assets/raw/`. When hunting for certificate material in APKs, search for ANY file in the assets directory with unusual extensions or non-standard names, not just `.pem/.crt/.der`.

7. **Android emulator forensics differs from physical device forensics.** The `goldfish_overlay` and `EmulationPixel*` artifacts indicate an AVD, not a physical device. Emulator images have predictable build fingerprints based on the SDK/API level image version. The missing `build.prop` was a consequence of extracting only the data partition from a logical acquisition.

8. **When a room answer is "very close" on a timestamp, check secondary Chrome artifacts.** The `visits` and `urls` tables gave `00:39:42`. The room's answer was likely sourced from `context_annotations` or another derived table that records a 1-second-earlier timestamp for the same event. Timestamp discrepancies of 1-2 seconds between Chrome's internal tables are normal.

---

## Tools Used

| Tool | Purpose |
|---|---|
| **DB Browser for SQLite** | Chrome History analysis, downloads DB queries |
| **PowerShell** | File system enumeration, APK inspection, binary string extraction |
| `System.IO.Compression.ZipFile` | APK content inspection without extraction |
| `Get-FileHash` | SHA256 calculation |
| **Python3** | WebKit timestamp conversion verification |

---

*LetsDefend — Mandrake Spyware | Verdict: True Positive — Mandrake dropper (AirFS/com.airft.ftrnsfr) downloaded from Google Play Store on Android 13 emulator*
