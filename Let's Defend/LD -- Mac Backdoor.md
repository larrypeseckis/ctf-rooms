---
tags:
  - SOC
  - LetsDefend
  - blue-team
  - malware-analysis
  - static-analysis
  - macos-malware
  - mach-o
  - ida-pro
  - reverse-engineering
  - backdoor
  - xor-encryption
  - base64
  - objective-c
  - nsurlsession
  - mitre-t1071-001
  - mitre-t1573
  - mitre-t1041
  - mitre-t1059
difficulty: Medium
platform: LetsDefend
date: 2026-05-09
status: Closed
verdict: Malicious — macOS Backdoor with C2 Communication, File Exfiltration, and XOR-Encrypted Payloads
alert_id: LD-Mac-Backdoor
---

# Mac Backdoor — LetsDefend

## Summary

A macOS Mach-O binary was analyzed using IDA Pro and Python strings extraction on a Windows analysis VM. The backdoor communicates with `rebelthumb.net` via HTTP POST using NSURLSession (Objective-C Foundation framework). It implements a message-passing architecture with distinct functions for receiving commands (`MsgDown`), uploading files (`MsgUp`), running payloads (`MsgRun`), and executing shell commands (`MsgCmd`). Payloads are encrypted using a 32-byte XOR key with Base64 encoding applied before the XOR operation. The malware uses `popen()` for command execution (capturing output via pipe) and `fopen()` for reading payload files in `MsgDown`. Static analysis was conducted entirely on Windows using IDA Pro with the binary analyzed as a Mach-O without execution — demonstrating that cross-platform static analysis of macOS malware is fully viable on a Windows analysis host.

---

## Artifact Metadata

| Field | Value |
|---|---|
| Filename | `challenge` (Mach-O binary) |
| Platform | macOS (Mach-O 64-bit x86_64) |
| Analysis host | Windows VM (IDA Pro + Python) |
| Frameworks | Foundation, CoreFoundation, libobjc, libSystem |
| Language | C++ with Objective-C runtime (mixed) |

---

## Flags / Answers

| # | Question | Answer |
|---|---|---|
| 1 | C2 server | `rebelthumb.net` |
| 2 | HTTP method | `POST` |
| 3 | Function transmitting file payloads | `SendPayload` |
| 4 | Function executing commands | `MsgCmd` |
| 5 | XOR key (hex) | `774c71664d5d25775478607e74555462773e525e18237947355228337f433a3b` |
| 6 | Encoding before XOR | `Base64` |
| 7 | Function to run payload | `MsgRun` |
| 8 | API used to open payload in MsgDown | `fopen` |

---

## IOCs Extracted

| Indicator | Type | Notes |
|---|---|---|
| `rebelthumb.net` | Domain | C2 server |
| `rebelthumb.net/index.php` | URL | C2 endpoint |
| `774c71664d5d25775478607e74555462773e525e18237947355228337f433a3b` | XOR key | 32-byte payload encryption key |
| `wLqfM]%wTx\`~tUTbw>R^#yG5R(3` | ASCII key | XOR key in printable form (appears as two strings in IDA but is one contiguous 32-byte block at offset `0x36D0`) |
| `fconn` | String | Connection identifier string |
| `%s >/dev/null 2>&1 &` | Command pattern | Background command execution template |
| `%s 2>&1 &` | Command pattern | Command execution with stderr redirect |

---

## Analysis Approach

macOS Mach-O binary analyzed statically on Windows using:
1. **IDA Pro** — disassembly, function identification, cross-references
2. **Python strings extraction** — `re.findall(b'[\x20-\x7e]{4,}', data)` for rapid artifact recovery
3. **Python binary search** — direct byte-level inspection of `__const` section

> [!tip]
> **macOS malware can be analyzed completely on a Windows host without execution.** IDA Pro handles Mach-O natively. The Objective-C runtime method names (`__objc_methname` section), C++ mangled function names, and string constants are all preserved in the binary and extractable with standard tools. No macOS VM is required for static analysis.

> [!note]
> **Go to the strings window first in IDA for Objective-C binaries.** The `__objc_methname` section contains every method call made by the program — `setHTTPMethod:`, `setHTTPBody:`, `appendBytes:length:` collectively confirm POST without touching disassembly. The `__cstring` section contains URLs, format strings, and domain names. These two sections answer most questions before any disassembly is needed.

---

## Step 1 — C2 Server and HTTP Method (Q1, Q2)

**From `__cstring` section (strings window):**

```
__cstring:0000000100003925    rebelthumb.net
__cstring:0000000100003934    /index.php
__cstring:00000001000037CE    http://%s%s
__cstring:00000001000037C1    https://%s%s
__cstring:00000001000037DF    application/x-www-form-urlencoded
__cstring:000000010000388B    Content-Length
```

**Q1 — C2 server: `rebelthumb.net`**

**HTTP method confirmed via Objective-C method names:**

```
__objc_methname: setHTTPMethod:         ← sets the HTTP verb
__objc_methname: setHTTPBody:           ← only used for POST/PUT
__objc_methname: appendBytes:length:    ← builds the POST body
__objc_methname: setValue:forHTTPHeaderField:
```

Setting `setHTTPBody:` with `Content-Length` and `application/x-www-form-urlencoded` is definitive POST evidence. GET requests have no body.

**Q2 — HTTP method: `POST`**

> [!note]
> **In Objective-C binaries, `setHTTPBody:` is a definitive POST indicator.** The NSURLRequest API only allows setting a body for POST/PUT requests. Combined with `Content-Type: application/x-www-form-urlencoded` and explicit `Content-Length` header setting, the HTTP method is unambiguous without even reading the `setHTTPMethod:` argument.

---

## Step 2 — Function Architecture (Q3, Q4, Q7)

Python strings extraction revealed the complete mangled symbol table:

```
__Z14Base64ToStringPhjS_Pj    → Base64ToString(uchar*, uint, uchar*, uint*)
__Z9XEncodingPhj              → XEncoding(uchar*, uint)
__Z12MakeOptionalP11_POST_PARAMPhPj
__Z14DecryptPayloadPhjS_Pj    → DecryptPayload(uchar*, uint, uchar*, uint*)
__Z12CryptPayloadPhjS_Pj      → CryptPayload(uchar*, uint, uchar*, uint*)
__Z8SendPostP11_POST_PARAMPhPjS2_
__Z11RecvPayloadPhPj          → RecvPayload(uchar*, uint*)
__Z11SendPayloadPhj           → SendPayload(uchar*, uint)
__Z11GetFileSizePc            → GetFileSize(char*)
__Z7MsgDownP11_TRANS_INFO     → MsgDown(_TRANS_INFO*)
__Z5MsgUpP11_TRANS_INFO       → MsgUp(_TRANS_INFO*)
__Z6MsgRunP11_TRANS_INFO      → MsgRun(_TRANS_INFO*)
__Z6MsgCmdP11_TRANS_INFO      → MsgCmd(_TRANS_INFO*)
```

**Q3 — File payload transmission: `SendPayload`**
`SendPayload` calls `CryptPayload` (encrypts the payload) then `SendPost` (HTTP POST to C2). It's the upload function for file exfiltration.

**Q4 — Command execution: `MsgCmd`**
`MsgCmd` is the message handler for the "cmd" message type. It executes shell commands and retrieves their output. Uses `popen()` internally for capturing stdout.

**Q7 — Run payload function: `MsgRun`**
`MsgRun` is the message handler that executes downloaded payloads on the victim system.

**Msg* function architecture:**
```
Msg* functions = message dispatch handlers
  MsgDown → receive/download payload from C2
  MsgUp   → upload data to C2  
  MsgRun  → execute a received payload
  MsgCmd  → execute shell command, return output
```

> [!note]
> **C++ name mangling reveals function signatures without decompilation.** `__Z11SendPayloadPhj` decodes to `SendPayload(unsigned char*, unsigned int)` — two parameters, a byte buffer and its length. `__Z7MsgDownP11_TRANS_INFO` decodes to `MsgDown(_TRANS_INFO*)` — takes a single transaction info struct. The mangling scheme `__Z` + length + name + param types is standard Itanium ABI used by both GCC and Clang on macOS/Linux.

---

## Step 3 — Encryption: XOR Key and Base64 (Q5, Q6)

### Base64 encoding (Q6)

The base64 alphabet appeared in the `__data` section:

```
__data:0000000100004420    ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/
```

The function `Base64ToString` confirmed in the symbol table. The encoding pipeline is:
1. Data → Base64 encode
2. Base64 string → XOR encrypt
3. Encrypted data → POST to C2

**Q6 — Encoding before XOR: `Base64`**

### XOR key recovery (Q5)

The key was embedded in `__const` at file offset `0x36D0`. IDA's strings view showed two adjacent strings:
- `wLqfM]%wTx\`~tUTbw>R^` (20 chars) at `0x36D0`
- `#yG5R(3` (7 chars) at `0x36E5`

These appeared to be two separate strings but are actually **one contiguous 32-byte key block**. The strings viewer split them at the null-like byte `0x18` (`\x18` = ASCII 24, a control character that the strings extractor treats as a terminator).

Python binary inspection confirmed:

```python
with open('challenge', 'rb') as f:
    data = f.read()

marker = b'wLqfM]%wTx'
idx = data.find(marker)  # idx = 0x36D0

# Full 32 bytes from that offset:
print(data[idx:idx+32].hex())
# 774c71664d5d25775478607e74555462773e525e18237947355228337f433a3b
```

**Q5 — XOR key: `774c71664d5d25775478607e74555462773e525e18237947355228337f433a3b`**

> [!warning]
> **IDA's strings view may split a single key into multiple apparent strings at non-printable bytes.** The 32-byte XOR key at `0x36D0` appeared as two separate strings because byte `0x18` (ASCII 24, CAN control character) is non-printable. The strings extractor treated it as a string terminator. Always verify adjacent strings in `__const` are not part of a single larger key by examining raw bytes. The `0x1000036D5` entry `#yG5R(3` immediately following was the second half of the same key, not an independent string.

> [!tip]
> **Use Python binary inspection to recover keys that IDA splits across multiple strings.** When two `__const` strings sit at adjacent offsets with no gap, they're likely one contiguous value. Script: `data[idx:idx+32].hex()` gives the exact 32-byte hex representation that the room grader expects.

---

## Step 4 — MsgDown API (Q8)

`MsgDown` (`__Z7MsgDownP11_TRANS_INFO`) disassembly at `0x100001FA1` showed:

```asm
100001FCF    lea    rdi, [rbp+var_140]  ; destination buffer
100001FD6    mov    edx, 10Ch           ; 268 bytes (file path)
100001FDB    call   _memcpy             ; copy file path
100001FE0    lea    r14, [rbp+var_138]
100001FE7    lea    rsi, aRb            ; "rb" (read binary mode)
100001FEE    mov    rdi, r14            ; char* filename
100001FF1    call   _fopen              ; ← Q8 answer
100001FF6    test   rax, rax
100001FF9    jz     short loc_100002064 ; jump if fopen failed
100001FFB    mov    r12, rax            ; FILE* handle
...
100002047    call   _fread              ; read file contents
...
100002052    jnb    short loc_10000208A
100002054    mov    rdi, r15            ; void*
100002057    call   _free
10000205C    mov    rdi, r12            ; FILE*
10000205F    call   _fclose             ; close when done
```

**Q8 — API in MsgDown: `fopen`**

`MsgDown` opens the payload file with `fopen` in binary read mode (`"rb"`), reads its contents with `fread`, processes them, and closes with `fclose`. This is the standard C file I/O pattern for reading a binary payload from disk before processing or transmitting it.

> [!note]
> **`popen` and `fopen` serve different purposes in macOS malware.** `popen` (used in `MsgCmd`) opens a **process** and returns a file stream connected to its stdout — used for command execution and output capture. `fopen` (used in `MsgDown`) opens a **file** from the filesystem — used for reading payload files before exfiltration or execution. The question specifically asked about `MsgDown`, which reads a file, so the answer is `fopen` not `popen`.

---

## Backdoor Architecture

```
C2: rebelthumb.net/index.php (HTTP POST)

Message Dispatch:
  ┌─────────────────────────────────────────────────────┐
  │                   _TRANS_INFO struct                │
  └──────┬──────────┬──────────┬──────────┬─────────────┘
         │          │          │          │
      MsgDown    MsgUp      MsgRun     MsgCmd
         │          │          │          │
    Receive       Upload     Execute    Execute
    payload       data       payload    command
    from C2       to C2      on victim  via popen()
         │          │          │          │
      fopen()   SendPayload  [payload]  popen()
      fread()   CryptPayload  exec      stdout
      fclose()  SendPost              → C2

Encryption Pipeline:
  Data → Base64Encode → XEncoding (XOR, 32-byte key) → SendPost → C2
  C2  → RecvPayload → DecryptPayload (XOR reverse) → plaintext
```

---

## Encryption Key Extraction — Reusable Python

```python
import re

def extract_keys_from_macho(binary_path):
    with open(binary_path, 'rb') as f:
        data = f.read()

    # Find printable strings (standard strings extraction)
    strings = re.findall(b'[\x20-\x7e]{6,}', data)
    print("=== Strings ===")
    for s in strings:
        decoded = s.decode('ascii', errors='replace')
        if any(x in decoded.lower() for x in ['key', 'crypt', 'xor', 'secret']):
            print(repr(decoded))

    # Find any candidate near known strings
    # If you know an adjacent string, search for the full 32-byte block
    def find_key_near(marker_bytes, key_length=32):
        idx = data.find(marker_bytes)
        if idx == -1:
            return None
        print(f"\nMarker found at offset: {hex(idx)}")
        print(f"{key_length}-byte block at marker: {data[idx:idx+key_length].hex()}")
        print(f"{key_length} bytes before marker: {data[idx-key_length:idx].hex()}")
        return idx

    # Use a known adjacent string as anchor
    find_key_near(b'wLqfM')  # First part of key as seen in strings view
    
    # Search __const for aligned blocks with no null bytes (key candidates)
    print("\n=== Key candidates (32-byte blocks, no nulls) ===")
    for i in range(0x3000, 0x5000, 4):
        block = data[i:i+32]
        if len(block) == 32 and b'\x00' not in block:
            printable = all(0x20 <= b <= 0x7e for b in block)
            print(f"0x{i:x}: {block.hex()} {'(printable)' if printable else ''}")

extract_keys_from_macho('challenge')
```

---

## Detection Engineering

### YARA rule — rebelthumb.net macOS backdoor

```yara
rule MacOS_Backdoor_RebelThumb {
    meta:
        description = "Detects macOS backdoor communicating with rebelthumb.net"
        author = "Larry P"
        date = "2026-05-09"
        platform = "macOS"

    strings:
        $c2 = "rebelthumb.net" ascii
        $endpoint = "/index.php" ascii
        $msgdown = "__Z7MsgDownP11_TRANS_INFO" ascii
        $msgcmd = "__Z6MsgCmdP11_TRANS_INFO" ascii
        $xor_key = { 77 4c 71 66 4d 5d 25 77 54 78 60 7e 74 55 54 62
                     77 3e 52 5e 18 23 79 47 35 52 28 33 7f 43 3a 3b }
        $b64_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" ascii

    condition:
        uint32(0) == 0xFEEDFACF and  // Mach-O 64-bit magic
        ($c2 or $xor_key) and
        2 of ($msgdown, $msgcmd, $endpoint, $b64_alpha)
}
```

### Sigma rule — macOS C2 communication to rebelthumb.net

```yaml
title: macOS Backdoor C2 Communication — rebelthumb.net
id: <generate-uuid>
status: experimental
description: |
  Detects network connections to rebelthumb.net, the C2 server used
  by a macOS backdoor that exfiltrates files and executes remote commands.
author: Larry P
date: 2026-05-09
logsource:
  product: macos
  service: unified_logging
detection:
  selection:
    EventType: network_connection
    DestinationHostname|contains: 'rebelthumb.net'
  condition: selection
falsepositives:
  - None known
level: critical
tags:
  - attack.command_and_control
  - attack.t1071.001
  - attack.exfiltration
  - attack.t1041
```

---

## Hunting Queries — macOS Malware on Windows Analysis Host

### Python strings extraction (works on any platform)

```python
import re

def analyze_macho(path):
    with open(path, 'rb') as f:
        data = f.read()

    # Check Mach-O magic
    magic = int.from_bytes(data[:4], 'little')
    print(f"Magic: {hex(magic)}")
    if magic == 0xFEEDFACF:
        print("Mach-O 64-bit (little-endian)")
    elif magic == 0xCEFAEDFE:
        print("Mach-O 32-bit")

    # Extract strings
    strings = re.findall(b'[\x20-\x7e]{6,}', data)
    print(f"\nTotal strings: {len(strings)}")

    # Categorize
    categories = {
        'URLs/domains': [s for s in strings if b'http' in s or b'://' in s or b'.net' in s or b'.com' in s],
        'Functions': [s for s in strings if s.startswith(b'__Z') or s.startswith(b'_Z')],
        'ObjC methods': [s for s in strings if b':' in s and len(s) < 60],
        'Commands': [s for s in strings if any(x in s for x in [b'bash', b'sh ', b'/dev/', b'2>&1', b'>/dev/null'])],
        'Crypto': [s for s in strings if any(x in s for x in [b'AES', b'XOR', b'base64', b'crypt', b'key', b'encrypt'])],
    }

    for cat, matches in categories.items():
        if matches:
            print(f"\n=== {cat} ===")
            for m in matches[:10]:
                print(f"  {m.decode('ascii', errors='replace')}")

analyze_macho('challenge')
```

### C++ name demangling for macOS/Linux symbols

```python
import subprocess

mangled_names = [
    '__Z9XEncodingPhj',
    '__Z12CryptPayloadPhjS_Pj',
    '__Z11SendPayloadPhj',
    '__Z7MsgDownP11_TRANS_INFO',
]

for name in mangled_names:
    # On Linux/Mac: c++filt is available
    try:
        result = subprocess.run(['c++filt', name], capture_output=True, text=True)
        print(f"{name} → {result.stdout.strip()}")
    except:
        # Manual decode: __Z9XEncodingPhj
        # __Z = mangled, 9 = length of name, XEncoding, Ph = unsigned char*, j = unsigned int
        print(f"{name} (manual decode needed)")
```

### PowerShell — Windows equivalent for macOS malware strings

```powershell
# Generate strings output from Mach-O binary
python -c "
import re
with open(r'C:\path\to\macho_binary', 'rb') as f:
    data = f.read()
strings = re.findall(b'[\x20-\x7e]{6,}', data)
for s in strings:
    print(s.decode('ascii', errors='replace'))
" > strings_output.txt

# Search for C2 indicators
Select-String -Path strings_output.txt -Pattern "http|\.net|\.com|://|/index" | Select-Object -First 20

# Search for function names
Select-String -Path strings_output.txt -Pattern "^__Z|Msg|Send|Recv|Crypt|Payload" | Select-Object -First 20

# Search for crypto artifacts
Select-String -Path strings_output.txt -Pattern "AES|XOR|base64|ABCDEF" | Select-Object -First 10
```

---

## Key Concepts

**Mach-O binary analysis on Windows**
Mach-O (Mach Object) is Apple's executable format for macOS and iOS binaries. IDA Pro supports Mach-O natively on Windows — the disassembly, segment layout (`__TEXT`, `__DATA`, `__LINKEDIT`), and section parsing (`__cstring`, `__objc_methname`, `__const`, `__data`) all work correctly. The Python `re.findall(b'[\x20-\x7e]{4,}', data)` strings approach is format-agnostic and works identically on PE, ELF, and Mach-O binaries.

**Objective-C method name sections as analysis shortcuts**
Mach-O binaries using the Objective-C runtime store every method selector (method name) in the `__objc_methname` section as null-terminated ASCII strings. These are loaded at runtime for `objc_msgSend` dispatch. For malware analysis, this section is a cheat sheet — `setHTTPMethod:`, `setHTTPBody:`, `dataTaskWithRequest:completionHandler:` tell you the networking stack; `popen`, `fopen` tell you system interaction. Reading `__objc_methname` before any disassembly often answers 50% of analysis questions.

**XOR key splitting by non-printable bytes**
String extraction tools use printable ASCII range (0x20-0x7E) as the boundary condition. A 32-byte XOR key containing non-printable bytes (like `0x18`) will be split into multiple apparent strings at each non-printable byte. The two strings `wLqfM]%wTx\`~tUTbw>R^` and `#yG5R(3` appeared separate but were one 32-byte key at `0x36D0`. Always verify by reading raw bytes: `data[offset:offset+32].hex()`. When two `__const` strings sit at adjacent file offsets with no gap, they're likely one contiguous value that the extractor split.

**`popen` vs `fopen` in macOS malware**
`popen(command, "r")` executes a shell command and returns a FILE* pipe to read its stdout — used for command execution with output capture. `fopen(path, "rb")` opens a file from the filesystem — used for reading stored payloads or data. Both return FILE* handles but serve fundamentally different purposes. `MsgCmd` uses `popen` for remote command execution; `MsgDown` uses `fopen` for payload file reading. Distinguishing them requires looking at which specific function contains the call.

**C++ name mangling for function identification**
C++ compilers encode function signatures into symbol names via name mangling. The Itanium ABI (used by GCC and Clang on macOS/Linux) encodes: `__Z` prefix + name length + name + parameter type codes. `PhPj` = `unsigned char*` + `unsigned int*`. `P11_TRANS_INFO` = pointer to struct with 11-char name `_TRANS_INFO`. Recognizing this encoding allows reading function signatures directly from the symbol table without decompilation.

---

## Calibration Notes

**Q5 (XOR key) required multiple attempts:**

| Attempt | Value | Result |
|---|---|---|
| `23794735522833` | Short string `#yG5R(3` in hex (7 bytes) | Wrong |
| `774c71664d5d25775478607e74555462773e525e` | Long string in hex (20 bytes) | Wrong (closer) |
| `774c71664d5d25775478607e74555462773e525e18237947355228337f433a3b` | Full 32-byte block (both strings combined + 2 extra bytes) | Correct |

**Lesson:** The format hint (64 asterisks = 64 hex chars = 32 bytes) should have immediately told us neither of the extracted strings was right. The room wanted the full 32-byte block, which required reading raw bytes from the binary rather than relying on strings extraction. When the format hint gives a character count, use it to calculate the expected key length before searching.

**Q8 required distinguishing `popen` from `fopen`:**
`popen` was visible in the imports and used in `MsgCmd`. `fopen` appeared in the `MsgDown` disassembly. The question was specifically about `MsgDown` — requiring actual function-level analysis rather than binary-level import scanning.

---

## Lessons Learned

1. **Read the answer format character count before searching.** 64 asterisks = 32-byte hex key. Neither 7-byte nor 20-byte candidate matched. Use the format hint to calculate expected key length first.

2. **Adjacent strings in `__const` with no gap are often one contiguous value split by non-printable bytes.** Two strings at consecutive offsets in IDA's strings view may be one XOR key separated by a non-printable byte that the extractor treated as a terminator. Verify with raw byte inspection.

3. **`__objc_methname` answers HTTP method questions without disassembly.** `setHTTPBody:` + `Content-Length` + `application/x-www-form-urlencoded` = POST. No need to find the `setHTTPMethod:` argument.

4. **C++ mangled symbol names reveal complete function signatures.** `__Z11SendPayloadPhj` = `SendPayload(uchar*, uint)`. The names alone — `MsgCmd`, `MsgRun`, `MsgDown`, `MsgUp` — describe the backdoor's full capability set without decompiling a single function.

5. **macOS malware analysis on Windows is fully viable statically.** IDA Pro + Python strings extraction on Windows produces the same results as a native macOS analysis environment for static analysis. Execution-based analysis requires macOS, but static analysis does not.

6. **Python binary inspection is faster than IDA navigation for key recovery.** `data[idx:idx+32].hex()` with a known adjacent marker recovers XOR keys in seconds. Navigate IDA for function-level questions; use Python for byte-level data extraction.

7. **Distinguish `popen` from `fopen` at the function level, not binary level.** Both appeared in the binary. The question asked which was in `MsgDown` specifically — requiring function-level disassembly review, not just import listing.

---

## Tools Used

| Tool | Purpose |
|---|---|
| **IDA Pro** | Mach-O disassembly, function identification, cross-references |
| **Python 3** (Windows) | Strings extraction, binary byte inspection, key recovery |
| **PowerShell** | Targeted string searches on extracted output |

---

*LetsDefend — Mac Backdoor | Verdict: Malicious — macOS backdoor with C2 at rebelthumb.net, XOR-encrypted POST exfiltration, remote command execution*
