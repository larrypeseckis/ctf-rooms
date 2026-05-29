---
tags:
  - CTF
  - TryHackMe
  - writeup
  - reverse-engineering
  - java
  - jvm
  - bytecode-analysis
  - javap
  - binscure
  - obfuscation
  - anti-virtualization
  - xor-encryption
  - zip-forensics
  - stack-trace-key
  - class-file-analysis
difficulty: Hard
platform: TryHackMe
date: 2026-05-11
status: Pwned ✅
flags:
  task2_q3: "2"
  task3: yxvF2ho95ANJVCX
  task4: aSc2mRT7C6fKql6RD
  task5: TsVwBSiA2IDqClTtWg6D6p5cM3k
---

# JVM Reverse Engineering — TryHackMe

## Summary

A four-task JVM bytecode reverse engineering challenge, progressing from trivial class file attribute inspection through increasingly sophisticated obfuscation layers. Tasks 2-4 used standard `.class` files with Binscure obfuscation applying XOR-based string encryption. Task 5 was a heavily obfuscated JAR with: duplicate ZIP entries with intentionally bad CRCs, data descriptor flags hiding file sizes, anti-virtualization field checks, Binscure's state-machine control flow, and XOR keys derived from live stack trace inspection. All tasks were solved via static analysis — `javap`, Python bytecode emulation, and raw binary ZIP parsing. No execution required.

---

## Tools Used

| Tool | Purpose |
|---|---|
| `javap -verbose -p` | JVM bytecode disassembly — primary analysis tool |
| Python3 `struct`, `zlib`, `re` | Raw ZIP parsing, byte extraction, XOR emulation |
| Python3 `zipfile` | Initial ZIP inspection (CRC issues exposed) |

---

## Task 2 — Class File Basics

**File:** `Main_1584042869908.class`

```bash
javap -verbose Main_1584042869908.class
```

### Q1 — Source File

```
SourceFile: "SecretSourceFile.java"
```

Visible at both the `SourceFile:` attribute at the end of javap output and in constant pool entry `#14 = Utf8 SecretSourceFile.java`.

**Answer: `SecretSourceFile.java`**

### Q2 — Super Class (Internal Format)

```
super_class: #6  // java/lang/Object
```

**Answer: `java/lang/Object`**

### Q3 — Local Variable Slot 1 at Return

Bytecode from `main()`:
```
0: iconst_0    ← push 0
1: istore_1    ← slot 1 = 0
...
10: iinc 1, 2  ← slot 1 += 2  → slot 1 = 2
13: return
```

`iinc 1, 2` increments local variable at slot 1 by 2. Started at 0 (from `iconst_0` + `istore_1`), ended at 2 at return.

**Answer: `2`**

> [!note]
> **`iinc slot, constant` is an in-place increment — it does NOT push to the stack.** It directly modifies the local variable table slot. Easy to miss when scanning for the final value of a variable at return.

---

## Task 3 — Password in Constant Pool

**File:** `PasswordProtectedApplication_1584043806242.class`

```bash
javap -verbose PasswordProtectedApplication_1584043806242.class
```

The password was directly visible in the constant pool:
```
#2 = String #22  // yxvF2ho95ANJVCX
```

Confirmed by bytecode at offset 11:
```
11: ldc #2  // String yxvF2ho95ANJVCX
13: invokevirtual String.equals:(Ljava/lang/Object;)Z
```

The string is loaded and passed directly to `String.equals()` — zero obfuscation.

**Answer: `yxvF2ho95ANJVCX`**

> [!tip]
> **For password-checking Java programs, check the constant pool first.** String constants used in `equals()` comparisons are stored verbatim in the constant pool as `Utf8` entries referenced by `String` entries. Grep the javap output for `// String` annotations on constant pool entries.

---

## Task 4 — XOR Obfuscated String

**File:** `BasicStringObfuscation_1584044464985.class`

The password string was not directly present — it was XOR-encrypted. The `xor()` method applied a rolling XOR key.

### Analysis

Constant pool showed the stored (encrypted) string:
```
#33 = Utf8  aRa2lPT6A6gIqm4RE
```

The `xor()` function bytecode:
```
// For each char at index i:
33: iload_3    ← push i
34: iconst_3   ← push 3
35: irem       ← i % 3 = key selector
30: ixor       ← char XOR (i % 3)
```

XOR key cycles: `[0, 1, 2, 0, 1, 2, ...]` (index mod 3)

The program computes `xor("aRa2lPT6A6gIqm4RE")` and compares to user input. So the password is `xor("aRa2lPT6A6gIqm4RE")`.

### Decryption

```python
s = "aRa2lPT6A6gIqm4RE"
password = ""
for i, c in enumerate(s):
    password += chr(ord(c) ^ (i % 3))
# Result: aSc2mRT7C6fKql6RD
```

| i | char | key (i%3) | result |
|---|------|-----------|--------|
| 0 | a(97) | 0 | a(97) |
| 1 | R(82) | 1 | S(83) |
| 2 | a(97) | 2 | c(99) |
| 3 | 2(50) | 0 | 2(50) |
| ... | | | |

**Answer: `aSc2mRT7C6fKql6RD`**

> [!note]
> **XOR is self-inverse: `decrypt(encrypt(x)) = x`.** When the program computes `xor(stored_string)` and compares to input, the password IS `xor(stored_string)`. Apply the same function to the stored value to get the plaintext — no separate decryption step needed.

---

## Task 5 — Full Binscure Obfuscation + Anti-Virt + Malformed ZIP

**File:** JAR/ZIP containing `0.class`, `1.class`, `c.class` (plus `a.class` referenced but absent)

This was the hardest task. Multiple layers required sequential analysis.

### Layer 1: Malformed ZIP Extraction

The ZIP had several anti-analysis features:

```
unzip -l final.jar output:
  - 4 pages of 'P' characters prepended
  - Three entries named '0.class' (sizes: 1, 0, 4278 bytes)
  - Two entries named '1.class' (sizes: 1, 0, 3029 bytes)
  - All class files had CRC = 0xdeadbeef (intentionally corrupt)
  - Flag 0x0808 set: data descriptor after file data, sizes in headers = 0
```

**Key trick:** The JVM loads the **last** occurrence of duplicate filenames. Python's `zipfile` loads the **first** (and fails on bad CRC). Solution: raw binary parsing.

```python
import struct, zlib, re

with open('final.jar', 'rb') as f:
    data = f.read()

# Find data descriptors (PK\x07\x08) - actual sizes stored here, not in headers
dd_offsets = [m.start() for m in re.finditer(b'PK\x07\x08', data)]

# Find local file headers (PK\x03\x04)
lh_offsets = [m.start() for m in re.finditer(b'PK\x03\x04', data)]

# For each header, find next data descriptor to get actual sizes
for lh in lh_offsets:
    fname_len = struct.unpack_from('<H', data, lh+26)[0]
    extra_len = struct.unpack_from('<H', data, lh+28)[0]
    fname = data[lh+30:lh+30+fname_len].decode('utf-8', errors='replace')
    data_start = lh + 30 + fname_len + extra_len
    
    next_dd = next((dd for dd in dd_offsets if dd > data_start), None)
    if next_dd:
        crc, comp_size, uncomp_size = struct.unpack_from('<III', data, next_dd+4)
        if fname.endswith('.class') and uncomp_size > 100:
            file_data = data[data_start:data_start+comp_size]
            decompressed = zlib.decompress(file_data, -15)  # -15 = raw deflate
            with open(f'real_{fname}', 'wb') as out:
                out.write(decompressed)
```

This extracted the real class files:
- `0.class` (4278 bytes) — main class with `main()` and `c()` methods
- `1.class` (3029 bytes) — string decryption helper `a(int, int)`
- `c.class` (339 bytes) — integer constants / anti-virt flags

> [!warning]
> **Python's `zipfile` module fails on intentionally bad CRCs and flag 0x0808 (data descriptor mode) requires reading sizes from data descriptors, not local headers.** For malformed JARs, parse the binary directly: find `PK\x03\x04` (local header), then find the next `PK\x07\x08` (data descriptor) to get actual compressed/uncompressed sizes.

> [!note]
> **Duplicate ZIP entries exploit tool vs JVM behavior differences.** Java's `ZipInputStream` reads sequentially and processes all entries — last one wins for duplicate names. Most extraction tools read the central directory and take the first match. Using this asymmetry, the attacker puts decoy 1-byte and 0-byte files first, then the real class file last. Only raw sequential parsing reveals the real content.

### Layer 2: Anti-Virtualization Field Analysis

`c.class` stores five integer fields used as control flow flags:

```
// c.class static initializer (runtime values after a.a() fixes them):
c."3" = 1 → expected 0 for legitimate execution (a.a() resets to 0)
c."2" = 1 → expected 0 for legitimate execution (a.a() resets to 0)
c."1" = -1
c."0" = -1
c.c   = -1
```

The `a.class` (missing from JAR) is the anti-virtualization check. It sets `c."2"` and `c."3"` to 0 if running in a legitimate JVM environment. Since `a.class` is absent, static analysis must assume the legitimate execution state:
- `c."2" = 0`, `c."3" = 0`, `c."0" = -1`, `c."1" = -1`, `c.c = -1`

With these values, the `ifeq` checks pass and the legitimate code paths execute.

> [!important]
> **When `a.class` is missing, determine the legitimate field values by tracing which path the code SHOULD take.** Find every `getstatic c.X / ifeq` pattern and determine which branch reaches real functionality vs. which throws exceptions. The legitimate values are whatever makes the real code path execute.

### Layer 3: Binscure State Machine Deobfuscation

Binscure uses a state machine pattern where a `lookupswitch` dispatches execution based on a state variable (`istore_2 / iload_2`). The obfuscated flow for `1.a()`:

```
state 0 → check cache (a[param0*2+1])
state 2 → get current thread
state 3 → get stack trace
state 4 → getClassName() at index 2 → hashCode() → local6
state 5 → getMethodName() at index 2 → hashCode() → local7
state 7 → load encrypted string a[param0*2] → toCharArray()
state 8 → initialize loop counter
[loop] → XOR decrypt each character
state 1 → create new String from decrypted chars, cache and return
```

The XOR key for each character at index `i` depends on `i % 5`:

| i % 5 | XOR Key |
|-------|---------|
| 0 | `4` |
| 1 | `param1` (77) |
| 2 | `local6` = `className.hashCode()` |
| 3 | `local7` = `methodName.hashCode()` |
| 4 | `local7 - local6` |

Stack trace at index 2 when `1.a()` is called from `0.main()`:
- `className = "0"` → `hashCode() = 48`
- `methodName = "main"` → `hashCode() = 3343801`

### Layer 4: 0.c() Second Decryption Layer

The `0.c()` method applies a second XOR pass. The key XOR computation in the loop body:

```
// At bytecode 324-341 (with c.c = -1):
iload_3                  ← push i
ldc2_w 1179030533l / l2i
ldc 1179030529
ixor                     → 1179030533 XOR 1179030529 = 4
iand                     → i AND 4
ldc2_w -345955462l / l2i
ldc -345955463
ixor                     → -345955462 XOR -345955463 = 3  ← CRITICAL: equals 3, not 1
ixor                     → char_val XOR ((i AND 4) XOR 3)
```

**Critical calibration:** `-345955462 XOR -345955463 = 3`, NOT 1. These differ by 1 (consecutive integers), but XOR of consecutive integers is NOT always 1 — it depends on the binary representation. When `-345955463` is even (last bit 0), the carry chain propagates, making the XOR value 3 not 1.

XOR key pattern for `0.c()`:
- i = 0,1,2,3: `(0 AND 4) XOR 3 = 3`
- i = 4,5,6,7: `(4 AND 4) XOR 3 = 7`
- i = 8,9,10,11: `3` again
- Pattern: `3,3,3,3,7,7,7,7,3,3,3,3,7,7,7,7,...`

### Full Decryption

Encrypted string at `a[2]` (for `1.a(1, 77)`):
```
Raw UTF-8: b'S=e\xd7\x8d\xd7\x8cP#v\xd6\x88\xd7\x83C?t\xd7\x92\xd7\x9aw\x19T\xd6\x8c\xd7\x8e5:\x02\xd7\x9d\xd7\x874%'
```

```python
def java_hashcode(s):
    h = 0
    for c in s:
        h = (31 * h + ord(c)) & 0xFFFFFFFF
    if h >= 0x80000000:
        h -= 0x100000000
    return h

class_hash  = java_hashcode("0")     # = 48
method_hash = java_hashcode("main")  # = 3343801

raw = b'S=e\xd7\x8d\xd7\x8cP#v\xd6\x88\xd7\x83C?t\xd7\x92\xd7\x9aw\x19T\xd6\x8c\xd7\x8e5:\x02\xd7\x9d\xd7\x874%'
s = raw.decode('utf-8')  # 27 chars

# Step 1: 1.a(1, 77) decryption
xor_keys = [4, 77, class_hash, method_hash, method_hash - class_hash]
step1 = [chr((ord(c) ^ xor_keys[i % 5]) & 0xFFFF) for i, c in enumerate(s)]
step1_str = ''.join(step1)
# → 'WpUtETnF1JGrDkSsTd5G1w2dN0h'

# Step 2: 0.c() decryption — key is (i AND 4) XOR 3
step2 = [chr((ord(c) ^ ((i & 4) ^ 3)) & 0xFFFF) for i, c in enumerate(step1_str)]
password = ''.join(step2)
# → 'TsVwBSiA2IDqClTtWg6D6p5cM3k'
```

**Verification — other strings decrypt to expected messages:**
- `a[4]` with param1=19: → `"Correct!"` ✓ (the success message)
- `a[6]` with param1=95: → `"Incorrect"` ✓ (the failure message)

**Answer: `TsVwBSiA2IDqClTtWg6D6p5cM3k`**

---

## Key Concepts

**Java String hashCode() as a cryptographic key**
Binscure's stack trace key derivation uses `Thread.currentThread().getStackTrace()[2].getClassName().hashCode()` and `.getMethodName().hashCode()` as XOR keys. These values are deterministic (Java's `String.hashCode()` is specified: `s[0]*31^(n-1) + s[1]*31^(n-2) + ... + s[n-1]`) and depend on the caller's class and method name. For static analysis: compute Java hashCode in Python, apply the standard formula with 31 as the multiplier, truncate to signed 32-bit.

**XOR of consecutive integers — beware carry chains**
`n XOR (n-1)` is NOT always 1. If `n` ends in binary `...10`, then `n-1` ends in `...01`, and their XOR = `...11` = 3. If `n` ends in `...100`, `n-1` ends in `...011`, XOR = `...111` = 7. The XOR value is `2^k - 1` where `k` is the number of trailing zeros in `n`. Always compute XOR values programmatically rather than assuming they equal 1 for consecutive integers.

**Binscure state machine pattern**
Binscure replaces normal control flow with a state dispatcher: a single `lookupswitch` on a state variable (`local2`) that jumps to numbered code blocks, each ending with `istore_2 / goto dispatcher`. The apparent spaghetti bytecode resolves to a linear sequence: state 0→2→3→4→5→7→8→[loop]→1. Fake exception handlers (catching `java/lang/YourMum` — a nonexistent class) act as dead code to confuse decompilers. Ignore exception table entries referencing nonexistent classes.

**Data descriptor ZIP flag (0x0808)**
When bit 3 of the ZIP local file header flags field is set (`0x0008`), file sizes and CRC are stored in a data descriptor AFTER the file data (`PK\x07\x08` signature), not in the local header (where they appear as 0). Python's `zipfile` module doesn't handle this correctly when combined with bad CRCs in the central directory. Raw binary parsing using `struct.unpack_from` on the local headers and `re.finditer` for data descriptor signatures is the reliable approach.

**Duplicate ZIP entries as a deception layer**
The ZIP format allows multiple entries with the same filename. Java's `ZipInputStream` processes entries sequentially (last write wins for duplicate names). Most extraction tools and `zipfile` use the central directory (which can point to any occurrence). By placing 1-byte and 0-byte decoys first and the real 4278-byte class file last, the attacker ensures extraction tools get useless data while the JVM gets the real class.

---

## Calibration Notes

**Task 5 — 0.c() XOR key was initially wrong:**

| Attempt | Key formula | Password | Result |
|---|---|---|---|
| 1 | `(i AND 2)` (copied from Task 4) | `YafLa7T4m06e1c5R73wkEo4692G` | Wrong |
| 2 | `(i AND 4) XOR 1` (assumed ldc XOR = 1) | `VqTu@QkC0KFsAnVvUe4F4r7aO1i` | Wrong |
| 3 | `(i AND 4) XOR 3` (computed correctly) | `TsVwBSiA2IDqClTtWg6D6p5cM3k` | Correct ✓ |

The error was assuming `-345955462 XOR -345955463 = 1`. The correct value is 3 because `-345955463` is even (last bit 0), so XOR with the next integer `-345955462` (last bit 1) propagates — the low bits are `...10` XOR `...11 = ...01`? No: `-345955463` is odd (trailing 1 in two's complement because 345955463 is odd), and `-345955462` is even... Actually the sign doesn't determine parity in two's complement — only the actual last bit does. The moral: **always compute XOR values programmatically**.

---

## Lessons Learned

1. **Use Python to verify every XOR constant before trusting manual analysis.** The difference between correct and incorrect answers was a single XOR: `-345955462 XOR -345955463 = 3` not `1`. Manual assumptions about "consecutive integers XOR to 1" fail when there's a carry chain.

2. **When `zipfile` raises `BadZipFile: Bad CRC-32`, parse the binary directly.** The anti-analysis technique of setting CRC = 0xdeadbeef with flag 0x0808 breaks every standard ZIP library. Raw parsing with `struct.unpack_from` and finding `PK\x07\x08` data descriptors is the only reliable path.

3. **Verify decryption logic against known-plaintext strings first.** The `a[4]` and `a[6]` strings decrypt to `"Correct!"` and `"Incorrect"` — testing against these confirmed the decryption keys before applying them to the actual password string.

4. **Binscure's fake exception handlers reference `java/lang/YourMum`.** This is intentional dead code. Any exception table entry catching a nonexistent class is pure noise — skip it entirely.

5. **The legitimate field values for anti-virt checks are determined by which path reaches real code.** Work backwards from the `equals()` comparison: trace which branch leads there and which leads to `athrow null`. The legitimate values are whatever enables the path to `equals()`.

6. **Java's `String.hashCode()` formula is deterministic and standard.** The formula `h = 31*h + char` (accumulated as unsigned 32-bit, then sign-extended) is specified in the Java Language Specification. Implement it once in Python and reuse across all Binscure-obfuscated samples.

---

*TryHackMe — JVM Reverse Engineering | Pwned ✅*
