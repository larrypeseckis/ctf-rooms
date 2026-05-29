---
tags:
  - CTF
  - TryHackMe
  - writeup
  - reverse-engineering
  - elf
  - ghidra
  - radare2
  - hex-editing
  - anti-reversing
  - little-endian
difficulty: Easy
platform: TryHackMe
date: 2026-04-03
status: Pwned ✅
flags:
  flag: "THM{2@@25$gfsT&@L}"
---

# 0x41haz — TryHackMe

---

## Summary

Reverse engineering challenge with an anti-analysis trick. The downloaded ELF binary has its header byte modified (EI_DATA set to `0x02`/MSB instead of `0x01`/LSB), causing `file`, Ghidra, and execution to fail with "unknown arch 0x3e00." Patching the 6th byte from `0x02` to `0x01` fixes the binary. Analysis in Ghidra or radare2 reveals a hardcoded password stored as hex values on the stack, compared character-by-character against user input. Converting the hex values from little-endian to ASCII yields the password.

---

## Flags

| Question | Answer |
|----------|--------|
| What's the password? | `THM{2@@25$gfsT&@L}` |

---

## Step 1 — Initial Analysis and Anti-Reversing Bypass

```bash
file 0x41haz.0x41haz
# ELF 64-bit MSB *unknown arch 0x3e00* (SYSV)
```

The binary is identified as MSB (Most Significant Byte / big-endian) with an unknown architecture. This is an anti-reversing trick: the EI_DATA field in the ELF header (byte offset 5) has been changed from `0x01` (little-endian) to `0x02` (big-endian). Since the binary is actually x86-64 (which is little-endian), this breaks all analysis tools.

### Patching the ELF Header

Using a hex editor (hexedit, hexeditor, or an online tool like hexed.it):

```bash
hexedit 0x41haz.0x41haz
```

Navigate to offset `0x05` (the 6th byte). Change `02` to `01`:

```
Before: 7F 45 4C 46 02 02 01 00 ...
After:  7F 45 4C 46 02 01 01 00 ...
                      ^^ changed
```

Save and verify:

```bash
file 0x41haz.0x41haz
# ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked
```

> [!tip] **ELF Header Byte 5 (EI_DATA) Controls Endianness**
> `0x01` = ELFDATA2LSB (little-endian, standard for x86). `0x02` = ELFDATA2MSB (big-endian, used by PowerPC/SPARC). Flipping this byte is a cheap anti-analysis trick that breaks tools but is trivially reversible.

---

## Step 2 — Static Analysis

### Using radare2

```bash
r2 0x41haz
> aaa          # analyze all
> s main       # seek to main
> pdf          # print disassembly of function
```

### Using Ghidra

Import the patched binary (select x86-64/GCC architecture). Navigate to the main function. The decompiled pseudocode reveals:

```c
int main(void) {
    char *s;
    int64_t var_1eh;
    int64_t var_16h;
    int64_t var_12h;

    // Password stored as hex values on the stack
    var_1eh = 0x6667243532404032;   // "2@@25$gf" (reversed)
    var_16h = 0x40265473;           // "sT&@" (reversed)
    var_12h = 0x4c;                 // "L"

    puts("Tell Me the Password :");
    gets(&s);

    if (strlen(&s) != 0xd) {        // Length must be 13
        puts("Is it correct , I don't think so.");
        exit(0);
    }

    // Character-by-character comparison
    for (int i = 0; i < strlen(&s); i++) {
        if (s[i] != password[i]) {
            puts("Nope");
            exit(0);
        }
    }
    puts("Well Done !!");
}
```

---

## Step 3 — Extracting the Password

The hex values on the stack are stored in little-endian format. Convert each value by reversing byte order:

```
0x6667243532404032 → bytes: 32 40 40 35 24 67 66 → reversed: 2 @ @ 2 5 $ g f
                                                     ASCII: "2@@25$gf"

0x40265473         → bytes: 73 54 26 40           → reversed: s T & @
                                                     ASCII: "sT&@"

0x4c               → byte:  4c                    → ASCII: "L"
```

Concatenate: `2@@25$gfsT&@L` (13 characters, matching the length check).

```bash
./0x41haz
# Tell Me the Password :
# 2@@25$gfsT&@L
# Well Done !!
```

**Password/Flag:** `THM{2@@25$gfsT&@L}`

---

## Attack Chain Summary

```
Download binary → file shows "MSB unknown arch 0x3e00"
  → Hex edit: patch byte 5 from 0x02 → 0x01 (fix endianness)
  → file now shows "LSB pie executable x86-64"
  → Ghidra/radare2: decompile main()
  → Hex values on stack: 0x6667243532404032, 0x40265473, 0x4c
  → Little-endian → ASCII: 2@@25$gfsT&@L
  → Password = flag: THM{2@@25$gfsT&@L}
```

---

## Key Concepts

**ELF Header Anti-Analysis**

The ELF (Executable and Linkable Format) header contains metadata that tools use to parse the binary. The EI_DATA byte (offset 5) specifies endianness. Flipping it from LSB to MSB makes the binary appear to be a big-endian architecture, which confuses x86 analysis tools. This is a trivial anti-reversing measure that takes seconds to identify and fix, but it stops automated analysis pipelines and casual investigators who don't understand ELF structure.

**Little-Endian Byte Ordering**

x86 and x86-64 architectures store multi-byte values in little-endian format: the least significant byte is stored at the lowest memory address. When reading hex values from a disassembler, the bytes must be reversed to reconstruct the original string. For example, `0x40265473` in memory is stored as bytes `73 54 26 40`, which reads as ASCII `sT&@`. Understanding endianness is fundamental to all binary analysis and reverse engineering.

**Hardcoded Credentials in Binaries**

Storing passwords as hex constants in compiled code provides no security. Even with the anti-reversing trick, the password is trivially extractable via static analysis. Strings, hex dumps, and decompilers all reveal the password. Secure password validation requires hashing (bcrypt, scrypt, argon2) with comparison against stored hashes, never against plaintext or encoded values in the binary.

---

## Lessons Learned

1. **Anti-reversing tricks in ELF headers are speed bumps, not walls.** Changing EI_DATA from 0x01 to 0x02 breaks tools but is identifiable and fixable in under a minute. Real anti-reversing requires obfuscation, packing, and runtime checks, not header manipulation.

2. **Always check the ELF header when `file` reports unexpected architecture.** If a binary claims to be MSB/big-endian but was clearly compiled for x86, the header has been tampered with. Compare byte 5 against the expected value for the target architecture.

3. **Little-endian byte ordering must become second nature.** Every hex value in x86 disassembly must be mentally reversed to read correctly. This applies to stack values, register contents, and memory dumps. Tools like CyberChef and `xxd -r` automate the conversion.

4. **`strings` provides partial intelligence even on tampered binaries.** Running `strings` on the unpatched binary reveals fragments of the password (`2@@25$gfH`, `sT&@f`) alongside function names and error messages, providing reconnaissance even before patching the header.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| `file` | Binary identification (revealed anti-analysis) |
| `hexedit` / hexed.it | ELF header patching (byte 5: 0x02 → 0x01) |
| Ghidra | Static analysis / decompilation |
| radare2 | Disassembly and analysis |
| `strings` | Initial string extraction |
| `xxd` | Hex-to-ASCII conversion |

---

*TryHackMe — 0x41haz | Pwned*
