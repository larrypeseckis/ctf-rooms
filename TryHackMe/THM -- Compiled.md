---
tags:
  - CTF
  - TryHackMe
  - writeup
  - reverse-engineering
  - ghidra
  - binary-analysis
  - decompilation
  - c
difficulty: Easy
platform: TryHackMe
date: 2026-04-03
status: Pwned ✅
flags:
  flag: "DoYouEven_init"
---

# Compiled — TryHackMe

---

## Summary

An introductory reverse engineering challenge. A downloadable ELF 64-bit binary prompts for a password. Running `strings` reveals partial hints ("Password", "DoYouEven", "CTF") but not the complete answer. Decompiling the binary with Ghidra reveals the `main()` function uses `scanf("DoYouEven%sCTF", local_28)` to parse input, then compares the captured substring against `"_init"` via `strcmp()`. Reconstructing the expected input from the format string and comparison yields the password: `DoYouEven_init`.

---

## Flags

| Question | Answer |
|----------|--------|
| Password | `DoYouEven_init` |

---

## Step 1 — File Identification

Download the task file and identify its type:

```bash
file Compiled.Compiled
# ELF 64-bit LSB pie executable, x86-64, dynamically linked
```

Make it executable and run it:

```bash
chmod +x Compiled.Compiled
./Compiled.Compiled
# Password: test
# Try again!
```

The binary prompts for a password and validates input.

---

## Step 2 — Static Analysis with strings

```bash
strings Compiled.Compiled
```

Relevant output includes:
```
Password:
DoYouEven%sCTF
__dso_handle
_init
Correct!
Try again!
```

The format string `DoYouEven%sCTF` and the value `_init` are visible, but understanding how they fit together requires decompilation.

> [!note] **"Strings can only help you so far"**
> The room description explicitly warns that strings alone won't solve this. The format string `DoYouEven%sCTF` hints at the structure, but the scanf parsing logic needs Ghidra to understand fully.

---

## Step 3 — Decompilation with Ghidra

Open the binary in Ghidra and navigate to the `main()` function. The decompiled C code reveals:

```c
undefined8 main(void) {
    int iVar1;
    char local_28[32];

    fwrite("Password: ", 1, 10, stdout);
    __isoc99_scanf("DoYouEven%sCTF", local_28);

    iVar1 = strcmp(local_28, "__dso_handle");
    if ((-1 < iVar1) && (iVar1 = strcmp(local_28, "__dso_handle"), iVar1 < 1)) {
        printf("Try again!");
        return 0;
    }

    iVar1 = strcmp(local_28, "_init");
    if (iVar1 == 0) {
        printf("Correct!");
    } else {
        printf("Try again!");
    }
    return 0;
}
```

### Analysis

1. `scanf("DoYouEven%sCTF", local_28)` — expects input matching the pattern `DoYouEven<string>CTF`, capturing the middle portion into `local_28`
2. First `strcmp` checks if the captured string equals `"__dso_handle"` — if so, prints "Try again!" (a decoy/filter)
3. Second `strcmp` checks if the captured string equals `"_init"` — if so, prints "Correct!"
4. The expected input is therefore: `DoYouEven` + `_init` = **`DoYouEven_init`**

---

## Step 4 — Validating the Password

```bash
./Compiled.Compiled
# Password: DoYouEven_init
# Correct! Enjoy Decompiling! (--;)
```

---

## Attack Chain Summary

```
Download ELF binary → strings reveals partial hints
  → Ghidra decompilation → main() function
  → scanf format: "DoYouEven%sCTF" → captures middle substring
  → strcmp against "_init" → Correct!
  → Password: DoYouEven_init
```

---

## Key Concepts

**Reverse Engineering with Ghidra**

Ghidra is the NSA's open-source software reverse engineering framework. Its decompiler converts compiled machine code back into approximate C source, making binary analysis accessible without reading raw assembly. For password-checking binaries, the standard approach is: load the binary → find `main()` → locate the comparison logic (`strcmp`, `memcmp`, conditional jumps) → reconstruct the expected input. Ghidra's decompiler output isn't perfect C, but it's usually close enough to understand the control flow.

**scanf Format String Parsing**

The `scanf` family of functions uses format strings to parse input. `"DoYouEven%sCTF"` means: match the literal string "DoYouEven", capture a whitespace-delimited string into the argument, then match the literal "CTF". The captured portion is what gets compared by `strcmp`. Understanding how format strings decompose input is critical for reverse engineering binaries that validate structured input (passwords, serial keys, license codes).

**Decoy Comparisons in Binaries**

The `__dso_handle` comparison is a decoy. The binary first checks if the captured string matches a DSO (Dynamic Shared Object) handle name, and rejects it. This is either intentional misdirection or an artifact of the compilation. In CTF binaries, always trace the full control flow rather than stopping at the first comparison you find.

---

## Lessons Learned

1. **When strings gives you pieces, Ghidra gives you the puzzle.** Static analysis with `strings` reveals fragments (format strings, comparison targets), but only decompilation shows how those pieces connect through scanf parsing, strcmp logic, and control flow.

2. **scanf format strings define input structure.** In reverse engineering, the scanf format string tells you exactly what shape the input must take. `"DoYouEven%sCTF"` means the password starts with "DoYouEven" and the variable portion is what gets validated.

3. **Trace the full function before guessing.** The `__dso_handle` decoy comparison could waste time if you assume it's the password target. Reading the entire decompiled function reveals the real check (`_init`) comes after the filter.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| `file` | Binary type identification |
| `strings` | Static string extraction |
| Ghidra | Decompilation and reverse engineering |

---

*TryHackMe — Compiled | Pwned*
