---
tags:
  - CTF
  - TryHackMe
  - writeup
  - game-hacking
  - godot
  - reverse-engineering
  - strings
difficulty: Easy
platform: TryHackMe
date: 2026-03-25
status: Pwned ✅
flags:
  flag: THM{I_CAN_READ_IT_ALL}
---

# The Game — TryHackMe

## Summary
"Cipher has gone dark, but intel reveals he's hiding critical secrets inside Tetris. Hack it and uncover the encrypted data buried in its code."

A Tetris clone called **Tetrix.exe** is provided. The game UI displays a hint: **"SCORE MORE THAN 999999"** — implying the flag is gated behind an impossible score condition.

---

## Flags

| # | Question | Flag |
|---|---|---|
| 1 | What is the hidden flag? | `THM{I_CAN_READ_IT_ALL}` |

---

## Attack Path

### Step 1 — Drop the binary into Kali and run strings

No setup required. `strings` extracts all printable ASCII sequences from the binary. Since the flag was embedded in plaintext inside the compiled executable, it was immediately visible.

```bash
strings Tetrix.exe | grep THM
```

**Output:**
```
, FEATURE_ARITHMETIC
ATTENUATION_LOGARITHMIC
PATHFINDING_ALGORITHM_ASTAR
-4PTHMM
THM{I_CAN_READ_IT_ALL}
```

Flag recovered in under 60 seconds.

> [!tip] Always Run strings First
> Before reaching for Ghidra or decompilers, run `strings <binary> | grep -i flag` on any CTF binary. Flags embedded in plaintext are more common than you'd expect.

---

## Why It Worked

The game was built with the **Godot Engine**. The flag string was embedded in plaintext inside the compiled `.exe` — it was never encrypted, obfuscated, or hidden behind runtime logic. The score check (`if score >= 999999`) only controlled *display*, not *storage*. The flag lived in the binary the whole time.

**Lesson:** Always run `strings` first on any CTF binary before reaching for heavier tools. Complex challenges sometimes fall to the simplest techniques.

---

## Alternate (Intended) Approach

The intended path required decompiling the Godot project:

1. Use **GDRE Tools** to extract the `.pck` and recover source files
2. Open the recovered project in **Godot Engine**
3. Navigate to `GUI.gd` and find:
   ```gdscript
   if score >= 999999:
       var a_node = get_node("A")
       if a_node: a_node.visible = true
   ```
4. Change `999999` to `0` or `1`
5. Run the project — flag displays immediately on first score event

This path teaches **Godot reverse engineering** and is worth knowing for **The Game v2**, which closes the strings shortcut.

> [!warning] The Game v2 Patches This
> The sequel encrypts or obfuscates the flag so `strings` no longer works. Learn the GDRE Tools decompile path for when you need it.

---

## Tools

| Tool | Purpose |
|---|---|
| `strings` | Extract printable ASCII from binary |
| `grep` | Filter output for THM flag format |
| Godot Engine | (Alternate path) Run/edit decompiled project |
| GDRE Tools | (Alternate path) Decompile Godot `.pck` / `.exe` |

---

## Key Concepts

- **Strings analysis** — first-pass technique on any unknown binary
- **Godot Engine internals** — games ship as `.pck` archives embedded in the executable
- **Godot RE Tools (gdsdecomp)** — recovers full project source from compiled Godot games
- **GDScript** — Godot's Python-like scripting language; readable after decompile

---

## Related Rooms

- [The Game v2](https://tryhackme.com/room/hfb2thegamev2) — sequel; strings shortcut patched, Godot decompile required

---

*TryHackMe — The Game | Pwned*
