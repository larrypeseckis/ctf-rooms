---
tags:
  - CTF
  - TryHackMe
  - writeup
  - cryptography
  - aes
  - cbc
  - bit-flipping
  - block-cipher
  - xor
  - python
difficulty: Medium
platform: TryHackMe
date: 2026-04-03
status: Pwned ✅
flags:
  flag: "THM{FliP_DaT_B1t_oR_G3t_Fl1pP3d}"
---

# Flip — TryHackMe

---

## Summary

Cryptography room demonstrating the AES-CBC bit-flipping attack. A server on port 1337 encrypts a login string using AES-CBC and returns the ciphertext. To get the flag, the decrypted ciphertext must contain `admin&password=sUp3rPaSs1`, but logging in directly as "admin" is blocked. The attack exploits CBC's chaining property: modifying a byte in ciphertext block N predictably alters the corresponding byte in plaintext block N+1. By logging in as "bdmin" (intentional misspelling), receiving the leaked ciphertext, then XOR-flipping one byte in block 1 to change "b" to "a" in block 2's decrypted output, the modified ciphertext decrypts to the required admin string.

---

## Flags

| Flag | Value |
|------|-------|
| Flag | `THM{FliP_DaT_B1t_oR_G3t_Fl1pP3d}` |

---

## Source Code Analysis

The server (Python) uses AES-128-CBC:

- **Encryption:** Takes user input, constructs `access_username=<user>&password=<pass>`, encrypts with AES-CBC, returns hex ciphertext
- **Authentication:** Decrypts submitted ciphertext, checks if `admin&password=sUp3rPaSs1` is present in the plaintext
- **Block size:** 16 bytes (AES-128)
- **Restriction:** Direct login as "admin" is blocked before encryption

---

## Step 1 — Understanding CBC Bit-Flipping

In CBC decryption, each plaintext block is produced by:

```
P[n] = Decrypt(C[n]) XOR C[n-1]
```

This means modifying a byte in `C[n-1]` directly changes the corresponding byte in `P[n]`. The formula for flipping:

```
C'[i] = C[i] XOR original_byte XOR desired_byte
```

Block 1 of the ciphertext controls block 2 of the plaintext. Changing one byte in C1 changes one byte in P2.

> [!important] **CBC Bit-Flipping Only Requires Known Plaintext, Not the Key**
> You don't need to know the AES key or IV. You only need to know what the plaintext currently decrypts to and what you want it to become. The XOR relationship between ciphertext blocks and plaintext blocks does the rest.

---

## Step 2 — Crafting the Payload

### Login with Misspelled Credentials

Use `bdmin` instead of `admin` (one character off) with the correct password, padded to align blocks:

```
access_username=bdmin&password=sUp3rPaSs1&password=password
```

This breaks into 16-byte blocks:

```
Block 1: access_username=     (16 bytes)
Block 2: bdmin&password=s     (16 bytes)
Block 3: Up3rPaSs1&passwo     (16 bytes)
```

The server returns the leaked ciphertext for this plaintext.

### Flip One Byte

To change `b` (position 0 of block 2) to `a`, modify position 0 of ciphertext block 1:

```python
leaked = bytes.fromhex(leaked_ciphertext)

# Block 1 is bytes 0-15 of ciphertext
# Flip byte 0 of block 1 to change byte 0 of plaintext block 2
flipped_byte = leaked[0] ^ ord('b') ^ ord('a')

# Reconstruct modified ciphertext
modified = bytes([flipped_byte]) + leaked[1:]
```

Submit `modified.hex()` to the server.

---

## Step 3 — Exploit Script

```python
from pwn import *

target = remote("<TARGET_IP>", 1337)

# Login with misspelled username
target.sendlineafter(b"username: ", b"bdmin")
target.sendlineafter(b"password: ", b"sUp3rPaSs1")

# Receive leaked ciphertext
target.recvuntil(b"ciphertext: ")
leaked_hex = target.recvline().strip().decode()
leaked = bytes.fromhex(leaked_hex)

# CBC bit-flip: change 'b' to 'a' in plaintext block 2
# by modifying byte 0 of ciphertext block 1
flipped = bytearray(leaked)
flipped[0] = flipped[0] ^ ord('b') ^ ord('a')

# Submit modified ciphertext
target.sendlineafter(b"ciphertext: ", flipped.hex().encode())
target.interactive()
```

```
THM{FliP_DaT_B1t_oR_G3t_Fl1pP3d}
```

---

## Attack Chain Summary

```
Connect to port 1337 → login as "bdmin" (not "admin")
  → Server encrypts: access_username=bdmin&password=sUp3rPaSs1...
  → Returns leaked AES-CBC ciphertext
  → XOR-flip byte 0 of ciphertext block 1:
      C'[0] = C[0] XOR ord('b') XOR ord('a')
  → Submit modified ciphertext
  → Server decrypts → plaintext now contains "admin&password=sUp3rPaSs1"
  → Flag revealed
```

---

## Key Concepts

**AES-CBC Bit-Flipping Attack**

The CBC mode of operation chains ciphertext blocks: each plaintext block depends on the previous ciphertext block via XOR. This chaining provides diffusion (changes propagate), but it also means an attacker who controls the ciphertext can predictably modify the next block's plaintext. The attacker doesn't need the key; they only need to know the current and desired plaintext values. The XOR formula `C'[i] = C[i] XOR P_current XOR P_desired` is deterministic and requires no brute force.

**Why CBC Is Vulnerable Without Integrity Protection**

CBC provides confidentiality (data is encrypted) but not integrity (data cannot be verified as unmodified). The bit-flipping attack modifies ciphertext in transit, producing a different valid plaintext upon decryption. The server has no way to detect the modification. This is why authenticated encryption modes (AES-GCM, ChaCha20-Poly1305) are preferred: they combine encryption with a MAC (Message Authentication Code) that detects any ciphertext tampering.

**Block Alignment in CBC Attacks**

The bit-flipping attack requires the target byte to be at a known position within a specific block. This means the attacker must control the plaintext structure well enough to predict block boundaries. Padding the input to align target characters with block positions is a critical preparation step. In this room, `access_username=` is exactly 16 bytes, perfectly aligning `bdmin` at position 0 of block 2.

---

## Lessons Learned

1. **CBC without authentication is malleable.** An attacker can modify ciphertext and predict the effect on plaintext without knowing the key. This is why TLS moved from CBC-based cipher suites to AEAD (Authenticated Encryption with Associated Data) modes.

2. **One bit flip in ciphertext = one byte change in plaintext.** The XOR relationship between adjacent ciphertext and plaintext blocks is deterministic. If you know the current plaintext and what you want it to become, the math is trivial.

3. **"Encryption" does not mean "secure."** This room uses AES-128, a strong cipher. The vulnerability isn't in AES itself but in CBC mode's lack of integrity protection. Security requires both confidentiality (encryption) and integrity (authentication). This is a core CISSP D3 concept.

4. **Intentional misspelling is a powerful attack setup technique.** By logging in as "bdmin" instead of "admin," the attacker creates a known plaintext that differs from the target by exactly one byte, making the bit-flip calculation trivial. This pattern applies to any CBC bit-flipping scenario.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| `nc` (netcat) | Initial connection testing |
| `pwntools` | Exploit scripting and ciphertext manipulation |
| Python | XOR byte calculation and hex encoding |

---

*TryHackMe — Flip | Pwned*
