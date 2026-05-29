---
tags:
  - CTF
  - TryHackMe
  - writeup
  - cryptography
  - xor
  - known-plaintext-attack
  - brute-force
  - python
  - cyberchef
difficulty: Easy
platform: TryHackMe
date: 2026-04-03
status: Pwned ✅
flags:
  flag1: "THM{p1alntExtAtt4ckcAnr3alLyhUrty0urxOr}"
  flag2: "THM{BrUt3_ForC1nG_XOR_cAn_B3_FuN_nO?}"
---

# W1seGuy — TryHackMe

---

## Summary

Cryptography room demonstrating the weakness of XOR encryption with a short repeating key. A server on port 1337 XOR-encrypts a flag with a randomly generated 5-character alphanumeric key and sends the hex-encoded ciphertext. Since TryHackMe flags always start with `THM{` and end with `}`, a known-plaintext attack recovers 4 of 5 key characters instantly. The 5th character is recovered either by brute-forcing 62 candidates or XORing the last ciphertext byte with `}`. Submitting the recovered key to the server yields the second flag.

---

## Flags

| Flag | Value |
|------|-------|
| Flag 1 (decrypted) | `THM{p1alntExtAtt4ckcAnr3alLyhUrty0urxOr}` |
| Flag 2 (from server) | `THM{BrUt3_ForC1nG_XOR_cAn_B3_FuN_nO?}` |

---

## Source Code Analysis

The provided Python source reveals the encryption logic:

```python
def setup(server, key):
    flag = 'THM{thisisafakeflag}'  # Placeholder
    xored = ""
    for i in range(0, len(flag)):
        xored += chr(ord(flag[i]) ^ ord(key[i % len(key)]))
    hex_encoded = xored.encode().hex()
    return hex_encoded

def start(server):
    res = ''.join(random.choices(string.ascii_letters + string.digits, k=5))
    key = str(res)
    hex_encoded = setup(server, key)
    send_message(server, "This XOR encoded text has flag 1: " + hex_encoded + "\n")
    send_message(server, "What is the encryption key? ")
    key_answer = server.recv(4096).decode().strip()
    if key_answer == key:
        send_message(server, "Congrats! Here is flag 2: " + flag + "\n")
```

Key observations: the XOR key is 5 characters from `[a-zA-Z0-9]`, it repeats cyclically (`key[i % len(key)]`), and submitting the correct key returns flag 2.

---

## Step 1 — Known-Plaintext Attack (Recovering 4 of 5 Key Characters)

Connect to the server:

```bash
nc <TARGET_IP> 1337
```

Receive the hex-encoded ciphertext. Since XOR is its own inverse (`plaintext XOR key = ciphertext`, therefore `ciphertext XOR plaintext = key`), XOR the first 4 ciphertext bytes with the known plaintext `THM{`:

```python
hex_encoded = "<ciphertext from server>"
encrypted_bytes = bytes.fromhex(hex_encoded)
known = "THM{"

key_prefix = ""
for i in range(len(known)):
    key_prefix += chr(encrypted_bytes[i] ^ ord(known[i]))

print(f"Key prefix: {key_prefix}")  # First 4 characters of key
```

---

## Step 2 — Recovering the 5th Key Character

**Method A: XOR last byte with `}`**

If the flag length is a multiple of 5 (or the last character aligns with key position 4), XOR the last ciphertext byte with `}`:

```python
key_5th = chr(encrypted_bytes[-1] ^ ord('}'))
full_key = key_prefix + key_5th
```

**Method B: Brute-force**

Try all 62 possible characters for the 5th position:

```python
import string

for guess in string.ascii_letters + string.digits:
    candidate_key = key_prefix + guess
    decrypted = ""
    for i in range(len(encrypted_bytes)):
        decrypted += chr(encrypted_bytes[i] ^ ord(candidate_key[i % 5]))
    if decrypted.startswith("THM{") and decrypted.endswith("}"):
        print(f"Key: {candidate_key}")
        print(f"Flag 1: {decrypted}")
        break
```

**Flag 1:** `THM{p1alntExtAtt4ckcAnr3alLyhUrty0urxOr}`

> [!tip] **CyberChef Alternative**
> Paste the hex ciphertext into CyberChef, apply "From Hex" → "XOR" with the recovered key. Useful for quick validation without scripting.

---

## Step 3 — Submitting the Key for Flag 2

Enter the recovered 5-character key when the server prompts "What is the encryption key?":

```
Congrats! That is the correct key! Here is flag 2: THM{BrUt3_ForC1nG_XOR_cAn_B3_FuN_nO?}
```

---

## Attack Chain Summary

```
nc to port 1337 → receive hex-encoded XOR ciphertext
  → Known plaintext: "THM{" → XOR with first 4 ciphertext bytes → 4/5 key chars
  → Brute-force or XOR last byte with "}" → 5th key char
  → Full key → decrypt ciphertext → Flag 1
  → Submit key to server → Flag 2
```

---

## Key Concepts

**Known-Plaintext Attack on XOR**

XOR encryption has a fundamental property: `P XOR K = C`, therefore `C XOR P = K`. If the attacker knows any portion of the plaintext, they can recover the corresponding key bytes by XORing the known plaintext with the ciphertext. With a short repeating key (5 characters), knowing just 5 characters of plaintext recovers the entire key. This is why XOR with a repeating key is not encryption in any meaningful security sense. The only XOR scheme that is provably secure is the one-time pad, where the key is as long as the message and never reused.

**XOR Key Recovery via Flag Format**

CTF flags almost always follow a predictable format (`THM{...}`, `FLAG{...}`, `HTB{...}`). This gives the attacker 5 known plaintext characters (4 prefix + 1 suffix), which is enough to fully recover a 5-character key. In real-world scenarios, known headers (file magic bytes, protocol headers, common phrases) serve the same purpose. Any repeating-key XOR cipher is broken the moment the attacker has plaintext equal to or exceeding the key length.

**Brute-Force Feasibility with Short Keys**

A 5-character key from `[a-zA-Z0-9]` has 62^5 ≈ 916 million total combinations. Brute-forcing from scratch is feasible but slow. With 4 characters already known from the plaintext attack, only 62 candidates remain for the 5th character, making the brute-force instant. This demonstrates why key length matters: longer keys exponentially increase the brute-force space, but repeating-key XOR remains fundamentally broken regardless of key length when sufficient known plaintext exists.

---

## Lessons Learned

1. **XOR with a repeating key is not real encryption.** Any known plaintext equal to or longer than the key length breaks the cipher completely. This includes file headers, protocol signatures, and predictable format strings like flag prefixes.

2. **Python makes crypto attacks trivial to implement.** The entire attack (key recovery + brute-force + decryption) is under 20 lines of Python. `bytes.fromhex()`, `ord()`, `chr()`, and the `^` operator are all you need.

3. **CyberChef is essential for quick crypto validation.** Before writing scripts, CyberChef can prototype XOR operations, encoding conversions, and key testing interactively. Use it as a scratchpad before automating.

4. **The one-time pad is the only provably secure XOR scheme.** If the key is truly random, as long as the message, and never reused, XOR encryption is unbreakable. The moment any of those conditions is violated (short key, key reuse, predictable key), the scheme collapses.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| `nc` (netcat) | Connect to server on port 1337 |
| Python 3 | Known-plaintext attack, brute-force, decryption |
| CyberChef (optional) | XOR operation validation |

---

*TryHackMe — W1seGuy | Pwned*
