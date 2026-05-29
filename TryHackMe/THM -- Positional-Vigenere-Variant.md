---
tags:
  - CTF
  - TryHackMe
  - writeup
  - crypto
  - vigenere
  - classical-cipher
  - substitution
difficulty: Easy
platform: TryHackMe
date: 2026-03-25
status: Pwned ✅
flags:
  flag: THM{a_sm4ll_crypt0_message_to_st4rt_with_THM_cracks}
---

# Positional-Vigenere-Variant — TryHackMe

## Challenge Summary

> [!note] Observation
> One of Cipher's secret messages was recovered alongside the encryption algorithm. Decode the message.

```
Message: a_up4qr_kaiaf0_bujktaz_qm_su4ux_cpbq_ETZ_rhrudm
```

---

## The Encryption Algorithm

```python
def enc(plaintext):
    return "".join(
        chr((ord(c) - (base := ord('A') if c.isupper() else ord('a')) + i) % 26 + base) 
        if c.isalpha() else c
        for i, c in enumerate(plaintext)
    )
```

### What It Does

For each character `c` at position `i`:
- If **alphabetic**: shift forward by `i` positions (mod 26), preserving case
- If **non-alphabetic** (`_`, digits, etc.): pass through unchanged

Non-alpha characters **still increment `i`** — the position counter advances for every character regardless of type.

> [!warning] The Non-Alpha Index Trap
> Non-alphabetic characters (underscores, digits, spaces) still advance the position counter even though they are not shifted. If you skip them in your index count, every subsequent character will decrypt wrong. This is the most common mistake on this type of challenge.

This is essentially a **Vigenère cipher where the key is the position index** (0, 1, 2, 3...) rather than a repeating keyword.

---

## Why It's a Vigenère Variant

The classic Vigenère cipher shifts each plaintext letter by the value of a repeating keyword letter:

```
plaintext:  H  E  L  L  O
key:        K  E  Y  K  E
shift:     +10 +4 +24 +10 +4
```

This variant replaces the repeating keyword with a monotonically increasing counter:

```
plaintext:  a  _  s  m  4  l  l
index:      0  1  2  3  4  5  6
shift:     +0    +2 +3    +5 +6
```

The non-alpha characters skip the shift but still consume an index position, which is the key nuance.

---

## The Decryption

Since encryption adds `i`, decryption **subtracts `i`**:

```python
def dec(ciphertext):
    result = []
    for i, c in enumerate(ciphertext):
        if c.isalpha():
            base = ord('A') if c.isupper() else ord('a')
            result.append(chr((ord(c) - base - i) % 26 + base))
        else:
            result.append(c)
    return ''.join(result)

ciphertext = 'a_up4qr_kaiaf0_bujktaz_qm_su4ux_cpbq_ETZ_rhrudm'
print(dec(ciphertext))
# Output: a_sm4ll_crypt0_message_to_st4rt_with_THM_cracks
```

**Flag: `THM{a_sm4ll_crypt0_message_to_st4rt_with_THM_cracks}`**

---

## Key Observations

### The Non-Alpha Index Trap
The most important detail: `enumerate()` runs over **all characters**, so `_` and digits still advance `i`. Many solvers get tripped up assuming only alpha characters increment the counter.

Example:
```
Index:  0  1  2  3  4  5
Char:   a  _  u  p  4  q
Shift: +0     +2 +3     +5
         ^         ^
     non-alpha: no shift but i still advances
```

### Case Preservation
The `base` variable switches between `ord('A')` and `ord('a')` — uppercase and lowercase are handled independently, so case is preserved through encryption and decryption.

### No Key to Recover
Unlike standard Vigenère where you need to determine the key length and keyword, this variant has a **known, deterministic key** (the index sequence 0,1,2,3...). Once you recognize the pattern, no cryptanalysis is needed — just reverse the math.

> [!tip] Recognize enumerate() + index Shift
> When CTF source code uses `enumerate()` over plaintext and adds `i` to character values, it is a positional cipher. The key is the position itself -- no frequency analysis or key recovery needed, just reverse the arithmetic.

---

## Recognition Pattern in CTF Code

Watch for any encryption that uses `enumerate()` over the plaintext and adds the index to the character value:

```python
for i, c in enumerate(plaintext):   # positional key
    shifted = (ord(c) - base + i) % 26 + base
```

Also watch for slight variations:
- `+ i` → subtract `i` to decrypt
- `* i` → modular inverse of `i` to decrypt  
- `^ i` → XOR with `i` again to decrypt (XOR is self-inverse)
- `+ i*key` → subtract `i*key` to decrypt

---

## Comparison: Classical Ciphers

| Cipher | Key Type | Key Length | Periodicity |
|--------|----------|------------|-------------|
| Caesar | Single shift value | 1 | Constant |
| ROT13 | Fixed shift of 13 | 1 | Constant |
| Vigenère | Repeating keyword | keyword length | Periodic |
| Autokey | Plaintext-derived | message length | Non-repeating |
| **This variant** | Position index | message length | Non-repeating, increasing |

---

## Quick Solve Template

```python
def positional_vigenere_decrypt(ciphertext):
    result = []
    for i, c in enumerate(ciphertext):
        if c.isalpha():
            base = ord('A') if c.isupper() else ord('a')
            result.append(chr((ord(c) - base - i) % 26 + base))
        else:
            result.append(c)
    return ''.join(result)
```

---

## References

- [Vigenère Cipher - Wikipedia](https://en.wikipedia.org/wiki/Vigen%C3%A8re_cipher)
- [CryptoHack - Classical Ciphers](https://cryptohack.org/)
- [dCode - Vigenère Cipher Tool](https://www.dcode.fr/vigenere-cipher)

---


---

## Lessons Learned

**Methodology** — systematic enumeration before exploitation. Document everything.

## Tools Used

| Tool | Purpose |
|------|---------|
| `netcat` | Reverse shell listener / networking |

---

*TryHackMe — Positional-Vigenere-Variant | Pwned*
