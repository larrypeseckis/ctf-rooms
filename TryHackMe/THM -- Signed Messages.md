---
tags:
  - CTF
  - TryHackMe
  - writeup
  - cryptography
  - rsa
  - predictable-seed
  - deterministic-keygen
  - signature-forgery
  - python
  - web
difficulty: Medium
platform: TryHackMe
date: 2026-04-03
status: Pwned ✅
flags:
  flag: "THM{PR3D1CT4BL3_S33D5_BR34K_H34RT5}"
---

# Signed Messages — TryHackMe

---

## Summary

Cryptography-focused room from the "Love at First Breach 2026" event. A messaging platform uses RSA digital signatures to authenticate messages. A hidden `/debug/` endpoint reveals the key generation algorithm: RSA keys are derived deterministically from a predictable seed pattern (`{username}_lovenote_2026_valentine`). Since the seed for any user (including `admin`) is guessable, the attacker can reconstruct admin's RSA private key by reimplementing the prime derivation process (SHA256 hash → next prime). With the forged private key, the attacker signs a message as admin, submits it to the `/verify` endpoint, and retrieves the flag.

---

## Flags

| Flag | Value |
|------|-------|
| Flag | `THM{PR3D1CT4BL3_S33D5_BR34K_H34RT5}` |

---

## Enumeration

```bash
nmap -sC -sV <TARGET_IP>
```

The web application runs on port 5000 (Flask). Endpoints discovered:

```
/register  — User registration and key generation
/login     — Username-only login
/messages  — Public message board
/compose   — Send signed messages
/verify    — Digital signature verification
/about     — Platform information
/debug/    — Hidden: reveals key generation algorithm
```

> [!tip] **Always Enumerate for Debug/Admin Endpoints**
> Hidden endpoints like `/debug/`, `/admin/`, `/dev/`, `/status/`, and `/internal/` frequently expose implementation details, source code, or configuration. Gobuster or ffuf with a good wordlist catches these.

---

## Step 1 — Discovering the Deterministic Key Generation

The `/debug/` endpoint reveals server logs showing the RSA key generation process:

```
[2026-02-06 14:23:15] Using deterministic key generation
[2026-02-06 14:23:15] Seed pattern: {username}_lovenote_2026_valentine

[DEBUG] Seed converted to bytes for cryptographic processing
[DEBUG] Seed hashed using SHA256 to produce large numeric material

[DEBUG] Prime derivation step 1:
[DEBUG] Converting SHA256(seed) into a large integer
[DEBUG] Checking consecutive integers until a valid prime is reached
[DEBUG] Prime p selected

[DEBUG] Prime derivation step 2:
[DEBUG] Modifying seed with PKI-related constant (SHA256(seed + b"pki"))
[DEBUG] Hashing modified seed with SHA256
[DEBUG] Converting hash into a large integer
[DEBUG] Checking consecutive integers until a valid prime is reached
[DEBUG] Prime q selected

[2026-02-06 14:23:16] RSA modulus generated from p × q
[2026-02-06 14:23:16] RSA-2048 key pair successfully constructed
```

The entire RSA key is derived from a predictable seed: `{username}_lovenote_2026_valentine`. Knowing the username means knowing the seed, which means knowing the private key.

---

## Step 2 — Reconstructing Admin's Private Key

Reimplement the key generation in Python:

```python
import hashlib
from sympy import nextprime
from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from Crypto.Hash import SHA256
from Crypto.Util.number import inverse

TARGET_USER = "admin"
TARGET_MESSAGE = "Hello"

# Step 1: Derive seed
seed_str = f"{TARGET_USER}_lovenote_2026_valentine"
seed_bytes = seed_str.encode()

# Step 2: Generate prime p
hash_p = hashlib.sha256(seed_bytes).hexdigest()
p = nextprime(int(hash_p, 16))

# Step 3: Generate prime q
hash_q = hashlib.sha256(seed_bytes + b"pki").hexdigest()
q = nextprime(int(hash_q, 16))

# Step 4: Calculate RSA parameters
n = p * q
e = 65537
phi = (p - 1) * (q - 1)
d = inverse(e, phi)

# Step 5: Construct key and sign message
key = RSA.construct((n, e, d, p, q))
h = SHA256.new(TARGET_MESSAGE.encode())
signature = pss.new(key).sign(h)

print(f"[+] Signature (hex): {signature.hex()}")
```

> [!warning] **Salt Length Matters for PSS Signatures**
> RSA-PSS signatures use a salt. The salt length must match what the server expects. If verification fails, try `pss.new(key, salt_bytes=0)` or calculate the maximum salt length from the key size and hash digest size.

---

## Step 3 — Forging a Signed Message and Retrieving the Flag

Submit the forged signature to the `/verify` endpoint with:
- **Username:** `admin`
- **Message:** The message you signed
- **Signature:** The hex-encoded signature from the script

The server verifies the signature against admin's public key (which was generated from the same deterministic seed), confirms it matches, and returns the flag:

```
THM{PR3D1CT4BL3_S33D5_BR34K_H34RT5}
```

---

## Attack Chain Summary

```
Web app enumeration → /debug/ reveals key generation algorithm
  → Seed pattern: {username}_lovenote_2026_valentine
  → Seed is predictable for any user (including admin)
  → SHA256(seed) → nextprime → p
  → SHA256(seed + "pki") → nextprime → q
  → Reconstruct full RSA private key (n, e, d, p, q)
  → Sign message as admin → submit to /verify → flag
```

---

## Key Concepts

**Deterministic Key Generation with Predictable Seeds**

RSA key security depends entirely on the unpredictability of the prime factors p and q. When these primes are derived from a predictable seed (a username plus a static string), anyone who knows the seed can reconstruct the private key. Secure key generation requires a cryptographically secure random number generator (CSPRNG) like `/dev/urandom`, `os.urandom()`, or `secrets.token_bytes()`. Deterministic key generation is only acceptable when the seed itself has sufficient entropy (e.g., derived from a hardware random number generator), never from user-predictable values.

**RSA Key Reconstruction from Primes**

Given primes p and q, the full RSA private key is trivially computed: `n = p * q`, `phi = (p-1)(q-1)`, `d = e^(-1) mod phi` (where e is typically 65537). This means that any weakness in prime generation compromises the entire key. The security of RSA is predicated on the assumption that factoring n into p and q is computationally infeasible, but if both primes are derived from a known seed, no factoring is needed at all.

**Digital Signature Forgery**

Digital signatures provide authentication and non-repudiation: they prove that a message was created by the holder of a specific private key. When the private key is compromised (as in this room, through predictable generation), an attacker can sign arbitrary messages that pass verification. In real-world scenarios, this could mean forging financial transactions, software updates, identity certificates, or legal documents.

---

## Lessons Learned

1. **Predictable seeds destroy cryptographic security.** The flag says it all: "Predictable Seeds Break Hearts." When RSA primes are derived from `username + static_string`, the key generation provides zero security. Always use CSPRNGs for key material.

2. **Debug endpoints in production are critical vulnerabilities.** The `/debug/` page exposed the entire key generation algorithm, including the seed pattern. In a real application, this would be a devastating information disclosure. Debug interfaces must be disabled or access-controlled in production.

3. **Understanding the math behind RSA enables exploitation.** You don't need to break RSA's mathematical hardness (factoring large numbers) if the implementation is flawed. Implementation attacks (predictable seeds, weak primes, side-channel leaks) are far more common than algorithmic attacks. This is a core CISSP D3 concept.

4. **Python's `sympy.nextprime()` and `Crypto` libraries make RSA reconstruction trivial.** Once you know the prime derivation algorithm, reconstructing the key and forging signatures is a few lines of Python. The attacker doesn't need specialized cryptographic tools.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| `nmap` | Port scanning / service enumeration |
| `gobuster` / `ffuf` | Directory enumeration (found /debug/) |
| Python 3 | RSA key reconstruction and signature forgery |
| `hashlib` | SHA256 hashing for seed derivation |
| `sympy` | `nextprime()` for prime generation |
| `pycryptodome` | RSA key construction and PSS signing |

---

*TryHackMe — Signed Messages | Pwned*
