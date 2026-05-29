---
tags:
  - CTF
  - TryHackMe
  - writeup
  - brute-force
  - chosen-plaintext
  - cookie-forgery
  - crypt
  - cryptography
  - des
  - php
  - source-code-analysis
  - web
  - des-crypt()-brute-force
difficulty: Medium
platform: TryHackMe
date: 2026-03-25
status: Pwned ✅
flags:
  flag: THM{ok_you_f0und_w3b_fl4g_6cbe2bc}
---

# Crypto Failures — TryHackMe

## Room Info
- **Platform:** TryHackMe
- **Difficulty:** Medium
- **Category:** Cryptography / Source Code Analysis / Cookie Forgery / DES crypt() Brute-Force
- **Link:** https://tryhackme.com/r/room/cryptofailures
- **Creator:** shamollash

---

## Summary

A PHP web application using a custom "military grade encryption" scheme for session cookies. An HTML comment hints at `.bak` files, leading to `index.php.bak` which exposes the full source code. The app constructs a string from `username:User-Agent:ENC_SECRET_KEY`, splits it into 8-byte blocks, and hashes each block using PHP's `crypt()` with a 2-byte salt (DES-based). Flag 1 is obtained by forging an admin cookie: since the `user` cookie and `User-Agent` header are attacker-controlled, the first 8-byte block can be recomputed for `admin` instead of `guest`, and the corresponding hash can be swapped in `secure_cookie`. Flag 2 requires recovering the `ENC_SECRET_KEY` by abusing the 8-byte block structure to brute-force the key one character at a time, using the `User-Agent` length as padding to control which character falls at the block boundary.

---

## Flags

| Question | Answer |
|----------|--------|
| Web Flag | `THM{ok_you_f0und_w3b_fl4g_6cbe2bc}` |
| Encryption Key | `THM{Traditional_Own_Crypto_is_Always_Surprising!_and_this_hopefully_is_not_easy_to_crack_e41d20b5b0989cac65ed4a090cace944bf30e6d3ab88f9d447f52fd2140525b9}` |

---

## Enumeration

### Port Scan

```
22/tcp open  ssh     OpenSSH 8.9p1 Ubuntu
80/tcp open  http    Apache httpd 2.4.59 (Debian)
```

### Web -- Port 80

Visiting the site sets two cookies (`secure_cookie` and `user`) and displays "logged in." The page source contains a comment:

```html
<!-- TODO: remember to remove .bak files -->
```

### Source Code Discovery

```bash
ffuf -u 'http://<TARGET_IP>/FUZZ' -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-small.txt -e .php,.php.bak -mc all -ic -fc 404
```

Discovers `index.php.bak`. Download it:

```bash
wget http://<TARGET_IP>/index.php.bak
```

### Source Code Analysis

The application builds a cookie string: `user:User-Agent:ENC_SECRET_KEY`

This string is split into **8-byte blocks**, and each block is hashed using PHP's `crypt()` with a 2-byte alphanumeric salt. All hashes are concatenated into `secure_cookie`. The salt is extracted from the first 2 characters of the cookie for verification.

Key functions:
- **`generate_cookie()`** -- builds the string, hashes it in 8-byte blocks
- **`verify_cookie()`** -- reconstructs the string and compares block hashes
- **`crypt()`** -- DES-based hashing (only processes first 8 bytes of input)

The admin check:
```php
if ($user === "admin") {
    echo "congrats: ******flag here******. Now I want the key.";
}
```

---

## Flag 1 -- Cookie Forgery (Admin Login)

### The Vulnerability

The first 8-byte block of the hashed string contains only `user` and part of the `User-Agent`, both of which the attacker controls. The block hash in `secure_cookie` is also attacker-controlled. So the first block can be independently forged.

### Default (guest):

String: `guest:Mozilla/5.0...:ENC_SECRET_KEY`
First 8-byte block: `guest:Mo`
Hash: `AdSleedEWCRK2` (salt `Ad`)

### Forged (admin):

First 8-byte block changes to: `admin:Mo`

Compute the hash:

```bash
php -r 'echo crypt("admin:Mo", "Ad");'
# AdBOdWNO.9Zps
```

### Exploitation

1. Replace the first 13-character hash in `secure_cookie` from `AdSleedEWCRK2` to `AdBOdWNO.9Zps`
2. Change the `user` cookie from `guest` to `admin`
3. Keep the same `User-Agent` header
4. Refresh the page

The server reconstructs the string with `admin`, hashes it, and the first block matches. All subsequent blocks remain unchanged (same User-Agent and same key), so the full cookie verifies successfully.

**Web Flag:** `THM{ok_you_f0und_w3b_fl4g_6cbe2bc}`

> [!tip] Why This Works
> The crypt() function with a 2-byte salt uses DES-based hashing that only processes the first 8 bytes of input. Since each block is hashed independently and the first block contains only attacker-controlled data, it can be recomputed without knowing the secret key.

---

## Flag 2 -- Brute-Forcing ENC_SECRET_KEY (One Character at a Time)

### The Approach

The key insight is that we control the `User-Agent` length. By adjusting its length, we can control exactly where the `ENC_SECRET_KEY` characters fall within the 8-byte block boundaries.

The string format is: `guest:<User-Agent>:<ENC_SECRET_KEY>`

**With an empty User-Agent:** `guest::<first_char_of_key>......`

The first 8-byte block becomes: `guest::K` (where K is the first key character). Since we know 7 of the 8 bytes, we only need to brute-force a single character by iterating over all printable characters, hashing each candidate, and comparing against the server's response.

### Algorithm

1. Send a request with a specific User-Agent length to position one unknown key character at the end of a block
2. Get the `secure_cookie` from the server response
3. Extract the hash for the target block
4. Brute-force the last character by trying all printable characters with `crypt()`
5. Adjust the User-Agent length and repeat for the next character

### Padding Strategy

By alternating between User-Agent lengths that place the key character at the end of different blocks, you can crack the key one character at a time. Some writeups alternate between two User-Agent lengths (e.g., 4-char and 8-char) to "leapfrog" through the blocks, halving the work.

### Automation

A PHP or Python script automates this:

```php
<?php
// For each key position:
// 1. Calculate needed User-Agent length to place target char at block boundary
// 2. Request with that User-Agent to get secure_cookie
// 3. Extract target block hash
// 4. Brute-force the single unknown character
$charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

foreach (str_split($charset) as $char) {
    $candidate = $known_prefix . $char;  // 7 known bytes + 1 test byte
    $hash = crypt($candidate, $salt);
    if ($hash === $target_hash) {
        // Found the character
        break;
    }
}
?>
```

Alternatively, `hashcat -m 1500` (DES crypt) can crack each 8-byte block with a targeted mask:

```bash
hashcat -m 1500 -a 3 hash.txt "known???" -1 ?a
```

### Result

After iterating through all characters, the full key is recovered:

**Encryption Key:** `THM{Traditional_Own_Crypto_is_Always_Surprising!_and_this_hopefully_is_not_easy_to_crack_e41d20b5b0989cac65ed4a090cace944bf30e6d3ab88f9d447f52fd2140525b9}`

---

## Dead Ends

| Approach | Why It Failed |
|----------|---------------|
| Brute-forcing all 8 bytes per block simultaneously | 95^8 combinations per block is computationally infeasible |
| Fuzzing for config.php.bak | Returns empty (config.php exists but is empty or not backed up) |
| SQLi on cookie values | No database interaction, pure cookie crypto |
| Attempting to bypass verify_cookie entirely | Server always verifies cookies before showing content |

---

## Bad Habits This Room Catches

> [!danger] **Check for .bak Files When HTML Comments Hint at Them**
> The page source contains `<!-- TODO: remember to remove .bak files -->`. If you don't fuzz for `index.php.bak`, you never see the source code that reveals the entire encryption scheme. The habit: when comments mention backup files, configs, or cleanup tasks, immediately test for `.bak`, `.old`, `.swp`, `.save`, and `~` suffixed versions of every discovered file.

> [!danger] **Read Source Code Before Trying to Brute-Force Blind**
> The encryption scheme uses DES `crypt()` which only processes 8 bytes per block. Without reading the source, you'd try to brute-force the cookie as a monolithic value (computationally impossible). With the source, you see independent block hashing, which reduces the problem from exponential to linear. Source code analysis always precedes exploitation — never attack a black box when the white box is available.

---

## Don't Walk Into This

> [!warning] **Brute-Forcing All 8 Bytes of a Block Simultaneously**
> The instinct when you see a hash is "crack it with hashcat." But 95^8 combinations per block is infeasible. The correct approach uses the chosen-plaintext attack: control the User-Agent length so that only 1 unknown character falls at the block boundary, making each position a 95-character brute-force (trivial). The room tests whether you understand block cipher structure well enough to exploit it, not whether you have a big GPU.

---

## Key Lessons

> [!tip] Never Roll Your Own Crypto
> The key (literally) is in the flag name: "Traditional Own Crypto is Always Surprising." Custom encryption schemes built on weak primitives (DES crypt with 2-byte salts) are trivially breakable. Use established libraries (libsodium, OpenSSL) and proven protocols (JWT with HMAC-SHA256, etc.).

> [!tip] DES crypt() Only Processes 8 Bytes
> PHP's `crypt()` with a 2-byte alphanumeric salt uses the traditional DES-based Unix crypt algorithm, which only hashes the **first 8 bytes** of input. This means each 8-byte block is independently hashable and crackable, reducing the problem from brute-forcing an entire key to brute-forcing one character at a time.

> [!tip] Controlling Block Boundaries via Padding
> When user-controlled input (User-Agent) sits between the username and the secret key in the hashed string, adjusting its length shifts where key characters fall within 8-byte block boundaries. This is a chosen-plaintext attack that reduces brute-force complexity from exponential to linear.

> [!tip] Source Code Backup Files (.bak)
> HTML comments like "remove .bak files" are a direct hint. Always check for `index.php.bak`, `config.php.bak`, `app.py.bak`, `.env.bak`, etc. Backup files frequently contain source code, credentials, or configuration details that expose the application's internals.

> [!tip] Independent Block Hashing = Independent Block Cracking
> When a string is split into fixed-size blocks and each block is hashed independently (like ECB mode encryption), each block can be attacked separately. This fundamental weakness applies to ECB mode AES, DES crypt block chaining, and any scheme that doesn't use cross-block dependencies (CBC, GCM, etc.).

---


---

## Lessons Learned

**Rabbit holes are part of the process** — documenting what didn't work is as valuable as what did.

**SQL injection** — parameterized queries prevent injection. Always test input fields for SQLi.

## Tools Used

- `nmap`, `ffuf`
- `wget` (source code download)
- Burp Suite (cookie manipulation, request analysis)
- PHP CLI (`php -r` for crypt() testing)
- Custom PHP/Python script (automated key brute-force)
- `hashcat -m 1500` (optional, DES crypt cracking)
- CyberChef (hash analysis)

---

## Tags

#ctf #thm #tryhackme #cryptography #des #crypt #cookie-forgery #source-code-analysis #brute-force #chosen-plaintext #php #web

---

*TryHackMe — Crypto Failures | Pwned*
