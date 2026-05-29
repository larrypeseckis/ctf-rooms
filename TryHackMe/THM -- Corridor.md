---
tags:
  - CTF
  - TryHackMe
  - writeup
  - idor
  - md5
  - web
  - broken-access-control
difficulty: Easy
platform: TryHackMe
date: 2026-04-03
status: Pwned ✅
flags:
  flag: "flag{2477ef02448ad9156661ac40a6b8862e}"
---

# Corridor — TryHackMe

---

## Summary

Web-only IDOR challenge. A corridor page displays 13 clickable doors, each linking to a URL endpoint that is the MD5 hash of a number 1 through 13. All 13 rooms are empty. Hashing the value `0` with MD5 and navigating to that hash reveals the flag, demonstrating a classic Insecure Direct Object Reference where the developer failed to restrict access to the "zero" resource.

---

## Flags

| Flag | Value |
|------|-------|
| Flag | `flag{2477ef02448ad9156661ac40a6b8862e}` |

---

## Enumeration

### Port Scan

```bash
echo "<TARGET_IP> corridor.thm" | sudo tee -a /etc/hosts
nmap -sC -sV <TARGET_IP>
```

```
80/tcp open  http
```

Single HTTP port. No SSH, no other services.

### Web Recon

Browsing to `http://<TARGET_IP>` displays an image of a corridor with 13 doors. Each door is a clickable link.

Clicking any door navigates to a URL like:

```
http://<TARGET_IP>/c4ca4238a0b923820dcc509a6f75849b
```

All 13 rooms display empty pages with no content.

### Hash Analysis

The URL endpoints are 32-character hex strings. Running them through a hash identifier confirms they are **MD5 hashes**.

```bash
echo -n "1" | md5sum
# c4ca4238a0b923820dcc509a6f75849b  -

echo -n "2" | md5sum
# c81e728d9d4c2f636f067f89cc14862c  -
```

Each door's URL is the MD5 hash of its door number (1 through 13).

---

## Step 1 — Identifying the IDOR Pattern

The 13 doors map to MD5 hashes of sequential integers 1-13. Each door leads to an empty room. The room description hints at IDOR: resources exist that we're "not expected to access."

> [!note] **Sequential Integer Pattern**
> When URL endpoints are hashed sequential integers, always test boundary values outside the visible range: 0, -1, 14, or non-numeric values like "admin."

---

## Step 2 — Exploiting the IDOR with Value 0

Hash the integer `0`:

```bash
echo -n "0" | md5sum
# cfcd208495d565ef66e7dff9f98764da  -
```

Navigate to:

```
http://<TARGET_IP>/cfcd208495d565ef66e7dff9f98764da
```

The page displays the flag:

```
flag{2477ef02448ad9156661ac40a6b8862e}
```

---

## Attack Chain Summary

```
Port 80 corridor page → 13 doors (MD5 hashes of 1-13)
  → All rooms empty
  → Identify MD5(integer) pattern
  → Hash "0" → MD5: cfcd208495d565ef66e7dff9f98764da
  → Navigate to /cfcd208495d565ef66e7dff9f98764da → flag
```

---

## Key Concepts

**Insecure Direct Object Reference (IDOR)**

IDOR occurs when an application exposes internal object references (database IDs, filenames, sequential numbers) in URLs or parameters without verifying the requesting user is authorized to access them. In this case, doors 1-13 were presented to the user, but the server also served content for door 0 without any access control check. IDOR is consistently in the OWASP Top 10 under Broken Access Control (A01:2021), found in 94% of tested web applications according to OWASP data.

**Security Through Obscurity via Hashing**

The developer hashed the integer values with MD5 before using them as URL endpoints, presumably to prevent users from guessing valid paths. This is security through obscurity: the "hidden" value is trivially reversible (MD5 of single digits is in every rainbow table) and the pattern is immediately obvious once any two endpoints are cracked. Hashing does not replace authorization checks.

**Boundary Value Testing**

When applications use sequential identifiers (1, 2, 3...), boundary values (0, -1, MAX+1) are the first things to test. Developers often implement logic for "valid" ranges but forget edge cases. The value 0 is a classic off-by-one target because arrays and lists in many languages are zero-indexed, meaning index 0 may contain data the developer didn't intend to expose.

---

## Lessons Learned

1. **Always test boundary values on sequential identifiers.** When you see IDs 1 through N, try 0, -1, and N+1. Zero-indexed data structures mean index 0 often exists even when the UI starts at 1.

2. **MD5 hashing URL parameters does not constitute access control.** If the underlying pattern is guessable (sequential integers), hashing only adds a trivial step for the attacker. Server-side authorization checks are the only reliable defense.

3. **IDOR is the lowest-hanging fruit in web application testing.** Before attempting complex exploits, always check whether you can simply manipulate URL parameters, cookie values, or form fields to access unauthorized resources.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| `nmap` | Port scanning / service enumeration |
| `md5sum` | Hashing integers to generate URL endpoints |
| Browser | Manual IDOR testing via URL manipulation |
| `hashid` | Hash type identification (optional) |

---

*TryHackMe — Corridor | Pwned*
