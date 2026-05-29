---
tags:
  - CTF
  - TryHackMe
  - writeup
  - cryptography
  - md5
  - hash-collision
  - fastcoll
  - web
difficulty: Easy
platform: TryHackMe
date: 2026-04-03
status: Pwned ✅
flags:
  flag: "THM{hash_puppies_4_all}"
---

# When Hearts Collide — TryHackMe

---

## Summary

Valentine's Day themed room from the "Love at First Breach 2026" event focused on MD5 hash collisions. A dog-matching web application computes the MD5 hash of uploaded images and searches for a dog with a matching hash. The challenge requires generating two different files with the same MD5 hash using `fastcoll` (a chosen-prefix collision tool), then uploading them to prove a "true match." The room demonstrates that MD5 is cryptographically broken and that collision generation is trivial with modern tools.

---

## Flags

| Question | Answer |
|----------|--------|
| What is the flag obtained by finding your one true dog? | `THM{hash_puppies_4_all}` |

---

## Enumeration

```bash
nmap -sC -sV <TARGET_IP>
```

```
22/tcp open  ssh     OpenSSH
80/tcp open  http    (Dog matching web app)
```

### Web Application

The site is a dog matching platform. Users can:
- Upload an image (dog picture)
- Check a random match

When an image is uploaded, the server computes its **MD5 hash** and searches for a dog in its database with the same hash. The page states this MD5-based matching system.

---

## Step 1 — Understanding the Challenge

The room description mentions dog pictures having the same MD5 hash. The goal is to create two **different** files that produce the **same** MD5 hash (a collision), then upload them.

A dog image is available from the site. Download it to use as the prefix file for collision generation.

```bash
wget http://<TARGET_IP>/images/dog.png -O dog.png
```

> [!note] **MD5 Has Been Broken Since 2004**
> In 2004, Xiaoyun Wang demonstrated practical MD5 collisions. By 2012, the Flame malware used an MD5 collision against Windows Update certificates. Today, MD5 collisions can be generated in seconds on consumer hardware using tools like fastcoll or HashClash.

---

## Step 2 — Generating an MD5 Collision with fastcoll

[fastcoll](https://www.win.tue.nl/hashclash/) generates two files with the same MD5 hash from a common prefix. Use the Docker image for easy setup:

```bash
cd ~/ctf/whenheartscollide/

# Pull the fastcoll Docker image
docker pull brimstone/fastcoll

# Generate two files with identical MD5 hashes using the dog image as prefix
docker run --rm -v $PWD:/work -w /work brimstone/fastcoll \
    --prefixfile dog.png -o twin_a.jpg twin_b.jpg
```

Or if fastcoll is installed locally:

```bash
fastcoll -p dog.png -o twin_a.jpg twin_b.jpg
```

### Verify the Collision

```bash
md5sum twin_a.jpg twin_b.jpg
# <identical_hash>  twin_a.jpg
# <identical_hash>  twin_b.jpg

# Confirm files are different
diff twin_a.jpg twin_b.jpg
# Binary files twin_a.jpg and twin_b.jpg differ

sha256sum twin_a.jpg twin_b.jpg
# <different_hash>  twin_a.jpg
# <different_hash>  twin_b.jpg
```

Two different files, same MD5 hash, different SHA256 hashes.

---

## Step 3 — Uploading the Collision Pair

Upload both `twin_a.jpg` and `twin_b.jpg` to the web application. The server computes the MD5 hash of each upload and finds they match, confirming a "true love match."

The flag is displayed:

```
THM{hash_puppies_4_all}
```

---

## Attack Chain Summary

```
Web app → uploads image → computes MD5 hash → searches for match
  → Download dog image from site
  → fastcoll generates two files with same MD5 from dog image prefix
  → Upload both files → MD5 hashes match → "true match" found → flag
```

---

## Key Concepts

**MD5 Hash Collisions**

A hash collision occurs when two different inputs produce the same hash output. For a cryptographically secure hash function, finding collisions should be computationally infeasible (requiring ~2^(n/2) operations for an n-bit hash, per the birthday paradox). MD5 produces 128-bit hashes, so a brute-force collision would require ~2^64 operations. However, structural weaknesses in MD5's compression function allow collisions to be found in seconds using differential path attacks. This means MD5 cannot provide collision resistance and must not be used for any security-critical purpose: digital signatures, certificate validation, file integrity verification, or content deduplication.

**Chosen-Prefix Collisions**

fastcoll implements a chosen-prefix collision attack: given a file (prefix), it generates two different suffixes that, when appended to the prefix, produce files with identical MD5 hashes. This is more powerful than a generic collision because the attacker controls the meaningful content of the file. Real-world impact: in 2008, researchers used this technique to forge a rogue CA certificate, and in 2012, the Flame malware forged Windows Update signatures using MD5 collisions.

**Why SHA-256 and SHA-3 Are Not Vulnerable**

SHA-256 (256-bit output) and SHA-3 use fundamentally different internal structures that resist the differential attacks effective against MD5 and SHA-1. No practical collisions have been found for SHA-256 or SHA-3. NIST deprecated MD5 for cryptographic use in 2011 and SHA-1 in 2017. Any system still using MD5 for integrity or authentication is operating with a known-broken primitive.

---

## Lessons Learned

1. **MD5 collisions are trivial to generate.** Tools like fastcoll produce collisions in seconds. Any system using MD5 for security (file integrity, deduplication, digital signatures) is vulnerable. This is not theoretical. It is practical and automated.

2. **"Private" doesn't mean "collision-resistant."** MD5 was designed as a fast, general-purpose hash. Its speed, which was once considered a feature, makes brute-force attacks faster and collision generation more practical. Cryptographic hash functions used for security should be slow (for passwords) or collision-resistant (for integrity).

3. **Always verify with SHA-256 when MD5 matches are suspicious.** Two files with the same MD5 but different SHA-256 hashes are a collision. In forensic contexts, always use SHA-256 or better for evidence integrity. MD5 alone proves nothing.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| `nmap` | Port scanning / service enumeration |
| `wget` | Downloading dog image from the site |
| `fastcoll` (via Docker) | MD5 chosen-prefix collision generation |
| `md5sum` / `sha256sum` | Hash verification |
| Browser | Image upload and flag retrieval |

---

*TryHackMe — When Hearts Collide | Pwned*
