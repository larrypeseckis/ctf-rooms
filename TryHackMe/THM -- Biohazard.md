---
tags:
  - CTF
  - TryHackMe
  - writeup
  - base32
  - base58
  - base64
  - crypto
  - enumeration
  - ftp
  - linux
  - resident-evil
  - ssh
  - stego
  - web
  - linux-privesc
difficulty: Medium
platform: TryHackMe
date: 2026-03-25
status: Pwned ✅
flags:
  root: 3c5794a00dc56c35f2bf096571edf3bf
---

# Biohazard — TryHackMe

## Summary
A Resident Evil-themed room with layered enumeration across web pages, FTP, and SSH. Multiple flags embedded via encoding and steganography. Each flag unlocks the next stage — items from earlier are used as keys/passwords later. Three acts: The Mansion (web + FTP), The Guard House (encrypted file + hidden directory), The Revisit (SSH + additional enumeration), Underground Laboratory (privesc to root).

---

## Flags and Answers

### Introduction
| Question | Answer |
|---|---|
| How many open ports? | `3` |
| Team name in operation | `STARS alpha team` |

### The Mansion
| Question | Answer |
|---|---|
| Emblem flag | `emblem{fec832623ea498e20bf4fe1821d58727}` |
| Lock pick flag | `lock_pick{037b35e2ff90916a9abf99129c8e1837}` |
| Music sheet flag | `music_sheet{362d72deaf65f5bdc63daece6a1f676e}` |
| Gold emblem flag | `gold_emblem{58a8c41a9d08b8a4e38d02a4d7ff4843}` |
| Shield key flag | `shield_key{48a7a9227cd7eb89f0a062590798cbac}` |
| Blue gem flag | `blue_jewel{e1d457e96cac640f863ec7bc475d48aa}` |
| FTP username | `hunter` |
| FTP password | `you_cant_hide_forever` |

### The Guard House
| Question | Answer |
|---|---|
| Hidden directory (mentioned by Barry) | `/hidden_closet/` |
| Password for encrypted file | `plant42_can_be_destroy_with_vjolt` |
| Helmet key flag | `helmet_key{458493193501d2b94bbab2e727f8db4b}` |

### The Revisit
| Question | Answer |
|---|---|
| SSH login username | `umbrella_guest` |
| SSH login password | `T_virus_rules` |
| STARS bravo team leader | `Enrico` |

### Underground Laboratory
| Question | Answer |
|---|---|
| Where you found Chris | `jailcell` |
| Who is the traitor | `weasker` |
| Login password for traitor | `stars_members_are_my_guinea_pig` |
| Name of ultimate form | `Tyrant` |
| Root flag | `3c5794a00dc56c35f2bf096571edf3bf` |

---

## Enumeration
```bash
nmap -sVC -p- <IP>
# 3 open ports: 21/FTP, 22/SSH, 80/HTTP

# Add to hosts if needed
echo "<IP> biohazard.thm" >> /etc/hosts
```

---

## The Mansion — Web Enumeration

The web server hosts a Resident Evil-themed site. Navigate through pages, decode flags from embedded content.

```bash
# Directory enumeration
gobuster dir -u http://<IP> \
  -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt

# Key pages discovered during traversal:
# /diningRoom/  /teaRoom/  /artRoom/  /barRoom/
# /tigerStatusRoom/  /galleryRoom/  /studyRoom/
# /armorRoom/  /attic/
```

> [!tip] Multi-Layer Encoding Detection
> When decoded output still looks encoded, run `file` or `xxd` on it before assuming you are done. This room chains base64 -> base32 -> base58, so each step must be identified individually.

### Encoding chain used throughout

Most flags and keys are encoded in layers:
- Base64 → decode with `echo <val> | base64 -d`
- Base32 → decode with `echo <val> | base32 -d`
- Base58 → decode with Python: `import base58; base58.b58decode(<val>)`

```bash
pip install base58 --break-system-packages
python3 -c "import base58; print(base58.b58decode('<val>').decode())"
```

### FTP access

```bash
ftp <IP>
# Username: hunter
# Password: you_cant_hide_forever

# Download files
ftp> ls
ftp> get <files>
```

---

## The Guard House — Hidden Directory + Encrypted File

> [!warning] Read the Flavour Text
> Themed rooms embed real clues in narrative text. Barry's message is not decoration -- it gives the exact hidden directory path. Purely tool-based enumeration will miss this.

Barry's message (found during web enumeration) hints at `/hidden_closet/`.

```bash
curl http://<IP>/hidden_closet/
# Contains an encrypted file

# Decrypt with password: plant42_can_be_destroy_with_vjolt
# (obtained from earlier game item clues)
openssl enc -d -aes-256-cbc -in encrypted_file -out decrypted_file \
  -k plant42_can_be_destroy_with_vjolt
# or use the password when prompted by whatever encryption scheme is used
```

---

## The Revisit — SSH

```bash
ssh umbrella_guest@<IP>
# Password: T_virus_rules

# Enumerate for additional flags and STARS bravo team leader info
# Enrico is mentioned in readable files/notes on the system
```

---

## Underground Laboratory — Root

```bash
# Enumerate the system
# Find Chris in: jailcell

# Identify traitor: weasker
# Login with weasker's credentials: stars_members_are_my_guinea_pig

# Ultimate form: Tyrant (from game lore / in-system files)

# Privesc to root — escalate using found credentials/privileges
cat /root/root.txt
# 3c5794a00dc56c35f2bf096571edf3bf
```

---

## Attack Chain Summary

```
Nmap: 21/FTP, 22/SSH, 80/HTTP
  → Web enumeration: multiple themed rooms
  → Flags embedded as encoded strings (base64/32/58 chains)
  → Items unlock doors: emblem → crest → key progression
  → FTP creds (hunter:you_cant_hide_forever) from decoding chain

  → Barry's message → /hidden_closet/ → encrypted file
  → Decrypt with plant42_can_be_destroy_with_vjolt
  → Helmet key flag

  → SSH as umbrella_guest:T_virus_rules
  → Enumerate: Enrico (STARS bravo leader), Chris in jailcell
  → Traitor weasker → password stars_members_are_my_guinea_pig
  → Root flag
```

---

## Key Concepts

**Multi-layer encoding chains**
The room chains base64 → base32 → base58 for some values. Each decode step produces either the next encoded value or the final answer. `file` and `xxd` help identify when a decoded value is still encoded vs plaintext.

> [!important] Item Progression is Non-Linear
> Some items require backtracking to previously visited pages with new keys. Keep a checklist of locked doors and unused items, or you will get lost.

**CTF item progression**
This room mimics Resident Evil's key-item system — each flag/item found is used as input for the next stage. Notes from one room unlock another. The solving path isn't purely linear; some items require backtracking to previously visited pages with new keys.

> [!note] Always Download Everything from FTP
> Once you have FTP credentials, run `ls -la` and grab every file. FTP frequently bridges stages in multi-step CTFs and skipping files means missing the next clue.

**FTP enumeration with known credentials**
Once credentials are found via web enumeration, FTP often contains additional files for the next stage. Always `ls -la` inside FTP and download everything.

**openssl decryption**
`openssl enc -d -aes-256-cbc` is the standard command for decrypting AES-256-CBC encrypted files. The password or key is typically found from preceding enumeration steps.

---

## Tools

| Tool | Purpose |
|---|---|
| `gobuster` | Web directory enumeration |
| `ftp` | FTP file access |
| `base64`/`base32` (CLI) | Decode encoded values |
| `base58` (Python) | Decode base58-encoded values |
| `openssl enc -d` | Decrypt AES-encrypted files |
| `ssh` | Remote shell access |

---

## Lessons Learned

1. **Multi-encoding chains are a test of methodical enumeration.** The answer is never just one decode step away. Always check what `file` or `xxd` says about decoded output before assuming you're done.

2. **Themed rooms often embed clues in the narrative.** Reading the flavour text carefully (Barry's note, in-game item descriptions) provides hints that purely tool-based enumeration won't surface.

3. **FTP is almost always worth exploring once credentials are found.** It's easy to skip after getting creds from the web and going straight to SSH. FTP frequently bridges stages.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| `nmap` | Port scanning / service enumeration |
| `gobuster` | Directory brute-forcing |
| `netcat` | Reverse shell listener / networking |
| `curl` | HTTP requests / API interaction |
| `openssl` | SSL/TLS / crypto operations |
| `ssh` | Remote shell access |
| `FTP` | File transfer |

---

*TryHackMe — Biohazard | Pwned*
