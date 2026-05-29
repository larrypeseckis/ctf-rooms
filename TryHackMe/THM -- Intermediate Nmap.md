---
tags:
  - CTF
  - TryHackMe
  - writeup
  - nmap
  - enumeration
  - information-disclosure
  - ssh
  - banner-grabbing
  - beginner
difficulty: Easy
platform: TryHackMe
date: 2026-04-03
status: Pwned ✅
flags:
  flag: "flag{251f309497a18888dde5222761ea88e4}"
---

# Intermediate Nmap — TryHackMe

---

## Summary

A quick room demonstrating the importance of thorough nmap scanning. A full port scan reveals services on non-standard ports, including an unknown service on port 31337 whose banner leaks SSH credentials (`ubuntu:Dafdas!!/str0ng`). Logging in via SSH and enumerating the filesystem reveals the flag. The entire challenge is solvable with a single well-configured nmap scan and an SSH login.

---

## Flags

| Flag | Value |
|------|-------|
| Root flag | `flag{251f309497a18888dde5222761ea88e4}` |

---

## Enumeration

### Full Port Scan with Scripts

```bash
nmap -sC -sV -p- <TARGET_IP>
```

```
22/tcp    open  ssh     OpenSSH 7.6p1 Ubuntu
2222/tcp  open  ssh     OpenSSH 7.6p1 Ubuntu
31337/tcp open  Elite   (service banner contains credentials)
```

The nmap default scripts (`-sC`) and version detection (`-sV`) reveal critical information in the service running on **port 31337**. The banner/output contains plaintext credentials:

```
username: ubuntu
password: Dafdas!!/str0ng
```

> [!tip] **Always Scan All Ports**
> A default nmap scan only checks the top 1000 ports. Port 31337 ("Elite") would be missed without `-p-` or `-p 31337`. Non-standard ports frequently host custom services with information leaks, backdoors, or debug interfaces.

---

## Step 1 — SSH Login with Leaked Credentials

```bash
ssh ubuntu@<TARGET_IP>
# Password: Dafdas!!/str0ng
```

If port 22 doesn't work, try port 2222:

```bash
ssh ubuntu@<TARGET_IP> -p 2222
```

---

## Step 2 — Flag Discovery

Enumerate the filesystem for the flag:

```bash
find / -name "flag*" -o -name "root.txt" 2>/dev/null
```

Or check common locations:

```bash
ls /home/
# Check each user's home directory
cat /home/user/flag.txt
```

**Flag:** `flag{251f309497a18888dde5222761ea88e4}`

---

## Attack Chain Summary

```
nmap -sC -sV -p- → port 31337 banner leaks credentials
  → ubuntu:Dafdas!!/str0ng
  → SSH login → filesystem enumeration → flag
```

---

## Key Concepts

**Information Disclosure via Service Banners**

Services running on non-standard ports may expose sensitive information in their connection banners, welcome messages, or protocol responses. Nmap's default scripts (`-sC`) and version detection (`-sV`) probe these services and capture whatever they return. In this room, credentials were exposed directly in a service banner on port 31337. In real-world assessments, banners frequently leak software versions, internal hostnames, directory paths, and occasionally credentials or debug information.

**Port 31337 ("Elite")**

Port 31337 is traditionally associated with hacker culture ("31337" = "ELITE" in leetspeak). It's commonly used in CTFs for backdoors, custom services, and hidden applications. In real-world environments, non-standard high-numbered ports may host development servers, debugging interfaces, or management consoles that were intended to be temporary but never removed.

**Full Port Scanning is Non-Negotiable**

The default nmap scan checks ~1000 ports out of 65,535 total. Services on non-standard ports (like this room's port 31337) are invisible to default scans. Every assessment should include a full port scan (`-p-`), even if it takes longer. Use `--min-rate 5000` or `-T4` to speed up full scans when time is limited.

---

## Lessons Learned

1. **Sensitive data in service banners is a real-world finding.** This room demonstrates a simple but impactful vulnerability: credentials exposed in a service banner. In production environments, custom applications, database interfaces, and management consoles frequently leak information in their connection handshakes.

2. **Combine `-sC -sV -p-` as your baseline nmap scan.** Default scripts catch information leaks, version detection identifies exploitable software, and full port scanning ensures nothing is missed. This single command solves the entire room.

3. **Non-standard ports deserve the same scrutiny as standard ports.** Services on ports like 31337, 8080, 8443, 9090, and other high numbers are often less hardened than services on standard ports because developers assume they won't be found. They will be found.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| `nmap` | Full port scan with scripts and version detection |
| `ssh` | Login with discovered credentials |

---

*TryHackMe — Intermediate Nmap | Pwned*
