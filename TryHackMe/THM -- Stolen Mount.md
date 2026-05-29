---
tags:
  - CTF
  - TryHackMe
  - writeup
  - forensics
  - wireshark
  - pcap
  - nfs
  - file-carving
  - cyberchef
  - md5
  - qr-code
  - network-forensics
difficulty: Medium
platform: TryHackMe
date: 2026-04-03
status: Pwned ✅
flags:
  flag: "THM{n0t_s3cur3_f1l3_sh4r1ng}"
---

# Stolen Mount — TryHackMe

---

## Summary

Network forensics challenge from Hackfinity 2025. An attacker compromised an NFS server and exfiltrated data. The only evidence is a PCAP file containing the NFS traffic. Analysis involves filtering for NFS READ operations in Wireshark, extracting file data from TCP streams, carving ZIP archives using CyberChef, cracking an MD5 hash found in the traffic to unlock a password-protected ZIP, and scanning a QR code image inside the archive to reveal the flag. The flag itself ("not secure file sharing") is commentary on NFS's lack of encryption.

---

## Flags

| Flag | Value |
|------|-------|
| Flag | `THM{n0t_s3cur3_f1l3_sh4r1ng}` |

---

## Analysis

### Initial Inspection

Open `challenge.pcapng` in Wireshark. The capture contains a mix of TCP and NFS traffic.

```bash
strings challenge.pcapng | less
# Reveals: MD5 hash, references to secrets.png, ZIP signatures
```

The `strings` output provides early clues: an MD5 hash and references to files being transferred.

---

## Step 1 — NFS Traffic Analysis

Filter for NFS packets:

```
nfs
```

NFS operations visible in the traffic:
- **LOOKUP** — file discovery / directory listing
- **GETATTR** — reading file attributes
- **READ / READ_PLUS** — actual file content transfer (the theft)

Filter specifically for READ operations:

```
nfs.opcode == 68
```

The READ packets show the attacker downloading a ZIP archive containing `secrets.png`.

> [!note] **NFS Traffic Is Unencrypted**
> NFS (Network File System) transmits all data in plaintext over the network. File contents, filenames, and metadata are all visible in the PCAP. This is what the flag references: NFS is inherently insecure for sensitive data without additional encryption layers like Kerberos or VPN tunnels.

---

## Step 2 — File Carving from TCP Streams

Follow the TCP stream containing the file transfer data:

1. Right-click a READ packet → **Follow → TCP Stream**
2. Change display to **Hex Dump**
3. Copy the full hexdump (offsets, hex, and ASCII columns)

Paste into CyberChef and apply:

```
Recipe: From Hexdump → Extract Files
```

CyberChef extracts **two ZIP archives**:
- One unprotected (may contain extra/corrupted data)
- One password-protected (contains `secrets.png`)

> [!tip] **CyberChef "Extract Files" Handles File Carving Automatically**
> The "Extract Files" operation scans for file signatures (magic bytes) in the decoded data and carves out complete files. It handles ZIP (PK\x03\x04), PNG (\x89PNG), JPEG (FF D8), and many other formats automatically.

---

## Step 3 — MD5 Hash Cracking

An MD5 hash is visible in the NFS traffic (found via `strings` or by examining another TCP stream). Copy the hash and crack it:

```
CrackStation: <MD5 hash> → avengers
```

> [!warning] **MD5 Hashes in Network Traffic = Plaintext Equivalent**
> MD5 is fast to compute and has massive rainbow table coverage. Any MD5 hash found in unencrypted network traffic should be treated as cracked on sight. CrackStation, hashcat, or john will resolve common passwords instantly.

---

## Step 4 — ZIP Extraction and QR Code

Use the cracked password (`avengers`) to extract the password-protected ZIP:

```bash
unzip -P avengers archive.zip
# Extracts: secrets.png
```

The `secrets.png` file is a **QR code**. Scan it using an online QR code reader or CLI tool:

```bash
zbarimg secrets.png
# or use qrcodescan.in / any QR scanner app
```

**Flag:** `THM{n0t_s3cur3_f1l3_sh4r1ng}`

---

## Attack Chain Summary

```
challenge.pcapng → Wireshark → filter NFS traffic
  → NFS READ operations → attacker downloading ZIP with secrets.png
  → Follow TCP stream → hexdump → CyberChef → extract ZIP archives
  → MD5 hash found in traffic → CrackStation → password: avengers
  → Unlock password-protected ZIP → secrets.png (QR code)
  → Scan QR code → THM{n0t_s3cur3_f1l3_sh4r1ng}
```

---

## Key Concepts

**NFS Network Forensics**

NFS (Network File System) allows remote file access over a network. NFSv3 and earlier versions transmit all data unencrypted, making PCAP analysis trivial for forensic investigators (or attackers performing network sniffing). Key NFS operations to monitor in Wireshark: LOOKUP (file/directory discovery), GETATTR (metadata), READ/WRITE (data transfer), and CREATE/REMOVE (file manipulation). NFSv4 with Kerberos provides encryption and authentication, but many deployments still use insecure configurations.

**File Carving from Network Traffic**

File carving reconstructs files from raw data by identifying file signatures (magic bytes). In network forensics, files transmitted over unencrypted protocols can be carved from TCP streams. The process: follow the TCP stream, extract the hexdump, identify file signatures (ZIP: PK\x03\x04, PNG: \x89PNG), and carve the file using CyberChef or specialized tools like foremost/scalpel. Network-carved files may have extra bytes prepended or appended, requiring cleanup.

**Multi-Layer Data Hiding**

The flag was protected by multiple layers: embedded in NFS traffic (requires Wireshark), inside a ZIP archive (requires file carving), protected by an MD5 password (requires hash cracking), encoded as a QR code image (requires scanning). Each layer requires a different tool and skill. This layered approach is common in forensics CTFs and mirrors real-world evidence chains where multiple analysis steps are needed to reconstruct the full picture.

---

## Lessons Learned

1. **Run `strings` on PCAP files before diving into Wireshark.** A quick `strings` pass reveals readable content (passwords, hashes, filenames, URLs) that guides your Wireshark analysis. It's faster than manually inspecting hundreds of packets and provides immediate context.

2. **NFS without encryption is a forensic goldmine.** Every file read, write, and metadata query is visible in plaintext. Organizations running NFS should enforce Kerberos authentication and encryption, or tunnel NFS over VPN/SSH.

3. **CyberChef's "From Hexdump → Extract Files" chain is essential for network forensics.** This two-recipe pipeline handles the most common file carving workflow: raw hexdump from Wireshark → decoded binary → extracted files by signature. Master this workflow and it applies to any protocol.

4. **MD5 hashes found in network traffic should be treated as cracked.** With services like CrackStation providing instant lookups against massive rainbow tables, MD5 provides no meaningful protection for passwords or secrets transmitted over the network.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| Wireshark | PCAP analysis, NFS traffic filtering, TCP stream following |
| `strings` | Quick readable content extraction from PCAP |
| CyberChef | Hexdump decoding, file carving (From Hexdump + Extract Files) |
| CrackStation | MD5 hash cracking |
| QR code scanner | Decoding flag from secrets.png |

---

*TryHackMe — Stolen Mount | Pwned*
