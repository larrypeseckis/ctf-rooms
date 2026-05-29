---
tags:
  - CTF
  - TryHackMe
  - writeup
  - advent-of-cyber-2023
  - side-quest
  - pcap-analysis
  - wifi-cracking
  - wireshark
  - mimikatz
  - rdp-decryption
  - tls-decryption
  - pyrdp
  - post-exploitation
  - credential-extraction
difficulty: Hard
platform: TryHackMe
date: 2026-05-04
status: Pwned ✅
flags:
  flag: 1-f9548f131522e85ea30e801dfd9b1a4e526003f9e83301faad85e6154ef2834
---

# The Return of the Yeti — TryHackMe

---

## Summary

A PCAP forensics challenge from the Advent of Cyber 2023 Side Quest series, unlocked by assembling a QR code scattered across TryHackMe's social media platforms. The capture file contains encrypted 802.11 WiFi traffic from the BFC/AntarctiCrafts network. The attack chain involves cracking the WPA2 handshake to decrypt WiFi traffic, analyzing a Meterpreter reverse shell session on port 4444 where Van Spy used mimikatz to export the RDP certificate private key, then using that key to decrypt TLS-wrapped RDP traffic and replaying the session with pyRDP to recover clipboard contents containing the final flag.

---

## Flags

| Flag | Value |
|---|---|
| WiFi Network | `FreeWifiBFC` |
| WiFi Password | `Christmas` |
| Suspicious Tool | `mimikatz` |
| CyberPolice Case Number | `31337-0` |
| yetikey1.txt | `1-f9548f131522e85ea30e801dfd9b1a4e526003f9e83301faad85e6154ef2834` |

---

## Enumeration

The challenge provides a single file: `VanSpy.pcapng`. Opening it in Wireshark immediately reveals 802.11 beacon frames, indicating encrypted WiFi traffic.

```bash
# Identify the SSID from beacon frames
# Filter: wlan.fc.type_subtype == 0x0008
# SSID visible in first packet: FreeWifiBFC
```

The entire capture is WiFi traffic, all encrypted. No useful data is visible without cracking the WPA2 key first.

---

## Step 1 — Crack the WPA2 Handshake

The pcapng file contains a four-way WPA2 handshake. Use aircrack-ng to brute-force the password against rockyou.

```bash
# Crack the WiFi password from the captured handshake
aircrack-ng -w /usr/share/wordlists/rockyou.txt VanSpy.pcapng
# Result: Christmas
```

> [!tip] **hcxtools as an Alternative**
> You can also convert the pcapng to a hashcat-compatible format with `hcxpcapngtool -o hash.hc22000 VanSpy.pcapng` and crack with `hashcat -m 22000 hash.hc22000 rockyou.txt`. Useful if aircrack-ng is being slow or if you want GPU acceleration.

---

## Step 2 — Decrypt WiFi Traffic in Wireshark

With the WiFi password in hand, configure Wireshark to decrypt the 802.11 frames.

```
# Wireshark: Edit → Preferences → Protocols → IEEE 802.11
# Check "Enable decryption"
# Add key:
#   Key type: wpa-pwd
#   Key: Christmas:FreeWifiBFC
```

After applying the decryption key, the traffic becomes visible. Key observations:

- First ~20,000 packets: encrypted RDP traffic (port 3389)
- Port scan activity follows the RDP session
- Around packet 20552: traffic appears on port 4444 (default Meterpreter listener)
- From packet 20560 onward: plaintext TCP traffic from the reverse shell

---

## Step 3 — Analyze the Reverse Shell (Port 4444)

Filter for the reverse shell traffic and follow the TCP stream to see Van Spy's post-exploitation activity.

```bash
# Wireshark filter to isolate reverse shell traffic
tcp.port == 4444
# Right-click any packet → Follow → TCP Stream (Stream 1005)
```

The plaintext session reveals Van Spy's full attack chain on INTERN-PC:

```
# Van Spy's session (reconstructed from TCP stream):
whoami
# Output: intern-pc\administrator

# Downloaded mimikatz from GitHub, extracted it

# Ran mimikatz with the following commands:
mimikatz.exe
privilege::debug
token::elevate
crypto::capi
crypto::certificates /systemstore:LOCAL_MACHINE /store:"Remote Desktop" /export

# Exported the RDP certificate private key as a .pfx file
# Base64-encoded the .pfx and exfiltrated it over the shell
# Default mimikatz export password: mimikatz
```

> [!important] **The .pfx Is Your Skeleton Key**
> The exported certificate contains the private key for the RDP TLS session. Because the TLS cipher suite (`TLS_RSA_WITH_AES_256_GCM_SHA384`) does not support Perfect Forward Secrecy, this single key decrypts ALL past and future RDP traffic encrypted with it.

---

## Step 4 — Extract and Convert the .pfx Certificate

The Base64-encoded .pfx file is visible in the TCP stream. Copy the blob (everything between the `ToBase64String` output markers) and decode it.

```bash
# Save the base64 blob to a file
# Then decode it:
base64 -d cert.b64 > cert.pfx

# Extract the RSA private key from the .pfx
# Password is the mimikatz default: mimikatz
openssl pkcs12 -in cert.pfx -nocerts -nodes -out rdp_key.pem -password pass:mimikatz
```

> [!warning] **Base64 Encoding Errors**
> If decoding on Linux produces a corrupted .pfx, try using PowerShell's `[System.Convert]::FromBase64String()` instead. The Base64 blob was generated on Windows and occasionally has encoding quirks that trip up Linux base64 decoders.

---

## Step 5 — Decrypt the RDP Traffic

With the private key extracted, decrypt the TLS-wrapped RDP traffic.

**Option A: Wireshark GUI**

```
# Wireshark: Edit → Preferences → Protocols → TLS → RSA keys list
# Add entry:
#   IP: 10.1.1.1
#   Port: 3389
#   Protocol: tpkt
#   Key File: rdp_key.pem
```

**Option B: tshark CLI**

```bash
# Decrypt WiFi, filter RDP traffic, and export to a new pcap
tshark -r VanSpy.pcapng \
  -o "wlan.enable_decryption:TRUE" \
  -o 'uat:80211_keys:"wpa-pwd","Christmas:FreeWifiBFC"' \
  -Y "tcp.port == 3389" \
  -w vanspy_rdp.pcap -F pcap
```

After decryption, the RDP packets become readable. Export the decrypted session at OSI Layer 7 for pyRDP processing:

```
# Wireshark: File → Export PDUs to File → OSI Layer 7
# Save as: vanspy_rdp_decrypted.pcap
```

> [!note] **Why OSI Layer 7 Export?**
> pyRDP needs the application-layer RDP data without the TLS wrapper. Exporting at Layer 7 strips the encryption framing and gives pyRDP clean RDP protocol data to work with.

---

## Step 6 — Replay the RDP Session with pyRDP

RDP is a graphical protocol, not terminal-based. You cannot simply read the packets as text. Use pyRDP to convert the decrypted capture into a replayable session.

```bash
# Convert the decrypted pcap to a pyRDP replay file
pyrdp-convert vanspy_rdp_decrypted.pcap -o /tmp/rdp_output

# Replay the RDP session in the GUI player
pyrdp-player /tmp/rdp_output/*.pyrdp
```

The replay shows McSkidy's RDP session. During the session, content is copied to the clipboard, including:

- The CyberPolice case number visible in an HTML-formatted email: `31337-0`
- The contents of `yetikey1.txt`: `f9548f131522e85ea30e801dfd9b1a4e526003f9e83301faad85e6154ef2834`

> [!tip] **CLIPRDR Packets Hold Clipboard Data**
> If pyRDP isn't cooperating, you can also hunt for the answers manually in Wireshark by filtering for CLIPRDR (Clipboard Redirection) packets. Format Data Response packets contain the clipboard text, but it has a space between each character (UTF-16LE encoding). Search for `c a s e` or `y e t i` in the exported TLS stream.

---

## Attack Chain Summary

```
VanSpy.pcapng (encrypted 802.11)
  → aircrack-ng + rockyou → WiFi password: Christmas
    → Wireshark WiFi decryption (wpa-pwd)
      → Port 4444 reverse shell (plaintext)
        → mimikatz: privilege::debug → token::elevate
          → crypto::certificates /export → .pfx exfiltration (base64)
            → openssl: extract RSA private key from .pfx
              → Wireshark TLS decryption (RSA key → port 3389)
                → Export PDU Layer 7 → pyRDP convert + replay
                  → Clipboard: CyberPolice case number (31337-0)
                  → Clipboard: yetikey1.txt flag
```

---

## Key Concepts

**WPA2 Handshake Cracking**

The four-way WPA2 handshake captured in a pcapng file can be brute-forced offline without any interaction with the target network. The handshake contains a hash of the pre-shared key that tools like aircrack-ng or hashcat can attack against wordlists. This is why WPA2-PSK networks with weak passwords are trivially compromised if an attacker captures the handshake, which only requires being in radio range during a client authentication event.

**Mimikatz Certificate Export for RDP Interception**

Mimikatz can export certificates and their private keys from the Windows certificate store, including the machine certificate used to encrypt RDP sessions. The `crypto::certificates /systemstore:LOCAL_MACHINE /store:"Remote Desktop" /export` command targets the RDP-specific certificate. This is devastating because RDP typically uses RSA key exchange (not ECDHE), meaning the private key decrypts not just future traffic but all previously captured sessions using that certificate.

**TLS Without Perfect Forward Secrecy**

When TLS uses `TLS_RSA_WITH_*` cipher suites, the session key is encrypted directly with the server's RSA public key. Compromising the private key retroactively decrypts all past sessions. Modern cipher suites using ECDHE or DHE derive ephemeral session keys that are destroyed after use, making past traffic safe even if the long-term key is later compromised. RDP's default use of RSA key exchange makes it particularly vulnerable to this type of retrospective decryption.

**pyRDP for RDP Session Replay**

RDP is a graphical remoting protocol. Unlike SSH or telnet, the data stream contains bitmap updates, mouse events, and keyboard input rather than plaintext commands. pyRDP can parse decrypted RDP traffic and reconstruct the session as a video replay, including extracting clipboard contents (via CLIPRDR channel), keystrokes, and file transfers. This makes it an essential forensics tool for analyzing compromised RDP sessions.

**CLIPRDR (Clipboard Redirection Virtual Channel)**

RDP supports clipboard sharing between the local and remote machines through the CLIPRDR virtual channel. When a user copies text on the remote desktop, the clipboard content is transmitted through this channel. In a decrypted pcap, CLIPRDR Format Data Response packets contain the actual clipboard data, typically in UTF-16LE encoding (one character followed by a null byte, appearing as spaces between characters when viewed as ASCII).

---

## Tools

| Tool | Purpose |
|------|---------|
| `Wireshark` | PCAP analysis, WiFi decryption, TLS decryption, protocol inspection |
| `aircrack-ng` | WPA2 handshake brute-force cracking |
| `hcxpcapngtool` | Convert pcapng to hashcat-compatible format (alternative) |
| `hashcat` | GPU-accelerated password cracking (alternative) |
| `openssl` | Extract RSA private key from .pfx certificate |
| `tshark` | CLI-based packet filtering and export |
| `pyrdp-convert` | Convert decrypted RDP pcap to replayable session |
| `pyrdp-player` | Replay RDP sessions as video with clipboard/keystroke extraction |
| `mimikatz` | Post-exploitation credential and certificate extraction (attacker tool) |
| `base64` | Decode Base64-encoded exfiltrated data |

---

## Lessons Learned

1. **WiFi encryption is only as strong as the passphrase.** A WPA2 network using a dictionary word like "Christmas" falls in seconds to aircrack-ng with rockyou. Enterprise networks should use WPA2/3-Enterprise with RADIUS authentication rather than pre-shared keys.

2. **RSA key exchange in TLS is a liability for forensics and a gift for attackers.** The fact that one private key retroactively decrypts all captured sessions is why modern TLS configurations disable RSA key exchange in favor of ephemeral Diffie-Hellman variants. When configuring RDP, enforcing TLS 1.2+ with ECDHE cipher suites prevents this class of retrospective decryption.

3. **Post-exploitation certificate theft extends well beyond the initial compromise.** Van Spy's mimikatz certificate export gave persistent access to decrypt RDP traffic even without maintaining a foothold on the machine. Defenders should rotate RDP certificates after any suspected compromise and monitor for `crypto::certificates` activity in endpoint telemetry.

4. **RDP forensics requires specialized tooling.** Standard packet analysis won't reveal what happened in an RDP session because the protocol transmits graphical data, not text. Knowing that pyRDP exists and how to feed it decrypted traffic is essential for any DFIR workflow involving RDP compromise.

5. **Exfiltration over existing C2 channels is hard to catch if the channel is already trusted.** Van Spy base64-encoded the .pfx and sent it through the same reverse shell used for command execution. There was no separate exfiltration channel to detect. Monitoring for unusually large data transfers over known C2 ports (like 4444) and alerting on base64-encoded blobs in network traffic are practical detection approaches.

---

*TryHackMe — The Return of the Yeti (Advent of Cyber 2023 Side Quest 1) | Pwned*
