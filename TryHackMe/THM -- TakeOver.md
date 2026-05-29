---
tags:
  - CTF
  - TryHackMe
  - writeup
  - subdomain-enumeration
  - ssl-certificate
  - subdomain-takeover
  - ffuf
  - dns
  - vhost
  - recon
difficulty: Easy
platform: TryHackMe
date: 2026-04-03
status: Pwned ✅
flags:
  flag: "flag{beea0d6edfcee06a59b83fb50ae81b2f}"
---

# TakeOver — TryHackMe

---

## Summary

Pure enumeration challenge with no exploitation. A fictional space company (`futurevera.thm`) has subdomains discoverable via virtual host fuzzing with ffuf. Subdomain enumeration reveals `blog` and `support`. Inspecting the SSL/TLS certificate on `support.futurevera.thm` reveals a hidden subdomain in the Subject Alternative Name (SAN) field: `secrethelpdesk934752.support.futurevera.thm`. Navigating to this subdomain redirects to a misconfigured AWS S3 bucket endpoint with the flag embedded in the URL, demonstrating a subdomain takeover vulnerability.

---

## Flags

| Flag | Value |
|------|-------|
| Flag | `flag{beea0d6edfcee06a59b83fb50ae81b2f}` |

---

## Enumeration

### Initial Setup

```bash
echo "<TARGET_IP> futurevera.thm" | sudo tee -a /etc/hosts
```

```bash
nmap -sC -sV <TARGET_IP>
```

```
22/tcp  open  ssh    OpenSSH
80/tcp  open  http   (redirects to https://futurevera.thm)
443/tcp open  https  Apache
```

---

## Step 1 — Subdomain Enumeration with ffuf

```bash
ffuf -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt \
    -H "Host: FUZZ.futurevera.thm" \
    -u https://<TARGET_IP> \
    -fs 4605
```

The `-fs 4605` flag filters out false positives (default page responses). Results:

```
blog    [Status: 200, Size: ...]
support [Status: 200, Size: ...]
```

Add both to `/etc/hosts`:

```bash
echo "<TARGET_IP> blog.futurevera.thm support.futurevera.thm" | sudo tee -a /etc/hosts
```

> [!tip] **Always Filter by Response Size in vhost Fuzzing**
> Without `-fs`, ffuf returns a hit for every wordlist entry because the default vhost responds to all subdomains. Run ffuf once without filters, note the default response size, then add `-fs <size>` to exclude it.

---

## Step 2 — SSL Certificate Inspection

Browsing `blog.futurevera.thm` and `support.futurevera.thm` reveals no obvious flags or useful content. The next step is inspecting the SSL certificate for hidden subdomains in the SAN field.

```bash
nmap -p 443 --script ssl-cert support.futurevera.thm
```

Or view the certificate in the browser (click the lock icon → Certificate → Details → Subject Alternative Name).

The certificate reveals a hidden DNS name:

```
secrethelpdesk934752.support.futurevera.thm
```

> [!important] **SSL Certificates Leak Subdomains via SAN Fields**
> Certificate Transparency logs and Subject Alternative Name fields frequently reveal subdomains that aren't publicly linked or indexed. Tools like `crt.sh`, nmap's `ssl-cert` script, and browser certificate inspectors are essential recon sources.

---

## Step 3 — Subdomain Takeover → Flag

Add the hidden subdomain to `/etc/hosts`:

```bash
echo "<TARGET_IP> secrethelpdesk934752.support.futurevera.thm" | sudo tee -a /etc/hosts
```

Navigate to `https://secrethelpdesk934752.support.futurevera.thm` in a browser. The page redirects to a non-existent AWS S3 bucket, revealing the flag in the URL:

```
flag{beea0d6edfcee06a59b83fb50ae81b2f}.s3-website-us-west-3.amazonaws.com
```

This is a **subdomain takeover** vulnerability: the DNS record points to an S3 bucket that no longer exists. An attacker could create that S3 bucket and serve arbitrary content on the company's subdomain.

---

## Attack Chain Summary

```
futurevera.thm → ffuf vhost enumeration
  → blog.futurevera.thm (no useful content)
  → support.futurevera.thm (no useful content)
  → SSL certificate inspection → SAN reveals hidden subdomain
  → secrethelpdesk934752.support.futurevera.thm
  → Navigating to subdomain → redirects to non-existent S3 bucket
  → Flag in S3 redirect URL → subdomain takeover confirmed
```

---

## Key Concepts

**Subdomain Takeover**

Subdomain takeover occurs when a DNS record (CNAME, A, etc.) points to an external service (S3, GitHub Pages, Heroku, Azure) that has been deleted or is unclaimed. An attacker can register the target resource (create the S3 bucket, claim the GitHub repository) and serve arbitrary content on the victim's subdomain. This enables phishing, credential theft, and reputation damage because the content appears to come from the legitimate domain. Bug bounty programs consistently pay for subdomain takeover findings.

**SSL Certificate Transparency and SAN Fields**

SSL/TLS certificates contain Subject Alternative Name (SAN) fields listing all domain names the certificate covers. These fields are publicly visible (both in the certificate itself and in Certificate Transparency logs at sites like `crt.sh`). Organizations often include internal, staging, or deprecated subdomains in their certificates, inadvertently revealing infrastructure that was intended to be hidden. This is a passive reconnaissance goldmine.

**Virtual Host (vhost) Fuzzing**

Web servers often host multiple sites on a single IP, routing requests based on the `Host` header. Vhost fuzzing sends requests with different `Host` header values to discover subdomains that aren't in DNS but are configured on the server. ffuf, gobuster (`vhost` mode), and wfuzz all support this technique. It's particularly effective against internal or staging subdomains that aren't publicly resolvable.

---

## Lessons Learned

1. **Always inspect SSL certificates for hidden subdomains.** The SAN field is one of the most reliable passive recon sources. Use `nmap --script ssl-cert`, browser certificate viewers, or `crt.sh` to enumerate all names associated with a certificate.

2. **Subdomain takeover is a critical vulnerability with real-world impact.** When DNS records point to unclaimed external resources, attackers can serve phishing pages, steal cookies, or distribute malware on the victim's domain. Regularly audit DNS records for dangling CNAME entries.

3. **Filter response sizes when doing vhost fuzzing.** Without filtering, every subdomain attempt returns a valid response (the default vhost). Run one request without filters to baseline the default response size, then exclude it with `-fs`.

4. **Enumeration is sometimes the entire challenge.** No exploitation, no reverse shells, no privilege escalation. Pure recon and observation. In real-world pentesting, the recon phase frequently reveals critical findings (exposed admin panels, dangling DNS, leaked certificates) before any active exploitation begins.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| `nmap` | Port scanning, SSL certificate inspection (`--script ssl-cert`) |
| `ffuf` | Virtual host / subdomain fuzzing |
| Browser | Certificate SAN inspection, navigating to hidden subdomain |

---

*TryHackMe — TakeOver | Pwned*
