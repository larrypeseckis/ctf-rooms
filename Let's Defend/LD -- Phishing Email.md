---
tags:
  - SOC
  - LetsDefend
  - blue-team
  - phishing
  - email-analysis
  - header-analysis
  - url-analysis
  - spf-dkim-dmarc
  - cloud-storage-abuse
  - hash-poisoning
  - bulk-mailer-leak
  - brand-impersonation
  - german-language-lure
difficulty: Easy
platform: LetsDefend
date: 2026-05-07
status: Closed
verdict: True Positive — Phishing
alert_id: LD-PhishingEmail-PayPalDE
---

# Phishing Email (PayPal DE) — LetsDefend

## Summary

A German-language phishing email impersonating PayPal was analyzed. The email used display-name spoofing (sender shown as "P.A.Y.P.A.L" with junk separator characters) from an unrelated domain (`kodehexa.net`), with a Return-Path on a third domain (`designclub.uk.com`) using a randomly-generated subdomain — a bulk-phishing infrastructure pattern. The lure offered the recipient a €1000 PayPal reward card requiring "confirmation" via a phishing URL hosted on Google Cloud Storage (`storage.googleapis.com`), a legitimate cloud service abused for bulletproof domain reputation. The email exhibited multiple operator mistakes including an unsubstituted bulk-mailer template variable in the To header (`[an18]@itlgopk.uk`), a hex-encoded title tag from a recycled Walmart/Amazon campaign template, and hash-poisoning random strings to defeat signature-based detection. Verdict: True Positive Phishing.

---

## Alert Details

| Field | Value |
|---|---|
| Challenge | Phishing Email (PayPal DE) |
| Source | `IHKH0MFEWW@kodehexa.net` |
| Display Name | `?P.A.Y.P.A.L?` (junk separator characters around brand name) |
| Reply-To | Not present in headers |
| Return-Path | `bounce@rjttznyzjjzydnillquh.designclub.uk.com` |
| Originating IP | `134[.]195[.]196[.]43` |
| HELO hostname | `foresthillrestaurant.com` |
| PTR hostname | `capchrist.org` |
| Subject | German, encoding stripped — uses CJK-style separator characters, ends with `_______________0759338487` |
| Date Sent | `Mon, 15 Aug 2022 10:35:01 -0400 (EDT)` |
| Recipient (Delivered-To) | `krystyalia@gmail.com` |
| To (header) | `<[an18]@itlgopk.uk>` — unsubstituted template variable |
| Language | German |
| Attachments | None — credential harvest via URL |

---

## IOCs Extracted

| Indicator | Type | Verdict | Source |
|---|---|---|---|
| `IHKH0MFEWW@kodehexa.net` | Email | Malicious | From header |
| `kodehexa.net` | Domain | Suspicious | From sender domain — not a legitimate PayPal domain |
| `bounce@rjttznyzjjzydnillquh.designclub.uk.com` | Email | Malicious | Return-Path |
| `designclub.uk.com` | Domain | Suspicious | Return-Path parent — bulk phishing infra |
| `rjttznyzjjzydnillquh.designclub.uk.com` | Domain | Malicious | Random subdomain pattern under controlled parent |
| `134[.]195[.]196[.]43` | IP | Malicious | First Received header (originating MTA) |
| `foresthillrestaurant.com` | Domain | Suspicious | HELO hostname — likely compromised legitimate domain |
| `capchrist.org` | Domain | Suspicious | PTR hostname — chain mismatch with HELO |
| `216[.]244[.]76[.]116` | IP | Suspicious | Second-hop Received from `efianalytics.com` |
| `hxxps://storage[.]googleapis[.]com/hqyoqzatqthj/aemmfcylvxeo[.]html` | URL | Phishing | All `<a href>` in body |
| `storage.googleapis.com` | Domain | Not suspicious at domain level / Suspicious in URL context | URL parser — see Step 6 analysis |
| `13945ecc33afee74ac7f72e1d5bb73050894356c4bf63d02a1a53e76830567f5` | VT Body SHA-256 | Phishing | VirusTotal URL scan response body |
| Marketo-style headers (`X-MarketoID`, `Feedback-ID`, `X-PVIQ`) | Header artifact | Suspicious | Faked legitimacy headers |
| `[an18]@itlgopk.uk` | Email | Operator artifact | To header — unsubstituted bulk mailer template variable |

> [!note]
> **Defang URLs and IPs in writeups.** Replace `http` with `hxxp` and `.` with `[.]` in domains and IPs. Live phishing infrastructure is a click away from someone in your future who is reading your writeup. The discipline costs nothing.

> [!tip]
> **Name the source tool when documenting hashes.** `VT Body SHA-256` is unambiguous. "Body hash" alone could mean four different things (URL response body hash, email body hash, DKIM `bh=` value, hash of the domain string). Different tools compute different hashes against different artifacts; always name the source.

---

## Triage

Standard phishing playbook decision tree applied to this artifact-only challenge:

1. **Was the email delivered?** → Yes (the artifact exists)
2. **Did any user open it?** → N/A (no live mailbox to query)
3. **Did any user click links or open attachments?** → N/A
4. **Did execution occur?** → N/A (no attachments — credential harvest only)
5. **Were credentials entered?** → N/A

For artifact-only challenges the investigation collapses to: prove malicious intent, identify the harvest mechanism, document the IOC chain, recommend response actions for the equivalent corporate scenario.

---

## Step 1 — Extract and Open the Sample

The challenge file `PhishingChallenge.zip` was extracted with the standard malware-sample password `infected`. The contents were a single `.eml` file, opened in Notepad++ as raw text rather than a mail client to prevent rendering of remote images and HTML.

```bash
# Password convention: 'infected' for malware/phishing samples
unzip -P infected PhishingChallenge.zip
file *.eml
# RFC 822 mail, ASCII text, with very long lines, with CRLF line terminators
```

> [!warning]
> **Never open the .eml in your production mail client.** Outlook / Thunderbird will render HTML, fetch remote images (tracking pixel = beacon to attacker that the email was opened), and present clickable links. Use a text editor or a dedicated mail-analysis tool.

---

## Step 2 — Header Analysis: Authentication Results

The email contains ARC-Authentication-Results inserted by Google's MTA when it received the message:

```
ARC-Authentication-Results: i=1; mx.google.com;
       spf=pass (google.com: domain of bounce@rjttznyzjjzydnillquh.designclub.uk.com 
       designates 134.195.196.43 as permitted sender) 
       smtp.mailfrom=bounce@rjttznyzjjzydnillquh.designclub.uk.com
```

| Check | Result | What it tells you |
|---|---|---|
| SPF | Pass | The IP `134.195.196.43` is authorized to send for `designclub.uk.com` (the envelope sender domain). |
| DKIM | None | No DKIM signature present. |
| DMARC | Effectively fail | The visible From domain (`kodehexa.net`) does not align with either the SPF-validated domain (`designclub.uk.com`) or any DKIM signature (none present). |

> [!important]
> **SPF=pass does not mean legitimate.** SPF only validates the envelope sender (Return-Path), not the From header the user sees. The attacker controls `designclub.uk.com` and configured SPF for it correctly — that's why SPF passes. The email is still phishing because the visible From (`kodehexa.net`) is a completely different domain. DMARC would have caught the alignment failure if the recipient's domain had enforced it; Gmail in 2022 did not enforce strict DMARC alignment for incoming mail.

---

## Step 3 — Header Analysis: From / Reply-To / Return-Path

Three different fields, three different domains. Mismatches across them are the smoking gun.

| Field | Value | Aligned with display? |
|---|---|---|
| From (display) | `?P.A.Y.P.A.L?` | — |
| From (address) | `IHKH0MFEWW@kodehexa.net` | No — random alphanumeric local part on an unrelated domain |
| Reply-To | Not set | N/A |
| Return-Path | `bounce@rjttznyzjjzydnillquh.designclub.uk.com` | No — different domain entirely |

> [!warning]
> **Display-name spoofing fools users, header mismatch fools nobody.** The display name `?P.A.Y.P.A.L?` (with junk Unicode separator characters between letters) is free to set. The actual From address is `IHKH0MFEWW@kodehexa.net` — random local-part on a domain unrelated to PayPal. The Return-Path is on a third domain. Three domains involved, none of them PayPal.

The junk separator characters around the display name (`?P.A.Y.P.A.L?`) are deliberate — they break naive keyword-matching email filters that look for the literal string "PayPal" as a brand-impersonation flag while still rendering as recognizable to humans.

---

## Step 4 — Received Chain Reconstruction

Reading bottom-up:

```
Received: from efianalytics.com (efianalytics.com. 216.244.76.116)        ← upstream relay
Received: from foresthillrestaurant.com (capchrist.org. [134.195.196.43])  ← originating
        by mx.google.com with ESMTP                                        ← Google receives
```

Reconstructed path:

```
134.195.196.43 (HELO foresthillrestaurant.com / PTR capchrist.org)
  → 216.244.76.116 (efianalytics.com)
    → mx.google.com (Gmail recipient MTA)
```

Originating IP: `134.195.196.43`. Multiple infrastructure mismatches at this hop:
- **HELO/PTR mismatch:** Server announces itself as `foresthillrestaurant.com`, but the reverse DNS resolves to `capchrist.org`. Two unrelated domains chained for sending.
- **Neither domain is PayPal infrastructure.** Real PayPal email originates from `paypal.com` MTAs.

> [!warning]
> **Originating IP tells you where, not who.** The bottom of the Received chain identifies the sending MTA, but it doesn't tell you whether the sender was the attacker or a compromised legitimate user. In this case, the HELO/PTR mismatch (`foresthillrestaurant.com` vs `capchrist.org`) suggests both domains may be compromised or both are throwaway attacker infrastructure. Always correlate against the user's typical authentication patterns before attributing intent — but for clearly external phishing like this, originating IP = attacker.

---

## Step 5 — IP and Domain Enrichment

Enrichment was conceptual (lab artifact, not a live engagement), but the indicators to lookup:

| Source | Indicator | Expected finding |
|---|---|---|
| whois (IP) | `134.195.196.43` | Hosting provider unrelated to PayPal; owned by some VPS/hosting reseller |
| whois (domain) | `kodehexa.net` | Random/recently-registered, unrelated to PayPal |
| whois (domain) | `designclub.uk.com` | `uk.com` is a third-level public suffix (registrar: CentralNic). Often used for cheap throwaway domains. |
| AbuseIPDB | `134.195.196.43` | Likely flagged for spam/phishing reports |
| VirusTotal | All four hostnames | Likely flagged by multiple email-reputation vendors |

> [!tip]
> **The `uk.com` second-level pattern is a cheap-throwaway tell.** `uk.com` is a CentralNic-operated commercial alternative to `.co.uk` — anyone can register a `.uk.com` domain without UK registration requirements. Combined with the random subdomain `rjttznyzjjzydnillquh` underneath, this is bulk-mailer infrastructure: register one parent, generate unique subdomains per campaign so individual subdomains can be burned without losing the parent.

---

## Step 6 — URL Analysis

Pull URLs from the body:

```bash
grep -oE 'href="[^"]+"' phishing.eml | sort -u
```

All `<a href>` attributes in the email body point to the same destination:

```
hxxps://storage[.]googleapis[.]com/hqyoqzatqthj/aemmfcylvxeo[.]html
       #QORHNZC44FT4[.]QORHNZC44FT4?dYCTywccxr3jcxxrmcdcKBdmc5D6qfcJVcbbb4M
```

The "primary call-to-action" link, the "Confirm delivery" button, and even the "Unsubscribe" links all resolve to the same URL with minor query-string variations. Legitimate marketing email has multiple destinations: the brand site, a separate unsubscribe URL on a different domain, social media links. When every clickable element in an email goes to the same place, the email exists for one purpose.

| URL (defanged) | urlscan verdict | Domain | Path |
|---|---|---|---|
| `hxxps://storage[.]googleapis[.]com/hqyoqzatqthj/aemmfcylvxeo[.]html#...` | Malicious | `storage.googleapis.com` | `/hqyoqzatqthj/aemmfcylvxeo.html` |

urlscan.io result: `019e05b9-6740-758d-b6ff-b7a5820219ea` (HTTP transaction served from a Google Frankfurt edge node, ASN15169 GOOGLE).

VT Body SHA-256: `13945ecc33afee74ac7f72e1d5bb73050894356c4bf63d02a1a53e76830567f5`

> [!important]
> **Reputation lookups answer "is this domain bad," not "is this URL bad."** `storage.googleapis.com` is legitimate Google Cloud Storage — owned by Google, perfect domain reputation, valid TLS by default. The malicious thing is not the domain; it's the bucket and object path (`/hqyoqzatqthj/aemmfcylvxeo.html`). The phishing HTML is hosted in an attacker-controlled GCS bucket. Same pattern works on `s3.amazonaws.com`, `*.blob.core.windows.net`, `*.web.app`, `*.cloudfront.net`, `*.workers.dev`, raw GitHub Pages, and Firebase. Domain blocklists do not catch this. URL detonation does.

> [!warning]
> **Two answers, two framings on Q3 ("Is the domain suspicious?").** At the domain level, `storage.googleapis.com` is not suspicious — Google owns it, reputation is bulletproof, blocking it would break Google Cloud for the entire enterprise. At the contextual SOC analyst level, the domain *as used in this email* is suspicious because the URL it serves is malicious. LetsDefend's grading expected the contextual answer ("Yes"). Document both framings — the nuance matters for cloud-storage-abuse cases generally.

### Cloud-storage abuse — why phishers love it

1. **Bulletproof domain reputation.** No domain blocklist will block `storage.googleapis.com`.
2. **Free TLS.** The padlock icon shows up automatically with a valid Google certificate.
3. **Slow takedowns.** Reporting a malicious bucket goes through Google's abuse process, not a registrar.
4. **Brand confusion.** Users see "google" in the URL and stop reading.

The takedown lever for cloud-storage-hosted phishing is the bucket and object — never the domain.

---

## Step 7 — Body Content Analysis

The email is in German. Pretext: PayPal-themed "rewards" lure offering a €1000 PayPal voucher for "confirming delivery."

| Element | Observation |
|---|---|
| Pretext | Account/reward verification — recipient identified as "Kunde Nr. 12819202501" of "AU Paypal Rewards" with a delivery awaiting since 09.08.2022 |
| Urgency cues | "Wir warten seit dem 09.08.2022" ("we have been waiting since...") creates time pressure |
| Trust cues | PayPal-style branding (color codes `#27377C` = PayPal blue, `#24A0D5` = PayPal lighter blue), table layout with "Kontoinformationen" mimicking transactional email |
| Personalization | Recipient's email address echoed back ("Krystyalia@gmail.com") to suggest the email is targeted/legitimate |
| Call to action | "Setzen Sie die Lieferung fort" ("Continue delivery") button → phishing URL |
| Tells | Typos in German (`fr` instead of `für`, `besttigen` instead of `bestätigen`), missing umlauts throughout — the attacker's German is poor or character encoding was mishandled |

Translation of the core lure:

> "Hello! You are customer no. 12819202501 of AU Paypal Rewards and we have been waiting since 08/09/2022 for your confirmation. This delivery is for you. To activate the delivery, please confirm. [Confirm delivery] PayPal voucher card 1000."

---

## Operator Tells — Mistakes That Tipped the Investigation

This sample is unusually rich in operator artifacts. Each one is a generalizable detection pattern worth banking.

### Tell 1 — Unsubstituted bulk-mailer template variable

```
To: <[an18]@itlgopk.uk>
```

The `[an18]` in square brackets is a **template placeholder** that should have been substituted with the recipient's actual address before sending. The attacker's bulk-mailing tool did the string replacement on the `Delivered-To` field but missed the `To` field. Real corporate email never has bracketed placeholders in routing headers.

### Tell 2 — Recycled HTML title from a different campaign

```html
<title>&#87;&#97;&#108;&#109;&#97;&#114;&#116;&#65;&#109;&#97;&#122;&#111;&#46;&#99;&#111;&#109;</title>
```

Decoded from HTML entities, this is **`WalmartAmazo.com`**. The attacker reused an HTML email template from a different phishing campaign (Walmart/Amazon brand impersonation) and forgot to update the title tag when retooling for PayPal. The HTML entity encoding is itself a legacy obfuscation against keyword-based filters — but the recycled title gives away that this is mass-produced phishing infrastructure, not a targeted operation.

### Tell 3 — Hash poisoning

```html
<style>9yjf8g7o9ty7n5ym5x5xqm5hurb8mop8</style>
```

```
ggtwfouyfnynwgqololxakgwudhtkvnhogafpjgctzkzazptiapkkouipkgecsgsspf...
```

Random unique strings inserted in every send (one in a `<style>` tag, one in the plaintext alternative). Email filters often hash the email body to detect known campaigns and block subsequent identical sends. By inserting different random strings per send, the attacker ensures every email body hashes differently — defeating signature-based detection while leaving the attack content unchanged.

### Tell 4 — Faked legitimacy headers

```
X-MarketoID: vKD-Gha-mqeegooa:0:jJKk4V:9:oB3EVd:besLKX8VE
Feedback-ID: 1.us-east-1.psHyoMfnH8hkuQnF72JGzzQK1By9IkayShm7uIk1GIc=:AmazonSES
X-PVIQ: mkto-RdMCgBVWW-NB6yqY-hZCeCx-FdLezk
```

Marketo and Amazon SES are major legitimate marketing-email infrastructure. Phishers add these headers to mimic legitimate marketing email so naive heuristic filters that allowlist Marketo/SES senders let the message through. The headers are syntactically plausible but the originating IP (`134.195.196.43`) is unrelated to either Marketo's or Amazon SES's actual sending infrastructure.

### Tell 5 — Display-name spoofing with character separators

```
From: "?P.A.Y.P.A.L?" <IHKH0MFEWW@kodehexa.net>
```

The display name uses non-printing or punctuation separator characters around the brand name. Renders as recognizable "PAYPAL" to humans while breaking naive string-match filters that look for "paypal" as a literal substring in From-line display names.

### Tell 6 — HELO/PTR mismatch

```
Received: from foresthillrestaurant.com (capchrist.org. [134.195.196.43])
```

Server announces one hostname, reverse DNS resolves to a different unrelated hostname. Compromised or throwaway domains chained for sending. Legitimate mail infrastructure has matching HELO/PTR pairs.

---

## Verdict & Reasoning

**Verdict:** True Positive — Phishing.

Evidence chain:
1. From, Reply-To absent, and Return-Path on three unrelated domains (`kodehexa.net`, `designclub.uk.com`) — none are PayPal.
2. Display-name spoofing with character separator obfuscation around the brand name.
3. Originating IP HELO/PTR mismatch (`foresthillrestaurant.com` vs `capchrist.org`).
4. Unsubstituted bulk-mailer template variable in To header (`[an18]`) — operator artifact.
5. Recycled HTML title (`WalmartAmazo.com`) hex-encoded — proves template reuse from prior campaign.
6. Hash-poisoning random strings in body — anti-signature-detection technique.
7. Faked Marketo/Amazon SES headers — anti-heuristic-filter technique.
8. All `<a href>` links point to a single URL on attacker-controlled Google Cloud Storage bucket — credential harvest infrastructure.
9. Pretext is a classic "free reward, click to confirm" scam targeting users who have leaked their email address (per the room description: "Your email address has been leaked").

---

## Containment & Response

| Action | Reason | Where executed |
|---|---|---|
| Block sender address `IHKH0MFEWW@kodehexa.net` | Prevent further delivery from this address | Email gateway |
| Block sender domain `kodehexa.net` | Prevent address rotation within same domain | Email gateway |
| Block Return-Path domain `designclub.uk.com` | Sever bulk infrastructure parent | Email gateway / DNS sinkhole |
| Block originating IP `134.195.196.43` | Defense-in-depth at perimeter | Perimeter firewall |
| Report malicious GCS bucket to Google | Get the phishing page taken down at source | Google Cloud abuse process |
| Block phishing URL (full path) at proxy | Prevent clicks from succeeding pre-takedown | Web proxy / browser-isolation rule |
| Quarantine email org-wide via search-and-purge | Pull from any inbox that received it | Mail server or M365 search-and-purge |
| Notify recipients that received the email | Awareness, encourage reporting | Internal comms / SOC report-back |
| If anyone clicked: force credential reset, check for MFA enrollment changes, review authentication logs for impossible-travel | Assume credential compromise | IAM / SIEM |

---

## Reconstructed Attack Chain

```
Attacker registers throwaway domain (kodehexa.net) for From
  + bulk-mailer parent domain (designclub.uk.com) with random subdomain rotation
  + sets up Google Cloud Storage bucket hosting credential-harvest HTML
    → Acquires leaked email address list (recipient: krystyalia@gmail.com)
      → Sends German-language PayPal "rewards" lure via bulk-mailer
        → Email evades filters via display-name obfuscation, hash poisoning,
          faked Marketo/SES headers, no DMARC enforcement upstream
          → User sees PayPal branding + €1000 reward + urgency
            → Clicks "Setzen Sie die Lieferung fort" button
              → Browser fetches storage.googleapis.com phishing page
                → Page mimics PayPal login → credentials POSTed to attacker C2
                  → Attacker reuses credentials against real PayPal,
                    linked email accounts (Krystyalia@gmail.com),
                    and any reused-password services
```

---

## Key Concepts

**SPF, DKIM, and DMARC alignment**
SPF authorizes IPs to send for a domain. DKIM cryptographically signs the message body with the domain's private key. DMARC ties the two to the visible From domain and tells receivers what to do on failure (none / quarantine / reject). All three can pass while the email is still phishing — SPF/DKIM only authenticate the envelope sender and signing domain, not the From header the user sees. In this email, SPF passed for `designclub.uk.com` (the attacker's own domain, correctly configured), but the visible From was `kodehexa.net` — completely different. DMARC would have flagged the alignment failure if the recipient domain had enforced it.

**Display-name spoofing vs domain spoofing**
Display name is a free-text field. Setting it to a brand name with junk separators (`?P.A.Y.P.A.L?`) requires zero infrastructure and works on humans while bypassing naive keyword filters. Domain spoofing — sending mail from a domain you don't control — requires either a misconfigured SPF on the target domain or a relay that doesn't validate. Most modern phishing uses display-name obfuscation because it works on humans and bypasses domain-level controls.

**Cloud-storage phishing**
Phishers host their phishing pages on legitimate cloud storage providers (`storage.googleapis.com`, `s3.amazonaws.com`, Azure Blob, Cloudflare R2/Workers, GitHub Pages, Firebase) because parent-domain reputation is bulletproof and TLS comes free. The malicious thing is the bucket and object path, not the domain. Domain blocklists do not catch this. URL detonation does. The takedown lever is the bucket, requested via the cloud provider's abuse process — never the domain.

**Bulk-mailer artifacts as detection signal**
Bulk-mailer infrastructure leaks operator mistakes that targeted attacks never do: unsubstituted template variables (`[an18]@itlgopk.uk`), recycled HTML titles from prior campaigns (`WalmartAmazo.com`), hash-poisoning random strings, faked-but-malformed legitimacy headers. Each of these is a generalizable pattern — a SOC building detections can match on any one of them with high confidence and low false positive rate.

**VT Body SHA-256 as campaign IOC**
VirusTotal computes a SHA-256 over the HTTP response body when its scanner fetches a URL. This hash fingerprints the page content. Phishing kits frequently serve identical HTML across many domains — the attacker rotates infrastructure, not the kit. Pivoting on the Body SHA-256 surfaces every other domain hosting the same kit, which is the right artifact for campaign-scope hunting.

**Reading Received headers**
Each mail server that handles the message prepends a Received header. The earliest server (originator) is at the bottom of the stack; the most recent is at the top. Reading bottom-up reconstructs the actual path. The originating IP is what you enrich — but originating IP tells you *where* the email came from, not *who's* responsible. Compromised-account phishing produces traffic from legitimate user IPs.

---

## Detection Engineering Notes

If this email had hit a corporate environment with a SIEM, what would catch it earlier?

### Pre-delivery: stop the email at the gateway

```yaml
# Sigma-style detection logic (conceptual)
title: Phishing - Brand impersonation with auth/alignment failure
detection:
  selection_brand_in_display:
    From|contains:
      - 'paypal'
      - 'p.a.y.p.a.l'      # character-separator obfuscation variant
      - 'amazon'
      - 'microsoft'
      - 'docusign'
  selection_no_alignment:
    Authentication-Results|contains: 'spf=pass'
    From_domain|not_in_list: legitimate_brand_domains
  selection_template_leak:
    To|re: '\[\w+\]@'                 # Unsubstituted bulk-mailer placeholder
  condition: selection_brand_in_display and (selection_no_alignment or selection_template_leak)
```

### Pre-delivery practical layers
- **DMARC enforcement** at p=reject for impersonated brands (DMARC-as-a-service like Valimail or homegrown lookups against known-brand allowlists)
- **External-sender banner** + display-name/domain mismatch warning in the email client
- **Newly-registered-domain blocking** at the gateway (`uk.com` second-level patterns are high-risk)
- **User report button** — the cheapest, highest-value detection. Users flag suspect mail to the SOC.
- **Unsubstituted template variable detection** — regex match for bracketed placeholders in routing headers (`To`, `Cc`, `Bcc`)

### Post-delivery: catch the click

```yaml
# Sigma-style detection logic (conceptual)
title: Phishing - Click on cloud-hosted phishing page
detection:
  selection_proxy_click:
    proxy_log:
      destination_domain:
        - 'storage.googleapis.com'
        - 's3.amazonaws.com'
        - '*.blob.core.windows.net'
        - '*.web.app'
        - '*.workers.dev'
      content_type: 'text/html'
      OR
      destination|in_list: newly_registered_domains
  selection_email_referrer:
    proxy_log:
      referrer|contains: 'mail.google.com'
      OR
      referrer|contains: 'outlook.office.com'
  condition: selection_proxy_click AND selection_email_referrer
```

The signal is "user clicked a cloud-storage HTML file from an email client." Cloud-storage providers are not where legitimate businesses host their login pages — they're where phishers host kits. Combined with an email-client referrer, this is high-signal.

### Post-delivery practical layers
- **Inline URL rewriting** at the gateway (Proofpoint URL Defense, Microsoft Safe Links) — destination is fetched and analyzed at click-time, not delivery-time
- **Browser isolation** for cloud-storage HTML referenced from email
- **Conditional access** policies that flag impossible-travel and unusual-ASN logins after click events

> [!important]
> **Detection layers, not detection points.** Email gateway detection prevents delivery. Post-delivery detection assumes delivery succeeded and catches the click. A SOC running only one layer is one filter rotation away from being blind. The bulk-mailer artifacts in this email (template variable, recycled title, hash poisoning) provide multiple independent detection opportunities — each a different layer.

---

## Lessons Learned

1. **Headers are the source of truth, not the rendered email.** Every phishing investigation starts at the headers. The body is what fooled the user; the headers are what proves it was malicious.
2. **SPF=pass is not a verdict.** SPF authenticates the envelope sender, not the visible From. Phishers control their own domains and configure SPF correctly for them. Look at alignment between SPF-validated domain and From domain; misalignment is the actual signal.
3. **Reputation lookups answer "is this domain bad," not "is this URL bad."** Cloud storage providers (GCS, S3, Azure Blob, Firebase) host phishing kits because parent-domain reputation is bulletproof. Always detonate the full URL with path, not just check the domain.
4. **Tool-specific field names beat translated descriptions.** "VT Body SHA-256" is unambiguous. "Body hash" alone could mean four different things (URL response body hash, email body hash, DKIM `bh=` value, hash of the domain string itself). When documenting IOCs, name the source tool and the literal field name. The room's Q4 wording cost ~30 minutes of investigation because of this exact translation problem.
5. **Bulk-mailer mistakes are detection gold.** Unsubstituted template variables, recycled HTML titles from prior campaigns, hash-poisoning random strings, and faked-but-malformed legitimacy headers are all detectable patterns with low false positive rates. Targeted phishing usually doesn't make these mistakes; bulk phishing always does.
6. **Defang every IOC in your notes.** Live phishing infrastructure is a click away from someone in your future who is reading your writeup. `hxxps://` and `[.]` cost nothing.
7. **Both framings can be technically correct simultaneously.** The Q3 ambiguity ("is `storage.googleapis.com` suspicious?") had two defensible answers depending on framing — domain-level (no, Google owns it) versus contextual SOC-analyst (yes, it serves phishing here). Document both framings; the nuance matters for cloud-storage-abuse cases generally.
8. **The verdict is half the job.** Closing a TP without recommending containment actions is half-doing the work. The writeup ends with what the org should *do*, not just what happened — including non-obvious actions like reporting to Google's GCS abuse process.

---

## Tools Used

| Tool | Purpose |
|---|---|
| Notepad++ | Read .eml raw without rendering |
| `grep -oE` | Extract URLs and IPs from headers/body |
| `whois` | Domain and IP registration data |
| `dig` | DNS records (MX, TXT for SPF) |
| MXToolbox Header Analyzer | GUI parsing of Received chain and auth results |
| urlscan.io | Passive URL detonation, screenshots, DOM, network capture |
| VirusTotal | Multi-vendor verdict for URL; Body SHA-256 |
| AbuseIPDB | IP reputation |
| Talos Intelligence | Domain / IP reputation, sender categorization |

---

*LetsDefend — Phishing Email (PayPal DE) | Verdict: True Positive — Phishing*
