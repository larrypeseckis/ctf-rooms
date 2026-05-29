---
tags:
  - CTF
  - TryHackMe
  - writeup
  - osint
  - dfir
  - email-header-analysis
  - vpn-identification
  - insider-threat
  - access-log-analysis
  - epieos
  - google-maps-osint
  - cargo-theft
difficulty: Medium
platform: TryHackMe
date: 2026-04-06
status: Pwned ✅
flags:
  address: Kroměřížská 1281, 768 24 Hulín, Czechia
  suspicious_time: 22:14:09
  tipster_id: BR-0312
  leaker_id: BR-0291
  culprit_name: Radovan Blšťák
---

# Have a Break — TryHackMe

---

## Summary

An OSINT/DFIR investigation into the theft of 413,793 units of KitKat confectionery from a refrigerated truck on the Italy-Poland transit corridor. The investigation pivots across email header forensics, dashcam geolocation, corporate access log analysis, and external OSINT tooling (Epieos, Google Maps contributor profiles) to identify insider BR-0291 as the route leaker. The culprit's OPSEC failure of authenticating with a personal Gmail on a corporate portal enables a reverse email lookup that resolves to Google account name Radovan Blšťák.

---

## Flags

| Question | Answer |
|---|---|
| Full street address of petrol station | `Kroměřížská 1281, 768 24 Hulín, Czechia` |
| Time of suspicious action on March 25th | `22:14:09` |
| Employee ID of anonymous email sender | `BR-0312` |
| Employee ID of employee who leaked shipment details | `BR-0291` |
| Full name of the culprit | `Radovan Blšťák` |

---

## Evidence Files

| File | Contents |
|---|---|
| `exhibit_a.eml` | Anonymous tip email to Brno journalist |
| `exhibit_b.png` | Dashcam image from ORLEN station on D1 |
| `ecta_memo_html.pdf` | ECTA preliminary intelligence assessment |
| `employees.csv` | TransEuro Logistics employee records |
| `access_log.csv` | File access logs for route planning files |
| `comms_export.txt` | Internal messaging export from Route Planning + Dispatch team |

---

## Step 1 — Email Header Analysis (Exhibit A)

The anonymous tip was sent on 27 March 2026 at 23:14 CET from `notmyname2847@gmail.com` to `redakce@novinybrno.cz` (Brno Regional News).

Key headers from the EML file:

```
Received: from [193.32.249.132] ([193.32.249.132])
        by smtp.gmail.com with ESMTPSA id ...
```

The ESMTPSA connection reveals the sender's actual client IP: `193.32.249.132`. This is the IP that authenticated to Gmail's SMTP server.

```
User-Agent: K-9 Mail for Android
```

The sender used K-9 Mail on Android.

IP `193.32.249.132` resolves to **31173 Services AB (AS39351)** in Amsterdam, Netherlands. This is the infrastructure provider for **Mullvad VPN**. The sender routed through a Mullvad VPN exit node to anonymize their connection.

> [!tip] **ESMTPSA is the Money Header**
> In Gmail-originated emails, the lowest `Received: from [IP]` line with ESMTPSA is the client's actual IP. Everything above that is Google's internal mail routing and tells you nothing about the sender.

---

## Step 2 — Dashcam Geolocation (Exhibit B)

The dashcam image (CAM-F, 26.03.2026 22:31:07) shows:

- **ORLEN** branded petrol station canopy
- D1 highway sign: ↑ Olomouc 27 km / ↓ Brno 45 km
- **MYTO CZ** toll system sign
- Fuel prices: Natural 95 = 38.90, Diesel = 36.90, LPG = 17.90 CZK
- Czech license plate **2BR 4827** on a silver Škoda (2BR = Brno region)
- Large HGVs visible in truck parking area

The ECTA memo states the dashcam was recovered from a vehicle stopped near **Hulín** for an unrelated traffic matter.

Using Google Maps to search for ORLEN stations near Hulín on the D1 corridor:

**ORLEN, Kroměřížská 1281, 768 24 Hulín, Czechia**

This station sits on the D1 transit corridor between Italy and Poland. The truck departed Central Italy on the morning of March 26 and would have reached the Czech D1 stretch by evening, consistent with the 22:31 timestamp.

> [!important] **The Hint is "Google Maps"**
> The room explicitly hints to use Google Maps for the address question. Search for ORLEN stations near Hulín on D1 and use the exact Google Maps address format.

---

## Step 3 — Access Log Analysis

The access log (`access_log.csv`) covers March 24-27, 2026. The critical file is `ROUTE_IT_PL_Q1_2026.pdf`, the Italy-Poland route planning document.

Key anomalies for **BR-0291**:

```
2026-03-24,07:11:03,BR-0291,ROUTE_IT_PL_Q1_2026.pdf,AUTH_FAILED
2026-03-24,09:51:07,BR-0291,ROUTE_IT_PL_Q1_2026.pdf,VIEW
2026-03-25,10:05:22,BR-0291,ROUTE_IT_PL_Q1_2026.pdf,VIEW
2026-03-25,22:14:09,BR-0291,ROUTE_IT_PL_Q1_2026.pdf,EXPORT   # <-- SMOKING GUN
```

The **EXPORT** at **22:14:09 on March 25** is the only EXPORT action in the entire access log. Every other action is VIEW, EDIT, AUTH_FAILED, or ACCESS_DENIED. This is the night before the truck departed Italy.

On March 27, IT locked down the IT-PL route files (management directive). All subsequent access attempts returned ACCESS_DENIED:

```
2026-03-27,09:12:07,BR-0291,ROUTE_IT_PL_Q1_2026.pdf,ACCESS_DENIED
2026-03-27,09:14:33,BR-0204,ROUTE_IT_PL_Q1_2026.pdf,ACCESS_DENIED
2026-03-27,09:18:55,BR-0334,ROUTE_IT_PL_Q1_2026.pdf,ACCESS_DENIED
2026-03-27,09:22:41,PR-0122,ROUTE_IT_PL_Q1_2026.pdf,ACCESS_DENIED
```

Only BR-0255 (IT Systems) could still view the file after lockdown.

> [!warning] **EXPORT vs VIEW**
> In file access logs, an EXPORT action means the user downloaded or extracted the file from the system. This is a fundamentally different operation from VIEW. A late-night EXPORT of a sensitive route file the night before a shipment departure is a textbook insider threat indicator.

---

## Step 4 — Internal Comms Analysis

The comms export (`comms_export.txt`) reveals two critical events:

**The kraliknovak09@gmail.com access attempt (March 24):**

BR-0255 (IT Systems) flagged an external email attempting to access the route planning shared folder:

```
[2026-03-24 09:11] br0255@transeuro-log.cz
Reminder to all staff — personal email addresses must not be
used for accessing or sharing company files. This morning a
request was received from an external address
(kraliknovak09@gmail.com) to access files in the route
planning shared folder. The request was blocked.
```

This Gmail address connects to BR-0291 via their hometown: **Králice nad Oslavou** (králík = rabbit in Czech, a natural nickname derived from the town name). "Novák" is the surname component.

**The ORLEN service area reference (March 17):**

```
[2026-03-17 11:34] br0204@transeuro-log.cz
Still approved. ORLEN service area on D1, just before the
Olomouc junction. Good overnight parking, 24h fuel. It is
what most drivers use on that corridor.
```

This confirms the ORLEN station on D1 was the designated overnight stop for the IT-PL route, corroborating Exhibit B.

---

## Step 5 — Identifying the Anonymous Tipster (BR-0312)

The anonymous email sender is **BR-0312** (Dispatch Operator, Brno office, hometown Olomouc).

Evidence:

- BR-0312 was **on the system the same night** as the suspicious EXPORT. They edited DRIVER_SCHEDULE_WK13.xlsx at **23:41:17 on March 25**, roughly 90 minutes after BR-0291's EXPORT at 22:14:09
- The tipster wrote: "I saw unusual activity in our internal system the night before departure" — BR-0312 was online and would have observed the anomaly in real time
- BR-0312 also worked late on March 24 (editing at 23:12:04), establishing this as their normal work pattern
- The tip was sent to **Brno Regional News** — BR-0312 works in the Brno office
- BR-0312 is a Dispatch Operator from Olomouc, not route planning staff, which explains their statement "I do not know who to trust inside the company right now"

> [!note] **The Tipster is Not the Leaker**
> BR-0312 witnessed the anomalous access while doing legitimate late-night dispatch work. They chose to report anonymously through a journalist rather than internally because they didn't know who else might be involved. They used a burner Gmail (notmyname2847), K-9 Mail on Android, and Mullvad VPN to protect their identity.

---

## Step 6 — OPSEC Failure and OSINT Pivot to Real Name

**The AUTH_FAILED at 07:11:03 on March 24** was not a wrong password. BR-0291 accidentally authenticated to the corporate portal using their personal email `kraliknovak09@gmail.com` instead of their corporate credentials `br0291@transeuro-log.cz`.

This is the OPSEC failure that links BR-0291 to a real identity.

**Epieos reverse email lookup** on `kraliknovak09@gmail.com` returns:

| Field | Value |
|---|---|
| Google ID | `103790956576446810107` |
| Google Maps profile | `https://www.google.com/maps/contrib/103790956576446810107` |
| Google Calendar | `kraliknovak09@gmail.com` |

The **Google Maps contributor profile** displays the account holder's name:

**Radovan Blšťák**

> [!tip] **Epieos for Gmail OSINT**
> Epieos (epieos.com) queries Google's public infrastructure to determine if a Gmail address has an associated Google account, and links to the Google Maps contributor profile where the display name is visible. This is a standard OSINT pivot for attributing Gmail addresses to real identities.

---

## Attack Chain Summary

```
Exhibit A email headers → IP 193.32.249.132 → Mullvad VPN (AS39351)
  → Sender: BR-0312 (anonymous tipster, witnessed late-night access)

Exhibit B dashcam → ORLEN D1 near Hulín → Kroměřížská 1281, 768 24 Hulín
  → Truck on IT-PL corridor at 22:31 on night of theft

Access logs → BR-0291 EXPORT at 22:14:09 on March 25
  → Only EXPORT in entire log → night before truck departure

Comms → kraliknovak09@gmail.com blocked accessing route files
  → "králík" = Králice nad Oslavou (BR-0291 hometown)

AUTH_FAILED → BR-0291 used personal Gmail on corporate portal
  → kraliknovak09@gmail.com = BR-0291's personal email

Epieos → Google account ID 103790956576446810107
  → Google Maps contributor profile
  → Display name: Radovan Blšťák
```

---

## Key Concepts

**Email Header Forensics**

Email headers are read bottom-to-top. The lowest `Received:` line with an ESMTPSA tag shows where the sender's client connected from. In Gmail-originated messages, this is the only header that reveals the sender's actual IP. All subsequent Received headers are Google's internal routing infrastructure. The ESMTPSA designation means the sender authenticated with a username and password, confirming this was the originating connection rather than a relay.

**Insider Threat Indicators in Access Logs**

Insider threat detection relies on identifying anomalous actions relative to baseline behavior. An EXPORT action on a sensitive file is inherently higher risk than a VIEW because it moves data outside the system boundary. When that EXPORT occurs outside business hours, on the eve of a related operational event, and from a user who has also attempted access through an unauthorized personal email, the pattern meets multiple insider threat indicators simultaneously.

**OSINT Email-to-Identity Pivot via Epieos**

Epieos leverages Google's public API endpoints to determine if a Gmail address has an associated Google account. When a match is found, it returns the Google ID, which can be used to construct a Google Maps contributor URL. If the account holder has left reviews or contributions, their display name is publicly visible on this profile. This technique works because most people set their real name on their Google account and never consider that it's discoverable through their email address.

**VPN Attribution via IP-to-ASN Mapping**

Commercial VPN providers lease IP space from hosting companies. When a source IP is identified in email headers or server logs, mapping it to its ASN (Autonomous System Number) reveals the hosting provider. Known VPN providers like Mullvad operate through specific hosting companies (31173 Services AB / AS39351). While VPNs obscure the user's real IP, identifying the VPN provider itself is straightforward through ASN lookups. This narrows the anonymization method used, even if it doesn't directly identify the user.

**Czech License Plate Geography**

Czech vehicle registration plates encode regional information. The prefix "2BR" indicates registration in the Brno region (Jihomoravský kraj). Combined with the location and timestamp, a plate number can establish that a Brno-registered vehicle was present at a specific point on the transit corridor during the window of the theft.

---

## Tools

| Tool | Purpose |
|---|---|
| Epieos | Reverse email lookup to find associated Google account |
| Google Maps | Geolocation of petrol station from dashcam image |
| IPinfo.io | IP address lookup, ASN identification, VPN detection |
| bgp.tools | ASN-to-organization mapping (31173 Services AB → Mullvad) |

---

## Lessons Learned

1. **EXPORT actions in access logs deserve elevated scrutiny.** VIEW is passive, EXPORT is active data exfiltration. Any EXPORT of sensitive files outside business hours should trigger an alert, especially in proximity to related operational events.

2. **OPSEC failures cascade.** BR-0291's single mistake of using a personal Gmail on a corporate portal created the entire attribution chain. One AUTH_FAILED log entry connected an anonymous employee ID to a real email, which connected to a Google account, which connected to a real name. A single credential slip undid all other precautions.

3. **Late-night system activity is a double-edged sword.** BR-0291's late-night EXPORT was the incriminating action, but it was also visible to BR-0312 who happened to be working late on dispatch schedules. Insider threats often assume they're the only one on the system after hours.

4. **Google account display names are a persistent OSINT vector.** Most people create Google accounts with their real names and never change them. Epieos and similar tools exploit Google's public infrastructure to resolve email addresses to these display names. If you're trying to operate anonymously, a personal Gmail is a liability.

5. **The anonymous tipster matters as much as the culprit.** BR-0312 used good OPSEC (Mullvad VPN, K-9 Mail, burner Gmail) to report what they witnessed. Understanding who tipped off investigators and how they protected themselves is as important as identifying the perpetrator.

---

## Tools Used

| Tool | Purpose |
|---|---|
| Epieos | Reverse email lookup, Google account discovery |
| Google Maps | Petrol station geolocation, contributor profile name resolution |
| IPinfo.io | IP geolocation, ASN lookup, VPN detection |
| bgp.tools | ASN ownership verification (AS39351 → 31173 Services AB → Mullvad) |
| NetworksDB.io | ASN-to-organization mapping, IP range verification |

---

*TryHackMe — Have a Break | Pwned*

