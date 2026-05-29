---
tags:
  - SOC
  - LetsDefend
  - blue-team
  - cloud-security
  - gcp
  - google-cloud
  - cloud-audit-logs
  - insider-threat
  - service-account-compromise
  - cloud-storage
  - data-exfiltration
  - privilege-escalation-attempt
  - mitre-t1530
  - mitre-t1548
  - mitre-t1078-004
difficulty: Medium
platform: LetsDefend
date: 2026-05-09
status: Closed
verdict: True Positive — Compromised GCP Service Account Used for Privilege Escalation Attempt and Data Exfiltration
alert_id: LD-GCP-Cloud-Compromise
---

# Google Cloud Compromise — LetsDefend

## Summary

A GCP Cloud Audit Log file containing six entries documented a complete insider threat / credential compromise attack against the `cryptostartup` GCP project. A developer impersonated a service account identity (`cloud-storage-helper@cryptostartup.iam.gserviceaccount.com`) and used it to attempt privilege escalation via `gcloud` (three `EnableService` calls — all denied with code 7), then pivoted to what the compromised identity could access — Google Cloud Storage — using `gsutil` to enumerate buckets, list objects in `importantbucket`, and exfiltrate `secretcode.java`. All activity originated from IP `178.132.108.38` (Romania) on a macOS device. The entire attack chain was visible in six log entries with no tooling required beyond reading JSON.

---

## Artifact Metadata

| Field | Value |
|---|---|
| Log format | Google Cloud Audit Log (JSON array) |
| Log entries | 6 |
| Time window | 2023-07-27 00:16:24Z → 2023-07-27 00:17:36Z (72 seconds total) |
| Log types | `cloudaudit.googleapis.com/activity` (Admin) + `cloudaudit.googleapis.com/data_access` |
| Analysis tools | JSON reading (no tooling required) |

---

## Flags / Answers

| # | Question | Answer |
|---|---|---|
| 1 | Project name | `cryptostartup` |
| 2 | Compromised GCP identity | `cloud-storage-helper@cryptostartup.iam.gserviceaccount.com` |
| 3 | Source IP address | `178.132.108.38` |
| 4 | Country of origin | `Romania` |
| 5 | Attack device | `Macintosh; Intel Mac OS X 22.5.0` |
| 6 | First failed API call | `google.api.serviceusage.v1.ServiceUsage.EnableService` |
| 7 | Enumerated storage bucket | `importantbucket` |
| 8 | API call used for exfiltration | `storage.objects.get` |
| 9 | CLI tool used | `gsutil` |
| 10 | Exfiltrated file | `secretcode.java` |

---

## IOCs Extracted

| Indicator | Type | Notes |
|---|---|---|
| `cloud-storage-helper@cryptostartup.iam.gserviceaccount.com` | GCP Identity | Compromised service account |
| `65a191ac98d4437057ff564b0093b88355e1a478` | Service Account Key | Key used to authenticate the attacker |
| `178.132.108.38` | IP | Attacker's source IP (Romania) |
| `Macintosh; Intel Mac OS X 22.5.0` | User-Agent | Attacker's device fingerprint |
| `gsutil/5.10 (darwin)` | Tool | gsutil version used for storage operations |
| `gcloud/390.0.0` | Tool | gcloud version used for privilege escalation attempts |
| `importantbucket` | GCS Bucket | Target storage bucket |
| `secretcode.java` | Filename | Exfiltrated file |
| `projects/_/buckets/importantbucket/objects/secretcode.java` | Resource path | Full GCP resource path of exfiltrated file |
| `421111031168` | Project number | Numeric project ID for `cryptostartup` |

---

## GCP Audit Log Field Reference

GCP Cloud Audit Logs are JSON objects. The key fields for security investigation:

| Investigation Goal | Log Field Path |
|---|---|
| Project name | `resource.labels.project_id` |
| Identity performing action | `protoPayload.authenticationInfo.principalEmail` |
| Service account key used | `protoPayload.authenticationInfo.serviceAccountKeyName` |
| Source IP | `protoPayload.requestMetadata.callerIp` |
| CLI tool / browser / SDK | `protoPayload.requestMetadata.callerSuppliedUserAgent` |
| API method called | `protoPayload.methodName` |
| Success or failure | `protoPayload.status.code` (absent or `{}` = success; non-zero = failure) |
| Failure reason | `protoPayload.status.message` |
| Resource acted on | `protoPayload.resourceName` |
| Storage bucket | `resource.labels.bucket_name` |
| Timestamp | `timestamp` (UTC) |
| Log type | `logName` (activity = Admin, data_access = Data Access) |

> [!tip]
> **`jq` is the fastest tool for GCP log analysis when logs are in JSON format.** Install with `sudo apt-get install -y jq` on Kali. Key queries:
> ```bash
> # Get all unique identities
> cat logs.json | jq '.[].protoPayload.authenticationInfo.principalEmail' | sort -u
>
> # Get all failed calls (status.code != 0)
> cat logs.json | jq '.[] | select(.protoPayload.status.code != null) | {time: .timestamp, method: .protoPayload.methodName, error: .protoPayload.status.message}'
>
> # Get all API calls in chronological order
> cat logs.json | jq 'sort_by(.timestamp) | .[] | {time: .timestamp, method: .protoPayload.methodName, resource: .protoPayload.resourceName}'
>
> # Extract user-agent strings
> cat logs.json | jq '.[].protoPayload.requestMetadata.callerSuppliedUserAgent' | sort -u
> ```

---

## Attack Timeline (Chronological)

Reading the six log entries sorted by timestamp:

```
2023-07-27 00:16:24Z  [ERROR] EnableService compute.googleapis.com      ← FAILED (code 7)
  gcloud command: gcloud.compute.firewall-rules.list
  Attacker tries to enable Compute API to enumerate/create firewall rules

2023-07-27 00:16:43Z  [ERROR] EnableService compute.googleapis.com      ← FAILED (code 7)
  gcloud command: gcloud.compute.firewall-rules.create
  Attacker tries to create a firewall rule (Compute API still not enabled)

2023-07-27 00:17:03Z  [ERROR] EnableService cloudresourcemanager.googleapis.com ← FAILED (code 7)
  gcloud command: gcloud.projects.get-iam-policy
  Attacker tries to read IAM policy (needs Resource Manager API)

2023-07-27 00:17:11Z  [INFO]  storage.buckets.list                      ← SUCCESS
  gsutil command: ls
  Attacker pivots to storage — lists all buckets in the project

2023-07-27 00:17:18Z  [INFO]  storage.objects.list on importantbucket   ← SUCCESS
  gsutil command: ls
  Attacker lists objects inside importantbucket

2023-07-27 00:17:36Z  [INFO]  storage.objects.get secretcode.java       ← SUCCESS
  gsutil command: cp
  Attacker downloads secretcode.java from importantbucket
```

**Total attack duration: 72 seconds.** From first failed EnableService to successful exfiltration, the attacker pivoted from a failed escalation attempt to successful data theft in just over a minute. This indicates a pre-planned attack with prior knowledge of the target bucket and file — not reconnaissance-driven.

---

## Step 1 — Project and Identity (Q1, Q2)

Every log entry contains consistent values:

```json
"resource": {
  "labels": {
    "project_id": "cryptostartup"
  }
},
"protoPayload": {
  "authenticationInfo": {
    "principalEmail": "cloud-storage-helper@cryptostartup.iam.gserviceaccount.com",
    "serviceAccountKeyName": "//iam.googleapis.com/projects/cryptostartup/serviceAccounts/cloud-storage-helper@cryptostartup.iam.gserviceaccount.com/keys/65a191ac98d4437057ff564b0093b88355e1a478"
  }
}
```

**Q1 — Project: `cryptostartup`**
**Q2 — Compromised identity: `cloud-storage-helper@cryptostartup.iam.gserviceaccount.com`**

The service account key `65a191ac98d4437057ff564b0093b88355e1a478` is the credential the attacker used. This key should be immediately revoked and rotated as part of incident response. The key name format (`//iam.googleapis.com/...`) confirms it's a user-managed key, not a GCP-managed key — user-managed keys have longer lifetimes and are more frequently compromised.

> [!note]
> **Service account key compromise is one of the most common GCP attack vectors.** Developers frequently commit service account JSON key files to source repositories, include them in Docker images, or leave them in accessible storage. The scenario description ("a greedy developer attempted to steal the code by impersonating another Google Cloud identity") is consistent with a developer finding a coworker's service account key and using it to access resources they shouldn't have.

---

## Step 2 — Source IP and Device (Q3, Q4, Q5)

```json
"requestMetadata": {
  "callerIp": "178.132.108.38",
  "callerSuppliedUserAgent": "google-cloud-sdk gcloud/390.0.0 command/gcloud.compute.firewall-rules.list ... (Macintosh; Intel Mac OS X 22.5.0)"
}
```

**Q3 — Source IP: `178.132.108.38`**
**Q4 — Country: `Romania`** (via IP geolocation — multiple providers show Bucharest, Romania)
**Q5 — Device: `Macintosh; Intel Mac OS X 22.5.0`**

> [!warning]
> **IP geolocation databases disagree on this IP.** Multiple providers geolocate `178.132.108.38` to Bucharest, Romania. The room accepted `Romania` (capitalized, full country name). Other formats tried and rejected: `Europe`, `RO`. When a room asks for country of origin, try the full English country name with proper capitalization before trying ISO codes or region names.

Two CLI tools visible in the user-agent strings:
- **`gcloud/390.0.0`** — used for the privilege escalation attempts (EnableService calls)
- **`gsutil/5.10 (darwin)`** — used for the successful storage operations

The `(darwin)` in the gsutil user-agent confirms macOS. The `Macintosh; Intel Mac OS X 22.5.0` from the gcloud user-agent gives the full device fingerprint.

---

## Step 3 — Privilege Escalation Attempts (Q6)

Three consecutive failed API calls, all with `status.code: 7` (gRPC PERMISSION_DENIED):

```json
{
  "protoPayload": {
    "status": {
      "code": 7,
      "message": "Permission denied to enable service [compute.googleapis.com]"
    },
    "methodName": "google.api.serviceusage.v1.ServiceUsage.EnableService"
  },
  "severity": "ERROR",
  "timestamp": "2023-07-27T00:16:24.221685Z"
}
```

**Q6 — First failed API call: `google.api.serviceusage.v1.ServiceUsage.EnableService`**

The attacker's intent chain:
1. `gcloud compute firewall-rules list` → requires Compute API → tried to enable Compute API → DENIED
2. `gcloud compute firewall-rules create` → same API requirement → DENIED
3. `gcloud projects get-iam-policy` → requires Cloud Resource Manager API → tried to enable it → DENIED

This is a privilege escalation pattern: the compromised service account has `serviceusage.services.enable` listed as `granted: true` for the underlying `servicemanagement.services.bind` permission — but the outer `serviceusage.services.enable` on the project is denied. The attacker understood GCP's permission model well enough to try enabling APIs as an escalation path.

> [!note]
> **Attempting to enable GCP APIs from a service account is a privilege escalation red flag.** Service accounts should never need to enable APIs — that's an administrative action. A service account calling `ServiceUsage.EnableService` warrants immediate investigation regardless of whether it succeeds.

---

## Step 4 — Storage Enumeration and Exfiltration (Q7, Q8, Q9, Q10)

After the escalation failures, the attacker pivoted to storage using `gsutil`:

**Bucket enumeration (Q7):**
```json
{
  "protoPayload": {
    "methodName": "storage.buckets.list",
    "requestMetadata": {
      "callerSuppliedUserAgent": "apitools Python/3.11.3 gsutil/5.10 (darwin) analytics/disabled interactive/True command/ls"
    }
  },
  "timestamp": "2023-07-27T00:17:11Z"
}
```

**Object listing:**
```json
{
  "protoPayload": {
    "methodName": "storage.objects.list",
    "resourceName": "projects/_/buckets/importantbucket"
  },
  "timestamp": "2023-07-27T00:17:18Z"
}
```

**Q7 — Enumerated bucket: `importantbucket`**

**Exfiltration (Q8, Q9, Q10):**
```json
{
  "protoPayload": {
    "methodName": "storage.objects.get",
    "resourceName": "projects/_/buckets/importantbucket/objects/secretcode.java",
    "requestMetadata": {
      "callerSuppliedUserAgent": "apitools Python/3.11.3 gsutil/5.10 (darwin) analytics/disabled interactive/True command/cp"
    },
    "authorizationInfo": [{
      "resource": "projects/_/buckets/importantbucket/objects/secretcode.java",
      "permission": "storage.objects.get",
      "granted": true
    }]
  },
  "timestamp": "2023-07-27T00:17:36Z"
}
```

**Q8 — Exfiltration API call: `storage.objects.get`**
**Q9 — CLI tool: `gsutil`**
**Q10 — Exfiltrated file: `secretcode.java`**

The `command/cp` in the user-agent confirms this was a `gsutil cp` command — an explicit file copy/download. The `granted: true` in `authorizationInfo` confirms the download succeeded. The service account had `storage.objects.get` permission on the bucket — the least-privilege principle was violated by granting a "cloud-storage-helper" account read access to sensitive IP.

---

## Reconstructed Attack Chain

```
Attacker obtains service account key for
  cloud-storage-helper@cryptostartup.iam.gserviceaccount.com
  (key: 65a191ac98d4437057ff564b0093b88355e1a478)
  ↓
From Romania (178.132.108.38) on macOS:
  ↓
00:16:24 UTC — gcloud compute firewall-rules list
  → Requires Compute API → EnableService compute.googleapis.com → DENIED
  ↓
00:16:43 UTC — gcloud compute firewall-rules create
  → Same API dependency → DENIED
  ↓
00:17:03 UTC — gcloud projects get-iam-policy
  → Requires Resource Manager API → EnableService cloudresourcemanager.googleapis.com → DENIED
  ↓
Pivot: escalation failed, use existing storage permissions
  ↓
00:17:11 UTC — gsutil ls
  → storage.buckets.list → SUCCESS
  → Discovers: importantbucket
  ↓
00:17:18 UTC — gsutil ls gs://importantbucket
  → storage.objects.list → SUCCESS
  → Discovers: secretcode.java
  ↓
00:17:36 UTC — gsutil cp gs://importantbucket/secretcode.java .
  → storage.objects.get → SUCCESS
  → secretcode.java exfiltrated
```

---

## Verdict and Analysis

**Verdict:** True Positive — Compromised Service Account Credential Used for Privilege Escalation Attempt and Successful Data Exfiltration

**Root cause:** Service account key compromise. The `cloud-storage-helper` service account had a user-managed key (`65a191ac...`) that was obtained by the attacker. User-managed service account keys are long-lived credentials that can be extracted from source code, configuration files, or developer workstations.

**Attack sophistication:** Medium. The attacker understood GCP's API enablement model and attempted to leverage it for escalation. The rapid pivot to storage after escalation failure (11 seconds between last ERROR and first INFO) suggests pre-planned fallback strategy, indicating prior knowledge of the bucket and its contents.

**Blast radius:** `secretcode.java` (proprietary source code) confirmed exfiltrated. No persistence mechanisms observed — no IAM modifications, no new service accounts created, no VM instances launched. The attack was opportunistic/targeted at the code file specifically.

---

## Containment and Response

| Action | Priority | Details |
|---|---|---|
| Revoke service account key `65a191ac98d4437057ff564b0093b88355e1a478` | **IMMEDIATE** | `gcloud iam service-accounts keys delete 65a191ac98d4437057ff564b0093b88355e1a478 --iam-account=cloud-storage-helper@cryptostartup.iam.gserviceaccount.com` |
| Rotate all other keys for `cloud-storage-helper` | **IMMEDIATE** | Check for other active keys: `gcloud iam service-accounts keys list --iam-account=cloud-storage-helper@...` |
| Audit all actions by this identity in the last 90 days | High | Pull full audit log history for the service account |
| Block IP `178.132.108.38` at VPC firewall and Cloud Armor | High | Prevent further access attempts |
| Review IAM permissions for `cloud-storage-helper` | High | Does a "storage helper" need `storage.objects.get`? Apply least privilege |
| Enable VPC Service Controls around `importantbucket` | High | Restrict bucket access to specific service identities and source networks |
| Assess legal exposure for `secretcode.java` exfiltration | Medium | Notify legal team — proprietary code theft may have IP implications |
| Audit all service account keys across the project | Medium | Identify other long-lived credentials that could be compromised |
| Enable DLP scanning on Cloud Storage | Medium | Detect sensitive data in buckets proactively |
| Migrate to Workload Identity Federation | Long-term | Eliminate user-managed service account keys entirely |

---

## Detection Engineering

### Sigma-equivalent rule — GCP Service Account Enabling APIs

```yaml
title: GCP Service Account Attempting to Enable APIs (Privilege Escalation)
id: <generate-uuid>
status: experimental
description: |
  Detects a GCP service account calling ServiceUsage.EnableService,
  which is an administrative action service accounts should never need.
  Frequently observed in compromised-credential attacks attempting to
  expand access by enabling disabled APIs.
references:
  - https://attack.mitre.org/techniques/T1548/
  - https://cloud.google.com/docs/audit-logs
author: Larry P
date: 2026-05-09
logsource:
  product: gcp
  service: cloudaudit
detection:
  selection:
    protoPayload.methodName: "google.api.serviceusage.v1.ServiceUsage.EnableService"
    protoPayload.authenticationInfo.principalEmail|contains: ".iam.gserviceaccount.com"
  condition: selection
falsepositives:
  - Infrastructure-as-code pipelines with admin service accounts (document and allowlist)
  - Terraform/Deployment Manager service accounts
level: high
tags:
  - attack.privilege_escalation
  - attack.t1548
```

### GCP Log-based metric — Storage exfiltration by service account

```
# Google Cloud Monitoring custom metric
# Alert when a service account performs storage.objects.get
# more than N times in a short window

resource.type="gcs_bucket"
protoPayload.methodName="storage.objects.get"
protoPayload.authenticationInfo.principalEmail=~".iam.gserviceaccount.com"
severity="INFO"
```

### KQL — Hunt for GCP API enablement attempts

```kql
// GCP audit logs in Sentinel/Defender
GCPAuditLogs
| where Timestamp > ago(7d)
| where MethodName == "google.api.serviceusage.v1.ServiceUsage.EnableService"
| where PrincipalEmail endswith ".iam.gserviceaccount.com"
| summarize count() by PrincipalEmail, CallerIp, bin(Timestamp, 1h)
| where count_ > 2
| order by Timestamp desc

// Follow-on: service account accessing storage after failed API enablement
let escalation_attempts = GCPAuditLogs
| where Timestamp > ago(7d)
| where MethodName == "google.api.serviceusage.v1.ServiceUsage.EnableService"
| where StatusCode == 7
| project AttemptTime = Timestamp, PrincipalEmail, CallerIp;

let storage_access = GCPAuditLogs
| where Timestamp > ago(7d)
| where MethodName in ("storage.objects.get", "storage.objects.list", "storage.buckets.list")
| project AccessTime = Timestamp, PrincipalEmail, CallerIp, ResourceName;

escalation_attempts
| join kind=inner storage_access on PrincipalEmail, CallerIp
| where AccessTime > AttemptTime and AccessTime < AttemptTime + 5m
| project AttemptTime, AccessTime, PrincipalEmail, CallerIp, ResourceName
```

---

## GCP Security Best Practices (from this investigation)

**1. Eliminate user-managed service account keys**
The root cause was a long-lived service account key that was obtained by the attacker. GCP now recommends Workload Identity Federation as a keyless alternative. When keys are unavoidable, rotate them every 90 days and monitor for usage from unexpected IPs.

**2. Least privilege for service accounts**
A service account named `cloud-storage-helper` with `storage.objects.get` on a bucket named `importantbucket` containing `secretcode.java` is a least-privilege failure. Service accounts should have the minimum permissions to perform their function — if this SA only needs to write to specific paths, remove read access.

**3. VPC Service Controls**
GCS bucket access should be restricted to specific service account identities AND specific source networks via VPC Service Controls. This would have blocked access from the Romanian IP even with valid credentials.

**4. Cloud Audit Log coverage**
Data Access logs (which captured the storage operations) must be explicitly enabled — they're off by default to avoid cost. Admin Activity logs (which captured the failed EnableService calls) are always on. Ensure Data Access logging is enabled for all services containing sensitive data.

**5. Alert on geographic anomalies**
The legitimate `cloud-storage-helper` service account should only authenticate from specific GCP regions or internal compute resources — never from a residential IP in Romania. Cloud Armor or custom IAM Conditions can enforce source IP restrictions on service account usage.

---

## Hunting Queries (Reusable for GCP Log Analysis)

### jq queries for GCP audit log investigation

```bash
# All unique identities in the log
cat logs.json | jq -r '.[].protoPayload.authenticationInfo.principalEmail' | sort -u

# All API calls in chronological order
cat logs.json | jq -r 'sort_by(.timestamp) | .[] | "\(.timestamp) [\(.severity)] \(.protoPayload.methodName) → \(.protoPayload.resourceName // "N/A")"'

# Failed calls only (status.code present and non-zero)
cat logs.json | jq -r '.[] | select(.protoPayload.status.code != null) | "\(.timestamp) FAILED[\(.protoPayload.status.code)]: \(.protoPayload.methodName) - \(.protoPayload.status.message[:80])"'

# All source IPs
cat logs.json | jq -r '.[].protoPayload.requestMetadata.callerIp' | sort -u

# All user-agents
cat logs.json | jq -r '.[].protoPayload.requestMetadata.callerSuppliedUserAgent' | sort -u

# Storage objects accessed
cat logs.json | jq -r '.[] | select(.protoPayload.serviceName == "storage.googleapis.com") | "\(.timestamp) \(.protoPayload.methodName) → \(.protoPayload.resourceName)"'

# Authorization results (granted vs denied)
cat logs.json | jq -r '.[] | .protoPayload.authorizationInfo[]? | "\(.permission): \(if .granted then "GRANTED" else "DENIED" end) on \(.resource)"' | sort -u
```

### GCP CLI commands for incident response

```bash
# List all keys for a service account
gcloud iam service-accounts keys list \
  --iam-account=<sa-email> \
  --project=<project-id>

# Revoke a specific key
gcloud iam service-accounts keys delete <key-id> \
  --iam-account=<sa-email>

# Check what permissions a service account has
gcloud projects get-iam-policy <project-id> \
  --flatten="bindings[].members" \
  --format="table(bindings.role)" \
  --filter="bindings.members:<sa-email>"

# Pull audit logs for a specific identity (last 24h)
gcloud logging read \
  'protoPayload.authenticationInfo.principalEmail="<sa-email>"' \
  --freshness=24h \
  --format=json \
  --project=<project-id>

# Pull all storage data access logs
gcloud logging read \
  'logName="projects/<project>/logs/cloudaudit.googleapis.com%2Fdata_access" AND resource.type="gcs_bucket"' \
  --freshness=24h \
  --format=json
```

---

## Key Concepts

**GCP Audit Log types**
Three log types exist in GCP: (1) **Admin Activity** (`cloudaudit.googleapis.com/activity`) — always enabled, captures IAM changes, API enablement, resource creation/deletion; (2) **Data Access** (`cloudaudit.googleapis.com/data_access`) — must be explicitly enabled, captures read/write operations on data (storage object access, BigQuery queries, etc.); (3) **System Event** — GCP-internal actions. For security monitoring, both Admin Activity and Data Access logs must be enabled. The failed EnableService calls appeared in Admin Activity; the storage operations appeared in Data Access. A defender who only monitored Admin Activity would have seen the failed escalation attempts but missed the successful exfiltration.

**Service account key lifecycle risk**
User-managed GCP service account keys are JSON files containing a private key. They don't expire by default, can be downloaded and stored anywhere, and are one of the most commonly leaked credential types (source repos, Docker images, CI/CD configs). Every user-managed key is a potential attack surface. GCP's Workload Identity Federation eliminates the need for key files by allowing workloads to impersonate service accounts using short-lived tokens. For investigations, the key ID (`65a191ac...`) in the log tells you exactly which key was compromised — enabling precise revocation without affecting other keys.

**gRPC status code 7 = PERMISSION_DENIED**
GCP API calls return gRPC status codes in the audit log's `protoPayload.status.code` field. Code 7 is `PERMISSION_DENIED` — the identity authenticated successfully but lacked authorization. This is distinct from code 16 (`UNAUTHENTICATED`) which means the credential itself was invalid. Seeing code 7 on escalation attempts means the attacker's credential was valid and recognized, but the service account's IAM role didn't include the requested permission.

**Failed escalation → storage pivot pattern**
The attack pattern — try to escalate via API enablement, fail, then pivot to what the current identity can access — is the standard playbook for cloud lateral movement with a constrained identity. Detection: correlate Admin Activity ERROR entries for EnableService with subsequent Data Access INFO entries for storage operations from the same identity and IP within a short time window. This combination is near-certain indicator of a compromised credential being explored and exploited.

**`callerSuppliedUserAgent` as investigation artifact**
GCP logs the HTTP User-Agent string that the client sends. This field reliably identifies: (1) the CLI tool (`gsutil`, `gcloud`, Terraform, boto3, etc.); (2) the SDK version; (3) the OS platform (`(darwin)` = macOS, `(linux)` = Linux, `(windows)` = Windows); (4) the specific command invoked (`command/cp`, `command/ls`). This field cannot be easily spoofed when using the official GCP CLI tools — the SDK hardcodes its own user-agent format. It's a reliable device fingerprint for investigation purposes.

---

## Lessons Learned

1. **GCP log analysis requires no special tooling — just JSON reading skills.** `jq` is helpful for large logs, but six entries are readable by eye. The entire attack chain was visible without installing any analysis software.

2. **Data Access logs must be explicitly enabled or storage exfiltration is invisible.** Admin Activity (failed EnableService calls) is always on. Data Access (successful storage.objects.get) requires opt-in. A defender with only Admin Activity logs would see the escalation attempts but miss the theft.

3. **The `callerSuppliedUserAgent` field identifies the tool, OS, and specific command.** `command/cp` vs `command/ls` tells you exactly what the attacker did. `(darwin)` vs `(linux)` identifies the OS. This is higher-fidelity attribution than IP alone.

4. **Status code 7 (PERMISSION_DENIED) means the credential is valid but underprivileged.** The attacker was authenticated — the service account key worked. They just couldn't do everything they wanted. Failed escalation attempts with valid credentials are more dangerous than outright authentication failures.

5. **"Medium" difficulty doesn't always mean medium effort.** This room was labeled Medium but required only JSON reading — no memory forensics, no binary analysis, no custom parsing. Difficulty ratings reflect the skill domain, not necessarily the time investment. Cloud log analysis is considered "medium" because the skill domain (GCP audit log structure, GCP API naming) is specialized, even if the analytical effort is low once you know the field names.

6. **Service account naming conventions leak information.** `cloud-storage-helper` tells an attacker exactly what the account can access. Generic names (`sa-prod-01`) or capability-specific names without obvious targets are better opsec for defenders.

7. **IP geolocation database choice affects the answer.** `178.132.108.38` geolocates to Bucharest, Romania in most databases, but `Europe` and `RO` were rejected by the room grader. Always try the full English country name first, then ISO codes, then region names.

---

## Tools Used

| Tool | Purpose |
|---|---|
| JSON reading (manual) | Primary analysis — all 10 answers visible in 6 log entries |
| `jq` | Optional — recommended for large GCP log files |
| IP geolocation (browser) | Q4 — country lookup for `178.132.108.38` |
| `curl` + `ipapi.co` | IP geolocation API alternative |

---

*LetsDefend — Google Cloud Compromise | Verdict: True Positive — Compromised Service Account, Failed Privilege Escalation, Successful Data Exfiltration*
