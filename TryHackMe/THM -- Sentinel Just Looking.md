---
tags:
  - CTF
  - TryHackMe
  - writeup
  - azure
  - blue-team
  - incident-response
  - kql
  - sentinel
  - soc
difficulty: Medium
platform: TryHackMe
date: 2026-03-29
status: Pwned ✅
---

# Sentinel Just Looking — TryHackMe

**Status:** ✅ Completed

---

## Summary
A Microsoft Sentinel SOC analyst challenge covering incident investigation and threat hunting across multiple alert types. The lab deploys custom log tables (`SigninLogs_CL`, `AuditLogs_CL`) and analytics rules into a provisioned Azure tenant. The challenge requires investigating fired incidents and their underlying analytics rules.

**Note:** The Sentinel UI layout has changed since the room was written — the `Threat Management > Incidents` blade is now under the Microsoft Defender portal. All investigation was performed via Azure CLI and the Azure Monitor Query SDK, querying raw log tables directly with KQL.

> [!warning] Sentinel UI Has Changed
> The room's instructions reference `Threat Management > Incidents` inside Sentinel, which has moved to the Microsoft Defender portal. The CLI/SDK workaround below bypasses the UI entirely by querying raw log tables with KQL.

---

## Environment Setup

### Credentials

```
Tenant: tryhackme.onmicrosoft.com
Subscription: Az-Subs-QA
```

### Azure CLI Login

```bash
az login --username <LAB_USER>@tryhackme.onmicrosoft.com --password '<PASSWORD>'
```

### Get Workspace ID

```python
from azure.identity import AzureCliCredential
from azure.mgmt.loganalytics import LogAnalyticsManagementClient

credential = AzureCliCredential()
client = LogAnalyticsManagementClient(credential, "<SUBSCRIPTION_ID>")
for ws in client.workspaces.list():
    print(f"Name: {ws.name}")
    print(f"Workspace ID: {ws.customer_id}")
```

### Verify Log Ingestion

```python
from azure.identity import AzureCliCredential
from azure.monitor.query import LogsQueryClient
import datetime

credential = AzureCliCredential()
client = LogsQueryClient(credential)
WORKSPACE = "<WORKSPACE_ID>"

for table in ["AuditLogs_CL", "SigninLogs_CL"]:
    result = client.query_workspace(
        workspace_id=WORKSPACE,
        query=f"{table} | count",
        timespan=datetime.timedelta(days=90)
    )
    print(f"{table}: {result.tables[0].rows[0][0]} rows")
```

**Results:**
- `SigninLogs_CL`: 930 rows
- `AuditLogs_CL`: 58 rows

---

## Section 1 — Analytics Rules

Rules were deployed as **templates** (not active), enumerated via:

```python
from azure.identity import AzureCliCredential
from azure.mgmt.securityinsight import SecurityInsights

credential = AzureCliCredential()
client = SecurityInsights(credential, "<SUBSCRIPTION_ID>")
templates = list(client.alert_rule_templates.list(RG, WS))
```

### Answers

| Question | Answer |
|---|---|
| MITRE sub-technique — "Account Created and Deleted in Short Timeframe" | **T1078.004** |
| Rule frequency (hrs) — "Attempts to sign in to disabled accounts" | **1** |
| ResultType filter — "Explicit MFA Deny" | **500121** |
| AppDisplayName filter — "Brute force attack against Azure Portal" | **Azure Portal** |
| Category filter — "Privileged Role Assigned Outside PIM" | **RoleManagement** |

### Key Rule Details

**Attempts to sign in to disabled accounts**
- Tactic: `InitialAccess`
- Technique: `T1078.004` (Valid Accounts: Cloud Accounts)
- Frequency: 1 hour
- Filter: `ResultType == "50057"`
- Threshold: 3+ applications attempted

**Explicit MFA Deny**
- Tactic: `CredentialAccess`
- Technique: `T1110`
- Frequency: 1 hour
- Filter: `ResultType == 500121`
- Trigger: Status contains "MFA Denied; user declined"

**Brute force attack against Azure Portal**
- Tactic: `CredentialAccess`
- Technique: `T1110`
- Frequency: 24 hours
- Filter: `AppDisplayName has "Azure Portal"`
- Threshold: 25 failures in 20-minute window

**Privileged Role Assigned Outside PIM**
- Tactic: `PrivilegeEscalation`
- Technique: `T1078`
- Frequency: 24 hours
- Filter: `Category =~ "RoleManagement"`
- Trigger: "Add member to role outside of PIM"

**Account Created and Deleted in Short Timeframe**
- Tactic: `InitialAccess`
- Technique: `T1078.004`
- Frequency: 1 hour
- Joins `Add user` + `Delete user` events within 1-day window

---

## Section 2 — Incident: Account Created and Deleted in Short Timeframe

### Investigation Query

```python
query = """
AuditLogs_CL
| where OperationName =~ "Delete user" or OperationName =~ "Add user"
| project TimeGenerated, OperationName, InitiatedBy_s, TargetResources_s,
          AdditionalDetails_s, Result_s, LoggedByService_s, Identity_s
| order by TimeGenerated asc
"""
```

### Key Finding — Workflow ID

The Workflow ID was hidden in the `AdditionalDetails_s` field User-Agent string:

```json
[{"key":"User-Agent","value":"azure-logic-apps/1.0 (workflow b3f33fbcc5a541dc803a9b9bb7a5105f; version 08584929817903353627)"}]
```

> [!tip] Check AdditionalDetails for Hidden Context
> The Workflow ID is buried in a User-Agent string inside `AdditionalDetails_s`. Always expand and inspect JSON blob fields in Azure logs -- critical attribution data often hides in nested string fields.

This reveals the Logic App automation that performed the account deletions.

### Answers

| Question | Answer |
|---|---|
| Accounts created and deleted | **5** |
| Entity that deleted them | **thmMultiTenantApp** |
| Tactic | **InitialAccess** |
| Workflow ID | **b3f33fbcc5a541dc803a9b9bb7a5105f** |
| UPNSuffix | **tryhackmelabs.onmicrosoft.com** |

### Accounts Targeted

- usr-24052102
- usr-24052103
- usr-24052104
- usr-24052105
- usr-24052001

All deleted by the `thmMultiTenantApp` service principal (`abec03d6-48b2-450c-892b-8022c2d5bea5`).

---

## Section 3 — Incident: Attempts to Sign in to Disabled Accounts

### Investigation Query

```python
query = """
SigninLogs_CL
| where ResultType == "50057"
| project TimeGenerated, IPAddress, LocationDetails_s,
          UserPrincipalName_s, ResultType, ResultDescription
| order by TimeGenerated asc
"""
```

### Answers

| Question | Answer |
|---|---|
| IP Address | **181.214.151.205** |
| IP Geolocation (City) | **Miami** |
| Disabled account | **marcus@tryhackmelabs.onmicrosoft.com** |
| ResultType filter | **50057** |

---

## Section 4 — Incident: Explicit MFA Deny

### Investigation Query

```python
query = """
SigninLogs_CL
| where ResultType == "500121"
| project TimeGenerated, IPAddress, UserPrincipalName_s, ResultType,
          Status_s, ConditionalAccessPolicies_s, AuthenticationDetails_s,
          DeviceDetail_s, LocationDetails_s, MfaDetail_s
"""
```

### Answers

| Question | Answer |
|---|---|
| Tactic | **CredentialAccess** |
| Technique | **Brute Force** (T1110) |
| Error code | **500121** |
| Access Policy | **Security Defaults** |
| Authentication method | **Mobile app notification** |
| Browser version | **Firefox 125.0** |
| Entities mapped | **2** (marcus + IP 185.243.57.70) |

### Notable Details

- Same user `marcus@tryhackmelabs.onmicrosoft.com` as disabled account incident
- Same source city: Miami, Florida, US
- MFA fatigue attack — repeated push notifications denied by user
- Conditional Access: Security Defaults enforced MFA

> [!note] MFA Fatigue Pattern
> Three denied push notifications from the same IP targeting the same user is the classic MFA fatigue / push-bombing pattern. The attacker has valid credentials and is spamming MFA prompts hoping the user accidentally approves.

---

## Section 5 — Incident: Privileged Role Assigned Outside PIM

### Investigation Query

```python
query = """
AuditLogs_CL
| where OperationName has "Add member to role"
| project TimeGenerated, OperationName, InitiatedBy_s, TargetResources_s, Category
| order by TimeGenerated asc
"""
```

### Answers

| Question | Answer |
|---|---|
| UPN that escalated Marcus | **breakglass@tryhackmelabs.onmicrosoft.com** |
| Privileged role assigned | **Privileged Role Administrator** |
| Source table | **AuditLogs_CL** |
| Other user targeted | **usr-24052103@tryhackmelabs.onmicrosoft.com** |
| Initiating IP Address | **2.59.157.197** |

### Notable Details

- Two separate role assignments detected
- `breakglass` account assigned `Privileged Role Administrator` to marcus from `2.59.157.197`
- External account `oz_thmtraininglabs.onmicrosoft.com#EXT#` assigned same role to usr-24052103 from `185.203.218.185`
- Category: `RoleManagement` — matches the analytics rule filter exactly

---

## Attack Narrative (Reconstructed)

```
1. thmMultiTenantApp Logic App creates and deletes 5 accounts
   → Account lifecycle manipulation / covering tracks

2. Attacker attempts signin to disabled account (marcus)
   → ResultType 50057 from IP 181.214.151.205 (Miami)

3. MFA fatigue attack against marcus
   → 3 push notifications denied, ResultType 500121

4. breakglass account escalates marcus to Privileged Role Administrator
   → Outside PIM, direct role assignment bypasses approval workflow

5. Second external account escalates usr-24052103 to same role
   → Redundant persistence via second privileged account
```

---

## CLI Workaround Notes

The THM room was written for an older Sentinel UI. The `Threat Management > Incidents` blade has moved. Key differences:

| Room Instruction | Actual Location |
|---|---|
| Sentinel > Threat Management > Incidents | Microsoft Defender portal |
| Analytics rules (active) | Only Fusion rule deployed by default |
| Incident entities | Not available — no incidents generated |

**Workaround:** Query `AuditLogs_CL` and `SigninLogs_CL` directly via Azure Monitor Query SDK. All answers are derivable from raw logs without the Sentinel incident UI.

---

## Key KQL Patterns Learned

```kql
// Disabled account signins
SigninLogs_CL | where ResultType == "50057"

// MFA deny events
SigninLogs_CL | where ResultType == "500121"

// Role assignments outside PIM
AuditLogs_CL | where OperationName has "Add member to role"
             | where Category =~ "RoleManagement"

// Account lifecycle abuse
AuditLogs_CL | where OperationName =~ "Delete user" or OperationName =~ "Add user"

// Extract Logic App Workflow ID from AdditionalDetails
AuditLogs_CL | extend WorkflowId = extract(@"workflow ([a-f0-9]+)", 1, tostring(AdditionalDetails_s))
```

---


---

## Lessons Learned

**Cloud enumeration** — start with identity and permissions. Even Reader access can reveal sensitive configurations and attack paths.

## Tools Used

- Azure CLI (`az`)
- Python `azure-monitor-query` SDK
- Python `azure-mgmt-securityinsight` SDK
- Python `azure-mgmt-loganalytics` SDK

---

## References

- [TryHackMe Room](https://tryhackme.com)
- [Microsoft Sentinel Analytics Rules](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in)
- [Azure AD Sign-in Error Codes](https://learn.microsoft.com/en-us/azure/active-directory/develop/reference-error-codes)
- [MITRE T1078.004 — Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/)
- [MITRE T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/)

---

*TryHackMe — Sentinel Just Looking | Pwned*
