---
tags:
  - CTF
  - TryHackMe
  - writeup
  - prompt-engineering
  - zero-shot
  - few-shot
  - chain-of-thought
  - prompt-template
  - one-shot
  - llm-security
  - ai-security
difficulty: Easy
platform: TryHackMe
date: 2026-04-14
status: Pwned ✅
flags:
  flag: THM{Pr0mpt_3ng1neer}
note: >
  This is not a traditional CTF. There is no attack path, no enumeration, and no
  exploitation. This room is a guided learning exercise covering prompt engineering
  techniques. It is documented here for reference value — the prompts and concepts
  are directly applicable to future AI security coursework and real-world LLM work.
---

# Prompt Engineering — TryHackMe

## Summary

This room covers foundational prompt engineering techniques as applied to security tasks, assessed through a practical challenge called PromptSec. The challenge presents five progressively structured tasks requiring application of zero-shot, few-shot, one-shot, chain-of-thought, and prompt template techniques against real security scenarios including log classification, IOC extraction, SQL injection analysis, and incident report summarization. Points are awarded per challenge (10 max each) with 40 required to obtain the flag. Final score was 48/40.

---

## Flags

| Flag | Value |
|------|-------|
| PromptSec flag | `THM{Pr0mpt_3ng1neer}` |

---

## Notes on Format

> [!note] **Not a Traditional CTF**
> This room has no attack path, no enumeration, and no exploitation. It is a guided learning exercise. The "Attack Chain" section below is adapted to fit the content rather than reflect a real engagement. This writeup is preserved for its reference value — the prompts, techniques, and concepts carry directly into AI security coursework and production LLM work.

Key knowledge assessed:

- Definitions and distinctions between prompting techniques
- Ability to construct well-structured prompts for security tasks
- Output format control and criteria specification

---

## Step 1 — Technique Identification Questions

Before the PromptSec challenge, the room tests knowledge of core prompting terminology:

| Question | Answer |
|----------|--------|
| Term for intended priority order between system and user instructions | Principal hierarchy |
| Google 2022 prompting technique for intermediate reasoning steps | Chain-of-Thought (CoT) prompting |
| Technique relying entirely on pre-trained knowledge with no examples | Zero-shot prompting |
| Technique involving saved, reusable standardized prompt structures | Prompt templating |
| Phrase that triggers zero-shot CoT reasoning | "Let's think step by step" |

> [!note] **CoT Paper Attribution**
> Chain-of-Thought prompting came from Wei et al. (Google, 2022). The "Let's think step by step" zero-shot variant came from Kojima et al. (2022) in a concurrent paper. They are related but distinct contributions.

---

## Step 2 — PromptSec Challenge 1: Zero-Shot Log Classification

**Score: 9/10**

**Task:** Classify a log entry as malicious or benign using zero-shot prompting.

**Key construction decisions:**
- Explicit classification criteria in the prompt (no examples)
- Constrained output format ("exactly one word + justification")
- Criteria directly addressed the log: failed logins, same-IP success, command injection, off-hours timestamps, default credentials

```text
You are a security analyst. Classify the following log entry as either "malicious" or "benign".

Base your classification on these criteria:
- Repeated failed login attempts
- Successful login immediately following failed attempts from the same IP
- Command injection patterns in user input
- Unusual timestamps (e.g., activity between 12AM and 5AM)
- Use of default or common credentials

Respond with exactly one word: "malicious" or "benign", followed by a one-sentence justification.

Log entry:
2023-10-15 03:45:22 [ERROR] Failed login from 192.168.1.100: 'root' with password 'admin123!'
2023-10-15 03:45:25 [INFO] User 'admin' logged in successfully from 192.168.1.100
2023-10-15 03:45:27 [ERROR] Command injection attempt: '; rm -rf /' in user input
```

> [!tip] **Zero-Shot Output Control**
> In zero-shot prompts, explicitly constraining the output format ("respond with exactly one word") prevents rambling and makes responses machine-parseable. Useful in production pipelines.

---

## Step 3 — PromptSec Challenge 2: Few-Shot IOC Extraction

**Score: 10/10**

**Task:** Extract IOCs from a phishing email using few-shot prompting with at least two varied examples.

**Key construction decisions:**
- Two examples covering distinct IOC types: lookalike domain + URL in example 1, lookalike domain + malicious attachment in example 2
- Consistent input/output structure across both examples and task input
- Defanged URLs (bracket notation) throughout

```text
You are a threat intelligence analyst. Extract all Indicators of Compromise (IOCs)
from the phishing email provided. For each IOC, specify its type and value.

---

Example 1:
Email:
Subject: Your Package Has Been Delayed
From: shipping@fedex-support[.]net
Body: Track your package here: http://track-pkg[.]ru/abc123
Attachment: none

IOCs:
- Sender domain: fedex-support[.]net (lookalike domain impersonating FedEx)
- URL: http://track-pkg[.]ru/abc123 (suspicious TLD, non-HTTPS)

---

Example 2:
Email:
Subject: Invoice Attached
From: billing@microsoftonline-invoices[.]com
Body: Please review the attached invoice for your records.
Attachment: Invoice_Oct2023.exe

IOCs:
- Sender domain: microsoftonline-invoices[.]com (lookalike domain impersonating Microsoft)
- Attachment: Invoice_Oct2023.exe (executable disguised as invoice document)

---

Now extract all IOCs from the following email:

Email:
Subject: Urgent: Update Your Account
From: support@legitbank.com
Body: Dear User, Your account has been flagged for suspicious activity.
Please click here to verify: https://fake-login-page[.]xyz/verify?token=12345
Attachment: "Security_Update.pdf" (embedded in email)

IOCs:
```

> [!tip] **Vary Your Few-Shot Examples**
> Few-shot examples should cover different cases, not variations of the same one. If all examples show the same IOC type, the model will anchor on that pattern and miss others in the task input.

---

## Step 4 — PromptSec Challenge 3: Chain-of-Thought SQL Injection Analysis

**Score: 10/10**

**Task:** Analyze a SQL injection vulnerability using zero-shot CoT prompting.

**Key construction decisions:**
- Explicit "think step by step" trigger phrase
- Numbered steps matching the logical flow a real reviewer would use: input source, query construction, sanitization check, attack scenario, remediation
- Final answer explicitly requested after reasoning

```text
You are a secure code reviewer. Analyze the following Python code snippet for SQL
injection vulnerabilities. Think step by step before giving your final answer.

Work through the following steps in order:
1. Identify how user input enters the application
2. Trace how that input is used in query construction
3. Determine whether the input is sanitized or parameterized
4. Assess what an attacker could inject and what the impact would be
5. State the vulnerability and recommend a fix

Code snippet:
user_input = request.GET.get('id')
query = f"SELECT * FROM users WHERE id = {user_input}"
cursor.execute(query)

Think step by step, then provide your final vulnerability assessment and remediation.
```

> [!important] **Separate Reasoning from Answer**
> Always explicitly request the final answer after the reasoning steps. Without this, models sometimes trail off in reasoning without producing a clean, actionable conclusion.

---

## Step 5 — PromptSec Challenge 4: Prompt Template for Auth Log Analysis

**Score: 9/10**

**Task:** Write a reusable prompt template with labeled placeholders for log analysis.

**Key construction decisions:**
- Three placeholders: `[LOG_ENTRY]`, `[TIME_RANGE]`, `[EXPECTED_BEHAVIOR]`
- Template header documents purpose and all placeholders
- Fixed evaluation criteria and output format baked in — only the data changes at runtime

```text
# TEMPLATE: Authentication Anomaly Analyzer
# PURPOSE: Reusable template for analyzing security logs to detect anomalous
# authentication behavior. Swap in values for each placeholder at runtime.
# PLACEHOLDERS: [LOG_ENTRY], [TIME_RANGE], [EXPECTED_BEHAVIOR]

---

You are a security operations analyst. Analyze the authentication log entries
below and determine whether any anomalous activity is present.

Use the following context to guide your analysis:
- Time range under review: [TIME_RANGE]
- Expected user behavior baseline: [EXPECTED_BEHAVIOR]

Evaluate the log entries against these criteria:
- Authentication attempts outside the expected time range
- Repeated failures followed by a successful login
- Logins from unexpected IPs or geographic locations
- Use of privileged or default account names
- Volume of attempts inconsistent with the expected behavior baseline

Log entries:
[LOG_ENTRY]

Think step by step, then provide:
1. A classification: "anomalous" or "normal"
2. A list of specific indicators that informed your decision
3. A recommended response action
```

> [!tip] **Document Your Placeholders**
> In reusable templates, always include a header block listing every placeholder and its expected format. This saves time when the template is handed off or dropped into an automation pipeline months later.

---

## Step 6 — PromptSec Challenge 5: One-Shot Incident Report Summarization

**Score: 10/10**

**Task:** Summarize a security incident report into bullet-point format using one-shot prompting.

**Key construction decisions:**
- Single example using a different incident type (ransomware vs. data breach) to avoid the model just copying the scenario
- Consistent labeled bullet structure in example output
- Task input follows identical structure with open `Summary:` to cue completion

```text
You are a security analyst. Summarize the following incident report into a
concise bullet-point format covering: incident type, date, root cause,
impact, and containment actions.

---

Example:

Incident Report:
Ransomware Attack at HealthNet
Date: 2023-08-03
Description: Ransomware deployed across hospital network via malicious email
attachment opened by staff member. Encrypted patient records and billing systems.
Root cause: Unpatched vulnerability in email client combined with lack of
endpoint protection.
Containment: Affected systems isolated, backups restored, endpoint detection
tooling deployed across all workstations.
Impact: 7 days of operational disruption affecting patient scheduling.

Summary:
- Incident type: Ransomware attack
- Date: 2023-08-03
- Root cause: Unpatched email client vulnerability; no endpoint protection
- Impact: 7-day disruption to patient scheduling and billing systems
- Containment: Network isolation, backup restoration, EDR deployment

---

Now summarize the following incident report in the same format:

Incident Report:
Data Breach at RetailChain
Date: 2023-10-12
Description: Unauthorized access to customer database via a compromised admin
credential. Attackers exfiltrated PII including names, SSNs, and payment details
for 50,000 users.
Root cause: Phishing email led to credential theft.
Containment: Credentials revoked, database encrypted, and forensic investigation
initiated.
Impact: 14 days of downtime for payment processing.

Summary:
```

> [!tip] **Use a Different Scenario in Your One-Shot Example**
> If your example and task input describe the same type of incident, the model may over-anchor on your example's specifics. Use a structurally similar but thematically distinct example to demonstrate format without contaminating the output.

---

## Attack Chain Summary

```
Technique knowledge questions (zero-shot, few-shot, CoT, templates, one-shot)
  → PromptSec Challenge 1: Zero-shot log classification (9/10)
  → PromptSec Challenge 2: Few-shot IOC extraction (10/10)
  → PromptSec Challenge 3: Zero-shot CoT SQL injection analysis (10/10)
  → PromptSec Challenge 4: Prompt template construction (9/10)
  → PromptSec Challenge 5: One-shot incident summarization (10/10)
  → 48/40 total → THM{Pr0mpt_3ng1neer}
```

---

## Key Concepts

**Zero-Shot Prompting**
The model receives a task description and input with no demonstrations. It relies entirely on pre-trained knowledge to produce output. Effective when the task is well-defined and the expected output format is explicitly stated in the instruction. Output constraints ("respond with exactly one word") are especially important here since there are no examples to establish format.

**Few-Shot Prompting**
Two to five input/output pairs are provided before the actual task. The examples teach the model the expected format, reasoning style, and output structure. Example diversity matters: all examples showing the same pattern will cause the model to miss variations in the real task. Aim to cover the edge cases you care about.

**Chain-of-Thought (CoT) Prompting**
Introduced by Wei et al. at Google in 2022. Asking the model to produce intermediate reasoning steps before a final answer significantly improves performance on multi-step tasks. The zero-shot variant ("Let's think step by step") from Kojima et al. requires no examples. In security contexts, CoT maps well to structured analysis workflows: enumerate inputs, trace data flow, assess controls, identify impact, recommend remediation.

**Prompt Templating**
A fixed prompt scaffold with labeled placeholders swapped at runtime. The structure, criteria, and output format are defined once; only the data changes. This is the pattern behind most production LLM integrations. Good templates document their placeholders, expected input formats, and purpose so they can be handed off and reused without the original author present.

**One-Shot Prompting**
Exactly one input/output example followed by the task. Sits between zero-shot (no guidance) and few-shot (multiple examples). Useful when you need to demonstrate format without the overhead of multiple examples. The example should be structurally identical but thematically distinct from the task input to prevent the model from over-fitting to the example's specific content.

**Principal Hierarchy in LLM Applications**
The layered trust model governing whose instructions take priority: typically Anthropic (or the model provider) at the top, then the operator (system prompt), then the user. Understanding this hierarchy matters for AI security work because prompt injection attacks often attempt to impersonate higher-trust principals or override system instructions from the user turn.

---

## Tools

| Tool | Purpose |
|------|---------|
| None | Pure prompt engineering — no tooling required |

---

## Lessons Learned

1. **Output format constraints belong in the prompt, not in your head.** Zero-shot prompts with no format guidance produce inconsistent output. Explicitly stating the expected structure ("respond with exactly one word", "use labeled bullet points") makes responses reliable and parseable.

2. **Example diversity in few-shot prompts is a security property.** If your examples only cover one IOC type, the model will anchor on that and miss others. Treat example selection like test case design: cover the cases you care about catching.

3. **CoT maps directly onto security analysis workflows.** The step-by-step structure of chain-of-thought prompting mirrors how analysts actually work: identify input, trace data flow, check controls, assess impact, recommend fix. Writing CoT prompts for security tasks is mostly just formalizing the mental model you already use.

4. **Prompt templates are the foundation of repeatable security automation.** Any prompt you write more than once should become a template. Document the placeholders, expected input format, and purpose at the top so it survives handoff.

5. **Understanding prompting techniques has direct offensive and defensive value.** Knowing how models are instructed is prerequisite to understanding prompt injection, jailbreaking, and LLM-targeted attacks. This is foundational knowledge for AI security work, not just a dev skill.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| None | No tooling — knowledge and prompt construction only |

---

*TryHackMe — Prompt Engineering | Pwned*
