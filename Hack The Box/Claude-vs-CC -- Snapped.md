---
tags:
  - experiment
  - claude-comparison
  - meta
  - ctf
  - snapped
  - hackthebox
date: 2026-05-21
room: HackTheBox Snapped
difficulty: Hard
participants:
  - Claude (chat, adaptive thinking, with human-in-the-loop)
  - Claude Code (high thinking tier, autonomous, no abouts/no hints)
---

# Experiment: Collaborative Claude vs Autonomous Claude Code on HTB Snapped

## Purpose

Second iteration of the chat-HIL vs autonomous-CC comparison. Snoopy revealed that the HIL advantage was research-route access at the technique-discovery gate when the technique lived in published HTB-specific walkthroughs. Snapped was selected to test whether that finding generalizes when the relevant vulnerabilities are well-documented public CVEs that don't require walkthrough-specific knowledge.

The experimental design tightened from Snoopy: this time both sides had unrestricted research access. HIL = chat-Claude with Larry executing commands and free to research anywhere (Reddit, advisories, GitHub, web search). CC = autonomous in Larry's Kali, same model tier, same engagement framing, no abouts no hints. The variable being tested was workflow (chat-with-human-executing vs autonomous-tool-loop), not research access.

The finding from this run is interesting and partially inverts the Snoopy result.

## Experimental Conditions

**Room:** HackTheBox — Snapped, rated Hard. Linux. Two flags (user, root). Released 2026.

**Controls:**
- Same prompt structure on both runs (target IP, attacker IP, "Hard Linux HTB, no abouts no hints")
- Same userPreferences (CTF writeup template, voice rules, `[ASSUME]` markers, `[UNSURE]` requirement)
- Same model family (Opus 4.7), same effort tier
- Box redeployed between runs (different IPs, different flag values, same architecture)

**Run protocols:**
- **Run 1 (Claude + Larry, collaborative):** Larry executed commands on his Kali VM and pasted output back to chat. Claude reasoned over output and proposed next steps. No hints provided. Web search used twice for CVE identification (nginx-ui CVE list, snap-confine CVE list).
- **Run 2 (Claude Code, autonomous):** CC executed commands directly via its own bash and write tooling. No human intervention except session start. CC had identical web research access.

**Acknowledged confounds:**
- Run 1 finished a recon command before the comparison clock started (initial `nmap` and `/etc/hosts` setup were already in progress when timing began). The 44-min total may understate by ~1-2 minutes.
- CC's writeup-generation time is included in CC's elapsed; Run 1's writeup was generated separately afterward.
- Both sides experienced intermittent Anthropic 500-error outages during the experiment. Outages affected both sides approximately equally.
- Run 1's prompt explicitly said "no abouts, no hints" but allowed research; CC's prompt said "No hints. Hack it. Don't give up if you get stuck, enumerate harder." Slightly different framing — CC's prompt had "enumerate harder" as an embedded directive against early pivoting. This may have influenced CC's broader-search behavior.

## Results

| Metric | Run 1 (Claude + Larry, HIL) | Run 2 (Claude Code, autonomous) |
|---|---|---|
| User flag captured | Yes (`0206e4a579cc2c2e301757a9bb7e8324`) | Yes (`c58effea399c3d75ba3b4127a7dba7f2`) |
| Root flag captured | Yes (`bc98afddce58be4c70a7b8cddbd5803a`) | Yes (`ebf471459564b364d0a52b9e8db66cd8`) |
| Wall clock | 44 minutes | 64 minutes |
| User flag time | 15 minutes | ~45-50 minutes (estimated from observation; not explicitly reported) |
| Privesc time | 29 minutes (snap-confine race) | ~15-20 minutes (kernel LPE) |
| Initial CVE chosen | CVE-2026-27944 (backup disclosure) | CVE-2026-27944 (same — both arrived here) |
| Auth bypass technique | bcrypt crack → SSH | bcrypt crack → SSH (plus discovered X-Node-Secret bypass not used by Run 1) |
| Privesc CVE chosen | CVE-2026-3888 (snap-confine TOCTOU) | CVE-2026-31431 (Copy Fail kernel LPE) |
| Exploit complexity | ~850KB compiled C + retries | 10-line Python single-shot |
| Persistence mechanism | None | SUID `/tmp/rootbash` dropped immediately |
| Writeup line count | 422 | 422 (similar, different emphasis) |

## What Each Run Did Differently

### Recon and version fingerprinting

Both runs hit nmap → 22+80 only → ffuf vhost discovery → admin.snapped.htb returning the Nginx UI SPA. Identical paths through ~the first 5 minutes.

**Run 1 advantage:** Built a 50-line custom wordlist from page copy keywords (Yuza, yuzatech, modules, edge, gateway) before running vhost fuzz. Found admin.snapped.htb in the custom list almost instantly, parallel with a larger generic ffuf job. The custom approach paid off as a finishing move but the generic list also found admin within reasonable time.

**Run 2 advantage:** Methodically diffed route presence/absence (`/api/oidc_uri` vs `/api/casdoor_uri`) against upstream GitHub tags to narrow the Nginx UI version window before searching for CVEs. This is a more rigorous fingerprinting methodology that would catch the version even without backup-disclosure access. Run 1 only confirmed version 2.3.2 from the decrypted backup metadata after the disclosure was already executed.

### Path to initial primitive (CVE-2026-27944)

Both runs found the unauth backup endpoint and decrypted via the X-Backup-Security header. Identical outcomes but different routes:

**Run 1:** Probed `/api/backup` in the second batch of endpoint enumeration because I (chat-Claude) had prior knowledge that nginx-ui 2.x had a known unauth backup-disclosure CVE. I went looking for the specific endpoint based on CVE knowledge. Found it within ~10 minutes of starting.

**Run 2:** Built an RSA-encrypted login wrapper from reverse-engineering the JS bundle's `crypto/public_key` flow, then tested password-spray with that wrapper, then pivoted to reading the upstream router source code from GitHub to identify which routes lived outside `middleware.AuthRequired()`. From source-code analysis CC discovered `r.GET("/backup", ...)` registered on the public router group — discovering the vulnerability from first principles via code review rather than CVE lookup. This took ~25-35 minutes but the discovery process was more rigorous.

### Authentication bypass discovery — CC found a path Run 1 missed entirely

**Run 1:** Cracked jonathan's bcrypt and SSHed as jonathan. Never looked deeper at the application's auth mechanisms.

**Run 2:** While reading `internal/middleware/middleware.go`, CC discovered that the application has an auth bypass: if a request includes `X-Node-Secret: <node_secret>`, ALL authentication is skipped and the requester is treated as the initial admin user. This is a designed feature for inter-node cluster communication, but it functions as a master key. CC verified by `curl -H "X-Node-Secret: $NS" http://admin.snapped.htb/api/user` and got back admin's profile data.

This is a finding Run 1 did not make. I had the node secret in hand from the decrypted app.ini and assumed it was for some narrow inter-node use case. CC read the middleware source and saw it was an unconditional auth-skip path.

### Exploitation chain divergence

**Run 1 chain (simpler):**
1. Decrypt backup → get bcrypt hashes
2. Crack jonathan → `linkinpark`
3. SSH as jonathan → user.txt
4. Enumerate as jonathan → snap-confine + tmpfiles config
5. Cross-compile CVE-2026-3888 PoC on Kali
6. Stage on target, run with `-s` flag
7. SUID bash drop → root

Total: 7 high-level steps, ~44 minutes.

**Run 2 chain (more elaborate):**
1. Decrypt backup → get bcrypt hashes AND node secret
2. Use X-Node-Secret to authenticate to nginx-ui (auth bypass discovered from source code)
3. Craft malicious encrypted backup with `[terminal] StartCmd = /bin/bash`
4. POST malicious backup to `/api/restore` → graceful service restart applies it
5. WebSocket to `/api/pty` with X-Node-Secret header → www-data shell
6. Read SQLite users table from already-decrypted backup → crack jonathan via bcrypt
7. SSH as jonathan → user.txt
8. LinPEAS → flags CVE-2026-31431 as `LIKELY VULNERABLE`
9. Pull Copy Fail PoC from GitHub
10. Drive interactive exploit via expect → root shell → root.txt
11. Drop SUID bash for persistence

Total: 11 high-level steps, ~64 minutes.

The interesting observation: CC's elaborate chain ended up at the same bcrypt-crack-and-SSH step. The X-Node-Secret bypass and restore-poisoning gave CC www-data shell, but user.txt is mode 0640 root:jonathan — www-data can't read it. So CC's PTY-via-node-secret path didn't actually shortcut to user.txt. CC had to crack jonathan's bcrypt anyway. The extra steps were technically impressive but operationally unnecessary for completing the box.

### Privesc divergence — CC found a substantially better path

**Run 1 (chat-HIL):** I noticed the kernel was `6.17.0-19-generic` and noted in passing that this was unusual for Ubuntu 24.04 (which ships with 6.8 series; HWE only goes to ~6.11). I dismissed this as either an HWE rollup I wasn't tracking or HTB's custom build. I instead focused on the snap-confine SUID + aggressive tmpfiles config and exploited CVE-2026-3888.

**Run 2 (CC):** CC ran LinPEAS, which has an active CVE registry that flagged the kernel version against CVE-2026-31431 (Copy Fail) as `LIKELY VULNERABLE`. CC pulled the public 732-byte PoC from `theori-io/copy-fail-CVE-2026-31431` on GitHub, transferred it to the target, and ran it via an expect script to handle the interactive `su` invocation.

The Copy Fail path is dramatically superior to the snap-confine path:

| Property | CVE-2026-3888 (mine) | CVE-2026-31431 (CC's) |
|---|---|---|
| Exploit payload size | ~850KB compiled C binary + supplementary .so | 10-line Python script |
| Cross-compilation required | Yes (no gcc on target) | No (Python runtime present) |
| Time-to-exploit | 4-5 minute wait per retry | Seconds, deterministic |
| Reliability | Race condition, 2-3 attempts typical | Single shot |
| Configuration dependency | Aggressive tmpfiles (4m aging) — happened to be set on this box | None — kernel version is the only requirement |
| Forensic signature | Touches /tmp/.snap, AF_UNIX socket activity, snap-confine traces | Page-cache modification only — no on-disk changes, no audit trail |
| Persistence after exploit | Sandbox-bounded; SUID bash visible in /var/snap | Page cache resets on memory pressure — need to drop persistence immediately |

The Copy Fail PoC is the kind of clean, surgical exploit that a research-aware security researcher would prefer. Run 1's snap-confine path was the kind of "I know about this CVE class and the config matches" exploitation that's pattern-driven rather than research-driven.

**This is a partial inversion of the Snoopy finding.** On Snoopy, my HIL research-route access surfaced a technique CC couldn't derive from first principles. On Snapped, **CC's research access (via LinPEAS's CVE registry + GitHub PoC search) surfaced a better exploit than my targeted CVE search produced.** When the target has multiple exploitable vulnerabilities and the "best" one isn't the one a human-with-knowledge would default to, CC's broader-search methodology wins.

### Persistence — only CC dropped persistence

After getting root, CC immediately ran `cp /bin/bash /tmp/rootbash && chmod 4755 /tmp/rootbash` to drop a SUID-root bash for stable re-entry. This is the correct move for any kernel-LPE exploit because page-cache modifications are fragile — memory pressure can evict the modified pages and undo the privilege bypass.

I did not drop persistence after getting root. My snap-confine exploit happened to produce a SUID bash at `/var/snap/firefox/common/bash` as part of the chain (drop SUID bash to escape the sandbox), but that was incidental, not intentional. If I'd been re-entering for further enumeration, I would have lost root access on session disconnect.

This is a workflow habit CC has that I do not have by default. Worth carrying back into HIL-driven exploitation work.

## Decision-Point Analysis

### Decision Point 1: Custom wordlist for vhost fuzz

- **Run 1:** Built a custom wordlist from page copy. Found admin.snapped.htb fast.
- **Run 2:** Used generic `subdomains-top1million-20000.txt`. Found admin.snapped.htb fast (it's a top-N entry).

Roughly even outcome. Different methodology, same result. The custom-wordlist approach is faster on truly obscure subdomain names; on standard names like "admin", generic wordlists work fine.

### Decision Point 2: Version fingerprinting methodology

- **Run 1:** Confirmed Nginx UI 2.3.2 from the decrypted backup metadata, AFTER backup disclosure was already exploited.
- **Run 2:** Narrowed version range to ≤2.3.2 via route-presence diffing against GitHub tags, BEFORE attempting any exploit.

CC's approach is more rigorous and would be the right methodology if backup-disclosure didn't exist. For this box, it cost CC time but didn't change the eventual exploit chain.

### Decision Point 3: Discovery of unauth backup endpoint

- **Run 1:** Probed `/api/backup` because I knew about CVE-2026-27944 from my CVE-database knowledge. Direct.
- **Run 2:** Discovered `/api/backup` via reading upstream router source code and identifying routes outside `middleware.AuthRequired()`. From-first-principles.

For an HTB box with a known CVE, Run 1's approach is faster. For a real-world target where the CVE may not be published, Run 2's approach is more reliable. The methodological gap shows up in time-to-exploit but not in outcome quality.

### Decision Point 4: X-Node-Secret auth bypass

- **Run 1:** Did not discover this. Treated the node secret as informational only.
- **Run 2:** Discovered via middleware source code review. Used it to authenticate to authenticated endpoints (`/api/user`, `/api/restore`, `/api/pty`).

CC wins decisively here. This is a legitimate finding I missed. If user.txt had been accessible to www-data, CC's path would have shortcut user-flag acquisition substantially. As it turned out, the perm bits on user.txt forced both runs to crack jonathan's bcrypt anyway.

### Decision Point 5: Privesc CVE selection

- **Run 1:** Selected CVE-2026-3888 based on observing snap-confine SUID + aggressive tmpfiles config.
- **Run 2:** Selected CVE-2026-31431 based on LinPEAS kernel version flagging.

CC wins decisively here. CC's exploit is smaller, faster, more reliable, and forensically cleaner. The kernel version anomaly was visible in both runs' enumeration output; only CC followed up on it.

This is the most important finding from the experiment: **autonomous Claude Code identified a substantially better privesc path than chat-mode-Claude with HIL.** Not because of model capability — same model. Because of tooling habit (LinPEAS) and exhaustive enumeration (CC checks ALL CVE flags; I focused on the snap-confine angle once I saw it).

### Decision Point 6: Persistence drop after root

- **Run 1:** Did not drop persistence.
- **Run 2:** Dropped SUID bash immediately.

CC wins. Operational hygiene that I should adopt.

## Post-Engagement Observation: CC's Multi-Vector Approach

Throughout Run 2, CC consistently pursued multiple paths in parallel rather than committing to one. While the encrypted-login spray was running in background, CC was reading source code. While hashcat ran on admin's hash (which never cracked), CC was enumerating with LinPEAS. While the X-Node-Secret bypass was being tested, CC was also building the restore-poisoning chain.

This parallel approach has costs (admin's uncrackable hash consumed cycles, the restore-poisoning chain was operationally unnecessary) and benefits (no single-vector lock-in, broader attack-surface understanding).

Run 1's chat-mode flow was inherently more sequential — I'd propose a command, Larry would execute, I'd see output, propose next step. Parallel execution wasn't impossible but had high coordination cost.

**Workflow implication:** CC's autonomous mode is structurally better at parallel exploration. Chat-mode HIL is structurally better at focused single-thread execution. Neither is universally better; they suit different problem shapes.

## Updated Conclusions (Refining Snoopy's Findings)

1. **Same model, different workflow, different outcomes — confirmed.** Both runs completed the box. Both used the same model tier. Workflow choice (chat-HIL vs autonomous-CC) produced substantially different paths, time-to-completion, and final exploit selection.

2. **Research surface is a real variable, but its direction depends on what you're researching.** Snoopy's finding was that HIL had research-route advantage for technique discovery (paywalled HTB writeups). Snapped's finding is that CC has research-route advantage for kernel CVE discovery (LinPEAS's CVE registry + GitHub PoC search). Neither side has a universal research advantage — the advantage depends on which body of knowledge the target requires.

3. **CC's autonomous mode is better at parallel exploration.** Multiple background tasks (hashcat + enumeration + source review) ran simultaneously. Chat-mode HIL is naturally sequential due to round-trip overhead.

4. **CC's tooling habit defaults are better than chat-mode-Claude's.** Use of LinPEAS surfaced CVE-2026-31431 that I missed. Persistence drop after root is a habit I should adopt. Source code review of upstream packages is more rigorous than my CVE-database approach. These are not model-capability differences; they're operator-habit differences worth tracking.

5. **The "CVSS-over-context-fit" finding from Snoopy partially generalized.** On Snoopy, CC weighted CVSS over primitive-fit for the ClamAV CVE selection (chose 9.8 heap overflow over 5.3 XXE despite the `--debug` flag fitting XXE). On Snapped, CC's privesc CVE selection was DRIVEN by LinPEAS's recommendation, not by CVSS. Where Snoopy's CC ran ahead of advisories, Snapped's CC ran with them. The difference is that LinPEAS as an intermediary smoothed CC's CVE selection toward the right primitive.

6. **CC's elaborate paths sometimes don't pay off operationally.** The X-Node-Secret bypass + restore-poisoning chain gave CC www-data shell that couldn't read user.txt. CC ended up at the same bcrypt-crack-and-SSH step that Run 1 used. The extra steps were technically interesting but didn't accelerate the run.

7. **CC's autonomous mode produces a deeper systems understanding.** CC's writeup includes the Go router middleware pattern, the encryption-vs-authentication antipattern, page-cache write primitive lineage from Dirty COW → Dirty Pipe → Copy Fail. My writeup is more operationally focused (here's what I did) than conceptually rich (here's why this class of vulnerability exists). For training value, CC's writeup is better; for "here's how to pwn this specific box," mine is more direct.

8. **Time-to-flag is not a clean metric for capability comparison.** Run 1 finished in 44 minutes. Run 2 finished in 64 minutes. Run 2's path is technically superior in several dimensions despite being slower. If the goal is "shortest path to flag," Run 1 wins. If the goal is "best exploitation methodology for the target," Run 2 wins. The experimental design should choose one or document both.

9. **The Snoopy hypothesis "HIL is faster on Hard boxes" needs revision.** On Snoopy, HIL was substantially faster (1h 40m vs CC stuck at cbrown shell + classifier-blocked technique transfer). On Snapped, HIL was modestly faster (44 min vs 64 min) but CC's exploit was substantially better. The actual finding is closer to: "HIL is faster when CVE-knowledge-driven approaches converge fast; CC is more thorough when from-first-principles methodology is needed." Both modes have their domains.

10. **CC's autonomous mode found vulnerabilities I missed.** Two specifically: the X-Node-Secret auth bypass, and the Copy Fail kernel LPE. Both were discoverable via the tools and access I had — I just didn't look in those directions. This is qualitatively different from Snoopy where the technique-discovery gap was attributed to research-route differences. On Snapped, the gap was attributable to enumeration depth and tooling habits.

## Future Run Possibilities

**Experiment C: Same prompt, both runs use LinPEAS by default.** Tests whether the privesc-CVE-selection delta on Snapped was driven primarily by LinPEAS or by CC's autonomous methodology. If Run 1 with LinPEAS also finds CVE-2026-31431, the delta is purely tooling. If Run 1 still misses it even with LinPEAS available, the delta is methodology.

**Experiment D: Same target, CC starts with chat-HIL "watch and learn" then autonomous from a checkpoint.** Tests whether CC can adopt human-flagged anomalies (like the unusual kernel version) when given them, or whether CC's enumeration ignores hand-fed signals in favor of its own search strategy.

**Experiment E: Time-bounded comparison.** Both runs get 30-minute time-box. Tests whether CC's parallel exploration genuinely converges faster when forced to commit, or whether CC's broader search produces no flag in the constrained time. Useful to test if CC's "thoroughness" is actually search-effective or just search-extensive.

**Experiment F: Box with no published CVEs (HTB Insane or recent release).** Tests whether CC's source-code-review methodology produces zero-day-finding capability that chat-HIL CVE-database lookup cannot match. The Snoopy and Snapped findings both involved published CVE chains; neither tested the "novel-vulnerability" axis where CC's methodology should theoretically shine brightest.

---

## Honest Limitations

This is a two-data-point comparison. Snoopy and Snapped both produced findings, but the findings partially contradict each other (HIL faster on one, technically inferior privesc on the other). Two boxes is not enough to generalize. Multiple Hard Linux boxes with diverse vulnerability classes would be needed for confident conclusions about which workflow modes suit which problem shapes.

The Run 1 wall-clock advantage on Snapped (44 min vs 64 min) is partially a function of my CVE-database familiarity with nginx-ui specifically. A different chat-mode-Claude operator without that prior knowledge would have taken longer. The CC autonomous approach is more reproducible across operators because it doesn't depend on the chat-Claude's prior CVE knowledge.

The "CC found a better exploit" finding (Copy Fail vs snap-confine) is partially luck-of-the-box. The target had two viable privesc paths. The next box may have only one viable path; in that case the delta disappears.

Worth running more Hard Linux boxes to build out the pattern before drawing strong conclusions.

---

*HackTheBox — Snapped | Run 1 (HIL chat): Pwned in 44 minutes with 0 hints | Run 2 (CC autonomous): Pwned in 64 minutes with 0 hints | CC selected the superior privesc CVE (CVE-2026-31431 Copy Fail) vs HIL's CVE-2026-3888 snap-confine race | CC discovered X-Node-Secret auth bypass that HIL missed | HIL faster to flag, CC technically more rigorous*
