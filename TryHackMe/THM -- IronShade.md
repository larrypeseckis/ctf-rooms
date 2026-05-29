---
tags:
  - CTF
  - TryHackMe
  - writeup
  - linux-forensics
  - compromise-assessment
  - persistence
  - backdoor
  - apt
  - ssh-bruteforce
  - cronjob
  - hidden-process
  - systemd-service
  - dpkg-forensics
  - auth-log
  - mitre-t1053-003
  - mitre-t1543-002
  - mitre-t1136
  - mitre-t1564-001
difficulty: Medium
platform: TryHackMe
date: 2026-05-11
status: Pwned ✅
flags:
  flag: Secret_code{_tRy_Hack_ME_}
---

# IronShade — TryHackMe

## Summary

A Linux honeypot server was compromised by the IronShade APT group via weak SSH credentials. The attacker created a backdoor user account (`mircoservice` — a deliberate typo of "microservice" to blend in) and established multiple persistence mechanisms: a cronjob running `printer_app` at reboot, two malicious systemd services (`backup.service` and `strokes.service`), and hidden binaries in a dotfile directory (`/home/mircoservice/.tmp/`). A malicious package (`Pscanner`) was installed with a secret code embedded in the package description metadata. The attacker escalated to root via sudo after initially being denied, then executed the `.strokes` backdoor binary from the hidden directory. All footprints were identified through `/var/log/auth.log` analysis, process inspection, service enumeration, and package metadata examination.

---

## Flags

| Flag | Value |
|---|---|
| Secret code | `Secret_code{_tRy_Hack_ME_}` |

---

## Answers

| # | Question | Answer |
|---|---|---|
| 1 | Machine ID | `dc7c8ac5c09a4bbfaf3d09d399f10d96` |
| 2 | Backdoor user account | `mircoservice` |
| 3 | Cronjob for persistence | `@reboot /home/mircoservice/printer_app` |
| 4 | Hidden process from backdoor account | `.strokes` |
| 5 | Processes running from backdoor account's directory | `2` |
| 6 | Hidden file in memory from root directory | `.systmd` |
| 7 | Suspicious services installed | `backup.service, strokes.service` |
| 8 | When backdoor account was created | `Aug 5 22:05:33` |
| 9 | SSH source IP | `10.11.75.247` |
| 10 | Failed SSH login attempts on backdoor account | `8` |
| 11 | Malicious package installed | `Pscanner` |
| 12 | Secret code in package metadata | `Secret_code{_tRy_Hack_ME_}` |

---

## Enumeration

**Target:** `10.146.137.220` (Linux honeypot — Ubuntu)
**Access:** SSH (credentials provided)

```bash
ssh user@10.146.137.220
```

Initial orientation:

```bash
cat /etc/machine-id           # Q1
uname -a                      # OS version
cat /etc/os-release           # Distribution
who                           # Active sessions
last | head -20               # Recent logins
```

---

## Step 1 — Machine ID and Backdoor Account (Q1, Q2)

```bash
cat /etc/machine-id
# dc7c8ac5c09a4bbfaf3d09d399f10d96

cat /etc/passwd | grep -v "nologin\|false\|sync\|shutdown\|halt" | grep -v "^root"
# ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash
# mircoservice:x:1001:1001:,,,:/home/mircoservice:/bin/bash
```

**Q1: `dc7c8ac5c09a4bbfaf3d09d399f10d96`**

**Q2: `mircoservice`** — UID 1001, home directory `/home/mircoservice`, login shell `/bin/bash`. The name is a deliberate typo of "microservice" — a common service account naming pattern — designed to blend into normal system account listings without close inspection.

> [!warning]
> **Backdoor accounts often mimic legitimate service account naming conventions.** `mircoservice` vs `microservice` — one transposed letter. Always review `/etc/passwd` for accounts with UIDs ≥ 1000 (interactive users) that don't correspond to known staff or documented service accounts. Pay attention to accounts with `/bin/bash` as their shell — service accounts rarely need interactive login capability.

---

## Step 2 — Persistence: Cronjob (Q3)

```bash
# Check system crontab
cat /etc/crontab

# Check user crontabs
for user in $(cut -f1 -d: /etc/passwd); do 
    crontab -u $user -l 2>/dev/null | grep -v "^#" | grep . && echo "  ^ $user"
done
```

Output revealed:
```
@reboot /home/mircoservice/printer_app
  ^ root
@reboot sudo runuser -l ubuntu -c 'vncserver :1 -depth 24 -geometry 1900x1200'
@reboot sudo python3 -m websockify 80 localhost:5901 -D
  ^ ubuntu
```

**Q3: `@reboot /home/mircoservice/printer_app`**

The `printer_app` binary in `mircoservice`'s home directory executes at every system reboot, running as root via root's crontab. The name "printer_app" is deliberately mundane to avoid suspicion.

> [!note]
> **`@reboot` cronjobs in root's crontab are a high-value persistence mechanism.** They survive reboots, run before any user logs in, and execute as root. Always check root's crontab (`crontab -u root -l`) separately from `/etc/crontab` — root can have a personal crontab in addition to the system-wide one. Loop through all users' crontabs to catch attacker-added entries.

---

## Step 3 — Hidden Processes (Q4, Q5)

```bash
ps auxf | grep -v "\[" | head -60
```

Two suspicious processes identified running from mircoservice's directory:

```
root   574  0.0  0.0   2364   516 ?  Ss  02:35  /home/mircoservice/.tmp/.strokes
root   903  0.0  0.0   2496    72 ?  S   02:35  /home/mircoservice/printer_app
```

Confirmed via `/proc`:
```bash
ls -la /proc/*/exe 2>/dev/null | grep mircoservice
# /proc/574/exe -> /home/mircoservice/.tmp/.strokes
# /proc/903/exe -> /home/mircoservice/printer_app
```

**Q4: `.strokes`** — hidden process (leading dot = hidden file) running from `/home/mircoservice/.tmp/`
**Q5: `2`** — two processes running from mircoservice's directory (`.strokes` PID 574 + `printer_app` PID 903)

> [!tip]
> **Processes running from user home directories are immediately suspicious.** Legitimate system daemons run from `/usr/sbin/`, `/usr/bin/`, `/usr/lib/`, or similar system paths. A process with an executable path in `/home/username/.tmp/` with a leading dot (hidden) is a high-confidence malware indicator. Use `ls -la /proc/*/exe 2>/dev/null | grep <username>` to enumerate all processes belonging to a specific user by executable path.

---

## Step 4 — Hidden File in Memory (Q6)

```bash
ls -la /home/mircoservice/.tmp/
# total 52
# drwxr-xr-x 2 root root  4096 Aug  6  2024 .
# drwxr-xr-x 7 mircoservice mircoservice 4096 Aug  6  2024 ..
# -rwxrwxrwx 1 root root 16872 Aug  5  2024 .strokes      ← hidden (dot prefix)
# -rw-r--r-- 1 root root   673 Aug  5  2024 strokes.c     ← source code left behind
# -rwxr-xr-x 1 root root 17088 Aug  5  2024 systmd        ← mimics systemd
```

```bash
find /home/mircoservice -type f 2>/dev/null
# /home/mircoservice/.tmp/systmd
# /home/mircoservice/.tmp/strokes.c
# /home/mircoservice/.tmp/.strokes
# /home/mircoservice/printer_app
# /home/mircoservice/backup/ (empty)
```

**Q6: `.systmd`** — Note: the answer requires the leading period. `.systmd` (not `systmd`) is the hidden file. It mimics the legitimate `systemd` binary name with a dot prefix to hide it in directory listings.

> [!warning]
> **`.systmd` vs `systmd` — the leading period matters for both hiding and for the answer.** Files prefixed with `.` are hidden from standard `ls` output (requires `ls -la` or `ls -A`). The attacker named the binary `.systmd` to: (1) hide it from casual directory inspection and (2) make it look like a legitimate systemd-related file if spotted. The attacker also left `strokes.c` — the C source code — in the same directory, a useful artifact for understanding the backdoor's capabilities.

> [!note]
> **Source code left on target systems is a goldmine.** `strokes.c` reveals the backdoor's implementation without requiring reverse engineering. Always check for `.c`, `.py`, `.sh`, or other source files in attacker-controlled directories.

---

## Step 5 — Suspicious Services (Q7)

```bash
systemctl list-unit-files --type=service | grep -v "systemd\|dbus\|network\|ssh\|cron\|rsyslog\|getty\|snapd\|udev\|accounts\|polkit"

ls /etc/systemd/system/ | grep -v "multi-user\|getty\|graphical\|network\|sysinit\|basic\|default\|rescue\|emergency\|sockets\|timers\|wants\|requires\|snap\|dbus\|display\|iscsi\|multipath\|vmtools\|sshd\|syslog"
```

Non-standard services found: `backdoor.service`, `backup.service`, `badr.service`, `proc_run.service`, `process.service`, `strokes.service`

Service definition analysis:

```bash
cat /etc/systemd/system/backup.service
cat /etc/systemd/system/strokes.service
systemctl cat badr.service
```

```ini
# strokes.service — attacker persistence
[Unit]
Description=strokes
[Service]
ExecStart=/home/mircoservice/.tmp/.strokes
Restart=always
[Install]
WantedBy=multi-user.target
```

```ini
# badr.service — THM room monitoring tool (NOT attacker-installed)
[Service]
ExecStart=/etc/badr/badr --config /etc/badr/rules.yaml ...
ExecStartPost=/bin/bash -c 'sleep 10 && rm -f /etc/badr/badr /etc/badr/config.yaml ...'
```

**Q7: `backup.service, strokes.service`** (alphabetical order, with `.service` suffix)

> [!important]
> **`badr.service` is THM room infrastructure, not attacker-installed.** The `ExecStartPost` self-deletion (`rm -f /etc/badr/badr ...`) is a room monitoring mechanism that cleans up after itself. The giveaway: legitimate attacker services don't delete their own binaries after starting. When enumerating suspicious services, check the service definition — attacker services typically point to user home directories or `/tmp`, while room infrastructure has distinctive self-cleanup patterns.

> [!tip]
> **Cross-reference service unit files in `/etc/systemd/system/` against known-good lists.** Attacker-installed services appear here rather than `/lib/systemd/system/` (package-managed) or `/usr/lib/systemd/system/` (OS-provided). Any service file in `/etc/systemd/system/` that isn't a symlink to a system path warrants inspection.

---

## Step 6 — Account Creation Timeline and SSH Activity (Q8, Q9, Q10)

`/var/log/auth.log` was binary-encoded (compressed journal format). Extract with `strings`:

```bash
strings /var/log/auth.log | grep -i "mircoservice\|useradd\|adduser" | head -20
```

Account creation sequence:
```
Aug  5 22:05:33  groupadd: new group: name=mircoservice, GID=1001
Aug  5 22:05:33  useradd: new user: name=mircoservice, UID=1001, GID=1001, home=/home/mircoservice
Aug  5 22:05:39  passwd: password changed for mircoservice
Aug  5 22:05:42  chfn: changed user 'mircoservice' information
```

Post-creation attacker activity:
```
Aug  5 22:10:40  Accepted password for mircoservice from 10.11.75.247 port 56660 ssh2
Aug  5 22:10:52  sudo: mircoservice NOT in sudoers (first escalation attempt — FAILED)
Aug  5 22:14:40  su: (to root) mircoservice on pts/1    (second attempt — SUCCESS)
Aug  5 22:20:57  sudo: root executed ./strokes from /home/mircoservice/.tmp/
```

SSH connection analysis:
```bash
strings /var/log/auth.log | grep "mircoservice" | grep -i "ssh\|accept\|fail"
strings /var/log/auth.log | grep "Failed password.*mircoservice" | wc -l
```

**Q8: `Aug 5 22:05:33`** — account creation timestamp
**Q9: `10.11.75.247`** — all SSH connections to mircoservice originated from this single IP
**Q10: `8`** — failed SSH attempts

> [!warning]
> **`strings /var/log/auth.log` is required when auth.log is in binary journal format.** On some Ubuntu configurations, `/var/log/auth.log` is stored in binary format (systemd journal). Direct `grep` returns "Binary file matches" without content. Use `strings` to extract readable ASCII, or use `journalctl` if available. Always try `strings` when grep returns binary matches.

> [!important]
> **`message repeated N times` in auth.log multiplies the count.** The log entry `message repeated 2 times: [ Failed password for mircoservice ...]` means 2 ADDITIONAL failures, not 1. When counting failed attempts, expand repeated message entries: `(visible individual entries) + (sum of all "repeated N times" values)`. Missing this leads to undercounting — as happened here where the raw count appeared to be 6 but the actual answer was 8.

---

## Step 7 — Malicious Package (Q11, Q12)

```bash
find / -name "*.deb" 2>/dev/null | grep -v "apt\|cache"
# /home/ubuntu/Music/scanner_pkg.deb
```

The `.deb` file was hidden in `/home/ubuntu/Music/` — a non-standard location for packages, chosen to avoid detection.

```bash
dpkg-deb -I /home/ubuntu/Music/scanner_pkg.deb
```

```
Package: Pscanner
Version: 1.5
Section: base
Priority: optional
Architecture: amd64
Maintainer: johnnyEng
Description: Secret_code{_tRy_Hack_ME_}
```

```bash
dpkg-deb --contents /home/ubuntu/Music/scanner_pkg.deb
# ./usr/local/bin/scanner  (malicious binary installed to PATH)
```

**Q11: `Pscanner`** — package name
**Q12: `Secret_code{_tRy_Hack_ME_}`** — secret code embedded in the Description field

> [!tip]
> **Always search the entire filesystem for `.deb` files outside of `/var/cache/apt/`.** Attackers drop malicious packages in unexpected locations (`/home/`, `/tmp/`, `/var/tmp/`, media directories). `find / -name "*.deb" 2>/dev/null | grep -v "apt\|cache"` finds packages outside the standard apt cache. Examine metadata with `dpkg-deb -I` — attackers sometimes embed C2 URLs, keys, or other artifacts in package metadata fields like Description, Maintainer, or custom fields.

> [!note]
> **`dpkg-deb -I` inspects package metadata without installing.** The control fields (Package, Version, Description, Maintainer) are stored in the control archive within the .deb and are readable without root or installation. For forensics: `-I` shows metadata, `--contents` lists files that would be installed, `-x` extracts files. Always check all three.

---

## Attack Chain Summary

```
External attacker (10.11.75.247)
  │
  ├── SSH brute force against exposed SSH port
  │     8 failed attempts before successful login
  │
  ▼
Attacker gains initial access (likely ubuntu or root via weak credential)
  │
  ├── Creates backdoor account: mircoservice (Aug 5 22:05:33)
  │     useradd + passwd + chfn
  │
  ▼
SSH login as mircoservice (Aug 5 22:10:40 from 10.11.75.247)
  │
  ├── Privilege escalation attempt 1: sudo su → DENIED (not in sudoers)
  ├── Privilege escalation attempt 2: su → SUCCESS (Aug 5 22:14:40)
  │
  ▼
Root access established
  │
  ├── Creates /home/mircoservice/.tmp/ (hidden directory)
  │     Drops: .strokes (backdoor binary)
  │             strokes.c (source code)
  │             systmd (hidden file, mimics systemd)
  │             .systmd (hidden in memory)
  │
  ├── Installs persistence mechanisms:
  │     1. @reboot /home/mircoservice/printer_app (root crontab)
  │     2. strokes.service (runs .strokes, Restart=always)
  │     3. backup.service (additional persistence)
  │
  ├── Executes .strokes backdoor (Aug 5 22:20:57)
  │     sudo ./strokes from /home/mircoservice/.tmp/
  │
  ├── Installs malicious package:
  │     scanner_pkg.deb → Pscanner v1.5
  │     Placed in /home/ubuntu/Music/ (non-standard location)
  │     Installs /usr/local/bin/scanner to PATH
  │
  └── Multiple return SSH sessions (Aug 5 22:10, 23:54 / Aug 6 00:28)
        All from 10.11.75.247
```

---

## Key Concepts

**Typosquat account naming for evasion**
`mircoservice` (not `microservice`) — one transposed letter makes the account look like a legitimate service account to a casual reviewer. Attackers exploit the fact that system administrators rarely memorize every service account name. Detection: baseline all accounts with `getent passwd` and alert on any new UID ≥ 1000 accounts not in the baseline. For Linux servers, interactive accounts (`/bin/bash` shell) added outside of provisioning workflows are high-confidence indicators.

**Hidden directory and file naming conventions**
The attacker used three layered hiding techniques: (1) hidden directory (`/home/mircoservice/.tmp/` — dot prefix), (2) hidden binary (`.strokes` — dot prefix), (3) misleading name (`systmd` — mimics `systemd`). The combination means the directory doesn't appear in `ls`, the binary doesn't appear in directory listings, and if found, the name suggests legitimate system files. Counter: always use `ls -la`, `find / -name ".*"`, and cross-reference process executable paths against known system binary locations.

**`auth.log` repeated message entries inflate counts**
`message repeated N times: [...]` is syslog's deduplication — it collapses identical consecutive log entries into a single summary. The repeated count represents ADDITIONAL occurrences beyond the first. For forensic counting (failed logins, commands executed), always expand these: scan for all "repeated N times" entries and add N to your count for each. Automated log analysis tools (Splunk, ELK) handle this correctly; manual grep counting does not.

**Malicious package metadata as a covert channel**
The `Pscanner` package embedded `Secret_code{_tRy_Hack_ME_}` in the Description field. In real-world usage, package metadata has been used to embed C2 URLs, encryption keys, and configuration data that survives reinstallation. Package metadata is rarely inspected by endpoint security tools focused on binary execution. Forensically examine all non-standard packages with `dpkg-deb -I` and compare Description/Maintainer fields against expected values.

**Service unit file location as provenance indicator**
Systemd service files in `/etc/systemd/system/` are administrator-managed (or attacker-managed). Files in `/lib/systemd/system/` are package-managed. Files in `/usr/lib/systemd/system/` are OS-provided. Any service file in `/etc/systemd/system/` that isn't a symlink to a package-managed path, and doesn't correspond to a documented administrative change, warrants investigation. The `ExecStart` path pointing to a user home directory is an immediate red flag.

---

## Calibration Notes

**Q6 (hidden file) — leading period required:**
The answer is `.systmd` not `systmd`. The file is hidden (dot prefix) in `/home/mircoservice/.tmp/`. The room graded on the exact filename including the dot. When answering questions about hidden files, always include the leading period.

**Q7 (suspicious services) — `badr.service` is room infrastructure:**
`badr.service`, `proc_run.service`, `process.service`, and `backdoor.service` appeared in the service list but were not the answer. `badr.service` is the THM room monitoring tool — its `ExecStartPost` self-deletion clause is the giveaway. The attacker-installed services were `backup.service` and `strokes.service` — both point to attacker-controlled binaries.

**Q10 (failed SSH) — `message repeated` expands the count:**
Raw `grep "Failed password" | wc -l` returned 6. The correct answer was 8 because one log entry used `message repeated 2 times` — adding 2 additional failures not counted by line count. Always check for and expand repeated message entries.

---

## Lessons Learned

1. **Check all users' crontabs, not just `/etc/crontab`.** Root's personal crontab (`crontab -u root -l`) is separate from `/etc/crontab`. Loop through all users to find hidden persistence: `for user in $(cut -f1 -d: /etc/passwd); do crontab -u $user -l 2>/dev/null; done`

2. **Leading periods matter in both hiding and in answers.** `.systmd` ≠ `systmd`. Hidden files require `ls -la` or `find -name ".*"` to discover. When reporting, always include the dot.

3. **`strings` before `grep` on binary log files.** When `grep` returns "Binary file matches," pipe through `strings` first. `strings /var/log/auth.log | grep pattern` extracts readable content from compressed or binary-format logs.

4. **Expand `message repeated N times` entries when counting.** Manual log analysis undercounts when syslog deduplication is active. The repeated count is additional occurrences, not the total.

5. **Search the full filesystem for `.deb` files.** `find / -name "*.deb" 2>/dev/null | grep -v "apt\|cache"` finds packages dropped in non-standard locations. Examine metadata with `dpkg-deb -I` — secrets, keys, and C2 info are sometimes embedded in description fields.

6. **Service files in `/etc/systemd/system/` pointing to home directories are malware.** Legitimate system services run from `/usr/sbin/`, `/usr/bin/`, or `/usr/lib/`. Any `ExecStart` pointing to `/home/` is immediate grounds for investigation.

7. **Distinguish room infrastructure from attacker artifacts.** THM rooms inject monitoring services (like `badr.service`) that can look suspicious. Read the service definition — self-deleting post-start commands are a room mechanism pattern, not attacker behavior.

---

## Tools Used

| Tool | Purpose |
|---|---|
| `cat /etc/passwd` | User account enumeration |
| `crontab -u <user> -l` | Per-user crontab inspection |
| `ps auxf` | Process tree with full paths |
| `ls -la /proc/*/exe` | Map PIDs to executable paths |
| `find` | Hidden file discovery |
| `systemctl list-unit-files` | Service enumeration |
| `strings` | Extract readable content from binary logs |
| `dpkg-deb -I` | Package metadata inspection |
| `dpkg-deb --contents` | Package file listing |

---

*TryHackMe — IronShade | Pwned ✅*
