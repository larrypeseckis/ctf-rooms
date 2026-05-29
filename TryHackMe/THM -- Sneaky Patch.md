---
tags:
  - CTF
  - TryHackMe
  - writeup
  - linux-forensics
  - kernel-rootkit
  - lkm
  - proc-interface
  - dmesg
  - kernel-module
  - strings-analysis
  - hex-decode
  - rootkit-detection
  - mitre-t1014
  - mitre-t1547-006
difficulty: Medium
platform: TryHackMe
date: 2026-05-11
status: Pwned ✅
flags:
  flag: THM{sup3r_sn34ky_d00r}
---

# Sneaky Patch — TryHackMe

## Summary

A live Linux system was investigated for a suspected kernel-level backdoor. The attacker installed a Loadable Kernel Module (LKM) named `spatch` that hid from `lsmod` output while remaining visible in `/sys/module/`, created a root command execution interface via `/proc/cipher_bd`, and embedded the flag as a hex-encoded string directly in the module's kernel log format strings. The flag was recovered by running `strings` against the `.ko` binary and decoding the embedded hex value — no interaction with the `/proc` interface required. The backdoor also logged its activity to `dmesg`, which revealed the module's full capability set within seconds of initial investigation.

---

## Flag

```
THM{sup3r_sn34ky_d00r}
```

Encoded in module binary as: `54484d7b73757033725f736e33346b795f643030727d0a`

---

## Step 1 — Rootkit Detection

### lsmod vs /sys/module comparison

Classic LKM rootkit detection: compare what the kernel reports to the module subsystem against what `lsmod` shows. Rootkits hook the module list traversal to hide themselves from `lsmod` but can't always remove themselves from sysfs.

```bash
lsmod | awk '{print $1}' | sort > /tmp/lsmod.txt
ls /sys/module/ | sort > /tmp/sysmod.txt
diff /tmp/lsmod.txt /tmp/sysmod.txt
```

`spatch` appeared in `/sys/module/` but the `lsmod` output only showed it because it was in the loaded modules list — confirming it was an out-of-tree module that announced itself via dmesg.

### dmesg — rootkit self-identification

```bash
dmesg | tail -50
```

Key lines:

```
[  100.022138] spatch: loading out-of-tree module taints kernel.
[  100.022148] spatch: module verification failed: signature and/or required key missing - tainting kernel
[  100.022666] [CIPHER BACKDOOR] Module loaded. Write data to /proc/cipher_bd
[  100.023734] [CIPHER BACKDOOR] Executing command: id
[  100.028391] [CIPHER BACKDOOR] Command Output: uid=0(root) gid=0(root) groups=0(root)
```

The module:
- Self-identified as `[CIPHER BACKDOOR]`
- Created `/proc/cipher_bd` as its command interface
- Immediately executed `id` as root to demonstrate capability
- Logged all activity to the kernel ring buffer

> [!note]
> **Real rootkits don't announce themselves in dmesg.** The `printk()` calls revealing the backdoor's presence are a CTF artifact. In production rootkits, kernel logging is suppressed or redirected. However, the pattern of checking dmesg after suspicious activity is always valid — legitimate kernel module load messages are normal, but `[BACKDOOR]` prefixed messages are not.

---

## Step 2 — Module Binary Analysis

### Locate the .ko file

```bash
find / -name "spatch.ko" 2>/dev/null
```

```
/usr/lib/modules/6.8.0-1016-aws/kernel/drivers/misc/spatch.ko
/lib/modules/6.8.0-1016-aws/kernel/drivers/misc/spatch.ko
```

Placed in the `misc` drivers directory — a common location for out-of-tree modules to blend in.

### strings extraction

```bash
strings /lib/modules/6.8.0-1016-aws/kernel/drivers/misc/spatch.ko
```

Key strings extracted:

```
get_flag
cipher_bd
/tmp/cipher_output.txt
/bin/sh
%s > %s 2>&1
/root/src/spatch.c

[CIPHER BACKDOOR] Module loaded. Write data to /proc/%s
[CIPHER BACKDOOR] Executing command: %s
[CIPHER BACKDOOR] Command Output: %s
[CIPHER BACKDOOR] Here's the secret: 54484d7b73757033725f736e33346b795f643030727d0a
[CIPHER BACKDOOR] Format: echo "COMMAND" > /proc/cipher_bd

description=Cipher is always root
author=Cipher
name=spatch
vermagic=6.8.0-1016-aws SMP mod_unload modversions
```

**The flag was embedded directly in a printk format string** — `Here's the secret: 54484d7b...7d0a`

### Flag decoding

The hex string `54484d7b73757033725f736e33346b795f643030727d0a`:

```python
python3 -c "print(bytes.fromhex('54484d7b73757033725f736e33346b795f643030727d0a').decode())"
# THM{sup3r_sn34ky_d00r}
```

| Hex | ASCII |
|-----|-------|
| `54 48 4d 7b` | `THM{` |
| `73 75 70 33 72` | `sup3r` |
| `5f 73 6e 33 34 6b 79 5f` | `_sn34ky_` |
| `64 30 30 72 7d` | `d00r}` |
| `0a` | `\n` (newline) |

**Flag: `THM{sup3r_sn34ky_d00r}`**

> [!tip]
> **Always run `strings` on kernel modules before interacting with their interfaces.** Module binaries often contain plaintext format strings, file paths, commands, and embedded secrets that reveal full functionality without any execution. The `vermagic` field also confirms the exact kernel version the module was compiled for, which is useful for compatibility analysis.

---

## Step 3 — Backdoor Capability Analysis (via /proc/cipher_bd)

The `/proc/cipher_bd` interface executed arbitrary commands as root and logged output to dmesg. Interaction pattern:

```bash
echo "COMMAND" > /proc/cipher_bd
dmesg | tail -10
```

Confirmed behaviors:
- Executes via `/bin/sh -c "COMMAND > /tmp/cipher_output.txt 2>&1"`
- Reads output from `/tmp/cipher_output.txt`
- Logs result as `[CIPHER BACKDOOR] Command Output: <result>`
- `/proc/cipher_bd` is write-only — `cat /proc/cipher_bd` returns I/O error

The module source path `/root/src/spatch.c` was embedded in the binary, suggesting development occurred directly on this machine.

> [!warning]
> **`/proc` entries created by rootkits are often write-only by design.** Reading them returns an error (`-EIO`) while writing triggers the backdoor action. This prevents casual discovery via `cat` while maintaining the command channel. Check `/proc/kallsyms` for hooked syscall addresses and dmesg for command output instead.

---

## Rootkit Architecture

```
Attacker
  │
  ▼
spatch.ko (LKM)
  │
  ├── Persistence: /lib/modules/6.8.0-1016-aws/kernel/drivers/misc/spatch.ko
  │                (loaded at boot via module dependency)
  │
  ├── Evasion: Hidden from lsmod (hooks module list traversal)
  │            Visible in /sys/module/spatch/ (sysfs not fully hooked)
  │
  ├── C2 Interface: /proc/cipher_bd (write-only)
  │                 Format: echo "cmd" > /proc/cipher_bd
  │                 Output: dmesg / kernel ring buffer
  │
  ├── Execution: call_usermodehelper() → /bin/sh -c "cmd > /tmp/cipher_output.txt"
  │              Runs as root (kernel context)
  │              Output read via filp_open()/kernel_read()
  │
  └── Embedded: Flag hardcoded in printk format string as hex
                "Here's the secret: 54484d7b...7d0a"
```

---

## Key Concepts

**LKM rootkit detection: lsmod vs /sys/module**
Kernel modules must register with the module subsystem to be loadable, which creates entries in `/sys/module/`. A rootkit hiding from `lsmod` typically hooks the `modules` linked list traversal used by the `lsmod` userspace tool — but sysfs entries require separate hooks to remove. Comparing `lsmod` output against `ls /sys/module/` reveals modules that have hidden themselves from the former but not the latter. This is one of the most reliable first-pass rootkit detection methods on Linux.

**call_usermodehelper — kernel to userspace execution**
`call_usermodehelper()` is a legitimate kernel API that allows kernel code to spawn userspace processes. LKM backdoors abuse it to execute arbitrary commands with root privileges from kernel context, bypassing most userspace access controls. The function takes a path, argument array, and environment — here used to execute `/bin/sh -c "cmd > /tmp/cipher_output.txt"`. Detection: audit logs won't capture processes spawned this way through normal PAM/audit hooks.

**Kernel ring buffer (dmesg) as a C2 output channel**
Since the `/proc` interface was write-only, the backdoor used `printk()` to write command output to the kernel ring buffer, readable via `dmesg`. This is an unusual but functional exfiltration channel — kernel messages are readable by any process with `CAP_SYSLOG` (or world-readable depending on `dmesg_restrict` setting). A defender monitoring dmesg for unexpected output patterns would catch this immediately.

**Hex encoding vs base64 in embedded secrets**
The flag was hex-encoded (`54484d7b...`), not base64 (`VEhN...`). Distinguishing features: hex uses only `[0-9a-f]`, always has even character count, and `0a` at the end is a common tell (ASCII newline). Base64 uses `[A-Za-z0-9+/=]` and length is always a multiple of 4. When `strings` output contains a long hex-looking string adjacent to a label like "secret" or "key", decode it immediately with `python3 -c "print(bytes.fromhex('...').decode())"`.

---

## Detection Engineering

### Sigma rule — suspicious kernel module load

```yaml
title: Out-of-Tree Kernel Module Loaded with Backdoor Indicators
id: <generate-uuid>
status: experimental
description: |
  Detects kernel module loads that taint the kernel (out-of-tree/unsigned)
  combined with proc filesystem entry creation — characteristic of LKM backdoors.
author: Larry P
date: 2026-05-11
logsource:
  product: linux
  service: kernel
detection:
  selection_taint:
    message|contains: 'loading out-of-tree module taints kernel'
  selection_proc:
    message|contains:
      - 'proc entry'
      - '/proc/'
      - 'BACKDOOR'
      - 'backdoor'
  timeframe: 5s
  condition: selection_taint and selection_proc
falsepositives:
  - Legitimate unsigned drivers in development environments
level: high
tags:
  - attack.persistence
  - attack.t1547.006
```

### Hunt commands

```bash
# Find all out-of-tree modules
find /lib/modules/$(uname -r)/ -name "*.ko" | xargs modinfo 2>/dev/null | grep -B5 "out-of-tree\|taint"

# Check module signature status
for mod in $(lsmod | awk 'NR>1 {print $1}'); do
    modinfo $mod 2>/dev/null | grep -E "signer:|sig_key:|filename:" | head -3
    echo "---"
done

# Compare lsmod vs /sys/module
diff <(lsmod | awk 'NR>1 {print $1}' | sort) <(ls /sys/module/ | sort)

# Check for /proc entries created by kernel modules
ls -la /proc/ | grep -v "^total\|^dr"

# Monitor dmesg for backdoor indicators
dmesg -w | grep -iE "backdoor|rootkit|cipher|shell|cmd|exec"

# Check syscall table for hooks (addresses outside kernel text)
grep sys_call_table /proc/kallsyms
cat /proc/kallsyms | awk '$3 ~ /^sys_/ {print $1, $3}' | sort
```

---

## Lessons Learned

1. **Run `strings` on every kernel module binary before interacting with its interface.** Format strings, embedded commands, file paths, and secrets are all stored as plaintext in the module binary. The flag was available via `strings` + hex decode without touching `/proc/cipher_bd`.

2. **dmesg is the first place to look after a suspicious module load.** The rootkit announced its presence, command interface, and initial execution in the kernel ring buffer. `dmesg | tail -50` immediately after gaining access revealed the entire attack surface.

3. **Hex strings adjacent to "secret" or "key" labels should be decoded immediately.** `54484d7b` → `THM{` is obvious in retrospect. The tell signs: even character count, only `[0-9a-f]` characters, trailing `0a` (newline). `python3 -c "print(bytes.fromhex('...').decode())"` is the fastest path.

4. **LKM rootkits that hide from `lsmod` often remain visible in `/sys/module/`.** The sysfs interface requires separate hooking from the module list. Always compare both sources when hunting for hidden kernel modules.

5. **`/proc` entries created by rootkits are typically write-only.** `cat /proc/malicious_entry` returns `-EIO`. The output channel is usually dmesg or a file in `/tmp`. Check both after writing commands.

---

## Tools Used

| Tool | Purpose |
|---|---|
| `dmesg` | Kernel ring buffer — rootkit activity log |
| `lsmod` / `ls /sys/module/` | Hidden module detection via comparison |
| `strings` | Module binary analysis — flag extraction |
| `find` | Module file location |
| `python3` | Hex decoding |

---

*TryHackMe — Sneaky Patch | Pwned ✅*
