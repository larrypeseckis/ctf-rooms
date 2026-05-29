---
tags:
  - CTF
  - HackTheBox
  - sherlock
  - writeup
  - dfir
  - kernel-crash
  - linux-forensics
  - memory-forensics
  - kdump
  - crash-utility
  - rootkit
  - malicious-kernel-module
  - procfs
  - null-pointer-dereference
  - process-masquerading
difficulty: Medium
platform: HackTheBox
scenario: Linux Kernel Crash Analysis
date: 2026-05-14
status: Solved ✅
artifacts:
  - ubuntu22.04-5.15.0-25-generic-202511032103.kdump
  - vmlinux-dbgsym
flags:
  hostname: ubuntu-2204
  ip_address: 192.168.1.135
  crash_time_utc: 2025-11-04 02:03:29
  panic_pid: 9236
  trigger_utility: cat
  panic_message: "BUG: kernel NULL pointer dereference, address: 0000000000000000"
  malicious_file: /proc/jiffies_ext
  top_function: core_helper_read
  module_base: ffffffffc0a94000
  cleanup_function: cleanup_module
  sudo_process: httpd-worker
---

# Midnight Crash — HackTheBox Sherlock

## Scenario

An Ubuntu 22.04 server crashed at night under suspicious circumstances. The SOC captured a kernel crash dump via `kdump` and pulled the matching debug-symbol kernel image. Determine the root cause of the panic, identify the malicious component responsible, and characterize the privileged activity that preceded it.

---

## Summary

A malicious out-of-tree kernel module named `core_helper` was loaded by a user who had escalated to root via `sudo su`. The module registered a procfs entry at `/proc/jiffies_ext` with a backdoored read handler. When the entry was read with `cat`, the handler attempted to write to a NULL pointer (error code `0002`), triggering an unrecoverable page fault in kernel mode. The Oops was captured by `kdump`. A masquerading rootkit-adjacent process named `httpd-worker` was running as root alongside the loaded module, providing a persistence/disguise indicator. MITRE ATT&CK techniques observed: T1547.006 (Kernel Modules and Extensions), T1014 (Rootkit), T1036.005 (Masquerading: Match Legitimate Name).

---

## Questions & Answers

| # | Question | Answer |
|---|---|---|
| 1 | What is the hostname of the crashed server? | `ubuntu-2204` |
| 2 | What is the assigned IP address of the server at time of crash? | `192.168.1.135` |
| 3 | When did the server crash? (UTC) | `2025-11-04 02:03:29` |
| 4 | What was the PID of the active process that caused the panic? | `9236` |
| 5 | Which command-line utility triggered the crash? | `cat` |
| 6 | What was the kernel's fatal panic bug message? | `BUG: kernel NULL pointer dereference, address: 0000000000000000` |
| 7 | What is the absolute path of the malicious file that caused the kernel crash? | `/proc/jiffies_ext` |
| 8 | What is the name of the function at the top of the kernel's call stack at time of the crash? | `core_helper_read` |
| 9 | What is the base memory address of the malicious module? | `ffffffffc0a94000` |
| 10 | What is the function name in the malicious module that performs cleanup? | `cleanup_module` |
| 11 | Suspicious sudo-privileged process running before the panic? | `httpd-worker` |

> [!note]
> **Answer format gotchas observed in this room.** Q9 rejected `0xffffffffc0a94000` and accepted `ffffffffc0a94000` (no `0x` prefix). Q10 rejected the source-level name `core_helper_exit` and accepted the canonical kernel ABI name `cleanup_module`. Q3 wanted ISO-8601 UTC with seconds, not the local time as displayed by `crash`.

---

## Artifacts

| Artifact | Format | Purpose |
|---|---|---|
| `ubuntu22.04-5.15.0-25-generic-202511032103.kdump` | kdump-compressed (partial dump) | Captured kernel memory at panic |
| `vmlinux-dbgsym` | ELF with DWARF debug info | Symbol resolution for the panicked kernel |

Both staged in `~/sherlocks/midnight-crash/` for analysis.

---

## Toolchain Setup

```bash
sudo apt update
sudo apt install -y crash
crash --version
```

Verify the debug image matches the dump's kernel build:

```bash
# Extract the kernel version string from the dump
strings ubuntu22.04-5.15.0-25-generic-202511032103.kdump | grep "Linux version" | head -1
# Compare against the dbgsym
crash --osrelease vmlinux-dbgsym
```

> [!important]
> **Version matching is mandatory for crash analysis.** The `vmlinux-dbgsym` must match the exact kernel build that produced the dump (release, version, and build hash). Mismatches result in either a hard refusal to load or garbage symbol resolution that misleads the entire investigation.

Launch the analyzer (vmlinux first, dump second):

```bash
cd ~/sherlocks/midnight-crash
crash ./vmlinux-dbgsym ./ubuntu22.04-5.15.0-25-generic-202511032103.kdump
```

---

## Initial Triage

```bash
file ubuntu22.04-5.15.0-25-generic-202511032103.kdump
# kdump-compressed format, partial dump

file vmlinux-dbgsym
# ELF 64-bit LSB executable, x86-64, with DWARF debug info
```

Filename telegraphs the kernel version (`5.15.0-25-generic`) and a capture timestamp (`202511032103`). The dump was captured on 2025-11-03 at 21:03 (timezone undetermined at this stage). Discrepancy between the filename timestamp and the in-dump wallclock will need resolution.

---

## Step 1 — Establish ground truth with `sys`

The first move at the `crash>` prompt is always `sys`. It returns baseline metadata and the panic summary.

```
crash> sys
      KERNEL: vmlinux-dbgsym  [TAINTED]
    DUMPFILE: ubuntu22.04-5.15.0-25-generic-202511032103.kdump  [PARTIAL DUMP]
        CPUS: 2
        DATE: Mon Nov  3 19:03:29 MST 2025
      UPTIME: 00:38:58
LOAD AVERAGE: 0.15, 0.08, 0.12
       TASKS: 548
    NODENAME: ubuntu-2204
     RELEASE: 5.15.0-25-generic
     VERSION: #25-Ubuntu SMP Wed Mar 30 15:54:22 UTC 2022
     MACHINE: x86_64  (2687 Mhz)
      MEMORY: 2 GB
       PANIC: "Oops: 0002 [#1] SMP PTI" (check log for details)
```

Immediate findings:

- **Hostname:** `ubuntu-2204` (answers Q1)
- **Kernel `[TAINTED]`** flag signals out-of-tree or unsigned module loaded. First red flag of foul play.
- **PANIC string** `Oops: 0002 [#1] SMP PTI` is the summary, not the full BUG line.

> [!note]
> **Error code 0002 decode.** Bit 0 clear means non-present page. Bit 1 set means write fault. Bit 2 clear means supervisor mode. Translation: the kernel attempted to **write** to an unmapped address while in ring 0. This narrows the bug pattern significantly. The faulting code did not just read a NULL pointer; it tried to write through one. Pattern candidates: `*ptr = value` with uninitialized `ptr`, or use-after-free where the pointer was zeroed by a cleanup path.

The `DATE` field renders in MST because `crash` applies the analysis host's local timezone to the kernel's stored wallclock. Convert to UTC:

```
2025-11-03 19:03:29 MST + 7h = 2025-11-04 02:03:29 UTC
```

Verification via the audit timestamp anchor in `log`:

```
[   16.429520] audit: type=1400 audit(1762219486.943:5)
```

Epoch `1762219486` at uptime 16.4s. Crash uptime was 2338.667s, so crash epoch ≈ `1762221808`:

```bash
date -u -d @1762221808
# Tue Nov  4 02:03:28 UTC 2025
```

Confirmed within one second. **Crash time:** `2025-11-04 02:03:29 UTC` (answers Q3).

---

## Step 2 — Recover the crashing task with `bt`

```
crash> bt
PID: 9236     TASK: ffff8e0479346200  CPU: 0    COMMAND: "cat"
 #0 [ffff9a64c611fb60] machine_kexec at ffffffff85685e40
 #1 [ffff9a64c611fbc0] __crash_kexec at ffffffff8578cc22
 #2 [ffff9a64c611fc90] crash_kexec at ffffffff8578e3a8
 #3 [ffff9a64c611fca0] oops_end at ffffffff8563fa06
 #4 [ffff9a64c611fcc8] page_fault_oops at ffffffff85697a0e
 #5 [ffff9a64c611fd28] do_user_addr_fault at ffffffff856981c9
 #6 [ffff9a64c611fd80] exc_page_fault at ffffffff86348ec7
 #7 [ffff9a64c611fdb0] asm_exc_page_fault at ffffffff86400ace
    [exception RIP: core_helper_read+8]
    RIP: ffffffffc0a94008  RSP: ffff9a64c611fe60  RFLAGS: 00010246
    RAX: 0000000000000000  RBX: ffff8e040e909780  RCX: ffff9a64c611fed0
    ...
 #8 [ffff9a64c611fe68] proc_reg_read at ffffffff85a23a4a
 #9 [ffff9a64c611fe88] vfs_read at ffffffff85970f8f
#10 [ffff9a64c611fec8] ksys_read at ffffffff85973937
#11 [ffff9a64c611ff08] __x64_sys_read at ffffffff859739c9
#12 [ffff9a64c611ff18] do_syscall_64 at ffffffff863451bc
#13 [ffff9a64c611ff50] entry_SYSCALL_64_after_hwframe at ffffffff8640007c
```

Full call chain reconstructed from bottom to top:

1. Userspace `read(2)` syscall enters via `entry_SYSCALL_64_after_hwframe`
2. Reaches `vfs_read` → `proc_reg_read` (procfs read handler dispatcher)
3. Calls into the file's registered `.read` op: `core_helper_read` at `ffffffffc0a94008`
4. Page-faults immediately at instruction offset `+8`
5. Page fault unrecoverable in kernel mode → `oops_end` → `crash_kexec` → kdump

**Confirmed answers:**
- **PID:** `9236` (Q4)
- **Command:** `cat` (Q5)
- **Top of stack:** `core_helper_read` (Q8)

> [!tip]
> **Read the exception RIP, not stack frame zero.** Frames `#0` through `#7` are the kernel's panic recovery machinery. The actual failure point is annotated as `[exception RIP: <function>+<offset>]`. Always start your analysis from the exception RIP line and work outward.

---

## Step 3 — Identify the malicious file with `files`

The exception frame's `RDI: 0x3` indicates `cat` was reading file descriptor 3. Resolve it:

```
crash> files 9236
PID: 9236     TASK: ffff8e0479346200  CPU: 0    COMMAND: "cat"
ROOT: /    CWD: /root/module
 FD       FILE            DENTRY           INODE       TYPE PATH
  0 ffff8e040c25db00 ffff8e04072300c0 ffff8e0431368780 CHR  /dev/pts/1
  1 ffff8e040c25db00 ffff8e04072300c0 ffff8e0431368780 CHR  /dev/pts/1
  2 ffff8e040c25db00 ffff8e04072300c0 ffff8e0431368780 CHR  /dev/pts/1
  3 ffff8e04107cb500 ffff8e04072d8000 ffff8e0419f77ab0 REG  /proc/jiffies_ext
```

- **Malicious file:** `/proc/jiffies_ext` (answers Q7)
- **Working directory:** `/root/module` (where the attacker built the `.ko`)

> [!warning]
> **Procfs entries with novel names are immediate red flags.** Legitimate procfs entries are well-documented (`/proc/cpuinfo`, `/proc/meminfo`, `/proc/kallsyms`, etc). A name like `jiffies_ext` mimics the real `/proc/timer_list` family of entries to look plausible. Any procfs entry created by an out-of-tree module deserves scrutiny.

---

## Step 4 — Extract the panic message from the kernel log

```
crash> log | grep -iE "BUG:|unable to handle" | head -5
[ 2338.667536] BUG: kernel NULL pointer dereference, address: 0000000000000000
```

**Panic message:** `BUG: kernel NULL pointer dereference, address: 0000000000000000` (answers Q6)

Combined with the error code 0002 decode from Step 1: the handler attempted to **write** to address `0x0`, not just read from it. This is consistent with an uninitialized pointer in the module's read implementation, an assignment-through-NULL bug pattern.

---

## Step 5 — Recover network configuration

The kernel log shows link-up but no DHCP-assigned address (that traffic comes from NetworkManager in userspace). Use `net` to walk `init_net.dev_base_head`:

```
crash> net
ffff8e040258e000  lo         127.0.0.1, ::1
ffff8e0431754000  ens33      192.168.1.135, fe80::7c3a:396b:d8a6:c8a2
```

**Assigned IP:** `192.168.1.135` on `ens33` (answers Q2).

> [!tip]
> **Use `crash> net` for IP recovery, not `log` parsing.** Kernel logs only capture link-state changes from the driver. The authoritative source for assigned addresses at crash time is the `net_device` structure walk, which `crash> net` performs automatically.

---

## Step 6 — Identify the malicious module with `mod`

```
crash> mod
     MODULE       NAME                BASE              SIZE
ffffffffc0a96000  core_helper         ffffffffc0a94000  16384
...
```

Validate by checking against the exception RIP:

```
RIP: ffffffffc0a94008 (core_helper_read+8)
core_helper base: ffffffffc0a94000
Offset: 0x008 ✓
```

**Module base:** `ffffffffc0a94000` (answers Q9).

Confirm via the module struct:

```
crash> struct module.core_layout ffffffffc0a96000
  core_layout = {
    base = 0xffffffffc0a94000 <core_helper_read>,
    size = 16384,
    text_size = 4096,
    ro_size = 8192,
    ro_after_init_size = 8192,
    ...
  }
```

> [!warning]
> **Two address columns, two different meanings.** The first column from `mod` (`ffffffffc0a96000` here) is the address of the `struct module` metadata structure. The third column (`ffffffffc0a94000`) is `core_layout.base`, the actual text segment start. When asked for "the base address of the module," the answer is `core_layout.base`, not the struct address.

---

## Step 7 — Recover the cleanup function

Dump all module-scoped symbols:

```
crash> sym -m core_helper
ffffffffc0a94000 MODULE START: core_helper
ffffffffc0a94000 (t) core_helper_read
ffffffffc0a94015 (t) core_helper_exit
ffffffffc0a94015 (T) cleanup_module
ffffffffc0a95024 (?) _note_9
ffffffffc0a9503c (?) _note_8
ffffffffc0a950e0 (?) proc_file_ops
ffffffffc0a96000 (?) __this_module
ffffffffc0a98000 MODULE END: core_helper
```

Two symbols at the same address `ffffffffc0a94015`:

- `(t) core_helper_exit` — lowercase `t` = local symbol (source-level name)
- `(T) cleanup_module` — uppercase `T` = global symbol (kernel ABI name)

The `module_exit(core_helper_exit)` macro creates the alias. The kernel calls `cleanup_module` (the global) at unload time. HTB wanted the kernel-ABI name.

**Cleanup function:** `cleanup_module` (answers Q10).

> [!note]
> **`(t)` vs `(T)` distinction.** In `nm` and `crash` symbol output, lowercase letters mark local (file-scope) symbols, uppercase mark global (linker-visible) symbols. When two symbols share an address with different case, the uppercase is the one the dynamic linker or kernel calls. The lowercase is the source-level name preserved for debugging.

---

## Step 8 — Find the suspicious sudo-privileged process

Walk the process tree to find the privileged shell session:

```
crash> ps -p 4555
PID: 0        TASK: ffffffff8741b440  CPU: 0    COMMAND: "swapper/0"
 PID: 1        TASK: ffff8e04012dc980  CPU: 1    COMMAND: "systemd"
  PID: 3778     TASK: ffff8e041067b100  CPU: 1    COMMAND: "systemd"
   PID: 4486     TASK: ffff8e0410440000  CPU: 1    COMMAND: "gnome-terminal-"
    PID: 4504     TASK: ffff8e041044b100  CPU: 0    COMMAND: "bash"
     PID: 4552     TASK: ffff8e0410681880  CPU: 0    COMMAND: "sudo"
      PID: 4553     TASK: ffff8e040e884980  CPU: 1    COMMAND: "sudo"
       PID: 4554     TASK: ffff8e040e880000  CPU: 0    COMMAND: "su"
        PID: 4555     TASK: ffff8e0410680000  CPU: 0    COMMAND: "bash"
```

The session chain is clear: GUI terminal → user bash → `sudo su` → root bash at `/root/module`. The question asks about a **suspicious** sudo-privileged process, not the shell itself. Broaden the search to root processes that should not exist on a stock Ubuntu desktop install.

Apache on Debian-family systems spawns `apache2` workers, never `httpd-worker`. RHEL uses `httpd`, and even there workers are named `httpd` not `httpd-worker`. The hyphenated form does not exist in either upstream package.

**Suspicious process:** `httpd-worker` (answers Q11).

> [!warning]
> **Name-similarity is a classic process-masquerading tactic (T1036.005).** Malicious processes pick names close enough to legitimate daemons that a quick `ps` glance dismisses them. Cross-reference daemon naming conventions against the actual distribution before assuming a process is legitimate. `which <name>` and the distribution's package conventions are your reference.

---

## Incident Timeline

```
~02:03:00 UTC  — User opens GUI session, gnome-terminal (PID 4486)
~02:03:00 UTC  — User bash (PID 4504) spawned
~02:03:00 UTC  — sudo → su → root bash (PID 4555) at /root/module
~02:03:00 UTC  — insmod core_helper.ko (module loaded, /proc/jiffies_ext created)
~02:03:00 UTC  — httpd-worker process started (masquerading persistence)
 02:03:29 UTC  — cat /proc/jiffies_ext (PID 9236)
 02:03:29 UTC  — core_helper_read+8 writes to NULL pointer
 02:03:29 UTC  — Kernel page fault → oops → kdump captures vmcore
```

---

## Indicators of Compromise

| Type | Value | Context |
|---|---|---|
| Path | `/proc/jiffies_ext` | Backdoored procfs entry created by malicious module |
| Path | `/root/module/` | Working directory containing the `.ko` source/build |
| Module | `core_helper` | Malicious out-of-tree kernel module |
| Symbol | `core_helper_read` | Module's read handler containing the NULL-write bug |
| Symbol | `core_helper_exit` / `cleanup_module` | Module unload handler |
| Symbol | `proc_file_ops` | `file_operations` struct registered for the procfs entry |
| Process | `httpd-worker` | Masquerading daemon running as root (T1036.005) |
| Address | `ffffffffc0a94000` | Module text base in dump |
| Behavior | `cat` on novel `/proc` entry causing kernel panic | Trigger pattern for the vulnerable handler |

---

## Detection / Defense

| Control | What it Detects | Implementation |
|---|---|---|
| Module signing enforcement | Loading of unsigned kernel modules | `CONFIG_MODULE_SIG_FORCE=y`, distribution-signed kernel only |
| Kernel lockdown mode | All unauthorized kernel modifications | `lockdown=confidentiality` kernel parameter |
| auditd module-load rule | Any `init_module` / `finit_module` syscall | `-a always,exit -F arch=b64 -S init_module -S finit_module -k module-load` |
| Sysmon for Linux | Module load events with full process context | `<RuleGroup name="ModuleLoad"><ProcessCreate onmatch="include">` filtering on `insmod`/`modprobe` |
| osquery | Inventory of loaded modules vs known-good baseline | `SELECT name, used_by, size, status FROM kernel_modules;` scheduled query |
| Falco | Runtime kernel module load detection | Default rule: `Linux Kernel Module Injection Detected` |
| File integrity monitoring | New entries appearing under `/proc` from non-kernel sources | Continuous diff of `/proc` against expected baseline (limited utility — most procfs entries are dynamic) |
| Process name allowlist | Daemon names not matching distribution package inventory | EDR query: process name `httpd*` on a system without the `apache2` package installed |
| MITRE ATT&CK T1547.006 | Persistence via kernel module | EDR/SIEM correlation: `insmod` + `proc_create` + new procfs entry within short window |

---

## Key Concepts

**Kernel oops error code decoding.** The 4-bit error code accompanying every page fault encodes the conditions of the fault. Bit 0 is page presence (0 = non-present, 1 = protection violation). Bit 1 is access type (0 = read, 1 = write). Bit 2 is privilege (0 = supervisor, 1 = user). Bit 3 is reserved-bit detection. Bit 4 is instruction fetch. An error code of `0002` means a write fault to a non-present page in supervisor mode. This distinguishes "kernel read NULL" from "kernel wrote to NULL," which significantly narrows the bug class when reverse-engineering an unknown module.

**Procfs as a kernel-userland bridge.** Loadable kernel modules can register entries under `/proc` via `proc_create()` and supply a `file_operations` struct containing `read`, `write`, `open`, and other handlers. When userspace performs `read()` on such an entry, the kernel routes the call through `proc_reg_read` to the module's registered `.read` callback. If that callback contains a bug, it crashes the kernel directly because module code runs in ring 0. Loading untrusted `.ko` files is functionally equivalent to giving the loader full kernel privilege.

**Symbol visibility in ELF and the kernel.** ELF symbol tables encode visibility through binding (local vs global). The `crash` utility and `nm` display this as letter case: lowercase for local, uppercase for global. The kernel's `module_exit()` macro creates a strong global alias named `cleanup_module` regardless of the source-level function name, so that the module loader can locate the cleanup routine consistently. The same applies to `init_module` for the entry point. Both names are kernel ABI; the source-level names are convenience aliases.

**The `crash` exception RIP convention.** When a panic is caused by a faulting instruction, `crash` annotates the stack with `[exception RIP: <symbol>+<offset>]` at the point where execution transitioned from normal flow into the fault handler. This is the actual point of failure. Stack frame `#0` is the panic recovery machinery (`oops_end`, `crash_kexec`), not the failing code. Always read the exception RIP first when diagnosing a kernel crash.

**Module base address vs struct module address.** A loaded module has two relevant addresses. The `struct module` pointer (visible in `mod` output column 1) points to metadata containing the module's name, refcount, exit pointer, dependency list, etc. The `core_layout.base` (column 3) points to the start of the module's executable text. These addresses differ because the layout places `__this_module` (the struct) elsewhere in the module's memory region. "The module's base address" refers to `core_layout.base`.

**Process masquerading by distribution-inappropriate name (T1036.005).** Process names that look plausible on one distribution can be impossible on another. Apache's worker process is `apache2` on Debian/Ubuntu and `httpd` on RHEL/CentOS/Fedora. Neither produces `httpd-worker`. Attackers picking masquerade names without checking distribution conventions create a tell that is invisible to analysts who do not know the conventions, and unmissable to analysts who do.

---

## Dead Ends

| Approach | Why It Failed |
|---|---|
| `log | grep` for the assigned IP | NetworkManager handles DHCP in userspace; kernel ring buffer only captures link-state changes from the driver, not the assigned address |
| Initial guess of struct module address (`ffffffffc0a96000`) for Q9 | The `mod` output's first column is the struct address, not the base. The question wanted `core_layout.base` from column 3 |
| Source-level function name `core_helper_exit` for Q10 | The kernel calls the symbol via its global alias `cleanup_module`, which is what HTB expected |
| Submitting `0xffffffffc0a94000` for Q9 | HTB normalized the input to reject the `0x` prefix on this question; native `crash` format without prefix was accepted |
| Assuming `crash> sys` DATE field was already in UTC | `crash` applies the analysis host's local timezone to the stored wallclock; needed explicit MST→UTC conversion |

---

## Tools

| Tool | Purpose |
|---|---|
| `crash` | Linux kernel crash dump analyzer (extension of gdb) |
| `vmlinux-dbgsym` | Debug-symbol kernel image, required for symbol resolution |
| `kdump` | Crash dump file in kdump-compressed or ELF format |
| `bt` | Backtrace of the panicking task |
| `sys` | System info (hostname, kernel version, date, panic string) |
| `log` | Kernel ring buffer (dmesg equivalent for the dead kernel) |
| `mod` | List loaded modules with base addresses |
| `sym -m` | Dump all symbols belonging to a module |
| `files` | Show open file descriptors for a task |
| `net` | List network interfaces and assigned addresses |
| `ps -p` | Display process tree |
| `struct module.<field>` | Inspect specific fields of the `struct module` |
| `date -u -d @<epoch>` | Epoch to UTC conversion for timestamp validation |

---

## Lessons Learned

1. **`[TAINTED]` in `sys` output is the first red flag in any kernel crash analysis.** It signals an out-of-tree or unsigned module is loaded. On a stock distribution this is rare outside of explicitly-installed third-party modules. On a forensic image, treat it as a starting hypothesis that a malicious module is present.

2. **Read the exception RIP, not stack frame zero.** The frames above the exception annotation are the kernel's panic recovery machinery. The actual point of failure is at the `[exception RIP: <symbol>+<offset>]` line. Walking the stack upward from there gives you the calling context.

3. **Decode the page fault error code before assuming what the bug is.** A NULL dereference can be a read or a write, and they imply different bug patterns. Error code bit 1 distinguishes them. Write-to-NULL is almost always an uninitialized pointer or a use-after-free of a global; read-from-NULL is more often a missing null check on a return value.

4. **Submission format matters as much as the answer.** Sherlocks inconsistently normalize hex address inputs. When in doubt, submit the form matching the native tool output first. On limited-attempt questions, choose the cheapest format variation before recomputing the answer.

5. **Cross-reference daemon naming against the distribution.** A process named `httpd-worker` on Ubuntu should be impossible. Apache on Debian-family systems uses `apache2`. Process-name masquerading attacks rely on the analyst not knowing what is canonical for the distribution under examination.

---

## References

- [MITRE ATT&CK T1547.006 — Kernel Modules and Extensions](https://attack.mitre.org/techniques/T1547/006/)
- [MITRE ATT&CK T1014 — Rootkit](https://attack.mitre.org/techniques/T1014/)
- [MITRE ATT&CK T1036.005 — Masquerading: Match Legitimate Name or Location](https://attack.mitre.org/techniques/T1036/005/)
- [Linux Kernel Documentation: Kdump](https://www.kernel.org/doc/html/latest/admin-guide/kdump/)
- [Red Hat: Analyzing a kernel crash dump with crash](https://access.redhat.com/solutions/6038)

---

*HackTheBox — Midnight Crash | Solved*
