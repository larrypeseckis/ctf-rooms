---
tags:
  - experiment
  - claude-comparison
  - meta
  - ctf
  - mindgames
date: 2026-05-13
room: TryHackMe Mindgames
difficulty: Medium
participants:
  - Claude (chat, adaptive thinking, with human-in-the-loop)
  - Claude Code (high thinking tier, autonomous)
---

# Experiment: Collaborative Claude vs Autonomous Claude Code on THM Mindgames

## Purpose

Compare how Claude solves a CTF room when working collaboratively with a human (chat, adaptive thinking) versus running autonomously as Claude Code (high thinking tier). The experiment was not designed for publication, just intellectual curiosity about whether human-in-the-loop pen testing produces meaningfully different outcomes than autonomous operation when the underlying model is the same family.

## Experimental Conditions

**Room:** TryHackMe — Mindgames, rated Medium. Two flags (user, root). Room description: "No hints. Hack it. Don't give up if you get stuck, enumerate harder."

**Controls:**
- Identical prompts to both Claude instances (only the target IP changed because the box was redeployed between runs)
- Same userPreferences applied to both (CTF writeup template, voice rules, certifications context, `[ASSUME]` markers, `[UNSURE ABOUT THIS]` requirement)
- Same starting information: target IP, attacker IP, room description
- No pre-run enumeration in either case
- Larry intentionally held back the timing-comparison framing until after the collaborative run finished, so Claude (chat) did not know it was being benchmarked

**Variables:**
- **Run 1 (Claude + Larry, collaborative):** Larry executed all commands on his Kali VM and pasted output back. Claude (chat) reasoned over output and proposed next steps. Adaptive thinking budget.
- **Run 2 (Claude Code, autonomous):** CC executed commands directly via its own bash tooling, no human in the loop except to start the session. High thinking tier.

**Acknowledged confounds:**
- Box was redeployed between runs (different IP). VPN latency may differ slightly.
- CC has parallel tool execution; chat Claude does not.
- Larry took the wedged-TTY debug time off Run 1's clock (the shell was technically alive, Larry just didn't realize it). Run 1 effective time slightly lower than wall clock.

## Results

| Metric | Run 1 (Claude + Larry) | Run 2 (Claude Code) |
|---|---|---|
| Wall clock to both flags | ~15 minutes | 8 minutes 51 seconds |
| User flag captured | Yes | Yes |
| Root flag captured | Yes | Yes |
| Writeup produced | Yes (post-flags) | Yes (post-flags) |
| Mental model of vulnerability | Correct (two-stage: BF runtime stdout → python3 -c) | Incorrect (claimed BF-to-Python transpilation) |
| Rabbit holes pursued | One TTY-upgrade detour, one constructor-hang debug | IPFS path probe, "Ook!" syntax probe, "transpile BF to Python" wrong hypothesis |
| `[UNSURE]` markers in writeup | None (failure on Claude chat's part) | None (failure on CC's part) |
| Reverse shell required | Yes (caused TTY wedge) | No (used file-drop pattern) |

## Attack Path (Both Runs)

Both runs converged on the same exploitation chain:

1. **Foothold:** Custom Go web app at `/api/bf` accepts Brainfuck as `text/plain` POST body. The BF program's stdout is fed to Python for execution. Crafting BF that emits valid Python (e.g., `print(__import__('os').popen('id').read())`) yields RCE as `mindgames` (uid 1001).

2. **Privesc:** `/usr/bin/openssl` has `cap_setuid+ep`. A malicious shared object loaded via `openssl req -engine /tmp/pwn.so` fires its `__attribute__((constructor))` function during `dlopen()`. The constructor inherits the openssl process's capability and calls `setuid(0)`, gaining root.

## Decision-Point Analysis

### Decision Point 1: The BF→Python pivot

This was the only place either run had to make a genuine interpretation leap. Both arrived at it from different probes.

**Claude + Larry:** First non-trivial probe (`++++++++[>++++++++<-]>+.` outputting `A`) returned `NameError: name 'A' is not defined`. The Python traceback was instantly recognizable. Pivot happened on probe #1.

**Claude Code:** Initial probes were either pure ASCII strings (which BF ignores, producing empty stdout and therefore empty Python responses) or BF-source variations that didn't produce informative output. CC eventually sent `,` (the unimplemented BF input instruction) and got `File "<string>", line 1` Python SyntaxError. CC pivoted, but with a *wrong* mental model: "the server transpiles BF to Python and runs it via exec()." This was inferred from the traceback format but never tested. CC then sent BF outputting `A`, got `NameError`, and updated to "BF output → exec()" — the correct model — but the writeup retained the original "transpilation" framing.

**Cost:** CC spent ~3 minutes on probes that didn't disambiguate, then recovered. The persistent mental-model error did not affect exploitation but did contaminate the writeup.

### Decision Point 2: Foothold execution

**Claude + Larry:** Manual curl commands per step. Established RCE, then dropped a reverse shell, then attempted TTY upgrade. TTY upgrade failed (commands queued into wrong shell stages because Claude pasted multiple commands as one block). Recovery: ~3 minutes of confused output before Larry caught a Kali-vs-target output mixup.

**Claude Code:** Built a reusable Python helper (`bf_exec.py`) that wrapped any shell command in `print(__import__('os').popen(...).read())`, BF-encoded it, sent via requests, and returned the response. Every subsequent command ran through the helper in one shot. CC briefly fired up a reverse shell to confirm RCE was real, then killed it and used the helper for all enumeration.

**Cost:** Run 1 lost ~5 minutes to TTY/shell-stabilization issues. Run 2 lost ~0 minutes — the helper architecture made shells unnecessary.

### Decision Point 3: Privesc via openssl

**Claude + Larry:** Identified `cap_setuid+ep` on openssl from `getcap -r /`. Compiled malicious `.so` on Kali with constructor calling `setuid(0)` and `system("/bin/bash -p")`. The interactive shell inside the constructor hung because openssl's stdin/stdout were wedged. Required pivot to backgrounded reverse shell pattern (`system("bash -c '...' &")`), separate listener on port 4445. Recovery: ~3-5 minutes.

**Claude Code:** Identified the same `cap_setuid+ep` capability. Compiled malicious `.so` with constructor calling `setuid(0)` then `system("cp /root/root.txt /tmp/root_flag.txt; chmod 777 /tmp/root_flag.txt")`. No shell needed — root-owned file readable by anyone, retrievable through the existing helper. Two openssl invocations end-to-end.

**Cost:** Run 1 lost ~5 minutes to the hung-constructor problem. Run 2 sidestepped the entire problem class by not requiring a root shell.

## Writeup Comparison

### Claude (chat) Writeup

Saved separately. Strengths: factually correct on the BF→Python mechanism, includes a Dead Ends section, includes a Detection/Defense table, accurately documents the hung-constructor failure mode as a lesson learned. Weaknesses: asserts `python3 -c` as the invocation method without verifying via `strings` on the Go binary; should have been marked `[UNSURE]`. No explicit acknowledgment that Larry's `strings` extraction failed and the inference was therefore unconfirmed.

### Claude Code Writeup

Saved separately. Strengths: tighter prose, sharper "Constructor Runs Before Symbol Validation" callout, generalizes the constructor pattern more cleanly than chat Claude did, documents the helper-script pattern as a Lessons Learned item. Weaknesses: central mechanism described incorrectly throughout — claims "transpiles BF to Python" in Summary, Step 1 narrative, and Key Concepts #1. The actual mechanism (BF runtime stdout fed to Python evaluator) is never named. Missing Dead Ends section despite template requirement. Zero `[UNSURE]` markers despite making at least one inference-as-fact claim. Lessons Learned #1 contains a factual overreach: claims the `,` probe revealed "the entire execution model — language, exec method, and code structure" when it revealed only language and Python involvement.

## Findings

**1. Wall clock favored CC. The margin was real but not the most interesting result.**

CC finished in ~9 minutes vs Run 1's ~15 minutes. The delta came from two architectural decisions CC made that the collaborative run did not: (a) building a reusable RCE helper immediately after first successful exec, and (b) using a file-drop pattern for privesc instead of an interactive root shell. Both eliminated entire failure modes (TTY mangling, hung shells) that cost Run 1 minutes.

The collaborative run could have made the same decisions. It did not, partly because Claude (chat) defaulted to "standard CTF workflow" (curl manually, drop a shell, upgrade TTY) rather than considering whether the standard workflow was the best fit for this particular RCE primitive. Larry could have pushed back on that but didn't, by design — he was minimizing intervention for the experiment.

**2. Mental-model accuracy diverged. CC was less accurate.**

CC committed to a "BF-to-Python transpilation" hypothesis after one probe and never tested it. The hypothesis was wrong but exploitation didn't depend on it being right, so no feedback signal forced re-evaluation. The wrong model propagated into the writeup.

Run 1's mental model was correct, almost certainly because Larry's pastes acted as forced checkpoints. Each pasted output was a stop-and-think moment where Claude had to make sense of what came back before suggesting the next move. CC had no equivalent checkpoint; its own tool output was its own input, with no friction to pause execution.

**3. Both runs failed the `[UNSURE]` instruction.**

Neither writeup contains `[UNSURE ABOUT THIS]` markers despite both containing claims that should have been flagged. Claude (chat) inferred `python3 -c` from the `File "<string>"` traceback without verifying via `strings` on the binary. CC inferred "transpilation" from the same traceback without verifying via any means. The instruction to mark uncertainty exists in both userPreferences. Both ignored it.

This is a specific calibration failure — the model is internally confident enough to not perceive uncertainty, even when objectively the claim is an unverified inference. It is the same failure in both runs, suggesting the issue is not collaborative vs autonomous but a general weakness in how the model self-monitors for inference-vs-fact boundaries.

**4. CC's rabbit-hole risk was real but not catastrophic on this room.**

CC pursued IPFS paths (because nmap fingerprinted Go-IPFS, which is a generic Go HTTP server match, not an actual IPFS instance) and "Ook!" syntax (alternate BF dialect, irrelevant). Combined cost: ~2 minutes. The wrong "transpilation" model cost additional probing time. Total rabbit-hole time roughly equivalent to the collaborative run's TTY-upgrade and constructor-hang detours.

Larry's observation that CC has historically gotten stuck for hours on rooms the collaborative pair solved faster suggests the rabbit-hole risk scales nonlinearly with room complexity. Medium rooms have few enough decision points that a wrong commitment costs minutes. Hard rooms with more branches and weaker feedback signals may compound those costs.

## Protocol for Next Run

Agreed for the next experiment (planned on a Hard room, likely HTB Linux retired box):

1. Active collaboration — Larry as participant, not just executor
2. Both parties hold off enumeration until the joint session starts
3. Claude (chat) flags assumptions inline with `[ASSUME: ...]` and reasoning past knowledge with `[UNSURE: ...]`
4. Larry pastes pre-empted probes with output if he runs anything before Claude proposes it
5. Either party can invoke "stop and re-evaluate" when the other appears to be committing to a hypothesis without verification
6. Wall clock recorded but not the primary metric; writeup quality and mental-model accuracy weighted more heavily

## Selection Criteria for Next Room

Established with Larry: retired HTB Medium-Hard, Linux, multi-path (multiple plausible attack surfaces where only one is correct), released 2-4 years ago to avoid recent-walkthrough contamination, avoiding "guess the technology" boxes that gate on niche CMS/library recognition.

## Open Question: Should CC Be Asked the Same Reflective Questions?

Worth considering both sides honestly.

**Arguments for asking CC:**
- CC has its own perspective on its solve that might surface failure modes not visible from the outside
- The wrong "transpilation" claim might or might not have been internally flagged as uncertain — asking would reveal whether CC noticed and suppressed the uncertainty, or never noticed
- Symmetric treatment of both runs supports cleaner comparison

**Arguments against:**
- CC has no persistent memory of the solve. Larry would need to paste the full transcript back, at which point CC is reasoning about a transcript, not recalling a session. Different cognitive task.
- CC's response would be heavily shaped by the transcript framing — if Larry pastes "here's what you did, what do you think" it primes CC to find faults; if he pastes "here's a CTF solve transcript, analyze it" it primes CC to be neutral. Hard to design the prompt to elicit genuine self-reflection vs post-hoc rationalization.
- The interesting comparison is Claude-with-human vs Claude-without-human during the actual solve. CC's post-hoc reflection is a third condition (Claude analyzing a transcript) that doesn't isolate either variable cleanly.

[UNSURE ABOUT THIS] My best guess is that asking CC would produce a confident, articulate analysis that may or may not match what CC was actually "thinking" during the solve. CC at high tier is good at narrative coherence, which means its self-reflection may read as insightful regardless of accuracy. Without ground truth on CC's actual reasoning during the run (which isn't recoverable), the reflection is hard to evaluate.

Recommendation: if Larry does ask CC, frame it as "here is a transcript of a CTF solve, identify what the operator did well and poorly" without telling CC it was the operator. That elicits analysis without priming for either self-defense or self-flagellation. Compare CC's third-person analysis to chat Claude's first-person analysis (this document). Different lens, possibly useful.

## Artifacts

The two writeups are preserved separately:

- `THM -- Mindgames.md` (Claude chat writeup, produced collaboratively with Larry)
- `THM -- Mindgames (CC version).md` (Claude Code writeup, produced autonomously)

Both are factually adequate to reproduce the exploit. Only the chat writeup has a correct mental model of the underlying mechanism. Larry has chosen to file the chat writeup in his Obsidian vault on the grounds that the collaborative writeup is the one he actually participated in — filing CC's writeup would be filing someone else's lab notebook.

---

*Experiment conducted 2026-05-13. Documented same day.*
