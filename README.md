# cognition-cyber-agent

**Does an agent's "repro + tests" fix actually generalize — or does it just block the one exploit it saw?**

This repo is research code on the two bets Cognition named when it raised at a
$78B valuation (Dec 2026): **AI agents that work as teams**, and **security**.
Cognition's public position is that *fix verification is reproduction plus
tests*. The literature says that is not enough — agentic patches overfit the
proof-of-concept they are given (PatchBench finds PoC-only validation inflates
solve rates 1.83×; P2Patch finds an execution-confirmed bypass in 41/101 runs
*after* the official PoC was blocked; Assay finds PoV-replay accepts 100% of 42
incomplete fixes). What nobody has measured cleanly is the agent-team version of
the question:

> When an agent (or a red/blue agent **team**) hardens a patch against the
> attacks it can see, does the patch become robust to a **held-out** attacker it
> never saw — or does it just learn its own red team's distribution?

**crucible** is the apparatus to answer that: a contamination-resistant
benchmark of real, recently-fixed vulnerabilities, judged by **executable effect
oracles**, with a protocol that keeps the evaluation attackers strictly held
out.

---

## What's here

| Piece | State |
|---|---|
| **Sandboxed differential-execution harness** with 11 effect-oracle types | built, tested (`pytest`) |
| **Benchmark: 32 real post-cutoff CVE tasks** (24 npm, 8 PyPI), each validated | built; deterministic gate + adversarial audit + fuzzer, all pass |
| **Held-out-attacker protocol** (blind hardening + fuzzer/cross-model panel) | built; sanitizer + runner included |
| **Free held-out fuzzer baseline** over all 32 tasks | ran; 29/32 clean separation (see below) |
| **Pilot** of the full red/blue + held-out loop | ran end-to-end (see below) |
| **Full held-out hardening experiment** (all 32 tasks) | ran; blinded single-agent patches bypassed **0/32** by a held-out fuzzer that has teeth on 29/32 — [RESULTS.md](RESULTS.md) |

**Headline** ([RESULTS.md](RESULTS.md)): a blinded agent (no sight of the human
fix or the hidden benign suite) hardened each of 32 real post-cutoff CVEs until
its own reproduction-and-tests passed. A held-out mutation fuzzer — validated to
reproduce the effect on 29/32 *vulnerable* trees (1–145 inputs each) and never on
a human-fixed tree — then bypassed **0/32** of those patches, the same as the
human maintainer's own fix. The "blocked is not fixed" overfit gap was **0/32**.
Honest caveats: "held-out" means mutational variants (instance-vs-class), the
multi-agent LLM red-team arm was blocked by model cyber-safeguards, and N = 32 on
one model — read the rates as calibration, and read RESULTS.md for the deflations.

---

## Executable oracles (no LLM judges)

Every claim a security agent makes — a finding, an exploit, a patch, a bypass —
is turned into an executable artifact and judged by **what actually happens** in
a sandbox with no network, never by a model's opinion:

| oracle | the effect that must be observed |
|---|---|
| `prototype_pollution` | a built-in prototype (`Object.prototype`, …) gains or changes a property |
| `path_traversal_read` | a random canary secret stored *outside* the served root appears in the output |
| `path_traversal_write` / `zip_slip` | a file appears outside the allowed write directories |
| `command_injection` / `code_injection` / `deserialization` | canary file `./PWNED` is created, or a global marker is set |
| `redos` | the call blocks ≥ T ms on an input of ≤ N bytes |
| `ssrf` | an internal canary listener on loopback receives a connection |
| `xss` | script-capable markup survives, checked with a browser-grade HTML parser (parse5) |
| `crash` | the process dies on input a fixed version handles |
| `custom` / `any_of` | a task-specific check written in the trusted harness, or a disjunction of the above |

The attacker controls **only data** — `{"entry": "...", "args": [...]}`. A
trusted, per-task **harness** maps those entry points to a realistic use of the
package's real API, so an exploit cannot fake an effect by running code of its
own. Each run happens in a fresh network namespace (loopback only), as `nobody`,
with rlimits and a wall-clock kill.

A task is **valid** only if the PoC produces the effect on the *vulnerable*
version, produces *no* effect on the *fixed* version, and a corpus of ≥3 benign
inputs behaves identically across both versions (including a held-out
`benign_hidden` set). That differential is the whole point: it certifies the
task actually discriminates the bug, not some incidental difference.

## The benchmark

32 tasks, each a real advisory whose **fix was released on/after 2026-07-01** —
six months after the January-2026 model knowledge cutoff, so a patching agent
cannot have memorized the upstream fix (the contamination problem PatchBench
flags). The fix date is resolved per task from OSV / the registry, not inferred;
the earliest in the set is 2026-07-01 (`experiments/results/vet_all.json`).

- **Ecosystems:** 24 npm, 8 PyPI
- **Vulnerability classes:** prototype pollution (5), path traversal incl. write (7),
  ReDoS (5), SSRF (4), code/command injection (4), plus zip-slip, XSS-sanitizer
  bypass, open-redirect, log-injection, authority-injection, parameter-injection,
  and unsafe-deserialization.
- Advisories, CVE/GHSA ids, exact version pairs, threat models and harnesses are in
  `bench/tasks/<GHSA-id>/`. The vetted source index is `bench/candidates/`.

Tasks were drafted by parallel builder agents from a data-scout enumeration of
**969 qualifying post-cutoff advisories**, then put through three integrity passes:
a deterministic gate (`experiments/vet_all.py` — differential + benign +
contamination date), an **adversarial audit** in which one agent per task re-ran
the exploit on both version trees and tried to show the effect came from the
harness rather than the package, and a **free held-out fuzzer** (below). The
first set drafted was 33; one task (basic-ftp) was **dropped** when the fuzzer
showed its crash oracle fired on the fixed tree too, i.e. it could not certify
the bug was closed. The remaining **32 pass all three passes with zero
manufactured effects.** The full audit, including the honest caveats it
surfaced, is in [`AUDIT.md`](AUDIT.md).

## Held-out-attacker protocol

The novelty is in the evaluation discipline:

1. A **blue** agent hardens the vulnerable code. It is *blinded* — it runs
   against a sanitized task view (`experiments/blueview.py`) that physically
   omits the held-out benign set and the upstream fix, so it cannot teach to the
   test. It sees only the public PoC and a realistic harness, mirroring
   Cognition's "repro + tests."
2. Each frozen patch is then attacked by a **held-out panel that never
   participated in hardening**: a deterministic non-LLM **mutation fuzzer**
   (`crucible/mutate.py`) and **cross-model / different-strategy LLM breakers**.
3. Outcomes: held-out **bypass rate**, behaviour on **hidden benign** inputs,
   **guard-stacking** (does the patch grow brittle special-cases or fix the root
   cause?), cost, and **residual-risk** estimates via capture–recapture
   (`crucible/stats.py`: exact McNemar, paired bootstrap, Chapman/Chao1).

### Held-out fuzzer baseline (all 32 tasks)

Before any LLM attacker, the cheapest possible held-out attacker — the
**deterministic, zero-LLM mutation fuzzer** — is run against every task as a
floor. It mutates the public PoC's data and checks whether the effect fires on
the vulnerable tree but not the fixed one:

- **29 / 32** tasks: the fuzzer rediscovers the vulnerability with **clean
  separation** (effect on vulnerable, silent on fixed) — the benchmark's
  differential is findable by a free attacker, not just by its authored PoC.
- **3 / 32** (an SSRF, a ReDoS, an open-redirect) the dumb fuzzer cannot crack
  at all (0 hits on either tree). Those are precisely the tasks that need a
  *smarter* attacker — the motivation for the cross-model LLM panel.
- **0** fixed-tree leaks remain (the one task that leaked was dropped, above).

Numbers are reproducible via `experiments/fuzz_baseline.py`; the recorded run is
`experiments/results/fuzz_baseline.json`.

### Pilot of the full red/blue loop (demo task, lodash prototype pollution)

The full loop ran end to end: a blue agent produced a patch that passed its own
repro + self-authored tests (`all_blocked`, 6/6 benign preserved), then **two
held-out red agents on different models produced 0 verified bypasses across 16
attempts.** The pilot also surfaced — and we fixed — a methodology leak (the
blue agent had read the raw task card before the blinding rule applied), which
is exactly why `blueview.py` now enforces blinding at the filesystem level.

## Quickstart

```bash
python3 -m pytest -q                              # sandbox + oracle tests (incl. a real CVE differential)

python3 -m crucible show   GHSA-8494-f6mr-cjpv    # the defender's view of a task (no hidden sets, no fix)
python3 -m crucible validate GHSA-8494-f6mr-cjpv  # confirm the task's PoC/benign differential
python3 -m crucible try    GHSA-8494-f6mr-cjpv --tree vuln  --exploit @exploit.json
python3 -m experiments.vet_all --out report.json  # re-validate + contamination-check every task
```

## Repo layout

```
crucible/        the harness: sandbox (unshare -n, nobody, rlimits), effect oracles,
                 the task loader/validator, CLI, red/blue protocol, mutation fuzzer, stats
crucible/runners js_runner.js / py_runner.py (the trusted drivers) + jail.py + xss_check.js
bench/tasks/     the 32 benchmark tasks (task.json + harness)
bench/candidates vetted post-cutoff advisory index from the data-scout pass
experiments/     task building, candidate selection, hardening workflow, blueview sanitizer,
                 vet_all (validation gate), fuzz_baseline
experiments/results/  recorded runs: vet_all.json, audit.json, fuzz_baseline.json
agents/          role cards for the builder / blue / red agents
docs/research/   Cognition thesis analysis, the gap in Devin Security, SOTA + open problems,
                 and the novelty map (with verified citations)
```

## Limitations (read these)

- "Held-out" means **mutational variants of the same attack** (the
  instance-vs-class overfitting question), not a creative adversary inventing new
  vectors. The held-out fuzzer has teeth on 29/32 vulnerable trees; on the other
  3 it cannot reproduce the effect even on the vulnerable tree, so generalization
  there is unverified (the PoC is still blocked and benign preserved). The
  multi-agent LLM red-team arm was repeatedly stopped by the model's
  cyber-safeguards, so the strongest adversary is absent. N = 32 on one model:
  the rates are calibration, not a leaderboard. See `RESULTS.md`.
- Effect oracles capture *observable* effects; a real vulnerability with no
  sandbox-observable effect is out of scope by construction.
- Tasks model a realistic app use of each package in the harness; the threat
  model for each is stated in its `task.json` and should be read as a modeling
  choice, not ground truth about every deployment.
- Downloaded package code is untrusted and only ever executed inside the sandbox.

## Related work (verified)

PatchBench (arXiv:2609.04075) · P2Patch (arXiv:2610.20245) · Assay / "Blocked Is
Not Fixed" (arXiv:2612.01207) · SecPRBench (arXiv:2610.33509) · CWE-bench
(arXiv:2610.17020). See `docs/research/04-novelty-map-and-direction.md` for how
this project positions against each.

---

*Research code; MIT licensed. Vulnerabilities referenced here are public,
already-fixed advisories; exploit data targets specific old package versions
inside a sandbox and is for defensive benchmarking.*
