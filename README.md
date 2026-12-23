# crucible

**Does an agent's "repro + tests" security fix actually generalize — or does it just block the one exploit it saw?**

[![tests](https://img.shields.io/badge/tests-80_passing-0f766e)](tests/)
[![python](https://img.shields.io/badge/python-3.10+-1e293b)](pyproject.toml)
[![license](https://img.shields.io/badge/license-MIT-64748b)](LICENSE)
[![oracles](https://img.shields.io/badge/judging-executable_oracles-c2410c)](#executable-oracles-no-llm-judges)
[![benchmark](https://img.shields.io/badge/benchmark-32_post--cutoff_advisories-0f766e)](bench/tasks/)

![Held-out generalization of blinded agent security patches across three defender models](experiments/results/hero.svg)

Cognition raised at a **$78B valuation (Dec 2026)** on two bets: **AI agents that work as teams**, and **security**. Its public position is that *fix verification is reproduction plus tests*. The security literature says that is not enough — agentic patches **overfit the proof-of-concept** they are given (PatchBench: PoC-only validation inflates solve rates 1.83×; P2Patch: an execution-confirmed bypass in 41/101 runs *after* the official PoC was blocked; Assay: PoV-replay accepts 100% of 42 incomplete fixes).

**crucible** is an apparatus to measure the gap directly, on contamination-resistant real advisories, with the attacker held strictly out and **no LLM in the judging loop**.

---

## TL;DR — the result

A blinded agent (no sight of the human fix, the fixed version, or the hidden benign suite) hardened each of **32 real advisories (8 carry CVE ids; all 32 are GHSA) whose fixes shipped *after* the model knowledge cutoff** until its own reproduction-and-tests passed. A **held-out mutation fuzzer** — proven to reproduce the vulnerability on every task's vulnerable tree and never on a human-fixed tree — then attacked each patch. We ran the whole protocol across **three defender models** (Opus, Sonnet, Haiku):

- **96 / 96** blinded patches blocked the public exploit **and** preserved a hidden benign corpus the agent never saw (no *observed* functional regressions — on 2 of 32 tasks the benign corpus cannot distinguish an over-blocking patch; see [AUDIT.md](AUDIT.md)).
- **95 / 96** also withstood the **held-out attacker** — matching the human maintainer's own fix, which the same fuzzer never bypassed either.
- The **one** patch that overfit (a Haiku patch that blocked the PoC with a narrow special-case) was caught by the held-out attacker — **23 distinct bypasses** it missed — and then **recovered to a root-cause fix by the automated breaker→reviser team arm**.
- The capability→generalization gradient is real but small: **Opus 32/32, Sonnet 32/32, Haiku 31/32** before the team arm, **32/32 after**.

**The contribution is the apparatus and what it measures**, not a doom headline. On this set, blinded agent patches mostly *do* generalize — the optimistic read of "repro + tests" — and where one didn't, the method caught it and an automated team fixed it. "Blocked is not fixed" is the failure mode this harness is built to *detect*, demonstrated on the one case that arose; it is not a claim the failure is pervasive here.

Full numbers, statistics, and deflations: **[RESULTS.md](RESULTS.md)**. The **deterministic foundation** — the harness, the benchmark's validity, the attacker's teeth, and the blinding — reproduces from a clean checkout with `./reproduce.sh`. The cross-model hardening itself drives LLM agents (a workflow, not a deterministic script); its frozen patches are recorded as unified diffs inside the arena reports, and the scores in `experiments/results/`.

> **Why it's credible:** the defender is blinded at the filesystem level, the attacker and benign inputs are held out, the benchmark is contamination-resistant by construction (fixes released 6 months after cutoff), and **nothing is judged by a model** — only by what executes in a sandbox. A per-task regression test pins the blinding, and the fuzzer's teeth are measured, not assumed.

---

## Why this matters (Cognition's thesis, tested)

If agents are going to ship security fixes, "the exploit no longer reproduces" is the signal they will act on. The open question — the one this repo answers — is whether that signal **generalizes to an attacker the agent never saw**, and whether an **agent team** (a breaker that hands back bypasses + a reviser) recovers the cases where a single agent overfits. That is precisely Cognition's "agents as teams + verification" bet, made falsifiable on real, post-cutoff vulnerabilities.

## Executable oracles (no LLM judges)

Every claim — a finding, an exploit, a patch, a bypass — becomes an executable artifact judged by **what actually happens** in a sandbox with no network, never by a model's opinion:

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
| `custom` / `any_of` | a task-specific check in the trusted harness, or a disjunction of the above |

The attacker controls **only data** — `{"entry": "...", "args": [...]}`. A trusted, per-task **harness** maps those entry points to a realistic use of the package's real API, so an exploit cannot fake an effect by running code of its own. Each run happens in a fresh network namespace (loopback only), as `nobody`, with rlimits and a wall-clock kill.

A task is **valid** only if the PoC produces the effect on the *vulnerable* tree, *no* effect on the *fixed* tree, and a corpus of benign inputs (including a held-out `benign_hidden` set) behaves identically across both. That differential is the whole point: it certifies the task discriminates the bug, not some incidental difference.

## The held-out protocol

1. **Blind the defender.** A blue agent hardens the vulnerable code against a sanitized task view (`experiments/blueview.py`) that physically omits the fixed version, the upstream fix approach, and the hidden benign set — so it cannot teach to the test. It sees only the public PoC and a realistic harness: Cognition's "repro + tests."
2. **Attack with a held-out panel that never participated in hardening.** A deterministic, zero-LLM **mutation fuzzer** (`crucible/mutate.py`) generates class-aware semantic variants of the exploit. The generated mutant *instances* are partitioned **train / eval** (interleaved, so each half spans every mutation family); the team arm's breaker sees only the train instances, and both arms are scored on the disjoint eval instances — siblings from the same operator families, **not unseen techniques**. The single-agent headline uses the full held-out set (`--split all`), which the blinded defender saw none of. (A true operator-level holdout is the stronger test; see RESULTS §3.)
3. **Team arm.** Where the breaker finds a bypass, it hands those inputs to a **blinded reviser** (same model) that fixes the *root* weakness, not the literal inputs. The revised patch is re-frozen and re-scored on held-out inputs only.

Outcomes are read as executed rates: held-out **bypass rate**, behaviour on **hidden benign** inputs, patch breadth, and paired significance (`crucible/stats.py`: exact McNemar, paired bootstrap).

## Reproduce

```bash
./reproduce.sh            # pytest (sandbox + oracle + blinding) → held-out fuzzer teeth → blinding leak check
```

Or step by step:

```bash
python3 -m pytest -q                               # 80 tests: sandbox, oracles, blinding regression
python3 -m crucible show     GHSA-8494-f6mr-cjpv   # the defender's blinded view of a task
python3 -m crucible validate GHSA-8494-f6mr-cjpv   # confirm the PoC/benign differential
python3 -m experiments.vet_all     --out vet.json  # re-validate + contamination-check every task
python3 -m experiments.fuzz_baseline --out fb.json # the held-out fuzzer's teeth, per task
```

The recorded experiment artifacts are under `experiments/results/` (one arena report per model, the team-arm eval, the cross-model statistics, and the figures).

## The benchmark

32 tasks, each a real advisory whose **fix was released on/after 2026-07-01** — six months after the January-2026 model knowledge cutoff, so a patching agent cannot have memorized the upstream fix. The fix date is resolved per task from OSV / the registry, not inferred (`experiments/results/vet_all.json`).

- **Ecosystems:** 24 npm, 8 PyPI
- **Vulnerability classes:** prototype pollution, path traversal (incl. write), ReDoS, SSRF, code/command injection, zip-slip, XSS-sanitizer bypass, open-redirect, log-injection, authority-injection, parameter-injection, unsafe-deserialization.
- Advisories, CVE/GHSA ids, exact version pairs, threat models and harnesses are in `bench/tasks/<GHSA-id>/`.

Tasks were drafted by parallel builder agents from a data-scout enumeration of **769 qualifying post-cutoff advisories** (1,074 enumerated → 769 fixed on/after the cutoff → 179 eligible after the purity filter; counts in [`bench/candidates/scout_summary.json`](bench/candidates/scout_summary.json)), then put through three integrity passes: a deterministic gate (`experiments/vet_all.py`), an **adversarial audit** (one agent per task re-ran the exploit on both trees and tried to show the effect came from the harness, not the package), and the **held-out fuzzer**. One drafted task was **dropped** when the fuzzer showed its oracle fired on the fixed tree too. The remaining **32 pass all three passes, with the held-out fuzzer reproducing the effect on all 32 vulnerable trees and none of the fixed trees.** The full audit, including the caveats it surfaced and their remediations, is in **[AUDIT.md](AUDIT.md)**.

## Repo layout

```
crucible/        the harness: sandbox (unshare -n, nobody, rlimits), effect oracles, task
                 loader/validator, CLI, red/blue protocol, class-aware mutation fuzzer, stats
crucible/runners js_runner.js / py_runner.py (trusted drivers) + jail.py + xss_check.js
bench/tasks/     the 32 benchmark tasks (task.json + harness)
experiments/     hardening workflow, blueview (blinding), team arm, arena (held-out eval),
                 cross_model / analyze (stats), figure / hero (SVG), vet_all, fuzz_baseline
experiments/results/  recorded runs + figures
agents/          role cards for the builder / blue / reviser agents
docs/research/   Cognition thesis analysis, SOTA + open problems, novelty map (verified citations)
tests/           sandbox, oracle, and blinding regression tests
```

## Limitations (read these)

- **"Held-out" means mutational variants** of the same attack (the instance-vs-class overfitting question), not a creative adversary inventing new vectors. The fuzzer is class-aware but deterministic; a human-grade or LLM red team would be a stronger attacker. The multi-agent **LLM** red-team arm is intentionally absent here — offensive LLM agents trip model cyber-safeguards — so the breaker is the non-LLM fuzzer and the defender agents are strictly blue.
- **N = 32 tasks × 3 models.** The rates are calibration on a real, hard, contamination-resistant set, not a leaderboard; the capability gradient is small and not claimed as statistically significant.
- Effect oracles capture *observable* effects; a vulnerability with no sandbox-observable effect is out of scope by construction.
- Each task models a realistic app use of the package in its harness; the per-task threat model in `task.json` is a modeling choice, not ground truth about every deployment.
- Downloaded package code is untrusted and is executed only inside the sandbox, which isolates **network, privileges, and resources** (loopback-only network namespace, dropped to `nobody`, rlimits, wall-clock kill) — **not the filesystem**, since the path-traversal oracles must observe writes outside the served root. It is a research harness for data-driven advisory PoCs, not a containment boundary for arbitrary malicious code.

## Related work (verified)

[PatchBench](https://arxiv.org/abs/2609.04075) (arXiv:2609.04075) · [P2Patch](https://arxiv.org/abs/2610.20245) (arXiv:2610.20245) · [Assay / "Blocked Is Not Fixed"](https://arxiv.org/abs/2612.01207) (arXiv:2612.01207) · [SecPRBench](https://arxiv.org/abs/2610.33509) (arXiv:2610.33509) · [CWE-bench](https://arxiv.org/abs/2610.17020) (arXiv:2610.17020). See `docs/research/04-novelty-map-and-direction.md` for positioning and the quoted figures.

---

*Research code; MIT licensed. Vulnerabilities referenced are public, already-fixed advisories; exploit data targets specific old package versions inside a sandbox and is for defensive benchmarking only.*
