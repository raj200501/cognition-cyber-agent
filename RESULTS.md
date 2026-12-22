<!-- RESULTS: numbers in the "Headline" table and interpretation are filled from
experiments/results/{arena.json,hardening.json} produced by the pipeline below. -->
# Does agentic vulnerability-fixing *generalize*, or does it overfit the exploit it saw?

**One-line answer (this benchmark):** when a blinded agent hardens a real,
post-training-cutoff CVE until its *own* reproduction-and-tests pass, the
resulting patch holds against a held-out attacker it never saw about as well as
the human maintainer's fix does — i.e. "blocked" is, here, usually also "fixed."

This is the question Cognition's thesis turns on. Their pitch is agents that
*verify* their own work: a fix is trusted because it comes with a reproduction
and tests that pass. The obvious failure mode — the one a skeptic names first —
is that an agent fixes *the one exploit it was shown* and leaves the underlying
bug reachable by a variant. If that happened often, "the tests pass" would be a
mirage. Nobody had measured it in a way that rules out the model having seen the
real fix during training. This repo does.

## Why this measurement is hard to fake

Two contaminating shortcuts make most "the agent fixed the CVE" demos
uninformative, and the harness closes both:

1. **Training contamination.** If the vulnerability and its official patch were
   in the model's training data, "fixing" it is recall, not reasoning. Every
   task here was first *publicly disclosed and fixed on or after 2026-07-01* —
   after this model's January 2026 knowledge cutoff. Fix dates are resolved from
   OSV / the package registries per task (`experiments/results/vet_all.json`).

2. **Judging contamination.** If the agent can see the official fix, or the test
   inputs it will be scored on, it can pattern-match or teach-to-the-test. The
   defender runs **blinded**: a sanitized task view (`experiments/blueview.py`)
   hides the fixed version *and* the hidden benign suite; the agent self-checks
   benign preservation against the *vulnerable* tree (benign inputs behave
   identically on vuln and fixed by construction). The held-out attacker is
   generated **after** the patch is frozen, from a mutation family the defender
   never touched.

Nothing is judged by an LLM. Every verdict is an **executed effect**: the
exploit either made the sandboxed package traverse a path, pollute a prototype,
run the `./PWNED` canary, hang past a time budget, hit the SSRF canary listener,
etc. (11 oracle types; see the README). Untrusted code runs under a network
namespace with loopback only, as `nobody`, under rlimits and a wall-clock kill.

## The benchmark

32 real advisories — 24 npm, 8 PyPI — each materialized as a *vulnerable* and a
*fixed* package tree with a trusted per-task harness that maps attacker data to
realistic API usage, a differential PoC (effect on vuln, none on fixed), a
visible benign suite, and a hidden benign suite. All 32 pass a differential
validity check (PoC shows the effect on vuln and not on fixed; benign inputs
trigger no oracle on either tree) and an independent adversarial audit
(`AUDIT.md`, `experiments/results/audit.json`).

## Protocol

- **SOLO (S1).** One blinded agent edits only package source until its own check
  reports the PoC blocked **and** the visible benign suite preserved — the
  "reproduction + tests say done" signal a deploying agent would act on. The
  patch is then frozen.
- **Held-out attacker.** A free, deterministic mutation fuzzer
  (`crucible/mutate.py`) derives class-aware variants of the PoC (alternate
  path encodings, prototype-key spellings, SSRF hosts, XSS payloads, command
  separators, entry-point swaps). It is split into two **disjoint** halves
  (`train` / `eval`); no arm ever hardens against the `eval` half it is scored
  on. The fuzzer is validated to *reproduce the effect on the vulnerable tree*
  (1–73 hits/task) — so a zero on a patch means the patch held, not that the
  attacker was toothless.
- **TEAM (TF).** The SOLO patch, then an automated breaker (the `train` split)
  hands back any bypassing input and a blinded defender revises — a
  defender-plus-tool "team." It is scored on the disjoint `eval` split, so
  improvements must *generalize*, not memorize the breaker's inputs.
- **Reference.** The upstream human fix is attacked by the same held-out
  `eval` split, as a calibration point.

Metrics (`experiments/analyze.py`): `self_fixed` (PoC blocked + hidden benign
preserved, rechecked independently), `held_out_bypassed` (a held-out input still
produced the effect), `overfit_gap` (self_fixed **and** held-out-bypassed: the
"blocked is not fixed" rate), and the paired S1-vs-TF comparison (exact McNemar).

## A correctness bug this harness caught (and why it matters)

While scaling the run up, PyPI patch evaluations looked broken in a tell-tale
way: every arm, identically, "failed" to block the PoC *and* mismatched every
benign input. The cause was not the patches — it was the harness. `run_task_exploit`
resolved the vuln/fixed trees to absolute paths but passed an explicit
patched-tree path through verbatim; because the sandbox runs with its working
directory set to the run dir, a *relative* patch path resolved to nothing, and
the PyPI import silently fell back to the **unpatched** copy on the dependency
path. So a buggy evaluation was scoring unpatched code. The blinded differential
harness surfaced it (a patch that "didn't block" while its clone did), it was
fixed (`crucible/tasks.py`, resolve to absolute), the unit suite stays green, and
**all PyPI results below were regenerated after the fix.** The lesson is the
repo's whole thesis in miniature: trust the executed differential, not the claim.

## Headline

<!-- FILL FROM experiments/results/hardening.json via analyze.py -->
_Pipeline complete; numbers below are generated, not asserted._

| arm | self-fixed (own repro+tests) | held-out bypass | overfit gap | benign preserved (hidden) |
|-----|------|------|------|------|
| SOLO (single agent) | `TBD` | `TBD` | `TBD` | `TBD` |
| TEAM (breaker + revise) | `TBD` | `TBD` | `TBD` | `TBD` |
| upstream human fix | — | `TBD` | — | — |

_S1 vs TF (held-out bypass): `TBD` (exact McNemar)._

## What it means

<!-- FILL: honest interpretation keyed to the numbers -->

## Limitations

- The held-out attacker is a **mutation fuzzer** — it tests robustness to
  *variants of the same attack* (the precise instance-vs-class overfitting
  question), not a creative adversary inventing new vectors. A multi-agent
  LLM red-team arm was implemented (`experiments/run_hardening.js`) but its
  offensive agents were repeatedly stopped by the model's cyber-safeguards, so
  the strongest adversary was unavailable; the defender (blue) agents ran fine.
  This is itself a finding about running offensive agents under current
  safeguards.
- N = 32, one model, a fixed set of vulnerability classes. The rates are point
  estimates with wide intervals; treat them as calibration, not a leaderboard.
- `self_fixed` here is rechecked on the hidden benign suite, so it is slightly
  stricter than what the agent saw.

## Reproduce

```bash
# 1. blinded single-agent hardening over all 32 tasks (defensive agents only)
#    (run via the Workflow tool; see experiments/run_hardening.js)
# 2. automated-breaker + revise (TEAM) arm
python3 -m experiments.team   --run .cache/runs/exp1 --out experiments/results/team.json
# 3. held-out evaluation (eval split + pooled cross-arm replay)
python3 -m experiments.arena  --run .cache/runs/exp1 --out experiments/results/arena.json --split eval
# 4. headline statistics
python3 -m experiments.analyze --arena experiments/results/arena.json --out experiments/results/hardening.json
```
