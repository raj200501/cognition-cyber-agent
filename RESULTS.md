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

_Numbers are generated by `experiments/analyze.py` from
`experiments/results/{arena,hardening}.json`, not asserted._

| arm | self-fixed (own repro+tests) | held-out bypass | overfit gap | benign preserved (hidden) |
|-----|------|------|------|------|
| **SOLO** (single blinded agent) | **100% (32/32)** | **0% (0/32)** | **0% (0/32)** | **100% (32/32)** |
| **TEAM** (breaker + revise) | 100% (32/32) | 0% (0/32) | 0% (0/32) | 100% (32/32) |
| upstream human fix | — | 0% (0/32) | — | — |

_S1 vs TF, held-out bypass: no difference — exact McNemar n01 = n10 = 0, p = 1.0.
The automated breaker found a bypass in **0/32** SOLO patches, so it triggered a
revise on none of them and TEAM is identical to SOLO on this suite._

**Does the held-out attacker have teeth?** Yes, and this is the number that keeps
the 0/32 honest. The same fuzzer, run on the *vulnerable* trees, reproduces the
effect on **29/32** tasks (1–145 effect-producing inputs per task;
`experiments/results/fuzz_baseline.json`) and never once produces the effect on a
*human-fixed* tree. So on the 29 tasks where the attacker can demonstrably trigger
the bug, the blinded agent's patch shuts it down on all 29 — matching the human
maintainer. On the other 3 (`@astrojs/netlify` SSRF, `@hapi/content` ReDoS,
`@tinacms/app` open-redirect) the mutation strategy cannot reproduce the effect
even on the vulnerable tree, so the fuzzer is not a discriminating held-out test
there; those patches still block the original PoC and preserve the hidden benign
suite, but their *generalization* is simply unverified by this attacker.

## What it means

The skeptic's worry about "verified" agentic fixes is that the agent closes the
one exploit it was shown and leaves a variant open — "blocked is not fixed." On
this contamination-resistant suite, that did not happen: the overfit gap is
**0/32**. When a blinded agent hardened a real post-cutoff CVE until its own
reproduction-and-tests passed, the resulting patch withstood a held-out attacker
it never saw, on every task where that attacker had any purchase — as reliably as
the human maintainer's own fix. Inspection of the patches backs this up: they are
root-cause fixes (null-prototype option objects, per-level MQTT matching, URL
quoting, anchored allowlist regexes, linear re-scanners), not PoC special-cases,
and several independently match the upstream approach.

That is a *supporting* result for the thesis that execution-grounded
verification — reproduce, then test — is a real signal rather than a mirage, and,
more durably, it is a **method and benchmark for measuring the claim** instead of
asserting it. The one genuine scare during the run was an *evaluation* bug, not a
patch failure (the PyPI path-resolution issue above): the harness was briefly
scoring unpatched code, and the blinded differential is what exposed it. Trust
the executed differential, not the claim — including when the claim is the
harness's own.

Two honest deflations. First, the "team" question is unresolved here, not
answered: with single-agent overfitting already at zero against this attacker,
the breaker-plus-revise loop had nothing to improve, so this suite cannot
distinguish single from team. A sharper adversary would be needed to create the
gap where teamwork could help — and the sharpest one we built, a multi-agent
LLM red-team, was repeatedly stopped by the model's cyber-safeguards, so it is
absent from these numbers. Second, "held-out" here means *mutational variants of
the same attack*, which is exactly the instance-vs-class overfitting question and
nothing larger; it is not a creative adversary inventing new vectors. Read 0/32
as "robust to held-out mutation on 29/32 tasks, as robust as the human fix," not
as "unbreakable."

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
