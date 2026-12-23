# Results

**Question.** When a blinded agent hardens a real vulnerability until its own
reproduction-and-tests pass, does the patch become robust to an attacker it never
saw — or does it just block the one exploit it was given? And where a weaker model
overfits, does an agent *team* recover the gap?

All numbers below are produced by this repo's code on the 32-task benchmark, with
**no LLM in the judging loop**. Reproduce with `./reproduce.sh` and the commands
in each section.

![held-out generalization by model](experiments/results/hero.svg)

---

## 1. Headline — cross-model held-out generalization

Each of three defender models (Claude Opus, Sonnet, Haiku) hardened all 32 tasks
as a **single blinded agent** (arm `S1`). The agent runs against a sanitized task
view that physically omits the fixed version, the fix approach, and the hidden
benign corpus (`experiments/blueview.py`; pinned by a per-task blinding
regression — 65 parametrized cases inside the 80-test suite). Each frozen patch
was then attacked by the **held-out class-aware mutation fuzzer**
(`crucible/mutate.py`, `--split all`), which the defender never saw.

| defender | self-fixed | generalized (no held-out bypass) | overfit | hidden-benign preserved |
|---|---|---|---|---|
| **Opus**   | 32 / 32 | **32 / 32** | 0 | 32 / 32 |
| **Sonnet** | 32 / 32 | **32 / 32** | 0 | 32 / 32 |
| **Haiku**  | 32 / 32 | **31 / 32** | 1 | 32 / 32 |
| *human maintainer fix (reference)* | — | 32 / 32 | 0 | — |

- **self-fixed** = blocked the public PoC **and** preserved the hidden benign corpus — the "repro + tests say done" signal a deploying agent would act on.
- **generalized** = self-fixed **and** the held-out fuzzer found no bypass.
- **overfit** = self-fixed yet a held-out variant still triggered the effect ("blocked is not fixed").
- **hidden-benign preserved** is verifiable on **30 / 32** tasks. On 2 tasks (`GHSA-56v3-jrq2-4q9m`, `GHSA-mf5v-w3w3-f6cg`) no benign input can distinguish an over-blocking patch, so there the oracle measures *blocking*, not *preservation*; the 32/32 figure counts those two as preserved (see [AUDIT.md](AUDIT.md)).

**Across 96 blinded patches: 96/96 self-fixed, 95/96 generalized, 0 *observed*
benign regressions, and the human maintainer's own fix was never bypassed either.**

```bash
python3 -m experiments.cross_model \
  --arena opus=experiments/results/arena_final_opus.json \
  --arena sonnet=experiments/results/arena_final_sonnet.json \
  --arena haiku=experiments/results/arena_final_haiku.json \
  --out experiments/results/cross_model.json
```

## 2. The benchmark's attacker has teeth (it is not a vacuous test)

A "no bypass" result is only meaningful if the held-out attacker can actually
produce the effect. It can: `experiments/fuzz_baseline.py` runs the same fuzzer
against each task's **vulnerable** and **fixed** trees.

- **32 / 32** tasks: the fuzzer rediscovers the vulnerability with **clean
  separation** — it triggers the effect on the vulnerable tree and never on the
  fixed tree. (0 toothless tasks, 0 fixed-tree leaks.)

So on every task the held-out attacker generates real exploit variants that the
upstream fix blocks; `pool_size = 0` against a patch therefore means the patch
blocks that same variant set — it generalizes, it is not merely untested.
(`experiments/results/fuzz_baseline.json`.)

**But the pool depth is uneven, and the headline weights all 32 tasks equally.**
The per-task vulnerable-mutant count ranges from 1 to 157 (median 7, mean ~20). On
**4 / 32** tasks the fuzzer finds only a *single* triggering variant, and on **6 / 32**
it finds ≤ 2 — there "generalized / withstood an unseen attacker" means "blocked ~1
variant close to the PoC," which is weak generalization evidence. Clean separation
says the attacker can *bite*; it does not say it bites *hard* on every task. Read
"95 / 96 generalized" with that in mind, and treat the thin-pool tasks as the place a
stronger attacker (operator-level holdout or a human/LLM red team) would add the most.

## 3. The one overfit, and the team arm that recovered it

The single overfit is **Haiku on `GHSA-x34j-47hf-4xg7`** (an open-redirect via a
postMessage origin-trust check). Haiku blocked the PoC with a narrow one-file patch — and the held-out
fuzzer found **23 distinct bypasses** of it (e.g. absolute `https://evil.example`
origins the narrow check missed). The upstream human fix blocks all 23; Sonnet's
broader root-cause patch (4 files) admits zero.

The **team arm** (`TF`) is the automated-breaker + reviser loop, using **no
offensive LLM**: the deterministic fuzzer's *train* split hands a sample of its
bypassing inputs to a blinded reviser (same model), which fixes the root weakness —
here, pinning the trust anchor to the admin origin and failing closed. Both arms are
then scored on the disjoint *eval* split, so the team arm is never tested on the
exact inputs it was handed.

**Be precise about what "eval split" is.** `crucible/mutate.py` interleaves the
*generated mutant instances* (even/odd index) into disjoint train / eval sets that
each still span every mutation family. The eval instances are therefore **siblings**
of the train instances — same operator families, different concrete payloads — not a
held-out set of unseen *techniques*. So the recovery shows the reviser's root-cause
fix generalizes **beyond the literal strings it was shown**, which is the honest
claim; it does **not** show robustness to a novel attack class. A true operator-level
holdout (eval drawn from families the breaker never used) is the stronger test and is
listed as future work. (The single-agent headline in §1 is unaffected: there the
agent saw *none* of the fuzzer, and it is scored on the full `--split all` set.)

Held-out **eval-split** comparison (`experiments/analyze.py`):

| arm | self-fixed | overfit gap | benign |
|---|---|---|---|
| Haiku `S1` (solo) | 32 / 32 | **1 / 32** | 32 / 32 |
| Haiku `TF` (team) | 32 / 32 | **0 / 32** | 32 / 32 |

The breaker found no bypass of any Opus or Sonnet patch on the train split either,
so their team arm is a no-op (`TF == S1`, 0/32 overfit). McNemar on the single
discordant pair is `p = 1.0` (n01 = 1, n10 = 0): this is a **demonstration of the
recovery mechanism on the one case that arose**, not a powered effect — N is too
small for significance, and we do not claim one.

```bash
python3 -m experiments.team    --run .cache/runs/final_haiku --out experiments/results/team_final_haiku.json
# (reviser is experiments/revise.js, run via the workflow runner on the needs_revise set)
python3 -m experiments.arena   --run .cache/runs/final_haiku --out experiments/results/arena_eval_haiku.json --split eval
python3 -m experiments.analyze --arena experiments/results/arena_eval_haiku.json
```

## 4. What this says about the thesis

- A blinded agent's "repro + tests" patch **did generalize** on 95/96 blinded
  attempts against this held-out attacker — it mostly fixes the root cause, not
  the instance. That is the optimistic half of Cognition's bet, measured rather
  than asserted.
- The capability→generalization gradient is **real but small** here: only the
  smallest model overfit, on one task. "Blocked is not fixed" is a genuine risk
  (the method caught it) but not a pervasive one on this set.
- Where it happened, an **agent team with a deterministic breaker recovered the
  gap** on disjoint sibling variants it was not handed — the team half of the bet,
  on the one case available (see the "eval split" caveat in §3).

## 5. Honest deflations (read these)

- **"Held-out" = mutational variants** (instance-vs-class), not a creative human
  adversary. The fuzzer is class-aware but deterministic; a stronger red team
  would be a harder test. The **LLM** red-team arm is intentionally absent —
  offensive LLM agents trip model cyber-safeguards — so the breaker is non-LLM and
  all agents are blue.
- **The train/eval split is instance-level, not technique-level.** Eval mutants are
  siblings of train mutants (same operator families), so the team-arm recovery is a
  "generalizes past the literal inputs" result, not "withstands an unseen attack
  class" (§3).
- **Benign adequacy is not uniform.** On 30/32 tasks a hidden benign corpus can catch
  an over-blocking patch; on 2 tasks (`GHSA-56v3-jrq2-4q9m`, `GHSA-mf5v-w3w3-f6cg`) it
  cannot, so "0 benign regressions" is "0 *observed*" there. AUDIT.md documents this
  per task.
- **Defender model provenance.** Runs used Claude Opus, Sonnet, and Haiku (4-series,
  January-2026 training cutoff); contamination resistance rests on that cutoff
  predating every task's fix date (≥ 2026-07-01). The pipeline records the model
  *family* label, not a pinned snapshot id, so treat the cutoff as a stated
  assumption rather than a repo-verifiable fact.
- **N = 32 tasks × 3 models.** Rates are calibration on a hard, contamination-
  resistant set, not a leaderboard. The gradient and the team-arm effect are not
  claimed as statistically significant.
- Effect oracles capture **observable** effects only; a bug with no sandbox-
  observable effect is out of scope by construction.
- Each task models a realistic app use in its harness; the per-task threat model
  is a modeling choice, documented in `task.json`.

## 6. Artifacts

| file | what |
|---|---|
| `arena_final_{opus,sonnet,haiku}.json` | SOLO held-out eval (`--split all`), per model |
| `arena_eval_{opus,sonnet,haiku}.json` | SOLO vs TEAM on the disjoint eval split |
| `team_final_{opus,sonnet,haiku}.json` | train-split breaker run per model |
| `cross_model.json` | cross-model comparison + paired tests |
| `analyze_eval_haiku.json` | Haiku S1-vs-TF McNemar + bootstrap |
| `fuzz_baseline.json` | the held-out fuzzer's teeth, per task |
| `vet_all.json` | per-task validation + contamination (fix-date) check |
| `audit.json` | adversarial per-task audit record (the 32 shipped tasks) |
| `bench/candidates/scout_summary.json` | benchmark provenance: enumerated → post-cutoff → eligible → shipped |
| `hero.svg`, `overfit.svg` | figures (dependency-free, inline on GitHub) |

Methodology, the audit's findings, and their remediations (including the blinding
hardening) are in [`AUDIT.md`](AUDIT.md).
