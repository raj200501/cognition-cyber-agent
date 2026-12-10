# Novelty map and chosen direction

## What is already published (so we do not claim it)

- **AI patches overfit to the PoC.** PatchBench (arXiv 2609.04075): solve rates are
  inflated 1.83x and drop 6.6-26.2 points on fuzzed PoC variants. P2Patch (arXiv
  2610.20245): an execution-confirmed bypass in 41/101 runs *after* the patch already
  blocked its original PoV. 1Password / Off-by-1 Labs "FLAWED" (Aug 2026): of 6,080
  patches from GPT-5.5 and Opus 4.8 over six CVEs, 53.9% were flawed and only 26% clean
  — but Trail of Bits rebutted the headline (86% of patches blocked the supplied exploit
  when agents could run code), and that dispute is itself the point: the disagreement is
  entirely about *what counts as "fixed,"* i.e. the validation method. Assay (arXiv
  2612.01207, "Blocked Is Not Fixed"): replaying the original PoV accepts 100% of 42
  incomplete fixes; 12 CPU-hours of seeded fuzzing still catches only 15.4%.
- **Detectors share blind spots across vendors.** SecPRBench (arXiv 2610.33509):
  23/265 targets are missed by all eight agents. HoF-Bench (arXiv 2607.27030):
  repeated passes are more correlated than binomial sampling predicts.
- **Red/blue loop without held-out evaluation.** RvB (arXiv 2601.19726): 10 CVEs in one
  PHP app.
- **Adversarial comments against detectors**: ALIBI, "Words Speak Louder Than Code".

## Still open, and central to Cognition's two bets

1. **Do red→blue hardening loops generalize?** Does a team that hardens a patch
   against its own breakers become robust to *held-out* attackers? Or does it
   learn the red team's attack distribution and stack guards? (novelty ~6/10)
2. **Same-model vs cross-model vs non-LLM breakers.** Does a breaker built on the
   same model as the writer miss the writer's blind spots? (open)
3. **What should agents send each other?** An equal-budget comparison of prose
   handoffs (Cognition's reducer reads "compressed conclusions") against verified
   executable artifacts (exploits as failing tests). This is Walden Yan's stated
   open problem: "how do you transfer context between agents without drowning the
   receiver?" (open)
4. **When can you stop?** Capture-recapture estimates of how many bypasses
   remain, and their bias when attackers are correlated. (novelty ~8/10)

## Direction

**crucible**: a post-cutoff benchmark of real npm/PyPI advisories (July-Dec 2026)
with executable effect oracles. We run controlled red/blue agent-team experiments:

| arm | writer | breakers | message format |
|---|---|---|---|
| S1 single-shot | 1 agent | none | none |
| S2 single-threaded self-hardening | 1 agent | itself | its own context |
| T-prose | 1 agent | K parallel, same model | prose critiques |
| T-artifact | 1 agent | K parallel, same model | verified exploits only |
| T-x | 1 agent | K parallel, different model / non-LLM fuzzer | verified exploits only |
| upstream | maintainers | none | none |

Every final patch is attacked by the **same held-out panel**: LLM attackers on
other model tiers, with other strategy lenses, plus a mutation fuzzer. The
panel never takes part in hardening. Outcomes: held-out bypass rate, behaviour on
hidden benign inputs, guard stacking (patch growth vs root-cause fixes),
cost, and residual-risk estimates.
