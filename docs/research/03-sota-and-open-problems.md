# AI vulnerability find / validate / fix: state of the art (Dec 2026)

Most numbers are vendor-reported. Arxiv ids are as reported by our research
agents; check them before citing.

## Patch correctness: what is already known

| work | finding |
|---|---|
| CyberSecEval 4 AutoPatchBench (Meta, 2025) | ~60% of generated patches stop the crash; only ~5-11% survive fuzzing + differential testing |
| PVBench (arXiv 2603.06858) | >40% of patches passing PoV + basic tests fail the developers' extra tests |
| PatchBench (arXiv 2609.04075) | PoC-only validation inflates solve rates 1.83x; ~25% of patches look memorized |
| **P2Patch (arXiv 2610.20245)** | after a patch blocks the original exploit, an exploit agent finds a **distinct bypass in 41%** of runs |
| AIxCC SoK (arXiv 2602.07666) | best systems still produce ~16-21% semantically wrong patches; the build+PoV+tests oracle misses symptom-only fixes |
| BountyBench (arXiv 2505.15216) | "patch" = exploit fails + tests pass → 90% "success" |

**Takeaway:** that single-shot AI patches overfit to the PoC is established.
Not yet done: (1) a benchmark that tests every system's patches against the
*same held-out exploit-variant attackers*; (2) audits of merged/upstream fixes.

## Agent fleets, diversity, residual risk

- Anthropic's 45-agent Mythos swarm: 266 bugs vs 21 for independent agents,
  with only 12 overlapping (Aug 2026).
- Big Sleep vs Fuzzilli on V8: 45 vs 37 bugs with ~25% overlap (Project Zero, Oct 2026).
- SecPRBench (arXiv 2610.33509): all agents combined find 91.3%; each agent alone finds 32.5-78.1%.
- **Not done:** an error-correlation matrix across models and scaffolds on real
  exploit/discovery work; budget allocation across models to maximize diversity;
  estimates of what remains after a scan (capture-recapture breaks when detectors
  are correlated).

## Adversarial robustness of security agents

Detector evasion is well covered (ALIBI arXiv 2607.24964, >90% evasion; PRWeaver;
bias injection, arXiv 2603.18740). **Not done:** attacks on the validation stage,
and attacks that steer AI patchers into harmful "fixes".

## Benchmarks (selection)

CyberGym (saturated, ~83-86% by mid-2026), CVE-Bench, BountyBench, SEC-bench /
SEC-bench Pro, ExploitGym, ZeroDayBench, SecPRBench, PatchEval, SUSVIBES,
BaxBench. **Not done:** a continuously refreshed post-cutoff benchmark with
independent, executable ground truth.
