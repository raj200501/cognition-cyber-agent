# Devin Security: architecture and measurable gaps (research brief)

Compiled 2026-12-09 from Cognition's blog, docs and benchmark posts. URLs are inline.

## How the pipeline works ("Agentic MapReduce", https://devin.ai/blog/agentic-map-reduce)

1. **Plan**: deterministic "selectors" (Tree-sitter or compiler queries, call-graph
   traversal, lexical patterns), shown to the user as an editable threat model.
2. **Shard**: selectors run over every file. Files that match nothing are dropped
   ("Completeness now rests on selector recall").
3. **Map**: one fresh child session per batch, run in parallel, each behind a
   false-positive gate.
4. **Reduce**: dedupe, assign owners, triage, build attack chains. The reducer
   reads **"compressed conclusions"**, and "workers with zero findings are ignored".
5. **Verify**: one sandboxed session per serious finding, labelled
   Confirmed / False Positive / Inconclusive.
6. **Fix** (Security 2.0, https://devin.ai/blog/devin-security-2): one VM per
   finding. It reproduces the issue, writes the fix, runs the reproduction test
   and the existing tests, and opens a PR.

## Published numbers

- Swarm benchmark (https://devin.ai/blog/security-swarm-eval): 50 GHSA cases,
  recall only, false positives ignored, one run per tool. Devin 36/50 (72%,
  $90/run), Claude Security 34 (68%), Codex Security 24 (48%), Cursor 13 (26%).
  The Wilson 95% intervals overlap: 58-83% vs 54-79%.
- Mythos 5.2 benchmark (https://devin.ai/blog/claude-mythos-5-2-security):
  F2 only, no precision/recall split, no variance.

## Gaps that matter for this repo

| gap | evidence |
|---|---|
| **Patch completeness is never tested adversarially.** Fix checks are the reproduction plus existing tests, one exploit replay, or a later rescan by the same system. There are no variant or bypass tests. | Security 2.0 post; https://devin.ai/security; fix skills tell the agent to decide exposure "from versions…, not from a live test" |
| **Agents communicate in prose.** The reducer sees compressed conclusions; zero-finding workers are dropped. | agentic-map-reduce post |
| **Monoculture risk.** Map workers run on the same model, so they probably miss the same things. Model routing is hidden. | https://devin.ai/security ("model-neutral") |
| Precision and Verify-label accuracy are not published. | both benchmark posts |
| Adversarial code is not discussed. Adaptive adversarial comments evade LLM detectors >90% of the time (ALIBI, arXiv 2607.24964). | |

## Models in the field (for experimental design)

- Claude Mythos 5.2 is "the same model as Fable 5.2 without the cyber/bio
  safeguards" (https://www.anthropic.com/claude-fable-and-mythos-5-2). It is
  available through the Cyber Verification Program. CVE Rediscovery: Mythos 5.2
  89.6%, Opus 5.5 (no safeguards) 81.3%.
- Cognition runs Mythos for Deep scans and Red Teaming, and its own SWE-2.1 Cyber
  (RL-trained on Kimi K3) for Normal scans (https://cognition.com/blog/swe-2-1).
