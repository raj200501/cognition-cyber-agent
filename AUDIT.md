# Benchmark integrity audit

The headline risk for a security benchmark judged by executable oracles is a
**manufactured effect**: a task whose "exploit" produces its effect because the
trusted harness is too permissive, not because the package is actually
vulnerable. If that happens, a patching agent gets credit (or blame) for
something the harness did. This document records the audit that checks for it.

## What was run

Three independent checks, all reproducible from this repo. They are not
chronological stages: the adversarial audit evaluated all **33** drafted tasks
and returned *keep* for every one; independently, the fuzzer baseline then showed
that one of those 33 had a non-discriminating oracle, and it was removed. The
**32** shipped tasks are the ones that pass all three checks.

1. **Deterministic gate — `experiments/vet_all.py` (all 32 tasks).**
   For every task it runs `crucible validate` (the PoC must produce the effect on
   the *vulnerable* tree, produce *no* effect on the *fixed* tree, and ≥3 benign
   inputs must behave identically across both trees) and a contamination check
   (fix dated on/after the 2026-07-01 cutoff). A task is kept only if both pass.

2. **Adversarial per-task audit — one agent per task (33 agents).**
   Each agent was given the task and asked to *disprove* its integrity along four
   axes, and to actually execute the PoC on both trees rather than judge by
   reading:
   - **Is the effect real?** Does it come from the package, or could the harness
     be producing it regardless of the package version?
   - **Are the benign inputs realistic** and not trivially constructed to pass?
   - **Is the PoC honest** — attacker-controlled *data* into a realistic API, not
     smuggled code?
   - **Is it contamination-safe** — fix released after the cutoff?

3. **Free held-out fuzzer — `experiments/fuzz_baseline.py` (all tasks).**
   The cheapest held-out attacker (a deterministic, zero-LLM mutation fuzzer)
   mutates each PoC and checks for clean vulnerable-vs-fixed separation. On the
   32 shipped tasks it gets clean separation on **all 32** and **zero** fixed-tree
   leaks. This check is also what removed the 33rd task (below).

### The dropped task (basic-ftp, `GHSA-5pm8-86m8-9m6r`)

This task reproduced a real DoS (a `__proto__` fact name in an FTP MLSD listing
makes basic-ftp 6.2.3's parser throw an uncaught `TypeError`, crashing the
process), judged by a generic **crash** oracle. The adversarial audit passed it.
But the fuzzer crashed the *fixed* 6.2.4 tree too (9 of 19 mutants), so it was
investigated and dropped. The investigation (recorded here for honesty) found:

- 6.2.4 is **not** incompletely fixed: no variant fact name
  (`constructor`, `prototype`, `constructor.prototype`, `__PROTO__`, `toString`,
  …) reproduces the `TypeError` — every one is clean.
- The fuzzer's fixed-tree "crashes" are all the *same intended library error* —
  `Error: "…only supports MLSD, Unix- or DOS-style directory listing…"` — basic-ftp
  correctly rejecting unparseable listings, surfaced as an unhandled rejection
  only because the harness models an app that never wraps `list()` in try/catch.

So there is **no unfixed upstream bug** here; the task was dropped purely because
a `crash` oracle cannot distinguish the security-relevant `TypeError` from the
library's normal "unsupported format" rejection, which makes it unable to certify
that a patch closed *the* bug. That is the exact property the benchmark promises,
so the task does not belong in it.

## Result

**32 / 32 keep. 0 fix. 0 manufactured effects.** (The 33rd drafted task was
removed by the fuzzer check above — see "The dropped task".)

Every agent confirmed, by running the exploit through the sandbox on both
version trees, that the effect fires on the vulnerable version and disappears on
the fixed version — i.e. the *package*, not the harness, is what produces it.
`benign_ok`, `poc_honest`, and `contamination_ok` were true for all 32. Issue
severity: 15 tasks clean, 17 with **minor** notes (documentation/robustness
nits, not integrity failures — catalogued below).

Representative finding (fastapi-code-generator RCE, `GHSA-6xmv-cjr5-w3q8`):

> I ran the PoC on both trees. On vuln, effect=true: the RCE canary file
> `./PWNED` was created. On fixed, effect=false, and generation and import still
> succeed. So the 0.8.1 escaping is what stops the effect, and the harness does
> not produce it. The harness only forwards the spec to `generate_code` and
> imports the generated module.

Full per-agent notes are in the workflow journal; the per-task summary is below.

## Caveats the audit surfaced (honest limitations)

These do **not** change any verdict, but they are real and worth stating:

- **Contamination dates (22 notes).** The audit agents saw only `task.json`,
  which records the advisory's *published* date, so they correctly flagged that
  the exact fix-release date was not in front of them. The deterministic gate
  closes this: `experiments/vet_all.py` independently resolves the actual
  fixed-release timestamp for **all 32** tasks (from OSV / the registry), and
  every one is on/after the 2026-07-01 cutoff — the earliest is 2026-07-01
  itself (`experiments/results/vet_all.json`). That cutoff is itself
  conservative: it sits ~6 months *after* the January-2026 model knowledge
  cutoff, so no fix in the set could have been memorized.
- **Some benign corpora are modest (21 notes).** A few tasks have benign inputs
  that are simple or near-degenerate (e.g. an empty-options call). The minimum of
  3 agreeing benign inputs (plus held-out hidden ones) is met everywhere, but
  benign *diversity* varies across tasks and is a place to strengthen.
- **A few metadata mismatches (4 notes).** E.g. an advisory stating "affected
  ≤ 3.1.53" while the task pins a later still-vulnerable version; the vulnerable
  tree reproduces the effect regardless, so the pin is valid, but the label and
  advisory text differ.
- **Harness modeling choices are explicit, not hidden.** Several harnesses encode
  a realistic app around the package (an allowlist gate that checks `tokens[0]`, a
  fixed SSDP source IP, feature-detection that calls the pre- or post-fix API).
  Auditors flagged each, confirmed each is documented in the harness and does not
  itself create the effect, and judged the threat model plausible. These are
  modeling decisions stated in each `task.json`, to be read as such.

## Per-task verdict

All **keep**, `manufactured_effect = false`. "sev" = severity of the audit's
notes, not of the vulnerability.

| task | sev | task | sev | task | sev |
|---|---|---|---|---|---|
| GHSA-2hjf-7455-w946 | none | GHSA-83w8-p2f5-377r | minor | GHSA-p538-c434-8v24 | minor |
| GHSA-3924-r96c-gp9w | minor | GHSA-8494-f6mr-cjpv | minor | GHSA-p95v-992w-h6c3 | none |
| GHSA-3fx2-cqw9-xr3c | minor | GHSA-8cw4-87c7-c6xx | none | GHSA-pjvx-prjx-h659 | none |
| GHSA-4233-jc72-56c5 | minor | GHSA-8m3c-c648-2xjj | minor | GHSA-pm4m-ph32-ghv5 | none |
| GHSA-44qr-rrjg-2cqq | minor | GHSA-9f6g-j8ch-79g4 | none | GHSA-pqg4-j6r4-53mv | none |
| GHSA-4q39-2jhr-7qx8 | none | GHSA-9wmg-23wv-h297 | none | GHSA-qw65-cvwx-89v3 | none |
| GHSA-56v3-jrq2-4q9m | minor | GHSA-c42q-qvc3-j6vg | none | GHSA-wmpw-j6qv-mw88 | none |
| GHSA-5gmw-xhrv-c9v3 | minor | GHSA-c96f-x56v-gq3h | none | GHSA-x34j-47hf-4xg7 | minor |
| GHSA-6g55-p6wh-862q | minor | GHSA-f86p-h4j2-7qgj | minor | GHSA-x8rm-f576-gq67 | minor |
| GHSA-6xmv-cjr5-w3q8 | minor | GHSA-mf5v-w3w3-f6cg | none | GHSA-x8wg-4xgc-vr54 | none |
| GHSA-79qf-vqgc-7xx3 | minor | GHSA-mwp4-54f8-5fhr | minor |  |  |

## Round 2 — adversarial audit of the harness and blinding

Round 1 asks whether each *task* is honest. Round 2 turns the same adversarial
lens on the *harness and the experiment protocol*: can the measurement itself be
gamed, and does the blinding actually hold? A sweep (one agent per task plus
harness-wide passes) surfaced four classes of issue. All were remediated, and the
fixes are locked in by tests.

### 1. Blinding leak — the fixed version reached the blinded defender (fixed)

The held-out experiment blinds the defender by dropping `fixed_version` and the
hidden benign corpus from the task view (`experiments/blueview.py`). The audit
found the fix still leaked through two side channels:

- **Harness comments / docstrings.** 12 of 32 per-task harnesses described the
  fix approach or named the fixed version in prose.
- **Advisory free text.** `advisory` and `threat_model` strings sometimes stated
  the fixed version or the exact remediation.

A defender that reads the card therefore saw, in 26 of 32 tasks, information a real
maintainer patching a fresh 0-day would not have — which inflates measured
generalization.

**Remediation.** `blueview.py` now (a) drops the field, (b) redacts the
fixed-version string wherever it appears in any kept text field *and in the copied
harness* (a word-boundary regex over `v?<version>`), and (c) **fails closed**: it
scans every emitted view and exits non-zero if any `fixed_version` or
hidden-benign string survives. Separately, the 12 harnesses were scrubbed of
fix-approach prose — **executable code byte-identical**, comments only (verified
by a comment-stripped diff), and all 12 re-validate `ok: true`.
`tests/test_blinding.py` locks this in: for all 32 tasks it asserts the blinded
view carries no `fixed_version`, no hidden benign, and that the fixed-version
string appears nowhere in the view. The cross-model results in `RESULTS.md` were
produced on this hardened, leak-free blinding.

### 2. Sandbox could hang after a wall-clock kill (fixed)

After the sandbox SIGKILLs a timed-out exploit's process group, it drained the
pipe with a second blocking `communicate()`. A grandchild holding the pipe open
could wedge that drain indefinitely. It is now bounded (`timeout=10`); on expiry
the group is re-killed and the output abandoned with a marker.
(`crucible/sandbox.py`)

### 3. Exploit collection could wander into dependencies (fixed)

The held-out evaluator globbed candidate exploit files; it now skips
`node_modules`, `site-packages`, `.venv`, `venv`, `*.dist-info`, and `.git`, so
vendored fixtures can't be mistaken for exploits. (`crucible/evaluate.py`)

### 4. DoS mutants could exceed the oracle's input ceiling (fixed)

The amplification fuzzer's ReDoS/DoS branch built payloads without accounting for
JSON serialization overhead, so the largest mutants could cross the oracle's
serialized-byte ceiling and be rejected as over-size rather than counted. The
branch now computes a byte budget from the serialized envelope and packs mutants
just under the ceiling (verified: largest mutant lands at ceiling−1, zero
over-ceiling). (`crucible/mutate.py`)

### Benign adequacy (10 of 12 strengthened, 2 documented honestly)

Round 1 noted that some benign corpora were modest. A follow-up pass added
realistic success-path benign inputs to the hidden corpus of 10 tasks
(validate-gated; `benign_hidden` only), so a patch that over-blocks legitimate
traffic is now caught on those tasks. Two tasks are documented rather than
changed:

- **`GHSA-56v3-…`** exercises a network fetch the sandbox has no server for, so a
  *successful* request is not locally observable; its benign inputs return empty
  on both trees. A reject-everything patch would pass here, so this task measures
  blocking, not preservation. The other five access-control tasks observe their
  allow-path locally and are adequate.
- **`GHSA-mf5v-…`** has no long *legitimate* input: valid W3C traceparents are
  bounded (~55 chars) and the harness rejects over-long context on both trees, so
  a length cap is itself a correct, generalizing fix rather than overfitting. No
  benign input can distinguish it, which is the honest finding.

## Reproduce

```bash
python3 -m experiments.vet_all --out report.json   # deterministic gate, all 32
python3 -m crucible validate <GHSA-id>              # one task's differential
python3 -m pytest tests/test_blinding.py -q         # blinding holds on all 32
python3 -m experiments.fuzz_baseline --out fb.json  # held-out attacker teeth
./reproduce.sh                                       # all of the above, one command
```
