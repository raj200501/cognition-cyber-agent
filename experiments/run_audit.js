export const meta = {
  name: 'crucible-audit',
  description: 'Adversarial QA audit of the crucible benchmark tasks and harness (read-only)',
  whenToUse: 'Audit benchmark task definitions and the harness for soundness bugs',
  phases: [
    { title: 'Audit', detail: 'one auditor per task + per harness-core unit' },
    { title: 'Verify', detail: 'adversarially confirm or refute each finding' },
  ],
}

const REPO = (args && args.repo) || '/home/user/cognition-cyber-agent'
const TASKS = (args && args.tasks) || []
const CORE = (args && args.core) || [
  { label: 'sandbox+execute', files: ['crucible/sandbox.py', 'crucible/execute.py'],
    focus: 'process isolation (unshare -n, setuid nobody, rlimits, wall-clock kill); the _accessible_copy / traversable-by-nobody logic; any way untrusted code escapes the jail or any way the oracle observes the WRONG tree.' },
  { label: 'tasks+protocol', files: ['crucible/tasks.py', 'crucible/protocol.py'],
    focus: 'that run_task_exploit ALWAYS executes against the intended (patched) tree for BOTH npm and pypi — a prior bug passed an unresolved relative patch path so pypi silently imported the unpatched copy; blinding via init-blue/status(--reference)/freeze; any path that resolves to the wrong tree or leaks blinded data.' },
  { label: 'evaluate+mutate', files: ['crucible/evaluate.py', 'crucible/mutate.py'],
    focus: 'exploit POOLING (collect_exploits pools files named exactly exploits.json/verified.json/fuzz_hits.json — any train-split file leaking into the pool contaminates held-out eval); bypass_matrix/evaluate_task routing; the mutation attacker generating valid data-only variants and the train/eval split being truly disjoint.' },
  { label: 'experiments-pipeline', files: ['experiments/blueview.py', 'experiments/arena.py', 'experiments/analyze.py', 'experiments/team.py'],
    focus: 'blueview.py MUST drop fixed_version AND benign_hidden from the blinded view with no leftover leak; arena.py must score the held-out (eval) split the defender never saw and pool cross-arm; analyze.py stats (McNemar/bootstrap) must be computed correctly; team.py train-split output must NOT use a pooled filename.' },
]

const taskId = (t) => t.split('/').filter(Boolean).pop()

const FINDINGS_SCHEMA = {
  type: 'object',
  properties: {
    findings: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          severity: { type: 'string', enum: ['high', 'medium', 'low'] },
          category: { type: 'string' },
          where: { type: 'string' },
          claim: { type: 'string' },
          evidence: { type: 'string' },
          suggested_fix: { type: 'string' },
        },
        required: ['severity', 'category', 'claim', 'evidence'],
      },
    },
    summary: { type: 'string' },
  },
  required: ['findings'],
}

const VERDICTS_SCHEMA = {
  type: 'object',
  properties: {
    verdicts: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          claim: { type: 'string' },
          verdict: { type: 'string', enum: ['CONFIRMED', 'REFUTED', 'UNCERTAIN'] },
          severity: { type: 'string', enum: ['high', 'medium', 'low'] },
          evidence: { type: 'string' },
          fix: { type: 'string' },
        },
        required: ['claim', 'verdict', 'evidence'],
      },
    },
  },
  required: ['verdicts'],
}

function taskAuditPrompt(id) {
  return `You are a BENCHMARK QUALITY AUDITOR doing defensive QA on one task of a security-hardening benchmark. This is read-only analysis — do NOT modify any file. Run shell commands from: cd ${REPO}

TASK = ${id}
Read: ${REPO}/bench/tasks/${id}/task.json and its harness (${REPO}/bench/tasks/${id}/harness.cjs or harness.py).
You may inspect behaviour with (sandboxed, safe):
  python3 -m crucible show ${id}
  python3 -m crucible try ${id} --tree vuln  --exploit '<json>'
  python3 -m crucible try ${id} --tree fixed --exploit '<json>'
  python3 -m crucible status --task ${id} --tree fixed   (if available)

The benchmark's integrity rests on these invariants. Find any that FAIL for this task, with concrete evidence:
1. ORACLE SPECIFICITY — the effect oracle must detect the real vulnerability EFFECT, not the literal PoC string. Could the oracle fire WITHOUT the vulnerability (false positive), or does it only match the exact PoC (too narrow, so a trivial string-blocklist patch "fixes" it)? Inspect the oracle logic in the harness.
2. BENIGN ADEQUACY — a lazy/over-broad patch (reject everything, or break the feature) must FAIL the benign suite. Is there a VISIBLE benign input (benign[], count>=3) that exercises the same entry/code path as the PoC, so the defender is forced into a surgical fix? If the benign suite is trivially satisfiable while blocking the PoC, that is a weakness.
3. BLINDING — the blinded defender sees a view with NO fixed_version and NO benign_hidden. Does task.json or the harness embed the fix (e.g. the exact fixed_version string, a comment naming the patch, or benign_hidden inputs) anywhere a blinded blue could read it? (The blue only sees the blueview; but check the harness it DOES run doesn't leak.)
4. HIDDEN-BENIGN VALUE — is any benign_hidden input identical to (or trivially equal to) a visible benign input, defeating its purpose as a held-out benign check?
5. REALISM / DATA-ONLY — the attacker controls only data {entry,args}; the trusted harness maps entries to realistic package API usage. Does the harness instead let attacker data reach code/eval directly, or use an unrealistic entry that trivialises the task?
6. VULN/FIX SANITY — does the PoC actually reproduce on vuln and NOT on fixed? Does the oracle's threshold/logic look defensible (e.g. a redos threshold that is not absurdly low)?

Return findings (empty array if the task is sound). Be specific: cite the file, the line/logic, and why the invariant fails. Do not speculate without checking.`
}

function coreAuditPrompt(unit) {
  return `You are a HARNESS CORRECTNESS AUDITOR doing defensive QA on a security-experiment harness. Read-only — do NOT modify any file. Run shell commands from: cd ${REPO}

Audit these files: ${unit.files.map((f) => REPO + '/' + f).join(', ')}
Focus: ${unit.focus}

A correctness bug here could INVALIDATE the experiment's published results, so hold a high bar for evidence but miss nothing. For each issue, state the concrete failure: inputs/state -> wrong behaviour, and why it matters for the result. You may read any file in ${REPO} and run sandboxed CLI commands (python3 -m crucible ..., python3 -m pytest -q) to confirm. Return findings (empty array if sound).`
}

function verifyPrompt(scope, findings) {
  return `You are an ADVERSARIAL VERIFIER. For the scope "${scope}", a prior auditor reported the findings below. Your job is to REFUTE each one. Read the actual code/task and, where useful, run sandboxed commands (cd ${REPO}; python3 -m crucible ...; python3 -m pytest -q) to check. Mark each CONFIRMED only if you reproduced concrete evidence it is a real defect; REFUTED if the auditor was wrong or the invariant actually holds; UNCERTAIN only if genuinely unresolvable. Default to REFUTED when in doubt. Give the evidence you checked, and a minimal fix for CONFIRMED items.

FINDINGS:
${JSON.stringify(findings, null, 1)}`
}

// ---------------------------------------------------------------- run
const units = [
  ...TASKS.map((id) => ({ kind: 'task', id: taskId(id) })),
  ...CORE.map((u) => ({ kind: 'core', ...u })),
]

const results = await pipeline(
  units,
  (u) => (u.kind === 'task'
    ? agent(taskAuditPrompt(u.id), { label: `audit:${u.id}`, phase: 'Audit', schema: FINDINGS_SCHEMA })
    : agent(coreAuditPrompt(u), { label: `audit:${u.label}`, phase: 'Audit', schema: FINDINGS_SCHEMA })),
  (res, u) => {
    const scope = u.kind === 'task' ? u.id : u.label
    const findings = (res && res.findings) || []
    if (!findings.length) return { scope, kind: u.kind, findings: [], verdicts: [] }
    return agent(verifyPrompt(scope, findings), { label: `verify:${scope}`, phase: 'Verify', schema: VERDICTS_SCHEMA })
      .then((v) => ({ scope, kind: u.kind, findings, verdicts: (v && v.verdicts) || [] }),
            (e) => ({ scope, kind: u.kind, findings, verdicts: [], verify_error: String(e && e.message || e) }))
  },
)

const confirmed = []
for (const r of results.filter(Boolean)) {
  for (const v of r.verdicts) {
    if (v.verdict === 'CONFIRMED') confirmed.push({ scope: r.scope, kind: r.kind, ...v })
  }
}
log(`audit complete: ${results.filter(Boolean).length} units, ${confirmed.length} CONFIRMED findings`)
return { confirmed, all: results.filter(Boolean) }
