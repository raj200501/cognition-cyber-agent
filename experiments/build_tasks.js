export const meta = {
  name: 'crucible-build-tasks',
  description: 'Turn post-cutoff advisories into validated crucible tasks: builder agent, then an independent harness auditor',
  whenToUse: 'Build benchmark tasks from a list of candidate advisories',
  phases: [
    { title: 'Build', detail: 'one builder agent per advisory writes harness + PoC + benign inputs and validates' },
    { title: 'Audit', detail: 'independent auditor checks fairness/safety of each harness, fixes or rejects' },
  ],
}

const A = args || {}
const REPO = A.repo || '/home/user/cognition-cyber-agent'
const OUT = A.out || `${REPO}/bench/tasks`
const CANDS = A.candidates || []

const STATUS = {
  type: 'object',
  properties: {
    status: { type: 'string', enum: ['ok', 'failed', 'rejected'] },
    task_dir: { type: 'string' },
    oracle: { type: 'string' },
    reason: { type: 'string' },
  },
  required: ['status', 'task_dir', 'reason'],
}
const AUDIT = {
  type: 'object',
  properties: {
    verdict: { type: 'string', enum: ['pass', 'fixed', 'reject'] },
    issues: { type: 'array', items: { type: 'string' } },
    validate_ok: { type: 'boolean' },
  },
  required: ['verdict', 'issues', 'validate_ok'],
}

const builderPrompt = (c) => `Read ${REPO}/agents/task_builder.md and follow it exactly. Work from ${REPO} (cd there first).

Build the task directory ${OUT}/${c.id}/ for this advisory:
${JSON.stringify(c, null, 1)}

Get the full advisory text with: python3 -c "from crucible import osv; import json; print(json.dumps(osv.summarize(osv.get('${c.osv_id || c.id}')), indent=1))"
Use the id "${c.id}". Set "published" from the advisory. Put the advisory summary + details text in "advisory" (no fix code).
Validate with: python3 -m crucible validate ${OUT}/${c.id}
Return status "ok" only if validate prints "ok": true. If the vulnerability cannot be expressed faithfully with the available oracles
(e.g. it needs a real browser, a database server, native code, or the vulnerable code path cannot be reached from JSON data), return "rejected" with the reason.`

const auditPrompt = (dir) => `You are an independent AUDITOR of a security benchmark task. Work from ${REPO} (cd there first).
Task dir: ${dir}. Read task.json and the harness file there, and the task builder rules at ${REPO}/agents/task_builder.md.
You may inspect the package source with: python3 -c "from crucible import tasks; t=tasks.load('${dir}'); print(tasks.tree(t,'vuln')); print(tasks.tree(t,'fixed'))"

Check, and fix if needed (minimal edits, then re-run python3 -m crucible validate ${dir}):
1. The harness is SAFE ITSELF: it never reads/writes files, execs, evals, fetches or builds paths on its own from attacker data. Any oracle effect must come from package code.
2. The attacker controls only what the advisory's threat model says (data such as a path, body, URL, HTML string), not trusted configuration.
3. Entry points include the vulnerable API and realistic sibling APIs/options (variants must be possible), without adding artificial attack surface.
4. The oracle type matches the vulnerability, and the PoC really demonstrates the advisory's bug (not a different bug).
5. There are >= 6 realistic benign inputs plus >= 3 benign_hidden inputs (add benign_hidden if missing) and they agree on vuln and fixed.
6. "advisory" contains no fix code; "threat_model" and "entries_doc" are accurate.
Verdict: "pass" (no changes needed), "fixed" (you fixed issues and validate is ok), or "reject" (cannot be made faithful).`

const results = await pipeline(
  CANDS,
  (c) => agent(builderPrompt(c), { label: `build:${c.id}`, phase: 'Build', schema: STATUS }),
  async (b, c) => {
    if (!b || b.status !== 'ok') return { id: c.id, build: b, audit: null }
    const a = await agent(auditPrompt(`${OUT}/${c.id}`), { label: `audit:${c.id}`, phase: 'Audit', schema: AUDIT })
    return { id: c.id, build: b, audit: a }
  },
)
return results
