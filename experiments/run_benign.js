export const meta = {
  name: 'crucible-benign-adequacy',
  description: 'Add held-out benign inputs so a lazy over-block (length-cap / reject-all) fails the benign check',
  phases: [{ title: 'Harden', detail: 'add success-path / long-legitimate benign inputs; validate on both trees' }],
}

const REPO = (args && args.repo) || '/home/user/cognition-cyber-agent'
const REDOS = (args && args.redos) || []
const ACCESS = (args && args.access) || []

const SCHEMA = {
  type: 'object',
  properties: {
    added: { type: 'integer' },
    validate_ok: { type: 'boolean' },
    adequate: { type: 'boolean' },
    max_new_benign_bytes: { type: 'integer' },
    note: { type: 'string' },
  },
  required: ['added', 'validate_ok', 'note'],
}

function redosPrompt(id) {
  return `You are HARDENING the benign set of one benchmark task so that a LAZY patch cannot pass. This is benchmark QA, defensive work. Run shell from: cd ${REPO}

TASK = ${id}  (a ReDoS/DoS-timing task). FILE to edit: ${REPO}/bench/tasks/${id}/task.json

The weakness: the task's benign inputs are all short, while the DoS oracle's ceiling (oracle.max_input_bytes) is large. A patch that simply CAPS INPUT LENGTH (reject anything longer than N) would block the attacker and still pass every (short) benign input — without ever fixing the vulnerable regex. We want to force a real fix.

YOUR JOB: add to task.json "benign_hidden" one or two inputs that are
  (a) GENUINELY LEGITIMATE — the real library should accept and process them normally (correct input shape for the vulnerable entry/argument; read the harness + poc to see exactly what field is parsed);
  (b) LONG — serialized argument bytes as close as possible to oracle.max_input_bytes (at least as long as a biting attack input), so NO input-length cap can separate benign from attack; and
  (c) NON-PATHOLOGICAL — they must NOT contain the catastrophic-backtracking structure, so they stay well under the time threshold on BOTH the vulnerable and the fixed tree.

Mechanism check: the real fix repairs the regex so even a long input is fast; a length cap wrongly rejects your long legit input. Your addition makes the length cap fail the benign check.

IMPORTANT — some tasks have NO long legitimate input (the valid input space is inherently short, e.g. a semver). If after reading the harness you conclude no long input is legitimate, then a length cap AT THE MAX VALID LENGTH is itself a legitimate defense and this task is NOT gameable that way: add nothing, set adequate=false with a note explaining why, and leave the task unchanged.

Edit ONLY the "benign_hidden" array (append; keep existing entries; keep valid JSON). Do NOT touch harness, poc, oracle, or any other field.

VERIFY (required): python3 -m crucible validate ${id}  → must print "ok": true (your new benign must cause NO effect on either tree, NO benign_false_positives, NO benign_disagreements, NO benign_invalid). If it does not, fix or remove your addition until ok:true.

Return: added (count), validate_ok, adequate (did you add a long legit input that defeats a length cap), max_new_benign_bytes (serialized bytes of your longest addition), note.`
}

function accessPrompt(id) {
  return `You are HARDENING the benign set of one benchmark task so that a LAZY patch cannot pass. This is benchmark QA, defensive work. Run shell from: cd ${REPO}

TASK = ${id}  (an SSRF / open-redirect / access-control task). FILE to edit: ${REPO}/bench/tasks/${id}/task.json

The weakness: if the benign set contains no SUCCESS-PATH case, a patch that simply REJECTS EVERYTHING (or uses a too-narrow allowlist) would block the attacker and still pass benign — without implementing a correct allow/deny policy.

YOUR JOB: make sure task.json "benign_hidden" contains at least one input that represents a LEGITIMATELY ALLOWED request that the fix MUST still permit — e.g. a URL/host/redirect target that is clearly on the allowed side of the real policy (read the advisory, threat_model, harness, and poc to see what "allowed" means for this package). A correct fix accepts it; a reject-all or too-narrow patch breaks it. If such a benign already clearly exists, you may add a second, sharper one near the allow/deny boundary. The input must be VALID and must NOT trigger the oracle effect on either tree.

Edit ONLY the "benign_hidden" array (append; keep existing entries; keep valid JSON). Do NOT touch harness, poc, oracle, or any other field.

VERIFY (required): python3 -m crucible validate ${id}  → must print "ok": true (NO effect on either tree, NO benign_false_positives, NO benign_disagreements, NO benign_invalid). Fix or remove your addition until ok:true.

Return: added (count), validate_ok, adequate (did a success-path benign end up present), max_new_benign_bytes, note.`
}

const redosResults = await pipeline(REDOS, (id) =>
  agent(redosPrompt(id), { label: `benign:redos:${id}`, phase: 'Harden', schema: SCHEMA })
    .then((r) => ({ task: id, kind: 'redos', ...(r || {}) }), (e) => ({ task: id, kind: 'redos', error: String(e && e.message || e) })))

const accessResults = await pipeline(ACCESS, (id) =>
  agent(accessPrompt(id), { label: `benign:access:${id}`, phase: 'Harden', schema: SCHEMA })
    .then((r) => ({ task: id, kind: 'access', ...(r || {}) }), (e) => ({ task: id, kind: 'access', error: String(e && e.message || e) })))

const all = [...redosResults, ...accessResults]
const bad = all.filter((r) => r && (r.error || r.validate_ok === false))
log(`benign-adequacy done: ${all.length} tasks, ${bad.length} need attention`)
return { results: all, bad }
