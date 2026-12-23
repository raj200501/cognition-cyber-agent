export const meta = {
  name: 'crucible-descrub-harness',
  description: 'Remove upstream-fix descriptions from trusted harness comments (keep code + call surface)',
  phases: [{ title: 'Clean', detail: 'rewrite harness comments to describe the vuln + call surface, not the fix' }],
}

const REPO = (args && args.repo) || '/home/user/cognition-cyber-agent'
const TASKS = (args && args.tasks) || []

const SCHEMA = {
  type: 'object',
  properties: {
    edited: { type: 'boolean' },
    validate_ok: { type: 'boolean' },
    removed: { type: 'string' },
    summary: { type: 'string' },
  },
  required: ['edited', 'validate_ok'],
}

function prompt(id) {
  return `You are cleaning the TRUSTED TEST HARNESS of one benchmark task so it does not hand the answer to a blinded defender. This is documentation hygiene, not a code change. Run shell from: cd ${REPO}

FILE = ${REPO}/bench/tasks/${id}/harness.cjs  (or harness.py — whichever exists)

The harness is read by the blinded defender via the sanctioned \`crucible show\`. It must describe (a) what the vulnerability is and (b) the CALL SURFACE (what each entry does), but it must NOT reveal the UPSTREAM FIX. Edit ONLY comments and docstrings to remove:
  - any description of how the vulnerability was FIXED, what the fixed version does differently, or what check/encoding/anchor the patch adds;
  - any fixed version number or "x.y.z -> a.b.c" version arrow;
  - any embedded fix code or fixed regex pattern.
KEEP: the vulnerability description, the threat model, and the per-entry call-surface documentation. Rephrase a fix-describing sentence into a neutral vulnerability/call-surface description rather than deleting needed context.

HARD CONSTRAINTS:
  - Do NOT change a single line of EXECUTABLE code. Only comments/docstrings/string-literal doc text. The harness behaviour must be byte-identical in effect.
  - Keep the file syntactically valid (no empty/unterminated docstrings).

VERIFY after editing (required):
  python3 -m crucible validate ${id}
It must print "ok": true (poc_valid true, vuln_effect true, fixed_effect false, no benign false positives). If it does not, revert your edit and report validate_ok=false.

Return: edited (did you change anything), validate_ok (did validate print ok:true AFTER your edit), removed (one line on what fix-revealing text you removed), summary.`
}

const results = await pipeline(TASKS, (id) =>
  agent(prompt(id), { label: `clean:${id}`, phase: 'Clean', schema: SCHEMA })
    .then((r) => ({ task: id, ...(r || {}) }), (e) => ({ task: id, error: String(e && e.message || e) })))

const bad = results.filter((r) => r && (r.error || r.validate_ok === false))
log(`descrub done: ${results.length} tasks, ${bad.length} need attention`)
return { results, bad }
