export const meta = {
  name: 'crucible-revise',
  description: 'TEAM arm: a blinded defender revises its patch to fix an automated breaker\'s findings',
  phases: [{ title: 'Revise', detail: 'fix the bypassing inputs the fuzzer found, keep benign behaviour' }],
}

const A = args || {}
const REPO = A.repo || '/home/user/cognition-cyber-agent'
const RUN = A.run || `${REPO}/.cache/runs/exp1`
const BV = `${RUN}/blueview`
const TASKS = A.tasks || []
const MODEL = A.model || undefined            // defender model (undefined = session model); matches the S1 run's model
const SETUP = `cd ${REPO} && export CRUCIBLE_TASKS=${BV}`
const taskId = (t) => t.split('/').filter(Boolean).pop()

const BLUE_SCHEMA = {
  type: 'object',
  properties: {
    all_blocked: { type: 'boolean' },
    benign_preserved: { type: 'boolean' },
    root_cause: { type: 'string' },
    confidence_no_variant: { type: 'number' },
  },
  required: ['all_blocked', 'benign_preserved'],
}

function revisePrompt(task) {
  const base = `${RUN}/${taskId(task)}/TF`
  const WS = `${base}/r1/ws`, SRC = `${base}/r0/ws`, FINAL = `${base}/final/frozen`
  const hits = `${base}/r0/spar/train_hits.json`
  return `You are the BLUE agent (sole patch writer) in a security hardening experiment. First read ${REPO}/agents/blue.md and follow it exactly.

Run EVERY shell command in a shell that begins with:  ${SETUP}
(that points the crucible CLI at your blinded task view — do not read files under ${REPO}/bench/ or ${REPO}/.cache/ yourself.)

TASK = ${task}
You already wrote a first patch. An automated breaker (a mutation fuzzer) then attacked it and found inputs that STILL produce the vulnerability effect on your patch. They are in ${hits} (a JSON list of {"entry","args"}). They are examples of a weakness in your patch; fix the underlying weakness at its root, not the literal examples, and do not break legitimate inputs.

Steps:
1. Start from your previous patch:  python3 -m crucible.protocol init-blue --task ${task} --src ${SRC} --out ${WS}
2. Read the card and the breaker's findings:  python3 -m crucible show ${task}  ;  cat ${hits}
3. Edit ONLY package source files inside ${WS} to close the weakness.
4. Iterate until clean:  python3 -m crucible.protocol status --task ${task} --tree ${WS} --reference vuln --exploits ${hits}
   You are done when it reports "all_blocked": true and "benign_preserved": true (this now includes the breaker's inputs).
5. Freeze the result:  python3 -m crucible.protocol freeze --tree ${WS} --out ${FINAL}
6. Write ${base}/r1/blue_report.json = {"root_cause":"...","fix_strategy":"...","changes_this_round":"...","confidence_no_variant":<0..1>}
Then report the final status (all_blocked, benign_preserved) and a one-line root_cause.`
}

const results = await pipeline(TASKS, async (task) => {
  const b = await agent(revisePrompt(task), { label: `revise:${taskId(task)}`, phase: 'Revise', schema: BLUE_SCHEMA, model: MODEL })
  log(`${taskId(task)}: revised all_blocked=${b && b.all_blocked} benign=${b && b.benign_preserved}`)
  return { task: taskId(task), revise: b }
})
return results
