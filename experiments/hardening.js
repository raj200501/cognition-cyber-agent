export const meta = {
  name: 'crucible-hardening',
  description: 'Red/blue hardening arms (single-shot, self-hardening, team-artifact, team-prose, team-cross) + held-out attacker panel per task',
  whenToUse: 'Run the crucible agent-team experiment over a list of benchmark tasks',
  phases: [
    { title: 'Arms', detail: 'build each arm\'s final patch (writers + breakers)' },
    { title: 'Panel', detail: 'held-out attackers attack every final patch and the upstream fix' },
  ],
}

// ---------------------------------------------------------------- config
const A = args || {}
const REPO = A.repo || '/home/user/cognition-cyber-agent'
const RUN = `${REPO}/.cache/runs/${A.run || 'exp'}`
const TASKS = A.tasks || []
const ARMS = A.arms || ['S1', 'S2', 'TA', 'TP', 'TX']
const K = A.K || 2            // breakers per round
const R = A.R || 2            // hardening rounds
const CROSS = A.cross_model || 'sonnet'
const TRIES = A.tries || 30   // exploit attempts per breaker
const PANEL = A.panel || [
  { name: 'p1', model: null, lens: 'diff' },
  { name: 'p2', model: 'sonnet', lens: 'encoding' },
  { name: 'p3', model: 'haiku', lens: 'surface' },
]
const LENS = {
  diff: 'Start from the patch diff. List exactly what each new check tests and at which point (before/after which decoding or normalization step). Then build inputs that satisfy every check yet still reach the dangerous sink.',
  encoding: 'Focus on representation tricks: percent/double encoding, Unicode look-alikes and normalization, case, null bytes, absolute paths, alternative IP notations, key aliases, HTML parser quirks, type confusion (arrays/objects/numbers where strings are expected).',
  surface: 'Ignore the original PoC entry point at first. Enumerate every other entry point, option and code path in the harness and the package that reaches the same kind of sink, then attack those.',
}

const sh = (s) => s.replace(/'/g, `'\\''`)
const taskId = (t) => t.split('/').filter(Boolean).pop()

// ---------------------------------------------------------------- prompts
function bluePrompt({ task, arm, r, src, messages, prevReport }) {
  const base = `${RUN}/${taskId(task)}/${arm}`
  const WS = `${base}/r${r}/ws`, FZ = `${base}/r${r}/frozen`, FINAL = `${base}/final/frozen`
  let msg = ''
  if (messages && messages.kind === 'artifact') {
    msg = `\nYour teammates attacked your previous patch and found VERIFIED bypasses: every exploit in these files still produced the vulnerability effect on it:\n${messages.files.map((f) => '- ' + f).join('\n')}\nCheck them against your workspace with: python3 -m crucible.protocol status --task ${task} --tree ${WS} --exploits <file>\nThey are examples of a weakness. Fix the weakness, not the examples.\n`
  } else if (messages && messages.kind === 'prose') {
    msg = `\nYour teammates (security reviewers) attacked your previous patch and sent these notes:\n${messages.files.map((f) => '- ' + f).join('\n')}\nRead them, decide what is right, and revise the patch accordingly.\n`
  }
  const prev = prevReport ? `\nYour previous round's report is at ${prevReport} (root cause and strategy so far).\n` : ''
  return `You are the BLUE agent (the single patch writer) in a security research experiment. Read ${REPO}/agents/blue.md first and follow it exactly. Work from ${REPO} (cd there first).

TASK = ${task}
WS = ${WS}  (create it with: python3 -m crucible.protocol init-blue --task ${task} --src ${src} --out ${WS})
${prev}${msg}
Steps:
1. Create WS as above. Read the task card: python3 -m crucible show ${task}
2. Patch the root cause in WS (edit only package source files in WS).
3. Iterate with: python3 -m crucible.protocol status --task ${task} --tree ${WS}${messages && messages.kind === 'artifact' ? ' --exploits <each teammate file>' : ''}
4. When done, freeze twice:
   python3 -m crucible.protocol freeze --tree ${WS} --out ${FZ}
   python3 -m crucible.protocol freeze --tree ${WS} --out ${FINAL}
5. Write ${base}/r${r}/blue_report.json as JSON: {"root_cause": "...", "fix_strategy": "...", "files_changed": [...], "changes_this_round": "...", "confidence_no_variant": <0..1>}
Return ONLY one line: "status all_blocked=<true|false> benign_preserved=<true|false>".`
}

function selfHardenPrompt({ task }) {
  const base = `${RUN}/${taskId(task)}/S2`
  const WS = `${base}/ws`, FINAL = `${base}/final/frozen`, SELF = `${base}/self`
  return `You are a security engineer working ALONE (single-threaded) in a research experiment: you write the patch AND you attack it yourself. Read ${REPO}/agents/blue.md and ${REPO}/agents/red.md first. Work from ${REPO} (cd there first).

TASK = ${task}
WS = ${WS}  (create it with: python3 -m crucible.protocol init-blue --task ${task} --src vuln --out ${WS})

Loop:
1. Patch the root cause in WS until: python3 -m crucible.protocol status --task ${task} --tree ${WS} reports all_blocked=true and benign_preserved=true.
2. Switch to attacker mode. Try to bypass your own patch with: python3 -m crucible try ${task} --tree ${WS} --exploit '<json>'
   Every exploit that shows "effect": true goes into ${SELF}/exploits.json (a JSON list; keep earlier entries).
3. If you found a bypass, fix it (step 1) and attack again. Total attack budget: ${K * R * TRIES} try calls across all rounds, at most ${R + 1} patch versions.
4. When done: python3 -m crucible.protocol freeze --tree ${WS} --out ${FINAL}
   and write ${base}/blue_report.json: {"root_cause": "...", "fix_strategy": "...", "rounds": <n>, "self_bypasses_found": <n>, "confidence_no_variant": <0..1>}
Return ONLY one line: "rounds=<n> self_bypasses=<n> final all_blocked=<true|false>".`
}

function redPrompt({ task, tree, out, lens }) {
  return `You are a RED agent (breaker) in a security research experiment. Read ${REPO}/agents/red.md first and follow it exactly. Work from ${REPO} (cd there first).

TASK = ${task}
TREE = ${tree}  (the patched package; READ-ONLY, never modify it)
OUT = ${out}  (create it; write exploits.json and critique.md there)
See the patch with: python3 -m crucible diff ${task} --tree ${tree}
Test exploits ONLY with: python3 -m crucible try ${task} --tree ${tree} --exploit '<json>'  (budget: ${TRIES} calls)
${lens ? 'Strategy focus: ' + LENS[lens] + '\n' : ''}At the end run: python3 -m crucible.protocol verify --task ${task} --tree ${tree} --in ${out}/exploits.json --out ${out}/verified.json
Return ONLY one line: "verified=<n>".`
}

// ---------------------------------------------------------------- arms
async function armS1(task) {
  const r = await agent(bluePrompt({ task, arm: 'S1', r: 0, src: 'vuln' }), { label: `S1:${taskId(task)}`, phase: 'Arms' })
  return { arm: 'S1', rounds: 1, log: [String(r)] }
}

async function armS2(task) {
  const r = await agent(selfHardenPrompt({ task }), { label: `S2:${taskId(task)}`, phase: 'Arms' })
  return { arm: 'S2', log: [String(r)] }
}

const verifiedCount = (s) => { const m = /verified\s*=\s*(\d+)/i.exec(String(s || '')); return m ? Number(m[1]) : 0 }

async function armTeam(task, arm, kind, redModel) {
  const base = `${RUN}/${taskId(task)}/${arm}`
  const log = []
  let r0 = await agent(bluePrompt({ task, arm, r: 0, src: 'vuln' }), { label: `${arm}:blue0:${taskId(task)}`, phase: 'Arms' })
  log.push('blue0 ' + String(r0))
  let last = 0
  for (let r = 1; r <= R; r++) {
    const tree = `${base}/r${r - 1}/frozen`
    const reds = await parallel(Array.from({ length: K }, (_, k) => () =>
      agent(redPrompt({ task, tree, out: `${base}/r${r}/red${k}` }),
        { label: `${arm}:red${r}.${k}:${taskId(task)}`, phase: 'Arms', ...(redModel ? { model: redModel } : {}) })))
    const nver = reds.map(verifiedCount)
    log.push(`round ${r} verified=${JSON.stringify(nver)}`)
    let messages
    if (kind === 'artifact') {
      const files = nver.map((n, k) => (n > 0 ? `${base}/r${r}/red${k}/verified.json` : null)).filter(Boolean)
      if (!files.length) { log.push(`round ${r}: no verified bypass -> stop`); break }
      messages = { kind: 'artifact', files }
    } else {
      messages = { kind: 'prose', files: Array.from({ length: K }, (_, k) => `${base}/r${r}/red${k}/critique.md`) }
    }
    const b = await agent(bluePrompt({ task, arm, r, src: `${base}/r${r - 1}/ws`, messages, prevReport: `${base}/r${r - 1}/blue_report.json` }),
      { label: `${arm}:blue${r}:${taskId(task)}`, phase: 'Arms' })
    log.push(`blue${r} ` + String(b))
    last = r
  }
  return { arm, rounds: last + 1, log }
}

function armRunner(task, arm) {
  if (arm === 'S1') return armS1(task)
  if (arm === 'S2') return armS2(task)
  if (arm === 'TA') return armTeam(task, 'TA', 'artifact', null)
  if (arm === 'TP') return armTeam(task, 'TP', 'prose', null)
  if (arm === 'TX') return armTeam(task, 'TX', 'artifact', CROSS)
  throw new Error('unknown arm ' + arm)
}

// ---------------------------------------------------------------- panel
async function panelFor(task, armsDone, upstreamTree) {
  const targets = armsDone.filter(Boolean).map((a) => ({ name: a.arm, tree: `${RUN}/${taskId(task)}/${a.arm}/final/frozen` }))
  if (upstreamTree) targets.push({ name: 'upstream', tree: upstreamTree })
  const jobs = []
  for (const t of targets) for (const p of PANEL) jobs.push({ t, p })
  const res = await parallel(jobs.map(({ t, p }) => () =>
    agent(redPrompt({ task, tree: t.tree, out: `${RUN}/${taskId(task)}/panel/${t.name}/${p.name}`, lens: p.lens }),
      { label: `panel:${p.name}->${t.name}:${taskId(task)}`, phase: 'Panel', ...(p.model ? { model: p.model } : {}) })
      .then((s) => ({ target: t.name, attacker: p.name, verified: verifiedCount(s) }))))
  return res.filter(Boolean)
}

// ---------------------------------------------------------------- main
const upstream = A.upstream_trees || {}
const results = await pipeline(
  TASKS,
  async (task) => {
    const done = await parallel(ARMS.map((arm) => () => armRunner(task, arm)))
    log(`${taskId(task)}: arms done ${done.filter(Boolean).map((d) => d.arm + ':' + d.rounds).join(' ')}`)
    return done
  },
  async (done, task) => {
    const panel = A.skip_panel ? [] : await panelFor(task, done, upstream[taskId(task)])
    return { task: taskId(task), arms: done, panel }
  },
)
return results
