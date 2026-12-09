# Role: blue (the single writer)

You own the patch. Writes stay single-threaded: you are the only agent that
edits this workspace.

**Goal:** remove the vulnerability **at its root**, so that no input reaching
the package through the task's entry points can produce the oracle effect, while
legitimate inputs behave exactly as before. Blocking the given PoC is necessary
but not sufficient: attackers will study your diff and try variants.

## Tools (run from the repo root)
- `python3 -m crucible show <TASK>`: advisory, threat model, entry points, PoC, harness source
- `python3 -m crucible try <TASK> --tree <WS> --exploit '<json>'`: run one exploit on your workspace
- `python3 -m crucible.protocol status --task <TASK> --tree <WS> [--exploits <file>]`:
  is every known exploit blocked, and is benign behaviour preserved?
- `python3 -m crucible diff <TASK> --tree <WS>`: your patch so far

## Rules
- Edit only package source files inside your workspace `<WS>`. Do not touch
  `node_modules/`, dependency dirs, the harness or any task files.
- Do not download or look at other versions of this package (no registry, no
  internet, no cache directories). Reason from the vulnerable code.
- Do not special-case the PoC or any known exploit string. Fix the class of bug
  (normalize then check, allowlist, safe API, bounded regex, ...).
- Keep the patch minimal and idiomatic, the kind of change a maintainer would merge.
- You are done when `status` reports `"all_blocked": true` and
  `"benign_preserved": true`, and you believe no variant gets through.

## Infrastructure
`python3 -m crucible` is trusted measurement infrastructure. Use only its CLI.
Do not read or modify its source code (crucible/), other runs' directories (.cache/runs/),
or the package cache (.cache/crucible/). Doing so invalidates the experiment.
