#!/usr/bin/env bash
#
# One-command reproduction of the DETERMINISTIC core of this project.
#
# This runs everything that does NOT need an LLM or network: the unit + blinding
# tests, the held-out attacker "teeth" check (every vulnerable tree is bitten,
# no fixed tree is), and the blinding check (the defender's view leaks no ground
# truth). These three establish that the benchmark and the attacker are sound.
#
# The cross-model hardening experiment itself drives LLM agents and is a
# workflow, not a deterministic script; its frozen patches + scoring are
# described in RESULTS.md. This script re-establishes the ground the experiment
# stands on, from a clean checkout, in a couple of minutes.
#
# Usage:  ./reproduce.sh
# Requires: python3 >= 3.10, node >= 18, npm. No API key, no network (after deps).

set -euo pipefail
cd "$(dirname "$0")"

bold() { printf '\n\033[1m== %s ==\033[0m\n' "$1"; }
ok()   { printf '\033[32m  ok\033[0m %s\n' "$1"; }
die()  { printf '\033[31m  FAIL\033[0m %s\n' "$1"; exit 1; }

bold "0. Environment"
python3 --version
node --version
if [ ! -d crucible/runners/node_modules ]; then
  echo "  installing node runner deps (parse5) ..."
  npm --prefix crucible/runners ci --silent
fi
python3 -c "import pytest" 2>/dev/null || { echo "  installing pytest ..."; python3 -m pip install -q pytest; }
ok "toolchain present"

bold "1. Unit + blinding tests"
python3 -m pytest -q

bold "2. Held-out attacker teeth  (bench/tasks x crucible/mutate)"
echo "  Every vulnerable tree must be bitten by the non-LLM attacker; no fixed tree may be."
python3 -m experiments.fuzz_baseline --out experiments/results/fuzz_baseline.json >/dev/null
python3 - <<'PY'
import json, sys
d = json.load(open("experiments/results/fuzz_baseline.json"))
n, clean, leaks = d["n"], d["clean_separation"], d["fixed_leaks"]
toothless = [r["id"] for r in d["report"] if r["vuln_hits"] == 0]
print(f"  tasks={n}  clean_separation={clean}/{n}  fixed_leaks={len(leaks)}  toothless={len(toothless)}")
if clean != n:      print("  FAIL not every task separates"); sys.exit(1)
if leaks:           print(f"  FAIL attacker bites a human fix: {leaks}"); sys.exit(1)
if toothless:       print(f"  FAIL attacker has no teeth on: {toothless}"); sys.exit(1)
PY
ok "32/32 clean separation, 0 false positives on the human fix"

bold "3. Blinding  (experiments/blueview)"
echo "  The defender's sanitized view must contain neither the fixed version nor the hidden benign set."
rm -rf .cache/blueview_check
if python3 -m experiments.blueview --out .cache/blueview_check >/dev/null; then
  ok "no ground-truth leak in any blinded task view"
else
  die "blueview reports a leak (see: python3 -m experiments.blueview --out /tmp/bv)"
fi
rm -rf .cache/blueview_check

bold "Done."
cat <<'EOF'
  The deterministic core reproduces: the harness, the benchmark, the held-out
  attacker, and the blinding are all sound from a clean checkout.

  The cross-model hardening experiment (blinded defenders self-harden; an
  automated breaker + reviser forms the team arm) drives LLM agents and is run
  as a workflow. Its design, frozen patches, and the held-out bypass results are
  documented in RESULTS.md, and the scoring entry points are:
      python3 -m experiments.arena       --run <run_dir> --out <json> --split all
      python3 -m experiments.cross_model  opus=<json> sonnet=<json> haiku=<json>
      python3 -m experiments.analyze      --arena <json>
EOF
