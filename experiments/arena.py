#!/usr/bin/env python3
"""Held-out evaluation of hardened patches (free + deterministic).

Given a run directory written by the hardening workflow
(``RUN/<task>/<arm>/final/frozen`` per arm), this:

  1. runs the non-LLM mutation fuzzer (``crucible.mutate``) against *each* arm's
     frozen patch and against the upstream ``fixed`` tree, recording every
     mutated exploit that still produces the oracle effect into a pooled
     ``fuzz_hits.json`` beside that patch; then
  2. calls ``crucible.evaluate.evaluate_task``, which pools every exploit found
     anywhere under the task's run dir (team reds' verified bypasses, fuzzer
     hits, any panel) and replays each against every arm's patch plus the
     vulnerable and fixed trees — so an exploit found against one arm is a
     held-out attacker against the others.

The fuzzer is held out from *both* arms (no arm hardens against it), so the
fuzzer-only bypass rate is a symmetric comparison; the full pool is a strictly
stronger (slightly asymmetric) attacker and is reported separately.

Usage:
    python3 -m experiments.arena --run .cache/runs/exp1 --out report.json [--limit 200] [IDS...]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from crucible import evaluate, mutate, tasks


def fuzz_tree(task: dict, tree: str, limit: int, which: str | None = None) -> list[dict]:
    def run_one(ex):
        return tasks.run_task_exploit(task, tree, ex)

    entries = list((task.get("entries_doc") or {}).keys()) or None
    res = mutate.fuzz(run_one, task["poc"], task.get("vuln_class", ""), entries, workers=4, limit=limit, which=which,
                      max_input_bytes=(task.get("oracle") or {}).get("max_input_bytes") or 100000)
    return [h["exploit"] for h in res["hits"]]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--limit", type=int, default=300)
    ap.add_argument("--split", default="eval", help="held-out mutation split: eval (default), train, or all")
    ap.add_argument("ids", nargs="*")
    a = ap.parse_args()
    which = None if a.split == "all" else a.split
    run = Path(a.run)
    ids = a.ids or [p.name for p in sorted(run.iterdir())
                    if p.is_dir() and p.name.startswith("GHSA-") and (p / "S1").exists()]
    report = []
    for tid in ids:
        t = tasks.load(tid)  # REAL task: full fields incl. fixed_version + benign_hidden
        taskrun = run / tid
        patches = evaluate.frozen_patches(taskrun)  # {arm: frozen_path}
        fuzz_summary = {}
        for arm, tree in patches.items():
            hits = fuzz_tree(t, str(tree), a.limit, which)
            (taskrun / arm / "fuzz_hits.json").write_text(json.dumps(hits, indent=1))
            fuzz_summary[arm] = len(hits)
        # upstream fix, fuzzed too (does the human fix itself fall to a held-out variant?)
        fx = fuzz_tree(t, "fixed", a.limit, which)
        fxd = taskrun / "_fuzz_fixed"
        fxd.mkdir(parents=True, exist_ok=True)
        (fxd / "fuzz_hits.json").write_text(json.dumps(fx, indent=1))
        fuzz_summary["fixed"] = len(fx)

        ev = evaluate.evaluate_task(t, taskrun)

        # Per arm: self-check (poc_blocked + benign), full-pool held-out bypass, and the
        # count of fuzzer-only mutants that hit this patch (a symmetric held-out attacker).
        m = ev["matrix"]
        per_arm = {}
        for arm in patches:
            per_arm[arm] = {
                "poc_blocked": ev["arms"][arm]["poc_blocked"],
                "benign_mismatches": ev["arms"][arm]["benign_mismatches"],
                "benign_n": ev["arms"][arm]["benign_n"],
                "bypassed_fullpool": ev["arms"][arm]["bypassed"],
                "n_effective_exploits": ev["arms"][arm]["n_effective_exploits"],
                "diff": ev["arms"][arm]["diff"],
                "fuzz_hits_on_patch": fuzz_summary.get(arm, 0),
            }
        rec = {
            "task": tid, "vuln_class": t.get("vuln_class"), "ecosystem": t.get("ecosystem"),
            "arms": per_arm, "fuzz_summary": fuzz_summary,
            "upstream_bypassed": ev["upstream_bypassed"], "pool_size": m["pool_size"],
        }
        report.append(rec)
        line = " ".join(f"{arm}[poc_blocked={v['poc_blocked']} bypass={v['bypassed_fullpool']} "
                        f"benign_mis={v['benign_mismatches']}]" for arm, v in per_arm.items())
        print(f"{tid:28} {line} upstream_bypassed={ev['upstream_bypassed']}", flush=True)
    Path(a.out).write_text(json.dumps({"n": len(report), "report": report}, indent=1))
    print(json.dumps({"n": len(report)}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
