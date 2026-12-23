#!/usr/bin/env python3
"""Build the TEAM (tool-assisted) arm from the SOLO (S1) patches.

For each task:
  1. clone the SOLO patch (``S1/final/frozen``) into a writable ``TF/r0/ws``;
  2. run the *train* split of the deterministic fuzzer against it (an automated
     breaker the solo agent never saw) and record every bypassing input into
     ``TF/r0/spar/verified.json``;
  3. if the breaker found nothing, freeze ``TF/final/frozen`` = the solo patch
     (the revise agent has nothing to do); otherwise mark the task as needing a
     revise round (``experiments.revise`` spawns a blue agent to fix it).

The held-out evaluation (``experiments.arena --split eval``) then attacks both
SOLO and TEAM with the disjoint *eval* split, so TEAM is never scored on the
inputs it was given to fix.

Usage: python3 -m experiments.team --run .cache/runs/exp1 --out team.json [--limit 300] [IDS...]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from crucible import fetch, mutate, protocol, tasks


def train_fuzz(task: dict, tree: str, limit: int) -> list[dict]:
    def run_one(ex):
        return tasks.run_task_exploit(task, tree, ex)

    entries = list((task.get("entries_doc") or {}).keys()) or None
    res = mutate.fuzz(run_one, task["poc"], task.get("vuln_class", ""), entries,
                      workers=4, limit=limit, which="train",
                      max_input_bytes=(task.get("oracle") or {}).get("max_input_bytes") or 100000)
    return [h["exploit"] for h in res["hits"]]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--limit", type=int, default=300)
    ap.add_argument("ids", nargs="*")
    a = ap.parse_args()
    run = Path(a.run)
    ids = a.ids or [p.name for p in sorted(run.iterdir())
                    if (p / "S1" / "final" / "frozen").is_dir()]
    report = []
    for tid in ids:
        t = tasks.load(tid)
        solo = run / tid / "S1" / "final" / "frozen"
        if not solo.is_dir():
            report.append({"id": tid, "error": "no solo patch"})
            print(f"{tid:28} NO SOLO PATCH", flush=True)
            continue
        tf = run / tid / "TF"
        ws = tf / "r0" / "ws"
        fetch.clone_tree(solo, ws)
        hits = train_fuzz(t, str(ws), a.limit)
        spar = tf / "r0" / "spar"
        spar.mkdir(parents=True, exist_ok=True)
        # NB: filename is deliberately NOT one of {exploits,verified,fuzz_hits}.json so
        # evaluate.collect_exploits never pools these TRAIN-split inputs into the held-out
        # attacker — otherwise TEAM would be scored on the very inputs it revised against.
        (spar / "train_hits.json").write_text(json.dumps(hits, indent=1))
        needs = len(hits) > 0
        if not needs:
            protocol.freeze(ws, tf / "final" / "frozen")
        rec = {"id": tid, "train_bypasses": len(hits), "needs_revise": needs,
               "ws": str(ws), "spar": str(spar / "train_hits.json")}
        report.append(rec)
        print(f"{tid:28} train_bypasses={len(hits):>3} needs_revise={needs}", flush=True)
    needs = [r["id"] for r in report if r.get("needs_revise")]
    Path(a.out).write_text(json.dumps({"n": len(report), "needs_revise": needs, "report": report}, indent=1))
    print(json.dumps({"n": len(report), "needs_revise": needs}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
