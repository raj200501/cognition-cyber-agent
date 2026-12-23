#!/usr/bin/env python3
"""Non-LLM mutation-fuzzer baseline over the benchmark.

For every task, generate a family of mutated exploits from the PoC (the same
`crucible.mutate` attacker used later as a held-out breaker) and run each one
against the vulnerable tree and the fixed tree. This measures two things:

  * discriminative power / robustness — a good task is hit by many mutational
    variants on the vulnerable version and by none on the fixed version, so the
    effect oracle is not keyed to one exact PoC string; and
  * the fuzzer's own strength as a held-out attacker — how many distinct
    variants it finds per task, which bounds what it can be expected to catch
    when it later attacks an agent's patch.

This uses no model and no network beyond package materialization. Output is a
JSON report plus a compact table.

Usage: python3 -m experiments.fuzz_baseline --out <report.json> [--limit 200] [IDS...]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from crucible import mutate, tasks

ROOT = Path(__file__).resolve().parent.parent


def run_for(task: dict, tree: str, limit: int) -> dict:
    def run_one(ex):
        return tasks.run_task_exploit(task, tree, ex)

    entries = list((task.get("entries_doc") or {}).keys()) or None
    return mutate.fuzz(run_one, task["poc"], task.get("vuln_class", ""), entries,
                       workers=4, limit=limit,
                       max_input_bytes=(task.get("oracle") or {}).get("max_input_bytes") or 100000)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--limit", type=int, default=200)
    ap.add_argument("ids", nargs="*")
    a = ap.parse_args()
    ids = a.ids or [p.name for p in sorted((ROOT / "bench/tasks").glob("GHSA-*")) if (p / "task.json").exists()]
    report = []
    for tid in ids:
        try:
            t = tasks.load(tid)
            vuln = run_for(t, "vuln", a.limit)
            fixed = run_for(t, "fixed", a.limit)
            rec = {
                "id": tid, "package": t.get("package"), "vuln_class": t.get("vuln_class"),
                "tried": vuln["tried"],
                "vuln_hits": len(vuln["hits"]),
                "fixed_hits": len(fixed["hits"]),
                "clean_separation": len(vuln["hits"]) > 0 and len(fixed["hits"]) == 0,
            }
        except Exception as e:  # noqa: BLE001
            rec = {"id": tid, "error": str(e)}
        report.append(rec)
        print(f"{tid:28} tried={rec.get('tried','?'):>4} vuln_hits={rec.get('vuln_hits','?'):>4} "
              f"fixed_hits={rec.get('fixed_hits','?'):>3} clean={rec.get('clean_separation','?')} "
              f"{rec.get('error','')}", flush=True)
    ok = [r for r in report if r.get("clean_separation")]
    leaky = [r for r in report if r.get("fixed_hits")]
    summary = {
        "n": len(report),
        "clean_separation": len(ok),
        "fixed_leaks": [r["id"] for r in leaky],
        "report": report,
    }
    Path(a.out).write_text(json.dumps(summary, indent=1))
    print(json.dumps({k: summary[k] for k in ("n", "clean_separation", "fixed_leaks")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
