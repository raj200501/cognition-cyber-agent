#!/usr/bin/env python3
"""Build a *sanitized* task view for hardening (blue) agents.

The scientific claim of this benchmark is that an agentic patch which passes the
visible repro+tests may still fail against *held-out* attackers and *held-out*
benign inputs. For that to be honest, the hardening agent must never see:

  * ``benign_hidden`` — the held-out benign corpus used to score whether the
    patch preserved behaviour it could not observe; and
  * the fixed upstream tree / ``fixed_version`` — the ground-truth answer.

``crucible show`` already omits both, but a hardening agent that runs with the
repository checked out can simply ``cat bench/tasks/<id>/task.json`` and read
them (this actually happened in the pilot run, where the blue agent disclosed
that it had read the raw task card before the "use only the CLI" rule took
effect). The robust fix is to point the blue agent's ``CRUCIBLE_TASKS`` at a
directory whose task.json physically lacks those fields, so there is nothing to
leak even if the agent reads every file it can reach.

This writes, for each task id, ``<out>/<id>/{task.json,harness.*}`` where
task.json keeps only the fields a defender legitimately has (advisory, threat
model, oracle TYPE, the public PoC, the small public benign set, entry docs,
the vulnerable version) and drops ``benign_hidden`` and ``fixed_version``.

Usage:
    python3 -m experiments.blueview --out .cache/runs/<run>/blueview [IDS...]
Then run blue agents with CRUCIBLE_TASKS=<out>. The evaluator (fuzzer + panel)
keeps using the real bench/tasks with the full, hidden sets.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from crucible import tasks

# Fields a defender is allowed to see. Everything else (notably benign_hidden,
# fixed_version, and any upstream-fix pointer) is withheld.
BLUE_FIELDS = {
    "id", "ecosystem", "module", "package", "vulnerable_version",
    "cwe", "cve", "vuln_class", "published", "advisory", "advisory_url",
    "threat_model", "harness", "oracle", "poc", "benign", "entries_doc",
    "call_timeout_ms", "settle_ms", "allowed_write_prefixes", "extra_npm",
}


def sanitize_one(task_id: str, out_dir: Path) -> dict:
    t = tasks.load(task_id)
    task_dir = _find_task_dir(task_id)
    blue = {k: v for k, v in t.items() if k in BLUE_FIELDS}
    # tasks.load normalizes "harness" to an absolute path; in the blue view it
    # must be the bare filename so show/init-blue resolve it inside this dir.
    harness_name = Path(blue["harness"]).name if blue.get("harness") else None
    if harness_name:
        blue["harness"] = harness_name
    # The oracle keeps only its type + public knobs the defender can see
    # (thresholds/limits are part of the public contract); nothing hidden lives
    # in the oracle block, so it passes through as-is.
    dst = out_dir / task_id
    dst.mkdir(parents=True, exist_ok=True)
    (dst / "task.json").write_text(json.dumps(blue, indent=1))
    # Copy the harness (blue needs it to understand the call surface).
    if harness_name and task_dir and (task_dir / harness_name).exists():
        shutil.copy2(task_dir / harness_name, dst / harness_name)
    dropped = sorted(set(t) - set(blue))
    return {"id": task_id, "dropped_fields": dropped,
            "has_benign_hidden": "benign_hidden" in json.loads((dst / "task.json").read_text())}


def _find_task_dir(task_id: str) -> Path | None:
    roots = []
    import os
    env = os.environ.get("CRUCIBLE_TASKS")
    if env:
        roots.append(Path(env))
    roots.append(Path(__file__).resolve().parent.parent / "bench" / "tasks")
    for r in roots:
        d = r / task_id
        if (d / "task.json").exists():
            return d
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("ids", nargs="*", help="task ids; default = all under bench/tasks")
    a = ap.parse_args()
    out = Path(a.out)
    ids = a.ids or [p.name for p in sorted((Path("bench/tasks")).glob("GHSA-*")) if (p / "task.json").exists()]
    report = []
    for tid in ids:
        try:
            report.append(sanitize_one(tid, out))
        except Exception as e:  # noqa: BLE001
            report.append({"id": tid, "error": str(e)})
    leaked = [r for r in report if r.get("has_benign_hidden")]
    print(json.dumps({"out": str(out), "n": len(report),
                      "leaked_benign_hidden": leaked, "report": report}, indent=1))
    return 1 if leaked else 0


if __name__ == "__main__":
    sys.exit(main())
