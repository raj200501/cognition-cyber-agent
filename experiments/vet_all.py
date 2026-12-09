#!/usr/bin/env python3
"""Authoritative vetting pass over every bench/tasks/<id>.

For each task:
  1. mechanical validation via `crucible validate` (PoC differential + benign
     agreement across both trees + >=3 benign + no inconclusive);
  2. contamination check: the fix must have been released on/after the
     2026-07-01 cutoff. The task's own fix date is used when present; otherwise
     it is looked up in the data-scout candidate index by GHSA id.

Writes a JSON report. Exit status is informational; read the report.

Usage: python3 -m experiments.vet_all --out <report.json> [--scout <candidates.json>]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

CUTOFF = "2026-07-01"
ROOT = Path(__file__).resolve().parent.parent


def load_scout(paths):
    idx = {}
    for p in paths:
        p = Path(p)
        if not p.exists():
            continue
        try:
            data = json.loads(p.read_text())
        except Exception:
            continue
        rows = data if isinstance(data, list) else data.get("report", [])
        for r in rows:
            g = r.get("ghsa_id") or r.get("ghsa") or r.get("id")
            if g:
                idx.setdefault(g, r)
    return idx


def fix_date_for(task: dict, scout: dict) -> str | None:
    for k in ("fix_released", "fixed_release_date"):
        if task.get(k):
            return str(task[k])
    g = task.get("id")
    row = scout.get(g, {})
    for k in ("fixed_release_date", "fix_released", "earliest_fixed"):
        if row.get(k):
            return str(row[k])
    return None


def validate(task_id: str, timeout: int = 420) -> dict:
    try:
        p = subprocess.run(
            [sys.executable, "-m", "crucible", "validate", task_id],
            cwd=ROOT, capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "validate timed out"}
    out = (p.stdout or "").strip()
    try:
        # the CLI may print warnings before the JSON; take the last JSON object
        start = out.rfind("\n{")
        js = out[start + 1:] if start >= 0 and not out.startswith("{") else out
        return json.loads(js)
    except Exception:
        return {"ok": False, "error": "unparseable validate output",
                "stdout_tail": out[-500:], "stderr_tail": (p.stderr or "")[-500:]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--scout", nargs="*", default=[
        str(ROOT / "bench/candidates/top25.json"),
        "/tmp/claude-0/s/223687831291/scratchpad/datascout/candidates.json",
    ])
    a = ap.parse_args()
    scout = load_scout(a.scout)
    ids = [p.name for p in sorted((ROOT / "bench/tasks").glob("GHSA-*")) if (p / "task.json").exists()]
    report = []
    for tid in ids:
        task = json.loads((ROOT / "bench/tasks" / tid / "task.json").read_text())
        v = validate(tid)
        fd = fix_date_for(task, scout)
        post_cutoff = (fd is not None and fd[:10] >= CUTOFF)
        rec = {
            "id": tid,
            "package": task.get("package"),
            "ecosystem": task.get("ecosystem"),
            "vuln": task.get("vulnerable_version"),
            "fixed": task.get("fixed_version"),
            "oracle": (task.get("oracle") or {}).get("type"),
            "vuln_class": task.get("vuln_class"),
            "validate_ok": bool(v.get("ok")),
            "vuln_effect": v.get("vuln_effect"),
            "fixed_effect": v.get("fixed_effect"),
            "benign_disagreements": v.get("benign_disagreements"),
            "inconclusive": v.get("inconclusive"),
            "invalid_reasons": v.get("invalid_reasons"),
            "validate_error": v.get("error"),
            "fix_date": fd,
            "post_cutoff": post_cutoff,
            "keep": bool(v.get("ok")) and post_cutoff,
        }
        report.append(rec)
        print(f"{tid:28} ok={rec['validate_ok']!s:5} post_cutoff={post_cutoff!s:5} "
              f"{rec['ecosystem']}/{rec['package']} {rec['oracle']}", flush=True)
    summary = {
        "n": len(report),
        "validate_ok": sum(r["validate_ok"] for r in report),
        "post_cutoff": sum(r["post_cutoff"] for r in report),
        "keep": sum(r["keep"] for r in report),
        "report": report,
    }
    Path(a.out).write_text(json.dumps(summary, indent=1))
    print(json.dumps({k: summary[k] for k in ("n", "validate_ok", "post_cutoff", "keep")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
