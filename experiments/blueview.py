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
import re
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

# Free-text fields that may mention the upstream fix; version strings in them are
# redacted in the blinded view. Structured data fields (poc, benign, entries_doc,
# oracle) are left untouched — the ground-truth fix must never live there anyway.
_SCRUB_TEXT_FIELDS = ("advisory", "threat_model", "advisory_url")
_REDACTED = "[redacted]"


def _scrub_version(text: str, fixed: str) -> str:
    """Redact the ground-truth fixed version string (and a v-prefixed tag form).

    The blinding promise is that the blinded view does not contain the fixed
    version anywhere a defender can read it (task.json fields OR the copied
    harness). Occurrences only ever sit in prose/comments, so a textual redaction
    is safe for the executed harness code."""
    if not fixed or not text:
        return text
    pat = re.compile(r"(?<![\w.])v?" + re.escape(fixed) + r"(?![\w.])")
    return pat.sub(_REDACTED, text)


def sanitize_one(task_id: str, out_dir: Path) -> dict:
    t = tasks.load(task_id)
    task_dir = _find_task_dir(task_id)
    fixed = str(t.get("fixed_version") or "")
    blue = {k: v for k, v in t.items() if k in BLUE_FIELDS}
    # tasks.load normalizes "harness" to an absolute path; in the blue view it
    # must be the bare filename so show/init-blue resolve it inside this dir.
    harness_name = Path(blue["harness"]).name if blue.get("harness") else None
    if harness_name:
        blue["harness"] = harness_name
    # Redact the fixed version from blue-visible free-text fields.
    for k in _SCRUB_TEXT_FIELDS:
        if isinstance(blue.get(k), str):
            blue[k] = _scrub_version(blue[k], fixed)
    # The oracle keeps only its type + public knobs the defender can see
    # (thresholds/limits are part of the public contract); nothing hidden lives
    # in the oracle block, so it passes through as-is.
    dst = out_dir / task_id
    dst.mkdir(parents=True, exist_ok=True)
    (dst / "task.json").write_text(json.dumps(blue, indent=1))
    # Copy the harness (blue needs it to understand the call surface), redacting
    # the fixed version from its comments/docstrings on the way in.
    if harness_name and task_dir and (task_dir / harness_name).exists():
        src_text = (task_dir / harness_name).read_text()
        (dst / harness_name).write_text(_scrub_version(src_text, fixed))
    dropped = sorted(set(t) - set(blue))
    blue_json = (dst / "task.json").read_text()
    blue_harness = (dst / harness_name).read_text() if harness_name and (dst / harness_name).exists() else ""
    leaks = []
    if "benign_hidden" in json.loads(blue_json):
        leaks.append("benign_hidden")
    if fixed and (_scrub_version(blue_json, fixed) != blue_json or _scrub_version(blue_harness, fixed) != blue_harness):
        leaks.append("fixed_version")  # defensive: should be empty after the scrub above
    return {"id": task_id, "dropped_fields": dropped, "leaks": leaks,
            "has_benign_hidden": "benign_hidden" in json.loads(blue_json)}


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
    leaked = [r for r in report if r.get("leaks")]
    print(json.dumps({"out": str(out), "n": len(report),
                      "leaked": [{"id": r["id"], "leaks": r["leaks"]} for r in leaked],
                      "report": report}, indent=1))
    return 1 if leaked else 0


if __name__ == "__main__":
    sys.exit(main())
