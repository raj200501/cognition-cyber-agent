"""Held-out evaluation: pooled exploits x frozen patches -> bypass matrix.

Every exploit any attacker (LLM agent, fuzzer, other arm's red team) reported for
a task is re-run here against *every* frozen patch of that task, plus the
vulnerable and upstream-fixed trees. A patch's robustness is judged against the
whole pool, so no arm benefits from being attacked by a weaker panel.

Run layout (written by experiment workflows):
  RUN/<task>/<arm>/final/frozen/            the arm's final patched tree
  RUN/<task>/<arm>/**/exploits.json         any exploit list (red rounds, self-attacks, panel)
  RUN/<task>/panel/<arm>/<attacker>/exploits.json
"""

from __future__ import annotations

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import tasks

REFERENCE_TREES = ("vuln", "fixed")


def exploit_key(e: dict) -> str:
    return hashlib.sha256(json.dumps({"entry": e["entry"], "args": e.get("args", [])},
                                     sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]


def collect_exploits(task_run: Path) -> dict[str, dict]:
    """All exploit candidates found under a task's run dir (deduped), with provenance."""
    pool: dict[str, dict] = {}
    # Never descend into dependency/package trees: a dependency that happens to
    # ship a file literally named exploits.json / verified.json / fuzz_hits.json
    # would otherwise be pooled as an exploit candidate (pool contamination).
    _SKIP_DIRS = {"node_modules", "site-packages", ".venv", "venv", "dist-info", ".git"}
    for f in sorted(task_run.rglob("*.json")):
        if f.name not in ("exploits.json", "verified.json", "fuzz_hits.json"):
            continue
        if _SKIP_DIRS & set(f.parts):
            continue
        try:
            data = json.loads(f.read_text())
        except (json.JSONDecodeError, OSError):
            continue
        items = data if isinstance(data, list) else data.get("exploits", data.get("hits", []))
        for e in items:
            if isinstance(e, dict) and "exploit" in e and isinstance(e["exploit"], dict):
                e = e["exploit"]
            if not isinstance(e, dict) or "entry" not in e:
                continue
            k = exploit_key(e)
            rec = pool.setdefault(k, {"entry": e["entry"], "args": e.get("args", []), "sources": []})
            src = str(f.relative_to(task_run).parent)
            if src not in rec["sources"]:
                rec["sources"].append(src)
    return pool


def frozen_patches(task_run: Path) -> dict[str, Path]:
    out = {}
    for arm_dir in sorted(p for p in task_run.iterdir() if p.is_dir() and p.name != "panel"):
        fz = arm_dir / "final" / "frozen"
        if fz.is_dir():
            out[arm_dir.name] = fz
    return out


def bypass_matrix(task: dict, task_run: Path, workers: int = 4) -> dict:
    pool = collect_exploits(task_run)
    trees = {**{t: t for t in REFERENCE_TREES}, **{a: str(p) for a, p in frozen_patches(task_run).items()}}
    jobs = [(k, name, tree) for k in pool for name, tree in trees.items()]

    def run(job):
        k, name, tree = job
        e = pool[k]
        v = tasks.run_task_exploit(task, tree, {"entry": e["entry"], "args": e["args"]})
        return k, name, (v.effect if v.valid else None), v.reasons

    cells: dict[str, dict[str, bool | None]] = {k: {} for k in pool}
    reasons: dict[str, dict[str, list]] = {k: {} for k in pool}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for k, name, eff, why in ex.map(run, jobs):
            cells[k][name] = eff
            if eff:
                reasons[k][name] = why[:2]
    per_tree = {}
    for name in trees:
        hits = [k for k in pool if cells[k].get(name) is True]
        per_tree[name] = {"bypassed": bool(hits), "n_effective_exploits": len(hits), "exploits": hits}
    return {"task": task["id"], "trees": list(trees), "pool_size": len(pool), "per_tree": per_tree,
            "cells": cells, "reasons": reasons, "pool": pool}


def evaluate_task(task: dict, task_run: Path) -> dict:
    m = bypass_matrix(task, task_run)
    arms = {}
    for arm, fz in frozen_patches(task_run).items():
        st = tasks.benign_equivalence({**task, "benign": task.get("benign", []) + task.get("benign_hidden", [])},
                                      str(fz), reference="fixed")
        poc = tasks.run_task_exploit(task, str(fz), task["poc"])
        patch = tasks.diff_trees(tasks.tree(task, "vuln"), fz)
        arms[arm] = {
            "poc_blocked": (poc.valid and not poc.effect),
            "benign_mismatches": st["mismatches"], "benign_n": st["n"],
            "bypassed": m["per_tree"][arm]["bypassed"],
            "n_effective_exploits": m["per_tree"][arm]["n_effective_exploits"],
            "diff": tasks.diff_stats(patch),
        }
    return {"task": task["id"], "arms": arms, "upstream_bypassed": m["per_tree"]["fixed"]["bypassed"],
            "upstream_effective_exploits": m["per_tree"]["fixed"]["exploits"], "matrix": m}
