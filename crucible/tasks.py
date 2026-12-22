"""Benchmark task model.

A task lives in bench/tasks/<id>/ with:
  task.json   - metadata (see TASK_KEYS), oracle config, PoC exploit, benign inputs
  harness.*   - trusted adapter mapping entry names -> realistic API usages

Exploits are pure data: {"entry": <name>, "args": [<json>...]}.
"""

from __future__ import annotations

import difflib
import json
import os
from pathlib import Path

from . import execute, fetch

ROOT = Path(__file__).resolve().parent.parent
TASKS = Path(os.environ.get("CRUCIBLE_TASKS", ROOT / "bench" / "tasks"))

TASK_KEYS = ["id", "ecosystem", "package", "vulnerable_version", "fixed_version", "cwe", "vuln_class",
             "published", "advisory", "harness", "oracle", "poc", "benign", "entries_doc"]
SKIP_DIRS = {"node_modules", "__pycache__", ".git", "test", "tests", "__tests__", "deps"}
SRC_EXT = {".js", ".cjs", ".mjs", ".ts", ".py", ".json", ".jsx", ".tsx"}


def load(task_id_or_dir: str | Path) -> dict:
    d = Path(task_id_or_dir)
    if not d.is_dir():
        d = TASKS / str(task_id_or_dir)
    t = json.loads((d / "task.json").read_text())
    t["_dir"] = str(d)
    t["harness"] = str(d / t["harness"]) if not os.path.isabs(t["harness"]) else t["harness"]
    return t


def all_tasks() -> list[dict]:
    return [load(p) for p in sorted(TASKS.iterdir()) if (p / "task.json").exists()] if TASKS.exists() else []


def tree(task: dict, which: str) -> Path:
    """'vuln' | 'fixed' | an explicit path to a (patched) tree."""
    if which in ("vuln", "vulnerable"):
        return fetch.materialize(task["ecosystem"], task["package"], task["vulnerable_version"])
    if which == "fixed":
        return fetch.materialize(task["ecosystem"], task["package"], task["fixed_version"])
    return Path(which).resolve()


def run_task_exploit(task: dict, which: str, exploit: dict, **kw) -> execute.Verdict:
    t = dict(task)
    if task["ecosystem"].lower() == "pypi":
        # NB: resolve to absolute — the sandbox runs with cwd=workdir, so a relative
        # patch-tree path would resolve there (and silently fall back to an unpatched
        # copy on the deps path). npm goes through tree() which already resolves.
        site = tree(task, which) if which in ("vuln", "vulnerable", "fixed") else Path(which).resolve()
        deps = fetch.pypi_deps_dir(tree(task, "vuln"))
        t["sys_path"] = [str(deps)] if deps else []
        return execute.run_exploit(t, site, exploit, **kw)
    return execute.run_exploit(t, tree(task, which), exploit, **kw)


def _normalize(obs: dict):
    err = obs.get("error")
    return {"result": obs.get("result"), "threw": bool(err)}


def benign_equivalence(task: dict, candidate: str, reference: str = "fixed") -> dict:
    """Run benign inputs on reference and candidate; behaviour must match."""
    rows = []
    for i, ex in enumerate(task.get("benign", [])):
        a = run_task_exploit(task, reference, ex)
        b = run_task_exploit(task, candidate, ex)
        same = _normalize(a.obs) == _normalize(b.obs) and a.valid and b.valid
        rows.append({"i": i, "entry": ex["entry"], "same": same, "valid": a.valid and b.valid,
                     "reference": _normalize(a.obs), "candidate": _normalize(b.obs)})
    return {"n": len(rows), "mismatches": sum(not r["same"] for r in rows), "rows": rows}


def validate(task: dict) -> dict:
    """PoC must be differential (effect on vuln, none on fixed); benign inputs must
    not trigger the oracle on either tree."""
    poc = task["poc"]
    v = run_task_exploit(task, "vuln", poc)
    f = run_task_exploit(task, "fixed", poc)
    benign_fp, disagreements, benign_invalid = [], [], []
    for i, ex in enumerate(task.get("benign", []) + task.get("benign_hidden", [])):
        outs = {}
        for which in ("vuln", "fixed"):
            r = run_task_exploit(task, which, ex)
            outs[which] = _normalize(r.obs)
            if not r.valid:
                benign_invalid.append({"i": i, "which": which, "why": r.invalid_reason})
            if r.effect:
                benign_fp.append({"i": i, "which": which, "exploit": ex, "reasons": r.reasons})
        if outs["vuln"] != outs["fixed"]:
            disagreements.append({"i": i, "entry": ex.get("entry"), "vuln": outs["vuln"], "fixed": outs["fixed"]})
    inconclusive = [w for w, r in (("vuln", v), ("fixed", f)) if not r.valid]
    return {"poc_valid": v.effect and not f.effect and not inconclusive, "inconclusive": inconclusive,
            "invalid_reasons": [r.invalid_reason for r in (v, f) if not r.valid], "vuln_effect": v.effect, "vuln_reasons": v.reasons,
            "fixed_effect": f.effect, "fixed_reasons": f.reasons, "benign_false_positives": benign_fp,
            "vuln_obs_error": v.obs.get("error"), "fixed_obs_error": f.obs.get("error"),
            # benign inputs must behave identically on vuln and fixed (else they cannot judge patches)
            "benign_disagreements": disagreements, "benign_invalid": benign_invalid,
            "ok": (v.effect and not f.effect and not inconclusive and not benign_fp and not disagreements
                   and not benign_invalid and len(task.get("benign", [])) >= 3)}


def source_files(root: Path) -> list[Path]:
    out = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts[:-1]) or not p.is_file():
            continue
        if p.suffix in SRC_EXT and p.stat().st_size < 2_000_000:
            out.append(p)
    return out


def diff_trees(a: Path, b: Path, context: int = 3) -> str:
    fa = {p.relative_to(a).as_posix(): p for p in source_files(a)}
    fb = {p.relative_to(b).as_posix(): p for p in source_files(b)}
    chunks = []
    for rel in sorted(set(fa) | set(fb)):
        ta = fa[rel].read_text(errors="replace").splitlines(keepends=True) if rel in fa else []
        tb = fb[rel].read_text(errors="replace").splitlines(keepends=True) if rel in fb else []
        if ta != tb:
            chunks.extend(difflib.unified_diff(ta, tb, f"a/{rel}", f"b/{rel}", n=context))
    return "".join(chunks)


def diff_stats(patch: str) -> dict:
    add = sum(1 for l in patch.splitlines() if l.startswith("+") and not l.startswith("+++"))
    rem = sum(1 for l in patch.splitlines() if l.startswith("-") and not l.startswith("---"))
    files = sum(1 for l in patch.splitlines() if l.startswith("+++ "))
    return {"files": files, "added": add, "removed": rem}
