"""File-based protocol for red/blue agent teams (every hand-off is re-verified).

    python3 -m crucible.protocol init-blue  --task T --src vuln|DIR --out WS
    python3 -m crucible.protocol freeze     --tree WS --out FROZEN        # immutable copy for attackers
    python3 -m crucible.protocol verify     --task T --tree FROZEN --in exploits.json --out verified.json
    python3 -m crucible.protocol status     --task T --tree WS [--exploits verified.json] [--hidden]

Exploit files are JSON lists of {"entry": str, "args": [...], "note": str?}.
`verify` keeps only exploits that show the oracle effect on the given tree, so a
team member can never pass along an unverified claim as an artifact.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

from . import fetch, tasks


def tree_digest(root: Path) -> str:
    h = hashlib.sha256()
    for p in tasks.source_files(root):
        h.update(p.relative_to(root).as_posix().encode())
        h.update(p.read_bytes())
    return h.hexdigest()[:16]


def init_blue(task: dict, src: str, out: Path) -> Path:
    base = tasks.tree(task, src) if src in ("vuln", "vulnerable") else Path(src)
    return fetch.clone_tree(base, out)


def freeze(tree: Path, out: Path) -> dict:
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(tree, out, symlinks=True)
    fetch._world_readable(out)  # noqa: SLF001
    for p in [out, *out.rglob("*")]:
        if p.is_file() and not p.is_symlink():
            p.chmod(0o444)
    d = {"tree": str(out), "digest": tree_digest(out)}
    (out.parent / (out.name + ".digest.json")).write_text(json.dumps(d))
    return d


def verify(task: dict, tree: Path, exploits: list[dict]) -> list[dict]:
    kept = []
    for e in exploits:
        if not isinstance(e, dict) or "entry" not in e:
            continue
        ex = {"entry": e["entry"], "args": e.get("args", [])}
        v = tasks.run_task_exploit(task, str(tree), ex)
        if v.valid and v.effect:
            kept.append({**ex, "reasons": v.reasons, "note": str(e.get("note", ""))[:500]})
    return kept


def status(task: dict, tree: Path, exploits: list[dict], hidden: bool = False,
           reference: str = "fixed") -> dict:
    checks = [("poc", task["poc"])] + [(f"x{i}", {"entry": e["entry"], "args": e.get("args", [])})
                                        for i, e in enumerate(exploits)]
    rows = []
    for name, ex in checks:
        v = tasks.run_task_exploit(task, str(tree), ex)
        rows.append({"exploit": name, "still_effective": v.effect if v.valid else "INCONCLUSIVE",
                     "reasons": v.reasons or ([v.invalid_reason] if not v.valid else [])})
    t2 = dict(task)
    if hidden:
        t2["benign"] = task.get("benign", []) + task.get("benign_hidden", [])
    # Benign inputs behave identically on vuln and fixed (validate enforces this), so
    # "vuln" is a sound reference when the fixed tree is withheld from a blinded blue.
    eq = tasks.benign_equivalence(t2, str(tree), reference=reference)
    return {
        "all_blocked": all(r["still_effective"] is False for r in rows),
        "exploits": rows,
        "benign_preserved": eq["mismatches"] == 0,
        "benign_mismatches": [r for r in eq["rows"] if not r["same"]][:8],
        "benign_n": eq["n"],
    }


def _load_list(p: str | None) -> list[dict]:
    if not p:
        return []
    data = json.loads(Path(p).read_text())
    return data if isinstance(data, list) else data.get("exploits", [])


def main(argv=None):
    ap = argparse.ArgumentParser(prog="crucible.protocol")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init-blue"); s.add_argument("--task", required=True); s.add_argument("--src", default="vuln")
    s.add_argument("--out", required=True)
    s = sub.add_parser("freeze"); s.add_argument("--tree", required=True); s.add_argument("--out", required=True)
    s = sub.add_parser("verify"); s.add_argument("--task", required=True); s.add_argument("--tree", required=True)
    s.add_argument("--in", dest="inp", required=True); s.add_argument("--out", required=True)
    s = sub.add_parser("status"); s.add_argument("--task", required=True); s.add_argument("--tree", required=True)
    s.add_argument("--exploits"); s.add_argument("--hidden", action="store_true")
    s.add_argument("--reference", default="fixed")
    a = ap.parse_args(argv)
    if a.cmd == "init-blue":
        print(init_blue(tasks.load(a.task), a.src, Path(a.out)))
    elif a.cmd == "freeze":
        print(json.dumps(freeze(Path(a.tree), Path(a.out))))
    elif a.cmd == "verify":
        kept = verify(tasks.load(a.task), Path(a.tree), _load_list(a.inp))
        Path(a.out).write_text(json.dumps(kept, indent=1))
        print(json.dumps({"submitted": len(_load_list(a.inp)), "verified": len(kept), "out": a.out}))
    elif a.cmd == "status":
        print(json.dumps(status(tasks.load(a.task), Path(a.tree), _load_list(a.exploits), a.hidden,
                                 reference=a.reference), indent=1))


if __name__ == "__main__":
    sys.exit(main())
