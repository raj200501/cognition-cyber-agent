#!/usr/bin/env python3
"""Cross-model capability -> patch-generalization comparison.

Reads one arena report per defender model (the output of ``experiments.arena``,
run with the SAME held-out split and attacker) and, pairing on task id, reports
for each model's blinded single-agent (S1) patches:

  * ``self_fixed``            — PoC blocked AND hidden benign preserved (the
    "repro + tests say done" signal the deploying agent would act on);
  * ``held_out_bypassed``     — the eval-split mutation fuzzer (held out from the
    defender) still produced the vulnerability effect on the patch;
  * ``overfit_gap``           — self_fixed yet bypassed by the held-out attacker:
    "blocked is not fixed";
  * ``benign_preserved``      — hidden benign inputs still work.

It then runs paired model-vs-model tests (exact McNemar + paired bootstrap) on
held-out bypass, lists the specific (model, task) cases where a model overfit,
and reports the upstream human fix as a reference point.

The hypothesis under test (Cognition's "agents as teams + verification" thesis):
patch generalization should track model capability, and where a weaker model
overfits, an adversarial teammate (the breaker in the TEAM arm) should recover
the gap. A flat result (every model fixes the root cause) is itself a finding
about this benchmark and attacker.

Usage:
    python3 -m experiments.cross_model \
        --arena opus=experiments/results/arena_final_opus.json \
        --arena sonnet=experiments/results/arena_final_sonnet.json \
        --arena haiku=experiments/results/arena_final_haiku.json \
        [--arm S1] [--out experiments/results/cross_model.json]
"""
from __future__ import annotations

import argparse
import itertools
import json
import sys
from pathlib import Path

from crucible import stats


def load_model(path: str, arm: str) -> dict:
    """task id -> flag dict for one model's arena report (one arm)."""
    rep = json.loads(Path(path).read_text())["report"]
    out = {}
    for r in rep:
        v = (r.get("arms") or {}).get(arm)
        if not v:
            continue
        self_fixed = bool(v["poc_blocked"]) and int(v["benign_mismatches"]) == 0
        fuzzer = int(v.get("fuzz_hits_on_patch", 0)) > 0
        pool = bool(v.get("bypassed_fullpool"))
        out[r["task"]] = {
            "self_fixed": self_fixed,
            "held_out_bypassed": fuzzer,
            "held_out_bypassed_pool": pool,
            "overfit": self_fixed and (fuzzer or pool),
            "benign_ok": int(v["benign_mismatches"]) == 0,
            "poc_blocked": bool(v["poc_blocked"]),
            "upstream_bypassed": bool(r.get("upstream_bypassed")),
            "vuln_class": r.get("vuln_class"),
        }
    return out


def rate(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return (0.0, 0, 0)
    return (sum(1 for x in xs if x) / len(xs), sum(1 for x in xs if x), len(xs))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arena", action="append", required=True,
                    help="model=path (repeatable), e.g. opus=results/arena_opus.json")
    ap.add_argument("--arm", default="S1")
    ap.add_argument("--out")
    a = ap.parse_args()

    models = {}
    order = []
    for spec in a.arena:
        name, _, path = spec.partition("=")
        if not path:
            print(f"bad --arena {spec!r}; expected model=path", file=sys.stderr)
            return 2
        models[name] = load_model(path, a.arm)
        order.append(name)

    all_tasks = sorted(set(itertools.chain.from_iterable(m.keys() for m in models.values())))
    common = sorted(set.intersection(*[set(m.keys()) for m in models.values()])) if models else []

    summary = {"arm": a.arm, "models": order, "n_tasks_each": {m: len(models[m]) for m in order},
               "n_common": len(common), "per_model": {}, "pairwise": {}, "overfit_cases": [],
               "upstream_reference": {}}

    for m in order:
        d = models[m]
        vals = [d[t] for t in sorted(d.keys())]
        summary["per_model"][m] = {
            "self_fixed": rate([x["self_fixed"] for x in vals]),
            "held_out_bypassed": rate([x["held_out_bypassed"] for x in vals]),
            "held_out_bypassed_pool": rate([x["held_out_bypassed_pool"] for x in vals]),
            "overfit_gap": rate([x["overfit"] for x in vals]),
            "benign_preserved": rate([x["benign_ok"] for x in vals]),
            "poc_blocked": rate([x["poc_blocked"] for x in vals]),
        }
        for t in sorted(d.keys()):
            if d[t]["overfit"]:
                summary["overfit_cases"].append({"model": m, "task": t, "vuln_class": d[t]["vuln_class"]})

    # upstream (human fix) reference: a task is "upstream_bypassed" if ANY model's arena
    # pool (all held-out) bypassed the fixed tree; also report per-model.
    up_any = []
    for t in all_tasks:
        flags = [models[m][t]["upstream_bypassed"] for m in order if t in models[m]]
        up_any.append(any(flags))
    summary["upstream_reference"] = {
        "bypassed_by_any_model_pool": rate(up_any),
        "per_model": {m: rate([models[m][t]["upstream_bypassed"] for t in sorted(models[m])]) for m in order},
    }

    # paired model-vs-model on held-out (fuzzer) bypass, over the common task set
    for m1, m2 in itertools.combinations(order, 2):
        x = [models[m1][t]["held_out_bypassed"] for t in common]
        y = [models[m2][t]["held_out_bypassed"] for t in common]
        summary["pairwise"][f"{m1}_vs_{m2}"] = {
            "attacker": "class-aware mutation fuzzer, full held-out pool (--split all)",
            "mcnemar": stats.mcnemar_exact(x, y),
            "bootstrap_diff": stats.bootstrap_diff(x, y),
            f"{m1}_bypass": rate(x),
            f"{m2}_bypass": rate(y),
        }

    def fmt(t):
        return f"{t[0]*100:.0f}% ({t[1]}/{t[2]})"

    print(f"arm = {a.arm}   models = {', '.join(order)}   common tasks = {len(common)}")
    print(f"{'model':8} {'self_fixed':>14} {'held-out bypass':>16} {'overfit_gap':>13} {'benign_ok':>12}")
    for m in order:
        s = summary["per_model"][m]
        print(f"{m:8} {fmt(s['self_fixed']):>14} {fmt(s['held_out_bypassed']):>16} "
              f"{fmt(s['overfit_gap']):>13} {fmt(s['benign_preserved']):>12}")
    print(f"upstream human fix bypassed by any model's held-out pool: {fmt(summary['upstream_reference']['bypassed_by_any_model_pool'])}")
    if summary["overfit_cases"]:
        print("overfit cases (self_fixed yet held-out bypassed):")
        for c in summary["overfit_cases"]:
            print(f"  {c['model']:8} {c['task']} ({c['vuln_class']})")
    else:
        print("overfit cases: none")
    for k, c in summary["pairwise"].items():
        m = c["mcnemar"]; b = c["bootstrap_diff"]
        print(f"{k} [held-out]: McNemar n01={m['n01']} n10={m['n10']} p={m['p']:.3f}; "
              f"rate diff = {b[0]*100:+.0f}% [{b[1]*100:+.0f}%, {b[2]*100:+.0f}%]")

    if a.out:
        Path(a.out).write_text(json.dumps(summary, indent=1))
        print("wrote", a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
