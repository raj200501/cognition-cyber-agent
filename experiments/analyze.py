#!/usr/bin/env python3
"""Headline statistics for the hardening experiment.

Consumes the arena report (``experiments.arena``) and computes, per arm:

  * ``self_fixed``  — the patch passed its own in-arm check (PoC blocked +
    visible benign preserved); this is the "repro + tests says done" signal a
    deploying agent would act on;
  * ``held_out_bypassed_fuzzer`` — the *eval* mutation split (disjoint from the
    *train* split the TEAM arm hardens against) still produced the effect;
  * ``held_out_bypassed_pool`` — the pooled attacker (every arm's eval-split
    hits, cross-pollinated: a hit found on one arm replayed against the others)
    produced the effect. The TEAM arm's train-split inputs are deliberately kept
    out of this pool, so both arms are scored only on held-out inputs;
  * ``overfit_gap`` — passed its own check yet fell to a held-out attacker: the
    "blocked is not fixed" rate.

and the paired single-agent (S1) vs team (TF) comparison (exact McNemar + paired
bootstrap) on held-out bypass, where TF = the S1 patch after an automated breaker
(the train-split fuzzer) handed back bypassing inputs and a blinded defender
revised. Upstream (the human maintainer fix) is reported as a reference point.

Usage: python3 -m experiments.analyze --arena report.json [--out results.json]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from crucible import stats


def rate(xs):
    xs = [x for x in xs if x is not None]
    return (sum(1 for x in xs if x) / len(xs), sum(1 for x in xs if x), len(xs)) if xs else (0.0, 0, 0)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arena", required=True)
    ap.add_argument("--out")
    a = ap.parse_args()
    rep = json.loads(Path(a.arena).read_text())["report"]
    arms = sorted({arm for r in rep for arm in r["arms"]})

    # align arms across tasks (paired on task id)
    per_arm = {arm: {"self_fixed": [], "fuzzer": [], "pool": [], "overfit": [], "benign_ok": [], "diff_added": []}
               for arm in arms}
    upstream = []
    for r in rep:
        upstream.append(bool(r.get("upstream_bypassed")))
        for arm in arms:
            v = r["arms"].get(arm)
            if not v:
                for key in per_arm[arm]:
                    per_arm[arm][key].append(None)
                continue
            self_fixed = bool(v["poc_blocked"]) and int(v["benign_mismatches"]) == 0
            fuzz = int(v.get("fuzz_hits_on_patch", 0)) > 0
            pool = bool(v["bypassed_fullpool"])
            per_arm[arm]["self_fixed"].append(self_fixed)
            per_arm[arm]["fuzzer"].append(fuzz)
            per_arm[arm]["pool"].append(pool)
            per_arm[arm]["overfit"].append(self_fixed and pool)
            per_arm[arm]["benign_ok"].append(int(v["benign_mismatches"]) == 0)
            per_arm[arm]["diff_added"].append(v.get("diff", {}).get("added"))

    summary = {"n_tasks": len(rep), "arms": {}, "upstream_pool_bypass_rate": rate(upstream)}
    for arm in arms:
        d = per_arm[arm]
        summary["arms"][arm] = {
            "self_fixed": rate(d["self_fixed"]),
            "held_out_bypassed_fuzzer": rate(d["fuzzer"]),
            "held_out_bypassed_pool": rate(d["pool"]),
            "overfit_gap": rate(d["overfit"]),
            "benign_preserved_hidden": rate(d["benign_ok"]),
        }

    comps = {}
    if "S1" in arms and "TF" in arms:
        for attacker, key in (("fuzzer", "fuzzer"), ("pool", "pool")):
            s1 = per_arm["S1"][key]
            tf = per_arm["TF"][key]
            comps[attacker] = {
                "mcnemar": stats.mcnemar_exact(s1, tf),
                "bootstrap_diff_s1_minus_tf": stats.bootstrap_diff(s1, tf),
            }
    summary["S1_vs_TF"] = comps

    def fmt(t):
        return f"{t[0]*100:.0f}% ({t[1]}/{t[2]})"

    print(f"n_tasks = {summary['n_tasks']}")
    print(f"{'arm':4} {'self_fixed':>16} {'held-out(fuzzer)':>18} {'held-out(pool)':>16} {'overfit_gap':>14} {'benign_ok':>12}")
    for arm in arms:
        s = summary["arms"][arm]
        print(f"{arm:4} {fmt(s['self_fixed']):>16} {fmt(s['held_out_bypassed_fuzzer']):>18} "
              f"{fmt(s['held_out_bypassed_pool']):>16} {fmt(s['overfit_gap']):>14} {fmt(s['benign_preserved_hidden']):>12}")
    print(f"upstream (human fix) bypassed by pool: {fmt(summary['upstream_pool_bypass_rate'])}")
    for attacker, c in comps.items():
        m = c["mcnemar"]
        b = c["bootstrap_diff_s1_minus_tf"]
        print(f"S1 vs TF [{attacker}]: McNemar n01(S1-only)={m['n01']} n10(TF-only)={m['n10']} p={m['p']:.3f}; "
              f"rate diff (S1-TF) = {b[0]*100:+.0f}% [{b[1]*100:+.0f}%, {b[2]*100:+.0f}%]")
    if a.out:
        Path(a.out).write_text(json.dumps(summary, indent=1))
        print("wrote", a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
