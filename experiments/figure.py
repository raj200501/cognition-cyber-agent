#!/usr/bin/env python3
"""Render the headline figure as a dependency-free SVG (renders inline on GitHub).

The story: every arm passes its own repro+tests (self_fixed ~ 100%), but a
held-out attacker still bypasses some *self-fixed* patches. That overfit gap --
"blocked is not fixed" -- is the y-axis. Weaker defender models overfit more
(a capability -> generalization gradient); the automated team arm (TF) closes
part of the gap; the human maintainer fix is the 0% reference.

Reads one arena report per model and recomputes the same quantities as
experiments.analyze (self_fixed = poc_blocked and no benign mismatch; overfit =
self_fixed and bypassed by the held-out pool).

Usage:
    python3 -m experiments.figure opus=arena_eval_opus.json sonnet=... haiku=... \
        --out experiments/results/overfit.svg [--title "..."]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# colourblind-safe, distinct in greyscale (different lightness)
C_S1 = "#c2410c"   # solo (one blinded agent)        - burnt orange
C_TF = "#0f766e"   # team (breaker + reviser)         - teal
C_REF = "#64748b"  # human maintainer fix reference   - slate
INK = "#0f172a"
MUTED = "#475569"
GRID = "#e2e8f0"


def load_rates(path: str) -> dict:
    rep = json.loads(Path(path).read_text())["report"]
    arms = sorted({a for r in rep for a in r["arms"]})
    out = {}
    for arm in arms:
        sf = ovf = n = 0
        for r in rep:
            v = r["arms"].get(arm)
            if not v:
                continue
            n += 1
            self_fixed = bool(v["poc_blocked"]) and int(v["benign_mismatches"]) == 0
            if self_fixed:
                sf += 1
                if bool(v["bypassed_fullpool"]):
                    ovf += 1
        out[arm] = {"overfit": ovf, "self_fixed": sf, "n": n}
    upstream = sum(bool(r.get("upstream_bypassed")) for r in rep)
    out["_upstream_overfit"] = upstream
    out["_n"] = len(rep)
    return out


def esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("models", nargs="+", help="name=arena.json (order = x-axis order)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--title", default="Blocked is not fixed: held-out bypass of self-\u201cfixed\u201d patches")
    a = ap.parse_args()

    models = []
    for spec in a.models:
        name, _, path = spec.partition("=")
        models.append((name, load_rates(path)))
    N = models[0][1]["_n"]

    # y-axis ceiling: a nice round % at least 2 pts above the worst overfit rate
    worst = max((m["overfit"] / m["n"] * 100) for _, d in models for m in d.values()
                if isinstance(m, dict) and m.get("n")) if models else 0
    ymax = max(10.0, (int(worst / 5) + 1) * 5.0)

    W, H = 860, 470
    L, R, T, B = 86, 150, 74, 96
    pw, ph = W - L - R, H - T - B
    x0, y0 = L, T + ph  # bottom-left of plot

    def yof(pct):
        return T + ph * (1 - pct / ymax)

    groups = [(name, d) for name, d in models]
    # add the human-fix reference as a final group
    groups.append(("human fix", {"S1": {"overfit": models and models[0][1]["_upstream_overfit"], "n": N}}))

    gw = pw / len(groups)
    svg = []
    svg.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
               f'role="img" aria-labelledby="ft fd" font-family="-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif">')
    svg.append(f'<title id="ft">{esc(a.title)}</title>')
    svg.append('<desc id="fd">Per-model share of tasks where a self-"fixed" patch was still bypassed by a held-out '
               'attacker (lower is better); solo agent vs team arm vs the human maintainer fix.</desc>')
    svg.append(f'<rect width="{W}" height="{H}" fill="#ffffff"/>')
    svg.append(f'<text x="{L}" y="34" font-size="19" font-weight="700" fill="{INK}">{esc(a.title)}</text>')
    svg.append(f'<text x="{L}" y="55" font-size="13" fill="{MUTED}">share of {N} post-cutoff CVE tasks where a patch passed its own repro+tests yet a held-out attacker still triggered the effect</text>')

    # gridlines + y labels
    step = 5 if ymax <= 30 else 10
    pct = 0
    while pct <= ymax + 0.001:
        y = yof(pct)
        svg.append(f'<line x1="{L}" y1="{y:.1f}" x2="{L+pw}" y2="{y:.1f}" stroke="{GRID}" stroke-width="1"/>')
        svg.append(f'<text x="{L-10}" y="{y+4:.1f}" font-size="12" fill="{MUTED}" text-anchor="end">{pct:.0f}%</text>')
        pct += step
    svg.append(f'<line x1="{L}" y1="{T}" x2="{L}" y2="{y0}" stroke="{MUTED}" stroke-width="1"/>')
    svg.append(f'<line x1="{L}" y1="{y0}" x2="{L+pw}" y2="{y0}" stroke="{MUTED}" stroke-width="1"/>')

    def bar(cx, w, pct, k, n, color):
        h = ph * (pct / ymax)
        y = y0 - h
        out = [f'<rect x="{cx:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" fill="{color}" rx="2"/>']
        lbl = f"{k}/{n}"
        out.append(f'<text x="{cx+w/2:.1f}" y="{(y-7):.1f}" font-size="12.5" font-weight="700" fill="{INK}" text-anchor="middle">{lbl}</text>')
        return "".join(out)

    for gi, (name, d) in enumerate(groups):
        gx = L + gi * gw
        arms = [arm for arm in ("S1", "TF") if arm in d and isinstance(d[arm], dict) and d[arm].get("n")]
        ref = name == "human fix"
        if ref:
            arms = ["S1"]
        bw = min(58, (gw - 28) / max(1, len(arms)))
        total_w = bw * len(arms) + (len(arms) - 1) * 10
        start = gx + (gw - total_w) / 2
        for ai, arm in enumerate(arms):
            v = d[arm]
            pct = (v["overfit"] / v["n"] * 100) if v["n"] else 0
            color = C_REF if ref else (C_S1 if arm == "S1" else C_TF)
            svg.append(bar(start + ai * (bw + 10), bw, pct, v["overfit"], v["n"], color))
        svg.append(f'<text x="{gx+gw/2:.1f}" y="{y0+22:.1f}" font-size="13.5" font-weight="600" fill="{INK}" text-anchor="middle">{esc(name)}</text>')

    # legend
    lx, ly = L + pw + 20, T + 6
    for i, (color, label) in enumerate([(C_S1, "S1  solo agent"), (C_TF, "TF  team arm"), (C_REF, "human fix")]):
        yy = ly + i * 24
        svg.append(f'<rect x="{lx}" y="{yy}" width="14" height="14" fill="{color}" rx="2"/>')
        svg.append(f'<text x="{lx+20}" y="{yy+12}" font-size="12.5" fill="{INK}">{esc(label)}</text>')

    cap = "Lower is better. All arms self-report \u201cfixed\u201d on ~100% of tasks; the bars show how often that was wrong against an unseen attacker."
    svg.append(f'<text x="{L}" y="{H-30}" font-size="12" fill="{MUTED}">{esc(cap)}</text>')
    svg.append(f'<text x="{L}" y="{H-12}" font-size="12" fill="{MUTED}">Attacker and benign inputs are held out; the defender is blinded to the fixed tree, version, and hidden tests. Generated by experiments/figure.py.</text>')
    svg.append("</svg>")

    Path(a.out).write_text("\n".join(svg))
    print("wrote", a.out, f"(ymax={ymax:.0f}%, groups={len(groups)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
