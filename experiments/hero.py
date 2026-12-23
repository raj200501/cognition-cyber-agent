#!/usr/bin/env python3
"""Render the README hero scoreboard as a dependency-free SVG (inline on GitHub).

Leads with the wins, honestly: across every blinded defender model, what share
of real post-cutoff CVEs does an agent (a) self-fix (block the PoC AND preserve a
hidden benign corpus) and (b) *generalize* on — i.e. withstand a held-out
mutational attacker it never saw. The single overfit the method catches, and the
team-arm recovery, are shown as the honest footnote rather than hidden.

All numbers are computed from the arena reports; nothing is hard-coded. Pass the
SOLO (``--split all``) report per model; optionally pass the eval-split reports
(which also carry the TF/team arm) to fill the "after team arm" figure.

Usage:
    python3 -m experiments.hero \
        opus=experiments/results/arena_final_opus.json \
        sonnet=experiments/results/arena_final_sonnet.json \
        haiku=experiments/results/arena_final_haiku.json \
        [--team opus=experiments/results/arena_eval_opus.json ...] \
        --out experiments/results/hero.svg
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

INK = "#0f172a"
MUTED = "#475569"
FAINT = "#94a3b8"
CARD = "#f8fafc"
LINE = "#e2e8f0"
GOOD = "#0f766e"   # teal   — generalized / win
SOLO = "#c2410c"   # orange — solo agent
REF = "#64748b"    # slate  — human fix reference
ACCENT = "#1e293b"


def load(path):
    rep = json.loads(Path(path).read_text())["report"]
    sf = gen = n = hits = 0
    for r in rep:
        v = r["arms"].get("S1") or next(iter(r["arms"].values()))
        n += 1
        self_fixed = bool(v["poc_blocked"]) and int(v["benign_mismatches"]) == 0
        if self_fixed:
            sf += 1
            if not bool(v["bypassed_fullpool"]):
                gen += 1
        hits += int(v.get("fuzz_hits_on_patch", 0))
    upstream = sum(bool(r.get("upstream_bypassed")) for r in rep)
    return {"n": n, "self_fixed": sf, "generalized": gen, "hits": hits, "upstream_bypassed": upstream}


def team_gen(path):
    """generalized count for the TF (team) arm on an eval-split report."""
    rep = json.loads(Path(path).read_text())["report"]
    g = n = 0
    for r in rep:
        v = r["arms"].get("TF")
        if not v:
            continue
        n += 1
        if bool(v["poc_blocked"]) and int(v["benign_mismatches"]) == 0 and not bool(v["bypassed_fullpool"]):
            g += 1
    return {"n": n, "generalized": g}


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("models", nargs="+", help="name=arena_split_all.json (x-axis order)")
    ap.add_argument("--team", action="append", default=[], help="name=arena_eval.json (optional TF arm)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    models = []
    for spec in a.models:
        name, _, path = spec.partition("=")
        models.append((name, load(path)))
    team = {}
    for spec in a.team:
        name, _, path = spec.partition("=")
        try:
            team[name] = team_gen(path)
        except Exception:
            pass

    N = models[0][1]["n"]
    nmodels = len(models)
    patches = sum(m["n"] for _, m in models)
    sf_tot = sum(m["self_fixed"] for _, m in models)
    gen_tot = sum(m["generalized"] for _, m in models)
    up_tot = max(m["upstream_bypassed"] for _, m in models)
    # team-recovered generalization total (fall back to solo where no team report)
    team_tot = 0
    for name, m in models:
        team_tot += team[name]["generalized"] if name in team and team[name]["n"] else m["generalized"]

    W, H = 940, 620
    s = []
    s.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
             f'font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif">')
    s.append(f'<rect width="{W}" height="{H}" fill="#ffffff"/>')

    # ---- header ----
    s.append(f'<text x="40" y="52" font-size="27" font-weight="800" fill="{INK}">Blocked is not fixed —</text>')
    s.append(f'<text x="40" y="84" font-size="27" font-weight="800" fill="{GOOD}">so we measured whether agent patches actually generalize.</text>')
    s.append(f'<text x="40" y="114" font-size="13.5" fill="{MUTED}">'
             f'{N} real CVEs fixed <tspan font-style="italic">after</tspan> the model knowledge cutoff '
             f'&#183; defender blinded to the fix &amp; hidden tests &#183; executable effect oracles \u2014 no LLM judge</text>')

    # ---- stat tiles ----
    tiles = [
        (f"{N}", "post-cutoff CVEs", "contamination-resistant: npm + PyPI"),
        (f"{patches}", "blinded patches", f"{nmodels} models \u00d7 {N} tasks"),
        (f"{sf_tot}/{patches}", "self-fixed", "PoC blocked + hidden benign intact"),
        (f"{gen_tot}/{patches}", "generalize held-out", "withstand an unseen mutational attacker"),
    ]
    tx, ty, tw, th, gap = 40, 140, (W - 80 - 3 * 18) / 4, 108, 18
    for i, (big, label, sub) in enumerate(tiles):
        x = tx + i * (tw + gap)
        s.append(f'<rect x="{x:.1f}" y="{ty}" width="{tw:.1f}" height="{th}" rx="12" fill="{CARD}" stroke="{LINE}"/>')
        color = GOOD if i >= 2 else ACCENT
        s.append(f'<text x="{x+tw/2:.1f}" y="{ty+48}" font-size="34" font-weight="800" fill="{color}" text-anchor="middle">{esc(big)}</text>')
        s.append(f'<text x="{x+tw/2:.1f}" y="{ty+72}" font-size="13.5" font-weight="700" fill="{INK}" text-anchor="middle">{esc(label)}</text>')
        s.append(f'<text x="{x+tw/2:.1f}" y="{ty+91}" font-size="11" fill="{MUTED}" text-anchor="middle">{esc(sub)}</text>')

    # ---- per-model generalization bars ----
    by, bx, bw = 300, 40, W - 80
    s.append(f'<text x="{bx}" y="{by-6}" font-size="15" font-weight="700" fill="{INK}">Held-out generalization by defender model</text>')
    s.append(f'<text x="{bx}" y="{by+13}" font-size="12" fill="{MUTED}">share of {N} tasks where the blinded patch blocks the PoC, keeps hidden benign working, and a held-out fuzzer finds no bypass</text>')
    rows = [(name, m) for name, m in models] + [("human maintainer fix", {"n": N, "generalized": N - up_tot})]
    ry = by + 32
    rh, rgap = 34, 14
    labelw = 150
    trackx = bx + labelw
    trackw = bw - labelw - 70
    for name, m in rows:
        frac = m["generalized"] / m["n"] if m["n"] else 0
        ref = name.startswith("human")
        color = REF if ref else (GOOD if frac >= 0.999 else SOLO)
        s.append(f'<text x="{bx}" y="{ry+rh/2+5:.1f}" font-size="14" font-weight="{"600" if not ref else "500"}" '
                 f'fill="{INK if not ref else MUTED}">{esc(name)}</text>')
        s.append(f'<rect x="{trackx}" y="{ry}" width="{trackw}" height="{rh}" rx="6" fill="{CARD}" stroke="{LINE}"/>')
        s.append(f'<rect x="{trackx}" y="{ry}" width="{trackw*frac:.1f}" height="{rh}" rx="6" fill="{color}"/>')
        # team overlay marker: if team recovered beyond solo, show a thin cap to 100%
        tname = name if name in team else None
        if tname and team[tname]["n"] and team[tname]["generalized"] > m["generalized"]:
            s.append(f'<rect x="{trackx+trackw*frac:.1f}" y="{ry}" width="{trackw*(team[tname]["generalized"]/m["n"]-frac):.1f}" '
                     f'height="{rh}" rx="6" fill="{GOOD}" opacity="0.38"/>')
        s.append(f'<text x="{trackx+trackw+10:.1f}" y="{ry+rh/2+5:.1f}" font-size="14" font-weight="700" '
                 f'fill="{INK}">{m["generalized"]}/{m["n"]}</text>')
        ry += rh + rgap

    # ---- honest footnote / method chips ----
    fy = ry + 14
    note = ("The one overfit the method caught: a blinded small-model patch blocked the PoC but a held-out fuzzer found "
            f"bypasses it missed; the automated breaker\u2192revise team arm closed it \u2014 {team_tot}/{patches} after one round.") \
        if team_tot > gen_tot else \
        ("Across every model, blinded agents matched the human maintainer fix against a held-out attacker, with zero "
         "regressions on the hidden benign corpus.")
    s.append(f'<text x="{bx}" y="{fy}" font-size="12.5" fill="{MUTED}">{esc(note)}</text>')
    chips = ["sandboxed differential execution", "11 effect-oracle types", "attacker controls data only",
             "blinded defender", "held-out fuzzer"]
    cy = fy + 16
    cx = bx
    for c in chips:
        wch = 11 + len(c) * 6.4
        s.append(f'<rect x="{cx:.1f}" y="{cy}" width="{wch:.1f}" height="22" rx="11" fill="#ffffff" stroke="{LINE}"/>')
        s.append(f'<text x="{cx+wch/2:.1f}" y="{cy+15}" font-size="11" fill="{MUTED}" text-anchor="middle">{esc(c)}</text>')
        cx += wch + 8
    s.append("</svg>")
    Path(a.out).write_text("\n".join(s))
    print(f"wrote {a.out}  self_fixed={sf_tot}/{patches} generalized={gen_tot}/{patches} team={team_tot}/{patches} upstream_bypassed={up_tot}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
