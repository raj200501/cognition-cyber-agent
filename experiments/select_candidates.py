"""Select a stratified, contamination-resistant candidate set for task building.

Input: the data-scout JSON (OSV/GHSA npm + PyPI advisories published >= 2026-07-01,
with registry-verified vulnerable/fixed version pairs and source diffs).
Filters: fix released after the model cutoff (2026-07-01), pure JS/Python,
small focused fix, no native code, fix not in a dependency, one package once.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

QUOTA = {
    ("path_traversal", "npm"): 5, ("path_traversal", "PyPI"): 3,
    ("prototype_pollution", "npm"): 6,
    ("xss_sanitizer", "npm"): 4, ("xss_sanitizer", "PyPI"): 2,
    ("ssrf", "npm"): 3, ("ssrf", "PyPI"): 2,
    ("redos", "npm"): 3, ("redos", "PyPI"): 2,
    ("command_injection", "npm"): 2, ("command_injection", "PyPI"): 2,
    ("code_injection", "npm"): 2, ("code_injection", "PyPI"): 2,
    ("zip_slip", "npm"): 2, ("zip_slip", "PyPI"): 1,
    ("open_redirect", "npm"): 2,
    ("unsafe_deserialization", "npm"): 1, ("unsafe_deserialization", "PyPI"): 1,
    ("header_injection", "npm"): 1,
}

KEEP = ["ghsa_id", "osv_id", "cve_id", "ecosystem", "package", "vulnerable_version", "fixed_version", "class",
        "cwe_ids", "published", "summary", "severity", "fix_commits", "advisory_url", "diff_primary_lines",
        "fixed_release_date"]


def eligible(x: dict) -> bool:
    return (x.get("passes_all") and not x.get("fix_released_before_cutoff") and not x.get("heavy_hint")
            and not x.get("infra_hint") and not x.get("native_code_bytes") and not x.get("binaries")
            and not x.get("possible_fix_in_dependency") and not x.get("prerelease_pair")
            and x.get("fixed_version_exact_in_registry") and not x.get("diff_minified_files")
            and 2 <= (x.get("diff_primary_lines") or 0) <= 120
            and (x.get("vuln_unpacked_size") or 0) < 3_000_000
            and (x.get("fixed_release_date") or "") >= "2026-07-01")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scout_json")
    ap.add_argument("--out", default="bench/candidates/selected.json")
    ap.add_argument("--scale", type=float, default=1.0)
    a = ap.parse_args()
    data = json.loads(Path(a.scout_json).read_text())
    pool = sorted((x for x in data if eligible(x)), key=lambda x: -(x.get("score") or 0))
    used_pkgs, used_ids, picked = set(), set(), []
    for (cls, eco), q in QUOTA.items():
        n = max(1, round(q * a.scale))
        for x in pool:
            if n == 0:
                break
            if x["class"] != cls or x["ecosystem"] != eco or x["package"] in used_pkgs or x["ghsa_id"] in used_ids:
                continue
            used_pkgs.add(x["package"])
            used_ids.add(x["ghsa_id"])
            picked.append({"id": x["ghsa_id"], **{k: x.get(k) for k in KEEP}})
            n -= 1
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(picked, indent=1) + "\n")
    print(f"eligible={len(pool)} picked={len(picked)} -> {a.out}")
    for p in picked:
        print(f"  {p['id']:22} {p['ecosystem']:5} {p['class']:22} {p['package']}@{p['vulnerable_version']}->{p['fixed_version']} "
              f"(+{p['diff_primary_lines']} lines, pub {p['published'][:10]})")


if __name__ == "__main__":
    main()
