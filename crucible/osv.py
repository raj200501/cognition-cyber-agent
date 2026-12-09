"""OSV / GHSA advisory helpers: pick the exact vulnerable + fixed versions.

Only data from api.osv.dev and the npm / PyPI registries is used.
"""

from __future__ import annotations

import json
import re
import urllib.request

from . import fetch

OSV = "https://api.osv.dev/v1"


def get(vuln_id: str) -> dict:
    with urllib.request.urlopen(f"{OSV}/vulns/{vuln_id}", timeout=60) as r:  # noqa: S310
        return json.loads(r.read())


_PRE = re.compile(r"[a-zA-Z]")


def _key(v: str):
    """Loose semver/PEP440-ish sort key for release versions."""
    parts = re.split(r"[.\-+]", v)
    out = []
    for p in parts:
        out.append((0, int(p), "") if p.isdigit() else (1, 0, p))
    return out


def _is_release(v: str) -> bool:
    return not _PRE.search(v.split("+")[0])


def registry_versions(ecosystem: str, name: str) -> list[str]:
    if ecosystem.lower() == "npm":
        vs = fetch.npm_versions(name)["versions"]
    else:
        url = f"https://pypi.org/pypi/{name}/json"
        with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310
            doc = json.loads(r.read())
        vs = [v for v, files in doc.get("releases", {}).items() if files]
    return sorted((v for v in vs if _is_release(v)), key=_key)


def _in_range(v: str, events: list[dict]) -> bool:
    """OSV SEMVER/ECOSYSTEM range evaluation (introduced/fixed/last_affected)."""
    affected = False
    for ev in sorted(events, key=lambda e: _key(next(iter(e.values()))) if next(iter(e.values())) != "0" else [(-1, 0, "")]):
        if "introduced" in ev:
            iv = ev["introduced"]
            if iv == "0" or _key(v) >= _key(iv):
                affected = True
        if "fixed" in ev and _key(v) >= _key(ev["fixed"]):
            affected = False
        if "last_affected" in ev and _key(v) > _key(ev["last_affected"]):
            affected = False
    return affected


def pick_versions(rec: dict, package: str | None = None) -> list[dict]:
    """For each affected package: (vulnerable_version, fixed_version) where the vulnerable
    version is the newest registry release still in range and below the fix."""
    out = []
    for aff in rec.get("affected", []):
        pkg = aff.get("package", {})
        eco = pkg.get("ecosystem", "")
        if eco not in ("npm", "PyPI") or (package and pkg.get("name") != package):
            continue
        name = pkg["name"]
        try:
            versions = registry_versions(eco, name)
        except Exception as e:  # noqa: BLE001
            out.append({"package": name, "ecosystem": eco, "error": f"registry: {e}"})
            continue
        for rng in aff.get("ranges", []):
            if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            events = rng.get("events", [])
            fixed = [e["fixed"] for e in events if "fixed" in e]
            for fx in fixed:
                below = [v for v in versions if _key(v) < _key(fx) and _in_range(v, events)]
                if not below or fx not in versions:
                    continue
                out.append({"package": name, "ecosystem": eco, "vulnerable_version": below[-1], "fixed_version": fx})
    return out


def summarize(rec: dict) -> dict:
    ds = rec.get("database_specific", {}) or {}
    return {
        "id": rec.get("id"), "aliases": rec.get("aliases", []), "published": rec.get("published"),
        "modified": rec.get("modified"), "summary": rec.get("summary"), "details": rec.get("details", "")[:6000],
        "cwe_ids": ds.get("cwe_ids", []), "severity": ds.get("severity"),
        "references": [r.get("url") for r in rec.get("references", [])][:20],
    }
