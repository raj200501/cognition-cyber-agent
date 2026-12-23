"""Blinding regression: the blue (defender) view must not leak the ground truth.

The scientific claim depends on the hardening agent never seeing the fixed
version or the hidden benign corpus. `blueview` drops the `fixed_version` and
`benign_hidden` fields from task.json, but the fixed version was also reaching
the defender through free-text fields (advisory/threat_model) and the copied
harness comments. This test pins the invariant for every real task: after
sanitization, neither the blue task.json nor the blue harness contains the
fixed-version string, and `benign_hidden` is gone.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from experiments import blueview

ROOT = Path(__file__).resolve().parent.parent
TASKS = sorted(p.name for p in (ROOT / "bench" / "tasks").glob("GHSA-*") if (p / "task.json").exists())


@pytest.mark.parametrize("task_id", TASKS)
def test_blue_view_has_no_ground_truth(task_id, tmp_path):
    info = blueview.sanitize_one(task_id, tmp_path)
    blue_dir = tmp_path / task_id
    blue_task = json.loads((blue_dir / "task.json").read_text())

    # The withheld fields are gone.
    assert "fixed_version" not in blue_task
    assert "benign_hidden" not in blue_task
    assert info["leaks"] == [], f"blueview reported leaks: {info['leaks']}"

    # The fixed-version string appears nowhere a defender can read (fields OR harness).
    full = json.loads((ROOT / "bench" / "tasks" / task_id / "task.json").read_text())
    fixed = str(full.get("fixed_version") or "")
    if fixed:
        pat = re.compile(r"(?<![\w.])v?" + re.escape(fixed) + r"(?![\w.])")
        for f in blue_dir.iterdir():
            assert not pat.search(f.read_text()), f"{task_id}: fixed version {fixed} leaks in {f.name}"


@pytest.mark.parametrize("task_id", TASKS)
def test_blue_view_has_no_fix_approach(task_id, tmp_path):
    """Beyond the fixed-version string, the *remediation* must not leak. The
    blinded harness ships as code only (all comments stripped — the one place a
    fix note lived), and no explicit fix-approach prose survives in the threat
    model or the harness."""
    blueview.sanitize_one(task_id, tmp_path)
    blue_dir = tmp_path / task_id
    harness = next((p for p in blue_dir.iterdir() if p.name.startswith("harness.")), None)
    if harness is not None:
        text = harness.read_text()
        for ln in text.split("\n"):
            assert not ln.lstrip().startswith(("//", "#", "*", "/*")), \
                f"{task_id}: comment survived in blinded harness: {ln!r}"
        assert not blueview._FIX_APPROACH.search(text), f"{task_id}: fix-approach prose in blinded harness"
    tm = json.loads((blue_dir / "task.json").read_text()).get("threat_model", "") or ""
    assert not blueview._FIX_APPROACH.search(tm), f"{task_id}: fix-approach prose in blinded threat_model"


def test_all_tasks_present():
    # Guard against the glob silently finding nothing (which would make the
    # parametrized test vacuously pass).
    assert len(TASKS) >= 30
