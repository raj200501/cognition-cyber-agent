"""Run untrusted code (package code driven by attacker-chosen *data*) in a sandbox.

Isolation layers (Linux, best effort, degrade loudly):
  1. fresh network namespace (`unshare -n`): no route to the internet, only a
     private loopback (brought up so SSRF canary listeners work);
  2. privileges dropped to nobody:nogroup before exec;
  3. rlimits (CPU seconds, file size, open files, core dumps; address space for
     non-V8 processes);
  4. wall-clock timeout that kills the whole process group.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
JAIL = HERE / "runners" / "jail.py"
NOBODY = 65534


@dataclass
class RunResult:
    returncode: int | None
    stdout: str
    stderr: str
    wall_ms: float
    timed_out: bool
    sandboxed: bool


def sandbox_available() -> bool:
    if os.geteuid() != 0 or shutil.which("unshare") is None:
        return False
    try:
        r = subprocess.run(["unshare", "-n", "--", "true"], capture_output=True, timeout=10)
        return r.returncode == 0
    except Exception:  # noqa: BLE001
        return False


_SANDBOX = None


def _sandbox_ok() -> bool:
    global _SANDBOX
    if _SANDBOX is None:
        _SANDBOX = sandbox_available()
        if not _SANDBOX and os.environ.get("CRUCIBLE_ALLOW_UNSANDBOXED") != "1":
            raise RuntimeError("sandbox unavailable (need root + unshare); set CRUCIBLE_ALLOW_UNSANDBOXED=1 to override")
    return _SANDBOX


def run(cmd: list[str], cwd: Path, timeout_s: float, *, cpu_s: int | None = None,
        mem_mb: int | None = 2048, env: dict | None = None, max_out: int = 200_000) -> RunResult:
    sandboxed = _sandbox_ok()
    limits = {"cpu_s": int(cpu_s or max(2, timeout_s * 2)), "mem_mb": mem_mb, "fsize_mb": 64, "nofile": 512}
    base_env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(cwd),
        "LANG": "C.UTF-8",
        "NODE_OPTIONS": "--max-old-space-size=1024",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
    }
    if env:
        base_env.update(env)
    if sandboxed:
        argv = ["unshare", "-n", "--", sys.executable, "-I", str(JAIL), json.dumps(limits), "--", *cmd]
    else:
        argv = list(cmd)
    t0 = time.perf_counter()
    p = subprocess.Popen(argv, cwd=cwd, env=base_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         start_new_session=True)
    timed_out = False
    try:
        out, err = p.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        # A grandchild that escaped the process group (its own setsid) can hold
        # the stdout/stderr pipe open after the group SIGKILL; a bare
        # communicate() would then block the harness forever. Bound the drain and
        # abandon the pipes if it does not finish promptly.
        try:
            out, err = p.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            out, err = b"", b"(sandbox: output abandoned after wall-clock kill)"
    wall = (time.perf_counter() - t0) * 1000
    return RunResult(p.returncode, out.decode("utf-8", "replace")[:max_out],
                     err.decode("utf-8", "replace")[:max_out], wall, timed_out, sandboxed)


def make_workdir(path: Path) -> Path:
    """World-writable private working dir for one sandboxed run."""
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    os.chmod(path, 0o777)
    return path
