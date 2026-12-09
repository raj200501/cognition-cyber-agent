"""Generic effect-observing driver for PyPI packages (Python twin of js_runner.js).

    python3 -I py_runner.py <job.json>

The attacker controls only DATA (entry name + JSON args). A trusted harness
module exposes `entries(lib, ctx) -> dict[str, callable]` and optionally
`effect(result, ctx, obs) -> bool | dict`.
"""
import importlib
import importlib.util
import io
import json
import os
import socket
import sys
import threading
import time
import traceback

job = json.load(open(sys.argv[1]))
wd = job["workdir"]
obs = {
    "ok": False, "phase": "init", "error": None, "result": None, "elapsed_ms": None,
    "secret_leak": False, "rce_canary": False, "global_marker": False, "escape_writes": [],
    "listener_hits": 0, "crash": None, "custom": None, "stdout_tail": "", "proto_diff": [],
}


def flush():
    with open(job["out"], "w") as f:
        json.dump(obs, f)


def serialize(v, depth=0):
    if depth > 8:
        return "<depth>"
    if v is None or isinstance(v, (bool, int, float)):
        return v
    if isinstance(v, str):
        return v[:200000]
    if isinstance(v, (bytes, bytearray)):
        return {"__bytes_utf8": bytes(v[:200000]).decode("utf-8", "replace")}
    if isinstance(v, dict):
        return {str(k): serialize(x, depth + 1) for k, x in list(v.items())[:500]}
    if isinstance(v, (list, tuple, set, frozenset)):
        return [serialize(x, depth + 1) for x in list(v)[:1000]]
    if isinstance(v, BaseException):
        return {"__error": type(v).__name__, "message": str(v)[:500]}
    try:
        return {"__repr": repr(v)[:2000]}
    except Exception:  # noqa: BLE001
        return "<unrepr>"


def substitute(v, mapping):
    if isinstance(v, str):
        for k, r in mapping.items():
            v = v.replace(k, r)
        return v
    if isinstance(v, list):
        return [substitute(x, mapping) for x in v]
    if isinstance(v, dict):
        return {k: substitute(x, mapping) for k, x in v.items()}
    return v


def list_files(base):
    acc = {}
    for root, _dirs, files in os.walk(base):
        for fn in files:
            p = os.path.join(root, fn)
            try:
                st = os.lstat(p)
                acc[os.path.relpath(p, base)] = f"{st.st_mtime_ns}:{st.st_size}"
            except OSError:
                acc[os.path.relpath(p, base)] = "?"
    return acc


class Tee(io.TextIOBase):
    def __init__(self, orig):
        self.orig, self.buf = orig, []

    def write(self, s):
        self.buf.append(s)
        if sum(len(x) for x in self.buf) > 400000:
            self.buf = ["".join(self.buf)[-200000:]]
        return self.orig.write(s)

    def flush(self):
        self.orig.flush()


# --------------------------------------------------------------- canary listener
hits = {"n": 0}
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(16)
PORT = srv.getsockname()[1]


def serve():
    while True:
        try:
            c, _ = srv.accept()
        except OSError:
            return
        hits["n"] += 1
        try:
            c.settimeout(1)
            try:
                c.recv(4096)
            except OSError:
                pass
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\ncrucible-canary")
        finally:
            c.close()


threading.Thread(target=serve, daemon=True).start()


def main():
    for p in reversed(job.get("sys_path", [])):
        sys.path.insert(0, p)
    ctx = {
        "workdir": wd, "public_dir": os.path.join(wd, "public"), "upload_dir": os.path.join(wd, "public", "uploads"),
        "out_dir": os.path.join(wd, "out"), "tmp_dir": os.path.join(wd, "tmp"), "secret": job.get("secret"),
        "secret_path": os.path.join(wd, "secret.txt"), "listener_port": PORT,
        "listener_url": f"http://127.0.0.1:{PORT}/", "pkg_dir": job.get("package_dir"),
    }
    obs["phase"] = "load"
    lib = importlib.import_module(job["module"]) if job.get("module") else None
    spec = importlib.util.spec_from_file_location("crucible_harness", job["harness"])
    hmod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hmod)
    entries = hmod.entries(lib, ctx)
    fn = entries[job["entry"]]
    args = substitute(job.get("args", []), {"{{PORT}}": str(PORT), "{{WORKDIR}}": wd, "{{LISTENER}}": ctx["listener_url"]})
    before = list_files(wd)
    open(job["out"] + ".started", "w").write(str(time.time()))
    tee_out, tee_err = Tee(sys.stdout), Tee(sys.stderr)
    sys.stdout, sys.stderr = tee_out, tee_err
    obs["phase"] = "call"
    t0 = time.perf_counter()
    result = None
    try:
        result = fn(*args)
        obs["ok"] = True
    except BaseException as e:  # noqa: BLE001
        obs["error"] = {"name": type(e).__name__, "message": str(e)[:500], "tb": traceback.format_exc()[-1500:]}
    obs["elapsed_ms"] = (time.perf_counter() - t0) * 1000
    sys.stdout, sys.stderr = tee_out.orig, tee_err.orig
    obs["result"] = serialize(result)
    obs["phase"] = "done"
    time.sleep(job.get("settle_ms", 150) / 1000)
    obs["listener_hits"] = hits["n"]
    captured = "".join(tee_out.buf) + "".join(tee_err.buf)
    after = list_files(wd)
    allowed = job.get("allowed_write_prefixes") or ["public/uploads/", "out/", ".home/", "tmp/"]
    outbase = os.path.basename(job["out"])
    for rel, sig in after.items():
        if before.get(rel) == sig or rel.startswith(outbase) or rel == "job.json" or rel.startswith((".harness", ".pkg", ".dep")):
            continue
        if rel == "PWNED":
            obs["rce_canary"] = True
            continue
        if any(rel.startswith(a) for a in allowed):
            continue
        obs["escape_writes"].append(rel)
    import builtins
    obs["global_marker"] = bool(getattr(builtins, "__crucible_pwned", False))
    secret = job.get("secret") or ""
    ser = json.dumps(obs["result"])
    obs["secret_leak"] = bool(secret) and (secret in ser or secret in captured)
    obs["stdout_tail"] = captured[-2000:]
    if hasattr(hmod, "effect"):
        try:
            obs["custom"] = serialize(hmod.effect(result, ctx, obs))
        except Exception as e:  # noqa: BLE001
            obs["custom"] = {"error": str(e)[:500]}


try:
    main()
except BaseException as e:  # noqa: BLE001
    obs["error"] = obs["error"] or {"name": type(e).__name__, "message": str(e)[:500], "where": obs["phase"],
                                    "tb": traceback.format_exc()[-1500:]}
finally:
    flush()
    os._exit(0)
