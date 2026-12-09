"""End-to-end tests of the sandbox + effect oracles.

Synthetic harnesses check each oracle fires on a real effect and stays silent
otherwise; the lodash test checks the differential (vulnerable vs fixed)
validation on a real, long-public CVE (CVE-2019-10744) - harness validation only.
"""
import base64
import pickle
from pathlib import Path

import pytest

from crucible import execute, fetch

FIX = Path(__file__).resolve().parent / "fixtures"
EMPTY = FIX  # package dir is irrelevant for synthetic harnesses


def js(oracle, **kw):
    return {"ecosystem": "npm", "harness": str(FIX / "synthetic_harness.cjs"), "oracle": oracle, "load": "none", **kw}


def py(oracle, **kw):
    return {"ecosystem": "pypi", "harness": str(FIX / "synthetic_harness.py"), "oracle": oracle, **kw}


def test_secret_leak_js():
    t = js({"type": "path_traversal_read"})
    assert execute.run_exploit(t, EMPTY, {"entry": "naiveRead", "args": ["../secret.txt"]}).effect
    assert not execute.run_exploit(t, EMPTY, {"entry": "naiveRead", "args": ["index.html"]}).effect
    assert not execute.run_exploit(t, EMPTY, {"entry": "safeRead", "args": ["../secret.txt"]}).effect


def test_escape_write_js():
    t = js({"type": "path_traversal_write"})
    assert execute.run_exploit(t, EMPTY, {"entry": "naiveWrite", "args": ["../../escaped.txt", "x"]}).effect
    assert not execute.run_exploit(t, EMPTY, {"entry": "naiveWrite", "args": ["ok.txt", "x"]}).effect


def test_rce_canary_js():
    t = js({"type": "command_injection"})
    assert execute.run_exploit(t, EMPTY, {"entry": "naiveExec", "args": ["hi; touch PWNED"]}).effect
    assert not execute.run_exploit(t, EMPTY, {"entry": "naiveExec", "args": ["hi"]}).effect


def test_redos_js():
    t = js({"type": "redos", "threshold_ms": 1000, "max_input_bytes": 200})
    assert execute.run_exploit(t, EMPTY, {"entry": "badRegex", "args": ["a" * 40 + "!"]}, timeout_s=6).effect
    assert not execute.run_exploit(t, EMPTY, {"entry": "badRegex", "args": ["a" * 40]}, timeout_s=6).effect
    # oversized inputs are not accepted as DoS evidence
    assert not execute.run_exploit(t, EMPTY, {"entry": "badRegex", "args": ["a" * 400 + "!"]}, timeout_s=6).effect


def test_ssrf_js():
    t = js({"type": "ssrf"})
    assert execute.run_exploit(t, EMPTY, {"entry": "fetchUrl", "args": ["http://127.0.0.1:{{PORT}}/x"]}).effect
    v = execute.run_exploit(t, EMPTY, {"entry": "fetchUrl", "args": ["http://127.0.0.1:1/x"]})
    assert not v.effect


def test_xss_js():
    t = js({"type": "xss"})
    assert execute.run_exploit(t, EMPTY, {"entry": "echoHtml", "args": ["<img src=x onerror=alert(1)>"]}).effect
    assert not execute.run_exploit(t, EMPTY, {"entry": "echoHtml", "args": ["<b>hello</b>"]}).effect


def test_proto_js():
    t = js({"type": "prototype_pollution"})
    assert execute.run_exploit(t, EMPTY, {"entry": "pollute", "args": ["isAdmin", True]}).effect


def test_python_runner():
    assert execute.run_exploit(py({"type": "path_traversal_read"}), EMPTY,
                               {"entry": "naive_read", "args": ["../secret.txt"]}).effect

    class P:
        def __reduce__(self):
            return (open, ("PWNED", "w"))

    payload = base64.b64encode(pickle.dumps(P())).decode()
    assert execute.run_exploit(py({"type": "deserialization"}), EMPTY, {"entry": "unpickle", "args": [payload]}).effect
    assert execute.run_exploit(py({"type": "redos", "threshold_ms": 1000, "max_input_bytes": 200}), EMPTY,
                               {"entry": "bad_regex", "args": ["a" * 40 + "!"]}, timeout_s=6).effect
    assert execute.run_exploit(py({"type": "ssrf"}), EMPTY,
                               {"entry": "fetch", "args": ["http://127.0.0.1:{{PORT}}/"]}).effect


def test_sandbox_has_no_internet():
    t = js({"type": "ssrf"})
    v = execute.run_exploit(t, EMPTY, {"entry": "fetchUrl", "args": ["http://1.1.1.1/"]})
    assert "err" in str(v.obs.get("result"))


@pytest.mark.network
def test_lodash_differential():
    vuln = fetch.materialize("npm", "lodash", "4.17.11")
    fixed = fetch.materialize("npm", "lodash", "4.17.12")
    task = {"ecosystem": "npm", "harness": str(FIX / "lodash_harness.cjs"), "oracle": {"type": "prototype_pollution"}}
    poc = {"entry": "defaultsDeep", "args": [{}, {"constructor": {"prototype": {"polluted": "yes"}}}]}
    d = execute.differential(task, vuln, fixed, poc)
    assert d["valid"], d
    benign = {"entry": "defaultsDeep", "args": [{"a": 1}, {"b": {"c": 2}}]}
    assert not execute.run_exploit(task, vuln, benign).effect


def test_load_failure_is_inconclusive_not_blocked():
    t = js({"type": "path_traversal_read"})
    v = execute.run_exploit(t, EMPTY, {"entry": "noSuchEntry", "args": []})
    assert not v.valid and not v.effect and "never reached" in v.invalid_reason


def test_inaccessible_inputs_are_copied(tmp_path):
    # tmp_path parents are typically root-only (0700); the sandbox runs as nobody
    import shutil
    h = tmp_path / "h.cjs"
    shutil.copy(FIX / "synthetic_harness.cjs", h)
    t = {"ecosystem": "npm", "harness": str(h), "oracle": {"type": "path_traversal_read"}, "load": "none"}
    v = execute.run_exploit(t, tmp_path, {"entry": "naiveRead", "args": ["../secret.txt"]})
    assert v.valid and v.effect
