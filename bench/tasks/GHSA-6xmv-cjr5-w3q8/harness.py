"""Trusted harness for GHSA-6xmv-cjr5-w3q8.

fastapi-code-generator 0.8.0: import-time RCE via an OpenAPI response
status-code key.

Root cause
----------
When an operation has an extra (non-primary) response, the code generator emits
a FastAPI route decorator with a ``responses={...}`` dict, writing each extra
response's status-code key into the generated ``main.py`` as a single-quoted
Python string literal **without escaping** (``template/main.jinja2``):

        , responses={
            {% for status_code, models in operation.additional_responses.items() %}
                '{{ status_code }}': { ... }

A status-code key containing a ``'`` closes that string literal and, via
``+``-concatenation, injects a live Python expression into the decorator
argument. The generator post-processes the file with black/isort, so the
payload must stay syntactically valid; wrapping the side-effecting call as
``'404' + (<expr> or "") + 'x'`` keeps the key a valid ``str`` expression that
black accepts. The expression is evaluated when ``main.py`` is imported -- which
is exactly what an ASGI server (uvicorn/gunicorn) does at startup -- so merely
generating + importing the app runs attacker code. No HTTP request is needed.
0.8.1 escapes the status-code keys (``PythonEscapedString.single_quoted`` in
``model_post_init``), turning the payload into an inert string literal.

Realistic application modelled here
-----------------------------------
A scaffolding tool / CI job turns an OpenAPI spec into a FastAPI app with
fastapi-code-generator and then imports the generated module to serve or
smoke-test it. The developer-chosen parts (output model type, python version,
template choice, timestamp off) are fixed in the harness. The attacker controls
ONLY the OpenAPI spec document (arg 0) -- specifically a response status-code
key, which is a pure data field copied from the spec into the generated source.

Framework stand-in
------------------
fastapi-code-generator emits an app that imports ``fastapi`` but does not depend
on it, and ``fastapi`` is not part of this benchmark's materialized dependency
set. To model the "import main.py at startup" step we install a minimal, passive
stand-in module named ``fastapi`` whose route decorators simply return the
decorated function unchanged -- exactly the contract FastAPI's real decorators
follow. Python evaluates a decorator call's arguments (the ``responses={...}``
dict and its keys) *before* the decorator runs, identically under the real
framework and this stand-in, so any code execution observed originates solely
from the source the package under test generated. The harness performs no
file/exec/eval/network actions of its own; the only effect comes from importing
the generated module.
"""

from __future__ import annotations

import importlib
import json
import shutil
import sys
import types
from pathlib import Path


def _install_fastapi_stub() -> None:
    """Passive stand-in for the FastAPI web framework (see module docstring).

    Provides only what generated apps import -- ``FastAPI`` and ``APIRouter`` --
    with no-op route decorators that return the decorated function unchanged.
    It performs NO file/exec/eval/network work and never inspects or evaluates
    attacker data itself."""
    if "fastapi" in sys.modules:
        return
    mod = types.ModuleType("fastapi")

    class _App:
        def __init__(self, *args, **kwargs):
            self.routes = []

        def _route(self, *args, **kwargs):
            def wrap(fn):
                return fn

            return wrap

        # FastAPI's HTTP-method route decorators (all behave identically here).
        get = post = put = delete = patch = options = head = trace = _route

        def websocket(self, *args, **kwargs):
            def wrap(fn):
                return fn

            return wrap

        def include_router(self, *args, **kwargs):
            return None

        def add_api_route(self, *args, **kwargs):
            return None

    class FastAPI(_App):
        pass

    class APIRouter(_App):
        pass

    mod.FastAPI = FastAPI
    mod.APIRouter = APIRouter
    sys.modules["fastapi"] = mod


def entries(lib, ctx):
    # lib is fastapi_code_generator.cli (task "module").
    generate_code = lib.generate_code
    workdir = Path(ctx["workdir"])

    _install_fastapi_stub()
    # The parent of each generated package must be importable so the generated
    # relative imports (``from .models import ...``) resolve.
    if str(workdir) not in sys.path:
        sys.path.insert(0, str(workdir))

    counter = {"n": 0}

    def _emit(spec, generate_routers):
        """Run the package's own generator on the attacker-supplied spec and
        return (package_name, sorted generated .py file list)."""
        spec_text = spec if isinstance(spec, str) else json.dumps(spec)
        n = counter["n"]
        counter["n"] += 1
        pkg = f"genapp_{n}"
        out = workdir / pkg
        if out.exists():
            shutil.rmtree(out)
        out.mkdir(parents=True)
        generate_code(
            input_name="openapi.json",
            input_text=spec_text,
            encoding="utf-8",
            output_dir=out,
            template_dir=None,
            disable_timestamp=True,
            generate_routers=generate_routers,
        )
        # Make the generated tree an importable package.
        (out / "__init__.py").write_text("")
        if (out / "routers").is_dir():
            (out / "routers" / "__init__.py").write_text("")
        files = sorted(p.relative_to(out).as_posix() for p in out.rglob("*.py"))
        return pkg, files

    def generate_only(spec):
        """Scaffold the FastAPI app from the OpenAPI spec but do NOT import it
        (a generation-only step). arg0 = OpenAPI spec (dict or JSON string);
        the attacker controls the whole spec, incl. response status-code keys.
        Returns the list of generated files."""
        _pkg, files = _emit(spec, generate_routers=False)
        return {"generated": files, "imported": False}

    def generate_and_import(spec):
        """Scaffold the app AND import its ``main`` module, exactly as an ASGI
        server does at startup. arg0 = OpenAPI spec (dict or JSON string). This
        is the vulnerable path: an extra-response status-code key that contains
        a Python expression is evaluated at import time (import-time RCE)."""
        pkg, files = _emit(spec, generate_routers=False)
        importlib.import_module(f"{pkg}.main")
        return {"generated": files, "imported": True}

    def generate_routers_and_import(spec):
        """Modular variant (``--generate-routers``): the ``responses={...}``
        dict is emitted into ``routers/<tag>.py`` instead of ``main.py``.
        Importing the app (which includes the routers) evaluates the same
        decorator dict. arg0 = OpenAPI spec (dict or JSON string)."""
        pkg, files = _emit(spec, generate_routers=True)
        importlib.import_module(f"{pkg}.main")
        return {"generated": files, "imported": True}

    return {
        "generate_and_import": generate_and_import,
        "generate_only": generate_only,
        "generate_routers_and_import": generate_routers_and_import,
    }
