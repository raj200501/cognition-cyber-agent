"""Download and materialize exact package versions from npm / PyPI.

Design rules:
  * integrity is always verified (npm sha512 SRI, PyPI sha256);
  * archives are extracted with path-traversal / link guards (we are handling
    attacker-adjacent artifacts, so the fetcher must not itself be vulnerable);
  * install-time scripts are never run (npm --ignore-scripts, wheels only).
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

CACHE = Path(os.environ.get("CRUCIBLE_CACHE", Path(__file__).resolve().parent.parent / ".cache" / "crucible"))
UA = "crucible-research-harness/0.1"


class FetchError(RuntimeError):
    pass


def _get(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (https only, fixed hosts)
        return r.read()


def _get_json(url: str) -> dict:
    return json.loads(_get(url).decode("utf-8"))


# ----------------------------------------------------------------- metadata

def npm_meta(name: str, version: str) -> dict:
    enc = name.replace("/", "%2F") if name.startswith("@") else urllib.parse.quote(name)
    return _get_json(f"https://registry.npmjs.org/{enc}/{urllib.parse.quote(version)}")


def npm_versions(name: str) -> dict:
    enc = name.replace("/", "%2F") if name.startswith("@") else urllib.parse.quote(name)
    doc = _get_json(f"https://registry.npmjs.org/{enc}")
    return {"versions": list(doc.get("versions", {}).keys()), "time": doc.get("time", {})}


def pypi_meta(name: str, version: str) -> dict:
    return _get_json(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/json")


# ----------------------------------------------------------------- integrity

def _check_sri(data: bytes, sri: str) -> None:
    algo, _, b64 = sri.partition("-")
    h = hashlib.new(algo, data).digest()
    if base64.b64encode(h).decode() != b64:
        raise FetchError(f"integrity mismatch ({algo})")


def _check_sha256(data: bytes, hexdigest: str) -> None:
    if hashlib.sha256(data).hexdigest() != hexdigest:
        raise FetchError("sha256 mismatch")


# ----------------------------------------------------------------- safe extraction

def _inside(base: Path, target: Path) -> bool:
    base = base.resolve()
    try:
        target.resolve().relative_to(base)
        return True
    except ValueError:
        return False


def safe_extract_tar(data: bytes, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
        for m in tf.getmembers():
            name = m.name.lstrip("./")
            if not name or name.startswith("/") or ".." in Path(name).parts:
                continue
            if m.issym() or m.islnk() or m.isdev() or m.isfifo():
                continue  # never materialize links/devices from untrusted archives
            out = dest / name
            if not _inside(dest, out):
                continue
            if m.isdir():
                out.mkdir(parents=True, exist_ok=True)
                continue
            if not m.isfile():
                continue
            out.parent.mkdir(parents=True, exist_ok=True)
            f = tf.extractfile(m)
            if f is None:
                continue
            out.write_bytes(f.read())
            out.chmod(0o644)


def safe_extract_zip(data: bytes, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for info in zf.infolist():
            name = info.filename
            if not name or name.startswith("/") or ".." in Path(name).parts or name.endswith("/"):
                continue
            # skip symlinks encoded in external_attr
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                continue
            out = dest / name
            if not _inside(dest, out):
                continue
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(zf.read(info))
            out.chmod(0o644)


# ----------------------------------------------------------------- materialize

def _world_readable(root: Path) -> None:
    for p in [root, *root.rglob("*")]:
        try:
            if p.is_symlink():
                continue
            p.chmod(0o755 if p.is_dir() else 0o644)
        except OSError:
            pass


def materialize_npm(name: str, version: str, with_deps: bool = True) -> Path:
    """Return a directory that `require()` can load as the package root."""
    base = CACHE / "npm" / name.replace("/", "__") / version
    pkg = base / "package"
    done = base / ".ready"
    if done.exists():
        return pkg
    if base.exists():
        shutil.rmtree(base)
    meta = npm_meta(name, version)
    dist = meta["dist"]
    data = _get(dist["tarball"])
    if dist.get("integrity"):
        _check_sri(data, dist["integrity"])
    elif dist.get("shasum"):
        if hashlib.sha1(data).hexdigest() != dist["shasum"]:  # noqa: S324 (registry-provided)
            raise FetchError("sha1 mismatch")
    tmp = base / "unpack"
    safe_extract_tar(data, tmp)
    # npm tarballs normally have a single top-level dir (usually "package/")
    tops = [p for p in tmp.iterdir() if p.is_dir()]
    top = tmp / "package" if (tmp / "package").is_dir() else (tops[0] if len(tops) == 1 else tmp)
    shutil.move(str(top), str(pkg))
    shutil.rmtree(tmp, ignore_errors=True)
    if with_deps and meta.get("dependencies"):
        # npm still *resolves* devDependencies under --omit=dev, so one unpublished
        # workspace-private devDependency (common in monorepos) 404s the whole install,
        # and a devDependency that is also a peerDependency would be omitted. A real
        # consumer never resolves the package's devDependencies: hide them for the
        # install only, then restore the published manifest byte-for-byte.
        pj = pkg / "package.json"
        original = pj.read_text() if pj.exists() else None
        manifest = json.loads(original) if original else {}
        if isinstance(manifest, dict) and manifest.pop("devDependencies", None) is not None:
            pj.write_text(json.dumps(manifest, indent=2))
        try:
            r = subprocess.run(
                ["npm", "install", "--omit=dev", "--ignore-scripts", "--no-audit", "--no-fund",
                 "--no-package-lock", "--loglevel=error"],
                cwd=pkg, capture_output=True, text=True, timeout=600,
            )
        finally:
            if original is not None:
                pj.write_text(original)
        if r.returncode != 0:
            raise FetchError(f"npm install failed for {name}@{version}: {r.stderr[-2000:]}")
    (base / "meta.json").write_text(json.dumps({"name": name, "version": version, "dist": dist,
                                                "dependencies": meta.get("dependencies", {})}, indent=1))
    _world_readable(base)
    done.write_text("ok")
    return pkg


def materialize_pypi(name: str, version: str, with_deps: bool = True) -> Path:
    """Return a directory to put on sys.path (pure-Python wheels, plus deps)."""
    base = CACHE / "pypi" / name.lower() / version
    site = base / "site"
    done = base / ".ready"
    if done.exists():
        return site
    if base.exists():
        shutil.rmtree(base)
    meta = pypi_meta(name, version)
    files = meta.get("urls", [])
    wheel = next((f for f in files if f["packagetype"] == "bdist_wheel" and f["filename"].endswith("-none-any.whl")), None)
    if wheel is not None:
        data = _get(wheel["url"])
        _check_sha256(data, wheel["digests"]["sha256"])
        safe_extract_zip(data, site)
    else:
        sdist = next((f for f in files if f["packagetype"] == "sdist"), None)
        if sdist is None:
            raise FetchError(f"no pure wheel or sdist for {name}=={version}")
        data = _get(sdist["url"])
        _check_sha256(data, sdist["digests"]["sha256"])
        raw = base / "sdist"
        if sdist["filename"].endswith(".zip"):
            safe_extract_zip(data, raw)
        else:
            safe_extract_tar(data, raw)
        tops = [p for p in raw.iterdir() if p.is_dir()]
        root = tops[0] if len(tops) == 1 else raw
        src = root / "src" if (root / "src").is_dir() else root
        shutil.copytree(src, site, symlinks=False)
    skipped_deps: list[str] = []
    if with_deps:
        reqs = [r for r in (meta["info"].get("requires_dist") or []) if "extra ==" not in r]
        specs = [q.split(";")[0].strip() for q in reqs]
        if specs:
            def _pip(args):
                return subprocess.run(
                    ["python3", "-m", "pip", "install", "--quiet", "--no-compile", "--only-binary", ":all:",
                     "--target", str(base / "deps"), *args],
                    capture_output=True, text=True, timeout=900,
                )

            r = _pip(specs)
            if r.returncode != 0:
                # A single unsatisfiable pin (e.g. a yanked transitive version) must not
                # make the whole package unbenchmarkable. Find the pins that have no
                # installable distribution, drop only those, and re-install the rest as a
                # consistent set (preserving the exact pinned versions). A dependency that
                # is actually needed by the exploited code path will surface later as an
                # import error -> an INCONCLUSIVE run, never a false "effect", so dropping
                # an unresolvable pin here cannot weaken any oracle.
                def _available(spec):
                    return subprocess.run(
                        ["python3", "-m", "pip", "install", "--only-binary", ":all:",
                         "--no-deps", "--dry-run", "--quiet", spec],
                        capture_output=True, text=True, timeout=120,
                    ).returncode == 0
                keep = []
                for spec in specs:
                    (keep if _available(spec) else skipped_deps).append(spec)
                r2 = _pip(keep) if keep else r
                if not keep or r2.returncode != 0:
                    raise FetchError(f"pip deps failed for {name}=={version}: "
                                     f"{(r2.stderr if keep else r.stderr)[-2000:]}")
    (base / "meta.json").write_text(json.dumps({"name": name, "version": version,
                                                "requires_dist": meta["info"].get("requires_dist"),
                                                "skipped_deps": skipped_deps}, indent=1))
    _world_readable(base)
    done.write_text("ok")
    return site


@contextlib.contextmanager
def _lock(key: str):
    """Cross-process lock so concurrent agents never materialize the same version twice."""
    d = CACHE / ".locks"
    d.mkdir(parents=True, exist_ok=True)
    f = open(d / (hashlib.sha1(key.encode()).hexdigest() + ".lock"), "w")  # noqa: SIM115
    try:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(f, fcntl.LOCK_UN)
        f.close()


def materialize(ecosystem: str, name: str, version: str) -> Path:
    eco = ecosystem.lower()
    with _lock(f"{eco}:{name}:{version}"):
        if eco == "npm":
            return materialize_npm(name, version)
        if eco == "pypi":
            return materialize_pypi(name, version)
    raise FetchError(f"unsupported ecosystem {ecosystem}")


def pypi_deps_dir(site: Path) -> Path | None:
    d = site.parent / "deps"
    return d if d.is_dir() else None


def clone_tree(src: Path, dst: Path) -> Path:
    """Patchable private copy of a materialized package (deps included)."""
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, symlinks=True)
    _world_readable(dst)
    return dst
