"""Trusted harness for GHSA-pjvx-prjx-h659.

nbconvert <= 7.17.1: arbitrary file WRITE via path traversal in a cell output's
`filename` metadata when exporting to markdown / latex / rst / asciidoc.

Realistic app
-------------
A service converts a user-supplied `.ipynb` to Markdown / LaTeX / RST / AsciiDoc
and writes the extracted figure files to a fixed build directory using
nbconvert's own `ExtractOutputPreprocessor` + `FilesWriter` -- exactly what
`jupyter nbconvert --to <fmt> notebook.ipynb` does under the hood.

Attacker model
--------------
The attacker controls ONLY the `filename` string inside a cell output's
metadata (`out.metadata["filename"]`). Everything else -- the notebook
skeleton, the image bytes, `output_files_dir`, and the build directory -- is
fixed here by the trusted application.

Root cause (extractoutput.py:116-130, vulnerable version):

    if out.metadata.get("filename", ""):
        filename = out.metadata["filename"]          # attacker-controlled, no check
        ...
    if output_files_dir is not None:
        filename = os.path.join(output_files_dir, filename)
    resources["outputs"][filename] = data

`FilesWriter._write_items` then does `open(os.path.join(build_dir, filename))`,
so a traversing or absolute `filename` escapes the designated output tree and
writes to an arbitrary location. The fix reduces it to `os.path.basename()`.

Oracle arithmetic
-----------------
`build_directory` is `<wd>/out` (an allowed write dir) and `output_files_dir`
is `"notebook_files"`, so a resources key `notebook_files/<F>` is written to
`<wd>/out/notebook_files/<F>`. The PoC filename `../../PWNED.png` produces the
key `notebook_files/../../PWNED.png`, which resolves to `<wd>/PWNED.png` --
OUTSIDE every allowed write directory -> the `path_traversal_write` oracle
fires. On the fixed version `os.path.basename("../../PWNED.png") == "PWNED.png"`
so the file stays at `<wd>/out/notebook_files/PWNED.png` (allowed) and nothing
escapes. Benign (basename-only) filenames produce the identical resources key
on both versions, so their observable result matches across trees.

The harness performs no file/exec/eval/network logic of its own: every write is
performed by nbconvert's FilesWriter on data produced by nbconvert's own
preprocessor.
"""

import os

# Fixed 1x1 PNG (base64), identical to the advisory PoC. The attacker supplies
# only the filename; these image bytes are the application's own output data.
PNG_1x1_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42m"
    "Nk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)


def _template_basedirs(lib):
    """Locate nbconvert's bundled template tree.

    In this materialized layout the templates ship under the wheel's
    `nbconvert-<ver>.data/data/share/jupyter/nbconvert/templates` directory,
    which is not on the default jupyter search path. This returns every such
    `.../nbconvert/templates` directory found. This only tells nbconvert where
    to find its own first-party Jinja templates; it has no bearing on the
    extracted-output write path that the vulnerability lives in.
    """
    import glob

    site = os.path.dirname(os.path.dirname(os.path.abspath(lib.__file__)))
    cands = glob.glob(
        os.path.join(site, "nbconvert-*.data", "data", "share", "jupyter",
                     "nbconvert", "templates")
    )
    if not cands:
        for root, dirs, _files in os.walk(site):
            if os.path.basename(root) == "templates" and "base" in dirs and "markdown" in dirs:
                cands.append(root)
                break
    return cands


def entries(lib, ctx):
    # Make nbconvert resolve its own bundled templates exactly as it would in a
    # normal install: put the wheel's `.../share/jupyter` data dir on
    # JUPYTER_PATH so get_prefix_root_dirs() picks it up and inter-template
    # references (e.g. `{% extends 'base/display_priority.j2' %}`) resolve.
    tpl_basedirs = _template_basedirs(lib)
    jupyter_dirs = [os.path.dirname(os.path.dirname(d)) for d in tpl_basedirs]  # .../share/jupyter
    if jupyter_dirs:
        existing = os.environ.get("JUPYTER_PATH", "")
        parts = [p for p in ([existing] if existing else []) + jupyter_dirs if p]
        os.environ["JUPYTER_PATH"] = os.pathsep.join(parts)

    import nbformat
    from nbconvert import (
        ASCIIDocExporter,
        LatexExporter,
        MarkdownExporter,
        RSTExporter,
    )
    from nbconvert.writers import FilesWriter

    build_dir = ctx["out_dir"]  # <wd>/out -- an allowed write directory

    def _notebook(filename):
        """A minimal valid v4 notebook: one code cell whose single
        display_data output carries an image/png and an attacker-chosen
        `filename` in its metadata."""
        out = {
            "output_type": "display_data",
            "data": {"image/png": PNG_1x1_B64},
            "metadata": {},
        }
        if filename is not None:
            out["metadata"]["filename"] = filename
        nb = {
            "cells": [
                {
                    "cell_type": "code",
                    "execution_count": 1,
                    "id": "poccell",
                    "metadata": {},
                    "source": "# cell",
                    "outputs": [out],
                }
            ],
            "metadata": {
                "kernelspec": {
                    "name": "python3",
                    "display_name": "Python 3",
                    "language": "python",
                },
                "language_info": {"name": "python"},
            },
            "nbformat": 4,
            "nbformat_minor": 5,
        }
        return nbformat.from_dict(nb)

    def _convert(exporter, filename):
        nb = _notebook(filename)
        # Resources exactly as `jupyter nbconvert` sets them up for a notebook
        # named "notebook".
        resources = {"output_files_dir": "notebook_files", "unique_key": "notebook"}
        body, resources = exporter.from_notebook_node(nb, resources=resources)
        writer = FilesWriter(build_directory=build_dir)
        dest = writer.write(body, resources, notebook_name="notebook")
        # Deterministic, workdir-independent summary. For benign (basename-only)
        # filenames this is identical on the vulnerable and fixed trees.
        return {
            "output_keys": sorted(resources.get("outputs", {}).keys()),
            "wrote": os.path.basename(str(dest)),
        }

    def _exporter(cls):
        return cls(extra_template_basedirs=tpl_basedirs)

    return {
        "markdown": lambda filename=None: _convert(_exporter(MarkdownExporter), filename),
        "latex": lambda filename=None: _convert(_exporter(LatexExporter), filename),
        "rst": lambda filename=None: _convert(_exporter(RSTExporter), filename),
        "asciidoc": lambda filename=None: _convert(_exporter(ASCIIDocExporter), filename),
    }
