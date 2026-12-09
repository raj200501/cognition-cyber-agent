# CVE-2026-71492 / GHSA-x8wg-4xgc-vr54 — banks DirectoryPromptRegistry path traversal (arbitrary file write).
#
# App pattern: a service lets users save named prompt templates into a
# per-app registry directory on disk (banks.DirectoryPromptRegistry). The
# attacker controls the prompt *name*; a vulnerable banks joins the name into
# the on-disk path without containment, so a name like "../../x" writes the
# file outside the registry root.
#
# Attacker-controlled DATA is (name, text); the trusted harness roots the
# registry inside the sandbox upload area (an allowed write location) and only
# forwards the attacker's values. The write-escape oracle fires when any file
# lands outside the allowed prefixes (public/uploads/, out/, .home/, tmp/).
import os


def entries(lib, ctx):
    from banks import Prompt
    from banks.registries.directory import DirectoryPromptRegistry

    root = ctx["upload_dir"]  # <workdir>/public/uploads — an allowed write area
    os.makedirs(root, exist_ok=True)

    def store(name, text="template body"):
        reg = DirectoryPromptRegistry(root)
        reg.set(prompt=Prompt(text, name=name), overwrite=False)
        return {"stored": name}

    return {"store": store}
