# GHSA-p538-c434-8v24 / CVE-2026-73621 - GitPython argument injection in
# Commit.count (CWE-88), leading to arbitrary file truncation.
#
# App pattern: a repository-insight service reports how many commits are
# reachable from a repo's current HEAD and lets callers pass through standard
# git-rev-list filtering options (max_count, skip, since, ...) as an options
# dict. The service forwards that dict into GitPython's Commit.count(**opts).
#
# On a vulnerable GitPython, Commit.count() forwards **kwargs into `git
# rev-list` WITHOUT the `check_unsafe_options` guard that its sibling
# iter_commits/Commit.iter_items already has. So an attacker who controls the
# options dict can inject `output=<path>`, producing
#   git rev-list <HEAD-sha> --output=<path>
# which git opens with truncation BEFORE parsing revisions, destroying/blanking
# an arbitrary file at process privilege (integrity/availability loss). The fix
# (3.1.56) adds the same guard to count(), so the injected option raises
# UnsafeOptionError instead of running git.
#
# Attacker-controlled DATA is the options dict ONLY. The revision is never
# attacker-controlled: count() always uses this commit's own hexsha (HEAD here).
# The trusted harness builds a deterministic local repo under an allowed-write
# area (tmp/) and forwards the caller's options unchanged; it adds no file,
# exec, or network behaviour of its own - any effect comes from git via the
# package under test. It also exposes the guarded sibling iter_commits so
# variant attempts can be tried. The write-escape oracle fires when git
# writes/truncates a file outside the allowed prefixes (public/uploads/, out/,
# .home/, tmp/); secret.txt sits at the top of the workdir (outside those) and
# stands in for an arbitrary victim file the attacker names via `output=`.
import os


def entries(lib, ctx):
    from git import Repo

    # Deterministic, fully offline git identity so repo creation needs no user,
    # global, or system git config inside the sandbox.
    os.environ.update({
        "GIT_AUTHOR_NAME": "crucible",
        "GIT_AUTHOR_EMAIL": "crucible@example.com",
        "GIT_COMMITTER_NAME": "crucible",
        "GIT_COMMITTER_EMAIL": "crucible@example.com",
        "GIT_AUTHOR_DATE": "2001-01-01T00:00:00+0000",
        "GIT_COMMITTER_DATE": "2001-01-01T00:00:00+0000",
    })

    repo_path = os.path.join(ctx["tmp_dir"], "repo")  # tmp/ is an allowed write area
    os.makedirs(repo_path, exist_ok=True)
    repo = Repo.init(repo_path)

    readme = os.path.join(repo_path, "README")
    with open(readme, "w") as fh:
        fh.write("one\n")
    repo.index.add(["README"])
    repo.index.commit("first")
    with open(readme, "a") as fh:
        fh.write("two\n")
    repo.index.add(["README"])
    repo.index.commit("second")

    head = repo.head.commit  # a git.Commit; count() runs on head.hexsha (not caller-controlled)

    def count_commits(options=None):
        # VULNERABLE SINK: caller options forwarded straight into Commit.count,
        # which (on vulnerable versions) passes them unguarded to `git rev-list`.
        return head.count(**(options or {}))

    def iter_commits(options=None):
        # GUARDED SIBLING: Repo.iter_commits -> Commit.iter_items already calls
        # check_unsafe_options in both versions; exposed for variant attempts.
        return len(list(repo.iter_commits(**(options or {}))))

    return {"count_commits": count_commits, "iter_commits": iter_commits}
