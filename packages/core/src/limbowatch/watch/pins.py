"""Pin down what a CI file's dependency is, at scan time (FINDINGS F-236).

- **GitHub actions** are used at a ref: a commit (the usual pin), a tag (`v4.1.2`, or `v4`, which moves with each
  release) or a branch. Advisories name releases, so each ref is turned into the most exact release tag at the same
  commit, from the action repository's tags (`git ls-remote`, no GitHub API quota). A ref no release tag points at
  can't be checked, and is reported with the reason. A ref that is already a full version (`v4.1.2`) is kept.
- **`go install path@version`** names a package; advisories name its module. The Go module proxy says which module
  contains the path (`limbowatch.sources.goproxy`, F-113).

Offline (`--no-upstream`) nothing is looked up: a full-version tag is still checked, every other ref is reported.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable, Sequence

from limbowatch.http import HttpClient
from limbowatch.inventory.installs import go_path
from limbowatch.models import Dependency, Inventory, Unchecked, UnresolvedDependency
from limbowatch.sources import gitrefs, goproxy
from limbowatch.versions import highest
from limbowatch.watch import mapping

RELEASE = re.compile(r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
COMMIT = re.compile(r"[0-9a-f]{7,40}")
JOBS = 8

TagsFn = Callable[[str], Awaitable[dict[str, str] | None]]


def is_release(ref: str) -> bool:
    return RELEASE.fullmatch(ref) is not None


def best_release(tags: dict[str, str], commit: str) -> str | None:
    """The highest full-version tag (`v4.1.2`, not `v4` or `latest`) pointing at `commit`; a full commit, or a prefix
    of at least 7 characters."""
    hits = [t for t, c in tags.items() if c == commit or (len(commit) < 40 and c.startswith(commit))]
    # of equal versions, the shortest; a tag the version ordering can't read is left out, never compared as text
    releases = sorted((t for t in hits if is_release(t) and highest("actions", [t])), key=lambda t: (len(t), t))
    return highest("actions", releases) if releases else None


def action(d: Dependency, tags: dict[str, str] | None, online: bool) -> Dependency | UnresolvedDependency:
    """An action at the release its ref is at, or why that isn't known."""
    ref = d.version

    def unknown(detail: str) -> UnresolvedDependency:
        return UnresolvedDependency(reason=Unchecked.ACTION_RELEASE, source=d.source, name=d.name, version=ref,
                                    ecosystem=d.ecosystem, detail=detail, line=d.line)  # fmt: skip

    if mapping.action_repo(d.name) is None:
        return unknown(f"“{d.name}” isn't a GitHub repository name")
    if is_release(ref) and (tags is None or ref in tags or not online):
        return d
    if not online:
        return unknown(f"{_what(ref)}; its release isn't looked up with --no-upstream")
    if tags is None:
        return unknown(f"{_what(ref)}; the tags of github.com/{d.name} couldn't be listed")
    if ref in tags:
        commit = tags[ref]
    elif COMMIT.fullmatch(ref):
        commit = ref
    else:
        return unknown(f"follows the branch or ref “{ref}”, not a release")
    rel = best_release(tags, commit)
    if rel is None:
        if ref in tags:  # a major tag (`v5`) or a tag that isn't a semantic version (`v0.1.0a15`, `v1.2`)
            return unknown(f"“{ref}” isn't a semantic version such as v1.2.3, and no tag at its commit is")
        if at := sorted(t for t, c in tags.items() if c == commit or (len(commit) < 40 and c.startswith(commit))):
            shown = ", ".join(f"“{t}”" for t in at[:3]) + (f" and {len(at) - 3} more" if len(at) > 3 else "")
            return unknown(f"{_what(ref)}; its tags ({shown}) aren't semantic versions such as v1.2.3")
        return unknown(f"{_what(ref)}; no release tag of github.com/{d.name} points at that commit")
    note = f"{ref} is {rel}" if ref in tags else f"commit {ref[:12]} is {rel}"
    return d.model_copy(update={"version": rel, "note": note})


def _what(ref: str) -> str:
    if COMMIT.fullmatch(ref) and len(ref) >= 7 and not is_release(ref):
        return f"pinned to commit {ref[:12]}"
    return f"pinned to “{ref}”"


async def resolve(
    invs: Sequence[Inventory],
    http: HttpClient,
    *,
    online: bool,
    tags: TagsFn | None = None,
    jobs: int = JOBS,
) -> list[Inventory]:
    """Each inventory with its actions at releases and its `go install` paths at modules; each repository's tags and
    each path's module are looked up once for all of them."""
    list_tags = tags or (lambda url: gitrefs.tags(url))
    actions = [d for inv in invs for d in inv.dependencies if d.ecosystem == "actions" and not is_release(d.version)]
    repos = sorted({repo for d in actions if (repo := mapping.action_repo(d.name))})
    got: dict[str, dict[str, str] | None] = {}
    modules: dict[str, str | None] = {}
    if online:
        sem = asyncio.Semaphore(max(1, jobs))

        async def one(repo: str) -> None:
            async with sem:
                got[repo] = await list_tags(f"https://github.com/{repo}")

        await asyncio.gather(*(one(r) for r in repos))
        resolver = goproxy.Resolver(http)
        for path in sorted({d.name for inv in invs for d in inv.dependencies
                            if d.ecosystem == "go" and d.installed_by and go_path(d.name)}):  # fmt: skip
            module, _ = await resolver.module_of(path)
            modules[path] = module
    out = []
    for inv in invs:
        deps: list[Dependency] = []
        unresolved = list(inv.unresolved)
        for d in inv.dependencies:
            if d.ecosystem == "actions":
                r = action(d, got.get(mapping.action_repo(d.name) or ""), online)
            elif d.ecosystem == "go" and d.installed_by and (m := modules.get(d.name)) and m != d.name:
                r = d.model_copy(update={"name": m, "note": f"{d.installed_by} {d.name}, in the module {m}"})
            else:
                r = d
            (deps if isinstance(r, Dependency) else unresolved).append(r)  # type: ignore[arg-type]
        out.append(inv.model_copy(update={"dependencies": tuple(deps), "unresolved": tuple(unresolved)}))
    return out
