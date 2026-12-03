"""Dependencies declared in CI configuration and Dockerfiles, beyond the lockfiles (FINDINGS F-236).

Always read: the actions a composite action uses (`runs.steps[].uses` in `action.yml`). OSV-Scanner reads the
actions workflows use (`.github/workflows/`, its `github/actions` plugin) but not these.

With `install_commands` (the CLI's default; `--no-ci-files` turns it off), also:
- packages installed by name in Dockerfile `RUN` instructions, GitHub workflow and composite action `run:` steps, and
  GitLab CI `script:`, `before_script:` and `after_script:` (`limbowatch.inventory.installs`);
- GitLab CI components (`include: - component: host/group/project/name@version`). Their code is on a GitLab
  instance, where no repository advisories are published, so each is listed as not checked.

An action's ref (a tag, a branch or a commit) is kept as its version here; `limbowatch.watch.pins` finds the release
it is at scan time.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from limbowatch.inventory import installs as inst
from limbowatch.inventory.upstream import MAX_BYTES, NOT_WALKED, files
from limbowatch.models import Dependency, Inventory, Unchecked, UnresolvedDependency

ACTION_FILES = ("action.yml", "action.yaml")
WORKFLOW_DIR = ".github/workflows"
GITLAB_CI = (".gitlab-ci.yml", ".gitlab-ci.yaml")
GITLAB_CI_SUFFIXES = (".gitlab-ci.yml", ".gitlab-ci.yaml")
DOCKERFILES = ("Dockerfile", "Containerfile")
DOCKERFILE_SUFFIXES = (".dockerfile", ".Dockerfile", ".containerfile", ".Containerfile")
_SCRIPT_KEYS = ("before_script", "script", "after_script")


@dataclass
class Found:
    dependencies: list[Dependency] = field(default_factory=list)
    unresolved: list[UnresolvedDependency] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)


def is_dockerfile(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    if name.endswith(".dockerignore"):
        return False
    return (name in DOCKERFILES or name.endswith(DOCKERFILE_SUFFIXES)
            or name.startswith(tuple(f"{d}." for d in DOCKERFILES)))  # fmt: skip


def is_workflow(path: str) -> bool:
    folder, _, name = path.rpartition("/")
    return name.endswith((".yml", ".yaml")) and (folder == WORKFLOW_DIR or folder.endswith("/" + WORKFLOW_DIR))


def is_gitlab_ci(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name in GITLAB_CI or name.endswith(GITLAB_CI_SUFFIXES)


def is_action(path: str) -> bool:
    return path.rsplit("/", 1)[-1] in ACTION_FILES


# --- YAML, with lines ------------------------------------------------------------------------------------------------


def _docs(text: str) -> list[yaml.Node]:
    """Each document's node tree, which keeps each value's line. Composing builds no Python objects, so unknown tags
    (GitLab's `!reference`) are fine, and an alias is one shared node, never a copy. GitLab files may start with a
    `spec:` document before the configuration."""
    return [d for d in yaml.compose_all(text, Loader=yaml.SafeLoader) if d is not None]


def _get(node: yaml.Node | None, key: str) -> yaml.Node | None:
    if not isinstance(node, yaml.MappingNode):
        return None
    for k, v in node.value:
        if isinstance(k, yaml.ScalarNode) and k.value == key:
            return v  # type: ignore[no-any-return]
    return None


def _items(node: yaml.Node | None) -> list[tuple[str, yaml.Node]]:
    if not isinstance(node, yaml.MappingNode):
        return []
    return [(k.value, v) for k, v in node.value if isinstance(k, yaml.ScalarNode)]


def _seq(node: yaml.Node | None) -> list[yaml.Node]:
    return list(node.value) if isinstance(node, yaml.SequenceNode) else []


def _once(nodes: list[yaml.Node], seen: set[int]) -> list[yaml.Node]:
    """Nodes not walked yet. An alias is one shared node, so a file can name the same job or steps thousands of times
    in a few bytes; each is read once, and the time stays in proportion to the file."""
    out = []
    for n in nodes:
        if id(n) not in seen:
            seen.add(id(n))
            out.append(n)
    return out


def _first_line(node: yaml.ScalarNode) -> tuple[int, bool]:
    """(1-based line of the value's first line of text, whether later lines keep their place). A block scalar (`|`)
    starts on the line after its indicator; a folded one (`>`) joins lines, so only its first line is exact."""
    line = node.start_mark.line + 1
    if node.style in ("|", ">"):
        return line + 1, node.style == "|"
    return line, node.style is None or node.style in ("'", '"')


def _script(node: yaml.Node | None, src: str, seen: set[int]) -> list[inst.Item]:
    """A `run:` or `script:` value: a string, or (GitLab) a list of strings and nested lists."""
    if node is None or id(node) in seen:
        return []
    seen.add(id(node))
    if isinstance(node, yaml.ScalarNode):
        line, exact = _first_line(node)
        found = inst.installs(node.value, src, line)
        return found if exact else [x.model_copy(update={"line": line}) for x in found]
    out: list[inst.Item] = []
    for n in _seq(node):
        out += _script(n, src, seen)
    return out


def _action_ref(uses: str, src: str, line: int) -> Dependency | None:
    """`owner/repo[/path]@ref` → a GitHub Actions dependency named owner/repo, version the ref, as OSV-Scanner's
    `github/actions` plugin reads a workflow's (F-236). Local actions (`./x`) and `docker://` images aren't."""
    uses = uses.strip()
    if uses.startswith(("./", "../", "docker://")) or "@" not in uses:
        return None
    repo, _, ref = uses.rpartition("@")
    parts = repo.split("/")
    if len(parts) < 2 or not parts[0] or not parts[1] or not ref:
        return None
    return Dependency(ecosystem="actions", name=f"{parts[0]}/{parts[1]}", version=ref, source=src, line=line)


# --- the files -------------------------------------------------------------------------------------------------------


def composite_action(text: str, src: str, install_commands: bool) -> list[inst.Item]:
    out: list[inst.Item] = []
    seen: set[int] = set()
    steps = _once([s for d in _docs(text) for s in _seq(_get(_get(d, "runs"), "steps"))], seen)
    for step in steps:
        uses = _get(step, "uses")
        if isinstance(uses, yaml.ScalarNode) and (d := _action_ref(uses.value, src, uses.start_mark.line + 1)):
            out.append(d)
        if install_commands:
            out += _script(_get(step, "run"), src, seen)
    return out


def workflow(text: str, src: str) -> list[inst.Item]:
    """`run:` steps of a GitHub workflow (its `uses:` are OSV-Scanner's)."""
    out: list[inst.Item] = []
    seen: set[int] = set()
    for job in _once([j for d in _docs(text) for _, j in _items(_get(d, "jobs"))], seen):
        for steps in _once([n for n in [_get(job, "steps")] if n is not None], seen):
            for step in _once(_seq(steps), seen):
                out += _script(_get(step, "run"), src, seen)
    return out


def gitlab_ci(text: str, src: str) -> list[inst.Item]:
    """Every job's (and `default:`'s) scripts, hidden template jobs included, and the components it includes."""
    out: list[inst.Item] = []
    seen: set[int] = set()
    for key, node in [i for d in _docs(text) for i in _items(d)]:
        if key == "include":
            out += _components(node, src)
            continue
        if not _once([node], seen):
            continue
        for sk in _SCRIPT_KEYS:
            out += _script(_get(node, sk), src, seen)
    return out


def local_includes(text: str) -> list[str]:
    """The files a GitLab CI file includes from its own project (`include: path`, `include: [{local: path}]`), as
    paths from the project root; a glob pattern as written. Remote, template, project and component includes aren't
    files here."""
    out: list[str] = []
    for d in _docs(text):
        node = _get(d, "include")
        for item in _seq(node) if isinstance(node, yaml.SequenceNode) else [node]:
            path = item if isinstance(item, yaml.ScalarNode) else _get(item, "local")
            if isinstance(path, yaml.ScalarNode) and not path.value.startswith(("http://", "https://")):
                out.append(path.value.strip().lstrip("/"))
    return out


def _components(node: yaml.Node, src: str) -> list[inst.Item]:
    out: list[inst.Item] = []
    for item in _seq(node) if isinstance(node, yaml.SequenceNode) else [node]:
        comp = _get(item, "component")
        if not isinstance(comp, yaml.ScalarNode):
            continue
        path, _, ver = comp.value.strip().rpartition("@")
        path = path or comp.value.strip()
        host, _, name = path.partition("/")
        out.append(UnresolvedDependency(
            reason=Unchecked.UPSTREAM_OFF_GITHUB, source=src, name=name or path, version=ver,
            ecosystem="gitlab component", detail=f"a GitLab CI component on {host}", line=comp.start_mark.line + 1,
        ))  # fmt: skip
    return out


# A tracked build/ directory is source (build/package/Dockerfile in the common Go layout); untracked ones aren't listed
NOT_READ = NOT_WALKED - {"build"}


def _wanted(path: str, install_commands: bool) -> bool:
    if any(p in NOT_READ for p in path.split("/")[:-1]):
        return False
    if is_action(path):
        return True
    return install_commands and (is_dockerfile(path) or is_workflow(path) or is_gitlab_ci(path))


def read(path: str, text: str, install_commands: bool) -> list[inst.Item]:
    if is_action(path):
        return composite_action(text, path, install_commands)
    if is_workflow(path):
        return workflow(text, path)
    if is_gitlab_ci(path):
        return gitlab_ci(text, path)
    return inst.dockerfile(text, path)


def detect(root: Path, include_ignored: bool = False, install_commands: bool = False) -> Found:
    found = Found()
    listed = files(root, include_ignored)
    known = set(listed)
    top = root.resolve()
    queue = [(f, False) for f in listed if _wanted(f, install_commands)]
    done = {f for f, _ in queue}
    while queue:
        f, included = queue.pop(0)
        try:
            p = root / f
            # an include the project doesn't list (beneath a symlink, say) is never opened: it could be any file
            # on the machine, and a YAML error would quote it in the report
            inside = f in known and p.resolve().is_relative_to(top)
            if not inside or p.is_symlink() or not p.is_file() or p.stat().st_size > MAX_BYTES:
                if included:
                    found.unresolved.append(UnresolvedDependency(
                        reason=Unchecked.LOCKFILE_UNREADABLE, source=f,
                        detail="a GitLab CI file includes it, but it isn't a regular file in the project"))  # fmt: skip
                continue
            text = p.read_text(errors="replace")
            got = gitlab_ci(text, f) if included else read(f, text, install_commands)
            if install_commands and (included or is_gitlab_ci(f)):
                for inc in local_includes(text):  # read as GitLab CI whatever they're named
                    for g in _matching(inc, listed):
                        if g not in done:
                            done.add(g)
                            queue.append((g, True))
        except (OSError, yaml.YAMLError, RecursionError) as e:
            why = f"couldn't be read: {type(e).__name__}: {e}"[:200].replace("\n", " ")
            found.unresolved.append(UnresolvedDependency(reason=Unchecked.LOCKFILE_UNREADABLE, source=f, detail=why))
            continue
        if got:
            found.sources.append(f)
        for x in got:
            (found.dependencies if isinstance(x, Dependency) else found.unresolved).append(x)  # type: ignore[arg-type]
    return found


def _matching(include: str, listed: list[str]) -> list[str]:
    """The project's files an include names: the path itself, or what a glob matches (as GitLab reads one: `*` within
    a directory, `**` across them). A path that leaves the project matches nothing; one the project doesn't list is
    returned, to be reported missing (never opened)."""
    if not include or ".." in include.split("/"):
        return []
    if "*" in include:
        # fnmatch compiles its stars so they never backtrack (the pattern comes from the repository); a `*` stays in
        # its directory when the path has as many `/` as the pattern, since each `/` in the pattern takes one
        depth = None if "**" in include else include.count("/")
        return [f for f in listed if f.endswith((".yml", ".yaml")) and (depth is None or f.count("/") == depth)
                and fnmatch.fnmatchcase(f, include)]  # fmt: skip
    return [include]


def detect_safely(root: Path, include_ignored: bool = False, install_commands: bool = False) -> Found:
    """`detect`, never raising: a failure is one unchecked entry, and the rest of the scan goes on."""
    try:
        return detect(root, include_ignored, install_commands)
    except Exception as e:
        why = f"CI files couldn't be read: {type(e).__name__}: {e}"[:300]
        return Found(unresolved=[UnresolvedDependency(reason=Unchecked.LOCKFILE_UNREADABLE, source=".", detail=why)])


# These run the project's own copy of a package when it's installed (node_modules/.bin), so `npx vitest` with no
# version is the lockfile's vitest
LOCAL_FIRST = ("npx ", "npm exec ", "npm x ", "bunx ", "bun x ")


def combine(inv: Inventory, found: Found) -> Inventory:
    """The inventory plus what the CI files declare. "No supported lockfile" stays: CI files don't declare the
    project's own dependencies, so a project with only a Gemfile still says its gems weren't checked. A package `npx`
    runs without a version is left out when the project's lockfile has it: that's what runs."""
    unresolved = list(inv.unresolved)
    npm = {d.name for d in inv.dependencies if d.ecosystem == "npm"}
    found_unresolved = [u for u in found.unresolved
                        if not (u.reason is Unchecked.NO_VERSION and u.ecosystem == "npm" and u.name in npm
                                and u.detail.startswith(LOCAL_FIRST))]  # fmt: skip
    deps = sorted(set(inv.dependencies) | set(found.dependencies),
                  key=lambda d: (d.source, d.line, d.ecosystem, d.name, d.version))  # fmt: skip
    return inv.model_copy(update={
        "dependencies": tuple(deps),
        "unresolved": tuple(unresolved + found_unresolved),
        "sources": tuple(sorted(set(inv.sources) | set(found.sources))),
    })  # fmt: skip
