"""Re-reading lockfiles for what OSV-Scanner's inventory gets wrong without saying so (FINDINGS F-078).

Pure functions over file text: each returns what one kind of file says about how a package was
installed, so the inventory can report a dependency as unchecked instead of matching a wrong version.
"""

from __future__ import annotations

import json
import re
import tomllib
from bisect import bisect_right
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

PINNED, RANGE, VCS, PATH = "pinned", "range", "vcs", "path"


@dataclass(frozen=True)
class Requirement:
    name: str  # PEP 503 normalized; "" when a VCS or path line doesn't say
    kind: str  # PINNED, RANGE, VCS or PATH
    spec: str  # the line as written, for the report
    line: int


def pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def requirements(text: str) -> list[Requirement]:
    """Each requirement line of a pip requirements file, classified by how exactly it pins a version."""
    out: list[Requirement] = []
    joined: list[tuple[int, str]] = []
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        if not buf:
            start = n
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
            continue
        joined.append((start, buf + raw))
        buf = ""
    if buf:
        joined.append((start, buf))
    for n, raw in joined:
        line = re.sub(r"(^|\s)#.*$", "", raw).strip()  # a comment, but not "#egg=" inside a URL
        if not line:
            continue
        editable = re.match(r"(?:-e|--editable)[\s=]+(.+)", line)
        if editable:
            target = editable.group(1).strip()
            kind = VCS if "://" in target or target.startswith("git+") else PATH
            out.append(Requirement(_egg(target), kind, line, n))
            continue
        if line.startswith("-"):
            continue  # -r, -c, --index-url, --hash and other options
        if re.match(r"(?:[a-z][a-z0-9+.-]*\+)?[a-z]+://", line, re.I) or " @ " in line or line.startswith("git+"):
            name = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*@", line)
            target = line.split("@", 1)[-1] if name else line
            kind = PATH if target.strip().startswith("file:") else VCS
            out.append(Requirement(pep503(name.group(1)) if name else _egg(line), kind, line, n))
            continue
        if line.startswith((".", "/")) or re.search(r"\.(whl|tar\.gz|zip)$", line):
            out.append(Requirement(_egg(line), PATH, line, n))
            continue
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;]*)", line)
        if not m:
            continue
        spec = re.sub(r"\s*--[\w-]+(?:[=\s]+\S+)?", "", m.group(2)).strip()  # drop --hash and other options
        pinned = re.fullmatch(r"===?\s*[^,*\s]+", spec) is not None
        out.append(Requirement(pep503(m.group(1)), PINNED if pinned else RANGE, line, n))
    return out


def _egg(target: str) -> str:
    m = re.search(r"#egg=([A-Za-z0-9][A-Za-z0-9._-]*)", target)
    return pep503(m.group(1)) if m else ""


def cargo_sources(text: str) -> dict[tuple[str, str], str]:
    """(name, version) -> "registry", "vcs" or "path", from a Cargo.lock. Local crates have no `source`."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return {}
    out = {}
    for p in data.get("package", []):
        src = str(p.get("source") or "")
        kind = "registry" if src.startswith(("registry+", "sparse+")) else VCS if src.startswith("git+") else PATH
        out[(str(p.get("name", "")), str(p.get("version", "")))] = kind
    return out


def uv_sources(text: str) -> dict[str, str]:
    """name -> "registry", "vcs" or "path", from a uv.lock. The project itself is `editable` or `virtual`."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return {}
    out = {}
    for p in data.get("package", []):
        src = p.get("source") or {}
        kind = "registry" if "registry" in src else VCS if "git" in src or "url" in src else PATH
        out[str(p.get("name", ""))] = kind
    return out


def npm_registry_without_resolved(text: str) -> set[tuple[str, str]]:
    """(name, version) of package-lock entries that are registry packages despite having no `resolved`.

    npm leaves `resolved` out under `omit-lockfile-registry-resolved`; OSV-Scanner 2.7.0 then treats
    the package as local and doesn't check it (osv-scanner#3177, FINDINGS F-078). 2.7.1 checks it as a
    registry package itself (F-153); this stays for older binaries. A real local package is a link, the
    target of a local link (`_local_links`), or resolves to a path.
    """
    packages = _npm_packages(text)
    local = _local_links(packages)
    out = set()
    for key, entry in packages.items():
        if (not key.startswith("node_modules/") and "/node_modules/" not in key) or key in local:
            continue
        if entry.get("link") or "resolved" in entry or "version" not in entry:
            continue
        name = entry.get("name") or key.rsplit("node_modules/", 1)[-1]
        out.add((str(name), str(entry["version"])))
    return out


def npm_linked(text: str) -> set[tuple[str, str]]:
    """(name, version) of the local packages a package-lock links to: `file:` dependencies and workspaces.

    A `link` entry (`node_modules/o`, `"resolved": "../m/node_modules/n/o"`) names the package; its target
    holds the version. OSV-Scanner 2.7.1 reports a `file:` target under another directory's `node_modules`
    as a registry package (F-153), which would check local code against an unrelated npm package of that
    name. A link into pnpm's store or a hoisted `node_modules` is a registry package, and isn't listed.
    """
    packages = _npm_packages(text)
    out = set()
    for target_key, names in _local_links(packages).items():
        target = packages.get(target_key) or {}
        for name in names | {str(target.get("name") or "")}:
            if name:
                out.add((name, str(target.get("version", ""))))
    return out


@dataclass(frozen=True)
class PnpmLocal:
    name: str
    version: str  # "" when the lockfile gives none (a directory in lockfile version 9)
    path: str
    registry_too: bool  # the same name and version is also installed from a registry


def pnpm_local(text: str) -> list[PnpmLocal]:
    """The `file:` packages (directories and tarballs) of a pnpm-lock.yaml.

    In version 9 the key is `name@file:path`, which OSV-Scanner 2.8.0 leaves out; before that it's `file:path`, with
    `name` and `version` inside, which every version reports as a registry package (F-266). Read line by line: only
    the keys of `packages` and two fields matter, and a large lockfile takes a YAML parser seconds.
    """
    entries: list[tuple[str, dict[str, str]]] = []
    inside = False
    for ln in text.splitlines():
        if ln[:1] not in ("", " ", "#"):
            inside = ln.rstrip() == "packages:"
        elif inside and (m := re.match(r"  (?! )(['\"]?)(.+?)\1:(?:\s|$)", ln)):
            entries.append((m.group(2), {}))
        elif inside and entries and (m := re.match(r"    (name|version):", ln)):
            entries[-1][1][m.group(1)] = ln[m.end() :].strip().strip("'\"")
    # without the peers after the version: "a@1.0.0(b@2.0.0)", in version 5 "/a/1.0.0_b@2.0.0"
    registry = {re.sub(r"([@/]\d[^_(/]*)[_(].*", r"\1", key).lstrip("/") for key, _ in entries}
    out: dict[tuple[str, str, str], PnpmLocal] = {}
    for key, fields in entries:
        if not (m := re.fullmatch(r"(?:(@?[^@]+)@)?file:(.+?)(?:\(.*)?", key)):
            continue
        path, version = m.group(2), fields.get("version", "")
        name = m.group(1) or fields.get("name") or path
        too = bool(version) and (f"{name}@{version}" in registry or f"{name}/{version}" in registry)
        out[(name, version, path)] = PnpmLocal(name, version, path, too)
    return list(out.values())


_NPM_DEP_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


def _local_links(packages: dict[str, dict[str, Any]]) -> dict[str, set[str]]:
    """Target key -> names, for the `link` entries that point at local code (F-153).

    The parent's spec decides: `file:`, `link:`, `workspace:` and a bare path (`../dir`) are local, anything
    else (a version, a range, `npm:`) a registry package. Without a spec, a target outside every
    `node_modules` (a workspace, `../dir`) is local, and one inside a `node_modules` (pnpm's store,
    hoisting) came from a registry.
    """
    out: dict[str, set[str]] = {}
    for key, entry in packages.items():
        if not entry.get("link") or not isinstance(entry.get("resolved"), str) or "node_modules/" not in key:
            continue
        cut = key.rfind("node_modules/")
        name, parent = key[cut + len("node_modules/") :], packages.get(key[:cut].rstrip("/")) or {}
        specs = [d[name] for f in _NPM_DEP_FIELDS if isinstance(d := parent.get(f), dict) and name in d]
        target = str(entry["resolved"])
        if specs:
            local = isinstance(specs[0], str) and specs[0].startswith(("file:", "link:", "workspace:", ".", "/", "~"))
        else:
            local = "node_modules/" not in target
        if local:
            out.setdefault(target, set()).add(name)
    return out


def _npm_packages(text: str) -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    packages = data.get("packages") if isinstance(data, dict) else None
    if not isinstance(packages, dict):
        return {}
    return {str(k): v for k, v in packages.items() if isinstance(v, dict)}


@dataclass(frozen=True)
class _Lines:
    """A lockfile split once, for the many dependencies located in it."""

    lines: list[str]
    text: str  # the lines joined by "\n", so offsets map to lines
    starts: list[int]  # offset of each line in `text`

    def candidates(self, needle: str, fold: bool = False) -> list[int]:
        """1-based numbers of the lines containing `needle` (case-insensitively with `fold`), in order."""
        if fold:  # line by line: lower() can change a string's length, so offsets wouldn't hold. A non-ASCII line
            # always goes to the pattern: re.I also matches e.g. the Kelvin sign to "k"
            low = needle.lower()
            return [i for i, ln in enumerate(self.lines, 1) if low in ln.lower() or not ln.isascii()]
        hay = self.text
        out: list[int] = []
        i = hay.find(needle)
        while i != -1:
            n = bisect_right(self.starts, i)
            if not out or out[-1] != n:
                out.append(n)
            i = hay.find(needle, self.starts[n] if n < len(self.starts) else len(hay))
        return out


@lru_cache(maxsize=4)
def _index(text: str) -> _Lines:
    lines = text.splitlines()
    joined = "\n".join(lines)
    starts, pos = [], 0
    for ln in lines:
        starts.append(pos)
        pos += len(ln) + 1
    return _Lines(lines, joined, starts)


def locate(text: str, filename: str, name: str, version: str = "") -> int:
    """The 1-based line that declares `name` in a lockfile or manifest, or 1 if it can't be found.

    Code Quality and SARIF alerts need a line; OSV-Scanner doesn't report one (FINDINGS F-078, F-079). A large lockfile
    is indexed once, and each pattern is tried only on the lines holding text it can't match without (F-204).
    """
    idx = _index(text)
    lines = idx.lines
    patterns: list[tuple[re.Pattern[str], str, bool]] = []  # (pattern, text every match contains, case-insensitive)
    base = filename.rsplit("/", 1)[-1]
    if base.endswith(".xml") and name.count(":") == 1:  # Maven: groupId and artifactId on lines of their own (F-157)
        group, artifact = name.split(":")
        art = re.compile(rf"<artifactId>\s*{re.escape(artifact)}\s*</artifactId>")
        grp = re.compile(rf"<groupId>\s*{re.escape(group)}\s*</groupId>")

        def block(i: int) -> str:  # the <dependency> (or <plugin>, <parent>) element around line i
            start = next((j for j in range(i, 0, -1) if re.search(r"<(?:dependency|plugin|parent)\b", lines[j - 1])), i)
            end = next(
                (j for j in range(i, len(lines) + 1) if re.search(r"</(?:dependency|plugin|parent)>", lines[j - 1])), i
            )
            return "\n".join(lines[start - 1 : end])

        def excluded(i: int) -> bool:  # inside an <exclusion>: names a dependency that is left out
            for j in range(i, 0, -1):
                if "</exclusion>" in lines[j - 1] and j < i:
                    return False
                if re.search(r"<exclusion>|<(?:dependency|plugin|parent)\b", lines[j - 1]):
                    return "<exclusion>" in lines[j - 1]
            return False

        hits = [i for i, ln in enumerate(lines, 1) if art.search(ln) and not excluded(i)]
        hits = [i for i in hits if grp.search(block(i))]  # another group's artifact isn't this dependency
        if version and len(hits) > 1:
            hits = [i for i in hits if version in block(i)] or hits
        if hits:
            return hits[0]
    if base in ("package-lock.json", "npm-shrinkwrap.json"):
        patterns.append((re.compile(rf'"(?:[^"]*/)?node_modules/{re.escape(name)}"'), f'node_modules/{name}"', False))
    if base == "Cargo.lock":
        patterns.append((re.compile(rf'^name = "{re.escape(name)}"$'), f'name = "{name}"', False))
    if base.endswith(".txt"):
        parts = [x for x in re.split(r"[-_.]+", name) if x]
        patterns.append((re.compile(rf"^\s*{_pep503_pattern(name)}\s*(?:[\[=<>!~;@ ]|$)", re.I),
                         max(parts, key=len) if parts else "", True))  # fmt: skip
    patterns.append((re.compile(rf"(?<![\w./-]){re.escape(name)}(?![\w-])"), name, False))
    if "/" in name:  # e.g. a Git URL: the lockfile names the package by its last path segment
        tail = re.sub(r"\.git$", "", name.rstrip("/").rsplit("/", 1)[-1])
        patterns.append(
            (re.compile(rf'"(?:[^"]*/)?node_modules/{re.escape(tail)}"|(?<![\w.-]){re.escape(tail)}(?![\w-])'), tail,
             False)
        )  # fmt: skip
    for pat, needle, fold in patterns:
        rows = idx.candidates(needle, fold) if needle else range(1, len(lines) + 1)
        hits = [i for i in rows if pat.search(lines[i - 1])]
        if not hits:
            continue
        if version and len(hits) > 1:
            near = [i for i in hits if any(version in ln for ln in lines[i - 1 : i + 3])]
            hits = near or hits
        return hits[0]
    return 1


def _pep503_pattern(name: str) -> str:
    return "[-_.]+".join(re.escape(part) for part in re.split(r"[-_.]+", name))
