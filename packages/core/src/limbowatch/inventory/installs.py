"""Packages that shell commands install: `pip install x==1.2`, `npm install -g x@1.2`, `go install x@v1.2`, ...
(FINDINGS F-236). Pure: text in, dependencies out.

Read from Dockerfile `RUN` instructions and CI scripts (`limbowatch.inventory.ci`); no lockfile records these. Only a
version pinned exactly can be checked; every other package a command names is reported with the reason (no version,
a range, a Git URL, a local path, a variable). What a package pulls in itself isn't known from the command, so only
the named packages are listed. Commands that install from a lockfile or manifest (`npm ci`, `pip install -r`,
`go get` without a version) are left to the readers of those files. OS packages (apt, apk, yum) aren't read: the
limbo feed covers registry packages only.
"""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from limbowatch.models import Dependency, Unchecked, UnresolvedDependency

Item = Dependency | UnresolvedDependency

_SEPARATORS = {";", "&&", "||", "|", "&", "(", ")", ";;", "|&", "{", "}", "!", "then", "do", "else", "elif"}
_PREFIXES = {"sudo", "exec", "time", "nice", "command", "nohup", "env", "xargs", "eval", "timeout",
             "if", "while", "until"}  # fmt: skip
# options that take a value, of the prefixes that have options
_PREFIX_VALUE = {"sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U"},
                 "env": {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"},
                 "timeout": {"-s", "--signal", "-k", "--kill-after"},
                 "nice": {"-n", "--adjustment"}, "time": set()}  # fmt: skip
_SHELLS = {"sh", "bash", "ash", "dash", "zsh", "ksh"}
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_ASSIGNED = re.compile(r"(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=")
# A variable, special parameter or command substitution. Unquoted, `x@$(cmd)` reaches us as `x@$`: the lexer splits
# at `(`. `${a[@]}` may be cut at its `@` (npm's name@version), leaving `${a[`.
_VARIABLE = re.compile(r"\$(?:\{[^}]*\}?|[A-Za-z_][A-Za-z0-9_]*|[\d@*#?!$-]|\(|$)|`")
# A redirection: `>`, `2>>`, `<` alone (its target is the next word) or with the target attached. The lexer has
# dropped the quotes by then, so `-v '>=7'` reaches us as `>=7`: an attached target that starts like a version is a
# version bound, never a file (F-244).
_REDIRECT = re.compile(r"\d*(>>?|<<?|>\|)(\S*)")
_BOUND = re.compile(r"=|v?\d")
# `2>&1`, `>&-` and `&>`: the lexer would split them at `&`, a separator, and end the command there
_FD_DUP = re.compile(r"(?<![\w$])\d*[<>]&(?:\d+-?|-)")
_AMP_REDIRECT = re.compile(r"(?<![&\w])&(?=>)")
_WORD_START = frozenset(" \t\n;&|()")
_SEMVER = re.compile(r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
_GO_VERSION = re.compile(r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?")
_PLAIN_VERSION = re.compile(r"v?\d+(?:\.\d+)*(?:[.-]?[A-Za-z]+\d*)?")
_PIP_NAME = re.compile(r"([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(\[[^\]]*\])?\s*(.*)", re.S)
_ARCHIVE = (".whl", ".tar.gz", ".tgz", ".zip", ".tar.bz2", ".gem", ".crate", ".nupkg")
_URL = re.compile(r"^(?:git\+|hg\+|svn\+|bzr\+)?[a-z][a-z0-9+.-]*://|^git@|^github:|^gitlab:|^bitbucket:|^gist:", re.I)


@dataclass(frozen=True)
class Command:
    words: list[str]
    line: int  # 1-based, in the file


def logical_lines(script: str, first_line: int) -> Iterator[tuple[str, int]]:
    """A script's lines with backslash continuations joined, each with the file line it starts on."""
    buf: list[str] = []
    start = first_line
    for i, raw in enumerate(script.split("\n")):
        if not buf:
            start = first_line + i
        code = strip_comment(raw).rstrip()  # a backslash in a comment doesn't continue the line
        if code.endswith("\\") and not code.endswith("\\\\") and code == raw.rstrip():
            buf.append(raw.rstrip()[:-1])
            continue
        buf.append(raw)
        yield " ".join(buf), start
        buf = []
    if buf:
        yield " ".join(buf), start


def _gh_expressions(script: str) -> str:
    """`${{ ... }}` (a GitHub expression, filled in before the shell runs) as one variable. In linear time: the file
    comes from the repository being scanned."""
    out, i = [], 0
    while (j := script.find("${{", i)) >= 0 and (k := script.find("}}", j + 3)) >= 0:
        out += [script[i:j], "${GITHUB_EXPRESSION}"]
        i = k + 2
    return "".join([*out, script[i:]])


def strip_comment(line: str) -> str:
    """The line up to its comment. As in the shell, `#` starts one only at the start of a word and outside quotes:
    `a#b`, `$#` and `user/repo#v1` are words (shlex would cut them, and the rest of the line with them)."""
    quote = ""
    i = 0
    while i < len(line):
        c = line[i]
        if quote == "'":
            quote = "" if c == "'" else quote
        elif c == "\\":
            i += 1
        elif quote:
            quote = "" if c == '"' else quote
        elif c in "'\"":
            quote = c
        elif c == "#" and (i == 0 or line[i - 1] in _WORD_START):
            return line[:i]
        i += 1
    return line


MAX_LINE = 32 * 1024  # longer logical lines aren't read: shlex's time grows with the square of a word's length


def commands(script: str, first_line: int = 1, too_long: list[int] | None = None) -> list[Command]:
    """Simple commands in a shell script: split at `;`, `&&`, `||`, pipes and newlines, comments dropped. A line the
    shell lexer can't read (an unclosed quote spanning lines) is split on spaces instead. A logical line over
    MAX_LINE is skipped, its line number added to `too_long`."""
    out: list[Command] = []
    script = _gh_expressions(script)
    for text, line in logical_lines(script, first_line):
        if len(text) > MAX_LINE:
            if too_long is not None:
                too_long.append(line)
            continue
        text = _AMP_REDIRECT.sub(" ", _FD_DUP.sub(" ", strip_comment(text)))
        try:
            lex = shlex.shlex(text, posix=True, punctuation_chars=";&|()")
            lex.whitespace_split = True
            lex.commenters = ""
            words = list(lex)
        except ValueError:
            words = text.split()
        cur: list[str] = []
        target = False  # the next word is a redirection's target
        for w in words:
            if target and w not in _SEPARATORS:
                target = False
                continue
            if (r := _REDIRECT.fullmatch(w)) and not _BOUND.match(r.group(2)):
                target = not r.group(2)
                continue
            target = False
            if w in _SEPARATORS:
                if cur:
                    out.append(Command(cur, line))
                cur = []
            else:
                cur.append(w)
        if cur:
            out.append(Command(cur, line))
    return out


def _strip_prefixes(words: list[str]) -> list[str]:
    i = 0
    while i < len(words):
        w = words[i]
        if _ASSIGN.match(w):
            i += 1
        elif w in _PREFIXES:
            i += 1
            with_value = _PREFIX_VALUE.get(w, set())
            while i < len(words) and words[i].startswith("-") and len(words[i]) > 1 and w in _PREFIX_VALUE:
                i += 2 if words[i] in with_value else 1
            if w == "timeout" and i < len(words):
                i += 1  # the duration
        else:
            break
    return words[i:]


@dataclass
class _Ctx:
    src: str
    line: int
    command: str  # e.g. "pip install"
    out: list[Item]

    def dep(self, ecosystem: str, name: str, version: str) -> None:
        self.out.append(Dependency(ecosystem=ecosystem, name=name, version=version, source=self.src, line=self.line,
                                   installed_by=self.command))  # fmt: skip

    def unchecked(self, reason: Unchecked, ecosystem: str, name: str, spec: str, why: str = "") -> None:
        detail = f"{self.command} {spec}" + (f": {why}" if why else "")
        self.out.append(UnresolvedDependency(reason=reason, source=self.src, name=name or spec, ecosystem=ecosystem,
                                             detail=detail, line=self.line, installed_by=self.command))  # fmt: skip

    def variable(self, ecosystem: str, name: str, spec: str) -> None:
        self.unchecked(Unchecked.NO_VERSION, ecosystem, name, spec, "set by a variable")


def _args(words: list[str], with_value: set[str]) -> list[str]:
    """Positional arguments: options dropped, with the value of each option in `with_value` (`--opt value`)."""
    out = []
    i = 0
    while i < len(words):
        w = words[i]
        if w == "--":
            out += words[i + 1 :]
            break
        if w.startswith("-") and len(w) > 1:
            i += 2 if (w in with_value and "=" not in w) else 1
            continue
        out.append(w)
        i += 1
    return out


def _local(spec: str) -> bool:
    return spec.startswith((".", "/", "~")) or spec.endswith(_ARCHIVE) or spec == "."


# --- Python ---------------------------------------------------------------------------------------------------------

_PIP_VALUE = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
              "--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--root", "--platform",
              "--python-version", "--implementation", "--abi", "--trusted-host", "--proxy", "--cache-dir", "--src",
              "--upgrade-strategy", "--progress-bar", "--log", "--timeout", "--retries", "--python", "-p",
              "--only-binary", "--no-binary", "--config-settings", "-C", "--global-option", "--report",
              "--exists-action", "--keyring-provider", "--cert", "--client-cert", "--use-feature", "--use-deprecated",
              "--root-user-action", "--group", "--index", "--default-index", "--index-strategy", "--resolution",
              "--prerelease", "--python-platform", "--extra", "--with", "--from", "--overrides", "--build-constraints",
              "--suffix", "--python-preference", "--link-mode", "--refresh-package",
              "--reinstall-package", "--no-build-isolation-package", "--exclude-newer", "--pip-args",
              "--spec", "--torch-backend", "--config-file", "--directory", "--project", "--color",
              "--fork-strategy", "--exclude-newer-package", "-b", "--excludes"}  # fmt: skip


def pip_spec(ctx: _Ctx, spec: str, at_version: bool = False) -> None:
    """One requirement as pip (or uv, pipx) reads it. `at_version`: `name@1.2` is a version too (uv tool, uvx)."""
    if not spec or spec.startswith("-"):
        return
    if _URL.match(spec) or re.search(r"\s@\s|^[\w.-]+\s*@\s*\S+://", spec):
        name = spec.split("@", 1)[0].strip() if not _URL.match(spec) else ""
        ctx.unchecked(Unchecked.VCS, "pip", name, spec)
        return
    if _local(spec) or "/" in spec:
        if spec not in (".", "./"):  # the project itself
            ctx.unchecked(Unchecked.PATH, "pip", "", spec)
        return
    if at_version and "@" in spec and not re.search(r"[<>=!~]", spec):
        name, _, ver = spec.partition("@")
        spec = f"{name}=={ver}" if ver not in ("latest", "") else name
    m = _PIP_NAME.fullmatch(spec.strip())
    if m is None or _VARIABLE.search(m.group(1)):
        if _VARIABLE.search(spec):
            ctx.variable("pip", "", spec)
        else:
            ctx.unchecked(Unchecked.NO_VERSION, "pip", "", spec)
        return
    name, rest = m.group(1), m.group(3).split(";", 1)[0].strip()
    if not rest:
        ctx.unchecked(Unchecked.NO_VERSION, "pip", name, spec)
    elif _VARIABLE.search(rest):
        ctx.variable("pip", name, spec)
    elif (e := re.fullmatch(r"===?\s*([0-9][0-9A-Za-z.+!-]*)", rest)) and "*" not in rest:
        ctx.dep("pip", name, e.group(1))
    else:
        ctx.unchecked(Unchecked.RANGE_ONLY, "pip", name, spec)


def _pip_install(ctx: _Ctx, words: list[str]) -> None:
    i = 0
    while i < len(words):
        w = words[i]
        if w in ("-e", "--editable") and i + 1 < len(words):
            pip_spec(ctx, words[i + 1])
            i += 2
            continue
        if w.startswith("--editable="):
            pip_spec(ctx, w.split("=", 1)[1])
        i += 1
    for spec in _args(words, _PIP_VALUE):
        pip_spec(ctx, spec)


# --- JavaScript -----------------------------------------------------------------------------------------------------

_NPM_VALUE = {"--prefix", "--registry", "--cache", "--userconfig", "--workspace", "-w", "--tag", "--loglevel",
              "--omit", "--include", "--install-strategy", "--location", "--before", "--network-timeout",
              "--modules-folder", "--cwd", "--filter", "--dir", "-C", "--config", "--global-dir",
              "--store-dir", "--reporter", "--call", "-c", "--shell"}  # fmt: skip
_NPM_INSTALL = {"install", "i", "add", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall"}


def npm_spec(ctx: _Ctx, spec: str) -> None:
    if not spec:
        return
    if _local(spec) or spec.startswith("file:"):
        if spec not in (".", "./"):
            ctx.unchecked(Unchecked.PATH, "npm", "", spec)
        return
    if _URL.match(spec) or (re.fullmatch(r"[\w.-]+/[\w.-]+(?:#.*)?", spec) and not spec.startswith("@")):
        ctx.unchecked(Unchecked.VCS, "npm", "", spec)  # a URL, or user/repo on GitHub
        return
    at = spec.find("@", 1)
    name, ver = (spec[:at], spec[at + 1 :]) if at > 0 else (spec, "")
    if _VARIABLE.search(name):
        ctx.variable("npm", "", spec)
    elif not ver:
        ctx.unchecked(Unchecked.NO_VERSION, "npm", name, spec)
    elif _VARIABLE.search(ver):
        ctx.variable("npm", name, spec)
    elif ver.startswith("npm:"):
        ctx.unchecked(Unchecked.NO_VERSION, "npm", name, spec, "an alias")
    elif _SEMVER.fullmatch(ver.removeprefix("=")):
        ctx.dep("npm", name, ver.removeprefix("=").removeprefix("v"))
    elif re.fullmatch(r"[A-Za-z][\w.-]*", ver):
        ctx.unchecked(Unchecked.NO_VERSION, "npm", name, spec, f"the dist-tag “{ver}”")
    else:
        ctx.unchecked(Unchecked.RANGE_ONLY, "npm", name, spec)


def _npx(ctx: _Ctx, words: list[str]) -> None:
    """npx / npm exec / pnpm dlx / yarn dlx / bunx: `--package` names the packages; otherwise the first argument is the
    package, and the rest are its own arguments."""
    pkgs = []
    i = 0
    while i < len(words):
        w = words[i]
        if w in ("-p", "--package") and i + 1 < len(words):
            pkgs.append(words[i + 1])
            i += 2
            continue
        if w.startswith("--package="):
            pkgs.append(w.split("=", 1)[1])
        elif w == "--":
            if not pkgs and i + 1 < len(words):
                pkgs.append(words[i + 1])
            break
        elif not w.startswith("-"):
            if not pkgs:
                pkgs.append(w)
            break
        i += 1 + (w in _NPM_VALUE)
    for p in pkgs:
        npm_spec(ctx, p)


# --- Go, Rust, Ruby, PHP, .NET --------------------------------------------------------------------------------------

_GO_VALUE = {"-tags", "-ldflags", "-gcflags", "-asmflags", "-o", "-mod", "-modfile", "-p", "-toolexec", "-pkgdir",
             "-overlay", "-pgo", "-C", "-exec", "-buildmode", "-compiler", "-installsuffix", "-covermode",
             "-coverpkg", "-gccgoflags"}  # fmt: skip


_GO_PATH = re.compile(r"[a-z0-9.-]+\.[a-z]{2,}(?:/[\w.~+-]+)*")


def go_path(path: str) -> bool:
    """A Go module or package path (`golang.org/x/tools/gopls`): a host, then plain segments, never `.` or `..`."""
    return _GO_PATH.fullmatch(path) is not None and not any(p in (".", "..") for p in path.split("/"))


def _go(ctx: _Ctx, sub: str, words: list[str]) -> None:
    args = _args(words, _GO_VALUE)
    if sub == "run":
        args = args[:1]
    for a in args:
        if "@" not in a:
            continue  # a package of this module, or (go get) a change to go.mod, which is read on its own
        path, _, ver = a.rpartition("@")
        if not _VARIABLE.search(a) and not go_path(path.removesuffix("/...")):
            ctx.unchecked(Unchecked.PATH, "go", path, a, "not a module path")
        elif _VARIABLE.search(a):
            ctx.variable("go", path if not _VARIABLE.search(path) else "", a)
        elif _GO_VERSION.fullmatch(ver):
            ctx.dep("go", path.removesuffix("/..."), ver)
        elif ver in ("latest", "upgrade", "patch", "none"):
            if ver != "none":
                ctx.unchecked(Unchecked.NO_VERSION, "go", path, a, f"“{ver}”, not a version")
        else:
            ctx.unchecked(Unchecked.VCS, "go", path, a, "a branch or commit, not a version")


_CARGO_VALUE = {"--version", "--vers", "--git", "--branch", "--tag", "--rev", "--path", "--root", "--index",
                "--registry", "--features", "-F", "--target", "--target-dir", "--profile", "-j", "--jobs", "--bin",
                "--example", "--config", "-Z", "--color", "--manifest-path", "--pkg-url", "--pkg-fmt",
                "--install-path", "--strategies", "--disable-strategies", "--min-tls-version",
                "--root-certificates"}  # fmt: skip


def _opt(words: list[str], names: tuple[str, ...]) -> str | None:
    for i, w in enumerate(words):
        if w in names and i + 1 < len(words):
            return words[i + 1]
        for n in names:
            if n.startswith("--") and w.startswith(n + "="):
                return w.split("=", 1)[1]
    return None


def _cargo(ctx: _Ctx, words: list[str]) -> None:
    git, path = _opt(words, ("--git",)), _opt(words, ("--path",))
    version = _opt(words, ("--version", "--vers"))
    names = _args(words, _CARGO_VALUE)
    if git:
        ctx.unchecked(Unchecked.VCS, "rust", " ".join(names), f"--git {git}")
        return
    if path:
        ctx.unchecked(Unchecked.PATH, "rust", " ".join(names), f"--path {path}")
        return
    for n in names:
        name, _, ver = n.partition("@")
        ver = ver or version or ""
        spec = f"{name}@{ver}" if ver else name
        if _VARIABLE.search(n) or _VARIABLE.search(ver):
            ctx.variable("rust", "" if _VARIABLE.search(name) else name, spec)
        elif not ver:
            ctx.unchecked(Unchecked.NO_VERSION, "rust", name, spec)
        elif _SEMVER.fullmatch(ver.removeprefix("=")):  # cargo install reads a bare version as exact
            ctx.dep("rust", name, ver.removeprefix("="))
        else:
            ctx.unchecked(Unchecked.RANGE_ONLY, "rust", name, spec)


_GEM_VALUE = {"-v", "--version", "-i", "--install-dir", "-n", "--bindir", "--source", "-s", "-P", "--trust-policy",
              "--platform", "-g", "--file", "--document", "--build-root", "--target-rbconfig"}  # fmt: skip


def _gem(ctx: _Ctx, words: list[str]) -> None:
    version = _opt(words, ("-v", "--version"))
    for n in _args(words, _GEM_VALUE):
        name, _, ver = n.partition(":")
        ver = ver or version or ""
        spec = f"{name}:{ver}" if ver else name
        if n.endswith(".gem") or _local(n):
            ctx.unchecked(Unchecked.PATH, "rubygems", "", n)
        elif _VARIABLE.search(n) or _VARIABLE.search(ver):
            ctx.variable("rubygems", "" if _VARIABLE.search(name) else name, spec)
        elif not ver:
            ctx.unchecked(Unchecked.NO_VERSION, "rubygems", name, spec)
        elif _PLAIN_VERSION.fullmatch(ver.strip().removeprefix("=").strip()):
            ctx.dep("rubygems", name, ver.strip().removeprefix("=").strip())
        else:
            ctx.unchecked(Unchecked.RANGE_ONLY, "rubygems", name, spec)


def _composer(ctx: _Ctx, words: list[str]) -> None:
    args = _args(words, {"-d", "--working-dir"})
    i = 0
    while i < len(args):
        a = args[i]
        if "/" not in a or _local(a):
            i += 1
            continue
        name, sep, ver = a.partition(":")
        if not sep:
            name, _, ver = a.partition("=")
        if not ver and i + 1 < len(args) and "/" not in args[i + 1]:  # `vendor/pkg 1.2.3`
            ver = args[i + 1]
            i += 1
        i += 1
        spec = f"{name}:{ver}" if ver else name
        if _VARIABLE.search(a) or _VARIABLE.search(ver):
            ctx.variable("composer", "" if _VARIABLE.search(name) else name, spec)
        elif not ver:
            ctx.unchecked(Unchecked.NO_VERSION, "composer", name, spec)
        elif re.fullmatch(r"v?\d+(?:\.\d+){0,3}", ver):
            ctx.dep("composer", name, ver)
        else:
            ctx.unchecked(Unchecked.RANGE_ONLY, "composer", name, spec)


def _dotnet_tool(ctx: _Ctx, words: list[str]) -> None:
    version = _opt(words, ("--version",))
    value = {"--version", "--add-source", "--configfile", "--tool-path", "--framework", "-a", "--arch",
             "--verbosity", "-v", "--tool-manifest"}  # fmt: skip
    for name in _args(words, value):
        spec = f"{name} --version {version}" if version else name
        if _VARIABLE.search(name) or (version and _VARIABLE.search(version)):
            ctx.variable("nuget", "" if _VARIABLE.search(name) else name, spec)
        elif not version:
            ctx.unchecked(Unchecked.NO_VERSION, "nuget", name, spec)
        elif re.fullmatch(r"\d+(?:\.\d+){1,3}(?:-[0-9A-Za-z.-]+)?", version):
            ctx.dep("nuget", name, version)
        else:
            ctx.unchecked(Unchecked.RANGE_ONLY, "nuget", name, spec)


# --- dispatch -------------------------------------------------------------------------------------------------------

_PYTHON = re.compile(r"python(?:\d(?:\.\d+)?)?(?:\.exe)?|py")


def _with_value_skipped(words: list[str], with_value: set[str]) -> int:
    """Index of the first positional word (the subcommand), skipping leading options."""
    i = 0
    while i < len(words) and words[i].startswith("-"):
        i += 2 if words[i] in with_value and "=" not in words[i] else 1
    return i


def _dispatch(words: list[str]) -> tuple[str, Callable[[_Ctx], None]] | None:
    """(command as shown, reader) for a command that installs packages by name; None for any other."""
    if not words:
        return None
    tool = words[0].rsplit("/", 1)[-1]
    rest = words[1:]
    if _PYTHON.fullmatch(tool) and len(rest) >= 2 and rest[0] == "-m":
        tool, rest = rest[1], rest[2:]
    if tool in ("pip", "pip3") or re.fullmatch(r"pip3\.\d+", tool):
        if rest[:1] == ["install"]:
            return "pip install", lambda c: _pip_install(c, rest[1:])
        return None
    if tool == "uv":
        if rest[:2] == ["pip", "install"]:
            return "uv pip install", lambda c: _pip_install(c, rest[2:])
        if rest[:2] in (["tool", "install"], ["tool", "run"]):
            return f"uv tool {rest[1]}", lambda c: _tool(c, rest[2:])
        return None
    if tool == "uvx":
        return "uvx", lambda c: _tool(c, rest)
    if tool == "pipx" and rest[:1] in (["install"], ["run"], ["inject"]):
        sub = rest[0]
        return f"pipx {sub}", lambda c: _pipx(c, sub, rest[1:])
    if tool in ("npm", "pnpm", "yarn", "bun"):
        i = _with_value_skipped(rest, _NPM_VALUE)
        sub, tail = (rest[i], rest[i + 1 :]) if i < len(rest) else ("", [])
        if tool == "yarn" and sub == "global" and tail[:1] == ["add"]:
            return "yarn global add", lambda c: _npm_specs(c, tail[1:])
        if sub in _NPM_INSTALL and not (tool == "yarn" and sub == "install"):
            return f"{tool} {sub}", lambda c: _npm_specs(c, tail)
        if (tool, sub) in (("npm", "exec"), ("npm", "x"), ("pnpm", "dlx"), ("yarn", "dlx"), ("bun", "x")):
            return f"{tool} {sub}", lambda c: _npx(c, tail)
        return None
    if tool in ("npx", "pnpx", "bunx"):
        return tool, lambda c: _npx(c, rest)
    if tool == "go" and rest[:1] in (["install"], ["get"], ["run"]):
        sub = rest[0]
        return f"go {sub}", lambda c: _go(c, sub, rest[1:])
    if tool in ("cargo", "cargo-binstall"):
        sub_i = 0 if tool == "cargo-binstall" else 1
        if tool == "cargo" and rest[:1] not in (["install"], ["binstall"]):
            return None
        name = "cargo binstall" if tool == "cargo-binstall" else f"cargo {rest[0]}"
        return name, lambda c: _cargo(c, rest[sub_i:])
    if tool == "gem" and rest[:1] == ["install"]:
        return "gem install", lambda c: _gem(c, rest[1:])
    if tool == "composer":
        i = 1 if rest[:1] == ["global"] else 0
        if rest[i : i + 1] == ["require"]:
            return " ".join(["composer", *rest[: i + 1]]), lambda c: _composer(c, rest[i + 1 :])
        return None
    if tool == "dotnet" and rest[:2] in (["tool", "install"], ["tool", "update"]):
        return f"dotnet tool {rest[1]}", lambda c: _dotnet_tool(c, rest[2:])
    return None


def _npm_specs(ctx: _Ctx, words: list[str]) -> None:
    for spec in _args(words, _NPM_VALUE):
        npm_spec(ctx, spec)


def _tool(ctx: _Ctx, words: list[str]) -> None:
    """uv tool install / uv tool run / uvx: one package (`--from` names it when the command is a bin), plus `--with`."""
    for i, w in enumerate(words):
        if w in ("--with", "-w") and i + 1 < len(words):
            pip_spec(ctx, words[i + 1], at_version=True)
    src = _opt(words, ("--from",))
    if src:
        pip_spec(ctx, src, at_version=True)
        return
    args = _args(words, _PIP_VALUE | {"-w"})
    if args:
        pip_spec(ctx, args[0], at_version=True)


def _pipx(ctx: _Ctx, sub: str, words: list[str]) -> None:
    spec = _opt(words, ("--spec",))
    args = _args(words, _PIP_VALUE)
    if sub == "inject":
        for a in args[1:]:
            pip_spec(ctx, a)
    elif spec:
        pip_spec(ctx, spec)
    elif args:
        pip_spec(ctx, args[0])


def _shell_c(words: list[str]) -> str | None:
    """The script of `sh -c 'script'` (also `bash -ec`, `bash -e -c`), read like any other."""
    if not words or words[0].rsplit("/", 1)[-1] not in _SHELLS:
        return None
    i = 1
    while i < len(words) and words[i][:1] in ("-", "+") and not words[i].startswith("--"):
        if words[i][0] == "-" and "c" in words[i][1:]:
            return words[i + 1] if i + 1 < len(words) else None
        i += 2 if words[i] in ("-o", "+o", "-O", "+O") else 1  # `-o pipefail` takes a value
    return None


def installs(script: str, src: str, first_line: int = 1) -> list[Item]:
    """Every package the commands in `script` install by name, as a dependency (exact version) or unchecked entry."""
    out: list[Item] = []
    too_long: list[int] = []
    for cmd in commands(script, first_line, too_long):
        words = _strip_prefixes(cmd.words)
        if inner := _shell_c(words):
            out += installs(inner, src, cmd.line)
            continue
        found = _dispatch(words)
        if found is None:
            continue
        name, read = found
        read(_Ctx(src, cmd.line, name, out))
    for n in too_long:
        why = f"line {n} is over {MAX_LINE // 1024} KB, not read"
        out.append(UnresolvedDependency(reason=Unchecked.LOCKFILE_UNREADABLE, source=src, line=n, detail=why))
    return out


# --- Dockerfiles ----------------------------------------------------------------------------------------------------

_INSTRUCTION = re.compile(r"^\s*([A-Za-z]+)(?:\s+(.*))?$", re.S)
_HEREDOC = re.compile(r"(?<!<)<<(?!<)-?\s*([\"']?)([A-Za-z_][A-Za-z0-9_]*)\1")  # `<<<` is a herestring
_DOCKER_VAR = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?::?[-+][^}]*)?\}|([A-Za-z_][A-Za-z0-9_]*))")


def _docker_vars(text: str, env: bool) -> list[tuple[str, str | None, bool]]:
    """`ARG name[=default] ...` or `ENV name=value ...` (or `ENV name value`): (name, literal value, whether a value
    is given). The value is None when it's set from a variable, which isn't known. Past MAX_LINE it isn't lexed
    (shlex's time grows with the square of a word's length): the names it sets become unknown."""
    if len(text) > MAX_LINE:
        names = _ASSIGNED.findall(text) or text.split(None, 1)[:1]
        return [(n, None, True) for n in names]
    try:
        words = shlex.split(text)
    except ValueError:
        return []
    if env and len(words) == 2 and "=" not in words[0]:  # ENV name value
        return [(words[0], None if _VARIABLE.search(words[1]) else words[1], True)]
    out: list[tuple[str, str | None, bool]] = []
    for w in words:
        k, sep, v = w.partition("=")
        out.append((k, v if sep and not _VARIABLE.search(v) else None, bool(sep)))
    return out


def _from(body: str) -> tuple[str, str | None]:
    """`FROM [--platform=...] image [AS name]`: (image, stage name), lowercased as Docker compares them."""
    words = [w for w in body.split() if not w.startswith("--")]
    image = words[0].lower() if words else ""
    name = words[2].lower() if len(words) >= 3 and words[1].lower() == "as" else None
    return image, name


def _subst(s: str, known: dict[str, str | None]) -> str:
    return _DOCKER_VAR.sub(lambda m: known.get(m.group(1) or m.group(2)) or m.group(0), s)


MAX_STAGES = 256


def dockerfile(text: str, src: str) -> list[Item]:
    """Packages installed by `RUN` instructions (shell form, exec form, and heredocs). `ARG` defaults and `ENV` values
    are substituted with Docker's scoping: a stage sees its own `ARG`s and `ENV`s, a global `ARG` (before the first
    `FROM`) only where the stage declares it again, and the `ENV`s of the stage it starts from. A build argument
    passed at build time may differ."""
    out: list[Item] = []
    global_args: dict[str, str | None] = {}
    stage_env: dict[str, dict[str, str | None]] = {}  # each named stage's ENV, for a stage built FROM it
    env: dict[str, str | None] = {}
    known: dict[str, str | None] = {}  # what $NAME is in the current stage; None: set, but not to a known value
    in_stage = False
    stages = 0
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        start = i
        buf = [lines[i]]
        while buf[-1].rstrip().endswith("\\") and i + 1 < len(lines):
            i += 1
            nxt = lines[i]
            # comment lines and (as BuildKit reads them) empty lines inside a continued instruction are skipped
            if not nxt.strip() or nxt.lstrip().startswith("#"):
                continue
            buf[-1] = buf[-1].rstrip()[:-1]
            buf.append(nxt)
        i += 1
        if lines[start].lstrip().startswith("#"):
            continue
        m = _INSTRUCTION.match("\n".join(buf))
        if m is None:
            continue
        kw, body = m.group(1).upper(), (m.group(2) or "")
        if kw == "FROM":
            image, name = _from(body)
            stages += 1  # past MAX_STAGES, a stage's ENV isn't inherited: unknown, never guessed
            env = dict(stage_env.get(image, {})) if stages <= MAX_STAGES else {}
            known = dict(env)
            in_stage = True
            if name:
                stage_env[name] = env
            continue
        if kw == "ARG":
            for k, v, given in _docker_vars(body, env=False):
                if not in_stage:
                    global_args[k] = v
                elif k not in env:  # an ENV of the same name wins, also one from the parent stage (Docker's rule)
                    known[k] = v if given else global_args.get(k)  # `ARG NAME` takes the global default, if any
            continue
        if kw == "ENV":
            for k, v, _ in _docker_vars(body, env=True):
                env[k] = known[k] = v
            continue
        if kw != "RUN":
            continue
        while body.startswith("--"):  # --mount=..., --network=..., --security=...
            body = body.split(None, 1)[1] if " " in body.strip() else ""
        if body.lstrip().startswith("["):
            out += _exec_form(body, src, start + 1)
            continue
        if hd := _HEREDOC.search(body):
            script, j = [], i
            while j < len(lines) and lines[j].strip() != hd.group(2):
                script.append(lines[j])
                j += 1
            out += installs(_subst("\n".join(script), known), src, i + 1)
            body = body[: hd.start()] + body[hd.end() :]
            i = j + 1
        out += installs(_subst(body.replace("\n", " "), known), src, start + 1)
    return out


def _exec_form(body: str, src: str, line: int) -> list[Item]:
    try:
        words = json.loads(body)
    except ValueError:
        return []
    if not isinstance(words, list) or not all(isinstance(w, str) for w in words):
        return []
    if len(words) >= 3 and words[0].rsplit("/", 1)[-1] in ("sh", "bash", "ash", "dash") and words[1] == "-c":
        return installs(words[2], src, line)
    return installs(shlex.join(words), src, line)
