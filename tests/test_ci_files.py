"""Dependencies in CI files and Dockerfiles (F-236): the actions workflows and composite actions use, and (unless
--no-ci-files) the packages scripts install by name; the actions' refs and `go install` paths pinned down when
scanning."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from limbowatch.http import HttpClient
from limbowatch.inventory import ci, installs, osv_scanner
from limbowatch.models import Dependency, Inventory, Unchecked, UnresolvedDependency
from limbowatch.versions import affected
from limbowatch.watch import mapping, pins
from limbowatch.watch.match import match
from test_match import index, rec


def deps(items: list[Any]) -> list[tuple[str, str, str, int]]:
    return [(d.ecosystem, d.name, d.version, d.line) for d in items if isinstance(d, Dependency)]


def unchecked(items: list[Any]) -> list[tuple[Unchecked, str, str]]:
    return [(u.reason, u.ecosystem, u.name) for u in items if isinstance(u, UnresolvedDependency)]


# --- install commands ------------------------------------------------------------------------------------------------


def test_pip_and_its_relatives() -> None:
    got = installs.installs(
        "sudo -E pip install --no-cache-dir -U pip requests==2.31.0 'django>=4' Flask[async]===3.0.3 "
        "git+https://github.com/a/b.git ./vendored -r requirements.txt -i https://mirror/simple .\n"
        "python3.12 -m pip install --target /opt poetry==1.8.3 -e ../lib\n"
        "uv pip install --system 'httpx==0.27.0; python_version > \"3.8\"'\n"
        "uvx ruff@0.6.9 check . && uvx --from 'black==24.4.2' black . && uvx twine upload dist/*\n"
        "uv tool install --with mypy==1.11.0 pre-commit==3.7.1\n"
        "pipx install pdm==2.18.1; pipx run --spec cowsay==6.1 cowsay moo; pipx inject pdm pdm-backend==2.3.3\n",
        "ci.yml",
        10,
    )
    assert deps(got) == [
        ("pip", "requests", "2.31.0", 10), ("pip", "Flask", "3.0.3", 10), ("pip", "poetry", "1.8.3", 11),
        ("pip", "httpx", "0.27.0", 12), ("pip", "ruff", "0.6.9", 13), ("pip", "black", "24.4.2", 13),
        ("pip", "mypy", "1.11.0", 14), ("pip", "pre-commit", "3.7.1", 14), ("pip", "pdm", "2.18.1", 15),
        ("pip", "cowsay", "6.1", 15), ("pip", "pdm-backend", "2.3.3", 15),
    ]  # fmt: skip
    assert unchecked(got) == [
        (Unchecked.NO_VERSION, "pip", "pip"), (Unchecked.RANGE_ONLY, "pip", "django"),
        (Unchecked.VCS, "pip", "git+https://github.com/a/b.git"), (Unchecked.PATH, "pip", "./vendored"),
        (Unchecked.PATH, "pip", "../lib"), (Unchecked.NO_VERSION, "pip", "twine"),
    ]  # fmt: skip
    assert all(d.installed_by for d in got if isinstance(d, Dependency))
    assert next(u for u in got if isinstance(u, UnresolvedDependency)).detail == "pip install pip"


def test_npm_yarn_pnpm_bun_and_npx() -> None:
    got = installs.installs(
        "npm install -g @angular/cli@17.3.0 typescript@^5 eslint@latest left-pad user/repo ./pkg.tgz\n"
        "npm ci && npm install && yarn install && yarn global add serve@14.2.1\n"
        "npx -y prettier@3.3.3 --check . ; npx --package=@scope/tool@1.0.0 tool run; npm exec -- cowsay@1.6.0 hi\n"
        "pnpm --dir web add -g pnpm@9.1.0 && pnpm dlx create-vite@5.5.2 app && bunx vitest && bun add zod@=3.23.8\n",
        "Dockerfile",
    )
    assert deps(got) == [
        ("npm", "@angular/cli", "17.3.0", 1), ("npm", "serve", "14.2.1", 2), ("npm", "prettier", "3.3.3", 3),
        ("npm", "@scope/tool", "1.0.0", 3), ("npm", "cowsay", "1.6.0", 3), ("npm", "pnpm", "9.1.0", 4),
        ("npm", "create-vite", "5.5.2", 4), ("npm", "zod", "3.23.8", 4),
    ]  # fmt: skip
    assert unchecked(got) == [
        (Unchecked.RANGE_ONLY, "npm", "typescript"), (Unchecked.NO_VERSION, "npm", "eslint"),
        (Unchecked.NO_VERSION, "npm", "left-pad"), (Unchecked.VCS, "npm", "user/repo"),
        (Unchecked.PATH, "npm", "./pkg.tgz"), (Unchecked.NO_VERSION, "npm", "vitest"),
    ]  # fmt: skip


def test_go_cargo_gem_composer_dotnet() -> None:
    got = installs.installs(
        "GOFLAGS=-mod=mod go install -ldflags='-s -w' golang.org/x/tools/gopls@v0.16.1 "
        "github.com/x/y@latest ./cmd/...\n"
        "go run github.com/a/b/cmd/c@v1.2.3 --flag x@v9.9.9 && go get github.com/a/b@main && go get ./...\n"
        "cargo install ripgrep --version 14.1.0 --locked; cargo install cargo-audit@0.20.0 fd-find\n"
        "cargo install --git https://github.com/x/tool tool; cargo binstall just@1.36.0\n"
        "gem install bundler -v 2.5.6 && gem install rake:13.1.0 rails && gem install pg -v '~> 1.5'\n"
        "composer global require phpstan/phpstan:1.11.0 laravel/pint && composer require psr/log 3.0.2\n"
        "dotnet tool install -g dotnet-ef --version 8.0.4 && dotnet tool update -g dotnet-format\n",
        "build.sh",
    )
    assert deps(got) == [
        ("go", "golang.org/x/tools/gopls", "v0.16.1", 1), ("go", "github.com/a/b/cmd/c", "v1.2.3", 2),
        ("rust", "ripgrep", "14.1.0", 3), ("rust", "cargo-audit", "0.20.0", 3), ("rust", "just", "1.36.0", 4),
        ("rubygems", "bundler", "2.5.6", 5), ("rubygems", "rake", "13.1.0", 5),
        ("composer", "phpstan/phpstan", "1.11.0", 6), ("composer", "psr/log", "3.0.2", 6),
        ("nuget", "dotnet-ef", "8.0.4", 7),
    ]  # fmt: skip
    assert unchecked(got) == [
        (Unchecked.NO_VERSION, "go", "github.com/x/y"), (Unchecked.VCS, "go", "github.com/a/b"),
        (Unchecked.NO_VERSION, "rust", "fd-find"), (Unchecked.VCS, "rust", "tool"),
        (Unchecked.NO_VERSION, "rubygems", "rails"), (Unchecked.RANGE_ONLY, "rubygems", "pg"),
        (Unchecked.NO_VERSION, "composer", "laravel/pint"), (Unchecked.NO_VERSION, "nuget", "dotnet-format"),
    ]  # fmt: skip


def test_go_paths_are_checked_before_they_reach_a_url() -> None:
    got = installs.installs("go install ../../x/y@v1.0.0 example.com/a/../b@v1.0.0 golang.org/x/vuln@v1.1.3", "a.sh")
    assert deps(got) == [("go", "golang.org/x/vuln", "v1.1.3", 1)]
    assert unchecked(got) == [(Unchecked.PATH, "go", "../../x/y"), (Unchecked.PATH, "go", "example.com/a/../b")]
    assert installs.go_path("gopkg.in/yaml.v3") and not installs.go_path("Example.com/x")


def test_variables_comments_and_other_commands() -> None:
    got = installs.installs(
        'pip install "poetry==$POETRY_VERSION" ${PKG}==1.0 tool==${{ inputs.version }}  # pip install nope==1.0\n'
        "echo pip install shown==1.0 | tee x; apt-get install -y python3-pip; brew install jq\n"
        "if true; then npm i -g corepack@0.29.4; fi\n"
        "pip install 'unterminated==1.0\n",
        "ci.yml",
    )
    names = {(u.name, u.detail) for u in got if isinstance(u, UnresolvedDependency)}
    assert ("poetry", "pip install poetry==$POETRY_VERSION: set by a variable") in names
    assert ("${PKG}==1.0", "pip install ${PKG}==1.0: set by a variable") in names
    assert ("tool", "pip install tool==${GITHUB_EXPRESSION}: set by a variable") in names
    assert not any("nope" in n or "shown" in n for n, _ in names)
    assert deps(got) == [("npm", "corepack", "0.29.4", 3)]  # an unclosed quote: split on spaces, still read
    assert any(u.line == 4 for u in got if isinstance(u, UnresolvedDependency))


def test_redirections_and_value_flags_are_not_packages() -> None:
    # Seen in real files (F-244): `2>` and the log file were read as packages, and so was uv's `--torch-backend cpu`
    got = installs.installs(
        "pnpm install --frozen-lockfile > /tmp/install.log 2>&1 || cat /tmp/install.log\n"
        "npm install -g tool@1.0.0 2>/dev/null >>log &>all <in\n"
        "uv pip install -r requirements/cpu.txt --torch-backend cpu\n"
        "pip install 'a>=1' \"b==2.0\"\n",
        "Dockerfile",
    )
    assert deps(got) == [("npm", "tool", "1.0.0", 2), ("pip", "b", "2.0", 4)]
    assert unchecked(got) == [(Unchecked.RANGE_ONLY, "pip", "a")]
    assert [u.installed_by for u in got if isinstance(u, UnresolvedDependency)] == ["pip install"]  # counted per file
    assert [c.words for c in installs.commands("a > f 2>&1; b 3<&0 x")] == [["a"], ["b", "x"]]


def test_a_quoted_version_bound_is_not_a_redirection() -> None:
    # The lexer drops quotes, so `-v '>=7'` reaches the reader as `>=7`. Read as a redirection, it took the next
    # package along as its target, and that package went unreported. `&>` used to end the command at `&`.
    got = installs.installs(
        "gem install rails -v '>=7'\n"
        "cargo install foo --version '<2' && cargo install bar --version =1.2.3\n"
        "pip install a &> log b==1.0 &>>log2 c==2.0; pnpm install 2>&-; pip install d==3.0 >&2\n",
        "Dockerfile",
    )
    assert deps(got) == [("rust", "bar", "1.2.3", 2), ("pip", "b", "1.0", 3), ("pip", "c", "2.0", 3),
                         ("pip", "d", "3.0", 3)]  # fmt: skip
    assert unchecked(got) == [(Unchecked.RANGE_ONLY, "rubygems", "rails"), (Unchecked.RANGE_ONLY, "rust", "foo"),
                              (Unchecked.NO_VERSION, "pip", "a")]  # fmt: skip


def test_command_substitution_is_a_variable() -> None:
    # Seen in real Dockerfiles (F-244): the version is whatever the command prints, not a range
    got = installs.installs(
        'npm i -g pnpm@$(node -p \'require("./package.json").packageManager.split("@")[1]\')\n'
        'pip install "tool==$(cat VERSION)"\n'
        'uv pip install "$@"; npm install "${packages[@]}"\n',
        "Dockerfile",
    )
    assert [(u.reason, u.name, u.detail.rsplit(": ", 1)[-1]) for u in got if isinstance(u, UnresolvedDependency)] == [
        (Unchecked.NO_VERSION, "pnpm", "set by a variable"),
        (Unchecked.NO_VERSION, "tool", "set by a variable"),
        (Unchecked.NO_VERSION, "$@", "set by a variable"),
        (Unchecked.NO_VERSION, "${packages[@]}", "set by a variable"),
    ]


def test_dockerfile_run_instructions() -> None:
    text = "\n".join([
        "# syntax=docker/dockerfile:1",
        "ARG POETRY_VERSION=1.8.3",
        "FROM python:3.12-slim AS build",
        "ENV NODE_VERSION 20.1.0",
        "ENV PM2=5.4.0 OTHER=$HOME",
        "RUN --mount=type=cache,target=/root/.cache pip install \\",
        "    # a comment inside the instruction",
        "    poetry==${POETRY_VERSION} \\",
        "    httpx==0.27.0",
        'RUN ["pip", "install", "flask==3.0.3"]',
        'RUN ["/bin/sh", "-c", "npm i -g yarn@1.22.22"]',
        "RUN <<EOF",
        "set -e",
        "npm i -g pm2@$PM2",
        "EOF",
        "run pip install uvicorn",
        "COPY pip.conf /etc/",
        'RUN ["not json',
    ])  # fmt: skip
    got = installs.dockerfile(text, "Dockerfile")
    assert deps(got) == [
        ("pip", "httpx", "0.27.0", 6), ("pip", "flask", "3.0.3", 10),
        ("npm", "yarn", "1.22.22", 11), ("npm", "pm2", "5.4.0", 14),
    ]  # fmt: skip
    # a global ARG (before FROM) is empty in a stage that doesn't declare it again, as in Docker
    assert unchecked(got) == [(Unchecked.NO_VERSION, "pip", "poetry"), (Unchecked.NO_VERSION, "pip", "uvicorn")]
    assert got[-1].line == 16


def test_dockerfile_args_and_envs_are_scoped_to_their_stage() -> None:
    text = "\n".join([
        "ARG GLOBAL=1.0.0",
        "FROM node AS base",
        "ARG V=2.0.0",
        "ENV E=3.0.0",
        "ARG GLOBAL",
        "RUN npm i -g a@$V b@$E c@$GLOBAL",
        "FROM node",
        "ARG V",
        "RUN npm i -g d@$V e@$E f@$GLOBAL",
        "FROM base AS child",
        "RUN npm i -g g@$E h@$V",
    ])  # fmt: skip
    got = installs.dockerfile(text, "Dockerfile")
    assert [(d[1], d[2]) for d in deps(got)] == [("a", "2.0.0"), ("b", "3.0.0"), ("c", "1.0.0"), ("g", "3.0.0")]
    assert [u[2] for u in unchecked(got)] == ["d", "e", "f", "h"]  # another stage's ARG, or none: not known


def test_dockerfile_edge_cases_from_review() -> None:
    # a herestring isn't a heredoc; an empty line inside a continued RUN is skipped, as BuildKit does
    got = installs.dockerfile("FROM x\nRUN cat <<< 'hello'\nRUN pip install a==1.0 \\\n\n    b==2.0", "Dockerfile")
    assert [(d[1], d[2]) for d in deps(got)] == [("a", "1.0"), ("b", "2.0")]
    # `#` inside a word isn't a comment; the rest of the instruction is read
    got = installs.dockerfile(
        "FROM x\nRUN pip install git+https://github.com/a/b.git#egg=b \\\n    && pip install requests==2.0.0", "D"
    )
    assert [(d[1], d[2]) for d in deps(got)] == [("requests", "2.0.0")]


def test_shell_comments_prefixes_and_nested_scripts() -> None:
    def names(script: str) -> list[str]:
        return [x.name for x in installs.installs(script, "ci.yml")]

    assert names("pip install foo==1.0 && echo a#b && npm i -g bar@1.0.0") == ["foo", "bar"]
    assert names("python -m pip install pip==24.0 && [ $# -gt 0 ] && pip install bar==2.0") == ["pip", "bar"]
    got = names("npm install user/repo#v1 && pip install x==2.0  # a comment: pip install y==1")
    assert got == ["user/repo#v1", "x"]
    assert names("echo '# not a comment' && pip install q==1.0") == ["q"]
    assert names("if pip install foo==1.0; then echo; fi\nwhile pip install w==1.0; do :; done") == ["foo", "w"]
    assert names("timeout 300 pip install t==1.0\ntimeout -s KILL 5m pip install u==1.0") == ["t", "u"]
    assert names("env -i -u HOME PATH=/x pip install e==1.0\nnice -n 5 pip install n==1.0") == ["e", "n"]
    assert names("bash -ec 'pip install s==1.0 && npm i -g t@2.0.0'\nsh -e -c \"gem install r -v 1.0\"") == [
        "s", "t", "r"]  # fmt: skip
    # a GitHub expression is one variable, found in linear time even when unclosed
    assert names("pip install x==${{ matrix.v }}") == ["x"]
    got = installs.installs("${{" * 50_000 + " x\npip install z==1.0", "ci.yml")  # a line over 32 KB isn't lexed
    assert [(type(x).__name__, x.name, x.line) for x in got] == [("Dependency", "z", 2),
                                                                ("UnresolvedDependency", "", 1)]  # fmt: skip


def test_logical_lines_and_commands() -> None:
    assert list(installs.logical_lines("a \\\n b\nc", 5)) == [("a   b", 5), ("c", 7)]
    assert [c.words for c in installs.commands("a x && b; c | d\n(e)")] == [["a", "x"], ["b"], ["c"], ["d"], ["e"]]


# --- CI files --------------------------------------------------------------------------------------------------------

WORKFLOW = """\
name: ci
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pip install tox==4.18.0
      - name: many
        run: |
          echo start
          npm install -g npm@10.8.3
      - run: >
          go install
          golang.org/x/vuln/cmd/govulncheck@v1.1.3
  other: &shared
    steps:
      - run: gem install rake:13.1.0
  again: *shared
"""

ACTION = """\
name: composite
runs:
  using: composite
  steps:
    - uses: actions/setup-python@0b93645e9fea7318ecaed2b359559ac225c90a2b
    - uses: ./local-action
    - uses: docker://alpine:3
    - uses: owner/repo/sub/path@v2.1.0
    - shell: bash
      run: pip install pyyaml==6.0.2
"""

GITLAB = """\
spec:
  inputs:
    stage:
      default: test
---
include:
  - component: gitlab.com/components/sast/sast@2.0.4
  - local: ci/other.yml
default:
  before_script:
    - pip install -U pip==24.2
.template:
  script:
    - npm i -g @redocly/cli@1.25.0
build:
  extends: .template
  image: node:20
  script:
    - - cargo install just@1.36.0
    - !reference [.template, script]
  after_script: gem install bundler -v 2.5.6
"""


def test_workflow_run_steps_with_lines() -> None:
    got = ci.workflow(WORKFLOW, ".github/workflows/ci.yml")
    assert deps(got) == [
        ("pip", "tox", "4.18.0", 8),
        ("npm", "npm", "10.8.3", 12),
        ("go", "golang.org/x/vuln/cmd/govulncheck", "v1.1.3", 14),
        ("rubygems", "rake", "13.1.0", 18),
    ]  # fmt: skip  (an alias is the same steps, read once; a folded `>` value keeps its first line)


def test_composite_action_uses_and_runs() -> None:
    always = ci.composite_action(ACTION, "act/action.yml", install_commands=False)
    assert deps(always) == [
        ("actions", "actions/setup-python", "0b93645e9fea7318ecaed2b359559ac225c90a2b", 5),
        ("actions", "owner/repo", "v2.1.0", 8),
    ]
    assert deps(ci.composite_action(ACTION, "act/action.yml", install_commands=True))[-1] == (
        "pip", "pyyaml", "6.0.2", 10)  # fmt: skip


def test_gitlab_ci_scripts_and_components() -> None:
    got = ci.gitlab_ci(GITLAB, ".gitlab-ci.yml")
    assert deps(got) == [
        ("pip", "pip", "24.2", 11), ("npm", "@redocly/cli", "1.25.0", 14), ("rust", "just", "1.36.0", 19),
        ("rubygems", "bundler", "2.5.6", 21),
    ]  # fmt: skip
    [comp] = [u for u in got if isinstance(u, UnresolvedDependency)]
    assert (comp.reason, comp.name, comp.version, comp.line) == (Unchecked.UPSTREAM_OFF_GITHUB,
                                                                 "components/sast/sast", "2.0.4", 7)  # fmt: skip
    assert comp.detail == "a GitLab CI component on gitlab.com" and comp.ecosystem == "gitlab component"


def test_file_kinds() -> None:
    assert all(ci.is_dockerfile(p) for p in ("Dockerfile", "a/Dockerfile.dev", "x.dockerfile", "Containerfile"))
    assert not any(ci.is_dockerfile(p) for p in ("Dockerfile.dockerignore", "dockerfile.md", "docs/Docker.md"))
    assert ci.is_workflow(".github/workflows/a.yaml") and ci.is_workflow("sub/.github/workflows/b.yml")
    assert not ci.is_workflow(".github/workflows/sub/c.yml") and not ci.is_workflow(".github/dependabot.yml")
    assert ci.is_gitlab_ci(".gitlab-ci.yml") and ci.is_gitlab_ci("ci/deploy.gitlab-ci.yml")
    assert ci.is_action("a/action.yml") and not ci.is_action("a/myaction.yml")


def _tree(root: Path) -> None:
    files = {
        ".github/workflows/ci.yml": WORKFLOW,
        ".github/actions/setup/action.yml": ACTION,
        ".gitlab-ci.yml": GITLAB,
        "Dockerfile": "FROM python:3.12\nRUN pip install flask==3.0.3\n",
        "node_modules/x/action.yml": ACTION,
        "broken/action.yaml": "runs: [unclosed\n",
    }
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)


def test_detect_reads_composite_actions_always_and_the_rest_with_ci_files(tmp_path: Path) -> None:
    _tree(tmp_path)
    plain = ci.detect(tmp_path)
    assert {(d.source, d.name) for d in plain.dependencies} == {
        (".github/actions/setup/action.yml", "actions/setup-python"), (".github/actions/setup/action.yml", "owner/repo")
    }  # fmt: skip
    assert [(u.reason, u.source) for u in plain.unresolved] == [(Unchecked.LOCKFILE_UNREADABLE, "broken/action.yaml")]
    full = ci.detect(tmp_path, install_commands=True)
    assert set(full.sources) == {".github/actions/setup/action.yml", ".github/workflows/ci.yml", ".gitlab-ci.yml",
                                 "Dockerfile"}  # fmt: skip
    assert ("pip", "flask", "3.0.3", 2) in deps(full.dependencies)


def test_detect_safely_never_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: Any, **k: Any) -> Any:
        raise RuntimeError("x")

    monkeypatch.setattr(ci, "detect", boom)
    [u] = ci.detect_safely(tmp_path).unresolved
    assert u.reason is Unchecked.LOCKFILE_UNREADABLE and "RuntimeError" in u.detail


def test_combine_keeps_npx_of_a_locked_package_out() -> None:
    lock = Dependency(ecosystem="npm", name="vitest", version="4.1.12", source="package-lock.json")
    inv = Inventory(dependencies=(lock,), unresolved=(UnresolvedDependency(reason=Unchecked.NO_LOCKFILES, source="."),))
    found = ci.Found(
        dependencies=[Dependency(ecosystem="pip", name="tox", version="4.18.0", source="ci.yml", installed_by="x")],
        unresolved=[
            UnresolvedDependency(reason=Unchecked.NO_VERSION, source="ci.yml", name="vitest", ecosystem="npm",
                                 detail="npx vitest"),
            UnresolvedDependency(reason=Unchecked.NO_VERSION, source="ci.yml", name="vitest", ecosystem="npm",
                                 detail="pnpm dlx vitest"),
            UnresolvedDependency(reason=Unchecked.NO_VERSION, source="ci.yml", name="wrangler", ecosystem="npm",
                                 detail="npx wrangler"),
        ],
        sources=["ci.yml"],
    )  # fmt: skip
    out = ci.combine(inv, found)
    assert [d.name for d in out.dependencies] == ["tox", "vitest"]  # by file
    # "no supported lockfile" stays: CI files don't declare the project's own dependencies (review of 0.1.0a23)
    assert [u.detail for u in out.unresolved] == ["", "pnpm dlx vitest", "npx wrangler"]
    assert out.sources == ("ci.yml",)


# --- OSV-Scanner's reading of workflows ------------------------------------------------------------------------------


def test_osv_scanner_runs_with_the_actions_plugin_added() -> None:
    cmd = osv_scanner.command("osv-scanner", Path("/p"), Path("/db"))
    assert cmd[cmd.index("--x-plugins") + 1] == "github/actions" and "--x-no-default-plugins" not in cmd


def test_workflow_actions_from_osv_scanner_output(tmp_path: Path) -> None:
    (tmp_path / ".github/workflows").mkdir(parents=True)
    (tmp_path / ".github/workflows/ci.yml").write_text("jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n")
    data = {"results": [{"source": {"path": str(tmp_path / ".github/workflows/ci.yml"), "type": "lockfile"},
                         "packages": [{"package": {"name": "actions/checkout", "version": "v4",
                                                   "ecosystem": "GitHub Actions"}}]}]}  # fmt: skip
    inv = osv_scanner.parse(data, "", 0, tmp_path, lambda p: p.read_text())
    assert [(d.ecosystem, d.name, d.version, d.line) for d in inv.dependencies] == [
        ("actions", "actions/checkout", "v4", 4)
    ]


@pytest.mark.skipif(shutil.which("osv-scanner") is None, reason="osv-scanner not installed")
def test_osv_scanner_reads_workflow_actions(tmp_path: Path) -> None:
    (tmp_path / ".github/workflows").mkdir(parents=True)
    (tmp_path / ".github/workflows/ci.yml").write_text(WORKFLOW)
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    inv = osv_scanner.run(tmp_path, resolve_maven=False)
    assert ("actions", "actions/checkout", "v4") in {(d.ecosystem, d.name, d.version) for d in inv.dependencies}


# --- at scan time ----------------------------------------------------------------------------------------------------

SHA = "11bd71901bbe5b1630ceea73d27597364c9af683"
TAGS = {"v4": SHA, "v4.2.2": SHA, "4.2.2": SHA, "v4.2.1": "aa" * 20, "latest": SHA, "v5": "bb" * 20}


def action(version: str) -> Dependency:
    return Dependency(ecosystem="actions", name="actions/checkout", version=version, source="ci.yml", line=7)


def test_best_release_at_a_commit() -> None:
    assert pins.best_release(TAGS, SHA) == "4.2.2"
    assert pins.best_release(TAGS, SHA[:7]) == "4.2.2"
    assert pins.best_release(TAGS, "bb" * 20) is None  # only a moving major tag points there
    assert pins.best_release({"v1.0.0": "c" * 40, "v1.0.0-rc.1": "c" * 40}, "c" * 40) == "v1.0.0"


@pytest.mark.parametrize(
    ("ref", "online", "tags", "version", "detail"),
    [
        (SHA, True, TAGS, "4.2.2", None),
        ("v4", True, TAGS, "4.2.2", None),
        ("v4.2.1", True, TAGS, "v4.2.1", None),
        ("v4.2.1", False, None, "v4.2.1", None),
        ("v5", True, TAGS, None, "“v5” isn't a semantic version such as v1.2.3, and no tag at its commit is"),
        # PEP 440 tags, as Limbowatch's own action had: not semantic versions, never compared as text (F-248)
        ("v0.1.0a15", True, {"v0.1.0a15": "dd" * 20}, None,
         "“v0.1.0a15” isn't a semantic version such as v1.2.3, and no tag at its commit is"),
        ("v0.1.0a15", True, {"v0.1.0a15": "dd" * 20, "v0.1.0-alpha.15": "dd" * 20}, "v0.1.0-alpha.15", None),
        ("dd" * 20, True, {"v0.1.0a15": "dd" * 20, "v1.2": "dd" * 20}, None,
         "pinned to commit dddddddddddd; its tags (“v0.1.0a15”, “v1.2”) aren't semantic versions such as v1.2.3"),
        ("dd" * 20, True, {t: "dd" * 20 for t in ("a", "b", "c", "d", "e")}, None,
         "pinned to commit dddddddddddd; its tags (“a”, “b”, “c” and 2 more) aren't semantic versions such as v1.2.3"),
        ("main", True, TAGS, None, "follows the branch or ref “main”, not a release"),
        ("cc" * 20, True, TAGS, None, "pinned to commit cccccccccccc; no release tag of github.com/actions/checkout "
                                      "points at that commit"),
        (SHA, True, None, None, f"pinned to commit {SHA[:12]}; the tags of github.com/actions/checkout couldn't be "
                                "listed"),
        ("v4", False, None, None, "pinned to “v4”; its release isn't looked up with --no-upstream"),
    ],
)  # fmt: skip
def test_action_ref_to_release(ref: str, online: bool, tags: dict[str, str] | None, version: str | None,
                               detail: str | None) -> None:  # fmt: skip
    got = pins.action(action(ref), tags, online)
    if version is not None:
        assert isinstance(got, Dependency) and got.version == version and got.line == 7
    else:
        assert isinstance(got, UnresolvedDependency) and got.reason is Unchecked.ACTION_RELEASE
        assert got.detail == detail and got.version == ref and got.name == "actions/checkout"


async def test_resolve_looks_up_each_repo_and_module_once(no_sleep: Any) -> None:
    calls: list[str] = []

    async def tags(url: str) -> dict[str, str] | None:
        calls.append(url)
        return TAGS

    gopls = Dependency(ecosystem="go", name="golang.org/x/tools/gopls", version="v0.16.1", source="Dockerfile",
                       installed_by="go install")  # fmt: skip
    locked = Dependency(ecosystem="go", name="golang.org/x/net", version="v0.30.0", source="go.mod")
    a = Inventory(dependencies=(action(SHA), action("main"), gopls, locked))
    b = Inventory(dependencies=(action("v4"), action("v4.2.2")))
    proxy = "https://proxy.golang.org"
    with respx.mock(assert_all_called=True) as router:
        router.get(f"{proxy}/golang.org/x/tools/gopls/@v/list").mock(return_value=httpx.Response(200, text="v0.16.1\n"))
        async with HttpClient(sleep=no_sleep) as http:
            ra, rb = await pins.resolve([a, b], http, online=True, tags=tags)
    assert calls == ["https://github.com/actions/checkout"]
    assert [(d.name, d.version, d.note) for d in ra.dependencies] == [
        ("actions/checkout", "4.2.2", f"commit {SHA[:12]} is 4.2.2"),
        ("golang.org/x/tools/gopls", "v0.16.1", None),  # a module of its own
        ("golang.org/x/net", "v0.30.0", None),
    ]
    assert [(u.reason, u.version) for u in ra.unresolved] == [(Unchecked.ACTION_RELEASE, "main")]
    assert [(d.version, d.note) for d in rb.dependencies] == [("4.2.2", "v4 is 4.2.2"), ("v4.2.2", None)]


async def test_resolve_moves_a_go_install_path_to_its_module(no_sleep: Any) -> None:
    path = "github.com/google/osv-scanner/v2/cmd/osv-scanner"
    d = Dependency(ecosystem="go", name=path, version="v2.7.1", source="Dockerfile", installed_by="go install")
    proxy = "https://proxy.golang.org/github.com/google/osv-scanner/v2"
    with respx.mock(assert_all_called=False) as router:
        router.get(f"{proxy}/cmd/osv-scanner/@v/list").mock(return_value=httpx.Response(404))
        router.get(f"{proxy}/cmd/@v/list").mock(return_value=httpx.Response(404))
        router.get(f"{proxy}/@v/list").mock(return_value=httpx.Response(200, text="v2.7.1\n"))
        async with HttpClient(sleep=no_sleep) as http:
            [r] = await pins.resolve([Inventory(dependencies=(d,))], http, online=True)
            [off] = await pins.resolve([Inventory(dependencies=(d,))], http, online=False)
    [got] = r.dependencies
    assert got.name == "github.com/google/osv-scanner/v2" and got.version == "v2.7.1"
    assert got.note == f"go install {path}, in the module github.com/google/osv-scanner/v2"
    assert off.dependencies == (d,)


async def test_an_action_maps_to_its_own_repo(no_sleep: Any) -> None:
    async with HttpClient(sleep=no_sleep) as http:
        m = await mapping.repo_of(http, action("4.2.2").model_copy(update={"name": "Actions/Checkout"}))
        bad = await mapping.repo_of(http, action("4.2.2").model_copy(update={"name": "evil/.."}))
    assert m.repo == "actions/checkout" and bad.repo is None
    assert mapping.action_repo("org/.github") == "org/.github"  # reusable workflows often live there
    assert [mapping.action_repo(n) for n in ("a/..", "a/.", "a/b%2f", "-a/b", "a/b?x", "a", "/b")] == [None] * 7


async def test_a_name_that_isnt_a_repo_is_never_looked_up(no_sleep: Any) -> None:
    async def tags(url: str) -> dict[str, str] | None:
        raise AssertionError(url)

    inv = Inventory(dependencies=(action(SHA).model_copy(update={"name": "evil/.."}),))
    async with HttpClient(sleep=no_sleep) as http:
        [r] = await pins.resolve([inv], http, online=True, tags=tags)
    [u] = r.unresolved
    assert u.reason is Unchecked.ACTION_RELEASE and u.detail == "“evil/..” isn't a GitHub repository name"


def test_action_versions_match_ranges() -> None:
    assert affected("actions", "v4.2.1", "< 4.2.2") is True
    assert affected("actions", "4.2.2", "< 4.2.2") is False
    assert affected("actions", "v45.0.7", ">= 1, <= 45.0.7") is True
    ix = index(rec("GHSA-a1", "tj-actions/changed-files", ("GitHub Actions", "tj-actions/changed-files", "< 46.0.1",
                                                           "46.0.1")))  # fmt: skip
    dep = Dependency(ecosystem="actions", name="tj-actions/changed-files", version="45.0.7", source="ci.yml")
    [f] = match(dep, ix, "tj-actions/changed-files")
    assert f.affected is True and f.fixed == "46.0.1"
    assert match(dep.model_copy(update={"version": "46.0.1"}), ix, "tj-actions/changed-files") == []


def test_cli_reads_ci_files_unless_told_not_to(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from limbowatch_cli import main as cli
    from typer.testing import CliRunner

    _tree(tmp_path)
    monkeypatch.setattr(cli, "_check_osv_scanner", lambda binary: None)
    monkeypatch.setattr(osv_scanner, "run", lambda path, binary, **k: Inventory(tool="osv-scanner test"))
    plain = CliRunner().invoke(cli.app, ["inventory", str(tmp_path), "--no-ci-files"])
    full = CliRunner().invoke(cli.app, ["inventory", str(tmp_path)])
    assert CliRunner().invoke(cli.app, ["inventory", str(tmp_path), "--ci-files"]).output == full.output
    assert plain.exit_code == 0 and full.exit_code == 0, plain.output + full.output
    assert "actions/setup-python" in plain.output and "flask" not in plain.output
    assert "pip       flask 3.0.3  Dockerfile:2" in full.output
    assert "components/sast/sast 2.0.4  upstream not on GitHub" in full.output


def test_action_ranges_in_the_feed_are_closed_by_a_version_never_a_commit() -> None:
    from limbowatch.versions import osv_ranges

    assert osv_ranges("actions", ">=1.13.2", "1.13.6") == (
        [{"type": "ECOSYSTEM", "events": [{"introduced": "1.13.2"}, {"fixed": "1.13.6"}]}], [])  # fmt: skip
    assert osv_ranges("actions", "*", "592ce1becb9b6824badc14a803bcd9268cbea382") is None
    assert osv_ranges("npm", ">= 1.0.0", "20240101") is not None  # digits only: a version


# --- review of 0.1.0a23 -----------------------------------------------------------------------------------------------


def test_best_release_never_compares_tags_as_text() -> None:
    c = "d" * 40
    assert pins.best_release({"v9.0.0": c, "v10.0.0": c, "v1.0.0-01": c}, c) == "v10.0.0"  # semver can't read -01
    assert pins.best_release({"v1.0.0-01": c}, c) is None  # nothing readable: reported, not guessed


def test_action_and_nuget_names_match_regardless_of_case() -> None:
    ix = index(rec("GHSA-1", "azure/setup-kubectl", ("GitHub Actions", "Azure/setup-kubectl", "< 4.0.0", "4.0.0")),
               rec("GHSA-2", "dotnet/ef", ("NuGet", "dotnet-ef", "< 8.0.1", "8.0.1")))  # fmt: skip
    kubectl = Dependency(ecosystem="actions", name="azure/setup-kubectl", version="v3.2.0", source="ci.yml")
    [f] = match(kubectl, ix, mapping.action_repo(kubectl.name))
    assert f.affected is True and f.ghsa_id == "GHSA-1"
    [g] = match(Dependency(ecosystem="nuget", name="dotnet-EF", version="8.0.0", source="Dockerfile"), ix, None)
    assert g.affected is True and g.ghsa_id == "GHSA-2"


def test_no_lockfile_notice_stays_when_only_workflows_were_read(tmp_path: Path) -> None:
    (tmp_path / ".github/workflows").mkdir(parents=True)
    (tmp_path / ".github/workflows/ci.yml").write_text("jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n")
    data = {"results": [{"source": {"path": str(tmp_path / ".github/workflows/ci.yml"), "type": "lockfile"},
                         "packages": [{"package": {"name": "actions/checkout", "version": "v4",
                                                   "ecosystem": "GitHub Actions"}}]}]}  # fmt: skip
    inv = osv_scanner.parse(data, "", 0, tmp_path, lambda p: p.read_text())
    assert [u.reason for u in inv.unresolved] == [Unchecked.NO_LOCKFILES]  # a Gemfile without a lock isn't read
    lock = {"source": {"path": str(tmp_path / "requirements.txt"), "type": "lockfile"},
            "packages": [{"package": {"name": "requests", "version": "2.31.0", "ecosystem": "PyPI"}}]}  # fmt: skip
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    inv = osv_scanner.parse({"results": [*data["results"], lock]}, "", 0, tmp_path, lambda p: p.read_text())
    assert not inv.unresolved


def test_yaml_aliases_are_walked_once() -> None:
    steps = "\n".join(f"      - run: pip install p{i}==1.0" for i in range(200))
    jobs = "\n".join(f"  j{i}: *job" for i in range(2000))
    text = f"x: &job\n  steps:\n{steps}\njobs:\n{jobs}\n"
    got = ci.workflow(text, ".github/workflows/ci.yml")
    assert len(got) == 200  # each step once, however many jobs share it


def test_gitlab_local_includes_and_build_dir_are_read(tmp_path: Path) -> None:
    (tmp_path / "ci").mkdir()
    (tmp_path / "build/package").mkdir(parents=True)
    (tmp_path / ".gitlab-ci.yml").write_text(
        "include:\n  - local: /ci/jobs.yml\n  - 'ci/more/*.yml'\n  - local: ci/missing.yml\n"
        "  - remote: https://example.com/x.yml\n  - template: Auto-DevOps.gitlab-ci.yml\n"
    )
    (tmp_path / "ci/jobs.yml").write_text("include: ci/nested.yml\nbuild:\n  script: pip install a==1.0\n")
    (tmp_path / "ci/nested.yml").write_text("test:\n  script: [npm i -g b@2.0.0]\n")
    (tmp_path / "ci/more").mkdir()
    (tmp_path / "ci/more/lint.yml").write_text("lint:\n  script: gem install c -v 3.0\n")
    (tmp_path / "build/package/Dockerfile").write_text("FROM x\nRUN pip install d==4.0\n")
    # tracked, so build/ is source (an untracked tree's build/ is never walked)
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True)
    found = ci.detect(tmp_path, install_commands=True)
    assert sorted((d.name, d.source) for d in found.dependencies) == [
        ("a", "ci/jobs.yml"), ("b", "ci/nested.yml"), ("c", "ci/more/lint.yml"), ("d", "build/package/Dockerfile"),
    ]  # fmt: skip
    assert [(u.reason, u.source) for u in found.unresolved] == [(Unchecked.LOCKFILE_UNREADABLE, "ci/missing.yml")]
    assert ci.local_includes("include: ../../etc/passwd\n") == ["../../etc/passwd"]
    assert ci._matching("../../etc/passwd", []) == []  # never leaves the project


# --- review of 0.1.0a23, round 2 -------------------------------------------------------------------------------------


def test_an_include_beneath_a_symlink_is_never_opened(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x.yml").write_text("job:\n  script: pip install leaked==6.6.6\n")
    (outside / "bad.yml").write_text("password: hunter2: nope\n")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "evil").symlink_to(outside)
    (repo / ".gitlab-ci.yml").write_text("include:\n  - local: evil/x.yml\n  - local: /evil/bad.yml\n")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    found = ci.detect(repo, install_commands=True)
    assert not found.dependencies
    assert [(u.source, u.detail) for u in found.unresolved] == [
        ("evil/x.yml", "a GitLab CI file includes it, but it isn't a regular file in the project"),
        ("evil/bad.yml", "a GitLab CI file includes it, but it isn't a regular file in the project"),
    ]  # nothing of the files outside reaches the report


def test_gitlab_globs_stay_in_their_directory() -> None:
    listed = ["ci/a.yml", "ci/sub/b.yml", "ci/sub/c.yaml", "ci/d.txt"]
    assert ci._matching("ci/*.yml", listed) == ["ci/a.yml"]
    assert ci._matching("ci/**.y*ml", listed) == ["ci/a.yml", "ci/sub/b.yml", "ci/sub/c.yaml"]


def test_dockerfile_env_wins_over_an_arg_of_the_same_name() -> None:
    for text in ("FROM x\nENV V=2.0.0\nARG V=1.0.0\nRUN npm i -g foo@$V",
                 "FROM x AS base\nENV V=2.0.0\nFROM base\nARG V=1.0.0\nRUN npm i -g foo@$V"):  # fmt: skip
        assert [(d[1], d[2]) for d in deps(installs.dockerfile(text, "Dockerfile"))] == [("foo", "2.0.0")]


def test_a_comment_never_continues_onto_the_next_line() -> None:
    def names(script: str) -> list[str]:
        return [x.name for x in installs.installs(script, "ci.yml")]

    assert names("# tools \\\npip install foo==1.0") == ["foo"]
    assert names("pip install a==1 # note \\\npip install b==2") == ["a", "b"]
    assert names("pip install a==1 \\\n  b==2") == ["a", "b"]  # a real continuation still joins
    assert names("time -p pip install t==1.0\nbash -o pipefail -c 'pip install p==1.0'") == ["t", "p"]


def test_an_action_whose_release_isnt_known_keeps_its_old_findings() -> None:
    from limbowatch.watch import state as watch_state
    from limbowatch.watch.candidates import Index
    from limbowatch.watch.scan import Shared, assess

    unknown = pins.action(action(SHA), None, online=True)  # its tags couldn't be listed
    assert isinstance(unknown, UnresolvedDependency)
    res = assess(Inventory(unresolved=(unknown,)), Shared(Index(), upstream_check=False))
    assert "actions/checkout" in res.unread
    old = {"findings": {"k1": {"ghsa_id": "GHSA-1", "repo": "actions/checkout", "ecosystem": "actions",
                               "package": "actions/checkout"}}}  # fmt: skip
    new, changes = watch_state.diff(old, res.findings, "2026-12-03T00:00:00Z", set(), res.unread)
    assert "k1" in new["findings"] and not changes  # kept as it was, never "no longer affected"


# --- review of 0.1.0a23, round 3 -------------------------------------------------------------------------------------


def test_include_globs_never_backtrack() -> None:
    import time

    listed = ["a" * 60 + ".yml", "ci/x.yml"]
    t = time.monotonic()
    assert ci._matching("a*a*a*a*a*a*a*a*b.yml", listed) == []
    assert ci._matching("*a*a*a*a*a*a*a*a.yml", listed) == ["a" * 60 + ".yml"]
    assert time.monotonic() - t < 1


def test_a_long_dockerfile_value_is_unknown_not_lexed() -> None:
    import time

    big = "a" * 1_000_000
    t = time.monotonic()
    got = installs.dockerfile(f'FROM x\nENV V=1.0.0\nENV V="{big}" W=1\nRUN npm i -g foo@$V bar@$W', "Dockerfile")
    assert time.monotonic() - t < 2
    assert not deps(got) and [u[2] for u in unchecked(got)] == ["foo", "bar"]  # never the older 1.0.0
