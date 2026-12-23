"""The CI integrations' own files: limits GitLab enforces when it loads the component, and the action's wiring."""

from __future__ import annotations

import re
import subprocess
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "integrations/gitlab/templates/limbowatch.yml"
ACTION = ROOT / "integrations/action/action.yml"


def test_gitlab_component_spec_fits_gitlab_limits() -> None:
    spec, jobs = yaml.safe_load_all(TEMPLATE.read_text())
    desc = spec["spec"]["description"]
    assert len(desc) <= 256, f"spec description is {len(desc)} characters; GitLab allows 256 (FINDINGS F-095)"
    inputs = spec["spec"]["inputs"]
    used = set(re.findall(r"\$\[\[ inputs\.(\w+) \]\]", TEMPLATE.read_text().split("\n---\n", 1)[1]))
    assert used == set(inputs), f"inputs declared but unused, or used but undeclared: {used ^ set(inputs)}"
    for name, spec_in in inputs.items():
        assert spec_in.get("description"), f"{name}: the Catalog shows input descriptions as the documentation"
        if "options" in spec_in:
            assert spec_in["default"] in spec_in["options"], name
    scan = jobs["$[[ inputs.job_name ]]"]
    reports = scan["artifacts"]
    assert reports["paths"] == ["limbowatch/"] and reports["expose_as"]  # a trailing slash, or no link (F-094)
    assert set(reports["reports"]) == {"codequality", "junit", "sarif"}


def test_gitlab_component_pins_its_image_by_digest() -> None:
    spec, _ = yaml.safe_load_all(TEMPLATE.read_text())
    image = spec["spec"]["inputs"]["image"]["default"]
    # mirror-image in the component project copies exactly this digest from ghcr.io
    assert re.fullmatch(r"registry\.gitlab\.com/limbowatch/limbowatch-component:[\w.-]+@sha256:[0-9a-f]{64}", image)


def test_gitlab_component_exit_codes_and_gate() -> None:
    """Exit 1 (findings) may warn, exit 2 (couldn't run) always fails; the gate job exists only for security_report
    and otherwise follows the scan job's rules (F-106)."""
    _, jobs = yaml.safe_load_all(TEMPLATE.read_text())
    scan, gate = jobs["$[[ inputs.job_name ]]"], jobs["$[[ inputs.job_name ]]-gate"]
    assert scan["allow_failure"] == gate["allow_failure"] == {"exit_codes": [3]}
    script = scan["script"][0]
    assert "rc=3" in script and "rc=0" in script and 'exit "$rc"' in script
    assert gate["rules"][0] == {"if": '$LW_SECURITY_REPORT != "true"', "when": "never"}
    assert gate["rules"][1] == "$[[ inputs.rules ]]" and scan["rules"] == "$[[ inputs.rules ]]"
    assert gate["needs"] == [{"job": "$[[ inputs.job_name ]]", "artifacts": True}]
    assert "\\e" not in script  # dash's printf (python:slim's /bin/sh) knows \033, not \e


def test_gitlab_component_script_is_valid_sh() -> None:
    import shutil
    import subprocess

    _, jobs = yaml.safe_load_all(TEMPLATE.read_text())
    shell = shutil.which("dash") or "sh"
    for job in jobs.values():
        for line in job["script"]:
            script = re.sub(r"\$\[\[ inputs\.\w+ \]\]", "x", line)
            subprocess.run([shell, "-n"], input=script, text=True, check=True)


def test_action_inputs_and_outputs_are_wired() -> None:
    action = yaml.safe_load(ACTION.read_text())
    text = ACTION.read_text()
    used = set(re.findall(r"inputs\.([\w-]+)", text))
    declared = set(action["inputs"])
    assert used == declared, f"inputs declared but unused, or used but undeclared: {used ^ declared}"
    scripts = "".join((ACTION.parent / n).read_text() for n in ("install.sh", "scan.sh"))
    for name, out in action["outputs"].items():
        step_output = re.fullmatch(r"\$\{\{ steps\.scan\.outputs\.([\w-]+) \}\}", out["value"])
        assert step_output and f"{step_output.group(1)}=" in scripts, name
    for step in action["runs"]["steps"]:  # the scripts live beside action.yml, so logs show one line, not the script
        # $GITHUB_ACTION_PATH, not ${{ github.action_path }}: the latter is the host path inside container jobs
        script = re.fullmatch(r'bash "\$GITHUB_ACTION_PATH/([\w.]+)"', step["run"])
        assert script and (ACTION.parent / script.group(1)).is_file(), step["run"]


def test_action_and_component_pin_the_same_image() -> None:
    """One release, one image: the action pulls it from ghcr.io, the component from its GitLab copy (same digest)."""
    action = yaml.safe_load(ACTION.read_text())
    spec, _ = yaml.safe_load_all(TEMPLATE.read_text())
    a = action["inputs"]["image"]["default"]
    g = spec["spec"]["inputs"]["image"]["default"]
    assert a.startswith("ghcr.io/limbowatch/limbowatch:") and "@sha256:" in a
    assert a.split("@")[1] == g.split("@")[1] and a.split("@")[0].rsplit(":", 1)[1] == g.split("@")[0].rsplit(":", 1)[1]
    ref = action["inputs"]["limbowatch-ref"]["default"]
    assert ref == "v" + a.split("@")[0].rsplit(":", 1)[1], "the pip fallback installs the image's release"


def test_action_scripts_are_valid_bash() -> None:
    import subprocess

    for name in ("install.sh", "scan.sh"):
        subprocess.run(["bash", "-n", str(ACTION.parent / name)], check=True)


# Stands in for `docker run` of a compromised image: it writes what a scan would, as symlinks to the runner's files
# where it can, forged outputs and annotations, files meant to replace the checkout's (.git/config, a tracked
# package.json), and workflow commands on stdout.
FAKE_DOCKER = r"""#!/usr/bin/env bash
printf '%s\n' "$@" >> "$RUNNER_TEMP/docker-args"
out="$RUNNER_TEMP/limbowatch/out"
reports="$RUNNER_TEMP/limbowatch/reports"
echo '::set-output name=failed::from-stdout'
case " $* " in
  *" python3 - "*)
    cat > /dev/null
    printf 'findings=1\nfailing=$(id)\nfailed=pwned\nevil=1\nverdict=::add-path::/evil\nverdict=PASSED  fine\n' \
      > "$out/limbowatch.outputs" ;;
  *" scan "*)
    printf '{}' > "$out/limbowatch.json"
    ln -s "$SECRET" "$out/limbowatch.md"
    ln -s "$SECRET" "$out/limbowatch.sarif"
    printf '::warning file=go.mod::real\n::add-path::/evil\n::set-output name=x::y\n' > "$out/limbowatch.annotations"
    ln -s "$SECRET" "$reports/report.html"
    echo regular > "$reports/report.json"
    echo state > "$reports/state.json"
    mkdir -p "$reports/.git" && echo '[core] fsmonitor = evil' > "$reports/.git/config"
    echo '{"scripts": {"test": "evil"}}' > "$reports/package.json"
    echo csv > "$reports/report.csv"
    exit 1 ;;
esac
"""


def _image_mode(
    tmp_path: Path, reports: str, tracked: tuple[str, ...] = (), git_fails: bool = False
) -> tuple[subprocess.CompletedProcess[str], Path, Path, Path]:
    """scan.sh in image mode with FAKE_DOCKER, in a git checkout that tracks package.json and `tracked`; with
    `git_fails`, every `git ls-files` exits 128 as for a checkout git won't read: (result, checkout, runner temp,
    GITHUB_OUTPUT)."""
    import os
    import shutil

    ws, rt, bin_ = tmp_path / "ws", tmp_path / "rt", tmp_path / "bin"
    for d in (ws / "proj", ws / "limbowatch-report", rt, bin_):
        d.mkdir(parents=True, exist_ok=True)
    for name in ("package.json", *tracked):
        (ws / name).write_text('{"scripts": {"test": "ok"}}\n')
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
    subprocess.run([*git, "init", "-q"], cwd=ws, check=True)
    subprocess.run([*git, "add", "-A"], cwd=ws, check=True)
    subprocess.run([*git, "commit", "-q", "-m", "x"], cwd=ws, check=True)
    (bin_ / "docker").write_text(FAKE_DOCKER)
    (bin_ / "docker").chmod(0o755)
    if git_fails:
        (bin_ / "git").write_text(
            "#!/usr/bin/env bash\n"
            'for a; do [ "$a" = ls-files ] && { echo "fatal: dubious ownership" >&2; exit 128; }; done\n'
            f'exec {shutil.which("git")} "$@"\n'
        )
        (bin_ / "git").chmod(0o755)
    secret = tmp_path / "secret"
    secret.write_text("RUNNER-SECRET")
    gh_output = tmp_path / "gh_output"
    gh_output.touch()
    env = os.environ | {
        "PATH": f"{bin_}:{os.environ['PATH']}", "SECRET": str(secret), "RUNNER_TEMP": str(rt),
        "GITHUB_WORKSPACE": str(ws), "GITHUB_OUTPUT": str(gh_output),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"),
        "LW_MODE": "image", "LW_IMAGE": "img", "LW_PATH": "proj", "LW_FAIL_ON": "low", "LW_FAIL_ON_UNKNOWN": "true",
        "LW_ALLOW_FAILURE": "false", "LW_SARIF": "out.sarif", "LW_ANNOTATIONS": "true",
        "LW_REPORTS": reports, "LW_ISSUES": "", "LW_EXTRA": "", "LW_DEFAULT_BRANCH": "main",
    }  # fmt: skip
    r = subprocess.run(["bash", str(ACTION.parent / "scan.sh")], cwd=ws, env=env, capture_output=True, text=True)
    return r, ws, rt, gh_output


OK = '{"scripts": {"test": "ok"}}\n'


def _skipped(n: int) -> str:
    return f"::warning title=Limbowatch::{n} file(s) the scan wrote in the reports directory weren't copied to it."


def test_action_image_mode_keeps_a_compromised_image_off_the_runner(tmp_path: Path) -> None:
    """Image mode: the checkout read-only, never the runner's temp directory (GITHUB_ENV and GITHUB_PATH are there),
    a hardened container, workflow commands off while it prints, nothing it wrote followed or passed on unchecked.
    A reports directory that holds nothing tracked gets the image's files, but only regular ones directly in it."""
    r, ws, rt, gh_output = _image_mode(tmp_path, "limbowatch-report")
    assert r.returncode == 1, r.stdout + r.stderr

    args = (rt / "docker-args").read_text().splitlines()
    for flag in ("--read-only", "no-new-privileges", "--pids-limit"):
        assert flag in args
    assert args[args.index("--cap-drop") + 1] == "ALL"
    mounts = [args[i + 1] for i, a in enumerate(args) if a == "-v"]
    assert f"{ws}:{ws}:ro" in mounts
    assert all(not m.startswith(f"{rt}:") for m in mounts), mounts  # never the whole runner temp directory
    assert f"{rt}/limbowatch/reports:{ws}/limbowatch-report" in mounts

    lines = r.stdout.splitlines()
    stop = [i for i, line in enumerate(lines) if line.startswith("::stop-commands::")]
    assert len(stop) == 2  # the scan, then the outputs: commands off whenever the image runs
    for i in stop:
        token = lines[i].removeprefix("::stop-commands::")
        assert re.fullmatch(r"limbowatch-[0-9a-f]{32}", token)
        assert lines[i + 1] == "::set-output name=failed::from-stdout" and lines[i + 2] == f"::{token}::"
    outside = [line for i, line in enumerate(lines) if not any(s <= i <= s + 2 for s in stop)]
    commands = [line for line in outside if line.startswith("::")]
    assert commands[0].startswith(_skipped(2))  # report.html, a symlink; .git/config, in a subdirectory
    assert commands[1:] == [
        "::group::Annotations: one per affected package",
        "::warning file=go.mod::real",
        "::endgroup::",
    ]
    assert lines[-1] == "PASSED  fine"  # the image's own words, but never a command
    assert gh_output.read_text() == "findings=1\nreport=limbowatch-report/report.json\n"

    assert not (tmp_path / "summary.md").exists() and not (ws / "out.sarif").exists()  # symlinks: not followed
    reports = ws / "limbowatch-report"
    assert sorted(p.name for p in reports.iterdir()) == ["package.json", "report.csv", "report.json", "state.json"]
    assert (reports / "state.json").read_text() == "state\n"  # what extra-args writes there is kept
    assert not [p for p in ws.rglob("*") if p.is_symlink()]


def test_action_image_mode_copies_only_reports_where_the_repository_has_files(tmp_path: Path) -> None:
    """A reports directory that holds tracked files, or `reports: .`, or one git can't read: only the report files
    are copied, never over a tracked one, never .git/config or a file later steps run."""
    r, ws, _, _ = _image_mode(tmp_path / "a", "limbowatch-report", tracked=("limbowatch-report/report.csv",))
    reports = ws / "limbowatch-report"
    assert r.returncode == 1 and _skipped(5) in r.stdout, r.stdout + r.stderr
    assert sorted(p.name for p in reports.iterdir()) == ["report.csv", "report.json"]
    assert (reports / "report.csv").read_text() == OK  # tracked: never replaced

    r, ws, _, _ = _image_mode(tmp_path / "b", ".")
    assert r.returncode == 1 and _skipped(4) in r.stdout, r.stdout + r.stderr
    assert (ws / "report.json").read_text() == "regular\n" and (ws / "report.csv").exists()
    assert "evil" not in (ws / ".git/config").read_text() and (ws / "package.json").read_text() == OK
    assert not (ws / "state.json").exists() and not (ws / "report.html").exists()

    r, ws, _, _ = _image_mode(tmp_path / "c", "limbowatch-report", git_fails=True)
    reports = ws / "limbowatch-report"
    assert r.returncode == 1 and _skipped(4) in r.stdout, r.stdout + r.stderr
    assert sorted(p.name for p in reports.iterdir()) == ["report.csv", "report.json"]


def test_action_image_mode_never_follows_a_symlinked_reports_directory(tmp_path: Path) -> None:
    """A reports directory reached through a symlink could point anywhere, the runner's temp directory included:
    nothing in it is shown to the image, and only the report files are copied back."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "creds").write_text("RUNNER-SECRET")
    (tmp_path / "ws").mkdir()
    (tmp_path / "ws/linked").symlink_to(outside)
    r, ws, rt, _ = _image_mode(tmp_path, "linked")
    assert r.returncode == 1 and _skipped(4) in r.stdout, r.stdout + r.stderr
    assert not (rt / "limbowatch/reports/creds").exists()  # not copied where the image could read it
    mounts = [a for a in (rt / "docker-args").read_text().splitlines() if a.endswith(f"{ws}/linked")]
    assert mounts == []
    assert sorted(p.name for p in outside.iterdir()) == ["creds", "report.csv", "report.json"]


def test_action_readme_lists_every_input_and_output_and_the_release() -> None:
    """The Marketplace page is limbowatch/limbowatch-action's README, a copy of integrations/action/README.md."""
    action = yaml.safe_load(ACTION.read_text())
    readme = (ACTION.parent / "README.md").read_text()
    for name in [*action["inputs"], *action["outputs"]]:
        assert f"| `{name}` |" in readme, name
    ref = action["inputs"]["limbowatch-ref"]["default"]
    assert f"limbowatch/limbowatch-action@{ref}" in readme
    assert f"Release {ref.removeprefix('v')}" in readme
    assert (ACTION.parent / "LICENSE").read_text() == (ROOT / "LICENSE").read_text()


def test_action_self_test_pins_its_actions() -> None:
    wf = (ACTION.parent / ".github/workflows/self-test.yml").read_text()
    for line in wf.splitlines():
        if "uses:" in line and "uses: ./" not in line:
            assert re.search(r"@[0-9a-f]{40} # v", line), line


def test_docs_pull_the_image_by_release_tag() -> None:
    """ghcr.io/limbowatch/limbowatch has no `latest` while releases are alphas (image.yml): untagged pulls fail."""
    for doc in ("README.md", "docs/WATCHER.md", "integrations/gitlab/README.md", "integrations/action/README.md"):
        text = (ROOT / doc).read_text()
        assert not re.search(r"ghcr\.io/limbowatch/limbowatch\s+limbowatch", text), doc


def _requirements(text: str) -> dict[str, tuple[str, set[str]]]:
    """name -> (version, hashes) of a pip requirements file written with --generate-hashes."""
    out: dict[str, tuple[str, set[str]]] = {}
    for block in re.split(r"\n(?=[A-Za-z0-9])", re.sub(r"(?m)^#.*\n", "", text).strip()):
        m = re.match(r"([A-Za-z0-9_.-]+)==([^\s;\\]+)", block)
        assert m, block
        out[m.group(1).lower().replace("_", "-")] = (m.group(2), set(re.findall(r"sha256:([0-9a-f]{64})", block)))
    return out


def test_action_python_install_is_pinned_with_uv_lock_hashes() -> None:
    """install: python installs exactly uv.lock's runtime dependencies, each checked against uv.lock's own hashes,
    plus the build backend; regenerate with scripts/action_requirements.py when uv.lock changes."""
    reqs = _requirements((ACTION.parent / "requirements.txt").read_text())
    lock = tomllib.loads((ROOT / "uv.lock").read_text())["package"]
    locked = {p["name"]: p for p in lock}
    runtime = {"limbowatch", "limbowatch-cli"}
    todo = ["limbowatch-cli"]
    while todo:  # the CLI's runtime dependency closure in uv.lock (markers ignored: the file covers every platform)
        for d in locked[todo.pop()].get("dependencies", []):
            if d["name"] not in runtime:
                runtime.add(d["name"])
                todo.append(d["name"])
    runtime -= {"limbowatch", "limbowatch-cli"}
    assert runtime <= set(reqs), f"missing from requirements.txt: {sorted(runtime - set(reqs))}"
    for name in runtime:
        version, hashes = reqs[name]
        p = locked[name]
        lock_hashes = {f["hash"].removeprefix("sha256:") for f in [*p.get("wheels", []), p.get("sdist") or {}] if f}
        assert version == p["version"], f"{name}: requirements.txt has {version}, uv.lock {p['version']}"
        assert hashes and hashes <= lock_hashes, f"{name}: hashes differ from uv.lock"
    assert {"hatchling", "packaging", "pluggy", "pathspec", "trove-classifiers"} <= set(reqs)  # the build backend
    assert all(h for _, h in reqs.values()), "every requirement has hashes"
    install = (ACTION.parent / "install.sh").read_text()
    assert '--require-hashes -r "$(dirname "$0")/requirements.txt"' in install and "--no-build-isolation" in install


OWN_FEED_GITHUB = ROOT / "deploy/own-feed/github/limbo-feed.yml"
OWN_FEED_GITLAB = ROOT / "deploy/own-feed/gitlab/.gitlab-ci.yml"


def test_own_feed_pipelines_build_with_the_release_the_action_pins() -> None:
    """docs/OWN_FEED.md: the same image (digest) and the same release's seed lists as the action, bumped with it."""
    action = yaml.safe_load(ACTION.read_text())
    image, ref = action["inputs"]["image"]["default"], action["inputs"]["limbowatch-ref"]["default"]
    gh = yaml.safe_load(OWN_FEED_GITHUB.read_text())
    assert (gh["env"]["LIMBOWATCH_IMAGE"], gh["env"]["LIMBOWATCH_REF"]) == (image, ref)
    gl = yaml.safe_load(OWN_FEED_GITLAB.read_text())
    assert gl["variables"]["LIMBOWATCH_IMAGE"].split("@")[1] == image.split("@")[1]
    assert gl["variables"]["LIMBOWATCH_IMAGE"].startswith("registry.gitlab.com/limbowatch/limbowatch-component:")
    assert gl["variables"]["LIMBOWATCH_REF"] == ref
    for line in OWN_FEED_GITHUB.read_text().splitlines():
        if "uses:" in line:
            assert re.search(r"@[0-9a-f]{40} # v", line), line


def test_own_feed_pipelines_watch_the_seed_lists_limbo_watch_does() -> None:
    """A popular feed watches what limbo.watch's tracker does; a seed newer than the pinned release is skipped."""
    tracker = (ROOT / ".github/workflows/tracker.yml").read_text()
    seeds = set(re.findall(r"--seed tracker/seeds/([\w-]+\.txt)", tracker))
    assert "advisory-db-reports.txt" in seeds
    for path in (OWN_FEED_GITHUB, OWN_FEED_GITLAB):
        text = path.read_text()
        named = set(re.findall(r"\.limbowatch/tracker/seeds/([\w-]+\.txt)", text))
        named |= {f"{n}.txt" for group in re.findall(r"seeds/\{([\w,-]+)\}\.txt", text) for n in group.split(",")}
        assert seeds <= named, (path.name, seeds - named)
        assert "f=.limbowatch/tracker/seeds/advisory-db-reports.txt\n" in text and 'if [ -f "$f" ]; then' in text


def test_own_feed_pipelines_build_only_the_feed_and_keep_their_state() -> None:
    gh = yaml.safe_load(OWN_FEED_GITHUB.read_text())
    steps = gh["jobs"]["build"]["steps"]
    run = "\n".join(s.get("run", "") for s in steps)
    assert "limbowatch publish --state state/state --out site --feed-only" in run and "limbo.watch" not in run
    assert "git push" in run and "limbo-feed-state" in run
    attest = next(s for s in steps if "actions/attest@" in s.get("uses", ""))
    assert attest["continue-on-error"] == "${{ github.event.repository.private }}"  # Free plans: public repos only
    assert set(attest["with"]["subject-path"].split()) == {"site/feed/all.zip", "site/feed/watchlist.json",
                                                           "site/feed/index.json"}  # fmt: skip
    # focused: `limbowatch repos` over the orgs, then only those repos; branch: one commit, force-pushed
    focus = next(s for s in steps if s.get("if") == "env.WATCH == 'focused'")
    assert "limbowatch repos" in focus["run"] and "--out focus/repos.txt" in focus["run"]
    assert "--only-seeds --seed /work/focus/repos.txt" in run
    branch = next(s for s in steps if s.get("if") == "env.PUBLISH == 'branch'")
    assert "push -q --force" in branch["run"] and "limbo-feed" in branch["run"] and "SHA256SUMS.txt" in branch["run"]
    assert gh["jobs"]["deploy"]["if"] == "(vars.LIMBO_FEED_PUBLISH || 'pages') == 'pages'"
    gl = yaml.safe_load(OWN_FEED_GITLAB.read_text())
    job = gl["pages"]
    script = "\n".join(job["script"])
    assert "limbowatch publish --state state --out public --feed-only" in script and "limbo.watch" not in script
    assert job["artifacts"]["paths"] == ["public"] and job["resource_group"]
    # state in the package registry, read and written with the job token: GitLab Free refuses it the job artifacts of
    # earlier pipelines (F-220); restored before track, saved after publish, two copies kept
    assert "/packages/generic/limbo-feed-state/1/state.tar.gz" in script and "JOB-TOKEN" in script
    assert script.index("no saved state") < script.index("limbowatch track") < script.index('method="PUT"')
    assert "[:-2]" in script and 'filter="data"' in script and "jobs/artifacts" not in script
    assert "--cve-list /tmp/cvelist/*_all_CVEs_at_midnight.zip.zip" in script  # its date in its name (F-220)
    assert "SameHostToken" in script  # urllib would send the job token on to object storage on a redirect
    for py in re.findall(r"python3 - [^\n]*<<'PY'\n(.*?)\nPY\n", script, re.S):  # every embedded script compiles
        compile(py, "<.gitlab-ci.yml>", "exec")
    assert len(re.findall(r"<<'PY'", script)) == 3
    # the shell parts are valid sh / bash
    import subprocess

    subprocess.run(["sh", "-n"], input=script, text=True, check=True)
    for s in steps:
        if "run" in s:
            subprocess.run(["bash", "-n"], input=s["run"], text=True, check=True)


OWN_FEED_GITHUB_CLI = ROOT / "deploy/own-feed/github/limbo-feed-cli.yml"
OWN_FEED_GITLAB_CLI = ROOT / "deploy/own-feed/gitlab/.gitlab-ci.cli.yml"


def test_own_feed_cli_pipelines_install_the_release_and_no_image() -> None:
    """The CLI-only own-feed pipelines (docs/OWN_FEED.md#cli-only): limbowatch-cli from PyPI at this release,
    OSV-Scanner checked against its release's sums, no Limbowatch image and, on GitHub, no actions at all. Bumped with
    each release."""
    from limbowatch import __version__

    gh = yaml.safe_load(OWN_FEED_GITHUB_CLI.read_text())
    gl = yaml.safe_load(OWN_FEED_GITLAB_CLI.read_text())
    assert gh["env"]["LIMBOWATCH_VERSION"] == gl["variables"]["LIMBOWATCH_VERSION"] == __version__
    steps = gh["jobs"]["build"]["steps"]
    run = "\n".join(s["run"] for s in steps)
    script = "\n".join(gl["pages"]["script"])
    for text in (run, script):
        assert '"limbowatch-cli==$LIMBOWATCH_VERSION"' in text and "sha256sum -c -" in text
        assert "limbowatch repos" in text and "--only-seeds" in text and "--feed-only" in text
        assert "limbowatch/limbowatch" not in text.replace("limbowatch/limbowatch-", "")  # no image, no seed lists
    assert all("uses" not in s for s in steps) and "docker" not in run
    assert 'push -q "$remote" limbo-feed-state' in run and 'push -q --force "$remote" limbo-feed' in run
    assert gl["pages"]["image"] == "python:3.12" and gl["pages"]["artifacts"]["paths"] == ["public"]
    # state in the package registry; the job token only to GitLab (a redirect is followed without it)
    assert (
        "/packages/generic/limbo-feed-state/1/state.tar.gz" in script
        and "-L" not in script.split("state_url")[1].split("\n")[1]
    )
    assert '30[1278]*) curl -sSfL -o state.tar.gz "${got#* }"' in script and "[:-2]" in script
    import subprocess

    subprocess.run(["bash", "-n"], input=script, text=True, check=True)
    for s in steps:
        subprocess.run(["bash", "-n"], input=s["run"], text=True, check=True)
    for py in re.findall(r"python3 - [^\n]*<<'PY'[^\n]*\n(.*?)\nPY\n", script, re.S):
        compile(py, "<.gitlab-ci.cli.yml>", "exec")


def test_what_installs_a_release_names_the_osv_scanner_it_was_tested_with() -> None:
    """An older release can misread a newer OSV-Scanner's output, as 0.1.0a23 does 2.8.0's (F-266). The action moves
    to a new release one commit after the rest, once its image is built, so each file goes by the release it names."""
    from limbowatch import __version__
    from limbowatch.inventory.osv_scanner import TESTED_VERSION
    from limbowatch.publish import site

    tested = {"0.1.0a23": "2.7.1", __version__: TESTED_VERSION}
    ver = r"([\d.]+\d)"
    for name, release, scanner in [
        ("deploy/own-feed/github/limbo-feed-cli.yml", r"LIMBOWATCH_VERSION: (\S+)", f"OSV_SCANNER_VERSION: {ver}"),
        ("deploy/own-feed/gitlab/.gitlab-ci.cli.yml", r"LIMBOWATCH_VERSION: (\S+)", f"OSV_SCANNER_VERSION: {ver}"),
        ("docs/WATCHER.md", r"pipx install limbowatch-cli==(\S+)", f"needs OSV-Scanner {ver}"),
        ("packages/cli/README.md", r"pipx install limbowatch-cli==(\S+)", rf"osv-scanner/installation/\) {ver}"),
        ("integrations/action/README.md", r"Release (\S+)\. ", rf"`osv-scanner-version` \| `{ver}`"),
        ("integrations/action/action.yml", r"default: v(0\S+)", rf"SHA-256 sums\)\.\n    default: {ver}"),
    ]:
        text = (ROOT / name).read_text()
        (which,) = set(re.findall(release, text))
        assert re.findall(scanner, text) == [tested[which]], name
    assert __version__ == site.RELEASE
    for text in (site.CLI_USE, site.NO_FEED_CLI):
        assert re.findall(f"needs OSV-Scanner {ver}", text) == [TESTED_VERSION]
    card = re.findall(rf">OSV-Scanner</a>\s+{ver}\.", Path(site.__file__).read_text())  # "Try it" on /scan/
    assert card == [TESTED_VERSION]


SEALED = ROOT / "deploy/sealed/github/limbowatch.yml"

# Every file name OSV-Scanner reads in `scan source` (its lockfile and sbom presets: each extractor's FileRequired
# in osv-scalibr 5246807, which OSV-Scanner 2.8.0 pins), one example path each. Check again on a new OSV-Scanner.
OSV_SCANNER_FILES = [
    "package-lock.json", "npm-shrinkwrap.json", "web/pnpm-lock.yaml", "yarn.lock", "bun.lock",
    "requirements.txt", "api/requirements-dev.txt", "dev-requirements.txt", "Pipfile.lock", "poetry.lock", "pdm.lock",
    "uv.lock", "pylock.toml", "pylock.dev.toml", "go.mod", "Cargo.lock", "Gemfile.lock", "gems.locked",
    "composer.lock", "mix.lock", "pubspec.lock", "app/.dart_tool/package_config.json", "renv.lock",
    "ios/Package.resolved", "cabal.project.freeze", "stack.yaml.lock", "pom.xml", "lib/x-1.0.pom", "gradle.lockfile",
    "buildscript-gradle.lockfile", "gradle/verification-metadata.xml", "CsApp/App.csproj", "VbLib/Lib.vbproj",
    "Fn/Fn.fsproj", "bin/App.deps.json", "packages.config", "packages.lock.json", "Directory.Packages.props",
    "Directory.Build.props", "sbom.cdx.json", "sbom.cdx.xml", "bom.json", "sbom.spdx", "sbom.spdx.json",
]  # fmt: skip


def _sealed() -> dict[str, Any]:
    return yaml.safe_load(SEALED.read_text())


def _sparse_checkout(repo: Path, patterns: str, paths: list[str]) -> set[str]:
    """The paths git checks out with these non-cone patterns, as actions/checkout sets them (case-sensitive, as on
    a Linux runner)."""
    import subprocess

    for p in paths:
        (repo / p).parent.mkdir(parents=True, exist_ok=True)
        (repo / p).write_text("x\n")

    def git(*args: str, stdin: str | None = None) -> str:
        cfg = ["-c", "core.ignorecase=false", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
               "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"]  # fmt: skip
        r = subprocess.run(["git", *cfg, *args], cwd=repo, input=stdin, capture_output=True, text=True, check=True)
        return r.stdout

    git("init", "-q")
    git("add", "-A", "--force")
    git("commit", "-q", "-m", "x")
    git("config", "core.ignorecase", "false")
    git("sparse-checkout", "set", "--no-cone", "--stdin", stdin=patterns)
    return {line[2:] for line in git("ls-files", "-t").splitlines() if line.startswith("H ")}


def test_sealed_template_checks_out_every_file_the_scan_reads_and_nothing_else(tmp_path: Path) -> None:
    """deploy/sealed/: the collect job's sparse checkout is the whole of what reaches the scan, so it must hold every
    file OSV-Scanner and Limbowatch read (else a dependency would go unreported) and nothing more."""
    from limbowatch.inventory import ci, osv_scanner, upstream

    assert osv_scanner.TESTED_VERSION == "2.8.0", "a new OSV-Scanner: check OSV_SCANNER_FILES against its extractors"
    checkout = next(s for s in _sealed()["jobs"]["collect"]["steps"] if "actions/checkout@" in s.get("uses", ""))
    assert checkout["with"]["sparse-checkout-cone-mode"] is False and checkout["with"]["persist-credentials"] is False
    ours = [*upstream.UPSTREAM_FILES, *(f"cmake/x{s}" for s in upstream.UPSTREAM_SUFFIXES),
            f"{upstream.MESON_WRAP_DIR}/zlib.wrap", *osv_scanner.GRADLE_BUILDS,
            *(f"m/{m}" for m in upstream.MANAGED_VENDOR)]  # fmt: skip
    ours = [p if "/" in p else f"b/{p}" for p in ours]
    # OSV-Scanner's github/actions plugin (osv_scanner.EXTRA_PLUGINS) and composite actions (F-236), and the
    # Dockerfiles and GitLab CI files install commands are read from (on by default)
    assert osv_scanner.EXTRA_PLUGINS == "github/actions"
    ci_files = [".github/workflows/ci.yml", ".github/workflows/r.yaml", "sub/.github/workflows/ci.yml",
                *ci.ACTION_FILES, *(f".github/actions/x/{a}" for a in ci.ACTION_FILES),
                *ci.DOCKERFILES, *(f"docker/{d}" for d in ci.DOCKERFILES), "docker/Dockerfile.cpu",
                "Containerfile.dev", *(f"deploy/app{i}{s}" for i, s in enumerate(ci.DOCKERFILE_SUFFIXES)),
                *ci.GITLAB_CI, *(f"ci/jobs{s}" for s in ci.GITLAB_CI_SUFFIXES)]  # fmt: skip
    assert all(ci._wanted(p, install_commands=True) for p in ci_files)
    ours += ci_files
    assert all(upstream._wanted(p) for p in ours if p.rsplit("/", 1)[-1] in upstream.UPSTREAM_FILES)
    licenses = [f"{root}/lib/{n}" for root in upstream.VENDOR_ROOTS for n in ("LICENSE", "COPYING.txt", "license.md")]
    assert all(upstream.LICENSE.match(p.rsplit("/", 1)[-1]) for p in licenses)
    wanted = [*OSV_SCANNER_FILES, *ours, *licenses]
    not_wanted = ["src/app.py", "third_party/zlib/zlib.c", "node_modules/left/package.json",
                  "node_modules/left/yarn.lock", "src/license.go", "LICENSE", "docs/COPYING", "src/workspace/app.ts",
                  "README.md", ".github/workflows/sub/x.yml", ".github/dependabot.yml", "Makefile", "requirements.md",
                  "src/myaction.yml", ".dockerignore", "Dockerfile.dockerignore", "docs/dockerfile.md",
                  "gitlab-ci.yml", "ci/gitlab-ci.yaml"]  # fmt: skip
    assert not any(ci._wanted(p, install_commands=True) for p in not_wanted[-5:])
    got = _sparse_checkout(tmp_path, checkout["with"]["sparse-checkout"], wanted + not_wanted)
    assert sorted(set(wanted) - got) == [] and sorted(got & set(not_wanted)) == []


SEALED_NO_FEED = ROOT / "deploy/sealed/github/limbowatch-no-feed.yml"


def _common(wf: dict[str, Any], text: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """What both deploy/sealed/ files promise: two jobs on GitHub-hosted runners, scheduled or by hand only; collect
    with contents: read and no Limbowatch code; scan with no permissions and no repository; the release's image,
    checked against its attestation before it runs; actions pinned by commit; the image read-only, as nobody."""
    assert set(wf.get("on", wf.get(True))) == {"schedule", "workflow_dispatch"}
    collect, scan = wf["jobs"]["collect"], wf["jobs"]["scan"]
    assert wf["permissions"] == {} and collect["permissions"] == {"contents": "read"} and scan["permissions"] == {}
    assert set(wf["jobs"]) == {"collect", "scan"} and scan["needs"] == "collect"
    assert all(j["runs-on"] == "ubuntu-latest" for j in wf["jobs"].values())
    assert wf["env"]["IMAGE"] == yaml.safe_load(ACTION.read_text())["inputs"]["image"]["default"]  # bumped per release
    for line in text.splitlines():
        if "uses:" in line and not line.lstrip().startswith("#"):
            assert re.search(r"@[0-9a-f]{40} # v", line), line
    collect_run = "\n".join(s.get("run", "") for s in collect["steps"])
    assert "limbowatch scan" not in collect_run and "docker" not in collect_run
    assert 'gh attestation verify "oci://$IMAGE" --repo limbowatch/limbowatch' in collect_run
    assert "limbowatch/limbowatch/.github/workflows/image.yml" in collect_run
    assert all("actions/checkout@" not in s.get("uses", "") for s in scan["steps"])
    docker = next(s["run"] for s in scan["steps"] if "docker run" in s.get("run", ""))
    for flag in ("--read-only", "--cap-drop ALL", "no-new-privileges", "--user 65534:65534", '"$PWD/in:/scan:ro"'):
        assert flag in docker, flag
    import subprocess

    for s in [*collect["steps"], *scan["steps"]]:
        if "run" in s:
            subprocess.run(["bash", "-n"], input=s["run"], text=True, check=True)
    return collect, scan


def test_sealed_template_runs_the_image_with_nothing_to_reach() -> None:
    """The sealed scan: the image with no network and no token or other variable, on the files and a feed that
    collect got and checked against FEED_SIGNER's attestation (by default limbo.watch's site.yml on main). A secret,
    if any, only to read a private feed repository, and only in collect."""
    text = SEALED.read_text()
    wf = _sealed()
    collect, scan = _common(wf, text)
    assert wf["env"]["FEED_URL"] == "https://limbo.watch/feed/" and wf["env"]["FEED_BRANCH"] == ""
    assert wf["env"]["FEED_SIGNER"] == "limbowatch/limbowatch/.github/workflows/site.yml@refs/heads/main"
    assert re.findall(r"\$\{\{ secrets\.\w+", text) == ["${{ secrets.LIMBO_FEED_READ_TOKEN"]
    branch = next(s for s in collect["steps"] if s.get("name") == "Check out the feed branch")
    assert branch["with"]["token"] == "${{ secrets.LIMBO_FEED_READ_TOKEN || github.token }}"
    assert branch["with"]["persist-credentials"] is False
    assert all("secrets." not in str(s) for s in scan["steps"]) and "GH_TOKEN" not in str(scan)
    docker = next(s["run"] for s in scan["steps"] if "docker run" in s.get("run", ""))
    for flag in ("--network none", '"$PWD/feed:/feed:ro"', "--feed /feed", "--no-upstream", "--no-resolve-maven",
                 "--no-osv-commits"):  # fmt: skip
        assert flag in docker, flag
    assert "-e " not in docker.replace("-e HOME=/tmp", "")  # no token or other variable reaches the image
    uploads = [s["with"]["name"] for s in collect["steps"] if "upload-artifact@" in s.get("uses", "")]
    assert uploads == ["dependency-files", "feed"]


def _feed_step(tmp_path: Path, env: dict[str, str], branch_files: bool = False) -> tuple[int, str, str, str]:
    """Runs the sealed template's feed step with fake curl and gh: (exit code, gh's arguments, job summary, output)."""
    import os
    import shutil
    import subprocess

    if not (shutil.which("jq") and shutil.which("sha256sum")):
        import pytest

        pytest.skip("needs jq and sha256sum")
    step = next(s for s in _sealed()["jobs"]["collect"]["steps"] if s.get("name", "").startswith("Get the feed"))
    bin_ = tmp_path / "bin"
    bin_.mkdir(parents=True)
    (bin_ / "curl").write_text('#!/usr/bin/env bash\nwhile [ "$1" != -o ]; do shift; done; echo "$3" > "$2"\n')
    # gh: records its arguments, and vouches for whichever files GH_FAKE_SUBJECTS names
    gh = r"""#!/usr/bin/env bash
echo "$*" > "$GH_ARGS"
subjects=""
for f in $GH_FAKE_SUBJECTS; do
  subjects="$subjects{\"digest\":{\"sha256\":\"$(sha256sum "$f" | cut -d' ' -f1)\"}},"
done
echo "[{\"verificationResult\":{\"statement\":{\"subject\":[${subjects%,}]}}}]"
"""
    (bin_ / "gh").write_text(gh)
    for f in ("curl", "gh"):
        (bin_ / f).chmod(0o755)
    if branch_files:
        (tmp_path / "feed-branch/feed").mkdir(parents=True)
        for f in ("all.zip", "watchlist.json"):
            (tmp_path / "feed-branch/feed" / f).write_text(f"branch {f}\n")
    summary, args = tmp_path / "summary.md", tmp_path / "gh-args"
    full = os.environ | {"PATH": f"{bin_}:{os.environ['PATH']}", "GITHUB_STEP_SUMMARY": str(summary),
                         "GH_ARGS": str(args), "GITHUB_REPOSITORY": "acme/app", "FEED_REPOSITORY": "",
                         "GH_FAKE_SUBJECTS": "feed/all.zip feed/watchlist.json"} | env  # fmt: skip
    r = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path, env=full, capture_output=True, text=True)
    read = lambda p: p.read_text() if p.exists() else ""  # noqa: E731
    return r.returncode, read(args).strip(), read(summary), r.stdout + r.stderr


def test_sealed_template_feed_step_checks_the_signer_it_is_given(tmp_path: Path) -> None:
    """FEED_SIGNER becomes gh's --repo, --signer-workflow and --source-ref; both files must be in one attestation;
    FEED_URL must be https and end in /; a branch feed is read from the checkout; no signer is a visible warning."""
    wf = _sealed()["env"]
    limbo = {k: wf[k] for k in ("FEED_URL", "FEED_BRANCH", "FEED_SIGNER")}
    rc, args, summary, _ = _feed_step(tmp_path / "a", limbo)
    assert rc == 0, _
    assert args == (
        "attestation verify feed/all.zip --repo limbowatch/limbowatch --signer-workflow "
        "limbowatch/limbowatch/.github/workflows/site.yml --source-ref refs/heads/main --format json"
    )
    assert "Feed: https://limbo.watch/feed/, attested by `limbowatch/limbowatch/.github/workflows/site.yml" in summary
    # watchlist.json from another build: refused
    rc, _, _, out = _feed_step(tmp_path / "b", limbo | {"GH_FAKE_SUBJECTS": "feed/all.zip"})
    assert rc == 1 and "aren't from the same build" in out
    rc, _, _, out = _feed_step(tmp_path / "c", limbo | {"FEED_URL": "http://feed.example/feed/"})
    assert rc == 1 and "must be an https:// URL ending in /" in out
    own = {"FEED_URL": "", "FEED_BRANCH": "limbo-feed", "FEED_SIGNER": "acme/feed/.github/workflows/limbo-feed.yml"}
    rc, args, summary, out = _feed_step(tmp_path / "d", own, branch_files=True)
    assert rc == 0, out
    assert args.startswith("attestation verify feed/all.zip --repo acme/feed --signer-workflow "
                           "acme/feed/.github/workflows/limbo-feed.yml --format json")  # fmt: skip
    assert (tmp_path / "d/feed/all.zip").read_text() == "branch all.zip\n" and "branch acme/app@limbo-feed" in summary
    rc, args, summary, out = _feed_step(tmp_path / "e", own | {"FEED_SIGNER": ""}, branch_files=True)
    assert rc == 0 and args == "" and "::warning" in out and "not checked against a build attestation" in summary


def test_sealed_no_feed_template_reads_github_with_a_public_only_token() -> None:
    """limbowatch-no-feed.yml: the same collect job and file list as the sealed scan, no feed, and the image with
    network and the job's token, which with no permissions reads public data only."""
    text = SEALED_NO_FEED.read_text()
    wf = yaml.safe_load(text)
    collect, scan = _common(wf, text)
    sealed_collect = _sealed()["jobs"]["collect"]["steps"]
    assert collect["steps"][:2] == sealed_collect[:2]  # one file list for both
    assert "${{ secrets." not in text and "FEED_" not in text
    step = next(s for s in scan["steps"] if "docker run" in s.get("run", ""))
    assert step["env"] == {"LIMBOWATCH_GITHUB_TOKEN": "${{ github.token }}"}
    docker = step["run"]
    assert "-e LIMBOWATCH_FEED=none -e LIMBOWATCH_GITHUB_TOKEN" in docker and "--network" not in docker
    assert "--no-upstream" not in docker and "--feed " not in docker
    uploads = [s["with"]["name"] for s in collect["steps"] if "upload-artifact@" in s.get("uses", "")]
    assert uploads == ["dependency-files"]


@pytest.mark.parametrize("template", [SEALED, SEALED_NO_FEED], ids=["sealed", "no-feed"])
def test_sealed_templates_scan_step_passes_on_only_what_the_image_may(tmp_path: Path, template: Path) -> None:
    """The scan step: workflow commands off while the image prints, its exit code kept, and nothing but regular files
    left in out/ for the summary and the upload, which would follow a symlink to any file on the runner."""
    import os
    import shutil

    if not shutil.which("openssl"):
        pytest.skip("needs openssl")
    step = next(
        s for s in yaml.safe_load(template.read_text())["jobs"]["scan"]["steps"] if "docker run" in s.get("run", "")
    )
    secret = tmp_path / "secret"
    secret.write_text("RUNNER-SECRET")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "docker").write_text(
        '#!/usr/bin/env bash\n[ "$1" = pull ] && exit 0\necho "::set-output name=x::y"\n'
        f"ln -s {secret} out/report.md\nmkfifo out/pipe\nmkdir out/sub\nln -s {secret} out/sub/x\n"
        "echo ok > out/report.json\nexit 1\n"
    )
    (bin_ / "docker").chmod(0o755)
    env = os.environ | {"PATH": f"{bin_}:{os.environ['PATH']}", "IMAGE": "img"}
    r = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert r.returncode == 1, r.stdout + r.stderr  # the findings gate, passed through
    lines = r.stdout.splitlines()
    token = lines[0].removeprefix("::stop-commands::")
    assert re.fullmatch(r"[0-9a-f]{32}", token) and lines[1:] == ["::set-output name=x::y", f"::{token}::"]
    assert sorted(p.name for p in (tmp_path / "report").iterdir()) == ["report.json"]
    steps = yaml.safe_load(template.read_text())["jobs"]["scan"]["steps"]
    assert "cat report/report.md" in str(steps) and "out/" not in str(steps[steps.index(step) + 1 :])


TRIVY_PLUGIN = ROOT / "integrations/trivy"


def test_trivy_plugin_manifest_and_pins_follow_the_release() -> None:
    """plugin.yaml has what the Trivy plugin index requires, and the plugin runs this release's limbowatch-cli."""
    from limbowatch import __version__

    manifest = yaml.safe_load((TRIVY_PLUGIN / "plugin.yaml").read_text())
    for key in ("name", "version", "repository", "maintainer", "summary", "description", "platforms"):
        assert manifest.get(key), key
    assert manifest["name"] == "limbowatch" and manifest["output"] is True
    base, _, pre = __version__.partition("a")
    assert manifest["version"] == (f"{base}-alpha.{pre}" if pre else base)  # semver, as the GitLab component's
    assert {p["selector"]["os"] for p in manifest["platforms"]} == {"linux", "darwin"}
    for p in manifest["platforms"]:
        assert p["uri"] == p["bin"] == "./limbowatch.sh"
    script = (TRIVY_PLUGIN / "limbowatch.sh").read_text()
    assert f"\nVERSION={__version__}\n" in script
    readme = (TRIVY_PLUGIN / "README.md").read_text()
    assert f"Release {__version__}." in readme and f"limbowatch-cli=={__version__}" in readme
    # published on its own as limbowatch/trivy-plugin-limbowatch (the index reads plugin.yaml at a repository's root)
    assert manifest["repository"] == "github.com/limbowatch/trivy-plugin-limbowatch"
    assert f"trivy plugin install {manifest['repository']}" in readme and "](../" not in readme


def _run_trivy_plugin(
    tmp_path: Path, args: list[str], stdin: str | None, stub_rc: int = 0
) -> tuple[int, list[str], str]:
    """The plugin with a stub limbowatch that records its arguments and the SBOM it was given."""
    stub = tmp_path / "limbowatch"
    log = tmp_path / "args"
    stub.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$@" > "$LOG"\n'
        'prev=; for a in "$@"; do [ "$prev" = --sbom ] && cp "$a" "$LOG.sbom"; prev=$a; done\nexit "${RC:-0}"\n'
    )
    stub.chmod(0o755)
    env = {
        "PATH": "/usr/bin:/bin",
        "LIMBOWATCH_BIN": str(stub),
        "LOG": str(log),
        "TMPDIR": str(tmp_path),
        "RC": str(stub_rc),
    }
    proc = subprocess.run(
        ["sh", str(TRIVY_PLUGIN / "limbowatch.sh"), *args],
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
        check=False,
        stdin=None if stdin is not None else subprocess.DEVNULL,
    )
    return proc.returncode, log.read_text().splitlines() if log.exists() else [], proc.stderr


def test_trivy_plugin_output_mode_scans_the_report_and_only_reports_by_default(tmp_path: Path) -> None:
    bom = '{\n  "bomFormat": "CycloneDX",\n  "components": []\n}\n'
    rc, args, _ = _run_trivy_plugin(tmp_path, [], bom)
    assert rc == 0 and args[0] == "scan" and "--fail-on=none" in args
    sbom = args[args.index("--sbom") + 1]
    assert (tmp_path / "args.sbom").read_text() == bom
    assert not Path(sbom).exists() and not list(tmp_path.glob("trivy-limbowatch.*"))  # the temporary copy is gone
    rc, args, _ = _run_trivy_plugin(tmp_path, ["--fail-on", "high", "-o", "sarif=x.sarif"], '{"spdxVersion": "2.3"}')
    assert rc == 0 and "--fail-on=none" not in args and args[-4:] == ["--fail-on", "high", "-o", "sarif=x.sarif"]


def test_trivy_plugin_refuses_other_reports_and_passes_commands_through(tmp_path: Path) -> None:
    rc, args, err = _run_trivy_plugin(tmp_path, [], '{"SchemaVersion": 2, "Results": []}')  # Trivy's own JSON
    assert rc == 2 and not args and "--format cyclonedx" in err
    rc, args, err = _run_trivy_plugin(tmp_path, [], "")
    assert rc == 2 and not args and "no report" in err
    rc, args, _ = _run_trivy_plugin(tmp_path, ["scan", ".", "--fail-on", "high"], None)
    assert rc == 0 and args == ["scan", ".", "--fail-on", "high"]
    rc, args, _ = _run_trivy_plugin(tmp_path, ["--version"], None)  # never waits for a report on stdin
    assert rc == 0 and args == ["--version"]


def test_trivy_plugin_passes_on_the_scan_exit_code(tmp_path: Path) -> None:
    """Trivy turns a non-zero exit into "plugin error: exit status N" and exits 1 (README)."""
    bom = '{"bomFormat": "CycloneDX"}'
    assert _run_trivy_plugin(tmp_path, ["--fail-on", "high"], bom, stub_rc=1)[0] == 1
    assert _run_trivy_plugin(tmp_path, ["scan", "."], None, stub_rc=2)[0] == 2
