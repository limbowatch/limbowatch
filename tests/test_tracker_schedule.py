"""The daily tracker run: the Worker's cron starts it, GitHub's schedule is the fallback, and the workflow's `gate` job
lets only the first of them run (F-239). No network: `gh` and `date` are stand-ins."""

from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github/workflows/tracker.yml"
WRANGLER = ROOT / "deploy/worker/wrangler.jsonc"


def _workflow() -> dict:
    return yaml.load(WORKFLOW.read_text(), Loader=yaml.BaseLoader)  # BaseLoader: `on` stays a string key


def test_the_worker_and_the_workflow_name_the_same_time() -> None:
    wf = _workflow()
    [schedule] = wf["on"]["schedule"]
    m = re.search(r'"crons":\s*\[\s*"([^"]+)"\s*\]', WRANGLER.read_text())
    assert m and m.group(1) == schedule["cron"]
    minute, hour = schedule["cron"].split()[:2]
    slot = f"{int(hour):02d}:{int(minute):02d}"
    script = wf["jobs"]["gate"]["steps"][0]["run"]
    assert f"T{slot}:00Z" in script and f"\\< {slot.replace(':', '')}" in script  # the gate's slot is the cron's


def test_only_the_daily_run_reports_and_track_waits_for_the_gate() -> None:
    wf = _workflow()
    assert wf["on"]["workflow_dispatch"]["inputs"]["daily"]["default"] == "false"
    assert "inputs.daily" in wf["env"]["DAILY"] and "'schedule'" in wf["env"]["DAILY"]
    track = wf["jobs"]["track"]
    assert track["needs"] == "gate" and track["if"] == "needs.gate.outputs.run == 'true'"
    reporting = [s["name"] for s in track["steps"] if "report" in s.get("name", "").lower() and "Save" not in s["name"]]
    assert reporting and all(s.get("if") == "env.DAILY == 'true'" for s in track["steps"] if s.get("name") in reporting)
    assert wf["jobs"]["gate"]["permissions"] == {"actions": "read"}


def _bin(d: Path, name: str, body: str) -> None:
    p = d / name
    p.write_text("#!/usr/bin/env bash\n" + body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)


@pytest.mark.parametrize(
    ("daily", "hhmm", "found", "run", "slot"),
    [
        ("false", "1200", "https://github.com/o/r/actions/runs/1", "true", None),  # by hand: always runs
        ("true", "1200", "https://github.com/o/r/actions/runs/1", "false", "2026-12-03T06:17:00Z"),  # second: skips
        ("true", "1200", "", "true", "2026-12-03T06:17:00Z"),  # first since today's slot
        ("true", "0256", "", "true", "2026-12-02T06:17:00Z"),  # before 06:17: yesterday's slot, GitHub running late
    ],
)
def test_gate(tmp_path: Path, daily: str, hhmm: str, found: str, run: str, slot: str | None) -> None:
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    _bin(bin_, "date", 'case "$*" in\n'
         '  "-u +%H%M") echo "$FAKE_HHMM" ;;\n'
         '  "-u -d yesterday +%Y-%m-%dT06:17:00Z") echo 2026-12-02T06:17:00Z ;;\n'
         '  "-u +%Y-%m-%dT06:17:00Z") echo 2026-12-03T06:17:00Z ;;\n'
         '  *) echo "unexpected date $*" >&2; exit 1 ;;\nesac\n')  # fmt: skip
    _bin(bin_, "gh", 'printf "%s\\n" "$@" > "$FAKE_GH_ARGS"\nprintf "%s" "$FAKE_GH_OUT"\n')
    out, args = tmp_path / "output", tmp_path / "gh-args"
    out.touch()
    env = {
        "PATH": f"{bin_}:{os.environ['PATH']}",
        "DAILY": daily,
        "GITHUB_OUTPUT": str(out),
        "GITHUB_REPOSITORY": "limbowatch/limbowatch",
        "GITHUB_RUN_ID": "42",
        "FAKE_HHMM": hhmm,
        "FAKE_GH_OUT": found,
        "FAKE_GH_ARGS": str(args),
    }
    script = _workflow()["jobs"]["gate"]["steps"][0]["run"]
    subprocess.run(["bash", "-e", "-o", "pipefail", "-c", script], env=env, check=True, capture_output=True)
    assert out.read_text() == f"run={run}\n"
    if slot is None:
        assert not args.exists()  # a run by hand doesn't look
    else:
        called = args.read_text().splitlines()
        assert f"created=>={slot}" in called
        assert "repos/limbowatch/limbowatch/actions/workflows/tracker.yml/runs" in called
        jq = called[called.index("--jq") + 1]
        assert ".id != 42" in jq and '"tracker (daily)"' in jq
