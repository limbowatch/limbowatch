"""Phase 6 steps 2-4 (PHASE0_PLAN §13.18, FINDINGS F-138): upstream versions and tags, the feed's GIT ranges for
advisories without a package, the tracker's tag lookup, and whether a pinned upstream source is affected."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import zipfile
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from conftest import FIXTURES, load
from limbowatch.classify import assess
from limbowatch.models import AdvisoryPackage, CveLabel, Facts, MatchKind, RepoAdvisory, Upstream, UpstreamKind
from limbowatch.normalize import repo_advisory
from limbowatch.publish import Item
from limbowatch.publish.feed import by_ecosystem, git_ranges, git_versions, record
from limbowatch.sources.gitrefs import parse
from limbowatch.versions import UPSTREAM, UpstreamVersion, affected, tag_for, version_of_tag
from limbowatch.watch import upstream_check as uc
from limbowatch.watch.candidates import Candidate, Index, from_feed_record
from limbowatch.watch.gitgraph import GitGraph, _clone

C = {n: f"{n:x}" * 40 for n in range(1, 10)}  # fake full commit hashes
C = {k: v[:40] for k, v in C.items()}


@pytest.mark.parametrize(
    ("a", "b"),
    [("1.2.9", "1.2.10"), ("7.1.1", "7.1.1-38"), ("7.1.1-38", "7.1.1-40"), ("1.0.0-rc1", "1.0.0"),
     ("0.27.5-RC1", "0.27.5"), ("3.0.0-beta.2", "3.0.0-beta.10"), ("2024-07-02", "2024-11-01"), ("v1.2.3", "1.2.4")],
)  # fmt: skip
def test_upstream_versions_order(a: str, b: str) -> None:
    assert UpstreamVersion(a) < UpstreamVersion(b)
    assert UpstreamVersion("1.0") == UpstreamVersion("1.0.0") == UpstreamVersion("v1.0")


def test_upstream_ranges() -> None:
    spans = "10.6.1-10.6.27, 10.11.1-10.11.18"  # MariaDB's: spans, not pre-releases
    assert affected(UPSTREAM, "10.6.5", spans) is True and affected(UPSTREAM, "10.7.0", spans) is False
    assert (
        affected(UPSTREAM, "7.1.1-37", "< 7.1.1-38") is True and affected(UPSTREAM, "7.1.1-38", "< 7.1.1-38") is False
    )


def test_tags_and_versions() -> None:
    assert [version_of_tag(t) for t in ("v1.2.3", "curl-8_10_0", "release-22.1.8", "openssl-3.0.15", "nightly")] == [
        "1.2.3", "8.10.0", "22.1.8", "3.0.15", None]  # fmt: skip
    tags = {"v1.3.1": C[1], "bacnet-stack-1.6.0": C[2], "curl-8_10_0": C[3], "a-2.0": C[4], "b-2.0": C[5]}
    assert [tag_for(v, tags) for v in ("1.3.1", "1.6.0", "8.10.0", "2.0", "9")] == [
        "v1.3.1", "bacnet-stack-1.6.0", "curl-8_10_0", None, None]  # two tags, two commits: not guessed  # fmt: skip


def test_ls_remote_tags_are_peeled() -> None:
    listing = f"{C[1]}\trefs/tags/v1.0\n{C[2]}\trefs/tags/v1.0^{{}}\n{C[3]}\trefs/tags/light\n{C[4]}\tHEAD\n"
    assert parse(listing) == {"v1.0": C[2], "light": C[3]}


# --- the feed -------------------------------------------------------------------------------------------------------


def _item(pkgs: tuple[AdvisoryPackage, ...], git: dict[str, Any]) -> Item:
    adv = repo_advisory(load("repo_advisories_regexp2.json")[0], "dlclark/regexp2")
    adv = adv.model_copy(update={"repo": "madler/zlib", "packages": pkgs})
    f = Facts(ghsa_id=adv.ghsa_id, repo="madler/zlib", repo_state="published", reviewed=False)
    return Item(adv, f, assess(adv, f), "2026-11-11T00:00:00Z", git)


def test_unpackaged_advisories_get_git_ranges_where_every_version_has_a_tag() -> None:
    schema = json.loads((FIXTURES / "osv_schema.json").read_text())
    tagged = AdvisoryPackage(ecosystem="c", name="zlib", vulnerable_version_range=">= 1.2.0, < 1.3.1",
                             patched_versions="1.3.1")  # fmt: skip
    untagged = AdvisoryPackage(ecosystem="other", name="zlib", vulnerable_version_range="<= 0.9")
    assert git_versions(tagged) == {"1.2.0", "1.3.1"}
    git = {"1.2.0": ["v1.2.0", C[1]], "1.3.1": ["v1.3.1", C[2]], "0.9": None}
    rec = record(_item((tagged, untagged), git), "2026-11-11T00:00:00Z")
    jsonschema.validate(rec, schema)
    a, b = rec["affected"]
    assert a["package"] == {"ecosystem": "GIT", "name": "https://github.com/madler/zlib"}  # read by older watchers
    assert a["ranges"] == [{"type": "GIT", "repo": "https://github.com/madler/zlib",
                            "events": [{"introduced": C[1]}, {"fixed": C[2]}]}]  # fmt: skip
    assert a["database_specific"]["tags"] == {"1.2.0": "v1.2.0", "1.3.1": "v1.3.1"}
    assert a["database_specific"]["range_converted"] and a["database_specific"]["ecosystem_as_entered"] == "c"
    assert "ranges" not in b and b["database_specific"]["vulnerable_version_range"] == "<= 0.9"
    assert rec["database_specific"]["limbowatch"]["quality"] == {"names": "none", "ranges": "partly converted"}
    # the watcher reads the versions back, to match by repository
    back = from_feed_record(rec).adv.packages
    assert [(p.ecosystem, p.name, p.vulnerable_version_range) for p in back] == [
        ("c", "zlib", ">= 1.2.0, < 1.3.1"), ("other", "zlib", "<= 0.9")]  # fmt: skip
    zips = by_ecosystem([rec])
    assert zipfile.ZipFile(io.BytesIO(zips["GIT"])).namelist() == [f"{rec['id']}.json"]


def test_git_ranges_need_every_tag() -> None:
    p = AdvisoryPackage(ecosystem="c", name="x", vulnerable_version_range="< 2.0", patched_versions="2.0")
    assert git_ranges("o/x", p, {}) is None
    assert git_ranges("o/x", p, {"2.0": ["v2.0", "short"]}) is None  # not a full hash


# --- the tracker ----------------------------------------------------------------------------------------------------


async def test_tracker_resolves_tags_for_unpackaged_advisories(monkeypatch: pytest.MonkeyPatch, no_sleep: Any) -> None:
    from limbowatch import tracker as tr
    from limbowatch.http import HttpClient
    from limbowatch.store import Advisory, FactSnapshot, GitTag, Store

    store = Store()
    pkg = AdvisoryPackage(ecosystem="c", name="zlib", vulnerable_version_range="< 1.3.1", patched_versions="1.3.1")
    adv = RepoAdvisory(ghsa_id="GHSA-aaaa-bbbb-cccc", repo="madler/zlib", state="published", packages=(pkg,),
                       html_url="https://github.com/madler/zlib/security/advisories/GHSA-aaaa-bbbb-cccc")  # fmt: skip
    facts = Facts(ghsa_id=adv.ghsa_id, repo=adv.repo, repo_state="published", reviewed=False, in_osv=False)
    with store.session() as s:
        s.add(Advisory(ghsa_id=adv.ghsa_id, repo=adv.repo, data=adv.model_dump(mode="json"), first_seen="x",
                       last_seen="x"))  # fmt: skip
        s.add(FactSnapshot(ghsa_id=adv.ghsa_id, facts=facts.model_dump(mode="json"), facts_hash="h", observed_at="x"))
    asked: list[str] = []

    async def tags(url: str, timeout: float = 60) -> dict[str, str]:
        asked.append(url)
        return {"v1.3.1": C[2], "v1.3": C[1]}

    monkeypatch.setattr(tr.gitrefs, "tags", tags)
    async with HttpClient(sleep=no_sleep) as http:
        report = tr.RunReport(started_at="x")
        await tr.Tracker(store, http, tr.TrackerConfig()).resolve_git_tags(report)
        await tr.Tracker(store, http, tr.TrackerConfig()).resolve_git_tags(tr.RunReport(started_at="y"))
    assert asked == ["https://github.com/madler/zlib.git"] * 2  # listed again each run: tags move, readings improve
    with store.session() as s:
        (g,) = s.query(GitTag).all()
    assert g.versions == {"1.3.1": ["v1.3.1", C[2]]}
    assert report.git_tags == {"repos": 1, "listed": 1, "failed": 0, "versions": 1, "tagged": 1}


# --- the watcher ----------------------------------------------------------------------------------------------------


class FakeGraph:
    """main: C1 (v1.0) → C2 → C3 (v1.1) → C4 → C5 (v2.0); a branch off C3: C6 (v1.1.1) → C7."""

    def __init__(self) -> None:
        self.parents = {C[2]: C[1], C[3]: C[2], C[4]: C[3], C[5]: C[4], C[6]: C[3], C[7]: C[6]}
        self.tags = {"v1.0": C[1], "v1.1": C[3], "v2.0": C[5], "v1.1.1": C[6]}

    def commit(self, ref: str) -> str | None:
        return self.tags.get(ref) or (ref if ref in C.values() else None)

    def _ancestors(self, c: str) -> set[str]:
        out = {c}
        while c in self.parents:
            c = self.parents[c]
            out.add(c)
        return out

    def contains(self, ancestor: str, descendant: str) -> bool | None:
        return ancestor in self._ancestors(descendant)

    def tags_containing(self, commit: str) -> list[str]:
        return [t for t, c in self.tags.items() if commit in self._ancestors(c)]

    def describe(self, commit: str) -> str | None:
        anc = self._ancestors(commit)
        return next((t for t, c in sorted(self.tags.items(), key=lambda x: x[0], reverse=True) if c in anc), None)


def _u(**kw: Any) -> Upstream:
    return Upstream(kind=UpstreamKind.SUBMODULE, name="third_party/x", source=".gitmodules", host="github.com",
                    repo="o/x", **kw)  # fmt: skip


def _pkg(rng: str | None = None, fix: str | None = None) -> AdvisoryPackage:
    return AdvisoryPackage(ecosystem="c", name="x", vulnerable_version_range=rng, patched_versions=fix)


@pytest.mark.parametrize(
    ("commit", "rng", "fix", "want"),
    [
        (C[3], "< 2.0", "2.0", True),  # v1.1 itself: an affected release
        (C[2], "< 2.0", "2.0", True),  # in v1.1's history: older than an affected release
        (C[4], "< 2.0", "2.0", None),  # after v1.1, the last affected release: the fix may already be in it
        (C[5], "< 2.0", "2.0", False),  # the fix release itself
        (C[2], ">= 1.1, < 2.0", "2.0", False),  # older than the affected range
        (C[7], "< 2.0", "2.0", None),  # a branch without v2.0: possibly
        (C[7], "< 1.1.1", "1.1.1", False),  # contains the branch's fix
        (C[4], None, None, None),  # the advisory gives no versions
    ],
)  # fmt: skip
def test_verdict_from_the_commit_graph(commit: str, rng: str | None, fix: str | None, want: bool | None) -> None:
    g = FakeGraph()
    pn = uc.pin(_u(ref=commit, ref_is_commit=True), g)
    assert uc.verdict(pn, _pkg(rng, fix), g)[0] is want


L = {n: f"{n:x}b" * 20 for n in range(1, 8)}  # commit hashes with a letter, as advisories give them (F-238)


class LetterGraph(FakeGraph):
    """FakeGraph's history with lettered hashes: main L1 → L2 → L3 (v1.1) → L4 → L5 (v2.0); L6 → L7 branch off L3.
    A hash resolves from a unique prefix of 7 or more characters, as `git rev-parse` does."""

    def __init__(self) -> None:
        to = {C[n]: L[n] for n in L}
        super().__init__()
        self.parents = {to[k]: to[v] for k, v in self.parents.items()}
        self.tags = {t: to[c] for t, c in self.tags.items()}

    def commit(self, ref: str) -> str | None:
        hits = [c for c in L.values() if len(ref) >= 7 and c.startswith(ref)]
        return self.tags.get(ref) or (hits[0] if len(hits) == 1 else None)


@pytest.mark.parametrize(
    ("at", "rng", "fix", "want"),
    [
        (2, f"< {L[3]}", None, True),  # older than the fix commit
        (3, f"< {L[3]}", None, False),  # the fix commit itself
        (4, f"< {L[3]}", None, False),  # after it
        (2, f"< {L[4][:8]}", None, True),  # a short hash, resolved in the history
        (7, f"< {L[4]}", None, None),  # a branch without the fix commit
        (3, L[3], None, True),  # a bare commit: the last affected one (F-141)
        (4, f"<= {L[3]}", None, None),  # after the last affected commit, and no fix named
        (4, f"<= {L[3]}", L[5], True),  # ...but older than the fix commit
        (5, f"<= {L[3]}", L[5], False),
        (3, f"<= {L[3]}", f"> {L[3]}", True),  # "> C": the commits after C are fixed, not C
        (4, f"<= {L[3]}", f"> {L[3]}", False),
        (1, f">= {L[2]}, < {L[4]}", None, False),  # older than the commit the range starts at
        (3, f">= {L[2]}, < {L[4]}", None, True),
        (7, f">= {L[2]}, < {L[4]}", None, None),  # a branch with the start, not the fix: a cherry-pick may be there
        (6, f">= {L[6]}", None, True),  # from a commit on, no fix
        (5, f">= {L[6]}", None, None),  # a branch without where it starts
        (2, "*", L[4], True),  # everything up to the fix commit
        (5, "<= 1.1", L[4], False),  # a version range: the fix commit in its history still clears it
        (2, "<= 1.1", L[4], True),  # ...and without it, the versions decide (1.0 is in the range)
        (2, "< abcdef12345", None, None),  # a commit the history doesn't have
        (4, f"< {L[3]}", L[5], None),  # past the range's end, before the fix it names: contradictory (forem)
        (5, f"< {L[3]}", L[5], False),
        (2, f"< {L[3]} (main), < {L[6]} (1.1)", None, True),  # one fix per branch (nixpkgs)
        (6, f"< {L[3]} (main), < {L[6]} (1.1)", None, False),
        (4, f"< {L[3]} (main), < {L[6]} (1.1)", None, False),
    ],
)  # fmt: skip
def test_verdict_from_the_advisory_commits(at: int, rng: str, fix: str | None, want: bool | None) -> None:
    g = LetterGraph()
    pn = uc.pin(_u(ref=L[at], ref_is_commit=True), g)
    assert pn.commit == L[at]
    assert uc.verdict(pn, _pkg(rng, fix), g)[0] is want


def test_commit_verdicts_say_why() -> None:
    g = LetterGraph()
    pn = uc.pin(_u(ref=L[4], ref_is_commit=True), g)
    assert uc.verdict(pn, _pkg(f"<= {L[3]}"), g)[1] == (
        f"{L[4][:12]} is newer than 3b3b3b3b3b3b, the last affected commit, "
        "and the advisory names no fix commit in its history"
    )
    assert uc.verdict(pn, _pkg(f"< {L[5]}"), g)[1] == f"{L[4][:12]} is older than 5b5b5b5b5b5b, the fix commit"
    assert "isn't in the repository's history" in uc.verdict(pn, _pkg("< abcdef12345"), g)[1]
    pn7 = uc.pin(_u(ref=L[7], ref_is_commit=True), g)
    assert "on a branch without 4b4b4b4b4b4b" in uc.verdict(pn7, _pkg(f"< {L[4]}"), g)[1]
    assert uc.by_commit(pn, _pkg("< 2.0", "2.0"), g) is None  # names no commit: the tags and versions decide


def test_pin_by_tag_and_version() -> None:
    g = FakeGraph()
    assert uc.pin(_u(ref="v1.1", version=None), g) == uc.Pin(C[3], "1.1", "v1.1")
    bazel = _u(version="2.0").model_copy(update={"kind": UpstreamKind.BAZEL_MODULE})
    assert uc.pin(bazel, g) == uc.Pin(C[5], "2.0", "2.0")  # the version found among the tags
    assert uc.pin(_u(ref=C[4], ref_is_commit=True), g).version == "1.1"  # the nearest tag
    no_graph = uc.pin(_u(ref="curl-8_10_0"), None)
    assert (no_graph.commit, no_graph.version) == (None, "8.10.0")
    assert uc.by_version("8.10.0", _pkg("< 8.11.0", "8.11.0"))[0] is True


def test_upstream_ranges_naming_commits_are_possible() -> None:
    hit, why = uc.by_version("3.0.0", _pkg("< 28924c0644fdcf6eda6c32ab55e4c89e06a3bfaf", None))
    assert hit is None and "names a commit" in why  # F-238
    hit, why = uc.by_version("3.1.0", _pkg(">= 3.0.0", "1aa4c7690892fb458d2c61ff86739f368e34769d"))
    assert hit is None and "fix is named as a commit" in why
    assert uc.by_version("2.9.0", _pkg(">= 3.0.0", "1aa4c7690892fb458d2c61ff86739f368e34769d"))[0] is False


def _cand(gid: str, *pkgs: AdvisoryPackage, cves: tuple[str, ...] = ()) -> Candidate:
    adv = RepoAdvisory(ghsa_id=gid, repo="o/x", state="published", packages=pkgs, html_url=f"https://x/{gid}")
    return Candidate(adv, CveLabel.NONE, cves, "feed")


def test_findings_match_unpackaged_advisories_only_and_take_osv_by_commit() -> None:
    index = Index()
    for c in (
        _cand("GHSA-0001", _pkg("< 2.0", "2.0")),
        _cand("GHSA-0002", AdvisoryPackage(ecosystem="npm", name="x-bindings", vulnerable_version_range="< 9")),
        _cand("GHSA-0003", _pkg(">= 2.0", "3.0"), cves=("CVE-2026-1",)),
        _cand("GHSA-0004", _pkg("< 1.0", "1.0")),
    ):
        index.add(c)
    u = _u(ref=C[3], ref_is_commit=True)
    cands = uc.candidates(u, index)
    assert [c.adv.ghsa_id for c in cands] == ["GHSA-0001", "GHSA-0003", "GHSA-0004"]  # not the npm package's
    g = FakeGraph()
    got = {f.ghsa_id: f for f in uc.findings(u, uc.pin(u, g), cands, g, {"CVE-2026-1"})}
    assert set(got) == {"GHSA-0001", "GHSA-0003"}
    one = got["GHSA-0001"]
    assert (one.affected, one.match, one.dependency.name, one.dependency.version) == (
        True, MatchKind.UPSTREAM, "github.com/o/x", C[3][:12])  # fmt: skip
    assert one.dependency.purl == f"pkg:github/o/x@{C[3][:12]}" and one.dependency.note == "git submodule third_party/x"
    assert "older than v2.0" in one.evidence
    # out of its range by version, but OSV lists the commit under the CVE the advisory cites
    assert got["GHSA-0003"].affected is True and "OSV lists" in got["GHSA-0003"].evidence


async def test_check_reports_what_it_couldnt_check(no_sleep: Any) -> None:
    from limbowatch.http import HttpClient
    from limbowatch.models import Unchecked

    index = Index()
    index.add(_cand("GHSA-0001", _pkg("< 2.0", "2.0")))
    ups = [
        Upstream(kind=UpstreamKind.CONAN, name="y", source="conan.lock", detail="y 1 isn't on ConanCenter"),
        _u(ref="v1", ref_is_commit=False).model_copy(update={"host": "gitlab.com"}),
        _u(ref="v1").model_copy(update={"repo": "o/quiet"}),
        _u(),  # no ref or version, with an advisory in limbo
        _u(ref="v1").model_copy(update={"repo": "o/rate-limited"}),
        _u(ref="v1").model_copy(update={"repo": "o/unreadable"}),  # GitHub answered with an error
    ]
    async with HttpClient(sleep=no_sleep) as http:
        got = await uc.check(http, ups, index, not_polled={"o/rate-limited"}, not_read={"o/unreadable"})
    reasons = [got[u].unchecked.reason if got[u].unchecked else None for u in ups]
    assert reasons == [Unchecked.UPSTREAM_UNKNOWN, Unchecked.UPSTREAM_OFF_GITHUB, None, Unchecked.UPSTREAM_NO_REF,
                       Unchecked.REPO_NOT_POLLED, Unchecked.REPO_NOT_READ]  # fmt: skip
    assert "has 1 advisory in limbo" in (got[ups[3]].unchecked.detail if got[ups[3]].unchecked else "")


GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           **dict.fromkeys(("GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"), "t"),
           **dict.fromkeys(("GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"), "t@example.com")}  # fmt: skip


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_git_graph_from_a_commits_only_clone(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()

    def git(*a: str) -> str:
        return subprocess.run(["git", *a], cwd=src, check=True, capture_output=True, text=True, env=GIT_ENV).stdout

    git("init", "-q", "-b", "main")
    shas = []
    for i, tag in enumerate(("v1.0", None, "v1.1")):
        (src / "f").write_text(str(i))
        git("add", "f")
        git("commit", "-qm", str(i))
        shas.append(git("rev-parse", "HEAD").strip())
        if tag:
            git("tag", "-a", tag, "-m", tag)  # annotated, as zlib's are: peeled to the commit
    g = _clone(f"file://{src}", tmp_path / "x.git")
    assert isinstance(g, GitGraph)
    assert g.tags == {"v1.0": shas[0], "v1.1": shas[2]}
    assert g.commit(shas[1][:10]) == shas[1] and g.commit("nope") is None
    assert g.contains(shas[0], shas[1]) is True and g.contains(shas[2], shas[1]) is False
    assert g.describe(shas[1]) == "v1.0"
    assert _clone(f"file://{src}", tmp_path / "x.git") is not None  # an existing clone is fetched, not re-cloned


def test_fix_versions_come_from_the_fixed_field_before_range_bounds() -> None:
    """`3.1.*` reads as `< 3.2.0`, but 3.2.0 isn't a fix when the advisory names its fixes (F-139)."""
    p = _pkg("2.*, 3.0.*, 3.1.*, 3.2.0-3.2.9", "3.2.10, 3.3.12")
    assert uc._fix_versions(p) == ["3.2.10", "3.3.12"]
    assert uc._fix_versions(_pkg("< 2.5.1")) == ["2.5.1"]  # no fix named: the range's upper bound


def test_a_range_of_exact_versions_isnt_read_as_only_those() -> None:
    """Maintainers type the last affected version ("3.26.0", fixed in 3.27.0) meaning "up to it" (F-139)."""
    p = _pkg("3.26.0", "3.27.0")
    assert uc.exact_only("3.26.0") == ["3.26.0"] and uc.exact_only("< 3.26.0") is None
    assert uc.by_version("3.10.0", p)[0] is None and uc.by_version("3.27.1", p)[0] is False
    assert uc.by_version("3.26.0", p)[0] is True
    g = FakeGraph()  # by commit: older than the fix tag, but the range doesn't say where it starts
    assert uc.verdict(uc.pin(_u(ref=C[2], ref_is_commit=True), g), _pkg("1.1", "2.0"), g)[0] is None


def test_an_unreadable_range_never_makes_an_older_commit_certain() -> None:
    g = FakeGraph()
    pn = uc.pin(_u(ref=C[2], ref_is_commit=True), g)
    hit, why = uc.verdict(pn, _pkg("since the 1.1 rewrite", "2.0"), g)
    assert hit is None and "can't be evaluated" in why


def test_version_labels_in_ranges_are_read() -> None:
    rng = "Version > v9.1.0425 and Version < v9.1.0689"
    assert affected(UPSTREAM, "9.1.0000", rng) is False and affected(UPSTREAM, "9.1.0500", rng) is True


def test_every_feed_entry_has_a_package_for_older_watchers() -> None:
    """Watchers before 0.1.0a7 read affected[].package of every entry and fail without one (F-140)."""
    untagged = AdvisoryPackage(ecosystem="other", name=None, vulnerable_version_range="weird")
    rec = record(_item((untagged,), {}), "2026-11-11T00:00:00Z")
    assert all("package" in a for a in rec["affected"]) and rec["affected"][0]["package"]["ecosystem"] == "GIT"


# --- the review of 2026-11-11 (F-141): each was a silent pass, a crash or a wrong repo -------------------------------


class LineGraph(FakeGraph):
    """One line: C1 (v1.2.5) → C2 (v2.0.0) → C3 (v2.0.1) → C4 (v2.0.3)."""

    def __init__(self) -> None:
        self.parents = {C[2]: C[1], C[3]: C[2], C[4]: C[3]}
        self.tags = {"v1.2.5": C[1], "v2.0.0": C[2], "v2.0.1": C[3], "v2.0.3": C[4]}


def test_a_fix_of_an_older_line_doesnt_clear_a_newer_affected_one() -> None:
    g, p = LineGraph(), _pkg("< 1.2.5 || >= 2.0.0, < 2.0.3", "1.2.5, 2.0.3")
    assert uc.verdict(uc.pin(_u(ref="v2.0.1"), g), p, g)[0] is True  # contains 1.2.5's fix, not 2.0.3's
    assert uc.verdict(uc.pin(_u(ref="v2.0.3"), g), p, g)[0] is False
    # every fix in its history, with a range that can't be read: fixed
    assert uc.verdict(uc.pin(_u(ref="v2.0.3"), g), _pkg("<- 1.2.4, <= 2.0.2", "1.2.5, 2.0.3"), g)[0] is False
    # the pin's own line's fix is in its history, the other line's isn't (it's on a branch): fixed
    g2 = LineGraph()
    g2.tags = {**g2.tags, "v1.2.9": C[9]}  # 1.2.9 on a branch: not in 2.0.3's history
    assert uc.verdict(uc.pin(_u(ref="v2.0.3"), g2), _pkg("<- 1.2.8, <= 2.0.2", "1.2.9, 2.0.3"), g2)[0] is False
    # an open range closed by its only fix: "> 1.0", fixed in 1.2.5, at 2.0.1 is fixed
    assert uc.verdict(uc.pin(_u(ref="v2.0.1"), g), _pkg("> 1.0", "1.2.5"), g)[0] is False
    # a newer line with no fix: "< 1.2.5 || >= 2.0.0", fixed in 1.2.5 only, at 2.0.1 is possibly affected
    assert uc.verdict(uc.pin(_u(ref="v2.0.1"), g), _pkg("< 1.2.5 || >= 2.0.0", "1.2.5"), g)[0] is None


@pytest.mark.parametrize(
    ("tag", "version"),
    [("v1.2.3-r2", "1.2.3-r2"), ("v1.2.3+20240101", "1.2.3"), ("v2.5.0-win64", "2.5.0"),
     ("v3.0.0-preview2", "3.0.0-preview2"), ("pcre2-10.44", "10.44"), ("jpeg-9e", "9e"),
     ("OpenSSL_1_1_1w", "1.1.1w"), ("7.1.1-38", "7.1.1-38"), ("2024-07-02", "2024-07-02"), ("v9", "9"),
     ("aide.0.13.release", "0.13"), ("2024-04", "2024-04"), ("3.0.0-rc", "3.0.0-rc")],
)  # fmt: skip
def test_tag_versions_are_read_from_the_first_dotted_run(tag: str, version: str) -> None:
    assert version_of_tag(tag) == version


def test_tags_found_by_version() -> None:
    assert tag_for("0.13", {"aide.0.13.release": C[1], "aide.0.12.release": C[2]}) == "aide.0.13.release"
    assert tag_for("3.0", {"3.0.0": C[1], "3.0.0-rc": C[2]}) == "3.0.0"  # the pre-release is another version
    assert tag_for("2024-04.", {"2024-04": C[1], "2024-04a": C[2]}) == "2024-04"
    assert tag_for("20230817", {"v20230817c": C[1]}) is None  # a lettered build isn't that release


def test_a_tag_version_must_lead_back_to_its_commit() -> None:
    g = FakeGraph()
    g.tags = {"a-2.0": C[1], "b-2.0": C[2]}  # "2.0" names two commits: not certain
    assert uc.pin(_u(ref="a-2.0"), g).version is None


def test_a_trailing_letter_is_a_patch_level_not_a_pre_release() -> None:
    assert UpstreamVersion("1.1.1") < UpstreamVersion("1.1.1a") < UpstreamVersion("1.1.1w")
    assert UpstreamVersion("1.0b1") < UpstreamVersion("1.0") and UpstreamVersion("9") < UpstreamVersion("9e")
    assert uc.by_version("1.0.2", _pkg("< 1.0.2b", "1.0.2b"))[0] is True


def test_an_advisory_naming_a_registry_package_and_the_c_code_matches_the_c_code() -> None:
    index = Index()
    index.add(_cand("GHSA-0005", AdvisoryPackage(ecosystem="pip", name="protobuf", vulnerable_version_range="< 9"),
                    _pkg("< 2.0", "2.0")))  # fmt: skip
    g, u = FakeGraph(), _u(ref="v1.1")
    cands = uc.candidates(u, index)
    assert [c.adv.ghsa_id for c in cands] == ["GHSA-0005"]
    (f,) = uc.findings(u, uc.pin(u, g), cands, g)
    assert f.affected is True and f.vulnerable_range == "< 2.0"  # the C code's entry, not the pip package's
    assert [c.adv.ghsa_id for c in uc.candidates(_u(ref="v1").model_copy(update={"repo": "old/name"}), index,
                                                  {"old/name": "o/x"})] == ["GHSA-0005"]  # a renamed repo  # fmt: skip


def test_exact_only_ranges_get_no_git_range() -> None:
    p = AdvisoryPackage(ecosystem="c", name="x", vulnerable_version_range="3.26.0", patched_versions="3.27.0")
    assert git_ranges("o/x", p, {"3.26.0": ["v3.26.0", C[1]], "3.27.0": ["v3.27.0", C[2]]}) is None


@pytest.mark.parametrize(
    ("version", "rng", "fix", "want"),
    [
        ("1.5", "1.0 .. 2.0", None, True),  # both readings of "A .. B" agree (F-069)
        ("1.5", "who knows", "2.0", None),  # an unreadable range is never a pass
        ("2.5", "< 3.0", "2.0", None),  # in the range, but after the fixed version: the range contradicts the fix
        ("1.5", None, "2.0", True),  # only a fix: before it
        ("2.5", None, "2.0", False),
        ("1.5", None, "later", None),  # a fix that isn't a version
        ("not-a-version", "< 2.0", "2.0", None),
        (None, "< 2.0", "2.0", None),  # which release isn't known
    ],
)  # fmt: skip
def test_by_version(version: str | None, rng: str | None, fix: str | None, want: bool | None) -> None:
    assert uc.by_version(version, _pkg(rng, fix))[0] is want


def test_verdict_branches() -> None:
    g = LineGraph()
    # the pin's release can't be told (a commit no tag precedes): one fix in its history clears it; with two, possibly
    nameless = uc.Pin(C[4], None, "c4")
    assert uc.verdict(nameless, _pkg("< 2.0.3", "2.0.3"), g)[0] is False
    assert uc.verdict(nameless, _pkg("< 1.2.5 || >= 2.0.0, < 2.0.4", "1.2.5, 2.0.4"), g)[0] is None
    g2 = FakeGraph()  # on the branch off v1.1 (C6/C7): neither v2.0 nor any other fix in its history
    assert uc.verdict(uc.pin(_u(ref=C[7], ref_is_commit=True), g2), _pkg("< 2.0", "2.0"), g2)[0] is None
    assert uc.verdict(uc.pin(_u(ref=C[7], ref_is_commit=True), g2), _pkg("< 1.0", "2.0"), g2)[0] is False
    assert not uc._open_after(_pkg("who knows", "1.0"), ["1.0"]) and not uc._open_after(_pkg(">= 2", None), ["x!"])
    assert uc.candidates(_u().model_copy(update={"host": "gitlab.com"}), Index()) == []


async def test_check_when_the_upstream_cant_be_cloned(monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
                                                      no_sleep: Any) -> None:  # fmt: skip
    from limbowatch.http import HttpClient
    from limbowatch.models import Unchecked

    monkeypatch.setattr(uc, "CLONE_URL", f"file://{tmp_path}/missing/{{repo}}")
    index = Index()
    index.add(_cand("GHSA-0001", _pkg("< 2.0", "2.0")))
    by_commit = _u(ref=C[3], ref_is_commit=True)
    by_tag = _u(ref="v1.1")  # the tag's name still gives the version
    async with HttpClient(sleep=no_sleep) as http:
        got = await uc.check(http, [by_commit, by_tag], index, not_polled=set(), osv_commits=False)
    u1 = got[by_commit].unchecked
    assert u1 is not None and u1.reason is Unchecked.UPSTREAM_NO_REF and "history couldn't be read" in u1.detail
    (f,) = got[by_tag].findings
    assert f.affected is True and "1.1 is in the range" in f.evidence


async def test_the_tag_step_keeps_what_it_listed_when_the_deadline_hits(monkeypatch: pytest.MonkeyPatch,
                                                                         no_sleep: Any) -> None:  # fmt: skip
    import time as _time

    from limbowatch import tracker as tr
    from limbowatch.http import DeadlineReached, HttpClient
    from limbowatch.store import Advisory, FactSnapshot, GitTag, Store

    store = Store()
    with store.session() as s:
        for n in range(30):
            gid, repo = f"GHSA-aaaa-bbbb-{n:04d}", f"o/r{n}"
            adv = RepoAdvisory(ghsa_id=gid, repo=repo, state="published", html_url=f"https://x/{gid}",
                               packages=(_pkg("< 1.0", "1.0"),))  # fmt: skip
            f = Facts(ghsa_id=gid, repo=repo, repo_state="published", reviewed=False, in_osv=False)
            s.add(Advisory(ghsa_id=gid, repo=repo, data=adv.model_dump(mode="json"), first_seen="x", last_seen="x"))
            s.add(FactSnapshot(ghsa_id=gid, facts=f.model_dump(mode="json"), facts_hash="h", observed_at="x"))
    calls = 0

    async def tags(url: str, timeout: float = 60) -> dict[str, str]:
        nonlocal calls
        calls += 1
        if calls == 10:
            http.deadline = _time.monotonic() - 1  # the run's time is up after ten listings
        return {"v1.0": C[1]}

    monkeypatch.setattr(tr.gitrefs, "tags", tags)
    async with HttpClient(sleep=no_sleep) as http:
        with pytest.raises(DeadlineReached):
            await tr.Tracker(store, http, tr.TrackerConfig()).resolve_git_tags(tr.RunReport(started_at="x"))
    with store.session() as s:
        assert 10 <= len(s.query(GitTag).all()) < 30  # what was listed is kept
