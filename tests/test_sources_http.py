"""Sources and the HTTP client's failure paths, from recorded or synthetic responses (no network): git tags by
ls-remote (a local repo), OSV, NVD, GitHub pagination, polling with renamed repos, retries and rate limits."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from conftest import load
from limbowatch.http import ArrayItems, BudgetExhausted, HttpClient
from limbowatch.sources import cve, github, gitrefs, nvd, osv
from limbowatch.watch import upstream

GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           **dict.fromkeys(("GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"), "t"),
           **dict.fromkeys(("GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"), "t@example.com")}  # fmt: skip


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
async def test_ls_remote_tags_of_a_local_repo(tmp_path: Path) -> None:
    def git(*a: str) -> str:
        return subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True, text=True,
                              env=GIT_ENV).stdout.strip()  # fmt: skip

    git("init", "-q")
    (tmp_path / "f").write_text("x")
    git("add", "f")
    git("commit", "-qm", "x")
    head = git("rev-parse", "HEAD")
    git("tag", "-a", "v1.0", "-m", "v1.0")  # annotated: listed under its own object, peeled to the commit
    git("tag", "light")
    assert await gitrefs.tags(f"file://{tmp_path}") == {"v1.0": head, "light": head}
    assert await gitrefs.tags(f"file://{tmp_path}/missing") is None


async def test_osv(no_sleep: Any) -> None:
    with respx.mock() as r:
        r.get(f"{osv.API}/vulns/GHSA-a").mock(return_value=httpx.Response(200, json={}))
        r.get(f"{osv.API}/vulns/GHSA-b").mock(return_value=httpx.Response(404))
        r.get(f"{osv.API}/vulns/GHSA-c").mock(return_value=httpx.Response(400))
        hit = httpx.Response(200, json={"vulns": [{"id": "GHSA-x", "aliases": ["CVE-1"]}]})
        q = r.post(f"{osv.API}/query").mock(side_effect=[hit, httpx.Response(400)])
        b = r.post(f"{osv.API}/querybatch").mock(side_effect=[
            httpx.Response(200, json={"results": [{"vulns": [{"id": "CVE-2"}]}, {}]}),
            httpx.Response(200, json={"results": []})])  # fmt: skip
        async with HttpClient(sleep=no_sleep) as http:
            assert [await osv.present(http, g) for g in ("GHSA-a", "GHSA-b", "GHSA-c")] == [True, False, None]
            assert await osv.affecting(http, "npm", "x", "1.0.0") == {"GHSA-x", "CVE-1"}
            assert await osv.affecting(http, "npm", "x", "1.0.0") is None
            assert await osv.by_commit(http, ["a" * 40, "b" * 40]) == {"a" * 40: {"CVE-2"}, "b" * 40: set()}
            assert await osv.by_commit(http, ["a" * 40]) is None  # a short answer isn't trusted
    assert q.call_count == 2 and b.call_count == 2


async def test_osv_listing_of_ghsa_ids(no_sleep: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """OSV's bucket listing gives every GHSA ID in one download; a short, failed or oversized one gives None, so the
    tracker asks per ID instead of reading a broken listing as "not in OSV" (F-231)."""
    listing = (
        b"2026-11-24T10:01:48.6Z,npm/GHSA-aaaa-bbbb-cccc\n"
        b"2026-11-24T10:01:47.1Z,PyPI/GHSA-dddd-eeee-ffff\n"
        b"2026-11-24T10:01:46.0Z,Maven/GHSA-aaaa-bbbb-cccc\n"  # one record per ecosystem: the same ID again
        b"2026-11-24T10:01:45.0Z,Docker Hardened Images/DHI-igfc-7ogu-rtph-ttn5\n"
        b"2026-11-24T10:01:44.0Z,PyPI/PYSEC-2026-1\n"
    )
    monkeypatch.setattr(osv, "LISTING_MIN_GHSA", 2)
    with respx.mock() as r:
        r.get(osv.LISTING).mock(side_effect=[httpx.Response(200, content=listing),
                                             httpx.Response(200, content=listing.splitlines()[0]),
                                             httpx.Response(404),
                                             httpx.Response(200, content=b"x" * 64)])  # fmt: skip
        async with HttpClient(sleep=no_sleep) as http:
            assert await osv.ghsa_ids(http) == {"GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"}
            assert await osv.ghsa_ids(http) is None  # fewer IDs than any real listing: broken
            assert await osv.ghsa_ids(http) is None
            monkeypatch.setattr(osv, "LISTING_MAX_BYTES", 16)
            assert await osv.ghsa_ids(http) is None


async def test_plain_http_is_refused_and_credentials_go_over_https_only(no_sleep: Any) -> None:
    """Plain http to another machine isn't sent at all, redirects included, unless the user named the host with
    --allow-insecure-http; even then the GitHub token and NVD key stay off it. This machine is fine."""
    with respx.mock() as r:
        gh = r.get(url__startswith="http://api.github.com/").mock(return_value=httpx.Response(200, json=[]))
        nv = r.get(url__startswith="http://services.nvd.nist.gov/").mock(return_value=httpx.Response(200, json={}))
        ok = r.get(url__startswith="https://api.github.com/").mock(return_value=httpx.Response(200, json=[]))
        down = r.get("https://registry.example/x").mock(
            return_value=httpx.Response(302, headers={"location": "http://registry.example/x"})
        )
        local = r.get("http://127.0.0.1:8000/feed/").mock(return_value=httpx.Response(200, json={}))
        async with HttpClient("ghp_secret", sleep=no_sleep, nvd_api_key="nvdkey") as http:
            assert (await http.get("http://api.github.com/x")).status == -1
            assert (await http.get("http://services.nvd.nist.gov/x")).status == -1
            assert (await http.get("https://registry.example/x")).status == -1  # an https → http redirect
            assert (await http.request("GET", "http://api.github.com/y", auth=None)).status == -1
            assert (await http.get("https://api.github.com/x")).ok and (
                await http.get("http://127.0.0.1:8000/feed/")
            ).ok
        assert not gh.called and not nv.called and down.call_count == 1 and local.called
        assert http.stats.failures == 4  # refused at once: no retries
        async with HttpClient("ghp_secret", sleep=no_sleep, nvd_api_key="nvdkey",
                              plain_http={"API.github.com", "services.nvd.nist.gov"}) as http:  # fmt: skip
            await http.get("http://api.github.com/x")
            await http.get("http://services.nvd.nist.gov/x")
    assert "authorization" not in gh.calls[0].request.headers and "apikey" not in nv.calls[0].request.headers
    assert ok.calls[0].request.headers["authorization"] == "Bearer ghp_secret"


async def test_no_cookie_is_kept_or_sent(no_sleep: Any) -> None:
    with respx.mock() as r:
        route = r.get("https://repo1.maven.org/a").mock(
            return_value=httpx.Response(200, text="x", headers={"set-cookie": "__cf_bm=v; Path=/; Domain=maven.org"})
        )
        async with HttpClient(sleep=no_sleep) as http:
            await http.get("https://repo1.maven.org/a")
            await http.get("https://repo1.maven.org/a")
            assert not list(http._client.cookies.jar)
    assert all("cookie" not in c.request.headers for c in route.calls) and route.call_count == 2


async def test_github_pages_and_cve_records_stay_where_they_belong(no_sleep: Any) -> None:
    """A next-page link off GitHub's API ends the listing; a CVE record link outside the CVE List isn't fetched
    (any request not routed here would fail the test)."""
    raw = load("repo_advisories_regexp2.json")
    url = f"{github.API}/repos/dlclark/regexp2/security-advisories?state=published&per_page=100"
    with respx.mock() as r:
        r.get(url).mock(return_value=httpx.Response(200, json=raw[:1], headers={
            "link": '<http://api.github.com/page2>; rel="next"'}))  # fmt: skip
        async with HttpClient(sleep=no_sleep) as http:
            res = await github.repo_advisories(http, "dlclark/regexp2")
            assert await cve.record(http, "https://evil.example/CVE-2026-1.json") is None
            # under the prefix, but httpx would resolve ".." to another repository
            walk = f"{cve.CVELIST_RAW}main/cves/../../../evil/repo/main/cves/2026/1xxx/CVE-2026-1000.json"
            assert await cve.record(http, walk) is None
    assert res.advisories is None  # never page 1 alone, taken for the whole list


async def test_a_page_that_cant_be_read_gives_no_list_and_the_repo_counts_as_unread(no_sleep: Any) -> None:
    """Page 1 alone would look complete: the tracker would mark the rest withdrawn and keep page 1's ETag, and the
    watcher would call the repo checked. So a later page that fails gives no list, and the watcher reports the repo
    as not read, like a failed first page."""
    raw = load("repo_advisories_regexp2.json")
    url = f"{github.API}/repos/dlclark/regexp2/security-advisories?state=published&per_page=100"
    with respx.mock() as r:
        r.get(url).mock(return_value=httpx.Response(200, json=raw[:1], headers={
            "etag": '"e1"', "link": '<https://api.github.com/page2>; rel="next"'}))  # fmt: skip
        r.get("https://api.github.com/page2").mock(return_value=httpx.Response(500))
        r.get(url__startswith=f"{github.API}/repos/o/big/").mock(return_value=httpx.Response(200, json=raw[:1],
            headers={"link": '<https://api.github.com/big2>; rel="next"'}))  # fmt: skip
        r.get("https://api.github.com/big2").mock(return_value=httpx.Response(404))  # not "no such repo"
        r.get(url__startswith=f"{github.API}/repos/o/down/").mock(return_value=httpx.Response(502))
        r.get(url__startswith=f"{github.API}/repos/o/gone/").mock(return_value=httpx.Response(404))
        async with HttpClient(sleep=no_sleep) as http:
            res = await github.repo_advisories(http, "dlclark/regexp2")
            got = await upstream.poll(http, {"dlclark/regexp2", "o/down", "o/gone", "o/big"})
    assert (res.status, res.advisories, res.etag) == (-1, None, None)  # whatever a later page said
    assert got.not_read == {"dlclark/regexp2", "o/down", "o/big"} and got.polled == {"o/gone"} and not got.not_polled


async def test_nvd(no_sleep: Any) -> None:
    rec = {
        "vulnerabilities": [{"cve": {"vulnStatus": "Analyzed", "metrics": {"cvssMetricV31": [{"type": "Primary"}]}}}]
    }
    with respx.mock() as r:
        r.get(url__startswith=nvd.API).mock(side_effect=[
            httpx.Response(200, json=rec), httpx.Response(404, json={}), httpx.Response(400)])  # fmt: skip
        async with HttpClient(sleep=no_sleep, nvd_api_key="k") as http:
            assert await nvd.status(http, "CVE-1") == nvd.NvdStatus("Analyzed", True)
            assert await nvd.status(http, "CVE-2") == nvd.NvdStatus("absent", False)
            assert await nvd.status(http, "CVE-3") is None


async def test_github_follows_pages(no_sleep: Any) -> None:
    raw = load("repo_advisories_regexp2.json")
    url = f"{github.API}/repos/dlclark/regexp2/security-advisories?state=published&per_page=100"
    with respx.mock() as r:
        r.get(url).mock(return_value=httpx.Response(200, json=raw[:1], headers={
            "etag": '"e1"', "link": '<https://api.github.com/page2>; rel="next"'}))  # fmt: skip
        r.get("https://api.github.com/page2").mock(return_value=httpx.Response(200, json=raw[1:]))
        async with HttpClient(sleep=no_sleep) as http:
            res = await github.repo_advisories(http, "dlclark/regexp2")
    assert res.status == 200 and res.etag == '"e1"' and len(res.advisories or []) == len(raw)


async def test_github_leaves_out_an_advisory_without_a_ghsa_id(no_sleep: Any, caplog: pytest.LogCaptureFixture) -> None:
    """The ID names the advisory's page and feed record: a path in its place is logged and left out."""
    raw = load("repo_advisories_regexp2.json")[:1]
    url = f"{github.API}/repos/dlclark/regexp2/security-advisories?state=published&per_page=100"
    with respx.mock() as r:
        r.get(url).mock(return_value=httpx.Response(200, json=[*raw, raw[0] | {"ghsa_id": "../../index"}]))
        async with HttpClient(sleep=no_sleep) as http:
            res = await github.repo_advisories(http, "dlclark/regexp2")
    assert [a.ghsa_id for a in res.advisories or []] == [raw[0]["ghsa_id"]]
    assert "without a GHSA ID" in caplog.text


async def test_polling_records_a_renamed_repo_and_stops_at_the_budget(no_sleep: Any) -> None:
    raw = load("repo_advisories_regexp2.json")[:1]  # its html_url names dlclark/regexp2
    with respx.mock() as r:
        r.get(url__startswith=f"{github.API}/repos/old/name/").mock(return_value=httpx.Response(200, json=raw))
        r.get(url__startswith=f"{osv.API}/vulns/").mock(return_value=httpx.Response(404))
        r.get(url__startswith="https://cveawg.mitre.org/").mock(return_value=httpx.Response(404))
        async with HttpClient(sleep=no_sleep) as http:
            got = await upstream.poll(http, {"old/name"})
        assert got.polled == {"old/name"} and got.aliases == {"old/name": "dlclark/regexp2"}
        async with HttpClient(sleep=no_sleep, github_budget=0) as http:
            stopped = await upstream.poll(http, {"a/b", "c/d"})
        assert stopped.not_polled == {"a/b", "c/d"} and not stopped.polled


async def test_retries_and_rate_limits(no_sleep: Any) -> None:
    slept: list[float] = []

    async def sleep(s: float) -> None:
        slept.append(s)

    with respx.mock() as r:
        r.get("https://x.example/a").mock(side_effect=[httpx.Response(503), httpx.Response(200, json={"ok": 1})])
        r.get("https://x.example/b").mock(side_effect=[httpx.ConnectError("down"), httpx.Response(200, text="plain")])
        r.get("https://x.example/c").mock(side_effect=httpx.ConnectError("down"))
        secondary = httpx.Response(403, text="secondary rate limit", headers={"retry-after": "3"})
        r.get(f"{github.API}/s").mock(side_effect=[secondary, httpx.Response(200, json=[])])
        r.get(f"{github.API}/limit").mock(return_value=httpx.Response(
            403, headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "9999999999"}))  # fmt: skip
        r.put("https://x.example/req").mock(side_effect=[httpx.Response(429, headers={"retry-after": "1"}),
                                                          httpx.Response(201, json={"id": 1})])  # fmt: skip
        r.get("https://x.example/req-down").mock(side_effect=httpx.ConnectError("down"))
        async with HttpClient(sleep=sleep, max_rate_limit_wait=60) as http:
            assert (await http.get("https://x.example/a")).body == {"ok": 1}
            assert (await http.get("https://x.example/b")).body == "plain"
            down = await http.get("https://x.example/c")
            assert down.status == -1 and http.stats.failures == 1
            assert (await http.get(f"{github.API}/s")).ok
            with pytest.raises(BudgetExhausted):  # the reset is further away than we wait
                await http.get(f"{github.API}/limit")
            made = await http.request("PUT", "https://x.example/req", auth=("Authorization", "token x"))
            assert (made.status, made.body) == (201, {"id": 1})
            assert (await http.request("GET", "https://x.example/req-down", auth=None)).status == -1
    assert 4 in slept and 1 in slept  # retry-after honoured (+1 for GitHub's secondary limit)


def read_array(data: bytes, size: int) -> list[dict[str, Any]]:
    items = ArrayItems()
    got = [i for n in range(0, len(data), size) for i in items.feed(data[n : n + size])]
    return got + list(items.feed(b"", final=True))


def test_array_items_wherever_the_chunks_break() -> None:
    objs = [
        {"name": 'a"]},{', "n": -1.5e3, "deep": [{"x": [1, {"y": "\\"}]}]},
        {},
        {"name": "é😀", "z": None},
        {"b": "x" * 300},
    ]
    for text in (json.dumps(objs), json.dumps(objs, ensure_ascii=False), " " + json.dumps(objs, indent=2) + "\n"):
        data = text.encode()
        for size in range(1, len(data) + 1):
            assert read_array(data, size) == objs, size
    assert read_array(b" [ ] ", 1) == []


@pytest.mark.parametrize("bad", [
    b"", b"  ", b"{}", b"[", b'[{"a": 1}', b'[{"a": 1},', b'[{"a": 1},]', b'[{"a": 1} {"a": 2}]', b'[{"a": 1}] x',
    b"[1, 2]",
    b'[{"a": }]', b'[{"a": "cut', b"[,]", b"[]]", b'[{"a": "\xff"}]', b'[{"a": "\xc3',
])  # fmt: skip
def test_array_items_refuses_anything_else(bad: bytes) -> None:
    for size in (1, 3, 100):
        with pytest.raises(ValueError):
            read_array(bad, size)


async def test_get_fields_keeps_only_those_and_retries_like_any_get(no_sleep: Any) -> None:
    url = "https://packages.ecosyste.ms/x"
    page = [{"name": "a", "repo_metadata": {"big": "x" * 1000}, "n": 1}, {"name": "b"}]
    with respx.mock() as r:
        route = r.get(url).mock(side_effect=[
            httpx.Response(503), httpx.ReadError("cut"), httpx.Response(200, json=page, headers={"etag": "e"}),
            httpx.Response(404, json={"error": "no"}), httpx.Response(200, json={"error": "no"}),
            httpx.Response(200, content=b'[{"name": "a"}, {"na')])  # fmt: skip
        async with HttpClient(sleep=no_sleep) as http:
            got = await http.get(url, fields=("name", "n"))
            assert (got.status, got.body, got.etag) == (200, [{"name": "a", "n": 1}, {"name": "b"}], "e")
            assert route.call_count == 3
            assert (await http.get(url, fields=("name",))).status == 404
            for _ in range(2):  # not an array, then one cut short: no page, rather than a short one
                assert not isinstance((await http.get(url, fields=("name",))).body, list)
