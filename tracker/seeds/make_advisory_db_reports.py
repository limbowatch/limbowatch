# /// script
# requires-python = ">=3.12"
# dependencies = ["httpx>=0.27"]
# ///
"""Seed list of repos people have asked about on github/advisory-database's issue tracker (FINDINGS F-243).

Maintainers and researchers file issues there when a published repository advisory doesn't reach the global
database. Many of those repos have no reviewed advisory, so the tracker can't discover them on its own.

Reads every issue (not pull requests) and its comments, takes the GHSA IDs they cite, and finds each one's repository:
  1. a link github.com/<owner>/<repo>/security/advisories/<GHSA> in the text;
  2. the global database's `repository_advisory_url`, for advisories already reviewed;
  3. otherwise each repository the issue names (links, `owner/repo`, `@scope/name`), and each package in backticks or
     parentheses resolved through the npm and PyPI registries.
A repository is kept only if GET /repos/<repo>/security-advisories/<GHSA> shows it published that advisory, so the
list holds only repos that publish repository advisories. Only repository names are written: no advisory or issue
text, no usernames (F-047). IDs that resolve to no repository are printed, not dropped silently.

Run from the repo root:  uv run tracker/seeds/make_advisory_db_reports.py
Needs a GitHub token (GITHUB_TOKEN or `gh auth token`); about one request per cited GHSA, plus search and comments.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx

OUT = Path(__file__).resolve().parent / "advisory-db-reports.txt"
DB = "github/advisory-database"
API = "https://api.github.com"
FIRST_YEAR = 2019  # the repository opened in 2020; a year early costs one search
GHSA = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", re.I)
ADV_LINK = re.compile(r"github\.com/([\w.-]+/[\w.-]+)/security/advisories/(GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})", re.I)
REPO_LINK = re.compile(r"github\.com/([\w-]+/[\w.-]+?)(?:\.git)?(?=[/#?)\]\s\"'>`,]|$)", re.I)
BARE = re.compile(r"(?<![\w./:-])@?([A-Za-z0-9][\w-]{0,38}/[\w.-]{1,100})(?![\w/:-])")
PACKAGE = re.compile(r"`(@?[\w.-]+(?:/[\w.-]+)?)(?:@[\w.+-]+)?`|\((@?[\w.-]+(?:/[\w.-]+)?)(?:,[^)]*)?\)")
NOT_REPOS = {"github/advisory-database"}
# github.com paths that aren't repositories
NOT_OWNERS = {"advisories", "orgs", "users", "settings", "topics", "search", "marketplace", "apps", "features",
              "security", "sponsors", "notifications", "login", "about", "pricing", "enterprise", "collections"}  # fmt: skip


def token() -> str:
    t = os.environ.get("GITHUB_TOKEN") or subprocess.run(["gh", "auth", "token"], capture_output=True, text=True).stdout.strip()
    if not t:
        raise SystemExit("need GITHUB_TOKEN or `gh auth login`")
    return t


def get(c: httpx.Client, url: str, **params: object) -> httpx.Response:
    for attempt in range(5):
        r = c.get(url, params=params)
        if r.status_code in (403, 429) and ("rate limit" in r.text.lower() or r.status_code == 429):
            reset = int(r.headers.get("x-ratelimit-reset") or 0)
            time.sleep(max(min(reset - time.time(), 900), 0) + 2 if reset else 30 * (attempt + 1))
            continue
        if r.status_code >= 500:
            time.sleep(5 * (attempt + 1))
            continue
        return r
    r.raise_for_status()
    return r


def issues(c: httpx.Client) -> list[dict]:
    """Every issue, one search per year so no query passes the search API's 1,000-result cap."""
    out: list[dict] = []
    for year in range(FIRST_YEAR, datetime.now(UTC).year + 1):
        page = 1
        while True:
            q = f"repo:{DB} is:issue created:{year}-01-01..{year}-12-31"
            r = get(c, f"{API}/search/issues", q=q, per_page=100, page=page)
            r.raise_for_status()
            data = r.json()
            if data["total_count"] > 1000:
                raise SystemExit(f"{year}: {data['total_count']} issues, over the search cap; split the year")
            out += data["items"]
            if len(data["items"]) < 100:
                break
            page += 1
            time.sleep(2)  # search allows 30 requests a minute
    return out


def comments(c: httpx.Client, number: int) -> list[str]:
    out, page = [], 1
    while True:
        r = get(c, f"{API}/repos/{DB}/issues/{number}/comments", per_page=100, page=page)
        r.raise_for_status()
        out += [x.get("body") or "" for x in r.json()]
        if len(r.json()) < 100:
            return out
        page += 1


def published_in(c: httpx.Client, repo: str, ghsa: str) -> str | None:
    """The repo (canonical name, after renames) if it published `ghsa` as a repository advisory."""
    if repo.lower() in NOT_REPOS or repo.split("/")[0].lower() in NOT_OWNERS or repo.endswith((".md", ".json", ".yml", ".html")):
        return None
    r = get(c, f"{API}/repos/{repo}/security-advisories/{ghsa}")
    if r.status_code != 200 or r.json().get("state") != "published":
        return None
    m = ADV_LINK.search(r.json().get("html_url") or "")
    return m.group(1).lower() if m else repo.lower()


def package_repos(c: httpx.Client, names: set[str]) -> set[str]:
    """GitHub repos of npm and PyPI packages with these names (registry metadata; unknown names are skipped).
    `c` carries no GitHub token."""
    out: set[str] = set()
    for name in names:
        urls: list[str] = []
        r = c.get(f"https://registry.npmjs.org/{name.replace('/', '%2F')}")
        if r.status_code == 200:
            repo = r.json().get("repository")
            urls.append(repo.get("url", "") if isinstance(repo, dict) else str(repo or ""))
            urls.append(str(r.json().get("homepage") or ""))
        if "/" not in name:
            r = c.get(f"https://pypi.org/pypi/{name}/json")
            if r.status_code == 200:
                info = r.json().get("info") or {}
                urls += [str(u) for u in (info.get("project_urls") or {}).values()] + [str(info.get("home_page") or "")]
        out |= {m.group(1) for u in urls if (m := REPO_LINK.search(u))}
    return out


def main() -> None:
    headers = {"Authorization": f"Bearer {token()}", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    with httpx.Client(headers=headers, timeout=60, follow_redirects=True) as c, httpx.Client(timeout=30, follow_redirects=True) as reg:
        found = issues(c)
        print(f"{len(found)} issues", file=sys.stderr)
        repos: dict[str, set[int]] = {}
        unresolved: dict[str, int] = {}
        not_repo_advisory = 0
        checked: dict[str, str | None] = {}  # ghsa -> repo, across issues
        for i in found:
            text = "\n".join([i["title"], i.get("body") or "", *(comments(c, i["number"]) if i["comments"] else [])])
            ids = {g.upper() for g in GHSA.findall(text)}
            linked = {g.upper(): r for r, g in ADV_LINK.findall(text)}
            named = {m for m in REPO_LINK.findall(text)} | {m for m in BARE.findall(text) if not GHSA.search(m)}
            packages: set[str] | None = None
            hits: list[str] = []  # repos confirmed for this issue: tried first for its other GHSAs
            for g in sorted(ids):
                if g in checked:
                    if checked[g]:
                        repos.setdefault(checked[g], set()).add(i["number"])  # type: ignore[arg-type]
                    continue
                repo = published_in(c, linked[g], g) if g in linked else None
                if repo is None:
                    r = get(c, f"{API}/advisories/{g}")
                    if r.status_code == 200:
                        m = re.search(r"/repos/([\w.-]+/[\w.-]+)/security-advisories/", r.json().get("repository_advisory_url") or "")
                        repo = m.group(1).lower() if m else None
                        if repo is None:  # from NVD or malware: not a repository advisory
                            not_repo_advisory += 1
                            checked[g] = None
                            continue
                if repo is None:
                    for cand in hits + sorted(named - set(hits)):
                        if repo := published_in(c, cand, g):
                            break
                if repo is None:
                    if packages is None:
                        packages = package_repos(reg, {a or b for a, b in PACKAGE.findall(text)} - {""})
                    for cand in sorted(packages - named):
                        if repo := published_in(c, cand, g):
                            break
                checked[g] = repo
                if repo:
                    repos.setdefault(repo, set()).add(i["number"])
                    if repo not in hits:
                        hits.insert(0, repo)
                else:
                    unresolved.setdefault(g, i["number"])
    header = (
        "# Repositories asked about on github/advisory-database's issue tracker: each published a repository advisory\n"
        "# that an issue or comment there cites (FINDINGS F-243, F-245).\n"
        f"# Generated {datetime.now(UTC):%Y-%m-%d} by make_advisory_db_reports.py from {len(found)} issues: "
        f"{len(checked)} GHSAs cited, {len(repos)} repositories, {len(unresolved)} GHSAs without one.\n"
    )
    OUT.write_text(header + "".join(f"{r}\n" for r in sorted(repos)))
    print(f"{len(repos)} repos -> {OUT}; {not_repo_advisory} cited GHSAs aren't repository advisories", file=sys.stderr)
    for g, n in sorted(unresolved.items(), key=lambda kv: kv[1]):
        print(f"unresolved {g} (#{n})", file=sys.stderr)


if __name__ == "__main__":
    main()
