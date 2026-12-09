<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/assets/wordmark-transparent-light-text.png">
    <img alt="limbo.watch" src="brand/assets/wordmark-transparent-dark-text.png" width="420">
  </picture>
</p>

# Limbowatch

**Published. Not reviewed. Not scanned. In limbo.**

[![CI](https://github.com/limbowatch/limbowatch/actions/workflows/ci.yml/badge.svg)](https://github.com/limbowatch/limbowatch/actions/workflows/ci.yml)
[![Tracker](https://github.com/limbowatch/limbowatch/actions/workflows/tracker.yml/badge.svg)](https://github.com/limbowatch/limbowatch/actions/workflows/tracker.yml)
[![PyPI](https://img.shields.io/pypi/v/limbowatch-cli?include_prereleases&label=PyPI)](https://pypi.org/project/limbowatch-cli/)
[![Python](https://img.shields.io/pypi/pyversions/limbowatch-cli)](https://pypi.org/project/limbowatch-cli/)
[![Downloads](https://img.shields.io/pypi/dm/limbowatch-cli?label=downloads)](https://pypistats.org/packages/limbowatch-cli)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub_Marketplace-limbowatch-2088ff?logo=github)](https://github.com/marketplace/actions/limbowatch)
[![GitLab CI/CD Catalog](https://img.shields.io/badge/GitLab_CI%2FCD_Catalog-limbowatch-fc6d26?logo=gitlab)](https://gitlab.com/explore/catalog/limbowatch/limbowatch-component)
[![Image](https://img.shields.io/badge/image-ghcr.io%2Flimbowatch%2Flimbowatch-blue?logo=docker)](https://github.com/limbowatch/limbowatch/pkgs/container/limbowatch)
[![License](https://img.shields.io/github/license/limbowatch/limbowatch)](LICENSE)

[limbo.watch](https://limbo.watch) · [GitHub Marketplace](https://github.com/marketplace/actions/limbowatch) · [GitLab CI/CD Catalog](https://gitlab.com/explore/catalog/limbowatch/limbowatch-component) · [PyPI](https://pypi.org/project/limbowatch-cli/) · [Check a package](https://limbo.watch/check/)

Limbowatch measures the gap between a maintainer publishing a security advisory and your scanner being able to see it, and closes it in your CI.

When a maintainer publishes a security advisory in their GitHub repository, Dependabot, npm audit, OSV-Scanner and most other dependency scanners stay silent until GitHub reviews that advisory into its global Advisory Database. Until then, the advisory is **in limbo**: public, usually already fixed upstream, and invisible to the tools teams rely on.

<a href="https://limbo.watch"><img src="docs/screenshots/home.png" width="820" alt="The limbo.watch home page on 2026-11-15: Fixed upstream, still clean in your scanner. Dependabot, OSV-Scanner, npm audit and pip-audit report 0 of 260 high and critical advisories in limbo in the dependency files of 55 popular open-source projects; limbowatch scan reports all 260, with the upgrade that clears each one."></a>

## Scan your project

`limbowatch scan` checks your lockfiles against every advisory in limbo and shows what it finds where your team already looks: GitLab merge requests (Code Quality), GitHub pull requests (code scanning), and issues in GitLab, GitHub, Gitea or Forgejo.

```yaml
# GitLab CI
include:
  - component: $CI_SERVER_FQDN/limbowatch/limbowatch-component/limbowatch@0.1.0-alpha.23
    inputs:
      fail_on: high
```

```yaml
# GitHub, Gitea or Forgejo Actions
- uses: actions/checkout@v4
- uses: limbowatch/limbowatch-action@v0.1.0a23
  with:
    fail-on: high
    sarif: limbowatch.sarif
```

**Run it standalone** (new): companies whose policy keeps vulnerability data on systems they run can skip limbo.watch entirely.
- **No feed:** add `--feed none` (or `LIMBOWATCH_FEED: none` in CI). Each scan reads your dependencies' advisories on GitHub itself.
- **Your own feed:** a daily pipeline on your own CI builds the same feed, for your own projects' dependencies, and your scans read it with `--feed <URL or directory>`. Copy one file, with the Limbowatch image or [the CLI only](docs/OWN_FEED.md#cli-only): [docs/OWN_FEED.md](docs/OWN_FEED.md), [limbo.watch/scan/standalone](https://limbo.watch/scan/standalone/).

What it finds, measured against the live feed:

- **260 critical or high advisories in limbo in the dependency files of 55 popular open-source projects** (625 in all, in 54 of the 55), on 2026-11-15. brace-expansion, ws and vite each pin an affected version in 38 to 43 of them. Recounted daily: [limbo.watch/popular](https://limbo.watch/popular/), [FINDINGS F-203](docs/FINDINGS.md#f-203).
- **1,080 confirmed findings in 13 popular open-source projects that Dependabot didn't alert on** (2026-11-08). On the same dependency files GitHub's Dependabot raised 2,020 alerts, none for any of them, though every affected package was in GitHub's own dependency graph: the advisories hadn't been reviewed yet. 277 advisories; 262 findings rated critical or high; only 95 with a CVE. Each was rechecked with the ecosystem's own version library. [The comparison](research/2026-11-dependabot-compare/), [FINDINGS F-112](docs/FINDINGS.md#f-112).
- **16 vs 0 on a demo app** with real npm, Go, pip and Bundler lockfiles: Limbowatch found 16 advisories in limbo; OSV-Scanner and GitHub's Dependabot alerts reported none of them. See the [demo pull request](https://github.com/limbowatch/demo-app/pull/1): 52 new alerts on 2026-11-12, inline on the line that adds the package. [Evidence: all 16 rechecked against GitHub and OSV](research/2026-11-demo-evidence/), 1.6 to 23.5 days in limbo.
- **6 vs 0 on real, fixed packages**, rerun daily: the public [proof repository](https://github.com/limbowatch/limbo-poc) pins nats-server, typebox, go-openapi/spec, go-toml, mustache, rubyntlm and scapy at versions with high or critical advisories in limbo, each with a fix released 41 to 212 days earlier. Limbowatch reports 6 of the 7; OSV-Scanner, npm audit, pip-audit and Dependabot report none of those 6, and do report the old control packages ([F-162](docs/FINDINGS.md#f-162)). The seventh, mustache, left limbo when GitHub reviewed it on 2026-11-18, 90 days after its maintainers published it: from then on the other tools report it, and Limbowatch, which reports only advisories in limbo, doesn't ([F-229](docs/FINDINGS.md#f-229)).

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/terminal.png"><img src="docs/screenshots/terminal-light.png" width="720" alt="limbowatch scan output: a table of findings per lockfile, a To fix list of upgrades, and the verdict FAILED, 7 findings at or above high"></picture>

In a GitHub pull request (code scanning alerts inline) and a GitLab merge request (Code Quality, test summary, report link):

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/github-pr-inline.png"><img src="docs/screenshots/github-pr-inline-light.png" width="720" alt="A GitHub pull request diff with a code scanning alert on the added scapy line"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/gitlab-mr-widgets.png"><img src="docs/screenshots/gitlab-mr-widgets-light.png" width="560" alt="A GitLab merge request: Code Quality scans found 54 new findings; Test summary: 7 failed, 66 total tests; a Limbowatch report link"></picture>

Guide: [docs/WATCHER.md](docs/WATCHER.md) · [limbo.watch/scan](https://limbo.watch/scan/). The GitHub Action is [limbowatch/limbowatch-action](https://github.com/limbowatch/limbowatch-action), listed in [GitHub Marketplace](https://github.com/marketplace/actions/limbowatch); the GitLab component is in the [GitLab CI/CD Catalog](https://gitlab.com/explore/catalog/limbowatch/limbowatch-component). Trivy users can add it as a plugin: [integrations/trivy](integrations/trivy/). The current release is an alpha, 0.1.0a23: `pipx install limbowatch-cli==0.1.0a23`. Options and formats may still change before 0.1.0.

**Your code stays on your runner.** The scan reads lockfiles; GitHub workflows, for the actions they use; Dockerfiles and CI scripts, for the packages they install; and, for C/C++, the build files that declare upstream sources. It never uploads files or source code. What it sends is package names and versions, to public services such as deps.dev, OSV and GitHub, to find out whether a dependency is affected; limbo.watch itself learns nothing, because the feed is downloaded whole. `--no-upstream --no-resolve-maven` contacts limbo.watch and nothing else. `--feed none` is the other way round: it never contacts limbo.watch and reads each dependency's advisories on GitHub itself. Or [build the feed yourself](docs/OWN_FEED.md), with the same tracker on your own CI. It needs no secrets and only `contents: read`, the image is pinned by digest and attested, and every host can be checked with a proxy or blocked with an egress allowlist. Every request is https only, redirects included, and sends no cookies. `--audit-log FILE` records every URL it calls and every request body, for your records; `--show-network` prints the URLs in the job log. [Security and data](docs/WATCHER.md#security-and-data) lists each host, what it receives and the option that turns it off.

## Why this exists

In June 2026 I reported a critical vulnerability in [NationalSecurityAgency/skills-service](https://github.com/NationalSecurityAgency/skills-service/security/advisories/GHSA-hqfg-c8wf-w2g8). The advisory was published on 16 June, but its CVE stayed reserved for 85 days, and four months later scanners that read GitHub's database, OSV or NVD still can't match it. I wanted to know how many other advisories are stuck the same way. The answer is thousands. [The full story](https://limbo.watch/why/).

## The October 2026 report

📊 **[State of the Gap (October 2026)](research/2026-10-state-of-the-gap/README.md)**. Main findings (snapshot 2026-10-22, 15 projects on GitHub, GitLab, Codeberg, Tor, GNOME, Framagit and SourceHut):

- **About 1 in 6 upstream advisories is in limbo.** That's 415 of 2,517 unique advisories (16.5%) in the upstream repos of fifteen popular projects, each verified automatically against primary sources.
- **The median wait for GitHub review is 23 days.** 94% of advisories wait longer than the 72 hours GitHub's documentation gives, and 44% longer than 30 days. GitHub has said it has missed its own goals since mid-April 2026.
- **13 of 14 readable projects ship affected versions that a scanner reports as clean.** Counted per project, that's 105 package-versions (92 distinct ones) that OSV-Scanner reports as having no known vulnerabilities, including in GitLab, Forgejo, Gitea and Kubernetes. Hosting your code off GitHub doesn't help: your dependencies' advisories are still stuck there.
- **CVE data is out of sync too.** 27 CVE IDs are reserved but public, the oldest for 119 days. 23 advisories have a VulnCheck- or Tenable-assigned CVE they don't cite. Many CVEs aren't enriched in NVD.

The methods, open dataset (CC BY 4.0) and scripts to reproduce it are in the [report folder](research/2026-10-state-of-the-gap/).

## Use it

- **[limbo.watch](https://limbo.watch):** the live tracker. It lists every advisory in limbo across more than 60,000 watched repositories, including the source repos of the 10,000 most-used packages in each ecosystem. Updated daily.
- **[Check a package](https://limbo.watch/check/):** type a package from npm, PyPI, crates.io or Maven, and your browser checks it and its whole dependency tree (resolved by [deps.dev](https://deps.dev)) against the advisories in limbo.
- **[The limbo feed](https://limbo.watch/feed/):** the same advisories as OSV-schema records. The released OSV-Scanner can already scan against it.
- **The watcher**, `limbowatch scan`: checks your project's dependencies against advisories in limbo, in CI or locally. One scan writes any of ten formats (table, JSON, Markdown, HTML, SARIF, GitLab Code Quality, JUnit, CSV, CycloneDX, GitHub annotations), and it keeps one issue per finding up to date in GitLab, GitHub or Gitea/Forgejo. `pip install limbowatch-cli`. See the [guide](docs/WATCHER.md), the [GitLab CI/CD component](https://gitlab.com/explore/catalog/limbowatch/limbowatch-component) and the [GitHub Action](https://github.com/marketplace/actions/limbowatch).

## Terms

| Term | Meaning |
|---|---|
| **In limbo** | A published repository advisory that isn't yet in GitHub's reviewed Advisory Database or in OSV |
| `LIMBO_ADVISORY` | In limbo, with no public CVE |
| `LIMBO_ADVISORY` + `RBP` | In limbo; its CVE ID is *reserved but public* (the CVE Program's term) |
| `LIMBO_CVE` | In limbo, but its CVE record is published |
| `NO_CVE` | Reviewed by GitHub, but no CVE, so tools keyed on CVE IDs miss it |

## Roadmap

| Phase | Status |
|---|---|
| 1. "State of the Gap" report | published 2026-11-10 |
| 2. Live Limbo Tracker and an open **limbo feed** (OSV schema) | **live** at [limbo.watch](https://limbo.watch) |
| 3. Contributions to existing tools ([blindspot](https://github.com/munimtechnologies/advisory-import-census), OSV-Scanner) | prepared, not sent ([drafts](docs/outreach/)) |
| 4. Limbowatch watcher for GitLab, GitHub, Gitea and Forgejo: CI component and action, issues that update as advisories move through review | **released** as 0.1.0a1, an alpha; current 0.1.0a23 ([PyPI](https://pypi.org/project/limbowatch-cli/), [GitLab CI/CD Catalog](https://gitlab.com/explore/catalog/limbowatch/limbowatch-component), [GitHub Marketplace](https://github.com/marketplace/actions/limbowatch)) |
| 5. Org-wide watch, more ecosystems (Maven/Gradle first) | built: tracker coverage, source repos for more ecosystems, the image, org-wide mode (`limbowatch watch`) and Maven transitive resolution; **released** in 0.1.0a6 |
| 6. C/C++ and vendored code: git submodules, CMake, vcpkg, Bazel, Conan; a feed that covers advisories without a package | **released** in 0.1.0a9 |
| 7. GitHub as a full host: issues (with the job's own token) and org-wide mode for GitHub organizations | **released** in 0.1.0a10 to 0.1.0a12 |

Limbowatch builds only what existing tools don't do. See [the plan](docs/PHASE0_PLAN.md) and [research findings](docs/FINDINGS.md).

## Prior work

This builds on work by [Safeguard](https://safeguard.sh/resources/blog/github-repository-advisories-missing-from-advisory-database-2026-data), [Munim, Inc. (advisory-import-census / blindspot)](https://github.com/munimtechnologies/advisory-import-census) and [RogoLabs](https://rbptracker.org) (Jerry Gamblin).

## License

- **Code:** [Apache-2.0](LICENSE).
- **Research data:** [CC BY 4.0](research/2026-10-state-of-the-gap/data/LICENSE).
- **Advisory data** comes from the [GitHub Advisory Database](https://github.com/advisories) (CC BY 4.0) and [OSV](https://osv.dev).
