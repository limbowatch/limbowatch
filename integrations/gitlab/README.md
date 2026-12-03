# Limbowatch CI/CD component

[![pipeline](https://gitlab.com/limbowatch/limbowatch-component/badges/main/pipeline.svg)](https://gitlab.com/limbowatch/limbowatch-component/-/pipelines)
[![latest release](https://gitlab.com/limbowatch/limbowatch-component/-/badges/release.svg)](https://gitlab.com/limbowatch/limbowatch-component/-/releases)
[![CI/CD Catalog](https://img.shields.io/badge/CI%2FCD_Catalog-limbowatch-fc6d26?logo=gitlab)](https://gitlab.com/explore/catalog/limbowatch/limbowatch-component)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE.md)


Checks your dependencies against security advisories **in limbo**: published by maintainers on GitHub, but not yet in GitHub's reviewed Advisory Database or OSV. Until they're reviewed, Dependency Scanning, OSV-Scanner, Trivy and Dependabot don't report them, often for weeks.

- **Merge requests, every tier:** each finding on its lockfile line (Code Quality), one failed test per finding at or above `fail_on` (test summary), and a link to the full report.
- **GitLab Ultimate:** findings in the Security tab, the vulnerability report and the merge request security widget (`security_report: true`).
- **Job log:** a table per lockfile, the upgrade that clears each package, and why the job passed or failed.
- **Issues (optional):** one confidential issue per advisory and package, updated when a CVE is assigned or the advisory reaches the scanners, and closed once you've upgraded.
- **Private by design:** OSV-Scanner reads your lockfiles inside the job, and the limbo feed is downloaded whole. Nothing about your project is sent to limbo.watch.

## Components

### `limbowatch`

```yaml
include:
  - component: $CI_SERVER_FQDN/limbowatch/limbowatch-component/limbowatch@0.1.0-alpha.22
```

The job fails when a finding is at or above `fail_on` (default `low`). Exit codes: 0 passed, 1 findings, 2 the scan couldn't run. The inputs, with their defaults, are listed on this component's CI/CD Catalog page.

**Merge requests and the default branch only**, failing on high and critical:

```yaml
include:
  - component: $CI_SERVER_FQDN/limbowatch/limbowatch-component/limbowatch@0.1.0-alpha.22
    inputs:
      fail_on: high
      rules:
        - if: $CI_PIPELINE_SOURCE == "merge_request_event"
        - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
```

**Report without blocking:** `allow_failure: true` turns findings into a warning. A scan that couldn't run still fails, so a broken setup doesn't pass silently.

**A weekly schedule with issues.** Advisories are published after you merge, and review takes weeks, so a scheduled pipeline finds what's new. Add a pipeline schedule, then:

```yaml
include:
  - component: $CI_SERVER_FQDN/limbowatch/limbowatch-component/limbowatch@0.1.0-alpha.22
    inputs:
      issues: true   # needs LIMBOWATCH_ISSUES_TOKEN, see below
```

**GitLab Ultimate:**

```yaml
include:
  - component: $CI_SERVER_FQDN/limbowatch/limbowatch-component/limbowatch@0.1.0-alpha.22
    inputs:
      security_report: true
```

GitLab reads security reports only from jobs that succeed. With `security_report: true`, the `limbowatch` job passes and a second job, `limbowatch-gate`, applies `fail_on`. Findings with a CVE are listed as dependency scanning, the rest as SAST.

**Two projects in one repository:** include the component once per directory, each with its own `job_name`:

```yaml
include:
  - component: $CI_SERVER_FQDN/limbowatch/limbowatch-component/limbowatch@0.1.0-alpha.22
    inputs: { job_name: limbowatch-api, path: services/api }
  - component: $CI_SERVER_FQDN/limbowatch/limbowatch-component/limbowatch@0.1.0-alpha.22
    inputs: { job_name: limbowatch-web, path: services/web }
```

**Anything else:** define the job again to override any keyword, for example the runner:

```yaml
limbowatch:
  tags: [my-runner]
```

## Variables

| Variable | |
|---|---|
| `LIMBOWATCH_GITHUB_TOKEN` | Masked. Any GitHub token that can read public repositories. The job polls the source repos the live tracker doesn't watch, and GitHub allows 60 requests an hour without a token. Repos it can't poll are reported as checked by name only, never skipped. |
| `LIMBOWATCH_ISSUES_TOKEN` | Masked and protected, for `issues: true`. A project access token with `api` scope and at least the Reporter role. Project access tokens need Premium or Ultimate on gitlab.com; on Free, use a personal access token of a bot account added to the project. Merge request pipelines never open issues. |
| `LIMBOWATCH_ALLOW_INSECURE_HTTP` | Set to `1` only if your GitLab is served over plain `http://`. The issues token is never sent over http to another machine otherwise: the job stops (exit 2) and says so, since anyone on the network could read it. |

## Security and data

The job runs in your pipeline; it doesn't upload files or source code. It reads your lockfiles and SBOMs (OSV-Scanner, offline) and, for C/C++, the build files that declare upstream sources; and the packages `.gitlab-ci.yml` scripts and Dockerfiles install by name, and the CI components the pipeline includes (`extra_args: "--no-ci-files"` turns that off). It sends package names and versions to public services (deps.dev, Maven Central, GitHub, CVE Services, OSV) to find out whether a dependency is affected; limbo.watch learns nothing, because the feed is downloaded whole. With `extra_args: "--no-upstream --no-resolve-maven"` it contacts limbo.watch and nothing else, at the cost of the checks those lookups make. It needs no secrets: `LIMBOWATCH_GITHUB_TOKEN` is an optional read-only token for large projects, and `LIMBOWATCH_ISSUES_TOKEN` is needed only for issues. Every host, what it receives and the option that turns it off: [Security and data](https://github.com/limbowatch/limbowatch/blob/main/docs/WATCHER.md#security-and-data).

Every request is https only, redirects included; an `http://` GitLab needs `--allow-insecure-http`. To keep a record of every URL the job calls and every request body (method, status, time; never a secret), set `extra_args: "--audit-log limbowatch/network.jsonl"`: it's saved with the job's artifacts. `--show-network` prints the calls in the job log.

## The image

The job runs `registry.gitlab.com/limbowatch/limbowatch-component`, pinned by digest in each release. It's a copy of `ghcr.io/limbowatch/limbowatch` with the same digest, built from the Limbowatch source with Limbowatch and OSV-Scanner installed and nothing installed at run time. GitHub Actions builds it for amd64 and arm64, with an SBOM and build provenance. To check where an image came from:

```sh
gh attestation verify oci://ghcr.io/limbowatch/limbowatch@sha256:<digest> --owner limbowatch
```

If your runners can only pull from your own registry, copy the image there with the same digest and set the `image` input.

## Versions

Releases follow semantic versioning, and each one pins a Limbowatch release. Pin a release like `0.1.0-alpha.22`. Use `~latest` only if you want every new version as soon as it's out. This component is an **alpha**: inputs and reports may still change before 0.1.0.

## More

- **Guide:** every option, output format and the issue workflow, in [docs/WATCHER.md](https://github.com/limbowatch/limbowatch/blob/main/docs/WATCHER.md).
- **[limbo.watch](https://limbo.watch):** the live tracker of every advisory in limbo, the [limbo feed](https://limbo.watch/feed/) (OSV records) this job downloads, and a [package checker](https://limbo.watch/check/).
- **GitHub, Gitea or Forgejo:** the same scan as an action, [limbowatch/limbowatch-action](https://github.com/limbowatch/limbowatch-action), in [GitHub Marketplace](https://github.com/marketplace/actions/limbowatch).
- **Locally:** `pipx install limbowatch-cli`, then `limbowatch scan .` (needs OSV-Scanner), or the image: `docker run --rm -v "$PWD:/src" ghcr.io/limbowatch/limbowatch:0.1.0a22 limbowatch scan .`

## Contribute

This project is published from [`integrations/gitlab/`](https://github.com/limbowatch/limbowatch/tree/main/integrations/gitlab) in the Limbowatch repository on GitHub. Issues and pull requests go there. The project's own pipeline runs the component against `tests/go-sample` on amd64 and arm64, in both modes.

Advisory data: GitHub repository security advisories and the GitHub Advisory Database (CC BY 4.0), via limbo.watch.
