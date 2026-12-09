# Limbowatch plugin for Trivy

This repository is published from [integrations/trivy](https://github.com/limbowatch/limbowatch/tree/main/integrations/trivy) in [limbowatch/limbowatch](https://github.com/limbowatch/limbowatch); send issues and changes there.

Trivy reports advisories from its database, which takes GitHub's from the **reviewed** GitHub Advisory Database. Advisories that maintainers have published on GitHub but GitHub hasn't reviewed yet, **in limbo**, aren't there, so Trivy doesn't report them, even when a fix has been released. This plugin sends the packages Trivy found to Limbowatch, which checks them against the [limbo feed](https://limbo.watch/feed/).

On the [proof repository](https://github.com/limbowatch/limbo-poc), Trivy reports one of the six advisories still in limbo there, rubyntlm's, which the community ruby-advisory-db already has. With this plugin, all six are reported (FINDINGS [F-258](https://github.com/limbowatch/limbowatch/blob/main/docs/FINDINGS.md#f-258), [F-259](https://github.com/limbowatch/limbowatch/blob/main/docs/FINDINGS.md#f-259)).

> **Alpha.** Release 0.1.0a23. Trivy marks output plugins experimental, and Limbowatch's options may change before 0.1.0.

## Install

```sh
trivy plugin install github.com/limbowatch/trivy-plugin-limbowatch
```

The plugin runs `limbowatch` if it's on PATH (`pipx install limbowatch-cli==0.1.0a23`); otherwise it runs limbowatch-cli 0.1.0a23 with `uvx` or `pipx run`. Set `LIMBOWATCH_BIN` to use another. Linux and macOS.

## Use

As an output plugin: Trivy scans, and passes its report to Limbowatch, which needs it as CycloneDX or SPDX JSON.

```sh
trivy fs --format cyclonedx --output plugin=limbowatch .
trivy image --format cyclonedx --output plugin=limbowatch python:3.12
```

`--output-plugin-arg` passes options to `limbowatch scan` ([options](https://github.com/limbowatch/limbowatch/blob/main/docs/WATCHER.md#use-it)):

```sh
trivy fs --format cyclonedx --output plugin=limbowatch --output-plugin-arg "--fail-on high -o sarif=limbowatch.sarif" .
```

Like Trivy, the plugin only reports unless you set `--fail-on`. When the scan fails, or can't run, Trivy prints `plugin error: exit status N` and exits 1.

An output plugin takes Trivy's only output, so Trivy's own table isn't printed. To keep both from one scan, save Trivy's JSON and convert it twice:

```sh
trivy fs --format json --output trivy.json .
trivy convert --format table trivy.json
trivy convert --format cyclonedx --output plugin=limbowatch trivy.json
```

Any `limbowatch` command also runs through Trivy, as `trivy limbowatch scan .` or `trivy limbowatch --version`.

## What it sends

The same as `limbowatch scan --sbom`: it downloads the feed from limbo.watch and checks its signed build attestation, and may look up package and repository names in public services. [Security and data](https://github.com/limbowatch/limbowatch/blob/main/docs/WATCHER.md#security-and-data) lists each lookup and how to turn it off. Findings point at lines of Trivy's report, which the plugin keeps in a temporary file and deletes when it's done.

Advisory data: GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0), via the limbo feed (https://limbo.watch, CC BY 4.0).
