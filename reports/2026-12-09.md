# Limbo Tracker daily report — 2026-12-09

Generated 2026-12-09 06:40:11 UTC; changes since 2026-12-08 06:52:27 UTC.

## Now

- **14,475 advisories in limbo** (+243 since the last report: 235 newly published, 34 older ones found for the first time, 29 left limbo, 4 moved in from likely permanent, 1 moved to likely permanent): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 8,892 with no CVE anywhere · 501 citing a CVE that's still only reserved · 1,906 with a CVE from another CNA they don't cite
  - severity: 1,194 critical, 5,583 high, 6,231 medium, 1,467 low · median wait so far 51.8 days
- **17,993 more are likely permanent** (+143 since the last report: 135 newly published, 11 older ones found for the first time, 0 left limbo, 1 moved in from the in-limbo count, 4 moved to the in-limbo count): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **235 newly published** advisories entered limbo.
- 34 older advisories were found for the first time (22 in newly watched repos).
- **Left limbo** (likely permanent included): 29 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 44 advisories in all in this period, from any repository.
- **CVE changes:** 197 (87 reserved CVEs published, 92 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-5g3c-g755-g529](https://github.com/Budibase/budibase/security/advisories/GHSA-5g3c-g755-g529) | `npm:@budibase/server` | critical | no CVE anywhere | 0 | `4.2.0` |
| [GHSA-c855-rfww-9w6j](https://github.com/Budibase/budibase/security/advisories/GHSA-c855-rfww-9w6j) | `npm:@budibase/server` | critical | no CVE anywhere | 0 | `4.2.0` |
| [GHSA-hqjw-3wm6-q56q](https://github.com/Budibase/budibase/security/advisories/GHSA-hqjw-3wm6-q56q) | `npm:budibase` | critical | no CVE anywhere | 0 | `4.3.0` |
| [GHSA-j922-9xgc-6rpq](https://github.com/Budibase/budibase/security/advisories/GHSA-j922-9xgc-6rpq) | `npm:@budibase/string-templates` | critical | no CVE anywhere | 0 | `4.4.0` |
| [GHSA-ppqx-cw2r-84qp](https://github.com/EGroupware/egroupware/security/advisories/GHSA-ppqx-cw2r-84qp) | `composer:egroupware/egroupware` | critical | no CVE anywhere | 0 | `26.11.20261112` |
| [GHSA-m26j-6pfp-2mq3](https://github.com/juju/juju/security/advisories/GHSA-m26j-6pfp-2mq3) | `go:github.com/juju/juju` | critical | no CVE anywhere | 0 | `2.9.61, 3.6.30, 4.0.17` |
| [GHSA-gw46-x89p-4f2m](https://github.com/daptin/daptin/security/advisories/GHSA-gw46-x89p-4f2m) | `go:github.com/daptin/daptin` | critical | no CVE anywhere | 0 | `0.13.76` |
| [GHSA-6xv6-9mgg-mfvc](https://github.com/netty/netty/security/advisories/GHSA-6xv6-9mgg-mfvc) | `maven:io.netty:netty-codec-quic, maven:io.netty:netty-han…` | critical | CVE reserved (RBP) (`CVE-2026-147429`) | 0 | `4.2.20.Final, 4.1.140.Final` |
| [GHSA-xgmw-vgg5-rr4v](https://github.com/dotnet/runtime/security/advisories/GHSA-xgmw-vgg5-rr4v) | `nuget:Microsoft.NETCore.App.Runtime.win-arm64, nuget:Micr…` | critical | CVE published, cited (`CVE-2026-135352`) | 0 | `10.0.16, 11.0.1` |
| [GHSA-4jrm-58g5-fxfv](https://github.com/microsoft/msquic/security/advisories/GHSA-4jrm-58g5-fxfv) | `nuget:microsoft.native.quic.msquic.openssl, nuget:microso…` | critical | CVE published, cited (`CVE-2026-135352`) | 0 | `2.6.5, 2.5.14` |
| [GHSA-gwvv-j7xr-w6f7](https://github.com/livebook-dev/livebook/security/advisories/GHSA-gwvv-j7xr-w6f7) | `erlang:livebook` | critical | CVE published, cited (`CVE-2026-144496`) | 0 | `0.18.8, 0.19.12` |
| [GHSA-9c8h-62wc-j78p](https://github.com/obot-platform/obot/security/advisories/GHSA-9c8h-62wc-j78p) | `go:github.com/obot-platform/obot` | critical | no CVE anywhere | 0 | `0.29.0` |
| [GHSA-h939-v5pf-p5xq](https://github.com/atelier-saulx/utils/security/advisories/GHSA-h939-v5pf-p5xq) | `npm:@saulx/utils` | high | CVE published, cited (`CVE-2026-113777`) | 1 | `6.7.3` |
| [GHSA-jmcx-prg6-r4pp](https://github.com/Shopify/shopify-api-ruby/security/advisories/GHSA-jmcx-prg6-r4pp) | `rubygems:shopify_api` | high | no CVE anywhere | 1 | `16.4.1` |
| [GHSA-jw8c-jm6q-w46q](https://github.com/Automattic/node-canvas/security/advisories/GHSA-jw8c-jm6q-w46q) | `npm:canvas` | high | no CVE anywhere | 1 | `3.2.4, 4.0.0-rc4` |
| [GHSA-8884-hwhm-cgpf](https://github.com/Automattic/node-canvas/security/advisories/GHSA-8884-hwhm-cgpf) | `npm:canvas` | high | no CVE anywhere | 1 | `3.2.4, 4.0.0-rc4` |
| [GHSA-79f2-v2cr-r237](https://github.com/Automattic/node-canvas/security/advisories/GHSA-79f2-v2cr-r237) | `npm:canvas` | high | no CVE anywhere | 1 | `3.2.4, 4.0.0-rc4` |
| [GHSA-vj6q-rxfv-jjgq](https://github.com/Automattic/node-canvas/security/advisories/GHSA-vj6q-rxfv-jjgq) | `npm:canvas` | high | no CVE anywhere | 1 | `3.2.4, 4.0.0-rc4` |
| [GHSA-f5jw-2hrm-c846](https://github.com/wktk/conflibot/security/advisories/GHSA-f5jw-2hrm-c846) | `actions:wktk/conflibot` | high | no CVE anywhere | 1 | `2.0.1` |
| [GHSA-mh26-8rwf-43rv](https://github.com/umbraco/Umbraco-CMS/security/advisories/GHSA-mh26-8rwf-43rv) | `nuget:Umbraco.Cms` | high | no CVE anywhere | 0 | `13.16.6, 17.8.3, 18.3.3` |
| [GHSA-hc7g-c67f-wc4c](https://github.com/umbraco/Umbraco-CMS/security/advisories/GHSA-hc7g-c67f-wc4c) | `nuget:Umbraco.Cms` | high | no CVE anywhere | 0 | `13.16.6, 17.8.3, 18.3.3` |
| [GHSA-9h75-63vv-2723](https://github.com/umbraco/Umbraco.Commerce.Issues/security/advisories/GHSA-9h75-63vv-2723) | `nuget:Umbraco.Commerce` | high | no CVE anywhere | 0 | `13.3.5, 17.3.2, 18.2.2` |
| [GHSA-999f-x96h-pp46](https://github.com/umbraco/Umbraco.Commerce.Issues/security/advisories/GHSA-999f-x96h-pp46) | `nuget:Umbraco.Commerce.Portal` | high | no CVE anywhere | 0 | `17.0.3, 18.0.2` |
| [GHSA-hc79-r478-hr8g](https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-hc79-r478-hr8g) | `maven:org.xwiki.platform:xwiki-platform-livetable-ui` | high | CVE published, cited (`CVE-2026-147156`) | 0 | `18.4.0` |
| [GHSA-m8j2-5c59-g666](https://github.com/bvisible/mcp-ssh-manager/security/advisories/GHSA-m8j2-5c59-g666) | `npm:mcp-ssh-manager` | high | no CVE anywhere | 0 | `4.4.10` |

…and 210 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-45f2-5q3r-xgg6](https://github.com/zitadel/zitadel/security/advisories/GHSA-45f2-5q3r-xgg6) | CVE-2026-110796 RESERVED -> PUBLISHED |
| [GHSA-6mpw-63xj-mghh](https://github.com/agentfront/enclave/security/advisories/GHSA-6mpw-63xj-mghh) | CVE-2026-85283 RESERVED -> PUBLISHED |
| [GHSA-738m-7888-jfv8](https://github.com/zitadel/zitadel/security/advisories/GHSA-738m-7888-jfv8) | CVE-2026-110801 RESERVED -> PUBLISHED |
| [GHSA-7h2h-f5h3-mjg5](https://github.com/agentfront/enclave/security/advisories/GHSA-7h2h-f5h3-mjg5) | CVE-2026-129311 RESERVED -> PUBLISHED |
| [GHSA-8g8g-9pv7-8jmg](https://github.com/coollabsio/coolify/security/advisories/GHSA-8g8g-9pv7-8jmg) | CVE-2026-59737 RESERVED -> PUBLISHED |
| [GHSA-grmc-r8vw-226r](https://github.com/agentfront/enclave/security/advisories/GHSA-grmc-r8vw-226r) | CVE-2026-85282 RESERVED -> PUBLISHED |
| [GHSA-hgm3-wq4h-8vvq](https://github.com/geoserver/geoserver/security/advisories/GHSA-hgm3-wq4h-8vvq) | CVE-2026-129245 RESERVED -> PUBLISHED |
| [GHSA-j395-3pqh-9r5g](https://github.com/coollabsio/coolify/security/advisories/GHSA-j395-3pqh-9r5g) | CVE-2026-48739 RESERVED -> PUBLISHED |
| [GHSA-r2vf-x7cg-3g52](https://github.com/agentfront/enclave/security/advisories/GHSA-r2vf-x7cg-3g52) | CVE-2026-103934 RESERVED -> PUBLISHED |
| [GHSA-vx7c-4gxw-vr2h](https://github.com/Termix-SSH/Termix/security/advisories/GHSA-vx7c-4gxw-vr2h) | CVE-2026-79765 RESERVED -> PUBLISHED |
| [GHSA-37mm-jp7f-64jp](https://github.com/geoserver/geoserver/security/advisories/GHSA-37mm-jp7f-64jp) | CVE-2026-120707 RESERVED -> PUBLISHED |
| [GHSA-3x82-qq72-g4p3](https://github.com/geoserver/geoserver/security/advisories/GHSA-3x82-qq72-g4p3) | CVE-2026-120701 RESERVED -> PUBLISHED |
| [GHSA-3xvw-cfcr-v3h7](https://github.com/geoserver/geoserver/security/advisories/GHSA-3xvw-cfcr-v3h7) | CVE-2026-129293 RESERVED -> PUBLISHED |
| [GHSA-4vv5-7vg4-3v6x](https://github.com/coollabsio/coolify/security/advisories/GHSA-4vv5-7vg4-3v6x) | CVE-2026-48742 RESERVED -> PUBLISHED |
| [GHSA-4wh8-q9rv-8q9f](https://github.com/emmansun/gmsm/security/advisories/GHSA-4wh8-q9rv-8q9f) | CVE-2026-104794 RESERVED -> PUBLISHED |
| [GHSA-55vq-g34m-xp8f](https://github.com/imgproxy/imgproxy/security/advisories/GHSA-55vq-g34m-xp8f) | CVE-2026-115581 RESERVED -> PUBLISHED |
| [GHSA-5v3x-f56f-2xm8](https://github.com/geoserver/geoserver/security/advisories/GHSA-5v3x-f56f-2xm8) | CVE-2026-120706 RESERVED -> PUBLISHED |
| [GHSA-65mr-5frw-93xf](https://github.com/geoserver/geoserver/security/advisories/GHSA-65mr-5frw-93xf) | CVE-2026-129294 RESERVED -> PUBLISHED |
| [GHSA-6x95-wq6m-qwpf](https://github.com/geopython/pygeoapi/security/advisories/GHSA-6x95-wq6m-qwpf) | CVE-2026-77576 RESERVED -> PUBLISHED |
| [GHSA-7r2x-3rcv-7rv4](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-7r2x-3rcv-7rv4) | CVE-2026-49862 RESERVED -> PUBLISHED |
| [GHSA-8252-gw22-5q42](https://github.com/ymw0407/auth-fetch-mcp/security/advisories/GHSA-8252-gw22-5q42) | CVE-2026-77625 RESERVED -> PUBLISHED |
| [GHSA-8g7x-c9fg-g6mh](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-8g7x-c9fg-g6mh) | CVE-2026-102681 RESERVED -> PUBLISHED |
| [GHSA-8hwc-9vw4-p6q9](https://github.com/NousResearch/hermes-agent/security/advisories/GHSA-8hwc-9vw4-p6q9) | CVE-2026-144411 RESERVED -> PUBLISHED |
| [GHSA-93m4-rx65-p7rj](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-93m4-rx65-p7rj) | CVE-2026-45097 RESERVED -> PUBLISHED |
| [GHSA-9fc5-6x5m-54r2](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-9fc5-6x5m-54r2) | CVE-2026-55063 RESERVED -> PUBLISHED |

…and 172 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-59v6-2x73-wfg4](https://github.com/kyverno/kyverno/security/advisories/GHSA-59v6-2x73-wfg4) | `go:github.com/kyverno/kyverno` | high | CVE published by another CNA, not cited (`CVE-2026-100703`) | 89 | `1.19.1` |
| [GHSA-5cjf-wwfg-pj4c](https://github.com/kyverno/kyverno/security/advisories/GHSA-5cjf-wwfg-pj4c) | `go:github.com/kyverno/kyverno` | high | CVE published by another CNA, not cited (`CVE-2026-100704`) | 89 | `1.19.1` |
| [GHSA-q825-p383-r9v5](https://github.com/kyverno/kyverno/security/advisories/GHSA-q825-p383-r9v5) | `go:github.com/kyverno/kyverno` | high | CVE published by another CNA, not cited (`CVE-2026-100705`) | 89 | `1.19.1` |
| [GHSA-5qq8-67g6-4h2w](https://github.com/kyverno/kyverno/security/advisories/GHSA-5qq8-67g6-4h2w) | `go:github.com/kyverno/kyverno` | critical | CVE published by another CNA, not cited (`CVE-2026-100706`) | 89 | `1.19.1` |
| [GHSA-c5qq-7g2q-cpqp](https://github.com/kyverno/kyverno/security/advisories/GHSA-c5qq-7g2q-cpqp) | `go:github.com/kyverno/kyverno` | high | CVE published by another CNA, not cited (`CVE-2026-100707`) | 89 | `1.19.1` |

633 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,580 repositories; 68,580 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 27,478 checked in the last 24 hours; 38,355 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
