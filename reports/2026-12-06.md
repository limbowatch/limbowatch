# Limbo Tracker daily report — 2026-12-06

Generated 2026-12-06 06:33:36 UTC; changes since 2026-12-05 06:41:16 UTC.

## Now

- **13,866 advisories in limbo** (+265 since the last report: 265 newly published, 15 older ones found for the first time, 1 left limbo, 14 moved to likely permanent): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 8,422 with no CVE anywhere · 554 citing a CVE that's still only reserved · 1,828 with a CVE from another CNA they don't cite
  - severity: 1,173 critical, 5,348 high, 5,925 medium, 1,420 low · median wait so far 53.3 days
- **17,617 more are likely permanent** (+144 since the last report: 127 newly published, 3 older ones found for the first time, 0 left limbo, 14 moved in from the in-limbo count): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **265 newly published** advisories entered limbo.
- 15 older advisories were found for the first time (1 in newly watched repos).
- **Left limbo** (likely permanent included): 1 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. **GitHub reviewed no advisories at all in this period.**
- **CVE changes:** 247 (0 reserved CVEs published, 98 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-25g2-h7vx-hf2j](https://github.com/WeblateOrg/weblate/security/advisories/GHSA-25g2-h7vx-hf2j) | `pip:weblate` | critical | no CVE anywhere | 1 | `2026.12` |
| [GHSA-2cqx-hmjg-rqrp](https://github.com/WeblateOrg/weblate/security/advisories/GHSA-2cqx-hmjg-rqrp) | `pip:weblate` | critical | no CVE anywhere | 1 | `2026.12` |
| [GHSA-968f-wjxv-ccv4](https://github.com/WeblateOrg/weblate/security/advisories/GHSA-968f-wjxv-ccv4) | `pip:weblate` | critical | no CVE anywhere | 1 | `2026.12` |
| [GHSA-g979-5j2x-vw8f](https://github.com/WeblateOrg/weblate/security/advisories/GHSA-g979-5j2x-vw8f) | `pip:weblate` | critical | no CVE anywhere | 1 | `2026.12` |
| [GHSA-h9jh-rrm8-4r5g](https://github.com/WeblateOrg/weblate/security/advisories/GHSA-h9jh-rrm8-4r5g) | `pip:weblate` | critical | no CVE anywhere | 1 | `2026.12` |
| [GHSA-j4r4-5469-xp94](https://github.com/WeblateOrg/weblate/security/advisories/GHSA-j4r4-5469-xp94) | `pip:weblate` | critical | no CVE anywhere | 1 | `2026.12` |
| [GHSA-mxcg-c35c-9f88](https://github.com/WeblateOrg/weblate/security/advisories/GHSA-mxcg-c35c-9f88) | `pip:weblate` | critical | no CVE anywhere | 1 | `2026.12` |
| [GHSA-q2qw-67p8-jww4](https://github.com/WeblateOrg/weblate/security/advisories/GHSA-q2qw-67p8-jww4) | `pip:weblate` | critical | no CVE anywhere | 1 | `2026.12` |
| [GHSA-vfh8-59j4-ffqw](https://github.com/WeblateOrg/weblate/security/advisories/GHSA-vfh8-59j4-ffqw) | `pip:weblate` | critical | no CVE anywhere | 1 | `2026.12` |
| [GHSA-x9pv-6fm2-qx44](https://github.com/WeblateOrg/weblate/security/advisories/GHSA-x9pv-6fm2-qx44) | `pip:weblate` | critical | no CVE anywhere | 1 | `2026.12` |
| [GHSA-vh3h-m48v-h5vx](https://github.com/payloadcms/payload/security/advisories/GHSA-vh3h-m48v-h5vx) | `npm:@payloadcms/db-mongodb` | critical | no CVE anywhere | 1 | `3.94.2, 4.0.0-beta.12` |
| [GHSA-grwg-pjfq-cww7](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-grwg-pjfq-cww7) | `rust:wasmtime` | critical | no CVE anywhere | 1 | `36.0.24, 48.0.11, 50.0.4, 51.0.1` |
| [GHSA-wpp4-fx5c-2pjv](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-wpp4-fx5c-2pjv) | `rust:wasmtime` | critical | no CVE anywhere | 1 | `36.0.24, 48.0.11, 50.0.4, 51.0.1` |
| [GHSA-gv4v-2cjh-r7cm](https://github.com/serverpod/serverpod/security/advisories/GHSA-gv4v-2cjh-r7cm) | `pub:serverpod_auth_server` | critical | no CVE anywhere | 1 | `–` |
| [GHSA-mvfp-v4qm-pwq9](https://github.com/altair-graphql/altair/security/advisories/GHSA-mvfp-v4qm-pwq9) | `npm:altair-api` | critical | no CVE anywhere | 0 | `8.5.8` |
| [GHSA-crwj-9h86-9238](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-crwj-9h86-9238) | `pip:mcp-server-git` | critical | no CVE anywhere | 0 | `2026.12.5` |
| [GHSA-3r4g-w7c3-fqrx](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-3r4g-w7c3-fqrx) | `pip:mcp-server-git` | critical | no CVE anywhere | 0 | `2026.12.5` |
| [GHSA-xg98-h8vw-5545](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-xg98-h8vw-5545) | `pip:mcp-server-git` | critical | no CVE anywhere | 0 | `2026.12.5` |
| [GHSA-72h3-v69g-xwxj](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-72h3-v69g-xwxj) | `pip:mcp-server-git` | critical | no CVE anywhere | 0 | `2026.12.5` |
| [GHSA-pjvq-3c9r-6h2q](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-pjvq-3c9r-6h2q) | `pip:mcp-server-git` | critical | no CVE anywhere | 0 | `2026.12.5` |
| [GHSA-8967-5fxm-qh84](https://github.com/freescout-help-desk/freescout/security/advisories/GHSA-8967-5fxm-qh84) | `composer:freescout-helpdesk/freescout` | critical | CVE published by another CNA, not cited (`CVE-2026-145559`) | 0 | `1.8.254` |
| [GHSA-jxvc-9hcf-fw42](https://github.com/sidorares/node-mysql2/security/advisories/GHSA-jxvc-9hcf-fw42) | `npm:mysql2` | critical | no CVE anywhere | 0 | `3.26.0` |
| [GHSA-vwvh-p2j9-535r](https://github.com/nolabs-ai/nono/security/advisories/GHSA-vwvh-p2j9-535r) | `rust:nono` | high | no CVE anywhere | 1 | `0.83.0` |
| [GHSA-2gwg-m8qp-29f6](https://github.com/adonisjs/core/security/advisories/GHSA-2gwg-m8qp-29f6) | `npm:@adonisjs/bodyparser` | high | no CVE anywhere | 1 | `10.1.7, 11.1.1` |
| [GHSA-fcgm-g35j-h6rw](https://github.com/opentofu/opentofu/security/advisories/GHSA-fcgm-g35j-h6rw) | `go:github.com/opentofu/opentofu` | high | no CVE anywhere | 1 | `1.12.13, 1.13.11` |

…and 240 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-38jw-pwgq-9hpj](https://github.com/openemr/openemr/security/advisories/GHSA-38jw-pwgq-9hpj) | cites CVE-2026-124490 (was none) |
| [GHSA-6xh3-fmm5-jjp4](https://github.com/openemr/openemr/security/advisories/GHSA-6xh3-fmm5-jjp4) | cites CVE-2026-126473 (was none) |
| [GHSA-cg8c-2v5q-29g7](https://github.com/openemr/openemr/security/advisories/GHSA-cg8c-2v5q-29g7) | cites CVE-2026-124469 (was none) |
| [GHSA-h4xc-pqg3-8459](https://github.com/openemr/openemr/security/advisories/GHSA-h4xc-pqg3-8459) | cites CVE-2026-126429 (was none) |
| [GHSA-hrf6-qx6w-vgh9](https://github.com/openemr/openemr/security/advisories/GHSA-hrf6-qx6w-vgh9) | cites CVE-2026-126492 (was none) |
| [GHSA-p4v7-crwp-qq7q](https://github.com/openemr/openemr/security/advisories/GHSA-p4v7-crwp-qq7q) | cites CVE-2026-124467 (was none) |
| [GHSA-vr7f-7c3w-49g7](https://github.com/openemr/openemr/security/advisories/GHSA-vr7f-7c3w-49g7) | cites CVE-2026-126455 (was none) |
| [GHSA-wf4w-mx2w-j4vv](https://github.com/openemr/openemr/security/advisories/GHSA-wf4w-mx2w-j4vv) | cites CVE-2026-124450 (was none) |
| [GHSA-wh28-4qcg-5hcc](https://github.com/openemr/openemr/security/advisories/GHSA-wh28-4qcg-5hcc) | cites CVE-2026-126430 (was none) |
| [GHSA-xg3m-9pfq-c8r6](https://github.com/openemr/openemr/security/advisories/GHSA-xg3m-9pfq-c8r6) | cites CVE-2026-124445 (was none) |
| [GHSA-39jh-r9hg-rwg7](https://github.com/openemr/openemr/security/advisories/GHSA-39jh-r9hg-rwg7) | cites CVE-2026-124462 (was none) |
| [GHSA-3h5w-672p-v4m9](https://github.com/openemr/openemr/security/advisories/GHSA-3h5w-672p-v4m9) | cites CVE-2026-126469 (was none) |
| [GHSA-3mg9-27fw-m9j6](https://github.com/openemr/openemr/security/advisories/GHSA-3mg9-27fw-m9j6) | cites CVE-2026-124459 (was none) |
| [GHSA-55gc-5wj7-xxp7](https://github.com/openemr/openemr/security/advisories/GHSA-55gc-5wj7-xxp7) | cites CVE-2026-124471 (was none) |
| [GHSA-635j-qv98-9275](https://github.com/istio/istio/security/advisories/GHSA-635j-qv98-9275) | cites CVE-2026-145238 (was none) |
| [GHSA-6cmr-r2rh-755m](https://github.com/openemr/openemr/security/advisories/GHSA-6cmr-r2rh-755m) | cites CVE-2026-126494 (was none) |
| [GHSA-6fxw-69cq-m7g6](https://github.com/openemr/openemr/security/advisories/GHSA-6fxw-69cq-m7g6) | cites CVE-2026-126472 (was none) |
| [GHSA-6gxq-8xp9-742r](https://github.com/mullvad/gotatun/security/advisories/GHSA-6gxq-8xp9-742r) | cites CVE-2026-145182 (was none) |
| [GHSA-74j7-7q95-rvxg](https://github.com/openemr/openemr/security/advisories/GHSA-74j7-7q95-rvxg) | cites CVE-2026-124472 (was none) |
| [GHSA-776r-c638-hw6j](https://github.com/openemr/openemr/security/advisories/GHSA-776r-c638-hw6j) | cites CVE-2026-124477 (was none) |
| [GHSA-79g8-hm7q-xrh4](https://github.com/openemr/openemr/security/advisories/GHSA-79g8-hm7q-xrh4) | cites CVE-2026-126443 (was none) |
| [GHSA-7h7v-29jv-527v](https://github.com/openemr/openemr/security/advisories/GHSA-7h7v-29jv-527v) | cites CVE-2026-124461 (was none) |
| [GHSA-7p2q-4xvg-vxc6](https://github.com/istio/istio/security/advisories/GHSA-7p2q-4xvg-vxc6) | cites CVE-2026-144420 (was none) |
| [GHSA-7vw6-2xxx-fch6](https://github.com/istio/istio/security/advisories/GHSA-7vw6-2xxx-fch6) | cites CVE-2026-145370 (was none) |
| [GHSA-83hq-c876-fcwf](https://github.com/openemr/openemr/security/advisories/GHSA-83hq-c876-fcwf) | cites CVE-2026-126442 (was none) |

…and 222 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-pcjv-8942-54r3](https://github.com/JanssenProject/jans/security/advisories/GHSA-pcjv-8942-54r3) | `maven:io.jans:jans-config-api-server` | high | no CVE anywhere | 89 | `0.0.0-nightly, 2.4.0` |
| [GHSA-ghcc-479c-r5fh](https://github.com/JanssenProject/jans/security/advisories/GHSA-ghcc-479c-r5fh) | `maven:io.jans:jans-config-api-server` | high | no CVE anywhere | 89 | `0.0.0-nightly, 2.4.0` |
| [GHSA-jxm6-79pf-q98c](https://github.com/JanssenProject/jans/security/advisories/GHSA-jxm6-79pf-q98c) | `maven:io.jans:jans-config-api-server` | high | no CVE anywhere | 89 | `0.0.0-nightly, 2.0.0` |
| [GHSA-cgxg-7v45-5vp2](https://github.com/robinvdvleuten/shvl/security/advisories/GHSA-cgxg-7v45-5vp2) | `npm:shvl` | critical | CVE reserved (RBP) (`CVE-2026-85988`) | 89 | `3.0.1` |
| [GHSA-j2p5-vc4m-xxhx](https://github.com/OpenCTI-Platform/opencti/security/advisories/GHSA-j2p5-vc4m-xxhx) | `npm:opencti-graphql` | medium | no CVE anywhere | 89 | `7.260604.0` |

631 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,511 repositories; 68,510 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 10,275 checked in the last 24 hours; 38,293 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
