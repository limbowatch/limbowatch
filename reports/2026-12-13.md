# Limbo Tracker daily report — 2026-12-13

Generated 2026-12-13 06:31:48 UTC; changes since 2026-12-12 06:41:27 UTC.

## Now

- **15,541 advisories in limbo** (+94 since the last report: 93 newly published, 1 older ones found for the first time, 0 left limbo): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 9,573 with no CVE anywhere · 491 citing a CVE that's still only reserved · 2,206 with a CVE from another CNA they don't cite
  - severity: 1,278 critical, 5,904 high, 6,758 medium, 1,601 low · median wait so far 52.9 days
- **18,569 more are likely permanent** (+24 since the last report: 24 newly published, 0 older ones found for the first time, 0 left limbo): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **93 newly published** advisories entered limbo.
- 1 older advisories were found for the first time (0 in newly watched repos).
- **Left limbo** (likely permanent included): 0 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. **GitHub reviewed no advisories at all in this period.**
- **CVE changes:** 29 (0 reserved CVEs published, 28 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-3gv4-8ch3-chw5](https://github.com/microsoft/teams.ts/security/advisories/GHSA-3gv4-8ch3-chw5) | `npm:@microsoft/teams.apps` | critical | CVE published, cited (`CVE-2026-139933`) | 1 | `2.2.2` |
| [GHSA-5v5h-4v7j-jg9w](https://github.com/microsoft/teams.py/security/advisories/GHSA-5v5h-4v7j-jg9w) | `pip:microsoft-teams-apps` | critical | CVE published, cited (`CVE-2026-139933`) | 1 | `2.2.2` |
| [GHSA-pjmh-7rmh-mj83](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-pjmh-7rmh-mj83) | `composer:tastyigniter/core` | critical | no CVE anywhere | 0 | `4.6.1` |
| [GHSA-qmh5-jw5f-fxfh](https://github.com/siyuan-note/siyuan/security/advisories/GHSA-qmh5-jw5f-fxfh) | `go:github.com/siyuan-note/siyuan/kernel` | critical | no CVE anywhere | 0 | `3.9.1` |
| [GHSA-7hwx-r6jm-pwgw](https://github.com/elixir-mint/mint/security/advisories/GHSA-7hwx-r6jm-pwgw) | `erlang:mint` | critical | CVE published, cited (`CVE-2026-144982`) | 0 | `1.12.0` |
| [GHSA-j5r9-m7fw-rc62](https://github.com/luben/zstd-jni/security/advisories/GHSA-j5r9-m7fw-rc62) | `maven:com.github.luben:zstd-jni` | critical | CVE reserved (RBP) (`CVE-2026-150714`) | 0 | `1.6.0-2` |
| [GHSA-6mmm-m5x8-3f7x](https://github.com/luben/zstd-jni/security/advisories/GHSA-6mmm-m5x8-3f7x) | `maven:com.github.luben:zstd-jni` | critical | CVE reserved (RBP) (`CVE-2026-150713`) | 0 | `1.6.0-2` |
| [GHSA-gr85-4c6v-vhc8](https://github.com/luben/zstd-jni/security/advisories/GHSA-gr85-4c6v-vhc8) | `maven:com.github.luben:zstd-jni` | critical | CVE reserved (RBP) (`CVE-2026-150713`) | 0 | `1.6.0-2` |
| [GHSA-m2gg-g8mw-c5vh](https://github.com/elpheria/rpc-websockets/security/advisories/GHSA-m2gg-g8mw-c5vh) | `npm:rpc-websockets` | high | no CVE anywhere | 1 | `10.0.5` |
| [GHSA-6c3c-gqqg-3w6c](https://github.com/reactiveui/refit/security/advisories/GHSA-6c3c-gqqg-3w6c) | `nuget:Refit, nuget:Refit.Reflection` | high | no CVE anywhere | 1 | `18.0.0` |
| [GHSA-qw8x-rxfh-9qqq](https://github.com/plutext/docx4j/security/advisories/GHSA-qw8x-rxfh-9qqq) | `maven:org.docx4j:docx4j-core` | high | no CVE anywhere | 0 | `17.0.4` |
| [GHSA-pppj-f7j2-64gf](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-pppj-f7j2-64gf) | `composer:tastyigniter/ti-ext-payregister` | high | no CVE anywhere | 0 | `4.4.6` |
| [GHSA-cc34-g7cg-hfw5](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-cc34-g7cg-hfw5) | `composer:tastyigniter/ti-ext-cart, composer:tastyigniter/…` | high | no CVE anywhere | 0 | `4.6.0, 4.9.0` |
| [GHSA-3qph-v928-6j73](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-3qph-v928-6j73) | `composer:tastyigniter/ti-ext-cart` | high | no CVE anywhere | 0 | `4.9.0` |
| [GHSA-x922-r75w-pf42](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-x922-r75w-pf42) | `composer:tastyigniter/ti-ext-payregister` | high | no CVE anywhere | 0 | `4.4.5` |
| [GHSA-g46q-9f2c-fh48](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-g46q-9f2c-fh48) | `composer:tastyigniter/ti-ext-api` | high | no CVE anywhere | 0 | `4.6.1` |
| [GHSA-cx6r-8cmr-x8qq](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-cx6r-8cmr-x8qq) | `composer:tastyigniter/ti-ext-api` | high | no CVE anywhere | 0 | `4.6.2` |
| [GHSA-34v4-p4jg-836w](https://github.com/ag2ai/ag2/security/advisories/GHSA-34v4-p4jg-836w) | `pip:ag2` | high | no CVE anywhere | 0 | `1.4.1` |
| [GHSA-2r66-mx56-cpj6](https://github.com/xberg-io/tree-sitter-language-pack/security/advisories/GHSA-2r66-mx56-cpj6) | `rust:tree-sitter-language-pack` | high | no CVE anywhere | 0 | `2.1.1` |
| [GHSA-fv56-hvqp-jq9q](https://github.com/autobrr/qui/security/advisories/GHSA-fv56-hvqp-jq9q) | `go:github.com/autobrr/qui` | high | no CVE anywhere | 0 | `1.38.0` |
| [GHSA-3jr4-8vm3-g6cm](https://github.com/autobrr/qui/security/advisories/GHSA-3jr4-8vm3-g6cm) | `go:github.com/autobrr/qui` | high | no CVE anywhere | 0 | `1.38.0` |
| [GHSA-p9wj-h32w-7qv9](https://github.com/wekan/wekan/security/advisories/GHSA-p9wj-h32w-7qv9) | `actions:wekan/wekan` | high | no CVE anywhere | 0 | `13.52` |
| [GHSA-5cvw-hfjj-2qxp](https://github.com/cbcoutinho/nextcloud-mcp-server/security/advisories/GHSA-5cvw-hfjj-2qxp) | `pip:nextcloud-mcp-server` | high | no CVE anywhere | 0 | `0.264.0` |
| [GHSA-g6rh-5h46-hgg6](https://github.com/haraka/Haraka/security/advisories/GHSA-g6rh-5h46-hgg6) | `npm:Haraka` | high | no CVE anywhere | 0 | `3.5.5` |
| [GHSA-3c5g-5rm7-34j5](https://github.com/elixir-mint/mint/security/advisories/GHSA-3c5g-5rm7-34j5) | `erlang:mint` | high | CVE published, cited (`CVE-2026-140329`) | 0 | `1.12.0` |

…and 68 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-27g4-8gfp-mm2j](https://github.com/milamer/parse-nested-form-data/security/advisories/GHSA-27g4-8gfp-mm2j) | cites CVE-2026-150447 (was none) |
| [GHSA-9m5m-cr24-m367](https://github.com/lxc/incus/security/advisories/GHSA-9m5m-cr24-m367) | new CVE from another CNA: CVE-2026-150682, CVE-2026-150683, CVE-2026-150684, CVE-2026-150685 |
| [GHSA-cwg9-8mc4-hf7j](https://github.com/lxc/incus/security/advisories/GHSA-cwg9-8mc4-hf7j) | new CVE from another CNA: CVE-2026-150672 |
| [GHSA-mmh3-jfjc-6vc2](https://github.com/lxc/incus/security/advisories/GHSA-mmh3-jfjc-6vc2) | new CVE from another CNA: CVE-2026-150681 |
| [GHSA-xg3m-9pfq-c8r6](https://github.com/openemr/openemr/security/advisories/GHSA-xg3m-9pfq-c8r6) | new CVE from another CNA: CVE-2026-150666 |
| [GHSA-2p8v-26hp-mv96](https://github.com/openemr/openemr/security/advisories/GHSA-2p8v-26hp-mv96) | new CVE from another CNA: CVE-2026-150679 |
| [GHSA-3v57-xv5m-v7m7](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-3v57-xv5m-v7m7) | new CVE from another CNA: CVE-2026-150638 |
| [GHSA-4c7q-gfc8-47vh](https://github.com/GitoxideLabs/gitoxide/security/advisories/GHSA-4c7q-gfc8-47vh) | new CVE from another CNA: CVE-2026-150678 |
| [GHSA-63mg-cxm4-98q3](https://github.com/nezhahq/nezha/security/advisories/GHSA-63mg-cxm4-98q3) | new CVE from another CNA: CVE-2026-150668, CVE-2026-150669, CVE-2026-150670, CVE-2026-150671 |
| [GHSA-7h6j-2gh9-h9rw](https://github.com/WWBN/AVideo/security/advisories/GHSA-7h6j-2gh9-h9rw) | new CVE from another CNA: CVE-2026-150654 |
| [GHSA-9p5w-h4pr-fcrc](https://github.com/better-auth/better-auth/security/advisories/GHSA-9p5w-h4pr-fcrc) | new CVE from another CNA: CVE-2026-150675 |
| [GHSA-h3gj-f6qg-hmmg](https://github.com/openemr/openemr/security/advisories/GHSA-h3gj-f6qg-hmmg) | new CVE from another CNA: CVE-2026-150680 |
| [GHSA-jrcm-55rx-mgx4](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-jrcm-55rx-mgx4) | new CVE from another CNA: CVE-2026-150638 |
| [GHSA-p8m5-qf89-w333](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-p8m5-qf89-w333) | new CVE from another CNA: CVE-2026-150638 |
| [GHSA-wj2g-6r5c-mxg9](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-wj2g-6r5c-mxg9) | new CVE from another CNA: CVE-2026-150638 |
| [GHSA-xj49-3vhv-8v7g](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-xj49-3vhv-8v7g) | new CVE from another CNA: CVE-2026-150638 |
| [GHSA-xp77-rf65-jj3c](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-xp77-rf65-jj3c) | new CVE from another CNA: CVE-2026-150638 |
| [GHSA-2f9c-7xj7-gh55](https://github.com/better-auth/better-auth/security/advisories/GHSA-2f9c-7xj7-gh55) | new CVE from another CNA: CVE-2026-150673, CVE-2026-150674 |
| [GHSA-3q39-wmcx-q397](https://github.com/goshs-labs/goshs/security/advisories/GHSA-3q39-wmcx-q397) | new CVE from another CNA: CVE-2026-150705 |
| [GHSA-5j55-mrw9-6cw2](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-5j55-mrw9-6cw2) | new CVE from another CNA: CVE-2026-150762 |
| [GHSA-6rph-qqcv-jqh4](https://github.com/heymrun/heym/security/advisories/GHSA-6rph-qqcv-jqh4) | new CVE from another CNA: CVE-2026-150655 |
| [GHSA-799c-qg2x-vm2j](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-799c-qg2x-vm2j) | new CVE from another CNA: CVE-2026-150638 |
| [GHSA-8pcm-97fc-4xwh](https://github.com/getgrav/grav/security/advisories/GHSA-8pcm-97fc-4xwh) | new CVE from another CNA: CVE-2026-150660, CVE-2026-150661 |
| [GHSA-9cgf-m88m-9cvx](https://github.com/openemr/openemr/security/advisories/GHSA-9cgf-m88m-9cvx) | new CVE from another CNA: CVE-2026-150667 |
| [GHSA-p4wr-ww9p-6h4v](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-p4wr-ww9p-6h4v) | new CVE from another CNA: CVE-2026-150765 |

…and 4 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-347c-vf6q-jrxr](https://github.com/uniget-org/cli/security/advisories/GHSA-347c-vf6q-jrxr) | `go:gitlab.com/uniget-org/cli` | medium | no CVE anywhere | 89 | `0.28.15` |
| [GHSA-2xpw-q84x-qw75](https://github.com/uniget-org/cli/security/advisories/GHSA-2xpw-q84x-qw75) | `go:gitlab.com/uniget-org/cli` | critical | no CVE anywhere | 89 | `0.30.2` |
| [GHSA-xmm6-8r3x-j567](https://github.com/QWED-AI/qwed-verification/security/advisories/GHSA-xmm6-8r3x-j567) | `pip:qwed` | high | no CVE anywhere | 89 | `7.2.1` |
| [GHSA-vvgm-mr25-hvr2](https://github.com/ChilliCream/graphql-platform/security/advisories/GHSA-vvgm-mr25-hvr2) | `nuget:HotChocolate.AspNetCore, nuget:HotChocolate.Fusion,…` | high | no CVE anywhere | 89 | `13.9.17, 14.3.2, 15.1.18, 16.6.4` |
| [GHSA-9qg3-jfch-jwqv](https://github.com/wekan/wekan/security/advisories/GHSA-9qg3-jfch-jwqv) | `actions:wekan/wekan` | medium | no CVE anywhere | 89 | `11.77` |

650 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,737 repositories; 68,737 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 10,744 checked in the last 24 hours; 38,524 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
