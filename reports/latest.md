# Limbo Tracker daily report — 2026-12-04

Generated 2026-12-04 15:22:13 UTC; changes since 2026-12-03 06:39:18 UTC.

## Now

- **13,602 advisories in limbo** (+296 since the last report: 212 newly published, 119 older ones found for the first time, 38 left limbo, 3 moved in from likely permanent): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 8,249 with no CVE anywhere · 562 citing a CVE that's still only reserved · 1,721 with a CVE from another CNA they don't cite
  - severity: 1,151 critical, 5,248 high, 5,797 medium, 1,406 low · median wait so far 53.3 days
- **17,458 more are likely permanent** (+134 since the last report: 121 newly published, 18 older ones found for the first time, 2 left limbo, 3 moved to the in-limbo count): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **212 newly published** advisories entered limbo.
- 119 older advisories were found for the first time (102 in newly watched repos).
- **Left limbo** (likely permanent included): 40 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 42 advisories in all in this period, from any repository.
- **CVE changes:** 109 (12 reserved CVEs published, 42 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-xmc9-vj2h-rhhm](https://github.com/WWBN/AVideo/security/advisories/GHSA-xmc9-vj2h-rhhm) | `composer:wwbn/avideo` | critical | no CVE anywhere | 1 | `–` |
| [GHSA-6hmv-7wwx-cgch](https://github.com/WWBN/AVideo/security/advisories/GHSA-6hmv-7wwx-cgch) | `composer:wwbn/avideo` | critical | no CVE anywhere | 1 | `–` |
| [GHSA-2w4h-mjq7-6gw7](https://github.com/polkadot-evm/frontier/security/advisories/GHSA-2w4h-mjq7-6gw7) | `rust:frontier` | critical | no CVE anywhere | 1 | `>= commit hash f04f155` |
| [GHSA-434j-p38g-m742](https://github.com/ErugoOSS/Erugo/security/advisories/GHSA-434j-p38g-m742) | `composer:erugooss/erugo` | critical | no CVE anywhere | 0 | `0.2.16` |
| [GHSA-r27j-whjh-7qrq](https://github.com/xyproto/algernon/security/advisories/GHSA-r27j-whjh-7qrq) | `go:github.com/xyproto/algernon` | critical | no CVE anywhere | 0 | `1.18.1` |
| [GHSA-3455-rj2r-frx4](https://github.com/xyproto/algernon/security/advisories/GHSA-3455-rj2r-frx4) | `go:github.com/xyproto/algernon` | critical | no CVE anywhere | 0 | `1.18.1` |
| [GHSA-8rgc-xffh-7w5j](https://github.com/xyproto/algernon/security/advisories/GHSA-8rgc-xffh-7w5j) | `go:github.com/xyproto/algernon` | critical | no CVE anywhere | 0 | `1.18.1` |
| [GHSA-56r8-c6f2-jxhp](https://github.com/goshs-labs/goshs/security/advisories/GHSA-56r8-c6f2-jxhp) | `go:goshs.de/goshs/v2` | critical | no CVE anywhere | 0 | `v2.1.9` |
| [GHSA-wc53-g59r-qjv2](https://github.com/GoogleChrome/lighthouse/security/advisories/GHSA-wc53-g59r-qjv2) | `npm:lighthouse` | high | no CVE anywhere | 1 | `–` |
| [GHSA-x4ff-x77m-fr9w](https://github.com/sipyourdrink-ltd/bernstein/security/advisories/GHSA-x4ff-x77m-fr9w) | `pip:bernstein` | high | no CVE anywhere | 1 | `4.0.3` |
| [GHSA-34gq-25vg-pqpj](https://github.com/forgekeep/nebula-mesh/security/advisories/GHSA-34gq-25vg-pqpj) | `go:github.com/forgekeep/nebula-mesh, go:github.com/juev/n…` | high | no CVE anywhere | 1 | `0.23.10` |
| [GHSA-4r6v-pj9q-6p27](https://github.com/forgekeep/nebula-mesh/security/advisories/GHSA-4r6v-pj9q-6p27) | `go:github.com/forgekeep/nebula-mesh, go:github.com/juev/n…` | high | no CVE anywhere | 1 | `0.23.10` |
| [GHSA-fqjm-v2g3-cp55](https://github.com/forgekeep/nebula-mesh/security/advisories/GHSA-fqjm-v2g3-cp55) | `go:github.com/forgekeep/nebula-mesh` | high | no CVE anywhere | 1 | `0.23.10` |
| [GHSA-9682-84w2-prh9](https://github.com/forgekeep/nebula-mesh/security/advisories/GHSA-9682-84w2-prh9) | `go:github.com/forgekeep/nebula-mesh, go:github.com/juev/n…` | high | no CVE anywhere | 1 | `0.23.10` |
| [GHSA-6jj8-957m-v2hr](https://github.com/aegra/aegra/security/advisories/GHSA-6jj8-957m-v2hr) | `pip:aegra-api` | high | no CVE anywhere | 1 | `0.13.1` |
| [GHSA-976w-636w-jp76](https://github.com/openremote/core/security/advisories/GHSA-976w-636w-jp76) | `docker:openremote/manager, maven:io.openremote.ui:openrem…` | high | no CVE anywhere | 1 | `1.35.1` |
| [GHSA-x6rf-prwv-q8pp](https://github.com/LaWebcapsule/d9/security/advisories/GHSA-x6rf-prwv-q8pp) | `npm:@wbce-d9/api, npm:@wbce-d9/directus9` | high | no CVE anywhere | 1 | `12.9.1, 12.0.29` |
| [GHSA-vj8w-6ggc-jp53](https://github.com/LaWebcapsule/d9/security/advisories/GHSA-vj8w-6ggc-jp53) | `npm:@wbce-d9/api, npm:@wbce-d9/directus9` | high | no CVE anywhere | 1 | `12.9.1, 12.0.29` |
| [GHSA-3422-566c-6jgv](https://github.com/LaWebcapsule/d9/security/advisories/GHSA-3422-566c-6jgv) | `npm:@wbce-d9/api, npm:@wbce-d9/directus9` | high | no CVE anywhere | 1 | `12.9.1, 12.0.29` |
| [GHSA-wpfc-p7v6-r859](https://github.com/strawberry-graphql/strawberry/security/advisories/GHSA-wpfc-p7v6-r859) | `pip:strawberry-graphql` | high | no CVE anywhere | 1 | `0.344.0` |
| [GHSA-64r4-842v-74wr](https://github.com/strawberry-graphql/strawberry/security/advisories/GHSA-64r4-842v-74wr) | `pip:strawberry-graphql` | high | no CVE anywhere | 1 | `0.344.0` |
| [GHSA-2v8j-j26h-cpx5](https://github.com/php/frankenphp/security/advisories/GHSA-2v8j-j26h-cpx5) | `go:github.com/dunglas/frankenphp` | high | no CVE anywhere | 1 | `1.14.1` |
| [GHSA-h69m-723r-5w86](https://github.com/php/frankenphp/security/advisories/GHSA-h69m-723r-5w86) | `go:github.com/dunglas/frankenphp` | high | no CVE anywhere | 1 | `1.14.1` |
| [GHSA-42h4-gpjh-8xhf](https://github.com/fb55/domutils/security/advisories/GHSA-42h4-gpjh-8xhf) | `npm:domutils` | high | no CVE anywhere | 1 | `4.1.0` |
| [GHSA-67qx-9g9r-35qr](https://github.com/fb55/domutils/security/advisories/GHSA-67qx-9g9r-35qr) | `npm:domutils` | high | no CVE anywhere | 1 | `4.1.0` |

…and 187 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-vxgw-mxhf-2m6f](https://github.com/JanssenProject/jans/security/advisories/GHSA-vxgw-mxhf-2m6f) | CVE-2026-77291 RESERVED -> PUBLISHED |
| [GHSA-2v4r-xhmm-ghv8](https://github.com/in-toto/go-witness/security/advisories/GHSA-2v4r-xhmm-ghv8) | CVE-2026-77302 RESERVED -> PUBLISHED |
| [GHSA-5g5j-37c8-hm7m](https://github.com/itflow-org/itflow/security/advisories/GHSA-5g5j-37c8-hm7m) | CVE-2026-77300 RESERVED -> PUBLISHED |
| [GHSA-7ww7-53q2-wrwx](https://github.com/checkpoint-restore/criu/security/advisories/GHSA-7ww7-53q2-wrwx) | CVE-2026-119614 RESERVED -> PUBLISHED |
| [GHSA-9qw4-gwgf-3q27](https://github.com/JanssenProject/jans/security/advisories/GHSA-9qw4-gwgf-3q27) | CVE-2026-77290 RESERVED -> PUBLISHED |
| [GHSA-g2c3-j8g3-7gpw](https://github.com/opencontainers/runc/security/advisories/GHSA-g2c3-j8g3-7gpw) | CVE-2026-119101 RESERVED -> PUBLISHED |
| [GHSA-4c5w-cgpc-9h7m](https://github.com/JanssenProject/jans/security/advisories/GHSA-4c5w-cgpc-9h7m) | CVE-2026-77416 RESERVED -> PUBLISHED |
| [GHSA-8gmm-83qv-w67g](https://github.com/JanssenProject/jans/security/advisories/GHSA-8gmm-83qv-w67g) | CVE-2026-77292 RESERVED -> PUBLISHED |
| [GHSA-v6px-jqx8-8xwj](https://github.com/in-toto/go-witness/security/advisories/GHSA-v6px-jqx8-8xwj) | CVE-2026-77306 RESERVED -> PUBLISHED |
| [GHSA-vmvj-p3hw-39q3](https://github.com/in-toto/go-witness/security/advisories/GHSA-vmvj-p3hw-39q3) | CVE-2026-77303 RESERVED -> PUBLISHED |
| [GHSA-pgpm-j729-qcvh](https://github.com/in-toto/go-witness/security/advisories/GHSA-pgpm-j729-qcvh) | CVE-2026-77305 RESERVED -> PUBLISHED |
| [GHSA-w589-2ffr-2prv](https://github.com/bugsink/bugsink/security/advisories/GHSA-w589-2ffr-2prv) | CVE-2026-76908 RESERVED -> PUBLISHED |
| [GHSA-2mwr-p8j5-rm33](https://github.com/clidey/whodb/security/advisories/GHSA-2mwr-p8j5-rm33) | cites CVE-2026-142651 (was none) |
| [GHSA-5qr3-w62x-jmwx](https://github.com/voidzero-dev/vite-plus/security/advisories/GHSA-5qr3-w62x-jmwx) | cites CVE-2026-137191 (was none) |
| [GHSA-7356-3q55-jvxm](https://github.com/intlify/vue-i18n/security/advisories/GHSA-7356-3q55-jvxm) | cites CVE-2026-144407 (was none) |
| [GHSA-96p7-33vc-xgf2](https://github.com/Agenta-AI/agenta/security/advisories/GHSA-96p7-33vc-xgf2) | cites CVE-2026-142652 (was none) |
| [GHSA-9qc3-h48f-7h96](https://github.com/intlify/vue-i18n/security/advisories/GHSA-9qc3-h48f-7h96) | cites CVE-2026-144408 (was none) |
| [GHSA-f8q4-qj8c-66wp](https://github.com/mashpie/i18n-node/security/advisories/GHSA-f8q4-qj8c-66wp) | cites CVE-2026-144324 (was none) |
| [GHSA-hvp5-3mrg-q5hg](https://github.com/chimurai/http-proxy-middleware/security/advisories/GHSA-hvp5-3mrg-q5hg) | cites CVE-2026-140102 (was none) |
| [GHSA-mp7h-j8pr-w35w](https://github.com/intlify/vue-i18n/security/advisories/GHSA-mp7h-j8pr-w35w) | cites CVE-2026-144409 (was none) |
| [GHSA-mxfr-rg9v-vp3c](https://github.com/faye/websocket-driver-node/security/advisories/GHSA-mxfr-rg9v-vp3c) | cites CVE-2026-144303 (was none) |
| [GHSA-p79r-mf8q-r78h](https://github.com/voidzero-dev/vite-plus/security/advisories/GHSA-p79r-mf8q-r78h) | cites CVE-2026-137190 (was none) |
| [GHSA-pc2c-mv8m-7fwv](https://github.com/dbeaver/cloudbeaver/security/advisories/GHSA-pc2c-mv8m-7fwv) | cites CVE-2026-142653 (was none) |
| [GHSA-pgmr-8h6h-x8vv](https://github.com/faye/websocket-driver-node/security/advisories/GHSA-pgmr-8h6h-x8vv) | cites CVE-2026-144302 (was none) |
| [GHSA-q3c8-h5pg-2836](https://github.com/faye/websocket-driver-ruby/security/advisories/GHSA-q3c8-h5pg-2836) | cites CVE-2026-144293 (was none) |

…and 84 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-gp97-g7w8-w8c7](https://github.com/akuity/kargo/security/advisories/GHSA-gp97-g7w8-w8c7) | `go:ghcr.io/akuity/kargo, helm:ghcr.io/akuity/kargo-charts…` | medium | no CVE anywhere | 89 | `v1.8.15, v1.9.11, v1.10.11, v1.11.3` |
| [GHSA-g3g5-x568-qvqx](https://github.com/libp2p/rust-libp2p/security/advisories/GHSA-g3g5-x568-qvqx) | `rust:libp2p-gossipsub` | high | CVE published, cited (`CVE-2026-95859`) | 89 | `0.49.5` |
| [GHSA-22m8-h4gh-vfh3](https://github.com/e107inc/e107/security/advisories/GHSA-22m8-h4gh-vfh3) | `composer:e107inc/e107` | medium | no CVE anywhere | 89 | `2.3.12` |
| [GHSA-48cx-ccvq-52mc](https://github.com/e107inc/e107/security/advisories/GHSA-48cx-ccvq-52mc) | `composer:e107inc/e107` | critical | no CVE anywhere | 89 | `2.3.12` |
| [GHSA-7v5h-vrhj-wjf5](https://github.com/e107inc/e107/security/advisories/GHSA-7v5h-vrhj-wjf5) | `composer:e107inc/e107` | high | no CVE anywhere | 89 | `2.3.12` |

631 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,450 repositories; 68,449 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 6,421 checked in the last 24 hours; 38,226 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
