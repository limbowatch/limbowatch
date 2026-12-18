# Limbo Tracker daily report — 2026-12-18

Generated 2026-12-18 06:37:39 UTC; changes since 2026-12-17 06:42:12 UTC.

## Now

- **16,947 advisories in limbo** (+341 since the last report: 334 newly published, 8 older ones found for the first time, 4 left limbo, 3 moved in from likely permanent): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 10,611 with no CVE anywhere · 559 citing a CVE that's still only reserved · 2,292 with a CVE from another CNA they don't cite
  - severity: 1,346 critical, 6,303 high, 7,497 medium, 1,801 low · median wait so far 51.8 days
- **19,208 more are likely permanent** (+147 since the last report: 122 newly published, 28 older ones found for the first time, 0 left limbo, 3 moved to the in-limbo count): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **334 newly published** advisories entered limbo.
- 8 older advisories were found for the first time (7 in newly watched repos).
- **Left limbo** (likely permanent included): 4 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 4 advisories in all in this period, from any repository.
- **CVE changes:** 58 (8 reserved CVEs published, 7 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-xcm4-jqr2-qhpp](https://github.com/equinor/resdata/security/advisories/GHSA-xcm4-jqr2-qhpp) | `pip:resdata` | critical | no CVE anywhere | 1 | `6.3.4` |
| [GHSA-94wv-qrqg-q3mx](https://github.com/equinor/resdata/security/advisories/GHSA-94wv-qrqg-q3mx) | `pip:resdata` | critical | no CVE anywhere | 1 | `6.3.4` |
| [GHSA-w6r9-q7f6-fcc4](https://github.com/oban-bg/oban_web/security/advisories/GHSA-w6r9-q7f6-fcc4) | `erlang:oban_web, other:ghcr.io/oban-bg/oban-dash` | critical | CVE published, cited (`CVE-2026-152186`) | 1 | `2.13.4` |
| [GHSA-ccr4-673q-996c](https://github.com/openedx/edx-drf-extensions/security/advisories/GHSA-ccr4-673q-996c) | `pip:edx-drf-extensions` | critical | no CVE anywhere | 1 | `10.11.1, 10.6.1` |
| [GHSA-2q5r-7ggr-9fwf](https://github.com/remix-run/remix/security/advisories/GHSA-2q5r-7ggr-9fwf) | `npm:@remix-run/data-table` | critical | CVE published by another CNA, not cited (`CVE-2026-154719`) | 1 | `1.1.0` |
| [GHSA-9wfm-xv3m-9cm3](https://github.com/share/sharedb/security/advisories/GHSA-9wfm-xv3m-9cm3) | `npm:sharedb` | critical | no CVE anywhere | 0 | `7.0.0` |
| [GHSA-phj5-vq47-rxg2](https://github.com/Agenta-AI/agenta/security/advisories/GHSA-phj5-vq47-rxg2) | `pip:agenta` | critical | no CVE anywhere | 0 | `0.133.5` |
| [GHSA-5h3w-2vfr-q9vr](https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-5h3w-2vfr-q9vr) | `maven:org.xwiki.platform:xwiki-platform-attachment-ui` | critical | CVE published, cited (`CVE-2026-154961`) | 0 | `16.10.18, 17.10.9, 18.4.0` |
| [GHSA-cw6r-fp2q-93mx](https://github.com/PrestaShop/PrestaShop/security/advisories/GHSA-cw6r-fp2q-93mx) | `composer:prestashop/prestashop` | critical | no CVE anywhere | 0 | `9.2.2` |
| [GHSA-qx96-p7vp-3ghj](https://github.com/rancher/fleet/security/advisories/GHSA-qx96-p7vp-3ghj) | `go:github.com/rancher/fleet` | critical | CVE reserved (RBP) (`CVE-2026-144836`) | 0 | `0.17.1, 0.16.5, 0.15.10, 0.14.14, 0.13.1` |
| [GHSA-x4x2-5vgm-6p38](https://github.com/mvt-project/mvt/security/advisories/GHSA-x4x2-5vgm-6p38) | `pip:mvt` | critical | no CVE anywhere | 0 | `2026.12.17` |
| [GHSA-xpfx-m9jf-3jp6](https://github.com/wasp-lang/wasp/security/advisories/GHSA-xpfx-m9jf-3jp6) | `npm:@wasp.sh/spec, npm:@wasp.sh/wasp-cli, other:wasp` | critical | no CVE anywhere | 0 | `0.16.9, 0.20.3, 0.21.2, 0.22.1, 0.23.1,` |
| [GHSA-m982-c8x6-76rv](https://github.com/portainer/portainer/security/advisories/GHSA-m982-c8x6-76rv) | `go:github.com/portainer/portainer` | critical | no CVE anywhere | 0 | `2.45.6, 3.2.1` |
| [GHSA-pp97-4vg6-372j](https://github.com/koush/scrypted/security/advisories/GHSA-pp97-4vg6-372j) | `npm:@scrypted/server` | critical | no CVE anywhere | 0 | `0.150.0` |
| [GHSA-565q-rxjw-qxmf](https://github.com/koush/scrypted/security/advisories/GHSA-565q-rxjw-qxmf) | `npm:@scrypted/server` | critical | no CVE anywhere | 0 | `0.150.0` |
| [GHSA-h7vw-p27j-6j5g](https://github.com/koush/scrypted/security/advisories/GHSA-h7vw-p27j-6j5g) | `npm:@scrypted/server` | critical | no CVE anywhere | 0 | `0.150.0` |
| [GHSA-vvh5-5hc7-3r8h](https://github.com/koush/scrypted/security/advisories/GHSA-vvh5-5hc7-3r8h) | `npm:@scrypted/server` | critical | no CVE anywhere | 0 | `0.150.0` |
| [GHSA-9w93-gg67-jc44](https://github.com/mindersec/minder/security/advisories/GHSA-9w93-gg67-jc44) | `go:github.com/mindersec/minder, helm:ghcr.io/mindersec/mi…` | critical | no CVE anywhere | 0 | `0.20261217.5891+ref.49d9595` |
| [GHSA-f7mj-mq4w-h54w](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-f7mj-mq4w-h54w) | `rust:matrix-sdk-crypto` | critical | no CVE anywhere | 0 | `0.20.1` |
| [GHSA-88h7-52fr-r3r8](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-88h7-52fr-r3r8) | `rust:matrix-sdk-crypto` | critical | no CVE anywhere | 0 | `0.20.1` |
| [GHSA-5wm5-prvm-whmh](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-5wm5-prvm-whmh) | `rust:matrix-sdk` | critical | no CVE anywhere | 0 | `0.20.1` |
| [GHSA-45gv-27rj-p9hg](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-45gv-27rj-p9hg) | `rust:matrix-sdk-crypto` | critical | no CVE anywhere | 0 | `0.20.1` |
| [GHSA-847h-2gmw-xp5h](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-847h-2gmw-xp5h) | `rust:matrix-sdk-crypto` | critical | no CVE anywhere | 0 | `0.20.1` |
| [GHSA-gww6-985p-v6q7](https://github.com/element-hq/synapse/security/advisories/GHSA-gww6-985p-v6q7) | `pip:matrix-synapse` | critical | no CVE anywhere | 0 | `1.167.1` |
| [GHSA-8rmq-64fp-85fp](https://github.com/element-hq/synapse/security/advisories/GHSA-8rmq-64fp-85fp) | `pip:matrix-synapse` | critical | no CVE anywhere | 0 | `1.167.1` |

…and 309 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-5cx4-48mf-h5c3](https://github.com/ChurchCRM/CRM/security/advisories/GHSA-5cx4-48mf-h5c3) | CVE-2026-94466 RESERVED -> PUBLISHED |
| [GHSA-7fhf-v3p3-rp56](https://github.com/kata-containers/kata-containers/security/advisories/GHSA-7fhf-v3p3-rp56) | CVE-2026-86072 RESERVED -> PUBLISHED |
| [GHSA-fgm4-mv68-h344](https://github.com/kata-containers/kata-containers/security/advisories/GHSA-fgm4-mv68-h344) | CVE-2026-93417 RESERVED -> PUBLISHED |
| [GHSA-frj8-mpcx-44g9](https://github.com/ChurchCRM/CRM/security/advisories/GHSA-frj8-mpcx-44g9) | CVE-2026-94463 RESERVED -> PUBLISHED |
| [GHSA-v7p5-939x-236r](https://github.com/cloud-hypervisor/cloud-hypervisor/security/advisories/GHSA-v7p5-939x-236r) | CVE-2026-149223 RESERVED -> PUBLISHED |
| [GHSA-83jp-rww3-57rr](https://github.com/Athou/commafeed/security/advisories/GHSA-83jp-rww3-57rr) | CVE-2026-97376 RESERVED -> PUBLISHED |
| [GHSA-hgrr-mjfp-gmr6](https://github.com/Athou/commafeed/security/advisories/GHSA-hgrr-mjfp-gmr6) | CVE-2026-97375 RESERVED -> PUBLISHED |
| [GHSA-jx45-q5vj-h2wm](https://github.com/ChurchCRM/CRM/security/advisories/GHSA-jx45-q5vj-h2wm) | CVE-2026-94465 RESERVED -> PUBLISHED |
| [GHSA-wvf6-7w7w-mf27](https://github.com/EDM115/unzip-bot/security/advisories/GHSA-wvf6-7w7w-mf27) | cites CVE-2026-152638 (was none) |
| [GHSA-5q23-9fhh-mfv4](https://github.com/electron/electron/security/advisories/GHSA-5q23-9fhh-mfv4) | cites CVE-2026-155278 (was none) |
| [GHSA-7j23-rprg-3g5q](https://github.com/immich-app/immich/security/advisories/GHSA-7j23-rprg-3g5q) | cites CVE-2026-155284 (was none) |
| [GHSA-9vgc-2r6g-6qwf](https://github.com/nasa-jpl/ION-DTN/security/advisories/GHSA-9vgc-2r6g-6qwf) | cites CVE-2026-75584 (was none) |
| [GHSA-f56c-v883-vx8r](https://github.com/fastapi/fastapi/security/advisories/GHSA-f56c-v883-vx8r) | cites CVE-2026-155328 (was none) |
| [GHSA-g8j5-p8c8-3chp](https://github.com/localsend/localsend/security/advisories/GHSA-g8j5-p8c8-3chp) | cites CVE-2026-155347 (was none) |
| [GHSA-g987-ghpm-49w8](https://github.com/axios/axios/security/advisories/GHSA-g987-ghpm-49w8) | cites CVE-2026-155327 (was none) |
| [GHSA-gpq3-9rvw-2jh4](https://github.com/fatedier/frp/security/advisories/GHSA-gpq3-9rvw-2jh4) | cites CVE-2026-155322 (was none) |
| [GHSA-hxmj-fjxh-v795](https://github.com/localsend/localsend/security/advisories/GHSA-hxmj-fjxh-v795) | cites CVE-2026-155380 (was none) |
| [GHSA-m5jp-qc7p-f2f6](https://github.com/fatedier/frp/security/advisories/GHSA-m5jp-qc7p-f2f6) | cites CVE-2026-155323 (was none) |
| [GHSA-rq6j-fh97-5944](https://github.com/vercel/next.js/security/advisories/GHSA-rq6j-fh97-5944) | cites CVE-2026-154808 (was none) |
| [GHSA-w28w-mhc8-qvjv](https://github.com/tauri-apps/tauri/security/advisories/GHSA-w28w-mhc8-qvjv) | cites CVE-2026-155318 (was none) |
| [GHSA-296p-m29w-w257](https://github.com/electron/electron/security/advisories/GHSA-296p-m29w-w257) | cites CVE-2026-154811 (was none) |
| [GHSA-2frp-8q8f-mmw7](https://github.com/angular/angular/security/advisories/GHSA-2frp-8q8f-mmw7) | cites CVE-2026-155331 (was none) |
| [GHSA-53x4-9v7p-v8cg](https://github.com/localsend/localsend/security/advisories/GHSA-53x4-9v7p-v8cg) | cites CVE-2026-155344 (was none) |
| [GHSA-6jjx-fxr3-8vf2](https://github.com/immich-app/immich/security/advisories/GHSA-6jjx-fxr3-8vf2) | cites CVE-2026-155282 (was none) |
| [GHSA-7rh6-7gch-3qrq](https://github.com/fatedier/frp/security/advisories/GHSA-7rh6-7gch-3qrq) | cites CVE-2026-155324 (was none) |

…and 33 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-j4w8-6gjf-fqvg](https://github.com/drakkan/sftpgo/security/advisories/GHSA-j4w8-6gjf-fqvg) | `go:github.com/drakkan/sftpgo/v2` | medium | no CVE anywhere | 89 | `2.7.6` |
| [GHSA-f9qc-3v4f-32w3](https://github.com/drakkan/sftpgo/security/advisories/GHSA-f9qc-3v4f-32w3) | `go:sftpgo` | high | no CVE anywhere | 89 | `2.7.6` |
| [GHSA-5jhj-cjcp-jr8r](https://github.com/drakkan/sftpgo/security/advisories/GHSA-5jhj-cjcp-jr8r) | `go:github.com/drakkan/sftpgo/v2` | medium | no CVE anywhere | 89 | `2.7.6` |
| [GHSA-4p2c-m292-ghmh](https://github.com/middleapi/orpc/security/advisories/GHSA-4p2c-m292-ghmh) | `npm:@orpc/client, npm:@orpc/server` | high | no CVE anywhere | 89 | `1.15.2, 2.0.0-beta.37` |
| [GHSA-7j7v-j77m-6g3m](https://github.com/nezhahq/nezha/security/advisories/GHSA-7j7v-j77m-6g3m) | `go:github.com/nezhahq/nezha` | medium | CVE published, cited (`CVE-2026-105113`) | 89 | `2.3.13` |

658 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,863 repositories; 68,862 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 7,711 checked in the last 24 hours; 38,550 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
