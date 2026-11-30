# Limbo Tracker daily report — 2026-11-30

Generated 2026-11-30 19:49:16 UTC; changes since 2026-11-29 16:00:41 UTC.

## Now

- **12,981 advisories in limbo** (+129 since the last report: 112 newly published, 25 older ones found for the first time, 7 left limbo, 1 moved to likely permanent): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 7,794 with no CVE anywhere · 553 citing a CVE that's still only reserved · 1,665 with a CVE from another CNA they don't cite
  - severity: 1,125 critical, 5,026 high, 5,523 medium, 1,307 low · median wait so far 54.1 days
- **17,066 more are likely permanent** (+150 since the last report: 100 newly published, 49 older ones found for the first time, 0 left limbo, 1 moved in from the in-limbo count): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **112 newly published** advisories entered limbo.
- 25 older advisories were found for the first time (23 in newly watched repos).
- **Left limbo** (likely permanent included): 7 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 7 advisories in all in this period, from any repository.
- **CVE changes:** 27 (4 reserved CVEs published, 2 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-5wxh-57rp-c5r6](https://github.com/woodpecker-ci/woodpecker/security/advisories/GHSA-5wxh-57rp-c5r6) | `go:go.woodpecker-ci.org/woodpecker` | critical | no CVE anywhere | 0 | `3.21.0` |
| [GHSA-49m6-wr7w-2vch](https://github.com/vatesfr/xen-orchestra/security/advisories/GHSA-49m6-wr7w-2vch) | `npm:xoa-updater` | critical | no CVE anywhere | 0 | `0.53.0` |
| [GHSA-c2hm-5q69-8hjr](https://github.com/Kyslik/column-sortable/security/advisories/GHSA-c2hm-5q69-8hjr) | `composer:kyslik/column-sortable` | high | no CVE anywhere | 1 | `8.0.1, 7.0.1, 6.6.1, 5.8.1, 5.7.1, 5.6.4` |
| [GHSA-v384-4pg4-v6gh](https://github.com/pilinux/gorest/security/advisories/GHSA-v384-4pg4-v6gh) | `go:github.com/pilinux/gorest` | high | no CVE anywhere | 1 | `1.14.4` |
| [GHSA-w3gc-668g-rf8f](https://github.com/moxystudio/node-cross-spawn/security/advisories/GHSA-w3gc-668g-rf8f) | `npm:cross-spawn` | high | no CVE anywhere | 1 | `7.1.1, 6.0.8` |
| [GHSA-4wmw-3q4r-jq9c](https://github.com/un33k/django-ipware/security/advisories/GHSA-4wmw-3q4r-jq9c) | `pip:django-ipware` | high | no CVE anywhere | 1 | `9.0.0` |
| [GHSA-4m8h-p24q-xx95](https://github.com/starman69/mcp-sanitizer/security/advisories/GHSA-4m8h-p24q-xx95) | `npm:mcp-sanitizer` | high | no CVE anywhere | 0 | `1.4.5` |
| [GHSA-9g9r-8cxh-q5wq](https://github.com/openiddict/openiddict-core/security/advisories/GHSA-9g9r-8cxh-q5wq) | `nuget:OpenIddict.Client.SystemIntegration` | high | no CVE anywhere | 0 | `7.9.1, 8.0.0-preview.7.3235` |
| [GHSA-qmjp-mg37-xjhf](https://github.com/graph-gophers/graphql-go/security/advisories/GHSA-qmjp-mg37-xjhf) | `go:graphql-go` | high | no CVE anywhere | 0 | `1.11.2` |
| [GHSA-jgwh-hqm4-4r9v](https://github.com/graph-gophers/graphql-go/security/advisories/GHSA-jgwh-hqm4-4r9v) | `go:github.com/graph-gophers/graphql-go` | high | no CVE anywhere | 0 | `v1.11.2` |
| [GHSA-f763-mv98-7rv9](https://github.com/sidorares/node-mysql2/security/advisories/GHSA-f763-mv98-7rv9) | `npm:mysql2` | high | CVE published by another CNA, not cited (`CVE-2026-139877`) | 0 | `3.25.0` |
| [GHSA-cxfp-cx66-wg43](https://github.com/middleapi/orpc/security/advisories/GHSA-cxfp-cx66-wg43) | `npm:@orpc/server` | high | no CVE anywhere | 0 | `1.17.0` |
| [GHSA-p2vf-5cpm-vww4](https://github.com/vitejs/vite-plugin-react/security/advisories/GHSA-p2vf-5cpm-vww4) | `npm:@vitejs/plugin-rsc` | high | no CVE anywhere | 0 | `0.5.40` |
| [GHSA-8jmq-v4wc-3g3r](https://github.com/daptin/daptin/security/advisories/GHSA-8jmq-v4wc-3g3r) | `go:github.com/daptin/daptin` | high | no CVE anywhere | 0 | `0.13.74` |
| [GHSA-mpfj-qrfx-gvwq](https://github.com/wasmerio/wasmer/security/advisories/GHSA-mpfj-qrfx-gvwq) | `wasmerio/wasmer` | high | no CVE anywhere | 0 | `–` |
| [GHSA-2rq4-2cmg-c49h](https://github.com/OpenMage/magento-lts/security/advisories/GHSA-2rq4-2cmg-c49h) | `composer:openmage/magento-lts` | high | no CVE anywhere | 0 | `20.18.4, 20.19.2, 21.0.0-beta5` |
| [GHSA-3pv7-jc23-874h](https://github.com/OpenMage/magento-lts/security/advisories/GHSA-3pv7-jc23-874h) | `composer:openmage/magento-lts` | high | no CVE anywhere | 0 | `20.18.4, 20.19.2, 21.0.0-beta5` |
| [GHSA-22f6-grcr-2h6g](https://github.com/OpenMage/magento-lts/security/advisories/GHSA-22f6-grcr-2h6g) | `composer:openmage/magento-lts` | high | no CVE anywhere | 0 | `20.18.4, 20.19.2, 21.0.0-beta5` |
| [GHSA-gc76-8qvx-h92g](https://github.com/OpenMage/magento-lts/security/advisories/GHSA-gc76-8qvx-h92g) | `composer:openmage/magento-lts` | high | no CVE anywhere | 0 | `20.18.4, 20.19.2, 21.0.0-beta5` |
| [GHSA-7w9h-fhg7-6v5q](https://github.com/OpenMage/magento-lts/security/advisories/GHSA-7w9h-fhg7-6v5q) | `composer:openmage/magento-lts` | high | no CVE anywhere | 0 | `20.18.4, 20.19.2, 21.0.0-beta5` |
| [GHSA-w972-8m6f-772m](https://github.com/zip-rs/zip2/security/advisories/GHSA-w972-8m6f-772m) | `rust:zip` | high | no CVE anywhere | 0 | `9.6.1` |
| [GHSA-7ffx-m4q8-vmhj](https://github.com/daptin/daptin/security/advisories/GHSA-7ffx-m4q8-vmhj) | `go:github.com/daptin/daptin` | high | no CVE anywhere | 0 | `0.13.75` |
| [GHSA-xv44-vp5v-pq59](https://github.com/wasmerio/wasmer/security/advisories/GHSA-xv44-vp5v-pq59) | `wasmerio/wasmer` | high | no CVE anywhere | 0 | `–` |
| [GHSA-37jc-gx47-5v9j](https://github.com/coreshop/CoreShop/security/advisories/GHSA-37jc-gx47-5v9j) | `composer:coreshop/core-shop` | high | no CVE anywhere | 0 | `4.1.15, 5.0.5, 5.1.5, 2026.3.1` |
| [GHSA-77gj-jmpx-g9fq](https://github.com/ErugoOSS/Erugo/security/advisories/GHSA-77gj-jmpx-g9fq) | `composer:erugooss/erugo` | high | no CVE anywhere | 0 | `0.3.2` |

…and 87 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-39mw-5chv-jh47](https://github.com/geoserver/geoserver/security/advisories/GHSA-39mw-5chv-jh47) | CVE-2026-120705 RESERVED -> PUBLISHED |
| [GHSA-9j3p-gvw3-h8r8](https://github.com/Flux159/mcp-server-kubernetes/security/advisories/GHSA-9j3p-gvw3-h8r8) | CVE-2026-102735 RESERVED -> PUBLISHED |
| [GHSA-h3wp-2gww-26c4](https://github.com/google/conscrypt/security/advisories/GHSA-h3wp-2gww-26c4) | CVE-2026-132784 RESERVED -> PUBLISHED |
| [GHSA-rv5g-g2r9-58rj](https://github.com/geoserver/geoserver/security/advisories/GHSA-rv5g-g2r9-58rj) | CVE-2026-129243 RESERVED -> PUBLISHED |
| [GHSA-322v-xwfj-63cm](https://github.com/Privasys/enclave-os-mini/security/advisories/GHSA-322v-xwfj-63cm) | cites CVE-2026-137018 (was none) |
| [GHSA-f8rf-rcrx-h6r9](https://github.com/datalayer/jupyter-mcp-server/security/advisories/GHSA-f8rf-rcrx-h6r9) | cites CVE-2026-137189 (was none) |
| [GHSA-m9p9-3hxp-4j6j](https://github.com/Privasys/enclave-os-mini/security/advisories/GHSA-m9p9-3hxp-4j6j) | cites CVE-2026-137019 (was none) |
| [GHSA-vx8c-f5hh-c8pf](https://github.com/tinyauthapp/tinyauth/security/advisories/GHSA-vx8c-f5hh-c8pf) | cites CVE-2026-137182 (was none) |
| [GHSA-w887-pg2w-mfj2](https://github.com/espressif/arduino-esp32/security/advisories/GHSA-w887-pg2w-mfj2) | cites CVE-2026-137179 (was none) |
| [GHSA-4755-rh6c-694j](https://github.com/Privasys/enclave-os-mini/security/advisories/GHSA-4755-rh6c-694j) | cites CVE-2026-137022 (was none) |
| [GHSA-4f44-frcc-8824](https://github.com/gphoto/libgphoto2/security/advisories/GHSA-4f44-frcc-8824) | cites CVE-2026-138158 (was none) |
| [GHSA-637h-v79h-mvqf](https://github.com/openfga/openfga/security/advisories/GHSA-637h-v79h-mvqf) | cites CVE-2026-137181 (was none) |
| [GHSA-6j47-3cm6-9cg6](https://github.com/Privasys/enclave-os-mini/security/advisories/GHSA-6j47-3cm6-9cg6) | cites CVE-2026-137021 (was none) |
| [GHSA-fmrx-fjqw-37gp](https://github.com/Privasys/enclave-os-mini/security/advisories/GHSA-fmrx-fjqw-37gp) | cites CVE-2026-137026 (was none) |
| [GHSA-qqq3-6c47-684v](https://github.com/Privasys/enclave-os-mini/security/advisories/GHSA-qqq3-6c47-684v) | cites CVE-2026-137024 (was none) |
| [GHSA-vqp8-ppw3-8mc7](https://github.com/espressif/arduino-esp32/security/advisories/GHSA-vqp8-ppw3-8mc7) | cites CVE-2026-137031 (was none) |
| [GHSA-wvxg-744g-6pcg](https://github.com/vitali87/code-graph-rag/security/advisories/GHSA-wvxg-744g-6pcg) | cites CVE-2026-137185 (was none) |
| [GHSA-xxr6-w252-4ggx](https://github.com/Privasys/enclave-os-mini/security/advisories/GHSA-xxr6-w252-4ggx) | cites CVE-2026-137025 (was none) |
| [GHSA-5xhm-p3jx-2fmc](https://github.com/zereight/gitlab-mcp/security/advisories/GHSA-5xhm-p3jx-2fmc) | cites CVE-2026-137187 (was none) |
| [GHSA-6f8q-88mv-c8vr](https://github.com/Privasys/enclave-os-mini/security/advisories/GHSA-6f8q-88mv-c8vr) | cites CVE-2026-137023 (was none) |
| [GHSA-f96w-jjf8-xpw3](https://github.com/Privasys/enclave-os-mini/security/advisories/GHSA-f96w-jjf8-xpw3) | cites CVE-2026-137027 (was none) |
| [GHSA-fqrx-3wc2-4g49](https://github.com/Privasys/enclave-os-mini/security/advisories/GHSA-fqrx-3wc2-4g49) | cites CVE-2026-137028 (was none) |
| [GHSA-ppc4-fg56-x397](https://github.com/Privasys/enclave-os-mini/security/advisories/GHSA-ppc4-fg56-x397) | cites CVE-2026-137020 (was none) |
| [GHSA-wqf9-jfmm-f68v](https://github.com/Privasys/enclave-os-mini/security/advisories/GHSA-wqf9-jfmm-f68v) | cites CVE-2026-137030 (was none) |
| [GHSA-mrgr-34cc-fcg8](https://github.com/Privasys/enclave-os-mini/security/advisories/GHSA-mrgr-34cc-fcg8) | cites CVE-2026-137029 (was none) |

…and 2 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-7922-x8p4-55p9](https://github.com/wp-graphql/wp-graphql/security/advisories/GHSA-7922-x8p4-55p9) | `composer:wp-graphql/wp-graphql, wordpress:wp-graphql` | high | CVE cited, other state (`CVE-2026-18944`) | 89 | `2.21.1` |
| [GHSA-5f5x-v83g-7f45](https://github.com/EGroupware/egroupware/security/advisories/GHSA-5f5x-v83g-7f45) | `composer:egroupware/egroupware` | high | no CVE anywhere | 89 | `26.8.20260804, 23.1.20260804` |
| [GHSA-mj6q-mp44-53v8](https://github.com/jupyterhub/jupyterhub/security/advisories/GHSA-mj6q-mp44-53v8) | `pip:jupyterhub` | low | no CVE anywhere | 89 | `5.5.2` |
| [GHSA-j9f9-944j-4w67](https://github.com/OneUptime/oneuptime/security/advisories/GHSA-j9f9-944j-4w67) | `npm:oneuptime` | critical | no CVE anywhere | 89 | `12.0.30` |
| [GHSA-357j-ggp7-8v5g](https://github.com/OneUptime/oneuptime/security/advisories/GHSA-357j-ggp7-8v5g) | `npm:oneuptime` | high | no CVE anywhere | 89 | `12.0.30` |

626 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,258 repositories; 68,258 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 4,812 checked in the last 24 hours; 38,021 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
