# Limbo Tracker daily report — 2026-12-16

Generated 2026-12-16 06:38:22 UTC; changes since 2026-12-15 06:49:03 UTC.

## Now

- **16,069 advisories in limbo** (+275 since the last report: 268 newly published, 10 older ones found for the first time, 4 left limbo, 1 moved in from likely permanent): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 9,973 with no CVE anywhere · 489 citing a CVE that's still only reserved · 2,267 with a CVE from another CNA they don't cite
  - severity: 1,297 critical, 6,066 high, 7,023 medium, 1,683 low · median wait so far 54.3 days
- **18,956 more are likely permanent** (+173 since the last report: 174 newly published, 1 older ones found for the first time, 1 left limbo, 1 moved to the in-limbo count): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **268 newly published** advisories entered limbo.
- 10 older advisories were found for the first time (4 in newly watched repos).
- **Left limbo** (likely permanent included): 5 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 8 advisories in all in this period, from any repository.
- **CVE changes:** 84 (26 reserved CVEs published, 46 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-7cmw-86c8-37jg](https://github.com/rometools/rome/security/advisories/GHSA-7cmw-86c8-37jg) | `maven:com.rometools:rome` | critical | no CVE anywhere | 1 | `2.1.2` |
| [GHSA-ppgr-7ww3-h3qh](https://github.com/TYPO3/typo3/security/advisories/GHSA-ppgr-7ww3-h3qh) | `composer:typo3/cms-form` | critical | CVE published, cited (`CVE-2026-138254`) | 0 | `14.3.14, 13.4.42, 12.4.53, 11.5.58, 10.4` |
| [GHSA-h88x-9c9j-f6mv](https://github.com/plone/Products.CMFPlone/security/advisories/GHSA-h88x-9c9j-f6mv) | `pip:products-cmfplone` | critical | no CVE anywhere | 0 | `6.2.4, 6.1.7, 6.0.17` |
| [GHSA-9c36-x9g4-gr6x](https://github.com/openedx/openedx-platform/security/advisories/GHSA-9c36-x9g4-gr6x) | `pip:openedx-platform` | critical | no CVE anywhere | 0 | `>= ulmo` |
| [GHSA-jwc4-qqrh-jq69](https://github.com/intranda/goobi-viewer-core/security/advisories/GHSA-jwc4-qqrh-jq69) | `maven:io.goobi.viewer:viewer-core` | critical | no CVE anywhere | 0 | `26.11.0` |
| [GHSA-mc99-m76h-9mjv](https://github.com/intranda/goobi-viewer-core/security/advisories/GHSA-mc99-m76h-9mjv) | `maven:io.goobi.viewer:viewer-core` | critical | no CVE anywhere | 0 | `26.11.0` |
| [GHSA-8hfr-c2pq-457w](https://github.com/intranda/goobi-viewer-core/security/advisories/GHSA-8hfr-c2pq-457w) | `maven:io.goobi.viewer:viewer-core` | critical | no CVE anywhere | 0 | `26.11.0` |
| [GHSA-qh9w-vxc9-j53x](https://github.com/intranda/goobi-viewer-core/security/advisories/GHSA-qh9w-vxc9-j53x) | `maven:io.goobi.viewer:viewer-core` | critical | no CVE anywhere | 0 | `26.11.0` |
| [GHSA-69vh-f8qx-74fg](https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-69vh-f8qx-74fg) | `maven:org.xwiki.platform:xwiki-platform-index-tree-macro` | critical | CVE published, cited (`CVE-2026-152762`) | 0 | `17.10.9, 18.4.1, 16.10.18` |
| [GHSA-78fh-785r-85vc](https://github.com/projectcapsule/capsule-proxy/security/advisories/GHSA-78fh-785r-85vc) | `go:github.com/projectcapsule/capsule-proxy` | critical | no CVE anywhere | 0 | `0.16.0` |
| [GHSA-7cp4-9h55-9589](https://github.com/grpc/grpc/security/advisories/GHSA-7cp4-9h55-9589) | `pip:grpcio` | critical | CVE reserved (RBP) (`CVE-2026-149818`) | 0 | `1.86.1, 1.85.5, 1.84.5` |
| [GHSA-32j2-vqvw-hj3m](https://github.com/argoproj/argo-cd/security/advisories/GHSA-32j2-vqvw-hj3m) | `go:github.com/argoproj/argo-cd, go:github.com/argoproj/ar…` | critical | no CVE anywhere | 0 | `3.4.19, 3.5.13, 3.6.7` |
| [GHSA-43vj-mr2c-f2gw](https://github.com/argoproj/argo-cd/security/advisories/GHSA-43vj-mr2c-f2gw) | `go:github.com/argoproj/argo-cd/v2, go:github.com/argoproj…` | critical | no CVE anywhere | 0 | `3.4.19, 3.5.13, 3.6.7` |
| [GHSA-2hwm-f3w3-mqh4](https://github.com/risc0/risc0/security/advisories/GHSA-2hwm-f3w3-mqh4) | `rust:risc0-circuit-recursion, rust:risc0-circuit-rv32im, …` | critical | no CVE anywhere | 0 | `3.2.0, 4.2.0, 3.0.7` |
| [GHSA-q269-jqj2-29mg](https://github.com/risc0/risc0-ethereum/security/advisories/GHSA-q269-jqj2-29mg) | `other:RiscZeroGroth16Verifier.sol, rust:risc0-ethereum-co…` | critical | no CVE anywhere | 0 | `3.2.0` |
| [GHSA-v5g5-v2g5-m88q](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-v5g5-v2g5-m88q) | `composer:tastyigniter/core` | critical | no CVE anywhere | 0 | `4.6.3` |
| [GHSA-c8wq-grc8-qgrw](https://github.com/grpc/grpc-go/security/advisories/GHSA-c8wq-grc8-qgrw) | `go:google.golang.org/grpc` | high | no CVE anywhere | 1 | `1.84.1, 1.85.1, 1.86.0` |
| [GHSA-mmmf-62v6-9v95](https://github.com/opentypejs/opentype.js/security/advisories/GHSA-mmmf-62v6-9v95) | `npm:opentype.js` | high | no CVE anywhere | 1 | `–` |
| [GHSA-59p7-3jw9-fcq4](https://github.com/Secreto31126/whatsapp-api-js/security/advisories/GHSA-59p7-3jw9-fcq4) | `npm:whatsapp-api-js` | high | no CVE anywhere | 1 | `6.4.1` |
| [GHSA-xq9p-c62c-2jxw](https://github.com/monetr/monetr/security/advisories/GHSA-xq9p-c62c-2jxw) | `docker:docker.io/monetr/monetr, docker:ghcr.io/monetr/mon…` | high | no CVE anywhere | 1 | `v1.22.5, 1.22.5` |
| [GHSA-96wx-979f-754j](https://github.com/rometools/rome/security/advisories/GHSA-96wx-979f-754j) | `maven:com.rometools:rome` | high | no CVE anywhere | 1 | `2.1.2` |
| [GHSA-6jcg-859m-wrqf](https://github.com/rometools/rome/security/advisories/GHSA-6jcg-859m-wrqf) | `maven:com.rometools:rome` | high | no CVE anywhere | 1 | `2.1.2` |
| [GHSA-jhpg-x5vq-g93g](https://github.com/markdown-it/markdown-it/security/advisories/GHSA-jhpg-x5vq-g93g) | `npm:markdown-it` | high | no CVE anywhere | 1 | `5.1.0, 14.3.4` |
| [GHSA-pp9p-82pw-f8cj](https://github.com/facelessuser/bracex/security/advisories/GHSA-pp9p-82pw-f8cj) | `pip:bracex` | high | no CVE anywhere | 1 | `3.3` |
| [GHSA-rhw4-jf8v-p749](https://github.com/urllib3/urllib3/security/advisories/GHSA-rhw4-jf8v-p749) | `pip:urllib3` | high | CVE reserved (RBP) (`CVE-2026-141412`) | 0 | `2.8.1` |

…and 243 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-x3fr-83qm-c3w5](https://github.com/glpi-project/glpi/security/advisories/GHSA-x3fr-83qm-c3w5) | CVE-2026-133468 RESERVED -> PUBLISHED |
| [GHSA-3vw6-6r49-w3h8](https://github.com/netty/netty/security/advisories/GHSA-3vw6-6r49-w3h8) | CVE-2026-147409 RESERVED -> PUBLISHED |
| [GHSA-7w5q-wxx8-vfjx](https://github.com/netty/netty/security/advisories/GHSA-7w5q-wxx8-vfjx) | CVE-2026-147407 RESERVED -> PUBLISHED |
| [GHSA-cqxc-gww4-w27f](https://github.com/Sync-in/desktop/security/advisories/GHSA-cqxc-gww4-w27f) | CVE-2026-84459 RESERVED -> PUBLISHED |
| [GHSA-qhw9-p586-v948](https://github.com/netty/netty/security/advisories/GHSA-qhw9-p586-v948) | CVE-2026-147424 RESERVED -> PUBLISHED |
| [GHSA-qpq9-r5gv-cwxx](https://github.com/netty/netty/security/advisories/GHSA-qpq9-r5gv-cwxx) | CVE-2026-147410 RESERVED -> PUBLISHED |
| [GHSA-qv8w-m37v-6c7j](https://github.com/cisagov/Malcolm/security/advisories/GHSA-qv8w-m37v-6c7j) | CVE-2026-140311 RESERVED -> PUBLISHED |
| [GHSA-w2jh-h3pq-273j](https://github.com/cisagov/Malcolm/security/advisories/GHSA-w2jh-h3pq-273j) | CVE-2026-140285 RESERVED -> PUBLISHED |
| [GHSA-3293-9mf2-qf68](https://github.com/cisagov/Malcolm/security/advisories/GHSA-3293-9mf2-qf68) | CVE-2026-140308 RESERVED -> PUBLISHED |
| [GHSA-3g57-j655-gjv3](https://github.com/ChurchCRM/CRM/security/advisories/GHSA-3g57-j655-gjv3) | CVE-2026-83811 RESERVED -> PUBLISHED |
| [GHSA-5wxm-fqf2-r23g](https://github.com/cisagov/Malcolm/security/advisories/GHSA-5wxm-fqf2-r23g) | CVE-2026-140288 RESERVED -> PUBLISHED |
| [GHSA-6rrf-47c2-6jh9](https://github.com/FasterXML/jackson-databind/security/advisories/GHSA-6rrf-47c2-6jh9) | CVE-2026-150521 RESERVED -> PUBLISHED |
| [GHSA-8rv4-2mxp-gh5w](https://github.com/ChurchCRM/CRM/security/advisories/GHSA-8rv4-2mxp-gh5w) | CVE-2026-83812 RESERVED -> PUBLISHED |
| [GHSA-f2gq-m4v3-2383](https://github.com/cisagov/Malcolm/security/advisories/GHSA-f2gq-m4v3-2383) | CVE-2026-140286 RESERVED -> PUBLISHED |
| [GHSA-m77g-r4c7-3w77](https://github.com/netty/netty/security/advisories/GHSA-m77g-r4c7-3w77) | CVE-2026-147413 RESERVED -> PUBLISHED |
| [GHSA-qfgh-52x5-cx93](https://github.com/FasterXML/jackson-core/security/advisories/GHSA-qfgh-52x5-cx93) | CVE-2026-142547 RESERVED -> PUBLISHED |
| [GHSA-rx4g-qxm6-238r](https://github.com/netty/netty/security/advisories/GHSA-rx4g-qxm6-238r) | CVE-2026-147416 RESERVED -> PUBLISHED |
| [GHSA-wmrp-jr97-8xf4](https://github.com/cisagov/Malcolm/security/advisories/GHSA-wmrp-jr97-8xf4) | CVE-2026-140309 RESERVED -> PUBLISHED |
| [GHSA-wvjw-39xc-4jxc](https://github.com/FasterXML/jackson-databind/security/advisories/GHSA-wvjw-39xc-4jxc) | CVE-2026-142546 RESERVED -> PUBLISHED |
| [GHSA-x5pq-xwf7-2r52](https://github.com/netty/netty/security/advisories/GHSA-x5pq-xwf7-2r52) | CVE-2026-147405 RESERVED -> PUBLISHED |
| [GHSA-x6mh-m44j-q5vw](https://github.com/FasterXML/jackson-databind/security/advisories/GHSA-x6mh-m44j-q5vw) | CVE-2026-142548 RESERVED -> PUBLISHED |
| [GHSA-5cgp-5hw5-r2v7](https://github.com/netty/netty/security/advisories/GHSA-5cgp-5hw5-r2v7) | CVE-2026-147404 RESERVED -> PUBLISHED |
| [GHSA-98jw-5wq7-6qjv](https://github.com/cisagov/Malcolm/security/advisories/GHSA-98jw-5wq7-6qjv) | CVE-2026-140287 RESERVED -> PUBLISHED |
| [GHSA-f9gv-6744-g3xg](https://github.com/phoenixframework/phoenix_live_view/security/advisories/GHSA-f9gv-6744-g3xg) | CVE-2026-144882 RESERVED -> PUBLISHED |
| [GHSA-rxpm-f8cm-2m5m](https://github.com/cisagov/Malcolm/security/advisories/GHSA-rxpm-f8cm-2m5m) | CVE-2026-140305 RESERVED -> PUBLISHED |

…and 59 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-r799-r9gc-m956](https://github.com/fastify/fastify-static/security/advisories/GHSA-r799-r9gc-m956) | `npm:@fastify/static` | medium | CVE published, cited (`CVE-2026-90982`) | 89 | `10.1.4` |
| [GHSA-2m7f-jq4x-rcj7](https://github.com/goshs-labs/goshs/security/advisories/GHSA-2m7f-jq4x-rcj7) | `go:goshs.de/goshs/v2` | high | no CVE anywhere | 89 | `v2.1.7` |
| [GHSA-6vx2-3gwr-958v](https://github.com/ether/etherpad/security/advisories/GHSA-6vx2-3gwr-958v) | `npm:ep_etherpad-lite` | medium | no CVE anywhere | 89 | `3.3.4` |
| [GHSA-5wh8-6fqf-738g](https://github.com/nestjs/throttler/security/advisories/GHSA-5wh8-6fqf-738g) | `npm:@nestjs/throttler` | high | no CVE anywhere | 89 | `6.7.0` |
| [GHSA-3c52-v5v2-3r56](https://github.com/Budibase/budibase/security/advisories/GHSA-3c52-v5v2-3r56) | `npm:budibase` | high | CVE published by another CNA, not cited (`CVE-2026-103757`) | 89 | `> 3.41.0` |

652 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,801 repositories; 68,800 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 7,718 checked in the last 24 hours; 38,541 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
