# Limbo Tracker daily report — 2026-12-12

Generated 2026-12-12 06:41:27 UTC; changes since 2026-12-11 06:51:25 UTC.

## Now

- **15,447 advisories in limbo** (+394 since the last report: 267 newly published, 11 older ones found for the first time, 34 left limbo, 150 moved in from likely permanent): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 9,506 with no CVE anywhere · 484 citing a CVE that's still only reserved · 2,195 with a CVE from another CNA they don't cite
  - severity: 1,270 critical, 5,882 high, 6,705 medium, 1,590 low · median wait so far 51.9 days
- **18,545 more are likely permanent** (+93 since the last report: 95 newly published, 151 older ones found for the first time, 3 left limbo, 150 moved to the in-limbo count): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **267 newly published** advisories entered limbo.
- 11 older advisories were found for the first time (2 in newly watched repos).
- **Left limbo** (likely permanent included): 37 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 40 advisories in all in this period, from any repository.
- **CVE changes:** 156 (57 reserved CVEs published, 74 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-xgh8-rfvw-459v](https://github.com/mozilla/rhino/security/advisories/GHSA-xgh8-rfvw-459v) | `maven:org.mozilla:rhino` | critical | no CVE anywhere | 1 | `1.9.3` |
| [GHSA-4cp4-cfhh-fjr3](https://github.com/cbcoutinho/nextcloud-mcp-server/security/advisories/GHSA-4cp4-cfhh-fjr3) | `pip:nextcloud-mcp-server` | critical | no CVE anywhere | 0 | `0.259.1` |
| [GHSA-r7xm-w54c-7jxh](https://github.com/dzikoysk/reposilite/security/advisories/GHSA-r7xm-w54c-7jxh) | `maven:com.reposilite:reposilite` | critical | no CVE anywhere | 0 | `3.6.7` |
| [GHSA-f28r-xfwq-677h](https://github.com/mercurius-js/mercurius/security/advisories/GHSA-f28r-xfwq-677h) | `npm:mercurius` | critical | no CVE anywhere | 0 | `16.14.2` |
| [GHSA-58mc-22m2-xq2p](https://github.com/orval-labs/orval/security/advisories/GHSA-58mc-22m2-xq2p) | `npm:orval` | critical | no CVE anywhere | 0 | `8.53.0` |
| [GHSA-ww6m-vwhj-grj4](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-ww6m-vwhj-grj4) | `pip:changedetection-io` | critical | no CVE anywhere | 0 | `0.71.3` |
| [GHSA-mpcm-f93f-qp25](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-mpcm-f93f-qp25) | `pip:changedetection-io` | critical | no CVE anywhere | 0 | `0.71.1` |
| [GHSA-rph4-96w6-q594](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-rph4-96w6-q594) | `pip:changedetection-io` | critical | no CVE anywhere | 0 | `0.55.6` |
| [GHSA-8m69-92q9-qcxx](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-8m69-92q9-qcxx) | `pip:changedetection-io` | critical | no CVE anywhere | 0 | `0.60.1` |
| [GHSA-x9wx-6c32-9556](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-x9wx-6c32-9556) | `pip:changedetection-io` | critical | no CVE anywhere | 0 | `0.60.1` |
| [GHSA-7h4g-wwcm-g79w](https://github.com/ionic-team/capacitor/security/advisories/GHSA-7h4g-wwcm-g79w) | `maven:com.capacitorjs:core, npm:@capacitor/android, npm:@…` | critical | no CVE anywhere | 0 | `8.3.9, 8.7.0, 9.2.0` |
| [GHSA-gfrj-3qp2-hw3g](https://github.com/parse-community/parse-server/security/advisories/GHSA-gfrj-3qp2-hw3g) | `npm:parse-server` | critical | no CVE anywhere | 0 | `9.12.1-alpha.4` |
| [GHSA-rjfp-5fv9-wjp4](https://github.com/laminas/laminas-stratigility/security/advisories/GHSA-rjfp-5fv9-wjp4) | `composer:laminas/laminas-stratigility` | high | no CVE anywhere | 1 | `3.13.1, 3.14.2, 4.0.3, 4.1.1, 4.2.1, 4.3` |
| [GHSA-qvfg-97fv-4gh6](https://github.com/swoosh/swoosh/security/advisories/GHSA-qvfg-97fv-4gh6) | `erlang:swoosh` | high | no CVE anywhere | 1 | `1.31.1` |
| [GHSA-4685-2jw3-3x6c](https://github.com/chrome-php/chrome/security/advisories/GHSA-4685-2jw3-3x6c) | `composer:chrome-php/chrome` | high | no CVE anywhere | 1 | `1.17.1` |
| [GHSA-xw97-gmxq-pqhm](https://github.com/mozilla/rhino/security/advisories/GHSA-xw97-gmxq-pqhm) | `maven:org.mozilla:rhino` | high | no CVE anywhere | 1 | `1.9.3` |
| [GHSA-j6jr-pjvp-x6h8](https://github.com/OpenOLAT/OpenOLAT/security/advisories/GHSA-j6jr-pjvp-x6h8) | `maven:org.openolat:openolat-lms` | high | no CVE anywhere | 0 | `20.3.12, 21.1.2` |
| [GHSA-m3gr-xf9r-m4pm](https://github.com/traefik/traefik/security/advisories/GHSA-m3gr-xf9r-m4pm) | `go:github.com/traefik/traefik/v2, go:github.com/traefik/t…` | high | no CVE anywhere | 0 | `v2.11.65, v3.7.21, v3.8.1` |
| [GHSA-9hw4-3ffw-wpp8](https://github.com/goshs-labs/goshs/security/advisories/GHSA-9hw4-3ffw-wpp8) | `go:goshs.de/goshs/v2` | high | no CVE anywhere | 0 | `v2.2.0` |
| [GHSA-5jx6-q7gq-p2vm](https://github.com/fastify/fastify/security/advisories/GHSA-5jx6-q7gq-p2vm) | `npm:fastify` | high | CVE published, cited (`CVE-2026-135218`) | 0 | `5.12.9` |
| [GHSA-xf8g-mcp2-r5vm](https://github.com/fastify/fastify/security/advisories/GHSA-xf8g-mcp2-r5vm) | `npm:fastify` | high | CVE published, cited (`CVE-2026-133326`) | 0 | `5.12.9` |
| [GHSA-2cq4-33pv-6x8m](https://github.com/langchain4j/langchain4j/security/advisories/GHSA-2cq4-33pv-6x8m) | `maven:dev.langchain4j:langchain4j-azure-ai-search, maven:…` | high | no CVE anywhere | 0 | `1.11.15-beta19, 1.19.8-beta29, 1.21.0-be` |
| [GHSA-cjr5-x5f9-6w5m](https://github.com/langchain4j/langchain4j/security/advisories/GHSA-cjr5-x5f9-6w5m) | `maven:dev.langchain4j:langchain4j-oracle` | high | no CVE anywhere | 0 | `1.11.15-beta19, 1.19.8-beta29, 1.21.0-be` |
| [GHSA-9fww-g2px-42jx](https://github.com/langchain4j/langchain4j/security/advisories/GHSA-9fww-g2px-42jx) | `maven:dev.langchain4j:langchain4j-milvus, maven:dev.langc…` | high | no CVE anywhere | 0 | `1.5.4-beta11, 1.11.12-beta19, 1.19.4-bet` |
| [GHSA-3465-jj5v-v897](https://github.com/langchain4j/langchain4j/security/advisories/GHSA-3465-jj5v-v897) | `maven:dev.langchain4j:langchain4j-bedrock, maven:dev.lang…` | high | no CVE anywhere | 0 | `1.11.14, 1.19.7, 1.24.1, 1.19.7-beta29,` |

…and 242 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-2xw3-7h62-v4gf](https://github.com/hestiacp/hestiacp/security/advisories/GHSA-2xw3-7h62-v4gf) | CVE-2026-137009 RESERVED -> PUBLISHED |
| [GHSA-5fpv-c8rg-x6r3](https://github.com/hestiacp/hestiacp/security/advisories/GHSA-5fpv-c8rg-x6r3) | CVE-2026-84979 RESERVED -> PUBLISHED |
| [GHSA-5hgj-6j53-p729](https://github.com/OpenIdentityPlatform/OpenAM/security/advisories/GHSA-5hgj-6j53-p729) | CVE-2026-62261 RESERVED -> PUBLISHED |
| [GHSA-cr7q-frhq-xw4v](https://github.com/hestiacp/hestiacp/security/advisories/GHSA-cr7q-frhq-xw4v) | CVE-2026-84984 RESERVED -> PUBLISHED |
| [GHSA-f5r5-f2v5-74ww](https://github.com/pdovhomilja/nextcrm-app/security/advisories/GHSA-f5r5-f2v5-74ww) | CVE-2026-102348 RESERVED -> PUBLISHED |
| [GHSA-gh6f-9gpr-x9m2](https://github.com/hestiacp/hestiacp/security/advisories/GHSA-gh6f-9gpr-x9m2) | CVE-2026-84976 RESERVED -> PUBLISHED |
| [GHSA-w3mx-xq85-8qqc](https://github.com/hestiacp/hestiacp/security/advisories/GHSA-w3mx-xq85-8qqc) | CVE-2026-84981 RESERVED -> PUBLISHED |
| [GHSA-42g2-977p-7g5c](https://github.com/FOSSBilling/FOSSBilling/security/advisories/GHSA-42g2-977p-7g5c) | CVE-2026-111047 RESERVED -> PUBLISHED |
| [GHSA-47mf-74xr-f8x9](https://github.com/hestiacp/hestiacp/security/advisories/GHSA-47mf-74xr-f8x9) | CVE-2026-84980 RESERVED -> PUBLISHED |
| [GHSA-48jv-5969-gjg3](https://github.com/h2o/h2o/security/advisories/GHSA-48jv-5969-gjg3) | CVE-2026-149023 RESERVED -> PUBLISHED |
| [GHSA-56qh-7rgp-wfgr](https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-56qh-7rgp-wfgr) | CVE-2026-85735 RESERVED -> PUBLISHED |
| [GHSA-65jx-v9cm-c6jq](https://github.com/FOSSBilling/FOSSBilling/security/advisories/GHSA-65jx-v9cm-c6jq) | CVE-2026-111049 RESERVED -> PUBLISHED |
| [GHSA-6h67-77vv-rhx8](https://github.com/FOSSBilling/FOSSBilling/security/advisories/GHSA-6h67-77vv-rhx8) | CVE-2026-111050 RESERVED -> PUBLISHED |
| [GHSA-6w49-4398-7rw5](https://github.com/FOSSBilling/FOSSBilling/security/advisories/GHSA-6w49-4398-7rw5) | CVE-2026-68542 RESERVED -> PUBLISHED |
| [GHSA-73p3-rqpv-59wx](https://github.com/hestiacp/hestiacp/security/advisories/GHSA-73p3-rqpv-59wx) | CVE-2026-84977 RESERVED -> PUBLISHED |
| [GHSA-7g99-jmf3-w4gx](https://github.com/FOSSBilling/FOSSBilling/security/advisories/GHSA-7g99-jmf3-w4gx) | CVE-2026-103924 RESERVED -> PUBLISHED |
| [GHSA-7vcc-24pp-x3wv](https://github.com/FOSSBilling/FOSSBilling/security/advisories/GHSA-7vcc-24pp-x3wv) | CVE-2026-103925 RESERVED -> PUBLISHED |
| [GHSA-7xgv-rh36-hrr5](https://github.com/FOSSBilling/FOSSBilling/security/advisories/GHSA-7xgv-rh36-hrr5) | CVE-2026-62962 RESERVED -> PUBLISHED |
| [GHSA-87hm-vh32-7c3r](https://github.com/e107inc/e107/security/advisories/GHSA-87hm-vh32-7c3r) | CVE-2026-104782 RESERVED -> PUBLISHED |
| [GHSA-8qj7-53mp-qgxv](https://github.com/FOSSBilling/FOSSBilling/security/advisories/GHSA-8qj7-53mp-qgxv) | CVE-2026-111051 RESERVED -> PUBLISHED |
| [GHSA-8w7m-g9c2-9q9p](https://github.com/hestiacp/hestiacp/security/advisories/GHSA-8w7m-g9c2-9q9p) | CVE-2026-84983 RESERVED -> PUBLISHED |
| [GHSA-9cfg-94c9-8jqq](https://github.com/FOSSBilling/FOSSBilling/security/advisories/GHSA-9cfg-94c9-8jqq) | CVE-2026-111052 RESERVED -> PUBLISHED |
| [GHSA-fcq6-p8cj-xx3c](https://github.com/hestiacp/hestiacp/security/advisories/GHSA-fcq6-p8cj-xx3c) | CVE-2026-84982 RESERVED -> PUBLISHED |
| [GHSA-fg7j-gpvw-2m73](https://github.com/hestiacp/hestiacp/security/advisories/GHSA-fg7j-gpvw-2m73) | CVE-2026-84978 RESERVED -> PUBLISHED |
| [GHSA-fr8h-3vfv-9q98](https://github.com/e107inc/e107/security/advisories/GHSA-fr8h-3vfv-9q98) | CVE-2026-97382 RESERVED -> PUBLISHED |

…and 131 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-c598-5pxh-5vq3](https://github.com/sonirico/mcp-shell/security/advisories/GHSA-c598-5pxh-5vq3) | `go:github.com/sonirico/mcp-shell` | critical | no CVE anywhere | 89 | `1.0.1` |
| [GHSA-q9j4-4h4j-mv5m](https://github.com/argos-ci/argos-javascript/security/advisories/GHSA-q9j4-4h4j-mv5m) | `npm:@argos-ci/cli` | low | no CVE anywhere | 89 | `6.9.4` |
| [GHSA-28pg-v3hp-9g7f](https://github.com/argos-ci/argos-javascript/security/advisories/GHSA-28pg-v3hp-9g7f) | `npm:@argos-ci/core` | medium | no CVE anywhere | 89 | `6.8.5` |
| [GHSA-p66q-2gfp-8v55](https://github.com/amir20/dozzle/security/advisories/GHSA-p66q-2gfp-8v55) | `go:github.com/amir20/dozzle` | high | no CVE anywhere | 89 | `–` |
| [GHSA-4j53-7m38-656f](https://github.com/orval-labs/orval/security/advisories/GHSA-4j53-7m38-656f) | `npm:@orval/axios` | high | no CVE anywhere | 89 | `8.33.0` |

649 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,723 repositories; 68,723 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 11,715 checked in the last 24 hours; 38,524 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
