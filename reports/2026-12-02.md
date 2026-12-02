# Limbo Tracker daily report — 2026-12-02

Generated 2026-12-02 03:14:02 UTC; changes since 2026-11-30 19:49:16 UTC.

## Now

- **13,130 advisories in limbo** (+149 since the last report: 261 newly published, 3 older ones found for the first time, 115 left limbo): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 7,911 with no CVE anywhere · 566 citing a CVE that's still only reserved · 1,694 with a CVE from another CNA they don't cite
  - severity: 1,132 critical, 5,064 high, 5,578 medium, 1,356 low · median wait so far 54.4 days
- **17,193 more are likely permanent** (+127 since the last report: 129 newly published, 0 older ones found for the first time, 2 left limbo): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **261 newly published** advisories entered limbo.
- 3 older advisories were found for the first time (1 in newly watched repos).
- **Left limbo** (likely permanent included): 116 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 1 withdrawn or unpublished. GitHub reviewed 125 advisories in all in this period, from any repository.
- **CVE changes:** 177 (4 reserved CVEs published, 79 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-w2w8-h26g-7qx3](https://github.com/sebastienros/jint/security/advisories/GHSA-w2w8-h26g-7qx3) | `nuget:Jint` | critical | no CVE anywhere | 1 | `4.18.2` |
| [GHSA-rm9w-qq4x-4647](https://github.com/verbb/formie/security/advisories/GHSA-rm9w-qq4x-4647) | `composer:verbb/formie` | critical | no CVE anywhere | 1 | `2.2.44, 3.2.0, 4.2.0` |
| [GHSA-mp9w-2889-r49c](https://github.com/verbb/formie/security/advisories/GHSA-mp9w-2889-r49c) | `composer:verbb/formie` | critical | no CVE anywhere | 1 | `1.7.0, 2.2.43, 3.1.52` |
| [GHSA-3pr8-6qh4-26q3](https://github.com/verbb/formie/security/advisories/GHSA-3pr8-6qh4-26q3) | `composer:verbb/formie` | critical | no CVE anywhere | 1 | `1.7.0, 2.2.44, 3.3.0` |
| [GHSA-r5gf-p8jw-782h](https://github.com/verbb/formie/security/advisories/GHSA-r5gf-p8jw-782h) | `composer:verbb/formie` | critical | no CVE anywhere | 1 | `1.7.0` |
| [GHSA-pmc7-66pj-9r9q](https://github.com/networktocode/netutils/security/advisories/GHSA-pmc7-66pj-9r9q) | `pip:netutils` | critical | no CVE anywhere | 1 | `1.19.3` |
| [GHSA-2565-87hp-2588](https://github.com/Infinitode/CodeSafe/security/advisories/GHSA-2565-87hp-2588) | `pip:codesafe` | critical | no CVE anywhere | 0 | `0.0.7` |
| [GHSA-8g8g-9pv7-8jmg](https://github.com/coollabsio/coolify/security/advisories/GHSA-8g8g-9pv7-8jmg) | `composer:coollabsio/coolify` | critical | CVE reserved (RBP) (`CVE-2026-59737`) | 0 | `4.2.0` |
| [GHSA-j395-3pqh-9r5g](https://github.com/coollabsio/coolify/security/advisories/GHSA-j395-3pqh-9r5g) | `composer:coollabsio/coolify` | critical | CVE reserved (RBP) (`CVE-2026-48739`) | 0 | `4.1.1` |
| [GHSA-jf33-q6fh-xr2g](https://github.com/haraka/Haraka/security/advisories/GHSA-jf33-q6fh-xr2g) | `npm:Haraka, npm:haraka` | critical | no CVE anywhere | 0 | `3.4.3` |
| [GHSA-3v3v-7mvv-p8cw](https://github.com/gotenberg/gotenberg/security/advisories/GHSA-3v3v-7mvv-p8cw) | `go:github.com/gotenberg/gotenberg/v8, go:github.com/goten…` | critical | no CVE anywhere | 0 | `9.11.1` |
| [GHSA-h3j8-8944-2jvf](https://github.com/amir20/dozzle/security/advisories/GHSA-h3j8-8944-2jvf) | `go:github.com/amir20/dozzle` | critical | no CVE anywhere | 0 | `–` |
| [GHSA-23q8-4gq2-r274](https://github.com/LMCache/LMCache/security/advisories/GHSA-23q8-4gq2-r274) | `pip:lmcache` | critical | no CVE anywhere | 0 | `0.5.8` |
| [GHSA-5gr7-4h6h-98w4](https://github.com/canonical/lxd/security/advisories/GHSA-5gr7-4h6h-98w4) | `go:github.com/canonical/lxd` | critical | CVE published, cited (`CVE-2026-140084`) | 0 | `5.21.10` |
| [GHSA-7m9w-cr38-h9m8](https://github.com/sebastienros/jint/security/advisories/GHSA-7m9w-cr38-h9m8) | `nuget:Jint` | high | no CVE anywhere | 1 | `4.18.2` |
| [GHSA-fv38-chg5-6pg2](https://github.com/pdm-project/pdm/security/advisories/GHSA-fv38-chg5-6pg2) | `pip:pdm` | high | no CVE anywhere | 1 | `–` |
| [GHSA-w4j9-f5hm-r74v](https://github.com/pdm-project/pdm/security/advisories/GHSA-w4j9-f5hm-r74v) | `pip:pdm` | high | no CVE anywhere | 1 | `2.29.6` |
| [GHSA-6g5c-x545-gx8v](https://github.com/bonigarcia/webdrivermanager/security/advisories/GHSA-6g5c-x545-gx8v) | `maven:io.github.bonigarcia:webdrivermanager` | high | no CVE anywhere | 1 | `6.4.1` |
| [GHSA-2pmx-fqfh-7m9p](https://github.com/WebReflection/flatted/security/advisories/GHSA-2pmx-fqfh-7m9p) | `npm:flatted` | high | no CVE anywhere | 1 | `3.5.0` |
| [GHSA-362p-2g6x-jgj9](https://github.com/WebReflection/flatted/security/advisories/GHSA-362p-2g6x-jgj9) | `npm:flatted` | high | no CVE anywhere | 1 | `3.5.0` |
| [GHSA-rpvg-j7px-h4mj](https://github.com/WebReflection/flatted/security/advisories/GHSA-rpvg-j7px-h4mj) | `npm:flatted` | high | no CVE anywhere | 1 | `3.5.0` |
| [GHSA-682m-9p92-v9q7](https://github.com/verbb/navigation/security/advisories/GHSA-682m-9p92-v9q7) | `composer:verbb/navigation` | high | no CVE anywhere | 1 | `1.4.34, 2.1.7, 3.0.24` |
| [GHSA-x7pw-jrgr-7wwq](https://github.com/verbb/formie/security/advisories/GHSA-x7pw-jrgr-7wwq) | `composer:verbb/formie` | high | no CVE anywhere | 1 | `2.2.44, 3.3.0` |
| [GHSA-wgrp-hp9f-pjmj](https://github.com/verbb/formie/security/advisories/GHSA-wgrp-hp9f-pjmj) | `composer:verbb/formie` | high | no CVE anywhere | 1 | `3.3.0` |
| [GHSA-73g3-6wx4-q77j](https://github.com/verbb/formie/security/advisories/GHSA-73g3-6wx4-q77j) | `composer:verbb/formie` | high | no CVE anywhere | 1 | `1.7.0, 2.2.44` |

…and 236 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-gf9r-rhg2-fj5v](https://github.com/FasterXML/jackson-dataformats-binary/security/advisories/GHSA-gf9r-rhg2-fj5v) | CVE-2026-104015 RESERVED -> PUBLISHED |
| [GHSA-v78r-6474-h7fm](https://github.com/rancher/fleet/security/advisories/GHSA-v78r-6474-h7fm) | CVE-2026-104616 RESERVED -> PUBLISHED |
| [GHSA-ww35-763r-jg22](https://github.com/FasterXML/jackson-dataformats-binary/security/advisories/GHSA-ww35-763r-jg22) | CVE-2026-104017 RESERVED -> PUBLISHED |
| [GHSA-vvjm-vc27-799r](https://github.com/FasterXML/jackson-core/security/advisories/GHSA-vvjm-vc27-799r) | CVE-2026-110729 RESERVED -> PUBLISHED |
| [GHSA-p4f5-76q4-ffq7](https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7) | cites CVE-2026-140097 (was none) |
| [GHSA-v36f-rjg3-3v46](https://github.com/faye/websocket-driver-node/security/advisories/GHSA-v36f-rjg3-3v46) | cites CVE-2026-140004 (was none) |
| [GHSA-2g6j-r8q9-5hr8](https://github.com/netty/netty/security/advisories/GHSA-2g6j-r8q9-5hr8) | cites CVE-2026-100666 (was none) |
| [GHSA-2rq8-3rm6-2w8f](https://github.com/remix-run/react-router/security/advisories/GHSA-2rq8-3rm6-2w8f) | cites CVE-2026-139995 (was none) |
| [GHSA-37g9-w4hg-h9qr](https://github.com/websockets/ws/security/advisories/GHSA-37g9-w4hg-h9qr) | cites CVE-2026-140009 (was none) |
| [GHSA-495p-pchh-r4mc](https://github.com/netty/netty/security/advisories/GHSA-495p-pchh-r4mc) | cites CVE-2026-100660 (was none) |
| [GHSA-5pqr-x9r9-jx3h](https://github.com/cesanta/mongoose/security/advisories/GHSA-5pqr-x9r9-jx3h) | cites CVE-2026-141472 (was none) |
| [GHSA-67p7-xj24-jfm9](https://github.com/faye/permessage-deflate-node/security/advisories/GHSA-67p7-xj24-jfm9) | cites CVE-2026-134813 (was none) |
| [GHSA-7487-9gcw-9w8w](https://github.com/faye/websocket-driver-node/security/advisories/GHSA-7487-9gcw-9w8w) | cites CVE-2026-140001 (was none) |
| [GHSA-94qh-77cf-mpqr](https://github.com/cesanta/mongoose/security/advisories/GHSA-94qh-77cf-mpqr) | cites CVE-2026-141511 (was none) |
| [GHSA-9g4r-f5gq-qjrr](https://github.com/faye/websocket-driver-node/security/advisories/GHSA-9g4r-f5gq-qjrr) | cites CVE-2026-140005 (was none) |
| [GHSA-c4gv-fww2-jp3r](https://github.com/faye/websocket-driver-node/security/advisories/GHSA-c4gv-fww2-jp3r) | cites CVE-2026-140003 (was none) |
| [GHSA-cc6x-ffm5-83wf](https://github.com/netty/netty/security/advisories/GHSA-cc6x-ffm5-83wf) | cites CVE-2026-62380 (was none) |
| [GHSA-ghv9-86vm-4v8m](https://github.com/moxystudio/node-cross-spawn/security/advisories/GHSA-ghv9-86vm-4v8m) | cites CVE-2026-137199 (was none) |
| [GHSA-hfr2-x62w-v49h](https://github.com/netty/netty/security/advisories/GHSA-hfr2-x62w-v49h) | cites CVE-2026-100664 (was none) |
| [GHSA-j7r2-xppq-m353](https://github.com/faye/websocket-driver-node/security/advisories/GHSA-j7r2-xppq-m353) | cites CVE-2026-140000 (was none) |
| [GHSA-jgph-cgq3-c627](https://github.com/netty/netty/security/advisories/GHSA-jgph-cgq3-c627) | cites CVE-2026-100663 (was none) |
| [GHSA-mj35-3qqm-q387](https://github.com/netty/netty/security/advisories/GHSA-mj35-3qqm-q387) | cites CVE-2026-100665 (was none) |
| [GHSA-p85m-gvr3-788c](https://github.com/netty/netty/security/advisories/GHSA-p85m-gvr3-788c) | cites CVE-2026-62243 (was none) |
| [GHSA-pvjx-v7vp-62vq](https://github.com/netty/netty/security/advisories/GHSA-pvjx-v7vp-62vq) | cites CVE-2026-93491 (was none) |
| [GHSA-pxwh-pcrm-vrm3](https://github.com/zcaceres/markdownify-mcp/security/advisories/GHSA-pxwh-pcrm-vrm3) | cites CVE-2026-137308 (was none) |

…and 152 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-r934-gc26-cjrx](https://github.com/RumenDamyanov/php-sitemap/security/advisories/GHSA-r934-gc26-cjrx) | `composer:rumenx/php-sitemap` | low | no CVE anywhere | 89 | `1.0.4` |
| [GHSA-3ph2-p5rh-cfm5](https://github.com/David-Crty/databasement/security/advisories/GHSA-3ph2-p5rh-cfm5) | `composer:databasement` | high | no CVE anywhere | 89 | `1.7.6` |
| [GHSA-hg7p-x7x2-xp2x](https://github.com/David-Crty/databasement/security/advisories/GHSA-hg7p-x7x2-xp2x) | `composer:databasement` | high | no CVE anywhere | 89 | `1.7.6` |
| [GHSA-rw44-5mq3-j4fp](https://github.com/1Panel-dev/MaxKB/security/advisories/GHSA-rw44-5mq3-j4fp) | `actions:1Panel-dev/MaxKB` | critical | no CVE anywhere | 89 | `v2.10.6-lts` |
| [GHSA-5fcx-wjp2-7wwg](https://github.com/1Panel-dev/MaxKB/security/advisories/GHSA-5fcx-wjp2-7wwg) | `actions:1Panel-dev/MaxKB` | high | no CVE anywhere | 89 | `v2.10.6-lts` |

629 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,271 repositories; 68,269 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 6,321 checked in the last 24 hours; 38,146 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
