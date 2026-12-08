# Limbo Tracker daily report — 2026-12-08

Generated 2026-12-08 06:52:27 UTC; changes since 2026-12-07 06:37:58 UTC.

## Now

- **14,232 advisories in limbo** (+206 since the last report: 181 newly published, 39 older ones found for the first time, 15 left limbo, 1 moved in from likely permanent): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 8,787 with no CVE anywhere · 511 citing a CVE that's still only reserved · 1,833 with a CVE from another CNA they don't cite
  - severity: 1,183 critical, 5,491 high, 6,108 medium, 1,450 low · median wait so far 53.0 days
- **17,850 more are likely permanent** (+134 since the last report: 110 newly published, 26 older ones found for the first time, 1 left limbo, 1 moved to the in-limbo count): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **181 newly published** advisories entered limbo.
- 39 older advisories were found for the first time (8 in newly watched repos).
- **Left limbo** (likely permanent included): 16 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 18 advisories in all in this period, from any repository.
- **CVE changes:** 82 (54 reserved CVEs published, 13 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-4rm2-5fhf-r98h](https://github.com/goshs-labs/goshs/security/advisories/GHSA-4rm2-5fhf-r98h) | `go:goshs.de/goshs/v2` | critical | no CVE anywhere | 0 | `v2.1.9` |
| [GHSA-g2gx-9q2c-f477](https://github.com/xyproto/algernon/security/advisories/GHSA-g2gx-9q2c-f477) | `go:github.com/xyproto/algernon` | critical | no CVE anywhere | 0 | `1.19.1` |
| [GHSA-w35m-cw7f-6fpm](https://github.com/team-alembic/ash_authentication/security/advisories/GHSA-w35m-cw7f-6fpm) | `erlang:ash_authentication` | critical | CVE published, cited (`CVE-2026-142372`) | 0 | `4.15.3, 5.0.0-rc.20` |
| [GHSA-ph5j-43wj-rccx](https://github.com/httprb/http/security/advisories/GHSA-ph5j-43wj-rccx) | `rubygems:http` | high | no CVE anywhere | 1 | `6.0.5` |
| [GHSA-5hp9-2p37-89mq](https://github.com/minimagick/minimagick/security/advisories/GHSA-5hp9-2p37-89mq) | `rubygems:mini_magick` | high | no CVE anywhere | 1 | `5.4.1` |
| [GHSA-6wqx-h379-jg8r](https://github.com/imagescript/ImageScript/security/advisories/GHSA-6wqx-h379-jg8r) | `npm:imagescript` | high | no CVE anywhere | 1 | `4.2.2, 3.20.6` |
| [GHSA-7jrj-346p-74mh](https://github.com/helm/helm/security/advisories/GHSA-7jrj-346p-74mh) | `go:helm.sh/helm/v4` | high | no CVE anywhere | 1 | `4.3.3` |
| [GHSA-59v6-83r4-9883](https://github.com/logto-io/logto/security/advisories/GHSA-59v6-83r4-9883) | `npm:@logto/core, npm:@logto/core-kit` | high | no CVE anywhere | 0 | `1.47.0, 2.15.0` |
| [GHSA-688q-3jc9-xcwj](https://github.com/logto-io/logto/security/advisories/GHSA-688q-3jc9-xcwj) | `npm:@logto/core` | high | no CVE anywhere | 0 | `1.47.0` |
| [GHSA-7pwr-23v9-vqqq](https://github.com/logto-io/logto/security/advisories/GHSA-7pwr-23v9-vqqq) | `npm:@logto/connector-smtp, npm:@logto/core` | high | no CVE anywhere | 0 | `1.5.7, 1.47.0` |
| [GHSA-9j7f-vqr7-2w32](https://github.com/logto-io/logto/security/advisories/GHSA-9j7f-vqr7-2w32) | `npm:@logto/core` | high | no CVE anywhere | 0 | `1.47.0` |
| [GHSA-q2cp-fxqr-p6x9](https://github.com/logto-io/logto/security/advisories/GHSA-q2cp-fxqr-p6x9) | `npm:@logto/core` | high | no CVE anywhere | 0 | `1.47.0` |
| [GHSA-rvvw-pm5j-56jp](https://github.com/logto-io/logto/security/advisories/GHSA-rvvw-pm5j-56jp) | `npm:@logto/core, npm:@logto/core-kit` | high | no CVE anywhere | 0 | `2.15.0, 1.47.0` |
| [GHSA-pfmh-jvpm-mfww](https://github.com/authorizerdev/authorizer/security/advisories/GHSA-pfmh-jvpm-mfww) | `go:github.com/authorizerdev/authorizer` | high | no CVE anywhere | 0 | `2.5.1` |
| [GHSA-cmgr-fmjj-8w7m](https://github.com/authorizerdev/authorizer/security/advisories/GHSA-cmgr-fmjj-8w7m) | `go:github.com/authorizerdev/authorizer` | high | no CVE anywhere | 0 | `2.5.1` |
| [GHSA-24qm-mqvr-qg85](https://github.com/isomorphic-git/isomorphic-git/security/advisories/GHSA-24qm-mqvr-qg85) | `npm:isomorphic-git` | high | CVE published by another CNA, not cited (`CVE-2026-146601`) | 0 | `1.45.1` |
| [GHSA-wgcq-p53h-vqxm](https://github.com/goshs-labs/goshs/security/advisories/GHSA-wgcq-p53h-vqxm) | `go:goshs.de/goshs/v2` | high | no CVE anywhere | 0 | `v2.1.9` |
| [GHSA-8mj6-8x47-4hpj](https://github.com/goshs-labs/goshs/security/advisories/GHSA-8mj6-8x47-4hpj) | `go:goshs.de/goshs/v2` | high | no CVE anywhere | 0 | `v2.1.9` |
| [GHSA-xr6w-9jwq-g42r](https://github.com/CloudburstMC/Protocol/security/advisories/GHSA-xr6w-9jwq-g42r) | `maven:org.cloudburstmc.protocol:bedrock-codec` | high | no CVE anywhere | 0 | `3.0.0.Beta15-SNAPSHOT` |
| [GHSA-x338-5v2g-5c6g](https://github.com/CloudburstMC/Protocol/security/advisories/GHSA-x338-5v2g-5c6g) | `maven:org.cloudburstmc.protocol:bedrock-codec` | high | no CVE anywhere | 0 | `3.0.0.Beta15-SNAPSHOT` |
| [GHSA-2xxc-ghr7-95ph](https://github.com/CloudburstMC/Protocol/security/advisories/GHSA-2xxc-ghr7-95ph) | `maven:org.cloudburstmc.protocol:bedrock-codec, maven:org.…` | high | no CVE anywhere | 0 | `3.0.0.Beta15-SNAPSHOT` |
| [GHSA-x3mg-f94x-6pvc](https://github.com/CloudburstMC/Protocol/security/advisories/GHSA-x3mg-f94x-6pvc) | `maven:org.cloudburstmc.protocol:bedrock-connection` | high | no CVE anywhere | 0 | `3.0.0.Beta15-SNAPSHOT` |
| [GHSA-m355-rhv7-2qvr](https://github.com/CloudburstMC/Network/security/advisories/GHSA-m355-rhv7-2qvr) | `maven:org.cloudburstmc.netty:netty-transport-nethernet` | high | no CVE anywhere | 0 | `2.0.0.CR5-SNAPSHOT` |
| [GHSA-rw2w-7wjx-g35c](https://github.com/CloudburstMC/Network/security/advisories/GHSA-rw2w-7wjx-g35c) | `maven:org.cloudburstmc.netty:netty-transport-nethernet` | high | no CVE anywhere | 0 | `2.0.0.CR5-SNAPSHOT` |
| [GHSA-f4x4-qhcf-rrwh](https://github.com/hexpm/hex_core/security/advisories/GHSA-f4x4-qhcf-rrwh) | `erlang:hex_core, other:hex, other:rebar3` | high | CVE published, cited (`CVE-2026-141137`) | 0 | `0.22.0` |

…and 156 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-2grc-qr7q-6m36](https://github.com/gogs/gogs/security/advisories/GHSA-2grc-qr7q-6m36) | CVE-2026-82401 RESERVED -> PUBLISHED |
| [GHSA-5hrj-7fc3-cmx9](https://github.com/mustache/mustache/security/advisories/GHSA-5hrj-7fc3-cmx9) | CVE-2026-130001 RESERVED -> PUBLISHED |
| [GHSA-68x5-h4fj-7x4j](https://github.com/Sylius/PayPalPlugin/security/advisories/GHSA-68x5-h4fj-7x4j) | CVE-2026-97388 RESERVED -> PUBLISHED |
| [GHSA-h9jm-vfr6-ppcp](https://github.com/versity/versitygw/security/advisories/GHSA-h9jm-vfr6-ppcp) | CVE-2026-64854 RESERVED -> PUBLISHED |
| [GHSA-rh46-vc3j-w2w3](https://github.com/openbao/openbao/security/advisories/GHSA-rh46-vc3j-w2w3) | CVE-2026-104088 RESERVED -> PUBLISHED |
| [GHSA-2756-j7rr-9464](https://github.com/ZJONSSON/node-unzipper/security/advisories/GHSA-2756-j7rr-9464) | CVE-2026-59972 RESERVED -> PUBLISHED |
| [GHSA-32cf-mp5x-gv7j](https://github.com/silverstripe/silverstripe-advancedworkflow/security/advisories/GHSA-32cf-mp5x-gv7j) | CVE-2026-88990 RESERVED -> PUBLISHED |
| [GHSA-374v-j3m9-frpm](https://github.com/nyaruka/phonenumbers/security/advisories/GHSA-374v-j3m9-frpm) | CVE-2026-81193 RESERVED -> PUBLISHED |
| [GHSA-3pfc-79r8-p8r7](https://github.com/ray-project/ray/security/advisories/GHSA-3pfc-79r8-p8r7) | CVE-2026-126195 RESERVED -> PUBLISHED |
| [GHSA-48hm-4h8j-58fg](https://github.com/qax-os/excelize/security/advisories/GHSA-48hm-4h8j-58fg) | CVE-2026-104819 RESERVED -> PUBLISHED |
| [GHSA-4j3m-92w4-89g3](https://github.com/versity/versitygw/security/advisories/GHSA-4j3m-92w4-89g3) | CVE-2026-64853 RESERVED -> PUBLISHED |
| [GHSA-5r4m-2pw8-7gvw](https://github.com/florianholzapfel/express-restify-mongoose/security/advisories/GHSA-5r4m-2pw8-7gvw) | CVE-2026-85281 RESERVED -> PUBLISHED |
| [GHSA-647v-fx48-f595](https://github.com/Secreto31126/whatsapp-api-js/security/advisories/GHSA-647v-fx48-f595) | CVE-2026-84991 RESERVED -> PUBLISHED |
| [GHSA-6rrj-86cw-gg9j](https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-6rrj-86cw-gg9j) | CVE-2026-77245 RESERVED -> PUBLISHED |
| [GHSA-7fcv-4hr6-54fw](https://github.com/mobile-next/mobile-mcp/security/advisories/GHSA-7fcv-4hr6-54fw) | CVE-2026-108391 RESERVED -> PUBLISHED |
| [GHSA-8f3c-h6mw-83ch](https://github.com/silverstripe/silverstripe-userforms/security/advisories/GHSA-8f3c-h6mw-83ch) | CVE-2026-88991 RESERVED -> PUBLISHED |
| [GHSA-8w7m-q6hg-mfqm](https://github.com/imgproxy/imgproxy/security/advisories/GHSA-8w7m-q6hg-mfqm) | CVE-2026-115582 RESERVED -> PUBLISHED |
| [GHSA-f5mx-f697-fcp9](https://github.com/esphome/esphome/security/advisories/GHSA-f5mx-f697-fcp9) | CVE-2026-110781 RESERVED -> PUBLISHED |
| [GHSA-grm3-hcqf-hm28](https://github.com/EverMind-AI/EverOS/security/advisories/GHSA-grm3-hcqf-hm28) | CVE-2026-115875 RESERVED -> PUBLISHED |
| [GHSA-h8wf-g76c-wjwg](https://github.com/agentfront/frontmcp/security/advisories/GHSA-h8wf-g76c-wjwg) | CVE-2026-67534 RESERVED -> PUBLISHED |
| [GHSA-q4wx-wj4j-4657](https://github.com/OpenIdentityPlatform/OpenDJ/security/advisories/GHSA-q4wx-wj4j-4657) | CVE-2026-62375 RESERVED -> PUBLISHED |
| [GHSA-r9qp-pqx5-8369](https://github.com/contao/contao/security/advisories/GHSA-r9qp-pqx5-8369) | CVE-2026-104883 RESERVED -> PUBLISHED |
| [GHSA-x88r-fhx7-52h6](https://github.com/cbcoutinho/nextcloud-mcp-server/security/advisories/GHSA-x88r-fhx7-52h6) | CVE-2026-62970 RESERVED -> PUBLISHED |
| [GHSA-23w9-4pg3-xwm3](https://github.com/contao/contao/security/advisories/GHSA-23w9-4pg3-xwm3) | CVE-2026-104882 RESERVED -> PUBLISHED |
| [GHSA-2cjj-h43h-m6xj](https://github.com/Phala-Network/dcap-qvl/security/advisories/GHSA-2cjj-h43h-m6xj) | CVE-2026-102355 RESERVED -> PUBLISHED |

…and 57 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-4pp3-559j-c5c2](https://github.com/authlib/joserfc/security/advisories/GHSA-4pp3-559j-c5c2) | `pip:joserfc` | critical | CVE published, cited (`CVE-2026-102946`) | 89 | `1.7.4` |
| [GHSA-fwp7-38wp-mmxw](https://github.com/haraldk/TwelveMonkeys/security/advisories/GHSA-fwp7-38wp-mmxw) | `maven:com.twelvemonkeys.imageio:imageio-dds` | medium | no CVE anywhere | 89 | `3.15.0` |
| [GHSA-cc6h-c8m4-hgrx](https://github.com/parse-community/parse-server/security/advisories/GHSA-cc6h-c8m4-hgrx) | `npm:parse-server` | high | CVE published by another CNA, not cited (`CVE-2026-100631`) | 89 | `9.10.1-alpha.9, 8.6.90` |
| [GHSA-3r3r-2xcx-4r3c](https://github.com/l3montree-dev/devguard/security/advisories/GHSA-3r3r-2xcx-4r3c) | `go:github.com/l3montree-dev/devguard` | high | no CVE anywhere | 89 | `v1.12.5` |
| [GHSA-x528-5fqg-23p9](https://github.com/l3montree-dev/devguard/security/advisories/GHSA-x528-5fqg-23p9) | `go:github.com/l3montree-dev/devguard, oci:devguard` | low | no CVE anywhere | 89 | `v1.9.1` |

632 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,564 repositories; 68,562 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 21,970 checked in the last 24 hours; 38,311 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
