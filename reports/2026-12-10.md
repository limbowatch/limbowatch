# Limbo Tracker daily report — 2026-12-10

Generated 2026-12-10 06:44:33 UTC; changes since 2026-12-09 06:40:11 UTC.

## Now

- **14,865 advisories in limbo** (+390 since the last report: 361 newly published, 53 older ones found for the first time, 63 left limbo, +39 other changes): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 9,232 with no CVE anywhere · 501 citing a CVE that's still only reserved · 1,914 with a CVE from another CNA they don't cite
  - severity: 1,227 critical, 5,699 high, 6,413 medium, 1,526 low · median wait so far 51.3 days
- **18,198 more are likely permanent** (+205 since the last report: 178 newly published, 31 older ones found for the first time, 4 left limbo): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **361 newly published** advisories entered limbo.
- 53 older advisories were found for the first time (35 in newly watched repos).
- **Left limbo** (likely permanent included): 67 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 92 advisories in all in this period, from any repository.
- **CVE changes:** 162 (54 reserved CVEs published, 8 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-6vxm-7qrf-6c5x](https://github.com/widgetti/ipyvue/security/advisories/GHSA-6vxm-7qrf-6c5x) | `pip:ipyvue` | critical | no CVE anywhere | 1 | `1.14.0, 3.2.0` |
| [GHSA-cqf7-v3j5-hgjc](https://github.com/emlog/emlog/security/advisories/GHSA-cqf7-v3j5-hgjc) | `composer:emlog/emlog` | critical | no CVE anywhere | 0 | `–` |
| [GHSA-r68m-9j4f-xcvp](https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-r68m-9j4f-xcvp) | `maven:org.xwiki.platform:xwiki-platform-repository-server-ui` | critical | CVE published, cited (`CVE-2026-148717`) | 0 | `16.10.18, 17.10.10, 18.4.1` |
| [GHSA-357c-qj2j-3229](https://github.com/Budibase/budibase/security/advisories/GHSA-357c-qj2j-3229) | `npm:@budibase/server` | critical | no CVE anywhere | 0 | `4.5.0` |
| [GHSA-jrf4-9rqv-jq54](https://github.com/convex/convex-auth/security/advisories/GHSA-jrf4-9rqv-jq54) | `npm:@convex-dev/auth` | critical | no CVE anywhere | 0 | `0.0.100` |
| [GHSA-2rvq-qw9x-f762](https://github.com/convex/convex-auth/security/advisories/GHSA-2rvq-qw9x-f762) | `npm:@convex-dev/auth` | critical | no CVE anywhere | 0 | `0.0.100` |
| [GHSA-4c7h-gxgm-3xqj](https://github.com/LMCache/LMCache/security/advisories/GHSA-4c7h-gxgm-3xqj) | `pip:lmcache` | critical | no CVE anywhere | 0 | `0.5.8` |
| [GHSA-3286-9922-cjp3](https://github.com/open-policy-agent/opa/security/advisories/GHSA-3286-9922-cjp3) | `go:github.com/open-policy-agent/opa, other:OPA` | critical | no CVE anywhere | 0 | `1.23.2` |
| [GHSA-7hp6-x937-j76h](https://github.com/e107inc/e107/security/advisories/GHSA-7hp6-x937-j76h) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.14` |
| [GHSA-fhg5-g45g-46g5](https://github.com/e107inc/e107/security/advisories/GHSA-fhg5-g45g-46g5) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.14` |
| [GHSA-g32q-hq57-555m](https://github.com/e107inc/e107/security/advisories/GHSA-g32q-hq57-555m) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.14` |
| [GHSA-gg9g-f32f-g95f](https://github.com/e107inc/e107/security/advisories/GHSA-gg9g-f32f-g95f) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.14` |
| [GHSA-ghw7-8q2g-fj87](https://github.com/e107inc/e107/security/advisories/GHSA-ghw7-8q2g-fj87) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.14` |
| [GHSA-hfm6-mqff-8jjq](https://github.com/e107inc/e107/security/advisories/GHSA-hfm6-mqff-8jjq) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.14` |
| [GHSA-q8rv-ggxp-xq8m](https://github.com/e107inc/e107/security/advisories/GHSA-q8rv-ggxp-xq8m) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.14` |
| [GHSA-vvjp-28v6-qppr](https://github.com/e107inc/e107/security/advisories/GHSA-vvjp-28v6-qppr) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.14` |
| [GHSA-82rm-wp68-gwgx](https://github.com/e107inc/e107/security/advisories/GHSA-82rm-wp68-gwgx) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.14` |
| [GHSA-4v88-2hrp-q3gc](https://github.com/e107inc/e107/security/advisories/GHSA-4v88-2hrp-q3gc) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.14` |
| [GHSA-5wj2-73mw-rw25](https://github.com/e107inc/e107/security/advisories/GHSA-5wj2-73mw-rw25) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.14` |
| [GHSA-cxmc-396q-4fgq](https://github.com/e107inc/e107/security/advisories/GHSA-cxmc-396q-4fgq) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.14` |
| [GHSA-fv6g-x5mm-82g7](https://github.com/e107inc/e107/security/advisories/GHSA-fv6g-x5mm-82g7) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.14` |
| [GHSA-r6h9-gxf3-84p2](https://github.com/e107inc/e107/security/advisories/GHSA-r6h9-gxf3-84p2) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.14` |
| [GHSA-mvf8-2vgc-8v6h](https://github.com/e107inc/e107/security/advisories/GHSA-mvf8-2vgc-8v6h) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.14` |
| [GHSA-xq4f-5vwr-c8rw](https://github.com/e107inc/e107/security/advisories/GHSA-xq4f-5vwr-c8rw) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.14` |
| [GHSA-qm5x-j6f2-x44w](https://github.com/Automattic/node-canvas/security/advisories/GHSA-qm5x-j6f2-x44w) | `npm:canvas` | critical | no CVE anywhere | 0 | `3.2.5, 4.0.0-rc5` |

…and 336 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-48c6-42cv-7fqx](https://github.com/Taskosaur/Taskosaur/security/advisories/GHSA-48c6-42cv-7fqx) | CVE-2026-77509 RESERVED -> PUBLISHED |
| [GHSA-855p-r2x5-fv5q](https://github.com/EVerest/EVerest/security/advisories/GHSA-855p-r2x5-fv5q) | CVE-2026-63624 RESERVED -> PUBLISHED |
| [GHSA-c84m-p8px-4wpx](https://github.com/spiral/framework/security/advisories/GHSA-c84m-p8px-4wpx) | CVE-2026-77402 RESERVED -> PUBLISHED |
| [GHSA-fjwc-33jp-r5xr](https://github.com/Taskosaur/Taskosaur/security/advisories/GHSA-fjwc-33jp-r5xr) | CVE-2026-77513 RESERVED -> PUBLISHED |
| [GHSA-qvrw-9585-275f](https://github.com/inex/IXP-Manager/security/advisories/GHSA-qvrw-9585-275f) | CVE-2026-83824 RESERVED -> PUBLISHED |
| [GHSA-42mp-m8rq-6rgj](https://github.com/netty/netty/security/advisories/GHSA-42mp-m8rq-6rgj) | CVE-2026-147419 RESERVED -> PUBLISHED |
| [GHSA-45h7-34qq-rc6g](https://github.com/netty/netty/security/advisories/GHSA-45h7-34qq-rc6g) | CVE-2026-147411 RESERVED -> PUBLISHED |
| [GHSA-4vvp-q6m9-pw5v](https://github.com/netty/netty/security/advisories/GHSA-4vvp-q6m9-pw5v) | CVE-2026-147406 RESERVED -> PUBLISHED |
| [GHSA-55x7-cxhh-m8j3](https://github.com/l3montree-dev/devguard/security/advisories/GHSA-55x7-cxhh-m8j3) | CVE-2026-63480 RESERVED -> PUBLISHED |
| [GHSA-5c2x-34h2-3v55](https://github.com/EVerest/EVerest/security/advisories/GHSA-5c2x-34h2-3v55) | CVE-2026-40932 RESERVED -> PUBLISHED |
| [GHSA-67x3-r85f-822r](https://github.com/NationalSecurityAgency/skills-service/security/advisories/GHSA-67x3-r85f-822r) | CVE-2026-63013 RESERVED -> PUBLISHED |
| [GHSA-7rc6-jpf2-2wcw](https://github.com/pydantic/pydantic-ai/security/advisories/GHSA-7rc6-jpf2-2wcw) | CVE-2026-148141 RESERVED -> PUBLISHED |
| [GHSA-84gx-4cj4-rm7q](https://github.com/netty/netty/security/advisories/GHSA-84gx-4cj4-rm7q) | CVE-2026-147425 RESERVED -> PUBLISHED |
| [GHSA-88pj-cgpg-492r](https://github.com/facelessuser/bracex/security/advisories/GHSA-88pj-cgpg-492r) | CVE-2026-62980 RESERVED -> PUBLISHED |
| [GHSA-8hq6-r8cw-gqwh](https://github.com/grokability/snipe-it/security/advisories/GHSA-8hq6-r8cw-gqwh) | CVE-2026-130175 RESERVED -> PUBLISHED |
| [GHSA-97m3-fcc5-v5r2](https://github.com/Taskosaur/Taskosaur/security/advisories/GHSA-97m3-fcc5-v5r2) | CVE-2026-77510 RESERVED -> PUBLISHED |
| [GHSA-c6m7-2c78-p2m5](https://github.com/Taskosaur/Taskosaur/security/advisories/GHSA-c6m7-2c78-p2m5) | CVE-2026-77512 RESERVED -> PUBLISHED |
| [GHSA-f5rx-pv38-28f9](https://github.com/facelessuser/bracex/security/advisories/GHSA-f5rx-pv38-28f9) | CVE-2026-63185 RESERVED -> PUBLISHED |
| [GHSA-gggc-vwmj-53wp](https://github.com/EVerest/EVerest/security/advisories/GHSA-gggc-vwmj-53wp) | CVE-2026-54169 RESERVED -> PUBLISHED |
| [GHSA-gx26-q78q-6hxr](https://github.com/NationalSecurityAgency/skills-service/security/advisories/GHSA-gx26-q78q-6hxr) | CVE-2026-92148 RESERVED -> PUBLISHED |
| [GHSA-gxhm-8569-26mq](https://github.com/l3montree-dev/devguard/security/advisories/GHSA-gxhm-8569-26mq) | CVE-2026-77566 RESERVED -> PUBLISHED |
| [GHSA-m586-9w8m-j724](https://github.com/Taskosaur/Taskosaur/security/advisories/GHSA-m586-9w8m-j724) | CVE-2026-77511 RESERVED -> PUBLISHED |
| [GHSA-m735-6r63-9h7q](https://github.com/opena2a-org/agent-identity-management/security/advisories/GHSA-m735-6r63-9h7q) | CVE-2026-82400 RESERVED -> PUBLISHED |
| [GHSA-mwr9-98r5-gcqr](https://github.com/EVerest/EVerest/security/advisories/GHSA-mwr9-98r5-gcqr) | CVE-2026-63507 RESERVED -> PUBLISHED |
| [GHSA-q3p5-v4g2-85hm](https://github.com/facelessuser/bracex/security/advisories/GHSA-q3p5-v4g2-85hm) | CVE-2026-62981 RESERVED -> PUBLISHED |

…and 137 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-w68x-wjp2-mwc9](https://github.com/PrestaShop/productcomments/security/advisories/GHSA-w68x-wjp2-mwc9) | `composer:prestashop/productcomments` | high | no CVE anywhere | 89 | `8.0.1` |
| [GHSA-7v7p-7w92-5m74](https://github.com/inspektor-gadget/inspektor-gadget/security/advisories/GHSA-7v7p-7w92-5m74) | `go:github.com/inspektor-gadget/inspektor-gadget` | low | no CVE anywhere | 89 | `v0.55.1` |
| [GHSA-46wr-66jx-fr4g](https://github.com/inspektor-gadget/inspektor-gadget/security/advisories/GHSA-46wr-66jx-fr4g) | `go:github.com/inspektor-gadget/inspektor-gadget` | medium | no CVE anywhere | 89 | `v0.55.1` |
| [GHSA-55m4-gj6h-q6rc](https://github.com/frappe/frappe/security/advisories/GHSA-55m4-gj6h-q6rc) | `pip:frappe` | medium | CVE published by another CNA, not cited (`CVE-2026-109600`) | 89 | `16.31.0, 15.118.0` |
| [GHSA-ww75-g8rr-cqqv](https://github.com/daptin/daptin/security/advisories/GHSA-ww75-g8rr-cqqv) | `go:github.com/daptin/daptin` | high | no CVE anywhere | 89 | `0.13.8` |

646 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,599 repositories; 68,598 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 28,342 checked in the last 24 hours; 38,447 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
