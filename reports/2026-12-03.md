# Limbo Tracker daily report — 2026-12-03

Generated 2026-12-03 06:39:18 UTC; changes since 2026-12-02 03:14:02 UTC.

## Now

- **13,306 advisories in limbo** (+176 since the last report: 190 newly published, 17 older ones found for the first time, 28 left limbo, 3 moved to likely permanent): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 8,017 with no CVE anywhere · 567 citing a CVE that's still only reserved · 1,701 with a CVE from another CNA they don't cite
  - severity: 1,138 critical, 5,125 high, 5,675 medium, 1,368 low · median wait so far 54.7 days
- **17,324 more are likely permanent** (+131 since the last report: 121 newly published, 7 older ones found for the first time, 0 left limbo, 3 moved in from the in-limbo count): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **190 newly published** advisories entered limbo.
- 17 older advisories were found for the first time (14 in newly watched repos).
- **Left limbo** (likely permanent included): 28 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 38 advisories in all in this period, from any repository.
- **CVE changes:** 125 (29 reserved CVEs published, 24 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-wmhm-p8gw-jwmf](https://github.com/yiisoft/yii/security/advisories/GHSA-wmhm-p8gw-jwmf) | `composer:yiisoft/yii` | critical | CVE reserved (RBP) (`CVE-2026-135395`) | 1 | `1.1.33` |
| [GHSA-826r-wj9m-pgcv](https://github.com/goshs-labs/goshs/security/advisories/GHSA-826r-wj9m-pgcv) | `go:goshs.de/goshs/v2` | critical | no CVE anywhere | 0 | `v2.1.9` |
| [GHSA-9c2c-hxwj-c5jr](https://github.com/vitessio/vitess/security/advisories/GHSA-9c2c-hxwj-c5jr) | `go:vitess.io/vitess, other:Vitess` | critical | no CVE anywhere | 0 | `0.23.9, 0.24.6, 23.0.9, 24.0.6` |
| [GHSA-g2q9-fjm7-cmm3](https://github.com/ontola/atomic-server/security/advisories/GHSA-g2q9-fjm7-cmm3) | `rust:atomic-server` | critical | no CVE anywhere | 0 | `0.40.4` |
| [GHSA-529r-6pw2-2qwx](https://github.com/readthedocs/readthedocs.org/security/advisories/GHSA-529r-6pw2-2qwx) | `pip:read the docs` | critical | no CVE anywhere | 0 | `2026.12.01` |
| [GHSA-8294-qrgq-r2pw](https://github.com/convex/convex-auth/security/advisories/GHSA-8294-qrgq-r2pw) | `npm:@convex-dev/auth` | critical | no CVE anywhere | 0 | `0.0.99` |
| [GHSA-v5f6-vr9p-5pr6](https://github.com/convex/convex-auth/security/advisories/GHSA-v5f6-vr9p-5pr6) | `npm:@convex-dev/auth` | critical | no CVE anywhere | 0 | `0.0.99` |
| [GHSA-57rx-5599-pcjv](https://github.com/tuwukee/jwt_sessions/security/advisories/GHSA-57rx-5599-pcjv) | `rubygems:jwt_sessions` | high | no CVE anywhere | 1 | `3.4.1` |
| [GHSA-wv85-f25f-3xjh](https://github.com/neo4j-contrib/neo4j-apoc-procedures/security/advisories/GHSA-wv85-f25f-3xjh) | `maven:org.neo4j.procedure:apoc-extended` | high | CVE published, cited (`CVE-2026-135130`) | 1 | `5.26.5, 2026.10.0` |
| [GHSA-xr87-hm5c-qpwp](https://github.com/faye/websocket-driver-ruby/security/advisories/GHSA-xr87-hm5c-qpwp) | `rubygems:websocket-driver` | high | no CVE anywhere | 1 | `0.9.2` |
| [GHSA-q3c8-h5pg-2836](https://github.com/faye/websocket-driver-ruby/security/advisories/GHSA-q3c8-h5pg-2836) | `rubygems:websocket-driver` | high | no CVE anywhere | 1 | `0.9.2` |
| [GHSA-77mj-gj9q-wrg9](https://github.com/onury/accesscontrol/security/advisories/GHSA-77mj-gj9q-wrg9) | `npm:accesscontrol` | high | no CVE anywhere | 1 | `3.1.3` |
| [GHSA-g35w-vq7x-8qcv](https://github.com/cedarcode/webauthn-ruby/security/advisories/GHSA-g35w-vq7x-8qcv) | `rubygems:webauthn` | high | no CVE anywhere | 1 | `3.5.1, 3.4.4, 3.3.1, 2.5.3` |
| [GHSA-8297-66g2-6hqr](https://github.com/solspace/craft-freeform/security/advisories/GHSA-8297-66g2-6hqr) | `composer:solspace/craft-freeform` | high | no CVE anywhere | 1 | `5.19.1` |
| [GHSA-7cw4-q2mj-5cvg](https://github.com/solspace/craft-freeform/security/advisories/GHSA-7cw4-q2mj-5cvg) | `composer:solspace/craft-freeform` | high | no CVE anywhere | 1 | `5.19.1` |
| [GHSA-5mv5-vr5f-hmvr](https://github.com/fastify/busboy/security/advisories/GHSA-5mv5-vr5f-hmvr) | `npm:@fastify/busboy` | high | CVE published, cited (`CVE-2026-135275`) | 0 | `3.2.7` |
| [GHSA-j98v-3g4j-gvmp](https://github.com/jettison-json/jettison/security/advisories/GHSA-j98v-3g4j-gvmp) | `maven:org.codehaus.jettison:jettison` | high | no CVE anywhere | 0 | `1.5.8` |
| [GHSA-3r32-mxf7-5p83](https://github.com/rmosolgo/graphql-ruby/security/advisories/GHSA-3r32-mxf7-5p83) | `rubygems:graphql-c_parser` | high | no CVE anywhere | 0 | `1.2.1` |
| [GHSA-g7rc-vx3r-pq9j](https://github.com/robotraconteur/robotraconteur/security/advisories/GHSA-g7rc-vx3r-pq9j) | `go:github.com/robotraconteur/robotraconteur_go, nuget:Rob…` | high | no CVE anywhere | 0 | `1.3.2, 0.1.2` |
| [GHSA-67jq-5q8f-jmgr](https://github.com/dunglas/mercure/security/advisories/GHSA-67jq-5q8f-jmgr) | `go:github.com/dunglas/mercure` | high | no CVE anywhere | 0 | `1.1.7` |
| [GHSA-p2f7-8293-4xm5](https://github.com/dunglas/mercure/security/advisories/GHSA-p2f7-8293-4xm5) | `go:github.com/dunglas/mercure, go:github.com/dunglas/merc…` | high | no CVE anywhere | 0 | `1.1.7` |
| [GHSA-65rj-8f2v-m5g4](https://github.com/dunglas/mercure/security/advisories/GHSA-65rj-8f2v-m5g4) | `go:github.com/dunglas/mercure` | high | no CVE anywhere | 0 | `1.1.7` |
| [GHSA-qcrf-69wp-qjjr](https://github.com/dunglas/mercure/security/advisories/GHSA-qcrf-69wp-qjjr) | `go:github.com/dunglas/mercure` | high | no CVE anywhere | 0 | `1.1.7` |
| [GHSA-hghw-8gfj-4rp7](https://github.com/dunglas/mercure/security/advisories/GHSA-hghw-8gfj-4rp7) | `go:github.com/dunglas/mercure` | high | no CVE anywhere | 0 | `1.1.7` |
| [GHSA-43qx-4w4f-26x2](https://github.com/dvsekhvalnov/jose2go/security/advisories/GHSA-43qx-4w4f-26x2) | `go:github.com/dvsekhvalnov/jose2go` | high | no CVE anywhere | 0 | `1.12` |

…and 165 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-743w-g9pf-8p94](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-743w-g9pf-8p94) | CVE-2026-69178 RESERVED -> PUBLISHED |
| [GHSA-7wwv-x6mc-pxqx](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-7wwv-x6mc-pxqx) | CVE-2026-69179 RESERVED -> PUBLISHED |
| [GHSA-g879-4j4f-6vj7](https://github.com/docker/mcp-gateway/security/advisories/GHSA-g879-4j4f-6vj7) | CVE-2026-76092 RESERVED -> PUBLISHED |
| [GHSA-mqq5-qh4g-2g8g](https://github.com/docker/mcp-gateway/security/advisories/GHSA-mqq5-qh4g-2g8g) | CVE-2026-76099 RESERVED -> PUBLISHED |
| [GHSA-rxg2-q8m5-6fgq](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-rxg2-q8m5-6fgq) | CVE-2026-77612 RESERVED -> PUBLISHED |
| [GHSA-vmrr-v4xp-42cx](https://github.com/ondata/ckan-mcp-server/security/advisories/GHSA-vmrr-v4xp-42cx) | CVE-2026-76812 RESERVED -> PUBLISHED |
| [GHSA-34gp-w56h-r2mv](https://github.com/SylphxAI/anymd/security/advisories/GHSA-34gp-w56h-r2mv) | CVE-2026-75519 RESERVED -> PUBLISHED |
| [GHSA-38f8-m897-jm7w](https://github.com/ondata/ckan-mcp-server/security/advisories/GHSA-38f8-m897-jm7w) | CVE-2026-76811 RESERVED -> PUBLISHED |
| [GHSA-3m5g-3j68-ghvp](https://github.com/awcodes/filament-curator/security/advisories/GHSA-3m5g-3j68-ghvp) | CVE-2026-103920 RESERVED -> PUBLISHED |
| [GHSA-6m8f-w97w-99h7](https://github.com/docker/mcp-gateway/security/advisories/GHSA-6m8f-w97w-99h7) | CVE-2026-76094 RESERVED -> PUBLISHED |
| [GHSA-82c8-2w33-xggc](https://github.com/ash-project/ash/security/advisories/GHSA-82c8-2w33-xggc) | CVE-2026-126333 RESERVED -> PUBLISHED |
| [GHSA-85xv-49qm-66hh](https://github.com/ash-project/ash/security/advisories/GHSA-85xv-49qm-66hh) | CVE-2026-135701 RESERVED -> PUBLISHED |
| [GHSA-m257-f4fp-gr9f](https://github.com/ndsev/zserio/security/advisories/GHSA-m257-f4fp-gr9f) | CVE-2026-61657 RESERVED -> PUBLISHED |
| [GHSA-q5gv-wppg-53fv](https://github.com/ondata/ckan-mcp-server/security/advisories/GHSA-q5gv-wppg-53fv) | CVE-2026-76813 RESERVED -> PUBLISHED |
| [GHSA-rj59-9f77-mvg5](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-rj59-9f77-mvg5) | CVE-2026-69181 RESERVED -> PUBLISHED |
| [GHSA-v5mr-59hq-7mvm](https://github.com/hibernate/hibernate-orm/security/advisories/GHSA-v5mr-59hq-7mvm) | CVE-2026-133442 RESERVED -> PUBLISHED |
| [GHSA-v7c9-gjc9-fv7g](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-v7c9-gjc9-fv7g) | CVE-2026-69180 RESERVED -> PUBLISHED |
| [GHSA-3369-fmrv-vh4j](https://github.com/ondata/ckan-mcp-server/security/advisories/GHSA-3369-fmrv-vh4j) | CVE-2026-76896 RESERVED -> PUBLISHED |
| [GHSA-6pq5-p7fc-7xhq](https://github.com/docker/mcp-gateway/security/advisories/GHSA-6pq5-p7fc-7xhq) | CVE-2026-76095 RESERVED -> PUBLISHED |
| [GHSA-c499-9f77-93m8](https://github.com/ondata/ckan-mcp-server/security/advisories/GHSA-c499-9f77-93m8) | CVE-2026-76895 RESERVED -> PUBLISHED |
| [GHSA-hg4m-9gg5-r5hj](https://github.com/ash-project/ash/security/advisories/GHSA-hg4m-9gg5-r5hj) | CVE-2026-137159 RESERVED -> PUBLISHED |
| [GHSA-hhw2-373g-hx77](https://github.com/mat-sz/lettersanitizer/security/advisories/GHSA-hhw2-373g-hx77) | CVE-2026-75527 RESERVED -> PUBLISHED |
| [GHSA-m5m2-mrxf-7j7q](https://github.com/docker/mcp-gateway/security/advisories/GHSA-m5m2-mrxf-7j7q) | CVE-2026-76097 RESERVED -> PUBLISHED |
| [GHSA-mqg7-fw3f-mhp7](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-mqg7-fw3f-mhp7) | CVE-2026-69177 RESERVED -> PUBLISHED |
| [GHSA-v3j5-c4v8-4pjr](https://github.com/ondata/ckan-mcp-server/security/advisories/GHSA-v3j5-c4v8-4pjr) | CVE-2026-76897 RESERVED -> PUBLISHED |

…and 100 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-8rrx-5c4m-whxc](https://github.com/django-cms/django-cms/security/advisories/GHSA-8rrx-5c4m-whxc) | `pip:django-cms` | medium | no CVE anywhere | 89 | `5.0.11, 5.1.2` |
| [GHSA-3hxh-4mph-pwcc](https://github.com/David-Crty/databasement/security/advisories/GHSA-3hxh-4mph-pwcc) | `composer:databasement` | medium | no CVE anywhere | 89 | `1.7.8` |
| [GHSA-646p-mq36-28r4](https://github.com/David-Crty/databasement/security/advisories/GHSA-646p-mq36-28r4) | `composer:databasement` | medium | no CVE anywhere | 89 | `1.7.8` |
| [GHSA-m2p8-hhp6-wcgm](https://github.com/David-Crty/databasement/security/advisories/GHSA-m2p8-hhp6-wcgm) | `composer:databasement` | medium | no CVE anywhere | 89 | `1.7.8` |
| [GHSA-4mjw-h244-cm7p](https://github.com/reviactyl/panel/security/advisories/GHSA-4mjw-h244-cm7p) | `composer:reviactyl/panel` | medium | no CVE anywhere | 89 | `26.09.0` |

630 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,309 repositories; 68,309 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 5,364 checked in the last 24 hours; 38,184 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
