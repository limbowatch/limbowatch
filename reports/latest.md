# Limbo Tracker daily report — 2026-12-19

Generated 2026-12-19 06:37:03 UTC; changes since 2026-12-18 06:37:39 UTC.

## Now

- **17,390 advisories in limbo** (+443 since the last report: 416 newly published, 17 older ones found for the first time, 9 left limbo, 18 moved in from likely permanent, +1 other changes): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 10,980 with no CVE anywhere · 563 citing a CVE that's still only reserved · 2,285 with a CVE from another CNA they don't cite
  - severity: 1,361 critical, 6,417 high, 7,691 medium, 1,921 low · median wait so far 51.2 days
- **19,346 more are likely permanent** (+138 since the last report: 146 newly published, 10 older ones found for the first time, 0 left limbo, 18 moved to the in-limbo count): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **416 newly published** advisories entered limbo.
- 17 older advisories were found for the first time (17 in newly watched repos).
- **Left limbo** (likely permanent included): 9 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 11 advisories in all in this period, from any repository.
- **CVE changes:** 70 (17 reserved CVEs published, 26 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-3p73-mfph-53hq](https://github.com/Shopify/shopify-api-ruby/security/advisories/GHSA-3p73-mfph-53hq) | `rubygems:shopify_api` | critical | no CVE anywhere | 1 | `16.4.2` |
| [GHSA-mr49-h799-r76x](https://github.com/Shopify/shopify-api-ruby/security/advisories/GHSA-mr49-h799-r76x) | `rubygems:shopify_api` | critical | no CVE anywhere | 1 | `16.4.2` |
| [GHSA-m9v2-9883-93p8](https://github.com/Shopify/shopify-api-ruby/security/advisories/GHSA-m9v2-9883-93p8) | `rubygems:shopify_api` | critical | no CVE anywhere | 1 | `16.4.2` |
| [GHSA-6g5v-v6mm-qqfv](https://github.com/BerriAI/litellm/security/advisories/GHSA-6g5v-v6mm-qqfv) | `pip:litellm` | critical | no CVE anywhere | 0 | `1.108.33, 1.112.9, 1.113.7, 1.114.1` |
| [GHSA-pr9m-xfj5-j534](https://github.com/BerriAI/litellm/security/advisories/GHSA-pr9m-xfj5-j534) | `pip:litellm` | critical | no CVE anywhere | 0 | `1.108.21, 1.111.1` |
| [GHSA-4fcw-7xqx-fjv5](https://github.com/nordic-institute/X-Road/security/advisories/GHSA-4fcw-7xqx-fjv5) | `actions:nordic-institute/X-Road/.github/workflows/_build-…` | critical | no CVE anywhere | 0 | `–` |
| [GHSA-4xc5-vw7g-rmjq](https://github.com/ontola/atomic-server/security/advisories/GHSA-4xc5-vw7g-rmjq) | `rust:atomic-server` | critical | no CVE anywhere | 0 | `0.41.4` |
| [GHSA-r8wm-45qv-2jqf](https://github.com/share/sharedb/security/advisories/GHSA-r8wm-45qv-2jqf) | `npm:sharedb` | critical | no CVE anywhere | 0 | `9.0.0` |
| [GHSA-p24g-h9m4-5j3v](https://github.com/flyimg/flyimg/security/advisories/GHSA-p24g-h9m4-5j3v) | `composer:flyimg/flyimg` | critical | no CVE anywhere | 0 | `1.12.11` |
| [GHSA-jmjg-vc9g-jh8j](https://github.com/florianholzapfel/express-restify-mongoose/security/advisories/GHSA-jmjg-vc9g-jh8j) | `npm:express-restify-mongoose` | critical | no CVE anywhere | 0 | `9.2.1` |
| [GHSA-rc2q-6638-4368](https://github.com/canonical/lxd/security/advisories/GHSA-rc2q-6638-4368) | `go:github.com/canonical/lxd` | critical | CVE published, cited (`CVE-2026-127164`) | 0 | `5.0.14, 5.21.12, 6.10.4` |
| [GHSA-9423-rjr5-j2vw](https://github.com/canonical/lxd/security/advisories/GHSA-9423-rjr5-j2vw) | `go:github.com/canonical/lxd` | critical | CVE published, cited (`CVE-2026-153034`) | 0 | `4.0.18, 5.0.14, 5.21.12, 6.10.4` |
| [GHSA-33vc-2298-wqj8](https://github.com/coder/websocket/security/advisories/GHSA-33vc-2298-wqj8) | `go:github.com/coder/websocket` | high | no CVE anywhere | 1 | `1.8.16` |
| [GHSA-p4cv-gmpp-wv5h](https://github.com/eclipse-vertx/vertx-auth/security/advisories/GHSA-p4cv-gmpp-wv5h) | `maven:io.vertx:vertx-auth-ldap` | high | CVE published by another CNA, not cited (`CVE-2026-153857`) | 1 | `5.2.5, 4.5.38` |
| [GHSA-2vwq-8hx6-v7f5](https://github.com/eclipse-vertx/vertx-health-check/security/advisories/GHSA-2vwq-8hx6-v7f5) | `maven:io.vertx:vertx-health-check` | high | no CVE anywhere | 1 | `4.5.38` |
| [GHSA-mv9m-p87g-vc57](https://github.com/graphql/graphql-http/security/advisories/GHSA-mv9m-p87g-vc57) | `npm:graphql-http` | high | no CVE anywhere | 1 | `1.23.2` |
| [GHSA-whhx-hg7q-m97p](https://github.com/itext/itext-java/security/advisories/GHSA-whhx-hg7q-m97p) | `maven:com.itextpdf:itextpdf, maven:com.itextpdf:kernel` | high | no CVE anywhere | 1 | `5.5.13.7, 7.1.20, 7.2.7, 8.0.6, 9.8.0` |
| [GHSA-25x8-f4w5-j53v](https://github.com/blacklanternsecurity/bbot/security/advisories/GHSA-25x8-f4w5-j53v) | `pip:bbot` | high | CVE published, cited (`CVE-2026-155134`) | 1 | `3.1.1` |
| [GHSA-7pq8-8jp8-79jm](https://github.com/zuchka/remove-markdown/security/advisories/GHSA-7pq8-8jp8-79jm) | `npm:remove-markdown` | high | no CVE anywhere | 1 | `0.8.4` |
| [GHSA-8fc6-wgr4-w5xr](https://github.com/jupnp/jupnp/security/advisories/GHSA-8fc6-wgr4-w5xr) | `maven:org.jupnp:org.jupnp, maven:org.jupnp:org.jupnp.tran…` | high | no CVE anywhere | 1 | `4.0.0` |
| [GHSA-c7mq-mhx7-5gqx](https://github.com/jupnp/jupnp/security/advisories/GHSA-c7mq-mhx7-5gqx) | `maven:org.jupnp:org.jupnp, maven:org.jupnp:org.jupnp.andr…` | high | no CVE anywhere | 1 | `4.0.0` |
| [GHSA-qmxq-rw3p-mvqp](https://github.com/jupnp/jupnp/security/advisories/GHSA-qmxq-rw3p-mvqp) | `maven:org.jupnp:org.jupnp, maven:org.jupnp:org.jupnp.tran…` | high | no CVE anywhere | 1 | `4.0.0` |
| [GHSA-3mgf-pg43-xjp3](https://github.com/jupnp/jupnp/security/advisories/GHSA-3mgf-pg43-xjp3) | `maven:org.jupnp:org.jupnp, maven:org.jupnp:org.jupnp.tran…` | high | no CVE anywhere | 1 | `4.0.0` |
| [GHSA-73rh-58q7-3w7f](https://github.com/jupnp/jupnp/security/advisories/GHSA-73rh-58q7-3w7f) | `maven:org.jupnp:org.jupnp` | high | no CVE anywhere | 1 | `4.0.0` |
| [GHSA-9x3w-6vjw-42x4](https://github.com/cakephp/cakephp/security/advisories/GHSA-9x3w-6vjw-42x4) | `composer:cakephp/cakephp, composer:cakephp/http` | high | no CVE anywhere | 1 | `4.6.6, 5.2.16, 5.3.8, 5.4.4` |

…and 391 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-68ff-gq39-pqjm](https://github.com/weechat/weechat/security/advisories/GHSA-68ff-gq39-pqjm) | CVE-2026-86036 RESERVED -> PUBLISHED |
| [GHSA-6wc7-w493-mw5m](https://github.com/Budibase/budibase/security/advisories/GHSA-6wc7-w493-mw5m) | CVE-2026-152009 RESERVED -> PUBLISHED |
| [GHSA-4f2x-g5vm-q6x9](https://github.com/rancher/fleet/security/advisories/GHSA-4f2x-g5vm-q6x9) | CVE-2026-144838 RESERVED -> PUBLISHED |
| [GHSA-4x68-h7hg-9gh4](https://github.com/phaag/nfdump/security/advisories/GHSA-4x68-h7hg-9gh4) | CVE-2026-94554 RESERVED -> PUBLISHED |
| [GHSA-6f4j-gpc2-6p2g](https://github.com/haraka/Haraka/security/advisories/GHSA-6f4j-gpc2-6p2g) | CVE-2026-96621 RESERVED -> PUBLISHED |
| [GHSA-7rq7-vj35-pw96](https://github.com/phaag/nfdump/security/advisories/GHSA-7rq7-vj35-pw96) | CVE-2026-94555 RESERVED -> PUBLISHED |
| [GHSA-8f37-66c5-2fp4](https://github.com/mar10/wsgidav/security/advisories/GHSA-8f37-66c5-2fp4) | CVE-2026-150378 RESERVED -> PUBLISHED |
| [GHSA-h97c-j4xh-mrwh](https://github.com/phaag/nfdump/security/advisories/GHSA-h97c-j4xh-mrwh) | CVE-2026-94553 RESERVED -> PUBLISHED |
| [GHSA-jh3j-fh4x-98pj](https://github.com/django-helpdesk/django-helpdesk/security/advisories/GHSA-jh3j-fh4x-98pj) | CVE-2026-152128 RESERVED -> PUBLISHED |
| [GHSA-vhv8-cw23-59xm](https://github.com/ellite/Wallos/security/advisories/GHSA-vhv8-cw23-59xm) | CVE-2026-152127 RESERVED -> PUBLISHED |
| [GHSA-vxfm-87m3-9vh9](https://github.com/IgnisDa/ryot/security/advisories/GHSA-vxfm-87m3-9vh9) | CVE-2026-152126 RESERVED -> PUBLISHED |
| [GHSA-w7hm-pwcf-64rc](https://github.com/Shelf-nu/shelf.nu/security/advisories/GHSA-w7hm-pwcf-64rc) | CVE-2026-93407 RESERVED -> PUBLISHED |
| [GHSA-2xx5-cxh7-pfmv](https://github.com/mar10/wsgidav/security/advisories/GHSA-2xx5-cxh7-pfmv) | CVE-2026-150379 RESERVED -> PUBLISHED |
| [GHSA-5c4g-q9hx-6x4m](https://github.com/phaag/nfdump/security/advisories/GHSA-5c4g-q9hx-6x4m) | CVE-2026-94556 RESERVED -> PUBLISHED |
| [GHSA-fqgh-947m-f99r](https://github.com/DSpace/DSpace/security/advisories/GHSA-fqgh-947m-f99r) | CVE-2026-154802 RESERVED -> PUBLISHED |
| [GHSA-r997-63qq-j27q](https://github.com/mar10/wsgidav/security/advisories/GHSA-r997-63qq-j27q) | CVE-2026-150377 RESERVED -> PUBLISHED |
| [GHSA-r78c-5xcx-fvp8](https://github.com/cacjs/cac/security/advisories/GHSA-r78c-5xcx-fvp8) | CVE-2026-150375 RESERVED -> PUBLISHED |
| [GHSA-grwg-pjfq-cww7](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-grwg-pjfq-cww7) | cites CVE-2026-147383 (was none) |
| [GHSA-wpp4-fx5c-2pjv](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-wpp4-fx5c-2pjv) | cites CVE-2026-147386 (was none) |
| [GHSA-4vgv-vvxr-9fh9](https://github.com/wp-graphql/wp-graphql/security/advisories/GHSA-4vgv-vvxr-9fh9) | cites CVE-2026-119702 (was none) |
| [GHSA-9hq4-hm3j-jmph](https://github.com/ddev/ddev/security/advisories/GHSA-9hq4-hm3j-jmph) | cites CVE-2026-108262 (was CVE-2026-32885) |
| [GHSA-f5f8-v768-93c8](https://github.com/wp-graphql/wp-graphql/security/advisories/GHSA-f5f8-v768-93c8) | cites CVE-2026-119701 (was none) |
| [GHSA-m9f7-9w4p-gv38](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-m9f7-9w4p-gv38) | cites CVE-2026-118688 (was none) |
| [GHSA-vxj4-5gfg-97c2](https://github.com/ddev/ddev/security/advisories/GHSA-vxj4-5gfg-97c2) | cites no CVE (was CVE-2026-32885) |
| [GHSA-3r89-v5mq-j5xf](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-3r89-v5mq-j5xf) | cites CVE-2026-119142 (was none) |

…and 45 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-438c-q3c2-xj75](https://github.com/bluenviron/mediamtx/security/advisories/GHSA-438c-q3c2-xj75) | `go:github.com/bluenviron/mediamtx` | high | no CVE anywhere | 89 | `1.21.0` |
| [GHSA-5r2f-7788-qp8v](https://github.com/SylphxAI/anymd/security/advisories/GHSA-5r2f-7788-qp8v) | `npm:@sylphx/pdf-reader-mcp` | medium | CVE published by another CNA, not cited (`CVE-2026-138030`) | 89 | `3.2.0` |
| [GHSA-rgg9-pwc3-jg39](https://github.com/SylphxAI/anymd/security/advisories/GHSA-rgg9-pwc3-jg39) | `npm:@sylphx/pdf-reader-mcp` | medium | CVE published by another CNA, not cited (`CVE-2026-138030`) | 89 | `3.2.0` |
| [GHSA-qr3f-g5wf-225w](https://github.com/SylphxAI/anymd/security/advisories/GHSA-qr3f-g5wf-225w) | `npm:@sylphx/citra, npm:@sylphx/pdf-reader-mcp` | medium | no CVE anywhere | 89 | `5.0.2, 8.0.0` |
| [GHSA-7gp8-3j6q-v4h8](https://github.com/Infinitode/CodeSafe/security/advisories/GHSA-7gp8-3j6q-v4h8) | `pip:codesafe` | critical | CVE published, cited (`CVE-2026-133467`) | 89 | `0.0.5` |

659 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,908 repositories; 68,908 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 5,504 checked in the last 24 hours; 38,561 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
