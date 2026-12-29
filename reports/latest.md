# Limbo Tracker daily report — 2026-12-29

Generated 2026-12-29 06:29:32 UTC; changes since 2026-12-28 06:28:57 UTC.

## Now

- **19,353 advisories in limbo** (+250 since the last report: 258 newly published, 8 older ones found for the first time, 16 left limbo): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 12,563 with no CVE anywhere · 560 citing a CVE that's still only reserved · 2,279 with a CVE from another CNA they don't cite
  - severity: 1,442 critical, 7,081 high, 8,677 medium, 2,153 low · median wait so far 52.7 days
- **20,650 more are likely permanent** (+184 since the last report: 155 newly published, 29 older ones found for the first time, 0 left limbo): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **258 newly published** advisories entered limbo.
- 8 older advisories were found for the first time (7 in newly watched repos).
- **Left limbo** (likely permanent included): 16 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 17 advisories in all in this period, from any repository.
- **CVE changes:** 80 (1 reserved CVEs published, 24 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-m5fv-x3jq-9g64](https://github.com/uyuni-project/uyuni/security/advisories/GHSA-m5fv-x3jq-9g64) | `maven:susemanager-schema` | critical | CVE reserved (RBP) (`CVE-2026-127196`) | 0 | `5.3.4-0, 5.2.17-0` |
| [GHSA-h8hq-chm4-jf2j](https://github.com/agentfront/enclave/security/advisories/GHSA-h8hq-chm4-jf2j) | `npm:@enclave-vm/core, npm:enclave-vm` | critical | no CVE anywhere | 0 | `2.21.10` |
| [GHSA-gqxp-pw5w-c644](https://github.com/agentfront/enclave/security/advisories/GHSA-gqxp-pw5w-c644) | `npm:@enclave-vm/ast, npm:@enclave-vm/broker, npm:@enclave…` | critical | no CVE anywhere | 0 | `2.21.10` |
| [GHSA-4q5f-cqm8-gc83](https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-4q5f-cqm8-gc83) | `maven:org.xwiki.platform:xwiki-platform-wiki-ui-mainwiki` | critical | CVE published, cited (`CVE-2026-160819`) | 0 | `16.10.18, 17.10.9, 18.4.0-rc-1` |
| [GHSA-89rh-j7g3-3hrm](https://github.com/xwiki-contrib/oidc/security/advisories/GHSA-89rh-j7g3-3hrm) | `maven:org.xwiki.contrib.oidc:oidc-authenticator` | critical | CVE published, cited (`CVE-2026-160938`) | 0 | `2.26.0` |
| [GHSA-h6gg-99c3-3555](https://github.com/ArcadeData/arcadedb/security/advisories/GHSA-h6gg-99c3-3555) | `maven:com.arcadedb:arcadedb-gremlin` | critical | no CVE anywhere | 0 | `26.12.1` |
| [GHSA-vmmm-3p7c-2wp2](https://github.com/ArcadeData/arcadedb/security/advisories/GHSA-vmmm-3p7c-2wp2) | `maven:com.arcadedb:arcadedb-gremlin` | critical | no CVE anywhere | 0 | `26.12.1` |
| [GHSA-m99h-3c3g-34cp](https://github.com/ArcadeData/arcadedb/security/advisories/GHSA-m99h-3c3g-34cp) | `maven:com.arcadedb:arcadedb-engine` | critical | no CVE anywhere | 0 | `26.12.1` |
| [GHSA-gqrj-5495-h295](https://github.com/ArcadeData/arcadedb/security/advisories/GHSA-gqrj-5495-h295) | `maven:com.arcadedb:arcadedb-package, maven:com.arcadedb:a…` | critical | no CVE anywhere | 0 | `26.12.1` |
| [GHSA-cj62-77f8-5j8p](https://github.com/livewire/livewire/security/advisories/GHSA-cj62-77f8-5j8p) | `composer:livewire/livewire` | critical | no CVE anywhere | 0 | `4.4.14` |
| [GHSA-gqg2-3498-j733](https://github.com/mozilla/nunjucks/security/advisories/GHSA-gqg2-3498-j733) | `npm:nunjucks` | high | no CVE anywhere | 1 | `3.2.5` |
| [GHSA-5j96-pqw6-w79p](https://github.com/flet-dev/flet/security/advisories/GHSA-5j96-pqw6-w79p) | `pip:flet-web` | high | no CVE anywhere | 1 | `1.2.2` |
| [GHSA-p7r8-f6gq-f4cp](https://github.com/sergiodxa/remix-utils/security/advisories/GHSA-p7r8-f6gq-f4cp) | `npm:remix-utils` | high | no CVE anywhere | 1 | `11.1.0` |
| [GHSA-9m76-2pjq-274v](https://github.com/xddxdd/bird-lg-go/security/advisories/GHSA-9m76-2pjq-274v) | `go:github.com/xddxdd/bird-lg-go/proxy` | high | CVE published by another CNA, not cited (`CVE-2026-160877`) | 0 | `–` |
| [GHSA-pfgj-q7f2-65p3](https://github.com/pheditor/pheditor/security/advisories/GHSA-pfgj-q7f2-65p3) | `composer:pheditor/pheditor` | high | no CVE anywhere | 0 | `2.1.4` |
| [GHSA-g6fj-rx7c-23cw](https://github.com/pheditor/pheditor/security/advisories/GHSA-g6fj-rx7c-23cw) | `composer:pheditor/pheditor` | high | no CVE anywhere | 0 | `2.1.4` |
| [GHSA-mgmj-8g7c-55p8](https://github.com/Unleash/unleash/security/advisories/GHSA-mgmj-8g7c-55p8) | `npm:unleash-server` | high | no CVE anywhere | 0 | `8.3.0` |
| [GHSA-4m5g-36g6-4x2x](https://github.com/pheditor/pheditor/security/advisories/GHSA-4m5g-36g6-4x2x) | `composer:pheditor/pheditor` | high | no CVE anywhere | 0 | `2.1.4` |
| [GHSA-gcrj-mh87-jg89](https://github.com/pheditor/pheditor/security/advisories/GHSA-gcrj-mh87-jg89) | `composer:pheditor/pheditor` | high | no CVE anywhere | 0 | `2.1.4` |
| [GHSA-36rf-862v-9383](https://github.com/pheditor/pheditor/security/advisories/GHSA-36rf-862v-9383) | `composer:pheditor/pheditor` | high | no CVE anywhere | 0 | `2.1.4` |
| [GHSA-v8vm-6cp5-9pqh](https://github.com/pheditor/pheditor/security/advisories/GHSA-v8vm-6cp5-9pqh) | `composer:pheditor/pheditor` | high | no CVE anywhere | 0 | `2.1.4` |
| [GHSA-xhcw-prcc-w232](https://github.com/pheditor/pheditor/security/advisories/GHSA-xhcw-prcc-w232) | `composer:pheditor/pheditor` | high | no CVE anywhere | 0 | `2.1.4` |
| [GHSA-f82f-pm8r-pprw](https://github.com/transloadit/ruby-sdk/security/advisories/GHSA-f82f-pm8r-pprw) | `rubygems:transloadit` | high | no CVE anywhere | 0 | `4.2.3, 5.0.1` |
| [GHSA-f4fw-x2vr-6r6w](https://github.com/api-platform/core/security/advisories/GHSA-f4fw-x2vr-6r6w) | `composer:api-platform/core, composer:api-platform/serializer` | high | no CVE anywhere | 0 | `4.4.13, 5.0.16, 5.1.1` |
| [GHSA-v98m-mchw-82m4](https://github.com/l3montree-dev/devguard/security/advisories/GHSA-v98m-mchw-82m4) | `go:github.com/l3montree-dev/devguard` | high | no CVE anywhere | 0 | `v1.21.0` |

…and 233 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-9rfg-55gm-hwvw](https://github.com/veraison/services/security/advisories/GHSA-9rfg-55gm-hwvw) | CVE-2026-152001 RESERVED -> PUBLISHED |
| [GHSA-6g53-h3wf-jm7j](https://github.com/walinejs/waline/security/advisories/GHSA-6g53-h3wf-jm7j) | cites CVE-2026-154829 (was none) |
| [GHSA-jg5c-8mvg-5wph](https://github.com/pnpm/pnpm/security/advisories/GHSA-jg5c-8mvg-5wph) | cites CVE-2026-145650 (was none) |
| [GHSA-rvjm-7hvp-f868](https://github.com/datalayer/jupyter-mcp-server/security/advisories/GHSA-rvjm-7hvp-f868) | cites CVE-2026-160650 (was none) |
| [GHSA-2292-gf72-4xc6](https://github.com/cube-js/cube/security/advisories/GHSA-2292-gf72-4xc6) | cites CVE-2026-161196 (was none) |
| [GHSA-3749-gxg9-4qm7](https://github.com/digitalbazaar/forge/security/advisories/GHSA-3749-gxg9-4qm7) | cites CVE-2026-161318 (was none) |
| [GHSA-3rhv-q43w-vpjg](https://github.com/jo-duchan/tapflow/security/advisories/GHSA-3rhv-q43w-vpjg) | cites CVE-2026-161176 (was none) |
| [GHSA-4f2g-8g52-xpr2](https://github.com/digitalbazaar/forge/security/advisories/GHSA-4f2g-8g52-xpr2) | cites CVE-2026-161320 (was none) |
| [GHSA-54mv-5qqw-jjmg](https://github.com/digitalbazaar/forge/security/advisories/GHSA-54mv-5qqw-jjmg) | cites CVE-2026-161287 (was none) |
| [GHSA-6jp5-wpxx-g65c](https://github.com/digitalbazaar/forge/security/advisories/GHSA-6jp5-wpxx-g65c) | cites CVE-2026-159083 (was none) |
| [GHSA-6pgf-8pq2-6hv6](https://github.com/digitalbazaar/forge/security/advisories/GHSA-6pgf-8pq2-6hv6) | cites CVE-2026-161292 (was none) |
| [GHSA-7v6x-962f-pq9p](https://github.com/digitalbazaar/forge/security/advisories/GHSA-7v6x-962f-pq9p) | cites CVE-2026-161286 (was none) |
| [GHSA-9q7f-p82q-6r7x](https://github.com/jo-duchan/tapflow/security/advisories/GHSA-9q7f-p82q-6r7x) | cites CVE-2026-161183 (was none) |
| [GHSA-9qhm-wq3j-j774](https://github.com/digitalbazaar/forge/security/advisories/GHSA-9qhm-wq3j-j774) | cites CVE-2026-159117 (was none) |
| [GHSA-c8h5-9539-887x](https://github.com/Taskosaur/Taskosaur/security/advisories/GHSA-c8h5-9539-887x) | cites CVE-2026-160883 (was none) |
| [GHSA-fmgx-xj44-xhxr](https://github.com/digitalbazaar/forge/security/advisories/GHSA-fmgx-xj44-xhxr) | cites CVE-2026-161304 (was none) |
| [GHSA-g43v-85q5-vxpx](https://github.com/digitalbazaar/forge/security/advisories/GHSA-g43v-85q5-vxpx) | cites CVE-2026-161290 (was none) |
| [GHSA-hfjj-rfm5-6x53](https://github.com/cube-js/cube/security/advisories/GHSA-hfjj-rfm5-6x53) | cites CVE-2026-161194 (was none) |
| [GHSA-hv74-9q5w-p8v3](https://github.com/inventree/InvenTree/security/advisories/GHSA-hv74-9q5w-p8v3) | cites CVE-2026-161174 (was none) |
| [GHSA-hvfg-x766-5wj9](https://github.com/digitalbazaar/forge/security/advisories/GHSA-hvfg-x766-5wj9) | cites CVE-2026-161291 (was none) |
| [GHSA-m29p-c7xq-xwj3](https://github.com/digitalbazaar/forge/security/advisories/GHSA-m29p-c7xq-xwj3) | cites CVE-2026-161319 (was none) |
| [GHSA-mqrj-2667-pj75](https://github.com/ignisda/ryot/security/advisories/GHSA-mqrj-2667-pj75) | cites CVE-2026-160231 (was none) |
| [GHSA-p7jc-ccj3-j23x](https://github.com/teableio/teable/security/advisories/GHSA-p7jc-ccj3-j23x) | cites CVE-2026-158823 (was none) |
| [GHSA-q3h3-j3ww-q67p](https://github.com/cube-js/cube/security/advisories/GHSA-q3h3-j3ww-q67p) | cites CVE-2026-161198 (was none) |
| [GHSA-q5xr-2c22-5qfr](https://github.com/digitalbazaar/forge/security/advisories/GHSA-q5xr-2c22-5qfr) | cites CVE-2026-161164 (was none) |

…and 55 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-53rm-773f-4q8c](https://github.com/quinn-rs/quinn/security/advisories/GHSA-53rm-773f-4q8c) | `rust:quinn-proto` | high | no CVE anywhere | 89 | `0.11.19` |
| [GHSA-wpx5-r587-w6j2](https://github.com/rubygems/rubygems.org/security/advisories/GHSA-wpx5-r587-w6j2) | `rubygems:Registry` | medium | no CVE anywhere | 89 | `fdd3a19` |
| [GHSA-6pp4-4cxf-xf88](https://github.com/quinn-rs/quinn/security/advisories/GHSA-6pp4-4cxf-xf88) | `rust:quinn-udp` | high | CVE published by another CNA, not cited (`CVE-2026-145181`) | 89 | `0.5.16, 0.6.3` |
| [GHSA-3qcw-p65v-c7vq](https://github.com/n8n-io/n8n/security/advisories/GHSA-3qcw-p65v-c7vq) | `npm:n8n` | high | CVE published by another CNA, not cited (`CVE-2026-110843`) | 89 | `2.42.1, 2.41.4` |
| [GHSA-29xw-66fq-4xc3](https://github.com/n8n-io/n8n/security/advisories/GHSA-29xw-66fq-4xc3) | `npm:n8n` | high | CVE published by another CNA, not cited (`CVE-2026-110849`) | 89 | `1.123.83, 2.42.1, 2.41.4` |

664 advisories in limbo have waited more than a year.

## Coverage

Watchlist 70,159 repositories; 70,159 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 6,980 checked in the last 24 hours; 38,653 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
