# Limbo Tracker daily report — 2026-12-27

Generated 2026-12-27 06:28:40 UTC; changes since 2026-12-26 06:28:56 UTC.

## Now

- **18,957 advisories in limbo** (+196 since the last report: 192 newly published, 4 older ones found for the first time, 0 left limbo): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 12,243 with no CVE anywhere · 559 citing a CVE that's still only reserved · 2,259 with a CVE from another CNA they don't cite
  - severity: 1,427 critical, 6,925 high, 8,488 medium, 2,117 low · median wait so far 52.3 days
- **20,350 more are likely permanent** (+93 since the last report: 93 newly published, 0 older ones found for the first time, 0 left limbo): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **192 newly published** advisories entered limbo.
- 4 older advisories were found for the first time (3 in newly watched repos).
- **Left limbo** (likely permanent included): 0 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. **GitHub reviewed no advisories at all in this period.**
- **CVE changes:** 26 (0 reserved CVEs published, 19 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-3x4m-9pcg-j83w](https://github.com/havard/node-openid/security/advisories/GHSA-3x4m-9pcg-j83w) | `npm:openid` | critical | no CVE anywhere | 1 | `2.0.22` |
| [GHSA-8882-v52g-m9gq](https://github.com/havard/node-openid/security/advisories/GHSA-8882-v52g-m9gq) | `npm:openid` | critical | no CVE anywhere | 1 | `2.0.23` |
| [GHSA-x2p2-jjh9-73jr](https://github.com/havard/node-openid/security/advisories/GHSA-x2p2-jjh9-73jr) | `npm:openid` | critical | no CVE anywhere | 1 | `2.0.24` |
| [GHSA-pvj9-3qr9-5832](https://github.com/crossbario/crossbar/security/advisories/GHSA-pvj9-3qr9-5832) | `pip:crossbar` | critical | no CVE anywhere | 0 | `26.12.1` |
| [GHSA-m8p5-v7vp-629p](https://github.com/crossbario/crossbar/security/advisories/GHSA-m8p5-v7vp-629p) | `pip:crossbar` | critical | no CVE anywhere | 0 | `26.11.1` |
| [GHSA-wq58-2q7g-qqr4](https://github.com/dromara/MaxKey/security/advisories/GHSA-wq58-2q7g-qqr4) | `maven:org.dromara.maxkey:maxkey-web-maxkey` | critical | no CVE anywhere | 0 | `–` |
| [GHSA-wff3-66r4-hqq2](https://github.com/alerta/alerta/security/advisories/GHSA-wff3-66r4-hqq2) | `pip:alerta-server` | critical | no CVE anywhere | 0 | `9.3.1` |
| [GHSA-q29v-r53r-5jcm](https://github.com/json-logic/json-logic-engine/security/advisories/GHSA-q29v-r53r-5jcm) | `npm:json-logic-engine` | critical | no CVE anywhere | 0 | `5.0.10` |
| [GHSA-777v-vwjw-g26w](https://github.com/ageitgey/face_recognition/security/advisories/GHSA-777v-vwjw-g26w) | `pip:face-recognition` | high | no CVE anywhere | 1 | `1.4.1` |
| [GHSA-pgwg-ggm8-wmg5](https://github.com/havard/node-openid/security/advisories/GHSA-pgwg-ggm8-wmg5) | `npm:openid` | high | no CVE anywhere | 1 | `2.0.20` |
| [GHSA-mwh7-5p7p-p83x](https://github.com/havard/node-openid/security/advisories/GHSA-mwh7-5p7p-p83x) | `npm:openid` | high | no CVE anywhere | 1 | `2.0.25` |
| [GHSA-r5r9-7pfp-gv9j](https://github.com/sergeyt/parse-diff/security/advisories/GHSA-r5r9-7pfp-gv9j) | `npm:parse-diff` | high | no CVE anywhere | 1 | `0.14.1` |
| [GHSA-3f4c-pq79-c39p](https://github.com/theskumar/python-dotenv/security/advisories/GHSA-3f4c-pq79-c39p) | `pip:python-dotenv` | high | CVE reserved (RBP) (`CVE-2026-142609`) | 1 | `1.2.5` |
| [GHSA-jq6f-cw33-47hm](https://github.com/yajra/laravel-datatables-editor/security/advisories/GHSA-jq6f-cw33-47hm) | `composer:yajra/laravel-datatables-editor` | high | no CVE anywhere | 1 | `13.1.1, 12.3.1, 11.0.3, 1.25.5` |
| [GHSA-jgjc-6wf6-9g9x](https://github.com/nilsteampassnet/TeamPass/security/advisories/GHSA-jgjc-6wf6-9g9x) | `composer:nilsteampassnet/teampass` | high | no CVE anywhere | 0 | `3.2.5.2` |
| [GHSA-3j5x-crmx-2xrq](https://github.com/nilsteampassnet/TeamPass/security/advisories/GHSA-3j5x-crmx-2xrq) | `composer:nilsteampassnet/teampass` | high | no CVE anywhere | 0 | `3.2.5.2` |
| [GHSA-7q4p-48h8-c6wc](https://github.com/nilsteampassnet/TeamPass/security/advisories/GHSA-7q4p-48h8-c6wc) | `composer:nilsteampassnet/teampass` | high | no CVE anywhere | 0 | `3.2.5.2` |
| [GHSA-q2fx-pxj8-7f89](https://github.com/nilsteampassnet/TeamPass/security/advisories/GHSA-q2fx-pxj8-7f89) | `composer:nilsteampassnet/teampass` | high | no CVE anywhere | 0 | `3.2.5.2` |
| [GHSA-c6c2-36h5-gwm3](https://github.com/crossbario/crossbar/security/advisories/GHSA-c6c2-36h5-gwm3) | `pip:crossbar` | high | no CVE anywhere | 0 | `26.12.1` |
| [GHSA-7pv9-32cg-2c45](https://github.com/nodemailer/nodemailer/security/advisories/GHSA-7pv9-32cg-2c45) | `npm:nodemailer` | high | no CVE anywhere | 0 | `11.3.1` |
| [GHSA-qcr5-6gfh-8x88](https://github.com/TeamMsgExtractor/msg-extractor/security/advisories/GHSA-qcr5-6gfh-8x88) | `pip:extract-msg` | high | no CVE anywhere | 0 | `0.60.0` |
| [GHSA-mp6c-qr6p-3m8x](https://github.com/agentclientprotocol/typescript-sdk/security/advisories/GHSA-mp6c-qr6p-3m8x) | `npm:@agentclientprotocol/sdk` | high | no CVE anywhere | 0 | `2.16.1` |
| [GHSA-74qp-76pj-6qjx](https://github.com/Guard-Core/fastapi-guard/security/advisories/GHSA-74qp-76pj-6qjx) | `pip:fastapi-guard` | high | no CVE anywhere | 0 | `8.1.3` |
| [GHSA-f8f5-2prf-jp8g](https://github.com/Guard-Core/fastapi-guard/security/advisories/GHSA-f8f5-2prf-jp8g) | `pip:fastapi-guard` | high | no CVE anywhere | 0 | `8.1.3` |
| [GHSA-gxc3-w6v5-p7rx](https://github.com/Micro-Novelty/framework-for-stateful-continual-learning-machine-learnig-models/security/advisories/GHSA-gxc3-w6v5-p7rx) | `pip:abstractintegratedmodule-py` | high | no CVE anywhere | 0 | `v1.4.4` |

…and 167 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-9hgf-342c-vh8w](https://github.com/processwire/processwire/security/advisories/GHSA-9hgf-342c-vh8w) | cites CVE-2026-147277 (was none) |
| [GHSA-9pr9-q2f6-hccv](https://github.com/processwire/processwire/security/advisories/GHSA-9pr9-q2f6-hccv) | cites CVE-2026-147273 (was none) |
| [GHSA-gc98-rjf7-xvhx](https://github.com/processwire/processwire/security/advisories/GHSA-gc98-rjf7-xvhx) | cites CVE-2026-147276 (was none) |
| [GHSA-3cx8-c792-xmqw](https://github.com/processwire/processwire/security/advisories/GHSA-3cx8-c792-xmqw) | cites CVE-2026-147275 (was none) |
| [GHSA-6vpq-4h2j-mcph](https://github.com/processwire/processwire/security/advisories/GHSA-6vpq-4h2j-mcph) | cites CVE-2026-147274 (was none) |
| [GHSA-hfxh-vxjv-hmx6](https://github.com/processwire/processwire/security/advisories/GHSA-hfxh-vxjv-hmx6) | cites CVE-2026-147272 (was none) |
| [GHSA-xpcq-6mr9-7376](https://github.com/processwire/processwire/security/advisories/GHSA-xpcq-6mr9-7376) | cites CVE-2026-147278 (was none) |
| [GHSA-3xjf-xpfw-crr5](https://github.com/expr-lang/expr/security/advisories/GHSA-3xjf-xpfw-crr5) | new CVE from another CNA: CVE-2026-160397 |
| [GHSA-6f2q-5c5x-6f4v](https://github.com/amir20/dozzle/security/advisories/GHSA-6f2q-5c5x-6f4v) | new CVE from another CNA: CVE-2026-160332 |
| [GHSA-7mx5-fvfm-f6jj](https://github.com/mysql-net/MySqlConnector/security/advisories/GHSA-7mx5-fvfm-f6jj) | new CVE from another CNA: CVE-2026-160212 |
| [GHSA-84qc-g7hh-cwgg](https://github.com/openspout/openspout/security/advisories/GHSA-84qc-g7hh-cwgg) | new CVE from another CNA: CVE-2026-160405 |
| [GHSA-mqrj-2667-pj75](https://github.com/ignisda/ryot/security/advisories/GHSA-mqrj-2667-pj75) | new CVE from another CNA: CVE-2026-160231 |
| [GHSA-xj58-3p3q-g3j8](https://github.com/amir20/dozzle/security/advisories/GHSA-xj58-3p3q-g3j8) | new CVE from another CNA: CVE-2026-160333 |
| [GHSA-22fw-rw7p-p662](https://github.com/halo-dev/halo/security/advisories/GHSA-22fw-rw7p-p662) | new CVE from another CNA: CVE-2026-160330 |
| [GHSA-6pjw-93c8-87fj](https://github.com/django-helpdesk/django-helpdesk/security/advisories/GHSA-6pjw-93c8-87fj) | new CVE from another CNA: CVE-2026-160217 |
| [GHSA-72mm-fxgp-rcqf](https://github.com/librenms/librenms/security/advisories/GHSA-72mm-fxgp-rcqf) | new CVE from another CNA: CVE-2026-160453 |
| [GHSA-7h8q-9xjg-9g3w](https://github.com/OneUptime/oneuptime/security/advisories/GHSA-7h8q-9xjg-9g3w) | new CVE from another CNA: CVE-2026-160215 |
| [GHSA-cf4p-fcvr-78pp](https://github.com/morpheus65535/bazarr/security/advisories/GHSA-cf4p-fcvr-78pp) | new CVE from another CNA: CVE-2026-160416 |
| [GHSA-g62r-f4qj-qfqg](https://github.com/Shelf-nu/shelf.nu/security/advisories/GHSA-g62r-f4qj-qfqg) | new CVE from another CNA: CVE-2026-160331 |
| [GHSA-hccw-8gj9-rqr8](https://github.com/jhuckaby/Cronicle/security/advisories/GHSA-hccw-8gj9-rqr8) | new CVE from another CNA: CVE-2026-160395 |
| [GHSA-hh6r-74q2-jxm5](https://github.com/krateng/maloja/security/advisories/GHSA-hh6r-74q2-jxm5) | new CVE from another CNA: CVE-2026-160408 |
| [GHSA-jvj3-g2w9-m579](https://github.com/Admidio/admidio/security/advisories/GHSA-jvj3-g2w9-m579) | new CVE from another CNA: CVE-2026-160216 |
| [GHSA-pgr5-977r-h9p7](https://github.com/7ritn/VaulTLS/security/advisories/GHSA-pgr5-977r-h9p7) | new CVE from another CNA: CVE-2026-160447 |
| [GHSA-r3qg-5h8x-c7f7](https://github.com/getgrav/grav/security/advisories/GHSA-r3qg-5h8x-c7f7) | new CVE from another CNA: CVE-2026-160448 |
| [GHSA-v7wv-q5pr-w8pv](https://github.com/django-helpdesk/django-helpdesk/security/advisories/GHSA-v7wv-q5pr-w8pv) | new CVE from another CNA: CVE-2026-160218 |

…and 1 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-q59m-h439-74rj](https://github.com/code16/sharp/security/advisories/GHSA-q59m-h439-74rj) | `composer:code16/sharp` | high | CVE published by another CNA, not cited (`CVE-2026-156961`) | 89 | `9.24.3` |
| [GHSA-p2qm-f9x7-x488](https://github.com/hazelcast/hazelcast/security/advisories/GHSA-p2qm-f9x7-x488) | `maven:com.hazelcast:hazelcast-enterprise` | high | no CVE anywhere | 89 | `5.5.10, 5.6.2, 5.7.1` |
| [GHSA-jpwr-2cr3-32fm](https://github.com/hazelcast/hazelcast/security/advisories/GHSA-jpwr-2cr3-32fm) | `maven:com.hazelcast:hazelcast, maven:com.hazelcast:hazelc…` | high | no CVE anywhere | 89 | `5.6.2, 5.7.1` |
| [GHSA-6hfv-j8jg-ggpx](https://github.com/hazelcast/hazelcast/security/advisories/GHSA-6hfv-j8jg-ggpx) | `maven:com.hazelcast:hazelcast, maven:com.hazelcast:hazelc…` | medium | no CVE anywhere | 89 | `5.5.10, 5.6.2, 5.7.1` |
| [GHSA-74r8-7r86-phxq](https://github.com/hazelcast/hazelcast/security/advisories/GHSA-74r8-7r86-phxq) | `maven:com.hazelcast:hazelcast, maven:com.hazelcast:hazelc…` | high | no CVE anywhere | 89 | `5.5.10, 5.6.2, 5.7.1, 5.7.0` |

663 advisories in limbo have waited more than a year.

## Coverage

Watchlist 69,929 repositories; 69,929 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 6,528 checked in the last 24 hours; 38,636 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
