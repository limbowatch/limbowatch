# Limbo Tracker daily report — 2026-12-24

Generated 2026-12-24 06:31:36 UTC; changes since 2026-12-23 06:37:34 UTC.

## Now

- **18,407 advisories in limbo** (+293 since the last report: 244 newly published, 50 older ones found for the first time, 1 left limbo): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 11,777 with no CVE anywhere · 557 citing a CVE that's still only reserved · 2,213 with a CVE from another CNA they don't cite
  - severity: 1,410 critical, 6,766 high, 8,189 medium, 2,042 low · median wait so far 50.9 days
- **20,057 more are likely permanent** (+127 since the last report: 116 newly published, 12 older ones found for the first time, 1 left limbo): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **244 newly published** advisories entered limbo.
- 50 older advisories were found for the first time (47 in newly watched repos).
- **Left limbo** (likely permanent included): 2 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 3 advisories in all in this period, from any repository.
- **CVE changes:** 270 (52 reserved CVEs published, 41 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-h42g-x9f9-rgvr](https://github.com/validator/validator/security/advisories/GHSA-h42g-x9f9-rgvr) | `maven:nu.validator:validator, npm:vnu-jar` | critical | no CVE anywhere | 1 | `26.12.22` |
| [GHSA-9x8w-xc4r-m9w3](https://github.com/smallstep/certificates/security/advisories/GHSA-9x8w-xc4r-m9w3) | `go:github.com/smallstep/certificates` | critical | no CVE anywhere | 1 | `v0.31.0` |
| [GHSA-7hr8-6hv6-mvhw](https://github.com/smallstep/certificates/security/advisories/GHSA-7hr8-6hv6-mvhw) | `go:github.com/smallstep/certificates` | critical | no CVE anywhere | 1 | `v0.31.0` |
| [GHSA-r78r-8vgf-5gvc](https://github.com/J-F-Liu/lopdf/security/advisories/GHSA-r78r-8vgf-5gvc) | `rust:lopdf` | critical | no CVE anywhere | 0 | `–` |
| [GHSA-jqph-4jvg-qh9r](https://github.com/zhenorzz/goploy/security/advisories/GHSA-jqph-4jvg-qh9r) | `go:github.com/zhenorzz/goploy` | critical | no CVE anywhere | 0 | `1.20.1` |
| [GHSA-x4jw-r9rx-mjqh](https://github.com/getsentry/sentry/security/advisories/GHSA-x4jw-r9rx-mjqh) | `pip:sentry` | critical | no CVE anywhere | 0 | `26.12.2` |
| [GHSA-mh9h-v2h2-xr8x](https://github.com/zarr-developers/numcodecs/security/advisories/GHSA-mh9h-v2h2-xr8x) | `pip:numcodecs` | critical | no CVE anywhere | 0 | `0.18.0` |
| [GHSA-gxfm-xm57-rggc](https://github.com/zarr-developers/numcodecs/security/advisories/GHSA-gxfm-xm57-rggc) | `pip:numcodecs` | critical | no CVE anywhere | 0 | `0.18.0` |
| [GHSA-89cq-vh4r-f6j7](https://github.com/ontola/atomic-server/security/advisories/GHSA-89cq-vh4r-f6j7) | `rust:atomic-server` | critical | no CVE anywhere | 0 | `0.42.1` |
| [GHSA-rqcv-5q3h-rchq](https://github.com/bear/parsedatetime/security/advisories/GHSA-rqcv-5q3h-rchq) | `pip:parsedatetime` | high | no CVE anywhere | 1 | `2.6.1` |
| [GHSA-hcfq-rmj8-5w74](https://github.com/bear/parsedatetime/security/advisories/GHSA-hcfq-rmj8-5w74) | `pip:parsedatetime` | high | no CVE anywhere | 1 | `2.6.1` |
| [GHSA-wpgp-r9j3-rqqg](https://github.com/remarkablemark/inline-style-parser/security/advisories/GHSA-wpgp-r9j3-rqqg) | `npm:inline-style-parser` | high | no CVE anywhere | 1 | `0.2.11` |
| [GHSA-w789-wj6h-rww4](https://github.com/smallstep/certificates/security/advisories/GHSA-w789-wj6h-rww4) | `go:github.com/smallstep/certificates` | high | no CVE anywhere | 1 | `v0.31.0` |
| [GHSA-pm39-r4p8-3pq4](https://github.com/dolthub/go-mysql-server/security/advisories/GHSA-pm39-r4p8-3pq4) | `go:github.com/dolthub/go-mysql-server` | high | no CVE anywhere | 1 | `0.22.0` |
| [GHSA-967v-gpv3-2ccp](https://github.com/ldapts/ldapts/security/advisories/GHSA-967v-gpv3-2ccp) | `npm:ldapts` | high | no CVE anywhere | 1 | `9.3.7` |
| [GHSA-56m3-jvhj-q9g7](https://github.com/ldapts/ldapts/security/advisories/GHSA-56m3-jvhj-q9g7) | `npm:ldapts` | high | no CVE anywhere | 1 | `9.3.8` |
| [GHSA-jgf4-rm8q-25hj](https://github.com/chrisbottin/xml-parser/security/advisories/GHSA-jgf4-rm8q-25hj) | `npm:xml-parser-xo` | high | no CVE anywhere | 1 | `4.1.8` |
| [GHSA-wqfj-w7w8-c4x5](https://github.com/socketry/protocol-http2/security/advisories/GHSA-wqfj-w7w8-c4x5) | `rubygems:protocol-http2` | high | no CVE anywhere | 1 | `0.29.3` |
| [GHSA-7ghv-968m-7c34](https://github.com/msgpack/msgpack-java/security/advisories/GHSA-7ghv-968m-7c34) | `maven:org.msgpack:jackson-dataformat-msgpack` | high | no CVE anywhere | 1 | `0.9.14` |
| [GHSA-v22g-359c-qrq8](https://github.com/msgpack/msgpack-java/security/advisories/GHSA-v22g-359c-qrq8) | `maven:org.msgpack:jackson-dataformat-msgpack` | high | no CVE anywhere | 1 | `0.9.14` |
| [GHSA-j9c4-fqq4-h6h2](https://github.com/msgpack/msgpack-java/security/advisories/GHSA-j9c4-fqq4-h6h2) | `maven:org.msgpack:msgpack-core` | high | no CVE anywhere | 1 | `0.9.13` |
| [GHSA-fppq-m55h-c9hc](https://github.com/msgpack/msgpack-java/security/advisories/GHSA-fppq-m55h-c9hc) | `maven:org.msgpack:msgpack-core` | high | no CVE anywhere | 1 | `0.9.13` |
| [GHSA-w82m-cv3v-mg4j](https://github.com/msgpack/msgpack-java/security/advisories/GHSA-w82m-cv3v-mg4j) | `maven:org.msgpack:msgpack-core` | high | no CVE anywhere | 1 | `0.9.13` |
| [GHSA-ffqr-3x4g-rmwj](https://github.com/msgpack/msgpack-java/security/advisories/GHSA-ffqr-3x4g-rmwj) | `maven:org.msgpack:msgpack-core` | high | no CVE anywhere | 1 | `0.9.13` |
| [GHSA-qw7r-j275-9mhx](https://github.com/msgpack/msgpack-java/security/advisories/GHSA-qw7r-j275-9mhx) | `maven:org.msgpack:msgpack-core` | high | no CVE anywhere | 1 | `0.9.13` |

…and 219 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-p369-m483-pcw7](https://github.com/open-webui/open-webui/security/advisories/GHSA-p369-m483-pcw7) | CVE-2026-154786 RESERVED -> PUBLISHED |
| [GHSA-qcj6-wfc2-w359](https://github.com/esm-dev/esm.sh/security/advisories/GHSA-qcj6-wfc2-w359) | CVE-2026-102883 RESERVED -> PUBLISHED |
| [GHSA-2wmf-4p77-784q](https://github.com/appneta/tcpreplay/security/advisories/GHSA-2wmf-4p77-784q) | CVE-2026-102749 RESERVED -> PUBLISHED |
| [GHSA-3w5w-pp6p-wwjh](https://github.com/pluginsGLPI/order/security/advisories/GHSA-3w5w-pp6p-wwjh) | CVE-2026-50535 RESERVED -> PUBLISHED |
| [GHSA-67rj-44q7-wxp2](https://github.com/open-webui/open-webui/security/advisories/GHSA-67rj-44q7-wxp2) | CVE-2026-154691 RESERVED -> PUBLISHED |
| [GHSA-97vv-hxvv-9rw8](https://github.com/glpi-project/glpi-inventory-plugin/security/advisories/GHSA-97vv-hxvv-9rw8) | CVE-2026-48730 RESERVED -> PUBLISHED |
| [GHSA-9h7x-pggj-f6mq](https://github.com/esm-dev/esm.sh/security/advisories/GHSA-9h7x-pggj-f6mq) | CVE-2026-102545 RESERVED -> PUBLISHED |
| [GHSA-ch6m-68q4-4q4g](https://github.com/MontFerret/ferret/security/advisories/GHSA-ch6m-68q4-4q4g) | CVE-2026-102889 RESERVED -> PUBLISHED |
| [GHSA-jhm4-v227-4375](https://github.com/versatica/mediasoup/security/advisories/GHSA-jhm4-v227-4375) | CVE-2026-102838 RESERVED -> PUBLISHED |
| [GHSA-mr2p-7qj4-wg92](https://github.com/open-webui/open-webui/security/advisories/GHSA-mr2p-7qj4-wg92) | CVE-2026-154784 RESERVED -> PUBLISHED |
| [GHSA-p3pf-5cr4-wrmr](https://github.com/pluginsGLPI/fields/security/advisories/GHSA-p3pf-5cr4-wrmr) | CVE-2026-50537 RESERVED -> PUBLISHED |
| [GHSA-p9cq-fqxc-987w](https://github.com/versatica/mediasoup/security/advisories/GHSA-p9cq-fqxc-987w) | CVE-2026-102840 RESERVED -> PUBLISHED |
| [GHSA-pfqg-243f-8q25](https://github.com/appneta/tcpreplay/security/advisories/GHSA-pfqg-243f-8q25) | CVE-2026-102614 RESERVED -> PUBLISHED |
| [GHSA-vcvr-2r7j-p76h](https://github.com/pluginsGLPI/formcreator/security/advisories/GHSA-vcvr-2r7j-p76h) | CVE-2026-46422 RESERVED -> PUBLISHED |
| [GHSA-wm65-64rq-rh8r](https://github.com/mar10/wsgidav/security/advisories/GHSA-wm65-64rq-rh8r) | CVE-2026-55560 RESERVED -> PUBLISHED |
| [GHSA-wmvj-p56r-vqfv](https://github.com/pluginsGLPI/escalade/security/advisories/GHSA-wmvj-p56r-vqfv) | CVE-2026-50531 RESERVED -> PUBLISHED |
| [GHSA-xjjv-qfjr-95c3](https://github.com/3breadt/dd-plist/security/advisories/GHSA-xjjv-qfjr-95c3) | CVE-2026-108393 RESERVED -> PUBLISHED |
| [GHSA-2f84-pc75-783h](https://github.com/open-webui/open-webui/security/advisories/GHSA-2f84-pc75-783h) | CVE-2026-154672 RESERVED -> PUBLISHED |
| [GHSA-2r6p-wf9r-6px4](https://github.com/open-webui/open-webui/security/advisories/GHSA-2r6p-wf9r-6px4) | CVE-2026-154673 RESERVED -> PUBLISHED |
| [GHSA-2vmf-h3vc-w64c](https://github.com/open-webui/open-webui/security/advisories/GHSA-2vmf-h3vc-w64c) | CVE-2026-154674 RESERVED -> PUBLISHED |
| [GHSA-3vvh-g22g-jq6r](https://github.com/open-webui/open-webui/security/advisories/GHSA-3vvh-g22g-jq6r) | CVE-2026-154676 RESERVED -> PUBLISHED |
| [GHSA-5j82-qcv2-26x8](https://github.com/open-webui/open-webui/security/advisories/GHSA-5j82-qcv2-26x8) | CVE-2026-154690 RESERVED -> PUBLISHED |
| [GHSA-79v5-rfcw-rq43](https://github.com/open-webui/open-webui/security/advisories/GHSA-79v5-rfcw-rq43) | CVE-2026-154693 RESERVED -> PUBLISHED |
| [GHSA-7f97-6wqf-6hqp](https://github.com/open-webui/open-webui/security/advisories/GHSA-7f97-6wqf-6hqp) | CVE-2026-154694 RESERVED -> PUBLISHED |
| [GHSA-84m2-j8c5-mhm8](https://github.com/open-webui/open-webui/security/advisories/GHSA-84m2-j8c5-mhm8) | CVE-2026-154697 RESERVED -> PUBLISHED |

…and 245 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-7qr8-wrvq-566q](https://github.com/ash-project/ash/security/advisories/GHSA-7qr8-wrvq-566q) | `erlang:ash` | medium | CVE published, cited (`CVE-2026-86338`) | 89 | `3.33.4` |
| [GHSA-c2p4-p7q6-hr2j](https://github.com/ash-project/ash/security/advisories/GHSA-c2p4-p7q6-hr2j) | `erlang:ash` | medium | CVE published, cited (`CVE-2026-93477`) | 89 | `3.33.11` |
| [GHSA-6xg7-3f46-g3g5](https://github.com/ZenHive/mpp/security/advisories/GHSA-6xg7-3f46-g3g5) | `erlang:mpp` | high | no CVE anywhere | 89 | `0.19.0` |
| [GHSA-2g9q-rg79-676x](https://github.com/ZenHive/mpp/security/advisories/GHSA-2g9q-rg79-676x) | `erlang:mpp` | medium | no CVE anywhere | 89 | `0.19.0` |
| [GHSA-25v8-3q3q-3m7j](https://github.com/ZenHive/mpp/security/advisories/GHSA-25v8-3q3q-3m7j) | `erlang:mpp` | medium | no CVE anywhere | 89 | `0.19.0` |

661 advisories in limbo have waited more than a year.

## Coverage

Watchlist 69,619 repositories; 69,619 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 8,707 checked in the last 24 hours; 38,636 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
