# Limbo Tracker daily report — 2026-12-20

Generated 2026-12-20 06:36:56 UTC; changes since 2026-12-19 06:37:03 UTC.

## Now

- **17,514 advisories in limbo** (+124 since the last report: 108 newly published, 17 older ones found for the first time, 1 left limbo): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 10,990 with no CVE anywhere · 566 citing a CVE that's still only reserved · 2,368 with a CVE from another CNA they don't cite
  - severity: 1,371 critical, 6,476 high, 7,735 medium, 1,932 low · median wait so far 51.8 days
- **19,441 more are likely permanent** (+95 since the last report: 95 newly published, 0 older ones found for the first time, 0 left limbo): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **108 newly published** advisories entered limbo.
- 17 older advisories were found for the first time (0 in newly watched repos).
- **Left limbo** (likely permanent included): 0 reviewed by GitHub, 1 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. **GitHub reviewed no advisories at all in this period.**
- **CVE changes:** 192 (1 reserved CVEs published, 166 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-j8rp-m8w3-6jwm](https://github.com/kubernetes-sigs/cluster-api-provider-azure/security/advisories/GHSA-j8rp-m8w3-6jwm) | `go:sigs.k8s.io/cluster-api-provider-azure` | critical | CVE published, cited (`CVE-2026-150035`) | 1 | `1.26.3, 1.27.2, 1.28.2` |
| [GHSA-hxf7-fh84-qwmh](https://github.com/kubernetes-sigs/cluster-api-provider-azure/security/advisories/GHSA-hxf7-fh84-qwmh) | `go:sigs.k8s.io/cluster-api-provider-azure` | critical | CVE published, cited (`CVE-2026-153060`) | 1 | `1.26.3, 1.27.2, 1.28.2` |
| [GHSA-qwpp-jxj9-mmg2](https://github.com/kubernetes-sigs/cluster-api-provider-azure/security/advisories/GHSA-qwpp-jxj9-mmg2) | `go:sigs.k8s.io/cluster-api-provider-azure` | critical | CVE published, cited (`CVE-2026-153059`) | 1 | `1.26.3, 1.27.2, 1.28.2` |
| [GHSA-jhmh-wq24-gp3p](https://github.com/vercel/eve/security/advisories/GHSA-jhmh-wq24-gp3p) | `npm:eve` | critical | no CVE anywhere | 1 | `0.83.0` |
| [GHSA-j467-3232-4cgv](https://github.com/daptin/daptin/security/advisories/GHSA-j467-3232-4cgv) | `go:github.com/daptin/daptin` | critical | no CVE anywhere | 0 | `–` |
| [GHSA-cjh5-49mf-7224](https://github.com/prest/prest/security/advisories/GHSA-cjh5-49mf-7224) | `go:github.com/prest/prest/v2` | critical | no CVE anywhere | 0 | `2.8.0` |
| [GHSA-234p-4r2m-97c7](https://github.com/hapijs/content/security/advisories/GHSA-234p-4r2m-97c7) | `npm:@hapi/content` | high | no CVE anywhere | 1 | `6.0.4` |
| [GHSA-9hp4-wvx6-pwcw](https://github.com/voidzero-dev/vite-plus/security/advisories/GHSA-9hp4-wvx6-pwcw) | `npm:vite-plus` | high | no CVE anywhere | 1 | `1.11.1` |
| [GHSA-h9gv-f842-2hfx](https://github.com/voidzero-dev/vite-plus/security/advisories/GHSA-h9gv-f842-2hfx) | `npm:vite-plus` | high | no CVE anywhere | 1 | `1.11.1` |
| [GHSA-ff83-cvp9-h5h3](https://github.com/voidzero-dev/vite-plus/security/advisories/GHSA-ff83-cvp9-h5h3) | `npm:vite-plus` | high | no CVE anywhere | 1 | `1.11.1` |
| [GHSA-w3fr-4c3g-xhw3](https://github.com/voidzero-dev/vite-plus/security/advisories/GHSA-w3fr-4c3g-xhw3) | `npm:vite-plus` | high | no CVE anywhere | 1 | `1.11.1` |
| [GHSA-qfvg-px44-8j22](https://github.com/ecederstrand/exchangelib/security/advisories/GHSA-qfvg-px44-8j22) | `pip:exchangelib` | high | no CVE anywhere | 1 | `5.6.1` |
| [GHSA-g2cf-gvmv-xqv6](https://github.com/Kludex/starlette/security/advisories/GHSA-g2cf-gvmv-xqv6) | `pip:starlette` | high | CVE published, cited (`CVE-2026-155725`) | 1 | `1.11.0` |
| [GHSA-cm4h-jjqg-qfrm](https://github.com/typegoose/mongodb-memory-server/security/advisories/GHSA-cm4h-jjqg-qfrm) | `npm:mongodb-memory-server-core` | high | no CVE anywhere | 1 | `11.6.0, 12.1.0` |
| [GHSA-cj7h-8p27-8rm2](https://github.com/yaronf/httpsign/security/advisories/GHSA-cj7h-8p27-8rm2) | `go:github.com/yaronf/httpsign` | high | no CVE anywhere | 1 | `0.7.1` |
| [GHSA-g7vq-gg3g-5pf9](https://github.com/yiisoft/yii2/security/advisories/GHSA-g7vq-gg3g-5pf9) | `composer:yiisoft/yii2` | high | no CVE anywhere | 1 | `2.0.56` |
| [GHSA-49cx-fj3h-84qf](https://github.com/linkml/linkml/security/advisories/GHSA-49cx-fj3h-84qf) | `pip:linkml` | high | no CVE anywhere | 1 | `1.12.2` |
| [GHSA-gcmh-9pjj-7fp4](https://github.com/yiisoft/yii2/security/advisories/GHSA-gcmh-9pjj-7fp4) | `composer:yiisoft/yii2` | high | CVE reserved (RBP) (`CVE-2026-63331`) | 1 | `2.0.56` |
| [GHSA-wwp6-3v9j-rvhm](https://github.com/yiisoft/yii2/security/advisories/GHSA-wwp6-3v9j-rvhm) | `composer:yiisoft/yii2` | high | no CVE anywhere | 1 | `2.0.56` |
| [GHSA-7h2p-8q5p-h4h8](https://github.com/yiisoft/yii2/security/advisories/GHSA-7h2p-8q5p-h4h8) | `composer:yiisoft/yii2` | high | no CVE anywhere | 1 | `2.0.56` |
| [GHSA-vjqc-c9vf-3qfh](https://github.com/mcp-use/mcp-use/security/advisories/GHSA-vjqc-c9vf-3qfh) | `npm:@mcp-use/cli, npm:@mcp-use/inspector` | high | no CVE anywhere | 1 | `20.5.0, 5.7.0` |
| [GHSA-cw6g-gw8v-5hq7](https://github.com/kubernetes-sigs/cluster-api-provider-azure/security/advisories/GHSA-cw6g-gw8v-5hq7) | `go:sigs.k8s.io/cluster-api-provider-azure` | high | CVE published, cited (`CVE-2026-153061`) | 1 | `1.26.3, 1.27.2, 1.28.2` |
| [GHSA-whwg-fj98-2r65](https://github.com/tsutsu3/linkify-it-py/security/advisories/GHSA-whwg-fj98-2r65) | `pip:linkify-it-py` | high | no CVE anywhere | 0 | `2.2.3` |
| [GHSA-r453-j7x9-467w](https://github.com/aquaproj/aqua/security/advisories/GHSA-r453-j7x9-467w) | `go:github.com/aquaproj/aqua/v2` | high | no CVE anywhere | 0 | `2.66.4` |
| [GHSA-99cr-849j-pg44](https://github.com/aquaproj/aqua/security/advisories/GHSA-99cr-849j-pg44) | `go:github.com/aquaproj/aqua/v2` | high | no CVE anywhere | 0 | `2.66.5` |

…and 83 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-qqgq-jfp9-737j](https://github.com/livebook-dev/livebook/security/advisories/GHSA-qqgq-jfp9-737j) | CVE-2026-151203 RESERVED -> PUBLISHED |
| [GHSA-3j2f-qhrc-rjfj](https://github.com/OpenIdentityPlatform/OpenAM/security/advisories/GHSA-3j2f-qhrc-rjfj) | cites CVE-2026-123550 (was none) |
| [GHSA-4qv5-q4g7-hp5r](https://github.com/espocrm/espocrm/security/advisories/GHSA-4qv5-q4g7-hp5r) | cites CVE-2026-126306 (was none) |
| [GHSA-545c-rm35-2jj2](https://github.com/OpenIdentityPlatform/OpenAM/security/advisories/GHSA-545c-rm35-2jj2) | cites CVE-2026-123545 (was none) |
| [GHSA-6pjq-v35w-jmjh](https://github.com/espocrm/espocrm/security/advisories/GHSA-6pjq-v35w-jmjh) | cites CVE-2026-118686 (was none) |
| [GHSA-7x84-xhp8-6cqj](https://github.com/CrowCpp/Crow/security/advisories/GHSA-7x84-xhp8-6cqj) | cites CVE-2026-116011 (was none) |
| [GHSA-j6q5-9jwj-9p8q](https://github.com/espocrm/espocrm/security/advisories/GHSA-j6q5-9jwj-9p8q) | cites CVE-2026-126305 (was none) |
| [GHSA-jqc8-qjfv-5m6r](https://github.com/zarr-developers/numcodecs/security/advisories/GHSA-jqc8-qjfv-5m6r) | cites CVE-2026-149205 (was none) |
| [GHSA-r3jc-85h3-h7g2](https://github.com/WWBN/AVideo/security/advisories/GHSA-r3jc-85h3-h7g2) | cites CVE-2026-116800 (was none) |
| [GHSA-v64v-r7qm-w5x4](https://github.com/WWBN/AVideo/security/advisories/GHSA-v64v-r7qm-w5x4) | cites CVE-2026-124424 (was none) |
| [GHSA-x7wr-5gxg-v833](https://github.com/OpenIdentityPlatform/OpenAM/security/advisories/GHSA-x7wr-5gxg-v833) | cites CVE-2026-123543 (was none) |
| [GHSA-276f-qhr9-5cp8](https://github.com/isaacs/node-tar/security/advisories/GHSA-276f-qhr9-5cp8) | cites CVE-2026-140250 (was none) |
| [GHSA-2gwf-vxp5-f9v2](https://github.com/OpenIdentityPlatform/OpenAM/security/advisories/GHSA-2gwf-vxp5-f9v2) | cites CVE-2026-123546 (was none) |
| [GHSA-6gg2-2v5m-454x](https://github.com/OpenIdentityPlatform/OpenAM/security/advisories/GHSA-6gg2-2v5m-454x) | cites CVE-2026-123544 (was none) |
| [GHSA-7q42-6xr7-9rmw](https://github.com/OpenIdentityPlatform/OpenAM/security/advisories/GHSA-7q42-6xr7-9rmw) | cites CVE-2026-123537 (was none) |
| [GHSA-92g9-59rr-c3qg](https://github.com/Admidio/admidio/security/advisories/GHSA-92g9-59rr-c3qg) | cites CVE-2026-117554 (was none) |
| [GHSA-cx46-26xc-2w7f](https://github.com/WWBN/AVideo/security/advisories/GHSA-cx46-26xc-2w7f) | cites CVE-2026-116139 (was none) |
| [GHSA-fhqm-62hv-4phw](https://github.com/OpenIdentityPlatform/OpenAM/security/advisories/GHSA-fhqm-62hv-4phw) | cites CVE-2026-123547 (was none) |
| [GHSA-h93p-35jm-rj83](https://github.com/OpenIdentityPlatform/OpenAM/security/advisories/GHSA-h93p-35jm-rj83) | cites CVE-2026-123542 (was none) |
| [GHSA-j56q-q3r3-hg7f](https://github.com/OpenIdentityPlatform/OpenAM/security/advisories/GHSA-j56q-q3r3-hg7f) | cites CVE-2026-123538 (was none) |
| [GHSA-mgwg-24cx-c8w3](https://github.com/OpenIdentityPlatform/OpenAM/security/advisories/GHSA-mgwg-24cx-c8w3) | cites CVE-2026-123548 (was none) |
| [GHSA-q77r-9mjq-mjw6](https://github.com/WWBN/AVideo/security/advisories/GHSA-q77r-9mjq-mjw6) | cites CVE-2026-123486 (was none) |
| [GHSA-rmw3-j353-w9f7](https://github.com/OpenIdentityPlatform/OpenAM/security/advisories/GHSA-rmw3-j353-w9f7) | cites CVE-2026-123536 (was none) |
| [GHSA-rw43-r238-4c7j](https://github.com/OpenIdentityPlatform/OpenAM/security/advisories/GHSA-rw43-r238-4c7j) | cites CVE-2026-123541 (was none) |
| [GHSA-v6hq-3cfh-5gr6](https://github.com/OpenIdentityPlatform/OpenAM/security/advisories/GHSA-v6hq-3cfh-5gr6) | cites CVE-2026-123539 (was none) |

…and 167 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-mhvh-4j3w-7pvj](https://github.com/InvoicePlane/InvoicePlane/security/advisories/GHSA-mhvh-4j3w-7pvj) | `npm:application/modules/invoices/controllers/Invoices.php` | high | CVE published, cited (`CVE-2026-49850`) | 89 | `–` |
| [GHSA-9248-qccw-7x7j](https://github.com/InvoicePlane/InvoicePlane/security/advisories/GHSA-9248-qccw-7x7j) | `npm:application/modules/invoices/controllers/Invoices.php` | high | CVE published, cited (`CVE-2026-50547`) | 89 | `–` |
| [GHSA-98c8-px3r-68c6](https://github.com/requarks/wiki/security/advisories/GHSA-98c8-px3r-68c6) | `npm:wikijs` | high | CVE published, cited (`CVE-2026-120697`) | 89 | `2.5.315` |
| [GHSA-45cp-v5ph-2jhm](https://github.com/requarks/wiki/security/advisories/GHSA-45cp-v5ph-2jhm) | `npm:wiki.js` | high | CVE published, cited (`CVE-2026-120698`) | 89 | `2.5.315` |
| [GHSA-62cj-9j72-mfrh](https://github.com/ether/etherpad/security/advisories/GHSA-62cj-9j72-mfrh) | `npm:ep_etherpad-lite` | medium | no CVE anywhere | 89 | `3.3.6` |

659 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,927 repositories; 68,927 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 7,008 checked in the last 24 hours; 38,561 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
