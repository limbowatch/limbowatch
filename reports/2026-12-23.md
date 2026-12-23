# Limbo Tracker daily report — 2026-12-23

Generated 2026-12-23 06:37:34 UTC; changes since 2026-12-22 06:37:00 UTC.

## Now

- **18,114 advisories in limbo** (+209 since the last report: 220 newly published, 41 older ones found for the first time, 52 left limbo): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 11,528 with no CVE anywhere · 594 citing a CVE that's still only reserved · 2,283 with a CVE from another CNA they don't cite
  - severity: 1,397 critical, 6,660 high, 8,048 medium, 2,009 low · median wait so far 51.6 days
- **19,930 more are likely permanent** (+228 since the last report: 177 newly published, 55 older ones found for the first time, 4 left limbo): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **220 newly published** advisories entered limbo.
- 41 older advisories were found for the first time (33 in newly watched repos).
- **Left limbo** (likely permanent included): 56 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 56 advisories in all in this period, from any repository.
- **CVE changes:** 132 (6 reserved CVEs published, 36 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-jr2p-9px8-3rhq](https://github.com/pydantic/logfire/security/advisories/GHSA-jr2p-9px8-3rhq) | `pip:logfire` | critical | CVE published, cited (`CVE-2026-156488`) | 1 | `6.0.1` |
| [GHSA-rgqf-mf77-7rcf](https://github.com/pydantic/logfire/security/advisories/GHSA-rgqf-mf77-7rcf) | `pip:logfire` | critical | CVE published, cited (`CVE-2026-156489`) | 1 | `6.0.1` |
| [GHSA-qx69-p4r7-h2q7](https://github.com/bank-vaults/vault-secrets-webhook/security/advisories/GHSA-qx69-p4r7-h2q7) | `go:github.com/bank-vaults/vault-secrets-webhook` | critical | no CVE anywhere | 1 | `1.24.0` |
| [GHSA-j86q-rx77-v3rh](https://github.com/bank-vaults/vault-secrets-webhook/security/advisories/GHSA-j86q-rx77-v3rh) | `go:github.com/bank-vaults/vault-secrets-webhook` | critical | no CVE anywhere | 1 | `1.24.0` |
| [GHSA-m994-ff6m-g7mc](https://github.com/J-F-Liu/lopdf/security/advisories/GHSA-m994-ff6m-g7mc) | `rust:lopdf` | critical | no CVE anywhere | 0 | `–` |
| [GHSA-j8wj-j538-pqvm](https://github.com/J-F-Liu/lopdf/security/advisories/GHSA-j8wj-j538-pqvm) | `rust:lopdf` | critical | no CVE anywhere | 0 | `–` |
| [GHSA-8vv4-5gpm-x2m7](https://github.com/J-F-Liu/lopdf/security/advisories/GHSA-8vv4-5gpm-x2m7) | `rust:lopdf` | critical | no CVE anywhere | 0 | `–` |
| [GHSA-944c-c5wh-fv53](https://github.com/J-F-Liu/lopdf/security/advisories/GHSA-944c-c5wh-fv53) | `rust:lopdf` | critical | no CVE anywhere | 0 | `–` |
| [GHSA-4pg5-m96g-xppc](https://github.com/eXist-db/exist/security/advisories/GHSA-4pg5-m96g-xppc) | `maven:org.exist-db:exist-core` | critical | no CVE anywhere | 0 | `6.4.2` |
| [GHSA-jx5x-7m6x-mcgj](https://github.com/eXist-db/exist/security/advisories/GHSA-jx5x-7m6x-mcgj) | `maven:org.exist-db:exist-core` | critical | no CVE anywhere | 0 | `6.4.2` |
| [GHSA-m5mx-r6vf-843p](https://github.com/avitorio/outstatic/security/advisories/GHSA-m5mx-r6vf-843p) | `npm:outstatic` | critical | CVE published by another CNA, not cited (`CVE-2026-158278`) | 0 | `2.2.6` |
| [GHSA-22vv-96cp-pw5j](https://github.com/deepjavalibrary/djl/security/advisories/GHSA-22vv-96cp-pw5j) | `maven:ai.djl:api` | critical | CVE published, cited (`CVE-2026-158040`) | 0 | `0.39.0` |
| [GHSA-qmxc-pf92-g5q8](https://github.com/openhab/openhab-addons/security/advisories/GHSA-qmxc-pf92-g5q8) | `maven:org.openhab.addons.bundles:org.openhab.binding.shelly` | critical | no CVE anywhere | 0 | `5.3.0` |
| [GHSA-5gjp-pvwp-m2j4](https://github.com/carrierwaveuploader/carrierwave/security/advisories/GHSA-5gjp-pvwp-m2j4) | `rubygems:carrierwave` | high | no CVE anywhere | 1 | `3.1.5, 4.0.0.rc2` |
| [GHSA-jhqg-hwv8-pgxm](https://github.com/carrierwaveuploader/carrierwave/security/advisories/GHSA-jhqg-hwv8-pgxm) | `rubygems:carrierwave` | high | no CVE anywhere | 1 | `3.1.5, 4.0.0.rc2` |
| [GHSA-xw5h-xx3f-9xc7](https://github.com/boazsegev/iodine/security/advisories/GHSA-xw5h-xx3f-9xc7) | `rubygems:iodine` | high | no CVE anywhere | 1 | `0.8.8` |
| [GHSA-868j-79m3-42r8](https://github.com/mcollina/msgpack5/security/advisories/GHSA-868j-79m3-42r8) | `npm:msgpack5` | high | no CVE anywhere | 1 | `7.0.2` |
| [GHSA-7jmg-fvww-4h79](https://github.com/mnemosyne-oss/mnemosyne/security/advisories/GHSA-7jmg-fvww-4h79) | `pip:mnemosyne-memory` | high | no CVE anywhere | 1 | `4.2.5` |
| [GHSA-mx84-5v77-c55g](https://github.com/brianmario/yajl-ruby/security/advisories/GHSA-mx84-5v77-c55g) | `rubygems:yajl-ruby` | high | no CVE anywhere | 1 | `1.4.5` |
| [GHSA-hxjc-hx8f-26x3](https://github.com/libp2p/js-libp2p/security/advisories/GHSA-hxjc-hx8f-26x3) | `npm:@libp2p/yamux` | high | no CVE anywhere | 0 | `8.0.9` |
| [GHSA-x5h9-gjch-p4pc](https://github.com/LaWebcapsule/d9/security/advisories/GHSA-x5h9-gjch-p4pc) | `npm:@wbce-d9/api, npm:@wbce-d9/directus9` | high | no CVE anywhere | 0 | `12.10.1, 12.0.35` |
| [GHSA-hf54-gfqq-c65c](https://github.com/fedify-dev/fedify/security/advisories/GHSA-hf54-gfqq-c65c) | `jsr:@fedify/fedify, npm:@fedify/fedify` | high | no CVE anywhere | 0 | `2.0.37, 2.1.33, 2.2.22, 2.3.17, 2.4.7` |
| [GHSA-x44x-cfph-22qc](https://github.com/thymeleaf/thymeleaf/security/advisories/GHSA-x44x-cfph-22qc) | `maven:org.thymeleaf:thymeleaf, maven:org.thymeleaf:thymel…` | high | no CVE anywhere | 0 | `3.1.8.RELEASE` |
| [GHSA-hqm7-fm64-hrp8](https://github.com/thymeleaf/thymeleaf/security/advisories/GHSA-hqm7-fm64-hrp8) | `maven:org.thymeleaf:thymeleaf-spring5, maven:org.thymelea…` | high | no CVE anywhere | 0 | `3.1.8.RELEASE` |
| [GHSA-72mg-r9f7-3xq2](https://github.com/thymeleaf/thymeleaf/security/advisories/GHSA-72mg-r9f7-3xq2) | `maven:org.thymeleaf:thymeleaf` | high | no CVE anywhere | 0 | `3.1.8.RELEASE` |

…and 195 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-2783-9jcw-7973](https://github.com/phaag/nfdump/security/advisories/GHSA-2783-9jcw-7973) | CVE-2026-102691 RESERVED -> PUBLISHED |
| [GHSA-592f-cqf5-25gj](https://github.com/phaag/nfdump/security/advisories/GHSA-592f-cqf5-25gj) | CVE-2026-102733 RESERVED -> PUBLISHED |
| [GHSA-f4h6-ggp5-gfm4](https://github.com/Sylius/SyliusGridBundle/security/advisories/GHSA-f4h6-ggp5-gfm4) | CVE-2026-151215 RESERVED -> PUBLISHED |
| [GHSA-hrq2-gcm6-vcqg](https://github.com/phaag/nfdump/security/advisories/GHSA-hrq2-gcm6-vcqg) | CVE-2026-102694 RESERVED -> PUBLISHED |
| [GHSA-9vgp-37p6-4x9q](https://github.com/Sylius/MolliePlugin/security/advisories/GHSA-9vgp-37p6-4x9q) | CVE-2026-151214 RESERVED -> PUBLISHED |
| [GHSA-rqvj-fxpc-7jc4](https://github.com/Sylius/Sylius/security/advisories/GHSA-rqvj-fxpc-7jc4) | CVE-2026-144751 RESERVED -> PUBLISHED |
| [GHSA-8gg8-vfvj-39xj](https://github.com/pheditor/pheditor/security/advisories/GHSA-8gg8-vfvj-39xj) | cites CVE-2026-158053 (was none) |
| [GHSA-hmq9-xw4w-7ppc](https://github.com/flytohub/flyto-core/security/advisories/GHSA-hmq9-xw4w-7ppc) | cites CVE-2026-158015 (was none) |
| [GHSA-xchh-cp84-9838](https://github.com/flytohub/flyto-core/security/advisories/GHSA-xchh-cp84-9838) | cites CVE-2026-158014 (was none) |
| [GHSA-2gwx-67mg-hfr3](https://github.com/adminneo-org/adminneo/security/advisories/GHSA-2gwx-67mg-hfr3) | cites CVE-2026-130375 (was none) |
| [GHSA-2mpg-6wp5-435p](https://github.com/openwrt/uhttpd/security/advisories/GHSA-2mpg-6wp5-435p) | cites CVE-2026-158308 (was none) |
| [GHSA-34vq-766q-gc73](https://github.com/libp2p/py-libp2p/security/advisories/GHSA-34vq-766q-gc73) | cites CVE-2026-158016 (was none) |
| [GHSA-4685-2jw3-3x6c](https://github.com/chrome-php/chrome/security/advisories/GHSA-4685-2jw3-3x6c) | cites CVE-2026-155156 (was none) |
| [GHSA-4m6g-h9mv-wqjc](https://github.com/vllm-project/vllm/security/advisories/GHSA-4m6g-h9mv-wqjc) | cites CVE-2026-116179 (was none) |
| [GHSA-57g7-w24v-x6g3](https://github.com/vbpf/prevail/security/advisories/GHSA-57g7-w24v-x6g3) | cites CVE-2026-158050 (was none) |
| [GHSA-5r3c-5x4v-8gjh](https://github.com/vllm-project/vllm/security/advisories/GHSA-5r3c-5x4v-8gjh) | cites CVE-2026-130686 (was none) |
| [GHSA-6whm-vq2p-8m93](https://github.com/flytohub/flyto-core/security/advisories/GHSA-6whm-vq2p-8m93) | cites CVE-2026-158001 (was none) |
| [GHSA-83vv-qrc6-h3hx](https://github.com/openwrt/uhttpd/security/advisories/GHSA-83vv-qrc6-h3hx) | cites CVE-2026-158309 (was none) |
| [GHSA-99jq-33q7-4w7q](https://github.com/cesanta/mongoose/security/advisories/GHSA-99jq-33q7-4w7q) | cites CVE-2026-134171 (was none) |
| [GHSA-9jfh-v443-w3fj](https://github.com/contao/contao/security/advisories/GHSA-9jfh-v443-w3fj) | cites CVE-2026-126662 (was none) |
| [GHSA-9q28-xj2j-qpv8](https://github.com/dadrus/heimdall/security/advisories/GHSA-9q28-xj2j-qpv8) | cites CVE-2026-158307 (was none) |
| [GHSA-cfx6-94gc-h774](https://github.com/cube-js/cube/security/advisories/GHSA-cfx6-94gc-h774) | cites CVE-2026-158315 (was none) |
| [GHSA-cjg2-qmrg-6h4h](https://github.com/flytohub/flyto-core/security/advisories/GHSA-cjg2-qmrg-6h4h) | cites CVE-2026-158000 (was none) |
| [GHSA-g6q3-mf7c-27jh](https://github.com/getkirby/kirby/security/advisories/GHSA-g6q3-mf7c-27jh) | cites CVE-2026-134765 (was none) |
| [GHSA-gj7f-g8j2-wxxr](https://github.com/adminneo-org/adminneo/security/advisories/GHSA-gj7f-g8j2-wxxr) | cites CVE-2026-130361 (was none) |

…and 107 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-wmjm-65q2-7f5c](https://github.com/daptin/daptin/security/advisories/GHSA-wmjm-65q2-7f5c) | `go:github.com/daptin/daptin` | high | no CVE anywhere | 89 | `0.13.27` |
| [GHSA-mhxc-hfx2-7w79](https://github.com/goshs-labs/goshs/security/advisories/GHSA-mhxc-hfx2-7w79) | `go:goshs.de/goshs/v2` | medium | no CVE anywhere | 89 | `v2.1.7` |
| [GHSA-q8gg-q2wc-w52g](https://github.com/goshs-labs/goshs/security/advisories/GHSA-q8gg-q2wc-w52g) | `go:goshs.de/goshs/v2` | medium | no CVE anywhere | 89 | `v2.1.7` |
| [GHSA-5xmj-q75g-593f](https://github.com/daptin/daptin/security/advisories/GHSA-5xmj-q75g-593f) | `go:github.com/daptin/daptin` | high | no CVE anywhere | 89 | `0.13.24` |
| [GHSA-87rv-2gv4-j4v8](https://github.com/getfider/fider/security/advisories/GHSA-87rv-2gv4-j4v8) | `go:github.com/getfider/fider` | medium | no CVE anywhere | 89 | `0.37.0` |

660 advisories in limbo have waited more than a year.

## Coverage

Watchlist 69,244 repositories; 69,243 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 7,158 checked in the last 24 hours; 38,633 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
