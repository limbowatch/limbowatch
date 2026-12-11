# Limbo Tracker daily report — 2026-12-11

Generated 2026-12-11 06:51:25 UTC; changes since 2026-12-10 06:44:33 UTC.

## Now

- **15,053 advisories in limbo** (+188 since the last report: 170 newly published, 40 older ones found for the first time, 22 left limbo): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 9,338 with no CVE anywhere · 490 citing a CVE that's still only reserved · 1,991 with a CVE from another CNA they don't cite
  - severity: 1,242 critical, 5,766 high, 6,493 medium, 1,552 low · median wait so far 51.3 days
- **18,452 more are likely permanent** (+254 since the last report: 139 newly published, 118 older ones found for the first time, 3 left limbo): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **170 newly published** advisories entered limbo.
- 40 older advisories were found for the first time (36 in newly watched repos).
- **Left limbo** (likely permanent included): 25 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 37 advisories in all in this period, from any repository.
- **CVE changes:** 183 (48 reserved CVEs published, 130 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-qxgr-qcfv-59w9](https://github.com/adfinis/document-merge-service/security/advisories/GHSA-qxgr-qcfv-59w9) | `pip:document-merge-service` | critical | CVE reserved (RBP) (`CVE-2026-61557`) | 1 | `v9.2.4, v10.0.1` |
| [GHSA-7wph-vx9q-38pm](https://github.com/eduMFA/eduMFA/security/advisories/GHSA-7wph-vx9q-38pm) | `pip:edumfa` | critical | no CVE anywhere | 0 | `2.9.7` |
| [GHSA-5hww-55f3-3fxf](https://github.com/opencast/opencast/security/advisories/GHSA-5hww-55f3-3fxf) | `maven:org.opencastproject:opencast-kernel` | critical | no CVE anywhere | 0 | `21.1` |
| [GHSA-9m94-vvf2-qqjh](https://github.com/opencast/opencast/security/advisories/GHSA-9m94-vvf2-qqjh) | `maven:org.opencastproject:opencast-kernel` | critical | no CVE anywhere | 0 | `20.9, 21.2` |
| [GHSA-r564-vg65-44h9](https://github.com/opencast/opencast/security/advisories/GHSA-r564-vg65-44h9) | `maven:org.opencastproject:opencast-userdirectory` | critical | no CVE anywhere | 0 | `20.8, 21.1` |
| [GHSA-p33p-fg3x-9qg3](https://github.com/YesWiki/yeswiki/security/advisories/GHSA-p33p-fg3x-9qg3) | `composer:yeswiki/yeswiki` | critical | no CVE anywhere | 0 | `4.8.0` |
| [GHSA-cg2h-p6rr-5jww](https://github.com/YesWiki/yeswiki/security/advisories/GHSA-cg2h-p6rr-5jww) | `composer:yeswiki/yeswiki` | critical | no CVE anywhere | 0 | `4.8.0, 5.0.0-beta1` |
| [GHSA-586q-8676-p43g](https://github.com/gradle/gradle/security/advisories/GHSA-586q-8676-p43g) | `maven:org.gradle:gradle-core` | critical | no CVE anywhere | 0 | `8.14.9, 9.9.4` |
| [GHSA-63mr-cqf8-pp36](https://github.com/OpenMage/magento-lts/security/advisories/GHSA-63mr-cqf8-pp36) | `composer:openmage/magento-lts` | critical | no CVE anywhere | 0 | `20.18.7, 20.19.5, 21.0.0-beta8` |
| [GHSA-hcvw-m582-qfw5](https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-hcvw-m582-qfw5) | `maven:org.xwiki.platform:xwiki-platform-panels-ui` | critical | CVE published, cited (`CVE-2026-149710`) | 0 | `17.10.10, 18.4.1, 18.5.0-rc-1, 16.10.18` |
| [GHSA-vr5f-x4ch-vcpx](https://github.com/craftcms/cms/security/advisories/GHSA-vr5f-x4ch-vcpx) | `composer:craftcms/cms` | critical | CVE published by another CNA, not cited (`CVE-2026-149920`) | 0 | `5.12.6, 6.0.0-beta.4, 4.18.10` |
| [GHSA-fq7x-r2p3-q6vp](https://github.com/craftcms/commerce/security/advisories/GHSA-fq7x-r2p3-q6vp) | `composer:craftcms/commerce` | critical | no CVE anywhere | 0 | `5.7.10, 4.12.5` |
| [GHSA-37w2-qqmw-fjcw](https://github.com/tg123/sshpiper/security/advisories/GHSA-37w2-qqmw-fjcw) | `go:github.com/tg123/sshpiper` | critical | no CVE anywhere | 0 | `–` |
| [GHSA-g4q9-f74q-w9rw](https://github.com/endojs/endo/security/advisories/GHSA-g4q9-f74q-w9rw) | `npm:ses` | high | no CVE anywhere | 1 | `2.3.1, 1.15.1, 0.18.9` |
| [GHSA-mq79-9x3w-997j](https://github.com/AmauriC/tarteaucitron.js/security/advisories/GHSA-mq79-9x3w-997j) | `npm:tarteaucitronjs` | high | no CVE anywhere | 1 | `–` |
| [GHSA-4vf2-3m4p-vqwh](https://github.com/stenciljs/output-targets/security/advisories/GHSA-4vf2-3m4p-vqwh) | `npm:@stencil/vue-output-target` | high | no CVE anywhere | 1 | `0.15.2` |
| [GHSA-85f3-g2pw-w88j](https://github.com/rook/rook/security/advisories/GHSA-85f3-g2pw-w88j) | `go:github.com/rook/rook` | high | no CVE anywhere | 1 | `1.21.4, 1.20.11` |
| [GHSA-7q6w-64v8-h6wf](https://github.com/rook/rook/security/advisories/GHSA-7q6w-64v8-h6wf) | `go:github.com/rook/rook` | high | no CVE anywhere | 1 | `1.21.4, 1.20.11` |
| [GHSA-3677-89f9-8p44](https://github.com/rook/rook/security/advisories/GHSA-3677-89f9-8p44) | `go:github.com/rook/rook` | high | no CVE anywhere | 1 | `1.21.3, 1.20.11` |
| [GHSA-qjqw-24x5-426q](https://github.com/rook/rook/security/advisories/GHSA-qjqw-24x5-426q) | `go:github.com/rook/rook` | high | no CVE anywhere | 1 | `1.21.4, 1.20.11` |
| [GHSA-rx28-c24h-x234](https://github.com/websockets/ws/security/advisories/GHSA-rx28-c24h-x234) | `npm:ws` | high | no CVE anywhere | 1 | `5.2.9, 6.2.8, 7.5.15, 8.23.2` |
| [GHSA-w7p6-25gg-jppr](https://github.com/websockets/ws/security/advisories/GHSA-w7p6-25gg-jppr) | `npm:ws` | high | no CVE anywhere | 1 | `5.2.9, 6.2.8, 7.5.15, 8.23.2` |
| [GHSA-693r-hvj7-j627](https://github.com/rook/rook/security/advisories/GHSA-693r-hvj7-j627) | `go:github.com/rook/rook` | high | no CVE anywhere | 1 | `1.21.4, 1.20.11` |
| [GHSA-vm4j-v228-xc7x](https://github.com/ruby-git/ruby-git/security/advisories/GHSA-vm4j-v228-xc7x) | `rubygems:git` | high | no CVE anywhere | 1 | `5.7.2, 6.1.0` |
| [GHSA-wg5r-4h8f-3w25](https://github.com/ruby/debug/security/advisories/GHSA-wg5r-4h8f-3w25) | `rubygems:debug` | high | no CVE anywhere | 1 | `1.11.2` |

…and 145 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-4mc6-qmpp-g7gw](https://github.com/Haivision/srt/security/advisories/GHSA-4mc6-qmpp-g7gw) | CVE-2026-55868 RESERVED -> PUBLISHED |
| [GHSA-55hc-p6p7-pmx2](https://github.com/cisagov/Malcolm/security/advisories/GHSA-55hc-p6p7-pmx2) | CVE-2026-129519 RESERVED -> PUBLISHED |
| [GHSA-6xg9-784j-24rm](https://github.com/Haivision/srt/security/advisories/GHSA-6xg9-784j-24rm) | CVE-2026-55869 RESERVED -> PUBLISHED |
| [GHSA-923q-pfgg-g74r](https://github.com/dromara/MaxKey/security/advisories/GHSA-923q-pfgg-g74r) | CVE-2026-96785 RESERVED -> PUBLISHED |
| [GHSA-2h9f-hrmh-gx8r](https://github.com/horilla/horilla-hr/security/advisories/GHSA-2h9f-hrmh-gx8r) | CVE-2026-96796 RESERVED -> PUBLISHED |
| [GHSA-48f2-29wv-5jgc](https://github.com/rsyslog/rsyslog/security/advisories/GHSA-48f2-29wv-5jgc) | CVE-2026-146716 RESERVED -> PUBLISHED |
| [GHSA-4fgf-fv3w-q8qv](https://github.com/cisagov/Malcolm/security/advisories/GHSA-4fgf-fv3w-q8qv) | CVE-2026-140180 RESERVED -> PUBLISHED |
| [GHSA-6c48-j678-56vc](https://github.com/cisagov/Malcolm/security/advisories/GHSA-6c48-j678-56vc) | CVE-2026-133559 RESERVED -> PUBLISHED |
| [GHSA-942w-gjvj-mrrf](https://github.com/1Hive/gardens-v2/security/advisories/GHSA-942w-gjvj-mrrf) | CVE-2026-85996 RESERVED -> PUBLISHED |
| [GHSA-h8xp-g5cq-35xw](https://github.com/braintrustdata/braintrust-sdk-javascript/security/advisories/GHSA-h8xp-g5cq-35xw) | CVE-2026-85273 RESERVED -> PUBLISHED |
| [GHSA-hvvp-67p3-j379](https://github.com/agentfront/frontmcp/security/advisories/GHSA-hvvp-67p3-j379) | CVE-2026-67532 RESERVED -> PUBLISHED |
| [GHSA-rprm-fpv2-mwwf](https://github.com/maximmasiutin/TinyWeb/security/advisories/GHSA-rprm-fpv2-mwwf) | CVE-2026-85729 RESERVED -> PUBLISHED |
| [GHSA-vq5c-v2rg-7292](https://github.com/cisagov/Malcolm/security/advisories/GHSA-vq5c-v2rg-7292) | CVE-2026-140264 RESERVED -> PUBLISHED |
| [GHSA-vrm5-xwxp-65xr](https://github.com/horilla/horilla-hr/security/advisories/GHSA-vrm5-xwxp-65xr) | CVE-2026-97393 RESERVED -> PUBLISHED |
| [GHSA-2j6x-gq6h-q426](https://github.com/rsyslog/rsyslog/security/advisories/GHSA-2j6x-gq6h-q426) | CVE-2026-146718 RESERVED -> PUBLISHED |
| [GHSA-2m9q-gg3x-c4xv](https://github.com/OpenPrinting/cups/security/advisories/GHSA-2m9q-gg3x-c4xv) | CVE-2026-118978 RESERVED -> PUBLISHED |
| [GHSA-5354-hch6-3g9g](https://github.com/netty/netty/security/advisories/GHSA-5354-hch6-3g9g) | CVE-2026-147414 RESERVED -> PUBLISHED |
| [GHSA-56x3-254q-j68q](https://github.com/maximmasiutin/TinyWeb/security/advisories/GHSA-56x3-254q-j68q) | CVE-2026-85727 RESERVED -> PUBLISHED |
| [GHSA-6c6q-2c2m-74h8](https://github.com/cisagov/Malcolm/security/advisories/GHSA-6c6q-2c2m-74h8) | CVE-2026-131908 RESERVED -> PUBLISHED |
| [GHSA-6vhf-4wcm-2r83](https://github.com/zzet/gortex/security/advisories/GHSA-6vhf-4wcm-2r83) | CVE-2026-87003 RESERVED -> PUBLISHED |
| [GHSA-753c-4f9w-cxwf](https://github.com/netty/netty/security/advisories/GHSA-753c-4f9w-cxwf) | CVE-2026-147427 RESERVED -> PUBLISHED |
| [GHSA-774v-gh38-hm4v](https://github.com/netty/netty/security/advisories/GHSA-774v-gh38-hm4v) | CVE-2026-147402 RESERVED -> PUBLISHED |
| [GHSA-93g5-g9r5-g78w](https://github.com/cisagov/Malcolm/security/advisories/GHSA-93g5-g9r5-g78w) | CVE-2026-133567 RESERVED -> PUBLISHED |
| [GHSA-9vw7-27v9-2rj5](https://github.com/netty/netty/security/advisories/GHSA-9vw7-27v9-2rj5) | CVE-2026-147421 RESERVED -> PUBLISHED |
| [GHSA-9xgf-5rcg-xrqx](https://github.com/netty/netty/security/advisories/GHSA-9xgf-5rcg-xrqx) | CVE-2026-147408 RESERVED -> PUBLISHED |

…and 158 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-93vf-vcw9-7v4f](https://github.com/hacdias/webdav/security/advisories/GHSA-93vf-vcw9-7v4f) | `go:github.com/hacdias/webdav/v5` | high | no CVE anywhere | 89 | `5.15.1` |
| [GHSA-xxg7-vqhf-78qq](https://github.com/hacdias/webdav/security/advisories/GHSA-xxg7-vqhf-78qq) | `go:github.com/hacdias/webdav/v5` | medium | no CVE anywhere | 89 | `5.15.1` |
| [GHSA-3j24-94j3-mqxc](https://github.com/hacdias/webdav/security/advisories/GHSA-3j24-94j3-mqxc) | `go:github.com/hacdias/webdav/v5` | medium | no CVE anywhere | 89 | `5.15.1` |
| [GHSA-8mhx-22xq-pg72](https://github.com/hacdias/webdav/security/advisories/GHSA-8mhx-22xq-pg72) | `go:github.com/hacdias/webdav/v5` | high | no CVE anywhere | 89 | `5.15.1` |
| [GHSA-4c6j-45p9-rhrw](https://github.com/jeecgboot/JeecgBoot/security/advisories/GHSA-4c6j-45p9-rhrw) | `maven:org.jeecgframework.boot3:jeecg-boot-parent` | high | no CVE anywhere | 89 | `–` |

647 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,693 repositories; 68,693 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 6,410 checked in the last 24 hours; 38,484 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
