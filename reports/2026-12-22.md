# Limbo Tracker daily report — 2026-12-22

Generated 2026-12-22 06:37:00 UTC; changes since 2026-12-21 06:30:42 UTC.

## Now

- **17,905 advisories in limbo** (+259 since the last report: 267 newly published, 8 older ones found for the first time, 14 left limbo, 2 moved to likely permanent): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 11,329 with no CVE anywhere · 581 citing a CVE that's still only reserved · 2,340 with a CVE from another CNA they don't cite
  - severity: 1,382 critical, 6,594 high, 7,947 medium, 1,982 low · median wait so far 52.0 days
- **19,702 more are likely permanent** (+160 since the last report: 151 newly published, 8 older ones found for the first time, 1 left limbo, 2 moved in from the in-limbo count): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **267 newly published** advisories entered limbo.
- 8 older advisories were found for the first time (7 in newly watched repos).
- **Left limbo** (likely permanent included): 15 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 16 advisories in all in this period, from any repository.
- **CVE changes:** 138 (12 reserved CVEs published, 31 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-6wv2-wmv6-7pqg](https://github.com/lukas-krecan/ShedLock/security/advisories/GHSA-6wv2-wmv6-7pqg) | `maven:net.javacrumbs.shedlock:shedlock-spring` | critical | no CVE anywhere | 1 | `7.13.0, 6.12.0` |
| [GHSA-8x9f-5p9p-qw3g](https://github.com/Unleash/unleash/security/advisories/GHSA-8x9f-5p9p-qw3g) | `npm:unleash-server` | critical | no CVE anywhere | 0 | `8.4.0` |
| [GHSA-g67w-w88j-v4gv](https://github.com/Arize-ai/phoenix/security/advisories/GHSA-g67w-w88j-v4gv) | `pip:arize-phoenix` | critical | CVE reserved (RBP) (`CVE-2024-56160`) | 0 | `7.2.0` |
| [GHSA-9m8p-vcxv-fcwq](https://github.com/J-F-Liu/lopdf/security/advisories/GHSA-9m8p-vcxv-fcwq) | `rust:lopdf` | critical | no CVE anywhere | 0 | `–` |
| [GHSA-wpc2-8hf7-g922](https://github.com/italia/cie-aspnetcore/security/advisories/GHSA-wpc2-8hf7-g922) | `nuget:CIE.AspNetCore.Authentication` | high | no CVE anywhere | 1 | `3.0.0` |
| [GHSA-8wf8-qjc7-qv7h](https://github.com/psi-4ward/psitransfer/security/advisories/GHSA-8wf8-qjc7-qv7h) | `npm:psitransfer` | high | no CVE anywhere | 1 | `2.4.7` |
| [GHSA-6gf5-274q-753j](https://github.com/i18next/i18next-cli/security/advisories/GHSA-6gf5-274q-753j) | `npm:i18next-cli` | high | no CVE anywhere | 1 | `1.99.2` |
| [GHSA-g938-qjh6-ccmw](https://github.com/Ctrlpanel-gg/panel/security/advisories/GHSA-g938-qjh6-ccmw) | `composer:ctrlpanel-gg/panel` | high | no CVE anywhere | 0 | `1.3.0` |
| [GHSA-f62m-fm27-qvhc](https://github.com/Ctrlpanel-gg/panel/security/advisories/GHSA-f62m-fm27-qvhc) | `composer:ctrlpanel-gg/panel` | high | CVE reserved (RBP) (`CVE-2026-120694`) | 0 | `1.3.0` |
| [GHSA-88gx-fmgj-xx9h](https://github.com/nodemailer/nodemailer/security/advisories/GHSA-88gx-fmgj-xx9h) | `npm:nodemailer` | high | no CVE anywhere | 0 | `10.6.9` |
| [GHSA-xg3h-gv6q-4qgx](https://github.com/distribution/distribution/security/advisories/GHSA-xg3h-gv6q-4qgx) | `go:github.com/distribution/distribution/v3` | high | no CVE anywhere | 0 | `> 3.1.4` |
| [GHSA-j5h3-x9gm-6wg3](https://github.com/rustfs/rustfs/security/advisories/GHSA-j5h3-x9gm-6wg3) | `rust:rustfs` | high | no CVE anywhere | 0 | `1.1.0-preview.2` |
| [GHSA-v723-v5xg-mfw4](https://github.com/twigphp/Twig/security/advisories/GHSA-v723-v5xg-mfw4) | `composer:twig/twig` | high | CVE published, cited (`CVE-2026-156287`) | 0 | `3.32.1` |
| [GHSA-g885-2vv5-38gf](https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-g885-2vv5-38gf) | `maven:org.xwiki.platform:xwiki-platform-livedata-api, mav…` | high | CVE published, cited (`CVE-2026-155750`) | 0 | `16.10.18, 17.10.10, 18.4.1` |
| [GHSA-58jf-2r5j-498w](https://github.com/Admidio/admidio/security/advisories/GHSA-58jf-2r5j-498w) | `composer:admidio/admidio` | high | no CVE anywhere | 0 | `5.0.20` |
| [GHSA-5hm9-gccv-p9qx](https://github.com/phpseclib/phpseclib/security/advisories/GHSA-5hm9-gccv-p9qx) | `composer:phpseclib/phpseclib` | high | no CVE anywhere | 0 | `1.0.33, 2.0.58, 3.0.60, 4.0.5` |
| [GHSA-p7g3-qqpm-q8jh](https://github.com/phpseclib/phpseclib/security/advisories/GHSA-p7g3-qqpm-q8jh) | `composer:phpseclib/phpseclib` | high | no CVE anywhere | 0 | `1.0.33, 2.0.58, 3.0.60` |
| [GHSA-xhwq-rw23-wrqv](https://github.com/phpseclib/phpseclib/security/advisories/GHSA-xhwq-rw23-wrqv) | `composer:phpseclib/phpseclib` | high | no CVE anywhere | 0 | `1.0.33, 2.0.58, 3.0.60, 4.0.5` |
| [GHSA-vh8j-7mr8-w9vf](https://github.com/Admidio/admidio/security/advisories/GHSA-vh8j-7mr8-w9vf) | `composer:admidio/admidio` | high | no CVE anywhere | 0 | `5.0.20` |
| [GHSA-4p62-292h-jcp4](https://github.com/Admidio/admidio/security/advisories/GHSA-4p62-292h-jcp4) | `composer:admidio/admidio` | high | no CVE anywhere | 0 | `5.0.20` |
| [GHSA-478c-p38v-pmrx](https://github.com/phpseclib/phpseclib/security/advisories/GHSA-478c-p38v-pmrx) | `composer:phpseclib/phpseclib` | high | no CVE anywhere | 0 | `4.0.5` |
| [GHSA-cmv6-pvw7-9mpj](https://github.com/Budibase/budibase/security/advisories/GHSA-cmv6-pvw7-9mpj) | `npm:@budibase/bbui` | high | no CVE anywhere | 0 | `4.6.0` |
| [GHSA-jwh3-7wrh-29pw](https://github.com/Budibase/budibase/security/advisories/GHSA-jwh3-7wrh-29pw) | `npm:@budibase/server` | high | no CVE anywhere | 0 | `4.6.0` |
| [GHSA-44ww-663j-prhj](https://github.com/Budibase/budibase/security/advisories/GHSA-44ww-663j-prhj) | `npm:@budibase/server` | high | no CVE anywhere | 0 | `4.6.0` |
| [GHSA-fcr5-j2h3-5jxr](https://github.com/Budibase/budibase/security/advisories/GHSA-fcr5-j2h3-5jxr) | `npm:@budibase/server` | high | no CVE anywhere | 0 | `4.6.0` |

…and 242 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-3qxv-9j3q-c68v](https://github.com/kiwitcms/kiwitcms/security/advisories/GHSA-3qxv-9j3q-c68v) | CVE-2026-77435 RESERVED -> PUBLISHED |
| [GHSA-554x-3chh-x3h9](https://github.com/kiwitcms/kiwitcms/security/advisories/GHSA-554x-3chh-x3h9) | CVE-2026-77437 RESERVED -> PUBLISHED |
| [GHSA-9q9x-c3p9-pp6r](https://github.com/phaag/nfdump/security/advisories/GHSA-9q9x-c3p9-pp6r) | CVE-2026-94552 RESERVED -> PUBLISHED |
| [GHSA-v5rw-pq35-5xw4](https://github.com/markokr/rarfile/security/advisories/GHSA-v5rw-pq35-5xw4) | CVE-2026-87010 RESERVED -> PUBLISHED |
| [GHSA-7m8w-vg9p-qjr6](https://github.com/AlchemyCMS/alchemy_cms/security/advisories/GHSA-7m8w-vg9p-qjr6) | CVE-2026-97703 RESERVED -> PUBLISHED |
| [GHSA-7vhp-748h-jjx6](https://github.com/phaag/nfdump/security/advisories/GHSA-7vhp-748h-jjx6) | CVE-2026-94559 RESERVED -> PUBLISHED |
| [GHSA-8gwj-g6fx-96jr](https://github.com/frangoteam/FUXA/security/advisories/GHSA-8gwj-g6fx-96jr) | CVE-2026-67441 RESERVED -> PUBLISHED |
| [GHSA-cjrx-h8r2-jgc7](https://github.com/kiwitcms/kiwitcms/security/advisories/GHSA-cjrx-h8r2-jgc7) | CVE-2026-77434 RESERVED -> PUBLISHED |
| [GHSA-jfw9-v5p4-pxw2](https://github.com/phaag/nfdump/security/advisories/GHSA-jfw9-v5p4-pxw2) | CVE-2026-94558 RESERVED -> PUBLISHED |
| [GHSA-mhq5-96gj-34gm](https://github.com/Fcmam5/skilleton/security/advisories/GHSA-mhq5-96gj-34gm) | CVE-2026-102336 RESERVED -> PUBLISHED |
| [GHSA-pm72-wq9v-wvfh](https://github.com/AlchemyCMS/alchemy_cms/security/advisories/GHSA-pm72-wq9v-wvfh) | CVE-2026-97704 RESERVED -> PUBLISHED |
| [GHSA-qrg4-hf97-rg7g](https://github.com/phaag/nfdump/security/advisories/GHSA-qrg4-hf97-rg7g) | CVE-2026-94557 RESERVED -> PUBLISHED |
| [GHSA-3wxw-5gh2-j2x2](https://github.com/lxc/incus/security/advisories/GHSA-3wxw-5gh2-j2x2) | cites CVE-2026-130786 (was none) |
| [GHSA-5c64-j5m6-8433](https://github.com/lxc/incus/security/advisories/GHSA-5c64-j5m6-8433) | cites CVE-2026-130784 (was none) |
| [GHSA-5pgx-q9xx-j3qv](https://github.com/lxc/incus/security/advisories/GHSA-5pgx-q9xx-j3qv) | cites CVE-2026-130771 (was none) |
| [GHSA-6hwh-3fp5-2m4f](https://github.com/nyariv/SandboxJS/security/advisories/GHSA-6hwh-3fp5-2m4f) | cites CVE-2026-156826 (was none) |
| [GHSA-9rvm-cfc4-q9g9](https://github.com/WWBN/AVideo/security/advisories/GHSA-9rvm-cfc4-q9g9) | cites CVE-2026-126542 (was none) |
| [GHSA-cwg9-8mc4-hf7j](https://github.com/lxc/incus/security/advisories/GHSA-cwg9-8mc4-hf7j) | cites CVE-2026-130783 (was none) |
| [GHSA-j6gq-jchg-q883](https://github.com/fireshare-app/fireshare/security/advisories/GHSA-j6gq-jchg-q883) | cites CVE-2026-155389 (was none) |
| [GHSA-jcw9-v2ff-8m79](https://github.com/lxc/incus/security/advisories/GHSA-jcw9-v2ff-8m79) | cites CVE-2026-130773 (was none) |
| [GHSA-p45f-gqqj-6qq3](https://github.com/lxc/incus/security/advisories/GHSA-p45f-gqqj-6qq3) | cites CVE-2026-130779 (was none) |
| [GHSA-q9fc-p923-6vp7](https://github.com/lxc/incus/security/advisories/GHSA-q9fc-p923-6vp7) | cites CVE-2026-130780 (was none) |
| [GHSA-r7xm-w54c-7jxh](https://github.com/dzikoysk/reposilite/security/advisories/GHSA-r7xm-w54c-7jxh) | cites CVE-2026-149483 (was none) |
| [GHSA-rj8v-23p2-jprf](https://github.com/fireshare-app/fireshare/security/advisories/GHSA-rj8v-23p2-jprf) | cites CVE-2026-155390 (was none) |
| [GHSA-vw5g-hfpm-2m4g](https://github.com/WWBN/AVideo/security/advisories/GHSA-vw5g-hfpm-2m4g) | cites CVE-2026-130650 (was none) |

…and 113 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-qp3j-h5xf-p2p7](https://github.com/bsv-blockchain/ts-stack/security/advisories/GHSA-qp3j-h5xf-p2p7) | `npm:@bsv/402-pay, npm:@bsv/air-gap, npm:@bsv/amountinator…` | high | no CVE anywhere | 89 | `0.2.0, 0.1.3, 2.1.6, 0.1.8, 1.1.2, 0.2.6` |
| [GHSA-3pmw-vxv3-8vgq](https://github.com/jhb-software/payload-plugins/security/advisories/GHSA-3pmw-vxv3-8vgq) | `npm:@jhb.software/payload-alt-text-plugin` | medium | no CVE anywhere | 89 | `0.13.0` |
| [GHSA-w4x4-mpp4-4854](https://github.com/orval-labs/orval/security/advisories/GHSA-w4x4-mpp4-4854) | `npm:@orval/core` | critical | no CVE anywhere | 89 | `8.37.0` |
| [GHSA-25q7-h5pg-6wjv](https://github.com/verbb/formie/security/advisories/GHSA-25q7-h5pg-6wjv) | `composer:verbb/formie` | high | no CVE anywhere | 89 | `3.1.42, 2.2.33` |
| [GHSA-3m2m-h2c6-gjwh](https://github.com/verbb/formie/security/advisories/GHSA-3m2m-h2c6-gjwh) | `composer:verbb/formie` | high | no CVE anywhere | 89 | `3.1.42, 2.2.33` |

660 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,968 repositories; 68,968 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 5,537 checked in the last 24 hours; 38,577 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
