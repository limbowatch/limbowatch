# Limbo Tracker daily report — 2027-01-02

Generated 2027-01-02 06:29:46 UTC; changes since 2027-01-01 06:29:59 UTC.

## Now

- **20,480 advisories in limbo** (+226 since the last report: 212 newly published, 14 older ones found for the first time, 0 left limbo): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 13,593 with no CVE anywhere · 573 citing a CVE that's still only reserved · 2,342 with a CVE from another CNA they don't cite
  - severity: 1,534 critical, 7,436 high, 9,242 medium, 2,268 low · median wait so far 52.0 days
- **21,184 more are likely permanent** (+81 since the last report: 81 newly published, 0 older ones found for the first time, 0 left limbo): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **212 newly published** advisories entered limbo.
- 14 older advisories were found for the first time (4 in newly watched repos).
- **Left limbo** (likely permanent included): 0 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. **GitHub reviewed no advisories at all in this period.**
- **CVE changes:** 33 (4 reserved CVEs published, 24 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-3q3g-43gr-c253](https://github.com/mindersec/minder/security/advisories/GHSA-3q3g-43gr-c253) | `go:github.com/mindersec/minder` | critical | no CVE anywhere | 0 | `–` |
| [GHSA-qc8x-xvmf-gxq5](https://github.com/litesaml/lightsaml/security/advisories/GHSA-qc8x-xvmf-gxq5) | `composer:litesaml/lightsaml` | critical | no CVE anywhere | 0 | `6.2.4, 5.2.4, 5.1.3, 4.8.3` |
| [GHSA-m5mm-pvjp-746j](https://github.com/vercel/eve/security/advisories/GHSA-m5mm-pvjp-746j) | `npm:eve` | critical | no CVE anywhere | 0 | `1.11.0` |
| [GHSA-8j9r-ff8h-mvx2](https://github.com/nette/latte/security/advisories/GHSA-8j9r-ff8h-mvx2) | `composer:latte/latte` | critical | no CVE anywhere | 0 | `3.1.12, 3.0.29, 2.11.8` |
| [GHSA-xgmm-w6v9-gxvj](https://github.com/nette/latte/security/advisories/GHSA-xgmm-w6v9-gxvj) | `composer:latte/latte` | critical | no CVE anywhere | 0 | `3.1.12, 3.0.29, 2.11.8` |
| [GHSA-3hx9-9qh2-8h2j](https://github.com/cheaper-inference/OmniRoute/security/advisories/GHSA-3hx9-9qh2-8h2j) | `npm:omniroute` | critical | no CVE anywhere | 0 | `3.8.57` |
| [GHSA-46gj-6x8m-2cwh](https://github.com/christianhelle/refitter/security/advisories/GHSA-46gj-6x8m-2cwh) | `nuget:Refitter, nuget:Refitter.Core` | critical | no CVE anywhere | 0 | `2.5.6` |
| [GHSA-v8p4-mvv2-r9w8](https://github.com/christianhelle/refitter/security/advisories/GHSA-v8p4-mvv2-r9w8) | `nuget:Refitter` | critical | no CVE anywhere | 0 | `2.5.6` |
| [GHSA-w699-v6h5-jxch](https://github.com/serkodev/markdown-exit/security/advisories/GHSA-w699-v6h5-jxch) | `npm:markdown-exit` | high | no CVE anywhere | 1 | `2.2.0` |
| [GHSA-xc4w-r3h6-v969](https://github.com/mikenicholson/passport-jwt/security/advisories/GHSA-xc4w-r3h6-v969) | `npm:passport-jwt` | high | no CVE anywhere | 1 | `4.0.2` |
| [GHSA-vm7h-wv5r-wjv6](https://github.com/TooTallNate/proxy-agents/security/advisories/GHSA-vm7h-wv5r-wjv6) | `npm:https-proxy-agent` | high | no CVE anywhere | 1 | `5.0.2, 7.0.7, 9.1.2` |
| [GHSA-gjq6-352m-g6q2](https://github.com/py-pdf/fpdf2/security/advisories/GHSA-gjq6-352m-g6q2) | `pip:fpdf2` | high | no CVE anywhere | 1 | `2.9.1` |
| [GHSA-qfr4-m9ff-p25w](https://github.com/TooTallNate/proxy-agents/security/advisories/GHSA-qfr4-m9ff-p25w) | `npm:proxy` | high | no CVE anywhere | 1 | `4.2.1` |
| [GHSA-5p4x-6vg9-h3r3](https://github.com/jsverse/transloco/security/advisories/GHSA-5p4x-6vg9-h3r3) | `npm:@jsverse/transloco` | high | no CVE anywhere | 0 | `8.4.2, 9.0.0-alpha.8` |
| [GHSA-4x8h-p52c-6m37](https://github.com/verbb/formie/security/advisories/GHSA-4x8h-p52c-6m37) | `composer:verbb/formie` | high | no CVE anywhere | 0 | `2.3.2, 3.4.2` |
| [GHSA-2j3v-gh4g-9gc6](https://github.com/OpenIdentityPlatform/OpenDJ/security/advisories/GHSA-2j3v-gh4g-9gc6) | `maven:org.openidentityplatform.opendj:opendj-core, other:…` | high | no CVE anywhere | 0 | `5.2.2` |
| [GHSA-754v-mfj2-mc7j](https://github.com/OpenIdentityPlatform/OpenDJ/security/advisories/GHSA-754v-mfj2-mc7j) | `maven:org.openidentityplatform.opendj:opendj-server-legac…` | high | no CVE anywhere | 0 | `5.2.2` |
| [GHSA-56xh-xh8f-38qh](https://github.com/OpenIdentityPlatform/OpenDJ/security/advisories/GHSA-56xh-xh8f-38qh) | `maven:org.openidentityplatform.opendj:opendj-server-legac…` | high | no CVE anywhere | 0 | `5.2.2` |
| [GHSA-8gjm-vcwh-9h29](https://github.com/OpenIdentityPlatform/OpenDJ/security/advisories/GHSA-8gjm-vcwh-9h29) | `maven:org.openidentityplatform.opendj:opendj-core, maven:…` | high | no CVE anywhere | 0 | `5.2.2` |
| [GHSA-7w3r-4cq8-h9hg](https://github.com/OpenIdentityPlatform/OpenDJ/security/advisories/GHSA-7w3r-4cq8-h9hg) | `maven:org.openidentityplatform.opendj:opendj-core, maven:…` | high | no CVE anywhere | 0 | `5.2.2` |
| [GHSA-7q29-8j34-vr2p](https://github.com/OpenIdentityPlatform/OpenDJ/security/advisories/GHSA-7q29-8j34-vr2p) | `maven:org.openidentityplatform.opendj:opendj-server-legac…` | high | no CVE anywhere | 0 | `5.2.2` |
| [GHSA-6g7f-vpf5-6frw](https://github.com/OpenIdentityPlatform/OpenDJ/security/advisories/GHSA-6g7f-vpf5-6frw) | `maven:org.openidentityplatform.opendj:opendj-server-legac…` | high | no CVE anywhere | 0 | `5.2.2` |
| [GHSA-rvfv-gp54-pv4m](https://github.com/OpenIdentityPlatform/OpenDJ/security/advisories/GHSA-rvfv-gp54-pv4m) | `maven:org.openidentityplatform.opendj:opendj-server-legac…` | high | no CVE anywhere | 0 | `5.2.2` |
| [GHSA-5cxq-4r6c-gpxq](https://github.com/moquette-io/moquette/security/advisories/GHSA-5cxq-4r6c-gpxq) | `maven:io.moquette:moquette-broker` | high | no CVE anywhere | 0 | `0.18.3, 0.19.0` |
| [GHSA-4r3f-vxmx-f2wx](https://github.com/achiya-automation/safari-mcp/security/advisories/GHSA-4r3f-vxmx-f2wx) | `npm:safari-mcp` | high | no CVE anywhere | 0 | `2.25.1` |

…and 187 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-9qr7-6j3g-f76w](https://github.com/cesanta/mongoose/security/advisories/GHSA-9qr7-6j3g-f76w) | CVE-2026-52068 RESERVED -> PUBLISHED |
| [GHSA-g96q-9mw4-vr8x](https://github.com/cesanta/mongoose/security/advisories/GHSA-g96q-9mw4-vr8x) | CVE-2026-52053 RESERVED -> PUBLISHED |
| [GHSA-pfr9-hqr2-78rq](https://github.com/cesanta/mongoose/security/advisories/GHSA-pfr9-hqr2-78rq) | CVE-2026-52061 RESERVED -> PUBLISHED |
| [GHSA-w626-q3p2-8762](https://github.com/cesanta/mongoose/security/advisories/GHSA-w626-q3p2-8762) | CVE-2026-52054 RESERVED -> PUBLISHED |
| [GHSA-4j47-8qcr-jf59](https://github.com/owasp-modsecurity/ModSecurity/security/advisories/GHSA-4j47-8qcr-jf59) | cites CVE-2026-159001 (was none) |
| [GHSA-73cv-hx7f-9v27](https://github.com/meeting-room-booking-system/mrbs-code/security/advisories/GHSA-73cv-hx7f-9v27) | cites CVE-2026-129134 (was none) |
| [GHSA-9rvp-v4ff-wpwr](https://github.com/meeting-room-booking-system/mrbs-code/security/advisories/GHSA-9rvp-v4ff-wpwr) | cites CVE-2026-129133 (was none) |
| [GHSA-r543-f38c-cq6v](https://github.com/meeting-room-booking-system/mrbs-code/security/advisories/GHSA-r543-f38c-cq6v) | cites CVE-2026-129132 (was none) |
| [GHSA-wjmf-9rqh-9464](https://github.com/TeamMsgExtractor/msg-extractor/security/advisories/GHSA-wjmf-9rqh-9464) | cites CVE-2026-160228 (was none) |
| [GHSA-6jh7-q9mf-9p28](https://github.com/th30d4y/OpenLearnX/security/advisories/GHSA-6jh7-q9mf-9p28) | new CVE from another CNA: CVE-2026-163975 |
| [GHSA-2fwp-h5hj-rpwv](https://github.com/HumanSignal/label-studio/security/advisories/GHSA-2fwp-h5hj-rpwv) | new CVE from another CNA: CVE-2026-163885 |
| [GHSA-9p3q-pccj-957r](https://github.com/craftcms/cms/security/advisories/GHSA-9p3q-pccj-957r) | new CVE from another CNA: CVE-2027-1983 |
| [GHSA-fhwv-x9rc-w3qw](https://github.com/th30d4y/OpenLearnX/security/advisories/GHSA-fhwv-x9rc-w3qw) | new CVE from another CNA: CVE-2026-163976 |
| [GHSA-p78q-3v9r-c8qg](https://github.com/Countly/countly-server/security/advisories/GHSA-p78q-3v9r-c8qg) | new CVE from another CNA: CVE-2026-163880 |
| [GHSA-p7p9-jc8p-p38m](https://github.com/th30d4y/OpenLearnX/security/advisories/GHSA-p7p9-jc8p-p38m) | new CVE from another CNA: CVE-2026-163977 |
| [GHSA-xrrm-68h7-f7j5](https://github.com/EGroupware/egroupware/security/advisories/GHSA-xrrm-68h7-f7j5) | new CVE from another CNA: CVE-2026-163965 |
| [GHSA-25jm-jwxv-8v48](https://github.com/EGroupware/egroupware/security/advisories/GHSA-25jm-jwxv-8v48) | new CVE from another CNA: CVE-2026-163964 |
| [GHSA-37m7-32hj-46r3](https://github.com/craftcms/cms/security/advisories/GHSA-37m7-32hj-46r3) | new CVE from another CNA: CVE-2027-1984 |
| [GHSA-4mh6-mj22-2r8v](https://github.com/EGroupware/egroupware/security/advisories/GHSA-4mh6-mj22-2r8v) | new CVE from another CNA: CVE-2026-163966 |
| [GHSA-4qrh-x2qg-vg3j](https://github.com/EGroupware/egroupware/security/advisories/GHSA-4qrh-x2qg-vg3j) | new CVE from another CNA: CVE-2026-164007 |
| [GHSA-5m64-v9gc-fqv3](https://github.com/EGroupware/egroupware/security/advisories/GHSA-5m64-v9gc-fqv3) | new CVE from another CNA: CVE-2026-164003 |
| [GHSA-638f-693r-f7qr](https://github.com/JustArchiNET/ArchiSteamFarm/security/advisories/GHSA-638f-693r-f7qr) | new CVE from another CNA: CVE-2026-163946 |
| [GHSA-64wv-q6mc-f7rv](https://github.com/getgrav/grav/security/advisories/GHSA-64wv-q6mc-f7rv) | new CVE from another CNA: CVE-2026-164010 |
| [GHSA-6ggc-jvjq-c79g](https://github.com/postalsys/mailauth/security/advisories/GHSA-6ggc-jvjq-c79g) | new CVE from another CNA: CVE-2026-163902 |
| [GHSA-mqhv-85v6-2vmm](https://github.com/cvat-ai/cvat/security/advisories/GHSA-mqhv-85v6-2vmm) | new CVE from another CNA: CVE-2026-163998 |

…and 8 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-vxj5-fg65-x765](https://github.com/net-ssh/net-ssh/security/advisories/GHSA-vxj5-fg65-x765) | `rubygems:net-ssh` | high | no CVE anywhere | 89 | `7.3.4, 8.0.0.beta3` |
| [GHSA-5rfr-xx34-2xxv](https://github.com/patrickjuchli/basic-ftp/security/advisories/GHSA-5rfr-xx34-2xxv) | `npm:basic-ftp` | medium | no CVE anywhere | 89 | `6.2.2` |
| [GHSA-gj37-5hg5-p729](https://github.com/parse-community/parse-server/security/advisories/GHSA-gj37-5hg5-p729) | `npm:parse-server` | low | CVE published by another CNA, not cited (`CVE-2026-112769`) | 89 | `9.10.3-alpha.1, 8.6.98` |
| [GHSA-9r6m-xrj8-6755](https://github.com/shaarli/Shaarli/security/advisories/GHSA-9r6m-xrj8-6755) | `actions:shaarli/Shaarli` | low | no CVE anywhere | 89 | `0.16.9` |
| [GHSA-868c-7h7m-mmj9](https://github.com/php/frankenphp/security/advisories/GHSA-868c-7h7m-mmj9) | `go:github.com/dunglas/frankenphp` | high | no CVE anywhere | 89 | `1.13.0` |

664 advisories in limbo have waited more than a year.

## Coverage

Watchlist 70,522 repositories; 70,522 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 6,477 checked in the last 24 hours; 38,752 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
