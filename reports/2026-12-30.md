# Limbo Tracker daily report — 2026-12-30

Generated 2026-12-30 06:28:49 UTC; changes since 2026-12-29 06:29:32 UTC.

## Now

- **19,752 advisories in limbo** (+399 since the last report: 463 newly published, 6 older ones found for the first time, 71 left limbo, +1 other changes): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 12,941 with no CVE anywhere · 564 citing a CVE that's still only reserved · 2,289 with a CVE from another CNA they don't cite
  - severity: 1,503 critical, 7,209 high, 8,852 medium, 2,188 low · median wait so far 51.6 days
- **20,813 more are likely permanent** (+163 since the last report: 162 newly published, 2 older ones found for the first time, 0 left limbo, −1 other changes): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **463 newly published** advisories entered limbo.
- 6 older advisories were found for the first time (2 in newly watched repos).
- **Left limbo** (likely permanent included): 71 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 76 advisories in all in this period, from any repository.
- **CVE changes:** 90 (1 reserved CVEs published, 21 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-vr9c-x5ff-mgq7](https://github.com/cunla/fakeredis-py/security/advisories/GHSA-vr9c-x5ff-mgq7) | `pip:fakeredis` | critical | no CVE anywhere | 1 | `2.42.1` |
| [GHSA-rpv5-v6ww-6f8f](https://github.com/aboutcode-org/scancode.io/security/advisories/GHSA-rpv5-v6ww-6f8f) | `pip:scancodeio` | critical | no CVE anywhere | 0 | `38.7.0` |
| [GHSA-wf4j-mqqr-3jm2](https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-wf4j-mqqr-3jm2) | `maven:org.xwiki.platform:xwiki-platform-dashboard-macro, …` | critical | CVE published, cited (`CVE-2026-161903`) | 0 | `17.10.9, 18.4.0, 16.10.18` |
| [GHSA-8pfh-433q-2wrj](https://github.com/italia/spid-aspnetcore/security/advisories/GHSA-8pfh-433q-2wrj) | `nuget:SPID.AspNetCore.Authentication` | critical | no CVE anywhere | 0 | `4.0.0` |
| [GHSA-wpj8-v8f3-42mx](https://github.com/italia/cie-aspnetcore/security/advisories/GHSA-wpj8-v8f3-42mx) | `nuget:CIE.AspNetCore.Authentication` | critical | no CVE anywhere | 0 | `3.0.0` |
| [GHSA-rjhx-rfp9-55j5](https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-rjhx-rfp9-55j5) | `maven:org.xwiki.platform:xwiki-platform-notifications-ui` | critical | CVE published, cited (`CVE-2026-161908`) | 0 | `17.10.9, 18.4.0, 16.10.18` |
| [GHSA-2j6p-2hp7-9gm6](https://github.com/e107inc/e107/security/advisories/GHSA-2j6p-2hp7-9gm6) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-2jcw-r7m3-8wgr](https://github.com/e107inc/e107/security/advisories/GHSA-2jcw-r7m3-8wgr) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-2p74-4q4r-g9r5](https://github.com/e107inc/e107/security/advisories/GHSA-2p74-4q4r-g9r5) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-369v-8wh7-cpg2](https://github.com/e107inc/e107/security/advisories/GHSA-369v-8wh7-cpg2) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-3p6h-7wf2-j99r](https://github.com/e107inc/e107/security/advisories/GHSA-3p6h-7wf2-j99r) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-47gg-jxm6-fj4j](https://github.com/e107inc/e107/security/advisories/GHSA-47gg-jxm6-fj4j) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-4wcw-g5mw-ph4q](https://github.com/e107inc/e107/security/advisories/GHSA-4wcw-g5mw-ph4q) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-53rj-cc9j-gf44](https://github.com/e107inc/e107/security/advisories/GHSA-53rj-cc9j-gf44) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-5vcm-jr23-gg5m](https://github.com/e107inc/e107/security/advisories/GHSA-5vcm-jr23-gg5m) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-6f5w-9f7m-2gvh](https://github.com/e107inc/e107/security/advisories/GHSA-6f5w-9f7m-2gvh) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-6mpm-cjv8-36vg](https://github.com/e107inc/e107/security/advisories/GHSA-6mpm-cjv8-36vg) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-6rhq-jv2w-ffp7](https://github.com/e107inc/e107/security/advisories/GHSA-6rhq-jv2w-ffp7) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-7p43-cg8f-cq4q](https://github.com/e107inc/e107/security/advisories/GHSA-7p43-cg8f-cq4q) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-865r-54r4-9rm6](https://github.com/e107inc/e107/security/advisories/GHSA-865r-54r4-9rm6) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-8m8x-f36p-rqh4](https://github.com/e107inc/e107/security/advisories/GHSA-8m8x-f36p-rqh4) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-9294-4h8r-wfpq](https://github.com/e107inc/e107/security/advisories/GHSA-9294-4h8r-wfpq) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-9g5f-wqpv-9c63](https://github.com/e107inc/e107/security/advisories/GHSA-9g5f-wqpv-9c63) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-fg6c-g8jm-8rgr](https://github.com/e107inc/e107/security/advisories/GHSA-fg6c-g8jm-8rgr) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |
| [GHSA-fw5m-6xrp-fx59](https://github.com/e107inc/e107/security/advisories/GHSA-fw5m-6xrp-fx59) | `composer:e107inc/e107` | critical | no CVE anywhere | 0 | `2.3.15` |

…and 438 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-f4gj-9m66-8rcx](https://github.com/OpenIdentityPlatform/OpenAM/security/advisories/GHSA-f4gj-9m66-8rcx) | CVE-2026-63468 RESERVED -> PUBLISHED |
| [GHSA-p597-qx86-mcjg](https://github.com/teableio/teable/security/advisories/GHSA-p597-qx86-mcjg) | cites CVE-2026-160898 (was none) |
| [GHSA-25qv-j4h4-x525](https://github.com/websockets/ws/security/advisories/GHSA-25qv-j4h4-x525) | cites CVE-2026-162251 (was none) |
| [GHSA-2xrw-5p2q-h55j](https://github.com/nodeca/js-yaml/security/advisories/GHSA-2xrw-5p2q-h55j) | cites CVE-2026-162278 (was none) |
| [GHSA-57rp-jm6r-xjw5](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-57rp-jm6r-xjw5) | cites CVE-2026-161322 (was none) |
| [GHSA-6m2p-wjv5-386v](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-6m2p-wjv5-386v) | cites CVE-2026-161321 (was none) |
| [GHSA-7r39-x8rp-x2hf](https://github.com/ruby/debug/security/advisories/GHSA-7r39-x8rp-x2hf) | cites CVE-2026-162279 (was none) |
| [GHSA-8862-65x6-997w](https://github.com/websockets/ws/security/advisories/GHSA-8862-65x6-997w) | cites CVE-2026-162250 (was none) |
| [GHSA-8hjf-fpv2-qp3w](https://github.com/j9t/html-minifier/security/advisories/GHSA-8hjf-fpv2-qp3w) | cites CVE-2026-162110 (was none) |
| [GHSA-fc3f-ghww-2r4r](https://github.com/ikaros-dev/ikaros/security/advisories/GHSA-fc3f-ghww-2r4r) | cites CVE-2026-156925 (was none) |
| [GHSA-fqqw-8w82-9whr](https://github.com/j9t/html-minifier/security/advisories/GHSA-fqqw-8w82-9whr) | cites CVE-2026-162103 (was none) |
| [GHSA-j4xc-fjx8-wfg4](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-j4xc-fjx8-wfg4) | cites CVE-2026-161962 (was none) |
| [GHSA-pvwm-frj8-54gg](https://github.com/yahoo/serialize-javascript/security/advisories/GHSA-pvwm-frj8-54gg) | cites CVE-2026-162294 (was none) |
| [GHSA-qxp6-2fh7-hvwj](https://github.com/isaacs/node-tar/security/advisories/GHSA-qxp6-2fh7-hvwj) | cites CVE-2026-162048 (was none) |
| [GHSA-rx28-c24h-x234](https://github.com/websockets/ws/security/advisories/GHSA-rx28-c24h-x234) | cites CVE-2026-162253 (was none) |
| [GHSA-w7p6-25gg-jppr](https://github.com/websockets/ws/security/advisories/GHSA-w7p6-25gg-jppr) | cites CVE-2026-162252 (was none) |
| [GHSA-wg5r-4h8f-3w25](https://github.com/ruby/debug/security/advisories/GHSA-wg5r-4h8f-3w25) | cites CVE-2026-162280 (was none) |
| [GHSA-28j3-9x3h-556f](https://github.com/BerriAI/litellm/security/advisories/GHSA-28j3-9x3h-556f) | cites CVE-2026-147683 (was none) |
| [GHSA-37mx-v3p9-3rvr](https://github.com/yahoo/serialize-javascript/security/advisories/GHSA-37mx-v3p9-3rvr) | cites CVE-2026-162284 (was none) |
| [GHSA-52rr-x8hm-qr74](https://github.com/yahoo/serialize-javascript/security/advisories/GHSA-52rr-x8hm-qr74) | cites CVE-2026-162293 (was none) |
| [GHSA-5vw7-xqq4-x9hg](https://github.com/isaacs/node-tar/security/advisories/GHSA-5vw7-xqq4-x9hg) | cites CVE-2026-162093 (was none) |
| [GHSA-64vc-xmc6-68xc](https://github.com/j9t/html-minifier/security/advisories/GHSA-64vc-xmc6-68xc) | cites CVE-2026-162112 (was none) |
| [GHSA-69rp-mmxg-f33g](https://github.com/isaacs/minimatch/security/advisories/GHSA-69rp-mmxg-f33g) | cites CVE-2026-162208 (was none) |
| [GHSA-6pjw-93c8-87fj](https://github.com/django-helpdesk/django-helpdesk/security/advisories/GHSA-6pjw-93c8-87fj) | cites CVE-2026-160217 (was none) |
| [GHSA-82cr-xv6r-xmmx](https://github.com/j9t/html-minifier/security/advisories/GHSA-82cr-xv6r-xmmx) | cites CVE-2026-162115 (was none) |

…and 65 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-gw42-7rxg-fmc8](https://github.com/getfider/fider/security/advisories/GHSA-gw42-7rxg-fmc8) | `go:github.com/getfider/fider` | high | no CVE anywhere | 89 | `0.38.1` |
| [GHSA-cqmc-7c38-hh87](https://github.com/powsybl/powsybl-core/security/advisories/GHSA-cqmc-7c38-hh87) | `maven:com.powsybl:powsybl-computation-local` | high | CVE reserved (RBP) (`CVE-2026-97690`) | 89 | `7.3.1` |
| [GHSA-223c-qwgx-wwcg](https://github.com/treeverse/lakeFS/security/advisories/GHSA-223c-qwgx-wwcg) | `go:github.com/treeverse/lakefs` | medium | no CVE anywhere | 89 | `–` |
| [GHSA-p8gv-cph3-5746](https://github.com/yamcs/yamcs/security/advisories/GHSA-p8gv-cph3-5746) | `maven:org.yamcs:yamcs-core` | critical | CVE reserved (RBP) (`CVE-2026-62329`) | 89 | `5.13.6` |
| [GHSA-p2wh-wwm7-qh9x](https://github.com/yamcs/yamcs/security/advisories/GHSA-p2wh-wwm7-qh9x) | `maven:org.yamcs:yamcs-core` | medium | CVE reserved (RBP) (`CVE-2026-130177`) | 89 | `5.13.6` |

664 advisories in limbo have waited more than a year.

## Coverage

Watchlist 70,274 repositories; 70,273 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 6,912 checked in the last 24 hours; 38,729 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
