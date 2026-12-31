# Limbo Tracker daily report — 2026-12-31

Generated 2026-12-31 06:27:37 UTC; changes since 2026-12-30 06:28:49 UTC.

## Now

- **20,010 advisories in limbo** (+258 since the last report: 242 newly published, 34 older ones found for the first time, 18 left limbo): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 13,180 with no CVE anywhere · 565 citing a CVE that's still only reserved · 2,299 with a CVE from another CNA they don't cite
  - severity: 1,521 critical, 7,292 high, 8,991 medium, 2,206 low · median wait so far 51.6 days
- **20,960 more are likely permanent** (+147 since the last report: 140 newly published, 7 older ones found for the first time, 0 left limbo): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **242 newly published** advisories entered limbo.
- 34 older advisories were found for the first time (27 in newly watched repos).
- **Left limbo** (likely permanent included): 18 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 23 advisories in all in this period, from any repository.
- **CVE changes:** 60 (0 reserved CVEs published, 19 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-c88w-xrf6-mh9r](https://github.com/django-commons/django-unicorn/security/advisories/GHSA-c88w-xrf6-mh9r) | `pip:django-unicorn` | critical | no CVE anywhere | 1 | `0.68.0` |
| [GHSA-5w7j-q5gq-v56r](https://github.com/django-commons/django-unicorn/security/advisories/GHSA-5w7j-q5gq-v56r) | `pip:django-unicorn` | critical | no CVE anywhere | 1 | `0.68.0` |
| [GHSA-r99g-r2vx-2c6g](https://github.com/dnnsoftware/Dnn.Platform/security/advisories/GHSA-r99g-r2vx-2c6g) | `nuget:DotNetNuke.Core` | critical | no CVE anywhere | 0 | `10.5.0` |
| [GHSA-f4c2-pgq2-g885](https://github.com/gopcua/opcua/security/advisories/GHSA-f4c2-pgq2-g885) | `go:github.com/gopcua/opcua` | critical | no CVE anywhere | 0 | `0.9.6` |
| [GHSA-2ppr-8jj2-jwqv](https://github.com/dnnsoftware/Dnn.Platform/security/advisories/GHSA-2ppr-8jj2-jwqv) | `nuget:DotNetNuke.Core` | critical | no CVE anywhere | 0 | `10.5.0` |
| [GHSA-vxvf-hj3m-9v73](https://github.com/dnnsoftware/Dnn.Platform/security/advisories/GHSA-vxvf-hj3m-9v73) | `nuget:DotNetNuke.Core` | critical | no CVE anywhere | 0 | `10.5.0` |
| [GHSA-3g4x-3j63-68xv](https://github.com/dnnsoftware/Dnn.Platform/security/advisories/GHSA-3g4x-3j63-68xv) | `nuget:DotNetNuke.Core` | critical | no CVE anywhere | 0 | `10.5.0` |
| [GHSA-9299-7mpq-hxgr](https://github.com/dnnsoftware/Dnn.Platform/security/advisories/GHSA-9299-7mpq-hxgr) | `nuget:DotNetNuke.Core` | critical | no CVE anywhere | 0 | `10.5.0` |
| [GHSA-ggxq-v2jp-727v](https://github.com/dnnsoftware/Dnn.Platform/security/advisories/GHSA-ggxq-v2jp-727v) | `nuget:DotNetNuke.Core` | critical | no CVE anywhere | 0 | `10.5.0` |
| [GHSA-q64x-3qx8-h45q](https://github.com/getgrav/grav/security/advisories/GHSA-q64x-3qx8-h45q) | `composer:getgrav/grav, composer:getgrav/grav-plugin-admin` | critical | no CVE anywhere | 0 | `1.10.68, 1.7.53.13` |
| [GHSA-ff24-5pf5-p7fq](https://github.com/dnnsoftware/Dnn.Platform/security/advisories/GHSA-ff24-5pf5-p7fq) | `nuget:DotNetNuke.Core` | critical | no CVE anywhere | 0 | `10.5.0` |
| [GHSA-vf99-chxq-ww4p](https://github.com/Atmosphere/atmosphere/security/advisories/GHSA-vf99-chxq-ww4p) | `maven:org.atmosphere:atmosphere-runtime` | critical | no CVE anywhere | 0 | `4.0.85` |
| [GHSA-989j-rg4x-p3mj](https://github.com/qoobaa/vcard/security/advisories/GHSA-989j-rg4x-p3mj) | `rubygems:vcard` | high | no CVE anywhere | 1 | `0.4.1` |
| [GHSA-7xx3-rq76-vc2c](https://github.com/nette/database/security/advisories/GHSA-7xx3-rq76-vc2c) | `composer:nette/database` | high | no CVE anywhere | 1 | `3.3.0, 3.2.11, 3.1.10` |
| [GHSA-7hh4-c8v3-3vfj](https://github.com/nette/database/security/advisories/GHSA-7hh4-c8v3-3vfj) | `composer:nette/database` | high | no CVE anywhere | 1 | `3.3.0, 3.2.11, 3.1.10` |
| [GHSA-q57g-34qp-frqw](https://github.com/nette/database/security/advisories/GHSA-q57g-34qp-frqw) | `composer:nette/database` | high | no CVE anywhere | 1 | `3.3.0, 3.2.11, 3.1.10` |
| [GHSA-cr7m-28x7-9mj9](https://github.com/django-commons/django-unicorn/security/advisories/GHSA-cr7m-28x7-9mj9) | `pip:django-unicorn` | high | no CVE anywhere | 1 | `0.68.0` |
| [GHSA-jp25-2jfj-grc4](https://github.com/django-commons/django-unicorn/security/advisories/GHSA-jp25-2jfj-grc4) | `pip:django-unicorn` | high | no CVE anywhere | 1 | `0.68.0` |
| [GHSA-f6jp-x2gf-57r8](https://github.com/django-commons/django-unicorn/security/advisories/GHSA-f6jp-x2gf-57r8) | `pip:django-unicorn` | high | no CVE anywhere | 1 | `0.68.0` |
| [GHSA-6q92-fgh8-vvmw](https://github.com/DeviceFarmer/adbkit/security/advisories/GHSA-6q92-fgh8-vvmw) | `npm:@devicefarmer/adbkit` | high | no CVE anywhere | 1 | `4.3.1` |
| [GHSA-4vvw-hvmh-hf7j](https://github.com/DeviceFarmer/adbkit/security/advisories/GHSA-4vvw-hvmh-hf7j) | `npm:@devicefarmer/adbkit` | high | no CVE anywhere | 1 | `4.3.1` |
| [GHSA-jmjx-ppr7-hhrg](https://github.com/DeviceFarmer/adbkit/security/advisories/GHSA-jmjx-ppr7-hhrg) | `npm:@devicefarmer/adbkit` | high | no CVE anywhere | 1 | `4.3.1` |
| [GHSA-px9q-qjgj-6c96](https://github.com/surveyjs/survey-pdf/security/advisories/GHSA-px9q-qjgj-6c96) | `npm:survey-pdf` | high | no CVE anywhere | 1 | `2.6.0, 3.6.0` |
| [GHSA-c456-gjhh-4pj7](https://github.com/luyadev/luya-module-admin/security/advisories/GHSA-c456-gjhh-4pj7) | `composer:luyadev/luya-module-admin` | high | no CVE anywhere | 1 | `5.0.7, 6.0.2` |
| [GHSA-gg5v-vh9x-6w4h](https://github.com/mongojack/mongojack/security/advisories/GHSA-gg5v-vh9x-6w4h) | `maven:org.mongojack:mongojack` | high | no CVE anywhere | 1 | `4.11.2, 5.1.1, 6.1.0` |

…and 217 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-f5r5-m785-f5wg](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-f5r5-m785-f5wg) | cites CVE-2026-162631 (was none) |
| [GHSA-h42g-x9f9-rgvr](https://github.com/validator/validator/security/advisories/GHSA-h42g-x9f9-rgvr) | cites CVE-2026-161211 (was none) |
| [GHSA-33xc-m88x-3cp8](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-33xc-m88x-3cp8) | cites CVE-2026-162630 (was none) |
| [GHSA-58x7-8g6g-mpp8](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-58x7-8g6g-mpp8) | cites CVE-2026-162647 (was none) |
| [GHSA-6pwr-vh77-2x8m](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-6pwr-vh77-2x8m) | cites CVE-2026-162648 (was none) |
| [GHSA-86xc-wrr9-xmmq](https://github.com/puma/puma/security/advisories/GHSA-86xc-wrr9-xmmq) | cites CVE-2026-162796 (was none) |
| [GHSA-8cgp-fwq5-34cq](https://github.com/dibi/dibi/security/advisories/GHSA-8cgp-fwq5-34cq) | cites CVE-2026-160789 (was none) |
| [GHSA-9qvr-mjr2-xx79](https://github.com/puma/puma/security/advisories/GHSA-9qvr-mjr2-xx79) | cites CVE-2026-162729 (was none) |
| [GHSA-c3g5-r8rf-2m6v](https://github.com/cubecart/v6/security/advisories/GHSA-c3g5-r8rf-2m6v) | cites CVE-2026-162621 (was none) |
| [GHSA-f4hw-9j9g-j8xj](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-f4hw-9j9g-j8xj) | cites CVE-2026-162649 (was none) |
| [GHSA-f5r6-qvhq-mx93](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-f5r6-qvhq-mx93) | cites CVE-2026-162644 (was none) |
| [GHSA-f6cw-h682-xw3p](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-f6cw-h682-xw3p) | cites CVE-2026-162638 (was none) |
| [GHSA-g355-8h7f-6w8v](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-g355-8h7f-6w8v) | cites CVE-2026-162629 (was none) |
| [GHSA-g9rf-rjhq-wqqj](https://github.com/puma/puma/security/advisories/GHSA-g9rf-rjhq-wqqj) | cites CVE-2026-162730 (was none) |
| [GHSA-jpf2-wjmq-x6cf](https://github.com/mantisbt/mantisbt/security/advisories/GHSA-jpf2-wjmq-x6cf) | cites CVE-2026-161167 (was none) |
| [GHSA-mg54-9fm8-xvf3](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-mg54-9fm8-xvf3) | cites CVE-2026-162645 (was none) |
| [GHSA-rf6g-xhmp-gm7v](https://github.com/puma/puma/security/advisories/GHSA-rf6g-xhmp-gm7v) | cites CVE-2026-162791 (was none) |
| [GHSA-rvjf-ppg9-9rwg](https://github.com/espnet/espnet/security/advisories/GHSA-rvjf-ppg9-9rwg) | cites CVE-2026-160569 (was none) |
| [GHSA-wfcj-cv96-9wj9](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-wfcj-cv96-9wj9) | cites CVE-2026-162728 (was none) |
| [GHSA-xw3h-pgr9-3vg7](https://github.com/puma/puma/security/advisories/GHSA-xw3h-pgr9-3vg7) | cites CVE-2026-162794 (was none) |
| [GHSA-4v6q-hvv7-49h9](https://github.com/puma/puma/security/advisories/GHSA-4v6q-hvv7-49h9) | cites CVE-2026-162783 (was none) |
| [GHSA-5xh9-366r-7965](https://github.com/mantisbt/mantisbt/security/advisories/GHSA-5xh9-366r-7965) | cites CVE-2026-161168 (was none) |
| [GHSA-6j75-chcv-fv6f](https://github.com/rsyslog/rsyslog/security/advisories/GHSA-6j75-chcv-fv6f) | cites CVE-2026-162346 (was none) |
| [GHSA-6x7h-hm8p-xch9](https://github.com/mantisbt/mantisbt/security/advisories/GHSA-6x7h-hm8p-xch9) | cites CVE-2026-161173 (was none) |
| [GHSA-7q89-p6pc-544r](https://github.com/puma/puma/security/advisories/GHSA-7q89-p6pc-544r) | cites CVE-2026-162778 (was none) |

…and 35 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-p25r-m7hm-2rh2](https://github.com/Kovah/LinkAce/security/advisories/GHSA-p25r-m7hm-2rh2) | `composer:kovah/linkace` | high | CVE published, cited (`CVE-2026-104184`) | 89 | `2.6.0` |
| [GHSA-67hq-w896-f782](https://github.com/ymw0407/auth-fetch-mcp/security/advisories/GHSA-67hq-w896-f782) | `npm:auth-fetch-mcp` | high | no CVE anywhere | 89 | `3.0.4` |
| [GHSA-m2vw-5qrg-6x57](https://github.com/Kovah/LinkAce/security/advisories/GHSA-m2vw-5qrg-6x57) | `composer:kovah/linkace` | medium | CVE published, cited (`CVE-2026-104185`) | 89 | `2.6.0` |
| [GHSA-j8h3-8j87-6q88](https://github.com/Kovah/LinkAce/security/advisories/GHSA-j8h3-8j87-6q88) | `composer:kovah/linkace` | medium | CVE published, cited (`CVE-2026-104186`) | 89 | `2.6.0` |
| [GHSA-jh3j-8r6h-3qrc](https://github.com/langchain-ai/langchain-aws/security/advisories/GHSA-jh3j-8r6h-3qrc) | `pip:langchain-aws` | medium | no CVE anywhere | 89 | `1.8.0` |

664 advisories in limbo have waited more than a year.

## Coverage

Watchlist 70,355 repositories; 70,354 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 5,839 checked in the last 24 hours; 38,752 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
