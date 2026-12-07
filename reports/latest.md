# Limbo Tracker daily report — 2026-12-07

Generated 2026-12-07 06:37:58 UTC; changes since 2026-12-06 06:33:36 UTC.

## Now

- **14,026 advisories in limbo** (+160 since the last report: 154 newly published, 6 older ones found for the first time, 0 left limbo): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 8,581 with no CVE anywhere · 553 citing a CVE that's still only reserved · 1,828 with a CVE from another CNA they don't cite
  - severity: 1,178 critical, 5,406 high, 6,007 medium, 1,435 low · median wait so far 53.2 days
- **17,716 more are likely permanent** (+99 since the last report: 99 newly published, 0 older ones found for the first time, 0 left limbo): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **154 newly published** advisories entered limbo.
- 6 older advisories were found for the first time (0 in newly watched repos).
- **Left limbo** (likely permanent included): 0 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. **GitHub reviewed no advisories at all in this period.**
- **CVE changes:** 5 (1 reserved CVEs published, 3 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-5gfm-6prw-6v3f](https://github.com/xyproto/algernon/security/advisories/GHSA-5gfm-6prw-6v3f) | `go:github.com/xyproto/algernon` | critical | no CVE anywhere | 0 | `1.19.0` |
| [GHSA-c5xw-672f-7j92](https://github.com/forgekeep/nebula-mesh/security/advisories/GHSA-c5xw-672f-7j92) | `go:github.com/forgekeep/nebula-mesh` | critical | no CVE anywhere | 0 | `0.23.14` |
| [GHSA-364h-j8x6-x34x](https://github.com/codeigniter4/CodeIgniter4/security/advisories/GHSA-364h-j8x6-x34x) | `composer:codeigniter4/framework` | critical | no CVE anywhere | 0 | `4.7.7` |
| [GHSA-223c-29wj-9jrm](https://github.com/dhis2/dhis2-core/security/advisories/GHSA-223c-29wj-9jrm) | `maven:dhis2-core` | critical | no CVE anywhere | 0 | `2.43.2.1, 2.42.7.1, 2.41.10.1, 2.40-eos` |
| [GHSA-56q7-p87j-g8vc](https://github.com/miurahr/pyppmd/security/advisories/GHSA-56q7-p87j-g8vc) | `pip:pyppmd` | high | no CVE anywhere | 1 | `1.3.2` |
| [GHSA-288c-gcx2-3h8m](https://github.com/jpvanhal/inflection/security/advisories/GHSA-288c-gcx2-3h8m) | `pip:inflection` | high | no CVE anywhere | 1 | `0.6.0` |
| [GHSA-mjv8-q54v-p92r](https://github.com/vjeantet/ldapserver/security/advisories/GHSA-mjv8-q54v-p92r) | `go:github.com/vjeantet/ldapserver` | high | no CVE anywhere | 1 | `1.2.0` |
| [GHSA-gffq-g4jm-4rph](https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-gffq-g4jm-4rph) | `go:github.com/modelcontextprotocol/registry` | high | no CVE anywhere | 0 | `1.8.22` |
| [GHSA-53gj-x4j5-53vc](https://github.com/nezhahq/nezha/security/advisories/GHSA-53gj-x4j5-53vc) | `go:github.com/nezhahq/nezha` | high | no CVE anywhere | 0 | `2.11.1` |
| [GHSA-r2hw-7cvg-2mf3](https://github.com/starship/starship/security/advisories/GHSA-r2hw-7cvg-2mf3) | `rust:starship` | high | no CVE anywhere | 0 | `1.28.0` |
| [GHSA-c5hr-7299-fgvf](https://github.com/intlify/vue-i18n/security/advisories/GHSA-c5hr-7299-fgvf) | `npm:@intlify/core, npm:@intlify/core-base, npm:@intlify/s…` | high | no CVE anywhere | 0 | `11.4.26, 12.0.0-alpha.17` |
| [GHSA-hmm9-wcr3-qj27](https://github.com/pypa/pipx/security/advisories/GHSA-hmm9-wcr3-qj27) | `pip:pipx` | high | no CVE anywhere | 0 | `1.19.3` |
| [GHSA-mjfp-f59m-5whh](https://github.com/pypa/pipx/security/advisories/GHSA-mjfp-f59m-5whh) | `pip:pipx` | high | no CVE anywhere | 0 | `1.19.3` |
| [GHSA-fw3x-j9fp-fpgv](https://github.com/pypa/pipx/security/advisories/GHSA-fw3x-j9fp-fpgv) | `pip:pipx` | high | no CVE anywhere | 0 | `1.19.3` |
| [GHSA-2rq5-v439-p4f2](https://github.com/pypa/pipx/security/advisories/GHSA-2rq5-v439-p4f2) | `pip:pipx` | high | no CVE anywhere | 0 | `1.19.3` |
| [GHSA-fqqf-4r42-34pg](https://github.com/pypa/pipx/security/advisories/GHSA-fqqf-4r42-34pg) | `pip:pipx` | high | no CVE anywhere | 0 | `1.19.3` |
| [GHSA-2w5v-cqm2-3hmm](https://github.com/pypa/pipx/security/advisories/GHSA-2w5v-cqm2-3hmm) | `pip:pipx` | high | no CVE anywhere | 0 | `1.19.3` |
| [GHSA-fcmq-63m7-32mr](https://github.com/pypa/pipx/security/advisories/GHSA-fcmq-63m7-32mr) | `pip:pipx` | high | no CVE anywhere | 0 | `1.19.3` |
| [GHSA-c4m2-x49p-2594](https://github.com/pypa/pipx/security/advisories/GHSA-c4m2-x49p-2594) | `pip:pipx` | high | no CVE anywhere | 0 | `1.19.3` |
| [GHSA-8jxm-p99r-p32v](https://github.com/pypa/pipx/security/advisories/GHSA-8jxm-p99r-p32v) | `pip:pipx` | high | no CVE anywhere | 0 | `1.19.3` |
| [GHSA-7g3h-x6mq-4gr7](https://github.com/pypa/pipx/security/advisories/GHSA-7g3h-x6mq-4gr7) | `pip:pipx` | high | no CVE anywhere | 0 | `1.19.3` |
| [GHSA-c5jr-r8fv-6x8g](https://github.com/pypa/pipx/security/advisories/GHSA-c5jr-r8fv-6x8g) | `pip:pipx` | high | no CVE anywhere | 0 | `1.19.3` |
| [GHSA-3hmx-m5vm-p333](https://github.com/pypa/pipx/security/advisories/GHSA-3hmx-m5vm-p333) | `pip:pipx` | high | no CVE anywhere | 0 | `1.19.3` |
| [GHSA-q5c7-4ffm-6q8m](https://github.com/pypa/pipx/security/advisories/GHSA-q5c7-4ffm-6q8m) | `pip:pipx` | high | no CVE anywhere | 0 | `1.19.3` |
| [GHSA-wmx9-j2cg-269w](https://github.com/pypa/pipx/security/advisories/GHSA-wmx9-j2cg-269w) | `pip:pipx` | high | no CVE anywhere | 0 | `1.19.3` |

…and 129 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-q472-8jmg-pv57](https://github.com/ash-project/ash/security/advisories/GHSA-q472-8jmg-pv57) | CVE-2026-137446 RESERVED -> PUBLISHED |
| [GHSA-w3gf-93p4-vvhx](https://github.com/javers/javers/security/advisories/GHSA-w3gf-93p4-vvhx) | cites CVE-2026-145563 (was none) |
| [GHSA-cq9w-mv93-mxh7](https://github.com/pi-hole/pi-hole/security/advisories/GHSA-cq9w-mv93-mxh7) | new CVE from another CNA: CVE-2026-145797 |
| [GHSA-pj9m-9623-2g75](https://github.com/pi-hole/FTL/security/advisories/GHSA-pj9m-9623-2g75) | new CVE from another CNA: CVE-2026-145797 |
| [GHSA-wfrm-qvx9-vhqc](https://github.com/bluenviron/mediamtx/security/advisories/GHSA-wfrm-qvx9-vhqc) | new CVE from another CNA: CVE-2026-145670 |

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-894f-9q28-7w2x](https://github.com/Spomky-Labs/pki-framework/security/advisories/GHSA-894f-9q28-7w2x) | `composer:spomky-labs/pki-framework` | medium | no CVE anywhere | 89 | `1.6.2` |
| [GHSA-x673-qv99-7268](https://github.com/Spomky-Labs/pki-framework/security/advisories/GHSA-x673-qv99-7268) | `composer:spomky-labs/pki-framework` | medium | no CVE anywhere | 89 | `1.6.2` |
| [GHSA-6pj8-5pjp-gj6w](https://github.com/Spomky-Labs/pki-framework/security/advisories/GHSA-6pj8-5pjp-gj6w) | `composer:spomky-labs/pki-framework` | medium | no CVE anywhere | 89 | `1.6.2` |
| [GHSA-34rx-vp5j-q2wr](https://github.com/Spomky-Labs/pki-framework/security/advisories/GHSA-34rx-vp5j-q2wr) | `composer:spomky-labs/pki-framework` | medium | no CVE anywhere | 89 | `1.6.2` |
| [GHSA-mx53-vr97-rxr2](https://github.com/Spomky-Labs/pki-framework/security/advisories/GHSA-mx53-vr97-rxr2) | `composer:spomky-labs/pki-framework` | medium | no CVE anywhere | 89 | `1.6.2` |

631 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,522 repositories; 68,522 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 7,926 checked in the last 24 hours; 38,293 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
