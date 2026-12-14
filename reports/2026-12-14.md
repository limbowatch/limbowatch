# Limbo Tracker daily report — 2026-12-14

Generated 2026-12-14 06:38:35 UTC; changes since 2026-12-13 06:31:48 UTC.

## Now

- **15,643 advisories in limbo** (+102 since the last report: 105 newly published, 6 older ones found for the first time, 0 left limbo, 1 moved in from likely permanent, 10 moved to likely permanent): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 9,675 with no CVE anywhere · 499 citing a CVE that's still only reserved · 2,199 with a CVE from another CNA they don't cite
  - severity: 1,279 critical, 5,939 high, 6,812 medium, 1,613 low · median wait so far 53.6 days
- **18,636 more are likely permanent** (+67 since the last report: 58 newly published, 0 older ones found for the first time, 0 left limbo, 10 moved in from the in-limbo count, 1 moved to the in-limbo count): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **105 newly published** advisories entered limbo.
- 6 older advisories were found for the first time (0 in newly watched repos).
- **Left limbo** (likely permanent included): 0 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. **GitHub reviewed no advisories at all in this period.**
- **CVE changes:** 7 (0 reserved CVEs published, 5 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-r3q4-xpgr-r9q9](https://github.com/jhpyle/docassemble/security/advisories/GHSA-r3q4-xpgr-r9q9) | `pip:docassemble-base, pip:docassemble-webapp` | critical | no CVE anywhere | 0 | `1.10.18` |
| [GHSA-qx7h-4cg5-m4pm](https://github.com/ApeWorX/ape/security/advisories/GHSA-qx7h-4cg5-m4pm) | `pip:eth-ape` | high | no CVE anywhere | 1 | `0.8.56` |
| [GHSA-rqf6-ghmm-r36j](https://github.com/socketry/protocol-rack/security/advisories/GHSA-rqf6-ghmm-r36j) | `rubygems:protocol-rack` | high | no CVE anywhere | 1 | `0.23.1` |
| [GHSA-8qwx-64cm-2vxr](https://github.com/esm-dev/esm.sh/security/advisories/GHSA-8qwx-64cm-2vxr) | `go:github.com/esm-dev/esm.sh` | high | no CVE anywhere | 0 | `–` |
| [GHSA-g7h9-vrv6-3pxw](https://github.com/tefra/xsdata/security/advisories/GHSA-g7h9-vrv6-3pxw) | `pip:xsdata` | high | no CVE anywhere | 0 | `26.12` |
| [GHSA-qqcv-qjgf-j483](https://github.com/nilsteampassnet/TeamPass/security/advisories/GHSA-qqcv-qjgf-j483) | `composer:nilsteampassnet/teampass` | high | no CVE anywhere | 0 | `3.2.5.0` |
| [GHSA-5qwm-6wv4-742v](https://github.com/nilsteampassnet/TeamPass/security/advisories/GHSA-5qwm-6wv4-742v) | `composer:nilsteampassnet/teampass` | high | no CVE anywhere | 0 | `3.2.5.0` |
| [GHSA-4wfc-c375-r84h](https://github.com/parse-community/parse-server/security/advisories/GHSA-4wfc-c375-r84h) | `npm:parse-server` | high | no CVE anywhere | 0 | `9.12.1-alpha.8` |
| [GHSA-rp39-87mp-qw79](https://github.com/cabraviva/path-sanitizer/security/advisories/GHSA-rp39-87mp-qw79) | `npm:path-sanitizer` | high | no CVE anywhere | 0 | `5.0.1` |
| [GHSA-8rgf-w2q5-mjp8](https://github.com/litesaml/lightsaml/security/advisories/GHSA-8rgf-w2q5-mjp8) | `composer:litesaml/lightsaml` | high | no CVE anywhere | 0 | `4.7.2, 5.1.1` |
| [GHSA-r8pf-4g8g-mvmh](https://github.com/litesaml/lightsaml/security/advisories/GHSA-r8pf-4g8g-mvmh) | `composer:litesaml/lightsaml` | high | no CVE anywhere | 0 | `4.8.0, 5.2.0` |
| [GHSA-5p95-xj9j-q66f](https://github.com/tsutsu3/linkify-it-py/security/advisories/GHSA-5p95-xj9j-q66f) | `pip:linkify-it-py` | high | no CVE anywhere | 0 | `2.2.1` |
| [GHSA-rw3f-cgc8-g7r4](https://github.com/frangoteam/FUXA/security/advisories/GHSA-rw3f-cgc8-g7r4) | `npm:@frangoteam/fuxa` | high | no CVE anywhere | 0 | `1.3.6` |
| [GHSA-69cc-r589-w6p6](https://github.com/frangoteam/FUXA/security/advisories/GHSA-69cc-r589-w6p6) | `npm:@frangoteam/fuxa` | high | no CVE anywhere | 0 | `1.3.6` |
| [GHSA-9qr6-w375-xvv7](https://github.com/frangoteam/FUXA/security/advisories/GHSA-9qr6-w375-xvv7) | `npm:@frangoteam/fuxa` | high | no CVE anywhere | 0 | `1.3.6` |
| [GHSA-6686-rc3j-87cv](https://github.com/markdown-it/linkify-it/security/advisories/GHSA-6686-rc3j-87cv) | `npm:linkify-it` | high | no CVE anywhere | 0 | `6.1.1, 5.0.3` |
| [GHSA-2rr7-3r8j-j22f](https://github.com/nodemailer/nodemailer/security/advisories/GHSA-2rr7-3r8j-j22f) | `npm:nodemailer` | high | no CVE anywhere | 0 | `10.6.7` |
| [GHSA-fv98-rggw-35qc](https://github.com/parse-community/parse-server/security/advisories/GHSA-fv98-rggw-35qc) | `npm:parse-server` | high | no CVE anywhere | 0 | `9.12.1-alpha.9` |
| [GHSA-vc74-74p8-8wgf](https://github.com/txpipe/pallas/security/advisories/GHSA-vc74-74p8-8wgf) | `rust:pallas, rust:pallas-primitives, rust:pallas-traverse` | high | no CVE anywhere | 0 | `1.5.2` |
| [GHSA-qx72-7w9p-9qrf](https://github.com/ag2ai/ag2/security/advisories/GHSA-qx72-7w9p-9qrf) | `pip:ag2` | high | no CVE anywhere | 0 | `–` |
| [GHSA-c48q-f8xx-rh7r](https://github.com/facelessuser/pymdown-extensions/security/advisories/GHSA-c48q-f8xx-rh7r) | `pip:pymdown-extensions` | high | no CVE anywhere | 0 | `14.0` |
| [GHSA-j8w6-4c4p-p8h8](https://github.com/agentfront/frontmcp/security/advisories/GHSA-j8w6-4c4p-p8h8) | `npm:frontmcp` | high | no CVE anywhere | 0 | `1.15.5` |
| [GHSA-qxg3-c2vr-hr22](https://github.com/besu-eth/besu/security/advisories/GHSA-qxg3-c2vr-hr22) | `maven:org.hyperledger.besu:besu` | high | no CVE anywhere | 0 | `26.11.2` |
| [GHSA-mj3g-jh7r-qcp4](https://github.com/premailer/premailer/security/advisories/GHSA-mj3g-jh7r-qcp4) | `rubygems:premailer` | high | no CVE anywhere | 0 | `1.35.0` |
| [GHSA-rw7p-3f98-6cgj](https://github.com/ash-project/ash/security/advisories/GHSA-rw7p-3f98-6cgj) | `erlang:ash` | high | CVE reserved (RBP) (`CVE-2026-137158`) | 0 | `3.42.0` |

…and 80 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-989p-hfjf-q97q](https://github.com/doobidoo/mcp-memory-service/security/advisories/GHSA-989p-hfjf-q97q) | cites CVE-2026-151186 (was none) |
| [GHSA-248r-xqc3-9538](https://github.com/qpdf/qpdf/security/advisories/GHSA-248r-xqc3-9538) | cites CVE-2026-147285 (was none) |
| [GHSA-22q4-jjmm-xvcq](https://github.com/yuzutech/kroki/security/advisories/GHSA-22q4-jjmm-xvcq) | new CVE from another CNA: CVE-2026-150780 |
| [GHSA-qmh5-jw5f-fxfh](https://github.com/siyuan-note/siyuan/security/advisories/GHSA-qmh5-jw5f-fxfh) | new CVE from another CNA: CVE-2026-151059 |
| [GHSA-j5vj-jfm4-2x2g](https://github.com/humhub/cfiles/security/advisories/GHSA-j5vj-jfm4-2x2g) | new CVE from another CNA: CVE-2026-150754 |
| [GHSA-vv28-4wq5-g7q8](https://github.com/warp-tech/warpgate/security/advisories/GHSA-vv28-4wq5-g7q8) | new CVE from another CNA: CVE-2026-151062 |
| [GHSA-cgcr-vx5v-wf6q](https://github.com/vim/vim/security/advisories/GHSA-cgcr-vx5v-wf6q) | new CVE from another CNA: CVE-2026-151185 |

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-6wrv-9pr4-hhmw](https://github.com/PicPeak/picpeak/security/advisories/GHSA-6wrv-9pr4-hhmw) | `npm:picpeak` | high | CVE published, cited (`CVE-2026-122256`) | 89 | `3.46.13, 3.132.1, 3.131.4-beta.0` |
| [GHSA-rv8w-m6mx-7j4q](https://github.com/PicPeak/picpeak/security/advisories/GHSA-rv8w-m6mx-7j4q) | `npm:picpeak` | high | CVE published, cited (`CVE-2026-122249`) | 89 | `3.46.13, 3.132.1, 3.131.4-beta.0` |
| [GHSA-xfvx-j447-732c](https://github.com/PicPeak/picpeak/security/advisories/GHSA-xfvx-j447-732c) | `npm:picpeak` | high | CVE published, cited (`CVE-2026-122250`) | 89 | `3.46.13, 3.132.1, 3.131.4-beta.0` |
| [GHSA-h4w8-57xq-53fx](https://github.com/PicPeak/picpeak/security/advisories/GHSA-h4w8-57xq-53fx) | `npm:picpeak` | medium | CVE published, cited (`CVE-2026-122251`) | 89 | `3.132.2, 3.132.3-beta.0` |
| [GHSA-9h7q-2jpf-vj85](https://github.com/PicPeak/picpeak/security/advisories/GHSA-9h7q-2jpf-vj85) | `npm:picpeak` | medium | no CVE anywhere | 89 | `3.46.13, 3.132.1, 3.131.4-beta.0` |

651 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,754 repositories; 68,754 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 7,354 checked in the last 24 hours; 38,524 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
