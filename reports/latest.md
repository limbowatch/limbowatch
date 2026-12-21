# Limbo Tracker daily report — 2026-12-21

Generated 2026-12-21 06:30:42 UTC; changes since 2026-12-20 06:36:56 UTC.

## Now

- **17,646 advisories in limbo** (+132 since the last report: 129 newly published, 3 older ones found for the first time, 0 left limbo): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 11,115 with no CVE anywhere · 567 citing a CVE that's still only reserved · 2,372 with a CVE from another CNA they don't cite
  - severity: 1,378 critical, 6,522 high, 7,796 medium, 1,950 low · median wait so far 52.3 days
- **19,542 more are likely permanent** (+101 since the last report: 101 newly published, 0 older ones found for the first time, 0 left limbo): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **129 newly published** advisories entered limbo.
- 3 older advisories were found for the first time (0 in newly watched repos).
- **Left limbo** (likely permanent included): 0 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. **GitHub reviewed no advisories at all in this period.**
- **CVE changes:** 9 (1 reserved CVEs published, 7 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-7qj9-p3w3-75fv](https://github.com/ErugoOSS/Erugo/security/advisories/GHSA-7qj9-p3w3-75fv) | `composer:erugooss/erugo` | critical | no CVE anywhere | 0 | `0.3.4, 0.4.2, 0.5.1` |
| [GHSA-6r42-rh28-558x](https://github.com/WGDashboard/WGDashboard/security/advisories/GHSA-6r42-rh28-558x) | `pip:wgdashboard/wgdashboard` | critical | no CVE anywhere | 0 | `4.3.5` |
| [GHSA-2prw-2r8p-5v7j](https://github.com/h44z/wg-portal/security/advisories/GHSA-2prw-2r8p-5v7j) | `go:github.com/h44z/wg-portal` | critical | no CVE anywhere | 0 | `v2.4.0` |
| [GHSA-w2mv-gjv6-qg7c](https://github.com/agentfront/enclave/security/advisories/GHSA-w2mv-gjv6-qg7c) | `npm:@enclave-vm/core` | critical | no CVE anywhere | 0 | `2.21.7` |
| [GHSA-r2gc-57h4-24hx](https://github.com/xyproto/algernon/security/advisories/GHSA-r2gc-57h4-24hx) | `go:xyproto/algernon` | critical | no CVE anywhere | 0 | `1.19.3` |
| [GHSA-v8gj-27xj-7vjq](https://github.com/davidjurgens/potato/security/advisories/GHSA-v8gj-27xj-7vjq) | `pip:potato-annotation` | critical | no CVE anywhere | 0 | `2.16.5` |
| [GHSA-h5jj-mmf9-4f37](https://github.com/phpseclib/phpseclib/security/advisories/GHSA-h5jj-mmf9-4f37) | `composer:phpseclib/phpseclib` | critical | no CVE anywhere | 0 | `3.0.60` |
| [GHSA-5gm6-v9gj-3pwc](https://github.com/RebeccaStevens/deepmerge-ts/security/advisories/GHSA-5gm6-v9gj-3pwc) | `npm:deepmerge-ts` | high | no CVE anywhere | 1 | `8.0.3` |
| [GHSA-mxfq-9m8g-9hr5](https://github.com/ical4j/ical4j/security/advisories/GHSA-mxfq-9m8g-9hr5) | `maven:org.mnode.ical4j:ical4j` | high | no CVE anywhere | 1 | `4.5.0` |
| [GHSA-gcc9-8f3g-h5j8](https://github.com/ical4j/ical4j/security/advisories/GHSA-gcc9-8f3g-h5j8) | `maven:org.mnode.ical4j:ical4j` | high | no CVE anywhere | 1 | `4.5.0` |
| [GHSA-ph23-gjc6-3c5q](https://github.com/ical4j/ical4j/security/advisories/GHSA-ph23-gjc6-3c5q) | `maven:org.mnode.ical4j:ical4j` | high | no CVE anywhere | 1 | `4.5.0` |
| [GHSA-w2gv-c366-p9rx](https://github.com/sebhildebrandt/systeminformation/security/advisories/GHSA-w2gv-c366-p9rx) | `npm:systeminformation` | high | no CVE anywhere | 0 | `6.1.1, 5.33.37` |
| [GHSA-v334-qxv6-2844](https://github.com/scriban/scriban/security/advisories/GHSA-v334-qxv6-2844) | `nuget:Scriban, nuget:Scriban.Signed` | high | no CVE anywhere | 0 | `7.7.0` |
| [GHSA-wgrx-v6cg-q42q](https://github.com/scriban/scriban/security/advisories/GHSA-wgrx-v6cg-q42q) | `nuget:Scriban, nuget:Scriban.Signed` | high | no CVE anywhere | 0 | `7.7.0` |
| [GHSA-c7q8-4pjm-px6m](https://github.com/halo-dev/halo/security/advisories/GHSA-c7q8-4pjm-px6m) | `maven:halo` | high | no CVE anywhere | 0 | `2.28.0` |
| [GHSA-w98v-vjjf-7wjj](https://github.com/ddnexus/pagy/security/advisories/GHSA-w98v-vjjf-7wjj) | `rubygems:pagy` | high | no CVE anywhere | 0 | `43.8.11` |
| [GHSA-r7jw-wrvf-23cq](https://github.com/go-task/task/security/advisories/GHSA-r7jw-wrvf-23cq) | `go:github.com/go-task/task/v3` | high | no CVE anywhere | 0 | `–` |
| [GHSA-498c-2w7w-wq2c](https://github.com/WGDashboard/WGDashboard/security/advisories/GHSA-498c-2w7w-wq2c) | `pip:wgdashboard` | high | no CVE anywhere | 0 | `4.3.5` |
| [GHSA-mgj6-5m69-g6cw](https://github.com/adonisjs/core/security/advisories/GHSA-mgj6-5m69-g6cw) | `npm:@adonisjs/bodyparser` | high | no CVE anywhere | 0 | `11.1.2, 10.1.8` |
| [GHSA-vhhw-cqcq-2hr4](https://github.com/adonisjs/core/security/advisories/GHSA-vhhw-cqcq-2hr4) | `npm:@adonisjs/bodyparser` | high | no CVE anywhere | 0 | `11.1.2, 10.1.8` |
| [GHSA-mffg-3mxq-92wr](https://github.com/adonisjs/core/security/advisories/GHSA-mffg-3mxq-92wr) | `npm:@adonisjs/bodyparser` | high | no CVE anywhere | 0 | `11.1.2, 10.1.8` |
| [GHSA-qh6h-wq93-533x](https://github.com/SillyTavern/SillyTavern/security/advisories/GHSA-qh6h-wq93-533x) | `npm:sillytavern` | high | no CVE anywhere | 0 | `1.20.0` |
| [GHSA-77j8-33hp-qp6v](https://github.com/SillyTavern/SillyTavern/security/advisories/GHSA-77j8-33hp-qp6v) | `npm:sillytavern` | high | no CVE anywhere | 0 | `1.20.0` |
| [GHSA-h5m9-3ghf-x7jx](https://github.com/SillyTavern/SillyTavern/security/advisories/GHSA-h5m9-3ghf-x7jx) | `npm:sillytavern` | high | no CVE anywhere | 0 | `1.20.0` |
| [GHSA-jv9r-8gh3-952h](https://github.com/SillyTavern/SillyTavern/security/advisories/GHSA-jv9r-8gh3-952h) | `npm:sillytavern` | high | no CVE anywhere | 0 | `1.18.0` |

…and 104 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-f6ch-wggh-pphf](https://github.com/malach-it/boruta_auth/security/advisories/GHSA-f6ch-wggh-pphf) | CVE-2026-49758 RESERVED -> PUBLISHED |
| [GHSA-jj94-6wwc-qhcx](https://github.com/nocodb/nocodb/security/advisories/GHSA-jj94-6wwc-qhcx) | cites CVE-2026-126282 (was none) |
| [GHSA-3w5h-rwwx-mjf8](https://github.com/CoreBunch/Instatic/security/advisories/GHSA-3w5h-rwwx-mjf8) | new CVE from another CNA: CVE-2026-156306 |
| [GHSA-8r9g-hhm3-5jfh](https://github.com/getkirby/kirby/security/advisories/GHSA-8r9g-hhm3-5jfh) | new CVE from another CNA: CVE-2026-156186 |
| [GHSA-9jhg-2m86-wg34](https://github.com/Comfy-Org/ComfyUI-Manager/security/advisories/GHSA-9jhg-2m86-wg34) | new CVE from another CNA: CVE-2026-156189 |
| [GHSA-c5j2-9528-mf94](https://github.com/CoreBunch/Instatic/security/advisories/GHSA-c5j2-9528-mf94) | new CVE from another CNA: CVE-2026-156307 |
| [GHSA-hfxr-q854-77rg](https://github.com/yaronf/httpsign/security/advisories/GHSA-hfxr-q854-77rg) | new CVE from another CNA: CVE-2026-156187 |
| [GHSA-j526-gmx6-hcrv](https://github.com/suitenumerique/docs/security/advisories/GHSA-j526-gmx6-hcrv) | new CVE from another CNA: CVE-2026-156297 |
| [GHSA-rvrg-hgq3-7xhv](https://github.com/py-pdf/pypdf/security/advisories/GHSA-rvrg-hgq3-7xhv) | new CVE from another CNA: CVE-2026-156183 |

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-4phv-9qp2-wm5j](https://github.com/PicPeak/picpeak/security/advisories/GHSA-4phv-9qp2-wm5j) | `npm:picpeak` | high | CVE published, cited (`CVE-2026-122257`) | 89 | `3.133.3, 3.135.2-beta.0` |
| [GHSA-35ff-fgp6-hmg7](https://github.com/PicPeak/picpeak/security/advisories/GHSA-35ff-fgp6-hmg7) | `npm:picpeak` | high | CVE published, cited (`CVE-2026-122258`) | 89 | `3.133.3, 3.135.2-beta.0` |
| [GHSA-3qcm-rghc-r5pr](https://github.com/PicPeak/picpeak/security/advisories/GHSA-3qcm-rghc-r5pr) | `npm:picpeak` | medium | CVE published, cited (`CVE-2026-122259`) | 89 | `3.133.3, 3.135.2-beta.0` |
| [GHSA-cqm4-7634-wccf](https://github.com/PicPeak/picpeak/security/advisories/GHSA-cqm4-7634-wccf) | `npm:picpeak` | medium | CVE published, cited (`CVE-2026-120690`) | 89 | `3.133.3, 3.135.2-beta.0` |
| [GHSA-hxgm-c9pv-8225](https://github.com/PicPeak/picpeak/security/advisories/GHSA-hxgm-c9pv-8225) | `npm:picpeak` | medium | CVE published, cited (`CVE-2026-119814`) | 89 | `3.133.3, 3.135.2-beta.0` |

659 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,946 repositories; 68,946 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 8,427 checked in the last 24 hours; 38,561 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
