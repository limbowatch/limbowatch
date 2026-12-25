# Limbo Tracker daily report — 2026-12-25

Generated 2026-12-25 06:27:38 UTC; changes since 2026-12-24 06:31:36 UTC.

## Now

- **18,594 advisories in limbo** (+187 since the last report: 172 newly published, 15 older ones found for the first time, 0 left limbo): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 11,919 with no CVE anywhere · 558 citing a CVE that's still only reserved · 2,244 with a CVE from another CNA they don't cite
  - severity: 1,414 critical, 6,818 high, 8,293 medium, 2,069 low · median wait so far 51.4 days
- **20,203 more are likely permanent** (+146 since the last report: 146 newly published, 0 older ones found for the first time, 0 left limbo): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **172 newly published** advisories entered limbo.
- 15 older advisories were found for the first time (13 in newly watched repos).
- **Left limbo** (likely permanent included): 0 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. **GitHub reviewed no advisories at all in this period.**
- **CVE changes:** 64 (9 reserved CVEs published, 48 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-m8ch-rqfq-hcx2](https://github.com/Lookyloo/lookyloo/security/advisories/GHSA-m8ch-rqfq-hcx2) | `pip:lookyloo, pip:playwrightcapture` | critical | CVE published, cited (`CVE-2026-159278`) | 0 | `1.44.0, 1.43.12` |
| [GHSA-v3x8-93gx-w42v](https://github.com/solspace/craft-freeform/security/advisories/GHSA-v3x8-93gx-w42v) | `composer:solspace/craft-freeform` | critical | no CVE anywhere | 0 | `3.13.39, 4.1.33, 5.18.13, 5.19.13` |
| [GHSA-jh44-px84-vfc5](https://github.com/mikependon/RepoDB/security/advisories/GHSA-jh44-px84-vfc5) | `nuget:RepoDb` | high | no CVE anywhere | 1 | `1.17.2` |
| [GHSA-gvfr-x33g-gr4r](https://github.com/jgarber/redcloth/security/advisories/GHSA-gvfr-x33g-gr4r) | `rubygems:RedCloth` | high | no CVE anywhere | 1 | `4.4.0` |
| [GHSA-qqxv-8h6c-3mcx](https://github.com/jgarber/redcloth/security/advisories/GHSA-qqxv-8h6c-3mcx) | `rubygems:RedCloth` | high | no CVE anywhere | 1 | `4.4.0` |
| [GHSA-p48c-97f6-2mjw](https://github.com/dg/rss-php/security/advisories/GHSA-p48c-97f6-2mjw) | `composer:dg/rss-php` | high | no CVE anywhere | 1 | `1.8` |
| [GHSA-6vgp-j5w5-j5cw](https://github.com/zarr-developers/zarr-python/security/advisories/GHSA-6vgp-j5w5-j5cw) | `pip:zarr` | high | no CVE anywhere | 1 | `3.4.2` |
| [GHSA-8fw9-fwqh-wx3g](https://github.com/zarr-developers/zarr-python/security/advisories/GHSA-8fw9-fwqh-wx3g) | `pip:zarr` | high | no CVE anywhere | 1 | `3.5.0` |
| [GHSA-4mr2-qjmr-phgp](https://github.com/zarr-developers/zarr-python/security/advisories/GHSA-4mr2-qjmr-phgp) | `pip:zarr` | high | no CVE anywhere | 1 | `3.5.0` |
| [GHSA-2q52-vcx8-m9c8](https://github.com/zarr-developers/zarr-python/security/advisories/GHSA-2q52-vcx8-m9c8) | `pip:zarr` | high | no CVE anywhere | 1 | `3.5.0` |
| [GHSA-84jm-m229-j23p](https://github.com/gotenberg/gotenberg/security/advisories/GHSA-84jm-m229-j23p) | `go:github.com/gotenberg/gotenberg/v7, go:github.com/goten…` | high | no CVE anywhere | 0 | `–` |
| [GHSA-c293-7rw2-3gwv](https://github.com/caddyserver/caddy/security/advisories/GHSA-c293-7rw2-3gwv) | `go:github.com/caddyserver/caddy/v2` | high | no CVE anywhere | 0 | `2.11.5` |
| [GHSA-mwj6-mfrc-8vvq](https://github.com/caddyserver/caddy/security/advisories/GHSA-mwj6-mfrc-8vvq) | `go:github.com/caddyserver/caddy/v2` | high | no CVE anywhere | 0 | `2.11.5` |
| [GHSA-78xx-29qj-496p](https://github.com/caddyserver/caddy/security/advisories/GHSA-78xx-29qj-496p) | `go:github.com/caddyserver/caddy/v2` | high | no CVE anywhere | 0 | `2.11.5` |
| [GHSA-hc99-9g5w-gw2w](https://github.com/Lookyloo/lookyloo/security/advisories/GHSA-hc99-9g5w-gw2w) | `pip:lacuscore, pip:lookyloo, pip:lookyloo-models` | high | CVE published, cited (`CVE-2026-159263`) | 0 | `1.44.0, 1.28.10, 0.5.6` |
| [GHSA-95qg-3rhx-6rrx](https://github.com/unclecode/crawl4ai/security/advisories/GHSA-95qg-3rhx-6rrx) | `pip:crawl4ai` | high | no CVE anywhere | 0 | `0.9.7` |
| [GHSA-qj3h-jqgv-2g94](https://github.com/mikro-orm/mikro-orm/security/advisories/GHSA-qj3h-jqgv-2g94) | `npm:@mikro-orm/mongodb` | high | no CVE anywhere | 0 | `7.2.15` |
| [GHSA-q9vm-j85m-rqpf](https://github.com/mikro-orm/mikro-orm/security/advisories/GHSA-q9vm-j85m-rqpf) | `npm:@mikro-orm/mssql` | high | no CVE anywhere | 0 | `7.2.15, 6.6.21` |
| [GHSA-73q6-56q7-5877](https://github.com/tus/tus-node-server/security/advisories/GHSA-73q6-56q7-5877) | `npm:@tus/server` | high | no CVE anywhere | 0 | `2.4.8` |
| [GHSA-q476-x8pg-j728](https://github.com/vllm-project/vllm/security/advisories/GHSA-q476-x8pg-j728) | `pip:vllm` | high | no CVE anywhere | 0 | `0.27.0` |
| [GHSA-hcw5-fwj9-935g](https://github.com/djunekz/termux-sync/security/advisories/GHSA-hcw5-fwj9-935g) | `pip:termux-sync` | high | no CVE anywhere | 0 | `1.4.1` |
| [GHSA-r38g-q48g-gcwr](https://github.com/langroid/langroid/security/advisories/GHSA-r38g-q48g-gcwr) | `pip:langroid` | high | no CVE anywhere | 0 | `0.71.8` |
| [GHSA-ppxq-h2rm-pc23](https://github.com/bank-vaults/vault-secrets-webhook/security/advisories/GHSA-ppxq-h2rm-pc23) | `go:github.com/bank-vaults/vault-secrets-webhook` | high | no CVE anywhere | 0 | `1.25.0` |
| [GHSA-j36c-jf8f-f35r](https://github.com/Jovancoding/Network-AI/security/advisories/GHSA-j36c-jf8f-f35r) | `npm:network-ai` | high | no CVE anywhere | 0 | `8.4.1` |
| [GHSA-3658-xcg2-pcpj](https://github.com/moscajs/aedes/security/advisories/GHSA-3658-xcg2-pcpj) | `npm:aedes` | high | no CVE anywhere | 0 | `2.2.1` |

…and 147 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-7f22-hhmq-j3g2](https://github.com/postgresql-interfaces/psqlodbc/security/advisories/GHSA-7f22-hhmq-j3g2) | CVE-2026-159037 RESERVED -> PUBLISHED |
| [GHSA-f5r8-8qp3-3jpr](https://github.com/postgresql-interfaces/psqlodbc/security/advisories/GHSA-f5r8-8qp3-3jpr) | CVE-2026-159039 RESERVED -> PUBLISHED |
| [GHSA-rjwj-v59p-8x69](https://github.com/postgresql-interfaces/psqlodbc/security/advisories/GHSA-rjwj-v59p-8x69) | CVE-2026-159038 RESERVED -> PUBLISHED |
| [GHSA-x4gr-xprw-vhc7](https://github.com/postgresql-interfaces/psqlodbc/security/advisories/GHSA-x4gr-xprw-vhc7) | CVE-2026-159036 RESERVED -> PUBLISHED |
| [GHSA-5xx6-75h6-rwr2](https://github.com/postgresql-interfaces/psqlodbc/security/advisories/GHSA-5xx6-75h6-rwr2) | CVE-2026-159033 RESERVED -> PUBLISHED |
| [GHSA-6w5r-hr79-gjj9](https://github.com/postgresql-interfaces/psqlodbc/security/advisories/GHSA-6w5r-hr79-gjj9) | CVE-2026-159032 RESERVED -> PUBLISHED |
| [GHSA-7f4h-7w7f-mqgr](https://github.com/postgresql-interfaces/psqlodbc/security/advisories/GHSA-7f4h-7w7f-mqgr) | CVE-2026-159035 RESERVED -> PUBLISHED |
| [GHSA-h9qq-p49c-26p6](https://github.com/cvat-ai/cvat/security/advisories/GHSA-h9qq-p49c-26p6) | CVE-2026-152706 RESERVED -> PUBLISHED |
| [GHSA-mp53-gcm5-x82x](https://github.com/postgresql-interfaces/psqlodbc/security/advisories/GHSA-mp53-gcm5-x82x) | CVE-2026-159034 RESERVED -> PUBLISHED |
| [GHSA-7m4x-9j76-7pcp](https://github.com/AlchemyCMS/alchemy_cms/security/advisories/GHSA-7m4x-9j76-7pcp) | cites CVE-2026-149139 (was none) |
| [GHSA-ggfr-w8qv-5cq3](https://github.com/WWBN/AVideo/security/advisories/GHSA-ggfr-w8qv-5cq3) | cites CVE-2026-149411 (was none) |
| [GHSA-c3w7-ff56-j345](https://github.com/rejetto/hfs/security/advisories/GHSA-c3w7-ff56-j345) | cites CVE-2026-149982 (was none) |
| [GHSA-w4h3-92qg-f374](https://github.com/baptisteArno/typebot.io/security/advisories/GHSA-w4h3-92qg-f374) | cites CVE-2026-138031 (was none) |
| [GHSA-wmgw-w6cm-83j4](https://github.com/rejetto/hfs/security/advisories/GHSA-wmgw-w6cm-83j4) | cites CVE-2026-149966 (was none) |
| [GHSA-535x-v3wx-88rg](https://github.com/zalando/skipper/security/advisories/GHSA-535x-v3wx-88rg) | cites CVE-2026-146653 (was none) |
| [GHSA-qc3x-52c6-p5ff](https://github.com/adminneo-org/adminneo/security/advisories/GHSA-qc3x-52c6-p5ff) | cites CVE-2026-130373 (was none) |
| [GHSA-2rvq-qw9x-f762](https://github.com/convex/convex-auth/security/advisories/GHSA-2rvq-qw9x-f762) | new CVE from another CNA: CVE-2026-159420 |
| [GHSA-32j2-vqvw-hj3m](https://github.com/argoproj/argo-cd/security/advisories/GHSA-32j2-vqvw-hj3m) | new CVE from another CNA: CVE-2026-159562 |
| [GHSA-43vj-mr2c-f2gw](https://github.com/argoproj/argo-cd/security/advisories/GHSA-43vj-mr2c-f2gw) | new CVE from another CNA: CVE-2026-159564 |
| [GHSA-hmvv-g278-4x95](https://github.com/convex/convex-auth/security/advisories/GHSA-hmvv-g278-4x95) | new CVE from another CNA: CVE-2026-159421 |
| [GHSA-phrr-h3mm-9vp6](https://github.com/Dokploy/dokploy/security/advisories/GHSA-phrr-h3mm-9vp6) | new CVE from another CNA: CVE-2026-159640 |
| [GHSA-r37g-f5m3-523c](https://github.com/HarnessRouter/harnessrouter/security/advisories/GHSA-r37g-f5m3-523c) | new CVE from another CNA: CVE-2026-159334 |
| [GHSA-v5f6-vr9p-5pr6](https://github.com/convex/convex-auth/security/advisories/GHSA-v5f6-vr9p-5pr6) | new CVE from another CNA: CVE-2026-159417 |
| [GHSA-4xv9-fx75-9f9h](https://github.com/argoproj/argo-workflows/security/advisories/GHSA-4xv9-fx75-9f9h) | new CVE from another CNA: CVE-2026-159555 |
| [GHSA-5qxh-hgqp-268p](https://github.com/facileManager/facileManager/security/advisories/GHSA-5qxh-hgqp-268p) | new CVE from another CNA: CVE-2026-159443 |

…and 39 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-7hfc-cmrj-f664](https://github.com/mercurius-js/mercurius/security/advisories/GHSA-7hfc-cmrj-f664) | `npm:mercurius` | medium | no CVE anywhere | 89 | `16.10.1` |
| [GHSA-w28w-mhc8-qvjv](https://github.com/tauri-apps/tauri/security/advisories/GHSA-w28w-mhc8-qvjv) | `rust:tauri` | high | CVE reserved (RBP) (`CVE-2026-155318`) | 89 | `2.11.6` |
| [GHSA-rcv7-2hjp-32fc](https://github.com/hacdias/webdav/security/advisories/GHSA-rcv7-2hjp-32fc) | `go:github.com/hacdias/webdav/v5` | medium | CVE published, cited (`CVE-2026-151805`) | 89 | `5.16.0` |
| [GHSA-743q-q5qp-79vr](https://github.com/sveltia/sveltia-cms/security/advisories/GHSA-743q-q5qp-79vr) | `npm:@sveltia/cms` | low | no CVE anywhere | 89 | `0.221.2` |
| [GHSA-5344-6x9j-2w33](https://github.com/nicolargo/glances/security/advisories/GHSA-5344-6x9j-2w33) | `pip:glances` | high | no CVE anywhere | 89 | `–` |

662 advisories in limbo have waited more than a year.

## Coverage

Watchlist 69,753 repositories; 69,753 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 6,752 checked in the last 24 hours; 38,636 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
