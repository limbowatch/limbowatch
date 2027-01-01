# Limbo Tracker daily report — 2027-01-01

Generated 2027-01-01 06:29:59 UTC; changes since 2026-12-31 06:27:37 UTC.

## Now

- **20,254 advisories in limbo** (+244 since the last report: 225 newly published, 19 older ones found for the first time, 0 left limbo): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 13,393 with no CVE anywhere · 565 citing a CVE that's still only reserved · 2,326 with a CVE from another CNA they don't cite
  - severity: 1,525 critical, 7,350 high, 9,130 medium, 2,249 low · median wait so far 51.7 days
- **21,103 more are likely permanent** (+143 since the last report: 143 newly published, 0 older ones found for the first time, 0 left limbo): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **225 newly published** advisories entered limbo.
- 19 older advisories were found for the first time (15 in newly watched repos).
- **Left limbo** (likely permanent included): 0 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. **GitHub reviewed no advisories at all in this period.**
- **CVE changes:** 53 (0 reserved CVEs published, 40 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-m33q-5hq7-4w55](https://github.com/jahlives/openssl_encrypt/security/advisories/GHSA-m33q-5hq7-4w55) | `pip:openssl-encrypt` | critical | no CVE anywhere | 0 | `1.4.10` |
| [GHSA-x93p-3xv4-xr33](https://github.com/node-saml/xml-crypto/security/advisories/GHSA-x93p-3xv4-xr33) | `npm:xml-crypto` | critical | no CVE anywhere | 0 | `6.2.0` |
| [GHSA-8mgm-q3jh-hgr6](https://github.com/richard-gyiko/json-schema-to-pydantic/security/advisories/GHSA-8mgm-q3jh-hgr6) | `pip:json-schema-to-pydantic` | high | no CVE anywhere | 1 | `0.5.1` |
| [GHSA-h3fj-fhg5-f7x3](https://github.com/mpdf/mpdf/security/advisories/GHSA-h3fj-fhg5-f7x3) | `composer:mpdf/mpdf` | high | no CVE anywhere | 1 | `8.4.0` |
| [GHSA-jjwh-h98w-3vj2](https://github.com/mpdf/mpdf/security/advisories/GHSA-jjwh-h98w-3vj2) | `composer:mpdf/mpdf` | high | no CVE anywhere | 1 | `8.4.0` |
| [GHSA-hwwj-6h5g-6fq6](https://github.com/mpdf/mpdf/security/advisories/GHSA-hwwj-6h5g-6fq6) | `composer:mpdf/mpdf` | high | no CVE anywhere | 1 | `8.4.0` |
| [GHSA-m899-vh5w-86v8](https://github.com/joselfonseca/lighthouse-graphql-passport-auth/security/advisories/GHSA-m899-vh5w-86v8) | `composer:joselfonseca/lighthouse-graphql-passport-auth` | high | no CVE anywhere | 1 | `11.0.1, 12.0.0` |
| [GHSA-9rrv-h69p-whm5](https://github.com/longshotlabs/simpl-schema/security/advisories/GHSA-9rrv-h69p-whm5) | `npm:simpl-schema` | high | no CVE anywhere | 1 | `3.4.13` |
| [GHSA-x6g8-8vcf-58wf](https://github.com/mongoid/mongoid_search/security/advisories/GHSA-x6g8-8vcf-58wf) | `rubygems:mongoid_search` | high | no CVE anywhere | 1 | `0.7.0` |
| [GHSA-h5qv-rw7r-jvc5](https://github.com/zmievsa/cadwyn/security/advisories/GHSA-h5qv-rw7r-jvc5) | `pip:cadwyn` | high | no CVE anywhere | 1 | `5.6.3, 6.2.3, 7.4.1, 8.2.2, 9.2.4` |
| [GHSA-x676-5mrq-4cjh](https://github.com/luyadev/luya-module-admin/security/advisories/GHSA-x676-5mrq-4cjh) | `composer:luyadev/luya-module-admin` | high | CVE published by another CNA, not cited (`CVE-2026-163487`) | 1 | `5.0.9, 6.0.4` |
| [GHSA-vhvv-cg8p-7rf3](https://github.com/luyadev/luya-module-admin/security/advisories/GHSA-vhvv-cg8p-7rf3) | `composer:luyadev/luya-module-admin` | high | no CVE anywhere | 1 | `5.0.9, 6.0.4` |
| [GHSA-mhvp-xwpf-38mx](https://github.com/d3x0r/JSOX/security/advisories/GHSA-mhvp-xwpf-38mx) | `npm:jsox` | high | no CVE anywhere | 0 | `1.2.130` |
| [GHSA-p94v-h56j-2pc2](https://github.com/parse-community/parse-server/security/advisories/GHSA-p94v-h56j-2pc2) | `npm:parse-server` | high | no CVE anywhere | 0 | `9.13.0-alpha.15` |
| [GHSA-wq22-qpwg-qj4m](https://github.com/getprobo/probo/security/advisories/GHSA-wq22-qpwg-qj4m) | `go:go.probo.inc/probo` | high | no CVE anywhere | 0 | `0.383.2` |
| [GHSA-jrvg-q73h-g5jc](https://github.com/SolidInvoice/SolidInvoice/security/advisories/GHSA-jrvg-q73h-g5jc) | `composer:solidinvoice/solidinvoice` | high | no CVE anywhere | 0 | `3.2.0` |
| [GHSA-55q8-pvw3-5gfr](https://github.com/SolidInvoice/SolidInvoice/security/advisories/GHSA-55q8-pvw3-5gfr) | `composer:solidinvoice/solidinvoice` | high | no CVE anywhere | 0 | `3.1.0` |
| [GHSA-4mhw-w428-m34g](https://github.com/simukappu/activity_notification/security/advisories/GHSA-4mhw-w428-m34g) | `rubygems:activity_notification` | high | no CVE anywhere | 0 | `2.7.5` |
| [GHSA-8j42-hxxr-8q5x](https://github.com/WWBN/AVideo/security/advisories/GHSA-8j42-hxxr-8q5x) | `composer:wwbn/avideo` | high | no CVE anywhere | 0 | `29.26.0` |
| [GHSA-87r5-hrjg-xm4x](https://github.com/jahlives/openssl_encrypt/security/advisories/GHSA-87r5-hrjg-xm4x) | `pip:openssl-encrypt` | high | no CVE anywhere | 0 | `1.4.10` |
| [GHSA-f22v-vmmh-cpm3](https://github.com/jahlives/openssl_encrypt/security/advisories/GHSA-f22v-vmmh-cpm3) | `pip:openssl-encrypt` | high | no CVE anywhere | 0 | `1.4.10` |
| [GHSA-grgp-9m9r-jcrh](https://github.com/jahlives/openssl_encrypt/security/advisories/GHSA-grgp-9m9r-jcrh) | `pip:openssl-encrypt` | high | no CVE anywhere | 0 | `1.4.10` |
| [GHSA-m6gc-3343-m4hc](https://github.com/jahlives/openssl_encrypt/security/advisories/GHSA-m6gc-3343-m4hc) | `pip:openssl-encrypt` | high | no CVE anywhere | 0 | `1.4.10` |
| [GHSA-g775-3c2p-qpcp](https://github.com/jahlives/openssl_encrypt/security/advisories/GHSA-g775-3c2p-qpcp) | `pip:openssl-encrypt` | high | no CVE anywhere | 0 | `1.4.10` |
| [GHSA-6v8j-7r3c-725p](https://github.com/jahlives/openssl_encrypt/security/advisories/GHSA-6v8j-7r3c-725p) | `pip:openssl-encrypt` | high | no CVE anywhere | 0 | `1.4.10` |

…and 200 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-9hp4-wvx6-pwcw](https://github.com/voidzero-dev/vite-plus/security/advisories/GHSA-9hp4-wvx6-pwcw) | cites CVE-2026-162180 (was none) |
| [GHSA-ff83-cvp9-h5h3](https://github.com/voidzero-dev/vite-plus/security/advisories/GHSA-ff83-cvp9-h5h3) | cites CVE-2026-162142 (was none) |
| [GHSA-h9gv-f842-2hfx](https://github.com/voidzero-dev/vite-plus/security/advisories/GHSA-h9gv-f842-2hfx) | cites CVE-2026-162169 (was none) |
| [GHSA-w3fr-4c3g-xhw3](https://github.com/voidzero-dev/vite-plus/security/advisories/GHSA-w3fr-4c3g-xhw3) | cites CVE-2026-162119 (was none) |
| [GHSA-wjh6-3hx9-jchm](https://github.com/voidzero-dev/vite-plus/security/advisories/GHSA-wjh6-3hx9-jchm) | cites CVE-2026-162118 (was none) |
| [GHSA-49pp-h3pg-v763](https://github.com/open-telemetry/opentelemetry-go/security/advisories/GHSA-49pp-h3pg-v763) | cites CVE-2026-162188 (was none) |
| [GHSA-4x2h-f4f8-xjr6](https://github.com/abpframework/abp/security/advisories/GHSA-4x2h-f4f8-xjr6) | cites CVE-2026-125753 (was none) |
| [GHSA-5cx5-32j5-vrmm](https://github.com/Automattic/mongoose/security/advisories/GHSA-5cx5-32j5-vrmm) | cites CVE-2026-162116 (was none) |
| [GHSA-8h9m-cg6q-9q6h](https://github.com/avo-hq/avo/security/advisories/GHSA-8h9m-cg6q-9q6h) | cites CVE-2026-150203 (was none) |
| [GHSA-fjhj-hvgg-j937](https://github.com/open-telemetry/opentelemetry-go/security/advisories/GHSA-fjhj-hvgg-j937) | cites CVE-2026-162186 (was none) |
| [GHSA-g3pw-h497-xqr9](https://github.com/open-telemetry/opentelemetry-go/security/advisories/GHSA-g3pw-h497-xqr9) | cites CVE-2026-162195 (was none) |
| [GHSA-wmhf-ghwh-cj84](https://github.com/abpframework/abp/security/advisories/GHSA-wmhf-ghwh-cj84) | cites CVE-2026-133712 (was none) |
| [GHSA-xmcr-vgrj-vxj8](https://github.com/faisalman/ua-parser-js/security/advisories/GHSA-xmcr-vgrj-vxj8) | cites CVE-2026-162117 (was none) |
| [GHSA-6r42-rh28-558x](https://github.com/WGDashboard/WGDashboard/security/advisories/GHSA-6r42-rh28-558x) | new CVE from another CNA: CVE-2026-163768 |
| [GHSA-vjqw-f979-f6j3](https://github.com/Project-MONAI/MONAILabel/security/advisories/GHSA-vjqw-f979-f6j3) | new CVE from another CNA: CVE-2026-163527 |
| [GHSA-2ph8-5cr8-hr33](https://github.com/amodm/webbrowser-rs/security/advisories/GHSA-2ph8-5cr8-hr33) | new CVE from another CNA: CVE-2026-163734 |
| [GHSA-3j6j-f573-5282](https://github.com/chartbrew/chartbrew/security/advisories/GHSA-3j6j-f573-5282) | new CVE from another CNA: CVE-2026-163466 |
| [GHSA-6h6v-wwpx-f4wr](https://github.com/tomas/needle/security/advisories/GHSA-6h6v-wwpx-f4wr) | new CVE from another CNA: CVE-2026-163744, CVE-2026-163745, CVE-2026-163746 |
| [GHSA-c9wf-6mrm-5j7p](https://github.com/siyuan-note/siyuan/security/advisories/GHSA-c9wf-6mrm-5j7p) | new CVE from another CNA: CVE-2026-163657 |
| [GHSA-ch2j-523j-8249](https://github.com/Apich-Organization/bincode/security/advisories/GHSA-ch2j-523j-8249) | new CVE from another CNA: CVE-2026-163685 |
| [GHSA-g663-2fcq-qq94](https://github.com/jeecgboot/JeecgBoot/security/advisories/GHSA-g663-2fcq-qq94) | new CVE from another CNA: CVE-2026-163625, CVE-2026-163626, CVE-2026-163627 |
| [GHSA-pfvx-m77f-6qr6](https://github.com/Dokploy/dokploy/security/advisories/GHSA-pfvx-m77f-6qr6) | new CVE from another CNA: CVE-2026-163475, CVE-2026-163476, CVE-2026-163477, CVE-2026-163478 |
| [GHSA-q7jj-7gvx-6g84](https://github.com/Project-MONAI/MONAILabel/security/advisories/GHSA-q7jj-7gvx-6g84) | new CVE from another CNA: CVE-2026-163531 |
| [GHSA-q7wc-mr9r-gcjh](https://github.com/scrapy/scrapy/security/advisories/GHSA-q7wc-mr9r-gcjh) | new CVE from another CNA: CVE-2026-163769 |
| [GHSA-qr8h-f5pf-v3xc](https://github.com/chartbrew/chartbrew/security/advisories/GHSA-qr8h-f5pf-v3xc) | new CVE from another CNA: CVE-2026-163467 |

…and 28 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-42mf-vpmr-gw5r](https://github.com/ag2ai/ag2/security/advisories/GHSA-42mf-vpmr-gw5r) | `pip:ag2` | critical | no CVE anywhere | 89 | `1.1.2` |
| [GHSA-3ccw-g7ph-hrcr](https://github.com/ag2ai/ag2/security/advisories/GHSA-3ccw-g7ph-hrcr) | `pip:ag2, pip:autogen` | high | no CVE anywhere | 89 | `1.1.2` |
| [GHSA-fmpp-rfr9-jgpg](https://github.com/phpro/grumphp/security/advisories/GHSA-fmpp-rfr9-jgpg) | `composer:phpro/grumphp` | medium | no CVE anywhere | 89 | `2.25.0` |
| [GHSA-7g9h-pv6m-p3mw](https://github.com/QwikDev/qwik/security/advisories/GHSA-7g9h-pv6m-p3mw) | `npm:@builder.io/qwik-city` | high | no CVE anywhere | 89 | `1.20.1` |
| [GHSA-7ww3-8rcw-wrr2](https://github.com/MHSanaei/3x-ui/security/advisories/GHSA-7ww3-8rcw-wrr2) | `go:github.com/mhsanaei/3x-ui/v3` | low | no CVE anywhere | 89 | `3.8.0` |

664 advisories in limbo have waited more than a year.

## Coverage

Watchlist 70,448 repositories; 70,448 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 6,919 checked in the last 24 hours; 38,752 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
