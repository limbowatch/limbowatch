# Limbo Tracker daily report — 2026-12-05

Generated 2026-12-05 06:41:16 UTC; changes since 2026-12-04 15:22:13 UTC.

## Now

- **13,601 advisories in limbo** (−1 since the last report: 48 newly published, 17 older ones found for the first time, 66 left limbo): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 8,217 with no CVE anywhere · 550 citing a CVE that's still only reserved · 1,788 with a CVE from another CNA they don't cite
  - severity: 1,152 critical, 5,247 high, 5,815 medium, 1,387 low · median wait so far 54.0 days
- **17,473 more are likely permanent** (+15 since the last report: 9 newly published, 6 older ones found for the first time, 0 left limbo): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **48 newly published** advisories entered limbo.
- 17 older advisories were found for the first time (12 in newly watched repos).
- **Left limbo** (likely permanent included): 66 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 67 advisories in all in this period, from any repository.
- **CVE changes:** 138 (6 reserved CVEs published, 101 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-8rvc-c42h-gjmq](https://github.com/LFDT-Lockness/cggmp21/security/advisories/GHSA-8rvc-c42h-gjmq) | `rust:cggmp21, rust:cggmp24` | critical | no CVE anywhere | 1 | `0.7.0, 0.6.4` |
| [GHSA-4rfx-jcfc-7v4p](https://github.com/LFDT-Lockness/cggmp21/security/advisories/GHSA-4rfx-jcfc-7v4p) | `rust:cggmp24` | critical | no CVE anywhere | 1 | `0.7.0` |
| [GHSA-xg96-vg5r-gpm6](https://github.com/amannn/next-intl/security/advisories/GHSA-xg96-vg5r-gpm6) | `npm:next-intl` | high | no CVE anywhere | 1 | `4.16.3` |
| [GHSA-86mw-88ch-pchv](https://github.com/muxinc/next-video/security/advisories/GHSA-86mw-88ch-pchv) | `npm:next-video` | high | CVE published, cited (`CVE-2026-142200`) | 1 | `2.9.0` |
| [GHSA-qp6v-cp4h-xg9f](https://github.com/absinthe-graphql/absinthe/security/advisories/GHSA-qp6v-cp4h-xg9f) | `erlang:absinthe` | high | no CVE anywhere | 1 | `1.13.0` |
| [GHSA-6h2g-hhc7-8p7r](https://github.com/mongodb/mongo-spark/security/advisories/GHSA-6h2g-hhc7-8p7r) | `maven:org.mongodb.spark:mongo-spark-connector` | high | CVE published, cited (`CVE-2026-144282`) | 1 | `11.2.0` |
| [GHSA-mx8m-qwmr-784p](https://github.com/premailer/premailer/security/advisories/GHSA-mx8m-qwmr-784p) | `rubygems:premailer` | high | no CVE anywhere | 1 | `1.34.0` |
| [GHSA-27jj-799j-9253](https://github.com/web-auth/webauthn-framework/security/advisories/GHSA-27jj-799j-9253) | `composer:web-auth/webauthn-framework, composer:web-auth/w…` | high | no CVE anywhere | 0 | `5.3.18` |
| [GHSA-w88p-9hcw-qvm5](https://github.com/pavlo-v-chernykh/keystore-go/security/advisories/GHSA-w88p-9hcw-qvm5) | `go:github.com/pavlo-v-chernykh/keystore-go/v4` | high | no CVE anywhere | 0 | `4.5.1` |
| [GHSA-xhjr-ffj4-gq7m](https://github.com/IBM/audit-ci/security/advisories/GHSA-xhjr-ffj4-gq7m) | `npm:audit-ci` | high | no CVE anywhere | 0 | `1.7.1, 2.5.2, 3.2.1, 4.2.1, 5.1.3, 6.6.2` |
| [GHSA-x27v-4rm5-89m6](https://github.com/Eugeny/russh/security/advisories/GHSA-x27v-4rm5-89m6) | `rust:russh` | high | no CVE anywhere | 0 | `0.66.0` |
| [GHSA-h6vp-4qr8-gvh5](https://github.com/decaporg/decap-cms/security/advisories/GHSA-h6vp-4qr8-gvh5) | `npm:decap-cms, npm:decap-cms-app, npm:decap-cms-lib-auth` | medium | CVE published by another CNA, not cited (`CVE-2026-145159`) | 1 | `3.5.0, 3.19.0` |
| [GHSA-8xj9-697w-gg46](https://github.com/amannn/next-intl/security/advisories/GHSA-8xj9-697w-gg46) | `npm:next-intl` | medium | no CVE anywhere | 1 | `4.16.3` |
| [GHSA-7xw8-3j9f-x635](https://github.com/amannn/next-intl/security/advisories/GHSA-7xw8-3j9f-x635) | `npm:next-intl` | medium | no CVE anywhere | 1 | `4.16.3` |
| [GHSA-wwc5-pjwh-8r8x](https://github.com/amannn/next-intl/security/advisories/GHSA-wwc5-pjwh-8r8x) | `npm:next-intl` | medium | no CVE anywhere | 1 | `4.16.3` |
| [GHSA-fjhj-hvgg-j937](https://github.com/open-telemetry/opentelemetry-go/security/advisories/GHSA-fjhj-hvgg-j937) | `go:go.opentelemetry.io/otel/exporters/otlp/internal/retry…` | medium | no CVE anywhere | 1 | `1.48.0, 0.24.0` |
| [GHSA-49pp-h3pg-v763](https://github.com/open-telemetry/opentelemetry-go/security/advisories/GHSA-49pp-h3pg-v763) | `go:go.opentelemetry.io/otel/exporters/otlp/otlplog/otlplo…` | medium | no CVE anywhere | 1 | `1.48.0, 0.24.0` |
| [GHSA-g3pw-h497-xqr9](https://github.com/open-telemetry/opentelemetry-go/security/advisories/GHSA-g3pw-h497-xqr9) | `go:go.opentelemetry.io/otel/exporters/otlp/otlplog/otlplo…` | medium | no CVE anywhere | 1 | `–` |
| [GHSA-7g2r-89h5-5qj2](https://github.com/djunekz/termux-sync/security/advisories/GHSA-7g2r-89h5-5qj2) | `pip:termux-sync` | medium | no CVE anywhere | 1 | `1.3.10` |
| [GHSA-crjm-8q87-52pp](https://github.com/regclient/regclient/security/advisories/GHSA-crjm-8q87-52pp) | `go:github.com/regclient/regclient` | medium | no CVE anywhere | 1 | `0.12.0` |
| [GHSA-3m9m-888v-4275](https://github.com/web-auth/webauthn-framework/security/advisories/GHSA-3m9m-888v-4275) | `composer:web-auth/webauthn-framework, composer:web-auth/w…` | medium | no CVE anywhere | 0 | `5.3.18` |
| [GHSA-xj53-6vp8-fg9v](https://github.com/web-auth/webauthn-framework/security/advisories/GHSA-xj53-6vp8-fg9v) | `composer:web-auth/webauthn-framework, composer:web-auth/w…` | medium | no CVE anywhere | 0 | `5.3.18` |
| [GHSA-r3vq-3m7g-cww5](https://github.com/coder/coder/security/advisories/GHSA-r3vq-3m7g-cww5) | `go:github.com/coder/coder/v2` | medium | no CVE anywhere | 0 | `2.36.4, 2.35.7, 2.34.9` |
| [GHSA-jqw7-rprw-3x24](https://github.com/PHPMailer/PHPMailer/security/advisories/GHSA-jqw7-rprw-3x24) | `composer:phpmailer/phpmailer` | medium | no CVE anywhere | 0 | `7.4.0` |
| [GHSA-6p6c-7gc2-3mpg](https://github.com/PHPMailer/PHPMailer/security/advisories/GHSA-6p6c-7gc2-3mpg) | `composer:phpmailer` | medium | no CVE anywhere | 0 | `7.4.0` |

…and 23 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-h5xx-m7vj-5vg2](https://github.com/simukappu/activity_notification/security/advisories/GHSA-h5xx-m7vj-5vg2) | CVE-2026-77432 RESERVED -> PUBLISHED |
| [GHSA-2mxx-58qc-p466](https://github.com/containers/crun/security/advisories/GHSA-2mxx-58qc-p466) | CVE-2026-115520 RESERVED -> PUBLISHED |
| [GHSA-h548-cr7v-4v97](https://github.com/openeudi/openid4vp/security/advisories/GHSA-h548-cr7v-4v97) | CVE-2026-77456 RESERVED -> PUBLISHED |
| [GHSA-f9xh-7rcj-jc8j](https://github.com/NeoRazorX/facturascripts/security/advisories/GHSA-f9xh-7rcj-jc8j) | CVE-2026-77530 RESERVED -> PUBLISHED |
| [GHSA-jj7h-4c3m-j6wf](https://github.com/containers/crun/security/advisories/GHSA-jj7h-4c3m-j6wf) | CVE-2026-115521 RESERVED -> PUBLISHED |
| [GHSA-x9r7-ccmp-fq5p](https://github.com/NeoRazorX/facturascripts/security/advisories/GHSA-x9r7-ccmp-fq5p) | CVE-2026-77529 RESERVED -> PUBLISHED |
| [GHSA-cxjx-4v5m-2vfx](https://github.com/jeecgboot/JeecgBoot/security/advisories/GHSA-cxjx-4v5m-2vfx) | cites CVE-2026-144417 (was none) |
| [GHSA-vhxj-2424-338h](https://github.com/EmbySupport/Emby.Security/security/advisories/GHSA-vhxj-2424-338h) | cites CVE-2026-144410 (was none) |
| [GHSA-x9x8-xcv7-5x5g](https://github.com/djunekz/termux-sync/security/advisories/GHSA-x9x8-xcv7-5x5g) | cites CVE-2026-141553 (was none) |
| [GHSA-9426-q567-pc36](https://github.com/MervinPraison/PraisonAI/security/advisories/GHSA-9426-q567-pc36) | new CVE from another CNA: CVE-2026-145055 |
| [GHSA-9wm7-g9h5-92xq](https://github.com/WWBN/AVideo/security/advisories/GHSA-9wm7-g9h5-92xq) | new CVE from another CNA: CVE-2026-145051 |
| [GHSA-fqv4-9pm4-v2q2](https://github.com/getgrav/grav/security/advisories/GHSA-fqv4-9pm4-v2q2) | new CVE from another CNA: CVE-2026-145025 |
| [GHSA-p26w-9mq2-6cf7](https://github.com/WWBN/AVideo/security/advisories/GHSA-p26w-9mq2-6cf7) | new CVE from another CNA: CVE-2026-145040 |
| [GHSA-vjx3-h5hv-9fm4](https://github.com/siyuan-note/siyuan/security/advisories/GHSA-vjx3-h5hv-9fm4) | new CVE from another CNA: CVE-2026-145039 |
| [GHSA-3g6h-r5qx-f6hq](https://github.com/quinn-rs/quinn/security/advisories/GHSA-3g6h-r5qx-f6hq) | new CVE from another CNA: CVE-2026-145176 |
| [GHSA-42h4-gpjh-8xhf](https://github.com/fb55/domutils/security/advisories/GHSA-42h4-gpjh-8xhf) | new CVE from another CNA: CVE-2026-145165 |
| [GHSA-48v6-cj87-4phg](https://github.com/grokability/snipe-it/security/advisories/GHSA-48v6-cj87-4phg) | new CVE from another CNA: CVE-2026-145088 |
| [GHSA-62qw-cq6m-mrh6](https://github.com/siyuan-note/siyuan/security/advisories/GHSA-62qw-cq6m-mrh6) | new CVE from another CNA: CVE-2026-145078 |
| [GHSA-67qx-9g9r-35qr](https://github.com/fb55/domutils/security/advisories/GHSA-67qx-9g9r-35qr) | new CVE from another CNA: CVE-2026-145164 |
| [GHSA-6m8p-37cv-c4f5](https://github.com/requarks/wiki/security/advisories/GHSA-6m8p-37cv-c4f5) | new CVE from another CNA: CVE-2026-145189 |
| [GHSA-6pp4-4cxf-xf88](https://github.com/quinn-rs/quinn/security/advisories/GHSA-6pp4-4cxf-xf88) | new CVE from another CNA: CVE-2026-145181 |
| [GHSA-6wgf-c23j-fj2v](https://github.com/langchain4j/langchain4j/security/advisories/GHSA-6wgf-c23j-fj2v) | new CVE from another CNA: CVE-2026-145153 |
| [GHSA-78xr-q649-34c6](https://github.com/siyuan-note/siyuan/security/advisories/GHSA-78xr-q649-34c6) | new CVE from another CNA: CVE-2026-145038 |
| [GHSA-7ww7-53q2-wrwx](https://github.com/checkpoint-restore/criu/security/advisories/GHSA-7ww7-53q2-wrwx) | new CVE from another CNA: CVE-2026-115520 |
| [GHSA-8qxv-5f2c-452c](https://github.com/ZcashFoundation/zebra/security/advisories/GHSA-8qxv-5f2c-452c) | new CVE from another CNA: CVE-2026-145081 |

…and 113 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-7c3w-m9qh-j2vj](https://github.com/haraldk/TwelveMonkeys/security/advisories/GHSA-7c3w-m9qh-j2vj) | `maven:com.twelvemonkeys.imageio:imageio-psd / imageio-tga…` | high | CVE reserved (RBP) (`CVE-2026-77429`) | 89 | `3.14.0` |
| [GHSA-9fq7-9w8p-c3qh](https://github.com/froxlor/froxlor/security/advisories/GHSA-9fq7-9w8p-c3qh) | `composer:froxlor/froxlor` | high | CVE published, cited (`CVE-2026-100709`) | 89 | `2.3.12` |
| [GHSA-79gx-h528-j9xf](https://github.com/froxlor/froxlor/security/advisories/GHSA-79gx-h528-j9xf) | `composer:froxlor/froxlor` | medium | CVE published by another CNA, not cited (`CVE-2026-100710`) | 89 | `2.3.12` |
| [GHSA-57wv-g7m3-hmff](https://github.com/froxlor/froxlor/security/advisories/GHSA-57wv-g7m3-hmff) | `composer:froxlor/froxlor` | medium | CVE published by another CNA, not cited (`CVE-2026-100711`) | 89 | `2.3.12` |
| [GHSA-w582-7wqv-62mm](https://github.com/froxlor/froxlor/security/advisories/GHSA-w582-7wqv-62mm) | `composer:froxlor/froxlor` | medium | CVE published by another CNA, not cited (`CVE-2026-100712`) | 89 | `2.3.12` |

631 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,492 repositories; 68,492 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 8,273 checked in the last 24 hours; 38,293 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
