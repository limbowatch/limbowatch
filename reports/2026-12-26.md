# Limbo Tracker daily report — 2026-12-26

Generated 2026-12-26 06:28:56 UTC; changes since 2026-12-25 06:27:38 UTC.

## Now

- **18,761 advisories in limbo** (+167 since the last report: 133 newly published, 36 older ones found for the first time, 0 left limbo, 1 moved in from likely permanent, 3 moved to likely permanent): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 12,071 with no CVE anywhere · 558 citing a CVE that's still only reserved · 2,250 with a CVE from another CNA they don't cite
  - severity: 1,419 critical, 6,874 high, 8,378 medium, 2,090 low · median wait so far 51.9 days
- **20,257 more are likely permanent** (+54 since the last report: 50 newly published, 2 older ones found for the first time, 0 left limbo, 3 moved in from the in-limbo count, 1 moved to the in-limbo count): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **133 newly published** advisories entered limbo.
- 36 older advisories were found for the first time (36 in newly watched repos).
- **Left limbo** (likely permanent included): 0 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. **GitHub reviewed no advisories at all in this period.**
- **CVE changes:** 64 (1 reserved CVEs published, 19 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-3pp9-6qw2-2mp3](https://github.com/SocialConnect/auth/security/advisories/GHSA-3pp9-6qw2-2mp3) | `composer:socialconnect/auth, composer:socialconnect/openid` | critical | no CVE anywhere | 1 | `3.6.3` |
| [GHSA-ppcf-545x-q33p](https://github.com/vrana/adminer/security/advisories/GHSA-ppcf-545x-q33p) | `composer:vrana/adminer` | critical | no CVE anywhere | 0 | `6.3.4` |
| [GHSA-vfcx-f6wq-39wr](https://github.com/Kunstmaan/KunstmaanBundlesCMS/security/advisories/GHSA-vfcx-f6wq-39wr) | `composer:kunstmaan/admin-bundle, composer:kunstmaan/bundl…` | critical | no CVE anywhere | 0 | `7.3.3` |
| [GHSA-q66x-x45g-6mr8](https://github.com/parse-community/parse-server/security/advisories/GHSA-q66x-x45g-6mr8) | `npm:parse-server` | critical | no CVE anywhere | 0 | `9.13.0-alpha.9` |
| [GHSA-hpxj-cq36-h85j](https://github.com/ronf/asyncssh/security/advisories/GHSA-hpxj-cq36-h85j) | `pip:asyncssh` | critical | no CVE anywhere | 0 | `2.25.0` |
| [GHSA-6xvq-38v9-wmg2](https://github.com/cloudinary/cloudinary_npm/security/advisories/GHSA-6xvq-38v9-wmg2) | `npm:cloudinary` | high | no CVE anywhere | 1 | `2.12.1, 1.41.4` |
| [GHSA-hqhq-4vwm-fc8c](https://github.com/node-cron/node-cron/security/advisories/GHSA-hqhq-4vwm-fc8c) | `npm:node-cron` | high | no CVE anywhere | 1 | `4.6.1` |
| [GHSA-x2qr-f49m-x39g](https://github.com/kirschbaum-development/eloquent-power-joins/security/advisories/GHSA-x2qr-f49m-x39g) | `composer:kirschbaum-development/eloquent-power-joins` | high | no CVE anywhere | 1 | `3.5.9, 4.4.1` |
| [GHSA-7vf4-wqwc-5jfr](https://github.com/moq-dev/web-transport/security/advisories/GHSA-7vf4-wqwc-5jfr) | `npm:@moq/web-transport, rust:web-transport-proto` | high | no CVE anywhere | 1 | `0.7.1, 0.2.1` |
| [GHSA-hcrp-v927-8h8v](https://github.com/tomas/needle/security/advisories/GHSA-hcrp-v927-8h8v) | `npm:needle` | high | no CVE anywhere | 1 | `4.0.0` |
| [GHSA-6h6v-wwpx-f4wr](https://github.com/tomas/needle/security/advisories/GHSA-6h6v-wwpx-f4wr) | `npm:needle` | high | no CVE anywhere | 1 | `3.5.2` |
| [GHSA-9jqc-mfr7-47f3](https://github.com/msgpack/msgpack-ruby/security/advisories/GHSA-9jqc-mfr7-47f3) | `rubygems:msgpack` | high | no CVE anywhere | 1 | `1.8.8` |
| [GHSA-j4xr-cvcj-3vcf](https://github.com/cycle/database/security/advisories/GHSA-j4xr-cvcj-3vcf) | `composer:cycle/database` | high | no CVE anywhere | 0 | `2.24.2` |
| [GHSA-f992-pxwm-gwc9](https://github.com/tus/tus-node-server/security/advisories/GHSA-f992-pxwm-gwc9) | `npm:@tus/server` | high | no CVE anywhere | 0 | `2.4.9` |
| [GHSA-jqc6-pq83-3j6j](https://github.com/gethelio/helio/security/advisories/GHSA-jqc6-pq83-3j6j) | `npm:@gethelio/proxy` | high | no CVE anywhere | 0 | `0.16.1` |
| [GHSA-hfx7-gpfj-c9mx](https://github.com/webauthn-open-source/fido2-lib/security/advisories/GHSA-hfx7-gpfj-c9mx) | `npm:fido2-lib` | high | no CVE anywhere | 0 | `4.0.3` |
| [GHSA-g58q-jvwr-x3pg](https://github.com/vrana/adminer/security/advisories/GHSA-g58q-jvwr-x3pg) | `composer:vrana/adminer` | high | no CVE anywhere | 0 | `6.3.4` |
| [GHSA-3h3w-vw6p-h36c](https://github.com/shopperlabs/shopper/security/advisories/GHSA-3h3w-vw6p-h36c) | `composer:shopper/framework` | high | no CVE anywhere | 0 | `2.12.4, 3.0.0-rc.10` |
| [GHSA-w457-hv69-hf9p](https://github.com/shopperlabs/shopper/security/advisories/GHSA-w457-hv69-hf9p) | `composer:shopper/framework` | high | no CVE anywhere | 0 | `2.12.4, 3.0.0-rc.10` |
| [GHSA-5j5x-m59j-xc85](https://github.com/shopperlabs/shopper/security/advisories/GHSA-5j5x-m59j-xc85) | `composer:shopper/framework` | high | no CVE anywhere | 0 | `2.12.4, 3.0.0-rc.10` |
| [GHSA-mq7c-x3cx-42r9](https://github.com/shopperlabs/shopper/security/advisories/GHSA-mq7c-x3cx-42r9) | `composer:shopper/framework` | high | no CVE anywhere | 0 | `2.12.4, 3.0.0-rc.10` |
| [GHSA-xw9m-cmxh-47jh](https://github.com/shopperlabs/shopper/security/advisories/GHSA-xw9m-cmxh-47jh) | `composer:shopper/framework` | high | no CVE anywhere | 0 | `2.12.4, 3.0.0-rc.10` |
| [GHSA-9p26-qrf9-5jr9](https://github.com/shopperlabs/shopper/security/advisories/GHSA-9p26-qrf9-5jr9) | `composer:shopper/framework` | high | no CVE anywhere | 0 | `2.12.4, 3.0.0-rc.10` |
| [GHSA-q574-887q-x32p](https://github.com/shopperlabs/shopper/security/advisories/GHSA-q574-887q-x32p) | `composer:shopper/framework` | high | no CVE anywhere | 0 | `2.12.4, 3.0.0-rc.10` |
| [GHSA-xg8m-r4qw-67p2](https://github.com/shopperlabs/shopper/security/advisories/GHSA-xg8m-r4qw-67p2) | `composer:shopper/framework` | high | no CVE anywhere | 0 | `2.12.4, 3.0.0-rc.10` |

…and 108 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-fcgw-hjjv-4rh6](https://github.com/django-import-export/django-import-export/security/advisories/GHSA-fcgw-hjjv-4rh6) | CVE-2026-111437 RESERVED -> PUBLISHED |
| [GHSA-pxcg-wp85-mcrg](https://github.com/hermetoproject/hermeto/security/advisories/GHSA-pxcg-wp85-mcrg) | cites CVE-2026-159011 (was none) |
| [GHSA-48v6-cj87-4phg](https://github.com/grokability/snipe-it/security/advisories/GHSA-48v6-cj87-4phg) | cites CVE-2026-145088 (was none) |
| [GHSA-5cw9-j8wx-56fv](https://github.com/grokability/snipe-it/security/advisories/GHSA-5cw9-j8wx-56fv) | cites CVE-2026-145637 (was none) |
| [GHSA-93vf-vcw9-7v4f](https://github.com/hacdias/webdav/security/advisories/GHSA-93vf-vcw9-7v4f) | cites CVE-2026-150516 (was none) |
| [GHSA-95f6-5jgv-qqhm](https://github.com/grokability/snipe-it/security/advisories/GHSA-95f6-5jgv-qqhm) | cites CVE-2026-145635 (was none) |
| [GHSA-chxv-mvjv-f92j](https://github.com/hacdias/webdav/security/advisories/GHSA-chxv-mvjv-f92j) | cites CVE-2026-150515 (was none) |
| [GHSA-f32g-98wf-c63c](https://github.com/grokability/snipe-it/security/advisories/GHSA-f32g-98wf-c63c) | cites CVE-2026-145620 (was none) |
| [GHSA-gc22-r333-8q45](https://github.com/grokability/snipe-it/security/advisories/GHSA-gc22-r333-8q45) | cites CVE-2026-145627 (was none) |
| [GHSA-jq33-7qhr-8w4x](https://github.com/grokability/snipe-it/security/advisories/GHSA-jq33-7qhr-8w4x) | cites CVE-2026-145617 (was none) |
| [GHSA-xwf8-rj39-5q7q](https://github.com/grokability/snipe-it/security/advisories/GHSA-xwf8-rj39-5q7q) | cites CVE-2026-145625 (was none) |
| [GHSA-3wf3-jcpq-265f](https://github.com/grokability/snipe-it/security/advisories/GHSA-3wf3-jcpq-265f) | cites CVE-2026-145646 (was none) |
| [GHSA-4p5q-926j-f3px](https://github.com/grokability/snipe-it/security/advisories/GHSA-4p5q-926j-f3px) | cites CVE-2026-145615 (was none) |
| [GHSA-4w39-76wv-g94r](https://github.com/grokability/snipe-it/security/advisories/GHSA-4w39-76wv-g94r) | cites CVE-2026-145641 (was none) |
| [GHSA-4w84-p2vc-qxp3](https://github.com/grokability/snipe-it/security/advisories/GHSA-4w84-p2vc-qxp3) | cites CVE-2026-145642 (was none) |
| [GHSA-579m-9gf4-28jp](https://github.com/grokability/snipe-it/security/advisories/GHSA-579m-9gf4-28jp) | cites CVE-2026-145619 (was none) |
| [GHSA-6hxf-hqrc-wfrp](https://github.com/grokability/snipe-it/security/advisories/GHSA-6hxf-hqrc-wfrp) | cites CVE-2026-145624 (was none) |
| [GHSA-8fw2-wh82-vv4h](https://github.com/ZoneMinder/zoneminder/security/advisories/GHSA-8fw2-wh82-vv4h) | cites CVE-2024-58386 (was none) |
| [GHSA-97h5-f5j2-6v99](https://github.com/grokability/snipe-it/security/advisories/GHSA-97h5-f5j2-6v99) | cites CVE-2026-145631 (was none) |
| [GHSA-cf5r-v839-wvv2](https://github.com/grokability/snipe-it/security/advisories/GHSA-cf5r-v839-wvv2) | cites CVE-2026-145644 (was none) |
| [GHSA-gf4p-cf75-89mc](https://github.com/grokability/snipe-it/security/advisories/GHSA-gf4p-cf75-89mc) | cites CVE-2026-145622 (was none) |
| [GHSA-ggx3-23mh-96xr](https://github.com/grokability/snipe-it/security/advisories/GHSA-ggx3-23mh-96xr) | cites CVE-2026-145638 (was none) |
| [GHSA-gm53-jmm4-3532](https://github.com/grokability/snipe-it/security/advisories/GHSA-gm53-jmm4-3532) | cites CVE-2026-145616 (was none) |
| [GHSA-h6vp-4qr8-gvh5](https://github.com/decaporg/decap-cms/security/advisories/GHSA-h6vp-4qr8-gvh5) | cites CVE-2026-145159 (was none) |
| [GHSA-h7rx-6hm5-2c2x](https://github.com/grokability/snipe-it/security/advisories/GHSA-h7rx-6hm5-2c2x) | cites CVE-2026-147648 (was none) |

…and 39 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-q9f8-5hc7-898f](https://github.com/fedify-dev/fedify/security/advisories/GHSA-q9f8-5hc7-898f) | `jsr:@fedify/fedify, npm:@fedify/fedify` | critical | CVE reserved (RBP) (`CVE-2026-96625`) | 89 | `2.0.28, 2.1.24, 2.2.13, 2.3.8` |
| [GHSA-f59r-8gcj-68f2](https://github.com/fedify-dev/fedify/security/advisories/GHSA-f59r-8gcj-68f2) | `jsr:@fedify/fedify, npm:@fedify/fedify` | medium | CVE reserved (RBP) (`CVE-2026-96624`) | 89 | `2.0.28, 2.1.24, 2.2.13, 2.3.8` |
| [GHSA-mc44-6cfg-2v6w](https://github.com/fedify-dev/fedify/security/advisories/GHSA-mc44-6cfg-2v6w) | `jsr:@fedify/fedify, npm:@fedify/fedify` | high | CVE reserved (RBP) (`CVE-2026-96623`) | 89 | `2.0.28, 2.1.24, 2.2.13, 2.3.8` |
| [GHSA-cgg4-g7rg-865f](https://github.com/LycheeOrg/Lychee/security/advisories/GHSA-cgg4-g7rg-865f) | `composer:lychee-org/lychee` | medium | no CVE anywhere | 89 | `> 7.8.5` |
| [GHSA-m9h3-925m-vvpp](https://github.com/LycheeOrg/Lychee/security/advisories/GHSA-m9h3-925m-vvpp) | `composer:lychee-org/lychee` | medium | no CVE anywhere | 89 | `> 7.8.5` |

661 advisories in limbo have waited more than a year.

## Coverage

Watchlist 69,852 repositories; 69,852 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 6,998 checked in the last 24 hours; 38,636 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
