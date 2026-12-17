# Limbo Tracker daily report — 2026-12-17

Generated 2026-12-17 06:42:12 UTC; changes since 2026-12-16 06:38:22 UTC.

## Now

- **16,606 advisories in limbo** (+537 since the last report: 531 newly published, 10 older ones found for the first time, 4 left limbo): published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub's reviewed database or OSV.
  - 10,360 with no CVE anywhere · 496 citing a CVE that's still only reserved · 2,288 with a CVE from another CNA they don't cite
  - severity: 1,309 critical, 6,207 high, 7,334 medium, 1,756 low · median wait so far 51.7 days
- **19,061 more are likely permanent** (+105 since the last report: 96 newly published, 8 older ones found for the first time, 0 left limbo, +1 other changes): in ecosystems GitHub doesn't review, so GitHub-based scanners will probably never see them.

## Since the last report

- **531 newly published** advisories entered limbo.
- 10 older advisories were found for the first time (5 in newly watched repos).
- **Left limbo** (likely permanent included): 4 reviewed by GitHub, 0 found to duplicate a reviewed advisory, 0 withdrawn or unpublished. GitHub reviewed 5 advisories in all in this period, from any repository.
- **CVE changes:** 66 (6 reserved CVEs published, 30 new CVEs from other CNAs).

## Newly published, in limbo

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-q7gp-76m9-8cc5](https://github.com/paoloricciuti/tmcp/security/advisories/GHSA-q7gp-76m9-8cc5) | `npm:@tmcp/session-manager-postgres` | critical | no CVE anywhere | 1 | `0.4.1` |
| [GHSA-jpjv-f23j-hwj6](https://github.com/froxlor/froxlor/security/advisories/GHSA-jpjv-f23j-hwj6) | `composer:froxlor/froxlor` | critical | no CVE anywhere | 0 | `2.3.18` |
| [GHSA-2gcx-4v3c-p5jr](https://github.com/symfony/symfony/security/advisories/GHSA-2gcx-4v3c-p5jr) | `composer:symfony/psr-http-message-bridge, composer:symfon…` | critical | CVE published, cited (`CVE-2026-149647`) | 0 | `6.4.53, 7.4.27, 8.1.15, 8.2.2` |
| [GHSA-vxg7-462q-gvgp](https://github.com/ultravioletrs/cocos/security/advisories/GHSA-vxg7-462q-gvgp) | `go:github.com/ultravioletrs/cocos` | critical | no CVE anywhere | 0 | `–` |
| [GHSA-4pv9-5g97-574p](https://github.com/opennextjs/opennextjs-aws/security/advisories/GHSA-4pv9-5g97-574p) | `npm:@opennextjs/aws, npm:@opennextjs/cloudflare` | critical | no CVE anywhere | 0 | `4.3.1, 1.21.1` |
| [GHSA-8vcf-qp96-h3cw](https://github.com/Agenta-AI/agenta/security/advisories/GHSA-8vcf-qp96-h3cw) | `pip:agenta` | critical | no CVE anywhere | 0 | `0.133.2` |
| [GHSA-w34m-8gg7-9x45](https://github.com/DSpace/DSpace/security/advisories/GHSA-w34m-8gg7-9x45) | `maven:org.dspace:dspace-api` | critical | no CVE anywhere | 0 | `8.6, 9.5, 10.2` |
| [GHSA-6768-3pw8-r3vg](https://github.com/Agenta-AI/agenta/security/advisories/GHSA-6768-3pw8-r3vg) | `pip:agenta` | critical | no CVE anywhere | 0 | `0.133.4` |
| [GHSA-jv3x-2v29-p33q](https://github.com/quarkusio/quarkus/security/advisories/GHSA-jv3x-2v29-p33q) | `maven:io.quarkus:quarkus-vertx-http` | critical | CVE published, cited (`CVE-2026-121840`) | 0 | `3.33.5.1, 3.40.2.1, 4.0.2.1` |
| [GHSA-8hqf-g6p3-2h2f](https://github.com/quarkusio/quarkus/security/advisories/GHSA-8hqf-g6p3-2h2f) | `maven:io.quarkus:quarkus-keycloak-authorization, maven:io…` | critical | CVE published, cited (`CVE-2026-121844`) | 0 | `3.33.5.1, 3.40.2.1, 4.0.2.1` |
| [GHSA-92g6-c654-q8xx](https://github.com/paoloricciuti/tmcp/security/advisories/GHSA-92g6-c654-q8xx) | `npm:@tmcp/transport-http, npm:@tmcp/transport-sse` | high | no CVE anywhere | 1 | `0.9.3, 0.6.3` |
| [GHSA-5c2q-v5mr-xv2r](https://github.com/C2FO/fast-csv/security/advisories/GHSA-5c2q-v5mr-xv2r) | `npm:@fast-csv/parse, npm:fast-csv` | high | CVE published by another CNA, not cited (`CVE-2026-154347`) | 1 | `5.0.9, 6.0.0` |
| [GHSA-9vrr-mv4r-2xhg](https://github.com/certbot/josepy/security/advisories/GHSA-9vrr-mv4r-2xhg) | `pip:josepy` | high | no CVE anywhere | 1 | `–` |
| [GHSA-8x3q-h44v-5jrc](https://github.com/certbot/josepy/security/advisories/GHSA-8x3q-h44v-5jrc) | `pip:josepy` | high | no CVE anywhere | 1 | `2.4.0` |
| [GHSA-4f2j-f7g9-g3gf](https://github.com/vercel/next.js/security/advisories/GHSA-4f2j-f7g9-g3gf) | `npm:next` | high | CVE reserved (RBP) (`CVE-2026-154798`) | 1 | `16.5.2, 15.5.31` |
| [GHSA-rq6j-fh97-5944](https://github.com/vercel/next.js/security/advisories/GHSA-rq6j-fh97-5944) | `npm:next` | high | no CVE anywhere | 1 | `16.5.2, 15.5.31` |
| [GHSA-88fg-wmqf-r2vf](https://github.com/vercel/next.js/security/advisories/GHSA-88fg-wmqf-r2vf) | `npm:next` | high | CVE reserved (RBP) (`CVE-2026-154801`) | 1 | `16.5.2, 15.5.31` |
| [GHSA-8887-pcm3-cj28](https://github.com/vercel/next.js/security/advisories/GHSA-8887-pcm3-cj28) | `npm:next` | high | CVE reserved (RBP) (`CVE-2026-154800`) | 1 | `15.5.31, 16.5.2` |
| [GHSA-7v27-pfr2-q832](https://github.com/vercel/next.js/security/advisories/GHSA-7v27-pfr2-q832) | `npm:next` | high | CVE reserved (RBP) (`CVE-2026-154799`) | 1 | `16.5.2, 15.5.31` |
| [GHSA-5577-x5fw-pp55](https://github.com/benoitc/hackney/security/advisories/GHSA-5577-x5fw-pp55) | `erlang:hackney` | high | no CVE anywhere | 1 | `4.14.0` |
| [GHSA-f5qv-63gm-wmv5](https://github.com/lextudio/pysnmp/security/advisories/GHSA-f5qv-63gm-wmv5) | `pip:pysnmp` | high | no CVE anywhere | 1 | `–` |
| [GHSA-hmq4-m966-m29x](https://github.com/lextudio/pysnmp/security/advisories/GHSA-hmq4-m966-m29x) | `pip:pysnmp` | high | no CVE anywhere | 1 | `–` |
| [GHSA-78ff-92mv-3xx8](https://github.com/msgbyte/tianji/security/advisories/GHSA-78ff-92mv-3xx8) | `npm:tianji` | high | no CVE anywhere | 1 | `2.2.4` |
| [GHSA-9cgg-vxc7-rc7m](https://github.com/msgbyte/tianji/security/advisories/GHSA-9cgg-vxc7-rc7m) | `npm:tianji` | high | no CVE anywhere | 1 | `2.2.0` |
| [GHSA-qw79-h5j4-426c](https://github.com/msgbyte/tianji/security/advisories/GHSA-qw79-h5j4-426c) | `npm:tianji` | high | no CVE anywhere | 1 | `2.2.0` |

…and 506 more: [the tracker](https://limbo.watch/tracker/) lists them all, newest first.

## CVE changes

| Advisory | Change |
|---|---|
| [GHSA-7cp4-9h55-9589](https://github.com/grpc/grpc/security/advisories/GHSA-7cp4-9h55-9589) | CVE-2026-149818 RESERVED -> PUBLISHED |
| [GHSA-369j-c5w2-48m4](https://github.com/ChurchCRM/CRM/security/advisories/GHSA-369j-c5w2-48m4) | CVE-2026-94469 RESERVED -> PUBLISHED |
| [GHSA-5g9h-6xrp-gpqq](https://github.com/ChurchCRM/CRM/security/advisories/GHSA-5g9h-6xrp-gpqq) | CVE-2026-94468 RESERVED -> PUBLISHED |
| [GHSA-jmq9-v75g-63vr](https://github.com/ChurchCRM/CRM/security/advisories/GHSA-jmq9-v75g-63vr) | CVE-2026-94464 RESERVED -> PUBLISHED |
| [GHSA-mrr9-jxqx-xv62](https://github.com/ChurchCRM/CRM/security/advisories/GHSA-mrr9-jxqx-xv62) | CVE-2026-94467 RESERVED -> PUBLISHED |
| [GHSA-mj42-55pj-7cvp](https://github.com/kubernetes-client/javascript/security/advisories/GHSA-mj42-55pj-7cvp) | CVE-2026-153332 RESERVED -> PUBLISHED |
| [GHSA-3fwm-h59w-j268](https://github.com/hedgedoc/hedgedoc/security/advisories/GHSA-3fwm-h59w-j268) | cites CVE-2026-154794 (was none) |
| [GHSA-6rrh-crf8-pfvx](https://github.com/anomalyco/opencode/security/advisories/GHSA-6rrh-crf8-pfvx) | cites CVE-2026-154438 (was none) |
| [GHSA-cmj4-5g24-pp37](https://github.com/deeplook/svglib/security/advisories/GHSA-cmj4-5g24-pp37) | cites CVE-2026-137952 (was none) |
| [GHSA-crff-57pm-j5ph](https://github.com/n8n-io/n8n/security/advisories/GHSA-crff-57pm-j5ph) | cites CVE-2026-154447 (was none) |
| [GHSA-p37c-pm9p-7vm5](https://github.com/shopware/shopware/security/advisories/GHSA-p37c-pm9p-7vm5) | cites CVE-2026-149355 (was none) |
| [GHSA-r326-2hff-vh8g](https://github.com/Significant-Gravitas/AutoGPT/security/advisories/GHSA-r326-2hff-vh8g) | cites CVE-2026-154636 (was none) |
| [GHSA-v39w-3j4r-c33g](https://github.com/Significant-Gravitas/AutoGPT/security/advisories/GHSA-v39w-3j4r-c33g) | cites CVE-2026-154658 (was none) |
| [GHSA-xj5j-369c-p3mr](https://github.com/LadybirdBrowser/ladybird/security/advisories/GHSA-xj5j-369c-p3mr) | cites CVE-2025-15261 (was CVE-2025-15104) |
| [GHSA-3jgj-pgcx-f7g2](https://github.com/n8n-io/n8n/security/advisories/GHSA-3jgj-pgcx-f7g2) | cites CVE-2026-154448 (was none) |
| [GHSA-3vvh-g22g-jq6r](https://github.com/open-webui/open-webui/security/advisories/GHSA-3vvh-g22g-jq6r) | cites CVE-2026-154676 (was none) |
| [GHSA-5p7c-hggf-c748](https://github.com/containerd/containerd/security/advisories/GHSA-5p7c-hggf-c748) | cites CVE-2026-154488 (was none) |
| [GHSA-8647-2jxj-p2rc](https://github.com/containerd/containerd/security/advisories/GHSA-8647-2jxj-p2rc) | cites CVE-2026-154490 (was none) |
| [GHSA-g7j2-3x5v-7x7v](https://github.com/Significant-Gravitas/AutoGPT/security/advisories/GHSA-g7j2-3x5v-7x7v) | cites CVE-2026-154469 (was none) |
| [GHSA-hc94-p972-ch66](https://github.com/containerd/containerd/security/advisories/GHSA-hc94-p972-ch66) | cites CVE-2026-154489 (was none) |
| [GHSA-hgrm-32rp-xj83](https://github.com/n8n-io/n8n/security/advisories/GHSA-hgrm-32rp-xj83) | cites CVE-2026-154449 (was none) |
| [GHSA-p3cc-p7wp-f2x7](https://github.com/n8n-io/n8n/security/advisories/GHSA-p3cc-p7wp-f2x7) | cites CVE-2026-154440 (was none) |
| [GHSA-px96-3j32-c68c](https://github.com/Significant-Gravitas/AutoGPT/security/advisories/GHSA-px96-3j32-c68c) | cites CVE-2026-154634 (was none) |
| [GHSA-qrmh-27g7-9cp2](https://github.com/Significant-Gravitas/AutoGPT/security/advisories/GHSA-qrmh-27g7-9cp2) | cites CVE-2026-154450 (was none) |
| [GHSA-r833-g67j-55gc](https://github.com/Significant-Gravitas/AutoGPT/security/advisories/GHSA-r833-g67j-55gc) | cites CVE-2026-154637 (was none) |

…and 41 more.

## Longest waiting, published in the last 90 days

| Advisory | Package | Severity | CVE | Days | Fixed in |
|---|---|---|---|---:|---|
| [GHSA-xrwj-22cq-6mh4](https://github.com/alfio-event/alf.io/security/advisories/GHSA-xrwj-22cq-6mh4) | `alfio-event/alf.io` | medium | CVE reserved (RBP) (`CVE-2026-70661`) | 89 | `2.0-M5-2609` |
| [GHSA-6fwc-8jjg-gpfj](https://github.com/alfio-event/alf.io/security/advisories/GHSA-6fwc-8jjg-gpfj) | `alfio-event/alf.io` | medium | CVE reserved (RBP) (`CVE-2026-70662`) | 89 | `2.0-M5-2609` |
| [GHSA-q9cv-m3xw-38wc](https://github.com/alfio-event/alf.io/security/advisories/GHSA-q9cv-m3xw-38wc) | `alfio-event/alf.io` | medium | no CVE anywhere | 89 | `2.0-M5-2609` |
| [GHSA-35g5-xx5q-4mvr](https://github.com/alfio-event/alf.io/security/advisories/GHSA-35g5-xx5q-4mvr) | `alfio-event/alf.io` | high | CVE reserved (RBP) (`CVE-2026-70663`) | 89 | `2.0-M5-2609` |
| [GHSA-q65w-j2vp-47c4](https://github.com/argoproj/argo-workflows/security/advisories/GHSA-q65w-j2vp-47c4) | `go:github.com/argoproj/argo-workflows/v4` | high | CVE published by another CNA, not cited (`CVE-2026-93991`) | 89 | `4.1.4` |

655 advisories in limbo have waited more than a year.

## Coverage

Watchlist 68,834 repositories; 68,834 up to date on their schedule (daily for repos with an advisory in limbo, every 3 days for other repos with advisories, every 30 days and after each release for the rest); 6,456 checked in the last 24 hours; 38,546 reviewed advisories known. Every number is a floor: the tracker only sees repositories on its watchlist. Version ranges are as entered by maintainers and unreviewed.

_Advisory metadata from published GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0); CVE state from CVE Services; OSV.dev; NVD API (this product uses the NVD API but is not endorsed or certified by the NVD). Compiled by Limbowatch (https://limbo.watch), CC BY 4.0._
