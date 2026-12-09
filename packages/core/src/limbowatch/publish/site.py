"""Static site for limbo.watch, built from tracker state.

Pages: `/` (live count, the queue chart and what limbo is), `/tracker/` (every advisory, filterable), one page
per advisory in limbo at `/advisory/<GHSA>/`, `/feed/` (how to use the OSV feed), `/scan/`, `/methodology/`,
`/press/` (citable numbers, the chart as SVG, every advisory as CSV, contact), `/why/` and `/quality/`. Plus Atom
feeds of new advisories, `sitemap.xml` and `robots.txt`. Self-contained:
no third-party scripts, fonts or images, so the CSP can stay at 'self'. Factual metadata only
(FINDINGS F-059): no advisory titles, descriptions or credits.

Amber marks "in limbo" and nothing else (brand/README.md).
"""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import re
import statistics
from collections import defaultdict
from datetime import UTC, date, datetime, timedelta
from importlib.resources import files
from typing import Any
from urllib.parse import quote

from limbowatch.csvsafe import cell
from limbowatch.ecosystems import PackageName, info, package_name, reviewable
from limbowatch.models import AdvisoryPackage, CveLabel, Status
from limbowatch.publish import ATTRIBUTION, Item, check, days_since, eco_label, fixes_text
from limbowatch.publish.proof import Proof
from limbowatch.publish.quality import NAME, Problem, problems
from limbowatch.publish.showcase import Showcase
from limbowatch.versions import fixed_versions, no_fix, osv_ranges

REPO_URL = "https://github.com/limbowatch/limbowatch"
REPORT_URL = f"{REPO_URL}/tree/main/research/2026-10-state-of-the-gap"
CATALOG_URL = "https://gitlab.com/explore/catalog/limbowatch/limbowatch-component"
MARKETPLACE_URL = "https://github.com/marketplace/actions/limbowatch"  # limbowatch/limbowatch-action (F-127)
ISSUE_URL = f"{REPO_URL}/issues/1"
FINDINGS_URL = f"{REPO_URL}/blob/main/docs/FINDINGS.md"
POC_URL = "https://github.com/limbowatch/limbo-poc"  # the public proof repository (F-162)
POC_RUNS = f"{POC_URL}/actions/workflows/proof.yml"
BOD_2604 = "https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk"
# Advisories in limbo on well-known packages, checked one by one (F-157 to F-162); shown while they stay in limbo
EXAMPLES: list[dict[str, str]] = json.loads(files("limbowatch.publish").joinpath("examples.json").read_text())[
    "examples"
]
SITE = "https://limbo.watch"
# The press contact is an image (brand/make_contact.py), never text, so scrapers can't harvest it.
CONTACT_IMG = '<img class="email" src="/assets/contact.png" width="340" height="48" alt="Email address, shown as an image to keep spam away">'
QUEUE_UNIT = 40  # advisories per square in the queue chart
QUEUE_WEEKS = 52  # weekly columns; the last one holds everything older
LEFT_WINDOW = timedelta(days=30)
LIST_ROWS = 5
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
CVE_KEY = {
    CveLabel.NONE: "none",
    CveLabel.RESERVED: "rbp",
    CveLabel.PUBLISHED_CITED: "pub",
    CveLabel.PUBLISHED_UNCITED: "cna",
    CveLabel.OTHER: "other",
}
CVE_TEXT = {
    "none": "No CVE anywhere",
    "rbp": "CVE reserved (RBP)",
    "pub": "CVE published, cited",
    "cna": "CVE from another CNA",
    "other": "CVE in another state",
}
LEFT_TEXT = {
    "reviewed": "Reviewed by GitHub",
    "duplicate of a reviewed advisory": "Duplicate of a reviewed advisory",
    "withdrawn": "Withdrawn",
    "no longer published": "No longer published",
}

E = html.escape

# The design system (docs/redesign/DESIGN.md). Colours are tokens, one set per theme; every text colour meets WCAG AA
# (4.5:1) on every background token, which tests/test_site.py checks. The dark set also styles the home page's hero.
LIGHT = {
    "bg": "#F7F6F2", "surface": "#FCFCFB", "sunk": "#EFEDE6", "ink": "#0F1218", "ink2": "#4A4D55", "muted": "#646871",
    "soft": "#555861", "faint": "#646871", "line": "#E1E0D9", "line2": "#ECEBE5", "border": "#C9C7BD", "mark": "#B87400",
    "amber-text": "#8F5A00", "pill-bg": "#F6E7C8", "pill-ink": "#5E3B00", "code-bg": "#0F1218", "code-ink": "#F3F1EA",
    "btn-bg": "#0F1218", "btn-ink": "#F7F6F2", "btn-hover": "#2A303B",
}  # fmt: skip
DARK = {
    "bg": "#0F1218", "surface": "#161A22", "sunk": "#1B2029", "ink": "#F3F1EA", "ink2": "#C3C2B7", "muted": "#9A998F",
    "soft": "#A9A8A0", "faint": "#848994", "line": "#2A303B", "line2": "#232833", "border": "#3A404C", "mark": "#F4A62A",
    "amber-text": "#F4A62A", "pill-bg": "#3A2A0A", "pill-ink": "#F7C66B", "code-bg": "#0A0C10", "code-ink": "#F3F1EA",
    "btn-bg": "#F3F1EA", "btn-ink": "#0F1218", "btn-hover": "#FFFFFF",
}  # fmt: skip
TEXT_TOKENS = ("ink", "ink2", "muted", "soft", "faint", "amber-text")  # used for text: AA on bg, surface and sunk
# Type scale, radii and spacing. Display sizes (hero, page titles, big numbers) stay with their component.
SCALE = {
    "fs-xs": "13px", "fs-s": "14px", "fs-m": "15px", "fs-b": "16px", "fs-l": "18px", "fs-xl": "20px", "fs-2xl": "22px",
    "r-s": "8px", "r-m": "10px", "r-l": "14px", "r-pill": "999px",
    "sp-1": "8px", "sp-2": "16px", "sp-3": "24px", "sp-4": "32px", "sp-5": "48px", "sp-6": "64px", "sp-7": "88px",
}  # fmt: skip


def _tokens(t: dict[str, str]) -> str:
    return ";".join(f"--{k}:{v}" for k, v in t.items())


CSS = (
    f""":root{{color-scheme:light;{_tokens(LIGHT)};{_tokens(SCALE)};
--sans:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
--mono:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace}}
@media (prefers-color-scheme:dark){{:root:not([data-theme="light"]){{color-scheme:dark;{_tokens(DARK)}}}}}
:root[data-theme="dark"]{{color-scheme:dark;{_tokens(DARK)}}}
.hx{{color-scheme:dark;{_tokens(DARK)}}}
"""
    + """*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 var(--sans);font-variant-numeric:tabular-nums}
a{color:inherit}a:hover{color:var(--amber-text)}
.wrap{max-width:1200px;margin:0 auto;padding:0 24px}
.mono{font-family:var(--mono)}.muted{color:var(--muted)}.ink2{color:var(--ink2)}
.eyebrow{margin:0;font-size:var(--fs-s);color:var(--muted)}.small{font-size:var(--fs-s)}
.vh{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
:focus-visible{outline:2px solid var(--mark);outline-offset:2px}
/* header */
.top{border-bottom:1px solid var(--line)}
.bar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px 16px;padding-top:14px;padding-bottom:14px}
.brand{display:flex;align-items:center;gap:10px;text-decoration:none;font-size:var(--fs-l);font-weight:600;letter-spacing:-.01em}
.brand b{color:var(--amber-text);font-weight:600}.brand svg{flex:none}
nav.main{display:flex;flex-wrap:wrap;gap:0 24px;font-size:var(--fs-m)}
nav.main a{text-decoration:none;padding:10px 0;border-bottom:2px solid transparent}
nav.main a[aria-current]{font-weight:600;border-bottom-color:currentColor}
.menu,.ftoggle,.tabs .sm{display:none}
.learn{position:relative}.learn summary{list-style:none;cursor:pointer;padding:10px 0;border-bottom:2px solid transparent}
.learn summary::-webkit-details-marker{display:none}.learn summary:after{content:" ▾";font-size:var(--fs-xs)}
.learn.on summary{font-weight:600;border-bottom-color:currentColor}
.learn-menu{position:absolute;right:0;top:100%;z-index:30;min-width:230px;display:flex;flex-direction:column;padding:6px;background:var(--surface);border:1px solid var(--line);border-radius:var(--r-m);box-shadow:0 12px 32px rgba(0,0,0,.18)}
nav.main .learn-menu a{padding:9px 12px;border:0;border-radius:var(--r-s)}nav.main .learn-menu a:hover{background:var(--sunk)}
nav.main .learn-menu a[aria-current]{color:var(--amber-text)}
.ex{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px;margin-top:28px}
.exc{display:flex;flex-direction:column;gap:2px;padding:20px;background:var(--surface);border:1px solid var(--line);border-radius:var(--r-l);text-decoration:none}.exc:hover{border-color:var(--mark);color:inherit}
.exc .top2{display:flex;justify-content:space-between;align-items:flex-start;gap:12px}
.exc .pk{font:600 16px/1.3 var(--mono);overflow-wrap:anywhere}.exc .eco{font-size:var(--fs-xs);color:var(--muted);margin:2px 0 10px}
.sev{font:700 11px/1 var(--mono);letter-spacing:.04em;padding:5px 7px;border-radius:var(--r-s);border:1px solid var(--border);white-space:nowrap}
.sev.critical{background:var(--ink);color:var(--bg);border-color:var(--ink)}
.exc dl{margin:0}.exc dl div{display:flex;justify-content:space-between;gap:12px;padding:7px 0;border-top:1px solid var(--line2);font-size:var(--fs-s)}
.exc dt{color:var(--ink2)}.exc dd{margin:0;font-weight:600;text-align:right}.exc .go{margin-top:10px;font-size:var(--fs-s);color:var(--amber-text)}
.fixbar{margin:24px 0 0;padding:18px 20px;border:1px solid var(--mark);border-radius:var(--r-l);background:var(--surface)}
.fixbar p{margin:0}.fixbar strong{font-size:var(--fs-l)}
.fw{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px;margin-top:24px}
.fw>div{padding:20px;background:var(--surface);border:1px solid var(--line);border-radius:var(--r-l)}.fw h3{margin:0 0 8px;font-size:var(--fs-l)}
.fw blockquote{margin:0 0 10px;padding-left:12px;border-left:3px solid var(--mark);color:var(--ink2)}.fw p{margin:0 0 8px}
@media (max-width:900px){.ex,.fw{grid-template-columns:1fr}}
/* theme switch */
.bar-end{display:flex;align-items:center;gap:8px 24px}
.theme{display:inline-flex;align-items:center;justify-content:center;width:44px;height:44px;padding:0;border:0;border-radius:var(--r-m);background:none;color:inherit;cursor:pointer}
.theme[hidden]{display:none}.theme:hover{background:var(--sunk);color:var(--amber-text)}.theme svg{display:block}
.theme[data-t="dark"] .moon,.theme:not([data-t="dark"]) .sun{display:none}
.btn{display:inline-flex;align-items:center;min-height:48px;padding:0 22px;border-radius:var(--r-m);text-decoration:none;font-weight:600;font-size:var(--fs-b);border:1px solid transparent}
.btn.light{background:var(--btn-bg);color:var(--btn-ink)}.btn.light:hover{color:var(--btn-ink);background:var(--btn-hover)}
.btn.ghost{border-color:var(--border);color:var(--ink);font-weight:500}
.btn.solid{background:var(--btn-bg);color:var(--btn-ink);min-height:44px;font-size:var(--fs-m);padding:0 18px}.btn.solid:hover{color:var(--btn-ink)}
.btn.line{border-color:var(--border);min-height:44px;font-size:var(--fs-m);padding:0 18px}
/* coverage strip */
.strip{background:var(--sunk);border-bottom:1px solid var(--line)}
.strip .wrap{padding-top:16px;padding-bottom:16px;display:flex;flex-wrap:wrap;gap:8px 24px;align-items:center;font-size:var(--fs-s);color:var(--ink2)}
.strip strong{color:var(--ink);font-weight:600}
.meter{flex:1 1 160px;max-width:240px;height:6px;border-radius:3px;background:var(--line);overflow:hidden}
.meter span{display:block;height:100%;background:var(--ink)}
/* sections */
section.s{padding-top:88px}
h2{margin:0;font-size:32px;line-height:1.15;letter-spacing:-.02em;font-weight:650}
h2.sm{font-size:24px;letter-spacing:-.01em}h2.xs{font-size:var(--fs-xl);margin-bottom:16px}
.sub{margin:8px 0 0;font-size:var(--fs-l);color:var(--ink2)}
.cols{margin-top:32px;display:flex;flex-wrap:wrap;gap:24px}.cols>*{flex:1 1 460px;min-width:0}
.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--r-l)}
.list{padding:8px 0}.list h3{margin:0;padding:16px 24px 8px;font-size:var(--fs-m);font-weight:600;color:var(--ink2)}
.li{display:flex;gap:16px;align-items:baseline;padding:14px 24px;border-top:1px solid var(--line2);text-decoration:none}
.li .m{flex:1;min-width:0;overflow-wrap:anywhere}.li .m small{font:13px var(--mono);color:var(--ink2)}
.li .r{font-size:var(--fs-s);color:var(--ink2);text-align:right;white-space:nowrap}
.adot{width:8px;height:8px;border-radius:50%;background:var(--mark);flex:none;transform:translateY(-2px)}
.facts3{margin-top:48px;display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));border-top:2px solid var(--ink)}
.facts3>div{padding:28px 32px 28px 0}.facts3 .n{font-size:56px;font-weight:650;letter-spacing:-.04em;line-height:1}
.facts3 p{margin:14px 0 0;color:var(--ink2)}.facts3 strong{color:var(--ink)}
.more{display:inline-flex;align-items:center;min-height:44px;margin-top:12px;font-weight:600}
.cards3{margin-top:32px;display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:24px}
h2.lg{margin-top:10px;max-width:820px;font-size:40px}
.cards3 .card{padding:28px}.cards3 h3{margin:0;font-size:var(--fs-l);font-weight:600}.cards3 p{margin:8px 0 16px;font-size:var(--fs-m);color:var(--ink2)}
pre{margin:0;padding:14px 16px;background:var(--code-bg);color:var(--code-ink);border-radius:var(--r-m);font:13px/1.6 var(--mono);overflow-x:auto}
pre.light{background:var(--surface);color:var(--ink);border:1px solid var(--line);font-size:var(--fs-xs);line-height:1.65;padding:18px 20px}
.about{display:flex;flex-wrap:wrap;gap:24px 64px;border-top:1px solid var(--line);padding-top:48px}
.about h2{flex:1 1 240px}.about div{flex:3 1 520px;min-width:0;color:var(--ink2);line-height:1.65}.about p{margin:0 0 16px}
footer.wrap{padding-top:72px;padding-bottom:48px;font-size:var(--fs-xs);line-height:1.6;color:var(--muted)}
footer .f{border-top:1px solid var(--line);padding-top:24px;display:flex;flex-wrap:wrap;gap:16px 48px;justify-content:space-between}
footer p{margin:0;max-width:760px}
/* tracker */
.head{padding-top:48px;display:flex;flex-wrap:wrap;gap:24px 48px;align-items:flex-end;justify-content:space-between}
h1.page{margin:8px 0 0;font-size:44px;line-height:1.05;letter-spacing:-.03em;font-weight:650}
h1.page b{color:var(--mark);font-weight:650}
.sevs{margin:0;display:flex;flex-wrap:wrap;gap:8px 32px;font-size:var(--fs-s)}.sevs dt{color:var(--muted)}.sevs dd{margin:2px 0 0;font-size:var(--fs-2xl);font-weight:600}
.tabs{margin-top:40px;display:flex;flex-wrap:wrap;gap:0 24px;border-bottom:1px solid var(--line)}
.tabs button{min-height:44px;padding:0 2px;background:none;border:0;border-bottom:2px solid transparent;font:inherit;font-size:var(--fs-m);color:var(--ink2);cursor:pointer}
.tabs button[aria-selected="true"]{border-bottom-color:var(--ink);color:var(--ink);font-weight:600}.tabs .n{color:var(--muted);font-weight:500}
.filters{margin-top:20px;display:flex;flex-wrap:wrap;gap:12px;align-items:flex-end}
.filters label{flex:1 1 130px;min-width:0;display:flex;flex-direction:column;gap:6px;font-size:var(--fs-xs);color:var(--ink2)}.filters label.q{flex:2 1 240px}
.filters input,.filters select{width:100%}
.filters input,.filters select{min-height:44px;padding:0 12px;border:1px solid var(--border);border-radius:var(--r-m);background:var(--surface);font:inherit;font-size:var(--fs-m);color:var(--ink)}
.tbl{margin-top:24px;overflow-x:auto;border:1px solid var(--line);border-radius:var(--r-l);background:var(--surface)}
table{width:100%;min-width:880px;border-collapse:collapse;font-size:var(--fs-m)}
th{text-align:left;color:var(--muted);font-size:var(--fs-xs);font-weight:500;padding:14px 12px;border-bottom:1px solid var(--line)}
td{padding:14px 12px;border-bottom:1px solid var(--line2);vertical-align:top}
th:first-child,td:first-child{padding-left:20px}th:last-child,td:last-child{padding-right:20px}
td.p{max-width:300px;overflow-wrap:anywhere}td small{display:block;font-size:var(--fs-xs);color:var(--muted);overflow-wrap:anywhere}td a{text-decoration:none}td a:hover{text-decoration:underline}
.sev-critical,.sev-high{font-weight:600}.sev-low,.sev-unknown{color:var(--ink2)}
.cve{display:inline-flex;align-items:center;gap:8px;white-space:nowrap}
.cd{width:10px;height:10px;border-radius:50%;border:2px solid var(--ink);flex:none}
.cd.rbp{background:linear-gradient(90deg,var(--ink) 50%,transparent 50%)}.cd.pub{background:var(--ink)}.cd.cna{background:var(--ink);border-radius:2px}
.cd.other{border-style:dotted}
.wait{display:block;margin-top:6px;height:4px;border-radius:2px;background:var(--line2);width:140px}.wait i{display:block;height:4px;border-radius:2px;background:var(--mark)}
.pager{margin-top:16px;display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;font-size:var(--fs-s);color:var(--ink2)}
.pager span.b{display:flex;gap:8px}
.pager button{min-height:44px;padding:0 16px;border:1px solid var(--border);border-radius:var(--r-m);background:var(--surface);font:inherit;color:var(--ink);cursor:pointer}
.pager button:disabled{color:var(--muted);cursor:default}
.legend{margin-top:20px;display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:16px}
.legend .card{padding:20px}.legend p{margin:0}.legend p.t{display:flex;align-items:center;gap:8px;font-weight:600}
.legend p.d{margin-top:8px;font-size:var(--fs-s);color:var(--ink2)}
/* advisory */
.crumb{padding-top:32px;font-size:var(--fs-s);color:var(--muted)}.crumb a{color:var(--ink2)}
.adv-head{margin-top:24px;display:flex;flex-wrap:wrap;gap:24px;align-items:flex-start;justify-content:space-between}
.pill{margin:0;display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:var(--r-pill);background:var(--pill-bg);color:var(--pill-ink);font-size:var(--fs-s);font-weight:600}
.pill i{width:8px;height:8px;border-radius:50%;background:var(--mark)}
.pill.done{background:var(--sunk);color:var(--ink2)}.pill.done i{background:var(--muted)}
h1.ghsa{margin:16px 0 0;font:500 clamp(26px,4vw,40px)/1.2 var(--mono);letter-spacing:-.02em;overflow-wrap:anywhere}
.adv-body{margin-top:40px;display:flex;flex-wrap:wrap;gap:32px}.adv-body>section{min-width:0}
.facts{margin:0}.facts>div{display:flex;flex-wrap:wrap;gap:4px 24px;padding:16px 20px;border-bottom:1px solid var(--line2)}
.facts>div:last-child{border-bottom:0}.facts dt{flex:0 0 200px;color:var(--muted);font-size:var(--fs-s)}.facts dd{margin:0;flex:1 1 240px;min-width:0;overflow-wrap:anywhere}
.facts small{display:block;font-size:var(--fs-xs);color:var(--muted)}
.advice{margin-top:24px;padding:20px 24px;border-radius:var(--r-l);background:#0F1218;color:#F3F1EA;border:1px solid #2A303B}
.advice h2{font-size:var(--fs-l);font-weight:600;letter-spacing:0}.advice p{margin:8px 0 0;font-size:var(--fs-m);color:#C3C2B7}
ol.steps{margin:0;padding:0;list-style:none}ol.steps li{display:flex;gap:16px}
.rail{display:flex;flex-direction:column;align-items:center;flex:none;width:14px}
.rail b{width:14px;height:14px;border-radius:50%;background:var(--mark);flex:none}.rail b.o{width:10px;height:10px;background:none;border:2px solid var(--mark);margin:2px}
.rail b.p{width:10px;height:10px;background:none;border:2px dashed var(--muted);margin:2px}
.rail i{width:3px;flex:1;background:var(--mark);min-height:40px}.rail i.p{width:0;border-left:2px dashed var(--border);background:none}
.step{padding-bottom:24px}.step p{margin:0}.step .w{font:13px var(--mono);color:var(--muted)}.step .h{margin-top:4px;font-weight:600}
.step .h.p{color:var(--ink2)}.step .d{margin-top:2px;font-size:var(--fs-s);color:var(--ink2)}
/* feed */
.files>div{display:flex;flex-wrap:wrap;gap:8px 24px;align-items:center;padding:18px 20px;border-bottom:1px solid var(--line2)}
.files>div:last-child{border-bottom:0}.files .x{flex:1 1 300px;min-width:0}.files p{margin:4px 0 0;font-size:var(--fs-s);color:var(--ink2)}
.num{flex:none;width:28px;height:28px;border-radius:50%;border:1px solid var(--border);display:flex;align-items:center;justify-content:center;font-size:var(--fs-s);font-weight:600}
.num.p{border-style:dashed;color:var(--ink2)}
.note{margin-top:24px;padding:20px 24px;border:1px solid var(--line);border-radius:var(--r-l);background:var(--sunk)}
/* why */
.story{max-width:680px;padding-top:48px}.story p{margin:0 0 20px;font-size:var(--fs-l);line-height:1.7;color:var(--ink2)}
.story p strong{color:var(--ink)}.story .mono{overflow-wrap:anywhere}.story .sig{margin-top:40px;color:var(--ink);font-weight:600}
.story-tl{margin:8px 0 40px;padding:0;list-style:none;border-left:2px solid var(--line)}
.story-tl li{position:relative;padding:0 0 22px 24px}.story-tl li:before{content:"";position:absolute;left:-6px;top:7px;
width:10px;height:10px;border-radius:50%;background:var(--bg);border:2px solid var(--mark)}
.story-tl li.now{display:block}.story-tl li.now:before{background:var(--mark)}.story-tl time{display:block;font:13px var(--mono);color:var(--muted)}
.story-tl span{display:block;margin-top:2px;line-height:1.55}
/* blog post: the why layout, plus headings, lists and code */
.story .lede{font-size:var(--fs-xl);line-height:1.55;color:var(--ink)}
.story h2{margin:56px 0 16px;font-size:28px;scroll-margin-top:16px}
.story ul,.story ol.list{margin:0 0 24px;padding-left:22px;font-size:var(--fs-l);line-height:1.7;color:var(--ink2)}
.story li{margin-bottom:8px}.story li strong{color:var(--ink)}.story pre{margin:0 0 24px;font-size:var(--fs-xs)}
.story code{font:.88em var(--mono);overflow-wrap:anywhere}.story .src{font-size:var(--fs-s);color:var(--muted)}.story .f{white-space:nowrap}
/* cookie consent (only when analytics is on) */
.consent{position:fixed;left:16px;right:16px;bottom:16px;z-index:30;max-width:600px;margin-left:auto;display:flex;flex-wrap:wrap;
gap:12px 16px;align-items:center;padding:16px 18px;background:var(--surface);color:var(--ink);border:1px solid var(--border);
border-radius:var(--r-l);box-shadow:0 16px 40px rgba(0,0,0,.25);font-size:var(--fs-s);line-height:1.5}
.consent[hidden]{display:none}.consent p{margin:0;flex:1 1 280px;color:var(--ink2)}.consent div{display:flex;gap:8px}
.note h3{margin:0;font-size:var(--fs-b);font-weight:600}.note ul{margin:10px 0 0;padding-left:18px;font-size:var(--fs-s);color:var(--ink2)}
@media (max-width:640px){.wrap{padding-left:16px;padding-right:16px}
/* header: one row, menu in a panel */
.bar{position:relative;flex-wrap:nowrap;padding-top:8px;padding-bottom:8px}nav.main{display:none}
.bar-end{gap:4px}.menu{display:block}.menu summary{display:flex;align-items:center;gap:10px;min-height:44px;padding:0 12px;margin-right:-12px;
list-style:none;cursor:pointer;font-size:var(--fs-m);font-weight:500;-webkit-tap-highlight-color:transparent}
.menu summary::-webkit-details-marker{display:none}
.burger,.burger:before,.burger:after{display:block;width:18px;height:2px;border-radius:1px;background:currentColor;transition:transform .15s}
.burger{position:relative}.burger:before,.burger:after{content:"";position:absolute;left:0}.burger:before{top:-6px}.burger:after{top:6px}
.menu[open] .burger{background:transparent}.menu[open] .burger:before{top:0;transform:rotate(45deg)}
.menu[open] .burger:after{top:0;transform:rotate(-45deg)}
.menu nav{position:absolute;left:0;right:0;top:100%;z-index:20;display:flex;flex-direction:column;padding:4px 16px 12px;
background:var(--bg);border-bottom:1px solid var(--line);box-shadow:0 16px 32px rgba(0,0,0,.18)}
.menu nav a{display:flex;align-items:center;min-height:52px;border-bottom:1px solid var(--line2);text-decoration:none;font-size:var(--fs-l)}
.menu nav a:last-child{border-bottom:0}.menu nav a[aria-current]{font-weight:600;color:var(--amber-text)}
.strip .wrap{flex-direction:column;align-items:stretch;gap:12px}.meter{flex:none;max-width:none}
.strip a{display:inline-flex;align-items:center;min-height:44px;margin:-10px 0}
section.s{padding-top:64px}h2{font-size:26px}h2.lg{font-size:30px}h2.sm{font-size:var(--fs-2xl)}
.cols{margin-top:24px;gap:16px}.li{padding:14px 16px;gap:12px}.list h3{padding:14px 16px 6px}
.li .m small{display:block;margin-top:2px;line-height:1.5}.li .m small .sep{display:none}.li .m small span{display:block}
.facts3{margin-top:32px}.facts3>div{padding:24px 0}.facts3 .n{font-size:44px}
.cards3{gap:16px}.cards3 .card{padding:20px}
.cards3 pre,ol.steps pre{white-space:pre-wrap;overflow-wrap:anywhere}
.about{padding-top:32px}footer.wrap{padding-top:56px}
/* tracker */
h1.page{font-size:34px}.head{padding-top:32px;gap:24px}.sevs{display:grid;grid-template-columns:repeat(4,auto);gap:4px 16px;width:100%}
.tabs{margin-top:32px;flex-wrap:nowrap;gap:0 20px;overflow-x:auto;scrollbar-width:none}.tabs::-webkit-scrollbar{display:none}
.tabs button{flex:none;white-space:nowrap}.tabs .lg{display:none}.tabs .sm{display:inline}
.filters{gap:10px}.filters label.q{flex:1 1 200px}.filters label:not(.q){display:none;flex:1 1 calc(50% - 5px)}
.filters.open label{display:flex}
.ftoggle{display:inline-flex;align-items:center;gap:8px;min-height:44px;padding:0 14px;border:1px solid var(--border);border-radius:var(--r-m);
background:var(--surface);font:inherit;font-size:var(--fs-m);font-weight:500;color:var(--ink);cursor:pointer;white-space:nowrap}
.ftoggle[aria-expanded="true"]{background:var(--ink);color:var(--bg);border-color:var(--ink)}
.tbl{margin-top:16px;overflow:visible}table{min-width:0}thead{display:none}
.tbl tr{display:grid;grid-template-columns:minmax(0,1fr) auto;grid-template-areas:"p sev" "id id" "cve cve" "wait fix";
gap:6px 12px;padding:16px;border-bottom:1px solid var(--line2)}.tbl tr:last-child{border-bottom:0}
.tbl td{display:block;padding:0;border:0;max-width:none}.tbl td[colspan]{grid-column:1/-1}
.tbl .c-p{grid-area:p}.tbl .c-id{grid-area:id}.tbl .c-cve{grid-area:cve}.tbl .c-cve small{margin-top:2px}
.tbl .c-sev{grid-area:sev;align-self:start;justify-self:end;padding:1px 10px;border:1px solid var(--border);border-radius:var(--r-pill);font-size:var(--fs-xs);line-height:1.6}
.tbl .c-sev.sev-critical,.tbl .c-sev.sev-high{background:var(--pill-bg);color:var(--pill-ink);border-color:transparent}
.tbl .c-wait{grid-area:wait;align-self:end;font-size:var(--fs-s)}.tbl .c-wait:before{content:attr(data-l) " ";color:var(--muted)}
.tbl .c-fix{grid-area:fix;align-self:end;text-align:right}.tbl .c-fix:before{content:"Fixed in ";font:13px var(--sans);color:var(--muted)}
.tbl .c-fix.none:before{content:"No fixed version"}.tbl .c-fix.none span{display:none}
.wait{width:110px}
.pager{flex-direction:column;align-items:stretch}.pager span.b{flex-wrap:wrap}.pager button{flex:1}
.pager .btn{flex:1 1 100%;justify-content:center}
/* advisory, feed, why */
.facts dt{flex-basis:100%}.facts>div{padding:14px 16px}.adv-head .btn{width:100%;justify-content:center}
ol.steps li{gap:12px}pre.light{max-height:440px;overflow:auto}
.story{padding-top:32px}.story p{font-size:var(--fs-l)}
.consent div{width:100%}.consent .btn{flex:1;justify-content:center}}
/* home: search, flow, queue */
.find{margin-top:32px;max-width:640px}.find label{display:block;font-size:var(--fs-m);font-weight:600;margin-bottom:8px}
.find div{display:flex;gap:8px}.find input{flex:1;min-width:0;min-height:48px;padding:0 14px;border-radius:var(--r-m);border:1px solid var(--border);
background:var(--surface);color:var(--ink);font:inherit}.find input::placeholder{color:var(--faint)}
.find button{min-height:48px;padding:0 18px;border-radius:var(--r-m);border:0;background:var(--btn-bg);color:var(--btn-ink);font:inherit;font-weight:600;cursor:pointer}
.find select{min-height:48px;padding:0 10px;border-radius:var(--r-m);border:1px solid var(--border);background:var(--surface);color:var(--ink);font:inherit;font-size:var(--fs-m)}
.find .alt{margin:10px 0 0;font-size:var(--fs-s);color:var(--soft)}.find.wide{max-width:900px}.find #chk-version{flex:0 1 170px}
#check-out{margin-top:32px}.chk-res{padding:24px 28px}.chk-res.hit{border-color:var(--mark)}
.chk-v{margin:8px 0 6px;font-size:var(--fs-2xl);line-height:1.35}.chk-res p.small{margin:6px 0 0}
button.btn{font:inherit;font-weight:600;cursor:pointer;background:transparent;color:var(--ink)}
.chk-pick{padding:20px 24px}.chk-pick p{margin:0}.chk-pick div{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}
#check-out .note ul{margin-top:8px}
figure.queue{margin:64px 0 0}figure.queue svg{display:block;width:100%;height:auto}
.qaxis{position:relative;height:22px;margin-top:10px;font-size:var(--fs-xs);color:var(--soft)}
.qaxis span{position:absolute;top:0;white-space:nowrap}.qaxis span.end{transform:translateX(-80%)}
figure.queue figcaption{margin-top:14px;font-size:var(--fs-s);color:var(--soft);max-width:760px}figure.queue rect{fill:var(--mark)}
@media (prefers-reduced-motion:no-preference){figure.queue g g{animation:settle .7s cubic-bezier(.2,.7,.3,1) both;
animation-delay:calc(var(--c) * 14ms)}@keyframes settle{from{opacity:0;transform:translateY(-24px)}to{opacity:1;transform:none}}}
/* home: ecosystems, CVE split, paths */
.two{display:flex;flex-wrap:wrap;gap:48px 64px}.two>div{flex:1 1 420px;min-width:0}
table.eco{margin-top:20px;min-width:0;font-size:var(--fs-m)}table.eco th,table.eco td{padding:9px 8px;border-bottom:1px solid var(--line2)}
table.eco th:first-child{padding-left:0;font-weight:500;color:var(--ink);font-size:var(--fs-m)}table.eco td:last-child,table.eco th:last-child{padding-right:0}
table.eco thead th{color:var(--muted);font-size:var(--fs-xs);font-weight:500}.n{text-align:right;white-space:nowrap}
td.ebar{width:45%}td.ebar span{display:block;height:10px;border-radius:2px;background:var(--mark)}
.split{display:flex;height:28px;margin-top:24px;border-radius:var(--r-s);overflow:hidden;gap:2px}
.s0{background:var(--ink)}.s1{background:var(--ink2)}.s2{background:var(--muted)}.s3{background:var(--border)}
ul.keys{margin:20px 0 0;padding:0;list-style:none}ul.keys li{position:relative;padding:10px 0 10px 28px;border-bottom:1px solid var(--line2)}
ul.keys i{position:absolute;left:0;top:15px;width:14px;height:14px;border-radius:3px}ul.keys span{display:block;font-size:var(--fs-s);color:var(--ink2)}
.paths{margin-top:32px;display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:32px 48px}
.paths>div{border-top:2px solid var(--ink);padding-top:20px}
/* scan page: what the scan sends where; cards on phones */
.hostw{margin-top:24px;border:1px solid var(--line);border-radius:var(--r-l);background:var(--surface)}
.rel{margin:16px 0 0;padding:0;list-style:none;border-top:1px solid var(--line)}.rel li{display:flex;flex-wrap:wrap;gap:4px 16px;padding:12px 0;border-bottom:1px solid var(--line2)}.rel li span{color:var(--ink2);overflow-wrap:anywhere}.rel li span:last-child{margin-left:auto}
table.hosts{min-width:0}table.hosts td:first-child{width:36%;overflow-wrap:anywhere}table.hosts td:last-child{white-space:nowrap}
.paths .mono{overflow-wrap:anywhere}.contact{min-width:0}.contact pre{white-space:pre-wrap;overflow-wrap:anywhere}
@media (max-width:640px){table.hosts thead{display:none}table.hosts,table.hosts tbody,table.hosts tr,table.hosts td{display:block}
table.hosts tr{padding:14px 16px;border-bottom:1px solid var(--line2)}table.hosts tr:last-child{border-bottom:0}
table.hosts td{width:auto;padding:0;border:0}table.hosts td+td{margin-top:4px;color:var(--ink2)}
table.hosts td:first-child{width:auto;font-weight:500}table.hosts td:last-child{white-space:normal;font-size:var(--fs-s)}
table.hosts td:last-child::before{content:"Turn it off: ";font-family:var(--sans)}}.paths h3{margin:0;font-size:var(--fs-l);font-weight:600}
.paths p{margin:10px 0 0;color:var(--ink2)}.paths .links{flex-direction:column;gap:0;margin-top:8px}
/* footer */
.fcols{display:grid;grid-template-columns:2fr repeat(3,1fr);gap:32px;padding:48px 0;border-top:1px solid var(--line)}
.fabout{color:var(--ink)}.fabout p{margin:12px 0 0;max-width:320px;color:var(--ink2);font-size:var(--fs-s)}
.fcols h2{font-size:var(--fs-xs);font-weight:600;color:var(--ink);letter-spacing:0}.fcols ul{margin:10px 0 0;padding:0;list-style:none}
.fcols li a{display:inline-flex;min-height:32px;align-items:center;color:var(--ink2);text-decoration:none;font-size:var(--fs-s);overflow-wrap:anywhere}
.fcols li a:hover{color:var(--amber-text);text-decoration:underline}
/* press */
.lead{max-width:680px;font-size:var(--fs-l)}.contact{flex:0 1 360px;padding:24px}.contact p{margin:6px 0 16px;color:var(--ink2);font-size:var(--fs-m)}
.contact img.email{display:block;width:100%;max-width:340px;height:auto;margin:4px 0 12px;border-radius:var(--r-m)}
.contact p.small{margin:0}
ol.quotes{margin:24px 0 16px;padding:0;list-style:none;counter-reset:q;max-width:860px}
ol.quotes li{padding:20px 0;border-top:1px solid var(--line)}ol.quotes p{margin:0;font-size:var(--fs-l);line-height:1.5}
ol.quotes a{display:inline-flex;min-height:36px;align-items:center;font-size:var(--fs-s);color:var(--ink2)}
.poster{margin-top:24px;padding:8px 32px 28px;background:var(--surface);color:var(--ink);border:1px solid var(--line);border-radius:var(--r-l)}.poster figure.queue{margin-top:24px}
pre.wrapcode{white-space:pre-wrap;overflow-wrap:anywhere;margin-top:16px}
ul.kit{margin:16px 0 0;padding:0;list-style:none}ul.kit a{display:inline-flex;min-height:40px;align-items:center}
.tbl td.n,.tbl th.n{text-align:right}
/* methodology */
.doc{display:grid;grid-template-columns:minmax(220px,1fr) minmax(0,2.4fr);gap:48px;padding-top:48px}
.doc>div:first-child{position:sticky;top:24px;align-self:start}
.toc ol{margin:24px 0 0;padding:0;list-style:none}.toc a{display:flex;min-height:36px;align-items:center;color:var(--ink2);text-decoration:none;font-size:var(--fs-m)}
.toc a:hover{color:var(--amber-text)}
.prose{max-width:720px}.prose section{padding:8px 0 32px;border-bottom:1px solid var(--line2);margin-bottom:24px;scroll-margin-top:16px}
.prose h2{margin-bottom:12px}.prose p,.prose li{color:var(--ink2);line-height:1.7}.prose strong{color:var(--ink)}.prose ul{padding-left:20px}
@media (max-width:900px){nav.main .gh{display:none}}
.ways .card{display:flex;flex-direction:column}.ways .card .links{margin-top:auto}.ways ul{margin:0 0 16px;padding-left:18px;color:var(--ink2);line-height:1.6}.ways h3 .pill{margin-left:6px;vertical-align:middle}
.prose pre{margin:12px 0 16px;white-space:pre-wrap;overflow-wrap:anywhere}.prose h3{margin:24px 0 8px;font-size:var(--fs-l)}.prose ol{padding-left:20px}.prose .hostw{margin:16px 0}.prose table.hosts td:last-child{white-space:normal}
@media (max-width:640px){table.cmp th[scope=row]{display:block;padding:0 0 6px;color:var(--ink);font-weight:600}
table.hosts.cmp td,table.hosts.cmp td:first-child{font-weight:400;font-size:var(--fs-m)}
table.hosts.cmp td::before,table.hosts.cmp td:last-child::before{content:attr(data-label) ": ";color:var(--muted)}}
@media (max-width:900px){.fcols{grid-template-columns:1fr 1fr}.fabout{grid-column:1/-1}.doc{grid-template-columns:1fr;gap:24px}
.doc>div:first-child{position:static}}
@media (max-width:640px){.find div{flex-direction:column}.find button{width:100%}.find #chk-version{flex:auto}.chk-v{font-size:var(--fs-l)}
.chk-res{padding:20px}
figure.queue{margin-top:40px}.qaxis span:nth-child(3){display:none}
.vs b{font-size:26px}.poster{padding:4px 16px 20px}ol.quotes p{font-size:var(--fs-l)}.fcols{grid-template-columns:1fr;gap:24px}}
/* scan: screenshots */
figure.shot{margin:24px 0 0}figure.shot a{display:block;border:1px solid var(--line);border-radius:var(--r-m);overflow:hidden;background:#0F1218}
figure.shot a.on-light{background:var(--surface)}figure.shot .on-dark{display:none}
:root[data-theme="dark"] figure.shot .on-light{display:none}:root[data-theme="dark"] figure.shot .on-dark{display:block}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]) figure.shot .on-light{display:none}
:root:not([data-theme="light"]) figure.shot .on-dark{display:block}}
figure.shot img{display:block;width:100%;height:auto}figure.shot figcaption{margin-top:10px;font-size:var(--fs-s);color:var(--ink2)}
figure.shot a{cursor:zoom-in}figure.shot.narrow{max-width:820px}
dialog.lightbox{padding:0;border:0;background:transparent;max-width:min(96vw,1600px);max-height:96vh;overflow:visible}
dialog.lightbox::backdrop{background:rgba(8,10,14,.88)}html:has(dialog.lightbox[open]){overflow:hidden}
dialog.lightbox img{display:block;margin:0 auto;max-width:100%;max-height:calc(96vh - 56px);width:auto;height:auto;border-radius:var(--r-m);cursor:zoom-out}
dialog.lightbox p{margin:12px auto 0;max-width:760px;font-size:var(--fs-s);color:#C9CED8;text-align:center}
dialog.lightbox .lb-x{position:fixed;top:14px;right:14px;width:44px;height:44px;border:0;border-radius:50%;background:rgba(255,255,255,.14);color:#fff;font-size:26px;line-height:1;cursor:pointer}
dialog.lightbox .lb-x:hover{background:rgba(255,255,255,.24)}.shots2{display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:24px;align-items:start}
table.fmts th{font-size:var(--fs-s);width:130px;color:var(--ink)}table.fmts td{color:var(--ink2)}
@media (max-width:640px){.shots2{grid-template-columns:1fr}}
/* data quality */
.qrepo{margin-top:32px}.qrepo h3{display:flex;flex-wrap:wrap;gap:4px 12px;align-items:baseline;margin:0 0 10px;font-size:var(--fs-l);overflow-wrap:anywhere}
.qrepo h3 small{color:var(--muted);font-weight:400;font-size:var(--fs-s)}.qrepo .card{padding:0}
.qrow{padding:16px;border-top:1px solid var(--line2)}.qrow:first-child{border-top:0}.qrow p{margin:6px 0 0}
.qrow .qh{font-size:var(--fs-s);color:var(--muted)}.qrow .was{background:var(--sunk);padding:2px 6px;border-radius:var(--r-s);overflow-wrap:anywhere}
/* home: hero, always dark */
.hx{background:var(--bg);color:var(--ink);border-bottom:1px solid var(--line)}
.hx-body{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,1fr);gap:48px 64px;align-items:end;padding-top:72px;padding-bottom:88px}
.hx h1{margin:0;font-size:clamp(40px,5.6vw,78px);line-height:.98;letter-spacing:-.045em;font-weight:680;text-wrap:balance}
.hx-lede{margin:28px 0 0;max-width:600px;font-size:var(--fs-xl);line-height:1.5;color:var(--ink2)}.hx-lede strong{color:var(--ink)}
.hx-cta{margin-top:36px;display:flex;flex-wrap:wrap;gap:12px}.hx-meta{margin:20px 0 0;font-size:var(--fs-s);color:var(--muted)}
.pair{margin:0;display:grid;gap:12px}
.res{padding:22px 24px;border:1px solid var(--line);border-radius:var(--r-l);background:var(--surface)}
.res p{margin:0}.rt{font-size:var(--fs-m);color:var(--ink2)}.rd{font-size:var(--fs-m);color:var(--ink2)}
.rv{margin:6px 0 2px!important;font-size:64px;line-height:1;font-weight:680;letter-spacing:-.04em;color:var(--muted)}
.res.loud{border-color:var(--mark)}.res.loud .rv{color:var(--mark)}.res.loud .rd{color:var(--ink)}
.pair figcaption{font-size:var(--fs-s);line-height:1.5;color:var(--muted)}.pair figcaption a{color:var(--ink2)}
.intro{max-width:780px}.intro .sub{font-size:var(--fs-l)}
/* home: one advisory's days */
.gap{margin-top:36px;padding:28px;border:1px solid var(--line);border-radius:var(--r-l);background:var(--surface)}
.gap-ctl{display:none}.gap.live .gap-ctl{display:flex;flex-wrap:wrap;align-items:center;gap:12px 20px}
.gap-ctl label{flex:none;font-size:var(--fs-m);color:var(--ink2);min-width:230px}.gap-ctl output{display:inline-block;min-width:2ch;font-size:var(--fs-2xl);font-weight:650;color:var(--ink)}
.gap-ctl input{flex:1 1 260px;min-width:0;height:44px;accent-color:var(--ink);cursor:pointer}
.gap-play{min-height:44px;min-width:88px;padding:0 18px;border:1px solid var(--border);border-radius:var(--r-m);background:var(--bg);font:inherit;font-weight:600;color:var(--ink);cursor:pointer}
.gap-play[hidden]{display:none}
.gap-now{display:none;margin:20px 0 0;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.gap.live .gap-now{display:grid}.gap-now div{padding:14px 16px;border-radius:var(--r-m);background:var(--sunk)}
.gap-now dt{font-size:var(--fs-xs);color:var(--muted)}.gap-now dd{margin:4px 0 0;font-size:var(--fs-l);font-weight:600;line-height:1.35}
.gap-now dd.alert{color:var(--ink)}.gap-now dd[data-say=limbo]{color:var(--amber-text)}.gap-now dd.done{color:var(--ink)}
.lanes{margin-top:28px;display:grid;gap:10px}
.lane{display:grid;grid-template-columns:150px minmax(0,1fr);gap:16px;align-items:center}.lane>p{margin:0;font-size:var(--fs-s);color:var(--ink2)}
.track{position:relative;height:32px;border-radius:var(--r-s);background:var(--sunk)}
.track i{position:absolute;top:0;bottom:0;display:flex;align-items:center;border-radius:var(--r-s);font-style:normal;font-size:var(--fs-xs);font-weight:600;overflow:hidden}
.track i span{padding:0 10px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.track em{font-style:normal}
.track .pub{background:var(--line);color:var(--ink)}.track .limbo{background:var(--mark);color:#0F1218}
.track .done{box-shadow:inset 0 0 0 1px var(--border);color:var(--ink2)}
.track .quiet{box-shadow:inset 0 0 0 1px var(--border);color:var(--muted);font-weight:500}
.track .alert{background:var(--ink);color:var(--bg)}
.gap.live .lanes .track:before{content:"";position:absolute;z-index:1;top:0;bottom:0;right:0;left:calc(var(--p,0) * 100%);background:var(--surface);opacity:.78}
.gap.live .lanes .track:after{content:"";position:absolute;z-index:2;top:-5px;bottom:-5px;left:calc(var(--p,0) * 100%);width:2px;margin-left:-1px;background:var(--ink)}
.lane.axis{align-items:start}.ticks{position:relative;height:18px;font-size:var(--fs-xs);color:var(--muted)}
.ticks span{position:absolute;top:0;transform:translateX(-50%)}.ticks span:first-child{transform:none}.ticks span:last-child{transform:translateX(-100%)}
.gap-ev{margin:28px 0 0;padding:0;list-style:none;display:grid;gap:0}
.gap-ev li{display:grid;grid-template-columns:80px minmax(0,1fr);gap:2px 16px;padding:14px 0 14px 16px;border-top:1px solid var(--line2);border-left:3px solid transparent}
.gap-ev .when{grid-row:span 2;font-size:var(--fs-s);font-weight:600;color:var(--muted)}.gap-ev .what{color:var(--ink2);font-size:var(--fs-m)}
.gap.live .gap-ev li{opacity:.38;transition:opacity .25s}.gap.live .gap-ev li.on{opacity:1}
.gap.live .gap-ev li[aria-current]{border-left-color:var(--ink)}.gap.live .gap-ev li[aria-current] .when{color:var(--ink)}
/* home: the live gap */
.now{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.1fr);gap:32px 64px;align-items:end}
.now-n{min-width:0;container-type:inline-size}
/* sized from its column: 24cqi fits "100,000" (about 3.7em wide) with room for wider phone fonts */
.huge{margin:0;font-size:clamp(64px,15vw,196px);font-size:min(196px,24cqi);line-height:.82;font-weight:680;letter-spacing:-.055em;color:var(--mark)}
.huge-l{margin:16px 0 0;font-size:var(--fs-xl);font-weight:550}
.flow{margin:0 0 24px;font-size:var(--fs-l);line-height:1.45;color:var(--ink2)}.flow strong{color:var(--ink)}
.stats3{margin:0;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px 32px}
.stats3 dt{font-size:var(--fs-s);color:var(--muted)}.stats3 dd{margin:4px 0 0;font-size:28px;font-weight:620}
blockquote.gh{margin:28px 0 0;padding:4px 0 4px 20px;border-left:3px solid var(--ink)}
blockquote.gh p{margin:0;font-size:var(--fs-l);line-height:1.45}blockquote.gh footer{margin-top:6px;font-size:var(--fs-s);color:var(--muted)}
.floor{margin:20px 0 0;padding:14px 18px;border-radius:var(--r-m);background:var(--sunk);font-size:var(--fs-s);color:var(--ink2)}.floor a{white-space:nowrap}
.links{display:flex;flex-wrap:wrap;gap:4px 24px;margin:16px 0 0}.links a{display:inline-flex;align-items:center;min-height:44px;font-weight:600}
.proof{margin-top:56px;display:grid;grid-template-columns:minmax(0,1.6fr) minmax(0,1fr);gap:24px 64px;align-items:center}
.proof h3,.h3{margin:0;font-size:var(--fs-2xl);line-height:1.25;letter-spacing:-.01em}.proof p{margin:12px 0 0;color:var(--ink2)}
.vs{display:flex;flex-direction:column;gap:12px}
.vs>div{display:flex;justify-content:space-between;align-items:center;padding:18px 20px;border:1px solid var(--line);border-radius:var(--r-m);background:var(--surface)}
.vs span{font-size:var(--fs-m)}.vs b{font-size:32px;font-weight:650;letter-spacing:-.02em}
.vs b.zero{color:var(--muted)}.vs .lw{border-color:var(--mark);background:var(--pill-bg)}.vs .lw b{color:var(--amber-text)}
/* home: audit */
.audit{margin-top:36px;display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.15fr);gap:40px 64px;align-items:start}
.prose-s p{margin:0 0 18px;font-size:var(--fs-l);line-height:1.65;color:var(--ink2)}.prose-s strong{color:var(--ink)}
.prose-s p.src{font-size:var(--fs-s);color:var(--muted)}
.clocks{margin:0;padding:28px;border:1px solid var(--line);border-radius:var(--r-l);background:var(--surface)}
.clock{margin-bottom:22px}.clock p{margin:0}.ct{font-size:var(--fs-m);font-weight:600;margin-bottom:10px!important}
.cn{margin-top:8px!important;font-size:var(--fs-s);color:var(--ink2)}
.due{position:absolute;top:-5px;bottom:-5px;width:2px;margin-left:-1px;background:var(--ink)}
/* home: the fix */
.fix{margin-top:36px;display:grid;grid-template-columns:minmax(0,1.2fr) minmax(0,1fr);gap:32px 56px;align-items:start}
.ci [role=tablist]{display:none}.ci.live [role=tablist]{display:flex;flex-wrap:wrap;gap:6px 4px;margin-bottom:12px}
.ci [role=tab]{min-height:44px;padding:0 16px;white-space:nowrap;border:1px solid var(--line);border-radius:var(--r-m);background:none;font:inherit;font-size:var(--fs-m);color:var(--ink2);cursor:pointer}
.ci [role=tab][aria-selected=true]{background:var(--ink);border-color:var(--ink);color:var(--bg);font-weight:600}
.ci-h{margin:0 0 10px;font-weight:600}.ci.live .ci-h{display:none}.ci [role=tabpanel]+[role=tabpanel]{margin-top:24px}
.ci.live [role=tabpanel]+[role=tabpanel]{margin-top:0}.ci [role=tabpanel][hidden]{display:none}
.ci pre{font-size:var(--fs-s);padding:20px 22px}
.ci-f{margin:12px 0 0;display:flex;flex-wrap:wrap;gap:4px 16px;align-items:center;font-size:var(--fs-m)}
.ci-f a{display:inline-flex;align-items:center;min-height:44px;font-weight:600}.ci-f span{color:var(--muted)}
.gets{margin:0;padding:0;list-style:none}.gets li{padding:16px 0;border-top:1px solid var(--line2);color:var(--ink2);font-size:var(--fs-m)}
.gets li:first-child{border-top:0;padding-top:0}.gets strong{color:var(--ink)}
#fix figure.shot{margin-top:40px}
.use{margin-top:28px;max-width:900px}.use .ci-f span{color:var(--ink2)}
#look .find{margin-top:24px}
@media (max-width:900px){.hx-body,.now,.proof,.audit,.fix{grid-template-columns:minmax(0,1fr)}.hx-body{align-items:start}}
@media (max-width:640px){.hx-body{padding-top:28px;padding-bottom:48px;gap:32px}.hx-lede{font-size:var(--fs-l);margin-top:20px}
.hx-cta{flex-direction:column}.hx-cta .btn{justify-content:center}.rv{font-size:52px}
.gap,.clocks{padding:18px 16px;border-radius:var(--r-l)}.gap-ctl label{min-width:0;flex:1 1 auto}.gap-ctl input{order:3;flex:1 1 100%}.gap-now{grid-template-columns:1fr;gap:6px}.gap-now div{display:flex;justify-content:space-between;align-items:baseline;gap:12px;padding:10px 12px}.gap-now dd{margin:0;font-size:var(--fs-m);text-align:right}
.clocks .track em{display:none}.lane{grid-template-columns:1fr;gap:6px}.lane.axis>p{display:none}.track i span{padding:0 8px;font-size:var(--fs-xs)}
.gap-ev li{grid-template-columns:1fr;padding-left:12px}.gap-ev .when{grid-row:auto}
.flow{font-size:var(--fs-l)}.stats3{gap:12px 16px}.stats3 dd{font-size:var(--fs-2xl)}.huge-l{font-size:var(--fs-l)}.intro .sub{font-size:var(--fs-l)}}
@media (prefers-reduced-motion:reduce){.gap.live .gap-ev li{transition:none}}
"""
)

TRACKER_JS = """(()=>{const $=s=>document.querySelector(s),esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const CVE=JSON.parse($('#cve-text').textContent),SEV={critical:0,high:1,medium:2,low:3,unknown:4},PER=50;
let D=null,tab='pending',page=0;
const days=n=>n==null?'–':(n<1?'< 1 day':Math.floor(n)===1?'1 day':Math.floor(n).toLocaleString('en')+' days');
function list(){const q=$('#q').value.trim().toLowerCase(),eco=$('#eco').value,sev=$('#sev').value,cve=$('#cve').value,sort=$('#sort').value,pub=+$('#pub').value||0,fx=$('#fix').value;
 let r=D[tab].filter(x=>(!q||(x.id+' '+x.pkg+' '+x.repo+' '+x.cves).toLowerCase().includes(q))&&(!eco||x.eco===eco)
  &&(!sev||(sev==='high+'?SEV[x.sev]<=1:sev==='medium+'?SEV[x.sev]<=2:x.sev===sev))&&(!cve||x.cve===cve)&&(!pub||(x.age??1e9)<=pub)&&(!fx||(fx==='yes')===!!x.fx));
 const by={sev:(a,b)=>SEV[a.sev]-SEV[b.sev]||(b.age??0)-(a.age??0),old:(a,b)=>(b.age??0)-(a.age??0),new:(a,b)=>(a.age??1e9)-(b.age??1e9)};
 return r.sort(by[sort]);}
function render(){if(!D)return;const r=list(),n=r.length,max=Math.max(1,...r.map(x=>x.age||0));page=Math.min(page,Math.max(0,Math.ceil(n/PER)-1));
 const rows=r.slice(page*PER,page*PER+PER);
 $('#rows').innerHTML=rows.map(x=>`<tr><td class="p c-p"><a href="/advisory/${esc(x.id)}/"><strong>${esc(x.pkg)}</strong></a><small>${esc(x.eco)} · ${esc(x.repo)}</small></td>
<td class="mono c-id" style="font-size:var(--fs-xs);white-space:nowrap"><a href="/advisory/${esc(x.id)}/">${esc(x.id)}</a></td><td class="c-sev sev-${esc(x.sev)}">${esc(x.sev[0].toUpperCase()+x.sev.slice(1))}</td>
<td class="c-cve">${tab==='left'?esc(x.to)+'<small>'+esc(x.at)+'</small>':`<span class="cve"><span class="cd ${esc(x.cve)}" aria-hidden="true"></span>${esc(CVE[x.cve])}</span><small class="mono">${esc(x.cves)}</small>`}</td>
<td class="c-wait" data-l="${tab==='left'?'Waited':'Waiting'}">${esc(days(x.age))}${tab==='left'?'':`<span class="wait" aria-hidden="true"><i style="width:${Math.max(2,Math.round((x.age||0)/max*100))}%"></i></span>`}</td>
<td class="mono c-fix${x.fix?'':' none'}" style="font-size:var(--fs-xs)">${x.fix?esc(x.fix):'<span>–</span>'}</td></tr>`).join('')||'<tr><td colspan="6" class="muted">Nothing matches.</td></tr>';
 $('#shown').textContent=n?`Showing ${(page*PER+1).toLocaleString('en')}–${Math.min(n,page*PER+PER).toLocaleString('en')} of ${n.toLocaleString('en')}`:'';
 $('#prev').disabled=page===0;$('#next').disabled=(page+1)*PER>=n;
 const nf=['#eco','#sev','#cve','#pub','#fix'].filter(s=>$(s).value).length+($('#sort').value!=='new');
 $('#ftoggle').textContent=nf?`Filters · ${nf}`:'Filters';
 $('#h-cve').textContent=tab==='left'?'Left limbo':'CVE';$('#h-wait').textContent=tab==='left'?'Waited':'Waiting';}
document.querySelectorAll('.tabs button').forEach(b=>b.addEventListener('click',()=>{tab=b.dataset.tab;page=0;
 document.querySelectorAll('.tabs button').forEach(o=>o.setAttribute('aria-selected',String(o===b)));render();}));
$('#filters').addEventListener('submit',e=>e.preventDefault());
$('#ftoggle').addEventListener('click',()=>{const o=$('#filters').classList.toggle('open');$('#ftoggle').setAttribute('aria-expanded',String(o));});
['#q','#eco','#sev','#cve','#pub','#fix','#sort'].forEach(s=>$(s).addEventListener('input',()=>{page=0;render();}));
$('#prev').addEventListener('click',()=>{page--;render();});$('#next').addEventListener('click',()=>{page++;render();});
const P=new URLSearchParams(location.search),q0=P.get('q'),f0=P.get('fix');if(q0)$('#q').value=q0;
if(f0==='yes'||f0==='no'){$('#fix').value=f0;$('#filters').classList.add('open');$('#ftoggle').setAttribute('aria-expanded','true');}
fetch('/tracker/data.json').then(r=>r.json()).then(d=>{D=d;const ecos=[...new Set([...d.pending,...d.permanent].map(x=>x.eco))].sort();
 $('#eco').insertAdjacentHTML('beforeend',ecos.map(e=>`<option>${esc(e)}</option>`).join(''));render();})
 .catch(()=>{$('#rows').innerHTML='<tr><td colspan="6">Couldn\\'t load the data. <a href="/feed/">Use the feed instead.</a></td></tr>';});
})();
"""


def _v(asset: str) -> str:
    """A short content hash for an asset's URL, so a page always gets the script it was built with. Only for assets on
    a page or two: one on every page would change all 50,000 pages with each edit, and every one would be uploaded
    again (F-205). Those (site.css, analytics.js) keep one URL; they're cached for 5 minutes, like the pages."""
    return hashlib.sha256(asset.encode()).hexdigest()[:10]


def mark(stroke: str, dot: str, size: int = 30) -> str:
    """The "Suspended" mark (brand/make_brand.py, small version): an hourglass whose grain is stuck in the neck."""
    return (
        f'<svg width="{size}" height="{size}" viewBox="0 0 512 512" aria-hidden="true">'
        f'<path d="M 124 72 L 388 72 L 256 198 Z" fill="{stroke}" stroke="{stroke}" stroke-width="52" stroke-linejoin="round"/>'
        f'<path d="M 124 440 L 388 440 L 256 314 Z" fill="none" stroke="{stroke}" stroke-width="52" stroke-linejoin="round"/>'
        f'<circle cx="256" cy="256" r="28" fill="{dot}"/></svg>'
    )


LEARN = [("compliance", "/compliance/", "For compliance leads"), ("why", "/why/", "Why I built it"),
         ("gap", "/blog/review-gap/", "The review gap"), ("methodology", "/methodology/", "Methodology"), ("press", "/press/", "Press and research"),
         ("feed", "/feed/", "Limbo feed (OSV)"), ("quality", "/quality/", "Data quality")]  # fmt: skip


def header(active: str) -> str:
    links = [("scan", "/scan/", "Use it"), ("standalone", "/scan/standalone/", "Standalone"),
             ("tracker", "/tracker/", "Tracker"), ("check", "/check/", "Check a package")]  # fmt: skip
    current = ' aria-current="page"'

    def a(key: str, href: str, label: str) -> str:
        return f'<a href="{href}"{current if key and key == active else ""}>{label}</a>'

    main = "".join(a(*x) for x in links)
    learn = "".join(a(*x) for x in LEARN)
    on = " on" if any(k == active for k, _, _ in LEARN) else ""
    github = f'<a class="gh" href="{REPO_URL}">GitHub ↗</a>'
    nav = (
        f'{main}<details class="learn{on}"><summary>Learn</summary><div class="learn-menu">{learn}</div></details>'
        f"{github}"
    )
    logo = mark("currentColor", "var(--mark)")
    # Phones get every link in a disclosure panel; only one of the two navs is ever displayed.
    menu = (
        '<details class="menu"><summary><span class="burger" aria-hidden="true"></span>Menu</summary>'
        f'<nav aria-label="Main">{main}{learn}{github}</nav></details>'
    )
    return (
        f'<div class="wrap bar"><a class="brand" href="/">{logo}<span>limbo<b>.</b>watch</span></a>'
        f'<div class="bar-end"><nav class="main" aria-label="Main">{nav}</nav>{THEME_BUTTON}{menu}</div></div>'
    )


def footer(extra: str = "") -> str:
    cols = [
        ("Use it", [("/tracker/", "Tracker"), ("/scan/", "Use it in CI"), ("/scan/standalone/", "Run it standalone"), ("/feed/", "Limbo feed (OSV)"),
                    ("/feed/critical.atom", "Atom: new critical and high"), ("/quality/", "Data quality")]),
        ("Learn", [("/compliance/", "For compliance leads"), ("/methodology/", "Methodology"),
                   ("/blog/review-gap/", "The review gap"), (REPORT_URL, "October 2026 report"), ("/why/", "Why I built it"), (POC_URL, "Proof repository"),
                   (FINDINGS_URL, "Research log")]),
        ("Contact", [("/press/", "Press and research"), ("/press/#contact", "Email"), (REPO_URL, "GitHub"),
                     (ISSUE_URL, "Daily report by email")]),
    ]  # fmt: skip
    nav = "".join(
        f"<div><h2>{h}</h2><ul>{''.join(f'<li><a href="{E(u)}">{E(t)}</a></li>' for u, t in links)}</ul></div>"
        for h, links in cols
    )
    return (
        f'<footer class="wrap"><div class="fcols"><div class="fabout">{mark("currentColor", "var(--mark)", 26)}'
        "<p>Limbowatch tracks security advisories that maintainers have published but scanners can’t see yet. "
        "Open source, open data.</p></div>"
        f'{nav}</div><div class="f"><p>{extra}{E(ATTRIBUTION)}</p>'
        f'<p>limbo.watch · <a href="{REPO_URL}">Source</a> · Apache-2.0</p></div></footer>'
    )


# Light or dark: the page follows the system setting until the visitor picks the other one with the switch in
# the header. The pick is kept in localStorage (cleared again once it matches the system) and applied in <head>
# before the stylesheet, so the page never flashes the wrong theme. Without JavaScript the switch stays hidden.
THEME_HEAD_JS = (
    "<script>try{const t=localStorage.getItem('lw-theme');"
    "if(t==='light'||t==='dark')document.documentElement.dataset.theme=t}catch(e){}</script>\n"
)
_SUN = (
    '<svg class="sun" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
    'stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4'
    'M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>'
)
_MOON = (
    '<svg class="moon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
    'stroke-linejoin="round" aria-hidden="true"><path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5Z"/></svg>'
)
THEME_BUTTON = f'<button class="theme" type="button" hidden>{_SUN}{_MOON}</button>'
# A click on a screenshot opens it large in a dialog, over the page; Esc, the close button or a click anywhere closes
# it. Without JavaScript, on a phone (where pinch-zoom on the image itself works better) or with a modifier key, the
# link opens the image as before.
SHOTS_JS = (
    "<script>(()=>{let d;document.addEventListener('click',e=>{const a=e.target.closest('figure.shot a');"
    "if(!a||e.button||e.metaKey||e.ctrlKey||e.shiftKey||e.altKey||innerWidth<640||!window.HTMLDialogElement)return;"
    "e.preventDefault();if(!d){d=document.createElement('dialog');d.className='lightbox';"
    'd.innerHTML=\'<button type="button" class="lb-x" aria-label="Close">×</button><img alt=""><p></p>\';'
    "d.addEventListener('click',v=>{if(!v.target.closest('p'))d.close()});"
    "d.addEventListener('close',()=>d.querySelector('img').removeAttribute('src'));document.body.append(d)}"
    "const i=a.querySelector('img'),c=a.closest('figure').querySelector('figcaption'),m=d.querySelector('img');"
    "m.src=a.href;m.alt=i.alt;d.querySelector('p').textContent=c?c.textContent:'';d.setAttribute('aria-label',i.alt);"
    "d.showModal()})})();</script>\n"
)
MENU_JS = (
    "<script>document.addEventListener('click',e=>{document.querySelectorAll('details.menu[open],details.learn[open]')"
    ".forEach(m=>{if(!m.contains(e.target)||e.target.closest('a'))m.open=false})});\n"
    "(()=>{const r=document.documentElement,K='lw-theme',q=matchMedia('(prefers-color-scheme: dark)'),"
    "sys=()=>q.matches?'dark':'light',cur=()=>r.dataset.theme||sys(),bs=document.querySelectorAll('button.theme'),"
    "show=()=>bs.forEach(b=>{const t=cur(),n=t==='dark'?'light':'dark';b.dataset.t=t;b.title='Switch to '+n+' theme';"
    "b.setAttribute('aria-label','Switch to '+n+' theme')});"
    "bs.forEach(b=>{b.hidden=false;b.addEventListener('click',()=>{const t=cur()==='dark'?'light':'dark';"
    "try{if(t===sys()){delete r.dataset.theme;localStorage.removeItem(K)}else{r.dataset.theme=t;localStorage.setItem(K,t)}}"
    "catch(e){r.dataset.theme=t}show()})});"
    "q.addEventListener('change',show);show()})();</script>\n"
)


_HOSTED = re.compile(r'<a (?![^>]*\btarget=)([^>]*\bhref="https://(?:www\.)?(?:github\.com|gitlab\.com)[/"][^>]*)>')


def new_tab(html: str) -> str:
    """Links to GitHub and GitLab open in a new tab, so the visitor keeps their place on limbo.watch."""
    return _HOSTED.sub(r'<a \1 target="_blank" rel="noopener">', html)


# Cloudflare's Email Obfuscation reads `limbowatch-action@v0.1.0a23` and `limbowatch@0.1.0-alpha.23` as email addresses and
# swaps them for "[email protected]". The site shows no email address as text (the contact is an image), so it's off.
EMAIL_OFF, EMAIL_ON = "<!--email_off-->", "<!--/email_off-->"


def page(title: str, description: str, body: str, path: str = "/", jsonld: dict[str, Any] | None = None) -> str:
    """A full HTML page, with the tags link previews and search engines read (Open Graph, canonical URL,
    the Atom feed and, where given, schema.org JSON-LD)."""
    url = SITE + path
    ld = json.dumps(jsonld, separators=(",", ":")).replace("</", "<\\/") if jsonld else ""
    return (
        '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'<title>{E(title)}</title>\n<meta name="description" content="{E(description)}">\n'
        f'<link rel="canonical" href="{E(url)}">\n'
        '<meta property="og:type" content="website">\n<meta property="og:site_name" content="limbo.watch">\n'
        f'<meta property="og:title" content="{E(title)}">\n<meta property="og:description" content="{E(description)}">\n'
        f'<meta property="og:url" content="{E(url)}">\n<meta property="og:image" content="{SITE}/assets/social.png">\n'
        '<meta property="og:image:width" content="1280">\n<meta property="og:image:height" content="640">\n'
        '<meta name="twitter:card" content="summary_large_image">\n'
        '<link rel="alternate" type="application/atom+xml" title="New advisories in limbo" href="/feed/limbo.atom">\n'
        f'<link rel="icon" href="/favicon.svg" type="image/svg+xml">\n{THEME_HEAD_JS}'
        '<link rel="stylesheet" href="/assets/site.css">\n'
        + (f'<script type="application/ld+json">{ld}</script>\n' if ld else "")
        + f"</head>\n<body>\n{EMAIL_OFF}{new_tab(body)}{EMAIL_ON}\n{MENU_JS}"
        + (SHOTS_JS if '<figure class="shot' in body else "")
        + "</body>\n</html>\n"
    )


def stamp(iso: str) -> str:
    """'2026-10-28T02:37:44Z' -> '2026-10-28 02:37 UTC'."""
    return f"{iso[:16].replace('T', ' ')} UTC" if iso else ""


def fmt_days(d: float | None) -> str:
    if d is None:
        return "–"
    n = int(d)
    return "< 1 day" if d < 1 else "1 day" if n == 1 else f"{n:,} days"


def pending(items: list[Item]) -> list[Item]:
    return [i for i in items if i.assessment.status is Status.LIMBO and not i.assessment.likely_permanent]


def permanent(items: list[Item]) -> list[Item]:
    return [i for i in items if i.assessment.status is Status.LIMBO and i.assessment.likely_permanent]


def _name(p: AdvisoryPackage) -> PackageName:
    return package_name(p.ecosystem, p.name) or PackageName("", "", False)


def pkg_names(i: Item) -> str:
    names = sorted({n.name for p in i.adv.packages if (n := package_name(p.ecosystem, p.name))})
    if not names:
        return i.adv.repo
    return names[0] if len(names) == 1 else f"{names[0]} +{len(names) - 1} more"


def eco_names(i: Item) -> str:
    return ", ".join(sorted({eco_label(p.ecosystem) for p in i.adv.packages})) or "–"


def fixes(i: Item) -> str:
    return fixes_text(i)


def cves(i: Item) -> str:
    return ", ".join(c for c in [i.facts.cited_cve, *i.facts.uncited_cves] if c)


def row(i: Item, now: datetime) -> dict[str, Any]:
    return {
        "id": i.adv.ghsa_id,
        "pkg": pkg_names(i),
        "eco": eco_names(i),
        "repo": i.adv.repo,
        "sev": i.adv.severity or "unknown",
        "cve": CVE_KEY[i.assessment.cve_label],
        "cves": cves(i),
        "age": None if (a := days_since(i.adv.published_at, now)) is None else round(a, 1),
        "fix": fixes(i)[:60],
        "fx": 1 if has_fix(i) else 0,  # the maintainers name a fixed version
    }


# --- charts -----------------------------------------------------------------------------------------


def queue_cols(pend: list[Item], now: datetime) -> tuple[list[tuple[int, int]], int]:
    """Advisories in limbo by whole weeks waiting: (all, critical or high) per week, the last column holding
    everything older than a year, plus the count with no publication date (shown, never dropped)."""
    cols = [[0, 0] for _ in range(QUEUE_WEEKS + 1)]
    undated = 0
    for i in pend:
        a = days_since(i.adv.published_at, now)
        if a is None:
            undated += 1
            continue
        c = cols[min(int(max(a, 0) // 7), QUEUE_WEEKS)]
        c[0] += 1
        c[1] += (i.adv.severity or "").lower() in ("critical", "high")
    return [(a, b) for a, b in cols], undated


QUEUE_TICKS = [(0, "This week"), (4, "1 month"), (13, "3 months"), (26, "6 months"), (QUEUE_WEEKS, "Over a year")]
_PITCH, _GRAIN, _GAP = 13, 10, 2  # square pitch and size, and the blank columns before "over a year"


def _queue_x(col: int) -> int:
    return (col + (_GAP if col == QUEUE_WEEKS else 0)) * _PITCH


def queue_svg(cols: list[tuple[int, int]], label: str) -> tuple[str, int, int]:
    """The queue: one square per QUEUE_UNIT advisories, stacked by weeks waiting, critical and high at the bottom
    (solid amber), the rest dim. A remainder is drawn as a partial square on top, so heights stay exact.
    Returns the shapes (inside a <g>) and the drawing's width and height."""
    width = _queue_x(QUEUE_WEEKS) + _GRAIN
    tallest = max([-(-total // QUEUE_UNIT) for total, _ in cols] + [1])
    height = tallest * _PITCH
    groups = []
    for col, (total, severe) in enumerate(cols):
        x = _queue_x(col)
        full, rest = divmod(total, QUEUE_UNIT)
        solid = min(full, round(severe / QUEUE_UNIT))
        rects = []
        for k in range(full + (1 if rest else 0)):
            h = _GRAIN if k < full else max(2.0, _GRAIN * rest / QUEUE_UNIT)
            y = height - k * _PITCH - h
            dim = "" if k < solid else ' fill-opacity=".3"'
            rects.append(f'<rect x="{x}" y="{y:g}" width="{_GRAIN}" height="{h:g}" rx="2" fill="#F4A62A"{dim}/>')
        groups.append(f'<g style="--c:{col}">{"".join(rects)}</g>')
    return f'<g role="img" aria-label="{E(label)}">{"".join(groups)}</g>', width, height


def queue_label(cols: list[tuple[int, int]]) -> str:
    total = sum(a for a, _ in cols)
    month = sum(a for a, _ in cols[:4])
    year = cols[QUEUE_WEEKS][0]
    return (
        f"Chart of {total:,} advisories in limbo by weeks waiting: {month:,} published in the last 4 weeks, "
        f"{year:,} waiting more than a year."
    )


def queue_figure(cols: list[tuple[int, int]], undated: int) -> str:
    shapes, w, h = queue_svg(cols, queue_label(cols))
    ticks = "".join(
        f'<span style="left:{100 * _queue_x(c) / w:.2f}%"{' class="end"' if c == QUEUE_WEEKS else ""}>{E(t)}</span>'
        for c, t in QUEUE_TICKS
    )
    note = f" {undated:,} advisories have no publication date and aren’t drawn." if undated else ""
    return (
        f'<figure class="queue"><svg viewBox="0 0 {w} {h}" >{shapes}</svg>'
        f'<div class="qaxis" aria-hidden="true">{ticks}</div>'
        f"<figcaption>Every advisory in limbo, by how long it has waited. Each square is {QUEUE_UNIT} advisories; "
        f'solid squares are critical or high.{note} <a href="/press/queue.svg">Download the chart</a></figcaption></figure>'
    )


def queue_poster(cols: list[tuple[int, int]], m: dict[str, Any]) -> str:
    """The queue as a standalone SVG for reporters, with title, legend and source."""
    li = m["in_limbo"]
    shapes, w, h = queue_svg(cols, queue_label(cols))
    scale = 1080 / w
    ticks = "".join(
        f'<text x="{60 + _queue_x(c) * scale:.1f}" y="{180 + h * scale + 30:.1f}" fill="#A9A8A0" font-size="16"'
        f"{' text-anchor="end"' if c == QUEUE_WEEKS else ''}>{E(t)}</text>"
        for c, t in QUEUE_TICKS
    )
    tick_last = _queue_x(QUEUE_WEEKS) * scale + 60 + _GRAIN * scale
    ticks = ticks.replace(f'x="{60 + _queue_x(QUEUE_WEEKS) * scale:.1f}"', f'x="{tick_last:.1f}"')
    total_h = int(180 + h * scale + 120)
    date = m["generated_at"][:10]
    font = "Helvetica Neue, Helvetica, Arial, sans-serif"
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 {total_h}" width="1200" height="{total_h}" '
        f'font-family="{font}"><rect width="1200" height="{total_h}" fill="#0F1218"/>'
        f'<text x="60" y="76" fill="#F3F1EA" font-size="38" font-weight="600">{li["count"]:,} security advisories waiting for review</text>'
        f'<text x="60" y="114" fill="#A9A8A0" font-size="19">Published by maintainers on GitHub, not yet in GitHub’s reviewed database '
        f"or OSV, so most scanners can’t see them.</text>"
        f'<text x="60" y="144" fill="#A9A8A0" font-size="19">By weeks waiting. Each square is {QUEUE_UNIT} advisories; '
        f'<tspan fill="#F4A62A">solid squares</tspan> are critical or high.</text>'
        f'<g transform="translate(60 180) scale({scale:.4f})">{shapes}</g>{ticks}'
        f'<text x="60" y="{total_h - 30}" fill="#7C818C" font-size="14">Source: limbo.watch, {date}. A floor: only watched '
        f"repositories are counted. Advisory data: GitHub Advisory Database (CC BY 4.0). Chart: Limbowatch, CC BY 4.0.</text></svg>\n"
    )


def eco_table(pend: list[Item], now: datetime) -> str:
    """Advisories in limbo per ecosystem, with the median wait so far."""
    ages: dict[str, list[float]] = defaultdict(list)
    counts: dict[str, int] = defaultdict(int)
    for i in pend:
        a = days_since(i.adv.published_at, now)
        for e in {eco_label(x) for x in i.assessment.ecosystems if reviewable(x)}:
            counts[e] += 1
            if a is not None:
                ages[e].append(a)
    rows = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    top = max(counts.values(), default=1)
    body = "".join(
        f'<tr><th scope="row">{E(e)}</th><td class="ebar"><span style="width:{100 * n / top:.1f}%"></span></td>'
        f'<td class="n">{n:,}</td><td class="n">{fmt_days(statistics.median(ages[e])) if ages[e] else "–"}</td></tr>'
        for e, n in rows
    )
    return (
        '<table class="eco"><thead><tr><th scope="col">Ecosystem</th><th scope="col"><span class="vh">Share</span></th>'
        '<th scope="col" class="n">In limbo</th><th scope="col" class="n">Median wait</th></tr></thead>'
        f"<tbody>{body}</tbody></table>"
    )


CVE_PARTS = [
    (CveLabel.NONE, "No CVE anywhere", "Neither CVE-based nor GitHub-based tools know these exist."),
    (CveLabel.RESERVED, "CVE reserved, not published", "The ID is public, but looking it up returns nothing."),
    (CveLabel.PUBLISHED_UNCITED, "CVE from another CNA", "Another CNA published a CVE the advisory doesn’t cite."),
    (
        CveLabel.PUBLISHED_CITED,
        "CVE published",
        "CVE-based tools can find these; GitHub- and OSV-based scanners can’t.",
    ),
]


def cve_split(m: dict[str, Any]) -> str:
    by = m["in_limbo"]["by_cve"]
    total = sum(by.values()) or 1
    other = total - sum(by.get(k.value, 0) for k, _, _ in CVE_PARTS)
    segs = "".join(
        f'<span class="s{n}" style="flex:{by.get(k.value, 0)}"></span>' for n, (k, _, _) in enumerate(CVE_PARTS)
    )
    keys = "".join(
        f'<li><i class="s{n}" aria-hidden="true"></i><strong>{by.get(k.value, 0):,}</strong> {E(t)}'
        f"<span>{E(d)}</span></li>"
        for n, (k, t, d) in enumerate(CVE_PARTS)
    )
    extra = f'<p class="muted small">{other:,} cite a CVE in another state.</p>' if other else ""
    return f'<div class="split" aria-hidden="true">{segs}</div><ul class="keys">{keys}</ul>{extra}'


# --- home -------------------------------------------------------------------------------------------

DEMO_PR = "https://github.com/limbowatch/demo-app/pull/1"
WATCHER_DOC = f"{REPO_URL}/blob/main/docs/WATCHER.md"
EVIDENCE = f"{REPO_URL}/tree/main/research/2026-11-demo-evidence"
COMPARE = f"{REPO_URL}/tree/main/research/2026-11-dependabot-compare"  # 13 projects vs Dependabot (F-112)
# The site's CSP has form-action 'none', so forms navigate with a script
SEARCH_JS = (
    "<script>document.querySelectorAll('form.find[data-to]').forEach(f=>f.addEventListener('submit',e=>{e.preventDefault();"
    "const q=f.querySelector('input').value.trim(),eco=f.querySelector('select').value;"
    "location.href='/check/'+(q?'?'+new URLSearchParams({eco,name:q}):'');}));</script>"
)
CHECK_ECOSYSTEMS = [
    ("any", "Any ecosystem"),
    ("npm", "npm"),
    ("pip", "PyPI"),
    ("rust", "crates.io"),
    ("maven", "Maven"),
]


def eco_select(id_: str) -> str:
    opts = "".join(f'<option value="{k}">{E(v)}</option>' for k, v in CHECK_ECOSYSTEMS)
    return f'<select id="{id_}" aria-label="Ecosystem">{opts}</select>'


def find_form() -> str:
    return (
        '<form class="find" role="search" data-to="/check/"><label for="find-q">Does a package you use depend on '
        "an advisory in limbo?</label>"
        '<div><input id="find-q" type="search" placeholder="Package name, e.g. react, django, serde" autocomplete="off">'
        f'{eco_select("find-eco")}<button type="submit">Check it</button></div>'
        '<p class="alt">Checks the package and its whole dependency tree. Or <a href="/tracker/">search the tracker</a> '
        "by repository, GHSA or CVE ID.</p></form>"
    )


# The site's name in search results (schema.org WebSite; F-168)
WEBSITE_LD = {"@type": "WebSite", "name": "limbo.watch", "alternateName": "Limbowatch", "url": SITE + "/"}


def dataset_ld(m: dict[str, Any]) -> dict[str, Any]:
    return {
        "@context": "https://schema.org",
        "@type": "Dataset",
        "name": "Limbowatch: security advisories in limbo",
        "description": "Security advisories published by maintainers on GitHub but not yet in GitHub’s reviewed "
        "Advisory Database or OSV, so most dependency scanners can’t see them. Rebuilt daily.",
        "url": SITE + "/",
        "license": "https://creativecommons.org/licenses/by/4.0/",
        "isAccessibleForFree": True,
        "creator": {"@type": "Organization", "name": "Limbowatch", "url": SITE},
        "dateModified": m["generated_at"],
        "keywords": ["security advisories", "vulnerabilities", "GHSA", "CVE", "OSV", "software supply chain"],
        "distribution": [
            {"@type": "DataDownload", "encodingFormat": "application/zip", "contentUrl": f"{SITE}/feed/all.zip"},
            {"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": f"{SITE}/metrics.json"},
            {"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": f"{SITE}/tracker/data.json"},
        ],
    }


# October 2026 review lag (FINDINGS F-055: 990 advisories reviewed 2026-09-24 to 10-22) and the dates behind the
# compliance section (F-134). Dated on the page; they don't change with the live data.
REVIEW_MEDIAN = 23  # days from publication to GitHub's review, median
OVER_72H, OVER_30D = 94, 44  # percent of those reviews later than 72 hours, and later than 30 days
GAP_DAYS = 60  # the timeline's length
POLICY_DAYS = 30  # the example remediation deadline for critical findings, counted from detection
GITHUB_BLOG = (
    "https://github.blog/security/supply-chain-security/"
    "inside-the-advisory-database-and-what-happens-when-vulnerability-volume-breaks-records/"
)
PCI_FAQ = "https://www.pcisecuritystandards.org/faqs/1597/"
TSC_URL = "https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022"

# The timeline: what has happened by each day, in order. (day, what happened, what it means)
GAP_EVENTS = [
    (0, "The maintainer publishes the advisory, and a fixed release",
     "Anyone can read what’s broken and which version fixes it. Your scanner reports nothing. Limbowatch reports it "
     "on the next build, with the upgrade that clears it."),
    (3, "GitHub’s documented 72 hours are up",
     f"GitHub’s documentation says review “can take up to 72 hours”. In October 2026, {OVER_72H}% of advisories "
     "waited longer."),
    (REVIEW_MEDIAN, "GitHub reviews it, at the October median",
     "It enters GitHub’s Advisory Database, and OSV a few hours later. Your scanner raises its first alert, and your "
     "remediation clock starts."),
    (30, "One month since the fix was released",
     f"PCI DSS’s deadline for resolving critical vulnerabilities. {OVER_30D}% of the advisories reviewed in October "
     "waited longer than this."),
    (REVIEW_MEDIAN + POLICY_DAYS, f"The {POLICY_DAYS}-day fix deadline in your policy",
     f"Counted from your scanner’s alert. The code was exposed for {REVIEW_MEDIAN + POLICY_DAYS} days, and the "
     "report says you were on time."),
]  # fmt: skip

HOME_JS = (
    """<script>(()=>{const g=document.querySelector('.gap');if(!g)return;g.classList.add('live');
const r=g.querySelector('input'),o=g.querySelector('output'),play=g.querySelector('.gap-play'),R=+g.dataset.review,
ev=[...g.querySelectorAll('.gap-ev li')],sc=g.querySelector('[data-say=scanner]'),lw=g.querySelector('[data-say=limbo]'),
pub=g.querySelector('[data-say=public]'),days=n=>n===1?'1 day':n+' days';let t=null;
function set(d){d=+d;r.value=d;o.textContent=d;g.style.setProperty('--p',d/+r.max);
 let cur=-1;ev.forEach((li,k)=>{const on=+li.dataset.day<=d;li.classList.toggle('on',on);if(on)cur=k;});
 ev.forEach((li,k)=>li.toggleAttribute('aria-current',k===cur));
 pub.textContent=d?days(d):'Today';
 sc.textContent=d<R?'No known vulnerabilities':'1 vulnerability, fix due';sc.classList.toggle('alert',d>=R);
 lw.classList.toggle('done',d>=R);lw.textContent=d<R?'1 advisory in limbo, upgrade to fix':'Reviewed: your scanner sees it too';}
r.addEventListener('input',()=>{stop();set(r.value);});
function stop(){if(t){clearInterval(t);t=null;play.textContent='Play';}}
play.hidden=false;play.addEventListener('click',()=>{if(t)return stop();if(+r.value>=+r.max)set(0);play.textContent='Pause';
 t=setInterval(()=>{if(+r.value>=+r.max)return stop();set(+r.value+1);},110);});
const go=()=>{if(matchMedia('(prefers-reduced-motion: reduce)').matches)return set(R);play.click();};if('IntersectionObserver' in window){const io=new IntersectionObserver(es=>{if(es.some(e=>e.isIntersecting)){io.disconnect();if(+r.value===0&&!t)setTimeout(go,400);}},{threshold:.5});io.observe(g.querySelector('.lanes'));}set(0);})();
"""
    + """document.querySelectorAll('.ci').forEach(c=>{const bs=[...c.querySelectorAll('[role=tab]')],ps=[...c.querySelectorAll('[role=tabpanel]')];
c.classList.add('live');const pick=b=>{bs.forEach((x,k)=>{const on=x===b;x.setAttribute('aria-selected',on);x.tabIndex=on?0:-1;ps[k].hidden=!on;});};
bs.forEach((b,k)=>{b.addEventListener('click',()=>pick(b));b.addEventListener('keydown',e=>{const d=e.key==='ArrowRight'?1:e.key==='ArrowLeft'?-1:0;
 if(d){const n=bs[(k+d+bs.length)%bs.length];pick(n);n.focus();}});});pick(bs[0]);});</script>"""
)
CI_TABS_JS = "<script>" + HOME_JS[HOME_JS.index("document.querySelectorAll('.ci')") :]


def gap_figure() -> str:
    """One advisory's first 60 days, as four lanes and the events in order. A slider moves through the days; without
    JavaScript the events are listed and the lanes show the whole span."""

    def at(day: int) -> str:
        return f"{100 * day / GAP_DAYS:.3f}%"

    def seg(cls: str, start: int, end: int, text: str) -> str:
        return f'<i class="{cls}" style="left:{at(start)};width:{at(end - start)}"><span>{text}</span></i>'

    lanes = [
        ("The advisory", seg("pub", 0, GAP_DAYS, "Public, with a fixed release")),
        ("GitHub’s review", seg("limbo", 0, REVIEW_MEDIAN, "In limbo") + seg("done", REVIEW_MEDIAN, GAP_DAYS, "Reviewed")),
        ("Your scanner", seg("quiet", 0, REVIEW_MEDIAN, "No known vulnerabilities") + seg("alert", REVIEW_MEDIAN, GAP_DAYS, "Alert")),
        ("With Limbowatch", seg("alert", 0, GAP_DAYS, "Alert on the next build")),
    ]  # fmt: skip
    rows = "".join(f'<div class="lane"><p>{E(name)}</p><div class="track">{bars}</div></div>' for name, bars in lanes)
    ticks = "".join(
        f'<span style="left:{at(d)}">{d}</span>' for d in sorted({d for d, _, _ in GAP_EVENTS} | {GAP_DAYS})
    )
    events = "".join(
        f'<li data-day="{d}"><span class="when">Day {d}</span><strong>{E(h)}</strong><span class="what">{E(w)}</span></li>'
        for d, h, w in GAP_EVENTS
    )
    return f"""<div class="gap" data-review="{REVIEW_MEDIAN}">
<div class="gap-ctl"><label for="gap-day">Day <output for="gap-day">0</output> after publication</label>
<input id="gap-day" type="range" min="0" max="{GAP_DAYS}" value="0" step="1">
<button type="button" class="gap-play" hidden>Play</button></div>
<dl class="gap-now" aria-live="polite"><div><dt>Public for</dt><dd data-say="public">Today</dd></div>
<div><dt>Your scanner says</dt><dd data-say="scanner">No known vulnerabilities</dd></div>
<div><dt>Limbowatch says</dt><dd data-say="limbo">1 advisory in limbo, upgrade to fix</dd></div></dl>
<div class="lanes" aria-hidden="true">{rows}<div class="lane axis"><p>Days</p><div class="ticks">{ticks}</div></div></div>
<ol class="gap-ev">{events}</ol></div>"""


def clocks() -> str:
    """Two compliance deadlines on the timeline's scale: where the review wait falls, and what's left."""

    def bar(parts: list[tuple[str, int, int, str]], due: int, note: str, title: str) -> str:
        segs = "".join(
            f'<i class="{c}" style="left:{100 * a / GAP_DAYS:.3f}%;width:{100 * (b - a) / GAP_DAYS:.3f}%"><span>{t}</span></i>'
            for c, a, b, t in parts
        )
        return (
            f'<div class="clock"><p class="ct">{title}</p><div class="track">{segs}'
            f'<b class="due" style="left:{100 * due / GAP_DAYS:.3f}%"></b></div><p class="cn">{note}</p></div>'
        )

    r, p = REVIEW_MEDIAN, POLICY_DAYS
    return (
        '<figure class="clocks" role="img" aria-label="Three deadlines on a 60-day scale. PCI DSS, one month from the '
        f"fix’s release: the scanner is silent for {r} days, leaving {30 - r}. A {p}-day policy from detection: due on "
        f'day {r + p}. With Limbowatch: due on day {p}.">'
        + bar([("limbo", 0, r, "Scanner silent"), ("alert", r, 30, f"{30 - r}<em> left</em>")], 30,
              f"Your scanner tells you on day {r}, with {30 - r} days left.", "PCI DSS: within one month of the fix’s release")
        + bar([("limbo", 0, r, "Not found yet"), ("alert", r, r + p, f"{p} days to fix")], r + p,
              f"On time by the policy. Exposed for {r + p} days.", f"Your policy: {p} days from the scanner’s alert")
        + bar([("alert", 0, p, f"{p} days to fix")], p, "The clock starts the day the advisory is published.",
              "The same policy, with Limbowatch in CI")
        + '<div class="ticks">'
        + "".join(f'<span style="left:{100 * d / GAP_DAYS:.3f}%">{d}</span>' for d in (0, p, r, r + p, GAP_DAYS))
        + "</div></figure>"
    )  # fmt: skip


GITHUB_CI = """- uses: actions/checkout@v4
- uses: limbowatch/limbowatch-action@v{release}
  with:
    fail-on: high
    sarif: limbowatch.sarif"""
GITLAB_CI = """include:
  - component: $CI_SERVER_FQDN/limbowatch/limbowatch-component/limbowatch@{component}
    inputs:
      fail_on: high"""


def ci_tabs(tabs: list[tuple[str, str, str, str, str, str]] | None = None, label: str = "Your CI") -> str:
    """Tabs (key, name, code, link, link text, note); without JavaScript every panel shows, each under its name."""
    tabs = tabs or [
        ("gh", "GitHub Actions", GITHUB_CI.format(release=RELEASE), MARKETPLACE_URL, "In GitHub Marketplace",
         "Also runs on Gitea and Forgejo Actions."),
        ("gl", "GitLab CI", GITLAB_CI.format(component=COMPONENT), CATALOG_URL, "In the GitLab CI/CD Catalog",
         "Every tier, Free included."),
    ]  # fmt: skip
    buttons = "".join(
        f'<button type="button" role="tab" id="ci-{k}" aria-controls="ci-{k}-p">{E(name)}</button>'
        for k, name, *_ in tabs
    )
    panels = "".join(
        f'<div role="tabpanel" id="ci-{k}-p" aria-labelledby="ci-{k}"><p class="ci-h">{E(name)}</p><pre>{E(code)}</pre>'
        f'<p class="ci-f">{f'<a href="{url}">{E(where)}</a>' if url else ""}<span>{note}</span></p></div>'
        for k, name, code, url, where, note in tabs
    )
    return f'<div class="ci"><div role="tablist" aria-label="{E(label)}">{buttons}</div>{panels}</div>'


def has_fix(i: Item) -> bool:
    """The maintainers name a fixed version (not "none", "tbd", ...)."""
    return any((p.patched_versions or "").strip() and not no_fix(p.patched_versions) for p in i.adv.packages)


def live_examples(items: list[Item], now: datetime) -> list[tuple[dict[str, str], Item]]:
    """EXAMPLES still in limbo: not reviewed and not in OSV, by the tracker's latest facts."""
    by = {i.adv.ghsa_id: i for i in items}
    return [
        (e, i)
        for e in EXAMPLES
        if (i := by.get(e["ghsa"])) is not None
        and i.assessment.status is Status.LIMBO
        and not i.facts.reviewed
        and i.facts.in_osv is False
    ]


def examples_section(items: list[Item], now: datetime) -> str:
    live = live_examples(items, now)
    if not live:
        return ""
    cards = []
    for e, i in live:
        fix_days = (now.date() - date.fromisoformat(e["fix_released"])).days
        sev = (i.adv.severity or "unknown").lower()
        cards.append(
            f'<a class="exc" href="/advisory/{E(i.adv.ghsa_id)}/"><div class="top2"><span class="pk">{E(e.get("label") or e["package"])}</span>'
            f'<span class="sev {E(sev)}">{E(sev.upper())}</span></div><p class="eco">{E(e["ecosystem"])} · '
            f'<span class="mono">{E(e["version"])}</span></p><dl>'
            f"<div><dt>Fix released</dt><dd>{E(e['fixed'])}, {fix_days} days ago</dd></div>"
            f"<div><dt>Advisory public for</dt><dd>{fmt_days(days_since(i.adv.published_at, now))}</dd></div>"
            "<div><dt>In GitHub’s database or OSV</dt><dd>Not yet</dd></div></dl>"
            f'<span class="go">{E(i.adv.ghsa_id)} →</span></a>'
        )
    return f"""<section class="wrap s" id="examples"><div class="intro"><h2>Real packages, right now</h2>
<p class="sub">The maintainers published each advisory and shipped the fix. None is in GitHub’s reviewed database or
OSV yet, so the scanners that read them report these versions as clean, and nothing tells the teams using them to
upgrade.</p></div>
<div class="ex">{"".join(cards)}</div>
<p class="floor">We pinned each version in a <a href="{POC_URL}">public proof repository</a> and
<a href="{POC_RUNS}">check it every day</a>: Limbowatch reports every one, while OSV-Scanner, npm audit and pip-audit
report none, and Dependabot raised 95 alerts there on old packages and none on these. An example leaves this list as
soon as GitHub reviews its advisory.</p></section>"""


def proof_pair(proof: Proof | None) -> str:
    """Dependabot and the rest against `limbowatch scan` on the proof repository, from the day's feed (F-201). Left out
    when there's nothing to show, rather than claiming a stale number."""
    if proof is None or not proof.serious:
        return ""
    n = len(proof.serious)
    return f"""<figure class="pair"><div class="res quiet"><p class="rt">Dependabot, OSV-Scanner, npm audit, pip-audit</p><p class="rv">0</p>
<p class="rd">of {n:,} high and critical advisories, each with a released fix</p></div>
<div class="res loud"><p class="rt">limbowatch scan</p><p class="rv">{n:,}</p>
<p class="rd">of {n:,}, with the upgrade that clears each one ({proof.total:,} in all, counting medium and low)</p></div>
<figcaption>The same files in a <a href="{POC_URL}">public proof repository</a>, pinning {proof.packages} real packages such
as nats-server, typebox and scapy. Counted from today’s feed. Every scanner there reports the old control packages, so
none is broken. <a href="{POC_RUNS}">See today’s run</a></figcaption></figure>"""


# --- popular projects (F-203) ------------------------------------------------------------------------

PROJECTS_FILE = f"{REPO_URL}/blob/main/tracker/showcase/projects.txt"
_GENERIC = {"core", "server", "app", "web", "main", "api"}  # repo names that only make sense with their owner
SHOWN_PACKAGES = 6


def project_label(repo: str) -> str:
    owner, name = repo.split("/", 1)
    return owner if name.lower() in _GENERIC else name


def package_label(eco: str, name: str) -> str:
    """Go module paths lose their host: github.com/jackc/pgx/v5 reads as jackc/pgx/v5."""
    return name.split("/", 1)[1] if eco == "go" and name.count("/") >= 2 else name


def showcase_pair(sc: Showcase | None) -> str:
    """The scanners that read GitHub's database or OSV against `limbowatch scan`, on the dependency files of popular
    projects, from the day's feed. Empty when there's nothing to show; the home page then shows the proof repository."""
    if sc is None or not sc.serious or not sc.read:
        return ""
    n, read = len(sc.serious), len(sc.read)
    names = [E(project_label(p.repo)) for p in sc.affected][:3]
    such = f", such as {names[0] if len(names) == 1 else ', '.join(names[:-1]) + ' and ' + names[-1]}," if names else ""
    return f"""<figure class="pair"><div class="res quiet"><p class="rt">Dependabot, OSV-Scanner, npm audit, pip-audit</p><p class="rv">0</p>
<p class="rd">of {n:,} high and critical advisories in limbo, each with a released fix</p></div>
<div class="res loud"><p class="rt">limbowatch scan</p><p class="rv">{n:,}</p>
<p class="rd">of {n:,}, with the upgrade that clears each one ({len(sc.ids):,} in all, counting medium and low)</p></div>
<figcaption>The dependency files of {read} popular open-source projects{such} checked against today’s feed: {len(sc.affected)} of them pin a version with an advisory in limbo. A pinned
version isn’t necessarily exploitable. <a href="/popular/">Every project, and how we count</a></figcaption></figure>"""


def showcase_section(sc: Showcase | None, now: datetime) -> str:
    """The packages behind the home page's number. Empty without a showcase; the curated examples are shown instead."""
    if sc is None or not sc.packages or not sc.read:
        return ""
    cards = []
    for k in sc.packages[:SHOWN_PACKAGES]:
        who = [project_label(r) for r in k.projects]
        pinned = ", ".join(who) if len(who) <= 2 else f"{len(who)} of {len(sc.read)} projects"
        version = k.versions[0] if len(k.versions) == 1 else f"{len(k.versions)} versions"
        more = f" ({len(k.serious)} high or critical)" if k.serious and len(k.serious) < len(k.ids) else ""
        cards.append(
            f'<a class="exc" href="/advisory/{E(k.worst_id)}/"><div class="top2"><span class="pk">{E(package_label(k.ecosystem, k.name))}</span>'
            f'<span class="sev {E(k.worst)}">{E(k.worst.upper())}</span></div><p class="eco">{E(eco_label(k.ecosystem))} · '
            f'<span class="mono">{E(version)}</span></p><dl>'
            f"<div><dt>Advisories in limbo</dt><dd>{len(k.ids):,}{more}</dd></div>"
            f"<div><dt>Pinned by</dt><dd>{E(pinned)}</dd></div>"
            f"<div><dt>Fix released</dt><dd>{E(k.fix) if k.fix else 'yes'}</dd></div>"
            f"<div><dt>Public for</dt><dd>{fmt_days(days_since(k.oldest, now))}</dd></div></dl>"
            f'<span class="go">{E(k.worst_id)} →</span></a>'
        )
    names = ", ".join(E(project_label(p.repo)) for p in sc.read)
    return f"""<section class="wrap s" id="examples"><div class="intro"><h2>Real packages, right now</h2>
<p class="sub">The packages behind that number, in the dependency files of the projects named. Their maintainers published
each advisory and shipped the fix. None is in GitHub’s reviewed database or OSV yet, so the scanners that read them report
these versions as clean, and nothing tells the teams using them to upgrade.</p></div>
<div class="ex">{"".join(cards)}</div>
<p class="floor">Checked {E(stamp(sc.scanned_at))} against today’s feed: {names}.
<a href="/popular/">Every project, its commit and its count</a>. To watch the scanners side by side on a few of these
packages, see our <a href="{POC_URL}">public proof repository</a> and <a href="{POC_RUNS}">its daily run</a>.</p></section>"""


def popular_data(sc: Showcase) -> str:
    """The numbers behind /popular/, so anyone can recount them (CC BY 4.0, like the feed)."""
    return json.dumps(
        {
            "scanned_at": sc.scanned_at,
            "tool": sc.tool,
            "advisories": len(sc.ids),
            "high_or_critical": len(sc.serious),
            "projects": [
                {
                    "repo": p.repo,
                    "commit": p.commit,
                    "dependencies": p.dependencies,
                    "advisories": sorted(p.ids),
                    "high_or_critical": sorted(p.serious),
                }
                | ({"error": p.error} if p.error else {})
                for p in sc.projects
            ],
            "attribution": ATTRIBUTION,
        },
        indent=1,
    )


def popular(sc: Showcase) -> str:
    rows = "".join(
        f'<tr><th scope="row"><a href="https://github.com/{E(p.repo)}">{E(p.repo)}</a></th>'
        + (
            f'<td colspan="4" class="muted">couldn’t be read today: {E(p.error)}</td></tr>'
            if p.error
            else f'<td class="mono"><a href="https://github.com/{E(p.repo)}/tree/{E(p.commit or "")}">{E((p.commit or "")[:7])}</a></td>'
            f'<td class="n">{p.dependencies:,}</td><td class="n">{len(p.ids):,}</td><td class="n">{len(p.serious):,}</td></tr>'
        )
        for p in sorted(sc.projects, key=lambda p: (p.error is not None, -len(p.ids), p.repo.lower()))
    )
    body = f"""<header class="top">{header("")}</header>
<main class="wrap"><div class="head"><div><p class="eyebrow">How the home page’s number is made</p>
<h1 class="page">Popular projects, today</h1>
<p class="sub lead">Every day we read the dependency files of {len(sc.projects)} popular open-source projects and check them
against the limbo feed. On {E(stamp(sc.scanned_at))}: <strong>{len(sc.ids):,} advisories in limbo, {len(sc.serious):,}
high or critical</strong>, in {len(sc.affected)} of the {len(sc.read)} projects we could read.</p></div></div>
<section class="s"><div class="two"><div class="prose">
<h2 class="sm">How we count</h2><ul>
<li><strong>Which projects.</strong> The <a href="{PROJECTS_FILE}">list</a> was chosen on 2026-11-15 for popularity, before
we scanned it; five of the projects were also in an <a href="{COMPARE}">earlier comparison</a>. It includes projects with
few advisories in limbo or none, and changes only in a commit of its own.</li>
<li><strong>Which files.</strong> A shallow copy of each project’s default branch, only its lockfiles and the manifests next
to them, without test fixtures and vendored code. OSV-Scanner lists the dependencies, as <span class="mono">limbowatch scan</span>
reads them.</li>
<li><strong>Which advisories.</strong> Each pinned version is matched against the day’s feed with the watcher’s own code.
Only certain matches count, and only advisories that name a fixed version. An advisory counts once in the total, however
many projects pin it.</li>
<li><strong>Why scanners report none.</strong> Every one of them is waiting for GitHub’s review: not in GitHub’s reviewed
database and not in OSV, which is what Dependabot, OSV-Scanner, npm audit and pip-audit read. We re-check that daily
(<a href="/methodology/">methodology</a>).</li></ul>
<h2 class="sm">What it doesn’t say</h2><ul>
<li>A pinned version isn’t necessarily exploitable: the vulnerable code may not be used, and some of these files only build
tests, docs or examples.</li>
<li>It says nothing against these projects. Their maintainers can’t act on what their scanners don’t show; that’s the gap.</li>
<li>Counts are by package name; <span class="mono">limbowatch scan</span> on the same files can find a few more, through
source repositories.</li></ul>
<p>Rerun it: clone a project and run <span class="mono">limbowatch scan .</span>. The numbers for every project, with
each advisory’s ID: <a href="/popular/data.json">data.json</a> (CC BY 4.0).</p></div>
<div><table class="eco"><thead><tr><th scope="col">Project</th><th scope="col">Commit</th><th scope="col" class="n">Dependencies</th>
<th scope="col" class="n">In limbo</th><th scope="col" class="n">High or critical</th></tr></thead><tbody>{rows}</tbody></table></div></div></section>
</main>
{footer()}"""
    return page(
        "Popular projects, today · limbo.watch",
        f"{len(sc.ids):,} advisories in limbo in the dependency files of {len(sc.read)} popular open-source projects, which "
        "scanners reading GitHub’s database or OSV don’t report yet.",
        body,
        "/popular/",
    )


def home(items: list[Item], m: dict[str, Any], now: datetime, proof: Proof | None = None,
         showcase: Showcase | None = None) -> str:  # fmt: skip
    li, cov = m["in_limbo"], m["coverage"]
    flow = m.get("flow_7d") or {}
    pend = pending(items)
    ages = [a for i in pend if (a := days_since(i.adv.published_at, now)) is not None]
    sev = li["by_severity"]
    cols, undated = queue_cols(pend, now)
    fresh = sorted(pend, key=lambda i: i.adv.published_at or now, reverse=True)[:LIST_ROWS]
    # Old advisories GitHub never backfilled would fill this list (some date from 2019), so it covers the last year.
    recent = [i for i in pend if (days_since(i.adv.published_at, now) or 0) <= 365]
    oldest = sorted(recent, key=lambda i: i.adv.published_at or now)[:LIST_ROWS]
    count = f"{li['count']:,}"
    no_cve = li["by_cve"].get(CveLabel.NONE.value, 0)
    fixed_pct = round(100 * sum(1 for i in pend if has_fix(i)) / len(pend)) if pend else 0

    def lst(title: str, rows: list[Item]) -> str:
        body = (
            "".join(
                f'<a class="li" href="/advisory/{E(i.adv.ghsa_id)}/"><span class="adot" aria-hidden="true"></span>'
                f'<span class="m"><strong>{E(pkg_names(i))}</strong> <span class="muted">{E(eco_names(i))}</span><br>'
                f'<small><span>{E(i.adv.ghsa_id)}</span><span class="sep">, </span>'
                f"<span>{E(cves(i) or CVE_TEXT[CVE_KEY[i.assessment.cve_label]].lower())}</span></small></span>"
                f'<span class="r">{E((i.adv.severity or "unknown").capitalize())}<br>{fmt_days(days_since(i.adv.published_at, now))}</span></a>'
                for i in rows
            )
            or '<p class="li muted">None right now.</p>'
        )
        return f'<div class="card list"><h3>{title}</h3>{body}</div>'

    updated = stamp(m["generated_at"])
    flow_html = (
        f'<p class="flow">In the last {flow["days"]} days, maintainers published <strong>{flow["published"]:,}</strong> new '
        f"advisories in the repositories we watch. GitHub reviewed <strong>{flow['reviewed']:,}</strong> of the ones waiting.</p>"
        if flow
        else ""
    )
    body = f"""<div class="hx">{header("")}
<section class="wrap hx-body">
<div class="hx-q"><h1>Fixed upstream.<br>Still clean in your scanner.</h1>
<p class="hx-lede">Right now, <strong>{count}</strong> security advisories are published by their maintainers but not yet in
the databases Dependabot, npm audit and OSV-Scanner read. <a href="/tracker/?fix=yes"><strong>{fixed_pct}%</strong> already name a fixed version</a>.
Until GitHub reviews them, nothing alerts you, so nothing gets upgraded. Limbowatch finds the ones in your dependencies.</p>
<div class="hx-cta"><a class="btn light" href="#fix">Add it to your CI</a><a class="btn ghost" href="/check/">Check a package</a></div>
<p class="hx-meta">Live count, re-checked daily, updated {E(updated)}.</p></div>
{showcase_pair(showcase) or proof_pair(proof)}
</section></div>
<main>
{showcase_section(showcase, now) or examples_section(items, now)}
<section class="wrap s" id="gap"><div class="intro"><h2>What happens after a maintainer publishes an advisory</h2>
<p class="sub">One advisory, day by day, at October 2026’s median wait for review: {REVIEW_MEDIAN} days. Drag the slider,
or press play.</p></div>
{gap_figure()}</section>

<section class="wrap s" id="now"><div class="now">
<div class="now-n"><p class="huge">{count}</p><p class="huge-l">advisories in limbo right now</p></div>
<div class="now-t">{flow_html}
<dl class="stats3"><div><dt>Critical or high</dt><dd>{sev["critical"] + sev["high"]:,}</dd></div>
<div><dt>Median wait so far</dt><dd>{fmt_days(li["age_days_median"])}</dd></div>
<div><dt>Waiting over 90 days</dt><dd>{sum(1 for x in ages if x > 90):,}</dd></div></dl>
<blockquote class="gh"><p>“Since mid-April… we have not consistently met our internal goals for publication.”</p>
<footer>GitHub, on its advisory review, <a href="{GITHUB_BLOG}">June 2026</a></footer></blockquote></div></div>
{queue_figure(cols, undated)}
<p class="floor"><strong>Every number is a floor.</strong> We watch {cov["watchlist_repos"]:,} upstream repositories, including
the source repos of the 10,000 most-used packages in each ecosystem; {cov["on_schedule"]:,} are up to date.
<a href="/methodology/#coverage">How coverage works</a></p>
<div class="proof"><div><h3>Dependabot saw every package, and alerted on none</h3>
<p>In November 2026 we gave GitHub’s Dependabot the dependency files of 13 popular open-source projects. It raised 2,020
alerts, none for the advisories in limbo there, though each affected package was in GitHub’s own dependency graph.
Rechecked with each ecosystem’s own version library: <strong>1,080 confirmed findings</strong> from 277 advisories, 262 of them
critical or high, only 95 with a CVE.</p>
<p class="links"><a href="{COMPARE}">The 13-project comparison</a><a href="{FINDINGS_URL}#f-112">How each finding was checked</a></p></div>
<div class="vs" role="img" aria-label="Dependabot alerts for these findings: 0. Confirmed by Limbowatch: 1,080.">
<div><span>Dependabot alerts</span><b class="zero">0</b></div><div class="lw"><span>Confirmed in limbo</span><b>1,080</b></div></div></div>
</section>

<section class="wrap s" id="audit"><div class="intro"><h2>Compliant, and exposed</h2>
<p class="sub">Remediation deadlines usually start when your scanner alerts. For an advisory in limbo, that’s weeks after
it went public, and the audit trail still says you were on time. Under PCI DSS the month starts at the fix’s release, so
the wait uses up the deadline itself.</p>
<p class="links"><a href="/compliance/">SOC 2, PCI DSS and CISA’s BOD 26-04, with sources</a></p></div></section>

<section class="wrap s" id="fix"><div class="intro"><h2>The simple part: one step in CI</h2>
<p class="sub">Limbowatch doesn’t shorten GitHub’s queue. It checks your lockfiles against every advisory waiting in it, on
every build, so you hear about an advisory the day it’s published.</p></div>
<div class="fix">{ci_tabs()}
<ul class="gets">
<li><strong>Where your team already looks.</strong> Inline on the pull request line through code scanning, Code Quality and
the test summary in GitLab merge requests, and a job summary with the upgrade that clears each finding.</li>
<li><strong>Issues that keep up.</strong> One issue per advisory and package in GitLab, GitHub, Gitea or Forgejo, updated when a CVE
is assigned or GitHub reviews it, and closed once you’ve upgraded.</li>
<li><strong>Private.</strong> Your lockfiles are read inside the job, and the limbo feed is downloaded whole, so limbo.watch
learns nothing about your project.</li>
<li><strong>Standalone, if your company needs it.</strong> New: no feed at all, or a feed you build on your own CI, with
nothing from limbo.watch. <a href="/scan/standalone/">Run it standalone</a></li>
<li><strong>Open source, alpha.</strong> Release {RELEASE}, Apache-2.0. <a href="/scan/#choose">Every way to run it</a> or
<a href="{WATCHER_DOC}">read the guide</a>.</li></ul></div>
{shot("github-pr-inline", "A GitHub pull request on the demo app: the line that adds scapy 2.7.0 gets a code scanning alert for an advisory in limbo.", narrow=True)}
</section>

<section class="wrap s" id="look"><h2>Look it up</h2>
{find_form()}
<div class="cols">{lst("Newly published", fresh)}{lst("Longest waiting, published this past year", oldest)}</div>
<div class="two" style="margin-top:56px"><div><h3 class="h3">By ecosystem</h3>
<p class="sub">Advisories in limbo by package ecosystem, and how long they’ve waited so far.</p>{eco_table(pend, now)}</div>
<div><h3 class="h3">By CVE state</h3>
<p class="sub">{no_cve:,} of {count} have no CVE at all, so tools that start from CVEs can’t see them either.</p>{cve_split(m)}</div></div>
<p class="links"><a href="/tracker/">All {count} in the tracker</a><a href="/feed/">The limbo feed (OSV)</a>
<a href="/feed/critical.atom">Atom: new critical and high</a></p></section>

<section class="wrap s"><h2>If you’re not the one running CI</h2><div class="paths">
<div><h3>If you maintain a project</h3><p>Request a CVE when you publish, and fill in both the affected range and the fixed
version, so scanners can match your advisory the day it’s reviewed.</p>
<p class="links"><a href="/quality/">Advisories scanners can’t match</a><a href="/methodology/#maintainers">What helps</a></p></div>
<div><h3>If you’re writing about it</h3><p>Dated numbers you can cite, charts you can reuse, the method behind each
number, and someone to ask.</p>
<p class="links"><a href="/press/">Press and research</a><a href="{REPORT_URL}">The October 2026 report</a></p></div>
<div><h3>If you want the backstory</h3><p>One critical advisory, published in June 2026, that scanners still can’t
match months later.</p>
<p class="links"><a href="/why/">Why I built it</a><a href="/methodology/">Methodology</a></p></div></div></section>
</main>
{footer()}{SEARCH_JS}{HOME_JS}"""
    return page(
        "limbo.watch: security advisories your scanner can’t see yet",
        f"{li['count']:,} published security advisories are waiting for GitHub review, invisible to Dependabot, npm audit "
        "and OSV-Scanner. Track them, or catch them in CI.",
        body,
        "/",
        {
            "@context": "https://schema.org",
            "@graph": [{k: v for k, v in dataset_ld(m).items() if k != "@context"}, WEBSITE_LD],
        },
    )


def compliance(m: dict[str, Any]) -> str:
    """For security and compliance leads: when remediation clocks start, and what limbo does to them (F-134, F-156)."""
    body = f"""<header class="top">{header("compliance")}</header>
<main class="wrap">
<div class="head"><div><p class="eyebrow">For security and compliance leads</p>
<h1 class="page">Compliant, and exposed.</h1>
<p class="sub lead">Remediation deadlines usually start when your scanner detects a vulnerability. For an advisory in limbo,
that’s weeks after it went public. You fix it on time by your policy, and the code was exposed the whole while.</p></div></div>

<section class="s" id="clocks"><div class="intro"><h2>Three clocks</h2>
<p class="sub">At October 2026’s median wait for GitHub’s review ({REVIEW_MEDIAN} days), on a 60-day axis from the day the
maintainers published the advisory and the fix.</p></div>
{clocks()}</section>

<section class="s" id="frameworks"><div class="fw">
<div><h3>SOC 2</h3><blockquote>“susceptibilities to newly discovered vulnerabilities”</blockquote>
<p>Criterion CC7.1 asks you to detect them, and its points of focus include scanning and fixing what scans find “on a
timely basis”. It sets no number of days: your policy does, and it usually counts from the scanner’s alert. No alert, no
clock, so a fix weeks after publication still looks on time.</p>
<p class="small muted"><a href="{TSC_URL}">AICPA, 2017 Trust Services Criteria</a>, CC7.1</p></div>
<div><h3>PCI DSS</h3><blockquote>“within one month of release”</blockquote>
<p>Requirement 6.3.3: patches for critical vulnerabilities. The month runs from the fix’s release, not from detection, so
the wait for review uses it up: at the October median your scanner speaks up with {30 - REVIEW_MEDIAN} days left, and for
{OVER_30D}% of October’s reviews the month was over first.</p>
<p class="small muted"><a href="{PCI_FAQ}">PCI SSC FAQ 1597</a> (May 2025)</p></div>
<div><h3>US federal agencies: BOD 26-04</h3><blockquote>“whichever comes first”</blockquote>
<p>CISA’s directive of June 2026 starts the clock when the agency identifies the vulnerability on an asset, or when it’s
listed in the KEV catalog, then allows 3 to 60 days by exposure and impact. Identification is the scanner’s job, so here
too the clock waits for the review.</p>
<p class="small muted"><a href="{BOD_2604}">CISA BOD 26-04</a>, Table 1</p></div></div></section>

<section class="s" id="helps"><div class="intro"><h2>What helps</h2></div><div class="fw">
<div><h3>Alert at publication</h3><p>Run Limbowatch in CI, so detection is the day the advisory goes public, not the day
it’s reviewed. Your policy’s clock then starts when the risk does.</p></div>
<div><h3>Keep the evidence</h3><p>Each run writes JSON, SARIF and JUnit reports with dates, so you can show what you
knew and when.</p></div>
<div><h3>Track it like any finding</h3><p>Limbowatch opens one issue per advisory, updates it when a CVE is assigned or
GitHub reviews it, and closes it once you’ve upgraded.</p></div></div>
<p class="links"><a href="/scan/">Add it to your CI</a><a href="{POC_URL}">The public proof repository</a>
<a href="/#examples">Real packages in limbo now</a></p>
<p class="small muted">How the frameworks are worded, with sources; this isn’t audit advice. Ask your auditor how they
treat advisories before review. Review times from the <a href="{REPORT_URL}">October 2026 report</a>; the frameworks are
read in the research log, <a href="{FINDINGS_URL}#f-134">F-134</a> and <a href="{FINDINGS_URL}#f-156">F-156</a>.</p></section>
</main>
{footer()}"""
    return page(
        "Compliant, and exposed · limbo.watch",
        "SOC 2, PCI DSS and CISA BOD 26-04 count remediation deadlines from detection or a fix's release; an advisory "
        "waiting for GitHub's review delays the alert, and the clock with it.",
        body,
        "/compliance/",
    )


# --- tracker ----------------------------------------------------------------------------------------


def tracker_data(items: list[Item], events: list[dict[str, Any]], now: datetime) -> dict[str, Any]:
    by_id = {i.adv.ghsa_id: i for i in items}
    left: dict[str, dict[str, Any]] = {}
    for e in sorted(events, key=lambda e: e["at"]):
        if not e["event"].startswith("in limbo -> "):
            continue
        at = datetime.fromisoformat(e["at"].replace("Z", "+00:00"))
        i = by_id.get(e["ghsa_id"])
        if i is None or now - at > LEFT_WINDOW or i.assessment.status is Status.LIMBO:
            continue
        r = row(i, now)
        r.update(to=LEFT_TEXT.get(e["event"].removeprefix("in limbo -> "), e["event"]), at=e["at"][:10])
        r["age"] = None if i.adv.published_at is None else round((at - i.adv.published_at).total_seconds() / 86400, 1)
        left[i.adv.ghsa_id] = r
    return {
        "generated_at": now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "pending": [row(i, now) for i in pending(items)],
        "permanent": [row(i, now) for i in permanent(items)],
        "left": list(left.values()),
    }


def tracker(m: dict[str, Any], data: dict[str, Any]) -> str:
    li, sev = m["in_limbo"], m["in_limbo"]["by_severity"]
    updated = stamp(m["generated_at"])
    legend = "".join(
        f'<div class="card"><p class="t"><span class="cd {k}" aria-hidden="true"></span>{E(CVE_TEXT[k])}</p><p class="d">{d}</p></div>'
        for k, d in [
            ("none", "No CVE ID on the advisory, and no record in the CVE List refers to it. Neither GitHub-based nor CVE-based tools know it exists."),
            ("rbp", "The advisory cites a CVE ID whose record isn’t published. Looking the ID up returns nothing."),
            ("pub", "CVE-based tools can find it. GitHub- and OSV-based scanners still can’t, until GitHub reviews it."),
            ("cna", "Another CNA, usually VulnCheck, published a CVE pointing to the advisory, which doesn’t cite it."),
        ]
    )  # fmt: skip
    cve_opts = "".join(f'<option value="{k}">{E(v)}</option>' for k, v in CVE_TEXT.items() if k != "other")
    body = f"""<header class="top">{header("tracker")}</header>
<main class="wrap">
<div class="head"><div><p class="eyebrow">Updated {E(updated)}</p>
<h1 class="page"><b>{li["count"]:,}</b> advisories in limbo</h1>
<p class="sub" style="max-width:640px">Published by maintainers on GitHub, in ecosystems GitHub reviews, but not yet in GitHub’s
reviewed database or OSV.</p></div>
<dl class="sevs"><div><dt>Critical</dt><dd>{sev["critical"]:,}</dd></div><div><dt>High</dt><dd>{sev["high"]:,}</dd></div>
<div><dt>Medium</dt><dd>{sev["medium"]:,}</dd></div><div><dt>Low</dt><dd>{sev["low"]:,}</dd></div></dl></div>
<div class="tabs" role="tablist" aria-label="Which advisories">
<button role="tab" aria-selected="true" data-tab="pending">Pending<span class="lg"> review</span> <span class="n">{len(data["pending"]):,}</span></button>
<button role="tab" aria-selected="false" data-tab="permanent"><span class="lg">Likely permanent</span><span class="sm">Permanent</span> <span class="n">{len(data["permanent"]):,}</span></button>
<button role="tab" aria-selected="false" data-tab="left">Left limbo<span class="lg">, last 30 days</span> <span class="n">{len(data["left"]):,}</span></button></div>
<form class="filters" role="search" id="filters">
<label class="q">Package, repository or ID<input id="q" type="search" placeholder="e.g. sanitize-html, GHSA-…, CVE-2026-…" autocomplete="off"></label>
<button type="button" class="ftoggle" id="ftoggle" aria-expanded="false">Filters</button>
<label>Ecosystem<select id="eco"><option value="">All</option></select></label>
<label>Severity<select id="sev"><option value="">All</option><option value="critical">Critical</option><option value="high+">High or above</option>
<option value="medium+">Medium or above</option><option value="low">Low</option></select></label>
<label>CVE state<select id="cve"><option value="">All</option>{cve_opts}</select></label>
<label>Published<select id="pub"><option value="">Any time</option><option value="30">Last 30 days</option><option value="90">Last 90 days</option>
<option value="365">Last year</option></select></label>
<label>Fix<select id="fix"><option value="">Any</option><option value="yes">Fix released</option><option value="no">No fixed version</option></select></label>
<label>Sort<select id="sort"><option value="new">Newest</option><option value="sev">Severity, then wait</option><option value="old">Waiting longest</option></select></label>
</form>
<div class="tbl"><table><thead><tr><th scope="col">Package</th><th scope="col">Advisory</th><th scope="col">Severity</th>
<th scope="col" id="h-cve">CVE</th><th scope="col" id="h-wait">Waiting</th><th scope="col">Fixed in</th></tr></thead>
<tbody id="rows"><tr><td colspan="6" class="muted">Loading…</td></tr></tbody></table></div>
<div class="pager"><span id="shown"></span><span class="b"><button id="prev" type="button">Previous</button>
<button id="next" type="button">Next</button><a class="btn solid" href="/feed/">Download as OSV</a></span></div>
<p class="muted" style="font-size:var(--fs-s);margin-top:8px">Ranges and fixed versions are as entered by maintainers and haven’t been reviewed.</p>
<section style="margin-top:72px"><h2 class="sm">What the CVE states mean</h2><div class="legend">{legend}</div></section>
</main>
{footer(f"Watchlist {m['coverage']['watchlist_repos']:,} repositories, {m['coverage']['on_schedule']:,} up to date on their schedule. Every number is a floor. ")}
<script type="application/json" id="cve-text">{json.dumps(CVE_TEXT)}</script>
<script src="/assets/tracker.js?v={_v(TRACKER_JS)}" defer></script>"""
    return page(
        "Security advisories waiting for GitHub review · limbo.watch",
        f"{li['count']:,} security advisories published on GitHub and waiting for review: filter by package, ecosystem, severity and CVE state.",
        body,
        "/tracker/",
    )


# --- package checker ------------------------------------------------------------------------------


def check_page(m: dict[str, Any]) -> str:
    body = f"""<header class="top">{header("check")}</header>
<main class="wrap">
<div class="head"><div><p class="eyebrow">npm, PyPI, crates.io and Maven. Data updated {E(stamp(m["generated_at"]))}.</p>
<h1 class="page">Check a package and its dependencies</h1>
<p class="sub lead" style="max-width:720px">Type a package. The checker resolves its whole dependency tree and checks every
package in it against the advisories in limbo: published by maintainers, not yet in the databases Dependabot, npm
audit and OSV-Scanner read.</p></div></div>
<form class="find wide" role="search" id="check-form"><label for="chk-name">Package</label>
<div><input id="chk-name" type="search" placeholder="e.g. react, django, serde, org.springframework:spring-web" autocomplete="off"
 spellcheck="false" required>{eco_select("chk-eco")}<input id="chk-version" type="text" placeholder="Version (optional)"
 autocomplete="off" spellcheck="false" aria-label="Version (optional)"><button type="submit">Check</button></div>
<p class="alt">Without a version, the checker uses the newest release.</p></form>
<div id="check-out" aria-live="polite"></div>
<section class="s"><div class="note" style="max-width:860px"><h3>What it checks, and what it doesn’t</h3><ul>
<li>The dependency tree comes from <a href="https://deps.dev">deps.dev</a>, resolved for the package on its own. Your
browser asks deps.dev directly, so limbo.watch doesn’t see what you check. Your own lockfile may resolve other versions:
to check exactly what you install, run <a href="/scan/"><span class="mono">limbowatch scan</span></a> on your project.</li>
<li>Only advisories in limbo are checked. Advisories GitHub has reviewed already reach your usual scanner.</li>
<li>Each package is matched by name and version, with the same rules as <span class="mono">limbowatch scan</span>. A range
that can’t be read exactly, or that contradicts its own fixed version, is shown as “possibly affected”, never passed
silently. Ranges are as entered by maintainers and haven’t been reviewed.</li>
<li>Advisories whose package name is unusable are matched by <span class="mono">limbowatch scan</span> through the
package’s source repository; this page can’t do that.</li>
<li>deps.dev resolves trees for npm, PyPI, crates.io and Maven. For Go, RubyGems, Packagist and NuGet, use
<span class="mono">limbowatch scan</span> or <a href="/tracker/">search the tracker</a>.</li>
</ul></div></section></main>
{footer()}
<script src="/assets/check.js?v={_v(check.SCRIPT)}" defer></script>"""
    return page(
        "Check a package for unreviewed security advisories · limbo.watch",
        "Check a package and its whole dependency tree against security advisories your scanner can’t see yet: "
        "npm, PyPI, crates.io and Maven.",
        body,
        "/check/",
    )


# --- advisory pages ---------------------------------------------------------------------------------


def advisory(i: Item, events: list[dict[str, Any]], now: datetime, related: list[Item] | None = None) -> str:
    a, f, s = i.adv, i.facts, i.assessment
    age = days_since(a.published_at, now)
    perm = s.likely_permanent
    pill = "Likely permanent: GitHub doesn’t review this ecosystem" if perm else f"In limbo for {fmt_days(age)}"
    # An advisory that left limbo keeps its page (links to it never break) and says how it left, and when
    gone = s.status is not Status.LIMBO
    exits = sorted((e for e in events if e["event"].startswith("in limbo -> ")), key=lambda e: e["at"])
    left_at = datetime.fromisoformat(exits[-1]["at"].replace("Z", "+00:00")) if exits else None
    waited = (left_at - a.published_at).total_seconds() / 86400 if left_at and a.published_at else None
    if gone:
        pill = {
            Status.REVIEWED: f"Left limbo: reviewed by GitHub after {fmt_days(waited)}",
            Status.DUPLICATE: f"Left limbo after {fmt_days(waited)}: duplicate of a reviewed advisory",
            Status.WITHDRAWN: "Left limbo: withdrawn by the maintainers",
            Status.NOT_PUBLISHED: "Left limbo: no longer published",
        }.get(s.status, f"Left limbo: {s.status.value}")
    pkgs = [p for p in a.packages if package_name(p.ecosystem, p.name)]
    first = pkgs[0] if pkgs else None
    first_name = _name(first).name if first else ""
    sub = (
        f"<strong>{E(first_name)}</strong> on {E(eco_label(first.ecosystem))} · published in "
        f'<a href="https://github.com/{E(a.repo)}">{E(a.repo)}</a>'
        if first
        else f'Published in <a href="https://github.com/{E(a.repo)}">{E(a.repo)}</a>'
    )
    facts: list[tuple[str, str]] = []
    sev = E((a.severity or "unknown").capitalize())
    if a.cvss_score is not None:
        sev += f" · CVSS score {a.cvss_score}"
    vec = a.cvss_v4_vector or a.cvss_v3_vector
    facts.append(("Severity", sev + (f'<small class="mono">{E(vec)}</small>' if vec else "")))
    for p in pkgs or a.packages:
        pn = _name(p)
        name = f" ({E(pn.name)})" if len(pkgs) > 1 and pn.name else ""
        if pn.raw and (pn.cleaned or not pn.valid):
            note = (
                "Cleaned up for matching."
                if pn.valid
                else f"Doesn’t look like a valid {E(eco_label(p.ecosystem))} package name, so scanners can’t match it. "
                f'<a href="/quality/#{E(quality_anchor(a.repo))}">How to fix it</a>'
            )
            facts.append(
                (f"Package name{name}", f'<span class="mono">{E(pn.raw)}</span><small>As entered. {note}</small>')
            )
        facts.append(
            (
                f"Affected versions{name}",
                f'<span class="mono">{E(p.vulnerable_version_range or "not stated")}</span>'
                "<small>As entered by the maintainer. Not reviewed."
                + (
                    " Scanners can’t read this range. "
                    f'<a href="/quality/#{E(quality_anchor(a.repo))}">How to fix it</a>'
                    if pn.name and osv_ranges(p.ecosystem, p.vulnerable_version_range, p.patched_versions) is None
                    else ""
                )
                + "</small>",
            )
        )
        facts.append((f"Fixed in{name}", f'<span class="mono">{E(p.patched_versions or "not stated")}</span>'))
    if f.cited_cve:
        state = {"RESERVED": "reserved, record not published", "PUBLISHED": "published", "REJECTED": "rejected"}.get(
            f.cited_cve_state or "", (f.cited_cve_state or "state unknown").lower()
        )
        note = (
            "<small>The ID is public but empty: looking it up returns nothing. The CVE Program expects publication within 72 hours.</small>"
            if f.cited_cve_state == "RESERVED"
            else ""
        )
        facts.append(("CVE", f'<span class="mono">{E(f.cited_cve)}</span> · <strong>{E(state)}</strong>{note}'))
    else:
        facts.append(("CVE", "None cited by the advisory"))
    facts.append(("GitHub Advisory Database", "Not reviewed" if not f.reviewed else "Reviewed"))
    if f.reviewed_for_other_packages and not f.reviewed and not f.in_osv:
        twins = ", ".join(
            f'<a class="mono" href="https://github.com/advisories/{E(g)}">{E(g)}</a>'
            for g in f.reviewed_for_other_packages
        )
        facts.append(
            (
                "Same CVE, reviewed",
                f"As {twins}, for other packages"
                + (
                    " and for "
                    + ", ".join(f'<span class="mono">{E(n)}</span>' for _, n in f.twin_covered)
                    + ", left out here"
                    if f.twin_covered
                    else ""
                )
                + ". Scanners report it there, not for the packages above.",
            )
        )
    facts.append(("OSV.dev", "Not present" if f.in_osv is False else "Present" if f.in_osv else "Not checked"))
    facts.append(
        (
            "Other CVEs pointing here",
            ", ".join(f'<span class="mono">{E(c)}</span>' for c in f.uncited_cves) + " (published by another CNA)"
            if f.uncited_cves
            else "None found in the CVE List",
        )
    )
    if f.nvd_status:
        facts.append(("NVD", E(f.nvd_status)))
    facts_html = "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in facts)

    steps: list[tuple[str, str, str, str]] = []  # (kind, when, heading, detail)
    if a.published_at:
        steps.append(("done", a.published_at.strftime("%Y-%m-%d %H:%M UTC"), "Published by the maintainers",
                      f"Cites {E(f.cited_cve)}" if f.cited_cve else "No CVE cited"))  # fmt: skip
    seen = stamp(i.first_seen)
    if gone:
        steps.append(("done", seen, "First seen by Limbowatch", "In limbo"))
    for e in sorted(events, key=lambda e: e["at"]):
        if e["event"].startswith("in limbo -> "):
            how = LEFT_TEXT.get(e["event"].removeprefix("in limbo -> "), e["event"])
            steps.append(("done", stamp(e["at"]), how, f"Left limbo after {fmt_days(waited)}" if waited else ""))
        elif e["event"] != "first seen":
            steps.append(("done", stamp(e["at"]), "Change recorded", E(e["event"])))
    state_bits = [
        "CVE still reserved" if f.cited_cve_state == "RESERVED" else "",
        "not reviewed" if not f.reviewed else "",
        "not in OSV" if f.in_osv is False else "",
    ]
    if not gone:
        steps.append(("now", seen, "First seen by Limbowatch", " · ".join(b for b in state_bits if b)))
        if f.cited_cve_state == "RESERVED":
            steps.append(("todo", "Waiting", "CVE record published", ""))
        if perm:
            steps.append(("todo", "Not expected", "Reviewed by GitHub", "GitHub doesn’t review this ecosystem"))
        else:
            steps.append(("todo", "Waiting", "Reviewed by GitHub", ""))
            steps.append(("todo", "Waiting", "In OSV; scanners can see it", ""))
    lis = []
    for n, (kind, when, head, detail) in enumerate(steps):
        last = n == len(steps) - 1
        dot = {"done": "<b></b>", "now": '<b class="o"></b>', "todo": '<b class="p"></b>'}[kind]
        line = "" if last else ('<i class="p"></i>' if kind == "todo" or steps[n + 1][0] == "todo" else "<i></i>")
        pad = ' style="padding-bottom:0"' if last else ""
        lis.append(
            f'<li><div class="rail" aria-hidden="true">{dot}{line}</div><div class="step"{pad}>'
            f'<p class="w">{E(when)}</p><p class="h{" p" if kind == "todo" else ""}">{E(head)}</p>'
            + (f'<p class="d">{detail}</p>' if detail else "")
            + "</div></li>"
        )
    raw_fix = (first.patched_versions or "").strip() if first else ""
    fix = fixed_versions(raw_fix)
    if first and fix and len(fix) == 1:
        advice = f"Upgrade to {E(fix[0])} or later."
    elif first and fix:
        advice = f"Upgrade to the fixed version for your release line: {E(', '.join(fix))}."
    elif first and not no_fix(raw_fix):
        advice = f"The fixed-version field says “{E(raw_fix)}”. Check the advisory for which version fixes it."
    elif first:
        advice = "No fixed version is listed yet. Check the advisory for workarounds."
    else:
        advice = "The advisory doesn’t name a package. Check it for the affected component."
    scanners = "probably never will" if perm else "won’t flag this yet"
    tail = f"Dependabot, npm audit and OSV-Scanner {scanners}."
    if s.status in (Status.REVIEWED, Status.DUPLICATE):
        tail = "It’s in GitHub’s reviewed database now, so Dependabot, npm audit and OSV-Scanner can report it."
    elif s.status is Status.WITHDRAWN:
        advice, tail = "The maintainers withdrew this advisory.", "Check it on GitHub for why."
    elif s.status is Status.NOT_PUBLISHED:
        advice, tail = "This advisory is no longer published on GitHub.", ""
    record = (
        ""
        if gone
        else '<p class="muted" style="margin-top:24px;font-size:var(--fs-xs)">Machine-readable record: '
        f'<a class="mono" href="/feed/{E(a.ghsa_id)}.json">feed/{E(a.ghsa_id)}.json</a></p>'
    )
    who = f"If you use {E(first_name)} {E(first.vulnerable_version_range or '')}" if first else "If you’re affected"
    fixbar = (
        f'<div class="fixbar"><p><strong>Fixed in {E(", ".join(fix))}.</strong> {tail} '
        '<a href="/scan/">Find it in your project</a></p></div>'
        if fix and not gone
        else ""
    )
    body = f"""<header class="top">{header("tracker")}</header>
<main class="wrap">
<nav class="crumb" aria-label="Breadcrumb"><a href="/tracker/">Tracker</a>{f" / {E(eco_label(first.ecosystem))} / {E(first_name)}" if first else ""}</nav>
<div class="adv-head"><div style="min-width:0"><p class="pill{" done" if gone else ""}"><i aria-hidden="true"></i>{E(pill)}</p>
<h1 class="ghsa">{E(a.ghsa_id)}</h1><p class="sub">{sub}</p></div>
<a class="btn solid" style="min-height:48px" href="{E(a.html_url)}">Read the advisory on GitHub ↗</a></div>
{fixbar}
<div class="adv-body">
<section style="flex:3 1 560px"><h2 class="xs">Facts</h2><dl class="facts card">{facts_html}</dl>
<div class="advice"><h2>{who.strip()}</h2><p>{advice} {tail}</p></div></section>
<section style="flex:2 1 340px"><h2 class="xs">Timeline</h2><ol class="steps">{"".join(lis)}</ol>{record}</section>
</div></main>
{related_html(a.repo, related or [])}{footer("We show facts only; the advisory’s title, description and credits are on GitHub. ")}"""
    title, description = advisory_meta(i, first_name, first.ecosystem if first else None, pill, gone, age, now)
    crumbs = {
        "@context": "https://schema.org",
        "@type": "BreadcrumbList",
        "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": "limbo.watch", "item": SITE + "/"},
            {"@type": "ListItem", "position": 2, "name": "Tracker", "item": SITE + "/tracker/"},
            {"@type": "ListItem", "position": 3, "name": a.ghsa_id},
        ],
    }
    return page(title, description, body, f"/advisory/{a.ghsa_id}/", crumbs)


RELATED_ROWS = 8


def related_html(repo: str, related: list[Item]) -> str:
    """Other advisories in limbo from the same repository: what a reader of one usually needs next, and links that
    let search engines reach advisory pages from each other, not only from the sitemap (F-168)."""
    if not related:
        return ""
    rows = sorted(related, key=lambda r: (SEVERITY_ORDER.get(r.adv.severity or "", 9), r.adv.ghsa_id))
    lis = "".join(
        f'<li><a href="/advisory/{E(r.adv.ghsa_id)}/" class="mono">{E(r.adv.ghsa_id)}</a>'
        f"<span>{E(pkg_names(r) or r.adv.repo)}</span><span>{E((r.adv.severity or 'unknown').capitalize())}</span></li>"
        for r in rows[:RELATED_ROWS]
    )
    more = (
        f'<p class="links"><a href="/tracker/?q={quote(repo)}">All {len(related) + 1:,} from {E(repo)} in the '
        "tracker</a></p>"
        if len(related) > RELATED_ROWS
        else ""
    )
    return (
        f'<section class="wrap s related"><h2 class="sm">More advisories in limbo from {E(repo)}</h2>'
        f'<ul class="rel">{lis}</ul>{more}</section>\n'
    )


def advisory_meta(
    i: Item, name: str, ecosystem: str | None, pill: str, gone: bool, age: float | None, now: datetime
) -> tuple[str, str]:
    """An advisory page's title and description, from facts only (never the advisory's own text, F-047): the
    package, its ecosystem, severity, CVE and GHSA IDs, the fix, and how long scanners have missed it. People
    search for a package's vulnerability or for one of its IDs, so those lead (F-168)."""
    a, f = i.adv, i.facts
    name = name or a.repo
    # only an ecosystem OSV knows: for the rest GitHub takes any text, often a sentence (F-168)
    eco = (info(ecosystem).osv or "") if ecosystem else ""
    cve = f.cited_cve or (f.uncited_cves[0] if f.uncited_cves else None)
    sev = (a.severity or "").lower()
    sev = sev if sev in SEVERITY_ORDER else ""
    ids = f"{cve}, {a.ghsa_id}" if cve else a.ghsa_id
    title = f"{name}{f' ({eco})' if eco else ''}: {f'{sev} ' if sev else ''}vulnerability {ids} · limbo.watch"
    fix = fixes(i)[:40]
    what = (
        f"{a.ghsa_id}{f' ({cve})' if cve else ''}: {f'{sev} ' if sev else ''}vulnerability in "
        f"{name}{f' ({eco})' if eco else ''}{f', fixed in {fix}' if fix else ''}."
    )
    if gone:
        return title, f"{what} {pill}."
    if i.assessment.likely_permanent:
        why = "GitHub doesn’t review this ecosystem: most scanners may never report it."
    else:
        why = f"Unreviewed for {fmt_days(age)}: Dependabot, npm audit and OSV-Scanner don’t report it yet."
    return title, f"{what} {why}"


# --- feed -------------------------------------------------------------------------------------------


def feed(m: dict[str, Any], sample: dict[str, Any] | None) -> str:
    li = m["in_limbo"]
    total = li["count"] + m["likely_permanent"]["count"]
    sample_html = E(json.dumps(sample, indent=2, ensure_ascii=False)) if sample else "No records yet."
    sample_id = E(sample["id"]) if sample else "GHSA-…"
    body = f"""<header class="top">{header("feed")}</header>
<main class="wrap">
<div style="padding-top:48px"><p class="eyebrow">OSV schema 1.6 · rebuilt daily · CC BY 4.0</p>
<h1 class="page">The limbo feed</h1>
<p class="sub" style="max-width:680px;font-size:var(--fs-l)">Every advisory in limbo as an OSV record, {total:,} today:
{li["count"]:,} waiting for GitHub’s review, and {m["likely_permanent"]["count"]:,} in ecosystems GitHub doesn’t review. Same
layout as OSV’s own bulk downloads. Use it to see what your scanner can’t yet.</p></div>
<div class="adv-body" style="margin-top:48px">
<section style="flex:3 1 560px"><h2 class="xs">Files</h2><div class="card files">
<div><div class="x"><a class="mono" href="/feed/all.zip">feed/all.zip</a><p>One <span class="mono">GHSA-….json</span> per advisory
in limbo, OSV bulk layout. Byte-stable, so you can diff it.</p></div><a class="btn line" href="/feed/all.zip">Download</a></div>
<div><div class="x"><a class="mono" href="/osv/limbo-db.zip">osv/limbo-db.zip</a><p>The feed split by ecosystem, laid out
as OSV-Scanner’s offline database. Unzip it and scan.</p></div><a class="btn line" href="/osv/limbo-db.zip">Download</a></div>
<div><div class="x"><a class="mono" href="/osv/ecosystems.txt">osv/&lt;Ecosystem&gt;/all.zip</a><p>One zip per OSV ecosystem, the
way OSV serves its own, with the <span class="mono">X-Goog-Hash</span> checksum it sends.</p></div></div>
<div><div class="x"><a class="mono" href="/feed/repos.txt">feed/repos.txt</a><p>Every watched repo with a published
advisory, one per line. Names only, for trackers that poll repos.</p></div></div>
<div><div class="x"><a class="mono" href="/feed/index.json">feed/index.json</a><p>Every ID in the feed, to fetch only what changed.</p></div></div>
<div><div class="x"><a class="mono" href="/feed/{sample_id}.json">feed/&lt;GHSA-ID&gt;.json</a><p>A single record, linked from each advisory page.</p></div></div>
<div><div class="x"><a class="mono" href="/feed/SHA256SUMS.txt">feed/SHA256SUMS.txt</a>, <a class="mono" href="/osv/SHA256SUMS.txt">osv/SHA256SUMS.txt</a><p>SHA-256
checksums of the downloads in each folder, from the same build and attested with them.</p></div></div>
<div><div class="x"><a class="mono" href="/metrics.json">metrics.json</a><p>Today’s counts by severity, CVE state and age, plus coverage.</p></div></div>
</div>
<h2 class="xs" style="margin-top:48px">Use it</h2><ol class="steps" style="display:flex;flex-direction:column;gap:20px">
<li><span class="num">1</span><div style="flex:1;min-width:0"><p style="margin:2px 0 10px;font-weight:600">Download and unpack the feed</p>
<pre>curl -O https://limbo.watch/feed/all.zip
unzip -q all.zip -d limbo</pre>
<p class="ink2" style="margin:10px 0 0;font-size:var(--fs-m)">To check that the download is complete, compare it with the
checksum file next to it (on macOS, <span class="mono">shasum -a 256 -c</span>):</p>
<pre>curl -O https://limbo.watch/feed/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt</pre>
<p class="ink2" style="margin:10px 0 0;font-size:var(--fs-m)">A checksum from this website only shows the file arrived
intact. To check that it is exactly what our build made from <span class="mono">main</span>, signed through GitHub and
Sigstore rather than by this website: <span class="mono">gh attestation verify all.zip --repo limbowatch/limbowatch</span>.
The same works for <span class="mono">SHA256SUMS.txt</span>, <span class="mono">watchlist.json</span>,
<span class="mono">index.json</span> and the OSV zips. If a check fails, the files may be updating (the site is rebuilt at
least once a day): download them again in a few minutes.</p></div></li>
<li><span class="num">2</span><div style="flex:1;min-width:0"><p style="margin:2px 0 10px;font-weight:600">Look for your packages</p>
<pre>jq -r 'select(.affected[].package.name == "sanitize-html") | .id' limbo/*.json</pre></div></li>
<li><span class="num">3</span><div style="flex:1;min-width:0"><p style="margin:2px 0 10px;font-weight:600">Or scan with OSV-Scanner</p>
<pre>curl -O https://limbo.watch/osv/limbo-db.zip
unzip -q limbo-db.zip -d limbo-db
osv-scanner scan source --offline-vulnerabilities \\
  --local-db-path limbo-db -r .</pre>
<p class="ink2" style="margin:10px 0 0;font-size:var(--fs-m)">This checks your dependencies against the limbo feed only, so run it
next to your usual scan: everything it finds is something OSV doesn’t have yet. Tested with OSV-Scanner 2.7.1; 2.7.0 skips npm
lockfile entries that have no <span class="mono">resolved</span> field
(<a href="https://github.com/google/osv-scanner/issues/3177">#3177</a>).
We’re proposing upstream that OSV-Scanner add the feed to a normal scan, rather than building another scanner.</p></div></li></ol></section>
<section style="flex:2 1 380px"><h2 class="xs">One record</h2><pre class="light">{sample_html}</pre>
<div class="note"><h3>What’s in it, and what isn’t</h3><ul>
<li>Facts only: IDs, packages, ranges, severity, CVE state. No titles, descriptions or credits; each record links to the advisory.</li>
<li>Ranges are as entered by maintainers and haven’t been reviewed. Expect some to be wrong. Where one can’t be
converted exactly, it’s left out of <span class="mono">ranges</span> and kept as text, so it can’t raise a false alarm.</li>
<li>Package names are cleaned where the fix is certain: stray spaces and URLs removed, PyPI and Packagist names in their
canonical spelling. The original is kept in <span class="mono">name_as_entered</span>; names that still aren’t valid
have <span class="mono">name_valid: false</span>. Each record’s <span class="mono">quality</span> field sums this up, and
<a href="/quality/">this page</a> lists every one with its fix.</li>
<li>Go packages name their module, as OSV’s Go records do. Where an advisory names a package inside a module, the module
is in <span class="mono">package.name</span> and the package in <span class="mono">ecosystem_specific.imports</span>,
as the Go module proxy reports them.</li>
<li>Most advisories in limbo (C/C++ libraries, applications) name no package OSV has an ecosystem for. Their entries name the
repository as a <span class="mono">GIT</span> package: the versions are kept as entered, with the ecosystem and name the maintainer gave,
and where every version they name is a tag in the repository, OSV <span class="mono">GIT</span> ranges give the commits.
Match them by repository: the <span class="mono">limbowatch scan</span> command does, for git submodules, CMake, Bazel,
vcpkg and Conan dependencies.</li>
<li>An advisory leaves the feed when GitHub reviews it, so OSV takes over.</li>
<li>Licensed CC BY 4.0. Credit “Limbowatch (limbo.watch)” and GitHub, as each record’s <span class="mono">attribution</span> field says.</li>
</ul></div></section></div></main>
{footer()}"""
    return page(
        "The limbo feed: unreviewed security advisories as OSV · limbo.watch",
        "Every security advisory in limbo as OSV-schema records, rebuilt daily: published by maintainers on GitHub, "
        "not yet reviewed, and readable by OSV-Scanner and any OSV tool.",
        body,
        "/feed/",
    )


# --- scan: the watcher -----------------------------------------------------------------------------


RELEASE = "0.1.0a23"  # the current release (an alpha): PyPI version, action ref v{RELEASE}
COMPONENT = "0.1.0-alpha.23"  # the same release in the GitLab CI/CD Catalog, which needs semantic versions
# Screenshots from the demo app (docs/screenshots/, copied to assets/screens/ by `limbowatch publish`)
SCREENS = {
    "terminal": (
        2035,
        1938,
        "Terminal output of limbowatch scan 0.1.0a23: a table of findings per lockfile with severity, package, "
        "installed and fixed version and advisory; a To fix list of five upgrades; and the verdict FAILED, "
        "7 findings at or above high.",
    ),
    "github-pr-inline": (
        1568,
        936,
        "A GitHub pull request diff adding scapy==2.7.0 to requirements.txt. The added line has code scanning "
        "alerts: GHSA-f6x2-gmgm-25p8 and GHSA-c547-xwrv-q9jm, each a published advisory not yet in GitHub's "
        "database or OSV, high, fixed in 2.8.0.",
    ),
    "github-job-summary": (
        1568,
        960,
        "The GitHub Actions job summary: Failed, 7 findings at or above high; 66 advisories in "
        "limbo; a To fix list of five upgrades; and the heading of the table of findings that fail the build.",
    ),
    "gitlab-mr-widgets": (
        1486,
        768,
        "A GitLab merge request: the pipeline's Limbowatch report artifact, 'Code Quality scans found 54 "
        "new findings', and 'Test summary: 7 failed, 66 total tests'.",
    ),
    "html-report": (
        1600,
        1456,
        "The standalone HTML report: Failed, 7 findings at or above high; a To fix list; and a table "
        "per lockfile with severity badges, versions, advisory links and affected ranges.",
    ),
}


# Every screenshot also exists in light mode (docs/screenshots/<name>-light.png, same size): the page shows the one that
# matches the site's theme, and lazy loading fetches only that one. docs/SCREENSHOTS.md says how to refresh them.
LIGHT_SCREENS = set(SCREENS)


def shot(name: str, caption: str, narrow: bool = False) -> str:
    w, h, alt = SCREENS[name]

    def img(file: str, cls: str = "") -> str:
        src = f"/assets/screens/{file}.png"
        return (
            f'<a href="{src}"{f' class="{cls}"' if cls else ""}><img src="{src}" width="{w}" height="{h}" loading="lazy" '
            f'alt="{E(alt)}"></a>'
        )

    imgs = img(name, "on-dark") + img(f"{name}-light", "on-light") if name in LIGHT_SCREENS else img(name)
    return f'<figure class="shot{" narrow" if narrow else ""}">{imgs}<figcaption>{caption}</figcaption></figure>'


GITHUB_USE = """permissions:
  contents: read
  security-events: write   # for the SARIF upload
steps:
  - uses: actions/checkout@v4
  - uses: limbowatch/limbowatch-action@v{release}
    with:
      fail-on: high
      sarif: limbowatch.sarif
  - if: always()
    uses: github/codeql-action/upload-sarif@v4
    with: {{ sarif_file: limbowatch.sarif, category: limbowatch }}"""
GITEA_USE = """steps:
  - uses: actions/checkout@v4
  - uses: https://github.com/limbowatch/limbowatch-action@v{release}
    with:
      fail-on: high
      issues: gitea                     # optional: one issue per finding
      issues-token: ${{{{ secrets.LIMBOWATCH_TOKEN }}}}"""
CLI_USE = """pipx install limbowatch-cli=={release}   # needs OSV-Scanner 2.7.1
limbowatch scan .
limbowatch scan . --fail-on high -o table -o html=report.html -o sarif=limbowatch.sarif"""


def use_tabs() -> list[tuple[str, str, str, str, str, str]]:
    return [
        ("u-gh", "GitHub", GITHUB_USE.format(release=RELEASE), MARKETPLACE_URL, "In GitHub Marketplace",
         "Code scanning alerts on the pull request line, annotations without it, and a job summary. "
         "<span class='mono'>issues: github</span> keeps one issue per finding."),
        ("u-gl", "GitLab", GITLAB_CI.format(component=COMPONENT), CATALOG_URL, "In the GitLab CI/CD Catalog",
         "Every tier, Free included: Code Quality and the test summary in merge requests, and the HTML report."),
        ("u-gt", "Gitea and Forgejo", GITEA_USE.format(release=RELEASE), f"{WATCHER_DOC}#in-ci",
         "Setup in the guide",
         "The same action, by its full URL. In a job container it installs with pip, which needs Python 3.12 or later."),
        ("u-cli", "Command line", CLI_USE.format(release=RELEASE), "https://google.github.io/osv-scanner/installation/",
         "Install OSV-Scanner", "Exit codes: 0 passed, 1 a finding meets <span class='mono'>--fail-on</span>, "
         "2 the scan couldn’t run."),
    ]  # fmt: skip


# What `limbowatch scan` sends where (docs/WATCHER.md#security-and-data; FINDINGS F-166)
SCAN_HOSTS = [
    ("limbo.watch", "Nothing about your project: the feed is downloaded whole", "can’t: it’s the data"),
    ("deps.dev, Maven Central, rubygems.org, Packagist, ecosyste.ms", "Package names and versions, to find source repos",
     "--no-upstream"),
    ("deps.dev, Maven Central", "A pom.xml’s dependencies, to resolve the transitive ones", "--no-resolve-maven"),
    ("bcr.bazel.build, raw.githubusercontent.com, center2.conan.io", "Bazel, vcpkg and Conan package names",
     "--no-upstream"),
    ("api.github.com, github.com", "Source repo names, to read their advisories; history-only clones of affected ones",
     "--no-upstream"),
    ("cveawg.mitre.org, api.osv.dev", "Advisory and CVE IDs; commits pinned for upstream sources",
     "--no-upstream"),
    ("Your GitLab, GitHub, Gitea or Forgejo", "Findings, as issues", "leave out --issues"),
]  # fmt: skip


def scan(m: dict[str, Any]) -> str:
    li = m["in_limbo"]
    formats = "".join(
        f"<tr><th scope=\"row\" class=\"mono\">{f}</th><td>{E(d)}</td></tr>"
        for f, d in [
            ("table", "The terminal and CI logs, coloured; one verdict line at the end"),
            ("json", "Automation: findings, upgrades, summary and gate result (schema_version 1)"),
            ("markdown", "Pull request comments and job summaries"),
            ("html", "A standalone report to keep as a CI artifact"),
            ("sarif", "GitHub code scanning and other SARIF 2.1.0 tools"),
            ("codequality", "GitLab Code Quality in merge requests, every tier"),
            ("junit", "Test summaries in GitLab, Jenkins, Azure DevOps, CircleCI"),
            ("csv", "Spreadsheets"),
            ("cyclonedx", "CycloneDX 1.6 with vulnerabilities, for SBOM tools"),
            ("github", "Annotations on the pull request, one per package, no code scanning needed"),
        ]
    )  # fmt: skip
    hosts = "".join(
        f'<tr><td class="mono">{E(h)}</td><td>{E(w)}</td><td class="mono">{E(o)}</td></tr>' for h, w, o in SCAN_HOSTS
    )
    body = f"""<header class="top">{header("scan")}</header>
<main class="wrap">
<div class="head"><div><p class="eyebrow">Open source. GitLab, GitHub, Gitea and Forgejo. Release {
        RELEASE
    }, an alpha.</p>
<h1 class="page">Find what your scanner can’t see yet.</h1>
<p class="sub lead"><span class="mono">limbowatch scan</span> checks your lockfiles against all {
        li["count"]:,} advisories in
limbo, the ones Dependabot, npm audit and OSV-Scanner don’t report yet. It shows what it finds where your team already
looks, and tells you which upgrade clears it.</p></div>
<div class="contact card"><h2 class="xs">Try it</h2><pre>pipx install limbowatch-cli=={RELEASE}
limbowatch scan .</pre><p class="small" style="margin:12px 0 0">Needs <a href="https://google.github.io/osv-scanner/installation/">OSV-Scanner</a>
2.7.1. <a href="{WATCHER_DOC}">Guide</a></p><p class="small" style="margin:8px 0 0"><span class="pill"><i></i>New</span>
<a href="/scan/standalone/">Run it without limbo.watch</a></p></div></div>
<nav class="links" aria-label="On this page"><a href="#choose">Choose how to run it</a><a href="#use">Set it up</a>
<a href="#see">What you see</a><a href="#reports">Reports</a><a href="#data">Your data</a></nav>

<section class="s" id="choose"><h2>Three ways to run it</h2><p class="sub">The same scan, the same reports and the same
exit codes in all three. Only where the advisory data comes from differs.</p>
<div class="cards3 ways">
<div class="card"><h3>With the limbo feed</h3><p>Nothing to set up. Each scan downloads limbo.watch’s daily feed of the {
        li["count"]:,} advisories in limbo, whole, so limbo.watch learns nothing about your project.</p>
<ul class="small"><li>About 67,000 repositories watched</li><li>Checked against limbo.watch’s build attestation</li></ul>
<p class="links"><a href="#use">Set it up</a></p></div>
<div class="card"><h3>Standalone: no feed <span class="pill"><i></i>New</span></h3><p>Nothing from limbo.watch. Each
scan reads the published advisories of your dependencies’ source repositories on GitHub itself.</p>
<ul class="small"><li>One option: <span class="mono">--feed none</span></li><li>One GitHub request per source repository, so give it a
token</li><li>Doesn’t detect duplicates or CVEs an advisory doesn’t cite</li></ul>
<p class="links"><a href="/scan/standalone/#no-feed">No feed, step by step</a></p></div>
<div class="card"><h3>Standalone: your own feed <span class="pill"><i></i>New</span></h3><p>For companies. A daily
pipeline on your own CI builds the feed from GitHub, the CVE List and OSV, and your scans read it.</p>
<ul class="small"><li>GitHub Actions or GitLab CI, with the Limbowatch image or the CLI only</li><li>A feed of your own
dependencies: complete after one run of about 10 minutes</li><li>Scans then need almost no GitHub requests</li></ul>
<p class="links"><a href="/scan/standalone/#own-feed">Your own feed, step by step</a></p></div></div></section>

<section class="s" id="use"><h2>Set it up where you run it</h2><p class="sub">Pinned to release {RELEASE}, an alpha:
options and formats may change before 0.1.0. <a href="{WATCHER_DOC}">Full guide</a> ·
<a href="{REPO_URL}/blob/main/CHANGELOG.md">Changelog</a></p>
<div class="use">{ci_tabs(use_tabs(), "Where you run it")}</div>
<p class="sub" style="margin-top:16px"><strong>Standalone:</strong> in any of these, set <span class="mono">LIMBOWATCH_FEED</span>
to <span class="mono">none</span>, or to your own feed’s URL or directory. <a href="/scan/standalone/">How</a></p></section>
<div class="fixbar"><p><strong>See it on real packages.</strong> Our <a href="{
        POC_URL
    }">public proof repository</a> pins
nats-server, typebox, go-openapi/spec, mustache, scapy and others at versions with fixed advisories in limbo. Its
<a href="{POC_RUNS}">daily run</a> shows Limbowatch reporting every one, while OSV-Scanner, npm audit, pip-audit and
Dependabot stay silent on them and report the old control packages.</p></div>

<section class="s" id="see"><h2>In your terminal</h2><p class="sub">One table per lockfile, the upgrade that clears each package, and a
verdict. This is the <a href="{DEMO_PR}">demo pull request</a> that adds <span class="mono">scapy==2.7.0</span>.</p>
{
        shot(
            "terminal",
            "54 advisories in limbo for scapy alone: the table shows the 4 high ones and folds the rest; "
            "<span class='mono'>-v</span> lists all of them.",
        )
    }</section>

<section class="s"><h2>In your pull request</h2><p class="sub">The GitHub action writes SARIF for code scanning, annotates each
affected package without it, and adds a summary to the run.</p>
<div class="shots2">{
        shot(
            "github-pr-inline",
            "Code scanning alerts on the line the pull request adds, one per advisory.",
        )
    }
{
        shot(
            "github-job-summary", "The job summary: the verdict, what to upgrade, and the findings that fail the build."
        )
    }</div></section>

<section class="s"><h2>In your merge request</h2><p class="sub">The GitLab CI/CD component works on every tier, Free included.</p>
{
        shot(
            "gitlab-mr-widgets",
            "Code Quality shows the 54 new findings, the test summary the 7 that fail the build, and "
            "“Limbowatch report” links every report.",
            narrow=True,
        )
    }</section>

<section class="s" id="reports"><div class="two"><div><h2 class="sm">Every report from one scan</h2>
<p class="sub">Write as many as you need: <span class="mono">-o table -o sarif=x.sarif -o junit=junit.xml -o html=report.html</span>.
Exit codes: 0 passed, 1 a finding meets <span class="mono">--fail-on</span>, 2 the scan couldn’t run.</p>
<table class="eco fmts"><tbody>{formats}</tbody></table></div>
<div>{
        shot("html-report", "The HTML report: no scripts, nothing loaded from elsewhere, safe to keep as an artifact.")
    }</div></div></section>

<section class="s"><h2>What it finds</h2><div class="facts3">
<div><div class="n">1,080</div><p>confirmed findings in <strong>13 popular open-source projects</strong> that GitHub’s
Dependabot didn’t alert on, though every affected package was in its dependency graph. It raised 2,020 alerts on the same
files, <strong>none of them for these</strong>.</p></div>
<div><div class="n">6 vs 0</div><p>high and critical advisories with a released fix, in real packages pinned in our
<a href="{
        POC_URL
    }">proof repository</a>: Limbowatch reports 6 of the 7. OSV-Scanner, npm audit, pip-audit and Dependabot report
<strong>none of those 6</strong>, and every old control package. The seventh, mustache, was reviewed after 90 days in
limbo: now the other tools report it. Rerun daily.</p></div>
<div><div class="n">52</div><p>new findings when a change adds one affected package, in GitLab’s merge request and inline on
GitHub.</p></div></div>
<p class="links"><a href="{COMPARE}">The 13-project comparison</a><a href="{
        POC_RUNS
    }">Today’s proof run</a></p></section>

<section class="s" id="data"><h2>Your code stays on your runner</h2><p class="sub">The scan runs in your CI job or on your
machine. It reads lockfiles and, for C/C++, the build files that declare upstream sources. It never uploads files or
source code. What leaves is package names and versions, to public services, to find out whether a dependency is affected,
and each lookup can be turned off.</p>
<div class="hostw"><table class="hosts"><thead><tr><th scope="col">Host</th><th scope="col">What it receives</th>
<th scope="col">Turn it off</th></tr></thead><tbody>{hosts}</tbody></table></div>
<div class="paths">
<div><h3>Feed only</h3><p><span class="mono">--no-upstream --no-resolve-maven</span> contacts limbo.watch and nothing else,
measured through a logging proxy. The price: a <span class="mono">pom.xml</span> gives only its direct dependencies, and
upstream sources aren’t checked; each is reported, not dropped.</p></div>
<div><h3>Verify it</h3><p>The code is open source. Pin the action to a commit SHA; its image is pinned by digest and attested:
<span class="mono">gh attestation verify oci://ghcr.io/limbowatch/limbowatch:&lt;tag&gt; --owner limbowatch</span>. Or run it
once behind a proxy and compare the hosts with this table.</p></div>
<div><h3>Lock it down</h3><p>It needs no secrets and only <span class="mono">contents: read</span>. Strictest:
the <a href="{SEALED_GH}">sealed workflow</a> hands only the dependency files to a job with no permissions and
runs the image there with no network, so nothing can leave. <a href="{WATCHER_DOC}#sealed-scan">What it costs</a>
</p></div>
<div><h3>Without limbo.watch <span class="pill"><i></i>New</span></h3><p>Scan with no feed at all, reading GitHub directly,
or build the same feed on your own CI, for your own dependencies. <a href="/scan/standalone/">Run it standalone</a></p></div></div>
<p class="links"><a href="{
        WATCHER_DOC
    }#security-and-data">Every host, what it receives, and how to check</a></p></section>

<section class="s"><div class="note" style="max-width:860px"><h3>What it does, and what it doesn’t</h3><ul>
<li>Never drops a dependency. A range-only requirement, a git install or an unreadable lockfile is listed with the reason.</li>
<li>It’s a head start. Most of these advisories are reviewed eventually, after weeks; then your usual scanner reports them and
Limbowatch notes that they’re visible. In ecosystems GitHub doesn’t review, the wait may never end.</li>
<li>Ranges are as entered by maintainers and haven’t been reviewed. A range that contradicts its own fix is reported as
possible, never silently passed.</li>
<li>Large projects need a read-only GitHub token, to check the upstream repos the tracker doesn’t watch.</li>
</ul></div></section></main>
{footer()}{CI_TABS_JS}"""
    return page(
        "Use Limbowatch in CI, on the command line, or standalone · limbo.watch",
        "Scan your dependencies for security advisories your scanner can’t see yet: with limbo.watch’s feed, with no feed, "
        "or with a feed you build on your own CI. GitHub, GitLab, Gitea, Forgejo and the command line.",
        body,
        "/scan/",
    )


STANDALONE_SINCE = "0.1.0a17"  # the first release with --feed none and --feed <your feed>
OWN_FEED_DOC = f"{REPO_URL}/blob/main/docs/OWN_FEED.md"
OWN_FEED_GH = f"{REPO_URL}/blob/main/deploy/own-feed/github/limbo-feed.yml"
OWN_FEED_GL = f"{REPO_URL}/blob/main/deploy/own-feed/gitlab/.gitlab-ci.yml"
OWN_FEED_GH_CLI = f"{REPO_URL}/blob/main/deploy/own-feed/github/limbo-feed-cli.yml"  # no image, the CLI only
OWN_FEED_GL_CLI = f"{REPO_URL}/blob/main/deploy/own-feed/gitlab/.gitlab-ci.cli.yml"
SEALED_GH = f"{REPO_URL}/blob/main/deploy/sealed/github/limbowatch.yml"  # docs/WATCHER.md#sealed-scan
SEALED_NO_FEED_GH = f"{REPO_URL}/blob/main/deploy/sealed/github/limbowatch-no-feed.yml"
NO_FEED_CLI = """# needs OSV-Scanner 2.7.1
pipx install limbowatch-cli=={release}
# a read-only GitHub token: 5,000 requests an hour instead of 60
export GITHUB_TOKEN=…
limbowatch scan . --feed none"""
NO_FEED_CI = """# GitHub Actions, Gitea, Forgejo
- uses: limbowatch/limbowatch-action@v{release}
  env:
    LIMBOWATCH_FEED: none

# GitLab CI: the component as usual,
# plus a CI/CD variable LIMBOWATCH_FEED = none"""
OWN_FEED_CLI = """pipx install limbowatch-cli=={release}
# your dependencies' source repos (or: folders, SBOMs, --gitlab-group)
limbowatch repos --github-org acme --out repos.txt
# the tracker; --cve-list on the first run only: the CVE List's newest bulk export
limbowatch track --state state --seed repos.txt --only-seeds \\
    --cve-list 2026-11-17_all_CVEs_at_midnight.zip.zip
limbowatch publish --state state --out site --feed-only
limbowatch scan . --feed site/feed"""
OWN_FEED_GH_SCAN = """# pin actions by commit, as your others
- uses: actions/checkout@v4
  with:
    repository: acme/limbo-feed
    ref: limbo-feed
    path: limbo-feed
- uses: limbowatch/limbowatch-action@v{release}
  env:
    LIMBOWATCH_FEED: limbo-feed/feed"""
OWN_FEED_GL_SCAN = """include:
  - component: $CI_SERVER_FQDN/limbowatch/limbowatch-component/limbowatch@{component}
# plus a CI/CD variable:
# LIMBOWATCH_FEED = https://<your Pages domain>/feed/"""


def standalone(m: dict[str, Any]) -> str:
    """/scan/standalone/: scanning without limbo.watch, with no feed or a feed you build (docs/OWN_FEED.md)."""
    li = m["in_limbo"]
    cmp_rows = [
        ("Set-up", "None", "A daily pipeline you copy into a repository or project of yours", "None"),
        ("Advisory data from", "GitHub, read by each scan", "Your tracker, on your CI, from GitHub, the CVE List, "
         "CVE Services and OSV", "limbo.watch’s tracker"),
        ("GitHub requests per scan", "One per source repository of your dependencies",
         "0 to 4 in our tests, with a feed of your own dependencies", "Only for repositories the feed doesn’t watch"),
        ("Not detected", "Dependencies with no known GitHub repository; duplicates; CVEs an advisory doesn’t cite",
         "Your dependencies with no GitHub repository are matched by name only", "—"),
    ]  # fmt: skip
    rows = "".join(
        f'<tr><th scope="row">{E(a)}</th><td data-label="No feed">{E(b)}</td><td data-label="Your own feed">{E(c)}</td>'
        f'<td data-label="limbo.watch’s feed">{E(d)}</td></tr>'
        for a, b, c, d in cmp_rows
    )
    table = (
        '<div class="hostw"><table class="hosts cmp"><thead><tr><th scope="col"></th><th scope="col">No feed</th>'
        '<th scope="col">Your own feed</th><th scope="col">limbo.watch’s feed</th></tr></thead>'
        f"<tbody>{rows}</tbody></table></div>"
    )
    f = FINDINGS_URL
    sections = [
        ("pick", "Which one?", """<ul>
<li><strong>Your runners can’t reach limbo.watch, or your policy says vulnerability data must come from systems you
run:</strong> <a href="#own-feed">your own feed</a>, of your own projects’ dependencies. One pipeline to copy; it’s complete
after its first run, and scans then need almost no GitHub requests.</li>
<li><strong>You want nothing to maintain:</strong> <a href="#no-feed">no feed</a>. Add one option to the scan you already
have and give it a read-only GitHub token.</li>
<li><strong>limbo.watch is allowed:</strong> the <a href="/scan/#use">limbo feed</a>. Nothing to set up, and it covers
about 67,000 repositories, not only your own dependencies’.</li></ul>
<p>You can switch at any time: it’s one setting, <span class="mono">--feed</span> or
<span class="mono">LIMBOWATCH_FEED</span>, and findings carry over between them.</p>"""),
        ("ways", "Two ways, both new", f"""<p>Scans normally download the limbo feed: {li["count"]:,} advisories in
limbo that limbo.watch’s tracker collects every day. Since release {STANDALONE_SINCE} a scan doesn’t need it. If your
policy says vulnerability data must come from systems you run, or your runners can’t reach limbo.watch, pick one:</p>
<ul><li><strong>No feed.</strong> Nothing to set up. Each scan reads the published advisories of your dependencies’ source
repositories on GitHub itself.</li>
<li><strong>Your own feed.</strong> Run the same tracker limbo.watch runs, on your own CI, and point your scans at its
output. Your feed’s data never passes through limbo.watch.</li></ul>
{table}
<p>Either way the scan, its reports, its issues and its exit codes are the same as with the limbo feed.</p>"""),
        ("no-feed", "No feed: just the command line", f"""<pre>{E(NO_FEED_CLI.format(release=RELEASE))}</pre>
<p>For each dependency the scan finds its source repository, reads that repository’s published advisories, and keeps the
ones scanners don’t see yet: not withdrawn, not in OSV. A read-only GitHub token is all it needs. In CI:</p>
<pre>{E(NO_FEED_CI.format(release=RELEASE))}</pre>
<p>What it can’t do without a feed: a dependency whose source repository isn’t known is reported as not checked, with
the reason, never dropped. Duplicates of reviewed advisories, and CVEs an advisory doesn’t cite, need the tracker’s
history, so they aren’t detected. In our tests on four projects it missed no finding the limbo feed gave, and took 1.4
to 4 times as long (<a href="{f}#f-214">F-214</a>).</p>
<p>To keep your code off the job that runs the scan, <a href="{SEALED_NO_FEED_GH}">limbowatch-no-feed.yml</a> hands it
only the dependency files, with a token that reads public data only
(<a href="{WATCHER_DOC}#without-a-feed-the-same-day">sealed scan</a>).</p>"""),
        ("own-feed", "Your own feed", """<p>The same tracker, on your CI, every day. It syncs GitHub’s reviewed
advisories and the CVE List, polls the repositories it watches, and publishes a feed in the same format as limbo.watch’s:
<span class="mono">all.zip</span> and <span class="mono">watchlist.json</span>, in OSV’s format. Two choices:</p>
<ul><li><strong>Focused</strong> (recommended for your own scans): only the source repositories of your own projects’
dependencies, listed again each run by <span class="mono">limbowatch repos</span>. Complete after its first run.</li>
<li><strong>Popular</strong>: the release’s seed lists, about 67,000 repositories behind the most-used packages, like
limbo.watch. About four weeks of daily runs to fill.</li></ul>
<p>Host the feed wherever your scans can reach it: Pages, a branch of the same repository, or any static HTTPS server.</p>"""),
        ("cli", "Build it from the command line", f"""<pre>{E(OWN_FEED_CLI.format(release=RELEASE))}</pre>
<p><span class="mono">repos</span> maps each dependency to its source repository the way
<span class="mono">scan</span> does, sending package names, never files. Dependencies with no GitHub repository are listed at
the end of <span class="mono">repos.txt</span>. The bulk export is optional; with it, the first run knows which CVEs name
which advisories. Download the newest one from
<a href="https://github.com/CVEProject/cvelistV5/releases">CVEProject/cvelistV5</a>.</p>"""),
        ("github", "On GitHub Actions", f"""<ol><li>Copy <a href="{OWN_FEED_GH}">limbo-feed.yml</a> to
<span class="mono">.github/workflows/</span> in a repository of yours. An empty one is fine.</li>
<li>Set repository variables: <span class="mono">LIMBO_FEED_WATCH</span> = <span class="mono">focused</span>,
<span class="mono">LIMBO_FEED_ORGS</span> = your organizations, and <span class="mono">LIMBO_FEED_PUBLISH</span> =
<span class="mono">branch</span> to keep the feed in a branch, or <span class="mono">pages</span>.</li>
<li>Optional secrets: <span class="mono">LIMBOWATCH_GITHUB_TOKEN</span> for more GitHub requests, and
<span class="mono">LIMBOWATCH_SOURCE_TOKEN</span> to list private repositories.</li>
<li>Run it once by hand; it runs daily after that.</li></ol>
<p><strong>Simpler, with no image:</strong> <a href="{OWN_FEED_GH_CLI}">limbo-feed-cli.yml</a> uses no actions at all. It
installs the CLI with <span class="mono">pipx</span>, runs the commands above, and keeps the feed in the
<span class="mono">limbo-feed</span> branch (<a href="{OWN_FEED_DOC}#cli-only">CLI only</a>).</p>
<p>Scan jobs check the branch out and pass the directory:</p><pre>{E(OWN_FEED_GH_SCAN.format(release=RELEASE))}</pre>
<p>In a public repository the workflow attests the feed; in a private one, only if your plan includes attestations
there (<a href="{f}#f-218">F-218</a>).</p>
<p><strong>Or scan with no network at all:</strong> the <a href="{SEALED_GH}">sealed workflow</a> takes your feed with
<span class="mono">FEED_BRANCH</span> or <span class="mono">FEED_URL</span>, checks it against
<span class="mono">FEED_SIGNER</span>’s attestation, and runs the image on only the dependency files
(<a href="{WATCHER_DOC}#with-your-own-feed">with your own feed</a>).</p>"""),
        ("gitlab", "On GitLab CI", f"""<ol><li>Copy <a href="{OWN_FEED_GL}">.gitlab-ci.yml</a> into a project of yours
and add a daily pipeline schedule.</li>
<li>Add a masked CI/CD variable <span class="mono">LIMBOWATCH_GITHUB_TOKEN</span>: a fine-grained GitHub token with
read access to public repositories. Without it GitHub allows 60 requests an hour.</li>
<li>Set <span class="mono">WATCH</span> = <span class="mono">focused</span> and
<span class="mono">FOCUS_GROUPS</span> = your groups; a group access token in
<span class="mono">LIMBOWATCH_SOURCE_TOKEN</span> lists their private projects.</li>
<li>Keep the package registry on: the tracker’s state lives there between runs, read and written with the job’s own
token, on every tier (<a href="{f}#f-220">F-220</a>).</li></ol>
<p>The feed is served by GitLab Pages, at the domain under Deploy → Pages. Scans must reach it without signing in, so check
Pages’ visibility under Settings → General. Then:</p><pre>{E(OWN_FEED_GL_SCAN.format(component=COMPONENT))}</pre>
<p><strong>Simpler, with no Limbowatch image:</strong> <a href="{OWN_FEED_GL_CLI}">.gitlab-ci.cli.yml</a> runs in
<span class="mono">python:3.12</span>, installs the CLI with <span class="mono">pip</span> and runs the same commands
(<a href="{OWN_FEED_DOC}#cli-only">CLI only</a>).</p>"""),
        ("changes", "What changes in the reports", """<ul>
<li><strong>They name the feed.</strong> The table’s header and the JSON’s <span class="mono">feed</span> say which
feed was read; with no feed it’s <span class="mono">null</span>. The attribution, in reports and issues alike, says where the
advisories came from.</li>
<li><strong>No limbo.watch attestation check.</strong> It applies only to limbo.watch’s feed. Your feed lives inside your
own trust boundary.</li>
<li><strong>The same age check.</strong> A feed more than three days old gets a warning: your pipeline stopped running.</li>
<li><strong>Holes are filled at scan time.</strong> A repository your feed doesn’t watch, or hasn’t checked in ten
days, is read on GitHub during the scan.</li></ul>"""),
        ("measured", "What we measured", f"""<ul>
<li>A focused feed of three projects’ 1,511 repositories: every finding the limbo feed gave, with 0 to 4 GitHub requests
per scan instead of up to about 500 with limbo.watch’s feed, in 1.6 to 7.5 seconds (<a href="{f}#f-216">F-216</a>).</li>
<li>Both pipelines in real CI, public and private: about 9 to 11 minutes for the first run, about a minute a day after that
(<a href="{f}#f-218">F-218</a>, <a href="{f}#f-220">F-220</a>, <a href="{f}#f-221">F-221</a>).</li>
<li>Scans against the self-built feeds gave the same findings as against limbo.watch, on our
<a href="{POC_URL}">proof repository</a>’s packages.</li></ul>
<p class="links"><a href="{OWN_FEED_DOC}">The full guide</a><a href="{WATCHER_DOC}#no-feed">No feed, in detail</a></p>"""),
    ]  # fmt: skip
    toc = "".join(f'<li><a href="#{k}">{E(t)}</a></li>' for k, t, _ in sections)
    secs = "".join(f'<section id="{k}"><h2 class="sm">{E(t)}</h2>{b}</section>' for k, t, b in sections)
    body = f"""<header class="top">{header("standalone")}</header>
<main class="wrap"><div class="doc">
<div><p class="pill"><i></i>New in {STANDALONE_SINCE}</p><h1 class="page">Run it without limbo.watch</h1>
<p class="sub">No feed at all, or a feed you build on your own CI. Same scan, same reports.</p>
<nav class="toc" aria-label="On this page"><ol>{toc}</ol></nav></div>
<article class="prose">{secs}</article></div></main>
{footer()}"""
    return page(
        "Run Limbowatch without limbo.watch: no feed, or your own · limbo.watch",
        "Scan for unreviewed security advisories without limbo.watch’s feed: read GitHub directly on every scan, or build "
        "the same feed yourself on GitHub Actions or GitLab CI, for your own dependencies.",
        body,
        "/scan/standalone/",
    )


# --- data quality --------------------------------------------------------------------------------


QUALITY_IDS = 8  # advisory links shown per row


def quality_anchor(repo: str) -> str:
    return "r-" + re.sub(r"[^a-z0-9._-]+", "-", repo.lower())


def _visible(raw: str) -> str:
    """Escape, showing leading and trailing whitespace, which is often the whole problem."""
    core = raw.strip()
    if not core:
        return E(raw)
    i = raw.index(core)
    lead, trail = raw[:i], raw[i + len(core) :]
    return "␣" * len(lead) + E(core) + "␣" * len(trail)


def _ticks(text: str) -> str:
    """Escape, then show `code` spans in the mono face."""
    return re.sub(r"`([^`]+)`", r'<span class="mono">\1</span>', E(text))


def quality(items: list[Item]) -> str:
    """Advisory fields scanners can't use, grouped by repo, with the edit that fixes each (F-069)."""
    probs = problems(items)
    by_repo: dict[str, list[Problem]] = defaultdict(list)
    for pr in probs:
        by_repo[pr.repo].append(pr)
    repos = sorted(by_repo, key=lambda r: (-len({p.ghsa_id for p in by_repo[r]}), r))
    names_bad = sum(1 for p in probs if p.field == NAME and not p.certain)
    names_fix = sum(1 for p in probs if p.field == NAME and p.certain)
    ranges = sum(1 for p in probs if p.field != NAME)
    sections = []
    for r in repos:
        # Advisories in one repo often share the same mistake: one row per distinct problem.
        same: dict[tuple[str, str, str, str, str], list[str]] = defaultdict(list)
        for p in sorted(by_repo[r], key=lambda p: p.ghsa_id):
            same[(p.ecosystem, p.field, p.as_entered, p.issue, p.fix)].append(p.ghsa_id)
        rows = ""
        for (eco, fld, was, issue, fix), ids in sorted(same.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            links = ", ".join(f'<a class="mono" href="/advisory/{E(g)}/">{E(g)}</a>' for g in ids[:QUALITY_IDS])
            more = f" and {len(ids) - QUALITY_IDS:,} more" if len(ids) > QUALITY_IDS else ""
            rows += (
                f'<div class="qrow"><div class="qh">{E(eco)} · {E(fld)} · {len(ids):,} advisor'
                f"{'y' if len(ids) == 1 else 'ies'}: {links}{more}</div>"
                f'<p><span class="mono was">{_visible(was) or "(empty)"}</span></p>'
                f"<p>{_ticks(issue)}. <strong>{_ticks(fix)}</strong></p></div>"
            )
        n = len({p.ghsa_id for p in by_repo[r]})
        sections.append(
            f'<section class="qrepo" id="{E(quality_anchor(r))}"><h3><a href="https://github.com/{E(r)}/security/advisories">'
            f'{E(r)}</a><small>{n:,} advisor{"y" if n == 1 else "ies"}</small></h3><div class="card">{rows}</div></section>'
        )
    body = f"""<header class="top">{header("")}</header>
<main class="wrap">
<div style="padding-top:48px"><p class="eyebrow">Data quality · rebuilt daily</p>
<h1 class="page">Advisories scanners can’t match</h1>
<p class="sub" style="max-width:720px;font-size:var(--fs-l)">Scanners compare package names exactly and skip version ranges they can’t
read. These advisories in limbo have a field like that, so they’ll stay invisible to scanners until the field is
fixed, even after GitHub reviews them. If you maintain one of these repos, you can edit a published advisory on GitHub.</p></div>
<div class="facts3"><div><div class="n">{len({p.ghsa_id for p in probs}):,}</div><p>advisories in <strong>{len(repos):,} repos</strong>
with at least one field scanners can’t use.</p></div>
<div><div class="n">{names_bad + names_fix:,}</div><p>package names: <strong>{names_fix:,}</strong> with an exact fix (case, spaces, a URL
around the name), <strong>{names_bad:,}</strong> that don’t fit the ecosystem’s naming rules.</p></div>
<div><div class="n">{ranges:,}</div><p>version ranges scanners can’t read, or that would mark the fixed version as affected.</p></div></div>
<div class="note" style="margin-top:32px;max-width:760px"><h3>How to read this</h3><ul>
<li>Repos with the most affected advisories come first. Search the page for yours.</li>
<li>Each row shows the field as entered and why it fails. Fixes for names in the wrong spelling are exact; the rest
are suggestions, because only the maintainer knows the right package and release lines.</li>
<li>The limbo feed already uses the corrected spelling where it’s certain, so <a href="/feed/">feed</a> users are
covered. Scanners that read GitHub’s database only get it when the advisory itself is fixed.</li>
<li>The name rules check the form, not that the package exists.</li></ul></div>
{"".join(sections)}
</main>
{footer()}"""
    return page(
        "Advisories scanners can’t match · limbo.watch",
        "Published security advisories whose package name or version range scanners can’t use, with the fix for each.",
        body,
        "/quality/",
    )


STORY_ADVISORY = "https://github.com/NationalSecurityAgency/skills-service/security/advisories/GHSA-hqfg-c8wf-w2g8"


def why(m: dict[str, Any]) -> str:
    """The story behind the project: one advisory, followed through every database (FINDINGS F-066)."""
    li = m["in_limbo"]
    steps = [
        ("16 Jun 2026", "The advisory is published. GitHub reserved CVE-2026-54694 for it the day before."),
        ("26 Jun", "The CVE is still only reserved. I ask GitHub to check whether something went wrong."),
        ("30 Jun", "GitHub replies: a record backlog of CVE requests, about three weeks to clear, no expediting. "
                   "Dependabot alerts come from the advisory, not the CVE."),
        ("11 Aug", "I follow up. GitHub is still publishing CVEs for advisories from May."),
        ("9 Sep", "After my third follow-up, the CVE is published: 85 days after the advisory."),
        ("28 Oct", "As expected, the advisory isn’t in GitHub’s Advisory Database: it covers a release .jar and a "
                   "Docker image, not a package in an ecosystem GitHub reviews. It will stay outside the databases "
                   "scanners read."),
    ]  # fmt: skip
    tl = "".join(
        f"<li{' class="now"' if n == len(steps) - 1 else ''}><time>{E(d)}</time><span>{E(t)}</span></li>"
        for n, (d, t) in enumerate(steps)
    )
    body = f"""<header class="top">{header("why")}</header>
<main class="wrap"><article class="story">
<p class="eyebrow">The story behind limbo.watch</p>
<h1 class="page">Why I built Limbowatch</h1>
<p style="margin-top:32px">On 16 June 2026, the maintainers of <span class="mono">NationalSecurityAgency/skills-service</span>
published <a href="{STORY_ADVISORY}">a security advisory</a> for a vulnerability I had reported: a stored XSS, reachable through
user registration, that lets an attacker take over an admin account. GitHub rated it <strong>critical</strong>, and the fix
shipped in 4.4.2.</p>
<p>I assumed the rest would take care of itself. The CVE would go public, scanners would pick it up, and anyone running 4.4.1
or earlier would be told to upgrade. That isn’t what happened.</p>
<ol class="story-tl">{tl}</ol>
<p>The reassurance in that June reply is true of how GitHub works, but it didn’t apply here. Dependabot only alerts on
advisories GitHub has reviewed into its Advisory Database, and this one was never going to be reviewed: it affects a release
<span class="mono">.jar</span> and a Docker image, not a package from an ecosystem GitHub supports. Scanners that start from
the CVE had nothing to find either, because for 85 days the CVE was only a reserved ID. Even now OSV’s copy of the record
lists git commits but no package, and NVD has deferred it.</p>
<p><strong>A critical vulnerability, fixed and publicly documented, has been invisible for more than four months
to every scanner that reads GitHub’s database, OSV or NVD.</strong> The people involved were doing their jobs. The review queue is simply far longer than the tools downstream
assume.</p>
<p>I wanted to know whether my advisory was unusual. It isn’t. In October I measured the upstream advisories of fifteen popular
projects: about 1 in 6 was in limbo, and the median wait for review was 23 days. In November I gave Dependabot the
dependency files of 13 of them. It raised 2,020 alerts, none for the 1,080 confirmed findings in limbo, though every
affected package was in GitHub’s dependency graph. Today limbo.watch counts
<strong>{li["count"]:,} advisories waiting for review</strong>, with a median wait of {fmt_days(li["age_days_median"])},
and that’s a floor: it only sees the repositories it watches.</p>
<p>Limbowatch makes that wait visible. It lists what’s waiting, publishes it in the format scanners already read, and will help
maintainers and reviewers get advisories through faster. If you maintain a project, request a CVE when you publish and fill in
both the affected range and the fixed version. If you run a scanner, <a href="/feed/">the feed is open</a>.</p>
<p class="sig">Yujia Lin, creator of Limbowatch</p>
</article></main>
{footer()}"""
    return page(
        "Why I built Limbowatch · limbo.watch",
        "One critical advisory, 85 days waiting for its CVE and still invisible to scanners: the story behind limbo.watch.",
        body,
        "/why/",
    )


GAP_POST = "/blog/review-gap/"
GITHUB_BLOG_2026_06 = (
    "https://github.blog/security/supply-chain-security/"
    "inside-the-advisory-database-and-what-happens-when-vulnerability-volume-breaks-records/"
)


def _f(n: int, text: str) -> str:
    """A link to a FINDINGS entry, so every number in a post can be traced to how it was measured."""
    return f'<a class="f" href="{FINDINGS_URL}#f-{n:03d}">{E(text)}</a>'


def review_gap() -> str:
    """A dated technical write-up of the review gap (numbers from FINDINGS, checked 2026-11-24, F-229). Static on
    purpose: a post keeps the numbers of its date, and links the tracker for today's."""
    steps = [
        ("20 Aug 2026", "The mustache maintainers publish a critical advisory and release the fix, 1.1.3. Anyone can read it on GitHub."),
        ("20 Aug to 18 Nov", "Scanners that read GitHub’s Advisory Database or OSV report nothing for 1.1.2. "
                             "In our public proof repository, which pins 1.1.2, they say so every day."),
        ("18 Nov, 16:28 UTC", "GitHub reviews the advisory into its Advisory Database, as CVE-2026-130001."),
        ("18 Nov, 16:45 UTC", "OSV has it. From now on, the tools that read those databases can report it."),
    ]  # fmt: skip
    tl = "".join(
        f"<li{' class="now"' if n == len(steps) - 1 else ''}><time>{E(d)}</time><span>{E(t)}</span></li>"
        for n, (d, t) in enumerate(steps)
    )
    diagram = E(
        " maintainer publishes        GitHub reviews it       OSV imports it;\n"
        " a repository advisory       into its global DB      scanners update\n"
        "        │                            │                       │\n"
        "────────●────────────────────────────●───────────────────────●──────▶\n"
        "        │◀──────── in limbo: public, usually fixed, ─────────▶│\n"
        "                   invisible to Dependabot, npm audit,\n"
        "                   pip-audit and OSV-Scanner"
    )
    body = f"""<header class="top">{header("gap")}</header>
<main class="wrap"><article class="story">
<p class="eyebrow"><time datetime="2026-11-24">24 November 2026</time> · Yujia Lin</p>
<h1 class="page">Fixed upstream, invisible downstream</h1>
<p class="lede" style="margin-top:24px">When maintainers publish a security advisory on GitHub, Dependabot, npm audit, pip-audit and
OSV-Scanner can’t see it until GitHub reviews it. In October the median wait was 23 days. This post covers how that gap
works, how big it is today, and what it took to close it from the outside.</p>

<h2 id="one">One advisory, 90 days</h2>
<p>On 20 August 2026 the maintainers of <span class="mono">mustache</span>, the Ruby templating gem, published
<a href="https://github.com/mustache/mustache/security/advisories/GHSA-5hrj-7fc3-cmx9">a critical security advisory</a> and
released the fix the same day.</p>
<ol class="story-tl">{tl}</ol>
<p>In those 90 days the bug, the fix and the lockfile stayed the same. The only thing that changed was the review. Six other
high or critical advisories in the same <a href="{POC_URL}">proof repository</a> are still waiting. They affect nats-server,
typebox, go-openapi/spec, go-toml, rubyntlm and scapy, and their fixes were released 53 to 224 days ago
({_f(229, "F-229")}).</p>

<h2 id="how">How an advisory reaches your scanner</h2>
<p>GitHub lets maintainers publish a security advisory in their own repository. That <em>repository advisory</em> is public
straight away, but it isn’t in GitHub’s global Advisory Database, not even marked as unreviewed ({_f(12, "F-012")}).
GitHub’s curators review it first. Only then is it added to the database, and OSV imports it from there. Dependabot,
npm audit, pip-audit, OSV-Scanner and many tools built on them read those two databases.</p>
<pre aria-label="Timeline: a repository advisory is in limbo from publication until GitHub reviews it and OSV imports it">{diagram}</pre>
<p>I call the time between publication and review <strong>limbo</strong>. During limbo an advisory is public and usually
already fixed, yet the tools teams rely on to tell them to upgrade can’t see it.</p>
<p>GitHub’s documentation says review takes up to 72 hours. In June GitHub
<a href="{GITHUB_BLOG_2026_06}">wrote</a> that since mid-April it has “not consistently met our internal goals for
publication”, as repository advisories rose to more than 5,000 a week.</p>

<h2 id="wait">How long is the wait?</h2>
<p>I took the 1,000 advisories GitHub had most recently reviewed, between 24 September and 22 October 2026. 990 of them
began as repository advisories. For each one I compared when the maintainer published it with when GitHub reviewed it
({_f(55, "F-055")}, {_f(42, "F-042")}):</p>
<ul>
<li><strong>The median wait was 23 days.</strong></li>
<li><strong>94%</strong> waited longer than 72 hours, and <strong>44%</strong> longer than 30 days.</li>
<li>Reviews come in batches, and the queue sometimes stops entirely. No advisory at all was reviewed from 7 November 13:24
to 9 November 16:52 UTC, or from 11 November 00:47 to 12 November 23:30 UTC ({_f(167, "F-167")}).</li>
</ul>

<h2 id="size">How big is the queue?</h2>
<p>There’s no public list of repository advisories, so the only way to find them is to ask each repository. limbo.watch
watches 68,047 repositories ({_f(229, "F-229")}). They include the source repositories of the 10,000 most-used packages in
each of eight ecosystems, every repository a GitHub-assigned CVE points to, and the origin of every reviewed advisory. On
23 November it counted:</p>
<ul>
<li><strong>11,860 advisories in limbo</strong> in ecosystems GitHub reviews. 93% of them already name a fixed version.</li>
<li>In the 7 days before, <strong>1,092 were newly published and 146 were reviewed</strong>: more than seven in for each
one out.</li>
<li>16,377 more in ecosystems GitHub doesn’t review (C and C++, container images, “other”). Scanners that read GitHub’s
database will probably never see these.</li>
</ul>
<p>Every number is a floor: the tracker only sees the repositories it watches. Today’s counts are on the
<a href="/tracker/">tracker</a>.</p>

<h2 id="real">Does it reach real projects?</h2>
<ul>
<li><strong>Dependabot raised 2,020 alerts on 13 popular projects, and none for 1,080 findings in limbo.</strong> I pushed
the dependency files of GitLab, LangChain, n8n, Open WebUI, Kubernetes and 8 other projects into private repositories with
Dependabot alerts on. Those 1,080 findings came from 277 advisories in limbo, and every affected package and version was
in GitHub’s own dependency graph (8 November, {_f(112, "F-112")}).</li>
<li><strong>54 of 55 popular projects pin a version with an advisory in limbo.</strong> Their dependency files are
rechecked daily. On 23 November they held 310 high or critical advisories in limbo, each with a released fix
(<a href="/popular/">the list</a>).</li>
<li>In October, 13 of the 14 projects I could read, including GitLab, Forgejo, Gitea and Kubernetes, shipped versions that
OSV-Scanner reported as having no known vulnerabilities ({_f(55, "F-055")}).</li>
</ul>
<p>“Affected” here means the pinned version is inside the range the maintainer published. It doesn’t mean the bug is
reachable in that project, and dev and test lockfiles count.</p>

<h2 id="cve">CVEs don’t fill the gap</h2>
<p>CVE-based tools might seem to cover this, but mostly they can’t (<a href="{REPORT_URL}">October report</a>):</p>
<ul>
<li>Two thirds or more of the advisories in limbo had <strong>no CVE anywhere</strong>.</li>
<li>27 cited a CVE ID that was still only <em>reserved</em>, the oldest for 119 days. Looking such an ID up returns
nothing.</li>
<li>23 had a CVE from another CNA, almost always VulnCheck, that the advisory itself didn’t cite.</li>
</ul>
<p>It also happened to me. A critical advisory I reported in the NSA’s skills-service had its CVE reserved for 85 days. It
ships as a <span class="mono">.jar</span> and a Docker image rather than a package GitHub reviews, so it will never be
reviewed at all (<a href="/why/">the story</a>).</p>

<h2 id="build">Closing the gap from the outside</h2>
<p>Reading repository advisories directly sounds simple:
<code>GET /repos/{{owner}}/{{repo}}/security-advisories</code>. Turning that into something a scanner can trust took most of
the work. These were the main problems:</p>
<ul>
<li><strong>Finding them.</strong> Since there’s no list, I poll the watched repositories on a schedule. An unchanged
repository answers a conditional request with 304, which doesn’t count against the rate limit ({_f(58, "F-058")}).
Advisories follow releases: for 71% of them, the package had a release within a day, and in 82% the release came first
({_f(100, "F-100")}). So a new release on npm, PyPI, crates.io or Maven triggers a recheck, and quiet repositories can
wait 30 days.</li>
<li><strong>Names typed by hand.</strong> OSV-Scanner matches package names exactly, and maintainers type them by hand:
<code>GitPython</code> instead of PyPI’s <code>gitpython</code>, Packagist names with capitals or stray spaces, Go modules
wrapped in URLs or Markdown links. 359 names couldn’t match anything until they were normalized, and 406 are still
malformed and listed on the <a href="/quality/">data quality page</a> ({_f(69, "F-069")}). In Go, the module matters, not
the path: an advisory for <code>go.opentelemetry.io/otel/sdk</code> isn’t one for <code>go.opentelemetry.io/otel</code>. I
shipped five false positives before learning that. The Go module proxy now decides ({_f(113, "F-113")},
{_f(114, "F-114")}).</li>
<li><strong>Ranges that contradict themselves.</strong> In October, 16% of in-range matches (222 of 1,397) were at or after
the advisory’s own fixed version, such as a range of <code>&lt; v4.1.5</code> with a fix in <code>v4.1.4</code>
({_f(51, "F-051")}). Ranges also list alternatives with <code>||</code>, or give one upper bound per release line. Versions
are compared with each ecosystem’s own rules, never as strings. When a range and its fix disagree, or a range can’t be
evaluated, the result is <em>possible</em>, never a pass.</li>
<li><strong>Inventory that fails silently.</strong> OSV-Scanner reads the lockfiles. Without saying so, it reads
<code>flask&gt;=2</code> as version 2, drops git and path requirements, and skips npm entries that have no
<code>resolved</code> field ({_f(78, "F-078")}, {_f(81, "F-081")}). Every dependency that couldn’t be checked is reported
as unchecked, with the reason, never dropped.</li>
<li><strong>Advisories without a package.</strong> 60% of the feed’s records named no ecosystem OSV knows (C, C++,
“other”). For the libraries that vcpkg, Bazel and Conan build from, fixes are usually tags: 83% of the fixed versions
those advisories name are tags in the repository. The feed turns them into OSV git ranges, and a commits-only clone
answers “does this commit contain the fix?” exactly, with no API quota ({_f(136, "F-136")}, {_f(138, "F-138")}).</li>
<li><strong>Checking the claims.</strong> Search engines and AI summaries mix up GHSA and CVE IDs, so every claim is
checked against primary sources: GitHub, OSV, CVE Services and NVD ({_f(49, "F-049")}). Recomputing the October report
independently found a range-parser error in about 1% of ranges. An audit now samples verdicts live before every release
({_f(126, "F-126")}).</li>
</ul>

<h2 id="use">What it produces</h2>
<ul>
<li><strong>An open feed</strong> in the OSV schema, rebuilt daily (<a href="/feed/">limbo.watch/feed</a>). The released
OSV-Scanner can already scan against it offline ({_f(74, "F-074")}).</li>
<li><strong><code>limbowatch scan</code></strong>, as a <a href="{MARKETPLACE_URL}">GitHub Action</a>, a
<a href="{CATALOG_URL}">GitLab CI component</a> or a CLI. It checks lockfiles against the feed, writes SARIF, GitLab Code
Quality, JUnit, CycloneDX and more, and keeps one issue per finding that closes when you upgrade. Once GitHub reviews an
advisory, your usual scanner takes over. Limbowatch only covers the weeks before.</li>
<li><strong>Nothing about your project goes to limbo.watch.</strong> The feed is downloaded whole, so limbo.watch can’t
tell what you scan. You can also skip it with <code>--feed none</code>, or
<a href="/scan/standalone/">build the feed on your own CI</a>.</li>
<li><strong>A <a href="{POC_URL}">proof repository</a></strong> that reruns every tool daily, so you don’t have to take my
word for any of this.</li>
</ul>

<h2 id="limits">Limits</h2>
<ul>
<li>Every count is a floor, because only watched repositories are seen.</li>
<li>A repository advisory is the maintainer’s own description, and its ranges and names are sometimes wrong. That’s part
of why review exists, and why Limbowatch reports uncertain matches as possible.</li>
<li>This isn’t a complaint about GitHub’s curators: review adds real value. The problem is that downstream tools and
remediation deadlines assume it takes 72 hours.</li>
</ul>

<h2 id="help">What would help</h2>
<ul>
<li><strong>Maintainers:</strong> fill in both the affected range and the fixed version, spell the package name the way
the registry does, and request a CVE when you publish.</li>
<li><strong>Scanner and platform teams:</strong> the feed is CC BY 4.0 and in the OSV schema.</li>
<li><strong>Everyone:</strong> <a href="/check/">check a package</a> in your browser, or <a href="/scan/">add one step to
CI</a>. The code is <a href="{REPO_URL}">on GitHub</a>, and corrections are welcome.</li>
</ul>
<p class="sig">Yujia Lin, creator of Limbowatch</p>
<p class="src">Numbers are dated and link to the research log entry that measured them. Advisory data: GitHub Advisory
Database and repository advisories (CC BY 4.0), OSV.dev, CVE Services.</p>
</article></main>
{footer()}"""
    ld = {
        "@context": "https://schema.org",
        "@type": "BlogPosting",
        "headline": "Fixed upstream, invisible downstream",
        "datePublished": "2026-11-24",
        "author": {"@type": "Person", "name": "Yujia Lin"},
        "publisher": {"@type": "Organization", "name": "Limbowatch", "url": SITE},
        "url": SITE + GAP_POST,
    }
    return page(
        "Fixed upstream, invisible downstream: the GitHub advisory review gap · limbo.watch",
        "Maintainers’ security advisories wait a median 23 days for GitHub’s review before Dependabot, npm audit and "
        "OSV-Scanner can see them. How the gap works, how big it is, and how to close it.",
        body,
        GAP_POST,
        ld,
    )


# --- press and methodology --------------------------------------------------------------------------


def notable(items: list[Item], now: datetime, n: int = 6) -> list[Item]:
    """Critical advisories with a fixed version, published this past year, waiting longest: the clearest cases."""
    rows = [
        i
        for i in pending(items)
        if (i.adv.severity or "").lower() == "critical"
        and any(fixed_versions(p.patched_versions or "") for p in i.adv.packages)
        and (days_since(i.adv.published_at, now) or 0) <= 365
    ]
    return sorted(rows, key=lambda i: i.adv.published_at or now)[:n]


def press(items: list[Item], m: dict[str, Any], now: datetime) -> str:
    li, perm, flow = m["in_limbo"], m["likely_permanent"], m.get("flow_7d") or {}
    sev = li["by_severity"]
    date = now.strftime("%-d %B %Y")
    ends = flow.get("ends_at")
    flow_date = datetime.fromisoformat(ends.replace("Z", "+00:00")).strftime("%-d %B %Y") if ends else date
    pend = pending(items)
    ages = [a for i in pend if (a := days_since(i.adv.published_at, now)) is not None]
    cols, undated = queue_cols(pend, now)
    facts = [
        (f"On {date}, <strong>{li['count']:,}</strong> security advisories published by maintainers on GitHub were waiting "
         f"for GitHub’s review. They aren’t yet in GitHub’s reviewed Advisory Database or OSV, which most dependency scanners read. "
         f"{sev['critical'] + sev['high']:,} are rated critical or high.", "/tracker/", "Live tracker"),
        (f"In the {flow.get('days', 7)} days to {flow_date}, maintainers published <strong>{flow.get('published', 0):,}</strong> "
         f"new advisories in the repositories we watch. GitHub reviewed <strong>{flow.get('reviewed', 0):,}</strong> of "
         "the ones waiting.", "/methodology/#flow", "How the weekly flow is counted"),
        (f"The advisories in limbo have waited a median of <strong>{fmt_days(li['age_days_median'])}</strong> so far. "
         f"{sum(1 for x in ages if x > 90):,} have waited more than 3 months, and {sum(1 for x in ages if x > 365):,} more "
         "than a year.", "/methodology/#wait", "How waits are measured"),
        (f"<strong>{li['by_cve'].get(CveLabel.NONE.value, 0):,}</strong> of them have no CVE at all, so scanners that "
         "start from CVEs can’t see them either.", "/tracker/", "CVE states in the tracker"),
        (f"Another <strong>{perm['count']:,}</strong> published advisories are in ecosystems GitHub doesn’t review, such as "
         "C/C++ and container images. Scanners that read GitHub’s database will probably never see them.",
         "/methodology/#permanent", "What “likely permanent” means"),
        ("GitHub’s documentation says its review of a published advisory “can take up to 72 hours”. GitHub has said it "
         "has missed its own goals since mid-April 2026, and in October the median was <strong>23 days</strong>, for "
         "990 reviewed advisories.", f"{FINDINGS_URL}#f-019", "Sources in the research log"),
        ("In October 2026, <strong>1 in 6</strong> upstream advisories behind 15 popular open-source projects was in "
         "limbo, and the median wait for GitHub’s review was 23 days.", REPORT_URL, "State of the Gap, October 2026"),
        ("On 13 popular open-source projects, GitHub’s Dependabot raised 2,020 alerts and <strong>none</strong> for "
         "the 1,080 confirmed findings in limbo that Limbowatch reported there (277 advisories; 262 findings rated "
         "critical or high). Every affected package was in GitHub’s own dependency graph (8 November 2026).",
         COMPARE, "The comparison"),
        ("On a demo app with real lockfiles, Limbowatch found <strong>16</strong> advisories in limbo that GitHub’s "
         "Dependabot alerts and OSV-Scanner did not report (7 November 2026). Each was rechecked against GitHub and OSV.",
         EVIDENCE, "The evidence"),
    ]  # fmt: skip
    facts_html = "".join(f'<li><p>{t}</p><a href="{E(u)}">{E(lbl)}</a></li>' for t, u, lbl in facts)
    examples = "".join(
        f'<tr><td><a href="/advisory/{E(i.adv.ghsa_id)}/"><strong>{E(pkg_names(i))}</strong></a><small>{E(eco_names(i))}</small></td>'
        f'<td class="mono"><a href="{E(i.adv.html_url)}">{E(i.adv.ghsa_id)}</a></td><td class="mono">{E(fixes(i)[:40])}</td>'
        f'<td class="n">{fmt_days(days_since(i.adv.published_at, now))}</td></tr>'
        for i in notable(items, now)
    )
    cite = (
        f"Limbowatch (limbo.watch), data as of {now:%Y-%m-%d}. Advisory data from GitHub repository security "
        "advisories and the GitHub Advisory Database, CC BY 4.0."
    )
    kit = "".join(
        f'<li><a href="/press/kit/{f}">{E(t)}</a></li>'
        for f, t in [("wordmark-on-dark.png", "Wordmark on dark (PNG)"), ("wordmark-on-light.png", "Wordmark on light (PNG)"),
                     ("mark.svg", "Mark (SVG)"), ("avatar.png", "Square icon (PNG)")]
    )  # fmt: skip
    body = f"""<header class="top">{header("press")}</header>
<main class="wrap">
<div class="head"><div><p class="eyebrow">For reporters and researchers. Numbers updated {E(stamp(m["generated_at"]))}.</p>
<h1 class="page">Press and research</h1>
<p class="sub lead">Limbowatch measures how long published security advisories wait before scanners can see them.
Everything here is free to cite with credit, and every number links to how it was measured.</p></div>
<div class="contact card" id="contact"><h2 class="xs">Talk to us</h2><p>Yujia Lin built Limbowatch and answers questions
about the data and the method. Write to:</p>{CONTACT_IMG}<p class="small">Or open an issue on <a href="{REPO_URL}/issues">GitHub</a>.</p></div></div>

<section class="s"><h2>The numbers today</h2><p class="sub">Ready to quote. They update every day; please give the date.</p>
<ol class="quotes">{facts_html}</ol>
<p class="muted small">Every live number is a floor: Limbowatch sees only the {m["coverage"]["watchlist_repos"]:,} repositories
it watches. <a href="/methodology/">Methodology</a></p></section>

<section class="s"><h2>The queue, as a chart</h2><p class="sub">Free to republish with credit. The SVG scales to any size.</p>
<div class="poster">{queue_figure(cols, undated)}</div>
<p class="links"><a href="/press/queue.svg" download>Download the chart (SVG)</a><a href="/press/limbo.csv" download>Every advisory
in limbo (CSV)</a><a href="/metrics.json">Today’s counts (JSON)</a></p></section>

<section class="s"><h2>Stories in the data</h2><div class="paths">
<div><h3>More in than out, so far</h3><p>In the {flow.get("days", 7)} days to {flow_date}, maintainers published
{flow.get("published", 0):,} new advisories in the repositories we watch, and GitHub reviewed {flow.get("reviewed", 0):,}
of those waiting. We have two weeks of data: a rate, not yet a trend. The <a href="{ISSUE_URL}">daily report</a> shows
each day.</p></div>
<div><h3>Dependabot sees the package, not the advisory</h3><p>In 13 popular projects, every package affected by an
advisory in limbo was in GitHub’s dependency graph, and Dependabot alerted on none of them. It will once GitHub reviews
the advisories; until then, the projects get no warning. <a href="{COMPARE}">The comparison</a></p></div>
<div><h3>Critical and fixed, not yet reviewed</h3><p>Many advisories are published with the fix already released. Tools
that read GitHub’s database or OSV don’t alert users of the vulnerable version until the review is done. Examples are
below.</p></div>
<div><h3>Outside GitHub’s review</h3><p>{perm["count"]:,} advisories are in ecosystems GitHub doesn’t review, like C/C++
libraries and container images. Scanners that read GitHub’s database won’t flag them unless that changes.</p></div>
<div><h3>Reserved, but empty, CVE IDs</h3><p>{li["rbp"]["count"]:,} advisories cite a CVE that is reserved but not yet
published, so looking it up returns nothing. The CVE Program’s policy expects a record within 72 hours of disclosure.</p></div>
<div><h3>85 days for one CVE</h3><p>A critical advisory for an NSA open-source project waited 85 days for its CVE
to be published. It covers a release .jar and a Docker image, so GitHub won’t review it, and OSV lists the CVE without a
package: scanners can’t match it. <a href="/why/">The story</a></p></div></div></section>

<section class="s"><h2>Examples you can check</h2><p class="sub">Critical advisories with a released fix, published this
past year, still waiting longest. Each links to our facts page and to the maintainers’ advisory on GitHub.</p>
<div class="tbl"><table><thead><tr><th scope="col">Package</th><th scope="col">Advisory</th><th scope="col">Fixed in</th>
<th scope="col" class="n">Waiting</th></tr></thead><tbody>{examples or '<tr><td colspan="4" class="muted">None right now.</td></tr>'}</tbody></table></div></section>

<section class="s two"><div><h2 class="sm">How to cite</h2><pre class="light wrapcode">{E(cite)}</pre>
<p class="sub">Data is licensed CC BY 4.0. Advisory facts come from GitHub; we don’t republish advisory text, so quote
the maintainers’ advisory directly.</p></div>
<div><h2 class="sm">Logo</h2><p class="sub">An hourglass whose last grain is stuck in the neck: published above, not yet
reviewed below.</p><ul class="kit">{kit}</ul></div></section>

<section class="s"><div class="note"><h3>About Limbowatch</h3><ul>
<li>An independent open-source project, created by Yujia Lin after the advisory for a vulnerability Yujia reported spent
months invisible to scanners. Not affiliated with GitHub, OSV, MITRE or NIST.</li>
<li>It reads only public data: published advisories, GitHub’s reviewed database, OSV, the CVE List and NVD.</li>
<li>The people reviewing advisories are doing their jobs. The point is the length of the queue, not who is in it.</li>
<li>Code under Apache-2.0 and data under CC BY 4.0, both on <a href="{REPO_URL}">GitHub</a>.</li></ul></div></section>
</main>
{footer()}"""
    return page(
        "Press and research · limbo.watch",
        "Live, citable numbers on security advisories waiting for GitHub review, with charts, examples, methodology and contact.",
        body,
        "/press/",
        dataset_ld(m),
    )


WATCH_SOURCES = [
    ("github-cna-cve", "Named in a CVE that GitHub assigned", "GitHub’s CNA publishes CVEs for repository advisories; the CVE List shows which repository"),
    ("reviewed-origin", "Origin of a reviewed advisory", "Every advisory in GitHub’s reviewed database that came from a repository"),
    ("seed:top100-upstreams", "Dependency of a top-100 project", "Source repositories of the dependencies of the 100 most-starred GitHub projects with a lockfile"),
    ("seed:popular-upstreams", "Dependency of an October-report project", "Source repositories of the dependencies of the 15 projects we measured in October"),
    ("seed:advisory-db-reports", "Asked about on GitHub’s advisory-database tracker", "Repositories whose advisories are cited on the public issue tracker of GitHub’s database, often because one hasn’t been reviewed"),
    ("seed:top-packages", "Source of a most-used package", "The top packages of npm, PyPI, Go, Maven, crates.io, NuGet, RubyGems and Packagist by dependent repositories, ranked by ecosyste.ms"),
    ("release", "Released a widely used package", "A new release on npm, PyPI, NuGet, crates.io, Maven Central or RubyGems of a package at least 100 repositories depend on (counts from ecosyste.ms)"),
    ("seed:cpp-upstreams", "Upstream of a C/C++ package", "The GitHub repositories that vcpkg ports, Bazel Central Registry modules and ConanCenter recipes build from"),
]  # fmt: skip


def methodology(m: dict[str, Any]) -> str:
    cov, flow = m["coverage"], m.get("flow_7d") or {}
    by_source = cov.get("by_source") or {}
    flow_end = (flow.get("ends_at") or m["generated_at"])[:10]
    tp = cov.get("top_packages") or {}
    eco_rows = "".join(
        f'<tr><th scope="row">{E(name)}</th><td class="n">{e.get("top") or 0:,}</td><td class="n">{e["repos"]:,}</td>'
        f'<td class="n">{e["watched"]:,}</td>'
        f'<td class="n">{e["checked"]:,}</td><td class="n">{e["with_advisories"]:,}</td></tr>'
        for name, e in sorted((tp.get("ecosystems") or {}).items(), key=lambda kv: kv[0].lower())
    )
    eco_table = (
        "<p><strong>Coverage of the most-used packages.</strong> The source repositories of the top packages in each "
        "ecosystem, by dependent repositories (ranking from ecosyste.ms, "
        f"{E(str(tp.get('generated') or ''))}):</p>"
        '<table class="eco"><thead><tr><th scope="col">Ecosystem</th><th scope="col" class="n">Top packages</th>'
        '<th scope="col" class="n">Repositories</th><th scope="col" class="n">Watched</th><th scope="col" class="n">Checked</th>'
        '<th scope="col" class="n">With advisories</th></tr></thead>'
        f"<tbody>{eco_rows}</tbody></table>"
        if eco_rows
        else ""
    )
    watch_table = (
        '<table class="eco"><thead><tr><th scope="col">Why a repository is watched</th><th scope="col" class="n">Repositories</th>'
        "</tr></thead><tbody>"
        + "".join(
            f'<tr><th scope="row">{E(label)}<small class="muted" style="display:block;font-weight:400">{E(why)}</small></th>'
            f'<td class="n">{(cov.get("added_by_release") or 0) if key == "release" else by_source.get(key, 0):,}</td></tr>'
            for key, label, why in WATCH_SOURCES
        )
        + '</tbody></table><p class="muted small">A repository can be on the list for several reasons, so these add up to more '
        "than the total. Repositories found through earlier advisory activity (the first two rows) publish most of the "
        "advisories we see.</p>"
    )
    sections = [
        ("limbo", "What “in limbo” means", """<p>An advisory is in limbo when all of these are true:</p><ul>
<li>A maintainer has published it as a GitHub repository security advisory.</li>
<li>It isn’t in GitHub’s reviewed Advisory Database, either under its own ID or as a duplicate: an already reviewed
advisory for the same CVE and the same packages. A CVE reviewed for other packages only (a fork, a sub-crate, a package
that bundles another) doesn’t count, because scanners report it for those packages, not for this one.</li>
<li>It isn’t in OSV.</li>
<li>Its package is in an ecosystem GitHub reviews, such as npm, PyPI, Maven, Go, RubyGems, crates.io, NuGet or Packagist.</li></ul>
<p>Dependabot alerts, npm audit, pip-audit and OSV-Scanner read GitHub’s reviewed database or OSV, as do many tools
built on them, so they don’t report these advisories until GitHub reviews them. Tools with other sources may.</p>"""),
        ("permanent", "Likely permanent", f"""<p>Advisories in ecosystems GitHub doesn’t review (C/C++, container images,
free-text package names, “other”) are counted separately, as likely permanent: {m["likely_permanent"]["count"]:,} today.
Scanners that read GitHub’s database will probably never see them. They aren’t in the headline number.</p>"""),
        ("sources", "Sources", """<ul>
<li><strong>GitHub repository security advisories</strong>, read through the GitHub REST API from each watched repository.</li>
<li><strong>GitHub’s reviewed Advisory Database</strong>, synced every day.</li>
<li><strong>OSV.dev</strong>, queried by advisory ID.</li>
<li><strong>The CVE List</strong> (cvelistV5) and CVE Services, for whether a CVE is reserved or published, and for CVEs
other CNAs published that point to an advisory.</li>
<li><strong>The Go module proxy</strong>, for which Go module contains each package path an advisory names, so a
package is matched against its module’s version.</li>
<li><strong>The NVD API</strong>, for NVD’s status. This product uses the NVD API but is not endorsed or certified by the NVD.</li></ul>
<p>Facts are recorded only when they change, and each change is kept as an event, so every advisory page shows its history.</p>"""),
        ("coverage", "Coverage: every number is a floor", f"""<p>GitHub has no public list of every repository advisory,
and an advisory waiting for review isn’t in its global database, not even as “unreviewed” (FINDINGS F-012). So
Limbowatch can only see the repositories it checks: {cov["watchlist_repos"]:,} today, chosen by this logic:</p>
{watch_table}
<ul>
<li>Once a repository is on the list it stays, and every advisory it publishes is tracked.</li>
<li>Repositories with an advisory in limbo are re-checked daily, those with other advisories every 3 days, and the rest every 30 days.
Repositories are also checked about a day and about three days after their package releases on npm, PyPI, Go, Maven, NuGet, crates.io, RubyGems or Packagist, because most advisories are published right after the fix ships.
{cov["on_schedule"]:,} are up to date on that schedule right now. Unchanged repositories cost nothing to re-check.</li>
<li>The full list is public: <a href="/feed/repos.txt">repos.txt</a> (those with advisories) and
<a href="/feed/watchlist.json">watchlist.json</a> (every repository, with when it was last checked). Because it includes
repositories chosen from <a href="https://ecosyste.ms">ecosyste.ms</a> package rankings, those two files are licensed
CC BY-SA 4.0; advisory data stays CC BY 4.0.</li>
<li>The most-used packages are being added in stages: the top 1,000 per ecosystem on 7 November 2026, then the top 10,000,
first for NuGet, Packagist, Maven and RubyGems, where coverage was weakest, then from 9 November for npm, PyPI, Go
and crates.io
(FINDINGS <a href="{FINDINGS_URL}#f-099">F-099</a>, <a href="{FINDINGS_URL}#f-100">F-100</a>). A run checks at most 2,500 new repositories, so the daily re-checks
keep their turn.</li></ul>
<p><strong>How much that covers.</strong> In the {flow.get("days", 7)} days to {flow_end}, the tracker saw
{flow.get("published_all_ecosystems", 0):,} newly published advisories, in every ecosystem. GitHub said in June 2026 that it
receives more than 5,000 repository advisories a week, so Limbowatch sees roughly one in four of everything published
(FINDINGS <a href="{FINDINGS_URL}#f-098">F-098</a>, an estimate). Coverage of what real projects depend on is far
higher: the upstreams of the projects in our October report were almost all already watched
(<a href="{FINDINGS_URL}#f-085">F-085</a>).</p>
{eco_table}
<p><strong>What it can’t see.</strong> A repository whose first advisory has no CVE, hasn’t been reviewed, and isn’t a
dependency of a project we follow. It appears once a CVE or a review reveals it. When the list grows, older advisories are
found for the first time; the daily report counts these separately, so coverage growth isn’t mistaken for new limbo.</p>"""),
        ("flow", "The weekly flow", f"""<p>“Published in the last 7 days” counts advisories whose maintainer published them in
that window, in watched repositories and ecosystems GitHub reviews: {flow.get("published", 0):,} this week. “Reviewed”
counts advisories that left limbo in the same window because GitHub reviewed them: {flow.get("reviewed", 0):,}.
{flow.get("left", 0):,} left limbo in total, including duplicates and withdrawals. Both counts are floors, and a
repository checked every few days can add its new advisories a few days late.</p>"""),
        ("wait", "How waits are measured", """<p>A wait runs from the maintainer’s publication time on GitHub. “Median wait so
far” is for advisories still waiting, so it understates how long they will wait in the end. Completed waits, from
publication to review, are in the <a href="/tracker/">tracker’s “left limbo” tab</a> and the October report, which
measured a median of 23 days for 990 reviewed advisories.</p>"""),
        ("accuracy", "How we check ourselves", f"""<ul>
<li>Findings are checked against primary sources only (GitHub, OSV, the CVE List, NVD), never web search or AI summaries.</li>
<li>In November 2026 we rechecked 657 project findings live: none was contradicted (<a href="{FINDINGS_URL}#f-085">F-085</a>).
The 16 demo findings were rechecked one by one (<a href="{EVIDENCE}">evidence</a>).</li>
<li>On 8 November 2026 we rechecked 1,140 findings in 13 projects with each ecosystem’s own version library (semver,
packaging, <span class="mono">Gem::Requirement</span>, <span class="mono">golang.org/x/mod</span>): 1,080 confirmed,
29 reported only as possible, 26 that depend on reading a malformed range, and 5 false positives. The false positives were
Go modules whose path sits below another module’s; release 0.1.0a4 fixed them by asking the Go module proxy which module
contains each path (<a href="{FINDINGS_URL}#f-112">F-112</a>, <a href="{FINDINGS_URL}#f-113">F-113</a>,
<a href="{FINDINGS_URL}#f-114">F-114</a>). In the same projects Dependabot alerted on none of the 1,140
(<a href="{COMPARE}">comparison</a>).</li>
<li>Version ranges are as entered by maintainers and haven’t been reviewed. A range that contradicts its own fix is reported as
“possibly affected”, never as certain. Versions are compared with each ecosystem’s own rules, never as text.</li>
<li>Package names are cleaned only where the fix is certain (stray spaces, a URL around the name, canonical spelling), and
the original is kept. <a href="/quality/">Advisories scanners can’t match</a> lists the rest.</li>
<li>Everything we learn goes into a public <a href="{FINDINGS_URL}">research log</a>, with method, sample and caveats.</li></ul>"""),
        ("publish", "What we publish, and what we don’t", """<p>Facts only: IDs, repository, package, ecosystem, version
range, fixed version, severity, CVE state, dates and links. We don’t copy advisory titles, descriptions, authors or credits;
every record links to the maintainers’ advisory.</p>"""),
        ("maintainers", "What helps, if you maintain a project", """<ul>
<li>Request a CVE when you publish the advisory, so CVE-based tools have something to find.</li>
<li>Fill in both the affected range and the fixed version, with the package’s exact name in the right ecosystem.</li>
<li>Check <a href="/quality/">advisories scanners can’t match</a>: a typo in a package name keeps an advisory invisible
even after it’s reviewed.</li></ul>"""),
        ("corrections", "Corrections", f"""<p>If a number or an advisory page is wrong, open an issue on <a href="{REPO_URL}/issues">GitHub</a>
or write to the address on the <a href="/press/#contact">press page</a>. Corrections are fixed in the code and logged in the research log.</p>"""),
        ("reproduce", "Reproduce it", f"""<p>The tracker, the site and the analysis are open source under Apache-2.0. The tracker’s
daily state is committed to the <a href="{REPO_URL}/tree/tracker-data">tracker-data branch</a>, so any number here can be
recomputed. The data is CC BY 4.0.</p>"""),
    ]  # fmt: skip
    toc = "".join(f'<li><a href="#{k}">{E(t)}</a></li>' for k, t, _ in sections)
    secs = "".join(f'<section id="{k}"><h2 class="sm">{E(t)}</h2>{b}</section>' for k, t, b in sections)
    body = f"""<header class="top">{header("methodology")}</header>
<main class="wrap"><div class="doc">
<div><p class="eyebrow">How every number on limbo.watch is made</p><h1 class="page">Methodology</h1>
<nav class="toc" aria-label="On this page"><ol>{toc}</ol></nav></div>
<article class="prose">{secs}</article></div></main>
{footer()}"""
    return page(
        "Methodology · limbo.watch",
        "How limbo.watch decides an advisory is in limbo, where the data comes from, what it covers and how it’s checked.",
        body,
        "/methodology/",
    )


# --- machine-readable extras ------------------------------------------------------------------------


def _iso(d: datetime) -> str:
    return d.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def atom(rows: list[Item], now: datetime, path: str, title: str, subtitle: str) -> str:
    """An Atom feed of advisories entering limbo, newest first. Facts only, like the pages."""
    entries = []
    for i in sorted(rows, key=lambda i: i.adv.published_at or now, reverse=True)[:100]:
        a = i.adv
        when = _iso(a.published_at or now)
        fix = fixes(i) or "not stated"
        cve = cves(i) or CVE_TEXT[CVE_KEY[i.assessment.cve_label]].lower()
        summary = (
            f"{(a.severity or 'unknown').capitalize()} advisory for {pkg_names(i)} ({eco_names(i)}), published in {a.repo}. "
            f"Fixed in: {fix}. CVE: {cve}. Not yet in GitHub’s reviewed database or OSV, so most scanners don’t report it."
        )
        entries.append(
            f"<entry><id>{SITE}/advisory/{E(a.ghsa_id)}/</id><title>{E((a.severity or 'unknown').capitalize())}: "
            f"{E(pkg_names(i))} ({E(eco_names(i))}), {E(a.ghsa_id)}</title><updated>{when}</updated><published>{when}</published>"
            f'<link rel="alternate" type="text/html" href="{SITE}/advisory/{E(a.ghsa_id)}/"/>'
            f'<link rel="related" type="text/html" href="{E(a.html_url)}"/><summary>{E(summary)}</summary></entry>'
        )
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n<feed xmlns="http://www.w3.org/2005/Atom">'
        f"<id>{SITE}{path}</id><title>{E(title)}</title><subtitle>{E(subtitle)}</subtitle><updated>{_iso(now)}</updated>"
        f'<link rel="self" href="{SITE}{path}"/><link rel="alternate" type="text/html" href="{SITE}/tracker/"/>'
        f"<author><name>Limbowatch</name><uri>{SITE}</uri></author><rights>{E(ATTRIBUTION)}</rights>"
        + "".join(entries)
        + "</feed>\n"
    )


CSV_COLUMNS = ["ghsa_id", "status", "severity", "cvss_score", "ecosystem", "packages", "affected_versions", "fixed_in",
               "cve_state", "cves", "published", "days_waiting", "repository", "advisory_url", "limbo_url"]  # fmt: skip


def limbo_csv(items: list[Item], now: datetime) -> str:
    """Every advisory in limbo as CSV, one row per advisory, for spreadsheets: pending review first, then likely
    permanent, each by severity and then longest wait. UTF-8 with a byte-order mark, so Excel reads names correctly.
    Ranges and fixed versions are as entered by the maintainer."""
    buf = io.StringIO()
    buf.write("\ufeff")
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(CSV_COLUMNS)
    for kind, rows in (("pending review", pending(items)), ("likely permanent", permanent(items))):
        key = lambda i: (SEVERITY_ORDER.get((i.adv.severity or "").lower(), 9), i.adv.published_at or now)  # noqa: E731
        for i in sorted(rows, key=key):
            a = days_since(i.adv.published_at, now)
            pkgs = [p for p in i.adv.packages if p.name]
            names = list(dict.fromkeys(_name(p).name or p.name or "" for p in pkgs))
            ranges = "; ".join(
                f"{_name(p).name or p.name}: {p.vulnerable_version_range or 'not stated'}" if len(names) > 1
                else p.vulnerable_version_range or "not stated"
                for p in pkgs
            ) if pkgs else ""  # fmt: skip
            row = [i.adv.ghsa_id, kind, i.adv.severity or "unknown", "" if i.adv.cvss_score is None else f"{i.adv.cvss_score:g}",
                   eco_names(i), "; ".join(names), ranges, fixes(i), CVE_TEXT[CVE_KEY[i.assessment.cve_label]], cves(i),
                   i.adv.published_at.strftime("%Y-%m-%d") if i.adv.published_at else "", "" if a is None else str(int(a)),
                   i.adv.repo, i.adv.html_url, f"{SITE}/advisory/{i.adv.ghsa_id}/"]  # fmt: skip
            w.writerow([cell(v) for v in row])
    return buf.getvalue()


SITEMAP_PAGES = [
    "/",
    "/compliance/",
    "/tracker/",
    "/check/",
    "/scan/",
    "/scan/standalone/",
    "/feed/",
    "/methodology/",
    "/popular/",
    "/press/",
    "/why/",
    GAP_POST,
    "/quality/",
]


SITEMAP_CHUNK = 10_000  # URLs per sitemap file; search engines take at most 50,000


def _urlset(urls: list[tuple[str, str]]) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        + "".join(f"<url><loc>{SITE}{E(u)}</loc><lastmod>{d}</lastmod></url>\n" for u, d in urls)
        + "</urlset>\n"
    )


def sitemaps(advisories: dict[str, str], now: datetime) -> dict[str, str]:
    """`sitemap.xml`, an index, and the files it lists: the site's pages, then advisory pages in files of
    SITEMAP_CHUNK. `advisories` maps each GHSA ID with a page to the day its facts last changed, so a page's lastmod
    says when it changed, not when the site was last built (FINDINGS F-168)."""
    day = now.strftime("%Y-%m-%d")
    ids = sorted(advisories)
    files = {"sitemap-pages.xml": [(u, day) for u in SITEMAP_PAGES]}
    for n, start in enumerate(range(0, len(ids), SITEMAP_CHUNK), 1):
        chunk = ids[start : start + SITEMAP_CHUNK]
        files[f"sitemap-advisories-{n}.xml"] = [(f"/advisory/{g}/", advisories[g]) for g in chunk]
    out = {name: _urlset(urls) for name, urls in files.items()}
    out["sitemap.xml"] = (
        '<?xml version="1.0" encoding="UTF-8"?>\n<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        + "".join(
            f"<sitemap><loc>{SITE}/{name}</loc><lastmod>{max(d for _, d in urls)}</lastmod></sitemap>\n"
            for name, urls in files.items()
        )
        + "</sitemapindex>\n"
    )
    return out


def _changed(i: Item, events: list[dict[str, Any]], now: datetime) -> str:
    """The day an advisory page's facts last changed: its newest event, else when it was first seen."""
    stamps = [e["at"] for e in events if e.get("at")] or ([i.first_seen] if i.first_seen else [])
    return max(stamps)[:10] if stamps else now.strftime("%Y-%m-%d")


ROBOTS = f"User-agent: *\nAllow: /\nSitemap: {SITE}/sitemap.xml\n"


# Google Analytics 4 with Consent Mode: every storage type is denied until the visitor accepts, so a visitor who
# declines (or never answers) sends only cookieless pings. Ads storage is never granted. The choice is kept in
# localStorage, and the footer gets a "Cookie settings" link to change it.
ANALYTICS_JS = """(()=>{const id=document.currentScript.dataset.id,K='lw-consent';let choice=null;
try{choice=localStorage.getItem(K)}catch(e){}
window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments)}
gtag('consent','default',{ad_storage:'denied',ad_user_data:'denied',ad_personalization:'denied',
 analytics_storage:choice==='granted'?'granted':'denied'});
gtag('set','ads_data_redaction',true);gtag('js',new Date());gtag('config',id);
const s=document.createElement('script');s.async=true;s.src='https://www.googletagmanager.com/gtag/js?id='+encodeURIComponent(id);
document.head.appendChild(s);
const b=document.createElement('div');b.className='consent';b.setAttribute('role','region');b.setAttribute('aria-label','Cookie consent');
b.innerHTML='<p>limbo.watch uses Google Analytics to count visits. Allow cookies? If you don\u2019t, it sends only anonymous counts without cookies.</p>'
 +'<div><button type="button" class="btn solid" data-v="granted">Allow cookies</button><button type="button" class="btn line" data-v="denied">No thanks</button></div>';
b.hidden=!!choice;document.body.appendChild(b);
b.addEventListener('click',e=>{const v=e.target.closest('button')?.dataset.v;if(!v)return;
 try{localStorage.setItem(K,v)}catch(e){}gtag('consent','update',{analytics_storage:v});b.hidden=true;
 if(v==='denied')document.cookie.split(';').map(c=>c.split('=')[0].trim()).filter(n=>n.startsWith('_ga')).forEach(n=>{
  for(const d of ['',';domain='+location.hostname,';domain=.'+location.hostname])document.cookie=n+'=;Max-Age=0;path=/'+d;});});
const f=document.querySelector('footer .f p:last-child');
if(f){const a=document.createElement('a');a.href='#';a.textContent='Cookie settings';f.append(' \u00b7 ',a);
 a.addEventListener('click',e=>{e.preventDefault();b.hidden=false;b.querySelector('button').focus();});}
})();
"""
GA_ID = re.compile(r"G-[A-Z0-9]{4,16}")


def build(
    items: list[Item],
    metrics: dict[str, Any],
    now: datetime,
    events: list[dict[str, Any]] | None = None,
    sample: dict[str, Any] | None = None,
    analytics_id: str | None = None,
    proof: Proof | None = None,
    showcase: Showcase | None = None,
) -> dict[str, str]:
    """Every page of the site, keyed by its path under the output directory. With a GA4 measurement ID,
    every page loads Google Analytics behind a consent banner."""
    if analytics_id and not GA_ID.fullmatch(analytics_id):
        raise ValueError(f"not a GA4 measurement ID: {analytics_id!r}")
    events = events or []
    now = now.astimezone(UTC)
    by_ghsa: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in events:
        by_ghsa[e["ghsa_id"]].append(e)
    data = tracker_data(items, events, now)
    # Every advisory that is or was in limbo has a page, so links (the tracker's "left limbo" tab, shared links) never break
    was_in_limbo = {e["ghsa_id"] for e in events if e["event"].startswith("in limbo -> ")}
    with_page = [i for i in items if i.assessment.status is Status.LIMBO or i.adv.ghsa_id in was_in_limbo]
    out = {
        "index.html": home(items, metrics, now, proof, showcase),
        "tracker/index.html": tracker(metrics, data),
        "tracker/data.json": json.dumps(data, separators=(",", ":")),
        "check/index.html": check_page(metrics),
        "check/index.json": json.dumps(check.index(items, metrics["generated_at"]), separators=(",", ":")),
        "assets/check.js": check.SCRIPT,
        "feed/index.html": feed(metrics, sample),
        "scan/index.html": scan(metrics),
        "scan/standalone/index.html": standalone(metrics),
        "why/index.html": why(metrics),
        "blog/review-gap/index.html": review_gap(),
        "compliance/index.html": compliance(metrics),
        "quality/index.html": quality(items),
        "methodology/index.html": methodology(metrics),
        "press/index.html": press(items, metrics, now),
        "press/queue.svg": queue_poster(queue_cols(pending(items), now)[0], metrics),
        "press/limbo.csv": limbo_csv(items, now),
        "feed/limbo.atom": atom(
            pending(items),
            now,
            "/feed/limbo.atom",
            "New advisories in limbo · limbo.watch",
            "Security advisories published on GitHub that scanners can’t see yet, newest first.",
        ),
        "feed/critical.atom": atom(
            [i for i in pending(items) if (i.adv.severity or "").lower() in ("critical", "high")],
            now,
            "/feed/critical.atom",
            "New critical and high advisories in limbo · limbo.watch",
            "Critical and high security advisories published on GitHub that scanners can’t see yet.",
        ),
        **sitemaps({i.adv.ghsa_id: _changed(i, by_ghsa.get(i.adv.ghsa_id, []), now) for i in with_page}, now),
        **(
            {"popular/index.html": popular(showcase), "popular/data.json": popular_data(showcase)}
            if showcase is not None and showcase.read
            else {}
        ),
        "robots.txt": ROBOTS,
        "assets/site.css": CSS,
        "assets/tracker.js": TRACKER_JS,
    }
    by_repo: dict[str, list[Item]] = defaultdict(list)
    for i in with_page:
        if i.assessment.status is Status.LIMBO:
            by_repo[i.adv.repo].append(i)
    for i in with_page:
        related = [r for r in by_repo.get(i.adv.repo, []) if r is not i]
        out[f"advisory/{i.adv.ghsa_id}/index.html"] = advisory(i, by_ghsa.get(i.adv.ghsa_id, []), now, related)
    if analytics_id:
        tag = f'<script src="/assets/analytics.js" data-id="{analytics_id}" defer></script>\n</head>'
        out = {k: v.replace("</head>", tag, 1) if k.endswith(".html") else v for k, v in out.items()}
        out["assets/analytics.js"] = ANALYTICS_JS
    return out
