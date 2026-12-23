"""Version-range handling for maintainer-entered advisory ranges. Pure: no I/O.

Maintainers type ranges by hand, so beyond canonical GHSA syntax ('>= 1.0, < 1.2.3') this accepts
npm style, hyphen ranges, '||' / ';' alternatives, Unicode comparison signs, common typos and a
few English forms (FINDINGS F-030, F-044). Anything else is unparseable and reported as such,
never guessed. Versions are compared with ecosystem comparators, never as strings.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from univers.versions import (
    GolangVersion,
    MavenVersion,
    NugetVersion,
    PypiVersion,
    RubygemsVersion,
    SemverVersion,
)

Constraint = tuple[str, str]  # (operator, version)
Alternative = list[Constraint]  # AND-ed constraints

_COMPOSER = re.compile(
    r"v?(\d+(?:\.\d+){0,3})(?:[._-]?(stable|beta|b|rc|alpha|a|patch|pl|p|dev)(?:[._-]?(\d+))?)?", re.I
)
_STABILITY = {
    "dev": 0,
    "alpha": 1,
    "a": 1,
    "beta": 2,
    "b": 2,
    "rc": 3,
    None: 4,
    "stable": 4,
    "patch": 5,
    "pl": 5,
    "p": 5,
}


class ComposerVersion:
    """A Packagist version ordered the way Composer orders it: up to four numeric parts, then the stability
    (dev < alpha < beta < RC < stable < patch) and its number. univers reads a fourth part as semver build
    metadata, so "6.7.13.0 < 6.7.13.1" came out False, and so did "6.7.13.0 == 6.7.13.1" (FINDINGS F-123)."""

    __slots__ = ("key", "string")

    def __init__(self, string: str) -> None:
        m = _COMPOSER.fullmatch(string.strip())
        if m is None:
            raise ValueError(f"not a Composer version: {string!r}")
        nums = [int(x) for x in m.group(1).split(".")]
        stab = (m.group(2) or "").lower() or None
        self.string = string
        self.key = (*nums, *[0] * (4 - len(nums)), _STABILITY[stab], int(m.group(3) or 0))

    def __eq__(self, other: object) -> bool:
        return isinstance(other, ComposerVersion) and self.key == other.key

    def __hash__(self) -> int:
        return hash(self.key)

    def __lt__(self, other: ComposerVersion) -> bool:
        return self.key < other.key

    def __le__(self, other: ComposerVersion) -> bool:
        return self.key <= other.key

    def __gt__(self, other: ComposerVersion) -> bool:
        return self.key > other.key

    def __ge__(self, other: ComposerVersion) -> bool:
        return self.key >= other.key

    def __str__(self) -> str:
        return self.string

    def __repr__(self) -> str:
        return f"ComposerVersion({self.string!r})"


# Words that start a pre-release. A single letter (a, b, m) does only with a number after it ("1.0b1"); alone it's a
# later patch level, as in OpenSSL's 1.1.1w or libjpeg's 9e (F-141).
_PRE = {"dev": 0, "snapshot": 0, "pre": 1, "preview": 1, "alpha": 1, "milestone": 1, "beta": 2, "rc": 3, "cr": 3}
_PRE_LETTER = {"a": 1, "m": 1, "b": 2}
_UPSTREAM_TOKEN = re.compile(r"\d+|[a-z]+")


class UpstreamVersion:
    """A version of a C/C++ (or other unpackaged) upstream, as its tags and advisories write it (PHASE0_PLAN §13.18).

    Numbers compare as numbers and any number of parts is allowed; `1.0` equals `1.0.0`. A word starting a
    pre-release (`rc1`, `beta`, `alpha.2`, `dev`) sorts before the release; any other part after the release
    numbers is a later patch level: ImageMagick's `7.1.1-38` comes after `7.1.1`, OpenSSL's `1.1.1w` after `1.1.1`
    (FINDINGS F-136, F-141)."""

    __slots__ = ("key", "string")

    def __init__(self, string: str) -> None:
        s = string.strip().lower()
        s = s[1:] if s[:1] == "v" and s[1:2].isdigit() else s
        if not s or not s[0].isdigit():
            raise ValueError(f"not a version: {string!r}")
        key: list[tuple[int, int | str]] = []
        toks = _UPSTREAM_TOKEN.findall(s)
        for n, tok in enumerate(toks):
            if tok.isdigit():
                key.append((2, int(tok)))
            elif tok in _PRE:
                key.append((0, _PRE[tok]))
            elif tok in _PRE_LETTER and n + 1 < len(toks) and toks[n + 1].isdigit():
                key.append((0, _PRE_LETTER[tok]))  # "1.0b1"
            else:
                key.append((1, tok))  # p, patch, post, r, a trailing letter ("1.1.1w"): after the release
        n = next((i for i, k in enumerate(key) if k[0] != 2), len(key))
        release, rest = key[:n], key[n:]
        while len(release) > 1 and release[-1] == (2, 0):  # 1.0.0 == 1.0, also before "-rc1"
            release.pop()
        self.string, self.key = string, tuple(release + rest)

    def _cmp(self, other: UpstreamVersion) -> int:
        a, b = self.key, other.key
        for i in range(max(len(a), len(b))):
            x = a[i] if i < len(a) else (1, "")  # the end: after a pre-release, before a number or patch word
            y = b[i] if i < len(b) else (1, "")
            if x != y:
                return -1 if (x[0], str(x[1]).zfill(12)) < (y[0], str(y[1]).zfill(12)) else 1
        return 0

    def __eq__(self, other: object) -> bool:
        return isinstance(other, UpstreamVersion) and self._cmp(other) == 0

    def __hash__(self) -> int:
        return hash(self.key)

    def __lt__(self, other: UpstreamVersion) -> bool:
        return self._cmp(other) < 0

    def __le__(self, other: UpstreamVersion) -> bool:
        return self._cmp(other) <= 0

    def __gt__(self, other: UpstreamVersion) -> bool:
        return self._cmp(other) > 0

    def __ge__(self, other: UpstreamVersion) -> bool:
        return self._cmp(other) >= 0

    def __str__(self) -> str:
        return self.string

    def __repr__(self) -> str:
        return f"UpstreamVersion({self.string!r})"


UPSTREAM = "upstream"  # the VERSION_CLASS key for upstream sources' versions and their advisories' ranges
_SUFFIX = (
    r"(?:[-.]?(?:rc|alpha|beta|preview|pre|dev)(?:\.?\d+)?"  # a pre-release word, with or without a number (3.0.0-rc)
    r"|[-.]?(?:a|b|p|patch|r)\.?\d+"  # a letter needs one (1.0b1, -r2)
    r"|-\d+(?![.\d]))"  # a patch number (7.1.1-38)
)
# The first dotted version in a tag, its separators "." or "_", a trailing letter (1.1.1w), then a pre-release, a
# revision or a patch number (-rc.1, -r2, 7.1.1-38); words after it (-win64) and build metadata (+2024…) aren't part.
_TAG_DOTTED = re.compile(rf"(?<!\d)(?<!\d\.)(\d+(?:[._]\d+)+)([a-z](?![a-z0-9]))?({_SUFFIX})?", re.I)
_TAG_SINGLE = re.compile(
    r"(?<![\d.])(\d+)([a-z](?![a-z0-9]))?((?:[-.]?(?:rc|alpha|beta|preview|pre|dev)\.?\d*))?(?![\d.])", re.I
)
_TAG_DATE = re.compile(r"(?<!\d)(\d{4}-\d{2}(?:-\d{2})?[a-z]?)(?![\d-])")  # 2024-07-02, 2024-04, 2024-04a


def version_of_tag(tag: str) -> str | None:
    """The version a tag names: `v1.2.3` → 1.2.3, `curl-8_10_0` → 8.10.0, `pcre2-10.44` → 10.44, `OpenSSL_1_1_1w` →
    1.1.1w, `v2.5.0-win64` → 2.5.0, `jpeg-9e` → 9e, `2024-07-02` as is. None when the tag names none, or several
    plain numbers and no dotted version (F-141)."""
    s = tag.split("+", 1)[0]  # build metadata
    if m := _TAG_DATE.search(s):
        return m.group(1)
    if m := _TAG_DOTTED.search(s):
        return m.group(1).replace("_", ".") + (m.group(2) or "") + (m.group(3) or "")
    singles = list(_TAG_SINGLE.finditer(s))
    if len(singles) == 1:
        m = singles[0]
        return m.group(1) + (m.group(2) or "") + (m.group(3) or "")
    return None


def tag_for(version: str, tags: dict[str, str]) -> str | None:
    """The tag that names `version` among `tags` (name → commit): `X` or `vX`, else the one tag whose version reads
    the same (`bacnet-stack-1.6.0`, `release-22.1.8`, `curl-8_10_0`). None when there's none, or several disagree
    (FINDINGS F-136)."""
    v = version.strip()
    for t in (v, f"v{v}", v.removeprefix("v")):
        if t in tags:
            return t
    try:
        want = UpstreamVersion(v)
    except ValueError:
        return None
    hits = []
    for t in tags:
        tv = version_of_tag(t)
        try:
            if tv is not None and UpstreamVersion(tv) == want:
                hits.append(t)
        except ValueError:
            continue
    commits = {tags[t] for t in hits}
    return sorted(hits)[0] if hits and len(commits) == 1 else None


VERSION_CLASS: dict[str, Any] = {
    "npm": SemverVersion,
    "pip": PypiVersion,
    "go": GolangVersion,
    "rust": SemverVersion,
    "composer": ComposerVersion,
    "rubygems": RubygemsVersion,
    "maven": MavenVersion,
    "nuget": NugetVersion,
    # Hex, Pub, Swift and GitHub Actions versions are semantic versions (tags may carry a leading "v", stripped)
    "erlang": SemverVersion,
    "pub": SemverVersion,
    "swift": SemverVersion,
    "actions": SemverVersion,  # release tags such as v4.1.2; univers reads "v4" and "4.1" as 4.0.0 and 4.1.0
    UPSTREAM: UpstreamVersion,
}
SEMVER_ECOSYSTEMS = {"npm", "go", "rust"}

_OP = r"(?:<=|>=|=<|=>|==|!=|<|>|=)"
_VER = r"v?\d[0-9A-Za-z.\-+_]*"
_TOKEN = re.compile(rf"({_OP})?\s*({_VER}|\*)")
_SEMVER = re.compile(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
# A commit hash ("4b24f1e", "585c6a59…"), which some maintainers enter as a bound or a fix. Version parsers read one
# leniently, univers and OSV-Scanner alike ("4b24f1e" as 4.0.0-b24f1e), so "<= 4b24f1e" would match every release
# below 4.0.0. A range or fix that names one is left unread instead (F-238). Only a whole value counts: a Go
# pseudo-version ends in a hash and is a version.
_COMMIT = re.compile(r"(?=[0-9]*[a-f])[0-9a-f]{7,}")  # SHA-1, SHA-256, or several run together


def is_commit(value: str) -> bool:
    return _COMMIT.fullmatch(value.lstrip("v")) is not None


def names_commit(text: str | None) -> bool:
    """A range or fixed-version field names a commit hash where a version goes."""
    return any(is_commit(t) for t in re.split(r"[\s,;|<>=~^]+", text or "") if t)


_COMMIT_BOUND = re.compile(r"(<=|<|>=|>|=)?\s*\b([0-9A-Fa-f]{7,})\b")
_FIX_COMMIT = re.compile(r"(>=|=>|>)?\s*\b([0-9A-Fa-f]{7,})\b")


def commit_bounds(rng: str | None) -> list[tuple[str, str]] | None:
    """A range written only in commits (`< 28924c06…`, `>= cbbd829, < 4d3e5d7`): its (operator, commit) bounds, or None
    for anything else. A bare commit reads as `<=`: like an exact version, it's mostly the last affected one (F-141).
    Several upper bounds are one per branch, as nixpkgs gives them. Only a repository's history can place them
    (`limbowatch.watch.upstream_check`, F-242)."""
    s = re.sub(r"\([^()]*\)", " ", (rng or "").strip())  # branch notes: "< 56988ff0… (unstable), < d585497e… (26.05)"
    found = [(op, h.lower()) for op, h in _COMMIT_BOUND.findall(s)]
    if not found or re.sub(r"(?i)[\s,]|\band\b", "", _COMMIT_BOUND.sub(" ", s)):
        return None  # text beside the commits ("up to", "~1", a version): not a range of commits
    if not all(is_commit(h) for _, h in found):
        return None
    return [("<=" if op in ("", "=") else op, h) for op, h in found]


def fix_commits(patched: str | None) -> list[tuple[bool, str]]:
    """The commits a fixed-version field names, anywhere in its text ("v3.27.0, Commit e37e9127…"), each with whether
    it's strict (`> 9543d188`: the commits after it are fixed, not it)."""
    return [(op == ">", h.lower()) for op, h in _FIX_COMMIT.findall(patched or "") if is_commit(h.lower())]


def commit_note(version: str, rng: str | None, patched: str | None) -> str | None:
    """Why a verdict on `version` can't be given because the advisory names commits (F-238), or None. A range that
    names one can't be read; an open-ended range whose fix is a commit ("*", fixed in 592ce1b…) can be, but which
    release has the fix isn't known."""
    if names_commit(rng):
        return f"the advisory's range “{rng}” names a commit, not a release, so it can't be compared with a version"
    if names_commit(patched) and _open_ended(rng):
        return f"{version} is in the range “{rng}”; the fix is named as a commit (“{patched}”), not a release"
    return None


def _open_ended(rng: str | None) -> bool:
    return any(not any(op in ("<", "<=", "=") for op, _ in alt) for alt in parse_range(rng or "") or [])


def _caret_tilde(op: str, ver: str) -> Alternative | None:
    parts = re.match(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(.*)$", ver)
    if not parts:
        return None
    major, minor, patch = (int(x) if x else 0 for x in parts.groups()[:3])
    lo = ver.lstrip("v")
    if op == "~":
        return [(">=", lo), ("<", f"{major}.{minor + 1}.0")]
    if major > 0:
        return [(">=", lo), ("<", f"{major + 1}.0.0")]
    if minor > 0:
        return [(">=", lo), ("<", f"0.{minor + 1}.0")]
    return [(">=", lo), ("<", f"0.0.{patch + 1}")]


_WILDCARD = re.compile(r"(?<![\w.])(>=|<=|=>|=<|==|>|<|=)?\s*(v?\d+(?:\.\d+)*)\.[*xX](?:\.[*xX])*(?![\w.])")


# "1.2.*-1.6.*": from the first line to the end of the last, not those two lines alone (F-267)
_WILDCARD_SPAN = re.compile(r"(?<![\w.])(v?\d+(?:\.\d+)*)\.[*xX]\s*-\s*(v?\d+(?:\.\d+)*\.[*xX])(?![\w.])")


def _wildcard(m: re.Match[str]) -> str:
    """A wildcard: "2.16.*" is 2.16.0 up to 2.17.0; with an operator, the bound that operator means (F-123)."""
    op, base = m.group(1) or "=", m.group(2)
    v, nums = ("v" if base.startswith("v") else ""), base.lstrip("v").split(".")
    up = [*nums[:-1], str(int(nums[-1]) + 1)]
    pad = max(3 - len(nums) - 1, 0) * [".0"]  # three parts at least, so semver ecosystems can read them
    lo = v + ".".join(nums) + ".0" + "".join(pad)
    hi = v + ".".join(up) + ".0" + "".join(pad)
    return {">=": f">= {lo}", "=>": f">= {lo}", ">": f">= {hi}", "<": f"< {lo}", "<=": f"< {hi}", "=<": f"< {hi}"}.get(
        op, f">= {lo}, < {hi}"
    )


_SPAN = re.compile(r"(?<![\w.~^-])(v?(\d+(?:\.\d+){2,3}))-(v?(\d+(?:\.\d+){2,3}))(?![\w.-])")


def _span(m: re.Match[str]) -> str:
    """Two versions of three or four parts joined by a hyphen, the second higher, are a span the way "A - B" is.
    Anything else ("1.0.0-0.3.7", a numeric pre-release; Maven's "3.0-20251107.114628") is left as written."""
    lo, hi = [int(x) for x in m.group(2).split(".")], [int(x) for x in m.group(4).split(".")]
    return f"{m.group(1)} - {m.group(3)}" if hi > lo and hi[0] >= lo[0] else m.group(0)


def parse_range(rng: str) -> list[Alternative] | None:
    """OR-ed alternatives of AND-ed constraints, or None if any part is left unparsed."""
    s = rng.strip().replace("≤", "<=").replace("≥", ">=")
    if not s:
        return None
    s = re.sub(r"(?i)\bversions?\s*(?=[<>=≤≥v\d])", "", s)  # "Version > v9.1.0425 and Version < v9.1.0689"
    s = _WILDCARD_SPAN.sub(r">= \1.*, <= \2", s)
    s = _WILDCARD.sub(_wildcard, s)
    if re.fullmatch(r"(?i)(?:all|any)(?: versions)?", s):
        s = "*"
    s = re.sub(r"\s*&&?\s*", ", ", s)
    s = re.sub(rf"(?:>=\s*)?({_VER})\s+(?:to|through)\s+({_VER})", r"\1 - \2", s, flags=re.I)
    s = re.sub(rf"(?<![\w.~^])({_VER})\s*~\s*({_VER})", r"\1 - \2", s)  # "1.4.0~1.4.10": a span, not a tilde range
    s = _SPAN.sub(_span, s)  # "11.0.0-11.5.50": a span, not a pre-release (F-123)
    s = re.sub(rf"({_VER})\s+and\s+(?:earlier|below|lower|prior)\b", r"<= \1", s, flags=re.I)
    s = re.sub(rf"({_VER})\s+and\s+(?:later|above|higher|newer)\b", r">= \1", s, flags=re.I)
    alts: list[Alternative] = []
    for raw_alt in re.split(r"\s*(?:\|\||;)\s*", s):
        alt = re.sub(r"\s+and\s+", ",", raw_alt, flags=re.I).strip().rstrip(",")
        if not alt:
            continue
        alt = re.sub(rf"^({_VER})\s*(<=?)\s*({_VER})$", r">= \1, \2 \3", alt)  # "7.0.0 < 7.29.0"
        hy = re.fullmatch(rf"({_VER})\s+-\s+({_VER})", alt)
        if hy:
            alts.append([(">=", hy.group(1)), ("<=", hy.group(2))])
            continue
        cons: Alternative = []
        rest = alt
        for m in re.finditer(r"([\^~])\s*(" + _VER + ")", alt):
            ct = _caret_tilde(m.group(1), m.group(2))
            if ct is None:
                return None
            cons += ct
            rest = rest.replace(m.group(0), " ")
        for m in _TOKEN.finditer(rest):
            op, ver = m.group(1) or "=", m.group(2)
            op = {"=>": ">=", "=<": "<=", "==": "="}.get(op, op)
            if ver != "*":
                cons.append((op, ver))
        leftover = _TOKEN.sub("", rest).replace(",", "").strip()
        if leftover or (not cons and "*" not in alt):
            return None
        if len(cons) > 1 and all(op == "=" for op, _ in cons):
            alts += [[c] for c in cons]  # "1.0.1, 1.0.2": a list; no version equals two
            continue
        alts.append(cons)
    if any(is_commit(v) for c in alts for _, v in c):
        return None  # a commit isn't a version (F-238)
    return alts


# A pre-release written after a dot. univers reads "3.0.0.beta-1" as a build of 3.0.0, above every 3.0.0 beta (F-267)
_DOTTED_PRE = re.compile(r"(v?\d+\.\d+\.\d+)\.(dev|pre|preview|alpha|beta|rc)(?:([.-]?)(\d+))?", re.I)


def _semver(ver: str) -> str:
    """The semantic version a dotted pre-release means: 3.0.0-beta.1 for "3.0.0.beta-1", 4.0.0-beta.0 for
    "4.0.0.beta.0", and 3.0.0-rc2 for "3.0.0.rc2" (not -rc.2, which semver puts below it)."""
    m = _DOTTED_PRE.fullmatch(ver)
    if not m:
        return ver
    base, word, sep, number = m.groups()
    return f"{base}-{word}{'.' if sep else ''}{number or ''}"


def _mk(cls: Any, ver: str) -> Any:
    if cls is SemverVersion:
        ver = _semver(ver)
    if cls is GolangVersion:
        return cls(ver if ver.startswith("v") else "v" + ver)
    return cls(ver.lstrip("v"))


def _satisfiable(cls: Any, cons: Alternative) -> bool:
    """False if no version can meet every bound. Equal inclusive bounds (">= 3.8.8, <= 3.8.8") are one version."""
    lows = [(_mk(cls, b), op == ">") for op, b in cons if op in (">", ">=")]
    highs = [(_mk(cls, b), op == "<") for op, b in cons if op in ("<", "<=")]
    if not (lows and highs):
        return True
    lo = max(v for v, _ in lows)
    hi = min(v for v, _ in highs)
    strict = any(x for v, x in lows if v == lo) or any(x for v, x in highs if v == hi)
    return lo < hi or (not hi < lo and not strict)  # not `==`: "0.5.1" and "0.5.1+11" differ but neither is lower


def _contradicts(cls: Any, cons: Alternative) -> bool:
    """True only if the bounds certainly exclude each other: one this class can't read ("4.94v") doesn't say."""
    try:
        return not _satisfiable(cls, cons)
    except Exception:
        return False


def _pair_bounds(alts: list[Alternative]) -> list[Alternative]:
    """Comma-separated parts read as OR: a lone lower bound followed by a lone upper bound is one interval."""
    out: list[Alternative] = []
    i = 0
    while i < len(alts):
        a, b = alts[i], alts[i + 1] if i + 1 < len(alts) else None
        if b is not None and len(a) == 1 and len(b) == 1 and a[0][0] in (">", ">=") and b[0][0] in ("<", "<="):
            out.append([a[0], b[0]])
            i += 2
            continue
        out.append(a)
        i += 1
    return out


def _intervals(cons: Alternative) -> list[Alternative]:
    """A contradictory or mixed AND re-read as OR, in order: each lower bound opens an interval that the next
    upper bound closes, and an exact version or an upper bound with no lower bound before it stands alone.
    ">= 2.2.0, < 2.2.10, >= 2.3.0, < 2.3.7" is two intervals, not four bounds that together cover every version;
    "< 0.6.2, >= 0.7.0 < 0.7.2" is "< 0.6.2" or the interval (FINDINGS F-123)."""
    out: list[Alternative] = []
    cur: Alternative | None = None
    for op, v in cons:
        if op in (">", ">="):
            if cur:
                out.append(cur)
            cur = [(op, v)]
        elif op in ("<", "<="):
            if cur and all(o in (">", ">=", "!=") for o, _ in cur) and any(o in (">", ">=") for o, _ in cur):
                out.append([*cur, (op, v)])
                cur = None
            else:
                if cur:
                    out.append(cur)
                cur = None
                out.append([(op, v)])
        elif op == "!=" and cur is not None:
            cur.append((op, v))
        else:
            if cur:
                out.append(cur)
            cur = None
            out.append([(op, v)])
    if cur:
        out.append(cur)
    return out


def _covers_everything(cls: Any, alts: list[Alternative]) -> bool:
    """True if the alternatives together leave no version out (their intervals' union is unbounded both ways)."""
    zero = {"0", "0.0", "0.0.0", "v0", "v0.0.0"}
    spans: list[tuple[Any, bool, Any, bool]] = []
    for c in alts:
        if any(op == "!=" for op, _ in c):
            return False  # too unusual to judge; leave it as parsed
        if not c:
            return True
        lo = hi = None
        lo_in = hi_in = True
        for op, b in c:
            v = _mk(cls, b)
            if op == "=":
                lo, hi = v, v
            elif op in (">", ">="):
                if b not in zero and (lo is None or v > lo):
                    lo, lo_in = v, op == ">="
            elif hi is None or v < hi:
                hi, hi_in = v, op == "<="
        spans.append((lo, lo_in, hi, hi_in))
    starts = [(hi, hi_in) for lo, _, hi, hi_in in spans if lo is None]
    if not starts:
        return False
    if any(hi is None for hi, _ in starts):
        return True
    reach, reach_in = max(starts, key=lambda x: (x[0], x[1]))  # how far up the versions are covered from below
    bounded = [(lo, lo_in, hi, hi_in) for lo, lo_in, hi, hi_in in spans if lo is not None]
    for lo, lo_in, hi, hi_in in sorted(bounded, key=lambda s: s[0]):
        if lo < reach or (lo == reach and (lo_in or reach_in)):
            if hi is None:
                return True
            if hi > reach or (hi == reach and hi_in):
                reach, reach_in = hi, hi_in
    return False


def _line(ver: str) -> tuple[int, int] | None:
    """(major, minor) of a version, or None when they aren't plain numbers."""
    m = re.match(r"v?(\d+)\.(\d+)", ver.strip())
    return (int(m.group(1)), int(m.group(2))) if m else None


@dataclass(frozen=True)
class LineBound:
    """One upper bound of a range read one per release line (F-159)."""

    op: str  # "<" or "<="
    bound: str
    floor: str | None  # where its line's interval starts; None for the lowest bound, which covers everything below
    kept: bool  # False: the interval holds no release (iTop's "< 3.2.0" as a line of its own)
    names_line: bool  # False for "< x.y.0", which ends the line below rather than describing its own


def _line_bounds(cls: Any, cons: Alternative) -> list[LineBound] | None:
    """Two or more upper bounds and nothing else ("<= 2.12.6, <= 2.11.15"), read as one bound per release line.

    Joined by AND, every bound but the lowest would be pointless, so the maintainer means one per line: the
    lowest bound covers every older version, and each higher one starts at its own line, x.y.0 on the same major
    as the bound below it, x.0.0 on a new major (FINDINGS F-159). None when the bounds don't fall on distinct,
    ordered lines, or no higher line holds a release, so the plain reading stays.
    """
    if len(cons) < 2 or any(op not in ("<", "<=") for op, _ in cons):
        return None
    try:
        bounds = sorted(cons, key=lambda c: _mk(cls, c[1]))
        lines = [_line(b) for _, b in bounds]
        if any(ln is None for ln in lines) or len(set(lines)) != len(lines):
            return None
        out: list[LineBound] = []
        for i, ((op, b), ln) in enumerate(zip(bounds, lines, strict=True)):
            assert ln is not None
            start = ("v" if b.startswith("v") else "") + f"{ln[0]}.{ln[1]}.0"
            names = not (op == "<" and _mk(cls, b) == _mk(cls, start))
            if i == 0:
                out.append(LineBound(op, b, None, True, names))
                continue
            prev = lines[i - 1]
            assert prev is not None
            floor = start if ln[0] == prev[0] else ("v" if b.startswith("v") else "") + f"{ln[0]}.0.0"
            kept = _mk(cls, floor) < _mk(cls, b) or (op == "<=" and _mk(cls, floor) == _mk(cls, b))
            out.append(LineBound(op, b, floor, kept, names))
        return out if any(lb.kept for lb in out[1:]) else None
    except Exception:
        return None


def _per_line(cls: Any, cons: Alternative) -> list[Alternative] | None:
    lbs = _line_bounds(cls, cons)
    if lbs is None:
        return None
    return [[(lb.op, lb.bound)] if lb.floor is None else [(">=", lb.floor), (lb.op, lb.bound)] for lb in lbs if lb.kept]


def per_line_bounds(ghsa_ecosystem: str, rng: str | None) -> list[LineBound] | None:
    """The bounds of a range read one per release line (see _line_bounds), lowest first, or None."""
    cls = VERSION_CLASS.get(ghsa_ecosystem)
    rng = _with_commas(rng) if rng else None
    alts = parse_range(rng) if rng and "," in rng else None
    if cls is None or not alts or len(alts) != 1:
        return None
    return _line_bounds(cls, alts[0])


def line_gap(ghsa_ecosystem: str, version: str, bounds: list[LineBound]) -> bool | None:
    """For a version none of the per-line intervals holds: None if it lies between the lowest and highest bound
    and isn't past the bound of a line the range names (a line not listed, or a pre-release below a line's start);
    False otherwise. The browser checker does the same (check.js lineGap)."""
    cls = VERSION_CLASS.get(ghsa_ecosystem)
    if cls is None:
        return None
    v = _mk(cls, version)
    if not _mk(cls, bounds[0].bound) < v < _mk(cls, bounds[-1].bound):
        return False
    own = [lb for lb in bounds if lb.names_line and _line(lb.bound) == _line(version)]
    return False if own and v > _mk(cls, own[0].bound) else None


def _with_commas(rng: str) -> str | None:
    """A range whose bounds are joined by "and", "&&" or a space, with commas instead, so "<2.7.4 <3.0.0" is read the
    way "<2.7.4, <3.0.0" is (F-267). Unchanged if it has a comma, one bound or alternatives.

    None for an exact version beside a lower bound ("0.104.0 >= 1.67.0", fixed in 1.67.1): that could be a span or two
    alternatives, and reading it wrong would call an affected version clean."""
    if "," in rng:
        return rng
    alts = parse_range(rng)
    if not alts or len(alts) != 1 or len(alts[0]) < 2:
        return rng
    ops = {op for op, _ in alts[0]}
    if "=" in ops and ops & {">", ">="}:
        return None
    return ", ".join(f"{op} {v}" for op, v in alts[0])


def alternatives(ghsa_ecosystem: str, rng: str | None) -> list[Alternative] | None:
    """Parsed alternatives, re-reading an AND as OR when it's contradictory, or when commas join an exact
    version to a bound (FINDINGS F-085)."""
    cls = VERSION_CLASS.get(ghsa_ecosystem)
    if not rng:
        return None
    alts = parse_range(rng)
    if cls is None:
        return alts
    rng = _with_commas(rng)
    if rng is None:
        return None
    if alts and len(alts) == 1 and "," in rng and (lines := _per_line(cls, alts[0])):
        return lines  # "<= 2.12.6, <= 2.11.15": one upper bound per release line (F-159)
    try:
        mixed = alts is not None and any(len(c) > 1 and any(op == "=" for op, _ in c) for c in alts)
        # "<= 3.0.10, 4.0.0": an exact version listed beside a bound is another alternative, not an AND
        if "," in rng:
            reread = alts is None or mixed or any(not _satisfiable(cls, c) for c in alts)
        else:  # one of several alternatives, e.g. "< 1.2 || <=2.3.8 and >=3.0.0"
            reread = any(_contradicts(cls, c) for c in alts or [])
        if reread:
            segs = [parse_range(seg) for seg in re.split(r"\s*[,;]\s*(?=[<>=~^]|\d|v\d)", rng)]
            if any(sg is None for sg in segs):
                return None
            # each comma-separated part on its own; a part that still contradicts itself ("< 2.8.8 >= 2.9.0",
            # intervals without a comma between them) is read in order; then lone bounds pair up (F-123)
            parts = [
                part
                for sg in segs
                if sg
                for c in sg
                for part in (
                    _intervals(c) if (len(c) > 1 and any(op == "=" for op, _ in c)) or not _satisfiable(cls, c) else [c]
                )
            ]
            alts = _pair_bounds(parts)
            if not all(_satisfiable(cls, c) for c in alts) or _covers_everything(cls, alts):
                # still contradictory (">= 0.11.0, < 0.6.10"), or every version at once (">= 9.0.0, < 9.0.0
                # >= 8.0.0, < 8.0.11"): a maintainer's slip that can't be evaluated, not "none" or "all"
                return None
    except Exception:
        return None
    return alts


def affected(ghsa_ecosystem: str, version: str, rng: str | None) -> bool | None:
    """True/False if `version` is (not) in `rng`; None when it can't be evaluated.

    For a range read one bound per release line (F-159), a version between the listed lines on a line the
    range doesn't name is None: the maintainers didn't say whether that line is affected.
    """
    cls = VERSION_CLASS.get(ghsa_ecosystem)
    alts = alternatives(ghsa_ecosystem, rng)
    if cls is None or alts is None or not version:
        return None
    try:
        v = _mk(cls, version)
        for cons in alts:
            ok = True
            for op, bound in cons:
                b = _mk(cls, bound)
                ok = v != b if op == "!=" else {"<": v < b, "<=": v <= b, ">": v > b, ">=": v >= b, "=": v == b}[op]
                if not ok:
                    break
            if ok:
                return True
        if bounds := per_line_bounds(ghsa_ecosystem, rng):
            return line_gap(ghsa_ecosystem, version, bounds)
        return False
    except Exception:
        return None


_NO_FIX = re.compile(
    r"(?i)\s*(?:none|n/?a|tbd|[-–—]|no fix|not (?:yet )?(?:fixed|patched)|unpatched|will not fix)\b.*|\s*"
)


def fixed_versions(patched: str | None) -> list[str] | None:
    """Plain versions from the maintainer's fixed-version field, or None if it isn't plain versions.

    Accepts "1.2.3", "1.2.3, 2.0.1", ">= 1.2.3" and ">= 1.2, >= 2.0" (also "=>" and "V1.2"). Text that
    reads as a range ("< 2.5.1") or words ("tbd") is None: its meaning isn't certain (FINDINGS F-069).
    """
    if not patched:
        return None
    text = re.sub(r"(?:>=|=>)\s*", "", patched.strip())
    parts = [("v" + x[1:]) if x[:1] == "V" else x for x in re.split(r"[\s,;]+", text) if x]
    if not parts or not all(re.fullmatch(_VER, x) and not is_commit(x) for x in parts):
        return None  # words, a range, or a commit (F-238)
    return parts


def no_fix(patched: str | None) -> bool:
    """The fixed-version field says there's no fix (empty, "None", "N/A", "tbd", ...)."""
    return _NO_FIX.fullmatch(patched or "") is not None


def already_fixed(ghsa_ecosystem: str, version: str, patched: str | None) -> bool | None:
    """True if `version` is at or after the applicable fixed version (FINDINGS F-051).

    With several per-branch fixes, the fix on the same major.minor line applies. None when the
    fixed-version text can't be read as plain versions.
    """
    cls = VERSION_CLASS.get(ghsa_ecosystem)
    fixes = fixed_versions(patched)
    if cls is None or not fixes:
        return None

    def line(s: str) -> str:
        return ".".join(s.lstrip("v").split(".")[:2])

    try:
        v = _mk(cls, version)
        same = [f for f in fixes if line(f) == line(version)]
        if same:
            return bool(v >= _mk(cls, same[0]))
        if len(fixes) == 1:
            return bool(v >= _mk(cls, fixes[0]))
        return None
    except Exception:
        return None


def applicable_fix(ghsa_ecosystem: str, version: str, patched: str | None) -> str | None:
    """The fixed version that applies to `version`: the one on its major.minor line when the advisory lists one
    per release line, else the only one. None when that isn't certain."""
    fixes = fixed_versions(patched)
    if not fixes:
        return None

    def line(s: str) -> str:
        return ".".join(s.lstrip("v").split(".")[:2])

    same = [f for f in fixes if line(f) == line(version)]
    if len(same) == 1:
        return same[0]
    return fixes[0] if len(fixes) == 1 else None


def highest(ghsa_ecosystem: str, versions: list[str]) -> str | None:
    """The highest of `versions` by the ecosystem's own ordering; None if they can't all be compared."""
    cls = VERSION_CLASS.get(ghsa_ecosystem)
    if cls is None or not versions:
        return None
    try:
        return max(versions, key=lambda v: _mk(cls, v))
    except Exception:
        return None


def norm_name(ghsa_ecosystem: str, name: str) -> str:
    """A package name as finding keys and `--state` hold it. GitHub owner/repo is case-insensitive (`Azure/login`)."""
    if ghsa_ecosystem == "pip":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ghsa_ecosystem in ("npm", "rust", "composer", "actions"):
        return name.lower()
    return name


def match_name(ghsa_ecosystem: str, name: str) -> str:
    """A package name as advisories are matched to it: `norm_name`, and NuGet IDs regardless of case, as NuGet reads
    them (`dotnet tool install dotnet-EF`). Kept apart from `norm_name` so existing finding keys don't change."""
    n = norm_name(ghsa_ecosystem, name)
    return n.lower() if ghsa_ecosystem == "nuget" else n


_DOTDOT_V = r"v?\d[\w+-]*(?:\.[\w+-]+)*"


def dotdot_readings(rng: str) -> tuple[str, str] | None:
    """Both readings of a Rust-style `A .. B`: B fixed, or B affected. Matching takes the answer only
    when they agree; the feed never guesses (F-069)."""
    m = re.fullmatch(rf"\s*({_DOTDOT_V})\s*\.\.=?\s*({_DOTDOT_V})\s*", rng)
    if not m:
        return None
    a, b = m.groups()
    return f">= {a}, < {b}", f">= {a}, <= {b}"


def go_relation(advisory_path: str, module: str) -> str | None:
    """How a Go advisory path relates to a module: same / package_in_module / major_version_variant.

    A "/vN" suffix is a different module under Go's major-version rule (FINDINGS F-052).
    """
    if advisory_path == module:
        return "same"
    for longer, shorter in ((advisory_path, module), (module, advisory_path)):
        if longer.startswith(shorter + "/"):
            first = longer[len(shorter) + 1 :].split("/")[0]
            if re.fullmatch(r"v\d+", first):
                return "major_version_variant"
            return "package_in_module" if longer is advisory_path else None
    return None


def _fix_for(ghsa_ecosystem: str, low: str | None, patched: str | None) -> str | None:
    """The fixed version that closes an open-ended range starting at `low`, if it's unambiguous.

    Maintainers often enter ">= 4.29.0" as the affected range and put the fix only in the patched
    field. Without it, the OSV range would mark every later version, fixes included, as affected.
    """
    cls = VERSION_CLASS.get(ghsa_ecosystem)
    fixes = fixed_versions(patched)
    if cls is None or not fixes:
        return None
    if len(fixes) > 1 and low is not None:
        same = [f for f in fixes if f.lstrip("v").split(".")[:2] == low.lstrip("v").split(".")[:2]]
        fixes = same
    if len(fixes) != 1:
        return None
    try:
        if low is not None and not _mk(cls, fixes[0]) > _mk(cls, low):
            return None
    except Exception:
        return None
    return fixes[0]


def _fixes_per_line(ghsa_ecosystem: str, rng: str, bounds: list[LineBound], patched: str | None) -> bool:
    """The fixed versions confirm a range read one bound per release line (F-159): every bound has a fix above it
    and below the next line's start, and no fix falls inside an interval the feed would publish. nats'
    "<= 2.12.6, <= 2.11.15" with "2.14.0, 2.12.7, 2.11.16" does; "<= 2.11.5, <= 3.4.0" with "3.2.0, 3.4.1" doesn't."""
    cls = VERSION_CLASS.get(ghsa_ecosystem)
    fixes = fixed_versions(patched)
    alts = alternatives(ghsa_ecosystem, rng)
    if cls is None or not fixes or not alts:
        return False
    try:
        fx = [_mk(cls, f) for f in fixes]
        for i, lb in enumerate(bounds):
            b = _mk(cls, lb.bound)
            nxt = bounds[i + 1].floor if i + 1 < len(bounds) else None
            top = _mk(cls, nxt) if nxt else None
            if not any((f > b if lb.op == "<=" else f >= b) and (top is None or f < top) for f in fx):
                return False
        return not any(affected(ghsa_ecosystem, f, rng) for f in fixes)
    except Exception:
        return False


def osv_ranges(
    ghsa_ecosystem: str, rng: str | None, patched: str | None = None
) -> tuple[list[dict[str, Any]], list[str]] | None:
    """Convert a maintainer range to OSV `ranges` (and enumerated `versions`), or None.

    Each alternative becomes one range with introduced / fixed / last_affected events. An
    alternative that's a single "= X" becomes an enumerated version. An alternative with no upper
    bound is closed by the patched version when that's unambiguous. Anything OSV can't express
    exactly (a strict lower bound, several bounds on one side) makes the whole range None, so the
    feed falls back to publishing the raw string. So does an open-ended alternative when the fixed
    field names something that isn't a usable fix: published, it would mark the fix as affected
    (FINDINGS F-069).
    """
    alts = alternatives(ghsa_ecosystem, rng)
    if not alts:
        return None
    if (bounds := per_line_bounds(ghsa_ecosystem, rng)) and not _fixes_per_line(ghsa_ecosystem, rng or "", bounds,
                                                                                  patched):  # fmt: skip
        return None  # read one bound per line, but the fixed versions don't confirm it: publish the text (F-159)
    semver = ghsa_ecosystem in SEMVER_ECOSYSTEMS
    ranges: list[dict[str, Any]] = []
    versions: list[str] = []

    def clean(v: str) -> str:
        v = _semver(v) if VERSION_CLASS.get(ghsa_ecosystem) is SemverVersion else v
        return v.lstrip("v") if semver else v

    for cons in alts:
        ops = [op for op, _ in cons]
        if ops == ["="]:
            exact = cons[0][1]
            versions.append(_semver(exact) if VERSION_CLASS.get(ghsa_ecosystem) is SemverVersion else exact)
            continue
        lows = [v for op, v in cons if op == ">="]
        highs = [(op, v) for op, v in cons if op in ("<", "<=")]
        if any(op in (">", "!=", "=") for op in ops) or len(lows) > 1 or len(highs) > 1:
            return None
        events: list[dict[str, str]] = [{"introduced": clean(lows[0]) if lows else "0"}]
        if highs:
            op, v = highs[0]
            events.append({"fixed" if op == "<" else "last_affected": clean(v)})
        elif fix := _fix_for(ghsa_ecosystem, lows[0] if lows else None, patched):
            events.append({"fixed": clean(fix)})
        elif not no_fix(patched):
            return None
        values = [clean(e) for ev in events for e in ev.values() if e != "0"]
        kind = "SEMVER" if semver and all(_SEMVER.fullmatch(x) for x in values) else "ECOSYSTEM"
        ranges.append({"type": kind, "events": events})
    return ranges, versions
