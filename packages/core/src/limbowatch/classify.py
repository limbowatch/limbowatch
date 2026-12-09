"""Classify an advisory from its facts. Pure: no I/O.

Facts are independent (repo advisory, review, OSV, CVE, NVD) and change in any order, so the
status is recomputed from scratch every time (PHASE0_PLAN §3).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import NamedTuple

from limbowatch.ecosystems import package_name, reviewable
from limbowatch.models import GITHUB_CNA, Assessment, CveLabel, Facts, RepoAdvisory, Status

Packages = Sequence[Sequence[str]]  # (GHSA ecosystem, name) pairs


def status(f: Facts) -> Status:
    if f.reviewed or f.in_osv:
        return Status.REVIEWED
    if f.repo_state == "withdrawn":
        return Status.WITHDRAWN
    if f.repo_state != "published":
        return Status.NOT_PUBLISHED
    if f.duplicate_of:
        return Status.DUPLICATE
    return Status.LIMBO


def _key(ecosystem: str, name: str | None) -> tuple[str, str] | None:
    """A package as scanners would match it: the cleaned name, case folded. None when the name can't match any real
    package (free text, a repo name for a Go module), so it can't need a twin to cover it."""
    n = package_name(ecosystem, name)
    return (ecosystem.strip().lower(), n.name.lower()) if n and n.valid else None


class Twins(NamedTuple):
    duplicate_of: tuple[str, ...] = ()
    reviewed_for_other_packages: tuple[str, ...] = ()
    twin_covered: tuple[tuple[str, str], ...] = ()  # (ecosystem, name as entered) of the packages twins do cover


def split_twins(
    adv: RepoAdvisory, twins: Mapping[str, Packages | None], go_modules: Mapping[str, str | None] | None = None
) -> Twins:
    """Split the reviewed GHSAs sharing an advisory's CVE into duplicate_of and reviewed_for_other_packages.

    A shared CVE makes a duplicate only when the reviewed twins, together, cover every package the advisory names
    that a scanner could match (a well-formed name in an ecosystem GitHub reviews). A fork, a sub-crate or a package
    that bundles another gets the CVE reviewed for the other package only, and no scanner reports it for its own:
    GitHub reviews those separately, so they stay in limbo, with the twins named (F-262). An advisory naming no such
    package, or a twin whose packages aren't known yet (`None`), keeps the shared CVE's verdict: a duplicate. When
    twins cover some of the packages but not all, the covered ones are listed, to be left out of what's published.
    `go_modules` maps the Go package paths the tracker has resolved to their module (F-113)."""
    if not twins:
        return Twins()
    ids = tuple(sorted(twins))
    need = {
        (p.ecosystem, p.name): k for p in adv.packages if reviewable(p.ecosystem) and (k := _key(p.ecosystem, p.name))
    }
    if not need or any(t is None for t in twins.values()):
        return Twins(duplicate_of=ids)
    covered = {k for t in twins.values() for e, n in t or () if (k := _key(e, n))}
    done = {raw for raw, k in need.items() if _covered(k, covered, go_modules or {})}
    if len(done) == len(need):
        return Twins(duplicate_of=ids)
    return Twins(reviewed_for_other_packages=ids, twin_covered=tuple(sorted((e, n) for e, n in done if n)))


_MAJOR = re.compile(r"v\d+")


def _inside(path: str, module: str) -> bool:
    """A path in `module`, as far as names tell: below it, and not under a major-version suffix (`/v2` is a module
    of its own)."""
    return path == module or (
        path.startswith(module + "/") and not _MAJOR.fullmatch(path[len(module) + 1 :].split("/")[0])
    )


def _covered(k: tuple[str, str], covered: set[tuple[str, str]], go_modules: Mapping[str, str | None]) -> bool:
    """Go names a module or a package in it, as maintainers choose. With the advisory's path resolved to its module, a
    twin naming that module or a package in it covers it, and a shorter path (another module) doesn't. Unresolved,
    a twin path and the advisory's path cover each other when one lies below the other, not across a major version."""
    if k in covered:
        return True
    if k[0] != "go":
        return False
    twins = [n for e, n in covered if e == "go"]
    module = go_modules.get(k[1])
    if module:
        return any(_inside(n, module.lower()) for n in twins)
    return any(_inside(k[1], n) or _inside(n, k[1]) for n in twins)


def cve_label(f: Facts) -> CveLabel:
    if f.cited_cve:
        if f.cited_cve_state == "PUBLISHED":
            return CveLabel.PUBLISHED_CITED
        if f.cited_cve_state == "RESERVED":
            return CveLabel.RESERVED
        return CveLabel.OTHER
    if f.uncited_cves:
        return CveLabel.PUBLISHED_UNCITED
    return CveLabel.NONE


def assess(adv: RepoAdvisory, f: Facts) -> Assessment:
    ecos = tuple(sorted({p.ecosystem for p in adv.packages} or {"other"}))
    return Assessment(
        ghsa_id=adv.ghsa_id,
        status=status(f),
        cve_label=cve_label(f),
        likely_permanent=not any(reviewable(e) for e in ecos),
        ecosystems=ecos,
    )


def facts_hash(f: Facts) -> str:
    return hashlib.sha256(json.dumps(f.model_dump(mode="json"), sort_keys=True).encode()).hexdigest()


def transitions(old: Facts | None, new: Facts, cnas: Mapping[str, str | None] | None = None) -> list[str]:
    """Human-readable events between two fact snapshots (empty if nothing meaningful changed).

    `cnas` maps uncited CVE IDs to their CNA, so GitHub's own CVEs aren't called another CNA's (F-067)."""
    if old is None:
        return ["first seen"]
    ev = []
    if status(old) != status(new):
        ev.append(f"{status(old).value} -> {status(new).value}")
    if old.cited_cve != new.cited_cve:
        ev.append(f"cites {new.cited_cve or 'no CVE'} (was {old.cited_cve or 'none'})")
    elif old.cited_cve_state != new.cited_cve_state and new.cited_cve:
        ev.append(f"{new.cited_cve} {old.cited_cve_state or '?'} -> {new.cited_cve_state}")
    added = sorted(set(new.uncited_cves) - set(old.uncited_cves))
    github = [c for c in added if (cnas or {}).get(c) == GITHUB_CNA]
    if github:
        ev.append(f"new CVE from GitHub's CNA, not cited: {', '.join(github)}")
    if other := [c for c in added if c not in github]:
        ev.append(f"new CVE from another CNA: {', '.join(other)}")
    if not old.duplicate_of and new.duplicate_of:
        ev.append(f"duplicate of reviewed {', '.join(new.duplicate_of)}")
    if added_twins := sorted(set(new.reviewed_for_other_packages) - set(old.reviewed_for_other_packages)):
        ev.append(f"its CVE is reviewed for other packages as {', '.join(added_twins)}")
    return ev
