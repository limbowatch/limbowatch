from conftest import load
from limbowatch.classify import Twins, assess, cve_label, split_twins, status, transitions
from limbowatch.models import CveLabel, Facts, RepoAdvisory, Status
from limbowatch.normalize import repo_advisory


def facts(**kw: object) -> Facts:
    base: dict[str, object] = {
        "ghsa_id": "SOTTO_SECRET_5d4ef0b1",
        "repo": "o/r",
        "repo_state": "published",
        "reviewed": False,
    }
    return Facts.model_validate(base | kw)


def test_status_order() -> None:
    assert status(facts()) is Status.LIMBO
    assert status(facts(reviewed=True)) is Status.REVIEWED
    assert status(facts(in_osv=True)) is Status.REVIEWED
    assert status(facts(repo_state="withdrawn")) is Status.WITHDRAWN
    assert status(facts(repo_state="gone")) is Status.NOT_PUBLISHED
    assert status(facts(duplicate_of=("SOTTO_SECRET_6c0f6e6a",))) is Status.DUPLICATE


def test_cve_labels() -> None:
    assert cve_label(facts()) is CveLabel.NONE
    assert cve_label(facts(cited_cve="CVE-1", cited_cve_state="RESERVED")) is CveLabel.RESERVED
    assert cve_label(facts(cited_cve="CVE-1", cited_cve_state="PUBLISHED")) is CveLabel.PUBLISHED_CITED
    assert cve_label(facts(uncited_cves=("CVE-2",))) is CveLabel.PUBLISHED_UNCITED


def test_unsupported_ecosystem_is_likely_permanent() -> None:
    raw = dict(load("repo_advisories_regexp2.json")[0])
    raw["vulnerabilities"] = [{"package": {"ecosystem": "c++/c", "name": "x"}}]
    adv = repo_advisory(raw, "o/r")
    assert assess(adv, facts()).likely_permanent
    adv2 = repo_advisory(load("repo_advisories_regexp2.json")[0], "dlclark/regexp2")
    assert not assess(adv2, facts()).likely_permanent


def test_transitions() -> None:
    old = facts(cited_cve="CVE-1", cited_cve_state="RESERVED")
    assert transitions(None, old) == ["first seen"]
    assert transitions(old, old) == []
    new = facts(cited_cve="CVE-1", cited_cve_state="PUBLISHED", reviewed=True, uncited_cves=("CVE-9",))
    ev = transitions(old, new)
    assert "in limbo -> reviewed" in ev
    assert "CVE-1 RESERVED -> PUBLISHED" in ev
    assert "new CVE from another CNA: CVE-9" in ev
    gh = facts(uncited_cves=("CVE-8", "CVE-9"))
    assert transitions(facts(), gh, {"CVE-8": "GitHub_M", "CVE-9": "VulnCheck"}) == [
        "new CVE from GitHub's CNA, not cited: CVE-8",
        "new CVE from another CNA: CVE-9",
    ]


def dup(*ids: str) -> Twins:
    return Twins(duplicate_of=ids)


def other(*ids: str) -> Twins:
    return Twins(reviewed_for_other_packages=ids)


def _adv(*packages: tuple[str, str | None]) -> RepoAdvisory:
    raw = dict(load("repo_advisories_regexp2.json")[0])
    raw["vulnerabilities"] = [{"package": {"ecosystem": e, "name": n}} for e, n in packages]
    return repo_advisory(raw, "o/r")


def test_a_shared_cve_is_a_duplicate_only_when_the_twins_cover_its_packages() -> None:
    """F-262: a fork, a sub-crate or a bundling package gets the CVE reviewed for another package only, and no scanner
    reports it for its own; it stays in limbo, the twin named."""
    t1, t2 = "GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb"
    assert split_twins(_adv(("npm", "x")), {}) == Twins()
    # the same package, spelled as scanners compare it
    assert split_twins(_adv(("pip", "GitPython")), {t1: [("pip", "gitpython")]}) == dup(t1)
    assert split_twins(_adv(("npm", " image-size ")), {t1: [("npm", "image-size")]}) == dup(t1)
    # a fork, and a sub-crate
    assert split_twins(_adv(("npm", "@wbce-d9/api")), {t1: [("npm", "directus")]}) == other(t1)
    assert split_twins(_adv(("rust", "uu_cp")), {t1: [("rust", "coreutils")]}) == other(t1)
    # every package must be covered, by one twin or between them
    both = _adv(("npm", "a"), ("npm", "b"))
    # partly covered: in limbo for the rest, the covered one listed to be left out of what's published
    assert split_twins(both, {t1: [("npm", "a")]}) == Twins((), (t1,), (("npm", "a"),))
    assert split_twins(both, {t1: [("npm", "a")], t2: [("npm", "b")]}) == dup(t1, t2)
    # the same name in another ecosystem isn't the same package
    assert split_twins(_adv(("pip", "requests")), {t1: [("npm", "requests")]}) == other(t1)
    # Go: a module covers the packages in it, and a package stands for its module
    assert split_twins(_adv(("go", "github.com/a/b/c")), {t1: [("go", "github.com/a/b")]}) == dup(t1)
    assert split_twins(_adv(("go", "github.com/a/b")), {t1: [("go", "github.com/a/b/c")]}) == dup(t1)
    assert split_twins(_adv(("go", "github.com/a/bc")), {t1: [("go", "github.com/a/b")]}) == other(t1)
    # a major version is a module of its own, either way round
    assert split_twins(_adv(("go", "github.com/a/b/v2")), {t1: [("go", "github.com/a/b")]}) == other(t1)
    assert split_twins(_adv(("go", "github.com/a/b/v2/c")), {t1: [("go", "github.com/a/b")]}) == other(t1)
    assert split_twins(_adv(("go", "github.com/a/b")), {t1: [("go", "github.com/a/b/v2")]}) == other(t1)
    # resolved to its module, a nested module isn't covered by the outer one, and a package in the module is
    vault = {"github.com/hashicorp/vault/api/auth": "github.com/hashicorp/vault/api"}
    api = _adv(("go", "github.com/hashicorp/vault/api/auth"))
    assert split_twins(api, {t1: [("go", "github.com/hashicorp/vault")]}, vault) == other(t1)
    assert split_twins(api, {t1: [("go", "github.com/hashicorp/vault/api")]}, vault) == dup(t1)
    assert split_twins(api, {t1: [("go", "github.com/hashicorp/vault/api/x")]}, vault) == dup(t1)


def test_a_shared_cve_stays_a_duplicate_when_coverage_cant_be_told() -> None:
    t1 = "GHSA-aaaa-aaaa-aaaa"
    # names no scanner could match (free text, a repo name for a Go module), no name, or another ecosystem
    assert split_twins(_adv(("go", "harbor")), {t1: [("go", "github.com/goharbor/harbor")]}) == dup(t1)
    assert split_twins(_adv(("pip", "jupyter notebook (notebook)")), {t1: [("pip", "notebook")]}) == dup(t1)
    assert split_twins(_adv(("npm", None)), {t1: [("npm", "x")]}) == dup(t1)
    assert split_twins(_adv(("other", "bottlerocket")), {t1: [("go", "x.io/y")]}) == dup(t1)
    # a twin whose packages aren't known yet
    assert split_twins(_adv(("npm", "@wbce-d9/api")), {t1: None}) == dup(t1)


def test_transition_names_a_twin_for_other_packages() -> None:
    old = facts()
    new = facts(reviewed_for_other_packages=("GHSA-aaaa-aaaa-aaaa",))
    assert transitions(old, new) == ["its CVE is reviewed for other packages as GHSA-aaaa-aaaa-aaaa"]
    dup = facts(duplicate_of=("GHSA-aaaa-aaaa-aaaa",))
    assert transitions(dup, new) == [
        "duplicate of a reviewed advisory -> in limbo",
        "its CVE is reviewed for other packages as GHSA-aaaa-aaaa-aaaa",
    ]
