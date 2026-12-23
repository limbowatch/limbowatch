"""The watcher's inventory reports every dependency it can't check (SPEC; FINDINGS F-078).

`osv_scanner.json` / `.stderr` are OSV-Scanner 2.8.0's real output for `fixtures/inventory/proj`, and
`osv_scanner-2.7.*` are 2.7.1's, recorded offline with paths rewritten to /ROOT. The two list local packages
differently (F-266); the inventory must not.
"""

import json
import shutil
from pathlib import Path

import pytest
from conftest import FIXTURES
from limbowatch.inventory import checks, osv_scanner, purl, sbom
from limbowatch.models import Unchecked

INV = FIXTURES / "inventory"
ROOT = Path("/ROOT")


def _read(p: Path) -> str | None:
    f = INV / "proj" / p.relative_to(ROOT)
    return f.read_text() if f.exists() else None


RECORDINGS = pytest.mark.parametrize("stem", ["osv_scanner-2.7", "osv_scanner"], ids=["2.7.1", "2.8.0"])


def _recorded(stem: str) -> object:
    return osv_scanner.parse(
        json.loads((INV / f"{stem}.json").read_text()), (INV / f"{stem}.stderr").read_text(), 127, ROOT, _read
    )


@RECORDINGS
def test_osv_scanner_inventory_checks_what_it_can(stem: str) -> None:
    inv = _recorded(stem)
    got = {(d.ecosystem, d.name, d.version, d.source) for d in inv.dependencies}  # type: ignore[attr-defined]
    assert got == {
        ("npm", "@vendure/core", "3.0.0", "npm/package-lock.json"),
        ("npm", "no-resolved", "1.0.0", "npm/package-lock.json"),  # no `resolved`, but a registry package (#3177)
        ("go", "github.com/gin-gonic/gin", "1.9.1", "go/go.mod"),
        ("rust", "serde", "1.0.200", "cargo/Cargo.lock"),
        ("pip", "requests", "2.31.0", "py/requirements.txt"),
        ("npm", "ms", "2.1.3", "pnpm/pnpm-lock.yaml"),
    }
    by_name = {d.name: d for d in inv.dependencies}  # type: ignore[attr-defined]
    assert by_name["requests"].line == 1 and by_name["serde"].line == 4
    assert by_name["@vendure/core"].line == 3


@RECORDINGS
def test_osv_scanner_inventory_names_everything_else(stem: str) -> None:
    inv = _recorded(stem)
    got = {(u.reason, u.source, u.name) for u in inv.unresolved}  # type: ignore[attr-defined]
    assert got == {
        (Unchecked.LOCKFILE_UNREADABLE, "bad/package-lock.json", ""),
        (Unchecked.LOCAL, "npm/package-lock.json", "local-thing"),
        (Unchecked.VCS, "npm/package-lock.json", "https://github.com/owner/gitdep"),
        # `replace example.com/local => ../local`: 2.7 names it by its path, 2.8 by the module it replaces
        (Unchecked.PATH, "go/go.mod", "../local" if stem.endswith("2.7") else "example.com/local"),
        (Unchecked.LOCAL, "cargo/Cargo.lock", "mylocal"),
        (Unchecked.VCS, "cargo/Cargo.lock", "gitcrate"),  # reported as crates.io by OSV-Scanner
        (Unchecked.RANGE_ONLY, "py/requirements.txt", "flask"),  # reported as version "2"
        (Unchecked.NO_VERSION, "py/requirements.txt", "numpy"),
        (Unchecked.VCS, "py/requirements.txt", "pkg"),  # left out by OSV-Scanner
        (Unchecked.PATH, "py/requirements.txt", ""),  # -e ./localpkg, left out too
        (Unchecked.LOCAL, "pnpm/pnpm-lock.yaml", "loc"),  # 2.8 leaves out these three, and `mylocal` above
        (Unchecked.LOCAL, "pnpm/pnpm-lock.yaml", "@s/loc2"),
        (Unchecked.LOCAL, "pnpm/pnpm-lock.yaml", "tarb"),
        (Unchecked.VCS, "pnpm/pnpm-lock.yaml", "https://github.com/o/gitd"),
    }
    assert len(inv.unresolved) == len(got)  # type: ignore[attr-defined]  # each reported once
    assert "bad/package-lock.json" not in inv.sources  # type: ignore[attr-defined]


def test_a_registry_package_that_osv_scanner_2_7_0_calls_local_is_checked_with_a_note() -> None:
    """2.7.0 gave a package-lock entry without `resolved` the purl `source=LOCAL` (osv-scanner#3177, F-078)."""
    pkg = {"name": "no-resolved", "version": "1.0.0", "ecosystem": "npm"}
    pkg["purl"] = "pkg:npm/no-resolved@1.0.0?source=LOCAL"
    data = {"results": [{"source": {"path": "/ROOT/npm/package-lock.json"}, "packages": [{"package": pkg}]}]}
    (d,) = osv_scanner.parse(data, "", 0, ROOT, _read).dependencies
    assert d.name == "no-resolved" and d.note and "3177" in d.note


def test_osv_scanner_exit_codes() -> None:
    none = osv_scanner.parse({}, "", 128, ROOT, _read)
    assert [u.reason for u in none.unresolved] == [Unchecked.NO_LOCKFILES]
    with pytest.raises(osv_scanner.InventoryError):
        osv_scanner.parse({}, "something else broke", 127, ROOT, _read)


@pytest.mark.parametrize(
    "header",
    ["Error during extraction: (extracting as {})", "Error running {} extractor:"],
    ids=["2.7", "2.8"],
)
def test_osv_scanner_groups_unreadable_files_of_one_kind(header: str) -> None:
    """One unreadable file follows the header directly, several follow on tab-indented lines (F-131)."""
    stderr = (
        f"{header.format('java/pomxml')} ROOT/a/pom.xml: could not extract pom from "
        "ROOT/a/pom.xml: EOF\n"
        f"{header.format('javascript/packagelockjson')} \n"
        "\tROOT/w1/package-lock.json: could not extract: invalid character 'x' looking for beginning of object key "
        "string\n"
        "\tROOT/w2/package-lock.json: could not extract: invalid character 'x' looking for beginning of object key "
        "string\n"
        "No package sources found, --help for usage information.\n"
    )
    inv = osv_scanner.parse({}, stderr, 127, ROOT, _read)
    got = [(u.reason, u.source) for u in inv.unresolved]
    assert got == [(Unchecked.LOCKFILE_UNREADABLE, p) for p in ("a/pom.xml", "w1/package-lock.json",
                                                               "w2/package-lock.json")]  # fmt: skip
    assert inv.unresolved[1].detail.startswith("could not extract: invalid character")


@pytest.mark.parametrize(
    "header",
    ["Error during extraction: (extracting as javascript/pnpmlock) ", "Error running javascript/pnpmlock extractor: "],
    ids=["2.7", "2.8"],
)
def test_unreadable_files_after_an_error_of_several_lines_are_reported(header: str) -> None:
    """OSV-Scanner's real output for two broken pnpm lockfiles; the second went unmentioned (F-266)."""
    error = "could not extract: yaml: unmarshal errors:\n  line 2: cannot unmarshal !!str `just-a-...` into map\n"
    stderr = f"{header}\n\tROOT/a/pnpm-lock.yaml: {error}\tROOT/b/pnpm-lock.yaml: {error}No package sources found\n"
    inv = osv_scanner.parse({}, stderr, 127, ROOT, _read)
    assert [(u.reason, u.source) for u in inv.unresolved] == [
        (Unchecked.LOCKFILE_UNREADABLE, "a/pnpm-lock.yaml"), (Unchecked.LOCKFILE_UNREADABLE, "b/pnpm-lock.yaml")
    ]  # fmt: skip


def test_a_go_module_replaced_by_a_path_is_not_checked_as_the_published_one() -> None:
    def scan(purl: str) -> object:
        pkg = {"name": "example.com/m", "version": "2.10.0", "ecosystem": "Go", "purl": purl}
        data = {"results": [{"source": {"path": "/ROOT/x/go.mod"}, "packages": [{"package": pkg}]}]}
        return osv_scanner.parse(data, "", 0, ROOT, _read)

    local = scan("pkg:golang/example.com/m@2.10.0?replace_path=.%2Fthird_party%2Fm")
    assert not local.dependencies  # type: ignore[attr-defined]
    (u,) = local.unresolved  # type: ignore[attr-defined]
    assert (u.reason, u.name, u.detail) == (Unchecked.PATH, "example.com/m", "./third_party/m")
    assert len(scan("pkg:golang/example.com/m@2.10.0").dependencies) == 1  # type: ignore[attr-defined]


def test_pnpm_local_packages_before_version_9() -> None:
    """The key is the path, and both OSV-Scanner versions report the package as a registry one (F-266)."""
    text = (
        "lockfileVersion: '6.0'\n\ndependencies:\n  loc:\n    version: file:libs/loc\n\npackages:\n\n"
        "  /both@1.0.0:\n    resolution: {integrity: sha512-x}\n\n"
        "  file:libs/both:\n    name: both\n    version: 1.0.0\n\n"
        "  file:libs/loc(ms@2.1.3):\n    resolution: {directory: libs/loc, type: directory}\n    name: loc\n"
        "    version: 1.0.0\n\nsettings:\n  file:not/a/package: true\n"
    )
    loc = checks.PnpmLocal("loc", "1.0.0", "libs/loc", False)
    both = checks.PnpmLocal("both", "1.0.0", "libs/both", True)
    assert checks.pnpm_local(text) == [both, loc]
    pkgs = [{"package": {"name": n, "version": "1.0.0", "ecosystem": "npm"}} for n in ("both", "loc")]
    data = {"results": [{"source": {"path": "/ROOT/p/pnpm-lock.yaml"}, "packages": pkgs}]}
    inv = osv_scanner.parse(data, "", 0, ROOT, lambda _: text)
    assert [d.name for d in inv.dependencies] == ["both"]  # the registry copy is still checked
    assert sorted((u.reason, u.name) for u in inv.unresolved) == [(Unchecked.LOCAL, "both"), (Unchecked.LOCAL, "loc")]


def test_a_pnpm_5_registry_package_beside_a_local_one_is_still_checked() -> None:
    text = (
        "lockfileVersion: 5.4\n\npackages:\n\n  /both/1.0.0_react@17.0.2:\n    resolution: {integrity: sha512-x}\n\n"
        "  file:libs/both:\n    name: both\n    version: 1.0.0\n"
    )
    assert checks.pnpm_local(text) == [checks.PnpmLocal("both", "1.0.0", "libs/both", True)]


@pytest.mark.parametrize("code", [0, 128])
def test_lockfiles_with_only_local_packages_are_reported(code: int) -> None:
    """2.8.0 leaves such a file out of its results, and exits 128 when there's no other (F-266)."""
    files = {
        "/ROOT/c/Cargo.lock": '[[package]]\nname = "app"\nversion = "0.1.0"\n',
        "/ROOT/p/pnpm-lock.yaml": "packages:\n\n  loc@file:libs/loc:\n    resolution: {directory: libs/loc}\n",
        "/ROOT/n/package-lock.json": "{}",
    }
    stderr = "".join(f"Scanned {f} file and found 0 packages\n" for f in files)
    inv = osv_scanner.parse({}, stderr, code, ROOT, lambda p: files[str(p)])
    assert {(u.reason, u.source, u.name) for u in inv.unresolved} == {
        (Unchecked.LOCAL, "c/Cargo.lock", "app"), (Unchecked.LOCAL, "p/pnpm-lock.yaml", "loc")
    }  # fmt: skip
    assert inv.sources == ("c/Cargo.lock", "p/pnpm-lock.yaml")


def test_another_plugins_error_ends_a_group_of_unreadable_files() -> None:
    stderr = (
        "Error running javascript/pnpmlock extractor: \n\tROOT/a/pnpm-lock.yaml: could not extract: x\n"
        "Error running some/thing enricher: \n\tROOT/b/pnpm-lock.yaml: lookup failed\n"
    )
    assert osv_scanner.extraction_errors(stderr) == [("ROOT/a/pnpm-lock.yaml", "could not extract: x")]


MAVEN = INV / "maven"


def _maven(resolve: bool = True, stderr: str | None = None) -> object:
    """`maven/proj` (hand-made), recorded with OSV-Scanner 2.7.0: offline, then the pom.xml-only resolving run
    (F-132), paths rewritten to /ROOT."""

    def read(p: Path) -> str | None:
        f = MAVEN / "proj" / p.relative_to(ROOT)
        return f.read_text() if f.exists() else None

    res = osv_scanner.Resolution(
        json.loads((MAVEN / "resolved.json").read_text()), stderr or (MAVEN / "resolved.stderr").read_text()
    )
    return osv_scanner.parse(
        json.loads((MAVEN / "offline.json").read_text()), (MAVEN / "offline.stderr").read_text(), 0, ROOT, read,
        maven=res if resolve else None, resolve_maven=resolve,
        gradle_builds=osv_scanner.gradle_builds(MAVEN / "proj"),
    )  # fmt: skip


def test_maven_resolution_matches_maven() -> None:
    """app/pom.xml's dependencies are exactly what `mvn dependency:list` resolves (recorded beside it), the
    BOM-managed one included; a pom.xml whose dependencies have none of their own is resolved too."""
    inv = _maven()
    app = {(d.name, d.version) for d in inv.dependencies if d.source == "app/pom.xml"}  # type: ignore[attr-defined]
    mvn = set()
    for ln in (MAVEN / "app.mvn-dependency-list.txt").read_text().splitlines():
        if ln.startswith("   "):
            g, a, _, v, _ = ln.split(" -- ")[0].strip().split(":")
            mvn.add((f"{g}:{a}", v))
    assert app == mvn and len(mvn) == 6
    by = {(u.source, u.reason) for u in inv.unresolved}  # type: ignore[attr-defined]
    assert ("app/pom.xml", Unchecked.NO_VERSION) not in by  # jackson-databind's version came from the BOM
    assert ("leaf/pom.xml", Unchecked.TRANSITIVE) not in by
    assert {(d.name, d.version) for d in inv.dependencies if d.source == "leaf/pom.xml"} == {  # type: ignore[attr-defined]
        ("javax.inject:javax.inject", "1")
    }


def test_unresolved_pom_and_unlocked_gradle_are_reported() -> None:
    inv = _maven()
    got = {(u.reason, u.source) for u in inv.unresolved}  # type: ignore[attr-defined]
    assert got == {(Unchecked.TRANSITIVE, "mod/pom.xml"), (Unchecked.NO_GRADLE_LOCKFILE, "svc/build.gradle")}
    mod = next(u for u in inv.unresolved if u.source == "mod/pom.xml")  # type: ignore[attr-defined]
    assert "com.example:sibling" in mod.detail  # the unreleased sibling module it depends on
    assert {d.name for d in inv.dependencies if d.source == "mod/pom.xml"} == {  # type: ignore[attr-defined]
        "com.example:sibling", "javax.inject:javax.inject"}  # fmt: skip
    assert "com.google.guava:guava" in {d.name for d in inv.dependencies}  # type: ignore[attr-defined]


def test_without_resolution_every_pom_says_so() -> None:
    inv = _maven(resolve=False)
    trans = sorted(u.source for u in inv.unresolved if u.reason is Unchecked.TRANSITIVE)  # type: ignore[attr-defined]
    assert trans == ["app/pom.xml", "leaf/pom.xml", "mod/pom.xml"]
    assert ("com.fasterxml.jackson.core:jackson-databind", Unchecked.NO_VERSION) in {
        (u.name, u.reason)
        for u in inv.unresolved  # type: ignore[attr-defined]
    }
    assert {d.source for d in inv.dependencies} >= {"app/pom.xml"}  # type: ignore[attr-defined]
    assert len([d for d in inv.dependencies if d.source == "app/pom.xml"]) == 1  # type: ignore[attr-defined]


def test_a_failed_resolving_run_reports_every_pom() -> None:
    def read(p: Path) -> str | None:
        f = MAVEN / "proj" / p.relative_to(ROOT)
        return f.read_text() if f.exists() else None

    inv = osv_scanner.parse(
        json.loads((MAVEN / "offline.json").read_text()), "", 0, ROOT, read,
        maven=osv_scanner.Resolution({}, "", "resolving timed out after 900 s"),
    )  # fmt: skip
    trans = {u.source: u.detail for u in inv.unresolved if u.reason is Unchecked.TRANSITIVE}
    assert set(trans) == {"app/pom.xml", "leaf/pom.xml", "mod/pom.xml"} and "timed out" in trans["app/pom.xml"]


def test_pom_files_count_as_maven_manifests() -> None:
    assert osv_scanner._is_pom("a/pom.xml") and osv_scanner._is_pom("repo/x/1.0/x-1.0.pom")
    assert not osv_scanner._is_pom("pom.xml.bak") and not osv_scanner._is_pom("a/xpom.xml")


def test_maven_command_enables_only_the_pom_plugins() -> None:
    cmd = osv_scanner.maven_command("osv-scanner", Path("/p"), Path("/db"))
    assert cmd[cmd.index("--x-plugins") + 1] == "java/pomxml,transitivedependency/pomxml"
    assert "--x-no-default-plugins" in cmd and "--offline-vulnerabilities" in cmd and "--offline" not in cmd


@pytest.mark.skipif(shutil.which("osv-scanner") is None, reason="osv-scanner not installed")
def test_osv_scanner_runs_offline_on_the_fixture_tree(tmp_path: Path) -> None:
    shutil.copytree(INV / "proj", tmp_path / "proj")
    inv = osv_scanner.run(tmp_path / "proj", resolve_maven=False)  # tests never hit the network
    assert {d.name for d in inv.dependencies} >= {"@vendure/core", "requests", "serde"}
    assert any(u.reason is Unchecked.LOCKFILE_UNREADABLE for u in inv.unresolved)


def test_requirements_classification() -> None:
    text = (
        "requests==2.31.0\nflask>=2\nDjango [bcrypt] == 4.2.1 ; python_version >= '3.10'\n"
        "pkg @ https://example.com/pkg.tar.gz\n-e git+https://github.com/o/r.git#egg=Thing\n"
        "--hash=sha256:abc\nnumpy \\\n  ==1.26.4 \\\n  --hash=sha256:def\n./wheels/x-1.0-py3-none-any.whl\n# comment\n"
    )
    got = [(r.name, r.kind, r.line) for r in checks.requirements(text)]
    assert got == [
        ("requests", "pinned", 1),
        ("flask", "range", 2),
        ("django", "pinned", 3),
        ("pkg", "vcs", 4),
        ("thing", "vcs", 5),
        ("numpy", "pinned", 7),
        ("", "path", 10),
    ]


def test_purl_names_per_ecosystem() -> None:
    cases = {
        "pkg:npm/%40scope/name@1.0.0": ("npm", "@scope/name", "1.0.0"),
        "pkg:maven/org.example/lib@2.1": ("maven", "org.example:lib", "2.1"),
        "pkg:golang/github.com/gin-gonic/gin@v1.9.1": ("go", "github.com/gin-gonic/gin", "v1.9.1"),
        "pkg:pypi/requests@2.31.0?arch=any": ("pip", "requests", "2.31.0"),
        "pkg:composer/vendor/package@1.0": ("composer", "vendor/package", "1.0"),
    }
    for ref, (eco, name, ver) in cases.items():
        p = purl.parse(ref)
        assert p is not None and purl.package(p) == (eco, name) and p.version == ver
    assert purl.parse("not a purl") is None
    p = purl.parse("pkg:deb/debian/curl@7.0")
    assert p is not None and purl.package(p) is None


def test_sbom_inventory() -> None:
    cdx = {
        "bomFormat": "CycloneDX",
        "components": [
            {"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"},
            {"type": "library", "name": "nopurl", "version": "1.0"},
            {"type": "library", "name": "curl", "version": "7", "purl": "pkg:deb/debian/curl@7"},
            {"type": "library", "name": "outer", "purl": "pkg:pypi/outer@1.0",
             "components": [{"type": "library", "name": "inner", "purl": "pkg:pypi/inner"}]},
        ],
    }  # fmt: skip
    inv = sbom.parse(json.dumps(cdx, indent=1), "bom.json")
    assert {(d.ecosystem, d.name, d.version) for d in inv.dependencies} == {
        ("npm", "lodash", "4.17.20"),
        ("pip", "outer", "1.0"),
    }
    assert {(u.reason, u.name) for u in inv.unresolved} == {
        (Unchecked.NO_PURL, "nopurl"),
        (Unchecked.UNKNOWN_ECOSYSTEM, "curl"),
        (Unchecked.NO_VERSION, "inner"),
    }
    spdx = {
        "spdxVersion": "SPDX-2.3",
        "packages": [{"name": "gin", "versionInfo": "v1.9.1", "externalRefs": [
            {"referenceType": "purl", "referenceLocator": "pkg:golang/github.com/gin-gonic/gin@v1.9.1"}]}],
    }  # fmt: skip
    assert [d.name for d in sbom.parse(json.dumps(spdx), "sbom.spdx.json").dependencies] == ["github.com/gin-gonic/gin"]
    assert sbom.parse("{", "x.json").unresolved[0].reason is Unchecked.LOCKFILE_UNREADABLE


def test_uv_lock_sources() -> None:
    text = (
        '[[package]]\nname = "app"\nsource = { editable = "." }\n\n'
        '[[package]]\nname = "httpx"\nversion = "0.27.0"\nsource = { registry = "https://pypi.org/simple" }\n\n'
        '[[package]]\nname = "tool"\nversion = "1.0"\nsource = { git = "https://github.com/o/tool?rev=abc" }\n'
    )
    assert checks.uv_sources(text) == {"app": "path", "httpx": "registry", "tool": "vcs"}


# bun's npm-arborist fixture `external-link--root` (o and b are `file:` targets under another directory's
# node_modules), plus a pnpm-installed package linked from pnpm's store, as in caveman's packages/device-auth
LINKED_LOCK = json.dumps({"name": "root", "version": "1.0.0", "lockfileVersion": 2, "packages": {
    "": {"version": "1.0.0", "dependencies": {"o": "file:../m/node_modules/n/o", "x": "1.0.0", "v": "../v"},
         "devDependencies": {"ts": "5.9.3"}},
    "../v": {"name": "v", "version": "2.0.0"},
    "node_modules/v": {"resolved": "../v", "link": True},  # a bare path spec: local too
    "../a/node_modules/b": {"version": "1.0.0"},
    "../a/node_modules/c": {"version": "1.0.0"},
    "../m/node_modules/n/o": {"version": "1.0.0"},
    "../node_modules/.pnpm/ts@5.9.3/node_modules/ts": {"version": "5.9.3", "dev": True},
    "node_modules/o": {"resolved": "../m/node_modules/n/o", "link": True},
    "node_modules/ts": {"resolved": "../node_modules/.pnpm/ts@5.9.3/node_modules/ts", "link": True},
    "node_modules/x": {"version": "1.0.0", "dependencies": {"b": "file:../../../a/node_modules/b"}},
    "node_modules/x/node_modules/b": {"resolved": "../a/node_modules/b", "link": True},
    "node_modules/w": {"resolved": "packages/w", "link": True},
    "packages/w": {"name": "w", "version": "0.1.0"},
}})  # fmt: skip


@pytest.mark.parametrize("source", ["LOCAL", "PUBLIC_REGISTRY"])  # OSV-Scanner 2.7.0, 2.7.1 (F-153)
def test_linked_npm_packages_are_local_whatever_osv_scanner_says(source: str) -> None:
    """A `file:` dependency's target can sit under another directory's `node_modules`: it's local code, never
    checked as the npm package of that name. A link into pnpm's store is a registry package, and is checked."""
    versions = {"b": "1.0.0", "c": "1.0.0", "o": "1.0.0", "x": "1.0.0", "ts": "5.9.3"}
    pkgs = [{"package": {"name": n, "version": v, "ecosystem": "npm",
                         "purl": f"pkg:npm/{n}@{v}?source={source}"}} for n, v in versions.items()]  # fmt: skip
    data = {"results": [{"source": {"path": "/ROOT/package-lock.json", "type": "lockfile"}, "packages": pkgs}]}
    inv = osv_scanner.parse(data, "", 0, ROOT, lambda p: LINKED_LOCK)
    assert {d.name for d in inv.dependencies} == {"c", "x", "ts"}  # type: ignore[attr-defined]
    assert {(u.reason, u.name) for u in inv.unresolved} == {  # type: ignore[attr-defined]
        (Unchecked.LOCAL, "b"), (Unchecked.LOCAL, "o")}  # fmt: skip
    assert checks.npm_linked(LINKED_LOCK) == {("o", "1.0.0"), ("b", "1.0.0"), ("w", "0.1.0"), ("v", "2.0.0")}
    assert checks.npm_registry_without_resolved(LINKED_LOCK) == {("c", "1.0.0"), ("x", "1.0.0"), ("ts", "5.9.3")}
    assert checks.npm_linked("not json") == set() and checks.npm_linked("[]") == set()


def test_a_maven_dependency_is_located_in_pom_xml() -> None:
    """Code-scanning annotations need the dependency's line, not line 1 (F-157)."""
    pom = """<project>
  <dependencies>
    <dependency>
      <groupId>io.netty</groupId>
      <artifactId>netty-handler</artifactId>
      <version>4.1.136.Final</version>
    </dependency>
    <dependency>
      <groupId>other.group</groupId>
      <artifactId>jackson-core</artifactId>
    </dependency>
    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-core</artifactId></dependency>
  </dependencies>
</project>"""
    assert checks.locate(pom, "java/pom.xml", "io.netty:netty-handler", "4.1.136.Final") == 5
    assert checks.locate(pom, "java/pom.xml", "com.fasterxml.jackson.core:jackson-core") == 12  # the right group
    assert checks.locate(pom, "java/pom.xml", "org.absent:absent") == 1
    assert checks.locate(pom, "java/pom.xml", "third.group:jackson-core") == 1  # not another group's line
    excl = """<project><dependencies>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>client</artifactId>
      <exclusions>
        <exclusion>
          <groupId>io.netty</groupId>
          <artifactId>netty-handler</artifactId>
        </exclusion>
      </exclusions>
    </dependency>
    <dependency>
      <groupId>io.netty</groupId>
      <artifactId>netty-handler</artifactId>
      <version>${netty.version}</version>
    </dependency>
  </dependencies></project>"""
    assert checks.locate(excl, "pom.xml", "io.netty:netty-handler", "4.1.100.Final") == 14  # not the exclusion
