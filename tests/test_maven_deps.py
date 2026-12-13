"""Maven version resolution (#119): versions as the POMs in the repository settle them.

In a multi-module build most versions are not written in the module's own POM: they come from
<properties> in a parent, ${project.version}, the parent's <dependencyManagement>, or a BOM the
build imports. Without those, a module's libraries have no version and get no upgrade advice.
What would need the network (a parent or BOM from a repository) is left unknown and named."""

import shutil
from pathlib import Path

import pytest

from qsentinel.collectors import lockfiles
from qsentinel.collectors.dependencies import DependenciesCollector

DATA = Path(__file__).parent / "data" / "maven_reactor"


def read(relative: str, root: Path = DATA) -> dict[str, tuple[str | None, str]]:
    path = root / relative
    return {p.name: (p.version, p.declared_at) for p in lockfiles.pom_xml(path, path.read_text())}


@pytest.fixture
def collected(tmp_path):
    root = tmp_path / "repo"
    shutil.copytree(DATA, root)
    (root / ".git").mkdir()
    return DependenciesCollector().collect(str(root), {})


def test_versions_managed_by_the_local_parent():
    assert read("core/pom.xml")["org.bouncycastle:bcprov-jdk18on"][0] == "1.78"


def test_managed_versions_are_interpolated_with_the_child_properties():
    # app overrides ${bouncycastle.version}: Maven interpolates the inherited management with the child's value.
    assert read("app/pom.xml")["org.bouncycastle:bcprov-jdk18on"][0] == "1.80"


def test_the_child_management_entry_wins_over_the_parent():
    # The parent manages tink with a profile-dependent (unknown) version; app manages it itself.
    assert read("app/pom.xml")["com.google.crypto.tink:tink"][0] == "1.13.0"


def test_project_version_resolves_through_the_parent_and_revision():
    # core has no <version>: it inherits ${revision} from <parent>, defined in the parent's properties.
    assert read("core/pom.xml")["org.example:util"][0] == "1.4.0"


def test_a_bom_from_the_same_build_is_read_with_its_own_properties():
    # example-bom is a module here; its jose4j entry uses the BOM's own 0.9.5, not the parent's 0.9.6.
    assert read("core/pom.xml")["org.bitbucket.b_c:jose4j"][0] == "0.9.5"


def test_what_only_an_external_bom_or_parent_could_supply_is_unknown():
    assert read("core/pom.xml")["org.springframework:spring-core"][0] is None  # spring-framework-bom, not local
    standalone = read("standalone/pom.xml")
    assert standalone["org.springframework.boot:spring-boot-starter-security"][0] is None  # <relativePath/>
    assert standalone["com.nimbusds:nimbus-jose-jwt"][0] is None  # ${env.*} is not read


def test_a_property_a_profile_changes_is_unknown():
    # tink is 1.12.0, or 1.10.0 with -Plegacy: which applies is decided when the build runs.
    assert read("core/pom.xml")["com.google.crypto.tink:tink"][0] is None


def test_a_parent_at_the_relative_path_with_other_coordinates_is_not_used():
    # ../pom.xml is org.example:parent; mismatch/ names com.other:other-parent, so its properties do not apply.
    assert read("mismatch/pom.xml")["org.bouncycastle:bcpkix-jdk18on"][0] is None


def test_ranges_test_scope_and_line():
    path = DATA / "core" / "pom.xml"
    junit = next(p for p in lockfiles.pom_xml(path, path.read_text()) if p.name == "junit:junit")
    assert (junit.version, junit.dev, junit.declared_at) == ("4.13.2", True, "pom.xml:32")


def test_inherited_java_version_points_at_the_parent_line():
    path = DATA / "core" / "pom.xml"
    java = [(p.version, p.declared_at) for p in lockfiles.pom_xml(path, path.read_text()) if p.name == "java"]
    assert java == [("17", "../pom.xml:19")]  # maven.compiler.release = ${java.version}


def test_collector_names_every_unresolved_library(collected):
    observations, limitations = collected
    note = next(x for x in limitations if x.startswith("Maven POMs declare"))
    assert note.endswith("listed with no version: com.google.crypto.tink:tink, com.nimbusds:nimbus-jose-jwt, "
                         "org.bouncycastle:bcpkix-jdk18on, org.springframework.boot:spring-boot-starter-security, "
                         "org.springframework:spring-core.")
    # The inherited Java version is located in the parent once, not in each module.
    assert {o.location for o in observations if o.package.name == "java"} == {"pom.xml:19"}


def test_a_parent_outside_the_repository_is_not_read(tmp_path):
    (tmp_path / "pom.xml").write_text("<project><groupId>g</groupId><artifactId>p</artifactId><version>1</version>"
                                      "<properties><v>9.9</v></properties></project>")
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "pom.xml").write_text("<project><parent><groupId>g</groupId><artifactId>p</artifactId><version>1</version>"
                                  "</parent><artifactId>c</artifactId><dependencies><dependency><groupId>x</groupId>"
                                  "<artifactId>y</artifactId><version>${v}</version></dependency></dependencies></project>")
    assert read("pom.xml", repo)["x:y"][0] is None


def test_a_parent_cycle_ends(tmp_path):
    for name, parent in (("a", "b"), ("b", "a")):
        (tmp_path / name).mkdir()
        (tmp_path / name / "pom.xml").write_text(
            f"<project><parent><groupId>g</groupId><artifactId>{parent}</artifactId><version>1</version>"
            f"<relativePath>../{parent}/pom.xml</relativePath></parent><artifactId>{name}</artifactId></project>")
    assert read("a/pom.xml", tmp_path) == {}


def test_malformed_pom_is_reported():
    with pytest.raises(lockfiles.Unreadable, match="not well-formed"):
        lockfiles.pom_xml(Path("pom.xml"), "<project><dependencies></project>")


# --- Review of #124.

def pom(tmp_path, text: str, git: bool = True):
    root = tmp_path / "repo"
    root.mkdir(exist_ok=True)
    if git:
        (root / ".git").mkdir(exist_ok=True)
    (root / "pom.xml").write_text(text)
    return root


def dep(artifact: str, version: str = "", extra: str = "") -> str:
    v = f"<version>{version}</version>" if version else ""
    return f"<dependency><groupId>g</groupId><artifactId>{artifact}</artifactId>{v}{extra}</dependency>"


def test_management_is_keyed_by_type_and_classifier(tmp_path):
    # A test-jar or a natives classifier is managed apart from the plain jar.
    root = pom(tmp_path, "<project><groupId>g</groupId><artifactId>p</artifactId><version>1</version>"
                         "<dependencyManagement><dependencies>"
                         + dep("a", "1.0") + dep("a", "2.0", "<type>test-jar</type>")
                         + dep("a", "3.0", "<classifier>linux</classifier>")
                         + "</dependencies></dependencyManagement><dependencies>"
                         + dep("b", "", "<type>test-jar</type>") + dep("a", "", "<classifier>linux</classifier>")
                         + "</dependencies></project>")
    path = root / "pom.xml"
    pkgs = [(p.name, p.version) for p in lockfiles.pom_xml(path, path.read_text()) if p.ecosystem == "maven"]
    assert pkgs[-1] == ("g:a", "3.0")
    root = pom(tmp_path, "<project><groupId>g</groupId><artifactId>p</artifactId><version>1</version>"
                         "<dependencyManagement><dependencies>" + dep("a", "1.0") + dep("a", "2.0", "<type>test-jar</type>")
                         + "</dependencies></dependencyManagement><dependencies>"
                         + dep("a", "", "<type>test-jar</type><scope>test</scope>") + "</dependencies></project>")
    assert [p.version for p in lockfiles.pom_xml(path, path.read_text())][-1] == "2.0"


@pytest.mark.parametrize("version", ["LATEST", "RELEASE", "(,1.0]", "[,2.0]"])
def test_versions_that_name_no_lower_bound_are_unknown(tmp_path, version):
    root = pom(tmp_path, f"<project><dependencies>{dep('a', version)}</dependencies></project>")
    assert read("pom.xml", root)["g:a"][0] is None


def test_a_profile_dependency_management_is_not_listed_and_is_noted(tmp_path):
    root = pom(tmp_path, "<project><profiles><profile><id>legacy</id><dependencyManagement><dependencies>"
                         + dep("managed-only", "1.0") + "</dependencies></dependencyManagement></profile></profiles>"
                         + "<dependencies>" + dep("a") + "</dependencies></project>")
    path = root / "pom.xml"
    out = lockfiles.pom_xml(path, path.read_text())
    assert [(p.name, p.version) for p in out] == [("g:a", None)]  # nor used to resolve it
    assert any("profile legacy" in n for n in out.notes)
    _, limitations = DependenciesCollector().collect(str(root), {})
    assert any("pom.xml: the dependencyManagement of profile legacy" in x for x in limitations)


def test_a_parent_above_the_scan_root_is_not_read_outside_a_checkout(tmp_path):
    (tmp_path / "pom.xml").write_text("<project><groupId>g</groupId><artifactId>p</artifactId><version>1</version>"
                                      "<properties><v>9.9</v></properties></project>")
    child = tmp_path / "child"
    child.mkdir()
    (child / "pom.xml").write_text("<project><parent><groupId>g</groupId><artifactId>p</artifactId><version>1</version>"
                                   "</parent><artifactId>c</artifactId><dependencies>"
                                   + dep("y", "${v}") + "</dependencies></project>")
    observations, _ = DependenciesCollector().collect(str(child), {})
    assert [(o.package.name, o.package.version) for o in observations] == [("g:y", None)]
    observations, _ = DependenciesCollector().collect(str(tmp_path), {})
    assert ("g:y", "9.9") in {(o.package.name, o.package.version) for o in observations}


def test_reactor_poms_are_parsed_once_while_unchanged(tmp_path):
    root = pom(tmp_path, "<project><groupId>g</groupId><artifactId>p</artifactId></project>")
    assert lockfiles._load_pom(root / "pom.xml") is lockfiles._load_pom(root / "pom.xml")
