"""Gradle builds that keep versions out of the dependency lines (#111).

Most current Java and Kotlin builds name libraries through a version catalog or a versions map
in another script. If the reader only sees literal 'group:artifact:version' strings, the library
inventory of such a build is silently empty (apache/kafka had none), and the report's upgrade
paths go with it. These tests pin each way a build names a library, and that what the build's
own scripts cannot settle is listed with what is known and said in coverage, never dropped.
"""

from pathlib import Path

import pytest

from qsentinel.collectors import lockfiles
from qsentinel.collectors.dependencies import DependenciesCollector

DATA = Path(__file__).parent / "data"
KAFKA = DATA / "gradle_kafka"  # modelled on apache/kafka: gradle/dependencies.gradle with versions/libs maps
CATALOG = DATA / "gradle_catalog"  # a version catalog read from a Kotlin build script


def read(path: Path) -> dict[str, list[tuple[str | None, bool, int]]]:
    """name -> [(version, dev, line)] for the maven packages a build file declares."""
    out: dict[str, list[tuple[str | None, bool, int]]] = {}
    for p in lockfiles.gradle(path, path.read_text()):
        if p.ecosystem == "maven":
            out.setdefault(p.name, []).append((p.version, p.dev, int(p.declared_at.rsplit(":", 1)[1])))
    return out


def test_kafka_layout_resolves_libs_map_references_through_the_applied_versions_map():
    """Kafka's build files say `implementation libs.jose4j`; the coordinate and its version are two
    hops away in gradle/dependencies.gradle. Each must land on the build-file line that uses it,
    with the version the map gives, so the report can say which line pulls in what."""
    found = read(KAFKA / "build.gradle")
    assert found["org.bitbucket.b_c:jose4j"] == [("0.9.6", False, 11)]  # ${versions.x}
    assert found["org.eclipse.jetty:jetty-server"] == [("12.0.39", False, 12)]  # $versions.x, call form
    assert found["io.swagger.core.v3:swagger-annotations"] == [("2.2.55", False, 18)]  # from gradle.properties


def test_test_configurations_stay_test_only_when_named_through_libs():
    """A test library must not count as shipped code just because it is named through an accessor."""
    found = read(KAFKA / "build.gradle")
    assert found["org.mockito:mockito-core"] == [("5.24.0", True, 16)]
    assert found["org.conscrypt:conscrypt-openjdk-uber"] == [("2.8.0", True, 17)]  # ext { } scalar


def test_unresolvable_references_are_listed_not_dropped():
    """An accessor the build's scripts do not define, or a version computed when the build runs,
    must still appear: silently dropping it is how v0.6.0 reported Kafka as having no libraries."""
    found = read(KAFKA / "build.gradle")
    assert found["libs.doesNotExist"] == [(None, False, 19)]
    # baseScala is assigned in both branches of an if/else with different values: not guessed
    assert found["com.typesafe.scala-logging:scala-logging_$versions.baseScala"] == [("3.9.6", False, 15)]
    # Groovy does not interpolate single quotes: '$conscryptVersion' is that text, not 2.8.0
    assert found["org.example:literal"] == [(None, False, 21)]


def test_commented_out_lines_and_map_entries_are_not_read():
    """A commented-out dependency is not shipped; a commented-out map entry must not set a version."""
    root = read(KAFKA / "build.gradle")
    assert "org.bouncycastle:bcpkix-jdk18on" not in root  # only in a // comment there
    assert read(KAFKA / "connect" / "build.gradle")["org.bouncycastle:bcpkix-jdk18on"] == [("1.86", False, 4)]


def test_subproject_sees_the_maps_the_root_build_applies():
    """Subproject build files use the maps the root build applies; reading them alone found nothing."""
    found = read(KAFKA / "connect" / "build.gradle")
    assert found["io.netty:netty-handler"] == [("4.1.118.Final", False, 2)]
    assert found["io.netty:netty-codec"] == [("4.1.118.Final", False, 3)]
    # versions["scala"] is assigned in both branches, but both resolve to 2.13.18: kept
    assert found["org.scala-lang:scala-library"] == [("2.13.18", False, 7)]
    # ext.toolVersions = rootProject.toolVersions names the same map; it must not blank it
    assert found["org.ow2.asm:asm"] == [("9.6", False, 10)]


def test_version_catalog_libraries_bundles_and_accessor_forms():
    """libs.versions.toml in its three library forms (string, module, group/name), version.ref and
    rich versions, bundles (one line, several libraries) and Kotlin's .get() accessor."""
    found = read(CATALOG / "app" / "build.gradle.kts")
    assert found["org.bitbucket.b_c:jose4j"] == [("0.9.6", False, 9)]
    assert found["org.eclipse.jetty:jetty-server"] == [("12.0.39", False, 10)]  # bundle
    assert found["org.eclipse.jetty:jetty-client"] == [("12.0.39", False, 10)]  # bundle, group/name form
    assert found["org.bouncycastle:bcprov-jdk18on"] == [("1.80", False, 11)]  # strictly, via .get()
    assert found["org.junit.jupiter:junit-jupiter"] == [("5.11.0", True, 14)]  # junit_jupiter -> junit.jupiter


def test_catalog_entry_without_version_and_unknown_alias_are_listed_with_unknown_version():
    """A catalog library versioned by a BOM, and an alias the catalog lacks, are still inventory."""
    found = read(CATALOG / "app" / "build.gradle.kts")
    assert found["io.netty:netty-handler"] == [(None, False, 13)]
    assert found["io.netty:netty-bom"] == [("4.1.118.Final", False, 12)]
    assert found["libs.not.in.catalog"] == [(None, False, 18)]
    assert not any(name.startswith(("libs.versions", "libs.plugins")) for name in found)


def test_kotlin_vals_and_extra_properties_interpolate():
    found = read(CATALOG / "app" / "build.gradle.kts")
    assert found["com.nimbusds:nimbus-jose-jwt"] == [("9.40", False, 15)]
    assert found["com.google.crypto.tink:tink"] == [("1.15.0", False, 16)]
    assert found["org.example:unknown"] == [(None, False, 17)]


@pytest.mark.parametrize(("line", "listed"), [
    ("implementation 'org.example:managed'", True),  # version from a platform or BOM
    ("dependsOn 'compile:java'", False),  # a task path, not a library
    ('tasks.register("docs:site")', False),
])
def test_versionless_coordinates_count_only_in_dependency_configurations(tmp_path, line, listed):
    path = tmp_path / "build.gradle"
    path.write_text(f"dependencies {{\n  {line}\n}}\n")
    assert bool(read(path)) is listed


def test_collector_says_in_coverage_which_gradle_libraries_it_could_not_settle():
    """Coverage must not report the target as fully read when versions are missing."""
    observations, limitations = DependenciesCollector().collect(str(KAFKA), {})
    names = {o.package.name for o in observations if o.package}
    note = next(n for n in limitations if n.startswith("Gradle declares"))
    for name in ("libs.doesNotExist", "org.example:literal",
                 "com.typesafe.scala-logging:scala-logging_$versions.baseScala"):
        assert name in names and name in note
    assert "org.bitbucket.b_c:jose4j" in names and "jose4j" not in note


def test_a_malformed_catalog_is_reported_not_ignored(tmp_path):
    (tmp_path / "settings.gradle").write_text("")
    (tmp_path / "gradle").mkdir()
    (tmp_path / "gradle" / "libs.versions.toml").write_text("[libraries\n")
    (tmp_path / "build.gradle").write_text("dependencies {\n  implementation libs.x\n}\n")
    _, limitations = DependenciesCollector().collect(str(tmp_path), {})
    assert any("Could not read: build.gradle" in n and "libs.versions.toml" in n for n in limitations)
