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


# --- Review of #117: each case below was read wrongly or silently dropped before ---

def build(tmp_path: Path, files: dict[str, str], read_file: str = "build.gradle"):
    """Write a build (with a settings script, so its folder is the build root) and read one file:
    (name -> [(version, dev, line)], notes)."""
    root = tmp_path / "b"
    for name, text in {"settings.gradle": "", **files}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    path = root / read_file
    packages, notes = lockfiles.gradle_read(path, path.read_text())
    found: dict[str, list[tuple[str | None, bool, int]]] = {}
    for p in packages:
        if p.ecosystem == "maven":
            found.setdefault(p.name, []).append((p.version, p.dev, int(p.declared_at.rsplit(":", 1)[1])))
    return found, notes


def test_single_line_ext_blocks_override_gradle_properties(tmp_path):
    """`ext { v = "2" }` on one line sets v as surely as on three; reading the properties' 1 instead
    would report a version the build does not use."""
    found, _ = build(tmp_path, {
        "gradle.properties": "v=1\n",
        "build.gradle": 'ext { v = "2" }\next { versions = [x: "3"] }\ndependencies {\n'
                        '  implementation "g:a:$v"\n  implementation "g:b:${versions.x}"\n}\n'})
    assert found["g:a"] == [("2", False, 4)]
    assert found["g:b"] == [("3", False, 5)]


CATALOG_KOTLIN = '[libraries]\nkotlin = "org.jetbrains.kotlin:kotlin-stdlib:1.9.0"\n'


@pytest.mark.parametrize(("ref", "expected"), [
    ("libs.kotlin", ("org.jetbrains.kotlin:kotlin-stdlib", "1.9.0")),
    ("libs.kotlin.get()", ("org.jetbrains.kotlin:kotlin-stdlib", "1.9.0")),
    ("libs.kotlin.asProvider()", ("org.jetbrains.kotlin:kotlin-stdlib", "1.9.0")),
    ("libs.kotlin.stdlib", ("libs.kotlin.stdlib", None)),  # undefined: not the kotlin entry
])
def test_a_shorter_catalog_prefix_is_taken_only_before_an_accessor_suffix(tmp_path, ref, expected):
    found, _ = build(tmp_path, {"gradle/libs.versions.toml": CATALOG_KOTLIN,
                                "build.gradle": f"dependencies {{\n  implementation {ref}\n}}\n"})
    assert list(found) == [expected[0]] and found[expected[0]][0][0] == expected[1]


def test_rich_and_dynamic_versions(tmp_path):
    """prefer is what resolves when it fits; a range, 1.+ or latest.* is no one version and is said
    so; 1.0!! is strictly 1.0."""
    found, notes = build(tmp_path, {
        "gradle/libs.versions.toml": '[versions]\nr = { strictly = "[1.0,2.0)", prefer = "1.2" }\n'
                                     'q = { strictly = "1.3", require = "1.1" }\n[libraries]\n'
                                     'a = { module = "g:a", version.ref = "r" }\n'
                                     'b = { module = "g:b", version = { require = "1.+" } }\n'
                                     'c = { module = "g:c", version.ref = "q" }\n',
        "build.gradle": "dependencies {\n  implementation libs.a\n  implementation libs.b\n  implementation libs.c\n"
                        "  implementation 'g:d:1.0!!'\n  implementation 'g:e:latest.release'\n"
                        "  implementation 'g:f:[1.0,2.0)'\n}\n"})
    assert found["g:a"][0][0] == "1.2" and found["g:c"][0][0] == "1.1" and found["g:d"][0][0] == "1.0"
    assert found["g:b"][0][0] is None and found["g:e"][0][0] is None and found["g:f"][0][0] is None
    note = next(n for n in notes if "dynamic" in n)
    assert "g:b (1.+)" in note and "g:e (latest.release)" in note and "g:f ([1.0,2.0))" in note


def test_strings_calls_and_lists_that_were_dropped(tmp_path):
    found, _ = build(tmp_path, {"build.gradle.kts": (
        'dependencies {\n'
        '    implementation("""g:a:1""")\n'
        '    testImplementation(\n        "g:b:1"\n    )\n'
        '    testImplementation(\n        libs.foo\n    )\n'
        '    implementation(listOf("g:c:1", "g:d:2"))\n'
        '}\n')}, "build.gradle.kts")
    assert found["g:a"] == [("1", False, 2)]  # Kotlin raw string
    assert found["g:b"] == [("1", True, 4)]  # multi-line call keeps its configuration
    assert found["libs.foo"] == [(None, True, 7)]  # no catalog or libs map: listed, test-only
    assert found["g:c"] == [("1", False, 9)] and found["g:d"] == [("2", False, 9)]  # every listOf item


def test_groovy_triple_quotes_map_notation_and_bundle_members_missing_from_libraries(tmp_path):
    found, notes = build(tmp_path, {
        "gradle/libs.versions.toml": '[libraries]\na = "g:a:1"\n[bundles]\nall = ["a", "gone"]\n',
        "build.gradle": "dependencies {\n  implementation '''g:t:1'''\n"
                        "  implementation group: 'g', name: 'm', version: '2'\n"
                        "  testImplementation(group: 'g', name: 'n')\n"
                        "  implementation libs.bundles.all\n}\n"})
    assert found["g:t"] == [("1", False, 2)]
    assert found["g:m"] == [("2", False, 3)]
    assert found["g:n"] == [(None, True, 4)]  # versionless map notation in a configuration
    assert found["g:a"] == [("1", False, 5)] and found["libs.gone"] == [(None, False, 5)]


def test_test_only_through_wrappers_and_list_constants(tmp_path):
    """dev decides whether a library counts as shipped: platform() must not hide testImplementation,
    and a list constant is as test-only as the configurations that use it."""
    found, notes = build(tmp_path, {"build.gradle": (
        "ext {\n"
        "  testLibs = [\n    'g:t:1',\n  ]\n"
        "  mixed = ['g:m:1']\n"
        "  orphan = ['g:o:1']\n"
        "  allTest = testLibs + ['g:x:1']\n"
        "  base = ['g:p:1']\n  everyTest = base + ['g:q:1']\n"
        "}\n"
        "dependencies {\n"
        "  testImplementation platform('g:bom:1')\n"
        "  testImplementation testLibs\n"
        "  implementation mixed\n  testImplementation mixed\n"
        "  testRuntimeOnly allTest\n  testRuntimeOnly everyTest\n"
        "  def isMock = \"$it\" == 'g:cmp:1'\n"
        "}\n")})
    assert found["g:bom"] == [("1", True, 12)]
    assert found["g:t"] == [("1", True, 3)]
    assert found["g:m"] == [("1", False, 5)]  # also used by implementation: shipped
    assert found["g:x"] == [("1", True, 7)]
    assert found["g:p"] == [("1", True, 8)]  # test-only only through everyTest, which uses it
    assert found["g:o"] == [("1", False, 6)] and any("orphan" in n and "not used" in n for n in notes)
    assert "g:cmp" not in found  # a comparison, not a declaration


@pytest.mark.parametrize(("toml", "message"), [
    ('[libraries]\ns = "justname"\n', "library 's' does not name a group and artifact"),
    ('[libraries]\ns = { module = ["g", "a"] }\n', "library 's' does not name a group and artifact"),
    ('[libraries]\ns = { group = "g" }\n', "library 's' does not name a group and artifact"),
    ('[libraries]\ns = "g:a:1"\n[bundles]\nb = "s"\n', "bundle 'b' is not a list"),
])
def test_malformed_catalog_entries_are_skipped_with_a_note(tmp_path, toml, message):
    found, notes = build(tmp_path, {"gradle/libs.versions.toml": toml,
                                    "build.gradle": "dependencies {\n  implementation libs.s\n}\n"})
    assert any(message in n for n in notes)
    assert "g:None" not in found and found  # still listed (resolved, or as libs.s)


def test_non_table_catalog_section_is_unreadable_with_a_clear_message(tmp_path):
    with pytest.raises(lockfiles.Unreadable, match=r"\[libraries\] is not a table"):
        build(tmp_path, {"gradle/libs.versions.toml": 'libraries = "x"\n', "build.gradle": ""})


def test_colliding_catalog_aliases_keep_the_first_and_say_so(tmp_path):
    found, notes = build(tmp_path, {"gradle/libs.versions.toml": '[libraries]\na-b = "g:first:1"\na_b = "g:second:1"\n',
                                    "build.gradle": "dependencies {\n  implementation libs.a.b\n}\n"})
    assert list(found) == ["g:first"] and any("'a-b' and 'a_b'" in n for n in notes)


def test_apply_from_resolves_against_the_project_folder_as_gradle_does(tmp_path):
    """Gradle resolves apply from: with project.file(), also inside an applied script: reading
    gradle/b.gradle for "b.gradle" would take versions from a file the build does not apply."""
    found, _ = build(tmp_path, {
        "build.gradle": 'apply from: "gradle/a.gradle"\ndependencies {\n  implementation "g:a:$v"\n'
                        '  implementation "g:b:$w"\n  implementation "g:c:$x"\n}\n',
        "gradle/a.gradle": 'apply from: "b.gradle"\napply from: "$projectDir/c.gradle"\n'
                           'apply from: "gradle\\\\d.gradle"\n',
        "b.gradle": 'ext.v = "right"\n', "gradle/b.gradle": 'ext.v = "wrong"\n',
        "c.gradle": 'ext.w = "right"\n', "gradle/c.gradle": 'ext.w = "wrong"\n',
        "gradle/d.gradle": 'ext.x = "backslash"\n'})
    assert found["g:a"][0][0] == "right" and found["g:b"][0][0] == "right"
    assert found["g:c"][0][0] == "backslash"  # a Windows-style path is followed on every platform


@pytest.mark.parametrize(("ref", "why"), [
    ("https://example.invalid/v.gradle", "a URL; nothing is fetched"),
    ("../outside.gradle", "outside the build"),
    ("OUTSIDE", "outside the build"),  # the absolute path of the same file
    ("missing.gradle", "not found"),
    ("$someProperty/v.gradle", "uses a value set when the build runs"),
])
def test_apply_from_that_is_not_followed_is_said_and_never_read(tmp_path, ref, why):
    outside = tmp_path / "outside.gradle"
    outside.write_text('ext.v = "outside"\n')
    ref = outside.as_posix() if ref == "OUTSIDE" else ref
    found, notes = build(tmp_path, {"build.gradle": f'apply from: "{ref}"\ndependencies {{\n'
                                                    f'  implementation "g:a:$v"\n}}\n'})
    assert found["g:a"][0][0] is None
    assert any(why in n and ref in n for n in notes), notes


@pytest.mark.skipif(lockfiles.os.name == "nt", reason="drive paths are real paths on Windows")
def test_windows_drive_path_is_said_not_followed_on_posix(tmp_path):
    _, notes = build(tmp_path, {"build.gradle": 'apply from: "C:\\\\b\\\\v.gradle"\n'})
    assert any("a Windows drive path" in n for n in notes)


def _symlink_or_skip(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")


def test_symlinks_out_of_the_build_are_not_read(tmp_path):
    """A script, gradle.properties or catalog that links outside the build is someone else's file."""
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "v.gradle").write_text('ext.v = "outside"\n')
    (outside / "p.properties").write_text("w=outside\n")
    (outside / "c.toml").write_text('[libraries]\nx = "g:x:9"\n')
    root = tmp_path / "b"
    (root / "gradle").mkdir(parents=True)
    _symlink_or_skip(root / "v.gradle", outside / "v.gradle")
    _symlink_or_skip(root / "gradle.properties", outside / "p.properties")
    _symlink_or_skip(root / "gradle" / "libs.versions.toml", outside / "c.toml")
    found, notes = build(tmp_path, {"build.gradle": 'apply from: "v.gradle"\ndependencies {\n'
                                                    '  implementation "g:a:$v"\n  implementation "g:b:$w"\n'
                                                    '  implementation libs.x\n}\n'})
    assert found["g:a"][0][0] is None and found["g:b"][0][0] is None and "libs.x" in found
    assert any("v.gradle" in n and "outside the build" in n for n in notes)
    assert any("gradle.properties points outside the build" in n for n in notes)
    assert any("libs.versions.toml points outside the build" in n for n in notes)


def test_cycles_are_read_once_without_hitting_the_depth_limit(tmp_path):
    found, notes = build(tmp_path, {"build.gradle": 'apply from: "a.gradle"\ndependencies {\n'
                                                    '  implementation "g:a:$v"\n}\n',
                                    "a.gradle": 'apply from: "b.gradle"\n',
                                    "b.gradle": 'apply from: "a.gradle"\next.v = "1"\n'})
    assert found["g:a"][0][0] == "1" and not notes


def chain(length: int) -> dict[str, str]:
    files = {f"s{i}.gradle": f'apply from: "s{i + 1}.gradle"\n' for i in range(length)}
    files[f"s{length}.gradle"] = 'ext.v = "deep"\n'
    files["build.gradle"] = 'apply from: "s1.gradle"\ndependencies {\n  implementation "g:a:$v"\n}\n'
    return files


def test_apply_from_depth_is_bounded_and_said(tmp_path):
    """The deepest script of a chain one past the limit is not read, and the note says so."""
    found, notes = build(tmp_path, chain(lockfiles._GRADLE_MAX_DEPTH + 1))
    assert found["g:a"][0][0] is None and any("nested more than" in n for n in notes)
    found, notes = build(tmp_path / "ok", chain(lockfiles._GRADLE_MAX_DEPTH))
    assert found["g:a"][0][0] == "deep" and not notes


def test_a_long_apply_chain_does_not_exhaust_the_stack(tmp_path):
    found, notes = build(tmp_path, chain(1500))
    assert found["g:a"][0][0] is None and any("nested more than" in n for n in notes)


@pytest.mark.parametrize("text", [
    "/* " * 10_000,  # unterminated block comments
    "a" * 20_000 + " 'g:a:1'\n",  # one long identifier
    "implementation " * 5_000 + "\n",
    "'" * 10_000 + '"' * 10_000,
])
def test_reading_is_linear_on_adversarial_scripts(tmp_path, text):
    import time
    began = time.perf_counter()
    build(tmp_path, {"build.gradle": text})
    assert time.perf_counter() - began < 1.0


def test_files_over_the_size_limit_are_skipped_and_said(tmp_path, monkeypatch):
    monkeypatch.setattr(lockfiles, "_GRADLE_MAX_BYTES", 100)
    found, notes = build(tmp_path, {"build.gradle": "dependencies {\n  implementation 'g:a:1'\n}\n" + " " * 200})
    assert not found and any("larger than" in n for n in notes)
    found, notes = build(tmp_path / "2", {"build.gradle": 'apply from: "big.gradle"\n',
                                          "big.gradle": 'ext.v = "1"\n' + " " * 200})
    assert any("big.gradle is larger than" in n for n in notes)


def test_gradle_properties_values_are_text_not_templates(tmp_path):
    found, _ = build(tmp_path, {"gradle.properties": "v=1${x}\n",
                                "build.gradle": 'ext.x = "2"\ndependencies {\n  implementation "g:a:$v"\n}\n'})
    assert found["g:a"][0][0] == "1${x}"


def test_kotlin_templates_take_one_name(tmp_path):
    """In Kotlin "$v.Final" is v then ".Final"; read as Groovy it would look up v.Final and fail."""
    found, _ = build(tmp_path, {"build.gradle.kts": 'val v = "4.1"\ndependencies {\n'
                                                    '    implementation("io.netty:netty-all:$v.Final")\n}\n'},
                     "build.gradle.kts")
    assert found["io.netty:netty-all"] == [("4.1.Final", False, 3)]


def test_paths_and_comparisons_are_not_dependencies(tmp_path):
    found, _ = build(tmp_path, {"build.gradle": 'task zip(type: Zip) {\n  from("$buildDir/libs.zip")\n}\n'
                                                "if (libs.x == null) { println 'g:a:1' }\n"})
    assert not found


def test_single_quoted_script_values_are_not_templates(tmp_path):
    """Groovy keeps '$x' as written: a version taken from it must not be filled in from x."""
    found, _ = build(tmp_path, {"build.gradle": "ext.x = '1'\next.v = 'a$x'\ndependencies {\n"
                                                '  implementation "g:a:$v"\n}\n'})
    assert found["g:a"][0][0] == "a$x"
