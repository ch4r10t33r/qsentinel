"""NET dependency resolution (#118): versions as the repository's own MSBuild files settle them.

A modern .NET repository keeps versions out of its project files: central package management
(Directory.Packages.props) and MSBuild properties supply them. A reader that takes project files
line by line lists those packages with no version (so no upgrade advice) or with the literal
"$(Prop)" as a version (so a wrong one). Each test pins one way a version is supplied."""

import shutil
from pathlib import Path

import pytest

from qsentinel.collectors import lockfiles
from qsentinel.collectors.dependencies import DependenciesCollector

DATA = Path(__file__).parent / "data" / "dotnet_cpm"


def read(relative: str, root: Path = DATA) -> dict[str, tuple[str | None, str]]:
    path = root / relative
    reader = lockfiles.reader_for(path)
    assert reader is not None, relative
    return {p.name: (p.version, p.declared_at) for p in reader(path, path.read_text()) if p.ecosystem == "nuget"}


def runtimes(relative: str) -> set[tuple[str, str | None]]:
    path = DATA / relative
    return {(p.name, p.version) for p in lockfiles.csproj(path, path.read_text()) if p.ecosystem == "runtime"}


@pytest.fixture
def collected(tmp_path):
    root = tmp_path / "repo"
    shutil.copytree(DATA, root)
    (root / ".git").mkdir()  # the walk up stops at the repository's top
    return DependenciesCollector().collect(str(root), {})


def test_central_versions_fill_references_that_carry_none():
    # The CPM shape: <PackageReference Include> in the project, the version in Directory.Packages.props.
    found = read("src/Api/Api.csproj")
    assert found["NSec.Cryptography"][0] == "24.4.0"  # and an unconditional PackageVersion Update wins


def test_property_versions_resolve_through_imports_and_never_stay_literal():
    found = read("src/Api/Api.csproj")
    # $(BouncyCastleVersion) is defined in eng/Versions.props, imported by Directory.Build.props.
    assert found["BouncyCastle.Cryptography"][0] == "2.4.0"
    # A "default if empty" assignment does not override an earlier value.
    assert found["System.IdentityModel.Tokens.Jwt"][0] == "8.0.1"
    # A property nobody defines makes the version unknown, not "$(NotDefinedAnywhere)".
    assert found["Newtonsoft.Json"][0] is None
    every = [v for v, _ in found.values() if v]
    assert not any("$" in v for v in every)


def test_version_override_beats_the_central_version():
    assert read("src/Api/Api.csproj")["Portable.BouncyCastle"][0] == "1.8.10"


def test_a_conditional_central_version_that_differs_is_unknown():
    # 8.0.0, or 9.0.0 when building for net9.0: which ships depends on the build, so neither is assumed.
    assert read("src/Api/Api.csproj")["Microsoft.Bcl.TimeProvider"][0] is None


def test_formatting_variations_still_yield_the_line_of_the_element():
    found = read("src/Api/Api.csproj")
    assert found["System.IdentityModel.Tokens.Jwt"][1] == "Api.csproj:7"  # an element over three lines
    assert found["Portable.BouncyCastle"][1] == "Api.csproj:10"  # Version... before Include


def test_vbproj_with_namespace_child_version_and_update_from_targets():
    found = read("legacy/Legacy.vbproj")
    assert found["BouncyCastle"][0] == "1.8.9"  # Version before Include, from a project property
    # <Version>2.0.0</Version> as a child element, then Directory.Build.targets updates it.
    assert found["jose-jwt"][0] == "3.2.0"
    assert found["Dapper"][0] == "2.1.35"  # a <Version> child nothing updates
    # No CPM here (the nearest Directory.Build.props does not turn it on): the central file is not used,
    # even for a package it has a version for.
    assert found["RestSharp"][0] is None
    assert found["NSec.Cryptography"][0] is None


def test_conditional_property_or_update_that_differs_makes_the_version_unknown():
    # Debug and Release builds would ship different versions: neither is assumed.
    found = read("legacy/Legacy.vbproj")
    assert found["Serilog"][0] is None  # a property set again under a condition
    assert found["Polly"][0] is None  # a PackageReference Update under a condition


def test_items_in_shared_build_files_are_listed_once_from_that_file():
    assert read("Directory.Build.props")["Microsoft.SourceLink.GitHub"] == ("8.0.0", "Directory.Build.props:8")
    assert read("Directory.Packages.props")["Nerdbank.GitVersioning"][0] == "3.6.143"  # GlobalPackageReference
    assert "Microsoft.SourceLink.GitHub" not in read("src/Api/Api.csproj")


def test_target_frameworks_are_recorded_as_distinct_runtimes():
    # .NET Framework 4.8 is not .NET 4.8 (nor .NET 10), and .NET Standard is not a runtime one can upgrade.
    assert runtimes("src/Api/Api.csproj") == {("dotnet", "8.0"), ("dotnet-framework", "4.8"),
                                              ("netstandard", "2.0"), ("dotnet", "3.1")}
    assert runtimes("legacy/Legacy.vbproj") == {("dotnet-framework", "4.7.2")}


@pytest.mark.parametrize("tfm, expected", [
    ("net10.0-windows", [("dotnet", "10.0")]), ("net481", [("dotnet-framework", "4.8.1")]),
    ("net462", [("dotnet-framework", "4.6.2")]), ("net35", [("dotnet-framework", "3.5")]),
    ("netcoreapp2.1", [("dotnet", "2.1")]), ("net8.0;net48", [("dotnet", "8.0"), ("dotnet-framework", "4.8")]), ("netstandard1.6", [("netstandard", "1.6")]),
    ("v4.8", [("dotnet-framework", "4.8")]), ("uap10.0", []), ("", []),
])
def test_framework_monikers(tfm, expected):
    assert lockfiles._frameworks(tfm) == expected


def test_global_json_sdk_is_recorded_apart_from_the_runtime():
    path = DATA / "global.json"
    assert [(p.name, p.version) for p in lockfiles.global_json(path, path.read_text())] == [("dotnet-sdk", "8.0.404")]


def test_packages_config_and_paket_lock():
    config = DATA / "legacy" / "packages.config"
    pkgs = {p.name: p for p in lockfiles.packages_config(config, config.read_text())}
    assert (pkgs["Portable.BouncyCastle"].version, pkgs["xunit"].dev) == ("1.8.5", True)
    lock = DATA / "paket" / "paket.lock"
    pkgs = {p.name: p for p in lockfiles.paket_lock(lock, lock.read_text())}
    assert set(pkgs) == {"BouncyCastle.Cryptography", "System.Memory", "xunit"}  # not the nested dependency lines
    assert (pkgs["BouncyCastle.Cryptography"].version, pkgs["BouncyCastle.Cryptography"].direct) == ("2.3.1", True)
    assert pkgs["System.Memory"].direct is False
    assert pkgs["xunit"].dev and not pkgs["BouncyCastle.Cryptography"].dev  # group Test


def test_nuget_lock_skips_project_references():
    path = DATA / "packages.lock.json"
    text = ('{"version": 1, "dependencies": {"net8.0": {"BouncyCastle.Cryptography": {"type": "Direct", '
            '"resolved": "2.4.0"}, "MyLib": {"type": "Project"}}}}')
    assert [p.name for p in lockfiles.nuget_lock(path, text)] == ["BouncyCastle.Cryptography"]


def test_collector_names_every_unresolved_package_and_reports_malformed_xml(collected):
    observations, limitations = collected
    note = next(x for x in limitations if x.startswith(".NET projects reference"))
    assert note.endswith("listed with no version: Microsoft.Bcl.TimeProvider, NSec.Cryptography, Newtonsoft.Json, "
                         "Polly, RestSharp, Serilog.")
    assert any("broken/Broken.csproj" in x and "not well-formed XML" in x for x in limitations)
    # A package is located in the file that declares it, shared build files included.
    locations = {o.location for o in observations}
    assert "src/Api/Api.csproj:6" in locations and "Directory.Build.props:8" in locations


def test_imports_outside_the_repository_are_not_read(tmp_path):
    outside = tmp_path / "Versions.props"
    outside.write_text("<Project><PropertyGroup><V>9.9.9</V></PropertyGroup></Project>")
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "A.csproj").write_text('<Project><Import Project="../Versions.props" />'
                                   '<ItemGroup><PackageReference Include="X" Version="$(V)" /></ItemGroup></Project>')
    assert read("A.csproj", repo)["X"][0] is None


def test_entity_declarations_are_refused(tmp_path):
    path = tmp_path / "A.csproj"
    path.write_text('<!DOCTYPE p [<!ENTITY a "aaaa">]><Project>&a;</Project>')
    with pytest.raises(lockfiles.Unreadable, match="entities"):
        lockfiles.csproj(path, path.read_text())


# --- Review of #124: each test pins a way a version was wrongly settled or a declaration silently lost.

def repo_with(tmp_path, files: dict[str, str], git: bool = True) -> Path:
    root = tmp_path / "repo"
    root.mkdir(exist_ok=True)
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    if git:
        (root / ".git").mkdir(exist_ok=True)
    return root


def project(items: str, props: str = "", head: str = "") -> str:
    return f"<Project>{head}<PropertyGroup>{props}</PropertyGroup><ItemGroup>{items}</ItemGroup></Project>"


CPM = "<ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>"


def found(root: Path, relative: str = "A.csproj"):
    path = root / relative
    return lockfiles.csproj(path, path.read_text())


def versions(root: Path, relative: str = "A.csproj") -> dict[str, str | None]:
    return {p.name: p.version for p in found(root, relative) if p.ecosystem == "nuget"}


def test_an_unknown_value_is_not_replaced_by_a_default(tmp_path):
    # $(CI_VER) comes from the environment: the "if empty" default must not stand in for it.
    root = repo_with(tmp_path, {
        "Directory.Build.props": "<Project><PropertyGroup><V>$(CI_VER)</V></PropertyGroup></Project>",
        "A.csproj": project('<PackageReference Include="X" Version="$(V)" />', "<V Condition=\"'$(V)'==''\">1.0.0</V>"),
    })
    assert versions(root)["X"] is None


def test_an_unknown_version_override_is_unknown_not_the_central_version(tmp_path):
    root = repo_with(tmp_path, {
        "Directory.Packages.props": project('<PackageVersion Include="X" Version="1.0.0" />', CPM),
        "A.csproj": project('<PackageReference Include="X" VersionOverride="$(Unknown)" />'),
    })
    assert versions(root)["X"] is None


def test_an_update_can_set_version_override(tmp_path):
    root = repo_with(tmp_path, {
        "Directory.Packages.props": project('<PackageVersion Include="X" Version="1.0.0" />', CPM),
        "Directory.Build.targets": project('<PackageReference Update="X" VersionOverride="2.0.0" />'),
        "A.csproj": project('<PackageReference Include="X" />'),
    })
    assert versions(root)["X"] == "2.0.0"


@pytest.mark.parametrize("condition, imported, noted", [
    ("'$(CI)' == 'true'", False, True),  # decided when the build runs: not read, and said so
    ("Exists('Shared.props')", True, False),
    ("!Exists('Shared.props')", False, False),  # provably not imported
    ("'$(Flavor)' == 'full' and Exists('Shared.props')", True, False),  # $(Flavor) is set before the import
    ("Exists('Missing.props')", False, False),
])
def test_a_conditional_import_is_read_only_where_its_condition_is_settled(tmp_path, condition, imported, noted):
    root = repo_with(tmp_path, {
        "Shared.props": project('<PackageReference Include="FromImport" Version="1.0.0" />', "<V>2.0.0</V>"),
        "Directory.Build.props": project("", "<Flavor>full</Flavor>"),
        "A.csproj": project('<PackageReference Include="X" Version="$(V)" />',
                            head=f'<Import Project="Shared.props" Condition="{condition}" />'),
    })
    out = found(root)
    names = {p.name: p.version for p in out}
    assert ("FromImport" in names, names["X"]) == ((True, "2.0.0") if imported else (False, None))
    assert any("Shared.props" in n and "condition" in n for n in out.notes) == noted


def test_an_import_group_condition_applies_to_its_imports(tmp_path):
    root = repo_with(tmp_path, {
        "Shared.props": project('<PackageReference Include="FromImport" Version="1.0.0" />'),
        "A.csproj": project("", head="<ImportGroup Condition=\"'$(OS)' == 'Windows_NT'\">"
                                     '<Import Project="Shared.props" /></ImportGroup>'),
    })
    out = found(root)
    assert "FromImport" not in {p.name for p in out} and out.notes


def test_imports_of_the_file_read_are_its_own_declarations(tmp_path):
    # A project's imported file declares packages for that project: listed, at the imported line.
    root = repo_with(tmp_path, {
        "eng/Shared.props": project('<PackageReference Include="FromImport" Version="1.0.0" />'),
        "src/A.csproj": project("", head='<Import Project="../eng/Shared.props" />'),
    })
    assert [(p.name, p.declared_at) for p in found(root, "src/A.csproj")] == [("FromImport", "../eng/Shared.props:1")]


@pytest.mark.parametrize("spec, expected", [
    ("[,2.0]", None), ("(,3.0]", None), ("(,1.0]", None), ("1.*", None), ("*", None), ("1.0.*-*", None),
    ("LATEST", None), ("RELEASE", None), ("", None), (None, None),
    ("[1.0,2.0)", "1.0"), ("[1.2.3]", "1.2.3"), ("(1.0,)", "1.0"), ("[1.0,2.0),[3.0,)", "1.0"),
    ("8.0.0", "8.0.0"), ("8.0.0-preview.1", "8.0.0-preview.1"),
])
def test_pinned_versions(spec, expected):
    # A floating version or a range with no lower bound names no version to assess: unknown, not its bound.
    assert lockfiles._pinned(spec) == expected


def test_a_floating_reference_is_unknown_and_named(tmp_path):
    root = repo_with(tmp_path, {"A.csproj": project('<PackageReference Include="X" Version="1.*" />'
                                                    '<PackageReference Include="Y" Version="[,2.0]" />')})
    assert versions(root) == {"X": None, "Y": None}
    _, limitations = DependenciesCollector().collect(str(root), {})
    assert any(x.startswith(".NET projects reference 2 packages") and x.endswith(": X, Y.") for x in limitations)


def test_an_unsettled_package_name_is_not_listed_but_named(tmp_path):
    root = repo_with(tmp_path, {"A.csproj": project('<PackageReference Include="$(PkgName)" Version="1.0.0" />')})
    out = found(root)
    assert list(out) == []
    _, limitations = DependenciesCollector().collect(str(root), {})
    assert any("A.csproj: a PackageReference Include=\"$(PkgName)\"" in x for x in limitations)


def test_packages_inside_choose_are_named(tmp_path):
    root = repo_with(tmp_path, {"A.csproj": "<Project><Choose><When Condition=\"'$(TargetFramework)' == 'net48'\">"
                                            '<ItemGroup><PackageReference Include="Legacy.Crypto" Version="1.0" />'
                                            "</ItemGroup></When></Choose></Project>"})
    out = found(root)
    assert list(out) == [] and any("<Choose>" in n and "Legacy.Crypto" in n for n in out.notes)


def test_the_walk_up_stops_at_the_scan_root_outside_a_checkout(tmp_path):
    # No .git: a Directory.Packages.props above the folder being scanned belongs to something else.
    root = repo_with(tmp_path, {
        "Directory.Packages.props": project('<PackageVersion Include="X" Version="1.0.0" />', CPM),
        "scan/A.csproj": project('<PackageReference Include="X" />', CPM),
    }, git=False)
    observations, _ = DependenciesCollector().collect(str(root / "scan"), {})
    assert [(o.package.name, o.package.version) for o in observations] == [("X", None)]
    # Scanned from the top, the same file is found.
    observations, _ = DependenciesCollector().collect(str(root), {})
    assert ("X", "1.0.0") in {(o.package.name, o.package.version) for o in observations}


def test_read_on_its_own_outside_a_checkout_a_project_looks_no_higher_than_its_folder(tmp_path):
    root = repo_with(tmp_path, {"Directory.Build.props": project("", "<V>9.9.9</V>"),
                                "sub/A.csproj": project('<PackageReference Include="X" Version="$(V)" />')}, git=False)
    assert versions(root, "sub/A.csproj")["X"] is None


def test_a_shared_file_linked_from_outside_the_repository_is_not_read(tmp_path):
    outside = tmp_path / "elsewhere.props"
    outside.write_text(project("", "<V>9.9.9</V>"))
    root = repo_with(tmp_path, {"A.csproj": project('<PackageReference Include="X" Version="$(V)" />')})
    try:
        (root / "Directory.Build.props").symlink_to(outside)
    except OSError:
        pytest.skip("symbolic links are not available here")
    assert versions(root)["X"] is None


def test_net_dotted_four_is_framework():
    assert lockfiles._frameworks("net4.8") == [("dotnet-framework", "4.8")]


def test_utf16_project_files_are_read(tmp_path):
    root = repo_with(tmp_path, {})
    # Visual Studio's UTF-16 with a byte order mark and no XML declaration to say so.
    # A non-ASCII character is what breaks a UTF-8 reading of it (expat alone can spot UTF-16 ASCII).
    (root / "A.csproj").write_bytes('<Project><!-- Zürich --><ItemGroup>'
                                    '<PackageReference Include="X" Version="1.0.0" /></ItemGroup></Project>'
                                    .encode("utf-16"))
    observations, _ = DependenciesCollector().collect(str(root), {})
    assert [(o.package.name, o.package.version) for o in observations] == [("X", "1.0.0")]


def test_oversized_build_files_are_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(lockfiles, "_MAX_BUILD_FILE", 100)
    root = repo_with(tmp_path, {"A.csproj": project('<PackageReference Include="X" Version="1.0.0" />' * 5)})
    with pytest.raises(lockfiles.Unreadable, match="larger than"):
        found(root)
