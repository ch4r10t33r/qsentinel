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
