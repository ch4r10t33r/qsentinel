"""`qsentinel init`: a manifest from a few answers, with the systems read from the repository itself."""

import json
import shutil
import subprocess

import pytest
import yaml

from qsentinel import init, pipeline
from qsentinel.manifest import load_manifest


def tree(root, files):
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    return root


def answers(*replies):
    """A stand-in for the terminal: each prompt gets the next reply ('' accepts the default)."""
    queue, asked = list(replies), []

    def ask(prompt):
        asked.append(prompt)
        return queue.pop(0)
    return ask, asked


MONOREPO = {
    "package.json": json.dumps({"name": "shop", "workspaces": ["packages/*"]}),
    "packages/api/package.json": json.dumps({"name": "@shop/api"}),
    "packages/api/src/index.ts": "export {}\n",
    "packages/api/test/fixture/package.json": "{}",  # a test fixture is not a project
    "services/billing/go.mod": "module github.com/shop/billing\n\ngo 1.24\n",
    "services/billing/tools/pyproject.toml": '[project]\nname = "billing-tools"\n',
    "node_modules/left-pad/package.json": "{}",
    "README.md": "shop\n",
}


def test_each_project_in_a_repository_becomes_a_system_scanned_once(tmp_path):
    """A monorepo holds several things that ship separately and are scored separately; folding them into one
    system mixes their criticality, and scanning a project both alone and inside its parent counts its
    findings twice."""
    found = {s["name"]: s for s in init.detect_systems(tree(tmp_path, MONOREPO))}
    assert set(found) == {"shop", "@shop/api", "billing", "billing-tools"}
    assert found["shop"]["exclude"] == ["packages/api", "services/billing"]  # nearest projects only
    assert found["billing"]["exclude"] == ["tools"]
    assert found["@shop/api"]["path"] == (tmp_path / "packages/api").resolve()


def test_a_root_with_nothing_of_its_own_is_not_a_system(tmp_path):
    """A root that only holds projects would be an empty system, shown as examined with nothing in it."""
    found = init.detect_systems(tree(tmp_path, {"a/Cargo.toml": '[package]\nname = "a"\n',
                                                "b/pom.xml": "<project><artifactId>b</artifactId></project>"}))
    assert [s["name"] for s in found] == ["a", "b"]


def test_go_modules_are_named_without_their_major_version(tmp_path):
    """A Go module at major version 2 or later ends its path in /v2: naming every system "v2" says nothing."""
    found = init.detect_systems(tree(tmp_path, {
        "go.mod": "module github.com/openbao/openbao/v2\n", "main.go": "package main\n",
        "sdk/go.mod": "module github.com/openbao/openbao/sdk/v2\n", "api/go.mod": "module github.com/openbao/openbao/api\n"}))
    assert [s["name"] for s in found] == ["openbao", "api", "sdk"]


def test_test_helpers_benchmarks_and_seeders_are_not_systems(tmp_path):
    """Each becomes a row in the report that the reader has to dismiss, and its findings rank beside production."""
    found = init.detect_systems(tree(tmp_path, {
        "src/Api/Api.csproj": "<Project/>", "util/Seeder/Seeder.csproj": "<Project/>",
        "perf/MicroBenchmarks/MicroBenchmarks.csproj": "<Project/>",
        "libs/core-test-utils/package.json": '{"name": "@x/core-test-utils"}', "libs/storybook/package.json": "{}"}))
    assert [s["name"] for s in found] == ["Api"]


def test_two_projects_with_one_name_are_told_apart(tmp_path):
    found = init.detect_systems(tree(tmp_path, {"package.json": '{"name": "x"}', "py/pyproject.toml":
                                                '[project]\nname = "x"\n'}))
    assert [s["name"] for s in found] == ["x", "x (py)"]


def test_the_written_manifest_runs_and_scans_each_system_without_double_counting(tmp_path, monkeypatch):
    """The point of init is a manifest `run` accepts as written: every answer must land in a valid field,
    and the systems it found must each be collected, the outer one leaving out the inner ones."""
    repo = tree(tmp_path / "repo", MONOREPO | {
        "packages/api/src/sign.ts": "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })\n"})
    ask, asked = answers(str(repo), "", "", "", "Jane Doe, CISO", "", str(tmp_path / "engagement.yaml"))
    written = init.main(tmp_path / "unused.yaml", ask, lambda _: None)
    assert "&id" not in written.read_text()  # plain YAML a person can edit, without anchors and aliases
    manifest = load_manifest(written)
    assert (manifest.client_id, manifest.profile, manifest.authorized_by) == ("repo", "default", "Jane Doe, CISO")
    assert manifest.llm.enabled is False and manifest.scope.paths == [str(repo.resolve())]
    assert {s.name: s.criticality for s in manifest.systems} == dict.fromkeys(
        ["shop", "@shop/api", "billing", "billing-tools"], 3)
    assert any("Authorized by" in q for q in asked)

    monkeypatch.chdir(tmp_path)
    pipeline.collect(written, tmp_path / "out")
    pipeline.assess(tmp_path / "out")
    rsa = [a for a in json.loads((tmp_path / "out/inventory.json").read_text()) if a["algorithm"] == "RSA"]
    assert [a["system"] for a in rsa] == ["@shop/api"]  # once, in the project that holds it


def test_criticality_can_be_set_per_system_and_the_llm_block_is_complete(tmp_path):
    """Systems differ in what they protect, and an LLM provider needs its region and project to be usable."""
    repo = tree(tmp_path / "repo", {"go.mod": "module example.com/pay\n", "main.go": "package main\n"})
    ask, _ = answers(str(repo), "acme", "n", "5", "restricted", "financial_services", "J. Doe",
                     "y", "vertex", "europe-west1", "acme-prod")
    manifest, _ = init.interview(ask, lambda _: None)
    assert manifest["systems"][0] | {"targets": None} == {
        "name": "pay", "criticality": 5, "data_classification": "restricted", "targets": None}
    assert manifest["llm"] == {"enabled": True, "provider": "vertex", "region": "europe-west1",
                               "project_id": "acme-prod"}


def test_a_wrong_answer_is_asked_again_not_written(tmp_path):
    """A typo must not produce a manifest that fails later, on the client's estate."""
    repo = tree(tmp_path / "repo", {"main.py": "print()\n"})
    ask, asked = answers(str(tmp_path / "missing"), str(repo), "", "", "telecomm", "telecom", "", "ops lead", "")
    manifest, _ = init.interview(ask, lambda _: None)
    assert manifest["profile"] == "telecom" and manifest["authorized_by"] == "ops lead"
    assert sum("Repository" in q for q in asked) == 2 and sum("Profile" in q for q in asked) == 2
    assert sum("Authorized by" in q for q in asked) == 2  # required: an empty answer is refused


def test_an_existing_manifest_is_not_overwritten_unasked(tmp_path):
    repo = tree(tmp_path / "repo", {"main.py": "print()\n"})
    existing = tree(tmp_path, {"engagement.yaml": "keep me\n"}) / "engagement.yaml"
    ask, _ = answers(str(repo), "", "", "", "me", "", str(existing), "")
    assert init.main(existing, ask, lambda _: None) is None
    assert existing.read_text() == "keep me\n"


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_a_remote_repository_is_cloned_and_the_clone_is_scanned(tmp_path, monkeypatch):
    """Collectors read files, so a GitHub or GitLab link has to become a local checkout first; the
    manifest must point at that checkout, never at the link."""
    origin = tree(tmp_path / "origin", {"pyproject.toml": '[project]\nname = "svc"\n', "svc.py": "print()\n"})
    for cmd in (["init", "-q"], ["add", "."], ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"]):
        subprocess.run(["git", *cmd], cwd=origin, check=True)
    # A file:// link stands in for a GitHub one: git clones it, and it has forward slashes on Windows too, where
    # the bare path (C:\\...\\origin) would match neither this pattern nor repo_name's split.
    monkeypatch.setattr(init, "REMOTE", init.re.compile(r"^file://.*/origin$"))
    ask, _ = answers(origin.as_uri(), str(tmp_path / "clone"), "", "", "", "me", "")
    manifest, name = init.interview(ask, lambda _: None)
    clone = str((tmp_path / "clone").resolve())
    assert name == "origin" and manifest["scope"]["paths"] == [clone]
    assert [s["name"] for s in manifest["systems"]] == ["svc"]
    assert yaml.safe_load(yaml.safe_dump(manifest))["systems"][0]["targets"][0]["target"] == clone


@pytest.mark.parametrize("link,name", [("https://github.com/acme/payments.git", "payments"),
                                       ("git@gitlab.com:acme/group/payments.git", "payments"),
                                       ("https://gitlab.com/acme/payments/", "payments")])
def test_the_repository_name_is_read_from_a_link(link, name):
    assert init.REMOTE.match(link) and init.repo_name(link) == name
