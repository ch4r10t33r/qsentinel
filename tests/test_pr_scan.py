"""A pull-request check: `--diff <base>` scans only what the change touched, `--baseline` gates only what is new.

A PR gate exists to stop a change from introducing classical cryptography, without failing every PR for the
cryptography the project already has. Two ways it goes wrong, both tested here:
- it lets new cryptography through: a scan that silently looks at nothing (a shallow clone without the base, a
  base equal to HEAD, a non-git target) passes, or a line shift or a rename hides a new call among old ones;
- it blocks unrelated work: editing a file that already holds a finding, or moving that finding down a line,
  fails the build, and teams switch the gate off.
"""

import json
import subprocess
import sys
from pathlib import PurePosixPath

import pytest

from helpers import system, write_manifest
from qsentinel import baseline
from qsentinel.cli import GATE_EXIT, UNSCANNED_EXIT
from qsentinel.models import Confidence, Coverage, CryptoAsset, LocationKind, Occurrence, Usage

IMPORT = "from cryptography.hazmat.primitives.asymmetric import rsa\n"
GENUINE = "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
UNRELATED = "def greet(name):\n    return f'hello {name}'\n"
THRESHOLD = "medium"  # production RSA key generation in a criticality-5 system sits above it


def _git(repo, *argv):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com",
                    "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *argv],
                   check=True, capture_output=True, text=True)


def _write(repo, name, text):
    (repo / name).parent.mkdir(parents=True, exist_ok=True)
    (repo / name).write_text(text, encoding="utf-8")


def _cli(*argv, cwd):
    return subprocess.run([sys.executable, "-m", "qsentinel.cli", *map(str, argv)],
                          capture_output=True, text=True, cwd=cwd)


@pytest.fixture
def project(tmp_path):
    """A repository whose main branch already generates an RSA key in src/legacy.py, a manifest scanning it, and a
    baseline written from main. The tests then branch off main and change it as a PR would."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _write(repo, "src/legacy.py", IMPORT + GENUINE)
    _write(repo, "src/app.py", UNRELATED)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "main")
    manifest = write_manifest(tmp_path / "e", [system(targets=[{"collector": "source_code", "target": str(repo)}])],
                              scope_paths=(repo,))
    base = tmp_path / "baseline.json"
    made = _cli("run", manifest, "-o", tmp_path / "main-run", "--write-baseline", base, cwd=repo)
    assert made.returncode == 0, made.stderr
    _git(repo, "checkout", "-q", "-b", "feature")
    return repo, manifest, base


def _pr(project, tmp_path, *extra):
    repo, manifest, base = project
    return _cli("run", manifest, "-o", tmp_path / "pr-run", "--diff", "main", "--fail-on", THRESHOLD, *extra, cwd=repo)


def _commit(repo, message="change"):
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)


# --- What a PR introduces fails; what it only touches passes ---

def test_a_pr_adding_rsa_key_generation_fails_the_gate(project, tmp_path):
    """The point of the check: new RSA key generation must fail the build even with a baseline that already holds
    RSA key generation (the same finding id: same system, algorithm and use). Matching on the id alone would let
    it through; the new file is a new place."""
    repo, _, base = project
    _write(repo, "src/keys.py", IMPORT + GENUINE)
    _commit(repo)
    sarif = tmp_path / "pr.sarif"
    done = _pr(project, tmp_path, "--baseline", base, "--sarif", sarif)
    assert done.returncode == GATE_EXIT, done.stdout + done.stderr
    assert "src/keys.py:2" in done.stderr and "1 new finding(s)" in done.stderr  # says what to fix
    assert "src/legacy.py" not in done.stderr  # and only that: the old place is in the baseline
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in json.loads(sarif.read_text())["runs"][0]["results"]]
    assert uris == ["src/keys.py"]  # code scanning annotates the new line, not the old one


def test_a_second_identical_call_in_a_file_that_had_one_is_new(project, tmp_path):
    """Places are counted: a second RSA key generation in legacy.py is the same id, file and evidence as the
    first. Only a count tells it apart from the one the baseline recorded."""
    repo, _, base = project
    _write(repo, "src/legacy.py", IMPORT + GENUINE + GENUINE)
    _commit(repo)
    done = _pr(project, tmp_path, "--baseline", base)
    assert done.returncode == GATE_EXIT, done.stdout + done.stderr
    assert "src/legacy.py:3" in done.stderr and "src/legacy.py:2" not in done.stderr  # the later one is new


def test_a_pr_touching_unrelated_code_in_a_file_with_existing_findings_passes(project, tmp_path):
    """Editing legacy.py (which already generates an RSA key) adds no cryptography. --diff alone must still report
    the file's finding (the file changed and is scanned whole), so the baseline is what lets this pass; and the
    edit moves the old call down two lines, which a line-keyed baseline would read as new."""
    repo, _, base = project
    _write(repo, "src/legacy.py", IMPORT + UNRELATED + GENUINE)
    _commit(repo)
    without = _pr(project, tmp_path)
    assert without.returncode == GATE_EXIT and "src/legacy.py:4" in without.stderr, without.stdout + without.stderr
    passed = _pr(project, tmp_path, "--baseline", base)
    assert passed.returncode == 0, passed.stdout + passed.stderr
    assert "no new open finding at or above it in the 1 changed file(s)" in passed.stdout
    assert "1 place(s) already in" in passed.stdout  # what was left out is said, not hidden


def test_a_renamed_file_keeps_its_baseline(project, tmp_path):
    """A rename moves every finding in the file to a new place. Without the old name the whole file reads as new
    and a pure rename fails the build."""
    repo, _, base = project
    _git(repo, "mv", "src/legacy.py", "src/old legacy.py")  # a space too: names are read NUL-separated
    _commit(repo)
    passed = _pr(project, tmp_path, "--baseline", base)
    assert passed.returncode == 0, passed.stdout + passed.stderr
    coverage = json.loads((tmp_path / "pr-run" / "coverage.json").read_text())
    assert coverage[0]["changed"] == ["src/old legacy.py"]
    assert coverage[0]["renamed"] == {"src/old legacy.py": "src/legacy.py"}


def test_only_changed_files_are_scanned_and_a_deleted_one_is_skipped(project, tmp_path):
    """Without a baseline, --diff alone keeps an unchanged file's findings out: legacy.py is not touched, so its
    RSA call is not this PR's. A deleted file has nothing to scan and must not fail the run. A path with spaces
    and an untracked file (a laptop run before committing) are part of the change."""
    repo, *_ = project
    _git(repo, "rm", "-q", "src/app.py")
    _commit(repo)
    _write(repo, "new dir/notes.py", UNRELATED)  # untracked
    done = _pr(project, tmp_path)
    assert done.returncode == 0, done.stdout + done.stderr
    coverage = json.loads((tmp_path / "pr-run" / "coverage.json").read_text())
    assert coverage[0]["changed"] == ["new dir/notes.py"]
    assert json.loads((tmp_path / "pr-run" / "inventory.json").read_text()) == []
    assert "in 1 file(s) changed since main" in done.stdout


# --- Never a silent pass on a scan that looked at nothing ---

def test_a_target_below_the_top_of_the_repository_sees_only_its_own_changes(project, tmp_path):
    """git names changed files from the top of the work tree, collectors from the target. A file beside the target
    (here srcx/, which shares its prefix) is not in it, and one inside it is named relative to it, or it is never
    matched and silently not scanned."""
    repo, *_ = project
    _write(repo, "src/keys.py", IMPORT + GENUINE)
    _write(repo, "srcx/other.py", IMPORT + GENUINE)
    _commit(repo)
    manifest = write_manifest(tmp_path / "e5", [system(targets=[{"collector": "source_code",
                                                                 "target": str(repo / "src")}])],
                              scope_paths=(repo,))
    done = _cli("run", manifest, "-o", tmp_path / "out", "--diff", "main", "--fail-on", THRESHOLD, cwd=repo)
    assert done.returncode == GATE_EXIT, done.stdout + done.stderr
    assert json.loads((tmp_path / "out" / "coverage.json").read_text())[0]["changed"] == ["keys.py"]
    assert "keys.py:2" in done.stderr and "other.py" not in done.stderr


def test_a_diff_with_no_changed_file_cannot_pass_the_gate(project, tmp_path):
    """The usual cause is a misconfigured pipeline: the base is HEAD, or the job checked out the base. Passing
    would turn every such PR green without reading a line, so it exits with the not-scanned status."""
    done = _pr(project, tmp_path)
    assert done.returncode == UNSCANNED_EXIT, done.stdout + done.stderr
    assert "no changed file is left to scan under any code target, so no code was scanned" in done.stderr
    assert "no open finding" not in done.stdout


def test_a_shallow_clone_without_the_base_fails_loudly(project, tmp_path):
    """actions/checkout fetches one commit by default, so the base is not in the clone. That must stop the run
    with what to do, before anything is scanned: an empty diff would pass, a full scan would report old findings."""
    repo, manifest, _ = project
    _write(repo, "src/keys.py", IMPORT + GENUINE)
    _commit(repo)
    clone = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", "--depth", "1", "--branch", "feature", repo.as_uri(), str(clone)],
                   check=True, capture_output=True)
    out = tmp_path / "shallow-run"
    done = _cli("run", manifest, "-o", out, "--diff", "origin/main", "--fail-on", THRESHOLD, cwd=clone)
    assert done.returncode == 1, done.stdout + done.stderr
    assert "shallow" in done.stderr and "fetch-depth: 0" in done.stderr and "Nothing was scanned" in done.stderr
    assert not (out / "coverage.json").exists()


def test_a_target_outside_git_cannot_be_diffed(tmp_path):
    """There is no change to take; scanning the folder in full instead would quietly change what was asked."""
    plain = tmp_path / "plain"
    _write(plain, "keys.py", IMPORT + GENUINE)
    manifest = write_manifest(tmp_path / "e", [system(targets=[{"collector": "source_code", "target": str(plain)}])],
                              scope_paths=(plain,))
    done = _cli("run", manifest, "-o", tmp_path / "out", "--diff", "main", "--fail-on", THRESHOLD, cwd=tmp_path)
    assert done.returncode == 1 and "not in a git work tree" in done.stderr, done.stdout + done.stderr


def test_a_target_diff_cannot_narrow_is_scanned_in_full_and_says_so(project, tmp_path):
    """Dependencies are read from lockfiles across the target: --diff cannot limit them, and leaving the target
    out would hide a dependency the PR adds. It is scanned in full, and the output says so."""
    repo, _, _ = project
    _write(repo, "src/keys.py", IMPORT)
    _commit(repo)
    manifest = write_manifest(tmp_path / "e2", [system(targets=[
        {"collector": "source_code", "target": str(repo)}, {"collector": "dependencies", "target": str(repo)}])],
        scope_paths=(repo,))
    done = _cli("run", manifest, "-o", tmp_path / "out", "--diff", "main", cwd=repo)
    assert done.returncode == 0, done.stderr
    assert "scanned in full (--diff cannot narrow dependencies)" in done.stdout
    coverage = {c["collector"]: c for c in json.loads((tmp_path / "out" / "coverage.json").read_text())}
    assert coverage["dependencies"]["changed"] is None and coverage["source_code"]["changed"] == ["src/keys.py"]
    assert "scanned in full" in coverage["dependencies"]["limitations"][0]


def test_a_diff_scan_is_not_recorded_in_history(project, tmp_path):
    """History compares assessments: a scan of one changed file recorded there would show every other finding as
    resolved in `qsentinel diff`."""
    repo, *_ = project
    _write(repo, "src/keys.py", IMPORT + GENUINE)
    _commit(repo)
    _pr(project, tmp_path)
    assert not (tmp_path / "pr-run" / "history").exists()
    assert (tmp_path / "main-run" / "history").is_dir()  # the full scan was


# --- The baseline file ---

def test_the_baseline_holds_no_machine_path_or_line_and_a_diff_scan_cannot_write_one(project, tmp_path):
    """It is meant to be committed: an absolute path would publish the layout of the machine that wrote it, and a
    line would make it stale on the next edit above a finding. A baseline from a --diff scan would hold only the
    changed files, and every other finding would fail the next PR."""
    repo, manifest, base = project
    text = base.read_text()
    places = json.loads(text)["places"]
    # The place is the file's POSIX path, digested: the same on Windows, so a baseline written there matches here.
    assert [p["place"] for p in places] == [baseline._digest("place:src/legacy.py")]
    assert "legacy" not in text and "rsa" not in text.lower()  # no file name, no matched API in clear
    for root in {str(tmp_path), str(tmp_path.resolve())}:
        assert root not in text and json.dumps(root)[1:-1] not in text  # as JSON writes a Windows path too
    refused = _cli("run", manifest, "-o", tmp_path / "x", "--diff", "main", "--write-baseline", tmp_path / "b.json",
                   cwd=repo)
    assert refused.returncode == 1 and "from a full scan" in refused.stderr
    assert not (tmp_path / "x").exists()  # refused before scanning


def test_an_unreadable_baseline_fails_before_scanning(project, tmp_path):
    """A missing or wrong file read as empty would gate everything (or, written the other way, nothing)."""
    repo, manifest, _ = project
    (tmp_path / "bad.json").write_text("[]")
    done = _cli("run", manifest, "-o", tmp_path / "y", "--baseline", tmp_path / "bad.json", cwd=repo)
    assert done.returncode == 1 and "not a qsentinel baseline" in done.stderr, done.stderr
    assert not (tmp_path / "y").exists()


def _asset(*lines, file="src/a.py", target="/ci/checkout"):
    return CryptoAsset(
        id="abc", system="s", algorithm="RSA", usage=Usage.KEY_EXCHANGE, confidence=Confidence.MEDIUM,
        discovery_methods=["source_code"], locations=[f"{file}:{n}" for n in lines], evidence=[],
        observation_count=len(lines), occurrences=[
            Occurrence(target=target, location=f"{file}:{n}", evidence="rule:rsa-generate match:rsa.generate_private_key(",
                       location_kind=LocationKind.FILE) for n in lines])


def test_a_baseline_place_that_moved_lines_is_still_matched(tmp_path):
    """Written at line 2 by a scan of one checkout, read at line 9 in another checkout elsewhere on disk (a CI
    runner): neither the line nor the target's absolute path may be part of the match."""
    path = tmp_path / "b.json"
    baseline.write(path, [_asset(2, target="/home/dev/repo")], "kb")
    new, matched = baseline.new_findings([_asset(9, target="D:\\a\\repo")], baseline.load(path).places, [])
    assert (new, matched) == ([], 1)
    # Control: the same place in another file is new, so the match above is not vacuous.
    new, matched = baseline.new_findings([_asset(9, file="src/b.py")], baseline.load(path).places, [])
    assert [a.locations for a in new] == [["src/b.py:9"]] and matched == 0


def test_a_rename_matches_only_through_the_coverage_rename_map(tmp_path):
    path = tmp_path / "b.json"
    baseline.write(path, [_asset(2)], "kb")
    moved = [_asset(2, file="src/new.py")]
    assert baseline.new_findings(moved, baseline.load(path).places, [])[1] == 0
    coverage = [Coverage(collector="source_code", system="s", target="/ci/checkout", ok=True,
                         renamed={"src/new.py": "src/a.py"})]
    assert baseline.new_findings(moved, baseline.load(path).places, coverage) == ([], 1)


# --- Collectors held to the change ---

def test_a_code_collector_that_reads_the_whole_target_is_held_to_the_change(project, tmp_path, monkeypatch):
    """Semgrep is handed the whole target and reports on every file in it. Its findings outside the change must
    still be dropped, or a PR fails for code it never touched."""
    from qsentinel import pipeline
    from qsentinel.collectors import REGISTRY, Collector
    from qsentinel.models import Observation

    class WholeTarget(Collector):
        name = "whole_target"
        kind = "path"
        reads_code = True

        def collect(self, target, options):
            return [Observation(collector=self.name, target=target, location=f"src/{f}:2", algorithm_raw="RSA",
                                evidence="rule:x match:y") for f in ("legacy.py", "keys.py")], []

    monkeypatch.setitem(REGISTRY, "whole_target", WholeTarget)
    repo, *_ = project
    _write(repo, "src/keys.py", IMPORT + GENUINE)
    _commit(repo)
    manifest = write_manifest(tmp_path / "e3", [system(targets=[{"collector": "whole_target", "target": str(repo)}])],
                              scope_paths=(repo,))
    out = tmp_path / "out"
    pipeline.collect(manifest, out, diff="main")
    seen = [json.loads(line)["location"] for line in (out / "observations.jsonl").read_text().splitlines()]
    assert seen == ["src/keys.py:2"]


def test_the_model_is_sent_only_the_changed_files(project, tmp_path):
    """code_analyst sends files to the model provider: a PR check must send what the PR changed, not the whole
    repository on every push (cost, and code leaving the network that nobody asked to send)."""
    from helpers import FakeLLM
    from qsentinel import pipeline

    prompts = []

    def analyst(system_prompt, prompt):
        prompts.append(prompt)
        return "[]"

    repo, *_ = project
    _write(repo, "src/keys.py", IMPORT + GENUINE)
    _commit(repo)
    manifest = write_manifest(tmp_path / "e4", [system(targets=[{"collector": "code_analyst", "target": str(repo)}])],
                              scope_paths=(repo,))
    pipeline.collect(manifest, tmp_path / "out", llm=FakeLLM(analyst), diff="main")
    files = sorted(p.split("\n", 1)[0] for p in prompts if p.startswith("File: "))
    assert files == ["File: src/keys.py"]


# --- The baseline cannot be turned against the gate ---

def _commit_baseline(project, tmp_path):
    """Commit the baseline into the repository on main, as the README says, and branch off again."""
    repo, _, base = project
    _git(repo, "checkout", "-q", "main")
    committed = repo / ".github" / "qsentinel-baseline.json"
    committed.parent.mkdir()
    committed.write_text(base.read_text(), encoding="utf-8")
    _commit(repo, "baseline")
    _git(repo, "checkout", "-q", "-B", "feature")
    return committed


def test_a_pr_cannot_add_its_own_finding_to_the_committed_baseline(project, tmp_path):
    """The PR controls the checkout, baseline included. If the gate read the PR's copy, a PR adding RSA would
    whitelist it by adding one entry (copied from an existing one, with its own file's digest) and pass. Under
    --diff the baseline is read as of the merge base, which the PR cannot change."""
    repo, *_ = project
    committed = _commit_baseline(project, tmp_path)
    _write(repo, "src/evil.py", IMPORT + GENUINE)
    data = json.loads(committed.read_text())
    data["places"].append(data["places"][0] | {"place": baseline._digest("place:src/evil.py")})
    committed.write_text(json.dumps(data), encoding="utf-8")
    _commit(repo)
    done = _pr(project, tmp_path, "--baseline", committed)
    assert done.returncode == GATE_EXIT, done.stdout + done.stderr
    assert "src/evil.py:2" in done.stderr and "as of the merge base" in done.stdout
    # Control: the edited copy does whitelist it when read as it is (no --diff), so the test is not vacuous.
    read_as_is = _cli("assess", tmp_path / "pr-run", "--baseline", committed, "--fail-on", THRESHOLD, cwd=tmp_path)
    assert "from disk" not in read_as_is.stdout  # assess knows the evidence came from --diff: merge base again
    assert read_as_is.returncode == GATE_EXIT, read_as_is.stdout + read_as_is.stderr
    unguarded = baseline.load(committed)
    assert unguarded.places[(data["places"][0]["id"], baseline._digest("place:src/evil.py"),
                             data["places"][0]["evidence"])] == 1


def test_a_baseline_the_pr_itself_adds_is_refused(project, tmp_path):
    """A baseline not in the base commit can only have come from the change, which cannot vouch for itself."""
    repo, _, base = project
    added = repo / "my-baseline.json"
    added.write_text(base.read_text(), encoding="utf-8")
    _write(repo, "src/keys.py", IMPORT + GENUINE)
    _commit(repo)
    done = _pr(project, tmp_path, "--baseline", added)
    assert done.returncode == 1 and "cannot vouch for the change" in done.stderr, done.stdout + done.stderr
    assert not (tmp_path / "pr-run").exists()  # refused before scanning


def test_refreshing_the_committed_baseline_does_not_flag_the_baseline_itself(project, tmp_path):
    """A PR that refreshes the baseline changes .github/qsentinel-baseline.json, so the scan reads it as a JSON
    config file. File names and matched APIs in clear (certs/rsa-2048.pem, rsa.generate_private_key) match the
    scanner's own rules and would fail every such PR."""
    repo, manifest, _ = project
    _write(repo, "certs/rsa-2048.pem.txt", "not a key\n")  # a name that reads as RSA-2048
    _commit(repo, "fixture")
    _git(repo, "checkout", "-q", "main")
    _git(repo, "merge", "-q", "--ff-only", "feature")
    committed = _commit_baseline(project, tmp_path)
    refreshed = _cli("run", manifest, "-o", tmp_path / "refresh", "--write-baseline", committed, cwd=repo)
    assert refreshed.returncode == 0, refreshed.stderr
    committed.write_text(committed.read_text() + "\n", encoding="utf-8")  # the refresh shows as a change
    _commit(repo, "refresh baseline")
    done = _pr(project, tmp_path, "--baseline", committed)
    assert done.returncode == 0, done.stdout + done.stderr
    assert json.loads((tmp_path / "pr-run" / "coverage.json").read_text())[0]["changed"] == [
        ".github/qsentinel-baseline.json"]


def test_a_baseline_written_by_another_knowledge_base_says_so(project, tmp_path):
    """Finding ids come from the knowledge base's algorithm names: after a rename every finding reads as new, and
    without a word on why, the next PR fails for no reason anyone can see."""
    repo, _, base = project
    data = json.loads(base.read_text())
    data["kb_version"] = "1999.1.1"
    base.write_text(json.dumps(data), encoding="utf-8")
    _write(repo, "src/app.py", UNRELATED + UNRELATED)
    _commit(repo)
    done = _pr(project, tmp_path, "--baseline", base)
    assert "knowledge base" in done.stderr and "(baseline: 1999.1.1)" in done.stderr, done.stderr


@pytest.mark.parametrize("bad", [
    {"qsentinel_baseline": True, "places": []},
    {"qsentinel_baseline": 1.0, "places": []},
    {"qsentinel_baseline": "1", "places": []},
    {"qsentinel_baseline": 2, "places": []},
    {"qsentinel_baseline": 1, "places": [{"id": "a", "place": "p", "evidence": "e", "count": 0}]},
    {"qsentinel_baseline": 1, "places": [{"id": "a", "place": "p", "evidence": "e", "count": -5}]},
    {"qsentinel_baseline": 1, "places": [{"id": "a", "place": "p", "evidence": "e", "count": 10**9}]},
    {"qsentinel_baseline": 1, "places": [{"id": "a", "place": "p", "evidence": "e", "count": True}]},
    {"qsentinel_baseline": 1, "places": [{"id": "a", "place": "p", "evidence": "e", "count": 2.0}]},
    {"qsentinel_baseline": 1, "places": [{"id": 7, "place": "p", "evidence": "e", "count": 1}]},
], ids=["format-true", "format-float", "format-str", "format-2", "count-0", "count-negative", "count-huge",
        "count-true", "count-float", "id-int"])
def test_a_baseline_not_written_by_this_format_is_refused(tmp_path, bad):
    """True and 1.0 equal 1 in Python, and a huge count would whitelist every future copy of a finding: a
    hand-edited or corrupt baseline is refused, never read as something else."""
    path = tmp_path / "b.json"
    path.write_text(json.dumps(bad))
    with pytest.raises(ValueError):
        baseline.load(path)
    path.write_text(json.dumps({"qsentinel_baseline": 1, "places": [  # control: the valid form loads
        {"id": "a", "place": "p", "evidence": "e", "count": 1_000_000}]}))
    assert sum(baseline.load(path).places.values()) == 1_000_000


def test_a_host_place_is_recorded_only_as_a_digest_and_still_matches(tmp_path):
    """Places from TLS endpoints and logs name the client's hosts; the baseline is committed to a repository."""
    host = CryptoAsset(
        id="h1", system="s", algorithm="RSA", usage=Usage.KEY_EXCHANGE, confidence=Confidence.MEDIUM,
        discovery_methods=["tls_endpoint"], locations=["api.client-corp.example:443"], evidence=[],
        observation_count=1, occurrences=[Occurrence(target="api.client-corp.example:443",
                                                     location="api.client-corp.example:443", evidence="TLS cert",
                                                     location_kind=LocationKind.OTHER)])
    path = tmp_path / "b.json"
    baseline.write(path, [host], "kb")
    assert "client-corp" not in path.read_text()
    assert baseline.new_findings([host], baseline.load(path).places, []) == ([], 1)


# --- Edge cases of what changed ---

def test_a_base_ref_that_reads_as_an_option_is_refused(project, tmp_path):
    """git would take --output=... as an option, not a ref: refuse it rather than let git act on it."""
    repo, manifest, _ = project
    done = _cli("run", manifest, "-o", tmp_path / "z", "--diff=--output=x", cwd=repo)
    assert done.returncode == 1 and "cannot start with '-'" in done.stderr, done.stderr
    assert not (repo / "x").exists() and not (tmp_path / "z" / "coverage.json").exists()  # nothing scanned


def test_assess_will_not_write_a_baseline_from_diff_evidence(project, tmp_path):
    """`collect --diff` then `assess --write-baseline` would write a baseline of the changed files alone, and every
    other finding would fail the next PR. `run` refuses up front; `assess` must refuse from the evidence."""
    repo, manifest, _ = project
    _write(repo, "src/keys.py", IMPORT + GENUINE)
    _commit(repo)
    out = tmp_path / "c"
    assert _cli("collect", manifest, "-o", out, "--diff", "main", cwd=repo).returncode == 0
    done = _cli("assess", out, "--write-baseline", tmp_path / "w.json", cwd=repo)
    assert done.returncode == 1 and "from a full scan" in done.stderr, done.stderr
    assert not (tmp_path / "w.json").exists()


def test_crypto_added_inside_a_submodule_is_not_a_silent_pass(project, tmp_path):
    """A submodule's change shows as a new commit id, not as files: dropped as "not a file", RSA added inside it
    would pass. The PR also edits an ordinary file, so the gate has something scanned and would otherwise pass."""
    repo, *_ = project
    lib = tmp_path / "lib"
    lib.mkdir()
    _git(lib, "init", "-q", "-b", "main")
    _write(lib, "ok.py", UNRELATED)
    _commit(lib)
    _git(repo, "checkout", "-q", "main")
    _git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", lib.as_uri(), "vendor-lib")
    _commit(repo, "add submodule")
    _git(repo, "checkout", "-q", "-B", "feature")
    _write(repo / "vendor-lib", "keys.py", IMPORT + GENUINE)
    _commit(repo / "vendor-lib", "rsa")
    _write(repo, "src/app.py", UNRELATED + UNRELATED)
    _commit(repo, "bump submodule")
    done = _pr(project, tmp_path)
    assert done.returncode == UNSCANNED_EXIT, done.stdout + done.stderr
    assert "vendor-lib" in done.stderr and "NOT SCANNED" in done.stderr
    coverage = json.loads((tmp_path / "pr-run" / "coverage.json").read_text())[0]
    assert coverage["not_scanned"] == ["vendor-lib"] and coverage["changed"] == ["src/app.py"]
    assert any("vendor-lib" in limitation for limitation in coverage["limitations"])
    # CI often checks out without submodules: the folder is then empty. Still not a pass.
    _git(repo, "submodule", "deinit", "-q", "-f", "vendor-lib")
    assert not any((repo / "vendor-lib").iterdir())
    assert _pr(project, tmp_path).returncode == UNSCANNED_EXIT


def test_a_nested_repository_nobody_added_is_not_scanned_and_says_so(project, tmp_path):
    from qsentinel.changed import changed_under

    repo, *_ = project
    nested = repo / "nested"
    nested.mkdir()
    _git(nested, "init", "-q")
    _write(nested, "keys.py", IMPORT + GENUINE)
    assert changed_under(str(repo), "main").not_scanned == ["nested"]


def test_a_decomposed_file_name_is_still_read(tmp_path):
    """git on macOS reports names composed (NFC) while the disk may hold them decomposed (NFD): compared as
    written, the changed file is never read and the PR passes unscanned."""
    import unicodedata

    from qsentinel.collectors.source_code import iter_source_files, only_files

    for disk, named in (("NFD", "NFC"), ("NFC", "NFD")):  # and the other way round, as Linux git may name it
        folder = tmp_path / disk
        folder.mkdir()
        (folder / unicodedata.normalize(disk, "clé.py")).write_text(GENUINE, encoding="utf-8")
        on_disk = [p.name for p in folder.iterdir()]
        found = list(iter_source_files(folder, only=only_files({"only": [unicodedata.normalize(named, "clé.py")]})))
        assert [p.name for p in found] == on_disk, disk


def test_a_changed_file_the_walk_never_reaches_fails_the_scan(tmp_path):
    """Whatever the cause (a name form not foreseen), a changed file that is neither read nor knowingly skipped
    must stop the scan, never pass unread. A file under a folder every scan skips is skipped as in a full scan."""
    from qsentinel.collectors.source_code import iter_source_files

    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text(GENUINE)
    assert list(iter_source_files(tmp_path, only=frozenset({PurePosixPath("node_modules/x.js")}))) == []
    with pytest.raises(FileNotFoundError, match="ghost.py"):
        list(iter_source_files(tmp_path, only=frozenset({PurePosixPath("ghost.py")})))
