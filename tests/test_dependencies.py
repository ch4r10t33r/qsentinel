"""Dependencies and runtimes: what a system ships with, what it brings, and what to do about it."""

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from helpers import REPO, TODAY, run, system
from qsentinel import pipeline
from qsentinel.collectors import lockfiles
from qsentinel.engine.scoring import credits
from qsentinel.knowledge import load_libraries
from qsentinel.models import Confidence, Coverage, CryptoAsset, FixRoute, Package, Usage

LIBRARIES_DIGEST = "4170f0d81961a832"  # libraries.yaml without its version lines: bump the version with it


def repo(tmp_path, files: dict[str, str]):
    root = tmp_path / "repo"
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    return root


def dep_run(tmp_path, files, collectors=("dependencies",), **overrides):
    root = repo(tmp_path, files)
    targets = [{"collector": c, "target": str(root)} for c in collectors]
    _, _, out = run(tmp_path, [system(targets=targets, **overrides)], scope_paths=[root])
    return out


def deps(out) -> dict[str, dict]:
    return {d["package"]["name"]: d for d in json.loads((out / "dependencies.json").read_text())["cryptographic"]}


def assets(out) -> list[dict]:
    return json.loads((out / "inventory.json").read_text())


def npm_lock(packages: dict[str, dict], direct: dict[str, str]) -> dict[str, str]:
    lock = {"lockfileVersion": 3, "packages": {"": {"dependencies": direct},
                                              **{f"node_modules/{k}": v for k, v in packages.items()}}}
    return {"package-lock.json": json.dumps(lock, indent=2), "package.json": json.dumps({"dependencies": direct})}


# --- What the report must say about each cryptographic dependency ---

def test_a_crypto_library_is_reported_with_the_line_that_declares_it(tmp_path):
    """The point of the finding is the edit: the engineer needs the file and line to change."""
    out = dep_run(tmp_path, npm_lock({"jsonwebtoken": {"version": "9.0.2"}, "left-pad": {"version": "1.3.0"}},
                                     {"jsonwebtoken": "^9.0.0"}))
    jwt = deps(out)["jsonwebtoken"]
    lock = (tmp_path / "repo" / "package-lock.json").read_text().splitlines()
    line = int(jwt["locations"][0].split(":")[1])
    assert '"node_modules/jsonwebtoken"' in lock[line - 1]
    assert jwt["package"]["direct"] and set(jwt["brings"]) == {"RSA", "ECDSA"}
    assert "left-pad" not in deps(out)  # only cryptographic packages are findings
    section = (out / "report.md").read_text().split("## Cryptographic dependencies")[1].split("\n## ")[0]
    assert f"package-lock.json:{line}" in section


@pytest.mark.parametrize("version,state,advice", [
    ("46.0.0", "upgrade", "Upgrade cryptography to 48.0.0 or later"),
    ("48.0.0", "supported", "offers ML-KEM, ML-DSA"),
])
def test_the_action_depends_on_whether_the_version_in_use_has_post_quantum_algorithms(tmp_path, version, state, advice):
    out = dep_run(tmp_path, {"requirements.txt": f"cryptography=={version}\n"})
    found = deps(out)["cryptography"]
    assert found["status"] == state and advice in found["action"]


@pytest.mark.parametrize("version,state,advice,has_ml_kem", [
    ("v1.3.7", "upgrade", "Upgrade CIRCL to v1.5.0 or later", False),
    ("v1.5.0", "post_quantum", "no change needed", True),
])
def test_a_post_quantum_library_counts_only_from_the_version_that_implements_the_standards(
        tmp_path, version, state, advice, has_ml_kem):
    """CIRCL before v1.4.0 offers only the Kyber draft: calling it post-quantum would hide a needed upgrade."""
    out = dep_run(tmp_path, {"go.mod": f"module x\n\ngo 1.24\n\nrequire github.com/cloudflare/circl {version}\n"})
    found = deps(out)["github.com/cloudflare/circl"]
    assert found["status"] == state and advice in found["action"]
    assert ("ML-KEM" in {a["algorithm"] for a in assets(out)}) is has_ml_kem


def test_unresearched_libraries_are_unknown_never_reported_as_lacking_support(tmp_path):
    """Saying a library has no post-quantum version, without a source, would send a client to replace it needlessly."""
    out = dep_run(tmp_path, {"requirements.txt": "pyopenssl==26.5.1\n"})
    found = deps(out)["pyopenssl"]
    assert found["status"] == "unknown" and "not established" in found["action"]
    assert "replace" not in found["action"], "nor, without a source, to plan its replacement"


def test_a_library_researched_to_have_no_post_quantum_version_is_told_what_to_move_to(tmp_path):
    """Once the source shows no release offers it, upgrading cannot help: the client must replace the library."""
    out = dep_run(tmp_path, {"requirements.txt": "pynacl==1.6.2\n"})
    found = deps(out)["pynacl"]
    assert found["status"] == "no_support" and "replace it with cryptography 48.0.0" in found["action"]


def test_every_claim_that_a_library_lacks_post_quantum_support_cites_a_source():
    """A "replace it" instruction without a source would send a client to rewrite code needlessly."""
    for lib in load_libraries().libraries:
        if lib.pq and lib.pq.none:
            assert lib.sources and lib.verified, lib.name


def test_every_version_claim_in_the_library_knowledge_base_cites_a_source():
    """A version threshold with no source is a guess, and a guess here becomes an upgrade instruction."""
    for lib in load_libraries().libraries:
        if lib.pq and lib.pq.from_:
            assert lib.sources, lib.name


# --- Runtimes ---

@pytest.mark.parametrize("go,algorithm,score_zero", [("1.23", "X25519", False), ("1.24", "X25519MLKEM768", True)])
def test_a_runtime_contributes_its_default_tls_key_exchange(tmp_path, go, algorithm, score_zero):
    """From Go 1.24 every TLS connection uses hybrid ML-KEM by default; before it, classical X25519."""
    out = dep_run(tmp_path, {"go.mod": f"module example.com/x\n\ngo {go}\n"})
    found = {a["algorithm"]: a for a in assets(out)}
    assert algorithm in found and (found[algorithm]["risk_score"] == 0) is score_zero


@pytest.mark.parametrize("node,hybrid", [("22.19.0", False), ("22.20.0", True), ("23.11.0", False), ("24.4.1", False),
                                         ("24.5.0", True), ("26.1.0", True)])
def test_a_tls_default_that_shipped_on_two_release_lines_counts_on_each(tmp_path, node, hybrid):
    """Node 22.20.0 and 24.5.0 both bundle OpenSSL 3.5: calling 22.20 classical would overstate a client's exposure."""
    out = dep_run(tmp_path, {"Dockerfile": f"FROM node:{node}-alpine\nRUN npm ci\n"})
    assert ("X25519MLKEM768" in {a["algorithm"] for a in assets(out)}) is hybrid


def test_a_floating_image_tag_is_told_to_require_the_version_not_to_upgrade(tmp_path):
    """node:24 may already be 24.7 or later; the right instruction is to pin the floor, not to upgrade."""
    out = dep_run(tmp_path, {"Dockerfile": "FROM node:24-alpine\nRUN npm ci\n"})
    action = deps(out)["node"]["action"]
    assert "also allows releases before 24.7.0" in action and "Dockerfile:1" in deps(out)["node"]["locations"]


# --- How much a dependency finding should count ---

def test_a_library_alone_is_a_lead_and_ranks_no_higher_than_medium(tmp_path):
    """Presence is not use: a library that offers RSA may never be called for it."""
    out = dep_run(tmp_path, {"requirements.txt": "pyjwt==2.10.0\n"}, criticality=5, data_classification="confidential")
    ranked = [a["priority"] for a in assets(out) if a["package"]]
    assert ranked and all(p in ("medium", "low") for p in ranked)


def test_direct_use_in_the_systems_own_code_lifts_the_cap_but_a_transitive_dependency_stays_capped(tmp_path):
    code = {"app.js": 'const alg = "RS256";\n'}
    lock = npm_lock({"jsonwebtoken": {"version": "9.0.2"}, "jws": {"version": "4.0.0"},
                     "node-forge": {"version": "1.3.1"}}, {"jsonwebtoken": "^9.0.0"})
    out = dep_run(tmp_path, {**code, **lock}, collectors=("dependencies", "source_code"),
                  criticality=5, data_classification="confidential")
    rsa = {a["package"]["name"]: a for a in assets(out) if a["package"] and a["algorithm"] == "RSA"}
    assert rsa["jsonwebtoken"]["used_in_code"] and rsa["jsonwebtoken"]["priority"] == "high"
    assert not rsa["node-forge"]["used_in_code"] and rsa["node-forge"]["priority"] == "medium"


def test_only_code_in_the_packages_own_language_shows_it_is_used(tmp_path):
    """webhooks.js signing with Ed25519 says nothing about the Python `cryptography` package: crediting it would
    raise the Python finding to high, and a change to the JavaScript would read as a change in the Python."""
    shutil.copytree(REPO, tmp_path / "repo")
    out = dep_run(tmp_path, {}, collectors=("dependencies", "source_code"))
    crypto = {a["algorithm"]: a for a in assets(out) if a["package"] and a["package"]["name"] == "cryptography"}
    assert {a["algorithm"] for a in assets(out) if not a["package"] and a["locations"] == ["webhooks.js:5"]} \
        == {"Ed25519"}, "the sample's JavaScript still uses Ed25519, so this test still means something"
    assert not crypto["Ed25519"]["used_in_code"] and crypto["Ed25519"]["priority"] == "medium"
    assert crypto["RSA"]["used_in_code"] and crypto["RSA"]["priority"] == "high"  # payments.py does use RSA
    report = (out / "report.md").read_text()
    assert "in a language none of them can be called from: payments Ed25519 at webhooks.js:5." in report


def test_python_code_still_shows_a_python_package_is_used(tmp_path):
    """The other half: the same Ed25519 call written in Python does credit the package, and nothing is listed
    as not attributed."""
    code = "from cryptography.hazmat.primitives.asymmetric import ed25519\nk = ed25519.Ed25519PrivateKey.generate()\n"
    out = dep_run(tmp_path, {"requirements.txt": "cryptography==46.0.0\n", "sign.py": code},
                  collectors=("dependencies", "source_code"))
    ed = next(a for a in assets(out) if a["package"] and a["algorithm"] == "Ed25519")
    assert ed["used_in_code"] and ed["priority"] == "high"
    assert "Not attributed to any dependency" not in (out / "report.md").read_text()


def test_code_in_a_language_no_dependency_is_called_from_is_listed_not_attributed(tmp_path):
    """A C file using RSA beside a Python package: neither silently credited to the package nor dropped."""
    code = "#include <openssl/rsa.h>\nRSA *k = RSA_generate_key(2048, RSA_F4, NULL, NULL);\n"
    out = dep_run(tmp_path, {"requirements.txt": "cryptography==46.0.0\n", "native/keys.c": code},
                  collectors=("dependencies", "source_code"))
    rsa = next(a for a in assets(out) if a["package"] and a["algorithm"] == "RSA")
    assert not rsa["used_in_code"] and rsa["priority"] == "medium"
    assert "payments RSA at native/keys.c:2" in (out / "report.md").read_text()


JJWT_POM = ("<project><dependencies>\n<dependency>\n<groupId>io.jsonwebtoken</groupId>\n"
            "<artifactId>jjwt-api</artifactId>\n<version>0.12.6</version>\n</dependency></dependencies></project>\n")


def test_configuration_choosing_the_algorithm_still_shows_the_library_is_used(tmp_path):
    """Spring and .NET set a JWT library's algorithm in configuration, not code. Judging configuration by
    language would drop the jjwt RSA finding from high to medium with nothing said: the reassuring direction."""
    out = dep_run(tmp_path, {"pom.xml": JJWT_POM, "src/main/resources/application.yml": "jwt:\n  algorithm: RS256\n"},
                  collectors=("dependencies", "source_code"))
    rsa = next(a for a in assets(out) if a["package"] and a["algorithm"] == "RSA")
    assert any(a["locations"] == ["src/main/resources/application.yml:2"] for a in assets(out) if not a["package"])
    assert rsa["used_in_code"] and rsa["priority"] == "high"
    assert "Not attributed to any dependency" not in (out / "report.md").read_text()


GRADLE_JJWT = "dependencies {\n    implementation 'io.jsonwebtoken:jjwt-api:0.12.6'\n}\n"


@pytest.mark.parametrize(("files", "package", "algorithm", "location"), [
    ({"requirements.txt": "cryptography==46.0.0\n",
      "keys.ipynb": None},  # filled in below: a notebook
     "cryptography", "RSA", "keys.ipynb:{line} (cell 2, line 2)"),
    ({"requirements.txt": "cryptography==46.0.0\n",
      "fast.pyx": "cimport cython\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"},
     "cryptography", "RSA", "fast.pyx:2"),
    ({"package.json": '{"dependencies": {"jsonwebtoken": "^9.0.0"}}\n',
      "src/Login.vue": '<template>\n  <p>RS256</p>\n</template>\n<script>\nconst opts = { algorithm: "RS256" }\n</script>\n'},
     "jsonwebtoken", "RSA", "src/Login.vue:5"),
    ({"package.json": '{"dependencies": {"jsonwebtoken": "^9.0.0"}}\n',
      "src/Token.svelte": '<script>\n  const opts = { algorithm: "RS256" }\n</script>\n<p>signed</p>\n'},
     "jsonwebtoken", "RSA", "src/Token.svelte:2"),
    ({"pom.xml": JJWT_POM, "Jenkins.groovy": "def g = KeyPairGenerator.getInstance(\"RSA\")\n"},
     "io.jsonwebtoken:jjwt-api", "RSA", "Jenkins.groovy:1"),
    ({"requirements.txt": "cryptography==46.0.0\n",
      "SIGN.PY": "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"},
     "cryptography", "RSA", "SIGN.PY:1"),
])
def test_use_in_each_newly_read_format_is_credited_to_its_own_languages_dependency(tmp_path, files, package,
                                                                                    algorithm, location):
    """Before #59 these files were never read: the dependency stayed capped at medium as unused, and since nothing
    matched, nothing listed it as not attributed either. Now the use is found, at its own line, and lifts the
    dependency of its own language, and only that one."""
    from test_findings import file_line, notebook

    if "keys.ipynb" in files:
        code = "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)"
        files["keys.ipynb"] = notebook(("markdown", [f"Not code: `{code}`\n"]),
                                       ("code", ["from cryptography.hazmat.primitives.asymmetric import rsa\n", code], []))
        location = location.format(line=file_line(files["keys.ipynb"], "\"k = rsa."))
    out = dep_run(tmp_path, files, collectors=("dependencies", "source_code"))
    dependency = next(a for a in assets(out) if a["package"] and a["package"]["name"] == package
                      and a["algorithm"] == algorithm)
    assert dependency["used_in_code"] and dependency["priority"] == "high"
    assert any(a["locations"] == [location] for a in assets(out) if not a["package"] and a["algorithm"] == algorithm)
    assert "Not attributed to any dependency" not in (out / "report.md").read_text()


def test_a_component_using_an_algorithm_beside_a_python_package_is_listed_not_attributed(tmp_path):
    """The language rule from #58 holds for the new formats: a .vue script is JavaScript, so it never lifts a
    Python package; it is listed as not attributed instead of silently counted."""
    out = dep_run(tmp_path, {"requirements.txt": "cryptography==46.0.0\n",
                             "Sign.vue": "<script>\nconst k = generateKeyPairSync('rsa', { modulusLength: 2048 })\n</script>\n"},
                  collectors=("dependencies", "source_code"))
    rsa = next(a for a in assets(out) if a["package"] and a["algorithm"] == "RSA")
    assert not rsa["used_in_code"] and rsa["priority"] == "medium"
    assert "payments RSA at Sign.vue:2" in (out / "report.md").read_text()


def test_test_code_never_shows_a_shipped_dependency_is_used(tmp_path):
    """A test exercising RSA says nothing about what the product ships doing with it."""
    out = dep_run(tmp_path, {"requirements.txt": "cryptography==46.0.0\n",
                             "tests/test_keys.py": "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"},
                  collectors=("dependencies", "source_code"))
    rsa = next(a for a in assets(out) if a["package"] and a["algorithm"] == "RSA" and not a["non_production"])
    assert not rsa["used_in_code"] and rsa["priority"] == "medium"


def _dependency(ecosystem, name):
    return CryptoAsset(id="d", system="s", algorithm="RSA", usage=Usage.UNKNOWN, confidence=Confidence.MEDIUM,
                       discovery_methods=["dependencies"], locations=["x"], evidence=[], observation_count=1,
                       fix_route=FixRoute.DEPENDENCY_UPGRADE,
                       package=Package(ecosystem=ecosystem, name=name, version="1", direct=True))


@pytest.mark.parametrize(("ecosystem", "name", "location", "counts"), [
    ("npm", "jose", "src/a.mjs:1", True), ("npm", "jose", "src/a.cjs:1", True), ("npm", "jose", "a.tsx:1", True),
    ("npm", "jose", "a.py:1", False),
    ("pypi", "cryptography", "a.py:1", True), ("pypi", "cryptography", "web/a.js:3", False),
    ("golang", "golang.org/x/crypto", "main.go:1", True), ("golang", "golang.org/x/crypto", "main.py:1", False),
    ("maven", "io.jsonwebtoken:jjwt-api", "App.kts:1", True), ("maven", "io.jsonwebtoken:jjwt-api", "App.scala:1", True),
    ("maven", "io.jsonwebtoken:jjwt-api", "App.go:1", False),
    ("nuget", "BouncyCastle.Cryptography", "A.cs:1", True), ("cargo", "ring", "a.rs:1", True),
    ("gem", "jwt", "a.rb:1", True), ("composer", "firebase/php-jwt", "a.php:1", True),
    ("runtime", "go", "main.go:1", True), ("runtime", "go", "main.py:1", False),
    ("runtime", "node", "server.mjs:1", True), ("runtime", "python", "app.py:1", True),
    # Read since #59: a component's script is JavaScript or TypeScript, a notebook and Cython are Python, Groovy runs
    # on the JVM. Upper case is the same language.
    ("npm", "jose", "src/Login.vue:8", True), ("npm", "jose", "Token.svelte:2", True), ("npm", "jose", "Login.VUE:8", True),
    ("pypi", "cryptography", "Login.vue:8", False), ("npm", "jose", "keys.ipynb:12 (cell 2, line 1)", False),
    ("pypi", "cryptography", "keys.ipynb:12 (cell 2, line 1)", True), ("pypi", "cryptography", "fast.pyx:3", True),
    ("pypi", "cryptography", "k.pxd:1", True), ("pypi", "cryptography", "App.PY:1", True),
    ("npm", "jose", "App.PY:1", False), ("npm", "jose", "WEB.JS:1", True),
    ("maven", "io.jsonwebtoken:jjwt-api", "Sign.groovy:1", True), ("maven", "io.jsonwebtoken:jjwt-api", "a.gvy:1", True),
    ("pypi", "cryptography", "Sign.groovy:1", False), ("runtime", "java", "Sign.groovy:1", True),
    ("deb", "openssl", "app.py:1", False),  # no language is mapped to an OS package
    # Not source code: counts for every package, as it did before languages were matched.
    ("pypi", "cryptography", "config/app.yaml:4", True), ("maven", "io.jsonwebtoken:jjwt-api", "app.properties:1", True),
    ("deb", "openssl", "nginx.conf:2", True), ("pypi", "cryptography", "example.com:443 (certificate key)", True),
])
def test_which_matches_can_show_a_package_is_used(ecosystem, name, location, counts):
    assert credits(_dependency(ecosystem, name), location) is counts


def test_development_dependencies_are_not_production(tmp_path):
    out = dep_run(tmp_path, {"requirements-dev.txt": "pyjwt==2.10.0\n"})
    assert deps(out)["pyjwt"]["non_production"]
    assert all(a["non_production"] for a in assets(out) if a["package"])


def test_dependencies_of_a_target_scoped_as_a_tests_folder_are_test_dependencies(tmp_path):
    """Issue #113, for manifests: read from a target that is itself repo/tests, a requirements.txt belongs to
    the tests as one at tests/requirements.txt does, the same as source files there."""
    from qsentinel.collectors.dependencies import DependenciesCollector
    for name in ("tests", "service"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "requirements.txt").write_text("pyjwt==2.10.0\n")
    shipped = {name: [o.non_production for o in DependenciesCollector().collect(str(tmp_path / name), {})[0]]
               for name in ("tests", "service")}
    assert shipped == {"tests": [True], "service": [False]}

# --- Supply-chain alerts from Socket ---

SOCKET = "\n".join(json.dumps(a) for a in [
    {"type": "npm", "name": "jsonwebtoken", "version": "8.5.1", "direct": True, "dev": False,
     "manifestFiles": [{"file": "package-lock.json", "start": 12, "end": 14}],
     "alerts": [{"key": "a1", "type": "criticalCVE", "category": "vulnerability", "severity": "critical",
                 "props": {"cveId": "CVE-2022-23529", "ghsaId": "GHSA-27h2-hvpr-p74q"},
                 "fix": {"type": "upgrade", "description": "Upgrade to 9.0.0"}}]},
    {"type": "npm", "name": "left-pad", "version": "1.3.0", "direct": False,
     "manifestFiles": [{"file": "package-lock.json", "start": 40, "end": 42}],
     "alerts": [{"key": "a2", "type": "malware", "category": "supplyChainRisk", "severity": "high", "props": {}},
                {"key": "a3", "type": "deprecated", "category": "maintenance", "severity": "middle", "props": {}}]},
    {"_type": "scores", "value": {}},
])


def socket_run(tmp_path, name="socket.ndjson"):
    root = repo(tmp_path, {name: SOCKET})
    target = [{"collector": "socket_report", "target": str(root / name)}]
    _, _, out = run(tmp_path, [system(targets=target)], scope_paths=[root])
    return out


def cbom_places(out) -> set[tuple[str, int]]:
    """(file, line) of every CBOM occurrence that came from the Socket export."""
    return {(o["location"], o["line"]) for c in json.loads((out / "cbom.json").read_text())["components"]
            for o in c["evidence"]["occurrences"] if "npm jsonwebtoken" in o["additionalContext"]}


def test_socket_alerts_are_highlighted_with_ids_and_the_declaring_line(tmp_path):
    """A known-vulnerable package is a fix today; the report must name the advisory and where to change it."""
    out = socket_run(tmp_path)
    section = (out / "report.md").read_text().split("## Supply-chain alerts")[1].split("\n## ")[0]
    rows = [line for line in section.splitlines() if line.startswith("| critical") or line.startswith("| high")]
    assert "jsonwebtoken (crypto)" in rows[0] and "CVE-2022-23529, GHSA-27h2-hvpr-p74q" in rows[0]
    assert "package-lock.json:12" in rows[0] and "Upgrade to 9.0.0" in rows[0]
    assert "left-pad" in rows[1] and "malware" in rows[1]
    assert "1 lower-severity alert(s)" in section  # Socket's "middle" is medium, kept out of the table


def test_a_socket_package_is_also_assessed_as_a_cryptographic_dependency(tmp_path):
    out = socket_run(tmp_path)
    jwt = deps(out)["jsonwebtoken"]
    assert jwt["package"]["alerts"][0]["ids"] == ["CVE-2022-23529", "GHSA-27h2-hvpr-p74q"]
    # The export names the lockfile beside it; the CBOM must point there, not inside the export file.
    places = [o for c in json.loads((out / "cbom.json").read_text())["components"]
              for o in c["evidence"]["occurrences"] if "npm jsonwebtoken" in o["additionalContext"]]
    assert places and {(o["location"], o["line"]) for o in places} == {
        (str(tmp_path / "repo" / "package-lock.json"), 12)}


@pytest.mark.parametrize("name", ["socket-scan.txt", "socket-export", "scan.json"])
def test_a_socket_export_points_the_cbom_beside_it_whatever_it_is_named(tmp_path, name):
    """Issue #30: the CBOM used to tell a file target from a folder by a .json/.jsonl/.ndjson suffix, so an export
    saved as socket-scan.txt had its lockfile located inside the export ("socket-scan.txt/package-lock.json").
    Whether the target is a file is now recorded when it is collected, so every name gives the right place."""
    assert cbom_places(socket_run(tmp_path, name)) == {(str(tmp_path / "repo" / "package-lock.json"), 12)}


def test_a_run_from_before_the_file_flag_was_recorded_still_places_a_json_export_and_a_folder(tmp_path):
    """coverage.json written before #30 has no target_is_file: the CBOM falls back to the old guess by suffix,
    which was right for an export ending in .ndjson and for a folder target."""
    out = socket_run(tmp_path)
    (out / "coverage.json").write_text(json.dumps([{k: v for k, v in c.items() if k != "target_is_file"}
                                                   for c in json.loads((out / "coverage.json").read_text())]))
    pipeline.assess(out, today=TODAY)
    assert cbom_places(out) == {(str(tmp_path / "repo" / "package-lock.json"), 12)}

    from test_findings import code_run

    _, _, code_out = code_run(tmp_path / "code", {"jwt.py": 'x = 1\nalg = "ES256"\n'})
    coverage = json.loads((code_out / "coverage.json").read_text())
    assert [c["target_is_file"] for c in coverage] == [False]  # recorded for a folder too
    (code_out / "coverage.json").write_text(json.dumps([{k: v for k, v in c.items() if k != "target_is_file"}
                                                        for c in coverage]))
    pipeline.assess(code_out, today=TODAY)
    occurrence = next(c for c in json.loads((code_out / "cbom.json").read_text())["components"]
                      if c["name"] == "ECDSA")["evidence"]["occurrences"][0]
    assert occurrence["location"] == str(tmp_path / "code" / "repo" / "jwt.py") and occurrence["line"] == 2


def test_the_recorded_flag_is_used_over_the_name(tmp_path):
    """A folder named like an export (exports.json/) is a folder: its locations are inside it."""
    from qsentinel.report.cbom import location_root

    assert location_root("/r/exports.json", is_file=False) == "/r/exports.json"
    assert location_root("/r/socket-scan.txt", is_file=True) == "/r"
    assert location_root("/r/socket-scan.txt") == "/r/socket-scan.txt"  # no record: the old guess


def test_a_cbom_location_is_written_as_its_target_is_whatever_platform_assesses_it():
    """Evidence collected on Windows may be assessed on Linux and the reverse. Locations are recorded with /,
    so a Windows target's CBOM location must not come out as C:\\repo/src/a.py, nor a POSIX one gain a \\."""
    from qsentinel.models import LocationKind, Occurrence
    from qsentinel.report.cbom import _occurrence, location_root

    assert location_root("C:\\r\\socket-scan.txt", is_file=True) == "C:\\r"
    assert location_root("C:\\r\\exports.json", is_file=False) == "C:\\r\\exports.json"
    for target, expected in (("C:\\repo", "C:\\repo\\src\\a.py"), ("/repo", "/repo/src/a.py")):
        found = _occurrence(Occurrence(target=target, location="src/a.py:3", evidence="e",
                                       location_kind=LocationKind.FILE), None, {target: False})
        assert (found["location"], found["line"]) == (expected, 3)
    assert Coverage(collector="c", system="s", target="t", ok=True).target_is_file is None


# --- Readers: each format, with the line that declares each package ---

@pytest.mark.parametrize("name,text,expected", [
    ("pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      jose:\n        specifier: ^5\n"
     "        version: 5.9.6\npackages:\n  jose@5.9.6:\n    resolution: {integrity: x}\n",
     ("npm", "jose", "5.9.6", True, 9)),
    ("yarn.lock", '# yarn lockfile v1\n\n"tweetnacl@^1.0.3":\n  version "1.0.3"\n', ("npm", "tweetnacl", "1.0.3", None, 3)),
    ("uv.lock", 'version = 1\n\n[[package]]\nname = "PyJWT"\nversion = "2.10.1"\n', ("pypi", "pyjwt", "2.10.1", None, 4)),
    ("go.mod", "module x\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/crypto v0.31.0 // indirect\n)\n",
     ("golang", "golang.org/x/crypto", "0.31.0", False, 6)),
    ("Cargo.lock", 'version = 3\n\n[[package]]\nname = "ring"\nversion = "0.17.8"\n', ("cargo", "ring", "0.17.8", None, 4)),
    ("Gemfile.lock", "GEM\n  specs:\n    jwt (2.9.3)\n\nDEPENDENCIES\n  jwt\n", ("gem", "jwt", "2.9.3", True, 3)),
    ("composer.lock", json.dumps({"packages": [{"name": "firebase/php-jwt", "version": "v6.10.1"}]}, indent=1),
     ("composer", "firebase/php-jwt", "6.10.1", None, 4)),
    ("pom.xml", "<project><properties><jjwt.version>0.12.6</jjwt.version></properties><dependencies>\n<dependency>"
     "\n<groupId>io.jsonwebtoken</groupId>\n<artifactId>jjwt-api</artifactId>\n<version>${jjwt.version}</version>"
     "\n</dependency></dependencies></project>", ("maven", "io.jsonwebtoken:jjwt-api", "0.12.6", True, 4)),
    ("build.gradle", "dependencies {\n  implementation 'org.bouncycastle:bcprov-jdk18on:1.78'\n}\n",
     ("maven", "org.bouncycastle:bcprov-jdk18on", "1.78", True, 2)),
    ("App.csproj", '<Project>\n  <ItemGroup>\n    <PackageReference Include="BouncyCastle.Cryptography" Version="2.4.0" />\n'
     '  </ItemGroup>\n</Project>\n',
     ("nuget", "BouncyCastle.Cryptography", "2.4.0", True, 3)),
    ("bom.cdx.json", json.dumps({"components": [{"purl": "pkg:pypi/PyNaCl@1.5.0"}]}), ("pypi", "pynacl", "1.5.0", None, 1)),
    (".tool-versions", "nodejs 22.11.0\n", ("runtime", "node", "22.11.0", True, 1)),
])
def test_each_format_yields_the_package_and_its_line(tmp_path, name, text, expected):
    path = tmp_path / name
    path.write_text(text)
    reader = lockfiles.reader_for(path)
    found = [p for p in reader(path, text) if p.name == expected[1]]
    assert found, [p.name for p in reader(path, text)]
    p = found[0]
    assert (p.ecosystem, p.name, p.version, p.direct, int(p.declared_at.rsplit(":", 1)[1])) == expected


BUN_LOCK = """{
  "lockfileVersion": 1,
  "workspaces": {
    "": {"name": "root", "devDependencies": {"vitest": "5.0.0",},},
    "packages/api": {"name": "@x/api", "dependencies": {"jose": "^5",}, "devDependencies": {"node-forge": "1",},},
  },
  "packages": {
    "@x/api": ["@x/api@workspace:packages/api"],

    "jose": ["jose@5.9.6", "", {}, "sha512-a"],

    "node-forge": ["node-forge@1.3.1", "", {}, "sha512-b"],

    "vitest": ["vitest@5.0.0", "", { "dependencies": { "tweetnacl": "^0.14" } }, "sha512-c"],

    "tweetnacl": ["tweetnacl@1.0.3", "", {}, "sha512-d"],

    "vitest/tweetnacl": ["tweetnacl@0.14.5", "", {}, "sha512-e"],
  }
}
"""


def test_bun_lock_lists_every_package_and_marks_dev_only_ones():
    """A Bun monorepo's packages are only in its root bun.lock; without it a crypto library pulled in
    transitively goes unseen. What only test tooling pulls in must not count against production."""
    path = Path("bun.lock")
    found = {(p.name, p.version): p for p in lockfiles.bun_lock(path, BUN_LOCK)}
    assert set(found) == {("jose", "5.9.6"), ("node-forge", "1.3.1"), ("vitest", "5.0.0"),
                          ("tweetnacl", "1.0.3"), ("tweetnacl", "0.14.5")}
    jose = found["jose", "5.9.6"]
    assert (jose.direct, jose.dev, jose.declared_at) == (True, False, "bun.lock:10")
    assert found["node-forge", "1.3.1"].dev  # a dev dependency of a workspace
    nested = found["tweetnacl", "0.14.5"]  # the copy vitest resolves to, so dev; not direct
    assert (nested.dev, nested.direct) == (True, False)
    assert found["tweetnacl", "1.0.3"].dev  # hoisted but nothing at runtime reaches it
    assert lockfiles.reader_for(Path("x/bun.lock")) is lockfiles.bun_lock


MONOREPO = """{
  "lockfileVersion": 1,
  "workspaces": {
    "": {"name": "root", "devDependencies": {"vitest": "5.0.0",},},
    "packages/api": {"name": "@x/api", "dependencies": {"@x/core": "workspace:*", "jose": "^5",},},
    "packages/core": {"name": "@x/core", "dependencies": {"tweetnacl": "1.0.3",},},
    "packages/web": {"name": "@x/web", "dependencies": {"node-forge": "1",},},
  },
  "packages": {
    "@x/api": ["@x/api@workspace:packages/api"],
    "@x/core": ["@x/core@workspace:packages/core"],
    "@x/web": ["@x/web@workspace:packages/web"],
    "jose": ["jose@5.9.6", "", {}, "sha512-a"],
    "node-forge": ["node-forge@1.3.1", "", {}, "sha512-b"],
    "tweetnacl": ["tweetnacl@1.0.3", "", {}, "sha512-d"],
    "vitest": ["vitest@5.0.0", "", {}, "sha512-c"],
  }
}
"""


def collect_dependencies(target: Path, **options) -> tuple[dict[str, str], list[str]]:
    from qsentinel.collectors.dependencies import DependenciesCollector
    observations, limitations = DependenciesCollector().collect(str(target), options)
    return {o.package.name: o.location for o in observations if o.package}, limitations


def test_a_workspace_of_a_bun_monorepo_gets_its_own_dependencies_from_the_root_lockfile(tmp_path):
    """Each package of a monorepo is often its own system, but only the root has a lockfile. A
    workspace must see exactly what it ships: its own packages and those of workspaces it depends
    on, at the locked versions, and not its siblings' packages."""
    root = repo(tmp_path, {"bun.lock": MONOREPO, ".git/HEAD": "ref: refs/heads/main\n",
                           "packages/api/package.json": '{"dependencies": {"jose": "^5.0.0"}}'})
    found, limitations = collect_dependencies(root / "packages/api")
    assert found == {"jose": "../../bun.lock:13", "tweetnacl": "../../bun.lock:15"}  # not the ^5.0.0 range
    assert any("monorepo lockfile ../../bun.lock" in note for note in limitations)
    assert not any("No lockfile" in note for note in limitations)

    found, _ = collect_dependencies(root, exclude=["packages/web"])
    assert "node-forge" not in found and {"jose", "tweetnacl", "vitest"} <= set(found)


def test_a_folder_outside_any_bun_workspace_does_not_borrow_the_lockfile(tmp_path):
    root = repo(tmp_path, {"bun.lock": MONOREPO, ".git/HEAD": "", "tools/package.json": "{}"})
    found, _ = collect_dependencies(root / "tools")
    assert found == {}


@pytest.mark.skipif(shutil.which("bun") is None, reason="needs Bun to print the binary lockfile")
def test_the_binary_bun_lockb_is_read(tmp_path):
    """Repositories on Bun before 1.2 only have the binary lockfile; skipping it hides every package."""
    (tmp_path / "bun.lockb").write_bytes((Path(__file__).parent / "data/bun.lockb").read_bytes())
    (tmp_path / "package.json").write_text('{"dependencies": {"jose": "5.9.6"}, "devDependencies": {"tweetnacl": "1"}}')
    found = {p.name: p for p in lockfiles.bun_lockb(tmp_path / "bun.lockb", "")}
    assert (found["jose"].version, found["jose"].direct, found["jose"].declared_at) == ("5.9.6", True, "bun.lockb")
    assert found["tweetnacl"].version == "1.0.3"


def test_without_bun_the_binary_lockfile_is_reported_with_what_to_do(tmp_path, monkeypatch):
    monkeypatch.setattr(lockfiles.shutil, "which", lambda _: None)
    (tmp_path / "bun.lockb").write_bytes(b"#!/usr/bin/env bun\nbun-lockfile-format-v0\n")
    found, limitations = collect_dependencies(tmp_path)
    assert found == {}
    assert any("bun.lockb (binary Bun lockfile and no `bun` on PATH" in note and "--save-text-lockfile" in note
               for note in limitations)


def test_a_malformed_file_is_reported_and_does_not_hide_the_others(tmp_path):
    out = dep_run(tmp_path, {"package-lock.json": "{not json", "requirements.txt": "pyjwt==2.10.0\n"})
    assert "pyjwt" in deps(out)
    assert "Could not read: package-lock.json" in (out / "report.md").read_text()


def test_a_dependency_finding_names_the_library_not_the_lockfile_as_signer(tmp_path):
    """#116: requirements.txt:1 declares the cryptography package; it signs nothing. The risk sentence the
    principal risks, SARIF and inventory.json carry must say the library provides the algorithm, so a reader
    does not go looking for signing code in a lockfile."""
    code = "from cryptography.hazmat.primitives.asymmetric import ed25519\nk = ed25519.Ed25519PrivateKey.generate()\n"
    out = dep_run(tmp_path, {"requirements.txt": "cryptography==46.0.0\n", "sign.py": code},
                  collectors=("dependencies", "source_code"), evidence_years=10)
    ed = next(a for a in assets(out) if a["package"] and a["algorithm"] == "Ed25519")
    gain = ed["attacker_gain"]
    assert ed["evidence_exposed"] and ed["priority"] == "high"
    assert gain.startswith("The cryptography library declared at requirements.txt:1 provides Ed25519 signing.")
    assert "signed at requirements.txt" not in gain and "requirements.txt:1 accepts" not in gain
    assert "10 years" in gain  # still says why it is urgent
    report = (out / "report.md").read_text()
    risks = report.split("## Principal risks")[1].split("\n## ")[0]
    assert "The cryptography library declared at requirements.txt:1 provides Ed25519 signing" in risks
    # The code that does sign is still described where it signs.
    own = next(a for a in assets(out) if not a["package"] and a["algorithm"] == "Ed25519")
    assert "signed at sign.py:2" in own["attacker_gain"]


@pytest.mark.parametrize(("usage", "says"), [
    (Usage.KEY_EXCHANGE, "provides X25519 for key exchange. Wherever the code uses it"),
    (Usage.SIGNATURE, "provides X25519 signing. Once X25519 can be forged, an attacker can produce signatures "
                      "that code relying on it accepts"),
    (Usage.UNKNOWN, "provides X25519; what the code uses it to protect is not known"),
])
def test_every_kind_of_dependency_finding_names_the_library(usage, says):
    """No branch of the sentence may put a lockfile line where code belongs."""
    from qsentinel.engine.impact import attacker_gain
    a = CryptoAsset(id="x", system="s", algorithm="X25519", usage=usage, locations=["uv.lock:9"],
                    package=Package(ecosystem="pypi", name="cryptography", version="46.0.0"),
                    discovery_methods=["dependencies"], confidence=Confidence.MEDIUM,
                    evidence=[], observation_count=1)
    gain = attacker_gain(a, 5)
    assert gain.startswith(f"The cryptography library declared at uv.lock:9 {says}")
    assert "at uv.lock:9 once" not in gain and "uv.lock:9 accepts" not in gain


def test_the_summary_counts_dependency_findings_apart_from_the_at_risk_now_column(tmp_path):
    """#114: the dependencies table has no At risk now column, so a dependency finding counted in the summary's
    own-code figure would make the summary disagree with the table the reader checks it against."""
    kx = "from cryptography.hazmat.primitives.asymmetric import x25519\nx25519.X25519PrivateKey.generate()\n"
    sign = "from cryptography.hazmat.primitives.asymmetric import ed25519\ned25519.Ed25519PrivateKey.generate()\n"
    out = dep_run(tmp_path, {"requirements.txt": "cryptography==46.0.0\n", "kx.py": kx, "sign.py": sign},
                  collectors=("dependencies", "source_code"), confidentiality_years=20, evidence_years=10)
    found = assets(out)
    own_hndl = [a for a in found if a["hndl_exposed"] and not a["package"]]
    own_evidence = [a for a in found if a["evidence_exposed"] and not a["package"]]
    dep_hndl = [a for a in found if a["hndl_exposed"] and a["package"]]
    dep_evidence = [a for a in found if a["evidence_exposed"] and a["package"]]
    assert len(own_hndl) == len(own_evidence) == 1 and dep_hndl and dep_evidence  # every kind is present
    summary = (out / "report.md").read_text().split("## Executive summary\n\n")[1].split("\n\n")[0]
    assert "In the systems' own code, 1 of those protects data" in summary and "1 finding signs records" in summary
    assert (f"{len(dep_hndl) + len(dep_evidence)} more findings from dependencies (libraries, runtimes and images) "
            f"are at risk where the code uses them ({len(dep_hndl)} for long-lived confidential data and "
            f"{len(dep_evidence)} for records kept as evidence)") in summary



@pytest.mark.parametrize(("ecosystem", "name", "where", "says"), [
    ("runtime", "java", "Dockerfile:1", "The Java base image declared at Dockerfile:1 ships RSA signing."),
    ("runtime", "java", "build/app.Dockerfile:3", "The Java base image declared at build/app.Dockerfile:3 ships"),
    ("runtime", "go", "go.mod:3", "The Go runtime declared at go.mod:3 ships RSA signing."),
    ("runtime", "openssl", ".tool-versions:2", "The OpenSSL runtime declared at .tool-versions:2 ships"),
    ("maven", "org.bouncycastle:bcprov-jdk18on", "pom.xml:40",
     "The org.bouncycastle:bcprov-jdk18on library declared at pom.xml:40 provides RSA signing."),
    ("npm", "@noble/curves", "package-lock.json:88",
     "The @noble/curves library declared at package-lock.json:88 provides RSA signing."),
    ("deb", "debian/openssl", "sbom.cdx.json:12",
     "The debian/openssl operating-system package declared at sbom.cdx.json:12 provides RSA signing."),
])
def test_a_runtime_image_or_package_is_named_as_what_it_is(ecosystem, name, where, says):
    """#116 review: a runtime or base image is not a library, and none of them signs anything itself."""
    from qsentinel.engine.impact import attacker_gain
    a = CryptoAsset(id="x", system="s", algorithm="RSA", usage=Usage.SIGNATURE, locations=[where],
                    package=Package(ecosystem=ecosystem, name=name, version="1"), discovery_methods=["dependencies"],
                    confidence=Confidence.MEDIUM, evidence=[], observation_count=1)
    gain = attacker_gain(a, 5)
    assert gain.startswith(says)
    assert f"signed at {where}" not in gain and f"{where} accepts" not in gain
    assert ("library" in gain) is (ecosystem not in ("runtime", "deb"))


def test_a_base_image_finding_in_a_real_run_is_named_as_an_image(tmp_path):
    """End to end: a Java base image brings the JDK's RSA; the sentence must not call the Dockerfile a signer."""
    out = dep_run(tmp_path, {"Dockerfile": "FROM eclipse-temurin:17-jre\n"})
    gains = [a["attacker_gain"] for a in assets(out) if a["package"] and a["attacker_gain"]]
    assert gains and all(g.startswith("The Java base image declared at Dockerfile:1 ships") for g in gains)


# --- Java crypto artifacts beyond bcprov (#129) ---

KAFKA_GRADLE = """dependencies {
  implementation 'org.bouncycastle:bcpkix-jdk18on:1.86'
  implementation 'org.bouncycastle:bctls-jdk18on:1.86.2'
  implementation 'org.conscrypt:conscrypt-openjdk-uber:2.8.0'
  implementation 'org.bitbucket.b_c:jose4j:0.9.6'
}
"""


def test_kafkas_bouncy_castle_and_tls_providers_get_a_dependency_row(tmp_path):
    """Since #117 the Gradle reader finds Kafka's bcpkix and bctls, but only bcprov was in libraries.yaml, so
    the dependency table left out the jar that decides Kafka's TLS key exchange when BCJSSE is installed."""
    found = deps(dep_run(tmp_path, {"build.gradle": KAFKA_GRADLE}))
    assert {n: found[n]["library"] for n in found} == {
        "org.bouncycastle:bcpkix-jdk18on": "Bouncy Castle PKIX (Java)",
        "org.bouncycastle:bctls-jdk18on": "Bouncy Castle TLS (Java)",
        "org.conscrypt:conscrypt-openjdk-uber": "Conscrypt",
        "org.bitbucket.b_c:jose4j": "jose4j"}
    assert found["org.bouncycastle:bcpkix-jdk18on"]["status"] == "supported"
    assert found["org.bouncycastle:bcpkix-jdk18on"]["action"] == \
        "This version offers ML-KEM, ML-DSA; adopt them where it is used.", "only what the release notes name"
    assert found["org.bouncycastle:bctls-jdk18on"]["status"] == "upgrade", "1.86.2 does not prefer the hybrid"
    assert found["org.conscrypt:conscrypt-openjdk-uber"]["action"].endswith("uses hybrid key exchange in TLS by default.")
    assert found["org.bitbucket.b_c:jose4j"]["status"] == "unknown", "unresearched is unknown, never 'no support'"
    assert found["org.bitbucket.b_c:jose4j"]["action"] == \
        "Post-quantum support in jose4j not established; check with its vendor or project.", "no replacement advice"


@pytest.mark.parametrize("version,state,expected", [
    ("1.80", "upgrade", "Upgrade Bouncy Castle TLS (Java) to 1.81 or later for X25519MLKEM768"),
    ("1.86.2", "upgrade",
     "its TLS lists the hybrid first by default only from 1.87: upgrade Bouncy Castle TLS (Java) to 1.87"),
    ("1.87", "supported", "uses hybrid key exchange in TLS by default"),
])
def test_bctls_advice_follows_the_java_tls_recipe(tmp_path, version, state, expected):
    """#115's Java recipe tells a client on JDK 17 or 21 to register Bouncy Castle 1.87's BCJSSE, the first that
    lists X25519MLKEM768 first by default. 1.81 to 1.86 can negotiate the hybrid but do not prefer it, so calling
    them done would leave a client's TLS classical."""
    gradle = f"dependencies {{\n  implementation 'org.bouncycastle:bctls-jdk18on:{version}'\n}}\n"
    found = deps(dep_run(tmp_path, {"build.gradle": gradle}))["org.bouncycastle:bctls-jdk18on"]
    assert expected in found["action"] and found["status"] == state, "the row and its advice agree"


@pytest.mark.parametrize("crate,state,expected", [
    ("0.23.21", "upgrade", "Upgrade rustls to 0.23.22 or later"),
    ("0.23.25", "upgrade", "lists the hybrid first by default only from 0.23.27: upgrade rustls to 0.23.27"),
    ("0.23.27", "supported", "uses hybrid key exchange in TLS by default"),
])
def test_a_tls_library_that_offers_the_hybrid_at_low_priority_is_told_to_upgrade(tmp_path, crate, state, expected):
    """rustls 0.23.22 offers X25519MLKEM768 at a low priority and 0.23.27 prefers it (release notes): between them
    a handshake with a classical-preferring peer stays classical, so calling the row supported overstates it."""
    lock = f'version = 3\n\n[[package]]\nname = "rustls"\nversion = "{crate}"\n'
    found = deps(dep_run(tmp_path, {"Cargo.lock": lock}))["rustls"]
    assert expected in found["action"] and found["status"] == state


def test_a_jdk15on_artifact_is_told_to_move_to_jdk18on(tmp_path):
    """The -jdk15on jars end at 1.70 on Maven Central: "upgrade to 1.81" alone names a release that does not exist."""
    gradle = "dependencies {\n  implementation 'org.bouncycastle:bctls-jdk15on:1.70'\n}\n"
    action = deps(dep_run(tmp_path, {"build.gradle": gradle}))["org.bouncycastle:bctls-jdk15on"]["action"]
    assert action.endswith("org.bouncycastle:bctls-jdk15on has no release that new: switch to "
                           "org.bouncycastle:bctls-jdk18on."), action


@pytest.mark.parametrize("package,version,state", [
    ("org.bouncycastle:bcutil-jdk18on", "1.70", "unknown"),  # brings no algorithm: no upgrade advice of its own
    ("org.bouncycastle:bcmail-jdk18on", "1.80", "unknown"),  # the notes name no S/MIME post-quantum change
    ("org.bouncycastle:bcprov-lts8on", "2.73.14", "unknown"),  # 2.73 is not later than 1.79 in any sense that counts
    ("io.jsonwebtoken:jjwt-jackson", "0.13.0", "no_support"),  # same as jjwt-api: one row per library
    ("io.jsonwebtoken:jjwt-api", "0.13.0", "no_support"),
    ("com.nimbusds:nimbus-jose-jwt", "10.11.1", "unknown"),  # ML-DSA is in its changelog for 11.0: never "replace"
])
def test_advice_claims_no_more_than_the_sources_show(tmp_path, package, version, state):
    gradle = f"dependencies {{\n  implementation '{package}:{version}'\n}}\n"
    assert deps(dep_run(tmp_path, {"build.gradle": gradle}))[package]["status"] == state


def test_no_package_is_listed_under_two_libraries():
    """The lookup keeps the last row for a package, so a second row silently overrides the first's advice."""
    seen: dict[tuple[str, str], str] = {}
    clashes = []
    for lib in load_libraries().libraries:
        for package in lib.packages:
            key = (lib.ecosystem, package.lower())
            if key in seen:
                clashes.append(f"{package}: {seen[key]} and {lib.name}")
            seen[key] = lib.name
    assert clashes == []


def test_every_bouncy_castle_jar_variant_is_known():
    libraries = load_libraries()
    for jar in ("bcprov", "bcpkix", "bctls", "bcutil", "bcpg"):
        for jdk in ("jdk18on", "jdk15to18", "jdk15on", "jdk14", "lts8on"):
            assert libraries.lookup("maven", f"org.bouncycastle:{jar}-{jdk}"), (jar, jdk)
    for name in ("bcjmail-jdk18on", "bc-fips", "bctls-fips", "bcpkix-fips", "bcpg-fips", "bcutil-fips"):
        assert libraries.lookup("maven", f"org.bouncycastle:{name}"), name


def test_the_library_knowledge_base_version_changes_with_its_content():
    """run.json records libraries_version: a content change without a new version would pass off different
    dependency advice as the same. Bump both together (as KB_DIGEST does for algorithms.yaml)."""
    text = (Path(lockfiles.__file__).parent.parent / "knowledge" / "libraries.yaml").read_text(encoding="utf-8")
    body = "\n".join(line for line in text.splitlines() if not line.startswith(("version:", "as_of:")))
    assert (load_libraries().version, hashlib.sha256(body.encode()).hexdigest()[:16]) == ("lib-2026.12.13", LIBRARIES_DIGEST)


def test_the_report_and_dashboard_name_the_library_advice_version(tmp_path):
    """libraries.yaml is not covered by signed knowledge-base releases: a reader must see which copy gave the
    dependency advice, apart from the knowledge base's version, or the two pass for one."""
    from qsentinel.report import dashboard

    out = dep_run(tmp_path, {"build.gradle": KAFKA_GRADLE})
    version = load_libraries().version
    header = next(line for line in (out / "report.md").read_text(encoding="utf-8").splitlines() if line.startswith("Generated "))
    assert f" · library advice {version} · " in header and version.startswith("lib-")
    assert f"library advice {version}." in dashboard.render(out)
