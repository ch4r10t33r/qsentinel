"""Migration order from the system -> library -> protocol -> HSM/vendor graph (issue #9).

The order exists so a client starts with what others wait on and knows, before committing a budget, which
systems cannot finish because something they do not control has no post-quantum path. So the tests check that
prerequisites come first, that a blocker is named on every system it holds up (including through another
system), that work with a known path is not mistaken for a blocker, and that the result is the same whatever
order the evidence arrived in, cycles included.
"""

import itertools
import json

import pytest
from pydantic import ValidationError

from helpers import run, system
from qsentinel.engine.migration import BLOCKED, UNKNOWN, UPGRADE, plan
from qsentinel.manifest import Manifest
from qsentinel.models import Confidence, CryptoAsset, DependencyStatus, Exposure, Package, Review, Usage


def manifest(systems, components=()):
    return Manifest.model_validate({"client_id": "t", "authorized_by": "t", "scope": {},
                                    "systems": systems, "components": list(components)})


def dep(system_name, library, status, version="1.0", non_production=False):
    return DependencyStatus(system=system_name, package=Package(ecosystem="pypi", name=library.lower(), version=version),
                            locations=["requirements.txt:1"], library=library, status=status, action=f"{library} action",
                            non_production=non_production)


def finding(system_name, algorithm="X25519", protocol=None, method="source_code", **extra):
    return CryptoAsset(id=f"{system_name}-{algorithm}-{method}", system=system_name, algorithm=algorithm,
                       usage=Usage.KEY_EXCHANGE, exposure=Exposure.VULNERABLE, confidence=Confidence.HIGH,
                       discovery_methods=[method], locations=["x"], evidence=[], observation_count=1,
                       protocol=protocol, **extra)


def by_system(result):
    return {s["system"]: s for s in result["systems"]}


def test_a_system_comes_after_what_it_waits_on_and_inherits_its_blockers():
    """The ledger holds keys in an HSM with no post-quantum firmware; the app calls the ledger. The ledger must be
    planned first, and the app's owners must see the HSM as their blocker too, with the system it comes through."""
    m = manifest([{"name": "app", "depends_on": ["system:ledger"]}, {"name": "ledger", "depends_on": ["hsm:Luna 7"]}],
                 [{"id": "hsm:Luna 7", "ready": False, "note": "vendor: no ML-DSA firmware planned"}])
    result = plan(m, [], [])
    assert [s["system"] for s in result["systems"]] == ["ledger", "app"]
    app, ledger = by_system(result)["app"], by_system(result)["ledger"]
    assert (ledger["wave"], app["wave"]) == (1, 2)
    assert app["waits_on"] == ["system:ledger"]
    assert ledger["blockers"] == [{"id": "hsm:Luna 7", "state": BLOCKED, "reason": "vendor: no ML-DSA firmware planned",
                                   "via": []}]
    assert app["blockers"] == [{**ledger["blockers"][0], "via": ["system:ledger"]}]


def test_evidence_supplies_library_protocol_key_service_and_vendor_edges():
    m = manifest([{"name": "pay"}, {"name": "portal", "vendor_managed": True, "vendor": "Example Hosting"}])
    deps = [dep("pay", "pycryptodome", "no_support"), dep("pay", "cryptography", "upgrade"),
            dep("pay", "pyopenssl", "post_quantum"), dep("pay", "testlib", "no_support", non_production=True)]
    assets = [finding("pay", protocol="TLS"), finding("pay", "RSA", method="cloudtrail_kms"),
              finding("pay", "P-256", protocol="IKEv2"),
              finding("pay", "P-384", protocol="SSH-2", review=Review.FALSE_POSITIVE, decided_by="Asha")]
    result = by_system(plan(m, deps, assets))
    blockers = {b["id"]: b["state"] for b in result["pay"]["blockers"]}
    assert blockers == {"library:pycryptodome 1.0": BLOCKED, "hsm:AWS KMS": UNKNOWN, "protocol:IKEv2": UNKNOWN}
    # A known upgrade path is work, not a blocker; a post-quantum library is neither.
    assert result["pay"]["upgrades"] == ["library:cryptography 1.0", "protocol:TLS"]
    # Test tooling and a dismissed finding hold nothing up.
    nodes = {n["id"] for n in plan(m, deps, assets)["nodes"]}
    assert "library:testlib 1.0" not in nodes and "protocol:SSH-2" not in nodes
    assert {b["id"] for b in result["portal"]["blockers"]} == {"vendor:Example Hosting"}


def test_a_declaration_clears_or_sets_a_blocker_the_evidence_suggested():
    """The vendor's written roadmap is evidence the scan cannot see; once recorded, the system is no longer
    reported as blocked by it. A protocol known to have a path can still be declared to have none here."""
    m = manifest([{"name": "portal", "vendor_managed": True, "vendor": "Example Hosting"}, {"name": "pay"}],
                 [{"id": "vendor:Example Hosting", "ready": True, "note": "letter 2026-11-02: hybrid TLS in Q2 2027"},
                  {"id": "protocol:TLS", "ready": False, "note": "middleboxes drop large ClientHellos"}])
    result = by_system(plan(m, [], [finding("pay", protocol="TLS")]))
    assert result["portal"]["blockers"] == []
    assert result["pay"]["blockers"][0]["id"] == "protocol:TLS"
    assert result["pay"]["blockers"][0]["reason"] == "middleboxes drop large ClientHellos"


def test_the_order_does_not_depend_on_the_order_the_evidence_was_read_in():
    systems = [{"name": "c", "depends_on": ["system:b"]}, {"name": "b", "depends_on": ["system:a"]}, {"name": "a"},
               {"name": "d", "vendor_managed": True}]
    deps = [dep("a", "pycryptodome", "no_support"), dep("b", "cryptography", "upgrade"), dep("c", "nacl", "unknown")]
    assets = [finding("a", protocol="TLS"), finding("c", protocol="SSH-2"), finding("b", "RSA", method="gcp_audit_logs")]
    results = {json.dumps(plan(manifest(list(s)), list(d), list(a)))
               for s in itertools.permutations(systems) for d in itertools.permutations(deps)
               for a in itertools.permutations(assets)}
    assert len(results) == 1
    assert [s["system"] for s in json.loads(results.pop())["systems"]] == ["a", "d", "b", "c"]


def test_cycles_are_listed_in_the_same_order_whatever_order_the_dependencies_were_declared_in():
    systems = [{"name": "b", "depends_on": ["system:c"]}, {"name": "c", "depends_on": ["system:b"]},
               {"name": "d", "depends_on": ["system:e"]}, {"name": "e", "depends_on": ["system:d"]}]
    results = {json.dumps(plan(manifest([{"name": "a", "depends_on": list(refs)}, *systems]), [], []))
               for refs in itertools.permutations(["system:b", "system:d"])}
    assert len(results) == 1


def test_within_a_wave_systems_nothing_blocks_come_first():
    """They can be finished now; a blocked one can only be started."""
    m = manifest([{"name": "alpha", "vendor_managed": True}, {"name": "zulu"}])
    assert [s["system"] for s in plan(m, [], [])["systems"]] == ["zulu", "alpha"]


def test_a_cycle_is_named_migrated_in_one_wave_and_does_not_hang():
    """Two systems that each wait on the other cannot be ordered; pretending otherwise would put one of them
    first on no grounds. Both go in one wave, the cycle is reported, and what waits on them still comes after."""
    m = manifest([{"name": "b", "depends_on": ["system:a"]}, {"name": "a", "depends_on": ["system:b"]},
                  {"name": "c", "depends_on": ["system:a"]}, {"name": "solo", "depends_on": ["system:solo"]}])
    result = plan(m, [], [])
    assert result["cycles"] == [["system:a", "system:b", "system:a"], ["system:solo", "system:solo"]]
    waves = {s["system"]: s["wave"] for s in result["systems"]}
    assert waves["a"] == waves["b"] == 1 and waves["c"] == 2
    assert by_system(result)["a"]["cycle"] == by_system(result)["b"]["cycle"] == 0
    assert by_system(result)["a"]["waits_on"] == []  # its own cycle is not something it waits on


def test_a_long_chain_of_declared_components_is_handled_without_recursion():
    chain = [{"id": f"library:l{i}", "depends_on": [f"library:l{i + 1}"]} for i in range(5000)]
    m = manifest([{"name": "app", "depends_on": ["library:l0"]}], chain)
    blockers = by_system(plan(m, [], []))["app"]["blockers"]
    assert len(blockers) == 5001  # every link has no recorded status, so each is named


@pytest.mark.parametrize("ref", ["Luna", "hsm:", "database:pg", ":x"])
def test_a_reference_must_name_a_known_kind(ref):
    with pytest.raises(ValidationError):
        manifest([{"name": "app", "depends_on": [ref]}])


def test_a_system_reference_must_name_a_system_in_the_manifest():
    """A misspelt system would otherwise appear in the plan as a system nobody scanned."""
    with pytest.raises(ValidationError, match="system:ledgr"):
        manifest([{"name": "app", "depends_on": ["system:ledgr"]}, {"name": "ledger"}])


def test_the_report_and_run_record_carry_the_order(tmp_path):
    _, _, out = run(tmp_path, [system(depends_on=["hsm:Luna 7"]), system(name="web", depends_on=["system:payments"])],
                    components=[{"id": "hsm:Luna 7", "ready": False, "note": "no ML-DSA firmware"}])
    migration = json.loads((out / "run.json").read_text(encoding="utf-8"))["migration"]
    assert [s["system"] for s in migration["systems"]] == ["payments", "web"]
    report = (out / "report.md").read_text(encoding="utf-8")
    section = report.split("## Migration order", 1)[1].split("\n## ", 1)[0]
    assert "hsm:Luna 7" in section and "no ML-DSA firmware" in section
    assert section.index("payments") < section.index("| 2 | web")


def test_states_are_the_library_statuses_they_come_from():
    """upgrade is a path, not a block: confusing them would report every library with a newer version as a
    blocker, and the report would name nothing useful."""
    m = manifest([{"name": "s"}])
    states = {n["id"]: n["state"] for n in plan(m, [dep("s", "a", "upgrade"), dep("s", "b", "unknown"),
                                                     dep("s", "c", "no_support")], [])["nodes"]}
    assert states == {"system:s": "ready", "library:a 1.0": UPGRADE, "library:b 1.0": UNKNOWN,
                      "library:c 1.0": BLOCKED}
