"""Issue #32: a network location (host:443) is never a file and line in the CBOM, and a file position
(app.py:443) is never an endpoint. The kind is recorded by the collector, not read from the text."""

import json

from test_agent_gaps import cyclonedx_validator

from helpers import TODAY, run, system
from qsentinel import pipeline
from qsentinel.models import LocationKind, Occurrence
from qsentinel.report.cbom import _occurrence

SSL = {"id.resp_h": "10.0.0.5", "id.resp_p": 443, "version": "TLSv12", "cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
       "curve": "secp256r1", "server_name": "api.example.com", "established": True}


def zeek_run(tmp_path, *ssl_rows, ssh=(), x509=()):
    logs = tmp_path / "logs"
    logs.mkdir(parents=True)
    for name, rows in (("ssl.log", ssl_rows), ("ssh.log", ssh), ("x509.log", x509)):
        (logs / name).write_text("".join(json.dumps(r) + "\n" for r in rows))
    return run(tmp_path, [system(targets=[{"collector": "zeek_logs", "target": str(logs)}])], scope_paths=[logs])


def occurrences(out, name):
    """Every CBOM occurrence of the components with this name."""
    bom = json.loads((out / "cbom.json").read_text())
    return [o for c in bom["components"] if c["name"] == name for o in c["evidence"]["occurrences"]]


def test_a_sensor_endpoint_is_a_host_and_port_in_the_cbom_not_a_file_and_line(tmp_path):
    """The bug: api.example.com:443 under a log folder became the file <folder>/api.example.com, line 443.
    A reader of the CBOM would go looking for a file that does not exist and miss the endpoint to fix."""
    _, _, out = zeek_run(tmp_path, SSL, dict(SSL, server_name="-", **{"id.resp_h": "2001:db8::5"}),
                         ssh=[{"id.resp_h": "10.0.0.9", "id.resp_p": 22, "kex_alg": "curve25519-sha256"}])
    ecdh = occurrences(out, "ECDH")
    assert {o["location"] for o in ecdh} == {"tls://api.example.com:443", "tls://[2001:db8::5]:443"}
    ssh = occurrences(out, "X25519")
    assert [o["location"] for o in ssh] == ["ssh://10.0.0.9:22"]
    for o in ecdh + ssh:
        assert "line" not in o and "logs" not in o["location"]
        assert str(tmp_path / "logs") in o["additionalContext"]  # where it was read from is still told
    assert "TLSv1.2" in ecdh[0]["additionalContext"]
    bom = json.loads((out / "cbom.json").read_text())
    assert [e.message for e in cyclonedx_validator().iter_errors(bom)] == []


def test_the_kind_is_recorded_where_it_was_collected_not_guessed_later(tmp_path):
    """Recorded with the observation, so a later reader never has to tell app.py:443 from host:443 by its text."""
    _, _, out = zeek_run(tmp_path, SSL, x509=[{"certificate.subject": "CN=api.example.com",
                                              "certificate.key_type": "rsa", "certificate.key_length": 2048}])
    kinds = {json.loads(line)["location"]: json.loads(line)["location_kind"]
             for line in (out / "observations.jsonl").read_text().splitlines()}
    # An x509 row is placed by its certificate's subject: shown as it is, never as an endpoint.
    assert kinds == {"api.example.com:443": "network", "certificate CN=api.example.com": "other"}
    rsa = occurrences(out, "RSA")
    assert "certificate CN=api.example.com" in {o["location"] for o in rsa}
    assert all("line" not in o for o in rsa)


def test_an_access_log_with_no_host_is_named_by_its_file_not_joined_to_the_folder_as_an_endpoint(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir(parents=True)
    rows = [{"host": "shop.example.com:8443", "ssl_protocol": "TLSv1.2", "ssl_cipher": "ECDHE-RSA-AES128-GCM-SHA256"},
            {"ssl_protocol": "TLSv1.2", "ssl_cipher": "ECDHE-RSA-AES128-GCM-SHA256"}]
    (logs / "access.log").write_text("".join(json.dumps(r) + "\n" for r in rows))
    _, _, out = run(tmp_path, [system(targets=[{"collector": "tls_access_logs", "target": str(logs)}])],
                    scope_paths=[logs])
    found = occurrences(out, "ECDH")
    assert sorted(o["location"] for o in found) == ["access.log", "tls://shop.example.com:8443"]
    assert all("line" not in o for o in found)


def test_a_real_file_position_at_line_443_stays_a_file_and_line(tmp_path):
    """The other way round: a port-like line number in code must not be taken for a port."""
    root = tmp_path / "repo"
    root.mkdir(parents=True)
    (root / "app.py").write_text("x = 1\n" * 442 + 'alg = "ES256"\n')
    _, _, out = run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(root)}])], scope_paths=[root])
    [o] = occurrences(out, "ECDSA")
    assert o["location"] == str(root / "app.py") and o["line"] == 443


def forget_kinds(out):
    """Make a run directory look like one from before the kind was recorded."""
    lines = [json.loads(line) for line in (out / "observations.jsonl").read_text().splitlines()]
    assert all(o.pop("location_kind") for o in lines)
    (out / "observations.jsonl").write_text("".join(json.dumps(o) + "\n" for o in lines))


def test_an_old_run_still_renders_endpoints_without_a_line_and_files_with_one(tmp_path):
    """An old run directory has no recorded kind: the collector that found it says which it is, so re-assessing
    after an upgrade fixes its CBOM, keeps every finding id, and reports nothing as new or resolved."""
    _, _, out = zeek_run(tmp_path / "net", SSL)
    root = tmp_path / "code" / "repo"
    root.mkdir(parents=True)
    (root / "app.py").write_text("x = 1\n" * 442 + 'alg = "ES256"\n')
    _, _, code = run(tmp_path / "code", [system(targets=[{"collector": "source_code", "target": str(root)}])],
                     scope_paths=[root])
    for run_dir in (out, code):
        ids = [a["id"] for a in json.loads((run_dir / "inventory.json").read_text())]
        forget_kinds(run_dir)
        pipeline.assess(run_dir, today=TODAY)
        assert [a["id"] for a in json.loads((run_dir / "inventory.json").read_text())] == ids
        assert json.loads((run_dir / "run.json").read_text())["baseline"]  # compared with the earlier run ...
        assert "## Changes since" not in (run_dir / "report.md").read_text()  # ... and nothing new or resolved
    assert [o["location"] for o in occurrences(out, "ECDH")] == ["tls://api.example.com:443"]
    assert "line" not in occurrences(out, "ECDH")[0]
    [o] = occurrences(code, "ECDSA")
    assert o["location"] == str(root / "app.py") and o["line"] == 443


def test_with_no_kind_and_no_collector_to_ask_only_the_target_is_read_never_the_location():
    """A run by a collector no longer installed: a path target's app.py:443 stays a file and line (as before
    #32), and a location under a host target is shown as it is, with no line."""
    old = dict(evidence="rule:x", location_kind=None)
    assert _occurrence(Occurrence(target="/repo", location="app.py:443", **old), None, {}) == {
        "location": "/repo/app.py", "line": 443, "additionalContext": "rule:x"}
    assert _occurrence(Occurrence(target="api.example.com:443", location="api.example.com:443", **old), "TLSv1.3",
                       {}) == {"location": "api.example.com:443", "additionalContext": "api.example.com:443: rule:x"}


def test_a_network_location_that_is_not_a_host_is_shown_as_it_is():
    """An ALB log names a load balancer when no domain was asked for: not a host, so no URI is made up for it."""
    o = Occurrence(target="/logs", location="app/my-alb/50dc6c495c0c9188", evidence="ECDHE-RSA-AES128-GCM-SHA256",
                   location_kind=LocationKind.NETWORK)
    assert _occurrence(o, "TLSv1.2", {}) == {"location": "app/my-alb/50dc6c495c0c9188",
                                             "additionalContext": "/logs: ECDHE-RSA-AES128-GCM-SHA256"}
