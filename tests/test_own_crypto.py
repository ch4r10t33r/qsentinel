"""qsentinel's own cryptography must not be what it tells clients to migrate away from.

Evidence crosses the network to the intake. A session recorded today must not be decryptable once a
quantum computer exists, so the intake agrees only hybrid ML-KEM key exchange over TLS 1.3, and says so
loudly when an operator chooses otherwise. Bundles are signed with HMAC-SHA256, which keeps its strength
against a quantum computer only with a 256-bit key. Finding ids are SHA-1, which is fine for an id but
must be marked as such (FIPS builds refuse SHA-1 otherwise), and must never change: reviewer rulings key
on them."""

import hashlib
import inspect
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import urllib.error
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from helpers import TODAY, FakeLLM, run, system
from qsentinel import bundle, cli, history, intake, pipeline
from qsentinel.agents import AgentLog
from qsentinel.agents.intel_analyst import propose_updates
from qsentinel.agents.planner import propose_targets
from qsentinel.collectors import tls_probe
from qsentinel.collectors.semgrep import SemgrepCode
from qsentinel.collectors.source_code import NOT_FOR_SECURITY, SourceCodeCollector
from qsentinel.engine.inventory import build_inventory
from qsentinel.knowledge import load_kb
from qsentinel.manifest import Manifest
from qsentinel.models import IntelItem, Observation, Usage

PQ = pytest.mark.skipif(ssl.OPENSSL_VERSION_INFO < (3, 5),
                        reason=f"{ssl.OPENSSL_VERSION} has no ML-KEM; the intake refuses to serve TLS on it")
KEY = "key-for-test-0123456789abcdefghijk"
SHORT = "key-for-test"  # what any non-empty string used to be enough for


def _certificate(tmp_path: Path, key, algorithm) -> tuple[Path, Path]:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .sign(key, algorithm))
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                         serialization.NoEncryption()))
    return tmp_path / "cert.pem", tmp_path / "key.pem"


def ecdsa_cert(tmp_path: Path) -> tuple[Path, Path]:
    return _certificate(tmp_path / "ecdsa", ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())


def mldsa_cert(tmp_path: Path) -> tuple[Path, Path]:
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        pytest.skip("this cryptography release cannot make ML-DSA keys")
    return _certificate(tmp_path / "mldsa", mldsa.MLDSA65PrivateKey.generate(), None)


# --- The intake, run as an operator runs it ---

def _environment(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "OPENSSL_CONF"}
    return env | extra


def _openssl_conf(tmp_path: Path, name: str, groups: str) -> Path:
    path = tmp_path / name
    path.write_text("openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = defaults\n"
                    f"[defaults]\nGroups = {groups}\n")
    return path


def _intake_command(tmp_path: Path, cert: Path, key: Path, *flags: str) -> list[str]:
    """Started as the console script starts it: the working directory is not on sys.path (-P)."""
    keys = tmp_path / "keys.yaml"
    keys.write_text(yaml.safe_dump({"test": KEY}))
    return [sys.executable, "-P", "-m", "qsentinel", "intake", "--root", str(tmp_path / "root"), "--keys", str(keys),
            "--port", "0", "--cert", str(cert), "--key", str(key), *flags]


def _refused(tmp_path: Path, cert: Path, key: Path, *flags: str, env: dict[str, str]) -> str:
    """Run an intake that must refuse to start; return its error."""
    done = subprocess.run(_intake_command(tmp_path, cert, key, *flags), env=env, capture_output=True, text=True,
                          timeout=30)
    assert done.returncode != 0 and "intake listening" not in done.stdout, done.stdout + done.stderr
    return done.stderr


class Intake:
    """`qsentinel intake` in its own process, as the CLI starts it, so the restart under the bundled
    OpenSSL configuration is part of what is tested."""

    def __init__(self, tmp_path: Path, cert: Path, key: Path, *flags: str, env: dict[str, str] | None = None,
                 cwd: Path | None = None):
        self.process = subprocess.Popen(
            _intake_command(tmp_path, cert, key, *flags),
            env=env or _environment(), cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        line = self.process.stdout.readline()  # type: ignore[union-attr]
        found = re.search(r"https://127\.0\.0\.1:(\d+)/", line)
        if not found:
            self.process.kill()
            raise AssertionError(f"the intake did not start: {line}{self.process.communicate()[1]}")
        self.port = int(found[1])

    def stop(self) -> str:
        """Stop it and return what it logged."""
        self.process.terminate()
        return self.process.communicate(timeout=10)[1]


@pytest.fixture
def started():
    running: list[Intake] = []
    yield running
    for one in running:
        if one.process.poll() is None:
            one.stop()


def _client(port: int, env: dict[str, str]) -> subprocess.CompletedProcess:
    """A TLS client in its own process, so its own OPENSSL_CONF decides which groups it offers."""
    code = ("import socket, ssl; c = ssl.create_default_context(); c.check_hostname = False; "
            "c.verify_mode = ssl.CERT_NONE; "
            f"s = c.wrap_socket(socket.create_connection(('127.0.0.1', {port}), timeout=5)); print(s.version())")
    return subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=30)


@PQ
def test_a_client_offering_only_classical_key_exchange_is_refused(tmp_path, started):
    started.append(server := Intake(tmp_path, *mldsa_cert(tmp_path)))
    classical = _client(server.port, _environment(OPENSSL_CONF=str(_openssl_conf(tmp_path, "c.cnf", "X25519"))))
    assert classical.returncode != 0 and "HANDSHAKE_FAILURE" in classical.stderr.upper()
    assert tls_probe.probe("127.0.0.1", server.port, tls_probe.CLASSICAL).alert is not None


@PQ
def test_a_hybrid_client_is_served_and_x25519mlkem768_is_the_intakes_first_choice(tmp_path, started):
    started.append(server := Intake(tmp_path, *mldsa_cert(tmp_path)))
    hybrid = _client(server.port, _environment())  # Python's defaults on OpenSSL 3.5 offer X25519MLKEM768 first
    assert hybrid.returncode == 0 and hybrid.stdout.strip() == "TLSv1.3", hybrid.stderr
    chosen = tls_probe.probe("127.0.0.1", server.port, tls_probe.POST_QUANTUM + tls_probe.CLASSICAL)
    assert chosen.group == "X25519MLKEM768"
    log = server.stop()
    assert "certificate key ML-DSA-65" in log and "a classical-only handshake was refused" in log
    assert "WARNING" not in log


@PQ
def test_the_collector_reports_the_intakes_hybrid_key_exchange_and_ml_dsa_certificate(tmp_path, started):
    """qsentinel, pointed at its own intake, finds nothing a quantum computer breaks."""
    started.append(server := Intake(tmp_path, *mldsa_cert(tmp_path)))
    target = f"127.0.0.1:{server.port}"
    assets, coverage, _ = run(tmp_path / "scan", [system(targets=[{"collector": "tls_endpoint", "target": target}])],
                              scope_paths=(), scope={"hosts": ["127.0.0.1"]})
    assert coverage[0].ok
    observed = [json.loads(line) for line in (tmp_path / "scan" / "out" / "observations.jsonl").open()]
    by_place = {o["location"].removeprefix(f"{target} ("): o["algorithm_raw"] for o in observed}
    assert by_place["key exchange, server's first choice)"] == "X25519MLKEM768"
    assert by_place["certificate key)"] == "ML-DSA-65"
    assert "key exchange, clients without post-quantum support)" not in by_place  # no classical fallback
    assert {a["exposure"] for a in assets.values()} <= {"post_quantum", "resistant"}


@PQ
def test_an_operators_own_hybrid_only_openssl_conf_is_used(tmp_path, started):
    own = _openssl_conf(tmp_path, "own.cnf", "SecP384r1MLKEM1024:X25519MLKEM768")
    started.append(server := Intake(tmp_path, *mldsa_cert(tmp_path), env=_environment(OPENSSL_CONF=str(own))))
    assert tls_probe.probe("127.0.0.1", server.port, tls_probe.POST_QUANTUM).group == "SecP384r1MLKEM1024"  # theirs
    assert tls_probe.probe("127.0.0.1", server.port, tls_probe.CLASSICAL).alert is not None
    log = server.stop()
    assert "groups are your responsibility" in log and "WARNING" not in log


@PQ
@pytest.mark.parametrize("setting", ["weakening", "missing"])
def test_an_openssl_conf_that_weakens_or_is_missing_is_not_a_second_escape_hatch(tmp_path, setting):
    """A base image, a FIPS setup or a typo can set OPENSSL_CONF: only --allow-classical-tls may downgrade."""
    conf = _openssl_conf(tmp_path, "own.cnf", "X25519:X25519MLKEM768") if setting == "weakening" \
        else tmp_path / "no-such.cnf"
    cert, key = mldsa_cert(tmp_path)
    error = _refused(tmp_path, cert, key, env=_environment(OPENSSL_CONF=str(conf)))
    assert f"OPENSSL_CONF={conf}" in error and "--allow-classical-tls" in error
    assert ("accept a classical key exchange" if setting == "weakening" else "cannot be read") in error


@PQ
def test_an_empty_openssl_conf_is_treated_as_unset(tmp_path, started):
    started.append(server := Intake(tmp_path, *mldsa_cert(tmp_path), env=_environment(OPENSSL_CONF="")))
    assert tls_probe.probe("127.0.0.1", server.port, tls_probe.CLASSICAL).alert is not None
    assert "hybrid post-quantum key exchange only" in server.stop()


@PQ
def test_the_restart_does_not_import_modules_planted_in_the_working_directory(tmp_path, started):
    """`python -m` puts the working directory on sys.path; in the image that is /work, which the
    unprivileged user can write. The intake imports yaml, so a yaml.py there would run as the intake."""
    planted = tmp_path / "work"
    planted.mkdir()
    (planted / "yaml.py").write_text("raise SystemExit('a planted module was imported')\n")
    cert, key = mldsa_cert(tmp_path)
    started.append(server := Intake(tmp_path, cert, key, cwd=planted))
    log = server.stop()
    assert "planted" not in log and "hybrid post-quantum key exchange only" in log


def test_allow_classical_tls_serves_classical_clients_and_warns_on_every_start(tmp_path, started):
    cert, key = ecdsa_cert(tmp_path)
    for _ in range(2):
        started.append(server := Intake(tmp_path, cert, key, "--allow-classical-tls"))
        classical = _client(server.port, _environment(OPENSSL_CONF=str(_openssl_conf(tmp_path, "c.cnf", "X25519"))))
        assert classical.returncode == 0, classical.stderr
        log = server.stop()
        assert "WARNING: --allow-classical-tls" in log
        assert "not ML-DSA" in log and "openssl req -x509 -newkey mldsa65" in log  # and how to fix the certificate


# --- The intake's TLS settings, in process ---

def _serve(tmp_path, cert, key, **kw):
    httpd = intake.make_server(tmp_path / "root", {"test": KEY}, "127.0.0.1", 0, cert, key, **kw)
    threading.Thread(target=httpd.serve_forever, args=(0.05,), daemon=True).start()
    return httpd


def test_tls_1_2_is_refused(tmp_path):
    """Set in code as well as in the OpenSSL configuration, which an operator may replace."""
    cert, key = ecdsa_cert(tmp_path)
    httpd = _serve(tmp_path, cert, key, allow_classical=True)
    client = ssl.create_default_context(cafile=cert)
    try:
        client.maximum_version = ssl.TLSVersion.TLSv1_2
        with pytest.raises(ssl.SSLError, match="(?i)version"), \
                client.wrap_socket(socket.create_connection(httpd.server_address), server_hostname="localhost"):
            pass
        client = ssl.create_default_context(cafile=cert)
        with client.wrap_socket(socket.create_connection(httpd.server_address),
                                server_hostname="localhost") as tls:
            assert tls.version() == "TLSv1.3"
    finally:
        httpd.shutdown()


def test_an_openssl_without_ml_kem_is_refused_unless_classical_tls_is_allowed(tmp_path, monkeypatch):
    cert, key = ecdsa_cert(tmp_path)
    monkeypatch.setattr(ssl, "OPENSSL_VERSION_INFO", (3, 0, 13, 0, 15))
    with pytest.raises(ValueError, match="OpenSSL 3.5 or later.*--allow-classical-tls"):
        intake.make_server(tmp_path, {"test": KEY}, "127.0.0.1", 0, cert, key)
    intake.make_server(tmp_path, {"test": KEY}, "127.0.0.1", 0, cert, key, allow_classical=True).server_close()


@PQ
def test_the_startup_check_catches_a_context_that_accepts_classical_key_exchange(tmp_path, monkeypatch):
    """This process has no OPENSSL_CONF, so its contexts accept X25519: the intake must notice, even with an
    ML-DSA certificate, which a probe without ML-DSA signature schemes would mistake for a refusal."""
    monkeypatch.delenv("OPENSSL_CONF", raising=False)
    cert, key = mldsa_cert(tmp_path)
    context = intake.tls_context(cert, key)
    assert intake.key_exchange(context) == "classical"
    with pytest.raises(ValueError, match="would accept a classical key exchange"):
        intake.check_tls(context, cert)


def test_the_startup_check_fails_closed_when_its_probe_cannot_tell(tmp_path, monkeypatch):
    """A probe that errors proves nothing, so the intake must not start as if classical were refused."""
    cert, key = ecdsa_cert(tmp_path)
    context = intake.tls_context(cert, key, allow_classical=True)  # any context: the probe never gets an answer

    def broken(*args, **kwargs):
        raise tls_probe.ProbeError("first reply is not a ServerHello")

    monkeypatch.setattr(intake.tls_probe, "probe", broken)
    assert intake.key_exchange(context) == "inconclusive"
    monkeypatch.delenv("OPENSSL_CONF", raising=False)
    with pytest.raises(ValueError, match="could not complete a hybrid ML-KEM handshake"):
        intake.check_tls(context, cert)


def test_a_refused_classical_probe_counts_only_if_the_hybrid_probe_is_answered(tmp_path, monkeypatch):
    """A server refuses a probe whose signature schemes its certificate cannot use, whatever its groups.
    A refusal of classical groups is evidence only when the same probe, offering hybrid groups, is answered."""
    cert, key = ecdsa_cert(tmp_path)
    context = intake.tls_context(cert, key, allow_classical=True)
    refused = tls_probe.ProbeResult(tls13=False, alert=40)  # handshake_failure
    answered = tls_probe.ProbeResult(tls13=True, selected=0x11EC)
    replies: dict[str, tls_probe.ProbeResult] = {}
    monkeypatch.setattr(intake, "_probe_self", lambda c, groups, t: replies[
        "hybrid" if groups == tls_probe.POST_QUANTUM else "classical"])

    replies.update(classical=refused, hybrid=refused)  # e.g. an RSA-PSS certificate the probe cannot use
    assert intake.key_exchange(context) == "inconclusive"
    monkeypatch.delenv("OPENSSL_CONF", raising=False)
    with pytest.raises(ValueError, match="signature scheme"):
        intake.check_tls(context, cert)
    replies.update(classical=refused, hybrid=answered)
    assert intake.key_exchange(context) == "hybrid-only"
    replies.update(classical=tls_probe.ProbeResult(tls13=True, selected=0x001D), hybrid=answered)
    assert intake.key_exchange(context) == "classical"


def rsa_pss_cert(tmp_path: Path) -> tuple[Path, Path]:
    """An RSA-PSS key (id-RSASSA-PSS): `cryptography` cannot make one, so the openssl command does."""
    where = tmp_path / "rsa-pss"
    where.mkdir(parents=True, exist_ok=True)
    openssl = shutil.which("openssl")
    made = openssl and subprocess.run(
        [openssl, "req", "-x509", "-newkey", "rsa-pss", "-pkeyopt", "rsa_keygen_bits:2048", "-nodes", "-days", "1",
         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
         "-keyout", str(where / "key.pem"), "-out", str(where / "cert.pem")], capture_output=True, timeout=60)
    if not made or made.returncode != 0:
        pytest.skip("no openssl command that can make an RSA-PSS certificate")
    return where / "cert.pem", where / "key.pem"


@PQ
def test_a_weak_openssl_conf_is_caught_with_an_rsa_pss_certificate(tmp_path):
    """The reviewer's case: a probe without the rsa_pss_pss schemes was refused for its signature schemes,
    so `Groups = X25519:P-256` passed as hybrid-only and the intake served classical key exchange."""
    cert, key = rsa_pss_cert(tmp_path)
    weak = _openssl_conf(tmp_path, "weak.cnf", "X25519:P-256")
    error = _refused(tmp_path, cert, key, env=_environment(OPENSSL_CONF=str(weak)))
    assert "lets the intake accept a classical key exchange" in error


@PQ
def test_an_rsa_pss_certificate_is_served_hybrid_only_under_the_bundled_configuration(tmp_path, started):
    started.append(server := Intake(tmp_path, *rsa_pss_cert(tmp_path)))
    assert tls_probe.probe("127.0.0.1", server.port, tls_probe.POST_QUANTUM).group == "X25519MLKEM768"
    assert tls_probe.probe("127.0.0.1", server.port, tls_probe.CLASSICAL).alert is not None
    log = server.stop()
    assert "certificate key RSA-PSS-2048" in log and "hybrid post-quantum key exchange only" in log


def test_the_certificate_key_is_named(tmp_path):
    assert intake.certificate_key(ecdsa_cert(tmp_path)[0]) == "ECDSA secp256r1"
    assert intake.certificate_key(mldsa_cert(tmp_path)[0]) == "ML-DSA-65"


def test_the_bundled_openssl_configuration_allows_only_hybrid_groups_and_tls_1_3():
    text = intake.PQ_CONF.read_text()
    assert re.search(r"^MinProtocol = TLSv1\.3$", text, re.M)
    groups = re.search(r"^Groups = (.+)$", text, re.M)
    assert groups and set(groups[1].split(":")) == {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}


# --- Shipping ---

class _Receiver(BaseHTTPRequestHandler):
    def do_PUT(self):  # noqa: N802
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(201)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def _tls_receiver(cert, key, maximum):
    server = HTTPServer(("127.0.0.1", 0), _Receiver)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.maximum_version = maximum
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.handle_request, daemon=True).start()
    return server


def test_ship_refuses_a_server_without_tls_1_3(tmp_path, monkeypatch):
    cert, key = ecdsa_cert(tmp_path)
    trusting = bundle.net.client_context  # the test CA in place of the OS store; bundle still sets its minimum
    monkeypatch.setattr(bundle.net, "client_context", lambda minimum=None: trusting(cafile=str(cert), minimum=minimum))
    (tmp_path / "b").write_bytes(b"evidence")
    old = _tls_receiver(cert, key, ssl.TLSVersion.TLSv1_2)
    with pytest.raises(urllib.error.URLError, match="(?i)version"):
        bundle.ship(tmp_path / "b", f"https://localhost:{old.server_port}/b.tar.gz", attempts=1)
    old.server_close()
    current = _tls_receiver(cert, key, ssl.TLSVersion.TLSv1_3)
    bundle.ship(tmp_path / "b", f"https://localhost:{current.server_port}/b.tar.gz", attempts=1)
    current.server_close()


@pytest.mark.parametrize("problem", ["address not in the certificate", "certificate from another CA"])
def test_ship_verifies_the_servers_certificate_and_name(tmp_path, monkeypatch, problem):
    """TLS 1.3 with hybrid key exchange is worthless against whoever can answer in the intake's place."""
    cert, key = ecdsa_cert(tmp_path)  # issued for localhost only
    trusted = cert if problem == "address not in the certificate" else ecdsa_cert(tmp_path / "other")[0]
    trusting = bundle.net.client_context  # the test CA in place of the OS store; bundle still sets its minimum
    monkeypatch.setattr(bundle.net, "client_context", lambda minimum=None: trusting(cafile=str(trusted), minimum=minimum))
    (tmp_path / "b").write_bytes(b"evidence")
    receiver = _tls_receiver(cert, key, ssl.TLSVersion.TLSv1_3)
    host = "127.0.0.1" if problem == "address not in the certificate" else "localhost"
    try:
        with pytest.raises(urllib.error.URLError, match="CERTIFICATE_VERIFY_FAILED"):
            bundle.ship(tmp_path / "b", f"https://{host}:{receiver.server_port}/b.tar.gz", attempts=1)
    finally:
        receiver.server_close()


def test_ship_warns_when_openssl_cannot_offer_post_quantum_key_exchange(tmp_path, monkeypatch):
    monkeypatch.setattr(ssl, "OPENSSL_VERSION_INFO", (3, 0, 13, 0, 15))
    (tmp_path / "b").write_bytes(b"evidence")
    with pytest.warns(UserWarning, match="classical"), pytest.raises(urllib.error.URLError):
        bundle.ship(tmp_path / "b", "https://127.0.0.1:1/b.tar.gz", attempts=1)


# --- Bundle keys ---

@pytest.fixture(scope="module")
def evidence(tmp_path_factory):
    _, _, out = run(tmp_path_factory.mktemp("evidence"), [system()])
    return out


@pytest.mark.parametrize("key", [SHORT, "x" * 31, "é" * 15 + "x"])  # bytes, not characters: 31 of them
def test_a_bundle_key_shorter_than_256_bits_cannot_sign(tmp_path, evidence, key):
    with pytest.raises(ValueError, match=re.escape("secrets.token_urlsafe(32)")):
        bundle.pack(evidence, tmp_path / "b.tar.gz", key)
    assert not (tmp_path / "b.tar.gz").exists()
    bundle.pack(evidence, tmp_path / "b.tar.gz", "x" * 32)
    bundle.pack(evidence, tmp_path / "b.tar.gz", "é" * 16)  # 32 bytes in 16 characters: long enough


def test_collect_ship_refuses_a_short_key_before_collecting_not_after(tmp_path, monkeypatch, capsys):
    collected = []
    monkeypatch.setattr(cli.pipeline, "collect", lambda *a, **kw: collected.append(a) or [])
    monkeypatch.setenv("QSENTINEL_SHIP_URL", "https://intake.example.com/test/nightly.tar.gz")
    monkeypatch.setenv(cli.KEY_ENV, SHORT)
    monkeypatch.setattr(sys, "argv", ["qsentinel", "collect", str(tmp_path / "m.yaml"), "-o", str(tmp_path), "--ship"])
    with pytest.raises(SystemExit):
        cli.main()
    assert not collected and "at least 32 bytes" in capsys.readouterr().err


def test_the_intake_refuses_a_keys_file_with_a_short_key(tmp_path):
    (tmp_path / "keys.yaml").write_text(yaml.safe_dump({"test": KEY, "acme": SHORT}))
    with pytest.raises(ValueError, match=r"keys for acme are shorter than 32 bytes.*token_urlsafe\(32\)"):
        intake.load_keys(tmp_path / "keys.yaml")


def test_evidence_signed_with_an_old_short_key_can_still_be_read_with_a_warning(tmp_path, evidence, monkeypatch):
    with monkeypatch.context() as before_the_rule:
        before_the_rule.setattr(bundle, "MIN_KEY_BYTES", 1)
        old = bundle.pack(evidence, tmp_path / "old.tar.gz", SHORT)
    with pytest.warns(UserWarning, match="at least 32 bytes"):
        bundle.verify(old, SHORT)
    with pytest.warns(UserWarning, match="at least 32 bytes"):
        assert "observations.jsonl" in bundle.unpack(old, tmp_path / "arrived", SHORT)
    with pytest.raises(ValueError, match="signature"):  # a short key still has to be the right one
        bundle.verify(old, SHORT + "!")
    shutil.rmtree(tmp_path / "arrived")


# --- Identifiers ---

def _ids(tmp_path: Path) -> tuple[list[str], list[str], list[str]]:
    kb = load_kb()
    found = build_inventory([
        Observation(collector="tls_endpoint", system="payments", target="api.example.com:443",
                    location="api.example.com:443 (certificate key)", algorithm_raw="RSA", usage=Usage.SIGNATURE,
                    key_bits=2048, protocol="TLSv1.3"),
        Observation(collector="source_code", system="payments", target="/repo", location="/repo/tests/t.py:3",
                    algorithm_raw="RSA", usage=Usage.SIGNATURE, key_bits=2048, non_production=True),
    ], kb)
    manifest = Manifest.model_validate({
        "client_id": "test", "authorized_by": "t", "scope": {"hosts": ["api.example.com"]},
        "systems": [{"name": "payments", "criticality": 3, "confidentiality_years": 5, "targets": []}],
    })
    log = AgentLog(tmp_path / "agent_log.jsonl")
    targets = propose_targets(manifest, {"doc": "we run api.example.com"}, FakeLLM(json.dumps(
        [{"system": "payments", "collector": "tls_endpoint", "target": "api.example.com:443", "rationale": "r"}])), log)
    item = IntelItem(source="CIRG", title="t", url="https://cirg.org/statements/1/")
    changes = propose_updates([item], kb, FakeLLM(json.dumps([{
        "item_url": item.url, "change_type": "new_algorithm", "detail": "Add HQC", "rationale": "r",
        "change": {"algorithm": {"name": "HQC", "family": "HQC", "exposure": "post_quantum"}}}])), log)
    return [a.id for a in found], [p["id"] for p in targets], [p["id"] for p in changes]


def test_ids_are_unchanged_and_hashed_as_ids_not_for_security(tmp_path, monkeypatch):
    """The values were recorded before ``usedforsecurity=False`` was added: rulings recorded against them
    must still apply. A FIPS build refuses SHA-1 unless it is declared not to be for security, which the
    stand-in below does too."""
    real = hashlib.sha1

    def fips_sha1(data=b"", *, usedforsecurity=True):
        if usedforsecurity:
            raise ValueError("[digital envelope routines] unsupported: SHA-1 is not allowed for security")
        return real(data, usedforsecurity=False)

    monkeypatch.setattr(hashlib, "sha1", fips_sha1)
    findings, targets, changes = _ids(tmp_path)
    assert findings == ["91bb030326c5", "da759987d8a7"]  # production, then the same in test code
    assert targets == ["69df2af447"]
    assert changes == ["9f144e684c"]


# --- MD5 and SHA-1 declared not for security ---

PACKAGE = Path(__file__).parent.parent / "src" / "qsentinel"
ID_SITES = {"engine/inventory.py", "agents/planner.py", "agents/intel_analyst.py"}  # SHA-1 ids, see above
HASHES = (
    "import hashlib\n"
    "a = hashlib.sha1(x)\n"  # 2: a plain call is still a finding
    "b = hashlib.sha1(x, usedforsecurity=False)\n"  # 3
    "c = hashlib.md5(\n    x,\n    usedforsecurity=False,\n)\n"  # 4: the keyword on a later line
    "d = f(hashlib.sha1(x), usedforsecurity=False)\n"  # 8: another call's keyword is not this one's
    "e = hashlib.sha1(')', usedforsecurity=False)\n"  # 9: a parenthesis inside a string
    "g = hashlib.sha1(x, usedforsecurity=True)\n"  # 10
    "h = hashlib.new('sha1', x, usedforsecurity=False)\n"  # 11: Semgrep only; source_code does not read new()
    "p = hashlib.sha1(x, usedforsecurity=False if flag else True)\n"  # 12: True at run time
    "q = hashlib.sha1(x, usedforsecurity=False or True)\n"  # 13: True at run time
    "r = hashlib.sha1(x, usedforsecurity=flag)\n"  # 14: a name is not followed
)
DECLARED, FLAGGED = {3, 4, 9}, {2, 8, 10, 12, 13, 14}


def _hash_lines(found) -> dict[int, str | None]:
    """Line -> the reason it is not a finding (None: a finding), for MD5 and SHA-1 calls."""
    return {int(o.location.rsplit(":", 1)[1]): o.suppressed for o in found
            if o.algorithm_raw.lower() in ("md5", "sha1") and not o.in_comment}


def test_source_code_reports_md5_and_sha1_unless_the_call_declares_them_not_for_security(tmp_path):
    (tmp_path / "ids.py").write_text(HASHES)
    found, limitations = SourceCodeCollector().collect(str(tmp_path), {})
    lines = _hash_lines(found)
    assert {n for n, why in lines.items() if why is None} == FLAGGED
    assert {n for n, why in lines.items() if why == NOT_FOR_SECURITY} == DECLARED
    assert any("3 MD5 or SHA-1 call(s) declared usedforsecurity=False" in text for text in limitations)


SEMGREP = os.environ.get("QSENTINEL_SEMGREP") or shutil.which("semgrep")
needs_semgrep = pytest.mark.skipif(not SEMGREP and not os.environ.get("QSENTINEL_REQUIRE_SEMGREP"),
                                   reason="Semgrep not installed; set QSENTINEL_SEMGREP or install semgrep")


@needs_semgrep
def test_semgrep_reports_md5_and_sha1_unless_the_call_declares_them_not_for_security(tmp_path):
    (tmp_path / "ids.py").write_text(HASHES)
    found, _ = SemgrepCode().collect(str(tmp_path), {"semgrep": SEMGREP})
    by_line: dict[int, list[str | None]] = {}
    for o in found:
        if o.algorithm_raw.lower() in ("md5", "sha1"):
            by_line.setdefault(int(o.location.rsplit(":", 1)[1]), []).append(o.suppressed)
    assert {n for n, whys in by_line.items() if None in whys} == FLAGGED
    assert {n: whys for n, whys in by_line.items() if n not in FLAGGED} == \
        {n: [NOT_FOR_SECURITY] for n in DECLARED | {11}}  # once each: not also as an ordinary hash


@pytest.mark.parametrize("collectors", [["source_code"], pytest.param(["semgrep"], marks=needs_semgrep)])
def test_a_self_scan_does_not_report_qsentinels_own_sha1_ids_as_findings(tmp_path, collectors):
    """They hash ids, not secrets; they say so with usedforsecurity=False, and that is listed, not scored."""
    targets = [{"collector": c, "target": str(PACKAGE)} for c in collectors]
    run(tmp_path, [system(targets=targets)], scope_paths=(PACKAGE,))
    out = tmp_path / "out"
    assets = json.loads((out / "inventory.json").read_text())
    at_sites = [(a["algorithm"], place) for a in assets for place in a["locations"]
                if place.split(":")[0] in ID_SITES and a["algorithm"] in ("SHA-1", "MD5")]
    assert at_sites == []
    listed = {o["location"].split(":")[0] for c in json.loads((out / "coverage.json").read_text())
              for o in c["suppressed"] if o["suppressed"].startswith("usedforsecurity=False")}
    assert listed == ID_SITES
    assert "declared not used for security" in (out / "report.md").read_text()
    # certificate_key names the operator's certificate algorithm for the startup log; it uses no RSA
    body, first = inspect.getsourcelines(intake.certificate_key)
    naming = {f"intake.py:{n}" for n in range(first, first + len(body))}
    assert [place for a in assets for place in a["locations"] if place in naming] == []


def test_a_hash_declared_not_for_security_is_not_counted_as_marked_as_describing_cryptography(
        tmp_path, monkeypatch, capsys):
    """A marker says code names cryptography; usedforsecurity=False says a hash protects nothing. A reader
    checking the reasons must know which claim was made, so the counts keep them apart."""
    root = tmp_path / "src"
    root.mkdir()
    (root / "ids.py").write_text("import hashlib\nk = hashlib.sha1(x)\n")
    _, _, out = run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(root)}])],
                    scope_paths=[root])
    (root / "ids.py").write_text("import hashlib\nk = hashlib.sha1(x, usedforsecurity=False)\n")
    pipeline.collect(out / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)

    _, _, changed = history.compare(out)
    assert changed["resolved"] == []
    assert [c["reason"] for c in changed["marked"]] == ["declared not used for security (usedforsecurity=False)"]
    report = (out / "report.md").read_text()
    assert "0 marked as describing cryptography, 1 declared not used for security (not resolved)" in report
    assert "0 observation(s), 0 marked as describing cryptography, 1 declared not used for security" in report
    monkeypatch.setattr(sys, "argv", ["qsentinel", "diff", str(out)])
    cli.main()
    assert "0 marked as describing cryptography, 1 declared not used for security (not resolved)" in \
        capsys.readouterr().out
