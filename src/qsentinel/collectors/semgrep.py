"""Cryptographic calls in code, found by Semgrep with the rules in ``semgrep_rules.yaml``.

Semgrep parses the code, so it matches calls rather than text: comments and strings do not
match, and constants are followed, so a key size held in a variable is still read. It covers
Python, Java, Go, JavaScript/TypeScript, C#, PHP and Rust, and libsodium calls in C. Configuration files, certificates, PEM keys and JWT
settings are left to ``source_code``; run both on the same tree. So are .vue and .svelte components,
Jupyter notebooks, Cython and Groovy, which Semgrep 1.188.0 does not read with these rules, and files
whose suffix is in upper case (App.PY), which it skips: those are counted as not scanned.

Semgrep must be installed (``pipx install semgrep``) or named with ``options.semgrep``. If it is
not, the target is reported as not scanned rather than as scanned with nothing found. Runs with
metrics off, so nothing leaves the machine. A ``qsentinel: describes-crypto`` marker (see ``markers``)
covers Semgrep's matches as it covers ``source_code``'s; markers not honoured are reported for the
files Semgrep matched in. Tested with Semgrep 1.188.0, the version CI pins: the
collector reads Semgrep's JSON output, which can change between releases.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath

import yaml

from ..knowledge import UNRECOGNISED, known_name
from ..models import Confidence, FixRoute, Observation, Usage
from . import Collector, markers, register
from .source_code import (
    MAX_BYTES,
    NOT_FOR_SECURITY,
    SKIP_DIRS,
    TLS_CONTEXT,
    TLS_PINNED,
    is_non_production,
    is_tests_target,
    iter_source_files,
    tests_target_limitation,
)

RULES = Path(__file__).with_name("semgrep_rules.yaml")
LANGUAGES = "Python, Java, Go, JavaScript, TypeScript, C#, PHP, Rust and C"
EXTENSIONS = {".py", ".java", ".go", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".cs", ".php", ".rs",
              ".c"}
# qsentinel: describes-crypto-begin rule descriptions, and the algorithm names and curve sizes in Semgrep's matches
COVERS = ("Rules cover Python's cryptography, PyCryptodome and hashlib (RSA, DSA, DH, EC, Ed25519, X25519, "
          "hashes, AES); Java's JCA getInstance calls (key pairs, signatures, digests, ciphers, key agreement); "
          "Go's standard library (RSA, ECDSA, ECDH, X25519, Ed25519, ML-KEM, md5/sha1/sha256/sha512); Node's "
          "crypto module (key pairs, hashes, HMAC, ciphers, ECDH); .NET's System.Security.Cryptography (RSA, ECDsa, "
          "ECDiffieHellman, DSA, hashes, AES, 3DES, DES); PHP's OpenSSL key types, hash, hash_hmac, md5, sha1 and "
          "openssl_encrypt; Rust's rsa, ring, RustCrypto (p256/p384, sha1/sha2, aes-gcm, chacha20poly1305) and dalek "
          "crates; and libsodium (box, kx, sign, secretbox, AEAD) from C, PHP, PyNaCl and libsodium-wrappers. "
          "TLS set up in code is found in Python's ssl and server settings (uvicorn, Flask, gunicorn), Go's crypto/tls, Node's tls and https, and Java's SSLContext, "
          "with legacy protocol floors and named curves; what a context negotiates is listed to confirm at run "
          "time. Other libraries, and in-house wrappers around these, are not followed.")
# A key size the code states: an integer literal, or a curve name (SECP384R1, P-256, prime256v1,
# brainpoolP384r1, elliptic.P521(), tls.CurveP256). Anything else (a conditional, a call, an identifier) is unknown.
_LITERAL = re.compile(r"^\d{3,5}$")
_CURVE = re.compile(r"(?i)^(?:[\w.]*\.)?(?:nist ?)?(?:secp(\d{3})[rk]1|sect(\d{3})[rk]1|p-?(\d{3})|prime(\d{3})v1"
                    r"|brainpoolp(\d{3})[rt]1|curvep(\d{3}))(?:\(\))?$")
_CIPHER = re.compile(r"(?i)^(aes-(?:128|192|256)|des-ede3|chacha20|rc4|des|bf)")


def _signature(name: str) -> str:
    """Java signature names: SHA256withRSA -> RSA, SHA384withECDSA -> ECDSA, Ed25519 -> Ed25519."""
    if m := re.search(r"(?i)with(RSA|ECDSA|DSA)", name):
        return m[1].upper()
    upper = name.upper()
    if upper.startswith("RSASSA") or upper == "RSA":
        return "RSA"
    if upper in ("EDDSA", "ED25519"):
        return "Ed25519"
    return name


def _algorithm(raw: str, parse: str | None) -> str:
    if parse == "java_signature":
        return _signature(raw)
    if parse == "java_cipher":
        return raw.split("/")[0]
    if parse == "lower":
        return raw.lower()
    if parse == "lower_base":  # PHP's md5_file -> md5
        return raw.lower().removesuffix("_file")
    if parse == "dotnet":  # SHA1CryptoServiceProvider -> SHA1, AesGcm -> AES-GCM, ChaCha20Poly1305 -> ChaCha20-Poly1305
        base = re.sub(r"(CryptoServiceProvider|Managed)$", "", raw)
        if base.startswith("Aes"):
            return {"AesGcm": "AES-GCM", "AesCcm": "AES-CCM"}.get(base, "AES")
        return "ChaCha20-Poly1305" if base.startswith("ChaCha20Poly1305") else "ChaCha20" if base.startswith("ChaCha20") else base
    if parse == "aead":  # Aes256Gcm, AES_256_GCM -> AES-256-GCM; ChaCha20Poly1305 -> ChaCha20-Poly1305
        if m := re.match(r"(?i)aes_?(128|256)", raw):
            return f"AES-{m[1]}" + ("-GCM" if "gcm" in raw.lower() else "")
        lower = raw.lower()
        if "chacha20" not in lower:
            return raw
        return "XChaCha20-Poly1305" if lower.startswith("xchacha") else "ChaCha20-Poly1305"
    if m := _CIPHER.match(raw):
        return m[1]
    return {"EC": "ECC", "ec": "ECC"}.get(raw, raw)
# qsentinel: describes-crypto-end


def _bits(raw: str | None) -> int | None:
    """A key size (2048) or the size in a curve name (SECP384R1, P256, prime256v1, elliptic.P521()).

    Never a number found elsewhere in an expression: `2048 if a else 1024` or `key2048()` is unknown."""
    if not raw:
        return None
    if _LITERAL.match(raw):
        return int(raw)
    if m := _CURVE.match(raw):
        return int(next(g for g in m.groups() if g))
    return None


def _value(result: dict) -> str | None:
    """The metavariable a rule reports, from its message ("value=$VAR", filled in by Semgrep)."""
    message = result["extra"].get("message", "")
    return message.removeprefix("value=").strip("'\"") if message.startswith("value=") else None


def _fill(template: str, value: str) -> str:
    """HMAC-$ALG -> HMAC-sha256. A function replacement: the matched source text is not a regex template."""
    return re.sub(r"\$\w+", lambda _: value, template)


def _substitute(node, old: str, new: str):
    if isinstance(node, str):
        return node.replace(old, new)
    if isinstance(node, list):
        return [_substitute(n, old, new) for n in node]
    if isinstance(node, dict):
        return {k: _substitute(v, old, new) for k, v in node.items()}
    return node


def expanded_rules() -> dict:
    """The rules, plus one copy per listed key size of each rule that has `sizes` (see the rules file)."""
    rules = yaml.safe_load(RULES.read_text(encoding="utf-8"))["rules"]
    out = []
    for rule in rules:
        sizes = rule["metadata"]["qsentinel"].pop("sizes", [])
        out.append(rule)
        for n in sizes:
            variant = {k: _substitute(v, "$BITS", str(n)) for k, v in rule.items() if k not in ("id", "message")}
            variant["metadata"]["qsentinel"]["variant_of"] = rule["id"]
            out.append({"id": f"{rule['id']}--bits-{n}", "message": f"value={n}", **variant})
    return {"rules": out}


def _expected(root: Path, exclude: list[str]) -> list[Path]:
    """Files in the rules' languages that Semgrep should read, after excludes. Like Semgrep's --exclude,
    a pattern matches the file or any directory above it, by name or by path, at any depth."""
    def excluded(path: Path) -> bool:
        relative = path.relative_to(root)
        return any(fnmatch(p.as_posix(), pattern) or fnmatch(p.name, pattern)
                   for p in (relative, *relative.parents[:-1]) for pattern in exclude)
    # In lower case: Semgrep skips App.PY, which is Python all the same, so it is counted as not scanned.
    return [p for p in iter_source_files(root) if p.suffix.lower() in EXTENSIONS and not excluded(p)]


def _meta(result: dict) -> dict:
    return result["extra"].get("metadata", {}).get("qsentinel", {})


@register
class SemgrepCode(Collector):
    name = "semgrep"
    kind = "path"
    fix_route = FixRoute.CODE_CHANGE
    reads_code = True

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        binary = options.get("semgrep") or shutil.which("semgrep")
        if not binary:
            raise FileNotFoundError("semgrep is not installed: install it (pipx install semgrep) "
                                    "or set options.semgrep to its path")
        root = Path(target)
        if not root.is_dir():
            raise FileNotFoundError(f"{target} is not a directory")
        handle, name = tempfile.mkstemp(suffix=".yaml")
        os.close(handle)
        rules = Path(name)
        try:
            rules.write_text(yaml.safe_dump(expanded_rules()), encoding="utf-8")
            # source_code's size limit, stated so the files over it can be counted below.
            command = [binary, "scan", "--config", str(rules), "--json", "--metrics=off", "--disable-version-check",
                       "--quiet", "--no-git-ignore", "--x-ignore-semgrepignore-files",
                       "--max-target-bytes", str(MAX_BYTES)]
            for name in sorted(SKIP_DIRS) + list(options.get("exclude", [])):
                command += ["--exclude", str(name)]
            done = subprocess.run([*command, str(root)], capture_output=True, text=True, encoding="utf-8",
                                  timeout=options.get("timeout", 1800))
        finally:
            rules.unlink()
        if not done.stdout:
            raise RuntimeError(f"semgrep failed (exit {done.returncode}): {done.stderr.strip()[-300:]}")
        report = json.loads(done.stdout)
        errors = report.get("errors", [])
        # A rule or configuration error yields no results at all: that is a failed scan, not a clean one.
        fatal = [e for e in errors if e.get("level") == "error" and not e.get("path")]
        if fatal:
            raise RuntimeError("semgrep could not run the rules: " + "; ".join(e.get("message", "")[:200] for e in fatal))
        scanned = report.get("paths", {}).get("scanned")
        # Semgrep does not list the files it skipped (for size, extension or as a symlink), so compare
        # the files it should have read with the ones it did.
        expected = _expected(root, list(options.get("exclude", [])))
        too_big = [p for p in expected if p.stat().st_size > MAX_BYTES]
        read = {Path(p).absolute() for p in scanned or []}  # not resolved: a symlink Semgrep skipped stays unread
        unread = Counter(p.suffix for p in expected
                         if scanned is not None and p.stat().st_size <= MAX_BYTES and p.absolute() not in read)

        # A size-specific copy of a rule matched where the size is known; drop its unsized twin on that
        # span. The span, not the line, so a second call on the same line is kept.
        results = report.get("results", [])
        sized = {(r["path"], r["start"]["offset"], r["end"]["offset"], _meta(r)["variant_of"])
                 for r in results if "variant_of" in _meta(r)}
        out, not_for_security = [], 0
        marked: dict[PurePosixPath, markers.Markers] = {}
        tally = markers.Tally()

        def marks(r: dict) -> tuple[PurePosixPath, markers.Markers]:
            relative = PurePosixPath(Path(r["path"]).resolve().relative_to(root.resolve()).as_posix())
            if relative not in marked:
                _, marked[relative] = markers.read(relative, (root / relative).read_text(encoding="utf-8", errors="ignore"))
                tally.add_problems(relative, marked[relative])
            return relative, marked[relative]

        # Files that set their TLS groups, where a marker does not say the code only describes them. OpenSSL
        # reads OPENSSL_CONF when the first context is made, so setting it counts only before that.
        live = [r for r in results if marks(r)[1].reason(r["start"]["line"]) is None]
        pinned = {r["path"] for r in live if _meta(r).get("pins") is True}
        first_context: dict[str, int] = {}
        for r in live:
            if _meta(r).get("algorithm") == TLS_CONTEXT:
                first_context[r["path"]] = min(first_context.get(r["path"], r["start"]["line"]), r["start"]["line"])
        configured = {r["path"] for r in live if _meta(r).get("pins") == "openssl_conf"
                      and r["start"]["line"] < first_context.get(r["path"], r["start"]["line"] + 1)}
        for r in results:
            meta = _meta(r)
            if meta.get("marks_only"):  # it only marks its file (see pinned)
                continue
            rule = meta.get("variant_of") or r["check_id"].rsplit(".", 1)[-1]
            if "variant_of" not in meta and (r["path"], r["start"]["offset"], r["end"]["offset"], rule) in sized:
                continue
            algorithm, bits = meta.get("algorithm", "unknown"), None
            if "$" in algorithm:
                algorithm = _fill(algorithm, _value(r) or "unknown")
                # Filled from the matched source: only a name the knowledge base knows may leave in evidence.
                if known_name(_algorithm(algorithm, meta.get("parse"))) is None:
                    algorithm = UNRECOGNISED
            if meta.get("bits"):
                bits = _bits(_value(r))
            confidence = Confidence(meta.get("confidence", "medium"))
            if algorithm == TLS_CONTEXT and r["path"] in pinned | configured:
                algorithm = TLS_PINNED
                if r["path"] not in pinned:  # the configuration file is not read
                    confidence = Confidence.LOW
            relative, marks_here = marks(r)
            reason = marks_here.reason(r["start"]["line"])
            tally.suppressed += reason is not None
            if reason is None and meta.get("not_for_security"):  # usedforsecurity=False: see source_code
                reason = NOT_FOR_SECURITY
                not_for_security += 1
            out.append(Observation(
                collector=self.name, target=target, location=f"{relative}:{r['start']['line']}",
                algorithm_raw=algorithm if algorithm == UNRECOGNISED else _algorithm(algorithm, meta.get("parse")), usage=Usage(meta.get("usage", "unknown")),
                key_bits=bits, protocol=meta.get("protocol"), role=meta.get("role"),
                confidence=confidence,
                # Rule id only: Semgrep's output carries the matched source, which may hold secrets.
                evidence=f"rule:semgrep/{rule}", non_production=is_non_production(relative, is_tests_target(root, options)), suppressed=reason,
            ))

        limitations = [
            f"Semgrep scanned {len(scanned)} file(s) in {LANGUAGES}." if scanned is not None
            else "Semgrep did not report the number of files it scanned.",
            f"Reads {LANGUAGES} code only; configuration, certificates, PEM keys and JWT settings, and .vue and "
            ".svelte components, notebooks, Cython and Groovy, are read by the source_code collector.",
            COVERS,
            "Shows what code could use, not what runs in production.",
            *tally.limitations(),
        ]
        if not_for_security:
            limitations.append(f"{not_for_security} MD5 or SHA-1 call(s) declared usedforsecurity=False were not "
                               "counted as findings; the report lists each, with the reason.")
        if too_big:
            limitations.append(f"NOT SCANNED: {len(too_big)} file(s) in {LANGUAGES} over {MAX_BYTES} bytes were "
                               "skipped; cryptography in them is not in this report.")
        if unread:
            listed = ", ".join(f"{ext} ({n})" for ext, n in sorted(unread.items(), key=lambda kv: (-kv[1], kv[0])))
            limitations.append(f"NOT SCANNED: {sum(unread.values())} file(s) Semgrep did not read: {listed}; "
                               "cryptography in them is not in this report.")
        if unparsed := {e["path"] for e in errors if e.get("path")}:
            limitations.append(f"Semgrep could not fully parse or scan {len(unparsed)} file(s).")
        if is_tests_target(root, options):
            limitations.append(tests_target_limitation(root))
        return out, limitations
