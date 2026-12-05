"""Cryptographic calls in code, found by Semgrep with the rules in ``semgrep_rules.yaml``.

Semgrep parses the code, so it matches calls rather than text: comments and strings do not
match, and constants are followed, so a key size held in a variable is still read. It covers
Python, Java, Go and JavaScript/TypeScript. Configuration files, certificates, PEM keys and JWT
settings are left to ``source_code``; run both on the same tree.

Semgrep must be installed (``pipx install semgrep``) or named with ``options.semgrep``. If it is
not, the target is reported as not scanned rather than as scanned with nothing found. Runs with
metrics off, so nothing leaves the machine.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import yaml

from ..models import Confidence, FixRoute, Observation, Usage
from . import Collector, register
from .source_code import SKIP_DIRS, is_non_production

RULES = Path(__file__).with_name("semgrep_rules.yaml")
LANGUAGES = "Python, Java, Go, JavaScript and TypeScript"
_SIZED = re.compile(r"-\d{3,5}$")  # a size-specific copy of a rule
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
    if m := _CIPHER.match(raw):
        return m[1]
    return {"EC": "ECC", "ec": "ECC"}.get(raw, raw)


def _bits(raw: str | None) -> int | None:
    """A key size (2048) or the size in a curve name (SECP384R1, P256, prime256v1, elliptic.P521())."""
    if raw and (m := re.search(r"(\d{3,5})", raw)):
        return int(m[1])
    return None


def _value(result: dict) -> str | None:
    """The metavariable a rule reports, from its message ("value=$VAR", filled in by Semgrep)."""
    message = result["extra"].get("message", "")
    return message.removeprefix("value=").strip("'\"") if message.startswith("value=") else None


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
    rules = yaml.safe_load(RULES.read_text())["rules"]
    out = []
    for rule in rules:
        sizes = rule["metadata"]["qsentinel"].pop("sizes", [])
        out.append(rule)
        for n in sizes:
            variant = {k: _substitute(v, "$BITS", str(n)) for k, v in rule.items() if k not in ("id", "message")}
            out.append({"id": f"{rule['id']}-{n}", "message": f"value={n}", **variant})
    return {"rules": out}


@register
class SemgrepCode(Collector):
    name = "semgrep"
    kind = "path"
    fix_route = FixRoute.CODE_CHANGE

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        binary = options.get("semgrep") or shutil.which("semgrep")
        if not binary:
            raise FileNotFoundError("semgrep is not installed: install it (pipx install semgrep) "
                                    "or set options.semgrep to its path")
        root = Path(target)
        if not root.is_dir():
            raise FileNotFoundError(f"{target} is not a directory")
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as rules:
            yaml.safe_dump(expanded_rules(), rules)
        command = [binary, "scan", "--config", rules.name, "--json", "--metrics=off", "--disable-version-check",
                   "--quiet", "--no-git-ignore", "--x-ignore-semgrepignore-files"]
        for name in sorted(SKIP_DIRS) + list(options.get("exclude", [])):
            command += ["--exclude", str(name)]
        try:
            done = subprocess.run([*command, str(root)], capture_output=True, text=True,
                                  timeout=options.get("timeout", 1800))
        finally:
            Path(rules.name).unlink()
        if not done.stdout:
            raise RuntimeError(f"semgrep failed (exit {done.returncode}): {done.stderr.strip()[-300:]}")
        report = json.loads(done.stdout)
        errors = report.get("errors", [])
        # A rule or configuration error yields no results at all: that is a failed scan, not a clean one.
        fatal = [e for e in errors if e.get("level") == "error" and not e.get("path")]
        if fatal:
            raise RuntimeError("semgrep could not run the rules: " + "; ".join(e.get("message", "")[:200] for e in fatal))
        scanned = len(report.get("paths", {}).get("scanned", []))

        # A size-specific copy of a rule matched where the size is known; drop its unsized twin there.
        results = report.get("results", [])
        rule_of = {id(r): r["check_id"].rsplit(".", 1)[-1] for r in results}
        sized = {(r["path"], r["start"]["line"], _SIZED.sub("", rule_of[id(r)])) for r in results
                 if _SIZED.search(rule_of[id(r)])}
        out = []
        for r in results:
            rule = rule_of[id(r)]
            if not _SIZED.search(rule) and (r["path"], r["start"]["line"], rule) in sized:
                continue
            meta = r["extra"].get("metadata", {}).get("qsentinel", {})
            algorithm, bits = meta.get("algorithm", "unknown"), None
            if "$" in algorithm:
                algorithm = re.sub(r"\$\w+", _value(r) or "unknown", algorithm)
            if meta.get("bits"):
                bits = _bits(_value(r))
            relative = Path(r["path"]).resolve().relative_to(root.resolve())
            out.append(Observation(
                collector=self.name, target=target, location=f"{relative}:{r['start']['line']}",
                algorithm_raw=_algorithm(algorithm, meta.get("parse")), usage=Usage(meta.get("usage", "unknown")),
                key_bits=bits, confidence=Confidence.MEDIUM,
                # Rule id only: Semgrep's output carries the matched source, which may hold secrets.
                evidence=f"rule:semgrep/{_SIZED.sub('', rule)}", non_production=is_non_production(relative),
            ))

        limitations = [
            f"Semgrep scanned {scanned} file(s) in {LANGUAGES}.",
            f"Reads {LANGUAGES} code only; configuration, certificates, PEM keys and JWT settings are read by "
            "the source_code collector.",
            "Matches the standard library and common packages; in-house wrappers around them are not followed "
            "across files.",
            "Shows what code could use, not what runs in production.",
        ]
        if errors:
            limitations.append(f"Semgrep could not fully parse or scan {len(errors)} file(s).")
        return out, limitations
