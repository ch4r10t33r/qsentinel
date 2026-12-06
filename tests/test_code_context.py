"""The code analyst sees the wrappers a file calls in other files of the repository, within a budget (#16)."""

import json

from helpers import FakeLLM, run, system
from qsentinel.collectors.code_analyst import CONTEXT_CHARS, WRAPPER_LINES, cross_file_context


def tokens_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    (repo / "tokens.py").write_text(
        "import jwt\n\n"
        "def make_token(claims):\n"
        "    # the scheme every service uses\n"
        '    return jwt.encode(claims, PRIVATE_PEM, algorithm="RS256")\n\n'
        "def format_name(user):\n"
        "    return user.title()\n\n"
        "def unused_helper(data):\n"
        "    return jwt.decode(data)\n"
    )
    (repo / "views.py").write_text(
        "from tokens import make_token, format_name\n\n"
        "def login(user):\n"
        "    return {'name': format_name(user), 'token': make_token({'sub': user})}\n"
    )
    return repo


def test_a_wrapper_defined_in_an_imported_file_is_found_where_it_is_called(tmp_path):
    """views.py only calls make_token; the RSA signature is chosen inside it, in tokens.py. Without the
    wrapper's body the model sees a helper call and cannot say which algorithm the login path relies on."""
    prompts = []

    def analyst(system_prompt, prompt):
        if "source code" not in system_prompt:
            return ""
        prompts.append(prompt)
        if prompt.startswith("File: views.py") and 'algorithm="RS256"' in prompt:
            return json.dumps([{"line": 4, "quote": "make_token(", "algorithm": "RSA", "usage": "signature"}])
        return "[]"

    repo = tokens_repo(tmp_path)
    targets = [{"collector": "code_analyst", "target": str(repo)}]
    assets, _, _ = run(tmp_path, [system(targets=targets)], scope_paths=[repo], llm=FakeLLM(analyst))
    assert "views.py:4" in assets[("RSA", "signature")]["locations"]


def test_only_wrappers_the_file_calls_and_that_touch_cryptography_are_sent(tmp_path):
    """Context goes to the model provider and costs tokens, so a called helper with nothing cryptographic in
    it, and a cryptographic function the file never calls, stay out."""
    repo = tokens_repo(tmp_path)
    text = (repo / "views.py").read_text()
    context = cross_file_context(repo / "views.py", text, sorted(repo.iterdir()), repo)
    assert "3: def make_token(claims):" in context and '5:     return jwt.encode(claims, PRIVATE_PEM, algorithm="RS256")' in context
    assert "format_name" not in context
    assert "unused_helper" not in context


def test_wrappers_in_brace_languages_are_sent_with_their_closing_brace(tmp_path):
    """JavaScript, TypeScript and Go wrappers end at a brace, not a dedent."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "crypto.js").write_text(
        "const crypto = require('crypto');\n"
        "export function sealBox(data) {\n"
        "  const c = crypto.createCipheriv('aes-128-cbc', KEY, IV);\n"
        "  return c.update(data);\n"
        "}\n"
        "export function other() {\n  return 1;\n}\n"
    )
    text = "import { sealBox } from './crypto';\nsealBox(payload);\n"
    context = cross_file_context(repo / "app.js", text, sorted(repo.iterdir()), repo)
    assert context.splitlines()[1:] == [
        "1: const crypto = require('crypto');", "2: export function sealBox(data) {", "3:   const c = crypto.createCipheriv('aes-128-cbc', KEY, IV);",
        "4:   return c.update(data);", "5: }",
    ]


def test_a_long_wrapper_is_cut_and_the_whole_context_stays_within_budget(tmp_path):
    """One huge function must not crowd out every other definition, and the total stays capped."""
    repo = tmp_path / "repo"
    repo.mkdir()
    body = "".join(f"    step_{n} = hashlib.sha256(step_{n - 1}).digest()\n" for n in range(1, 200))
    (repo / "hashing.py").write_text("import hashlib\n\ndef derive(seed):\n" + body)
    text = "from hashing import derive\nkey = derive(b'x')\n"
    context = cross_file_context(repo / "app.py", text, sorted(repo.iterdir()), repo)
    assert len(context.splitlines()) == 1 + 1 + WRAPPER_LINES  # header, the def line, the capped body
    assert len(context) <= CONTEXT_CHARS


def test_secrets_inside_a_wrapper_are_withheld(tmp_path):
    """A wrapper often holds the key it signs with; that value must not leave the estate."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "signer.py").write_text(
        "import hmac\n\ndef sign_body(body):\n"
        '    secret = "s3cr3t-value"\n'
        '    token = "dGhpcy1pcy1hLWxvbmctb3BhcXVlLXRva2Vu"\n'
        "    return hmac.new(secret, body, 'sha256')\n"
    )
    text = "from signer import sign_body\nsig = sign_body(b'x')\n"
    context = cross_file_context(repo / "app.py", text, sorted(repo.iterdir()), repo)
    assert "hmac.new(secret, body, 'sha256')" in context
    assert "s3cr3t" not in context and "dGhpcy1p" not in context
