"""The web review queue (issue #8): pending targets and findings with their evidence, for one signed-in reviewer.

Run by the reviewer on their own machine with their own key (``qsentinel queue <dir> --as <id> --key <file>``),
so every decision made in the browser is signed exactly as one made with ``decide``. Local-only by default.

Defences, all server-side:
- Sign-in: a single-use token printed on the terminal is exchanged for a session cookie (HttpOnly,
  SameSite=Strict). No page or action works without the session.
- Host check: only the address it was started on is answered, so a hostile page cannot reach it through DNS
  rebinding.
- CSRF: every form carries a per-session token, checked in constant time, and a cross-site Origin is refused.
- Roles: each action is checked against the reviewer's roles before anything is recorded, and again by the
  decision store, whatever the page showed.
- Output: every value from the evidence, the knowledge base or a person is HTML-escaped, and the
  Content-Security-Policy allows no script at all.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
import socket
import threading
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import review
from .decisions import DecisionStore
from .reviewers import RoleError, Signer

COOKIE = "qsentinel_queue"
MAX_BODY = 64 * 1024
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                               "frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
CSS = """body{font:14px/1.45 system-ui,sans-serif;max-width:1100px;margin:0 auto;padding:20px;color:#1f1f1f}
h1{font-size:20px}h2{font-size:16px;margin-top:28px}.item{border:1px solid #ddd;border-radius:6px;padding:12px;margin:12px 0}
.grid{display:grid;grid-template-columns:minmax(260px,1fr) 2fr;gap:16px}table{border-collapse:collapse;width:100%}
td,th{border-bottom:1px solid #eee;padding:3px 6px;text-align:left;vertical-align:top;font-size:13px}
code{word-break:break-all}.muted{color:#666}.flash{padding:8px 12px;background:#f3f3f3;border-left:4px solid #2370cd}
.flash.error{border-color:#dc3c3d}textarea{width:100%;min-height:3em}button{margin:4px 6px 0 0}"""


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _unspecified(host: str) -> bool:
    try:
        return ipaddress.ip_address(host.strip("[]")).is_unspecified
    except ValueError:
        return False


def _bracket(host: str) -> str:
    """An IPv6 address as it appears in a URL or Host header."""
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _same(a: str, b: str) -> bool:
    """Constant-time comparison of two secrets as bytes: a str holding non-ASCII would make compare_digest raise."""
    return hmac.compare_digest(a.encode("utf-8", "surrogateescape"), b.encode("utf-8", "surrogateescape"))


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def _table(header: list[str], rows: list[list]) -> str:
    head = "".join(f"<th>{_e(h)}</th>" for h in header)
    body = "".join("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


class Queue:
    """The state behind the pages: one reviewer, their sessions, and the engagement directory."""

    def __init__(self, out: Path, signer: Signer, host: str = "127.0.0.1", port: int = 8765,
                 allow_remote: bool = False, public_host: str | None = None):
        if not _loopback(host) and not allow_remote:
            raise ValueError(f"{host} is not a loopback address: the queue is local-only unless --allow-remote is "
                             "given (and then it is plain HTTP: put it behind TLS)")
        self.out, self.signer = Path(out), signer
        self.login_token: str | None = secrets.token_urlsafe(32)
        self.sessions: dict[str, dict] = {}  # session id -> {"csrf": token, "flash": (kind, text) | None}
        self.lock = threading.Lock()
        self.server = ThreadingHTTPServer((host, port), _handler(self))
        self.host, self.port = host, self.server.server_address[1]
        # The names a browser may use to reach it, and so the Host headers it answers. Listening on every address
        # (0.0.0.0), nobody browses to that address: the machine's own names are used, or the one given.
        if _loopback(host):
            names = {host, "localhost", "127.0.0.1", "[::1]"}
        elif _unspecified(host):
            names = {public_host} if public_host else {socket.gethostname(), socket.getfqdn()}
            names |= {"localhost", "127.0.0.1", "[::1]"}
        else:
            names = {host} | ({public_host} if public_host else set())
        self.hosts = {f"{_bracket(h)}:{self.port}" for h in names if h}
        self.link_host = public_host or (socket.gethostname() if _unspecified(host) else host)

    @property
    def login_url(self) -> str:
        return f"http://{_bracket(self.link_host)}:{self.port}/login?token={self.login_token}"

    def serve(self) -> None:
        self.server.serve_forever()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    # --- actions ---

    def subject_type(self, subject_id: str) -> str | None:
        if any(p["id"] == subject_id for p in review.load_proposals(self.out)):
            return "target"
        inventory = self.out / "inventory.json"
        if inventory.exists() and any(a["id"] == subject_id for a in json.loads(inventory.read_text(encoding="utf-8"))):
            return "finding"
        return None

    def view(self) -> str:
        """What a decision form was shown against: the assessment's findings and the proposed targets. A ruling
        records the files the finding is seen in when it is made, so it must be the page the reviewer saw."""
        digest = hashlib.sha256()
        for name in ("inventory.json", "proposals.json"):
            path = self.out / name
            digest.update(path.read_bytes() if path.exists() else b"")
            digest.update(b"\0")
        return digest.hexdigest()

    def decide(self, subject_id: str, verdict: str, reason: str, view: str | None = None) -> str:
        if view is not None and not _same(view, self.view()):
            raise ValueError("The assessment changed since this page was shown (assess was re-run); nothing was "
                             "recorded. Review the finding again on the reloaded page.")
        kind = self.subject_type(subject_id)
        if kind is None:
            raise ValueError(f"no proposed target or finding with id {subject_id}")
        self.signer.require(kind)  # before anything is read from the form further or written
        if verdict == "accept":
            d = review.accept(self.out, subject_id, self.signer.reviewer.name, reason, signer=self.signer)
        elif verdict in ("approve", "reject"):
            d = review.decide(self.out, subject_id, verdict == "approve", self.signer.reviewer.name, reason,
                              signer=self.signer)
        else:
            raise ValueError(f"unknown verdict {verdict}")
        follow_up = "collect" if d.subject_type == "target" else "assess"
        return f"Recorded and signed: {d.subject_type} {d.subject_id} {verdict}. Re-run `{follow_up}` to apply it."

    def signoff(self) -> str:
        self.signer.require("report")
        review.signoff(self.out, self.signer.reviewer.name, signer=self.signer)
        return "Report issued."

    # --- pages ---

    def page(self, session: dict) -> str:
        r = self.signer.reviewer
        flash = ""
        if session.get("flash"):
            kind, text = session.pop("flash")
            flash = f'<p class="flash {_e(kind)}">{_e(text)}</p>'
        targets, findings = review.pending(self.out)
        store = DecisionStore(self.out)
        recorded = {**store.latest("target"), **store.latest("finding")}
        run_file = self.out / "run.json"
        run = json.loads(run_file.read_text(encoding="utf-8")) if run_file.exists() else {}
        parts = [
            f"<h1>Review queue: {_e(run.get('client_id', self.out.name))}</h1>",
            f'<p class="muted">Signed in as {_e(r.name)} ({_e(r.id)}), roles: {_e(", ".join(r.roles))}. '
            "Each decision is signed with your enrolled key. The queue shows the last assessment"
            f"{' of ' + _e(run['generated']) if run.get('generated') else ''}; a decision applies when it is re-run.</p>",
            flash,
            f"<h2>Proposed targets awaiting approval ({len(targets)})</h2>",
            *(self._target(p, session, recorded.get(p["id"])) for p in targets),
            f"<h2>Findings awaiting review ({len(findings)})</h2>",
            *(self._finding(a, session, recorded.get(a["id"])) for a in findings),
            self._signoff(run, session),
        ]
        return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>qsentinel review queue</title>'
                f"<style>{CSS}</style></head><body>{''.join(parts)}</body></html>")

    def _form(self, session: dict, action: str, fields: dict[str, str], buttons: list[tuple[str, str]],
              reason: bool = True) -> str:
        hidden = "".join(f'<input type="hidden" name="{_e(k)}" value="{_e(v)}">'
                         for k, v in {"csrf": session["csrf"], **fields}.items())
        text = '<label>Reason<textarea name="reason"></textarea></label>' if reason else ""
        press = "".join(f'<button type="submit" name="verdict" value="{_e(v)}">{_e(label)}</button>'
                        for v, label in buttons)
        return f'<form method="post" action="{_e(action)}">{hidden}{text}{press}</form>'

    def _since(self, d) -> str:
        return (f'<p class="muted">Recorded since the last assessment: {_e(d.ruling)} by {_e(d.by)} on '
                f"{_e(d.at[:10])}. Re-run assess to apply it.</p>") if d else ""

    def _target(self, p: dict, session: dict, decided) -> str:
        actions = (self._form(session, "/decide", {"id": p["id"], "view": self.view()},
                              [("approve", "Approve"), ("reject", "Reject")])
                   if self.signer.may("target") else '<p class="muted">Needs the scope role.</p>')
        scope = "in scope" if p.get("in_scope") else "OUTSIDE THE AUTHORISED SCOPE: cannot be approved"
        return (f'<div class="item"><b>{_e(p["system"])} / {_e(p["collector"])} / <code>{_e(p["target"])}</code></b>'
                f' <span class="muted">{_e(p["id"])}, {_e(scope)}</span><p>{_e(p.get("rationale", ""))}</p>'
                f"{self._since(decided)}{actions}</div>")

    def _finding(self, a: dict, session: dict, decided) -> str:
        facts = [
            ["System", a["system"]], ["Algorithm", a["algorithm"] + (f" ({a['key_bits']} bits)" if a.get("key_bits") else "")],
            ["Usage", a["usage"]], ["Protocol", a.get("protocol") or "-"], ["Kind", a.get("kind", "")],
            ["Priority", f"{a.get('priority', '')} (score {a.get('risk_score', 0)})"],
            ["Found by", ", ".join(a.get("discovery_methods", []))],
            ["Package", (a["package"]["name"] + " " + (a["package"].get("version") or "")) if a.get("package") else "-"],
            ["Why it waits", a.get("review_note", "")],
        ]
        seen = a.get("occurrences") or [{"target": "", "location": loc, "evidence": "", "count": 1} for loc in a["locations"]]
        evidence = _table(["Target", "Location", "What matched", "Count"],
                          [[o["target"], o["location"], o["evidence"], o.get("count", 1)] for o in seen])
        if self.signer.may("finding"):
            buttons = [("approve", "Confirm (real)"), ("reject", "Reject (false positive)")]
            if a.get("kind") != "runtime":
                buttons.append(("accept", "Accept the risk (reason required)"))
            actions = self._form(session, "/decide", {"id": a["id"], "view": self.view()}, buttons)
        else:
            actions = '<p class="muted">Needs the review role.</p>'
        return (f'<div class="item"><b>{_e(a["system"])}: {_e(a["algorithm"])} ({_e(a["usage"])})</b> '
                f'<span class="muted">{_e(a["id"])}</span><div class="grid"><div>{_table(["", ""], facts)}</div>'
                f"<div>{evidence}</div></div>{self._since(decided)}{actions}</div>")

    def _signoff(self, run: dict, session: dict) -> str:
        if not self.signer.may("report"):
            return ""
        waiting = run.get("pending_reviews", "unknown")
        return ("<h2>Sign-off</h2>"
                f"<p>Findings awaiting review in the last assessment: {_e(waiting)}. Sign-off is refused while any "
                "finding awaits review or a reviewer-rated rubric activity is unrated.</p>"
                + self._form(session, "/signoff", {}, [("signoff", "Sign off and issue the report")], reason=False))


def _handler(queue: Queue) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "qsentinel-queue"
        sys_version = ""

        def log_message(self, format: str, *args) -> None:  # noqa: A002 - the base class's name
            pass  # requests carry the sign-in token and finding ids; the terminal is not a log

        def _send(self, status: int, body: str = "", headers: dict[str, str] | None = None) -> None:
            data = body.encode("utf-8")
            self.send_response(status)
            for k, v in {**HEADERS, "Content-Type": "text/html; charset=utf-8", "Content-Length": str(len(data)),
                         **(headers or {})}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _refuse(self, status: int, why: str) -> None:
            self._send(status, f"<!doctype html><title>{status}</title><p>{_e(why)}</p>")

        def _session(self) -> dict | None:
            for part in self.headers.get("Cookie", "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == COOKIE:
                    with queue.lock:
                        for sid, session in queue.sessions.items():
                            if _same(sid, value):
                                return session
            return None

        def _host_ok(self) -> bool:
            return self.headers.get("Host", "") in queue.hosts

        def do_GET(self) -> None:  # noqa: N802 - http.server's name
            if not self._host_ok():
                return self._refuse(421, "unexpected Host")
            url = urlsplit(self.path)
            if url.path == "/login":
                token = parse_qs(url.query).get("token", [""])[0]
                with queue.lock:
                    good = queue.login_token is not None and _same(token, queue.login_token)
                    if good:
                        queue.login_token = None  # single use: the URL may sit in a browser's history
                        sid = secrets.token_urlsafe(32)
                        queue.sessions[sid] = {"csrf": secrets.token_urlsafe(32), "flash": None}
                if not good:
                    return self._refuse(403, "This sign-in link is not valid or was already used. Restart the "
                                             "queue for a new one.")
                return self._send(303, headers={"Location": "/", "Set-Cookie":
                                                f"{COOKIE}={sid}; HttpOnly; SameSite=Strict; Path=/"})
            session = self._session()
            if session is None:
                return self._refuse(401, "Not signed in: open the sign-in link printed when the queue started.")
            if url.path != "/":
                return self._refuse(404, "Not found")
            try:
                page = queue.page(session)
            except ValueError as exc:  # a refused decision log, for one
                return self._refuse(500, str(exc))
            self._send(200, page)

        def do_POST(self) -> None:  # noqa: N802
            if not self._host_ok():
                return self._refuse(421, "unexpected Host")
            session = self._session()
            if session is None:
                return self._refuse(401, "Not signed in")
            origin = self.headers.get("Origin")
            if origin is not None and urlsplit(origin).netloc not in queue.hosts:
                return self._refuse(403, "cross-site request refused")
            if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/x-www-form-urlencoded":
                return self._refuse(415, "form posts only")
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return self._refuse(400, "bad Content-Length")
            if not 0 <= length <= MAX_BODY:
                return self._refuse(413, "too large")
            form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace"),
                                                 keep_blank_values=True).items()}
            if not _same(form.get("csrf", ""), session["csrf"]):
                return self._refuse(403, "missing or wrong form token; reload the queue")
            path = urlsplit(self.path).path
            try:
                with queue.lock:
                    if path == "/decide":
                        message = ("ok", queue.decide(form.get("id", ""), form.get("verdict", ""),
                                                      form.get("reason", ""), form.get("view", "")))
                    elif path == "/signoff":
                        message = ("ok", queue.signoff())
                    else:
                        return self._refuse(404, "Not found")
            except RoleError as exc:
                return self._refuse(403, str(exc))
            except ValueError as exc:
                message = ("error", str(exc))
            session["flash"] = message
            self._send(303, headers={"Location": "/"})

    return Handler

