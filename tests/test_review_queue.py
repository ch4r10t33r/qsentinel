"""The web review queue (issue #8).

It puts evidence from client systems in a browser and turns clicks into signed decisions, so it is held to the
same standard as the CLI and then some: it answers only its own sign-in, only on the address it was started on,
never renders evidence as markup, refuses a form posted from anywhere else, and checks the reviewer's role on
the server whatever the page offered.
"""

import http.client
import json
import re
import socket
import threading
from urllib.parse import urlencode

import pytest

from helpers import enrol_reviewer
from qsentinel import pipeline, review, reviewers
from qsentinel.engine.scoring import SCORING_VERSION
from qsentinel.models import Confidence, CryptoAsset, Exposure, Occurrence, Usage
from qsentinel.review_queue import Queue

HOSTILE = '<script>alert("x")</script>'
QUOTE_BREAK = '"><img src=x onerror=alert(1)>'


def engagement(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    finding = CryptoAsset(
        id="f1", system="pay", algorithm="RSA", usage=Usage.SIGNATURE, exposure=Exposure.VULNERABLE,
        confidence=Confidence.MEDIUM, discovery_methods=["code_analyst"], locations=["app.py:3"],
        evidence=[HOSTILE], observation_count=1, awaiting_review=True, review_note=QUOTE_BREAK,
        occurrences=[Occurrence(target="repo", location=f"app.py:3 {QUOTE_BREAK}", evidence=HOSTILE)])
    (out / "inventory.json").write_text(json.dumps([finding.model_dump(mode="json")]), encoding="utf-8")
    (out / "proposals.json").write_text(json.dumps([{"id": "p1", "system": "pay", "collector": "tls_endpoint",
                                                      "target": "api.example:443", "in_scope": True,
                                                      "rationale": HOSTILE}]), encoding="utf-8")
    (out / "run.json").write_text(json.dumps({"client_id": "acme", "generated": "2026-12-06T00:00:00+00:00",
                                              "pending_reviews": 1, "rubric": []}), encoding="utf-8")
    return out


class Client:
    def __init__(self, queue: Queue):
        self.queue, self.cookie = queue, ""

    def request(self, method, path, body=None, headers=None, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.queue.port, timeout=5)
        sent = {"Host": host or f"127.0.0.1:{self.queue.port}", **({"Cookie": self.cookie} if self.cookie else {}),
                **(headers or {})}
        conn.request(method, path, body=body, headers=sent)
        resp = conn.getresponse()
        text = resp.read().decode()
        conn.close()
        return resp, text

    def login(self):
        resp, _ = self.request("GET", f"/login?token={self.queue.login_token}")
        assert resp.status == 303
        self.cookie = resp.getheader("Set-Cookie").split(";")[0]
        return resp

    def csrf(self):
        _, page = self.request("GET", "/")
        return re.search(r'name="csrf" value="([^"]+)"', page).group(1)

    def post(self, path, fields, headers=None):
        if path == "/decide":  # the page each form is on, as a browser would send it
            fields = {"view": self.queue.view(), **fields}
        return self.request("POST", path, urlencode(fields),
                            {"Content-Type": "application/x-www-form-urlencoded", **(headers or {})})


@pytest.fixture
def serve(tmp_path):
    started = []

    def start(roles, reviewer_id="arao"):
        out = engagement(tmp_path) if not (tmp_path / "out").exists() else tmp_path / "out"
        key = tmp_path / f"{reviewer_id}.key"
        enrol_reviewer(out, tmp_path, reviewer_id, roles, f"Reviewer {reviewer_id}", key=key)
        queue = Queue(out, reviewers.signer(out, reviewer_id, key), port=0)
        threading.Thread(target=queue.serve, daemon=True).start()
        started.append(queue)
        return out, Client(queue)

    yield start
    for queue in started:
        queue.close()


def decisions(out):
    path = out / "decisions.jsonl"
    found = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []
    return [d for d in found if "event" not in d]  # enrolments are lines of the log too


def test_nothing_is_served_before_sign_in_and_the_link_works_once(serve):
    _, client = serve(["review"])
    token = client.queue.login_token
    assert client.request("GET", "/")[0].status == 401
    assert client.request("GET", "/login?token=wrong")[0].status == 403
    resp = client.login()
    assert "HttpOnly" in resp.getheader("Set-Cookie") and "SameSite=Strict" in resp.getheader("Set-Cookie")
    assert client.request("GET", "/")[0].status == 200
    again = Client(client.queue)
    assert again.request("GET", f"/login?token={token}")[0].status == 403  # the link may sit in browser history


def test_a_request_for_another_host_name_is_refused(serve):
    """DNS rebinding: a hostile page that points its own name at 127.0.0.1 sends its own Host header."""
    _, client = serve(["review"])
    client.login()
    assert client.request("GET", "/", host=f"evil.example:{client.queue.port}")[0].status == 421


def test_evidence_is_shown_beside_each_item_and_never_as_markup(serve):
    _, client = serve(["review", "scope"])
    client.login()
    resp, page = client.request("GET", "/")
    assert HOSTILE not in page and QUOTE_BREAK not in page
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" in page  # shown, as text
    assert "app.py:3 &quot;&gt;&lt;img src=x onerror=alert(1)&gt;" in page
    finding = page.split("Findings awaiting review")[1]
    assert "repo" in finding and "code_analyst" in finding  # where it was seen and what found it
    csp = resp.getheader("Content-Security-Policy")
    assert "default-src 'none'" in csp and "script-src" not in csp  # no script may run at all
    assert resp.getheader("X-Frame-Options") == "DENY"


def test_a_form_without_its_token_or_from_another_site_records_nothing(serve):
    out, client = serve(["review"])
    client.login()
    token = client.csrf()
    assert client.post("/decide", {"id": "f1", "verdict": "approve"})[0].status == 403
    assert client.post("/decide", {"id": "f1", "verdict": "approve", "csrf": "guess"})[0].status == 403
    assert client.post("/decide", {"id": "f1", "verdict": "approve", "csrf": token},
                       {"Origin": "https://evil.example"})[0].status == 403
    assert decisions(out) == []
    resp, _ = client.post("/decide", {"id": "f1", "verdict": "approve", "csrf": token},
                          {"Origin": f"http://127.0.0.1:{client.queue.port}"})
    assert resp.status == 303
    [d] = decisions(out)
    assert (d["subject_id"], d["reviewer"], d["role"]) == ("f1", "arao", "review") and d["sig"]


def test_roles_are_enforced_on_the_server_whatever_the_page_offers(serve):
    """A scope approver sees no finding buttons, but a hand-made post must still be refused."""
    out, client = serve(["scope"])
    client.login()
    _, page = client.request("GET", "/")
    assert "Needs the review role." in page
    token = client.csrf()
    resp, text = client.post("/decide", {"id": "f1", "verdict": "accept", "reason": "fine", "csrf": token})
    assert resp.status == 403 and "does not hold the review role" in text
    assert client.post("/signoff", {"csrf": token})[0].status == 403
    assert decisions(out) == []
    assert client.post("/decide", {"id": "p1", "verdict": "approve", "csrf": token})[0].status == 303
    assert [d["subject_type"] for d in decisions(out)] == ["target"]


def test_a_refused_decision_is_reported_on_the_page_not_recorded(serve):
    out, client = serve(["review"])
    client.login()
    client.post("/decide", {"id": "f1", "verdict": "accept", "reason": " ", "csrf": client.csrf()})
    _, page = client.request("GET", "/")
    assert 'class="flash error"' in page and "needs a reason" in page
    assert decisions(out) == []


def test_sign_off_from_the_queue_is_signed_and_still_refused_while_findings_wait(serve, monkeypatch):
    out, client = serve(["signoff"])
    client.login()
    client.post("/signoff", {"csrf": client.csrf()})
    _, page = client.request("GET", "/")
    assert "still await review" in page and decisions(out) == []

    run = json.loads((out / "run.json").read_text(encoding="utf-8"))
    report, registry = "> **DRAFT** not signed off\n# Report\n", reviewers.load(out)
    (out / "run.json").write_text(json.dumps({  # as assess would record it, with nothing left to review
        **run, "pending_reviews": 0, "report_sha256": review.report_digest(report), "scoring_version": SCORING_VERSION,
        "reviewers_root": {"engagement": registry.engagement, "fingerprint": registry.root}}), encoding="utf-8")
    (out / "report.md").write_text(report, encoding="utf-8")
    monkeypatch.setattr(pipeline, "rerender", lambda out: report)  # this engagement is a stub, never assessed
    client.post("/signoff", {"csrf": client.csrf()})
    [d] = decisions(out)
    assert d["subject_type"] == "report" and d["reviewer"] == "arao"
    assert (out / "report.md").read_text(encoding="utf-8").startswith(
        f"> **ISSUED** Signed off by Reviewer arao (reviewer arao, signed under root {reviewers.load(out).root})")


def test_the_queue_is_local_only_unless_remote_is_asked_for(tmp_path):
    out = engagement(tmp_path)
    key = tmp_path / "k"
    enrol_reviewer(out, tmp_path, "arao", ["review"], "A", key=key)
    signer = reviewers.signer(out, "arao", key)
    with pytest.raises(ValueError, match="local-only"):
        Queue(out, signer, host="0.0.0.0", port=0)


def test_the_queue_needs_enrolled_reviewers(tmp_path):
    out = engagement(tmp_path)
    with pytest.raises(ValueError, match="no enrolled reviewers"):
        reviewers.signer(out, "arao", tmp_path / "k")
    assert review.pending(out)[1]  # the engagement itself is fine


def test_a_non_ascii_token_cookie_or_form_token_is_refused_not_a_crash(serve):
    """Comparing secrets must not raise on what a client sends: a dropped connection is no refusal, and a token
    that crashes the comparison never gets a clear answer."""
    _, client = serve(["review"])
    assert client.request("GET", "/login?token=%C3%A9")[0].status == 403
    assert client.queue.login_token is not None  # the real link still works
    client.cookie = "qsentinel_queue=\xe9"
    assert client.request("GET", "/")[0].status == 401
    client.cookie = ""
    client.login()
    assert client.post("/decide", {"id": "f1", "verdict": "approve", "csrf": "\xe9"})[0].status == 403


def test_a_remote_queue_on_every_address_answers_the_machines_name_and_prints_a_usable_link(tmp_path):
    out = engagement(tmp_path)
    key = tmp_path / "k"
    enrol_reviewer(out, tmp_path, "arao", ["review"], "A", key=key)
    signer = reviewers.signer(out, "arao", key)
    queue = Queue(out, signer, host="0.0.0.0", port=0, allow_remote=True)
    try:
        assert {f"{socket.gethostname()}:{queue.port}", f"{socket.getfqdn()}:{queue.port}"} <= queue.hosts
        assert not any("0.0.0.0" in h for h in queue.hosts)
        assert queue.login_url.startswith(f"http://{socket.gethostname()}:{queue.port}/login?token=")
    finally:
        queue.server.server_close()
    queue = Queue(out, signer, host="0.0.0.0", port=0, allow_remote=True, public_host="review.example")
    try:
        assert queue.hosts == {f"{h}:{queue.port}" for h in ("review.example", "localhost", "127.0.0.1", "[::1]")}
        assert queue.login_url.startswith(f"http://review.example:{queue.port}/login?token=")
    finally:
        queue.server.server_close()


def test_a_decision_made_on_a_page_older_than_the_assessment_is_refused(serve):
    """An acceptance or rejection records the files the finding is seen in. Made from a page shown before assess
    was re-run, it would cover files the reviewer never saw."""
    out, client = serve(["review"])
    client.login()
    _, page = client.request("GET", "/")
    shown = re.search(r'name="view" value="([^"]+)"', page).group(1)
    inventory = json.loads((out / "inventory.json").read_text(encoding="utf-8"))
    inventory[0]["occurrences"].append({"target": "repo", "location": "other.py:9", "evidence": "x"})
    (out / "inventory.json").write_text(json.dumps(inventory), encoding="utf-8")  # assess re-ran meanwhile
    client.post("/decide", {"id": "f1", "verdict": "reject", "reason": "", "csrf": client.csrf(), "view": shown})
    _, page = client.request("GET", "/")
    assert "The assessment changed since this page was shown" in page and decisions(out) == []
    client.post("/decide", {"id": "f1", "verdict": "reject", "reason": "", "csrf": client.csrf(),
                            "view": re.search(r'name="view" value="([^"]+)"', page).group(1)})
    assert [d["files"] for d in decisions(out)] == [[["repo", "app.py"], ["repo", "other.py"]]]
