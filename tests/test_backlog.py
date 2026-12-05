"""The backlog is what a delivery team works from, so it must contain every finding that needs work,
nothing that does not, and group findings one change fixes into one item, cheapest route first."""

import csv
import io
import json
import subprocess
import sys

from helpers import REPO, TODAY, run, system
from qsentinel import pipeline, review
from qsentinel.models import Confidence, CryptoAsset, FixRoute, Priority, Review, Usage
from qsentinel.report import backlog

BOTH = [{"collector": "source_code", "target": str(REPO)}, {"collector": "dependencies", "target": str(REPO)}]


def _assets(out):
    return [CryptoAsset(**a) for a in json.loads((out / "inventory.json").read_text())]


def test_one_item_per_change_and_cheaper_routes_first_at_equal_urgency(tmp_path):
    _, _, out = run(tmp_path, [system(targets=BOTH)])
    work = backlog.items(_assets(out))
    keys = [(i["system"], i["fix_route"], i["owner"]) for i in work]
    assert len(keys) == len(set(keys))
    assert [i["fix_route"] for i in work] == [FixRoute.DEPENDENCY_UPGRADE.value, FixRoute.CODE_CHANGE.value]
    assert all(i["priority"] == "high" for i in work)


def test_every_finding_that_needs_work_is_in_exactly_one_item_and_nothing_else_is(tmp_path):
    _, _, out = run(tmp_path, [system(targets=BOTH)])
    assets = _assets(out)
    needs_work = {a.id for a in assets if a.risk_score > 0}
    ids = [fid for i in backlog.items(assets) for fid in i["finding_ids"]]
    assert sorted(ids) == sorted(needs_work)
    assert not any(a.id in ids for a in assets if a.risk_score == 0)  # e.g. AES-256: nothing to migrate


def test_dismissed_findings_create_no_work_and_unconfirmed_ones_are_labelled(tmp_path):
    _, _, out = run(tmp_path, [system()])
    md5 = next(a for a in _assets(out) if a.algorithm == "MD5")
    review.decide(out, md5.id, approved=False, by="Asha Rao", reason="checksum only, not security")
    pipeline.assess(out, today=TODAY)
    work = backlog.items(_assets(out))
    assert md5.id not in {fid for i in work for fid in i["finding_ids"]}
    unconfirmed = [i for i in work if "awaiting review" in i["description"]]
    assert unconfirmed and all("awaiting-review" in i["labels"] for i in unconfirmed)


def test_csv_imports_with_one_row_per_item_and_every_location(tmp_path):
    _, _, out = run(tmp_path, [system()])
    assets = _assets(out)
    work = backlog.items(assets)
    rows = list(csv.DictReader(io.StringIO(backlog.to_csv(work))))
    assert len(rows) == len(work)
    described = "\n".join(r["Description"] for r in rows)
    for a in assets:
        if a.risk_score > 0:
            assert all(loc in described for loc in a.locations)


def asset(id, system="payments", route=FixRoute.CODE_CHANGE, priority=Priority.HIGH, risk=60.0, **extra):
    return CryptoAsset(**{
        "id": id, "system": system, "algorithm": "RSA", "usage": Usage.KEY_EXCHANGE, "confidence": Confidence.HIGH,
        "discovery_methods": ["source_code"], "locations": [f"src/{id}.py:1"], "evidence": ["rsa"],
        "observation_count": 1, "risk_score": risk, "priority": priority, "fix_route": route,
        "fix_owner": f"{system} team",
    } | extra)


def _ids(work):
    return {fid for i in work for fid in i["finding_ids"]}


def test_test_code_creates_no_work_even_when_it_scores():
    """Risk in tests or examples ships nowhere; a ticket for it is noise the team learns to ignore."""
    assert _ids(backlog.items([asset("shipped"), asset("in-tests", non_production=True)])) == {"shipped"}


def test_a_persons_dismissal_removes_work_on_its_own_not_only_through_the_score():
    """`dismissed` is the rule, not the zero score assess happens to give it: a dismissed finding that still
    carries risk (e.g. an inventory scored by an older version) must not reach the tracker."""
    gone = asset("dismissed", review=Review.FALSE_POSITIVE, decided_by="Asha Rao")
    advice = asset("agent-says-fp", review=Review.FALSE_POSITIVE, awaiting_review=True)  # only a person can clear
    assert _ids(backlog.items([asset("kept"), gone, advice])) == {"kept", "agent-says-fp"}


def test_urgency_orders_items_before_the_cheapness_of_the_route():
    """A critical finding that needs a code change outranks a high one fixed by configuration."""
    work = backlog.items([asset("cfg", route=FixRoute.CONFIGURATION),
                          asset("code", route=FixRoute.CODE_CHANGE, priority=Priority.CRITICAL, risk=95)])
    assert [i["fix_route"] for i in work] == ["code_change", "configuration"]


def test_an_item_takes_its_priority_from_its_most_urgent_finding_and_lists_it_first():
    work = backlog.items([asset("a-low", priority=Priority.LOW, risk=20),
                          asset("b-crit", priority=Priority.CRITICAL, risk=90)])
    assert work[0]["priority"] == "critical"
    assert work[0]["finding_ids"] == ["b-crit", "a-low"]


def test_a_huge_item_stays_importable_and_points_at_the_inventory_for_the_rest():
    """Jira and Excel reject or truncate cells past 32,767 characters, which breaks the import."""
    many = asset("monorepo", locations=[f"services/svc{n}/crypto/handshake.py:{n}" for n in range(5000)])
    item = backlog.items([many])[0]
    for text in (item["description"], next(csv.DictReader(io.StringIO(backlog.to_ado([item]))))["Description"]):
        assert len(text) < 32_767
    assert "more location(s); see inventory.json (finding ids monorepo)" in item["description"]
    shown = item["description"].count("  - services/")
    assert 0 < shown < 5000 and f"and {5000 - shown} more" in item["description"]


def test_hostile_manifest_values_cannot_become_spreadsheet_formulas():
    """People open the CSV in Excel before importing it; a cell starting with = runs as a formula."""
    item = backlog.items([asset("x", system='=HYPERLINK("http://x","c")')])
    for text in (backlog.to_csv(item), backlog.to_ado(item)):
        for row in csv.reader(io.StringIO(text)):
            assert not any(cell[:1] in "=+-@\t\r" for cell in row if cell)


def test_azure_devops_gets_a_work_item_type_numeric_priority_and_semicolon_tags():
    """ADO rejects a file without Work Item Type and maps Priority only as 1-4."""
    work = backlog.items([asset(p.value, system=p.value, priority=p, hndl_exposed=True) for p in Priority])
    rows = list(csv.DictReader(io.StringIO(backlog.to_ado(work))))
    assert list(rows[0]) == backlog.ADO_COLUMNS
    assert [(r["Title"].split(":")[0], r["Priority"]) for r in rows] == [
        ("critical", "1"), ("high", "2"), ("medium", "3"), ("low", "4")]
    assert all(r["Work Item Type"] == "Task" and r["Tags"] == "qsentinel; code-change; hndl" for r in rows)


def _cli(*argv):
    return subprocess.run([sys.executable, "-m", "qsentinel.cli", "backlog", *map(str, argv)],
                          capture_output=True, text=True)


def test_the_command_never_overwrites_the_engagement_or_an_existing_file(tmp_path):
    """Overwriting inventory.json with the backlog breaks decide, signoff and every later backlog."""
    _, _, out = run(tmp_path, [system()])
    before = (out / "inventory.json").read_text()
    for target in ("inventory.json", "INVENTORY.json", "report.md", "decisions.jsonl", "history/backlog.csv"):
        result = _cli(out, "-o", out / target, "--force")
        assert result.returncode == 1 and "engagement's own files" in result.stderr, target
    assert (out / "inventory.json").read_text() == before

    existing = tmp_path / "backlog.csv"
    existing.write_text("someone's spreadsheet")
    assert "already exists" in _cli(out, "-o", existing).stderr
    assert existing.read_text() == "someone's spreadsheet"
    assert _cli(out, "-o", existing, "--force").returncode == 0
    assert _cli(out, "-o", tmp_path / "missing" / "b.csv").stderr.startswith("error: no directory")


def test_the_command_picks_the_format_from_the_extension_or_the_flag(tmp_path):
    _, _, out = run(tmp_path, [system()])
    assert _cli(out, "-o", tmp_path / "b.JSON").returncode == 0
    assert json.loads((tmp_path / "b.JSON").read_text(encoding="utf-8"))
    assert _cli(out, "-o", tmp_path / "b.csv").returncode == 0
    assert (tmp_path / "b.csv").read_bytes().startswith(",".join(backlog.COLUMNS).encode() + b"\r\n")
    assert _cli(out, "-o", tmp_path / "ado.csv", "--format", "ado").returncode == 0
    assert (tmp_path / "ado.csv").read_text(encoding="utf-8").startswith("Work Item Type,")
    assert _cli(out, "-o", out / "backlog.csv").returncode == 0  # a new file beside the artefacts is fine


def test_the_command_refuses_while_a_ruling_awaits_reassessment(tmp_path):
    """`decide` says re-run assess; exporting before that would ship work a person has already dismissed."""
    _, _, out = run(tmp_path, [system()])
    md5 = next(a for a in _assets(out) if a.algorithm == "MD5")
    review.decide(out, md5.id, approved=False, by="Asha Rao", reason="checksum only")
    result = _cli(out, "-o", tmp_path / "b.csv")
    assert result.returncode == 1 and md5.id in result.stderr and "assess" in result.stderr
    pipeline.assess(out, today=TODAY)
    assert _cli(out, "-o", tmp_path / "b.csv").returncode == 0
