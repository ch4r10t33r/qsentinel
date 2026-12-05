"""The backlog is what a delivery team works from, so it must contain every finding that needs work,
nothing that does not, and group findings one change fixes into one item, cheapest route first."""

import csv
import io
import json

from helpers import REPO, TODAY, run, system
from qsentinel import pipeline, review
from qsentinel.models import CryptoAsset, FixRoute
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
