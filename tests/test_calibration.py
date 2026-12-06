"""Calibrated profile values must stay tied to their sources.

A calibrated value is only defensible in front of a client or regulator because of the document behind it.
These tests stop a value being edited while its recorded source still describes the old number, and stop a
new value appearing with no source at all. Changing a value therefore means rewriting its `sources` entry
and then updating PINS here, so the change shows up in review next to its justification.
"""
import hashlib
import json

import pytest

from qsentinel.knowledge import Profile, load_profile

CALIBRATED = ("financial_services", "telecom")


def values(profile: Profile) -> dict[str, object]:
    found: dict[str, object] = {
        "crqc_horizon_year": profile.crqc_horizon_year,
        "weights": profile.weights,
        "milestones": profile.milestones,
        "rubric": {k: o.model_dump() for k, o in profile.rubric.items()},
    }
    if profile.traffic is not None:  # the traffic weighting's calibration hook (#13): sourced like any other value
        found["traffic"] = profile.traffic.model_dump()
    for field in ("migration_years", "confidentiality_years"):
        for key, value in getattr(profile, field).items():
            found[f"{field}.{key}"] = value
    return found


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def fingerprint(profile: Profile) -> dict[str, tuple[str, str]]:
    """(value digest, source digest) for every calibrated value."""
    return {key: (_digest(json.dumps(value, sort_keys=True)), _digest(profile.sources.get(key, "")))
            for key, value in values(profile).items()}


# Regenerate after a reviewed change: the value and its source must both appear in the diff.
PINS = {
    'financial_services': {
        'crqc_horizon_year': ('9212e5e6ef41', 'd781938302d1'),
        'weights': ('3f85793a202c', 'ee8cb7ad7057'),
        'milestones': ('c76bb40b56ce', '6de4609feed1'),
        'rubric': ('44136fa355b3', '802599a1b962'),
        'migration_years.default': ('ef2d127de37b', 'a8b36b5d5ad4'),
        'migration_years.vendor_managed': ('2c624232cdd2', 'ee855dd3e366'),
        'confidentiality_years.public': ('5feceb66ffc8', 'e71f71fc6ad1'),
        'confidentiality_years.internal': ('7902699be42c', 'a27df85d8c51'),
        'confidentiality_years.confidential': ('4a44dc153642', 'ee41751f2158'),
        'confidentiality_years.restricted': ('b7a56873cd77', '93c9336f2bc7'),
    },
    'telecom': {
        'crqc_horizon_year': ('9212e5e6ef41', '0d7a71d92c7f'),
        'weights': ('e5de842ff1fe', 'ee8cb7ad7057'),
        'milestones': ('c76bb40b56ce', '6de4609feed1'),
        'rubric': ('44136fa355b3', '802599a1b962'),
        'migration_years.default': ('ef2d127de37b', 'd661d9b5fd5c'),
        'migration_years.vendor_managed': ('4a44dc153642', '45a95dd1e6d7'),
        'confidentiality_years.public': ('5feceb66ffc8', 'e71f71fc6ad1'),
        'confidentiality_years.internal': ('4e07408562be', 'c950f0de4e20'),
        'confidentiality_years.confidential': ('4a44dc153642', '05f931c7b764'),
        'confidentiality_years.restricted': ('f5ca38f748a1', '3d6664f0fdff'),
    },
}


def unjustified(now: dict[str, tuple[str, str]], pinned: dict[str, tuple[str, str]]) -> list[str]:
    """Keys whose value moved away from the pin while the source text stayed as pinned."""
    return [key for key, (value, source) in now.items()
            if key in pinned and value != pinned[key][0] and source == pinned[key][1]]


@pytest.mark.parametrize("name", CALIBRATED)
def test_every_calibrated_value_names_its_source(name):
    profile = load_profile(name)
    missing = [key for key in values(profile) if not profile.sources.get(key, "").strip()]
    assert not missing, f"{name}: no source recorded for {missing}"


@pytest.mark.parametrize("name", CALIBRATED)
def test_no_source_is_recorded_for_a_value_the_profile_does_not_have(name):
    profile = load_profile(name)
    assert set(profile.sources) <= set(values(profile)), f"{name}: stale sources {set(profile.sources) - set(values(profile))}"


@pytest.mark.parametrize("name", CALIBRATED)
def test_a_value_cannot_change_while_its_source_stays_the_same(name):
    now, pinned = fingerprint(load_profile(name)), PINS[name]
    stale = unjustified(now, pinned)
    assert not stale, f"{name}: {stale} changed but their `sources` entries did not"
    assert now == pinned, f"{name}: values or sources changed; update PINS once each source justifies its value"


def test_a_changed_value_with_an_unchanged_source_is_caught():
    # The guard above must fail for the case it exists for, not just pass on today's files.
    profile = load_profile("telecom")
    edited = profile.model_copy(update={"crqc_horizon_year": profile.crqc_horizon_year + 1})
    assert unjustified(fingerprint(edited), PINS["telecom"]) == ["crqc_horizon_year"]
    # Rewriting the source alongside the value is the accepted way to change it.
    resourced = edited.model_copy(update={"sources": {**edited.sources, "crqc_horizon_year": "new evidence"}})
    assert unjustified(fingerprint(resourced), PINS["telecom"]) == []
