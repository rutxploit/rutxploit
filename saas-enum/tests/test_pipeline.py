"""Unit tests for the pure (non-network) pipeline stages."""

from __future__ import annotations

from pathlib import Path

import pytest

from saas_enum.fingerprint import classify, extract_title
from saas_enum.models import Candidate, State, Tenancy
from saas_enum.permute import load_transforms, permute
from saas_enum.registry import RegistryError, load_registry
from saas_enum.resolve import build_targets
from saas_enum.scope import ScopeError, assert_in_scope
from saas_enum.seeds import registrable_name

ROOT = Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "registry"


# --- registry ---------------------------------------------------------------

def test_registry_loads_and_is_nonempty():
    platforms = load_registry(REGISTRY)
    assert len(platforms) >= 50
    ids = {p.id for p in platforms}
    assert {"looker", "atlassian", "aws_s3", "lever"} <= ids


def test_registry_no_duplicate_ids():
    # load_registry raises on dup ids; if it loaded, ids are unique.
    platforms = load_registry(REGISTRY)
    ids = [p.id for p in platforms]
    assert len(ids) == len(set(ids))


def test_registry_rejects_pattern_without_placeholder(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "- id: x\n  name: X\n  category: c\n  tenancy: subdomain\n"
        "  patterns: ['https://no-placeholder.example.com']\n"
    )
    with pytest.raises(RegistryError):
        load_registry(tmp_path)


def test_tenancy_path_detection():
    platforms = {p.id: p for p in load_registry(REGISTRY)}
    lever = platforms["lever"]
    assert lever.tenancy == Tenancy.PATH
    assert lever.is_path_based(lever.patterns[0])
    looker = platforms["looker"]
    assert not looker.is_path_based(looker.patterns[0])


# --- permutation ------------------------------------------------------------

def test_permute_includes_raw_and_variants():
    transforms = {"separators": ["", "-"], "suffixes": ["corp", "dev"], "prefixes": ["staging"]}
    cands = {c.tenant for c in permute(["acme"], transforms)}
    assert "acme" in cands
    assert "acmecorp" in cands
    assert "acme-corp" in cands
    assert "acme-dev" in cands
    assert "staging-acme" in cands


def test_permute_dedupes_and_validates():
    transforms = {"separators": [""], "suffixes": [], "prefixes": []}
    cands = permute(["ACME!!", "acme"], transforms)
    tenants = [c.tenant for c in cands]
    assert tenants.count("acme") == 1


def test_permute_respects_cap():
    transforms = load_transforms(ROOT / "wordlists" / "transforms.yaml")
    cands = permute(["acme"], transforms, max_candidates=10)
    assert len(cands) == 10
    assert cands[0].tenant == "acme"  # seed survives the cap


# --- build_targets ----------------------------------------------------------

def test_build_targets_subdomain_and_path():
    platforms = {p.id: p for p in load_registry(REGISTRY)}
    looker_urls = build_targets(Candidate("acme"), platforms["looker"])
    assert "https://acme.cloud.looker.com" in looker_urls
    lever_urls = build_targets(Candidate("acme"), platforms["lever"])
    assert "https://jobs.lever.co/acme" in lever_urls


# --- classify ---------------------------------------------------------------

def _platform(pid="looker"):
    return {p.id: p for p in load_registry(REGISTRY)}[pid]


def test_classify_exposed():
    p = _platform()
    f = classify("https://acme.cloud.looker.com", p, 200,
                 {"server": "nginx"}, "<title>Acme Looker</title> Looker dashboard")
    assert f.real is True
    assert f.state == State.EXPOSED.value
    assert f.title == "Acme Looker"


def test_classify_gated():
    p = _platform()
    f = classify("https://acme.cloud.looker.com", p, 403, {}, "Looker access denied")
    assert f.real is True
    assert f.state == State.GATED.value


def test_classify_negative_marker_vetoes():
    p = _platform("pagerduty")
    f = classify("https://acme.pagerduty.com", p, 200, {},
                 "This subdomain is available for registration")
    assert f.real is False


def test_classify_no_positive_fingerprint_is_not_real():
    p = _platform()
    f = classify("https://acme.cloud.looker.com", p, 200, {}, "totally unrelated page")
    assert f.real is False


def test_extract_title():
    assert extract_title("<title> Hello  World </title>") == "Hello World"
    assert extract_title("no title here") == ""


# --- scope ------------------------------------------------------------------

def test_scope_allows_listed(tmp_path):
    s = tmp_path / "scope.yaml"
    s.write_text("authorized:\n  - acme.com\n")
    assert_in_scope("acme.com", s)            # exact
    assert_in_scope("www.acme.com", s)        # subdomain of registrable


def test_scope_refuses_unlisted(tmp_path):
    s = tmp_path / "scope.yaml"
    s.write_text("authorized:\n  - acme.com\n")
    with pytest.raises(ScopeError):
        assert_in_scope("evil.com", s)


def test_scope_missing_file_raises(tmp_path):
    with pytest.raises(ScopeError):
        assert_in_scope("acme.com", tmp_path / "nope.yaml")


# --- seeds ------------------------------------------------------------------

def test_registrable_name_handles_multipart_tld():
    assert registrable_name("acme.co.uk") == "acme"
    assert registrable_name("acme.com") == "acme"
    assert registrable_name("sub.acme.com") == "acme"
