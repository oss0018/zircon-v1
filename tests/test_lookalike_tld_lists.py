"""
Look-alike Domains: TLD presets, large (>8,000) variant sets and scan DNS handling.

Covers the TLD List dropdown (no duplicate modes, every mode really swaps onto the
TLDs it advertises), the variant cap and the helpers a scan of thousands of
variants depends on.
"""
import asyncio
import builtins
import importlib
import re
import socket
import sys
import time
import types
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from app.api import lookalike as lookalike_api
from app.api.auth import get_current_user
from app.database import _migrate_lookalike_rules
from app.main import app
from app.services.lookalike import generators
from app.services.lookalike.generators import (
    DEFAULT_MAX_VARIANTS,
    MAX_VARIANTS_LIMIT,
    TLD_LIST_ALIASES,
    TLD_LISTS,
    TLD_TOP100,
    GenerationConfig,
    PermutationEngine,
    canonical_tld_list,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
INDEX_HTML = REPO_ROOT / "app" / "static" / "index.html"
LOOKALIKE_JS = REPO_ROOT / "app" / "static" / "js" / "lookalike_domains.js"
PREVIEW_URL = "/api/v1/lookalike/preview"
CATEGORY_PRESETS = (
    "generic", "country_code", "sponsored", "restricted_generic",
    "infrastructure", "test", "idn",
)


def _generate(domain, **config):
    return PermutationEngine(GenerationConfig(**config)).generate_and_filter(domain)


# -- TLD presets ---------------------------------------------------------------

def test_tld_presets_never_list_the_same_tlds_twice():
    """The old "full1500" mode was a copy of "all"; two modes must never be identical."""
    assert "full1500" not in TLD_LISTS
    owners = {}
    for name, tlds in TLD_LISTS.items():
        assert len(tlds) == len(set(tlds)), f"{name} repeats a TLD"
        key = frozenset(tlds)
        assert key not in owners, f"{name} is identical to {owners[key]}"
        owners[key] = name


def test_legacy_preset_names_resolve_to_a_current_preset():
    assert canonical_tld_list("full1500") == "all"
    assert canonical_tld_list("  ALL ") == "all"
    assert canonical_tld_list("bogus") is None
    assert canonical_tld_list(None) is None
    assert set(TLD_LIST_ALIASES.values()) <= set(TLD_LISTS)


def test_all_preset_covers_every_category_and_leads_with_the_most_abused_tlds():
    assert set(TLD_LISTS["all"]) == set().union(*(TLD_LISTS[name] for name in CATEGORY_PRESETS))
    assert (
        set(TLD_LISTS["top30"]) <= set(TLD_LISTS["top100"])
        <= set(TLD_LISTS["top500"]) <= set(TLD_LISTS["all"])
    )
    # Typo, keyword and homoglyph variants only use the first 10-20 TLDs of a preset.
    assert TLD_LISTS["all"][: len(TLD_TOP100)] == TLD_TOP100


@pytest.mark.parametrize("preset", sorted(TLD_LISTS))
def test_every_preset_swaps_the_brand_onto_all_of_its_tlds(preset):
    result = _generate("acme.com", tld_list=preset, max_variants=MAX_VARIANTS_LIMIT)
    swapped = {v["tld"] for v in result.variants if v["label"] == "acme"}
    assert set(TLD_LISTS[preset]) - {"com"} <= swapped
    assert result.truncated == 0


def test_idn_tld_swaps_are_flagged_with_their_unicode_form():
    result = _generate("acme.com", tld_list="idn", max_variants=MAX_VARIANTS_LIMIT)
    swaps = [v for v in result.variants if v["label"] == "acme" and v["tld"] in TLD_LISTS["idn"]]
    assert len(swaps) == len(TLD_LISTS["idn"])
    assert all(v["is_idn"] and v["unicode_form"] for v in swaps)


# -- Ordering, cap and >8,000 variants -------------------------------------------

def test_prioritise_puts_exact_label_swaps_first_then_own_tld_then_popular_tlds():
    engine = PermutationEngine(GenerationConfig(tld_list="top100"))

    def variant(label, tld, distance):
        return {"fqdn": f"{label}.{tld}", "label": label, "tld": tld, "levenshtein_distance": distance}

    ordered = engine._prioritise(
        [
            variant("acmx", "com", 1),
            variant("acmy", "ua", 1),
            variant("acme", "xyz", 0),
            variant("acme", "com", 0),
            variant("acme", "net", 0),
        ],
        original_tld="ua",
    )
    # Distance 0 is falsy and used to sort last.
    assert [v["fqdn"] for v in ordered] == [
        "acme.com", "acme.net", "acme.xyz", "acmy.ua", "acmx.com",
    ]


def test_cap_keeps_the_closest_matches_and_reports_what_it_cut():
    result = _generate("kyivstar.ua", tld_list="all", max_variants=500)

    assert len(result.variants) == result.filtered_count == 500
    assert result.truncated > 0
    assert result.raw_count == result.filtered_count + result.filtered_out + result.truncated
    assert {"kyivstar.com", "kyivstar.net", "kyivstar.org"} <= {v["fqdn"] for v in result.variants}
    assert max(v["levenshtein_distance"] for v in result.variants) == 0
    assert _generate("kyivstar.ua", tld_list="all", max_variants=MAX_VARIANTS_LIMIT).truncated == 0


@pytest.mark.parametrize("cap", [0, None])
def test_missing_cap_falls_back_to_the_default(cap):
    result = _generate("kyivstar.ua", max_variants=cap)
    assert 0 < len(result.variants) <= DEFAULT_MAX_VARIANTS


def test_more_than_8000_variants_generate_quickly_without_duplicates():
    started = time.perf_counter()
    result = _generate(
        "a-very-long-brand-name-example.com",
        tld_list="all", attack_words="extended", max_variants=MAX_VARIANTS_LIMIT,
    )
    elapsed = time.perf_counter() - started

    fqdns = [v["fqdn"] for v in result.variants]
    assert result.raw_count > 8000
    assert len(fqdns) > 8000
    assert len(fqdns) == len(set(fqdns))
    # About 0.5 s normally; a failing import retried per variant took 20-40 s here.
    assert elapsed < 10


def test_generation_does_not_retry_optional_imports_for_every_variant(monkeypatch):
    importlib.import_module("app.services.lookalike.similarity")  # load its optional deps first
    attempts = []
    real_import = builtins.__import__

    def counting_import(name, *args, **kwargs):
        if name.split(".")[0] in {"Levenshtein", "rapidfuzz"}:
            attempts.append(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", counting_import)
    result = _generate("kyivstar.ua", tld_list="top500")

    assert result.raw_count > 1000
    assert attempts == []


@pytest.mark.parametrize("a, b", [
    ("kyivstar", "kyivstar"),
    ("kyivstar", "kyivstsr"),
    ("kyivstar", "kyvistar"),
    ("login-kyivstar", "kyivstar"),
    ("", "kyivstar"),
])
def test_levenshtein_backend_matches_the_pure_python_reference(a, b):
    assert generators._levenshtein_distance(a, b) == generators._simple_levenshtein(a, b)


# -- Preview API ---------------------------------------------------------------

@pytest.fixture()
def client():
    app.dependency_overrides[get_current_user] = lambda: object()
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.pop(get_current_user, None)


def _preview(client, **overrides):
    return client.post(PREVIEW_URL, json={"protected_domain": "kyivstar.ua", **overrides})


@pytest.mark.parametrize("overrides", [
    {"tld_list": "bogus"},
    {"max_variants": 0},
    {"max_variants": -1},
    {"max_variants": MAX_VARIANTS_LIMIT + 1},
])
def test_preview_rejects_unknown_tld_list_and_out_of_range_cap(client, overrides):
    assert _preview(client, **overrides).status_code == 422


def test_preview_treats_legacy_full1500_as_all(client):
    legacy = _preview(client, tld_list="full1500")
    current = _preview(client, tld_list="all")
    assert legacy.status_code == current.status_code == 200
    assert legacy.json() == current.json()


@pytest.mark.parametrize("overrides", [{"tld_list": ""}, {"tld_list": None}, {"max_variants": None}])
def test_preview_uses_defaults_for_blank_values(client, overrides):
    response = _preview(client, **overrides)
    assert response.status_code == 200
    assert response.json() == _preview(client).json()


def test_preview_reports_variants_cut_by_the_cap(client):
    data = _preview(client, tld_list="all", max_variants=500).json()
    assert data["filtered_count"] == 500
    assert data["truncated"] > 0
    assert data["raw_count"] == data["filtered_count"] + data["filtered_out"] + data["truncated"]


# -- Scan DNS / HTTP probes ----------------------------------------------------

ENODATA, ENOTFOUND, EBADNAME, ECONNREFUSED = 1, 4, 8, 11  # c-ares error codes


class _FakeDNSError(Exception):
    """Like aiodns.error.DNSError: args[0] is the c-ares error code."""


def _check_dns(monkeypatch, answers, os_ip=None):
    """Run _check_dns_simple against a fake aiodns; answers maps A/MX/NS to records or an error code."""

    class DNSResolver:
        async def query(self, name, qtype):
            outcome = answers[qtype]
            if isinstance(outcome, int):
                raise _FakeDNSError(outcome, "simulated")
            return outcome

    fake = types.ModuleType("aiodns")
    fake.DNSResolver = DNSResolver
    fake.error = types.SimpleNamespace(DNSError=_FakeDNSError)
    monkeypatch.setitem(sys.modules, "aiodns", fake)

    os_lookups = []

    async def fake_os_resolve(fqdn, timeout=5.0):
        os_lookups.append(fqdn)
        return os_ip

    monkeypatch.setattr(lookalike_api, "_os_resolve_a", fake_os_resolve)
    return asyncio.run(lookalike_api._check_dns_simple("acme-login.com")), os_lookups


def test_dns_check_uses_os_resolver_when_no_nameserver_can_be_reached(monkeypatch):
    # Every query failing to connect used to look exactly like "domain does not exist".
    answers = {"A": ECONNREFUSED, "MX": ECONNREFUSED, "NS": ECONNREFUSED}
    result, os_lookups = _check_dns(monkeypatch, answers, os_ip="203.0.113.7")

    assert os_lookups == ["acme-login.com"]
    assert result == {
        "has_a_record": True, "has_mx_record": False, "has_ns_record": False, "ip": "203.0.113.7",
    }


def test_dns_check_trusts_nxdomain_and_nodata_answers(monkeypatch):
    answers = {"A": ENOTFOUND, "MX": ENODATA, "NS": EBADNAME}
    result, os_lookups = _check_dns(monkeypatch, answers, os_ip="203.0.113.7")

    assert os_lookups == []
    assert result == {
        "has_a_record": False, "has_mx_record": False, "has_ns_record": False, "ip": None,
    }


def test_dns_check_reports_records_without_the_fallback(monkeypatch):
    answers = {"A": [types.SimpleNamespace(host="198.51.100.4")], "MX": ENODATA, "NS": ENOTFOUND}
    result, os_lookups = _check_dns(monkeypatch, answers)

    assert os_lookups == []
    assert result == {
        "has_a_record": True, "has_mx_record": False, "has_ns_record": False, "ip": "198.51.100.4",
    }


def test_dns_check_never_raises_when_aiodns_is_unusable(monkeypatch):
    monkeypatch.setitem(sys.modules, "aiodns", types.ModuleType("aiodns"))  # no DNSResolver

    async def no_answer(fqdn, timeout=5.0):
        return None

    monkeypatch.setattr(lookalike_api, "_os_resolve_a", no_answer)
    result = asyncio.run(lookalike_api._check_dns_simple("acme.com"))
    assert result["has_a_record"] is False


def test_os_resolver_returns_an_address_or_none_and_never_raises(monkeypatch):
    def unknown_host(*args, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "unknown host")

    monkeypatch.setattr(socket, "getaddrinfo", unknown_host)
    assert asyncio.run(lookalike_api._os_resolve_a("nope.example")) is None

    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.9", 0))],
    )
    assert asyncio.run(lookalike_api._os_resolve_a("acme.com")) == "192.0.2.9"


def test_http_probe_failures_never_abort_a_scan(monkeypatch):
    import httpx

    def broken_client(*args, **kwargs):
        raise RuntimeError("client could not be created")

    monkeypatch.setattr(httpx, "AsyncClient", broken_client)
    result = asyncio.run(lookalike_api._check_http_simple("acme-login.com", "acme.com"))
    assert result["http_status"] is None
    assert result["ssl_valid"] is None


# -- Stored rules and frontend ---------------------------------------------------

def test_startup_migration_folds_legacy_full1500_rules_into_all():
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE lookalike_rules (id INTEGER PRIMARY KEY, tld_list VARCHAR(20))"))
        conn.execute(text(
            "INSERT INTO lookalike_rules (id, tld_list) VALUES (1, 'full1500'), (2, 'top100'), (3, 'all')"
        ))
        _migrate_lookalike_rules(conn)
        _migrate_lookalike_rules(conn)  # safe to repeat on every start
        rows = dict(conn.execute(text("SELECT id, tld_list FROM lookalike_rules")).all())
    assert rows == {1: "all", 2: "top100", 3: "all"}


def _tld_select_options():
    html = INDEX_HTML.read_text(encoding="utf-8")
    select = re.search(r'<select[^>]*x-model="ruleForm\.tld_list"[^>]*>(.*?)</select>', html, re.S)
    return re.findall(r'<option value="([^"]+)">([^<]+)</option>', select.group(1))


def _frontend_tld_info():
    js = LOOKALIKE_JS.read_text(encoding="utf-8")
    block = re.search(r"const TLD_LIST_INFO = \{(.*?)\n  \};", js, re.S).group(1)
    info = {}
    for key, body in re.findall(r"\n    (\w+): \{(.*?)\n    \},", block, re.S):
        count = re.search(r"count: (\d+)", body)
        info[key] = {
            "label": re.search(r"label: '([^']*)'", body).group(1),
            "count": int(count.group(1)) if count else None,
            "has_description": "description:" in body,
        }
    return info


def test_rule_modal_offers_each_tld_preset_exactly_once():
    options = _tld_select_options()
    values = [value for value, _ in options]
    labels = [label for _, label in options]

    assert sorted(values) == sorted(TLD_LISTS)
    assert len(set(labels)) == len(labels)


def test_frontend_tld_descriptions_match_the_backend_presets():
    info = _frontend_tld_info()
    assert sorted(info) == sorted(TLD_LISTS)
    for value, label in _tld_select_options():
        assert info[value]["label"] == label
    for name, entry in info.items():
        assert entry["has_description"], name
        if entry["count"] is not None:
            assert entry["count"] == len(TLD_LISTS[name]), name

    js = LOOKALIKE_JS.read_text(encoding="utf-8")
    aliases = ", ".join(f"{old}: '{new}'" for old, new in TLD_LIST_ALIASES.items())
    assert f"const DEFAULT_MAX_VARIANTS = {DEFAULT_MAX_VARIANTS};" in js
    assert f"const MAX_VARIANTS_LIMIT = {MAX_VARIANTS_LIMIT};" in js
    assert f"const TLD_LIST_ALIASES = {{ {aliases} }};" in js
