"""Suite-wide network guard for the DNS/RDAP calls added for reachability and
registration status. Tests that need a result inject their own fakes."""
import pytest


@pytest.fixture(autouse=True)
def _no_live_dns_or_rdap(monkeypatch):
    from pathfinder import records
    monkeypatch.setattr(records, "_default_lookup", lambda name, rtype: ("UNCHECKED", []))
    monkeypatch.setattr(records, "_default_rdap", lambda url: {})
