from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from orkskit.issuer import Issuer, IssuerConfig
from orkskit.ratelimit import RateLimiter, RateLimits
from orkskit.store import KeyStore, MemoryStore, SQLiteStore

T0 = 1_800_000_000.0


class FakeClock:
    def __init__(self, now: float = T0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture(params=["memory", "sqlite"])
def store(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[KeyStore]:
    if request.param == "memory":
        yield MemoryStore()
    else:
        s = SQLiteStore(str(tmp_path / "keys.db"))
        yield s
        s.close()


@pytest.fixture
def config() -> IssuerConfig:
    return IssuerConfig(
        issuer="api.example.com",
        security_contact="mailto:security@example.com",
        quarantine_delay_seconds=3600,
        accept_opaque=True,
        opaque_pattern=r"sk_live_[0-9A-Za-z]{32}",
        key_patterns=(r"^sk_live_[0-9A-Za-z]{32}$",),
        immediate_tags=("admin",),
        publishable_tags=("pk",),
        supported_constraints=("expiry", "scopes", "referrer"),
    )


@pytest.fixture
def issuer(config: IssuerConfig, store: KeyStore, clock: FakeClock) -> Issuer:
    generous = RateLimits(per_client_burst=10_000, global_burst=10_000)
    return Issuer(config=config, store=store, rate_limiter=RateLimiter(generous), clock=clock)
