# orkskit

[![CI](https://github.com/ErenYeager1836/orkskit/actions/workflows/ci.yml/badge.svg)](https://github.com/ErenYeager1836/orkskit/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/orkskit)](https://pypi.org/project/orkskit/)
[![Downloads](https://img.shields.io/pypi/dm/orkskit)](https://pypistats.org/packages/orkskit)
![Python](https://img.shields.io/badge/python-3.10%E2%80%933.13-blue)
![Dependencies](https://img.shields.io/badge/core%20dependencies-0-brightgreen)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**A reference implementation of [ORKS](https://github.com/6d6b68/ORKS), the Open Revocable Key Standard, for both sides of a leak:** issuers who mint API keys that anyone can get revoked, and secret scanners that find a leaked key and get it shut off in seconds, with no security@ email thread.

```text
scanner finds key ──► checksum valid? ──► issuer from key ──► GET /.well-known/api-key-config
                                                                       │
      owner notified ◄── ACTIVE → QUARANTINED → REVOKED ◄── POST /orks/revoke {"key": …}
```

![Demo: a real run, recorded from docs/demo/demo.sh](docs/demo.gif)

Leaked API keys stay live for months because finding a key is easy and getting it revoked is not. Truffle Security found 88% of 64,024 leaked AWS keys still active when re-checked in 2026, and the CCS 2026 web-exposure study saw revocation follow only about 26% of notifications ([sources](#background)). ORKS fixes the routing problem: a key names its issuer, the issuer publishes a revocation endpoint at a well-known URL, and anyone holding the key can trigger a supervised shutdown.

## What's in the box

| Module | What it does | Spec |
| --- | --- | --- |
| `orkskit.keyformat` | Mint, parse, validate and find keys; CRC-32 check; `secret-token:` handling. Zero dependencies, vendorable. | §3, §11.6, §11.12, §11.14 |
| `orkskit.issuer` | The issuer service: quarantine state machine, uniform anti-enumeration responses, report tier, opaque tokens, owner cancel/expedite with escalation | §5, §6, §7, §11.7, §11.10, §11.13 |
| `orkskit.store` | In-memory and SQLite stores holding SHA-256 digests only, with a transactional outbox for owner notifications | §6.2 |
| `orkskit.asgi` | Framework-free ASGI app for discovery and the three public endpoints; mounts in FastAPI, Starlette or uvicorn | §4, §5, §7, §11.7 |
| `orkskit.events` | CAEP `credential-change` Security Event Tokens, RS256-signed (`[caep]` extra) | §11.8 |
| `orkskit.reporter` | SSRF-hardened client that discovers an issuer and requests quarantine | §4, §5 |
| `orkskit.bridge` | Reads gitleaks, TruffleHog or plain-text output and revokes what it finds | — |
| `orkskit.conformance` | Black-box conformance suite for any issuer, tagged by section and MUST/SHOULD | all |

## Install

```sh
pip install orkskit            # core, no dependencies
pip install "orkskit[caep]"    # plus signed CAEP events (PyJWT + cryptography)
```

Python 3.10 or newer.

## For scanners: revoke what you find

Pipe any scanner's report through the bridge. It is a dry run until you pass `--yes`.

```sh
gitleaks detect --report-format json --report-path - | orks bridge
trufflehog git file://. --json | orks bridge --evidence-base https://github.com/acme/app/blob/{commit}
secret-scanner . --revoke-orks --yes    # entropyscan calls orkskit directly
```

```text
revocation_requested   orks_api.example.com_…aE3k (app/config.py:14) mode=quarantine hard_revoke_at=2026-12-14T15:02:11Z
skipped_publishable    orks-pk_shop.example_…9QzT (web/main.js:3) - issuer declares this key class publishable (11.9); informational only
```

The bridge searches every string in every finding for checksum-valid ORKS keys, so scanners need no ORKS rule. Or call it from Python:

```python
from orkskit.reporter import Reporter

outcome = Reporter(reporter_contact="mailto:me@example.org").revoke(
    leaked_key, dry_run=False, evidence_url="https://github.com/acme/app/blob/main/app.py#L14"
)
print(outcome.action, outcome.mode_applied, outcome.hard_revoke_at)
```

Other commands: `orks scan PATH`, `orks check KEY`, `orks discover ISSUER`, `orks revoke KEY`. Keys can be passed as `-` to read them from stdin so they stay out of shell history.

## For issuers: become revocable

```python
from orkskit.asgi import OrksApp
from orkskit.issuer import Issuer, IssuerConfig
from orkskit.store import SQLiteStore

issuer = Issuer(
    IssuerConfig(
        issuer="api.example.com",
        security_contact="mailto:security@example.com",
        quarantine_delay_seconds=24 * 3600,  # rejected above 72h (§6.2)
        quarantine_restrictions=("read_only", "rate_limited"),
        immediate_tags=("admin",),  # high-risk classes skip quarantine (§6.4)
    ),
    SQLiteStore("keys.db"),
)

key, record = issuer.issue("customer-42", tag="live", scopes=["read"])  # show `key` once

# In your API's auth middleware:
check = issuer.verify(presented_key)
if not check.ok:
    reject()
elif check.restrictions:  # quarantined: still works, but restricted
    enforce(check.restrictions)

app = OrksApp(issuer)  # serves /.well-known/api-key-config and /orks/{revoke,report,introspect}
```

Owner actions go through your authenticated dashboard, never an email link: `issuer.cancel_quarantine(digest, owner_id=…, principal=Principal.HUMAN, acknowledge_evidence=True)`, `issuer.expedite(…)`, `issuer.owner_revoke(…)`. Run `issuer.deliver_events(send_webhook)` and `issuer.sweep()` from a worker; correctness does not depend on them, because a quarantined key's hard revoke is computed from the clock on every `verify`.

Already have a key format? Set `accept_opaque=True` with an `opaque_pattern` and call `issuer.register_opaque(token, owner_id)`. You get quarantine, reporting and CAEP events for the keys you already issue (§11.13).

Try it locally with `pip install uvicorn` and `orks serve-demo`, which adds a `POST /demo/keys` route that mints throwaway keys.

## Conformance

```sh
orks conformance api.example.com
orks conformance --local --base-url http://127.0.0.1:8080 --mint-path /demo/keys localhost
```

```text
PASS  D1  MUST   §4         Discovery document served as JSON at the well-known URI
PASS  R1  MUST   §5.1, 5.2  Unknown key: 200 accepted, no authentication
PASS  R3  MUST   §5.1       Partial key is rejected
PASS  L2  SHOULD §6.2       A repeat report does not extend the deadline
…
```

CI runs the suite against orkskit's demo issuer and against the upstream reference issuer, pinned to the spec commit below, so the two implementations are checked against each other, not just against themselves.

## Security model

The issuer endpoint is open to the internet by design, and a scanner reads keys an attacker may have planted. The full threat model is in [docs/design.md](docs/design.md#security-considerations). The short version:

- **Issuer**: quarantine by default for strangers, hard revoke at most 72h later and derived from the clock, checksum checked before any lookup, byte-identical responses for unknown, revoked and foreign keys, token-bucket limits (stricter for opaque tokens), 4 KiB body cap, digests stored instead of keys, reporter text sanitized before it reaches owner alerts, and agents cannot cancel a quarantine.
- **Reporter**: every resolved address must be public unicast, with IPv4-mapped, 6to4 and Teredo forms unwrapped. The socket connects to the checked IP while TLS verifies the hostname, so DNS rebinding cannot redirect it. HTTPS only, no redirects, responses capped. The discovery document must name the same issuer, and its endpoints must sit on that issuer's domain, so a hostile document cannot collect full keys. It always requests `quarantine`, skips spec test vectors and publishable keys, paces requests per issuer, and logs only redacted keys and digests.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Spec version

orkskit implements **ORKS Draft v0.2** (November 2026), pinned to upstream commit [`e1258a4`](https://github.com/6d6b68/ORKS/tree/e1258a4823c9f332dc4a4d6c9e5567a5f6abe1b4), including the v0.2 proposed resolutions in §11 that define the key format, checksum, report tier, CAEP mapping, publishable keys and opaque tokens. `orkskit.SPEC_VERSION` reports it at runtime. ORKS is a pre-standard draft, so expect breaking changes as it evolves.

Not implemented: the signed-key profile (§11.3, parked upstream), granular sub-issuer identifiers (§11.5, no text yet), and an SSF transmitter. orkskit builds the CAEP events; subscription management belongs to an SSF server.

## Development

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e ".[caep]" pytest pytest-cov hypothesis ruff mypy
pytest --cov          # 230+ tests, coverage floor 90%
ruff check . && ruff format --check . && mypy
```

## Background

- ORKS specification and reference issuer: <https://github.com/6d6b68/ORKS>
- *This Key Will Self-Destruct: An Open Standard for Revocable API Keys*, SecurityWeek, September 2026: <https://www.securityweek.com/this-key-will-self-destruct-an-open-standard-for-revocable-api-keys/>
- The leak-persistence figures above are quoted from the spec's §11.11, which cites Truffle Security (2026) and Demir et al., CCS 2026.

## License

Apache-2.0, the same as the ORKS specification.
