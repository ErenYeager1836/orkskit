# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.0] - 2026-12-14

### Added

- Key format for ORKS Draft v0.2: mint, parse, find, CRC-32 check, `secret-token:` carriage, checked against the spec's test vectors.
- `Issuer` with the quarantine state machine, clock-derived hard revoke, uniform responses, report tier, opaque tokens, owner cancel/expedite/escalation and issuance policies.
- Memory and SQLite stores with a transactional outbox; token-bucket rate limiting.
- Framework-free ASGI app for discovery, revoke, report and introspect.
- CAEP `credential-change` SET builder with RS256 signing.
- SSRF-hardened reporter with address pinning, endpoint origin binding and dry-run default.
- Scanner bridge for gitleaks, TruffleHog, generic JSON and plain text.
- Conformance suite and `orks` CLI; CI interop job against the upstream reference issuer.
