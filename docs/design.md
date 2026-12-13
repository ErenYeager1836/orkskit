# orkskit design

orkskit implements ORKS Draft v0.2 ([spec](https://github.com/6d6b68/ORKS), pinned to upstream commit `e1258a4`, 2026-11-29) for issuers and for scanners. This document records the design decisions and the threat model. Section numbers (§) refer to the spec.

## Scope

The upstream project ships a readable stdlib proof of concept and a Cloudflare Worker demo. Its own README says the proof of concept is not for network exposure and leaves out constraints (§8), the report tier (§11.7), CAEP events (§11.8) and opaque tokens (§11.13). orkskit is a production-shaped implementation of those pieces, plus the scanner side, which upstream does not have:

- an issuer toolkit with pluggable storage, rate limiting and owner notification;
- a framework-free ASGI app for the public endpoints;
- an SSRF-hardened reporter and a bridge from common secret scanners;
- a black-box conformance suite.

Out of scope for now: the signed-key profile (§11.3), sub-issuer identifiers (§11.5), and an SSF transmitter.

## How a leak gets killed

1. A scanner finds a candidate string. `keyformat` validates the ABNF and checksum offline, so random high-entropy strings never reach the network.
2. The reporter resolves the issuer hostname from the key, refuses non-public addresses, and fetches `https://{issuer}/.well-known/api-key-config` over a connection pinned to the checked address.
3. It checks that the advertised endpoint is on the issuer host or a subdomain, then POSTs the full key with `mode: quarantine` and the evidence URL.
4. The issuer validates the checksum before any lookup, finds the record by digest, moves it to QUARANTINED (or REVOKED for immediate classes), writes an owner event to the outbox in the same transaction, and returns the same `200 accepted` body it would return for an unknown key.
5. The effective state is computed from `hard_revoke_at` at every verification, so the hard revoke happens on time even if no background job runs.

## Key decisions

| Decision | Choice | Why |
| --- | --- | --- |
| Language | Python 3.10+, mypy strict, no required dependencies | Easy to vendor; scanners can also shell out to the CLI |
| Key storage | SHA-256 digest of the bare key | Keys carry 128+ bits of entropy, so a fast hash is safe; no plaintext at rest |
| Hard revoke | Derived from the clock on read, plus an optional sweeper | §9 forbids indefinite quarantine; no cron job as a single point of failure |
| Uniform responses | Unknown, revoked and other-issuer keys get byte-identical bodies; malformed keys get 400, as upstream does | §5.2 |
| Strangers' mode | Unauthenticated `immediate` is downgraded to `quarantine`, except `self_revoke_immediate` keys and configured high-risk tags | §6.4, §6.5 |
| Quarantine delay | 24h default, rejected at config load above 72h | §6.2 |
| Owner actions | Cancel needs an authenticated human principal and acknowledgement of the evidence; repeated cancels escalate | §6.3, §11.10 |
| Notification | Transactional outbox in the store | A crash between revoke and notify must not drop the alert §6.2 requires |
| Web layer | Raw ASGI | Works under any ASGI framework without pinning one |
| Reporter | Dry run by default; logs redacted keys and digests only | A scan of the wrong repo must not fire revocations, and logs must not leak |

## Security considerations

### Issuer side

| Threat | Mitigation |
| --- | --- |
| Griefing: a stranger revokes a production key | Quarantine by default, restrictions while quarantined, owner cancel with acknowledgement |
| Validity oracle through response content | Byte-identical bodies with synthesized fields for unknown keys; introspection says `unknown` |
| Validity oracle through timing | Not practical: learning anything needs the full key, and a 128-bit secret cannot be guessed. Unknown keys still take the same lookup path |
| Brute force | Checksum before lookup (about 1 in 4.3 billion random strings pass); per-client and global token buckets; opaque tokens cost double |
| Resource exhaustion | 4 KiB body cap, strict JSON, length caps on every field |
| Quarantine that never ends | Clock-derived hard revoke; delay above 72h refused |
| Database leak | Digests only; CAEP subject is the base64url SHA-256 (§11.8) |
| Notification-channel takeover | Cancel is only reachable through the issuer's authenticated owner API |
| Agent cancels its own quarantine | Agent principals are refused (§11.10) |
| Phishing through reporter text | Reasons must be registered or `x-` prefixed; evidence URLs must be https; contacts must be mailto/https |

### Reporter side

| Threat | Mitigation |
| --- | --- |
| SSRF through a planted key naming an internal host | Every resolved address must be public unicast (IPv4-mapped, 6to4 and Teredo unwrapped); the socket connects to the checked IP while TLS verifies the hostname; HTTPS only; no redirects |
| Discovery document routes full keys to a third party | Endpoints must be plain HTTPS URLs on the issuer host or a subdomain, unless the operator allowlists a host; the document must name the same issuer |
| Hostile server stalls or floods the reporter | Timeouts, 64 KiB response cap, failures cached per issuer |
| Revoking by mistake | Dry run by default; spec test vectors skipped; publishable keys informational only; always requests `quarantine` |
| Logs leak the key | Outcomes carry a redacted key (no check segment, which would narrow brute force) and the digest |
| Use as a mass revocation cannon | Per-issuer pacing; the bridge only acts on keys in the input it was given |

### Accepted risks

- Self-identifying keys are easier for attackers to grep. The spec accepts this (§9).
- During quarantine a leaked key stays usable with restrictions, for up to the delay. Issuers that cannot accept that should advertise `immediate`.

## Spec gaps to raise upstream

1. **Endpoint origin binding.** §4 does not say where `revocation_endpoint` may point. Proposal: it MUST be on the issuer host or a subdomain.
2. **SSRF guidance for reporters.** §9 covers issuer threats only. Reporters SHOULD refuse non-public addresses and redirects.
3. **Repeat reports of a quarantined key.** §5.2 does not say what a second report returns. orkskit returns the original deadline and never restarts the timer.
4. **Cache lifetime cap for discovery.** §4 sets a minimum but no maximum.
5. **Reserved example keys.** Published examples get found in docs and forks; a list that reporters skip would cut noise.
6. **Section reference.** §11.7 cites §11.9 for notification data that is in §11.11.
