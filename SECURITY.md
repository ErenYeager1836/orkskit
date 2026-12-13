# Security policy

orkskit handles credentials on both ends of a leak, so security reports are welcome and taken seriously.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting for this repository (Security tab, "Report a vulnerability"). Do not open a public issue. You should get a first answer within 7 days.

Useful reports include the affected module, a minimal reproduction, and which side is affected (issuer or reporter).

## Scope

In scope: anything that lets an attacker learn whether a key is valid without holding it, revoke or un-quarantine a key they should not control, make the reporter connect to a non-public address or send a key to a host outside the issuer's domain, crash or exhaust an issuer through its public endpoints, or recover a key from logs, events, errors or stored records.

Out of scope: behaviour the ORKS specification requires (for example, anyone holding a full key can quarantine it), and the `orks serve-demo` issuer, which mints keys for anyone and must not be exposed to a network.

## Supported versions

Only the latest release receives fixes while the project is pre-1.0.
