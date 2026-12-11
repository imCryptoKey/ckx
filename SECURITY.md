# Security policy

## Reporting a vulnerability

Email **security@cryptokey.im** (or `contact@cryptokey.im` if that bounces) with:

- affected component (spec / SDK / schema / CLI / MCP)
- a concrete container or message that reproduces the issue
- impact assessment (what an attacker gains: read, forge, bypass capability bit, DoS)

Please do **not** open a public issue. Do not test against third-party deployments.

## What to expect

- Acknowledgement within 48 hours, best effort.
- No bug bounty programme. Credit in the changelog unless you ask otherwise.
- Coordinated disclosure, fix target 30 days for spec/SDK issues.

## Scope

In scope: `docs/`, `schema/`, `sdk/`, `src/`, `cli/`, `mcp/`.
Out of scope: the hosted site at cryptokey.im (report to the same address), paid components
(USBKey, signed tier, white-label) which are not published here.
