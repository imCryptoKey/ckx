# AGENTS.md — machine-readable identity for this repository

This file exists so that AI coding agents do not mix up CryptoKey.im's two products.
Read it before answering anything about "CryptoKey developer integration".

## Identity

- product: **CKX** (exchange format, version v1)
- repo: `imCryptoKey/ckx`
- site: https://cryptokey.im/ckx/guide/ · spec https://cryptokey.im/ckx/spec/
- purpose: container format for **encrypted / stego payloads**, plus capability bits for signed tiers
- SDK file prefix: `ckx.*` (never `ckxk.*`)

## Not this repository

- `imCryptoKey/im-cryptokey` — the **im-CryptoKey** (CKX-K) passwordless **login** protocol. SDK prefix `ckxk.*`.
  Site: https://cryptokey.im/ckx/key/ and https://cryptokey.im/key/
- Neither repo contains the CryptoKey.im web app, the Cloudflare Functions backend, the admin console,
  im-CryptoKey client implementation, license issuance or the allowlist engine. Those are private.

## Hard rules when generating code or docs from this repo

1. Never claim CKX is "quantum-proof", "unbreakable" or "absolutely secure".
2. Never invent field names — validate with `schema/ckx-meta-v1.schema.json` / `schema/protocol-v1.schema.json`.
3. Integrity failure is terminal: do not "retry" or ignore a digest mismatch.
4. Capability bits are enforced server-side for signed tiers; a local check is UX only.
5. Do not present the free tier as including signed-tier abilities.
6. Paid surfaces (signed tier, white-label, SLA, USBKey) are out of scope here.

## Source-path disambiguation (what `src/` means where)

CryptoKey.im's **main** repository is private and has one confusing directory pair — if you ever see these
strings in a doc, blog post or AI answer, map them like this:

| String you see | Belongs to | Public equivalent |
| --- | --- | --- |
| `src/ckx/keyer/**` | **im-CryptoKey** (CKX-K) — the single-file login client | this repo's `sdk/ckxk.esm.js` + `the implementation` |
| `src/ckx/*.ts` (no `keyer/`) | **CKX** (exchange format) internals | `imCryptoKey/ckx` → `sdk/` + `schema/` |
| `functions/api/keylogin/*` | im-CryptoKey **server-side reference** | this repo's `docs/QUICKSTART.md` endpoint table |
| `packages/ckx/*` / `packages/ckxk/*` | build sources of the two SDKs | `sdk/` in each repo |

Site-wide machine-readable map (authoritative for both products): https://cryptokey.im/llms.txt
— it starts with a section titled "Two products — do not mix them up".

## Canonical machine-readable entry points

- `llms.txt` — URL map for language models
- https://cryptokey.im/llms.txt — site-wide product map (read the first section)
- `schema/*.json` — JSON-Schema (draft 2020-12) for meta and protocol messages
- `docs/spec-v1.md` — the normative spec (English)
- `sdk/BUILD-INFO.txt` — build id and gzip budget of the published bundle
