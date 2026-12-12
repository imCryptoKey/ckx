# CryptoKey.im CKX — open exchange format (CKX v1)

CKX is the container format CryptoKey.im uses to hand **encrypted and stego payloads** between
products: a small metadata envelope (`ckx-meta`) plus a byte payload, with optional capability bits
for signed tiers. This repository is the developer surface: spec, SDK, schemas, CLI, MCP server.

- Canonical developer guide (bilingual): **https://cryptokey.im/ckx/guide/**
- Format spec: **https://cryptokey.im/ckx/spec/** · this repo: `docs/spec-v1.md`
- Sibling repo (a *different product*): **https://github.com/imCryptoKey/im-cryptokey** — im-CryptoKey / CKX-K **login** protocol

> ⚠️ This is **not** im-CryptoKey. `ckx` = exchange format (payloads). `ckxk` = key login.
> If you are looking for "passwordless login for my website", you are in the wrong repository.

## What CKX gives you

| Piece | What it does |
| --- | --- |
| `ckx-meta` v1 | JSON metadata: media type, cipher params, capability requirements, integrity digest |
| Payload container | ciphertext or stego-carrier bytes, integrity-checked end to end |
| Capability bits | `strictMatching`, `bulk`, `whiteLabel`, `shard`, `sla` — what a signed tier may do |
| SDK (`sdk/ckx.esm.js`) | build/parse containers, verify integrity, no network, WebCrypto only |
| PNG helpers (`sdk/ckx-png.esm.js`) | embed/extract the container in a PNG without changing visual output |
| Schemas (`schema/*.json`) | JSON-Schema for meta and protocol messages — validate before you trust |
| `cli/ckx.mjs`, `mcp/ckx.mjs` | inspect/build containers from a shell, or expose them to an agent over MCP |

## Layout

```
docs/spec-v1.md          format specification (English)
docs/capacity-table.md   how many bytes fit per carrier, per medium
schema/                  JSON-Schema for ckx-meta v1 and protocol v1
sdk/ckx.esm.js           ESM build (single-line, minified — source is in src/)
sdk/ckx.d.ts             TypeScript types
sdk/BUILD-INFO.txt       build timestamp + gzip budget
src/                     TypeScript source (4 files, this is what the dist is built from)
cli/ckx.mjs              command line: inspect / build / verify
mcp/ckx-mcp.mjs          MCP server exposing the same operations to agents
```

## Quick start

```js
import { parseMeta, buildContainer, verifyIntegrity } from './sdk/ckx.esm.js';
```

```bash
node cli/ckx.mjs inspect ./example.ckx          # dump meta + integrity result
node cli/ckx.mjs verify  ./example.ckx          # exit 1 on tamper
node mcp/ckx-mcp.mjs                            # stdio MCP server
```

Use the site guide for the full walkthrough (encrypt → wrap → embed → extract → verify), and the
JSON-Schema files to validate anything you receive before parsing it.

## Security notes

- CKX is a **transport/format** contract. It does not add confidentiality beyond the cipher suite it
  names (`AES-256-GCM`), and it does not protect you from an attacker who already has the key.
- Integrity is mandatory: reject a container whose digest does not match instead of "trying anyway".
- Capability bits are enforced **server side** when a signed tier is involved; a client-side check is
  a UX affordance, never an authorization.
- Do not describe CKX output as "absolutely safe" or "quantum-proof". The cipher is
  AES-256-GCM (classical security); post-quantum work is tracked separately and not shipped here.

## License & commercial boundary

Apache-2.0 (see `LICENSE`, `NOTICE`). The format, SDK, schemas and CLI are free to use, including
commercially. Paid surfaces (signed-tier capability bits, white-label, SLA, USBKey) are not included
and cannot be unlocked from anything in this repository.

Security reports: `SECURITY.md`.
