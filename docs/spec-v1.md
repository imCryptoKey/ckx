# CKX Interchange Format Specification v1 (CKX-Format-v1)

> Status: **Draft v1 (normative)**
> Date: 2026-09-23 ｜ Reference implementation: CryptoKey.im v1.6.6 (git HEAD `bfba1166`)
> Companion files: `ckx-meta-v1.schema.json` (metadata schema), `test-vectors-v1.json` (versioned test vectors, **immutable**; `test-vectors.json` is an alias for the current version), `capacity-table.md` (capacity table)
> Generator: `tools/ckx/gen-ckx-assets.ts` (`npx tsx tools/ckx/gen-ckx-assets.ts`)
> **Public hosting**: https://cryptokey.im/ckx/spec/ (rendered by `tools/ckx/build-spec.mjs`; capacity table → `/ckx/spec/capacity-table.html`)
> Design master document (non-normative): `../第三方接入_密钥导入导出服务_落地方案_2026-09-23.md` (**internal document, not publicly hosted**)

The keywords "**MUST**", "**MUST NOT**", "**SHOULD**" and "**MAY**" in this document are normative terms (MUST / MUST NOT / SHOULD / MAY).

---

## 1. Scope and Goals

CKX defines an **open interchange format** that lets any third party, on its own site, take "business data held by the user" and:
1. encrypt it into a **carrier** (ciphertext string / PNG image / file / video);
2. have the user store it locally (**the third party does not store it**);
3. later have the user hand the carrier back to the third-party site, where it is decrypted **locally in the browser** and filled back in.

**Core constraints**:

| ID | Constraint |
|---|---|
| C1 | The structure and semantics of the business payload are **defined entirely by the third party**; CryptoKey **MUST NOT** parse or validate its structure |
| C2 | Plaintext **MUST** exist only in the user's browser; the CryptoKey server **MUST NOT** receive plaintext |
| C3 | Encryption and decryption **MUST NOT** go through any server API; the runtime capabilities of CKX MUST be usable **offline** |
| C4 | CKX **introduces no new cryptography**; the encryption container **MUST** be byte-for-byte compatible with the existing CryptoKey.im `SAFE` v3 container |
| C5 | The carrier is **held by the user**; the third party **MUST NOT** act as custodian of user data |

---

## 2. Terminology

| Term | Meaning |
|---|---|
| **payload** | Third-party-defined business bytes (UTF-8 text or arbitrary binary) |
| **container** | `SAFE` v3 binary: public metadata + AES-256-GCM ciphertext |
| **carrier** | The medium that carries the container: ciphertext string / PNG / file / video / shard set |
| **metadata meta** | Public (**unencrypted**) JSON inside the container, fields in Section 4 |
| **open tier** | The set of capabilities usable without a contract (see master plan §6) |
| **contract tier** | The set of capabilities that require a license token |

---

## 3. Container: `SAFE` v3 Byte Layout (Normative)

CKX v1 **MUST** generate v3 containers only. All integers are **little-endian**.

```
offset len    field
0      4      magic        = ASCII "SAFE"  (0x53 0x41 0x46 0x45)
4      1      version      = 3
5      4      iterations   uint32 LE, CKX v1 minimum 600000 (default 600000; see §3.1 KDF tiers)
9      16     salt         random
25     12     iv           random
37     4      metaLen      uint32 LE = len(metaUTF8)
41     N      metaUTF8     UTF-8 encoded JSON (Section 4)
41+N   M      ciphertext   AES-256-GCM output, **with a 16-byte authentication tag at the end**
```

**Total length** = `41 + N + M`, where `M = len(payload) + 16`.

### 3.1 Key Derivation (Normative)

```
keyMaterial = SHA-256(UTF8(password))                     # 32 bytes
key         = PBKDF2-SHA256(keyMaterial, salt, iterations, dkLen = 32)   # AES-256
```

- **AAD**: CKX v1 does **not** use additional authenticated data.
- **KDF tiers (R16 / GEN-12)**: the `iterations` of CKX v1 **MUST be at least `600000`** (security and brand baseline, a public selling point towards third parties):
  - The generator **MUST** write `iterations ≥ 600000` (default `600000`); it **MUST NOT** write less than `600000` (no "device-adaptive strength reduction");
  - The generator **MAY** raise it (higher PBKDF2 strength); `100000` exists only for **legacy read compatibility** and **MUST NOT** be written by new artifacts;
  - The reader **MUST** derive with the **declared `iterations`** inside the container (strength is **self-describing** and auditable), and **SHOULD** accept the legacy `100000`;
  - Deliberately **no** `kdfFloor` downgrade switch is provided: lowering strength both weakens security and breaks the "600k PBKDF2" brand baseline.
- If an implementation supports key files / multi-key `secret`, its `keyMaterial` is
  `SHA-256(password) ‖ SHA-256(keyFile) ‖ SHA-256(secret)` concatenated in that order (each part participates only if present).
  **The CKX v1 open tier MUST NOT use keyFile / secret**.

### 3.2 Decryption Path and WASM (Normative)

- **v3** containers **MUST** be decryptable with pure JS (Web Crypto) and **MUST NOT** depend on WASM.
- v2/legacy containers depend on WASM in CryptoKey.im production builds; **CKX v1 does not require** support (a reader encountering v2 MAY reject it and report `CKX_UNSUPPORTED_FORMAT_VERSION`).
- Therefore **the CKX open tier MUST NOT depend on `wasm-pro`** (otherwise the license-check implementation would be exposed to third parties).

---

## 4. Metadata (Normative)

`metaUTF8` **MUST** be a UTF-8 encoded JSON object and **MUST** validate against `ckx-meta-v1.schema.json`.

| Field | Required | Type | Constraint |
|---|---|---|---|
| `ckx` | ✅ | string | **MUST** be `"1"` |
| `app` | ✅ | string | Third-party identifier, **SHOULD** be its origin (e.g. `https://demo.example`) |
| `schemaId` | ➖ | string | Third-party-defined format identifier; CryptoKey **only passes it through** |
| `schemaVersion` | ➖ | string | The third party's own version number |
| `label` | ➖ | string | Human-readable label, display only |
| `createdAt` | ➖ | string | ISO 8601 (UTC) |
| `note` | ➖ | string | Free-form note, **MUST NOT** carry business logic |
| `ckx_caps` | ➖ | string[] | Capability markers used at generation time, values in §6.2 |

**Hard requirements**:

| ID | Requirement |
|---|---|
| M1 | Total metadata length **MUST NOT** exceed **4096 bytes** |
| M2 | Metadata **MUST NOT** contain any plaintext business data, password or key (it is unencrypted) |
| M3 | Unknown fields **SHOULD** be ignored (forward compatibility); new fields **MUST NOT** change the semantics of existing fields |
| M4 | A change of the `ckx` major version (`"1"` → `"2"`) denotes a **breaking change** |

---

## 5. Carrier Media (Normative)

### 5.1 Medium A: Ciphertext String (Base64URL)

- **MUST** be RFC 4648 §5 **base64url without padding** (alphabet `A–Z a–z 0–9 - _`).
- **MAY** be used for text payloads; **MUST NOT** be used for binary payloads (for binary use §5.3 / §5.4).
- Payload limit **5 MB** (text); exceeding it MUST report `CKX_PAYLOAD_TOO_LARGE`.
- Current-state note: existing implementations only emit binary/file; the base64url string is **new** in the integration layer (encoding conversion only).

### 5.2 Medium B: PNG Text LSB (`STEG` frame)

The bit stream (MSB-first) is written into the least significant bits of the pixels:

```
bitStream = magic(32) ‖ length(32) ‖ messageBits
magic     = 0x53544547 ("STEG")
length    = the number of **bits** in messageBits (not bytes), uint32 big-endian bit order (equivalent to 32-bit binary MSB-first)
message   = UTF-8 byte sequence, 8 bit per byte, MSB-first
```

Write rules (normative):

1. Traverse pixels in **row-major** order: `((width × y) + x)`;
2. Write 1 bit per pixel in **R → G → B** order (`data[i+0]`, `data[i+1]`, `data[i+2]`), **skipping Alpha**;
3. The Alpha channel of the **written region** **MUST** be forced to `255` (to prevent browser premultiplication/compression artifacts); the Alpha of pixels not written **SHOULD** keep its original value.
4. The write is `value = (value & 0xFE) | bit`;
5. Capacity check: `bitStream.length ≤ floor(width × height × 3)`; exceeding it MUST report `CKX_PAYLOAD_TOO_LARGE`;
6. On read, first read the 64-bit header; magic mismatch → treat as no payload; `length` MUST satisfy `0 < length ≤ floor(w×h×3)`;
7. The written region is the first `ceil(bitStream.length / 3)` pixels; implementations **MUST NOT** assume the Alpha of the whole image is `255`.

> ⚠️ Lossy recompression (social apps, image hosts, platform auto-processing) **irreversibly** destroys LSB data; LSB may also be detected by specialized tools.
> When **reliable transfer** is needed, **SHOULD** switch to the `.ckx` container of §5.4 (or use the §5.5 video trailer only over local/trusted channels).

### 5.3 Medium C: PNG Binary (`IMGV` frame)

```
byte 0..3   magic  = 0x49 0x4D 0x47 0x56  ("IMGV")
byte 4..7   length = payload byte count, uint32 LE
byte 8..    payload
```

- The write location/channel order is **the same** as §5.2 (row-major, R→G→B, skip Alpha, Alpha forced to 255).
- Capacity = `floor(w × h × 3 / 8) − 8`; exceeding it MUST report `CKX_PAYLOAD_TOO_LARGE`.

### 5.4 Medium D: File Carrier (recommended default)

- The content **is** the container bytes of §3; the extension is up to the third party (**MAY** use `.ckx`).
- **MUST** transfer the original file directly; **MUST NOT** pass through any channel that rewrites bytes (social apps / image hosts / transcoding).
- The integration UI **SHOULD** make "save `.ckx`" the **default action**; base64url text (§5.1) is only a pasteable alternative.

### 5.5 Medium E: Video Carrier (trailer)

**Normative layout** (`MUST`):

```
overall = [original video bytes] ‖ [payload] ‖ [trailer]
trailer = "CKVIDEOVAULT"(12 B ASCII) ‖ payloadLength(uint64 LE, 8 B)   // fixed 20 B
```

| offset | bytes | field |
|---|---|---|
| `0 .. videoLen-1` | `videoLen` | Original video bytes (`MUST` be left byte-for-byte unmodified) |
| `videoLen .. videoLen+len-1` | `len` | payload (i.e. the original `SAFE` v3 container bytes of §3) |
| `videoLen+len .. +11` | 12 | magic = `CKVIDEOVAULT` (ASCII `0x43 0x4B 0x56 0x49 0x44 0x45 0x4F 0x56 0x41 0x55 0x4C 0x54`) |
| `videoLen+len+12 .. +7` | 8 | `payloadLength`, uint64 LE |

- **Trailer append only**, **without modifying the bitstream**; total length `= videoLen + len + 20`.
- The writer `MUST` reject `len = 0`; the reader `MUST` validate the magic with the last 20 bytes and `MUST` satisfy
  `0 < len ≤ total − 20`. `len` is read as an unsigned 64-bit value, and the bounds comparison `MUST` be done
  under BigInt / without precision loss (MUST NOT round through `Number()` and then compare).
- The trailer is **byte-for-byte isomorphic** (`MUST`) with the JS fallback in the site's `src/utils/videoStego.ts`
  and the WASM `create_video_trailer_wasm` / `parse_video_trailer_wasm`. The open-tier pure-JS implementation is
  `src/ckx/videoCarrier.ts` (zero WASM); the SDK exposes `encryptToVideo` / `decryptFromVideo` plus the pure
  trailer functions `attachVideoTrailer` / `detachVideoTrailer` / `hasVideoTrailer`.
- ⚠️ Any transcoding/segmentation/platform processing loses the trailer → integrators **MUST** provide a
  "danger warning + second confirmation", and **MUST NOT** use this medium in "send to someone else" scenarios.

### 5.6 Medium F: Shard Set (with strict matching switch)

- **Default**: `useStrictFilename = false` (**decided**, see master plan §3.5); renaming by third-party users **does not affect decryption**.
- If a third party **explicitly** enables strict matching, the v2 rules **MUST** be satisfied (`src/utils/stegoV2.ts:115-183,254-274`):
  - filename `{setName}-share-{index}.png`, with `index` starting at **1** and contiguous;
  - set-name canonicalization = `String(s).normalize('NFC').toLowerCase()`;
  - envelope `CKV2|1|base64(salt16‖iv12‖ct‖tag16)`;
  - KDF = `PBKDF2-SHA256(SHA-256("CKV2|pw|"+password) ‖ SHA-256("CKV2|fn|"+canonicalSetName), salt, 200000, 32)`;
  - **AAD** = `CKV2|1|<canonicalSetName>`;
  - authentication failure **MUST** uniformly report `CKX_WRONG_PASSWORD` (MUST NOT distinguish a wrong password from a wrong set name, to avoid information leakage).
- Shards (N-of-N, not Shamir): each shard is `index(1, starting at 1) ‖ total(1) ‖ chunk`, `N ∈ [1,255]`; on combine, verify that `total` is consistent, that all shards are present, and that `index` is contiguous.

> ⚠️ This section describes the strict-matching path of the **site v2 shard envelope** (`CKV2`). Strict filename matching
> in the CKX open tier (container `meta.ckx_caps` contains `strict-name`) uses its **own domain `CKXF|fn|`**, see §6.2 / §6.3;
> **the two are not interoperable**.

### 5.7 Medium G: Asymmetric Container `CKXA` (X25519, Normative)

**Purpose**: no shared passphrase is needed — the sender encrypts with the **recipient's public key** and the recipient
decrypts with the private key (typical scenario: an AI agent / server encrypts a result to the user's published public key).
Medium G uses a **separate container** `CKXA` (**not** `SAFE` v3, and it does not add to or remove from media A–F); its
`meta` rules are the same as §4.

```
offset len    field
0      4      magic        = ASCII "CKXA" (0x43 0x4B 0x58 0x41)
4      1      version      = 1
5      32     epk          ephemeral X25519 public key (raw 32 B)
37     12     wrapIv       AES-GCM IV (random)
49     48     wrappedCEK   AES-256-GCM(KEK, wrapIv, CEK32, aad=wrapAad) = 32 B CEK + 16 B tag
97     4      metaLen      uint32 LE = len(metaUTF8)
101    N      metaUTF8     UTF-8 JSON (Section 4; also carries the informational `asym:"1"`)
101+N  12     contentIv    AES-GCM IV (random)
113+N  M      ciphertext   AES-256-GCM(CEK, contentIv, payload, aad=contentAad) = payload + 16 B tag
```

**Total length** = `113 + N + len(payload) + 16` (`N = metaLen`). All multi-byte integers are **little-endian**.
`metaUTF8` is as in §4: ≤ 4096 B, `ckx:"1"`, `app` required, public information only. The generator **SHOULD** write the
informational field `asym:"1"` into `meta`; the reader **MUST NOT** reject because it is absent (M3 forward compatibility).

**Key derivation (Normative)**

```
shared     = X25519(ephemeralPriv, recipientPub)                  # 32 B
KEK        = HKDF-SHA256(ikm=shared,
                         salt=epk‖recipientPub,                  # 64 B concatenation (fixed order)
                         info=UTF8("CKX-ASYM-v1|wrap"), L=32)
CEK        = 32 random bytes (unique per container, getRandomValues)
wrapAad    = containerBytes[0 .. 37)     # magic‖version‖epk
contentAad = containerBytes[0 .. 113+N)  # the whole header (including wrapIv/wrappedCEK/metaLen/metaUTF8/contentIv)
```

- `ephemeral` is an X25519 key pair **freshly generated for every encryption**, discarded after use (**MUST NOT** be persisted or reused).
- The AAD of `wrappedCEK` binds **only** `magic‖version‖epk` (so the reader can read the public `meta` before unwrapping);
  the AAD of `ciphertext` **MUST** cover the whole header including `meta` — any header tampering → authentication failure.
- Low-order / non-contributory public keys (`shared` all zeros) **MUST** be rejected (see error semantics below).

**Key encoding (Normative, stable)**

- Public key = **base64url(raw 32 B X25519 public key)** (RFC 4648 §5, no padding).
- Private key = **base64url(PKCS#8 DER)**. WebCrypto **does not support** `raw` import/export of X25519 private keys;
  PKCS#8 is the only stable encoding. The private key string is **self-sufficient** — the base point `u=9` satisfies
  `X25519(priv, 9) == the corresponding public key`, so implementations can derive the public key from it.
- Public key fingerprint = `hex(SHA-256(rawPub)[0..8))` (16 lowercase hex characters), for display/indexing only;
  it **does not** participate in encryption.

**Support matrix and unsupported behaviour (Normative)**

- Implementations **MUST** be based on WebCrypto (`crypto.subtle`) `X25519` / `HKDF` / `AES-256-GCM`; shipping a
  built-in curve implementation is **not required**.
- When the runtime does not support X25519 (old Node / old browser / non-secure context), the relevant APIs **MUST**
  explicitly report `CKX_UNSUPPORTED_FORMAT_VERSION` (`detail.hint = "x25519-unsupported"`); they **MUST NOT** silently
  degrade to passphrase mode, and **MUST NOT** introduce an unaudited pure-JS curve implementation.
- Reference implementation support baseline: Node ≥ 20.12 (`crypto.subtle` provides X25519); modern browsers follow
  their own WebCrypto support matrix.
- `CKXA` and `SAFE` v3 **do not recognize each other**: symmetric `decrypt` encountering `CKXA` reports `CKX_NO_CARRIER`.

**Error semantics (Normative, reusing the existing §7 codes, no new codes)**

| Case | Error code |
|---|---|
| Not `CKXA` / empty carrier | `CKX_NO_CARRIER` |
| Structurally invalid (truncated / `metaLen` out of range / `meta` unparsable / low-order `epk`) | `CKX_CARRIER_DAMAGED` |
| `version ≠ 1` / no X25519 at runtime | `CKX_UNSUPPORTED_FORMAT_VERSION` |
| Recipient public/private key has invalid length or encoding / recipient public key is a low-order point | `INVALID_PARAMS` (integration parameter error, not a cryptographic contract) |
| GCM authentication failure (private key mismatch **or** carrier tampered) | `CKX_WRONG_PASSWORD` (**not subdivided**, to avoid a private-key/tamper oracle) |
| `options.schema` does not match `meta.schemaId` | `CKX_SCHEMA_MISMATCH` |

> For `CKXA`, the message-level meaning of `CKX_WRONG_PASSWORD` is "private key mismatch **or** carrier tampered"
> (for media A–F it is "wrong passphrase **or** carrier tampered"). `readRecipientMeta` reads **only** the public
> `meta`; it needs no passphrase and throws no exceptions.

---

## 6. Capabilities and Version Negotiation

### 6.1 Responsibilities of the Version Fields

| Layer | Field | Compatibility promise |
|---|---|---|
| Container | `version` (byte 4) | Only `3` is generated; the reader accepts `2` (optional) |
| CKX | `meta.ckx` | Forward compatible within `"1"` (fields are only added) |
| Stego envelope | `CKV2\|<ver>\|` | Only `1` is supported |
| Third-party business format | `meta.schemaVersion` | **Entirely the third party's responsibility** |

The reader **MUST** validate `meta.ckx` first; a mismatch **MUST** be rejected and **MUST NOT** be parsed
"best effort". `meta.schemaId` is an **informational label** and **does not participate in security gating** (see §6.3).

### 6.2 Capability markers `ckx_caps`

Values (`MAY` be extended): `text`, `image-text`, `image-binary`, `file`, `video`, `shard`, `shard-image`, `strict-name`, `multi-file`.

**`strict-name` (strict filename matching, normative value)**: when a generator enables strict filename matching it
**MUST** write `strict-name` into the `ckx_caps` array.

- **Meaning**: decryption **MUST** be given the original filename (set name) in order to derive the key; without it decryption is impossible.
- **Plaintext visibility**: `meta` is **unencrypted** public JSON, so `ckx_caps: ["strict-name"]` **reveals the fact that
  "strict filename matching is enabled"** (only the switch is revealed, **not the filename itself**). This is an
  **accepted known information leak** (T1: no plaintext business data).
- **Key derivation (CKX own domain)**: container `secret` = `"CKXF|fn|" + canonicalizeSetName(name)`, where
  `canonicalizeSetName(name) = String(name).normalize('NFC').toLowerCase()`; this `secret` is folded into
  `keyMaterial = SHA-256(password) ‖ SHA-256(secret)` per §3.1.
  ⚠️ CKX uses its own domain **`CKXF|fn|`**, which **deliberately does not interoperate bit-for-bit** with the site's
  **`CKV2|fn|`** in `src/utils/stegoV2.ts` (§5.6) (spec frozen, do not mix them).
- **Backward compatibility (normative)**: when a reader encounters an **older container without** the `strict-name`
  marker, it **MUST** treat it as normal mode, i.e. `secret = undefined` (no filename domain folded in), so that old
  containers remain decryptable.
- **Errors**: marker present but the reader was not given a filename → `CKX_SET_NAME_MISMATCH` (reusing the existing code);
  a filename was given but is wrong → decryption fails uniformly with `CKX_WRONG_PASSWORD` (no cause distinction, S3).
  **This specification adds no new error codes.**

**`shard` / `shard-image` (shard artifacts, normative values)**: when a generator enables sharding
(`ckx:encrypt.shard`) it **MUST** write `shard` into `ckx_caps`; if the share artifacts are **images** (PNG, text LSB
embedding) it **MUST** also write `shard-image` (text output writes only `shard`). The reader uses this to prompt
"≥ M shares must be collected". Sharding itself is **client-side cryptography** (client-side Shamir: `splitShares` /
`combineJS`; `splitShares` is byte-for-byte equivalent to the site's `splitJS`); `ckx_caps` is only a contract/metering
marker and constitutes no server-side enforcement (§6.3).

### 6.3 Open Tier / Contract Tier

| Capability | Tier |
|---|---|
| Text → ciphertext string (≤5 MB), image (single carrier), file, decryption, `readMeta`, `estimateCapacity`, Deeplink page, SDK, `/embed` basic mode, **video carrier** | Open tier (free, no contract needed) |
| Sharding (N-of-N / Shamir), strict filename matching, multi-file batches, large payloads (>5 MB text / >100 MB file), white-label, embed whitelist registration and brand enforcement, schema registry, SLA | Contract tier |

> The open tier **MUST NOT** contain any license-checking code path; contract capabilities are decided by a separate
> `ckxLicense` (offline signed token) and **MUST NOT** reuse the site's `LicenseContext`.
>
> **The free tier MAY carry an informational `schemaId` (spec clarification, C1)**: the open tier (including the official
> free-tier embed / `/ckx` / SDK) **MAY** write a **self-describing label** into `meta.schemaId` / `meta.schemaVersion` —
> it **grants no capability**, **needs** no registration or ownership check, and **triggers** no server-side gating. Therefore:
> - The generator **MAY** write a `schemaId` label unconditionally;
> - The reader **MUST NOT** refuse decryption because a container lacks `meta.schemaId`; only when the caller
>   **explicitly declared an expected `schemaId`** and it differs, it **SHOULD** report `CKX_SCHEMA_MISMATCH` (§7) — that is
>   the caller's expectation check, not a format requirement;
> - In the free tier, embed accepts `schema` / `schemaVersion` as labels and returns `ignored:["schema"]` in
>   `ckx:capabilities` to state explicitly "accepted but not licensed"; it **MUST NOT** silently drop them or render blank.
> - **Write operations** (`schema` registration/deletion), **ownership checks** and **`strictMatching`** still **MUST**
>   hold a signed capability (table in §6.3).

> **"Domain isolation" of strict filenames**: CKX strict matching (`ckx_caps` contains `strict-name`) uses its own domain
> `CKXF|fn|`; the site v2 shard envelope (§5.6) uses `CKV2|fn|` and AAD `CKV2|1|<setName>`. The two **do not interoperate
> bit-for-bit** — even with the same set name and password they cannot decrypt each other.
>
> **Capability tokens are not copy-protection DRM**: the `ckxc2` capability token (see `docs/ckx/M3-API-接入说明.md` §5.9)
> carries the capability set / quota / audit credentials and can be verified offline and revoked online; but `strict-name` /
> `shard` / `bulk` are all **client-side cryptography**, and the CKX format is public → **no server-side enforcement is
> possible**; **MUST NOT** claim "copy-proof / uncrackable" externally.

---

## 7. Error Codes (Normative)

| Error code | Trigger condition | Corresponding implementation |
|---|---|---|
| `CKX_NO_CARRIER` | **Not a CKX carrier**: no carrier provided / empty carrier / not even the frame magic is recognizable | integration layer |
| `CKX_PAYLOAD_TOO_LARGE` | Exceeds the medium capacity | `steganography.ts:39-43`, `binaryStego.ts:44-47` |
| `CKX_UNSUPPORTED_FORMAT_VERSION` | `meta.ckx` or the container/envelope version is unsupported | `UNSUPPORTED_V2_VERSION` |
| `CKX_WRONG_PASSWORD` | **Authentication failure**: verification fails after entering AES-GCM (**cannot** distinguish wrong password / tampering / wrong set name) | `WRONG_PASSWORD_OR_FILENAME` (`stegoV2.ts:423`) |
| `CKX_PASSWORD_REQUIRED` | Password is empty | `PASSWORD_REQUIRED` |
| `CKX_RENAMED_CARRIER` | Under strict matching the filename does not match the shard index | `RENAMED_SHARD` |
| `CKX_SET_NAME_MISMATCH` | Under strict matching no set name was provided / shard set names are inconsistent | `SET_NAME_MISMATCH`, `ckxEnvelope` strict matching with missing filename |
| `CKX_SCHEMA_MISMATCH` | `meta.schemaId` ≠ the third party's expected value | integration layer |
| `CKX_CAPABILITY_REQUIRED` | A contract capability is required | integration layer |
| `CKX_CARRIER_DAMAGED` | **Carrier damaged**: the frame is recognizable but structurally invalid (length/checksum/truncation), decided **before decryption** | `stegoIntegrity.ts:46,49` |
| `CKX_TIMEOUT` | `/embed` interaction timeout (120 s) | integration layer |

**Three-way distinction (normative)**: "not a CKX carrier" `CKX_NO_CARRIER` / "carrier damaged" `CKX_CARRIER_DAMAGED` /
"wrong password" `CKX_WRONG_PASSWORD` MUST be distinguished, and **consistently across the four media**. The first two
perform **structural checks only** (they never touch keys); the third is an empty GCM authentication failure and
**MUST NOT** be further subdivided (otherwise it becomes a password/tamper oracle).

**Requirement**: error display **MUST NOT** leak partial plaintext, key length, or distinctions such as "password correct
but name wrong". Error objects MAY carry **public** structural information (`messageKey`, `detail{field,limit,actual,hint}`)
to support actionable messages, but those fields likewise MUST NOT carry keys/plaintext/cryptographic oracles.

---

## 8. Capacity (Normative)

```
text LSB capacity (bit)  = floor(w × h × 3)
text LSB capacity (byte) = floor(w × h × 3 / 8)
IMGV capacity (byte)     = floor(w × h × 3 / 8) − 8
```

**Mandatory pre-check before embedding** (normative): if the outer layer is a `SAFE` container embedded into an image as
text, the capacity requirement is

```
required (byte) ≈ ceil((41 + metaLen + payloadLen + 16) × 4 / 3) + 8
```

It MUST satisfy `required ≤ text LSB capacity`, otherwise `CKX_PAYLOAD_TOO_LARGE` **MUST** be reported before embedding.
See `capacity-table.md` for capacities per resolution.

---

## 9. Security Requirements (Normative)

| ID | Requirement |
|---|---|
| S1 | Plaintext **MUST NOT** leave the user's browser; it **MUST NOT** be written to logs, URLs, `meta` or `localStorage` |
| S2 | The password **MUST NOT** be persisted; it **MUST NOT** be posted back to the host page via `postMessage` |
| S3 | Decryption failure **MUST** use a uniform error code (see §7) and **MUST NOT** distinguish the cause of failure |
| S4 | The `/embed` host MUST validate `event.origin` ∈ whitelist **and** `event.source === window.parent`; **MUST NOT** use a wildcard whitelist |
| S5 | Carrier integrity **SHOULD** be verified (`stegoIntegrity`), reporting `CKX_CARRIER_DAMAGED` when damaged |
| S6 | **MUST NOT** claim "undetectable/invisible" externally; steganography can be detected by specialized tools (CryptoKey.im's own detection feature is itself evidence) |
| S7 | The open tier **MUST NOT** depend on the WASM license module and **MUST NOT** expose any implementation detail of USBKey / online licensing |
| S8 | Front-end metering **MUST NOT** be used as a basis for hard billing; hard billing **MUST** be carried by a server-issued license token that contains no plaintext |

---

## 10. Test Vectors (Normative)

**Versioned URL (recommended for implementers to pin)**: `/ckx/spec/test-vectors-v<formatVersion>.json` (currently
`/ckx/spec/test-vectors-v1.json`). The content behind a major-versioned URL is **immutable** — it is always the frozen v1
vectors; `/ckx/spec/test-vectors.json` is the "current version" alias and **MAY** change as the specification evolves, so do
not pin it in automated tests.

Each vector in `test-vectors-v1.json` **has been self-checked** at generation time (see the `checks` array). Implementers
**SHOULD**:

1. Reproduce the read path using `containerBase64` / `carrierRgbaBase64` / `envelope` from the vector's `spec`;
2. Assert agreement with `expected` (plaintext, `metadata`, error code);
3. Assert that `constants` agree with the constants of their own implementation.

Vectors included:

| ID | Coverage | Applicable tier |
|---|---|---|
| `V1-safe-v3-text` | `SAFE` v3 + CKX meta (pure-JS decryption, no WASM needed) | Open tier |
| `V3-imgv-binary-32x32` | `IMGV` binary frame → container → plaintext (full chain) | Open tier |
| `V4-steg-text-32x32` | `STEG` text frame (medium B) | Open tier |
| `V5-ckv2-envelope` | `CKV2` envelope + strict matching (including error-code contract), for the record | Site PRO / contract tier |
| `V6-ckxa-asym` | Medium G: `CKXA` v1 asymmetric container (X25519 + HKDF-SHA256 + AES-256-GCM) round trip + wrong-recipient contract | Open tier |
| `constants.negativeCases` | Negative cases: wrong password → throws; payload too large → throws; extracting from an empty image → `null` | — |

> Each vector carries `layer: "open" | "pro"` in `test-vectors.json` (`open` = usable free in the open tier; `pro` = site
> PRO / contract tier, requires a signed capability); the top-level `layers` provides the legend.

---

## 11. Mapping to Existing Implementation (Normative Reference)

| CKX element | Implementation |
|---|---|
| Container encrypt/decrypt/read meta | `src/utils/fileCrypto.ts:221-295`, `:323-430`, `:297-320` |
| Container constants | `fileCrypto.ts:215-219` (`SAFE`/v2/v3/600000/100000) |
| KDF | `fileCrypto.ts:75-108` |
| `STEG` text LSB | `src/utils/steganography.ts:7-25,27-67,87-140` |
| `IMGV` binary | `src/utils/binaryStego.ts:9-16,19,105` |
| `CKV2` envelope and strict matching | `src/utils/stegoV2.ts:32-53,115-183,254-274,302-381` |
| Integrity | `src/utils/stegoIntegrity.ts:46,49` |
| Video trailer | `src/utils/videoStego.ts:5-33,35-76` |
| Sharding N-of-N | `fileCrypto.ts:432-479` |
| Video/image UI generation | `src/components/stego/ImageStego.tsx:338-351,391-402` |
| **CKX M1 integration page (open tier)** | `src/ckx/{main,params,ckxEnvelope,carrier,png,errors,messages}.ts` + `ckx/index.html` (bundler `tools/ckx/build-page.mjs`) |
| **Medium G: asymmetric container `CKXA`** | `src/ckx/ckxAsym.ts` (WebCrypto `X25519`/`HKDF`/`AES-GCM`; SDK facade `packages/ckx/src/index.ts`; verification `tools/ckx/verify-ckx-asym.mjs`) |

> The CKX open tier does not depend on WASM: containers use the pure-JS path of `SAFE` v3; the `IMGV` frame is
> implemented by `src/ckx/carrier.ts` per §5.3 (because `src/utils/binaryStego.ts` requires WASM under PROD, violating
> security requirement S7). The byte rules on both sides are identical, cross-validated with vector `V3-imgv-binary-32x32`
> (`tools/ckx/verify-ckx-m1.ts`).

---

## 12. Versioning Policy and Lifecycle (Normative)

CKX has three mutually independent version numbers: `formatVersion` (the major version of this specification, currently
`"1"`), the container byte `version` (see §3), and the metadata `meta.ckx` (see §4/§6.1). This section specifies the
evolution rules for `formatVersion`.

### 12.1 Incremental changes only within v1

- Within `formatVersion = "1"`, **only** additions are allowed: optional metadata fields, `ckx_caps` values, error codes, capability flags.
- Existing fields/byte layouts/error-code semantics **MUST NOT** change; readers **MUST** ignore unknown fields (consistent with §4 M3).
- A breaking change **MUST** ship a new major version (`"2"`), with new URLs and `meta.ckx` accordingly.

### 12.2 Deprecation and support window (commitment)

- Any **removal, deprecation or semantic tightening** MUST be announced **no less than 12 months** in advance.
- After a new major version is released, this site **SHOULD** keep reading the previous major version for **no less than 24 months**.
- `minSupportedFormat` of `GET /v1/ckx/release` is the **single authority** for the support window; its value is raised only
  after the notice period above expires, and `deprecations[]` lists the currently effective deprecations.
- A reader encountering an unsupported version **MUST** report `CKX_UNSUPPORTED_FORMAT_VERSION` and **MUST NOT** parse
  "best effort" (§6.1).

### 12.3 v2 migration (forward-looking)

- After v2 is released, generators **MAY** continue generating v1 for no less than 12 months (dual-write or optional), so that receivers can upgrade.
- During the migration period, readers **MUST** support both v1 and v2; `meta.ckx` is used for negotiation.
- This site will synchronize migration guidance through `/v1/ckx/release`, the specification change log and the integration guide.

### 12.4 Versioned assets

- Normative assets (such as `test-vectors-v1.json`) use **major-versioned** URLs and their content is **immutable**.
- Unversioned URLs (such as `test-vectors.json`, `ckx-sdk-latest.zip`) indicate only "current version" and **MAY** change;
  they MUST NOT be used as long-term integrity anchors.

## 13. License, Patents and Trademarks

- **License**: this specification text, the reference implementation and the `@cryptokey/ckx` SDK are released under the
  **Apache License 2.0** (see the repository root `LICENSE`, `NOTICE` and `packages/ckx/LICENSE`). When copying this
  specification's text or this site's code, the Apache-2.0 terms (including the §3 patent grant) apply to the copied part;
  **trademarks are not covered by this license**.
- **Patents**: Apache-2.0 §3 already grants a patent license for "materials contributed by contributors". In addition,
  CryptoKey.im **does not assert** patents on the CKX format itself (container byte layout, the six medium formats, error
  codes, the `postMessage` protocol); implementing this specification **requires no** additional license from CryptoKey.im.
- **Trademarks**: `CryptoKey`, `CryptoKey.im`, the `CKX` name and the CryptoKey.im logo are trademarks and are **not**
  granted under Apache-2.0. **Nominative/factual** references are allowed (e.g. "CKX v1 compatible", "built with
  `@cryptokey/ckx`"), but **MUST NOT** imply endorsement or certification. Full rules in `BRAND.md` at the repository root.
- **Conformance claims**: implementations **MUST NOT** claim "official", "certified" or use CryptoKey.im badges without
  written permission; the "Verified Integrator" badge is granted only to those that pass whitelist registration
  (see `GET /v1/ckx/integrators`).

## 14. Change Log

| Version | Date | Change |
|---|---|---|
| v1 (draft) | 2026-09-23 | First version: container = `SAFE` v3; meta fields frozen; media A–F; error codes; capacity rules; test vectors |
| v1 (M1 landed) | 2026-09-30 | Phase 1 M1 Deeplink landed: standalone static entry `/ckx` (media A/B/C/D), all 11 error codes reachable; added `docs/ckx/M1-Deeplink-接入说明.md` |
| v1 (R14) | 2026-10-03 | `ckx_caps` gains the normative value `strict-name` (own domain `CKXF|fn|`, not interoperable with the site's `CKV2|fn|`; old containers without the marker → `secret=undefined`); documented shard inflation and limits; clarified that capability tokens are not DRM |
| v1 (B1) | 2026-10-09 | Added §12 versioning policy and lifecycle (incremental changes / deprecation notice ≥12 months / read support ≥24 months / v2 migration / versioned assets); added §13 license, patents and trademarks; test vectors switched to the versioned URL `test-vectors-v1.json` (§10) |
| v1 (R16 Phase 5) | 2026-10-10 | Added §5.7 Medium G: asymmetric container `CKXA` v1 (X25519 + HKDF-SHA256 + AES-256-GCM; key encoding/derivation/AAD/error semantics/support matrix); test vectors add `V6-ckxa-asym` (open tier); `meta` gains the informational field `asym:"1"` |
