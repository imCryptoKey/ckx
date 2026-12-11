# CKX v1 — Carrier Capacity Table (informative)

> Generator: `tools/ckx/gen-ckx-assets.ts` (pure math derivation, reproducible)
> Formula sources: `src/utils/steganography.ts:27-67` (1 bit/channel, **R/G/B only**, Alpha forced to 255), `src/utils/binaryStego.ts:12-16`

## 1. Capacity Formulas (Normative)

| Carrier type | Capacity (bytes) | Notes |
|---|---|---|
| Image + text LSB (`STEG` frame) | `floor(w × h × 3 / 8)` | 3 bit per pixel (1 bit each for R, G, B); the frame header occupies `STEG`(32 bit) + length(32 bit) = 8 bytes; the Alpha of the **written region** is forced to 255 |
| Image + binary (`IMGV` frame) | `floor(w × h × 3 / 8) − 8` | Header `IMGV`(4 B) + length(uint32 LE, 4 B) |
| File carrier (`SAFE` v3) | No structural limit | Limited by browser memory; CKX recommends ≤ 100 MB per operation |
| Video carrier (`CKVIDEOVAULT` trailer) | No structural limit | Appended at the end of the file; **lost by platform transcoding** |
| Ciphertext string (Base64URL) | Text payload only | CKX limit **≤ 5 MB** (text) |
| Shard artifacts (Shamir, `shard`) | Per share ≈ container bytes × **2.67** | Total output ≈ container × 2.67 × N; a `splitShares` share string has the form `<id>-<hex>` (byte-for-byte equivalent to the site's `splitJS`, informative, see §4) |

> ⚠️ The actually usable text-LSB payload must further subtract the overhead **beyond the message itself**: if the outer
> layer is a `SAFE` container, the payload = 37 B header (v3 adds another +4 B +metaJSON) + ciphertext + 16 B GCM tag, and it
> is finally embedded into the image as Base64 text, so the size is about 4/3. **When choosing an image you MUST estimate
> with "(container bytes × 4/3 + 64) ≤ capacity".**

## 2. Capacity at Common Resolutions

| Resolution | Pixels | Text LSB capacity | Binary (IMGV) capacity |
|---|---|---|---|
| 128 × 128 | 16,384 | 6.0 KiB (6144 B) | 6.0 KiB (6136 B) |
| 256 × 256 | 65,536 | 24.0 KiB (24576 B) | 24.0 KiB (24568 B) |
| 512 × 512 | 262,144 | 96.0 KiB (98304 B) | 96.0 KiB (98296 B) |
| 768 × 768 | 589,824 | 216.0 KiB (221184 B) | 216.0 KiB (221176 B) |
| 1024 × 1024 | 1,048,576 | 384.0 KiB (393216 B) | 384.0 KiB (393208 B) |
| 1536 × 1536 | 2,359,296 | 864.0 KiB (884736 B) | 864.0 KiB (884728 B) |
| 1920 × 1080 | 2,073,600 | 759.4 KiB (777600 B) | 759.4 KiB (777592 B) |
| 2048 × 2048 | 4,194,304 | 1.50 MiB (1572864 B) | 1.50 MiB (1572856 B) |
| 3840 × 2160 | 8,294,400 | 2.97 MiB (3110400 B) | 2.97 MiB (3110392 B) |

## 3. Engineering Notes (non-normative, but MUST be written into the integration docs)

1. **PNG is mandatory**. JPEG/WebP lossy compression directly destroys LSB; integrators should save the original PNG.
2. **MUST NOT be forwarded through social apps / image hosts** (WeChat, Telegram, Weibo, and most image hosts recompress or
   transcode), otherwise the carrier is damaged → the importing side reports `CKX_CARRIER_DAMAGED`.
3. **Prefer the file carrier for large payloads** (`SAFE` v3); use image carriers only when "looks like an image" has value.
4. The importing side MUST run a **capacity pre-check** first (`ckx.estimateCapacity()`), rather than failing only at embedding time.
5. The video carrier is a **trailer append** (not steganography inside the bitstream):
   `[video ‖ payload ‖ CKVIDEOVAULT(12B) ‖ len(uint64 LE,8B)]`, the trailer being a fixed **20 B** (magic 12 + len 8) →
   total length `= video bytes + container bytes + 20` (container = `41 + metaLen + payloadLen + 16`).
   The open-tier pure-JS implementation is `src/ckx/videoCarrier.ts`; the SDK exposes `encryptToVideo` / `decryptFromVideo`.
   Any transcoding/segmentation/platform processing loses it → the original file MUST be transferred directly, and the UI
   needs a second confirmation.
6. Sharding (`shard`) needs headroom for inflation: shares are hex strings, **per share ≈ container × 2.67**, total output
   ≈ `container × 2.67 × N`. A container beyond the limit (text 1 MiB / image 256 KiB) → `CKX_PAYLOAD_TOO_LARGE`
   (**an error rather than an OOM**). See §4.

## 4. Shard (`shard`) Inflation and Limits (informative)

`shard` encryption: `SAFE` container → base64url → `splitShares` (**memory-lean Shamir**, N-of-N, byte-for-byte equivalent to
the site's `splitJS`) → `id-hex` per share → output as text (`.txt`) or image (PNG text LSB). Because of hex encoding,
**each share ≈ container × 2.67**.

> Since R15, embed uses `splitShares` from `src/ckx/ckxShamir.ts` instead of the former `splitJS`: coefficients are flattened
> into a single `Uint8Array`, avoiding "one small array per secret byte" (the former implementation already approached
> ~274 MB of JS heap with a 512 KiB container). **GF(2^8) / payload format unchanged**; shares are still combined by the
> existing `combineJS`, so they interoperate with old shares.

**Limits (normative constraints, published by the server, not enforced by the client)**

| Item | Value |
|---|---|
| text container limit | **≤ 1048576 B (1 MiB)** |
| image container limit | **≤ 262144 B (256 KiB)** |
| share count N | **≤ 10** |
| threshold M | **2 ≤ M ≤ N** (default 3/2) |
| `output` | **`text` or `image`** |

**Example actual output sizes (default 3/2, text output)**

| Container | Per share (≈ ×2.67) | Total output (N=3, ≈) |
|---|---|---|
| 1 KiB (1024 B) | ≈ 2.67 KiB | ≈ 8.0 KiB |
| 100 KiB (102400 B) | ≈ 267 KiB | ≈ 801 KiB |
| 1 MiB (1048576 B, text limit) | ≈ 2.67 MiB | ≈ 8.0 MiB |

> With image output, each share must be embedded into PNG text LSB; see §1/§2 for single-image capacity (choose an image with
> sufficient resolution).
> All shard computation is performed on the client; the CKX server **does not receive** shards or plaintext (T1).
