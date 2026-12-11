/**
 * CryptoKey.im CKX 客户端 SDK —— 开放层（M2a）
 * ============================================================
 * 第三方「密钥/配置导入导出」客户端库：只调用加解密与介质编解码能力，
 * **不包含 UI、不包含 React、不包含 Node 运行时依赖、不包含授权门控**。
 *
 * 设计铁律（见 docs/第三方接入_密钥导入导出服务_落地方案_2026-09-23.md §4.2）：
 *  - 采用 **facade + re-export**：本文件只引用现有 `src/ckx/**` 与 `src/utils/**`
 *    的最小编译闭包，**不搬迁、不重写**站点代码（站点构建与线上产物逐字节不变）。
 *  - 与 M1（`/ckx` 独立入口）**行为一致**：同一 `SAFE` v3 容器、同一介质格式、
 *    `meta.ckx === '1'`、解密失败统一 `CKX_WRONG_PASSWORD`。
 *  - 完全基于 Web Crypto（`crypto.subtle`），不引入第三方密码库。
 *
 * 介质（规范 docs/ckx/CKX-Format-v1.md §5）：
 *  - A 密文串：`base64url(容器)`，**仅文本载荷**（`encryptToText`）
 *  - B PNG 文本 LSB（`STEG` 帧内嵌 base64url(容器)，`encryptToImage` 文本模式）
 *  - C PNG 二进制 LSB（`IMGV` 帧内嵌容器原字节，`encryptToImage` 二进制模式）
 *  - D 文件（容器原字节，`encryptToFile`）
 *  - E 视频尾挂（`video || container || "CKVIDEOVAULT"(12B) || uint64LE(len)`，`encryptToVideo`）
 *  图片 API 只收发 **RGBA 像素**（`{data,width,height}`）；PNG/canvas 编解码由调用方
 *  负责（浏览器端可用可选 helper `./png`）——这样 SDK 在 Node 里也能跑。
 *  视频 API 只收发**原始文件字节**（`Uint8Array`），容器/媒体编解码由调用方负责。
 */

import {
  base64UrlToBytes,
  bytesToBase64Url,
  containerBytes,
  extractImvg,
  extractStegText,
  embedImvg,
  embedStegText,
  hasSafeMagic,
  imgvCapacityBytes,
  textEmbedRequiredBytes,
  textLsbCapacityBytes,
  base64UrlLength,
  GCM_TAG_BYTES,
  IMGV_HEADER_BYTES,
  SAFE_HEADER_BYTES,
  STEG_HEADER_BYTES,
} from '../../../src/ckx/carrier';
import {
  CKX_FORMAT_VERSION,
  CKX_ITERATIONS,
  CKX_META_MAX_BYTES,
  CKX_TEXT_MAX_BYTES,
  buildMeta,
  decodeUtf8Strict,
  readContainerMeta,
  serializeMeta,
  unwrapContainer,
  validateMeta,
  wrapContainer,
  type CkxMeta,
} from '../../../src/ckx/ckxEnvelope';
import {
  CKX_CODES,
  CKX_MESSAGE_KEYS,
  CKX_PARAM_ERROR,
  CkxError,
  ckxError,
  type CkxAnyCode,
  type CkxCode,
  type CkxErrorDetail,
} from '../../../src/ckx/errors';
import {
  VIDEO_TRAILER_MAGIC,
  VIDEO_TRAILER_SIZE,
  attachVideoTrailer,
  detachVideoTrailer,
  hasVideoTrailer,
} from '../../../src/ckx/videoCarrier';
import {
  CKXA_CEK_BYTES,
  CKXA_CONTENT_IV_BYTES,
  CKXA_EPK_BYTES,
  CKXA_HEADER_BYTES,
  CKXA_MAGIC,
  CKXA_META_MAX_BYTES,
  CKXA_META_TAG_FIELD,
  CKXA_META_TAG_VALUE,
  CKXA_VERSION,
  CKXA_WRAP_AAD_BYTES,
  CKXA_WRAPPED_CEK_BYTES,
  CKXA_WRAP_IV_BYTES,
  decryptAsRecipient,
  encryptToRecipient,
  exportRecipientPrivateKey,
  exportRecipientPublicKey,
  generateRecipientKeyPair,
  hasCkxAsymMagic,
  importRecipientPrivateKey,
  importRecipientPublicKey,
  readRecipientMeta,
  recipientKeyFingerprint,
  recipientPublicKeyFromPrivate,
  type CkxAsymDecryptOptions,
  type CkxAsymDecryptResult,
  type CkxAsymMetaInput,
  type CkxRecipientKeyPair,
} from '../../../src/ckx/ckxAsym';

// ------------------------------------------------------------------ 公开类型

export type { CkxMeta, CkxAnyCode, CkxCode, CkxErrorDetail };
export { CKX_CODES, CKX_MESSAGE_KEYS, CKX_PARAM_ERROR, CkxError };

/** 与 M1 页面一致的 CKX 格式版本（即 `meta.ckx`）。 */
export { CKX_FORMAT_VERSION, CKX_META_MAX_BYTES, CKX_TEXT_MAX_BYTES, CKX_ITERATIONS };

/** 载体图像素缓冲（浏览器可直接传 `ImageData`，二者结构兼容）。 */
export interface CkxImageData {
  /** RGBA，长度必须为 `width * height * 4`。 */
  data: Uint8ClampedArray | Uint8Array;
  width: number;
  height: number;
}

/** `encryptTo*` 的元数据入参：只放**公开**字段，不得含明文业务数据。 */
export interface CkxMetaInput {
  /** 调用方 origin（规范必填），如 `https://demo.example`。 */
  app: string;
  /** 业务 schema 标识，如 `demo.settings`。 */
  schema?: string | null;
  schemaVersion?: string | null;
  /** 面向用户的标签（≤ 展示用，不含敏感信息）。 */
  label?: string | null;
  /** 可选能力标记，写入 `meta.ckx_caps`。 */
  caps?: string[];
  /** 便于确定性测试的自定义时间戳（ISO 8601）；省略则取当前时间。 */
  createdAt?: string;
}

/** 载荷类型标识。 */
export type CkxMedium = 'text' | 'file' | 'image-text' | 'image-binary' | 'video';

/** `decryptFromVideo` 结果（介质 E）。 */
export interface CkxVideoDecryptResult {
  /** 明文为合法 UTF-8 时的文本，否则 `null`（二进制载荷）。 */
  text: string | null;
  /** 原始明文字节。 */
  bytes: Uint8Array;
  /** 载体携带的公开元数据。 */
  meta: CkxMeta;
}

export interface CkxDecryptOptions {
  /** 期望的 `schemaId`；不符抛 `CKX_SCHEMA_MISMATCH`。 */
  schema?: string | null;
}

export interface CkxDecryptResult {
  /** 原始明文字节。 */
  plaintext: Uint8Array;
  /** 明文为合法 UTF-8 时的文本，否则 `null`（二进制载荷）。 */
  text: string | null;
  /** 载体携带的公开元数据。 */
  meta: CkxMeta;
  /** 自动识别出的介质类型。 */
  medium: CkxMedium;
}

export interface CkxCapacityEstimate {
  medium: 'image-text' | 'image-binary';
  /** 介质可用总字节（= bit 容量 / 8）。 */
  capacityBytes: number;
  /** 容器（`SAFE` v3）最大字节数。 */
  maxContainerBytes: number;
  /** 扣除 `metaBytes` 后的载荷最大字节数。 */
  maxPayloadBytes: number;
}

/** `encryptToImage` 选项。 */
export interface CkxImageOptions {
  /**
   * `true` = 介质 C（`IMGV`，容器原字节）；`false` = 介质 B（`STEG`，base64url(容器)）。
   * 默认：`payload` 是 `Uint8Array` 时 `true`，是 `string` 时 `false`（与 M1 的
   * 「文本→B / 文件→C」映射一致）。
   */
  binary?: boolean;
  /** 就地修改传入载体（省一次拷贝）。默认 `false`（返回新对象，不改调用方数据）。 */
  inPlace?: boolean;
}

// ------------------------------------------------------------------ 内部工具

const utf8Encoder = new TextEncoder();

const encodeUtf8 = (text: string): Uint8Array => utf8Encoder.encode(text);

const normalizePayload = (payload: unknown): Uint8Array => {
  if (typeof payload === 'string') return utf8Encoder.encode(payload);
  if (payload instanceof Uint8Array) return payload;
  throw ckxError(CKX_PARAM_ERROR, 'payload must be a string or Uint8Array');
};

const makeMeta = (input: CkxMetaInput): CkxMeta => {
  if (!input || typeof input !== 'object') {
    throw ckxError(CKX_PARAM_ERROR, 'meta must be an object with a non-empty app');
  }
  if (typeof input.app !== 'string' || input.app.trim() === '') {
    throw ckxError(CKX_PARAM_ERROR, 'meta.app must be a non-empty string (your site origin)');
  }
  const meta = buildMeta(
    {
      app: input.app,
      schema: input.schema ?? null,
      schemaVersion: input.schemaVersion ?? null,
      label: input.label ?? null,
    },
    input.caps ?? [],
  );
  if (input.createdAt) meta.createdAt = input.createdAt;
  // 自检：与读取侧同规则，避免产出「自己都解不开」的容器
  validateMeta(meta);
  return meta;
};

const isBytes = (x: unknown): x is Uint8Array => x instanceof Uint8Array;

const isImageLike = (x: unknown): x is CkxImageData =>
  !!x &&
  typeof x === 'object' &&
  'data' in (x as Record<string, unknown>) &&
  'width' in (x as Record<string, unknown>) &&
  'height' in (x as Record<string, unknown>);

const cloneImage = (carrier: CkxImageData): CkxImageData => ({
  data: new Uint8ClampedArray(carrier.data),
  width: carrier.width,
  height: carrier.height,
});

const assertImage = (carrier: unknown): void => {
  if (!isImageLike(carrier)) {
    throw ckxError(CKX_PARAM_ERROR, 'carrier must be { data, width, height } (RGBA)');
  }
  const { width, height, data } = carrier;
  if (!Number.isInteger(width) || !Number.isInteger(height) || width <= 0 || height <= 0) {
    throw ckxError(CKX_PARAM_ERROR, 'carrier width/height must be positive integers');
  }
  if (!(data instanceof Uint8ClampedArray) && !(data instanceof Uint8Array)) {
    throw ckxError(CKX_PARAM_ERROR, 'carrier.data must be Uint8ClampedArray or Uint8Array');
  }
  if (data.length !== width * height * 4) {
    throw ckxError(
      CKX_PARAM_ERROR,
      `carrier data length ${data.length} != ${width * height * 4} (RGBA)`,
    );
  }
};

const normalizeSize = (source: CkxImageData | { width: number; height: number } | number): { width: number; height: number } => {
  if (typeof source === 'number') {
    const side = Math.floor(source);
    if (!Number.isFinite(side) || side <= 0) throw ckxError(CKX_PARAM_ERROR, `invalid carrier size ${String(source)}`);
    return { width: side, height: side };
  }
  const { width, height } = source;
  if (!Number.isInteger(width) || !Number.isInteger(height) || width <= 0 || height <= 0) {
    throw ckxError(CKX_PARAM_ERROR, `invalid carrier size ${width}×${height}`);
  }
  return { width, height };
};

interface ResolvedCarrier {
  container: Uint8Array;
  medium: CkxMedium;
}

/** 把任意受支持的载体形态统一解析成 `SAFE` 容器字节。 */
const toContainer = (carrier: string | Uint8Array | CkxImageData): ResolvedCarrier => {
  if (typeof carrier === 'string') {
    return { container: base64UrlToBytes(carrier), medium: 'text' };
  }
  if (isBytes(carrier)) {
    if (carrier.length === 0) throw ckxError('CKX_NO_CARRIER', 'empty carrier', { field: 'carrier', actual: 0 });
    if (!hasSafeMagic(carrier)) {
      throw ckxError('CKX_NO_CARRIER', 'bytes are not a CKX/SAFE container (PNG decoding is caller-side)', {
        field: 'carrier', hint: 'not-a-ckx-carrier',
      });
    }
    return { container: carrier, medium: 'file' };
  }
  if (isImageLike(carrier)) {
    // 与 M1 一致：先试 IMGV（介质 C），再试 STEG（介质 B）
    const imvg = extractImvg(carrier as unknown as ImageData);
    if (imvg) return { container: imvg, medium: 'image-binary' };
    const steg = extractStegText(carrier as unknown as ImageData);
    if (typeof steg === 'string') {
      return { container: base64UrlToBytes(steg), medium: 'image-text' };
    }
    throw ckxError('CKX_NO_CARRIER', 'image carries no CKX payload', { field: 'carrier', hint: 'not-a-ckx-carrier' });
  }
  throw ckxError(CKX_PARAM_ERROR, 'unsupported carrier type');
};

// ------------------------------------------------------------------ 容量 / 预检

export { containerBytes, textEmbedRequiredBytes, textLsbCapacityBytes, imgvCapacityBytes, base64UrlLength };

/**
 * 容量预检（**必须**在加密前调用，避免第三方踩坑）。
 * `source` 可为载体像素、`{width,height}`，或方形载体边长 `number`。
 */
export const estimateCapacity = (
  source: CkxImageData | { width: number; height: number } | number,
  options: { binary?: boolean; metaBytes?: number } = {},
): CkxCapacityEstimate => {
  const { width, height } = normalizeSize(source);
  const binary = options.binary ?? false;
  const cap = binary ? imgvCapacityBytes(width, height) : textLsbCapacityBytes(width, height);

  // 介质 B 存 base64url(容器)：8 + ceil(4·C/3) ≤ cap → C_max = floor((cap−8)·3/4)
  const maxContainerBytes = binary
    ? Math.max(0, cap)
    : Math.max(0, Math.floor(((cap - STEG_HEADER_BYTES) * 3) / 4));
  const maxPayloadBytes = Math.max(
    0,
    maxContainerBytes - SAFE_HEADER_BYTES - GCM_TAG_BYTES - Math.max(0, options.metaBytes ?? 0),
  );

  return {
    medium: binary ? 'image-binary' : 'image-text',
    capacityBytes: Math.max(0, cap),
    maxContainerBytes,
    maxPayloadBytes,
  };
};

/** 依据所需容器字节数挑选最小可用的方形载体边长（64 对齐，256–4096）。 */
export const suggestCarrierSize = (
  containerLen: number,
  options: { binary?: boolean } = {},
): number => {
  const binary = options.binary ?? false;
  const need = binary ? containerLen : textEmbedRequiredBytes(containerLen);
  const pixels = Math.ceil((need * 8) / 3);
  const side = Math.ceil(Math.sqrt(pixels)) + 8;
  const rounded = Math.ceil(side / 64) * 64;
  return Math.max(256, Math.min(4096, rounded));
};

// ------------------------------------------------------------------ 加密（导出）

/** 介质 A：文本 → base64url(`SAFE` v3 容器)。**仅文本载荷，≤ 5 MB**。 */
export const encryptToText = async (
  text: string,
  password: string,
  meta: CkxMetaInput,
): Promise<string> => {
  if (typeof text !== 'string') throw ckxError(CKX_PARAM_ERROR, 'encryptToText expects a string payload');
  const payload = encodeUtf8(text);
  if (payload.length > CKX_TEXT_MAX_BYTES) {
    throw ckxError('CKX_PAYLOAD_TOO_LARGE', `text ${payload.length} B > ${CKX_TEXT_MAX_BYTES} B`, {
      field: 'payload', limit: CKX_TEXT_MAX_BYTES, actual: payload.length, hint: 'use-encrypt-to-file',
    });
  }
  const container = await wrapContainer(payload, password, makeMeta(meta));
  return bytesToBase64Url(container);
};

/** 介质 D（推荐默认）：任意字节/文本 → `SAFE` v3 容器原字节（`.ckx` 文件）。 */
export const encryptToFile = async (
  payload: string | Uint8Array,
  password: string,
  meta: CkxMetaInput,
): Promise<Uint8Array> => {
  return wrapContainer(normalizePayload(payload), password, makeMeta(meta));
};

/**
 * 介质 E：把 `SAFE` v3 容器尾挂到视频原始字节后，返回**可直接保存为视频文件**的字节。
 *
 * `videoBytes` 必须是视频原文件字节（不得是转码/分段产物）。写入格式与站点
 * `src/utils/videoStego.ts` / WASM trailer 逐字节同构，可互操作。
 */
export const encryptToVideo = async (
  payload: string | Uint8Array,
  password: string,
  meta: CkxMetaInput,
  videoBytes: Uint8Array,
): Promise<Uint8Array> => {
  if (!(videoBytes instanceof Uint8Array) || videoBytes.length === 0) {
    throw ckxError(CKX_PARAM_ERROR, 'videoBytes must be a non-empty Uint8Array (original video file)');
  }
  const container = await encryptToFile(payload, password, meta);
  return attachVideoTrailer(videoBytes, container);
};

/** 介质 E：纯帧函数（不做加解密），与站点 trailer 格式同构。 */
export { attachVideoTrailer, detachVideoTrailer, hasVideoTrailer, VIDEO_TRAILER_MAGIC, VIDEO_TRAILER_SIZE };

// ------------------------------------------------------------------ C2：轻量探测 / 载体规划 / 容器直嵌

/** (AIDID-5) `readVideoMeta` 结果：**同步探测**，不解密、不做全量 detach 拷贝。 */
export interface CkxVideoMetaResult {
  /** 尾部是否携带合法 `CKVIDEOVAULT` 帧。 */
  hasTrailer: boolean;
  /** 容器（`SAFE` v3）字节数；无帧 → `null`。 */
  containerBytes: number | null;
  /** 容器在视频中的起始偏移；无帧 → `null`。 */
  trailerOffset: number | null;
  /** 容器头部明文 meta；无帧 / 坏帧 / 解析失败 → `null`。 */
  meta: CkxMeta | null;
}

/**
 * 解析尾部 `uint64LE(len)` 得到容器在视频中的 `[offset, offset+length)` 区间（零拷贝）。
 * magic 不匹配 / 长度非法 → `null`（与 `videoCarrier.ts#readTrailerLength` 同一判据）。
 */
const readVideoTrailerRange = (bytes: Uint8Array): { offset: number; length: number } | null => {
  if (bytes.length < VIDEO_TRAILER_SIZE) return null;
  const total = bytes.length;
  const trailerStart = total - VIDEO_TRAILER_SIZE;
  for (let i = 0; i < VIDEO_TRAILER_MAGIC.length; i++) {
    if (bytes[trailerStart + i] !== VIDEO_TRAILER_MAGIC.charCodeAt(i)) return null;
  }
  const view = new DataView(
    bytes.buffer,
    bytes.byteOffset + trailerStart + VIDEO_TRAILER_MAGIC.length,
    8,
  );
  const raw = view.getBigUint64(0, true);
  const maxPayload = total - VIDEO_TRAILER_SIZE;
  if (raw <= 0n || raw > BigInt(maxPayload)) return null;
  return { offset: maxPayload - Number(raw), length: Number(raw) };
};

/**
 * (AIDID-5) 视频载体轻量同步探测：读尾部长度 + 明文 meta，**不解密、不复制 payload**。
 * 无合法尾挂 → 全 `null`/`false`；有帧但 envelope 损坏属正常情况（`meta: null`，长度仍给）。
 */
export const readVideoMeta = (video: ArrayBuffer | Uint8Array): CkxVideoMetaResult => {
  const bytes = video instanceof Uint8Array ? video : new Uint8Array(video);
  const range = readVideoTrailerRange(bytes);
  if (!range) return { hasTrailer: false, containerBytes: null, trailerOffset: null, meta: null };
  let meta: CkxMeta | null = null;
  try {
    meta = readContainerMeta(bytes.subarray(range.offset, range.offset + range.length));
  } catch {
    meta = null;
  }
  return { hasTrailer: true, containerBytes: range.length, trailerOffset: range.offset, meta };
};

/** (AIDID-4) `planImageCarrier` 结果：用**已有容器**规划图片基底，省一次 PBKDF2。 */
export interface CkxCarrierPlan {
  medium: 'image-text' | 'image-binary';
  binary: boolean;
  /** 容器字节数（字符串容器按 base64url 解码后计）。 */
  containerBytes: number;
  /** 载体内需占用的字节（介质 B 的 `STEG` 帧 / 介质 C 的 `IMGV` 帧）。 */
  requiredBytes: number;
  /** 建议的方形载体边长。 */
  recommended: { width: number; height: number };
  /** 人类可读的公式说明（英文）。 */
  formula: string;
}

/**
 * (AIDID-4) 用**已有容器**直接规划图片基底（不重新加密）。
 * `container` 为 base64url 字符串 → 介质 B（文本 LSB，默认 `binary:false`）；
 * 为字节 → 介质 C（`IMGV` 二进制，默认 `binary:true`）。`opts.binary` 可显式覆盖。
 */
export const planImageCarrier = (
  container: string | Uint8Array,
  opts: { binary?: boolean; minSize?: number; maxSize?: number } = {},
): CkxCarrierPlan => {
  const isString = typeof container === 'string';
  const binary = opts.binary ?? !isString;
  const containerLen = isString ? base64UrlToBytes(container).length : container.length;
  const requiredBytes = binary ? containerLen : textEmbedRequiredBytes(containerLen);

  // 复刻 `src/ckx/png.ts#autoCarrierSize`：SDK 不得引入 DOM canvas 依赖。
  const pixels = Math.ceil((requiredBytes * 8) / 3);
  const side = Math.ceil(Math.sqrt(pixels)) + 8;
  const rounded = Math.ceil(side / 64) * 64;
  const minSize = opts.minSize ?? 256;
  const maxSize = opts.maxSize ?? 4096;
  const size = Math.max(minSize, Math.min(maxSize, rounded));

  return {
    medium: binary ? 'image-binary' : 'image-text',
    binary,
    containerBytes: containerLen,
    requiredBytes,
    recommended: { width: size, height: size },
    formula: binary
      ? 'IMGV: required = container; capacity = floor(w*h*3/8) - 8'
      : 'text-LSB: required = 8 + ceil(container*4/3); capacity = floor(w*h*3/8)',
  };
};

/**
 * (AIDID-4) 把**已加密容器**写入 RGBA 像素（走 B/C 介质编解码，不重新加密）。
 * 返回同一 `image` 引用（便于链式）；容量不足时由 `embedStegText` / `embedImvg` 抛错。
 */
export const embedContainer = (
  image: CkxImageData,
  container: string | Uint8Array,
): { image: CkxImageData; medium: 'image-text' | 'image-binary' } => {
  if (typeof container === 'string') {
    embedStegText(image as unknown as ImageData, container);
    return { image, medium: 'image-text' };
  }
  embedImvg(image as unknown as ImageData, container);
  return { image, medium: 'image-binary' };
};

/**
 * 介质 B / C：把容器写入载体图像素（LSB）。
 * 默认**不改**传入载体，返回新的 `CkxImageData`（`inPlace:true` 可就地写入）。
 */
export const encryptToImage = async (
  payload: string | Uint8Array,
  password: string,
  meta: CkxMetaInput,
  carrier: CkxImageData,
  options: CkxImageOptions = {},
): Promise<CkxImageData> => {
  assertImage(carrier);
  const isBinary = options.binary ?? isBytes(payload);
  const bytes = normalizePayload(payload);
  const metaObj = makeMeta(meta);
  const metaBytes = serializeMeta(metaObj); // 先触发 4 KiB 上限校验

  const containerLen = containerBytes(metaBytes.length, bytes.length);
  const cap = isBinary ? imgvCapacityBytes(carrier.width, carrier.height) : textLsbCapacityBytes(carrier.width, carrier.height);
  const required = isBinary ? containerLen : textEmbedRequiredBytes(containerLen);
  if (required > cap) {
    throw ckxError(
      'CKX_PAYLOAD_TOO_LARGE',
      `needs ${required} B, carrier allows ${cap} B`,
      { field: 'payload', limit: cap, actual: required, hint: 'use-a-larger-carrier' },
    );
  }

  const container = await wrapContainer(bytes, password, metaObj);
  const image = options.inPlace ? carrier : cloneImage(carrier);
  if (isBinary) {
    embedImvg(image as unknown as ImageData, container);
  } else {
    embedStegText(image as unknown as ImageData, bytesToBase64Url(container));
  }
  return image;
};

// ------------------------------------------------------------------ 解密 / 读取

/** 自动识别载体（文本串 / `SAFE` 字节 / 图像像素）并解密。失败统一 `CKX_WRONG_PASSWORD`。 */
export const decrypt = async (
  carrier: string | Uint8Array | CkxImageData,
  password: string,
  options: CkxDecryptOptions = {},
): Promise<CkxDecryptResult> => {
  const { container, medium } = toContainer(carrier);
  const { plaintext, meta } = await unwrapContainer(container, password, { schema: options.schema ?? null });
  return { plaintext, text: decodeUtf8Strict(plaintext), meta, medium };
};

/**
 * 介质 E：视频文件字节 → 尾挂容器 → 解密。
 * 视频不含合法尾挂时抛 `CkxError('CKX_NO_CARRIER')`（不泄露任何内容信息）。
 *
 * AIDID-1：**与 `decrypt` 一致的 schema 门禁**——传入 `options.schema` 时，
 * 容器 `meta.schemaId` 不符 → `CKX_SCHEMA_MISMATCH`（防止跨应用串号；安全加严）。
 */
export const decryptFromVideo = async (
  videoBytes: Uint8Array,
  password: string,
  options: CkxDecryptOptions = {},
): Promise<CkxVideoDecryptResult> => {
  const container = detachVideoTrailer(videoBytes);
  if (!container) throw ckxError('CKX_NO_CARRIER', 'no CKX hidden data in video trailer', { field: 'carrier', hint: 'no-video-trailer' });
  const { plaintext, text, meta } = await decrypt(container, password, options);
  return { text, bytes: plaintext, meta };
};

/**
 * 只读公开元数据（不解密）。不可读/非 CKX 载体返回 `null`。
 *
 * 自 R16 Phase 5 起同时探测**非对称容器** `CKXA`（介质 G，文本/文件形态）；
 * 该扩展是**纯增量**的——原有 `SAFE` v3 路径与返回值完全不变。
 */
export const readMeta = (carrier: string | Uint8Array | CkxImageData): CkxMeta | null => {
  // 1) SAFE v3（含图片介质 B/C）
  try {
    const { container } = toContainer(carrier);
    const safe = readContainerMeta(container);
    if (safe) return safe;
    if (hasCkxAsymMagic(container)) return readRecipientMeta(container);
  } catch {
    /* 落到下面的 CKXA 探测（文本/文件形态） */
  }
  // 2) CKXA（非对称容器；图片介质 B/C 暂不承载 CKXA）
  try {
    if (typeof carrier === 'string') {
      const container = base64UrlToBytes(carrier);
      return hasCkxAsymMagic(container) ? readRecipientMeta(container) : null;
    }
    if (isBytes(carrier) && hasCkxAsymMagic(carrier)) return readRecipientMeta(carrier);
  } catch {
    /* ignore */
  }
  return null;
};

// ------------------------------------------------------------------ 介质 G：非对称容器（R16 Phase 5）

// 收件人公钥加密（`CKXA` v1，X25519 + HKDF-SHA256 + AES-256-GCM）。零依赖，仅 WebCrypto；
// 运行时不支持 X25519 时会明确抛 `CKX_UNSUPPORTED_FORMAT_VERSION`（**不**静默降级）。
// 实现见 ../../src/ckx/ckxAsym.ts；规范见 docs/ckx/CKX-Format-v1.md §5.7。
export {
  CKXA_MAGIC,
  CKXA_VERSION,
  CKXA_HEADER_BYTES,
  CKXA_WRAPPED_CEK_BYTES,
  CKXA_EPK_BYTES,
  CKXA_CEK_BYTES,
  CKXA_WRAP_IV_BYTES,
  CKXA_CONTENT_IV_BYTES,
  CKXA_WRAP_AAD_BYTES,
  CKXA_META_MAX_BYTES,
  CKXA_META_TAG_FIELD,
  CKXA_META_TAG_VALUE,
  generateRecipientKeyPair,
  exportRecipientPublicKey,
  importRecipientPublicKey,
  exportRecipientPrivateKey,
  importRecipientPrivateKey,
  recipientPublicKeyFromPrivate,
  recipientKeyFingerprint,
  encryptToRecipient,
  decryptAsRecipient,
  readRecipientMeta,
  hasCkxAsymMagic,
};
export type { CkxRecipientKeyPair, CkxAsymMetaInput, CkxAsymDecryptOptions, CkxAsymDecryptResult };

// ------------------------------------------------------------------ 免密码结构自检

/** `verifyIntegrity` 的机器可读结论（**不**做任何解密，不构成密码 oracle）。 */
export type CkxIntegrityReason =
  | 'ok'
  | 'empty'
  | 'not-a-ckx-carrier'
  | 'truncated-header'
  | 'unsupported-format-version'
  | 'meta-too-large'
  | 'truncated-meta'
  | 'invalid-meta'
  | 'no-payload';

/** `verifyIntegrity` 结果：结构是否自洽 + 可读的公开元数据（不接触口令/明文）。 */
export interface CkxIntegrityResult {
  /** 结构是否自洽（magic/版本/metaLen/长度/可解析 meta 全部通过）。 */
  ok: boolean;
  /** `ok:false` 时的机器可读原因；`ok:true` 时为 `'ok'`。 */
  reason: CkxIntegrityReason;
  /** 识别出的介质（`null` = 无法归类）。 */
  medium: CkxMedium | null;
  /** 外层容器字节数（无法解析时为 `null`）。 */
  containerBytes: number | null;
  /** 明文 meta 区字节数（无法解析时为 `null`）。 */
  metaBytes: number | null;
  /** 密文载荷字节数（不含 meta 与 16 B GCM tag；无法解析时为 `null`）。 */
  payloadBytes: number | null;
  /** 公开元数据；结构不可解析时为 `null`。 */
  meta: CkxMeta | null;
}

interface PickedCarrier {
  container: Uint8Array | null;
  medium: CkxMedium | null;
  reason: CkxIntegrityReason;
}

/** `toContainer` 的**不抛**版本：解析失败时回一个 reason，供 `verifyIntegrity` 诊断。 */
const pickContainerForIntegrity = (carrier: string | Uint8Array | CkxImageData): PickedCarrier => {
  if (typeof carrier === 'string') {
    try {
      const container = base64UrlToBytes(carrier);
      return { container, medium: 'text', reason: container.length ? 'ok' : 'empty' };
    } catch {
      return { container: null, medium: 'text', reason: 'not-a-ckx-carrier' };
    }
  }
  if (isBytes(carrier)) {
    return { container: carrier, medium: 'file', reason: carrier.length ? 'ok' : 'empty' };
  }
  if (isImageLike(carrier)) {
    const imvg = extractImvg(carrier as unknown as ImageData);
    if (imvg) return { container: imvg, medium: 'image-binary', reason: imvg.length ? 'ok' : 'empty' };
    const steg = extractStegText(carrier as unknown as ImageData);
    if (typeof steg === 'string') {
      try {
        const container = base64UrlToBytes(steg);
        return { container, medium: 'image-text', reason: container.length ? 'ok' : 'empty' };
      } catch {
        return { container: null, medium: 'image-text', reason: 'not-a-ckx-carrier' };
      }
    }
    return { container: null, medium: null, reason: 'not-a-ckx-carrier' };
  }
  return { container: null, medium: null, reason: 'not-a-ckx-carrier' };
};

/**
 * 免密码**结构自检**：只读 magic/版本/metaLen/长度/公开 meta，**不解密、不读口令、无密码 oracle**。
 * 任意畸形输入都返回 `{ ok:false, reason }`（**绝不抛异常**），便于宿主在导入前做「这到底是不是
 * 可用的加密备份」预检，并避免把结构损坏（应报 `CKX_CARRIER_DAMAGED`）误当成「非载体」。
 *
 * 注意：`ok:true` 仅表示**结构自洽**，不代表口令正确或内容未被篡改（那必须走 `decrypt`）。
 */
export const verifyIntegrity = (carrier: string | Uint8Array | CkxImageData): CkxIntegrityResult => {
  const fail = (
    reason: CkxIntegrityReason,
    medium: CkxMedium | null,
    fields: Partial<Pick<CkxIntegrityResult, 'containerBytes' | 'metaBytes' | 'payloadBytes' | 'meta'>> = {},
  ): CkxIntegrityResult => ({
    ok: false,
    reason,
    medium,
    containerBytes: fields.containerBytes ?? null,
    metaBytes: fields.metaBytes ?? null,
    payloadBytes: fields.payloadBytes ?? null,
    meta: fields.meta ?? null,
  });

  const picked = pickContainerForIntegrity(carrier);
  if (!picked.container) return fail(picked.reason, picked.medium);
  const container = picked.container;
  const medium = picked.medium;
  const containerBytes = container.length;

  if (containerBytes === 0) return fail('empty', medium, { containerBytes });
  if (containerBytes < 5 || !hasSafeMagic(container)) {
    return fail('not-a-ckx-carrier', medium, { containerBytes });
  }
  if (containerBytes < SAFE_HEADER_BYTES) return fail('truncated-header', medium, { containerBytes });
  const version = container[4];
  if (version !== 3) return fail('unsupported-format-version', medium, { containerBytes });

  const metaBytes = new DataView(container.buffer, container.byteOffset, container.byteLength).getUint32(37, true);
  if (metaBytes > CKX_META_MAX_BYTES) return fail('meta-too-large', medium, { containerBytes, metaBytes });
  if (SAFE_HEADER_BYTES + metaBytes + GCM_TAG_BYTES > containerBytes) {
    return fail('truncated-meta', medium, { containerBytes, metaBytes });
  }

  // 直接解析 UTF-8 JSON meta（不经 extractMetadata，避免畸形 meta 时的控制台噪声）；
  // `validateMeta` 保证 `ckx` 版本与 `app` 字段，与读取侧同一规则。
  let meta: CkxMeta;
  try {
    const slice = container.subarray(SAFE_HEADER_BYTES, SAFE_HEADER_BYTES + metaBytes);
    meta = validateMeta(JSON.parse(new TextDecoder().decode(slice)));
  } catch (err) {
    const code = err && typeof err === 'object' ? (err as { code?: unknown }).code : null;
    return fail(code === 'CKX_UNSUPPORTED_FORMAT_VERSION' ? 'unsupported-format-version' : 'invalid-meta', medium, {
      containerBytes,
      metaBytes,
    });
  }
  const payloadBytes = containerBytes - SAFE_HEADER_BYTES - metaBytes - GCM_TAG_BYTES;
  if (payloadBytes <= 0) return fail('no-payload', medium, { containerBytes, metaBytes, payloadBytes: 0, meta });

  return { ok: true, reason: 'ok', medium, containerBytes, metaBytes, payloadBytes, meta };
};

export { IMGV_HEADER_BYTES };

// ------------------------------------------------------------------ 签约能力门控（M4）

// 离线 Ed25519 令牌优先、在线兜底/撤销；开放层能力永远可用。实现见 ./license。
export { ckxLicense } from './license';
export type {
  CkxLicense,
  CkxLicenseOptions,
  CkxLicenseResult,
  CkxLicenseSource,
} from './license';

// ------------------------------------------------------------------ 签约 schema 自助注册（SDK 0.3.0）

// 写操作：app API Key 鉴权（Bearer ckxapp_…）；参数误用 INVALID_PARAMS，服务端错误码原样透出，
// 网络/超时 CKX_TIMEOUT。实现见 ./schema。
export { ckxSchema } from './schema';
export type {
  CkxSchema,
  CkxSchemaErrorCode,
  CkxSchemaField,
  CkxSchemaListOptions,
  CkxSchemaListResult,
  CkxSchemaOptions,
  CkxSchemaRecord,
  CkxSchemaRegisterOptions,
  CkxSchemaRegisterResult,
  CkxSchemaRemoveOptions,
  CkxSchemaRemoveResult,
  CkxSchemaSummary,
  CkxSchemaTransportOptions,
} from './schema';
