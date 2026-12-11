/**
 * CKX SDK —— 签约能力门控（M4 `ckxLicense`）
 * ============================================================
 * 与 M3 服务端（`functions/v1/ckx/license/verify.js` + `/v1/ckx/release`）同构，但
 * **完全独立**：不引用站点 LicenseContext / React / Node 运行时，浏览器与 Node 双端可用
 * （只依赖 Web Crypto `crypto.subtle` 与可选 `fetch`）。
 *
 * 契约（见 docs/ckx/M3-API-接入说明.md §4）：
 *  - 令牌：`ckx1.<base64url(JSON payload)>.<base64url(Ed25519(sig))>`，
 *    payload = `{v:1, sub, features, iat, exp}`（ms）；**签名对象是 payload 的 base64url 字符串**。
 *  - 公钥：raw 32B（base64/base64url），由 `options.publicKey` 提供，或经
 *    `GET <endpoint>/v1/ckx/release` 拉取并**内存缓存**。
 *  - 离线优先：令牌验签通过且未过期、`sub === app` → 直接判定。
 *  - 在线兜底：`POST <endpoint>/v1/ckx/license/verify` `{app, token?}`；**T4**：在线
 *    返回 `pro:false` 或已过期 → 压过离线令牌（`source:'revoked'`）。网络不可用时
 *    静默回落到离线结果，**绝不抛异常**。
 *  - 无明文：只发送 `app` / `token`，永不发送载荷、密码或密钥材料。
 *  - 持久化：只在进程内做内存缓存（公钥），不写 localStorage / IndexedDB / cookie。
 */

import { base64UrlToBytes } from '../../../src/ckx/carrier';
import { CKX_PARAM_ERROR, ckxError } from '../../../src/ckx/errors';

// ------------------------------------------------------------------ 公开类型

/** 签约判定来源。 */
export type CkxLicenseSource = 'token' | 'kv' | 'revoked' | 'none';

/** `ckxLicense.verify` 选项。 */
export interface CkxLicenseOptions {
  /** 签约主体标识（= 令牌 `sub`，如 `merchant1`）。 */
  app: string;
  /** 上次获得的离线令牌（可选）。 */
  token?: string | null;
  /** 服务基址；默认 `https://cryptokey.im`（尾部 `/` 会被归一化）。 */
  endpoint?: string;
  /** Ed25519 公钥（raw 32B，base64/base64url）；省略则经 `/v1/ckx/release` 拉取。 */
  publicKey?: string;
  /** 是否发起在线兜底请求，默认 `true`；`false` = 纯离线验签。 */
  online?: boolean;
  /** 网络超时（ms），默认 8000。 */
  timeoutMs?: number;
  /** 注入 `fetch`（测试/自定义传输）；默认全局 `fetch`。 */
  fetch?: typeof fetch;
}

/** `ckxLicense.verify` 结果。 */
export interface CkxLicenseResult {
  /** 是否具备签约能力（开放层能力不受此约束）。 */
  pro: boolean;
  /** 已归一化（去重、排序）的能力位；仅签约能力。 */
  features: string[];
  /** 到期时间（ms）；无到期时间时为 `null`。 */
  expiresAt: number | null;
  /** 判定来源。 */
  source: CkxLicenseSource;
  /** 服务端在线续签下发的新令牌（若有），供调用方自行缓存。 */
  token?: string;
}

/** 签约能力门控 API。 */
export interface CkxLicense {
  /** 离线优先 + 在线兜底的能力判定；网络异常不抛错。 */
  verify(options: CkxLicenseOptions): Promise<CkxLicenseResult>;
  /** 能力判断：开放层能力恒为 `true`，签约能力须出现在 `features` 中。 */
  can(
    features: string[] | CkxLicenseResult | null | undefined,
    required: string | string[],
  ): boolean;
  /** 开放层（免费）能力，永远可用。 */
  readonly freeFeatures: readonly string[];
  /** 签约能力位。 */
  readonly proFeatures: readonly string[];
  /** 清空公钥内存缓存（换公钥/测试用）。 */
  clearCache(): void;
}

// ------------------------------------------------------------------ 常量

/** 开放层能力（免费，无需签约）。 */
const FREE_FEATURES = Object.freeze(['text', 'image', 'file', 'video'] as const);
/** 签约层能力（由 Ed25519 令牌 / 在线记录判定）。 */
const PRO_FEATURES = Object.freeze(['shard', 'strictMatching', 'bulk', 'whiteLabel', 'schema', 'sla'] as const);

const FREE_SET: ReadonlySet<string> = new Set(FREE_FEATURES);
const KNOWN_SET: ReadonlySet<string> = new Set<string>([...FREE_FEATURES, ...PRO_FEATURES]);

/** 规避 TS 5.7+ `Uint8Array<ArrayBufferLike>` 与 DOM `BufferSource` 的泛型不兼容。 */
const toBufferSource = (bytes: Uint8Array): BufferSource => bytes as unknown as BufferSource;

/** 默认服务基址（与 M3 端点同源）。 */
const DEFAULT_ENDPOINT = 'https://cryptokey.im';
const DEFAULT_TIMEOUT_MS = 8000;

// ------------------------------------------------------------------ 内部工具

/** 归一化能力位：去重 + 排序 + 丢弃未知能力（与 M3 `sanitizeFeatures` 一致）。 */
const sanitizeFeatures = (features: unknown): string[] => {
  const out: string[] = [];
  if (Array.isArray(features)) {
    for (const f of features) {
      const name = String(f);
      if (KNOWN_SET.has(name) && !out.includes(name)) out.push(name);
    }
  }
  return out.sort();
};

/** 归一化服务基址（去尾部 `/`；空则用默认值）。 */
const normalizeEndpoint = (endpoint?: string): string => {
  const raw = typeof endpoint === 'string' && endpoint.trim() ? endpoint.trim() : DEFAULT_ENDPOINT;
  return raw.replace(/\/+$/, '');
};

/** 优先使用注入的 `fetch`，否则全局 `fetch`；都不可用 → `null`（纯离线）。 */
const resolveFetch = (injected?: typeof fetch): typeof fetch | null => {
  if (typeof injected === 'function') return injected;
  return typeof fetch === 'function' ? fetch : null;
};

/** 带超时的 JSON 请求；任何失败（无网络/超时/非 2xx/非 JSON）统一返回 `null`。 */
const fetchJson = async (
  doFetch: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<Record<string, unknown> | null> => {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let controller: AbortController | undefined;
  try {
    if (typeof AbortController === 'function') {
      controller = new AbortController();
      timer = setTimeout(() => controller?.abort(), timeoutMs);
    }
    const res = await doFetch(url, controller ? { ...init, signal: controller.signal } : init);
    if (!res || !res.ok) return null;
    const data: unknown = await res.json();
    return data && typeof data === 'object' ? (data as Record<string, unknown>) : null;
  } catch {
    return null;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
};

// ------------------------------------------------------------------ 公钥

/** 公钥内存缓存：`inline:<b64>` 或 `<endpoint>`。 */
const publicKeyCache = new Map<string, CryptoKey>();

/** raw 32B Ed25519 公钥（base64/base64url）→ `CryptoKey`；非法返回 `null`。 */
const importEd25519PublicKey = async (encoded: string): Promise<CryptoKey | null> => {
  try {
    const bytes = base64UrlToBytes(encoded);
    if (bytes.length !== 32) return null;
    return await crypto.subtle.importKey('raw', toBufferSource(bytes), { name: 'Ed25519' }, false, ['verify']);
  } catch {
    return null;
  }
};

/** 解析验签公钥：优先 `options.publicKey`，否则 `GET /v1/ckx/release` 并缓存。 */
const resolvePublicKey = async (
  endpoint: string,
  provided: string | undefined,
  doFetch: typeof fetch | null,
  timeoutMs: number,
): Promise<CryptoKey | null> => {
  if (typeof provided === 'string' && provided.trim()) {
    const cacheKey = `inline:${provided.trim()}`;
    const cached = publicKeyCache.get(cacheKey);
    if (cached) return cached;
    const key = await importEd25519PublicKey(provided.trim());
    if (key) publicKeyCache.set(cacheKey, key);
    return key;
  }
  const cached = publicKeyCache.get(endpoint);
  if (cached) return cached;
  if (!doFetch) return null;
  const data = await fetchJson(doFetch, `${endpoint}/v1/ckx/release`, { method: 'GET' }, timeoutMs);
  const pub = data && typeof data.licensePublicKey === 'string' ? data.licensePublicKey : null;
  if (!pub) return null;
  const key = await importEd25519PublicKey(pub);
  if (key) publicKeyCache.set(endpoint, key);
  return key;
};

// ------------------------------------------------------------------ 离线验签

interface OfflineToken {
  features: string[];
  expiresAt: number | null;
}

/**
 * 离线验签 `ckx1.<payloadB64url>.<sigB64url>`：签名对象是 payload 的 base64url 字符串；
 * 校验 `v === 1`、`sub === app`、`exp` 未过期。任一不满足返回 `null`。
 */
const verifyTokenOffline = async (
  token: string,
  publicKey: CryptoKey,
  app: string,
  now: number,
): Promise<OfflineToken | null> => {
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'ckx1') return null;

  let signature: Uint8Array;
  try {
    signature = base64UrlToBytes(parts[2]);
  } catch {
    return null;
  }

  let valid = false;
  try {
    valid = await crypto.subtle.verify(
      { name: 'Ed25519' },
      publicKey,
      toBufferSource(signature),
      toBufferSource(new TextEncoder().encode(parts[1])),
    );
  } catch {
    return null;
  }
  if (!valid) return null;

  let payload: unknown;
  try {
    payload = JSON.parse(new TextDecoder().decode(base64UrlToBytes(parts[1])));
  } catch {
    return null;
  }
  if (!payload || typeof payload !== 'object') return null;
  const p = payload as Record<string, unknown>;
  if (p.v !== 1) return null;
  if (typeof p.sub !== 'string' || p.sub !== app) return null;
  const exp = typeof p.exp === 'number' ? p.exp : null;
  if (exp !== null && now >= exp) return null;

  return { features: sanitizeFeatures(p.features), expiresAt: exp };
};

// ------------------------------------------------------------------ 在线兜底

/** `POST /v1/ckx/license/verify`；任何失败返回 `null`（视为不可达）。 */
const requestOnlineLicense = async (
  endpoint: string,
  app: string,
  token: string | null,
  doFetch: typeof fetch,
  timeoutMs: number,
): Promise<CkxLicenseResult | null> => {
  const body: Record<string, string> = { app };
  if (token) body.token = token;
  const data = await fetchJson(
    doFetch,
    `${endpoint}/v1/ckx/license/verify`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    },
    timeoutMs,
  );
  if (!data || data.ok !== true) return null;

  const rawSource = typeof data.source === 'string' ? data.source : 'none';
  const source: CkxLicenseSource =
    rawSource === 'token' || rawSource === 'kv' || rawSource === 'revoked' || rawSource === 'none'
      ? rawSource
      : 'none';
  const result: CkxLicenseResult = {
    pro: data.pro === true,
    features: sanitizeFeatures(data.features),
    expiresAt: typeof data.expiresAt === 'number' ? data.expiresAt : null,
    source,
  };
  if (typeof data.token === 'string' && data.token) result.token = data.token;
  return result;
};

// ------------------------------------------------------------------ verify

const verify = async (options: CkxLicenseOptions): Promise<CkxLicenseResult> => {
  if (!options || typeof options !== 'object') {
    throw ckxError(CKX_PARAM_ERROR, 'ckxLicense.verify expects an options object with app');
  }
  const app = typeof options.app === 'string' ? options.app.trim() : '';
  if (!app) {
    throw ckxError(CKX_PARAM_ERROR, 'ckxLicense.verify requires a non-empty app identifier');
  }

  const now = Date.now();
  const timeoutMs =
    typeof options.timeoutMs === 'number' && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? options.timeoutMs
      : DEFAULT_TIMEOUT_MS;
  const endpoint = normalizeEndpoint(options.endpoint);
  const token = typeof options.token === 'string' && options.token.trim() ? options.token.trim() : null;
  const doFetch = resolveFetch(options.fetch);

  // 1) 离线优先：令牌验签通过即成立（公钥缺失/网络不可用 → 离线不可用）。
  let offline: CkxLicenseResult | null = null;
  if (token) {
    const publicKey = await resolvePublicKey(endpoint, options.publicKey, doFetch, timeoutMs);
    if (publicKey) {
      const verified = await verifyTokenOffline(token, publicKey, app, now);
      if (verified) {
        offline = {
          pro: true,
          features: verified.features,
          expiresAt: verified.expiresAt,
          source: 'token',
        };
      }
    }
  }

  // 2) 在线兜底 / 撤销（T4：不可达时静默回落离线结果）。
  if (options.online !== false && doFetch) {
    const online = await requestOnlineLicense(endpoint, app, token, doFetch, timeoutMs);
    if (online) {
      const active =
        online.pro === true && (online.expiresAt === null || online.expiresAt > now);
      if (!active) {
        // 在线记录明确失效 → 压过离线令牌（服务端 `none` 保持 `none`）。
        return {
          pro: false,
          features: [],
          expiresAt: online.expiresAt,
          source: online.source === 'none' ? 'none' : 'revoked',
        };
      }
      return {
        pro: true,
        features: online.features,
        expiresAt: online.expiresAt ?? offline?.expiresAt ?? null,
        source: offline ? 'token' : 'kv',
        ...(online.token ? { token: online.token } : {}),
      };
    }
  }

  if (offline) return offline;
  return { pro: false, features: [], expiresAt: null, source: 'none' };
};

// ------------------------------------------------------------------ can

/** 把 `features` 入参（数组或 verify 结果）归一化为能力位数组。 */
const toFeatureList = (features: unknown): string[] => {
  if (Array.isArray(features)) return sanitizeFeatures(features);
  if (features && typeof features === 'object' && Array.isArray((features as CkxLicenseResult).features)) {
    return sanitizeFeatures((features as CkxLicenseResult).features);
  }
  return [];
};

/**
 * 能力判断：开放层能力（`text/image/file/video`）恒为 `true`；签约能力须在 `features` 内。
 * `required` 为空数组时返回 `true`。
 */
const can = (
  features: string[] | CkxLicenseResult | null | undefined,
  required: string | string[],
): boolean => {
  const have = new Set(toFeatureList(features));
  const list = Array.isArray(required) ? required : [required];
  if (list.length === 0) return true;
  return list.every((f) => {
    const name = String(f);
    return FREE_SET.has(name) || have.has(name);
  });
};

// ------------------------------------------------------------------ 导出

/** 签约能力门控单例。 */
export const ckxLicense: CkxLicense = {
  verify,
  can,
  freeFeatures: FREE_FEATURES,
  proFeatures: PRO_FEATURES,
  clearCache: () => {
    publicKeyCache.clear();
  },
};
