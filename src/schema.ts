/**
 * CKX SDK —— 签约 schema 自助注册 helper（SDK 0.3.0）
 * ============================================================
 * 与 M3 服务端 `functions/v1/ckx/schema/register.js` 同构：
 *
 *   POST   /v1/ckx/schema/register                 注册/覆盖自有 schema
 *   GET    /v1/ckx/schema/register?app=<app>       列出该 app 拥有的 schema
 *   DELETE /v1/ckx/schema/register?app=&schemaId=  删除自有 schema
 *
 * 鉴权 = **app API Key**（`Authorization: Bearer ckxapp_…`），不是 license 令牌：
 * 令牌由匿名的 `/v1/ckx/license/verify` 签发、不保密，不能证明 app 身份。
 *
 * 与 `ckxLicense`（只读、网络失败静默降级）不同，schema 是**写操作**，因此：
 *  - 参数误用统一抛 `CkxError(INVALID_PARAMS)`（不逃逸 TypeError）；
 *  - 服务端错误码（`APP_KEY_REQUIRED` / `INVALID_APP_KEY` / `LICENSE_INACTIVE` /
 *    `SCHEMA_RESERVED` / `INVALID_FIELDS` …）**原样透出**为 `CkxError.code`；
 *  - 网络异常 / 超时统一抛 `CkxError('CKX_TIMEOUT')`，**绝不静默当成功**。
 *
 * 脱敏铁律：
 *  - `apiKey` 只进 `Authorization` 头，绝不进日志 / 错误 message / 返回对象；
 *  - 请求体只含 `app / schemaId / version / description / fields`（无明文、无 apiKey）；
 *  - 响应只回填**白名单字段**，不原样透传服务端 body。
 */

import { CKX_PARAM_ERROR, CkxError, ckxError, type CkxAnyCode } from '../../../src/ckx/errors';

// ------------------------------------------------------------------ 公开类型

/**
 * CKX schema HTTP 层的错误码。
 * 服务端 `error` 字段原样透出（不在规范 11 个 `CKX_*` 错误码内）；传输失败为 `CKX_TIMEOUT`，
 * 2xx 但响应体畸形为 `CKX_HTTP_ERROR`。`(string & {})` 保留任意服务端码的余地。
 */
export type CkxSchemaErrorCode =
  | 'INVALID_PARAMS'
  | 'CKX_TIMEOUT'
  | 'CKX_HTTP_ERROR'
  | 'APP_KEY_REQUIRED'
  | 'INVALID_APP_KEY'
  | 'LICENSE_NOT_FOUND'
  | 'APP_KEY_NOT_ISSUED'
  | 'LICENSE_INACTIVE'
  | 'CAPABILITY_REQUIRED'
  | 'SCHEMA_RESERVED'
  | 'SCHEMA_OWNED_BY_ANOTHER_APP'
  | 'SCHEMA_NOT_FOUND'
  | 'INVALID_APP'
  | 'INVALID_SCHEMA_ID'
  | 'INVALID_FIELDS'
  | 'INVALID_VERSION'
  | 'INVALID_DESCRIPTION'
  | 'KV_UNAVAILABLE'
  | 'RATE_LIMITED'
  | (string & {});

/** 单个字段定义（只描述结构，绝不承载用户数据）。 */
export interface CkxSchemaField {
  /** 字段名（1–64 位 `[A-Za-z_][A-Za-z0-9_.-]*`）。 */
  key: string;
  /** 字段类型（缺省 `text`）。 */
  type: string;
  label?: string;
  placeholder?: string;
  description?: string;
  required?: boolean;
  options?: string[];
}

/** 注册结果的完整 schema 记录（服务端结构白名单）。 */
export interface CkxSchemaRecord {
  schemaId: string;
  owner: string;
  version: number;
  fields: CkxSchemaField[];
  description: string | null;
  createdAt: string | null;
  updatedAt: string | null;
}

/** 列表结果的 schema 摘要（无 owner/createdAt）。 */
export interface CkxSchemaSummary {
  schemaId: string;
  version: number;
  fields: CkxSchemaField[];
  description: string | null;
  updatedAt: string | null;
}

/** 传输类公共选项。 */
export interface CkxSchemaTransportOptions {
  /** 服务基址；默认 `https://cryptokey.im`（尾部 `/` 会被归一化）。 */
  endpoint?: string;
  /** 网络超时（ms），默认 8000。 */
  timeoutMs?: number;
  /** 注入 `fetch`（测试/自定义传输）；默认全局 `fetch`。 */
  fetch?: typeof fetch;
}

/** 所有 schema 调用的公共选项（app + app API Key）。 */
export interface CkxSchemaOptions extends CkxSchemaTransportOptions {
  /** 签约主体标识（schema 的 owner）。 */
  app: string;
  /** app API Key（`ckxapp_…`，只在 `Authorization` 头发送，绝不外泄）。 */
  apiKey: string;
}

/** `ckxSchema.register` 选项。 */
export interface CkxSchemaRegisterOptions extends CkxSchemaOptions {
  /** schema 标识（1–64 位 `[A-Za-z0-9._:-]`）。 */
  schemaId: string;
  /** 字段定义数组（最多 64 项）。 */
  fields: CkxSchemaField[];
  /** 显式版本（1–1000000）；省略则服务端续期自增（首次为 1）。 */
  version?: number;
  /** 可选说明（≤ 512 字符）。 */
  description?: string | null;
}

/** `ckxSchema.list` 选项。 */
export type CkxSchemaListOptions = CkxSchemaOptions;

/** `ckxSchema.remove` 选项。 */
export interface CkxSchemaRemoveOptions extends CkxSchemaOptions {
  /** 要删除的 schema 标识。 */
  schemaId: string;
}

/** `ckxSchema.register` 结果。 */
export interface CkxSchemaRegisterResult {
  /** 是否新建（`false` = 覆盖更新）。 */
  created: boolean;
  schema: CkxSchemaRecord;
}

/** `ckxSchema.list` 结果。 */
export interface CkxSchemaListResult {
  app: string;
  schemas: CkxSchemaSummary[];
  count: number;
}

/** `ckxSchema.remove` 结果。 */
export interface CkxSchemaRemoveResult {
  schemaId: string;
  owner: string;
  deleted: true;
}

/** 签约 schema 自助注册 API。 */
export interface CkxSchema {
  /** 注册 / 覆盖自有 schema（`POST /v1/ckx/schema/register`）。 */
  register(options: CkxSchemaRegisterOptions): Promise<CkxSchemaRegisterResult>;
  /** 列出该 app 拥有的 schema（`GET /v1/ckx/schema/register?app=`）。 */
  list(options: CkxSchemaListOptions): Promise<CkxSchemaListResult>;
  /** 删除自有 schema（`DELETE /v1/ckx/schema/register`）。 */
  remove(options: CkxSchemaRemoveOptions): Promise<CkxSchemaRemoveResult>;
}

// ------------------------------------------------------------------ 常量

/** 默认服务基址（与 M3 端点同源）。 */
const DEFAULT_ENDPOINT = 'https://cryptokey.im';
const DEFAULT_TIMEOUT_MS = 8000;
const REGISTER_PATH = '/v1/ckx/schema/register';

// ------------------------------------------------------------------ 错误

/** 构造 schema 层 `CkxError`（服务端码超出 `CkxAnyCode` 字面量联合，运行时原样保留）。 */
const schemaError = (code: CkxSchemaErrorCode, message: string): CkxError =>
  new CkxError(code as CkxAnyCode, message);

// ------------------------------------------------------------------ 内部工具

/** 归一化服务基址（去尾部 `/`；空则用默认值）。 */
const normalizeEndpoint = (endpoint: unknown): string => {
  const raw = typeof endpoint === 'string' && endpoint.trim() ? endpoint.trim() : DEFAULT_ENDPOINT;
  return raw.replace(/\/+$/, '');
};

/** 归一化超时（非正/非有限 → 默认值）。 */
const resolveTimeout = (timeoutMs: unknown): number =>
  typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
    ? timeoutMs
    : DEFAULT_TIMEOUT_MS;

/** 注入的 `fetch` 优先，否则全局 `fetch`；都不可用 → 传输失败。 */
const resolveFetch = (injected: unknown): typeof fetch => {
  if (typeof injected === 'function') return injected as typeof fetch;
  if (typeof fetch === 'function') return fetch;
  throw schemaError('CKX_TIMEOUT', 'ckxSchema requires fetch (global or options.fetch)');
};

/** 解析公共选项并做参数守卫（非法一律 `INVALID_PARAMS`）。 */
const resolveCall = (
  options: unknown,
  fn: string,
): { app: string; apiKey: string; endpoint: string; timeoutMs: number; doFetch: typeof fetch } => {
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    throw ckxError(CKX_PARAM_ERROR, `ckxSchema.${fn} expects an options object`);
  }
  const o = options as Record<string, unknown>;
  const app = typeof o.app === 'string' ? o.app.trim() : '';
  if (!app) {
    throw ckxError(CKX_PARAM_ERROR, `ckxSchema.${fn} requires a non-empty app identifier`);
  }
  const apiKey = typeof o.apiKey === 'string' ? o.apiKey.trim() : '';
  if (!apiKey) {
    // 注意：错误文案固定，绝不插值 apiKey（脱敏契约）。
    throw ckxError(
      CKX_PARAM_ERROR,
      `ckxSchema.${fn} requires a non-empty apiKey (Authorization: Bearer ckxapp_…)`,
    );
  }
  return {
    app,
    apiKey,
    endpoint: normalizeEndpoint(o.endpoint),
    timeoutMs: resolveTimeout(o.timeoutMs),
    doFetch: resolveFetch(o.fetch),
  };
};

type RequestOutcome =
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; code: CkxSchemaErrorCode; message: string };

/**
 * 带超时的 JSON 请求。
 * 成功（HTTP 2xx 且 body.ok === true）→ `{ok:true,data}`；
 * 其余（非 2xx / body.ok!==true / 非 JSON）→ 服务端 `error` 码；
 * 网络异常 / 超时 → `CKX_TIMEOUT`。
 */
const requestJson = async (
  doFetch: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<RequestOutcome> => {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let controller: AbortController | undefined;
  try {
    if (typeof AbortController === 'function') {
      controller = new AbortController();
      timer = setTimeout(() => controller?.abort(), timeoutMs);
    }
    const res = await doFetch(url, controller ? { ...init, signal: controller.signal } : init);
    let parsed: unknown = null;
    try {
      parsed = res && typeof res.json === 'function' ? await res.json() : null;
    } catch {
      parsed = null;
    }
    const body =
      parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : null;
    if (res && res.ok === true && body && body.ok === true) {
      return { ok: true, data: body };
    }
    const status = res && typeof res.status === 'number' ? res.status : 0;
    const code =
      body && typeof body.error === 'string' && body.error ? body.error : 'CKX_HTTP_ERROR';
    const message =
      body && typeof body.message === 'string' && body.message
        ? body.message
        : `request failed (HTTP ${status})`;
    return { ok: false, code, message };
  } catch {
    return { ok: false, code: 'CKX_TIMEOUT', message: 'request failed (network/timeout)' };
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
};

// ------------------------------------------------------------------ 响应白名单

/** 只保留已知字段属性（防服务端/中间层注入意外字段）。 */
const sanitizeField = (raw: unknown): CkxSchemaField | null => {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  const key = typeof r.key === 'string' ? r.key : '';
  if (!key) return null;
  const field: CkxSchemaField = { key, type: typeof r.type === 'string' ? r.type : 'text' };
  if (typeof r.label === 'string') field.label = r.label;
  if (typeof r.placeholder === 'string') field.placeholder = r.placeholder;
  if (typeof r.description === 'string') field.description = r.description;
  if (r.required === true) field.required = true;
  if (Array.isArray(r.options)) {
    field.options = r.options.filter((o): o is string => typeof o === 'string');
  }
  return field;
};

const sanitizeFields = (raw: unknown): CkxSchemaField[] =>
  Array.isArray(raw)
    ? raw.map(sanitizeField).filter((f): f is CkxSchemaField => f !== null)
    : [];

const sanitizeRecord = (raw: unknown): CkxSchemaRecord | null => {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  const schemaId = typeof r.schemaId === 'string' ? r.schemaId : '';
  if (!schemaId) return null;
  return {
    schemaId,
    owner: typeof r.owner === 'string' ? r.owner : '',
    version: typeof r.version === 'number' ? r.version : 1,
    fields: sanitizeFields(r.fields),
    description: typeof r.description === 'string' ? r.description : null,
    createdAt: typeof r.createdAt === 'string' ? r.createdAt : null,
    updatedAt: typeof r.updatedAt === 'string' ? r.updatedAt : null,
  };
};

const sanitizeSummary = (raw: unknown): CkxSchemaSummary | null => {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  const schemaId = typeof r.schemaId === 'string' ? r.schemaId : '';
  if (!schemaId) return null;
  return {
    schemaId,
    version: typeof r.version === 'number' ? r.version : 1,
    fields: sanitizeFields(r.fields),
    description: typeof r.description === 'string' ? r.description : null,
    updatedAt: typeof r.updatedAt === 'string' ? r.updatedAt : null,
  };
};

// ------------------------------------------------------------------ API

const register = async (options: CkxSchemaRegisterOptions): Promise<CkxSchemaRegisterResult> => {
  const { app, apiKey, endpoint, timeoutMs, doFetch } = resolveCall(options, 'register');
  const o = options as unknown as Record<string, unknown>;

  const schemaId = typeof o.schemaId === 'string' ? o.schemaId.trim() : '';
  if (!schemaId) {
    throw ckxError(CKX_PARAM_ERROR, 'ckxSchema.register requires a non-empty schemaId');
  }
  if (!Array.isArray(o.fields)) {
    throw ckxError(CKX_PARAM_ERROR, 'ckxSchema.register requires fields to be an array');
  }

  const body: Record<string, unknown> = { app, schemaId, fields: o.fields };
  if (o.version !== undefined && o.version !== null) {
    if (typeof o.version !== 'number' || !Number.isInteger(o.version) || o.version < 1) {
      throw ckxError(CKX_PARAM_ERROR, 'ckxSchema.register version must be a positive integer');
    }
    body.version = o.version;
  }
  if (o.description !== undefined && o.description !== null) {
    if (typeof o.description !== 'string') {
      throw ckxError(CKX_PARAM_ERROR, 'ckxSchema.register description must be a string');
    }
    body.description = o.description;
  }

  const outcome = await requestJson(
    doFetch,
    `${endpoint}${REGISTER_PATH}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey}` },
      body: JSON.stringify(body),
    },
    timeoutMs,
  );
  if (!outcome.ok) throw schemaError(outcome.code, outcome.message);

  const schema = sanitizeRecord(outcome.data.schema);
  if (!schema) {
    throw schemaError('CKX_HTTP_ERROR', 'ckxSchema.register: malformed server response (missing schema)');
  }
  return { created: outcome.data.created === true, schema };
};

const list = async (options: CkxSchemaListOptions): Promise<CkxSchemaListResult> => {
  const { app, apiKey, endpoint, timeoutMs, doFetch } = resolveCall(options, 'list');
  const outcome = await requestJson(
    doFetch,
    `${endpoint}${REGISTER_PATH}?app=${encodeURIComponent(app)}`,
    { method: 'GET', headers: { Authorization: `Bearer ${apiKey}` } },
    timeoutMs,
  );
  if (!outcome.ok) throw schemaError(outcome.code, outcome.message);

  const rawSchemas = Array.isArray(outcome.data.schemas) ? outcome.data.schemas : [];
  const schemas = rawSchemas
    .map(sanitizeSummary)
    .filter((s): s is CkxSchemaSummary => s !== null);
  return {
    app: typeof outcome.data.app === 'string' ? outcome.data.app : app,
    schemas,
    count: typeof outcome.data.count === 'number' ? outcome.data.count : schemas.length,
  };
};

const remove = async (options: CkxSchemaRemoveOptions): Promise<CkxSchemaRemoveResult> => {
  const { app, apiKey, endpoint, timeoutMs, doFetch } = resolveCall(options, 'remove');
  const schemaId = typeof options.schemaId === 'string' ? options.schemaId.trim() : '';
  if (!schemaId) {
    throw ckxError(CKX_PARAM_ERROR, 'ckxSchema.remove requires a non-empty schemaId');
  }
  const outcome = await requestJson(
    doFetch,
    `${endpoint}${REGISTER_PATH}?app=${encodeURIComponent(app)}&schemaId=${encodeURIComponent(schemaId)}`,
    { method: 'DELETE', headers: { Authorization: `Bearer ${apiKey}` } },
    timeoutMs,
  );
  if (!outcome.ok) throw schemaError(outcome.code, outcome.message);
  if (outcome.data.deleted !== true) {
    throw schemaError('CKX_HTTP_ERROR', 'ckxSchema.remove: server did not confirm deletion');
  }
  return {
    schemaId: typeof outcome.data.schemaId === 'string' ? outcome.data.schemaId : schemaId,
    owner: typeof outcome.data.owner === 'string' ? outcome.data.owner : app,
    deleted: true,
  };
};

// ------------------------------------------------------------------ 导出

/** 签约 schema 自助注册单例。 */
export const ckxSchema: CkxSchema = { register, list, remove };
