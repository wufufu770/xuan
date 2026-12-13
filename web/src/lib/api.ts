/**
 * 后端接口封装。
 *
 * 约定：接口统一返回 `{ code, message, data }` 信封，业务失败时 HTTP 状态码仍是 200、
 * 错误码在 body.code 里；少数列表接口直接返回裸对象（items / total / page / size）。
 * 这里把两种形状都归一成「成功返回 data，失败抛 ApiError」。
 */

const TOKEN_KEY = "xuanlan:token";
const USER_KEY = "xuanlan:user";

export interface Envelope<T> {
  code: number;
  message: string;
  data: T;
}

export interface Page<T> {
  items: T[];
  total: number;
  page?: number;
  size?: number;
}

export type QueryValue = string | number | boolean | null | undefined;
export type Query = Record<string, QueryValue>;

export class ApiError extends Error {
  code: number;
  status: number;
  data: unknown;

  constructor(code: number, message: string, status = 200, data: unknown = undefined) {
    super(message);
    this.name = "ApiError";
    this.code = code;
    this.status = status;
    this.data = data;
  }

  /** 未登录 / 登录已失效 */
  get unauthorized() {
    return this.code === 401;
  }

  /** 权限不足 */
  get forbidden() {
    return this.code === 403;
  }
}

const HTTP_MESSAGES: Record<number, string> = {
  404: "接口不存在：服务未启用或前后端版本不匹配",
  405: "请求方法不被接口支持",
  413: "请求体过大",
  429: "请求过于频繁，请稍后重试",
  502: "后端服务未响应",
  503: "后端服务暂不可用",
  504: "后端处理超时",
};

function httpMessage(status: number) {
  return HTTP_MESSAGES[status] ?? `请求失败（HTTP ${status}）`;
}

export const session = {
  token(): string | null {
    return localStorage.getItem(TOKEN_KEY);
  },
  user(): { username: string; role?: string } | null {
    try {
      const raw = localStorage.getItem(USER_KEY);
      return raw ? (JSON.parse(raw) as { username: string; role?: string }) : null;
    } catch {
      return null;
    }
  },
  save(token: string, user: { username: string; role?: string }) {
    localStorage.setItem(TOKEN_KEY, token);
    localStorage.setItem(USER_KEY, JSON.stringify(user));
  },
  clear() {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
  },
};

export function withQuery(path: string, query?: Query): string {
  if (!query) return path;
  const qs = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === "") continue;
    qs.set(key, String(value));
  }
  const text = qs.toString();
  if (!text) return path;
  return `${path}${path.includes("?") ? "&" : "?"}${text}`;
}

let unauthorizedHandler: (() => void) | null = null;

/** 注册「登录失效」回调（由应用外壳设置，用于跳转登录页） */
export function onUnauthorized(handler: (() => void) | null) {
  unauthorizedHandler = handler;
}

export async function request<T>(path: string, init: RequestInit = {}, query?: Query): Promise<T> {
  const headers = new Headers(init.headers);
  const token = session.token();
  if (token) headers.set("Token", token);
  if (init.body !== undefined && !(init.body instanceof FormData)) {
    if (!headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  }

  let response: Response;
  try {
    response = await fetch(withQuery(path, query), { ...init, headers });
  } catch (error) {
    const aborted = error instanceof DOMException && error.name === "AbortError";
    if (aborted) throw error;
    throw new ApiError(0, "无法连接到服务器，请检查网络或后端服务状态", 0);
  }

  const text = await response.text();
  let body: unknown = null;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      body = null;
    }
  }

  const envelope = body && typeof body === "object" && typeof (body as Envelope<unknown>).code === "number"
    ? (body as Envelope<unknown>)
    : null;

  if (!response.ok) {
    if (envelope) {
      throw new ApiError(envelope.code, envelope.message || httpMessage(response.status), response.status, envelope.data);
    }
    // 参数校验失败时后端返回 { message, errors: { 字段: 原因 } }，HTTP 400
    const invalid = body && typeof body === "object" ? (body as { message?: string; errors?: Record<string, string> }) : null;
    if (invalid?.errors) {
      const detail = Object.entries(invalid.errors)
        .map(([field, reason]) => `${field}：${reason}`)
        .join("；");
      throw new ApiError(response.status, `参数不合法 — ${detail}`, response.status);
    }
    throw new ApiError(response.status, invalid?.message || httpMessage(response.status), response.status);
  }

  if (!envelope) {
    return body as T;
  }
  if (envelope.code === 401) unauthorizedHandler?.();
  if (envelope.code !== 200) {
    throw new ApiError(envelope.code, envelope.message || "请求失败", response.status, envelope.data);
  }
  // 列表接口是扁平信封 { code, page, size, total, items, query }，没有 data 这一层
  if (!("data" in envelope) && Array.isArray((body as { items?: unknown }).items)) {
    return body as T;
  }
  return envelope.data as T;
}

type JsonBody = unknown;

function json(body: JsonBody): RequestInit {
  return body === undefined ? {} : { body: JSON.stringify(body) };
}

export const http = {
  get<T>(path: string, query?: Query, signal?: AbortSignal) {
    return request<T>(path, { method: "GET", signal }, query);
  },
  post<T>(path: string, body?: JsonBody, query?: Query) {
    return request<T>(path, { method: "POST", ...json(body) }, query);
  },
  /** 后端多数删除接口用 POST；保留 put 以防个别路由 */
  put<T>(path: string, body?: JsonBody, query?: Query) {
    return request<T>(path, { method: "PUT", ...json(body) }, query);
  },
  patch<T>(path: string, body?: JsonBody, query?: Query) {
    return request<T>(path, { method: "PATCH", ...json(body) }, query);
  },
  del<T>(path: string, query?: Query, body?: JsonBody) {
    return request<T>(path, { method: "DELETE", ...json(body) }, query);
  },
  /** 下载文件：导出接口返回二进制流，需要带令牌所以不能直接用链接 */
  async blob(path: string, query?: Query): Promise<{ blob: Blob; filename?: string }> {
    const response = await fetch(withQuery(path, query), { headers: { Token: session.token() ?? "" } });
    if (!response.ok) throw new ApiError(response.status, httpMessage(response.status), response.status);
    const disposition = response.headers.get("Content-Disposition") ?? "";
    const match = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(disposition);
    return { blob: await response.blob(), filename: match ? decodeURIComponent(match[1]) : undefined };
  },
};

export function errorMessage(error: unknown, fallback = "操作失败"): string {
  if (error instanceof ApiError) {
    // 审计员对所有写接口都会收到后端的 "auditor role is read-only"
    if (error.code === 403) return "当前角色为只读，不能执行该操作";
    return error.message || fallback;
  }
  if (error instanceof Error && error.message) return error.message;
  return fallback;
}
