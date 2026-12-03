import { ProxyPool, type ProxyRoute } from "./proxyPool";
import * as protectedSettings from "../settings/protectedSettings";

export const usesNativeNetwork = () => typeof window !== "undefined" && Boolean((window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__);
async function invoke<T = unknown>(command: string, args?: Record<string, unknown>): Promise<T> { return (await import("@tauri-apps/api/core")).invoke<T>(command, args); }

let storage: Storage | undefined;
try { storage = localStorage; } catch { /* Session-only settings. */ }
export const proxyPool = new ProxyPool(storage, Date.now, protectedSettings);
type NativeEvent = { kind: "started" } | { kind: "headers"; status: number; headers: Record<string, string> } | { kind: "chunk"; data: number[] } | { kind: "end" };
interface NetworkFailure { code: string; retryable: boolean; message: string }
export const nativeRoute = (route: ProxyRoute) => ({ mode: route.mode, url: route.node?.url, username: route.node?.username, password: route.node?.password });

async function nativeFetch(url: string, init: RequestInit, route: ProxyRoute): Promise<Response> {
  const { Channel } = await import("@tauri-apps/api/core");
  return new Promise((resolve, reject) => {
    const id = crypto.randomUUID();
    let started = false;
    let ended = false;
    let stream!: ReadableStreamDefaultController<Uint8Array>;
    const cleanup = () => init.signal?.removeEventListener("abort", abort);
    const fail = (error: unknown) => {
      if (ended) return;
      ended = true; cleanup();
      const failure = error as NetworkFailure;
      const detail = error instanceof Error ? error : Object.assign(new Error(failure.message || "网络请求失败"), { code: failure.code || "NETWORK_FAILED", retryable: failure.retryable === true });
      if (started) stream.error(detail); else reject(detail);
    };
    const cancelNative = () => { void invoke("network_cancel", { id }).catch(() => {}); };
    const abortReason = () => init.signal?.reason instanceof Error ? init.signal.reason : new DOMException("Aborted", "AbortError");
    const abort = () => { cancelNative(); fail(abortReason()); };
    if (init.signal?.aborted) { reject(abortReason()); return; }
    const body = new ReadableStream<Uint8Array>({ start(controller) { stream = controller; }, cancel() { ended = true; cleanup(); void invoke("network_cancel", { id }).catch(() => {}); } });
    const events = new Channel<NativeEvent>();
    events.onmessage = event => {
      // Cancellation can arrive before the asynchronous command registers its ID.
      // Reassert it after registration so stopped requests cannot survive that race.
      if (event.kind === "started") {
        if (ended || init.signal?.aborted) cancelNative();
        return;
      }
      if (ended) return;
      if (event.kind === "headers") {
        started = true;
        resolve(new Response([204, 205, 304].includes(event.status) || init.method === "HEAD" ? null : body, { status: event.status, headers: event.headers }));
      } else if (event.kind === "chunk") stream.enqueue(new Uint8Array(event.data));
      else { ended = true; cleanup(); stream.close(); }
    };
    init.signal?.addEventListener("abort", abort, { once: true });
    const headers: Record<string, string> = {};
    new Headers(init.headers).forEach((value, key) => { headers[key] = value; });
    void invoke("network_request", { request: { id, url, method: init.method || "GET", headers, body: init.body || null, route: nativeRoute(route) }, onEvent: events }).catch(fail);
  });
}

export async function modelFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  let request: Request;
  try {
    request = new Request(input instanceof Request ? input : new URL(String(input), typeof window === "undefined" ? "http://localhost" : window.location.href), init);
  } catch {
    // Request validation errors can include the supplied URL or header value.
    throw Object.assign(new Error("模型请求地址或请求头无效，请检查模型配置"), { code: "INPUT_INVALID" });
  }
  const routes = proxyPool.routes("model");
  const policy = proxyPool.getSnapshot().config.model.mode;
  if (!usesNativeNetwork()) {
    if (routes[0].mode !== "system") throw Object.assign(new Error("指定代理与直连控制需要桌面应用；浏览器预览使用浏览器网络设置"), { code: "PROXY_CONFIG" });
    // Browsers hide the Location of manual redirects. Fail closed before a
    // 307/308 can forward a private prompt to another origin.
    const response = await fetch(request, { redirect: "manual" });
    if (response.type === "opaqueredirect" || [301, 302, 303, 307, 308].includes(response.status)) {
      throw Object.assign(new Error("模型服务发生重定向，请配置最终端点地址"), { code: "NETWORK_REDIRECT", retryable: false });
    }
    return response;
  }
  const options: RequestInit = { method: request.method, headers: request.headers, signal: request.signal, body: ["GET", "HEAD"].includes(request.method) ? undefined : await request.text() };
  for (let index = 0; index < routes.length; index++) {
    const route = routes[index];
    const start = performance.now();
    try {
      const response = await nativeFetch(request.url, options, route);
      if (route.node) proxyPool.observe(route.node.id, { state: "healthy", checkedAt: Date.now(), latencyMs: Math.round(performance.now() - start) }, route.node);
      return response;
    } catch (error) {
      const fault = error as Error & { retryable?: boolean; code?: string };
      if (request.signal.aborted || fault.name === "AbortError") throw error;
      if (route.node && fault.code !== "NETWORK_REDIRECT") proxyPool.observe(route.node.id, { state: "failed", checkedAt: Date.now(), error: fault.message }, route.node);
      if (!fault.retryable || policy === "fixed" || index === routes.length - 1) throw error;
    }
  }
  throw new Error("代理池暂无可用节点");
}

export async function testProxy(id: string, url: string): Promise<void> {
  const node = proxyPool.getSnapshot().config.nodes.find(item => item.id === id);
  if (!node) return;
  if (proxyPool.getSnapshot().unavailableNodeIds.includes(id)) throw new Error("请先恢复或重新填写该节点的代理密码");
  if (!usesNativeNetwork()) throw new Error("请在桌面应用中测试代理连接");
  const target = new URL(url);
  if (!["http:", "https:"].includes(target.protocol) || target.username || target.password) throw new Error("请填写 HTTP 或 HTTPS 测试地址");
  proxyPool.observe(id, { state: "checking", checkedAt: Date.now() }, node);
  try {
    const result = await invoke<{ latencyMs: number; status: number }>("network_probe", { url: target.href, route: nativeRoute({ mode: "proxy", node }) });
    proxyPool.observe(id, { state: "healthy", checkedAt: Date.now(), latencyMs: result.latencyMs }, node);
  } catch (error) {
    proxyPool.observe(id, { state: "failed", checkedAt: Date.now(), error: (error as NetworkFailure)?.message || "代理连接失败" }, node);
  }
}

export function redactProxyOutput(text: string, route: ProxyRoute): string {
  for (const value of [route.node?.password, route.node?.username]) {
    if (value) for (const form of new Set([value, encodeURIComponent(value)])) text = text.split(form).join("[redacted]");
  }
  return text;
}

export function modelProviderError(envelope: unknown, httpStatus?: number): Error {
  const fields = envelope && typeof envelope === "object" ? envelope as Record<string, unknown> : {};
  const candidate = httpStatus ?? fields.status;
  const status = typeof candidate === "number" && Number.isInteger(candidate) && candidate >= 300 && candidate <= 599 ? candidate : undefined;
  const markers = [fields.code, fields.type];
  const providerMessage = typeof envelope === "string" ? envelope : fields.message;
  const quotaHint = /insufficient[_ -]?quota|quota[_ -]?(?:exceeded|exhausted)|billing[_ -]?hard[_ -]?limit|credit[_ -]?(?:balance|exhausted)|余额不足|额度不足/i;
  let code: string | undefined;
  if (status === 402 || [providerMessage, ...markers].some(value => typeof value === "string" && quotaHint.test(value))) code = "MODEL_QUOTA";
  else if (markers.includes("invalid_api_key") || markers.includes("authentication_error")) code = "MODEL_AUTH";
  else if (markers.includes("rate_limit_exceeded") || markers.includes("rate_limit_error")) code = "MODEL_RATE_LIMIT";
  else if (markers.includes("invalid_request_error")) code = "INPUT_INVALID";
  const label = status ? `LLM HTTP ${status}` : "模型服务返回错误";
  return Object.assign(new Error(code ? `${label} (${code})` : label), { status, code });
}

// Quota and throttling can both use 429. Inspect only a small, timely error
// envelope for its classification, without retaining provider-supplied text.
async function quotaEnvelope(response: Response): Promise<unknown> {
  const reader = response.body?.getReader();
  if (!reader) return;
  let expired = false;
  const timeout = setTimeout(() => { expired = true; void reader.cancel().catch(() => {}); }, 1000);
  const decoder = new TextDecoder();
  let text = "", bytes = 0;
  try {
    while (!expired) {
      const { done, value } = await reader.read();
      if (done) {
        if (expired) return;
        text += decoder.decode();
        try { const data = JSON.parse(text); return data?.error ?? data; }
        catch { return text; }
      }
      bytes += value.byteLength;
      if (bytes > 8192) return;
      text += decoder.decode(value, { stream: true });
    }
  } catch { /* The HTTP status still describes an incomplete or non-JSON error. */ }
  finally {
    clearTimeout(timeout);
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export async function modelResponseError(response: Response): Promise<Error> {
  const retryAfter = response.headers.get("retry-after");
  const seconds = retryAfter === null ? NaN : Number(retryAfter);
  const retryAfterMs = Number.isFinite(seconds) ? Math.max(0, seconds * 1000)
    : retryAfter ? Math.max(0, Date.parse(retryAfter) - Date.now()) : undefined;
  const envelope = response.status === 429 ? await quotaEnvelope(response) : undefined;
  if (response.status !== 429) void response.body?.cancel().catch(() => {});
  const error = modelProviderError(envelope, response.status);
  return Object.assign(error, { retryAfterMs: Number.isSafeInteger(retryAfterMs) ? retryAfterMs : undefined });
}
