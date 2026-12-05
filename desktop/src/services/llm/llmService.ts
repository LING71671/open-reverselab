import { supportsProtectedSettings, sealSettings, openSettings, isSealedSettings } from "../settings/protectedSettings";
import { modelFetch, modelProviderError, modelResponseError, usesNativeNetwork } from "../network/networkService";

export interface ChatMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

export interface CompletionResult {
  content: string;
  reasoning?: string;
  usage?: {
    promptTokens: number;
    completionTokens: number;
    totalTokens: number;
  };
  durationMs: number;
  model: string;
}

export interface ProviderConfig {
  id: string;
  name: string;
  baseUrl: string;
  apiKey?: string;
  model?: string;
}

interface SavedProvider extends ProviderConfig { models?: string[] }

export function resolveModelUrl(base: string, path: string): string {
  const cleanBase = base.replace(/\/+$/, "");
  if (import.meta.env.DEV && !usesNativeNetwork() &&
      ["/api/llm", "/api/llm/v1", "https://tokenrhythm.studio", "https://tokenrhythm.studio/v1"].includes(cleanBase)) {
    return `/api/llm/v1${path}`;
  }
  return `${cleanBase}${path}`;
}

function readPreference(key: string): string | null {
  try { return localStorage.getItem(key); } catch { return null; }
}

function isLocalModelEndpoint(baseUrl: string): boolean {
  try {
    const endpoint = new URL(baseUrl);
    if (!["http:", "https:"].includes(endpoint.protocol) || endpoint.username || endpoint.password) return false;
    const host = endpoint.hostname;
    return host === "localhost" || host === "localhost." || host === "[::1]" || /^127(?:\.\d{1,3}){3}$/.test(host);
  } catch { return false; }
}

/** The settings probe requests five tokens and expects one non-streaming completion. */
async function validateHealthResponse(response: Response, signal: AbortSignal, model: string): Promise<void> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error("模型测试响应为空");
  const limit = 64 * 1024;
  const cancel = () => { void reader.cancel().catch(() => {}); };
  const decoder = new TextDecoder();
  let text = "", bytes = 0;
  signal.addEventListener("abort", cancel, { once: true });
  try {
    if (response.headers.get("content-type")?.split(";")[0].trim().toLowerCase() === "text/event-stream") {
      throw new Error("模型测试需要非流式 JSON 响应");
    }
    if (Number(response.headers.get("content-length")) > limit) throw new Error("模型测试响应超过 64 KiB");
    while (!signal.aborted) {
      let chunk: ReadableStreamReadResult<Uint8Array>;
      try { chunk = await reader.read(); }
      catch { signal.throwIfAborted(); throw new Error("读取模型测试响应失败"); }
      if (chunk.done) break;
      bytes += chunk.value.byteLength;
      if (bytes > limit) throw new Error("模型测试响应超过 64 KiB");
      text += decoder.decode(chunk.value, { stream: true });
    }
    signal.throwIfAborted();
    let data;
    try { data = JSON.parse(text + decoder.decode()); }
    catch { throw new Error("模型测试响应不是有效的 JSON"); }
    if (data?.error != null) throw modelProviderError(data.error);
    if (!model) {
      if (!Array.isArray(data?.data)) throw new Error("模型测试响应缺少模型列表");
      return;
    }
    const message = Array.isArray(data?.choices) && data.choices[0]?.message;
    if (!message || (message.role !== undefined && message.role !== "assistant") ||
        ![message.content, message.reasoning_content].some(value => typeof value === "string" && value.trim())) {
      throw new Error("模型测试响应缺少有效的助手回答");
    }
  } finally {
    signal.removeEventListener("abort", cancel);
    cancel();
    reader.releaseLock();
  }
}

export function deriveProviderName(urlOrHost: string): string {
  try {
    const raw = urlOrHost.startsWith("http") ? new URL(urlOrHost).hostname : urlOrHost;
    const belongsTo = (domain: string) => raw === domain || raw.endsWith(`.${domain}`);
    if (belongsTo("tokenrhythm.studio")) return "TokenRhythm";
    if (belongsTo("openai.com")) return "OpenAI";
    if (belongsTo("anthropic.com")) return "Anthropic";
    if (belongsTo("deepseek.com")) return "DeepSeek";
    if (belongsTo("siliconflow.cn")) return "SiliconFlow";
    return raw.replace(/^api\./, "").split(".")[0] || "Custom";
  } catch {
    return "Custom";
  }
}

export class LlmService {
  private providers: SavedProvider[] = [];
  private activeProviderId: string = "";
  private defaultModel: string;

  private credentialWrites: Promise<void> = Promise.resolve();
  private activeWrite?: Promise<void>;
  private initialized = false;
  private credentialIssue: "locked" | "migration" | null = null;
  private storedProviders: string | null = null;

  constructor() {
    const savedModel = readPreference("reverselab_model");
    this.defaultModel = (savedModel ?? (import.meta.env.VITE_LLM_MODEL as string) ?? "").trim();
  }

  private serialize(change: () => Promise<void>): Promise<void> {
    const operation = this.credentialWrites.then(change);
    this.activeWrite = operation;
    const settled = () => { if (this.activeWrite === operation) this.activeWrite = undefined; };
    this.credentialWrites = operation.then(settled, settled);
    return operation;
  }

  public waitForCredentialWrites(): Promise<void> { return this.activeWrite ?? Promise.resolve(); }

  public initializeCredentials(): Promise<void> {
    return this.serialize(async () => {
      if (this.initialized && !this.credentialIssue) return;
      const raw = readPreference("reverselab_providers");
      this.storedProviders = raw;
      let records: unknown = [];
      let encrypted = false;
      try {
        if (raw) records = JSON.parse(raw);
        encrypted = isSealedSettings(records);
        if (encrypted) {
          if (!supportsProtectedSettings()) throw new Error();
          records = JSON.parse(await openSettings("model", records));
          if (!Array.isArray(records)) throw new Error();
        }
      } catch {
        this.credentialIssue = "locked";
        return;
      }
      const saved = Array.isArray(records) ? records : [];
      const valid = saved.filter(p => p && typeof p.id === "string" && p.id.trim() &&
        typeof p.baseUrl === "string" && p.baseUrl.trim() &&
        (p.name == null || typeof p.name === "string") && (p.apiKey == null || typeof p.apiKey === "string") &&
        (p.model === undefined || typeof p.model === "string"));
      if (encrypted && valid.length !== saved.length) {
        this.credentialIssue = "locked";
        return;
      }
      this.providers = valid.map(p => ({
          id: p.id, baseUrl: p.baseUrl,
          name: !p.name || p.name === "Default" || p.name === "默认" ? deriveProviderName(p.baseUrl) : p.name,
          ...(p.apiKey ? { apiKey: p.apiKey } : {}),
          ...(p.model !== undefined ? { model: p.model } : {}),
          ...(Array.isArray(p.models) ? { models: p.models.filter((id: unknown) => typeof id === "string") } : {}),
        }));
      const envUrl = import.meta.env.VITE_LLM_BASE_URL as string | undefined;
      const migrateLegacyKeys = !encrypted && this.providers.some(p => p.apiKey);
      if (!this.providers.length && envUrl) {
        this.providers.push({ id: "env-provider", name: deriveProviderName(envUrl), baseUrl: envUrl,
          apiKey: import.meta.env.VITE_LLM_API_KEY as string | undefined });
      }
      const savedId = readPreference("reverselab_active_provider_id");
      this.activeProviderId = this.providers.find(p => p.id === savedId)?.id || this.providers[0]?.id || "";
      const active = this.providers.find(p => p.id === this.activeProviderId);
      const migrateLegacyModel = Boolean(raw && active && active.model === undefined && this.defaultModel);
      if (active && active.model === undefined && this.defaultModel) active.model = this.defaultModel;
      this.initialized = true;
      this.credentialIssue = null;
      if (migrateLegacyKeys || migrateLegacyModel) {
        try { await this.persist(this.providers); }
        catch { this.credentialIssue = "migration"; }
      }
    });
  }

  public getCredentialIssue() { return this.credentialIssue; }

  public clearUnreadableProviders(): Promise<void> {
    return this.serialize(async () => {
      if (this.credentialIssue !== "locked") return;
      this.checkStoredProviders();
      localStorage.removeItem("reverselab_providers");
      this.storedProviders = null;
      this.providers = [];
      this.activeProviderId = "";
      this.credentialIssue = null;
      this.initialized = true;
    });
  }

  private checkStoredProviders(): void {
    if (localStorage.getItem("reverselab_providers") !== this.storedProviders) {
      throw new Error("其他窗口已更改提供商配置，请重新打开应用后再保存");
    }
  }

  private async persist(providers: SavedProvider[]): Promise<void> {
    const encoded = supportsProtectedSettings() && providers.some(p => p.apiKey)
      ? await sealSettings("model", JSON.stringify(providers))
      : JSON.stringify(providers.map(({ id, name, baseUrl, model, models }) => ({ id, name, baseUrl, model, models })));
    this.checkStoredProviders();
    localStorage.setItem("reverselab_providers", encoded);
    this.storedProviders = encoded;
  }

  private async commitProviders(next: SavedProvider[]): Promise<void> {
    if (this.credentialIssue === "locked") throw new Error("请先恢复或清除无法读取的提供商配置");
    await this.persist(next);
    this.providers = next;
    this.credentialIssue = null;
  }

  public getProviders(): ProviderConfig[] { return this.providers.map(({ models, ...provider }) => provider); }

  public getActiveProviderId(): string { return this.activeProviderId; }

  public getActiveProvider(): ProviderConfig | undefined {
    return this.getProviders().find(p => p.id === this.activeProviderId);
  }

  public setActiveProviderId(id: string): void {
    if (this.providers.some(p => p.id === id)) {
      localStorage.setItem("reverselab_active_provider_id", id);
      this.activeProviderId = id;
      if (readPreference("reverselab_evidence_fallback_provider") === id) this.setEvidenceFallbackProviderId("");
      if (readPreference("reverselab_execution_fallback_provider") === id) this.setExecutionFallbackProviderId("");
    }
  }

  public addProvider(provider: ProviderConfig, activate = true): Promise<void> {
    const entry = { ...provider };
    return this.serialize(async () => {
      const index = this.providers.findIndex(p => p.id === entry.id);
      const next = [...this.providers];
      const previous = next[index];
      if (previous) {
        const sameEndpoint = previous.baseUrl === entry.baseUrl && (previous.apiKey || "") === (entry.apiKey || "");
        next[index] = { ...entry, model: entry.model ?? previous.model, models: sameEndpoint ? previous.models : undefined };
      } else next.push({ ...entry, model: entry.model ?? (this.providers.length ? undefined : this.defaultModel || undefined) });
      await this.commitProviders(next);
      if (activate || !this.activeProviderId) this.setActiveProviderId(entry.id);
    });
  }

  public removeProvider(id: string): Promise<void> {
    return this.serialize(async () => {
      await this.commitProviders(this.providers.filter(p => p.id !== id));
      if (readPreference("reverselab_evidence_fallback_provider") === id) this.setEvidenceFallbackProviderId("");
      if (readPreference("reverselab_execution_fallback_provider") === id) this.setExecutionFallbackProviderId("");
      if (this.activeProviderId === id) {
        const next = this.providers[0];
        if (next) this.setActiveProviderId(next.id);
        else {
          this.activeProviderId = "";
          localStorage.setItem("reverselab_active_provider_id", "");
        }
      }
    });
  }

  public getApiKey(): string { return this.getActiveProvider()?.apiKey || ""; }

  private updateActiveProvider(fields: Partial<Pick<ProviderConfig, "apiKey" | "baseUrl">>): Promise<void> {
    return this.serialize(async () => {
      const active = this.getActiveProvider();
      if (active) await this.commitProviders(this.providers.map(p => p.id === active.id ? { ...p, ...fields, models: undefined } : p));
    });
  }

  public setApiKey(key: string): Promise<void> { return this.updateActiveProvider({ apiKey: key }); }

  public getModel(providerId = this.activeProviderId): string {
    return providerId ? this.providers.find(p => p.id === providerId)?.model || "" : this.defaultModel;
  }

  public setModel(model: string): Promise<void> {
    const id = this.activeProviderId;
    if (!id) {
      localStorage.setItem("reverselab_model", model);
      this.defaultModel = model;
      return Promise.resolve();
    }
    return this.serialize(async () => {
      if (!this.providers.some(p => p.id === id)) return;
      await this.commitProviders(this.providers.map(p => p.id === id ? { ...p, model } : p));
      localStorage.setItem("reverselab_model", model);
    });
  }

  public getEvidenceFallbackProviderId(): string {
    const id = readPreference("reverselab_evidence_fallback_provider");
    return id && id !== this.activeProviderId && this.providers.some(p => p.id === id) ? id : "";
  }

  public setEvidenceFallbackProviderId(id: string): void {
    if (id && (id === this.activeProviderId || !this.providers.some(p => p.id === id))) throw new Error("请选择其他已保存的提供商");
    localStorage.setItem("reverselab_evidence_fallback_provider", id);
  }

  public getExecutionFallbackProviderId(): string {
    const id = readPreference("reverselab_execution_fallback_provider");
    return id && id !== this.activeProviderId && this.providers.some(p => p.id === id) ? id : "";
  }

  public setExecutionFallbackProviderId(id: string): void {
    if (id && (id === this.activeProviderId || !this.providers.some(p => p.id === id))) throw new Error("请选择其他已保存的提供商");
    localStorage.setItem("reverselab_execution_fallback_provider", id);
  }

  public getExecutionFallback(): { provider: ProviderConfig; model: string } | undefined {
    const id = this.getExecutionFallbackProviderId();
    if (!id) return undefined;
    const provider = this.providers.find(p => p.id === id);
    const model = this.getModel(id);
    if (!provider?.baseUrl || !model) return undefined;
    return { model, provider: { id: provider.id, name: provider.name, baseUrl: provider.baseUrl, apiKey: provider.apiKey || "" } };
  }

  public getBaseUrl(): string {
    return this.getActiveProvider()?.baseUrl || (import.meta.env.VITE_LLM_BASE_URL as string) || "";
  }

  public setBaseUrl(url: string): Promise<void> { return this.updateActiveProvider({ baseUrl: url }); }

  public getCachedModels(providerId = this.getActiveProviderId()): string[] {
    const provider = this.providers.find(item => item.id === providerId);
    return [...(provider?.models || [])];
  }

  public async fetchModels(providerId?: string): Promise<string[]> {
    const provider = providerId
      ? this.providers.find((p) => p.id === providerId)
      : this.getActiveProvider();

    if (!provider || !provider.baseUrl) {
      return [];
    }

    const baseUrl = provider.baseUrl, apiKey = provider.apiKey;
    try {
      const url = resolveModelUrl(provider.baseUrl, "/models");
      const headers: Record<string, string> = {};
      const key = provider.apiKey || "";
      if (key) {
        headers["Authorization"] = `Bearer ${key}`;
      }

      const res = await modelFetch(url, { headers, signal: AbortSignal.timeout(10000) });
      if (res.ok) {
        const data = await res.json();
        const list: string[] = Array.isArray(data.data) ? [...new Set<string>(data.data.map((m: any) => m?.id).filter((id: unknown): id is string => typeof id === "string" && Boolean(id.trim())))] : [];
        let accepted = false;
        await this.serialize(async () => {
          const current = this.providers.find(p => p.id === provider.id);
          if (!current || current.baseUrl !== baseUrl || current.apiKey !== apiKey) return;
          await this.commitProviders(this.providers.map(p => p.id === provider.id ? { ...p, models: list } : p));
          accepted = true;
        });
        return accepted ? list : [];
      }
      void res.body?.cancel().catch(() => {});
    } catch {
      // live fetch error, return empty
    }
    return [];
  }

  public async checkHealth(cancelSignal?: AbortSignal, providerId = this.activeProviderId): Promise<{ ok: boolean; latencyMs: number; error?: string }> {
    const start = performance.now();
    const active = this.providers.find(p => p.id === providerId);
    const model = this.getModel(providerId);
    const local = isLocalModelEndpoint(active?.baseUrl || "");
    const deadline = AbortSignal.timeout(local ? 60_000 : 10_000);
    const signal = cancelSignal ? AbortSignal.any([cancelSignal, deadline]) : deadline;
    try {
      signal.throwIfAborted();
      if (!active?.baseUrl) throw new Error("请先配置 API 地址");
      const url = resolveModelUrl(active.baseUrl, model ? "/chat/completions" : "/models");
      const res = await modelFetch(url, {
        method: model ? "POST" : "GET",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          ...(active.apiKey ? { Authorization: `Bearer ${active.apiKey}` } : {}),
        },
        body: model ? JSON.stringify({
          model,
          messages: [{ role: "user", content: "ping" }],
          max_tokens: 5,
          stream: false,
        }) : undefined,
        signal,
      });

      if (!res.ok) throw await modelResponseError(res);
      await validateHealthResponse(res, signal, model);
      return { ok: true, latencyMs: Math.round(performance.now() - start) };
    } catch (err: any) {
      return {
        ok: false,
        latencyMs: Math.round(performance.now() - start),
        error: cancelSignal?.aborted ? "已取消模型连接测试"
          : deadline.aborted ? (local ? "本机模型在 60 秒内未完成连接测试。请确认服务已启动、模型已加载，然后重试。" : "模型连接测试超时（10 秒）。请检查 API 地址、网络和代理后重试。")
          : err.message || String(err),
      };
    }
  }

  public async complete(
    messages: ChatMessage[],
    options?: {
      model?: string;
      temperature?: number;
      maxTokens?: number;
      timeoutMs?: number;
      signal?: AbortSignal;
      provider?: ProviderConfig;
      providerId?: string;
    }
  ): Promise<CompletionResult> {
    const start = performance.now();
    const explicitId = options?.providerId !== undefined;
    const active = explicitId ? this.providers.find(p => p.id === options.providerId) : options?.provider || this.getActiveProvider();
    if (explicitId && !active) throw new Error("提供商不存在");
    const model = explicitId ? active?.model : options?.model || active?.model || this.getModel();
    if (!active?.baseUrl || !model) throw new Error("请先配置 API 地址和模型 ID");
    const url = resolveModelUrl(active.baseUrl, "/chat/completions");
    const key = active.apiKey || "";

    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    if (options?.timeoutMs !== undefined && Number.isFinite(options.timeoutMs)) {
      const deadline = performance.now() + Math.max(0, options.timeoutMs);
      const checkDeadline = () => {
        const remaining = deadline - performance.now();
        if (remaining <= 0) controller.abort(new DOMException("Model request deadline exceeded", "TimeoutError"));
        else timer = setTimeout(checkDeadline, Math.min(remaining, 2147483647));
      };
      checkDeadline();
    }

    const abortHandler = () => controller.abort(options?.signal?.reason);
    if (options?.signal) {
      if (options.signal.aborted) controller.abort(options.signal.reason);
      else options.signal.addEventListener("abort", abortHandler, { once: true });
    }

    try {
      const res = await modelFetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${key}`,
        },
        body: JSON.stringify({
          model,
          messages,
          temperature: options?.temperature ?? 0.3,
          ...(options?.maxTokens !== undefined && Number.isFinite(options.maxTokens) ? { max_tokens: options.maxTokens } : {}),
        }),
        signal: controller.signal,
      });

      const durationMs = Math.round(performance.now() - start);

      if (!res.ok) {
        throw await modelResponseError(res);
      }

      const data = await res.json().catch((error: unknown) => {
        if (error instanceof SyntaxError) throw new Error("模型返回的 JSON 格式无效");
        throw error;
      });
      if (data?.error) throw modelProviderError(data.error);
      const choice = data.choices?.[0];
      const message = choice?.message || {};

      return {
        content: message.content || "",
        reasoning: message.reasoning_content || undefined,
        usage: data.usage
          ? {
              promptTokens: data.usage.prompt_tokens || 0,
              completionTokens: data.usage.completion_tokens || 0,
              totalTokens: data.usage.total_tokens || 0,
            }
          : undefined,
        durationMs,
        model,
      };
    } finally {
      clearTimeout(timer);
      if (options?.signal) {
        options.signal.removeEventListener("abort", abortHandler);
      }
    }
  }
}

export const llmService = new LlmService();
