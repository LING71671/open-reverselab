export type ProxyMode = "system" | "direct" | "fixed" | "failover" | "round-robin";
export type NetworkScope = "model" | "tools";
export interface ProxyNode { id: string; name: string; url: string; username: string; password: string; enabled: boolean }
export interface ProxyPolicy { mode: ProxyMode; nodeId: string }
export interface ProxyConfig { nodes: ProxyNode[]; model: ProxyPolicy; tools: ProxyPolicy }
export interface ProxyRoute { mode: "system" | "direct" | "proxy"; node?: ProxyNode }
export interface ProxyHealth { state: "checking" | "healthy" | "failed"; latencyMs?: number; checkedAt: number; error?: string }
export interface ProxySnapshot { config: ProxyConfig; health: Record<string, ProxyHealth>; unavailableNodeIds: string[]; credentialError?: string }
interface CredentialProtection {
  supportsProtectedSettings(): boolean;
  isSealedSettings(value: unknown): boolean;
  sealSettings(purpose: "proxy", plaintext: string): Promise<string>;
  openSettings(purpose: "proxy", envelope: unknown): Promise<string>;
}
interface StoredNode extends ProxyNode { credential?: unknown; passwordRequired?: boolean }
const storageKey = "reverselab_proxy_pool";
export const defaultProxyConfig = (): ProxyConfig => ({ nodes: [], model: { mode: "system", nodeId: "" }, tools: { mode: "system", nodeId: "" } });
const modes = new Set(["system", "direct", "fixed", "failover", "round-robin"]);

export function validateProxyNode(node: ProxyNode): ProxyNode {
  if (!node.id) throw new Error("代理节点 ID 无效");
  let url: URL;
  try { url = new URL(node.url.trim()); } catch { throw new Error("请输入完整代理地址，如 http://127.0.0.1:8080"); }
  if (!["http:", "https:", "socks5:", "socks5h:"].includes(url.protocol) || !url.hostname || (url.protocol.startsWith("socks") && !url.port)) throw new Error("代理地址需包含 HTTP、HTTPS 或 SOCKS5 协议和端口");
  if (url.username || url.password || url.search || url.hash || (url.pathname && url.pathname !== "/")) throw new Error("地址只填写协议、主机和端口；认证使用单独的账号字段");
  if (typeof node.username !== "string" || typeof node.password !== "string" || node.username.length > 512 || node.password.length > 512) throw new Error("代理认证信息无效");
  if (node.password && !node.username) throw new Error("填写代理密码时也需要用户名");
  if (!node.name?.trim() || node.name.length > 80) throw new Error("请填写不超过 80 字的节点名称");
  return { id: node.id, name: node.name.trim(), url: url.href.replace(/\/$/, ""), username: node.username, password: node.password, enabled: Boolean(node.enabled) };
}

export function validateProxyConfig(value: ProxyConfig): ProxyConfig {
  if (!value || !Array.isArray(value.nodes)) throw new Error("代理节点列表无效");
  const ids = new Set<string>();
  const nodes = value.nodes.map(node => {
    if (!node.id || ids.has(node.id)) throw new Error("代理节点 ID 重复");
    ids.add(node.id);
    return validateProxyNode(node);
  });
  for (const scope of ["model", "tools"] as const) {
    const policy = value[scope];
    if (!policy || !modes.has(policy.mode)) throw new Error("请选择有效的代理策略");
    if (scope === "tools" && policy.mode === "failover") throw new Error("Python 任务使用固定节点或轮询，不重复执行脚本");
    if (policy.mode === "fixed" && !nodes.some(node => node.id === policy.nodeId && node.enabled)) throw new Error("固定代理需选择一个已启用的节点");
    const candidates = nodes.filter(node => node.enabled && (policy.mode !== "fixed" || node.id === policy.nodeId));
    if (!["system", "direct"].includes(policy.mode) && !candidates.length) throw new Error("请先添加并启用代理节点");
    if (scope === "tools" && !["system", "direct"].includes(policy.mode) && !candidates.some(node => /^https?:/.test(node.url))) throw new Error("Python 目标访问需要 HTTP 或 HTTPS 代理");
  }
  return { nodes, model: { mode: value.model.mode, nodeId: value.model.nodeId }, tools: { mode: value.tools.mode, nodeId: value.tools.nodeId } };
}

export class ProxyPool {
  private snapshot: ProxySnapshot = { config: defaultProxyConfig(), health: {}, unavailableNodeIds: [] };
  private listeners = new Set<() => void>();
  private cursors = { model: 0, tools: 0 };
  private storage?: Pick<Storage, "getItem" | "setItem">;
  private now: () => number;
  private protection?: CredentialProtection;
  private storedNodes = new Map<string, StoredNode>();
  private revision = 0;
  private persisted: string | null = null;
  private initializing?: Promise<void>;
  private activeWrite?: Promise<void>;
  constructor(storage?: Pick<Storage, "getItem" | "setItem">, now = Date.now, protection?: CredentialProtection) {
    this.storage = storage;
    this.now = now;
    this.protection = protection;
    try {
      this.persisted = storage?.getItem(storageKey) ?? null;
      if (!this.persisted) return;
      const parsed = JSON.parse(this.persisted);
      this.snapshot.config = validateProxyConfig(parsed);
      this.storedNodes = new Map(parsed.nodes.map((node: StoredNode) => [node.id, node]));
      this.snapshot.unavailableNodeIds = parsed.nodes.filter((node: StoredNode) => node.credential !== undefined || node.passwordRequired).map((node: StoredNode) => node.id);
    } catch {
      this.invalidStoredConfig = true;
      this.snapshot.credentialError = "代理配置无法读取，请在设置中重新保存";
    }
  }
  private invalidStoredConfig = false;
  subscribe = (listener: () => void) => { this.listeners.add(listener); return () => { this.listeners.delete(listener); }; };
  getSnapshot = () => this.snapshot;
  get protectsPasswords() { return Boolean(this.storage && this.protection?.supportsProtectedSettings()); }
  waitForCredentialWrites() { return this.activeWrite ?? Promise.resolve(); }
  private emit() { for (const listener of this.listeners) listener(); }
  initializeCredentials(): Promise<void> {
    if (!this.initializing) this.initializing = this.restoreCredentials().finally(() => { this.initializing = undefined; });
    return this.initializing;
  }
  private async restoreCredentials() {
    if (this.invalidStoredConfig) return;
    const revision = this.revision;
    const config = this.snapshot.config;
    const nodes = await Promise.all(config.nodes.map(async node => {
      const envelope = this.storedNodes.get(node.id)?.credential;
      if (envelope === undefined || node.password || !this.protection?.supportsProtectedSettings()) return node;
      try {
        if (!this.protection.isSealedSettings(envelope)) return node;
        const restored = JSON.parse(await this.protection.openSettings("proxy", envelope));
        if (restored.id !== node.id || restored.url !== node.url || restored.username !== node.username || !restored.password) return node;
        return validateProxyNode({ ...node, password: restored.password });
      } catch { return node; }
    }));
    if (revision !== this.revision) return;
    this.updateConfig({ ...config, nodes });
    if ([...this.storedNodes.values()].some(node => node.password)) {
      try { await this.save(this.snapshot.config); }
      catch { /* The original serialized pool stays intact; the settings pane offers retry. */ }
    }
  }
  private updateConfig(config: ProxyConfig) {
    const unavailable = config.nodes.filter(node => {
      const saved = this.storedNodes.get(node.id);
      return !node.password && (saved?.credential !== undefined || saved?.passwordRequired);
    });
    this.snapshot = { config, health: {}, unavailableNodeIds: unavailable.map(node => node.id),
      credentialError: unavailable.length ? `代理节点需要恢复或重新填写密码：${unavailable.map(node => node.name).join("、")}` : undefined };
    this.invalidStoredConfig = false;
    this.cursors = { model: 0, tools: 0 };
    this.emit();
  }
  save(config: ProxyConfig) {
    const valid = validateProxyConfig(config);
    const activeNodes = new Map(this.snapshot.config.nodes.map(node => [node.id, node]));
    for (const node of valid.nodes) {
      const old = activeNodes.get(node.id);
      if (!node.password && node.username && this.snapshot.unavailableNodeIds.includes(node.id) &&
        (old?.url !== node.url || old.username !== node.username)) throw new Error("修改需要认证的代理地址或用户名时，请重新填写密码");
    }
    const revision = ++this.revision;
    this.activeWrite = undefined;
    const pending: Promise<void>[] = [];
    const nodes = valid.nodes.map(node => {
      const stored: StoredNode = { ...node, password: "" };
      const previous = this.storedNodes.get(node.id);
      const active = activeNodes.get(node.id);
      const sameAccount = active?.url === node.url && active.username === node.username;
      if (sameAccount && previous?.credential !== undefined && !previous.password && active.password === node.password) {
        stored.credential = previous.credential;
      } else if (node.password) {
        if (this.storage && this.protection?.supportsProtectedSettings()) {
          const plaintext = JSON.stringify({ id: node.id, url: node.url, username: node.username, password: node.password });
          pending.push(this.protection.sealSettings("proxy", plaintext).then(value => {
            const envelope: unknown = JSON.parse(value);
            if (!this.protection!.isSealedSettings(envelope)) throw new Error("Invalid protected settings");
            stored.credential = envelope;
          }).catch(() => { throw new Error("Windows 无法保护代理密码，请重试保存"); }));
        } else stored.passwordRequired = true;
      } else if (node.username && this.snapshot.unavailableNodeIds.includes(node.id)) {
        stored.passwordRequired = true;
      }
      return stored;
    });
    const commit = () => {
      if (revision !== this.revision) throw new Error("代理设置已更新，请使用最新配置");
      const serialized = JSON.stringify({ ...valid, nodes });
      if (this.storage) {
        if (this.storage.getItem(storageKey) !== this.persisted) throw new Error("其他窗口已更改代理配置，请重新打开应用后再保存");
        this.storage.setItem(storageKey, serialized);
      }
      this.persisted = serialized;
      this.storedNodes = new Map(nodes.map(node => [node.id, node]));
      this.updateConfig(valid);
    };
    const failed = (error: unknown): never => {
      if (revision === this.revision) {
        this.snapshot = { ...this.snapshot, credentialError: "代理配置未保存，原配置仍保留。请重试保存或恢复凭据。" };
        this.emit();
      }
      throw error;
    };
    if (pending.length) {
      const write = Promise.all(pending).then(commit).catch(failed).finally(() => {
        if (this.activeWrite === write) this.activeWrite = undefined;
      });
      this.activeWrite = write;
      return write;
    }
    try { commit(); } catch (error) { failed(error); }
  }
  observe(id: string, health: ProxyHealth, observedNode?: ProxyNode) {
    if (observedNode && !this.snapshot.config.nodes.some(node => node.id === id && node.url === observedNode.url && node.username === observedNode.username && node.password === observedNode.password && node.enabled === observedNode.enabled)) return;
    this.snapshot = { ...this.snapshot, health: { ...this.snapshot.health, [id]: health } };
    this.emit();
  }
  routes(scope: NetworkScope): ProxyRoute[] {
    if (this.invalidStoredConfig) throw Object.assign(new Error("代理配置无法读取，请在设置中重新保存"), { code: "PROXY_CONFIG" });
    const { config, health } = this.snapshot;
    const policy = config[scope];
    if (policy.mode === "direct" || policy.mode === "system") return [{ mode: policy.mode }];
    let nodes = config.nodes.filter(node => node.enabled && (scope !== "tools" || /^https?:/.test(node.url)));
    if (policy.mode === "fixed") nodes = nodes.filter(node => node.id === policy.nodeId);
    const available = nodes.filter(node => !this.snapshot.unavailableNodeIds.includes(node.id));
    if (nodes.length && !available.length) throw Object.assign(new Error("代理密码不可用，请在设置中恢复或重新填写"), { code: "PROXY_CONFIG" });
    nodes = available;
    if (policy.mode !== "fixed") nodes = nodes.filter(node => health[node.id]?.state !== "failed" || this.now() - health[node.id].checkedAt >= 30_000);
    if (!nodes.length) throw Object.assign(new Error("代理池暂无可用节点，请检查连接或等待 30 秒后重试"), { code: "PROXY_UNAVAILABLE" });
    if (policy.mode === "round-robin") {
      const offset = this.cursors[scope]++ % nodes.length;
      nodes = [...nodes.slice(offset), ...nodes.slice(0, offset)];
    }
    return nodes.map(node => ({ mode: "proxy", node: { ...node } }));
  }
}
