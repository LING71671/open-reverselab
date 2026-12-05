import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { ArrowLeft, Loader2, Plus, Moon, Sun } from "lucide-react";
import { llmService, deriveProviderName } from "../../services/llm/llmService";
import { UpdatesPane } from "./UpdatesPane";
import { updateService } from "../../services/updates/updateService";
import { ProxyPane } from "./ProxyPane";
import { PerformancePane } from "./PerformancePane";
import { WorkspacePane } from "./WorkspacePane";
import { ToolsPane } from "./ToolsPane";
import { Select } from "../controls/Select";
import { supportsProtectedSettings } from "../../services/settings/protectedSettings";

export type SettingsTab = "workspace" | "model" | "network" | "performance" | "tools" | "updates";
const tabs: [SettingsTab, string][] = [["workspace", "工作区"], ["model", "模型"], ["network", "代理池"], ["performance", "诊断"], ["tools", "本机工具"], ["updates", "应用更新"]];
interface SettingsViewProps {
  isOpen: boolean;
  onClose: () => void;
  initialTab?: SettingsTab;
  theme: "light" | "dark";
  onThemeChange: () => void;
}

export function SettingsView({ isOpen, onClose, initialTab = "model", theme, onThemeChange }: SettingsViewProps) {
  const root = useRef<HTMLDivElement>(null);
  const returnFocus = useRef<HTMLElement | null>(null);
  const [tab, setTab] = useState(initialTab);
  const updates = useSyncExternalStore(updateService.subscribe, updateService.getSnapshot);
  const installing = updates.phase === "installing";
  useEffect(() => {
    if (!isOpen) return;
    returnFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setTab(initialTab);
    root.current?.querySelector<HTMLButtonElement>(`#settings-tab-${initialTab}`)?.focus();
    return () => { requestAnimationFrame(() => returnFocus.current?.focus()); };
  }, [isOpen, initialTab]);
  return <div ref={root} className="settings-page" hidden={!isOpen}>
    <aside className="settings-navigation">
      <button className="settings-back" onClick={onClose} disabled={installing}><ArrowLeft size={17} />返回工作区</button>
      <h1>设置</h1>
      <div className="settings-nav" role="tablist" aria-label="设置类别" aria-orientation="vertical" onKeyDown={event => {
        if (!["ArrowUp", "ArrowDown", "Home", "End"].includes(event.key)) return;
        event.preventDefault();
        if (installing) return;
        const index = tabs.findIndex(([key]) => key === tab);
        const next = tabs[event.key === "Home" ? 0 : event.key === "End" ? tabs.length - 1 : (index + (event.key === "ArrowDown" ? 1 : -1) + tabs.length) % tabs.length][0];
        setTab(next); root.current?.querySelector<HTMLButtonElement>(`#settings-tab-${next}`)?.focus();
      }}>
        {tabs.map(([key, label]) => <button key={key} type="button" role="tab" id={`settings-tab-${key}`} aria-controls={`settings-${key}`} aria-selected={tab === key} tabIndex={tab === key ? 0 : -1} onClick={() => setTab(key)} disabled={installing && key !== "updates"}>{label}</button>)}
      </div>
      <button className="text-button settings-theme" onClick={onThemeChange}>{theme === "light" ? <Moon size={16} /> : <Sun size={16} />}{theme === "light" ? "切换深色" : "切换浅色"}</button>
    </aside>
    <main className="settings-content">
      <div className="settings-content-inner">
        <header className="settings-heading"><h2>{tabs.find(([key]) => key === tab)?.[1]}</h2></header>
        <div hidden={tab !== "workspace"}><WorkspacePane active={isOpen && tab === "workspace"} onOpened={onClose} /></div>
        <div hidden={tab !== "model"}><ModelPane active={isOpen && tab === "model"} /></div>
        <div hidden={tab !== "network"}><ProxyPane /></div>
        <div hidden={tab !== "performance"}><PerformancePane /></div>
        <div hidden={tab !== "tools"}><ToolsPane /></div>
        <div hidden={tab !== "updates"}><UpdatesPane /></div>
      </div>
    </main>
  </div>;
}

function ModelPane({ active }: { active: boolean }) {
  const [providers, setProviders] = useState(llmService.getProviders());
  const [providerId, setProviderId] = useState(llmService.getActiveProviderId());
  const [url, setUrl] = useState(llmService.getBaseUrl());
  const [name, setName] = useState(llmService.getActiveProvider()?.name || "");
  const [apiKey, setApiKey] = useState(llmService.getApiKey());
  const [model, setModel] = useState(llmService.getModel());
  const [fallbackId, setFallbackId] = useState(llmService.getEvidenceFallbackProviderId());
  const [pending, setPending] = useState<"save" | "test" | "models" | null>(null);
  const [credentialIssue, setCredentialIssue] = useState(llmService.getCredentialIssue());
  const [confirmClear, setConfirmClear] = useState(false);
  const [result, setResult] = useState("");
  const [error, setError] = useState("");
  const [models, setModels] = useState<string[]>([]);
  const [executionFallbackId, setExecutionFallbackId] = useState(llmService.getExecutionFallbackProviderId());
  const lastSavedModel = useRef(llmService.getModel());
  const healthTest = useRef<AbortController | null>(null);
  useEffect(() => () => healthTest.current?.abort(), []);
  useEffect(() => {
    if (!active) return;
    setProviders(llmService.getProviders());
    setFallbackId(llmService.getEvidenceFallbackProviderId());
    const saved = llmService.getModel(providerId);
    if (saved !== lastSavedModel.current) { setModel(saved); lastSavedModel.current = saved; }
    setModels(llmService.getCachedModels(providerId));
    setExecutionFallbackId(llmService.getExecutionFallbackProviderId());
  }, [active]);
  const selectProvider = (id: string) => {
    const provider = providers.find(item => item.id === id);
    setProviderId(provider?.id || ""); setUrl(provider?.baseUrl || ""); setName(provider?.name || ""); setApiKey(provider?.apiKey || ""); setModels([]); setResult(""); setError("");
    lastSavedModel.current = provider?.model || "";
    setModel(lastSavedModel.current);
    setModels(llmService.getCachedModels(id));
  };
  const save = async () => {
    setError(""); setResult("");
    try {
      if (!url.trim()) throw new Error("请填写 API 地址");
      let parsed: URL;
      try { parsed = new URL(url); } catch { throw new Error("API 地址格式不正确"); }
      if (!["https:", "http:"].includes(parsed.protocol) || parsed.username || parsed.password) throw new Error("请使用 HTTP 或 HTTPS 地址，密钥单独填写");
      const id = providerId || crypto.randomUUID();
      await llmService.addProvider({ id, name: name.trim() || deriveProviderName(url), baseUrl: url.trim().replace(/\/+$/, ""), apiKey: apiKey.trim(), model: model.trim() }, false);
      lastSavedModel.current = model.trim();
      setModels(llmService.getCachedModels(id));
      setProviderId(id); setProviders(llmService.getProviders()); setCredentialIssue(llmService.getCredentialIssue()); setResult("已保存"); return id;
    } catch (err) { setError(err instanceof Error ? err.message : "保存失败"); return undefined; }
  };
  const request = async (action: "save" | "test" | "models") => {
    if (pending || healthTest.current) return;
    const test = action === "test" ? new AbortController() : null;
    healthTest.current = test;
    setPending(action);
    try {
      const id = await save();
      if (!id || action === "save") return;
      setResult("");
      if (test) {
        const response = await llmService.checkHealth(test.signal, id);
        if (test.signal.aborted) { setResult("已取消连接测试，配置已保存"); return; }
        if (!response.ok) throw new Error(response.error || "连接失败，请检查地址和密钥");
        setResult("连接成功");
      } else {
        const list = await llmService.fetchModels(id); setModels(list);
        setResult(list.length ? `已读取 ${list.length} 个模型` : "未获取到模型列表，可直接填写模型 ID");
      }
    } catch (err) { setError(err instanceof Error ? err.message : "请求失败，请重试"); }
    finally { healthTest.current = null; setPending(null); }
  };
  const recover = async (clear: boolean) => {
    setPending("save"); setError(""); setResult("");
    try {
      if (clear) await llmService.clearUnreadableProviders();
      else await llmService.initializeCredentials();
      setCredentialIssue(llmService.getCredentialIssue());
      setConfirmClear(false);
      const provider = llmService.getActiveProvider();
      setProviders(llmService.getProviders()); setProviderId(provider?.id || "");
      setUrl(provider?.baseUrl || ""); setName(provider?.name || ""); setApiKey(provider?.apiKey || "");
      lastSavedModel.current = provider?.model || "";
      setModel(lastSavedModel.current);
      setModels(llmService.getCachedModels());
      setFallbackId(llmService.getEvidenceFallbackProviderId());
      setExecutionFallbackId(llmService.getExecutionFallbackProviderId());
    } catch { setError("无法更新本机提供商设置"); }
    finally { setPending(null); }
  };
  return <section id="settings-model" role="tabpanel" aria-labelledby="settings-tab-model" className="settings-fields model-pane">
    <form noValidate className="settings-fields" onSubmit={event => { event.preventDefault(); void request("save"); }}>
    {credentialIssue && <div role="alert">
      <p>{credentialIssue === "locked" ? "无法读取已保存的提供商配置。可以重试读取，或清除后重新配置。" : "提供商凭据迁移失败，原配置仍保留。可以重试保存。"}</p>
      <button type="button" className="text-button" disabled={Boolean(pending)} onClick={() => void recover(false)}>重试</button>
      {credentialIssue === "locked" && <button type="button" className="text-button" disabled={Boolean(pending)} onClick={() => confirmClear ? void recover(true) : setConfirmClear(true)}>{confirmClear ? "确认清除全部提供商配置" : "清除无法读取的配置"}</button>}
    </div>}
    {providers.length > 0 && <div className="provider-row"><label>提供商<Select label="提供商" value={providerId || "new"} onChange={selectProvider} disabled={Boolean(pending)} options={[...providers.map(item => ({ value: item.id, label: item.name })), { value: "new", label: "新增提供商" }]} /></label><button type="button" className="icon-button" aria-label="新增提供商" disabled={Boolean(pending)} onClick={() => selectProvider("")}><Plus size={18} /></button></div>}
    <label>名称<input value={name} onChange={event => setName(event.target.value)} placeholder="可选，默认使用服务名称" disabled={Boolean(pending)} /></label>
    <label>API 地址<input type="url" required value={url} onChange={event => setUrl(event.target.value)} placeholder="https://api.example.com/v1" spellCheck={false} disabled={Boolean(pending)} /></label>
    <label>API Key<input type="password" value={apiKey} onChange={event => setApiKey(event.target.value)} autoComplete="off" disabled={Boolean(pending)} /></label>
    <div className="model-field"><label>模型 ID<input value={model} onChange={event => setModel(event.target.value)} placeholder="填写模型 ID" spellCheck={false} disabled={Boolean(pending)} /></label><button type="button" className="secondary-button" disabled={Boolean(pending)} onClick={() => void request("models")}>{pending === "models" && <Loader2 size={14} className="loading-spinner" />}读取模型列表</button></div>
    {models.length > 0 && <Select label="选择可用模型" placeholder="选择可用模型" value={models.includes(model) ? model : ""} onChange={setModel} options={models.map(id => ({ value: id, label: id }))} />}
    <small>{supportsProtectedSettings() ? "API Key 由当前 Windows 用户加密保存。" : "API Key 仅在本次会话中使用。"}有模型 ID 时测试短对话，否则读取模型列表。</small>
    <div className="settings-feedback" aria-live="polite">{error ? <p className="field-error" role="alert">{error}</p> : <p role="status">{result}</p>}</div>
    <footer className="settings-actions"><button type="button" className="secondary-button" onClick={() => pending === "test" ? healthTest.current?.abort() : void request("test")} disabled={pending !== null && pending !== "test"}>{pending === "test" && <Loader2 size={14} className="loading-spinner" />}{pending === "test" ? "取消连接测试" : "保存并测试"}</button><button className="primary-button" type="submit" disabled={Boolean(pending)}>保存</button></footer>
    </form>
    <label>执行备用提供商<Select label="执行备用提供商" value={executionFallbackId || "none"} disabled={Boolean(pending)} options={[{ value: "none", label: "无" }, ...providers.filter(p => p.id !== llmService.getActiveProviderId()).map(p => ({ value: p.id, label: p.name }))]} onChange={value => {
      const id = value === "none" ? "" : value;
      try {
        llmService.setExecutionFallbackProviderId(id);
        setExecutionFallbackId(id);
      } catch (error) { setError(error instanceof Error ? error.message : "保存失败"); }
    }} /></label>
    <small>Goal 规划或独立核验遇到临时故障（如 502、限流或断连）时，将把当前请求上下文发送给该备用提供商。</small>
    <label>证据复核备用提供商<Select label="证据复核备用提供商" value={fallbackId || "none"} disabled={Boolean(pending)} options={[{ value: "none", label: "无" }, ...providers.filter(p => p.id !== llmService.getActiveProviderId()).map(p => ({ value: p.id, label: p.name }))]} onChange={value => {
      const id = value === "none" ? "" : value;
      try {
        llmService.setEvidenceFallbackProviderId(id);
        setFallbackId(id);
      } catch (error) { setError(error instanceof Error ? error.message : "保存失败"); }
    }} /></label>
    <small>手动复核已保存的 Goal 证据时，若切换到备用提供商，本次复核的上下文会发送给它。</small>
  </section>;
}
