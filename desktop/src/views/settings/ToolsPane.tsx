import { useSyncExternalStore } from "react";
import { Loader2, RefreshCw } from "lucide-react";
import { diagnosticService } from "../../services/diagnostics/diagnosticService";

export function ToolsPane() {
  const { items, pending: loading, error } = useSyncExternalStore(diagnosticService.subscribe, diagnosticService.getSnapshot);
  return <section id="settings-tools" role="tabpanel" aria-labelledby="settings-tab-tools" className="tools-pane">
    <div className="tools-toolbar"><span>{items.length ? `${items.filter(item => item.status === "pass").length} / ${items.length} 可用` : "尚未检测"}</span><button type="button" className="secondary-button" disabled={loading} onClick={diagnosticService.runFullDiagnostics}>{loading ? <Loader2 size={14} className="loading-spinner" /> : <RefreshCw size={14} />}{loading ? "正在检测" : "检测工具"}</button></div>
    {error && <p className="field-error" role="alert">{error}</p>}
    {loading && !items.length && <div className="skeleton-list" aria-label="正在检测工具">{[0, 1, 2].map(n => <div key={n} className="skeleton-row" />)}</div>}
    {items.map(item => <div className="tool-health-row" key={item.id}><span>{item.name}</span><small>{item.detail}</small><span data-status={item.status === "pass" ? "healthy" : "degraded"}>{item.status === "pass" ? "可用" : "未就绪"}</span></div>)}
  </section>;
}
