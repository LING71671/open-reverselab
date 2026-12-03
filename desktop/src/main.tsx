import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import { startRemoteDiagnostics, captureUiError } from "./services/telemetry/sentryService";
import { isTauri } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { protectWindowClose } from "./services/goals/workspaceRuntime";
import { llmService } from "./services/llm/llmService";
import { proxyPool } from "./services/network/networkService";

const stopDiagnostics = startRemoteDiagnostics();
if (import.meta.hot) import.meta.hot.dispose(stopDiagnostics);

const root = ReactDOM.createRoot(document.getElementById("root") as HTMLElement, { onUncaughtError: captureUiError, onCaughtError: captureUiError });
function renderApp(saving = false, error?: string) {
  root.render(<React.StrictMode>
    <div inert={saving}><App /></div>
    {saving && <div className="window-close-notice" role="status">正在保存工作区…</div>}
    {error && <div className="window-close-notice" role="alert">
      <p>关闭失败：{error}</p>
      <button className="text-button" onClick={() => void getCurrentWindow().close()}>重试关闭</button>
      <button className="text-button" onClick={() => renderApp()}>返回工作区</button>
    </div>}
  </React.StrictMode>);
}

async function start() {
  await Promise.all([llmService.initializeCredentials(), proxyPool.initializeCredentials()]);
  if (isTauri()) {
    const unlisten = await protectWindowClose(getCurrentWindow(), renderApp);
    if (import.meta.hot) import.meta.hot.dispose(unlisten);
  }
  renderApp();
}
void start().catch(error => root.render(<div className="workspace-loading" role="alert">
  <p>窗口初始化失败：{String(error)}</p>
  <button className="secondary-button" onClick={() => location.reload()}>重新打开</button>
</div>));
