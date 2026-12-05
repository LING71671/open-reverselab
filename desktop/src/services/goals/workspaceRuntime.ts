import type { Workspace } from "../../core/contracts/workspace";
import { GoalManager, type GoalSnapshot } from "./goalManager";
import { nativeBridge } from "../native/nativeBridge";
import { runOpenSourceAgent } from "../../engine/openSourceAgent";
import { reportHealth } from "../telemetry/telemetryStore";
import { llmService } from "../llm/llmService";
import { proxyPool } from "../network/networkService";
import type { Window as NativeWindow } from "@tauri-apps/api/window";

export interface WorkspaceRuntime { workspace: Workspace; manager: GoalManager; waitForWrites: () => Promise<void> }
const runtimes = new Map<string, WorkspaceRuntime>();
const pending = new Map<string, Promise<WorkspaceRuntime>>();
let closing = false;
const workloadListeners = new Set<() => void>();
export const subscribeWorkload = (listener: () => void) => { workloadListeners.add(listener); return () => { workloadListeners.delete(listener); }; };
export const getWorkloadCount = () => [...runtimes.values()].reduce((count, { manager }) => count + manager.getWorkloadCount(), 0);

/** Managers stay alive when their workspace is not visible. Disk writes are serialized. */
export function loadWorkspaceRuntime(workspace: Workspace): Promise<WorkspaceRuntime> {
  if (closing) return Promise.reject(new Error("正在关闭工作区"));
  const key = workspace.root;
  if (runtimes.has(key)) return Promise.resolve(runtimes.get(key)!);
  if (pending.has(key)) return pending.get(key)!;
  const loading = (async () => {
    const saved = await nativeBridge.workspace<GoalSnapshot | null>({ action: "load", root: workspace.root });
    let persisted = saved ? JSON.stringify(saved) : "";
    let latest = persisted;
    let writing: Promise<void> | undefined;
    const writeLatest = async () => {
      try {
        while (latest !== persisted) {
          const value = latest;
          try { await nativeBridge.workspace({ action: "save", root: workspace.root, snapshot: JSON.parse(value) }); }
          catch (error) {
            persisted = "";
            if (value === latest) throw error;
            continue;
          }
          persisted = value;
        }
      } finally { writing = undefined; }
    };
    const manager = new GoalManager((goal, callbacks, signal) => runOpenSourceAgent(goal.target, goal.objective, goal.history || [], callbacks, signal, goal.track, goal.budget, goal.id, workspace.root, goal.revision, goal.knowledgePins, goal.executionCheckpoint, goal.modelResume, goal.resumeBinding), {
      serializesWrites: true,
      getItem: key => {
        if (saved && key === "reverselab_goals_v2") return persisted;
        if (!saved && workspace.isDefault) { try { return localStorage.getItem(key); } catch { return null; } }
        return null;
      },
      setItem: (_key, value) => {
        latest = value;
        if (!writing && latest !== persisted) writing = Promise.resolve().then(writeLatest);
        return writing;
      },
      removeItem: () => {},
    }, undefined, workspace.root);
    const runtime = { workspace, manager, waitForWrites: async () => {
      await manager.waitForWrites();
      await writing;
    } };
    if (closing) manager.setClosing(true);
    manager.subscribeHealth(reportHealth);
    runtimes.set(key, runtime);
    manager.subscribe(() => workloadListeners.forEach(listener => listener()));
    workloadListeners.forEach(listener => listener());
    return runtime;
  })();
  pending.set(key, loading);
  void loading.finally(() => pending.delete(key)).catch(() => {});
  return loading;
}

export function flushWorkspaces() { for (const { manager } of runtimes.values()) manager.flush(); }

function setWorkspacesClosing(value: boolean) {
  closing = value;
  nativeBridge.setWorkspaceClosing(value);
  for (const { manager } of runtimes.values()) manager.setClosing(value);
}

/** Await disk persistence before an application update is allowed to exit. */
export async function persistWorkspacesForUpdate() {
  await Promise.all([
    llmService.waitForCredentialWrites(), proxyPool.waitForCredentialWrites(),
    Promise.all(pending.values()).then(persistLoadedWorkspaces),
  ]);
}

/** Both the native close gesture and title-bar close() arrive through this event. */
export function protectWindowClose(window: Pick<NativeWindow, "onCloseRequested" | "destroy">, show: (saving: boolean, error?: string) => void) {
  return window.onCloseRequested(async event => {
    event.preventDefault();
    if (closing) return;
    try {
      setWorkspacesClosing(true);
      show(true);
      const results = await Promise.allSettled([
        llmService.waitForCredentialWrites().catch(() => { throw new Error("模型设置保存失败。可返回设置重新保存，或再次关闭以保留上次保存的配置。"); }),
        proxyPool.waitForCredentialWrites().catch(() => { throw new Error("代理设置保存失败。可返回设置重新保存，或再次关闭以保留上次保存的配置。"); }),
        nativeBridge.waitForWorkspaceWrites(),
        // A failed load has no in-memory Goal data. Other open workspaces still do.
        Promise.allSettled(pending.values()).then(persistLoadedWorkspaces),
      ]);
      for (const result of results) if (result.status === "rejected") throw result.reason;
      await window.destroy();
    } catch (error) {
      setWorkspacesClosing(false);
      show(false, String(error instanceof Error ? error.message : error));
    }
  });
}

async function persistLoadedWorkspaces() {
  flushWorkspaces();
  const results = await Promise.allSettled([...runtimes.values()].map(async runtime => {
    try {
      await runtime.waitForWrites();
      const error = runtime.manager.getSnapshot().persistenceError;
      if (error) throw new Error(error);
    } catch (error) {
      throw new Error(`${runtime.workspace.name || runtime.workspace.root}：${error instanceof Error ? error.message : String(error)}`);
    }
  }));
  for (const result of results) if (result.status === "rejected") throw result.reason;
}
