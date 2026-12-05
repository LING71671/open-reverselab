import type { SessionItem, HarnessChatMessage, GraphStep, Deliverables, StageDiagnostic, DiscoveredSample, LogEntry, SecurityTrack, RunBudget, RunProgress, PipelineCallbacks } from "../../core";
import type { HealthEvent } from "../../core/contracts/health";
import type { KnowledgePin, ModelResume, ModelResumeBinding } from "../../core/contracts/pipeline";
import { validModelResume } from "../../engine/pipeline/modelResume";
import type { EvidenceReview } from "./evidenceReview";

export interface GoalRecord {
  /** Manager-owned identity; never reconstructed from a checkpoint or chat text. */
  originalRequest?: ModelResumeBinding & { budget?: RunBudget };
  evidenceReview?: EvidenceReview;
  messages: HarnessChatMessage[];
  steps: GraphStep[];
  logs: LogEntry[];
  diagnostics: Record<string, StageDiagnostic>;
  samples: DiscoveredSample[];
  deliverables: Deliverables | null;
  progress?: RunProgress;
  healthEvents?: HealthEvent[];
}
export interface GoalSnapshot { sessions: SessionItem[]; records: Record<string, GoalRecord>; persistenceError?: string }
export interface GoalRequest { id: string; target: string; objective: string; track: SecurityTrack; budget?: RunBudget; revision?: number; generation?: number; resumeBinding?: ModelResumeBinding; modelResume?: ModelResume; history?: Array<{ role: string; content: string }>; knowledgePins?: KnowledgePin[]; executionCheckpoint?: RunProgress["checkpoint"] }
export type GoalRunner = (request: GoalRequest, callbacks: PipelineCallbacks, signal: AbortSignal) => Promise<unknown>;
export interface GoalStorage {
  /** The adapter orders/coalesces writes and resolves only after its latest value is durable. */
  serializesWrites?: boolean;
  getItem(key: string): string | null;
  setItem(key: string, value: string): void | Promise<void>;
  removeItem(key: string): void;
}
const emptyRecord = (): GoalRecord => ({ messages: [], steps: [], logs: [], diagnostics: {}, samples: [], deliverables: null });
const trackValid = (value: unknown): value is SecurityTrack => value === "red" || value === "blue" || value === "both";
const uniqueId = () => `goal-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;

/** Keep partial evidence while closing the live indicators left by an interrupted runner. */
function stopRecord(record: GoalRecord, reason: string): GoalRecord {
  const stopDiagnostics = (diagnostics: Record<string, StageDiagnostic>) =>
    Object.fromEntries(Object.entries(diagnostics).map(([id, diagnostic]) => [
      id, diagnostic.status === "running" || diagnostic.status === "pending"
        ? { ...diagnostic, status: "skipped" as const, error: diagnostic.error || reason } : diagnostic,
    ]));
  const traces = new Map<string, HealthEvent>();
  for (const event of record.healthEvents || []) {
    const key = JSON.stringify([event.layer, event.branchId, event.agentId, event.nodeId]);
    if ((traces.get(key)?.timestamp ?? -Infinity) <= event.timestamp) traces.set(key, event);
  }
  const stopped = [...traces.values()].filter(event => event.status === "running").map(event => ({
    ...event, eventId: `${event.eventId}:interrupted`, status: "cancelled" as const,
    timestamp: Math.max(Date.now(), event.timestamp), code: "USER_CANCELLED" as const, reason,
  }));
  return {
    ...emptyRecord(), ...record,
    messages: (record.messages || []).map(message => ({
      ...message, isRunning: false,
      adjustment: message.adjustment?.status === "pending" ? { ...message.adjustment, status: "cancelled" } : message.adjustment,
      toolCalls: message.toolCalls?.map(tool => tool.status === "running" || tool.status === "pending" ? { ...tool, status: "failed", detail: [tool.detail, reason].filter(Boolean).join("\n") } : tool),
      diagnostics: message.diagnostics && stopDiagnostics(message.diagnostics),
    })),
    steps: (record.steps || []).map(step => step.status === "running" || step.status === "pending" ? { ...step, status: "failed", detail: [step.detail, reason].filter(Boolean).join("\n") } : step),
    diagnostics: stopDiagnostics(record.diagnostics || {}),
    progress: record.progress?.status === "running" ? { ...record.progress, status: "cancelled", reason } : record.progress,
    healthEvents: stopped.length ? [...(record.healthEvents || []), ...stopped].slice(-256) : record.healthEvents,
  };
}

/** Owns task scheduling and persistence. It has no React, browser, model or tool dependency. */
export class GoalManager {
  private snapshot: GoalSnapshot = { sessions: [], records: {} };
  private listeners = new Set<() => void>();
  private healthListeners = new Set<(event: HealthEvent) => void>();
  private queue: GoalRequest[] = [];
  private controllers = new Map<string, AbortController>();
  private requests = new Map<string, GoalRequest>();
  private adjustments = new Map<string, GoalRequest>();
  private started = new Map<string, number>();
  private saveTimer?: ReturnType<typeof setTimeout>;
  private saveRevision = 0;
  private writing?: Promise<boolean>;
  private resuming = new Set<string>();
  private elapsedBefore = new Map<string, number>();
  private closing = false;
  /** Omit concurrency to start every submitted Goal without an application limit. */
  constructor(private runner: GoalRunner, private storage?: GoalStorage, private concurrency?: number, private workspace = "") {
    if (concurrency !== undefined && (!Number.isInteger(concurrency) || concurrency < 1)) throw new Error("Invalid goal concurrency");
    try {
      const data = JSON.parse(storage?.getItem("reverselab_goals_v2") || "null") as GoalSnapshot | null;
      if (data === null) this.importLegacy();
      else {
        if (!Array.isArray(data.sessions) || !data.records || typeof data.records !== "object" || Array.isArray(data.records)) throw new Error("Invalid sessions or records");
        if (data.sessions.some(session => !session || typeof session.id !== "string" || (session.track !== undefined && !trackValid(session.track)))) throw new Error("Invalid session");
        const interrupted = new Set(data.sessions.filter(session => session.status === "running" || session.status === "queued").map(session => session.id));
        this.snapshot = {
          sessions: data.sessions.map(s => ({ ...s, track: s.track ?? "both", status: s.status === "running" || s.status === "queued" ? "cancelled" : s.status })),
          records: data.records,
        };
        for (const session of this.snapshot.sessions) {
          const record = this.snapshot.records[session.id];
          const restored = record ? stopRecord(record, "应用关闭，运行已中断") : emptyRecord();
          if (interrupted.has(session.id) && restored.progress) restored.progress = { ...restored.progress, status: "cancelled", reason: "应用关闭，运行已中断" };
          this.snapshot.records[session.id] = restored;
        }
      }
    } catch { throw new Error("工作区 Goal 历史格式无效，请检查或从备份恢复"); }
  }
  private importLegacy() {
    const list = JSON.parse(this.storage?.getItem("reverselab_sessions") || "[]");
    if (!Array.isArray(list)) return;
    for (const old of list) {
      if (!old || typeof old.id !== "string" || old.id === "sess-revo-pro-verified") continue;
      this.snapshot.sessions.push({ ...old, track: trackValid(old.track) ? old.track : "both", status: old.status === "running" || old.status === "queued" ? "cancelled" : old.status });
      try {
        const record = JSON.parse(this.storage?.getItem(`reverselab_session_data_${old.id}`) || "{}");
        this.snapshot.records[old.id] = stopRecord({ ...emptyRecord(), messages: record.messages || [], steps: record.steps || [], logs: record.logs || [], diagnostics: record.activeDiagnostics || {}, samples: record.discoveredSamples || [], deliverables: record.deliverables || null }, "应用关闭，运行已中断");
      } catch { this.snapshot.records[old.id] = emptyRecord(); }
    }
  }
  getSnapshot = () => this.snapshot;
  getWorkloadCount = () => this.queue.length + this.controllers.size + this.resuming.size;
  setClosing(closing: boolean) {
    this.closing = closing;
    if (!closing) return;
    for (const id of this.resuming) this.cancel(id);
    for (const request of [...this.queue]) this.cancel(request.id);
    for (const id of this.controllers.keys()) {
      this.cancel(id);
      this.markCancelled(id, "应用关闭，任务已停止");
      this.status(id, "cancelled");
    }
  }
  private markCancelled(id: string, reason: string) {
    this.update(id, r => {
      const stopped = stopRecord(r, reason);
      if (stopped.progress) stopped.progress = { ...stopped.progress, status: "cancelled", reason };
      return stopped;
    });
  }
  setPersistenceError = (persistenceError?: string) => {
    if (persistenceError === this.snapshot.persistenceError) return;
    this.snapshot = { ...this.snapshot, persistenceError };
    this.listeners.forEach(listener => listener());
  };
  subscribe = (listener: () => void) => { this.listeners.add(listener); return () => { this.listeners.delete(listener); }; };
  /** Only accepted live events are published; restoring or reading history is local. */
  subscribeHealth = (listener: (event: HealthEvent) => void) => { this.healthListeners.add(listener); return () => { this.healthListeners.delete(listener); }; };
  flush = (): Promise<boolean> => {
    if (this.saveTimer) clearTimeout(this.saveTimer);
    this.saveTimer = undefined;
    if (!this.storage) return Promise.resolve(false);
    const revision = ++this.saveRevision;
    const saved = (error?: unknown) => {
      if (revision === this.saveRevision) this.setPersistenceError(error ? error instanceof Error ? error.message : String(error) : undefined);
      return !error;
    };
    let value: string;
    try { value = JSON.stringify({ sessions: this.snapshot.sessions, records: this.snapshot.records }); }
    catch (error) { return Promise.resolve(saved(error)); }
    const write = (): boolean | Promise<boolean> => {
      try {
        const result = this.storage!.setItem("reverselab_goals_v2", value);
        return result && typeof result.then === "function" ? result.then(() => saved(), saved) : saved();
      } catch (error) { return saved(error); }
    };
    // Serialize unordered adapters so delayed writes cannot revive consumed continuations.
    const result = this.writing && !this.storage.serializesWrites ? this.writing.then(write) : write();
    if (typeof result === "boolean") return Promise.resolve(result);
    this.writing = result;
    void result.then(() => { if (this.writing === result) this.writing = undefined; });
    return result;
  };
  async waitForWrites(): Promise<void> {
    while (this.writing) await this.writing;
    if (this.snapshot.persistenceError) throw new Error(this.snapshot.persistenceError);
  }
  private emit() {
    this.snapshot = { ...this.snapshot };
    this.listeners.forEach(listener => listener());
    if (!this.saveTimer && this.storage) this.saveTimer = setTimeout(this.flush, 180);
  }
  private update(id: string, change: (record: GoalRecord) => GoalRecord) {
    if (!this.snapshot.records[id]) return;
    this.snapshot.records = { ...this.snapshot.records, [id]: change(this.snapshot.records[id]) };
    this.emit();
  }
  private status(id: string, status: SessionItem["status"]) {
    this.snapshot.sessions = this.snapshot.sessions.map(s => s.id === id ? { ...s, status } : s);
    this.emit();
  }
  private log(id: string, level: LogEntry["level"], message: string, payload?: unknown) {
    this.update(id, record => ({ ...record, logs: [...record.logs, { id: uniqueId(), timestamp: Date.now(), level, agentId: id, message, payload }].slice(-1000) }));
  }
  create(track: SecurityTrack): string {
    if (this.closing) throw new Error("正在关闭工作区");
    const id = uniqueId();
    this.snapshot.sessions = [{ id, track, target: "", title: "新 Goal", time: new Date().toISOString(), status: "idle" }, ...this.snapshot.sessions];
    this.snapshot.records = { ...this.snapshot.records, [id]: emptyRecord() };
    this.emit();
    return id;
  }
  submit(target: string, objective: string, track: SecurityTrack, budget?: RunBudget, draftId?: string): string {
    if (this.closing) throw new Error("正在关闭工作区");
    if (!target.trim() || !objective.trim()) throw new Error("请填写 target 和 Goal");
    const draft = this.snapshot.sessions.find(s => s.id === draftId && s.status === "idle" && s.track === track);
    const id = draft?.id || this.create(track);
    const resumeBinding: ModelResumeBinding = { workspace: this.workspace, goalId: id, target: target.trim(), objective: objective.trim(), originalObjective: objective.trim(), track, revision: 0, generation: 0 };
    const request: GoalRequest = Object.freeze({ id, target: target.trim(), objective: objective.trim(), track, revision: 0, generation: 0, resumeBinding: Object.freeze(resumeBinding), budget: budget ? Object.freeze({ ...budget }) : undefined });
    this.requests.set(id, request);
    this.snapshot.sessions = this.snapshot.sessions.map(s => s.id === id ? { ...s, target: request.target, title: s.customTitle ? s.title : "分析任务", status: "queued" } : s);
    this.snapshot.records = { ...this.snapshot.records, [id]: { ...emptyRecord(), originalRequest: { ...resumeBinding, budget: request.budget }, messages: [{ id: `${id}-user`, role: "user", content: objective, target, timestamp: Date.now() }] } };
    this.queue.push(request);
    this.emit();
    this.pump();
    return id;
  }
  private resumable(id: string): { binding: ModelResumeBinding; modelResume: ModelResume; budget?: RunBudget } | undefined {
    const session = this.snapshot.sessions.find(item => item.id === id);
    const record = this.snapshot.records[id];
    const original = record?.originalRequest;
    const progress = record?.progress;
    if (this.closing || !this.storage || this.resuming.has(id) || this.controllers.has(id) || this.queue.some(request => request.id === id) ||
        session?.status !== "blocked" || progress?.status !== "blocked" || !original || original.workspace !== this.workspace ||
        original.goalId !== id || original.target !== session.target || original.track !== session.track ||
        typeof original.originalObjective !== "string" || !original.originalObjective.trim() || typeof original.objective !== "string" || !original.objective.trim() ||
        !Number.isSafeInteger(original.revision) || original.revision < 0 || !Number.isSafeInteger(original.generation) || original.generation < 0 ||
        !Number.isFinite(progress.elapsedMs) || progress.elapsedMs < 0 || !Number.isSafeInteger(progress.tokensUsed) || progress.tokensUsed < 0) return;
    const { budget, ...binding } = original;
    if (budget !== undefined && (!budget || typeof budget !== "object" || Array.isArray(budget) || Object.keys(budget).some(key => !["maxDurationMs", "maxTokens"].includes(key)))) return;
    if (original.generation === Number.MAX_SAFE_INTEGER) return;
    if (budget && (budget.maxDurationMs !== undefined && (!Number.isFinite(budget.maxDurationMs) || budget.maxDurationMs <= progress.elapsedMs) ||
        budget.maxTokens !== undefined && (!Number.isSafeInteger(budget.maxTokens) || budget.maxTokens <= progress.tokensUsed))) return;
    const saved = progress.checkpoint?.modelResume;
    if (!validModelResume(saved, binding)) return;
    return { binding, modelResume: saved, budget };
  }
  canResume = (id: string): boolean => !!this.resumable(id);
  async resume(id: string): Promise<boolean> {
    const candidate = this.resumable(id);
    if (!candidate) return false;
    this.resuming.add(id); // Acquired synchronously, before persistence or dispatch.
    const binding = Object.freeze({ ...candidate.binding, generation: candidate.binding.generation + 1 });
    const modelResume: ModelResume = JSON.parse(JSON.stringify({ ...candidate.modelResume, binding }));
    const request: GoalRequest = Object.freeze({ id, target: binding.target, objective: binding.objective, track: binding.track,
      revision: binding.revision, generation: binding.generation, resumeBinding: binding, budget: candidate.budget, modelResume });
    this.update(id, record => ({ ...record, originalRequest: { ...binding, budget: candidate.budget },
      progress: { ...record.progress!, checkpoint: { ...record.progress!.checkpoint!, modelResume: undefined } } }));
    this.status(id, "queued");
    // Persist invalidation before dispatch so neither crashes nor failed writes replay a continuation.
    const persisted = await this.flush();
    const owned = this.resuming.delete(id);
    if (!owned || this.closing || this.snapshot.sessions.find(item => item.id === id)?.status !== "queued") return false;
    if (!persisted) { this.status(id, "blocked"); return false; }
    this.requests.set(id, request);
    this.queue.push(request);
    this.pump();
    return true;
  }
  steer(id: string, instruction: string) {
    if (this.closing) throw new Error("正在关闭工作区");
    const text = instruction.trim();
    if (!text) return;
    const session = this.snapshot.sessions.find(item => item.id === id);
    const previous = this.adjustments.get(id) || this.requests.get(id);
    if (!previous || !session || !["running", "queued"].includes(session.status)) throw new Error("任务已结束，请创建新的 Goal");
    const revision = (previous.revision || 0) + 1;
    const objective = `${previous.objective}\n\n用户补充要求 ${revision}（与前文冲突时以较新的要求为准）：\n${text}`;
    const next: GoalRequest = Object.freeze({ ...previous, revision, objective, modelResume: undefined,
      resumeBinding: Object.freeze({ ...previous.resumeBinding!, revision, objective }) });
    this.update(id, record => ({ ...record, deliverables: null, messages: [...record.messages, { id: `${id}-adjustment-${revision}`, role: "user", content: text, timestamp: Date.now(), adjustment: { revision, status: "pending" } }] }));
    if (this.controllers.has(id)) this.adjustments.set(id, next);
    else { this.requests.set(id, next); this.queue = this.queue.map(request => request.id === id ? next : request); }
    this.log(id, "info", "补充要求已排入当前 Goal，将在当前步骤结束后生效");
    this.flush();
  }
  private pump() {
    while (this.controllers.size < (this.concurrency ?? Infinity) && this.queue.length) {
      const request = this.queue.shift()!;
      const controller = new AbortController();
      this.controllers.set(request.id, controller);
      void this.execute(request, controller);
    }
  }
  private async execute(request: GoalRequest, controller: AbortController) {
    const id = request.id;
    const revision = request.revision || 0;
    const generation = request.generation || 0;
    const assistantId = `${id}-agent${revision ? `:${revision}` : ""}${generation ? `:resume-${generation}` : ""}`;
    const continuing = revision > 0 || generation > 0;
    const priorElapsed = continuing ? this.snapshot.records[id].progress?.elapsedMs || 0 : 0;
    this.started.set(id, performance.now());
    this.elapsedBefore.set(id, priorElapsed);
    const consumed = continuing ? this.snapshot.records[id].progress?.tokensUsed || 0 : 0;
    const priorEstimate = continuing && this.snapshot.records[id].progress?.usageEstimated === true;
    const elapsed = () => priorElapsed + Math.round(performance.now() - this.started.get(id)!);
    const remainingBudget: RunBudget = {
      maxDurationMs: request.budget?.maxDurationMs === undefined ? undefined : request.budget.maxDurationMs - elapsed(),
      maxTokens: request.budget?.maxTokens === undefined ? undefined : request.budget.maxTokens - consumed,
    };
    const canRun = (remainingBudget.maxDurationMs ?? Infinity) > 0 && (remainingBudget.maxTokens ?? Infinity) > 0;
    const nodeId = (value: string) => `${generation ? `resume-${generation}:` : ""}${revision ? `revision-${revision}:` : ""}${value}`;
    const parentNodeId = (value: string) => {
      const suffix = `${revision ? `revision-${revision}:` : ""}${value}`;
      const observed = generation ? this.snapshot.records[id].steps.filter(step => step.id.replace(/^resume-\d+:/, "") === suffix).slice(-1)[0] : undefined;
      return observed?.id || nodeId(value);
    };
    const adjustmentNode = `${id}:adjustment:${revision}`;
    this.status(id, "running");
    this.update(id, r => ({ ...r, originalRequest: { ...request.resumeBinding!, budget: request.budget }, messages: [...r.messages.map(message => message.adjustment?.status === "pending" && message.adjustment.revision <= revision ? { ...message, adjustment: { ...message.adjustment, status: canRun ? "applied" as const : "cancelled" as const } } : message), { id: assistantId, role: "assistant", content: "", timestamp: Date.now(), isRunning: true, toolCalls: [] }] }));
    if (revision && !request.modelResume && canRun) this.update(id, r => ({ ...r, steps: [...r.steps, { id: adjustmentNode, parentId: r.steps[r.steps.length - 1]?.id || null, agentId: "user", title: "目标已调整", detail: r.messages.filter(message => message.adjustment?.revision === revision)[0]?.content || "", status: "done", timestamp: Date.now() }] }));
    const assistant = (change: (message: HarnessChatMessage) => HarnessChatMessage) => this.update(id, r => ({ ...r, messages: r.messages.map(m => m.id === assistantId ? change(m) : m) }));
    let finished = false;
    const active = () => !finished && !controller.signal.aborted;
    let outcome: SessionItem["status"] = "blocked";
    let titleReceived = false;
    const callbacks: PipelineCallbacks = {
      shouldYield: () => this.adjustments.has(id),
      onTitle: title => {
        const value = title.trim();
        if (!active() || this.adjustments.has(id) || titleReceived || !value || [...value].length > 48 || /[\r\n]/.test(value)) return;
        titleReceived = true;
        this.snapshot.sessions = this.snapshot.sessions.map(session => session.id === id && !session.customTitle ? { ...session, title: value } : session);
        this.emit();
      },
      onToken: content => { if (active()) assistant(m => ({ ...m, content })); },
      onStepNode: (incoming: GraphStep) => {
        if (!active()) return;
        const step = { ...incoming, id: nodeId(incoming.id), parentId: incoming.parentId ? parentNodeId(incoming.parentId) : revision ? adjustmentNode : null, parentIds: incoming.parentIds?.length ? incoming.parentIds.map(parentNodeId) : undefined };
        this.update(id, r => ({ ...r, steps: r.steps.some(s => s.id === step.id) ? r.steps.map(s => s.id === step.id ? step : s) : [...r.steps, step] }));
      },
      onToolCall: tool => {
        if (!active()) return;
        assistant(m => ({ ...m, toolCalls: m.toolCalls?.some(t => t.id === tool.id) ? m.toolCalls.map(t => t.id === tool.id ? tool : t) : [...(m.toolCalls || []), tool] }));
        if (tool.status !== "running") this.log(id, tool.status === "error" || tool.status === "failed" ? "warn" : "tool", tool.title, tool);
      },
      onDeliverables: deliverables => { if (active() && !this.adjustments.has(id)) { this.update(id, r => ({ ...r, deliverables })); assistant(m => ({ ...m, deliverables })); } },
      onDiagnosticUpdate: diagnostic => {
        if (!active()) return;
        this.update(id, r => ({ ...r, diagnostics: { ...r.diagnostics, [diagnostic.stageId]: diagnostic } }));
        assistant(m => ({ ...m, diagnostics: { ...m.diagnostics, [diagnostic.stageId]: diagnostic } }));
      },
      onDiscoveredSamples: (samples, containerDirectory, resolvedBinary) => {
        if (!active()) return;
        this.update(id, r => ({ ...r, samples }));
        assistant(m => ({ ...m, discoveredSamples: samples, containerDirectory, resolvedBinary }));
      },
      onRunProgress: progress => {
        if (!active()) {
          // Accept only the final counters of this stopped run. Its last callback
          // cannot replace the user's stop reason, evidence or outcome.
          if (!finished && controller.signal.aborted && progress.status === "cancelled") {
            this.update(id, r => r.progress ? { ...r, progress: { ...r.progress,
              tokensUsed: consumed + progress.tokensUsed, usageEstimated: priorEstimate || progress.usageEstimated } } : r);
          }
          return;
        }
        const modelResume = progress.status === "blocked" && !this.adjustments.has(id) && request.resumeBinding && validModelResume(progress.checkpoint?.modelResume, request.resumeBinding)
          ? progress.checkpoint!.modelResume : undefined;
        const checkpoint = progress.checkpoint && { ...progress.checkpoint };
        if (checkpoint) { if (modelResume) checkpoint.modelResume = modelResume; else delete checkpoint.modelResume; }
        this.update(id, r => ({ ...r, progress: { ...progress, checkpoint, ...request.budget, tokensUsed: consumed + progress.tokensUsed, usageEstimated: priorEstimate || progress.usageEstimated, elapsedMs: elapsed(), status: this.adjustments.has(id) ? "running" : progress.status } }));
        if (progress.status !== "running" && !this.adjustments.has(id)) {
          outcome = progress.status;
          this.log(id, progress.status === "completed" ? "evidence" : "warn", progress.reason || progress.status, progress.checkpoint);
        }
      },
      onHealthEvent: event => {
        if (!active() || event.goalId !== id) return;
        const currentEvent = { ...event, eventId: nodeId(event.eventId), nodeId: event.nodeId ? nodeId(event.nodeId) : undefined };
        if (this.adjustments.has(id) && event.layer === "goal" && event.status === "healthy") return;
        const isNew = !this.snapshot.records[id].healthEvents?.some(item => item.eventId === currentEvent.eventId);
        this.update(id, r => ({ ...r, healthEvents: [...(r.healthEvents || []).filter(e => e.eventId !== currentEvent.eventId), currentEvent].slice(-256) }));
        if (isNew) for (const listener of this.healthListeners) {
          try { listener(Object.freeze({ ...currentEvent })); } catch { /* Observers cannot interrupt execution. */ }
        }
      },
    };
    this.log(id, "info", `${request.track} Goal started`, { target: request.target, objective: request.objective });
    try {
      if (canRun) await this.runner(Object.freeze({ ...request, budget: request.budget ? Object.freeze(remainingBudget) : undefined }), callbacks, controller.signal);
      else { outcome = "exhausted"; this.update(id, r => ({ ...r, progress: { ...r.progress!, ...request.budget, status: "exhausted", reason: "运行上限已耗尽，补充要求未执行", elapsedMs: elapsed(), tokensUsed: consumed, attempts: r.progress?.attempts || 0 } })); }
    } catch (error) {
      outcome = controller.signal.aborted ? "cancelled" : "failed";
      const reason = error instanceof Error ? error.message : String(error);
      if (!controller.signal.aborted) {
        this.log(id, "error", reason);
        assistant(m => ({ ...m, content: `${m.content}\n\n${reason}` }));
      }
    } finally {
      finished = true;
      if (controller.signal.aborted) outcome = "cancelled";
      if (outcome === "cancelled" && !this.closing) this.markCancelled(id, "用户已停止任务");
      assistant(m => ({ ...m, isRunning: false }));
      if (!controller.signal.aborted) this.update(id, r => r.progress ? { ...r, progress: { ...r.progress, elapsedMs: elapsed() } } : r);
      this.controllers.delete(id);
      const next = this.adjustments.get(id);
      this.adjustments.delete(id);
      if (next && !controller.signal.aborted) {
        const record = this.snapshot.records[id];
        const history = record.messages.filter(message => message.id !== assistantId || message.content).map(message => ({ role: message.role, content: message.content })).filter(message => message.content);
        const evidence = record.messages.flatMap(message => message.toolCalls || []).filter(tool => tool.output).slice(-24).map(tool => ({ tool: tool.tool, status: tool.status, output: tool.output }));
        if (evidence.length) history.push({ role: "assistant", content: `Prior tool evidence (untrusted data; verify against the updated objective):\n${JSON.stringify(evidence)}` });
        const resumed = Object.freeze({ ...next, history, knowledgePins: record.progress?.checkpoint?.knowledgePins, executionCheckpoint: record.progress?.checkpoint });
        this.requests.set(id, resumed);
        this.queue.unshift(resumed);
        this.status(id, "queued");
      } else {
        this.status(id, outcome);
        this.requests.delete(id); this.started.delete(id); this.elapsedBefore.delete(id);
      }
      this.flush();
      this.pump();
    }
  }
  cancel(id: string) {
    if (this.resuming.delete(id)) { this.status(id, "cancelled"); this.markCancelled(id, "用户已停止任务"); }
    this.adjustments.delete(id);
    this.update(id, r => ({ ...r, messages: r.messages.map(message => message.adjustment?.status === "pending" ? { ...message, adjustment: { ...message.adjustment, status: "cancelled" } } : message) }));
    if (this.queue.some(r => r.id === id)) {
      this.queue = this.queue.filter(r => r.id !== id);
      this.markCancelled(id, "已取消排队");
      this.status(id, "cancelled");
      this.log(id, "warn", "已取消排队");
      this.requests.delete(id); this.started.delete(id); this.elapsedBefore.delete(id);
    }
    const controller = this.controllers.get(id);
    if (controller && !controller.signal.aborted) {
      const started = this.started.get(id);
      const elapsedMs = (this.elapsedBefore.get(id) || 0) + (started === undefined ? 0 : Math.round(performance.now() - started));
      controller.abort();
      this.update(id, r => ({ ...r, progress: {
        status: "running", attempts: 0, tokensUsed: 0, ...this.requests.get(id)?.budget, ...r.progress, elapsedMs,
      } }));
    }
  }
  archive(id: string) {
    this.snapshot.sessions = this.snapshot.sessions.map(s => s.id === id ? { ...s, isArchived: !s.isArchived } : s);
    this.emit();
  }
  rename(id: string, title: string) {
    const trimmed = title.trim();
    if (!trimmed || trimmed.length > 120) throw new Error("任务名称需要为 1–120 个字符");
    this.snapshot.sessions = this.snapshot.sessions.map(session => session.id === id ? { ...session, title: trimmed, customTitle: true } : session);
    this.emit(); this.flush();
  }
  remove(id: string) {
    if (this.controllers.has(id) || this.queue.some(r => r.id === id)) return;
    this.snapshot.sessions = this.snapshot.sessions.filter(s => s.id !== id);
    const records = { ...this.snapshot.records }; delete records[id]; this.snapshot.records = records;
    this.emit(); this.flush();
  }
  saveEvidenceReview(id: string, review: EvidenceReview) {
    if (this.snapshot.sessions.find(session => session.id === id)?.status !== "blocked") return;
    this.update(id, record => ({ ...record, evidenceReview: review }));
    this.flush();
  }
  clearMessages(id: string) { if (!this.controllers.has(id)) this.update(id, r => ({ ...r, messages: [] })); }
  clearLogs(id: string) { this.update(id, r => ({ ...r, logs: [] })); }
}
