import {
  PipelineStage,
  PipelineContext,
  PipelineCallbacks,
  StageDiagnostic,
  RunBudget,
  RunProgress,
} from "../../core";
import { ModelRetryYielded } from "./modelRecovery";
import { TargetDiscoveryStage } from "./stages/TargetDiscoveryStage";
import { StaticTriageStage } from "./stages/StaticTriageStage";
import { KbRoutingStage } from "./stages/KbRoutingStage";
import { LlmStreamStage } from "./stages/LlmStreamStage";
import { ForensicsDeliverablesStage } from "./stages/ForensicsDeliverablesStage";
import type { SecurityTrack } from "../../core/contracts/track";
import { runBothTracks } from "../tracks/both";
import { llmService } from "../../services/llm/llmService";
import { classifyFailure } from "../../services/health/healthMonitor";
import type { HealthLayer, HealthStatus, ClassifiedFailure } from "../../core/contracts/health";
import { nativeBridge, type KbTechnique } from "../../services/native/nativeBridge";
import type { KnowledgePin, ModelResume } from "../../core/contracts/pipeline";
import { captureModelResume, redactContinuation, restoreContext, validModelResume } from "./modelResume";

async function readInitialKnowledge<T>(request: Record<string, unknown>, signal: AbortSignal, deadline: number) {
  signal.throwIfAborted();
  const remaining = deadline - performance.now();
  if (remaining <= 0) throw new DOMException("Time budget exhausted", "TimeoutError");
  let stop!: () => void;
  const stopped = new Promise<never>((_, reject) => { stop = () => reject(signal.reason); });
  signal.addEventListener("abort", stop, { once: true });
  try {
    return await Promise.race([stopped, nativeBridge.extensions<T>(request, {
      signal, timeoutMs: Number.isFinite(remaining) ? remaining : undefined,
    })]);
  } finally { signal.removeEventListener("abort", stop); }
}

export class HarnessPipeline {
  private stages: PipelineStage[] = [];

  constructor(defaultStages?: PipelineStage[]) {
    if (defaultStages) {
      this.stages = [...defaultStages];
    } else {
      // Default low-coupling standard reverse engineering pipeline
      this.stages = [
        new TargetDiscoveryStage(),
        new StaticTriageStage(),
        new KbRoutingStage(),
        new LlmStreamStage(),
        new ForensicsDeliverablesStage(),
      ];
    }
  }

  /**
   * Register a new custom stage to expand pipeline capabilities (e.g. Frida hook, Ghidra decompilation)
   */
  public registerStage(stage: PipelineStage, index?: number): void {
    if (typeof index === "number" && index >= 0 && index <= this.stages.length) {
      this.stages.splice(index, 0, stage);
    } else {
      this.stages.push(stage);
    }
  }

  /**
   * Remove a stage by ID to reduce features or decouple modules
   */
  public removeStage(stageId: string): boolean {
    const prevLen = this.stages.length;
    this.stages = this.stages.filter((s) => s.id !== stageId);
    return this.stages.length < prevLen;
  }

  /**
   * Enable or disable an existing stage dynamically
   */
  public setStageEnabled(stageId: string, enabled: boolean): void {
    const stage = this.stages.find((s) => s.id === stageId);
    if (stage) {
      stage.enabled = enabled;
    }
  }

  /**
   * Inspect all registered stages
   */
  public getStages(): readonly PipelineStage[] {
    return this.stages;
  }

  /**
   * Execute the full pipeline sequentially with per-stage telemetry & diagnostics
   */
  public async run(
    target: string,
    prompt: string,
    history: Array<{ role: string; content: string }>,
    callbacks: PipelineCallbacks,
    signal?: AbortSignal,
    sessionId: string = `session-${Date.now()}`,
    track: SecurityTrack = "blue",
    budget: RunBudget = {},
    initialState: Record<string, any> = {}
  ): Promise<PipelineContext> {
    if ((budget.maxDurationMs !== undefined && (!Number.isFinite(budget.maxDurationMs) || budget.maxDurationMs <= 0)) ||
        (budget.maxTokens !== undefined && (!Number.isSafeInteger(budget.maxTokens) || budget.maxTokens <= 0))) {
      throw new Error("Optional run limits must be positive; tokens must be an integer");
    }
    const resumeBinding = initialState.resumeBinding || { workspace: initialState.workspaceRoot || "", goalId: sessionId, target, objective: prompt, originalObjective: prompt, track, revision: 0, generation: 0 };
    const resume: ModelResume | undefined = initialState.modelResume;
    if (resume && (resumeBinding.target !== target || resumeBinding.objective !== prompt || resumeBinding.track !== track ||
        resumeBinding.workspace !== (initialState.workspaceRoot || "") ||
        (resumeBinding.goalId !== sessionId && !(initialState.verificationScope === track && sessionId === `${resumeBinding.goalId}:${track}${initialState.cooperationRound ? `:exchange-${initialState.cooperationRound}` : ""}`)) ||
        !validModelResume(resume, resumeBinding))) throw new Error("无效的模型续跑快照");
    const resumeIndex = resume && track !== "both" ? this.stages.findIndex(stage => stage.enabled && stage.id === (resume.cursor === "planning" ? "llm-stream" : "forensics-deliverables")) : 0;
    if (resumeIndex < 0) throw new Error("续跑模型阶段不可用");
    const startedAt = Date.now();
    const startedMonotonic = performance.now();
    const executionFallback = initialState.modelSnapshot ? undefined : llmService.getExecutionFallback();
    const modelSnapshot = initialState.modelSnapshot || {
      model: llmService.getModel(),
      provider: { id: llmService.getActiveProviderId(), name: llmService.getActiveProvider()?.name || "Custom", baseUrl: llmService.getBaseUrl(), apiKey: llmService.getApiKey() },
      ...(executionFallback ? {
        fallback: executionFallback,
        fallbackGuard: () => {
          const current = llmService.getExecutionFallback();
          return current?.provider.id === executionFallback.provider.id && current?.provider.baseUrl === executionFallback.provider.baseUrl &&
            current?.provider.apiKey === executionFallback.provider.apiKey && current?.model === executionFallback.model;
        },
      } : {}),
    };
    initialState = { ...initialState, unknownMcpInvocations: initialState.unknownMcpInvocations || [], mcpInFlight: initialState.mcpInFlight || new Map() };
    const controller = new AbortController();
    const forwardAbort = () => controller.abort(signal?.reason);
    if (signal?.aborted) forwardAbort();
    else signal?.addEventListener("abort", forwardAbort, { once: true });
    const maxDurationMs = budget.maxDurationMs ?? Infinity;
    const maxTokens = budget.maxTokens ?? Infinity;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const scheduleDeadline = () => {
      const remaining = startedMonotonic + maxDurationMs - performance.now();
      if (remaining <= 0) controller.abort("Time budget exhausted");
      else timer = setTimeout(scheduleDeadline, Math.min(remaining, 2_147_483_647));
    };
    if (Number.isFinite(maxDurationMs)) scheduleDeadline();
    const ctx: PipelineContext = {
      sessionId,
      track,
      target,
      prompt,
      history,
      signal: controller.signal,
      budget: { maxDurationMs, maxTokens, startedAt, deadline: startedAt + maxDurationMs, monotonicDeadline: startedMonotonic + maxDurationMs, tokensUsed: 0, usageEstimated: false, attempts: 0 },
      diagnostics: {},
      state: { ...initialState, modelSnapshot, resumeBinding, modelResume: undefined, blockedModelResume: undefined, modelFailureCursor: undefined },
    };
    if (resume?.context) {
      restoreContext(ctx, resume.context, resume.cursor as "planning" | "verification");
      // Preserve the shared ledger identity so neither branch replays unknown side effects.
      for (const identity of ctx.state.unknownMcpInvocations) if (!initialState.unknownMcpInvocations.includes(identity)) initialState.unknownMcpInvocations.push(identity);
      ctx.state.unknownMcpInvocations = initialState.unknownMcpInvocations;
    }
    const sanitizeResume = (value: ModelResume) => redactContinuation(value, [
      ...llmService.getProviders().map(provider => provider.apiKey || ""), modelSnapshot.provider?.apiKey || "", modelSnapshot.fallback?.provider.apiKey || "",
    ]);
    let healthSequence = 0;
    const health = (layer: HealthLayer, status: Exclude<HealthStatus, "unknown">, nodeId: string, failure?: ClassifiedFailure) => {
      if (status !== "running" && controller.signal.aborted) {
        failure = classifyFailure(signal?.aborted ? "用户已停止运行" : "时间预算已耗尽", "goal", {
          code: signal?.aborted ? "USER_CANCELLED" : "BUDGET_TIME",
        });
      }
      const eventId = `${sessionId}:health-${++healthSequence}`;
      const timestamp = Date.now();
      const settledStatus = failure?.code === "USER_CANCELLED" ? "cancelled" : status;
      const { layer: failureLayer, code, ...detail } = failure || {};
      const relatedLayer = failureLayer && failureLayer !== layer;
      // Always settle the operation that emitted "running", even when its
      // cause belongs to another layer (for example a verifier's model error).
      callbacks.onHealthEvent?.({
        eventId, goalId: sessionId, layer, status: settledStatus, nodeId, branchId: track, timestamp, ...detail,
        ...(relatedLayer ? { correlationId: `${eventId}:cause` } : { code }),
      });
      if (relatedLayer) callbacks.onHealthEvent?.({
        ...failure!, eventId: `${eventId}:cause`, goalId: sessionId, layer: failureLayer,
        status: settledStatus, nodeId, branchId: track, timestamp, correlationId: eventId,
      });
    };
    const progress = (status: RunProgress["status"], reason?: string) => {
      ctx.runProgress = {
        ...budget,
        status,
        reason,
        elapsedMs: Math.round(performance.now() - startedMonotonic),
        tokensUsed: ctx.budget.tokensUsed,
        usageEstimated: ctx.budget.usageEstimated,
        attempts: ctx.budget.attempts,
        checkpoint: {
          target: ctx.target,
          objective: ctx.prompt,
          track: ctx.track,
          visitedPaths: ctx.state.attemptedKbPaths || [],
          actionFingerprints: ctx.state.executedActionFingerprints || [],
          blockedReasons: (ctx.state.routeHistory || []).map((entry: { reason: string }) => entry.reason),
          knowledgePins: ctx.state.knowledgePins,
          unknownMcpInvocations: ctx.state.unknownMcpInvocations,
          mcpSnapshot: ctx.state.mcpSnapshot,
          modelResume: status === "blocked" ? ctx.state.blockedModelResume : undefined,
        },
      };
      callbacks.onRunProgress?.(ctx.runProgress);
      if (status !== "running") {
        const failure = status === "completed" ? undefined : classifyFailure(reason || status, "goal", {
          code: status === "cancelled" ? "USER_CANCELLED" : status === "exhausted" ? ctx.state.tokenBudgetExhausted || ctx.budget.tokensUsed >= ctx.budget.maxTokens ? "BUDGET_TOKENS" : "BUDGET_TIME" : undefined,
        });
        health("goal", status === "completed" ? "healthy" : status === "cancelled" ? "cancelled" : "degraded", "goal", failure);
      }
    };
    const stopReason = () => {
      if (signal?.aborted) return "用户已停止运行";
      if (performance.now() >= ctx.budget.monotonicDeadline) return "时间预算已耗尽";
      if (ctx.budget.tokensUsed >= ctx.budget.maxTokens) return "Token 额度已耗尽";
      return undefined;
    };
    // Capture usage while a stage is still streaming. A window close may persist
    // the current record before the stage's asynchronous cancellation settles.
    const reportUsage = (cancelled: boolean) => {
      const last = ctx.runProgress;
      if (!last || last.status !== "running") return;
      if (!cancelled && last.tokensUsed === ctx.budget.tokensUsed && last.usageEstimated === ctx.budget.usageEstimated) return;
      const snapshot: RunProgress = { ...last, status: cancelled ? "cancelled" : "running",
        elapsedMs: Math.round(performance.now() - startedMonotonic),
        tokensUsed: ctx.budget.tokensUsed, usageEstimated: ctx.budget.usageEstimated };
      if (!cancelled) ctx.runProgress = snapshot;
      callbacks.onRunProgress?.(snapshot);
    };
    const reportStop = () => reportUsage(true);
    let usageTimer: ReturnType<typeof setInterval> | undefined;
    const kbStageIndex = this.stages.findIndex((stage) => stage.id === "kb-routing" && stage.enabled);
    const yieldForAdjustment = () => {
      if (!callbacks.shouldYield?.()) return false;
      ctx.state.yieldedForAdjustment = true;
      progress("running", "正在应用补充要求");
      return true;
    };
    try {
    if (!resume && !ctx.state.knowledgeSnapshot && kbStageIndex >= 0 && !stopReason()) {
      const preparation = new AbortController();
      const forwardStop = () => preparation.abort(controller.signal.reason);
      controller.signal.addEventListener("abort", forwardStop, { once: true });
      try {
        const read = <T>(request: Record<string, unknown>) => readInitialKnowledge<T>(request, preparation.signal, ctx.budget.monotonicDeadline);
        const pins = ctx.state.knowledgePins ?? (await read<{ pins: KnowledgePin[] }>({ operation: "pin" })).pins;
        const [catalog, graph] = await Promise.all([
          read<{ documents: KbTechnique[] }>({ operation: "catalog", track: "both", pinned: pins }),
          read<Record<string, unknown>>({ operation: "graph", track: "both", pinned: pins }),
        ]);
        Object.assign(ctx.state, { knowledgePins: pins, knowledgeSnapshot: true, kbCatalog: catalog.documents, knowledgeGraph: graph });
      } catch (error) {
        if (!stopReason()) {
          if (ctx.state.knowledgePins?.length) throw error;
          Object.assign(ctx.state, { knowledgeSnapshot: true, knowledgeError: String(error) });
        }
      } finally {
        controller.signal.removeEventListener("abort", forwardStop);
        preparation.abort();
      }
    }
    const preparationStop = stopReason();
    if (preparationStop) {
      progress(signal?.aborted ? "cancelled" : "exhausted", preparationStop);
      return ctx;
    }
    if (track === "both") {
      return await runBothTracks(target, prompt, budget, callbacks, signal,
        (branch, branchBudget, branchCallbacks, state, branchSignal) => this.run(target, prompt, history, branchCallbacks, branchSignal, `${sessionId}:${branch}${state.cooperationRound ? `:exchange-${state.cooperationRound}` : ""}`, branch, branchBudget, { ...ctx.state, ...state, resumeBinding: { ...resumeBinding, track: branch }, reportNamespace: state.reportNamespace || initialState.reportNamespace, modelSnapshot }), sessionId, startedMonotonic, resume, resumeBinding, sanitizeResume, modelSnapshot);
    }
    signal?.addEventListener("abort", reportStop, { once: true });
    usageTimer = callbacks.onRunProgress ? setInterval(() => reportUsage(false), 1000) : undefined;
    progress("running");
    health("goal", "running", "goal");
    for (let stageIndex = resumeIndex; stageIndex < this.stages.length; stageIndex++) {
      if (yieldForAdjustment()) break;
      const stage = this.stages[stageIndex];
      const layer: HealthLayer = stage.category === "llm" ? ctx.state.builtinHash ? "tool" : "model" : stage.category === "kb" ? "agent" : stage.category === "forensics" ? "agent" : "tool";
      if (!stage.enabled) {
        const skippedDiag: StageDiagnostic = {
          stageId: stage.id,
          stageName: stage.name,
          status: "skipped",
          durationMs: 0,
          timestamp: Date.now(),
          summary: `Stage [${stage.name}] is disabled`,
          metrics: [{ label: "Stage Status", value: "Skipped", status: "info" }],
        };
        ctx.diagnostics[stage.id] = skippedDiag;
        callbacks.onDiagnosticUpdate?.(skippedDiag);
        continue;
      }

      const budgetStop = stopReason();
      if (budgetStop || controller.signal.aborted) {
        progress(signal?.aborted ? "cancelled" : "exhausted", budgetStop || "时间预算已耗尽");
        break;
      }

      try {
        if (stage.id === "kb-routing") {
          ctx.budget.attempts++;
          progress("running");
        }
        const stageNodeId = `${ctx.sessionId}:${ctx.budget.attempts}:${stage.id}`;
        const parentStep = ctx.state.lastStepId || null;
        health(layer, "running", stageNodeId);
        callbacks.onStepNode?.({ id: stageNodeId, parentId: parentStep, agentId: stage.id, title: stage.name, status: "running", detail: `${ctx.track} · ${ctx.target}`, timestamp: Date.now() });
        await stage.execute(ctx, callbacks);
        const stageDiagnostic = ctx.diagnostics[stage.id];
        if (stage.category === "kb" && stageDiagnostic && stageDiagnostic.status !== "skipped") health("kb", stageDiagnostic.status === "pass" ? "healthy" : "degraded", stageNodeId,
          stageDiagnostic.error ? classifyFailure(stageDiagnostic.error, "kb") : undefined);
        const stageFailure = (stage.category === "forensics" ? ctx.state.routeBlocked : stageDiagnostic?.status === "fail" || stageDiagnostic?.status === "warn")
          ? classifyFailure(stageDiagnostic?.error || stageDiagnostic?.summary || ctx.state.blockedReason, layer, { code: stage.category === "forensics" ? "EVIDENCE_INVALID" : undefined }) : undefined;
        health(layer, stageFailure ? "degraded" : "healthy", stageNodeId, stageFailure);
        const verificationParents: string[] | undefined = stage.id === "forensics-deliverables" ? ctx.state.verificationParentIds : undefined;
        callbacks.onStepNode?.({ id: stageNodeId, parentId: verificationParents?.[0] || parentStep, parentIds: verificationParents, agentId: stage.id, title: stage.name, status: ctx.diagnostics[stage.id]?.status === "fail" ? "failed" : "done", detail: ctx.diagnostics[stage.id]?.summary || stage.name, timestamp: Date.now(), evidence: ctx.diagnostics[stage.id]?.evidence });
        ctx.state.lastStepId = stageNodeId;
        progress("running");
        if (yieldForAdjustment()) break;
        if (ctx.state.pathsExhausted) {
          progress("blocked", ctx.state.blockedReason || "没有未尝试的匹配路线");
          break;
        }
        if (stage.id === "forensics-deliverables" && ctx.state.routeBlocked) {
          const reason = ctx.state.blockedReason || "当前路线未产生可验证证据";
          const previous = ctx.state.routeHistory || [];
          const failure = String(ctx.state.failureFingerprint || reason);
          const evidenceFingerprint = ctx.state.evidenceFingerprint || "";
          const repeats = previous.filter((entry: { failure: string; evidenceFingerprint: string }) => entry.failure === failure && entry.evidenceFingerprint === evidenceFingerprint).length;
          const paths = ctx.kbRouting?.matchedTechniques || [];
          const sameRouteFailure = previous.some((entry: { failure: string; evidenceFingerprint: string; paths: string[] }) => entry.failure === failure && entry.evidenceFingerprint === evidenceFingerprint && JSON.stringify([...entry.paths].sort()) === JSON.stringify([...paths].sort()));
          const routeId = `route-${ctx.budget.attempts}`;
          callbacks.onStepNode?.({
            id: routeId,
            parentId: ctx.state.lastStepId || null,
            agentId: "route-coordinator",
            title: `${ctx.track} · Route ${ctx.budget.attempts}`,
            status: "failed",
            detail: reason,
            timestamp: Date.now(),
            evidence: { paths: ctx.kbRouting?.matchedTechniques || [], failure, tokensUsed: ctx.budget.tokensUsed },
          });
          ctx.state.lastStepId = routeId;
          ctx.state.routeHistory = [...previous, { paths: ctx.kbRouting?.matchedTechniques || [], failure, reason, evidenceFingerprint }];
          ctx.state.notifyPeer?.(reason);
          const exhausted = stopReason();
          if (exhausted) {
            progress(signal?.aborted ? "cancelled" : "exhausted", exhausted);
            break;
          }
          if (repeats > 0) health("agent", "degraded", routeId, classifyFailure(reason, "agent", { code: "LOOP_DETECTED" }));
          if (ctx.state.globalBlocker || sameRouteFailure || kbStageIndex < 0) {
            progress("blocked", ctx.state.globalBlocker ? reason : sameRouteFailure ? `停止重复失败：${reason}` : "已尝试可用路线，未获得可验证结果");
            break;
          }
          ctx.state.routeBlocked = false;
          ctx.state.fullContent = "";
          stageIndex = kbStageIndex - 1;
        }
      } catch (err: any) {
        if (err instanceof ModelRetryYielded && yieldForAdjustment()) {
          callbacks.onStepNode?.({ id: `${ctx.sessionId}:${ctx.budget.attempts}:${stage.id}`, agentId: stage.id, title: stage.name, status: "pending", detail: "正在应用补充要求", timestamp: Date.now() });
          break;
        }
        health(layer, "failed", `${ctx.sessionId}:${ctx.budget.attempts}:${stage.id}`, classifyFailure(err, layer, { code: ctx.state.tokenBudgetExhausted ? "BUDGET_TOKENS" : undefined }));
        callbacks.onStepNode?.({ id: `${ctx.sessionId}:${ctx.budget.attempts}:${stage.id}`, parentId: ctx.state.lastStepId || null, agentId: stage.id, title: stage.name, status: "failed", detail: err.message || String(err), timestamp: Date.now() });
        // Capture error in stage diagnostics
        if (!ctx.diagnostics[stage.id]) {
          const errDiag: StageDiagnostic = {
            stageId: stage.id,
            stageName: stage.name,
            status: "fail",
            durationMs: 0,
            timestamp: Date.now(),
            summary: `Error in ${stage.name}: ${err.message || String(err)}`,
            metrics: [{ label: "Execution", value: "Failed", status: "fail" }],
            error: err.message || String(err),
          };
          ctx.diagnostics[stage.id] = errDiag;
          callbacks.onDiagnosticUpdate?.(errDiag);
        }
        // If LLM or vital stage throws abort, stop further pipeline execution
        const reason = stopReason();
        if (!reason && !controller.signal.aborted && !ctx.state.tokenBudgetExhausted && ctx.state.modelFailureCursor) {
          try {
            const saved = sanitizeResume(captureModelResume(ctx, ctx.state.modelFailureCursor));
            if (validModelResume(saved, resumeBinding)) ctx.state.blockedModelResume = saved;
          } catch { /* Non-data context is deliberately not resumable. */ }
        }
        progress(signal?.aborted ? "cancelled" : reason || ctx.state.tokenBudgetExhausted ? "exhausted" : "blocked",
          reason || err.message || String(err));
        break;
      }
    }
    if (ctx.runProgress?.status === "running" && !ctx.state.yieldedForAdjustment) {
      const reason = stopReason();
      if (reason) progress(signal?.aborted ? "cancelled" : "exhausted", reason);
      else if (ctx.state.routeVerified) progress("completed", "目标条件已通过独立核验；结果见报告");
      else progress("blocked", "流程结束，但尚无已验证的执行结果");
    }
    if (ctx.runProgress?.status !== "completed" && !ctx.state.yieldedForAdjustment) {
      const notice = `\n\n[${ctx.runProgress?.status}: ${ctx.runProgress?.reason}]`;
      ctx.state.fullContent = (ctx.state.fullContent || "") + notice;
      callbacks.onToken?.(ctx.state.fullContent);
    }
    } finally {
      clearInterval(usageTimer);
      signal?.removeEventListener("abort", reportStop);
      clearTimeout(timer);
      signal?.removeEventListener("abort", forwardAbort);
    }
    return ctx;
  }
}

// Global default pipeline instance
export const defaultHarnessPipeline = new HarnessPipeline();
