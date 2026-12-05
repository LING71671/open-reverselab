import { PipelineStage, PipelineContext, PipelineCallbacks, StageDiagnostic, Deliverables } from "../../../core";
import { nativeBridge, type PythonExecResult } from "../../../services/native/nativeBridge";
import { trackPolicies } from "../../tracks";
import { parseAcceptancePlan, verifyGoalWithModel } from "../goalVerifier";
import { classifyFailure } from "../../../services/health/healthMonitor";
import { parseActionPlan, executeActionPlan, type AnalysisAction } from "../actionPlan";
import { fingerprint, observationIdentity, targetVersion } from "../observationIdentity";
import { HealthFault } from "../../../core/contracts/health";
import { executionBundle } from "../modelResume";
import { recordKnowledgeEvidence } from "../knowledgeRuntime";
import type { ClassifiedFailure } from "../../../core/contracts/health";

export function normalizeFailure(value: string): string {
  return value.toLowerCase().replace(/0x[\da-f]+/g, "<address>")
    .replace(/line \d+/g, "line <n>").replace(/\d+(\.\d+)?\s*(ms|seconds?)/g, "<duration>")
    .replace(/\s+/g, " ").trim().slice(-1500);
}

export class ForensicsDeliverablesStage implements PipelineStage {
  readonly id = "forensics-deliverables";
  readonly name = "执行与核验";
  readonly description = "Verifies a unique forensic script and records actual execution and persistence results";
  readonly category = "forensics" as const;
  enabled = true;

  async execute(ctx: PipelineContext, callbacks: PipelineCallbacks): Promise<void> {
    const startTime = Date.now();
    const resumed = ctx.state.resumeVerification ? ctx.state.modelExecutionBundle : undefined;
    ctx.state.resumeVerification = false;
    const fullContent: string = resumed?.summary ?? ctx.state.fullContent ?? "";
    ctx.state.fullContent = fullContent;
    let script: string = resumed?.script ?? fullContent.match(/```python\s*([\s\S]*?)\s*```/i)?.[1]?.trim() ?? "";
    let executionOutput: PythonExecResult | undefined = resumed?.output;
    let executionFailure: ClassifiedFailure | undefined;
    let blockedReason = "";
    if (!resumed) {
      ctx.state.modelExecutionBundle = undefined;
      let actions: AnalysisAction[] | undefined;
      let planError = "";
      try { actions = parseActionPlan(fullContent); } catch (error) { planError = error instanceof Error ? error.message : String(error); }
      const parsedPlan = parseAcceptancePlan(fullContent, ctx);
      ctx.state.acceptancePlan ||= parsedPlan;
      const canonicalScript = script.split("\n").map((line) => line.trimEnd()).filter((line) => line.trim() && !line.trim().startsWith("#")).join("\n");
      const executedScripts: string[] = ctx.state.executedScripts || [];
      const actionFingerprint = await fingerprint({ target: ctx.target, targetVersion: targetVersion(ctx), script: canonicalScript });
      blockedReason = planError;
      ctx.state.verificationParentIds = undefined;
      ctx.state.executionEvidence = undefined;
      ctx.state.actionObservationIdentity = undefined;
      ctx.state.verificationProgram = undefined;
      if (planError) { /* Reject invalid dependencies before starting any action. */ }
      else if (!ctx.state.builtinHash && !ctx.state.acceptancePlan) blockedReason = "执行前缺少与原目标绑定的验收条件";
      else if (actions) {
        executionOutput = await executeActionPlan(actions, ctx, callbacks);
        script = ctx.state.executedPlanScript;
        if (!executionOutput.success) blockedReason = executionOutput.stderr || "部分观察动作未完成";
      }
      else if (!script) blockedReason = "模型未提供可执行的取证脚本";
      else if ((ctx.state.executedActionFingerprints || []).includes(actionFingerprint)) blockedReason = "已阻止重复执行相同脚本与目标版本";
      else if (ctx.signal?.aborted || performance.now() >= ctx.budget.monotonicDeadline) blockedReason = "执行前时间预算已耗尽或任务已取消";
      else {
        ctx.state.executedScripts = [...executedScripts, canonicalScript];
        ctx.state.executedActionFingerprints = [...(ctx.state.executedActionFingerprints || []), actionFingerprint];
        callbacks.onToolCall?.({ id: actionFingerprint, tool: "python", title: "执行观察", status: "running" });
        callbacks.onHealthEvent?.({ eventId: `${ctx.sessionId}:exec-start:${ctx.budget.attempts}`, goalId: ctx.sessionId, layer: "tool", status: "running", timestamp: Date.now(), branchId: ctx.track, nodeId: actionFingerprint });
        try {
          const output: PythonExecResult = ctx.state.executeAction
            ? await ctx.state.executeAction(actionFingerprint, script)
            : await nativeBridge.execPython(script, { timeoutMs: ctx.budget.monotonicDeadline - performance.now(), executionId: `${ctx.sessionId}:${actionFingerprint}`, signal: ctx.signal });
          executionOutput = output;
          ctx.state.actionResults = { ...(ctx.state.actionResults || {}), [actionFingerprint]: output };
          recordKnowledgeEvidence(ctx, output, actionFingerprint);
          if (!output.success) blockedReason = output.stderr || "取证脚本执行失败";
          else if (!output.stdout.trim()) blockedReason = "取证脚本未返回可核查输出";
        } catch (error) {
          if (error instanceof HealthFault && error.code === "TOOL_UNAVAILABLE") ctx.state.globalBlocker = true;
          executionFailure = classifyFailure(error, "tool");
          blockedReason = error instanceof Error ? error.message : String(error);
          executionOutput = { success: false, stdout: "", stderr: blockedReason };
        }
        callbacks.onToolCall?.({ id: actionFingerprint, tool: "python", title: "执行观察", status: executionOutput?.success ? "done" : "failed", detail: blockedReason, output: executionOutput, durationMs: Date.now() - startTime });
        const failure = executionOutput?.success ? undefined : executionFailure || classifyFailure(blockedReason, "tool");
        callbacks.onHealthEvent?.({ eventId: `${ctx.sessionId}:exec-end:${ctx.budget.attempts}`, goalId: ctx.sessionId,
          ...failure, layer: "tool", status: executionOutput?.success ? "healthy" : failure?.code === "USER_CANCELLED" ? "cancelled" : "failed",
          timestamp: Date.now(), branchId: ctx.track, nodeId: actionFingerprint, durationMs: Date.now() - startTime });
      }
    }
    // Capture successful execution before verification can fail; resumed verification never replays tools.
    ctx.state.lastExecutionOutput = executionOutput;
    if (!blockedReason && executionOutput?.success && executionOutput.stdout.trim()) {
      ctx.state.modelExecutionBundle = executionBundle(ctx, { ...executionOutput, success: true }, script);
      ctx.state.executionEvidence = ctx.state.modelExecutionBundle.evidence;
      ctx.deliverables = { summary: fullContent, script, executionOutput };
      callbacks.onDeliverables?.(ctx.deliverables);
    }
    if (callbacks.shouldYield?.()) {
      ctx.state.lastExecutionOutput = executionOutput;
      return;
    }
    if (ctx.track === "both") throw new Error("both must verify each branch independently");
    let verification = trackPolicies[ctx.track].verify(ctx, executionOutput);
    if (!blockedReason && !ctx.state.builtinHash && executionOutput) {
      verification = await verifyGoalWithModel(ctx, executionOutput, script, verification, callbacks);
    }
    if (!blockedReason && !verification.goalVerified) blockedReason = verification.reason;
    ctx.state.executionSucceeded = verification.executionSucceeded;
    ctx.state.evidenceAccepted = verification.evidenceAccepted;
    ctx.state.routeBlocked = !!blockedReason;
    ctx.state.routeVerified = verification.goalVerified;
    ctx.state.blockedReason = blockedReason;
    ctx.state.failureFingerprint = normalizeFailure(blockedReason);
    const observation = executionOutput?.success ? ctx.state.actionObservationIdentity || observationIdentity(executionOutput) : normalizeFailure(executionOutput?.stderr || blockedReason);
    ctx.state.evidenceFingerprint = await fingerprint(observation);
    ctx.state.lastExecutionOutput = executionOutput;

    const deliverables: Deliverables = {
      summary: fullContent,
      script: script || undefined,
      key: ctx.triage?.sha256,
      executionOutput,
      goalVerification: verification.goal,
    };
    let saveError = "";
    let saveAttempted = false;
    if (fullContent && !ctx.signal?.aborted && performance.now() < ctx.budget.monotonicDeadline) {
      saveAttempted = true;
      try {
        const saved = await nativeBridge.saveReport({
          target: ctx.target,
          summary: fullContent,
          script,
          key: deliverables.key,
          track: ctx.track,
          executionOutput,
          goalId: ctx.state.reportNamespace || ctx.sessionId,
          attempt: ctx.budget.attempts,
          workspaceRoot: ctx.state.workspaceRoot,
          goalVerification: verification.goal,
        });
        if (saved.status === "saved") {
          deliverables.savedArtifacts = { report_path: saved.report_path, script_path: saved.script_path };
        } else saveError = "Report storage unavailable";
      } catch (error) {
        saveError = error instanceof Error ? error.message : String(error);
      }
    }
    ctx.deliverables = deliverables;
    if (saveAttempted) callbacks.onHealthEvent?.({
      eventId: `${ctx.sessionId}:storage:${ctx.budget.attempts}`, goalId: ctx.sessionId, layer: "storage",
      status: deliverables.savedArtifacts ? "healthy" : "degraded", timestamp: Date.now(), branchId: ctx.track, nodeId: this.id,
      ...(deliverables.savedArtifacts ? {} : classifyFailure(saveError || "Report was not saved", "storage")),
    });
    callbacks.onDeliverables?.(deliverables);
    const durationMs = Date.now() - startTime;
    const diag: StageDiagnostic = {
      stageId: this.id,
      stageName: this.name,
      status: blockedReason ? "warn" : saveError ? "warn" : "pass",
      durationMs,
      timestamp: Date.now(),
      summary: blockedReason || (saveError ? `取证已执行；${saveError}` : "取证已执行，报告已保存"),
      metrics: [
        { label: "Track", value: ctx.track, status: "info" },
        { label: "Execution", value: executionOutput?.success ? "Succeeded" : "Unverified", status: blockedReason ? "warn" : "pass" },
        { label: "Report Saved", value: deliverables.savedArtifacts?.report_path || "Not saved", status: deliverables.savedArtifacts ? "pass" : "warn" },
      ],
      evidence: { paths: ctx.kbRouting?.matchedTechniques, savedArtifacts: deliverables.savedArtifacts, executionOutput },
      error: blockedReason || saveError || undefined,
    };
    ctx.diagnostics[this.id] = diag;
    callbacks.onDiagnosticUpdate?.(diag);
  }
}
