import { readToolSession } from "../../core/contracts/toolSession";
import type { PipelineCallbacks, PipelineContext } from "../../core/contracts/pipeline";
import { DagScheduler } from "../runtime/dagScheduler";
import { nativeBridge, type PythonExecResult } from "../../services/native/nativeBridge";
import { classifyFailure } from "../../services/health/healthMonitor";
import { structuredPlanCandidates } from "./structuredPlans";
import { fingerprint, observationIdentity, peerObservationIdentity, stableJson, targetVersion } from "./observationIdentity";
import { HealthFault } from "../../core/contracts/health";
import { assertKnowledgeMethodReady, currentKnowledgeEvidence, knowledgeExecutionScope, recordKnowledgeEvidence, recordKnowledgeMethodRun, validKnowledgeMethodId } from "./knowledgeRuntime";

export { knowledgeMethodState, recordKnowledgeEvidence, currentKnowledgeEvidence } from "./knowledgeRuntime";

interface ActionBase {
  id: string;
  title: string;
  dependsOn: string[];
  methodId?: string;
}

export interface PythonAction extends ActionBase {
  kind?: "python";
  script: string;
}

export interface McpAction extends ActionBase {
  kind: "mcp";
  connectionId: string;
  tool: string;
  arguments: Record<string, unknown>;
}

export type AnalysisAction = PythonAction | McpAction;

interface ActionOutput extends PythonExecResult {
  mcp?: Record<string, unknown>;
}

/** Explicit plans fail closed; a malformed graph must never become a single-script run. */
export function parseActionPlan(content: string): AnalysisAction[] | undefined {
  const fence = content.match(/```action-plan\s*([\s\S]*?)\s*```/i);
  let value: any;
  if (!fence) {
    if (/```action-plan\b/i.test(content)) throw new Error("动作计划未完整输出");
    value = structuredPlanCandidates(content).find(plan => plan && Object.prototype.hasOwnProperty.call(plan, "actions"));
    if (value === undefined) return undefined;
  }
  else try { value = JSON.parse(fence[1]); } catch { throw new Error("动作计划不是有效 JSON"); }
  if (!Array.isArray(value?.actions) || value.actions.length < 1) throw new Error("动作计划需包含至少一个动作");
  const actions: AnalysisAction[] = value.actions.map((action: any) => {
    if (!action || typeof action.id !== "string" || !/^[a-zA-Z][\w-]{0,47}$/.test(action.id) || typeof action.title !== "string" || !action.title.trim() ||
        !Array.isArray(action.dependsOn) || !action.dependsOn.every((id: unknown) => typeof id === "string")) throw new Error("动作计划缺少有效 ID、标题、脚本或依赖");
    if (Object.prototype.hasOwnProperty.call(action, "methodId") && !validKnowledgeMethodId(action.methodId)) throw new Error("methodId 必须是 source-qualified 方法 ID");
    const method = action.methodId === undefined ? {} : { methodId: action.methodId };
    if (action.kind === "mcp") {
      if (typeof action.connectionId !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$/.test(action.connectionId) ||
          typeof action.tool !== "string" || !action.tool.startsWith(`${action.connectionId}/`) || action.tool.length <= action.connectionId.length + 1 ||
          !action.arguments || typeof action.arguments !== "object" || Array.isArray(action.arguments) || action.script !== undefined) throw new Error("MCP 动作需要连接 ID、完整工具 ID 与参数对象");
      return { ...method, id: action.id, title: action.title.trim().slice(0, 100), dependsOn: [...action.dependsOn], kind: "mcp", connectionId: action.connectionId, tool: action.tool, arguments: action.arguments };
    }
    if ((action.kind !== undefined && action.kind !== "python") || typeof action.script !== "string" || !action.script.trim() || action.script.length > 60000) throw new Error("Python 动作需要完整脚本");
    return { ...method, id: action.id, title: action.title.trim().slice(0, 100), script: action.script, dependsOn: [...action.dependsOn] };
  });
  // Reuse the runtime's validation before any tool executes.
  new DagScheduler(actions.map(action => ({ id: action.id, parentIds: action.dependsOn, run: async () => undefined })));
  return actions;
}

function pythonData(name: string, value: unknown): string {
  return `${name} = __import__("json").loads(${JSON.stringify(JSON.stringify(value))})\n`;
}

function summarizeOutput(output: ActionOutput) {
  return { success: output.success, stdout: output.stdout.slice(0, 12000), stderr: output.stderr.slice(0, 2000), executionTimeMs: output.executionTimeMs,
    ...(output.mcp ? { mcp: output.mcp } : {}) };
}

async function invokeMcp(action: McpAction, schemaHash: string, ctx: PipelineContext, signal: AbortSignal, executionId: string): Promise<ActionOutput> {
  const started = performance.now();
  const timeoutMs = ctx.budget.monotonicDeadline - started;
  let response: any;
  try {
    response = await nativeBridge.mcp({ operation: "call", connectionId: action.connectionId, tool: action.tool, arguments: action.arguments,
      expectedSchemaHash: schemaHash, ...(Number.isFinite(timeoutMs) ? { timeoutSeconds: timeoutMs / 1000 } : {}) },
      { executionId, signal, ...(Number.isFinite(timeoutMs) ? { timeoutMs } : {}) });
  } catch (error) {
    // Once IPC dispatch starts, a cancelled/lost helper response cannot establish
    // whether the server performed a side effect. Never replay it automatically.
    response = { ok: false, error: { code: signal.aborted ? "cancelled" : "transport-failed", outcome: "unknown",
      message: error instanceof Error ? error.message : "MCP invocation did not complete" } };
  }
  const success = response.ok === true && !response.result?.isError && !["failed", "unknown"].includes(response.error?.outcome || response.outcome);
  const evidence = { target: ctx.target, connectionId: action.connectionId, tool: action.tool, arguments: action.arguments,
    schemaHash: response.catalog?.schemaHash || schemaHash, invocationId: response.invocationId || executionId,
    outcome: response.error?.outcome || response.outcome || (success ? "completed" : "failed"),
    result: response.result, error: response.error };
  return { success, stdout: JSON.stringify(evidence), stderr: success ? "" : `${evidence.outcome}: ${response.error?.message || "MCP 工具返回 isError"}`,
    executionTimeMs: Math.round(performance.now() - started), mcp: evidence };
}

/** Execute independent observations concurrently; dependencies receive real parent outputs. */
export async function executeActionPlan(actions: AnalysisAction[], ctx: PipelineContext, callbacks: PipelineCallbacks): Promise<PythonExecResult> {
  const started = performance.now();
  const rootParent = ctx.state.lastStepId || null;
  const idFor = (id: string) => `${ctx.sessionId}:${ctx.budget.attempts}:action:${id}`;
  const peerParents = new Map<string, string[]>();
  const outputs = new Map<string, ActionOutput>();
  const scripts = new Map<string, string>();
  const actionFingerprints = new Map<string, string>();
  const executionScopes = new Map<string, ReturnType<typeof knowledgeExecutionScope>>();
  const dispatched = new Set<string>();
  const cacheReuse = new Map<string, { sourceNodeId: string; sourceAttempt: number; executed: false }>();
  // Retain raw, target-bound sources from prior rounds for independent citation.
  ctx.state.executionEvidence = Object.fromEntries(Object.values(currentKnowledgeEvidence(ctx)).flatMap(item => item.claims.map(claim => [claim.outputRef, claim.rawOutput])));
  const bindings: Record<string, unknown> = {};
  const bindingIds = new Map<string, string>();
  const programs: Record<string, unknown> = {};
  const checkpointMcp = () => {
    if (!ctx.runProgress?.checkpoint) return;
    callbacks.onRunProgress?.({ ...ctx.runProgress, checkpoint: { ...ctx.runProgress.checkpoint,
      actionFingerprints: [...(ctx.state.executedActionFingerprints || [])], unknownMcpInvocations: [...(ctx.state.unknownMcpInvocations || [])],
      mcpSnapshot: ctx.state.mcpSnapshot } });
  };
  const bind = (value: unknown) => {
    const serialized = stableJson(value);
    let id = bindingIds.get(serialized);
    if (!id) { id = `input-${bindingIds.size + 1}`; bindingIds.set(serialized, id); bindings[id] = value; }
    return id;
  };
  const scheduler = new DagScheduler<ActionOutput>(actions.map(action => ({
    id: action.id,
    parentIds: action.dependsOn,
    run: async ({ signal, parentResults }) => {
      if (callbacks.shouldYield?.()) throw new Error("目标已调整，后续动作未执行");
      if (ctx.state.globalBlocker) throw new Error("执行服务不可用，后续动作未执行");
      if (signal.aborted || performance.now() >= ctx.budget.monotonicDeadline) throw new Error("执行前已停止或时间预算耗尽");
      const inputs = Object.fromEntries([...parentResults].map(([id, result]) => [id, result.value ? summarizeOutput(result.value) : { status: result.status }]));
      const peer = ctx.state.readPeerEvidence?.() || { messages: [], parentIds: [] };
      peerParents.set(action.id, peer.parentIds);
      const toolId = action.kind === "mcp" ? action.tool : "python";
      const definition = action.kind === "mcp" ? (ctx.state.mcpTools || []).find((tool: any) => tool.id === action.tool && tool.connectionId === action.connectionId && tool.available !== false && tool.enabled !== false) : undefined;
      if (action.kind === "mcp" && (!definition || !definition.schemaHash)) throw new Error("MCP 工具尚未连接发现，或缺少本轮 schema 指纹");
      const invocationIdentity = action.kind === "mcp" ? await fingerprint({ target: ctx.target, connectionId: action.connectionId, tool: action.tool, arguments: action.arguments }) : undefined;
      const mcpInFlight: Map<string, Promise<ActionOutput>> = ctx.state.mcpInFlight ||= new Map();
      if (invocationIdentity && (ctx.state.unknownMcpInvocations || []).includes(invocationIdentity) && !mcpInFlight.has(invocationIdentity)) throw new Error("该 MCP 调用结果未知，已阻止自动重试；需先核实服务器状态");
      const script = action.kind === "mcp" ? JSON.stringify({ kind: action.kind, connectionId: action.connectionId, tool: action.tool, arguments: action.arguments, schemaHash: definition.schemaHash })
        : pythonData("REVERSELAB_INPUTS", inputs) + pythonData("REVERSELAB_PEER_EVIDENCE", peer.messages) + action.script;
      scripts.set(action.id, script);
      const program = { target: ctx.target, targetVersion: targetVersion(ctx), methodId: action.methodId, ...(action.kind === "mcp" ? { kind: "mcp", connectionId: action.connectionId, tool: action.tool, arguments: action.arguments, schemaHash: definition.schemaHash } : { script: action.script }), dependsOn: action.dependsOn,
        bindings: { REVERSELAB_INPUTS: bind(inputs), REVERSELAB_PEER_EVIDENCE: bind(peer.messages) } };
      programs[action.id] = program;
      const scope = knowledgeExecutionScope(ctx);
      executionScopes.set(action.id, scope);
      const executionContext = { ...ctx, triage: ctx.triage ? { ...ctx.triage } : undefined, budget: { ...ctx.budget } };
      const assertDispatchReady = () => {
        if (signal.aborted || callbacks.shouldYield?.() || performance.now() >= ctx.budget.monotonicDeadline) throw new Error("执行前已停止或目标已调整");
        if (stableJson(scope) !== stableJson(knowledgeExecutionScope(ctx))) throw new Error("目标版本、知识或工具 schema 已变化，需重新规划");
        if (action.methodId !== undefined) assertKnowledgeMethodReady(ctx, action.methodId);
      };
      const actionFingerprint = await fingerprint({ contract: "knowledge-runtime-v1", ...scope, methodId: action.methodId,
        ...(action.kind === "mcp" ? { mcp: invocationIdentity, schemaHash: definition.schemaHash } : { script: action.script }),
        inputs: Object.fromEntries([...parentResults].map(([id, result]) => [id, result.value ? observationIdentity(result.value) : { status: result.status }])),
        peers: peerObservationIdentity(peer.messages) });
      actionFingerprints.set(action.id, actionFingerprint);
      // Recheck after hashing: another branch may have dispatched an unknown invocation.
      if (invocationIdentity && (ctx.state.unknownMcpInvocations || []).includes(invocationIdentity) && !mcpInFlight.has(invocationIdentity)) throw new Error("该 MCP 调用结果未知，已阻止自动重试；需先核实服务器状态");
      assertDispatchReady();
      const cached: ActionOutput | undefined = ctx.state.actionResults?.[actionFingerprint];
      const source = ctx.state.actionResultSources?.[actionFingerprint];
      if (scope.targetVersion && cached?.success === true && cached.mcp?.outcome !== "unknown" && cached.mcp?.outcome !== "failed" &&
          source?.nodeId && source.scope === stableJson(scope)) {
        const reuse = { sourceNodeId: source.nodeId, sourceAttempt: source.attempt, executed: false as const };
        cacheReuse.set(action.id, reuse);
        outputs.set(action.id, cached);
        peerParents.set(action.id, [...new Set([...peer.parentIds, source.nodeId])]);
        programs[action.id] = { ...program, cacheReuse: reuse };
        ctx.state.executionEvidence[`actions.${action.id}.stdout`] = cached.stdout;
        ctx.state.executionEvidence[source.outputRef] = cached.stdout;
        ctx.state.executionEvidence[`actions.${action.id}.cacheReuse`] = reuse;
        if (cached.mcp) ctx.state.executionEvidence[`actions.${action.id}.mcp`] = cached.mcp;
        // Historical output is neither a new observation nor a new method execution.
        callbacks.onToolCall?.({ id: idFor(action.id), tool: toolId, title: action.title, status: "done", output: { ...cached, cacheReuse: reuse },
          detail: `复用历史成功输出: ${source.nodeId}（未重新执行）`, durationMs: 0 });
        return cached;
      }
      const fingerprints: string[] = ctx.state.executedActionFingerprints || [];
      if (fingerprints.includes(actionFingerprint)) throw new Error("已阻止重复执行相同动作与输入");
      callbacks.onToolCall?.({ id: idFor(action.id), tool: toolId, title: action.title, status: "running" });
      // This gate is deliberately at dispatch, after all awaits and observer callbacks.
      assertDispatchReady();
      ctx.state.executedActionFingerprints = [...(ctx.state.executedActionFingerprints || []), actionFingerprint];
      if (action.methodId !== undefined) recordKnowledgeMethodRun(executionContext, action.methodId, idFor(action.id), actionFingerprint, "running", undefined, scope);
      if (action.kind === "mcp" && invocationIdentity && !mcpInFlight.has(invocationIdentity)) {
        // Persist a conservative pending marker before dispatch. If the desktop
        // exits before a response arrives, resuming cannot replay a side effect.
        (ctx.state.unknownMcpInvocations ||= []).push(invocationIdentity);
        checkpointMcp();
        try { assertDispatchReady(); } catch (error) {
          // This marker was created above but no IPC dispatch has started.
          const pending: string[] = ctx.state.unknownMcpInvocations;
          const index = pending.indexOf(invocationIdentity);
          if (index >= 0) pending.splice(index, 1);
          checkpointMcp();
          throw error;
        }
        mcpInFlight.set(invocationIdentity, invokeMcp(action, definition.schemaHash, executionContext, signal, idFor(action.id)));
      }
      dispatched.add(action.id);
      const output: ActionOutput = await (action.kind === "mcp"
        ? mcpInFlight.get(invocationIdentity!)!
        : ctx.state.executeAction ? ctx.state.executeAction(actionFingerprint, script)
          : nativeBridge.execPython(script, { executionId: idFor(action.id), timeoutMs: ctx.budget.monotonicDeadline - performance.now(), signal })).catch((error: unknown) => {
          if (error instanceof HealthFault && error.code === "TOOL_UNAVAILABLE") ctx.state.globalBlocker = true;
          throw error;
        });
      outputs.set(action.id, output);
      if (invocationIdentity) mcpInFlight.delete(invocationIdentity);
      if (output.mcp) {
        ctx.state.mcpObservations = [...(ctx.state.mcpObservations || []), output.mcp];
        ctx.state.executionEvidence[`actions.${action.id}.mcp`] = output.mcp;
        if (output.mcp.outcome !== "unknown" && invocationIdentity) {
          const unknown: string[] = ctx.state.unknownMcpInvocations || [];
          const index = unknown.indexOf(invocationIdentity);
          if (index >= 0) unknown.splice(index, 1);
        }
        checkpointMcp();
      }
      ctx.state.actionResults = { ...(ctx.state.actionResults || {}), [actionFingerprint]: output };
      if (output.success) {
        const outputRef = `knowledge.${idFor(action.id)}.stdout`;
        ctx.state.actionResultSources = { ...(ctx.state.actionResultSources || {}), [actionFingerprint]: {
          ...scope, scope: stableJson(scope), nodeId: idFor(action.id), attempt: ctx.budget.attempts, actionFingerprint, methodId: action.methodId, outputRef,
        } };
        ctx.state.executionEvidence[`actions.${action.id}.stdout`] = output.stdout;
        ctx.state.executionEvidence[outputRef] = output.stdout;
        recordKnowledgeEvidence(executionContext, output, idFor(action.id));
        if (action.methodId !== undefined) recordKnowledgeMethodRun(executionContext, action.methodId, idFor(action.id), actionFingerprint, "succeeded", undefined, scope);
      }
      ctx.state.publishEvidence?.(idFor(action.id), action.title, summarizeOutput(output), scope.targetVersion);
      callbacks.onToolCall?.({ id: idFor(action.id), tool: toolId, title: action.title, status: output.success ? "done" : "failed", output, detail: output.stderr, durationMs: output.executionTimeMs });
      if (!output.success) throw new Error(output.stderr || "动作执行失败");
      return output;
    },
  })), {
    signal: ctx.signal,
    onNodeUpdate: node => {
      const action = actions.find(item => item.id === node.id)!;
      const parents = action.dependsOn.map(idFor);
      const reuse = cacheReuse.get(node.id);
      if (action.methodId !== undefined && (node.status === "failed" || node.status === "cancelled")) {
        recordKnowledgeMethodRun(ctx, action.methodId, idFor(node.id), actionFingerprints.get(node.id), node.status, String(node.error || "前置动作未完成或任务已停止"), executionScopes.get(node.id));
      }
      callbacks.onStepNode?.({ id: idFor(node.id), parentId: parents[0] || rootParent, parentIds: parents.length ? parents : rootParent ? [rootParent] : [],
        toolSession: action.kind === "mcp" ? readToolSession({ connectionId: action.connectionId, target: ctx.target, arguments: action.arguments }) : undefined,
        evidenceParentIds: peerParents.get(node.id), agentId: action.kind === "mcp" ? action.tool : "python", title: action.title,
        status: node.status === "succeeded" ? "done" : node.status === "running" ? "running" : node.status === "queued" ? "pending" : "failed",
        detail: node.status === "cancelled" ? "前置动作未完成或任务已停止" : node.error ? String(node.error) : reuse ? `复用历史成功输出: ${reuse.sourceNodeId}（未重新执行）` : action.title,
        timestamp: Date.now(), evidence: { actionId: action.id, methodId: action.methodId, dependsOn: action.dependsOn, execution: outputs.get(node.id), status: node.status,
          executed: dispatched.has(node.id), ...(reuse ? { cacheReuse: reuse } : {}) } });
      if (node.status !== "queued") callbacks.onHealthEvent?.({ eventId: `${idFor(node.id)}:${node.status}`, goalId: ctx.sessionId, branchId: ctx.track, nodeId: idFor(node.id), layer: "tool", timestamp: Date.now(),
        status: node.status === "succeeded" ? "healthy" : node.status === "running" ? "running" : node.status === "cancelled" ? "cancelled" : "failed",
        ...(node.error ? classifyFailure(node.error, "tool") : {}) });
      if (node.status === "failed" && !outputs.has(node.id)) callbacks.onToolCall?.({ id: idFor(node.id), tool: action.kind === "mcp" ? action.tool : "python", title: action.title, status: "failed", detail: String(node.error) });
    },
  });
  const result = await scheduler.run();
  const records = actions.map(action => {
    const node = result.nodes.get(action.id)!;
    return { id: action.id, title: action.title, methodId: action.methodId, dependsOn: action.dependsOn, status: node.status,
      executed: dispatched.has(action.id), cacheReuse: cacheReuse.get(action.id), actionFingerprint: actionFingerprints.get(action.id),
      output: outputs.has(action.id) ? summarizeOutput(outputs.get(action.id)!) : undefined, error: node.error ? String(node.error) : undefined };
  });
  ctx.state.actionExecutions = [...(ctx.state.actionExecutions || []), ...records.map(record => ({ ...record, nodeId: idFor(record.id), attempt: ctx.budget.attempts }))];
  ctx.state.actionObservationIdentity = [...outputs.values()].map(output => observationIdentity(output));
  ctx.state.verificationParentIds = actions.filter(action => !actions.some(other => other.dependsOn.includes(action.id))).map(action => idFor(action.id));
  ctx.state.executedPlanScript = actions.map(action => `# Action: ${action.id} (${action.title})\n${scripts.get(action.id) || (action.kind === "mcp" ? JSON.stringify(action) : action.script)}`).join("\n\n");
  // Keep exact executed scripts in the report, but serialize shared data once
  // for assessment instead of repeating escaped Python JSON literals per action.
  ctx.state.verificationProgram = { actions: programs, bindings };
  return { success: result.status === "succeeded", stdout: JSON.stringify({ target: ctx.target, actions: records }),
    stderr: records.filter(record => record.status !== "succeeded").map(record => `${record.id}: ${record.error || record.status}`).join("\n"), executionTimeMs: Math.round(performance.now() - started) };
}
