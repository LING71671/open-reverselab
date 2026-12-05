import type { PipelineContext } from "../../core/contracts/pipeline";
import type { PythonExecResult } from "../../services/native/nativeBridge";
import { stableJson, targetVersion } from "./observationIdentity";

type ClaimState = "observed" | "absent" | "unobservable" | "unverified";
type Truth = boolean | null;
export interface KnowledgeClaim {
  name: string;
  state: ClaimState;
  value: unknown;
  source: string;
  nodeId: string;
  attempt: number;
  track: string;
  sessionId: string;
  target: string;
  targetVersion?: string;
  outputRef: string;
  rawOutput: string;
}
export interface KnowledgeEvidenceState {
  state: ClaimState | "unknown" | "conflicted";
  value?: unknown;
  claims: KnowledgeClaim[];
}

const text = (value: unknown): value is string => typeof value === "string" && !!value.trim();
const knownStates = new Set(["observed", "absent", "unobservable"]);

/** Match the source-qualified IDs emitted by ExtensionStore.graph, never aliases. */
export function validKnowledgeMethodId(value: unknown): value is string {
  return typeof value === "string" && /^reverselab:\/\/[0-9a-f]{32}\/[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+\/[a-z0-9][a-z0-9._-]*(?:\/[a-z0-9][a-z0-9._-]*)*$/.test(value);
}

/** Execution identity excludes discovery timestamps and includes actual schemas/pins. */
export function knowledgeExecutionScope(ctx: PipelineContext) {
  const sorted = (items: unknown[]) => items.map(item => stableJson(item)).sort();
  return { sessionId: ctx.sessionId, objective: ctx.prompt, track: ctx.track, target: ctx.target, targetVersion: targetVersion(ctx),
    knowledgePins: sorted(ctx.state.knowledgePins || []),
    mcpSchemas: sorted((ctx.state.mcpTools || []).map((tool: any) => ({ id: tool.id, name: tool.name, connectionId: tool.connectionId,
      schemaHash: tool.schemaHash, inputSchema: tool.inputSchema, available: tool.available, enabled: tool.enabled }))),
    mcpSnapshot: sorted((ctx.state.mcpSnapshot || []).map((item: any) => ({ connectionId: item.connectionId, schemaHash: item.schemaHash, protocolVersion: item.protocolVersion }))),
  };
}

function currentClaim(ctx: PipelineContext, claim: KnowledgeClaim): boolean {
  return claim.target === ctx.target && claim.targetVersion === targetVersion(ctx) && claim.track === ctx.track && claim.sessionId === ctx.sessionId;
}

function jsonValue(value: unknown): boolean {
  if (value === null || typeof value === "string" || typeof value === "boolean") return true;
  if (typeof value === "number") return Number.isFinite(value);
  if (Array.isArray(value)) return value.every(jsonValue);
  return !!value && typeof value === "object" && Object.values(value).every(jsonValue);
}

/** Only tool stdout is admissible; plans, produces, and MCP failure envelopes are not claims. */
export function recordKnowledgeEvidence(ctx: PipelineContext, output: Pick<PythonExecResult, "success" | "stdout"> & { mcp?: Record<string, unknown> }, nodeId: string): void {
  if (output.success !== true || typeof output.stdout !== "string" || !text(nodeId) || ["unknown", "failed"].includes(String(output.mcp?.outcome))) return;
  let data: any;
  try { data = JSON.parse(output.stdout); } catch { return; }
  if (!data || data.target !== ctx.target || !Array.isArray(data.observations)) return;
  const history: KnowledgeClaim[] = ctx.state.knowledgeEvidence ||= [];
  for (const observation of data.observations) {
    if (!observation || !text(observation.name) || !text(observation.source) ||
        !Object.prototype.hasOwnProperty.call(observation, "value") || !jsonValue(observation.value)) continue;
    const state = observation.state === undefined ? "unverified" : observation.state;
    if (!knownStates.has(state) && state !== "unverified") continue;
    const claim: KnowledgeClaim = { name: observation.name, state, value: observation.value, source: observation.source,
      nodeId, attempt: ctx.budget.attempts, track: ctx.track, sessionId: ctx.sessionId, target: ctx.target, targetVersion: targetVersion(ctx),
      outputRef: `knowledge.${nodeId}.stdout`, rawOutput: output.stdout };
    // Re-ingesting the same source (including restored cached outputs) is idempotent.
    if (!history.some(previous => currentClaim(ctx, previous) && previous.nodeId === nodeId && previous.rawOutput === output.stdout &&
        previous.name === claim.name && previous.state === state && previous.source === claim.source && stableJson(previous.value) === stableJson(claim.value))) history.push(claim);
    (ctx.state.executionEvidence ||= {})[claim.outputRef] = output.stdout;
  }
}

function conditionNames(condition: any, names: Set<string>): void {
  if (!condition || typeof condition !== "object") return;
  if (text(condition.evidence)) names.add(condition.evidence);
  if (condition.not) conditionNames(condition.not, names);
  for (const key of ["all", "any"]) if (Array.isArray(condition[key])) condition[key].forEach((child: any) => conditionNames(child, names));
}

/** Missing keys are explicitly unknown; conflicting known claims retain every source. */
export function currentKnowledgeEvidence(ctx: PipelineContext): Record<string, KnowledgeEvidenceState> {
  const names = new Set<string>();
  const graph = ctx.state.knowledgeGraph;
  for (const method of graph?.methods || []) {
    for (const name of [...(method.requiresEvidence || []), ...(method.produces || [])]) if (text(name)) names.add(name);
    conditionNames(method.when, names);
  }
  for (const network of graph?.networks || []) for (const relation of network.relations || []) conditionNames(relation.when, names);
  const claims: KnowledgeClaim[] = (ctx.state.knowledgeEvidence || []).filter((claim: KnowledgeClaim) => currentClaim(ctx, claim));
  claims.forEach(claim => names.add(claim.name));
  return Object.fromEntries([...names].map(name => {
    const history = claims.filter(claim => claim.name === name);
    const known = history.filter(claim => knownStates.has(claim.state));
    const identities = new Set(known.map(claim => stableJson({ state: claim.state, value: claim.value })));
    const state = identities.size > 1 ? "conflicted" : known[0]?.state || (history.length ? "unverified" : "unknown");
    return [name, { state, ...(identities.size === 1 ? { value: known[0].value } : {}), claims: history }];
  }));
}

/** Invalid/unknown predicates stay unknown, including under NOT. */
function evaluateWhen(condition: any, evidence: Record<string, KnowledgeEvidenceState>): Truth {
  if (!condition || typeof condition !== "object" || Array.isArray(condition)) return null;
  const keys = Object.keys(condition);
  if (keys.length === 2 && keys.includes("evidence") && keys.includes("state") && text(condition.evidence) && knownStates.has(condition.state)) {
    const state = evidence[condition.evidence]?.state;
    return state && knownStates.has(state) ? state === condition.state : null;
  }
  if (keys.length !== 1) return null;
  if (keys[0] === "not") {
    const value = evaluateWhen(condition.not, evidence);
    return value === null ? null : !value;
  }
  if (!["all", "any"].includes(keys[0]) || !Array.isArray(condition[keys[0]])) return null;
  const values: Truth[] = condition[keys[0]].map((child: any) => evaluateWhen(child, evidence));
  const decisive = keys[0] === "any";
  return values.includes(decisive) ? decisive : values.includes(null) ? null : !decisive;
}

function methodAllowed(ctx: PipelineContext, method: any): boolean {
  return !!method && method.available !== false && (method.track === ctx.track || method.track === "shared");
}

function toolAvailable(ctx: PipelineContext, methodId: string, requirement: string): boolean {
  if (requirement === "python") return true;
  const tools: any[] = (ctx.state.mcpTools || []).filter((tool: any) => tool.available !== false && tool.enabled !== false && text(tool.connectionId) && text(tool.schemaHash));
  if (tools.some(tool => tool.id === requirement || tool.name === requirement)) return true;
  return (ctx.state.knowledgeGraph?.bindings || []).some((binding: any) => binding.method === methodId && binding.capability === requirement &&
    tools.some(tool => tool.connectionId === binding.server && (tool.id === binding.tool || tool.name === binding.tool)));
}

function currentMethodRuns(ctx: PipelineContext, methodId: string): any[] {
  const scope = stableJson(knowledgeExecutionScope(ctx));
  return (ctx.state.knowledgeMethods || []).filter((run: any) => run.methodId === methodId && run.scope === scope);
}

/** Readiness is permission to attempt a method, NOT evidence that it produced its expected outputs. */
export function knowledgeMethodState(ctx: PipelineContext, methodId: string): { ready: boolean; reasons: string[] } {
  const reasons: string[] = [];
  if (!validKnowledgeMethodId(methodId)) return { ready: false, reasons: ["methodId 必须是 source-qualified 方法 ID"] };
  const graph = ctx.state.knowledgeGraph;
  const matches: any[] = (graph?.methods || []).filter((method: any) => method.id === methodId);
  if (matches.length !== 1) return { ready: false, reasons: [`方法不存在或不唯一: ${methodId}`] };
  const method = matches[0];
  if (!methodAllowed(ctx, method)) reasons.push(`方法不可用或 track 不匹配: ${methodId}`);
  const evidence = currentKnowledgeEvidence(ctx);
  for (const name of method.requiresEvidence || []) if (evidence[name]?.state !== "observed") reasons.push(`requiresEvidence ${name}: ${evidence[name]?.state || "unknown"}`);
  if (method.when !== undefined) {
    const value = evaluateWhen(method.when, evidence);
    if (value !== true) reasons.push(`方法 when: ${value === null ? "unknown" : "false"}`);
  }
  for (const tool of method.toolRequirements || []) if (!toolAvailable(ctx, methodId, tool)) reasons.push(`缺少已发现工具: ${tool}`);
  for (const network of graph?.networks || []) for (const relation of network.relations || []) {
    const prerequisite = relation.type === "depends_on" && relation.from === methodId ? relation.to
      : relation.type === "enables" && relation.to === methodId ? relation.from : undefined;
    const conflict = relation.type === "conflicts" && (relation.from === methodId || relation.to === methodId)
      ? relation.from === methodId ? relation.to : relation.from : undefined;
    // Conceptual composition/defense/detection/verification is not precedence.
    if (!prerequisite && !conflict) continue;
    const active = relation.when === undefined ? true : evaluateWhen(relation.when, evidence);
    if (active === false) continue;
    if (active === null) { reasons.push(`${relation.type} when: unknown (${prerequisite || conflict})`); continue; }
    const otherId = prerequisite || conflict;
    const other = (graph.methods || []).find((item: any) => item.id === otherId);
    const runs = currentMethodRuns(ctx, otherId);
    const latest = runs[runs.length - 1];
    if (prerequisite && (!methodAllowed(ctx, other) || latest?.status !== "succeeded")) reasons.push(`前置方法未成功: ${prerequisite}`);
    if (conflict && (latest?.status === "succeeded" || runs.some(run => run.status === "running"))) reasons.push(`活动方法冲突: ${conflict}`);
  }
  return { ready: !reasons.length, reasons };
}

export function assertKnowledgeMethodReady(ctx: PipelineContext, methodId: string): void {
  const state = knowledgeMethodState(ctx, methodId);
  if (!state.ready) throw new Error(`知识方法未就绪: ${state.reasons.join("; ")}`);
}

/** One mutable run entry per dispatch; terminal failures remain in the history. */
export function recordKnowledgeMethodRun(ctx: PipelineContext, methodId: string, nodeId: string, actionFingerprint: string | undefined,
  status: "running" | "succeeded" | "failed" | "cancelled", reason?: string, executionScope = knowledgeExecutionScope(ctx)): void {
  const history: any[] = ctx.state.knowledgeMethods ||= [];
  const scope = stableJson(executionScope);
  const existing = history.find(run => run.nodeId === nodeId && run.methodId === methodId && run.scope === scope);
  const record = { ...executionScope, scope, methodId, nodeId, attempt: ctx.budget.attempts, actionFingerprint, status, reason };
  if (existing) Object.assign(existing, record); else history.push(record);
}
