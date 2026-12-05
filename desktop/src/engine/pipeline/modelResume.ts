import type { ModelContextSnapshot, ModelCursor, ModelExecutionBundle, ModelResume, ModelResumeBinding, ModelResumeStateKey, PipelineContext, ResumeJson } from "../../core/contracts/pipeline";
import { validKnowledgeMethodId } from "./knowledgeRuntime";
import { stableJson } from "./observationIdentity";

const retainedKeys: ModelResumeStateKey[] = [
  "knowledgePins", "knowledgeSnapshot", "kbCatalog", "knowledgeGraph", "kbDocuments", "knowledgeError",
  "attemptedKbPaths", "preferredKbPaths", "routeHistory", "executedActionFingerprints", "executedScripts",
  "unknownMcpInvocations", "mcpSnapshot", "mcpObservations", "actionResults", "actionExecutions", "actionObservationIdentity",
  "acceptancePlan", "currentHypothesis", "nextHypothesis", "lastExecutionOutput", "lastStepId", "verificationScope",
  "builtinHash", "peerEvidence", "reportNamespace", "cooperationReportRoot",
  "knowledgeEvidence", "knowledgeMethods", "actionResultSources",
];
const object = (v: unknown): v is Record<string, any> => !!v && typeof v === "object" && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const strings = (v: unknown): v is string[] => Array.isArray(v) && v.every(item => typeof item === "string");
const count = (v: unknown) => Number.isSafeInteger(v) && (v as number) >= 0;
const keys = (v: Record<string, unknown>, allowed: string[]) => Object.keys(v).every(key => allowed.includes(key));
function json(v: unknown, depth = 0): boolean {
  if (depth > 80) return false;
  if (v === null || typeof v === "string" || typeof v === "boolean") return true;
  if (typeof v === "number") return Number.isFinite(v);
  if (Array.isArray(v)) return v.every(item => json(item, depth + 1));
  return object(v) && Object.entries(v).every(([key, value]) => !["__proto__", "constructor", "prototype", "modelSnapshot"].includes(key) && json(value, depth + 1));
}
/** Deterministic JSON for structured tool evidence, without changing string quotes. */
export function evidenceText(value: unknown): string {
  if (typeof value === "string") return value;
  const ordered = (v: any): any => Array.isArray(v) ? v.map(ordered) : v && typeof v === "object"
    ? Object.fromEntries(Object.keys(v).sort().map(key => [key, ordered(v[key])])) : v;
  return JSON.stringify(ordered(value)) ?? "null";
}
export function normalizeEvidence(sources: Record<string, unknown>): Record<string, string> {
  return Object.fromEntries(Object.entries(sources).map(([ref, value]) => [ref, evidenceText(value)]));
}
/** Clone data only; undefined fields are omitted, executable/non-JSON values fail closed. */
function copy<T>(value: T): T {
  const strip = (v: any): any => {
    if (Array.isArray(v)) return v.map(strip);
    if (object(v)) return Object.fromEntries(Object.entries(v).filter(([, item]) => item !== undefined).map(([key, item]) => [key, strip(item)]));
    return v;
  };
  const result = strip(value);
  if (!json(result)) throw new Error("Invalid continuation data");
  return result;
}
export function redactContinuation<T>(value: T, credentials: string[]): T {
  const secrets = [...new Set(credentials.filter(Boolean).flatMap(secret => [secret, encodeURIComponent(secret)]))].sort((a, b) => b.length - a.length);
  const visit = (item: any): any => typeof item === "string" ? secrets.reduce((text, secret) => text.split(secret).join("[redacted]"), item)
    : Array.isArray(item) ? item.map(visit) : object(item) ? Object.fromEntries(Object.entries(item).map(([key, entry]) => [visit(key), visit(entry)])) : item;
  return visit(value);
}
export function executionBundle(ctx: PipelineContext, output: ModelExecutionBundle["output"], script: string): ModelExecutionBundle {
  return copy({ output: { success: true, stdout: output.stdout, stderr: output.stderr, executionTimeMs: output.executionTimeMs }, script,
    summary: ctx.state.fullContent || "", evidence: normalizeEvidence(ctx.state.executionEvidence ?? { "execution.stdout": output.stdout }),
    verificationProgram: ctx.state.verificationProgram, parentIds: ctx.state.verificationParentIds || [] });
}
export function snapshotContext(ctx: PipelineContext, cursor?: ModelCursor): ModelContextSnapshot {
  if (ctx.track === "both") throw new Error("Expected a branch context");
  const state: ModelContextSnapshot["state"] = {};
  for (const key of retainedKeys) if (ctx.state[key] !== undefined) state[key] = ctx.state[key];
  for (const key of ["attemptedKbPaths", "executedActionFingerprints", "unknownMcpInvocations"] as const) state[key] ||= [];
  return copy({ track: ctx.track, attempts: ctx.budget.attempts, history: ctx.history.map(({ role, content }) => ({ role, content })),
    triage: ctx.triage as unknown as ResumeJson, kbRouting: ctx.kbRouting as unknown as ResumeJson,
    discoveredSamples: ctx.discoveredSamples as unknown as ResumeJson, resolvedBinary: ctx.resolvedBinary, containerDirectory: ctx.containerDirectory,
    state, execution: cursor === "planning" ? undefined : ctx.state.modelExecutionBundle,
    deliverables: cursor ? undefined : ctx.deliverables as unknown as ResumeJson,
    summary: cursor === "planning" ? "" : cursor === "verification" ? ctx.state.modelExecutionBundle?.summary || "" : ctx.state.fullContent || "" });
}
export function restoreContext(ctx: PipelineContext, saved: ModelContextSnapshot, cursor?: ModelCursor): void {
  ctx.history = copy(saved.history);
  ctx.triage = saved.triage as unknown as PipelineContext["triage"];
  ctx.kbRouting = saved.kbRouting as unknown as PipelineContext["kbRouting"];
  ctx.discoveredSamples = saved.discoveredSamples as unknown as PipelineContext["discoveredSamples"];
  ctx.resolvedBinary = saved.resolvedBinary;
  ctx.containerDirectory = saved.containerDirectory;
  ctx.budget.attempts = saved.attempts;
  Object.assign(ctx.state, copy(saved.state), { knowledgeSnapshot: true, fullContent: cursor === "planning" ? "" : saved.summary });
  ctx.state.modelExecutionBundle = saved.execution && copy(saved.execution);
  if (saved.execution) {
    ctx.state.lastExecutionOutput = saved.execution.output;
    ctx.state.executionEvidence = copy(saved.execution.evidence);
    ctx.state.verificationProgram = saved.execution.verificationProgram;
    ctx.state.verificationParentIds = [...saved.execution.parentIds];
  }
  ctx.deliverables = saved.deliverables as unknown as PipelineContext["deliverables"];
  ctx.state.resumeVerification = cursor === "verification";
}
export function captureModelResume(ctx: PipelineContext, cursor: ModelCursor): ModelResume {
  return { version: 1, binding: { ...ctx.state.resumeBinding }, cursor, context: snapshotContext(ctx, cursor) };
}
function validOutput(value: any): boolean {
  return object(value) && typeof value.success === "boolean" && typeof value.stdout === "string" && typeof value.stderr === "string" &&
    (value.executionTimeMs === undefined || typeof value.executionTimeMs === "number" && Number.isFinite(value.executionTimeMs) && value.executionTimeMs >= 0);
}
const scopeKeys = ["sessionId", "objective", "track", "target", "targetVersion", "knowledgePins", "mcpSchemas", "mcpSnapshot"];
function validKnowledgeScope(value: any): boolean {
  return object(value) && ["sessionId", "objective", "target", "scope", "nodeId", "outputRef"].every(key => value[key] === undefined || typeof value[key] === "string") &&
    ["sessionId", "objective", "target", "scope", "nodeId"].every(key => typeof value[key] === "string") &&
    ["red", "blue"].includes(value.track) && count(value.attempt) &&
    (value.targetVersion === undefined || typeof value.targetVersion === "string") &&
    ["knowledgePins", "mcpSchemas", "mcpSnapshot"].every(key => strings(value[key])) &&
    value.scope === stableJson(Object.fromEntries(scopeKeys.filter(key => value[key] !== undefined).map(key => [key, value[key]])));
}
function validKnowledgeState(state: any): boolean {
  if (state.knowledgeEvidence !== undefined && (!Array.isArray(state.knowledgeEvidence) || !state.knowledgeEvidence.every((claim: any) =>
    object(claim) && keys(claim, ["name", "state", "value", "source", "nodeId", "attempt", "track", "sessionId", "target", "targetVersion", "outputRef", "rawOutput"]) &&
    ["name", "source", "nodeId", "sessionId", "target", "outputRef", "rawOutput"].every(key => typeof claim[key] === "string" && !!claim[key].trim()) &&
    ["observed", "absent", "unobservable", "unverified"].includes(claim.state) && ["red", "blue"].includes(claim.track) && count(claim.attempt) &&
    Object.prototype.hasOwnProperty.call(claim, "value") && (claim.targetVersion === undefined || typeof claim.targetVersion === "string")))) return false;
  if (state.knowledgeMethods !== undefined && (!Array.isArray(state.knowledgeMethods) || !state.knowledgeMethods.every((run: any) =>
    validKnowledgeScope(run) && keys(run, [...scopeKeys, "scope", "methodId", "nodeId", "attempt", "actionFingerprint", "status", "reason"]) &&
    validKnowledgeMethodId(run.methodId) && ["running", "succeeded", "failed", "cancelled"].includes(run.status) &&
    (run.actionFingerprint === undefined || typeof run.actionFingerprint === "string") && (run.reason === undefined || typeof run.reason === "string")))) return false;
  return state.actionResultSources === undefined || object(state.actionResultSources) && Object.entries(state.actionResultSources).every(([fingerprint, source]: [string, any]) =>
    validKnowledgeScope(source) && keys(source, [...scopeKeys, "scope", "nodeId", "attempt", "actionFingerprint", "methodId", "outputRef"]) &&
    source.actionFingerprint === fingerprint && typeof source.outputRef === "string" && !!source.outputRef &&
    (source.methodId === undefined || validKnowledgeMethodId(source.methodId)) && state.actionResults?.[fingerprint]?.success === true);
}
function validContext(value: any, binding: ModelResumeBinding, cursor?: ModelCursor): boolean {
  if (!object(value) || !keys(value, ["track", "attempts", "history", "triage", "kbRouting", "discoveredSamples", "resolvedBinary", "containerDirectory", "state", "execution", "deliverables", "summary"]) ||
      !["red", "blue"].includes(value.track) || !count(value.attempts) || typeof value.summary !== "string" || !Array.isArray(value.history) ||
      !value.history.every((m: any) => object(m) && keys(m, ["role", "content"]) && typeof m.role === "string" && typeof m.content === "string") ||
      !object(value.state) || !keys(value.state, retainedKeys)) return false;
  const s = value.state;
  if (!validKnowledgeState(s)) return false;
  for (const key of ["attemptedKbPaths", "executedActionFingerprints", "unknownMcpInvocations"]) if (!strings(s[key])) return false;
  for (const key of ["preferredKbPaths", "executedScripts"]) if (s[key] !== undefined && !strings(s[key])) return false;
  for (const key of ["knowledgePins", "kbCatalog", "kbDocuments", "routeHistory", "mcpSnapshot", "mcpObservations", "actionExecutions", "peerEvidence"]) if (s[key] !== undefined && !Array.isArray(s[key])) return false;
  for (const key of ["knowledgeGraph", "actionResults"]) if (s[key] !== undefined && !object(s[key])) return false;
  for (const key of ["knowledgeError", "currentHypothesis", "nextHypothesis", "lastStepId", "reportNamespace", "cooperationReportRoot"]) if (s[key] !== undefined && typeof s[key] !== "string") return false;
  for (const key of ["knowledgeSnapshot", "builtinHash"]) if (s[key] !== undefined && typeof s[key] !== "boolean") return false;
  if (s.verificationScope !== undefined && s.verificationScope !== value.track) return false;
  if (s.lastExecutionOutput !== undefined && !validOutput(s.lastExecutionOutput)) return false;
  if (s.actionResults && !Object.values(s.actionResults).every(validOutput)) return false;
  if (s.knowledgePins?.some((pin: any) => !object(pin) || !["installationId", "id", "version", "digest", "source"].every(key => typeof pin[key] === "string"))) return false;
  if (s.kbDocuments?.some((doc: any) => !object(doc) || typeof doc.path !== "string" || typeof doc.content !== "string")) return false;
  if (s.routeHistory?.some((route: any) => !object(route) || !strings(route.paths) || !["failure", "reason", "evidenceFingerprint"].every(key => typeof route[key] === "string"))) return false;
  if (value.triage !== undefined && !object(value.triage)) return false;
  if (value.kbRouting !== undefined && (!object(value.kbRouting) || typeof value.kbRouting.content !== "string" || !strings(value.kbRouting.matchedTechniques))) return false;
  if (value.discoveredSamples !== undefined && !Array.isArray(value.discoveredSamples)) return false;
  for (const key of ["resolvedBinary", "containerDirectory"]) if (value[key] !== undefined && typeof value[key] !== "string") return false;
  const plan = s.acceptancePlan;
  if (plan !== undefined && (!object(plan) || !keys(plan, ["target", "objective", "scope", "checks"]) || plan.target !== binding.target || plan.objective !== binding.objective ||
      (plan.scope !== undefined && plan.scope !== "goal" && plan.scope !== value.track) || !Array.isArray(plan.checks) || !plan.checks.length ||
      !plan.checks.every((check: any) => object(check) && keys(check, ["id", "criterion", "expected"]) && ["id", "criterion", "expected"].every(key => typeof check[key] === "string" && check[key])) ||
      new Set(plan.checks.map((check: any) => check.id)).size !== plan.checks.length)) return false;
  const bundle = value.execution;
  if (bundle !== undefined && (!object(bundle) || !keys(bundle, ["output", "script", "summary", "evidence", "verificationProgram", "parentIds"]) ||
      !validOutput(bundle.output) || bundle.output.success !== true || !bundle.output.stdout.trim() || !keys(bundle.output, ["success", "stdout", "stderr", "executionTimeMs"]) ||
      typeof bundle.script !== "string" || typeof bundle.summary !== "string" || !object(bundle.evidence) || !Object.values(bundle.evidence).every(text => typeof text === "string") || !strings(bundle.parentIds))) return false;
  if (value.deliverables !== undefined) {
    const deliverables = value.deliverables;
    if (!object(deliverables) || !keys(deliverables, ["summary", "script", "key", "executionOutput", "goalVerification", "savedArtifacts"]) ||
        ["summary", "script", "key"].some(key => deliverables[key] !== undefined && typeof deliverables[key] !== "string") ||
        deliverables.executionOutput !== undefined && !validOutput(deliverables.executionOutput)) return false;
    const goal = deliverables.goalVerification;
    if (goal !== undefined && (!object(goal) || goal.objective !== binding.objective || !["verified", "failed", "in_progress"].includes(goal.status) ||
        typeof goal.passRate !== "string" || !Number.isFinite(goal.timestamp) || !Array.isArray(goal.assertions) || !goal.assertions.every((assertion: any) =>
          object(assertion) && typeof assertion.passed === "boolean" && ["name", "actual", "expected"].every(key => typeof assertion[key] === "string")))) return false;
    if (deliverables.savedArtifacts !== undefined && (!object(deliverables.savedArtifacts) || !keys(deliverables.savedArtifacts, ["report_path", "script_path"]) ||
        !Object.values(deliverables.savedArtifacts).every(path => typeof path === "string"))) return false;
  }
  if (cursor === "planning" && (bundle !== undefined || value.summary !== "" || value.deliverables !== undefined)) return false;
  return cursor !== "verification" || !!bundle && !!plan;
}
/** Treat persisted data as untrusted; legacy or incompatible snapshots never restart. */
export function validModelResume(value: unknown, binding: ModelResumeBinding): value is ModelResume {
  try {
    if (!json(value) || !object(value) || !keys(value, ["version", "binding", "cursor", "context", "branches", "peerMessages"]) || value.version !== 1 || !object(value.binding) ||
        !keys(value.binding, Object.keys(binding)) || !Object.entries(binding).every(([key, expected]) => value.binding[key] === expected) ||
        !count(binding.revision) || !count(binding.generation) || !["red", "blue", "both"].includes(binding.track) ||
        !["workspace", "goalId", "target", "objective", "originalObjective"].every(key => typeof (binding as any)[key] === "string")) return false;
    if (binding.track !== "both") return ["planning", "verification"].includes(value.cursor) && value.branches === undefined && value.peerMessages === undefined &&
      validContext(value.context, binding, value.cursor) && value.context.track === binding.track;
    if (!["branches", "both-verifier"].includes(value.cursor) || value.context !== undefined || !object(value.branches) || !keys(value.branches, ["red", "blue"])) return false;
    for (const track of ["red", "blue"]) {
      const branch = value.branches[track];
      if (!object(branch) || !keys(branch, ["status", "reason", "cursor", "context"]) || !["completed", "blocked"].includes(branch.status) || typeof branch.reason !== "string" ||
          (branch.cursor !== undefined && (branch.status !== "blocked" || !["planning", "verification"].includes(branch.cursor))) || !validContext(branch.context, binding, branch.cursor) || branch.context.track !== track) return false;
      if (branch.status === "completed") {
        const ctx = branch.context, delivered = ctx.deliverables?.executionOutput;
        if (!ctx.state.acceptancePlan || !ctx.execution || ctx.deliverables?.goalVerification?.status !== "verified" ||
            !delivered?.success || delivered.stdout !== ctx.execution.output.stdout || delivered.stderr !== ctx.execution.output.stderr || ctx.deliverables.script !== ctx.execution.script) return false;
      }
      if (value.cursor === "both-verifier" && branch.status !== "completed") return false;
    }
    if (value.peerMessages !== undefined && (!Array.isArray(value.peerMessages) || !value.peerMessages.every((message: any) => object(message) &&
        keys(message, ["id", "goalId", "from", "to", "type", "payload", "hopCount", "correlationId"]) && typeof message.id === "string" && !!message.id.trim() &&
        message.goalId === binding.goalId && ["red", "blue"].includes(message.from) && ["red", "blue"].includes(message.to) && ["evidence", "blocked", "result"].includes(message.type) &&
        object(message.payload) && keys(message.payload, ["content", "evidenceRefs"]) && typeof message.payload.content === "string" &&
        (message.payload.evidenceRefs === undefined || Array.isArray(message.payload.evidenceRefs) && message.payload.evidenceRefs.every((ref: any) => object(ref) &&
          keys(ref, ["id", "nodeId", "path", "summary"]) && typeof ref.id === "string" && !!ref.id.trim() && Object.values(ref).every(value => typeof value === "string")))))) return false;
    return value.cursor === "both-verifier" || Object.values(value.branches).some((branch: any) => branch.cursor);
  } catch { return false; }
}
