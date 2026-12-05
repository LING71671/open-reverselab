import assert from "node:assert/strict";
import { test, after } from "node:test";
import { readFile, writeFile, mkdir, mkdtemp, rm, access } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";

// Same real-TS loader as pipeline.test.mjs; no browser or added dependencies.
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const temporary = await mkdtemp(path.join(tmpdir(), "reverselab-knowledge-runtime-"));
const compiled = new Map();
async function compile(file) {
  if (compiled.has(file)) return compiled.get(file);
  const output = path.join(temporary, path.relative(root, file).replace(/\.ts$/, ".mjs"));
  compiled.set(file, output);
  let code = ts.transpileModule(await readFile(file, "utf8"), { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText.replaceAll("import.meta.env", "{}")
    .replaceAll('"@tauri-apps/api/core"', JSON.stringify(import.meta.resolve("@tauri-apps/api/core")));
  for (const match of [...code.matchAll(/(?:from\s*|import\s*)["'](\.[^"']+)["']/g)]) {
    const location = path.resolve(path.dirname(file), match[1]);
    let dependency = location.endsWith(".ts") ? location : `${location}.ts`;
    try { await access(dependency); } catch { dependency = path.join(location, "index.ts"); }
    code = code.replaceAll(`"${match[1]}"`, JSON.stringify(pathToFileURL(await compile(dependency)).href));
  }
  await mkdir(path.dirname(output), { recursive: true });
  await writeFile(output, code);
  return output;
}
const load = async relative => import(pathToFileURL(await compile(path.join(root, relative))).href);
const { parseActionPlan, executeActionPlan, knowledgeMethodState, recordKnowledgeEvidence, currentKnowledgeEvidence } = await load("engine/pipeline/actionPlan.ts");
const { nativeBridge } = await load("services/native/nativeBridge.ts");
const { fingerprint } = await load("engine/pipeline/observationIdentity.ts");
after(async () => { await rm(temporary, { recursive: true, force: true }); });

const target = "synthetic-fixture.bin";
const id = name => `reverselab://${"a".repeat(32)}/fixture.runtime/${name}`;
const method = (name, extra = {}) => ({ id: id(name), title: name, track: "blue", domain: "synthetic", requiresEvidence: [], produces: [], toolRequirements: ["python"], ...extra });
const edge = (from, to, type = "depends_on", when) => ({ from: id(from), to: id(to), type, ...(when === undefined ? {} : { when }) });
const graph = (methods, relations = [], bindings = []) => ({ methods, networks: [{ relations }], bindings });
const claim = (name, state = "observed", value = true) => ({ name, state, value, source: `synthetic probe: ${name}` });
const output = (observations = [], extra = {}) => ({ success: true, stdout: JSON.stringify({ target, observations }), stderr: "", executionTimeMs: 1, ...extra });
const action = (name, dependsOn = [], methodName = name) => ({ id: name, title: name, script: `probe_${name}()`, dependsOn, ...(methodName ? { methodId: id(methodName) } : {}) });
const context = (extra = {}) => ({ sessionId: "synthetic-goal", prompt: "inspect synthetic evidence", track: "blue", target, history: [], diagnostics: {},
  triage: { sha256: "1".repeat(64) }, budget: { attempts: 1, monotonicDeadline: Infinity },
  state: { knowledgePins: [{ installationId: "a".repeat(32), id: "fixture.runtime", digest: "pin-1" }] }, ...extra });
const ready = (ctx, name) => knowledgeMethodState(ctx, id(name));
const run = async (ctx, actions, callbacks = {}) => { const result = await executeActionPlan(actions, ctx, callbacks); ctx.budget.attempts++; return result; };
const evidence = (ctx, observations, node = `observation-${ctx.budget.attempts}`) => recordKnowledgeEvidence(ctx, output(observations), node);
const definition = () => ({ id: "fixture/inspect", name: "inspect", connectionId: "fixture", schemaHash: "schema-1", inputSchema: { type: "object" } });
const mcpAction = () => ({ id: "mcp", title: "Inspect", kind: "mcp", dependsOn: [], connectionId: "fixture", tool: "fixture/inspect", arguments: { target } });

test("methodId is preserved for Python/MCP and malformed explicit annotations fail closed", () => {
  for (const item of [action("read"), { ...mcpAction(), methodId: id("read") }]) {
    assert.deepEqual(parseActionPlan(JSON.stringify({ actions: [item] })), [item]);
  }
  for (const methodId of [null, 17, {}, [], "", " ", "read", "fixture.runtime/read", id("read") + " ", id("read") + "?query", "unavailable:fixture.runtime/read"]) {
    assert.throws(() => parseActionPlan(JSON.stringify({ actions: [{ ...action("read"), methodId }] })), /methodId/);
  }
  assert.equal(parseActionPlan("```python\nprint('bare script')\n```"), undefined);
  assert.deepEqual(parseActionPlan(JSON.stringify({ actions: [action("read", [], null)] })), [action("read", [], null)]);
});

test("cross-domain independent prerequisites fork and join using actual observations in one DAG", async () => {
  const ctx = context();
  ctx.state.knowledgeGraph = graph([
    method("binary", { domain: "pe-reverse", produces: ["bytes"] }), method("protocol", { domain: "general", produces: ["format"] }),
    method("left", { requiresEvidence: ["bytes", "format"] }), method("right", { requiresEvidence: ["bytes", "format"] }),
    method("join", { requiresEvidence: ["left", "right"] }),
  ], [edge("left", "binary"), edge("left", "protocol"), edge("right", "binary"), edge("protocol", "right", "enables"), edge("join", "left"), edge("join", "right")]);
  const calls = [];
  let release;
  const bothStarted = new Promise(resolve => { release = resolve; });
  ctx.state.executeAction = async (_key, script) => {
    const name = /probe_(\w+)\(\)$/.exec(script)[1];
    calls.push(name);
    if (["binary", "protocol"].includes(name)) { if (calls.length === 2) release(); await bothStarted; }
    if (name === "left" || name === "right") assert.equal(ready(ctx, name).ready, true);
    return output([claim(name === "binary" ? "bytes" : name === "protocol" ? "format" : name)]);
  };
  const result = await run(ctx, [action("binary"), action("protocol"), action("left", ["binary", "protocol"]), action("right", ["binary", "protocol"]), action("join", ["left", "right"])]);
  assert.equal(result.success, true, result.stderr);
  assert.deepEqual(calls.slice(0, 2).sort(), ["binary", "protocol"]);
  assert.equal(calls.at(-1), "join");
  assert.equal(ctx.state.knowledgeMethods.filter(item => item.status === "succeeded").length, 5);
  assert.equal(currentKnowledgeEvidence(ctx).join.state, "observed");
  const source = currentKnowledgeEvidence(ctx).bytes.claims[0];
  assert.equal(source.attempt, 1);
  assert.equal(ctx.state.executionEvidence[source.outputRef], source.rawOutput);
  assert.equal(ready(ctx, "left").ready, true);
});

test("red/blue isolation includes claims, method runs, and shared methods without sharing their executions", async () => {
  const ctx = context();
  ctx.state.knowledgeGraph = graph([method("red", { track: "red" }), method("blue"), method("shared", { track: "shared" }), method("dependent")], [edge("dependent", "shared")]);
  ctx.state.executeAction = async () => output([claim("blue-claim")]);
  assert.equal((await run(ctx, [action("red")])).success, false);
  assert.equal((await run(ctx, [action("shared")])).success, true);
  assert.equal(ready(ctx, "dependent").ready, true);
  const red = { ...ctx, track: "red" };
  assert.equal(ready(red, "blue").ready, false);
  assert.equal(ready(red, "shared").ready, true);
  assert.equal(currentKnowledgeEvidence(red)["blue-claim"], undefined);
  ctx.state.knowledgeGraph.methods.find(item => item.id === id("dependent")).track = "shared";
  assert.equal(ready(red, "dependent").ready, false);
});

test("evidence ingestion validates real successful JSON, explicit states, source, and exact target", () => {
  const ctx = context();
  ctx.state.knowledgeGraph = graph([method("check", { requiresEvidence: ["missing", "unverified", "unobservable"] })]);
  recordKnowledgeEvidence(ctx, output([claim("failed")], { success: false }), "failed");
  recordKnowledgeEvidence(ctx, output([claim("unknown-mcp")], { mcp: { outcome: "unknown" } }), "unknown");
  recordKnowledgeEvidence(ctx, { success: true, stdout: JSON.stringify({ target: target.toUpperCase(), observations: [claim("wrong-target")] }) }, "wrong");
  recordKnowledgeEvidence(ctx, { success: true, stdout: "```json\n" + output([claim("model")]).stdout + "\n```" }, "model");
  evidence(ctx, [claim("valid"), { name: "unverified", source: "raw", value: 1 }, claim("unobservable", "unobservable", null),
    claim("absent", "absent", false), { ...claim("invalid-state"), state: "unknown" }, { name: "no-value", state: "observed", source: "probe" },
    { ...claim("empty-source"), source: " " }, { ...claim(" ") }, { ...claim("empty-name"), name: 42 }], "valid-source");
  const current = currentKnowledgeEvidence(ctx);
  assert.equal(current.valid.state, "observed");
  assert.equal(current.unverified.state, "unverified");
  assert.equal(current.unobservable.state, "unobservable");
  assert.equal(current.absent.state, "absent");
  assert.equal(current.missing.state, "unknown");
  assert.equal(ctx.state.knowledgeEvidence.length, 4);
  assert.equal(ready(ctx, "check").ready, false);
  assert.match(ready(ctx, "check").reasons.join(" "), /unknown.*unverified.*unobservable/);
  const raw = output([claim("valid")]);
  recordKnowledgeEvidence(ctx, raw, "same-node");
  const count = ctx.state.knowledgeEvidence.length;
  ctx.budget.attempts++;
  recordKnowledgeEvidence(ctx, raw, "same-node");
  assert.equal(ctx.state.knowledgeEvidence.length, count);
});

test("conflicting known values/states preserve history and cannot satisfy NOT unknown", () => {
  const ctx = context();
  const predicate = name => ({ evidence: name, state: "observed" });
  ctx.state.knowledgeGraph = graph([method("not-missing", { when: { not: predicate("missing") } }), method("not-unverified", { when: { not: predicate("draft") } }),
    method("not-conflict", { when: { not: predicate("value") } }), method("unobservable", { when: { evidence: "hidden", state: "unobservable" } }),
    method("kleene-false", { when: { all: [predicate("missing"), { any: [] }] } }), method("kleene-true", { when: { any: [predicate("missing"), { all: [] }] } })]);
  evidence(ctx, [claim("value", "observed", { a: 1, b: 2 }), claim("state", "observed"), claim("draft", "unverified"), claim("hidden", "unobservable", null)], "first");
  evidence(ctx, [claim("value", "observed", { b: 2, a: 1 })], "same-value");
  assert.equal(currentKnowledgeEvidence(ctx).value.state, "observed");
  evidence(ctx, [claim("value", "observed", { a: 9 }), claim("state", "absent")], "conflict");
  for (const name of ["not-missing", "not-unverified", "not-conflict"]) assert.deepEqual(ready(ctx, name), { ready: false, reasons: ["方法 when: unknown"] });
  assert.equal(currentKnowledgeEvidence(ctx).value.state, "conflicted");
  assert.equal(currentKnowledgeEvidence(ctx).value.claims.length, 3);
  assert.equal(currentKnowledgeEvidence(ctx).state.state, "conflicted");
  assert.equal(ready(ctx, "unobservable").ready, true);
  assert.equal(ready(ctx, "kleene-false").ready, false);
  assert.equal(ready(ctx, "kleene-true").ready, true);
  ctx.triage.sha256 = "2".repeat(64);
  assert.equal(currentKnowledgeEvidence(ctx).value.state, "unknown");
  assert.equal(ctx.state.knowledgeEvidence.length, 7);
});

test("method gates reject missing, unavailable, wrong-track, and missing discovered tool capabilities", async () => {
  const ctx = context();
  ctx.state.knowledgeGraph = graph([method("unavailable", { available: false }), method("bound", { toolRequirements: ["decode"] }),
    method("name", { toolRequirements: ["inspect"] }), method("full", { toolRequirements: ["fixture/inspect"] })], [],
    [{ method: id("bound"), capability: "decode", server: "fixture", tool: "inspect" }]);
  ctx.state.executeAction = async () => assert.fail("closed gates must not dispatch");
  for (const name of ["missing", "unavailable", "bound"]) assert.equal((await run(ctx, [action(name)])).success, false);
  ctx.state.mcpTools = [{ ...definition(), connectionId: "other", id: "other/inspect" }];
  assert.equal(ready(ctx, "bound").ready, false);
  ctx.state.mcpTools = [definition()];
  for (const name of ["bound", "name", "full"]) assert.equal(ready(ctx, name).ready, true);
  ctx.state.mcpTools[0].available = false;
  assert.equal(ready(ctx, "bound").ready, false);
  assert.equal((await run(ctx, [{ ...action("bound"), methodId: 123 }])).success, false);
});

test("conditional precedence waits on unknown, skips false, and conceptual relations never impose execution order", async () => {
  const ctx = context();
  const when = { evidence: "route", state: "observed" };
  ctx.state.knowledgeGraph = graph([method("check"), method("pre"), method("concept")], [edge("check", "pre", "depends_on", when),
    ...["composes_with", "defends", "detects", "verifies"].map(type => edge("concept", "pre", type, when))]);
  assert.match(ready(ctx, "check").reasons.join(), /when: unknown/);
  assert.equal(ready(ctx, "concept").ready, true);
  evidence(ctx, [claim("route", "absent")]);
  assert.equal(ready(ctx, "check").ready, true);
  ctx.triage.sha256 = "2".repeat(64);
  evidence(ctx, [claim("route")]);
  assert.match(ready(ctx, "check").reasons.join(), /前置方法未成功/);
  ctx.state.executeAction = async () => output();
  assert.equal((await run(ctx, [action("pre"), action("check", ["pre"])])).success, true);
});

test("conflicts block active/true branches, not false edges; unknown cannot imply readiness", async () => {
  const ctx = context();
  ctx.state.knowledgeGraph = graph([method("first"), method("second")], [edge("first", "second", "conflicts")]);
  ctx.state.executeAction = async () => output();
  const result = await run(ctx, [action("first"), action("second")]);
  assert.equal(result.success, false);
  assert.equal(ctx.state.actionExecutions.filter(item => item.executed).length, 1);
  ctx.state.knowledgeGraph.networks[0].relations[0].when = { any: [] };
  assert.equal(ready(ctx, "second").ready, true);
  ctx.state.knowledgeGraph.networks[0].relations[0].when = { evidence: "not-measured", state: "observed" };
  assert.match(ready(ctx, "second").reasons.join(), /unknown/);
});

test("failed route stays in history and changed evidence/action can replan without treating produces as facts", async () => {
  const ctx = context();
  ctx.state.knowledgeGraph = graph([method("route", { produces: ["expected"] }), method("next", { requiresEvidence: ["expected"] })], [edge("next", "route")]);
  let fail = true, calls = 0;
  ctx.state.executeAction = async () => { calls++; return output([claim("expected")], { success: !fail, stderr: fail ? "synthetic failure" : "" }); };
  assert.equal((await run(ctx, [action("route")])).success, false);
  assert.equal(currentKnowledgeEvidence(ctx).expected.state, "unknown");
  assert.equal(ready(ctx, "next").ready, false);
  fail = false;
  assert.equal((await run(ctx, [action("route")])).success, false); // failed exact action is not replayed
  assert.equal(calls, 1);
  evidence(ctx, [claim("new-route")], "independent-route-probe");
  ctx.state.knowledgeGraph.methods[0].when = { evidence: "new-route", state: "observed" };
  assert.equal((await run(ctx, [{ ...action("route"), script: "alternative_route()" }])).success, true);
  assert.equal(calls, 2);
  assert.equal(ready(ctx, "next").ready, true);
  assert.ok(ctx.state.knowledgeMethods.some(item => item.status === "failed"));
  assert.ok(ctx.state.knowledgeMethods.some(item => item.status === "succeeded" && item.actionFingerprint));
});

test("blue combined defense needs separate prevention, detection, containment, recovery and residual-gap observations", async () => {
  const ctx = context();
  const branches = ["prevention", "detection", "containment", "recovery"];
  ctx.state.knowledgeGraph = graph([...branches.map(name => method(name, { produces: [name] })),
    method("combined", { requiresEvidence: [...branches, "residual-gap-checked"] })], branches.map(name => edge("combined", name)));
  ctx.state.executeAction = async (_key, script) => {
    const name = /probe_(\w+)\(\)$/.exec(script)[1];
    return output(name === "recovery" ? [] : [claim(name)]);
  };
  const result = await run(ctx, [...branches.map(name => action(name)), action("combined", branches)]);
  assert.equal(result.success, false);
  assert.equal(ctx.state.knowledgeMethods.filter(item => item.status === "succeeded").length, 4);
  assert.equal(currentKnowledgeEvidence(ctx).recovery.state, "unknown");
  assert.match(ready(ctx, "combined").reasons.join(), /recovery.*residual-gap-checked/);
  evidence(ctx, [claim("recovery")], "recovery-verifier");
  assert.equal(ready(ctx, "combined").ready, false);
  evidence(ctx, [claim("residual-gap-checked", "unobservable", null)], "residual-verifier");
  assert.equal(ready(ctx, "combined").ready, false);
  assert.equal(currentKnowledgeEvidence(ctx)["residual-gap-checked"].state, "unobservable");
});

test("successful exact content cache has original provenance, no native call, and no duplicate claims or method runs", async () => {
  const saved = nativeBridge.execPython;
  const ctx = context(), nodes = [], tools = [], published = [];
  ctx.state.knowledgeGraph = graph([method("read")]);
  ctx.state.publishEvidence = (...args) => published.push(args);
  let calls = 0;
  try {
    nativeBridge.execPython = async () => { calls++; return output([claim("actual")]); };
    assert.equal((await run(ctx, [action("read")])).success, true);
    const first = ctx.state.actionExecutions[0];
    const source = ctx.state.actionResultSources[first.actionFingerprint];
    assert.equal((await run(ctx, [{ ...action("renamed", [], "read"), script: action("read").script }], { onStepNode: node => nodes.push(node), onToolCall: tool => tools.push(tool) })).success, true);
    assert.equal(calls, 1);
    assert.equal(published.length, 1);
    assert.equal(ctx.state.knowledgeEvidence.length, 1);
    assert.equal(ctx.state.knowledgeMethods.length, 1);
    assert.equal(ctx.state.actionExecutions.at(-1).executed, false);
    assert.equal(ctx.state.actionExecutions.at(-1).cacheReuse.sourceNodeId, first.nodeId);
    assert.equal(ctx.state.actionResultSources[first.actionFingerprint].nodeId, first.nodeId);
    assert.ok(nodes.at(-1).evidenceParentIds.includes(first.nodeId));
    assert.equal(tools.at(-1).output.cacheReuse.executed, false);
    assert.equal(ctx.state.executionEvidence[source.outputRef], ctx.state.knowledgeEvidence[0].rawOutput);
    assert.equal(ctx.state.verificationProgram.actions.renamed.cacheReuse.sourceNodeId, first.nodeId);
  } finally { nativeBridge.execPython = saved; }
});

test("cache invalidates target/version, pin, schema, method, objective/session/track and actual input/peer changes", async () => {
  const ctx = context();
  ctx.state.knowledgeGraph = graph([method("read", { track: "shared" }), method("other", { track: "shared" })]);
  ctx.state.mcpTools = [definition()];
  let calls = 0;
  ctx.state.executeAction = async () => { calls++; return output(); };
  const actions = [action("read")];
  assert.equal((await run(ctx, actions)).success, true);
  assert.equal((await run(ctx, actions)).success, true);
  assert.equal(calls, 1);
  const changes = [() => { ctx.target = "other-synthetic.bin"; }, () => { ctx.triage.sha256 = "2".repeat(64); },
    () => { ctx.state.knowledgePins[0].digest = "pin-2"; }, () => { ctx.state.mcpTools[0].schemaHash = "schema-2"; },
    () => { ctx.state.mcpTools[0].inputSchema = { type: "object", required: ["target"] }; }, () => { actions[0].methodId = id("other"); },
    () => { ctx.prompt = "changed objective"; }, () => { ctx.sessionId = "second-goal"; }, () => { ctx.track = "red"; }];
  for (const change of changes) { change(); const before = calls; assert.equal((await run(ctx, actions)).success, true); assert.equal(calls, before + 1); }
  let observed = "first", receipt = 1;
  ctx.state.readPeerEvidence = () => ({ parentIds: [`peer-${receipt}`], messages: [{ from: "blue", type: "evidence", payload: {
    content: JSON.stringify({ output: { success: true, stdout: observed, stderr: "", executionTimeMs: receipt } }), evidenceRefs: [{ nodeId: `peer-${receipt}` }],
  } }] });
  await run(ctx, actions);
  let before = calls;
  receipt++;
  await run(ctx, actions);
  assert.equal(calls, before);
  observed = "changed";
  await run(ctx, actions);
  assert.equal(calls, before + 1);
  const child = action("child", ["parent"], null);
  let parent = "first";
  ctx.state.executeAction = async (_key, script) => { calls++; return output([claim("parent", "observed", script.endsWith("parent()") ? parent : "child")]); };
  await run(ctx, [{ ...action("parent", [], null), script: "first_parent()" }, child]);
  before = calls;
  await run(ctx, [{ ...action("parent", [], null), script: "first_parent()" }, child]);
  assert.equal(calls, before);
  parent = "changed";
  await run(ctx, [{ ...action("parent", [], null), script: "changed_parent()" }, child]);
  assert.equal(calls, before + 2);
});

test("changed target/version also removes prior method success, while nonversioned actions keep anti-loop", async () => {
  const ctx = context();
  ctx.state.knowledgeGraph = graph([method("read"), method("next", { requiresEvidence: ["actual"] })], [edge("next", "read")]);
  ctx.state.executeAction = async () => output([claim("actual")]);
  await run(ctx, [action("read")]);
  assert.equal(ready(ctx, "next").ready, true);
  for (const change of [() => { ctx.target = "new-synthetic.bin"; }, () => { ctx.target = target; ctx.triage.sha256 = "2".repeat(64); }]) {
    change();
    assert.equal(ready(ctx, "next").ready, false);
    assert.equal(currentKnowledgeEvidence(ctx).actual.state, "unknown");
  }
  const noVersion = context({ triage: undefined, state: { executeAction: async () => output() } });
  assert.equal((await run(noVersion, [action("bare", [], null)])).success, true);
  assert.equal((await run(noVersion, [action("bare", [], null)])).success, false);
});

test("cache still gates current evidence and missing source provenance never authorizes reuse", async () => {
  const ctx = context();
  ctx.state.knowledgeGraph = graph([method("read", { requiresEvidence: ["route"] })]);
  evidence(ctx, [claim("route")]);
  let calls = 0;
  ctx.state.executeAction = async () => { calls++; return output(); };
  await run(ctx, [action("read")]);
  evidence(ctx, [claim("route", "absent")], "conflicting-route");
  assert.equal((await run(ctx, [action("read")])).success, false);
  assert.equal(calls, 1);
  ctx.state.knowledgeGraph.methods[0].requiresEvidence = [];
  ctx.state.actionResultSources = {};
  assert.equal((await run(ctx, [action("read")])).success, false);
  assert.equal(calls, 1);
});

test("the final dispatch gate observes callback changes and in-flight results retain their original version", async () => {
  const ctx = context();
  ctx.state.knowledgeGraph = graph([method("read", { requiresEvidence: ["route"] }), method("next")], [edge("next", "read")]);
  evidence(ctx, [claim("route")]);
  let calls = 0;
  ctx.state.executeAction = async () => { calls++; ctx.triage.sha256 = "2".repeat(64); return output([claim("late")]); };
  const blocked = await run(ctx, [action("read")], { onToolCall: record => {
    if (record.status === "running") evidence(ctx, [claim("route", "absent")], "callback-conflict");
  } });
  assert.equal(blocked.success, false);
  assert.equal(calls, 0);
  ctx.state.knowledgeGraph.methods[0].requiresEvidence = [];
  assert.equal((await run(ctx, [action("read")])).success, true);
  assert.equal(currentKnowledgeEvidence(ctx).late, undefined);
  assert.equal(ready(ctx, "next").ready, false);
  assert.equal(ctx.state.knowledgeEvidence.find(item => item.name === "late").targetVersion, `sha256:${"1".repeat(64)}`);
  assert.equal(ctx.state.knowledgeMethods.at(-1).targetVersion, `sha256:${"1".repeat(64)}`);
});

test("MCP rechecks its gate after the pending checkpoint without leaving an unknown marker for undispatched work", async () => {
  const saved = nativeBridge.mcp;
  const ctx = context();
  ctx.state.mcpTools = [definition()];
  ctx.state.knowledgeGraph = graph([method("mcp", { toolRequirements: ["fixture/inspect"], requiresEvidence: ["route"] })]);
  ctx.runProgress = { checkpoint: {} };
  evidence(ctx, [claim("route")]);
  try {
    nativeBridge.mcp = async () => assert.fail("changed evidence must stop before IPC");
    const result = await run(ctx, [{ ...mcpAction(), methodId: id("mcp") }], { onRunProgress: () => evidence(ctx, [claim("route", "absent")], "checkpoint-conflict") });
    assert.equal(result.success, false);
    assert.deepEqual(ctx.state.unknownMcpInvocations, []);
    assert.equal(ctx.state.actionExecutions.at(-1).executed, false);
  } finally { nativeBridge.mcp = saved; }
});

test("unknown MCP guard precedes even a successful cache and never generates observed claims", async () => {
  const saved = nativeBridge.mcp;
  const ctx = context();
  ctx.state.mcpTools = [definition()];
  let calls = 0;
  try {
    nativeBridge.mcp = async () => { calls++; return { ok: true, outcome: "completed", result: { content: [{ type: "text", text: "synthetic output" }] } }; };
    assert.equal((await run(ctx, [mcpAction()])).success, true);
    assert.equal((await run(ctx, [mcpAction()])).success, true);
    assert.equal(calls, 1);
    ctx.state.unknownMcpInvocations = [await fingerprint({ target, connectionId: "fixture", tool: "fixture/inspect", arguments: { target } })];
    assert.match((await run(ctx, [mcpAction()])).stderr, /结果未知/);
    assert.equal(calls, 1);
    const unknown = context();
    unknown.state.mcpTools = [definition()];
    nativeBridge.mcp = async () => { calls++; return { ok: true, outcome: "unknown", result: { structuredContent: { target, observations: [claim("false-claim")] } } }; };
    assert.equal((await run(unknown, [mcpAction()])).success, false);
    assert.deepEqual(currentKnowledgeEvidence(unknown), {});
    unknown.state.knowledgePins[0].digest = "changed";
    unknown.triage.sha256 = "9".repeat(64);
    unknown.state.mcpTools[0].schemaHash = "changed";
    assert.match((await run(unknown, [mcpAction()])).stderr, /结果未知/);
    assert.equal(calls, 2);
  } finally { nativeBridge.mcp = saved; }
});
