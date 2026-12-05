import assert from "node:assert/strict";
import { test, after } from "node:test";
import { readFile, writeFile, mkdir, mkdtemp, rm, access } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";

// Load the real TypeScript modules without adding a test framework or browser.
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const temporary = await mkdtemp(path.join(tmpdir(), "reverselab-engine-test-"));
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
    const url = pathToFileURL(await compile(dependency)).href;
    code = code.replaceAll(`"${match[1]}"`, JSON.stringify(url));
  }
  await mkdir(path.dirname(output), { recursive: true });
  await writeFile(output, code);
  return output;
}
const realFetch = globalThis.fetch;
const storage = new Map();
globalThis.localStorage = { getItem: (key) => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value) };
const load = async (relative) => import(pathToFileURL(await compile(path.join(root, relative))).href);
const { selectKbTechniques } = await load("engine/pipeline/kbSelection.ts");
const { HarnessPipeline } = await load("engine/pipeline/HarnessPipeline.ts");

const { nativeBridge } = await load("services/native/nativeBridge.ts");
nativeBridge.mcp = async () => ({ ok: true, connections: [] });
const { llmService } = await load("services/llm/llmService.ts");
const { parseAcceptancePlan, verifyGoalWithModel } = await load("engine/pipeline/goalVerifier.ts");
const { verifyTargetEvidence } = await load("engine/tracks/evidence.ts");
const { ForensicsDeliverablesStage } = await load("engine/pipeline/stages/ForensicsDeliverablesStage.ts");
const { KbRoutingStage } = await load("engine/pipeline/stages/KbRoutingStage.ts");
const { TargetDiscoveryStage } = await load("engine/pipeline/stages/TargetDiscoveryStage.ts");
const { parseActionPlan, executeActionPlan } = await load("engine/pipeline/actionPlan.ts");
const { currentKnowledgeEvidence, knowledgeMethodState } = await load("engine/pipeline/knowledgeRuntime.ts");
const { runBothTracks } = await load("engine/tracks/both.ts");
const { verifyBothGoal } = await load("engine/tracks/verifyBothGoal.ts");
const { StaticTriageStage } = await load("engine/pipeline/stages/StaticTriageStage.ts");
const { LlmStreamStage } = await load("engine/pipeline/stages/LlmStreamStage.ts");
const { HealthFault } = await load("core/contracts/health.ts");
const { presentAgentContent } = await load("views/chat/agentContent.ts");
const { buildAnalysisMessages, estimateMessageTokens, refreshMcpTools, relevantKnowledgeGraph } = await load("engine/pipeline/analysisPrompt.ts");
const { GoalManager } = await load("services/goals/goalManager.ts");
const { validModelResume, restoreContext, captureModelResume, redactContinuation } = await load("engine/pipeline/modelResume.ts");
after(async () => { await rm(temporary, { recursive: true, force: true }); });

const item = (track, name, related = []) => ({ id: name, board: "pe-reverse", title: name, category: "memory", signals: ["hook"], mcp_tools: [], path: `kb/pe-reverse/${name}.md`, track, related_paths: related });
const catalog = [item("red", "hook", ["kb/pe-reverse/hook-defense.md"]), item("blue", "hook-defense", ["kb/pe-reverse/hook.md"]), item("both", "shared")];
const context = (extra = {}) => ({ sessionId: "test", target: "fixture.bin", prompt: "inspect hook", track: "blue", history: [], diagnostics: {}, state: {}, budget: { maxTokens: 20000, maxDurationMs: 10000, startedAt: Date.now(), deadline: Date.now() + 10000, monotonicDeadline: performance.now() + 10000, tokensUsed: 0, attempts: 1, usageEstimated: false }, ...extra });
const stage = (id, execute) => ({ id, name: id, description: id, category: "custom", enabled: true, execute });

test("a matching hash from a differently named file cannot complete a hash Goal", () => {
  const sha256 = "a".repeat(64);
  const ctx = context({ target: "/fixtures/Specimen", prompt: "verify SHA256", triage: { sha256 } });
  const verify = target => verifyTargetEvidence(ctx, { success: true, stdout: JSON.stringify({ target, sha256 }), stderr: "" });
  assert.equal(verify("/fixtures/specimen").goalVerified, false);
  assert.equal(verify(ctx.target).goalVerified, true);
});

test("streaming protocol stays in details while prose and branch headings remain readable", () => {
  const plan = JSON.stringify({ hypothesis: "核对真实请求记录", checks: [{ id: "C1" }] });
  const action = JSON.stringify({ actions: [{ script: 'print({"text": "} \\\" {"})' }] });
  const raw = `## red\n${plan}${action}\n已发现请求差异。\n## blue\n正在检查防守记录。\n\`\`\`python\nprint('private script')\n\`\`\``;
  const shown = presentAgentContent(raw);
  assert.match(shown.prose, /red[\s\S]*核查计划：核对真实请求记录[\s\S]*已发现请求差异[\s\S]*blue[\s\S]*正在检查/);
  assert.doesNotMatch(shown.prose, /checks|actions|script|print\(/);
  assert.equal(shown.details.length, 3);
  assert.match(shown.details[1].content, /print/);
  for (const partial of ['{"actions":[{"script":"', '```action-plan\n{"actions":[', '```python\nprint(']) {
    assert.equal(presentAgentContent(`已读取目标。\n${partial}`).prose, "已读取目标。");
  }
  assert.equal(presentAgentContent("普通正文与 `API` 名称。").prose, "普通正文与 `API` 名称。");
});

test("receipt and timing changes cannot replay the same action, but changed observations can", async () => {
  let calls = 0, revision = 1, observed = "first";
  const ctx = context({ state: {
    executeAction: async () => { calls++; return { success: true, stdout: "observed", stderr: "" }; },
    readPeerEvidence: () => ({ parentIds: [`peer-${revision}`], messages: [{ id: `receipt-${revision}`, goalId: "test", from: "red", to: "blue", type: "evidence", payload: {
      content: JSON.stringify({ title: `label-${revision}`, output: { success: true, stdout: JSON.stringify({ value: observed, timestamp: 123 }), stderr: "", executionTimeMs: revision } }), evidenceRefs: [{ id: `peer-${revision}`, nodeId: `peer-${revision}` }],
    } }] }),
  } });
  const actions = [{ id: "read", title: "read", script: "read_target()", dependsOn: [] }];
  assert.equal((await executeActionPlan(actions, ctx, {})).success, true);
  revision++;
  assert.equal((await executeActionPlan(actions, ctx, {})).success, false);
  assert.equal(calls, 1);
  observed = "changed";
  assert.equal((await executeActionPlan(actions, ctx, {})).success, true);
  assert.equal(calls, 2);
});

test("action evidence quotes use decoded stdout and require the exact source", async () => {
  const original = llmService.complete;
  const ctx = context();
  ctx.state.acceptancePlan = { target: ctx.target, objective: ctx.prompt, checks: [{ id: "C1", criterion: "request observed", expected: "denied" }] };
  ctx.state.executionEvidence = { "actions.read.stdout": '{"request":"r-1","result":"denied"}', "actions.other.stdout": "unrelated" };
  const output = { success: true, stdout: JSON.stringify(ctx.state.executionEvidence), stderr: "" };
  let ref = "actions.read.stdout", quote = '"result":"denied"';
  try {
    llmService.complete = async messages => {
      const payload = JSON.parse(messages[1].content);
      assert.equal(payload.evidence["actions.read.stdout"], ctx.state.executionEvidence["actions.read.stdout"]);
      return { content: JSON.stringify({ status: "verified", reason: "All checks passed", nextHypothesis: "Finished", checks: [{ id: "C1", passed: true, evidenceRef: ref, evidenceQuote: quote }] }), usage: { totalTokens: 100 } };
    };
    const verify = () => verifyGoalWithModel(ctx, output, "read_target()", verifyTargetEvidence(ctx, output), {});
    assert.equal((await verify()).goalVerified, true);
    ref = "actions.other.stdout";
    const wrongSource = await verify();
    assert.equal(wrongSource.goalVerified, false);
    assert.match(wrongSource.reason, /C1：引用文字未出现在指定输出中/);
    assert.doesNotMatch(wrongSource.reason, /All checks passed/);
    assert.match(buildAnalysisMessages(ctx).at(-1).content, /引用文字未出现在指定输出中/);
    assert.doesNotMatch(ctx.state.nextHypothesis, /Finished/);
    ref = "actions.read.stdout"; quote = '"result":"allowed"';
    assert.equal((await verify()).goalVerified, false);
    ref = "missing";
    assert.match((await verify()).reason, /C1：证据引用不存在/);
    ref = "actions.read.stdout"; quote = "";
    assert.match((await verify()).reason, /C1：缺少证据原文/);
  } finally { llmService.complete = original; }
});

test("malformed verifier results explain the fixed checks that still need evidence", async () => {
  const original = llmService.complete;
  const ctx = context();
  ctx.state.acceptancePlan = { target: ctx.target, objective: ctx.prompt, checks: [{ id: "C1", criterion: "read", expected: "observation" }] };
  const output = { success: true, stdout: "observation", stderr: "" };
  try {
    for (const content of ["null", "[]", JSON.stringify({ status: "verified", reason: "All checks passed", checks: [{ id: "extra", passed: true }] })]) {
      llmService.complete = async () => ({ content, usage: { totalTokens: 100 } });
      const result = await verifyGoalWithModel(ctx, output, "read_target()", verifyTargetEvidence(ctx, output), {});
      assert.equal(result.goalVerified, false);
      assert.match(result.reason, /固定计划一一对应：C1/);
      assert.match(result.goal.assertions[0].actual, /缺少该项核验结果/);
      assert.match(ctx.state.nextHypothesis, /沿用原验收条件/);
    }
  } finally { llmService.complete = original; }
});

test("an unavailable executor stops at the failed round without model replanning", async () => {
  const original = { execPython: nativeBridge.execPython, saveReport: nativeBridge.saveReport };
  let calls = 0;
  try {
    nativeBridge.execPython = async () => { calls++; throw new HealthFault("TOOL_UNAVAILABLE", "Execution service unavailable (HTTP 503)"); };
    nativeBridge.saveReport = async () => ({ status: "saved" });
    const pipeline = new HarnessPipeline([stage("kb-routing", async ctx => {
      ctx.state.acceptancePlan = { target: ctx.target, objective: ctx.prompt, checks: [{ id: "C1", criterion: "read", expected: "data" }] };
      ctx.state.fullContent = '```action-plan\n' + JSON.stringify({ actions: [{ id: "read", title: "read", script: "read_target()", dependsOn: [] }, { id: "next", title: "next", script: "check()", dependsOn: ["read"] }] }) + '\n```';
    }), new ForensicsDeliverablesStage()]);
    const result = await pipeline.run("fixture.bin", "inspect", [], {}, undefined, "tool-unavailable", "blue");
    assert.equal(result.runProgress.status, "blocked");
    assert.equal(result.budget.attempts, 1);
    assert.equal(calls, 1);
    assert.match(result.runProgress.reason, /503/);
    assert.equal(result.state.actionExecutions[1].status, "cancelled");
  } finally { Object.assign(nativeBridge, original); }
});

test("both scopes branch checks but requires an independent whole-objective verdict", async () => {
  const original = llmService.complete;
  let globalPass = false, requests = 0;
  const runBranch = async (track, budget, _callbacks, state) => {
    const ctx = context({ track, target: "fixture.bin", prompt: "review attack and defense", state,
      runProgress: { status: "completed", tokensUsed: 10, attempts: 1 },
      deliverables: { script: "read_target()", executionOutput: { success: true, stdout: `${track} observation`, stderr: "" } },
    });
    ctx.budget.tokensUsed = 10;
    ctx.state.acceptancePlan = parseAcceptancePlan(JSON.stringify({ checks: [{ id: "C1", criterion: `${track} requirement`, expected: "observation" }] }), ctx);
    assert.equal(ctx.state.acceptancePlan.scope, track);
    assert.match(buildAnalysisMessages(ctx)[0].content, /当前是 both/);
    assert.ok(budget.maxTokens < 10000);
    return ctx;
  };
  try {
    llmService.complete = async messages => {
      requests++;
      const payload = JSON.parse(messages[1].content);
      assert.equal(payload.objective, "review attack and defense");
      assert.equal(payload.plan.scope, "goal");
      assert.deepEqual(payload.plan.checks.map(check => check.id), ["red.C1", "blue.C1"]);
      return { content: JSON.stringify({ status: globalPass ? "verified" : "continue", reason: globalPass ? "all observed" : "missing original requirement",
        checks: ["red", "blue"].map(track => ({ id: `${track}.C1`, passed: true, evidenceRef: `${track}.execution.stdout`, evidenceQuote: `${track} observation` })) }), usage: { totalTokens: 80 } };
    };
    const run = () => runBothTracks("fixture.bin", "review attack and defense", { maxTokens: 20000 }, {}, undefined, runBranch, "combined");
    assert.equal((await run()).runProgress.status, "blocked");
    globalPass = true;
    const passed = await run();
    assert.equal(passed.runProgress.status, "completed");
    assert.equal(passed.budget.tokensUsed, 100);
    assert.equal(requests, 2);
  } finally { llmService.complete = original; }
});

test("a goal adjustment during combined verification cannot publish stale success", async () => {
  const original = llmService.complete;
  let yielding = false;
  try {
    llmService.complete = async () => {
      yielding = true;
      return { content: JSON.stringify({ status: "verified", checks: ["red", "blue"].map(track => ({ id: `${track}.C1`, passed: true, evidenceRef: `${track}.execution.stdout`, evidenceQuote: "observation" })) }), usage: { totalTokens: 30 } };
    };
    const result = await runBothTracks("fixture.bin", "inspect", {}, { shouldYield: () => yielding }, undefined, async (track, _budget, _callbacks, state) => {
      const ctx = context({ track, state, runProgress: { status: "completed" }, deliverables: { script: "read_target()", executionOutput: { success: true, stdout: "observation", stderr: "" } } });
      ctx.prompt = "inspect";
      ctx.state.acceptancePlan = { target: ctx.target, objective: ctx.prompt, scope: track, checks: [{ id: "C1", criterion: "check", expected: "data" }] };
      return ctx;
    }, "adjust-combined");
    assert.equal(result.runProgress.status, "running");
    assert.equal(result.state.routeVerified, false);
    assert.equal(result.deliverables.goalVerification.status, "in_progress");
  } finally { llmService.complete = original; }
});

test("combined branches release unused model allowance after a peer settles", async () => {
  const limits = [];
  const result = await runBothTracks("fixture.bin", "inspect", { maxTokens: 30000 }, {}, undefined, async (track, budget, _callbacks, state) => {
    if (track === "blue") {
      limits.push(state.refreshTokenBudget());
      await new Promise(resolve => setImmediate(resolve));
      limits.push(state.refreshTokenBudget());
    }
    const ctx = context({ track, state, runProgress: { status: "blocked", reason: "fixture" } });
    ctx.budget.tokensUsed = 100;
    return ctx;
  }, "transfer-budget");
  assert.deepEqual(limits, [10904, 21708]);
  assert.equal(result.budget.tokensUsed, 200);
});

test("verification programs keep real input bindings without repeating Python-escaped data", async () => {
  const messages = [{ id: "receipt", goalId: "test", from: "red", to: "blue", type: "evidence", payload: { content: 'observed "quote"' } }];
  const ctx = context({ state: {
    readPeerEvidence: () => ({ messages, parentIds: [] }),
    executeAction: async () => ({ success: true, stdout: "actual output", stderr: "" }),
  } });
  await executeActionPlan(["a", "b"].map(id => ({ id, title: id, dependsOn: [], script: "read_target()" + id })), ctx, {});
  const { actions, bindings } = ctx.state.verificationProgram;
  assert.equal(actions.a.script, "read_target()a");
  assert.equal(actions.a.bindings.REVERSELAB_PEER_EVIDENCE, actions.b.bindings.REVERSELAB_PEER_EVIDENCE);
  assert.deepEqual(bindings[actions.a.bindings.REVERSELAB_PEER_EVIDENCE], messages);
  assert.equal(Object.keys(bindings).length, 2);
  assert.match(ctx.state.executedPlanScript, /json.*loads/);
});

test("browser executor distinguishes service failure, script failure and cancellation", async () => {
  const original = globalThis.fetch;
  try {
    globalThis.fetch = async () => new Response("unavailable", { status: 503 });
    await assert.rejects(nativeBridge.execPython("read_target()"), error => error.code === "TOOL_UNAVAILABLE" && /503/.test(error.message));
    globalThis.fetch = async () => Response.json({ success: false, stdout: "", stderr: "ModuleNotFoundError" });
    assert.equal((await nativeBridge.execPython("read_target()")).stderr, "ModuleNotFoundError");
    const controller = new AbortController();
    globalThis.fetch = async () => { controller.abort(); throw new Error("cancelled"); };
    await assert.rejects(nativeBridge.execPython("read_target()", { signal: controller.signal }), error => error.name === "AbortError");
  } finally { globalThis.fetch = original; }
});

test("action plans reject cycles, missing dependencies and duplicate IDs before execution", () => {
  const content = actions => "```action-plan\n" + JSON.stringify({ actions }) + "\n```";
  const action = (id, dependsOn = []) => ({ id, dependsOn, title: id, script: "print(1)" });
  assert.equal(parseActionPlan("```python\nprint(1)\n```"), undefined);
  assert.throws(() => parseActionPlan("```action-plan\n{"));
  assert.throws(() => parseActionPlan(content([action("a", ["b"]), action("b", ["a"])])));
  assert.throws(() => parseActionPlan(content([action("a", ["missing"])])));
  assert.throws(() => parseActionPlan(content([action("a"), action("a")])));
  assert.deepEqual(parseActionPlan(content([action("a"), action("b"), action("join", ["a", "b"])]))[2].dependsOn, ["a", "b"]);
});

test("acceptance and action plans tolerate adjacent JSON while braces in scripts remain data", () => {
  const plan = { title: "检查组合限制", checks: [{ id: "C1", criterion: "inspect policy", expected: "actual output" }] };
  const actions = { actions: [{ id: "inspect", title: "inspect", dependsOn: [], script: 'print({"text": "} \\\" {"})' }] };
  const content = JSON.stringify(plan) + JSON.stringify(actions);
  const ctx = context();
  assert.equal(parseAcceptancePlan(content, ctx).checks[0].id, "C1");
  assert.deepEqual(parseActionPlan(content), actions.actions);
  assert.equal(parseAcceptancePlan(content, ctx).objective, ctx.prompt);
  assert.throws(() => parseActionPlan(JSON.stringify(plan) + JSON.stringify({ actions: [{ ...actions.actions[0], dependsOn: ["missing"] }] })));
});

test("action network runs independent observations together and gives a join both actual outputs", async () => {
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const started = [];
  const nodes = new Map();
  const ctx = context({ state: { executeAction: async (_fingerprint, script) => {
    const id = script.split("\n").at(-1);
    started.push(id);
    if (id !== "join") {
      if (started.length === 2) release();
      await gate;
    } else {
      const encoded = script.split("\n")[0].slice('REVERSELAB_INPUTS = __import__("json").loads('.length, -1);
      const inputs = JSON.parse(JSON.parse(encoded));
      assert.equal(inputs.a.stdout, "observed-a");
      assert.equal(inputs.b.stdout, "observed-b");
    }
    return { success: true, stdout: `observed-${id}`, stderr: "" };
  } } });
  const actions = ["a", "b", "join"].map(id => ({ id, title: id, dependsOn: id === "join" ? ["a", "b"] : [], script: id }));
  const result = await executeActionPlan(actions, ctx, { onStepNode: node => nodes.set(node.id, node) });
  assert.equal(result.success, true);
  assert.deepEqual(started, ["a", "b", "join"]);
  assert.deepEqual(nodes.get("test:1:action:join").parentIds, ["test:1:action:a", "test:1:action:b"]);
  assert.equal(ctx.state.actionExecutions.length, 3);
});

test("plans beyond six actions start every independent observation before joining", async () => {
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  let ready;
  const allStarted = new Promise(resolve => { ready = resolve; });
  const ids = Array.from({ length: 16 }, (_, index) => `observe-${index}`);
  const started = [];
  let joined = false;
  const ctx = context({ state: { executeAction: async (_fingerprint, script) => {
    const id = script.split("\n").at(-1);
    started.push(id);
    if (id === "join") {
      joined = true;
      const encoded = script.split("\n")[0].slice('REVERSELAB_INPUTS = __import__("json").loads('.length, -1);
      const inputs = JSON.parse(JSON.parse(encoded));
      assert.deepEqual(Object.keys(inputs), ids);
      assert.ok(ids.every(parent => inputs[parent].stdout === `observed:${parent}`));
    } else {
      if (started.length === ids.length) ready();
      await gate;
    }
    return { success: true, stdout: `observed:${id}`, stderr: "", executionTimeMs: 1 };
  } } });
  const actions = parseActionPlan(JSON.stringify({ actions: [...ids, "join"].map(id => ({ id, title: id, dependsOn: id === "join" ? ids : [], script: id })) }));
  const running = executeActionPlan(actions, ctx, {});
  let timeout;
  try {
    await Promise.race([allStarted, new Promise((_, reject) => { timeout = setTimeout(() => reject(new Error("Independent actions were queued behind a fixed limit")), 2000); })]);
    assert.deepEqual(new Set(started), new Set(ids));
    assert.equal(joined, false);
  } finally { clearTimeout(timeout); release(); await running; }
  assert.equal((await running).success, true);
  assert.equal(joined, true);
  assert.equal(ctx.state.actionExecutions.length, 17);
});

test("failed action skips dependent work while unrelated evidence is retained", async () => {
  const calls = [];
  const ctx = context({ state: { executeAction: async (_id, script) => {
    const id = script.split("\n").at(-1); calls.push(id);
    return { success: id !== "broken", stdout: id === "broken" ? "" : "actual evidence", stderr: id === "broken" ? "missing dependency" : "" };
  } } });
  const result = await executeActionPlan([
    { id: "broken", title: "broken", dependsOn: [], script: "broken" },
    { id: "other", title: "other", dependsOn: [], script: "other" },
    { id: "dependent", title: "dependent", dependsOn: ["broken"], script: "dependent" },
  ], ctx, {});
  assert.equal(result.success, false);
  assert.deepEqual(calls.sort(), ["broken", "other"]);
  assert.match(result.stdout, /actual evidence/);
  assert.equal(ctx.state.actionExecutions.find(action => action.id === "dependent").status, "cancelled");
});

test("a goal adjustment stops queued actions and preserves completed evidence", async () => {
  let yielding = false;
  const calls = [];
  const ctx = context({ state: { executeAction: async (_id, script) => {
    calls.push(script); yielding = true;
    return { success: true, stdout: "first observation", stderr: "" };
  } } });
  const result = await executeActionPlan([
    { id: "first", title: "first", dependsOn: [], script: "first" },
    { id: "later", title: "later", dependsOn: ["first"], script: "later" },
  ], ctx, { shouldYield: () => yielding });
  assert.equal(calls.length, 1);
  assert.equal(result.success, false);
  assert.match(result.stdout, /first observation/);
});

test("both passes real action evidence across tracks and records reciprocal graph dependencies", async () => {
  const oldExec = nativeBridge.execPython;
  let blueObserved, redObserved;
  const blueGate = new Promise(resolve => { blueObserved = resolve; });
  const redGate = new Promise(resolve => { redObserved = resolve; });
  const received = {};
  const graph = new Map();
  try {
    nativeBridge.execPython = async script => {
      const id = script.split("\n").at(-1);
      if (id === "red-first") await blueGate;
      if (id === "blue-first") blueObserved();
      if (id === "red-check") redObserved();
      if (id === "blue-wait") await redGate;
      const encoded = script.split("\n")[1].slice('REVERSELAB_PEER_EVIDENCE = __import__("json").loads('.length, -1);
      received[id] = JSON.parse(JSON.parse(encoded));
      return { success: true, stdout: `actual-${id}`, stderr: "" };
    };
    await runBothTracks("fixture.bin", "cross-check", {}, { onStepNode: node => graph.set(node.id, node) }, undefined,
      async (track, _budget, callbacks, state, signal) => {
        const names = track === "red" ? ["red-first", "red-check"] : ["blue-first", "blue-wait", "blue-check"];
        const ctx = context({ sessionId: track, track, signal, state });
        const actions = names.map((id, index) => ({ id, title: id, script: id, dependsOn: index ? [names[index - 1]] : [] }));
        await executeActionPlan(actions, ctx, callbacks);
        ctx.runProgress = { status: "blocked", reason: "Requires independent verification", tokensUsed: 0, attempts: 1, elapsedMs: 1 };
        return ctx;
      }, "cross-goal");
    assert.ok(received["red-check"].some(message => message.from === "blue" && message.payload.content.includes("actual-blue-first")));
    assert.ok(received["blue-check"].some(message => message.from === "red"));
    assert.ok(graph.get("red:red:1:action:red-check").parentIds.some(id => id.startsWith("blue:")));
    assert.ok(graph.get("blue:blue:1:action:blue-check").parentIds.some(id => id.startsWith("red:")));
    assert.equal(graph.get("branch:join").status, "failed");
  } finally { nativeBridge.execPython = oldExec; }
});

test("an adjustment yields at a stage boundary without verifying the stale objective", async () => {
  let pending = false;
  const pipeline = new HarnessPipeline([
    stage("observe", async ctx => { ctx.budget.tokensUsed = 25; pending = true; }),
    stage("forensics-deliverables", async () => assert.fail("executed stale plan")),
  ]);
  const result = await pipeline.run("fixture.bin", "old objective", [], { shouldYield: () => pending }, undefined, "steer", "red");
  assert.equal(result.state.yieldedForAdjustment, true);
  assert.equal(result.runProgress.status, "running");
  assert.equal(result.runProgress.tokensUsed, 25);
  assert.notEqual(result.state.routeVerified, true);
});

test("both yields both branches before publishing an old merged success", async () => {
  let pending = false;
  const finals = [];
  const pipeline = new HarnessPipeline([
    stage("observe", async () => { pending = true; }),
    stage("forensics-deliverables", async () => assert.fail("executed old branch plan")),
  ]);
  const result = await pipeline.run("fixture.bin", "old objective", [], { shouldYield: () => pending, onDeliverables: value => finals.push(value) }, undefined, "steer-both", "both");
  assert.equal(result.runProgress.status, "running");
  assert.equal(result.state.routeVerified, false);
  assert.equal(finals.length, 0);
});

test("track selection includes shared documents and follows actual pair paths", () => {
  assert.deepEqual(selectKbTechniques(catalog, "blue", "hook").map((entry) => entry.track).sort(), ["blue", "both"]);
  assert.deepEqual(selectKbTechniques(catalog, "red", "hook").map((entry) => entry.track).sort(), ["both", "red"]);
  assert.equal(selectKbTechniques(catalog, "both", "hook").length, 3);
  assert.equal(selectKbTechniques(catalog, "blue", "unrelated").length, 0);
});

test("a missing target stops before model planning or tool execution", async () => {
  const original = nativeBridge.triage;
  try {
    nativeBridge.triage = async () => { throw new Error("Target does not exist"); };
    const pipeline = new HarnessPipeline([new TargetDiscoveryStage(), stage("llm-stream", async () => assert.fail("planned an unobserved target"))]);
    const result = await pipeline.run("missing.exe", "inspect", [], {}, undefined, "test", "blue");
    assert.equal(result.runProgress.status, "blocked");
    assert.match(result.runProgress.reason, /does not exist/);
  } finally { nativeBridge.triage = original; }
});

test("static summaries preserve unknown architecture and entropy", async () => {
  const ctx = context({ triage: { fileType: "Generic Binary", sha256: "a".repeat(64) } });
  await new StaticTriageStage().execute(ctx, {});
  const diagnostic = ctx.diagnostics["static-triage"];
  assert.doesNotMatch(diagnostic.summary, /x86|Unpacked/);
  assert.equal(diagnostic.metrics.find(item => item.label === "Architecture").value, "未识别");
  assert.equal(diagnostic.metrics.find(item => item.label === "Max Entropy").value, "未观测");
});

test("acceptance checks bind to the immutable goal and reject duplicate IDs", () => {
  const ctx = context();
  const plan = parseAcceptancePlan('```goal-plan\n{"target":"other","checks":[{"id":"C1","criterion":"Find hook","expected":"observed API"}]}\n```', ctx);
  assert.equal(plan.target, ctx.target);
  assert.equal(plan.objective, ctx.prompt);
  assert.equal(parseAcceptancePlan('```goal-plan\n{"checks":[{"id":"C1","criterion":"x","expected":"y"},{"id":"C1","criterion":"x","expected":"y"}]}\n```', ctx), undefined);
});

test("valid plans tolerate JSON or omitted fences without relaxing their schema", () => {
  const ctx = context();
  const json = JSON.stringify({ title: "Inspect text encoding", checks: [{ id: "C1", criterion: "Read actual bytes", expected: "UTF-8 data" }] });
  for (const content of [json + '\n\n```python\nread()\n```', '```json\n' + json + '\n```']) {
    assert.equal(parseAcceptancePlan(content, ctx).objective, ctx.prompt);
    assert.equal(ctx.state.suggestedTitle, "Inspect text encoding");
  }
  assert.equal(parseAcceptancePlan('{"checks":[]}', ctx), undefined);
  assert.equal(parseAcceptancePlan('null', ctx), undefined);
});

test("acceptance plans retain every criterion beyond eight checks", () => {
  const checks = Array.from({ length: 32 }, (_, index) => ({ id: `C${index + 1}`, criterion: `Inspect record ${index}`, expected: `Observed record ${index}` }));
  assert.deepEqual(parseAcceptancePlan(JSON.stringify({ checks }), context()).checks, checks);
});

const modelSnapshot = { provider: { id: "fixture", name: "Fixture", baseUrl: "https://model.example.test/v1", apiKey: "" }, model: "fixture" };
const modelRequest = (input, init) => input instanceof Request ? input : new Request(input, init);

test("native bridge omits implicit execution deadlines and preserves larger explicit budgets", async (t) => {
  const requests = [];
  t.mock.method(globalThis, "fetch", async (_, init) => {
    requests.push(JSON.parse(init.body));
    return Response.json({ success: true, stdout: "observed", stderr: "", fileType: "Generic Binary" });
  });
  for (const timeoutMs of [undefined, Infinity, 120000, 0.5]) {
    await nativeBridge.execPython("print('observed')", { timeoutMs });
    await nativeBridge.triage("fixture.txt", { timeoutMs });
  }
  assert.deepEqual(requests.map(request => request.timeoutMs), [undefined, undefined, undefined, undefined, 120000, 120000, 1, 1]);
  for (const timeoutMs of [0, -1]) {
    await assert.rejects(nativeBridge.execPython("print('too late')", { timeoutMs }), { name: "TimeoutError" });
    await assert.rejects(nativeBridge.triage("fixture.txt", { timeoutMs }), { name: "TimeoutError" });
  }
  assert.equal(requests.length, 8);
});

test("native cancellation is reasserted after execution registration", async (t) => {
  const previous = Object.getOwnPropertyDescriptor(globalThis, "window");
  const controller = new AbortController();
  let acknowledge, finish;
  const cancellations = [];
  Object.defineProperty(globalThis, "window", { configurable: true, value: { __TAURI_INTERNALS__: {
    transformCallback: () => 1, unregisterCallback() {},
    invoke(command, args) {
      if (command === "cancel_python_execution") { cancellations.push(args.executionId); return Promise.resolve(false); }
      assert.equal(command, "run_python_code");
      assert.equal(args.timeoutMs, undefined);
      acknowledge = () => args.onStarted.onmessage({ kind: "started" });
      return new Promise(resolve => { finish = resolve; });
    },
  } } });
  try {
    const running = nativeBridge.execPython("print('observed')", { executionId: "cancel-registration-fixture", signal: controller.signal });
    const rejected = assert.rejects(running, { name: "AbortError" });
    while (!acknowledge) await new Promise(resolve => setImmediate(resolve));
    controller.abort(); acknowledge();
    finish({ success: false, stdout: "", stderr: "cancelled" });
    await rejected;
    assert.deepEqual(cancellations, ["cancel-registration-fixture", "cancel-registration-fixture"]);
  } finally {
    if (previous) Object.defineProperty(globalThis, "window", previous); else delete globalThis.window;
  }
});

test("both shared actions inherit only the remaining explicit Goal duration", async (t) => {
  const timeouts = [];
  let now = 0;
  t.mock.method(performance, "now", () => now);
  t.mock.method(nativeBridge, "execPython", async (_, options) => { timeouts.push(options.timeoutMs); return { success: true, stdout: "observed", stderr: "" }; });
  for (const budget of [{}, { maxDurationMs: 120000 }]) {
    now = 0;
    await runBothTracks("fixture.txt", "inspect observations", budget, {}, undefined, async (track, branchBudget, _, state) => {
      now = 7500;
      await state.executeAction(track, "print('observed')");
      return context({ track, budget: { ...branchBudget, tokensUsed: 0, attempts: 1 }, state: {}, runProgress: { status: "blocked", reason: "Fixture completed" } });
    }, "execution-budget-fixture");
  }
  assert.deepEqual(timeouts, [undefined, undefined, 112500, 112500]);
});

test("completion requests omit implicit output limits and timers", async (t) => {
  const timers = [];
  t.mock.method(globalThis, "setTimeout", (...args) => { timers.push(args); return 0; });
  const responseText = "observed ".repeat(5000);
  t.mock.method(globalThis, "fetch", async (input, init) => {
    const request = modelRequest(input, init);
    const body = await request.json();
    assert.equal(Object.hasOwn(body, "max_tokens"), false);
    assert.equal(request.signal.aborted, false);
    return Response.json({ choices: [{ message: { content: responseText } }], usage: { total_tokens: 15000 } });
  });
  for (const options of [{}, { maxTokens: Infinity, timeoutMs: Infinity }]) {
    const result = await llmService.complete([{ role: "user", content: "inspect" }], { ...modelSnapshot, ...options });
    assert.equal(result.content, responseText);
    assert.equal(result.usage.totalTokens, 15000);
  }
  assert.equal(timers.length, 0);
});

test("completion requests honor explicit budgets without timer overflow", async (t) => {
  let now = 0;
  const timers = [];
  const cleared = [];
  t.mock.method(performance, "now", () => now);
  t.mock.method(globalThis, "setTimeout", (callback, delay) => {
    const timer = { callback, delay };
    timers.push(timer);
    return timer;
  });
  t.mock.method(globalThis, "clearTimeout", timer => cleared.push(timer));
  let ready;
  const started = new Promise(resolve => { ready = resolve; });
  let requestSignal;
  t.mock.method(globalThis, "fetch", async (input, init) => {
    const request = modelRequest(input, init);
    assert.equal((await request.json()).max_tokens, 12000);
    requestSignal = request.signal;
    ready();
    return new Promise((_, reject) => request.signal.addEventListener("abort", () => reject(request.signal.reason), { once: true }));
  });
  const timeoutMs = 2147483647 + 60000;
  const running = llmService.complete([{ role: "user", content: "inspect" }], { ...modelSnapshot, maxTokens: 12000, timeoutMs });
  const rejected = assert.rejects(running, { name: "TimeoutError" });
  await started;
  assert.equal(timers[0].delay, 2147483647);
  now = 2147483647;
  timers[0].callback();
  assert.equal(requestSignal.aborted, false);
  assert.equal(timers[1].delay, 60000);
  now = timeoutMs;
  timers[1].callback();
  await rejected;
  assert.ok(cleared.includes(timers[1]));
});

test("unbounded completion remains manually cancellable", async (t) => {
  const controller = new AbortController();
  let ready;
  const started = new Promise(resolve => { ready = resolve; });
  t.mock.method(globalThis, "fetch", async (input, init) => {
    const request = modelRequest(input, init);
    ready();
    return new Promise((_, reject) => request.signal.addEventListener("abort", () => reject(request.signal.reason), { once: true }));
  });
  const running = llmService.complete([{ role: "user", content: "inspect" }], { ...modelSnapshot, signal: controller.signal });
  const rejected = assert.rejects(running, { name: "AbortError" });
  await started;
  controller.abort();
  await rejected;
});

test("planning streams send only the user's token budget and preserve long output", async (t) => {
  const text = "observed ".repeat(5000);
  for (const maxTokens of [Infinity, 50000]) {
    const ctx = context({ state: { modelSnapshot } });
    ctx.budget.maxTokens = maxTokens;
    ctx.budget.tokensUsed = 50;
    const expected = Number.isFinite(maxTokens) ? maxTokens - 50 - estimateMessageTokens(buildAnalysisMessages(ctx)) : undefined;
    t.mock.method(globalThis, "fetch", async (input, init) => {
      const body = await modelRequest(input, init).json();
      assert.equal(body.max_tokens, expected);
      assert.equal(Object.hasOwn(body, "max_tokens"), Number.isFinite(maxTokens));
      const content = JSON.stringify({ choices: [{ delta: { content: text } }] });
      const usage = JSON.stringify({ usage: { total_tokens: 15000 } });
      return new Response(`data: ${content}\n\ndata: ${usage}\n\ndata: [DONE]\n\n`);
    });
    await new LlmStreamStage().execute(ctx, {});
    assert.equal(ctx.state.fullContent, text);
    assert.equal(ctx.budget.tokensUsed, 15050);
    assert.equal(ctx.budget.usageEstimated, false);
  }
});

test("independent verification uses remaining user budgets with no implicit limits", async (t) => {
  for (const bounded of [false, true]) {
    const ctx = context({ state: { modelSnapshot } });
    ctx.state.acceptancePlan = { target: ctx.target, objective: ctx.prompt, checks: [{ id: "C1", criterion: "read", expected: "observation" }] };
    ctx.budget.maxTokens = bounded ? 50000 : Infinity;
    ctx.budget.monotonicDeadline = bounded ? performance.now() + 120000 : Infinity;
    ctx.budget.tokensUsed = 50;
    t.mock.method(llmService, "complete", async (messages, options) => {
      assert.equal(options.maxTokens, bounded ? 50000 - 50 - estimateMessageTokens(messages) : undefined);
      if (bounded) assert.ok(options.timeoutMs > 110000 && options.timeoutMs <= 120000);
      else assert.equal(options.timeoutMs, undefined);
      return { content: JSON.stringify({ status: "verified", checks: [{ id: "C1", passed: true, evidenceRef: "execution.stdout", evidenceQuote: "observation" }] }), usage: { totalTokens: 100 } };
    });
    const result = { success: true, stdout: "observation", stderr: "" };
    assert.equal((await verifyGoalWithModel(ctx, result, "read_target()", verifyTargetEvidence(ctx, result), {})).goalVerified, true);
    assert.equal(ctx.budget.tokensUsed, 150);
  }
});

test("no additional KB matches still allows repairing a failed observation", async () => {
  const original = nativeBridge.listKb;
  try {
    nativeBridge.listKb = async () => [];
    let attempts = 0;
    const pipeline = new HarnessPipeline([new KbRoutingStage(), stage("forensics-deliverables", async ctx => {
      attempts++;
      ctx.state.routeBlocked = attempts === 1;
      ctx.state.routeVerified = attempts === 2;
      ctx.state.blockedReason = "Repair the malformed plan";
    })]);
    const result = await pipeline.run("fixture.txt", "count characters", [], {}, undefined, "kb-fallback", "red");
    assert.equal(attempts, 2);
    assert.equal(result.runProgress.status, "completed");
    assert.equal(result.diagnostics["kb-routing"].status, "pass");
  } finally { nativeBridge.listKb = original; }
});

test("independent verifier requires actual quoted evidence and accounts for input plus output", async () => {
  const ctx = context();
  ctx.state.acceptancePlan = { target: ctx.target, objective: ctx.prompt, checks: [{ id: "C1", criterion: "API observed", expected: "hook" }] };
  const output = { success: true, stdout: "Observed API: hook", stderr: "" };
  const original = llmService.complete;
  try {
    llmService.complete = async () => ({ content: JSON.stringify({ status: "verified", reason: "API observed", checks: [{ id: "C1", passed: true, observed: "hook", evidenceRef: "execution.stdout", evidenceQuote: "Observed API: hook" }] }), usage: { totalTokens: 100 }, model: "fixture", durationMs: 1 });
    const verified = await verifyGoalWithModel(ctx, output, "read_target()", verifyTargetEvidence(ctx, output), {});
    assert.equal(verified.goalVerified, true);
    assert.equal(ctx.budget.tokensUsed, 100);
    llmService.complete = async () => ({ content: JSON.stringify({ status: "verified", checks: [{ id: "C1", passed: true, observed: "hook", evidenceRef: "invented", evidenceQuote: "not in stdout" }] }), usage: { totalTokens: 80 } });
    assert.equal((await verifyGoalWithModel(ctx, output, "read_target()", verified, {})).goalVerified, false);
    assert.equal(ctx.budget.tokensUsed, 180);
  } finally { llmService.complete = original; }
});

test("a blocked route triggers a distinct next route and leaves a checkpoint", async () => {
  const routes = [];
  const pipeline = new HarnessPipeline([
    stage("kb-routing", async (ctx) => { ctx.state.attemptedKbPaths = [...(ctx.state.attemptedKbPaths || []), `path-${ctx.budget.attempts}`]; routes.push(ctx.budget.attempts); }),
    stage("forensics-deliverables", async (ctx) => { ctx.state.routeBlocked = ctx.budget.attempts === 1; ctx.state.routeVerified = ctx.budget.attempts === 2; ctx.state.blockedReason = "missing evidence"; }),
  ]);
  const result = await pipeline.run("fixture.bin", "inspect", [], {}, undefined, "test", "red");
  assert.deepEqual(routes, [1, 2]);
  assert.equal(result.runProgress.status, "completed");
  assert.deepEqual(result.runProgress.checkpoint.visitedPaths, ["path-1", "path-2"]);
  assert.equal(result.track, "red");
});

test("repeated blockers stop without an infinite retry loop", async () => {
  const pipeline = new HarnessPipeline([stage("kb-routing", async () => {}), stage("forensics-deliverables", async (ctx) => { ctx.state.routeBlocked = true; ctx.state.blockedReason = "same error"; ctx.state.failureFingerprint = "same error"; })]);
  const result = await pipeline.run("fixture.bin", "inspect", [], {}, undefined, "test", "blue");
  assert.equal(result.budget.attempts, 2);
  assert.equal(result.runProgress.status, "blocked");
});

test("the same symptom on distinct routes does not abandon an untried route", async () => {
  const pipeline = new HarnessPipeline([
    stage("kb-routing", async (ctx) => { ctx.kbRouting = { matchedTechniques: [`route-${ctx.budget.attempts}.md`] }; }),
    stage("forensics-deliverables", async (ctx) => { ctx.state.routeBlocked = ctx.budget.attempts < 3; ctx.state.routeVerified = ctx.budget.attempts === 3; ctx.state.blockedReason = "same symptom"; ctx.state.failureFingerprint = "same symptom"; }),
  ]);
  const result = await pipeline.run("fixture.bin", "inspect", [], {}, undefined, "test", "blue");
  assert.equal(result.budget.attempts, 3);
  assert.equal(result.runProgress.status, "completed");
});

test("deadline aborts an in-flight operation and reports exhaustion", async () => {
  const pipeline = new HarnessPipeline([stage("wait", async (ctx) => new Promise((resolve) => ctx.signal.addEventListener("abort", resolve, { once: true })))]);
  const result = await pipeline.run("fixture.bin", "inspect", [], {}, undefined, "test", "blue", { maxTokens: 100, maxDurationMs: 20 });
  assert.equal(result.runProgress.status, "exhausted");
});

test("a deadline during knowledge pinning exhausts the goal even if the read ignores cancellation", async t => {
  let now = 100;
  t.mock.method(performance, "now", () => now);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const operations = [], events = [];
  let release;
  t.mock.method(nativeBridge, "extensions", (request, options) => {
    operations.push({ ...request, ...options });
    return new Promise(resolve => { release = resolve; });
  });
  let stages = 0;
  const pipeline = new HarnessPipeline([stage("kb-routing", async () => { stages++; })]);
  const running = pipeline.run("fixture", "read", [], { onHealthEvent: event => events.push(event) }, undefined, "before-pin", "blue", { maxDurationMs: 25 });
  assert.equal(operations[0].timeoutMs, 25);
  now += 25;
  t.mock.timers.tick(25);
  const result = await running;
  assert.equal(result.runProgress.status, "exhausted");
  assert.equal(result.runProgress.elapsedMs, 25);
  assert.equal(events.at(-1).code, "BUDGET_TIME");
  assert.equal(operations[0].signal.aborted, true);
  release({ pins: [] });
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(operations.map(entry => entry.operation), ["pin"]);
  assert.equal(stages, 0);
});

test("manual cancellation during catalog and graph setup starts no branches and stays cancelled", async t => {
  const controller = new AbortController();
  const requests = [];
  let resolveCatalog;
  t.mock.method(nativeBridge, "extensions", (request, { signal, timeoutMs }) => {
    requests.push({ operation: request.operation, signal, timeoutMs });
    if (request.operation === "catalog") return new Promise(resolve => { resolveCatalog = resolve; });
    return new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }));
  });
  const pipeline = new HarnessPipeline([stage("kb-routing", async () => assert.fail("Unexpected branch"))]);
  const events = [], steps = [];
  const running = pipeline.run("fixture", "read", [], { onHealthEvent: event => events.push(event), onStepNode: step => steps.push(step) },
    controller.signal, "stop-catalog", "both", {}, { knowledgePins: [] });
  assert.deepEqual(requests.map(request => request.operation), ["catalog", "graph"]);
  controller.abort();
  const result = await running;
  assert.equal(result.runProgress.status, "cancelled");
  assert.equal(events.at(-1).code, "USER_CANCELLED");
  assert.ok(requests.every(request => request.signal.aborted && request.timeoutMs === undefined));
  resolveCatalog({ documents: [] });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(result.state.knowledgeSnapshot, undefined);
  assert.deepEqual(steps, []);
});

test("both tracks share the original clock after preparation", async t => {
  let now = 100;
  t.mock.method(performance, "now", () => now);
  const timeouts = [];
  t.mock.method(nativeBridge, "extensions", async (request, options) => {
    timeouts.push(options.timeoutMs);
    if (request.operation === "pin") { now += 30; return { pins: [] }; }
    return request.operation === "catalog" ? { documents: [] } : {};
  });
  const deadlines = [];
  const pipeline = new HarnessPipeline([stage("kb-routing", async ctx => { deadlines.push(ctx.budget.monotonicDeadline); })]);
  const result = await pipeline.run("fixture", "read", [], {}, undefined, "shared-clock", "both", { maxDurationMs: 100 });
  assert.deepEqual(timeouts, [100, 70, 70]);
  assert.deepEqual(deadlines, [200, 200]);
  assert.equal(result.runProgress.elapsedMs, 30);
  assert.equal(result.runProgress.maxDurationMs, 100);
});

test("omitted limits remain unlimited and are not serialized as implicit quotas", async () => {
  const pipeline = new HarnessPipeline([stage("observe", async (ctx) => {
    assert.equal(ctx.budget.monotonicDeadline, Infinity);
    assert.equal(ctx.budget.maxTokens, Infinity);
    ctx.budget.tokensUsed = 100_000;
    await new Promise(resolve => setTimeout(resolve, 15));
    assert.equal(ctx.signal.aborted, false);
    ctx.state.routeVerified = true;
  })]);
  const result = await pipeline.run("fixture.bin", "inspect", [], {}, undefined, "unlimited", "blue");
  assert.equal(result.runProgress.status, "completed");
  const saved = JSON.parse(JSON.stringify(result.runProgress));
  assert.equal(saved.maxTokens, undefined);
  assert.equal(saved.maxDurationMs, undefined);
});

test("time-only and token-only limits do not add an unrelated default limit", async () => {
  const pipeline = new HarnessPipeline([stage("observe", async ctx => { ctx.budget.tokensUsed = 20; ctx.state.routeVerified = true; })]);
  const timed = await pipeline.run("fixture.bin", "inspect", [], {}, undefined, "time-only", "blue", { maxDurationMs: 5000 });
  assert.equal(timed.budget.maxTokens, Infinity);
  assert.equal(timed.runProgress.status, "completed");
  const capped = await pipeline.run("fixture.bin", "inspect", [], {}, undefined, "tokens-only", "blue", { maxTokens: 10 });
  assert.equal(capped.budget.monotonicDeadline, Infinity);
  assert.equal(capped.runProgress.status, "exhausted");
});

test("unlimited both keeps both branches unbounded and remains cancellable", async () => {
  const controller = new AbortController();
  const observed = [];
  const pipeline = new HarnessPipeline([stage("wait", async ctx => {
    observed.push([ctx.budget.maxTokens, ctx.budget.monotonicDeadline]);
    if (observed.length === 2) controller.abort();
    if (!ctx.signal.aborted) await new Promise(resolve => ctx.signal.addEventListener("abort", resolve, { once: true }));
  })]);
  const result = await pipeline.run("fixture.bin", "inspect", [], {}, controller.signal, "both-unlimited", "both");
  assert.deepEqual(observed, [[Infinity, Infinity], [Infinity, Infinity]]);
  assert.equal(result.runProgress.status, "cancelled");
});

test("missing KB files cause a different real document path to be read", async () => {
  const originalList = nativeBridge.listKb;
  const originalRead = nativeBridge.readKb;
  const paths = [];
  try {
    nativeBridge.listKb = async () => Array.from({ length: 5 }, (_, index) => item("blue", `hook-${index}`));
    nativeBridge.readKb = async (document) => { paths.push(document); return document.endsWith("4.md") ? "real content" : null; };
    const ctx = context({ prompt: "hook" });
    await new KbRoutingStage().execute(ctx, {});
    assert.equal(paths.length, 5);
    assert.deepEqual(ctx.kbRouting.matchedTechniques, ["kb/pe-reverse/hook-4.md"]);
  } finally { nativeBridge.listKb = originalList; nativeBridge.readKb = originalRead; }
});

test("both isolates policies and reuses identical real execution evidence", async () => {
  const original = { triage: nativeBridge.triage, execPython: nativeBridge.execPython, saveReport: nativeBridge.saveReport };
  let executions = 0;
  const hash = "a".repeat(64);
  try {
    nativeBridge.triage = async () => ({ board: "pe-reverse", fileType: "fixture", targetPath: "fixture.bin", sha256: hash });
    nativeBridge.execPython = async () => { executions++; return { success: true, stdout: JSON.stringify({ target: "fixture.bin", sha256: hash }), stderr: "" }; };
    nativeBridge.saveReport = async () => ({ status: "saved", report_path: "reports/fixture.md" });
    const graph = new Map();
    const result = await new HarnessPipeline().run("fixture.bin", "calculate sha256", [], { onStepNode: step => graph.set(step.id, step) }, undefined, "test", "both", { maxTokens: 1000, maxDurationMs: 10000 });
    assert.equal(result.runProgress.status, "completed");
    assert.equal(result.state.branches.red.track, "red");
    assert.equal(result.state.branches.blue.track, "blue");
    assert.notEqual(result.state.branches.red.state, result.state.branches.blue.state);
    assert.equal(executions, 1);
    assert.equal(result.budget.tokensUsed, 0);
    assert.equal(graph.get("branch:join").parentIds.length, 2);
    assert.ok(graph.get("branch:join").parentIds.every(id => id.endsWith("forensics-deliverables") && graph.has(id)));
  } finally { Object.assign(nativeBridge, original); }
});

test("repeating a generated script does not execute it twice", async () => {
  const original = nativeBridge.execPython;
  const originalSave = nativeBridge.saveReport;
  let calls = 0;
  try {
    nativeBridge.execPython = async () => { calls++; return { success: false, stdout: "", stderr: "missing dependency" }; };
    nativeBridge.saveReport = async () => ({ status: "offline" });
    const ctx = context();
    ctx.state.fullContent = '```goal-plan\n{"checks":[{"id":"C1","criterion":"inspect","expected":"evidence"}]}\n```\n```python\nread_target()\n```';
    await new ForensicsDeliverablesStage().execute(ctx, {});
    await new ForensicsDeliverablesStage().execute(ctx, {});
    assert.equal(calls, 1);
    assert.equal(ctx.state.routeVerified, false);
    assert.match(ctx.state.blockedReason, /重复/);
    assert.equal(ctx.deliverables.savedArtifacts, undefined);
  } finally { nativeBridge.execPython = original; nativeBridge.saveReport = originalSave; }
});

test("adjusted runs save reports under their own revision without changing goal identity", async () => {
  const originalSave = nativeBridge.saveReport;
  let saved;
  try {
    nativeBridge.saveReport = async value => { saved = value; return { status: "saved", report_path: "reports/revision/analysis.md" }; };
    const ctx = context({ state: { reportNamespace: "test-revision-2", fullContent: "No script yet" } });
    await new ForensicsDeliverablesStage().execute(ctx, {});
    assert.equal(saved.goalId, "test-revision-2");
    assert.equal(ctx.sessionId, "test");
  } finally { nativeBridge.saveReport = originalSave; }
});

test("concurrent goals on one pipeline keep targets, tracks, budgets and provider snapshots isolated", async () => {
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  const priorModel = llmService.getModel();
  const seen = [];
  try {
    llmService.setModel("first-model");
    const pipeline = new HarnessPipeline([stage("capture", async (ctx) => {
      if (ctx.track === "red") await gate;
      seen.push({ track: ctx.track, target: ctx.target, model: ctx.state.modelSnapshot.model });
      ctx.state.routeVerified = true;
      ctx.budget.tokensUsed = ctx.track === "red" ? 9 : 3;
    })]);
    const red = pipeline.run("red.bin", "red goal", [], {}, undefined, "red-session", "red");
    llmService.setModel("second-model");
    const blue = await pipeline.run("blue.bin", "blue goal", [], {}, undefined, "blue-session", "blue");
    release();
    const redResult = await red;
    assert.equal(redResult.budget.tokensUsed, 9);
    assert.equal(blue.budget.tokensUsed, 3);
    assert.deepEqual(seen, [{ track: "blue", target: "blue.bin", model: "second-model" }, { track: "red", target: "red.bin", model: "first-model" }]);
  } finally { llmService.setModel(priorModel); release?.(); }
});

test("verifier respects remaining quota before submitting any request", async () => {
  const ctx = context();
  ctx.budget.maxTokens = 1;
  ctx.state.acceptancePlan = { target: ctx.target, objective: ctx.prompt, checks: [{ id: "C1", criterion: "inspect", expected: "evidence" }] };
  const result = { success: true, stdout: "evidence", stderr: "" };
  let calls = 0;
  const original = llmService.complete;
  try {
    llmService.complete = async () => { calls++; throw new Error("must not be called"); };
    await assert.rejects(verifyGoalWithModel(ctx, result, "read_target()", verifyTargetEvidence(ctx, result), {}), /额度/);
    assert.equal(calls, 0);
    assert.equal(ctx.state.tokenBudgetExhausted, true);
  } finally { llmService.complete = original; }
});

test("runtime health classifies a provider authentication failure without inventing readiness", async () => {
  const events = [];
  const pipeline = new HarnessPipeline([{ ...stage("llm-stream", async () => { throw Object.assign(new Error("LLM HTTP 401"), { status: 401 }); }), category: "llm" }]);
  const result = await pipeline.run("fixture.bin", "inspect", [], { onHealthEvent: (event) => events.push(event) }, undefined, "health-goal", "blue");
  assert.equal(result.runProgress.status, "blocked");
  assert(events.some((event) => event.goalId === "health-goal" && event.layer === "model" && event.code === "MODEL_AUTH" && event.status === "failed"));
  assert.equal(events.some((event) => event.layer === "kb" && event.status === "healthy"), false);
});

const mcpDefinition = (connectionId = "fixture") => ({ id: `${connectionId}/inspect`, name: "inspect", connectionId,
  inputSchema: { type: "object", properties: { target: { type: "string" } } }, schemaHash: "synthetic-schema" });
const mcpAction = (id = "inspect") => ({ id, title: "Inspect with MCP", kind: "mcp", dependsOn: [], connectionId: "fixture", tool: "fixture/inspect", arguments: { target: "fixture.bin" } });

test("MCP plans use discovered connection-qualified tools and coexist with Python", () => {
  const python = { id: "check", title: "Verify output", dependsOn: ["inspect"], script: "print(REVERSELAB_INPUTS)" };
  assert.deepEqual(parseActionPlan(JSON.stringify({ actions: [mcpAction(), python] })), [mcpAction(), python]);
  for (const invalid of [{ ...mcpAction(), tool: "inspect" }, { ...mcpAction(), arguments: [] }, { ...mcpAction(), script: "print(1)" }, { ...python, kind: "shell" }]) {
    assert.throws(() => parseActionPlan(JSON.stringify({ actions: [invalid] })));
  }
});

test("MCP execution records the real result and passes it to dependent Python", async () => {
  const original = nativeBridge.mcp;
  const requests = [], events = [], nodes = [];
  let pythonScript;
  try {
    nativeBridge.mcp = async (request, options) => {
      requests.push({ request, options });
      return { ok: true, invocationId: "observed-invocation", outcome: "completed", catalog: { schemaHash: "synthetic-schema" },
        result: { content: [{ type: "text", text: "observed bytes" }], structuredContent: { measured: 17 } } };
    };
    const ctx = context({ state: { mcpTools: [mcpDefinition()], executeAction: async (_key, script) => {
      pythonScript = script; return { success: true, stdout: "verified observation", stderr: "" };
    } } });
    const output = await executeActionPlan([mcpAction(), { id: "verify", title: "Verify", dependsOn: ["inspect"], script: "print(REVERSELAB_INPUTS)" }], ctx, { onToolCall: event => events.push(event), onStepNode: node => nodes.push(node) });
    assert.equal(output.success, true);
    const observations = nodes.filter(node => node.agentId === "fixture/inspect");
    assert(observations.some(node => node.status === "pending"));
    assert(observations.every(node => node.toolSession.connectionId === "fixture" && node.toolSession.target === ctx.target));
    assert(nodes.filter(node => node.agentId === "python").every(node => node.toolSession === undefined));
    assert.equal(requests[0].request.expectedSchemaHash, "synthetic-schema");
    assert.equal(requests[0].request.tool, "fixture/inspect");
    assert(requests[0].options.signal instanceof AbortSignal);
    assert.equal(ctx.state.executionEvidence["actions.inspect.mcp"].result.structuredContent.measured, 17);
    assert.equal(ctx.state.mcpObservations[0].invocationId, "observed-invocation");
    assert.match(pythonScript, /observed bytes/);
    assert(events.some(event => event.tool === "fixture/inspect" && event.status === "done"));
    assert.equal(JSON.parse(output.stdout).actions[0].output.mcp.result.structuredContent.measured, 17);
  } finally { nativeBridge.mcp = original; }
});

test("unknown MCP outcome prevents replay even after changed peer evidence and schema", async () => {
  const original = nativeBridge.mcp;
  let calls = 0;
  try {
    nativeBridge.mcp = async () => { calls++; return { ok: false, error: { code: "connection-lost", message: "response lost", outcome: "unknown" } }; };
    const ctx = context({ state: { mcpTools: [mcpDefinition()] } });
    const first = await executeActionPlan([mcpAction()], ctx, {});
    assert.equal(first.success, false);
    assert.equal(ctx.state.mcpObservations[0].outcome, "unknown");
    assert.equal(ctx.state.unknownMcpInvocations.length, 1);
    ctx.state.mcpTools[0].schemaHash = "changed-schema";
    ctx.state.readPeerEvidence = () => ({ messages: [{ from: "red", type: "evidence", payload: { content: "changed evidence" } }], parentIds: [] });
    const second = await executeActionPlan([mcpAction("different_id")], ctx, {});
    assert.equal(second.success, false);
    assert.match(second.stderr, /结果未知/);
    assert.equal(calls, 1);
  } finally { nativeBridge.mcp = original; }
});

test("MCP timeout and abort transport exceptions remain unknown, while missing tools never dispatch", async () => {
  const original = nativeBridge.mcp;
  let calls = 0;
  try {
    nativeBridge.mcp = async () => { calls++; throw new DOMException("Aborted", "AbortError"); };
    const missing = await executeActionPlan([mcpAction()], context(), {});
    assert.equal(missing.success, false);
    assert.equal(calls, 0);
    const ctx = context({ state: { mcpTools: [mcpDefinition()] } });
    assert.equal((await executeActionPlan([mcpAction()], ctx, {})).success, false);
    assert.equal(ctx.state.mcpObservations[0].outcome, "unknown");
    assert.equal(calls, 1);
  } finally { nativeBridge.mcp = original; }
});

test("concurrent branches share the same in-flight MCP invocation", async () => {
  const original = nativeBridge.mcp;
  let calls = 0, release;
  const wait = new Promise(resolve => { release = resolve; });
  try {
    nativeBridge.mcp = async () => { calls++; await wait; return { ok: true, outcome: "completed", result: { content: [] } }; };
    const shared = { mcpTools: [mcpDefinition()], mcpInFlight: new Map(), unknownMcpInvocations: [] };
    const red = executeActionPlan([mcpAction()], context({ track: "red", state: { ...shared } }), {});
    const blue = executeActionPlan([mcpAction()], context({ track: "blue", state: { ...shared } }), {});
    await new Promise(resolve => setTimeout(resolve, 30));
    assert.equal(calls, 1);
    release();
    assert((await Promise.all([red, blue])).every(output => output.success));
  } finally { release(); nativeBridge.mcp = original; }
});

test("MCP catalog refresh exposes schemas without launching unconfigured servers", async () => {
  const original = nativeBridge.mcp;
  const requests = [];
  try {
    nativeBridge.mcp = async request => { requests.push(request); return { ok: true, connections: [
      { id: "fixture", enabled: true, tools: [mcpDefinition()], schemaHash: "schema-1" },
      { id: "other", enabled: true, tools: [mcpDefinition("other")], schemaHash: "schema-2" },
      { id: "disabled", enabled: false, tools: [mcpDefinition("disabled")], schemaHash: "schema-3" },
    ] }; };
    const ctx = context({ kbRouting: { matchedTechniques: ["fixture.pack/doc"] }, state: { knowledgePins: [{ id: "fixture.pack", digest: "retained" }], knowledgeGraph: { methods: [{ id: "fixture.pack/observe", document: "fixture.pack/doc" }], networks: [] } } });
    await refreshMcpTools(ctx);
    assert.deepEqual(requests, [{ operation: "list" }]);
    assert.deepEqual(ctx.state.mcpTools.map(tool => tool.id), ["fixture/inspect", "other/inspect"]);
    assert.equal(ctx.state.mcpTools[0].schemaHash, "schema-1");
    const prompt = buildAnalysisMessages(ctx).at(-1).content;
    assert.match(prompt, /fixture.pack\/observe/);
    assert.match(prompt, /inputSchema/);
    nativeBridge.mcp = async () => { throw new Error("MCP list unavailable"); };
    await refreshMcpTools(ctx);
    assert.equal(ctx.state.mcpTools.length, 0);
    assert.equal(ctx.state.mcpDiscoveryError, "MCP list unavailable");
    assert.match(buildAnalysisMessages(ctx)[0].content, /Python/);
  } finally { nativeBridge.mcp = original; }
});

test("knowledge catalogs and MCP replay guards remain in the Goal checkpoint", async () => {
  const original = nativeBridge.extensions;
  const requests = [];
  const pins = [{ installationId: "fixture", id: "fixture.pack", version: "1.0.0", digest: "pinned-digest", source: "fixture-source" }];
  try {
    nativeBridge.extensions = async request => {
      requests.push(request);
      if (request.operation === "pin") return { pins };
      if (request.operation === "catalog") return { documents: [{ ...item("blue", "fixture"), packVersion: "1.0.0" }] };
      return { methods: [{ id: "fixture.pack/observe" }], networks: [] };
    };
    const pipeline = new HarnessPipeline([{ ...stage("kb-routing", async ctx => {
      assert.equal(ctx.state.kbCatalog[0].packVersion, "1.0.0");
      assert.equal(ctx.state.knowledgeGraph.methods[0].id, "fixture.pack/observe");
      ctx.state.routeVerified = true;
    }), category: "kb" }]);
    const ctx = await pipeline.run("fixture.bin", "inspect", [], {}, undefined, "pin-fixture", "blue", {}, { unknownMcpInvocations: ["unknown-invocation"] });
    assert.deepEqual(requests.map(request => request.operation), ["pin", "catalog", "graph"]);
    assert.deepEqual(requests[1].pinned, pins);
    assert.deepEqual(ctx.runProgress.checkpoint.knowledgePins, pins);
    assert.deepEqual(ctx.runProgress.checkpoint.unknownMcpInvocations, ["unknown-invocation"]);
    requests.length = 0;
    await pipeline.run("fixture.bin", "inspect updated objective", [], {}, undefined, "pin-fixture", "blue", {}, { knowledgePins: pins });
    assert.deepEqual(requests.map(request => request.operation), ["catalog", "graph"]);
    assert.deepEqual(requests[0].pinned, pins);
  } finally { nativeBridge.extensions = original; }
});

test("planning uses matched track methods, adjacent relations and complete prerequisites without unrelated networks", () => {
  const method = (id, track = "blue") => ({ id, track, domain: "fixture", document: id + "/doc", requiresEvidence: [id + ".input"], when: { evidence: id + ".input", state: "observed" } });
  const graph = { methods: [method("entry"), method("matched"), method("neighbor"), method("dependency"), method("nested"), method("other"), method("red", "red")], documents: [], bindings: [{ method: "matched", tool: "fixture/inspect" }, { method: "other", tool: "unrelated/tool" }], networks: [
    { id: "fixture/network", nodes: ["entry", "matched", "neighbor", "dependency", "nested", "red"], entrypoints: ["entry"], relations: [
      { from: "matched", to: "neighbor", type: "enables" }, { from: "neighbor", to: "dependency", type: "depends_on" },
      { from: "dependency", to: "nested", type: "depends_on" }, { from: "red", to: "matched", type: "defends" },
    ] }, { id: "unrelated/network", nodes: ["other"], entrypoints: ["other"], relations: [] },
  ] };
  const ctx = context({ kbRouting: { matchedTechniques: ["matched/doc"] }, state: { knowledgeGraph: graph } });
  const selected = relevantKnowledgeGraph(ctx);
  assert.deepEqual(selected.methods.map(method => method.id), ["entry", "matched", "neighbor", "dependency", "nested"]);
  assert.deepEqual(selected.methods.find(method => method.id === "matched").when, { evidence: "matched.input", state: "observed" });
  assert.deepEqual(selected.networks.map(network => network.id), ["fixture/network"]);
  assert.deepEqual(selected.networks[0].entrypoints, ["entry"]);
  assert.deepEqual(selected.relatedMethods.map(method => method.id), ["red"]);
  assert.equal(selected.bindings.length, 1);
  assert.equal(graph.methods.length, 7);
});

test("both reopens a blocked branch for late evidence, forks and joins, then verifies the combined objective", { timeout: 5000 }, async () => {
  const savedBridge = { execPython: nativeBridge.execPython, triage: nativeBridge.triage, saveReport: nativeBridge.saveReport };
  const savedComplete = llmService.complete;
  let redSettled;
  const redGate = new Promise(resolve => { redSettled = resolve; });
  const executions = [], reports = [], graph = new Map(), assessments = [];
  try {
    nativeBridge.triage = async () => ({ targetPath: "fixture.bin", board: "general", fileType: "fixture", sha256: "a".repeat(64) });
    nativeBridge.saveReport = async report => { reports.push(report); return { status: "saved", report_path: `reports/${report.goalId}.md` }; };
    nativeBridge.execPython = async script => {
      const action = script.split("\n").at(-1);
      const decode = line => JSON.parse(JSON.parse(line.slice(line.indexOf(".loads(") + 7, -1)));
      const inputs = decode(script.split("\n")[0]);
      const peers = decode(script.split("\n")[1]);
      executions.push({ action, inputs, peers });
      if (action.startsWith("blue-")) await redGate;
      return { success: true, stdout: `observed ${action}`, stderr: "", executionTimeMs: 1 };
    };
    llmService.complete = async messages => {
      const payload = JSON.parse(messages[1].content);
      assessments.push(payload);
      const passed = !Object.hasOwn(payload.evidence, "actions.red_probe.stdout");
      return { content: JSON.stringify({ status: passed ? "verified" : "continue", reason: passed ? "matched observations" : "need peer correlation",
        checks: payload.plan.checks.map(check => {
          const prefix = payload.plan.scope === "goal" ? check.id.split(".")[0] + "." : "";
          const ref = Object.keys(payload.evidence).find(key => key.startsWith(prefix) && key.endsWith(".stdout"));
          return { id: check.id, passed, evidenceRef: ref, evidenceQuote: payload.evidence[ref] };
        }) }), usage: { totalTokens: 10 } };
    };
    const pipeline = new HarnessPipeline([new TargetDiscoveryStage(), stage("plan", async ctx => {
      const track = ctx.track;
      if (track === "blue") await redGate;
      const names = track === "red" && !ctx.state.cooperationRound ? ["red_probe"] : [`${track}_first`, `${track}_second`, `${track}_join`];
      const actions = names.map((id, index) => ({ id, title: id, dependsOn: index === 2 ? names.slice(0, 2) : [], script: id.replaceAll("_", "-") }));
      ctx.state.fullContent = JSON.stringify({ checks: [{ id: "C1", criterion: "correlate observations", expected: "matching evidence" }], actions });
    }), new ForensicsDeliverablesStage()]);
    const result = await pipeline.run("fixture.bin", "correlate request and defensive evidence", [], {
      onStepNode: node => graph.set(node.id, node),
      onHealthEvent: event => { if (event.branchId === "red" && event.layer === "goal" && event.status === "degraded") redSettled(); },
    }, undefined, "joint-fixture", "both");
    assert.equal(result.runProgress.status, "completed");
    assert.equal(result.budget.tokensUsed, 40);
    assert.equal(result.state.branches.red.state.cooperationRound, 1);
    assert.equal(result.state.branches.blue.state.cooperationRound, 0);
    assert.equal(executions.length, 7);
    assert.equal(executions.find(item => item.action === "red-probe").peers.length, 0);
    assert(executions.find(item => item.action === "blue-first").peers.some(message => message.from === "red"));
    assert(executions.find(item => item.action === "red-first").peers.some(message => message.from === "blue"));
    assert.deepEqual(Object.keys(executions.find(item => item.action === "red-join").inputs), ["red_first", "red_second"]);
    assert([...graph.values()].some(node => node.id.startsWith("red:") && node.id.includes(":exchange-1:") && node.parentIds.some(id => id.startsWith("blue:"))));
    assert([...graph.values()].some(node => node.id.startsWith("blue:") && node.parentIds?.some(id => id.startsWith("red:"))));
    assert.equal(new Set(reports.map(report => report.goalId)).size, 3);
    assert.equal(assessments.at(-1).plan.scope, "goal");
    assert.deepEqual(assessments.at(-1).plan.checks.map(check => check.id), ["red.C1", "blue.C1"]);
    assert.equal(result.state.branches.red.state.routeHistory.length, 1);
  } finally { redSettled(); Object.assign(nativeBridge, savedBridge); llmService.complete = savedComplete; }
});

test("unchanged peer observations settle without mutual waiting or repeated cooperation", async () => {
  const calls = { red: 0, blue: 0 };
  const result = await runBothTracks("fixture.bin", "inspect", {}, {}, undefined, async (track, _budget, _callbacks, state) => {
    calls[track]++;
    if (track === "blue") await new Promise(resolve => setImmediate(resolve));
    state.publishEvidence(`${track}-${calls[track]}`, `changed label ${calls[track]}`, { success: true, stdout: "unchanged observation", stderr: "", executionTimeMs: calls[track] });
    state.notifyPeer(`changed blocker ${calls[track]}`);
    return context({ track, state, runProgress: { status: "blocked", reason: "no new route" } });
  }, "settle-fixture");
  assert.equal(result.runProgress.status, "blocked");
  assert.deepEqual(calls, { red: 2, blue: 1 });
});

test("revision arriving with late evidence cancels cooperation and retains the incomplete objective", async () => {
  let yielding = false;
  const calls = [];
  const result = await runBothTracks("fixture.bin", "old objective", {}, { shouldYield: () => yielding }, undefined, async (track, _budget, _callbacks, state) => {
    calls.push(track);
    if (track === "blue") {
      await new Promise(resolve => setImmediate(resolve));
      state.publishEvidence("late", "observation", { success: true, stdout: "late observation", stderr: "" });
      yielding = true;
    }
    return context({ track, state, runProgress: { status: "blocked" } });
  }, "revision-fixture");
  assert.deepEqual(calls, ["red", "blue"]);
  assert.equal(result.runProgress.status, "running");
  assert.equal(result.state.routeVerified, false);
});

test("cooperation consumes the remaining shared budget and retains estimated prior usage", async () => {
  const allocations = [];
  const result = await runBothTracks("fixture.bin", "inspect", { maxTokens: 900 }, {}, undefined, async (track, budget, _callbacks, state) => {
    allocations.push([track, budget.maxTokens]);
    if (track === "blue") {
      await new Promise(resolve => setImmediate(resolve));
      state.publishEvidence("observed", "observation", { success: true, stdout: "new evidence", stderr: "" });
    }
    const ctx = context({ track, state, runProgress: { status: "blocked" } });
    ctx.budget.tokensUsed = state.cooperationRound ? 50 : 100;
    ctx.budget.usageEstimated = !state.cooperationRound;
    if (state.cooperationRound) assert.equal(state.refreshTokenBudget(), 400);
    return ctx;
  }, "cooperation-budget");
  assert.deepEqual(allocations, [["red", 300], ["blue", 300], ["red", 400]]);
  assert.equal(result.budget.tokensUsed, 250);
  assert.equal(result.budget.attempts, 3);
  assert.equal(result.state.branches.red.budget.tokensUsed, 150);
  assert.equal(result.state.branches.red.budget.usageEstimated, true);
});

test("action reuse includes the observed target content version", async () => {
  let calls = 0;
  const ctx = context({ triage: { sha256: "a".repeat(64) }, state: { executeAction: async () => { calls++; return { success: true, stdout: "observed", stderr: "" }; } } });
  const actions = [{ id: "read", title: "read", dependsOn: [], script: "read_target()" }];
  assert.equal((await executeActionPlan(actions, ctx, {})).success, true);
  assert.equal((await executeActionPlan(actions, ctx, {})).success, true);
  assert.equal(calls, 1);
  assert.equal(ctx.state.actionExecutions.at(-1).cacheReuse.executed, false);
  ctx.triage.sha256 = "b".repeat(64);
  assert.equal((await executeActionPlan(actions, ctx, {})).success, true);
  assert.equal(calls, 2);
  assert.equal(ctx.state.verificationProgram.actions.read.targetVersion, `sha256:${"b".repeat(64)}`);
});

test("combined verification rejects different observed target versions before a model call", async () => {
  const original = llmService.complete;
  try {
    llmService.complete = async () => assert.fail("different versions must not be combined");
    const branches = Object.fromEntries(["red", "blue"].map((track, index) => [track, context({ track, triage: { sha256: String(index).repeat(64) } })]));
    const result = await verifyBothGoal(branches, "fixture.bin", "inspect", {}, performance.now(), "versions", undefined, {});
    assert.equal(result.verification.goalVerified, false);
    assert.match(result.verification.reason, /目标内容版本不同/);
  } finally { llmService.complete = original; }
});

const { recoverModelRequest, canRetryModelRequest, ModelRetryYielded } = await load("engine/pipeline/modelRecovery.ts");
const { modelResponseError } = await load("services/network/networkService.ts");
function recoveryBrowser(t, online = true) {
  const events = new EventTarget();
  events.location = { href: "http://localhost/" };
  const network = { onLine: online };
  for (const [key, value] of [["window", events], ["navigator", network]]) {
    const descriptor = Object.getOwnPropertyDescriptor(globalThis, key);
    Object.defineProperty(globalThis, key, { configurable: true, value });
    t.after(() => { if (descriptor) Object.defineProperty(globalThis, key, descriptor); else delete globalThis[key]; });
  }
  return { network, disconnect() { network.onLine = false; events.dispatchEvent(new Event("offline")); }, reconnect() { queueMicrotask(() => { network.onLine = true; events.dispatchEvent(new Event("online")); }); } };
}
const recoveryNode = { id: "planning", title: "分析与计划", agentId: "llm-stream", parentId: "evidence" };

test("model recovery retries transient failures without a count cap and clears waiting health", async t => {
  const browser = recoveryBrowser(t), events = [], steps = [];
  const ctx = context(); ctx.budget.maxTokens = Infinity; ctx.budget.monotonicDeadline = Infinity;
  let calls = 0;
  const result = await recoverModelRequest(ctx, {
    onStepNode: step => { steps.push(step); if (step.detail.includes("秒后重试")) browser.reconnect(); },
    onHealthEvent: event => events.push(event),
  }, async () => { if (++calls <= 8) throw new HealthFault("NETWORK_FAILED", "Stream interrupted"); return "finished"; }, recoveryNode);
  assert.equal(result, "finished"); assert.equal(calls, 9);
  assert.ok(steps.every(step => step.id === "planning" && step.parentId === "evidence" && step.status === "running"));
  assert.equal(events.at(-1).status, "healthy");
  assert.equal(new Set(events.map(event => event.eventId)).size, events.length);
});

test("offline waits without dispatching requests and online resumes the same operation", async t => {
  const browser = recoveryBrowser(t, false), ctx = context();
  let calls = 0;
  const result = await recoverModelRequest(ctx, { onStepNode: step => {
    if (step.detail.includes("网络已断开")) { assert.equal(calls, 0); browser.reconnect(); }
  } }, async () => { calls++; return "resumed"; }, recoveryNode);
  assert.equal(result, "resumed"); assert.equal(calls, 1); assert.equal(ctx.budget.tokensUsed, 0);
});

test("stopping or revising while disconnected interrupts the retry wait", async t => {
  const browser = recoveryBrowser(t);
  for (const revise of [false, true]) {
    const controller = new AbortController(), ctx = context({ signal: controller.signal });
    let calls = 0, yieldNow = false;
    await assert.rejects(recoverModelRequest(ctx, {
      shouldYield: () => yieldNow,
      onStepNode: step => { if (step.detail.includes("秒后重试")) queueMicrotask(() => { if (revise) { yieldNow = true; browser.reconnect(); } else controller.abort(); }); },
    }, async () => { calls++; throw new TypeError("Failed to fetch"); }, recoveryNode), revise ? ModelRetryYielded : { name: "AbortError" });
    assert.equal(calls, 1);
  }
});

test("finite time and token budgets also apply while waiting for recovery", async t => {
  recoveryBrowser(t);
  for (const tokens of [false, true]) {
    const ctx = context();
    if (tokens) ctx.budget.tokensUsed = ctx.budget.maxTokens; else ctx.budget.monotonicDeadline = performance.now() + 15;
    await assert.rejects(recoverModelRequest(ctx, {}, async () => { throw new TypeError("Failed to fetch"); }, recoveryNode), error => error.code === (tokens ? "BUDGET_TOKENS" : "BUDGET_TIME"));
  }
});

test("authentication quota malformed requests and proxy configuration do not loop", () => {
  for (const status of [400, 401, 403, 404, 422]) assert.equal(canRetryModelRequest(Object.assign(new Error("HTTP failure"), { status })), false);
  assert.equal(canRetryModelRequest(Object.assign(new Error("insufficient_quota"), { status: 429 })), false);
  for (const code of ["PROXY_AUTH", "PROXY_CONFIG", "NETWORK_REDIRECT", "BUDGET_TIME", "BUDGET_TOKENS"]) assert.equal(canRetryModelRequest(new HealthFault(code, code)), false);
  for (const status of [408, 429, 500, 502, 503, 504]) assert.equal(canRetryModelRequest(Object.assign(new Error("HTTP failure"), { status })), true);
});

test("Retry-After survives HTTP error parsing and an online event cannot bypass it", async t => {
  const browser = recoveryBrowser(t), controller = new AbortController();
  const error = await modelResponseError(new Response("rate limited", { status: 429, headers: { "Retry-After": "60" } }));
  assert.equal(error.retryAfterMs, 60_000);
  const dated = await modelResponseError(new Response("busy", { status: 503, headers: { "Retry-After": new Date(Date.now() + 60_000).toUTCString() } }));
  assert.ok(dated.retryAfterMs > 58_000);
  let calls = 0;
  await assert.rejects(recoverModelRequest(context({ signal: controller.signal }), { onStepNode: step => {
    if (step.detail.includes("秒后重试")) { browser.reconnect(); setTimeout(() => controller.abort(), 20); }
  } }, async () => { calls++; throw error; }, recoveryNode), { name: "AbortError" });
  assert.equal(calls, 1);
});

test("truncated planning is replaced after reconnect and its usage remains accounted", async t => {
  const browser = recoveryBrowser(t), ctx = context({ state: { modelSnapshot } });
  const outputs = []; let requests = 0;
  t.mock.method(globalThis, "fetch", async () => {
    requests++;
    const text = requests === 1 ? "incomplete plan" : "complete plan";
    return new Response(`data: ${JSON.stringify({ choices: [{ delta: { content: text } }] })}\n\n${requests === 1 ? "" : "data: [DONE]\n\n"}`);
  });
  await new LlmStreamStage().execute(ctx, { onToken: text => outputs.push(text), onStepNode: step => { if (step.detail.includes("秒后重试")) browser.reconnect(); } });
  assert.equal(requests, 2); assert.equal(ctx.state.fullContent, "complete plan");
  assert.equal(outputs.at(-1), "complete plan");
  assert.ok(ctx.budget.tokensUsed > estimateMessageTokens(buildAnalysisMessages(ctx)) * 2);
  assert.equal(ctx.budget.usageEstimated, true); assert.notEqual(ctx.state.globalBlocker, true);
});

test("finish_reason permits a clean EOF while interrupted readers are cancelled", async t => {
  recoveryBrowser(t); const ctx = context({ state: { modelSnapshot } }); let cancelled = 0;
  t.mock.method(globalThis, "fetch", async () => new Response(new ReadableStream({ start(controller) {
    controller.enqueue(new TextEncoder().encode(`data: ${JSON.stringify({ choices: [{ delta: { content: "complete" }, finish_reason: "stop" }] })}\n\ndata: [DONE]`));
    controller.close();
  }, cancel() { cancelled++; } })));
  await new LlmStreamStage().execute(ctx, {});
  assert.equal(ctx.state.fullContent, "complete");
  t.mock.method(globalThis, "fetch", async () => new Response(new ReadableStream({ start(controller) {
    controller.enqueue(new TextEncoder().encode('data: {"choices":[{"delta":{"content":"complete"}}]}\n\ndata: [DONE]\n\n'));
  }, cancel() { cancelled++; } })));
  await new LlmStreamStage().execute(context({ state: { modelSnapshot } }), {});
  assert.equal(cancelled, 1);
});

test("verification reconnects without executing the successful tool again", async t => {
  const browser = recoveryBrowser(t); let executions = 0, verifications = 0;
  const events = [];
  t.mock.method(nativeBridge, "execPython", async () => { executions++; return { success: true, stdout: "observed fixture", stderr: "" }; });
  t.mock.method(nativeBridge, "saveReport", async () => ({ status: "saved" }));
  t.mock.method(llmService, "complete", async () => {
    if (++verifications === 1) throw new HealthFault("NETWORK_FAILED", "Network interrupted");
    return { content: JSON.stringify({ status: "verified", reason: "observed", checks: [{ id: "C1", passed: true, evidenceRef: "execution.stdout", evidenceQuote: "observed fixture" }] }), usage: { totalTokens: 20 } };
  });
  const pipeline = new HarnessPipeline([stage("prepare", async ctx => { ctx.state.fullContent = '```goal-plan\n' + JSON.stringify({ checks: [{ id: "C1", criterion: "observe", expected: "fixture" }] }) + '\n```\n```python\nread_fixture()\n```'; }), new ForensicsDeliverablesStage()]);
  const result = await pipeline.run("fixture.txt", "inspect fixture", [], { onHealthEvent: event => events.push(event), onStepNode: step => { if (step.detail?.includes("秒后重试")) browser.reconnect(); } }, undefined, "recover-verifier", "blue", {}, { knowledgeSnapshot: true, modelSnapshot });
  assert.equal(result.runProgress.status, "completed", result.runProgress.reason);
  assert.equal(executions, 1); assert.equal(verifications, 2);
  assert.equal(result.budget.usageEstimated, true);
  assert.ok(events.some(event => event.layer === "model" && event.status === "degraded"));
  assert.ok(events.some(event => event.layer === "model" && event.status === "healthy"));
});

test("a pending revision during planning recovery yields the same Goal without blocking it", async t => {
  const browser = recoveryBrowser(t); let revision = false, requests = 0;
  t.mock.method(globalThis, "fetch", async () => { requests++; throw new TypeError("Failed to fetch"); });
  const pipeline = new HarnessPipeline([new LlmStreamStage()]);
  const result = await pipeline.run("fixture.txt", "inspect", [], {
    shouldYield: () => revision, onStepNode: step => { if (step.detail?.includes("秒后重试")) { revision = true; browser.reconnect(); } },
  }, undefined, "revision-recovery", "blue", {}, { knowledgeSnapshot: true, modelSnapshot });
  assert.equal(result.runProgress.status, "running"); assert.equal(result.state.yieldedForAdjustment, true); assert.equal(requests, 1);
});

test("an offline event aborts a stalled stream and recovery resumes with a new complete response", async t => {
  const browser = recoveryBrowser(t), ctx = context({ state: { modelSnapshot } });
  let calls = 0, disconnected = false;
  t.mock.method(globalThis, "fetch", async input => {
    if (++calls > 1) return new Response('data: {"choices":[{"delta":{"content":"recovered"}}]}\n\ndata: [DONE]\n\n');
    return new Response(new ReadableStream({ start(controller) {
      controller.enqueue(new TextEncoder().encode('data: {"choices":[{"delta":{"content":"partial"}}]}\n\n'));
      input.signal.addEventListener("abort", () => { disconnected = true; controller.error(input.signal.reason); }, { once: true });
    } }));
  });
  await new LlmStreamStage().execute(ctx, { onToken: text => { if (text === "partial") browser.disconnect(); }, onStepNode: step => { if (step.detail.includes("秒后重试")) browser.reconnect(); } });
  assert.equal(disconnected, true); assert.equal(calls, 2); assert.equal(ctx.state.fullContent, "recovered");
});

test("a real dropped HTTP stream retries automatically after backoff", { timeout: 8000 }, async t => {
  const { createServer } = await import("node:http");
  t.mock.method(globalThis, "fetch", realFetch);
  let requests = 0;
  const server = createServer((request, response) => {
    request.resume();
    requests++;
    response.writeHead(200, { "Content-Type": "text/event-stream" });
    if (requests === 1) {
      response.write('data: {"choices":[{"delta":{"content":"discard this partial plan"}}]}\n\n');
      setTimeout(() => response.destroy(), 20);
    } else response.end('data: {"choices":[{"delta":{"content":"complete recovered plan"}}]}\n\ndata: [DONE]\n\n');
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const ctx = context({ state: { modelSnapshot: { ...modelSnapshot, provider: { ...modelSnapshot.provider, baseUrl: `http://127.0.0.1:${server.address().port}/v1` } } } });
  const waiting = [];
  await new LlmStreamStage().execute(ctx, { onStepNode: step => waiting.push(step.detail) });
  assert.equal(requests, 2); assert.equal(ctx.state.fullContent, "complete recovered plan");
  assert.ok(waiting.some(detail => detail.includes("2 秒后重试")));
});

test("empty and incomplete directory inventories stop before planning", async () => {
  const original = nativeBridge.triage;
  let nextStageCalls = 0;
  try {
    for (const limitsReached of [[], ["depth"]]) {
      nativeBridge.triage = async () => ({ isContainerDirectory: true, discoveredSamples: [], inventoryScan: { sampleCount: 0, limitsReached } });
      const pipeline = new HarnessPipeline([new TargetDiscoveryStage(), stage("plan", async () => { nextStageCalls++; })]);
      const result = await pipeline.run("fixture", "inspect", [], {}, undefined, "directory", "blue");
      assert.equal(result.runProgress.status, "blocked");
      assert.match(result.runProgress.reason, limitsReached.length ? /扫描未覆盖整个目录/ : /目录中未找到支持的样本/);
    }
    assert.equal(nextStageCalls, 0);
  } finally { nativeBridge.triage = original; }
});

test("saved evidence review only sends observed summaries to the explicitly selected fallback", async () => {
  const { reviewSavedEvidence } = await load("services/goals/evidenceReview.ts");
  const providers = [{ id: "a", name: "Primary" }, { id: "b", name: "Backup" }];
  const record = { diagnostics: { triage: { stageId: "blue:static-triage", stageName: "Static triage", status: "pass", summary: "PE header observed", metrics: [], evidence: { secret: "excluded" } } }, messages: [{ content: "private history" }] };
  const methods = ["complete", "getProviders", "getActiveProvider", "getModel", "getEvidenceFallbackProviderId"];
  const original = Object.fromEntries(methods.map(key => [key, llmService[key]]));
  const signal = new AbortController().signal;
  let fallback = "", status = 502, revoke = false;
  const requests = [];
  try {
    llmService.getActiveProvider = () => providers[0];
    llmService.getProviders = () => providers;
    llmService.getModel = id => id + "-model";
    llmService.getEvidenceFallbackProviderId = () => fallback;
    llmService.complete = async (messages, options) => {
      assert.doesNotMatch(JSON.stringify(messages), /private history|excluded/);
      assert.match(messages[1].content, /PE header observed/);
      requests.push(options.providerId);
      if (revoke) fallback = "";
      if (options.providerId === "a") throw Object.assign(new Error("provider failed"), { status });
      return { content: "Header present." };
    };
    await assert.rejects(reviewSavedEvidence(record, signal));
    assert.deepEqual(requests.splice(0), ["a"]);
    fallback = "b";
    assert.deepEqual(await reviewSavedEvidence(record, signal), { text: "Header present.", provider: "Backup", model: "b-model" });
    assert.deepEqual(requests.splice(0), ["a", "b"]);
    status = 401;
    await assert.rejects(reviewSavedEvidence(record, signal));
    assert.deepEqual(requests.splice(0), ["a"]);
    status = 502; revoke = true;
    await assert.rejects(reviewSavedEvidence(record, signal));
    assert.deepEqual(requests.splice(0), ["a"]);
    await assert.rejects(reviewSavedEvidence(record, AbortSignal.abort()));
    assert.deepEqual(requests, []);
  } finally { Object.assign(llmService, original); }
});

test("a live stage reports changing usage once and snapshots the last counters synchronously on stop", async t => {
  let tick;
  const handle = {};
  let cleared = false;
  t.mock.method(globalThis, "setInterval", callback => { tick = callback; return handle; });
  t.mock.method(globalThis, "clearInterval", value => { if (value === handle) cleared = true; });
  const controller = new AbortController();
  const reports = [];
  const pipeline = new HarnessPipeline([stage("text-review", async ctx => {
    ctx.budget.tokensUsed = 57;
    ctx.budget.usageEstimated = true;
    tick(); tick();
    assert.equal(reports.filter(p => p.status === "running" && p.tokensUsed === 57).length, 1);
    ctx.budget.tokensUsed = 75;
    controller.abort();
    assert.equal(reports.at(-1).status, "cancelled");
    assert.equal(reports.at(-1).tokensUsed, 75);
  })]);
  await pipeline.run("library.txt", "review desk counts", [], { onRunProgress: p => reports.push(p) }, controller.signal, "accounting-fixture", "blue");
  assert.equal(cleared, true);
});

test("planning fails over immediately to the configured execution backup provider on 502 without leaking primary credentials", async t => {
  recoveryBrowser(t);
  const primary = { id: "primary", name: "Primary", baseUrl: "https://primary.example.test/v1", apiKey: "primary-secret" };
  const backup = { id: "backup", name: "Backup", baseUrl: "https://backup.example.test/v1", apiKey: "backup-secret" };
  const calls = [], events = [];
  t.mock.method(globalThis, "fetch", async (input, init) => {
    const request = modelRequest(input, init);
    const body = await request.json();
    calls.push({ url: request.url, auth: request.headers.get("authorization"), model: body.model });
    if (request.url.startsWith(primary.baseUrl)) return new Response("Upstream unavailable", { status: 502 });
    return new Response(`data: ${JSON.stringify({ choices: [{ delta: { content: "backup plan" }, finish_reason: "stop" }] })}\n\ndata: [DONE]\n\n`);
  });
  const ctx = context({ state: { modelSnapshot: { provider: primary, model: "primary-model", fallback: { provider: backup, model: "backup-model" } } } });
  await new LlmStreamStage().execute(ctx, { onHealthEvent: event => events.push(event) });
  assert.equal(ctx.state.fullContent, "backup plan");
  assert.equal(ctx.llmTelemetry.provider, "Backup");
  assert.equal(ctx.llmTelemetry.model, "backup-model");
  assert.deepEqual(calls, [
    { url: "https://primary.example.test/v1/chat/completions", auth: "Bearer primary-secret", model: "primary-model" },
    { url: "https://backup.example.test/v1/chat/completions", auth: "Bearer backup-secret", model: "backup-model" },
  ]);
  assert.ok(events.some(event => event.layer === "model" && event.status === "degraded" && event.recovery === "alternate"));
  assert.ok(events.some(event => event.layer === "model" && event.status === "healthy" && event.recovery === "alternate"));
});

test("pipeline snapshots llmService execution fallback and honors live revocation", async t => {
  recoveryBrowser(t);
  const primary = { id: "p-live", name: "Primary", baseUrl: "https://primary.example.test/v1", apiKey: "primary-secret", model: "primary-model" };
  const backup = { id: "b-live", name: "Backup", baseUrl: "https://backup.example.test/v1", apiKey: "backup-secret", model: "backup-model" };
  const methods = ["getModel", "getActiveProviderId", "getActiveProvider", "getBaseUrl", "getApiKey", "getExecutionFallback", "getExecutionFallbackProviderId"];
  const original = Object.fromEntries(methods.map(key => [key, llmService[key]]));
  let activeFallbackId = backup.id;
  const urls = [];
  t.mock.method(globalThis, "fetch", async (input, init) => {
    const request = modelRequest(input, init);
    urls.push(request.url);
    if (request.url.startsWith(primary.baseUrl)) return new Response("Upstream unavailable", { status: 502 });
    return new Response(`data: ${JSON.stringify({ choices: [{ delta: { content: "backup recovered" }, finish_reason: "stop" }] })}\n\ndata: [DONE]\n\n`);
  });
  try {
    llmService.getModel = () => primary.model;
    llmService.getActiveProviderId = () => primary.id;
    llmService.getActiveProvider = () => primary;
    llmService.getBaseUrl = () => primary.baseUrl;
    llmService.getApiKey = () => primary.apiKey;
    llmService.getExecutionFallback = () => activeFallbackId ? { model: backup.model, provider: { id: backup.id, name: backup.name, baseUrl: backup.baseUrl, apiKey: backup.apiKey } } : undefined;
    llmService.getExecutionFallbackProviderId = () => activeFallbackId;

    const pipeline = new HarnessPipeline([new LlmStreamStage()]);
    const result = await pipeline.run("fixture.bin", "inspect", [], {}, undefined, "live-fallback", "blue", {}, { knowledgeSnapshot: true });
    assert.equal(result.llmTelemetry.provider, "Backup");
    assert.equal(result.llmTelemetry.model, "backup-model");
    assert.deepEqual(urls, [
      "https://primary.example.test/v1/chat/completions",
      "https://backup.example.test/v1/chat/completions",
    ]);
    assert.equal(result.state.modelSnapshot.fallbackGuard(), true);
    for (const key of ["id", "baseUrl", "apiKey", "model"]) {
      const originalValue = backup[key];
      backup[key] += "-changed";
      assert.equal(result.state.modelSnapshot.fallbackGuard(), false, key);
      backup[key] = originalValue;
    }
    activeFallbackId = "";
    assert.equal(result.state.modelSnapshot.fallbackGuard(), false);
  } finally { Object.assign(llmService, original); }
});

test("verification fails over on 502 without replaying tools, and respects revocation, auth errors and double-502 backoff", async t => {
  const browser = recoveryBrowser(t);
  const primary = { id: "primary", name: "Primary", baseUrl: "https://primary.example.test/v1", apiKey: "primary-secret" };
  const backup = { id: "backup", name: "Backup", baseUrl: "https://backup.example.test/v1", apiKey: "backup-secret" };
  let executions = 0;
  const seenProviders = [];
  t.mock.method(nativeBridge, "execPython", async () => { executions++; return { success: true, stdout: "observed fixture", stderr: "" }; });
  t.mock.method(nativeBridge, "saveReport", async () => ({ status: "saved" }));
  t.mock.method(llmService, "complete", async (_messages, options) => {
    seenProviders.push({ id: options.provider.id, model: options.model });
    if (options.provider.id === "primary") throw Object.assign(new Error("LLM Error 502: Upstream unavailable"), { status: 502 });
    return { content: JSON.stringify({ status: "verified", reason: "observed", checks: [{ id: "C1", passed: true, evidenceRef: "execution.stdout", evidenceQuote: "observed fixture" }] }), usage: { totalTokens: 20 } };
  });
  const pipeline = new HarnessPipeline([stage("prepare", async ctx => {
    ctx.state.fullContent = '```goal-plan\n' + JSON.stringify({ checks: [{ id: "C1", criterion: "observe", expected: "fixture" }] }) + '\n```\n```python\nread_fixture()\n```';
  }), new ForensicsDeliverablesStage()]);
  const result = await pipeline.run("fixture.txt", "inspect fixture", [], {}, undefined, "fallback-verifier", "blue", {}, {
    knowledgeSnapshot: true,
    modelSnapshot: { provider: primary, model: "primary-model", fallback: { provider: backup, model: "backup-model" } },
  });
  assert.equal(result.runProgress.status, "completed", result.runProgress.reason);
  assert.equal(executions, 1);
  assert.deepEqual(seenProviders, [{ id: "primary", model: "primary-model" }, { id: "backup", model: "backup-model" }]);

  // Non-retryable 401 never fails over to backup
  const authTargets = [];
  await assert.rejects(recoverModelRequest(context({ state: { modelSnapshot: { provider: primary, model: "primary-model", fallback: { provider: backup, model: "backup-model" } } } }), {}, async (_signal, target) => {
    authTargets.push(target.provider.id);
    throw Object.assign(new Error("Unauthorized"), { status: 401 });
  }, recoveryNode), /Unauthorized/);
  assert.deepEqual(authTargets, ["primary"]);

  // Revoking fallback mid-flight prevents sending requests to the revoked provider
  let allowed = true;
  const revokedTargets = [];
  const revokedResult = await recoverModelRequest(context({ state: { modelSnapshot: { provider: primary, model: "primary-model", fallback: { provider: backup, model: "backup-model" }, fallbackGuard: () => allowed } } }), {
    onStepNode: step => { if (step.detail.includes("秒后重试")) browser.reconnect(); },
  }, async (_signal, target) => {
    revokedTargets.push(target.provider.id);
    if (revokedTargets.length === 1) { allowed = false; throw Object.assign(new Error("Upstream unavailable"), { status: 502 }); }
    return "recovered-on-primary";
  }, recoveryNode);
  assert.equal(revokedResult, "recovered-on-primary");
  assert.deepEqual(revokedTargets, ["primary", "primary"]);

  // If both primary and backup return 502, backoff runs and retries primary next
  const doubleTargets = [];
  const doubleResult = await recoverModelRequest(context({ state: { modelSnapshot: { provider: primary, model: "primary-model", fallback: { provider: backup, model: "backup-model" } } } }), {
    onStepNode: step => { if (step.detail.includes("秒后重试")) browser.reconnect(); },
  }, async (_signal, target) => {
    doubleTargets.push(target.provider.id);
    if (doubleTargets.length <= 2) throw Object.assign(new Error("Upstream unavailable"), { status: 502 });
    return "primary-back";
  }, recoveryNode);
  assert.equal(doubleResult, "primary-back");
  assert.deepEqual(doubleTargets, ["primary", "backup", "primary"]);
});

const roundtrip = value => JSON.parse(JSON.stringify(value));
const continuationStorage = () => {
  let value;
  return { getItem: key => key === "reverselab_goals_v2" ? value || null : null, setItem: (_key, next) => { value = next; }, removeItem() {} };
};
async function settledGoal(manager, id) {
  if (!manager.getWorkloadCount()) return;
  await new Promise(resolve => {
    const unsubscribe = manager.subscribe(() => {
      if (!manager.getWorkloadCount()) { unsubscribe(); resolve(); }
    });
  });
  assert.ok(!["running", "queued"].includes(manager.getSnapshot().sessions.find(session => session.id === id).status));
}
const continuationChecks = [{ id: "C1", criterion: "observe the actual target", expected: "measured evidence" }];
const streamPlan = content => new Response(`data: ${JSON.stringify({ choices: [{ delta: { content }, finish_reason: "stop" }], usage: { total_tokens: 30 } })}\n\ndata: [DONE]\n\n`);
function continuationFixture(t, { failure = "verification", action = "python" } = {}) {
  recoveryBrowser(t);
  let blocked = true;
  const calls = { preparation: [], planning: [], tools: [], verification: [], requests: [], contexts: [] };
  const plan = JSON.stringify({ checks: continuationChecks, actions: action === "mcp" ? [mcpAction()] : [{ id: "read", title: "Observe", script: "read_target()", dependsOn: [] }] });
  const primary = { id: "current", name: "Current", baseUrl: "https://model.invalid/v1", apiKey: "fixture-secret-never-persist" };
  t.mock.method(llmService, "getActiveProvider", () => primary);
  t.mock.method(llmService, "getActiveProviderId", () => primary.id);
  t.mock.method(llmService, "getProviders", () => [primary]);
  t.mock.method(llmService, "getApiKey", () => primary.apiKey);
  t.mock.method(llmService, "getBaseUrl", () => primary.baseUrl);
  t.mock.method(llmService, "getModel", () => "current-model");
  t.mock.method(llmService, "getExecutionFallback", () => undefined);
  t.mock.method(globalThis, "fetch", async request => {
    const body = await request.json();
    calls.planning.push(body);
    if (blocked && failure === "planning") return new Response(`data: ${JSON.stringify({ choices: [{ delta: { content: '```python\npartial_side_effect()\n```' } }] })}\n\ndata: ${JSON.stringify({ error: { message: "invalid_api_key", code: "invalid_api_key" } })}\n\n`);
    return streamPlan(plan);
  });
  t.mock.method(nativeBridge, "mcp", async request => {
    if (request.operation === "list") return { ok: true, connections: [{ id: "fixture", enabled: true, tools: [mcpDefinition()], schemaHash: "synthetic-schema" }] };
    calls.tools.push(request);
    return { ok: true, invocationId: "observed", outcome: "completed", catalog: { schemaHash: "synthetic-schema" },
      result: { content: [{ type: "text", text: 'observed "quoted" value' }], structuredContent: { measured: 17, label: 'a "quote"' } } };
  });
  t.mock.method(nativeBridge, "execPython", async script => { calls.tools.push(script); return { success: true, stdout: 'observed "quoted" value', stderr: "" }; });
  t.mock.method(nativeBridge, "saveReport", async () => ({ status: "saved", report_path: "reports/fixture" }));
  t.mock.method(llmService, "complete", async (messages, options) => {
    const payload = JSON.parse(messages[1].content);
    calls.verification.push({ payload, options });
    if (blocked && (failure === "verification" || failure === "both-verifier" && payload.track === "both" || failure === payload.track)) throw new HealthFault("MODEL_AUTH", "invalid credentials");
    return { content: JSON.stringify({ status: "verified", checks: payload.plan.checks.map(check => {
      const prefix = payload.track === "both" ? check.id.split(".")[0] + "." : "";
      const ref = Object.keys(payload.evidence).find(ref => ref.startsWith(prefix) && ref.endsWith(action === "mcp" ? ".mcp" : ".stdout"));
      return { id: check.id, passed: true, evidenceRef: ref, evidenceQuote: action === "mcp" ? '"measured":17' : payload.evidence[ref] };
    }) }), usage: { totalTokens: 20 } };
  });
  const pipeline = new HarnessPipeline([stage("prepare", async ctx => {
    calls.preparation.push(ctx.track);
    ctx.kbRouting = { content: "pinned method", matchedTechniques: ["fixture/method"] };
    ctx.history = [{ role: "assistant", content: `synthetic credential echo: ${primary.apiKey}` }];
    Object.assign(ctx.state, {
      knowledgePins: [{ installationId: "fixture", id: "fixture.pack", version: "1", digest: "fixed", source: "fixture" }],
      knowledgeSnapshot: true, kbDocuments: [{ path: "fixture/method", content: "retained instructions" }],
      attemptedKbPaths: ["failed/method"], routeHistory: [{ paths: ["failed/method"], failure: "missing", reason: "no observation", evidenceFingerprint: "old-evidence" }],
      acceptancePlan: { target: ctx.target, objective: ctx.prompt, scope: ctx.track, checks: continuationChecks },
    });
  }), new LlmStreamStage(), new ForensicsDeliverablesStage()]);
  const runner = async (request, callbacks, signal) => {
    calls.requests.push(request);
    const ctx = await pipeline.run(request.target, request.objective, request.history || [], callbacks, signal, request.id, request.track, request.budget,
      { modelResume: request.modelResume, resumeBinding: request.resumeBinding, workspaceRoot: "/fixture-workspace", reportNamespace: request.id });
    calls.contexts.push(ctx);
    return ctx;
  };
  return { calls, runner, primary, allow: () => { blocked = false; } };
}

for (const track of ["red", "blue"]) for (const cursor of ["planning", "verification"]) {
  test(`manual ${track} ${cursor} continuation survives JSON and fresh manager without tool replay`, { timeout: 10000 }, async t => {
    const fixture = continuationFixture(t, { failure: cursor });
    const saved = continuationStorage();
    let manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
    const id = manager.submit("fixture.bin", "inspect original objective", track, { maxTokens: 100000, maxDurationMs: 100000 });
    await settledGoal(manager, id);
    const before = roundtrip(manager.getSnapshot().records[id]);
    assert.equal(before.progress.status, "blocked");
    assert.equal(before.progress.checkpoint.modelResume?.cursor, cursor);
    assert.equal(fixture.calls.tools.length, cursor === "verification" ? 1 : 0);
    assert.doesNotMatch(JSON.stringify(before.progress.checkpoint), /fixture-secret-never-persist|modelSnapshot|fallbackGuard|partial_side_effect/);
    assert.doesNotMatch(saved.getItem("reverselab_goals_v2"), /fixture-secret-never-persist|modelSnapshot|fallbackGuard/);
    assert.equal(before.progress.checkpoint.modelResume.context.state.kbDocuments[0].content, "retained instructions");
    fixture.allow(); fixture.primary.apiKey = "updated-secret";
    manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
    assert.equal(manager.canResume(id), true);
    const first = manager.resume(id), second = manager.resume(id);
    assert.deepEqual(await Promise.all([first, second]), [true, false]);
    await settledGoal(manager, id);
    const after = manager.getSnapshot().records[id];
    assert.equal(after.progress.status, "completed", after.progress.reason);
    assert.equal(fixture.calls.tools.length, 1);
    assert.equal(fixture.calls.preparation.length, 1);
    assert.equal(fixture.calls.planning.length, cursor === "planning" ? 2 : 1);
    assert.equal(fixture.calls.verification.at(-1).options.provider.apiKey, "updated-secret");
    assert.deepEqual(fixture.calls.verification.at(-1).payload.plan.checks, continuationChecks);
    assert.equal(after.messages[0].content, before.messages[0].content);
    assert.equal(after.messages[1].content, before.messages[1].content);
    assert.equal(after.messages.length, before.messages.length + 1);
    if (cursor === "verification") {
      const evidenceNode = before.steps.find(step => step.agentId === "python" && step.status === "done");
      const resumedVerifier = after.steps.find(step => step.id.startsWith("resume-1:") && step.agentId === "forensics-deliverables" && step.status === "done");
      assert.ok(resumedVerifier.parentIds.includes(evidenceNode.id), "verification still references the original executed observation");
    }
    assert.equal(after.originalRequest.generation, 1);
    assert.equal(after.originalRequest.revision, 0);
    assert.ok(after.progress.tokensUsed > before.progress.tokensUsed);
    assert.deepEqual(fixture.calls.contexts.at(-1).state.routeHistory, before.progress.checkpoint.modelResume.context.state.routeHistory);
  });
}

for (const failure of ["red", "blue", "both-verifier"]) {
  test(`both manual continuation retains completed branches (${failure}) and final failed usage`, { timeout: 10000 }, async t => {
    const fixture = continuationFixture(t, { failure, action: "mcp" });
    const saved = continuationStorage();
    let manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
    const id = manager.submit("fixture.bin", "inspect both scopes", "both", { maxTokens: 100000 });
    await settledGoal(manager, id);
    const before = roundtrip(manager.getSnapshot().records[id]);
    assert.equal(before.progress.status, "blocked");
    assert.equal(before.progress.checkpoint.modelResume?.cursor, failure === "both-verifier" ? "both-verifier" : "branches");
    const priorTools = fixture.calls.tools.length;
    const priorVerifications = fixture.calls.verification.length;
    const priorUsage = before.progress.tokensUsed;
    assert.equal(priorVerifications, failure === "both-verifier" ? 3 : 2);
    assert.ok(priorUsage > 100, "failed verifier input tokens remain charged");
    const malformed = roundtrip(before.progress.checkpoint.modelResume);
    const completedTrack = failure === "red" ? "blue" : "red";
    malformed.branches[completedTrack].context.deliverables.executionOutput = { success: true, stdout: {}, stderr: "" };
    assert.equal(validModelResume(malformed, before.progress.checkpoint.modelResume.binding), false);
    fixture.allow();
    manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
    assert.equal(manager.canResume(id), true);
    assert.equal(await manager.resume(id), true);
    await settledGoal(manager, id);
    const record = manager.getSnapshot().records[id];
    assert.equal(record.progress.status, "completed", record.progress.reason);
    assert.equal(fixture.calls.tools.length, priorTools);
    assert.equal(fixture.calls.planning.length, 2);
    assert.equal(fixture.calls.preparation.length, 2);
    assert.deepEqual(fixture.calls.verification.slice(priorVerifications).map(call => call.payload.track), failure === "both-verifier" ? ["both"] : [failure, "both"]);
    assert.equal(record.progress.tokensUsed, priorUsage + (failure === "both-verifier" ? 20 : 40));
    const evidence = fixture.calls.verification.at(-1).payload.evidence["red.actions.inspect.mcp"];
    assert.equal(typeof evidence, "string");
    assert.equal(JSON.parse(evidence).result.structuredContent.label, 'a "quote"');
    assert.ok(evidence.includes('"measured":17'));
  });
}

test("both resumed verifiers reserve disjoint token allowances before either request settles", { timeout: 10000 }, async t => {
  const fixture = continuationFixture(t);
  const saved = continuationStorage();
  let manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
  const id = manager.submit("fixture.bin", "inspect both scopes", "both", { maxTokens: 100000 });
  await settledGoal(manager, id);
  const before = manager.getSnapshot().records[id];
  for (const branch of Object.values(before.progress.checkpoint.modelResume.branches)) assert.equal(branch.cursor, "verification");
  const priorTools = fixture.calls.tools.length;
  const allowances = {};
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const complete = llmService.complete;
  t.mock.method(llmService, "complete", async (messages, options) => {
    const track = JSON.parse(messages[1].content).track;
    if (track === "both") return complete(messages, options);
    allowances[track] = estimateMessageTokens(messages) + options.maxTokens;
    if (Object.keys(allowances).length === 2) release();
    await gate;
    return { ...await complete(messages, options), usage: { totalTokens: allowances[track] - 1 } };
  });
  fixture.allow();
  manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
  assert.equal(await manager.resume(id), true);
  await settledGoal(manager, id);
  const available = fixture.calls.requests.at(-1).budget.maxTokens;
  const branchTokens = available - Math.min(8192, Math.floor(available / 3));
  assert.deepEqual(allowances, { red: Math.floor(branchTokens / 2), blue: branchTokens - Math.floor(branchTokens / 2) });
  assert.equal(manager.getSnapshot().records[id].progress.status, "completed");
  assert.ok(manager.getSnapshot().records[id].progress.tokensUsed <= 100000);
  assert.equal(fixture.calls.tools.length, priorTools);
});

test("repeated both verifier blocks preserve clean execution summaries without replaying tools", { timeout: 10000 }, async t => {
  const fixture = continuationFixture(t);
  const saved = continuationStorage();
  let manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
  const id = manager.submit("fixture.bin", "inspect both scopes", "both");
  await settledGoal(manager, id);
  const initial = roundtrip(manager.getSnapshot().records[id].progress.checkpoint.modelResume.branches);
  const priorTools = fixture.calls.tools.length;
  for (const branch of Object.values(initial)) assert.doesNotMatch(branch.context.summary, /\[blocked:/);
  for (let generation = 1; generation <= 2; generation++) {
    manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
    assert.equal(await manager.resume(id), true);
    await settledGoal(manager, id);
    const checkpoint = manager.getSnapshot().records[id].progress.checkpoint.modelResume;
    assert.equal(checkpoint.binding.generation, generation);
    for (const track of ["red", "blue"]) {
      assert.deepEqual(checkpoint.branches[track].context.execution, initial[track].context.execution);
      assert.equal(checkpoint.branches[track].context.summary, initial[track].context.execution.summary);
    }
    assert.equal(fixture.calls.tools.length, priorTools);
  }
  fixture.allow();
  assert.equal(await manager.resume(id), true);
  await settledGoal(manager, id);
  const record = manager.getSnapshot().records[id];
  assert.equal(record.progress.status, "completed");
  assert.doesNotMatch(record.deliverables.summary, /\[blocked:/);
  assert.doesNotMatch(record.messages.at(-1).content, /\[blocked:/);
  for (const track of ["red", "blue"]) {
    assert.deepEqual(fixture.calls.contexts.at(-1).state.branches[track].state.modelExecutionBundle, initial[track].context.execution);
  }
  assert.equal(fixture.calls.tools.length, priorTools);
});

test("structured action MCP evidence reaches the actual verifier with exact JSON quotes", { timeout: 10000 }, async t => {
  const fixture = continuationFixture(t, { action: "mcp" });
  const saved = continuationStorage();
  let manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
  const id = manager.submit("fixture.bin", "inspect observed MCP data", "blue");
  await settledGoal(manager, id);
  const snapshot = manager.getSnapshot().records[id].progress.checkpoint.modelResume;
  assert.equal(typeof snapshot.context.execution.evidence["actions.inspect.mcp"], "string");
  fixture.allow();
  manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
  assert.equal(await manager.resume(id), true);
  await settledGoal(manager, id);
  assert.equal(manager.getSnapshot().records[id].progress.status, "completed");
  assert.equal(fixture.calls.tools.length, 1);
  assert.equal(JSON.parse(fixture.calls.verification.at(-1).payload.evidence["actions.inspect.mcp"]).result.structuredContent.measured, 17);
});

test("manual verifier continuation also skips a standalone Python script", { timeout: 10000 }, async t => {
  const fixture = continuationFixture(t);
  t.mock.method(globalThis, "fetch", async () => streamPlan(`\`\`\`goal-plan\n${JSON.stringify({ checks: continuationChecks })}\n\`\`\`\n\`\`\`python\nread_target()\n\`\`\``));
  const saved = continuationStorage();
  let manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
  const id = manager.submit("fixture.bin", "inspect", "blue");
  await settledGoal(manager, id);
  assert.equal(manager.getSnapshot().records[id].progress.checkpoint.modelResume.cursor, "verification");
  assert.equal(fixture.calls.tools.length, 1);
  fixture.allow();
  manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
  assert.equal(await manager.resume(id), true); await settledGoal(manager, id);
  assert.equal(manager.getSnapshot().records[id].progress.status, "completed");
  assert.equal(fixture.calls.tools.length, 1);
});

test("repeated verifier blocks keep the same execution bundle and never repeat tools", { timeout: 10000 }, async t => {
  const fixture = continuationFixture(t);
  const saved = continuationStorage();
  let manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
  const id = manager.submit("fixture.bin", "inspect", "blue");
  await settledGoal(manager, id);
  const evidence = roundtrip(manager.getSnapshot().records[id].progress.checkpoint.modelResume.context.execution);
  for (let generation = 1; generation <= 2; generation++) {
    manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
    assert.equal(await manager.resume(id), true); await settledGoal(manager, id);
    const checkpoint = manager.getSnapshot().records[id].progress.checkpoint.modelResume;
    assert.equal(checkpoint.binding.generation, generation);
    assert.deepEqual(checkpoint.context.execution, evidence);
    assert.equal(fixture.calls.tools.length, 1);
  }
  fixture.allow();
  assert.equal(await manager.resume(id), true); await settledGoal(manager, id);
  assert.equal(manager.getSnapshot().records[id].progress.status, "completed");
  assert.equal(fixture.calls.tools.length, 1);
});

test("both continuation does not reopen a non-model-blocked peer", { timeout: 10000 }, async t => {
  const fixture = continuationFixture(t, { failure: "blue" });
  const complete = llmService.complete;
  t.mock.method(llmService, "complete", async (messages, options) => {
    const payload = JSON.parse(messages[1].content);
    if (payload.track === "red") return { content: JSON.stringify({ status: "continue", reason: "missing observation", checks: [] }), usage: { totalTokens: 20 } };
    return complete(messages, options);
  });
  const saved = continuationStorage();
  let manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
  const id = manager.submit("fixture.bin", "inspect", "both");
  await settledGoal(manager, id);
  const snapshot = manager.getSnapshot().records[id].progress.checkpoint.modelResume;
  assert.equal(snapshot.branches.red.cursor, undefined);
  assert.equal(snapshot.branches.blue.cursor, "verification");
  const before = { planning: fixture.calls.planning.length, tools: fixture.calls.tools.length, preparation: fixture.calls.preparation.length };
  fixture.allow();
  manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
  assert.equal(await manager.resume(id), true); await settledGoal(manager, id);
  assert.deepEqual({ planning: fixture.calls.planning.length, tools: fixture.calls.tools.length, preparation: fixture.calls.preparation.length }, before);
  assert.equal(manager.getSnapshot().records[id].progress.status, "blocked");
  assert.equal(manager.canResume(id), false);
  assert.equal(fixture.calls.contexts.at(-1).state.branches.red.runProgress.status, "blocked");
});

test("both planning continuation seeds peer evidence and leaves the completed branch alone", { timeout: 10000 }, async t => {
  const fixture = continuationFixture(t, { failure: "none" });
  const fetch = globalThis.fetch;
  let denied = true;
  t.mock.method(globalThis, "fetch", async request => {
    const payload = await request.clone().json();
    if (denied && payload.messages.at(-1).content.includes('"track": "red"')) return new Response("Unauthorized", { status: 401 });
    return fetch(request);
  });
  const saved = continuationStorage();
  let manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
  const id = manager.submit("fixture.bin", "inspect", "both");
  await settledGoal(manager, id);
  const snapshot = manager.getSnapshot().records[id].progress.checkpoint.modelResume;
  assert.equal(snapshot.branches.red.cursor, "planning");
  assert.equal(snapshot.branches.blue.status, "completed");
  assert.equal(fixture.calls.tools.length, 1);
  denied = false;
  manager = new GoalManager(fixture.runner, saved, undefined, "/fixture-workspace");
  assert.equal(await manager.resume(id), true); await settledGoal(manager, id);
  assert.equal(manager.getSnapshot().records[id].progress.status, "completed");
  assert.equal(fixture.calls.preparation.length, 2);
  assert.equal(fixture.calls.planning.length, 2, "only resumed red plus original blue planning");
  assert.match(fixture.calls.planning.at(-1).messages.at(-1).content, /peerMessages[\s\S]*observed/);
  assert.equal(fixture.calls.tools.length, 2, "red's unexecuted observation runs once");
});

test("tool failures, negative verification and cancellation never produce a manual model continuation", { timeout: 10000 }, async t => {
  const fixture = continuationFixture(t, { failure: "none" });
  const complete = llmService.complete, execute = nativeBridge.execPython;
  for (const mode of ["tool", "negative", "cancelled", "exhausted"]) {
    t.mock.method(nativeBridge, "execPython", mode === "tool" ? async () => ({ success: false, stdout: "", stderr: "tool failed" }) : execute);
    t.mock.method(llmService, "complete", mode === "negative" ? async () => ({ content: '{"status":"continue","checks":[]}', usage: { totalTokens: 20 } }) : complete);
    const manager = new GoalManager(fixture.runner, continuationStorage(), undefined, "/fixture-workspace");
    const id = manager.submit("fixture.bin", "inspect", "blue", mode === "exhausted" ? { maxTokens: 1 } : undefined);
    if (mode === "cancelled") manager.cancel(id);
    await settledGoal(manager, id);
    assert.equal(manager.canResume(id), false, mode);
    assert.equal(manager.getSnapshot().records[id].progress?.checkpoint?.modelResume, undefined, mode);
  }
});

test("MCP discovery finishes before model recovery selects a backup and revocation prevents dispatch", async t => {
  const browser = recoveryBrowser(t);
  const primary = { id: "primary", name: "Primary", baseUrl: "https://primary.invalid", apiKey: "primary-key" };
  const backup = { id: "backup", name: "Backup", baseUrl: "https://backup.invalid", apiKey: "backup-key" };
  let allowed = true, discoveryCount = 0, release;
  const gate = new Promise(resolve => { release = resolve; });
  t.mock.method(nativeBridge, "mcp", async () => { discoveryCount++; await gate; allowed = false; return { ok: true, connections: [] }; });
  const requests = [];
  t.mock.method(globalThis, "fetch", async request => {
    requests.push(request.url);
    if (requests.length === 1) return new Response("bad gateway", { status: 502 });
    return streamPlan("recovered primary plan");
  });
  const ctx = context({ state: { modelSnapshot: { provider: primary, model: "primary", fallback: { provider: backup, model: "backup" }, fallbackGuard: () => allowed } } });
  const running = new LlmStreamStage().execute(ctx, { onStepNode: step => { if (step.detail.includes("秒后重试")) browser.reconnect(); } });
  assert.equal(requests.length, 0);
  release(); await running;
  assert.equal(discoveryCount, 1);
  assert.deepEqual(requests, ["https://primary.invalid/chat/completions", "https://primary.invalid/chat/completions"]);
});

test("whitelisted snapshots reject bad binding, version, shape, functions and partial plans", () => {
  const binding = { workspace: "fixture", goalId: "test", target: "fixture.bin", objective: "inspect hook", originalObjective: "inspect hook", track: "blue", revision: 0, generation: 0 };
  const ctx = context({ state: { resumeBinding: binding, modelSnapshot: { provider: { apiKey: "private" } }, fullContent: "partial text", executeAction() {} } });
  const saved = roundtrip(captureModelResume(ctx, "planning"));
  assert.equal(validModelResume(saved, binding), true);
  assert.doesNotMatch(JSON.stringify(saved), /modelSnapshot|private|partial text|executeAction/);
  for (const key of Object.keys(binding)) {
    const bad = roundtrip(saved); bad.binding[key] = typeof binding[key] === "number" ? 9 : "changed";
    assert.equal(validModelResume(bad, binding), false, key);
  }
  for (const mutate of [s => s.version = 2, s => s.cursor = "tool", s => delete s.context.state.unknownMcpInvocations,
    s => s.context.summary = "partial side effect", s => s.context.state.knowledgePins = [{}], s => s.context.state.actionResults = { invalid: {} },
    s => s.context.state.acceptancePlan = { target: "wrong", objective: binding.objective, checks: continuationChecks },
    s => s.context.state.knowledgeEvidence = {}, s => s.context.state.knowledgeEvidence = [{ state: "observed" }],
    s => s.context.state.knowledgeMethods = [{}], s => s.context.state.actionResultSources = { forged: { nodeId: "fake" } },
    s => s.context.state.modelSnapshot = {}, s => s.context.state.kbDocuments = () => {}, s => s.context.execution = {}]) {
    const bad = roundtrip(saved); mutate(bad); assert.equal(validModelResume(bad, binding), false);
  }
  assert.equal(validModelResume({ target: binding.target, objective: binding.objective, track: binding.track }, binding), false);
  assert.equal(redactContinuation({ text: "secret-value secret%2Fencoded", nested: ["secret/encoded"] }, ["secret-value", "secret/encoded"]).nested[0], "[redacted]");
});

for (const requestedTrack of ["red", "blue", "both"]) test(`${requestedTrack} Harness gates a cross-domain parallel knowledge join`, async t => {
  const executions = [], assessments = [], nodes = new Map();
  const methodId = (track, name) => `reverselab://${"a".repeat(32)}/example.composition/${track}/${name}`;
  t.mock.method(nativeBridge, "execPython", async script => {
    const [track, name] = script.split("\n").at(-1).split(":");
    executions.push(`${track}:${name}`);
    await new Promise(resolve => setImmediate(resolve));
    return { success: true, stdout: JSON.stringify({ target: "fixture.bin", observations: [{ name: `${track}.${name}`, state: "observed", value: name === "join" ? "correlated" : true, source: `synthetic:${name}` }] }), stderr: "" };
  });
  t.mock.method(nativeBridge, "saveReport", async () => ({ status: "saved" }));
  t.mock.method(llmService, "complete", async messages => {
    const payload = JSON.parse(messages[1].content);
    assessments.push(payload);
    return { content: JSON.stringify({ status: "verified", reason: "Synthetic adapter correlation", checks: payload.plan.checks.map(check => {
      const prefix = payload.track === "both" ? check.id.split(".")[0] + "." : "";
      const ref = `${prefix}actions.join.stdout`;
      return { id: check.id, passed: true, evidenceRef: ref, evidenceQuote: payload.evidence[ref] };
    }) }), usage: { totalTokens: 10 } };
  });
  const pipeline = new HarnessPipeline([stage("synthetic-plan", async ctx => {
    ctx.triage = { targetPath: ctx.target, sha256: "a".repeat(64), board: "general" };
    const track = ctx.track;
    const methods = ["read", "trace", "join"].map((name, index) => ({ id: methodId(track, name), title: name, track,
      available: true, document: `doc/${track}/${name}`, domain: index === 0 ? "binary" : "protocol", signals: [],
      requiresEvidence: name === "join" ? [`${track}.read`, `${track}.trace`] : [], produces: [`${track}.${name}`], toolRequirements: ["python"],
      ...(name === "join" ? { when: { all: ["read", "trace"].map(key => ({ evidence: `${track}.${key}`, state: "observed" })) } } : {}) }));
    ctx.state.knowledgeGraph = { methods, documents: [], bindings: [], networks: [{ id: `network/${track}`, track, nodes: methods.map(method => method.id), entrypoints: methods.slice(0, 2).map(method => method.id),
      relations: ["read", "trace"].map(name => ({ from: methodId(track, "join"), to: methodId(track, name), type: "depends_on" })) }] };
    assert.equal(knowledgeMethodState(ctx, methodId(track, "join")).ready, false);
    ctx.state.fullContent = JSON.stringify({ checks: [{ id: "C1", criterion: "correlate both observations", expected: "correlated" }],
      actions: ["read", "trace", "join"].map(name => ({ id: name, title: name, methodId: methodId(track, name), dependsOn: name === "join" ? ["read", "trace"] : [], script: `${track}:${name}` })) });
  }), new ForensicsDeliverablesStage()]);
  const result = await pipeline.run("fixture.bin", "correlate binary and protocol observations", [], { onStepNode: node => nodes.set(node.id, node) }, undefined, `composition-${requestedTrack}`, requestedTrack, { maxDurationMs: 10000 }, { knowledgeSnapshot: true });
  assert.equal(result.runProgress.status, "completed", result.runProgress.reason);
  const branches = requestedTrack === "both" ? Object.values(result.state.branches) : [result];
  for (const ctx of branches) {
    assert.equal(knowledgeMethodState(ctx, methodId(ctx.track, "join")).ready, true);
    assert.equal(currentKnowledgeEvidence(ctx)[`${ctx.track}.join`].state, "observed");
    assert.ok(executions.indexOf(`${ctx.track}:join`) > executions.indexOf(`${ctx.track}:trace`));
    assert.ok([...nodes.values()].some(node => node.id.includes("action:join") && node.parentIds?.length >= 2));
  }
  assert.equal(executions.length, requestedTrack === "both" ? 6 : 3);
  assert.equal(assessments.length, requestedTrack === "both" ? 3 : 1);
  if (requestedTrack === "both") assert.equal(assessments.at(-1).plan.scope, "goal");
});

test("knowledge evidence and cache provenance survive validated planning continuation", async t => {
  let calls = 0;
  const methodId = `reverselab://${"a".repeat(32)}/example.composition/read`;
  const binding = { workspace: "fixture", goalId: "test", target: "fixture.bin", objective: "inspect hook", originalObjective: "inspect hook", track: "blue", revision: 0, generation: 0 };
  t.mock.method(nativeBridge, "execPython", async () => { calls++; return { success: true, stdout: JSON.stringify({ target: binding.target,
    observations: [{ name: "bytes", state: "observed", value: 42, source: "synthetic probe" }] }), stderr: "" }; });
  const ctx = context({ triage: { sha256: "a".repeat(64) }, state: { resumeBinding: binding,
    knowledgeGraph: { methods: [{ id: methodId, track: "blue", requiresEvidence: [], toolRequirements: ["python"] }], networks: [] } } });
  const actions = [{ id: "read", title: "read", dependsOn: [], methodId, script: "read_fixture()" }];
  assert.equal((await executeActionPlan(actions, ctx, {})).success, true);
  const saved = roundtrip(captureModelResume(ctx, "planning"));
  assert.equal(validModelResume(saved, binding), true);
  const restored = context();
  restoreContext(restored, saved.context, "planning");
  assert.equal(currentKnowledgeEvidence(restored).bytes.value, 42);
  assert.equal((await executeActionPlan(actions, restored, {})).success, true);
  assert.equal(calls, 1);
  assert.equal(restored.state.knowledgeEvidence.length, 1);
  assert.equal(restored.state.actionExecutions.at(-1).cacheReuse.executed, false);
  const corrupt = roundtrip(saved);
  Object.values(corrupt.context.state.actionResultSources)[0].track = "red";
  assert.equal(validModelResume(corrupt, binding), false);
});

test("unknown MCP ledger survives planning continuation and prevents replay with new schema and peers", async t => {
  let invocations = 0;
  t.mock.method(nativeBridge, "mcp", async () => { invocations++; return { ok: false, error: { code: "connection-lost", message: "response lost", outcome: "unknown" } }; });
  const binding = { workspace: "fixture", goalId: "test", target: "fixture.bin", objective: "inspect hook", originalObjective: "inspect hook", track: "blue", revision: 0, generation: 0 };
  const ctx = context({ state: { resumeBinding: binding, mcpTools: [mcpDefinition()] } });
  assert.equal((await executeActionPlan([mcpAction()], ctx, {})).success, false);
  const saved = roundtrip(captureModelResume(ctx, "planning"));
  assert.equal(validModelResume(saved, binding), true);
  const restored = context({ state: { mcpTools: [{ ...mcpDefinition(), schemaHash: "new-schema" }],
    readPeerEvidence: () => ({ messages: [{ from: "red", type: "evidence", payload: { content: "new observation" } }], parentIds: [] }) } });
  restoreContext(restored, saved.context, "planning");
  const replay = await executeActionPlan([mcpAction("new-action-id")], restored, {});
  assert.equal(replay.success, false);
  assert.match(replay.stderr, /结果未知/);
  assert.equal(invocations, 1);
});
