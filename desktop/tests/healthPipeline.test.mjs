import assert from "node:assert/strict";
import { test, after } from "node:test";
import { readFile, writeFile, mkdir, mkdtemp, rm, access } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";

// Exercise the actual stages with deterministic local service responses.
const root = fileURLToPath(new URL("../src/", import.meta.url));
const temporary = await mkdtemp(path.join(tmpdir(), "reverselab-health-test-"));
const compiled = new Map();
async function compile(file) {
  if (compiled.has(file)) return compiled.get(file);
  const output = path.join(temporary, path.relative(root, file).replace(/\.ts$/, ".mjs"));
  compiled.set(file, output);
  let code = ts.transpileModule(await readFile(file, "utf8"), { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText
    .replaceAll("import.meta.env", "{}")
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
const storageDescriptor = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
const savedPreferences = new Map();
Object.defineProperty(globalThis, "localStorage", { configurable: true, value: {
  getItem: key => savedPreferences.get(key) ?? null,
  setItem: (key, value) => savedPreferences.set(key, value),
  removeItem: key => savedPreferences.delete(key),
} });
after(async () => {
  if (storageDescriptor) Object.defineProperty(globalThis, "localStorage", storageDescriptor); else delete globalThis.localStorage;
  await rm(temporary, { recursive: true, force: true });
});
const load = async relative => import(pathToFileURL(await compile(path.join(root, relative))).href);
const { HarnessPipeline } = await load("engine/pipeline/HarnessPipeline.ts");
const { KbRoutingStage } = await load("engine/pipeline/stages/KBRoutingStage.ts");
const { LlmStreamStage } = await load("engine/pipeline/stages/LlmStreamStage.ts");
const { ForensicsDeliverablesStage } = await load("engine/pipeline/stages/ForensicsDeliverablesStage.ts");
const { nativeBridge } = await load("services/native/nativeBridge.ts");
const { llmService } = await load("services/llm/llmService.ts");
const { HealthFault, HEALTH_LAYERS } = await load("core/contracts/health.ts");
const { HealthMonitor } = await load("services/health/healthMonitor.ts");
const custom = (id, category, execute) => ({ id, category, name: id, description: id, enabled: true, execute });
const snapshot = (id, events) => {
  const monitor = new HealthMonitor({ goalId: id });
  for (const event of events) monitor.record(event);
  return monitor.snapshot();
};
const catalog = [{ id: "fixture", path: "fixture.md", title: "Inspect fixture", board: "general", category: "inspection", track: "blue", signals: ["fixture"], related_paths: [], mcp_tools: [] }];
const provider = { model: "fixture-model", provider: { id: "fixture", name: "Fixture", baseUrl: "https://model.example.test/v1", apiKey: "" } };
const plan = '```goal-plan\n' + JSON.stringify({ title: "Inspect fixture", checks: [{ id: "C1", criterion: "Observe fixture", expected: "observed fixture" }] }) + '\n```\n```python\nread_fixture()\n```';

test("settings accepts only a bounded non-streaming assistant completion", async t => {
  await llmService.addProvider(provider.provider);
  llmService.setModel(provider.model);
  let response;
  t.mock.method(globalThis, "fetch", async request => {
    assert.equal((await request.json()).stream, false);
    return response;
  });
  const sensitive = "PRIVATE_RESPONSE_FIXTURE";
  for (const [body, type] of [
    [`<html>${sensitive}</html>`, "text/html"], ["", "application/json"],
    ['{"choices":[]}', "application/json"],
    [JSON.stringify({ choices: [{ message: { content: "   " } }] }), "application/json"],
    [JSON.stringify({ choices: [{ message: { role: "user", content: sensitive } }] }), "application/json"],
    [JSON.stringify({ error: { message: sensitive } }), "application/json"],
    [`data: {"error":{"message":"${sensitive}"}}\n\n`, "text/event-stream"],
    [`data: ${sensitive}\n\n`, "text/plain"],
  ]) {
    response = new Response(body, { headers: { "Content-Type": type } });
    const result = await llmService.checkHealth();
    assert.equal(result.ok, false);
    assert.ok(result.error);
    assert.ok(!result.error.includes(sensitive));
  }
  for (const message of [{ role: "assistant", content: "pong" }, { content: null, reasoning_content: "思考" }]) {
    response = Response.json({ choices: [{ message }] });
    assert.equal((await llmService.checkHealth()).ok, true);
  }

  let cancelled = 0;
  const openBody = bytes => new ReadableStream({
    start(controller) { if (bytes) controller.enqueue(new Uint8Array(bytes)); },
    cancel() { cancelled++; },
  });
  for (const [bytes, headers] of [[65537, {}], [0, { "Content-Length": "1000000" }], [0, { "Content-Type": "text/event-stream" }]]) {
    response = new Response(openBody(bytes), { headers });
    assert.equal((await llmService.checkHealth()).ok, false);
  }
  assert.equal(cancelled, 3);
  const deadline = new AbortController();
  t.mock.method(AbortSignal, "timeout", ms => { assert.equal(ms, 10000); return deadline.signal; });
  response = new Response(openBody(0));
  const result = llmService.checkHealth();
  setImmediate(() => deadline.abort());
  assert.match((await result).error, /超时/);
  assert.equal(cancelled, 4);
});

test("provider errors cannot copy private response text to settings, completion failures or Goal history", async t => {
  const secret = "PRIVATE_PROVIDER_RESPONSE_FIXTURE";
  await llmService.addProvider(provider.provider);
  llmService.setModel(provider.model);
  t.mock.method(nativeBridge, "mcp", async () => ({ ok: true, connections: [] }));
  const error = { status: 401, message: secret, code: secret };
  const fetch = t.mock.method(globalThis, "fetch", async () => new Response(secret, { status: 401 }));
  assert.equal((await llmService.checkHealth()).error, "LLM HTTP 401");
  await assert.rejects(llmService.complete([{ role: "user", content: "fixture" }]), { message: "LLM HTTP 401" });
  fetch.mock.mockImplementation(async () => new Response(JSON.stringify({ error })));
  await assert.rejects(llmService.complete([]), { message: "LLM HTTP 401" });
  fetch.mock.mockImplementation(async () => new Response(secret));
  await assert.rejects(llmService.complete([]), { message: "模型返回的 JSON 格式无效" });

  fetch.mock.mockImplementation(async () => new Response(`data: ${JSON.stringify({ error })}\n\n`));
  const recorded = [];
  const result = await new HarnessPipeline([new LlmStreamStage()]).run("fixture.txt", "inspect", [], {
    onHealthEvent: value => recorded.push(value), onDiagnosticUpdate: value => recorded.push(value),
    onStepNode: value => recorded.push(value), onToken: value => recorded.push(value),
  }, undefined, "private-model-error", "blue", {}, { knowledgeSnapshot: true, modelSnapshot: provider });
  assert.equal(result.runProgress.status, "blocked");
  assert.ok(recorded.some(event => event?.code === "MODEL_AUTH"));
  assert.ok(JSON.stringify(recorded).includes("LLM HTTP 401"));
  assert.ok(!JSON.stringify([recorded, result.state.fullContent, result.diagnostics]).includes(secret));
});

test("settings uses the cold-start deadline only for loopback endpoint hosts", async t => {
  await llmService.addProvider(provider.provider);
  llmService.setModel(provider.model);
  let timeout;
  const deadlines = t.mock.method(AbortSignal, "timeout", ms => { timeout = ms; return new AbortController().signal; });
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ choices: [{ message: { content: "pong" } }] }));
  for (const [endpoint, expected] of [
    ["http://localhost:8080/v1", 60000], ["https://LOCALHOST.:8080/v1", 60000],
    ["http://127.12.34.56:8000/v1", 60000], ["http://[::1]:12345/v1", 60000],
    ["http://localhost.example.test/v1", 10000], ["https://127.0.0.1.example.test/v1", 10000],
    ["http://192.168.1.1/v1", 10000], ["https://example.test/localhost", 10000],
  ]) {
    await llmService.setBaseUrl(endpoint);
    assert.equal((await llmService.checkHealth()).ok, true);
    assert.equal(timeout, expected, endpoint);
  }
  for (const [endpoint, wait] of [["http://127.0.0.1:8000/v1", "60 秒"], ["https://model.example.test/v1", "10 秒"]]) {
    await llmService.setBaseUrl(endpoint);
    const timer = new AbortController();
    deadlines.mock.mockImplementation(() => timer.signal);
    fetch.mock.mockImplementation(async request => {
      timer.abort(new DOMException("signal timed out", "TimeoutError"));
      request.signal.throwIfAborted();
    });
    const result = await llmService.checkHealth();
    assert.equal(result.ok, false);
    assert.ok(result.error.includes(wait) && result.error.includes("重试"));
    assert.ok(!result.error.includes("signal timed out"));
  }
});

test("cancelling a settings probe interrupts headers or body and retains the saved provider", async t => {
  const savedProvider = { ...provider.provider, model: provider.model };
  await llmService.addProvider(savedProvider);
  const fetch = t.mock.method(globalThis, "fetch");
  for (const phase of ["headers", "body"]) {
    const stop = new AbortController();
    const started = Promise.withResolvers();
    let requestSignal, stoppedReading = false;
    fetch.mock.mockImplementation(async request => {
      requestSignal = request.signal;
      if (phase === "headers") {
        started.resolve();
        return new Promise((_, reject) => request.signal.addEventListener("abort", () => reject(request.signal.reason), { once: true }));
      }
      return new Response(new ReadableStream({
        pull() { started.resolve(); }, cancel() { stoppedReading = true; },
      }));
    });
    const pending = llmService.checkHealth(stop.signal);
    await started.promise;
    stop.abort();
    const result = await pending;
    assert.equal(result.ok, false); assert.match(result.error, /已取消/);
    assert.equal(requestSignal.aborted, true);
    if (phase === "body") assert.equal(stoppedReading, true);
  }
  assert.equal((await llmService.checkHealth(AbortSignal.abort())).ok, false);
  assert.equal(fetch.mock.callCount(), 2);
  assert.deepEqual(llmService.getActiveProvider(), savedProvider);
  assert.equal(llmService.getModel(), provider.model);
  fetch.mock.mockImplementation(async () => Response.json({ choices: [{ message: { content: "pong" } }] }));
  assert.equal((await llmService.checkHealth()).ok, true);
});

test("the actual knowledge, model, execution and persistence stages report all six health layers", async t => {
  const events = [];
  t.mock.method(nativeBridge, "readKb", async () => "Inspect the fixture and record observations.");
  t.mock.method(nativeBridge, "mcp", async () => ({ ok: true, connections: [] }));
  t.mock.method(nativeBridge, "execPython", async () => ({ success: true, stdout: "observed fixture", stderr: "", executionTimeMs: 4 }));
  t.mock.method(nativeBridge, "saveReport", async () => ({ status: "saved", report_path: "report.md", script_path: "script.py" }));
  t.mock.method(globalThis, "fetch", async url => {
    assert.equal(url instanceof Request ? url.url : url, "https://model.example.test/v1/chat/completions");
    return new Response(`data: ${JSON.stringify({ choices: [{ delta: { content: plan } }], usage: { total_tokens: 10 } })}\n\ndata: [DONE]\n\n`);
  });
  t.mock.method(llmService, "complete", async () => ({ content: JSON.stringify({ status: "verified", reason: "Observation matched", checks: [{ id: "C1", passed: true, evidenceRef: "execution.stdout", evidenceQuote: "observed fixture" }] }), usage: { totalTokens: 5 } }));
  const pipeline = new HarnessPipeline([new KbRoutingStage(), new LlmStreamStage(), new ForensicsDeliverablesStage()]);
  const result = await pipeline.run("fixture.txt", "inspect fixture", [], { onHealthEvent: event => events.push(event) }, undefined, "all-layers", "blue", {}, { knowledgeSnapshot: true, kbCatalog: catalog, modelSnapshot: provider });
  assert.equal(result.runProgress.status, "completed", result.runProgress.reason);
  const health = snapshot("all-layers", events);
  for (const layer of HEALTH_LAYERS) {
    assert.equal(health.layers[layer].status, "healthy", layer);
    assert.ok(health.layers[layer].observedEvents > 0, layer);
  }
});

test("a failure classified in another layer closes its original operation and links the cause", async () => {
  for (const [category, originalLayer, code, classifiedLayer] of [["llm", "model", "INPUT_INVALID", "goal"], ["forensics", "agent", "MODEL_AUTH", "model"], ["custom", "tool", "BUDGET_TIME", "goal"]]) {
    const events = [];
    const id = `classified-${code}`;
    const pipeline = new HarnessPipeline([custom("operation", category, async () => { throw new HealthFault(code, "fixture failure"); })]);
    await pipeline.run("fixture.txt", "inspect", [], { onHealthEvent: event => events.push(event) }, undefined, id, "blue");
    const health = snapshot(id, events);
    assert.equal(health.layers[originalLayer].status, "failed", code);
    const operation = events.find(event => event.layer === originalLayer && event.status === "failed");
    const cause = events.find(event => event.layer === classifiedLayer && event.code === code);
    assert.equal(operation.correlationId, cause.eventId);
    assert.equal(cause.correlationId, operation.eventId);
    assert.equal(cause.nodeId, operation.nodeId);
  }
});

test("cancelling a running model or tool settles both the operation and Goal", async () => {
  for (const [category, layer] of [["llm", "model"], ["custom", "tool"]]) {
    const controller = new AbortController(), events = [];
    const id = `cancel-${layer}`;
    const pipeline = new HarnessPipeline([custom("operation", category, async () => {
      controller.abort();
      throw new DOMException("Aborted", "AbortError");
    })]);
    const result = await pipeline.run("fixture.txt", "inspect", [], { onHealthEvent: event => events.push(event) }, controller.signal, id, "blue");
    assert.equal(result.runProgress.status, "cancelled");
    const health = snapshot(id, events);
    assert.equal(health.layers[layer].status, "cancelled");
    assert.equal(health.layers.goal.status, "cancelled");
    assert.equal(health.layers.kb.status, "unknown");
  }
});

test("missing knowledge documents retain their cause and path in the knowledge layer", async t => {
  t.mock.method(nativeBridge, "readKb", async () => null);
  const events = [];
  await new HarnessPipeline([new KbRoutingStage()]).run("fixture.txt", "inspect fixture", [], { onHealthEvent: event => events.push(event) }, undefined, "kb-missing", "blue", {}, { knowledgeSnapshot: true, kbCatalog: catalog });
  const cause = snapshot("kb-missing", events).layers.kb.statusEvent;
  assert.equal(cause.code, "KB_DOC_MISSING");
  assert.match(cause.detail, /fixture\.md/);
});

test("a deadline abort closes its operation with a budget cause instead of user cancellation", async () => {
  const events = [];
  const pipeline = new HarnessPipeline([custom("operation", "custom", async ctx => {
    await new Promise((_, reject) => {
      const abort = () => reject(new DOMException("Aborted", "AbortError"));
      if (ctx.signal.aborted) abort(); else ctx.signal.addEventListener("abort", abort, { once: true });
    });
  })]);
  const result = await pipeline.run("fixture.txt", "inspect", [], { onHealthEvent: event => events.push(event) }, undefined, "deadline", "blue", { maxDurationMs: 20 });
  assert.equal(result.runProgress.status, "exhausted");
  assert.equal(snapshot("deadline", events).layers.tool.status, "failed");
  assert.ok(events.some(event => event.code === "BUDGET_TIME"));
  assert.ok(events.every(event => event.code !== "USER_CANCELLED"));
});

test("stopping during script execution does not invent a storage failure for an unattempted write", async t => {
  const controller = new AbortController(), events = [];
  t.mock.method(nativeBridge, "execPython", async () => {
    controller.abort();
    throw new DOMException("Aborted", "AbortError");
  });
  const save = t.mock.method(nativeBridge, "saveReport", async () => { throw new Error("must not write after cancellation"); });
  const pipeline = new HarnessPipeline([custom("prepare", "llm", async ctx => { ctx.state.fullContent = plan; }), new ForensicsDeliverablesStage()]);
  const result = await pipeline.run("fixture.txt", "inspect fixture", [], { onHealthEvent: event => events.push(event) }, controller.signal, "cancel-script", "blue");
  assert.equal(result.runProgress.status, "cancelled");
  const health = snapshot("cancel-script", events);
  assert.equal(health.layers.tool.status, "cancelled");
  assert.equal(health.layers.agent.status, "cancelled");
  assert.equal(health.layers.storage.status, "unknown");
  assert.equal(save.mock.callCount(), 0);
});

test("single-script executor faults retain their explicit code and persistence failures remain separate", async t => {
  t.mock.method(nativeBridge, "execPython", async () => { throw new HealthFault("TOOL_UNAVAILABLE", "fixture executor is offline"); });
  t.mock.method(nativeBridge, "saveReport", async () => { throw new Error("fixture disk is full"); });
  const events = [];
  const pipeline = new HarnessPipeline([custom("prepare", "llm", async ctx => {
    ctx.state.fullContent = plan;
  }), new ForensicsDeliverablesStage()]);
  const result = await pipeline.run("fixture.txt", "inspect fixture", [], { onHealthEvent: event => events.push(event) }, undefined, "failed-services", "blue");
  const health = snapshot("failed-services", events);
  assert.equal(health.layers.tool.status, "failed");
  assert.equal(health.layers.tool.statusEvent.code, "TOOL_UNAVAILABLE");
  assert.match(health.layers.tool.statusEvent.detail, /executor is offline/);
  assert.equal(health.layers.storage.statusEvent.code, "STORAGE_FAILED");
  assert.match(health.layers.storage.statusEvent.detail, /disk is full/);
  assert.equal(result.runProgress.status, "blocked");
});
