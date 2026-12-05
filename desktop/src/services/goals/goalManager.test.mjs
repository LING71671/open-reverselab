import assert from "node:assert/strict";
import { test } from "node:test";
import { readFile } from "node:fs/promises";
import ts from "typescript";

const source = await readFile(new URL("./goalManager.ts", import.meta.url), "utf8");
const transpile = source => ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText;
const asModule = code => `data:text/javascript;base64,${Buffer.from(code).toString("base64")}`;
const observationUrl = asModule(transpile(await readFile(new URL("../../engine/pipeline/observationIdentity.ts", import.meta.url), "utf8")));
const knowledgeUrl = asModule(transpile(await readFile(new URL("../../engine/pipeline/knowledgeRuntime.ts", import.meta.url), "utf8"))
  .replace('"./observationIdentity"', JSON.stringify(observationUrl)));
const resumeSource = await readFile(new URL("../../engine/pipeline/modelResume.ts", import.meta.url), "utf8");
const resumeUrl = asModule(transpile(resumeSource).replace('"./knowledgeRuntime"', JSON.stringify(knowledgeUrl)).replace('"./observationIdentity"', JSON.stringify(observationUrl)));
const compiled = transpile(source).replace('"../../engine/pipeline/modelResume"', JSON.stringify(resumeUrl));
const { GoalManager } = await import(`data:text/javascript;base64,${Buffer.from(compiled).toString("base64")}`);
const tick = () => new Promise((resolve) => setImmediate(resolve));
const deferred = () => {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
};
const storage = (entries = []) => {
  const values = new Map(entries);
  return { getItem: (key) => values.get(key) ?? null, setItem: (key, value) => values.set(key, value), removeItem: (key) => values.delete(key) };
};
const session = (manager, id) => manager.getSnapshot().sessions.find((entry) => entry.id === id);
const progress = (status = "completed") => ({ status, maxDurationMs: 1000, maxTokens: 1000, elapsedMs: 10, tokensUsed: 10, attempts: 1 });

test("stopping a live stream captures its last usage and the time the user stopped it", async t => {
  let clock = 100;
  t.mock.method(performance, "now", () => clock);
  const drained = deferred();
  const manager = new GoalManager(async (_request, callbacks, signal) => {
    callbacks.onRunProgress({ ...progress("running"), tokensUsed: 0 });
    callbacks.onToken("Partial reader note");
    signal.addEventListener("abort", () => callbacks.onRunProgress({
      ...progress("cancelled"), tokensUsed: 73, usageEstimated: true, reason: "from adapter",
    }), { once: true });
    await drained.promise;
    callbacks.onToken("late adapter output");
    throw new Error("late adapter error");
  });
  const id = manager.submit("reading-list.txt", "count desks", "blue");
  clock += 37_000;
  manager.cancel(id);
  clock += 9_000;
  drained.resolve();
  await tick();
  const record = manager.getSnapshot().records[id];
  assert.equal(record.progress.status, "cancelled");
  assert.equal(record.progress.elapsedMs, 37_000);
  assert.equal(record.progress.tokensUsed, 73);
  assert.equal(record.progress.usageEstimated, true);
  assert.equal(record.progress.reason, "用户已停止任务");
  assert.equal(record.messages.at(-1).content, "Partial reader note");
  assert.ok(!record.logs.some(log => log.message.includes("late adapter error")));
});

test("renamed drafts keep their title when submitted and restored", async () => {
  const saved = storage();
  const manager = new GoalManager(async (_request, callbacks) => callbacks.onRunProgress(progress()), saved);
  const id = manager.create("red");
  manager.rename(id, "  Crackme review  ");
  assert.equal(session(manager, id).title, "Crackme review");
  manager.submit("fixture.bin", "Compute the file hash", "red", undefined, id);
  await tick();
  assert.equal(session(manager, id).title, "Crackme review");
  assert.equal(manager.getSnapshot().records[id].messages[0].content, "Compute the file hash");
  assert.equal(session(new GoalManager(async () => {}, saved), id).title, "Crackme review");
  assert.throws(() => manager.rename(id, "   "));
  assert.throws(() => manager.rename(id, "x".repeat(121)));
});

test("model titles summarize the goal while manual names and completed runs remain stable", async () => {
  const wait = deferred();
  const saved = storage();
  let stream;
  const manager = new GoalManager(async (_request, callbacks) => { stream = callbacks; await wait.promise; callbacks.onRunProgress(progress()); }, saved);
  const objective = "Read a UTF-8 file and count its characters and bytes without changing its content";
  const id = manager.submit("fixture.txt", objective, "red");
  assert.equal(session(manager, id).title, "分析任务");
  stream.onTitle("UTF-8 内容与长度核验");
  assert.equal(session(manager, id).title, "UTF-8 内容与长度核验");
  stream.onTitle("Unrelated later title");
  assert.equal(session(manager, id).title, "UTF-8 内容与长度核验");
  manager.rename(id, "My sample check");
  stream.onTitle("Model cannot replace this");
  wait.resolve(); await tick();
  stream.onTitle("Late title");
  assert.equal(session(new GoalManager(async () => {}, saved), id).title, "My sample check");
  assert.equal(manager.getSnapshot().records[id].messages[0].content, objective);
});

test("steering preserves a goal, waits for the active stage, and spends only the remaining budget", async () => {
  const first = deferred();
  const second = deferred();
  const runs = [];
  const manager = new GoalManager(async (request, callbacks) => {
    runs.push({ request, callbacks });
    if (!request.revision) {
      callbacks.onToken("Original analysis");
      callbacks.onStepNode({ id: "step", parentId: null, agentId: "tool", title: "Observed", detail: "Evidence A", status: "done", timestamp: 1 });
      callbacks.onToolCall({ id: "tool", tool: "observe", title: "Read evidence", status: "done", output: { observed: "A" } });
      await first.promise;
      assert.equal(callbacks.shouldYield(), true);
      callbacks.onDeliverables({ summary: "Stale success" });
      callbacks.onRunProgress({ ...progress(), tokensUsed: 40 });
    } else {
      await second.promise;
      callbacks.onToken("Updated analysis");
      callbacks.onStepNode({ id: "step", parentId: null, agentId: "tool", title: "New check", detail: "Evidence B", status: "done", timestamp: 2 });
      callbacks.onRunProgress({ ...progress(), tokensUsed: 20 });
    }
  }, storage(), 1);
  const id = manager.submit("fixture.bin", "Inspect", "both", { maxTokens: 100, maxDurationMs: 10000 });
  manager.steer(id, "Also check the signature");
  manager.steer(id, "Use offline evidence");
  assert.equal(runs.length, 1);
  assert.equal(manager.getSnapshot().records[id].messages.at(-1).adjustment.status, "pending");
  first.resolve(); await tick();
  assert.equal(runs.length, 2);
  assert.equal(runs[1].request.id, id);
  assert.equal(runs[1].request.revision, 2);
  assert.match(runs[1].request.objective, /signature[\s\S]*offline/);
  assert.equal(runs[1].request.budget.maxTokens, 60);
  assert.ok(runs[1].request.budget.maxDurationMs <= 10000);
  assert.ok(runs[1].request.history.some(message => message.content.includes('"observed":"A"')));
  assert.equal(manager.getSnapshot().records[id].deliverables, null);
  assert.equal(session(manager, id).status, "running");
  runs[0].callbacks.onToken("Late old stream");
  second.resolve(); await tick();
  const record = manager.getSnapshot().records[id];
  assert.equal(record.progress.tokensUsed, 60);
  assert.equal(record.messages.filter(message => message.role === "assistant").length, 2);
  assert.equal(record.messages.find(message => message.id === `${id}-agent`).content, "Original analysis");
  assert.equal(record.steps.filter(step => step.id.endsWith("step")).length, 2);
  assert.equal(record.messages.filter(message => message.adjustment).every(message => message.adjustment.status === "applied"), true);
  assert.equal(manager.getSnapshot().sessions.length, 1);
  assert.equal(session(manager, id).status, "completed");
  manager.flush();
});

test("cancelling an adjusted goal prevents automatic continuation", async () => {
  const gate = deferred();
  let runs = 0;
  const manager = new GoalManager(async () => { runs++; await gate.promise; }, storage());
  const id = manager.submit("fixture.bin", "Inspect", "red");
  manager.steer(id, "Check imports");
  manager.cancel(id);
  gate.resolve(); await tick();
  assert.equal(runs, 1);
  assert.equal(session(manager, id).status, "cancelled");
  assert.equal(manager.getSnapshot().records[id].messages.find(message => message.adjustment).adjustment.status, "cancelled");
  manager.flush();
});

test("steering cannot reset an exhausted quota", async () => {
  const gate = deferred();
  let runs = 0;
  const manager = new GoalManager(async (_request, callbacks) => {
    runs++; await gate.promise;
    callbacks.onRunProgress({ ...progress(), tokensUsed: 100 });
  }, storage());
  const id = manager.submit("fixture.bin", "Inspect", "red", { maxTokens: 100 });
  manager.steer(id, "Check imports");
  gate.resolve(); await tick();
  assert.equal(runs, 1);
  assert.equal(session(manager, id).status, "exhausted");
  assert.equal(manager.getSnapshot().records[id].progress.tokensUsed, 100);
  manager.flush();
});

test("default scheduling starts every goal and isolates cancellation and output", async () => {
  const gate = deferred();
  const tasks = new Map();
  const manager = new GoalManager(async (request, callbacks, signal) => {
    tasks.set(request.id, { callbacks, signal });
    await gate.promise;
    callbacks.onToken(`result:${request.target}`);
    callbacks.onRunProgress(progress());
  }, storage());
  const ids = Array.from({ length: 32 }, (_, index) => manager.submit(`fixture-${index}.bin`, "inspect", index % 2 ? "blue" : "red"));
  try {
    assert.equal(tasks.size, ids.length);
    assert.ok(manager.getSnapshot().sessions.every(item => item.status === "running"));
    manager.cancel(ids[0]);
    assert.equal(tasks.get(ids[0]).signal.aborted, true);
    assert.ok(ids.slice(1).every(id => !tasks.get(id).signal.aborted));
  } finally { gate.resolve(); await tick(); manager.flush(); }
  assert.equal(session(manager, ids[0]).status, "cancelled");
  assert.equal(manager.getSnapshot().records[ids[0]].messages.at(-1).content, "");
  for (const [index, id] of ids.entries()) {
    if (!index) continue;
    assert.equal(session(manager, id).status, "completed");
    assert.equal(manager.getSnapshot().records[id].messages.at(-1).content, `result:fixture-${index}.bin`);
  }
});

test("an explicit two-goal limit queues the third and keeps callbacks isolated", async () => {
  const tasks = new Map();
  let active = 0;
  let maximum = 0;
  const manager = new GoalManager(async (request, callbacks) => {
    const gate = deferred();
    tasks.set(request.id, { gate, callbacks });
    maximum = Math.max(maximum, ++active);
    await gate.promise;
    active--;
    callbacks.onRunProgress(progress());
  }, storage(), 2);
  const first = manager.submit("first.bin", "first goal", "red");
  const second = manager.submit("second.bin", "second goal", "blue");
  const third = manager.submit("third.bin", "third goal", "both");
  assert.equal(tasks.size, 2);
  assert.equal(session(manager, third).status, "queued");
  tasks.get(first).callbacks.onToken("first response");
  tasks.get(second).callbacks.onToken("second response");
  tasks.get(first).callbacks.onStepNode({ id: "shared-node-id", parentId: null, agentId: "red", title: "First", detail: "first evidence", status: "done", timestamp: 1 });
  tasks.get(second).callbacks.onStepNode({ id: "shared-node-id", parentId: null, agentId: "blue", title: "Second", detail: "second evidence", status: "done", timestamp: 1 });
  assert.equal(manager.getSnapshot().records[first].messages.at(-1).content, "first response");
  assert.equal(manager.getSnapshot().records[second].messages.at(-1).content, "second response");
  assert.equal(manager.getSnapshot().records[first].steps[0].detail, "first evidence");
  assert.equal(manager.getSnapshot().records[second].steps[0].detail, "second evidence");
  tasks.get(first).gate.resolve();
  await tick();
  assert.equal(tasks.size, 3);
  assert.equal(session(manager, third).status, "running");
  tasks.get(second).gate.resolve();
  tasks.get(third).gate.resolve();
  await tick();
  assert.equal(maximum, 2);
  assert.equal(manager.getSnapshot().sessions.every((entry) => entry.status === "completed"), true);
  manager.flush();
});

test("cancelling a queued goal never calls its executor", async () => {
  const firstGate = deferred();
  const executed = [];
  const manager = new GoalManager(async (request, callbacks) => {
    executed.push(request.id);
    await firstGate.promise;
    callbacks.onRunProgress(progress());
  }, storage(), 1);
  const first = manager.submit("first.bin", "first goal", "red");
  const queued = manager.submit("queued.bin", "queued goal", "blue");
  manager.cancel(queued);
  firstGate.resolve();
  await tick();
  assert.deepEqual(executed, [first]);
  assert.equal(session(manager, queued).status, "cancelled");
  manager.flush();
});

test("submitted target and budget are fixed while a goal waits in the queue", async () => {
  const firstGate = deferred();
  const requests = [];
  const manager = new GoalManager(async (request, callbacks) => {
    requests.push(request);
    if (requests.length === 1) await firstGate.promise;
    callbacks.onRunProgress(progress());
  }, storage(), 1);
  manager.submit("first.bin", "first goal", "red");
  const budget = { maxDurationMs: 1000, maxTokens: 2000 };
  const queued = manager.submit("fixed.bin", "fixed goal", "blue", budget);
  budget.maxTokens = 1;
  firstGate.resolve();
  await tick();
  assert.equal(requests[1].budget.maxTokens, 2000);
  assert.throws(() => { requests[1].target = "other.bin"; }, TypeError);
  assert.equal(session(manager, queued).target, "fixed.bin");
  manager.flush();
});

test("completed goals ignore late streaming and progress callbacks", async () => {
  let callbacks;
  const manager = new GoalManager(async (_request, update) => {
    callbacks = update;
    update.onToken("accepted final response");
    update.onRunProgress(progress());
  }, storage());
  const id = manager.submit("fixture.bin", "inspect goal", "blue");
  await tick();
  callbacks.onToken("late stale response");
  callbacks.onRunProgress(progress("running"));
  const record = manager.getSnapshot().records[id];
  assert.equal(record.messages.at(-1).content, "accepted final response");
  assert.equal(record.progress.status, "completed");
  assert.equal(record.messages.at(-1).isRunning, false);
  manager.flush();
});

test("legacy migration excludes seeded sessions and restores interrupted messages as stopped", () => {
  const saved = storage([
    ["reverselab_sessions", JSON.stringify([
      { id: "sess-revo-pro-verified", target: "seed.bin", title: "Seed", status: "completed" },
      { id: "legacy-goal", target: "fixture.bin", title: "Real saved goal", status: "running" },
    ])],
    ["reverselab_session_data_legacy-goal", JSON.stringify({ messages: [{ id: "assistant", role: "assistant", content: "partial result", timestamp: 1, isRunning: true }] })],
  ]);
  const manager = new GoalManager(async () => assert.fail("Restoring history ran a goal"), saved);
  assert.equal(manager.getSnapshot().sessions.length, 1);
  assert.equal(session(manager, "legacy-goal").status, "cancelled");
  assert.equal(manager.getSnapshot().records["legacy-goal"].messages[0].isRunning, false);
  assert.equal(new GoalManager(async () => {}).getSnapshot().sessions.length, 0);
  manager.flush();
});

test("report references and completed results survive storage and restoration", async () => {
  const saved = storage();
  const report = { summary: "Verified fixture evidence", savedArtifacts: { report_path: "reports/fixture-analysis.md", script_path: "exports/fixture-check.py" } };
  const manager = new GoalManager(async (_request, callbacks) => {
    callbacks.onDeliverables(report);
    callbacks.onRunProgress(progress());
  }, saved);
  const id = manager.submit("fixture.bin", "inspect fixture", "blue");
  await tick();
  manager.flush();
  const restored = new GoalManager(async () => assert.fail("Completed history ran again"), saved);
  assert.deepEqual(restored.getSnapshot().records[id].deliverables, report);
  assert.deepEqual(restored.getSnapshot().records[id].messages.at(-1).deliverables, report);
  assert.equal(session(restored, id).status, "completed");
});

test("interrupted history stops messages and health traces even before progress was recorded", () => {
  const saved = storage([["reverselab_goals_v2", JSON.stringify({ sessions: [{ id: "interrupted", track: "blue", status: "running" }], records: { interrupted: { messages: [{ isRunning: true }], steps: [{ status: "running" }], healthEvents: [{ eventId: "tool-start", goalId: "interrupted", nodeId: "tool", layer: "tool", status: "running", timestamp: 1 }] } } })]]);
  const manager = new GoalManager(async () => assert.fail("restoration ran a goal"), saved);
  const snapshot = manager.getSnapshot();
  assert.equal(snapshot.sessions[0].status, "cancelled");
  assert.equal(snapshot.records.interrupted.messages[0].isRunning, false);
  assert.equal(snapshot.records.interrupted.steps[0].status, "failed");
  assert.equal(snapshot.records.interrupted.healthEvents.at(-1).status, "cancelled");
});

test("continuous event updates still save the latest partial transcript", async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const saved = storage();
  const gate = deferred();
  let callbacks;
  const manager = new GoalManager(async (_request, updates) => { callbacks = updates; await gate.promise; }, saved);
  const id = manager.submit("fixture.txt", "Read text", "blue");
  for (let part = 1; part <= 4; part++) {
    callbacks.onToken(`part-${part}`);
    t.mock.timers.tick(60);
  }
  const history = JSON.parse(saved.getItem("reverselab_goals_v2"));
  assert.equal(history.records[id].messages.at(-1).content, "part-3");
  assert.equal(history.sessions[0].status, "running");
  gate.resolve(); await tick();
});

test("a malformed restored transcript cannot replace the saved history with a partial snapshot", () => {
  const history = JSON.stringify({ sessions: [{ id: "x", track: "blue" }], records: { x: { messages: {} } } });
  const saved = storage([["reverselab_goals_v2", history]]);
  assert.throws(() => new GoalManager(async () => {}, saved), /历史格式无效/);
  assert.equal(saved.getItem("reverselab_goals_v2"), history);
});

test("stopping a goal closes pending tools, steps, diagnostics and health traces before saving", async () => {
  const saved = storage();
  const gate = deferred();
  const manager = new GoalManager(async (request, updates) => {
    updates.onToken("partial evidence");
    updates.onToolCall({ id: "t", title: "Read fixture", status: "running", output: { observed: "prefix" } });
    updates.onStepNode({ id: "s", title: "Read", detail: "first bytes", status: "running" });
    updates.onDiagnosticUpdate({ stageId: "s", status: "running" });
    updates.onHealthEvent({ eventId: "s", goalId: request.id, layer: "tool", status: "running", timestamp: 1 });
    await gate.promise;
  }, saved);
  const id = manager.submit("fixture.txt", "Read text", "blue");
  manager.cancel(id); gate.resolve(); await tick();
  const check = record => {
    const message = record.messages.at(-1);
    assert.equal(message.content, "partial evidence");
    assert.equal(message.toolCalls[0].status, "failed");
    assert.deepEqual(message.toolCalls[0].output, { observed: "prefix" });
    assert.equal(record.steps[0].status, "failed");
    assert.match(record.steps[0].detail, /first bytes/);
    assert.equal(record.diagnostics.s.status, "skipped");
    assert.equal(message.diagnostics.s.status, "skipped");
    assert.deepEqual(record.healthEvents.map(event => event.status), ["running", "cancelled"]);
  };
  check(manager.getSnapshot().records[id]);
  check(new GoalManager(async () => assert.fail("Restoration ran a goal"), saved).getSnapshot().records[id]);
});

test("asynchronous persistence failures remain visible until the latest disk write succeeds", async () => {
  const writes = [];
  const saved = { ...storage(), setItem: () => new Promise((resolve, reject) => writes.push({ resolve, reject })) };
  const manager = new GoalManager(async () => {}, saved);
  manager.create("blue");
  manager.flush();
  writes[0].reject(new Error("disk unavailable"));
  await tick();
  assert.equal(manager.getSnapshot().persistenceError, "disk unavailable");
  manager.flush();
  assert.equal(manager.getSnapshot().persistenceError, "disk unavailable");
  writes[1].resolve();
  await tick();
  assert.equal(manager.getSnapshot().persistenceError, undefined);
  manager.flush();
  manager.flush();
  assert.equal(writes.length, 3, "later writes wait for the old write to settle");
  let drained = false;
  const waiting = manager.waitForWrites().then(() => { drained = true; });
  writes[2].reject(new Error("older failed write"));
  await tick();
  assert.equal(drained, false, "workspace close must wait for queued manager writes too");
  writes[3].resolve();
  await waiting;
  assert.equal(manager.getSnapshot().persistenceError, undefined);
});

test("closing stops queued and active goals and preserves partial output from an unsettled runner", async () => {
  const saved = storage();
  const gate = deferred();
  let signal;
  const manager = new GoalManager(async (_request, updates, cancel) => {
    signal = cancel;
    updates.onToken("partial text");
    await gate.promise;
    updates.onToken("late result");
    updates.onRunProgress(progress("completed"));
  }, saved, 1);
  const active = manager.submit("a.txt", "Read A", "blue");
  const queued = manager.submit("b.txt", "Read B", "blue");
  manager.setClosing(true);
  assert.equal(signal.aborted, true);
  assert.throws(() => manager.submit("c.txt", "Read C", "blue"), /关闭/);
  assert.equal(manager.getWorkloadCount(), 1);
  manager.flush();
  const history = JSON.parse(saved.getItem("reverselab_goals_v2"));
  assert.deepEqual(history.sessions.map(goal => goal.status), ["cancelled", "cancelled"]);
  assert.equal(history.records[active].messages.at(-1).content, "partial text");
  assert.equal(history.records[queued].messages.length, 1);
  manager.setClosing(false);
  gate.resolve(); await tick();
  assert.equal(manager.getWorkloadCount(), 0);
  assert.equal(session(manager, active).status, "cancelled");
  assert.equal(manager.getSnapshot().records[active].messages.at(-1).content, "partial text");
});

test("health subscribers receive live accepted events without replaying history or late callbacks", async () => {
  const wait = deferred();
  const saved = storage();
  let callbacks;
  const manager = new GoalManager(async (_request, updates) => { callbacks = updates; await wait.promise; updates.onRunProgress(progress()); }, saved);
  const received = [];
  manager.subscribeHealth(() => { throw new Error("observer unavailable"); });
  const unsubscribe = manager.subscribeHealth(event => received.push(event));
  const id = manager.submit("fixture.bin", "inspect fixture", "blue");
  const event = { eventId: "observed", goalId: id, layer: "tool", status: "failed", timestamp: 1, code: "TOOL_FAILED" };
  callbacks.onHealthEvent({ ...event, goalId: "another-goal" });
  callbacks.onHealthEvent(event);
  callbacks.onHealthEvent(event);
  assert.equal(received.length, 1);
  assert.ok(Object.isFrozen(received[0]));
  manager.getSnapshot(); manager.flush();
  const restored = new GoalManager(async () => assert.fail("history restarted"), saved);
  restored.subscribeHealth(() => assert.fail("history was reported"));
  assert.equal(restored.getSnapshot().records[id].healthEvents[0].code, "TOOL_FAILED");
  wait.resolve(); await tick();
  callbacks.onHealthEvent({ ...event, eventId: "late" });
  assert.equal(received.length, 1);
  unsubscribe(); manager.flush();
});

test("adjusted goals retain MCP unknown outcomes, action identities and knowledge pins", async () => {
  const gate = deferred();
  const requests = [];
  const checkpoint = { target: "fixture.bin", objective: "Inspect", track: "blue", visitedPaths: [], actionFingerprints: ["already-executed"], blockedReasons: [],
    unknownMcpInvocations: ["unknown-tool-call"], knowledgePins: [{ id: "fixture.pack", version: "1.0.0", digest: "retained" }],
    mcpSnapshot: [{ connectionId: "fixture", schemaHash: "schema1" }] };
  const manager = new GoalManager(async (request, callbacks) => {
    requests.push(request);
    if (!request.revision) { await gate.promise; callbacks.onRunProgress({ ...progress("running"), checkpoint }); }
    else callbacks.onRunProgress(progress());
  }, storage());
  const id = manager.submit("fixture.bin", "Inspect", "blue");
  manager.steer(id, "Verify the previous call outcome before continuing");
  gate.resolve();
  await tick();
  assert.equal(requests.length, 2);
  assert.deepEqual(requests[1].executionCheckpoint, checkpoint);
  assert.deepEqual(requests[1].knowledgePins, checkpoint.knowledgePins);
  manager.flush();
});

test("text review stays in the blocked goal across restart without invoking the runner", async () => {
  const saved = storage();
  let calls = 0;
  const runner = async (_request, cb) => { calls++; cb.onRunProgress(progress("blocked")); };
  const manager = new GoalManager(runner, saved);
  const id = manager.submit("fixture.bin", "Review headers", "blue");
  await tick();
  const report = { text: "Header observed", provider: "Fixture", model: "fixture-model" };
  manager.saveEvidenceReview(id, report);
  const restored = new GoalManager(runner, saved);
  assert.equal(session(restored, id).status, "blocked");
  assert.deepEqual(restored.getSnapshot().records[id].evidenceReview, report);
  assert.equal(calls, 1);
});

function modelBlocked(request, tokensUsed = 25) {
  return { status: "blocked", elapsedMs: 0, tokensUsed, attempts: 1, usageEstimated: true,
    checkpoint: { target: request.target, objective: request.objective, track: request.track, visitedPaths: ["fixed-path"], actionFingerprints: ["executed"], blockedReasons: [],
      modelResume: { version: 1, binding: { ...request.resumeBinding }, cursor: "planning", context: {
        track: request.track, attempts: 1, history: [], summary: "",
        state: { attemptedKbPaths: ["fixed-path"], executedActionFingerprints: ["executed"], unknownMcpInvocations: ["unknown-call"] },
      } },
    } };
}
async function blockedManager(runner, saved = storage(), budget) {
  const manager = new GoalManager(runner || (async (request, callbacks) => callbacks.onRunProgress(modelBlocked(request))), saved, undefined, "fixture-workspace");
  const id = manager.submit("fixture.bin", "fixed original objective", "blue", budget);
  await tick();
  await manager.flush();
  assert.equal(manager.canResume(id), true);
  return { manager, saved, id };
}

test("resume invalidates durably before dispatch, queues once, and a crash in the gap stays cancelled", async () => {
  const runs = [];
  const { manager, saved, id } = await blockedManager(async (request, callbacks) => { runs.push({ request, callbacks }); callbacks.onRunProgress(modelBlocked(request)); });
  const write = saved.setItem;
  const gate = deferred();
  saved.setItem = (key, value) => { write(key, value); return gate.promise; };
  const pending = manager.resume(id);
  assert.equal(manager.canResume(id), false);
  assert.equal(await manager.resume(id), false);
  assert.equal(runs.length, 1);
  const disk = JSON.parse(saved.getItem("reverselab_goals_v2"));
  assert.equal(disk.records[id].progress.checkpoint.modelResume, undefined);
  assert.equal(disk.records[id].originalRequest.generation, 1);
  const interrupted = new GoalManager(async () => assert.fail("restoration dispatched"), saved, undefined, "fixture-workspace");
  assert.equal(session(interrupted, id).status, "cancelled");
  assert.equal(interrupted.canResume(id), false);
  gate.resolve();
  assert.equal(await pending, true);
  await tick();
  assert.equal(runs.length, 2);
  assert.equal(runs[1].request.modelResume.binding.generation, 1);
  assert.equal(runs[1].request.revision, 0);
  assert.equal(manager.canResume(id), true, "a second model block gets a new continuation");
  const record = JSON.stringify(manager.getSnapshot().records[id]);
  runs[0].callbacks.onToken("late old text");
  runs[0].callbacks.onRunProgress(progress("completed"));
  assert.equal(JSON.stringify(manager.getSnapshot().records[id]), record);
  await manager.flush();
});

test("late resumed steps cannot access a removed Goal", async () => {
  let latestCallbacks;
  const { manager, id } = await blockedManager(async (request, callbacks) => {
    latestCallbacks = callbacks;
    callbacks.onRunProgress(modelBlocked(request));
  });
  assert.equal(await manager.resume(id), true);
  await tick();
  manager.remove(id);
  assert.doesNotThrow(() => latestCallbacks.onStepNode({
    id: "late-step", parentId: "saved-parent", parentIds: ["saved-parent"],
    agentId: "model", title: "Late step", status: "done", timestamp: Date.now(),
  }));
  assert.equal(manager.getSnapshot().records[id], undefined);
  await manager.flush();
});

test("failed continuation persistence never dispatches even after double click", async () => {
  let calls = 0;
  const { manager, saved, id } = await blockedManager(async (request, callbacks) => { calls++; callbacks.onRunProgress(modelBlocked(request)); });
  saved.setItem = async () => { throw new Error("disk unavailable"); };
  assert.deepEqual(await Promise.all([manager.resume(id), manager.resume(id)]), [false, false]);
  assert.equal(calls, 1);
  assert.equal(manager.getSnapshot().persistenceError, "disk unavailable");
  assert.equal(session(manager, id).status, "blocked");
  assert.equal(manager.canResume(id), false);
  await manager.flush();
});

test("manual resume budgets accumulate active runtime and tokens, excluding blocked downtime", async t => {
  let clock = 0;
  t.mock.method(performance, "now", () => clock);
  const runs = [];
  const saved = storage();
  const runner = async (request, callbacks) => { runs.push(request); clock += 100; callbacks.onRunProgress(modelBlocked(request)); };
  let { manager, id } = await blockedManager(runner, saved, { maxTokens: 100, maxDurationMs: 1000 });
  assert.equal(manager.getSnapshot().records[id].progress.elapsedMs, 100);
  clock += 24 * 60 * 60 * 1000;
  manager = new GoalManager(runner, saved, undefined, "fixture-workspace");
  assert.equal(await manager.resume(id), true); await tick();
  assert.deepEqual(runs[1].budget, { maxTokens: 75, maxDurationMs: 900 });
  assert.equal(manager.getSnapshot().records[id].progress.elapsedMs, 200);
  assert.equal(manager.getSnapshot().records[id].progress.tokensUsed, 50);
  assert.equal(manager.getSnapshot().records[id].progress.usageEstimated, true);
  clock += 999999;
  assert.equal(await manager.resume(id), true); await tick();
  assert.deepEqual(runs[2].budget, { maxTokens: 50, maxDurationMs: 800 });
  assert.equal(runs[2].generation, 2);
  assert.equal(runs[2].revision, 0);
  assert.equal(runs[2].objective, "fixed original objective");
  assert.equal(await manager.resume(id), true); await tick();
  assert.equal(manager.getSnapshot().records[id].progress.tokensUsed, 100);
  assert.equal(manager.canResume(id), false);
  assert.equal(await manager.resume(id), false);
  await manager.flush();
});

test("legacy, tampered identity, invalid snapshots and exhausted or stopped goals cannot resume", async () => {
  const { saved, id } = await blockedManager();
  const pristine = JSON.parse(saved.getItem("reverselab_goals_v2"));
  for (const mutate of [
    value => delete value.records[id].originalRequest,
    value => delete value.records[id].progress.checkpoint.modelResume,
    value => value.records[id].progress.checkpoint.modelResume.version = 0,
    value => value.records[id].progress.checkpoint.modelResume.context.state = {},
    value => value.records[id].progress.checkpoint.modelResume.binding.generation++,
    value => value.records[id].originalRequest.originalObjective = "changed objective",
    value => value.sessions[0].target = "another.bin",
    value => value.sessions[0].track = "red",
    value => value.records[id].originalRequest.workspace = "another-workspace",
    value => value.records[id].originalRequest.budget = { maxTokens: 25 },
    value => value.records[id].originalRequest.budget = { maxDurationMs: 0 },
    value => value.records[id].progress.tokensUsed = -1,
    value => value.records[id].progress.elapsedMs = "unknown",
    ...["cancelled", "completed", "exhausted", "running", "queued"].map(status => value => value.sessions[0].status = status),
  ]) {
    const value = JSON.parse(JSON.stringify(pristine)); mutate(value);
    const restored = new GoalManager(async () => assert.fail("unsafe continuation dispatched"), storage([["reverselab_goals_v2", JSON.stringify(value)]]), undefined, "fixture-workspace");
    assert.equal(restored.canResume(id), false);
    assert.equal(await restored.resume(id), false);
  }
});

test("cancellation during durable invalidation does not dispatch the consumed continuation", async () => {
  let calls = 0;
  const { manager, saved, id } = await blockedManager(async (request, callbacks) => { calls++; callbacks.onRunProgress(modelBlocked(request)); });
  const gate = deferred(), write = saved.setItem;
  saved.setItem = (key, value) => { write(key, value); return gate.promise; };
  const pending = manager.resume(id);
  manager.cancel(id);
  gate.resolve();
  assert.equal(await pending, false);
  assert.equal(calls, 1);
  assert.equal(session(manager, id).status, "cancelled");
  assert.equal(manager.canResume(id), false);
  await manager.flush();
});

test("cancellation of a resumed run retains evidence and rejects late callbacks", async () => {
  const gate = deferred();
  let resumedCallbacks;
  const { manager, id } = await blockedManager(async (request, callbacks) => {
    if (!request.generation) { callbacks.onToken("original evidence"); callbacks.onDeliverables({ summary: "saved tool output" }); callbacks.onRunProgress(modelBlocked(request)); return; }
    resumedCallbacks = callbacks;
    callbacks.onToken("resumed partial text"); callbacks.onRunProgress({ ...progress("running"), tokensUsed: 3 });
    await gate.promise;
    callbacks.onToken("late text"); callbacks.onRunProgress(progress("completed"));
  });
  assert.equal(await manager.resume(id), true);
  manager.cancel(id); gate.resolve(); await tick();
  const record = manager.getSnapshot().records[id];
  assert.equal(record.messages[1].content, "original evidence");
  assert.equal(record.messages.at(-1).content, "resumed partial text");
  assert.equal(record.deliverables.summary, "saved tool output");
  assert.equal(record.progress.tokensUsed, 28);
  assert.equal(record.progress.status, "cancelled");
  assert.equal(manager.canResume(id), false);
  resumedCallbacks.onToken("even later");
  assert.equal(manager.getSnapshot().records[id].messages.at(-1).content, "resumed partial text");
  await manager.flush();
});

test("revision remains separate from resume generation and retains the manager-owned original objective", async () => {
  const gate = deferred();
  const runs = [];
  const saved = storage();
  const manager = new GoalManager(async (request, callbacks) => {
    runs.push(request);
    if (!request.revision) await gate.promise;
    callbacks.onRunProgress(modelBlocked(request));
  }, saved, undefined, "fixture-workspace");
  const id = manager.submit("fixture.bin", "first objective", "blue");
  manager.steer(id, "check the signature"); gate.resolve(); await tick();
  assert.equal(manager.canResume(id), true);
  const before = manager.getSnapshot().records[id].originalRequest;
  assert.equal(before.originalObjective, "first objective");
  assert.equal(before.revision, 1);
  assert.equal(before.generation, 0);
  assert.equal(await manager.resume(id), true); await tick();
  assert.equal(runs.at(-1).revision, 1);
  assert.equal(runs.at(-1).generation, 1);
  assert.equal(runs.at(-1).objective, before.objective);
  assert.equal(runs.at(-1).resumeBinding.originalObjective, "first objective");
  await manager.flush();
});
